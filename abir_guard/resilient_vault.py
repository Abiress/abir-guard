"""Compromise-resilient threshold hybrid vault for Abir Guard.

Architecture:
  - A hybrid KEM public key (ML-KEM-1024 + X25519 by default; ML-KEM-768 + X25519
    configurable) is safe to publish: anyone with the public key + an authorized
    ML-DSA write key can protect() secrets without waking a custodian quorum.
  - The epoch KEM secret key (sk) is AES-256-GCM encrypted under a fresh 256-bit
    master key K generated transiently in RAM and discarded immediately after
    splitting. No ground-truth K is retained anywhere on the vault instance.
  - K is split t-of-n over GF(2^521 - 1) using MultiAgentKeySharing and distributed
    across pluggable Custodian instances:
      * LocalVaultCustodian runs in-process (CLASSIFICATION: DEVELOPMENT / TESTING ONLY)
        and seals each share + salt inside its own Hybrid Vault instance.
      * RemoteServiceCustodian / hardware-backed custodians run across independent
        remote processes, cloud accounts, and hardware boundaries (required when
        production_mode=True or ABIR_GUARD_ENV=production).
  - Post-quantum verifiable share commitments: each share gets a 32-byte random salt
    and a SHA3-256 commitment signed by the coordinator's ML-DSA-87 key (no
    Shor-vulnerable discrete-log VSS). Corrupt shares are rejected and culprit
    custodian IDs are explicitly reported before reconstruction.
  - Protected records are authenticated with ML-DSA over the canonical envelope + AAD
    so possession of the public KEM key alone cannot forge accepted records.
  - Staged two-phase proactive share refresh (prepare -> commit / rollback) updates
    shares via a zero-constant random polynomial over GF(2^521 - 1) without
    reconstructing K in memory and preserves recoverability across failures/restarts.
  - Verified epoch destruction revokes custodian slot keys with valid RevocationReason
    ("retired"), verifies key deletion + CRL state, and never swallows errors.

Documented architectural & Python memory limits:
  - Best-effort buffer clearing only: CPython creates immutable bytes objects (`K`,
    `sk`, `ss`, `dek`, `plaintext`) and C-extension heap buffers that cannot reliably
    be overwritten from pure Python. `_best_effort_clear_bytearray()` clears only
    temporary mutable bytearray buffers; move sensitive key assembly into native
    Rust (`zeroize`) or HSM/enclave execution for strong memory-wipe guarantees.
  - reveal() transiently assembles K and the epoch KEM secret key on the requesting
    host; enclave/HSM distributed threshold decryption remains open research.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import warnings
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Tuple, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import AuditLogger, Ciphertext, Vault, validate_key_id
from .ml_kem import HybridKem, SecurityException
from .multi_agent_key_sharing import PRIME, AgentShare, MultiAgentKeySharing, QuorumPolicy
from .pqc_signatures import PqcSigner

_MAX_DATA_SIZE = 10 * 1024 * 1024  # 10 MiB
_DEV_CUSTODY_WARNED = False


class ResilientVaultError(SecurityException):
    """Base error for compromise-resilient threshold vault failures."""


class ProductionIsolationError(ResilientVaultError):
    """Raised when in-process development custodians are used in production mode."""


class ApprovalDeniedError(ResilientVaultError):
    """Raised when reveal() is denied by strict-mode default or an approval hook."""


class RevealRateLimitError(ResilientVaultError):
    """Raised when reveal() attempts exceed the configured sliding window rate limit."""


class RecordAuthenticationError(ResilientVaultError):
    """Raised when a protected record fails ML-DSA write authentication or AAD checks."""


class EpochError(ResilientVaultError):
    """Raised when referencing a missing, destroyed, or mismatched epoch."""


class EpochDestructionError(EpochError):
    """Raised when epoch key destruction or CRL verification fails on any custodian."""

    def __init__(self, message: str, failed_custodians: Optional[Dict[str, str]] = None) -> None:
        super().__init__(message)
        self.failed_custodians: Dict[str, str] = dict(failed_custodians or {})


class ShareRefreshError(ResilientVaultError):
    """Raised when staged two-phase proactive share refresh fails in prepare or commit."""

    def __init__(
        self,
        message: str,
        stage: str = "prepare",
        failed_custodians: Optional[Dict[str, str]] = None,
        recoverable: bool = True,
    ) -> None:
        super().__init__(message)
        self.stage = stage
        self.failed_custodians: Dict[str, str] = dict(failed_custodians or {})
        self.recoverable = recoverable


class ShareVerificationError(ResilientVaultError):
    """Raised when shares fail structural, freshness, or commitment verification."""

    def __init__(self, message: str, culprits: Optional[List[str]] = None) -> None:
        super().__init__(message)
        self.culprits: List[str] = list(culprits or [])


@dataclass(frozen=True)
class CustodianRelease:
    """Sealed-at-rest release returned by a Custodian for one reveal ceremony."""

    share: AgentShare
    salt: bytes
    epoch: int
    refresh_gen: int
    custodian_signature: bytes = b""
    custodian_verify_pk: bytes = b""

    def to_dict(self) -> Dict[str, Any]:
        """Serialize release for transport."""
        return {
            "agent_id": self.share.agent_id,
            "x": str(self.share.x),
            "y": str(self.share.y),
            "salt_b64": base64.b64encode(self.salt).decode("ascii"),
            "epoch": self.epoch,
            "refresh_gen": self.refresh_gen,
            "custodian_signature_b64": base64.b64encode(self.custodian_signature).decode("ascii"),
            "custodian_verify_pk_b64": base64.b64encode(self.custodian_verify_pk).decode("ascii"),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> CustodianRelease:
        """Deserialize release dictionary."""
        return cls(
            share=AgentShare(
                agent_id=str(data["agent_id"]),
                x=int(data["x"]),
                y=int(data["y"]),
            ),
            salt=base64.b64decode(data["salt_b64"]),
            epoch=int(data["epoch"]),
            refresh_gen=int(data["refresh_gen"]),
            custodian_signature=base64.b64decode(data.get("custodian_signature_b64", "")),
            custodian_verify_pk=base64.b64decode(data.get("custodian_verify_pk_b64", "")),
        )


@dataclass(frozen=True)
class RevealRequest:
    """Metadata passed to the reveal() approval hook."""

    epoch: int
    refresh_gen: int
    record_name: str
    writer_id: str
    submitted_custodians: Tuple[str, ...]
    approval_context: Dict[str, Any] = field(default_factory=dict)


def _best_effort_clear_bytearray(buf: bytearray) -> None:
    """Best-effort overwrite of temporary mutable bytearray bytes.

    LIMITATION: Python's immutable `bytes` objects (`K`, `sk`, `dek`, `ss`) and
    C-extension crypto heap allocations cannot reliably be wiped by Python code.
    """
    for idx in range(len(buf)):
        buf[idx] = 0


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{secrets.token_hex(6)}")
    tmp.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _canonical_json_bytes(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _compute_share_commitment(
    epoch: int,
    refresh_gen: int,
    share: AgentShare,
    salt: bytes,
) -> str:
    """Compute SHA3-256 salted commitment over a Shamir share (quantum-safe binding)."""
    if len(salt) != 32:
        raise ShareVerificationError(
            f"Invalid commitment salt length for {share.agent_id}: expected 32, got {len(salt)}",
            culprits=[share.agent_id],
        )
    if share.x <= 0:
        raise ShareVerificationError(
            f"Invalid non-positive x-coordinate for {share.agent_id}",
            culprits=[share.agent_id],
        )
    if not (0 <= share.y < PRIME):
        raise ShareVerificationError(
            f"Share y-coordinate out of GF(2^521 - 1) range for {share.agent_id}",
            culprits=[share.agent_id],
        )
    aid_bytes = share.agent_id.encode("utf-8")
    y_bytes = share.y.to_bytes(66, "big")
    digest = hashlib.sha3_256(
        b"Abir-Guard-PQ-Share-Commit-v1|"
        + epoch.to_bytes(8, "big")
        + refresh_gen.to_bytes(8, "big")
        + len(aid_bytes).to_bytes(4, "big")
        + aid_bytes
        + share.x.to_bytes(8, "big")
        + y_bytes
        + salt
    ).digest()
    return digest.hex()


def _serialize_sealed_share(share: AgentShare, salt: bytes, epoch: int, refresh_gen: int) -> bytes:
    payload = {
        "v": 1,
        "id": share.agent_id,
        "x": str(share.x),
        "y": str(share.y),
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "epoch": epoch,
        "refresh_gen": refresh_gen,
    }
    return _canonical_json_bytes(payload)


def _deserialize_sealed_share(raw: bytes) -> Tuple[AgentShare, bytes, int, int]:
    data = json.loads(raw.decode("utf-8"))
    share = AgentShare(
        agent_id=str(data["id"]),
        x=int(data["x"]),
        y=int(data["y"]),
    )
    salt = base64.b64decode(data["salt_b64"])
    return share, salt, int(data["epoch"]), int(data["refresh_gen"])


def _derive_dek(shared_secret: bytes, epoch: int, kem_level: int, aad: bytes) -> bytes:
    return cast(
        bytes,
        HKDF(
            algorithm=hashes.SHA384(),
            length=32,
            salt=b"Abir-Guard-Resilient-DEK-v1",
            info=(
                b"epoch="
                + epoch.to_bytes(8, "big")
                + b"|kem="
                + kem_level.to_bytes(4, "big")
                + b"|aad_sha3="
                + hashlib.sha3_256(aad).digest()
            ),
        ).derive(shared_secret),
    )


class Custodian(ABC):
    """Pluggable independent custodian holding at most one share per active epoch."""

    is_process_isolated: bool = False
    custody_mode: str = "development_in_process"

    def __init__(self, cid: str) -> None:
        self.cid = validate_key_id(cid)

    @abstractmethod
    def seal_share(self, share: AgentShare, salt: bytes, epoch: int, refresh_gen: int) -> Any:
        """Seal share and salt under custodian-controlled storage."""

    @abstractmethod
    def release(self, epoch: int) -> CustodianRelease:
        """Authorize and unseal the stored share for the requested epoch."""

    @abstractmethod
    def prepare_refresh(
        self,
        epoch: int,
        old_refresh_gen: int,
        new_refresh_gen: int,
        delta_y: int,
        new_salt: bytes,
    ) -> str:
        """Stage refreshed share y' = (y + delta_y) mod PRIME without deleting old generation."""

    @abstractmethod
    def commit_refresh(self, epoch: int, new_refresh_gen: int) -> None:
        """Atomically promote prepared new_refresh_gen share and retire old generation."""

    @abstractmethod
    def rollback_refresh(self, epoch: int, new_refresh_gen: int) -> None:
        """Abort and remove staged new_refresh_gen share, keeping old generation intact."""

    def apply_refresh_delta(
        self,
        epoch: int,
        old_refresh_gen: int,
        new_refresh_gen: int,
        delta_y: int,
        new_salt: bytes,
    ) -> str:
        """Single-step helper running prepare_refresh + commit_refresh."""
        commit_hex = self.prepare_refresh(
            epoch, old_refresh_gen, new_refresh_gen, delta_y, new_salt
        )
        self.commit_refresh(epoch, new_refresh_gen)
        return commit_hex

    @abstractmethod
    def destroy_epoch(self, epoch: int) -> None:
        """Securely destroy custodian share material and verify revocation."""

    @abstractmethod
    def get_sealed_handle(self, epoch: int) -> Any:
        """Return opaque at-rest sealed object for backup/audit inspection."""


class LocalVaultCustodian(Custodian):
    """In-process development/testing custodian backed by an isolated Hybrid Vault.

    SECURITY CLASSIFICATION: DEVELOPMENT / TESTING ONLY.
    Multiple LocalVaultCustodian instances live in the same OS process and heap,
    so a host or process compromise exposes all local custodians simultaneously.
    """

    is_process_isolated: bool = False
    custody_mode: str = "development_in_process"

    def __init__(
        self,
        cid: str,
        vault: Optional[Vault] = None,
        sig_algorithm: str = "ML-DSA-87",
    ) -> None:
        super().__init__(cid)
        self._vault = vault or Vault(use_pq=True, require_pq=True)
        self._signer = PqcSigner(sig_algorithm)
        self._cust_pk, self._cust_sk = self._signer.generate_keypair()
        # (active_gen, ciphertext) per epoch
        self._sealed_by_epoch: Dict[int, Tuple[int, Ciphertext]] = {}
        # Staged two-phase refresh entries keyed by (epoch, new_refresh_gen):
        # (staged_ct, commitment_hex, delta_y, new_salt)
        self._staged_by_epoch: Dict[Tuple[int, int], Tuple[Ciphertext, str, int, bytes]] = {}
        self._retired_slots_by_epoch: Dict[int, List[str]] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _slot_key(epoch: int, refresh_gen: int) -> str:
        return f"epoch_{epoch}_gen_{refresh_gen}_share"

    def _revoke_and_verify(self, slot: str) -> None:
        """Revoke slot key with a valid RevocationReason and verify complete removal."""
        if (
            slot in self._vault.secret_keys
            or slot in self._vault._key_versions
            or slot in self._vault._kem_secret_versions
        ):
            self._vault.revoke_key(slot, reason="retired", revoked_by=f"custodian:{self.cid}")
        if (
            slot in self._vault.secret_keys
            or slot in self._vault._key_versions
            or slot in self._vault._kem_secret_versions
        ):
            raise EpochDestructionError(
                f"Custodian {self.cid} failed key removal verification for {slot}",
                failed_custodians={self.cid: f"key material still present for {slot}"},
            )
        if not self._vault._crl.is_revoked(slot):
            raise EpochDestructionError(
                f"Custodian {self.cid} CRL revocation check failed for {slot}",
                failed_custodians={self.cid: f"CRL entry missing for {slot}"},
            )

    def seal_share(
        self, share: AgentShare, salt: bytes, epoch: int, refresh_gen: int
    ) -> Ciphertext:
        if share.agent_id != self.cid:
            raise ValueError(f"Custodian {self.cid} refused share meant for {share.agent_id}")
        with self._lock:
            slot = self._slot_key(epoch, refresh_gen)
            raw = _serialize_sealed_share(share, salt, epoch, refresh_gen)
            ct = self._vault.store(slot, raw)
            prev = self._sealed_by_epoch.get(epoch)
            if prev is not None and prev[0] != refresh_gen:
                self._retired_slots_by_epoch.setdefault(epoch, []).append(
                    self._slot_key(epoch, prev[0])
                )
            self._sealed_by_epoch[epoch] = (refresh_gen, ct)
            return ct

    def release(self, epoch: int) -> CustodianRelease:
        with self._lock:
            entry = self._sealed_by_epoch.get(epoch)
            if entry is None:
                raise EpochError(f"Custodian {self.cid} holds no share for epoch {epoch}")
            active_gen, ct = entry
            raw = self._vault.retrieve(self._slot_key(epoch, active_gen), ct)
            share, salt, stored_epoch, refresh_gen = _deserialize_sealed_share(raw)
            if stored_epoch != epoch or refresh_gen != active_gen:
                raise EpochError(f"Custodian {self.cid} epoch/generation mismatch")
            commit_hex = _compute_share_commitment(stored_epoch, refresh_gen, share, salt)
            sig = self._signer.sign(commit_hex.encode("ascii"), self._cust_sk)
            return CustodianRelease(
                share=share,
                salt=salt,
                epoch=stored_epoch,
                refresh_gen=refresh_gen,
                custodian_signature=sig,
                custodian_verify_pk=self._cust_pk,
            )

    def prepare_refresh(
        self,
        epoch: int,
        old_refresh_gen: int,
        new_refresh_gen: int,
        delta_y: int,
        new_salt: bytes,
    ) -> str:
        with self._lock:
            staged_key = (epoch, new_refresh_gen)
            if staged_key in self._staged_by_epoch:
                _sct, staged_commit, staged_delta, staged_salt = self._staged_by_epoch[staged_key]
                if staged_delta == delta_y and hmac.compare_digest(staged_salt, new_salt):
                    return staged_commit
                raise ShareVerificationError(
                    f"Conflicting staged refresh parameters on custodian {self.cid}",
                    culprits=[self.cid],
                )

            entry = self._sealed_by_epoch.get(epoch)
            if entry is None:
                raise EpochError(f"Custodian {self.cid} holds no share for epoch {epoch}")
            active_gen, ct = entry
            if active_gen != old_refresh_gen:
                raise ShareVerificationError(
                    f"Refresh generation mismatch on custodian {self.cid}",
                    culprits=[self.cid],
                )
            raw = self._vault.retrieve(self._slot_key(epoch, active_gen), ct)
            share, _old_salt, stored_epoch, stored_gen = _deserialize_sealed_share(raw)
            if stored_epoch != epoch or stored_gen != old_refresh_gen:
                raise ShareVerificationError(
                    f"Stored generation mismatch on custodian {self.cid}",
                    culprits=[self.cid],
                )
            refreshed = AgentShare(
                agent_id=share.agent_id,
                x=share.x,
                y=(share.y + delta_y) % PRIME,
            )
            commit_hex = _compute_share_commitment(epoch, new_refresh_gen, refreshed, new_salt)
            new_slot = self._slot_key(epoch, new_refresh_gen)
            staged_ct = self._vault.store(
                new_slot, _serialize_sealed_share(refreshed, new_salt, epoch, new_refresh_gen)
            )
            self._staged_by_epoch[staged_key] = (staged_ct, commit_hex, delta_y, new_salt)
            return commit_hex

    def commit_refresh(self, epoch: int, new_refresh_gen: int) -> None:
        with self._lock:
            staged_key = (epoch, new_refresh_gen)
            staged = self._staged_by_epoch.get(staged_key)
            if staged is None:
                active = self._sealed_by_epoch.get(epoch)
                if active is not None and active[0] == new_refresh_gen:
                    return  # Idempotent retry of already-committed generation
                raise ShareRefreshError(
                    f"Custodian {self.cid} has no prepared refresh gen {new_refresh_gen} "
                    f"for epoch {epoch}",
                    stage="commit",
                    failed_custodians={self.cid: "missing prepared stage"},
                )

            staged_ct, _commit_hex, _delta, _salt = staged
            prev = self._sealed_by_epoch.get(epoch)
            self._sealed_by_epoch[epoch] = (new_refresh_gen, staged_ct)
            self._staged_by_epoch.pop(staged_key, None)
            if prev is not None and prev[0] != new_refresh_gen:
                old_slot = self._slot_key(epoch, prev[0])
                if old_slot in self._vault.secret_keys:
                    self._vault.revoke_key(old_slot, reason="rotated", revoked_by=self.cid)

    def rollback_refresh(self, epoch: int, new_refresh_gen: int) -> None:
        with self._lock:
            staged_key = (epoch, new_refresh_gen)
            if staged_key not in self._staged_by_epoch:
                return  # Idempotent no-op if not staged
            self._staged_by_epoch.pop(staged_key, None)
            staged_slot = self._slot_key(epoch, new_refresh_gen)
            # Remove uncommitted staged key material without adding to permanent CRL
            # so a retried refresh_shares() can re-stage new_refresh_gen cleanly.
            if (
                staged_slot in self._vault.secret_keys
                or staged_slot in self._vault._key_versions
                or staged_slot in self._vault._kem_secret_versions
            ):
                self._vault.remove_keypair(staged_slot)

    def destroy_epoch(self, epoch: int) -> None:
        with self._lock:
            slots_to_destroy: List[str] = []
            entry = self._sealed_by_epoch.get(epoch)
            if entry is not None:
                slots_to_destroy.append(self._slot_key(epoch, entry[0]))
            for ep, gen in list(self._staged_by_epoch.keys()):
                if ep == epoch:
                    slots_to_destroy.append(self._slot_key(epoch, gen))
            slots_to_destroy.extend(self._retired_slots_by_epoch.get(epoch, []))

            # Also scan Vault for any versioned slot of this epoch (excluding already-revoked slots)
            prefix = f"epoch_{epoch}_"
            for k in list(self._vault.secret_keys.keys()):
                if k.startswith(prefix) and k not in slots_to_destroy:
                    slots_to_destroy.append(k)

            for slot in slots_to_destroy:
                self._revoke_and_verify(slot)

            # Remove active/staged references only after verified revocation + removal
            self._sealed_by_epoch.pop(epoch, None)
            for key in [k for k in self._staged_by_epoch if k[0] == epoch]:
                self._staged_by_epoch.pop(key, None)
            self._retired_slots_by_epoch.pop(epoch, None)

    def get_sealed_handle(self, epoch: int) -> Ciphertext:
        with self._lock:
            entry = self._sealed_by_epoch.get(epoch)
            if entry is None:
                raise EpochError(f"Custodian {self.cid} holds no sealed blob for epoch {epoch}")
            return entry[1]


class RemoteServiceCustodian(Custodian):
    """Adapter for remote custodian RPC/HTTP/KMS/HSM services.

    Supports both two-phase staging hooks (`transport_prepare`/`transport_commit`/
    `transport_rollback`) and single-endpoint (`transport_seal`/`transport_release`/
    `transport_destroy`) backends using isolated staging slot keys.
    """

    is_process_isolated: bool = True
    custody_mode: str = "remote_isolated"

    def __init__(
        self,
        cid: str,
        transport_seal: Callable[[str, int, str], Any],
        transport_release: Callable[[str, int], Dict[str, Any]],
        transport_destroy: Optional[Callable[[str, int], None]] = None,
        transport_prepare: Optional[Callable[[str, int, int, str], Any]] = None,
        transport_commit: Optional[Callable[[str, int, int], None]] = None,
        transport_rollback: Optional[Callable[[str, int, int], None]] = None,
    ) -> None:
        super().__init__(cid)
        self._transport_seal = transport_seal
        self._transport_release = transport_release
        self._transport_destroy = transport_destroy
        self._transport_prepare = transport_prepare
        self._transport_commit = transport_commit
        self._transport_rollback = transport_rollback
        self._handles: Dict[int, Any] = {}
        self._staged: Dict[Tuple[int, int], Tuple[str, str, int, bytes]] = {}
        self._committed_gens: Dict[int, int] = {}

    @staticmethod
    def _fallback_staging_slot(epoch: int, new_gen: int) -> int:
        if new_gen >= 1_000_000_000 or new_gen < 0 or epoch < 0:
            raise ValueError("epoch and new_gen must satisfy epoch >= 0 and 0 <= new_gen < 1e9")
        return epoch * 1_000_000_000 + new_gen

    def seal_share(self, share: AgentShare, salt: bytes, epoch: int, refresh_gen: int) -> Any:
        raw = _serialize_sealed_share(share, salt, epoch, refresh_gen)
        handle = self._transport_seal(self.cid, epoch, base64.b64encode(raw).decode("ascii"))
        self._handles[epoch] = handle
        self._committed_gens[epoch] = refresh_gen
        return handle

    def release(self, epoch: int) -> CustodianRelease:
        resp = self._transport_release(self.cid, epoch)
        raw = base64.b64decode(resp["payload_b64"])
        share, salt, stored_epoch, refresh_gen = _deserialize_sealed_share(raw)
        if stored_epoch != epoch or share.agent_id != self.cid:
            raise EpochError(f"Remote custodian {self.cid} returned mismatched share metadata")
        return CustodianRelease(share=share, salt=salt, epoch=stored_epoch, refresh_gen=refresh_gen)

    def prepare_refresh(
        self,
        epoch: int,
        old_refresh_gen: int,
        new_refresh_gen: int,
        delta_y: int,
        new_salt: bytes,
    ) -> str:
        staged_key = (epoch, new_refresh_gen)
        if staged_key in self._staged:
            _b64, cached_commit, cached_delta, cached_salt = self._staged[staged_key]
            if cached_delta == delta_y and hmac.compare_digest(cached_salt, new_salt):
                return cached_commit
            raise ShareVerificationError(
                f"Conflicting remote staged refresh on {self.cid}", culprits=[self.cid]
            )

        rel = self.release(epoch)
        if rel.refresh_gen != old_refresh_gen:
            raise ShareVerificationError(
                f"Remote custodian {self.cid} stale refresh generation",
                culprits=[self.cid],
            )
        refreshed = AgentShare(
            agent_id=rel.share.agent_id,
            x=rel.share.x,
            y=(rel.share.y + delta_y) % PRIME,
        )
        commit_hex = _compute_share_commitment(epoch, new_refresh_gen, refreshed, new_salt)
        payload_b64 = base64.b64encode(
            _serialize_sealed_share(refreshed, new_salt, epoch, new_refresh_gen)
        ).decode("ascii")

        if self._transport_prepare is not None:
            self._transport_prepare(self.cid, epoch, new_refresh_gen, payload_b64)
        else:
            self._transport_seal(
                self.cid, self._fallback_staging_slot(epoch, new_refresh_gen), payload_b64
            )
        self._staged[staged_key] = (payload_b64, commit_hex, delta_y, new_salt)
        return commit_hex

    def commit_refresh(self, epoch: int, new_refresh_gen: int) -> None:
        staged_key = (epoch, new_refresh_gen)
        staged = self._staged.get(staged_key)
        if staged is None:
            if self._committed_gens.get(epoch) == new_refresh_gen:
                return
            try:
                rel = self.release(epoch)
                if rel.refresh_gen == new_refresh_gen:
                    self._committed_gens[epoch] = new_refresh_gen
                    return
            except Exception:
                pass
            # After coordinator restart, promote remotely-persisted staged payload idempotently
            if self._transport_commit is not None:
                self._transport_commit(self.cid, epoch, new_refresh_gen)
                self._committed_gens[epoch] = new_refresh_gen
                return
            try:
                staged_resp = self._transport_release(
                    self.cid, self._fallback_staging_slot(epoch, new_refresh_gen)
                )
                staged_payload = staged_resp["payload_b64"]
                self._handles[epoch] = self._transport_seal(self.cid, epoch, staged_payload)
                if self._transport_destroy is not None:
                    self._transport_destroy(
                        self.cid, self._fallback_staging_slot(epoch, new_refresh_gen)
                    )
                self._committed_gens[epoch] = new_refresh_gen
                return
            except Exception as exc:
                raise ShareRefreshError(
                    f"Remote custodian {self.cid} missing prepared gen {new_refresh_gen}: {exc}",
                    stage="commit",
                    failed_custodians={self.cid: "missing prepared stage"},
                ) from exc

        payload_b64, _commit_hex, _delta, _salt = staged
        if self._transport_commit is not None:
            self._transport_commit(self.cid, epoch, new_refresh_gen)
        else:
            self._handles[epoch] = self._transport_seal(self.cid, epoch, payload_b64)
            if self._transport_destroy is not None:
                self._transport_destroy(
                    self.cid, self._fallback_staging_slot(epoch, new_refresh_gen)
                )
        self._committed_gens[epoch] = new_refresh_gen
        self._staged.pop(staged_key, None)

    def rollback_refresh(self, epoch: int, new_refresh_gen: int) -> None:
        staged_key = (epoch, new_refresh_gen)
        had_stage = staged_key in self._staged
        self._staged.pop(staged_key, None)
        if self._transport_rollback is not None:
            self._transport_rollback(self.cid, epoch, new_refresh_gen)
        elif self._transport_destroy is not None:
            # Always attempt cleanup of fallback staging slot (even after coordinator restart when
            # in-memory `_staged` is empty); ignore missing-slot errors only if not locally staged.
            try:
                self._transport_destroy(
                    self.cid, self._fallback_staging_slot(epoch, new_refresh_gen)
                )
            except Exception:
                if had_stage:
                    raise

    def destroy_epoch(self, epoch: int) -> None:
        if self._transport_destroy is not None:
            self._transport_destroy(self.cid, epoch)
            for ep, gen in [k for k in self._staged if k[0] == epoch]:
                self._transport_destroy(self.cid, self._fallback_staging_slot(ep, gen))
        self._handles.pop(epoch, None)
        self._committed_gens.pop(epoch, None)
        for key in [k for k in self._staged if k[0] == epoch]:
            self._staged.pop(key, None)

    def get_sealed_handle(self, epoch: int) -> Any:
        if epoch not in self._handles:
            raise EpochError(f"Remote custodian {self.cid} has no handle for epoch {epoch}")
        return self._handles[epoch]


@dataclass
class _EpochState:
    epoch: int
    kem_level: int
    public_key: bytes
    sealed_nonce: bytes
    sealed_sk_ct: bytes
    sealed_sk_aad: bytes
    refresh_gen: int
    custodian_ids: Tuple[str, ...]
    commitments: Dict[str, str]
    commitments_sig: bytes
    destroyed: bool = False


@dataclass
class _PendingRefreshTx:
    epoch: int
    old_gen: int
    new_gen: int
    new_commitments: Dict[str, str]
    new_commitments_sig: bytes
    state: str  # "PREPARED" | "COMMITTING"
    committed_cids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "epoch": self.epoch,
            "old_gen": self.old_gen,
            "new_gen": self.new_gen,
            "new_commitments": dict(self.new_commitments),
            "new_commitments_sig_b64": base64.b64encode(self.new_commitments_sig).decode("ascii"),
            "state": self.state,
            "committed_cids": list(self.committed_cids),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> _PendingRefreshTx:
        return cls(
            epoch=int(data["epoch"]),
            old_gen=int(data["old_gen"]),
            new_gen=int(data["new_gen"]),
            new_commitments=dict(data["new_commitments"]),
            new_commitments_sig=base64.b64decode(data["new_commitments_sig_b64"]),
            state=str(data["state"]),
            committed_cids=list(data.get("committed_cids", [])),
        )


class ResilientVault:
    """Compromise-resilient threshold hybrid vault combining:
    - HybridKem (ML-KEM-1024 or ML-KEM-768 + X25519) for confidentiality,
    - AES-256-GCM wrapping of the epoch KEM secret key under an ephemeral 256-bit K,
    - MultiAgentKeySharing t-of-n Shamir split of K over GF(2^521 - 1),
    - ML-DSA-87 signed SHA3-256 salted share commitments (PQ VSS),
    - Staged prepare/commit/rollback proactive refresh (`refresh_shares`),
    - Verified custodian key revocation (`destroy_epoch`),
    - Production fault-domain gate (`production_mode=True` rejects in-process local custodians),
    - ML-DSA authenticated records (writes cannot be forged with public_key alone),
    - Strict-mode default-deny reveal approval hook, rate limiter, and audit log.
    """

    def __init__(
        self,
        n: int = 5,
        t: int = 3,
        kem_level: int = 1024,
        sig_algorithm: str = "ML-DSA-87",
        custodian_factory: Optional[Callable[[str], Custodian]] = None,
        approval_hook: Optional[Callable[[RevealRequest], bool]] = None,
        strict_mode: bool = True,
        production_mode: Optional[bool] = None,
        max_reveals_per_minute: int = 60,
        state_path: Optional[Path | str] = None,
        audit_logger: Optional[AuditLogger] = None,
        _skip_initial_epoch: bool = False,
    ) -> None:
        if not isinstance(n, int) or not isinstance(t, int) or t < 2 or n < t:
            raise ValueError(f"Require integer n >= t >= 2; got n={n}, t={t}")
        if kem_level not in {768, 1024}:
            raise ValueError(
                f"Supported hybrid KEM levels for ResilientVault: 768, 1024; got {kem_level}"
            )
        if max_reveals_per_minute < 1:
            raise ValueError("max_reveals_per_minute must be >= 1")

        env_prod = os.environ.get("ABIR_GUARD_ENV", "").strip().lower() == "production"
        self.production_mode = env_prod if production_mode is None else bool(production_mode)
        self.n = n
        self.t = t
        self.kem_level = kem_level
        self.sig_algorithm = sig_algorithm
        self.strict_mode = strict_mode
        self._approval_hook = approval_hook
        self._max_reveals_per_minute = max_reveals_per_minute
        self._reveal_timestamps: Deque[float] = deque()
        self._custodian_factory = custodian_factory or (
            lambda cid: LocalVaultCustodian(cid, sig_algorithm=sig_algorithm)
        )
        self._state_path = Path(state_path) if state_path is not None else None
        self.audit = audit_logger or AuditLogger()
        self._lock = threading.RLock()

        # Fail closed if pqcrypto is missing
        self.kem = HybridKem(require_pq=True, level=kem_level)
        self._signer = PqcSigner(sig_algorithm)
        self._coord_pk, self._coord_sk = self._signer.generate_keypair()
        self._writer_pks: Dict[str, bytes] = {}
        self._default_writer_id = "primary-writer"
        writer_pk, writer_sk = self._signer.generate_keypair()
        self._writer_pks[self._default_writer_id] = writer_pk
        self._default_writer_sk = writer_sk

        self._epoch_counter = 0
        self._epochs: Dict[int, _EpochState] = {}
        self._pending_refresh: Optional[_PendingRefreshTx] = None
        self.custodians: Dict[str, Custodian] = {}
        self._init_custodians()

        in_process = [c.cid for c in self.custodians.values() if not c.is_process_isolated]
        if in_process:
            self.custody_classification = "DEVELOPMENT_IN_PROCESS"
            if self.production_mode:
                raise ProductionIsolationError(
                    "Production gate blocked initialization: custodian(s) "
                    f"{in_process} run in-process without host/account isolation. "
                    "Configure RemoteServiceCustodian / hardware-backed custodians."
                )
            global _DEV_CUSTODY_WARNED
            if not _DEV_CUSTODY_WARNED:
                _DEV_CUSTODY_WARNED = True
                warnings.warn(
                    "ResilientVault using LocalVaultCustodian (DEVELOPMENT / TESTING ONLY): "
                    "custodians share one process address space; deploy independent remote or "
                    "hardware-backed custodians with production_mode=True for production.",
                    UserWarning,
                    stacklevel=2,
                )
            self.audit.log(
                "custody_mode",
                ",".join(in_process),
                True,
                "DEVELOPMENT_IN_PROCESS: single-process custodians share fault domain",
            )
        else:
            self.custody_classification = "REMOTE_ISOLATED"

        if not _skip_initial_epoch:
            self.rotate(destroy_previous=False)

    def _init_custodians(self) -> None:
        ids = [f"custodian-{i}" for i in range(1, self.n + 1)]
        created: Dict[str, Custodian] = {}
        for cid in ids:
            cust = self._custodian_factory(cid)
            if cust.cid in created:
                raise ValueError(f"Duplicate custodian id {cust.cid}")
            created[cust.cid] = cust
        self.custodians = created

    def export_coordinator_state(self) -> Dict[str, Any]:
        """Serialize coordinator public metadata, wrapped epoch SKs, and pending refresh tx.

        Does NOT contain raw master keys `K` or custodian shares. Includes coordinator
        and writer signing keys ONLY if callers need same-identity restart recovery of
        verification/commitments; external KMS signing is recommended for production.
        """
        with self._lock:
            return {
                "v": 1,
                "n": self.n,
                "t": self.t,
                "kem_level": self.kem_level,
                "sig_algorithm": self.sig_algorithm,
                "epoch_counter": self._epoch_counter,
                "coord_pk_b64": base64.b64encode(self._coord_pk).decode("ascii"),
                "coord_sk_b64": base64.b64encode(self._coord_sk).decode("ascii"),
                "writer_pks": {
                    k: base64.b64encode(v).decode("ascii") for k, v in self._writer_pks.items()
                },
                "default_writer_sk_b64": base64.b64encode(self._default_writer_sk).decode("ascii"),
                "epochs": {
                    str(ep_id): {
                        "epoch": ep.epoch,
                        "kem_level": ep.kem_level,
                        "public_key_b64": base64.b64encode(ep.public_key).decode("ascii"),
                        "sealed_nonce_b64": base64.b64encode(ep.sealed_nonce).decode("ascii"),
                        "sealed_sk_ct_b64": base64.b64encode(ep.sealed_sk_ct).decode("ascii"),
                        "sealed_sk_aad_b64": base64.b64encode(ep.sealed_sk_aad).decode("ascii"),
                        "refresh_gen": ep.refresh_gen,
                        "custodian_ids": list(ep.custodian_ids),
                        "commitments": dict(ep.commitments),
                        "commitments_sig_b64": base64.b64encode(ep.commitments_sig).decode("ascii"),
                        "destroyed": ep.destroyed,
                    }
                    for ep_id, ep in self._epochs.items()
                },
                "pending_refresh": (
                    None if self._pending_refresh is None else self._pending_refresh.to_dict()
                ),
            }

    def _persist_state(self) -> None:
        if self._state_path is not None:
            _atomic_write_json(self._state_path, self.export_coordinator_state())

    @classmethod
    def from_coordinator_state(
        cls,
        state_or_path: Dict[str, Any] | Path | str,
        custodian_factory: Callable[[str], Custodian],
        approval_hook: Optional[Callable[[RevealRequest], bool]] = None,
        strict_mode: bool = True,
        production_mode: Optional[bool] = None,
        state_path: Optional[Path | str] = None,
    ) -> ResilientVault:
        """Reconstruct a coordinator after process restart against durable custodians."""
        if isinstance(state_or_path, (str, Path)):
            p = Path(state_or_path)
            data = json.loads(p.read_text(encoding="utf-8"))
            resolved_path: Optional[Path] = p if state_path is None else Path(state_path)
        else:
            data = state_or_path
            resolved_path = Path(state_path) if state_path is not None else None

        rv = cls(
            n=int(data["n"]),
            t=int(data["t"]),
            kem_level=int(data["kem_level"]),
            sig_algorithm=str(data["sig_algorithm"]),
            custodian_factory=custodian_factory,
            approval_hook=approval_hook,
            strict_mode=strict_mode,
            production_mode=production_mode,
            state_path=resolved_path,
            _skip_initial_epoch=True,
        )
        rv._epoch_counter = int(data["epoch_counter"])
        rv._coord_pk = base64.b64decode(data["coord_pk_b64"])
        rv._coord_sk = base64.b64decode(data["coord_sk_b64"])
        rv._writer_pks = {k: base64.b64decode(v) for k, v in data["writer_pks"].items()}
        rv._default_writer_sk = base64.b64decode(data["default_writer_sk_b64"])
        rv._epochs = {}
        for ep_str, ep_d in data["epochs"].items():
            rv._epochs[int(ep_str)] = _EpochState(
                epoch=int(ep_d["epoch"]),
                kem_level=int(ep_d["kem_level"]),
                public_key=base64.b64decode(ep_d["public_key_b64"]),
                sealed_nonce=base64.b64decode(ep_d["sealed_nonce_b64"]),
                sealed_sk_ct=base64.b64decode(ep_d["sealed_sk_ct_b64"]),
                sealed_sk_aad=base64.b64decode(ep_d["sealed_sk_aad_b64"]),
                refresh_gen=int(ep_d["refresh_gen"]),
                custodian_ids=tuple(ep_d["custodian_ids"]),
                commitments=dict(ep_d["commitments"]),
                commitments_sig=base64.b64decode(ep_d["commitments_sig_b64"]),
                destroyed=bool(ep_d.get("destroyed", False)),
            )
        raw_tx = data.get("pending_refresh")
        rv._pending_refresh = None if raw_tx is None else _PendingRefreshTx.from_dict(raw_tx)
        return rv

    @property
    def current_epoch(self) -> int:
        return self._epoch_counter

    @property
    def public_key(self) -> bytes:
        return self._get_active_epoch().public_key

    @property
    def coordinator_public_key(self) -> bytes:
        return self._coord_pk

    @property
    def writer_public_key(self) -> bytes:
        return self._writer_pks[self._default_writer_id]

    @property
    def refresh_generation(self) -> int:
        return self._get_active_epoch().refresh_gen

    def get_sealed_sk_handle(self, epoch: Optional[int] = None) -> Tuple[bytes, bytes, bytes]:
        """Return (nonce, ciphertext, aad) of the AES-256-GCM wrapped epoch secret key."""
        ep = self._get_epoch(self._epoch_counter if epoch is None else epoch)
        if ep.destroyed:
            raise EpochError(f"Epoch {ep.epoch} has been destroyed")
        return ep.sealed_nonce, ep.sealed_sk_ct, ep.sealed_sk_aad

    def register_writer(self, writer_id: str, public_key: bytes) -> None:
        """Authorize an additional ML-DSA writer public key for protect() records."""
        clean_id = validate_key_id(writer_id)
        if not public_key:
            raise ValueError("writer public_key cannot be empty")
        with self._lock:
            self._writer_pks[clean_id] = bytes(public_key)
            self._persist_state()
            self.audit.log("register_writer", clean_id, True, "authorized writer public key")

    def _get_epoch(self, epoch: int) -> _EpochState:
        ep = self._epochs.get(epoch)
        if ep is None:
            raise EpochError(f"Unknown epoch: {epoch}")
        return ep

    def _get_active_epoch(self) -> _EpochState:
        ep = self._get_epoch(self._epoch_counter)
        if ep.destroyed:
            raise EpochError(f"Active epoch {ep.epoch} is destroyed")
        return ep

    @staticmethod
    def _manifest_bytes(
        epoch: int, refresh_gen: int, t: int, n: int, commitments: Dict[str, str]
    ) -> bytes:
        return _canonical_json_bytes(
            {
                "commitments": commitments,
                "epoch": epoch,
                "n": n,
                "refresh_gen": refresh_gen,
                "t": t,
            }
        )

    def _sign_commitments(self, epoch: int, refresh_gen: int, commitments: Dict[str, str]) -> bytes:
        msg = self._manifest_bytes(epoch, refresh_gen, self.t, self.n, commitments)
        return self._signer.sign(msg, self._coord_sk)

    def _verify_commitments_manifest(self, ep: _EpochState) -> bool:
        msg = self._manifest_bytes(ep.epoch, ep.refresh_gen, self.t, self.n, ep.commitments)
        return self._signer.verify(msg, ep.commitments_sig, self._coord_pk)

    @staticmethod
    def _record_signing_transcript(
        *,
        v: int,
        epoch: int,
        kem_level: int,
        name: str,
        writer_id: str,
        writer_pk_sha3: str,
        kem_ct: bytes,
        nonce: bytes,
        ct: bytes,
    ) -> bytes:
        return _canonical_json_bytes(
            {
                "ct_sha3": hashlib.sha3_256(ct).hexdigest(),
                "epoch": epoch,
                "kem_ct_sha3": hashlib.sha3_256(kem_ct).hexdigest(),
                "kem_level": kem_level,
                "name": name,
                "nonce_sha3": hashlib.sha3_256(nonce).hexdigest(),
                "v": v,
                "writer_id": writer_id,
                "writer_pk_sha3": writer_pk_sha3,
            }
        )

    def rotate(self, destroy_previous: bool = False) -> int:
        """Create a brand-new epoch: fresh HybridKEM pair, fresh ephemeral 256-bit K,
        fresh Shamir shares, and ML-DSA-signed salted SHA3-256 commitments.
        """
        with self._lock:
            prev_epoch = self._epoch_counter
            new_epoch = prev_epoch + 1
            pk, sk = self.kem.keygen()
            k_buf = bytearray(secrets.token_bytes(32))
            sk_buf = bytearray(sk)
            try:
                k_bytes = bytes(k_buf)
                nonce = secrets.token_bytes(12)
                aad = (
                    b"Abir-Guard-SealedSK-v1|epoch="
                    + new_epoch.to_bytes(8, "big")
                    + b"|kem="
                    + self.kem_level.to_bytes(4, "big")
                    + b"|pk_sha3="
                    + hashlib.sha3_256(pk).digest()
                )
                sealed_sk_ct = AESGCM(k_bytes).encrypt(nonce, bytes(sk_buf), aad)

                cust_ids = tuple(self.custodians.keys())
                shares = MultiAgentKeySharing(QuorumPolicy(self.t, self.n)).split(k_bytes, cust_ids)
                refresh_gen = 1
                commitments: Dict[str, str] = {}
                for share in shares:
                    salt = secrets.token_bytes(32)
                    commitments[share.agent_id] = _compute_share_commitment(
                        new_epoch, refresh_gen, share, salt
                    )
                    self.custodians[share.agent_id].seal_share(share, salt, new_epoch, refresh_gen)
                commitments_sig = self._sign_commitments(new_epoch, refresh_gen, commitments)
                self._epochs[new_epoch] = _EpochState(
                    epoch=new_epoch,
                    kem_level=self.kem_level,
                    public_key=pk,
                    sealed_nonce=nonce,
                    sealed_sk_ct=sealed_sk_ct,
                    sealed_sk_aad=aad,
                    refresh_gen=refresh_gen,
                    custodian_ids=cust_ids,
                    commitments=commitments,
                    commitments_sig=commitments_sig,
                )
                self._epoch_counter = new_epoch
                self._persist_state()
                self.audit.log(
                    "rotate",
                    f"epoch_{new_epoch}",
                    True,
                    f"rotated from epoch={prev_epoch}; destroy_previous={destroy_previous}",
                )
            finally:
                _best_effort_clear_bytearray(k_buf)
                _best_effort_clear_bytearray(sk_buf)
                del sk

            if destroy_previous and prev_epoch > 0:
                self.destroy_epoch(prev_epoch)
            return new_epoch

    def destroy_epoch(self, epoch: int) -> None:
        """Destroy wrapped epoch SK blob and verify custodian revocation across every custodian.

        Never swallows revocation exceptions or reports success if any custodian fails.
        """
        with self._lock:
            ep = self._get_epoch(epoch)
            ep.sealed_sk_ct = b""
            ep.sealed_nonce = b""
            ep.sealed_sk_aad = b""
            ep.commitments = {}
            ep.commitments_sig = b""

            failures: Dict[str, str] = {}
            for cid, cust in self.custodians.items():
                try:
                    cust.destroy_epoch(epoch)
                except Exception as exc:
                    failures[cid] = f"{type(exc).__name__}: {exc}"

            if failures:
                ep.destroyed = True  # Coordinator blob already wiped; report destruction error!
                self._persist_state()
                self.audit.log(
                    "destroy_epoch_failed",
                    f"epoch_{epoch}",
                    False,
                    f"custodian failures: {failures}",
                )
                raise EpochDestructionError(
                    f"Failed to destroy epoch {epoch} on custodian(s): {sorted(failures)}",
                    failed_custodians=failures,
                )

            ep.destroyed = True
            self._persist_state()
            self.audit.log(
                "destroy_epoch",
                f"epoch_{epoch}",
                True,
                "epoch material wiped and custodian key revocation verified",
            )

    def _rollback_all_custodians(
        self, epoch: int, new_gen: int, cids: Sequence[str]
    ) -> Dict[str, str]:
        failures: Dict[str, str] = {}
        for cid in cids:
            try:
                self.custodians[cid].rollback_refresh(epoch, new_gen)
            except Exception as exc:
                failures[cid] = f"{type(exc).__name__}: {exc}"
        if failures:
            self.audit.log(
                "refresh_rollback_failed",
                f"epoch_{epoch}",
                False,
                f"rollback failures on gen {new_gen}: {failures}",
            )
        return failures

    def _execute_commit_phase(self, ep: _EpochState, tx: _PendingRefreshTx) -> int:
        tx.state = "COMMITTING"
        self._persist_state()
        commit_failures: Dict[str, str] = {}
        for cid in ep.custodian_ids:
            if cid in tx.committed_cids:
                continue
            try:
                self.custodians[cid].commit_refresh(tx.epoch, tx.new_gen)
                tx.committed_cids.append(cid)
                self._persist_state()
            except Exception as exc:
                commit_failures[cid] = f"{type(exc).__name__}: {exc}"

        if commit_failures:
            self.audit.log(
                "refresh_commit_incomplete",
                f"epoch_{tx.epoch}",
                False,
                f"committed={len(tx.committed_cids)}/{self.n} failures={commit_failures}",
            )
            raise ShareRefreshError(
                f"Staged refresh commit incomplete on custodian(s) {sorted(commit_failures)}; "
                "call resume_pending_refresh() to recover.",
                stage="commit",
                failed_custodians=commit_failures,
                recoverable=True,
            )

        ep.refresh_gen = tx.new_gen
        ep.commitments = dict(tx.new_commitments)
        ep.commitments_sig = tx.new_commitments_sig
        self._pending_refresh = None
        self._persist_state()
        self.audit.log(
            "refresh_shares",
            f"epoch_{tx.epoch}",
            True,
            f"proactive staged refresh {tx.old_gen}->{tx.new_gen}",
        )
        return tx.new_gen

    def resume_pending_refresh(self) -> Optional[int]:
        """Recover an interrupted two-phase refresh after partial commit or process restart."""
        with self._lock:
            tx = self._pending_refresh
            if tx is None:
                return None
            ep = self._get_epoch(tx.epoch)
            if ep.destroyed:
                self._pending_refresh = None
                self._persist_state()
                raise EpochError(f"Cannot resume refresh on destroyed epoch {tx.epoch}")

            if tx.state == "PREPARED" and not tx.committed_cids:
                self._rollback_all_custodians(tx.epoch, tx.new_gen, ep.custodian_ids)
                self._pending_refresh = None
                self._persist_state()
                self.audit.log(
                    "refresh_aborted_recovered",
                    f"epoch_{tx.epoch}",
                    True,
                    f"rolled back un-committed gen {tx.new_gen} back to {tx.old_gen}",
                )
                return None

            return self._execute_commit_phase(ep, tx)

    def refresh_shares(self, epoch: Optional[int] = None) -> int:
        """Two-phase prepare/commit proactive share refresh without changing K.

        Phase 1 (Prepare): stages refreshed shares (y + delta(x_i) mod PRIME, where
          delta(0) == 0) across all n custodians while keeping old_gen intact. If
          any custodian fails or times out, rolls back all staged shares cleanly so
          quorum at old_gen remains intact.
        Phase 2 (Commit): persists transaction state (`_pending_refresh`), commits all
          n custodians idempotently, and retires old_gen. Interrupted commits are
          recoverable via `resume_pending_refresh()` across retries/restarts.
        """
        with self._lock:
            if self._pending_refresh is not None:
                raise ShareRefreshError(
                    "Another refresh transaction is pending; call resume_pending_refresh() first.",
                    stage=self._pending_refresh.state.lower(),
                    recoverable=True,
                )

            target_epoch = self._epoch_counter if epoch is None else epoch
            ep = self._get_epoch(target_epoch)
            if ep.destroyed:
                raise EpochError(f"Cannot refresh destroyed epoch {target_epoch}")
            old_gen = ep.refresh_gen
            new_gen = old_gen + 1

            # Zero-constant polynomial: coeffs[0] == 0 so delta(0) == 0 => same K.
            coeffs = [0] + [secrets.randbelow(PRIME - 1) + 1 for _ in range(self.t - 1)]
            new_commitments: Dict[str, str] = {}
            prepared_cids: List[str] = []
            try:
                for idx, cid in enumerate(ep.custodian_ids, start=1):
                    delta_y = 0
                    for power, coeff in enumerate(coeffs):
                        if power == 0:
                            continue
                        delta_y = (delta_y + coeff * pow(idx, power, PRIME)) % PRIME
                    new_salt = secrets.token_bytes(32)
                    try:
                        new_commitments[cid] = self.custodians[cid].prepare_refresh(
                            target_epoch, old_gen, new_gen, delta_y, new_salt
                        )
                    except Exception as exc:
                        self._rollback_all_custodians(target_epoch, new_gen, prepared_cids)
                        self.audit.log(
                            "refresh_aborted",
                            f"epoch_{target_epoch}",
                            False,
                            f"prepare failed on {cid}: {exc}",
                        )
                        raise ShareRefreshError(
                            f"Prepare phase failed on custodian {cid}: {exc}",
                            stage="prepare",
                            failed_custodians={cid: f"{type(exc).__name__}: {exc}"},
                            recoverable=True,
                        ) from exc
                    prepared_cids.append(cid)
            finally:
                for i in range(len(coeffs)):
                    coeffs[i] = 0

            commitments_sig = self._sign_commitments(target_epoch, new_gen, new_commitments)
            tx = _PendingRefreshTx(
                epoch=target_epoch,
                old_gen=old_gen,
                new_gen=new_gen,
                new_commitments=new_commitments,
                new_commitments_sig=commitments_sig,
                state="PREPARED",
            )
            self._pending_refresh = tx
            self._persist_state()
            return self._execute_commit_phase(ep, tx)

    def protect(
        self,
        name: str,
        plaintext: bytes,
        writer_id: Optional[str] = None,
        writer_sk: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Encrypt `plaintext` to the active epoch's public HybridKEM key and sign
        the record with ML-DSA write authentication. No custodian quorum required.
        """
        if not name or len(name) > 256:
            raise ValueError("Record name must be 1..256 characters")
        if not isinstance(plaintext, (bytes, bytearray)) or len(plaintext) > _MAX_DATA_SIZE:
            raise ValueError(f"Plaintext must be bytes <= {_MAX_DATA_SIZE} bytes")

        with self._lock:
            ep = self._get_active_epoch()
            wid = self._default_writer_id if writer_id is None else validate_key_id(writer_id)
            if wid not in self._writer_pks:
                raise RecordAuthenticationError(f"Unauthorized writer_id: {wid}")
            signing_sk = (
                self._default_writer_sk if writer_id is None and writer_sk is None else writer_sk
            )
            if not signing_sk:
                raise RecordAuthenticationError(
                    "writer_sk is required to authenticate protected records"
                )
            writer_pk = self._writer_pks[wid]
            writer_pk_sha3 = hashlib.sha3_256(writer_pk).hexdigest()

            kem_ct, ss = self.kem.encapsulate(ep.public_key)
            nonce = secrets.token_bytes(12)
            aad = _canonical_json_bytes(
                {
                    "epoch": ep.epoch,
                    "kem_ct_sha3": hashlib.sha3_256(kem_ct).hexdigest(),
                    "kem_level": ep.kem_level,
                    "name": name,
                    "v": 1,
                    "writer_id": wid,
                    "writer_pk_sha3": writer_pk_sha3,
                }
            )
            dek = _derive_dek(ss, ep.epoch, ep.kem_level, aad)
            ct = AESGCM(dek).encrypt(nonce, bytes(plaintext), aad)
            transcript = self._record_signing_transcript(
                v=1,
                epoch=ep.epoch,
                kem_level=ep.kem_level,
                name=name,
                writer_id=wid,
                writer_pk_sha3=writer_pk_sha3,
                kem_ct=kem_ct,
                nonce=nonce,
                ct=ct,
            )
            sig = self._signer.sign(transcript, signing_sk)
            self.audit.log("protect", name, True, f"epoch={ep.epoch} writer={wid}")
            return {
                "v": 1,
                "epoch": ep.epoch,
                "kem_level": ep.kem_level,
                "name": name,
                "writer_id": wid,
                "writer_pk": writer_pk,
                "kem_ct": kem_ct,
                "nonce": nonce,
                "ct": ct,
                "signature": sig,
            }

    def _enforce_rate_limit(self) -> None:
        now = time.monotonic()
        cutoff = now - 60.0
        while self._reveal_timestamps and self._reveal_timestamps[0] < cutoff:
            self._reveal_timestamps.popleft()
        if len(self._reveal_timestamps) >= self._max_reveals_per_minute:
            raise RevealRateLimitError(
                f"reveal() rate limit exceeded ({self._max_reveals_per_minute}/min)"
            )
        self._reveal_timestamps.append(now)

    def _verify_record_signature(self, record: Dict[str, Any]) -> Tuple[_EpochState, str, bytes]:
        required = (
            "v",
            "epoch",
            "kem_level",
            "name",
            "writer_id",
            "kem_ct",
            "nonce",
            "ct",
            "signature",
        )
        for key in required:
            if key not in record:
                raise RecordAuthenticationError(f"Malformed record missing {key!r}")
        rec_v = record["v"]
        if isinstance(rec_v, bool) or not isinstance(rec_v, int) or rec_v != 1:
            raise RecordAuthenticationError(f"Unsupported or invalid record version: {rec_v!r}")
        raw_epoch = record["epoch"]
        if isinstance(raw_epoch, bool) or not isinstance(raw_epoch, int):
            raise RecordAuthenticationError(f"Invalid record epoch: {raw_epoch!r}")
        epoch = raw_epoch
        ep = self._get_epoch(epoch)
        if ep.destroyed:
            raise EpochError(f"Epoch {epoch} secret key has been destroyed")
        raw_kl = record["kem_level"]
        if isinstance(raw_kl, bool) or not isinstance(raw_kl, int) or raw_kl != ep.kem_level:
            raise RecordAuthenticationError("Record kem_level does not match epoch policy")

        wid = str(record["writer_id"])
        expected_pk = self._writer_pks.get(wid)
        if expected_pk is None:
            raise RecordAuthenticationError(f"Unknown writer_id {wid!r}")
        rec_pk = bytes(record.get("writer_pk", b""))
        if rec_pk and not hmac.compare_digest(rec_pk, expected_pk):
            raise RecordAuthenticationError(
                "Record writer public key does not match registered key"
            )

        writer_pk_sha3 = hashlib.sha3_256(expected_pk).hexdigest()
        transcript = self._record_signing_transcript(
            v=rec_v,
            epoch=epoch,
            kem_level=ep.kem_level,
            name=str(record["name"]),
            writer_id=wid,
            writer_pk_sha3=writer_pk_sha3,
            kem_ct=bytes(record["kem_ct"]),
            nonce=bytes(record["nonce"]),
            ct=bytes(record["ct"]),
        )
        if not self._signer.verify(transcript, bytes(record["signature"]), expected_pk):
            raise RecordAuthenticationError("Record ML-DSA signature verification failed")

        aad = _canonical_json_bytes(
            {
                "epoch": ep.epoch,
                "kem_ct_sha3": hashlib.sha3_256(bytes(record["kem_ct"])).hexdigest(),
                "kem_level": ep.kem_level,
                "name": str(record["name"]),
                "v": rec_v,
                "writer_id": wid,
                "writer_pk_sha3": writer_pk_sha3,
            }
        )
        return ep, wid, aad

    def _validate_releases(
        self,
        ep: _EpochState,
        releases: Sequence[CustodianRelease | AgentShare],
    ) -> List[AgentShare]:
        if not self._verify_commitments_manifest(ep):
            raise ShareVerificationError("Coordinator commitment manifest signature invalid")
        if len(releases) < self.t:
            raise ShareVerificationError(
                f"Insufficient quorum: need {self.t} releases, got {len(releases)}"
            )

        verified_shares: List[AgentShare] = []
        seen_ids: set[str] = set()
        seen_xs: set[int] = set()
        culprits: List[str] = []

        for item in releases:
            if isinstance(item, AgentShare):
                culprits.append(item.agent_id)
                continue
            if not isinstance(item, CustodianRelease):
                raise ShareVerificationError("Unsupported share release object")
            aid = item.share.agent_id
            if aid in seen_ids:
                raise ShareVerificationError(
                    f"Duplicate custodian submission (possible share replay): {aid}",
                    culprits=[aid],
                )
            seen_ids.add(aid)
            if item.share.x <= 0 or item.share.x in seen_xs:
                raise ShareVerificationError(
                    f"Invalid or duplicate x-coordinate ({item.share.x}) from {aid}",
                    culprits=[aid],
                )
            seen_xs.add(item.share.x)

            if item.epoch != ep.epoch:
                raise ShareVerificationError(
                    f"Epoch mismatch / stale share replay from {aid}: "
                    f"got epoch {item.epoch}, expected {ep.epoch}",
                    culprits=[aid],
                )
            if item.refresh_gen != ep.refresh_gen:
                raise ShareVerificationError(
                    f"Refresh generation mismatch / mixed-refresh share from {aid}: "
                    f"got gen {item.refresh_gen}, expected {ep.refresh_gen}",
                    culprits=[aid],
                )
            expected_commit = ep.commitments.get(aid)
            if expected_commit is None:
                culprits.append(aid)
                continue
            try:
                actual_commit = _compute_share_commitment(
                    ep.epoch, ep.refresh_gen, item.share, item.salt
                )
            except ShareVerificationError:
                culprits.append(aid)
                continue
            if not hmac.compare_digest(actual_commit, expected_commit):
                culprits.append(aid)
                continue
            if item.custodian_signature and item.custodian_verify_pk:
                if not self._signer.verify(
                    actual_commit.encode("ascii"),
                    item.custodian_signature,
                    item.custodian_verify_pk,
                ):
                    culprits.append(aid)
                    continue
            verified_shares.append(item.share)

        if culprits:
            uniq_culprits = sorted(set(culprits))
            raise ShareVerificationError(
                f"Corrupt or unverifiable custodian share(s) detected: {', '.join(uniq_culprits)}",
                culprits=uniq_culprits,
            )
        if len(verified_shares) < self.t:
            raise ShareVerificationError("Insufficient valid shares after verification")
        return verified_shares

    def reveal(
        self,
        record: Dict[str, Any],
        releases: Sequence[CustodianRelease | AgentShare],
        approval_context: Optional[Dict[str, Any]] = None,
    ) -> bytes:
        """Verify ML-DSA record signature, enforce approval policy & rate limits,
        verify t+ salted SHA3-256 custodian share commitments, recover ephemeral K
        in host RAM, decrypt sk, decapsulate DEK, verify AEAD tag, and best-effort
        clear temporary bytearray buffers.
        """
        with self._lock:
            rec_name = str(record.get("name", "<unknown>"))
            try:
                self._enforce_rate_limit()
            except RevealRateLimitError as exc:
                self.audit.log("reveal_ratelimit", rec_name, False, str(exc))
                raise

            try:
                ep, wid, aad = self._verify_record_signature(record)
            except ResilientVaultError as exc:
                self.audit.log("reveal_auth_failed", rec_name, False, str(exc))
                raise

            submitted_ids = tuple(
                r.share.agent_id if isinstance(r, CustodianRelease) else r.agent_id
                for r in releases
            )
            req = RevealRequest(
                epoch=ep.epoch,
                refresh_gen=ep.refresh_gen,
                record_name=rec_name,
                writer_id=wid,
                submitted_custodians=submitted_ids,
                approval_context=dict(approval_context or {}),
            )

            if self._approval_hook is None:
                if self.strict_mode:
                    self.audit.log(
                        "reveal_denied", rec_name, False, "strict_mode deny: no approval_hook"
                    )
                    raise ApprovalDeniedError(
                        "reveal() denied in strict_mode: no approval_hook configured"
                    )
            else:
                try:
                    approved = bool(self._approval_hook(req))
                except Exception as exc:
                    self.audit.log("reveal_denied", rec_name, False, f"approval_hook error: {exc}")
                    raise ApprovalDeniedError(f"approval_hook rejected reveal(): {exc}") from exc
                if not approved:
                    self.audit.log("reveal_denied", rec_name, False, "approval_hook returned False")
                    raise ApprovalDeniedError("reveal() denied by approval_hook")

            try:
                k_buf, sk_buf = self._verify_and_recover_shares(ep, releases)
            except ShareVerificationError as exc:
                self.audit.log(
                    "reveal_share_corrupt",
                    rec_name,
                    False,
                    f"culprits={exc.culprits} msg={exc}",
                )
                raise

            try:
                ss = self.kem.decapsulate(bytes(record["kem_ct"]), bytes(sk_buf))
                dek = _derive_dek(ss, ep.epoch, ep.kem_level, aad)
                plaintext = AESGCM(dek).decrypt(bytes(record["nonce"]), bytes(record["ct"]), aad)
                self.audit.log(
                    "reveal",
                    rec_name,
                    True,
                    f"epoch={ep.epoch} refresh_gen={ep.refresh_gen} quorum={len(submitted_ids)}",
                )
                return cast(bytes, plaintext)
            except InvalidTag as exc:
                self.audit.log("reveal_aead_fail", rec_name, False, "AEAD tag verification failed")
                raise RecordAuthenticationError("Record ciphertext or AAD tampered") from exc
            finally:
                _best_effort_clear_bytearray(k_buf)
                _best_effort_clear_bytearray(sk_buf)

    def _verify_and_recover_shares(
        self,
        ep: _EpochState,
        releases: Sequence[CustodianRelease | AgentShare],
    ) -> Tuple[bytearray, bytearray]:
        verified_shares = self._validate_releases(ep, releases)
        k_bytes = MultiAgentKeySharing(QuorumPolicy(self.t, self.n)).recover(
            verified_shares, output_len=32
        )
        k_buf = bytearray(k_bytes)
        try:
            sk_bytes = AESGCM(bytes(k_buf)).decrypt(
                ep.sealed_nonce, ep.sealed_sk_ct, ep.sealed_sk_aad
            )
            return k_buf, bytearray(sk_bytes)
        except Exception as exc:
            _best_effort_clear_bytearray(k_buf)
            raise ShareVerificationError(
                f"Failed to unwrap epoch secret key (invalid quorum master key): {exc}"
            ) from exc

    def re_protect(
        self,
        record: Dict[str, Any],
        releases: Sequence[CustodianRelease | AgentShare],
        new_name: Optional[str] = None,
        approval_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Decrypt an existing record with custodian quorum releases and re-protect it
        under the active epoch's fresh KEM key pair + ML-DSA signature.
        """
        plaintext = self.reveal(record, releases, approval_context=approval_context)
        target_name = new_name or str(record["name"])
        return self.protect(target_name, plaintext)


__all__ = [
    "ApprovalDeniedError",
    "Custodian",
    "CustodianRelease",
    "EpochDestructionError",
    "EpochError",
    "LocalVaultCustodian",
    "ProductionIsolationError",
    "RecordAuthenticationError",
    "RemoteServiceCustodian",
    "ResilientVault",
    "ResilientVaultError",
    "RevealRateLimitError",
    "RevealRequest",
    "ShareRefreshError",
    "ShareVerificationError",
]
