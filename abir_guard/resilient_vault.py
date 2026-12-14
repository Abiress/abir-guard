"""Compromise-resilient threshold hybrid vault for Abir Guard.

Architecture:
  - A hybrid KEM public key (ML-KEM-1024 + X25519 by default; ML-KEM-768 + X25519
    configurable) is safe to publish: anyone with the public key + an authorized
    ML-DSA write key can protect() secrets without waking a custodian quorum.
  - The epoch KEM secret key (sk) is AES-256-GCM encrypted under a fresh 256-bit
    master key K generated strictly inside RAM and zeroized/deleted immediately
    after splitting. No ground-truth K is retained anywhere on the vault instance.
  - K is split t-of-n over GF(2^521 - 1) using MultiAgentKeySharing and distributed
    across pluggable Custodian instances, each sealing its share + commitment salt
    at rest under its own dedicated hybrid Vault (with hardware/remote interfaces
    for external KMS/PKCS#11/TPM integration).
  - Post-quantum verifiable share commitments: each share gets a 32-byte random salt
    and a SHA3-256 commitment signed by the vault's ML-DSA-87 coordinator key
    (avoiding discrete-log Feldman/Pedersen commitments that are vulnerable to Shor).
    Corrupt shares submitted by a malicious custodian are rejected and the culprit
    custodian ID is explicitly identified before reconstruction.
  - Protected records are signed with ML-DSA over the canonical envelope + AAD so
    possession of the public encryption key alone cannot forge accepted records.
  - Supports proactive share refresh (zero-constant random polynomial over
    GF(2^521 - 1) applied across custodians without reconstructing K in memory),
    epoch rotation, re_protect(), strict-mode default-deny approval hooks,
    sliding-window reveal rate limiting, and tamper-evident audit logging.

Documented architectural limit:
  - reveal() reconstructs K and sk transiently in the requesting host's RAM in
    order to run HybridKem.decapsulate(). Eliminating single-host secret assembly
    requires distributed/threshold decryption or attested hardware-enclave / HSM
    execution (listed as open research in docs/CERTIFICATION_ROADMAP.md).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field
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


class ResilientVaultError(SecurityException):
    """Base error for compromise-resilient threshold vault failures."""


class ApprovalDeniedError(ResilientVaultError):
    """Raised when reveal() is denied by strict-mode default or an approval hook."""


class RevealRateLimitError(ResilientVaultError):
    """Raised when reveal() attempts exceed the configured sliding window rate limit."""


class RecordAuthenticationError(ResilientVaultError):
    """Raised when a protected record fails ML-DSA write authentication or AAD checks."""


class EpochError(ResilientVaultError):
    """Raised when referencing a missing, destroyed, or mismatched epoch."""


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


def _zeroize_bytearray(buf: bytearray) -> None:
    """Best-effort overwrite of mutable Python buffer bytes (cannot clear CPython copies)."""
    for idx in range(len(buf)):
        buf[idx] = 0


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

    def __init__(self, cid: str) -> None:
        self.cid = validate_key_id(cid)

    @abstractmethod
    def seal_share(self, share: AgentShare, salt: bytes, epoch: int, refresh_gen: int) -> Any:
        """Seal share and salt under custodian-controlled storage."""

    @abstractmethod
    def release(self, epoch: int) -> CustodianRelease:
        """Authorize and unseal the stored share for the requested epoch."""

    @abstractmethod
    def apply_refresh_delta(
        self,
        epoch: int,
        old_refresh_gen: int,
        new_refresh_gen: int,
        delta_y: int,
        new_salt: bytes,
    ) -> str:
        """Proactively refresh stored share y' = (y + delta_y) mod PRIME without revealing K."""

    @abstractmethod
    def destroy_epoch(self, epoch: int) -> None:
        """Securely destroy custodian share material for a retired epoch."""

    @abstractmethod
    def get_sealed_handle(self, epoch: int) -> Any:
        """Return opaque at-rest sealed object for backup/audit inspection."""


class LocalVaultCustodian(Custodian):
    """Local custodian sealing each share inside its own isolated Hybrid Vault."""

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
        self._sealed_by_epoch: Dict[int, Ciphertext] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _slot_key(epoch: int) -> str:
        return f"epoch_{epoch}_share"

    def seal_share(
        self, share: AgentShare, salt: bytes, epoch: int, refresh_gen: int
    ) -> Ciphertext:
        if share.agent_id != self.cid:
            raise ValueError(f"Custodian {self.cid} refused share meant for {share.agent_id}")
        with self._lock:
            slot = self._slot_key(epoch)
            raw = _serialize_sealed_share(share, salt, epoch, refresh_gen)
            ct = self._vault.store(slot, raw)
            self._sealed_by_epoch[epoch] = ct
            return ct

    def release(self, epoch: int) -> CustodianRelease:
        with self._lock:
            ct = self._sealed_by_epoch.get(epoch)
            if ct is None:
                raise EpochError(f"Custodian {self.cid} holds no share for epoch {epoch}")
            raw = self._vault.retrieve(self._slot_key(epoch), ct)
            share, salt, stored_epoch, refresh_gen = _deserialize_sealed_share(raw)
            if stored_epoch != epoch:
                raise EpochError(f"Custodian {self.cid} epoch mismatch")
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

    def apply_refresh_delta(
        self,
        epoch: int,
        old_refresh_gen: int,
        new_refresh_gen: int,
        delta_y: int,
        new_salt: bytes,
    ) -> str:
        with self._lock:
            ct = self._sealed_by_epoch.get(epoch)
            if ct is None:
                raise EpochError(f"Custodian {self.cid} holds no share for epoch {epoch}")
            slot = self._slot_key(epoch)
            raw = self._vault.retrieve(slot, ct)
            share, _old_salt, stored_epoch, stored_gen = _deserialize_sealed_share(raw)
            if stored_epoch != epoch or stored_gen != old_refresh_gen:
                raise ShareVerificationError(
                    f"Refresh generation mismatch on custodian {self.cid}",
                    culprits=[self.cid],
                )
            refreshed = AgentShare(
                agent_id=share.agent_id,
                x=share.x,
                y=(share.y + delta_y) % PRIME,
            )
            self._sealed_by_epoch[epoch] = self._vault.store(
                slot, _serialize_sealed_share(refreshed, new_salt, epoch, new_refresh_gen)
            )
            return _compute_share_commitment(epoch, new_refresh_gen, refreshed, new_salt)

    def destroy_epoch(self, epoch: int) -> None:
        with self._lock:
            self._sealed_by_epoch.pop(epoch, None)
            slot = self._slot_key(epoch)
            try:
                self._vault.revoke_key(slot, reason="epoch_destroyed")
            except Exception:
                pass

    def get_sealed_handle(self, epoch: int) -> Ciphertext:
        with self._lock:
            ct = self._sealed_by_epoch.get(epoch)
            if ct is None:
                raise EpochError(f"Custodian {self.cid} holds no sealed blob for epoch {epoch}")
            return ct


class RemoteServiceCustodian(Custodian):
    """Adapter for remote custodian RPC/HTTP/KMS/HSM services.

    Callers supply transport functions matching:
      - transport_seal(cid, epoch, sealed_b64_payload) -> handle_dict
      - transport_release(cid, epoch) -> {"payload_b64": ...}
      - transport_destroy(cid, epoch) -> None
    """

    def __init__(
        self,
        cid: str,
        transport_seal: Callable[[str, int, str], Any],
        transport_release: Callable[[str, int], Dict[str, Any]],
        transport_destroy: Optional[Callable[[str, int], None]] = None,
    ) -> None:
        super().__init__(cid)
        self._transport_seal = transport_seal
        self._transport_release = transport_release
        self._transport_destroy = transport_destroy
        self._handles: Dict[int, Any] = {}

    def seal_share(self, share: AgentShare, salt: bytes, epoch: int, refresh_gen: int) -> Any:
        raw = _serialize_sealed_share(share, salt, epoch, refresh_gen)
        handle = self._transport_seal(self.cid, epoch, base64.b64encode(raw).decode("ascii"))
        self._handles[epoch] = handle
        return handle

    def release(self, epoch: int) -> CustodianRelease:
        resp = self._transport_release(self.cid, epoch)
        raw = base64.b64decode(resp["payload_b64"])
        share, salt, stored_epoch, refresh_gen = _deserialize_sealed_share(raw)
        if stored_epoch != epoch or share.agent_id != self.cid:
            raise EpochError(f"Remote custodian {self.cid} returned mismatched share metadata")
        return CustodianRelease(share=share, salt=salt, epoch=stored_epoch, refresh_gen=refresh_gen)

    def apply_refresh_delta(
        self,
        epoch: int,
        old_refresh_gen: int,
        new_refresh_gen: int,
        delta_y: int,
        new_salt: bytes,
    ) -> str:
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
        self.seal_share(refreshed, new_salt, epoch, new_refresh_gen)
        return _compute_share_commitment(epoch, new_refresh_gen, refreshed, new_salt)

    def destroy_epoch(self, epoch: int) -> None:
        self._handles.pop(epoch, None)
        if self._transport_destroy is not None:
            self._transport_destroy(self.cid, epoch)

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


class ResilientVault:
    """Compromise-resilient threshold hybrid vault combining:
    - HybridKem (ML-KEM-1024 or ML-KEM-768 + X25519) for confidentiality,
    - AES-256-GCM wrapping of the epoch KEM secret key under an ephemeral 256-bit K,
    - MultiAgentKeySharing t-of-n Shamir split of K over GF(2^521 - 1),
    - ML-DSA-87 signed SHA3-256 salted share commitments (PQ VSS),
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
        max_reveals_per_minute: int = 60,
        audit_logger: Optional[AuditLogger] = None,
    ) -> None:
        if not isinstance(n, int) or not isinstance(t, int) or t < 2 or n < t:
            raise ValueError(f"Require integer n >= t >= 2; got n={n}, t={t}")
        if kem_level not in {768, 1024}:
            raise ValueError(
                f"Supported hybrid KEM levels for ResilientVault: 768, 1024; got {kem_level}"
            )
        if max_reveals_per_minute < 1:
            raise ValueError("max_reveals_per_minute must be >= 1")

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
        self.custodians: Dict[str, Custodian] = {}
        self._init_custodians()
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
                "v": 1,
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
                self.audit.log(
                    "rotate",
                    f"epoch_{new_epoch}",
                    True,
                    f"rotated from epoch={prev_epoch}; destroy_previous={destroy_previous}",
                )
            finally:
                _zeroize_bytearray(k_buf)
                _zeroize_bytearray(sk_buf)
                del sk

            if destroy_previous and prev_epoch > 0:
                self.destroy_epoch(prev_epoch)
            return new_epoch

    def destroy_epoch(self, epoch: int) -> None:
        """Destroy wrapped epoch SK blob, commitments, and custodian shares for `epoch`."""
        with self._lock:
            ep = self._get_epoch(epoch)
            ep.sealed_sk_ct = b""
            ep.sealed_nonce = b""
            ep.sealed_sk_aad = b""
            ep.commitments = {}
            ep.commitments_sig = b""
            ep.destroyed = True
            for cust in self.custodians.values():
                cust.destroy_epoch(epoch)
            self.audit.log("destroy_epoch", f"epoch_{epoch}", True, "epoch material destroyed")

    def refresh_shares(self, epoch: Optional[int] = None) -> int:
        """Proactively refresh t-of-n Shamir shares for an epoch without changing K.

        Generates a zero-constant random polynomial delta(x) over GF(2^521 - 1)
        (constant term 0) and updates each custodian's sealed share in place:
            y'_i = (y_i + delta(x_i)) mod PRIME
        K is never reconstructed in memory during refresh. Increments refresh_gen
        and mints fresh ML-DSA signed SHA3-256 commitments so pre-refresh shares
        can no longer validate or mix with post-refresh shares.
        """
        with self._lock:
            target_epoch = self._epoch_counter if epoch is None else epoch
            ep = self._get_epoch(target_epoch)
            if ep.destroyed:
                raise EpochError(f"Cannot refresh destroyed epoch {target_epoch}")
            old_gen = ep.refresh_gen
            new_gen = old_gen + 1

            # Zero-constant polynomial: coeffs[0] == 0 so delta(0) == 0 => same K.
            coeffs = [0] + [secrets.randbelow(PRIME - 1) + 1 for _ in range(self.t - 1)]
            new_commitments: Dict[str, str] = {}
            for idx, cid in enumerate(ep.custodian_ids, start=1):
                delta_y = 0
                for power, coeff in enumerate(coeffs):
                    if power == 0:
                        continue
                    delta_y = (delta_y + coeff * pow(idx, power, PRIME)) % PRIME
                new_salt = secrets.token_bytes(32)
                new_commitments[cid] = self.custodians[cid].apply_refresh_delta(
                    target_epoch, old_gen, new_gen, delta_y, new_salt
                )
            ep.refresh_gen = new_gen
            ep.commitments = new_commitments
            ep.commitments_sig = self._sign_commitments(target_epoch, new_gen, new_commitments)
            self.audit.log(
                "refresh_shares",
                f"epoch_{target_epoch}",
                True,
                f"proactive refresh {old_gen}->{new_gen}",
            )
            return new_gen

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
        required = ("epoch", "kem_level", "name", "writer_id", "kem_ct", "nonce", "ct", "signature")
        for key in required:
            if key not in record:
                raise RecordAuthenticationError(f"Malformed record missing {key!r}")
        epoch = int(record["epoch"])
        ep = self._get_epoch(epoch)
        if ep.destroyed:
            raise EpochError(f"Epoch {epoch} secret key has been destroyed")
        if int(record["kem_level"]) != ep.kem_level:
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
                "v": 1,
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
                # Raw AgentShare without commitment salt cannot verify against PQ commitments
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
        in RAM, decrypt sk, decapsulate DEK, verify record AEAD tag, and scrub buffers.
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
                valid_shares = self._verify_and_recover_shares(ep, releases)
                k_buf, sk_buf = valid_shares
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
                _zeroize_bytearray(k_buf)
                _zeroize_bytearray(sk_buf)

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
            _zeroize_bytearray(k_buf)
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
    "EpochError",
    "LocalVaultCustodian",
    "RecordAuthenticationError",
    "RemoteServiceCustodian",
    "ResilientVault",
    "ResilientVaultError",
    "RevealRateLimitError",
    "RevealRequest",
    "ShareVerificationError",
]
