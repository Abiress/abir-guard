"""
Abir-Guard: Energy, Smart Grid & SCADA Security Algorithms
==========================================================

Cryptographic protections engineered for IEC 62351 substations, DNP3-SA
telecontrol, smart-grid DER telemetry privacy, and black-start quorum control:

1. Iec62351SubstationGuard — Sub-millisecond ChaCha20-Poly1305 GOOSE/SV/SCADA
   frame sealing bound to role, station ID, monotonic sequence, and strict
   max-age freshness window.
2. DerPrivateAggregator — Zero-sum pairwise additive blinding over Z_{2^64}
   enabling exact feeder load / generation totals while hiding individual smart
   meter or solar-inverter curves.
3. MicrogridQuorumGuard — Threshold t-of-n operator consensus for islanding,
   reclosing, and black-start breaker commands.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, cast

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_VALID_ROLES = {
    "PROTECTION_RELAY",
    "SCADA_MASTER",
    "DER_GATEWAY",
    "PMU_SYNCHRO",
    "RTU_BAY_CONTROLLER",
    "SUBSTATION_HMI",
}
_VALID_GRID_CIPHERS = {"CHACHA20-POLY1305", "AES-256-GCM"}
_VALID_KDF_HASHES = {"sha256", "sha384"}
_RING_MOD = 1 << 64


def _grid_hkdf(secret: bytes, salt: bytes, info: bytes, kdf_hash: str = "sha256") -> bytes:
    alg = kdf_hash.lower()
    if alg not in _VALID_KDF_HASHES:
        raise ValueError(f"Unsupported kdf_hash: {kdf_hash!r}; expected 'sha256' or 'sha384'")
    return cast(
        bytes,
        HKDF(
            algorithm=hashes.SHA384() if alg == "sha384" else hashes.SHA256(),
            length=32,
            salt=salt,
            info=info,
            backend=default_backend(),
        ).derive(secret),
    )


@dataclass
class SubstationFrame:
    """Authenticated IEC 62351 / DNP3-SA telecontrol frame."""

    substation_id: str
    role: str
    sequence: int
    timestamp_ms: int
    nonce: str
    ciphertext: str
    key_epoch: int = 1
    cipher: str = "CHACHA20-POLY1305"
    direction: str = "BIDI"

    def aad(self) -> bytes:
        if self.key_epoch == 1 and self.cipher == "CHACHA20-POLY1305" and self.direction == "BIDI":
            return (f"{self.substation_id}|{self.role}|{self.sequence}|{self.timestamp_ms}").encode(
                "utf-8"
            )
        return (
            f"{self.substation_id}|{self.role}|{self.sequence}|{self.timestamp_ms}"
            f"|epoch={self.key_epoch}|cipher={self.cipher}|dir={self.direction}"
        ).encode("utf-8")


class Iec62351SubstationGuard:
    """Sub-millisecond authenticated encryption and freshness gate for substations."""

    def __init__(
        self,
        session_secret: bytes,
        substation_id: str,
        max_age_ms: int = 2_000,
        *,
        cipher: str = "CHACHA20-POLY1305",
        kdf_hash: str = "sha256",
        tx_direction: str = "BIDI",
        rx_direction: str = "BIDI",
    ) -> None:
        if len(session_secret) < 16:
            raise ValueError("session_secret must be at least 16 bytes")
        if not substation_id:
            raise ValueError("substation_id must be non-empty")
        if max_age_ms <= 0:
            raise ValueError("max_age_ms must be > 0")
        norm_cipher = cipher.upper()
        if norm_cipher not in _VALID_GRID_CIPHERS:
            raise ValueError(f"Unsupported substation cipher: {cipher}")
        self.substation_id = substation_id
        self.max_age_ms = max_age_ms
        self.cipher = norm_cipher
        self.kdf_hash = kdf_hash.lower()
        self.tx_direction = tx_direction
        self.rx_direction = rx_direction
        self.key_epoch = 1
        self._tx_seq = 0
        self._last_rx_seq = 0
        self._lock = threading.RLock()
        self._aead_key = self._derive_epoch_key(session_secret, self.key_epoch)

    def _derive_epoch_key(self, secret: bytes, epoch: int) -> bytes:
        info = self.substation_id.encode("utf-8")
        if epoch > 1 or self.kdf_hash == "sha384" or self.cipher != "CHACHA20-POLY1305":
            info = info + f"|epoch={epoch}|cipher={self.cipher}".encode("utf-8")
        return _grid_hkdf(secret, b"Abir-Guard-IEC62351-Grid-2026", info, self.kdf_hash)

    def rotate_session_key(self, new_update_secret: bytes) -> int:
        """DNP3-SA / IEC 62351-5 session rekeying: advance epoch & reset sequence counters."""
        if len(new_update_secret) < 16:
            raise ValueError("new_update_secret must be at least 16 bytes")
        with self._lock:
            self.key_epoch += 1
            self._tx_seq = 0
            self._last_rx_seq = 0
            self._aead_key = self._derive_epoch_key(new_update_secret, self.key_epoch)
            return self.key_epoch

    @staticmethod
    def establish_hybrid_session(
        remote_pk: bytes,
        substation_id: str,
        *,
        max_age_ms: int = 2_000,
        require_pq: bool = True,
    ) -> Tuple[bytes, "Iec62351SubstationGuard"]:
        """Establish a PQ-hybrid ML-KEM-1024 + X25519 IEC 62351-5 substation session."""
        from .ml_kem import HybridKem

        kem = HybridKem(require_pq=require_pq)
        kem_ct, shared = kem.encapsulate(remote_pk)
        return kem_ct, Iec62351SubstationGuard(
            shared,
            substation_id=substation_id,
            max_age_ms=max_age_ms,
            cipher="AES-256-GCM",
            kdf_hash="sha384",
        )

    def seal_command(
        self,
        role: str,
        payload: bytes,
        timestamp_ms: Optional[int] = None,
        sequence: Optional[int] = None,
    ) -> SubstationFrame:
        if role not in _VALID_ROLES:
            raise ValueError(f"Unsupported grid role: {role}")
        with self._lock:
            seq = self._tx_seq + 1 if sequence is None else sequence
            if seq <= 0:
                raise ValueError("sequence must be positive")
            if sequence is None:
                self._tx_seq = seq
            epoch = self.key_epoch
            aead_key = self._aead_key
        ts = int(time.time() * 1000) if timestamp_ms is None else timestamp_ms
        nonce = secrets.token_bytes(12)
        frame = SubstationFrame(
            substation_id=self.substation_id,
            role=role,
            sequence=seq,
            timestamp_ms=ts,
            nonce=base64.b64encode(nonce).decode("ascii"),
            ciphertext="",
            key_epoch=epoch,
            cipher=self.cipher,
            direction=self.tx_direction,
        )
        if self.cipher == "AES-256-GCM":
            ct = AESGCM(aead_key).encrypt(nonce, payload, frame.aad())
        else:
            ct = ChaCha20Poly1305(aead_key).encrypt(nonce, payload, frame.aad())
        frame.ciphertext = base64.b64encode(ct).decode("ascii")
        return frame

    def verify_command(self, frame: SubstationFrame, now_ms: Optional[int] = None) -> bytes:
        if frame.substation_id != self.substation_id:
            raise ValueError("Substation ID mismatch")
        if frame.role not in _VALID_ROLES:
            raise ValueError(f"Unsupported grid role: {frame.role}")
        if frame.cipher.upper() != self.cipher:
            raise ValueError(
                f"Substation cipher mismatch: expected {self.cipher}, got {frame.cipher}"
            )
        if self.rx_direction != "BIDI" and frame.direction != self.rx_direction:
            raise ValueError(
                f"Reflection/direction mismatch: expected {self.rx_direction}, "
                f"got {frame.direction}"
            )
        current_ms = int(time.time() * 1000) if now_ms is None else now_ms
        if abs(current_ms - frame.timestamp_ms) > self.max_age_ms:
            raise ValueError("Substation frame expired outside freshness window")
        nonce = base64.b64decode(frame.nonce, validate=True)
        ct = base64.b64decode(frame.ciphertext, validate=True)
        if len(nonce) != 12:
            raise ValueError("Invalid AEAD nonce length")
        with self._lock:
            if frame.key_epoch != self.key_epoch:
                raise ValueError(
                    f"Substation key_epoch mismatch: expected {self.key_epoch}, "
                    f"got {frame.key_epoch}"
                )
            if frame.sequence <= self._last_rx_seq:
                raise ValueError("Substation replay detected: non-monotonic sequence")
            if self.cipher == "AES-256-GCM":
                plaintext = AESGCM(self._aead_key).decrypt(nonce, ct, frame.aad())
            else:
                plaintext = ChaCha20Poly1305(self._aead_key).decrypt(nonce, ct, frame.aad())
            self._last_rx_seq = frame.sequence
            return bytes(plaintext)


@dataclass
class GooseSvFrame:
    """IEC 61850 / IEC 62351-6 authenticated GOOSE or Sampled Values frame."""

    gocb_ref: str
    app_id: int
    st_num: int
    sq_num: int
    timestamp_ms: int
    simulation: bool
    key_epoch: int
    payload_b64: str
    mac_hex: str

    def canonical_bytes(self) -> bytes:
        return (
            f"GOOSE|{self.gocb_ref}|0x{self.app_id:04x}|{self.st_num}|{self.sq_num}"
            f"|{self.timestamp_ms}|sim={int(self.simulation)}|ep={self.key_epoch}|{self.payload_b64}"
        ).encode("utf-8")


class GooseSvFrameGuard:
    """IEC 62351-6-inspired sub-millisecond GOOSE/SV anti-spoof & S-bit gate."""

    def __init__(
        self,
        shared_secret: bytes,
        gocb_ref: str,
        app_id: int,
        *,
        max_age_ms: int = 1_000,
        allow_simulation: bool = False,
    ) -> None:
        if len(shared_secret) < 16:
            raise ValueError("shared_secret must be at least 16 bytes")
        if not gocb_ref:
            raise ValueError("gocb_ref must be non-empty")
        if not (0 <= app_id <= 0xFFFF):
            raise ValueError("app_id must be 16-bit unsigned integer (0..65535)")
        if max_age_ms <= 0:
            raise ValueError("max_age_ms must be > 0")
        self.gocb_ref = gocb_ref
        self.app_id = app_id
        self.max_age_ms = max_age_ms
        self.allow_simulation = allow_simulation
        self.key_epoch = 1
        self._last_rx_tuple: Tuple[int, int] = (0, 0)
        self._lock = threading.RLock()
        self._mac_key = _grid_hkdf(
            shared_secret,
            b"Abir-Guard-IEC62351-6-GOOSE",
            f"{gocb_ref}|{app_id}".encode("utf-8"),
            "sha384",
        )

    def authenticate_frame(
        self,
        st_num: int,
        sq_num: int,
        payload: bytes,
        *,
        timestamp_ms: Optional[int] = None,
        simulation: bool = False,
    ) -> GooseSvFrame:
        if st_num < 1 or sq_num < 0:
            raise ValueError("st_num must be >= 1 and sq_num >= 0")
        if simulation and not self.allow_simulation:
            raise ValueError("Refusing to emit simulation=True GOOSE frame on production guard")
        ts = int(time.time() * 1000) if timestamp_ms is None else timestamp_ms
        with self._lock:
            frame = GooseSvFrame(
                gocb_ref=self.gocb_ref,
                app_id=self.app_id,
                st_num=st_num,
                sq_num=sq_num,
                timestamp_ms=ts,
                simulation=simulation,
                key_epoch=self.key_epoch,
                payload_b64=base64.b64encode(payload).decode("ascii"),
                mac_hex="",
            )
            frame.mac_hex = hmac.new(
                self._mac_key, frame.canonical_bytes(), hashlib.sha384
            ).hexdigest()
        return frame

    def rotate_session_key(self, new_shared_secret: bytes) -> int:
        """Rotate IEC 62351-6 GOOSE/SV session key, increment key_epoch, and reset tuple state."""
        if len(new_shared_secret) < 16:
            raise ValueError("new_shared_secret must be at least 16 bytes")
        with self._lock:
            self.key_epoch += 1
            self._last_rx_tuple = (0, 0)
            self._mac_key = _grid_hkdf(
                new_shared_secret,
                b"Abir-Guard-IEC62351-6-GOOSE",
                f"{self.gocb_ref}|{self.app_id}|ep={self.key_epoch}".encode("utf-8"),
                "sha384",
            )
            return self.key_epoch

    def verify_frame(self, frame: GooseSvFrame, now_ms: Optional[int] = None) -> bytes:
        if frame.gocb_ref != self.gocb_ref or frame.app_id != self.app_id:
            raise ValueError("GOOSE Control Block / APPID mismatch")
        if not isinstance(frame.simulation, bool):
            raise ValueError("Invalid GOOSE simulation flag type")
        if frame.st_num < 1 or frame.sq_num < 0:
            raise ValueError("Invalid GOOSE st_num or sq_num")
        if frame.simulation and not self.allow_simulation:
            raise ValueError("Rejected spoofed simulation=True GOOSE/SV frame")
        cur_ms = int(time.time() * 1000) if now_ms is None else now_ms
        if abs(cur_ms - frame.timestamp_ms) > self.max_age_ms:
            raise ValueError("GOOSE frame expired outside sub-second freshness window")
        candidate = (frame.st_num, frame.sq_num)
        with self._lock:
            if frame.key_epoch != self.key_epoch:
                raise ValueError("GOOSE key_epoch mismatch")
            expected = hmac.new(self._mac_key, frame.canonical_bytes(), hashlib.sha384).hexdigest()
            if not hmac.compare_digest(frame.mac_hex.encode("utf-8"), expected.encode("utf-8")):
                raise ValueError("GOOSE HMAC-SHA384 verification failed")
            if candidate <= self._last_rx_tuple:
                raise ValueError(
                    f"GOOSE replay detected: ({frame.st_num}, {frame.sq_num}) "
                    f"<= {self._last_rx_tuple}"
                )
            decoded = base64.b64decode(frame.payload_b64, validate=True)
            self._last_rx_tuple = candidate
            return decoded


@dataclass
class BlindedMeterReport:
    """Privacy-preserving smart-meter or DER inverter contribution."""

    meter_id: str
    feeder_id: str
    epoch: int
    blinded_value: int
    commitment: str


class DerPrivateAggregator:
    """Zero-sum pairwise additive blinding over Z_{2^64} for DER feeders."""

    def __init__(self, feeder_id: str, cluster_seed: bytes, meter_ids: List[str]) -> None:
        if not feeder_id:
            raise ValueError("feeder_id must be non-empty")
        if len(cluster_seed) < 16:
            raise ValueError("cluster_seed must be at least 16 bytes")
        if len(meter_ids) < 2 or len(meter_ids) > 65536 or len(set(meter_ids)) != len(meter_ids):
            raise ValueError("Need between 2 and 65536 unique meter_ids")
        self.feeder_id = feeder_id
        self._seed = cluster_seed
        self.meter_ids = sorted(meter_ids)
        self._commit_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"Abir-Guard-DER-Commit-2026",
            info=feeder_id.encode("utf-8"),
            backend=default_backend(),
        ).derive(cluster_seed)

    def _pair_mask(self, m_a: str, m_b: str, epoch: int) -> int:
        lo, hi = (m_a, m_b) if m_a < m_b else (m_b, m_a)
        raw = HKDF(
            algorithm=hashes.SHA256(),
            length=8,
            salt=b"Abir-Guard-DER-Mask-2026",
            info=f"{self.feeder_id}|{epoch}|{lo}|{hi}".encode("utf-8"),
            backend=default_backend(),
        ).derive(self._seed)
        return int(struct.unpack("!Q", raw)[0])

    def _total_mask(self, meter_id: str, epoch: int) -> int:
        mask = 0
        for other in self.meter_ids:
            if other == meter_id:
                continue
            pair = self._pair_mask(meter_id, other, epoch)
            if meter_id < other:
                mask = (mask + pair) % _RING_MOD
            else:
                mask = (mask - pair) % _RING_MOD
        return mask

    def _commitment_payload(self, epoch: int, meter_id: str, blinded_value: int) -> bytes:
        parts = (
            self.feeder_id.encode("utf-8"),
            struct.pack("!Q", epoch & 0xFFFFFFFFFFFFFFFF),
            meter_id.encode("utf-8"),
            struct.pack("!Q", blinded_value),
        )
        return b"".join(struct.pack("!I", len(p)) + p for p in parts)

    def blind_reading(self, meter_id: str, reading_wh: int, epoch: int) -> BlindedMeterReport:
        if meter_id not in self.meter_ids:
            raise ValueError(f"Unknown meter_id: {meter_id}")
        if (
            isinstance(reading_wh, bool)
            or not isinstance(reading_wh, int)
            or reading_wh < 0
            or reading_wh >= (1 << 48)
        ):
            raise ValueError("reading_wh out of valid 48-bit telemetry range")
        if (
            isinstance(epoch, bool)
            or not isinstance(epoch, int)
            or epoch < 0
            or epoch > 0xFFFFFFFFFFFFFFFF
        ):
            raise ValueError("epoch must be an unsigned 64-bit integer")
        mask = self._total_mask(meter_id, epoch)
        blinded = (reading_wh + mask) % _RING_MOD
        commit = hmac.new(
            self._commit_key,
            self._commitment_payload(epoch, meter_id, blinded),
            hashlib.sha256,
        ).hexdigest()
        return BlindedMeterReport(
            meter_id=meter_id,
            feeder_id=self.feeder_id,
            epoch=epoch,
            blinded_value=blinded,
            commitment=commit,
        )

    def aggregate(self, reports: List[BlindedMeterReport], epoch: int) -> int:
        if len(reports) != len(self.meter_ids):
            raise ValueError("All feeder meters must report for zero-sum cancellation")
        seen = set()
        total = 0
        for r in reports:
            if r.feeder_id != self.feeder_id or r.epoch != epoch:
                raise ValueError("Report feeder/epoch mismatch")
            if r.meter_id not in self.meter_ids or r.meter_id in seen:
                raise ValueError(f"Invalid or duplicate meter report: {r.meter_id}")
            if not (0 <= r.blinded_value < _RING_MOD):
                raise ValueError(f"Tampered report blinded_value for {r.meter_id}")
            expected_commit = hmac.new(
                self._commit_key,
                self._commitment_payload(epoch, r.meter_id, r.blinded_value),
                hashlib.sha256,
            ).hexdigest()
            try:
                commit_ok = hmac.compare_digest(
                    r.commitment.encode("utf-8"), expected_commit.encode("utf-8")
                )
            except Exception:
                commit_ok = False
            if not commit_ok:
                raise ValueError(f"Tampered report commitment for {r.meter_id}")
            seen.add(r.meter_id)
            total = (total + r.blinded_value) % _RING_MOD
        return total


@dataclass
class DispatchApproval:
    """Operator signature over a black-start or feeder islanding command."""

    operator_id: str
    substation_id: str
    command: str
    frequency_mhz: int
    epoch: int
    mac: str
    algorithm: str = "HMAC-SHA256"


class MicrogridQuorumGuard:
    """t-of-n threshold authorization for critical black-start & breaker switching.

    Supports both legacy symmetric HMAC-SHA256 operator keys and non-repudiable
    asymmetric post-quantum ML-DSA-87 operator public keys.
    """

    def __init__(
        self,
        threshold: int,
        operator_keys: Optional[Dict[str, bytes]] = None,
        *,
        operator_public_keys: Optional[Dict[str, bytes]] = None,
        signature_algorithm: str = "ML-DSA-87",
    ) -> None:
        if operator_public_keys is not None and operator_keys is not None:
            raise ValueError("Supply either operator_keys (HMAC) or operator_public_keys (ML-DSA)")
        if operator_public_keys is not None:
            from .pqc_signatures import PqcSigner

            if threshold < 1 or threshold > len(operator_public_keys):
                raise ValueError(
                    "threshold must satisfy 1 <= threshold <= len(operator_public_keys)"
                )
            for op_id, pk in operator_public_keys.items():
                if not op_id or len(pk) < 32:
                    raise ValueError(f"Operator '{op_id}' PQ public key invalid")
            self._pq_signer: Optional[PqcSigner] = PqcSigner(signature_algorithm)
            self._operator_pks: Dict[str, bytes] = dict(operator_public_keys)
            self._operator_keys: Dict[str, bytes] = {}
            self.mode = signature_algorithm
        else:
            if not operator_keys:
                raise ValueError("Must supply operator_keys or operator_public_keys")
            if threshold < 1 or threshold > len(operator_keys):
                raise ValueError("threshold must satisfy 1 <= threshold <= len(operator_keys)")
            for op_id, key in operator_keys.items():
                if not op_id or len(key) < 16:
                    raise ValueError(f"Operator '{op_id}' key must be >= 16 bytes")
            self._pq_signer = None
            self._operator_pks = {}
            self._operator_keys = dict(operator_keys)
            self.mode = "HMAC-SHA256"

        self.threshold = threshold
        self._consumed_epochs: set[Tuple[str, int]] = set()
        self._max_epoch_by_substation: Dict[str, int] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _canonical_msg(substation_id: str, command: str, frequency_mhz: int, epoch: int) -> bytes:
        parts = (
            b"MICROGRID",
            substation_id.encode("utf-8"),
            command.encode("utf-8"),
            struct.pack("!qQ", frequency_mhz, epoch),
        )
        return b"".join(struct.pack("!I", len(p)) + p for p in parts)

    def sign_approval(
        self,
        operator_id: str,
        substation_id: str,
        command: str,
        frequency_mhz: int,
        epoch: int,
        *,
        operator_secret_key: Optional[bytes] = None,
    ) -> DispatchApproval:
        msg = self._canonical_msg(substation_id, command, frequency_mhz, epoch)
        if self._pq_signer is not None:
            if operator_id not in self._operator_pks or operator_secret_key is None:
                raise ValueError(
                    f"Operator '{operator_id}' PQ secret key required in {self.mode} mode"
                )
            sig = self._pq_signer.sign(msg, operator_secret_key)
            return DispatchApproval(
                operator_id=operator_id,
                substation_id=substation_id,
                command=command,
                frequency_mhz=frequency_mhz,
                epoch=epoch,
                mac=base64.b64encode(sig).decode("ascii"),
                algorithm=self.mode,
            )
        if operator_id not in self._operator_keys:
            raise ValueError(f"Unknown operator_id: {operator_id}")
        mac = hmac.new(self._operator_keys[operator_id], msg, hashlib.sha256).hexdigest()
        return DispatchApproval(
            operator_id=operator_id,
            substation_id=substation_id,
            command=command,
            frequency_mhz=frequency_mhz,
            epoch=epoch,
            mac=mac,
            algorithm="HMAC-SHA256",
        )

    def authorize_dispatch(
        self,
        substation_id: str,
        command: str,
        frequency_mhz: int,
        epoch: int,
        approvals: List[DispatchApproval],
    ) -> bool:
        with self._lock:
            if (substation_id, epoch) in self._consumed_epochs:
                raise ValueError("Dispatch epoch already executed (replay blocked)")
            if epoch <= self._max_epoch_by_substation.get(substation_id, 0):
                raise ValueError("Dispatch epoch is stale (monotonic epoch required)")
            msg = self._canonical_msg(substation_id, command, frequency_mhz, epoch)
            valid_ops = set()
            for app in approvals:
                if (
                    app.substation_id != substation_id
                    or app.command != command
                    or app.frequency_mhz != frequency_mhz
                    or app.epoch != epoch
                ):
                    continue
                if self._pq_signer is not None:
                    pk = self._operator_pks.get(app.operator_id)
                    if pk is None or app.algorithm != self.mode:
                        continue
                    try:
                        sig_bytes = base64.b64decode(app.mac, validate=True)
                        ok = bool(self._pq_signer.verify(msg, sig_bytes, pk))
                    except Exception:
                        ok = False
                else:
                    key = self._operator_keys.get(app.operator_id)
                    if key is None or app.algorithm != "HMAC-SHA256":
                        continue
                    expected = hmac.new(key, msg, hashlib.sha256).hexdigest()
                    try:
                        ok = hmac.compare_digest(app.mac.encode("utf-8"), expected.encode("utf-8"))
                    except Exception:
                        ok = False
                if ok:
                    valid_ops.add(app.operator_id)

            if len(valid_ops) < self.threshold:
                return False
            self._consumed_epochs.add((substation_id, epoch))
            self._max_epoch_by_substation[substation_id] = epoch
            return True
