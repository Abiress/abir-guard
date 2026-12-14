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
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_VALID_ROLES = {"PROTECTION_RELAY", "SCADA_MASTER", "DER_GATEWAY", "PMU_SYNCHRO"}
_RING_MOD = 1 << 64


@dataclass
class SubstationFrame:
    """Authenticated IEC 62351 / DNP3-SA telecontrol frame."""

    substation_id: str
    role: str
    sequence: int
    timestamp_ms: int
    nonce: str
    ciphertext: str

    def aad(self) -> bytes:
        return f"{self.substation_id}|{self.role}|{self.sequence}|{self.timestamp_ms}".encode(
            "utf-8"
        )


class Iec62351SubstationGuard:
    """Sub-millisecond authenticated encryption and freshness gate for substations."""

    def __init__(
        self,
        session_secret: bytes,
        substation_id: str,
        max_age_ms: int = 2_000,
    ) -> None:
        if len(session_secret) < 16:
            raise ValueError("session_secret must be at least 16 bytes")
        if not substation_id:
            raise ValueError("substation_id must be non-empty")
        if max_age_ms <= 0:
            raise ValueError("max_age_ms must be > 0")
        self.substation_id = substation_id
        self.max_age_ms = max_age_ms
        self._tx_seq = 0
        self._last_rx_seq = 0
        self._lock = threading.RLock()
        self._aead_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"Abir-Guard-IEC62351-Grid-2026",
            info=substation_id.encode("utf-8"),
            backend=default_backend(),
        ).derive(session_secret)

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
        ts = int(time.time() * 1000) if timestamp_ms is None else timestamp_ms
        nonce = secrets.token_bytes(12)
        frame = SubstationFrame(
            substation_id=self.substation_id,
            role=role,
            sequence=seq,
            timestamp_ms=ts,
            nonce=base64.b64encode(nonce).decode("ascii"),
            ciphertext="",
        )
        ct = ChaCha20Poly1305(self._aead_key).encrypt(nonce, payload, frame.aad())
        frame.ciphertext = base64.b64encode(ct).decode("ascii")
        return frame

    def verify_command(self, frame: SubstationFrame, now_ms: Optional[int] = None) -> bytes:
        if frame.substation_id != self.substation_id:
            raise ValueError("Substation ID mismatch")
        if frame.role not in _VALID_ROLES:
            raise ValueError(f"Unsupported grid role: {frame.role}")
        current_ms = int(time.time() * 1000) if now_ms is None else now_ms
        if abs(current_ms - frame.timestamp_ms) > self.max_age_ms:
            raise ValueError("Substation frame expired outside freshness window")
        nonce = base64.b64decode(frame.nonce, validate=True)
        ct = base64.b64decode(frame.ciphertext, validate=True)
        if len(nonce) != 12:
            raise ValueError("Invalid ChaCha20-Poly1305 nonce length")
        with self._lock:
            if frame.sequence <= self._last_rx_seq:
                raise ValueError("Substation replay detected: non-monotonic sequence")
            plaintext = ChaCha20Poly1305(self._aead_key).decrypt(nonce, ct, frame.aad())
            self._last_rx_seq = frame.sequence
            return bytes(plaintext)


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
        if len(meter_ids) < 2 or len(set(meter_ids)) != len(meter_ids):
            raise ValueError("Need at least 2 unique meter_ids")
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
        if reading_wh < 0 or reading_wh >= (1 << 48):
            raise ValueError("reading_wh out of valid 48-bit telemetry range")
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


class MicrogridQuorumGuard:
    """t-of-n threshold authorization for critical black-start & breaker switching."""

    def __init__(self, threshold: int, operator_keys: Dict[str, bytes]) -> None:
        if threshold < 1 or threshold > len(operator_keys):
            raise ValueError("threshold must satisfy 1 <= threshold <= len(operator_keys)")
        for op_id, key in operator_keys.items():
            if not op_id or len(key) < 16:
                raise ValueError(f"Operator '{op_id}' key must be >= 16 bytes")
        self.threshold = threshold
        self._operator_keys = dict(operator_keys)
        self._consumed_epochs: set[Tuple[str, int]] = set()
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
    ) -> DispatchApproval:
        if operator_id not in self._operator_keys:
            raise ValueError(f"Unknown operator_id: {operator_id}")
        msg = self._canonical_msg(substation_id, command, frequency_mhz, epoch)
        mac = hmac.new(self._operator_keys[operator_id], msg, hashlib.sha256).hexdigest()
        return DispatchApproval(
            operator_id=operator_id,
            substation_id=substation_id,
            command=command,
            frequency_mhz=frequency_mhz,
            epoch=epoch,
            mac=mac,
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
                key = self._operator_keys.get(app.operator_id)
                if key is None:
                    continue
                expected = hmac.new(key, msg, hashlib.sha256).hexdigest()
                try:
                    mac_ok = hmac.compare_digest(app.mac.encode("utf-8"), expected.encode("utf-8"))
                except Exception:
                    mac_ok = False
                if mac_ok:
                    valid_ops.add(app.operator_id)

            if len(valid_ops) < self.threshold:
                return False
            self._consumed_epochs.add((substation_id, epoch))
            return True
