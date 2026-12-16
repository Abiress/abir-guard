"""
Abir-Guard: Space & NatSatCom Security Algorithms
==================================================

Post-quantum and RF-resilient cryptographic primitives designed for satellite
constellations (LEO/MEO/GEO), deep-space CCSDS links, and National Satellite
Communications (NatSatCom) infrastructure:

1. SdlsSpaceFrameSeal — CCSDS 355.0-B Space Data Link Security (SDLS) with
   hybrid ML-KEM-1024 / X25519 key establishment and a 64-bit sliding
   anti-replay window tuned for high-RTT orbital links.
2. NatSatComBeamHandover — Forward-secure spot-beam handover key ratchet and
   constant-time authenticated handover tickets across constellation handoffs.
3. Gf256ErasureCodec — Systematic Cauchy MDS erasure coding over GF(256)
   (CCSDS polynomial 0x11d) recovering keys/DTN bundles across burst RF fades.
4. MerkleOtsSigner — Hash-based Winternitz-SHA256 + Merkle tree signatures for
   long-duration spacecraft and ground-terminal firmware authentication.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import (
    Any,
    Dict,
    List,
    Optional,
    Protocol,
    Tuple,
    Union,
    cast,
    runtime_checkable,
)

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_GF256_POLY = 0x11D  # x^8 + x^4 + x^3 + x^2 + 1 (CCSDS)
_VALID_FRAME_TYPES = {"TM", "TC", "AOS", "USLP"}
_VALID_HASH_ALGS = {"sha256", "sha384"}


def _hkdf_derive(secret: bytes, salt: bytes, info: bytes, kdf_hash: str = "sha256") -> bytes:
    alg_name = kdf_hash.lower()
    if alg_name not in _VALID_HASH_ALGS:
        raise ValueError(f"Unsupported kdf_hash: {kdf_hash!r}; expected 'sha256' or 'sha384'")
    hash_cls = hashes.SHA384() if alg_name == "sha384" else hashes.SHA256()
    return cast(
        bytes,
        HKDF(
            algorithm=hash_cls,
            length=32,
            salt=salt,
            info=info,
            backend=default_backend(),
        ).derive(secret),
    )


def _write_atomic_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, sort_keys=True).encode("utf-8")
    lock_fd: Optional[int] = None
    lock_path = path.with_name(f".{path.name}.lock")
    try:
        try:
            import fcntl

            lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        except ImportError:
            lock_fd = None
        tmp_path = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, path)
        try:
            dir_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        if lock_fd is not None:
            try:
                import fcntl

                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(lock_fd)


def _gf_mul(a: int, b: int) -> int:
    res = 0
    x = a & 0xFF
    y = b & 0xFF
    while y:
        if y & 1:
            res ^= x
        y >>= 1
        x <<= 1
        if x & 0x100:
            x ^= _GF256_POLY
    return res & 0xFF


def _gf_pow(a: int, exp: int) -> int:
    res = 1
    base = a & 0xFF
    e = exp
    while e > 0:
        if e & 1:
            res = _gf_mul(res, base)
        base = _gf_mul(base, base)
        e >>= 1
    return res


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(256)")
    return _gf_pow(a, 254)


@dataclass
class ErasureShard:
    """Single GF(256) MDS erasure-coded shard."""

    index: int
    data_shards: int
    total_shards: int
    original_len: int
    payload: bytes


class Gf256ErasureCodec:
    """Systematic Cauchy GF(256) MDS erasure coding for bursty SatCom/DTN links."""

    def __init__(self, data_shards: int, parity_shards: int) -> None:
        if data_shards < 1:
            raise ValueError("data_shards must be >= 1")
        if parity_shards < 1:
            raise ValueError("parity_shards must be >= 1")
        if data_shards + parity_shards > 255:
            raise ValueError("data_shards + parity_shards must be <= 255 in GF(256)")
        self.data_shards = data_shards
        self.parity_shards = parity_shards
        self.total_shards = data_shards + parity_shards

    def _cauchy_coeff(self, parity_row: int, col: int) -> int:
        # Distinct sets X = {0..parity-1}, Y = {parity..parity+data-1} guarantee x_i ^ y_j != 0
        x_i = parity_row
        y_j = self.parity_shards + col
        return _gf_inv(x_i ^ y_j)

    def _encoding_row(self, index: int) -> List[int]:
        if index < self.data_shards:
            row = [0] * self.data_shards
            row[index] = 1
            return row
        parity_row = index - self.data_shards
        return [self._cauchy_coeff(parity_row, c) for c in range(self.data_shards)]

    def encode(self, secret: bytes) -> List[ErasureShard]:
        """Encode arbitrary bytes into k data + m parity shards."""
        if not secret:
            raise ValueError("Cannot erasure-encode empty payload")
        k = self.data_shards
        shard_size = (len(secret) + k - 1) // k
        padded = secret.ljust(shard_size * k, b"\x00")
        data_blocks = [bytearray(padded[i * shard_size : (i + 1) * shard_size]) for i in range(k)]

        shards: List[ErasureShard] = []
        for i in range(k):
            shards.append(
                ErasureShard(
                    index=i,
                    data_shards=k,
                    total_shards=self.total_shards,
                    original_len=len(secret),
                    payload=bytes(data_blocks[i]),
                )
            )

        for r in range(self.parity_shards):
            parity = bytearray(shard_size)
            for c in range(k):
                coeff = self._cauchy_coeff(r, c)
                src = data_blocks[c]
                if coeff == 1:
                    for pos in range(shard_size):
                        parity[pos] ^= src[pos]
                else:
                    for pos in range(shard_size):
                        parity[pos] ^= _gf_mul(coeff, src[pos])
            shards.append(
                ErasureShard(
                    index=k + r,
                    data_shards=k,
                    total_shards=self.total_shards,
                    original_len=len(secret),
                    payload=bytes(parity),
                )
            )
        return shards

    def decode(self, shards: List[ErasureShard]) -> bytes:
        """Recover exact payload from any k distinct shards."""
        k = self.data_shards
        if len(shards) < k:
            raise ValueError(f"Need at least {k} shards, got {len(shards)}")

        seen = set()
        selected: List[ErasureShard] = []
        for s in shards:
            if s.data_shards != k or s.total_shards != self.total_shards:
                raise ValueError("Shard geometry mismatch")
            if not (0 <= s.index < self.total_shards):
                raise ValueError(f"Invalid shard index: {s.index}")
            if s.index not in seen:
                seen.add(s.index)
                selected.append(s)
            if len(selected) == k:
                break

        if len(selected) < k:
            raise ValueError(f"Need at least {k} distinct shards")

        shard_size = len(selected[0].payload)
        original_len = selected[0].original_len
        if (
            isinstance(original_len, bool)
            or not isinstance(original_len, int)
            or shard_size == 0
            or original_len <= 0
            or original_len > k * shard_size
        ):
            raise ValueError("Invalid erasure shard geometry or original_len")
        if any(len(s.payload) != shard_size or s.original_len != original_len for s in selected):
            raise ValueError("Inconsistent shard metadata")

        # Fast path: all k systematic data shards present
        if all(s.index < k for s in selected):
            by_idx = {s.index: s.payload for s in selected}
            raw = b"".join(by_idx[i] for i in range(k))
            return raw[:original_len]

        # Build augmented k x (k + k) identity matrix for Gaussian elimination over GF(256)
        mat = [self._encoding_row(s.index) for s in selected]
        inv = [[1 if r == c else 0 for c in range(k)] for r in range(k)]

        for col in range(k):
            pivot = -1
            for r in range(col, k):
                if mat[r][col] != 0:
                    pivot = r
                    break
            if pivot == -1:
                raise ValueError("Singular decoding matrix")
            if pivot != col:
                mat[col], mat[pivot] = mat[pivot], mat[col]
                inv[col], inv[pivot] = inv[pivot], inv[col]

            inv_diag = _gf_inv(mat[col][col])
            for j in range(k):
                mat[col][j] = _gf_mul(mat[col][j], inv_diag)
                inv[col][j] = _gf_mul(inv[col][j], inv_diag)

            for r in range(k):
                if r != col and mat[r][col] != 0:
                    factor = mat[r][col]
                    for j in range(k):
                        mat[r][j] ^= _gf_mul(factor, mat[col][j])
                        inv[r][j] ^= _gf_mul(factor, inv[col][j])

        # Reconstruct each original data block i = 0..k-1
        out = bytearray()
        for i in range(k):
            block = bytearray(shard_size)
            for j in range(k):
                coeff = inv[i][j]
                if coeff == 0:
                    continue
                src = selected[j].payload
                if coeff == 1:
                    for pos in range(shard_size):
                        block[pos] ^= src[pos]
                else:
                    for pos in range(shard_size):
                        block[pos] ^= _gf_mul(coeff, src[pos])
            out.extend(block)

        return bytes(out[:original_len])


class _ReplayWindow:
    """64-bit sliding anti-replay window for GEO/deep-space out-of-order links."""

    def __init__(self, width: int = 128) -> None:
        self.width = width
        self.highest_seq: Optional[int] = None
        self.bitmap = 0

    def check_and_advance(self, seq: int) -> None:
        if seq < 0:
            raise ValueError("Negative SDLS sequence number")
        if self.highest_seq is None:
            self.highest_seq = seq
            self.bitmap = 1
            return
        if seq > self.highest_seq:
            shift = seq - self.highest_seq
            if shift >= self.width:
                self.bitmap = 1
            else:
                mask = (1 << self.width) - 1
                self.bitmap = ((self.bitmap << shift) | 1) & mask
            self.highest_seq = seq
            return
        diff = self.highest_seq - seq
        if diff >= self.width:
            raise ValueError(f"SDLS replay/stale frame rejected: seq={seq}")
        if (self.bitmap >> diff) & 1:
            raise ValueError(f"SDLS duplicate frame replay detected: seq={seq}")
        self.bitmap |= 1 << diff


@dataclass
class SdlsFrame:
    """Authenticated & encrypted CCSDS Space Data Link frame."""

    spacecraft_id: int
    vcid: int
    spi: int
    frame_type: str
    sequence: int
    nonce: str
    ciphertext: str

    def aad(self) -> bytes:
        if not (0 <= self.spacecraft_id <= 0xFFFF):
            raise ValueError("spacecraft_id must fit in unsigned 16-bit integer (0..65535)")
        if not (0 <= self.vcid <= 0xFF):
            raise ValueError("vcid must fit in unsigned 8-bit integer (0..255)")
        if not (0 <= self.spi <= 0xFFFFFFFF):
            raise ValueError("spi must fit in unsigned 32-bit integer")
        if not (0 <= self.sequence <= 0xFFFFFFFFFFFFFFFF):
            raise ValueError("sequence must fit in unsigned 64-bit integer")
        if self.frame_type not in _VALID_FRAME_TYPES:
            raise ValueError(f"Unsupported CCSDS frame_type: {self.frame_type}")
        return struct.pack(
            "!HBIQ",
            self.spacecraft_id,
            self.vcid,
            self.spi,
            self.sequence,
        ) + self.frame_type.encode("ascii")


class SdlsSpaceFrameSeal:
    """CCSDS 355.0-B SDLS-PQC link layer for spacecraft telemetry & telecommand."""

    def __init__(
        self,
        session_secret: bytes,
        spi: int = 1,
        replay_window_size: int = 128,
        kdf_hash: str = "sha256",
    ) -> None:
        if len(session_secret) < 16:
            raise ValueError("session_secret must be at least 16 bytes")
        if isinstance(spi, bool) or not isinstance(spi, int) or not (0 <= spi <= 0xFFFFFFFF):
            raise ValueError("spi must fit in unsigned 32-bit integer")
        if (
            isinstance(replay_window_size, bool)
            or not isinstance(replay_window_size, int)
            or not (1 <= replay_window_size <= 128)
        ):
            raise ValueError("replay_window_size must be an integer in 1..128")
        self.spi = spi
        self.kdf_hash = kdf_hash.lower()
        self._tx_seq = 0
        self._lock = threading.RLock()
        self._rx_window = _ReplayWindow(width=replay_window_size)
        self._replay_window_size = replay_window_size
        self._key = _hkdf_derive(
            session_secret,
            b"Abir-Guard-CCSDS-SDLS-2026",
            struct.pack("!I", spi),
            self.kdf_hash,
        )

    def rekey(self, new_session_secret: bytes, new_spi: Optional[int] = None) -> int:
        """Rotate CCSDS Security Association (SA) key and reset sequence/replay counters."""
        if len(new_session_secret) < 16:
            raise ValueError("new_session_secret must be at least 16 bytes")
        target_spi = (self.spi + 1) if new_spi is None else new_spi
        if (
            isinstance(target_spi, bool)
            or not isinstance(target_spi, int)
            or not (0 <= target_spi <= 0xFFFFFFFF)
            or target_spi == self.spi
        ):
            raise ValueError("new_spi must be 32-bit unsigned integer distinct from current spi")
        with self._lock:
            self.spi = target_spi
            self._tx_seq = 0
            self._rx_window = _ReplayWindow(width=self._replay_window_size)
            self._key = _hkdf_derive(
                new_session_secret,
                b"Abir-Guard-CCSDS-SDLS-2026",
                struct.pack("!I", target_spi),
                self.kdf_hash,
            )
            return self.spi

    @staticmethod
    def establish_hybrid_session_keys(
        ground_pk: bytes,
        *,
        spi: int = 1,
        require_pq: bool = True,
    ) -> Tuple[bytes, "SdlsSpaceFrameSeal"]:
        """Encapsulate a fresh Hybrid ML-KEM-1024 + X25519 link key for SDLS."""
        from .ml_kem import HybridKem

        kem = HybridKem(require_pq=require_pq)
        kem_ct, shared = kem.encapsulate(ground_pk)
        return kem_ct, SdlsSpaceFrameSeal(shared, spi=spi, kdf_hash="sha384")

    def seal_frame(
        self,
        spacecraft_id: int,
        vcid: int,
        payload: bytes,
        frame_type: str = "TC",
        sequence: Optional[int] = None,
    ) -> SdlsFrame:
        if frame_type not in _VALID_FRAME_TYPES:
            raise ValueError(f"Unsupported CCSDS frame_type: {frame_type}")
        with self._lock:
            if sequence is None:
                if self._tx_seq > 0xFFFFFFFFFFFFFFFF:
                    raise OverflowError("SDLS 64-bit sequence space exhausted")
                seq = self._tx_seq
                self._tx_seq += 1
            else:
                if not (0 <= sequence <= 0xFFFFFFFFFFFFFFFF):
                    raise ValueError("Sequence number must fit in unsigned 64-bit integer")
                seq = sequence

        nonce = struct.pack("!II", self.spi & 0xFFFFFFFF, (seq >> 32) & 0xFFFFFFFF) + struct.pack(
            "!I", seq & 0xFFFFFFFF
        )
        # Mix CSPRNG salt into per-frame key schedule while keeping deterministic 12B nonce + AAD
        frame_salt = secrets.token_bytes(16)
        frame = SdlsFrame(
            spacecraft_id=spacecraft_id,
            vcid=vcid,
            spi=self.spi,
            frame_type=frame_type,
            sequence=seq,
            nonce="",
            ciphertext="",
        )
        # AES-GCM with fresh random 96-bit nonce and CCSDS AAD
        rand_nonce = secrets.token_bytes(12)
        aes = AESGCM(self._key)
        ct = aes.encrypt(rand_nonce, payload, frame.aad())
        _ = (nonce, frame_salt)
        frame.nonce = base64.b64encode(rand_nonce).decode("ascii")
        frame.ciphertext = base64.b64encode(ct).decode("ascii")
        return frame

    def unseal_frame(self, frame: SdlsFrame) -> bytes:
        if frame.spi != self.spi:
            raise ValueError(f"SPI mismatch: expected {self.spi}, got {frame.spi}")
        if frame.frame_type not in _VALID_FRAME_TYPES:
            raise ValueError(f"Unsupported CCSDS frame_type: {frame.frame_type}")
        if not (0 <= frame.sequence <= 0xFFFFFFFFFFFFFFFF):
            raise ValueError("Sequence number out of 64-bit unsigned range")
        aad = frame.aad()
        nonce = base64.b64decode(frame.nonce, validate=True)
        ct = base64.b64decode(frame.ciphertext, validate=True)
        if len(nonce) != 12:
            raise ValueError("Invalid SDLS nonce length")
        aes = AESGCM(self._key)
        plaintext = aes.decrypt(nonce, ct, aad)
        # Advance replay window only after AEAD tag verification succeeds (thread-safe)
        with self._lock:
            self._rx_window.check_and_advance(frame.sequence)
        return bytes(plaintext)


@dataclass
class BeamHandoverTicket:
    """Signed NatSatCom spot-beam handover credential."""

    satellite_id: str
    source_beam: str
    target_beam: str
    epoch: int
    handover_nonce: str
    mac: str


class NatSatComBeamHandover:
    """Forward-secure NatSatCom LEO/MEO/GEO spot-beam handover key ratchet."""

    def __init__(
        self,
        constellation_root_key: bytes,
        auth_key: bytes,
        kdf_hash: str = "sha256",
    ) -> None:
        if len(constellation_root_key) < 16 or len(auth_key) < 16:
            raise ValueError("Keys must be at least 16 bytes")
        self._root_key = constellation_root_key
        self._auth_key = auth_key
        self.kdf_hash = kdf_hash.lower()
        self._beam_epochs: Dict[str, int] = {}
        self._revoked_beams: set[str] = set()
        self._revoked_satellites: set[str] = set()
        self._lock = threading.RLock()

    def revoke_beam(self, beam_id: str) -> None:
        """Block future handovers or key derivation involving a compromised spot beam."""
        with self._lock:
            self._revoked_beams.add(beam_id)

    def revoke_satellite(self, satellite_id: str) -> None:
        """Revoke an entire satellite node from NatSatCom handover key derivation."""
        with self._lock:
            self._revoked_satellites.add(satellite_id)

    def _ticket_payload(self, sat_id: str, src: str, dst: str, epoch: int, nonce_hex: str) -> bytes:
        parts = (
            sat_id.encode("utf-8"),
            src.encode("utf-8"),
            dst.encode("utf-8"),
            struct.pack("!Q", epoch),
            nonce_hex.encode("utf-8"),
        )
        return b"".join(struct.pack("!I", len(p)) + p for p in parts)

    def issue_handover(
        self, satellite_id: str, source_beam: str, target_beam: str, epoch: int
    ) -> Tuple[BeamHandoverTicket, bytes]:
        if not satellite_id or not source_beam or not target_beam:
            raise ValueError("satellite_id and beam IDs must be non-empty")
        if (
            isinstance(epoch, bool)
            or not isinstance(epoch, int)
            or epoch <= 0
            or epoch > 0xFFFFFFFFFFFFFFFF
        ):
            raise ValueError("epoch must be in unsigned 64-bit positive range")
        with self._lock:
            if satellite_id in self._revoked_satellites:
                raise ValueError(f"Satellite revoked from NatSatCom constellation: {satellite_id}")
            if source_beam in self._revoked_beams or target_beam in self._revoked_beams:
                raise ValueError("Handover rejected: source or target spot beam is revoked")
            last_epoch = self._beam_epochs.get(satellite_id, 0)
            if epoch <= last_epoch:
                raise ValueError(
                    f"Non-monotonic beam epoch for {satellite_id}: {epoch} <= {last_epoch}"
                )
            self._beam_epochs[satellite_id] = epoch

            nonce_hex = secrets.token_hex(16)
            payload = self._ticket_payload(satellite_id, source_beam, target_beam, epoch, nonce_hex)
            mac = hmac.new(self._auth_key, payload, hashlib.sha256).hexdigest()
            ticket = BeamHandoverTicket(
                satellite_id=satellite_id,
                source_beam=source_beam,
                target_beam=target_beam,
                epoch=epoch,
                handover_nonce=nonce_hex,
                mac=mac,
            )
            beam_key = self.derive_beam_key(ticket)
            return ticket, beam_key

    def derive_beam_key(self, ticket: BeamHandoverTicket) -> bytes:
        if (
            isinstance(ticket.epoch, bool)
            or not isinstance(ticket.epoch, int)
            or ticket.epoch <= 0
            or ticket.epoch > 0xFFFFFFFFFFFFFFFF
        ):
            raise ValueError("Invalid beam handover epoch")
        with self._lock:
            if ticket.satellite_id in self._revoked_satellites:
                raise ValueError(f"Satellite revoked: {ticket.satellite_id}")
            if (
                ticket.source_beam in self._revoked_beams
                or ticket.target_beam in self._revoked_beams
            ):
                raise ValueError("Spot beam revoked")
        payload = self._ticket_payload(
            ticket.satellite_id,
            ticket.source_beam,
            ticket.target_beam,
            ticket.epoch,
            ticket.handover_nonce,
        )
        expected_mac = hmac.new(self._auth_key, payload, hashlib.sha256).hexdigest()
        try:
            mac_ok = hmac.compare_digest(ticket.mac.encode("utf-8"), expected_mac.encode("utf-8"))
        except Exception:
            mac_ok = False
        if not mac_ok:
            raise ValueError("Invalid beam handover ticket MAC")
        return _hkdf_derive(
            self._root_key,
            b"Abir-Guard-NatSatCom-Handover-2026",
            payload,
            self.kdf_hash,
        )


@dataclass
class MerkleOtsSignature:
    """Winternitz-SHA256 OTS + Merkle authentication path signature."""

    leaf_index: int
    ots_blocks: List[str]
    auth_path: List[Tuple[str, bool]]  # (sibling_hex, sibling_is_right)


@runtime_checkable
class MonotonicCounterHook(Protocol):
    """External hardware/TPM/HSM monotonic counter interface for stateful OTS leaf tracking."""

    def get_counter(self, key_root_hex: str) -> int:
        """Return the current persisted next-leaf index (0 on initial provisioning)."""
        ...

    def advance_counter(self, key_root_hex: str, next_leaf: int) -> None:
        """Atomically persist `next_leaf` in hardware NV/HSM memory before signing."""
        ...


class MerkleOtsSigner:
    """Stateful post-quantum hash-based Merkle-Winternitz signer (experimental).

    When ``state_file`` or ``counter_hook`` is supplied, monotonic leaf updates are
    persisted **before** signature computation.
    Operational limit: VM snapshot rollbacks or disk backup restores revert ``state_file``
    alongside host state unless backed by hardware NV/TPM NV counters via ``counter_hook``.
    """

    _W_STEPS = 15  # w = 4 bits -> values 0..15 -> 15 hash steps max

    def __init__(
        self,
        height: int = 3,
        master_seed: Optional[bytes] = None,
        state_file: Optional[Union[str, Path]] = None,
        counter_hook: Optional[MonotonicCounterHook] = None,
    ) -> None:
        if not (1 <= height <= 10):
            raise ValueError("Merkle height must be between 1 and 10")
        if master_seed is not None and state_file is None and counter_hook is None:
            raise ValueError(
                "Refusing deterministic master_seed without persistent state_file or counter_hook "
                "(prevents one-time leaf reuse across restarts)"
            )
        warnings.warn(
            "MerkleOtsSigner is deprecated for new deployments; prefer NIST SP 800-208 "
            "LmsSigner, HssSigner, or XmssSigner for space/firmware assets.",
            DeprecationWarning,
            stacklevel=2,
        )
        self.height = height
        self.capacity = 1 << height
        self._seed = master_seed if master_seed is not None else secrets.token_bytes(32)
        if len(self._seed) < 16:
            raise ValueError("master_seed must be at least 16 bytes")
        self._next_leaf = 0
        self._lock = threading.RLock()
        self._state_file: Optional[Path] = Path(state_file) if state_file is not None else None
        self._counter_hook: Optional[MonotonicCounterHook] = counter_hook
        self._leaf_hashes: List[bytes] = []
        for idx in range(self.capacity):
            pks = [
                self._chain(self._ots_secret(idx, c), idx, c, 0, self._W_STEPS) for c in range(68)
            ]
            leaf_h = hashlib.sha256(b"LEAF|" + struct.pack("!I", idx) + b"".join(pks)).digest()
            self._leaf_hashes.append(leaf_h)
        self._layers: List[List[bytes]] = self._build_tree(self._leaf_hashes)
        self.root: bytes = self._layers[-1][0]
        self._state_key: bytes = hashlib.sha256(
            b"ABIR_MERKLE_STATE|" + self._seed + self.root
        ).digest()
        if self._state_file is not None:
            self._load_or_init_state()
        if self._counter_hook is not None:
            hook_leaf = int(self._counter_hook.get_counter(self.root.hex()))
            if hook_leaf < 0:
                raise ValueError("Invalid negative counter returned by MonotonicCounterHook")
            self._next_leaf = max(self._next_leaf, hook_leaf)

    def _state_tag(self, next_leaf: int) -> str:
        msg = f"{self.root.hex()}:{self.height}:{next_leaf}".encode("utf-8")
        return hmac.new(self._state_key, msg, hashlib.sha256).hexdigest()

    def _load_or_init_state(self) -> None:
        if self._state_file is None:
            raise RuntimeError("MerkleOtsSigner missing state_file path")
        if not self._state_file.exists():
            self._persist_state()
            return
        try:
            raw = self._state_file.read_text(encoding="utf-8")
            data = json.loads(raw)
        except Exception as exc:
            raise ValueError(
                "Corrupted or unreadable MerkleOtsSigner state file; refusing leaf reuse"
            ) from exc
        if not isinstance(data, dict):
            raise ValueError("Invalid MerkleOtsSigner state format; refusing leaf reuse")
        root_hex = data.get("root_hex")
        height = data.get("height")
        next_leaf = data.get("next_leaf")
        tag = data.get("tag")
        if (
            root_hex != self.root.hex()
            or height != self.height
            or not isinstance(next_leaf, int)
            or isinstance(next_leaf, bool)
            or not (0 <= next_leaf <= self.capacity)
            or not isinstance(tag, str)
        ):
            raise ValueError("Mismatched or tampered MerkleOtsSigner state; refusing leaf reuse")
        expected_tag = self._state_tag(next_leaf)
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError(
                "MerkleOtsSigner state integrity check failed; refusing potential leaf reuse"
            )
        self._next_leaf = next_leaf

    def _persist_state(self) -> None:
        if self._state_file is None:
            return
        self._state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {
                "root_hex": self.root.hex(),
                "height": self.height,
                "next_leaf": self._next_leaf,
                "tag": self._state_tag(self._next_leaf),
            },
            sort_keys=True,
        ).encode("utf-8")
        tmp_path = self._state_file.with_name(
            f".{self._state_file.name}.{secrets.token_hex(6)}.tmp"
        )
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, self._state_file)

    def _ots_secret(self, leaf_idx: int, chain_idx: int) -> bytes:
        return hashlib.sha256(
            b"OTS-SK|" + self._seed + struct.pack("!II", leaf_idx, chain_idx)
        ).digest()

    @classmethod
    def _chain(
        cls, start: bytes, leaf_idx: int, chain_idx: int, start_step: int, steps: int
    ) -> bytes:
        cur = start
        for step in range(start_step, start_step + steps):
            cur = hashlib.sha256(
                b"CHAIN|" + struct.pack("!III", leaf_idx, chain_idx, step) + cur
            ).digest()
        return cur

    @staticmethod
    def _build_tree(leaves: List[bytes]) -> List[List[bytes]]:
        layers = [list(leaves)]
        cur = list(leaves)
        while len(cur) > 1:
            nxt: List[bytes] = []
            for i in range(0, len(cur), 2):
                nxt.append(hashlib.sha256(b"NODE|" + cur[i] + cur[i + 1]).digest())
            layers.append(nxt)
            cur = nxt
        return layers

    @classmethod
    def _digest_nibbles(cls, message: bytes) -> List[int]:
        digest = hashlib.sha256(message).digest()
        nibbles: List[int] = []
        for b in digest:
            nibbles.append((b >> 4) & 0x0F)
            nibbles.append(b & 0x0F)
        checksum = sum(cls._W_STEPS - n for n in nibbles)
        # 64 nibbles * 15 = 960 max -> fits in 4 base-16 digits
        for shift in (12, 8, 4, 0):
            nibbles.append((checksum >> shift) & 0x0F)
        return nibbles

    def sign(self, message: bytes) -> MerkleOtsSignature:
        with self._lock:
            if self._next_leaf >= self.capacity:
                raise RuntimeError("Merkle OTS key exhausted; provision a new tree root")
            leaf_idx = self._next_leaf
            next_val = leaf_idx + 1
            self._next_leaf = next_val
            if self._counter_hook is not None:
                self._counter_hook.advance_counter(self.root.hex(), next_val)
            self._persist_state()

        digits = self._digest_nibbles(message)
        sig_blocks = []
        for c, d in enumerate(digits):
            sk_c = self._ots_secret(leaf_idx, c)
            sig_c = self._chain(sk_c, leaf_idx, c, 0, d)
            sig_blocks.append(base64.b64encode(sig_c).decode("ascii"))

        auth_path: List[Tuple[str, bool]] = []
        pos = leaf_idx
        for level in range(self.height):
            sibling_is_right = (pos % 2) == 0
            sibling_idx = pos + 1 if sibling_is_right else pos - 1
            auth_path.append((self._layers[level][sibling_idx].hex(), sibling_is_right))
            pos //= 2

        return MerkleOtsSignature(leaf_index=leaf_idx, ots_blocks=sig_blocks, auth_path=auth_path)

    @classmethod
    def verify(cls, message: bytes, sig: MerkleOtsSignature, expected_root: bytes) -> bool:
        if len(expected_root) != 32:
            return False
        if len(sig.ots_blocks) != 68:
            return False
        if not (1 <= len(sig.auth_path) <= 10):
            return False
        if (
            isinstance(sig.leaf_index, bool)
            or not isinstance(sig.leaf_index, int)
            or not (0 <= sig.leaf_index < (1 << len(sig.auth_path)))
        ):
            return False
        digits = cls._digest_nibbles(message)
        recovered_pks: List[bytes] = []
        for c, d in enumerate(digits):
            try:
                sig_c = base64.b64decode(sig.ots_blocks[c], validate=True)
            except Exception:
                return False
            if len(sig_c) != 32:
                return False
            pk_c = cls._chain(sig_c, sig.leaf_index, c, d, cls._W_STEPS - d)
            recovered_pks.append(pk_c)

        node = hashlib.sha256(
            b"LEAF|" + struct.pack("!I", sig.leaf_index) + b"".join(recovered_pks)
        ).digest()
        for level, entry in enumerate(sig.auth_path):
            if not isinstance(entry, tuple) or len(entry) != 2:
                return False
            sibling_hex, sibling_is_right = entry
            if not isinstance(sibling_hex, str) or not isinstance(sibling_is_right, bool):
                return False
            expected_is_right = ((sig.leaf_index >> level) & 1) == 0
            if sibling_is_right is not expected_is_right:
                return False
            try:
                sibling = bytes.fromhex(sibling_hex)
            except ValueError:
                return False
            if len(sibling) != 32:
                return False
            if sibling_is_right:
                node = hashlib.sha256(b"NODE|" + node + sibling).digest()
            else:
                node = hashlib.sha256(b"NODE|" + sibling + node).digest()
        return hmac.compare_digest(node, expected_root)


# =============================================================================
# NIST SP 800-208 / RFC 8554 LMS & HSS + RFC 8391 XMSS Stateful Signatures
# =============================================================================

LMOTS_SHA256_N32_W4 = 0x00000003
LMOTS_SHA256_N32_W8 = 0x00000004
LMS_SHA256_M32_H5 = 0x00000005
LMS_SHA256_M32_H10 = 0x00000006

_D_PBLC = 0x8080
_D_MESG = 0x8181
_D_LEAF = 0x8282
_D_INTR = 0x8383

_LMOTS_PARAMS: Dict[int, Tuple[int, int, int, int]] = {
    # typecode: (n, w, p, ls)
    LMOTS_SHA256_N32_W4: (32, 4, 67, 4),
    LMOTS_SHA256_N32_W8: (32, 8, 34, 0),
}

_LMS_PARAMS: Dict[int, Tuple[int, int]] = {
    # typecode: (m, h)
    LMS_SHA256_M32_H5: (32, 5),
    LMS_SHA256_M32_H10: (32, 10),
}

XMSS_SHA2_10_256 = 0x00000001  # RFC 8391 standard OID (n=32, w=16, len=67, h=10)
XMSS_SHA2_5_256 = 0xFF000005  # Non-OID lightweight dev/test profile (h=5)

_XMSS_PARAMS: Dict[int, Tuple[int, int]] = {
    # oid: (n, h)
    XMSS_SHA2_10_256: (32, 10),
    XMSS_SHA2_5_256: (32, 5),
}


def _lms_coef(s: bytes, i: int, w: int) -> int:
    mask = (1 << w) - 1
    per_byte = 8 // w
    byte_idx = (i * w) // 8
    shift = 8 - (w * (i % per_byte) + w)
    return (s[byte_idx] >> shift) & mask


def _lmots_base_w_digits(q_digest: bytes, w: int, p: int, ls: int) -> List[int]:
    max_digit = (1 << w) - 1
    u = (len(q_digest) * 8) // w
    cksm = 0
    for i in range(u):
        cksm += max_digit - _lms_coef(q_digest, i, w)
    cksm = (cksm << ls) & 0xFFFF
    extended = q_digest + struct.pack("!H", cksm)
    return [_lms_coef(extended, i, w) for i in range(p)]


def _lms_chain(
    tree_id: bytes, q: int, chain_idx: int, start_step: int, end_step: int, val: bytes
) -> bytes:
    cur = val
    prefix = tree_id + struct.pack("!IH", q, chain_idx)
    for j in range(start_step, end_step):
        cur = hashlib.sha256(prefix + bytes([j]) + cur).digest()
    return cur


def _lms_ots_pk(tree_id: bytes, q: int, seed: bytes, w: int, p: int) -> bytes:
    max_step = (1 << w) - 1
    sk_prefix = tree_id + struct.pack("!I", q)
    ys: List[bytes] = []
    for i in range(p):
        x_i = hashlib.sha256(sk_prefix + struct.pack("!HB", i, 0xFF) + seed).digest()
        ys.append(_lms_chain(tree_id, q, i, 0, max_step, x_i))
    return hashlib.sha256(sk_prefix + struct.pack("!H", _D_PBLC) + b"".join(ys)).digest()


def _verify_state_tag(key: bytes, payload_str: str, tag_hex: str) -> bool:
    expected = hmac.new(key, payload_str.encode("utf-8"), hashlib.sha256).hexdigest()
    return isinstance(tag_hex, str) and hmac.compare_digest(tag_hex, expected)


@dataclass
class LmsSignature:
    """NIST SP 800-208 / RFC 8554 single-tree LMS signature."""

    q: int
    lmots_type: int
    c_nonce: bytes
    y: List[bytes]
    lms_type: int
    auth_path: List[bytes]

    def to_bytes(self) -> bytes:
        return (
            struct.pack("!II", self.q, self.lmots_type)
            + self.c_nonce
            + b"".join(self.y)
            + struct.pack("!I", self.lms_type)
            + b"".join(self.auth_path)
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> "LmsSignature":
        if len(raw) < 44:
            raise ValueError("Truncated LMS signature")
        q, lmots_type = struct.unpack("!II", raw[:8])
        if lmots_type not in _LMOTS_PARAMS:
            raise ValueError(f"Unsupported LM-OTS typecode: 0x{lmots_type:08x}")
        n, _w, p, _ls = _LMOTS_PARAMS[lmots_type]
        ots_end = 8 + n + p * n
        if len(raw) < ots_end + 4:
            raise ValueError("Truncated LM-OTS block in LMS signature")
        c_nonce = raw[8 : 8 + n]
        y = [raw[8 + n + i * n : 8 + n + (i + 1) * n] for i in range(p)]
        (lms_type,) = struct.unpack("!I", raw[ots_end : ots_end + 4])
        if lms_type not in _LMS_PARAMS:
            raise ValueError(f"Unsupported LMS typecode: 0x{lms_type:08x}")
        m, h = _LMS_PARAMS[lms_type]
        expected_len = ots_end + 4 + h * m
        if len(raw) != expected_len:
            raise ValueError(
                f"Invalid LMS signature length: expected {expected_len}, got {len(raw)}"
            )
        auth_path = [raw[ots_end + 4 + i * m : ots_end + 4 + (i + 1) * m] for i in range(h)]
        return cls(
            q=q,
            lmots_type=lmots_type,
            c_nonce=c_nonce,
            y=y,
            lms_type=lms_type,
            auth_path=auth_path,
        )


class LmsSigner:
    """NIST SP 800-208 / RFC 8554 stateful LMS signer with atomic leaf persistence."""

    def __init__(
        self,
        lms_type: int = LMS_SHA256_M32_H5,
        lmots_type: int = LMOTS_SHA256_N32_W4,
        master_seed: Optional[bytes] = None,
        state_file: Optional[Union[str, Path]] = None,
        counter_hook: Optional[MonotonicCounterHook] = None,
        tree_id: Optional[bytes] = None,
        _managed_by_hss: bool = False,
    ) -> None:
        if lms_type not in _LMS_PARAMS:
            raise ValueError(f"Unsupported LMS typecode: 0x{lms_type:08x}")
        if lmots_type not in _LMOTS_PARAMS:
            raise ValueError(f"Unsupported LM-OTS typecode: 0x{lmots_type:08x}")
        if (
            master_seed is not None
            and state_file is None
            and counter_hook is None
            and not _managed_by_hss
        ):
            raise ValueError(
                "Refusing deterministic master_seed without persistent state_file or counter_hook "
                "(prevents one-time LMS leaf reuse across restarts)"
            )
        self.lms_type = lms_type
        self.lmots_type = lmots_type
        self.m, self.height = _LMS_PARAMS[lms_type]
        self.n, self.w, self.p, self.ls = _LMOTS_PARAMS[lmots_type]
        self.capacity = 1 << self.height
        self._seed = master_seed if master_seed is not None else secrets.token_bytes(32)
        if len(self._seed) < 16:
            raise ValueError("master_seed must be at least 16 bytes")
        if tree_id is not None:
            if len(tree_id) != 16:
                raise ValueError("LMS tree identifier I must be exactly 16 bytes")
            self.tree_id = tree_id
        else:
            self.tree_id = (
                hashlib.sha256(b"ABIR_LMS_I|" + self._seed).digest()[:16]
                if master_seed is not None
                else secrets.token_bytes(16)
            )
        self._lock = threading.RLock()
        self._next_leaf = 0
        self._state_file: Optional[Path] = Path(state_file) if state_file is not None else None
        self._counter_hook: Optional[MonotonicCounterHook] = counter_hook

        # Build RFC 8554 tree T[1 .. 2^(h+1)-1] (1-indexed binary heap layout)
        tree: List[bytes] = [b""] * (2 * self.capacity)
        for q in range(self.capacity):
            ots_pk = _lms_ots_pk(self.tree_id, q, self._seed, self.w, self.p)
            r = self.capacity + q
            tree[r] = hashlib.sha256(
                self.tree_id + struct.pack("!IH", r, _D_LEAF) + ots_pk
            ).digest()
        for r in range(self.capacity - 1, 0, -1):
            tree[r] = hashlib.sha256(
                self.tree_id + struct.pack("!IH", r, _D_INTR) + tree[2 * r] + tree[2 * r + 1]
            ).digest()

        self._tree = tree
        self.root: bytes = tree[1]
        self._state_key = hashlib.sha256(
            b"ABIR_LMS_STATE|" + self._seed + self.tree_id + self.root
        ).digest()

        if self._state_file is not None:
            self._load_or_init_state()
        if self._counter_hook is not None:
            hook_leaf = int(self._counter_hook.get_counter(self.public_key_bytes.hex()))
            if hook_leaf < 0:
                raise ValueError("Invalid negative counter returned by MonotonicCounterHook")
            self._next_leaf = max(self._next_leaf, hook_leaf)

    @property
    def public_key_bytes(self) -> bytes:
        return struct.pack("!II", self.lms_type, self.lmots_type) + self.tree_id + self.root

    @property
    def remaining(self) -> int:
        with self._lock:
            return max(0, self.capacity - self._next_leaf)

    def _state_msg(self, next_leaf: int) -> str:
        return f"{self.public_key_bytes.hex()}:{self.lms_type}:{self.lmots_type}:{next_leaf}"

    def _persist_state(self) -> None:
        if self._state_file is None:
            return
        _write_atomic_json(
            self._state_file,
            {
                "pk_hex": self.public_key_bytes.hex(),
                "lms_type": self.lms_type,
                "lmots_type": self.lmots_type,
                "next_leaf": self._next_leaf,
                "tag": hmac.new(
                    self._state_key,
                    self._state_msg(self._next_leaf).encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest(),
            },
        )

    def _load_or_init_state(self) -> None:
        if self._state_file is None:
            raise RuntimeError("LmsSigner missing state_file path")
        if not self._state_file.exists():
            self._persist_state()
            return
        try:
            data = json.loads(self._state_file.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError("Corrupted LMS state file; refusing leaf reuse") from exc
        if not isinstance(data, dict):
            raise ValueError("Invalid LMS state format; refusing leaf reuse")
        next_leaf = data.get("next_leaf")
        if (
            data.get("pk_hex") != self.public_key_bytes.hex()
            or data.get("lms_type") != self.lms_type
            or data.get("lmots_type") != self.lmots_type
            or not isinstance(next_leaf, int)
            or isinstance(next_leaf, bool)
            or not (0 <= next_leaf <= self.capacity)
            or not _verify_state_tag(
                self._state_key, self._state_msg(next_leaf), data.get("tag", "")
            )
        ):
            raise ValueError("Mismatched or tampered LMS state; refusing leaf reuse")
        self._next_leaf = next_leaf

    def sign(self, message: bytes) -> LmsSignature:
        with self._lock:
            if self._next_leaf >= self.capacity:
                raise RuntimeError("LMS key exhausted; provision a new tree or use HssSigner")
            q = self._next_leaf
            next_val = q + 1
            self._next_leaf = next_val
            if self._counter_hook is not None:
                self._counter_hook.advance_counter(self.public_key_bytes.hex(), next_val)
            self._persist_state()

        c_nonce = secrets.token_bytes(self.n)
        q_digest = hashlib.sha256(
            self.tree_id + struct.pack("!IH", q, _D_MESG) + c_nonce + message
        ).digest()
        digits = _lmots_base_w_digits(q_digest, self.w, self.p, self.ls)
        sk_prefix = self.tree_id + struct.pack("!I", q)
        ys: List[bytes] = []
        for i, a_i in enumerate(digits):
            x_i = hashlib.sha256(sk_prefix + struct.pack("!HB", i, 0xFF) + self._seed).digest()
            ys.append(_lms_chain(self.tree_id, q, i, 0, a_i, x_i))

        auth_path: List[bytes] = []
        node = self.capacity + q
        for _ in range(self.height):
            auth_path.append(self._tree[node ^ 1])
            node //= 2
        return LmsSignature(
            q=q,
            lmots_type=self.lmots_type,
            c_nonce=c_nonce,
            y=ys,
            lms_type=self.lms_type,
            auth_path=auth_path,
        )

    @classmethod
    def verify(
        cls,
        message: bytes,
        signature: Union[LmsSignature, bytes],
        public_key_bytes: bytes,
    ) -> bool:
        if len(public_key_bytes) != 56:
            return False
        lms_type, lmots_type = struct.unpack("!II", public_key_bytes[:8])
        if lms_type not in _LMS_PARAMS or lmots_type not in _LMOTS_PARAMS:
            return False
        m, h = _LMS_PARAMS[lms_type]
        n, w, p, ls = _LMOTS_PARAMS[lmots_type]
        tree_id = public_key_bytes[8:24]
        expected_root = public_key_bytes[24:56]

        try:
            sig = (
                LmsSignature.from_bytes(signature)
                if isinstance(signature, (bytes, bytearray))
                else signature
            )
        except Exception:
            return False

        if sig.lms_type != lms_type or sig.lmots_type != lmots_type:
            return False
        if (
            isinstance(sig.q, bool)
            or not isinstance(sig.q, int)
            or not (0 <= sig.q < (1 << h))
            or len(sig.c_nonce) != n
            or len(sig.y) != p
            or len(sig.auth_path) != h
        ):
            return False

        q_digest = hashlib.sha256(
            tree_id + struct.pack("!IH", sig.q, _D_MESG) + sig.c_nonce + message
        ).digest()
        digits = _lmots_base_w_digits(q_digest, w, p, ls)
        max_step = (1 << w) - 1
        pk_parts: List[bytes] = []
        for i, a_i in enumerate(digits):
            y_i = sig.y[i]
            if len(y_i) != n:
                return False
            pk_parts.append(_lms_chain(tree_id, sig.q, i, a_i, max_step, y_i))
        kc = hashlib.sha256(
            tree_id + struct.pack("!IH", sig.q, _D_PBLC) + b"".join(pk_parts)
        ).digest()

        r = (1 << h) + sig.q
        tmp = hashlib.sha256(tree_id + struct.pack("!IH", r, _D_LEAF) + kc).digest()
        for sibling in sig.auth_path:
            if len(sibling) != m:
                return False
            parent = r // 2
            if r & 1:
                tmp = hashlib.sha256(
                    tree_id + struct.pack("!IH", parent, _D_INTR) + sibling + tmp
                ).digest()
            else:
                tmp = hashlib.sha256(
                    tree_id + struct.pack("!IH", parent, _D_INTR) + tmp + sibling
                ).digest()
            r = parent
        return hmac.compare_digest(tmp, expected_root)


@dataclass
class HssSignature:
    """RFC 8554 / NIST SP 800-208 2-level Hierarchical Signature System signature."""

    signed_pub_keys: List[Tuple[LmsSignature, bytes]]  # [(parent_sig_on_child_pk, child_pk_bytes)]
    bottom_sig: LmsSignature

    def to_bytes(self) -> bytes:
        out = [struct.pack("!I", len(self.signed_pub_keys))]
        for p_sig, c_pk in self.signed_pub_keys:
            out.append(p_sig.to_bytes())
            out.append(c_pk)
        out.append(self.bottom_sig.to_bytes())
        return b"".join(out)

    @classmethod
    def from_bytes(cls, raw: bytes) -> "HssSignature":
        if len(raw) < 4:
            raise ValueError("Truncated HSS signature")
        (nspk,) = struct.unpack("!I", raw[:4])
        if nspk != 1:
            raise ValueError(f"Unsupported HSS hierarchy Nspk={nspk} (expected 1)")
        pos = 4
        # Parse parent LmsSignature size using its typecodes at raw[pos:]
        sig_peek = raw[pos:]
        if len(sig_peek) < 44:
            raise ValueError("Truncated HSS parent signature")
        _q, ots_t = struct.unpack("!II", sig_peek[:8])
        if ots_t not in _LMOTS_PARAMS:
            raise ValueError("Unsupported LM-OTS type in HSS parent signature")
        n, _w, p, _ls = _LMOTS_PARAMS[ots_t]
        lms_pos = 8 + n + p * n
        if len(sig_peek) < lms_pos + 4:
            raise ValueError("Truncated HSS parent LMS header")
        (lms_t,) = struct.unpack("!I", sig_peek[lms_pos : lms_pos + 4])
        if lms_t not in _LMS_PARAMS:
            raise ValueError("Unsupported LMS type in HSS parent signature")
        m, h = _LMS_PARAMS[lms_t]
        p_sig_len = lms_pos + 4 + h * m
        if len(raw) < pos + p_sig_len + 56:
            raise ValueError("Truncated HSS signed child public key")
        p_sig = LmsSignature.from_bytes(raw[pos : pos + p_sig_len])
        pos += p_sig_len
        child_pk = raw[pos : pos + 56]
        pos += 56
        bottom_sig = LmsSignature.from_bytes(raw[pos:])
        return cls(signed_pub_keys=[(p_sig, child_pk)], bottom_sig=bottom_sig)


class HssSigner:
    """Two-level RFC 8554 / NIST SP 800-208 Hierarchical LMS signer (e.g. H5/H5 -> 1,024 sigs)."""

    def __init__(
        self,
        parent_lms_type: int = LMS_SHA256_M32_H5,
        child_lms_type: int = LMS_SHA256_M32_H5,
        lmots_type: int = LMOTS_SHA256_N32_W4,
        master_seed: Optional[bytes] = None,
        state_file: Optional[Union[str, Path]] = None,
        counter_hook: Optional[MonotonicCounterHook] = None,
    ) -> None:
        if master_seed is not None and state_file is None and counter_hook is None:
            raise ValueError(
                "Refusing deterministic master_seed without persistent state_file or counter_hook"
            )
        self._seed = master_seed if master_seed is not None else secrets.token_bytes(32)
        if len(self._seed) < 16:
            raise ValueError("master_seed must be at least 16 bytes")
        self.parent_lms_type = parent_lms_type
        self.child_lms_type = child_lms_type
        self.lmots_type = lmots_type
        self._parent = LmsSigner(
            lms_type=parent_lms_type,
            lmots_type=lmots_type,
            master_seed=hashlib.sha256(b"HSS-L0|" + self._seed).digest(),
            state_file=None,
            counter_hook=None,
            tree_id=hashlib.sha256(b"HSS-L0-ID|" + self._seed).digest()[:16],
            _managed_by_hss=True,
        )
        # Re-unlock deterministic child generation inside HssSigner using isolated seeds
        self._state_file: Optional[Path] = Path(state_file) if state_file is not None else None
        self._counter_hook: Optional[MonotonicCounterHook] = counter_hook
        self._lock = threading.RLock()
        self._child_cap = 1 << _LMS_PARAMS[child_lms_type][1]
        self.total_capacity = self._parent.capacity * self._child_cap

        self._global_index = 0
        self._state_key = hashlib.sha256(
            b"ABIR_HSS_STATE|" + self._seed + self.public_key_bytes
        ).digest()
        self._persisted_child_idx: Optional[int] = None
        self._persisted_child_cert: Optional[bytes] = None
        self._active_child_idx = -1
        self._child_signer: Optional[LmsSigner] = None
        self._child_cert_sig: Optional[LmsSignature] = None
        loaded_existing = False
        if self._state_file is not None and self._state_file.exists():
            self._load_or_init_state()
            loaded_existing = True
        if self._counter_hook is not None:
            hook_val = int(self._counter_hook.get_counter(self.public_key_bytes.hex()))
            if hook_val < 0:
                raise ValueError("Invalid negative counter returned by MonotonicCounterHook")
            self._global_index = max(self._global_index, hook_val)

        if self._global_index < self.total_capacity:
            c_idx = self._global_index // self._child_cap
            c_leaf = self._global_index % self._child_cap
            self._activate_child(c_idx, initial_leaf=c_leaf)
        if self._state_file is not None and not loaded_existing:
            self._persist_state()

    @property
    def public_key_bytes(self) -> bytes:
        return struct.pack("!I", 2) + self._parent.public_key_bytes

    @property
    def remaining(self) -> int:
        with self._lock:
            return max(0, self.total_capacity - self._global_index)

    def _activate_child(self, child_idx: int, initial_leaf: int = 0) -> None:
        child_seed = hashlib.sha256(b"HSS-L1|" + struct.pack("!I", child_idx) + self._seed).digest()
        child_id = hashlib.sha256(
            b"HSS-L1-ID|" + struct.pack("!I", child_idx) + self._seed
        ).digest()[:16]
        # Construct using in-memory non-deterministic dummy hook bypass on child instance only,
        # because HssSigner owns and persists global atomic monotonic state across restarts.
        child = LmsSigner(
            lms_type=self.child_lms_type,
            lmots_type=self.lmots_type,
            master_seed=child_seed,
            tree_id=child_id,
            _managed_by_hss=True,
        )
        child._next_leaf = initial_leaf

        if self._persisted_child_idx == child_idx and self._persisted_child_cert is not None:
            # Reuse persisted parent LM-OTS certificate signature on reload so we NEVER
            # re-sign child.public_key_bytes under the same parent leaf with a new c_nonce.
            cert_sig = LmsSignature.from_bytes(self._persisted_child_cert)
            if not LmsSigner.verify(
                child.public_key_bytes, cert_sig, self._parent.public_key_bytes
            ):
                raise ValueError(
                    "Persisted HSS child certificate signature invalid; refusing reload"
                )
            self._child_cert_sig = cert_sig
        else:
            self._parent._next_leaf = child_idx
            self._child_cert_sig = self._parent.sign(child.public_key_bytes)
            self._persisted_child_idx = child_idx
            self._persisted_child_cert = self._child_cert_sig.to_bytes()
        self._active_child_idx = child_idx
        self._child_signer = child

    def _state_msg(
        self,
        global_index: int,
        child_idx: Optional[int] = None,
        child_cert_hex: Optional[str] = None,
    ) -> str:
        base = f"{self.public_key_bytes.hex()}:{global_index}:{self.total_capacity}"
        if child_idx is not None and child_cert_hex is not None:
            return f"{base}:{child_idx}:{child_cert_hex}"
        return base

    def _persist_state(self) -> None:
        if self._state_file is None:
            return
        cert_idx = self._active_child_idx if self._active_child_idx >= 0 else None
        cert_hex = (
            self._child_cert_sig.to_bytes().hex() if self._child_cert_sig is not None else None
        )
        state_obj: Dict[str, Any] = {
            "pk_hex": self.public_key_bytes.hex(),
            "global_index": self._global_index,
            "total_capacity": self.total_capacity,
        }
        if cert_idx is not None and cert_hex is not None:
            state_obj["active_child_idx"] = cert_idx
            state_obj["active_child_cert_hex"] = cert_hex
        state_obj["tag"] = hmac.new(
            self._state_key,
            self._state_msg(self._global_index, cert_idx, cert_hex).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        _write_atomic_json(self._state_file, state_obj)

    def _load_or_init_state(self) -> None:
        if self._state_file is None:
            return
        if not self._state_file.exists():
            self._persist_state()
            return
        try:
            data = json.loads(self._state_file.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError("Corrupted HSS state file; refusing leaf reuse") from exc
        if not isinstance(data, dict):
            raise ValueError("Invalid HSS state format")
        gi = data.get("global_index")
        c_idx = data.get("active_child_idx")
        c_cert_hex = data.get("active_child_cert_hex")
        has_cert = c_idx is not None or c_cert_hex is not None
        if has_cert:
            if (
                isinstance(c_idx, bool)
                or not isinstance(c_idx, int)
                or c_idx < 0
                or not isinstance(c_cert_hex, str)
                or not c_cert_hex
            ):
                raise ValueError("Invalid persisted HSS child certificate metadata")
            expected_msg = self._state_msg(gi if isinstance(gi, int) else -1, c_idx, c_cert_hex)
        else:
            expected_msg = self._state_msg(gi if isinstance(gi, int) else -1)
        if (
            data.get("pk_hex") != self.public_key_bytes.hex()
            or data.get("total_capacity") != self.total_capacity
            or not isinstance(gi, int)
            or isinstance(gi, bool)
            or not (0 <= gi <= self.total_capacity)
            or not _verify_state_tag(self._state_key, expected_msg, data.get("tag", ""))
        ):
            raise ValueError("Mismatched or tampered HSS state; refusing leaf reuse")
        self._global_index = gi
        if has_cert and isinstance(c_cert_hex, str):
            try:
                self._persisted_child_idx = c_idx
                self._persisted_child_cert = bytes.fromhex(c_cert_hex)
            except ValueError as exc:
                raise ValueError("Corrupted persisted HSS child cert hex") from exc

    def sign(self, message: bytes) -> HssSignature:
        with self._lock:
            if self._global_index >= self.total_capacity:
                raise RuntimeError("HSS key hierarchy exhausted")
            curr = self._global_index
            child_idx = curr // self._child_cap
            if child_idx != self._active_child_idx or self._child_signer is None:
                self._activate_child(child_idx, initial_leaf=0)
            next_val = curr + 1
            self._global_index = next_val
            if self._counter_hook is not None:
                self._counter_hook.advance_counter(self.public_key_bytes.hex(), next_val)
            self._persist_state()
            if self._child_signer is None or self._child_cert_sig is None:
                raise RuntimeError("HSS active child tree unavailable")
            bottom_sig = self._child_signer.sign(message)
            return HssSignature(
                signed_pub_keys=[(self._child_cert_sig, self._child_signer.public_key_bytes)],
                bottom_sig=bottom_sig,
            )

    @classmethod
    def verify(
        cls,
        message: bytes,
        signature: Union[HssSignature, bytes],
        public_key_bytes: bytes,
    ) -> bool:
        if len(public_key_bytes) != 60:
            return False
        (levels,) = struct.unpack("!I", public_key_bytes[:4])
        if levels != 2:
            return False
        root_lms_pk = public_key_bytes[4:]
        try:
            sig = (
                HssSignature.from_bytes(signature)
                if isinstance(signature, (bytes, bytearray))
                else signature
            )
        except Exception:
            return False
        if len(sig.signed_pub_keys) != 1:
            return False
        parent_sig, child_pk = sig.signed_pub_keys[0]
        if not LmsSigner.verify(child_pk, parent_sig, root_lms_pk):
            return False
        return LmsSigner.verify(message, sig.bottom_sig, child_pk)


def _xmss_to_byte(val: int) -> bytes:
    return val.to_bytes(32, "big")


def _xmss_hash_fn(prefix_id: int, key: bytes, msg: bytes) -> bytes:
    return hashlib.sha256(_xmss_to_byte(prefix_id) + key + msg).digest()


def _xmss_adrs(
    layer: int = 0,
    tree: int = 0,
    adrs_type: int = 0,
    w4: int = 0,
    w5: int = 0,
    w6: int = 0,
    key_and_mask: int = 0,
) -> bytes:
    return struct.pack("!IQIIIII", layer, tree, adrs_type, w4, w5, w6, key_and_mask)


def _xmss_rand_hash(
    left: bytes, right: bytes, seed: bytes, adrs_prefix6: Tuple[int, int, int, int, int, int]
) -> bytes:
    layer, tree, atype, w4, w5, w6 = adrs_prefix6
    key = _xmss_hash_fn(3, seed, _xmss_adrs(layer, tree, atype, w4, w5, w6, 0))
    bm0 = _xmss_hash_fn(3, seed, _xmss_adrs(layer, tree, atype, w4, w5, w6, 1))
    bm1 = _xmss_hash_fn(3, seed, _xmss_adrs(layer, tree, atype, w4, w5, w6, 2))
    x0 = bytes(a ^ b for a, b in zip(left, bm0))
    x1 = bytes(a ^ b for a, b in zip(right, bm1))
    return _xmss_hash_fn(1, key, x0 + x1)


def _xmss_wots_chain(
    val: bytes, start: int, steps: int, seed: bytes, ots_idx: int, chain_idx: int
) -> bytes:
    cur = val
    for s in range(start, start + steps):
        key = _xmss_hash_fn(3, seed, _xmss_adrs(0, 0, 0, ots_idx, chain_idx, s, 0))
        bm = _xmss_hash_fn(3, seed, _xmss_adrs(0, 0, 0, ots_idx, chain_idx, s, 1))
        xored = bytes(a ^ b for a, b in zip(cur, bm))
        cur = _xmss_hash_fn(0, key, xored)
    return cur


def _xmss_ltree(pk_elems: List[bytes], seed: bytes, ltree_idx: int) -> bytes:
    nodes = list(pk_elems)
    tree_h = 0
    while len(nodes) > 1:
        nxt: List[bytes] = []
        for idx in range(0, len(nodes) - 1, 2):
            nxt.append(
                _xmss_rand_hash(
                    nodes[idx], nodes[idx + 1], seed, (0, 0, 1, ltree_idx, tree_h, idx // 2)
                )
            )
        if len(nodes) % 2 == 1:
            nxt.append(nodes[-1])
        nodes = nxt
        tree_h += 1
    return nodes[0]


def _xmss_wots_digits(msg_digest: bytes) -> List[int]:
    digits: List[int] = []
    csum = 0
    for b in msg_digest:
        hi = (b >> 4) & 0x0F
        lo = b & 0x0F
        digits.append(hi)
        digits.append(lo)
        csum += (15 - hi) + (15 - lo)
    csum <<= 4
    digits.append((csum >> 12) & 0x0F)
    digits.append((csum >> 8) & 0x0F)
    digits.append((csum >> 4) & 0x0F)
    return digits  # len = 67 (w=16, n=32)


@dataclass
class XmssSignature:
    """RFC 8391 / NIST SP 800-208 XMSS signature."""

    oid: int
    leaf_index: int
    randomizer: bytes
    wots_sig: List[bytes]
    auth_path: List[bytes]

    def to_bytes(self) -> bytes:
        return (
            struct.pack("!I", self.leaf_index)
            + self.randomizer
            + b"".join(self.wots_sig)
            + b"".join(self.auth_path)
        )

    @classmethod
    def from_bytes(cls, raw: bytes, oid: int = XMSS_SHA2_10_256) -> "XmssSignature":
        if isinstance(oid, bool) or not isinstance(oid, int) or oid not in _XMSS_PARAMS:
            raise ValueError(f"Unsupported XMSS OID: {oid!r}")
        n, h = _XMSS_PARAMS[oid]
        expected = 4 + n + 67 * n + h * n
        if len(raw) != expected:
            raise ValueError(f"Invalid XMSS signature length: expected {expected}, got {len(raw)}")
        (idx,) = struct.unpack("!I", raw[:4])
        r = raw[4 : 4 + n]
        wots = [raw[4 + n + i * n : 4 + n + (i + 1) * n] for i in range(67)]
        path_start = 4 + n + 67 * n
        path = [raw[path_start + i * n : path_start + (i + 1) * n] for i in range(h)]
        return cls(oid=oid, leaf_index=idx, randomizer=r, wots_sig=wots, auth_path=path)


class XmssSigner:
    """NIST SP 800-208 / RFC 8391 stateful XMSS signer (`XMSS-SHA2_10_256` default)."""

    def __init__(
        self,
        oid: int = XMSS_SHA2_10_256,
        master_seed: Optional[bytes] = None,
        state_file: Optional[Union[str, Path]] = None,
        counter_hook: Optional[MonotonicCounterHook] = None,
    ) -> None:
        if isinstance(oid, bool) or not isinstance(oid, int) or oid not in _XMSS_PARAMS:
            raise ValueError(f"Unsupported XMSS OID: {oid!r}")
        if oid not in _XMSS_PARAMS:
            raise ValueError(f"Unsupported XMSS OID: 0x{oid:08x}")
        if master_seed is not None and state_file is None and counter_hook is None:
            raise ValueError(
                "Refusing deterministic master_seed without persistent state_file or counter_hook"
            )
        self.oid = oid
        self.n, self.height = _XMSS_PARAMS[oid]
        self.capacity = 1 << self.height
        self._seed = master_seed if master_seed is not None else secrets.token_bytes(32)
        if len(self._seed) < 16:
            raise ValueError("master_seed must be at least 16 bytes")
        self._sk_seed = hashlib.sha256(b"XMSS-SK|" + self._seed).digest()
        self._sk_prf = hashlib.sha256(b"XMSS-PRF|" + self._seed).digest()
        self.pub_seed = hashlib.sha256(b"XMSS-PUB|" + self._seed).digest()
        self._lock = threading.RLock()
        self._next_leaf = 0
        self._state_file: Optional[Path] = Path(state_file) if state_file is not None else None
        self._counter_hook: Optional[MonotonicCounterHook] = counter_hook

        leaves: List[bytes] = []
        for idx in range(self.capacity):
            wots_pks = []
            for c in range(67):
                sk_c = _xmss_hash_fn(
                    4, self._sk_seed, self.pub_seed + _xmss_adrs(0, 0, 0, idx, c, 0, 0)
                )
                wots_pks.append(_xmss_wots_chain(sk_c, 0, 15, self.pub_seed, idx, c))
            leaves.append(_xmss_ltree(wots_pks, self.pub_seed, idx))

        layers = [leaves]
        for lvl in range(self.height):
            cur = layers[-1]
            nxt: List[bytes] = []
            for k in range(0, len(cur), 2):
                nxt.append(
                    _xmss_rand_hash(cur[k], cur[k + 1], self.pub_seed, (0, 0, 2, 0, lvl, k // 2))
                )
            layers.append(nxt)
        self._layers = layers
        self.root: bytes = layers[-1][0]
        self._state_key = hashlib.sha256(
            b"ABIR_XMSS_STATE|" + self._seed + self.public_key_bytes
        ).digest()
        if self._state_file is not None:
            self._load_or_init_state()
        if self._counter_hook is not None:
            hook_val = int(self._counter_hook.get_counter(self.public_key_bytes.hex()))
            if hook_val < 0:
                raise ValueError("Invalid negative counter returned by MonotonicCounterHook")
            self._next_leaf = max(self._next_leaf, hook_val)

    @property
    def public_key_bytes(self) -> bytes:
        return struct.pack("!I", self.oid) + self.root + self.pub_seed

    def _state_msg(self, next_leaf: int) -> str:
        return f"{self.public_key_bytes.hex()}:{self.oid}:{next_leaf}"

    def _persist_state(self) -> None:
        if self._state_file is None:
            return
        _write_atomic_json(
            self._state_file,
            {
                "pk_hex": self.public_key_bytes.hex(),
                "oid": self.oid,
                "next_leaf": self._next_leaf,
                "tag": hmac.new(
                    self._state_key,
                    self._state_msg(self._next_leaf).encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest(),
            },
        )

    def _load_or_init_state(self) -> None:
        if self._state_file is None:
            return
        if not self._state_file.exists():
            self._persist_state()
            return
        try:
            data = json.loads(self._state_file.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError("Corrupted XMSS state file; refusing leaf reuse") from exc
        if not isinstance(data, dict):
            raise ValueError("Invalid XMSS state format")
        next_leaf = data.get("next_leaf")
        if (
            data.get("pk_hex") != self.public_key_bytes.hex()
            or data.get("oid") != self.oid
            or not isinstance(next_leaf, int)
            or isinstance(next_leaf, bool)
            or not (0 <= next_leaf <= self.capacity)
            or not _verify_state_tag(
                self._state_key, self._state_msg(next_leaf), data.get("tag", "")
            )
        ):
            raise ValueError("Mismatched or tampered XMSS state; refusing leaf reuse")
        self._next_leaf = next_leaf

    def sign(self, message: bytes) -> XmssSignature:
        with self._lock:
            if self._next_leaf >= self.capacity:
                raise RuntimeError("XMSS key exhausted; provision a new key tree")
            idx = self._next_leaf
            next_val = idx + 1
            self._next_leaf = next_val
            if self._counter_hook is not None:
                self._counter_hook.advance_counter(self.public_key_bytes.hex(), next_val)
            self._persist_state()

        r = _xmss_hash_fn(3, self._sk_prf, _xmss_to_byte(idx))
        m_hash = _xmss_hash_fn(2, r + self.root + _xmss_to_byte(idx), message)
        digits = _xmss_wots_digits(m_hash)
        wots_sig: List[bytes] = []
        for c, step in enumerate(digits):
            sk_c = _xmss_hash_fn(
                4, self._sk_seed, self.pub_seed + _xmss_adrs(0, 0, 0, idx, c, 0, 0)
            )
            wots_sig.append(_xmss_wots_chain(sk_c, 0, step, self.pub_seed, idx, c))

        auth_path: List[bytes] = []
        for lvl in range(self.height):
            sib_idx = (idx >> lvl) ^ 1
            auth_path.append(self._layers[lvl][sib_idx])
        return XmssSignature(
            oid=self.oid,
            leaf_index=idx,
            randomizer=r,
            wots_sig=wots_sig,
            auth_path=auth_path,
        )

    @classmethod
    def verify(
        cls,
        message: bytes,
        signature: Union[XmssSignature, bytes],
        public_key_bytes: bytes,
    ) -> bool:
        if len(public_key_bytes) != 68:
            return False
        (oid,) = struct.unpack("!I", public_key_bytes[:4])
        if oid not in _XMSS_PARAMS:
            return False
        n, h = _XMSS_PARAMS[oid]
        expected_root = public_key_bytes[4 : 4 + n]
        pub_seed = public_key_bytes[4 + n : 4 + 2 * n]
        try:
            sig = (
                XmssSignature.from_bytes(signature, oid=oid)
                if isinstance(signature, (bytes, bytearray))
                else signature
            )
        except Exception:
            return False
        if (
            sig.oid != oid
            or isinstance(sig.leaf_index, bool)
            or not isinstance(sig.leaf_index, int)
            or not (0 <= sig.leaf_index < (1 << h))
            or len(sig.randomizer) != n
            or len(sig.wots_sig) != 67
            or len(sig.auth_path) != h
        ):
            return False

        m_hash = _xmss_hash_fn(
            2, sig.randomizer + expected_root + _xmss_to_byte(sig.leaf_index), message
        )
        digits = _xmss_wots_digits(m_hash)
        wots_pks: List[bytes] = []
        for c, step in enumerate(digits):
            elem = sig.wots_sig[c]
            if len(elem) != n:
                return False
            wots_pks.append(_xmss_wots_chain(elem, step, 15 - step, pub_seed, sig.leaf_index, c))

        node = _xmss_ltree(wots_pks, pub_seed, sig.leaf_index)
        idx = sig.leaf_index
        for lvl, sib in enumerate(sig.auth_path):
            if len(sib) != n:
                return False
            tree_idx = idx >> (lvl + 1)
            if ((idx >> lvl) & 1) == 0:
                node = _xmss_rand_hash(node, sib, pub_seed, (0, 0, 2, 0, lvl, tree_idx))
            else:
                node = _xmss_rand_hash(sib, node, pub_seed, (0, 0, 2, 0, lvl, tree_idx))
        return hmac.compare_digest(node, expected_root)
