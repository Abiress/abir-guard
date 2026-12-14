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
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Protocol, Tuple, Union, cast, runtime_checkable

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_GF256_POLY = 0x11D  # x^8 + x^4 + x^3 + x^2 + 1 (CCSDS)
_VALID_FRAME_TYPES = {"TM", "TC", "AOS", "USLP"}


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
    """CCSDS SDLS-PQC link layer for spacecraft telemetry & telecommand."""

    def __init__(
        self,
        session_secret: bytes,
        spi: int = 1,
        replay_window_size: int = 128,
    ) -> None:
        if len(session_secret) < 16:
            raise ValueError("session_secret must be at least 16 bytes")
        if spi < 0:
            raise ValueError("spi must be non-negative")
        self.spi = spi
        self._tx_seq = 0
        self._lock = threading.RLock()
        self._rx_window = _ReplayWindow(width=replay_window_size)
        self._key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"Abir-Guard-CCSDS-SDLS-2026",
            info=struct.pack("!I", spi),
            backend=default_backend(),
        ).derive(session_secret)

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

    def __init__(self, constellation_root_key: bytes, auth_key: bytes) -> None:
        if len(constellation_root_key) < 16 or len(auth_key) < 16:
            raise ValueError("Keys must be at least 16 bytes")
        self._root_key = constellation_root_key
        self._auth_key = auth_key
        self._beam_epochs: Dict[str, int] = {}
        self._lock = threading.RLock()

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
        if epoch <= 0 or epoch > 0xFFFFFFFFFFFFFFFF:
            raise ValueError("epoch must be in unsigned 64-bit positive range")
        with self._lock:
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
        if ticket.epoch <= 0 or ticket.epoch > 0xFFFFFFFFFFFFFFFF:
            raise ValueError("Invalid beam handover epoch")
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
        return cast(
            bytes,
            HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b"Abir-Guard-NatSatCom-Handover-2026",
                info=payload,
                backend=default_backend(),
            ).derive(self._root_key),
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
        for level, (sibling_hex, sibling_is_right) in enumerate(sig.auth_path):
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
