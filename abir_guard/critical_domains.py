"""
Abir-Guard: Critical Infrastructure Domain Algorithms
=====================================================

Cryptographic protocols for 5G/6G Telecom (NTN), Avionics & V2X broadcast
telemetry, autonomous tactical messaging, and cipher-agile embedded OT:

1. PqDoubleRatchet — Continuous forward-secure & post-compromise ratcheting
   session combining X25519 asymmetric epoch stepping with symmetric HKDF
   chain keys and ChaCha20-Poly1305 AEAD.
2. TelecomSuciPq — 5G/6G/NTN-SatCom Subscription Concealed Identifier (SUCI)
   protection (ephemeral X25519 + optional ML-KEM) and slice-isolated KDFs.
3. TeslaBroadcastAuth — One-way SHA-256 TESLA delayed key-disclosure broadcast
   authentication for Avionics ADS-B, UAV telemetry, and V2X safety beacons.
4. CipherAgilityEngine — Uniform AEAD engine across AES-256-GCM and
   ChaCha20-Poly1305 for heterogeneous cubesat/RTU/PLC silicon targets.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, cast

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_VALID_SLICES = {"eMBB", "URLLC", "mMTC", "NTN", "V2X"}
_VALID_CIPHERS = {"AES-256-GCM", "AES-256-GCM-SIV", "CHACHA20-POLY1305"}
_MAX_RATCHET_SKIP = 64


def _hkdf_split(salt: bytes, ikm: bytes, info: bytes) -> Tuple[bytes, bytes]:
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=salt,
        info=info,
        backend=default_backend(),
    ).derive(ikm)
    return derived[:32], derived[32:]


@dataclass
class RatchetMessage:
    """Forward-secure double-ratchet message envelope."""

    dh_public_key: str
    msg_number: int
    prev_chain_len: int
    nonce: str
    ciphertext: str


class PqDoubleRatchet:
    """Signal-style continuous forward & post-compromise ratchet session."""

    def __init__(
        self, root_key: bytes, is_initiator: bool, peer_dh_pub: Optional[bytes] = None
    ) -> None:
        if len(root_key) != 32:
            raise ValueError("root_key must be 32 bytes")
        self._root_key = root_key
        self._dh_priv = x25519.X25519PrivateKey.generate()
        self._dh_pub = self._dh_priv.public_key().public_bytes_raw()
        self._peer_dh_pub: Optional[bytes] = peer_dh_pub
        self._send_chain: Optional[bytes] = None
        self._recv_chain: Optional[bytes] = None
        self._send_n = 0
        self._recv_n = 0
        self._prev_send_n = 0
        self._skipped_keys: Dict[Tuple[bytes, int], bytes] = {}

        if is_initiator:
            if peer_dh_pub is None or len(peer_dh_pub) != 32:
                raise ValueError("Initiator requires 32-byte peer_dh_pub")
            dh_out = self._dh_priv.exchange(x25519.X25519PublicKey.from_public_bytes(peer_dh_pub))
            self._root_key, self._send_chain = _hkdf_split(
                self._root_key, dh_out, b"Abir-Guard-Ratchet-DH"
            )

    @property
    def public_key(self) -> bytes:
        return cast(bytes, self._dh_pub)

    def _kdf_chain(self, chain_key: bytes) -> Tuple[bytes, bytes]:
        msg_key = hmac.new(chain_key, b"\x01", hashlib.sha256).digest()
        next_chain = hmac.new(chain_key, b"\x02", hashlib.sha256).digest()
        return next_chain, msg_key

    def _skip_message_keys(self, until: int) -> None:
        if self._recv_chain is None or self._peer_dh_pub is None:
            return
        if until - self._recv_n > _MAX_RATCHET_SKIP:
            raise ValueError("Exceeded maximum skipped ratchet message window")
        while self._recv_n < until:
            self._recv_chain, mk = self._kdf_chain(self._recv_chain)
            self._skipped_keys[(self._peer_dh_pub, self._recv_n)] = mk
            self._recv_n += 1

    def _dh_ratchet_step(self, new_peer_pub: bytes) -> None:
        self._prev_send_n = self._send_n
        self._send_n = 0
        self._recv_n = 0
        self._peer_dh_pub = new_peer_pub

        peer_pk = x25519.X25519PublicKey.from_public_bytes(new_peer_pub)
        dh_recv = self._dh_priv.exchange(peer_pk)
        self._root_key, self._recv_chain = _hkdf_split(
            self._root_key, dh_recv, b"Abir-Guard-Ratchet-DH"
        )

        self._dh_priv = x25519.X25519PrivateKey.generate()
        self._dh_pub = self._dh_priv.public_key().public_bytes_raw()
        dh_send = self._dh_priv.exchange(peer_pk)
        self._root_key, self._send_chain = _hkdf_split(
            self._root_key, dh_send, b"Abir-Guard-Ratchet-DH"
        )

    def encrypt(self, plaintext: bytes, associated_data: bytes = b"") -> RatchetMessage:
        if self._send_chain is None:
            if self._peer_dh_pub is None:
                raise ValueError("Cannot encrypt before receiving first peer ratchet header")
            peer_pk = x25519.X25519PublicKey.from_public_bytes(self._peer_dh_pub)
            dh_out = self._dh_priv.exchange(peer_pk)
            self._root_key, self._send_chain = _hkdf_split(
                self._root_key, dh_out, b"Abir-Guard-Ratchet-DH"
            )
        self._send_chain, msg_key = self._kdf_chain(self._send_chain)
        n = self._send_n
        self._send_n += 1
        nonce = secrets.token_bytes(12)
        aad = associated_data + self._dh_pub + struct.pack("!II", n, self._prev_send_n)
        ct = ChaCha20Poly1305(msg_key).encrypt(nonce, plaintext, aad)
        return RatchetMessage(
            dh_public_key=base64.b64encode(self._dh_pub).decode("ascii"),
            msg_number=n,
            prev_chain_len=self._prev_send_n,
            nonce=base64.b64encode(nonce).decode("ascii"),
            ciphertext=base64.b64encode(ct).decode("ascii"),
        )

    def decrypt(self, msg: RatchetMessage, associated_data: bytes = b"") -> bytes:
        peer_pub = base64.b64decode(msg.dh_public_key)
        nonce = base64.b64decode(msg.nonce)
        ct = base64.b64decode(msg.ciphertext)
        aad = associated_data + peer_pub + struct.pack("!II", msg.msg_number, msg.prev_chain_len)

        skipped_key = self._skipped_keys.pop((peer_pub, msg.msg_number), None)
        if skipped_key is not None:
            return bytes(ChaCha20Poly1305(skipped_key).decrypt(nonce, ct, aad))

        if peer_pub != self._peer_dh_pub:
            self._skip_message_keys(msg.prev_chain_len)
            self._dh_ratchet_step(peer_pub)

        self._skip_message_keys(msg.msg_number)
        if self._recv_chain is None:
            raise ValueError("Ratchet receive chain uninitialized")
        self._recv_chain, msg_key = self._kdf_chain(self._recv_chain)
        self._recv_n += 1
        return bytes(ChaCha20Poly1305(msg_key).decrypt(nonce, ct, aad))


@dataclass
class ConcealedSuci:
    """5G/6G/NTN-SatCom concealed subscriber identity token."""

    home_network_id: str
    scheme_id: str
    ephemeral_pk: str
    kem_ct: Optional[str]
    nonce: str
    ciphertext: str


class TelecomSuciPq:
    """5G/6G SUCI-PQC home-network identity concealment and network slice KDF."""

    def __init__(self, home_network_id: str, require_pq: bool = False) -> None:
        if not home_network_id:
            raise ValueError("home_network_id must be non-empty")
        self.home_network_id = home_network_id
        self.require_pq = require_pq
        self._kem = None
        if require_pq:
            from .ml_kem import HybridKem

            self._kem = HybridKem(require_pq=True)

    def generate_home_network_keypair(self) -> Tuple[bytes, bytes]:
        if self._kem is not None:
            return self._kem.keygen()
        sk = x25519.X25519PrivateKey.generate()
        return sk.public_key().public_bytes_raw(), sk.private_bytes_raw()

    def conceal_supi(self, supi: str, home_public_key: bytes) -> ConcealedSuci:
        if not supi or len(supi) > 64:
            raise ValueError("Invalid SUPI length")
        kem_ct_b64: Optional[str] = None
        if self._kem is not None:
            kem_ct, shared = self._kem.encapsulate(home_public_key)
            kem_ct_b64 = base64.b64encode(kem_ct).decode("ascii")
            eph_pk_bytes = b""
            scheme = "SUCI-MLKEM1024-X25519"
        else:
            eph_sk = x25519.X25519PrivateKey.generate()
            eph_pk_bytes = eph_sk.public_key().public_bytes_raw()
            shared = eph_sk.exchange(x25519.X25519PublicKey.from_public_bytes(home_public_key))
            scheme = "SUCI-X25519-PROFILE-B"

        key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self.home_network_id.encode("utf-8"),
            info=b"Abir-Guard-5G-SUCI-PQC",
            backend=default_backend(),
        ).derive(shared)
        nonce = secrets.token_bytes(12)
        aad = f"{self.home_network_id}|{scheme}".encode("utf-8")
        ct = AESGCM(key).encrypt(nonce, supi.encode("utf-8"), aad)
        return ConcealedSuci(
            home_network_id=self.home_network_id,
            scheme_id=scheme,
            ephemeral_pk=base64.b64encode(eph_pk_bytes).decode("ascii"),
            kem_ct=kem_ct_b64,
            nonce=base64.b64encode(nonce).decode("ascii"),
            ciphertext=base64.b64encode(ct).decode("ascii"),
        )

    def reveal_supi(self, suci: ConcealedSuci, home_secret_key: bytes) -> str:
        if suci.home_network_id != self.home_network_id:
            raise ValueError("Home network ID mismatch")
        if self._kem is not None and suci.kem_ct is not None:
            shared = self._kem.decapsulate(base64.b64decode(suci.kem_ct), home_secret_key)
        else:
            sk = x25519.X25519PrivateKey.from_private_bytes(home_secret_key)
            eph_pk = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(suci.ephemeral_pk))
            shared = sk.exchange(eph_pk)

        key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self.home_network_id.encode("utf-8"),
            info=b"Abir-Guard-5G-SUCI-PQC",
            backend=default_backend(),
        ).derive(shared)
        nonce = base64.b64decode(suci.nonce)
        ct = base64.b64decode(suci.ciphertext)
        aad = f"{self.home_network_id}|{suci.scheme_id}".encode("utf-8")
        return cast(str, AESGCM(key).decrypt(nonce, ct, aad).decode("utf-8"))

    def derive_slice_key(self, session_secret: bytes, slice_type: str, nssai: str) -> bytes:
        if slice_type not in _VALID_SLICES:
            raise ValueError(f"Unsupported 5G/6G slice type: {slice_type}")
        if len(session_secret) < 16 or not nssai:
            raise ValueError("Invalid session_secret or NSSAI")
        return cast(
            bytes,
            HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b"Abir-Guard-5G-Slice-Isolation",
                info=f"{self.home_network_id}|{slice_type}|{nssai}".encode("utf-8"),
                backend=default_backend(),
            ).derive(session_secret),
        )


@dataclass
class TeslaPacket:
    """TESLA delayed-disclosure broadcast telemetry packet."""

    slot: int
    payload: bytes
    mac: str
    disclosed_slot: Optional[int] = None
    disclosed_key: Optional[str] = None


class TeslaBroadcastAuth:
    """TESLA SHA-256 one-way key-chain authentication for Avionics ADS-B / V2X."""

    def __init__(
        self, chain_length: int = 32, disclosure_delay: int = 1, seed: Optional[bytes] = None
    ) -> None:
        if chain_length < 4:
            raise ValueError("chain_length must be >= 4")
        if disclosure_delay < 1 or disclosure_delay >= chain_length:
            raise ValueError("Invalid disclosure_delay")
        self.chain_length = chain_length
        self.disclosure_delay = disclosure_delay
        root_seed = seed if seed is not None else secrets.token_bytes(32)
        if len(root_seed) < 16:
            raise ValueError("seed must be at least 16 bytes")

        # Build chain forward from tail K_n back to commitment anchor K_0
        keys: List[bytes] = [hashlib.sha256(b"TESLA-TAIL|" + root_seed).digest()]
        for _ in range(chain_length):
            keys.append(hashlib.sha256(b"TESLA-STEP|" + keys[-1]).digest())
        keys.reverse()  # keys[0] is commitment anchor K_0; keys[slot] used at slot >= 1
        self._keys = keys
        self.anchor: bytes = keys[0]

    def _slot_mac(self, key: bytes, slot: int, payload: bytes) -> str:
        msg = struct.pack("!Q", slot) + payload
        return hmac.new(key, msg, hashlib.sha256).hexdigest()

    def sign_slot(self, slot: int, payload: bytes) -> TeslaPacket:
        if not (1 <= slot <= self.chain_length):
            raise ValueError(f"slot must be between 1 and {self.chain_length}")
        mac = self._slot_mac(self._keys[slot], slot, payload)
        disclose_idx = slot - self.disclosure_delay
        disclosed_slot = disclose_idx if disclose_idx >= 1 else None
        disclosed_key = (
            base64.b64encode(self._keys[disclose_idx]).decode("ascii")
            if disclose_idx >= 1
            else None
        )
        return TeslaPacket(
            slot=slot,
            payload=payload,
            mac=mac,
            disclosed_slot=disclosed_slot,
            disclosed_key=disclosed_key,
        )

    @classmethod
    def verify_disclosed_packet(
        cls, packet: TeslaPacket, disclosed_key_b64: str, anchor: bytes
    ) -> bool:
        try:
            key = base64.b64decode(disclosed_key_b64)
        except Exception:
            return False
        # Hash key forward packet.slot times and confirm it hits the public commitment anchor K_0
        cur = key
        for _ in range(packet.slot):
            cur = hashlib.sha256(b"TESLA-STEP|" + cur).digest()
        if not hmac.compare_digest(cur, anchor):
            return False
        expected_mac = hmac.new(
            key, struct.pack("!Q", packet.slot) + packet.payload, hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(packet.mac, expected_mac)


@dataclass
class AgileCiphertext:
    """Cipher-agile AEAD ciphertext envelope."""

    algorithm: str
    nonce: str
    ciphertext: str


class CipherAgilityEngine:
    """Unified AEAD engine over AES-256-GCM and ChaCha20-Poly1305."""

    def __init__(self, algorithm: str = "CHACHA20-POLY1305") -> None:
        normalized = algorithm.upper()
        if normalized not in _VALID_CIPHERS:
            raise ValueError(f"Unsupported AEAD algorithm: {algorithm}")
        self.algorithm = normalized

    def seal(self, key: bytes, plaintext: bytes, aad: bytes = b"") -> AgileCiphertext:
        if len(key) != 32:
            raise ValueError("AEAD key must be 32 bytes")
        nonce = secrets.token_bytes(12)
        if self.algorithm == "AES-256-GCM":
            ct = AESGCM(key).encrypt(nonce, plaintext, aad or None)
        elif self.algorithm == "AES-256-GCM-SIV":
            ct = AESGCMSIV(key).encrypt(nonce, plaintext, aad or None)
        else:
            ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad or None)
        return AgileCiphertext(
            algorithm=self.algorithm,
            nonce=base64.b64encode(nonce).decode("ascii"),
            ciphertext=base64.b64encode(ct).decode("ascii"),
        )

    def open(self, key: bytes, envelope: AgileCiphertext, aad: bytes = b"") -> bytes:
        if len(key) != 32:
            raise ValueError("AEAD key must be 32 bytes")
        if envelope.algorithm != self.algorithm:
            raise ValueError(f"Algorithm mismatch: expected {self.algorithm}")
        nonce = base64.b64decode(envelope.nonce, validate=True)
        if len(nonce) != 12:
            raise ValueError("AEAD nonce must be exactly 12 bytes")
        ct = base64.b64decode(envelope.ciphertext, validate=True)
        if len(ct) < 16:
            raise ValueError("AEAD ciphertext missing 16-byte authentication tag")
        if self.algorithm == "AES-256-GCM":
            return bytes(AESGCM(key).decrypt(nonce, ct, aad or None))
        if self.algorithm == "AES-256-GCM-SIV":
            return bytes(AESGCMSIV(key).decrypt(nonce, ct, aad or None))
        return bytes(ChaCha20Poly1305(key).decrypt(nonce, ct, aad or None))
