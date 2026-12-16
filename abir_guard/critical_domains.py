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
import json
import secrets
import struct
import threading
import time
import warnings
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple, cast

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_VALID_SLICES = {"eMBB", "URLLC", "mMTC", "NTN", "V2X", "REDCAP", "AI_RAN"}
_VALID_CIPHERS = {"AES-256-GCM", "AES-256-GCM-SIV", "CHACHA20-POLY1305"}
_MAX_RATCHET_SKIP = 64


def _hkdf_split(
    salt: bytes, ikm: bytes, info: bytes, use_sha384: bool = False
) -> Tuple[bytes, bytes]:
    derived = HKDF(
        algorithm=hashes.SHA384() if use_sha384 else hashes.SHA256(),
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
        self._pq_epoch_key: bytes = b""
        self._is_initiator = is_initiator
        self._lock = threading.RLock()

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

    def _effective_msg_key(self, msg_key: bytes) -> bytes:
        if not self._pq_epoch_key:
            return msg_key
        return cast(
            bytes,
            HKDF(
                algorithm=hashes.SHA384(),
                length=32,
                salt=self._pq_epoch_key,
                info=b"Abir-Guard-Ratchet-PQ-Msg",
                backend=default_backend(),
            ).derive(msg_key),
        )

    def _skip_message_keys(self, until: int) -> None:
        if self._recv_chain is None or self._peer_dh_pub is None:
            return
        if until - self._recv_n > _MAX_RATCHET_SKIP:
            raise ValueError("Exceeded maximum skipped ratchet message window")
        while self._recv_n < until:
            self._recv_chain, mk = self._kdf_chain(self._recv_chain)
            self._skipped_keys[(self._peer_dh_pub, self._recv_n)] = self._effective_msg_key(mk)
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
        with self._lock:
            if self._send_chain is None:
                if self._peer_dh_pub is None:
                    raise ValueError("Cannot encrypt before receiving first peer ratchet header")
                peer_pk = x25519.X25519PublicKey.from_public_bytes(self._peer_dh_pub)
                dh_out = self._dh_priv.exchange(peer_pk)
                self._root_key, self._send_chain = _hkdf_split(
                    self._root_key, dh_out, b"Abir-Guard-Ratchet-DH"
                )
            self._send_chain, msg_key = self._kdf_chain(self._send_chain)
            eff_key = self._effective_msg_key(msg_key)
            n = self._send_n
            self._send_n += 1
            nonce = secrets.token_bytes(12)
            aad = associated_data + self._dh_pub + struct.pack("!II", n, self._prev_send_n)
            ct = ChaCha20Poly1305(eff_key).encrypt(nonce, plaintext, aad)
            return RatchetMessage(
                dh_public_key=base64.b64encode(self._dh_pub).decode("ascii"),
                msg_number=n,
                prev_chain_len=self._prev_send_n,
                nonce=base64.b64encode(nonce).decode("ascii"),
                ciphertext=base64.b64encode(ct).decode("ascii"),
            )

    def rekey_pq_epoch(self, pq_shared_secret: bytes) -> None:
        """Mix a post-quantum ML-KEM shared secret into all subsequent message keys."""
        if len(pq_shared_secret) < 16:
            raise ValueError("pq_shared_secret must be at least 16 bytes")
        with self._lock:
            self._pq_epoch_key = HKDF(
                algorithm=hashes.SHA384(),
                length=32,
                salt=self._pq_epoch_key or b"Abir-Guard-Ratchet-PQ-Init",
                info=b"Abir-Guard-Ratchet-PQ-Epoch",
                backend=default_backend(),
            ).derive(pq_shared_secret)

    def decrypt(self, msg: RatchetMessage, associated_data: bytes = b"") -> bytes:
        if (
            isinstance(msg.msg_number, bool)
            or not isinstance(msg.msg_number, int)
            or msg.msg_number < 0
            or isinstance(msg.prev_chain_len, bool)
            or not isinstance(msg.prev_chain_len, int)
            or msg.prev_chain_len < 0
        ):
            raise ValueError("Invalid ratchet sequence counters")
        peer_pub = base64.b64decode(msg.dh_public_key, validate=True)
        if len(peer_pub) != 32:
            raise ValueError("Invalid X25519 ratchet public key length (expected 32 bytes)")
        nonce = base64.b64decode(msg.nonce, validate=True)
        if len(nonce) != 12:
            raise ValueError("Invalid ratchet nonce length (expected 12 bytes)")
        ct = base64.b64decode(msg.ciphertext, validate=True)
        aad = associated_data + peer_pub + struct.pack("!II", msg.msg_number, msg.prev_chain_len)

        with self._lock:
            existing_skipped = self._skipped_keys.get((peer_pub, msg.msg_number))
            if existing_skipped is not None:
                plain = bytes(ChaCha20Poly1305(existing_skipped).decrypt(nonce, ct, aad))
                self._skipped_keys.pop((peer_pub, msg.msg_number), None)
                return plain

            # Stage all ratchet transitions in local variables so unauthenticated packets
            # NEVER corrupt session keys or sequence counters.
            cand_skipped = dict(self._skipped_keys)
            cand_root = self._root_key
            cand_dh_priv = self._dh_priv
            cand_dh_pub = self._dh_pub
            cand_peer_dh = self._peer_dh_pub
            cand_send_chain = self._send_chain
            cand_recv_chain = self._recv_chain
            cand_send_n = self._send_n
            cand_recv_n = self._recv_n
            cand_prev_send_n = self._prev_send_n

            def _stage_skip(until: int) -> None:
                nonlocal cand_recv_chain, cand_recv_n
                if cand_recv_chain is None or cand_peer_dh is None:
                    return
                if until < cand_recv_n or until - cand_recv_n > _MAX_RATCHET_SKIP:
                    raise ValueError("Exceeded maximum skipped ratchet message window")
                while cand_recv_n < until:
                    cand_recv_chain, mk = self._kdf_chain(cand_recv_chain)
                    cand_skipped[(cand_peer_dh, cand_recv_n)] = self._effective_msg_key(mk)
                    if len(cand_skipped) > 4096:
                        oldest_key = next(iter(cand_skipped))
                        cand_skipped.pop(oldest_key, None)
                    cand_recv_n += 1

            if peer_pub != cand_peer_dh:
                _stage_skip(msg.prev_chain_len)
                cand_prev_send_n = cand_send_n
                cand_send_n = 0
                cand_recv_n = 0
                cand_peer_dh = peer_pub
                peer_pk = x25519.X25519PublicKey.from_public_bytes(peer_pub)
                dh_recv = cand_dh_priv.exchange(peer_pk)
                cand_root, cand_recv_chain = _hkdf_split(
                    cand_root, dh_recv, b"Abir-Guard-Ratchet-DH"
                )
                cand_dh_priv = x25519.X25519PrivateKey.generate()
                cand_dh_pub = cand_dh_priv.public_key().public_bytes_raw()
                dh_send = cand_dh_priv.exchange(peer_pk)
                cand_root, cand_send_chain = _hkdf_split(
                    cand_root, dh_send, b"Abir-Guard-Ratchet-DH"
                )

            _stage_skip(msg.msg_number)
            if cand_recv_chain is None:
                raise ValueError("Ratchet receive chain uninitialized")
            cand_recv_chain, msg_key = self._kdf_chain(cand_recv_chain)
            cand_recv_n += 1
            plain = bytes(
                ChaCha20Poly1305(self._effective_msg_key(msg_key)).decrypt(nonce, ct, aad)
            )

            # Commit staged state only after AEAD authentication succeeds.
            self._skipped_keys = cand_skipped
            self._root_key = cand_root
            self._dh_priv = cand_dh_priv
            self._dh_pub = cand_dh_pub
            self._peer_dh_pub = cand_peer_dh
            self._send_chain = cand_send_chain
            self._recv_chain = cand_recv_chain
            self._send_n = cand_send_n
            self._recv_n = cand_recv_n
            self._prev_send_n = cand_prev_send_n
            return plain


@dataclass
class ConcealedSuci:
    """5G/6G/NTN-SatCom concealed subscriber identity token."""

    home_network_id: str
    scheme_id: str
    ephemeral_pk: str
    kem_ct: Optional[str]
    nonce: str
    ciphertext: str
    hn_key_id: int = 1


class TelecomSuciPq:
    """5G/6G SUCI-PQC home-network identity concealment and network slice KDF.

    Defaults to ``require_pq=True`` (Hybrid ML-KEM-1024 + X25519 + HKDF-SHA384)
    and rejects downgrade tokens when ``require_pq=True``. Pass ``require_pq=False``
    explicitly only for legacy classical 3GPP Profile B interoperability.
    """

    def __init__(self, home_network_id: str, require_pq: bool = True, hn_key_id: int = 1) -> None:
        if not home_network_id:
            raise ValueError("home_network_id must be non-empty")
        if (
            isinstance(hn_key_id, bool)
            or not isinstance(hn_key_id, int)
            or hn_key_id < 0
            or hn_key_id > 255
        ):
            raise ValueError("hn_key_id must fit in 8-bit 3GPP Home Network Key ID (0..255)")
        self.home_network_id = home_network_id
        self.require_pq = require_pq
        self.hn_key_id = hn_key_id
        self._kem = None
        if require_pq:
            from .ml_kem import HybridKem

            self._kem = HybridKem(require_pq=True)
        else:
            warnings.warn(
                "TelecomSuciPq(require_pq=False) uses classical X25519 Profile B "
                "(NOT quantum-safe); use default require_pq=True for Hybrid "
                "ML-KEM-1024 + X25519.",
                UserWarning,
                stacklevel=2,
            )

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
            hash_alg: hashes.HashAlgorithm = hashes.SHA384()
            info = f"Abir-Guard-5G-SUCI-PQC|hnk={self.hn_key_id}".encode("utf-8")
            aad = f"{self.home_network_id}|{scheme}|hnk={self.hn_key_id}".encode("utf-8")
        else:
            eph_sk = x25519.X25519PrivateKey.generate()
            eph_pk_bytes = eph_sk.public_key().public_bytes_raw()
            shared = eph_sk.exchange(x25519.X25519PublicKey.from_public_bytes(home_public_key))
            scheme = "SUCI-X25519-PROFILE-B"
            hash_alg = hashes.SHA256()
            info = b"Abir-Guard-5G-SUCI-PQC"
            aad = f"{self.home_network_id}|{scheme}".encode("utf-8")

        key = HKDF(
            algorithm=hash_alg,
            length=32,
            salt=self.home_network_id.encode("utf-8"),
            info=info,
            backend=default_backend(),
        ).derive(shared)
        nonce = secrets.token_bytes(12)
        ct = AESGCM(key).encrypt(nonce, supi.encode("utf-8"), aad)
        return ConcealedSuci(
            home_network_id=self.home_network_id,
            scheme_id=scheme,
            ephemeral_pk=base64.b64encode(eph_pk_bytes).decode("ascii"),
            kem_ct=kem_ct_b64,
            nonce=base64.b64encode(nonce).decode("ascii"),
            ciphertext=base64.b64encode(ct).decode("ascii"),
            hn_key_id=self.hn_key_id,
        )

    def reveal_supi(self, suci: ConcealedSuci, home_secret_key: bytes) -> str:
        if suci.home_network_id != self.home_network_id:
            raise ValueError("Home network ID mismatch")
        if (
            isinstance(suci.hn_key_id, bool)
            or not isinstance(suci.hn_key_id, int)
            or not (0 <= suci.hn_key_id <= 255)
        ):
            raise ValueError("Invalid Home Network Key ID (hn_key_id)")
        if self.require_pq:
            if (
                self._kem is None
                or suci.kem_ct is None
                or suci.scheme_id != "SUCI-MLKEM1024-X25519"
            ):
                raise ValueError("Refusing classical SUCI Profile B downgrade when require_pq=True")
            shared = self._kem.decapsulate(base64.b64decode(suci.kem_ct), home_secret_key)
            hash_alg: hashes.HashAlgorithm = hashes.SHA384()
            info = f"Abir-Guard-5G-SUCI-PQC|hnk={suci.hn_key_id}".encode("utf-8")
            aad = f"{self.home_network_id}|{suci.scheme_id}|hnk={suci.hn_key_id}".encode("utf-8")
        else:
            if suci.kem_ct is not None or suci.scheme_id != "SUCI-X25519-PROFILE-B":
                raise ValueError(
                    f"Unsupported SUCI scheme for Profile B instance: {suci.scheme_id}"
                )
            sk = x25519.X25519PrivateKey.from_private_bytes(home_secret_key)
            eph_pk = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(suci.ephemeral_pk))
            shared = sk.exchange(eph_pk)
            hash_alg = hashes.SHA256()
            info = b"Abir-Guard-5G-SUCI-PQC"
            aad = f"{self.home_network_id}|{suci.scheme_id}".encode("utf-8")

        key = HKDF(
            algorithm=hash_alg,
            length=32,
            salt=self.home_network_id.encode("utf-8"),
            info=info,
            backend=default_backend(),
        ).derive(shared)
        nonce = base64.b64decode(suci.nonce)
        ct = base64.b64decode(suci.ciphertext)
        return cast(str, AESGCM(key).decrypt(nonce, ct, aad).decode("utf-8"))

    def derive_slice_key(
        self, session_secret: bytes, slice_type: str, nssai: str, *, use_sha384: bool = False
    ) -> bytes:
        if slice_type not in _VALID_SLICES:
            raise ValueError(f"Unsupported 5G/6G slice type: {slice_type}")
        if len(session_secret) < 16 or not nssai:
            raise ValueError("Invalid session_secret or NSSAI")
        return cast(
            bytes,
            HKDF(
                algorithm=hashes.SHA384() if (use_sha384 or self.require_pq) else hashes.SHA256(),
                length=32,
                salt=b"Abir-Guard-5G-Slice-Isolation",
                info=f"{self.home_network_id}|{slice_type}|{nssai}".encode("utf-8"),
                backend=default_backend(),
            ).derive(session_secret),
        )


@dataclass
class CoreKeyHierarchy:
    """5G/6G Core Network SN-bound key derivation hierarchy (HKDF-SHA384)."""

    serving_network_name: str
    k_ausf: bytes
    k_seaf: bytes
    k_amf: bytes
    k_gnb: bytes
    k_nas_int: bytes
    k_nas_enc: bytes


@dataclass
class SbaServiceToken:
    """ML-DSA-87 signed 5G/6G Service-Based Architecture (SBA) NF access token."""

    issuer_nf: str
    subject_nf: str
    target_nf: str
    scope: str
    plmn_id: str
    exp: int
    jti: str
    signature_b64: str


@dataclass
class N32RoamingEnvelope:
    """SEPP-to-SEPP N32-f encrypted inter-PLMN roaming signaling message."""

    src_plmn: str
    dst_plmn: str
    sequence: int
    nonce_b64: str
    ciphertext_b64: str


class TelecomCoreNetworkGuard:
    """5G-Advanced / 6G Core Network cryptographic protections (inspired by 3GPP TS 33.501):

    - Serving-Network-bound HKDF-SHA384 key hierarchy (`K_AUSF -> K_SEAF -> K_AMF -> K_gNB / NAS`)
    - USIM/AuC monotonic Authentication Vector SQN replay gate
    - ML-DSA-87 signed NRF-to-NF Service-Based Architecture (SBA) OAuth2-like tokens
    - N32-f SEPP-to-SEPP inter-PLMN AES-256-GCM authenticated & replay-protected tunnels
    """

    def __init__(self, home_plmn_id: str, max_sqn_delta: int = 2**20) -> None:
        if not home_plmn_id:
            raise ValueError("home_plmn_id must be non-empty")
        if (
            isinstance(max_sqn_delta, bool)
            or not isinstance(max_sqn_delta, int)
            or max_sqn_delta < 1
        ):
            raise ValueError("max_sqn_delta must be >= 1")
        self.home_plmn_id = home_plmn_id
        self.max_sqn_delta = max_sqn_delta
        self._sqn_tracker: Dict[str, int] = {}
        self._n32_tx_seq: Dict[str, int] = {}
        self._n32_rx_seq: Dict[str, int] = {}
        self._lock = threading.RLock()
        self._sba_signer: Any = None
        self._nrf_public_key: Optional[bytes] = None
        self._nrf_secret_key: Optional[bytes] = None

    def _ensure_sba_signer(self) -> Tuple[Any, bytes, bytes]:
        with self._lock:
            if self._sba_signer is None:
                from .pqc_signatures import PqcSigner

                signer = PqcSigner("ML-DSA-87")
                pk, sk = signer.generate_keypair()
                self._sba_signer = signer
                self._nrf_public_key = pk
                self._nrf_secret_key = sk
            if self._nrf_public_key is None or self._nrf_secret_key is None:
                raise RuntimeError("SBA ML-DSA-87 signer keys uninitialized")
            return self._sba_signer, self._nrf_public_key, self._nrf_secret_key

    @property
    def nrf_public_key(self) -> bytes:
        _, pk, _ = self._ensure_sba_signer()
        return pk

    @staticmethod
    def derive_core_keys(
        root_k_ausf: bytes, serving_network_name: str, supi_hash: str
    ) -> CoreKeyHierarchy:
        if len(root_k_ausf) < 32:
            raise ValueError("root_k_ausf must be >= 32 bytes")
        if not serving_network_name.startswith(("5G:", "6G:")):
            raise ValueError("serving_network_name must carry '5G:' or '6G:' domain prefix")
        if not supi_hash:
            raise ValueError("supi_hash must be non-empty")

        def _kdf(key: bytes, info: bytes) -> bytes:
            return cast(
                bytes,
                HKDF(
                    algorithm=hashes.SHA384(),
                    length=32,
                    salt=b"Abir-Guard-Core-3GPP-PQ-v1",
                    info=info,
                    backend=default_backend(),
                ).derive(key),
            )

        sn_bytes = serving_network_name.encode("utf-8")
        k_seaf = _kdf(root_k_ausf, b"K_SEAF|" + sn_bytes)
        k_amf = _kdf(k_seaf, b"K_AMF|" + supi_hash.encode("utf-8") + b"|" + sn_bytes)
        k_gnb = _kdf(k_amf, b"K_gNB|" + sn_bytes)
        k_nas_int = _kdf(k_amf, b"K_NAS_INT|" + sn_bytes)
        k_nas_enc = _kdf(k_amf, b"K_NAS_ENC|" + sn_bytes)
        return CoreKeyHierarchy(
            serving_network_name=serving_network_name,
            k_ausf=root_k_ausf,
            k_seaf=k_seaf,
            k_amf=k_amf,
            k_gnb=k_gnb,
            k_nas_int=k_nas_int,
            k_nas_enc=k_nas_enc,
        )

    def verify_and_advance_sqn(self, subscriber_id: str, sqn: int) -> None:
        """Accept strictly increasing Authentication Vector SQNs within bounded delta window."""
        if not subscriber_id or sqn < 1:
            raise ValueError("subscriber_id non-empty and sqn >= 1 required")
        with self._lock:
            last = self._sqn_tracker.get(subscriber_id, 0)
            if sqn <= last:
                raise ValueError(f"USIM/AuC SQN replay rejected: {sqn} <= {last}")
            if sqn - last > self.max_sqn_delta:
                raise ValueError("USIM/AuC SQN out-of-sync delta threshold exceeded")
            self._sqn_tracker[subscriber_id] = sqn

    @staticmethod
    def _sba_claims_bytes(
        issuer_nf: str,
        subject_nf: str,
        target_nf: str,
        scope: str,
        plmn_id: str,
        exp: int,
        jti: str,
    ) -> bytes:
        return json.dumps(
            {
                "exp": exp,
                "iss": issuer_nf,
                "jti": jti,
                "plmn": plmn_id,
                "scope": scope,
                "sub": subject_nf,
                "aud": target_nf,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def issue_sba_token(
        self,
        *,
        subject_nf: str,
        target_nf: str,
        scope: str,
        ttl_seconds: int = 300,
    ) -> SbaServiceToken:
        if not subject_nf or not target_nf or not scope or ttl_seconds <= 0:
            raise ValueError("Invalid SBA token parameters")
        exp = int(time.time()) + ttl_seconds
        jti = secrets.token_hex(16)
        msg = self._sba_claims_bytes(
            "NRF", subject_nf, target_nf, scope, self.home_plmn_id, exp, jti
        )
        signer, _, sk = self._ensure_sba_signer()
        sig = signer.sign(msg, sk)
        return SbaServiceToken(
            issuer_nf="NRF",
            subject_nf=subject_nf,
            target_nf=target_nf,
            scope=scope,
            plmn_id=self.home_plmn_id,
            exp=exp,
            jti=jti,
            signature_b64=base64.b64encode(sig).decode("ascii"),
        )

    def verify_sba_token(
        self,
        token: SbaServiceToken,
        *,
        expected_target_nf: str,
        required_scope: str,
        now: Optional[int] = None,
    ) -> bool:
        cur = int(time.time()) if now is None else now
        if (
            token.issuer_nf != "NRF"
            or not token.subject_nf
            or not token.jti
            or token.plmn_id != self.home_plmn_id
            or token.target_nf != expected_target_nf
        ):
            return False
        if token.exp <= cur:
            return False
        needed = set(required_scope.split())
        if not needed or needed - set(token.scope.split()):
            return False
        msg = self._sba_claims_bytes(
            token.issuer_nf,
            token.subject_nf,
            token.target_nf,
            token.scope,
            token.plmn_id,
            token.exp,
            token.jti,
        )
        try:
            sig = base64.b64decode(token.signature_b64, validate=True)
        except Exception:
            return False
        signer, pk, _ = self._ensure_sba_signer()
        return bool(signer.verify(msg, sig, pk))

    @staticmethod
    def _n32_aead_key(roaming_secret: bytes, src_plmn: str, dst_plmn: str) -> bytes:
        return cast(
            bytes,
            HKDF(
                algorithm=hashes.SHA384(),
                length=32,
                salt=b"Abir-Guard-N32f-SEPP-v1",
                info=f"{src_plmn}->{dst_plmn}".encode("utf-8"),
                backend=default_backend(),
            ).derive(roaming_secret),
        )

    def seal_n32_payload(
        self, roaming_secret: bytes, dst_plmn: str, payload: bytes
    ) -> N32RoamingEnvelope:
        if len(roaming_secret) < 32 or not dst_plmn:
            raise ValueError("roaming_secret (>=32B) and dst_plmn required")
        with self._lock:
            seq = self._n32_tx_seq.get(dst_plmn, 0) + 1
            self._n32_tx_seq[dst_plmn] = seq
        key = self._n32_aead_key(roaming_secret, self.home_plmn_id, dst_plmn)
        nonce = secrets.token_bytes(12)
        aad = f"N32|{self.home_plmn_id}|{dst_plmn}|{seq}".encode("utf-8")
        ct = AESGCM(key).encrypt(nonce, payload, aad)
        return N32RoamingEnvelope(
            src_plmn=self.home_plmn_id,
            dst_plmn=dst_plmn,
            sequence=seq,
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            ciphertext_b64=base64.b64encode(ct).decode("ascii"),
        )

    def open_n32_payload(self, roaming_secret: bytes, env: N32RoamingEnvelope) -> bytes:
        if env.dst_plmn != self.home_plmn_id:
            raise ValueError("N32 roaming destination PLMN mismatch")
        if len(roaming_secret) < 32 or env.sequence < 1:
            raise ValueError("Invalid N32 roaming parameters")
        key = self._n32_aead_key(roaming_secret, env.src_plmn, env.dst_plmn)
        nonce = base64.b64decode(env.nonce_b64, validate=True)
        ct = base64.b64decode(env.ciphertext_b64, validate=True)
        if len(nonce) != 12:
            raise ValueError("Invalid N32 nonce length")
        aad = f"N32|{env.src_plmn}|{env.dst_plmn}|{env.sequence}".encode("utf-8")
        with self._lock:
            last = self._n32_rx_seq.get(env.src_plmn, 0)
            if env.sequence <= last:
                raise ValueError(f"N32 SEPP replay detected from {env.src_plmn}")
            plaintext = AESGCM(key).decrypt(nonce, ct, aad)
            self._n32_rx_seq[env.src_plmn] = env.sequence
            return bytes(plaintext)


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
        if isinstance(chain_length, bool) or not isinstance(chain_length, int) or chain_length < 4:
            raise ValueError("chain_length must be >= 4")
        if (
            isinstance(disclosure_delay, bool)
            or not isinstance(disclosure_delay, int)
            or disclosure_delay < 1
            or disclosure_delay >= chain_length
        ):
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
        if (
            isinstance(packet.slot, bool)
            or not isinstance(packet.slot, int)
            or packet.slot < 1
            or packet.slot > 1_000_000
            or len(anchor) != 32
        ):
            return False
        try:
            key = base64.b64decode(disclosed_key_b64, validate=True)
        except Exception:
            return False
        if len(key) != 32:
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
