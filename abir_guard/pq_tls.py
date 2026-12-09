"""Phase 6 hybrid post-quantum TLS helpers."""

from __future__ import annotations

import hashlib
import ssl
from dataclasses import dataclass

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .ml_kem import MLKEM1024


@dataclass
class HybridTlsSecrets:
    client_hello_kem_ct: bytes
    shared_secret: bytes
    tls_exporter_secret: bytes
    client_ephemeral_x25519_public_key: bytes = b""


class PostQuantumTls:
    """Hybrid key schedule: ML-KEM + X25519 + HKDF, with TLS 1.3 contexts."""

    def __init__(self, require_pq: bool = True):
        self.kem = MLKEM1024(require_pq=require_pq)

    def build_server_context(self, certfile: str, keyfile: str) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
        ctx.options |= ssl.OP_NO_COMPRESSION
        return ctx

    def build_client_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.options |= ssl.OP_NO_COMPRESSION
        return ctx

    @staticmethod
    def _combine_and_expand(
        kem_ss: bytes,
        x25519_ss: bytes,
        transcript: bytes,
    ) -> tuple[bytes, bytes]:
        combined = hashlib.sha256(kem_ss + x25519_ss + transcript).digest()
        exporter = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"abir-guard-pq-tls-v1",
            info=b"tls13-exporter",
            backend=default_backend(),
        ).derive(combined)
        return combined, exporter

    def derive_hybrid_secret(
        self, server_kem_public_key: bytes, server_x25519_public_key: bytes
    ) -> HybridTlsSecrets:
        kem_ct, kem_ss = self.kem.encapsulate(server_kem_public_key)

        eph_sk = x25519.X25519PrivateKey.generate()
        eph_pk_bytes = eph_sk.public_key().public_bytes_raw()
        server_pk = x25519.X25519PublicKey.from_public_bytes(server_x25519_public_key)
        x25519_ss = eph_sk.exchange(server_pk)

        transcript = server_kem_public_key + server_x25519_public_key + eph_pk_bytes
        combined, exporter = self._combine_and_expand(kem_ss, x25519_ss, transcript)

        return HybridTlsSecrets(
            client_hello_kem_ct=kem_ct,
            shared_secret=combined,
            tls_exporter_secret=exporter,
            client_ephemeral_x25519_public_key=eph_pk_bytes,
        )

    def server_derive_hybrid_secret(
        self,
        client_kem_ct: bytes,
        client_ephemeral_x25519_public_key: bytes,
        server_kem_public_key: bytes,
        server_kem_secret_key: bytes,
        server_x25519_secret_key: bytes,
    ) -> HybridTlsSecrets:
        """Server-side counterpart recovering the matching hybrid + exporter secrets."""
        kem_ss = self.kem.decapsulate(client_kem_ct, server_kem_secret_key)
        srv_x_sk = x25519.X25519PrivateKey.from_private_bytes(server_x25519_secret_key)
        srv_x_pk_bytes = srv_x_sk.public_key().public_bytes_raw()
        cli_x_pk = x25519.X25519PublicKey.from_public_bytes(client_ephemeral_x25519_public_key)
        x25519_ss = srv_x_sk.exchange(cli_x_pk)

        transcript = server_kem_public_key + srv_x_pk_bytes + client_ephemeral_x25519_public_key
        combined, exporter = self._combine_and_expand(kem_ss, x25519_ss, transcript)

        return HybridTlsSecrets(
            client_hello_kem_ct=client_kem_ct,
            shared_secret=combined,
            tls_exporter_secret=exporter,
            client_ephemeral_x25519_public_key=client_ephemeral_x25519_public_key,
        )
