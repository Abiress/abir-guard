"""Phase 6 hybrid post-quantum TLS helpers."""

from __future__ import annotations

import ssl
from dataclasses import dataclass

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .ml_kem import MLKEM1024, HybridKem, MlKemParameterized


@dataclass
class HybridTlsSecrets:
    client_hello_kem_ct: bytes
    shared_secret: bytes
    tls_exporter_secret: bytes
    client_ephemeral_x25519_public_key: bytes = b""


class PostQuantumTls:
    """Hybrid key schedule (ML-KEM + X25519 + HKDF-SHA384) and TLS 1.3 contexts."""

    def __init__(self, require_pq: bool = True, level: int = 1024):
        self.level = level
        if level == 1024:
            self.kem: MLKEM1024 = MLKEM1024(require_pq=require_pq)
        else:
            self.kem = MlKemParameterized(level=level, require_pq=require_pq)

    def build_server_context(self, certfile: str, keyfile: str) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
        ctx.options |= ssl.OP_NO_COMPRESSION | getattr(ssl, "OP_NO_TICKET", 0)
        return ctx

    def build_client_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.options |= ssl.OP_NO_COMPRESSION | getattr(ssl, "OP_NO_TICKET", 0)
        return ctx

    @staticmethod
    def _combine_and_expand(
        kem_ss: bytes,
        x25519_ss: bytes,
        server_kem_pk: bytes,
        server_x_pk: bytes,
        kem_ct: bytes,
        client_x_pk: bytes,
    ) -> tuple[bytes, bytes]:
        combined = HybridKem.derive_transcript_key(
            ml_ss=kem_ss,
            x_ss=x25519_ss,
            ml_pk=server_kem_pk,
            x_pk=server_x_pk,
            ml_ct=kem_ct,
            x_ct=client_x_pk,
            context=b"abir-guard-pq-tls-v2",
        )
        exporter = HKDF(
            algorithm=hashes.SHA384(),
            length=32,
            salt=b"abir-guard-pq-tls-v2",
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
        if not any(x25519_ss):
            raise ValueError("Rejected all-zero X25519 shared secret")

        combined, exporter = self._combine_and_expand(
            kem_ss, x25519_ss, server_kem_public_key, server_x25519_public_key, kem_ct, eph_pk_bytes
        )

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
        dk_offsets = {512: (768, 1568, 1632), 768: (1152, 2336, 2400), 1024: (1536, 3104, 3168)}
        if self.kem.backend() in {"pqcrypto", "liboqs"} and self.level in dk_offsets:
            ek_start, ek_end, dk_len = dk_offsets[self.level]
            if len(server_kem_secret_key) == dk_len:
                embedded_ek = server_kem_secret_key[ek_start:ek_end]
                if server_kem_public_key != embedded_ek:
                    raise ValueError("server_kem_public_key does not match server_kem_secret_key")
        elif self.kem.backend() == "x25519":
            expected_pk = (
                x25519.X25519PrivateKey.from_private_bytes(server_kem_secret_key)
                .public_key()
                .public_bytes_raw()
            )
            if server_kem_public_key != expected_pk:
                raise ValueError("server_kem_public_key does not match X25519 fallback secret")
        kem_ss = self.kem.decapsulate(client_kem_ct, server_kem_secret_key)
        srv_x_sk = x25519.X25519PrivateKey.from_private_bytes(server_x25519_secret_key)
        srv_x_pk_bytes = srv_x_sk.public_key().public_bytes_raw()
        cli_x_pk = x25519.X25519PublicKey.from_public_bytes(client_ephemeral_x25519_public_key)
        x25519_ss = srv_x_sk.exchange(cli_x_pk)
        if not any(x25519_ss):
            raise ValueError("Rejected all-zero X25519 shared secret")

        combined, exporter = self._combine_and_expand(
            kem_ss,
            x25519_ss,
            server_kem_public_key,
            srv_x_pk_bytes,
            client_kem_ct,
            client_ephemeral_x25519_public_key,
        )

        return HybridTlsSecrets(
            client_hello_kem_ct=client_kem_ct,
            shared_secret=combined,
            tls_exporter_secret=exporter,
            client_ephemeral_x25519_public_key=client_ephemeral_x25519_public_key,
        )
