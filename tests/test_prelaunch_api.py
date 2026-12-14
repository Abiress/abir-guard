"""Pre-launch OWASP API Top 10, BOLA, Security Header, and ML-KEM Tamper Tests."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import http.client
import json
import secrets
import ssl
import tempfile
import time
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

from abir_guard.mcp_http import McpHttpServer, OAuth21TokenValidator
from abir_guard.ml_kem import MLKEM1024


def _make_jwt(secret: bytes, claims: dict) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pay = (
        base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode())
        .decode()
        .rstrip("=")
    )
    sig = (
        base64.urlsafe_b64encode(
            hmac.new(secret, f"{hdr}.{pay}".encode("ascii"), hashlib.sha256).digest()
        )
        .decode()
        .rstrip("=")
    )
    return f"{hdr}.{pay}.{sig}"


def _write_self_signed_cert(tmp_dir: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_dir / "cert.pem"
    key_path = tmp_dir / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def test_mlkem1024_hybrid_aes_gcm_and_1bit_tamper_rejection() -> None:
    kem = MLKEM1024(require_pq=False)
    pk, sk = kem.keygen()
    kem_ct, ss_enc = kem.encapsulate(pk)
    ss_dec = kem.decapsulate(kem_ct, sk)
    assert ss_enc == ss_dec

    def derive_key(ss: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA384(),
            length=32,
            salt=None,
            info=b"Abir-Guard-Hybrid-AES256GCM",
        ).derive(ss)

    aad = b"vault-prelaunch-v1"
    nonce = secrets.token_bytes(12)
    pt = b"top-secret-agent-api-credential"
    sealed = AESGCM(derive_key(ss_enc)).encrypt(nonce, pt, aad)
    assert AESGCM(derive_key(ss_dec)).decrypt(nonce, sealed, aad) == pt

    bad_kem_ct = bytearray(kem_ct)
    bad_kem_ct[0] ^= 0x01
    try:
        ss_bad = kem.decapsulate(bytes(bad_kem_ct), sk)
    except Exception:
        ss_bad = b""
    if ss_bad:
        assert ss_bad != ss_enc
        try:
            AESGCM(derive_key(ss_bad)).decrypt(nonce, sealed, aad)
            raise AssertionError("Tampered KEM CT must fail AES-GCM authentication")
        except InvalidTag:
            pass


def test_owasp_api_bola_auth_headers_ratelimit_and_errors() -> None:
    jwt_secret = b"prelaunch-jwt-hmac-secret-32byte"
    oauth = OAuth21TokenValidator(
        issuer="https://auth.aqdi.world",
        audience="abir-guard-api",
        hs256_secret=jwt_secret,
    )
    with tempfile.TemporaryDirectory() as td:
        cert_path, key_path = _write_self_signed_cert(Path(td))
        srv = McpHttpServer(
            port=0,
            host="127.0.0.1",
            tenant_keys={
                "token-tenant-a-0001": "tenant-a",
                "token-tenant-b-0002": "tenant-b",
            },
            oauth2_validator=oauth,
            rate_limit=12,
            ssl_cert=str(cert_path),
            ssl_key=str(key_path),
        )
        srv.start(blocking=False)
        assert srv.server is not None
        port = srv.server.server_port
        ctx = ssl._create_unverified_context()
        try:
            # 1. Security headers on HEAD /v1/health
            c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
            c.request("HEAD", "/v1/health")
            head_resp = c.getresponse()
            head_resp.read()
            assert head_resp.status == 200
            hdrs = {k.lower(): v for k, v in head_resp.getheaders()}
            assert "strict-transport-security" in hdrs
            assert hdrs["x-content-type-options"] == "nosniff"
            assert "content-security-policy" in hdrs
            c.close()

            # 2. BOLA: Tenant A creates /v1/vault/item-123, Tenant B gets 403
            c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
            c.request(
                "POST",
                "/v1/vault/item-123",
                body=json.dumps({"data": "secret-a"}),
                headers={
                    "Authorization": "Bearer token-tenant-a-0001",
                    "Content-Type": "application/json",
                },
            )
            assert c.getresponse().status == 200
            c.close()

            c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
            c.request(
                "GET", "/v1/vault/item-123", headers={"Authorization": "Bearer token-tenant-b-0002"}
            )
            assert c.getresponse().status == 403
            c.close()

            c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
            c.request(
                "GET",
                "/v1/vault/missing-item",
                headers={"Authorization": "Bearer token-tenant-b-0002"},
            )
            assert c.getresponse().status == 404
            c.close()

            # 3. Broken auth: alg:none & expired JWT rejected with 401
            none_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
            none_pay = base64.urlsafe_b64encode(b'{"sub":"test"}').decode().rstrip("=")
            alg_none = f"{none_hdr}.{none_pay}."
            expired = _make_jwt(
                jwt_secret,
                {
                    "iss": "https://auth.aqdi.world",
                    "aud": "abir-guard-api",
                    "sub": "tenant-a",
                    "exp": int(time.time()) - 3600,
                },
            )
            for tok in (alg_none, expired):
                c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
                c.request("GET", "/v1/vault", headers={"Authorization": f"Bearer {tok}"})
                assert c.getresponse().status == 401
                c.close()

            # 4. Malformed JSON -> generic 400 with zero traceback/path leakage
            c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
            c.request(
                "POST",
                "/v1/vault",
                body=b"{malformed json",
                headers={
                    "Authorization": "Bearer token-tenant-a-0001",
                    "Content-Type": "application/json",
                },
            )
            bad_resp = c.getresponse()
            bad_body = bad_resp.read().decode("utf-8")
            assert bad_resp.status == 400
            assert "Traceback" not in bad_body and "/home/" not in bad_body
            c.close()

            # 5. Rate limiting triggers 429 on /v1/health after limit
            codes = []
            for _ in range(15):
                c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
                c.request("GET", "/v1/health")
                codes.append(c.getresponse().status)
                c.close()
            assert 429 in codes
        finally:
            srv.stop()
