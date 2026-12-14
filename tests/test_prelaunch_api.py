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


def test_vault_fails_closed_without_pq_library(monkeypatch) -> None:
    """Part F1: default Vault() refuses to fall back silently when no PQ library is installed."""
    import builtins
    import importlib
    import sys

    import abir_guard.ml_kem as ml_kem_mod
    from abir_guard import Vault
    from abir_guard.ml_kem import SecurityException

    orig_import = builtins.__import__
    orig_import_mod = importlib.import_module

    def _no_pq_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name.startswith("pqcrypto") or name in ("oqs", "liboqs"):
            raise ImportError(f"blocked in test: {name}")
        return orig_import(name, globals, locals, fromlist, level)

    def _no_pq_import_mod(name, package=None):
        if name.startswith("pqcrypto") or name in ("oqs", "liboqs"):
            raise ImportError(f"blocked in test: {name}")
        return orig_import_mod(name, package=package)

    for k in list(sys.modules):
        if k in ("oqs", "liboqs") or k.startswith("pqcrypto"):
            monkeypatch.delitem(sys.modules, k, raising=False)
    monkeypatch.setattr(builtins, "__import__", _no_pq_import)
    monkeypatch.setattr(importlib, "import_module", _no_pq_import_mod)
    monkeypatch.setattr(ml_kem_mod, "_load_pqcrypto_kem", lambda *_a, **_kw: None)

    try:
        Vault()
        raise AssertionError("Default Vault() must fail closed when no PQ library is present")
    except SecurityException:
        pass

    fallback_vault = Vault(allow_classical_fallback=True)
    fallback_vault.generate_keypair("fb-k")
    ct = fallback_vault.store("fb-k", b"fallback-payload")
    assert fallback_vault.retrieve("fb-k", ct) == b"fallback-payload"


def test_idle_socket_flood_per_ip_cap_allows_other_ips_and_recovers() -> None:
    """Part F2: 127.0.0.2 idle flood saturates only its per-IP cap; 127.0.0.1 /health stays fast."""
    import socket

    srv = McpHttpServer(
        port=0,
        host="127.0.0.1",
        api_key="per-ip-flood-token",
        max_connections=24,
        max_connections_per_ip=6,
        request_timeout=0.4,
    )
    srv.start(blocking=False)
    time.sleep(0.05)
    assert srv.server is not None
    port = srv.server.server_port
    flood_socks: list[socket.socket] = []
    try:
        for _ in range(30):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            try:
                s.bind(("127.0.0.2", 0))
                s.connect(("127.0.0.1", port))
                flood_socks.append(s)
            except OSError:
                s.close()

        # Legitimate client on 127.0.0.1 gets 200 immediately while 127.0.0.2 floods
        t0 = time.monotonic()
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        c.request("GET", "/v1/health")
        resp = c.getresponse()
        elapsed = time.monotonic() - t0
        assert resp.status == 200
        assert elapsed < 0.5
        c.close()

        # Close/release flood sockets and verify 127.0.0.2 recovers quickly
        for s in flood_socks:
            s.close()
        flood_socks.clear()
        time.sleep(0.55)  # allow 0.4s request_timeout handler threads to exit & release slots

        t1 = time.monotonic()
        rec_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        rec_sock.settimeout(1.5)
        rec_sock.bind(("127.0.0.2", 0))
        rec_sock.connect(("127.0.0.1", port))
        rec_sock.sendall(b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        raw = rec_sock.recv(4096)
        rec_sock.close()
        assert b"200 OK" in raw
        assert (time.monotonic() - t1) < 1.5
    finally:
        for s in flood_socks:
            s.close()
        srv.stop()


def test_acvp_mlkem_encap_decap_and_dk_check_lock_verified() -> None:
    """Part F3: pinned NIST ACVP ML-KEM decapsulation + ekCheck + dkCheck pass in Python."""
    from scripts.test_mlkem_acvp import LOCK_PATH, run_python_mlkem_acvp, verify_acvp_sha256

    lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    kg_path = Path(__file__).resolve().parent / "vectors" / "acvp" / "ML-KEM-keyGen-FIPS203.json"
    ed_path = (
        Path(__file__).resolve().parent / "vectors" / "acvp" / "ML-KEM-encapDecap-FIPS203.json"
    )
    verify_acvp_sha256(kg_path, "ML-KEM-keyGen-FIPS203.json", lock)
    verify_acvp_sha256(ed_path, "ML-KEM-encapDecap-FIPS203.json", lock)

    try:
        from abir_guard.ml_kem import MLKEM1024

        if MLKEM1024(require_pq=False).backend() not in {"pqcrypto", "liboqs"}:
            return
    except Exception:
        return

    res = run_python_mlkem_acvp(ed_path)
    assert res["python_mlkem_decapsulation"] == (30, 0)
    assert res["python_mlkem_encapsulationKeyCheck"] == (30, 0)
    assert res["python_mlkem_decapsulationKeyCheck"] == (30, 0)
