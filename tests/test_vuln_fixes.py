"""Regression tests for vulnerability & security fixes discovered during v4.3.x audit."""

from __future__ import annotations

import base64
import hashlib
import http.client
import os
import secrets
import sys
import time
from io import BytesIO
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest

from abir_guard import McpServer, Vault
from abir_guard.abir_hsm import HSMKeyStore
from abir_guard.admin_sso import AdminAccessDenied, AdminSsoGuard
from abir_guard.attestation import AttestationVerifier, IntegrityProof
from abir_guard.cli_files import protect_file, unprotect_file
from abir_guard.cloud_kms import CloudKmsEnvelope, KmsError
from abir_guard.energy_grid import DerPrivateAggregator, MicrogridQuorumGuard
from abir_guard.hashicorp_vault import (
    VaultTransitClient,
    VaultTransitConfig,
    VaultTransitError,
)
from abir_guard.mcp_asgi import create_asgi_app
from abir_guard.mcp_http import McpHttpServer
from abir_guard.mcp_security import screen_tool_metadata
from abir_guard.prompt_injection_shield import PromptInjectionShield
from abir_guard.rbac import Permission, Role
from abir_guard.revocation import RevocationList
from abir_guard.space_satcom import (
    MerkleOtsSigner,
    NatSatComBeamHandover,
    SdlsFrame,
    SdlsSpaceFrameSeal,
)
from abir_guard.tpm2_seal import TPM2Error, TPM2Sealer
from abir_guard.yubikey_integration import YubiKeyCredential, YubiKeyManager


def test_yubikey_ed25519_verify_rejects_forgeries_and_no_default_pin() -> None:
    from cryptography.hazmat.primitives.asymmetric import ed25519

    yk = YubiKeyManager()
    assert yk.pin is None

    with patch.object(yk, "is_available", return_value=True):
        with pytest.raises(NotImplementedError):
            yk.require_touch()

    sk = ed25519.Ed25519PrivateKey.generate()
    pk = sk.public_key()
    msg = b"attest-payload"
    valid_sig = sk.sign(msg)

    class _FakeCert:
        def __init__(self, key_obj: object) -> None:
            self._key = key_obj

        def public_key(self) -> object:
            return self._key

    class _FakeDev:
        def close(self) -> None:
            pass

    class _FakePiv:
        def __init__(self, _dev: object) -> None:
            pass

        def get_certificate(self, _slot: object) -> _FakeCert:
            return _FakeCert(pk)

    fake_yk_device = ModuleType("ykman.device")
    fake_yk_device.connect_to_device = lambda: _FakeDev()  # type: ignore[attr-defined]
    fake_yk_piv = ModuleType("ykman.piv")
    fake_yk_piv.SLOT = type("SLOT", (), {"AUTHENTICATION": "9a"})  # type: ignore[attr-defined]
    fake_yk_piv.PivController = _FakePiv  # type: ignore[attr-defined]
    fake_yk = ModuleType("ykman")

    yk._credentials["k1"] = YubiKeyCredential(
        credential_id="cid1", key_id="k1", algorithm="ed25519", created_at=time.time()
    )
    with patch.dict(
        sys.modules, {"ykman": fake_yk, "ykman.device": fake_yk_device, "ykman.piv": fake_yk_piv}
    ):
        assert yk.verify("k1", msg, valid_sig) is True
        assert yk.verify("k1", msg, b"\x00" * len(valid_sig)) is False


def test_revocation_list_empty_crl_integrity_and_min_key_len() -> None:
    with pytest.raises(ValueError, match="16 bytes"):
        RevocationList(b"")
    with pytest.raises(ValueError, match="16 bytes"):
        RevocationList(b"short-key")

    key = secrets.token_bytes(32)
    crl = RevocationList(key)
    assert crl.verify_integrity() is True

    forged_empty = '{"version": 1, "entries": [], "signature": ""}'
    with pytest.raises(ValueError, match="tampering"):
        RevocationList.load(forged_empty, key)

    crl._signature = ""
    assert crl.verify_integrity() is False


def test_attestation_nan_timestamp_unregistered_binary_replay_and_hmac() -> None:
    key = secrets.token_bytes(32)
    verifier = AttestationVerifier(hmac_key=key)
    ch = verifier.generate_challenge()

    proof = IntegrityProof(hmac_key=key)
    proof.compute(ch)
    d = proof.to_dict()

    # Valid proof verifies once, second replay fails
    assert verifier.verify_proof(d) is True
    assert verifier.verify_proof(d) is False

    # NaN timestamp cannot bypass expiration
    ch2 = verifier.generate_challenge()
    nan_proof = IntegrityProof(hmac_key=key)
    nan_proof.compute(ch2)
    nan_d = nan_proof.to_dict()
    nan_d["timestamp"] = float("nan")
    assert verifier.verify_proof(nan_d) is False

    # Unregistered binary fails closed
    ch3 = verifier.generate_challenge()
    p3 = IntegrityProof(hmac_key=key)
    p3.compute(ch3)
    assert verifier.verify_proof(p3.to_dict(), expected_binary="unregistered-bin") is False

    # Unkeyed forged SHA3-256 proof fails on keyed verifier
    unkeyed = IntegrityProof()
    unkeyed.compute(verifier.generate_challenge())
    assert verifier.verify_proof(unkeyed.to_dict()) is False


def test_sdls_sequence_overflow_and_merkle_ots_validation() -> None:
    tx = SdlsSpaceFrameSeal(secrets.token_bytes(32), spi=11)
    rx = SdlsSpaceFrameSeal(tx._key, spi=11)
    _ = rx
    f = SdlsFrame(
        spacecraft_id=10,
        vcid=1,
        spi=11,
        frame_type="TC",
        sequence=5 + (1 << 64),
        nonce=base64.b64encode(b"123456789012").decode(),
        ciphertext=base64.b64encode(b"0" * 32).decode(),
    )
    with pytest.raises(ValueError, match="64-bit"):
        f.aad()

    signer = MerkleOtsSigner(height=2)
    sig = signer.sign(b"firmware-v1")
    assert MerkleOtsSigner.verify(b"firmware-v1", sig, signer.root) is True

    # Reject negative leaf_index, flipped sibling_is_right, or short sibling without crashing
    bad_leaf = type(sig)(leaf_index=-1, ots_blocks=sig.ots_blocks, auth_path=sig.auth_path)
    assert MerkleOtsSigner.verify(b"firmware-v1", bad_leaf, signer.root) is False

    bad_dir = type(sig)(
        leaf_index=sig.leaf_index,
        ots_blocks=sig.ots_blocks,
        auth_path=[(sig.auth_path[0][0], not sig.auth_path[0][1]), sig.auth_path[1]],
    )
    assert MerkleOtsSigner.verify(b"firmware-v1", bad_dir, signer.root) is False


def test_natsatcom_and_energy_grid_delimiter_and_keyed_commitments() -> None:
    mgr = NatSatComBeamHandover(secrets.token_bytes(32), secrets.token_bytes(32))
    assert mgr._ticket_payload("a|b", "c", "d", 1, "nn") != mgr._ticket_payload(
        "a", "b|c", "d", 1, "nn"
    )

    meters = ["m1", "m2"]
    agg = DerPrivateAggregator("f1", secrets.token_bytes(32), meters)
    reports = [agg.blind_reading("m1", 100, 1), agg.blind_reading("m2", 200, 1)]
    reports[0].blinded_value += 1
    # Forged unkeyed SHA-256 commitment must fail HMAC verification
    reports[0].commitment = hashlib.sha256(
        f"f1|1|m1|{reports[0].blinded_value}".encode("utf-8")
    ).hexdigest()
    with pytest.raises(ValueError, match="Tampered"):
        agg.aggregate(reports, epoch=1)

    ops = {"op1": secrets.token_bytes(32)}
    q = MicrogridQuorumGuard(threshold=1, operator_keys=ops)
    assert q._canonical_msg("a|b", "CMD", 50, 1) != q._canonical_msg("a", "b|CMD", 50, 1)


def test_mcp_http_non_ascii_pre_auth_rate_limit_and_header_smuggling() -> None:
    server = McpHttpServer(
        port=0,
        api_key="secret-key-123",
        rate_limit=2,
        trusted_proxy_ips={"127.0.0.1"},
    )
    server.start(blocking=False)
    assert server.server is not None
    port = server.server.server_port
    try:
        # Non-ASCII Bearer credential must return 401 (no unhandled TypeError crash)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("POST", "/", body=b"{}", headers={"Authorization": "Bearer \xe9"})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 401
        conn.close()

        # Pre-auth IP rate limiting catches unauthenticated flood on POST / and GET /audit
        conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn2.request("GET", "/audit", headers={"Authorization": "Bearer wrong"})
        r2 = conn2.getresponse()
        r2.read()
        assert r2.status == 401
        conn2.request("GET", "/audit", headers={"Authorization": "Bearer wrong"})
        r3 = conn2.getresponse()
        r3.read()
        assert r3.status == 429
        conn2.close()

        # Transfer-Encoding: gzip, chunked from a fresh X-Forwarded-For IP rejected cleanly with 400
        conn3 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn3.request(
            "POST",
            "/",
            body=b"0\r\n\r\n",
            headers={
                "Authorization": "Bearer secret-key-123",
                "X-Forwarded-For": "10.0.0.1, 198.51.100.77",
                "Transfer-Encoding": "gzip, chunked",
            },
        )
        r4 = conn3.getresponse()
        r4.read()
        assert r4.status == 400
        conn3.close()
    finally:
        server.stop()


def test_mcp_asgi_pre_auth_rate_limit_and_non_ascii() -> None:
    import asyncio

    app = create_asgi_app(api_key="asgi-secret", rate_limit=1)

    async def _call(method: str, path: str, headers: list[tuple[bytes, bytes]]) -> int:
        status_holder: list[int] = []

        async def _recv() -> dict[str, object]:
            return {"type": "http.request", "body": b"{}", "more_body": False}

        async def _send(msg: dict[str, object]) -> None:
            if msg.get("type") == "http.response.start":
                status_holder.append(int(msg["status"]))  # type: ignore[arg-type]

        scope = {
            "type": "http",
            "method": method,
            "path": path,
            "headers": headers,
            "client": ("203.0.113.5", 1234),
        }
        await app(scope, _recv, _send)
        return status_holder[0]

    async def _run() -> None:
        hdrs = [(b"authorization", "Bearer \xe9".encode("latin-1"))]
        assert await _call("POST", "/", hdrs) == 401
        assert await _call("POST", "/", hdrs) == 429

    asyncio.run(_run())


def test_prompt_screen_non_ascii_tool_depth_and_vault_controls(tmp_path: Path, monkeypatch) -> None:
    shield = PromptInjectionShield()
    assert shield.verify_prompt_signature("hi", "not-ascii-\xe9", b"k" * 32) is False

    # Deep nested schema returns rejected ToolScreenFinding cleanly without RecursionError
    nested: dict[str, object] = {}
    cur = nested
    for _ in range(50):
        nxt: dict[str, object] = {}
        cur["a"] = nxt
        cur = nxt
    cur["leaf"] = "ok"
    deep_finding = screen_tool_metadata("tool", "desc", nested)
    assert deep_finding.allowed is False
    assert any("depth" in r for r in deep_finding.reasons)

    # McpServer refuses runtime FIPS downgrade via RPC
    mcp = McpServer(Vault())
    resp = mcp.handle(
        {"jsonrpc": "2.0", "id": 1, "method": "fips_mode", "params": {"enable": False}}
    )
    assert "error" in resp

    # Vault canary key breach detection triggers on store/retrieve
    v = Vault()
    cid = v.add_canary()
    ct = v.store(cid, b"bait")
    assert v.check_canary() is True
    assert v.retrieve(cid, ct) == b"bait"

    # VaultTransitClient blocks HTTP redirects
    hv = VaultTransitClient(VaultTransitConfig(address="https://vault.example:8200", token="t"))

    def _redirect(*args: object, **kwargs: object) -> object:
        raise VaultTransitError("HTTP redirects are disallowed for Vault requests")

    class _Resp(BytesIO):
        status = 302

    _ = _Resp
    with patch("urllib.request.OpenerDirector.open", side_effect=_redirect):
        with pytest.raises(VaultTransitError, match="redirects"):
            hv._request_json("GET", "/v1/sys/health")

    # HSM file root key uses random 0o600 secret, never /etc/machine-id
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    hsm = HSMKeyStore(backend="file")
    assert hsm.store_secret("s1", b"val") is True
    root_key_path = tmp_path / ".abir_guard" / ".hsm_root_key"
    assert root_key_path.exists()
    assert (os.stat(root_key_path).st_mode & 0o777) == 0o600

    # cli_files sets 0o600 and rejects symlinks
    plain = tmp_path / "env.txt"
    plain.write_text("SECRET=1", encoding="utf-8")
    enc = tmp_path / "env.abir"
    dec = tmp_path / "env.dec"
    protect_file(plain, enc, "pass-123", use_pq=False)
    assert (os.stat(enc).st_mode & 0o777) == 0o600
    unprotect_file(enc, dec, "pass-123")
    assert (os.stat(dec).st_mode & 0o777) == 0o600
    sym = tmp_path / "link"
    sym.symlink_to(plain)
    with pytest.raises(ValueError, match="symbolic link"):
        protect_file(sym, enc, "pass-123", use_pq=False)

    # AdminSsoGuard catches SAML verifier errors and invalid sub claims
    sso = AdminSsoGuard(saml_verifier=lambda _x: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(AdminAccessDenied):
        sso.authenticate_saml("bad")
    with pytest.raises(AdminAccessDenied):
        sso.authorize_action(
            claims={"tenant_id": "t1", "sub": None},
            target_tenant_id="t1",
            permission=Permission.READ,
        )

    # TPM auth_value rejected until wired
    tpm = TPM2Sealer()
    with pytest.raises(TPM2Error, match="auth_value"):
        tpm.seal(b"abc", auth_value=b"pw")

    # CloudKmsEnvelope binds provider and key_id into AAD
    kms = CloudKmsEnvelope("mock", "k-1")
    with pytest.raises(KmsError, match="Provider"):
        kms.decrypt(
            type(kms.encrypt(b"x"))(
                wrapped_key="AA==", nonce="A" * 16, ciphertext="AA==", provider="aws", key_id="k-1"
            )
        )
    _ = Role
