"""Verification tests for P2 government, corporate, and individual CLI features (items 19-31)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
import time
from pathlib import Path

import pytest

from abir_guard import (
    AdminAccessDenied,
    AdminSsoGuard,
    Vault,
    _build_envelope_aad,
    generate_cbom,
    get_pqc_provider,
    init_local_vault,
    list_pqc_providers,
    protect_file,
    register_pqc_provider,
    render_html_report,
    scan_path,
    scan_paths_for_secrets,
    unprotect_file,
)
from abir_guard import (
    main as cli_main,
)
from abir_guard.mcp_http import OAuth21TokenValidator
from abir_guard.rbac import Permission, Role


def _jwt(secret: bytes, claims: dict) -> str:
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


def test_crypto_inventory_scanner_cbom_and_html_report(tmp_path: Path, monkeypatch) -> None:
    sample = tmp_path / "legacy_app.py"
    sample.write_text(
        "import hashlib\nh = hashlib.md5(b'pw')\ns = hashlib.sha1(b'x')\n",
        encoding="utf-8",
    )
    findings = scan_path(tmp_path)
    algs = {f.algorithm for f in findings}
    assert {"MD5", "SHA-1"}.issubset(algs)

    cbom = generate_cbom(findings, target_name="sample-app")
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert len(cbom["components"]) >= 2

    html_out = render_html_report(findings, target_name="sample-app")
    assert "MD5" in html_out and "Abir Guard Cryptographic Inventory Report" in html_out

    cbom_file = tmp_path / "cbom.json"
    html_file = tmp_path / "report.html"
    monkeypatch.setattr(
        sys,
        "argv",
        ["abir-guard", "scan", str(tmp_path), "--cbom", str(cbom_file), "--html", str(html_file)],
    )
    cli_main()
    assert cbom_file.exists() and html_file.exists()


def test_vault_migration_and_pluggable_provider_interface() -> None:
    legacy = Vault(use_pq=False)
    legacy.generate_keypair("mig-k")
    old_ct = legacy.store("mig-k", b"migrate-across-profiles")

    target = Vault(use_pq=True, require_pq=False)
    target.generate_keypair("mig-k")
    new_ct = legacy.migrate_ciphertext(target, "mig-k", old_ct)
    assert target.retrieve("mig-k", new_ct) == b"migrate-across-profiles"

    class _CustomNationalKem:
        name = "test-india-eval-kem"
        standard_ref = "DRAFT-EVAL-001"

        def keygen(self) -> tuple[bytes, bytes]:
            return b"pk-1", b"sk-1"

        def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
            return b"ct-1", b"ss-1" * 8

        def decapsulate(self, ciphertext: bytes, secret_key: bytes) -> bytes:
            return b"ss-1" * 8

    register_pqc_provider(_CustomNationalKem())
    assert "test-india-eval-kem" in list_pqc_providers()
    assert get_pqc_provider("test-india-eval-kem") is not None


def test_admin_sso_rbac_multi_tenant_isolation_and_rate_limits() -> None:
    secret = b"corp-oidc-shared-hs256-secret-32b"
    oidc = OAuth21TokenValidator(
        issuer="https://sso.corp.example",
        audience="abir-guard-admin",
        hs256_secret=secret,
    )
    guard = AdminSsoGuard(
        oidc_validator=oidc,
        saml_verifier=lambda b: (
            {"sub": "saml-op", "tenant_id": "tenant-b"} if b == "valid-saml" else None
        ),
        per_tenant_rpm=2,
    )
    guard.assign_role("tenant-a", "alice", Role("admin", {Permission.ADMIN}))
    guard.assign_role("tenant-b", "saml-op", Role("reader", {Permission.READ}))

    tok_a = _jwt(
        secret,
        {
            "iss": "https://sso.corp.example",
            "aud": "abir-guard-admin",
            "sub": "alice",
            "tenant_id": "tenant-a",
            "exp": int(time.time()) + 120,
        },
    )
    claims_a = guard.authenticate_oidc(tok_a)

    # Cross-tenant access blocked
    with pytest.raises(AdminAccessDenied, match="Cross-tenant"):
        guard.authorize_action(
            claims=claims_a, target_tenant_id="tenant-b", permission=Permission.READ
        )

    # SAML reader cannot write
    claims_b = guard.authenticate_saml("valid-saml")
    with pytest.raises(AdminAccessDenied, match="RBAC"):
        guard.authorize_action(
            claims=claims_b, target_tenant_id="tenant-b", permission=Permission.WRITE
        )

    # Per-tenant quota enforced independently (2 allowed for tenant-a, 3rd denied)
    guard.authorize_action(
        claims=claims_a, target_tenant_id="tenant-a", permission=Permission.WRITE
    )
    guard.authorize_action(
        claims=claims_a, target_tenant_id="tenant-a", permission=Permission.WRITE
    )
    with pytest.raises(AdminAccessDenied, match="rate limit"):
        guard.authorize_action(
            claims=claims_a, target_tenant_id="tenant-a", permission=Permission.WRITE
        )


def test_individual_file_protection_and_secret_leak_precommit(tmp_path: Path) -> None:
    res = init_local_vault(tmp_path / "vault", "strong-user-passphrase")
    assert Path(res["vault_file"]).exists()
    assert len(res["recovery_key"]) >= 16
    assert "unrecoverable" in res["warning"]

    env_plain = tmp_path / ".env"
    env_plain.write_bytes(b"OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmn\n")
    protected = tmp_path / ".env.abir"
    meta = protect_file(env_plain, protected, "strong-user-passphrase")
    assert "aes-256-gcm" in meta["mode"]

    restored = tmp_path / ".env.restored"
    unprotect_file(protected, restored, "strong-user-passphrase")
    assert restored.read_bytes() == env_plain.read_bytes()

    # Pre-commit scanner catches plaintext token in .env (and ignores .abir encrypted artifact)
    leaks = scan_paths_for_secrets([env_plain, protected])
    assert len(leaks) == 1 and leaks[0]["file"] == str(env_plain)


def test_envelope_v2_vector_consistency() -> None:
    vec = json.loads(Path("tests/vectors/envelope_v2_vectors.json").read_text(encoding="utf-8"))
    ex = vec["aad_example"]
    aad = _build_envelope_aad(
        ex["envelope_version"], ex["key_id"], ex["key_version"], ex["kem_ciphertext"]
    )
    assert aad is not None
    assert aad.decode("utf-8") == ex["expected_aad_ascii"]
    assert hashlib.sha256(aad).hexdigest() == ex["expected_aad_sha256_hex"]
