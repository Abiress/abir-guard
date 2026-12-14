"""Regression tests for v3.4.0 security hardening fixes across Phases 1-6."""

from __future__ import annotations

import hashlib
import http.client
import json
import socket
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from abir_guard import Vault
from abir_guard.abir_hsm import HSMKeyStore
from abir_guard.cloud_kms import CloudKmsEnvelope, KmsError
from abir_guard.crypto_store import EncryptedVault
from abir_guard.mcp_http import McpHttpServer
from abir_guard.ml_kem import MLKEM1024
from abir_guard.model_weight_encryption import ModelWeightEncryptor
from abir_guard.multi_agent_key_sharing import MultiAgentKeySharing, QuorumPolicy
from abir_guard.pq_tls import PostQuantumTls
from abir_guard.prompt_injection_shield import PromptInjectionShield
from abir_guard.qkd_network import Bb84Network
from abir_guard.revocation import RevocationList, RevocationReason
from abir_guard.secure_enclave_llm import SecureEnclaveLLM
from abir_guard.tpm2_seal import TPM2Sealer


def test_vault_public_key_does_not_equal_secret_key() -> None:
    vault = Vault()
    pub, sec = vault.generate_keypair("agent-asym")
    assert pub != sec


def test_vault_fails_closed_on_tampered_attestation() -> None:
    vault = Vault()
    ct = vault.store("agent-att", b"top-secret")
    vault._integrity_proof.challenge = "tampered-challenge"
    with pytest.raises(ValueError, match="Runtime integrity check failed"):
        vault.retrieve("agent-att", ct)


def test_vault_crl_blocks_revoked_key() -> None:
    vault = Vault()
    ct = vault.store("agent-rev", b"secret")
    vault.revoke_key("agent-rev", reason="compromised", revoked_by="admin")
    with pytest.raises(ValueError, match="revoked"):
        vault.store("agent-rev", b"new-secret")
    with pytest.raises(ValueError, match="revoked"):
        vault.retrieve("agent-rev", ct)


def test_vault_fips_init_logs_audit_and_rotation() -> None:
    vault = Vault(fips_mode=True)
    ct = vault.store("fips-agent", b"fips-payload")
    plain = vault.retrieve("fips-agent", ct)
    assert plain == b"fips-payload"
    actions = [e["action"] for e in vault.audit.get_entries(20)]
    assert "encrypt" in actions
    assert "decrypt" in actions


def test_crypto_store_persists_salt_across_instances(tmp_path: Path, monkeypatch) -> None:
    import abir_guard.crypto_store as cs

    monkeypatch.setattr(cs, "VAULT_DIR", tmp_path)
    monkeypatch.setattr(cs, "KEYS_FILE", tmp_path / "keys.enc")

    v1 = EncryptedVault("strong-passphrase-123")
    v1.store_key("agent-1", "pub1", "sec1")
    v1.save()

    v2 = EncryptedVault("strong-passphrase-123")
    assert v2.load() is True
    assert v2.get_secret("agent-1") == "sec1"

    v_wrong = EncryptedVault("wrong-passphrase")
    with pytest.raises(ValueError, match="Vault load failed"):
        v_wrong.load()


def test_revocation_list_rejects_empty_signature_when_populated() -> None:
    crl = RevocationList(b"k" * 32)
    crl.revoke("k1", RevocationReason.COMPROMISED)
    exported = json.loads(crl.export())
    exported["signature"] = ""
    with pytest.raises(ValueError, match="tampering"):
        RevocationList.load(json.dumps(exported), b"k" * 32)


def test_mcp_http_rejects_public_without_key_and_negative_content_length() -> None:
    with pytest.raises(ValueError, match="Refusing to bind publicly"):
        McpHttpServer(port=0, public=True, api_key=None)

    srv = McpHttpServer(port=0, host="127.0.0.1", api_key="secret-token")
    srv.start(blocking=False)
    try:
        assert srv.server is not None
        port = srv.server.server_port
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/",
            body=b"",
            headers={
                "Authorization": "Bearer secret-token",
                "Content-Length": "-5",
            },
        )
        resp = conn.getresponse()
        assert resp.status == 400
        conn.close()
    finally:
        srv.stop()


def test_mcp_http_idle_socket_does_not_block_health_and_closes_audit_without_key() -> None:
    """Idle sockets must not block /health, /audit closes without a key, bad JSON is handled."""
    # 1. No api_key refused by default; with allow_unauthenticated=True /audit stays 401
    with pytest.raises(ValueError, match="Mandatory authentication"):
        McpHttpServer(port=0, host="127.0.0.1", api_key=None)
    open_srv = McpHttpServer(port=0, host="127.0.0.1", api_key=None, allow_unauthenticated=True)
    open_srv.start(blocking=False)
    try:
        assert open_srv.server is not None
        open_port = open_srv.server.server_port
        conn = http.client.HTTPConnection("127.0.0.1", open_port, timeout=3)
        conn.request("GET", "/audit")
        audit_resp = conn.getresponse()
        assert audit_resp.status == 401
        conn.close()
    finally:
        open_srv.stop()

    # 2. ThreadingHTTPServer + max_connections: idle socket cannot stall /health
    srv = McpHttpServer(
        port=0,
        host="127.0.0.1",
        api_key="secret-token",
        max_connections=3,
        request_timeout=2.0,
    )
    srv.start(blocking=False)
    idle_sock = None
    try:
        assert srv.server is not None
        port = srv.server.server_port
        idle_sock = socket.create_connection(("127.0.0.1", port), timeout=3)
        # Do NOT send any HTTP bytes on idle_sock; verify /health answers immediately
        t0 = time.monotonic()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("GET", "/health")
        health = conn.getresponse()
        elapsed = time.monotonic() - t0
        assert health.status == 200
        assert json.loads(health.read())["status"] == "ok"
        assert elapsed < 1.5
        conn.close()

        # Non-object JSON arrays/scalars/null and invalid UTF-8 return clean errors
        for bad_body in (b"[]", b"1", b"null", b"\xff\xfe\xfd"):
            bad_conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            bad_conn.request(
                "POST",
                "/",
                body=bad_body,
                headers={
                    "Authorization": "Bearer secret-token",
                    "Content-Length": str(len(bad_body)),
                },
            )
            bad_resp = bad_conn.getresponse()
            assert bad_resp.status == 200
            parsed = json.loads(bad_resp.read())
            assert "error" in parsed
            bad_conn.close()

        # Authorized /audit succeeds with valid token
        auth_conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        auth_conn.request("GET", "/audit", headers={"Authorization": "Bearer secret-token"})
        ok_audit = auth_conn.getresponse()
        assert ok_audit.status == 200
        assert "log" in json.loads(ok_audit.read())
        auth_conn.close()
    finally:
        if idle_sock is not None:
            idle_sock.close()
        srv.stop()


def test_qkd_zero_noise_produces_non_zero_distinct_keys() -> None:
    qkd = Bb84Network(noise_rate=0.0)
    s1 = qkd.run_session(rounds=256)
    s2 = qkd.run_session(rounds=256)
    assert s1.accepted is True
    assert len(s1.sifted_key) == 32
    assert s1.sifted_key != hashlib.sha256(b"\x00" * len(s1.sifted_key)).digest()
    assert s1.sifted_key != s2.sifted_key


def test_pq_tls_client_server_secrets_match() -> None:
    from cryptography.hazmat.primitives.asymmetric import x25519

    pq = PostQuantumTls(require_pq=False)
    srv_kem_pk, srv_kem_sk = pq.kem.keygen()
    srv_x_sk = x25519.X25519PrivateKey.generate()
    srv_x_pk = srv_x_sk.public_key().public_bytes_raw()

    client_secrets = pq.derive_hybrid_secret(srv_kem_pk, srv_x_pk)
    assert len(client_secrets.client_ephemeral_x25519_public_key) == 32

    server_secrets = pq.server_derive_hybrid_secret(
        client_kem_ct=client_secrets.client_hello_kem_ct,
        client_ephemeral_x25519_public_key=client_secrets.client_ephemeral_x25519_public_key,
        server_kem_public_key=srv_kem_pk,
        server_kem_secret_key=srv_kem_sk,
        server_x25519_secret_key=srv_x_sk.private_bytes_raw(),
    )
    assert client_secrets.shared_secret == server_secrets.shared_secret
    assert client_secrets.tls_exporter_secret == server_secrets.tls_exporter_secret


def test_prompt_quarantine_uses_random_nonces() -> None:
    shield = PromptInjectionShield()
    key = b"k" * 32
    q1 = shield.quarantine_prompt("same prompt", key)
    q2 = shield.quarantine_prompt("same prompt", key)
    assert q1.nonce_b64 != q2.nonce_b64
    assert shield.restore_quarantined_prompt(q1, key) == "same prompt"


def test_multi_agent_key_sharing_rejects_duplicates_and_oversized_secret() -> None:
    sharing = MultiAgentKeySharing(QuorumPolicy(threshold=2, total_agents=3))
    with pytest.raises(ValueError, match="field limit"):
        sharing.split(b"X" * 66, ["a1", "a2", "a3"])

    shares = sharing.split(b"A" * 32, ["a1", "a2", "a3"])
    with pytest.raises(ValueError, match="duplicate"):
        sharing.recover([shares[0], shares[0]], output_len=32)


def test_secure_enclave_llm_rejects_future_and_replayed_evidence() -> None:
    enclave = SecureEnclaveLLM(max_age_seconds=300)
    ev = enclave.create_evidence("intel-tdx", "abc", "nonce-1")
    ev.issued_at = time.time() + 1000
    assert enclave.verify_evidence(ev, "abc") is False

    ev2 = enclave.create_evidence("intel-tdx", "abc", "nonce-2")
    assert enclave.verify_evidence(ev2, "abc") is True
    # Replay must fail
    assert enclave.verify_evidence(ev2, "abc") is False


def test_hsm_file_uses_aesgcm_and_blocks_traversal(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    hsm = HSMKeyStore("file")
    assert hsm.store_secret("safe-key", b"secret-val") is True
    raw = (tmp_path / ".abir_guard" / "safe-key.key").read_bytes()
    assert raw.startswith(b"AGH2")
    assert hsm.retrieve_secret("safe-key") == b"secret-val"
    assert hsm.store_secret("../escape", b"evil") is False


def test_model_weight_metadata_aad_and_kms_key_id_checked() -> None:
    enc = ModelWeightEncryptor(provider="mock", key_id="k1", allow_insecure_mock=True)
    bundle = enc.encrypt_bytes(b"weights", metadata={"model": "m1"})
    bundle.metadata["model"] = "tampered"
    with pytest.raises(Exception):
        enc.decrypt_bytes(bundle)

    kms1 = CloudKmsEnvelope("mock", "key-a")
    kms2 = CloudKmsEnvelope("mock", "key-b")
    ct = kms1.encrypt(b"payload")
    with pytest.raises(KmsError, match="Key ID mismatch"):
        kms2.decrypt(ct)


def test_tpm2_software_fallback_uses_non_hardcoded_key(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    tpm = TPM2Sealer()
    with patch.object(tpm, "is_available", return_value=False):
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            sealed = tpm.seal(b"tpm-secret", pcr_indices=[0, 7])
            assert tpm.unseal(sealed) == b"tpm-secret"
            # Tampered policy hash must fail
            sealed.policy_hash = "0" * 64
            with pytest.raises(Exception):
                tpm.unseal(sealed)


# ──────────────────────────────────────────────────────────────────────────────
# Regression tests for Issues 1–6
# ──────────────────────────────────────────────────────────────────────────────


def test_vault_auto_rotation_preserves_prior_key_versions_for_retrieve() -> None:
    """Issue 1: Automatic key rotation versions keys and retains prior versions."""
    from abir_guard.rotation import KeyRotationManager

    for fips in (False, True):
        vault = Vault(fips_mode=fips)
        vault._rotation_mgr = KeyRotationManager(default_max_operations=1)

        ct_v1 = vault.store("rot-agent", b"gen-1-secret")
        assert ct_v1.key_id == "rot-agent"
        assert ct_v1.key_version == 1

        # Second store triggers needs_rotation() -> _rotate_key() -> v2
        ct_v2 = vault.store("rot-agent", b"gen-2-secret")
        assert ct_v2.key_version == 2

        # Both generations must remain decryptable
        assert vault.retrieve("rot-agent", ct_v1) == b"gen-1-secret"
        assert vault.retrieve("rot-agent", ct_v2) == b"gen-2-secret"


def test_vault_retrieve_blocks_decryption_when_verify_proof_false_default_and_fips() -> None:
    """Issue 2: Failed attestation never reaches decrypt in default or FIPS mode."""
    vault_default = Vault(fips_mode=False)
    ct_default = vault_default.store("att-def", b"secret-default")
    with (
        patch.object(vault_default._attestation_verifier, "verify_proof", return_value=False),
        patch.object(vault_default.encryptor, "decrypt") as mock_dec,
    ):
        with pytest.raises(ValueError, match="Runtime integrity check failed"):
            vault_default.retrieve("att-def", ct_default)
        mock_dec.assert_not_called()

    vault_fips = Vault(fips_mode=True)
    ct_fips = vault_fips.store("att-fips", b"secret-fips")
    assert vault_fips._fips_encryptor is not None
    with (
        patch.object(vault_fips._attestation_verifier, "verify_proof", return_value=False),
        patch.object(vault_fips._fips_encryptor, "decrypt") as mock_fips_dec,
    ):
        with pytest.raises(ValueError, match="Runtime integrity check failed"):
            vault_fips.retrieve("att-fips", ct_fips)
        mock_fips_dec.assert_not_called()


def test_mlkem_enable_fips_mode_blocks_existing_fallback_keygen_encaps_decaps() -> None:
    """Issue 3: Existing fallback MLKEM1024 refuses keygen/encaps/decaps in FIPS mode."""
    from abir_guard.fips_mode import FIPSModeError

    kem = MLKEM1024(require_pq=False, warn_on_fallback=False)
    # Force fallback state so this test always exercises the X25519 branch even with pqcrypto
    kem._backend = "x25519"
    kem._kem = None
    kem._available = False

    pk, sk = kem.keygen()
    ct, ss = kem.encapsulate(pk)
    assert kem.decapsulate(ct, sk) == ss

    try:
        MLKEM1024.enable_fips_mode(True)
        with pytest.raises(FIPSModeError):
            kem.keygen()
        with pytest.raises(FIPSModeError):
            kem.encapsulate(pk)
        with pytest.raises(FIPSModeError):
            kem.decapsulate(ct, sk)
    finally:
        MLKEM1024.enable_fips_mode(False)


def test_run_tests_fails_on_mismatched_kem_secrets(monkeypatch) -> None:
    """Issue 4: run_tests.test_ml_kem & run_all_tests fail when ss != ss2."""
    import sys

    sys.path.insert(0, str(Path(__file__).parent))
    import run_tests

    class FakeMismatchKem:
        def __init__(self, require_pq: bool = True) -> None:
            pass

        def is_available(self) -> bool:
            return True

        def keygen(self) -> tuple[bytes, bytes]:
            return b"pk", b"sk"

        def encapsulate(self, pk: bytes) -> tuple[bytes, bytes]:
            return b"ct", b"secret-1"

        def decapsulate(self, ct: bytes, sk: bytes) -> bytes:
            return b"secret-2-mismatch"

    monkeypatch.setattr(run_tests, "MLKEM1024", FakeMismatchKem)
    with pytest.raises(AssertionError, match="mismatch"):
        run_tests.test_ml_kem()
    assert run_tests.run_all_tests() is False


def test_cli_info_matches_default_vault_encryptor(capsys, monkeypatch) -> None:
    """Issue 5: info CLI matches default v4.3 Vault encryptor honestly across pq/no-pq."""
    import sys

    from abir_guard import main

    monkeypatch.setattr(sys, "argv", ["abir-guard", "info"])
    main()
    out = capsys.readouterr().out
    default_vault = Vault()
    assert default_vault.encryptor.use_pq is True
    kem = getattr(default_vault.encryptor, "_kem", None)
    if kem is not None and getattr(kem, "is_quantum_safe", False):
        assert "ML-KEM-1024 + X25519 + AES-256-GCM" in out
    else:
        assert "X25519 + HKDF-SHA256 + AES-256-GCM" in out
        assert "ML-KEM" not in out

    # Explicit classical opt-in round-trip works
    classical_vault = Vault(use_pq=False)
    ct = classical_vault.store("classical-agent", b"classical-secret")
    assert classical_vault.retrieve("classical-agent", ct) == b"classical-secret"


def test_mlkem_decapsulate_watchdog_300ms_and_fast_path() -> None:
    """Issue 6: MLKEM1024.decapsulate enforces 200ms watchdog."""
    from abir_guard.ml_kem import HANDSHAKE_TIMEOUT, SecurityException

    kem = MLKEM1024(require_pq=False, warn_on_fallback=False)
    pk, sk = kem.keygen()
    ct, ss = kem.encapsulate(pk)

    # Fast path succeeds
    assert kem.decapsulate(ct, sk) == ss

    # Delayed decapsulation (>200ms) must raise SecurityException
    call_idx = 0
    base = time.perf_counter()

    def slow_perf() -> float:
        nonlocal call_idx
        call_idx += 1
        return base if call_idx == 1 else base + HANDSHAKE_TIMEOUT + 0.1  # 300ms elapsed

    with patch("abir_guard.ml_kem.time.perf_counter", side_effect=slow_perf):
        with pytest.raises(SecurityException, match="Latency Anomaly"):
            kem.decapsulate(ct, sk)
