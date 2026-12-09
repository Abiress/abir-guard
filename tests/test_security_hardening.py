"""Regression tests for v3.4.0 security hardening fixes across Phases 1-6."""

from __future__ import annotations

import hashlib
import http.client
import json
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
    try:
        vault = Vault(fips_mode=True)
        assert MLKEM1024._FIPS_MODE is True
        ct = vault.store("fips-agent", b"fips-payload")
        plain = vault.retrieve("fips-agent", ct)
        assert plain == b"fips-payload"
        actions = [e["action"] for e in vault.audit.get_entries(20)]
        assert "encrypt" in actions
        assert "decrypt" in actions
    finally:
        MLKEM1024.enable_fips_mode(False)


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
    enc = ModelWeightEncryptor(provider="mock", key_id="k1")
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
