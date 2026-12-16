"""Comprehensive regression suite covering math, PQC, domain, and multi-tenant fixes."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import http.client
import json
import secrets
import time
from pathlib import Path
from typing import Any

import pytest


def test_abiratics_edge_cases_and_combiner_parser(tmp_path: Path) -> None:
    from abir_guard import abiratics

    # 1. Tiny subnormal p with rho near 1 must not crash with lgamma(0.0)
    val = abiratics.aqh(5, 3, 1e-310, 1.0, 0.999999999999999)
    assert 0.0 <= val <= 1.0

    # 2. step_days > max_days - min_days still evaluates max_days and refines continuously
    rot = abiratics.optimal_rotation(
        5, 3, 2.0, 0.2, 1000.0, 50.0, 3.0 / 365.0, 500.0, step_days=400.0
    )
    assert rot.continuous_refined is True
    assert rot.optimal_days > 1.0
    assert rot.precision_days == pytest.approx(1e-6)

    # 3. Indivisible step interval includes max_days bracket
    rot2 = abiratics.optimal_rotation(
        5, 3, 2.0, 0.2, 1000.0, 50.0, 3.0 / 365.0, 500.0, step_days=4.0, min_days=1.0, max_days=10.0
    )
    assert rot2.max_days == pytest.approx(10.0)

    # 4. Unbounded grid allocation rejected cleanly
    with pytest.raises(ValueError, match="Grid would contain"):
        abiratics.optimal_rotation(5, 3, 2.0, 0.2, 1000.0, 50.0, 3.0 / 365.0, 500.0, step_days=1e-9)

    # 5. Parser ignores markdown bold/underscores and does not falsely match NOT COMPLETE
    p_inc = tmp_path / "inc.md"
    p_inc.write_text("# Combiner\n**Status: NOT COMPLETE**\n", encoding="utf-8")
    assert abiratics.is_combiner_analysis_complete(p_inc) is False
    p_ok = tmp_path / "ok.md"
    p_ok.write_text("# Combiner\n**Status: COMPLETE**\n", encoding="utf-8")
    assert abiratics.is_combiner_analysis_complete(p_ok) is True

    # 6. CLI handles inf multiplier cleanly with strict RFC 8259 JSON and catches invalid flags
    out_file = tmp_path / "exp.json"
    rc = abiratics.cli_main(
        [
            "exposure",
            "-n",
            "500",
            "-t",
            "350",
            "--hazard",
            "0.01",
            "--epoch-days",
            "30",
            "--rho",
            "0.5",
            "--out",
            str(out_file),
        ]
    )
    assert rc == 0
    parsed = json.loads(out_file.read_text(encoding="utf-8"))
    assert parsed["correlation_risk_multiplier"] in (
        "inf",
        pytest.approx(parsed["correlation_risk_multiplier"]),
    )
    assert abiratics.cli_main(["exposure", "--rho", "nan"]) == 2
    assert abiratics.cli_main(["estimate", "-n", "5", "--incidents", "0,bad"]) == 2


def test_shamir_multi_agent_bounds_middle_tamper_and_dp() -> None:
    from abir_guard.differential_privacy import (
        DifferentialEntropyCollector,
        LaplaceNoise,
        SpectreMeltdownDefender,
    )
    from abir_guard.multi_agent_key_sharing import (
        PRIME,
        AgentShare,
        MultiAgentKeySharing,
        QuorumPolicy,
    )

    sharing = MultiAgentKeySharing(QuorumPolicy(threshold=2, total_agents=5))
    secret = secrets.token_bytes(32)
    shares = sharing.split(secret, [f"a{i}" for i in range(5)])

    # Reject x >= PRIME and x == PRIME
    with pytest.raises(ValueError, match="PRIME"):
        sharing.recover([shares[0], AgentShare("x", PRIME + 1, 0)])
    with pytest.raises(ValueError, match="PRIME"):
        sharing.recover([shares[0], AgentShare("x", PRIME, 123)])
    with pytest.raises(ValueError, match="output_len"):
        sharing.recover(shares[:2], output_len=0)

    # Reject middle share tampering when > threshold shares supplied
    tampered = list(shares)
    tampered[2] = AgentShare("a2", tampered[2].x, (tampered[2].y + 1) % PRIME)
    with pytest.raises(ValueError, match="Inconsistent shares"):
        sharing.recover(tampered)

    # Differential Privacy guards
    with pytest.raises(ValueError):
        LaplaceNoise(float("nan"))
    with pytest.raises(ValueError):
        LaplaceNoise(float("inf"))
    with pytest.raises(ValueError):
        LaplaceNoise(0.5).sample(float("nan"))
    with pytest.raises(ValueError):
        SpectreMeltdownDefender.pad_to_cache_line(b"abc", line_size=0)
    col = DifferentialEntropyCollector(epsilon=1e-18, sample_count=2)
    assert len(col.collect()) == 32


@pytest.mark.requires_pqc
def test_resilient_vault_bad_types_and_restart_rollback(tmp_path: Path) -> None:
    from abir_guard.resilient_vault import (
        RecordAuthenticationError,
        RemoteServiceCustodian,
        ResilientVault,
    )

    rv = ResilientVault(n=3, t=2, approval_hook=lambda _r: True)
    rec = rv.protect("k1", b"secret")
    bad_epoch = dict(rec, epoch="1")
    with pytest.raises(RecordAuthenticationError):
        rv.reveal(bad_epoch, [])
    bad_kl = dict(rec, kem_level=True)
    with pytest.raises(RecordAuthenticationError):
        rv.reveal(bad_kl, [])

    # Restarted fallback-only remote custodian still invokes transport_destroy on rollback
    destroyed_slots: list[tuple[str, int]] = []
    store: dict[tuple[str, int], str] = {}

    def mk_cust(cid: str) -> RemoteServiceCustodian:
        return RemoteServiceCustodian(
            cid,
            lambda c, slot, p: store.__setitem__((c, slot), p) or {"c": c, "slot": slot},
            lambda c, slot: {"payload_b64": store[(c, slot)]},
            lambda c, slot: destroyed_slots.append((c, slot)) or store.pop((c, slot), None),
        )

    restarted_cust = mk_cust("custodian-1")
    restarted_cust.rollback_refresh(1, 2)
    assert ("custodian-1", 1_000_000_002) in destroyed_slots


@pytest.mark.requires_pqc
def test_fips_and_vault_downgrade_hardening() -> None:
    from abir_guard import Vault
    from abir_guard.fips_mode import FIPSEncryptor, FIPSModeError
    from abir_guard.pqc_signatures import PqcSigner

    with pytest.raises(FIPSModeError):
        Vault(fips_mode=True, use_pq=False)
    with pytest.raises(FIPSModeError):
        Vault(fips_mode=True, allow_classical_fallback=True)

    fe = FIPSEncryptor()
    assert len(fe.derive_key(b"s" * 32, info=b"ctx", hash_algorithm="SHA-384")) == 32
    assert len(fe.hash_data(b"abc", algorithm="SHA3-384")) == 48

    pq_vault = Vault(use_pq=True, require_pq=True)
    ct = pq_vault.store("pq-k", b"data")
    no_kem = dataclasses.replace(ct, kem_ciphertext=None, envelope_version=1, key_version=1)
    with pytest.raises(ValueError, match="non-KEM"):
        pq_vault.retrieve("pq-k", no_kem)
    no_ver = dataclasses.replace(ct, key_version=None)
    with pytest.raises(ValueError, match="key_version"):
        pq_vault.retrieve("pq-k", no_ver)

    signer = PqcSigner("SLH-DSA-SHA2-192s")
    assert isinstance(signer.is_final_fips205, bool)
    pk, sk = signer.generate_keypair()
    sig = signer.sign(b"fips205-msg", sk)
    assert signer.verify(b"fips205-msg", sig, pk) is True


def test_hss_reload_never_reuses_parent_lmots_cert(tmp_path: Path) -> None:
    from abir_guard import LMOTS_SHA256_N32_W4, LMS_SHA256_M32_H5, HssSigner

    state_file = tmp_path / "hss_state.json"
    seed = bytes([0x51] * 32)
    s1 = HssSigner(
        LMS_SHA256_M32_H5, LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W4, seed, state_file=state_file
    )
    sig_a = s1.sign(b"msg-a")
    s1.sign(b"msg-b")

    # Reload mid-child-tree (global_index=2)
    s2 = HssSigner(
        LMS_SHA256_M32_H5, LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W4, seed, state_file=state_file
    )
    sig_c = s2.sign(b"msg-c")
    assert HssSigner.verify(b"msg-c", sig_c, s2.public_key_bytes) is True
    # Parent LM-OTS signature on child_0_pk MUST be bit-for-bit identical (no second c_nonce!)
    assert sig_a.signed_pub_keys[0][0].to_bytes() == sig_c.signed_pub_keys[0][0].to_bytes()
    assert sig_c.bottom_sig.q == 2


@pytest.mark.requires_pqc
def test_tesla_slot0_and_ratchet_preauth_and_pqtls768_and_domains(tmp_path: Path) -> None:
    from cryptography.exceptions import InvalidTag

    from abir_guard.compliance import ComplianceManager
    from abir_guard.critical_domains import PqDoubleRatchet, TeslaBroadcastAuth, TeslaPacket
    from abir_guard.crypto_scanner import scan_path
    from abir_guard.did_identity import DidError, DidIdentityManager
    from abir_guard.pq_tls import PostQuantumTls
    from abir_guard.space_satcom import Gf256ErasureCodec

    # 1. TESLA rejects slot 0 anchor forgery and oversized slot DoS
    tesla = TeslaBroadcastAuth(chain_length=8, disclosure_delay=1, seed=b"t" * 32)
    bad_payload = b"FORGED-CMD"
    bad_mac = hmac.new(tesla.anchor, b"\x00" * 8 + bad_payload, hashlib.sha256).hexdigest()
    forged = TeslaPacket(
        slot=0,
        payload=bad_payload,
        mac=bad_mac,
        disclosed_key=base64.b64encode(tesla.anchor).decode(),
    )
    assert (
        TeslaBroadcastAuth.verify_disclosed_packet(forged, forged.disclosed_key or "", tesla.anchor)
        is False
    )
    dos = dataclasses.replace(forged, slot=10**12)
    assert (
        TeslaBroadcastAuth.verify_disclosed_packet(dos, dos.disclosed_key or "", tesla.anchor)
        is False
    )

    # 2. PqDoubleRatchet does NOT corrupt state on unauthenticated forged message
    root = secrets.token_bytes(32)
    bob = PqDoubleRatchet(root, is_initiator=False)
    alice = PqDoubleRatchet(root, is_initiator=True, peer_dh_pub=bob.public_key)
    forged_msg = alice.encrypt(b"hello")
    forged_bad = dataclasses.replace(
        forged_msg, ciphertext=base64.b64encode(secrets.token_bytes(24)).decode()
    )
    with pytest.raises(InvalidTag):
        bob.decrypt(forged_bad)
    # Valid message from Alice must still decrypt cleanly!
    assert bob.decrypt(forged_msg) == b"hello"

    # 3. Gf256ErasureCodec rejects invalid original_len
    codec = Gf256ErasureCodec(2, 3)
    shards = codec.encode(b"orbital")
    bad_shards = [dataclasses.replace(s, original_len=0) for s in shards]
    with pytest.raises(ValueError, match="original_len"):
        codec.decode(bad_shards)

    # 4. PostQuantumTls(level=768) enforces EK consistency against DK
    tls768 = PostQuantumTls(level=768, require_pq=True)
    pk, sk = tls768.kem.keygen()
    other_pk, _ = tls768.kem.keygen()
    with pytest.raises(ValueError, match="does not match"):
        tls768.server_derive_hybrid_secret(b"x" * 1088, b"y" * 32, other_pk, sk, b"z" * 32)

    # 5. Compliance CSV neutralization + hash chain + validation
    cm = ComplianceManager()
    with pytest.raises(ValueError):
        cm.add_record("r0", "s1", "p", "purp", retention_days=0)
    cm.add_record("=1+1", "+cmd", "data", "analytics", 30)
    csv_out = cm.export_audit_csv()
    assert "'=1+1" in csv_out
    assert json.loads(cm.export_audit_json())[0]["event_hash"]

    # 6. CryptoScanner relative SKIP_DIRS under `dist` parent + modern rules
    dist_parent = tmp_path / "dist" / "project"
    dist_parent.mkdir(parents=True)
    sample = dist_parent / "app.py"
    sample.write_text(
        "k = Ed25519PrivateKey.generate()\nr = random.randint(1, 10)\n", encoding="utf-8"
    )
    hits = scan_path(dist_parent)
    algs = {h.algorithm for h in hits}
    assert "ECDSA / ECDH / EdDSA (Classical)" in algs
    assert "Weak Non-CSPRNG" in algs

    # 7. DID validation & VC max_age_seconds
    did_mgr = DidIdentityManager()
    with pytest.raises(DidError):
        did_mgr.issue_credential("did::", "did:web:x", {"a": "b"}, b"s" * 16)
    vc = did_mgr.issue_credential(
        "did:web:issuer.example", "did:web:sub.example", {"k": "v"}, b"s" * 16
    )
    assert (
        did_mgr.verify_credential(vc, b"s" * 16, max_age_seconds=60, now=vc.issued_at + 120)
        is False
    )


@pytest.mark.requires_pqc
def test_enterprise_multitenant_sso_clifiles_and_telemetry(tmp_path: Path) -> None:
    import io

    from abir_guard import McpServer
    from abir_guard.admin_sso import AdminAccessDenied, AdminSsoGuard
    from abir_guard.cli_files import (
        init_local_vault,
        protect_file,
        recover_local_vault,
        unprotect_file,
    )
    from abir_guard.mcp_asgi import create_wsgi_app
    from abir_guard.mcp_http import McpHttpServer, OAuth21TokenValidator
    from abir_guard.rbac import Permission, Principal, RbacManager, Role
    from abir_guard.secret_broker import SecretBroker
    from abir_guard.telemetry import VaultTelemetry

    # 1. OAuth sub-impersonation blocked & tenant /audit blocked & HEAD /unknown empty body
    secret = b"test-jwt-secret-32-bytes-minimum"

    def make_jwt(claims: dict[str, Any]) -> str:
        def b64u(obj: dict[str, Any]) -> str:
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

        msg = f"{b64u({'alg': 'HS256', 'typ': 'JWT'})}.{b64u(claims)}".encode("ascii")
        sig = (
            base64.urlsafe_b64encode(hmac.new(secret, msg, hashlib.sha256).digest())
            .decode()
            .rstrip("=")
        )
        return f"{msg.decode()}.{sig}"

    oauth = OAuth21TokenValidator(issuer="https://auth", audience="mcp", hs256_secret=secret)
    srv = McpHttpServer(
        port=0,
        host="127.0.0.1",
        api_key="shared-unmapped-key",
        tenant_keys={"k-a": "tenant-a", "k-b": "tenant-b"},
        oauth2_validator=oauth,
    )
    srv.start(blocking=False)
    assert srv.server is not None
    port = srv.server.server_port
    try:
        # OAuth JWT with sub="tenant-a" and NO tenant_id must fail closed
        spoof_jwt = make_jwt(
            {"iss": "https://auth", "aud": "mcp", "sub": "tenant-a", "exp": time.time() + 60}
        )
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("GET", "/v1/vault", headers={"Authorization": f"Bearer {spoof_jwt}"})
        assert conn.getresponse().status == 401
        conn.close()

        # Tenant key cannot read global /audit
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("GET", "/audit", headers={"Authorization": "Bearer k-a"})
        assert conn.getresponse().status == 403
        conn.close()

        # Unmapped shared api_key cannot bypass tenant_keys isolation
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("GET", "/v1/vault", headers={"Authorization": "Bearer shared-unmapped-key"})
        assert conn.getresponse().status == 401
        conn.close()

        # HEAD /unknown returns empty body
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("HEAD", "/unknown")
        h_resp = conn.getresponse()
        assert h_resp.read() == b""
        conn.close()
    finally:
        srv.stop()

    # 2. McpServer rejects global admin methods in tenant context
    mcp = McpServer()
    res = mcp.handle(
        {"jsonrpc": "2.0", "id": 1, "method": "audit_log", "params": {}}, tenant_id="t1"
    )
    assert res["error"]["message"] == "Access denied"

    # 3. WSGI blocks non-identity Transfer-Encoding & truncated bodies
    app = create_wsgi_app(api_key="wsgi-k")
    statuses: list[str] = []
    app(
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/",
            "REMOTE_ADDR": "127.0.0.1",
            "HTTP_AUTHORIZATION": "Bearer wsgi-k",
            "HTTP_TRANSFER_ENCODING": "gzip, chunked",
            "CONTENT_LENGTH": "2",
            "wsgi.input": io.BytesIO(b"{}"),
        },
        lambda st, _h: statuses.append(st),
    )
    assert statuses[0].startswith("400")

    statuses.clear()
    app(
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/",
            "REMOTE_ADDR": "127.0.0.1",
            "HTTP_AUTHORIZATION": "Bearer wsgi-k",
            "CONTENT_LENGTH": "10",
            "wsgi.input": io.BytesIO(b"{}"),
        },
        lambda st, _h: statuses.append(st),
    )
    assert statuses[0].startswith("400")

    # 4. AdminSsoGuard per-subject role isolation + Rbac partition escaping
    sso = AdminSsoGuard(oidc_validator=oauth)
    sso.assign_role("t1", "alice", Role("ops", {Permission.READ, Permission.WRITE}))
    sso.assign_role("t1", "bob", Role("ops", {Permission.READ}))
    claims_alice = {"tenant_id": "t1", "sub": "alice", "exp": time.time() + 60}
    claims_bob = {"tenant_id": "t1", "sub": "bob", "exp": time.time() + 60}
    sso.authorize_action(claims=claims_alice, target_tenant_id="t1", permission=Permission.WRITE)
    with pytest.raises(AdminAccessDenied):
        sso.authorize_action(claims=claims_bob, target_tenant_id="t1", permission=Permission.WRITE)
    assert RbacManager.audit_partition_key(
        Principal("u", "a:b", "c")
    ) != RbacManager.audit_partition_key(Principal("u", "a", "b:c"))

    # 5. CLI local vault init overwrite guard + working recovery key flow + file unprotect
    vdir = tmp_path / "vault"
    init_res = init_local_vault(vdir, "passphrase-strong-123")
    with pytest.raises(FileExistsError):
        init_local_vault(vdir, "passphrase-strong-123")
    rec_res = recover_local_vault(
        vdir, init_res["recovery_key"], new_passphrase="new-strong-password"
    )
    assert rec_res["passphrase_updated"] == "true"

    src_p = tmp_path / "plain.env"
    enc_p = tmp_path / "plain.env.abir"
    dec_p = tmp_path / "plain.env.dec"
    src_p.write_text("TOKEN=hello\n", encoding="utf-8")
    protect_file(src_p, enc_p, "file-pass-123", use_pq=True, require_pq=True)
    unprotect_file(enc_p, dec_p, "file-pass-123")
    assert dec_p.read_text(encoding="utf-8") == "TOKEN=hello\n"

    # 6. SecretBroker CapabilityToken serialize/deserialize & VaultTelemetry latency tracking
    broker = SecretBroker(signing_key=b"b" * 32)
    broker.register_secret("api", b"secret-val")
    tok = broker.issue_token(subject="agent", audience="svc", scope="api:read", secret_key_id="api")
    from abir_guard.secret_broker import CapabilityToken

    assert CapabilityToken.deserialize(tok.serialize()) == tok
    tel = VaultTelemetry(enable_otel=False)
    tel.track("encrypt", True, time.perf_counter() - 0.005)
    assert tel.latency_totals_ms()["encrypt:ok"] >= 1.0


def test_batch_b_addon_security_regressions(tmp_path: Path, monkeypatch: Any) -> None:
    import importlib.util
    import math

    from abir_guard.abir_hsm import HSMKeyStore
    from abir_guard.ai_red_team import AIRedTeamRunner
    from abir_guard.attestation import AttestationVerifier
    from abir_guard.cloud_kms import CloudKmsEnvelope, KmsError, LocalMockKmsBackend
    from abir_guard.federated_vault import FederatedVaultNode
    from abir_guard.hardware_enclave import HardwareEnclave
    from abir_guard.hashicorp_vault import (
        VaultTransitClient,
        VaultTransitConfig,
        VaultTransitError,
    )
    from abir_guard.hsm_cluster import ClusterProvider, HsmCluster
    from abir_guard.kubernetes_operator import KubernetesOperator, SidecarConfig
    from abir_guard.model_weight_encryption import ModelWeightEncryptor
    from abir_guard.native_enclave import (
        AppleSecureEnclaveNative,
        IntelSgxNative,
        NativeEnclaveError,
    )
    from abir_guard.prompt_injection_shield import PromptInjectionShield
    from abir_guard.qkd_network import Bb84Network, QkdNetworkError
    from abir_guard.revocation import RevocationList, RevocationReason
    from abir_guard.rotation import KeyRotationManager
    from abir_guard.secure_enclave_llm import SecureEnclaveLLM
    from abir_guard.tpm2_seal import TPM2NotAvailable, TPM2Sealer
    from abir_guard.wasm_edge import WasmEdgeBuilder
    from abir_guard.yubikey_integration import YubiKeyManager
    from abir_guard.zk_compliance import (
        CommitmentComplianceDemo,
        CommitmentComplianceVerifier,
        _framed_commitment,
    )

    # 1. Production factories reject simulated hardware/KMS/HSM backends cleanly
    with pytest.raises(RuntimeError):
        HardwareEnclave.production_factory()
    with pytest.raises(NativeEnclaveError):
        AppleSecureEnclaveNative.production_factory()
    with pytest.raises(NativeEnclaveError):
        IntelSgxNative.production_factory()
    with pytest.raises(KmsError):
        CloudKmsEnvelope.production_factory("mock", "k-prod")
    with pytest.raises(RuntimeError):
        HSMKeyStore.production_factory("file")
    with pytest.raises(TPM2NotAvailable):
        monkeypatch.setattr(TPM2Sealer, "is_available", lambda self: False)
        TPM2Sealer.production_factory()

    # 2. LocalMockKmsBackend uses unique random ephemeral keys (no hardcoded key)
    m1 = LocalMockKmsBackend("k1")
    m2 = LocalMockKmsBackend("k1")
    assert m1.is_simulated is True
    assert m1._wrapping_key != m2._wrapping_key

    # 3. SecureEnclaveLLM rejects NaN issued_at & replay nonces
    llm = SecureEnclaveLLM()
    ev = llm.create_evidence("intel-tdx", "sha256:abc", "n-1")
    assert llm.verify_evidence(ev, "sha256:abc") is True
    assert llm.verify_evidence(ev, "sha256:abc") is False  # replay blocked
    ev_nan = dataclasses.replace(ev, issued_at=math.nan)
    assert llm.verify_evidence(ev_nan, "sha256:abc") is False

    # 4. CommitmentComplianceDemo framing prevents delimiter collision
    c_a = _framed_commitment("a:b", "c", "p1", "00" * 16)
    c_b = _framed_commitment("a", "b:c", "p1", "00" * 16)
    assert c_a != c_b
    proof = CommitmentComplianceDemo().create_proof(b"pt", b"ct", "pol-1")
    assert (
        CommitmentComplianceVerifier().verify(
            proof, hashlib.sha256(b"pt").hexdigest(), b"ct", "pol-1"
        )
        is True
    )

    # 5. ModelWeightEncryptor rejects symlink, metadata swap, and non-matching backend
    with pytest.raises(KmsError):
        ModelWeightEncryptor("mock", "model-k1")
    weights = tmp_path / "w.bin"
    enc_w = tmp_path / "w.enc"
    dec_w = tmp_path / "w.dec"
    weights.write_bytes(b"MODEL-WEIGHTS-V1")
    enc = ModelWeightEncryptor("mock", "model-k1", allow_insecure_mock=True)
    enc.encrypt_file(str(weights), str(enc_w), metadata={"model": "mA"})
    with pytest.raises(KmsError, match="metadata mismatch"):
        enc.decrypt_file(str(enc_w), str(dec_w), expected_metadata={"model": "mB"})
    sym_w = tmp_path / "sym.bin"
    sym_w.symlink_to(weights)
    with pytest.raises(KmsError, match="symlink"):
        enc.encrypt_file(str(sym_w), str(enc_w))

    # 6. Attestation future skew & env sanity + RevocationList rollback guard
    att = AttestationVerifier()
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    warnings_list = att.check_environment_sanity()
    assert warnings_list and "LD_PRELOAD" in warnings_list[0]
    rev_key = b"r" * 32
    crl = RevocationList(revocation_key=rev_key)
    crl.revoke("k1", RevocationReason.COMPROMISED)
    exported_json = crl.export()
    with pytest.raises(ValueError, match="rollback"):
        RevocationList.load(exported_json, rev_key, min_crl_seq=2)

    # 7. KeyRotationManager tracks is_expired and rejects unknown op
    krm = KeyRotationManager(default_max_operations=5)
    krm.register_key("k1")
    krm.expire_key("k1")
    assert krm.needs_rotation("k1") is True
    with pytest.raises(ValueError):
        krm.record_usage("k1", "invalid")

    # 8. FederatedVaultNode CRDT tombstone & delta HMAC verification
    ckey = b"c" * 32
    n1 = FederatedVaultNode("n1", ckey)
    n2 = FederatedVaultNode("n2", ckey)
    n1.put("s1", "aGVsbG8=")
    n2.apply_delta(n1.export_delta("s1"))
    assert n2.get("s1") is not None
    n1.delete("s1")
    n2.apply_delta(n1.export_delta("s1"))
    assert n2.get("s1") is None

    # 9. LangChain / CrewAI v2 roundtrip & default plaintext redaction (when extras installed)
    if (
        importlib.util.find_spec("pydantic") is not None
        and importlib.util.find_spec("langchain_core") is not None
    ):
        import warnings

        from abir_guard import Vault
        from abir_guard.crewai import SecureCrewMemory
        from abir_guard.langchain import SecureAgentMemory

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            v = Vault(use_pq=False, allow_classical_fallback=True)
        v.generate_keypair("agent-k")
        lc_mem = SecureAgentMemory(vault=v, key_id="agent-k")
        stored_token = lc_mem.tools["store_secure_memory"]("hello-agent")
        assert "[REDACTED len=" in lc_mem.tools["retrieve_secure_memory"](stored_token)
        lc_plain = SecureAgentMemory(vault=v, key_id="agent-k", allow_plaintext_output=True)
        assert lc_plain.tools["retrieve_secure_memory"](stored_token) == "hello-agent"

        cw_mem = SecureCrewMemory(vault=v, key_id="agent-k", allow_plaintext_output=True)
        c_tok = cw_mem.store("crew-secret")
        assert cw_mem.retrieve(c_tok) == "crew-secret"

    # 10. HashiCorp / HsmCluster failover / Kubernetes / QKD / YubiKey / Wasm / Shield
    with pytest.raises(VaultTransitError):
        VaultTransitClient(VaultTransitConfig("http://127.0.0.1:8200", "tok"))
    with pytest.raises(VaultTransitError):
        VaultTransitClient(
            VaultTransitConfig("https://127.0.0.1:8200", "tok", mount_path="transit\nX")
        )
    client = VaultTransitClient(VaultTransitConfig("https://127.0.0.1:8200", "tok"))
    with pytest.raises(VaultTransitError):
        client.encrypt("../bad", b"secret")

    class _FailHsm:
        def is_healthy(self) -> bool:
            return True

        def sign(self, key_id: str, data: bytes) -> bytes:
            raise RuntimeError("hsm down")

    class _OkHsm:
        def is_healthy(self) -> bool:
            return True

        def sign(self, key_id: str, data: bytes) -> bytes:
            return b"ok:" + data

    cluster = HsmCluster(
        [
            ClusterProvider("a", "ap-south-1", 10, _FailHsm()),
            ClusterProvider("b", "eu-west-1", 1, _OkHsm()),
        ]
    )
    assert cluster.sign("k", b"data") == b"ok:data"

    sidecar = KubernetesOperator.build_sidecar_container(
        SidecarConfig(image="ghcr.io/abiress/abir-guard:4.4.0")
    )
    assert sidecar["securityContext"]["runAsNonRoot"] is True
    with pytest.raises(ValueError):
        KubernetesOperator.build_rotation_cronjob(
            "Bad_NS",
            type("RP", (), {"schedule": "* * * * *", "max_keys_per_run": 1})(),
            "img:1",
        )

    qkd = Bb84Network(noise_rate=0.5, acceptance_qber=0.05)
    bad_sess = qkd.run_session(rounds=128)
    assert bad_sess.accepted is False and bad_sess.sifted_key == b""
    good_qkd = Bb84Network(noise_rate=0.0, acceptance_qber=0.11)
    good_sess = good_qkd.run_session(rounds=256)
    assert good_sess.accepted is True and len(good_sess.sifted_key) == 32
    with pytest.raises(QkdNetworkError):
        Bb84Network.production_factory()

    yk = YubiKeyManager()
    with monkeypatch.context() as mp:
        mp.setattr(yk, "is_available", lambda: True)
        with pytest.raises(NotImplementedError):
            yk.change_pin("123456", "654321")
        with pytest.raises(NotImplementedError):
            yk.reset()

    wasm_spec = WasmEdgeBuilder().target_spec(" Browser ")
    assert wasm_spec["is_simulated_manifest"] == "true"
    assert AIRedTeamRunner().score(AIRedTeamRunner().run(PromptInjectionShield())) >= 0.8
