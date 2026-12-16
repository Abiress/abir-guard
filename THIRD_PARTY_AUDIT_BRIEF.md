# Third-Party Security & Cryptographic Audit Readiness Package

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India  
**Project Creator:** Abir Maheshwari (Founder & Managing Director, AQDI)  
**Repository:** https://github.com/Abiress/abir-guard  
**Package Version:** `v4.3.2` (`master` HEAD post-`38ccb8b`) · **Baseline Audit Commit:** `38ccb8be6e531` *(current `master` snapshot; includes Deployment Console GUI & full-stack hardening)*
**Assurance Package:** [docs/v4.4/INTERNAL_SECURITY_ASSESSMENT_REPORT.md](docs/v4.4/INTERNAL_SECURITY_ASSESSMENT_REPORT.md) (Internal Type A/B only)
**Suggested External Review Order:** Start with **Core `Vault` + KEM lifecycle + HTTP/ASGI REST & MCP gateway + `SecretBroker` + `ToolManifestRegistry` + release pipeline**, then inspect `NewPQCVault` / `NoblePQCProvider` / experimental domain primitives (`MerkleOtsSigner`, `GF(251)`, `GF(256)`, `TESLA`).

---

> **IMPORTANT DISCLOSURE:**  
> **An independent third-party penetration test or external cryptographic audit has NOT yet been performed on Abir Guard.**  
> No internal engineering verification in [SECURITY_AUDIT_REPORT.md](SECURITY_AUDIT_REPORT.md) or [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md) substitutes for an independent external assessment, NIST CMVP FIPS 140-3 certificate, or NSA CNSA 2.0 approval. This document packages the exact attack surface, invariants, trust boundaries, and reproducible verification commands required for an external cryptographic & application security assessor.

---

## 1. Priority Audit Targets & Critical Security Invariants

External assessors are invited to challenge and verify the following high-consequence boundaries first:

| Priority | Component | File(s) | Critical Invariant to Verify |
|---|---|---|---|
| **P0** | Core Vault Rotation, AAD, CRL & Attestation | [abir_guard/\_\_init\_\_.py](abir_guard/__init__.py) | `v2` AES-256-GCM envelopes must bind `key_id`, `key_version`, `kem_ciphertext`, and `envelope_version` in AAD (`v1` legacy compat preserved); attestation failures must fail closed before decryption; historical ciphertexts must decrypt across auto/manual key rotations; `revoke_key()` must purge all versions and block `store()`/`retrieve()`. |
| **P0** | ML-KEM Strict Gate & Watchdog | [abir_guard/ml_kem.py](abir_guard/ml_kem.py), [src/quantum_kernel.rs](src/quantum_kernel.rs) | Enabling strict/FIPS mode must block X25519 dispatch across **all** `MLKEM1024` instances (`keygen`, `encapsulate`, `decapsulate`); decapsulation and encapsulation must enforce the 200 ms latency threshold (`SecurityException`). |
| **P0** | Hybrid Combiner & Profile Enforcement | [abir_guard/profiles.py](abir_guard/profiles.py), [src/profiles.rs](src/profiles.rs), [sdk/go/pqc.go](sdk/go/pqc.go), [sdk/js/abir_guard.js](sdk/js/abir_guard.js) | `HKDF-SHA384` hybrid transcript combiner must fail closed on short/missing secrets (`< 16` bytes) and bind context + public keys + ciphertexts; `validate_negotiation()` must reject downgrade attempts. |
| **P0** | Stateful Hash-Based Firmware Counter | [abir_guard/space_satcom.py](abir_guard/space_satcom.py), [src/space_satcom.rs](src/space_satcom.rs) | `MerkleOtsSigner` and `MerkleOtsKeypair` `state_file` persistence must write atomically (temp file, `fsync`/`sync_all`, atomic `rename`, `0o600`), advance & persist `next_leaf` **before** returning signatures, and reject tampered counters via HMAC-SHA256. *VM/Backup Caveat:* VM snapshot rollbacks or restored disk backups revert host filesystems and will break OTS uniqueness unless counters are stored in hardware NV/TPM NV memory. |
| **P1** | HTTP/ASGI REST & MCP Gateway, BOLA & Prompt Boundaries | [abir_guard/mcp_http.py](abir_guard/mcp_http.py), [abir_guard/mcp_asgi.py](abir_guard/mcp_asgi.py), [src/mcp_gateway.rs](src/mcp_gateway.rs), [abir_guard/prompt_injection_shield.py](abir_guard/prompt_injection_shield.py) | `ThreadingHTTPServer` must enforce per-socket timeout (`10s`), global (`64`) and per-IP active socket caps, rate limiting across `/`, `/audit`, `/health`, `/v1/health`, mandatory auth on `/audit` & `/v1/vault*`, multi-tenant BOLA ownership checks (`403`/`404`), sanitized `400` REST errors, HSTS/CSP headers, and reject non-ASCII / `alg:none` / expired JWTs; `KeywordPromptScreen` is a keyword pre-filter + HMAC verifier, not a standalone defense. |
| **P1** | `SecretBroker`, `ToolManifestRegistry` & `SignedAuditLog` | [abir_guard/mcp_security.py](abir_guard/mcp_security.py), [abir_guard/secret_broker.py](abir_guard/secret_broker.py), [abir_guard/audit_siem.py](abir_guard/audit_siem.py) | `ToolManifestRegistry` must block silent overwrites (`allow_repin=False`) & detect ML-DSA rug pulls; Unicode screen must strip `Mn`/`Mc`/confusables; `SecretBroker` must enforce signature-first + CRL + optional single-use `jti` anti-replay; STDIO runner must reject path-qualified/unsafe env injection; `SignedAuditLog` must persist/verify ML-DSA chains cleanly. |
| **P1** | Supply-Chain & Release Pipeline | [.github/workflows/ci-cd.yml](.github/workflows/ci-cd.yml), [.github/workflows/publish.yml](.github/workflows/publish.yml), [docs/v4.4/EVIDENCE_MANIFEST.md](docs/v4.4/EVIDENCE_MANIFEST.md) | SHA-pinned Actions, OIDC PyPI Trusted Publishing, SLSA build provenance, CycloneDX SBOM/CBOM + SPDX Syft SBOM, pinned ACVP vector hashes, and signed tarball/wheel manifests. |
| **P1** | Compromise-Resilient Threshold Vault & Abiratics Risk Model | [abir_guard/resilient_vault.py](abir_guard/resilient_vault.py), [abir_guard/abiratics.py](abir_guard/abiratics.py), [docs/COMBINER_ANALYSIS.md](docs/COMBINER_ANALYSIS.md) | Verify ML-DSA record write authentication, salted `SHA3-256` custodian share commitments, two-phase prepare/commit/rollback refresh + restart recovery (`AG-D01`), production isolation gate (`AG-D02`), CRL-verified `destroy_epoch` (`AG-D03`), honest best-effort memory clearing docs (`AG-D04`), per-role `asl()` validation (`AG-D05`), Golden-Section rotation refinement precision (`AG-D06`), and safe `min` rule default in `asl()`. |
| **P1** | CRL Forgery & Storage Integrity | [abir_guard/revocation.py](abir_guard/revocation.py), [src/revocation.rs](src/revocation.rs), [abir_guard/crypto_store.py](abir_guard/crypto_store.py) | Empty-signature bypasses must not exist; CRL HMAC must cover length-prefixed entry fields; PBKDF2/Argon2id salts and AEAD/HMAC subkeys must remain separated. |
| **P1** | Go PQC Vault & Race Safety | [sdk/go/abirguard.go](sdk/go/abirguard.go), [sdk/go/mldsa.go](sdk/go/mldsa.go) | `NewPQCVault()` must enforce per-message hybrid ML-KEM-1024 envelopes, reject stripped non-PQ ciphertexts, and exhibit zero races under `go test -race`. |
| **P2** | Simulation vs. Hardware Boundaries | [abir_guard/qkd_network.py](abir_guard/qkd_network.py), [abir_guard/zk_compliance.py](abir_guard/zk_compliance.py), [abir_guard/secure_enclave_llm.py](abir_guard/secure_enclave_llm.py) | Simulated abstractions must expose `is_simulated=True` / `IS_SIMULATED=true` and fail closed under `production_factory(allow_simulated=False)`. |

---

## 2. Explicit Scope Exclusions & Known Limitations

External reviewers should cross-check all code behavior against [SECURITY_CAPABILITIES.md](SECURITY_CAPABILITIES.md) and [THREAT_MODEL.md](THREAT_MODEL.md):

1. **Software Simulation & Renamed Commitment Modules:** `Bb84Network` / `src/qkd/`, `CommitmentComplianceDemo` (`zk_compliance.py`, deprecated alias `ZkComplianceProver`) / `src/blockchain/smart_contract.rs`, and `SecureEnclaveLLM` / `src/confidential_computing/` are software models (`SIMULATED`) without optical hardware, SNARK verifiers, or real SGX DCAP / SEV-SNP hardware attestation.
2. **Experimental Domain Suites:** Space (`space_satcom`), Energy (`energy_grid`), Telecom/TESLA/Double Ratchet (`critical_domains`), and custom `GF(251)` / `GF(256)` math are experimental application-layer protocol modules not yet externally reviewed against formal CCSDS/IEC/DNP3 test suites.
2. **Hardware Drivers:** `tpm2_seal.py`, `yubikey_integration.py`, `abir_hsm.py`, and `cloud_kms.py` use software fallbacks or external CLI/SDK hooks when hardware devices or cloud KMS credentials are absent.
3. **Deferred Algorithms:** NIST FIPS 206 (`FN-DSA`) is intentionally not implemented until NIST finalizes the specification.
4. **Inherent Side-Channel & OS Boundaries:** Python's managed heap and GC limit hard zeroization guarantees compared to Rust's `zeroize`; local OS kernel/rootkit compromises and cold-boot physical RAM extraction are explicitly out of scope.
5. **Known Limits Disclosed in `v4.4` Internal Assessment (`A3`–`A5`):**
   - *ACVP Coverage Scope:* Self-run NIST ACVP ML-KEM checks validate PQClean (`pqcrypto`) decapsulation/modulus checks + `@noble/post-quantum` keyGen/encap (`210/240` initial ML-KEM vectors; `30` `decapsulationKeyCheck` and ML-DSA/SLH-DSA ACVP checks tracked in Part F3/C1) — self-tested only, **NOT a CAVP or CMVP certificate**.
   - *Plain `pip install` Default Note (prior to F1):* Releases up to `v4.3.2` without `[pqcrypto]` fell back to classical X25519 unless strict mode was active.
   - *Idle-Socket Flood / Rollback / Heuristic / Go Cache:* ~300 idle sockets caused ~9–10s refusal prior to per-IP cap (`F2`) + reverse proxy; `Merkle-OTS` snapshot rollback requires `counter_hook`/TPM NV; `KeywordPromptScreen` measured `50.0% TPR / 50.0% FPR` on 24 prompts; Go unit tests require `-count=1` to avoid cached passes; `EVIDENCE_MANIFEST.json` pre-C4 pinned logs/reports only.

---

## 3. Auditor Reproducibility Checklist

An independent assessor can execute the full automated verification harness directly with `./scripts/verify_reproducible_audit.sh`, or run each ecosystem gate manually from a clean checkout:

```bash
# 1. Verify canonical 4-language FIPS 203/204 & HKDF KAT vectors
cat tests/vectors/crypto_vectors.json

# 2. Run Python full test suite, Hypothesis property tests & adversarial suite
pytest tests/ -v
bandit -r abir_guard/ -ll
pip-audit --skip-editable

# 3. Run Rust release suite, strict Clippy lints & RustSec audit
cargo test --lib --release
cargo clippy -- -D warnings
cargo audit

# 4. Run Go race detector, FIPS 203/204 tests, fuzzing & govulncheck
(cd sdk/go && go test -v -race ./... && go test -fuzz=FuzzDecryptDoesNotPanic -fuzztime=30s ./)

# 5. Run JavaScript FIPS 203/204 (@noble/post-quantum) + 4-SDK KAT suite
(cd sdk/js && npm ci && npm audit && node abir_guard_test.js)
```

---

## 4. Coordinated Vulnerability Reporting

Findings discovered during independent review or public inspection should be reported responsibly under [SECURITY.md](SECURITY.md) via AQDI's security channel listed there and anchored to https://aqdi.world.
