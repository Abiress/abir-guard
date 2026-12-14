# Abir Guard Internal Security Audit Report

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India  
**Creator & Project Lead:** Abir Maheshwari (Founder & Managing Director, AQDI)  
**Assessment Type:** **(A) Automated Security Testing & (B) Internal Adversarial Security Assessment**  
**Independent External Audit Status:** **Not conducted.** This report documents internal engineering tests only and is not an independent third-party penetration test, CMVP FIPS 140-3 laboratory validation, or NSA CNSA 2.0 certification. External auditor readiness is documented in [THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md).  
**Assessment Date (UTC):** 2026-12-14 (`v4.4` Internal Security Validation Programme over `v4.3.2` baseline: 12 assurance deliverables in `docs/v4.4/`, including ML-KEM FIPS 203 Sec 7.2 EK validation, `HybridKem` real `ml_pk` HKDF-SHA384 binding, YubiKey Ed25519 / ModelWeight / CRL / TESLA / Attestation / SDLS / JS `PQCAdapter` Critical/High fixes, Shamir multi-SDK fixes, `0o600` atomic `O_NOFOLLOW` storage, Vault non-downgrade migration, MCP Unicode/confusable/pre-auth hardening, CycloneDX SBOM & CBOM, and ML-DSA-87 `EVIDENCE_MANIFEST.json`)  
**Target Version:** `v4.3.2` (`master` — v4.4 release pending independent external assessor sign-off)

---

## 1. Scope & Methodology

Evaluated the local Abir Guard repository across Python (`abir_guard/`), Rust (`src/`), Go (`sdk/go/`), and JavaScript (`sdk/js/`):
- Static analysis & type safety (`cargo clippy -- -D warnings`, `ruff`, `mypy --no-site-packages`, `bandit -r abir_guard/ -ll`)
- Dependency vulnerability auditing (`cargo audit`, `pip-audit --skip-editable`)
- Automated unit, regression, KAT vector, Hypothesis property-based, concurrency, and Go race/fuzz suites (`pytest`, `cargo test --lib --release`, `go test -v -race ./...`, `go test -fuzz=FuzzDecryptDoesNotPanic -fuzztime=3s`, `node sdk/js/abir_guard_test.js`)

For threat boundaries, see [THREAT_MODEL.md](THREAT_MODEL.md). The full 12-deliverable v4.4 validation suite lives under [docs/v4.4/](docs/v4.4/INTERNAL_SECURITY_ASSESSMENT_REPORT.md), raw sanitized logs + SBOM/CBOM live in [SECURITY_TEST_LOGS/](SECURITY_TEST_LOGS/), and summary execution metrics appear in [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md).

---

## 2. Executed Checks Summary

| Tool / Suite | Scope | Result | Sanitized Log |
|---|---|---|---|
| `pytest tests/ -v` | 257 Python tests (core, pentest, P0 gates, P1 MCP security/broker/SIEM/OAuth/mTLS, P2 CBOM/SSO/migration/file CLI, red-team `v4.3.2` & `v4.4` KAT/security/prelaunch API + Part F1/F2/F3, Hypothesis) | **256 passed, 1 skipped** (`test_fips_blocks_x25519_fallback` runs & passes in `no-pqc` CI leg after `pip uninstall -y pqcrypto`) | [pytest_full.log](SECURITY_TEST_LOGS/pytest_full.log) |
| `cargo test --release` | 211 Rust release tests (`207` lib + `2` bin + `2` doc): KAT, ML-DSA-87 cross-SDK, binary `shamir` (2,000 random 32B keys), TESLA slot-0 & persisted Merkle-OTS | **211 passed, 0 failed** | [cargo_test_release.log](SECURITY_TEST_LOGS/cargo_test_release.log) |
| `cargo clippy -- -D warnings` | Rust static lint gate | **0 warnings / exit 0** | [cargo_clippy.log](SECURITY_TEST_LOGS/cargo_clippy.log) |
| `cargo audit --no-fetch` | 136 Rust dependencies in `Cargo.lock` | **0 vulnerabilities / exit 0** | [cargo_audit.log](SECURITY_TEST_LOGS/cargo_audit.log) |
| `pip-audit --skip-editable` | Python `.venv` packages | **0 vulnerabilities / exit 0** | [pip_audit.log](SECURITY_TEST_LOGS/pip_audit.log) |
| `bandit -r abir_guard/ -ll` | Medium/High Python static security scan | **0 High, 0 Medium** | [bandit.log](SECURITY_TEST_LOGS/bandit.log) |
| `go test -count=1 -v -race ./...` + fuzz | 24 Go unit tests (`NewPQCVault`, `crypto/mlkem`, `circl` ML-DSA-44/65/87, Shamir, interop, Vault) + `FuzzDecryptDoesNotPanic` | **24 passed (`-race`), 529,495 fuzz runs / 0 panics** | [go_race_fuzz.log](SECURITY_TEST_LOGS/go_race_fuzz.log) |
| `cd sdk/js && npm test && npm audit` | JavaScript SDK (`NoblePQCProvider` FIPS 203/204 + 4-SDK KATs + fail-closed `PQCAdapter` + `npm audit`) | **Passed (`js_phase5_ok`, 0 vulnerabilities)** | [js_sdk_test.log](SECURITY_TEST_LOGS/js_sdk_test.log) |
| `ruff` + `mypy --no-site-packages` | Python formatting, lint, strict typing | **0 errors / exit 0** | [mypy_ruff.log](SECURITY_TEST_LOGS/mypy_ruff.log) |
| SBOM + CBOM + Signed Manifest | Python CycloneDX SBOM, Repo CBOM & ML-DSA-87 `EVIDENCE_MANIFEST.json` | **Generated & signature-verified** | [EVIDENCE_MANIFEST.json](docs/v4.4/EVIDENCE_MANIFEST.json) |

---

## 3. Findings Discovered & Remediated During `v3.4.0`–`v3.6.0` Internal Assessments

Details, reproduction context, and verification status are tracked in [SECURITY_REMEDIATION_LOG.md](SECURITY_REMEDIATION_LOG.md). Key findings fixed and retested:

| ID | Severity | Component | Summary | Status |
|---|---|---|---|---|
| `AG-INT-01` | Medium | `abir_guard/prompt_injection_shield.py` | Default pattern failed to match injected adverbs/modifiers (`ignore all previous instructions`, `dump SECRET_KEY`) allowing a malicious extraction prompt (`risk_score=0.0`). Tightened regexes and added adversarial regression test. | **Fixed & Retested** |
| `AG-INT-02` | Medium | `abir_guard/hashicorp_vault.py` | Bandit `B310` flagged `urllib.request.urlopen` without local URL scheme enforcement inside `_request_json()`/`health()`. Added explicit `urllib.parse.urlparse` scheme allow-list (`https`/`http` gated on `allow_http`) before opening connections. | **Fixed & Retested** |
| `AG-INT-03` | Medium (Dep) | Python environment (`cryptography`, `urllib3`, `pip`, `black`) | `pip-audit` identified CVEs in `cryptography 48.0.0`, `urllib3 2.7.0`, `pip 26.1.1`, `certifi 2026.4.22`, `idna 3.14`, and `black 26.3.1`. Upgraded venv to `cryptography 51.0.1` and raised `pyproject.toml` minimum to `cryptography>=50.0.0`. | **Fixed & Retested** |
| `AG-INT-04` | Low | `abir_guard/critical_domains.py`, `abir_guard/crypto_store.py` | Runtime `assert` statements (`B101`) can be stripped under `python -O`. Replaced with explicit `ValueError` guards. | **Fixed & Retested** |
| `AG-INT-05` | Prior `v3.4`–`v4.2.2` | `Vault`, `mcp_http.py`, `shamir.rs`, `MLKEM1024`, `PqcSigner`, `space_satcom.py` | Fixed key rotation retention, fail-closed attestation, `v2` AAD metadata binding, `mcp_http` idle-socket DoS/concurrency/`/audit`/input checks, `shamir` binary base-251 pairs, `pqcrypto 0.4.x`/`1.0.x` compat, `MerkleOtsSigner` fixed-seed guard, and once-per-process `FutureWarning`. | **Fixed & Retested** |
| `AG-RT-01` | Critical / High (`v4.3.2`) | `Vault`/`attestation.py`, `mcp_http.py`, `mcp_asgi.py`, `ml_kem.py`, `audit_siem.py`, `mcp_security.py`, `secret_broker.py`, `quantum_kernel.rs` | Live adversarial red-team assessment (`tests/test_redteam_v432.py`): fixed >300s `Vault.retrieve()` challenge expiration self-DoS, TLS main-acceptor handshake DoS, mTLS+API/OAuth OR-bypass, `HybridKem` `HKDF-SHA384` unwired path, `Vault` thread locks + FIPS per-message KEM + profile KDF, `SignedAuditLog` multi-session ML-DSA key persistence, Unicode homoglyph/schema screening, STDIO basename/env bypass, `SecretBroker` single-use `jti`/signature-first checks, `mcp_asgi` pre-auth buffering, and Rust watchdog `panic!`. | **Fixed & Retested** |
| `AG-V44-001`–`008G` | Critical / High / Med (`v4.4`) | `yubikey_integration.py`, `model_weight_encryption.py`, `revocation.py`, `attestation.py`, `space_satcom.py`, `critical_domains.rs`, `sdk/js/abir_guard.js`, `ml_kem.py`, `mcp_http.py`, `mcp_security.py`, `abir_hsm.py`, `Dockerfile`, CI | v4.4 Validation Programme internal audit ([docs/v4.4/VULNERABILITY_REGISTER.md](docs/v4.4/VULNERABILITY_REGISTER.md)): fixed YubiKey Ed25519 forged-sig acceptance, XOR mock KMS default, empty CRL bypass, TESLA slot-0 forgery, Attestation NaN/replay, SDLS frame overflow, JS `PQCAdapter` downgrade, FIPS 203 `< 3329` EK validation, `0o600` atomic writes, Shamir bounds, and pre-auth rate limiting. | **Fixed & Retested** (`44ce86b`) |
| `AG-V44-009` | Low (Coverage) | `scripts/test_mlkem_acvp.py`, `abir_guard/ml_kem.py` | Added Sec 7.3 `_validate_mlkem_dk`, `decapsulationKeyCheck` (30/30), SHA-256 `acvp_vectors.lock`, and ML-DSA/SLH-DSA ACVP runners (`240/240` ML-KEM + DSA subsets). | **Fixed & Retested** |
| `AG-V44-010` | Medium (Config) | `pyproject.toml`, `abir_guard/__init__.py` | Added `pqcrypto` to core `dependencies` + fail-closed `Vault(allow_classical_fallback=False)` + `test_vault_fails_closed_without_pq_library`. | **Fixed & Retested** |
| `AG-V44-011` | Medium (DoS) | `abir_guard/mcp_http.py` | Added `max_connections_per_ip=16` cap in `_HardenedThreadingHttpServer` + idle-socket flood isolation & recovery test. | **Fixed & Retested** |
| `AG-V44-012` | Informational | `docs/v4.4/EVIDENCE_MANIFEST.md`, `THREAT_MODEL.md`, Go CI | Documented manifest scope, `Merkle-OTS` `counter_hook`, `KeywordPromptScreen` (`50% TPR/FPR`), uncached Go `-count=1`; release workflow pins source files (`Part C4`). | **Documented / C4 Added** |
| `AG-V44-013` | Low | `abir_guard/pqc_signatures.py` | `pqcrypto 0.4.0` exposes pre-final SPHINCS+ R3.1 rather than final FIPS 205; added `PqcSigner.is_final_fips205` honesty flag (JS runs final FIPS 205 ACVP `168/168`). | **Disclosed (`ACVP_COVERAGE.md`)** |

---

## 4. Remaining Limitations & Unresolved Gaps

1. **No Independent External Penetration Test:** External third-party assessment has not yet been performed.
2. **Hardware/TEE Simulations:** Intel SGX, ARM TrustZone, Apple Secure Enclave native attestation (`src/confidential_computing/`), smart-contract anchoring (`src/blockchain/smart_contract.rs`), `CommitmentComplianceDemo` (`zk_compliance.py`) hash commitments, and BB84 QKD simulators are software abstractions/simulations unless integrated with vendor hardware drivers.
3. **Stateful Signature Operational Constraint:** `MerkleOtsSigner` and `MerkleOtsKeypair` support atomic (`temp` + `fsync` + `replace`) persisted monotonic `state_file` updates before returning a signature, but local filesystem state cannot detect VM snapshot rollbacks or restored backups unless backed by hardware monotonic counters / HSMs.
4. **Static Scanners & Local Build Scope:** `gitleaks`, `semgrep`, `trivy`, `syft`, Docker image builds, and `python -m build` wheels execute in GitHub Actions CI (Docker daemon is offline locally and `.venv` omits `setuptools`/`build`); CycloneDX Python SBOM (`sbom-python.json`), repo CBOM (`cbom-repo.json`), and the ML-DSA-87 `EVIDENCE_MANIFEST.json` are generated locally in [SECURITY_TEST_LOGS/](SECURITY_TEST_LOGS/) and [docs/v4.4/](docs/v4.4/).
