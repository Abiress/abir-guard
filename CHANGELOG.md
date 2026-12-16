# Changelog

All notable changes to Abir-Guard are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased] - v4.4 Security Validation Hardening

### Added
- **12-Deliverable v4.4 Assurance Package (`docs/v4.4/`, `THREAT_MODEL.md`, `SECURITY_TEST_LOGS/`):** Published internal Type A/B security assessment reports (`INTERNAL_SECURITY_ASSESSMENT_REPORT.md`, `CRYPTOGRAPHIC_IMPLEMENTATION_REVIEW.md`, `PENETRATION_TESTING_REPORT.md`, `VULNERABILITY_REGISTER.md`, `KAT_RESULTS.md`, `CROSS_SDK_INTEROP_REPORT.md`, `FUZZING_AND_SANITIZER_REPORT.md`, `RELEASE_READINESS_ASSESSMENT.md`, `EVIDENCE_MANIFEST.md`), CycloneDX Python SBOM + CBOM, and SHA-256 / `ML-DSA-87` signed evidence manifest (`EVIDENCE_MANIFEST.json`, `EVIDENCE_MANIFEST.sig`) explicitly marking Type C external assessment and Type D CMVP/NSA certification as unperformed.
- **Security Regression & API Pre-Launch Suites (`tests/test_vuln_fixes.py`, `tests/test_v44_validation.py`, `tests/test_prelaunch_api.py`, `scripts/test_mlkem_acvp.py`, `benchmarks/load_test_k6.js`):** Added NIST ACVP FIPS 203 `ML-KEM-512/768/1024` KAT verification, 1-bit ML-KEM/AES-GCM tamper checks, multi-tenant `/v1/vault` REST BOLA (`403`/`404`) ownership guards, HSTS/CSP/`nosniff` security headers, `/v1/health` rate limiting (`429`), sanitized `400` malformed JSON handling, and `docs/API_PRELAUNCH_TEST_SUMMARY.md`, bringing local Python coverage to 254 tests (253 passing locally + `test_fips_blocks_x25519_fallback` enforced in CI `no-pqc` leg).

### Documentation corrections
- **Assessment report filename & framing (`Part A1`):** `docs/v4.4/INDEPENDENT_SECURITY_ASSESSMENT_REPORT.md` -> `docs/v4.4/INTERNAL_SECURITY_ASSESSMENT_REPORT.md` (stub retained at old path clarifying internal Type A/B scope, not an independent external assessment).
- **Load-test environment wording (`Part A2`):** `"Live HTTPS Staging"` / `"live local TLS staging"` -> `"local loopback TLS load test (home-made Python runner, same host as server, k6 not used)"`, with explicit note that production results will differ (`API_PRELAUNCH_TEST_SUMMARY.md`, `BENCHMARKS.md`, `README.md`, `INTERNAL_SECURITY_ASSESSMENT_REPORT.md`).
- **ACVP coverage precision (`Part A3`):** `"full NIST ACVP ML-KEM KATs"` / `"210/210"` -> explicit breakdown (`240` NIST ML-KEM vectors total: Python `pqcrypto`/PQClean + checks ran `30` decap + `30` ekCheck; third-party `@noble/post-quantum` in `sdk/js` ran `75` keyGen + `75` encap + `30` decap; `30` `decapsulationKeyCheck` and `ML-DSA`/`SLH-DSA`/`AES-GCM`/`HKDF` ACVP vectors explicitly tracked; self-run vectors only, NOT a CAVP or CMVP certificate).
- **Hardening, ACVP Coverage & CI Automation (`Parts B–F`):**
  - **Fail-Closed `Vault()` Default & Core PQ Dep (`Part F1`):** Added `"pqcrypto>=0.4.0,<1.0"` to `pyproject.toml` core `dependencies` and added `allow_classical_fallback: bool = False` on `Vault()` / `McpServer()` so missing PQ libraries fail closed unless opted in (`test_vault_fails_closed_without_pq_library`).
  - **Per-IP Idle-Socket Connection Cap (`Part F2`):** Added `max_connections_per_ip=16` inside `_HardenedThreadingHttpServer` / `McpHttpServer` with idle-flood isolation & timeout recovery test.
  - **Complete Pinned NIST ACVP Suite (`Part C1` / `F3`):** Added FIPS 203 Sec 7.3 `_validate_mlkem_dk` (`decapsulationKeyCheck` `30/30`), vendored `tests/vectors/acvp/ML-KEM-*.json`, pinned all 7 ML-KEM/ML-DSA/SLH-DSA files by SHA-256 in `scripts/acvp_vectors.lock`, added ML-DSA & SLH-DSA ACVP runners + `PqcSigner.is_final_fips205` check (`pqcrypto 0.4.0` SPHINCS+ R3.1 caveat), and ran `240/240` ML-KEM + DSA subsets.
  - **Governance, Assurance Workflows & Live Badges (`Parts B–E`):** Added `docs/CLAIMS_REGISTER.md`, `docs/CERTIFICATION_ROADMAP.md`, `docs/PITCH_CLAIMS.md`, auto-generated `docs/TEST_STATUS.md` & `docs/ACVP_COVERAGE.md` (`scripts/generate_status.py`), `.github/workflows/nightly-assurance.yml`, `.github/workflows/staging-load.yml`, release source/tarball manifest + SLSA/Sigstore attestations (`ci-cd.yml`), and shields.io endpoint + honest static status badges on `README.md`.
  - **Compromise-Resilient Threshold Vault & Abiratics Modelling (`Part H`):**
  - Added [abir_guard/resilient_vault.py](abir_guard/resilient_vault.py) (`ResilientVault`, pluggable `LocalVaultCustodian` & `RemoteServiceCustodian`) combining `HybridKem` (`1024`/`768`), `AES-256-GCM` key wrapping, `GF(2^521 - 1)` `t`-of-`n` Shamir sharing, ML-DSA write authentication on `protect()`, ML-DSA signed salted `SHA3-256` share commitments (corrupt custodian culprit identification), proactive zero-constant polynomial `refresh_shares()`, epoch `rotate()`/`re_protect()`/`destroy_epoch()`, strict-mode default-deny `reveal()` approval hooks, rate limiting, and hash-chained audit logging.
  - Added [abir_guard/abiratics.py](abir_guard/abiratics.py) (`aqh`, `aex`, `asl`, `optimal_rotation`, `rotation_cost_rate`, `estimate_hazard_and_correlation`, `correlation_risk_multiplier`) plus `abir-guard abiratics asl|rotate|exposure|estimate` CLI with JSON/HTML/text output; `asl()` safely defaults to the `min` rule while [docs/COMBINER_ANALYSIS.md](docs/COMBINER_ANALYSIS.md) is `Status: INCOMPLETE`, `ROLE_SPECS` validates all roles (including optional `SIG_SPECS`), independent Binomial tails use log-gamma math to prevent overflow for large `n`, and `LEVEL_SPECS` explicitly tags unjustified entries as `"assumption"`.
  - Added [docs/ABIRATICS.md](docs/ABIRATICS.md), [docs/IP_AND_PRIOR_ART.md](docs/IP_AND_PRIOR_ART.md), [docs/COMBINER_ANALYSIS.md](docs/COMBINER_ANALYSIS.md), [docs/USER_GUIDE.md](docs/USER_GUIDE.md), generated [docs/RESILIENCE_MATRIX.md](docs/RESILIENCE_MATRIX.md) & [SECURITY_TEST_LOGS/resilience_matrix.log](SECURITY_TEST_LOGS/resilience_matrix.log) via [scripts/generate_resilience_matrix.py](scripts/generate_resilience_matrix.py), added `tests/test_resilient_vault.py` & `tests/test_abiratics.py`, archived unmodified prototypes in `scratch/reference/`, and recorded custodian independence guidance & open enclave/HSM research limits across `README.md`, `THREAT_MODEL.md`, `ROADMAP.md`, `THIRD_PARTY_AUDIT_BRIEF.md`, `docs/CLAIMS_REGISTER.md`, and `docs/PITCH_CLAIMS.md`.
- **SAST, Log Hygiene & Auditability Hardening:** Replaced runtime `assert`s (`Bandit B101`) in `abir_guard/mcp_http.py` and `abir_guard/space_satcom.py` with explicit `RuntimeError` guards, logged `_rollback_all_custodians` failures via `refresh_rollback_failed` instead of silent pass (`Bandit B110`), added `scripts/sanitize_logs.py` to strip local developer filesystem paths from `SECURITY_TEST_LOGS/*.log`, and enforced log-path hygiene in `scripts/verify_reproducible_audit.sh`.
- **Space, Energy OT & Telecom PQ Infrastructure Upgrade (`Python` + `Rust`):**
  - **Space (`space_satcom.py`, `src/space_satcom.rs` — LMS Swap First + XMSS):** Implemented stateful NIST SP 800-208 / RFC 8554 `LmsSigner`/`LmsKeypair` (`LMOTS_SHA256_N32_W4/W8`, `LMS_SHA256_M32_H5/H10`) and 2-level `HssSigner`/`HssKeypair` plus RFC 8391 `XmssSigner`/`XmssKeypair` (`XMSS-SHA2_10_256` & `XMSS-SHA2_5_256`) with atomic pre-sign `state_file` / `MonotonicCounterHook` persistence; deprecated custom `MerkleOtsSigner`/`MerkleOtsKeypair` cleanly; upgraded `SdlsSpaceFrameSeal`/`SdlsFrameSealer` (`SHA-384` option, SA `rekey()`, `establish_hybrid_session_keys`) and `NatSatComBeamHandover`/`BeamHandoverManager` (`revoke_beam`, `revoke_satellite`).
  - **Energy & OT (`energy_grid.py`, `src/energy_grid.rs`):** Added `GooseSvFrameGuard` (IEC 61850 / IEC 62351-6 HMAC-SHA384, strict `(st_num, sq_num)` ordering, `simulation=True` block), upgraded `Iec62351SubstationGuard` (`AES-256-GCM` + `SHA-384`, `rotate_session_key()`, `tx_direction`/`rx_direction` reflection guard), and added asymmetric `ML-DSA-87` operator quorum verification (`MicrogridQuorumGuard(operator_public_keys=...)` / `MicrogridQuorumGuard::new_pqc`).
  - **Telecom & Core Network (`critical_domains.py`, `src/critical_domains.rs`):** Switched `TelecomSuciPq` default to `require_pq=True` (`SUCI-MLKEM1024-X25519` + `HKDF-SHA384` + `hn_key_id`), blocked classical Profile-B downgrade on PQ instances, expanded slice types (`REDCAP`, `AI_RAN`), added `PqDoubleRatchet.rekey_pq_epoch()`, and added `TelecomCoreNetworkGuard` (`K_SEAF`/`K_AMF`/`K_gNB`/`K_NAS` SN-bound key hierarchy, USIM `SQN` replay gating, `ML-DSA-87` SBA service tokens, and N32-f SEPP inter-PLMN encryption).
- **External Probe Follow-Up Fixes (`ResilientVault` `v` Auth, `no-pqc` CI Leg, Docs Clarity):**
  - **`ResilientVault` Record Version `v` Validation & Signing (`abir_guard/resilient_vault.py`, `tests/test_resilient_vault.py`):** Validated `record["v"] == 1` (rejecting booleans/unknown/missing versions with `RecordAuthenticationError`) and bound the actual record version `v` dynamically into both `_record_signing_transcript` and AES-GCM AAD instead of hardcoding `1`.
  - **Honest `no-pqc` CI & Opt-In Classical-Only Test Harness (`tests/conftest.py`, `.github/workflows/ci-cd.yml`, `pyproject.toml`, `README.md`, `CONTRIBUTING.md`, `docs/USER_GUIDE.md`):** Documented plainly that `pqcrypto` is a core required dependency (`ABIR_GUARD_REQUIRE_PQ=0` intentionally applies only to `create_ml_kem()`, not `Vault()`), added explicit `--classical-fallback-tests` pytest opt-in for classical-only verification while keeping `pytest tests/` strict by default, and updated `.github/workflows/ci-cd.yml` `no-pqc` leg to uninstall `pqcrypto` **before** running fail-closed tests (`3/3`) + `--classical-fallback-tests` (`267+` passed).
  - **NAT / Shared Proxy IP Cap Documentation (`THREAT_MODEL.md`, `docs/USER_GUIDE.md`):** Documented that `max_connections_per_ip` shares a bucket behind NAT/corporate proxies and requires a reverse proxy + `trusted_proxy_ips`.
  - **Rust `fips204` Security Update (`Cargo.toml`, `Cargo.lock`):** Upgraded `fips204` from `0.4.6` to `>=0.5.1` resolving `RUSTSEC-2026-0682` (possible 32-bit overflow in ML-DSA verification).
- **Deep Domain & Cross-SDK Wire Assurance Hardening (`critical_domains`, `energy_grid`, `space_satcom`):**
  - **Telecom SBA Empty-Scope & Claims Validation (`abir_guard/critical_domains.py`, `src/critical_domains.rs`, `tests/test_v35_domains.py`):** Rejected empty or whitespace-only `required_scope` values (previously passing `all(...)` over an empty split iterator), enforced `issuer_nf == "NRF"`, non-empty `subject_nf`, non-empty `jti`, and strict `int` (`not bool`) `hn_key_id` `0..=255` bounds in both Python and Rust, with regression assertions in both test suites.
  - **Energy GOOSE Session Rotation & Type Guards (`abir_guard/energy_grid.py`, `tests/test_v35_domains.py`):** Added thread-safe `GooseSvFrameGuard.rotate_session_key()`, `key_epoch` binding in canonical MAC input, reset `(st_num, sq_num)` tuple state on rotation, and strict `isinstance(simulation, bool)` / `st_num >= 1` validation on verification.
  - **Cross-SDK Python <-> Rust LMS & XMSS Wire Verification (`src/space_satcom.rs`):** Added `test_cross_language_python_to_rust_lms_and_xmss_verification` verifying bit-for-bit public key equality and Rust native verification of golden RFC 8554 `LMS_SHA256_M32_H5`/`LMOTS_SHA256_N32_W8` and RFC 8391 `XMSS-SHA2_5_256` signatures generated by Python (`ResilientVault` re-probed against `v` tampering, `"name"`/`"epoch"`/`"kem_level"` forgery, and `HssSigner` rollover boundary reload).
- **Full-Stack Security & Mathematics Remediation Pass (`Batch 1–4`, `tests/test_audit_regressions.py`):**
  - **Mathematics, Threshold & Abiratics:** Removed forced non-zero high-coefficient bias in `GF(251)`/`GF(2^521 - 1)` Shamir splitting across Python/Rust/Go/JS; rejected empty secrets in Rust/JS Shamir; verified all redundant shares during Python secret recovery; enforced finite/positive DP bounds and IEEE-754 safe signed-64 clamp + rejection-sampled jitter; hardened `abiratics.py` against `lgamma(0.0)` domain crash, unbounded grid search, missed upper bracket `max_days`, and strict RFC 8259 JSON / exit-code CLI errors; hardened `ResilientVault` epoch type checks and fallback remote rollback cleanup.
  - **PQC Core & Multi-SDK Alignment:** Enforced fail-closed `Vault(fips_mode=True)` (blocking `use_pq=False` / classical fallback); switched `src/quantum_kernel.rs` HKDF from `Sha3_256` to `Sha256` + `key_id` binding matching `crypto_vectors.json` across all 4 SDKs; expanded Python & Rust `SLH-DSA` support to all 12 FIPS 205 parameter sets; added Go key expiry/wiping/`KeyVersion` checks, JS prior-key wiping & `keyId` binding, `PostQuantumTls` ML-KEM-512/768 EK-in-DK validation & `OP_NO_TICKET`, and `scripts/test_mlkem_acvp.py` direct implicit-rejection verification (`k == expected_k`) + real `HybridKem`/`Vault` checks.
  - **Space, Energy & Telecom Protocol Hardening:** Fixed `HssSigner`/`HssKeypair` reload state (`active_child_idx` + `active_child_cert_hex` persistence preventing parent LM-OTS key reuse on restart) and constant-time state HMAC checks; added Rust `GooseSvFrameGuard` `key_epoch` rotation parity, HKDF-authenticated `DerPrivateAggregator`, and monotonic epoch `MicrogridQuorumGuard`; fixed `TeslaBroadcastAuth` `slot=0`/`> 1_000_000` guards and `PqDoubleRatchet.decrypt` pre-authentication state corruption + thread locking.
  - **Enterprise Gateway, Tenant Isolation & Storage Hygiene:** Blocked OAuth `sub`/`client_id` tenant impersonation, shared-key unmapped super-tenant bypass, and tenant access to `/audit` or global `McpServer` admin operations across `mcp_http.py` and `mcp_asgi.py`; hardened HTTP framing/WSGI/ASGI header/rate-limit edge cases and SSRF/redirect guards; hardened `AdminSsoGuard` per-subject RBAC & JWT `exp`/`nbf`, atomic `0o600` `cli_files.py`/`crypto_store.py` persistence + `recover_local_vault()`, and `O_NOFOLLOW`/strict schema checks in `audit_siem.py`.
- **Full-Stack Deployment Console GUI & End-to-End Security Remediation (`abir_guard/deploy_ui.py`, Gateway, Python Addons & Rust `src/`):**
  - **Air-Gapped Deployment Console GUI (`abir_guard/deploy_ui.py`, `abir-guard gui` CLI):** Added an opt-in (`enable_ui=False` default across `McpHttpServer`, ASGI, WSGI, and `Dockerfile`) self-contained SPA served at `/ui` with per-response 128-bit CSP nonces, `X-Frame-Options: DENY`, secret-free HTML templates, `autocomplete="off"` token handling, exact log-gamma `computeAqh` JS math, key inspect/delete controls, server Abiratics RPC, prompt/tool screening, CBOM snippet scanner, and unified HTTP/ASGI `/audit` rendering (`tests/test_deploy_ui.py`).
  - **Gateway, Auth & Core Hardening (`mcp_http.py`, `mcp_asgi.py`, `__init__.py`, `attestation.py`, `revocation.py`, `rotation.py`, `profiles.py`):** Added DNS-rebinding `Host` allowlist (`allowed_hosts`), `Sec-Fetch-Site: cross-site` (`403`) & non-JSON `415` CSRF checks, optional `require_auth_for_metrics`, `DELETE /v1/vault/<key_id>`, trusted-proxy IP socket cap exemptions, empty `HEAD` error bodies on ASGI, `405` JSON + security headers, `RLock` challenge/CRL synchronization, CRL `crl_seq` anti-rollback enforcement, future-skew timestamp rejection (`> 5s`), hardware-backing profile enforcement (`allow_software_keys=False`), and blocked profiled->unprofiled `migrate_ciphertext` downgrades.
  - **Python Hardware / Cloud / AI Addons (`Batch B`):** Added `production_factory(allow_simulated=False)` & honest simulation markers (`is_simulated=True`) across `hardware_enclave.py`, `native_enclave.py`, `cloud_kms.py` (ephemeral random AES-GCM `LocalMockKmsBackend`), `abir_hsm.py` (fail-closed PKCS#11 + `TPMKeyStore` delegation to `TPM2Sealer`), and `tpm2_seal.py` (`TPM2TOOLS_TCTI` env propagation, `0..23` PCR validation, `0o600` temp files, atomic `O_CREAT|O_EXCL|O_NOFOLLOW` wrapping key); hardened `model_weight_encryption.py` (`expected_metadata` swap guard, symlink/size limits), `zk_compliance.py` (length/JSON framed commitment), `langchain.py` / `crewai.py` (`v2` envelope serialization & default redacted decrypt outputs), `hashicorp_vault.py`, `hsm_cluster.py`, `kubernetes_operator.py`, `federated_vault.py`, `qkd_network.py`, `yubikey_integration.py`, `wasm_edge.py`, and `ai_red_team.py`.
  - **Rust Full-Stack Hardening (`Batch C`):** Added AES-GCM `key_id` AAD binding (`encrypt_with_aad`/`decrypt_with_aad`) + `Drop` zeroization in `src/quantum_kernel.rs` and `src/zero_copy.rs`; atomic `0o600` (`O_NOFOLLOW` + `sync_all` + `rename`) persistence returning `Result` in `src/persistent_vault.rs`; `-32700` parse errors & notification handling (`id: None`) + poisoned mutex recovery in `src/mcp_gateway.rs` and `src/main.rs` (preserving vault files in `ClearCache`, raw binary stdout in `Decrypt`); stripped `debug_assertions` security bypasses & future-timestamp acceptance in `src/confidential_computing/{sgx,trustzone}`, added real ephemeral AES-GCM encryption in `sgx/sealed_storage.rs`, length-prefixed MPC round isolation in `mpc/mod.rs`, `ZeroizeOnDrop` + redacted `Debug` in `ml_dsa.rs`/`interop/jwk.rs`/`revocation.rs`, `is_expired` check in `rotation.rs`, `verify_chain` & finite bound checks in `audit/compliance.py`/`audit/compliance.rs`, `did.rs` `to_public_only()` sanitization, and empty `final_key_bits` on QKD noise rejection in `qkd/mod.rs`.
- **Documentation corrections:**
  - `README.md` banner/intro: `"Node.js-18+"` -> `"Node.js-20.19+"`; removed stray `</p>`; refreshed static badge counts & `Reproducible Self-Tests` row to observed `2026-12-16` logs (`290 passed, 1 skipped` -> `297 passed, 1 skipped` normal & `--classical-fallback-tests`, `219` Rust -> `224` (`220 lib + 2 bin + 2 doc`), `24` Go `-race` + `416,380` -> `475,400` fuzz runs, `js_phase5_ok`, `240/240` ACVP ML-KEM self-test vectors).
  - `docs/v4.4/` (`INTERNAL_SECURITY_ASSESSMENT_REPORT.md`, `RELEASE_READINESS_ASSESSMENT.md`, `EVIDENCE_MANIFEST.md`), `SECURITY_TEST_RESULTS.md`, `THIRD_PARTY_AUDIT_BRIEF.md`, `docs/CLAIMS_REGISTER.md`: refreshed baseline commit & verification totals, added repeatable `scripts/generate_evidence_manifest.py` pinning both reports/logs and Python/Rust/Go/JS implementation source files under an `ML-DSA-87` signature.
  - `README.md` architecture & capability tables: `"Default Vault: Ephemeral X25519 ECDH per store() message"` -> `"Default Vault: ML-KEM-1024 + X25519 HybridKem (fail-closed)"`; updated Python install note (`pqcrypto` in core deps), full Cargo crate list, and split between `abir_guard.McpServer` (`13` methods) and `src/mcp_gateway.rs` (`7` stdio methods).
  - `SECURITY_CAPABILITIES.md`: clarified `pqcrypto` core dependency, `pqcrypto 0.4.x` pre-final SPHINCS+ R3.1 limitation vs Rust `fips205` (`IMPLEMENTED WITH LIMITATIONS` in Python), and `src/mcp_gateway.rs` stdio-only boundary.
  - `pyproject.toml`: aligned `hardware` extra `cryptography>=50.0.0,<52` bound with core dependencies.
- **Known operational limits & manifest boundaries (`Part A4–A7`):** Documented `EVIDENCE_MANIFEST.md` scope/anchoring limits, `~300` idle-socket exhaustion before timeout reclaim (`AG-V44-011`), `Merkle-OTS` snapshot rollback `counter_hook`/TPM boundary, `KeywordPromptScreen` (`50% TPR/FPR`), uncached Go `-count=1` flag, pre-final `pqcrypto 0.4.0` SPHINCS+ R3.1 vs final FIPS 205 (`AG-V44-013`), and plain `pip install` classical fallback history (`AG-V44-010`).

### Security Fixes
- **`AG-V44-001` (`abir_guard/yubikey_integration.py`):** Replaced no-op Ed25519 PIV verification with real `Ed25519PublicKey.verify`, fail-closed unknown algorithm rejection, removed `"123456"` default PIN, and raised `NotImplementedError` on unimplemented hardware touch waits.
- **`AG-V44-002` (`abir_guard/model_weight_encryption.py`):** Removed insecure XOR `"mock"` KMS default; requires explicit KMS provider or `allow_insecure_mock=True`.
- **`AG-V44-003` (`abir_guard/revocation.py`, `src/revocation.rs`):** Signed empty CRLs at construction and required `>= 16`-byte HMAC key material.
- **`AG-V44-004` (`src/critical_domains.rs`):** Rejected TESLA `slot == 0` anchor forgeries and `slot > 1_000_000` loops.
- **`AG-V44-005` (`abir_guard/attestation.py`, `abir_guard/__init__.py`):** Rejected `NaN` timestamps, unregistered binaries, empty/replayed challenges, and wired per-vault 32-byte HMAC keys.
- **`AG-V44-006` (`abir_guard/space_satcom.py`, `src/space_satcom.rs`):** Enforced exact unsigned integer ranges in SDLS headers/unsealing and `u32::try_from` bounds on Rust Merkle-OTS leaf indices.
- **`AG-V44-007` (`sdk/js/abir_guard.js`):** Blocked partial-provider silent classical downgrade when `requirePq: true`.
- **`AG-V44-008A`–`G` (Core, Gateway, Storage & CI):** Added FIPS 203 Section 7.2 `< 3329` EK modulus checks, wired real `ml_pk` into `HybridKem.derive_transcript_key()`, added `Vault.migrate_ciphertext` non-downgrade validation, fixed non-ASCII Bearer crashes & pre-auth IP rate limiting, added `0o600` atomic `O_NOFOLLOW` storage (removing `/etc/machine-id` KDF fallback), tightened Shamir bounds across SDKs, enabled `[pqcrypto]` + `ABIR_GUARD_REQUIRE_PQ=1` in `Dockerfile`, pinned upper dependency bounds in `pyproject.toml`, and hardened Unicode confusable, schema-depth, redirect, and concurrency protections.
- **`AG-D01`–`AG-D06` (`ResilientVault` & `Abiratics` Deep Source Review Remediation):**
  - **`AG-D01` (High):** Replaced single-step `apply_refresh_delta()` overwrite in `refresh_shares()` with staged two-phase `prepare_refresh` / `commit_refresh` / `rollback_refresh` across separate per-generation `Vault` key slots plus atomic coordinator tx logging (`_PendingRefreshTx` & `resume_pending_refresh()`), preventing partial-failure quorum loss and supporting restart recovery (`tested with timeout/crash injection at every custodian 1..5`).
  - **`AG-D02` (Architecture Gate):** Classified `LocalVaultCustodian` explicitly as `DEVELOPMENT_IN_PROCESS` only (`UserWarning` + audit entry) and added `production_mode=True` / `ABIR_GUARD_ENV=production` fail-closed `ProductionIsolationError` rejecting in-process custodians unless independent remote/hardware custodians are used.
  - **`AG-D03` (Medium — Real Revocation Fix):** Fixed silent `ValueError("'epoch_destroyed' is not a valid RevocationReason")` swallowed by `except Exception: pass` in `LocalVaultCustodian.destroy_epoch()`, switching to valid `RevocationReason.RETIRED`, verifying complete key removal + CRL membership + failure against copied `Ciphertext` handles, and raising `EpochDestructionError` on any custodian error without reporting false success.
  - **`AG-D04` (Medium):** Renamed `_zeroize_bytearray()` to `_best_effort_clear_bytearray()` and documented honestly across code, `README.md`, `THREAT_MODEL.md`, and `RESILIENCE_MATRIX.md` that immutable Python `bytes` and C-extension heap buffers cannot reliably be zeroized in pure Python without native Rust `zeroize` or HSM/enclave execution.
  - **`AG-D05` (Medium):** Separated `ROLE_SPECS` (`KEM_PQ_SPECS`, `KEM_CLASSICAL_SPECS`, `AEAD_SPECS`, `KDF_SPECS`, `WRAP_SPECS`) in `abir_guard/abiratics.py` so `asl()` and CLI choices reject cross-role and semantically invalid configurations.
  - **`AG-D06` (Medium):** Added configurable `step_days`/`min_days`/`max_days` resolution plus continuous Golden-Section optimization inside the enclosing grid bracket in `optimal_rotation()`, returning `RotationResult` with grid vs continuous values, `continuous_gap_cost`, `precision_days`, and `hit_lower_bound`/`hit_upper_bound` flags.

---

## [4.3.3] - 2026-12-17

### Added & Hardened (Maintenance Patch Release; `v4.4.0` Remains Gated on External Type C Audit)
- **Version Alignment & Supply Chain:** Synchronized package versions to `4.3.3` across Python (`pyproject.toml`, `abir_guard/__init__.py`, `abir_guard/kubernetes_operator.py`), Rust (`Cargo.toml`, `Cargo.lock`), JS/TS (`sdk/js/package.json`, `package-lock.json`, `abir_guard.js`, `abir_guard.d.ts`), Go (`sdk/go/abirguard.go`), and operational guides (`README.md`, `ROADMAP.md`, `docs/USER_GUIDE.md`, `docs/DEPLOYMENT_AIRGAPPED.md`), bundling `Batch 1–4`, `Batch B` addon, `Batch C` Rust, Deployment Console GUI (`abir_guard/deploy_ui.py`), fail-closed `Vault()` default + core `pqcrypto`, `fips204 >= 0.5.1` (`RUSTSEC-2026-0682`), Space/Energy/Telecom PQC upgrades, and Go lock-free `Decrypt` fuzzing into a `v4.3.3` release tag (`v4.4.0` remains held for independent external Type C review).
- **Documentation corrections (`v4.3.2 -> v4.3.3`):** Updated top banner/badge, `Plain pip install` note (`master (next release)` -> `v4.3.3+ / master`), `docs/USER_GUIDE.md`, `docs/DEPLOYMENT_AIRGAPPED.md`, and `docs/v4.4/RELEASE_READINESS_ASSESSMENT.md` CI run pointer (`49874576032` -> `49898239238`).

---

## [4.3.2] - 2026-12-14

### Security Fixes & Hardening (Internal Red-Team Assessment)

- **CRITICAL — `Vault.retrieve()` >300s Self-DoS Fixed (`abir_guard/__init__.py`, `abir_guard/attestation.py`):** Refresh aging valid attestation challenges automatically past 240s so long-running `Vault`/`McpServer`/`SecretBroker` processes remain operational while keeping fail-closed rejection on tampered proofs, whitelisted `IntegrityProof` fields against arbitrary `setattr`, and pruned stale challenges.
- **CRITICAL — Non-Blocking Worker TLS Handshakes (`abir_guard/mcp_http.py`):** Switched TLS server sockets to `do_handshake_on_connect=False` and executed `do_handshake()` under per-socket timeout inside bounded worker threads, eliminating single-socket acceptor deadlocks.
- **HIGH — mTLS + Bearer/OAuth2 Combined Enforcement (`abir_guard/mcp_http.py`):** Fixed `_authenticate()` OR-fallback so configuring `ssl_ca_cert` alongside `api_key` or `oauth2_validator` enforces both peer cert verification and Bearer/OAuth2 validation (never falling through on bad/missing Bearer tokens), isolated rate-limit buckets by client cert SHA-256, and guarded OAuth `nbf` and `bool`/`NaN`/`Infinity` `exp` values.
- **HIGH — Hybrid KDF, Profile Wiring, FIPS Per-Message KEM & Thread Safety (`abir_guard/__init__.py`, `abir_guard/ml_kem.py`, `src/quantum_kernel.rs`):** Wired `HybridKem.encapsulate`/`decapsulate` through `HKDF-SHA384` `derive_transcript_key()`, propagated profile KDF hashes into `Vault`/`HybridEncryptor`, preserved per-message ephemeral KEM encapsulation in `Vault(fips_mode=True)`, restored `v1` post-rotation key lookup and `is_expired` rotation triggers, added `RLock` synchronization to `Vault`/`AuditLogger`/`McpHttpHandler`, and replaced watchdog `panic!` in Rust `src/quantum_kernel.rs` to prevent `Mutex` poisoning.
- **HIGH — `SignedAuditLog`, `StdioSandboxRunner`, `ToolManifestRegistry`, `SecretBroker` & `mcp_asgi` Hardening (`abir_guard/audit_siem.py`, `abir_guard/mcp_security.py`, `abir_guard/secret_broker.py`, `abir_guard/mcp_asgi.py`):** Persisted/reloaded `SignedAuditLog` keypairs across sessions and verified log integrity on open with escaped CEF fields; added `screen_tool_metadata()` (`NFKC`, confusable folding, `Cf`/control checks, recursive `input_schema` screening) and `allow_repin=False`; rejected unlisted path-qualified executables and unsafe `PATH`/`LD_*`/`DYLD_*`/`PYTHON*`/`NODE_OPTIONS` overrides in STDIO helpers; enforced signature-first verification and optional single-use `jti` replay protection in `SecretBroker`; and updated `mcp_asgi` to authenticate & rate-limit before body buffering and reject negative `Content-Length`.

---

## [4.3.1] - 2026-12-14

### Added & Changed (ASGI/WSGI Gateway, JS/Go Parity & Release Hygiene)

- **Production ASGI 3.0 & WSGI Gateway (`abir_guard/mcp_asgi.py`):** Added zero-dependency `create_asgi_app`, `create_wsgi_app`, `asgi_app_from_env`, and `wsgi_app_from_env` sharing identical mandatory auth, OAuth 2.1, per-IP/per-key rate limits, closed `/audit`, `/health`, `/ready`, `/metrics`, and JSON-RPC error guards for `uvicorn` / `gunicorn` deployments.
- **Cross-Language Parity (`sdk/js/abir_guard.js`, `sdk/js/abir_guard.d.ts`, `sdk/go/shamir.go`):** Added NIST FIPS 205 `SLH-DSA` (`generateSlhDsaKeyPair`, `slhDsaSign`, `slhDsaVerify`) and binary-safe base-251 `GF(251)` Shamir secret sharing (`shamirSplit` / `shamirReconstruct`) in JS, plus `ShamirSplit` / `ShamirReconstruct` in Go matching `src/shamir.rs`.
- **End-to-End Agent Pipeline Example & CI/Registry Polish (`examples/mcp_agent_end_to_end.py`, `Cargo.toml`, `.github/workflows/`):** Added runnable `Vault` + `ToolManifestRegistry` + `SecretBroker` + WSGI + `SignedAuditLog` example wired into CI, anchored `Cargo.toml` `include` paths so `cargo publish --locked --dry-run` works cleanly inside local checkouts, added GHCR (`ghcr.io/abiress/abir-guard`) pushing to `ci-cd.yml` and optional `publish_npm` with provenance to `publish.yml`, and scrubbed stale audit wording (`THIRD_PARTY_AUDIT_BRIEF.md`, `THREAT_MODEL.md`).

---

## [4.3.0] - 2026-12-14

### Added & Changed (P0–P2 Government, Corporate & MCP Readiness)

- **Hybrid `ML-KEM-1024 + X25519` Default & Classical Key Binding (`abir_guard/__init__.py`, `abir_guard/ml_kem.py`, `docs/MIGRATION_V4_3.md`):** `Vault()` and `McpServer()` now default to `use_pq=True` (`ML-KEM-1024 + X25519` when `pqcrypto` is active; fallback warning when absent unless `require_pq=True` / strict profile). Classical `X25519` HKDF info (`v2`) now binds recipient and ephemeral public keys (`Abir-Guard-X25519-KEM-v2|...`), explicit `use_pq=False` warns loudly, and `Vault.migrate_ciphertext()` supports zero-downtime profile migration.
- **MCP Threat Controls (`abir_guard/mcp_security.py`, `abir_guard/secret_broker.py`):** Added ML-DSA-87/HMAC pinned tool manifests (`ToolManifestRegistry` rug-pull detection), Unicode/directive metadata screening (`screen_tool_description`), zero-raw-key `SecretBroker` scoped capability tokens with instant revocation, `ServerPolicyEnforcer` per-server credential isolation & allow/deny matrix, and `StdioSandboxRunner` (`shell=False`, allowlist, stripped env).
- **Mandatory HTTP Auth, mTLS, OAuth 2.1, Per-Key Rate Limits & Observability (`abir_guard/mcp_http.py`):** Enabled mandatory authentication by default, added `OAuth21TokenValidator`, `ssl_ca_cert` mTLS (`CERT_REQUIRED`), case-insensitive `Bearer` parsing, per-key `RateLimiter`, `/ready`, `/metrics` (Prometheus), and `redact_secrets()`.
- **Append-Only Signed Audit Log & SIEM Exporters (`abir_guard/audit_siem.py`, `abir-guard verify-audit`):** Added JSONL SHA-256-chained `fsync` log signed per entry via ML-DSA-87 or HMAC-SHA256 with JSON, CEF, and OTLP exporters plus CLI verifier.
- **Supply-Chain Pinning, Provenance & CBOM (`.github/workflows/ci-cd.yml`, `.github/workflows/publish.yml`, `SECURITY.md`):** Pinned all GitHub Actions to verified commit SHAs, removed long-lived static `PYPI_API_TOKEN` upload in favor of OIDC Trusted Publishing, added CycloneDX 1.6 CBOM artifacts (`abir_guard/crypto_scanner.py`) and SLSA provenance (`actions/attest-build-provenance`), and documented checksum/attestation verification and disclosure timelines.
- **Gov / Corporate / Individual Tooling (`abir_guard/crypto_scanner.py`, `abir_guard/admin_sso.py`, `abir_guard/cli_files.py`, `.pre-commit-hooks.yaml`, `docs/*`):** Added classical crypto scanner + CycloneDX CBOM + HTML report (`abir-guard scan`), pluggable `PluggableKemProvider`, OIDC/SAML `AdminSsoGuard`, individual file/vault CLI (`init`, `protect-file`, `unprotect-file`, `scan-secrets`), OWASP Agentic Top 10 (2026) / CSA MCP / India DST / CERT-In / DPDP Act compliance docs, air-gapped deployment guide, HTTP load test (`872.2 rps`), and labeled `KeywordPromptScreen` TPR/FPR eval (`50.0% / 50.0%`).

---

## [4.2.2] - 2026-12-14

### Fixed & Changed

- **MCP HTTP Idle-Socket DoS, Connection Cap & Input Hardening (`abir_guard/mcp_http.py`):** Replaced single-threaded `HTTPServer` with bounded-concurrency `_HardenedThreadingHttpServer(ThreadingHTTPServer)` (`max_connections=64`, `timeout=10.0` on `McpHttpHandler`), closed `GET /audit` (`401`) unless at least one API key is configured, and handled invalid UTF-8 and non-object JSON (`[]`, `1`, `null`) cleanly without unhandled handler exceptions.
- **Rust Shamir Binary Key Fix (`src/shamir.rs`):** Replaced byte `< 251` panic with fixed two-digit base-251 pair encoding (`(b / 251, b % 251)`) over `GF(251)`, supporting arbitrary `0..=255` binary secrets (such as random 32-byte AES keys) with constant `2 * secret.len()` shares and keeping `ProactiveRefresher` GF(251) compatibility intact.
- **Vault v2 Metadata AAD Binding (`abir_guard/__init__.py`, `abir_guard/fips_mode.py`):** Added `envelope_version` to `Ciphertext` (`v2` default on `store()`/`encrypt()`, binding `key_id`, `key_version`, `kem_ciphertext`, and `envelope_version` in AES-256-GCM AAD across both standard/PQ and FIPS paths; `v1` legacy envelopes remain decryptable). Also rejects `v2` envelopes with cleared/missing `key_id`.
- **Honest Keyword Screen & Merkle-OTS Seed Guard (`abir_guard/prompt_injection_shield.py`, `abir_guard/space_satcom.py`):** Renamed primary class to `KeywordPromptScreen` (keeping `PromptInjectionShield` as deprecated alias) and documented it explicitly as a 7-regex heuristic pre-filter; `MerkleOtsSigner` now refuses deterministic `master_seed` without `state_file`.

---

## [4.2.1] - 2026-12-14

### Fixed & Changed

- **Once-Per-Process `FutureWarning` (`abir_guard/__init__.py`):** `Vault()` classical-default `FutureWarning` is now gated by `_CLASSICAL_DEFAULT_WARNED` so it emits at most once per Python process, with `McpServer(..., use_pq=..., profile=...)` support and documented suppression via `use_pq=True` or `profile="ABIR-GUARD-HYBRID"`.
- **Dual `pqcrypto` `0.4.x` / `1.0.x` Compatibility (`abir_guard/ml_kem.py`, `abir_guard/pqc_signatures.py`):** Added clean adapter support for `pqcrypto>=1.0.0` (`keygen`/`encaps`/`decaps`, exception-raising `verify()` returning `None`, and renamed `slh_dsa_*` submodules) alongside `0.4.x` (`generate_keypair`/`encrypt`/`decrypt` and `sphincs_*_simple`).
- **Both-Mode Python CI Matrix (`.github/workflows/ci-cd.yml`):** Added explicit `no-pqc` and `with-pqc` legs so CI guarantees `test_fips_blocks_x25519_fallback` executes (`PASSED`, not skipped) when `pqcrypto` is absent AND verifies full `pqcrypto` ML-KEM-1024/ML-DSA paths on Python 3.12.
- **Merkle-OTS Atomic Persist-Before-Return Test (`tests/test_adversarial_v36.py`):** Added fault-injection regression test confirming `MerkleOtsSigner.sign()` raises before returning if `os.replace()` fails mid-persist.
- **Core-First README Restructure & MCP+Shield Example (`README.md`, `examples/secure_mcp_agent.py`):** Fixed README TOC anchors, grouped all experimental/simulated modules cleanly under a single labeled non-core section, and added an end-to-end `PromptInjectionShield` + `McpServer(use_pq=True)` workflow example.

---

## [4.2.0] - 2026-12-14

### Changed & Deprecations

- **Default `Vault()` Warning & Planned `v5.0` Flip (`abir_guard/__init__.py`):** `Vault()` retains classical ephemeral X25519 for backward compatibility and now emits a `FutureWarning` pointing callers to `use_pq=True` or `profile="ABIR-GUARD-HYBRID"`. **Planned breaking change for `v5.0`: `Vault()` default will switch to Hybrid `ML-KEM-1024 + X25519`.**
- **Renamed Commitment Compliance Classes (`abir_guard/zk_compliance.py`):** Renamed `ZkComplianceProver` -> `CommitmentComplianceDemo` and `ZkComplianceVerifier` -> `CommitmentComplianceVerifier` so class names match their SHA-256 hash-commitment behavior; `ZkComplianceProver` and `ZkComplianceVerifier` remain as deprecated aliases until `v5.0`.
- **Contact & Disclosure Channels (`SECURITY.md`, manifests):** Migrated maintainer contact to `india@aqdi.world` and enabled GitHub Private Vulnerability Reporting (`https://github.com/Abiress/abir-guard/security/advisories/new`).
- **Documentation Honesty & Scope Clarity (`README.md`, `THREAT_MODEL.md`, `SECURITY_CAPABILITIES.md`, `THIRD_PARTY_AUDIT_BRIEF.md`):** Added a concise **Start Here** lead section focused on AI agent memory vaulting & MCP security; labelled Space/Energy/Telecom/TESLA/GF(251)/GF(256) protocols as experimental / inspired-by specs; framed the 200 ms watchdog & Laplace noise as experimental hardening; documented VM snapshot/backup restore risks for persisted `MerkleOtsSigner`/`MerkleOtsKeypair` `state_file` counters; replaced static CI links on `master` with live workflow badges.

---

## [4.1.0] - 2026-12-14

### Added

- **PKCS#11 Fail-Closed HSM & TPM2 Production Factory (`abir_guard/abir_hsm.py`, `abir_guard/tpm2_seal.py`):** Added `HSMKeyStore(backend="pkcs11")` with zero silent fallback to encrypted file storage, and added `TPM2Sealer.production_factory(allow_simulated=False)` rejecting software sealing when TPM 2.0 hardware/CLI is absent.
- **Reproducible Verification Script (`scripts/verify_reproducible_audit.sh`):** Added one-command executable verification runner checking Doc Drift, Python tests/SAST/audits, Rust clippy/tests/cargo-audit, Go race/fuzz tests, and JS FIPS 203/204/npm-audit checks.
- **Citation & Publishing Refresh (`CITATION.cff`, `PUBLISHING.md`):** Synchronized four-language PQC capabilities, `v4.1.0` version numbers, JS npm verification steps, and reproducible audit harness instructions.

---

## [4.0.0] - 2026-12-14

### Added

- **Real JavaScript NIST FIPS 203 & 204 Provider (`NoblePQCProvider` in `sdk/js/abir_guard.js`):** Added `@noble/post-quantum` `0.8.0` (`ml_kem512/768/1024`, `ml_dsa44/65/87`) provider class compatible with strict `new AbirGuard({ pqc: { provider: new NoblePQCProvider(), requirePq: true } })`, achieving four-language (`Python` + `Rust` + `Go` + `JS`) cross-verification on the shared `mldsa87_fips204` signature KAT vector.
- **Third-Party Audit Readiness Package (`THIRD_PARTY_AUDIT_BRIEF.md`):** Published priority audit targets, critical security invariants, explicit scope boundaries, and reproducible commands for commissioning an independent external assessor (confirming explicitly that an external third-party audit has not yet occurred).
- **CI Node 22 LTS & `npm audit` Gate (`.github/workflows/ci-cd.yml`):** Upgraded JavaScript CI job to Node `22` with `npm ci` (`sdk/js/package-lock.json`) and `npm audit --audit-level=high`.

---

## [3.9.0] - 2026-12-14

### Added

- **Pure-Go NIST FIPS 204 `ML-DSA-44 / 65 / 87` (`sdk/go/mldsa.go`):** Integrated `github.com/cloudflare/circl v1.6.5` (`mldsa44`, `mldsa65`, `mldsa87`) exposing `GenerateMLDSA44/65/87`, `SignMLDSA44/65/87`, and `VerifyMLDSA44/65/87`, upgrading `sdk/go/go.mod` and CI to Go `1.25`.
- **Three-Language `ML-DSA-87` Cross-Verification KAT (`mldsa87_fips204`):** Added real signed `ML-DSA-87` wire test vector to [tests/vectors/crypto_vectors.json](tests/vectors/crypto_vectors.json) verified identically across Python (`pqcrypto`), Rust (`fips204`), and Go (`circl`).
- **TypeScript SDK Declarations & Package Manifest (`sdk/js/abir_guard.d.ts`, `sdk/js/package.json`):** Added typed definitions for `AbirGuard`, `PQCAdapter`, `AbirGuardMCP`, `AbirGuardBrowserExtension`, and `deriveTranscriptKey`.

---

## [3.8.0] - 2026-12-14

### Added

- **Go PQC Hybrid Vault (`NewPQCVault` in `sdk/go/abirguard.go`):** Wired per-message `HybridEncapsulate` (`ML-KEM-1024 + X25519` + `HKDF-SHA384`), versioned key rotation retention, and anti-downgrade decryption checks directly into Go `Vault`.
- **Four-SDK Cryptographic Parity (`sdk/js/abir_guard.js`, `sdk/js/abir_guard_test.js`):** Added `deriveTranscriptKey` (`HKDF-SHA384`) matching Python, Rust, and Go byte-for-byte; expanded JS tests to verify `hashes_nist_abc` (`SHA-256/384/512/SHA3-256`), `pbkdf2_hmac_sha256`, and `hybrid_transcript_kdf` vectors.
- **Supply-Chain & Go Security CI Gates (`.github/workflows/ci-cd.yml`):** Added Go `govulncheck ./...` vulnerability scanning and Anchore Syft full-repo SPDX SBOM (`sbom-spdx.json`) artifact generation alongside `pip-audit` CycloneDX SBOM, `cargo audit`, `bandit`, and `detect-secrets`.

---

## [3.7.0] - 2026-12-14

### Added

- **Native Pure-Go FIPS 203 `ML-KEM` & Hybrid `X25519 + ML-KEM-1024` (`sdk/go/pqc.go`):** Upgraded `sdk/go/go.mod` and CI to Go `1.24`, implementing `GenerateMLKEM768/1024`, `EncapsulateMLKEM768/1024`, `DecapsulateMLKEM768/1024` via Go standard library `crypto/mlkem`, and transcript-bound `HKDF-SHA384` `HybridEncapsulate` / `HybridDecapsulate` / `DeriveTranscriptKey`.
- **Three-Language Hybrid Transcript KAT (`tests/vectors/crypto_vectors.json`):** Added canonical `hybrid_transcript_kdf` vector verified bit-for-bit identically across Python (`tests/test_adversarial_v36.py`), Rust (`src/quantum_kernel.rs`), and Go (`sdk/go/abirguard_interop_test.go`), plus Go `pqc_test.go` unit tests.

---

## [3.6.0] - 2026-12-10

### Added

- **Centralized Cryptographic Profile System (`abir_guard/profiles.py`, `src/profiles.rs`):** Added immutable `STANDARD`, `HYBRID`, `POST-QUANTUM`, `HIGH-ASSURANCE`, and `CNSA-2.0-INTEROP` profiles with strict anti-downgrade negotiation validation (`validate_negotiation`), explicit uncertified status metadata, and `Vault(profile=...)` enforcement.
- **Dedicated Hashing, XOF & KDF Subsystem (`abir_guard/hashing.py`, `src/hashing.rs`):** Standardized `SHA-256`, `SHA-384`, `SHA-512` (retaining `SHA-384/SHA-512` for CNSA 2.0 alignment), `SHA3-256/384/512`, `SHAKE-128/256`, optional non-NIST `BLAKE3`, `HKDF-SHA256/384/512`, and FIPS-aligned `PBKDF2-HMAC` separated from non-FIPS `Argon2id`.
- **Multi-Parameter PQC & Signatures (`abir_guard/ml_kem.py`, `abir_guard/pqc_signatures.py`, `src/pqc_signatures.rs`, `src/quantum_kernel.rs`):** Added `ML-KEM-512` and `ML-KEM-768` alongside `ML-KEM-1024` (FIPS 203), transcript-bound `HKDF-SHA384` hybrid key combiner, `ML-DSA-44/65/87` (FIPS 204), and `SLH-DSA` (FIPS 205) across Python and Rust with fail-closed behavior.
- **AES-256-GCM-SIV Cipher Agility:** Added nonce-misuse-resistant `AES-256-GCM-SIV` to `CipherAgilityEngine` (`abir_guard/critical_domains.py`, `src/critical_domains.rs`).
- **Audit Hardening Follow-ups:** Added `is_simulated` flags and fail-closed `production_factory(allow_simulated=False)` guards across `Bb84Network`, `ZkComplianceProver`, and `SecureEnclaveLLM` (plus `IS_SIMULATED = true` constants in Rust `qkd`, `blockchain::smart_contract`, and `confidential_computing::attestation_service`); added HMAC-authenticated disk-persisted monotonic leaf state (`state_file`) to both Python `MerkleOtsSigner` and Rust `MerkleOtsKeypair::new_with_state_file`; hardened `Dockerfile` with AQDI OCI metadata labels and stripped outdated FIPS 140-3 / Argon2id claims from `THREAT_MODEL.md`; aligned `sdk/go/go.mod` module path to `github.com/Abiress/abir-guard/sdk/go`; added `detect-secrets` & `SHA256SUMS.txt` release artifacts to CI.
- **Practical Examples, Technical Research & Release Verification:** Expanded [docs/research/](docs/research/) (`01`–`12`) with benchmark-grounded technical articles; upgraded [examples/quick_start.py](examples/quick_start.py) and [examples/secure_crewai_agent.py](examples/secure_crewai_agent.py) and added [examples/space_and_energy_domains.py](examples/space_and_energy_domains.py) wired into CI; verified clean wheel installation and `SHA256SUMS.txt` integrity against GitHub Release `v3.6.0`.
- **Cross-SDK Vectors, KATs, Adversarial Suite & Evidence:** Added [tests/vectors/crypto_vectors.json](tests/vectors/crypto_vectors.json), [tests/test_adversarial_v36.py](tests/test_adversarial_v36.py) (adversarial scenarios + Hypothesis property tests + persisted Merkle-OTS & fail-closed factory tests), [sdk/go/abirguard_interop_test.go](sdk/go/abirguard_interop_test.go) (`TestCrossLanguageVectorCompatibility` + `FuzzDecryptDoesNotPanic`), JS interop vector check, `SECURITY_AUDIT_REPORT.md`, `SECURITY_TEST_RESULTS.md`, `SECURITY_REMEDIATION_LOG.md`, `SECURITY_CAPABILITIES.md`, `CRYPTOGRAPHIC_PROFILES.md`, `SECURITY_ARCHITECTURE.md`, `INTEROPERABILITY.md`, `BENCHMARKS.md`, `GOVERNANCE.md`, `ROADMAP.md`, `SECURITY_TEST_LOGS/`, `BENCHMARK_RESULTS/`, and `docs/research/`.

### Security

- Tightened `PromptInjectionShield` default patterns against modified secret-dumping prompts (`AG-INT-01`).
- Enforced URL scheme allow-listing immediately before `urllib.request.urlopen` in `HashiCorp Vault Transit` (`AG-INT-02`).
- Upgraded minimum `cryptography>=50.0.0` in `pyproject.toml` and verified zero vulnerabilities across `cargo audit` and `pip-audit` (`AG-INT-03`).
- Replaced runtime `assert` statements with explicit `ValueError` checks in `critical_domains.py` and `crypto_store.py` (`AG-INT-04`).
- Updated `CITATION.cff`, `PUBLISHING.md`, `SECURITY.md`, `CONTRIBUTING.md`, `THREAT_MODEL.md`, and `README.md` with AQDI (`https://aqdi.world`) organizational attribution and honest assurance status.

---

## [3.5.0] - 2026-12-10

### Added

- **Per-Message Ephemeral KEM Envelopes (`abir_guard/__init__.py`):** `Ciphertext` now carries `kem_ciphertext`; `Vault.store()` and `Vault.retrieve()` perform per-message ephemeral X25519 or hybrid `ML-KEM-1024 + X25519` encapsulation/decapsulation while preserving versioned private keys across key rotations.
- **Polynomial Proactive VSS Share Refresh (`src/advanced_secret_sharing.rs`):** Added `ProactiveRefresher::refresh_polynomial_shares()` implementing zero-constant degree `t - 1` polynomial deltas over `GF(251)` so refreshed shares reconstruct the identical secret while preventing cross-epoch share mixing.
- **Space & NatSatCom Security (`abir_guard/space_satcom.py`, `src/space_satcom.rs`):**
  - `SdlsSpaceFrameSeal` / `SdlsFrameSealer`: CCSDS 355.0-B SDLS authenticated telemetry/telecommand framing with AAD binding and a sliding anti-replay window tolerant of bounded out-of-order GEO/deep-space packets.
  - `NatSatComBeamHandover` / `BeamHandoverManager`: Monotonic-epoch LEO/MEO/GEO spot-beam handover key ratchet with HMAC-SHA256 authenticated handover tickets.
  - `Gf256ErasureCodec`: Systematic Cauchy MDS erasure coding over `GF(256)` (CCSDS polynomial `0x11d`) recovering keys/DTN bundles across burst RF fades.
  - `MerkleOtsSigner` / `MerkleOtsKeypair`: Stateful Winternitz-SHA256 + Merkle tree post-quantum firmware signatures.
- **Energy & Smart Grid Security (`abir_guard/energy_grid.py`, `src/energy_grid.rs`):**
  - `Iec62351SubstationGuard`: IEC 62351 / DNP3-SA ChaCha20-Poly1305 substation command protection bound to role, station ID, monotonic sequence, and strict freshness window.
  - `DerPrivateAggregator`: Zero-sum pairwise additive blinding over $Z_{2^{64}}$ enabling exact smart-meter/DER feeder totals without revealing individual meter readings.
  - `MicrogridQuorumGuard`: Threshold `t`-of-`n` operator dispatch authorization for black-start and islanded microgrid switching.
- **Critical Domain Protocols (`abir_guard/critical_domains.py`, `src/critical_domains.rs`):**
  - `PqDoubleRatchet`: Continuous forward-secure and post-compromise ratchet session with epoch rekeying and bounded out-of-order skipped-key support.
  - `TelecomSuciPq`: 5G/6G/NTN Subscriber Concealed Identifier (SUCI) protection and network-slice isolated key derivation (`eMBB`, `URLLC`, `mMTC`, `NTN`, `V2X`).
  - `TeslaBroadcastAuth`: One-way SHA-256 TESLA delayed key-disclosure broadcast authentication for Avionics ADS-B, UAV swarms, and V2X safety beacons.
  - `CipherAgilityEngine`: Multi-cipher AEAD wrapper supporting both `AES-256-GCM` and `ChaCha20-Poly1305` across heterogeneous silicon targets.

### Changed

- Cleaned repository documentation (`README.md`, `SECURITY.md`, `CONTRIBUTING.md`) to remove phase-numbered guides, `PHASE6_GUIDE.md`, and `V3.2.0_ROADMAP.md`, organizing docs strictly around full-stack modules, SDKs, and domain security protocols.
- Added tag-ref trigger (`tags: ['v*']`) and release permissions to `.github/workflows/ci-cd.yml`.

---

## [3.4.0] - 2026-12-10

### Security Fixes

- **Rust MCP Secret Key Disclosure (CRITICAL):** Fixed `src/mcp_gateway.rs:handle_generate_key` returning `(public_key, secret_key)` inside the `"public_key"` JSON field; now returns only `public_key` and validates `key_id` and `jsonrpc == "2.0"`.
- **Rust MCP & Kernel Decrypt Panic DoS (HIGH):** Fixed missing `"nonce"` in `src/mcp_gateway.rs:handle_decrypt` and unchecked `Nonce::from_slice` in `src/quantum_kernel.rs:HybridEncryptor::decrypt` (now validates 12-byte nonce and >=16-byte ciphertext+tag without panicking).
- **CRL Empty-Signature Bypass & Raw-Hash Forgery (HIGH):** Removed `if signature.is_empty() { return true; }` bypasses in both `abir_guard/revocation.py` and `src/revocation.rs`; upgraded `src/revocation.rs` to length-prefixed `HMAC-SHA256` over all entry fields (`hmac::Hmac<Sha256>`) with constant-time verification.
- **Python `Vault` Attestation Fail-Open & CRL Integration (HIGH):** `Vault.__init__` now computes a baseline `IntegrityProof` challenge, `Vault.retrieve()` fails closed when runtime attestation fails, `Vault.revoke_key()` enforces CRL blocking across `store()`/`retrieve()`, and `Vault(fips_mode=True)` enables `MLKEM1024` FIPS mode and logs audit/rotation events consistently.
- **Python `EncryptedVault` Salt Persistence & Subkey Separation (HIGH):** Fixed `abir_guard/crypto_store.py` omitting `self._salt` on `save()`, which broke cross-process `load()`, and separated AES-GCM and HMAC-SHA256 keys via HKDF-SHA256.
- **Asymmetric Keypair Separation (HIGH):** `HybridEncryptor` (Python), `GenerateKeypair` (Go SDK), and `PQCAdapter` simulated fallback (JS SDK) no longer mirror `secret_key` as `public_key`; all generate real asymmetric X25519/Ed25519 keypairs.
- **BB84 QKD Zero-Entropy Key Bug (HIGH):** Fixed `abir_guard/qkd_network.py` hashing the XOR error mask `(a ^ b) & 1` (all zeros at `noise_rate=0`) instead of packed sifted key bits, and returns empty `sifted_key` when `accepted=False`.
- **PQ-TLS Missing Ephemeral Public Key (HIGH):** `abir_guard/pq_tls.py` `HybridTlsSecrets` now includes `client_ephemeral_x25519_public_key` with transcript binding and `server_derive_hybrid_secret()` for matching server key derivation.
- **HTTP MCP Fail-Open Public Bind & Content-Length Bypass (HIGH):** `abir_guard/mcp_http.py` now refuses `public=True` (`0.0.0.0`) without `api_key` unless `allow_insecure_public=True`, rejects negative/non-numeric `Content-Length` with HTTP `400`, supports `X-Api-Key` on `GET /audit`, and isolates handler state per server instance with bounded audit history.
- **Go SDK Data Race & Decrypt Panic (HIGH):** Fixed `sdk/go/abirguard.go:Decrypt` mutating metadata/audit logs under `RLock()` (now uses `Lock()`), validates 12-byte nonce and 16-byte auth tag before `aesGCM.Open`, fixes `Encrypt` revocation TOCTOU, and removes sub-second rotation ID collisions.
- **JS SDK AuthTag Length & Key Validation (MEDIUM):** `sdk/js/abir_guard.js` now enforces 16-byte `authTagLength`, 12-byte `nonce`, and `validateKeyId()`, and adds `Authorization: Bearer` support to `AbirGuardMCP`.
- **Cross-SDK HKDF-SHA256 Alignment:** Unified Python, Go, and JS AES-256 envelope key derivation on RFC 5869 HKDF-SHA256 (`salt="Abir-Guard-Hybrid-2026"`, `info="aes-key"`).
- **TPM2 & File HSM Hardening:** Replaced `abir_guard/tpm2_seal.py` deterministic hardcoded fallback key with a per-host `0o600` key + policy-hash AAD and length-framed CLI `pub`/`priv` blobs; replaced `abir_guard/abir_hsm.py` repeating-XOR file obfuscation with AES-256-GCM + HKDF-SHA256 + `validate_key_id()`, and fixed Linux `"secret_service"` backend handling.
- **Prompt Quarantine Nonce Reuse, Model Weight AAD, Enclave Replay & Shamir Validation:** Fixed `prompt_injection_shield.py` deterministic nonce (`secrets.token_bytes(12)`), bound `EncryptedModelBundle.metadata` as AES-GCM AAD, blocked future-dated/replayed evidence in `secure_enclave_llm.py`, rejected duplicate `x` coordinates & secrets `>= 2^521 - 1` in `multi_agent_key_sharing.py`, fixed `src/shamir.rs` coefficient bias & duplicate indices, fixed `src/performance/key_cache.rs` 64-byte/short-salt panics via `kdf::derive_key_bytes`, fixed `src/audit/audit_log.rs` unhashed `severity`/`index`, and fixed `src/entropy_inject.rs` dead-code elimination & hashing.

### Fixed

- **LangChain & CrewAI Round-Trips:** Fixed `SilentQEncryptTool` omitting `auth_tag`, `EncryptCrewTool` returning truncated prose instead of full ciphertext JSON, and `get_langchain_tools()`/`get_crewai_tools()` creating disconnected `Vault` instances when `vault=None`.
- **Rust CLI Key Persistence:** `src/main.rs` now fails cleanly via `persistent_vault::load_vault` on wrong passphrases instead of wiping keys, and `mldsa-init --key-id` preserves existing ML-DSA keys.
- **Python Strict Type Safety:** Fixed all 100 `mypy` errors across 35 Python files and added `mypy` + `go test -race` to CI.
- **Documentation & Roadmap:** Updated `V3.2.0_ROADMAP.md` and reconciled `README.md` examples against actual module APIs.

### Validation

- Rust: `182` lib + `2` bin + `2` doc tests passing; `cargo clippy --all-targets --all-features -- -D warnings` & `cargo fmt -- --check` passing.
- **Key-Versioned Auto-Rotation (`abir_guard/__init__.py`):** `Ciphertext` now carries `key_id` and `key_version`, and `Vault` retains prior key versions across automatic/manual rotations while purging all versions on `remove_keypair()`/`revoke_key()`.
- **Decapsulation 200ms Watchdog & CLI Accuracy:** `MLKEM1024.decapsulate()` now enforces the 200ms `HANDSHAKE_TIMEOUT` watchdog; `tests/run_tests.py` asserts KEM shared-secret equality and propagates boolean failures; `abir-guard info` accurately reports the default `X25519 + HKDF-SHA256 + AES-256-GCM` cipher suite.
- Python: `188` tests (`187 passed, 1 skipped` with `pqcrypto 0.4.0` installed); `ruff check`, `ruff format --check`, and `mypy abir_guard/ --ignore-missing-imports` passing cleanly.
- Go: `13` tests passing under `go test -v -race ./...`.
- JavaScript: `node sdk/js/abir_guard_test.js` passing (`js_phase5_ok`).

---

## [3.3.0] - 2026-07-16

### Breaking Changes

- **`require_pq` default flipped to strict (Python + Rust):** `MLKEM1024()`, `HybridKem()`, and `PostQuantumTls()` now take `require_pq: bool = True` — no more `bool | None = None` overloading where `None` silently meant "default to strict." Code that previously called `MLKEM1024()` without arguments and relied on fallback will now raise `SecurityException` when `pqcrypto` is unavailable. Use `require_pq=False` to explicitly allow classical fallback, or `create_ml_kem()` to read the `ABIR_GUARD_REQUIRE_PQ` environment variable.
- **JS SDK `PQCAdapter` now requires a provider by default:** `new AbirGuard()` without a provider in `options.pqc` will throw. Pass `{ pqc: { requirePq: false } }` to allow simulated fallback, or inject a real ML-KEM/ML-DSA provider. This fixes a silent mislabeling of `crypto.randomBytes(32)` output as "ML-KEM-1024" — the previous behavior was a security fiction, not weakened crypto.

### Fixed

- **JS SDK fake ML-KEM keypair (HIGH):** `PQCAdapter.generateMlKemKeyPair()` previously returned `crypto.randomBytes(32)` labeled `'ML-KEM-1024(simulated)'` with no warning, no exception path, and no `require_pq` guardrail. Now throws in strict mode (default) when no provider is injected.

### Changed

- Bumped all version numbers to 3.3.0 (pyproject.toml, Cargo.toml, Cargo.lock, __init__.py, CITATION.cff, Go SDK).
- Fixed README "At a Glance" table to clarify per-SDK PQC support: Go SDK is AES-256-GCM only.
- Fixed README Rust minimum version from 1.70+ to 1.85+.

---

## [3.2.0] - 2026-05-12

### Security Fixes

- **JSON Injection in CRL Export (HIGH):** Fixed `src/revocation.rs` to use `serde_json` serialization instead of raw `format!()` string interpolation, preventing JSON injection when key IDs or details contain quote characters.
- **Shamir Secret Sharing for bytes > 250 (HIGH):** Fixed incomplete handling in `src/shamir.rs` by adding an explicit assertion that rejects secret bytes >= 251 (GF(251) field limit). The previous incomplete implementation silently dropped the second share for out-of-range bytes.
- **Non-CSPRNG in Spectre/Meltdown Delay (MEDIUM):** Replaced `rand::random()` with `getrandom` in `src/differential_privacy.rs:inject_random_delay()` for cryptographic-quality randomness. Removed unused `rand` crate from `Cargo.toml`.
- **Non-CSPRNG in Python Delay Injection (LOW):** Replaced `random.uniform()` with `os.urandom()` + `struct.unpack()` in `abir_guard/differential_privacy.py:inject_random_delay()`. Removed unused `random` import.
- **Post-Quantum Now Required by Default (MEDIUM):** `MLKEM1024()` now requires `pqcrypto` by default instead of silently falling back to classical X25519. A quantum-resistant vault should not silently downgrade. Set `require_pq=False` to explicitly allow classical fallback.
- **Eliminated Ambiguous `None`-Default API (MEDIUM):** `MLKEM1024`, `HybridKem`, and `PostQuantumTls` now take `require_pq: bool = True` — no more `bool | None = None` overloading where `None` silently meant "default to strict." Environment variable `ABIR_GUARD_REQUIRE_PQ` is now read only by the `create_ml_kem()` factory function, not by constructors. This eliminates an entire class of latent bugs where forwarded `None` values silently enabled strict mode.
- **Rust Minimum Version Corrected (LOW):** Updated `rust-version` from `1.70` to `1.85` in `Cargo.toml` — the transitive dependency `base64ct 1.8.3` (via `argon2` → `password-hash`) requires edition 2024, which needs Rust 1.85+.
- **Stale Version References:** Fixed version mismatches across `CITATION.cff` (2.0.0 → 3.2.0), `src/lib.rs` doc comment (v3.0.0), `src/mcp_gateway.rs` (hardcoded "1.0.0" → `env!("CARGO_PKG_VERSION")`), and README/CHANGELOG (3.3.0 → 3.2.0).
- **Missing Import Guards:** Added try/except import guard in `abir_guard/langchain.py` with helpful install instructions when `pydantic`/`langchain` are missing.
- **Tests Excluded from Git:** Removed `tests/` from `.gitignore` — the test directory was being excluded from version control.

### Added

- **Phase 7 documentation in README:** Added Phase 7 section documenting all EPIC 1-7 Rust modules: confidential computing (SGX/TrustZone/MPC/attestation-as-a-service), advanced secret sharing (VSS/proactive refresh/re-sharing), blockchain key anchoring, interoperability (JWK/DID), audit & compliance, performance primitives, and QKD simulation. These 146 Rust tests (83% of the suite) were previously undocumented in the README.
- **Phase 6 foundations implemented (Python):**
  - Added `abir_guard/federated_vault.py` with signed LWW-CRDT replication for federated vault sync and conflict resolution.
  - Added `abir_guard/qkd_network.py` with BB84-style QKD session simulation (QBER gate + transport key derivation).
  - Added `abir_guard/pq_tls.py` with hybrid ML-KEM + X25519 TLS bootstrap and TLS 1.3 context helpers.
  - Added `abir_guard/wasm_edge.py` with browser/Deno/Cloudflare WASM target specifications.
  - Added `abir_guard/native_enclave.py` with Apple Secure Enclave and Intel SGX native-path attestation metadata surfaces.
  - Added `abir_guard/did_identity.py` with DID document and verifiable credential primitives.
  - Added `abir_guard/hsm_cluster.py` with weighted routing, health checks, and region failover.
  - Added `PHASE6_GUIDE.md` with implementation and deployment guidance.
  - Added `tests/test_phase6.py` for Phase 6 module validation.

- **Phase 4 completion updates (Python):**
  - Added `abir_guard/performance_benchmark.py` with async benchmark runner (`Phase4Benchmark`) and target assertion helper (`BenchmarkResult`, `meets_target`).
  - Added YubiKey production-facing hardware helpers in `abir_guard/yubikey_integration.py`:
    - `get_fido2_info()` for CTAP2 capability/introspection
    - `list_piv_slots()` for standard PIV slot occupancy (9a/9c/9d/9e)
  - Added TPM backend routing in `abir_guard/tpm2_seal.py` with optional native TPM2-TSS binding detection and `get_backend_mode()` (`native-tss|cli|software`).
  - Added tests in `tests/test_phase4_performance.py` and extended `tests/test_phase2_hardware.py` for new Phase 4 hardware/benchmark paths.

- **Phase 5 foundations implemented (Python):**
  - Added `abir_guard/model_weight_encryption.py` with envelope-encrypted model artifact bundles and secure fine-tuning artifact pipeline helpers.
  - Added `abir_guard/prompt_injection_shield.py` with prompt risk analysis, HMAC prompt signatures, and encrypted quarantine/restore flow.
  - Added `abir_guard/compliance.py` with GDPR/CCPA/HIPAA primitives: retention windows, right-to-erasure, and audit exports (JSON/CSV).
  - Added `abir_guard/multi_agent_key_sharing.py` with threshold sharing and quorum-based key recovery for agent swarms.
  - Added `abir_guard/secure_enclave_llm.py` with Intel TDX / AMD SEV-SNP style attestation evidence model and attested inference gate.
  - Added `abir_guard/zk_compliance.py` with commitment-based zero-knowledge-style compliance proof generation and verification.
  - Added `abir_guard/ai_red_team.py` with automated AI attack scenario simulation and pass-rate scoring.
- **Phase 5 JavaScript SDK expansion:**
  - Reworked `sdk/js/abir_guard.js` to add WebCrypto AES-GCM path, ML-KEM/ML-DSA provider adapters (with deterministic simulated fallback), and browser extension messaging bridge.
  - Added `sdk/js/abir_guard_test.js` smoke tests for Phase 5 JS APIs.
- Added `tests/test_phase5.py` with Phase 5 unit coverage across all new Python modules.

### Changed

- Extended lazy exports in `abir_guard/__init__.py` to include all Phase 5 classes and helpers.
- Extended lazy exports in `abir_guard/__init__.py` to include `Phase4Benchmark` and `BenchmarkResult`.
- Extended lazy exports in `abir_guard/__init__.py` to include all Phase 6 classes and helpers.
- Hardened `abir_guard/ml_kem.py` with strict post-quantum runtime enforcement:
  - Added `require_pq` constructor option for `MLKEM1024`.
  - Added environment gate `ABIR_GUARD_REQUIRE_PQ=true` to fail fast when `pqcrypto/liboqs` is unavailable.
  - Kept fallback warning behavior configurable via `warn_on_fallback` for local/dev workflows.
- Updated `abir_guard/pq_tls.py` to accept and forward strict PQ requirement (`PostQuantumTls(require_pq=...)`).

### Validation

- `cargo clippy --all-targets --all-features -- -D warnings`: passing.
- `cargo test --all-targets`: passing (`176/176` lib + `2/2` bin tests).
- `python3 tests/run_tests.py`: passing (`5/5` suites).
- `pytest tests/test_abir_guard.py tests/test_phase2_hardware.py tests/test_phase3.py tests/test_phase5.py -v`: passing (`71/71` tests).
- `cd sdk/go && go test -v ./...`: passing.
- `node sdk/js/abir_guard_test.js`: passing (`js_phase5_ok`).
- `pytest tests/test_pentest.py tests/test_abir_guard.py tests/test_phase2_hardware.py tests/test_phase3.py tests/test_phase4_performance.py tests/test_phase5.py tests/test_phase6.py -q`: passing (`167` tests before pqcrypto install, `166 passed + 1 skipped` after pqcrypto install).
- `pytest tests/test_phase6.py -q`: passing (`8` tests).
- Added strict-PQ behavior tests in `tests/test_abir_guard.py` covering constructor and env-gated enforcement paths.

### Benchmarks

- Phase 4 vault async benchmark: `12,000` roundtrips in `0.174s` (`68,961 ops/s`), exceeding the `10,000 ops/s` roadmap target.

- Prompt shield throughput: `347,999 ops/s` over 20,000 prompt analyses.
- Model weight envelope roundtrip (1 MiB payload, mock KMS): `4.77 ms`.
- AI red-team run: score `1.00`, runtime `0.029 ms`.

- **EPIC 1.1 (Confidential Computing - SGX 2.0)**: Completed foundational SGX module set in Rust.
  - Added `src/confidential_computing/sgx/mod.rs` with enclave lifecycle, quote model, PCR policy model, sealing and signing APIs.
  - Added `src/confidential_computing/sgx/enclave_interface.rs` with SGX FFI abstraction stubs and safety-documented interfaces.
  - Added `src/confidential_computing/sgx/attestation.rs` with DCAP/IAS attestation flow abstractions.
  - Added `src/confidential_computing/sgx/sealed_storage.rs` for sealed blob management and policy-bound retrieval.
  - Added `src/confidential_computing/sgx/quote_verifier.rs` for quote validation policy and verification result modeling.

- **EPIC 1.2 (Confidential Computing - ARM TrustZone)**: Advanced TrustZone implementation with command transport and attestation verification.
  - Added `src/confidential_computing/trustzone/mod.rs` with `TrustZoneEnclave`, session config, attestation, sealing, and unsealing interfaces.
  - Added `src/confidential_computing/trustzone/interface.rs` with OP-TEE style command IDs, request/response marshalling, and command dispatch.
  - Added `src/confidential_computing/trustzone/attestation.rs` with attestation policy and verifier for simulated TrustZone reports.
  - Added cross-TEE contract tests (SGX + TrustZone) to validate shared attestation/sealing behavior.
  - Extended `src/confidential_computing/mod.rs` exports to include TrustZone types.

- **EPIC 1.3 (Confidential Computing - Multi-Party Computation)**: Started MPC coordination primitives.
  - Added `src/confidential_computing/mpc/mod.rs` with policy validation, participant registration, share submission, round progression, and deterministic digest finalization.
  - Added MPC error model for invalid policy, duplicate participants/shares, unknown parties, and insufficient shares.
  - Added commit/reveal protocol messages with round checks and anti-replay nonce tracking.
  - Added aggregate message validation to detect digest mismatch before round closure.
  - Extended `src/confidential_computing/mod.rs` exports to include MPC policy/session types.

- **EPIC 1.4 (Confidential Computing - Attestation-as-a-Service)**: Started unified attestation verification facade.
  - Added `src/confidential_computing/attestation_service/mod.rs` with normalized result model for SGX and TrustZone evidence.
  - Added service-level error model for provider-specific verification failures and unsupported evidence types.
  - Added conversion pipeline from SGX quote verification and TrustZone report verification to one unified verdict shape.
  - Added policy-driven routing controls: allowed TEE providers, per-provider freshness SLAs, and minimum trust-level enforcement.
  - Added batch verification APIs for both generic reports and SGX quote collections.
  - Extended `src/confidential_computing/mod.rs` exports to include attestation service types.

- **EPIC 2 (Advanced Secret Sharing)**: VSS commitments, proactive share refresh, participant re-sharing with verifiable `RefreshProof` transcripts, and HMAC-SHA-256 participant MAC binding (`AuthenticatedShare`, `authenticate_share`, `verify_authenticated_share`) — tamper-evident participant identity checks on every re-sharing submission.
- **EPIC 3 (Blockchain Integration)**: Three-layer `blockchain` module — `key_anchor` (SHA-256 on-chain key commitments, owner-gated revocation, `AnchorRegistry`), `dpki` (decentralized PKI facade with validity windows and live anchor checks, `DecentralizedPki`), and `smart_contract` (`SmartContractAnchor` trait + `SimulatedContractAnchor` in-process back-end with simulated block height).
- **EPIC 5 (Interoperability Standards)**: `interop` module with two sub-systems — `jwk` (JWK-like PQC key serialisation: `PqcJwk::from_public`, `from_keypair`, `decode_public_key`, `decode_private_key`, `to_json`/`from_json` for ML-DSA-65 and ML-KEM-1024) and `did` (W3C DID Core facade: `DidDocument` with `add_verification_method`, `get_method`, `remove_method`, relationship tracking for `authentication`/`assertionMethod`/`keyAgreement`, and JSON serialisation).
- **EPIC 6 (Audit & Compliance)**: `audit` module with two sub-systems — `audit_log` (append-only SHA-256 chained `AuditLog` with tamper-evident verification via `verify_chain`) and `compliance` (`ComplianceReport::evaluate` policy checks for auth-failure streaks, revocation criticality, and revoke/rotation ratio constraints).
- **EPIC 7 (Quantum Key Distribution)**: `qkd` module with BB84-inspired simulation — pluggable `EntropySource`, deterministic `XorShift64` source, configurable `QuantumChannel` noise model, and `Bb84Simulator` session reports (`QkdSessionReport`) with QBER estimation and acceptance thresholds.
- **EPIC 4 (Performance Optimization)**: `performance` module with two sub-systems — `key_cache` (bounded LRU-style `DerivedKeyCache` that amortizes Argon2id cost across repeated passphrase+salt requests, with eviction, invalidation, and `CacheStats`) and `batch_ops` (batch ML-DSA sign/verify via `batch_sign`/`batch_verify` returning aggregate `BatchSignResult`/`BatchVerifyResult` without aborting on partial failure).
  - Added `src/advanced_secret_sharing.rs` with verifiable share commitments and share verification helpers.
  - Added `ProactiveRefresher` epoch-based share refresh model for proactive rotation workflows.
  - Added participant-aware proactive re-sharing plan for join/leave redistribution with threshold validation.
  - Added refresh transcript proof generation and plan verification (`verify_reshare_plan`) to detect resharing tamper.
  - Added re-sharing tests for participant join, participant leave, and invalid threshold rejection paths.
  - Added tamper-detection test for resharing proof verification.
  - Extended `src/lib.rs` exports to include advanced secret sharing APIs.

### Changed

- Added Cargo feature declaration for `sgx-simulator` in `Cargo.toml` to support strict linting with feature-gated SGX paths.
- Extended SGX API surface with `Enclave::attestation_config()` accessor and corresponding unit coverage.
- Hardened SGX-dependent Rust tests to gracefully handle non-SGX/non-simulator environments in release profile runs.
- Aligned Python runtime version constant in `abir_guard/__init__.py` to `3.2.0`.

### Validation

- `cargo clippy --all-targets --all-features -- -D warnings`: passing.
- `cargo test --all-targets`: passing (176/176 lib + 2/2 bin tests).
- `cargo test --lib --release`: passing (176/176 tests).
- `python3 tests/run_tests.py`: passing (5/5 suites).
- `pytest tests/test_abir_guard.py tests/test_phase2_hardware.py tests/test_phase3.py -v`: passing (64/64 tests).
- `cd sdk/go && go test -v ./...`: passing.

### Benchmarks

- `cargo bench --no-run` and `cargo bench -- --nocapture`: benchmark stage compiles/executes successfully (no dedicated Rust benchmark functions currently defined).
- Python end-to-end vault micro-benchmark: `2000` generate+encrypt+decrypt cycles in `0.15s` on the current environment.

## [3.1.2] - 2026-05-11

### Security Fixes 🔐

- **Argon2id KDF API Correctness**: Fixed parameter order in `Argon2id` initialization (Python)
  - Parameters now correctly ordered: `salt`, `length`, `iterations`, `lanes`, `memory_cost`
  - Ensures OWASP-compliant key derivation with proper entropy mixing
  - Affected module: `abir_guard/crypto_store.py`

- **YubiKey RSA Padding**: Fixed undefined `pkcs1v15` module reference in YubiKey integration
  - Replaced with correct `padding.PSS()` from cryptography library
  - Ensures RSA-PSS signature verification works correctly with YubiKey hardware
  - Affected module: `abir_guard/yubikey_integration.py`

### Type Safety Improvements 🎯

- **Comprehensive Type Annotations**: Added full type hints across critical security modules
  - `abir_guard/revocation.py`: `Optional[bytes]`, `Dict[str, object]`, `List[Dict[str, object]]`
  - `abir_guard/rotation.py`: Return type hints (`-> None`), `Optional[float]`, `Optional[int]`
  - All core security modules now pass `mypy --strict` type checking
  - Improves IDE autocomplete and catches potential bugs at development time

### Code Quality 📐

- **Rust Formatting**: Applied `cargo fmt` across all 12 Rust modules
  - Consistent code style across `src/` directory
  - Import reorganization for readability
  - Affected modules: `lib.rs`, `main.rs`, `shamir.rs`, `persistent_vault.rs`, `quantum_kernel.rs`, `mcp_gateway.rs`, `ml_dsa.rs`, `kdf.rs`, `revocation.rs`, `entropy_inject.rs`, `differential_privacy.rs`, `zero_copy.rs`
  - **No logic changes** — formatting only

- **YubiKey Module Detection**: Improved robustness of hardware module detection
  - Now uses `importlib.util.find_spec()` for safe module availability checking
  - Graceful fallback to software crypto when hardware unavailable
  - Better error messages for missing dependencies (`fido2`, `ykman`)

### Build & Configuration ⚙️

- **Modern Python Packaging** (PEP 621):
  - Changed license format from `{text = "MIT"}` to SPDX `"MIT"`
  - Removed `setuptools-scm` from build requirements (version explicitly set in `pyproject.toml`)
  - Removed deprecated `License :: OSI Approved :: MIT License` classifier
  - Improved build reproducibility

- **Mypy Configuration**: Added `ignore_missing_imports = true` for cleaner type checking output
  - Reduces noise from untyped third-party dependencies
  - Focuses type checking on codebase quality

### Testing 🧪

- **Test Runner Fix**: Corrected JavaScript SDK path in test runner
  - Fixed path from `../src/abir_guard.js` → `../sdk/js/abir_guard.js`
  - Ensures `test_js_sdk()` properly validates JavaScript module presence
  - Test suite: **96/96 tests passing** (32 Rust + 64 Python + Go)

### Type Casting Improvements

- **GCM Encryption/Decryption**: Added explicit type casts for `AESGCM.encrypt()` and `AESGCM.decrypt()`
  - Satisfies mypy type checker while maintaining runtime safety
  - Affected module: `abir_guard/crypto_store.py`

- **YubiKey Signing**: Added explicit type cast for `piv.sign_data()` return value
  - Ensures type safety in YubiKey integration layer
  - Affected module: `abir_guard/yubikey_integration.py`

### Commits

```
0b4ce04 fix(security): correct Argon2id KDF API and YubiKey RSA padding
5ce2d16 refactor(type-safety): add comprehensive type annotations to key rotation and revocation modules
b0ee8d5 style: apply rustfmt formatting and reorganize imports across all Rust modules
1a3f8df build(config): fix pyproject.toml packaging metadata and mypy configuration
42217a0 test(fix): correct JavaScript SDK path in test runner
```

### Validation ✅

- **Rust Tests**: 32/32 passing (no warnings with `cargo clippy -D warnings`)
- **Python Tests**: 64/64 passing (mypy strict mode on core modules)
- **Go Tests**: All SDK tests passing
- **Build**: Clean build with zero warnings
- **Type Checking**: All critical security modules mypy-compliant

---

## [3.1.1] - 2026-04-15

### Added

- **ML-DSA-65 Quantum Signature Support**: Post-quantum digital signatures per NIST FIPS 204
- **Persistent Encrypted Vault**: AES-256-GCM encrypted key storage with Argon2id KDF
- **Key Lifecycle Management**: Automatic rotation (time/usage-based) and revocation with CRL
- **Shamir Secret Sharing**: Threshold cryptography (t-of-n) over GF(251)
- **Hardware Security Integration**: YubiKey PIV/FIDO2, TPM 2.0 sealing, SGX/TrustZone abstraction
- **Differential Privacy**: Laplace noise injection to defeat Spectre/Meltdown timing attacks
- **MCP Server**: JSON-RPC 2.0 gateway for remote vault access
- **Framework Integration**: LangChain, CrewAI, and custom agent support
- **Remote Attestation**: Binary integrity verification and challenge-response protocol
- **FIPS 140-3 Mode**: Approved algorithm fallbacks for compliance

### Testing

- **Test Suite**: 109+ comprehensive unit tests across Python, Rust, Go, JavaScript
  - 65+ Python tests covering crypto, HSM, revocation, rotation, differential privacy
  - 32+ Rust tests for Shamir, ML-DSA, ML-KEM, KDF, MCP gateway
  - 12+ Go SDK tests for cross-language validation

---

## [3.0.0] - 2026-03-01

### Initial Release

- **Quantum-Resistant Encryption**: ML-KEM-1024 (NIST FIPS 203) key encapsulation
- **Hybrid Cryptography**: ML-KEM + X25519 + AES-256-GCM for forward compatibility
- **Cross-Platform Support**: Python, Rust, Go, JavaScript/TypeScript SDKs
- **Zero-Copy Vault**: Memory-safe key operations with zeroization
- **Encrypted Persistence**: Disk-backed secure key storage
- **CLI Tool**: Full-featured command-line interface for vault operations

---

## Version Compatibility

| Version | Python | Rust | Go | Node.js | Status |
|---------|--------|------|-----|---------|--------|
| 3.4.0 | 3.10+ | 1.85+ | 1.21+ | 18+ | ✅ Current |
| 3.3.0 | 3.10+ | 1.85+ | 1.21+ | 18+ | ✅ Stable |
| 3.2.0 | 3.10+ | 1.85+ | 1.21+ | 18+ | ✅ Stable |
| 3.1.2 | 3.10+ | 1.70+ | 1.21+ | 18+ | ✅ Stable |
| 3.1.1 | 3.10+ | 1.70+ | 1.21+ | 18+ | ✅ Stable |
| 3.0.0 | 3.10+ | 1.70+ | 1.21+ | 18+ | ⏳ Legacy |

---

## Support & Security

- **Security Reports**: Please report vulnerabilities to [SECURITY.md](SECURITY.md)
- **Issues**: GitHub Issues for bugs and feature requests
- **Discussions**: GitHub Discussions for Q&A and ideas
- **Documentation**: [README.md](README.md) and inline code comments

---

## License

Abir-Guard is released under the [MIT License](LICENSE).

---

**Last Updated**: May 12, 2026  
**Maintained By**: [Abir Maheshwari](https://github.com/Abiress)
