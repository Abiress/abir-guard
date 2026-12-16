# Abir Guard v4.4 Internal Security Validation & Assurance Assessment Report

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India  
**Project Lead:** Abir Maheshwari (`india@aqdi.world`)  
**Repository:** https://github.com/Abiress/abir-guard  
**Baseline Code Version:** `4.3.2` (pre-v4.4 validation baseline commit `098379eab19e2da30cf3af1be3e0cd79591e32ca` + local validation hardening)  
**Assessment Classification:**  
- **Type A (Automated Security Testing):** **Executed & Passed**  
- **Type B (Internal Adversarial Security Code & Runtime Assessment):** **Executed & Remediated**  
- **Type C (Independent External Penetration Test):** **NOT YET PERFORMED (Pending External Assessor)**  
**Type D (Formal Certification — NIST CMVP FIPS 140-3 / NSA CNSA 2.0 / STQC):** **NOT PERFORMED (Uncertified)**

---

## 1. Executive Honest Disclosure

Per Section 5 and Section 7 of the **Abir Guard v4.4 Independent Security Validation & Assurance Programme**:
- All tests, fixes, fuzzing, KAT checks, and evidence signatures in this package were conducted internally within the authorized local Abir Guard workspace and CI environment.
- **No external third-party auditor or accredited testing laboratory has audited or signed off on Abir Guard.**
- Consequently, **Abir Guard v4.4 CANNOT be declared independently validated or certified** until an independent external assessor reviews this evidence package, executes independent testing, and publishes external findings.

---

## 2. Workstreams Executed (A–F)

| Workstream | Scope | Result | Evidence Deliverable |
|---|---|---|---|
| **A. Cryptographic Core** | ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA, X25519+ML-KEM transcript HKDF-SHA384, AES-256-GCM / GCM-SIV, RNG, key rotation, revocation, zeroization | **Passed after remediation** (`HybridKem` `ml_pk` transcript binding, FIPS 203 Sec 7.2 modulus `< 3329` check, `AESGCMSIV` 12B nonce, rotation policy preservation) | [CRYPTOGRAPHIC_IMPLEMENTATION_REVIEW.md](CRYPTOGRAPHIC_IMPLEMENTATION_REVIEW.md) |
| **B. Cryptographic Correctness** | NIST KAT vectors, cross-SDK interoperability (Python/Rust/Go/JS), malformed EK/CT/signature rejection, downgrade prevention | **Passed** (`tests/test_v44_validation.py`, `tests/vectors/crypto_vectors.json`) | [KAT_RESULTS.md](KAT_RESULTS.md), [CROSS_SDK_INTEROP_REPORT.md](CROSS_SDK_INTEROP_REPORT.md) |
| **C. Vault Security** | Argon2id KDF, salt persistence, `0o600` atomic storage, symlink rejection, concurrent access locks, backup/rotation versioning | **Passed after remediation** (`/etc/machine-id` KDF removed, `0o600` atomic writes across HSM/Vault/CLI/Rust) | [VULNERABILITY_REGISTER.md](VULNERABILITY_REGISTER.md) |
| **D. AI / MCP Gateway Security** | HTTP/ASGI/WSGI auth, pre-auth per-IP + per-key rate limits, non-ASCII Bearer safety, schema depth caps, Unicode/homoglyph/combining-mark screening, wildcard cross-server deny, SecretBroker, STDIO allowlist/env stripping | **Passed after remediation** (`tests/test_vuln_fixes.py`, `tests/test_v44_validation.py`) | [PENETRATION_TESTING_REPORT.md](PENETRATION_TESTING_REPORT.md) |
| **E. API & Infrastructure** | Header smuggling (`X-Forwarded-For`, `Transfer-Encoding`), Vault Transit SSRF redirect block, TLS `Dockerfile` hardening | **Passed locally; Docker daemon stopped locally** (`Dockerfile` updated for `.[pqcrypto]`, `ABIR_GUARD_REQUIRE_PQ=1`, TLS wiring; remote CI run checks container build) | [RELEASE_READINESS_ASSESSMENT.md](RELEASE_READINESS_ASSESSMENT.md) |
| **F. Software Supply Chain** | CycloneDX SBOM, CBOM, `cargo audit`, `pip-audit`, `npm audit`, pinned deps, signed evidence manifest | **Passed locally** (`0` CVEs across Python/Rust/JS; Docker/repro-wheel checked in CI where build tools & Docker daemon exist) | [EVIDENCE_MANIFEST.json](EVIDENCE_MANIFEST.json), [SECURITY_TEST_LOGS/](../../SECURITY_TEST_LOGS/) |

---

## 3. Environment & Toolchain Recorded

- **Host OS:** Linux x86_64 (`fips_enabled` unavailable; unvalidated host OpenSSL `3.5.5 27 Jan 2026`)
- **Python:** `3.14.4`, `cryptography 51.0.1`, `argon2-cffi`, `pqcrypto 1.0.0` (CI runs both `with-pqc` and `no-pqc` `--classical-fallback-tests`)
- **Rust:** `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0`, `clippy`, `cargo-audit`
- **Go:** `go1.26.8 linux/amd64`
- **Node.js / npm:** `v24.22.2` / `npm 11.19.1`

---

## 4. Test Execution Totals (Type A + Type B Verified Locally)

- **Python (`pytest tests/ -v`):** **297 passed, 1 skipped** (`298` collected; `test_fips_blocks_x25519_fallback` skips locally with `pqcrypto` installed and executes `PASSED` in CI `no-pqc` leg after `pip uninstall -y pqcrypto`; includes F1 fail-closed `Vault`, F2 per-IP socket cap, F3 ACVP `dkCheck`, OWASP API checks, Deployment Console UI, and Batch B addon regressions; `297 passed, 1 skipped` also verified under `--classical-fallback-tests`)
- **NIST ACVP Self-Test Vectors (`scripts/test_mlkem_acvp.py`):** Locked (`scripts/acvp_vectors.lock`): ML-KEM **240/240** (`Python` `30` decap + `30` ekCheck + `30` dkCheck Sec 7.3; `JS` `@noble/post-quantum` `75` keyGen + `75` encapsulation + `30` decapsulation), JS ML-DSA (`75` keyGen, `45` det sigGen, `45` sigVer), Python ML-DSA empty-ctx sigVer (`4/4`), JS SLH-DSA (`120` keyGen, `168` sigVer); `pqcrypto 0.4.0` SPHINCS+ R3.1 skipped for FIPS 205; `0` ACVP vectors run for `AES-GCM`/`HKDF`. Self-run test vectors only — **NOT a CAVP or CMVP certificate** ([acvp_mlkem_kat.log](../../SECURITY_TEST_LOGS/acvp_mlkem_kat.log), [ACVP_COVERAGE.md](../ACVP_COVERAGE.md)).
- **OWASP `curl` Checks & Local Loopback TLS Load Test (`home-made Python runner, same host as server, k6 not used`):** Verified cross-tenant BOLA `403`/`404`, `alg:none`/expired JWT `401`, `429` burst rate-limiting, HSTS/CSP headers, sanitized `400`, and 50-VU concurrency (`p95 = 77.36 ms`, `765.5 rps`, `0.0%` errors) in [docs/API_PRELAUNCH_TEST_SUMMARY.md](../API_PRELAUNCH_TEST_SUMMARY.md); production results on remote networks will differ.
- **Python Static & Audits (`ruff`, `mypy`, `bandit -ll`, `pip-audit`):** Exit `0` (**0** errors, **0** High/Medium Bandit issues, **0** CVEs)
- **Rust (`cargo test --release` lib+bin+doc + `clippy --all-targets` + `cargo audit`):** **224 passed, 0 failed** (`220 lib + 2 bin + 2 doc`), **0** warnings, **0** RustSec advisories across 136 crates
- **Go (`go test -count=1 -v -race ./...` + fuzz):** **24 passed** race-free + **475,400 fuzz execs / 0 panics**
- **JavaScript (`npm test && npm audit`):** `js_phase5_ok`, **0** vulnerabilities
