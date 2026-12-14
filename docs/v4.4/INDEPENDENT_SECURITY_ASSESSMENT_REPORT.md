# Abir Guard v4.4 Security Validation & Assurance Assessment Report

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
- **Python:** `3.14.4`, `cryptography 51.0.1`, `argon2-cffi`, `pqcrypto 0.4.0`
- **Rust:** `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0`, `clippy 0.1.95`, `cargo-audit 0.22.1`
- **Go:** `go1.26.8 linux/amd64`
- **Node.js / npm:** `v24.22.2` / `npm 11.19.1`

---

## 4. Test Execution Totals (Type A + Type B Verified Locally)

- **Python (`pytest tests/ -v`):** **253 passed, 1 skipped** (`254` collected; `test_fips_blocks_x25519_fallback` skips locally with `pqcrypto` installed and executes `PASSED` in CI `no-pqc` leg; includes `test_prelaunch_api.py` OWASP API Top 10 & 1-bit ML-KEM tamper suite)
- **NIST ACVP ML-KEM KATs (`scripts/test_mlkem_acvp.py`):** **30/30** Python decapsulation, **30/30** Python `encapsulationKeyCheck`, **75/75** JS `keyGen`, **75/75** JS `encapsulation`, **30/30** JS `decapsulation` (`SECURITY_TEST_LOGS/acvp_mlkem_kat.log`)
- **Live HTTPS Staging OWASP `curl` & 50-VU Concurrency:** Verified cross-tenant BOLA `403`, `alg:none`/expired JWT `401`, `429` burst rate-limiting, HSTS/CSP headers, sanitized `400`, and `50 VUs` (`p95 = 77.36 ms`, `765.5 rps`, `0.0%` errors) in [docs/API_PRELAUNCH_TEST_SUMMARY.md](../API_PRELAUNCH_TEST_SUMMARY.md)
- **Python Static & Audits (`ruff`, `mypy`, `bandit -ll`, `pip-audit`):** Exit `0` (**0** errors, **0** High/Medium Bandit issues, **0** CVEs)
- **Rust (`cargo test --release` lib+bin+doc + `clippy` + `cargo audit`):** **211 passed, 0 failed** (`207 lib + 2 bin + 2 doc`), **0** warnings, **0** RustSec advisories across 136 crates
- **Go (`go test -count=1 -v -race ./...` + fuzz):** **24 passed** race-free + **529,495 fuzz execs / 0 panics**
- **JavaScript (`npm test && npm audit`):** `js_phase5_ok`, **0** vulnerabilities
