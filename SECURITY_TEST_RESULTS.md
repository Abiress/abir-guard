# Security Test Results Summary

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Classification:** Internal Automated & Adversarial Security Test Evidence (`v4.4` Validation Programme)  
**Execution Date (UTC):** 2026-12-14  
**Sanitized Log Directory:** [SECURITY_TEST_LOGS/](SECURITY_TEST_LOGS/)  
**Assurance Deliverables:** [docs/v4.4/](docs/v4.4/INDEPENDENT_SECURITY_ASSESSMENT_REPORT.md)

| Suite | Exact Command | Exit Code | Executed | Passed | Failed | Skipped | Notes |
|---|---|---|---|---|---|---|---|
| Python Unit + KAT + Adversarial | `.venv/bin/pytest tests/ -v` | `0` | 254 | 253 | 0 | 1 | `test_fips_blocks_x25519_fallback` skips locally with `pqcrypto`; enforced `PASSED` in CI `no-pqc` leg (includes `test_vuln_fixes.py`, `test_v44_validation.py`, `test_prelaunch_api.py`) |
| Rust Release Full Suite | `cargo test --release` | `0` | 211 | 211 | 0 | 0 | `207 lib + 2 bin + 2 doc` — includes FIPS 203/204/205, binary `shamir` (2k random 32B keys), TESLA slot-0 check, Space, Energy, ML-DSA-87 KAT |
| Rust Clippy & Format | `cargo fmt -- --check && cargo clippy -- -D warnings` | `0` | — | — | 0 | 0 | Zero warnings |
| Rust Dependency Audit | `cargo audit --no-fetch` | `0` | 136 crates | 136 | 0 | 0 | `RustSec/advisory-db` (0 vulnerabilities) |
| Python Dependency Audit | `.venv/bin/pip-audit --skip-editable` | `0` | all env pkgs | all | 0 | 0 | Zero known CVEs |
| Python SAST | `.venv/bin/bandit -r abir_guard/ -ll` | `0` | `abir_guard/` | — | 0 | 0 | 0 High, 0 Medium |
| Go SDK PQC, Race & Fuzz | `go test -count=1 -v -race ./...` + `go test -fuzz=FuzzDecryptDoesNotPanic -fuzztime=3s` | `0` | 24 unit + 529,495 fuzz | 25 passes + all | 0 | 0 | Includes `ShamirSplit`/`Reconstruct`, `NewPQCVault`, `crypto/mlkem`, `circl` ML-DSA, cross-SDK KAT + 0 panics |
| JS SDK PQC + Interop + Audit | `cd sdk/js && npm test && npm audit --audit-level=high` | `0` | 1 suite + npm audit | all | 0 | 0 | `@noble/post-quantum` FIPS 203/204/205, fail-closed `PQCAdapter`, binary `GF(251)` Shamir, + 4-SDK KATs (`0` CVEs) |
| Python Static Types & Lint | `ruff check`, `ruff format --check`, `mypy --no-site-packages` | `0` | full Python tree | all | 0 | 0 | Strict `--ignore-missing-imports --no-site-packages` |
| Supply-Chain SBOM, CBOM & Manifest | CycloneDX SBOM + CBOM CLI + `PqcSigner("ML-DSA-87")` manifest | `0` | 3 artifacts | 3 | 0 | 0 | Published in [sbom-python.json](SECURITY_TEST_LOGS/sbom-python.json), [cbom-repo.json](SECURITY_TEST_LOGS/cbom-repo.json), [EVIDENCE_MANIFEST.json](docs/v4.4/EVIDENCE_MANIFEST.json) |
| API Pre-Launch (ACVP + OWASP curl + 50-VU TLS Load) | `scripts/test_mlkem_acvp.py`, `curl` Part 1, 50-VU TLS `POST /v1/vault/protect` | `0` | 210 KATs + 5 OWASP + 3 load stages | all | 0 | 0 | [acvp_mlkem_kat.log](SECURITY_TEST_LOGS/acvp_mlkem_kat.log), [owasp_api_curl.log](SECURITY_TEST_LOGS/owasp_api_curl.log), [load_test_50vu.log](SECURITY_TEST_LOGS/load_test_50vu.log), [docs/API_PRELAUNCH_TEST_SUMMARY.md](docs/API_PRELAUNCH_TEST_SUMMARY.md) |

> **Local Environment Constraints:** `docker build` and `python -m build` were not executed locally because the local Docker daemon socket is offline and the local `.venv` omits `setuptools`/`build`; both run in GitHub Actions CI.
