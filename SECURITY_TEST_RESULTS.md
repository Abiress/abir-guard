# Security Test Results Summary

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Classification:** Internal Automated & Adversarial Security Test Evidence  
**Execution Timestamp (UTC):** 2026-12-13T22:09:52Z–22:10:33Z  
**Sanitized Log Directory:** [SECURITY_TEST_LOGS/](SECURITY_TEST_LOGS/)

| Suite | Exact Command | Exit Code | Executed | Passed | Failed | Skipped | Notes |
|---|---|---|---|---|---|---|---|
| Python Unit + KAT + Adversarial | `.venv/bin/pytest tests/ -v` | `0` | 207 | 206 | 0 | 1 | `test_fips_blocks_x25519_fallback` skips when `pqcrypto` is present |
| Rust Release Library Tests | `cargo test --lib --release` | `0` | 201 | 201 | 0 | 0 | Includes FIPS 203/204/205, hashing, Space (persisted Merkle-OTS), Energy, hybrid KAT |
| Rust Clippy & Format | `cargo fmt -- --check && cargo clippy -- -D warnings` | `0` | — | — | 0 | 0 | Zero warnings |
| Rust Dependency Audit | `cargo audit --no-fetch` | `0` | 136 crates | 136 | 0 | 0 | `RustSec/advisory-db` (1630 advisories) |
| Python Dependency Audit | `.venv/bin/pip-audit --skip-editable` | `0` | all env pkgs | all | 0 | 0 | Zero known CVEs after upgrading `cryptography` |
| Python SAST | `.venv/bin/bandit -r abir_guard/ -ll` | `0` | 41 files | — | 0 | 0 | 0 High, 0 Medium (5 justified `# nosec` annotations) |
| Go SDK PQC, Race & Fuzz | `go test -v -race ./...` + `go test -fuzz=FuzzDecryptDoesNotPanic -fuzztime=3s` | `0` | 18 unit + 629,437 fuzz | 19 passes + all | 0 | 0 | `crypto/mlkem` (768/1024), Hybrid KEM, cross-SDK KAT verified + 0 panics |
| JS SDK + Interop Vector | `node sdk/js/abir_guard_test.js` | `0` | 1 script | 1 | 0 | 0 | Outputs `js_phase5_ok` |
| Python Static Types & Lint | `ruff check`, `ruff format --check`, `mypy --no-site-packages` | `0` | 41–45 files | all | 0 | 0 | Strict `--ignore-missing-imports --no-site-packages` |
