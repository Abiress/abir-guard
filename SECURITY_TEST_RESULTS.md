# Security Test Results Summary

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Classification:** Internal Automated & Adversarial Security Test Evidence  
**Execution Timestamp (UTC):** 2026-12-14T02:05:17Z  
**Sanitized Log Directory:** [SECURITY_TEST_LOGS/](SECURITY_TEST_LOGS/)

| Suite | Exact Command | Exit Code | Executed | Passed | Failed | Skipped | Notes |
|---|---|---|---|---|---|---|---|
| Python Unit + KAT + Adversarial | `.venv/bin/pytest tests/ -v` | `0` | 239 | 238 | 0 | 1 | `test_fips_blocks_x25519_fallback` skips locally with `pqcrypto`; enforced `PASSED` in CI `no-pqc` leg (includes `test_v431_asgi.py` & `test_redteam_v432.py`) |
| Rust Release Library Tests | `cargo test --lib --release` | `0` | 203 | 203 | 0 | 0 | Includes FIPS 203/204/205, binary `shamir` (2k random 32B keys), Space (persisted Merkle-OTS), Energy, hybrid + ML-DSA-87 KAT |
| Rust Clippy & Format | `cargo fmt -- --check && cargo clippy -- -D warnings` | `0` | — | — | 0 | 0 | Zero warnings |
| Rust Dependency Audit | `cargo audit --no-fetch` | `0` | 136 crates | 136 | 0 | 0 | `RustSec/advisory-db` (1630 advisories) |
| Python Dependency Audit | `.venv/bin/pip-audit --skip-editable` | `0` | all env pkgs | all | 0 | 0 | Zero known CVEs after upgrading `cryptography` |
| Python SAST | `.venv/bin/bandit -r abir_guard/ -ll` | `0` | 48 files | — | 0 | 0 | 0 High, 0 Medium |
| Go SDK PQC, Race & Fuzz | `go test -v -race ./...` + `go test -fuzz=FuzzDecryptDoesNotPanic -fuzztime=3s` | `0` | 22 unit + 323,999 fuzz | 23 passes + all | 0 | 0 | Includes `ShamirSplit`/`Reconstruct`, `NewPQCVault`, `crypto/mlkem`, `circl` ML-DSA, cross-SDK KAT + 0 panics |
| JS SDK PQC + Interop + Audit | `cd sdk/js && npm test && npm audit --audit-level=high` | `0` | 1 suite + npm audit | all | 0 | 0 | `@noble/post-quantum` FIPS 203/204/205 (`SLH-DSA`), binary `GF(251)` Shamir, + 4-SDK KATs (`0` CVEs) |
| Python Static Types & Lint | `ruff check`, `ruff format --check`, `mypy --no-site-packages` | `0` | 48–60 files | all | 0 | 0 | Strict `--ignore-missing-imports --no-site-packages` |
