# Security Test Results Summary

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Classification:** Internal Automated & Adversarial Security Test Evidence  
**Execution Timestamp (UTC):** 2026-12-14T00:31:54Z  
**Sanitized Log Directory:** [SECURITY_TEST_LOGS/](SECURITY_TEST_LOGS/)

| Suite | Exact Command | Exit Code | Executed | Passed | Failed | Skipped | Notes |
|---|---|---|---|---|---|---|---|
| Python Unit + KAT + Adversarial | `.venv/bin/pytest tests/ -v` | `0` | 214 | 213 | 0 | 1 | `test_fips_blocks_x25519_fallback` skips locally with `pqcrypto`; enforced `PASSED` in CI `no-pqc` leg |
| Rust Release Library Tests | `cargo test --lib --release` | `0` | 203 | 203 | 0 | 0 | Includes FIPS 203/204/205, binary `shamir` (2k random 32B keys), Space (persisted Merkle-OTS), Energy, hybrid + ML-DSA-87 KAT |
| Rust Clippy & Format | `cargo fmt -- --check && cargo clippy -- -D warnings` | `0` | — | — | 0 | 0 | Zero warnings |
| Rust Dependency Audit | `cargo audit --no-fetch` | `0` | 136 crates | 136 | 0 | 0 | `RustSec/advisory-db` (1630 advisories) |
| Python Dependency Audit | `.venv/bin/pip-audit --skip-editable` | `0` | all env pkgs | all | 0 | 0 | Zero known CVEs after upgrading `cryptography` |
| Python SAST | `.venv/bin/bandit -r abir_guard/ -ll` | `0` | 41 files | — | 0 | 0 | 0 High, 0 Medium (5 justified `# nosec` annotations) |
| Go SDK PQC, Race & Fuzz | `go test -v -race ./...` + `go test -fuzz=FuzzDecryptDoesNotPanic -fuzztime=3s` | `0` | 20 unit + 394,135 fuzz | 21 passes + all | 0 | 0 | `NewPQCVault`, `crypto/mlkem`, `circl` ML-DSA-44/65/87, cross-SDK KAT verified + 0 panics |
| JS SDK PQC + Interop + Audit | `cd sdk/js && npm test && npm audit --audit-level=high` | `0` | 1 suite + npm audit | all | 0 | 0 | `@noble/post-quantum` FIPS 203/204 + 4-SDK `mldsa87_fips204` + `HKDF-SHA384` KATs (`0` CVEs) |
| Python Static Types & Lint | `ruff check`, `ruff format --check`, `mypy --no-site-packages` | `0` | 41–45 files | all | 0 | 0 | Strict `--ignore-missing-imports --no-site-packages` |
