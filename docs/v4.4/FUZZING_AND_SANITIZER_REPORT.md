# Fuzzing, Property Testing & Sanitizer Report (Workstreams B–E)

**Execution Logs:** [SECURITY_TEST_LOGS/go_race_fuzz.log](../../SECURITY_TEST_LOGS/go_race_fuzz.log), [SECURITY_TEST_LOGS/pytest_full.log](../../SECURITY_TEST_LOGS/pytest_full.log), [SECURITY_TEST_LOGS/bandit.log](../../SECURITY_TEST_LOGS/bandit.log)

| Method / Tool | Scope | Executions / Checks | Result | Limitations |
|---|---|---|---|---|
| **Go Race Detector** (`go test -count=1 -v -race ./...`) | Concurrent `Vault`, `NewPQCVault`, keygen/encrypt/decrypt, Shamir, ML-KEM, ML-DSA | 24 test suites (uncached) | **PASS — 0 races** | Covers Go SDK concurrency only |
| **Go LibFuzzer-style Fuzz** (`go test -fuzz=FuzzDecryptDoesNotPanic -fuzztime=5s`) | Malformed nonces, ciphertexts, auth tags, Base64, corrupted headers | **529,495 executions** (20 workers) | **PASS — 0 panics / crashes** | 5-second local run (longer fuzzing in external audit) |
| **Python Hypothesis Property Tests** (`pytest tests/test_adversarial_v36.py`) | Arbitrary payloads, random bit-flips in ciphertexts/tags/nonces/KEM blobs | 15 adversarial & Hypothesis tests | **PASS — 0 failures** | — |
| **Python Static SAST & Strict Typing** (`bandit -ll`, `mypy --no-site-packages`, `ruff`) | All 48 Python source modules | 10,396+ LOC scanned | **0 High/Medium Bandit issues, 0 mypy errors** | `cargo-fuzz` and nightly ASan/MSan require nightly Rust toolchain (not run on stable `rustc 1.95.0`) |
| **Rust Clippy + Release Test Suite** (`cargo clippy -- -D warnings`, `cargo test --release`) | Full Rust library + CLI binary + doc-tests | **211 tests** (`207 lib + 2 bin + 2 doc`) | **PASS — 0 warnings / 0 failures** | — |
