#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="python3"
if [ -x ".venv/bin/python" ]; then
  PYTHON_BIN=".venv/bin/python"
fi

echo "=== Abir Guard Reproducible Multi-Language Audit Verification ==="
echo "UTC Timestamp: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "Git Commit:    $(git rev-parse HEAD)"

echo "[1/6] Doc Drift & Log Hygiene Check..."
for mod in $(grep -oP '^pub mod \K\w+' src/lib.rs | sort -u); do
  grep -q "$mod" README.md
done
if grep -rnE "/home/|/Users/" SECURITY_TEST_LOGS/; then
  echo "  FAIL: local filesystem paths detected inside SECURITY_TEST_LOGS/"
  exit 1
fi
echo "  PASS: All Rust pub modules documented in README.md and logs sanitized"

echo "[2/6] Python Tests, Lint, Strict Types, SAST & Audits..."
"$PYTHON_BIN" -m ruff check abir_guard/ tests/test_adversarial_v36.py tests/test_audit_regressions.py tests/test_deploy_ui.py tests/test_p0_gates.py tests/test_p1_mcp_agent.py tests/test_p2_readiness.py tests/test_security_hardening.py tests/test_resilient_vault.py tests/test_abiratics.py tests/test_v35_domains.py scripts/generate_evidence_manifest.py scripts/generate_resilience_matrix.py scripts/generate_status.py scripts/sanitize_logs.py examples/ benchmarks/
"$PYTHON_BIN" -m ruff format --check abir_guard/ tests/test_adversarial_v36.py tests/test_audit_regressions.py tests/test_deploy_ui.py tests/test_p0_gates.py tests/test_p1_mcp_agent.py tests/test_p2_readiness.py tests/test_security_hardening.py tests/test_resilient_vault.py tests/test_abiratics.py tests/test_v35_domains.py scripts/generate_evidence_manifest.py scripts/generate_resilience_matrix.py scripts/generate_status.py scripts/sanitize_logs.py examples/ benchmarks/
"$PYTHON_BIN" -m mypy abir_guard/ --ignore-missing-imports --no-site-packages
"$PYTHON_BIN" -m pytest tests/ -q
"$PYTHON_BIN" examples/quick_start.py >/dev/null
"$PYTHON_BIN" examples/secure_mcp_agent.py >/dev/null
"$PYTHON_BIN" examples/secure_crewai_agent.py >/dev/null
"$PYTHON_BIN" examples/space_and_energy_domains.py >/dev/null
"$PYTHON_BIN" -m bandit -r abir_guard/ -ll -q
"$PYTHON_BIN" -m pip_audit --skip-editable

echo "[3/6] Rust Formatting, Clippy, Release Tests & Advisory Audit..."
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test --lib --release -q
cargo test --bin abir-guard --release -q
cargo audit --no-fetch

echo "[4/6] Go FIPS 203/204, Interop, Race Detector & Fuzz..."
(
  cd sdk/go
  go test -count=1 -v -race ./...
  go test -fuzz=FuzzDecryptDoesNotPanic -fuzztime=25000x ./...
)

echo "[5/6] JavaScript / Node FIPS 203/204 + 4-SDK KATs + npm audit..."
(
  cd sdk/js
  npm test
  npm audit --audit-level=high
)

echo "[6/6] Verification Summary: ALL LOCAL GATES PASSED (internal verification; external audit remains separate)."
