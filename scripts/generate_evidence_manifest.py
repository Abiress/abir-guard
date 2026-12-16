#!/usr/bin/env python3
"""
Regenerate and ML-DSA-87 sign `docs/v4.4/EVIDENCE_MANIFEST.json` and `.sig`.

Pins both security reports/logs and repository source files (`abir_guard/*.py`,
`src/**/*.rs`, `sdk/go/*.go`, `sdk/js/abir_guard.js`).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import importlib.metadata
import json
import pathlib
import platform
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from abir_guard.pqc_signatures import PqcSigner  # noqa: E402


def _cmd_out(cmd: list[str]) -> str:
    try:
        return subprocess.check_output(cmd, cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unavailable"


def _pkg_ver(dist: str) -> str:
    try:
        return importlib.metadata.version(dist)
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def collect_artifact_paths() -> list[pathlib.Path]:
    paths: set[pathlib.Path] = set()
    static_docs = [
        "SECURITY_AUDIT_REPORT.md",
        "SECURITY_REMEDIATION_LOG.md",
        "SECURITY_TEST_RESULTS.md",
        "SECURITY_CAPABILITIES.md",
        "THIRD_PARTY_AUDIT_BRIEF.md",
        "THREAT_MODEL.md",
        "docs/ACVP_COVERAGE.md",
        "docs/API_PRELAUNCH_TEST_SUMMARY.md",
        "docs/CERTIFICATION_ROADMAP.md",
        "docs/CLAIMS_REGISTER.md",
        "docs/PITCH_CLAIMS.md",
        "docs/RESILIENCE_MATRIX.md",
        "docs/TEST_STATUS.md",
    ]
    for rel in static_docs:
        p = ROOT / rel
        if p.is_file():
            paths.add(p)

    for p in (ROOT / "SECURITY_TEST_LOGS").glob("*"):
        if p.is_file():
            paths.add(p)

    for p in (ROOT / "docs" / "v4.4").glob("*.md"):
        if p.is_file():
            paths.add(p)

    for p in (ROOT / "abir_guard").glob("*.py"):
        if p.is_file():
            paths.add(p)

    for p in (ROOT / "src").rglob("*.rs"):
        if p.is_file():
            paths.add(p)

    for p in (ROOT / "sdk" / "go").glob("*.go"):
        if p.is_file():
            paths.add(p)

    js_main = ROOT / "sdk" / "js" / "abir_guard.js"
    if js_main.is_file():
        paths.add(js_main)

    return sorted(paths, key=lambda p: p.relative_to(ROOT).as_posix())


def main() -> int:
    head = _cmd_out(["git", "rev-parse", "HEAD"])
    status_porcelain = _cmd_out(["git", "status", "--porcelain"])
    dirty = bool(status_porcelain and status_porcelain != "unavailable")

    artifacts: dict[str, dict[str, object]] = {}
    for p in collect_artifact_paths():
        rel = p.relative_to(ROOT).as_posix()
        data = p.read_bytes()
        artifacts[rel] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        }

    signer = PqcSigner("ML-DSA-87")
    pk, sk = signer.generate_keypair()

    manifest = {
        "programme": "ABIR GUARD v4.4 Security Validation & Pre-Launch Evidence Manifest",
        "organization": "Artificial Quantum Dyson Intelligence Private Limited (AQDI)",
        "assessment_type": (
            "Type A (Automated) + Type B (Internal Adversarial); "
            "Type C external assessment NOT YET PERFORMED; Type D certifications NOT PERFORMED"
        ),
        "git_commit_baseline": head,
        "working_tree_dirty_before_commit": dirty,
        "utc_timestamp": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "toolchain": {
            "python": platform.python_version(),
            "cryptography": _pkg_ver("cryptography"),
            "argon2_cffi": _pkg_ver("argon2-cffi"),
            "pqcrypto": _pkg_ver("pqcrypto"),
            "rustc": _cmd_out(["rustc", "--version"]),
            "cargo": _cmd_out(["cargo", "--version"]),
            "go": _cmd_out(["go", "version"]),
            "node": _cmd_out(["node", "--version"]),
            "npm": _cmd_out(["npm", "--version"]),
        },
        "signature_algorithm": "ML-DSA-87 (NIST FIPS 204)",
        "public_key_b64": base64.b64encode(pk).decode("ascii"),
        "artifacts": artifacts,
    }

    manifest_path = ROOT / "docs" / "v4.4" / "EVIDENCE_MANIFEST.json"
    sig_path = ROOT / "docs" / "v4.4" / "EVIDENCE_MANIFEST.sig"

    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    sig_bytes = signer.sign(manifest_bytes, sk)

    manifest_path.write_bytes(manifest_bytes)
    sig_path.write_bytes(sig_bytes)

    assert signer.verify(manifest_bytes, sig_bytes, pk)
    print(f"Wrote {manifest_path.name} and {sig_path.name} covering {len(artifacts)} artifacts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
