# Evidence Manifest Limitations & Verification Guide (`docs/v4.4/EVIDENCE_MANIFEST.json`)

**Canonical Manifest:** [EVIDENCE_MANIFEST.json](EVIDENCE_MANIFEST.json)  
**Detached Signature:** [EVIDENCE_MANIFEST.sig](EVIDENCE_MANIFEST.sig) (`ML-DSA-87`, 4,627 bytes)

## Known Limitations
1. **Report/Log Coverage Only (No Source Code Files Pinned):** `docs/v4.4/EVIDENCE_MANIFEST.json` currently hashes **27 generated reports and log files** (`SECURITY_TEST_LOGS/*`, `docs/v4.4/*.md`, `docs/API_PRELAUNCH_TEST_SUMMARY.md`, and root security reports) and **does NOT pin `abir_guard/*.py`, `src/*.rs`, `sdk/go/*`, or `sdk/js/*` source files** (source-tree + tarball + wheel + SBOM/CBOM pinning under a clean tree is handled by the release signing pipeline in `.github/workflows/ci-cd.yml`).
2. **Baseline Commit Drift & Dirty Tree During Prep:** Earlier validation snapshots recorded `git_commit_baseline` prior to the manifest commit and `working_tree_dirty_before_commit: true` because files were still unstaged when the manifest was generated before committing.
3. **Self-Embedded Verification Key:** The `ML-DSA-87` verification public key (`public_key_b64`, 2,592 bytes) is embedded inside the signed JSON payload itself and is **not yet anchored in an external hardware root, DNS/CT log, or Sigstore Rekor transparency log** (release workflow Sigstore cosign handles external OIDC transparency logging).

## Verification Command

The signed payload is the exact raw byte content of `docs/v4.4/EVIDENCE_MANIFEST.json`. Verify both the `ML-DSA-87` signature and every artifact's `SHA-256` digest from repository root:

```bash
.venv/bin/python - <<'EOF'
import base64, hashlib, json, pathlib
from abir_guard.pqc_signatures import PqcSigner

manifest_bytes = pathlib.Path("docs/v4.4/EVIDENCE_MANIFEST.json").read_bytes()
sig_bytes = pathlib.Path("docs/v4.4/EVIDENCE_MANIFEST.sig").read_bytes()
manifest = json.loads(manifest_bytes)
pk = base64.b64decode(manifest["public_key_b64"])

assert PqcSigner("ML-DSA-87").verify(manifest_bytes, sig_bytes, pk), "ML-DSA-87 verify failed"
for rel, meta in manifest["artifacts"].items():
    data = pathlib.Path(rel).read_bytes()
    assert len(data) == meta["bytes"], f"size mismatch: {rel}"
    assert hashlib.sha256(data).hexdigest() == meta["sha256"], f"sha256 mismatch: {rel}"
print("VERIFIED:", len(manifest["artifacts"]), "artifacts OK")
EOF
```
