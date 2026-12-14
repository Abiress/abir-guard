# Security Policy

**Maintained by:** Artificial Quantum Dyson Intelligence Private Limited (AQDI) — https://aqdi.world  
**Project Creator:** Abir Maheshwari (`india@aqdi.world`)  
**Repository:** https://github.com/Abiress/abir-guard

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 4.x | Yes |
| 3.9.x – 3.10.x | Security patches only |
| < 3.9 | No |

Note: Implementing FIPS-standardized algorithms (ML-KEM, ML-DSA, AES-GCM, SHA-2/3) does not constitute external NIST CMVP FIPS 140-3 laboratory validation, NSA CNSA 2.0 approval, or an independent third-party penetration test.

## Reporting a Vulnerability

We take the security of Abir-Guard seriously. If you believe you have found a security vulnerability, please report it as described below.

### Reporting Process

1. **DO NOT** open a public GitHub issue for security vulnerabilities.
2. Submit privately via **GitHub Private Vulnerability Reporting** (enabled on this repository): https://github.com/Abiress/abir-guard/security/advisories/new
3. Or email findings to **india@aqdi.world** with:
   - A description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Suggested fix (if any)
3. We will acknowledge receipt within **48 hours**.
4. We will provide a detailed response within **7 days** with:
   - Confirmation of the issue
   - Our assessment of severity
   - Timeline for a fix
5. We will keep you informed of progress toward a fix and announcement.

### Disclosure Policy

- We will coordinate disclosure with the reporter.
- We aim to provide a patch within **30 days** of confirmation.
- Public disclosure will occur after the patch is released.
- Credit will be given to the reporter (unless anonymity is requested).

### Disclosure Timeline & SLA

- **Acknowledgment:** Within **48 hours** of receipt via GitHub Private Vulnerability Reporting or `india@aqdi.world`.
- **Triage & Severity Assignment:** Within **7 days** (reproduction check, severity score, remediation target).
- **Coordinated Patch Target:** Critical/High within **30 days**; Medium/Low within **60–90 days** of confirmation.
- **Advisory Publication:** Coordinated CVE/GHSA publication immediately after the patched release is tagged and verified.

### Supply-Chain Verification & Reproducible Builds

- **Release Checksums:** Every GitHub Release publishes `SHA256SUMS.txt`. Verify before installation:
  ```bash
  sha256sum -c SHA256SUMS.txt
  ```
- **SLSA Provenance & Build Attestations:** CI/CD release artifacts (`.whl`, `.tar.gz`) generate GitHub Attestations via `actions/attest-build-provenance`. Verify with:
  ```bash
  gh attestation verify abir_guard-<version>-py3-none-any.whl --repo Abiress/abir-guard
  ```
- **SBOM & CBOM:** CI produces a Python CycloneDX SBOM, a Syft SPDX repository SBOM, and a CycloneDX 1.6 Cryptographic Bill of Materials (`cbom.json`).
- **Pinned Tooling & Lockfiles:** Rust builds use committed `Cargo.lock`; JS/TS uses `npm ci` against `sdk/js/package-lock.json`; all GitHub Actions in `.github/workflows/` are pinned to immutable commit SHAs.
- **Registry Publishing Policy:** Automated PyPI publishing uses OIDC Trusted Publishing (`id-token: write`) in a protected GitHub Environment (`pypi`); no long-lived static PyPI API tokens are stored in repository secrets.

### Scope

**In-scope:**
- Cryptographic implementation flaws
- Key management and rotation vulnerabilities
- Memory safety issues (Rust)
- Side-channel and timing watchdog bypasses
- Space / NatSatCom / Energy / Telecom domain protocol vulnerabilities
- MCP protocol vulnerabilities
- Dependency CVEs
- FIPS 140-3 compliance bypasses
- Remote attestation bypasses
- CRL tampering or bypass

**Out-of-scope:**
- Social engineering attacks
- Physical access attacks against unsealed hosts
- Compromised host OS / rootkits
- Issues in third-party upstream libraries

### Security Properties (v3.5.0)

- **Post-Quantum Cryptography:** ML-KEM-1024 (NIST FIPS 203), ML-DSA-65 (NIST FIPS 204), Merkle-OTS/Winternitz hash-based firmware signatures, Hybrid X25519 + ML-KEM-1024 per-message envelopes
- **Authenticated Encryption:** AES-256-GCM (NIST FIPS 197) and ChaCha20-Poly1305 cipher agility
- **Key Derivation:** Argon2id (OWASP: 64 MB, 3 iterations) and HKDF-SHA256 / HKDF-SHA3-256
- **Secret Sharing:** Shamir (t, n) over GF(251), Feldman/pedersen-style VSS, and zero-constant polynomial proactive refresh
- **Runtime Security:** 200 ms latency watchdog, zero-copy memory and Rust `zeroize`, differential privacy entropy, fail-closed attestation, constant-time comparisons
- **Key Lifecycle:** Length-prefixed HMAC-SHA256 CRL revocation, version-preserving automatic rotation, FIPS 140-3 mode, canary keys

### Known Operational Limits (Pre-Audit Disclosure)
- **Idle-Connection Flood (~300 Sockets):** Without a reverse proxy or per-IP socket cap, ~300 simultaneous idle connections can block new clients for ~9–10s until `request_timeout` reclaim (deploy behind Nginx/Envoy and use `max_connections_per_ip` added in Part F2).
- **Stateful Merkle-OTS Rollback:** Local filesystem `state_file` persistence does not detect VM snapshot or backup restores without `counter_hook` / TPM NV monotonic counters.
- **Prompt Screen Heuristic:** `KeywordPromptScreen` (`50.0% TPR / 50.0% FPR` in `BENCHMARK_RESULTS/keyword_screen_eval.json`) is a heuristic pre-filter only, not a semantic security boundary.
- **Uncached Go Verification:** Always pass `go test -count=1 -v -race ./...` when collecting Go evidence so cached passes are not reported as fresh runs.
- **Evidence Manifest Scope:** `docs/v4.4/EVIDENCE_MANIFEST.json` documents its exact file-pinning and key-anchoring boundaries in `docs/v4.4/EVIDENCE_MANIFEST.md`.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the complete threat model.
