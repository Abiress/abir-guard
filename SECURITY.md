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

See [THREAT_MODEL.md](THREAT_MODEL.md) for the complete threat model.
