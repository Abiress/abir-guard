# Abir Guard Engineering Roadmap (`ROADMAP.md`)

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Repository:** https://github.com/Abiress/abir-guard

---

## Released (`v3.8.0`)

- **End-to-End Go PQC Hybrid Vault (`NewPQCVault`) & Four-SDK KAT Parity:** Integrated per-message ephemeral `ML-KEM-1024 + X25519` encapsulation, anti-downgrade envelope enforcement, and retained versioned keys directly inside `sdk/go/abirguard.go`; added `deriveTranscriptKey` (`HKDF-SHA384`) and full KAT vector verification (`hashes_nist_abc`, `pbkdf2_hmac_sha256`, `hybrid_transcript_kdf`) to `sdk/js/`; added `govulncheck` and full-repo Syft SPDX SBOM generation to CI alongside CycloneDX SBOM, `Bandit`, `cargo audit`, and `detect-secrets`.
- **Previously Shipped (`v3.6.0`–`v3.7.0`):** Go `crypto/mlkem` (`ML-KEM-768/1024`), `AbirGuard` cryptographic profile suite (`STANDARD`..`CNSA-2.0-INTEROP`), FIPS 203/204/205 algorithms, `AES-256-GCM-SIV`, Space/NatSatCom (`state_file` persisted Merkle-OTS in Python & Rust), Energy Grid, Telecom SUCI-PQC, TESLA, `PqDoubleRatchet`, fail-closed `production_factory` simulation guards, 12 evidence-backed research articles, runnable examples verified in CI, and sanitized security test logs.

## Next Milestones (`v3.9.0` -> `v4.0.0`)

1. **Pure-Go & JS Signatures (`ML-DSA` / WebAssembly):** Evaluate pure-Go `ML-DSA` bindings and native WebAssembly/N-API PQC bindings for JavaScript/TypeScript.
2. **Hardware Drivers & Native Enclave FFI:** Implement native PKCS#11 HSM execution, native `tpm2-pytss` sealing, and real SGX DCAP / SEV-SNP FFI attestation.
3. **FN-DSA Tracking:** Integrate FN-DSA parameter sets only after NIST finalizes FIPS 206.
4. **Independent Third-Party Cryptographic & Penetration Audit:** Engage external assessors for formal cryptographic review, side-channel assessment, and laboratory validation preparation.
