# Abir Guard Engineering Roadmap (`ROADMAP.md`)

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Repository:** https://github.com/Abiress/abir-guard

---

## Released (`v3.9.0`)

- **Pure-Go FIPS 204 `ML-DSA-44/65/87` & TypeScript Parity:** Added NIST FIPS 204 `ML-DSA-44/65/87` keygen, signing, and verification in `sdk/go/mldsa.go` (backed by `github.com/cloudflare/circl v1.6.5`), verified cross-language `mldsa87_fips204` signature interoperability across Python, Rust, and Go, and published TypeScript declarations + package manifest (`sdk/js/abir_guard.d.ts`, `sdk/js/package.json`).
- **Previously Shipped (`v3.6.0`–`v3.8.0`):** Go `NewPQCVault` (`crypto/mlkem` `ML-KEM-768/1024` + Hybrid `X25519 + ML-KEM-1024`), 4-SDK `HKDF-SHA384` KAT parity, `AbirGuard` cryptographic profiles (`STANDARD`..`CNSA-2.0-INTEROP`), FIPS 203/204/205 algorithms, `AES-256-GCM-SIV`, Space/NatSatCom (`state_file` persisted Merkle-OTS in Python & Rust), Energy Grid, Telecom SUCI-PQC, TESLA, `PqDoubleRatchet`, fail-closed `production_factory` guards, `govulncheck` + Syft SPDX SBOM CI gates, 12 research articles, runnable examples, and sanitized security test logs.

## Next Milestones (`v4.0.0`)

1. **JS/WASM Native PQC Provider:** Package native WebAssembly (`wasm32`) / N-API `ML-KEM` & `ML-DSA` bindings for browser & Node.js drop-in usage alongside `abir_guard.d.ts`.
2. **Hardware Drivers & Native Enclave FFI:** Implement native PKCS#11 HSM execution, native `tpm2-pytss` sealing, and real SGX DCAP / SEV-SNP FFI attestation.
3. **FN-DSA Tracking:** Integrate FN-DSA parameter sets only after NIST finalizes FIPS 206.
4. **Independent Third-Party Cryptographic & Penetration Audit:** Engage external assessors for formal cryptographic review, side-channel assessment, and laboratory validation preparation.
