# Abir Guard Engineering Roadmap (`ROADMAP.md`)

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Repository:** https://github.com/Abiress/abir-guard

---

## Released (`v4.0.0`)

- **Real JavaScript NIST FIPS 203 & 204 PQC Provider (`NoblePQCProvider`) & Four-SDK `ML-DSA-87` KAT:** Integrated `@noble/post-quantum` `0.8.0` (`ml_kem1024`/`768`, `ml_dsa87`/`65`/`44`) into `sdk/js/abir_guard.js` with `npm audit` zero vulnerabilities and strict `requirePq=true` support, verifying the canonical `mldsa87_fips204` signature identically across **Python, Rust, Go, and JavaScript**.
- **Third-Party Audit Readiness Package ([THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md)):** Compiled priority-ranked attack surfaces, invariants, explicit limitations, and reproducible verification instructions for external security assessors (noting transparently that independent external assessment has not yet been commissioned).
- **Complete Multi-Language Infrastructure (`v3.6.0`–`v3.9.0`):** Go `NewPQCVault` (`crypto/mlkem`) + `circl` FIPS 204 `ML-DSA`, 4-SDK `HKDF-SHA384` KAT parity, `AbirGuard` cryptographic profiles (`STANDARD`..`CNSA-2.0-INTEROP`), FIPS 203/204/205 algorithms, `AES-256-GCM-SIV`, Space/NatSatCom (`state_file` persisted Merkle-OTS in Python & Rust), Energy Grid, Telecom SUCI-PQC, TESLA, `PqDoubleRatchet`, fail-closed `production_factory` guards, `govulncheck` + Syft SPDX SBOM CI gates, 12 research articles, runnable examples, and sanitized security test logs.

## Next Milestones (`v4.1.0+`)

1. **Hardware Drivers & Native Enclave FFI:** Implement native PKCS#11 HSM execution, native `tpm2-pytss` sealing, and real SGX DCAP / SEV-SNP FFI attestation.
2. **FN-DSA Tracking:** Integrate FN-DSA parameter sets only after NIST finalizes FIPS 206.
3. **Commission Independent Third-Party Cryptographic & Penetration Audit:** Engage an accredited external assessor to execute an independent review against [THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md) and publish signed external attestation.
