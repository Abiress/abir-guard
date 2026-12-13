# Abir Guard Engineering Roadmap (`ROADMAP.md`)

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Repository:** https://github.com/Abiress/abir-guard

---

## Released (`v3.6.0`)

- Centralized `AbirGuard` cryptographic profile suite (`STANDARD`, `HYBRID`, `POST-QUANTUM`, `HIGH-ASSURANCE`, `CNSA-2.0-INTEROP`) across Python & Rust with anti-downgrade guards.
- Full NIST FIPS 203 (`ML-KEM-512/768/1024`), FIPS 204 (`ML-DSA-44/65/87`), and FIPS 205 (`SLH-DSA`) support alongside transcript-bound HKDF-SHA384 hybrid establishment.
- Dedicated `SHA-2`, `SHA-3`, `SHAKE`, optional non-NIST `BLAKE3` hashing subsystem, `AES-256-GCM-SIV`, and strict `PBKDF2` vs. non-FIPS `Argon2id` separation.
- Space/NatSatCom (`SDLS`, beam handover, `GF(256)` erasure FEC, Merkle-OTS), Energy/Smart Grid (`IEC 62351`, `DER` private blinding, microgrid quorum), Telecom `SUCI-PQC`, Avionics/V2X `TESLA`, and `PqDoubleRatchet` modules.
- Reproducible benchmarks, KAT vectors, 20-scenario adversarial tests, Bandit/pip-audit/cargo-audit/Go-fuzz verification logs, and open assurance reports.

## Next Milestones (`v3.7.0` -> `v4.0.0`)

1. **Go & JS Native PQC Parity:** Evaluate pure-Go `ML-KEM` / `ML-DSA` bindings (`sdk/go/go.mod` aligned to `github.com/Abiress/abir-guard/sdk/go`) and native WebAssembly/N-API PQC bindings for JavaScript/TypeScript.
2. **Hardware Drivers & Native Enclave FFI:** Implement native PKCS#11 HSM execution, native `tpm2-pytss` sealing, and real SGX DCAP / SEV-SNP FFI attestation (building on persisted monotonic leaf state in `MerkleOtsSigner` and fail-closed `production_factory` guards).
3. **FN-DSA Tracking:** Integrate FN-DSA parameter sets only after NIST finalizes FIPS 206.
4. **Independent Third-Party Cryptographic & Penetration Audit:** Engage external assessors for formal cryptographic review, side-channel assessment, and laboratory validation preparation.
