# Abir Guard Engineering Roadmap (`ROADMAP.md`)

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Repository:** https://github.com/Abiress/abir-guard

---

## Released (`v3.7.0`)

- **Native Go Post-Quantum Cryptography (`sdk/go/pqc.go`):** Added pure-Go NIST FIPS 203 `ML-KEM-768` & `ML-KEM-1024` via Go 1.24+ standard library `crypto/mlkem` alongside transcript-bound Hybrid `X25519 + ML-KEM-1024` (`DeriveTranscriptKey`) matching Python and Rust bit-for-bit across shared KAT vectors.
- Centralized `AbirGuard` cryptographic profile suite (`STANDARD`, `HYBRID`, `POST-QUANTUM`, `HIGH-ASSURANCE`, `CNSA-2.0-INTEROP`) across Python & Rust with anti-downgrade guards, full FIPS 203/204/205 algorithms, `AES-256-GCM-SIV`, Space/NatSatCom (`state_file` persisted Merkle-OTS in Python & Rust), Energy Grid, Telecom SUCI-PQC, TESLA, `PqDoubleRatchet`, fail-closed `production_factory` simulation guards, 12 evidence-backed research articles, runnable examples verified in CI, and sanitized security test logs.

## Next Milestones (`v3.8.0` -> `v4.0.0`)

1. **Pure-Go & JS Signature Parity (`ML-DSA` / WebAssembly):** Evaluate pure-Go `ML-DSA` bindings and native WebAssembly/N-API PQC bindings for JavaScript/TypeScript.
2. **Hardware Drivers & Native Enclave FFI:** Implement native PKCS#11 HSM execution, native `tpm2-pytss` sealing, and real SGX DCAP / SEV-SNP FFI attestation.
3. **FN-DSA Tracking:** Integrate FN-DSA parameter sets only after NIST finalizes FIPS 206.
4. **Independent Third-Party Cryptographic & Penetration Audit:** Engage external assessors for formal cryptographic review, side-channel assessment, and laboratory validation preparation.
