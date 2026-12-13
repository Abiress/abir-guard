# Abir Guard Engineering Roadmap (`ROADMAP.md`)

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Repository:** https://github.com/Abiress/abir-guard

---

## Released (`v4.1.0`)

- **Hardware Driver Hardening & Reproducible Audit Harness:** Added fail-closed `backend="pkcs11"` HSM support to `HSMKeyStore` (`abir_guard/abir_hsm.py`) and fail-closed `TPM2Sealer.production_factory(allow_simulated=False)` (`abir_guard/tpm2_seal.py`), updated `CITATION.cff` & `PUBLISHING.md`, and shipped the executable cross-language verification script [scripts/verify_reproducible_audit.sh](scripts/verify_reproducible_audit.sh).
- **Previously Shipped (`v3.6.0`–`v4.0.0`):** `NoblePQCProvider` JS FIPS 203/204 (`@noble/post-quantum`) + 4-SDK `ML-DSA-87` & `HKDF-SHA384` KAT parity, Go `NewPQCVault` (`crypto/mlkem`) + `circl` FIPS 204 `ML-DSA-44/65/87`, `AbirGuard` cryptographic profiles (`STANDARD`..`CNSA-2.0-INTEROP`), Space/NatSatCom (`state_file` persisted Merkle-OTS in Python & Rust), Energy Grid, Telecom SUCI-PQC, TESLA, `PqDoubleRatchet`, `govulncheck` + Syft SPDX SBOM CI gates, 12 research articles, [THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md), and sanitized security test logs.

## Next Milestones (`v4.2.0+`)

1. **FN-DSA Tracking:** Integrate FN-DSA parameter sets only after NIST finalizes FIPS 206.
2. **Accredited Third-Party Audit & Hardware Lab Execution:** Engage an independent security assessor against [THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md) with live PKCS#11/TPM2/DCAP hardware testbeds, and configure PyPI / crates.io / npm / Docker Hub registry tokens for automated multi-registry publishing.
