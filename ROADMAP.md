# Abir Guard Engineering Roadmap (`ROADMAP.md`)

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Repository:** https://github.com/Abiress/abir-guard

---

## Released (`v4.2.0`)

- **Credibility & API Clarity Upgrades:** Focused README around a **"Start Here"** AI-agent vault/MCP workflow; added runtime `FutureWarning` on classical default `Vault()` ahead of the scheduled **`v5.0` Hybrid ML-KEM-1024 + X25519 default switch**; renamed `ZkComplianceProver`/`ZkComplianceVerifier` to `CommitmentComplianceDemo`/`CommitmentComplianceVerifier` (with deprecated aliases); softened watchdog, Laplace timing noise, and domain spec phrasing to honest **experimental** / **inspired-by** labels; switched security reporting to `india@aqdi.world` + GitHub Private Vulnerability Reporting; replaced static CI links on `master` with live workflow badges.
- **Previously Shipped (`v3.6.0`–`v4.1.0`):** `HSMKeyStore(backend="pkcs11")` + `TPM2Sealer.production_factory`, `./scripts/verify_reproducible_audit.sh`, `NoblePQCProvider` JS FIPS 203/204 + 4-SDK `ML-DSA-87` & `HKDF-SHA384` KAT parity, Go `NewPQCVault` (`crypto/mlkem`) + `circl` ML-DSA-44/65/87, `AbirGuard` cryptographic profiles, Space/Energy/Telecom experimental domain suites (`state_file` persisted Merkle-OTS), `govulncheck` + Syft SPDX SBOM CI gates, 12 research articles, and [THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md).

## Next Milestones

1. **`v5.0` Breaking Default Upgrade:** Flip `Vault()` default key establishment from classical X25519 to Hybrid `ML-KEM-1024 + X25519` (`ABIR-GUARD-HYBRID`).
2. **Accredited Third-Party Cryptographic & Penetration Audit:** Engage an independent security assessor starting with the **Core Vault, KEM lifecycle, and MCP gateway** ([THIRD_PARTY_AUDIT_BRIEF.md](THIRD_PARTY_AUDIT_BRIEF.md)).
3. **FN-DSA Tracking & Public Registries:** Track NIST FIPS 206 (`FN-DSA`) and configure automated publishing tokens for PyPI / crates.io / npm / Docker Hub.
