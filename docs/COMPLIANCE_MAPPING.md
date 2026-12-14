# Cryptographic Standards & Regulatory Alignment Mapping

> **CRITICAL DISCLAIMER (Zero Certification Claims):**  
> Abir Guard is a **pre-audit open-source toolkit**. Implementing algorithms standardized in NIST FIPS 203/204/205 does **not** make Abir Guard NIST CMVP FIPS 140-3 validated, NSA CNSA 2.0 approved, Common Criteria certified, or audited for government classified networks. External validation status is tracked in [CERTIFICATION_PATH.md](CERTIFICATION_PATH.md).

## 1. Standards & National Guidance Alignment

| Framework / Guidance | Relevant Expectation | Abir Guard Alignment | Honest Status & Gaps |
|---|---|---|---|
| **NIST FIPS 203 (ML-KEM)** | Lattice-based key encapsulation (`ML-KEM-512/768/1024`) | `MLKEM512/768/1024`, `HybridKem`, Rust `ml-kem`, Go `crypto/mlkem`, JS `@noble/post-quantum` | Algorithm-level KATs verified across 4 SDKs; relies on upstream uncertified bindings (`pqcrypto` / `ml-kem`). |
| **NIST FIPS 204 (ML-DSA)** | Lattice digital signatures (`ML-DSA-44/65/87`) | `PqcSigner`, Rust `fips204`, Go `circl`, JS `NoblePQCProvider`, signed audit log & tool manifests | Cross-SDK KATs verified; side-channel hardening of Python wrappers is not constant-time validated. |
| **NIST FIPS 205 (SLH-DSA)** | Stateless hash-based signatures (`SHA2`/`SHAKE`) | `PqcSigner("SLH-DSA-*")`, Rust `fips205` | Supported for firmware/code signing parameter sets; large signatures (~17 KB). |
| **NIST SP 800-208 (LMS/XMSS)** | Stateful hash-based signatures with strict NV state | `MerkleOtsSigner` / `MerkleOtsKeypair` (Winternitz-SHA256 Merkle tree + `MonotonicCounterHook`) | Experimental custom Merkle-OTS tree (not RFC 8554 / SP 800-208 KAT wire-compatible); host disk state vulnerable to VM snapshot rollback unless hardware NV counter hook is attached. |
| **NSA CNSA 2.0 Software Interop** | `ML-KEM-1024`, `ML-DSA-87`, `AES-256`, `SHA-384/512` | `ABIR-GUARD-CNSA-2.0-INTEROP` profile (`cmvp_validated=False`, `nsa_approved=False`) | Parameter alignment only; not NSA-approved or FIPS 140-3 validated. |
| **India DST PQC / National Quantum Mission Interop** | Crypto-agility, Classical-to-PQC hybrid migration & custom provider extensibility | `PluggableKemProvider` protocol (`register_pqc_provider`), `abir-guard scan` CBOM scanner, `Vault` hybrid default | No unverified proprietary India-specific algorithm is hard-wired; operators plug audited providers via `PluggableKemProvider`. |
| **CERT-In Directions (April 2022)** | 180-day tamper-evident security log retention (India ICT systems), NTP timestamp sync (`UTC`), SIEM ingestion | `SignedAuditLog` JSONL + CEF + OTLP export, `verify-audit` CLI, configurable retention policy (`ComplianceManager`) | Operator must forward/store logs on external WORM/SIEM storage with NTP-synchronized hosts for full 180-day retention compliance. |
| **India DPDP Act (2023)** | Reasonable security safeguards (encryption, access control, erasure/retention controls) for digital personal data | `Vault` AES-256-GCM + `v2` AAD, `SecretBroker` capability scoping, `ComplianceManager` GDPR/DPDP erasure hooks | Legal compliance depends on organizational governance, consent management, and breach reporting workflows outside this library. |
