# External Validation & Certification Roadmap

**Project:** Abir Guard (pre-audit open-source toolkit)  
**Maintainer:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India  

## Current Status

- **Independent Third-Party Security Audit:** **Not yet performed.**
- **NIST CMVP FIPS 140-3 Validation:** **None.**
- **STQC / India National PQC Evaluation:** **Not yet submitted.**

## Planned Engagement Sequence

### Phase A: Independent Code & Cryptographic Design Review (Immediate Next Step)
1. Scope narrowed to headline core: `abir_guard/__init__.py` (`Vault`, `HybridEncryptor`), `abir_guard/ml_kem.py`, `abir_guard/mcp_http.py`, `abir_guard/mcp_security.py`, `abir_guard/secret_broker.py`, `src/quantum_kernel.rs`, and `src/shamir.rs`.
2. Target reviewers: independent applied-cryptography consultancy or university security group using [THIRD_PARTY_AUDIT_BRIEF.md](../THIRD_PARTY_AUDIT_BRIEF.md).
3. Experimental domain modules (`space_satcom`, `energy_grid`, `critical_domains`, simulations) remain explicitly out of core production SLA until Phase A closes.

### Phase B: Cryptographic Module Boundary Isolation for Validation
- Pure Python wrappers over upstream `cryptography` / `pqcrypto` cannot obtain CMVP FIPS 140-3 validation as a single module boundary without pinning a validated underlying C/Rust FIPS cryptographic provider (e.g., AWS-LC-FIPS, OpenSSL FIPS provider, or BoringCrypto).
- Roadmap: isolate core symmetric/PQC operations behind a clean FFI/provider boundary backed by a validated cryptographic module, generate ACVP test vectors, and engage an accredited CSTL (Cryptographic and Security Testing Laboratory) for FIPS 140-3 Level 1 (or hardware-backed HSM Level 3).

### Phase C: India STQC / NQM PQC Evaluation Alignment
- Track finalized India DST / STQC / SETS PQC algorithm profiles and attach certified India-specific implementations strictly through the `PluggableKemProvider` interface (`abir_guard/profiles.py`) once independently standardized and test-vector published.
