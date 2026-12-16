# Security Capabilities Classification Matrix

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Repository:** https://github.com/Abiress/abir-guard · **Version:** `v4.3.2`

Classification levels follow strict engineering transparency:
- `IMPLEMENTED AND TESTED` — Real cryptographic or protocol logic backed by automated tests in CI/local verification.
- `IMPLEMENTED WITH LIMITATIONS` — Real implementation with explicit operational caveats (documented below).
- `PROVIDER-DEPENDENT` — Depends on external native package or cloud/HSM service (`pqcrypto`, AWS/GCP KMS, Vault, TPM2 TSS, WebCrypto provider).
- `SIMULATED` — Software abstraction/simulation model; **never** guarantees real hardware/quantum/on-chain security by itself.
- `EXPERIMENTAL` — Early interface or parameter research without full production hardening.
- `NOT IMPLEMENTED` — Not currently shipped.

| Capability | Python | Rust | Go | JavaScript | Classification | Limitations / Notes |
|---|---|---|---|---|---|---|
| AES-256-GCM AEAD + 96-bit nonce | `cryptography` | `aes-gcm` | `crypto/aes` | Node `crypto` / WebCrypto | **IMPLEMENTED AND TESTED** | Core envelope AEAD |
| AES-256-GCM-SIV / ChaCha20-Poly1305 | `cryptography` | `aes-gcm-siv` / `ring` | — | — | **IMPLEMENTED AND TESTED** | Python & Rust only |
| X25519 ECDH Key Agreement | `cryptography` | via `ring` / domain | `crypto/ecdh` | `crypto.generateKeyPairSync` | **IMPLEMENTED AND TESTED** | Classical security only |
| ML-KEM-512 / 768 / 1024 (FIPS 203) | `pqcrypto` (core dep) | `ml-kem` 0.3 | Native `crypto/mlkem` (`768`, `1024`) | `NoblePQCProvider` (`@noble/post-quantum`) / adapter fallback | **IMPLEMENTED AND TESTED** (Rust / Go / JS Noble) / **PROVIDER-DEPENDENT** (Python/adapter) | `requirePq=True` fails closed without provider |
| Hybrid ML-KEM-1024 + X25519 (HKDF-SHA384) | `ml_kem.py` | `quantum_kernel.rs` | `NewPQCVault()` (`pqc.go`, `abirguard.go`) | `deriveTranscriptKey` (combiner) | **IMPLEMENTED AND TESTED** | Exact bit-for-bit transcript KDF verified across all 4 SDKs |
| ML-DSA-44 / 65 / 87 (FIPS 204) | `pqcrypto` (core dep) | `fips204` | Pure-Go `circl/sign/mldsa` (`44/65/87`) | `NoblePQCProvider` (`@noble/post-quantum` `ml_dsa44/65/87`) | **IMPLEMENTED AND TESTED** (Rust / Go / JS Noble) / **PROVIDER-DEPENDENT** (Python/adapter) | Canonical `mldsa87_fips204` wire KAT verified identically across Python, Rust, Go & JS |
| SLH-DSA (FIPS 205) | `pqcrypto` (`slh_dsa_*` / `sphincs_*`) | `fips205` (12 FIPS 205 param sets) | — | `NoblePQCProvider` (`@noble/post-quantum` `slh-dsa`) | **IMPLEMENTED WITH LIMITATIONS** (Python `pqcrypto 0.4.x` -> pre-final SPHINCS+ R3.1) / **IMPLEMENTED AND TESTED** (Rust / JS) | Supports all 12 FIPS 205 parameter sets in Python (`slh_dsa_*` on `1.0+`, SPHINCS+ fallback on `0.4.x` with `is_final_fips205=False`), Rust `fips205`, and JS Noble |
| Hash Subsystem (`SHA-2`, `SHA-3`, `SHAKE`) | `hashing.py` | `hashing.rs` | stdlib `crypto/sha*` | Node `crypto` | **IMPLEMENTED AND TESTED** | `BLAKE3` optional and marked non-NIST / non-CNSA |
| FN-DSA (FIPS 206) | — | — | — | — | **NOT IMPLEMENTED** | Deferred until NIST finalizes FIPS 206 |
| Cryptographic Profile System (`STANDARD`..`CNSA 2.0 INTEROP`) | `profiles.py` | `profiles.rs` | — | — | **IMPLEMENTED AND TESTED** | Alignment only; uncertified (`cmvp_validated=False`, `nsa_approved=False`) |
| Key Rotation, Version Retention & HMAC CRL | `__init__.py`, `rotation.py`, `revocation.py` | `rotation.rs`, `revocation.rs` | `abirguard.go` | Partial (vault) | **IMPLEMENTED AND TESTED** | Concurrent Python rotation verified |
| Shamir `(t, n)` `GF(251)` + VSS + Polynomial Refresh | `multi_agent_key_sharing.py` (521-bit prime) | `shamir.rs` (base-251 pairs), `advanced_secret_sharing.rs` | `ShamirSplit` / `ShamirReconstruct` (`shamir.go`, base-251 pairs) | `shamirSplit` / `shamirReconstruct` (base-251 pairs) | **IMPLEMENTED AND TESTED** | Supports arbitrary `0..=255` binary secrets across Rust, Go & JS |
| Space & NatSatCom (`LMS`/`HSS` SP 800-208, `XMSS` RFC 8391, `SDLS` + SA rekey, Beam Handover + revocation, `GF(256)` FEC; deprecated `Merkle-OTS`) | `space_satcom.py` | `space_satcom.rs` | — | — | **EXPERIMENTAL** | LMS/HSS & XMSS follow RFC 8554 / RFC 8391 / SP 800-208 SHA-256 wire formats (self-tested, uncertified); both Python & Rust persist `state_file` (`fsync`+`rename` + HMAC) before signing, while VM snapshot/backup restore risks leaf reuse without hardware NV counters |
| Energy (`IEC 62351` + SA rekey/reflection guard, `GooseSvFrameGuard`, DER Blinding, `ML-DSA-87` Microgrid Quorum) | `energy_grid.py` | `energy_grid.rs` | — | — | **EXPERIMENTAL** | Modeled on IEC 62351 / DNP3-SA / IEC 61850 GOOSE (not lab-validated against OT testbeds) |
| Telecom `SUCI-PQC` (PQ default + anti-downgrade), `TelecomCoreNetworkGuard` (3GPP TS 33.501 KDF, SQN, `ML-DSA-87` SBA, N32-f), `TESLA`, `PqDoubleRatchet` | `critical_domains.py` | `critical_domains.rs` | — | — | **EXPERIMENTAL** | Requires independent cryptanalytic & 3GPP core interop review; TESLA assumes bounded clock synchronization |
| MCP JSON-RPC & HTTP / ASGI / WSGI Gateway | `__init__.py`, `mcp_http.py`, `mcp_asgi.py` | `mcp_gateway.rs` (stdio JSON-RPC only) | — | `AbirGuardMCP` | **IMPLEMENTED AND TESTED** | Python `ThreadingHTTPServer` + PEP 3333 WSGI / ASGI 3.0 adapter (`uvicorn`/`gunicorn`), `10s` timeout, `64` global / `16` per-IP cap, closed `/audit`, mandatory auth; Rust gateway is stdio-only |
| TPM 2.0 / YubiKey / PKCS#11 HSM / Cloud KMS / Vault | `tpm2_seal.py`, `yubikey_integration.py`, `abir_hsm.py`, `cloud_kms.py`, `hashicorp_vault.py` | — | — | — | **PROVIDER-DEPENDENT** / **IMPLEMENTED WITH LIMITATIONS** | `TPM2Sealer.production_factory()` and `HSMKeyStore(backend="pkcs11")` fail closed when hardware/module drivers are unavailable |
| SGX / TrustZone / Apple SE TEEs | `hardware_enclave.py`, `native_enclave.py`, `secure_enclave_llm.py` | `confidential_computing/` | — | — | **SIMULATED** | Marked `is_simulated=True` / `IS_SIMULATED=true`; `SecureEnclaveLLM.production_factory()` fails closed unless `allow_simulated=True` |
| BB84 Quantum Key Distribution | `qkd_network.py` | `qkd/` | — | — | **SIMULATED** | Marked `is_simulated=True` / `IS_SIMULATED=true`; `Bb84Network.production_factory()` fails closed without `allow_simulated=True` |
| Blockchain Anchoring & Simulated Compliance Commitments (`CommitmentComplianceDemo`) | `zk_compliance.py` | `blockchain/` | — | — | **SIMULATED** | Hash-commitment demo (`ZkComplianceProver` deprecated alias) / in-memory ledger mock; not Groth16/Halo2 SNARK or live EVM |
| WASM Edge Targets | `wasm_edge.py` | — | — | — | **EXPERIMENTAL** | Deployment target spec manifests; not full `wasm-pack` browser PQC bundle |
