# Cross-Language SDK Feature Parity Matrix (`Python` / `Rust` / `Go` / `JS/TS`)

**Canonical KAT Vectors:** [tests/vectors/crypto_vectors.json](../tests/vectors/crypto_vectors.json)  
**Envelope v2 AAD Vectors:** [tests/vectors/envelope_v2_vectors.json](../tests/vectors/envelope_v2_vectors.json)

| Capability | Python (`abir_guard`) | Rust (`abir_guard` crate) | Go (`sdk/go`) | JavaScript/TS (`sdk/js`) |
|---|---|---|---|---|
| **Default Hybrid / PQC KEM Vault** | `Vault()` (`use_pq=True` default, fallback warning if no `pqcrypto`) | `Vault` + `quantum_kernel` (`ml-kem` 0.3 + HKDF-SHA384) | `NewPQCVault()` (`crypto/mlkem` + X25519 + HKDF-SHA384) | `AbirGuard` + `NoblePQCProvider` (`@noble/post-quantum`) |
| **ML-KEM-512 / 768 / 1024 (FIPS 203)** | `MLKEM512/768/1024` (`pqcrypto` 0.4.x & 1.0.x compat) | `ml_kem_keygen_param` / `encapsulate` / `decapsulate` | `MLKEM768` & `MLKEM1024` (`crypto/mlkem`) | `NoblePQCProvider` (`ml_kem512/768/1024`) |
| **ML-DSA-44 / 65 / 87 (FIPS 204)** | `PqcSigner` (`pqcrypto` 0.4.x & 1.0.x) | `pqc_signatures` (`fips204`) | `circl/sign/mldsa` (`44/65/87`) | `NoblePQCProvider` (`ml_dsa44/65/87`) |
| **SLH-DSA (FIPS 205)** | `PqcSigner("SLH-DSA-*")` | `pqc_signatures` (`fips205`) | Planned | `NoblePQCProvider` (`generateSlhDsaKeyPair` / `slhDsaSign` / `slhDsaVerify`) |
| **Hybrid Transcript KDF (`HKDF-SHA384`)** | `HybridKem.derive_transcript_key` | `hybrid_transcript_combine` | `DeriveTranscriptKey` | `deriveTranscriptKey` |
| **Envelope v2 Metadata AAD (`Ciphertext`)** | `v2` default + `v1` compat | App-layer AAD + `PersistentVault` | Envelope AAD via AES-GCM | `AuthenticatedEnvelope` |
| **Versioned Key Rotation & CRL** | `KeyRotationManager` + `RevocationList` | `rotation.rs` + `revocation.rs` | `RevokeKey`, `RotateKey`, versioned keys | Vault keys |
| **Shamir Secret Sharing (`GF(251)`)** | `MultiAgentKeySharing` (521-bit prime) | `shamir.rs` (base-251 pairs) + `advanced_secret_sharing.rs` | `ShamirSplit` / `ShamirReconstruct` (`shamir.go`, base-251 pairs) | `shamirSplit` / `shamirReconstruct` (base-251 pairs) |
| **MCP Gateway (JSON-RPC / HTTP / Security)** | `McpServer`, `McpHttpServer`, `mcp_asgi.py` (ASGI/WSGI), `mcp_security.py`, `secret_broker.py` | `mcp_gateway.rs` (JSON-RPC stdio/server) | Planned | `AbirGuardMCP` HTTP client |
| **CLI (`scan`, `init`, `protect-file`, `verify-audit`)** | `abir-guard` CLI | `abir_guard` binary (`init`, `encrypt`, `shamir-*`, `mldsa-*`, `mcp-server`) | Planned | Planned |
