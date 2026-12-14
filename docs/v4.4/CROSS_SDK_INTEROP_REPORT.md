# Cross-SDK Interoperability Report (Workstream B)

**SDKs Evaluated:** Python (`abir_guard/`), Rust (`src/`), Go (`sdk/go/`), JavaScript (`sdk/js/`)

## Capability & Serialization Interop Matrix

| Capability / Vector | Python | Rust | Go | JS | Interop Test Evidence |
|---|---|---|---|---|---|
| **Envelope Format (`AES-256-GCM` + `HKDF-SHA256`)** | Yes | Yes | Yes | Yes | `tests/vectors/crypto_vectors.json#cross_sdk_envelope` passes in all 4 SDKs |
| **Hybrid Transcript KDF (`HKDF-SHA384`)** | Yes | Yes | Yes | Yes | Exact match (`7a716d0304730082...`) across Python, Rust, Go, JS |
| **`ML-KEM-1024` (FIPS 203)** | `pqcrypto`/`liboqs` | `ml-kem 0.3` | `crypto/mlkem` | `@noble/post-quantum` | Key sizes & malformed-key validation verified across all 4 SDKs |
| **`ML-DSA-87` (FIPS 204)** | `pqcrypto` | `fips204` | `circl` | `@noble/post-quantum` | Python-signed KAT verified directly by Rust, Go, and JS |
| **`SLH-DSA` (FIPS 205)** | `pqcrypto` | `fips205` | — (Not in Go SDK) | `@noble/post-quantum` | Documented Go omission; verified in Python/Rust/JS |
| **`GF(251)` Base-251 Shamir (`0..=255` keys)** | 521-bit prime `MultiAgentKeySharing` | `shamir.rs` (`try_reconstruct`) | `shamir.go` (`>=2` shares, `<251`) | `shamirSplit`/`shamirReconstruct` | Fixed identical `2*len` base-251 pair encoding across Rust, Go, and JS; rejects `<2` shares and `>=251` elements consistently |
| **Known SDK Parity Limits** | `HybridEncryptor` uses `HKDF-SHA256`; Go `NewPQCVault` uses `HKDF-SHA384` | `HybridEncryptor` in `quantum_kernel.rs` uses `Hkdf::<Sha3_256>` vs SHA-256 in Python/Go/JS | Lacks `SLH-DSA` & HTTP MCP server | Browser/Node client SDK only | Explicitly tracked; cross-SDK canonical envelopes use `HKDF-SHA256` |
