# Cross-Language Interoperability (`INTEROPERABILITY.md`)

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Canonical Vectors:** [tests/vectors/crypto_vectors.json](tests/vectors/crypto_vectors.json)

---

## Wire & Key Derivation Compatibility

| Component | Python | Rust | Go | JavaScript |
|---|---|---|---|---|
| HKDF-SHA256 Envelope KDF (`salt="Abir-Guard-Hybrid-2026"`, `info="aes-key"`) | **Exact Match** | **Optional** (`Sha3_256` default in kernel; `hashing::hkdf_derive` uses `Sha256/384/512`) | **Exact Match** | **Exact Match** |
| AES-256-GCM Envelope (12B nonce + 16B tag) | **Exact Match** | **Exact Match** | **Exact Match** | **Exact Match** |
| Canonical SHA-256 / SHA-384 / SHA-512 / SHA3-256 KATs | Verified (`test_adversarial_v36.py`) | Verified (`hashing.rs`) | Verified (`abirguard_interop_test.go`) | Verified (`abir_guard_test.js`) |
| `crypto/mlkem` (FIPS 203 `ML-KEM-768/1024`) & Hybrid `X25519 + ML-KEM-1024` | Verified (`ml_kem.py`) | Verified (`quantum_kernel.rs`) | **Native stdlib `crypto/mlkem` + `NewPQCVault` (`pqc.go`, `abirguard.go`)** | **Real FIPS 203 `NoblePQCProvider` (`ml_kem1024`) + `deriveTranscriptKey`** |
| PQC Signatures (`ML-DSA-44/65/87`) | Via `pqcrypto` 0.4.0 | Native (`fips204`) | **Native pure-Go (`circl` `mldsa44/65/87`, FIPS 204)** | **Real FIPS 204 `NoblePQCProvider` (`ml_dsa87` KAT verified!)** |
| PQC Signatures (`SLH-DSA`) | Via `pqcrypto` 0.4.0 | Native (`fips205`) | Not implemented (`SLH-DSA` in Python/Rust) | — |

All four SDKs verify `cross_sdk_envelope`, `hashes_nist_abc`, `pbkdf2_hmac_sha256`, `hybrid_transcript_kdf` (`HKDF-SHA384`), AND bit-identical NIST FIPS 204 `mldsa87_fips204` signatures ([tests/vectors/crypto_vectors.json](tests/vectors/crypto_vectors.json)). Go uses `github.com/Abiress/abir-guard/sdk/go` (Go 1.25+), and JS uses `@noble/post-quantum` `0.8.0` (Node 20.19+ / 22 LTS).
