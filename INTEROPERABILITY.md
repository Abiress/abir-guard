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
| PQC Primitives (`ML-KEM`, `ML-DSA`, `SLH-DSA`) | Via `pqcrypto` 0.4.0 | Native (`ml-kem`, `fips204`, `fips205`) | Not implemented (classical only) | Provider-injected adapter |

All four SDKs verify the shared `cross_sdk_envelope` vector in automated tests (`test_nist_kat_and_cross_sdk_vectors`, `TestCrossLanguageVectorCompatibility`, and `sdk/js/abir_guard_test.js`). The Go module path is `github.com/Abiress/abir-guard/sdk/go` (`sdk/go/go.mod`).
