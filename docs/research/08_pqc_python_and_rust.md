# Post-Quantum Cryptography in Python and Rust

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari  
**Repository:** https://github.com/Abiress/abir-guard

---

## Multi-Language Design & Interoperability Matrix

Abir Guard pairs a native Rust core library ([src/](../../src/)) with Python orchestration ([abir_guard/](../../abir_guard/)), Go classical vault support ([sdk/go/](../../sdk/go/)), and JavaScript/Node.js support ([sdk/js/](../../sdk/js/)).

| Layer | PQC Provider | Memory Zeroization | Automated Tests |
|---|---|---|---|
| **Rust (`v3.6.0`)** | Native `ml-kem 0.3`, `fips204 0.4`, `fips205 0.5` | `zeroize` (`ZeroizeOnDrop`) | `200` release lib tests (`cargo clippy -D warnings`, `cargo audit`) |
| **Python (`3.10–3.14`)** | `pqcrypto 0.4.0` (C/PQClean) + `cryptography >= 50` | Key minimization & CRL purge | `206` unit/KAT/Hypothesis/adversarial tests + `bandit` + `mypy` |
| **Go (`sdk/go/`)** | Classical X25519 + HKDF-SHA256 + AES-256-GCM | `sync.RWMutex` write-locked purge | `14` unit (`-race`) + `FuzzDecryptDoesNotPanic` (`821k+` runs) |
| **JavaScript** | Provider-injected adapter + WebCrypto/Node `crypto` | Explicit object delete | Shared envelope KAT verification (`abir_guard_test.js`) |

## Cross-SDK Wire Alignment

Canonical test vectors in [tests/vectors/crypto_vectors.json](../../tests/vectors/crypto_vectors.json) verify exact bit-for-bit interoperability across Python, Rust, Go, and JavaScript for `HKDF-SHA256` (`salt="Abir-Guard-Hybrid-2026"`, `info="aes-key"`), 12-byte nonce + 16-byte tag `AES-256-GCM` envelopes, and NIST `SHA-256` / `SHA-384` / `SHA-512` / `SHA3-256` digests (documented in [INTEROPERABILITY.md](../../INTEROPERABILITY.md)).
