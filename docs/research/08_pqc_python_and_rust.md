# Post-Quantum Cryptography in Python and Rust

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari

Python dominates AI agent orchestration while Rust delivers memory-safe systems execution and explicit `zeroize` key wiping. Abir Guard pairs both languages cleanly: Rust (`ml-kem`, `fips204`, `fips205`, `aes-gcm`, `aes-gcm-siv`, `ring`) compiles natively without external shared libraries, while Python pairs `cryptography 51.0+` with PQClean-backed `pqcrypto 0.4.0`.

Shared envelope test vectors in [crypto_vectors.json](../../tests/vectors/crypto_vectors.json) guarantee identical HKDF-SHA256 / AES-256-GCM behavior across Python, Rust, Go, and JavaScript.
