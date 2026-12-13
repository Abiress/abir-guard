# SHA-384, SHA-512 and Quantum Computing

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari  
**Repository:** https://github.com/Abiress/abir-guard

---

## Accurate Quantum Threat Model for Hash Functions

Cryptographic hash functions (`SHA-2`, `SHA-3`, `SHAKE`) solve different security problems than public-key KEMs (`ML-KEM`) and signatures (`ML-DSA`); hashes cannot simply be "replaced" by ML-KEM.

Under quantum search bounds:
- **Preimage Resistance (Grover's Algorithm):** Quadratic speedup reduces brute-force preimage search of an $n$-bit hash from $O(2^n)$ operations to $O(2^{n/2})$ quantum evaluations. A `256`-bit output still requires $O(2^{128})$ sequential evaluations, while `384`-bit (`SHA-384`) and `512`-bit (`SHA-512`) outputs retain $O(2^{192})$ and $O(2^{256})$ preimage margins.
- **Collision Resistance (BHT vs. Parallel Classical Constraints):** Classical collision security is $O(2^{n/2})$. While BHT quantum search theoretically lowers query complexity toward $O(2^{n/3})$ with massive $O(2^{n/3})$ quantum RAM, `SHA-384` (`192`-bit classical collision bound) and `SHA-512` retain large safety margins and align directly with **NSA CNSA 2.0** guidance.

## Abir Guard Hash Subsystem (`hashing.py` & `hashing.rs`)

- **NIST Standardized Digests & XOFs:** `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-384`, `SHA3-512`, `SHAKE-128`, `SHAKE-256`.
- **Optional Non-NIST Fast Hash:** `BLAKE3` (`nist_approved=False`, `cnsa2_approved=False` — rejected cleanly when a strict NIST or CNSA 2.0 profile is active).
- **KDF Separation:** `HKDF-SHA256/384/512` and `PBKDF2-HMAC` for compliance profiles; `Argon2id` isolated to non-FIPS password storage.

Measured 1 KB digest latencies ([BENCHMARKS.md](../../BENCHMARKS.md)): `SHA-384` (`1.43 us/op`), `SHA-512` (`1.45 us/op`), `SHA3-384` (`2.46 us/op`), `SHA3-512` (`3.44 us/op`).
