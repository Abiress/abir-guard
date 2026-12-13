# ML-DSA-87: Post-Quantum Digital Signatures

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari  
**Repository:** https://github.com/Abiress/abir-guard

---

## Standardized Signature Suite (NIST FIPS 204 & 205)

Abir Guard separates post-quantum signature generation from KEM/AEAD pipelines in [abir_guard/pqc_signatures.py](../../abir_guard/pqc_signatures.py) (backed by `pqcrypto` 0.4.0) and [src/pqc_signatures.rs](../../src/pqc_signatures.rs) (backed by Rust crates `fips204` `0.4` and `fips205` `0.5`):

- **NIST FIPS 204 (`ML-DSA`):** `ML-DSA-44` (Cat 2), `ML-DSA-65` (Cat 3), `ML-DSA-87` (Cat 5, CNSA 2.0 aligned).
- **NIST FIPS 205 (`SLH-DSA`):** Stateless hash-based fallback/diversity option (`SLH-DSA-SHA2-128f/s`, `192f`, `256f`, `SHAKE-128f/256f`).
- **NIST FIPS 206 (`FN-DSA`):** Deferred (`NOT IMPLEMENTED` in [SECURITY_CAPABILITIES.md](../../SECURITY_CAPABILITIES.md)) until NIST finalizes the standard.

## Measured Sizes & Throughput (`v3.6.0`)

From [BENCHMARK_RESULTS/benchmark_v360.json](../../BENCHMARK_RESULTS/benchmark_v360.json):

| Algorithm | PK (B) | SK (B) | Signature (B) | Sign (`us/op`) | Verify (`us/op`) |
|---|---|---|---|---|---|
| `ML-DSA-44` | 1,312 | 2,560 | 2,420 | 223.52 | 67.26 |
| `ML-DSA-65` | 1,952 | 4,032 | 3,309 | 372.91 | 106.07 |
| `ML-DSA-87` | 2,592 | 4,896 | 4,627 | 490.92 | 175.36 |
| `SLH-DSA-SHA2-128f` | 32 | 64 | 17,088 | 17,232.88 | 1,050.37 |

`PqcSigner` fails closed (`PqcSignatureError`) whenever `pqcrypto` is absent rather than downgrading silently to Ed25519 or HMAC, and tests verify bit-flip rejection on both signatures and messages.
