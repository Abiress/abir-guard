# ML-DSA-87: Post-Quantum Digital Signatures

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari

NIST FIPS 204 specifies Module-Lattice-Based Digital Signatures (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`). `ML-DSA-87` targets Security Category 5 (`pk = 2,592 B`, `sk = 4,896 B`, `sig = 4,627 B`) and aligns with NSA CNSA 2.0 parameter recommendations alongside `SLH-DSA` (FIPS 205) for hash-based diversity.

Abir Guard provides both Python (`PqcSigner`) and Rust (`fips204`/`fips205` in `pqc_signatures.rs`) implementations with zero silent classical fallback when PQC libraries are absent (`BENCHMARKS.md`: `490.92 us/sign`, `175.36 us/verify`).
