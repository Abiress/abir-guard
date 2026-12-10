# SHA-384, SHA-512 and Quantum Computing

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari

Cryptographic hashes and public-key KEMs serve fundamentally different roles: `ML-KEM` solves key establishment, not hashing. Under Grover's quantum search algorithm, generic preimage resistance halves in exponent (`2^(n/2)`), leaving `SHA-384` with a ~192-bit preimage margin and `SHA-512` with a ~256-bit margin—sufficient for CNSA 2.0 interoperability.

Abir Guard exposes standardized `SHA-2`, `SHA-3`, and `SHAKE` (`hashing.py`, `hashing.rs`), labels `BLAKE3` clearly as non-NIST/non-CNSA, and avoids unreviewed custom hash designs.
