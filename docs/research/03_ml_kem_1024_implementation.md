# ML-KEM-1024: Implementation and Testing

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari

Per NIST FIPS 203, `ML-KEM-1024` (Security Category 5) uses 1,568-byte encapsulation keys, 3,168-byte expanded decapsulation keys (64-byte seed representation in Rust `ml-kem`), and 1,568-byte ciphertexts yielding a 32-byte shared secret.

In Abir Guard's measured benchmark ([benchmark_v360.json](../../BENCHMARK_RESULTS/benchmark_v360.json)), `MLKEM1024` via `pqcrypto 0.4.0` executes keygen in 61.97 us, encapsulation in 65.83 us, and decapsulation in 80.08 us while enforcing a 200 ms timing watchdog (`ml_kem.py`, `quantum_kernel.rs`) and fail-closed FIPS/strict-PQ checks.
