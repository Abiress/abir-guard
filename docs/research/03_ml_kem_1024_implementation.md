# ML-KEM-1024: Implementation and Testing

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari  
**Repository:** https://github.com/Abiress/abir-guard

---

## Specification Overview (NIST FIPS 203)

ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism), standardized in NIST FIPS 203, provides IND-CCA2 key establishment. Abir Guard exposes all three standardized parameter sets in [abir_guard/ml_kem.py](../../abir_guard/ml_kem.py) and [src/quantum_kernel.rs](../../src/quantum_kernel.rs):

- `ML-KEM-512` (NIST Category 1)
- `ML-KEM-768` (NIST Category 3)
- `ML-KEM-1024` (NIST Category 5; prioritized for `ABIR-GUARD-HIGH-ASSURANCE` and `ABIR-GUARD-CNSA-2.0-INTEROP`)

Measured wire sizes and single-process latencies from [benchmarks/run_benchmarks](../../BENCHMARKS.md):

| Algorithm | PK (B) | SK (B) | CT (B) | Keygen (`us/op`) | Encaps (`us/op`) | Decaps (`us/op`) |
|---|---|---|---|---|---|---|
| `ML-KEM-768` | 1,184 | 2,400 | 1,088 | 38.75 | 44.58 | 55.33 |
| `ML-KEM-1024` | 1,568 | 3,168 | 1,568 | 61.97 | 65.83 | 80.08 |

## Implementation Guardrails

1. **Strict `require_pq=True` Default:** Constructing `MLKEM1024()`, `MLKEM768()`, or `MLKEM512()` fails closed with `SecurityException` if `pqcrypto` bindings are missing unless `require_pq=False` is explicitly passed.
2. **All-Instance Strict Gate:** `MLKEM1024.enable_fips_mode(True)` blocks classical X25519 dispatch across existing `require_pq=False` instances in `keygen()`, `encapsulate()`, and `decapsulate()`.
3. **200 ms Latency Watchdog:** Both `encapsulate()` and `decapsulate()` enforce `HANDSHAKE_TIMEOUT = 0.200` seconds via `time.perf_counter()` and raise `SecurityException` on anomalous slowdowns.
4. **Adversarial & KAT Coverage:** [tests/test_adversarial_v36.py](../../tests/test_adversarial_v36.py) validates length mismatches, implicit-rejection output on tampered ciphertexts (`ss != corrupted_ss`), and strict policy failures.
