# Hybrid X25519 and ML-KEM Key Establishment

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari  
**Repository:** https://github.com/Abiress/abir-guard

---

## Why Hybrid Key Combiners Matter

During the post-quantum transition, combining an established classical ECDH scheme (`X25519`) with a lattice KEM (`ML-KEM-1024`) ensures security holds as long as **either** primitive remains unbroken. However, naively concatenating secrets without transcript binding risks key-substitution or unknown-key-share attacks.

## Transcript-Bound Combiner Architecture

Abir Guard implements `HybridKem.derive_transcript_key()` in [abir_guard/ml_kem.py](../../abir_guard/ml_kem.py) and `hybrid_transcript_combine()` in [src/quantum_kernel.rs](../../src/quantum_kernel.rs):

1. Both `ml_ss` (`>= 16` bytes) and `x_ss` (`>= 16` bytes) are mandatory; missing either raises `SecurityException` (fail closed).
2. A length-prefixed transcript serializes the domain separator (`"Abir-Guard-Hybrid-Transcript-v1|"`), caller `context`, both public keys (`ml_pk`, `x_pk`), and both ciphertexts (`ml_ct`, `x_ct`).
3. `HKDF-SHA384` derives the final 32-byte key from `ml_ss || x_ss` using `SHA-256(transcript)` / transcript salt and info domain separation.

## Measured Latency (`v3.6.0`)

`Hybrid (ML-KEM-1024 + X25519)` in [BENCHMARKS.md](../../BENCHMARKS.md) yields:
- Public key: `1,600 B`, Ciphertext: `1,600 B`
- Keygen: `85.59 us/op`, Encapsulation: `114.96 us/op`, Decapsulation: `127.63 us/op`
