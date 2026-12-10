# Hybrid X25519 and ML-KEM Key Establishment

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari

Single-primitive deployments carry transition risk if either lattice hardness or classical ECDH fails unexpectedly. Abir Guard's hybrid combiner (`HybridKem.derive_transcript_key` in `ml_kem.py` and `hybrid_transcript_combine` in `quantum_kernel.rs`) combines both secrets using `HKDF-SHA384` bound strictly to length-prefixed `(context, ml_pk, x_pk, ml_ct, x_ct)`.

Modifying any public key or ciphertext header alters the transcript info input and produces an unrelated derived key; missing secrets fail closed immediately with `SecurityException`.
