# Hybrid KEM Combiner Security Analysis (`docs/COMBINER_ANALYSIS.md`)

**Status: INCOMPLETE (Formal IND-CCA Combiner Proof Pending External Cryptographic Review)**

> [!WARNING]
> Because this document is marked `Status: INCOMPLETE`, `abir_guard.abiratics.asl()` automatically defaults to the **safe `min` rule** (`min(PQ, classical) = 0` against a CRQC when paired with X25519) rather than crediting `max(PQ, classical)`.

---

## 1. Current Implementation in `HybridKem`

Located at [abir_guard/ml_kem.py](../abir_guard/ml_kem.py#L492-L526) (`HybridKem.derive_transcript_key`):

- Combines `ml_ss` (ML-KEM-768/1024 shared secret) and `x_ss` (HKDF-SHA256 derived X25519 shared secret) via:
  ```
  HKDF-SHA384(
      salt = b"Abir-Guard-Hybrid-KEM-v1",
      ikm  = ml_ss || x_ss,
      info = b"Abir-Guard-Hybrid-Transcript-v1|" || context || ml_pk || x_pk || ml_ct || x_ct
  )
  ```
- Verified by unit tests to fail closed when either component secret is shorter than 16 bytes and to bind both recipient public keys and ciphertexts across Python and Go (`TestHybridKEM1024X25519TranscriptBinding`).

---

## 2. Why This Document Remains `INCOMPLETE`

In Giacon–Heuer–Poettering (PKC 2018) and X-Wing (Barbosa et al., 2024), claiming that a hybrid KEM achieves `IND-CCA` security **whenever at least one component KEM is secure** requires a formal reduction under the specific key-derivation instantiation:

1. Exact security reduction for split-PRF / HKDF-SHA384 handling of fixed-length `ml_ss || x_ss` against key-substitution and malformed public-key attacks under ECDH cofactor / subgroup checks and ML-KEM implicit rejection.
2. Independent cryptographic review confirming equivalence or exact bounds relative to X-Wing / IETF `draft-ietf-tls-ecdhe-mlkem` combiners.

Until that formal proof and independent review are completed and signed off, this file **must remain `Status: INCOMPLETE`**.
