# Post-Quantum Cryptography for AI Agent Infrastructure

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari  
**Repository:** https://github.com/Abiress/abir-guard

---

## Motivation: Harvest Now, Decrypt Later (HNDL)

AI agent workloads frequently archive encrypted tool transcripts, RAG indexes, and signed provenance logs for years. A passive observer collecting classical RSA or ECDH handshakes today could decrypt stored payloads once a cryptographically relevant quantum computer (CRQC) executes Shor's algorithm at scale.

## Standardized Infrastructure Approach

Rather than treating PQC as a drop-in string flag or substituting hashes for KEMs, [abir_guard/profiles.py](../../abir_guard/profiles.py) and [src/profiles.rs](../../src/profiles.rs) enforce explicit policy profiles mapped to published standards:

| Profile ID | KEM / Agreement | Signatures | AEAD | Hashing / KDF |
|---|---|---|---|---|
| `ABIR-GUARD-STANDARD` | `X25519` | `Ed25519` | `AES-256-GCM` | `SHA-256` / `HKDF-SHA256` |
| `ABIR-GUARD-HYBRID` | `ML-KEM-768` + `X25519` | `ML-DSA-65` | `AES-256-GCM` | `SHA-384` / `HKDF-SHA384` |
| `ABIR-GUARD-POST-QUANTUM` | `ML-KEM-768` / `ML-KEM-1024` | `ML-DSA-65` | `AES-256-GCM` | `SHA3-384` / `HKDF-SHA384` |
| `ABIR-GUARD-HIGH-ASSURANCE` | `ML-KEM-1024` | `ML-DSA-87` / `SLH-DSA` | `AES-256-GCM` / `GCM-SIV` | `SHA-384` / `SHA-512` |
| `ABIR-GUARD-CNSA-2.0-INTEROP` | `ML-KEM-1024` | `ML-DSA-87` | `AES-256-GCM` | `SHA-384` / `SHA-512` |

`validate_negotiation()` blocks protocol downgrades when a peer proposes a weaker cipher suite or non-PQ profile while a strict PQ policy is active.

## Measured Cost of PQ Profiles

Per [BENCHMARK_RESULTS/benchmark_v360.json](../../BENCHMARK_RESULTS/benchmark_v360.json) (Python 3.14 on Linux `x86_64` with `pqcrypto 0.4.0`), `ML-KEM-1024` encapsulation takes `65.83 us/op` and `ML-DSA-87` verification takes `175.36 us/op`, making full PQ protection practical at interactive AI agent latencies without sacrificing responsiveness.
