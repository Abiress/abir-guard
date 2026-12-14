# Cryptographic Benchmarks (`BENCHMARKS.md`)

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world))  
**Raw Measured Dataset:** [BENCHMARK_RESULTS/benchmark_v360.json](BENCHMARK_RESULTS/benchmark_v360.json)  
**Measurement Environment:** `Linux-7.0.0-44-generic-x86_64-with-glibc2.43` · Python `3.14.4` · `cryptography 51.0.1` · `pqcrypto 0.4.0` · UTC `2026-12-10T01:25:38Z` · Peak RSS `35,224 KB`

---

## Key Establishment & Key Sizes (Measured)

| Algorithm | PK (B) | SK (B) | CT (B) | Keygen (us/op) | Encaps / Exchange (us/op) | Decaps (us/op) |
|---|---|---|---|---|---|---|
| `X25519` | 32 | 32 | 32 | 19.65 | 20.99 | — |
| `ML-KEM-768` | 1,184 | 2,400 | 1,088 | 38.75 | 44.58 | 55.33 |
| `ML-KEM-1024` | 1,568 | 3,168 | 1,568 | 61.97 | 65.83 | 80.08 |
| `Hybrid (ML-KEM-1024 + X25519)` | 1,600 | 3,200 | 1,600 | 85.59 | 114.96 | 127.63 |

## Post-Quantum Signatures (Measured)

| Algorithm | Standard | PK (B) | SK (B) | Sig (B) | Sign (us/op) | Verify (us/op) |
|---|---|---|---|---|---|---|
| `ML-DSA-44` | FIPS 204 | 1,312 | 2,560 | 2,420 | 223.52 | 67.26 |
| `ML-DSA-65` | FIPS 204 | 1,952 | 4,032 | 3,309 | 372.91 | 106.07 |
| `ML-DSA-87` | FIPS 204 | 2,592 | 4,896 | 4,627 | 490.92 | 175.36 |
| `SLH-DSA-SHA2-128f` | FIPS 205 | 32 | 64 | 17,088 | 17,232.88 | 1,050.37 |

## Symmetric AEAD & Hashes — 1 KB Payload (Measured)

| Primitive | Operation | Latency (us/op) | Throughput (ops/s) |
|---|---|---|---|
| `AES-256-GCM` | Encrypt / Decrypt 1 KB | 0.45 / 0.45 | 2,208,780.6 / 2,220,943.9 |
| `AES-256-GCM-SIV` | Encrypt / Decrypt 1 KB | 1.88 / 1.84 | 531,355.3 / 543,014.9 |
| `ChaCha20-Poly1305` | Encrypt / Decrypt 1 KB | 0.78 / 0.74 | 1,278,204.4 / 1,349,611.5 |
| `SHA-384` | Digest 1 KB | 1.43 | 700,911.1 |
| `SHA-512` | Digest 1 KB | 1.45 | 689,682.3 |
| `SHA3-384` | Digest 1 KB | 2.46 | 406,273.3 |
| `SHA3-512` | Digest 1 KB | 3.44 | 290,917.0 |

*Note: Theoretical security levels (e.g., NIST Categories 1/3/5) are distinct from runtime latency. Measured figures reflect single-process C/Rust backend bindings invoked from Python 3.14.*

---

## Local Loopback TLS Concurrency Benchmark (Same Host, Home-Made Python Runner)

Measured via a **local loopback TLS load test (home-made Python runner, same host as server, `k6` not used)** against `McpHttpServer` on `127.0.0.1` (`POST /v1/vault/protect`, Hybrid `ML-KEM-1024` + `AES-256-GCM`, fresh TLS 1.2+ handshake per request; production results will differ — portable `k6` template in [benchmarks/load_test_k6.js](benchmarks/load_test_k6.js); raw output in [SECURITY_TEST_LOGS/load_test_50vu.log](SECURITY_TEST_LOGS/load_test_50vu.log)):

| Stage | Concurrency (VUs) | Duration | Total Requests | Throughput (RPS) | p50 (ms) | p95 (ms) | p99 (ms) | Error Rate | Statuses |
|---|---|---|---|---|---|---|---|---|---|
| Warmup (`rate_limit=100k`) | 10 VUs | 4.0s | 3,656 | 914.0 | 10.72 | 14.81 | 17.15 | 0.0% | `3,656 × 200` |
| Sustained (`rate_limit=100k`) | 50 VUs | 8.0s | 6,124 | 765.5 | 65.02 | 77.36 | 85.86 | 0.0% | `6,124 × 200` |
| Default Quota (`rate_limit=100 rpm`) | 50 VUs | 2.0s | 2,806 | 1,403.0 | 34.73 | 46.02 | 51.58 | 0.0% | `100 × 200`, `2,706 × 429` |
