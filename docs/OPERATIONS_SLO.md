# Operations, Measured HTTP Load Methodology, SLO & Upgrade/Rollback Runbook

**Project:** Abir Guard (pre-audit open-source toolkit)  
**Benchmark Script:** `benchmarks/http_load_test.py`  
**Measured Artifact:** `BENCHMARK_RESULTS/http_load_v430.json`

## 1. HTTP Gateway Load & Resilience Methodology

`benchmarks/http_load_test.py` spins up a local authenticated `McpHttpServer(port=0, rate_limit=10000, max_connections=64)` and executes:
1. **Sequential Throughput Burst:** Authenticated `POST /` JSON-RPC `info` requests measuring requests/sec, p50, and p95 latency.
2. **Concurrent Soak + Idle-Socket Interference:** Concurrent worker threads issue valid `encrypt`/`decrypt` requests while background idle TCP sockets sit open (`0` bytes sent) to confirm zero head-of-line DoS freeze.
3. **Malformed Input Stress:** Unauthenticated floods (`401`), invalid UTF-8 (`-32700`), negative `Content-Length` (`400`), and array/scalar JSON (`-32600`) asserting `0` crashes and `/health == 200` afterward.

> Published numbers in `BENCHMARK_RESULTS/http_load_v430.json` are local loopback measurements (`127.0.0.1`), not internet-scale WAN capacity claims. Place gunicorn/uvicorn + nginx/Envoy TLS termination in front of external endpoints.

## 2. Target Service-Level Objectives (Self-Hosted Sidecar Reference)

- **Liveness/Readiness (`GET /health`, `GET /ready`):** `< 10 ms` p95 on localhost while idle connections are present (`<= max_connections`).
- **Vault Encrypt/Decrypt (`POST /`):** `< 50 ms` p95 for `<= 4 KB` payloads on x86_64/arm64 hosts with AES-NI.
- **Availability Budget:** Fail closed (`401`/`429`/`5xx`) rather than dropping into unauthenticated mode.

## 3. Upgrade & Rollback Procedure

1. **Pre-Upgrade Backup:** Export encrypted key store backups and archive append-only `SignedAuditLog` JSONL + public keys before upgrading (`sha256sum` verified).
2. **Zero-Downtime Profile Migration (`v4.2` -> `v4.3`):** Existing `envelope_version=1` ciphertexts remain readable by `v4.3.0`; call `vault.migrate_ciphertext(hybrid_vault, key_id, ct)` incrementally before retiring legacy keys.
3. **Safe Rollback:** Pin prior wheel SHA (`abir_guard-4.2.2-py3-none-any.whl`) and ensure any `v4.3` ciphertexts written under `envelope_version=2` + `X25519-KEM-v2` are only rolled back if targeting `v4.2.2` (which also reads `v2` AAD, though `X25519-KEM-v2` info requires `v4.3+` on classical fallback paths).
