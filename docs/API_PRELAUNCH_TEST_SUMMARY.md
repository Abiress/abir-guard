# Abir-Guard API Pre-Launch Test Summary

**Product:** Abir-Guard Post-Quantum Agent & Vault API (`v4.3.2` codebase / `v4.4` internal validation hardening)  
**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India  
**Creator:** Abir Maheshwari (`india@aqdi.world`)  
**Execution Date (UTC):** 2026-12-14  
**Scope Notice:** Pre-audit open-source toolkit; results below reflect **internal automated checks and a local loopback TLS load test (home-made Python runner, same host as server, `k6` not used)** — **NOT** an external third-party penetration test, remote production staging deployment, or CAVP/CMVP/NSA certification.

---

## Pre-Launch Verification Checklist

| Gate | Requirement | Verified Result | Raw Evidence / Command |
|---|---|---|---|
| **Part 0 — NIST ACVP Self-Test Vectors** | Run locked NIST `ACVP-Server` Known-Answer Test vectors (`scripts/acvp_vectors.lock`: ML-KEM 240, ML-DSA & SLH-DSA subsets) | **SELF-TEST PASSED:** ML-KEM **240/240** (`Python` 30 decap + 30 ekCheck + 30 dkCheck Sec 7.3; `JS` 75 keyGen + 75 encap + 30 decap); `JS` ML-DSA (`75` keyGen, `45` det sigGen, `45` sigVer) & SLH-DSA (`120` keyGen, `168` sigVer); `Python` ML-DSA empty-ctx sigVer (`4/4`); `pqcrypto 0.4.0` SPHINCS+ R3.1 skipped for FIPS 205; **0** ACVP vectors run for AES-GCM/HKDF. **Self-run test vectors only — NOT a CAVP or CMVP certificate.** | [acvp_mlkem_kat.log](../SECURITY_TEST_LOGS/acvp_mlkem_kat.log) · [ACVP_COVERAGE.md](ACVP_COVERAGE.md) |
| **Part 0 — Hybrid AES-GCM & 1-Bit Tamper** | `ML-KEM-1024 -> HKDF-SHA384 -> AES-256-GCM` fails closed on 1-bit KEM ciphertext or GCM tag flip | **PASSED:** Valid decrypt recovers plaintext; 1-bit ML-KEM CT flip triggers implicit rejection (distinct secret -> `InvalidTag`); 1-bit tag flip raises `InvalidTag` | [acvp_mlkem_kat.log](../SECURITY_TEST_LOGS/acvp_mlkem_kat.log) · [test_prelaunch_api.py](../tests/test_prelaunch_api.py) |
| **Part 1 — BOLA (Cross-Tenant Access)** | Cross-tenant token accessing Tenant A's vault resource returns `403`/`404`, never `200` | **PASSED:** Tenant A `POST/GET /v1/vault/123` -> `200`; Tenant B `GET /v1/vault/123` -> **`403`**; Tenant B `GET /v1/vault/nonexistent-999` -> **`404`** | [owasp_api_curl.log](../SECURITY_TEST_LOGS/owasp_api_curl.log) |
| **Part 1 — Broken Authentication (JWT)** | Reject unsigned `alg:none` and expired JWTs | **PASSED:** Valid HS256 JWT -> `200`; `alg:none` JWT -> **`401`**; expired HS256 JWT -> **`401`** | [owasp_api_curl.log](../SECURITY_TEST_LOGS/owasp_api_curl.log) |
| **Part 1 — Rate Limiting & Security Headers & Error Leakage** | Return `429` past burst threshold; include HSTS/CSP/`nosniff`; return generic `400` on malformed JSON | **PASSED:** 200 rapid `curl` calls to `/v1/health` (`rate_limit=100` rpm window) yielded **91×`200` + 109×`429`** (after 9 prior calls); `HEAD /v1/health` over TLS returned `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy`; malformed JSON returned **`400`** `{"error": {"code": 400, "message": "Malformed request body"}}` | [owasp_api_curl.log](../SECURITY_TEST_LOGS/owasp_api_curl.log) |
| **Part 2 — Performance & 50-VU Concurrency** | Measure `p95` latency and error rate up to 50 concurrent users (`POST /v1/vault/protect`, TLS 1.2+ + Hybrid ML-KEM-1024) | **MEASURED ON LOOPBACK:** Local loopback TLS load test (home-made Python runner, same host as server, `k6` not used; `k6` template at [benchmarks/load_test_k6.js](../benchmarks/load_test_k6.js)): **10 VUs:** `p95 = 14.81 ms`, `914.0 rps`, `0.0%` errors (`3,656` reqs); **50 VUs:** `p95 = 77.36 ms`, `765.5 rps`, `0.0%` errors (`6,124` reqs); **50 VUs w/ default 100 rpm limit:** `100×200` then `2,706×429`, `0.0%` errors. **Production results across real networks will differ.** | [load_test_50vu.log](../SECURITY_TEST_LOGS/load_test_50vu.log) · [benchmarks/load_test_k6.js](../benchmarks/load_test_k6.js) |

---

## Reproducibility Commands

```bash
# Part 0: Official NIST ACVP FIPS 203 Vectors + Hybrid Tamper
.venv/bin/python scripts/test_mlkem_acvp.py /tmp/ML-KEM-keyGen-FIPS203.json /tmp/ML-KEM-encapDecap-FIPS203.json

# Part 1 & 2 Automated Regression Gate
.venv/bin/pytest tests/test_prelaunch_api.py -v

# Part 2 Staging Load Test with k6 (when k6 is installed on staging host)
ABIR_GUARD_URL=https://127.0.0.1:8443 ABIR_GUARD_TOKEN=<TOKEN> k6 run benchmarks/load_test_k6.js
```

> **Methodology Note:** Loopback benchmarks above ran on `127.0.0.1` on the same host (`McpHttpServer`, per-request TLS 1.2+ handshakes, home-made Python runner, `k6` not used). Production results over remote networks will differ significantly based on WAN RTT, reverse-proxy keep-alive TLS offload, `uvicorn`/`gunicorn` worker count, and hardware CPU quotas. Also note that before Part F1/F2 fixes land, plain `pip install abir-guard` without `[pqcrypto]` fell back to classical X25519 unless strict mode (`require_pq=True`) was enabled, and idle-connection floods (~300 sockets) required a per-IP connection cap + reverse proxy.
