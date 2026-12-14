# Self-Hosted & Air-Gapped Deployment Guide

**Project:** Abir Guard (pre-audit open-source toolkit)  
**Target Environments:** Indian critical infrastructure, sovereign/on-prem VPCs, and disconnected SCIF/OT networks.

## 1. Zero Telemetry & Data Residency Statement

- Abir Guard collects **zero external telemetry**, phones home to **no license servers or analytics endpoints**, and requires **zero outbound internet access** at runtime.
- All keys, audit JSONL logs, and ciphertexts stay strictly within the host filesystem, local HSM/PKCS#11 module, or operator-configured private endpoints (`VAULT_ADDR` / private KMS VPC endpoints).
- `VaultTelemetry` exposes metrics strictly in-process and on the local HTTP `/metrics` endpoint.

## 2. Offline Installation (Wheelhouse)

On an internet-connected build staging host matching target OS/Python ABI:

```bash
pip download "abir-guard==4.3.1" "pqcrypto>=1.0.0" -d ./wheelhouse
(cd ./wheelhouse && sha256sum *.whl *.tar.gz > SHA256SUMS.txt)
```

Verify checksums on the air-gapped target host before offline install:

```bash
(cd ./wheelhouse && sha256sum -c SHA256SUMS.txt)
pip install --no-index --find-links=./wheelhouse abir-guard pqcrypto
```

## 3. Production Reverse Proxy + TLS Termination

The built-in `McpHttpServer` uses Python stdlib `ThreadingHTTPServer` (suitable for localhost sidecars, unit tests, and internal bridges with `max_connections` and `timeout=10s`). For shared network or internet-facing production gateways:

1. Place **TLS termination + mTLS / rate limiting** behind Nginx, Envoy, Caddy, or Kubernetes Ingress.
2. Run a dedicated WSGI/ASGI worker manager via [abir_guard/mcp_asgi.py](../abir_guard/mcp_asgi.py) (`uvicorn abir_guard.mcp_asgi:asgi_app_from_env --factory --host 127.0.0.1 --port 9090` or `gunicorn -w 4 "abir_guard.mcp_asgi:wsgi_app_from_env()"`) behind Nginx/Envoy TLS with read-only rootfs and mandatory `ABIR_GUARD_API_KEY`.
3. Never start the container with `ABIR_GUARD_ALLOW_UNAUTHENTICATED=1` outside ephemeral local tests.

```yaml
# Minimal Kubernetes / Helm sidecar snippet
env:
  - name: ABIR_GUARD_API_KEY
    valueFrom:
      secretKeyRef:
        name: abir-guard-secrets
        key: mcp-api-key
securityContext:
  runAsNonRoot: true
  runAsUser: 1000
  readOnlyRootFilesystem: true
```
