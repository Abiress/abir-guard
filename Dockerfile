ARG BASE_IMAGE=python:3.12-slim
FROM ${BASE_IMAGE} AS builder

LABEL maintainer="Abir Maheshwari <india@aqdi.world>"
LABEL org.opencontainers.image.title="Abir Guard"
LABEL org.opencontainers.image.description="Open-source post-quantum cryptographic security for AI agents, encrypted memory, application secrets and infrastructure"
LABEL org.opencontainers.image.vendor="Artificial Quantum Dyson Intelligence Private Limited (AQDI)"
LABEL org.opencontainers.image.url="https://aqdi.world"
LABEL org.opencontainers.image.source="https://github.com/Abiress/abir-guard"
LABEL org.opencontainers.image.licenses="MIT"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    ABIR_GUARD_REQUIRE_PQ=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY abir_guard/ ./abir_guard/

RUN pip install --no-cache-dir ".[pqcrypto]" && \
    useradd -m -u 1000 appuser && \
    mkdir -p /data && \
    chown appuser:appuser /data

USER appuser

EXPOSE 9090

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import os, ssl, urllib.request; cert = os.environ.get('ABIR_GUARD_SSL_CERT'); key = os.environ.get('ABIR_GUARD_SSL_KEY'); scheme = 'https' if (cert and key) else 'http'; ctx = None; \
if scheme == 'https': ctx = ssl.create_default_context(cafile=os.environ.get('ABIR_GUARD_SSL_CA_CERT')) if os.environ.get('ABIR_GUARD_SSL_CA_CERT') else ssl._create_unverified_context(); hc_c = os.environ.get('ABIR_GUARD_HEALTHCHECK_CERT'); hc_k = os.environ.get('ABIR_GUARD_HEALTHCHECK_KEY'); (ctx.load_cert_chain(hc_c, hc_k) if (hc_c and hc_k) else None); \
urllib.request.urlopen(f'{scheme}://localhost:9090/health', context=ctx, timeout=5)" || exit 1

ENTRYPOINT ["python", "-c", "import os; from abir_guard.mcp_http import McpHttpServer; api_key = os.environ.get('ABIR_GUARD_API_KEY'); allow_unauth = os.environ.get('ABIR_GUARD_ALLOW_UNAUTHENTICATED', '').lower() in ('1', 'true', 'yes'); enable_ui = os.environ.get('ABIR_GUARD_ENABLE_UI', '').lower() in ('1', 'true', 'yes'); auth_metrics = os.environ.get('ABIR_GUARD_REQUIRE_AUTH_FOR_METRICS', '').lower() in ('1', 'true', 'yes'); ssl_cert = os.environ.get('ABIR_GUARD_SSL_CERT'); ssl_key = os.environ.get('ABIR_GUARD_SSL_KEY'); ssl_ca = os.environ.get('ABIR_GUARD_SSL_CA_CERT'); McpHttpServer(port=9090, public=True, api_key=api_key, allow_insecure_public=allow_unauth, ssl_cert=ssl_cert, ssl_key=ssl_key, ssl_ca_cert=ssl_ca, enable_ui=enable_ui, require_auth_for_metrics=auth_metrics).start(blocking=True)"]
