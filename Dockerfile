FROM python:3.12-slim AS builder

LABEL maintainer="Abir Maheshwari <india@aqdi.world>"
LABEL org.opencontainers.image.title="Abir Guard"
LABEL org.opencontainers.image.description="Open-source post-quantum cryptographic security for AI agents, encrypted memory, application secrets and infrastructure"
LABEL org.opencontainers.image.vendor="Artificial Quantum Dyson Intelligence Private Limited (AQDI)"
LABEL org.opencontainers.image.url="https://aqdi.world"
LABEL org.opencontainers.image.source="https://github.com/Abiress/abir-guard"
LABEL org.opencontainers.image.licenses="MIT"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY abir_guard/ ./abir_guard/

RUN pip install --no-cache-dir . && \
    useradd -m -u 1000 appuser && \
    mkdir -p /data && \
    chown appuser:appuser /data

USER appuser

EXPOSE 9090

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:9090/health')" || exit 1

ENTRYPOINT ["python", "-c", "\
    from abir_guard.mcp_http import McpHttpServer;\
    import os;\
    api_key = os.environ.get('ABIR_GUARD_API_KEY');\
    allow_unauth = os.environ.get('ABIR_GUARD_ALLOW_UNAUTHENTICATED', '').lower() in ('1', 'true');\
    server = McpHttpServer(port=9090, public=True, api_key=api_key, allow_insecure_public=allow_unauth);\
    server.start(blocking=True)\
    "]
