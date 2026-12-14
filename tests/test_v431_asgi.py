"""Tests for production ASGI/WSGI MCP gateway adapter (abir_guard.mcp_asgi)."""

from __future__ import annotations

import asyncio
import json
from io import BytesIO
from typing import Any, Dict, List

import pytest

from abir_guard.mcp_asgi import (
    asgi_app_from_env,
    create_asgi_app,
    create_wsgi_app,
    wsgi_app_from_env,
)


def _call_wsgi(
    app: Any,
    method: str,
    path: str,
    *,
    headers: Dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[str, Dict[str, str], bytes]:
    environ: Dict[str, Any] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "REMOTE_ADDR": "127.0.0.1",
        "CONTENT_LENGTH": str(len(body)),
        "wsgi.input": BytesIO(body),
    }
    for k, v in (headers or {}).items():
        environ[f"HTTP_{k.upper().replace('-', '_')}"] = v
    captured: Dict[str, Any] = {}

    def start_response(status: str, resp_headers: List[tuple[str, str]]) -> None:
        captured["status"] = status
        captured["headers"] = {k.lower(): v for k, v in resp_headers}

    chunks = b"".join(app(environ, start_response))
    return str(captured["status"]), dict(captured["headers"]), chunks


def test_wsgi_mandatory_auth_audit_closed_and_rpc() -> None:
    with pytest.raises(ValueError, match="Mandatory authentication"):
        create_wsgi_app()

    app = create_wsgi_app(api_key="wsgi-secret-key", rate_limit=10)

    # /health and /ready succeed without auth
    status, hdrs, raw = _call_wsgi(app, "GET", "/health")
    assert status.startswith("200")
    assert hdrs["x-content-type-options"] == "nosniff"
    assert json.loads(raw)["status"] == "ok"

    # /audit without credentials -> 401
    status, _, _ = _call_wsgi(app, "GET", "/audit")
    assert status.startswith("401")

    # POST without Bearer -> 401
    req_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "info", "params": {}}).encode()
    status, _, _ = _call_wsgi(app, "POST", "/", body=req_body)
    assert status.startswith("401")

    # Case-insensitive Bearer succeeds
    status, hdrs, raw = _call_wsgi(
        app, "POST", "/", headers={"Authorization": "bearer wsgi-secret-key"}, body=req_body
    )
    assert status.startswith("200")
    assert json.loads(raw)["result"]["name"] == "Abir-Guard"
    assert "x-ratelimit-remaining" in hdrs

    # Non-object JSON & invalid UTF-8 yield JSON-RPC errors cleanly
    _, _, raw_list = _call_wsgi(
        app, "POST", "/", headers={"Authorization": "Bearer wsgi-secret-key"}, body=b"[]"
    )
    assert json.loads(raw_list)["error"]["code"] == -32600

    _, _, raw_bad_utf8 = _call_wsgi(
        app, "POST", "/", headers={"Authorization": "Bearer wsgi-secret-key"}, body=b"\xff\xfe"
    )
    assert json.loads(raw_bad_utf8)["error"]["code"] == -32700

    # Authenticated /audit succeeds once api_key is configured
    status, _, raw_audit = _call_wsgi(
        app, "GET", "/audit", headers={"Authorization": "Bearer wsgi-secret-key"}
    )
    assert status.startswith("200")
    assert len(json.loads(raw_audit)["log"]) >= 1


def test_asgi_gateway_roundtrip_and_oversize_rejection() -> None:
    app = create_asgi_app(api_key="asgi-secret-key", max_body=64)

    async def _run(
        method: str, path: str, hdrs: List[tuple[bytes, bytes]], body: bytes
    ) -> tuple[int, bytes]:
        events = [{"type": "http.request", "body": body, "more_body": False}]
        sent: List[Dict[str, Any]] = []

        async def receive() -> Dict[str, Any]:
            return events.pop(0) if events else {"type": "http.disconnect"}

        async def send(msg: Dict[str, Any]) -> None:
            sent.append(msg)

        scope = {
            "type": "http",
            "method": method,
            "path": path,
            "client": ("127.0.0.1", 55000),
            "headers": hdrs,
        }
        await app(scope, receive, send)
        return int(sent[0]["status"]), bytes(sent[1]["body"])

    st, raw = asyncio.run(_run("GET", "/ready", [], b""))
    assert st == 200
    assert json.loads(raw)["ready"] is True

    req = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "info", "params": {}}).encode()
    st, raw = asyncio.run(_run("POST", "/", [(b"authorization", b"BEARER asgi-secret-key")], req))
    assert st == 200
    assert json.loads(raw)["result"]["name"] == "Abir-Guard"

    # Oversize body rejected cleanly with 413
    st, _ = asyncio.run(
        _run("POST", "/", [(b"authorization", b"Bearer asgi-secret-key")], b"x" * 100)
    )
    assert st == 413


def test_asgi_wsgi_env_factories(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ABIR_GUARD_API_KEY", "env-key-123")
    monkeypatch.delenv("ABIR_GUARD_ALLOW_UNAUTHENTICATED", raising=False)
    assert callable(asgi_app_from_env())
    assert callable(wsgi_app_from_env())
