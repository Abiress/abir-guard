"""
Abir-Guard: Production ASGI 3.0 & WSGI (PEP 3333) MCP Gateway Adapter.

Allows deploying Abir-Guard behind uvicorn, hypercorn, gunicorn, or reverse-proxy
TLS termination (Nginx/Envoy/Caddy) while enforcing identical security controls
to ``McpHttpServer``:
- Mandatory API key or OAuth 2.1 Bearer authentication (opt-out only via
  ``allow_unauthenticated=True`` for ephemeral local development)
- Per-IP and per-key rate limiting
- Closed ``GET /audit`` (401 unless credentials configured and presented)
- ``GET /health``, ``GET /ready``, and Prometheus ``GET /metrics``
- Max body size cap (1 MB), strict UTF-8 & JSON-object validation (-32700 / -32600)
- Secret-redacting audit log and strict response headers
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections import deque
from typing import Any, Awaitable, Callable, Deque, Dict, Iterable, List, Optional, Tuple

from . import VERSION, McpServer
from .mcp_http import (
    DEFAULT_RATE_LIMIT,
    MAX_BODY_SIZE,
    AuthValidator,
    OAuth21TokenValidator,
    RateLimiter,
)

_SECURITY_HEADERS: Tuple[Tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Cache-Control", "no-store"),
)

_STATUS_TEXT = {
    200: "200 OK",
    400: "400 Bad Request",
    401: "401 Unauthorized",
    405: "405 Method Not Allowed",
    413: "413 Payload Too Large",
    429: "429 Too Many Requests",
}


class _McpGatewayCore:
    """Shared authentication, rate-limiting, metrics, and JSON-RPC dispatcher."""

    def __init__(
        self,
        *,
        api_key: Optional[str] = None,
        oauth2_validator: Optional[OAuth21TokenValidator] = None,
        allow_unauthenticated: bool = False,
        rate_limit: int = DEFAULT_RATE_LIMIT,
        per_key_rate_limit: Optional[int] = None,
        max_body: int = MAX_BODY_SIZE,
        mcp_server: Optional[McpServer] = None,
    ) -> None:
        has_auth = bool(api_key) or (oauth2_validator is not None)
        if not has_auth and not allow_unauthenticated:
            raise ValueError(
                "Mandatory authentication enabled by default: provide api_key or "
                "oauth2_validator, or pass allow_unauthenticated=True for local dev only."
            )
        self.mcp = mcp_server or McpServer()
        self.auth = AuthValidator(api_key)
        self.oauth2_validator = oauth2_validator
        self.rate_limiter = RateLimiter(rate_limit)
        self.per_key_limiter = RateLimiter(
            per_key_rate_limit if per_key_rate_limit is not None else rate_limit
        )
        self.max_body = max_body
        self.start_time = time.time()
        self.audit_log: Deque[Dict[str, Any]] = deque(maxlen=1000)
        self.metrics: Dict[str, int] = {
            "requests_total": 0,
            "auth_failures_total": 0,
            "rate_limited_total": 0,
        }

    @staticmethod
    def _extract_token(headers: Dict[str, str]) -> Optional[str]:
        auth_header = headers.get("authorization", "")
        parts = auth_header.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
        api_key = headers.get("x-api-key")
        return api_key.strip() if api_key else None

    def _authenticate(self, headers: Dict[str, str]) -> Tuple[bool, str]:
        token = self._extract_token(headers)
        if self.oauth2_validator is not None:
            claims = self.oauth2_validator.validate(token)
            if claims is not None:
                sub = str(claims.get("sub", "oauth"))
                return True, f"oauth:{hashlib.sha256(sub.encode()).hexdigest()[:12]}"
            if not self.auth._valid_keys:
                return False, "invalid_oauth_token"

        if self.auth._valid_keys:
            if token and self.auth.validate(token):
                return True, f"key:{hashlib.sha256(token.encode()).hexdigest()[:12]}"
            return False, "invalid_api_key"
        return True, "anon"

    def _has_credentials_configured(self) -> bool:
        return bool(self.auth._valid_keys) or (self.oauth2_validator is not None)

    def _record_audit(self, event: str, client_ip: str, success: bool, details: str = "") -> None:
        self.audit_log.append(
            {
                "timestamp": time.time(),
                "event": event,
                "client_ip": client_ip,
                "success": success,
                "details": details[:200],
            }
        )

    @staticmethod
    def _json_response(
        status: int,
        payload: Dict[str, Any],
        extra_headers: Optional[List[Tuple[str, str]]] = None,
    ) -> Tuple[int, List[Tuple[str, str]], bytes]:
        body = json.dumps(payload).encode("utf-8")
        headers: List[Tuple[str, str]] = [
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
            *_SECURITY_HEADERS,
        ]
        if extra_headers:
            headers.extend(extra_headers)
        return status, headers, body

    @staticmethod
    def _rpc_error(
        code: int, message: str, status: int = 200
    ) -> Tuple[int, List[Tuple[str, str]], bytes]:
        return _McpGatewayCore._json_response(
            status,
            {"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}},
        )

    def handle_get(
        self, path: str, headers: Dict[str, str], client_ip: str
    ) -> Tuple[int, List[Tuple[str, str]], bytes]:
        if path == "/health":
            return self._json_response(
                200,
                {
                    "status": "ok",
                    "version": VERSION,
                    "name": "Abir-Guard MCP",
                    "uptime_seconds": round(time.time() - self.start_time, 2),
                },
            )
        if path == "/ready":
            return self._json_response(200, {"ready": True, "version": VERSION})
        if path == "/metrics":
            body = (
                "# TYPE abir_guard_http_requests_total counter\n"
                f"abir_guard_http_requests_total {self.metrics['requests_total']}\n"
                "# TYPE abir_guard_auth_failures_total counter\n"
                f"abir_guard_auth_failures_total {self.metrics['auth_failures_total']}\n"
                "# TYPE abir_guard_rate_limited_total counter\n"
                f"abir_guard_rate_limited_total {self.metrics['rate_limited_total']}\n"
                "# TYPE abir_guard_audit_entries gauge\n"
                f"abir_guard_audit_entries {len(self.audit_log)}\n"
            ).encode("utf-8")
            hdrs = [
                ("Content-Type", "text/plain; version=0.0.4; charset=utf-8"),
                ("Content-Length", str(len(body))),
                *_SECURITY_HEADERS,
            ]
            return 200, hdrs, body
        if path == "/audit":
            authed, _ = self._authenticate(headers)
            if self._has_credentials_configured() and authed:
                return self._json_response(200, {"log": list(self.audit_log)[-100:]})
            self.metrics["auth_failures_total"] += 1
            self._record_audit("audit_auth_failed", client_ip, False)
            return self._json_response(401, {"error": "Unauthorized"})
        return self._rpc_error(-32601, "Method not found")

    def handle_post(
        self, headers: Dict[str, str], body: bytes, client_ip: str
    ) -> Tuple[int, List[Tuple[str, str]], bytes]:
        self.metrics["requests_total"] += 1
        authed, key_bucket = self._authenticate(headers)
        if not authed:
            self.metrics["auth_failures_total"] += 1
            self._record_audit("auth_failed", client_ip, False)
            return self._json_response(401, {"error": "Unauthorized"})

        allowed, remaining = self.rate_limiter.is_allowed(client_ip)
        key_allowed, key_rem = self.per_key_limiter.is_allowed(key_bucket)
        if not (allowed and key_allowed):
            self.metrics["rate_limited_total"] += 1
            self._record_audit("rate_limited", client_ip, False, key_bucket)
            return self._json_response(429, {"error": "Rate limit exceeded"})
        remaining = min(remaining, key_rem)

        if len(body) > self.max_body:
            self._record_audit("body_too_large", client_ip, False, f"size={len(body)}")
            return self._json_response(
                413, {"error": {"code": 413, "message": "Request body too large (max 1MB)"}}
            )

        try:
            request = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._record_audit("parse_error", client_ip, False, str(exc))
            return self._rpc_error(-32700, f"Parse error: {exc}")

        if not isinstance(request, dict):
            self._record_audit("invalid_request_type", client_ip, False, type(request).__name__)
            return self._rpc_error(-32600, "Invalid Request: expected JSON object")

        response = self.mcp.handle(request)
        self._record_audit(
            "mcp_request",
            client_ip,
            "error" not in response,
            str(request.get("method", "unknown")),
        )
        return self._json_response(
            200,
            response,
            extra_headers=[("X-RateLimit-Remaining", str(remaining))],
        )

    def handle_request(
        self, method: str, path: str, headers: Dict[str, str], body: bytes, client_ip: str
    ) -> Tuple[int, List[Tuple[str, str]], bytes]:
        m = method.upper()
        if m == "GET":
            return self.handle_get(path, headers, client_ip)
        if m == "POST":
            return self.handle_post(headers, body, client_ip)
        return self._json_response(405, {"error": "Method Not Allowed"})


def _normalize_wsgi_headers(environ: Dict[str, Any]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for k, v in environ.items():
        if k.startswith("HTTP_"):
            headers[k[5:].lower().replace("_", "-")] = str(v)
    if "CONTENT_TYPE" in environ:
        headers["content-type"] = str(environ["CONTENT_TYPE"])
    if "CONTENT_LENGTH" in environ and str(environ["CONTENT_LENGTH"]):
        headers["content-length"] = str(environ["CONTENT_LENGTH"])
    return headers


def create_wsgi_app(
    *,
    api_key: Optional[str] = None,
    oauth2_validator: Optional[OAuth21TokenValidator] = None,
    allow_unauthenticated: bool = False,
    rate_limit: int = DEFAULT_RATE_LIMIT,
    per_key_rate_limit: Optional[int] = None,
    max_body: int = MAX_BODY_SIZE,
    mcp_server: Optional[McpServer] = None,
) -> Callable[[Dict[str, Any], Callable[..., Any]], Iterable[bytes]]:
    """Build a PEP 3333 WSGI callable for gunicorn / uWSGI deployments."""
    core = _McpGatewayCore(
        api_key=api_key,
        oauth2_validator=oauth2_validator,
        allow_unauthenticated=allow_unauthenticated,
        rate_limit=rate_limit,
        per_key_rate_limit=per_key_rate_limit,
        max_body=max_body,
        mcp_server=mcp_server,
    )

    def wsgi_app(environ: Dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        method = str(environ.get("REQUEST_METHOD", "GET"))
        path = str(environ.get("PATH_INFO", "/"))
        client_ip = str(environ.get("REMOTE_ADDR", "unknown"))
        headers = _normalize_wsgi_headers(environ)

        body = b""
        if method.upper() == "POST":
            try:
                content_length = int(environ.get("CONTENT_LENGTH") or 0)
            except ValueError:
                status, resp_headers, resp_body = core._rpc_error(-32600, "Invalid Content-Length")
                start_response(_STATUS_TEXT.get(status, f"{status} Error"), resp_headers)
                return [resp_body]
            if content_length > core.max_body:
                status, resp_headers, resp_body = core._json_response(
                    413, {"error": {"code": 413, "message": "Request body too large (max 1MB)"}}
                )
                start_response(_STATUS_TEXT[status], resp_headers)
                return [resp_body]
            wsgi_input = environ.get("wsgi.input")
            if wsgi_input is not None and content_length > 0:
                body = wsgi_input.read(content_length)

        status, resp_headers, resp_body = core.handle_request(
            method, path, headers, body, client_ip
        )
        start_response(_STATUS_TEXT.get(status, f"{status} Error"), resp_headers)
        return [resp_body]

    return wsgi_app


def create_asgi_app(
    *,
    api_key: Optional[str] = None,
    oauth2_validator: Optional[OAuth21TokenValidator] = None,
    allow_unauthenticated: bool = False,
    rate_limit: int = DEFAULT_RATE_LIMIT,
    per_key_rate_limit: Optional[int] = None,
    max_body: int = MAX_BODY_SIZE,
    mcp_server: Optional[McpServer] = None,
) -> Callable[
    [Dict[str, Any], Callable[..., Awaitable[Dict[str, Any]]], Callable[..., Awaitable[None]]],
    Awaitable[None],
]:
    """Build an ASGI 3.0 async callable for uvicorn / hypercorn deployments."""
    core = _McpGatewayCore(
        api_key=api_key,
        oauth2_validator=oauth2_validator,
        allow_unauthenticated=allow_unauthenticated,
        rate_limit=rate_limit,
        per_key_rate_limit=per_key_rate_limit,
        max_body=max_body,
        mcp_server=mcp_server,
    )

    async def asgi_app(
        scope: Dict[str, Any],
        receive: Callable[[], Awaitable[Dict[str, Any]]],
        send: Callable[[Dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            return
        method = str(scope.get("method", "GET"))
        path = str(scope.get("path", "/"))
        client = scope.get("client")
        client_ip = str(client[0]) if isinstance(client, (list, tuple)) and client else "unknown"
        headers = {
            k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", ())
        }

        body = b""
        if method.upper() == "POST":
            chunks: List[bytes] = []
            total = 0
            more_body = True
            while more_body:
                event = await receive()
                if event.get("type") == "http.disconnect":
                    return
                chunk = bytes(event.get("body", b""))
                total += len(chunk)
                if total > core.max_body:
                    status, resp_headers, resp_body = core._json_response(
                        413, {"error": {"code": 413, "message": "Request body too large (max 1MB)"}}
                    )
                    await _send_asgi(send, status, resp_headers, resp_body)
                    return
                chunks.append(chunk)
                more_body = bool(event.get("more_body", False))
            body = b"".join(chunks)

        status, resp_headers, resp_body = core.handle_request(
            method, path, headers, body, client_ip
        )
        await _send_asgi(send, status, resp_headers, resp_body)

    return asgi_app


async def _send_asgi(
    send: Callable[[Dict[str, Any]], Awaitable[None]],
    status: int,
    headers: List[Tuple[str, str]],
    body: bytes,
) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(k.lower().encode("latin1"), v.encode("latin1")) for k, v in headers],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


def asgi_app_from_env() -> Any:
    """Factory entrypoint for ``uvicorn abir_guard.mcp_asgi:asgi_app_from_env --factory``."""
    return create_asgi_app(
        api_key=os.environ.get("ABIR_GUARD_API_KEY"),
        allow_unauthenticated=os.environ.get("ABIR_GUARD_ALLOW_UNAUTHENTICATED", "").lower()
        in ("1", "true"),
    )


def wsgi_app_from_env() -> Any:
    """Factory entrypoint for ``gunicorn 'abir_guard.mcp_asgi:wsgi_app_from_env()'``."""
    return create_wsgi_app(
        api_key=os.environ.get("ABIR_GUARD_API_KEY"),
        allow_unauthenticated=os.environ.get("ABIR_GUARD_ALLOW_UNAUTHENTICATED", "").lower()
        in ("1", "true"),
    )
