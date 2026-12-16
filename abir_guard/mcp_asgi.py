"""
Abir-Guard: Production ASGI 3.0 & WSGI (PEP 3333) MCP Gateway Adapter.

Allows deploying Abir-Guard behind uvicorn, hypercorn, gunicorn, or reverse-proxy
TLS termination (Nginx/Envoy/Caddy) while enforcing aligned security controls
with ``McpHttpServer``:
- Mandatory API key or OAuth 2.1 Bearer authentication before body buffering
- Per-IP (with optional trusted proxy XFF resolution) and per-key rate limiting
- Closed ``GET /audit`` (401 unless credentials configured and presented)
- ``GET /health``, ``GET /ready``, and Prometheus ``GET /metrics``
- Max body size cap (1 MB), negative Content-Length rejection, strict UTF-8 / JSON
  object validation (-32700 / -32600), bounded ASGI receive timeout
- Thread-safe hash-chained audit entries with ``redact_secrets()`` sanitization
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import threading
import time
from collections import deque
from typing import Any, Awaitable, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple

from . import VERSION, McpServer
from .mcp_http import (
    DEFAULT_RATE_LIMIT,
    DEFAULT_SOCKET_TIMEOUT,
    MAX_BODY_SIZE,
    RATE_WINDOW,
    AuthValidator,
    OAuth21TokenValidator,
    RateLimiter,
    check_csrf_headers,
    redact_secrets,
    validate_host_header,
)

_SECURITY_HEADERS: Tuple[Tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Cache-Control", "no-store"),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
)

_STATUS_TEXT = {
    200: "200 OK",
    400: "400 Bad Request",
    401: "401 Unauthorized",
    403: "403 Forbidden",
    404: "404 Not Found",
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
        tenant_keys: Optional[Dict[str, str]] = None,
        allow_unauthenticated: bool = False,
        rate_limit: int = DEFAULT_RATE_LIMIT,
        per_key_rate_limit: Optional[int] = None,
        max_body: int = MAX_BODY_SIZE,
        mcp_server: Optional[McpServer] = None,
        trusted_proxy_ips: Optional[Iterable[str]] = None,
        request_timeout: float = DEFAULT_SOCKET_TIMEOUT,
        require_auth_for_metrics: bool = False,
        enable_ui: bool = False,
        allowed_hosts: Optional[Iterable[str]] = None,
    ) -> None:
        self.tenant_keys: Dict[str, str] = dict(tenant_keys or {})
        has_auth = bool(api_key) or bool(self.tenant_keys) or (oauth2_validator is not None)
        if not has_auth and not allow_unauthenticated:
            raise ValueError(
                "Mandatory authentication enabled by default: provide api_key or "
                "oauth2_validator, or pass allow_unauthenticated=True for local dev only."
            )
        self.mcp = mcp_server or McpServer()
        self.auth = AuthValidator(api_key, extra_keys=self.tenant_keys.keys())
        self.oauth2_validator = oauth2_validator
        self.rate_limiter = RateLimiter(rate_limit)
        self.per_key_limiter = RateLimiter(
            per_key_rate_limit if per_key_rate_limit is not None else rate_limit
        )
        self.max_body = max_body
        self.trusted_proxy_ips: Set[str] = {
            str(ipaddress.ip_address(ip.strip())) for ip in (trusted_proxy_ips or ()) if ip.strip()
        }
        self.request_timeout = request_timeout
        self.require_auth_for_metrics = require_auth_for_metrics
        self.enable_ui = enable_ui
        self.allowed_hosts: Optional[Set[str]] = (
            set(allowed_hosts) if allowed_hosts is not None else None
        )
        self.start_time = time.time()
        self._lock = threading.Lock()
        self.audit_log: Deque[Dict[str, Any]] = deque(maxlen=1000)
        self.metrics: Dict[str, int] = {
            "requests_total": 0,
            "auth_failures_total": 0,
            "rate_limited_total": 0,
        }

    def resolve_client_ip(self, peer_ip: str, headers: Dict[str, str]) -> str:
        """Resolve real client IP using rightmost untrusted X-Forwarded-For hop."""
        if self.trusted_proxy_ips and peer_ip in self.trusted_proxy_ips:
            forwarded = headers.get("x-forwarded-for", "")
            if forwarded:
                parts = [p.strip() for p in forwarded.split(",") if p.strip()]
                for candidate in reversed(parts):
                    try:
                        canonical = str(ipaddress.ip_address(candidate))
                    except ValueError:
                        return peer_ip
                    if (
                        canonical not in self.trusted_proxy_ips
                        and candidate not in self.trusted_proxy_ips
                    ):
                        return canonical
                if parts:
                    try:
                        return str(ipaddress.ip_address(parts[0]))
                    except ValueError:
                        return peer_ip
        return peer_ip

    @staticmethod
    def _extract_token(headers: Dict[str, str]) -> Optional[str]:
        auth_header = headers.get("authorization", "")
        parts = auth_header.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
        api_key = headers.get("x-api-key")
        return api_key.strip() if api_key else None

    def _authenticate(self, headers: Dict[str, str]) -> Tuple[bool, str, Optional[str]]:
        token = self._extract_token(headers)
        if self.auth._valid_keys and token and self.auth.validate(token):
            if self.tenant_keys:
                if token in self.tenant_keys:
                    tenant_id: Optional[str] = self.tenant_keys[token]
                else:
                    return False, "tenant_unmapped", None
            else:
                tenant_id = None
            return True, f"key:{hashlib.sha256(token.encode()).hexdigest()[:16]}", tenant_id

        if self.oauth2_validator is not None:
            claims = self.oauth2_validator.validate(token)
            if claims is not None:
                sub = str(claims.get("sub") or claims.get("client_id") or "oauth2")
                raw_tenant = claims.get("tenant_id")
                if isinstance(raw_tenant, str) and raw_tenant.strip():
                    tenant_id = raw_tenant.strip()
                elif self.tenant_keys:
                    return False, "oauth_missing_tenant", None
                else:
                    tenant_id = None
                return True, f"oauth:{hashlib.sha256(sub.encode()).hexdigest()[:16]}", tenant_id

        if self.auth._valid_keys:
            return False, "invalid_api_key", None
        if self.oauth2_validator is not None:
            return False, "invalid_oauth_token", None
        return True, "anon", None

    def _has_credentials_configured(self) -> bool:
        return bool(self.auth._valid_keys) or (self.oauth2_validator is not None)

    def _inc_metric(self, key: str) -> None:
        with self._lock:
            self.metrics[key] = self.metrics.get(key, 0) + 1

    def _record_audit(self, event: str, client_ip: str, success: bool, details: str = "") -> None:
        clean_details = redact_secrets(details)[:200]
        with self._lock:
            entry: Dict[str, Any] = {
                "timestamp": time.time(),
                "action": event,
                "event": event,
                "ip": client_ip,
                "client_ip": client_ip,
                "success": success,
                "details": clean_details,
            }
            if self.audit_log:
                prev = json.dumps(self.audit_log[-1], sort_keys=True)
                entry["prev_hash"] = hashlib.sha256(prev.encode()).hexdigest()
            entry["hash"] = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
            self.audit_log.append(entry)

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

    def authorize_and_rate_limit(
        self, headers: Dict[str, str], peer_ip: str
    ) -> Tuple[Optional[Tuple[int, List[Tuple[str, str]], bytes]], str, int, Optional[str]]:
        """Rate-limit IP before auth, then authorize and rate-limit per key."""
        client_ip = self.resolve_client_ip(peer_ip, headers)
        self._inc_metric("requests_total")

        allowed, remaining = self.rate_limiter.is_allowed(client_ip)
        if not allowed:
            self._inc_metric("rate_limited_total")
            self._record_audit("rate_limited", client_ip, False, "ip")
            return (
                self._json_response(
                    429,
                    {"error": "Rate limit exceeded"},
                    extra_headers=[("Retry-After", str(RATE_WINDOW))],
                ),
                client_ip,
                0,
                None,
            )

        authed, key_bucket, tenant_id = self._authenticate(headers)
        if not authed:
            self._inc_metric("auth_failures_total")
            self._record_audit("auth_failed", client_ip, False)
            return self._json_response(401, {"error": "Unauthorized"}), client_ip, 0, None

        key_allowed, key_rem = self.per_key_limiter.is_allowed(key_bucket)
        if not key_allowed:
            self._inc_metric("rate_limited_total")
            self._record_audit("rate_limited", client_ip, False, key_bucket)
            return (
                self._json_response(
                    429,
                    {"error": "Rate limit exceeded"},
                    extra_headers=[("Retry-After", str(RATE_WINDOW))],
                ),
                client_ip,
                0,
                tenant_id,
            )
        return None, client_ip, min(remaining, key_rem), tenant_id

    def handle_get(
        self, path: str, headers: Dict[str, str], peer_ip: str
    ) -> Tuple[int, List[Tuple[str, str]], bytes]:
        clean_path = path.split("?", 1)[0]
        client_ip = self.resolve_client_ip(peer_ip, headers)
        if self.enable_ui and clean_path in ("/", "/ui", "/console"):
            allowed, _ = self.rate_limiter.is_allowed(client_ip)
            if not allowed:
                self._inc_metric("rate_limited_total")
                self._record_audit("rate_limited", client_ip, False, f"get:{clean_path}")
                return self._json_response(
                    429,
                    {"error": "Rate limit exceeded"},
                    extra_headers=[("Retry-After", str(RATE_WINDOW))],
                )
            from .deploy_ui import render_deployment_gui

            enc = getattr(getattr(self.mcp, "vault", None), "encryptor", None)
            pq_active = bool(getattr(enc, "is_quantum_safe", False))
            body, csp = render_deployment_gui(
                version=VERSION,
                pq_active=pq_active,
                auth_required=self._has_credentials_configured(),
            )
            hdrs = [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Length", str(len(body))),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("Cache-Control", "no-store"),
                ("Content-Security-Policy", csp),
                ("Referrer-Policy", "no-referrer"),
            ]
            return 200, hdrs, body
        if clean_path in ("/health", "/v1/health", "/ready"):
            allowed, remaining = self.rate_limiter.is_allowed(client_ip)
            if not allowed:
                self._inc_metric("rate_limited_total")
                self._record_audit("rate_limited", client_ip, False, f"get:{clean_path}")
                return self._json_response(
                    429,
                    {"error": "Rate limit exceeded"},
                    extra_headers=[("Retry-After", str(RATE_WINDOW))],
                )
            extra = [("X-RateLimit-Remaining", str(remaining))]
            if clean_path in ("/health", "/v1/health"):
                return self._json_response(
                    200,
                    {
                        "status": "ok",
                        "version": VERSION,
                        "name": "Abir-Guard MCP",
                        "uptime_seconds": round(time.time() - self.start_time, 2),
                    },
                    extra_headers=extra,
                )
            return self._json_response(
                200, {"ready": True, "version": VERSION}, extra_headers=extra
            )
        if clean_path == "/metrics":
            allowed, _ = self.rate_limiter.is_allowed(client_ip)
            if not allowed:
                self._inc_metric("rate_limited_total")
                return self._json_response(
                    429,
                    {"error": "Rate limit exceeded"},
                    extra_headers=[("Retry-After", str(RATE_WINDOW))],
                )
            if self.require_auth_for_metrics:
                authed, _, _ = self._authenticate(headers)
                if not (self._has_credentials_configured() and authed):
                    self._inc_metric("auth_failures_total")
                    self._record_audit("metrics_auth_failed", client_ip, False)
                    return self._json_response(401, {"error": "Unauthorized"})
            with self._lock:
                req_tot = self.metrics["requests_total"]
                auth_fail = self.metrics["auth_failures_total"]
                rate_lim = self.metrics["rate_limited_total"]
                audit_cnt = len(self.audit_log)
            body = (
                "# TYPE abir_guard_http_requests_total counter\n"
                f"abir_guard_http_requests_total {req_tot}\n"
                "# TYPE abir_guard_auth_failures_total counter\n"
                f"abir_guard_auth_failures_total {auth_fail}\n"
                "# TYPE abir_guard_rate_limited_total counter\n"
                f"abir_guard_rate_limited_total {rate_lim}\n"
                "# TYPE abir_guard_audit_entries gauge\n"
                f"abir_guard_audit_entries {audit_cnt}\n"
            ).encode("utf-8")
            hdrs = [
                ("Content-Type", "text/plain; version=0.0.4; charset=utf-8"),
                ("Content-Length", str(len(body))),
                *_SECURITY_HEADERS,
            ]
            return 200, hdrs, body
        if clean_path == "/audit":
            allowed, _ = self.rate_limiter.is_allowed(client_ip)
            if not allowed:
                self._inc_metric("rate_limited_total")
                self._record_audit("rate_limited", client_ip, False, "audit_ip")
                return self._json_response(
                    429,
                    {"error": "Rate limit exceeded"},
                    extra_headers=[("Retry-After", str(RATE_WINDOW))],
                )
            authed, key_bucket, audit_tenant = self._authenticate(headers)
            if self._has_credentials_configured() and authed:
                key_ok, _ = self.per_key_limiter.is_allowed(key_bucket)
                if not key_ok:
                    self._inc_metric("rate_limited_total")
                    return self._json_response(
                        429,
                        {"error": "Per-key rate limit exceeded"},
                        extra_headers=[("Retry-After", str(RATE_WINDOW))],
                    )
                if audit_tenant is not None:
                    return self._json_response(403, {"error": "Forbidden"})
                with self._lock:
                    entries = list(self.audit_log)[-100:]
                return self._json_response(200, {"log": entries})
            self._inc_metric("auth_failures_total")
            self._record_audit("audit_auth_failed", client_ip, False)
            return self._json_response(401, {"error": "Unauthorized"})
        if clean_path == "/v1/vault" or clean_path.startswith("/v1/vault/"):
            allowed, _ = self.rate_limiter.is_allowed(client_ip)
            if not allowed:
                self._inc_metric("rate_limited_total")
                return self._json_response(
                    429,
                    {"error": "Rate limit exceeded"},
                    extra_headers=[("Retry-After", str(RATE_WINDOW))],
                )
            authed, key_bucket, tenant_id = self._authenticate(headers)
            if not (self._has_credentials_configured() and authed):
                self._inc_metric("auth_failures_total")
                return self._json_response(401, {"error": "Unauthorized"})
            key_ok, _ = self.per_key_limiter.is_allowed(key_bucket)
            if not key_ok:
                self._inc_metric("rate_limited_total")
                return self._json_response(
                    429,
                    {"error": "Per-key rate limit exceeded"},
                    extra_headers=[("Retry-After", str(RATE_WINDOW))],
                )
            if clean_path == "/v1/vault":
                return self._json_response(200, self.mcp.rest_vault_list(tenant_id=tenant_id))
            key_id = clean_path[len("/v1/vault/") :]
            try:
                return self._json_response(
                    200, self.mcp.rest_vault_get(key_id, tenant_id=tenant_id)
                )
            except PermissionError:
                return self._json_response(403, {"error": "Forbidden"})
            except KeyError:
                return self._json_response(404, {"error": "Not Found"})
            except ValueError:
                return self._json_response(400, {"error": "Invalid key identifier"})
        allowed, _ = self.rate_limiter.is_allowed(client_ip)
        if not allowed:
            self._inc_metric("rate_limited_total")
            return self._json_response(
                429,
                {"error": "Rate limit exceeded"},
                extra_headers=[("Retry-After", str(RATE_WINDOW))],
            )
        return self._rpc_error(-32601, "Method not found")

    def handle_delete(
        self, path: str, headers: Dict[str, str], peer_ip: str
    ) -> Tuple[int, List[Tuple[str, str]], bytes]:
        clean_path = path.split("?", 1)[0]
        if not clean_path.startswith("/v1/vault/") or clean_path == "/v1/vault/":
            return self._json_response(405, {"error": "Method Not Allowed"})
        denied, client_ip, _, tenant_id = self.authorize_and_rate_limit(headers, peer_ip)
        if denied is not None:
            return denied
        if not self._has_credentials_configured():
            self._inc_metric("auth_failures_total")
            return self._json_response(401, {"error": "Unauthorized"})
        key_id = clean_path[len("/v1/vault/") :]
        try:
            return self._json_response(200, self.mcp.rest_vault_delete(key_id, tenant_id=tenant_id))
        except PermissionError:
            self._record_audit("bola_denied", client_ip, False, key_id)
            return self._json_response(403, {"error": "Forbidden"})
        except KeyError:
            return self._json_response(404, {"error": "Not Found"})
        except ValueError:
            return self._json_response(400, {"error": "Invalid key identifier"})

    def dispatch_post_body(
        self,
        body: bytes,
        client_ip: str,
        remaining: int,
        *,
        path: str = "/",
        tenant_id: Optional[str] = None,
    ) -> Tuple[int, List[Tuple[str, str]], bytes]:
        clean_path = path.split("?", 1)[0]
        is_rest = clean_path.startswith("/v1/")
        if len(body) > self.max_body:
            self._record_audit("body_too_large", client_ip, False, f"size={len(body)}")
            return self._json_response(
                413, {"error": {"code": 413, "message": "Request body too large (max 1MB)"}}
            )

        try:
            request = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._record_audit("parse_error", client_ip, False, str(exc))
            if is_rest:
                return self._json_response(
                    400, {"error": {"code": 400, "message": "Malformed request body"}}
                )
            return self._rpc_error(-32700, "Parse error: malformed JSON or invalid UTF-8")

        if not isinstance(request, dict):
            self._record_audit("invalid_request_type", client_ip, False, type(request).__name__)
            if is_rest:
                return self._json_response(
                    400, {"error": {"code": 400, "message": "Malformed request body"}}
                )
            return self._rpc_error(-32600, "Invalid Request: expected JSON object")

        if is_rest:
            raw_data = request.get("data")
            if not isinstance(raw_data, str):
                return self._json_response(
                    400, {"error": {"code": 400, "message": "Field 'data' string required"}}
                )
            if clean_path == "/v1/vault/protect":
                key_id = str(
                    request.get("key_id") or (f"{tenant_id}-default" if tenant_id else "default")
                )
            elif clean_path == "/v1/vault":
                key_id = str(
                    request.get("key_id") or (f"{tenant_id}-default" if tenant_id else "default")
                )
            elif clean_path.startswith("/v1/vault/"):
                key_id = clean_path[len("/v1/vault/") :]
            else:
                return self._json_response(404, {"error": {"code": 404, "message": "Not found"}})
            try:
                res = self.mcp.rest_vault_store(
                    key_id, raw_data.encode("utf-8"), tenant_id=tenant_id
                )
            except PermissionError:
                self._record_audit("bola_denied", client_ip, False, key_id)
                return self._json_response(403, {"error": {"code": 403, "message": "Forbidden"}})
            except ValueError:
                return self._json_response(
                    400, {"error": {"code": 400, "message": "Invalid vault request"}}
                )
            self._record_audit("rest_vault_store", client_ip, True, key_id)
            return self._json_response(
                200, res, extra_headers=[("X-RateLimit-Remaining", str(remaining))]
            )

        response = self.mcp.handle(request, tenant_id=tenant_id)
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
    tenant_keys: Optional[Dict[str, str]] = None,
    allow_unauthenticated: bool = False,
    rate_limit: int = DEFAULT_RATE_LIMIT,
    per_key_rate_limit: Optional[int] = None,
    max_body: int = MAX_BODY_SIZE,
    mcp_server: Optional[McpServer] = None,
    trusted_proxy_ips: Optional[Iterable[str]] = None,
    request_timeout: float = DEFAULT_SOCKET_TIMEOUT,
    require_auth_for_metrics: bool = False,
    enable_ui: bool = False,
    allowed_hosts: Optional[Iterable[str]] = None,
) -> Callable[[Dict[str, Any], Callable[..., Any]], Iterable[bytes]]:
    """Build a PEP 3333 WSGI callable for gunicorn / uWSGI deployments."""
    core = _McpGatewayCore(
        api_key=api_key,
        oauth2_validator=oauth2_validator,
        tenant_keys=tenant_keys,
        allow_unauthenticated=allow_unauthenticated,
        rate_limit=rate_limit,
        per_key_rate_limit=per_key_rate_limit,
        max_body=max_body,
        mcp_server=mcp_server,
        trusted_proxy_ips=trusted_proxy_ips,
        request_timeout=request_timeout,
        require_auth_for_metrics=require_auth_for_metrics,
        enable_ui=enable_ui,
        allowed_hosts=allowed_hosts,
    )

    def _with_hsts(
        resp_headers: List[Tuple[str, str]],
        is_https: bool,
    ) -> List[Tuple[str, str]]:
        if is_https:
            return [
                *resp_headers,
                ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ]
        return resp_headers

    def wsgi_app(environ: Dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        path = str(environ.get("PATH_INFO", "/"))
        peer_ip = str(environ.get("REMOTE_ADDR", "unknown"))
        headers = _normalize_wsgi_headers(environ)
        is_https = str(environ.get("wsgi.url_scheme", "")).lower() == "https" or (
            peer_ip in core.trusted_proxy_ips
            and headers.get("x-forwarded-proto", "").lower().strip() == "https"
        )
        if core.allowed_hosts and not validate_host_header(headers.get("host"), core.allowed_hosts):
            status, resp_headers, resp_body = core._json_response(
                403, {"error": {"code": 403, "message": "Invalid Host header"}}
            )
            start_response(_STATUS_TEXT[status], _with_hsts(resp_headers, is_https))
            return [] if method == "HEAD" else [resp_body]
        csrf_err = check_csrf_headers(
            method, headers.get("content-type"), headers.get("sec-fetch-site")
        )
        if csrf_err is not None:
            st_c, msg_c = csrf_err
            status, resp_headers, resp_body = core._json_response(
                st_c, {"error": {"code": st_c, "message": msg_c}}
            )
            start_response(
                _STATUS_TEXT.get(status, f"{status} Error"), _with_hsts(resp_headers, is_https)
            )
            return [] if method == "HEAD" else [resp_body]

        if method in ("GET", "HEAD"):
            status, resp_headers, resp_body = core.handle_get(path, headers, peer_ip)
            start_response(
                _STATUS_TEXT.get(status, f"{status} Error"), _with_hsts(resp_headers, is_https)
            )
            return [] if method == "HEAD" else [resp_body]

        if method == "DELETE":
            status, resp_headers, resp_body = core.handle_delete(path, headers, peer_ip)
            start_response(
                _STATUS_TEXT.get(status, f"{status} Error"), _with_hsts(resp_headers, is_https)
            )
            return [resp_body]

        if method != "POST":
            status, resp_headers, resp_body = core._json_response(
                405, {"error": "Method Not Allowed"}
            )
            start_response(_STATUS_TEXT[status], _with_hsts(resp_headers, is_https))
            return [resp_body]

        # Enforce auth and rate limits BEFORE reading body bytes
        denied, client_ip, remaining, tenant_id = core.authorize_and_rate_limit(headers, peer_ip)
        if denied is not None:
            status, resp_headers, resp_body = denied
            start_response(
                _STATUS_TEXT.get(status, f"{status} Error"), _with_hsts(resp_headers, is_https)
            )
            return [resp_body]

        te_val = headers.get("transfer-encoding", "").lower().strip()
        if te_val and te_val != "identity":
            status, resp_headers, resp_body = core._json_response(
                400, {"error": {"code": 400, "message": "Transfer-Encoding unsupported"}}
            )
            start_response(_STATUS_TEXT[status], _with_hsts(resp_headers, is_https))
            return [resp_body]

        try:
            content_length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            status, resp_headers, resp_body = core._json_response(
                400, {"error": {"code": 400, "message": "Invalid Content-Length"}}
            )
            start_response(_STATUS_TEXT[status], _with_hsts(resp_headers, is_https))
            return [resp_body]

        if content_length < 0:
            status, resp_headers, resp_body = core._json_response(
                400, {"error": {"code": 400, "message": "Negative Content-Length not allowed"}}
            )
            start_response(_STATUS_TEXT[status], _with_hsts(resp_headers, is_https))
            return [resp_body]

        if content_length > core.max_body:
            status, resp_headers, resp_body = core._json_response(
                413, {"error": {"code": 413, "message": "Request body too large (max 1MB)"}}
            )
            start_response(_STATUS_TEXT[status], _with_hsts(resp_headers, is_https))
            return [resp_body]

        wsgi_input = environ.get("wsgi.input")
        body = (
            wsgi_input.read(content_length)
            if wsgi_input is not None and content_length > 0
            else b""
        )
        if content_length > 0 and len(body) != content_length:
            status, resp_headers, resp_body = core._json_response(
                400, {"error": {"code": 400, "message": "Incomplete request body"}}
            )
            start_response(_STATUS_TEXT[status], _with_hsts(resp_headers, is_https))
            return [resp_body]
        status, resp_headers, resp_body = core.dispatch_post_body(
            body, client_ip, remaining, path=path, tenant_id=tenant_id
        )
        start_response(
            _STATUS_TEXT.get(status, f"{status} Error"), _with_hsts(resp_headers, is_https)
        )
        return [resp_body]

    return wsgi_app


def create_asgi_app(
    *,
    api_key: Optional[str] = None,
    oauth2_validator: Optional[OAuth21TokenValidator] = None,
    tenant_keys: Optional[Dict[str, str]] = None,
    allow_unauthenticated: bool = False,
    rate_limit: int = DEFAULT_RATE_LIMIT,
    per_key_rate_limit: Optional[int] = None,
    max_body: int = MAX_BODY_SIZE,
    mcp_server: Optional[McpServer] = None,
    trusted_proxy_ips: Optional[Iterable[str]] = None,
    request_timeout: float = DEFAULT_SOCKET_TIMEOUT,
    require_auth_for_metrics: bool = False,
    enable_ui: bool = False,
    allowed_hosts: Optional[Iterable[str]] = None,
) -> Callable[
    [
        Dict[str, Any],
        Callable[[], Awaitable[Dict[str, Any]]],
        Callable[[Dict[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]:
    """Build an ASGI 3.0 async callable for uvicorn / hypercorn deployments."""
    core = _McpGatewayCore(
        api_key=api_key,
        oauth2_validator=oauth2_validator,
        tenant_keys=tenant_keys,
        allow_unauthenticated=allow_unauthenticated,
        rate_limit=rate_limit,
        per_key_rate_limit=per_key_rate_limit,
        max_body=max_body,
        mcp_server=mcp_server,
        trusted_proxy_ips=trusted_proxy_ips,
        request_timeout=request_timeout,
        require_auth_for_metrics=require_auth_for_metrics,
        enable_ui=enable_ui,
        allowed_hosts=allowed_hosts,
    )

    async def asgi_app(
        scope: Dict[str, Any],
        receive: Callable[[], Awaitable[Dict[str, Any]]],
        send: Callable[[Dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            return
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        client = scope.get("client")
        peer_ip = str(client[0]) if isinstance(client, (list, tuple)) and client else "unknown"
        header_lists: Dict[str, List[str]] = {}
        for k_raw, v_raw in scope.get("headers", ()):
            hk = k_raw.decode("latin1").lower()
            hv = v_raw.decode("latin1")
            header_lists.setdefault(hk, []).append(hv)
        headers: Dict[str, str] = {hk: ", ".join(vals) for hk, vals in header_lists.items()}
        is_https = str(scope.get("scheme", "")).lower() == "https" or (
            peer_ip in core.trusted_proxy_ips
            and headers.get("x-forwarded-proto", "").lower().strip() == "https"
        )

        def _asgi_hdrs(hdrs: List[Tuple[str, str]]) -> List[Tuple[str, str]]:
            if is_https:
                return [
                    *hdrs,
                    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
                ]
            return hdrs

        if core.allowed_hosts and not validate_host_header(headers.get("host"), core.allowed_hosts):
            status, resp_headers, resp_body = core._json_response(
                403, {"error": {"code": 403, "message": "Invalid Host header"}}
            )
            await _send_asgi(
                send, status, _asgi_hdrs(resp_headers), b"" if method == "HEAD" else resp_body
            )
            return

        csrf_err = check_csrf_headers(
            method, headers.get("content-type"), headers.get("sec-fetch-site")
        )
        if csrf_err is not None:
            st_c, msg_c = csrf_err
            status, resp_headers, resp_body = core._json_response(
                st_c, {"error": {"code": st_c, "message": msg_c}}
            )
            await _send_asgi(
                send, status, _asgi_hdrs(resp_headers), b"" if method == "HEAD" else resp_body
            )
            return

        cl_vals = [v.strip() for v in header_lists.get("content-length", [])]
        if len(cl_vals) > 1 and len(set(cl_vals)) > 1:
            status, resp_headers, resp_body = core._json_response(
                400, {"error": {"code": 400, "message": "Conflicting Content-Length headers"}}
            )
            await _send_asgi(
                send, status, _asgi_hdrs(resp_headers), b"" if method == "HEAD" else resp_body
            )
            return
        if len(header_lists.get("authorization", [])) > 1:
            status, resp_headers, resp_body = core._json_response(
                400, {"error": {"code": 400, "message": "Duplicate Authorization headers"}}
            )
            await _send_asgi(
                send, status, _asgi_hdrs(resp_headers), b"" if method == "HEAD" else resp_body
            )
            return

        if method in ("GET", "HEAD"):
            status, resp_headers, resp_body = core.handle_get(path, headers, peer_ip)
            await _send_asgi(
                send, status, _asgi_hdrs(resp_headers), b"" if method == "HEAD" else resp_body
            )
            return

        if method == "DELETE":
            status, resp_headers, resp_body = core.handle_delete(path, headers, peer_ip)
            await _send_asgi(send, status, _asgi_hdrs(resp_headers), resp_body)
            return

        if method != "POST":
            status, resp_headers, resp_body = core._json_response(
                405, {"error": "Method Not Allowed"}
            )
            await _send_asgi(send, status, _asgi_hdrs(resp_headers), resp_body)
            return

        # Enforce auth and rate limits BEFORE draining/buffering ASGI body events
        denied, client_ip, remaining, tenant_id = core.authorize_and_rate_limit(headers, peer_ip)
        if denied is not None:
            status, resp_headers, resp_body = denied
            await _send_asgi(send, status, _asgi_hdrs(resp_headers), resp_body)
            return

        chunks: List[bytes] = []
        total = 0
        more_body = True
        deadline = time.monotonic() + float(core.request_timeout)
        while more_body:
            rem_timeout = deadline - time.monotonic()
            if rem_timeout <= 0:
                status, resp_headers, resp_body = core._rpc_error(
                    -32700, "Request body timed out", status=400
                )
                await _send_asgi(send, status, _asgi_hdrs(resp_headers), resp_body)
                return
            try:
                event = await asyncio.wait_for(receive(), timeout=rem_timeout)
            except asyncio.TimeoutError:
                status, resp_headers, resp_body = core._rpc_error(
                    -32700, "Request body timed out", status=400
                )
                await _send_asgi(send, status, _asgi_hdrs(resp_headers), resp_body)
                return
            if event.get("type") == "http.disconnect":
                return
            chunk = bytes(event.get("body", b""))
            total += len(chunk)
            if total > core.max_body:
                status, resp_headers, resp_body = core._json_response(
                    413, {"error": {"code": 413, "message": "Request body too large (max 1MB)"}}
                )
                await _send_asgi(send, status, _asgi_hdrs(resp_headers), resp_body)
                return
            chunks.append(chunk)
            more_body = bool(event.get("more_body", False))

        status, resp_headers, resp_body = core.dispatch_post_body(
            b"".join(chunks), client_ip, remaining, path=path, tenant_id=tenant_id
        )
        await _send_asgi(send, status, _asgi_hdrs(resp_headers), resp_body)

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


def _env_bool(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


def _env_csv(name: str) -> Optional[List[str]]:
    raw = os.environ.get(name, "").strip()
    return [part.strip() for part in raw.split(",") if part.strip()] if raw else None


def asgi_app_from_env() -> Any:
    """Factory entrypoint for ``uvicorn abir_guard.mcp_asgi:asgi_app_from_env --factory``."""
    return create_asgi_app(
        api_key=os.environ.get("ABIR_GUARD_API_KEY"),
        allow_unauthenticated=_env_bool("ABIR_GUARD_ALLOW_UNAUTHENTICATED"),
        enable_ui=_env_bool("ABIR_GUARD_ENABLE_UI"),
        require_auth_for_metrics=_env_bool("ABIR_GUARD_REQUIRE_AUTH_FOR_METRICS"),
        trusted_proxy_ips=_env_csv("ABIR_GUARD_TRUSTED_PROXIES"),
        allowed_hosts=_env_csv("ABIR_GUARD_ALLOWED_HOSTS"),
        rate_limit=int(os.environ.get("ABIR_GUARD_RATE_LIMIT") or DEFAULT_RATE_LIMIT),
    )


def wsgi_app_from_env() -> Any:
    """Factory entrypoint for ``gunicorn 'abir_guard.mcp_asgi:wsgi_app_from_env()'``."""
    return create_wsgi_app(
        api_key=os.environ.get("ABIR_GUARD_API_KEY"),
        allow_unauthenticated=_env_bool("ABIR_GUARD_ALLOW_UNAUTHENTICATED"),
        enable_ui=_env_bool("ABIR_GUARD_ENABLE_UI"),
        require_auth_for_metrics=_env_bool("ABIR_GUARD_REQUIRE_AUTH_FOR_METRICS"),
        trusted_proxy_ips=_env_csv("ABIR_GUARD_TRUSTED_PROXIES"),
        allowed_hosts=_env_csv("ABIR_GUARD_ALLOWED_HOSTS"),
        rate_limit=int(os.environ.get("ABIR_GUARD_RATE_LIMIT") or DEFAULT_RATE_LIMIT),
    )
