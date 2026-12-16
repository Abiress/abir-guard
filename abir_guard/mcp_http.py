"""
Abir-Guard: MCP HTTP Server

Security controls:
- Multi-threaded handling (`ThreadingHTTPServer`) with per-socket timeout and bounded concurrency
- Bearer/API key authentication on `POST /` and `GET /audit`
  (`GET /audit` always closed unless an API key is configured)
- Rate limiting (configurable requests per minute per IP)
- Request body size limit (default 1MB) and JSON object type validation
- Health check endpoint (`GET /health`, no auth required)
- Default binds to 127.0.0.1 (require `public=True` + `api_key` for `0.0.0.0`)
- Optional TLS support
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import re
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any, Callable, Deque, Dict, Iterable, Optional, Set, Tuple, Type

from . import VERSION, McpServer

MAX_BODY_SIZE = 1024 * 1024  # 1MB max request body
DEFAULT_RATE_LIMIT = 100  # requests per minute per IP
RATE_WINDOW = 60  # seconds
DEFAULT_SOCKET_TIMEOUT = 10.0
DEFAULT_MAX_CONNECTIONS = 64
DEFAULT_MAX_CONNECTIONS_PER_IP = 16


class _HardenedThreadingHttpServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with daemon workers and global + per-IP connection caps."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(
        self,
        server_address: Tuple[str, int],
        RequestHandlerClass: Any,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        max_connections_per_ip: int = DEFAULT_MAX_CONNECTIONS_PER_IP,
        request_timeout: float = DEFAULT_SOCKET_TIMEOUT,
    ) -> None:
        self._conn_sem = threading.BoundedSemaphore(max(1, max_connections))
        self.max_connections_per_ip = max(1, max_connections_per_ip)
        self._ip_lock = threading.Lock()
        self._ip_conns: Dict[str, int] = defaultdict(int)
        self.request_timeout = request_timeout
        self.trusted_proxy_ips: Set[str] = set()
        super().__init__(server_address, RequestHandlerClass)

    def _release_ip(self, client_ip: str) -> None:
        with self._ip_lock:
            cur = self._ip_conns.get(client_ip, 0)
            if cur <= 1:
                self._ip_conns.pop(client_ip, None)
            else:
                self._ip_conns[client_ip] = cur - 1

    def process_request(self, request: Any, client_address: Any) -> None:
        client_ip = str(client_address[0]) if client_address else "unknown"
        is_trusted_proxy = client_ip in self.trusted_proxy_ips
        with self._ip_lock:
            if (
                not is_trusted_proxy
                and self._ip_conns.get(client_ip, 0) >= self.max_connections_per_ip
            ):
                try:
                    self.shutdown_request(request)
                except Exception:
                    pass
                return
            self._ip_conns[client_ip] = self._ip_conns.get(client_ip, 0) + 1

        if not self._conn_sem.acquire(blocking=False):
            # Reject excess concurrent connections immediately instead of queuing unbounded threads
            self._release_ip(client_ip)
            try:
                self.shutdown_request(request)
            except Exception:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            self._release_ip(client_ip)
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        client_ip = str(client_address[0]) if client_address else "unknown"
        try:
            if hasattr(request, "do_handshake"):
                request.settimeout(self.request_timeout)
                try:
                    request.do_handshake()
                except Exception:
                    try:
                        self.shutdown_request(request)
                    except Exception:
                        pass
                    return
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()
            self._release_ip(client_ip)


class RateLimiter:
    """Thread-safe bounded sliding-window rate limiter."""

    def __init__(
        self,
        max_requests: int = DEFAULT_RATE_LIMIT,
        window: int = RATE_WINDOW,
        max_keys: int = 10000,
    ):
        self.max_requests = max_requests
        self.window = window
        self.max_keys = max_keys
        self._requests: Dict[str, list] = defaultdict(list)
        self._lock = threading.Lock()

    def is_allowed(self, ip: str) -> Tuple[bool, int]:
        """Check if request is allowed. Returns (allowed, remaining)."""
        now = time.monotonic()
        with self._lock:
            cutoff = now - self.window
            recent = [t for t in self._requests.get(ip, []) if t > cutoff]
            if not recent and ip in self._requests:
                self._requests.pop(ip, None)

            if ip not in self._requests and len(self._requests) >= self.max_keys:
                # Evict expired or oldest bucket to bound memory growth under churn
                for k in list(self._requests.keys())[:256]:
                    kept = [t for t in self._requests[k] if t > cutoff]
                    if kept:
                        self._requests[k] = kept
                    else:
                        self._requests.pop(k, None)
                if len(self._requests) >= self.max_keys:
                    oldest_key = min(
                        self._requests.items(),
                        key=lambda kv: kv[1][-1] if kv[1] else 0.0,
                    )[0]
                    self._requests.pop(oldest_key, None)

            count = len(recent)
            if count >= self.max_requests:
                self._requests[ip] = recent
                return False, 0

            recent.append(now)
            self._requests[ip] = recent
            return True, self.max_requests - count - 1

    def reset(self, ip: str) -> None:
        with self._lock:
            self._requests.pop(ip, None)


class AuthValidator:
    """HMAC-based API key authentication"""

    def __init__(
        self, api_key: Optional[str] = None, extra_keys: Optional[Iterable[str]] = None
    ) -> None:
        self.api_key = api_key
        self._valid_keys: Set[str] = set(extra_keys or ())
        if api_key:
            self._valid_keys.add(api_key)
        if not self._valid_keys:
            logging.getLogger(__name__).warning(
                "AuthValidator: no API keys configured — "
                "server will accept ALL requests. Set an API key in production."
            )

    def add_key(self, key: str) -> None:
        self._valid_keys.add(key)

    def validate(self, provided_key: Optional[str]) -> bool:
        if not self._valid_keys:
            return True  # No keys configured = open (warn in production)
        if not isinstance(provided_key, str) or not provided_key:
            return False
        try:
            provided_bytes = provided_key.encode("utf-8")
            return any(
                hmac.compare_digest(provided_bytes, k.encode("utf-8")) for k in self._valid_keys
            )
        except Exception:
            return False


_REDACT_PATTERNS = (
    re.compile(r"(Bearer\s+)[^\s\"']+", re.IGNORECASE),
    re.compile(
        r"((?:api[_-]?key|secret|token|password|authorization)\s*[:=]\s*['\"]?)[^\s,'\"};]+",
        re.IGNORECASE,
    ),
)


def redact_secrets(text: Any) -> str:
    """Redact credentials, bearer tokens, and secret assignments from structured log text."""
    out = text if isinstance(text, str) else str(text)
    for pat in _REDACT_PATTERNS:
        out = pat.sub(r"\1[REDACTED]", out)
    return out


def is_loopback_host(host: str) -> bool:
    """Return True if host represents localhost / a loopback IP."""
    cleaned = host.strip().lstrip("[").rstrip("]")
    if cleaned.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def validate_host_header(host_header: Optional[str], allowed_hosts: Optional[Set[str]]) -> bool:
    """Validate incoming HTTP Host header against an explicit allowlist (DNS rebinding guard)."""
    if not allowed_hosts or "*" in allowed_hosts:
        return True
    if not host_header:
        return False
    raw = host_header.strip().lower()
    if raw.startswith("["):
        hostname = raw[1:].split("]", 1)[0]
    elif ":" in raw:
        hostname = raw.rsplit(":", 1)[0]
    else:
        hostname = raw
    normalized_allowed = {h.strip().lower().lstrip("[").rstrip("]") for h in allowed_hosts}
    return hostname in normalized_allowed


def check_csrf_headers(
    method: str, content_type: Optional[str], sec_fetch_site: Optional[str]
) -> Optional[Tuple[int, str]]:
    """Block cross-site browser requests and non-JSON state-changing POST/DELETE CSRF payloads."""
    if sec_fetch_site and sec_fetch_site.strip().lower() == "cross-site":
        return 403, "Cross-site browser request rejected"
    if method.upper() in ("POST", "PUT", "PATCH", "DELETE") and content_type:
        media = content_type.split(";", 1)[0].strip().lower()
        if media and media != "application/json":
            return 415, "Unsupported Media Type: application/json required"
    return None


class OAuth21TokenValidator:
    """OAuth 2.1 bearer token validator (HS256 JWT or custom introspection callback)."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        hs256_secret: Optional[bytes] = None,
        required_scope: Optional[str] = None,
        introspect_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
        clock_skew_seconds: int = 30,
    ) -> None:
        if hs256_secret is None and introspect_fn is None:
            raise ValueError("Provide hs256_secret or introspect_fn for OAuth21TokenValidator")
        if hs256_secret is not None and len(hs256_secret) < 16:
            raise ValueError("hs256_secret must be at least 16 bytes")
        self.issuer = issuer
        self.audience = audience
        self.hs256_secret = hs256_secret
        self.required_scope = required_scope
        self.introspect_fn = introspect_fn
        self.clock_skew_seconds = clock_skew_seconds

    @staticmethod
    def _b64url_decode(segment: str) -> bytes:
        if not segment or not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
            raise ValueError("Invalid base64url segment")
        pad = "=" * (-len(segment) % 4)
        return base64.urlsafe_b64decode(segment + pad)

    def _verify_hs256_jwt(self, token: str) -> Optional[Dict[str, Any]]:
        if self.hs256_secret is None:
            return None
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(self._b64url_decode(header_b64).decode("utf-8"))
            if not isinstance(header, dict) or header.get("alg") != "HS256":
                return None
            if "crit" in header:
                return None
            signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
            expected_sig = hmac.new(self.hs256_secret, signing_input, hashlib.sha256).digest()
            provided_sig = self._b64url_decode(sig_b64)
            if not hmac.compare_digest(expected_sig, provided_sig):
                return None
            claims: Dict[str, Any] = json.loads(self._b64url_decode(payload_b64).decode("utf-8"))
            return claims
        except Exception:
            return None

    def validate(self, token: Optional[str], now: Optional[int] = None) -> Optional[Dict[str, Any]]:
        if not token:
            return None
        claims = (
            self.introspect_fn(token)
            if self.introspect_fn is not None
            else self._verify_hs256_jwt(token)
        )
        if not isinstance(claims, dict):
            return None

        current = int(time.time()) if now is None else now
        if claims.get("iss") != self.issuer:
            return None
        aud = claims.get("aud")
        aud_ok = (
            (aud == self.audience)
            if isinstance(aud, str)
            else (isinstance(aud, list) and self.audience in aud)
        )
        if not aud_ok:
            return None
        exp = claims.get("exp")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(exp):
            return None
        if exp + self.clock_skew_seconds < current:
            return None
        nbf = claims.get("nbf")
        if nbf is not None:
            if (
                isinstance(nbf, bool)
                or not isinstance(nbf, (int, float))
                or not math.isfinite(nbf)
                or nbf - self.clock_skew_seconds > current
            ):
                return None
        if self.required_scope:
            scopes = set(str(claims.get("scope", "")).split())
            needed = set(self.required_scope.split())
            if not needed or not needed.issubset(scopes):
                return None
        return claims


class McpHttpHandler(BaseHTTPRequestHandler):
    """HTTP request handler for MCP JSON-RPC with bounded read timeout."""

    timeout = DEFAULT_SOCKET_TIMEOUT
    server_instance: Optional[McpServer] = None
    rate_limiter: Optional[RateLimiter] = None
    per_key_rate_limiter: Optional[RateLimiter] = None
    auth: Optional[AuthValidator] = None
    oauth2_validator: Optional[OAuth21TokenValidator] = None
    tenant_keys: Dict[str, str] = {}
    require_mtls: bool = False
    enable_ui: bool = False
    require_auth_for_metrics: bool = False
    allowed_hosts: Optional[Set[str]] = None
    max_body_size: int = MAX_BODY_SIZE
    server_start_time: float = time.time()
    metrics: Dict[str, int] = {
        "requests_total": 0,
        "auth_failures_total": 0,
        "rate_limited_total": 0,
    }

    # Bounded audit log & metrics lock (per-handler class via McpHttpServer)
    audit_log: Deque[Dict[str, Any]] = deque(maxlen=1000)
    state_lock: threading.Lock = threading.Lock()

    def _inc_metric(self, key: str) -> None:
        with self.state_lock:
            self.metrics[key] = self.metrics.get(key, 0) + 1

    def _is_https_request(self) -> bool:
        if hasattr(self.connection, "getpeercert"):
            return True
        trusted: Set[str] = getattr(self.server, "trusted_proxy_ips", set())
        real_ip = self.client_address[0]
        if trusted and real_ip in trusted:
            return self.headers.get("X-Forwarded-Proto", "").lower().strip() == "https"
        return False

    def _write_security_headers(self, *, csp: Optional[str] = None) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            csp or "default-src 'none'; frame-ancestors 'none'",
        )
        if csp is not None:
            self.send_header("Referrer-Policy", "no-referrer")
        if self._is_https_request():
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    def _send_error_json(
        self,
        status: int,
        payload: Dict[str, Any],
        extra: Optional[Dict[str, str]] = None,
        *,
        head_only: bool = False,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._write_security_headers()
        for hk, hv in (extra or {}).items():
            self.send_header(hk, hv)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _get_client_ip(self) -> str:
        """Resolve client IP from rightmost untrusted X-Forwarded-For hop."""
        real_ip = self.client_address[0]
        trusted: Set[str] = getattr(self.server, "trusted_proxy_ips", set())
        if trusted and real_ip in trusted:
            forwarded_list = self.headers.get_all("X-Forwarded-For") or []
            forwarded = ",".join(forwarded_list)
            if forwarded:
                parts = [p.strip() for p in forwarded.split(",") if p.strip()]
                for candidate in reversed(parts):
                    try:
                        canonical = str(ipaddress.ip_address(candidate))
                    except ValueError:
                        return real_ip
                    if canonical not in trusted and candidate not in trusted:
                        return canonical
                if parts:
                    try:
                        return str(ipaddress.ip_address(parts[0]))
                    except ValueError:
                        return real_ip
        return real_ip

    def _extract_api_key(self) -> Optional[str]:
        auth_headers = self.headers.get_all("Authorization") or []
        if len(auth_headers) == 1:
            auth_header = auth_headers[0].strip()
            if auth_header:
                parts = auth_header.split(None, 1)
                if len(parts) == 2 and parts[0].lower() == "bearer":
                    return parts[1].strip()
                if auth_header.lower().startswith("x-api-key:"):
                    return auth_header.split(":", 1)[1].strip()
        raw_api_key = self.headers.get("X-Api-Key")
        return raw_api_key.strip() if isinstance(raw_api_key, str) else None

    def _has_duplicate_auth_header(self) -> bool:
        return len(self.headers.get_all("Authorization") or []) > 1

    def _log_audit(self, action: str, ip: str, success: bool, details: str = "") -> None:
        """Thread-safe hash-chained audit log entry."""
        with self.state_lock:
            entry: Dict[str, Any] = {
                "timestamp": time.time(),
                "action": action,
                "ip": ip,
                "success": success,
                "details": redact_secrets(details),
            }
            if self.audit_log:
                prev = json.dumps(self.audit_log[-1], sort_keys=True)
                entry["prev_hash"] = hashlib.sha256(prev.encode()).hexdigest()
            entry["hash"] = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
            self.audit_log.append(entry)

    def _resolve_tenant(
        self, token: Optional[str], claims: Optional[Dict[str, Any]]
    ) -> Tuple[bool, Optional[str]]:
        if claims is not None:
            raw = claims.get("tenant_id")
            if isinstance(raw, str) and raw.strip():
                return True, raw.strip()
            # Never fall back to `sub` or `client_id` for tenant isolation when multi-tenant
            # isolation is configured: missing `tenant_id` must fail closed.
            if self.tenant_keys:
                return False, None
            return True, None
        if self.tenant_keys:
            if token and token in self.tenant_keys:
                return True, self.tenant_keys[token]
            # Never promote a shared fallback API key above tenant_keys isolation
            return False, None
        return True, None

    def _authenticate(self) -> Tuple[bool, str, Optional[str]]:
        """Validate mTLS (when enabled) AND API key / OAuth 2.1 -> (ok, bucket, tenant_id)."""
        mtls_bucket: Optional[str] = None
        if self.require_mtls:
            if not hasattr(self.connection, "getpeercert"):
                return False, "mtls_unavailable", None
            cert = self.connection.getpeercert()
            if not cert:
                return False, "mtls_missing_cert", None
            try:
                raw_der = self.connection.getpeercert(binary_form=True)
                cert_digest = hashlib.sha256(raw_der).hexdigest()[:16] if raw_der else "verified"
            except Exception:
                cert_digest = "verified"
            mtls_bucket = f"mtls:{cert_digest}"

        token = self._extract_api_key()
        has_api_keys = self.auth is not None and bool(self.auth._valid_keys)

        if has_api_keys and self.auth is not None and self.auth.validate(token):
            ok_t, tenant = self._resolve_tenant(token, None)
            if not ok_t:
                return False, "tenant_unmapped", None
            key_hash = hashlib.sha256((token or "").encode("utf-8")).hexdigest()[:16]
            bucket = f"{mtls_bucket}+key:{key_hash}" if mtls_bucket else f"key:{key_hash}"
            return True, bucket, tenant

        if self.oauth2_validator is not None:
            claims = self.oauth2_validator.validate(token)
            if claims is not None:
                ok_t, tenant = self._resolve_tenant(None, claims)
                if not ok_t:
                    return False, "oauth_missing_tenant", None
                sub = str(claims.get("sub") or claims.get("client_id") or "oauth2")
                key_hash = hashlib.sha256(sub.encode("utf-8")).hexdigest()[:16]
                bucket = f"{mtls_bucket}+oauth:{key_hash}" if mtls_bucket else f"oauth:{key_hash}"
                return True, bucket, tenant

        if mtls_bucket is not None and not has_api_keys and self.oauth2_validator is None:
            return True, mtls_bucket, None

        if not has_api_keys and self.oauth2_validator is None and not self.require_mtls:
            return True, "anonymous", None

        return False, "", None

    def _precheck_host_and_csrf(
        self, method: str, client_ip: str, *, head_only: bool = False
    ) -> bool:
        if not validate_host_header(self.headers.get("Host"), self.allowed_hosts):
            self._log_audit("invalid_host_header", client_ip, False, str(self.headers.get("Host")))
            self._send_error_json(
                403, {"error": {"code": 403, "message": "Invalid Host header"}}, head_only=head_only
            )
            return False
        csrf_err = check_csrf_headers(
            method, self.headers.get("Content-Type"), self.headers.get("Sec-Fetch-Site")
        )
        if csrf_err is not None:
            status, msg = csrf_err
            self._log_audit("csrf_blocked", client_ip, False, msg)
            self._send_error_json(
                status, {"error": {"code": status, "message": msg}}, head_only=head_only
            )
            return False
        if self._has_duplicate_auth_header():
            self._send_error_json(
                400,
                {"error": {"code": 400, "message": "Duplicate Authorization headers"}},
                head_only=head_only,
            )
            return False
        return True

    def do_POST(self) -> None:
        """Handle POST requests with pre-auth IP rate limits, auth, per-key limits, size checks."""
        path = self.path.split("?", 1)[0]
        is_rest = path.startswith("/v1/")
        client_ip = self._get_client_ip()
        remaining = 0
        self._inc_metric("requests_total")

        if not self._precheck_host_and_csrf("POST", client_ip):
            return

        if self.rate_limiter:
            allowed, remaining = self.rate_limiter.is_allowed(client_ip)
            if not allowed:
                self._inc_metric("rate_limited_total")
                self._log_audit("rate_limit_exceeded", client_ip, False, "ip")
                self._send_error_json(
                    429,
                    {"error": {"code": 429, "message": "Rate limit exceeded"}},
                    extra={"Retry-After": str(RATE_WINDOW)},
                )
                return

        authed, principal_bucket, tenant_id = self._authenticate()
        if not authed:
            self._inc_metric("auth_failures_total")
            self._log_audit("auth_failure", client_ip, False)
            self._send_error_json(401, {"error": {"code": 401, "message": "Unauthorized"}})
            return

        if self.per_key_rate_limiter and principal_bucket != "anonymous":
            key_allowed, key_remaining = self.per_key_rate_limiter.is_allowed(principal_bucket)
            if not key_allowed:
                self._inc_metric("rate_limited_total")
                self._log_audit("rate_limit_exceeded", client_ip, False, principal_bucket)
                self._send_error_json(
                    429,
                    {"error": {"code": 429, "message": "Per-key rate limit exceeded"}},
                    extra={"Retry-After": str(RATE_WINDOW)},
                )
                return
            remaining = min(remaining, key_remaining) if self.rate_limiter else key_remaining

        te_values = ",".join(self.headers.get_all("Transfer-Encoding") or []).lower()
        if te_values and te_values.strip() != "identity":
            self._send_error_json(
                400, {"error": {"code": 400, "message": "Transfer-Encoding unsupported"}}
            )
            return

        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) > 1 and len({v.strip() for v in cl_headers}) > 1:
            self._log_audit("conflicting_content_length", client_ip, False, str(cl_headers))
            self._send_error_json(
                400, {"error": {"code": 400, "message": "Conflicting Content-Length headers"}}
            )
            return
        raw_len = cl_headers[0].strip() if cl_headers else "0"
        if not (raw_len.isascii() and raw_len.isdigit()):
            self._log_audit("invalid_content_length", client_ip, False, str(raw_len))
            self._send_error_json(
                400, {"error": {"code": 400, "message": "Invalid Content-Length"}}
            )
            return
        content_length = int(raw_len)

        if content_length < 0:
            self._log_audit("invalid_content_length", client_ip, False, str(content_length))
            self._send_error_json(
                400, {"error": {"code": 400, "message": "Negative Content-Length not allowed"}}
            )
            return

        if content_length > self.max_body_size:
            self._log_audit("body_too_large", client_ip, False, f"size={content_length}")
            self._send_error_json(
                413, {"error": {"code": 413, "message": "Request body too large (max 1MB)"}}
            )
            return

        # Read and parse body cleanly with total read deadline (Slowloris defense)
        try:
            deadline = time.monotonic() + float(getattr(self, "timeout", DEFAULT_SOCKET_TIMEOUT))
            chunks: list[bytes] = []
            remaining_bytes = content_length
            while remaining_bytes > 0:
                if time.monotonic() > deadline:
                    raise TimeoutError("Total request body deadline exceeded")
                chunk = self.rfile.read(min(remaining_bytes, 65536))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining_bytes -= len(chunk)
            body = b"".join(chunks)
            if len(body) != content_length:
                self._log_audit("incomplete_body", client_ip, False)
                if is_rest:
                    self._send_error_json(
                        400, {"error": {"code": 400, "message": "Malformed request body"}}
                    )
                else:
                    self._send_json_error(-32700, "Incomplete request body")
                return
            decoded_body = body.decode("utf-8")
            request = json.loads(decoded_body)
        except (TimeoutError, OSError) as e:
            self._log_audit("read_timeout", client_ip, False, str(e))
            return
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            self._log_audit("parse_error", client_ip, False, str(e))
            if is_rest:
                self._send_error_json(
                    400, {"error": {"code": 400, "message": "Malformed request body"}}
                )
            else:
                self._send_json_error(-32700, "Parse error: malformed JSON or invalid UTF-8")
            return

        if not isinstance(request, dict):
            self._log_audit("invalid_request_type", client_ip, False, type(request).__name__)
            if is_rest:
                self._send_error_json(
                    400, {"error": {"code": 400, "message": "Malformed request body"}}
                )
            else:
                self._send_json_error(-32600, "Invalid Request: expected JSON object")
            return

        if not self.server_instance:
            self._log_audit("server_error", client_ip, False)
            self._send_json_error(-32603, "Server not initialized")
            return

        if is_rest:
            self._handle_rest_post(path, request, client_ip, tenant_id, remaining)
            return

        response = self.server_instance.handle(request, tenant_id=tenant_id)
        self._log_audit(
            "mcp_request",
            client_ip,
            "error" not in response,
            str(request.get("method", "unknown")),
        )

        # Send response with rate limit header BEFORE end_headers
        extra = {"X-RateLimit-Remaining": str(remaining)} if self.rate_limiter else None
        self._send_json(response, extra=extra)

    def _handle_rest_post(
        self,
        path: str,
        payload: Dict[str, Any],
        client_ip: str,
        tenant_id: Optional[str],
        remaining: int,
    ) -> None:
        if self.server_instance is None:
            raise RuntimeError("McpHttpHandler missing server_instance")
        raw_data = payload.get("data")
        if not isinstance(raw_data, str):
            self._send_error_json(
                400, {"error": {"code": 400, "message": "Field 'data' string required"}}
            )
            return
        if path == "/v1/vault/protect":
            default_id = f"{tenant_id}-default" if tenant_id else "default"
            key_id = str(payload.get("key_id") or default_id)
        elif path == "/v1/vault":
            key_id = str(
                payload.get("key_id") or (f"{tenant_id}-default" if tenant_id else "default")
            )
        elif path.startswith("/v1/vault/"):
            key_id = path[len("/v1/vault/") :]
        else:
            self._send_error_json(404, {"error": {"code": 404, "message": "Not found"}})
            return
        try:
            result = self.server_instance.rest_vault_store(
                key_id, raw_data.encode("utf-8"), tenant_id=tenant_id
            )
        except PermissionError:
            self._log_audit("bola_denied", client_ip, False, key_id)
            self._send_error_json(403, {"error": {"code": 403, "message": "Forbidden"}})
            return
        except ValueError:
            self._send_error_json(400, {"error": {"code": 400, "message": "Invalid vault request"}})
            return
        self._log_audit("rest_vault_store", client_ip, True, key_id)
        extra = {"X-RateLimit-Remaining": str(remaining)} if self.rate_limiter else None
        self._send_json(result, extra=extra)

    def do_DELETE(self) -> None:
        """Handle authenticated DELETE /v1/vault/<key_id> requests."""
        path = self.path.split("?", 1)[0]
        client_ip = self._get_client_ip()
        self._inc_metric("requests_total")
        if not self._precheck_host_and_csrf("DELETE", client_ip):
            return
        if self.rate_limiter:
            allowed, _ = self.rate_limiter.is_allowed(client_ip)
            if not allowed:
                self._inc_metric("rate_limited_total")
                self._send_error_json(
                    429,
                    {"error": {"code": 429, "message": "Rate limit exceeded"}},
                    extra={"Retry-After": str(RATE_WINDOW)},
                )
                return
        if not path.startswith("/v1/vault/") or path == "/v1/vault/":
            self._send_error_json(405, {"error": {"code": 405, "message": "Method Not Allowed"}})
            return
        has_cred = (
            (self.auth is not None and bool(self.auth._valid_keys))
            or (self.oauth2_validator is not None)
            or self.require_mtls
        )
        authed, principal_bucket, tenant_id = self._authenticate()
        if not (has_cred and authed):
            self._inc_metric("auth_failures_total")
            self._log_audit("vault_auth_failure", client_ip, False)
            self._send_error_json(401, {"error": "Unauthorized"})
            return
        if self.per_key_rate_limiter and principal_bucket != "anonymous":
            key_allowed, _ = self.per_key_rate_limiter.is_allowed(principal_bucket)
            if not key_allowed:
                self._inc_metric("rate_limited_total")
                self._send_error_json(
                    429,
                    {"error": {"code": 429, "message": "Per-key rate limit exceeded"}},
                    extra={"Retry-After": str(RATE_WINDOW)},
                )
                return
        if self.server_instance is None:
            raise RuntimeError("McpHttpHandler missing server_instance")
        key_id = path[len("/v1/vault/") :]
        try:
            self._send_json(self.server_instance.rest_vault_delete(key_id, tenant_id=tenant_id))
        except PermissionError:
            self._log_audit("bola_denied", client_ip, False, key_id)
            self._send_error_json(403, {"error": "Forbidden"})
        except KeyError:
            self._send_error_json(404, {"error": "Not Found"})
        except ValueError:
            self._send_error_json(400, {"error": "Invalid key identifier"})

    def _method_not_allowed(self) -> None:
        self._send_error_json(405, {"error": {"code": 405, "message": "Method Not Allowed"}})

    def do_PUT(self) -> None:
        self._method_not_allowed()

    def do_PATCH(self) -> None:
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:
        self._method_not_allowed()

    def do_HEAD(self) -> None:
        """Handle HEAD requests cleanly with identical status & security headers."""
        self._dispatch_get(head_only=True)

    def do_GET(self) -> None:
        """Handle GET requests"""
        self._dispatch_get(head_only=False)

    def _dispatch_get(self, *, head_only: bool = False) -> None:
        path = self.path.split("?", 1)[0]
        client_ip = self._get_client_ip()
        if not self._precheck_host_and_csrf(
            "HEAD" if head_only else "GET", client_ip, head_only=head_only
        ):
            return
        if self.enable_ui and path in ("/", "/ui", "/console"):
            if self.rate_limiter:
                allowed, remaining = self.rate_limiter.is_allowed(client_ip)
                if not allowed:
                    self._inc_metric("rate_limited_total")
                    self._log_audit("rate_limit_exceeded", client_ip, False, f"get:{path}")
                    self._send_error_json(
                        429,
                        {"error": {"code": 429, "message": "Rate limit exceeded"}},
                        extra={"Retry-After": str(RATE_WINDOW)},
                        head_only=head_only,
                    )
                    return
            from .deploy_ui import render_deployment_gui

            has_cred = (
                (self.auth is not None and bool(self.auth._valid_keys))
                or (self.oauth2_validator is not None)
                or self.require_mtls
            )
            enc = (
                getattr(self.server_instance.vault, "encryptor", None)
                if self.server_instance is not None and hasattr(self.server_instance, "vault")
                else None
            )
            pq_active = bool(getattr(enc, "is_quantum_safe", False))
            body, csp = render_deployment_gui(
                version=VERSION, pq_active=pq_active, auth_required=has_cred
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._write_security_headers(csp=csp)
            self.end_headers()
            if not head_only:
                self.wfile.write(body)
        elif path in ("/health", "/v1/health", "/ready"):
            if self.rate_limiter:
                allowed, remaining = self.rate_limiter.is_allowed(client_ip)
                if not allowed:
                    self._inc_metric("rate_limited_total")
                    self._log_audit("rate_limit_exceeded", client_ip, False, f"get:{path}")
                    self._send_error_json(
                        429,
                        {"error": {"code": 429, "message": "Rate limit exceeded"}},
                        extra={"Retry-After": str(RATE_WINDOW)},
                        head_only=head_only,
                    )
                    return
                extra = {"X-RateLimit-Remaining": str(remaining)}
            else:
                extra = None
            if path in ("/health", "/v1/health"):
                uptime = time.time() - self.server_start_time
                self._send_json(
                    {
                        "status": "ok",
                        "version": VERSION,
                        "name": "Abir-Guard MCP",
                        "uptime_seconds": round(uptime, 2),
                    },
                    extra=extra,
                    head_only=head_only,
                )
            else:
                ready = self.server_instance is not None
                self._send_json(
                    {"ready": ready, "version": VERSION}, extra=extra, head_only=head_only
                )
        elif path == "/metrics":
            if self.rate_limiter:
                allowed, _ = self.rate_limiter.is_allowed(client_ip)
                if not allowed:
                    self._inc_metric("rate_limited_total")
                    self._send_error_json(
                        429,
                        {"error": {"code": 429, "message": "Rate limit exceeded"}},
                        extra={"Retry-After": str(RATE_WINDOW)},
                        head_only=head_only,
                    )
                    return
            if self.require_auth_for_metrics:
                has_cred = (
                    (self.auth is not None and bool(self.auth._valid_keys))
                    or (self.oauth2_validator is not None)
                    or self.require_mtls
                )
                authed, _, _ = self._authenticate()
                if not (has_cred and authed):
                    self._inc_metric("auth_failures_total")
                    self._log_audit("metrics_auth_failure", client_ip, False)
                    self._send_error_json(401, {"error": "Unauthorized"}, head_only=head_only)
                    return
            with self.state_lock:
                req_tot = self.metrics.get("requests_total", 0)
                auth_fail = self.metrics.get("auth_failures_total", 0)
                rate_lim = self.metrics.get("rate_limited_total", 0)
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
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._write_security_headers()
            self.end_headers()
            if not head_only:
                self.wfile.write(body)
        elif path == "/audit":
            if self.rate_limiter:
                allowed, _ = self.rate_limiter.is_allowed(client_ip)
                if not allowed:
                    self._inc_metric("rate_limited_total")
                    self._log_audit("rate_limit_exceeded", client_ip, False, "audit_ip")
                    self._send_error_json(
                        429,
                        {"error": {"code": 429, "message": "Rate limit exceeded"}},
                        extra={"Retry-After": str(RATE_WINDOW)},
                        head_only=head_only,
                    )
                    return
            has_cred = (
                (self.auth is not None and bool(self.auth._valid_keys))
                or (self.oauth2_validator is not None)
                or self.require_mtls
            )
            authed, principal_bucket, audit_tenant = self._authenticate()
            if has_cred and authed:
                if self.per_key_rate_limiter and principal_bucket != "anonymous":
                    key_allowed, _ = self.per_key_rate_limiter.is_allowed(principal_bucket)
                    if not key_allowed:
                        self._inc_metric("rate_limited_total")
                        self._send_error_json(
                            429,
                            {"error": {"code": 429, "message": "Per-key rate limit exceeded"}},
                            extra={"Retry-After": str(RATE_WINDOW)},
                            head_only=head_only,
                        )
                        return
                if audit_tenant is not None:
                    self._send_error_json(403, {"error": "Forbidden"}, head_only=head_only)
                    return
                with self.state_lock:
                    entries = list(self.audit_log)[-100:]
                self._send_json({"log": entries}, head_only=head_only)
            else:
                self._inc_metric("auth_failures_total")
                self._log_audit("audit_auth_failure", client_ip, False)
                self._send_error_json(401, {"error": "Unauthorized"}, head_only=head_only)
        elif path == "/v1/vault" or path.startswith("/v1/vault/"):
            if self.rate_limiter:
                allowed, remaining = self.rate_limiter.is_allowed(client_ip)
                if not allowed:
                    self._inc_metric("rate_limited_total")
                    self._send_error_json(
                        429,
                        {"error": {"code": 429, "message": "Rate limit exceeded"}},
                        extra={"Retry-After": str(RATE_WINDOW)},
                        head_only=head_only,
                    )
                    return
            has_cred = (
                (self.auth is not None and bool(self.auth._valid_keys))
                or (self.oauth2_validator is not None)
                or self.require_mtls
            )
            authed, principal_bucket, tenant_id = self._authenticate()
            if not (has_cred and authed):
                self._inc_metric("auth_failures_total")
                self._log_audit("vault_auth_failure", client_ip, False)
                self._send_error_json(401, {"error": "Unauthorized"}, head_only=head_only)
                return
            if self.per_key_rate_limiter and principal_bucket != "anonymous":
                key_allowed, _ = self.per_key_rate_limiter.is_allowed(principal_bucket)
                if not key_allowed:
                    self._inc_metric("rate_limited_total")
                    self._send_error_json(
                        429,
                        {"error": {"code": 429, "message": "Per-key rate limit exceeded"}},
                        extra={"Retry-After": str(RATE_WINDOW)},
                        head_only=head_only,
                    )
                    return
            if self.server_instance is None:
                raise RuntimeError("McpHttpHandler missing server_instance")
            if path == "/v1/vault":
                self._send_json(
                    self.server_instance.rest_vault_list(tenant_id=tenant_id),
                    head_only=head_only,
                )
                return
            key_id = path[len("/v1/vault/") :]
            try:
                meta = self.server_instance.rest_vault_get(key_id, tenant_id=tenant_id)
                self._send_json(meta, head_only=head_only)
            except PermissionError:
                self._log_audit("bola_denied", client_ip, False, key_id)
                self._send_error_json(403, {"error": "Forbidden"}, head_only=head_only)
            except KeyError:
                self._send_error_json(404, {"error": "Not Found"}, head_only=head_only)
            except ValueError:
                self._send_error_json(400, {"error": "Invalid key identifier"}, head_only=head_only)
        else:
            if self.rate_limiter:
                allowed, _ = self.rate_limiter.is_allowed(client_ip)
                if not allowed:
                    self._inc_metric("rate_limited_total")
                    self._send_error_json(
                        429,
                        {"error": {"code": 429, "message": "Rate limit exceeded"}},
                        extra={"Retry-After": str(RATE_WINDOW)},
                        head_only=head_only,
                    )
                    return
            self._send_json_error(-32601, "Method not found", head_only=head_only)

    def _send_json(
        self,
        data: dict,
        *,
        extra: Optional[Dict[str, str]] = None,
        head_only: bool = False,
    ) -> None:
        """Send JSON response with security headers"""
        response = json.dumps(data).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self._write_security_headers()
        for hk, hv in (extra or {}).items():
            self.send_header(hk, hv)
        self.end_headers()
        if not head_only:
            self.wfile.write(response)

    def _send_json_error(self, code: int, message: str, *, head_only: bool = False) -> None:
        """Send JSON-RPC error response"""
        self._send_json(
            {"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}},
            head_only=head_only,
        )

    def log_message(self, format: str, *args: Any) -> None:
        """Log to stderr only with automatic secret redaction."""
        import sys

        msg = redact_secrets(format % args)
        sys.stderr.write(f"[MCP HTTP] {self._get_client_ip()} - {msg}\n")


class McpHttpServer:
    """
    Hardened MCP HTTP Server

    Usage:
        from abir_guard.mcp_http import McpHttpServer

        # Secure: localhost only, requires API key
        server = McpHttpServer(
            port=9090,
            api_key="your-secret-key-here"
        )
        server.start()

        # For testing only (binds to all interfaces):
        server = McpHttpServer(port=9090, public=True)
    """

    def __init__(
        self,
        port: int = 9090,
        host: str = "127.0.0.1",
        public: bool = False,
        api_key: Optional[str] = None,
        rate_limit: int = DEFAULT_RATE_LIMIT,
        per_key_rate_limit: Optional[int] = None,
        max_body: int = MAX_BODY_SIZE,
        ssl_cert: Optional[str] = None,
        ssl_key: Optional[str] = None,
        ssl_ca_cert: Optional[str] = None,
        oauth2_validator: Optional[OAuth21TokenValidator] = None,
        tenant_keys: Optional[Dict[str, str]] = None,
        allow_insecure_public: bool = False,
        allow_unauthenticated: bool = False,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        max_connections_per_ip: int = DEFAULT_MAX_CONNECTIONS_PER_IP,
        request_timeout: float = DEFAULT_SOCKET_TIMEOUT,
        trusted_proxy_ips: Optional[Iterable[str]] = None,
        enable_ui: bool = False,
        require_auth_for_metrics: bool = False,
        allowed_hosts: Optional[Iterable[str]] = None,
    ) -> None:
        if bool(ssl_cert) != bool(ssl_key):
            raise ValueError("Both ssl_cert and ssl_key must be provided together")
        if ssl_ca_cert and not (ssl_cert and ssl_key):
            raise ValueError("ssl_ca_cert (mTLS) requires both ssl_cert and ssl_key")
        has_mtls = bool(ssl_cert and ssl_key and ssl_ca_cert)
        self.tenant_keys: Dict[str, str] = dict(tenant_keys or {})
        has_auth = (
            bool(api_key) or bool(self.tenant_keys) or (oauth2_validator is not None) or has_mtls
        )
        effective_public = bool(public or not is_loopback_host(host))
        if effective_public and not has_auth and not allow_insecure_public:  # nosec B104
            raise ValueError(
                "Refusing to bind publicly on non-loopback address without "
                "api_key, OAuth2.1, or mTLS. Provide authentication or pass "
                "allow_insecure_public=True."
            )
        if not has_auth and not (allow_unauthenticated or allow_insecure_public):
            raise ValueError(
                "Mandatory authentication enabled by default: provide api_key, oauth2_validator, "
                "or mTLS (ssl_ca_cert), or pass allow_unauthenticated=True for local dev only."
            )
        self.port = port
        self.host = "0.0.0.0" if public else host  # nosec B104
        self.api_key = api_key
        self.rate_limit = rate_limit
        self.per_key_rate_limit = (
            per_key_rate_limit if per_key_rate_limit is not None else rate_limit
        )
        self.max_body = max_body
        self.ssl_cert = ssl_cert
        self.ssl_key = ssl_key
        self.ssl_ca_cert = ssl_ca_cert
        self.require_mtls = has_mtls
        self.oauth2_validator = oauth2_validator
        self.max_connections = max_connections
        self.max_connections_per_ip = max_connections_per_ip
        self.request_timeout = request_timeout
        self.trusted_proxy_ips: Set[str] = {
            str(ipaddress.ip_address(ip.strip())) if ip.strip() else ""
            for ip in (trusted_proxy_ips or ())
            if ip.strip()
        }
        self.enable_ui = enable_ui
        self.require_auth_for_metrics = require_auth_for_metrics
        if allowed_hosts is not None:
            self.allowed_hosts: Optional[Set[str]] = set(allowed_hosts)
        elif not effective_public and not self.trusted_proxy_ips:
            self.allowed_hosts = {"127.0.0.1", "localhost", "::1"}
        else:
            self.allowed_hosts = None
        self.server: Optional[_HardenedThreadingHttpServer] = None
        self.thread: Optional[Thread] = None
        self.mcp = McpServer()
        self.rate_limiter = RateLimiter(rate_limit)
        self.per_key_limiter = RateLimiter(self.per_key_rate_limit)
        self.auth = AuthValidator(api_key, extra_keys=self.tenant_keys.keys())
        self.metrics: Dict[str, int] = {
            "requests_total": 0,
            "auth_failures_total": 0,
            "rate_limited_total": 0,
        }

    def _make_handler(self) -> Type[McpHttpHandler]:
        mcp = self.mcp
        rate_limiter = self.rate_limiter
        per_key_limiter = self.per_key_limiter
        auth = self.auth
        oauth2_validator = self.oauth2_validator
        tenant_keys = self.tenant_keys
        require_mtls = self.require_mtls
        enable_ui = self.enable_ui
        require_auth_for_metrics = self.require_auth_for_metrics
        allowed_hosts = self.allowed_hosts
        max_body = self.max_body
        req_timeout = self.request_timeout
        start_time = time.time()
        audit_log: Deque[Dict[str, Any]] = deque(maxlen=1000)
        metrics = self.metrics

        class _BoundHandler(McpHttpHandler):
            timeout = req_timeout

        _BoundHandler.server_instance = mcp
        _BoundHandler.rate_limiter = rate_limiter
        _BoundHandler.per_key_rate_limiter = per_key_limiter
        _BoundHandler.auth = auth
        _BoundHandler.oauth2_validator = oauth2_validator
        _BoundHandler.tenant_keys = tenant_keys
        _BoundHandler.require_mtls = require_mtls
        _BoundHandler.enable_ui = enable_ui
        _BoundHandler.require_auth_for_metrics = require_auth_for_metrics
        _BoundHandler.allowed_hosts = allowed_hosts
        _BoundHandler.max_body_size = max_body
        _BoundHandler.server_start_time = start_time
        _BoundHandler.audit_log = audit_log
        _BoundHandler.metrics = metrics
        _BoundHandler.state_lock = threading.Lock()
        return _BoundHandler

    def start(self, blocking: bool = False) -> None:
        """Start the HTTP server"""
        handler_cls = self._make_handler()
        server = _HardenedThreadingHttpServer(
            (self.host, self.port),
            handler_cls,
            max_connections=self.max_connections,
            max_connections_per_ip=self.max_connections_per_ip,
            request_timeout=self.request_timeout,
        )
        server.trusted_proxy_ips = self.trusted_proxy_ips

        if self.ssl_cert and self.ssl_key:
            import ssl

            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(self.ssl_cert, self.ssl_key)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                if self.ssl_ca_cert:
                    ctx.load_verify_locations(cafile=self.ssl_ca_cert)
                    ctx.verify_mode = ssl.CERT_REQUIRED
                # Perform TLS handshake in worker threads, never on the main acceptor thread
                server.socket = ctx.wrap_socket(
                    server.socket, server_side=True, do_handshake_on_connect=False
                )
            except Exception:
                server.server_close()
                raise
            scheme = "https"
        else:
            scheme = "http"

        self.server = server
        if not blocking:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.thread = thread

        bound_port = server.server_port
        print(f"MCP HTTP server running on {scheme}://{self.host}:{bound_port}")
        print(f"Health check: {scheme}://{self.host}:{bound_port}/health")
        if self.enable_ui:
            print(f"Deployment GUI: {scheme}://{self.host}:{bound_port}/ui")
        if self.auth._valid_keys or self.oauth2_validator is not None or self.require_mtls:
            print("Authentication: enabled (Bearer token / OAuth2.1 / mTLS required)")
        else:
            print("WARNING: Authentication disabled (localhost only; not for production)")

        if blocking:
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                self.stop()

    def stop(self) -> None:
        """Stop the HTTP server"""
        if self.server:
            self.server.shutdown()
            print("MCP HTTP server stopped")


def demo() -> None:
    """Demo MCP HTTP server"""
    print("=" * 50)
    print("Abir-Guard: MCP HTTP Server Demo")
    print("=" * 50)

    server = McpHttpServer(port=9090, api_key="demo-key")
    server.start()

    import time

    print("\nServer running for 5 seconds...")
    time.sleep(5)

    server.stop()


if __name__ == "__main__":
    demo()
