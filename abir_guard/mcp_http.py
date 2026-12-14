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

import hashlib
import hmac
import ipaddress
import json
import logging
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any, Deque, Dict, Optional, Set, Tuple, Type

from . import VERSION, McpServer

MAX_BODY_SIZE = 1024 * 1024  # 1MB max request body
DEFAULT_RATE_LIMIT = 100  # requests per minute per IP
RATE_WINDOW = 60  # seconds
DEFAULT_SOCKET_TIMEOUT = 10.0
DEFAULT_MAX_CONNECTIONS = 64


class _HardenedThreadingHttpServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with daemon workers and a hard cap on active connections."""

    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(
        self,
        server_address: Tuple[str, int],
        RequestHandlerClass: Any,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
    ) -> None:
        self._conn_sem = threading.BoundedSemaphore(max(1, max_connections))
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            # Reject excess concurrent connections immediately instead of queuing unbounded threads
            try:
                self.shutdown_request(request)
            except Exception:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


class RateLimiter:
    """Token bucket rate limiter per IP"""

    def __init__(self, max_requests: int = DEFAULT_RATE_LIMIT, window: int = RATE_WINDOW):
        self.max_requests = max_requests
        self.window = window
        self._requests: Dict[str, list] = defaultdict(list)
        self._lock = threading.Lock()

    def is_allowed(self, ip: str) -> Tuple[bool, int]:
        """Check if request is allowed. Returns (allowed, remaining)."""
        now = time.time()
        with self._lock:
            # Clean old entries
            cutoff = now - self.window
            self._requests[ip] = [t for t in self._requests[ip] if t > cutoff]

            count = len(self._requests[ip])
            if count >= self.max_requests:
                return False, 0

            self._requests[ip].append(now)
            return True, self.max_requests - count - 1

    def reset(self, ip: str) -> None:
        with self._lock:
            self._requests.pop(ip, None)


class AuthValidator:
    """HMAC-based API key authentication"""

    def __init__(self, api_key: Optional[str] = None) -> None:
        self.api_key = api_key
        self._valid_keys: Set[str] = set()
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
        if not provided_key:
            return False
        return any(hmac.compare_digest(provided_key, k) for k in self._valid_keys)


class McpHttpHandler(BaseHTTPRequestHandler):
    """HTTP request handler for MCP JSON-RPC with bounded read timeout."""

    timeout = DEFAULT_SOCKET_TIMEOUT
    server_instance: Optional[McpServer] = None
    rate_limiter: Optional[RateLimiter] = None
    auth: Optional[AuthValidator] = None
    max_body_size: int = MAX_BODY_SIZE
    server_start_time: float = time.time()

    # Bounded audit log (per-handler class via McpHttpServer)
    audit_log: Deque[Dict[str, Any]] = deque(maxlen=1000)

    def _get_client_ip(self) -> str:
        """Get client IP for rate limiting.

        X-Forwarded-For is ONLY trusted when the connection comes from a
        configured trusted proxy IP.  Blindly trusting XFF allows any
        attacker to spoof their IP and bypass rate limiting.
        """
        real_ip = self.client_address[0]
        trusted: Set[str] = getattr(self.server, "trusted_proxy_ips", set())
        if trusted and real_ip in trusted:
            forwarded = self.headers.get("X-Forwarded-For", "")
            if forwarded:
                # Use the first (leftmost) IP — the actual client
                candidate = forwarded.split(",")[0].strip()
                try:
                    # Validate it's a real IP address before trusting it
                    ipaddress.ip_address(candidate)
                    return candidate
                except ValueError:
                    pass  # malformed header — fall back to real_ip
        return real_ip

    def _extract_api_key(self) -> Optional[str]:
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            return auth_header[7:]
        if auth_header.startswith("X-Api-Key: "):
            return auth_header[11:]
        return self.headers.get("X-Api-Key")

    def _log_audit(self, action: str, ip: str, success: bool, details: str = "") -> None:
        """Tamper-evident audit log entry"""
        entry: Dict[str, Any] = {
            "timestamp": time.time(),
            "action": action,
            "ip": ip,
            "success": success,
            "details": details,
        }
        # Hash chain: each entry includes hash of previous entry
        if self.audit_log:
            prev = json.dumps(self.audit_log[-1], sort_keys=True)
            entry["prev_hash"] = hashlib.sha256(prev.encode()).hexdigest()
        entry["hash"] = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
        self.audit_log.append(entry)

    def do_POST(self) -> None:
        """Handle POST requests with auth, rate limit, body size checks"""
        client_ip = self._get_client_ip()
        remaining = 0

        # Rate limiting
        if self.rate_limiter:
            allowed, remaining = self.rate_limiter.is_allowed(client_ip)
            if not allowed:
                self._log_audit("rate_limit_exceeded", client_ip, False)
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Retry-After", str(RATE_WINDOW))
                self.end_headers()
                self.wfile.write(
                    json.dumps({"error": {"code": 429, "message": "Rate limit exceeded"}}).encode()
                )
                return

        # Authentication
        if self.auth:
            api_key = self._extract_api_key()
            if not self.auth.validate(api_key):
                self._log_audit("auth_failure", client_ip, False)
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps({"error": {"code": 401, "message": "Unauthorized"}}).encode()
                )
                return

        # Body size check (reject invalid or negative Content-Length)
        raw_len = self.headers.get("Content-Length", "0")
        try:
            content_length = int(raw_len)
        except ValueError:
            self._log_audit("invalid_content_length", client_ip, False, str(raw_len))
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(
                json.dumps({"error": {"code": 400, "message": "Invalid Content-Length"}}).encode()
            )
            return

        if content_length < 0:
            self._log_audit("invalid_content_length", client_ip, False, str(content_length))
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {"error": {"code": 400, "message": "Negative Content-Length not allowed"}}
                ).encode()
            )
            return

        if content_length > self.max_body_size:
            self._log_audit("body_too_large", client_ip, False, f"size={content_length}")
            self.send_response(413)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {"error": {"code": 413, "message": "Request body too large (max 1MB)"}}
                ).encode()
            )
            return

        # Read and parse body cleanly (reject invalid UTF-8, timeouts, and non-object JSON)
        try:
            body = self.rfile.read(content_length)
            if len(body) != content_length:
                self._log_audit("incomplete_body", client_ip, False)
                self._send_json_error(-32700, "Incomplete request body")
                return
            decoded_body = body.decode("utf-8")
            request = json.loads(decoded_body)
        except (TimeoutError, OSError) as e:
            self._log_audit("read_timeout", client_ip, False, str(e))
            return
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            self._log_audit("parse_error", client_ip, False, str(e))
            self._send_json_error(-32700, f"Parse error: {e}")
            return

        if not isinstance(request, dict):
            self._log_audit("invalid_request_type", client_ip, False, type(request).__name__)
            self._send_json_error(-32600, "Invalid Request: expected JSON object")
            return

        # Dispatch to MCP server
        if self.server_instance:
            response = self.server_instance.handle(request)
            self._log_audit(
                "mcp_request", client_ip, "error" not in response, request.get("method", "unknown")
            )
        else:
            self._log_audit("server_error", client_ip, False)
            self._send_json_error(-32603, "Server not initialized")
            return

        # Send response with rate limit header BEFORE end_headers
        if self.rate_limiter:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-RateLimit-Remaining", str(remaining))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            response_bytes = json.dumps(response).encode("utf-8")
            self.send_header("Content-Length", str(len(response_bytes)))
            self.end_headers()
            self.wfile.write(response_bytes)
        else:
            self._send_json(response)

    def do_GET(self) -> None:
        """Handle GET requests"""
        if self.path == "/health":
            uptime = time.time() - self.server_start_time
            self._send_json(
                {
                    "status": "ok",
                    "version": VERSION,
                    "name": "Abir-Guard MCP",
                    "uptime_seconds": round(uptime, 2),
                }
            )
        elif self.path == "/audit":
            api_key = self._extract_api_key()
            if (
                self.auth is not None
                and bool(self.auth._valid_keys)
                and self.auth.validate(api_key)
            ):
                self._send_json({"log": list(self.audit_log)[-100:]})
            else:
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": "Unauthorized"}).encode())
        else:
            self._send_json_error(-32601, "Method not found")

    def _send_json(self, data: dict) -> None:
        """Send JSON response with security headers"""
        response = json.dumps(data).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(response)

    def _send_json_error(self, code: int, message: str) -> None:
        """Send JSON-RPC error response"""
        self._send_json({"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}})

    def log_message(self, format: str, *args: Any) -> None:
        """Log to stderr only (not stdout to avoid info leaks)"""
        import sys

        sys.stderr.write(f"[MCP HTTP] {self._get_client_ip()} - {format % args}\n")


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
        max_body: int = MAX_BODY_SIZE,
        ssl_cert: Optional[str] = None,
        ssl_key: Optional[str] = None,
        allow_insecure_public: bool = False,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        request_timeout: float = DEFAULT_SOCKET_TIMEOUT,
    ) -> None:
        if (public or host == "0.0.0.0") and not api_key and not allow_insecure_public:  # nosec B104
            raise ValueError(
                "Refusing to bind publicly (0.0.0.0) without an api_key. "
                "Provide api_key or pass allow_insecure_public=True."
            )
        self.port = port
        self.host = "0.0.0.0" if public else host  # nosec B104
        self.api_key = api_key
        self.rate_limit = rate_limit
        self.max_body = max_body
        self.ssl_cert = ssl_cert
        self.ssl_key = ssl_key
        self.max_connections = max_connections
        self.request_timeout = request_timeout
        self.server: Optional[_HardenedThreadingHttpServer] = None
        self.thread: Optional[Thread] = None
        self.mcp = McpServer()
        self.rate_limiter = RateLimiter(rate_limit)
        self.auth = AuthValidator(api_key)

    def _make_handler(self) -> Type[McpHttpHandler]:
        mcp = self.mcp
        rate_limiter = self.rate_limiter
        auth = self.auth
        max_body = self.max_body
        req_timeout = self.request_timeout
        start_time = time.time()
        audit_log: Deque[Dict[str, Any]] = deque(maxlen=1000)

        class _BoundHandler(McpHttpHandler):
            timeout = req_timeout

        _BoundHandler.server_instance = mcp
        _BoundHandler.rate_limiter = rate_limiter
        _BoundHandler.auth = auth
        _BoundHandler.max_body_size = max_body
        _BoundHandler.server_start_time = start_time
        _BoundHandler.audit_log = audit_log
        return _BoundHandler

    def start(self, blocking: bool = False) -> None:
        """Start the HTTP server"""
        handler_cls = self._make_handler()
        server = _HardenedThreadingHttpServer(
            (self.host, self.port),
            handler_cls,
            max_connections=self.max_connections,
        )

        if self.ssl_cert and self.ssl_key:
            import ssl

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(self.ssl_cert, self.ssl_key)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            scheme = "https"
        else:
            scheme = "http"

        self.server = server
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.thread = thread

        print(f"MCP HTTP server running on {scheme}://{self.host}:{self.port}")
        print(f"Health check: {scheme}://{self.host}:{self.port}/health")
        if self.api_key:
            print("Authentication: enabled (Bearer token required)")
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
