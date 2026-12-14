#!/usr/bin/env python3
"""Real local loopback HTTP load, idle-socket resilience, and malformed-input stress harness."""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import socket
import statistics
import time
from pathlib import Path
from typing import Dict, List

from abir_guard.mcp_http import McpHttpServer


def run_http_load_benchmark() -> Dict[str, object]:
    srv = McpHttpServer(
        port=0,
        host="127.0.0.1",
        api_key="bench-token-secret",
        rate_limit=5000,
        per_key_rate_limit=5000,
        max_connections=64,
        request_timeout=5.0,
    )
    srv.start(blocking=False)
    idle_sockets: List[socket.socket] = []
    try:
        assert srv.server is not None
        port = srv.server.server_port

        # Hold 8 idle unauthenticated sockets open during the entire load run
        for _ in range(8):
            idle_sockets.append(socket.create_connection(("127.0.0.1", port), timeout=3))

        # Provision one agent key
        init_conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        init_body = json.dumps(
            {"jsonrpc": "2.0", "id": 0, "method": "generate_key", "params": {"key_id": "bench-k"}}
        ).encode()
        init_conn.request(
            "POST",
            "/",
            body=init_body,
            headers={
                "Authorization": "Bearer bench-token-secret",
                "Content-Length": str(len(init_body)),
            },
        )
        assert init_conn.getresponse().status == 200
        init_conn.close()

        # Concurrent authenticated POST burst (200 requests across 8 workers)
        total_requests = 200
        latencies_ms: List[float] = []
        failures = 0

        def _worker(idx: int) -> float:
            payload = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "encrypt",
                    "params": {"key_id": "bench-k", "data": f"payload-{idx}"},
                }
            ).encode()
            t0 = time.perf_counter()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "POST",
                "/",
                body=payload,
                headers={
                    "Authorization": "Bearer bench-token-secret",
                    "Content-Length": str(len(payload)),
                },
            )
            resp = conn.getresponse()
            _ = resp.read()
            conn.close()
            if resp.status != 200:
                raise RuntimeError(f"Unexpected HTTP {resp.status}")
            return (time.perf_counter() - t0) * 1000.0

        t_start = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for res in pool.map(_worker, range(total_requests)):
                latencies_ms.append(res)
        wall_s = time.perf_counter() - t_start

        # Malformed fuzz burst
        malformed_ok = 0
        for bad in (b"[]", b"null", b"123", b"\xff\xfe", b"{bad-json"):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            c.request(
                "POST",
                "/",
                body=bad,
                headers={
                    "Authorization": "Bearer bench-token-secret",
                    "Content-Length": str(len(bad)),
                },
            )
            r = c.getresponse()
            if r.status == 200 and "error" in json.loads(r.read()):
                malformed_ok += 1
            c.close()

        # Verify /health remains responsive after burst + held idle sockets
        hc = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        t_h = time.perf_counter()
        hc.request("GET", "/health")
        hr = hc.getresponse()
        health_ms = (time.perf_counter() - t_h) * 1000.0
        assert hr.status == 200
        hc.close()

        latencies_ms.sort()
        return {
            "target": "127.0.0.1 (ThreadingHTTPServer loopback)",
            "concurrent_workers": 8,
            "held_idle_sockets": len(idle_sockets),
            "requests_total": total_requests,
            "failures": failures,
            "wall_seconds": round(wall_s, 3),
            "throughput_rps": round(total_requests / wall_s, 1),
            "p50_ms": round(statistics.median(latencies_ms), 2),
            "p95_ms": round(latencies_ms[int(0.95 * len(latencies_ms))], 2),
            "malformed_inputs_handled": malformed_ok,
            "health_probe_ms": round(health_ms, 2),
        }
    finally:
        for sock in idle_sockets:
            sock.close()
        srv.stop()


def main() -> None:
    report = run_http_load_benchmark()
    out = Path("BENCHMARK_RESULTS/http_load_v430.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
