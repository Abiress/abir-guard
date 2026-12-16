"""
Phase 4 Performance Benchmarking utilities.

Provides practical throughput benchmarks for core vault crypto operations
and cloud-envelope encryption paths, with a helper for the 10k ops/sec
target called out in the Phase 4 roadmap.
"""

import asyncio
import concurrent.futures
import os
import time
from dataclasses import dataclass
from typing import Any, Callable, Coroutine

from . import HybridEncryptor
from .cloud_kms import CloudKmsEnvelope, LocalMockKmsBackend


@dataclass
class BenchmarkResult:
    """Single benchmark run result."""

    name: str
    iterations: int
    total_seconds: float
    operations_per_second: float


class Phase4Benchmark:
    """Benchmark runner for Phase 4 performance objectives."""

    def __init__(self, *, use_pq: bool = False) -> None:
        # Microbenchmark AES-256-GCM vs optional PQ-hybrid roundtrips cleanly
        self._encryptor = HybridEncryptor(use_pq=use_pq, require_pq=use_pq)

    async def run_vault_roundtrip(
        self,
        iterations: int = 20_000,
        concurrency: int = 64,
        payload_size: int = 128,
    ) -> BenchmarkResult:
        """Benchmark in-memory encrypt+decrypt roundtrips via bounded worker pool."""
        if iterations <= 0:
            raise ValueError("iterations must be > 0")
        if concurrency <= 0:
            raise ValueError("concurrency must be > 0")
        if payload_size <= 0:
            raise ValueError("payload_size must be > 0")

        keypair, shared = self._encryptor.generate_keypair()
        remaining = iterations
        lock = asyncio.Lock()

        async def worker() -> None:
            nonlocal remaining
            payload = os.urandom(payload_size)
            while True:
                async with lock:
                    if remaining <= 0:
                        return
                    remaining -= 1
                ct = self._encryptor.encrypt(payload, keypair)
                pt = self._encryptor.decrypt(ct, shared)
                if pt != payload:
                    raise RuntimeError("roundtrip verification failed")

        started = time.perf_counter()
        await asyncio.gather(*(worker() for _ in range(min(concurrency, iterations))))
        elapsed = time.perf_counter() - started

        return BenchmarkResult(
            name="vault_roundtrip",
            iterations=iterations,
            total_seconds=elapsed,
            operations_per_second=iterations / elapsed if elapsed > 0 else 0.0,
        )

    async def run_envelope_roundtrip(
        self,
        iterations: int = 10_000,
        concurrency: int = 32,
        payload_size: int = 1024,
    ) -> BenchmarkResult:
        """Benchmark cloud-envelope encryption/decryption with mock KMS."""
        if iterations <= 0:
            raise ValueError("iterations must be > 0")
        if concurrency <= 0:
            raise ValueError("concurrency must be > 0")
        if payload_size <= 0:
            raise ValueError("payload_size must be > 0")

        backend = LocalMockKmsBackend("phase4-benchmark-key")
        envelope = CloudKmsEnvelope(
            provider="mock",
            key_id="phase4-benchmark-key",
            backend=backend,
            allow_insecure_mock=True,
        )
        remaining = iterations
        lock = asyncio.Lock()

        async def worker() -> None:
            nonlocal remaining
            payload = os.urandom(payload_size)
            while True:
                async with lock:
                    if remaining <= 0:
                        return
                    remaining -= 1
                ct = envelope.encrypt(payload)
                pt = envelope.decrypt(ct)
                if pt != payload:
                    raise RuntimeError("envelope roundtrip verification failed")

        started = time.perf_counter()
        await asyncio.gather(*(worker() for _ in range(min(concurrency, iterations))))
        elapsed = time.perf_counter() - started

        return BenchmarkResult(
            name="cloud_envelope_roundtrip",
            iterations=iterations,
            total_seconds=elapsed,
            operations_per_second=iterations / elapsed if elapsed > 0 else 0.0,
        )

    @staticmethod
    def meets_target(result: BenchmarkResult, target_ops_per_second: int = 10_000) -> bool:
        """Return True when benchmark throughput reaches Phase 4 target."""
        if target_ops_per_second <= 0:
            raise ValueError("target_ops_per_second must be > 0")
        return result.operations_per_second >= target_ops_per_second


def run_sync(coro_factory: Callable[[], Coroutine[Any, Any, BenchmarkResult]]) -> BenchmarkResult:
    """Synchronous helper for CLI/scripts (safe even inside active event loops)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro_factory())
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro_factory()).result()
