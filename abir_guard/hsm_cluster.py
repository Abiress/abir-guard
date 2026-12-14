"""Phase 6 multi-HSM cluster routing with failover and region awareness."""

from __future__ import annotations

import itertools
import threading
from dataclasses import dataclass
from typing import Dict, List, Protocol


class HsmClusterError(Exception):
    """Raised when HSM cluster cannot serve requests."""


class HsmProvider(Protocol):
    region: str

    def is_healthy(self) -> bool: ...

    def sign(self, key_id: str, data: bytes) -> bytes: ...


@dataclass
class ClusterProvider:
    provider_id: str
    region: str
    weight: int
    provider: HsmProvider


class HsmCluster:
    """Weighted, health-aware provider selection with regional failover."""

    def __init__(self, providers: List[ClusterProvider]):
        if not providers:
            raise ValueError("providers cannot be empty")
        self._providers = providers
        weighted_ids: List[int] = []
        for idx, p in enumerate(providers):
            weighted_ids.extend([idx] * max(1, p.weight))
        self._cycle = itertools.cycle(weighted_ids)
        self._lock = threading.Lock()

    def healthy_regions(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for p in self._providers:
            if p.provider.is_healthy():
                counts[p.region] = counts.get(p.region, 0) + 1
        return counts

    def sign(self, key_id: str, data: bytes, preferred_region: str | None = None) -> bytes:
        candidates = self._providers
        if preferred_region is not None:
            regional = [p for p in candidates if p.region == preferred_region]
            if regional:
                candidates = regional

        healthy = [p for p in candidates if p.provider.is_healthy()]
        if not healthy:
            # regional failover to any healthy provider
            healthy = [p for p in self._providers if p.provider.is_healthy()]
        if not healthy:
            raise HsmClusterError("no healthy HSM providers available")

        selected: ClusterProvider | None = None
        healthy_ids = {p.provider_id for p in healthy}
        max_steps = sum(max(1, p.weight) for p in self._providers) + 1
        with self._lock:
            for _ in range(max_steps):
                idx = next(self._cycle)
                candidate = self._providers[idx]
                if candidate.provider_id in healthy_ids:
                    selected = candidate
                    break

        ordered = [selected] + [p for p in healthy if p is not selected] if selected else healthy
        last_exc: Exception | None = None
        for provider in ordered:
            try:
                return provider.provider.sign(key_id, data)
            except Exception as exc:
                last_exc = exc
                continue
        raise HsmClusterError(f"all healthy HSM providers failed: {last_exc}")
