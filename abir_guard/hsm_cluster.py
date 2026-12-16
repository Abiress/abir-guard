"""Phase 6 multi-HSM cluster routing with failover and region awareness."""

from __future__ import annotations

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
    """Smooth weighted, health-aware provider selection with regional failover."""

    MAX_WEIGHT = 100

    def __init__(self, providers: List[ClusterProvider]):
        if not providers:
            raise ValueError("providers cannot be empty")
        seen_ids: set[str] = set()
        for p in providers:
            if not isinstance(p.provider_id, str) or not p.provider_id.strip():
                raise ValueError("provider_id must be non-empty")
            if p.provider_id in seen_ids:
                raise ValueError(f"Duplicate provider_id: {p.provider_id}")
            seen_ids.add(p.provider_id)
            if (
                isinstance(p.weight, bool)
                or not isinstance(p.weight, int)
                or not (1 <= p.weight <= self.MAX_WEIGHT)
            ):
                raise ValueError(f"weight must be an int in 1..{self.MAX_WEIGHT}")
        self._providers = list(providers)
        self._current_weights: Dict[str, int] = {p.provider_id: 0 for p in self._providers}
        self._lock = threading.Lock()

    @staticmethod
    def _safe_healthy(provider: ClusterProvider) -> bool:
        try:
            return bool(provider.provider.is_healthy())
        except Exception:
            return False

    def healthy_regions(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for p in self._providers:
            if self._safe_healthy(p):
                counts[p.region] = counts.get(p.region, 0) + 1
        return counts

    def sign(self, key_id: str, data: bytes, preferred_region: str | None = None) -> bytes:
        candidates = self._providers
        if preferred_region is not None:
            regional = [p for p in candidates if p.region == preferred_region]
            if regional:
                candidates = regional

        healthy = [p for p in candidates if self._safe_healthy(p)]
        if not healthy:
            healthy = [p for p in self._providers if self._safe_healthy(p)]
        if not healthy:
            raise HsmClusterError("no healthy HSM providers available")

        with self._lock:
            total_w = sum(p.weight for p in healthy)
            selected: ClusterProvider | None = None
            best_score = None
            for p in healthy:
                cur = self._current_weights.get(p.provider_id, 0) + p.weight
                self._current_weights[p.provider_id] = cur
                if best_score is None or cur > best_score:
                    best_score = cur
                    selected = p
            if selected is not None:
                self._current_weights[selected.provider_id] -= total_w

        ordered = [selected] + [p for p in healthy if p is not selected] if selected else healthy
        last_exc: Exception | None = None
        for provider in ordered:
            try:
                return provider.provider.sign(key_id, data)
            except Exception as exc:
                last_exc = exc
                continue
        raise HsmClusterError(f"all healthy HSM providers failed: {last_exc}")
