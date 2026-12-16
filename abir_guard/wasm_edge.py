"""Phase 6 WASM/edge deployment manifest helpers."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, Mapping


@dataclass(frozen=True)
class WasmTarget:
    name: str
    runtime: str
    entrypoint: str


class WasmEdgeBuilder:
    """Generate deployment manifest templates for browser and edge runtimes."""

    def __init__(self) -> None:
        self.targets: Mapping[str, WasmTarget] = MappingProxyType(
            {
                "browser": WasmTarget("browser", "web", "abir_guard_wasm.js"),
                "deno": WasmTarget("deno", "deno", "mod.ts"),
                "cloudflare": WasmTarget("cloudflare", "workers", "worker.js"),
            }
        )

    def target_spec(self, target: str) -> Dict[str, str]:
        key = target.strip().lower() if isinstance(target, str) else ""
        if key not in self.targets:
            raise ValueError(f"unsupported target: {target}")
        t = self.targets[key]
        return {
            "target": t.name,
            "runtime": t.runtime,
            "entrypoint": t.entrypoint,
            "wasm_module": "abir_guard_bg.wasm",
            "memory_model": "zero-copy",
            "pq_suite": "ML-KEM-1024+X25519+AES-256-GCM",
            "status": "manifest-template-only",
            "is_simulated_manifest": "true",
        }

    def all_specs(self) -> Dict[str, Dict[str, str]]:
        return {k: self.target_spec(k) for k in self.targets}
