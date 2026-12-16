"""Phase 6 federated vault mesh with CRDT-based sync."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional


class FederationError(Exception):
    """Raised when federation operations fail validation."""


@dataclass
class CrdtRecord:
    """LWW-element record replicated across nodes."""

    key_id: str
    value_b64: str
    logical_ts: int
    node_id: str
    tombstone: bool = False


class FederatedVaultNode:
    """Distributed node with deterministic CRDT conflict resolution."""

    def __init__(self, node_id: str, cluster_key: bytes):
        if not node_id:
            raise ValueError("node_id cannot be empty")
        if len(cluster_key) < 32:
            raise ValueError("cluster_key must be at least 32 bytes")
        self.node_id = node_id
        self._cluster_key = cluster_key
        self._clock = 0
        self._lock = threading.RLock()
        self._state: Dict[str, CrdtRecord] = {}

    def _tick(self) -> int:
        with self._lock:
            self._clock = max(self._clock + 1, int(time.time_ns()))
            return self._clock

    def put(self, key_id: str, value_b64: str) -> CrdtRecord:
        if not key_id:
            raise ValueError("key_id cannot be empty")
        try:
            base64.b64decode(value_b64, validate=True)
        except Exception as exc:
            raise FederationError("value_b64 must be valid strict Base64") from exc
        with self._lock:
            ts = self._tick()
            record = CrdtRecord(
                key_id=key_id, value_b64=value_b64, logical_ts=ts, node_id=self.node_id
            )
            self._state[key_id] = record
            return record

    def delete(self, key_id: str) -> CrdtRecord:
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("key_id cannot be empty")
        with self._lock:
            ts = self._tick()
            record = CrdtRecord(
                key_id=key_id,
                value_b64="",
                logical_ts=ts,
                node_id=self.node_id,
                tombstone=True,
            )
            self._state[key_id] = record
            return record

    def get(self, key_id: str) -> Optional[CrdtRecord]:
        with self._lock:
            rec = self._state.get(key_id)
            if rec is None or rec.tombstone:
                return None
            return rec

    def export_delta(self, key_id: str) -> Dict[str, str]:
        with self._lock:
            rec = self._state.get(key_id)
            if rec is None:
                raise KeyError(key_id)
            payload = {
                "key_id": rec.key_id,
                "value_b64": rec.value_b64,
                "logical_ts": str(rec.logical_ts),
                "node_id": rec.node_id,
                "tombstone": "1" if rec.tombstone else "0",
            }
            mac = hmac.new(
                self._cluster_key,
                json.dumps(payload, sort_keys=True).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            payload["mac"] = mac
            return payload

    def apply_delta(self, payload: Dict[str, str]) -> bool:
        required = {"key_id", "value_b64", "logical_ts", "node_id", "tombstone", "mac"}
        if not isinstance(payload, dict) or not required.issubset(payload.keys()):
            raise FederationError("delta missing required fields")
        for req_k in required:
            if not isinstance(payload[req_k], str):
                raise FederationError(f"delta field '{req_k}' must be str")

        signed = {k: payload[k] for k in required if k != "mac"}
        expected_mac = hmac.new(
            self._cluster_key,
            json.dumps(signed, sort_keys=True).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        try:
            mac_ok = hmac.compare_digest(
                expected_mac.encode("utf-8"), payload["mac"].encode("utf-8")
            )
        except Exception:
            mac_ok = False
        if not mac_ok:
            raise FederationError("delta MAC verification failed")

        if signed["tombstone"] not in {"0", "1"}:
            raise FederationError("invalid tombstone value")
        if not signed["key_id"] or not signed["node_id"]:
            raise FederationError("key_id and node_id must be non-empty")
        if signed["tombstone"] == "1" and signed["value_b64"] != "":
            raise FederationError("tombstone delta must carry empty value_b64")
        if signed["tombstone"] == "0":
            try:
                base64.b64decode(signed["value_b64"], validate=True)
            except Exception as exc:
                raise FederationError("invalid base64 payload") from exc
        try:
            logical_ts = int(signed["logical_ts"])
        except ValueError as exc:
            raise FederationError("invalid logical_ts") from exc
        now_ns = int(time.time_ns())
        max_future_ns = now_ns + 30_000_000_000  # tighter 30s skew bound
        if logical_ts < 0 or logical_ts > max_future_ns:
            raise FederationError("logical_ts out of acceptable clock skew bounds")

        incoming = CrdtRecord(
            key_id=signed["key_id"],
            value_b64=signed["value_b64"],
            logical_ts=logical_ts,
            node_id=signed["node_id"],
            tombstone=signed["tombstone"] == "1",
        )

        with self._lock:
            current = self._state.get(incoming.key_id)
            if current is None or self._wins(incoming, current):
                self._state[incoming.key_id] = incoming
                # Clamp peer-clock advance to current wall clock + skew to block clock poisoning
                self._clock = max(self._clock, min(incoming.logical_ts, now_ns + 5_000_000_000))
                return True
            return False

    @staticmethod
    def _wins(a: CrdtRecord, b: CrdtRecord) -> bool:
        if a.logical_ts != b.logical_ts:
            return a.logical_ts > b.logical_ts
        return a.node_id > b.node_id

    def snapshot(self) -> Dict[str, CrdtRecord]:
        with self._lock:
            return dict(self._state)
