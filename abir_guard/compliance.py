"""GDPR/CCPA/HIPAA-oriented compliance primitives for AI memory vault workflows."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import time
from dataclasses import dataclass
from typing import Dict, List, Optional


def _csv_safe_cell(val: object) -> str:
    text = str(val)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


@dataclass
class ComplianceRecord:
    record_id: str
    subject_id: str
    payload: str
    purpose: str
    created_at: float
    retention_days: int
    tags: List[str]


class ComplianceManager:
    """In-memory compliance state with hash-chained events and deterministic exports."""

    def __init__(self) -> None:
        self._records: Dict[str, ComplianceRecord] = {}
        self._audit_events: List[dict] = []
        self._prev_hash: str = "0" * 64

    def _append_event(self, payload: dict) -> None:
        entry = {**payload, "prev_hash": self._prev_hash}
        canonical = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self._prev_hash = hashlib.sha256(canonical).hexdigest()
        entry["event_hash"] = self._prev_hash
        self._audit_events.append(entry)

    def add_record(
        self,
        record_id: str,
        subject_id: str,
        payload: str,
        purpose: str,
        retention_days: int,
        tags: Optional[List[str]] = None,
    ) -> ComplianceRecord:
        if not record_id or not subject_id:
            raise ValueError("record_id and subject_id must be non-empty")
        if (
            isinstance(retention_days, bool)
            or not isinstance(retention_days, int)
            or retention_days < 1
        ):
            raise ValueError("retention_days must be a positive integer")
        if record_id in self._records:
            raise ValueError(f"Duplicate compliance record_id: {record_id}")
        rec = ComplianceRecord(
            record_id=record_id,
            subject_id=subject_id,
            payload=payload,
            purpose=purpose,
            created_at=time.time(),
            retention_days=retention_days,
            tags=list(tags or []),
        )
        self._records[record_id] = rec
        self._append_event({"event": "add_record", "record_id": record_id, "ts": rec.created_at})
        return rec

    def right_to_erasure(self, subject_id: str) -> int:
        to_delete = [rid for rid, rec in self._records.items() if rec.subject_id == subject_id]
        subject_digest = hashlib.sha256(subject_id.encode("utf-8")).hexdigest()[:16]
        for rid in to_delete:
            del self._records[rid]
            self._append_event(
                {
                    "event": "erase_record",
                    "record_id": rid,
                    "subject_id": f"sha256:{subject_digest}",
                    "ts": time.time(),
                }
            )
        return len(to_delete)

    def purge_expired(self, now: Optional[float] = None) -> int:
        current = now if now is not None else time.time()
        expired: List[str] = []
        for rid, rec in self._records.items():
            expiry = rec.created_at + (rec.retention_days * 86400)
            if current >= expiry:
                expired.append(rid)
        for rid in expired:
            del self._records[rid]
            self._append_event({"event": "retention_purge", "record_id": rid, "ts": current})
        return len(expired)

    def export_audit_json(self) -> str:
        return json.dumps(self._audit_events, indent=2)

    def export_audit_csv(self) -> str:
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=["event", "record_id", "subject_id", "ts"])
        writer.writeheader()
        for evt in self._audit_events:
            writer.writerow(
                {
                    "event": _csv_safe_cell(evt.get("event", "")),
                    "record_id": _csv_safe_cell(evt.get("record_id", "")),
                    "subject_id": _csv_safe_cell(evt.get("subject_id", "")),
                    "ts": evt.get("ts", ""),
                }
            )
        return buffer.getvalue()

    def compliance_summary(self) -> dict:
        return {
            "records": len(self._records),
            "audit_events": len(self._audit_events),
            "frameworks": ["GDPR", "CCPA", "HIPAA"],
        }
