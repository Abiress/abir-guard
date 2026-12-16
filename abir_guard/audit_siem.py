"""Append-Only Cryptographically Signed Audit Log, SIEM Exporters (JSON/CEF/OTLP),

and Standalone File Verifier.

Addresses the limitation of process-local in-memory hash chains by persisting each
event immediately as a line-delimited JSON record chained by SHA-256 and signed with
ML-DSA-87 (or explicit external HMAC key when pqcrypto is absent).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


def _cef_escape_header(val: str) -> str:
    return val.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_escape_ext(val: str) -> str:
    return val.replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\r").replace("\n", "\\n")


class SignedAuditLog:
    """Append-only file-backed audit log signed per entry with ML-DSA-87 or HMAC-SHA256."""

    def __init__(
        self,
        log_path: Union[str, Path],
        *,
        require_pq: bool = False,
        hmac_key: Optional[bytes] = None,
        key_file: Optional[Union[str, Path]] = None,
    ) -> None:
        self.path = Path(log_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key_file = (
            Path(key_file) if key_file is not None else Path(f"{self.path}.sigkey.json")
        )
        self._lock = threading.RLock()
        self._signer: Any = None
        self._public_key: Optional[bytes] = None
        self._secret_key: Optional[bytes] = None
        self._alg = "HMAC-SHA256"

        try:
            from .pqc_signatures import PqcSigner

            signer = PqcSigner("ML-DSA-87")
        except Exception:
            if require_pq:
                raise
            signer = None

        if signer is not None:
            self._signer = signer
            if self._key_file.exists():
                key_data = json.loads(self._key_file.read_text(encoding="utf-8"))
                self._public_key = base64.b64decode(key_data["public_key_b64"], validate=True)
                self._secret_key = base64.b64decode(key_data["secret_key_b64"], validate=True)
            else:
                self._public_key, self._secret_key = self._signer.generate_keypair()
                fd = os.open(
                    self._key_file,
                    os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                try:
                    payload = json.dumps(
                        {
                            "alg": "ML-DSA-87",
                            "public_key_b64": base64.b64encode(self._public_key).decode("ascii"),
                            "secret_key_b64": base64.b64encode(self._secret_key).decode("ascii"),
                        }
                    ).encode("utf-8")
                    os.write(fd, payload)
                    os.fsync(fd)
                finally:
                    os.close(fd)
            self._alg = "ML-DSA-87"
        else:
            self._signer = None
            if hmac_key is None or len(hmac_key) < 32:
                raise ValueError("SignedAuditLog requires pqcrypto (ML-DSA-87) or >=32B hmac_key")
            self._secret_key = hmac_key

        self._hmac_key = hmac_key
        self._last_hash = self._recover_tail_hash()

    @property
    def algorithm(self) -> str:
        return self._alg

    @property
    def public_key(self) -> Optional[bytes]:
        return self._public_key

    def _recover_tail_hash(self) -> str:
        if not self.path.exists():
            return "0" * 64
        lines = [
            ln.strip() for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()
        ]
        if not lines:
            return "0" * 64
        ok, _, msg = verify_signed_audit_file(
            self.path, public_key=self._public_key, hmac_key=self._hmac_key
        )
        if not ok:
            raise ValueError(f"Existing audit log failed integrity verification on open: {msg}")
        last_rec = json.loads(lines[-1])
        return str(last_rec["entry_hash"])

    def _sign_digest(self, payload_bytes: bytes) -> str:
        if self._signer is not None and self._secret_key is not None:
            sig = self._signer.sign(payload_bytes, self._secret_key)
        elif self._secret_key is not None:
            sig = hmac.new(self._secret_key, payload_bytes, hashlib.sha256).digest()
        else:
            raise RuntimeError("Audit signer missing")
        return base64.b64encode(sig).decode("ascii")

    def append(
        self,
        action: str,
        *,
        actor: str = "system",
        target: str = "",
        success: bool = True,
        details: str = "",
    ) -> Dict[str, Any]:
        """Append one signed record under lock, flush and fsync to disk immediately."""
        with self._lock:
            core = {
                "action": action,
                "actor": actor,
                "alg": self._alg,
                "details": details,
                "prev_hash": self._last_hash,
                "success": success,
                "target": target,
                "ts": round(time.time(), 6),
            }
            canonical = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
            entry_hash = hashlib.sha256(canonical).hexdigest()
            sig_b64 = self._sign_digest(canonical)
            record = {**core, "entry_hash": entry_hash, "signature_b64": sig_b64}

            line = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode(
                "utf-8"
            )
            fd = os.open(
                self.path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                view = memoryview(line)
                written = 0
                while written < len(line):
                    written += os.write(fd, view[written:])
                os.fsync(fd)
            finally:
                os.close(fd)

            self._last_hash = entry_hash
            return record

    def read_records(self) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        return [
            json.loads(line)
            for line in self.path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def export_json(self) -> str:
        return json.dumps(self.read_records(), indent=2)

    def export_cef(
        self,
        *,
        vendor: str = "AQDI",
        product: str = "AbirGuard",
        version: Optional[str] = None,
    ) -> str:
        """Export log records in ArcSight Common Event Format (CEF) with safe field escaping."""
        if version is None:
            from . import VERSION

            version = VERSION
        lines: List[str] = []
        v_clean = _cef_escape_header(vendor)
        p_clean = _cef_escape_header(product)
        ver_clean = _cef_escape_header(version)
        for rec in self.read_records():
            sev = 2 if rec.get("success") else 7
            act = _cef_escape_header(str(rec.get("action", "")))
            ext = (
                f"suser={_cef_escape_ext(str(rec.get('actor', '')))} "
                f"cs1={_cef_escape_ext(str(rec.get('target', '')))} cs1Label=TargetKey "
                f"outcome={'Success' if rec.get('success') else 'Failure'} "
                f"msg={_cef_escape_ext(str(rec.get('details', '')))}"
            )
            lines.append(f"CEF:0|{v_clean}|{p_clean}|{ver_clean}|{act}|{act}|{sev}|{ext}")
        return "\n".join(lines)

    def export_otlp_json(self) -> str:
        """Export log records as OpenTelemetry OTLP LogRecords JSON payload."""
        records = []
        for rec in self.read_records():
            records.append(
                {
                    "timeUnixNano": str(int(float(rec.get("ts", 0)) * 1_000_000_000)),
                    "severityText": "INFO" if rec.get("success") else "WARN",
                    "body": {"stringValue": rec.get("action", "")},
                    "attributes": [
                        {"key": "actor", "value": {"stringValue": str(rec.get("actor", ""))}},
                        {"key": "target", "value": {"stringValue": str(rec.get("target", ""))}},
                        {"key": "success", "value": {"boolValue": bool(rec.get("success"))}},
                        {
                            "key": "entry_hash",
                            "value": {"stringValue": str(rec.get("entry_hash", ""))},
                        },
                    ],
                }
            )
        otlp = {
            "resourceLogs": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": "abir-guard"}}
                        ]
                    },
                    "scopeLogs": [{"logRecords": records}],
                }
            ]
        }
        return json.dumps(otlp, indent=2)


def verify_signed_audit_file(
    log_path: Union[str, Path],
    *,
    public_key: Optional[bytes] = None,
    hmac_key: Optional[bytes] = None,
) -> Tuple[bool, int, str]:
    """Verify hash chaining and cryptographic signatures across an append-only audit log file."""
    path = Path(log_path)
    if not path.exists():
        return False, 0, "Audit log file not found"

    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_prev = "0" * 64
    pqc_verifier: Any = None

    for idx, line in enumerate(lines, start=1):
        try:
            rec = json.loads(line)
            sig_b64 = rec["signature_b64"]
            entry_hash = rec["entry_hash"]
            alg = rec["alg"]
        except Exception as exc:
            return False, idx - 1, f"Malformed record at line {idx}: {exc}"

        if rec.get("prev_hash") != expected_prev:
            return False, idx - 1, f"Hash chain break at line {idx}"

        expected_keys = {
            "action",
            "actor",
            "alg",
            "details",
            "entry_hash",
            "prev_hash",
            "signature_b64",
            "success",
            "target",
            "ts",
        }
        if not isinstance(rec, dict) or set(rec.keys()) != expected_keys:
            return False, idx - 1, f"Unexpected or missing JSON keys at line {idx}"

        core = {
            "action": rec["action"],
            "actor": rec["actor"],
            "alg": alg,
            "details": rec["details"],
            "prev_hash": rec["prev_hash"],
            "success": rec["success"],
            "target": rec["target"],
            "ts": rec["ts"],
        }
        canonical = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
        calc_hash = hashlib.sha256(canonical).hexdigest()
        if not hmac.compare_digest(calc_hash, entry_hash):
            return False, idx - 1, f"Entry hash mismatch at line {idx}"

        try:
            sig = base64.b64decode(sig_b64, validate=True)
        except Exception:
            return False, idx - 1, f"Invalid base64 signature at line {idx}"

        if alg == "ML-DSA-87":
            if public_key is None:
                return False, idx - 1, "ML-DSA-87 public_key required to verify audit log"
            if pqc_verifier is None:
                from .pqc_signatures import PqcSigner

                pqc_verifier = PqcSigner("ML-DSA-87")
            if not pqc_verifier.verify(canonical, sig, public_key):
                return False, idx - 1, f"ML-DSA-87 signature invalid at line {idx}"
        elif alg == "HMAC-SHA256":
            if hmac_key is None:
                return False, idx - 1, "hmac_key required to verify HMAC-SHA256 audit log"
            expected_sig = hmac.new(hmac_key, canonical, hashlib.sha256).digest()
            if not hmac.compare_digest(expected_sig, sig):
                return False, idx - 1, f"HMAC signature invalid at line {idx}"
        else:
            return False, idx - 1, f"Unknown audit signature algorithm at line {idx}: {alg}"

        expected_prev = entry_hash

    return True, len(lines), f"Verified {len(lines)} signed entries"
