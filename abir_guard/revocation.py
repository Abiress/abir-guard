"""
Abir-Guard: Key Revocation / Blacklist (CRL-style mechanism)

Implements a Certificate Revocation List (CRL) for agent keys.
Allows marking keys as compromised/revoked, preventing their use
for encryption or decryption operations.

Revocation reasons:
- compromised: Key material suspected exposed
- rotated: Key replaced by newer key (routine rotation)
- retired: Agent decommissioned
- policy: Security policy violation
"""

import hashlib
import hmac
import json
import math
import threading
import time
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Dict, List, Optional


class RevocationReason(Enum):
    COMPROMISED = "compromised"
    ROTATED = "rotated"
    RETIRED = "retired"
    POLICY = "policy"


@dataclass
class RevocationEntry:
    key_id: str
    reason: str
    timestamp: float
    revoked_by: str = ""
    details: str = ""


class RevocationList:
    """
    Tamper-evident Certificate Revocation List.

    Uses domain-separated HMAC-SHA256 signatures to detect tampering.
    """

    def __init__(self, revocation_key: Optional[bytes] = None):
        if revocation_key is not None and len(revocation_key) < 16:
            raise ValueError("revocation_key must be at least 16 bytes")
        self._lock = threading.RLock()
        self._revocation_key = (
            revocation_key if revocation_key is not None else self._generate_key()
        )
        self._entries: List[RevocationEntry] = []
        self._crl_seq: int = 0
        self._signature: str = self._compute_signature()

    @staticmethod
    def _generate_key() -> bytes:
        import secrets

        return secrets.token_bytes(32)

    def _compute_signature(self) -> str:
        """Compute domain-separated HMAC signature over CRL version, seq, and entries."""
        with self._lock:
            payload = {
                "domain": "Abir-Guard-CRL-v1",
                "version": 1,
                "crl_seq": self._crl_seq,
                "entries": [asdict(e) for e in self._entries],
            }
            data = json.dumps(payload, sort_keys=True).encode("utf-8")
            return hmac.new(self._revocation_key, data, hashlib.sha256).hexdigest()

    def verify_integrity(self) -> bool:
        """Verify CRL hasn't been tampered with."""
        with self._lock:
            if not isinstance(self._signature, str) or not self._signature:
                return False
            try:
                expected = self._compute_signature()
                return hmac.compare_digest(
                    self._signature.encode("ascii"), expected.encode("ascii")
                )
            except (UnicodeEncodeError, TypeError, ValueError):
                return False

    def revoke(
        self, key_id: str, reason: RevocationReason, revoked_by: str = "", details: str = ""
    ) -> None:
        """Add a key to the revocation list."""
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("key_id must be a non-empty string")
        if not isinstance(reason, RevocationReason):
            raise TypeError("reason must be a RevocationReason enum")
        with self._lock:
            entry = RevocationEntry(
                key_id=key_id,
                reason=reason.value,
                timestamp=time.time(),
                revoked_by=str(revoked_by),
                details=str(details),
            )
            self._entries.append(entry)
            self._crl_seq += 1
            self._signature = self._compute_signature()

    def is_revoked(self, key_id: str) -> bool:
        """Check if a key is revoked."""
        with self._lock:
            return any(e.key_id == key_id for e in self._entries)

    def get_entry(self, key_id: str) -> Optional[RevocationEntry]:
        """Get latest revocation details for a key."""
        with self._lock:
            for entry in reversed(self._entries):
                if entry.key_id == key_id:
                    return entry
            return None

    def list_revoked(self) -> List[Dict[str, object]]:
        """List all revoked keys."""
        with self._lock:
            return [asdict(e) for e in self._entries]

    def export(self) -> str:
        """Export CRL as signed JSON."""
        with self._lock:
            return json.dumps(
                {
                    "version": 1,
                    "crl_seq": self._crl_seq,
                    "entries": [asdict(e) for e in self._entries],
                    "signature": self._signature,
                    "exported_at": time.time(),
                },
                indent=2,
            )

    @classmethod
    def load(
        cls,
        crl_json: str,
        revocation_key: bytes,
        *,
        min_crl_seq: int = 0,
    ) -> "RevocationList":
        """Import CRL from signed JSON with optional monotonic anti-rollback sequence check."""
        data = json.loads(crl_json)
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            raise ValueError("Invalid CRL format")
        version = data.get("version")
        if version != 1:
            raise ValueError("Unsupported CRL version")
        crl_seq = data.get("crl_seq", len(data["entries"]))
        if isinstance(crl_seq, bool) or not isinstance(crl_seq, int) or crl_seq < 0:
            raise ValueError("Invalid CRL sequence number")
        if crl_seq < min_crl_seq:
            raise ValueError("CRL rollback rejected (stale crl_seq)")
        sig = data.get("signature")
        if not isinstance(sig, str) or not sig:
            raise ValueError("CRL integrity check failed — missing signature (tampering detected)")
        valid_reasons = {r.value for r in RevocationReason}
        parsed_entries: List[RevocationEntry] = []
        for raw in data["entries"]:
            if not isinstance(raw, dict):
                raise ValueError("Invalid CRL entry structure")
            k_id = raw.get("key_id")
            rsn = raw.get("reason")
            ts = raw.get("timestamp")
            rby = raw.get("revoked_by", "")
            dtl = raw.get("details", "")
            if not isinstance(k_id, str) or not k_id:
                raise ValueError("Invalid CRL entry key_id")
            if not isinstance(rsn, str) or rsn not in valid_reasons:
                raise ValueError("Invalid CRL entry reason")
            if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
                raise ValueError("Invalid CRL entry timestamp")
            if not isinstance(rby, str) or not isinstance(dtl, str):
                raise ValueError("Invalid CRL entry metadata")
            parsed_entries.append(
                RevocationEntry(
                    key_id=k_id,
                    reason=rsn,
                    timestamp=float(ts),
                    revoked_by=rby,
                    details=dtl,
                )
            )
        crl = cls(revocation_key)
        crl._entries = parsed_entries
        crl._crl_seq = crl_seq
        crl._signature = sig
        if not crl.verify_integrity():
            raise ValueError("CRL integrity check failed — tampering detected")
        return crl
