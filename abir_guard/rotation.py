"""
Abir-Guard: Automatic Key Rotation

Implements time-based and usage-based key rotation policies.
Keys are automatically flagged for rotation when:
- Their age exceeds the maximum lifetime
- Their usage count exceeds the maximum operations limit

Rotation is a two-phase process:
1. Mark key as "expiring" — still usable for decryption
2. Mark key as "expired" — decryption still allowed, encryption blocked
3. Generate new keypair and migrate encrypted data
"""

import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class KeyMetadata:
    """Metadata tracked for each key."""

    key_id: str
    created_at: float = field(default_factory=time.time)
    last_used_at: float = 0.0
    encrypt_count: int = 0
    decrypt_count: int = 0
    max_lifetime_seconds: float = 0.0  # 0 = no time limit
    max_operations: int = 0  # 0 = no usage limit
    is_expired: bool = False
    rotated_to: str = ""  # key_id of replacement key
    _created_mono: float = field(default_factory=time.monotonic, repr=False)
    _init_wall: float = field(default=0.0, init=False, repr=False)

    def __post_init__(self) -> None:
        self._init_wall = self.created_at

    def record_encrypt(self) -> None:
        self.encrypt_count += 1
        self.last_used_at = time.time()

    def record_decrypt(self) -> None:
        self.decrypt_count += 1
        self.last_used_at = time.time()

    @property
    def total_operations(self) -> int:
        return self.encrypt_count + self.decrypt_count

    @property
    def age_seconds(self) -> float:
        if self.created_at != self._init_wall:
            return max(0.0, time.time() - self.created_at)
        return max(0.0, time.monotonic() - self._created_mono)

    def should_expire(self) -> bool:
        """Check if key should be rotated based on policy or explicit expiration."""
        if self.is_expired:
            return True
        if self.max_lifetime_seconds > 0 and self.age_seconds > self.max_lifetime_seconds:
            return True
        if self.max_operations > 0 and self.total_operations >= self.max_operations:
            return True
        return False


class KeyRotationManager:
    """
    Manages key rotation policies and tracks key lifecycle.

    Policies:
    - Time-based: Keys expire after N seconds
    - Usage-based: Keys expire after N operations
    - Both can be combined (whichever triggers first)
    """

    def __init__(
        self,
        default_max_lifetime: float = 0.0,  # seconds, 0 = unlimited
        default_max_operations: int = 0,  # operations, 0 = unlimited
    ):
        if (
            isinstance(default_max_lifetime, bool)
            or not isinstance(default_max_lifetime, (int, float))
            or default_max_lifetime < 0
        ):
            raise ValueError("default_max_lifetime must be >= 0")
        if (
            isinstance(default_max_operations, bool)
            or not isinstance(default_max_operations, int)
            or default_max_operations < 0
        ):
            raise ValueError("default_max_operations must be >= 0")
        self._metadata: Dict[str, KeyMetadata] = {}
        self._lock = threading.RLock()
        self._default_max_lifetime = float(default_max_lifetime)
        self._default_max_operations = default_max_operations

    def register_key(
        self,
        key_id: str,
        max_lifetime: Optional[float] = None,
        max_operations: Optional[int] = None,
    ) -> KeyMetadata:
        """Register or rotate a key while preserving existing per-key rotation limits."""
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("key_id must be a non-empty string")
        if max_lifetime is not None and (
            isinstance(max_lifetime, bool)
            or not isinstance(max_lifetime, (int, float))
            or max_lifetime < 0
        ):
            raise ValueError("max_lifetime must be >= 0")
        if max_operations is not None and (
            isinstance(max_operations, bool)
            or not isinstance(max_operations, int)
            or max_operations < 0
        ):
            raise ValueError("max_operations must be >= 0")
        with self._lock:
            existing = self._metadata.get(key_id)
            resolved_lifetime = (
                float(max_lifetime)
                if max_lifetime is not None
                else (
                    existing.max_lifetime_seconds
                    if existing is not None
                    else self._default_max_lifetime
                )
            )
            resolved_ops = (
                max_operations
                if max_operations is not None
                else (
                    existing.max_operations
                    if existing is not None
                    else self._default_max_operations
                )
            )
            meta = KeyMetadata(
                key_id=key_id,
                max_lifetime_seconds=resolved_lifetime,
                max_operations=resolved_ops,
            )
            self._metadata[key_id] = meta
            return meta

    def remove_key(self, key_id: str) -> None:
        """Remove tracked key metadata safely under lock."""
        with self._lock:
            self._metadata.pop(key_id, None)

    def record_usage(self, key_id: str, operation: str = "encrypt") -> None:
        """Record key usage for rotation tracking."""
        if operation not in ("encrypt", "decrypt"):
            raise ValueError(f"Unsupported key usage operation: {operation}")
        with self._lock:
            if key_id in self._metadata:
                meta = self._metadata[key_id]
                if operation == "encrypt":
                    meta.record_encrypt()
                else:
                    meta.record_decrypt()

    def needs_rotation(self, key_id: str) -> bool:
        """Check if a key needs rotation."""
        with self._lock:
            if key_id not in self._metadata:
                return False
            return self._metadata[key_id].should_expire()

    def expire_key(self, key_id: str, rotated_to: str = "") -> None:
        """Mark a key as expired."""
        with self._lock:
            if key_id in self._metadata:
                self._metadata[key_id].is_expired = True
                self._metadata[key_id].rotated_to = rotated_to

    def get_metadata(self, key_id: str) -> Optional[KeyMetadata]:
        """Get key metadata."""
        with self._lock:
            return self._metadata.get(key_id)

    def list_keys(self) -> List[Dict[str, object]]:
        """List all keys with rotation status."""
        with self._lock:
            result = []
            for key_id, meta in self._metadata.items():
                result.append(
                    {
                        "key_id": key_id,
                        "age_seconds": round(meta.age_seconds, 1),
                        "total_operations": meta.total_operations,
                        "encrypt_count": meta.encrypt_count,
                        "decrypt_count": meta.decrypt_count,
                        "is_expired": meta.is_expired,
                        "needs_rotation": meta.should_expire(),
                        "rotated_to": meta.rotated_to or "",
                        "max_lifetime": meta.max_lifetime_seconds,
                        "max_operations": meta.max_operations,
                    }
                )
            return result

    def get_expiring_keys(self, warning_seconds: float = 3600) -> List[str]:
        """Get keys that will expire within the warning window."""
        with self._lock:
            expiring = []
            for key_id, meta in self._metadata.items():
                if meta.is_expired:
                    continue
                if meta.max_lifetime_seconds > 0:
                    remaining = meta.max_lifetime_seconds - meta.age_seconds
                    if remaining <= warning_seconds:
                        expiring.append(key_id)
            return expiring
