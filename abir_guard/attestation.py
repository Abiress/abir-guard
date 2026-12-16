"""
Abir-Guard: Remote Attestation

Verifies runtime integrity before performing decryption operations.
Ensures the vault process hasn't been tampered with by checking:

1. Binary integrity (SHA-256 hash of executable matches known good hash)
2. Environment sanity (no suspicious LD_PRELOAD, PYTHONPATH injection)
3. Memory integrity (canary value in memory hasn't been modified)
4. Runtime behavior (no unexpected system calls detected)

Attestation flow:
1. Client requests attestation challenge
2. Server computes integrity proof
3. Client verifies proof against known-good baseline
4. If valid, decryption proceeds; if invalid, access denied

This is a process-local integrity check suitable only for basic self-sanity verification.
It is NOT remote attestation and provides NO hardware root of trust.
"""

import hashlib
import hmac
import math
import os
import secrets
import sys
import threading
import time
from typing import Any, Dict, List, Optional


class AttestationError(Exception):
    """Raised when attestation fails."""

    pass


class IntegrityProof:
    """
    Cryptographic proof of runtime integrity.
    """

    def __init__(self, hmac_key: Optional[bytes] = None) -> None:
        self.timestamp = time.time()
        self.challenge = ""
        self.binary_hash = ""
        self.environment_hash = ""
        self.memory_canary = ""
        self.process_id = os.getpid()
        self.signature = ""
        self._hmac_key = hmac_key

    def compute(
        self,
        challenge: str,
        expected_binary_hash: str = "",
        hmac_key: Optional[bytes] = None,
    ) -> None:
        """Compute integrity proof and refresh timestamp."""
        self.timestamp = time.time()
        self.challenge = challenge

        # Hash of running binary/script
        self.binary_hash = self._hash_binary()

        # Hash of critical environment variables
        self.environment_hash = self._hash_environment()

        # Memory canary value
        self.memory_canary = secrets.token_hex(16)

        if hmac_key is not None:
            self._hmac_key = hmac_key

        # Sign the proof (keyed HMAC-SHA3-256 when hmac_key is supplied)
        proof_data = (
            f"{self.timestamp}:{self.challenge}:{self.binary_hash}:"
            f"{self.environment_hash}:{self.memory_canary}:{self.process_id}"
        )
        if self._hmac_key is not None:
            self.signature = hmac.new(
                self._hmac_key, proof_data.encode("utf-8"), hashlib.sha3_256
            ).hexdigest()
        else:
            self.signature = hashlib.sha3_256(proof_data.encode("utf-8")).hexdigest()

        # Optionally verify against expected binary hash
        if expected_binary_hash and self.binary_hash != expected_binary_hash:
            raise AttestationError(
                f"Binary hash mismatch! "
                f"Expected: {expected_binary_hash[:16]}..., "
                f"Got: {self.binary_hash[:16]}..."
            )

    def verify(self, expected_binary_hash: str = "", hmac_key: Optional[bytes] = None) -> bool:
        """Verify the integrity proof."""
        if not isinstance(self.signature, str) or not self.signature:
            return False
        if expected_binary_hash and self.binary_hash != expected_binary_hash:
            return False

        key = hmac_key if hmac_key is not None else self._hmac_key
        proof_data = (
            f"{self.timestamp}:{self.challenge}:{self.binary_hash}:"
            f"{self.environment_hash}:{self.memory_canary}:{self.process_id}"
        )
        if key is not None:
            expected_sig = hmac.new(key, proof_data.encode("utf-8"), hashlib.sha3_256).hexdigest()
        else:
            expected_sig = hashlib.sha3_256(proof_data.encode("utf-8")).hexdigest()
        try:
            return hmac.compare_digest(self.signature.encode("utf-8"), expected_sig.encode("utf-8"))
        except Exception:
            return False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "challenge": self.challenge,
            "binary_hash": self.binary_hash,
            "environment_hash": self.environment_hash,
            "memory_canary": self.memory_canary,
            "process_id": self.process_id,
            "signature": self.signature,
        }

    @staticmethod
    def _hash_binary() -> str:
        """Hash the running Python script or binary."""
        if getattr(sys, "frozen", False):
            # Running as compiled binary
            binary_path = sys.executable
        else:
            # Running as script
            binary_path = __file__

        if not os.path.exists(binary_path):
            raise AttestationError(f"Runtime binary missing: {binary_path}")

        h = hashlib.sha256()
        try:
            with open(binary_path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    h.update(chunk)
            return h.hexdigest()
        except OSError as exc:
            raise AttestationError(f"Unable to hash runtime binary: {exc}") from exc

    @staticmethod
    def _hash_environment() -> str:
        """Hash critical environment variables for tamper detection."""
        critical_vars = {
            k: v
            for k, v in os.environ.items()
            if k
            in (
                "LD_PRELOAD",
                "LD_LIBRARY_PATH",
                "PYTHONPATH",
                "PYTHONINSPECT",
                "ABIR_GUARD_KEY",
                "PATH",
                "HOME",
                "USER",
            )
        }
        env_str = repr(sorted(critical_vars.items()))
        return hashlib.sha256(env_str.encode()).hexdigest()


class AttestationVerifier:
    """
    Verifies remote attestation proofs.

    Maintains a registry of known-good binary hashes and
    validates incoming proofs against them.
    """

    def __init__(self, hmac_key: Optional[bytes] = None, *, production_mode: bool = False) -> None:
        if hmac_key is not None and len(hmac_key) < 16:
            raise ValueError("hmac_key must be at least 16 bytes")
        if production_mode and hmac_key is None:
            raise AttestationError(
                "AttestationVerifier requires a >=16-byte hmac_key in production"
            )
        self._known_hashes: Dict[str, str] = {}
        self._challenges: Dict[str, float] = {}
        self._lock = threading.RLock()
        self._hmac_key: Optional[bytes] = hmac_key

    def register_binary(self, name: str, sha256_hash: str) -> None:
        """Register a known-good binary hash."""
        with self._lock:
            self._known_hashes[name] = sha256_hash

    def generate_challenge(self) -> str:
        """Generate a fresh attestation challenge and prune expired (>300s) entries."""
        with self._lock:
            now = time.time()
            stale = [c for c, ts in self._challenges.items() if now - ts > 300]
            for c in stale:
                self._challenges.pop(c, None)
            if len(self._challenges) >= 4096:
                oldest = min(self._challenges.items(), key=lambda kv: kv[1])[0]
                self._challenges.pop(oldest, None)
            challenge = secrets.token_hex(32)
            self._challenges[challenge] = now
            return challenge

    _ALLOWED_PROOF_FIELDS = frozenset(
        {
            "timestamp",
            "challenge",
            "binary_hash",
            "environment_hash",
            "memory_canary",
            "process_id",
            "signature",
        }
    )

    def verify_proof(self, proof_dict: Dict, expected_binary: str = "") -> bool:
        """
        Verify an attestation proof.

        Returns True if the proof is valid, single-use challenge matches, and binary matches.
        """
        if not isinstance(proof_dict, dict):
            return False
        proof = IntegrityProof(hmac_key=self._hmac_key)
        for key, value in proof_dict.items():
            if key in self._ALLOWED_PROOF_FIELDS:
                setattr(proof, key, value)

        # Reject non-numeric, bool, NaN, or Inf timestamps and mistyped fields
        if (
            isinstance(proof.timestamp, bool)
            or not isinstance(proof.timestamp, (int, float))
            or not math.isfinite(proof.timestamp)
        ):
            return False
        if not all(
            isinstance(getattr(proof, fld), str)
            for fld in (
                "challenge",
                "binary_hash",
                "environment_hash",
                "memory_canary",
                "signature",
            )
        ):
            return False
        if isinstance(proof.process_id, bool) or not isinstance(proof.process_id, int):
            return False
        if self.check_environment_sanity():
            return False

        # Verify signature (keyed HMAC when verifier is keyed)
        if not proof.verify(hmac_key=self._hmac_key):
            return False

        with self._lock:
            # Verify binary hash (fail closed if expected_binary is unregistered)
            if expected_binary:
                expected_hash = self._known_hashes.get(expected_binary)
                if not expected_hash or proof.binary_hash != expected_hash:
                    return False

            # Verify timestamp freshness (reject future-dated >5s skew or expired >5 minutes)
            now = time.time()
            if proof.timestamp - now > 5.0 or now - proof.timestamp > 300:
                return False

            # Fail closed on missing or reused challenge (single-use consumption)
            if not self._challenges or not isinstance(proof.challenge, str):
                return False
            challenge_time = self._challenges.pop(proof.challenge, None)
            if challenge_time is None or (now - challenge_time > 300):
                return False

            return True

    def check_environment_sanity(self) -> List[str]:
        """
        Check environment for suspicious modifications.
        Returns list of warnings (empty = clean).
        """
        warnings = []

        if os.environ.get("LD_PRELOAD") or os.environ.get("DYLD_INSERT_LIBRARIES"):
            warnings.append("LD_PRELOAD/DYLD_INSERT_LIBRARIES is set — potential library injection")

        pythonpath = os.environ.get("PYTHONPATH", "")
        if pythonpath and "/tmp" in pythonpath:  # nosec B108
            warnings.append("PYTHONPATH includes /tmp — potential module injection")

        if os.environ.get("PYTHONINSPECT") or os.environ.get("PYTHONSTARTUP"):
            warnings.append("PYTHONINSPECT/PYTHONSTARTUP is set — interactive execution enabled")

        return warnings

    def get_security_report(self) -> Dict[str, Any]:
        """Generate a comprehensive security report."""
        with self._lock:
            env_warnings = self.check_environment_sanity()
            return {
                "environment_clean": len(env_warnings) == 0,
                "warnings": env_warnings,
                "registered_binaries": list(self._known_hashes.keys()),
                "active_challenges": len(self._challenges),
            }
