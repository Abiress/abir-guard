"""TEE-attested inference facade for Intel TDX and AMD SEV-SNP style workflows."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict


@dataclass
class AttestationEvidence:
    provider: str
    measurement: str
    nonce: str
    issued_at: float


class SecureEnclaveLLM:
    """Simulated attested inference gate usable in local and CI pipelines."""

    is_simulated: bool = True

    @classmethod
    def production_factory(
        cls,
        allow_simulated: bool = False,
        max_age_seconds: int = 300,
    ) -> "SecureEnclaveLLM":
        """Fail-closed factory rejecting simulated enclaves unless explicitly allowed."""
        if not allow_simulated:
            raise RuntimeError(
                "SecureEnclaveLLM is a simulated enclave gate; "
                "pass allow_simulated=True only for testing."
            )
        return cls(max_age_seconds=max_age_seconds)

    def __init__(self, max_age_seconds: int = 300) -> None:
        if (
            isinstance(max_age_seconds, bool)
            or not isinstance(max_age_seconds, (int, float))
            or max_age_seconds <= 0
        ):
            raise ValueError("max_age_seconds must be positive")
        self.max_age_seconds = max_age_seconds
        self._hmac_key = secrets.token_bytes(32)
        self._providers: Dict[str, str] = {
            "intel-tdx": "intel-tdx-root",
            "amd-sev-snp": "amd-sev-snp-root",
        }
        self._seen_nonces: Dict[str, float] = {}
        self._lock = threading.RLock()

    def _compute_measurement(self, provider: str, model_hash: str, nonce: str) -> str:
        if provider not in self._providers:
            raise ValueError(f"unsupported provider: {provider}")
        payload = json.dumps(
            [self._providers[provider], provider, model_hash, nonce],
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._hmac_key, payload, hashlib.sha256).hexdigest()

    def create_evidence(self, provider: str, model_hash: str, nonce: str) -> AttestationEvidence:
        measurement = self._compute_measurement(provider, model_hash, nonce)
        return AttestationEvidence(
            provider=provider,
            measurement=measurement,
            nonce=nonce,
            issued_at=time.time(),
        )

    def verify_evidence(self, evidence: AttestationEvidence, model_hash: str) -> bool:
        if (
            isinstance(evidence.issued_at, bool)
            or not isinstance(evidence.issued_at, (int, float))
            or not math.isfinite(evidence.issued_at)
        ):
            return False
        now = time.time()
        age = now - evidence.issued_at
        if age < -5.0 or age > self.max_age_seconds:
            return False
        if not isinstance(evidence.nonce, str) or not evidence.nonce:
            return False
        try:
            expected = self._compute_measurement(evidence.provider, model_hash, evidence.nonce)
        except ValueError:
            return False
        if not isinstance(evidence.measurement, str) or not hmac.compare_digest(
            expected, evidence.measurement
        ):
            return False
        with self._lock:
            stale = [k for k, ts in self._seen_nonces.items() if now - ts > self.max_age_seconds]
            for k in stale:
                self._seen_nonces.pop(k, None)
            if len(self._seen_nonces) >= 4096:
                oldest = min(self._seen_nonces.items(), key=lambda kv: kv[1])[0]
                self._seen_nonces.pop(oldest, None)
            if evidence.nonce in self._seen_nonces:
                return False
            self._seen_nonces[evidence.nonce] = now
        return True

    def run_attested_inference(
        self,
        provider: str,
        model_hash: str,
        nonce: str,
        inference_fn: Callable[[str], str],
        prompt: str,
    ) -> str:
        evidence = self.create_evidence(provider, model_hash, nonce)
        if not self.verify_evidence(evidence, model_hash):
            raise RuntimeError("attestation verification failed")
        return inference_fn(prompt)
