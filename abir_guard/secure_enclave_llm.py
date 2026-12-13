"""TEE-attested inference facade for Intel TDX and AMD SEV-SNP style workflows."""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from typing import Callable, Dict, Set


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
        self.max_age_seconds = max_age_seconds
        self._providers: Dict[str, str] = {
            "intel-tdx": "intel-tdx-root",
            "amd-sev-snp": "amd-sev-snp-root",
        }
        self._seen_nonces: Set[str] = set()

    def create_evidence(self, provider: str, model_hash: str, nonce: str) -> AttestationEvidence:
        if provider not in self._providers:
            raise ValueError(f"unsupported provider: {provider}")
        root = self._providers[provider].encode("utf-8")
        measurement = hashlib.sha256(
            root + model_hash.encode("utf-8") + nonce.encode("utf-8")
        ).hexdigest()
        return AttestationEvidence(
            provider=provider,
            measurement=measurement,
            nonce=nonce,
            issued_at=time.time(),
        )

    def verify_evidence(self, evidence: AttestationEvidence, model_hash: str) -> bool:
        age = time.time() - evidence.issued_at
        if age < 0 or age > self.max_age_seconds:
            return False
        if not evidence.nonce or evidence.nonce in self._seen_nonces:
            return False
        expected = self.create_evidence(evidence.provider, model_hash, evidence.nonce)
        valid = hmac.compare_digest(expected.measurement, evidence.measurement)
        if valid:
            self._seen_nonces.add(evidence.nonce)
        return valid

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
