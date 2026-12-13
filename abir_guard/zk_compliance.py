"""
Abir-Guard: Simulated Hash-Commitment Compliance Demo
======================================================

Provides a SHA-256 hash-commitment demonstration linking ciphertext digests to
policy identifiers. This module is NOT a zero-knowledge SNARK/STARK system and is
marked ``is_simulated = True``; production callers using
``CommitmentComplianceDemo.production_factory()`` fail closed unless
``allow_simulated=True`` is explicitly passed.

``ZkComplianceProver`` and ``ZkComplianceVerifier`` remain as deprecated aliases.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass


@dataclass
class ComplianceProof:
    commitment: str
    ciphertext_digest: str
    public_salt: str


class CommitmentComplianceDemo:
    """Simulated hash-commitment compliance demo for local and CI workflows."""

    is_simulated: bool = True

    @classmethod
    def production_factory(cls, allow_simulated: bool = False) -> "CommitmentComplianceDemo":
        """Fail-closed constructor for production callers."""
        if not allow_simulated:
            raise RuntimeError(
                "CommitmentComplianceDemo is simulated hash-commitment only; "
                "pass allow_simulated=True only for non-production tests."
            )
        return cls()

    def create_proof(self, plaintext: bytes, ciphertext: bytes, policy_id: str) -> ComplianceProof:
        if not policy_id:
            raise ValueError("policy_id required")
        salt = secrets.token_hex(16)
        plaintext_digest = hashlib.sha256(plaintext).hexdigest()
        ciphertext_digest = hashlib.sha256(ciphertext).hexdigest()
        commitment = hashlib.sha256(
            f"{plaintext_digest}:{ciphertext_digest}:{policy_id}:{salt}".encode("utf-8")
        ).hexdigest()
        return ComplianceProof(
            commitment=commitment,
            ciphertext_digest=ciphertext_digest,
            public_salt=salt,
        )


class CommitmentComplianceVerifier:
    def verify(
        self,
        proof: ComplianceProof,
        expected_plaintext_digest: str,
        ciphertext: bytes,
        policy_id: str,
    ) -> bool:
        ciphertext_digest = hashlib.sha256(ciphertext).hexdigest()
        if not hmac.compare_digest(ciphertext_digest, proof.ciphertext_digest):
            return False
        check = hashlib.sha256(
            f"{expected_plaintext_digest}:{ciphertext_digest}:{policy_id}:{proof.public_salt}".encode(
                "utf-8"
            )
        ).hexdigest()
        return hmac.compare_digest(check, proof.commitment)


# Deprecated aliases retained for backward compatibility; scheduled for removal in v5.0.
ZkComplianceProver = CommitmentComplianceDemo
ZkComplianceVerifier = CommitmentComplianceVerifier
