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
import json
import re
import secrets
from dataclasses import dataclass

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SALT_HEX_RE = re.compile(r"^[0-9a-f]{32}$")


def _framed_commitment(
    plaintext_digest: str, ciphertext_digest: str, policy_id: str, salt: str
) -> str:
    payload = json.dumps(
        ["Abir-Guard-Commitment-v1", plaintext_digest, ciphertext_digest, policy_id, salt],
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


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
        if not isinstance(policy_id, str) or not policy_id:
            raise ValueError("policy_id required")
        salt = secrets.token_hex(16)
        plaintext_digest = hashlib.sha256(plaintext).hexdigest()
        ciphertext_digest = hashlib.sha256(ciphertext).hexdigest()
        commitment = _framed_commitment(plaintext_digest, ciphertext_digest, policy_id, salt)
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
        if not isinstance(policy_id, str) or not policy_id:
            return False
        if not isinstance(expected_plaintext_digest, str) or not _SHA256_HEX_RE.fullmatch(
            expected_plaintext_digest
        ):
            return False
        if not isinstance(proof.public_salt, str) or not _SALT_HEX_RE.fullmatch(proof.public_salt):
            return False
        if not isinstance(proof.commitment, str) or not _SHA256_HEX_RE.fullmatch(proof.commitment):
            return False
        ciphertext_digest = hashlib.sha256(ciphertext).hexdigest()
        if not isinstance(proof.ciphertext_digest, str) or not hmac.compare_digest(
            ciphertext_digest, proof.ciphertext_digest
        ):
            return False
        check = _framed_commitment(
            expected_plaintext_digest, ciphertext_digest, policy_id, proof.public_salt
        )
        return hmac.compare_digest(check, proof.commitment)


# Deprecated aliases retained for backward compatibility; scheduled for removal in v5.0.
ZkComplianceProver = CommitmentComplianceDemo
ZkComplianceVerifier = CommitmentComplianceVerifier
