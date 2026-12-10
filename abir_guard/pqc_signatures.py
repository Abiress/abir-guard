"""
Abir-Guard: Post-Quantum Digital Signatures (ML-DSA & SLH-DSA)
================================================================

Implements NIST-standardized post-quantum signatures:
  - NIST FIPS 204 (ML-DSA): ML-DSA-44, ML-DSA-65, ML-DSA-87
  - NIST FIPS 205 (SLH-DSA): SLH-DSA-SHA2-128f/s, SLH-DSA-SHA2-192f,
    SLH-DSA-SHA2-256f, SLH-DSA-SHAKE-128f, SLH-DSA-SHAKE-256f

Fails closed when pqcrypto bindings are unavailable — never silently
substitutes classical or dummy signature schemes.

Note: FN-DSA (FIPS 206) remains draft/pre-final and is not advertised as
standardized.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any, Dict, Tuple, cast

from .ml_kem import SecurityException


class PqcSignatureError(SecurityException):
    """Raised when PQC signature backend is unavailable or verification fails."""


@dataclass(frozen=True)
class SignatureSpec:
    """Metadata describing a post-quantum digital signature parameter set."""

    algorithm: str
    standard: str
    pqcrypto_module: str
    security_category: int
    cnsa2_compatible: bool
    stateless: bool = True


SIGNATURE_SPECS: Dict[str, SignatureSpec] = {
    "ML-DSA-44": SignatureSpec("ML-DSA-44", "NIST FIPS 204", "pqcrypto.sign.ml_dsa_44", 2, False),
    "ML-DSA-65": SignatureSpec("ML-DSA-65", "NIST FIPS 204", "pqcrypto.sign.ml_dsa_65", 3, False),
    "ML-DSA-87": SignatureSpec("ML-DSA-87", "NIST FIPS 204", "pqcrypto.sign.ml_dsa_87", 5, True),
    "SLH-DSA-SHA2-128F": SignatureSpec(
        "SLH-DSA-SHA2-128f", "NIST FIPS 205", "pqcrypto.sign.sphincs_sha2_128f_simple", 1, False
    ),
    "SLH-DSA-SHA2-128S": SignatureSpec(
        "SLH-DSA-SHA2-128s", "NIST FIPS 205", "pqcrypto.sign.sphincs_sha2_128s_simple", 1, False
    ),
    "SLH-DSA-SHA2-192F": SignatureSpec(
        "SLH-DSA-SHA2-192f", "NIST FIPS 205", "pqcrypto.sign.sphincs_sha2_192f_simple", 3, False
    ),
    "SLH-DSA-SHA2-256F": SignatureSpec(
        "SLH-DSA-SHA2-256f", "NIST FIPS 205", "pqcrypto.sign.sphincs_sha2_256f_simple", 5, False
    ),
    "SLH-DSA-SHAKE-128F": SignatureSpec(
        "SLH-DSA-SHAKE-128f", "NIST FIPS 205", "pqcrypto.sign.sphincs_shake_128f_simple", 1, False
    ),
    "SLH-DSA-SHAKE-256F": SignatureSpec(
        "SLH-DSA-SHAKE-256f", "NIST FIPS 205", "pqcrypto.sign.sphincs_shake_256f_simple", 5, False
    ),
}


def get_signature_spec(algorithm: str) -> SignatureSpec:
    """Resolve parameter-set specification or raise ValueError."""
    key = algorithm.upper()
    if key not in SIGNATURE_SPECS:
        raise ValueError(f"Unsupported PQC signature algorithm: {algorithm}")
    return SIGNATURE_SPECS[key]


class PqcSigner:
    """Fail-closed NIST FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA) signer."""

    def __init__(self, algorithm: str = "ML-DSA-87") -> None:
        self.spec = get_signature_spec(algorithm)
        try:
            self._mod: Any = importlib.import_module(self.spec.pqcrypto_module)
        except ImportError as exc:
            raise PqcSignatureError(
                f"{self.spec.algorithm} requires 'pqcrypto' ({self.spec.pqcrypto_module}); "
                "failing closed with no silent classical downgrade."
            ) from exc

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """Return (public_key, secret_key)."""
        pk, sk = self._mod.generate_keypair()
        return cast(bytes, pk), cast(bytes, sk)

    def sign(self, message: bytes, secret_key: bytes) -> bytes:
        """Sign message using secret_key."""
        if not secret_key:
            raise ValueError("secret_key cannot be empty")
        return cast(bytes, self._mod.sign(secret_key, message))

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        """Verify signature over message using public_key. Returns bool (False on invalid sig)."""
        if not signature or not public_key:
            return False
        try:
            return bool(self._mod.verify(public_key, message, signature))
        except Exception:
            return False
