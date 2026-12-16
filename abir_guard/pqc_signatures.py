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
from typing import Any, Dict, Tuple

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
    pqcrypto_v1_module: str = ""


SIGNATURE_SPECS: Dict[str, SignatureSpec] = {
    "ML-DSA-44": SignatureSpec("ML-DSA-44", "NIST FIPS 204", "pqcrypto.sign.ml_dsa_44", 2, False),
    "ML-DSA-65": SignatureSpec("ML-DSA-65", "NIST FIPS 204", "pqcrypto.sign.ml_dsa_65", 3, False),
    "ML-DSA-87": SignatureSpec("ML-DSA-87", "NIST FIPS 204", "pqcrypto.sign.ml_dsa_87", 5, True),
    "SLH-DSA-SHA2-128F": SignatureSpec(
        "SLH-DSA-SHA2-128f",
        "NIST FIPS 205",
        "pqcrypto.sign.sphincs_sha2_128f_simple",
        1,
        False,
        True,
        "pqcrypto.sign.slh_dsa_sha2_128f",
    ),
    "SLH-DSA-SHA2-128S": SignatureSpec(
        "SLH-DSA-SHA2-128s",
        "NIST FIPS 205",
        "pqcrypto.sign.sphincs_sha2_128s_simple",
        1,
        False,
        True,
        "pqcrypto.sign.slh_dsa_sha2_128s",
    ),
    "SLH-DSA-SHA2-192F": SignatureSpec(
        "SLH-DSA-SHA2-192f",
        "NIST FIPS 205",
        "pqcrypto.sign.sphincs_sha2_192f_simple",
        3,
        False,
        True,
        "pqcrypto.sign.slh_dsa_sha2_192f",
    ),
    "SLH-DSA-SHA2-192S": SignatureSpec(
        "SLH-DSA-SHA2-192s",
        "NIST FIPS 205",
        "pqcrypto.sign.sphincs_sha2_192s_simple",
        3,
        False,
        True,
        "pqcrypto.sign.slh_dsa_sha2_192s",
    ),
    "SLH-DSA-SHA2-256F": SignatureSpec(
        "SLH-DSA-SHA2-256f",
        "NIST FIPS 205",
        "pqcrypto.sign.sphincs_sha2_256f_simple",
        5,
        False,
        True,
        "pqcrypto.sign.slh_dsa_sha2_256f",
    ),
    "SLH-DSA-SHA2-256S": SignatureSpec(
        "SLH-DSA-SHA2-256s",
        "NIST FIPS 205",
        "pqcrypto.sign.sphincs_sha2_256s_simple",
        5,
        False,
        True,
        "pqcrypto.sign.slh_dsa_sha2_256s",
    ),
    "SLH-DSA-SHAKE-128F": SignatureSpec(
        "SLH-DSA-SHAKE-128f",
        "NIST FIPS 205",
        "pqcrypto.sign.sphincs_shake_128f_simple",
        1,
        False,
        True,
        "pqcrypto.sign.slh_dsa_shake_128f",
    ),
    "SLH-DSA-SHAKE-128S": SignatureSpec(
        "SLH-DSA-SHAKE-128s",
        "NIST FIPS 205",
        "pqcrypto.sign.sphincs_shake_128s_simple",
        1,
        False,
        True,
        "pqcrypto.sign.slh_dsa_shake_128s",
    ),
    "SLH-DSA-SHAKE-192F": SignatureSpec(
        "SLH-DSA-SHAKE-192f",
        "NIST FIPS 205",
        "pqcrypto.sign.sphincs_shake_192f_simple",
        3,
        False,
        True,
        "pqcrypto.sign.slh_dsa_shake_192f",
    ),
    "SLH-DSA-SHAKE-192S": SignatureSpec(
        "SLH-DSA-SHAKE-192s",
        "NIST FIPS 205",
        "pqcrypto.sign.sphincs_shake_192s_simple",
        3,
        False,
        True,
        "pqcrypto.sign.slh_dsa_shake_192s",
    ),
    "SLH-DSA-SHAKE-256F": SignatureSpec(
        "SLH-DSA-SHAKE-256f",
        "NIST FIPS 205",
        "pqcrypto.sign.sphincs_shake_256f_simple",
        5,
        False,
        True,
        "pqcrypto.sign.slh_dsa_shake_256f",
    ),
    "SLH-DSA-SHAKE-256S": SignatureSpec(
        "SLH-DSA-SHAKE-256s",
        "NIST FIPS 205",
        "pqcrypto.sign.sphincs_shake_256s_simple",
        5,
        False,
        True,
        "pqcrypto.sign.slh_dsa_shake_256s",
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
        # Prefer final FIPS 205 module (`slh_dsa_*`) before pre-final SPHINCS+ module
        candidates: list[str] = []
        if self.spec.pqcrypto_v1_module:
            candidates.append(self.spec.pqcrypto_v1_module)
        candidates.append(self.spec.pqcrypto_module)

        loaded: Any = None
        loaded_name = ""
        last_exc: Exception | None = None
        for mod_name in candidates:
            try:
                loaded = importlib.import_module(mod_name)
                loaded_name = mod_name
                break
            except ImportError as exc:
                last_exc = exc

        if loaded is None:
            raise PqcSignatureError(
                f"{self.spec.algorithm} requires 'pqcrypto' ({self.spec.pqcrypto_module}); "
                "failing closed with no silent classical downgrade."
            ) from last_exc

        self._mod: Any = loaded
        self._loaded_module_name = loaded_name
        self._is_v1 = hasattr(self._mod, "keygen") and not hasattr(self._mod, "generate_keypair")

    @property
    def is_final_fips205(self) -> bool:
        """False when SLH-DSA falls back to pqcrypto 0.4.x pre-final SPHINCS+ R3.1 bindings."""
        if not self.spec.algorithm.upper().startswith("SLH-DSA"):
            return True
        return "slh_dsa_" in self._loaded_module_name

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """Return (public_key, secret_key)."""
        keygen_fn = self._mod.keygen if self._is_v1 else self._mod.generate_keypair
        pk, sk = keygen_fn()
        return bytes(pk), bytes(sk)

    def sign(self, message: bytes, secret_key: bytes) -> bytes:
        """Sign message using secret_key."""
        if not secret_key:
            raise ValueError("secret_key cannot be empty")
        return bytes(self._mod.sign(secret_key, message))

    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        """Verify signature over message using public_key. Returns bool (False on invalid sig)."""
        if not signature or not public_key:
            return False
        try:
            res = self._mod.verify(public_key, message, signature)
            if res is None:
                # pqcrypto >=1.0 raises InvalidSignatureError on failure and returns None on success
                return self._is_v1
            return bool(res)
        except Exception:
            return False
