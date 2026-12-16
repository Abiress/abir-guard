"""
Abir-Guard: Centralized Cryptographic Profile System
====================================================

Explicit, non-downgradeable cryptographic profiles separating classical,
hybrid, post-quantum, high-assurance, and CNSA 2.0 interoperability targets.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Dict, Optional, Protocol, Tuple, runtime_checkable


class ProfileDowngradeError(ValueError):
    """Raised when negotiation or configuration attempts an unauthorized profile downgrade."""


@dataclass(frozen=True)
class CryptoProfile:
    """Immutable cryptographic profile specification."""

    profile_id: str
    kem_algorithm: str
    signature_algorithm: str
    aead_algorithm: str
    hash_algorithm: str
    kdf_algorithm: str
    password_kdf: str
    security_tier: int
    require_pq: bool
    allow_silent_fallback: bool
    require_hardware_backing: bool
    cnsa_2_0_aligned: bool
    cmvp_validated: bool = False
    nsa_approved: bool = False
    notice: str = "Implements standardized algorithms; not NIST CMVP validated or NSA approved."


PROFILES: Dict[str, CryptoProfile] = {
    "ABIR-GUARD-STANDARD": CryptoProfile(
        profile_id="ABIR-GUARD-STANDARD",
        kem_algorithm="X25519",
        signature_algorithm="Ed25519",
        aead_algorithm="AES-256-GCM",
        hash_algorithm="SHA-256",
        kdf_algorithm="HKDF-SHA256",
        password_kdf="Argon2id",
        security_tier=1,
        require_pq=False,
        allow_silent_fallback=False,
        require_hardware_backing=False,
        cnsa_2_0_aligned=False,
    ),
    "ABIR-GUARD-HYBRID": CryptoProfile(
        profile_id="ABIR-GUARD-HYBRID",
        kem_algorithm="ML-KEM-1024+X25519",
        signature_algorithm="ML-DSA-65",
        aead_algorithm="AES-256-GCM",
        hash_algorithm="SHA-384",
        kdf_algorithm="HKDF-SHA384",
        password_kdf="Argon2id",
        security_tier=2,
        require_pq=True,
        allow_silent_fallback=False,
        require_hardware_backing=False,
        cnsa_2_0_aligned=False,
    ),
    "ABIR-GUARD-POST-QUANTUM": CryptoProfile(
        profile_id="ABIR-GUARD-POST-QUANTUM",
        kem_algorithm="ML-KEM-1024",
        signature_algorithm="ML-DSA-65",
        aead_algorithm="AES-256-GCM",
        hash_algorithm="SHA3-384",
        kdf_algorithm="HKDF-SHA384",
        password_kdf="PBKDF2-HMAC-SHA384",
        security_tier=3,
        require_pq=True,
        allow_silent_fallback=False,
        require_hardware_backing=False,
        cnsa_2_0_aligned=False,
    ),
    "ABIR-GUARD-HIGH-ASSURANCE": CryptoProfile(
        profile_id="ABIR-GUARD-HIGH-ASSURANCE",
        kem_algorithm="ML-KEM-1024",
        signature_algorithm="ML-DSA-87",
        aead_algorithm="AES-256-GCM",
        hash_algorithm="SHA-512",
        kdf_algorithm="HKDF-SHA512",
        password_kdf="PBKDF2-HMAC-SHA512",
        security_tier=4,
        require_pq=True,
        allow_silent_fallback=False,
        require_hardware_backing=True,
        cnsa_2_0_aligned=False,
    ),
    "ABIR-GUARD-CNSA-2.0-INTEROP": CryptoProfile(
        profile_id="ABIR-GUARD-CNSA-2.0-INTEROP",
        kem_algorithm="ML-KEM-1024",
        signature_algorithm="ML-DSA-87",
        aead_algorithm="AES-256-GCM",
        hash_algorithm="SHA-384",
        kdf_algorithm="HKDF-SHA384",
        password_kdf="PBKDF2-HMAC-SHA384",
        security_tier=5,
        require_pq=True,
        allow_silent_fallback=False,
        require_hardware_backing=True,
        cnsa_2_0_aligned=True,
        cmvp_validated=False,
        nsa_approved=False,
        notice=(
            "CNSA 2.0 interoperability parameter alignment only (ML-KEM-1024, ML-DSA-87, "
            "AES-256, SHA-384/SHA-512); not NSA-approved or CMVP-validated."
        ),
    ),
}


def get_profile(profile_id: str) -> CryptoProfile:
    """Resolve an immutable CryptoProfile by ID or raise ValueError."""
    key = profile_id.upper()
    if key not in PROFILES:
        raise ValueError(f"Unknown cryptographic profile: {profile_id}")
    return PROFILES[key]


def validate_negotiation(required_id: str, offered_id: str) -> CryptoProfile:
    """Verify offered profile satisfies required policy without downgrade."""
    req = get_profile(required_id)
    off = get_profile(offered_id)
    if off.security_tier < req.security_tier:
        raise ProfileDowngradeError(
            f"Refusing profile downgrade from {req.profile_id} (tier {req.security_tier}) "
            f"to {off.profile_id} (tier {off.security_tier})"
        )
    if req.require_pq and not off.require_pq:
        raise ProfileDowngradeError(
            f"Profile {off.profile_id} lacks PQ establishment required by {req.profile_id}"
        )
    if req.cnsa_2_0_aligned and not off.cnsa_2_0_aligned:
        raise ProfileDowngradeError(
            f"Profile {off.profile_id} lacks CNSA 2.0 alignment required by {req.profile_id}"
        )
    if req.require_hardware_backing and not off.require_hardware_backing:
        raise ProfileDowngradeError(
            f"Profile {off.profile_id} lacks hardware backing required by {req.profile_id}"
        )
    if not req.allow_silent_fallback and off.allow_silent_fallback:
        raise ProfileDowngradeError(
            f"Profile {off.profile_id} permits silent fallback forbidden by {req.profile_id}"
        )
    return off


@runtime_checkable
class PluggableKemProvider(Protocol):
    """Pluggable provider interface for jurisdictional / evaluated PQC KEM algorithms.

    Unverified algorithms must never be hard-wired into core profiles; integrations
    such as India-standardized PQC evaluations implement this protocol explicitly.
    """

    name: str
    standard_ref: str

    def keygen(self) -> Tuple[bytes, bytes]: ...

    def encapsulate(self, public_key: bytes) -> Tuple[bytes, bytes]: ...

    def decapsulate(self, ciphertext: bytes, secret_key: bytes) -> bytes: ...


_CUSTOM_KEM_PROVIDERS: Dict[str, PluggableKemProvider] = {}
_PROVIDER_LOCK = threading.RLock()


def register_pqc_provider(provider: PluggableKemProvider, *, overwrite: bool = False) -> None:
    """Register an explicit pluggable PQC provider (never auto-selected as default)."""
    if not isinstance(provider, PluggableKemProvider):
        raise TypeError("Provider must implement PluggableKemProvider protocol")
    if not isinstance(provider.name, str) or not provider.name.strip():
        raise ValueError("Provider name must be a non-empty string")
    with _PROVIDER_LOCK:
        if provider.name in _CUSTOM_KEM_PROVIDERS and not overwrite:
            raise ValueError(f"Provider '{provider.name}' is already registered")
        _CUSTOM_KEM_PROVIDERS[provider.name] = provider


def get_pqc_provider(name: str) -> Optional[PluggableKemProvider]:
    """Retrieve a registered pluggable PQC provider by name."""
    with _PROVIDER_LOCK:
        return _CUSTOM_KEM_PROVIDERS.get(name)


def list_pqc_providers() -> Tuple[str, ...]:
    """List registered pluggable PQC provider names."""
    with _PROVIDER_LOCK:
        return tuple(sorted(_CUSTOM_KEM_PROVIDERS))
