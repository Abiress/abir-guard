"""
Abir-Guard: Cryptographic Hashing, XOF & KDF Subsystem
======================================================

Provides a dedicated, standards-aligned cryptographic hashing and key
derivation layer supporting:
  - NIST FIPS 180-4: SHA-256, SHA-384, SHA-512
  - NIST FIPS 202:   SHA3-256, SHA3-384, SHA3-512, SHAKE-128, SHAKE-256
  - Optional Non-NIST: BLAKE3 (explicitly tagged nist_approved=False)

Retains SHA-384 / SHA-512 for NSA CNSA 2.0 interoperability profiles and
provides HKDF-SHA256/384/512 and PBKDF2-HMAC-SHA256/384/512 (distinct from
non-FIPS Argon2id). Never invents custom hash constructions.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Dict, Optional, cast

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


@dataclass(frozen=True)
class HashSpec:
    """Metadata describing a hash or extendable-output function."""

    name: str
    standard: str
    digest_bytes: Optional[int]
    classical_collision_bits: int
    quantum_preimage_bits: int
    nist_approved: bool
    cnsa2_compatible: bool
    is_xof: bool = False


HASH_SPECS: Dict[str, HashSpec] = {
    "SHA-256": HashSpec("SHA-256", "NIST FIPS 180-4", 32, 128, 128, True, False, False),
    "SHA-384": HashSpec("SHA-384", "NIST FIPS 180-4", 48, 192, 192, True, True, False),
    "SHA-512": HashSpec("SHA-512", "NIST FIPS 180-4", 64, 256, 256, True, True, False),
    "SHA3-256": HashSpec("SHA3-256", "NIST FIPS 202", 32, 128, 128, True, False, False),
    "SHA3-384": HashSpec("SHA3-384", "NIST FIPS 202", 48, 192, 192, True, False, False),
    "SHA3-512": HashSpec("SHA3-512", "NIST FIPS 202", 64, 256, 256, True, False, False),
    "SHAKE-128": HashSpec("SHAKE-128", "NIST FIPS 202", None, 128, 128, True, False, True),
    "SHAKE-256": HashSpec("SHAKE-256", "NIST FIPS 202", None, 256, 256, True, False, True),
    "BLAKE3": HashSpec("BLAKE3", "Non-NIST (BLAKE3)", 32, 128, 128, False, False, True),
}


def get_hash_spec(algorithm: str) -> HashSpec:
    """Return normative specification metadata for a supported hash algorithm."""
    key = algorithm.upper()
    if key not in HASH_SPECS:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    return HASH_SPECS[key]


def digest(algorithm: str, data: bytes, xof_length: int = 32) -> bytes:
    """Compute a standard cryptographic digest or XOF output."""
    if isinstance(xof_length, bool) or not isinstance(xof_length, int):
        raise ValueError("xof_length must be an integer")
    spec = get_hash_spec(algorithm)
    name = spec.name
    if not spec.is_xof and xof_length != 32:
        raise ValueError(f"{name} is fixed-width; custom xof_length is only supported for XOFs")
    if name == "SHA-256":
        return hashlib.sha256(data).digest()
    if name == "SHA-384":
        return hashlib.sha384(data).digest()
    if name == "SHA-512":
        return hashlib.sha512(data).digest()
    if name == "SHA3-256":
        return hashlib.sha3_256(data).digest()
    if name == "SHA3-384":
        return hashlib.sha3_384(data).digest()
    if name == "SHA3-512":
        return hashlib.sha3_512(data).digest()
    if name == "SHAKE-128":
        if xof_length < 16 or xof_length > 65536:
            raise ValueError("xof_length must be between 16 and 65536 bytes")
        return hashlib.shake_128(data).digest(xof_length)
    if name == "SHAKE-256":
        if xof_length < 16 or xof_length > 65536:
            raise ValueError("xof_length must be between 16 and 65536 bytes")
        return hashlib.shake_256(data).digest(xof_length)
    if name == "BLAKE3":
        if xof_length < 16 or xof_length > 65536:
            raise ValueError("xof_length must be between 16 and 65536 bytes")
        try:
            import blake3
        except ImportError as exc:
            raise RuntimeError(
                "Optional non-NIST 'blake3' package not installed; use SHA-2/SHA-3"
            ) from exc
        return bytes(blake3.blake3(data).digest(length=xof_length))
    raise ValueError(f"Unhandled hash algorithm: {algorithm}")


def domain_separated_digest(
    algorithm: str, domain: bytes, data: bytes, xof_length: int = 32
) -> bytes:
    """Hash data with length-prefixed domain separation."""
    if not domain:
        raise ValueError("domain label must be non-empty")
    framed = len(domain).to_bytes(4, "big") + domain + len(data).to_bytes(8, "big") + data
    return digest(algorithm, framed, xof_length=xof_length)


def hmac_auth(algorithm: str, key: bytes, data: bytes) -> bytes:
    """Compute HMAC over a fixed-width SHA-2 or SHA-3 hash function."""
    spec = get_hash_spec(algorithm)
    if spec.is_xof:
        raise ValueError(f"{spec.name} is an XOF/non-fixed hash; use fixed SHA-2/SHA-3 with HMAC")
    if len(key) < 16:
        raise ValueError("HMAC key must be at least 16 bytes")
    hash_map = {
        "SHA-256": hashlib.sha256,
        "SHA-384": hashlib.sha384,
        "SHA-512": hashlib.sha512,
        "SHA3-256": hashlib.sha3_256,
        "SHA3-384": hashlib.sha3_384,
        "SHA3-512": hashlib.sha3_512,
    }
    return hmac.new(key, data, hash_map[spec.name]).digest()


def _cryptography_hash(algorithm: str) -> hashes.HashAlgorithm:
    key = algorithm.upper()
    mapping: Dict[str, hashes.HashAlgorithm] = {
        "SHA-256": hashes.SHA256(),
        "SHA-384": hashes.SHA384(),
        "SHA-512": hashes.SHA512(),
    }
    if key not in mapping:
        raise ValueError(f"HKDF/PBKDF2 requires SHA-256, SHA-384, or SHA-512; got {algorithm}")
    return mapping[key]


def hkdf_derive(
    ikm: bytes,
    length: int = 32,
    salt: Optional[bytes] = None,
    info: bytes = b"",
    hash_algorithm: str = "SHA-384",
) -> bytes:
    """Derive key material via RFC 5869 HKDF using SHA-256/384/512."""
    if len(ikm) < 16:
        raise ValueError("HKDF input keying material must be at least 16 bytes")
    if length < 16 or length > 1024:
        raise ValueError("Derived key length must be between 16 and 1024 bytes")
    alg = _cryptography_hash(hash_algorithm)
    return cast(
        bytes,
        HKDF(
            algorithm=alg,
            length=length,
            salt=salt,
            info=info,
            backend=default_backend(),
        ).derive(ikm),
    )


def pbkdf2_derive(
    password: bytes,
    salt: bytes,
    iterations: int = 600_000,
    length: int = 32,
    hash_algorithm: str = "SHA-256",
) -> bytes:
    """FIPS-aligned password-based KDF (PBKDF2-HMAC) separate from non-FIPS Argon2id."""
    if not password:
        raise ValueError("PBKDF2 password cannot be empty")
    if len(salt) < 16:
        raise ValueError("PBKDF2 salt must be at least 16 bytes")
    if iterations < 100_000:
        raise ValueError("PBKDF2 iterations must be >= 100,000")
    if length < 16 or length > 128:
        raise ValueError("Derived key length must be between 16 and 128 bytes")
    alg = _cryptography_hash(hash_algorithm)
    return cast(
        bytes,
        PBKDF2HMAC(
            algorithm=alg,
            length=length,
            salt=salt,
            iterations=iterations,
            backend=default_backend(),
        ).derive(password),
    )


def explain_grover_margin(algorithm: str, xof_length: int = 32) -> str:
    """Return an accurate technical explanation of Grover's impact on hash strength."""
    spec = get_hash_spec(algorithm)
    if spec.name in ("SHAKE-128", "SHAKE-256"):
        if isinstance(xof_length, bool) or not isinstance(xof_length, int) or xof_length < 16:
            raise ValueError("xof_length must be an integer >= 16 bytes")
        cap = 128 if spec.name == "SHAKE-128" else 256
        preimage_bits = min(xof_length * 4, cap)
    else:
        preimage_bits = spec.quantum_preimage_bits
    return (
        f"{spec.name} ({spec.standard}): collision ~{spec.classical_collision_bits}-bit; "
        f"Grover reduces generic preimage strength from 2^n to ~2^(n/2) "
        f"(~{preimage_bits}-bit margin); does not replace hashes with ML-KEM."
    )
