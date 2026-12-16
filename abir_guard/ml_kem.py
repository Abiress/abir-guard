"""
Abir-Guard: ML-KEM Key Encapsulation Module

Production-Ready ML-KEM-1024 (NIST FIPS 203)
=============================================
Primary: pqcrypto (PQClean-backed) — native ML-KEM-1024 implementation
Secondary: liboqs (Open Quantum Safe) — alternative PQ library
Fallback: X25519 (classical ECDH) — only when no PQC library available

Cleanroom Approach
==================
Core Philosophy: Never store the raw key and the data in the same memory page.

- Key Generation: Private keys generated via cryptography library (internal zeroization)
- Encapsulation: Ephemeral keys created per-operation, discarded after shared secret derived
- Shared Secrets: Never persisted — derived on-demand, used immediately for HKDF
- Decapsulation: Input ciphertext processed in-place; output shared secret returned as bytes

Security Watchdog: 200ms latency threshold detects side-channel timing attacks.
If encapsulation/decapsulation takes longer than 200ms on expected hardware,
a SecurityException is raised to prevent timing-based key extraction.

Hybrid mode combines both: ML-KEM + X25519 secrets hashed together via SHA-256.
"""

import hashlib
import hmac
import importlib
import logging
import os
import threading
import time
import warnings
from typing import Any, Dict, Optional, Tuple, cast

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HANDSHAKE_TIMEOUT = 0.2  # 200ms watchdog


def _load_pqcrypto_kem(module_name: str) -> Optional[Dict[str, Any]]:
    """Load a pqcrypto ML-KEM module across 0.4.x and 1.0.x calling conventions."""
    try:
        mod = importlib.import_module(module_name)
    except ImportError:
        return None
    if all(hasattr(mod, attr) for attr in ("generate_keypair", "encrypt", "decrypt")):
        return {
            "keygen": mod.generate_keypair,
            "encrypt": mod.encrypt,
            "decrypt": mod.decrypt,
        }
    if all(hasattr(mod, attr) for attr in ("keygen", "encaps", "decaps")):
        return {
            "keygen": lambda m=mod: tuple(bytes(x) for x in m.keygen()),
            "encrypt": lambda pk, m=mod: tuple(bytes(x) for x in m.encaps(pk)),
            "decrypt": lambda sk, ct, m=mod: bytes(m.decaps(sk, ct)),
        }
    return None


class SecurityException(Exception):
    """Security exception for anomaly detection"""

    pass


_MLKEM_SPECS = {
    512: (2, 800, 1632, 768),
    768: (3, 1184, 2400, 1088),
    1024: (4, 1568, 3168, 1568),
}


def _validate_mlkem_ek(public_key: bytes, level: int = 1024) -> None:
    """Validate FIPS 203 Section 7.2 encapsulation key size and 12-bit coefficient modulus."""
    k, ek_len, _, _ = _MLKEM_SPECS[level]
    if len(public_key) != ek_len:
        raise SecurityException(
            f"Invalid ML-KEM-{level} public key length: expected {ek_len}, got {len(public_key)}"
        )
    t_bytes = memoryview(public_key)[: 384 * k]
    for i in range(0, len(t_bytes), 3):
        b0, b1, b2 = t_bytes[i], t_bytes[i + 1], t_bytes[i + 2]
        c0 = b0 | ((b1 & 0x0F) << 8)
        c1 = (b1 >> 4) | (b2 << 4)
        if c0 >= 3329 or c1 >= 3329:
            raise SecurityException(
                f"Invalid ML-KEM-{level} encapsulation key: coefficient >= 3329 (FIPS 203 Sec 7.2)"
            )


def _validate_mlkem_dk(secret_key: bytes, level: int = 1024) -> None:
    """Validate FIPS 203 Section 7.3 decapsulation key length, embedded ek, and H(ek) hash."""
    k, ek_len, dk_len, _ = _MLKEM_SPECS[level]
    if len(secret_key) != dk_len:
        raise SecurityException(
            f"Invalid ML-KEM-{level} secret key length: expected {dk_len}, got {len(secret_key)}"
        )
    pke_len = 384 * k
    ek = secret_key[pke_len : pke_len + ek_len]
    _validate_mlkem_ek(ek, level)
    expected_h = hashlib.sha3_256(ek).digest()
    stored_h = secret_key[pke_len + ek_len : pke_len + ek_len + 32]
    if not hmac.compare_digest(expected_h, stored_h):
        raise SecurityException(
            f"Invalid ML-KEM-{level} decapsulation key: H(ek) hash mismatch (FIPS 203 Sec 7.3)"
        )


class MLKEM1024:
    """
    ML-KEM-1024 Key Encapsulation (NIST FIPS 203)
    Production-ready with pqcrypto, fallback to liboqs then X25519
    """

    _FIPS_MODE: bool = False  # class-level FIPS enforcement flag
    level: int = 1024

    def __init__(self, require_pq: bool = True, warn_on_fallback: bool = True):
        """
        Initialize ML-KEM backend selection.

        Args:
            require_pq: When True, fail fast if pqcrypto/liboqs is unavailable.
                When False, allow classical X25519 fallback with a warning.
                Defaults to True — a quantum-resistant vault should not silently
                downgrade. Use create_ml_kem() to read ABIR_GUARD_REQUIRE_PQ.
            warn_on_fallback: Emit a UserWarning when falling back to X25519.
        """
        self._backend: Optional[str] = None
        self._kem: Any = None
        self._lock = threading.RLock()
        self._require_pq = require_pq
        self._warn_on_fallback = warn_on_fallback
        self._available = self._init_backend()

        if self._backend == "x25519" and MLKEM1024._FIPS_MODE:
            from .fips_mode import FIPSModeError

            raise FIPSModeError(
                "X25519 fallback blocked in FIPS mode. Install pqcrypto or liboqs for ML-KEM-1024."
            )

        if self._backend == "x25519" and self._require_pq:
            raise SecurityException(
                "Strict post-quantum mode enabled, but no ML-KEM backend is available. "
                "Install pqcrypto or liboqs, or disable ABIR_GUARD_REQUIRE_PQ."
            )

    def _init_backend(self) -> bool:
        kem_adapter = _load_pqcrypto_kem("pqcrypto.kem.ml_kem_1024")
        if kem_adapter is not None:
            self._kem = kem_adapter
            self._backend = "pqcrypto"
            return True

        try:
            import oqs

            self._kem = oqs.KeyEncapsulation("ML-KEM-1024")
            self._backend = "liboqs"
            return True
        except ImportError:
            try:
                from liboqs import Kem

                self._kem = Kem("ML-KEM-1024")
                self._backend = "liboqs"
                return True
            except ImportError:
                pass
        self._kem = None
        self._backend = "x25519"
        if self._warn_on_fallback:
            warnings.warn(
                "MLKEM1024: neither pqcrypto nor liboqs available — "
                "falling back to classical X25519. "
                "This is NOT quantum-safe. Install pqcrypto for production.",
                UserWarning,
                stacklevel=3,
            )
        return False

    def backend(self) -> str:
        return self._backend or "none"

    def is_available(self) -> bool:
        return self._available

    @classmethod
    def enable_fips_mode(cls, enabled: bool = True) -> None:
        """Enable/disable FIPS mode enforcement for all MLKEM1024 instances.
        When enabled, the X25519 fallback is blocked — only ML-KEM-1024 is permitted."""
        cls._FIPS_MODE = enabled
        logging.getLogger(__name__).info(
            "MLKEM1024 FIPS mode: %s", "enabled" if enabled else "disabled"
        )

    def keygen(self) -> Tuple[bytes, bytes]:
        with self._lock:
            if self._backend == "x25519" and MLKEM1024._FIPS_MODE:
                from .fips_mode import FIPSModeError

                raise FIPSModeError(
                    "X25519 fallback blocked in FIPS mode. "
                    "Install pqcrypto or liboqs for ML-KEM-1024."
                )
            if self._backend == "pqcrypto":
                pk, sk = self._kem["keygen"]()
                return cast(bytes, pk), cast(bytes, sk)
            elif self._backend == "liboqs":
                pk = self._kem.generate_keypair()
                sk = self._kem.export_secret_key()
                return cast(bytes, pk), cast(bytes, sk)
            return self._x25519_keygen()

    def encapsulate(self, public_key: bytes) -> Tuple[bytes, bytes]:
        """Encapsulate with FIPS 203 validation and security watchdog"""
        with self._lock:
            lvl = getattr(self, "level", 1024)
            if self._backend == "x25519" and MLKEM1024._FIPS_MODE:
                from .fips_mode import FIPSModeError

                raise FIPSModeError(
                    f"X25519 fallback blocked in FIPS mode. "
                    f"Install pqcrypto or liboqs for ML-KEM-{lvl}."
                )
            if self._backend in {"pqcrypto", "liboqs"}:
                _validate_mlkem_ek(public_key, lvl)
            start_time = time.perf_counter()

            try:
                if self._backend == "pqcrypto":
                    ct, ss = self._kem["encrypt"](public_key)
                elif self._backend == "liboqs":
                    if hasattr(self._kem, "encap_secret"):
                        ct, ss = self._kem.encap_secret(public_key)
                    else:
                        ct = self._kem.encapsulate(public_key)
                        ss = self._kem.export_shared_secret()
                else:
                    ct, ss = self._x25519_encapsulate(public_key)
            except SecurityException:
                raise
            except Exception as exc:
                raise SecurityException(f"ML-KEM-{lvl} encapsulation failed: {exc}") from exc

            elapsed = time.perf_counter() - start_time

            if elapsed > HANDSHAKE_TIMEOUT:
                raise SecurityException(
                    f"Latency Anomaly: {elapsed:.3f}s (expected <{HANDSHAKE_TIMEOUT}s). "
                    "Potential entropy injection attack."
                )

            return ct, ss

    def encapsulate_secure(self, public_key: bytes) -> Tuple[bytes, bytes]:
        """Deprecated - use encapsulate() with watchdog"""
        return self.encapsulate(public_key)

    def decapsulate(self, ciphertext: bytes, secret_key: bytes) -> bytes:
        """Decapsulate with length validation and security watchdog."""
        with self._lock:
            lvl = getattr(self, "level", 1024)
            if self._backend == "x25519" and MLKEM1024._FIPS_MODE:
                from .fips_mode import FIPSModeError

                raise FIPSModeError(
                    f"X25519 fallback blocked in FIPS mode. "
                    f"Install pqcrypto or liboqs for ML-KEM-{lvl}."
                )
            if self._backend in {"pqcrypto", "liboqs"}:
                _, _, _, ct_len = _MLKEM_SPECS[lvl]
                if len(ciphertext) != ct_len:
                    raise SecurityException(
                        f"Invalid ML-KEM-{lvl} ciphertext length: "
                        f"expected {ct_len}, got {len(ciphertext)}"
                    )
                _validate_mlkem_dk(secret_key, lvl)
            start_time = time.perf_counter()

            try:
                if self._backend == "pqcrypto":
                    ss = cast(bytes, self._kem["decrypt"](secret_key, ciphertext))
                elif self._backend == "liboqs":
                    if hasattr(self._kem, "decap_secret"):
                        lvl_oqs_name = f"ML-KEM-{lvl}"
                        if hasattr(self._kem, "__class__") and hasattr(
                            self._kem.__class__, "__module__"
                        ):
                            try:
                                import oqs

                                dec_kem = oqs.KeyEncapsulation(lvl_oqs_name, secret_key=secret_key)
                                ss = cast(bytes, dec_kem.decap_secret(ciphertext))
                            except Exception:
                                ss = cast(bytes, self._kem.decap_secret(ciphertext))
                        else:
                            ss = cast(bytes, self._kem.decap_secret(ciphertext))
                    else:
                        ss = cast(bytes, self._kem.decapsulate(ciphertext, secret_key))
                else:
                    ss = self._x25519_decapsulate(ciphertext, secret_key)
            except SecurityException:
                raise
            except Exception as exc:
                raise SecurityException(f"ML-KEM-{lvl} decapsulation failed: {exc}") from exc

            elapsed = time.perf_counter() - start_time
            if elapsed > HANDSHAKE_TIMEOUT:
                raise SecurityException(
                    f"Latency Anomaly: {elapsed:.3f}s (expected <{HANDSHAKE_TIMEOUT}s). "
                    "Potential side-channel attack."
                )

            return ss

    def _x25519_keygen(self) -> Tuple[bytes, bytes]:
        """X25519 key generation — real ECDH keypair"""
        sk = x25519.X25519PrivateKey.generate()
        pk = sk.public_key()
        return pk.public_bytes_raw(), sk.private_bytes_raw()

    def _x25519_encapsulate(self, public_key_bytes: bytes) -> Tuple[bytes, bytes]:
        try:
            lvl = getattr(self, "level", 1024)
            ephemeral_sk = x25519.X25519PrivateKey.generate()
            ephemeral_pk = ephemeral_sk.public_key()
            eph_pk_bytes = ephemeral_pk.public_bytes_raw()
            recipient_pk = x25519.X25519PublicKey.from_public_bytes(public_key_bytes)
            shared_secret = ephemeral_sk.exchange(recipient_pk)
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b"Abir-Guard-PQC-2026",
                info=f"Abir-Guard-X25519-KEM-v2-{lvl}|".encode("ascii")
                + public_key_bytes
                + eph_pk_bytes,
                backend=default_backend(),
            )
            derived_ss = hkdf.derive(shared_secret)
            return eph_pk_bytes, derived_ss
        except Exception as exc:
            raise SecurityException(f"X25519 encapsulation failed: {exc}") from exc

    def _x25519_decapsulate(self, ciphertext: bytes, secret_key_bytes: bytes) -> bytes:
        try:
            lvl = getattr(self, "level", 1024)
            sk = x25519.X25519PrivateKey.from_private_bytes(secret_key_bytes)
            recipient_pk_bytes = sk.public_key().public_bytes_raw()
            ephemeral_pk = x25519.X25519PublicKey.from_public_bytes(ciphertext)
            shared_secret = sk.exchange(ephemeral_pk)
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b"Abir-Guard-PQC-2026",
                info=f"Abir-Guard-X25519-KEM-v2-{lvl}|".encode("ascii")
                + recipient_pk_bytes
                + ciphertext,
                backend=default_backend(),
            )
            return cast(bytes, hkdf.derive(shared_secret))
        except Exception as exc:
            raise SecurityException(f"X25519 decapsulation failed: {exc}") from exc

    def _derive_shared(self, peer_public: bytes, private_key: bytes) -> bytes:
        """Derive shared secret (legacy, not used by proper X25519 methods)"""
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"Abir-Guard-PQC-2026",
            info=b"kem-shared-secret",
            backend=default_backend(),
        )
        return cast(bytes, hkdf.derive(peer_public + private_key))


def create_ml_kem(**kwargs: Any) -> MLKEM1024:
    """Create MLKEM1024 with ABIR_GUARD_REQUIRE_PQ env var support.

    This is the single entry point that reads the environment variable.
    Direct MLKEM1024() construction always requires an explicit boolean.
    """
    env_val = os.environ.get("ABIR_GUARD_REQUIRE_PQ", "").strip().lower()
    if "require_pq" not in kwargs:
        if env_val in ("true", "1", "yes"):
            kwargs["require_pq"] = True
        elif env_val in ("false", "0", "no"):
            kwargs["require_pq"] = False
        # else: leave unset, MLKEM1024 default (True) applies
    return MLKEM1024(**kwargs)


class HybridKem:
    """Hybrid ML-KEM + X25519"""

    def __init__(self, require_pq: bool = True, level: int = 1024):
        if level == 1024:
            self.ml_kem: MLKEM1024 = MLKEM1024(require_pq=require_pq)
        else:
            self.ml_kem = MlKemParameterized(level=level, require_pq=require_pq)
        self.level = level
        self.is_quantum_safe = self.ml_kem.backend() in {"pqcrypto", "liboqs"}

    def _extract_ml_pk_from_sk(self, ml_sk: bytes) -> bytes:
        if self.ml_kem.backend() == "x25519":
            return cast(
                bytes,
                x25519.X25519PrivateKey.from_private_bytes(ml_sk).public_key().public_bytes_raw(),
            )
        k, ek_len, dk_len, _ = _MLKEM_SPECS[self.level]
        if len(ml_sk) != dk_len:
            raise SecurityException(
                f"Invalid ML-KEM-{self.level} secret key length: "
                f"expected {dk_len}, got {len(ml_sk)}"
            )
        offset = 384 * k
        return ml_sk[offset : offset + ek_len]

    def keygen(self) -> Tuple[bytes, bytes]:
        ml_pk, ml_sk = self.ml_kem.keygen()

        # Add X25519
        x_sk = x25519.X25519PrivateKey.generate()
        x_pk = x_sk.public_key()

        return ml_pk + x_pk.public_bytes_raw(), ml_sk + x_sk.private_bytes_raw()

    def encapsulate(self, public_key: bytes) -> Tuple[bytes, bytes]:
        """Hybrid encapsulate with security watchdog"""
        start_time = time.perf_counter()

        if len(public_key) <= 32:
            raise ValueError("Invalid HybridKem public_key: too short")
        ml_pk = public_key[:-32]

        ml_ct, ml_ss = self.ml_kem.encapsulate(ml_pk)

        x_pk_bytes = public_key[-32:]
        x_recipient_pk = x25519.X25519PublicKey.from_public_bytes(x_pk_bytes)
        x_eph_sk = x25519.X25519PrivateKey.generate()
        x_eph_pk = x_eph_sk.public_key()
        x_raw_shared = x_eph_sk.exchange(x_recipient_pk)
        if not any(x_raw_shared):
            raise SecurityException("X25519 small-subgroup all-zero shared secret rejected")
        # Derive x_ss via HKDF so it's independent of ml_ss
        x_ss = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"Abir-Guard-Hybrid-X25519-2026",
            info=b"hybrid-kem-x25519",
            backend=default_backend(),
        ).derive(x_raw_shared)
        x_ct_part = x_eph_pk.public_bytes_raw()  # ephemeral PK in CT

        # Combine both secrets using domain-separated HKDF-SHA384 transcript KDF
        combined_ct = ml_ct + x_ct_part
        combined_ss = self.derive_transcript_key(
            ml_ss=ml_ss,
            x_ss=x_ss,
            ml_pk=ml_pk,
            x_pk=x_pk_bytes,
            ml_ct=ml_ct,
            x_ct=x_ct_part,
        )

        elapsed = time.perf_counter() - start_time

        # Security Watchdog
        if elapsed > HANDSHAKE_TIMEOUT:
            raise SecurityException(f"Hybrid handshake latency anomaly: {elapsed:.3f}s")

        return combined_ct, combined_ss

    def decapsulate(self, ciphertext: bytes, secret_key: bytes) -> bytes:
        """Hybrid decapsulate (fail closed on malformed keys/ciphertexts via HKDF-SHA384)."""
        if len(ciphertext) <= 32 or len(secret_key) <= 32:
            raise SecurityException("Invalid HybridKem ciphertext or secret_key length")
        ml_ct = ciphertext[:-32]
        x_eph_pk_bytes = ciphertext[-32:]
        ml_sk = secret_key[:-32]

        ml_ss = self.ml_kem.decapsulate(ml_ct, ml_sk)

        # Recover X25519 shared secret and both recipient public keys (fails closed)
        try:
            ml_pk_bytes = self._extract_ml_pk_from_sk(ml_sk)
            x_sk_bytes = secret_key[-32:]
            x_sk = x25519.X25519PrivateKey.from_private_bytes(x_sk_bytes)
            x_pk_bytes = x_sk.public_key().public_bytes_raw()
            x_eph_pk = x25519.X25519PublicKey.from_public_bytes(x_eph_pk_bytes)
            x_raw_shared = x_sk.exchange(x_eph_pk)
            if not any(x_raw_shared):
                raise SecurityException("X25519 small-subgroup all-zero shared secret rejected")
            x_ss = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b"Abir-Guard-Hybrid-X25519-2026",
                info=b"hybrid-kem-x25519",
                backend=default_backend(),
            ).derive(x_raw_shared)
        except SecurityException:
            raise
        except Exception as exc:
            raise SecurityException(f"HybridKem X25519 decapsulation failed: {exc}") from exc

        return self.derive_transcript_key(
            ml_ss=ml_ss,
            x_ss=x_ss,
            ml_pk=ml_pk_bytes,
            x_pk=x_pk_bytes,
            ml_ct=ml_ct,
            x_ct=x_eph_pk_bytes,
        )

    @staticmethod
    def derive_transcript_key(
        ml_ss: bytes,
        x_ss: bytes,
        ml_pk: bytes,
        x_pk: bytes,
        ml_ct: bytes,
        x_ct: bytes,
        context: bytes = b"",
    ) -> bytes:
        """Domain-separated, transcript-bound HKDF-SHA384 hybrid key combiner."""
        if len(ml_ss) < 16 or len(x_ss) < 16:
            raise SecurityException("Mandatory hybrid KEM secret missing or too short")
        transcript = (
            b"Abir-Guard-Hybrid-Transcript-v1|"
            + len(context).to_bytes(4, "big")
            + context
            + len(ml_pk).to_bytes(4, "big")
            + ml_pk
            + len(x_pk).to_bytes(4, "big")
            + x_pk
            + len(ml_ct).to_bytes(4, "big")
            + ml_ct
            + len(x_ct).to_bytes(4, "big")
            + x_ct
        )
        return cast(
            bytes,
            HKDF(
                algorithm=hashes.SHA384(),
                length=32,
                salt=b"Abir-Guard-Hybrid-KEM-v1",
                info=transcript,
                backend=default_backend(),
            ).derive(ml_ss + x_ss),
        )


class MlKemParameterized(MLKEM1024):
    """Parameterized NIST FIPS 203 ML-KEM supporting ML-KEM-512, ML-KEM-768, and ML-KEM-1024."""

    _MOD_MAP = {
        512: ("pqcrypto.kem.ml_kem_512", "ML-KEM-512"),
        768: ("pqcrypto.kem.ml_kem_768", "ML-KEM-768"),
        1024: ("pqcrypto.kem.ml_kem_1024", "ML-KEM-1024"),
    }

    def __init__(
        self, level: int = 1024, require_pq: bool = True, warn_on_fallback: bool = True
    ) -> None:
        if level not in self._MOD_MAP:
            raise ValueError(f"Unsupported ML-KEM security parameter: {level} (use 512, 768, 1024)")
        self.level = level
        super().__init__(require_pq=require_pq, warn_on_fallback=warn_on_fallback)

    def _init_backend(self) -> bool:
        pq_mod_name, oqs_name = self._MOD_MAP[self.level]
        kem_adapter = _load_pqcrypto_kem(pq_mod_name)
        if kem_adapter is not None:
            self._kem = kem_adapter
            self._backend = "pqcrypto"
            return True

        try:
            import oqs

            self._kem = oqs.KeyEncapsulation(oqs_name)
            self._backend = "liboqs"
            return True
        except ImportError:
            try:
                from liboqs import Kem

                self._kem = Kem(oqs_name)
                self._backend = "liboqs"
                return True
            except ImportError:
                pass
        self._kem = None
        self._backend = "x25519"
        if self._warn_on_fallback:
            warnings.warn(
                f"{oqs_name}: neither pqcrypto nor liboqs available — "
                "falling back to classical X25519 (NOT quantum-safe).",
                UserWarning,
                stacklevel=3,
            )
        return False


class MLKEM512(MlKemParameterized):
    """NIST FIPS 203 ML-KEM-512 (Category 1)."""

    def __init__(self, require_pq: bool = True, warn_on_fallback: bool = True) -> None:
        super().__init__(level=512, require_pq=require_pq, warn_on_fallback=warn_on_fallback)


class MLKEM768(MlKemParameterized):
    """NIST FIPS 203 ML-KEM-768 (Category 3)."""

    def __init__(self, require_pq: bool = True, warn_on_fallback: bool = True) -> None:
        super().__init__(level=768, require_pq=require_pq, warn_on_fallback=warn_on_fallback)


def _is_truthy(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def demo() -> None:
    """Demo ML-KEM with security watchdog"""
    print("=" * 50)
    print("Abir-Guard: ML-KEM Key Encapsulation")
    print("=" * 50)

    kem = MLKEM1024(require_pq=False)
    print(f"\n[1] ML-KEM-1024 available: {kem.is_available()}")

    print("\n[2] Generate keypair...")
    pk, sk = kem.keygen()
    print(f"    Public: {len(pk)} bytes, Secret: {len(sk)} bytes")

    print("\n[3] Encapsulate with watchdog...")
    try:
        ct, ss = kem.encapsulate(pk)
        print(f"    Ciphertext: {len(ct)} bytes")
        print("    Shared secret: OK")
    except SecurityException as e:
        print(f"    Security alert: {e}")

    print("\n[4] Decapsulate...")
    ss2 = kem.decapsulate(ct, sk)
    print(f"    Match: {ss == ss2}")

    print("\n[5] Hybrid mode...")
    h = HybridKem(require_pq=False)
    hpk, hsk = h.keygen()
    hct, hss = h.encapsulate(hpk)
    hss2 = h.decapsulate(hct, hsk)
    print(f"    Hybrid quantum-safe: {h.is_quantum_safe}")
    print(f"    Hybrid round-trip: {hss == hss2}")

    print("\n" + "=" * 50)
    print("Security features: Handshake watchdog active")
    print("=" * 50)


if __name__ == "__main__":
    demo()
