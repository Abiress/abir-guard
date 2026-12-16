"""Phase 6 native enclave integrations for Apple Secure Enclave and Intel SGX."""

from __future__ import annotations

import os
import platform
import subprocess
from dataclasses import dataclass
from typing import Dict


class NativeEnclaveError(Exception):
    """Raised for native enclave integration failures."""


@dataclass
class EnclaveReport:
    platform: str
    available: bool
    attestation_type: str
    details: Dict[str, str]


class AppleSecureEnclaveNative:
    """Simulated macOS Secure Enclave capability check & report surface."""

    is_simulated: bool = True

    @classmethod
    def production_factory(cls, *, allow_simulated: bool = False) -> "AppleSecureEnclaveNative":
        if not allow_simulated:
            raise NativeEnclaveError(
                "AppleSecureEnclaveNative provides simulated attestation metadata only; "
                "pass allow_simulated=True only for non-production tests."
            )
        return cls()

    def is_available(self) -> bool:
        if platform.system() != "Darwin":
            return False
        try:
            out = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"], text=True, timeout=5
            )
            return "Apple" in out
        except Exception:
            return False

    def attest(self, nonce: bytes) -> EnclaveReport:
        if not isinstance(nonce, bytes) or not nonce:
            raise ValueError("nonce must be non-empty bytes")
        available = self.is_available()
        return EnclaveReport(
            platform="apple_secure_enclave",
            available=available,
            attestation_type="apple-se-simulated",
            details={
                "nonce_len": str(len(nonce)),
                "os": platform.platform(),
                "native": "true" if available else "false",
                "is_simulated": "true",
            },
        )


class IntelSgxNative:
    """Simulated SGX device-node check & report surface."""

    is_simulated: bool = True

    @classmethod
    def production_factory(cls, *, allow_simulated: bool = False) -> "IntelSgxNative":
        if not allow_simulated:
            raise NativeEnclaveError(
                "IntelSgxNative provides simulated attestation metadata only; "
                "pass allow_simulated=True only for non-production tests."
            )
        return cls()

    def is_available(self) -> bool:
        return (
            os.path.exists("/dev/sgx_enclave")
            or os.path.exists("/dev/isgx")
            or os.path.exists("/dev/sgx")
        )

    def attest(self, nonce: bytes) -> EnclaveReport:
        if not isinstance(nonce, bytes) or not nonce:
            raise ValueError("nonce must be non-empty bytes")
        available = self.is_available()
        quote_path = "/dev/attestation/quote"
        quote_ok = os.path.exists(quote_path)
        return EnclaveReport(
            platform="intel_sgx",
            available=available,
            attestation_type="sgx_quote_simulated",
            details={
                "nonce_len": str(len(nonce)),
                "quote_device": quote_path if quote_ok else "unavailable",
                "native": "true" if (available and quote_ok) else "false",
                "is_simulated": "true",
            },
        )
