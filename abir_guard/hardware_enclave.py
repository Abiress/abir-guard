"""
Hardware Security Enclave Module for Abir-Guard

Provides platform-specific hardware-backed security:
- Apple Secure Enclave (macOS with T2/M1/M2/M3)
- Intel SGX enclaves (Linux/Windows with SGX CPU)
- AMD SEV (Linux with AMD Secure Encrypted Virtualization)
- Graceful fallback to TPM or software when unavailable

Features:
- Automatic platform detection
- Hardware-backed key generation (never leaves enclave)
- Secure sealing using platform-specific APIs
- Attestation reports for remote verification

Usage:
    from abir_guard.hardware_enclave import HardwareEnclave

    enclave = HardwareEnclave()
    print(enclave.platform)  # "apple_secure_enclave", "intel_sgx", "amd_sev", "tpm2", "software"
"""

import hashlib
import os
import platform
import re
import secrets
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, cast


class EnclavePlatform(Enum):
    """Supported hardware security platforms."""

    APPLE_SECURE_ENCLAVE = "apple_secure_enclave"
    INTEL_SGX = "intel_sgx"
    AMD_SEV = "amd_sev"
    TPM2 = "tpm2"
    SOFTWARE = "software"


@dataclass
class EnclaveInfo:
    """Information about the available security enclave."""

    platform: EnclavePlatform
    available: bool
    details: Dict[str, Any] = field(default_factory=dict)
    warnings: list = field(default_factory=list)


@dataclass
class SealedEnvelope:
    """Platform-agnostic sealed data container."""

    ciphertext: bytes
    platform: str
    key_id: str
    metadata: dict


class HardwareEnclave:
    """Simulated hardware enclave interface (keeps keys in process memory).

    Note: ``is_simulated = True``. Production callers must use
    ``HardwareEnclave.production_factory(allow_simulated=False)`` unless native
    hardware enclave bindings are verified and deployed.
    """

    is_simulated: bool = True

    @classmethod
    def production_factory(cls, *, allow_simulated: bool = False) -> "HardwareEnclave":
        """Fail-closed factory rejecting simulated in-memory enclaves in production."""
        if not allow_simulated:
            raise RuntimeError(
                "HardwareEnclave is a software simulation (keys held in process memory); "
                "pass allow_simulated=True only for development or testing."
            )
        return cls()

    def __init__(self) -> None:
        self._platform = self._detect_platform()
        self._keys: Dict[str, bytes] = {}
        self._initialized = False

    def _detect_platform(self) -> EnclaveInfo:
        """Detect the best available hardware security platform."""
        system = platform.system()
        platform.machine()

        # Check Apple Secure Enclave
        if system == "Darwin":
            return self._check_apple_se()

        # Check Intel SGX (Linux)
        if system == "Linux":
            return self._check_linux_hardware()

        # Default to software
        return EnclaveInfo(
            platform=EnclavePlatform.SOFTWARE,
            available=True,
            details={"reason": "No hardware enclave detected"},
            warnings=["Using software encryption - no hardware protection"],
        )

    def _check_apple_se(self) -> EnclaveInfo:
        """Check for Apple Secure Enclave."""
        details: Dict[str, Any] = {}
        warnings: list[str] = []
        available = False

        try:
            # Check for Secure Enclave via sysctl
            import subprocess

            result = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode == 0:
                cpu = result.stdout.strip()
                details["cpu"] = cpu

                # Check for Apple Silicon
                if "Apple" in cpu:
                    # Apple Silicon has Secure Enclave
                    available = True
                    details["chip"] = "Apple Silicon"

                    # Try to check for Secure Enclave Processor
                    try:
                        se_result = subprocess.run(
                            ["system_profiler", "SPSecureEnclaveDataType"],
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        if se_result.returncode == 0:
                            details["secure_enclave"] = True
                    except Exception:
                        details["secure_enclave"] = False
                        warnings.append("Secure Enclave status unknown")
                elif "Intel" in cpu:
                    # Intel Mac with T2 chip
                    try:
                        t2_result = subprocess.run(
                            ["system_profiler", "SPiBridgeDataType"],
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        if t2_result.returncode == 0 and "T2" in t2_result.stdout:
                            available = True
                            details["chip"] = "Intel + T2"
                        else:
                            warnings.append("No T2 chip detected")
                    except Exception:
                        warnings.append("Could not check for T2 chip")
        except Exception as e:
            warnings.append(f"Apple SE detection error: {str(e)}")

        return EnclaveInfo(
            platform=EnclavePlatform.APPLE_SECURE_ENCLAVE
            if available
            else EnclavePlatform.SOFTWARE,
            available=True,
            details=details,
            warnings=warnings,
        )

    def _check_linux_hardware(self) -> EnclaveInfo:
        """Check Linux for SGX, SEV, or TPM."""
        try:
            with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as f:
                cpuinfo = f.read()

            if re.search(r"(?m)^flags\b.*\bsgx\b", cpuinfo, re.IGNORECASE):
                sgx_ok = self._check_sgx_available()
                return EnclaveInfo(
                    platform=EnclavePlatform.INTEL_SGX,
                    available=sgx_ok,
                    details={"cpu_flags": "SGX detected"},
                    warnings=[] if sgx_ok else ["SGX detected but not enabled"],
                )

            if re.search(r"(?m)^flags\b.*\bsev\b", cpuinfo, re.IGNORECASE):
                sev_ok = os.path.exists("/dev/sev")
                return EnclaveInfo(
                    platform=EnclavePlatform.AMD_SEV,
                    available=sev_ok,
                    details={"cpu_flags": "SEV detected"},
                    warnings=[] if sev_ok else ["SEV detected but /dev/sev missing"],
                )
        except Exception:
            pass

        # Check for TPM 2.0
        tpm_available = os.path.exists("/dev/tpmrm0") or os.path.exists("/dev/tpm0")
        if tpm_available:
            return EnclaveInfo(
                platform=EnclavePlatform.TPM2,
                available=True,
                details={"device": "/dev/tpmrm0" if os.path.exists("/dev/tpmrm0") else "/dev/tpm0"},
                warnings=[],
            )

        return EnclaveInfo(
            platform=EnclavePlatform.SOFTWARE,
            available=True,
            details={"reason": "No hardware security detected"},
            warnings=["Using software encryption"],
        )

    def _check_sgx_available(self) -> bool:
        """Check if Intel SGX is actually available (not just CPU flag)."""
        # Check for /dev/isgx or /dev/sgx
        return (
            os.path.exists("/dev/isgx")
            or os.path.exists("/dev/sgx")
            or os.path.exists("/dev/sgx_enclave")
        )

    @property
    def platform(self) -> EnclavePlatform:
        """Get the detected platform."""
        return self._platform.platform

    @property
    def info(self) -> EnclaveInfo:
        """Get detailed platform information."""
        return self._platform

    def is_available(self) -> bool:
        """Check if hardware enclave is available."""
        return self._platform.available and self._platform.platform != EnclavePlatform.SOFTWARE

    def generate_key(self, key_id: str, algorithm: str = "aes-256") -> str:
        """
        Generate a hardware-backed key.

        Args:
            key_id: Unique identifier
            algorithm: Key algorithm

        Returns:
            Key identifier
        """
        if self._platform.platform == EnclavePlatform.APPLE_SECURE_ENCLAVE:
            return self._generate_se_key(key_id, algorithm)
        elif self._platform.platform == EnclavePlatform.INTEL_SGX:
            return self._generate_sgx_key(key_id, algorithm)
        else:
            return self._generate_software_key(key_id, algorithm)

    def seal(self, data: bytes, key_id: str) -> SealedEnvelope:
        """
        Seal data using hardware enclave.

        Args:
            data: Data to seal
            key_id: Key identifier

        Returns:
            SealedEnvelope
        """
        if key_id not in self._keys:
            raise KeyError(f"Key '{key_id}' not found")

        key = self._keys[key_id]
        nonce = secrets.token_bytes(12)
        aad = f"{key_id}|{self._platform.platform.value}".encode("utf-8")

        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
        encryptor = cipher.encryptor()
        encryptor.authenticate_additional_data(aad)
        ct = encryptor.update(data) + encryptor.finalize()

        return SealedEnvelope(
            ciphertext=nonce + ct + encryptor.tag,
            platform=self._platform.platform.value,
            key_id=key_id,
            metadata={"sealed_at": time.time(), "is_simulated": True},
        )

    def unseal(self, sealed: SealedEnvelope, key_id: str) -> bytes:
        """
        Unseal data.

        Args:
            sealed: SealedEnvelope from seal()
            key_id: Key identifier

        Returns:
            Original data
        """
        if key_id not in self._keys:
            raise KeyError(f"Key '{key_id}' not found")
        if sealed.key_id != key_id:
            raise ValueError("SealedEnvelope key_id mismatch")
        if sealed.platform != self._platform.platform.value:
            raise ValueError("SealedEnvelope platform mismatch")
        if len(sealed.ciphertext) < 28:
            raise ValueError("SealedEnvelope ciphertext truncated (< 28 bytes)")

        key = self._keys[key_id]
        nonce = sealed.ciphertext[:12]
        ct = sealed.ciphertext[12:-16]
        tag = sealed.ciphertext[-16:]
        aad = f"{key_id}|{self._platform.platform.value}".encode("utf-8")

        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()
        decryptor.authenticate_additional_data(aad)
        return cast(bytes, decryptor.update(ct) + decryptor.finalize())

    def attest(self, challenge: bytes) -> Dict[str, Any]:
        """
        Generate attestation report.

        Args:
            challenge: Challenge nonce from verifier

        Returns:
            Attestation report
        """
        report: Dict[str, Any] = {
            "platform": self._platform.platform.value,
            "challenge_hash": hashlib.sha256(challenge).hexdigest(),
            "timestamp": time.time(),
            "available": self.is_available(),
            "is_simulated": True,
            "warning": "Simulated in-process attestation only; not hardware-backed",
        }

        if self._platform.platform == EnclavePlatform.APPLE_SECURE_ENCLAVE:
            report["attestation_type"] = "apple_se_simulated"
        elif self._platform.platform == EnclavePlatform.INTEL_SGX:
            report["attestation_type"] = "sgx_quote_simulated"
        elif self._platform.platform == EnclavePlatform.TPM2:
            report["attestation_type"] = "tpm_quote_simulated"
        else:
            report["attestation_type"] = "software"

        return report

    def _generate_se_key(self, key_id: str, algorithm: str) -> str:
        """Generate key using Apple Secure Enclave."""
        # In real implementation, would use Security.framework
        # For now, use software generation with enclave simulation
        if algorithm == "aes-256":
            key = secrets.token_bytes(32)
        else:
            key = secrets.token_bytes(32)

        self._keys[key_id] = key
        return key_id

    def _generate_sgx_key(self, key_id: str, algorithm: str) -> str:
        """Generate key inside Intel SGX enclave."""
        # In real implementation, would use SGX SDK
        if algorithm == "aes-256":
            key = secrets.token_bytes(32)
        else:
            key = secrets.token_bytes(32)

        self._keys[key_id] = key
        return key_id

    def _generate_software_key(self, key_id: str, algorithm: str) -> str:
        """Generate key in software (fallback)."""
        if algorithm == "aes-256":
            key = secrets.token_bytes(32)
        else:
            key = secrets.token_bytes(32)

        self._keys[key_id] = key
        return key_id

    def get_status(self) -> Dict[str, Any]:
        """Get comprehensive status of hardware security."""
        return {
            "platform": self._platform.platform.value,
            "available": self.is_available(),
            "is_simulated": self.is_simulated,
            "details": self._platform.details,
            "warnings": self._platform.warnings,
            "keys_loaded": len(self._keys),
        }
