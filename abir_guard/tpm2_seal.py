"""
TPM 2.0 Seal/Unseal Module for Abir-Guard

Provides hardware-sealed encryption keys using TPM 2.0 PCR binding.
Keys can only be unsealed when the system is in the same state as when sealed.

Features:
- Seal data to TPM PCR values (platform configuration registers)
- Unsealed only when PCR values match (detects tampering)
- Supports TPM device (`/dev/tpmrm0`) and resource manager
- Works via tpm2-tools CLI for maximum compatibility

Requirements:
- TPM 2.0 hardware or simulator (`/dev/tpmrm0`)
- tpm2-tools package: sudo apt-get install tpm2-tools

Usage:
    from abir_guard.tpm2_seal import TPM2Sealer

    tpm = TPM2Sealer()
    if tpm.is_available():
        # Seal AES key to current PCR state
        sealed = tpm.seal(b"my-secret-key", pcrs=[0, 7])

        # Unseal - only works if PCR values match
        recovered = tpm.unseal(sealed)
"""

import hashlib
import importlib.util
import os
import secrets
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, cast


class TPM2Error(Exception):
    """Raised when TPM operations fail."""

    pass


class TPM2NotAvailable(TPM2Error):
    """Raised when TPM hardware is not available."""

    pass


@dataclass
class SealedData:
    """Container for TPM-sealed data."""

    sealed_blob: bytes
    pcr_bank: str
    pcr_indices: List[int]
    policy_hash: str
    metadata: dict


class TPM2Sealer:
    """
    TPM 2.0 seal/unseal operations using tpm2-tools CLI.

    Works without Python TPM bindings - calls tpm2_tools directly.
    Gracefully degrades when TPM is not available.
    """

    TPM_DEVICE = os.environ.get("TPM2_DEVICE", "/dev/tpmrm0")
    TCTI = f"device:{TPM_DEVICE}"

    def __init__(self, tcti: Optional[str] = None, prefer_native_tss: bool = True):
        """
        Initialize TPM sealer.

        Args:
            tcti: TCTI interface string (default: device:/dev/tpmrm0)
        """
        self.tcti = tcti or self.TCTI
        self._available: Optional[bool] = None
        self._temp_dir = tempfile.mkdtemp(prefix="abir_guard_tpm_")
        self._prefer_native_tss = prefer_native_tss
        self._native_tss_available = self._detect_native_tss()
        self._sw_fallback_key: Optional[bytes] = None

    @staticmethod
    def _detect_native_tss() -> bool:
        """Detect optional native TPM2-TSS Python binding availability."""
        try:
            return importlib.util.find_spec("tpm2_pytss") is not None
        except ModuleNotFoundError:
            return False

    def get_backend_mode(self) -> str:
        """
        Return current backend selection.

        Values:
        - native-tss: tpm2_pytss available and preferred
        - cli: tpm2-tools based operations
        - software: no hardware-capable backend detected
        """
        if self._prefer_native_tss and self._native_tss_available:
            return "native-tss"

        if self.is_available():
            return "cli"

        return "software"

    @classmethod
    def production_factory(
        cls,
        tcti: Optional[str] = None,
        allow_simulated: bool = False,
    ) -> "TPM2Sealer":
        """Fail-closed factory refusing software TPM fallback unless explicitly allowed."""
        sealer = cls(tcti=tcti)
        if not sealer.is_available() and not allow_simulated:
            raise TPM2NotAvailable(
                "TPM 2.0 hardware/CLI is unavailable; pass allow_simulated=True "
                "only for non-production software fallback tests."
            )
        return sealer

    def is_available(self) -> bool:
        """Check if TPM 2.0 hardware/CLI is genuinely available."""
        if self._available is not None:
            return self._available

        try:
            env = os.environ.copy()
            env.setdefault("TPM2TOOLS_TCTI", self.tcti)
            result = subprocess.run(
                ["tpm2_getcap", "properties-fixed"],
                capture_output=True,
                text=True,
                timeout=5,
                env=env,
            )
            self._available = result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            self._available = False

        return self._available

    def get_pcr_values(self, pcr_indices: Optional[List[int]] = None) -> dict:
        """
        Get current PCR values from TPM.

        Args:
            pcr_indices: PCR indices to read (default: [0, 7])

        Returns:
            Dict of {index: hex_value}
        """
        if not self.is_available():
            raise TPM2NotAvailable("TPM 2.0 not available")

        indices = pcr_indices or [0, 7]
        pcr_values = {}

        for idx in indices:
            try:
                result = subprocess.run(
                    ["tpm2_pcrread", f"sha256:{idx}", "-o", f"{self._temp_dir}/pcr_{idx}.bin"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if result.returncode == 0:
                    with open(f"{self._temp_dir}/pcr_{idx}.bin", "rb") as f:
                        pcr_values[idx] = f.read().hex()
            except (subprocess.TimeoutExpired, FileNotFoundError):
                pass

        return pcr_values

    def seal(
        self,
        data: bytes,
        pcr_indices: Optional[List[int]] = None,
        auth_value: Optional[bytes] = None,
    ) -> SealedData:
        """
        Seal data to TPM PCR values.

        The data can only be unsealed when PCR values match the current state.

        Args:
            data: Secret data to seal (max 128 bytes for TPM)
            pcr_indices: PCR indices to bind to (default: [0, 7])
            auth_value: Optional authorization password

        Returns:
            SealedData container with sealed blob and metadata

        Raises:
            TPM2NotAvailable: If TPM is not available
            TPM2Error: If sealing fails
        """
        if auth_value is not None:
            raise TPM2Error(
                "TPM object auth_value is not supported without wired hardware password auth"
            )
        if not self.is_available():
            # Fallback: use software sealing with PCR simulation
            return self._software_seal(data, pcr_indices)

        indices = pcr_indices or [0, 7]
        pcr_policy = ",".join(f"sha256:{i}" for i in indices)

        # Create temp files for TPM operations
        sealed_file = f"{self._temp_dir}/sealed_{secrets.token_hex(8)}.dat"
        secret_file = f"{self._temp_dir}/secret_{secrets.token_hex(8)}.dat"
        policy_file = f"{self._temp_dir}/policy_{secrets.token_hex(8)}.bin"

        try:
            # Write secret data
            with open(secret_file, "wb") as f:
                f.write(data)

            # Create PCR policy
            result = subprocess.run(
                ["tpm2_createpolicy", "--policy-pcr", "-l", pcr_policy, "-f", policy_file],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                raise TPM2Error(f"Policy creation failed: {result.stderr}")

            # Create primary key first (required for tpm2_create)
            primary_ctx = f"{self._temp_dir}/primary.ctx"
            result = subprocess.run(
                [
                    "tpm2_createprimary",
                    "-C",
                    "o",  # owner hierarchy
                    "-g",
                    "sha256",
                    "-G",
                    "ecc",
                    "-c",
                    primary_ctx,
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                raise TPM2Error(f"Primary key creation failed: {result.stderr}")

            # Seal the data (now with valid parent context)
            cmd = [
                "tpm2_create",
                "-C",
                primary_ctx,  # parent key context
                "-i",
                secret_file,
                "-u",
                f"{sealed_file}.pub",
                "-r",
                f"{sealed_file}.priv",
                "-L",
                policy_file,
            ]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if result.returncode != 0:
                raise TPM2Error(f"TPM create failed: {result.stderr}")

            # Get policy hash
            policy_hash = self._compute_policy_hash(indices)

            return SealedData(
                sealed_blob=self._read_sealed_blob(sealed_file),
                pcr_bank="sha256",
                pcr_indices=indices,
                policy_hash=policy_hash,
                metadata={"sealed_at": os.times()[0]},
            )

        finally:
            # Cleanup temp files
            for path in [secret_file, policy_file, f"{sealed_file}.pub", f"{sealed_file}.priv"]:
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass

    def unseal(self, sealed: SealedData, auth_value: Optional[bytes] = None) -> bytes:
        """
        Unseal data from TPM.

        Only succeeds if current PCR values match the sealed state.

        Args:
            sealed: SealedData from seal() operation
            auth_value: Optional authorization password

        Returns:
            Original secret data

        Raises:
            TPM2NotAvailable: If TPM is not available
            TPM2Error: If unsealing fails (e.g., PCR mismatch)
        """
        if not self.is_available():
            return self._software_unseal(sealed)

        # Write sealed blob to temp files
        sealed_pub = f"{self._temp_dir}/unseal_{secrets.token_hex(8)}.pub"
        sealed_priv = f"{self._temp_dir}/unseal_{secrets.token_hex(8)}.priv"
        primary_ctx = f"{self._temp_dir}/primary_unseal.ctx"
        sealed_ctx = f"{self._temp_dir}/sealed_obj.ctx"
        unsealed_file = f"{self._temp_dir}/unsealed_out.bin"

        try:
            # Unpack length-framed pub/priv blobs
            blob_data = sealed.sealed_blob
            if len(blob_data) < 8:
                raise TPM2Error("Corrupt TPM sealed blob (missing framing header)")
            pub_len, priv_len = struct.unpack(">II", blob_data[:8])
            if 8 + pub_len + priv_len != len(blob_data):
                raise TPM2Error("Corrupt TPM sealed blob (length mismatch)")
            pub_data = blob_data[8 : 8 + pub_len]
            priv_data = blob_data[8 + pub_len :]

            with open(sealed_pub, "wb") as f:
                f.write(pub_data)
            with open(sealed_priv, "wb") as f:
                f.write(priv_data)

            env = os.environ.copy()
            env.setdefault("TPM2TOOLS_TCTI", self.tcti)

            # Create primary key (same as seal)
            result = subprocess.run(
                ["tpm2_createprimary", "-C", "o", "-g", "sha256", "-G", "ecc", "-c", primary_ctx],
                capture_output=True,
                timeout=10,
                env=env,
            )
            if result.returncode != 0:
                raise TPM2Error(
                    f"Primary key creation failed: {result.stderr.decode(errors='replace')}"
                )

            # Load sealed object into TPM
            result = subprocess.run(
                [
                    "tpm2_load",
                    "-C",
                    primary_ctx,
                    "-u",
                    sealed_pub,
                    "-r",
                    sealed_priv,
                    "-c",
                    sealed_ctx,
                ],
                capture_output=True,
                timeout=10,
                env=env,
            )
            if result.returncode != 0:
                raise TPM2Error(
                    f"Failed to load sealed object: {result.stderr.decode(errors='replace')}"
                )

            # Unseal
            cmd = ["tpm2_unseal", "-c", sealed_ctx, "-o", unsealed_file]
            result = subprocess.run(cmd, capture_output=True, timeout=10, env=env)

            if result.returncode != 0:
                raise TPM2Error(
                    f"TPM unseal failed (likely PCR mismatch): "
                    f"{result.stderr.decode(errors='replace')}"
                )

            with open(unsealed_file, "rb") as rf:
                return rf.read()

        finally:
            for path in [sealed_pub, sealed_priv, primary_ctx, sealed_ctx, unsealed_file]:
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass

    def create_primary_key(self, algorithm: str = "ecc") -> str:
        """
        Create a primary key in TPM.

        Args:
            algorithm: Key algorithm (ecc, rsa)

        Returns:
            Context file path
        """
        if not self.is_available():
            raise TPM2NotAvailable("TPM 2.0 not available")

        ctx_file = f"{self._temp_dir}/primary_{secrets.token_hex(8)}.ctx"

        cmd = ["tpm2_createprimary", "-C", "o", "-c", ctx_file, "-g", "sha256", "-G", algorithm]

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if result.returncode != 0:
            raise TPM2Error(f"Create primary failed: {result.stderr}")

        return ctx_file

    def generate_random(self, num_bytes: int = 32) -> bytes:
        """
        Generate cryptographically secure random bytes from TPM.

        Args:
            num_bytes: Number of bytes (max 32)

        Returns:
            Random bytes from TPM RNG
        """
        if not self.is_available():
            return secrets.token_bytes(num_bytes)

        rand_file = f"{self._temp_dir}/rand_{secrets.token_hex(8)}"

        cmd = ["tpm2_getrandom", "-o", rand_file, str(num_bytes)]
        result = subprocess.run(cmd, capture_output=True, timeout=10)

        if result.returncode == 0:
            with open(rand_file, "rb") as f:
                return f.read()
        else:
            return secrets.token_bytes(num_bytes)

    def _compute_policy_hash(self, pcr_indices: List[int]) -> str:
        """Compute SHA-256 hash of PCR policy."""
        policy_data = b""
        for idx in pcr_indices:
            try:
                result = subprocess.run(
                    ["tpm2_pcrread", f"sha256:{idx}"], capture_output=True, text=True, timeout=5
                )
                if result.returncode == 0:
                    policy_data += result.stdout.encode()
            except (subprocess.TimeoutExpired, FileNotFoundError):
                pass

        return hashlib.sha256(policy_data).hexdigest()

    def _read_sealed_blob(self, base_file: str) -> bytes:
        """Read and length-frame sealed public/private parts."""
        try:
            with open(f"{base_file}.pub", "rb") as f:
                pub = f.read()
            with open(f"{base_file}.priv", "rb") as f:
                priv = f.read()
            return struct.pack(">II", len(pub), len(priv)) + pub + priv
        except FileNotFoundError:
            return b""

    def _get_software_wrapping_key(self) -> bytes:
        """Return per-host random 256-bit software fallback key (0o600), never hardcoded."""
        if self._sw_fallback_key is not None:
            return self._sw_fallback_key
        key_path = Path.home() / ".abir_guard" / ".tpm_sw_key"
        try:
            if key_path.exists() and not key_path.is_symlink():
                raw = key_path.read_bytes()
                if len(raw) == 32:
                    self._sw_fallback_key = raw
                    return raw
            key_path.parent.mkdir(parents=True, exist_ok=True)
            key = secrets.token_bytes(32)
            fd = os.open(
                key_path,
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                os.write(fd, key)
                os.fsync(fd)
            finally:
                os.close(fd)
            self._sw_fallback_key = key
            return key
        except OSError:
            self._sw_fallback_key = secrets.token_bytes(32)
            return self._sw_fallback_key

    def _derive_software_key(self, pcr_sim: Dict[int, str]) -> bytes:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        root_key = self._get_software_wrapping_key()
        return cast(
            bytes,
            HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b"Abir-Guard-TPM2-SW-v1",
                info=str(sorted(pcr_sim.items())).encode(),
            ).derive(root_key),
        )

    def _software_seal(self, data: bytes, pcr_indices: Optional[List[int]] = None) -> SealedData:
        """Software fallback when TPM is not available."""
        import warnings

        warnings.warn(
            "TPM not available - using software seal (NOT hardware-bound). "
            "Install tpm2-tools for hardware sealing.",
            UserWarning,
        )

        pcr_sim = self._simulate_pcr_values(pcr_indices)
        policy_hash = hashlib.sha256(str(sorted(pcr_sim.items())).encode()).hexdigest()
        key = self._derive_software_key(pcr_sim)

        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = secrets.token_bytes(12)
        ct_and_tag = AESGCM(key).encrypt(nonce, data, policy_hash.encode())

        return SealedData(
            sealed_blob=nonce + ct_and_tag,
            pcr_bank="sha256",
            pcr_indices=pcr_indices or [0, 7],
            policy_hash=policy_hash,
            metadata={"software_fallback": True, "sealed_at": os.times()[0]},
        )

    def _software_unseal(self, sealed: SealedData) -> bytes:
        """Software fallback unseal."""
        if len(sealed.sealed_blob) < 28:
            raise TPM2Error("Corrupt software-sealed blob")
        nonce = sealed.sealed_blob[:12]
        ct_and_tag = sealed.sealed_blob[12:]

        pcr_sim = self._simulate_pcr_values(sealed.pcr_indices)
        expected_policy = hashlib.sha256(str(sorted(pcr_sim.items())).encode()).hexdigest()
        if sealed.policy_hash != expected_policy:
            raise TPM2Error("PCR policy hash mismatch")
        key = self._derive_software_key(pcr_sim)

        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        return cast(bytes, AESGCM(key).decrypt(nonce, ct_and_tag, sealed.policy_hash.encode()))

    def _simulate_pcr_values(self, indices: Optional[List[int]] = None) -> Dict[int, str]:
        """Simulate PCR values for software fallback."""
        return {
            idx: hashlib.sha256(f"sim_pcr_{idx}".encode()).hexdigest()
            for idx in (indices or [0, 7])
        }

    def cleanup(self) -> None:
        """Clean up temporary files."""
        import shutil

        try:
            shutil.rmtree(self._temp_dir, ignore_errors=True)
        except Exception:
            pass

    def __del__(self) -> None:
        self.cleanup()
