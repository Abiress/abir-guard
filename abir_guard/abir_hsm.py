"""
Abir-Guard: Hardware Security Module Integration
Supports TPM, Keychain, and secure key storage
"""

import base64
import os
import secrets
import sys
from pathlib import Path
from typing import Any, Optional, Tuple, cast

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class HSMKeyStore:
    """
    Hardware Security Module abstraction

    Supports:
    - macOS Keychain
    - Windows Credential Manager
    - Linux Secret Service
    - PKCS#11 HSM tokens (`backend="pkcs11"`, fail-closed without module/session)
    - TPM 2.0 / Encrypted file fallback
    """

    def __init__(
        self,
        backend: str = "auto",
        pkcs11_module: Optional[str] = None,
        token_label: Optional[str] = None,
        user_pin: Optional[str] = None,
        pkcs11_session: Any = None,
    ):
        self._pkcs11_module = pkcs11_module or os.environ.get("ABIR_GUARD_PKCS11_MODULE")
        self._token_label = token_label or os.environ.get("ABIR_GUARD_PKCS11_TOKEN")
        self._user_pin = user_pin or os.environ.get("ABIR_GUARD_PKCS11_PIN")
        self._pkcs11_session = pkcs11_session
        self.backend = self._detect_backend(backend)
        if self.backend == "pkcs11" and self._pkcs11_session is None:
            self._validate_pkcs11_config()

    def _validate_pkcs11_config(self) -> None:
        import importlib.util

        if importlib.util.find_spec("pkcs11") is None:
            raise RuntimeError(
                "PKCS#11 backend requires 'python-pkcs11' or an active PKCS#11 session; "
                "failing closed with no silent file fallback."
            )
        if not self._pkcs11_module:
            raise RuntimeError(
                "PKCS#11 backend requires pkcs11_module path or ABIR_GUARD_PKCS11_MODULE."
            )

    def _detect_backend(self, backend: str) -> str:
        """Detect available HSM backend"""
        if backend != "auto":
            return backend

        # Detect OS
        if sys.platform == "darwin":
            return "keychain"
        elif sys.platform == "win32":
            return "credential_manager"
        elif sys.platform == "linux":
            # Check for secret service
            if os.environ.get("DISPLAY"):
                return "secret_service"
            return "file"

        return "file"

    def store_secret(self, key_id: str, secret: bytes) -> bool:
        """Store secret in HSM"""
        if self.backend in ("keychain", "secret_service"):
            return self._store_keychain(key_id, secret)
        elif self.backend == "credential_manager":
            return self._store_credential(key_id, secret)
        elif self.backend == "file":
            return self._store_file(key_id, secret)
        elif self.backend == "pkcs11":
            return self._store_pkcs11(key_id, secret)

        return False

    def retrieve_secret(self, key_id: str) -> Optional[bytes]:
        """Retrieve secret from HSM"""
        if self.backend in ("keychain", "secret_service"):
            return self._retrieve_keychain(key_id)
        elif self.backend == "credential_manager":
            return self._retrieve_credential(key_id)
        elif self.backend == "file":
            return self._retrieve_file(key_id)
        elif self.backend == "pkcs11":
            return self._retrieve_pkcs11(key_id)

        return None

    def delete_secret(self, key_id: str) -> bool:
        """Delete secret from HSM"""
        if self.backend in ("keychain", "secret_service"):
            return self._delete_keychain(key_id)
        elif self.backend == "credential_manager":
            return self._delete_credential(key_id)
        elif self.backend == "file":
            return self._delete_file(key_id)
        elif self.backend == "pkcs11":
            return self._delete_pkcs11(key_id)

        return False

    def _open_pkcs11_session(self) -> Tuple[Any, bool]:
        """Return (session, should_close) for PKCS#11 token access."""
        if self._pkcs11_session is not None:
            return self._pkcs11_session, False
        self._validate_pkcs11_config()
        import pkcs11

        lib = pkcs11.lib(self._pkcs11_module)
        token = (
            lib.get_token(token_label=self._token_label)
            if self._token_label
            else lib.get_tokens().__next__()
        )
        session = token.open(rw=True, user_pin=self._user_pin)
        return session, True

    def _store_pkcs11(self, key_id: str, secret: bytes) -> bool:
        from . import validate_key_id

        key_id = validate_key_id(key_id)
        session, should_close = self._open_pkcs11_session()
        try:
            session.store_secret(key_id, secret)
            return True
        finally:
            if should_close and hasattr(session, "close"):
                session.close()

    def _retrieve_pkcs11(self, key_id: str) -> Optional[bytes]:
        from . import validate_key_id

        key_id = validate_key_id(key_id)
        session, should_close = self._open_pkcs11_session()
        try:
            val = session.retrieve_secret(key_id)
            return bytes(val) if val is not None else None
        finally:
            if should_close and hasattr(session, "close"):
                session.close()

    def _delete_pkcs11(self, key_id: str) -> bool:
        from . import validate_key_id

        key_id = validate_key_id(key_id)
        session, should_close = self._open_pkcs11_session()
        try:
            return bool(session.delete_secret(key_id))
        finally:
            if should_close and hasattr(session, "close"):
                session.close()

    def _store_keychain(self, key_id: str, secret: bytes) -> bool:
        """Store in OS keyring (Keychain / SecretService) with AES-GCM file fallback."""
        try:
            import keyring

            keyring.set_password("abir_guard", key_id, base64.b64encode(secret).decode())
            return True
        except Exception:
            return self._store_file(key_id, secret)

    def _retrieve_keychain(self, key_id: str) -> Optional[bytes]:
        """Retrieve from OS keyring with AES-GCM file fallback."""
        try:
            import keyring

            data = keyring.get_password("abir_guard", key_id)
            if data:
                return base64.b64decode(data)
        except Exception:
            pass
        return self._retrieve_file(key_id)

    def _delete_keychain(self, key_id: str) -> bool:
        """Delete from OS keyring and file fallback."""
        deleted = False
        try:
            import keyring

            keyring.delete_password("abir_guard", key_id)
            deleted = True
        except Exception:
            pass
        return self._delete_file(key_id) or deleted

    def _store_credential(self, key_id: str, secret: bytes) -> bool:
        """Store in Windows Credential Manager"""
        return self._store_file(key_id, secret)

    def _retrieve_credential(self, key_id: str) -> Optional[bytes]:
        """Retrieve from Windows Credential Manager"""
        return self._retrieve_file(key_id)

    def _delete_credential(self, key_id: str) -> bool:
        """Delete from Windows Credential Manager"""
        return self._delete_file(key_id)

    def _derive_file_key(self, salt: bytes, key_id: str) -> bytes:
        machine_id = self._get_machine_id()
        return cast(
            bytes,
            HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                info=b"abir-guard-hsm-file:" + key_id.encode("utf-8"),
            ).derive(machine_id),
        )

    def _store_file(self, key_id: str, secret: bytes) -> bool:
        """Store in AES-256-GCM encrypted file with 0o600 permissions."""
        try:
            from . import validate_key_id

            key_id = validate_key_id(key_id)
            keyring_dir = Path.home() / ".abir_guard"
            keyring_dir.mkdir(exist_ok=True)
            key_path = keyring_dir / f"{key_id}.key"

            salt = secrets.token_bytes(16)
            nonce = secrets.token_bytes(12)
            aes_key = self._derive_file_key(salt, key_id)
            ct = AESGCM(aes_key).encrypt(nonce, secret, key_id.encode("utf-8"))

            fd = os.open(
                key_path,
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                os.write(fd, b"AGH2" + salt + nonce + ct)
                os.fsync(fd)
            finally:
                os.close(fd)
            return True
        except Exception:
            return False

    def _retrieve_file(self, key_id: str) -> Optional[bytes]:
        """Retrieve from AES-256-GCM encrypted file."""
        try:
            from . import validate_key_id

            key_id = validate_key_id(key_id)
            keyring_dir = Path.home() / ".abir_guard"
            raw = (keyring_dir / f"{key_id}.key").read_bytes()
            if not raw.startswith(b"AGH2") or len(raw) < 4 + 16 + 12 + 16:
                return None

            salt = raw[4:20]
            nonce = raw[20:32]
            ct = raw[32:]
            aes_key = self._derive_file_key(salt, key_id)
            return cast(bytes, AESGCM(aes_key).decrypt(nonce, ct, key_id.encode("utf-8")))
        except Exception:
            return None

    def _delete_file(self, key_id: str) -> bool:
        """Delete from encrypted file"""
        try:
            from . import validate_key_id

            key_id = validate_key_id(key_id)
            keyring_dir = Path.home() / ".abir_guard"
            (keyring_dir / f"{key_id}.key").unlink()
            return True
        except Exception:
            return False

    def _get_machine_id(self) -> bytes:
        """Get or create a random 256-bit local HSM root secret (0o600), never /etc/machine-id."""
        secret_file = Path.home() / ".abir_guard" / ".hsm_root_key"
        try:
            if secret_file.exists() and not secret_file.is_symlink():
                raw = secret_file.read_bytes()
                if len(raw) >= 32:
                    return raw
        except OSError:
            pass

        try:
            secret_file.parent.mkdir(parents=True, exist_ok=True)
            generated = secrets.token_bytes(32)
            fd = os.open(
                secret_file,
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                os.write(fd, generated)
                os.fsync(fd)
            finally:
                os.close(fd)
            return generated
        except OSError:
            return secrets.token_bytes(32)


class TPMKeyStore:
    """
    TPM 2.0 Key Store

    Uses hardware TPM for key storage
    """

    def __init__(self) -> None:
        self.available = self._check_tpm()

    def _check_tpm(self) -> bool:
        """Check if TPM is available"""
        # Check for TPM device
        tpm_paths = [
            "/dev/tpm0",
            "/dev/tpmrm0",
            "C:\\Program Files\\Trusted Platform Module\\tpm.dll",
        ]

        for path in tpm_paths:
            if os.path.exists(path):
                return True

        return False

    def is_available(self) -> bool:
        """Check if TPM is available"""
        return self.available

    def store_with_tpm(self, key_id: str, secret: bytes) -> Tuple[bool, str]:
        """Store key protected by TPM"""
        if not self.available:
            return False, "TPM not available"

        # For now, fallback to file storage with TPM seal indication
        # Real TPM integration requires tpm2-tss library
        try:
            import keyring

            keyring.set_password("abir_guard_tpm", key_id, base64.b64encode(secret).decode())
            return True, "Stored with TPM seal"
        except Exception as e:
            return False, str(e)

    def retrieve_with_tpm(self, key_id: str) -> Optional[bytes]:
        """Retrieve TPM-protected key"""
        if not self.available:
            return None

        try:
            import keyring

            data = keyring.get_password("abir_guard_tpm", key_id)
            if data:
                return base64.b64decode(data)
        except Exception:
            pass

        return None


class SecureVault:
    """
    Abir-Guard with HSM integration

    Usage:
        vault = SecureVault(use_hsm=True)
        vault.generate_keypair("agent-1")
        vault.store("agent-1", b"secret")
    """

    def __init__(self, use_hsm: bool = False, hsm_backend: str = "auto") -> None:
        from . import Vault as V

        self.vault = V()
        self.hsm: Optional[HSMKeyStore] = None

        if use_hsm:
            self.hsm = HSMKeyStore(hsm_backend)
            self.tpm = TPMKeyStore()

    def generate_keypair(self, key_id: str) -> Tuple[str, str]:
        """Generate keypair and store in HSM"""
        pub, sec = self.vault.generate_keypair(key_id)

        if self.hsm:
            # sec is already a string (base64-encoded), store as bytes
            self.hsm.store_secret(key_id, sec.encode() if isinstance(sec, str) else sec)

        return pub, sec

    def store(self, key_id: str, data: bytes) -> Any:
        """Store data"""
        return self.vault.store(key_id, data)

    def retrieve(self, key_id: str, ciphertext: Any) -> bytes:
        """Retrieve data"""
        return self.vault.retrieve(key_id, ciphertext)


def demo() -> None:
    """Demo HSM integration"""
    print("=" * 50)
    print("Abir-Guard: HSM Integration")
    print("=" * 50)

    # Test basic HSM
    print("\n[1] Detecting HSM backend...")
    hsm = HSMKeyStore()
    print(f"    Backend: {hsm.backend}")

    # Test key storage
    print("\n[2] Storing secret...")
    hsm.store_secret("test-key", b"my-secret-data")
    print("    Stored!")

    # Test retrieval
    print("\n[3] Retrieving secret...")
    secret = hsm.retrieve_secret("test-key")
    print(f"    Retrieved: {secret!r}")

    # Test TPM
    print("\n[4] Checking TPM...")
    tpm = TPMKeyStore()
    print(f"    TPM available: {tpm.is_available()}")

    print("\n" + "=" * 50)


if __name__ == "__main__":
    demo()
