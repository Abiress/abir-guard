"""
Abir-Guard: Hardware Security Module Integration
Supports TPM, Keychain, and secure key storage
"""

import base64
import binascii
import os
import secrets
import sys
import threading
from pathlib import Path
from typing import Any, Optional, Tuple, cast

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_VALID_HSM_BACKENDS = frozenset(
    {"auto", "pkcs11", "keychain", "secret_service", "credential_manager", "file"}
)
_ROOT_KEY_LOCK = threading.RLock()


class HSMKeyStore:
    """
    Hardware Security Module abstraction

    Supports:
    - PKCS#11 HSM tokens (`backend="pkcs11"`, fail-closed without module/session)
    - macOS Keychain / Linux Secret Service / Windows Credential Manager (`keyring`)
    - Local AES-256-GCM file store (`backend="file"`, opt-in for dev/single-host)
    """

    @classmethod
    def production_factory(
        cls,
        backend: str = "pkcs11",
        *,
        pkcs11_module: Optional[str] = None,
        token_label: Optional[str] = None,
        user_pin: Optional[str] = None,
        pkcs11_session: Any = None,
        allow_file_fallback: bool = False,
    ) -> "HSMKeyStore":
        """Fail-closed factory refusing plaintext/local file storage in production."""
        norm = backend.strip().lower()
        if norm in ("file", "auto") and not allow_file_fallback:
            raise RuntimeError(
                f"HSMKeyStore backend='{norm}' is not allowed in production without "
                "allow_file_fallback=True; configure 'pkcs11' or an OS hardware keyring."
            )
        return cls(
            backend=norm,
            pkcs11_module=pkcs11_module,
            token_label=token_label,
            user_pin=user_pin,
            pkcs11_session=pkcs11_session,
            allow_file_fallback=allow_file_fallback,
        )

    def __init__(
        self,
        backend: str = "auto",
        pkcs11_module: Optional[str] = None,
        token_label: Optional[str] = None,
        user_pin: Optional[str] = None,
        pkcs11_session: Any = None,
        *,
        allow_file_fallback: bool = False,
    ):
        norm = backend.strip().lower() if isinstance(backend, str) else ""
        if norm not in _VALID_HSM_BACKENDS:
            raise ValueError(f"Unsupported HSM backend: {backend!r}")
        self._pkcs11_module = pkcs11_module or os.environ.get("ABIR_GUARD_PKCS11_MODULE")
        self._token_label = token_label or os.environ.get("ABIR_GUARD_PKCS11_TOKEN")
        self._user_pin = user_pin or os.environ.get("ABIR_GUARD_PKCS11_PIN")
        self._pkcs11_session = pkcs11_session
        self._allow_file_fallback = allow_file_fallback
        self.backend = self._detect_backend(norm)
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
        """Detect available HSM backend."""
        if backend != "auto":
            return backend

        if sys.platform == "darwin":
            return "keychain"
        if sys.platform == "win32":
            return "credential_manager"
        if sys.platform == "linux":
            if os.environ.get("DISPLAY") or os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
                return "secret_service"
            return "file"
        return "file"

    def store_secret(self, key_id: str, secret: bytes) -> bool:
        """Store secret in HSM."""
        if self.backend in ("keychain", "secret_service", "credential_manager"):
            return self._store_keychain(key_id, secret)
        if self.backend == "file":
            return self._store_file(key_id, secret)
        if self.backend == "pkcs11":
            return self._store_pkcs11(key_id, secret)
        return False

    def retrieve_secret(self, key_id: str) -> Optional[bytes]:
        """Retrieve secret from HSM."""
        if self.backend in ("keychain", "secret_service", "credential_manager"):
            return self._retrieve_keychain(key_id)
        if self.backend == "file":
            return self._retrieve_file(key_id)
        if self.backend == "pkcs11":
            return self._retrieve_pkcs11(key_id)
        return None

    def delete_secret(self, key_id: str) -> bool:
        """Delete secret from HSM."""
        if self.backend in ("keychain", "secret_service", "credential_manager"):
            return self._delete_keychain(key_id)
        if self.backend == "file":
            return self._delete_file(key_id)
        if self.backend == "pkcs11":
            return self._delete_pkcs11(key_id)
        return False

    def _open_pkcs11_session(self) -> Tuple[Any, bool]:
        """Return (session, should_close) for PKCS#11 token access."""
        if self._pkcs11_session is not None:
            return self._pkcs11_session, False
        self._validate_pkcs11_config()
        import pkcs11

        lib = pkcs11.lib(self._pkcs11_module)
        if self._token_label:
            token = lib.get_token(token_label=self._token_label)
        else:
            tokens = list(lib.get_tokens())
            if not tokens:
                raise RuntimeError("No PKCS#11 tokens initialized/present")
            token = tokens[0]
        if self._user_pin is not None:
            session = token.open(rw=True, user_pin=self._user_pin)
        else:
            session = token.open(rw=True)
        return session, True

    def _store_pkcs11(self, key_id: str, secret: bytes) -> bool:
        from . import validate_key_id

        key_id = validate_key_id(key_id)
        session, should_close = self._open_pkcs11_session()
        try:
            if hasattr(session, "store_secret"):
                session.store_secret(key_id, secret)
                return True
            from pkcs11 import Attribute, KeyType, ObjectClass

            session.create_object(
                {
                    Attribute.CLASS: ObjectClass.SECRET_KEY,
                    Attribute.KEY_TYPE: KeyType.GENERIC_SECRET,
                    Attribute.LABEL: key_id,
                    Attribute.VALUE: secret,
                    Attribute.TOKEN: True,
                    Attribute.SENSITIVE: False,
                    Attribute.EXTRACTABLE: True,
                }
            )
            return True
        finally:
            if should_close and hasattr(session, "close"):
                session.close()

    def _retrieve_pkcs11(self, key_id: str) -> Optional[bytes]:
        from . import validate_key_id

        key_id = validate_key_id(key_id)
        session, should_close = self._open_pkcs11_session()
        try:
            if hasattr(session, "retrieve_secret"):
                val = session.retrieve_secret(key_id)
                return bytes(val) if val is not None else None
            from pkcs11 import Attribute, ObjectClass

            objs = list(
                session.get_objects(
                    {Attribute.CLASS: ObjectClass.SECRET_KEY, Attribute.LABEL: key_id}
                )
            )
            if not objs:
                return None
            return bytes(objs[-1][Attribute.VALUE])
        finally:
            if should_close and hasattr(session, "close"):
                session.close()

    def _delete_pkcs11(self, key_id: str) -> bool:
        from . import validate_key_id

        key_id = validate_key_id(key_id)
        session, should_close = self._open_pkcs11_session()
        try:
            if hasattr(session, "delete_secret"):
                return bool(session.delete_secret(key_id))
            from pkcs11 import Attribute, ObjectClass

            objs = list(
                session.get_objects(
                    {Attribute.CLASS: ObjectClass.SECRET_KEY, Attribute.LABEL: key_id}
                )
            )
            for obj in objs:
                obj.destroy()
            return bool(objs)
        finally:
            if should_close and hasattr(session, "close"):
                session.close()

    def _store_keychain(self, key_id: str, secret: bytes) -> bool:
        """Store in OS keyring (`keyring`), falling back to file only if explicitly opted in."""
        from . import validate_key_id

        key_id = validate_key_id(key_id)
        try:
            import keyring

            keyring.set_password("abir_guard", key_id, base64.b64encode(secret).decode())
            return True
        except Exception:
            if self._allow_file_fallback or os.environ.get("ABIR_GUARD_ENV", "") != "production":
                if self._allow_file_fallback:
                    return self._store_file(key_id, secret)
            return False

    def _retrieve_keychain(self, key_id: str) -> Optional[bytes]:
        """Retrieve from OS keyring, falling back to file only if explicitly opted in."""
        from . import validate_key_id

        key_id = validate_key_id(key_id)
        try:
            import keyring

            data = keyring.get_password("abir_guard", key_id)
            if data:
                return base64.b64decode(data, validate=True)
        except (Exception, binascii.Error):
            pass
        if self._allow_file_fallback:
            return self._retrieve_file(key_id)
        return None

    def _delete_keychain(self, key_id: str) -> bool:
        """Delete from OS keyring."""
        from . import validate_key_id

        key_id = validate_key_id(key_id)
        deleted = False
        try:
            import keyring

            keyring.delete_password("abir_guard", key_id)
            deleted = True
        except Exception:
            pass
        if self._allow_file_fallback:
            return self._delete_file(key_id) or deleted
        return deleted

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

    @staticmethod
    def _ensure_secure_dir(keyring_dir: Path) -> None:
        keyring_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(keyring_dir, 0o700)
        except OSError:
            pass
        if keyring_dir.is_symlink():
            raise RuntimeError(f"Refusing symlink directory: {keyring_dir}")

    def _store_file(self, key_id: str, secret: bytes) -> bool:
        """Atomically store in AES-256-GCM encrypted file with 0o600 permissions."""
        try:
            from . import validate_key_id

            key_id = validate_key_id(key_id)
            keyring_dir = Path.home() / ".abir_guard"
            self._ensure_secure_dir(keyring_dir)
            key_path = keyring_dir / f"{key_id}.key"
            if key_path.is_symlink():
                return False

            salt = secrets.token_bytes(16)
            nonce = secrets.token_bytes(12)
            aes_key = self._derive_file_key(salt, key_id)
            ct = AESGCM(aes_key).encrypt(nonce, secret, key_id.encode("utf-8"))

            tmp_path = keyring_dir / f".{key_id}.tmp.{secrets.token_hex(8)}"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(tmp_path, flags, 0o600)
            try:
                payload = b"AGH2" + salt + nonce + ct
                view = memoryview(payload)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write")
                    written += n
                os.fsync(fd)
            except Exception:
                os.close(fd)
                tmp_path.unlink(missing_ok=True)
                raise
            os.close(fd)
            os.replace(tmp_path, key_path)
            return True
        except Exception:
            return False

    def _retrieve_file(self, key_id: str) -> Optional[bytes]:
        """Retrieve from AES-256-GCM encrypted file with symlink protection."""
        try:
            from . import validate_key_id

            key_id = validate_key_id(key_id)
            key_path = Path.home() / ".abir_guard" / f"{key_id}.key"
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(key_path, flags)
            try:
                with os.fdopen(fd, "rb") as fh:
                    raw = fh.read(65536)
            except Exception:
                raise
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
        """Delete from encrypted file."""
        try:
            from . import validate_key_id

            key_id = validate_key_id(key_id)
            key_path = Path.home() / ".abir_guard" / f"{key_id}.key"
            if key_path.is_symlink():
                return False
            key_path.unlink()
            return True
        except Exception:
            return False

    def _get_machine_id(self) -> bytes:
        """Get or atomically initialize a persistent 256-bit local HSM root secret (0o600)."""
        keyring_dir = Path.home() / ".abir_guard"
        self._ensure_secure_dir(keyring_dir)
        secret_file = keyring_dir / ".hsm_root_key"
        with _ROOT_KEY_LOCK:
            if secret_file.is_symlink():
                raise RuntimeError("Refusing symlinked .hsm_root_key")
            if secret_file.exists():
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(secret_file, flags)
                with os.fdopen(fd, "rb") as fh:
                    raw = fh.read(64)
                if len(raw) >= 32:
                    return raw
                raise RuntimeError("Corrupt .hsm_root_key (< 32 bytes)")

            generated = secrets.token_bytes(32)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(secret_file, flags, 0o600)
                try:
                    os.write(fd, generated)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                return generated
            except FileExistsError:
                flags_r = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd_r = os.open(secret_file, flags_r)
                with os.fdopen(fd_r, "rb") as fh:
                    raw = fh.read(64)
                if len(raw) >= 32:
                    return raw
                raise RuntimeError("Corrupt .hsm_root_key (< 32 bytes)")


class TPMKeyStore:
    """TPM 2.0 Key Store delegating to real TPM2Sealer when hardware tools exist."""

    is_simulated: bool = False

    def __init__(self, *, allow_simulated: bool = False) -> None:
        from .tpm2_seal import TPM2Sealer

        self._sealer = TPM2Sealer()
        self._allow_simulated = allow_simulated
        self.available = self._sealer.is_available()
        self.is_simulated = not self.available
        self._sealed_blobs: dict[str, Any] = {}

    def is_available(self) -> bool:
        """Check if hardware TPM is available."""
        return self.available

    def store_with_tpm(self, key_id: str, secret: bytes) -> Tuple[bool, str]:
        """Store key protected by real TPM2 sealing (fails closed when unavailable)."""
        if not self.available and not self._allow_simulated:
            return False, "TPM hardware not available (fail-closed; no keyring downgrade)"
        try:
            blob = self._sealer.seal(secret)
            self._sealed_blobs[key_id] = blob
            return True, (
                "Stored with hardware TPM2 seal"
                if self.available
                else "Stored with simulated local software fallback (test only)"
            )
        except Exception as e:
            return False, str(e)

    def retrieve_with_tpm(self, key_id: str) -> Optional[bytes]:
        """Retrieve TPM-protected key."""
        blob = self._sealed_blobs.get(key_id)
        if blob is None:
            return None
        try:
            return self._sealer.unseal(blob)
        except Exception:
            return None


class SecureVault:
    """Abir-Guard with optional HSM/TPM key-backup integration."""

    def __init__(self, use_hsm: bool = False, hsm_backend: str = "auto") -> None:
        from . import Vault as V

        self.vault = V()
        self.hsm: Optional[HSMKeyStore] = None
        self.tpm: Optional[TPMKeyStore] = None

        if use_hsm:
            self.hsm = HSMKeyStore(hsm_backend)
            self.tpm = TPMKeyStore()

    def generate_keypair(self, key_id: str) -> Tuple[str, str]:
        """Generate keypair and persist secret copy in configured HSM."""
        pub, sec = self.vault.generate_keypair(key_id)

        if self.hsm:
            ok = self.hsm.store_secret(key_id, sec.encode("utf-8") if isinstance(sec, str) else sec)
            if not ok:
                raise RuntimeError(f"Failed to persist secret '{key_id}' to HSM backend")

        return pub, sec

    def store(self, key_id: str, data: bytes) -> Any:
        """Store data in the underlying Vault."""
        return self.vault.store(key_id, data)

    def retrieve(self, key_id: str, ciphertext: Any) -> bytes:
        """Retrieve data from the underlying Vault."""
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
