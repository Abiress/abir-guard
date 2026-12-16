"""Model weight encryption helpers for secure at-rest storage and fine-tuning pipelines."""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Optional

from .cloud_kms import (
    CloudKmsEnvelope,
    EnvelopeCiphertext,
    KmsBackend,
    KmsError,
    LocalMockKmsBackend,
)

MAX_WEIGHT_FILE_BYTES = 512 * 1024 * 1024  # 512 MiB cap for in-memory bundle APIs


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int) -> None:
    if path.is_symlink():
        raise KmsError(f"Refusing symlink target path: {path}")
    if path.parent.exists() and path.parent.is_symlink():
        raise KmsError(f"Refusing symlink parent directory: {path.parent}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.tmp.{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp_path, flags, mode)
    try:
        view = memoryview(data)
        total = 0
        while total < len(view):
            written = os.write(fd, view[total:])
            if written <= 0:
                raise OSError("short write")
            total += written
        os.fsync(fd)
    except Exception:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    os.replace(tmp_path, path)


@dataclass
class EncryptedModelBundle:
    """Encrypted model artifact with metadata for deterministic restore."""

    artifact: EnvelopeCiphertext
    metadata: Dict[str, str]

    def to_dict(self) -> dict:
        return {
            "artifact": self.artifact.to_dict(),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "EncryptedModelBundle":
        if not isinstance(data, dict) or "artifact" not in data:
            raise KmsError("Malformed EncryptedModelBundle payload")
        raw_meta = data.get("metadata", {})
        if not isinstance(raw_meta, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in raw_meta.items()
        ):
            raise KmsError("EncryptedModelBundle metadata must map str->str")
        return cls(
            artifact=EnvelopeCiphertext.from_dict(data["artifact"]),
            metadata=dict(raw_meta),
        )


class ModelWeightEncryptor:
    """Encrypt and decrypt model weights using envelope encryption."""

    def __init__(
        self,
        provider: str = "",
        key_id: str = "abir-guard:model-weights",
        backend: Optional[KmsBackend] = None,
        *,
        allow_insecure_mock: bool = False,
        region: Optional[str] = None,
    ):
        normalized = provider.strip().lower()
        if not normalized:
            raise KmsError(
                "ModelWeightEncryptor requires an explicit KMS provider ('aws', 'gcp', "
                "or custom backend=...) — refusing silent insecure default"
            )
        is_mock = normalized == "mock" or isinstance(backend, LocalMockKmsBackend)
        if is_mock and not allow_insecure_mock:
            raise KmsError(
                "LocalMockKmsBackend provides no real confidentiality; pass "
                "allow_insecure_mock=True explicitly for offline testing only"
            )
        if isinstance(backend, LocalMockKmsBackend) and normalized != "mock":
            raise KmsError("LocalMockKmsBackend cannot be combined with a non-mock provider label")
        self._envelope = CloudKmsEnvelope(
            provider=normalized,
            key_id=key_id,
            backend=backend,
            region=region,
            allow_insecure_mock=allow_insecure_mock,
        )

    @staticmethod
    def _metadata_aad(metadata: Dict[str, str]) -> Optional[bytes]:
        if not metadata:
            return None
        return json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def encrypt_bytes(
        self, data: bytes, metadata: Optional[Dict[str, str]] = None
    ) -> EncryptedModelBundle:
        meta = dict(metadata or {})
        artifact = self._envelope.encrypt(data, aad=self._metadata_aad(meta))
        return EncryptedModelBundle(artifact=artifact, metadata=meta)

    def decrypt_bytes(
        self,
        bundle: EncryptedModelBundle,
        *,
        expected_metadata: Optional[Dict[str, str]] = None,
    ) -> bytes:
        if expected_metadata is not None:
            for k, v in expected_metadata.items():
                if bundle.metadata.get(k) != v:
                    raise KmsError(f"Bundle metadata mismatch on '{k}'")
        return self._envelope.decrypt(bundle.artifact, aad=self._metadata_aad(bundle.metadata))

    def encrypt_file(
        self,
        source_path: str,
        output_path: str,
        metadata: Optional[Dict[str, str]] = None,
        *,
        max_file_bytes: int = MAX_WEIGHT_FILE_BYTES,
    ) -> EncryptedModelBundle:
        src = Path(source_path)
        if src.is_symlink():
            raise KmsError(f"Refusing symlink source file: {src}")
        st = src.stat()
        if st.st_size > max_file_bytes:
            raise KmsError(f"Weight file exceeds maximum limit ({max_file_bytes} bytes)")
        payload = src.read_bytes()
        bundle = self.encrypt_bytes(payload, metadata=metadata)
        _atomic_write_bytes(
            Path(output_path),
            json.dumps(bundle.to_dict(), indent=2).encode("utf-8"),
            mode=0o600,
        )
        return bundle

    def decrypt_file(
        self,
        encrypted_bundle_path: str,
        output_path: str,
        *,
        expected_metadata: Optional[Dict[str, str]] = None,
        max_file_bytes: int = MAX_WEIGHT_FILE_BYTES,
    ) -> None:
        src = Path(encrypted_bundle_path)
        if src.is_symlink():
            raise KmsError(f"Refusing symlink bundle file: {src}")
        if src.stat().st_size > max_file_bytes:
            raise KmsError(f"Encrypted bundle exceeds maximum limit ({max_file_bytes} bytes)")
        raw = json.loads(src.read_text(encoding="utf-8"))
        bundle = EncryptedModelBundle.from_dict(raw)
        plaintext = self.decrypt_bytes(bundle, expected_metadata=expected_metadata)
        _atomic_write_bytes(Path(output_path), plaintext, mode=0o600)

    def secure_fine_tuning_pipeline(
        self,
        artifacts: Iterable[bytes],
        run_id: str,
    ) -> Dict[str, EncryptedModelBundle]:
        """Encrypt intermediate artifacts generated during fine-tuning."""
        if not isinstance(run_id, str) or not run_id.strip():
            raise KmsError("run_id must be a non-empty string")
        result: Dict[str, EncryptedModelBundle] = {}
        for index, artifact in enumerate(artifacts):
            label = f"{run_id}:artifact:{index}"
            result[label] = self.encrypt_bytes(
                artifact,
                metadata={"run_id": run_id, "index": str(index)},
            )
        return result
