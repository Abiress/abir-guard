"""Cloud KMS envelope encryption backends (AWS KMS / GCP KMS).

This module provides a unified interface for envelope encryption using
cloud-managed key encryption keys (KEKs). It supports:
- AWS KMS via boto3 (optional dependency)
- GCP Cloud KMS via google-cloud-kms (optional dependency)
- LocalMock backend for offline development and tests
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import secrets
from dataclasses import dataclass
from typing import Optional, Protocol, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class KmsError(Exception):
    """Raised when KMS operations fail."""


class KmsBackend(Protocol):
    def wrap_key(self, plaintext_key: bytes) -> bytes:
        """Encrypt a data encryption key (DEK) using a cloud KMS KEK."""

    def unwrap_key(self, wrapped_key: bytes) -> bytes:
        """Decrypt a wrapped DEK using cloud KMS."""


@dataclass
class EnvelopeCiphertext:
    """Envelope encrypted payload.

    wrapped_key: DEK encrypted by KMS
    nonce: AES-GCM nonce used for payload encryption
    ciphertext: AES-GCM ciphertext (includes auth tag)
    provider: backend provider identifier (aws|gcp|mock)
    key_id: cloud key identifier
    """

    wrapped_key: str
    nonce: str
    ciphertext: str
    provider: str
    key_id: str

    def to_dict(self) -> dict:
        return {
            "wrapped_key": self.wrapped_key,
            "nonce": self.nonce,
            "ciphertext": self.ciphertext,
            "provider": self.provider,
            "key_id": self.key_id,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "EnvelopeCiphertext":
        if not isinstance(data, dict):
            raise KmsError("Invalid EnvelopeCiphertext payload")
        required = ("wrapped_key", "nonce", "ciphertext", "provider", "key_id")
        values = {}
        for k in required:
            v = data.get(k)
            if not isinstance(v, str) or not v:
                raise KmsError(f"Missing or invalid EnvelopeCiphertext field '{k}'")
            values[k] = v
        return cls(**values)


class LocalMockKmsBackend:
    """Ephemeral AES-256-GCM simulated KMS backend for offline testing ONLY."""

    is_simulated: bool = True

    def __init__(self, key_id: str):
        if not isinstance(key_id, str) or not key_id.strip():
            raise KmsError("key_id must be a non-empty string")
        self.key_id = key_id
        self._wrapping_key = secrets.token_bytes(32)

    def wrap_key(self, plaintext_key: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        aad = f"abir-mock-kms:{self.key_id}".encode("utf-8")
        return cast(bytes, nonce + AESGCM(self._wrapping_key).encrypt(nonce, plaintext_key, aad))

    def unwrap_key(self, wrapped_key: bytes) -> bytes:
        if len(wrapped_key) < 28:
            raise KmsError("Invalid wrapped DEK length")
        nonce = wrapped_key[:12]
        ct = wrapped_key[12:]
        aad = f"abir-mock-kms:{self.key_id}".encode("utf-8")
        try:
            return cast(bytes, AESGCM(self._wrapping_key).decrypt(nonce, ct, aad))
        except InvalidTag as exc:
            raise KmsError("Mock KMS DEK authentication failed") from exc


class AwsKmsBackend:
    """AWS KMS backend using boto3."""

    def __init__(self, key_id: str, region: Optional[str] = None):
        self.key_id = key_id
        try:
            import boto3  # type: ignore
        except Exception as exc:
            raise KmsError("boto3 is required for AwsKmsBackend") from exc

        kwargs = {}
        if region:
            kwargs["region_name"] = region
        self._client = boto3.client("kms", **kwargs)

    def wrap_key(self, plaintext_key: bytes) -> bytes:
        try:
            resp = self._client.encrypt(KeyId=self.key_id, Plaintext=plaintext_key)
            return cast(bytes, resp["CiphertextBlob"])
        except Exception as exc:
            raise KmsError(f"AWS KMS encrypt failed: {exc}") from exc

    def unwrap_key(self, wrapped_key: bytes) -> bytes:
        try:
            resp = self._client.decrypt(KeyId=self.key_id, CiphertextBlob=wrapped_key)
            return cast(bytes, resp["Plaintext"])
        except Exception as exc:
            raise KmsError(f"AWS KMS decrypt failed: {exc}") from exc


class GcpKmsBackend:
    """GCP Cloud KMS backend using google-cloud-kms."""

    def __init__(self, key_id: str):
        self.key_id = key_id
        try:
            from google.cloud import kms_v1  # type: ignore
        except Exception as exc:
            raise KmsError("google-cloud-kms is required for GcpKmsBackend") from exc

        self._client = kms_v1.KeyManagementServiceClient()

    def wrap_key(self, plaintext_key: bytes) -> bytes:
        try:
            resp = self._client.encrypt(request={"name": self.key_id, "plaintext": plaintext_key})
            return cast(bytes, resp.ciphertext)
        except Exception as exc:
            raise KmsError(f"GCP KMS encrypt failed: {exc}") from exc

    def unwrap_key(self, wrapped_key: bytes) -> bytes:
        try:
            resp = self._client.decrypt(request={"name": self.key_id, "ciphertext": wrapped_key})
            return cast(bytes, resp.plaintext)
        except Exception as exc:
            raise KmsError(f"GCP KMS decrypt failed: {exc}") from exc


class CloudKmsEnvelope:
    """Envelope encryption/decryption through a pluggable KMS backend."""

    @classmethod
    def production_factory(
        cls,
        provider: str,
        key_id: str,
        backend: Optional[KmsBackend] = None,
        *,
        region: Optional[str] = None,
        allow_simulated: bool = False,
    ) -> "CloudKmsEnvelope":
        """Fail-closed factory rejecting mock KMS in production unless explicitly permitted."""
        norm = provider.strip().lower()
        if (norm == "mock" or isinstance(backend, LocalMockKmsBackend)) and not allow_simulated:
            raise KmsError(
                "LocalMockKmsBackend is simulated/ephemeral; pass allow_simulated=True for tests"
            )
        return cls(
            provider=provider,
            key_id=key_id,
            backend=backend,
            region=region,
            allow_insecure_mock=allow_simulated,
        )

    def __init__(
        self,
        provider: str,
        key_id: str,
        backend: Optional[KmsBackend] = None,
        *,
        region: Optional[str] = None,
        allow_insecure_mock: Optional[bool] = None,
    ):
        if not isinstance(provider, str) or not provider.strip():
            raise KmsError("KMS provider must be a non-empty string")
        if not isinstance(key_id, str) or not key_id.strip():
            raise KmsError("KMS key_id must be a non-empty string")
        self.provider = provider.strip().lower()
        self.key_id = key_id.strip()
        self._backend: KmsBackend

        in_prod = os.environ.get("ABIR_GUARD_ENV", "").strip().lower() == "production"
        is_mock = self.provider == "mock" or isinstance(backend, LocalMockKmsBackend)
        if is_mock and (allow_insecure_mock is False or (in_prod and not allow_insecure_mock)):
            raise KmsError("Simulated LocalMockKmsBackend disallowed without allow_insecure_mock")

        if backend is not None:
            self._backend = backend
            return

        if self.provider == "aws":
            self._backend = AwsKmsBackend(self.key_id, region=region)
        elif self.provider == "gcp":
            self._backend = GcpKmsBackend(self.key_id)
        elif self.provider == "mock":
            self._backend = LocalMockKmsBackend(self.key_id)
        else:
            raise KmsError(f"Unsupported KMS provider: {provider}")

    def _effective_aad(self, aad: Optional[bytes]) -> bytes:
        header = json.dumps(
            ["abir-kms-v1", self.provider, self.key_id], separators=(",", ":")
        ).encode("utf-8")
        user_aad = aad or b""
        return len(header).to_bytes(4, "big") + header + user_aad

    def encrypt(self, plaintext: bytes, aad: Optional[bytes] = None) -> EnvelopeCiphertext:
        dek = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)

        cipher = AESGCM(dek)
        ct = cipher.encrypt(nonce, plaintext, self._effective_aad(aad))
        wrapped = self._backend.wrap_key(dek)

        return EnvelopeCiphertext(
            wrapped_key=base64.b64encode(wrapped).decode("utf-8"),
            nonce=base64.b64encode(nonce).decode("utf-8"),
            ciphertext=base64.b64encode(ct).decode("utf-8"),
            provider=self.provider,
            key_id=self.key_id,
        )

    def decrypt(self, payload: EnvelopeCiphertext, aad: Optional[bytes] = None) -> bytes:
        if payload.provider != self.provider:
            raise KmsError(
                f"Provider mismatch: payload={payload.provider}, configured={self.provider}"
            )
        if payload.key_id != self.key_id:
            raise KmsError(f"Key ID mismatch: payload={payload.key_id}, configured={self.key_id}")

        try:
            wrapped = base64.b64decode(payload.wrapped_key, validate=True)
            nonce = base64.b64decode(payload.nonce, validate=True)
            ct = base64.b64decode(payload.ciphertext, validate=True)
        except (binascii.Error, ValueError, TypeError) as exc:
            raise KmsError("Malformed base64 field in EnvelopeCiphertext") from exc

        if len(nonce) != 12:
            raise KmsError("Invalid EnvelopeCiphertext nonce length")

        dek = self._backend.unwrap_key(wrapped)
        if len(dek) not in (16, 24, 32):
            raise KmsError("Invalid unwrapped DEK length")
        cipher = AESGCM(dek)
        try:
            return cast(bytes, cipher.decrypt(nonce, ct, self._effective_aad(aad)))
        except (InvalidTag, ValueError) as exc:
            raise KmsError("EnvelopeCiphertext authentication failed") from exc
