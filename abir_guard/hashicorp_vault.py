"""HashiCorp Vault Transit backend integration.

This module implements a minimal Vault Transit client for enterprise secret
management workflows.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import os
import re
import ssl
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, cast
from urllib import error, parse, request

_SAFE_SEGMENT_RE = re.compile(r"[a-zA-Z0-9_.-]+")
MAX_VAULT_RESPONSE_BYTES = 1024 * 1024


def _validate_vault_segment(value: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or not _SAFE_SEGMENT_RE.fullmatch(value)
        or ".." in value
    ):
        raise VaultTransitError(f"Invalid Vault {label}: {value!r}")
    return value


def _validate_vault_address(address: str, *, allow_http: bool) -> str:
    if not isinstance(address, str) or not address.strip():
        raise VaultTransitError("Vault address must be non-empty")
    clean = address.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in clean):
        raise VaultTransitError("Vault address contains invalid whitespace or control chars")
    parsed = parse.urlsplit(clean)
    if parsed.scheme not in {"https", "http"} or (parsed.scheme == "http" and not allow_http):
        raise VaultTransitError(
            "Vault address must use https:// (set allow_http=True only for local dev)"
        )
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise VaultTransitError("Vault address must not contain credentials, query, or fragment")
    return clean.rstrip("/")


class VaultTransitError(Exception):
    """Raised when Vault Transit operations fail."""


@dataclass
class VaultTransitConfig:
    address: str
    token: str = field(repr=False)
    mount_path: str = "transit"
    timeout_seconds: float = 10.0
    allow_http: bool = False
    ca_file: Optional[str] = None


class VaultTransitClient:
    """HTTP client for Vault Transit encrypt/decrypt operations."""

    def __init__(self, config: Optional[VaultTransitConfig] = None) -> None:
        if config is None:
            address = os.environ.get("VAULT_ADDR", "").strip()
            token = os.environ.get("VAULT_TOKEN", "").strip()
            if not address or not token:
                raise VaultTransitError(
                    "VaultTransitClient requires VAULT_ADDR and VAULT_TOKEN or explicit config"
                )
            config = VaultTransitConfig(address=address, token=token)
        if (
            isinstance(config.timeout_seconds, bool)
            or not isinstance(config.timeout_seconds, (int, float))
            or not math.isfinite(config.timeout_seconds)
            or config.timeout_seconds <= 0
        ):
            raise VaultTransitError("timeout_seconds must be a finite positive number")
        self._base_address = _validate_vault_address(config.address, allow_http=config.allow_http)
        _validate_vault_segment(config.mount_path, "mount_path")
        self.config = config

    def _build_opener(self) -> request.OpenerDirector:
        class _NoRedirectHandler(request.HTTPRedirectHandler):
            def redirect_request(
                self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
            ) -> None:
                raise VaultTransitError("HTTP redirects are disallowed for Vault requests")

        handlers: list[Any] = [_NoRedirectHandler()]
        if self._base_address.startswith("https://"):
            ctx = ssl.create_default_context(cafile=self.config.ca_file)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            handlers.append(request.HTTPSHandler(context=ctx))
        return request.build_opener(*handlers)

    def _request_json(
        self, method: str, path: str, body: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        base = _validate_vault_address(self.config.address, allow_http=self.config.allow_http)
        url = f"{base}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None

        req = request.Request(url=url, method=method, data=data)
        req.add_header("Content-Type", "application/json")
        req.add_header("X-Vault-Token", self.config.token)

        opener = self._build_opener()
        try:
            with opener.open(req, timeout=self.config.timeout_seconds) as resp:
                raw_bytes = resp.read(MAX_VAULT_RESPONSE_BYTES + 1)
                if len(raw_bytes) > MAX_VAULT_RESPONSE_BYTES:
                    raise VaultTransitError("Vault response exceeded size cap")
                return cast(Dict[str, Any], json.loads(raw_bytes.decode("utf-8")))
        except VaultTransitError:
            raise
        except Exception as exc:
            raise VaultTransitError(f"Vault request failed: {type(exc).__name__}") from exc

    def _post_json(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        return self._request_json("POST", path, body)

    def encrypt(self, key_name: str, plaintext: bytes, context: Optional[bytes] = None) -> str:
        mount = _validate_vault_segment(self.config.mount_path, "mount_path")
        clean_key = _validate_vault_segment(key_name, "key_name")
        payload = {"plaintext": base64.b64encode(plaintext).decode("utf-8")}
        if context:
            payload["context"] = base64.b64encode(context).decode("utf-8")

        path = f"/v1/{mount}/encrypt/{clean_key}"
        resp = self._post_json(path, payload)

        try:
            ct = resp["data"]["ciphertext"]
            if not isinstance(ct, str) or not ct:
                raise ValueError("empty ciphertext")
            return ct
        except Exception as exc:
            raise VaultTransitError("Unexpected Vault encrypt response structure") from exc

    def decrypt(self, key_name: str, ciphertext: str, context: Optional[bytes] = None) -> bytes:
        mount = _validate_vault_segment(self.config.mount_path, "mount_path")
        clean_key = _validate_vault_segment(key_name, "key_name")
        payload = {"ciphertext": ciphertext}
        if context:
            payload["context"] = base64.b64encode(context).decode("utf-8")

        path = f"/v1/{mount}/decrypt/{clean_key}"
        resp = self._post_json(path, payload)

        try:
            encoded = resp["data"]["plaintext"]
            if not isinstance(encoded, str):
                raise ValueError("plaintext must be base64 string")
            return base64.b64decode(encoded, validate=True)
        except (KeyError, TypeError, ValueError, binascii.Error) as exc:
            raise VaultTransitError("Unexpected Vault decrypt response structure") from exc

    def health(self) -> bool:
        base = _validate_vault_address(self.config.address, allow_http=self.config.allow_http)
        req = request.Request(url=f"{base}/v1/sys/health", method="GET")
        req.add_header("X-Vault-Token", self.config.token)
        opener = self._build_opener()
        try:
            with opener.open(req, timeout=self.config.timeout_seconds) as resp:
                return cast(int, resp.status) in (200, 429, 472, 473)
        except error.HTTPError as exc:
            return exc.code in (429, 472, 473)
        except Exception:
            return False
