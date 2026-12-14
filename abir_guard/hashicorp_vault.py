"""HashiCorp Vault Transit backend integration.

This module implements a minimal Vault Transit client for enterprise secret
management workflows.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, Optional, cast
from urllib import error, parse, request

_SAFE_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")


def _validate_vault_segment(value: str, label: str) -> str:
    if not value or not _SAFE_SEGMENT_RE.match(value) or ".." in value:
        raise VaultTransitError(f"Invalid Vault {label}: {value!r}")
    return value


class VaultTransitError(Exception):
    """Raised when Vault Transit operations fail."""


@dataclass
class VaultTransitConfig:
    address: str
    token: str
    mount_path: str = "transit"
    timeout_seconds: int = 10
    allow_http: bool = False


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
        if not config.address.startswith("https://") and not (
            config.allow_http and config.address.startswith("http://")
        ):
            raise VaultTransitError(
                "Vault address must use https:// (set allow_http=True only for local dev)"
            )
        _validate_vault_segment(config.mount_path, "mount_path")
        self.config = config

    def _request_json(
        self, method: str, path: str, body: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        url = f"{self.config.address.rstrip('/')}{path}"
        parsed = parse.urlparse(url)
        if parsed.scheme not in {"https", "http"} or (
            parsed.scheme == "http" and not self.config.allow_http
        ):
            raise VaultTransitError(f"Disallowed Vault URL scheme: {parsed.scheme!r}")
        data = json.dumps(body).encode("utf-8") if body is not None else None

        req = request.Request(url=url, method=method, data=data)
        req.add_header("Content-Type", "application/json")
        req.add_header("X-Vault-Token", self.config.token)

        class _NoRedirectHandler(request.HTTPRedirectHandler):
            def redirect_request(
                self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
            ) -> None:
                raise VaultTransitError("HTTP redirects are disallowed for Vault requests")

        opener = request.build_opener(_NoRedirectHandler())
        try:
            with opener.open(req, timeout=self.config.timeout_seconds) as resp:
                raw = resp.read().decode("utf-8")
                return cast(Dict[str, Any], json.loads(raw))
        except VaultTransitError:
            raise
        except Exception as exc:
            raise VaultTransitError(f"Vault request failed: {type(exc).__name__}") from exc

    def _post_json(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        return self._request_json("POST", path, body)

    def encrypt(self, key_name: str, plaintext: bytes, context: Optional[bytes] = None) -> str:
        _validate_vault_segment(key_name, "key_name")
        payload = {"plaintext": base64.b64encode(plaintext).decode("utf-8")}
        if context:
            payload["context"] = base64.b64encode(context).decode("utf-8")

        path = f"/v1/{self.config.mount_path}/encrypt/{key_name}"
        resp = self._post_json(path, payload)

        try:
            return cast(str, resp["data"]["ciphertext"])
        except Exception as exc:
            raise VaultTransitError("Unexpected Vault encrypt response structure") from exc

    def decrypt(self, key_name: str, ciphertext: str, context: Optional[bytes] = None) -> bytes:
        _validate_vault_segment(key_name, "key_name")
        payload = {"ciphertext": ciphertext}
        if context:
            payload["context"] = base64.b64encode(context).decode("utf-8")

        path = f"/v1/{self.config.mount_path}/decrypt/{key_name}"
        resp = self._post_json(path, payload)

        try:
            encoded = resp["data"]["plaintext"]
            return base64.b64decode(encoded)
        except Exception as exc:
            raise VaultTransitError("Unexpected Vault decrypt response structure") from exc

    def health(self) -> bool:
        url = f"{self.config.address.rstrip('/')}/v1/sys/health"
        parsed = parse.urlparse(url)
        if parsed.scheme not in {"https", "http"} or (
            parsed.scheme == "http" and not self.config.allow_http
        ):
            raise VaultTransitError(f"Disallowed Vault URL scheme: {parsed.scheme!r}")
        req = request.Request(url=url, method="GET")
        req.add_header("X-Vault-Token", self.config.token)

        class _NoRedirectHandler(request.HTTPRedirectHandler):
            def redirect_request(
                self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
            ) -> None:
                raise VaultTransitError("HTTP redirects disallowed")

        opener = request.build_opener(_NoRedirectHandler())
        try:
            with opener.open(req, timeout=self.config.timeout_seconds) as resp:
                return cast(int, resp.status) in (200, 429, 472, 473)
        except error.HTTPError as exc:
            return exc.code in (429, 472, 473)
        except Exception:
            return False
