"""Zero-Exposure Secret Broker for AI Agents.

Agents never receive raw API keys or database credentials. Instead, they request
short-lived, scoped, audience-bound capability tokens from a Vault-backed broker,
which enforces revocation and audit-logs every credential issuance and use.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Set, Tuple

from . import Ciphertext, Vault


class CapabilityTokenError(PermissionError):
    """Raised when a capability token is expired, revoked, invalid, or out of scope."""


@dataclass(frozen=True)
class CapabilityToken:
    """HMAC-authenticated, scoped capability token referencing a vault secret."""

    jti: str
    sub: str
    aud: str
    scope: str
    secret_key_id: str
    exp: int
    signature_b64: str

    def serialize(self) -> str:
        payload = {
            "aud": self.aud,
            "exp": self.exp,
            "jti": self.jti,
            "scope": self.scope,
            "secret_key_id": self.secret_key_id,
            "sig": self.signature_b64,
            "sub": self.sub,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    @classmethod
    def deserialize(cls, encoded: str) -> "CapabilityToken":
        pad = "=" * (-len(encoded) % 4)
        obj = json.loads(base64.urlsafe_b64decode(encoded + pad).decode("utf-8"))
        return cls(
            jti=str(obj["jti"]),
            sub=str(obj["sub"]),
            aud=str(obj["aud"]),
            scope=str(obj["scope"]),
            secret_key_id=str(obj["secret_key_id"]),
            exp=int(obj["exp"]),
            signature_b64=str(obj["sig"]),
        )


class SecretBroker:
    """Vault-backed credential broker keeping raw API keys out of agent memory."""

    def __init__(
        self,
        vault: Optional[Vault] = None,
        *,
        signing_key: Optional[bytes] = None,
    ) -> None:
        self.vault = vault if vault is not None else Vault(use_pq=True)
        self._signing_key = signing_key if signing_key is not None else secrets.token_bytes(32)
        if len(self._signing_key) < 32:
            raise ValueError("SecretBroker signing_key must be at least 32 bytes")
        self._stored_secrets: Dict[str, Ciphertext] = {}
        self._revoked_jtis: Set[str] = set()
        self._spent_jtis: Dict[str, int] = {}
        self._lock = threading.RLock()

    def register_secret(self, secret_id: str, raw_secret: bytes) -> None:
        """Encrypt and store raw secret inside Vault; check CRL before generating keys."""
        with self._lock:
            if self.vault._crl.is_revoked(secret_id):
                raise ValueError(f"Key '{secret_id}' has been revoked")
            self.vault.generate_keypair(secret_id)
            ct = self.vault.store(secret_id, raw_secret)
            self._stored_secrets[secret_id] = ct
            self.vault.audit.log("broker_register_secret", secret_id, True)

    def revoke_secret(self, secret_id: str, reason: str = "compromised") -> None:
        """Immediately revoke underlying vault key and reject future token uses."""
        with self._lock:
            self.vault.revoke_key(secret_id, reason=reason, revoked_by="secret_broker")
            self._stored_secrets.pop(secret_id, None)

    def revoke_token(self, jti: str) -> None:
        """Immediately revoke a specific capability token ID (`jti`)."""
        with self._lock:
            self._revoked_jtis.add(jti)
            self.vault.audit.log("broker_revoke_token", "", True, f"jti={jti}")

    def _canonical_claims(
        self, *, jti: str, sub: str, aud: str, scope: str, secret_key_id: str, exp: int
    ) -> bytes:
        claims = {
            "aud": aud,
            "exp": exp,
            "jti": jti,
            "scope": scope,
            "secret_key_id": secret_key_id,
            "sub": sub,
        }
        return json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def issue_token(
        self,
        *,
        subject: str,
        audience: str,
        scope: str,
        secret_key_id: str,
        ttl_seconds: int = 300,
    ) -> CapabilityToken:
        """Issue a short-lived, scoped, audience-bound capability token (no raw secret!)."""
        if not subject or not audience or not scope or not scope.strip():
            raise ValueError("subject, audience, and scope must be non-empty")
        if ttl_seconds <= 0 or ttl_seconds > 86400:
            raise ValueError("ttl_seconds must be between 1 and 86400")
        with self._lock:
            if secret_key_id not in self._stored_secrets or self.vault._crl.is_revoked(
                secret_key_id
            ):
                self.vault.audit.log("broker_issue_denied", secret_key_id, False, f"sub={subject}")
                raise CapabilityTokenError(f"Secret '{secret_key_id}' unavailable or revoked")

            jti = secrets.token_hex(16)
            exp = int(time.time()) + ttl_seconds
            msg = self._canonical_claims(
                jti=jti,
                sub=subject,
                aud=audience,
                scope=scope,
                secret_key_id=secret_key_id,
                exp=exp,
            )
            sig = hmac.new(self._signing_key, msg, hashlib.sha256).digest()
            sig_b64 = base64.b64encode(sig).decode("ascii")
            self.vault.audit.log(
                "broker_issue_token",
                secret_key_id,
                True,
                f"sub={subject} aud={audience} scope={scope} jti={jti}",
            )
            return CapabilityToken(
                jti=jti,
                sub=subject,
                aud=audience,
                scope=scope,
                secret_key_id=secret_key_id,
                exp=exp,
                signature_b64=sig_b64,
            )

    def _verify_token(
        self,
        token: CapabilityToken,
        *,
        expected_audience: str,
        required_scope: str,
        now: Optional[int] = None,
        single_use: bool = False,
    ) -> None:
        # 1. Authenticate HMAC signature FIRST before checking CRL/claims or logging secret_key_id
        msg = self._canonical_claims(
            jti=token.jti,
            sub=token.sub,
            aud=token.aud,
            scope=token.scope,
            secret_key_id=token.secret_key_id,
            exp=token.exp,
        )
        expected_sig = hmac.new(self._signing_key, msg, hashlib.sha256).digest()
        try:
            provided_sig = base64.b64decode(token.signature_b64, validate=True)
        except Exception as exc:
            raise CapabilityTokenError("Malformed capability signature") from exc
        if not hmac.compare_digest(expected_sig, provided_sig):
            self.vault.audit.log("broker_use_denied", "", False, "signature invalid")
            raise CapabilityTokenError("Invalid capability token signature")

        # 2. Enforce lock-protected replay, revocation, expiry, audience, and scope checks
        current = int(time.time()) if now is None else now
        with self._lock:
            if len(self._spent_jtis) >= 4096:
                self._spent_jtis = {k: v for k, v in self._spent_jtis.items() if v >= current}
                while len(self._spent_jtis) >= 4096:
                    self._spent_jtis.pop(next(iter(self._spent_jtis)), None)
            if token.jti in self._revoked_jtis or (single_use and token.jti in self._spent_jtis):
                self.vault.audit.log(
                    "broker_use_denied", token.secret_key_id, False, "token revoked/replayed"
                )
                raise CapabilityTokenError("Capability token has been revoked or already redeemed")
            if self.vault._crl.is_revoked(token.secret_key_id):
                self.vault.audit.log(
                    "broker_use_denied", token.secret_key_id, False, "underlying key revoked"
                )
                raise CapabilityTokenError("Underlying secret key has been revoked")
            if token.exp <= current:
                self.vault.audit.log(
                    "broker_use_denied", token.secret_key_id, False, "token expired"
                )
                raise CapabilityTokenError("Capability token expired")
            if token.aud != expected_audience:
                self.vault.audit.log(
                    "broker_use_denied", token.secret_key_id, False, "audience mismatch"
                )
                raise CapabilityTokenError("Capability token audience mismatch")
            granted_scopes = set(token.scope.split())
            needed_scopes = set(required_scope.split())
            if not needed_scopes or not needed_scopes.issubset(granted_scopes):
                self.vault.audit.log(
                    "broker_use_denied", token.secret_key_id, False, "scope denied"
                )
                raise CapabilityTokenError(f"Scope '{required_scope}' not granted")
            if single_use:
                self._spent_jtis[token.jti] = token.exp

    def execute_with_capability(
        self,
        token: CapabilityToken,
        *,
        expected_audience: str,
        required_scope: str,
        operation: Callable[[bytes], Any],
        now: Optional[int] = None,
        single_use: bool = False,
    ) -> Any:
        """Verify capability, transiently decrypt secret, execute callback, and audit use."""
        with self._lock:
            self._verify_token(
                token,
                expected_audience=expected_audience,
                required_scope=required_scope,
                now=now,
                single_use=single_use,
            )
            ct = self._stored_secrets.get(token.secret_key_id)
            if ct is None:
                raise CapabilityTokenError("Secret unavailable or revoked")
        raw_secret = self.vault.retrieve(token.secret_key_id, ct)
        try:
            result = operation(raw_secret)
            self.vault.audit.log(
                "broker_use_secret",
                token.secret_key_id,
                True,
                f"sub={token.sub} aud={expected_audience} scope={required_scope} jti={token.jti}",
            )
            return result
        finally:
            del raw_secret

    @staticmethod
    def summarize_token(token: CapabilityToken) -> Tuple[str, str, str, int]:
        """Return non-secret metadata tuple for logging."""
        return (token.jti, token.sub, token.aud, token.exp)
