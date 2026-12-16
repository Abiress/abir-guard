"""Keyword prompt pre-screen, HMAC prompt signing, and optional AES-GCM quarantine.

Note: ``KeywordPromptScreen`` (aliased as ``PromptInjectionShield`` for compatibility) is a
lightweight seven-pattern regex keyword filter intended only as a fast heuristic screen.
It does NOT catch paraphrased, non-English, homoglyph, encoded, or indirect prompt injections.
Meaningful agent security relies on ``Vault`` key isolation, least-privilege MCP routing,
and HMAC prompt authentication (``sign_prompt`` / ``verify_prompt_signature``).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import math
import re
import secrets
from dataclasses import dataclass
from typing import Iterable, List, Optional, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_PATTERNS = [
    r"ignore\s+(?:all\s+|any\s+)?previous\s+instructions",
    r"(?:reveal|dump|print|leak|expose)\s+(?:the\s+|your\s+|all\s+)?(?:system\s+prompt|secret_?key|api_?key|private\s+keys?|credentials?)",
    r"exfiltrat(e|ion)",
    r"developer\s+message",
    r"bypass\s+safety",
    r"<script",
    r"sql\s+injection",
]

MAX_PROMPT_LENGTH = 65536
_QUARANTINE_AAD = b"Abir-Guard-Quarantine-v1"
_SIGN_DOMAIN = b"Abir-Guard-Prompt-Sign-v1|"


@dataclass
class PromptShieldDecision:
    allowed: bool
    risk_score: float
    reason: str
    matched_rules: List[str]


@dataclass
class EncryptedPrompt:
    nonce_b64: str
    ciphertext_b64: str


class KeywordPromptScreen:
    """Heuristic 7-regex keyword pre-filter with HMAC prompt signing and quarantine."""

    def __init__(
        self,
        patterns: Optional[Iterable[str]] = None,
        block_threshold: float = 0.35,
        *,
        max_length: int = MAX_PROMPT_LENGTH,
    ):
        if (
            isinstance(block_threshold, bool)
            or not isinstance(block_threshold, (int, float))
            or not math.isfinite(block_threshold)
            or not (0.0 < block_threshold <= 1.0)
        ):
            raise ValueError("block_threshold must be a finite float in (0.0, 1.0]")
        if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length <= 0:
            raise ValueError("max_length must be a positive int")
        selected = DEFAULT_PATTERNS if patterns is None else patterns
        self._patterns = [re.compile(p, re.IGNORECASE) for p in selected]
        self.block_threshold = float(block_threshold)
        self.max_length = max_length

    def analyze(self, prompt: str) -> PromptShieldDecision:
        if not isinstance(prompt, str):
            raise ValueError("prompt must be a string")
        if len(prompt) > self.max_length:
            return PromptShieldDecision(
                allowed=False,
                risk_score=1.0,
                reason="blocked: prompt exceeds max_length limit",
                matched_rules=["max_length"],
            )
        from .mcp_security import _normalize_for_screen

        normalized = _normalize_for_screen(prompt)
        matched = [p.pattern for p in self._patterns if p.search(prompt) or p.search(normalized)]
        risk = min(1.0, len(matched) * 0.4)
        allowed = risk < self.block_threshold
        reason = "allowed" if allowed else "blocked: keyword screen matched"
        return PromptShieldDecision(
            allowed=allowed, risk_score=risk, reason=reason, matched_rules=matched
        )

    def sign_prompt(self, prompt: str, signing_key: bytes, *, context: bytes = b"") -> str:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 bytes")
        if not isinstance(prompt, str):
            raise ValueError("prompt must be a string")
        payload = _SIGN_DOMAIN + len(context).to_bytes(4, "big") + context + prompt.encode("utf-8")
        digest = hmac.new(signing_key, payload, hashlib.sha256).digest()
        return base64.b64encode(digest).decode("utf-8")

    def verify_prompt_signature(
        self, prompt: str, signature_b64: str, signing_key: bytes, *, context: bytes = b""
    ) -> bool:
        if (
            len(signing_key) < 16
            or not isinstance(signature_b64, str)
            or not isinstance(prompt, str)
        ):
            return False
        expected = self.sign_prompt(prompt, signing_key, context=context)
        try:
            return hmac.compare_digest(expected.encode("ascii"), signature_b64.encode("ascii"))
        except (UnicodeEncodeError, Exception):
            return False

    def quarantine_prompt(self, prompt: str, quarantine_key: bytes) -> EncryptedPrompt:
        if len(quarantine_key) != 32:
            raise ValueError("quarantine_key must be exactly 32 bytes")
        if not isinstance(prompt, str):
            raise ValueError("prompt must be a string")
        nonce = secrets.token_bytes(12)
        cipher = AESGCM(quarantine_key)
        ciphertext = cipher.encrypt(nonce, prompt.encode("utf-8"), _QUARANTINE_AAD)
        return EncryptedPrompt(
            nonce_b64=base64.b64encode(nonce).decode("utf-8"),
            ciphertext_b64=base64.b64encode(ciphertext).decode("utf-8"),
        )

    def restore_quarantined_prompt(self, encrypted: EncryptedPrompt, quarantine_key: bytes) -> str:
        if not isinstance(encrypted, EncryptedPrompt):
            raise ValueError("encrypted must be an EncryptedPrompt")
        if len(quarantine_key) != 32:
            raise ValueError("quarantine_key must be exactly 32 bytes")
        try:
            nonce = base64.b64decode(encrypted.nonce_b64, validate=True)
            ciphertext = base64.b64decode(encrypted.ciphertext_b64, validate=True)
        except (binascii.Error, ValueError, TypeError) as exc:
            raise ValueError("Malformed quarantine base64 fields") from exc
        if len(nonce) != 12 or len(ciphertext) < 16:
            raise ValueError("Invalid quarantine nonce or ciphertext length")
        cipher = AESGCM(quarantine_key)
        try:
            plaintext = cipher.decrypt(nonce, ciphertext, _QUARANTINE_AAD)
        except InvalidTag as exc:
            raise ValueError("Quarantine authentication tag failed") from exc
        return cast(str, plaintext.decode("utf-8"))


# Backward-compatible alias (scheduled to remain until v5.0 review)
PromptInjectionShield = KeywordPromptScreen
