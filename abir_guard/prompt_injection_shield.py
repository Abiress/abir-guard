"""Keyword prompt pre-screen, HMAC prompt signing, and optional AES-GCM quarantine.

Note: ``KeywordPromptScreen`` (aliased as ``PromptInjectionShield`` for compatibility) is a
lightweight seven-pattern regex keyword filter intended only as a fast heuristic screen.
It does NOT catch paraphrased, non-English, homoglyph, encoded, or indirect prompt injections.
Meaningful agent security relies on ``Vault`` key isolation, least-privilege MCP routing,
and HMAC prompt authentication (``sign_prompt`` / ``verify_prompt_signature``).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from typing import Iterable, List, Optional, cast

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

    def __init__(self, patterns: Optional[Iterable[str]] = None, block_threshold: float = 0.35):
        self._patterns = [re.compile(p, re.IGNORECASE) for p in (patterns or DEFAULT_PATTERNS)]
        self.block_threshold = block_threshold

    def analyze(self, prompt: str) -> PromptShieldDecision:
        from .mcp_security import _normalize_for_screen

        normalized = _normalize_for_screen(prompt)
        matched = [p.pattern for p in self._patterns if p.search(prompt) or p.search(normalized)]
        risk = min(1.0, len(matched) * 0.4)
        allowed = risk < self.block_threshold
        reason = "allowed" if allowed else "blocked: keyword screen matched"
        return PromptShieldDecision(
            allowed=allowed, risk_score=risk, reason=reason, matched_rules=matched
        )

    def sign_prompt(self, prompt: str, signing_key: bytes) -> str:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 bytes")
        digest = hmac.new(signing_key, prompt.encode("utf-8"), hashlib.sha256).digest()
        return base64.b64encode(digest).decode("utf-8")

    def verify_prompt_signature(self, prompt: str, signature_b64: str, signing_key: bytes) -> bool:
        if len(signing_key) < 16 or not isinstance(signature_b64, str):
            return False
        expected = self.sign_prompt(prompt, signing_key)
        try:
            return hmac.compare_digest(expected.encode("utf-8"), signature_b64.encode("utf-8"))
        except Exception:
            return False

    def quarantine_prompt(self, prompt: str, quarantine_key: bytes) -> EncryptedPrompt:
        if len(quarantine_key) != 32:
            raise ValueError("quarantine_key must be exactly 32 bytes")
        nonce = secrets.token_bytes(12)
        cipher = AESGCM(quarantine_key)
        ciphertext = cipher.encrypt(nonce, prompt.encode("utf-8"), None)
        return EncryptedPrompt(
            nonce_b64=base64.b64encode(nonce).decode("utf-8"),
            ciphertext_b64=base64.b64encode(ciphertext).decode("utf-8"),
        )

    def restore_quarantined_prompt(self, encrypted: EncryptedPrompt, quarantine_key: bytes) -> str:
        if len(quarantine_key) != 32:
            raise ValueError("quarantine_key must be exactly 32 bytes")
        nonce = base64.b64decode(encrypted.nonce_b64, validate=True)
        if len(nonce) != 12:
            raise ValueError("quarantine nonce must be exactly 12 bytes")
        ciphertext = base64.b64decode(encrypted.ciphertext_b64, validate=True)
        cipher = AESGCM(quarantine_key)
        plaintext = cipher.decrypt(nonce, ciphertext, None)
        return cast(str, plaintext.decode("utf-8"))


# Backward-compatible alias (scheduled to remain until v5.0 review)
PromptInjectionShield = KeywordPromptScreen
