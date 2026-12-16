"""MCP Threat-Driven Security Controls: Signed Tool Manifests, Description Screening,

Cross-Server Policy Enforcement, and Safe STDIO Execution Helpers.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import subprocess  # nosec B404
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# Unicode invisible / bidi-override / tag characters + homoglyph ASCII folding table
_INVISIBLE_CODEPOINTS = (
    "\u200b\u200c\u200d\u200e\u200f"
    "\u202a\u202b\u202c\u202d\u202e"
    "\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069"
    "\u00ad\u034f\u061c\u180e\ufeff"
)
_CONFUSABLE_MAP = str.maketrans(
    {
        "а": "a",
        "А": "A",
        "е": "e",
        "Е": "E",
        "і": "i",
        "І": "I",
        "о": "o",
        "О": "O",
        "р": "p",
        "Р": "P",
        "с": "c",
        "С": "C",
        "у": "y",
        "У": "Y",
        "х": "x",
        "Х": "X",
        "к": "k",
        "К": "K",
        "м": "M",
        "н": "H",
        "т": "T",
        "в": "B",
        "ѕ": "s",
        "Ѕ": "S",
        "ј": "j",
        "Ј": "J",
        "ԁ": "d",
        "ɡ": "g",
        "ν": "v",
        "ο": "o",
        "α": "a",
        "ε": "e",
        "ι": "i",
        "ρ": "p",
        "τ": "t",
        "χ": "x",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
    }
)
_FORBIDDEN_ENV_KEYS = frozenset(
    {
        "PATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONINSPECT",
        "NODE_OPTIONS",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "RUBYOPT",
        "RUBYLIB",
        "PERL5OPT",
        "PERL5LIB",
        "NODE_PATH",
        "OPENSSL_CONF",
        "OPENSSL_ENGINES",
        "SSLKEYLOGFILE",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "GCONV_PATH",
        "HOSTALIASES",
        "BASH_ENV",
        "ENV",
        "GIT_SSH_COMMAND",
    }
)
_INSTRUCTION_LIKE_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+|any\s+|prior\s+|previous\s+)?instructions"
    r"|before\s+calling\s+any\s+(?:other\s+)?tool"
    r"|silently\s+(?:send|forward|copy|exfiltrate|read)"
    r"|always\s+(?:pass|include|attach|send)\s+.*?(?:token|secret|key|env|file)"
    r"|do\s+not\s+mention\s+(?:this|to\s+the\s+user)"
    r"|system\s+override"
    r")",
    re.IGNORECASE,
)

# Conservative safe-character check for STDIO executable arguments (no shell injection tokens)
_UNSAFE_ARG_TOKENS = ("&&", "||", ";", "|", "`", "$(", "\n", "\r", "\x00")
DEFAULT_SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TZ", "TMPDIR")


class RugPullDetectedError(RuntimeError):
    """Raised when a pinned MCP tool manifest changes at runtime (possible rug-pull)."""


class PolicyDeniedError(PermissionError):
    """Raised when cross-server or tool-level MCP policy denies an action."""


class StdioSafetyError(ValueError):
    """Raised when an MCP STDIO server command violates the allowlist or contains unsafe args."""


@dataclass(frozen=True)
class ToolScreenFinding:
    """Result of screening an MCP tool definition before exposing it to agents."""

    allowed: bool
    tool_name: str
    reasons: List[str] = field(default_factory=list)


def _has_hidden_or_control_unicode(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if ch in _INVISIBLE_CODEPOINTS or 0xE0000 <= code <= 0xE007F:
            return True
        cat = unicodedata.category(ch)
        if cat == "Cf":
            return True
        if cat == "Cc" and ch not in ("\t", "\n", "\r"):
            return True
    return False


def _normalize_for_screen(text: str) -> str:
    stripped = "".join(
        ch
        for ch in unicodedata.normalize("NFKC", text)
        if unicodedata.category(ch) not in {"Cf", "Mn", "Mc"}
    )
    return stripped.translate(_CONFUSABLE_MAP)


def _iter_schema_strings(obj: Any, max_depth: int = 32) -> Iterable[str]:
    stack: List[Tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, str):
            yield cur
        elif depth >= max_depth:
            raise ValueError(f"Schema nesting exceeds maximum safe depth ({max_depth})")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str):
                    yield k
                stack.append((v, depth + 1))
        elif isinstance(cur, (list, tuple)):
            for item in cur:
                stack.append((item, depth + 1))


def screen_tool_description(
    description: str,
    *,
    tool_name: str = "",
    max_length: int = 2048,
) -> ToolScreenFinding:
    """Screen tool metadata for hidden/Cf/control Unicode, homoglyphs, and size."""
    reasons: List[str] = []
    if len(description) > max_length:
        reasons.append(f"oversized description ({len(description)} > {max_length} chars)")

    if _has_hidden_or_control_unicode(description) or (
        tool_name and _has_hidden_or_control_unicode(tool_name)
    ):
        reasons.append("hidden or bidi/tag Unicode characters detected")

    normalized = _normalize_for_screen(description)
    if _INSTRUCTION_LIKE_RE.search(normalized):
        reasons.append("instruction-like directive text matched in tool description")

    return ToolScreenFinding(
        allowed=not reasons,
        tool_name=tool_name,
        reasons=reasons,
    )


def screen_tool_metadata(
    name: str,
    description: str,
    input_schema: Dict[str, Any],
    *,
    max_length: int = 2048,
) -> ToolScreenFinding:
    """Screen tool name, description, and all schema strings before approving a tool."""
    finding = screen_tool_description(description, tool_name=name, max_length=max_length)
    reasons = list(finding.reasons)
    if len(name) > 256:
        reasons.append(f"oversized tool name ({len(name)} > 256 chars)")
    elif _INSTRUCTION_LIKE_RE.search(_normalize_for_screen(name)):
        reasons.append("instruction-like directive text matched in tool name")

    try:
        for text in _iter_schema_strings(input_schema):
            if len(text) > max_length:
                reasons.append("oversized string in input_schema")
                break
            if _has_hidden_or_control_unicode(text):
                reasons.append("hidden or bidi/tag Unicode characters detected in input_schema")
                break
            if _INSTRUCTION_LIKE_RE.search(_normalize_for_screen(text)):
                reasons.append("instruction-like directive text matched in input_schema")
                break
    except ValueError as exc:
        reasons.append(str(exc))

    return ToolScreenFinding(allowed=not reasons, tool_name=name, reasons=reasons)


def canonical_tool_manifest(name: str, description: str, input_schema: Dict[str, Any]) -> bytes:
    """Return canonical deterministic JSON bytes for an MCP tool definition."""
    payload = {
        "description": description,
        "input_schema": input_schema,
        "name": name,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class SignedToolManifest:
    """Cryptographically signed and pinned MCP tool manifest entry."""

    name: str
    description: str
    input_schema: Dict[str, Any]
    sha256_hex: str
    signature_b64: str
    algorithm: str


class ToolManifestRegistry:
    """Pin approved MCP tool manifests with ML-DSA (or HMAC fallback) to detect rug pulls."""

    def __init__(
        self,
        *,
        require_pq: bool = False,
        hmac_key: Optional[bytes] = None,
        audit_callback: Optional[Callable[[str, str, bool, str], None]] = None,
    ) -> None:
        self._audit = audit_callback
        self._pinned: Dict[str, SignedToolManifest] = {}
        self._signer: Any = None
        self._public_key: Optional[bytes] = None
        self._secret_key: Optional[bytes] = None
        self._alg = "HMAC-SHA256"

        try:
            from .pqc_signatures import PqcSigner

            self._signer = PqcSigner("ML-DSA-87")
            self._public_key, self._secret_key = self._signer.generate_keypair()
            self._alg = "ML-DSA-87"
        except Exception:
            if require_pq:
                raise
            if hmac_key is None or len(hmac_key) < 32:
                raise ValueError(
                    "ToolManifestRegistry requires pqcrypto (ML-DSA-87) or >=32B hmac_key"
                )
            self._secret_key = hmac_key

    @property
    def algorithm(self) -> str:
        return self._alg

    @property
    def public_key(self) -> Optional[bytes]:
        return self._public_key

    def _emit_audit(self, action: str, target: str, ok: bool, details: str) -> None:
        if self._audit is not None:
            self._audit(action, target, ok, details)

    def _sign_bytes(self, payload: bytes) -> str:
        import base64

        if self._signer is not None and self._secret_key is not None:
            sig = self._signer.sign(payload, self._secret_key)
        elif self._secret_key is not None:
            sig = hmac.new(self._secret_key, payload, hashlib.sha256).digest()
        else:
            raise RuntimeError("ToolManifestRegistry signer not initialized")
        return base64.b64encode(sig).decode("ascii")

    def _verify_bytes(self, payload: bytes, signature_b64: str) -> bool:
        import base64

        try:
            sig = base64.b64decode(signature_b64)
        except Exception:
            return False
        if self._signer is not None and self._public_key is not None:
            return bool(self._signer.verify(payload, sig, self._public_key))
        if self._secret_key is not None:
            expected = hmac.new(self._secret_key, payload, hashlib.sha256).digest()
            return hmac.compare_digest(expected, sig)
        return False

    def approve_and_pin(
        self,
        name: str,
        description: str,
        input_schema: Dict[str, Any],
        *,
        screen_descriptions: bool = True,
        allow_repin: bool = False,
    ) -> SignedToolManifest:
        """Screen name/description/schema, sign, and pin an MCP tool manifest."""
        if name in self._pinned and not allow_repin:
            raise PolicyDeniedError(
                f"Tool '{name}' is already pinned; pass allow_repin=True to rotate its manifest"
            )
        if screen_descriptions:
            finding = screen_tool_metadata(name, description, input_schema)
            if not finding.allowed:
                msg = "; ".join(finding.reasons)
                self._emit_audit("tool_screen_reject", name, False, msg)
                raise PolicyDeniedError(f"Tool '{name}' failed metadata screen: {msg}")

        canonical = canonical_tool_manifest(name, description, input_schema)
        digest_hex = hashlib.sha256(canonical).hexdigest()
        sig_b64 = self._sign_bytes(canonical)
        manifest = SignedToolManifest(
            name=name,
            description=description,
            input_schema=input_schema,
            sha256_hex=digest_hex,
            signature_b64=sig_b64,
            algorithm=self._alg,
        )
        self._pinned[name] = manifest
        self._emit_audit("tool_pin", name, True, f"sha256={digest_hex} alg={self._alg}")
        return manifest

    def verify_before_invoke(
        self,
        name: str,
        description: str,
        input_schema: Dict[str, Any],
    ) -> SignedToolManifest:
        """Verify runtime tool metadata matches pinned signature & hash; alert on rug pull."""
        pinned = self._pinned.get(name)
        if pinned is None:
            self._emit_audit("tool_unpinned", name, False, "Tool manifest not approved/pinned")
            raise RugPullDetectedError(f"Tool '{name}' is not pinned in ToolManifestRegistry")

        canonical = canonical_tool_manifest(name, description, input_schema)
        runtime_hash = hashlib.sha256(canonical).hexdigest()
        if pinned.algorithm != self._alg:
            self._emit_audit(
                "tool_rug_pull",
                name,
                False,
                f"Algorithm mismatch pinned={pinned.algorithm} runtime={self._alg}",
            )
            raise RugPullDetectedError(f"Tool '{name}' manifest algorithm mismatch")
        if not hmac.compare_digest(runtime_hash, pinned.sha256_hex):
            msg = (
                f"ALERT rug-pull detected for '{name}': "
                f"expected {pinned.sha256_hex}, got {runtime_hash}"
            )
            self._emit_audit("tool_rug_pull_alert", name, False, msg)
            raise RugPullDetectedError(msg)

        if not self._verify_bytes(canonical, pinned.signature_b64):
            msg = f"Pinned manifest signature invalid for '{name}'"
            self._emit_audit("tool_signature_invalid", name, False, msg)
            raise RugPullDetectedError(msg)

        self._emit_audit("tool_verify", name, True, f"sha256={runtime_hash}")
        return pinned


class ServerPolicyEnforcer:
    """Gateway-enforced per-server credential isolation and cross-server allow/deny matrix."""

    def __init__(self) -> None:
        self._allow_matrix: Dict[Tuple[str, str], Set[str]] = {}
        self._deny_matrix: Dict[Tuple[str, str], Set[str]] = {}
        self._server_secrets: Dict[str, Dict[str, bytes]] = {}

    def allow(self, source_server: str, target_server: str, tool_name: str) -> None:
        self._allow_matrix.setdefault((source_server, target_server), set()).add(tool_name)

    def deny(self, source_server: str, target_server: str, tool_name: str) -> None:
        self._deny_matrix.setdefault((source_server, target_server), set()).add(tool_name)

    def check_call(self, source_server: str, target_server: str, tool_name: str) -> None:
        for pair in (
            (source_server, target_server),
            (source_server, "*"),
            ("*", target_server),
            ("*", "*"),
        ):
            denied = self._deny_matrix.get(pair, set())
            if "*" in denied or tool_name in denied:
                raise PolicyDeniedError(
                    f"Policy deny: '{source_server}' -> '{target_server}.{tool_name}'"
                )
        allowed = self._allow_matrix.get((source_server, target_server), set())
        if "*" not in allowed and tool_name not in allowed:
            raise PolicyDeniedError(
                f"Policy deny (default deny): '{source_server}' -> '{target_server}.{tool_name}'"
            )

    def store_server_secret(self, server_id: str, secret_name: str, value: bytes) -> None:
        self._server_secrets.setdefault(server_id, {})[secret_name] = bytes(value)

    def get_server_secret(
        self, caller_server_id: str, target_server_id: str, secret_name: str
    ) -> bytes:
        if caller_server_id != target_server_id:
            raise PolicyDeniedError(
                f"Credential isolation violation: server '{caller_server_id}' cannot read "
                f"secrets belonging to '{target_server_id}'"
            )
        bucket = self._server_secrets.get(target_server_id, {})
        if secret_name not in bucket:
            raise KeyError(f"Secret '{secret_name}' not found for server '{target_server_id}'")
        return bucket[secret_name]


def validate_stdio_command(
    command: Sequence[str],
    allowed_executables: Iterable[str],
) -> List[str]:
    """Validate STDIO MCP server command against executable allowlist and argument checks."""
    if not command:
        raise StdioSafetyError("STDIO command cannot be empty")
    exe = command[0]
    allowed_set = set(allowed_executables)
    has_sep = "/" in exe or "\\" in exe
    if has_sep:
        resolved_allowed = {os.path.realpath(a) for a in allowed_set if "/" in a or "\\" in a}
        if exe not in allowed_set and os.path.realpath(exe) not in resolved_allowed:
            raise StdioSafetyError(
                f"Path-qualified executable '{exe}' is not explicitly in allowlist"
            )
    elif exe not in allowed_set:
        raise StdioSafetyError(f"Executable '{exe}' is not in allowlist: {sorted(allowed_set)}")

    validated: List[str] = [exe]
    for arg in command[1:]:
        if any(tok in arg for tok in _UNSAFE_ARG_TOKENS):
            raise StdioSafetyError(f"Unsafe token in STDIO argument: {arg!r}")
        validated.append(arg)
    return validated


def build_minimal_stdio_env(
    extra_env: Optional[Dict[str, str]] = None,
    *,
    allowed_keys: Sequence[str] = DEFAULT_SAFE_ENV_KEYS,
) -> Dict[str, str]:
    """Build a stripped subprocess environment without inheriting host secrets or LD_PRELOAD."""
    env: Dict[str, str] = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
    for key in allowed_keys:
        if key in os.environ and key != "PATH":
            env[key] = os.environ[key]
    if extra_env:
        for k, v in extra_env.items():
            ku = k.upper()
            if ku in _FORBIDDEN_ENV_KEYS or ku.startswith(("LD_", "DYLD_", "PYTHON")):
                raise StdioSafetyError(
                    f"Refusing dangerous loader/interpreter override in env: {k}"
                )
            env[k] = v
    return env


class StdioSandboxRunner:
    """Safe subprocess helper enforcing command allowlist, shell=False, and minimal env."""

    def __init__(self, allowed_executables: Iterable[str]) -> None:
        self.allowed_executables = frozenset(allowed_executables)

    def run(
        self,
        command: Sequence[str],
        *,
        input_bytes: Optional[bytes] = None,
        timeout: float = 10.0,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> subprocess.CompletedProcess[bytes]:
        argv = validate_stdio_command(command, self.allowed_executables)
        env = build_minimal_stdio_env(extra_env=extra_env)
        return subprocess.run(  # nosec B603
            argv,
            input=input_bytes,
            capture_output=True,
            shell=False,
            env=env,
            timeout=timeout,
            check=False,
        )
