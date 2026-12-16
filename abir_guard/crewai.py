"""
Abir-Guard CrewAI Integration
Use Abir-Guard as a CrewAI tool
"""

import json
from dataclasses import asdict
from typing import Any, Iterable, List, Optional, Set, Type, Union

from pydantic import BaseModel, Field

from . import Ciphertext, Vault

_ALLOWED_CT_FIELDS = frozenset(
    {
        "nonce",
        "ciphertext",
        "auth_tag",
        "ephemeral_kem",
        "kem_ciphertext",
        "key_id",
        "key_version",
        "envelope_version",
    }
)


class _CrewEncryptInput(BaseModel):
    key_id: str = Field(description="Unique key identifier")
    data: str = Field(description="Plaintext payload")


class _CrewDecryptInput(BaseModel):
    key_id: str = Field(description="Key identifier")
    ciphertext: Union[dict, str] = Field(description="Complete Ciphertext envelope dict or JSON")


class _CrewKeyGenInput(BaseModel):
    key_id: str = Field(description="New key identifier")


def _get_base_tool_class() -> Any:
    """Lazily import CrewAI BaseTool to handle version differences."""
    try:
        from crewai.tools import BaseTool

        return BaseTool
    except ImportError:
        try:
            from crewai_tools import BaseTool

            return BaseTool
        except ImportError as exc:
            raise ImportError(
                "crewai or crewai-tools is required. Install with: pip install crewai"
            ) from exc


def _check_scope(key_id: str, allowed_keys: Optional[Set[str]]) -> str:
    clean = key_id.strip()
    if not clean:
        raise ValueError("key_id is required")
    if allowed_keys is not None and clean not in allowed_keys:
        raise PermissionError(f"Key '{clean}' outside allowed crew scope")
    return clean


class EncryptCrewTool(_get_base_tool_class()):  # type: ignore[misc]
    """CrewAI Encrypt Tool"""

    name: str = "abir_guard_encrypt"
    description: str = "Encrypts data with quantum-resistant encryption."
    args_schema: Type[BaseModel] = _CrewEncryptInput

    def __init__(
        self,
        vault: Optional[Vault] = None,
        *,
        allowed_key_ids: Optional[Iterable[str]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        object.__setattr__(self, "_vault", vault if vault is not None else Vault())
        object.__setattr__(
            self, "_allowed_keys", set(allowed_key_ids) if allowed_key_ids is not None else None
        )

    @property
    def vault(self) -> Vault:
        return object.__getattribute__(self, "_vault")  # type: ignore[no-any-return]

    def _run(self, key_id: str, data: str) -> str:
        """Encrypt data and return complete v2 JSON ciphertext envelope."""
        try:
            allowed: Optional[Set[str]] = object.__getattribute__(self, "_allowed_keys")
            clean_id = _check_scope(key_id, allowed)
            ct = self.vault.store(clean_id, data.encode("utf-8"))
            return json.dumps(asdict(ct))
        except Exception as exc:
            return f"Encryption failed ({type(exc).__name__})"


class DecryptCrewTool(_get_base_tool_class()):  # type: ignore[misc]
    """CrewAI Decrypt Tool"""

    name: str = "abir_guard_decrypt"
    description: str = "Verifies/decrypts Abir-Guard envelopes."
    args_schema: Type[BaseModel] = _CrewDecryptInput

    def __init__(
        self,
        vault: Optional[Vault] = None,
        *,
        allowed_key_ids: Optional[Iterable[str]] = None,
        allow_plaintext_output: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        object.__setattr__(self, "_vault", vault if vault is not None else Vault())
        object.__setattr__(
            self, "_allowed_keys", set(allowed_key_ids) if allowed_key_ids is not None else None
        )
        object.__setattr__(self, "_allow_plaintext_output", allow_plaintext_output)

    @property
    def vault(self) -> Vault:
        return object.__getattribute__(self, "_vault")  # type: ignore[no-any-return]

    def _run(self, key_id: str, ciphertext: Union[dict, str]) -> str:
        """Decrypt data from dict or JSON string without leaking raw plaintext by default."""
        try:
            allowed: Optional[Set[str]] = object.__getattribute__(self, "_allowed_keys")
            clean_id = _check_scope(key_id, allowed)
            payload = json.loads(ciphertext) if isinstance(ciphertext, str) else ciphertext
            if not isinstance(payload, dict) or not set(payload.keys()).issubset(
                _ALLOWED_CT_FIELDS
            ):
                return "Decryption failed (InvalidCiphertextEnvelope)"
            ct = Ciphertext(**payload)
            plaintext = self.vault.retrieve(clean_id, ct)
            allow_plain = bool(object.__getattribute__(self, "_allow_plaintext_output"))
            if allow_plain:
                return f"Decrypted: {plaintext.decode('utf-8')}"
            return f"Decrypted cleanly ({len(plaintext)} bytes; plaintext redacted)"
        except Exception as exc:
            return f"Decryption failed ({type(exc).__name__})"


class KeyGenCrewTool(_get_base_tool_class()):  # type: ignore[misc]
    """CrewAI KeyGen Tool"""

    name: str = "abir_guard_keygen"
    description: str = (
        "Generate a new Abir-Guard encryption key. Input: key_id (str). Output: success message."
    )
    args_schema: Type[BaseModel] = _CrewKeyGenInput

    def __init__(
        self,
        vault: Optional[Vault] = None,
        *,
        allowed_key_ids: Optional[Iterable[str]] = None,
        allow_overwrite: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        object.__setattr__(self, "_vault", vault if vault is not None else Vault())
        object.__setattr__(
            self, "_allowed_keys", set(allowed_key_ids) if allowed_key_ids is not None else None
        )
        object.__setattr__(self, "_allow_overwrite", allow_overwrite)

    @property
    def vault(self) -> Vault:
        return object.__getattribute__(self, "_vault")  # type: ignore[no-any-return]

    def _run(self, key_id: str) -> str:
        """Generate keypair without silently overwriting existing keys."""
        try:
            allowed: Optional[Set[str]] = object.__getattribute__(self, "_allowed_keys")
            clean_id = _check_scope(key_id, allowed)
            allow_ow = bool(object.__getattribute__(self, "_allow_overwrite"))
            if not allow_ow and clean_id in self.vault.list_keypairs():
                return "Key generation failed (KeyAlreadyExists)"
            pub, _sec = self.vault.generate_keypair(clean_id)
            return f"Keypair generated for {clean_id}. Public key: {pub[:20]}..."
        except Exception as exc:
            return f"Key generation failed ({type(exc).__name__})"


def get_crewai_tools(
    vault: Optional[Vault] = None,
    *,
    allowed_key_ids: Optional[Iterable[str]] = None,
    allow_plaintext_output: bool = False,
) -> List[Any]:
    """Get all Abir-Guard tools for CrewAI (sharing a single Vault instance)."""
    shared_vault = vault if vault is not None else Vault()
    return [
        KeyGenCrewTool(shared_vault, allowed_key_ids=allowed_key_ids),
        EncryptCrewTool(shared_vault, allowed_key_ids=allowed_key_ids),
        DecryptCrewTool(
            shared_vault,
            allowed_key_ids=allowed_key_ids,
            allow_plaintext_output=allow_plaintext_output,
        ),
    ]


def demo() -> None:
    """Demo CrewAI integration"""
    print("=" * 50)
    print("Abir-Guard: CrewAI Integration")
    print("=" * 50)

    vault = Vault()

    print("\n[1] KeyGen Tool...")
    tool = KeyGenCrewTool(vault)
    result = tool._run("agent-1")
    print(f"    {result}")

    print("\n[2] Encrypt Tool...")
    enc_tool = EncryptCrewTool(vault)
    result = enc_tool._run("agent-1", "API_KEY=sk-abc123")
    print(f"    {result}")

    print("\n[3] Get all tools...")
    tools = get_crewai_tools(vault)
    print(f"    Tools: {len(tools)}")
    for t in tools:
        print(f"    - {t.name}")

    print("\n" + "=" * 50)


if __name__ == "__main__":
    demo()
