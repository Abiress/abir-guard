"""
Abir-Guard LangChain Integration
Use Abir-Guard as a LangChain tool
"""

from dataclasses import asdict
from typing import Any, Iterable, List, Optional, Set, Type

try:
    try:
        from langchain_core.tools import BaseTool
    except ImportError:
        from langchain.tools import BaseTool  # type: ignore[no-redef]
    from pydantic import BaseModel, Field, PrivateAttr
except ImportError:
    raise ImportError(
        "langchain-core and pydantic are required for LangChain integration. "
        "Install with: pip install 'abir-guard[langchain]'"
    )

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


def _check_scope(key_id: str, allowed_keys: Optional[Set[str]]) -> str:
    clean = key_id.strip()
    if not clean:
        raise ValueError("key_id is required")
    if allowed_keys is not None and clean not in allowed_keys:
        raise PermissionError(f"Key '{clean}' outside allowed agent tool scope")
    return clean


class EncryptInput(BaseModel):
    """Input for encrypt tool"""

    key_id: str = Field(description="Unique identifier for the encryption key")
    data: str = Field(description="Sensitive data to encrypt")


class DecryptInput(BaseModel):
    """Input for decrypt tool"""

    key_id: str = Field(description="Key identifier used during encryption")
    ciphertext: dict = Field(description="Complete Ciphertext envelope from encrypt response")


class KeyGenInput(BaseModel):
    """Input for key generation tool"""

    key_id: str = Field(description="Unique identifier for the new keypair")


class SilentQEncryptTool(BaseTool):
    """Abir-Guard Encryption Tool for LangChain"""

    name: str = "abir_guard_encrypt"
    description: str = "Encrypts data with quantum-resistant encryption for protecting secrets."
    args_schema: Type[BaseModel] = EncryptInput
    _vault: Vault = PrivateAttr()
    _allowed_keys: Optional[Set[str]] = PrivateAttr(default=None)

    def __init__(
        self,
        vault: Optional[Vault] = None,
        *,
        allowed_key_ids: Optional[Iterable[str]] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._vault = vault if vault is not None else Vault()
        self._allowed_keys = set(allowed_key_ids) if allowed_key_ids is not None else None

    @property
    def vault(self) -> Vault:
        return self._vault

    def _run(self, key_id: str, data: str) -> dict:
        """Encrypt data and return complete v2 Ciphertext envelope."""
        try:
            clean_id = _check_scope(key_id, self._allowed_keys)
            ct = self._vault.store(clean_id, data.encode("utf-8"))
            return {
                "success": True,
                "key_id": clean_id,
                "ciphertext": asdict(ct),
                "message": "Data encrypted successfully",
            }
        except Exception as exc:
            return {"success": False, "error": type(exc).__name__}

    async def _arun(self, key_id: str, data: str) -> dict:
        return self._run(key_id, data)


class SilentQDecryptTool(BaseTool):
    """Abir-Guard Decryption Tool for LangChain."""

    name: str = "abir_guard_decrypt"
    description: str = (
        "Verifies/decrypts Abir-Guard envelopes (redacted unless allow_plaintext_output=True)."
    )
    args_schema: Type[BaseModel] = DecryptInput
    _vault: Vault = PrivateAttr()
    _allowed_keys: Optional[Set[str]] = PrivateAttr(default=None)
    _allow_plaintext_output: bool = PrivateAttr(default=False)

    def __init__(
        self,
        vault: Optional[Vault] = None,
        *,
        allowed_key_ids: Optional[Iterable[str]] = None,
        allow_plaintext_output: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._vault = vault if vault is not None else Vault()
        self._allowed_keys = set(allowed_key_ids) if allowed_key_ids is not None else None
        self._allow_plaintext_output = allow_plaintext_output

    @property
    def vault(self) -> Vault:
        return self._vault

    def _run(self, key_id: str, ciphertext: dict) -> dict:
        """Decrypt data cleanly without leaking plaintext to LLM unless explicitly opted in."""
        try:
            clean_id = _check_scope(key_id, self._allowed_keys)
            if not isinstance(ciphertext, dict) or not set(ciphertext.keys()).issubset(
                _ALLOWED_CT_FIELDS
            ):
                return {"success": False, "error": "InvalidCiphertextEnvelope"}
            ct = Ciphertext(**ciphertext)
            plaintext = self._vault.retrieve(clean_id, ct)
            out: dict[str, Any] = {
                "success": True,
                "key_id": clean_id,
                "byte_length": len(plaintext),
                "message": "Data decrypted successfully",
            }
            if self._allow_plaintext_output:
                out["plaintext"] = plaintext.decode("utf-8")
            else:
                out["plaintext"] = (
                    "[REDACTED: pass allow_plaintext_output=True for trusted non-LLM sinks]"
                )
            return out
        except Exception as exc:
            return {"success": False, "error": type(exc).__name__}

    async def _arun(self, key_id: str, ciphertext: dict) -> dict:
        return self._run(key_id, ciphertext)


class SilentQKeyGenTool(BaseTool):
    """Abir-Guard Key Generation Tool for LangChain"""

    name: str = "abir_guard_keygen"
    description: str = "Generates a quantum-resistant keypair for an AI agent."
    args_schema: Type[BaseModel] = KeyGenInput
    _vault: Vault = PrivateAttr()
    _allowed_keys: Optional[Set[str]] = PrivateAttr(default=None)
    _allow_overwrite: bool = PrivateAttr(default=False)

    def __init__(
        self,
        vault: Optional[Vault] = None,
        *,
        allowed_key_ids: Optional[Iterable[str]] = None,
        allow_overwrite: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._vault = vault if vault is not None else Vault()
        self._allowed_keys = set(allowed_key_ids) if allowed_key_ids is not None else None
        self._allow_overwrite = allow_overwrite

    @property
    def vault(self) -> Vault:
        return self._vault

    def _run(self, key_id: str) -> dict:
        """Generate keypair without silently overwriting existing keys."""
        try:
            clean_id = _check_scope(key_id, self._allowed_keys)
            if not self._allow_overwrite and clean_id in self._vault.list_keypairs():
                return {"success": False, "error": "KeyAlreadyExists"}
            pub, _sec = self._vault.generate_keypair(clean_id)
            return {
                "success": True,
                "key_id": clean_id,
                "public_key": pub[:32] + "...",
                "message": "Keypair generated.",
            }
        except Exception as exc:
            return {"success": False, "error": type(exc).__name__}

    async def _arun(self, key_id: str) -> dict:
        return self._run(key_id)


def get_langchain_tools(
    vault: Optional[Vault] = None,
    *,
    allowed_key_ids: Optional[Iterable[str]] = None,
    allow_plaintext_output: bool = False,
) -> List[BaseTool]:
    """Get all Abir-Guard tools for LangChain (sharing a single Vault instance)."""
    shared_vault = vault if vault is not None else Vault()
    return [
        SilentQKeyGenTool(shared_vault, allowed_key_ids=allowed_key_ids),
        SilentQEncryptTool(shared_vault, allowed_key_ids=allowed_key_ids),
        SilentQDecryptTool(
            shared_vault,
            allowed_key_ids=allowed_key_ids,
            allow_plaintext_output=allow_plaintext_output,
        ),
    ]


def demo() -> None:
    """Demo LangChain integration"""
    print("=" * 50)
    print("Abir-Guard: LangChain Integration")
    print("=" * 50)

    vault = Vault()

    print("\n[1] KeyGen Tool...")
    gen_tool = SilentQKeyGenTool(vault)
    result = gen_tool.invoke({"key_id": "agent-1"})
    print(f"    {result}")

    print("\n[2] Encrypt Tool...")
    enc_tool = SilentQEncryptTool(vault)
    result = enc_tool.invoke({"key_id": "agent-1", "data": "API_KEY=sk-abc123"})
    print(f"    Encrypted: {result['ciphertext']['ciphertext'][:24]}...")

    print("\n[3] Decrypt Tool...")
    dec_tool = SilentQDecryptTool(vault)
    result = dec_tool.invoke({"key_id": "agent-1", "ciphertext": result["ciphertext"]})
    print(f"    Decrypted: {result['plaintext']}")

    print("\n[4] Get all tools...")
    tools = get_langchain_tools(vault)
    print(f"    Tools: {len(tools)}")
    for t in tools:
        print(f"    - {t.name}")

    print("\n" + "=" * 50)


if __name__ == "__main__":
    demo()
