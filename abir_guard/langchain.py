"""
Abir-Guard LangChain Integration
Use Abir-Guard as a LangChain tool
"""

from typing import Any, List, Optional, Type

try:
    from langchain.tools import BaseTool
    from pydantic import BaseModel, Field, PrivateAttr
except ImportError:
    raise ImportError(
        "langchain and pydantic are required for LangChain integration. "
        "Install with: pip install 'abir-guard[langchain]'"
    )

from . import Ciphertext, Vault


class EncryptInput(BaseModel):
    """Input for encrypt tool"""

    key_id: str = Field(description="Unique identifier for the encryption key")
    data: str = Field(description="Sensitive data to encrypt")


class DecryptInput(BaseModel):
    """Input for decrypt tool"""

    key_id: str = Field(description="Key identifier used during encryption")
    ciphertext: dict = Field(description="Ciphertext from encrypt response")


class KeyGenInput(BaseModel):
    """Input for key generation tool"""

    key_id: str = Field(description="Unique identifier for the new keypair")


class SilentQEncryptTool(BaseTool):
    """Abir-Guard Encryption Tool for LangChain"""

    name: str = "abir_guard_encrypt"
    description: str = "Encrypts data with quantum-resistant encryption for protecting secrets."
    args_schema: Type[BaseModel] = EncryptInput
    _vault: Vault = PrivateAttr()

    def __init__(self, vault: Optional[Vault] = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._vault = vault if vault is not None else Vault()

    @property
    def vault(self) -> Vault:
        return self._vault

    def _run(self, key_id: str, data: str) -> dict:
        """Encrypt data"""
        ct = self._vault.store(key_id, data.encode())

        return {
            "success": True,
            "key_id": key_id,
            "ciphertext": {
                "nonce": ct.nonce,
                "ciphertext": ct.ciphertext,
                "auth_tag": ct.auth_tag,
            },
            "message": "Data encrypted successfully",
        }

    async def _arun(self, key_id: str, data: str) -> dict:
        return self._run(key_id, data)


class SilentQDecryptTool(BaseTool):
    """Abir-Guard Decryption Tool for LangChain"""

    name: str = "abir_guard_decrypt"
    description: str = "Decrypts Abir-Guard encrypted data."
    args_schema: Type[BaseModel] = DecryptInput
    _vault: Vault = PrivateAttr()

    def __init__(self, vault: Optional[Vault] = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._vault = vault if vault is not None else Vault()

    @property
    def vault(self) -> Vault:
        return self._vault

    def _run(self, key_id: str, ciphertext: dict) -> dict:
        """Decrypt data"""
        ct = Ciphertext(**ciphertext)
        plaintext = self._vault.retrieve(key_id, ct)

        return {
            "success": True,
            "key_id": key_id,
            "plaintext": plaintext.decode(),
            "message": "Data decrypted successfully",
        }

    async def _arun(self, key_id: str, ciphertext: dict) -> dict:
        return self._run(key_id, ciphertext)


class SilentQKeyGenTool(BaseTool):
    """Abir-Guard Key Generation Tool for LangChain"""

    name: str = "abir_guard_keygen"
    description: str = "Generates a quantum-resistant keypair for an AI agent."
    args_schema: Type[BaseModel] = KeyGenInput
    _vault: Vault = PrivateAttr()

    def __init__(self, vault: Optional[Vault] = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._vault = vault if vault is not None else Vault()

    @property
    def vault(self) -> Vault:
        return self._vault

    def _run(self, key_id: str) -> dict:
        """Generate keypair"""
        pub, _sec = self._vault.generate_keypair(key_id)

        return {
            "success": True,
            "key_id": key_id,
            "public_key": pub[:32] + "...",
            "message": "Keypair generated. Keep secret_key secure!",
        }

    async def _arun(self, key_id: str) -> dict:
        return self._run(key_id)


def get_langchain_tools(vault: Optional[Vault] = None) -> List[BaseTool]:
    """
    Get all Abir-Guard tools for LangChain (sharing a single Vault instance).

    Usage:
        from abir_guard.langchain import get_langchain_tools

        tools = get_langchain_tools()
        agent = Agent(tools=tools)
    """
    shared_vault = vault if vault is not None else Vault()
    return [
        SilentQKeyGenTool(shared_vault),
        SilentQEncryptTool(shared_vault),
        SilentQDecryptTool(shared_vault),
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
