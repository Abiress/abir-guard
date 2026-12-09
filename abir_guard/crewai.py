"""
Abir-Guard CrewAI Integration
Use Abir-Guard as a CrewAI tool
"""

import json
from typing import Any, List, Optional, Union

from . import Ciphertext, Vault


def _get_base_tool_class() -> Any:
    """Lazily import CrewAI BaseTool to handle version differences"""
    try:
        from crewai.tools import BaseTool

        return BaseTool
    except ImportError:
        try:
            from crewai_tools import BaseTool

            return BaseTool
        except ImportError:
            raise ImportError(
                "crewai or crewai-tools is required. Install with: pip install crewai"
            )


class EncryptCrewTool(_get_base_tool_class()):  # type: ignore[misc]
    """CrewAI Encrypt Tool"""

    name: str = "abir_guard_encrypt"
    description: str = "Encrypts data with quantum-resistant encryption."

    def __init__(self, vault: Optional[Vault] = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        object.__setattr__(self, "_vault", vault if vault is not None else Vault())

    @property
    def vault(self) -> Vault:
        return object.__getattribute__(self, "_vault")  # type: ignore[no-any-return]

    def _run(self, key_id: str, data: str) -> str:
        """Encrypt data and return complete JSON ciphertext envelope."""
        key_id = key_id.strip()
        if not key_id:
            return "Error: key_id is required"
        ct = self.vault.store(key_id, data.encode())
        return json.dumps(
            {
                "nonce": ct.nonce,
                "ciphertext": ct.ciphertext,
                "auth_tag": ct.auth_tag,
            }
        )


class DecryptCrewTool(_get_base_tool_class()):  # type: ignore[misc]
    """CrewAI Decrypt Tool"""

    name: str = "abir_guard_decrypt"
    description: str = "Decrypts Abir-Guard encrypted data."

    def __init__(self, vault: Optional[Vault] = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        object.__setattr__(self, "_vault", vault if vault is not None else Vault())

    @property
    def vault(self) -> Vault:
        return object.__getattribute__(self, "_vault")  # type: ignore[no-any-return]

    def _run(self, key_id: str, ciphertext: Union[dict, str]) -> str:
        """Decrypt data from dict or JSON string."""
        try:
            payload = json.loads(ciphertext) if isinstance(ciphertext, str) else ciphertext
            ct = Ciphertext(**payload)
            plaintext = self.vault.retrieve(key_id, ct)
            return f"Decrypted: {plaintext.decode()}"
        except Exception as e:
            return f"Decryption failed: {e}"


class KeyGenCrewTool(_get_base_tool_class()):  # type: ignore[misc]
    """CrewAI KeyGen Tool"""

    name: str = "abir_guard_keygen"
    description: str = (
        "Generate a new Abir-Guard encryption key. Input: key_id (str). Output: success message."
    )

    def __init__(self, vault: Optional[Vault] = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        object.__setattr__(self, "_vault", vault if vault is not None else Vault())

    @property
    def vault(self) -> Vault:
        return object.__getattribute__(self, "_vault")  # type: ignore[no-any-return]

    def _run(self, key_id: str) -> str:
        """Generate keypair"""
        try:
            pub, _sec = self.vault.generate_keypair(key_id)
            return f"Keypair generated for {key_id}. Public key: {pub[:20]}..."
        except Exception as e:
            return f"Key generation failed: {e}"


def get_crewai_tools(vault: Optional[Vault] = None) -> List[Any]:
    """
    Get all Abir-Guard tools for CrewAI (sharing a single Vault instance).

    Usage:
        from abir_guard.crewai import get_crewai_tools

        tools = get_crewai_tools()
        agent = Agent(tools=tools)
    """
    shared_vault = vault if vault is not None else Vault()
    return [
        KeyGenCrewTool(shared_vault),
        EncryptCrewTool(shared_vault),
        DecryptCrewTool(shared_vault),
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
