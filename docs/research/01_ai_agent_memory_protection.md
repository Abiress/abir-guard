# Why AI Agents Need Cryptographic Memory Protection

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari  
**Repository:** https://github.com/Abiress/abir-guard

---

## Problem Statement

Autonomous AI agents persist tool credentials, database strings, OAuth tokens, and private user state across vector stores, checkpoint files, scratchpads, and multi-turn MCP tool payloads. When plaintext secrets reside inside prompt context or unencrypted memory buffers:

1. Prompt injection attacks can instruct a tool-calling agent to echo or exfiltrate stored tokens.
2. Telemetry logs, crash dumps, and external LLM APIs retain sensitive artifacts outside the host security boundary.
3. Multi-tenant agent runtimes risk cross-session disclosure unless keys are tenant-isolated (`rbac.py`) and bound to explicit key versions.

## Abir Guard Memory-Isolation Design

In [abir_guard/\_\_init\_\_.py](../../abir_guard/__init__.py), `Vault` isolates secrets behind an authenticated encryption boundary:

- **Per-Message Ephemeral Key Establishment:** `Vault.store()` derives a fresh `AES-256-GCM` key per ciphertext via `HKDF-SHA256` (`salt="Abir-Guard-Hybrid-2026"`, `info="aes-key"`) using an ephemeral X25519 exchange or hybrid `ML-KEM-1024 + X25519` encapsulation (`use_pq=True`).
- **Fail-Closed Verification Gates:** `Vault.retrieve()` enforces CRL membership (`revocation.py`) and re-raises attestation verification rejections before any decryption path executes.
- **Canary Honeypots & Defense-in-Depth Input Inspection:** `Vault.add_canary()` detects unauthorized key probing, while `PromptInjectionShield` (`prompt_injection_shield.py`) flags secret-dumping directives prior to tool execution.

## Reproducible Example

```python
from abir_guard import Vault

vault = Vault(profile="ABIR-GUARD-STANDARD")
vault.generate_keypair("agent-mem")
sealed = vault.store("agent-mem", b"OPENAI_API_KEY=sk-example")
assert vault.retrieve("agent-mem", sealed) == b"OPENAI_API_KEY=sk-example"
```

## Limitations

Cryptographic memory protection in user space cannot defend against a compromised host OS kernel reading process memory pages; see [THREAT_MODEL.md](../../THREAT_MODEL.md).
