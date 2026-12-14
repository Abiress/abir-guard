# Migration Guide: v4.2.x to v4.3.0 (Hybrid ML-KEM-1024 + X25519 Default)

**Project:** Abir Guard (pre-audit open-source toolkit)  
**Target Release:** `v4.3.0`  

## Summary of Breaking Behavioral Change

In `v4.3.0`, `Vault()` and `McpServer()` change their default key establishment parameter from classical X25519 (`use_pq=False`) to **Hybrid ML-KEM-1024 + X25519 (`use_pq=True`, `require_pq=False`)**.

- If `pqcrypto` is installed, new `Vault.store()` envelopes establish per-message shared secrets with Hybrid ML-KEM-1024 + X25519.
- If `pqcrypto` is absent on the host and `require_pq` was not set, `Vault()` falls back to X25519 with a loud `UserWarning` instead of crashing legacy environments; set `profile="ABIR-GUARD-HYBRID"` or `Vault(require_pq=True)` to **fail closed** when `pqcrypto` is missing.
- Explicit classical mode (`Vault(use_pq=False)`) remains supported as a temporary opt-in and emits a loud non-quantum-safe warning.

## Envelope Format Versioning (`v1` -> `v2`)

- **New ciphertexts (`v2`):** `envelope_version = 2` binds `key_id`, `key_version`, `kem_ciphertext`, and `v` into AES-256-GCM AAD, and classical X25519 HKDF binds recipient and ephemeral public keys (`Abir-Guard-X25519-KEM-v2|...`).
- **Existing ciphertexts (`v1`):** Serialized ciphertexts without `envelope_version` default to `envelope_version = 1` and continue to decrypt seamlessly.

## Zero-Downtime Ciphertext Migration (`Vault.migrate_ciphertext`)

```python
from abir_guard import Vault

legacy_vault = Vault(use_pq=False)
legacy_vault.generate_keypair("agent-key")
old_ct = legacy_vault.store("agent-key", b"persistent-secret")

hybrid_vault = Vault(profile="ABIR-GUARD-HYBRID")
hybrid_vault.generate_keypair("agent-key")
new_ct = legacy_vault.migrate_ciphertext(hybrid_vault, "agent-key", old_ct)
assert new_ct.envelope_version == 2
assert hybrid_vault.retrieve("agent-key", new_ct) == b"persistent-secret"
```
