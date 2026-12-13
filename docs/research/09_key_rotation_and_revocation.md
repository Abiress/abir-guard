# Cryptographic Key Rotation and Revocation

**Organization:** Artificial Quantum Dyson Intelligence Private Limited ([AQDI](https://aqdi.world)), India · **Author:** Abir Maheshwari  
**Repository:** https://github.com/Abiress/abir-guard

---

## Lifecycle Guarantees: Versioning Without Data Loss

Key rotation must retire aging active keys without rendering legitimate historical ciphertexts unreadable, whereas key revocation must immediately block decryption and new encryption for compromised key IDs.

Abir Guard separates these two transitions inside [abir_guard/\_\_init\_\_.py](../../abir_guard/__init__.py) and [sdk/go/abirguard.go](../../sdk/go/abirguard.go):

1. **Key-Versioned Encryption (`Ciphertext.key_id`, `Ciphertext.key_version`):** Rotating a key increments `self._active_version[key_id]`, generates new classical/PQ key material, and retains historical secret versions inside `_key_versions` and `_kem_secret_versions`.
2. **Thread-Safe & Concurrent Rotation:** Concurrent encryption and automatic rotation under high contention pass concurrency stress tests in [tests/test_adversarial_v36.py](../../tests/test_adversarial_v36.py) without corrupting historical ciphertext lookup.
3. **Tamper-Evident Revocation (`revocation.py`, `src/revocation.rs`):** Both Python and Rust CRLs authenticate entries using length-prefixed `HMAC-SHA256` with constant-time verification and zero empty-signature bypasses. Calling `Vault.revoke_key()` purges all retained versions for that `key_id` and blocks future `store()`/`retrieve()` calls.

See [examples/quick_start.py](../../examples/quick_start.py) for an executable lifecycle demonstration.
