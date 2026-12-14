# Encrypted Key Lifecycle & Storage Architecture

**Project:** Abir Guard (pre-audit open-source toolkit)  

## Backend Precedence (Hardware First)

1. **Primary — PKCS#11 / Hardware Security Module (HSM) & TPM 2.0:**
   - `HSMKeyStore(backend="pkcs11", pkcs11_session=...)` (`abir_guard/abir_hsm.py`) enforces fail-closed HSM session usage (no silent file fallback).
   - `TPM2Sealer.production_factory(allow_simulated=False)` (`abir_guard/tpm2_seal.py`) requires hardware `/dev/tpmrm0` / `tpm2-tools` and fails closed when unavailable.
2. **Secondary — Cloud KMS & HashiCorp Vault Transit:**
   - `CloudKmsEnvelope` (`abir_guard/cloud_kms.py`) wraps data keys via AWS KMS / GCP KMS; `VaultTransitClient` (`abir_guard/hashicorp_vault.py`) delegates wrap/unwrap over HTTPS (with scheme allow-listing).
3. **Local Encrypted Persistence (Workstation / Edge):**
   - `EncryptedVault` (`abir_guard/crypto_store.py`) and `abir-guard init` (`abir_guard/cli_files.py`) derive KEKs via **Argon2id (`t=3, m=64 MiB, p=2`)** with CSPRNG 128-bit salts and wrap keys under **AES-256-GCM**.

## Lifecycle Phases

| Phase | Mechanism | Verification |
|---|---|---|
| **Generation** | OS CSPRNG (`secrets.token_bytes`, `getrandom`) + `MLKEM1024`/`HybridKem` + `validate_key_id()` | Covered by `test_abir_guard.py`, `test_adversarial_v36.py` |
| **Backup** | `init_local_vault` prints Base32 recovery key; `MultiAgentKeySharing` splits shares via 521-bit Shamir (`shamir.rs` uses GF(251) base-251 pairs) | Offline operator storage mandatory |
| **Rotation** | `KeyRotationManager` triggers time/usage rotation; `Vault` retains prior `(key_id, key_version)` secrets so historical `v1`/`v2` ciphertexts stay readable | `test_auto_rotation_preserves_prior_ciphertext_retrieval` |
| **Migration** | `Vault.migrate_ciphertext(target_vault, key_id, ct)` upgrades profile/envelope version without downtime | Tested in `test_p2_readiness.py` |
| **Revocation & Destruction** | `Vault.revoke_key()` writes HMAC-SHA256 CRL entry (`RevocationList`), deletes all retained versions via `remove_keypair()`, and clears memory cache | Blocks future `store()`/`retrieve()` + broker capability tokens immediately |
