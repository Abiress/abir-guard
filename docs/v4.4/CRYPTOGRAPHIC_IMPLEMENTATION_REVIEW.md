# Cryptographic Implementation Review (Workstream A)

**Target:** Abir Guard Core Cryptography (`abir_guard/`, `src/`, `sdk/go/`, `sdk/js/`)  
**Assessment Type:** Internal Code & Cryptographic Spec Compliance Review (Type B)

---

## 1. Post-Quantum Key Establishment (`FIPS 203` ML-KEM-512/768/1024)

| Primitive | Providers (by SDK) | Status | Critical Observations & Hardening Applied |
|---|---|---|---|
| **ML-KEM-1024** | Python (`pqcrypto` / `liboqs`), Rust (`ml-kem 0.3`), Go (stdlib `crypto/mlkem`), JS (`@noble/post-quantum`) | **IMPLEMENTED AND TESTED** | Added FIPS 203 Sec 7.2 encapsulation key validation (`_validate_mlkem_ek`: exact length `1568` & all 12-bit coefficients `< 3329`), strict ciphertext/dk length validation wrapping errors into `SecurityException`, and `threading.RLock()` around stateful `pqcrypto`/`liboqs` calls. |
| **ML-KEM-512 / 768** | Python (`MLKEM512`, `MLKEM768`, `HybridKem(level=...)`), Rust (`MlKemParameterSet`), Go (`mlkem.NewDecapsulationKey768`), JS (`NoblePQCProvider`) | **IMPLEMENTED AND TESTED** | Added `level` parameterization to `HybridKem` and `PostQuantumTls`, parameter-specific HKDF fallback separation (`Abir-Guard-X25519-KEM-v2-{lvl}|`), and parameterized FIPS error messages. |
| **Hybrid X25519 + ML-KEM** | Python (`HybridKem`), Rust (`MlKem1024Kem`), Go (`HybridEncapsulate`), JS (`PQCAdapter`) | **IMPLEMENTED AND TESTED** | Fixed `HybridKem.encapsulate()` and `decapsulate()` omitting `ml_pk=b""` so actual ML-KEM public key bytes (`ml_sk[offset:offset+ek_len]` or derived fallback key) bind into `HKDF-SHA384` `derive_transcript_key()`. Note: `HybridEncryptor` defaults `ephemeral_kem=True`. |

## 2. Post-Quantum Digital Signatures (`FIPS 204` ML-DSA & `FIPS 205` SLH-DSA)

- **Python (`pqc_signatures.py`):** Supports `ML-DSA-44/65/87` and `SLH-DSA-*` via `pqcrypto` with strict failure when missing.
- **Rust (`ml_dsa.rs`, `pqc_signatures.rs`):** Backed by `fips204` (`ML-DSA-44/65/87`) and `fips205` (`SLH-DSA`).
- **Go (`sdk/go/mldsa.go`):** Backed by `cloudflare/circl`.
- **JavaScript (`sdk/js/abir_guard.js`):** Backed by `@noble/post-quantum`; fixed `PQCAdapter` partial-provider downgrade bypass and `NoblePQCProvider` prototype lookup (`hasOwnProperty`).
- **Deferred (`FIPS 206` FN-DSA):** Intentionally omitted until NIST finalizes the standard.
- **Stateful Hash-Based (`MerkleOtsSigner` / `MerkleOtsKeypair`):** Experimental; `0o600` atomic temp+`fsync`+rename persists `next_leaf` before returning signatures, `leaf_index` bounds/64-bit aliasing & tree directionality enforced in `verify()`, and `RLock` protects concurrent signing. Hardware NV counter required to prevent VM snapshot rollback reuse.

## 3. Authenticated Encryption, Hashing, KDF & Key Lifecycle

- **AEAD:** `AES-256-GCM`, `AES-256-GCM-SIV`, and `ChaCha20-Poly1305` via `cryptography` (`51.0.1`), `aes-gcm`/`aes-gcm-siv`, Go stdlib `crypto/cipher`, and Node `crypto`. Fixed `FIPSEncryptor.decrypt` missing `auth_tag == 16` check, `CipherAgilityEngine.open` missing 12B nonce + strict Base64 checks, and `ModelWeightEncryptor` insecure `"mock"` default.
- **Hashing & KDF (`hashing.py`, `kdf.rs`):** SHA-256/384/512, SHA3-256/384/512, SHAKE-128/256 (bounded `16..=65536` XOF output), optional non-NIST BLAKE3, HKDF-SHA256/384/512 (`>=16B` IKM), PBKDF2, and Argon2id. Zero `assert` statements used for security guards.
- **Key Storage & Lifecycle:** Removed Linux `/etc/machine-id` KDF fallback in `HSMKeyStore`, enforced atomic `0o600` `O_NOFOLLOW` writes across `abir_hsm.py`, `crypto_store.py`, `tpm2_seal.py`, `cli_files.py`, and Rust `persistent_vault.rs`, preserved per-key rotation limits across automatic rotations (`rotation.py`), and prevented PQ->classical downgrades in `Vault.migrate_ciphertext()`.
- **Non-FIPS / Uncertified Disclaimer:** Runtime OpenSSL FIPS module is not active; `cmvp_validated=False` and `nsa_approved=False`. Experimental entropy/watchdog checks (`LaplaceNoise`, 200ms latency watchdog) do not constitute formal constant-time / side-channel assurance.
