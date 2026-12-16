//! Abir-Guard Persistent Vault (Rust)
//!
//! Encrypted file-based key storage for CLI persistence.
//! Keys are encrypted with AES-256-GCM and stored in `~/.abir_guard/keys.enc`.
//! ML-DSA signing keys stored in `~/.abir_guard/mldsa_keys.enc`.
//!
//! Security:
//! - Master key derived from passphrase via Argon2id (OWASP recommended)
//! - AES-256-GCM encryption per-save
//! - Salt stored alongside encrypted blob
//! - File not created until first save

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::kdf;
use crate::ml_dsa::MldsaKeypair;
use crate::quantum_kernel::{Ciphertext, Vault};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};

const VAULT_DIR: &str = ".abir_guard";
const KEYS_FILE: &str = "keys.enc";
const MLDSA_KEYS_FILE: &str = "mldsa_keys.enc";

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredKey {
    key_id: String,
    public_key: String,
    secret_key: String,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredMldsaKey {
    key_id: String,
    signing_key_b64: String,
    verifying_key_b64: String,
}

/// Encrypt data with AES-256-GCM
fn encrypt_data(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("Valid key");
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).expect("Failed to get random nonce");
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ct = cipher.encrypt(nonce, data).expect("Encryption failed");

    // Output: nonce(12) + ciphertext
    let mut result = Vec::with_capacity(12 + ct.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ct);
    result
}

/// Decrypt data with AES-256-GCM
fn decrypt_data(blob: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    if blob.len() < 12 + 16 {
        return Err("Encrypted blob too short".to_string());
    }

    let nonce_bytes = &blob[..12];
    let ct = &blob[12..];

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
    let nonce = Nonce::from_slice(nonce_bytes);

    cipher
        .decrypt(nonce, ct)
        .map_err(|e| format!("Decryption failed: {}", e))
}

/// Load Vault with persisted keys, returning an explicit error if the file
/// exists but cannot be decrypted (prevents accidental overwrite on wrong passphrase).
pub fn load_vault(passphrase: &str) -> Result<Vault, String> {
    let vault = Vault::new();

    let keys_path = get_keys_path();
    if !keys_path.exists() {
        return Ok(vault);
    }

    let blob = fs::read(&keys_path).map_err(|e| format!("Failed to read vault: {}", e))?;

    // Format: salt(16) + nonce(12) + ciphertext + GCM_tag(16)
    if blob.len() < kdf::SALT_LENGTH + 12 + 16 {
        return Err("Corrupt vault file: too short".to_string());
    }

    let salt = &blob[..kdf::SALT_LENGTH];
    let encrypted_blob = &blob[kdf::SALT_LENGTH..];

    let mut key = kdf::derive_key_with_salt(passphrase, salt);
    let data_res = decrypt_data(encrypted_blob, &key);
    key.zeroize();
    let mut data = data_res?;

    let stored: Vec<StoredKey> =
        serde_json::from_slice(&data).map_err(|e| format!("Corrupt vault JSON: {}", e))?;
    data.zeroize();

    for k in stored {
        vault.import_key(&k.key_id, &k.public_key, &k.secret_key)?;
    }

    Ok(vault)
}

/// Get or create a Vault with persisted keys loaded
pub fn get_vault(passphrase: &str) -> Vault {
    load_vault(passphrase).unwrap_or_else(|_| Vault::new())
}

/// Persist all keys from vault to disk (encrypted with Argon2id-derived key) atomically with 0o600
pub fn persist(vault: &Vault, passphrase: &str) -> Result<(), String> {
    let keys_path = get_keys_path();

    if let Some(parent) = keys_path.parent() {
        ensure_secure_dir_0700(parent)?;
    }

    let exported = vault.export_keys();
    let stored_keys: Vec<StoredKey> = exported
        .into_iter()
        .map(|(key_id, public_key, secret_key)| StoredKey {
            key_id,
            public_key,
            secret_key,
        })
        .collect();

    let mut data = serde_json::to_vec(&stored_keys).map_err(|e| e.to_string())?;
    let (mut key, salt) = kdf::derive_key(passphrase, None);
    let encrypted = encrypt_data(&data, &key);
    key.zeroize();
    data.zeroize();

    let mut blob = Vec::with_capacity(kdf::SALT_LENGTH + encrypted.len());
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&encrypted);

    write_secure_0600(&keys_path, &blob)
}

fn ensure_secure_dir_0700(dir: &std::path::Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn get_keys_path() -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    home.join(VAULT_DIR).join(KEYS_FILE)
}

fn get_mldsa_keys_path() -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    home.join(VAULT_DIR).join(MLDSA_KEYS_FILE)
}

/// Return true if persistent ML-DSA key storage already exists on disk.
pub fn mldsa_keys_exist() -> bool {
    get_mldsa_keys_path().exists()
}

fn write_secure_0600(path: &PathBuf, blob: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_secure_dir_0700(parent)?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("vault"),
        std::process::id()
    );
    let tmp_path = path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join(tmp_name);
    let _ = fs::remove_file(&tmp_path);

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600);
        opts.custom_flags(libc_no_follow());
        let mut f = opts.open(&tmp_path).map_err(|e| e.to_string())?;
        f.write_all(blob).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    {
        let mut f = opts.open(&tmp_path).map_err(|e| e.to_string())?;
        f.write_all(blob).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        e.to_string()
    })?;
    Ok(())
}

#[cfg(unix)]
fn libc_no_follow() -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0x20000 // O_NOFOLLOW
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        0x0100 // O_NOFOLLOW
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        0
    }
}

/// Encrypt data and persist the vault (saves new auto-generated keys)
pub fn store_encrypted(
    vault: &Vault,
    key_id: &str,
    plaintext: &[u8],
    passphrase: &str,
) -> Result<Ciphertext, String> {
    let ct = vault.store(key_id.as_bytes(), plaintext)?;
    persist(vault, passphrase)?;
    Ok(ct)
}

/// Decrypt data (ensures keys are loaded)
pub fn retrieve_decrypted(
    vault: &Vault,
    key_id: &str,
    ct: &Ciphertext,
    passphrase: &str,
) -> Result<Vec<u8>, String> {
    load_additional_keys(vault, passphrase)?;
    vault.retrieve(key_id.as_bytes(), ct)
}

fn load_additional_keys(vault: &Vault, passphrase: &str) -> Result<(), String> {
    let keys_path = get_keys_path();
    if !keys_path.exists() {
        return Ok(());
    }

    let blob = fs::read(&keys_path).map_err(|e| format!("Failed to read vault: {}", e))?;

    if blob.len() < kdf::SALT_LENGTH + 12 + 16 {
        return Err("Corrupt vault file: too short".to_string());
    }

    let salt = &blob[..kdf::SALT_LENGTH];
    let encrypted_blob = &blob[kdf::SALT_LENGTH..];

    let mut key = kdf::derive_key_with_salt(passphrase, salt);
    let data_res = decrypt_data(encrypted_blob, &key);
    key.zeroize();
    let mut data = data_res?;

    let stored: Vec<StoredKey> =
        serde_json::from_slice(&data).map_err(|e| format!("Corrupt vault JSON: {}", e))?;
    data.zeroize();

    let existing = vault.list_keypairs();
    for k in stored {
        if !existing.contains(&k.key_id) {
            vault.import_key(&k.key_id, &k.public_key, &k.secret_key)?;
        }
    }
    Ok(())
}

/// Persist ML-DSA keypairs to disk (encrypted with Argon2id-derived key)
pub fn persist_mldsa_keys(
    keypairs: &[(String, MldsaKeypair)],
    passphrase: &str,
) -> Result<(), String> {
    let keys_path = get_mldsa_keys_path();

    if let Some(parent) = keys_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    let stored: Vec<StoredMldsaKey> = keypairs
        .iter()
        .map(|(key_id, kp)| StoredMldsaKey {
            key_id: key_id.clone(),
            signing_key_b64: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &kp.signing_key,
            ),
            verifying_key_b64: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &kp.verifying_key,
            ),
        })
        .collect();

    let mut data = serde_json::to_vec(&stored).map_err(|e| e.to_string())?;
    let (mut key, salt) = kdf::derive_key(passphrase, None);
    let encrypted = encrypt_data(&data, &key);
    data.zeroize();
    key.zeroize();

    let mut blob = Vec::with_capacity(kdf::SALT_LENGTH + encrypted.len());
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&encrypted);

    write_secure_0600(&keys_path, &blob)
}

/// Load ML-DSA keypairs from disk
pub fn load_mldsa_keys(passphrase: &str) -> Result<Vec<(String, MldsaKeypair)>, String> {
    let keys_path = get_mldsa_keys_path();
    if !keys_path.exists() {
        return Err("ML-DSA keys file not found".to_string());
    }

    let blob = fs::read(&keys_path).map_err(|e| e.to_string())?;

    if blob.len() < kdf::SALT_LENGTH + 12 + 16 {
        return Err("Encrypted blob too short".to_string());
    }

    let salt = &blob[..kdf::SALT_LENGTH];
    let encrypted_blob = &blob[kdf::SALT_LENGTH..];

    let mut key = kdf::derive_key_with_salt(passphrase, salt);
    let data_res = decrypt_data(encrypted_blob, &key);
    key.zeroize();
    let mut data = data_res?;

    let stored: Vec<StoredMldsaKey> =
        serde_json::from_slice(&data).map_err(|e| format!("Failed to deserialize: {}", e))?;
    data.zeroize();

    let keypairs: Result<Vec<_>, _> = stored
        .into_iter()
        .map(|sk| {
            let signing_key = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                &sk.signing_key_b64,
            )
            .map_err(|e| e.to_string())?;
            let verifying_key = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                &sk.verifying_key_b64,
            )
            .map_err(|e| e.to_string())?;
            Ok((
                sk.key_id.clone(),
                MldsaKeypair {
                    signing_key,
                    verifying_key,
                },
            ))
        })
        .collect();

    keypairs
}

/// Sign data with ML-DSA using vault-stored keys
pub fn sign_with_vault(key_id: &str, data: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    let keypairs = load_mldsa_keys(passphrase)?;
    let (_, kp) = keypairs
        .iter()
        .find(|(id, _)| id == key_id)
        .ok_or_else(|| format!("ML-DSA key '{}' not found", key_id))?;

    crate::ml_dsa::sign(data, &kp.signing_key).map_err(|e| format!("Signing failed: {}", e))
}

/// Verify data with ML-DSA using vault-stored keys
pub fn verify_with_vault(
    key_id: &str,
    data: &[u8],
    signature: &[u8],
    passphrase: &str,
) -> Result<bool, String> {
    let keypairs = load_mldsa_keys(passphrase)?;
    let (_, kp) = keypairs
        .iter()
        .find(|(id, _)| id == key_id)
        .ok_or_else(|| format!("ML-DSA key '{}' not found", key_id))?;

    crate::ml_dsa::verify(data, signature, &kp.verifying_key)
        .map_err(|e| format!("Verification failed: {}", e))
}

/// List stored ML-DSA key IDs
pub fn list_mldsa_keys(passphrase: &str) -> Result<Vec<String>, String> {
    let keypairs = load_mldsa_keys(passphrase)?;
    Ok(keypairs.into_iter().map(|(id, _)| id).collect())
}
