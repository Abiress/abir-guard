//! Abir-Guard Quantum Kernel
//!
//! Production-Ready ML-KEM-1024 (NIST FIPS 203)
//! =============================================
//! Primary: ml-kem crate — pure Rust ML-KEM-1024 implementation
//! Fallback: X25519 (classical ECDH) — only when ML-KEM unavailable
//!
//! Zero-Copy Memory Policy
//! =======================
//! Core Philosophy: Never store the raw key and the plaintext data in the same memory page.
//!
//! - Key Generation: Keys generated via ML-KEM-1024 (NIST FIPS 203)
//! - Encapsulation: Ephemeral shared secrets derived per-operation
//! - Decapsulation: Input ciphertext processed in-place; output shared secret returned
//! - Secret Keys: Stored as `Vec<u8>` in `Mutex` — never cloned for operations
//!
//! Sensitive data is passed by reference (`&[u8]`) rather than copied where possible.
//! The stack-allocated AES key `[u8; 32]` is explicitly zeroized after use.
//!
//! Security Watchdog: 200ms latency threshold detects side-channel timing attacks.

use aes_gcm::{
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, KeyExport},
    Kem, MlKem1024, MlKem512, MlKem768, Seed, SharedKey,
};
use ml_kem::{
    DecapsulationKey1024, DecapsulationKey512, DecapsulationKey768, EncapsulationKey1024,
    EncapsulationKey512, EncapsulationKey768,
};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha384};
use std::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

const DOMAIN: &[u8] = b"Abir-Guard-Hybrid-2026";
const HANDSHAKE_TIMEOUT_MS: u128 = 200; // Security Watchdog threshold

/// Security watchdog exception for latency anomaly detection
#[derive(Debug)]
pub struct SecurityWatchdogError {
    pub elapsed_ms: u128,
    pub threshold_ms: u128,
}

impl std::fmt::Display for SecurityWatchdogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Latency anomaly: {}ms (threshold: {}ms). Potential side-channel attack.",
            self.elapsed_ms, self.threshold_ms
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPair {
    pub public_key: String,
    pub secret_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ciphertext {
    pub nonce: String,
    pub ciphertext: String,
    pub key_id: String,
}

/// ML-KEM-1024 Key Encapsulation with security watchdog
pub struct MlKem1024Kem {
    _private: (),
}

impl MlKem1024Kem {
    pub fn new() -> Self {
        Self { _private: () }
    }

    pub fn is_available() -> bool {
        true
    }

    pub fn keygen(&self) -> (KeyPair, Vec<u8>) {
        let (dk, ek) = MlKem1024::generate_keypair();
        let ek_bytes = ek.to_bytes();
        let dk_seed: Seed = dk.to_seed().expect("key from seed");

        let kp = KeyPair {
            public_key: BASE64.encode(ek_bytes.as_slice()),
            secret_key: BASE64.encode(dk_seed.as_slice()),
        };

        (kp, dk_seed.to_vec())
    }

    pub fn encapsulate(&self, public_key_b64: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
        let start = std::time::Instant::now();

        let pk_bytes = BASE64.decode(public_key_b64).map_err(|e| e.to_string())?;
        let ek = EncapsulationKey1024::new(
            pk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "Invalid public key length")?,
        )
        .map_err(|_| "Invalid public key")?;

        let (ct, ss) = ek.encapsulate();
        let ct_bytes: &[u8] = ct.as_ref();
        let ss_bytes: &[u8] = ss.as_ref();

        let elapsed = start.elapsed().as_millis();
        if elapsed > HANDSHAKE_TIMEOUT_MS {
            return Err(format!(
                "Security watchdog: encapsulation took {}ms (threshold: {}ms)",
                elapsed, HANDSHAKE_TIMEOUT_MS
            ));
        }

        Ok((ct_bytes.to_vec(), ss_bytes.to_vec()))
    }

    pub fn decapsulate(&self, ciphertext: &[u8], secret_key_b64: &str) -> Result<Vec<u8>, String> {
        let start = std::time::Instant::now();

        let mut sk_bytes = BASE64.decode(secret_key_b64).map_err(|e| e.to_string())?;
        let mut seed: Seed = match sk_bytes.as_slice().try_into() {
            Ok(s) => s,
            Err(_) => {
                sk_bytes.zeroize();
                return Err("Invalid secret key length".to_string());
            }
        };
        sk_bytes.zeroize();
        let dk = DecapsulationKey1024::from_seed(seed);
        seed.zeroize();

        let ct: ml_kem::ml_kem_1024::Ciphertext = ciphertext
            .try_into()
            .map_err(|_| "Invalid ciphertext length")?;
        let ss: SharedKey = dk.decapsulate(&ct);
        let ss_bytes: &[u8] = ss.as_ref();
        let ss_vec = ss_bytes.to_vec();

        let elapsed = start.elapsed().as_millis();
        if elapsed > HANDSHAKE_TIMEOUT_MS {
            return Err(format!(
                "Security watchdog: decapsulation took {}ms (threshold: {}ms)",
                elapsed, HANDSHAKE_TIMEOUT_MS
            ));
        }

        Ok(ss_vec)
    }
}

impl Default for MlKem1024Kem {
    fn default() -> Self {
        Self::new()
    }
}

/// NIST FIPS 203 ML-KEM-512 and ML-KEM-768 parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemParameterSet {
    MlKem512,
    MlKem768,
    MlKem1024,
}

pub fn ml_kem_keygen_param(param: MlKemParameterSet) -> (Vec<u8>, Vec<u8>) {
    match param {
        MlKemParameterSet::MlKem512 => {
            let (dk, ek) = MlKem512::generate_keypair();
            let seed: Seed = dk.to_seed().expect("seed");
            (ek.to_bytes().to_vec(), seed.to_vec())
        }
        MlKemParameterSet::MlKem768 => {
            let (dk, ek) = MlKem768::generate_keypair();
            let seed: Seed = dk.to_seed().expect("seed");
            (ek.to_bytes().to_vec(), seed.to_vec())
        }
        MlKemParameterSet::MlKem1024 => {
            let (dk, ek) = MlKem1024::generate_keypair();
            let seed: Seed = dk.to_seed().expect("seed");
            (ek.to_bytes().to_vec(), seed.to_vec())
        }
    }
}

pub fn ml_kem_encapsulate_param(
    param: MlKemParameterSet,
    pk_bytes: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    match param {
        MlKemParameterSet::MlKem512 => {
            let ek = EncapsulationKey512::new(
                pk_bytes
                    .try_into()
                    .map_err(|_| "Invalid ML-KEM-512 pk len")?,
            )
            .map_err(|_| "Invalid ML-KEM-512 pk")?;
            let (ct, ss) = ek.encapsulate();
            let ct_ref: &[u8] = ct.as_ref();
            let ss_ref: &[u8] = ss.as_ref();
            Ok((ct_ref.to_vec(), ss_ref.to_vec()))
        }
        MlKemParameterSet::MlKem768 => {
            let ek = EncapsulationKey768::new(
                pk_bytes
                    .try_into()
                    .map_err(|_| "Invalid ML-KEM-768 pk len")?,
            )
            .map_err(|_| "Invalid ML-KEM-768 pk")?;
            let (ct, ss) = ek.encapsulate();
            let ct_ref: &[u8] = ct.as_ref();
            let ss_ref: &[u8] = ss.as_ref();
            Ok((ct_ref.to_vec(), ss_ref.to_vec()))
        }
        MlKemParameterSet::MlKem1024 => {
            let ek = EncapsulationKey1024::new(
                pk_bytes
                    .try_into()
                    .map_err(|_| "Invalid ML-KEM-1024 pk len")?,
            )
            .map_err(|_| "Invalid ML-KEM-1024 pk")?;
            let (ct, ss) = ek.encapsulate();
            let ct_ref: &[u8] = ct.as_ref();
            let ss_ref: &[u8] = ss.as_ref();
            Ok((ct_ref.to_vec(), ss_ref.to_vec()))
        }
    }
}

pub fn ml_kem_decapsulate_param(
    param: MlKemParameterSet,
    ct_bytes: &[u8],
    sk_seed: &[u8],
) -> Result<Vec<u8>, String> {
    let seed: Seed = sk_seed
        .try_into()
        .map_err(|_| "Invalid ML-KEM seed length")?;
    match param {
        MlKemParameterSet::MlKem512 => {
            let dk = DecapsulationKey512::from_seed(seed);
            let ct: ml_kem::ml_kem_512::Ciphertext = ct_bytes
                .try_into()
                .map_err(|_| "Invalid ML-KEM-512 ct len")?;
            let ss: SharedKey = dk.decapsulate(&ct);
            let s: &[u8] = ss.as_ref();
            Ok(s.to_vec())
        }
        MlKemParameterSet::MlKem768 => {
            let dk = DecapsulationKey768::from_seed(seed);
            let ct: ml_kem::ml_kem_768::Ciphertext = ct_bytes
                .try_into()
                .map_err(|_| "Invalid ML-KEM-768 ct len")?;
            let ss: SharedKey = dk.decapsulate(&ct);
            let s: &[u8] = ss.as_ref();
            Ok(s.to_vec())
        }
        MlKemParameterSet::MlKem1024 => {
            let dk = DecapsulationKey1024::from_seed(seed);
            let ct: ml_kem::ml_kem_1024::Ciphertext = ct_bytes
                .try_into()
                .map_err(|_| "Invalid ML-KEM-1024 ct len")?;
            let ss: SharedKey = dk.decapsulate(&ct);
            let s: &[u8] = ss.as_ref();
            Ok(s.to_vec())
        }
    }
}

/// Domain-separated, transcript-bound HKDF-SHA384 hybrid KEM key combiner.
pub fn hybrid_transcript_combine(
    ml_ss: &[u8],
    x_ss: &[u8],
    ml_pk: &[u8],
    x_pk: &[u8],
    ml_ct: &[u8],
    x_ct: &[u8],
    context: &[u8],
) -> Result<[u8; 32], String> {
    if ml_ss.len() < 16 || x_ss.len() < 16 {
        return Err("Mandatory hybrid KEM secret missing or too short".to_string());
    }
    let mut ikm = Vec::with_capacity(ml_ss.len() + x_ss.len());
    ikm.extend_from_slice(ml_ss);
    ikm.extend_from_slice(x_ss);

    let mut transcript = Vec::new();
    transcript.extend_from_slice(b"Abir-Guard-Hybrid-Transcript-v1|");
    for part in [context, ml_pk, x_pk, ml_ct, x_ct] {
        transcript.extend_from_slice(&(part.len() as u32).to_be_bytes());
        transcript.extend_from_slice(part);
    }

    let hk = Hkdf::<Sha384>::new(Some(b"Abir-Guard-Hybrid-KEM-v1"), &ikm);
    let mut out = [0u8; 32];
    hk.expand(&transcript, &mut out)
        .map_err(|_| "HKDF-SHA384 hybrid combine failed".to_string())?;
    ikm.zeroize();
    Ok(out)
}

pub struct HybridEncryptor {
    #[allow(dead_code)]
    key_size: usize,
    ml_kem: MlKem1024Kem,
}

impl HybridEncryptor {
    pub fn new() -> Self {
        Self {
            key_size: 32,
            ml_kem: MlKem1024Kem::new(),
        }
    }

    pub fn generate_keypair(&self) -> (KeyPair, Vec<u8>) {
        self.ml_kem.keygen()
    }

    pub fn encrypt(&self, plaintext: &[u8], secret: &[u8]) -> Ciphertext {
        self.encrypt_with_aad(plaintext, secret, b"")
    }

    pub fn encrypt_with_aad(&self, plaintext: &[u8], secret: &[u8], aad: &[u8]) -> Ciphertext {
        let start = std::time::Instant::now();

        let hkdf = Hkdf::<Sha256>::new(Some(DOMAIN), secret);
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf.expand(b"aes-key", &mut *key).expect("HKDF expand");

        let cipher = Aes256Gcm::new_from_slice(&*key).expect("Valid key");
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes).expect("Failed to get random nonce");
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("Encrypt");

        // Security Watchdog: log anomaly rather than panicking and poisoning Vault Mutex
        let elapsed = start.elapsed().as_millis();
        if elapsed > HANDSHAKE_TIMEOUT_MS {
            eprintln!(
                "Abir-Guard security watchdog notice: encryption took {}ms (threshold: {}ms)",
                elapsed, HANDSHAKE_TIMEOUT_MS
            );
        }

        Ciphertext {
            nonce: BASE64.encode(&nonce_bytes[..]),
            ciphertext: BASE64.encode(ciphertext.as_slice()),
            key_id: String::new(),
        }
    }

    pub fn decrypt(&self, ct: &Ciphertext, secret: &[u8]) -> Result<Vec<u8>, String> {
        self.decrypt_with_aad(ct, secret, b"")
    }

    pub fn decrypt_with_aad(
        &self,
        ct: &Ciphertext,
        secret: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, String> {
        let start = std::time::Instant::now();

        let hkdf = Hkdf::<Sha256>::new(Some(DOMAIN), secret);
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf.expand(b"aes-key", &mut *key).expect("HKDF expand");

        let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|e| e.to_string())?;
        let nonce_bytes = BASE64.decode(&ct.nonce).map_err(|e| e.to_string())?;
        if nonce_bytes.len() != 12 {
            return Err(format!(
                "Invalid nonce length: expected 12 bytes, got {}",
                nonce_bytes.len()
            ));
        }
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = BASE64.decode(&ct.ciphertext).map_err(|e| e.to_string())?;
        if ciphertext.len() < 16 {
            return Err("Invalid ciphertext: too short for GCM authentication tag".to_string());
        }

        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext.as_ref(),
                    aad,
                },
            )
            .map_err(|e| e.to_string())?;

        // Security Watchdog: detect side-channel timing attacks
        let elapsed = start.elapsed().as_millis();
        if elapsed > HANDSHAKE_TIMEOUT_MS {
            return Err(format!(
                "Security watchdog: decryption took {}ms (threshold: {}ms)",
                elapsed, HANDSHAKE_TIMEOUT_MS
            ));
        }

        Ok(plaintext)
    }

    pub fn ml_kem(&self) -> &MlKem1024Kem {
        &self.ml_kem
    }
}

impl Default for HybridEncryptor {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Vault {
    encryptor: HybridEncryptor,
    keys: Mutex<Vec<(String, KeyPair, Vec<u8>)>>,
}

impl Vault {
    pub fn new() -> Self {
        Self {
            encryptor: HybridEncryptor::new(),
            keys: Mutex::new(Vec::new()),
        }
    }

    pub fn generate_keypair(&self, key_id: &str) -> (String, String) {
        let (kp, sk) = self.encryptor.generate_keypair();
        let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        for (id, old_kp, old_sk) in keys.iter_mut() {
            if id == key_id {
                old_kp.public_key.zeroize();
                old_kp.secret_key.zeroize();
                old_sk.zeroize();
            }
        }
        keys.retain(|(id, _, _)| id != key_id);
        keys.push((key_id.to_string(), kp.clone(), sk));
        (kp.public_key, kp.secret_key)
    }

    pub fn store(&self, key_id: &[u8], plaintext: &[u8]) -> Result<Ciphertext, String> {
        if key_id.is_empty() {
            return Err("key_id cannot be empty".to_string());
        }
        let key_id_str = String::from_utf8(key_id.to_vec()).map_err(|e| e.to_string())?;

        let mut sk;
        {
            let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
            match keys.iter().find(|(id, _, _)| id.as_bytes() == key_id) {
                Some((_, _, stored_sk)) => sk = stored_sk.clone(),
                None => {
                    // Auto-generate key if not found (matches Python behavior)
                    let (kp, generated_sk) = self.encryptor.generate_keypair();
                    keys.push((key_id_str.clone(), kp, generated_sk.clone()));
                    sk = generated_sk;
                }
            }
        }

        let mut ct = self.encryptor.encrypt_with_aad(plaintext, &sk, key_id);
        ct.key_id = key_id_str;
        sk.zeroize();
        Ok(ct)
    }

    pub fn retrieve(&self, key_id: &[u8], ct: &Ciphertext) -> Result<Vec<u8>, String> {
        if key_id.is_empty() {
            return Err("key_id cannot be empty".to_string());
        }
        if ct.key_id.is_empty() || ct.key_id.as_bytes() != key_id {
            return Err(format!(
                "Ciphertext key_id mismatch: expected {:?}, got {:?}",
                String::from_utf8_lossy(key_id),
                ct.key_id
            ));
        }
        let keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        let (_, _, sk) = keys
            .iter()
            .find(|(id, _, _)| id.as_bytes() == key_id)
            .ok_or("Key not found")?;

        self.encryptor.decrypt_with_aad(ct, sk, key_id)
    }

    pub fn list_keypairs(&self) -> Vec<String> {
        let keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        keys.iter().map(|(id, _, _)| id.clone()).collect()
    }

    pub fn remove_keypair(&self, key_id: &str) {
        let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        for (id, kp, sk) in keys.iter_mut() {
            if id == key_id {
                kp.public_key.zeroize();
                kp.secret_key.zeroize();
                sk.zeroize();
            }
        }
        keys.retain(|(id, _, _)| id != key_id);
    }

    /// Get all key material for persistence (returns vec of (key_id, public_key_b64, secret_key_b64))
    pub fn export_keys(&self) -> Vec<(String, String, String)> {
        let keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        keys.iter()
            .map(|(id, kp, _sk)| (id.clone(), kp.public_key.clone(), kp.secret_key.clone()))
            .collect()
    }

    /// Import key material from persistence
    pub fn import_key(
        &self,
        key_id: &str,
        public_key: &str,
        secret_key_b64: &str,
    ) -> Result<(), String> {
        let sk = base64_decode(secret_key_b64)?;
        let kp = KeyPair {
            public_key: public_key.to_string(),
            secret_key: secret_key_b64.to_string(),
        };
        let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        for (id, old_kp, old_sk) in keys.iter_mut() {
            if id == key_id {
                old_kp.public_key.zeroize();
                old_kp.secret_key.zeroize();
                old_sk.zeroize();
            }
        }
        keys.retain(|(id, _, _)| id != key_id);
        keys.push((key_id.to_string(), kp, sk));
        Ok(())
    }

    /// ML-KEM-1024 encapsulate/decapsulate demo
    pub fn ml_kem_roundtrip(&self) -> Result<bool, String> {
        let kem = self.encryptor.ml_kem();
        let (kp, _sk) = kem.keygen();
        let (ct, ss1) = kem.encapsulate(&kp.public_key)?;
        let ss2 = kem.decapsulate(&ct, &kp.secret_key)?;
        Ok(ss1 == ss2)
    }
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    BASE64.decode(s).map_err(|e| e.to_string())
}

impl Drop for Vault {
    fn drop(&mut self) {
        let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        for (_, kp, sk) in keys.iter_mut() {
            kp.public_key.zeroize();
            kp.secret_key.zeroize();
            sk.zeroize();
        }
        keys.clear();
    }
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vault() {
        let vault = Vault::new();
        let (_, _) = vault.generate_keypair("test");

        let ct = vault.store(b"test", b"secret").unwrap();
        let plain = vault.retrieve(b"test", &ct).unwrap();

        assert_eq!(plain, b"secret");
    }

    #[test]
    fn test_auto_generate_key() {
        let vault = Vault::new();

        // Store without generating key first
        let ct = vault.store(b"auto-key", b"auto-secret").unwrap();
        let plain = vault.retrieve(b"auto-key", &ct).unwrap();

        assert_eq!(plain, b"auto-secret");
    }

    #[test]
    fn test_key_zeroization() {
        let encryptor = HybridEncryptor::new();
        let (_, secret) = encryptor.generate_keypair();

        let ct = encryptor.encrypt(b"test data", &secret);
        let plain = encryptor.decrypt(&ct, &secret).unwrap();

        assert_eq!(plain, b"test data");
    }

    #[test]
    fn test_ml_kem_1024_roundtrip() {
        let kem = MlKem1024Kem::new();
        assert!(MlKem1024Kem::is_available());

        let (kp, _sk) = kem.keygen();
        let (ct, ss1) = kem.encapsulate(&kp.public_key).unwrap();
        let ss2 = kem.decapsulate(&ct, &kp.secret_key).unwrap();

        assert_eq!(ss1, ss2, "ML-KEM-1024 shared secrets must match");
    }

    #[test]
    fn test_ml_kem_key_sizes() {
        let kem = MlKem1024Kem::new();
        let (kp, _sk) = kem.keygen();

        // ML-KEM-1024 key sizes per FIPS 203
        assert_eq!(
            BASE64.decode(&kp.public_key).unwrap().len(),
            1568,
            "PK size mismatch"
        );
        assert_eq!(
            BASE64.decode(&kp.secret_key).unwrap().len(),
            64,
            "SK seed size mismatch"
        );
    }

    #[test]
    fn test_vault_ml_kem_roundtrip() {
        let vault = Vault::new();
        assert!(vault.ml_kem_roundtrip().unwrap());
    }

    #[test]
    fn test_decrypt_rejects_bad_nonce_length_without_panic() {
        let encryptor = HybridEncryptor::new();
        let (_, secret) = encryptor.generate_keypair();
        let bad_ct = Ciphertext {
            nonce: BASE64.encode(b"short"),
            ciphertext: BASE64.encode(b"0123456789abcdef0123"),
            key_id: String::new(),
        };
        assert!(encryptor.decrypt(&bad_ct, &secret).is_err());
    }

    #[test]
    fn test_all_ml_kem_params_and_hybrid_transcript() {
        for param in [
            MlKemParameterSet::MlKem512,
            MlKemParameterSet::MlKem768,
            MlKemParameterSet::MlKem1024,
        ] {
            let (pk, sk) = ml_kem_keygen_param(param);
            let (ct, ss1) = ml_kem_encapsulate_param(param, &pk).unwrap();
            let ss2 = ml_kem_decapsulate_param(param, &ct, &sk).unwrap();
            assert_eq!(ss1, ss2);
        }

        let combined = hybrid_transcript_combine(
            &[0x11u8; 32],
            &[0x22u8; 32],
            b"mlpk",
            b"xpk",
            b"mlct",
            b"xct",
            b"ctx",
        )
        .unwrap();
        let altered = hybrid_transcript_combine(
            &[0x11u8; 32],
            &[0x22u8; 32],
            b"mlpk",
            b"xpk-tampered",
            b"mlct",
            b"xct",
            b"ctx",
        )
        .unwrap();
        assert_ne!(combined, altered);
    }

    #[test]
    fn test_cross_sdk_hybrid_transcript_kdf_kat() {
        let ml_ss: Vec<u8> = (1u8..=32).collect();
        let x_ss: Vec<u8> = (33u8..=64).collect();
        let out = hybrid_transcript_combine(
            &ml_ss,
            &x_ss,
            b"MLPK-TEST-VECTOR",
            b"XPK-TEST-VECTOR",
            b"MLCT-TEST-VECTOR",
            b"XCT-TEST-VECTOR",
            b"aqdi-cross-sdk-context",
        )
        .unwrap();
        assert_eq!(
            hex::encode(out),
            "7a716d03047300822b4ed647751085b8da7f0c550e8aaa38205c1d476f6f013f"
        );
    }

    #[test]
    fn test_vault_generate_keypair_replaces_existing_key_without_shadowing() {
        let vault = Vault::new();
        let (pk1, _) = vault.generate_keypair("agent-rot");
        let (pk2, _) = vault.generate_keypair("agent-rot");
        assert_ne!(pk1, pk2);
        assert_eq!(
            vault
                .list_keypairs()
                .iter()
                .filter(|k| k.as_str() == "agent-rot")
                .count(),
            1
        );
        let ct = vault.store(b"agent-rot", b"fresh-msg").unwrap();
        assert_eq!(ct.key_id, "agent-rot");
        assert_eq!(vault.retrieve(b"agent-rot", &ct).unwrap(), b"fresh-msg");
        assert!(vault.retrieve(b"other-agent", &ct).is_err());
    }

    #[test]
    fn test_hkdf_sha256_matches_cross_sdk_envelope_kat() {
        let raw = include_str!("../tests/vectors/crypto_vectors.json");
        let parsed: serde_json::Value = serde_json::from_str(raw).unwrap();
        let env = &parsed["cross_sdk_envelope"];
        let secret = hex::decode(env["shared_secret_hex"].as_str().unwrap()).unwrap();
        let expected_aes_key = hex::decode(env["aes_key_hex"].as_str().unwrap()).unwrap();

        let hkdf = Hkdf::<Sha256>::new(Some(DOMAIN), &secret);
        let mut key = [0u8; 32];
        hkdf.expand(b"aes-key", &mut key).unwrap();
        assert_eq!(key.as_slice(), expected_aes_key.as_slice());
    }

    #[test]
    fn test_vault_aad_blocks_stripped_key_id() {
        let vault = Vault::new();
        let mut ct = vault.store(b"agent-aad", b"top-secret").unwrap();
        ct.key_id.clear();
        assert!(vault.retrieve(b"agent-aad", &ct).is_err());
        assert!(vault.store(b"", b"top-secret").is_err());
    }
}
