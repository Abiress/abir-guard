//! Sealed Storage Management
//!
//! Manages encrypted data storage that is tied to specific enclave state.
//! Data sealed to an enclave can only be unsealed by:
//! - The same enclave
//! - Another enclave with matching PCR values (if policy allows)

use super::{EnclaveError, PcrPolicy, PcrValues};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Sealed data blob (encrypted to specific enclave state)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedDataBlob {
    /// Nonce for GCM encryption
    pub nonce: Vec<u8>,
    /// Encrypted data
    pub ciphertext: Vec<u8>,
    /// GCM authentication tag
    pub auth_tag: Vec<u8>,
    /// PCR policy (which enclaves can unseal this)
    pub pcr_policy: PcrPolicy,
    /// Additional authenticated data (unencrypted metadata)
    pub aad: Option<Vec<u8>>,
}

impl SealedDataBlob {
    /// Size of nonce (12 bytes for GCM)
    pub const NONCE_SIZE: usize = 12;
    /// Size of authentication tag (16 bytes for GCM)
    pub const AUTH_TAG_SIZE: usize = 16;

    /// Create new sealed data blob
    pub fn new(
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
        auth_tag: Vec<u8>,
        pcr_policy: PcrPolicy,
    ) -> Self {
        Self {
            nonce,
            ciphertext,
            auth_tag,
            pcr_policy,
            aad: None,
        }
    }

    /// Add additional authenticated data
    pub fn with_aad(mut self, aad: Vec<u8>) -> Self {
        self.aad = Some(aad);
        self
    }

    /// Total size in bytes
    pub fn size(&self) -> usize {
        self.nonce.len() + self.ciphertext.len() + self.auth_tag.len()
    }

    /// Serialize to bytes for persistent storage
    pub fn to_bytes(&self) -> Result<Vec<u8>, EnclaveError> {
        serde_json::to_vec(self)
            .map_err(|e| EnclaveError::SealedStorageError(format!("Serialization failed: {}", e)))
    }

    /// Deserialize from bytes
    pub fn from_bytes(data: &[u8]) -> Result<Self, EnclaveError> {
        serde_json::from_slice(data)
            .map_err(|e| EnclaveError::SealedStorageError(format!("Deserialization failed: {}", e)))
    }
}

/// Sealed storage management
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SealedStorage {
    /// In-memory cache of sealed blobs (key_id -> blob)
    #[zeroize(skip)]
    cache: HashMap<String, SealedDataBlob>,
    /// Current enclave PCR values
    #[zeroize(skip)]
    current_pcr: PcrValues,
    /// Ephemeral simulator sealing key (AES-256-GCM) so simulator blobs are encrypted/authenticated
    sim_sealing_key: [u8; 32],
}

impl SealedStorage {
    /// Create new sealed storage manager
    pub fn new(pcr_values: PcrValues) -> Self {
        let mut sim_sealing_key = [0u8; 32];
        getrandom::fill(&mut sim_sealing_key).expect("OS CSPRNG unavailable for SGX sealed store");
        Self {
            cache: HashMap::new(),
            current_pcr: pcr_values,
            sim_sealing_key,
        }
    }

    fn policy_aad(pcr_policy: &PcrPolicy, extra_aad: Option<&[u8]>) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(b"Abir-Guard-SGX-Sealed-v1|");
        let pol_bytes = serde_json::to_vec(pcr_policy).unwrap_or_default();
        hasher.update((pol_bytes.len() as u64).to_le_bytes());
        hasher.update(&pol_bytes);
        if let Some(ext) = extra_aad {
            hasher.update((ext.len() as u64).to_le_bytes());
            hasher.update(ext);
        }
        hasher.finalize().to_vec()
    }

    /// Store encrypted data with PCR policy
    ///
    /// # Arguments
    ///
    /// * `key_id` - Identifier for this data
    /// * `plaintext` - Data to encrypt
    /// * `pcr_policy` - Which PCR values can access this
    ///
    /// # Returns
    ///
    /// Sealed blob that can be stored persistently
    pub fn seal(
        &mut self,
        key_id: &str,
        plaintext: &[u8],
        pcr_policy: PcrPolicy,
    ) -> Result<SealedDataBlob, EnclaveError> {
        if !cfg!(any(feature = "sgx-simulator", test)) {
            return Err(EnclaveError::SealedStorageError(
                "SGX hardware sealing driver is not linked; refusing unencrypted mock storage"
                    .to_string(),
            ));
        }

        let mut nonce_bytes = [0u8; SealedDataBlob::NONCE_SIZE];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| EnclaveError::SealedStorageError(format!("RNG failed: {e}")))?;
        let aad = Self::policy_aad(&pcr_policy, None);
        let cipher = Aes256Gcm::new_from_slice(&self.sim_sealing_key)
            .map_err(|e| EnclaveError::SealedStorageError(e.to_string()))?;
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| EnclaveError::SealedStorageError(e.to_string()))?;

        if sealed.len() < SealedDataBlob::AUTH_TAG_SIZE {
            return Err(EnclaveError::SealedStorageError(
                "Sealed output missing GCM tag".to_string(),
            ));
        }
        let split_at = sealed.len() - SealedDataBlob::AUTH_TAG_SIZE;
        let ct = sealed[..split_at].to_vec();
        let tag = sealed[split_at..].to_vec();

        let blob = SealedDataBlob::new(nonce_bytes.to_vec(), ct, tag, pcr_policy);
        self.cache.insert(key_id.to_string(), blob.clone());

        Ok(blob)
    }

    /// Retrieve and unseal data
    ///
    /// # Arguments
    ///
    /// * `blob` - Sealed data blob
    ///
    /// # Returns
    ///
    /// Plaintext if unsealing successful
    ///
    /// # Errors
    ///
    /// Returns error if:
    /// - Current PCR values don't match policy
    /// - Authentication tag is invalid (tampering detected)
    pub fn unseal(&self, blob: &SealedDataBlob) -> Result<Vec<u8>, EnclaveError> {
        if !cfg!(any(feature = "sgx-simulator", test)) {
            return Err(EnclaveError::SealedStorageError(
                "SGX hardware unsealing driver is not linked".to_string(),
            ));
        }
        // Check PCR policy
        if !self.current_pcr.matches_policy(&blob.pcr_policy) {
            return Err(EnclaveError::SealedStorageError(
                "Current PCR values don't match sealing policy".to_string(),
            ));
        }
        if blob.nonce.len() != SealedDataBlob::NONCE_SIZE
            || blob.auth_tag.len() != SealedDataBlob::AUTH_TAG_SIZE
        {
            return Err(EnclaveError::SealedStorageError(
                "Invalid sealed blob nonce or auth tag length".to_string(),
            ));
        }

        let aad = Self::policy_aad(&blob.pcr_policy, blob.aad.as_deref());
        let mut combined = Vec::with_capacity(blob.ciphertext.len() + blob.auth_tag.len());
        combined.extend_from_slice(&blob.ciphertext);
        combined.extend_from_slice(&blob.auth_tag);

        let cipher = Aes256Gcm::new_from_slice(&self.sim_sealing_key)
            .map_err(|e| EnclaveError::SealedStorageError(e.to_string()))?;
        cipher
            .decrypt(
                Nonce::from_slice(&blob.nonce),
                Payload {
                    msg: &combined,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                EnclaveError::SealedStorageError(
                    "Authentication tag invalid (sealed blob tampered)".to_string(),
                )
            })
    }

    /// Cache a sealed blob for fast access
    pub fn cache_blob(&mut self, key_id: String, blob: SealedDataBlob) {
        self.cache.insert(key_id, blob);
    }

    /// Retrieve cached blob by ID
    pub fn get_cached(&self, key_id: &str) -> Option<&SealedDataBlob> {
        self.cache.get(key_id)
    }

    /// Clear cache (data in persistent storage is not affected)
    pub fn clear_cache(&mut self) {
        self.cache.clear();
    }

    /// Number of cached blobs
    pub fn cache_size(&self) -> usize {
        self.cache.len()
    }

    /// Get current PCR values
    pub fn current_pcr(&self) -> &PcrValues {
        &self.current_pcr
    }

    /// Update PCR values (would happen on enclave restart with different config)
    pub fn update_pcr(&mut self, new_pcr: PcrValues) {
        self.current_pcr = new_pcr;
    }
}

/// Sealed key store (for cryptographic keys in sealed storage)
pub struct SealedKeyStore {
    storage: SealedStorage,
}

impl SealedKeyStore {
    /// Create new sealed key store
    pub fn new(pcr_values: PcrValues) -> Self {
        Self {
            storage: SealedStorage::new(pcr_values),
        }
    }

    /// Store private key with optional PCR binding
    ///
    /// # Arguments
    ///
    /// * `key_id` - Key identifier
    /// * `private_key_bytes` - Private key (will be sealed)
    /// * `pcr_policy` - PCR policy (None = use any PCR values)
    pub fn store_private_key(
        &mut self,
        key_id: &str,
        private_key_bytes: &[u8],
        pcr_policy: Option<PcrPolicy>,
    ) -> Result<SealedDataBlob, EnclaveError> {
        let policy = pcr_policy.unwrap_or_else(PcrPolicy::any);
        self.storage.seal(key_id, private_key_bytes, policy)
    }

    /// Retrieve private key
    pub fn retrieve_private_key(&self, blob: &SealedDataBlob) -> Result<Vec<u8>, EnclaveError> {
        self.storage.unseal(blob)
    }

    /// Check if key can be retrieved (PCR policy check)
    pub fn can_retrieve(&self, blob: &SealedDataBlob) -> bool {
        self.storage.current_pcr.matches_policy(&blob.pcr_policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sealed_blob_creation() {
        let blob = SealedDataBlob::new(
            vec![0u8; 12],
            vec![1, 2, 3],
            vec![0u8; 16],
            PcrPolicy::any(),
        );
        assert_eq!(blob.size(), 12 + 3 + 16);
    }

    #[test]
    fn test_sealed_blob_serialization() {
        let blob = SealedDataBlob::new(
            vec![0u8; 12],
            vec![1, 2, 3],
            vec![0u8; 16],
            PcrPolicy::any(),
        );

        let bytes = blob.to_bytes().unwrap();
        let blob2 = SealedDataBlob::from_bytes(&bytes).unwrap();
        assert_eq!(blob.ciphertext, blob2.ciphertext);
    }

    #[test]
    fn test_sealed_storage_seal_unseal() {
        let pcr_values = PcrValues::new([0u8; 32], [0u8; 32], [0u8; 32]);
        let mut storage = SealedStorage::new(pcr_values);

        let plaintext = b"secret data";
        let blob = storage.seal("key1", plaintext, PcrPolicy::any()).unwrap();
        let unsealed = storage.unseal(&blob).unwrap();
        assert_eq!(unsealed, plaintext);
    }

    #[test]
    fn test_sealed_storage_cache() {
        let pcr_values = PcrValues::new([0u8; 32], [0u8; 32], [0u8; 32]);
        let mut storage = SealedStorage::new(pcr_values);

        let blob = SealedDataBlob::new(
            vec![0u8; 12],
            vec![1, 2, 3],
            vec![0u8; 16],
            PcrPolicy::any(),
        );

        storage.cache_blob("key1".to_string(), blob.clone());
        assert!(storage.get_cached("key1").is_some());
        assert_eq!(storage.cache_size(), 1);
    }

    #[test]
    fn test_sealed_key_store_privacy() {
        let pcr_values = PcrValues::new([0u8; 32], [0u8; 32], [0u8; 32]);
        let mut key_store = SealedKeyStore::new(pcr_values);

        let private_key = b"super-secret-key";
        let policy = Some(PcrPolicy::any());

        let blob = key_store
            .store_private_key("pk1", private_key, policy)
            .unwrap();
        assert!(key_store.can_retrieve(&blob));

        let retrieved = key_store.retrieve_private_key(&blob).unwrap();
        assert_eq!(retrieved, private_key);
    }

    #[test]
    fn test_sealed_storage_encrypts_and_rejects_tamper() {
        let pcr_values = PcrValues::new([1u8; 32], [2u8; 32], [3u8; 32]);
        let mut storage = SealedStorage::new(pcr_values);
        let plaintext = b"sensitive-enclave-material";
        let mut blob = storage.seal("k1", plaintext, PcrPolicy::any()).unwrap();
        assert_ne!(blob.ciphertext, plaintext);
        blob.auth_tag[0] ^= 0xff;
        assert!(storage.unseal(&blob).is_err());
    }
}
