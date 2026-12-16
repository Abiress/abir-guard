//! Abir-Guard: Key Revocation / Blacklist (CRL-style mechanism)
//!
//! Implements a Certificate Revocation List for agent keys.
//! Allows marking keys as compromised/revoked, preventing their use.

use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::Sha256;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

/// Revocation reason
#[derive(Debug, Clone)]
pub enum RevocationReason {
    Compromised,
    Rotated,
    Retired,
    Policy,
}

impl std::fmt::Display for RevocationReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Compromised => write!(f, "compromised"),
            Self::Rotated => write!(f, "rotated"),
            Self::Retired => write!(f, "retired"),
            Self::Policy => write!(f, "policy"),
        }
    }
}

/// A single revocation entry
#[derive(Debug, Clone, Serialize)]
pub struct RevocationEntry {
    pub key_id: String,
    pub reason: String,
    pub timestamp: u64,
    pub revoked_by: String,
    pub details: String,
}

/// Tamper-evident Certificate Revocation List
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RevocationList {
    revocation_key: Vec<u8>,
    #[zeroize(skip)]
    entries: Vec<RevocationEntry>,
    #[zeroize(skip)]
    revoked_ids: HashMap<String, usize>,
    signature: Vec<u8>,
}

impl Default for RevocationList {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationList {
    /// Create a new revocation list with a random key
    pub fn new() -> Self {
        let mut key = vec![0u8; 32];
        getrandom::fill(&mut key).expect("Failed to get random key");
        let mut list = Self {
            revocation_key: key,
            entries: Vec::new(),
            revoked_ids: HashMap::new(),
            signature: Vec::new(),
        };
        list.signature = list.compute_signature();
        list
    }

    /// Create from a specific revocation key
    pub fn with_key(key: Vec<u8>) -> Self {
        assert!(key.len() >= 16, "Revocation key must be at least 16 bytes");
        let mut list = Self {
            revocation_key: key,
            entries: Vec::new(),
            revoked_ids: HashMap::new(),
            signature: Vec::new(),
        };
        list.signature = list.compute_signature();
        list
    }

    /// Fallible constructor from a specific revocation key (>= 16 bytes)
    pub fn try_with_key(key: Vec<u8>) -> Result<Self, String> {
        if key.len() < 16 {
            return Err("Revocation key must be at least 16 bytes".to_string());
        }
        let mut list = Self {
            revocation_key: key,
            entries: Vec::new(),
            revoked_ids: HashMap::new(),
            signature: Vec::new(),
        };
        list.signature = list.compute_signature();
        Ok(list)
    }

    fn compute_signature(&self) -> Vec<u8> {
        let mut mac =
            HmacSha256::new_from_slice(&self.revocation_key).expect("HMAC accepts any key length");
        mac.update(b"Abir-Guard-CRL-v1|");
        mac.update(&(self.entries.len() as u64).to_le_bytes());
        for entry in &self.entries {
            for field in [
                entry.key_id.as_bytes(),
                entry.reason.as_bytes(),
                &entry.timestamp.to_le_bytes(),
                entry.revoked_by.as_bytes(),
                entry.details.as_bytes(),
            ] {
                mac.update(&(field.len() as u64).to_le_bytes());
                mac.update(field);
            }
        }
        mac.finalize().into_bytes().to_vec()
    }

    /// Revoke a key
    pub fn revoke(
        &mut self,
        key_id: &str,
        reason: RevocationReason,
        revoked_by: &str,
        details: &str,
    ) {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let idx = self.entries.len();
        self.entries.push(RevocationEntry {
            key_id: key_id.to_string(),
            reason: reason.to_string(),
            timestamp,
            revoked_by: revoked_by.to_string(),
            details: details.to_string(),
        });
        self.revoked_ids.insert(key_id.to_string(), idx);
        self.signature = self.compute_signature();
    }

    /// Check if a key is revoked
    pub fn is_revoked(&self, key_id: &str) -> bool {
        self.revoked_ids.contains_key(key_id)
    }

    /// Get revocation entry for a key
    pub fn get_entry(&self, key_id: &str) -> Option<&RevocationEntry> {
        self.revoked_ids
            .get(key_id)
            .and_then(|&idx| self.entries.get(idx))
    }

    /// List all revoked keys
    pub fn list_revoked(&self) -> &[RevocationEntry] {
        &self.entries
    }

    /// Verify CRL integrity using constant-time HMAC-SHA256 verification.
    pub fn verify_integrity(&self) -> bool {
        if self.signature.is_empty() {
            return false;
        }
        let mut mac =
            HmacSha256::new_from_slice(&self.revocation_key).expect("HMAC accepts any key length");
        mac.update(b"Abir-Guard-CRL-v1|");
        mac.update(&(self.entries.len() as u64).to_le_bytes());
        for entry in &self.entries {
            for field in [
                entry.key_id.as_bytes(),
                entry.reason.as_bytes(),
                &entry.timestamp.to_le_bytes(),
                entry.revoked_by.as_bytes(),
                entry.details.as_bytes(),
            ] {
                mac.update(&(field.len() as u64).to_le_bytes());
                mac.update(field);
            }
        }
        mac.verify_slice(&self.signature).is_ok()
    }

    /// Export CRL as JSON
    pub fn export_json(&self) -> String {
        serde_json::json!({
            "version": 1,
            "entries": self.entries,
            "signature": hex::encode(&self.signature),
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_revoke_and_check() {
        let mut crl = RevocationList::new();
        assert!(!crl.is_revoked("agent-1"));

        crl.revoke(
            "agent-1",
            RevocationReason::Compromised,
            "admin",
            "Key leaked",
        );
        assert!(crl.is_revoked("agent-1"));
        assert!(!crl.is_revoked("agent-2"));
    }

    #[test]
    fn test_integrity() {
        let mut crl = RevocationList::new();
        crl.revoke("key-1", RevocationReason::Rotated, "system", "routine");
        assert!(crl.verify_integrity());

        // Regression: stripping signature on non-empty CRL must fail
        crl.signature.clear();
        assert!(!crl.verify_integrity());

        // Regression: empty CRL must start signed and reject cleared signature
        let mut empty_crl = RevocationList::new();
        assert!(empty_crl.verify_integrity());
        empty_crl.signature.clear();
        assert!(!empty_crl.verify_integrity());
    }
}
