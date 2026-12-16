//! Centralized Cryptographic Profile System
//!
//! Defines explicit, downgrade-resistant cryptographic profiles across classical,
//! hybrid, post-quantum, high-assurance, and CNSA 2.0 interoperability modes.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("unknown cryptographic profile: {0}")]
    UnknownProfile(String),
    #[error("profile downgrade rejected: required {required} (tier {req_tier}), got {offered} (tier {off_tier})")]
    DowngradeRejected {
        required: String,
        req_tier: u8,
        offered: String,
        off_tier: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProfileId {
    Standard,
    Hybrid,
    PostQuantum,
    HighAssurance,
    Cnsa20Interop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoProfile {
    pub profile_id: &'static str,
    pub kem_algorithm: &'static str,
    pub signature_algorithm: &'static str,
    pub aead_algorithm: &'static str,
    pub hash_algorithm: &'static str,
    pub kdf_algorithm: &'static str,
    pub password_kdf: &'static str,
    pub security_tier: u8,
    pub require_pq: bool,
    pub allow_silent_fallback: bool,
    pub require_hardware_backing: bool,
    pub cnsa_2_0_aligned: bool,
    pub cmvp_validated: bool,
    pub nsa_approved: bool,
}

impl ProfileId {
    pub fn spec(self) -> CryptoProfile {
        match self {
            Self::Standard => CryptoProfile {
                profile_id: "ABIR-GUARD-STANDARD",
                kem_algorithm: "X25519",
                signature_algorithm: "Ed25519",
                aead_algorithm: "AES-256-GCM",
                hash_algorithm: "SHA-256",
                kdf_algorithm: "HKDF-SHA256",
                password_kdf: "Argon2id",
                security_tier: 1,
                require_pq: false,
                allow_silent_fallback: false,
                require_hardware_backing: false,
                cnsa_2_0_aligned: false,
                cmvp_validated: false,
                nsa_approved: false,
            },
            Self::Hybrid => CryptoProfile {
                profile_id: "ABIR-GUARD-HYBRID",
                kem_algorithm: "ML-KEM-1024+X25519",
                signature_algorithm: "ML-DSA-65",
                aead_algorithm: "AES-256-GCM",
                hash_algorithm: "SHA-384",
                kdf_algorithm: "HKDF-SHA384",
                password_kdf: "Argon2id",
                security_tier: 2,
                require_pq: true,
                allow_silent_fallback: false,
                require_hardware_backing: false,
                cnsa_2_0_aligned: false,
                cmvp_validated: false,
                nsa_approved: false,
            },
            Self::PostQuantum => CryptoProfile {
                profile_id: "ABIR-GUARD-POST-QUANTUM",
                kem_algorithm: "ML-KEM-1024",
                signature_algorithm: "ML-DSA-65",
                aead_algorithm: "AES-256-GCM",
                hash_algorithm: "SHA3-384",
                kdf_algorithm: "HKDF-SHA384",
                password_kdf: "PBKDF2-HMAC-SHA384",
                security_tier: 3,
                require_pq: true,
                allow_silent_fallback: false,
                require_hardware_backing: false,
                cnsa_2_0_aligned: false,
                cmvp_validated: false,
                nsa_approved: false,
            },
            Self::HighAssurance => CryptoProfile {
                profile_id: "ABIR-GUARD-HIGH-ASSURANCE",
                kem_algorithm: "ML-KEM-1024",
                signature_algorithm: "ML-DSA-87",
                aead_algorithm: "AES-256-GCM",
                hash_algorithm: "SHA-512",
                kdf_algorithm: "HKDF-SHA512",
                password_kdf: "PBKDF2-HMAC-SHA512",
                security_tier: 4,
                require_pq: true,
                allow_silent_fallback: false,
                require_hardware_backing: true,
                cnsa_2_0_aligned: false,
                cmvp_validated: false,
                nsa_approved: false,
            },
            Self::Cnsa20Interop => CryptoProfile {
                profile_id: "ABIR-GUARD-CNSA-2.0-INTEROP",
                kem_algorithm: "ML-KEM-1024",
                signature_algorithm: "ML-DSA-87",
                aead_algorithm: "AES-256-GCM",
                hash_algorithm: "SHA-384",
                kdf_algorithm: "HKDF-SHA384",
                password_kdf: "PBKDF2-HMAC-SHA384",
                security_tier: 5,
                require_pq: true,
                allow_silent_fallback: false,
                require_hardware_backing: true,
                cnsa_2_0_aligned: true,
                cmvp_validated: false,
                nsa_approved: false,
            },
        }
    }
}

pub fn validate_negotiation(
    required: ProfileId,
    offered: ProfileId,
) -> Result<CryptoProfile, ProfileError> {
    let req = required.spec();
    let off = offered.spec();
    if off.security_tier < req.security_tier
        || (req.require_pq && !off.require_pq)
        || (req.cnsa_2_0_aligned && !off.cnsa_2_0_aligned)
        || (req.require_hardware_backing && !off.require_hardware_backing)
        || (!req.allow_silent_fallback && off.allow_silent_fallback)
    {
        return Err(ProfileError::DowngradeRejected {
            required: req.profile_id.to_owned(),
            req_tier: req.security_tier,
            offered: off.profile_id.to_owned(),
            off_tier: off.security_tier,
        });
    }
    Ok(off)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_profile_downgrade_rejected() {
        let ok = validate_negotiation(ProfileId::Hybrid, ProfileId::Cnsa20Interop).unwrap();
        assert!(ok.cnsa_2_0_aligned);
        assert!(!ok.cmvp_validated);
        assert!(!ok.nsa_approved);

        assert!(matches!(
            validate_negotiation(ProfileId::Cnsa20Interop, ProfileId::Hybrid).unwrap_err(),
            ProfileError::DowngradeRejected { .. }
        ));
    }
}
