//! Cryptographic Hashing, XOF & KDF Subsystem
//!
//! Standards-aligned cryptographic hashing and key derivation supporting:
//! - NIST FIPS 180-4: SHA-256, SHA-384, SHA-512 (CNSA 2.0 retains SHA-384/512)
//! - NIST FIPS 202:   SHA3-256, SHA3-384, SHA3-512, SHAKE-128, SHAKE-256
//! - Optional Non-NIST: BLAKE3 (explicitly flagged non-NIST / non-CNSA)
//!
//! Also provides HKDF-SHA256/384/512 and FIPS-aligned PBKDF2-HMAC-SHA256/384/512,
//! cleanly separated from non-FIPS Argon2id.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ring::pbkdf2;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256,
};
use std::num::NonZeroU32;
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum HashingError {
    #[error("unsupported hash algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("invalid length or parameter: {0}")]
    InvalidParameter(String),
    #[error("invalid key length")]
    InvalidKeyLength,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HashAlgorithm {
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Shake128,
    Shake256,
    /// Optional high-speed hash; NOT NIST-approved and NOT NSA CNSA 2.0 approved.
    Blake3NonNist,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashMetadata {
    pub name: &'static str,
    pub standard: &'static str,
    pub quantum_preimage_bits: u16,
    pub nist_approved: bool,
    pub cnsa2_compatible: bool,
    pub is_xof: bool,
}

impl HashAlgorithm {
    pub fn metadata(self) -> HashMetadata {
        match self {
            Self::Sha256 => HashMetadata {
                name: "SHA-256",
                standard: "NIST FIPS 180-4",
                quantum_preimage_bits: 128,
                nist_approved: true,
                cnsa2_compatible: false,
                is_xof: false,
            },
            Self::Sha384 => HashMetadata {
                name: "SHA-384",
                standard: "NIST FIPS 180-4",
                quantum_preimage_bits: 192,
                nist_approved: true,
                cnsa2_compatible: true,
                is_xof: false,
            },
            Self::Sha512 => HashMetadata {
                name: "SHA-512",
                standard: "NIST FIPS 180-4",
                quantum_preimage_bits: 256,
                nist_approved: true,
                cnsa2_compatible: true,
                is_xof: false,
            },
            Self::Sha3_256 => HashMetadata {
                name: "SHA3-256",
                standard: "NIST FIPS 202",
                quantum_preimage_bits: 128,
                nist_approved: true,
                cnsa2_compatible: false,
                is_xof: false,
            },
            Self::Sha3_384 => HashMetadata {
                name: "SHA3-384",
                standard: "NIST FIPS 202",
                quantum_preimage_bits: 192,
                nist_approved: true,
                cnsa2_compatible: false,
                is_xof: false,
            },
            Self::Sha3_512 => HashMetadata {
                name: "SHA3-512",
                standard: "NIST FIPS 202",
                quantum_preimage_bits: 256,
                nist_approved: true,
                cnsa2_compatible: false,
                is_xof: false,
            },
            Self::Shake128 => HashMetadata {
                name: "SHAKE-128",
                standard: "NIST FIPS 202",
                quantum_preimage_bits: 128,
                nist_approved: true,
                cnsa2_compatible: false,
                is_xof: true,
            },
            Self::Shake256 => HashMetadata {
                name: "SHAKE-256",
                standard: "NIST FIPS 202",
                // Per FIPS 202 Table 4: 256-bit quantum preimage (collision = min(d/2, 256))
                // requires XOF output length >= 64 bytes (32 bytes gives 128-bit collision resistance).
                quantum_preimage_bits: 256,
                nist_approved: true,
                cnsa2_compatible: false,
                is_xof: true,
            },
            Self::Blake3NonNist => HashMetadata {
                name: "BLAKE3",
                standard: "Non-NIST (BLAKE3)",
                quantum_preimage_bits: 128,
                nist_approved: false,
                cnsa2_compatible: false,
                is_xof: true,
            },
        }
    }
}

pub fn digest(alg: HashAlgorithm, data: &[u8], xof_len: usize) -> Result<Vec<u8>, HashingError> {
    match alg {
        HashAlgorithm::Sha256 => Ok(Sha256::digest(data).to_vec()),
        HashAlgorithm::Sha384 => Ok(Sha384::digest(data).to_vec()),
        HashAlgorithm::Sha512 => Ok(Sha512::digest(data).to_vec()),
        HashAlgorithm::Sha3_256 => Ok(Sha3_256::digest(data).to_vec()),
        HashAlgorithm::Sha3_384 => Ok(Sha3_384::digest(data).to_vec()),
        HashAlgorithm::Sha3_512 => Ok(Sha3_512::digest(data).to_vec()),
        HashAlgorithm::Shake128 => {
            if !(16..=65536).contains(&xof_len) {
                return Err(HashingError::InvalidParameter(
                    "xof_len must be 16..=65536".into(),
                ));
            }
            let mut hasher = Shake128::default();
            hasher.update(data);
            let mut reader = hasher.finalize_xof();
            let mut out = vec![0u8; xof_len];
            reader.read(&mut out);
            Ok(out)
        }
        HashAlgorithm::Shake256 => {
            if !(16..=65536).contains(&xof_len) {
                return Err(HashingError::InvalidParameter(
                    "xof_len must be 16..=65536".into(),
                ));
            }
            let mut hasher = Shake256::default();
            hasher.update(data);
            let mut reader = hasher.finalize_xof();
            let mut out = vec![0u8; xof_len];
            reader.read(&mut out);
            Ok(out)
        }
        HashAlgorithm::Blake3NonNist => {
            if !(16..=65536).contains(&xof_len) {
                return Err(HashingError::InvalidParameter(
                    "xof_len must be 16..=65536".into(),
                ));
            }
            let mut hasher = blake3::Hasher::new();
            hasher.update(data);
            let mut reader = hasher.finalize_xof();
            let mut out = vec![0u8; xof_len];
            reader.fill(&mut out);
            Ok(out)
        }
    }
}

pub fn domain_separated_digest(
    alg: HashAlgorithm,
    domain: &[u8],
    data: &[u8],
    xof_len: usize,
) -> Result<Vec<u8>, HashingError> {
    if domain.is_empty() {
        return Err(HashingError::InvalidParameter(
            "domain must be non-empty".into(),
        ));
    }
    let mut framed = Vec::with_capacity(12 + domain.len() + data.len());
    framed.extend_from_slice(&(domain.len() as u32).to_be_bytes());
    framed.extend_from_slice(domain);
    framed.extend_from_slice(&(data.len() as u64).to_be_bytes());
    framed.extend_from_slice(data);
    digest(alg, &framed, xof_len)
}

pub fn hmac_auth(alg: HashAlgorithm, key: &[u8], data: &[u8]) -> Result<Vec<u8>, HashingError> {
    if key.len() < 16 {
        return Err(HashingError::InvalidKeyLength);
    }
    match alg {
        HashAlgorithm::Sha256 => {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key)
                .map_err(|_| HashingError::InvalidKeyLength)?;
            hmac::Mac::update(&mut m, data);
            Ok(m.finalize().into_bytes().to_vec())
        }
        HashAlgorithm::Sha384 => {
            let mut m = <Hmac<Sha384> as Mac>::new_from_slice(key)
                .map_err(|_| HashingError::InvalidKeyLength)?;
            hmac::Mac::update(&mut m, data);
            Ok(m.finalize().into_bytes().to_vec())
        }
        HashAlgorithm::Sha512 => {
            let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key)
                .map_err(|_| HashingError::InvalidKeyLength)?;
            hmac::Mac::update(&mut m, data);
            Ok(m.finalize().into_bytes().to_vec())
        }
        HashAlgorithm::Sha3_256 => {
            let mut m = <Hmac<Sha3_256> as Mac>::new_from_slice(key)
                .map_err(|_| HashingError::InvalidKeyLength)?;
            hmac::Mac::update(&mut m, data);
            Ok(m.finalize().into_bytes().to_vec())
        }
        HashAlgorithm::Sha3_384 => {
            let mut m = <Hmac<Sha3_384> as Mac>::new_from_slice(key)
                .map_err(|_| HashingError::InvalidKeyLength)?;
            hmac::Mac::update(&mut m, data);
            Ok(m.finalize().into_bytes().to_vec())
        }
        HashAlgorithm::Sha3_512 => {
            let mut m = <Hmac<Sha3_512> as Mac>::new_from_slice(key)
                .map_err(|_| HashingError::InvalidKeyLength)?;
            hmac::Mac::update(&mut m, data);
            Ok(m.finalize().into_bytes().to_vec())
        }
        _ => Err(HashingError::UnsupportedAlgorithm(format!(
            "{} cannot be used with fixed HMAC",
            alg.metadata().name
        ))),
    }
}

pub fn hkdf_derive(
    alg: HashAlgorithm,
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, HashingError> {
    if ikm.len() < 16 {
        return Err(HashingError::InvalidKeyLength);
    }
    if !(16..=1024).contains(&out_len) {
        return Err(HashingError::InvalidParameter(
            "out_len must be 16..=1024".into(),
        ));
    }
    let mut okm = vec![0u8; out_len];
    match alg {
        HashAlgorithm::Sha256 => {
            Hkdf::<Sha256>::new(salt, ikm)
                .expand(info, &mut okm)
                .map_err(|_| HashingError::InvalidParameter("HKDF-SHA256 expand failed".into()))?;
        }
        HashAlgorithm::Sha384 => {
            Hkdf::<Sha384>::new(salt, ikm)
                .expand(info, &mut okm)
                .map_err(|_| HashingError::InvalidParameter("HKDF-SHA384 expand failed".into()))?;
        }
        HashAlgorithm::Sha512 => {
            Hkdf::<Sha512>::new(salt, ikm)
                .expand(info, &mut okm)
                .map_err(|_| HashingError::InvalidParameter("HKDF-SHA512 expand failed".into()))?;
        }
        _ => {
            okm.zeroize();
            return Err(HashingError::UnsupportedAlgorithm(
                "HKDF requires SHA-256, SHA-384, or SHA-512".into(),
            ));
        }
    }
    Ok(okm)
}

/// FIPS-aligned PBKDF2-HMAC derivation (distinct from non-FIPS Argon2id).
pub fn pbkdf2_derive(
    alg: HashAlgorithm,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Result<Vec<u8>, HashingError> {
    if salt.len() < 16 || iterations < 100_000 || !(16..=128).contains(&out_len) {
        return Err(HashingError::InvalidParameter(
            "Invalid PBKDF2 salt (<16B), iterations (<100000), or out_len".into(),
        ));
    }
    let iter = NonZeroU32::new(iterations)
        .ok_or_else(|| HashingError::InvalidParameter("iterations must be non-zero".into()))?;
    let pbkdf_alg = match alg {
        HashAlgorithm::Sha256 => pbkdf2::PBKDF2_HMAC_SHA256,
        HashAlgorithm::Sha384 => pbkdf2::PBKDF2_HMAC_SHA384,
        HashAlgorithm::Sha512 => pbkdf2::PBKDF2_HMAC_SHA512,
        _ => {
            return Err(HashingError::UnsupportedAlgorithm(
                "PBKDF2 requires SHA-256, SHA-384, or SHA-512".into(),
            ))
        }
    };
    let mut out = vec![0u8; out_len];
    pbkdf2::derive(pbkdf_alg, iter, salt, password, &mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_nist_hashes_and_cnsa_metadata() {
        let input = b"abc";
        let sha256_hex = hex::encode(digest(HashAlgorithm::Sha256, input, 32).unwrap());
        assert_eq!(
            sha256_hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let sha384 = digest(HashAlgorithm::Sha384, input, 48).unwrap();
        assert_eq!(sha384.len(), 48);
        assert!(HashAlgorithm::Sha384.metadata().cnsa2_compatible);
        assert!(HashAlgorithm::Sha512.metadata().cnsa2_compatible);
        assert!(!HashAlgorithm::Blake3NonNist.metadata().nist_approved);
        assert!(!HashAlgorithm::Blake3NonNist.metadata().cnsa2_compatible);

        assert_eq!(
            digest(HashAlgorithm::Sha3_512, input, 64).unwrap().len(),
            64
        );
        assert_eq!(
            digest(HashAlgorithm::Shake128, input, 40).unwrap().len(),
            40
        );
        assert_eq!(
            digest(HashAlgorithm::Shake256, input, 64).unwrap().len(),
            64
        );
        assert_eq!(
            digest(HashAlgorithm::Blake3NonNist, input, 32)
                .unwrap()
                .len(),
            32
        );
    }

    #[test]
    fn test_hkdf_and_pbkdf2_separation() {
        let k1 = hkdf_derive(
            HashAlgorithm::Sha384,
            &[0x11u8; 32],
            Some(b"salt"),
            b"info",
            32,
        )
        .unwrap();
        let k2 = pbkdf2_derive(
            HashAlgorithm::Sha512,
            b"strong-passphrase",
            b"0123456789abcdef",
            100_000,
            32,
        )
        .unwrap();
        assert_eq!(k1.len(), 32);
        assert_eq!(k2.len(), 32);
        assert!(pbkdf2_derive(HashAlgorithm::Sha256, b"weak", b"short", 100_000, 32).is_err());
    }
}
