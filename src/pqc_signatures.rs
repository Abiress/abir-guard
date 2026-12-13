//! Post-Quantum Digital Signatures: NIST FIPS 204 (ML-DSA) & FIPS 205 (SLH-DSA)
//!
//! Exposes parameter sets ML-DSA-44, ML-DSA-65, ML-DSA-87 alongside stateless
//! hash-based SLH-DSA signatures via `fips204` and `fips205`.

use fips204::traits::{SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use fips205::traits::{
    KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier,
};
use fips205::{
    slh_dsa_sha2_128f, slh_dsa_sha2_128s, slh_dsa_sha2_256f, slh_dsa_shake_128f, slh_dsa_shake_256f,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum PqcSignatureError {
    #[error("key generation failed: {0}")]
    KeyGenFailed(String),
    #[error("signing failed: {0}")]
    SigningFailed(String),
    #[error("invalid key or signature length: {0}")]
    InvalidEncoding(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqcSignatureAlg {
    MlDsa44,
    MlDsa65,
    MlDsa87,
    SlhDsaSha2_128f,
    SlhDsaSha2_128s,
    SlhDsaSha2_256f,
    SlhDsaShake128f,
    SlhDsaShake256f,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcSignatureKeypair {
    pub algorithm: PqcSignatureAlg,
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

impl Drop for PqcSignatureKeypair {
    fn drop(&mut self) {
        self.secret_key.zeroize();
    }
}

impl PqcSignatureAlg {
    pub fn is_cnsa2_compatible(self) -> bool {
        matches!(self, Self::MlDsa87)
    }

    pub fn standard(self) -> &'static str {
        match self {
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => "NIST FIPS 204",
            _ => "NIST FIPS 205",
        }
    }

    pub fn generate_keypair(self) -> Result<PqcSignatureKeypair, PqcSignatureError> {
        let (pk, sk) = match self {
            Self::MlDsa44 => {
                let (pk, sk) = ml_dsa_44::try_keygen()
                    .map_err(|e| PqcSignatureError::KeyGenFailed(e.to_string()))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            Self::MlDsa65 => {
                let (pk, sk) = ml_dsa_65::try_keygen()
                    .map_err(|e| PqcSignatureError::KeyGenFailed(e.to_string()))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            Self::MlDsa87 => {
                let (pk, sk) = ml_dsa_87::try_keygen()
                    .map_err(|e| PqcSignatureError::KeyGenFailed(e.to_string()))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            Self::SlhDsaSha2_128f => {
                let (pk, sk) = slh_dsa_sha2_128f::KG::try_keygen()
                    .map_err(|e| PqcSignatureError::KeyGenFailed(e.to_string()))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            Self::SlhDsaSha2_128s => {
                let (pk, sk) = slh_dsa_sha2_128s::KG::try_keygen()
                    .map_err(|e| PqcSignatureError::KeyGenFailed(e.to_string()))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            Self::SlhDsaSha2_256f => {
                let (pk, sk) = slh_dsa_sha2_256f::KG::try_keygen()
                    .map_err(|e| PqcSignatureError::KeyGenFailed(e.to_string()))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            Self::SlhDsaShake128f => {
                let (pk, sk) = slh_dsa_shake_128f::KG::try_keygen()
                    .map_err(|e| PqcSignatureError::KeyGenFailed(e.to_string()))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            Self::SlhDsaShake256f => {
                let (pk, sk) = slh_dsa_shake_256f::KG::try_keygen()
                    .map_err(|e| PqcSignatureError::KeyGenFailed(e.to_string()))?;
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
        };
        Ok(PqcSignatureKeypair {
            algorithm: self,
            public_key: pk,
            secret_key: sk,
        })
    }

    pub fn sign(self, message: &[u8], secret_key: &[u8]) -> Result<Vec<u8>, PqcSignatureError> {
        match self {
            Self::MlDsa44 => {
                let arr: [u8; ml_dsa_44::SK_LEN] = secret_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("ML-DSA-44 sk len".into()))?;
                let sk = ml_dsa_44::PrivateKey::try_from_bytes(arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                let sig = sk
                    .try_sign(message, &[])
                    .map_err(|e| PqcSignatureError::SigningFailed(e.to_string()))?;
                Ok(sig.to_vec())
            }
            Self::MlDsa65 => {
                let arr: [u8; ml_dsa_65::SK_LEN] = secret_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("ML-DSA-65 sk len".into()))?;
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                let sig = sk
                    .try_sign(message, &[])
                    .map_err(|e| PqcSignatureError::SigningFailed(e.to_string()))?;
                Ok(sig.to_vec())
            }
            Self::MlDsa87 => {
                let arr: [u8; ml_dsa_87::SK_LEN] = secret_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("ML-DSA-87 sk len".into()))?;
                let sk = ml_dsa_87::PrivateKey::try_from_bytes(arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                let sig = sk
                    .try_sign(message, &[])
                    .map_err(|e| PqcSignatureError::SigningFailed(e.to_string()))?;
                Ok(sig.to_vec())
            }
            Self::SlhDsaSha2_128f => {
                let arr: [u8; slh_dsa_sha2_128f::SK_LEN] = secret_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA sk len".into()))?;
                let sk = slh_dsa_sha2_128f::PrivateKey::try_from_bytes(arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                let sig = sk
                    .try_sign(message, &[], false)
                    .map_err(|e| PqcSignatureError::SigningFailed(e.to_string()))?;
                Ok(sig.to_vec())
            }
            Self::SlhDsaSha2_128s => {
                let arr: [u8; slh_dsa_sha2_128s::SK_LEN] = secret_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA sk len".into()))?;
                let sk = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                let sig = sk
                    .try_sign(message, &[], false)
                    .map_err(|e| PqcSignatureError::SigningFailed(e.to_string()))?;
                Ok(sig.to_vec())
            }
            Self::SlhDsaSha2_256f => {
                let arr: [u8; slh_dsa_sha2_256f::SK_LEN] = secret_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA sk len".into()))?;
                let sk = slh_dsa_sha2_256f::PrivateKey::try_from_bytes(arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                let sig = sk
                    .try_sign(message, &[], false)
                    .map_err(|e| PqcSignatureError::SigningFailed(e.to_string()))?;
                Ok(sig.to_vec())
            }
            Self::SlhDsaShake128f => {
                let arr: [u8; slh_dsa_shake_128f::SK_LEN] = secret_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA sk len".into()))?;
                let sk = slh_dsa_shake_128f::PrivateKey::try_from_bytes(arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                let sig = sk
                    .try_sign(message, &[], false)
                    .map_err(|e| PqcSignatureError::SigningFailed(e.to_string()))?;
                Ok(sig.to_vec())
            }
            Self::SlhDsaShake256f => {
                let arr: [u8; slh_dsa_shake_256f::SK_LEN] = secret_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA sk len".into()))?;
                let sk = slh_dsa_shake_256f::PrivateKey::try_from_bytes(arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                let sig = sk
                    .try_sign(message, &[], false)
                    .map_err(|e| PqcSignatureError::SigningFailed(e.to_string()))?;
                Ok(sig.to_vec())
            }
        }
    }

    pub fn verify(
        self,
        message: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool, PqcSignatureError> {
        match self {
            Self::MlDsa44 => {
                let pk_arr: [u8; ml_dsa_44::PK_LEN] = public_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("ML-DSA-44 pk len".into()))?;
                let sig_arr: [u8; ml_dsa_44::SIG_LEN] = signature
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("ML-DSA-44 sig len".into()))?;
                let pk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                Ok(pk.verify(message, &sig_arr, &[]))
            }
            Self::MlDsa65 => {
                let pk_arr: [u8; ml_dsa_65::PK_LEN] = public_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("ML-DSA-65 pk len".into()))?;
                let sig_arr: [u8; ml_dsa_65::SIG_LEN] = signature
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("ML-DSA-65 sig len".into()))?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                Ok(pk.verify(message, &sig_arr, &[]))
            }
            Self::MlDsa87 => {
                let pk_arr: [u8; ml_dsa_87::PK_LEN] = public_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("ML-DSA-87 pk len".into()))?;
                let sig_arr: [u8; ml_dsa_87::SIG_LEN] = signature
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("ML-DSA-87 sig len".into()))?;
                let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                Ok(pk.verify(message, &sig_arr, &[]))
            }
            Self::SlhDsaSha2_128f => {
                let pk_arr: [u8; slh_dsa_sha2_128f::PK_LEN] = public_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA pk len".into()))?;
                let sig_arr: [u8; slh_dsa_sha2_128f::SIG_LEN] = signature
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA sig len".into()))?;
                let pk = slh_dsa_sha2_128f::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                Ok(pk.verify(message, &sig_arr, &[]))
            }
            Self::SlhDsaSha2_128s => {
                let pk_arr: [u8; slh_dsa_sha2_128s::PK_LEN] = public_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA pk len".into()))?;
                let sig_arr: [u8; slh_dsa_sha2_128s::SIG_LEN] = signature
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA sig len".into()))?;
                let pk = slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                Ok(pk.verify(message, &sig_arr, &[]))
            }
            Self::SlhDsaSha2_256f => {
                let pk_arr: [u8; slh_dsa_sha2_256f::PK_LEN] = public_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA pk len".into()))?;
                let sig_arr: [u8; slh_dsa_sha2_256f::SIG_LEN] = signature
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA sig len".into()))?;
                let pk = slh_dsa_sha2_256f::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                Ok(pk.verify(message, &sig_arr, &[]))
            }
            Self::SlhDsaShake128f => {
                let pk_arr: [u8; slh_dsa_shake_128f::PK_LEN] = public_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA pk len".into()))?;
                let sig_arr: [u8; slh_dsa_shake_128f::SIG_LEN] = signature
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA sig len".into()))?;
                let pk = slh_dsa_shake_128f::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                Ok(pk.verify(message, &sig_arr, &[]))
            }
            Self::SlhDsaShake256f => {
                let pk_arr: [u8; slh_dsa_shake_256f::PK_LEN] = public_key
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA pk len".into()))?;
                let sig_arr: [u8; slh_dsa_shake_256f::SIG_LEN] = signature
                    .try_into()
                    .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA sig len".into()))?;
                let pk = slh_dsa_shake_256f::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
                Ok(pk.verify(message, &sig_arr, &[]))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ml_dsa_all_parameter_sets_and_slh_dsa() {
        let msg = b"Abir Guard AQDI CNSA2 & FIPS 204/205 validation message";
        for alg in [
            PqcSignatureAlg::MlDsa44,
            PqcSignatureAlg::MlDsa65,
            PqcSignatureAlg::MlDsa87,
            PqcSignatureAlg::SlhDsaSha2_128f,
            PqcSignatureAlg::SlhDsaShake128f,
        ] {
            let kp = alg.generate_keypair().unwrap();
            let sig = alg.sign(msg, &kp.secret_key).unwrap();
            assert!(alg.verify(msg, &sig, &kp.public_key).unwrap());
            assert!(!alg.verify(b"tampered", &sig, &kp.public_key).unwrap());
        }
        assert!(PqcSignatureAlg::MlDsa87.is_cnsa2_compatible());
        assert!(!PqcSignatureAlg::MlDsa65.is_cnsa2_compatible());
    }

    #[test]
    fn test_cross_sdk_mldsa87_vector_verifies_and_rejects_tamper() {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let raw = include_str!("../tests/vectors/crypto_vectors.json");
        let parsed: serde_json::Value = serde_json::from_str(raw).unwrap();
        let vec = &parsed["mldsa87_fips204"];
        let msg = vec["message_ascii"].as_str().unwrap().as_bytes();
        let pk = B64.decode(vec["pk_b64"].as_str().unwrap()).unwrap();
        let sig = B64.decode(vec["sig_b64"].as_str().unwrap()).unwrap();

        assert!(PqcSignatureAlg::MlDsa87.verify(msg, &sig, &pk).unwrap());
        assert!(!PqcSignatureAlg::MlDsa87
            .verify(b"tampered-cross-sdk-msg", &sig, &pk)
            .unwrap());
    }
}
