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
    slh_dsa_sha2_128f, slh_dsa_sha2_128s, slh_dsa_sha2_192f, slh_dsa_sha2_192s, slh_dsa_sha2_256f,
    slh_dsa_sha2_256s, slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f,
    slh_dsa_shake_192s, slh_dsa_shake_256f, slh_dsa_shake_256s,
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
    SlhDsaSha2_192f,
    SlhDsaSha2_192s,
    SlhDsaSha2_256f,
    SlhDsaSha2_256s,
    SlhDsaShake128f,
    SlhDsaShake128s,
    SlhDsaShake192f,
    SlhDsaShake192s,
    SlhDsaShake256f,
    SlhDsaShake256s,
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

macro_rules! slh_keygen {
    ($mod:ident) => {{
        #[inline(never)]
        fn run() -> Result<(Vec<u8>, Vec<u8>), PqcSignatureError> {
            let (pk, sk) = $mod::KG::try_keygen()
                .map_err(|e| PqcSignatureError::KeyGenFailed(e.to_string()))?;
            Ok((pk.into_bytes().to_vec(), sk.into_bytes().to_vec()))
        }
        run()?
    }};
}

macro_rules! slh_sign {
    ($mod:ident, $msg:expr, $sk:expr) => {{
        #[inline(never)]
        fn run(msg: &[u8], secret_key: &[u8]) -> Result<Vec<u8>, PqcSignatureError> {
            let arr: [u8; $mod::SK_LEN] = secret_key
                .try_into()
                .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA sk len".into()))?;
            let sk = $mod::PrivateKey::try_from_bytes(arr)
                .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
            let sig = sk
                .try_sign(msg, &[], false)
                .map_err(|e| PqcSignatureError::SigningFailed(e.to_string()))?;
            Ok(sig.to_vec())
        }
        run($msg, $sk)
    }};
}

macro_rules! slh_verify {
    ($mod:ident, $msg:expr, $sig:expr, $pk:expr) => {{
        #[inline(never)]
        fn run(msg: &[u8], signature: &[u8], public_key: &[u8]) -> Result<bool, PqcSignatureError> {
            let pk_arr: [u8; $mod::PK_LEN] = public_key
                .try_into()
                .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA pk len".into()))?;
            if signature.len() != $mod::SIG_LEN {
                return Err(PqcSignatureError::InvalidEncoding("SLH-DSA sig len".into()));
            }
            let mut sig_box = vec![0u8; $mod::SIG_LEN].into_boxed_slice();
            sig_box.copy_from_slice(signature);
            let sig_arr: &[u8; $mod::SIG_LEN] = (&*sig_box)
                .try_into()
                .map_err(|_| PqcSignatureError::InvalidEncoding("SLH-DSA sig len".into()))?;
            let pk = $mod::PublicKey::try_from_bytes(pk_arr)
                .map_err(|e| PqcSignatureError::InvalidEncoding(e.to_string()))?;
            Ok(pk.verify(msg, sig_arr, &[]))
        }
        run($msg, $sig, $pk)
    }};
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
            Self::SlhDsaSha2_128f => slh_keygen!(slh_dsa_sha2_128f),
            Self::SlhDsaSha2_128s => slh_keygen!(slh_dsa_sha2_128s),
            Self::SlhDsaSha2_192f => slh_keygen!(slh_dsa_sha2_192f),
            Self::SlhDsaSha2_192s => slh_keygen!(slh_dsa_sha2_192s),
            Self::SlhDsaSha2_256f => slh_keygen!(slh_dsa_sha2_256f),
            Self::SlhDsaSha2_256s => slh_keygen!(slh_dsa_sha2_256s),
            Self::SlhDsaShake128f => slh_keygen!(slh_dsa_shake_128f),
            Self::SlhDsaShake128s => slh_keygen!(slh_dsa_shake_128s),
            Self::SlhDsaShake192f => slh_keygen!(slh_dsa_shake_192f),
            Self::SlhDsaShake192s => slh_keygen!(slh_dsa_shake_192s),
            Self::SlhDsaShake256f => slh_keygen!(slh_dsa_shake_256f),
            Self::SlhDsaShake256s => slh_keygen!(slh_dsa_shake_256s),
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
            Self::SlhDsaSha2_128f => slh_sign!(slh_dsa_sha2_128f, message, secret_key),
            Self::SlhDsaSha2_128s => slh_sign!(slh_dsa_sha2_128s, message, secret_key),
            Self::SlhDsaSha2_192f => slh_sign!(slh_dsa_sha2_192f, message, secret_key),
            Self::SlhDsaSha2_192s => slh_sign!(slh_dsa_sha2_192s, message, secret_key),
            Self::SlhDsaSha2_256f => slh_sign!(slh_dsa_sha2_256f, message, secret_key),
            Self::SlhDsaSha2_256s => slh_sign!(slh_dsa_sha2_256s, message, secret_key),
            Self::SlhDsaShake128f => slh_sign!(slh_dsa_shake_128f, message, secret_key),
            Self::SlhDsaShake128s => slh_sign!(slh_dsa_shake_128s, message, secret_key),
            Self::SlhDsaShake192f => slh_sign!(slh_dsa_shake_192f, message, secret_key),
            Self::SlhDsaShake192s => slh_sign!(slh_dsa_shake_192s, message, secret_key),
            Self::SlhDsaShake256f => slh_sign!(slh_dsa_shake_256f, message, secret_key),
            Self::SlhDsaShake256s => slh_sign!(slh_dsa_shake_256s, message, secret_key),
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
            Self::SlhDsaSha2_128f => slh_verify!(slh_dsa_sha2_128f, message, signature, public_key),
            Self::SlhDsaSha2_128s => slh_verify!(slh_dsa_sha2_128s, message, signature, public_key),
            Self::SlhDsaSha2_192f => slh_verify!(slh_dsa_sha2_192f, message, signature, public_key),
            Self::SlhDsaSha2_192s => slh_verify!(slh_dsa_sha2_192s, message, signature, public_key),
            Self::SlhDsaSha2_256f => slh_verify!(slh_dsa_sha2_256f, message, signature, public_key),
            Self::SlhDsaSha2_256s => slh_verify!(slh_dsa_sha2_256s, message, signature, public_key),
            Self::SlhDsaShake128f => {
                slh_verify!(slh_dsa_shake_128f, message, signature, public_key)
            }
            Self::SlhDsaShake128s => {
                slh_verify!(slh_dsa_shake_128s, message, signature, public_key)
            }
            Self::SlhDsaShake192f => {
                slh_verify!(slh_dsa_shake_192f, message, signature, public_key)
            }
            Self::SlhDsaShake192s => {
                slh_verify!(slh_dsa_shake_192s, message, signature, public_key)
            }
            Self::SlhDsaShake256f => {
                slh_verify!(slh_dsa_shake_256f, message, signature, public_key)
            }
            Self::SlhDsaShake256s => {
                slh_verify!(slh_dsa_shake_256s, message, signature, public_key)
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
