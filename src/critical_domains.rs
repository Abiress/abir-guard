//! Critical Infrastructure Domain Algorithms
//!
//! Provides continuous forward-secure & post-compromise symmetric/HKDF
//! Double Ratchet sessions, 5G/6G SUCI home-network identity concealment and
//! slice KDFs, TESLA delayed-disclosure SHA-256 key-chain broadcast authentication
//! for Avionics ADS-B / V2X, and multi-cipher AEAD agility (AES-256-GCM /
//! ChaCha20-Poly1305).

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use aes_gcm_siv::{aead::Payload as SivPayload, Aes256GcmSiv, Nonce as SivNonce};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ring::aead::{Aad, LessSafeKey, Nonce as RingNonce, UnboundKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum CriticalDomainError {
    #[error("invalid parameters: {0}")]
    InvalidParams(String),
    #[error("unsupported network slice: {0}")]
    UnsupportedSlice(String),
    #[error("unsupported cipher: {0}")]
    UnsupportedCipher(String),
    #[error("ratchet out of sync or tampered")]
    RatchetError,
    #[error("cryptographic failure: {0}")]
    CryptoError(String),
}

/// Signal-style continuous forward-secure asymmetric+symmetric ratchet channel.
pub struct PqDoubleRatchet {
    is_initiator: bool,
    epoch: u64,
    send_chain: [u8; 32],
    recv_chain: [u8; 32],
    tx_n: u64,
    rx_n: u64,
}

impl Drop for PqDoubleRatchet {
    fn drop(&mut self) {
        self.send_chain.zeroize();
        self.recv_chain.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetEnvelope {
    pub epoch: u64,
    pub msg_number: u64,
    pub nonce: String,
    pub ciphertext: String,
}

impl PqDoubleRatchet {
    pub fn pair(root_key: &[u8; 32]) -> (Self, Self) {
        let hk = Hkdf::<Sha256>::new(Some(b"Abir-Guard-Ratchet-Pair-2026"), root_key);
        let mut init_chains = [0u8; 64];
        hk.expand(b"chains", &mut init_chains).expect("HKDF 64B");
        let mut c_a = [0u8; 32];
        let mut c_b = [0u8; 32];
        c_a.copy_from_slice(&init_chains[..32]);
        c_b.copy_from_slice(&init_chains[32..]);
        let alice = Self {
            is_initiator: true,
            epoch: 1,
            send_chain: c_a,
            recv_chain: c_b,
            tx_n: 0,
            rx_n: 0,
        };
        let bob = Self {
            is_initiator: false,
            epoch: 1,
            send_chain: c_b,
            recv_chain: c_a,
            tx_n: 0,
            rx_n: 0,
        };
        (alice, bob)
    }

    fn step_chain(chain: &mut [u8; 32]) -> [u8; 32] {
        let mut m1 = <HmacSha256 as Mac>::new_from_slice(chain).expect("HMAC");
        m1.update(b"\x01");
        let msg_key: [u8; 32] = m1.finalize().into_bytes().into();

        let mut m2 = <HmacSha256 as Mac>::new_from_slice(chain).expect("HMAC");
        m2.update(b"\x02");
        let next: [u8; 32] = m2.finalize().into_bytes().into();
        *chain = next;
        msg_key
    }

    pub fn rekey_epoch(&mut self, kem_shared_secret: &[u8]) -> Result<(), CriticalDomainError> {
        if kem_shared_secret.len() < 16 {
            return Err(CriticalDomainError::InvalidParams(
                "kem_shared_secret too short".into(),
            ));
        }
        let mut combined = [0u8; 64];
        if self.is_initiator {
            combined[..32].copy_from_slice(&self.send_chain);
            combined[32..].copy_from_slice(&self.recv_chain);
        } else {
            combined[..32].copy_from_slice(&self.recv_chain);
            combined[32..].copy_from_slice(&self.send_chain);
        }
        let hk = Hkdf::<Sha256>::new(Some(&combined), kem_shared_secret);
        let mut next = [0u8; 64];
        hk.expand(b"Abir-Guard-PQ-Ratchet-Step", &mut next)
            .map_err(|_| CriticalDomainError::CryptoError("HKDF step failed".into()))?;
        if self.is_initiator {
            self.send_chain.copy_from_slice(&next[..32]);
            self.recv_chain.copy_from_slice(&next[32..]);
        } else {
            self.recv_chain.copy_from_slice(&next[..32]);
            self.send_chain.copy_from_slice(&next[32..]);
        }
        self.epoch = self.epoch.saturating_add(1);
        self.tx_n = 0;
        self.rx_n = 0;
        next.zeroize();
        combined.zeroize();
        Ok(())
    }

    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<RatchetEnvelope, CriticalDomainError> {
        let msg_key = Self::step_chain(&mut self.send_chain);
        let msg_num = self.tx_n;
        self.tx_n = self.tx_n.saturating_add(1);

        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;

        let mut full_aad = Vec::with_capacity(aad.len() + 8);
        full_aad.extend_from_slice(aad);
        full_aad.extend_from_slice(&msg_num.to_be_bytes());

        let unbound = UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &msg_key)
            .map_err(|_| CriticalDomainError::CryptoError("Invalid key".into()))?;
        let key = LessSafeKey::new(unbound);
        let mut buf = plaintext.to_vec();
        key.seal_in_place_append_tag(
            RingNonce::assume_unique_for_key(nonce),
            Aad::from(&full_aad),
            &mut buf,
        )
        .map_err(|_| CriticalDomainError::CryptoError("Encrypt failed".into()))?;

        Ok(RatchetEnvelope {
            epoch: self.epoch,
            msg_number: msg_num,
            nonce: BASE64.encode(nonce),
            ciphertext: BASE64.encode(buf),
        })
    }

    pub fn decrypt(
        &mut self,
        env: &RatchetEnvelope,
        aad: &[u8],
    ) -> Result<Vec<u8>, CriticalDomainError> {
        if env.epoch != self.epoch || env.msg_number != self.rx_n {
            return Err(CriticalDomainError::RatchetError);
        }
        let mut candidate_chain = self.recv_chain;
        let msg_key = Self::step_chain(&mut candidate_chain);

        let nonce_vec = BASE64
            .decode(&env.nonce)
            .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
        let nonce: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| CriticalDomainError::RatchetError)?;
        let mut buf = BASE64
            .decode(&env.ciphertext)
            .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;

        let mut full_aad = Vec::with_capacity(aad.len() + 8);
        full_aad.extend_from_slice(aad);
        full_aad.extend_from_slice(&env.msg_number.to_be_bytes());

        let unbound = UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &msg_key)
            .map_err(|_| CriticalDomainError::CryptoError("Invalid key".into()))?;
        let key = LessSafeKey::new(unbound);
        let plain = key
            .open_in_place(
                RingNonce::assume_unique_for_key(nonce),
                Aad::from(&full_aad),
                &mut buf,
            )
            .map_err(|_| CriticalDomainError::RatchetError)?;

        self.recv_chain = candidate_chain;
        self.rx_n = self.rx_n.saturating_add(1);
        Ok(plain.to_vec())
    }
}

/// 5G/6G/NTN-SatCom network-slice isolated key derivation and SUCI concealment.
pub struct TelecomSuciPq {
    pub home_network_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConcealedSuci {
    pub home_network_id: String,
    pub nonce: String,
    pub ciphertext: String,
}

impl TelecomSuciPq {
    pub fn new(home_network_id: &str) -> Result<Self, CriticalDomainError> {
        if home_network_id.is_empty() {
            return Err(CriticalDomainError::InvalidParams(
                "home_network_id cannot be empty".into(),
            ));
        }
        Ok(Self {
            home_network_id: home_network_id.to_owned(),
        })
    }

    pub fn conceal_supi(
        &self,
        supi: &str,
        shared_secret: &[u8],
    ) -> Result<ConcealedSuci, CriticalDomainError> {
        if supi.is_empty() || supi.len() > 64 || shared_secret.len() < 16 {
            return Err(CriticalDomainError::InvalidParams(
                "Invalid SUPI or shared secret".into(),
            ));
        }
        let hk = Hkdf::<Sha256>::new(Some(self.home_network_id.as_bytes()), shared_secret);
        let mut key = [0u8; 32];
        hk.expand(b"Abir-Guard-5G-SUCI-PQC", &mut key)
            .map_err(|_| CriticalDomainError::CryptoError("HKDF failed".into()))?;
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
        key.zeroize();
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
        let ct = cipher
            .encrypt(
                AesNonce::from_slice(&nonce),
                Payload {
                    msg: supi.as_bytes(),
                    aad: self.home_network_id.as_bytes(),
                },
            )
            .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
        Ok(ConcealedSuci {
            home_network_id: self.home_network_id.clone(),
            nonce: BASE64.encode(nonce),
            ciphertext: BASE64.encode(ct),
        })
    }

    pub fn reveal_supi(
        &self,
        suci: &ConcealedSuci,
        shared_secret: &[u8],
    ) -> Result<String, CriticalDomainError> {
        if suci.home_network_id != self.home_network_id || shared_secret.len() < 16 {
            return Err(CriticalDomainError::InvalidParams(
                "Network ID mismatch".into(),
            ));
        }
        let hk = Hkdf::<Sha256>::new(Some(self.home_network_id.as_bytes()), shared_secret);
        let mut key = [0u8; 32];
        hk.expand(b"Abir-Guard-5G-SUCI-PQC", &mut key)
            .map_err(|_| CriticalDomainError::CryptoError("HKDF failed".into()))?;
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
        key.zeroize();
        let nonce = BASE64
            .decode(&suci.nonce)
            .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
        let nonce_arr: [u8; 12] = nonce.try_into().map_err(|_| {
            CriticalDomainError::CryptoError("Invalid SUCI nonce length (expected 12 bytes)".into())
        })?;
        let ct = BASE64
            .decode(&suci.ciphertext)
            .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
        let pt = cipher
            .decrypt(
                AesNonce::from_slice(&nonce_arr),
                Payload {
                    msg: &ct,
                    aad: self.home_network_id.as_bytes(),
                },
            )
            .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
        String::from_utf8(pt).map_err(|e| CriticalDomainError::CryptoError(e.to_string()))
    }

    pub fn derive_slice_key(
        &self,
        session_secret: &[u8],
        slice_type: &str,
        nssai: &str,
    ) -> Result<[u8; 32], CriticalDomainError> {
        if !matches!(slice_type, "eMBB" | "URLLC" | "mMTC" | "NTN" | "V2X") {
            return Err(CriticalDomainError::UnsupportedSlice(slice_type.to_owned()));
        }
        if session_secret.len() < 16 || nssai.is_empty() {
            return Err(CriticalDomainError::InvalidParams(
                "Invalid secret or NSSAI".into(),
            ));
        }
        let hk = Hkdf::<Sha256>::new(Some(b"Abir-Guard-5G-Slice-Isolation"), session_secret);
        let mut out = [0u8; 32];
        let info = format!("{}|{}|{}", self.home_network_id, slice_type, nssai);
        hk.expand(info.as_bytes(), &mut out)
            .map_err(|_| CriticalDomainError::CryptoError("HKDF failed".into()))?;
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeslaPacket {
    pub slot: usize,
    pub payload: Vec<u8>,
    pub mac: [u8; 32],
}

/// TESLA one-way SHA-256 key-chain broadcast authentication for Avionics/V2X.
pub struct TeslaBroadcastAuth {
    pub chain_length: usize,
    keys: Vec<[u8; 32]>,
    pub anchor: [u8; 32],
}

impl Drop for TeslaBroadcastAuth {
    fn drop(&mut self) {
        for k in &mut self.keys {
            k.zeroize();
        }
    }
}

impl TeslaBroadcastAuth {
    pub fn new(chain_length: usize, seed: &[u8]) -> Result<Self, CriticalDomainError> {
        if chain_length < 4 || seed.len() < 16 {
            return Err(CriticalDomainError::InvalidParams(
                "Invalid TESLA chain_length or seed".into(),
            ));
        }
        let mut tail_h = Sha256::new();
        tail_h.update(b"TESLA-TAIL|");
        tail_h.update(seed);
        let mut keys = Vec::with_capacity(chain_length + 1);
        keys.push(tail_h.finalize().into());
        for _ in 0..chain_length {
            let mut h = Sha256::new();
            h.update(b"TESLA-STEP|");
            h.update(keys.last().unwrap());
            keys.push(h.finalize().into());
        }
        keys.reverse();
        let anchor = keys[0];
        Ok(Self {
            chain_length,
            keys,
            anchor,
        })
    }

    pub fn sign_slot(
        &self,
        slot: usize,
        payload: &[u8],
    ) -> Result<TeslaPacket, CriticalDomainError> {
        if slot == 0 || slot > self.chain_length {
            return Err(CriticalDomainError::InvalidParams(
                "slot out of range".into(),
            ));
        }
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.keys[slot])
            .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
        mac.update(&(slot as u64).to_be_bytes());
        mac.update(payload);
        Ok(TeslaPacket {
            slot,
            payload: payload.to_vec(),
            mac: mac.finalize().into_bytes().into(),
        })
    }

    pub fn disclose_key(&self, slot: usize) -> Result<[u8; 32], CriticalDomainError> {
        if slot == 0 || slot > self.chain_length {
            return Err(CriticalDomainError::InvalidParams(
                "slot out of range".into(),
            ));
        }
        Ok(self.keys[slot])
    }

    pub fn verify_disclosed(
        packet: &TeslaPacket,
        disclosed_key: &[u8; 32],
        anchor: &[u8; 32],
    ) -> bool {
        // Slot 0 holds the public anchor itself; bound slot to prevent CPU DoS.
        if packet.slot == 0 || packet.slot > 1_000_000 {
            return false;
        }
        let mut cur = *disclosed_key;
        for _ in 0..packet.slot {
            let mut h = Sha256::new();
            h.update(b"TESLA-STEP|");
            h.update(cur);
            cur = h.finalize().into();
        }
        let diff = cur
            .iter()
            .zip(anchor.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff != 0 {
            return false;
        }
        let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(disclosed_key) else {
            return false;
        };
        mac.update(&(packet.slot as u64).to_be_bytes());
        mac.update(&packet.payload);
        mac.verify_slice(&packet.mac).is_ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AeadAlgorithm {
    Aes256Gcm,
    Aes256GcmSiv,
    ChaCha20Poly1305,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgileEnvelope {
    pub algorithm: AeadAlgorithm,
    pub nonce: String,
    pub ciphertext: String,
}

/// Multi-cipher AEAD engine supporting AES-256-GCM and ChaCha20-Poly1305.
pub struct CipherAgilityEngine {
    pub algorithm: AeadAlgorithm,
}

impl CipherAgilityEngine {
    pub fn new(algorithm: AeadAlgorithm) -> Self {
        Self { algorithm }
    }

    pub fn seal(
        &self,
        key: &[u8; 32],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<AgileEnvelope, CriticalDomainError> {
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;

        let ct = match self.algorithm {
            AeadAlgorithm::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(key)
                    .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
                cipher
                    .encrypt(
                        AesNonce::from_slice(&nonce),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?
            }
            AeadAlgorithm::Aes256GcmSiv => {
                let cipher = Aes256GcmSiv::new_from_slice(key)
                    .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
                cipher
                    .encrypt(
                        SivNonce::from_slice(&nonce),
                        SivPayload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let unbound = UnboundKey::new(&ring::aead::CHACHA20_POLY1305, key)
                    .map_err(|_| CriticalDomainError::CryptoError("Invalid key".into()))?;
                let cipher = LessSafeKey::new(unbound);
                let mut buf = plaintext.to_vec();
                cipher
                    .seal_in_place_append_tag(
                        RingNonce::assume_unique_for_key(nonce),
                        Aad::from(aad),
                        &mut buf,
                    )
                    .map_err(|_| CriticalDomainError::CryptoError("Encrypt failed".into()))?;
                buf
            }
        };

        Ok(AgileEnvelope {
            algorithm: self.algorithm,
            nonce: BASE64.encode(nonce),
            ciphertext: BASE64.encode(ct),
        })
    }

    pub fn open(
        &self,
        key: &[u8; 32],
        env: &AgileEnvelope,
        aad: &[u8],
    ) -> Result<Vec<u8>, CriticalDomainError> {
        if env.algorithm != self.algorithm {
            return Err(CriticalDomainError::UnsupportedCipher(
                "Algorithm mismatch".into(),
            ));
        }
        let nonce_vec = BASE64
            .decode(&env.nonce)
            .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
        let nonce: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| CriticalDomainError::CryptoError("Invalid nonce".into()))?;
        let mut ct = BASE64
            .decode(&env.ciphertext)
            .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;

        match self.algorithm {
            AeadAlgorithm::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(key)
                    .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
                cipher
                    .decrypt(AesNonce::from_slice(&nonce), Payload { msg: &ct, aad })
                    .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))
            }
            AeadAlgorithm::Aes256GcmSiv => {
                let cipher = Aes256GcmSiv::new_from_slice(key)
                    .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))?;
                cipher
                    .decrypt(SivNonce::from_slice(&nonce), SivPayload { msg: &ct, aad })
                    .map_err(|e| CriticalDomainError::CryptoError(e.to_string()))
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let unbound = UnboundKey::new(&ring::aead::CHACHA20_POLY1305, key)
                    .map_err(|_| CriticalDomainError::CryptoError("Invalid key".into()))?;
                let cipher = LessSafeKey::new(unbound);
                let plain = cipher
                    .open_in_place(
                        RingNonce::assume_unique_for_key(nonce),
                        Aad::from(aad),
                        &mut ct,
                    )
                    .map_err(|_| CriticalDomainError::CryptoError("Decrypt failed".into()))?;
                Ok(plain.to_vec())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_double_ratchet_and_pq_rekey_step() {
        let root = [0x33u8; 32];
        let (mut alice, mut bob) = PqDoubleRatchet::pair(&root);
        let e1 = alice.encrypt(b"tactical-msg-1", b"hdr").unwrap();
        assert_eq!(bob.decrypt(&e1, b"hdr").unwrap(), b"tactical-msg-1");

        // Post-compromise rekey step with fresh KEM shared secret
        let kem_ss = [0x88u8; 32];
        alice.rekey_epoch(&kem_ss).unwrap();
        bob.rekey_epoch(&kem_ss).unwrap();
        let e2 = alice.encrypt(b"tactical-msg-2", b"hdr").unwrap();
        assert_eq!(bob.decrypt(&e2, b"hdr").unwrap(), b"tactical-msg-2");
    }

    #[test]
    fn test_telecom_suci_and_slice_kdf() {
        let tel = TelecomSuciPq::new("mcc404.mnc45.3gppnetwork.org").unwrap();
        let suci = tel.conceal_supi("404451234567890", &[0x44u8; 32]).unwrap();
        let revealed = tel.reveal_supi(&suci, &[0x44u8; 32]).unwrap();
        assert_eq!(revealed, "404451234567890");

        let k_ntn = tel
            .derive_slice_key(&[0x44u8; 32], "NTN", "01-SAT")
            .unwrap();
        let k_urllc = tel
            .derive_slice_key(&[0x44u8; 32], "URLLC", "01-SAT")
            .unwrap();
        assert_ne!(k_ntn, k_urllc);
    }

    #[test]
    fn test_tesla_broadcast_chain_and_tamper() {
        let tesla = TeslaBroadcastAuth::new(16, &[0x91u8; 32]).unwrap();
        let pkt = tesla.sign_slot(3, b"ADS-B:ICAO-8002A1:ALT-35000").unwrap();
        let k3 = tesla.disclose_key(3).unwrap();
        assert!(TeslaBroadcastAuth::verify_disclosed(
            &pkt,
            &k3,
            &tesla.anchor
        ));

        let mut forged = pkt.clone();
        forged.payload[0] ^= 1;
        assert!(!TeslaBroadcastAuth::verify_disclosed(
            &forged,
            &k3,
            &tesla.anchor
        ));
    }

    #[test]
    fn test_cipher_agility_both_algorithms() {
        let key = [0x77u8; 32];
        for alg in [
            AeadAlgorithm::Aes256Gcm,
            AeadAlgorithm::Aes256GcmSiv,
            AeadAlgorithm::ChaCha20Poly1305,
        ] {
            let engine = CipherAgilityEngine::new(alg);
            let env = engine.seal(&key, b"rtu-telemetry", b"aad-v35").unwrap();
            assert_eq!(
                engine.open(&key, &env, b"aad-v35").unwrap(),
                b"rtu-telemetry"
            );
        }
    }

    #[test]
    fn test_tesla_slot_zero_anchor_forgery_and_max_slot_rejected() {
        let tesla = TeslaBroadcastAuth::new(8, &[0x55u8; 32]).unwrap();
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&tesla.anchor).expect("HMAC key");
        mac.update(&0u64.to_be_bytes());
        mac.update(b"FORGED-SLOT-ZERO");
        let forged_zero = TeslaPacket {
            slot: 0,
            payload: b"FORGED-SLOT-ZERO".to_vec(),
            mac: mac.finalize().into_bytes().into(),
        };
        assert!(!TeslaBroadcastAuth::verify_disclosed(
            &forged_zero,
            &tesla.anchor,
            &tesla.anchor
        ));

        let dos_pkt = TeslaPacket {
            slot: usize::MAX,
            payload: b"DOS".to_vec(),
            mac: [0u8; 32],
        };
        assert!(!TeslaBroadcastAuth::verify_disclosed(
            &dos_pkt,
            &tesla.anchor,
            &tesla.anchor
        ));
    }
}
