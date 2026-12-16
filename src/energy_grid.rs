//! Energy, Smart Grid & SCADA Security Primitives
//!
//! Implements IEC 62351 / DNP3-SA authenticated substation command sealing via
//! ChaCha20-Poly1305 with strict freshness windows, zero-sum pairwise additive
//! blinding for privacy-preserving DER smart-meter aggregation, and t-of-n
//! black-start/microgrid quorum dispatch authorization.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use fips204::ml_dsa_87;
use fips204::traits::{SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha384};
use std::collections::{HashMap, HashSet};
use thiserror::Error;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;

#[derive(Debug, Error)]
pub enum EnergyGridError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("substation mismatch")]
    SubstationMismatch,
    #[error("unsupported grid role: {0}")]
    UnsupportedRole(String),
    #[error("substation command expired outside freshness window")]
    ExpiredFrame,
    #[error("substation replay detected")]
    ReplayDetected,
    #[error("cryptographic failure: {0}")]
    CryptoError(String),
    #[error("meter report error: {0}")]
    AggregationError(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubstationFrame {
    pub substation_id: String,
    pub role: String,
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub nonce: String,
    pub ciphertext: String,
    #[serde(default = "default_epoch")]
    pub key_epoch: u64,
    #[serde(default = "default_direction")]
    pub direction: String,
}

fn default_epoch() -> u64 {
    1
}

fn default_direction() -> String {
    "BIDI".to_owned()
}

impl SubstationFrame {
    fn aad(&self) -> Vec<u8> {
        if self.key_epoch == 1 && self.direction == "BIDI" {
            format!(
                "{}|{}|{}|{}",
                self.substation_id, self.role, self.sequence, self.timestamp_ms
            )
            .into_bytes()
        } else {
            format!(
                "{}|{}|{}|{}|ep={}|dir={}",
                self.substation_id,
                self.role,
                self.sequence,
                self.timestamp_ms,
                self.key_epoch,
                self.direction
            )
            .into_bytes()
        }
    }
}

/// IEC 62351 / DNP3-SA substation command protector using ChaCha20-Poly1305.
pub struct Iec62351SubstationGuard {
    pub substation_id: String,
    pub max_age_ms: u64,
    pub key_epoch: u64,
    pub tx_direction: String,
    pub rx_direction: String,
    key: [u8; 32],
    tx_seq: u64,
    last_rx_seq: u64,
}

impl Drop for Iec62351SubstationGuard {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Iec62351SubstationGuard {
    pub fn new(
        session_secret: &[u8],
        substation_id: &str,
        max_age_ms: u64,
    ) -> Result<Self, EnergyGridError> {
        if session_secret.len() < 16 || substation_id.is_empty() || max_age_ms == 0 {
            return Err(EnergyGridError::InvalidConfig(
                "Invalid substation parameters".into(),
            ));
        }
        let hk = Hkdf::<Sha256>::new(Some(b"Abir-Guard-IEC62351-Grid-2026"), session_secret);
        let mut key = [0u8; 32];
        hk.expand(substation_id.as_bytes(), &mut key)
            .map_err(|_| EnergyGridError::CryptoError("HKDF expand failed".into()))?;
        Ok(Self {
            substation_id: substation_id.to_owned(),
            max_age_ms,
            key_epoch: 1,
            tx_direction: "BIDI".to_owned(),
            rx_direction: "BIDI".to_owned(),
            key,
            tx_seq: 0,
            last_rx_seq: 0,
        })
    }

    pub fn set_directions(&mut self, tx_direction: &str, rx_direction: &str) {
        self.tx_direction = tx_direction.to_owned();
        self.rx_direction = rx_direction.to_owned();
    }

    pub fn rotate_session_key(&mut self, new_update_secret: &[u8]) -> Result<u64, EnergyGridError> {
        if new_update_secret.len() < 16 {
            return Err(EnergyGridError::InvalidConfig(
                "new_update_secret must be >= 16 bytes".into(),
            ));
        }
        self.key_epoch = self.key_epoch.saturating_add(1);
        let hk = Hkdf::<Sha384>::new(Some(b"Abir-Guard-IEC62351-Grid-2026"), new_update_secret);
        let mut new_key = [0u8; 32];
        let info = format!("{}|epoch={}", self.substation_id, self.key_epoch);
        hk.expand(info.as_bytes(), &mut new_key)
            .map_err(|_| EnergyGridError::CryptoError("HKDF expand failed".into()))?;
        self.key.zeroize();
        self.key = new_key;
        self.tx_seq = 0;
        self.last_rx_seq = 0;
        Ok(self.key_epoch)
    }

    fn validate_role(role: &str) -> Result<(), EnergyGridError> {
        if matches!(
            role,
            "PROTECTION_RELAY"
                | "SCADA_MASTER"
                | "DER_GATEWAY"
                | "PMU_SYNCHRO"
                | "RTU_BAY_CONTROLLER"
                | "SUBSTATION_HMI"
        ) {
            Ok(())
        } else {
            Err(EnergyGridError::UnsupportedRole(role.to_owned()))
        }
    }

    pub fn seal_command(
        &mut self,
        role: &str,
        payload: &[u8],
        timestamp_ms: u64,
        sequence: Option<u64>,
    ) -> Result<SubstationFrame, EnergyGridError> {
        Self::validate_role(role)?;
        let seq = match sequence {
            Some(s) if s > 0 => s,
            Some(_) => {
                return Err(EnergyGridError::InvalidConfig(
                    "sequence must be positive".into(),
                ))
            }
            None => {
                self.tx_seq = self
                    .tx_seq
                    .checked_add(1)
                    .ok_or_else(|| EnergyGridError::InvalidConfig("tx_seq overflow".into()))?;
                self.tx_seq
            }
        };
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;

        let frame = SubstationFrame {
            substation_id: self.substation_id.clone(),
            role: role.to_owned(),
            sequence: seq,
            timestamp_ms,
            nonce: BASE64.encode(nonce_bytes),
            ciphertext: String::new(),
            key_epoch: self.key_epoch,
            direction: self.tx_direction.clone(),
        };
        let aad = frame.aad();
        let unbound = UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &self.key)
            .map_err(|_| EnergyGridError::CryptoError("Invalid ChaCha20 key".into()))?;
        let key = LessSafeKey::new(unbound);
        let mut in_out = payload.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&aad),
            &mut in_out,
        )
        .map_err(|_| EnergyGridError::CryptoError("AEAD seal failed".into()))?;

        Ok(SubstationFrame {
            ciphertext: BASE64.encode(in_out),
            ..frame
        })
    }

    pub fn verify_command(
        &mut self,
        frame: &SubstationFrame,
        now_ms: u64,
    ) -> Result<Vec<u8>, EnergyGridError> {
        if frame.substation_id != self.substation_id {
            return Err(EnergyGridError::SubstationMismatch);
        }
        Self::validate_role(&frame.role)?;
        if self.rx_direction != "BIDI" && frame.direction != self.rx_direction {
            return Err(EnergyGridError::ReplayDetected);
        }
        if frame.key_epoch != self.key_epoch {
            return Err(EnergyGridError::ReplayDetected);
        }
        if now_ms.abs_diff(frame.timestamp_ms) > self.max_age_ms {
            return Err(EnergyGridError::ExpiredFrame);
        }
        if frame.sequence <= self.last_rx_seq {
            return Err(EnergyGridError::ReplayDetected);
        }

        let nonce_vec = BASE64
            .decode(&frame.nonce)
            .map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;
        let nonce_arr: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| EnergyGridError::CryptoError("Invalid nonce length".into()))?;
        let mut in_out = BASE64
            .decode(&frame.ciphertext)
            .map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;

        let aad = frame.aad();
        let unbound = UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &self.key)
            .map_err(|_| EnergyGridError::CryptoError("Invalid ChaCha20 key".into()))?;
        let key = LessSafeKey::new(unbound);
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_arr),
                Aad::from(&aad),
                &mut in_out,
            )
            .map_err(|_| EnergyGridError::CryptoError("Authentication failed".into()))?;

        self.last_rx_seq = frame.sequence;
        Ok(plain.to_vec())
    }
}

fn default_goose_epoch() -> u64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GooseSvFrame {
    pub gocb_ref: String,
    pub app_id: u16,
    pub st_num: u64,
    pub sq_num: u64,
    pub timestamp_ms: u64,
    pub simulation: bool,
    #[serde(default = "default_goose_epoch")]
    pub key_epoch: u64,
    pub payload_b64: String,
    pub mac_hex: String,
}

impl GooseSvFrame {
    fn canonical_bytes(&self) -> Vec<u8> {
        format!(
            "GOOSE|{}|0x{:04x}|{}|{}|{}|sim={}|ep={}|{}",
            self.gocb_ref,
            self.app_id,
            self.st_num,
            self.sq_num,
            self.timestamp_ms,
            u8::from(self.simulation),
            self.key_epoch,
            self.payload_b64
        )
        .into_bytes()
    }
}

/// IEC 61850 / IEC 62351-6 inspired sub-millisecond GOOSE/SV anti-spoofing guard.
pub struct GooseSvFrameGuard {
    pub gocb_ref: String,
    pub app_id: u16,
    pub max_age_ms: u64,
    pub allow_simulation: bool,
    pub key_epoch: u64,
    mac_key: [u8; 32],
    last_rx_tuple: (u64, u64),
}

impl Drop for GooseSvFrameGuard {
    fn drop(&mut self) {
        self.mac_key.zeroize();
    }
}

impl GooseSvFrameGuard {
    pub fn new(
        shared_secret: &[u8],
        gocb_ref: &str,
        app_id: u16,
        max_age_ms: u64,
        allow_simulation: bool,
    ) -> Result<Self, EnergyGridError> {
        if shared_secret.len() < 16 || gocb_ref.is_empty() || max_age_ms == 0 {
            return Err(EnergyGridError::InvalidConfig(
                "Invalid GOOSE/SV parameters".into(),
            ));
        }
        let hk = Hkdf::<Sha384>::new(Some(b"Abir-Guard-IEC62351-6-GOOSE"), shared_secret);
        let mut mac_key = [0u8; 32];
        let info = format!("{gocb_ref}|{app_id}");
        hk.expand(info.as_bytes(), &mut mac_key)
            .map_err(|_| EnergyGridError::CryptoError("HKDF failed".into()))?;
        Ok(Self {
            gocb_ref: gocb_ref.to_owned(),
            app_id,
            max_age_ms,
            allow_simulation,
            key_epoch: 1,
            mac_key,
            last_rx_tuple: (0, 0),
        })
    }

    pub fn rotate_session_key(&mut self, new_shared_secret: &[u8]) -> Result<u64, EnergyGridError> {
        if new_shared_secret.len() < 16 {
            return Err(EnergyGridError::InvalidConfig(
                "new_shared_secret must be at least 16 bytes".into(),
            ));
        }
        let next_epoch = self
            .key_epoch
            .checked_add(1)
            .ok_or_else(|| EnergyGridError::InvalidConfig("GOOSE key_epoch overflow".into()))?;
        let hk = Hkdf::<Sha384>::new(Some(b"Abir-Guard-IEC62351-6-GOOSE"), new_shared_secret);
        let mut mac_key = [0u8; 32];
        let info = format!("{}|{}|ep={next_epoch}", self.gocb_ref, self.app_id);
        hk.expand(info.as_bytes(), &mut mac_key)
            .map_err(|_| EnergyGridError::CryptoError("HKDF rotate failed".into()))?;
        self.mac_key.zeroize();
        self.mac_key = mac_key;
        self.key_epoch = next_epoch;
        self.last_rx_tuple = (0, 0);
        Ok(self.key_epoch)
    }

    pub fn authenticate_frame(
        &self,
        st_num: u64,
        sq_num: u64,
        payload: &[u8],
        timestamp_ms: u64,
        simulation: bool,
    ) -> Result<GooseSvFrame, EnergyGridError> {
        if st_num == 0 {
            return Err(EnergyGridError::InvalidConfig("st_num must be >= 1".into()));
        }
        if simulation && !self.allow_simulation {
            return Err(EnergyGridError::InvalidConfig(
                "Refusing simulation=True GOOSE frame in production mode".into(),
            ));
        }
        let mut frame = GooseSvFrame {
            gocb_ref: self.gocb_ref.clone(),
            app_id: self.app_id,
            st_num,
            sq_num,
            timestamp_ms,
            simulation,
            key_epoch: self.key_epoch,
            payload_b64: BASE64.encode(payload),
            mac_hex: String::new(),
        };
        let mut mac = <HmacSha384 as Mac>::new_from_slice(&self.mac_key)
            .map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;
        mac.update(&frame.canonical_bytes());
        frame.mac_hex = hex::encode(mac.finalize().into_bytes());
        Ok(frame)
    }

    pub fn verify_frame(
        &mut self,
        frame: &GooseSvFrame,
        now_ms: u64,
    ) -> Result<Vec<u8>, EnergyGridError> {
        if frame.gocb_ref != self.gocb_ref || frame.app_id != self.app_id {
            return Err(EnergyGridError::SubstationMismatch);
        }
        if frame.st_num == 0 {
            return Err(EnergyGridError::InvalidConfig(
                "GOOSE st_num must be >= 1".into(),
            ));
        }
        if frame.key_epoch != self.key_epoch {
            return Err(EnergyGridError::CryptoError(
                "GOOSE key_epoch mismatch".into(),
            ));
        }
        if frame.simulation && !self.allow_simulation {
            return Err(EnergyGridError::CryptoError(
                "Spoofed simulation=True GOOSE frame".into(),
            ));
        }
        if now_ms.abs_diff(frame.timestamp_ms) > self.max_age_ms {
            return Err(EnergyGridError::ExpiredFrame);
        }
        let mut mac = <HmacSha384 as Mac>::new_from_slice(&self.mac_key)
            .map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;
        mac.update(&frame.canonical_bytes());
        let raw_mac =
            hex::decode(&frame.mac_hex).map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;
        mac.verify_slice(&raw_mac)
            .map_err(|_| EnergyGridError::CryptoError("GOOSE MAC mismatch".into()))?;
        let cand = (frame.st_num, frame.sq_num);
        if cand <= self.last_rx_tuple {
            return Err(EnergyGridError::ReplayDetected);
        }
        let decoded = BASE64
            .decode(&frame.payload_b64)
            .map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;
        self.last_rx_tuple = cand;
        Ok(decoded)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindedMeterReport {
    pub meter_id: String,
    pub feeder_id: String,
    pub epoch: u64,
    pub blinded_value: u64,
    pub commitment: String,
}

/// Privacy-preserving DER smart-meter aggregator using zero-sum Z_{2^64} masks.
pub struct DerPrivateAggregator {
    pub feeder_id: String,
    seed: Vec<u8>,
    commit_key: [u8; 32],
    meter_ids: Vec<String>,
}

impl Drop for DerPrivateAggregator {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.commit_key.zeroize();
    }
}

impl DerPrivateAggregator {
    pub fn new(
        feeder_id: &str,
        cluster_seed: &[u8],
        meter_ids: Vec<String>,
    ) -> Result<Self, EnergyGridError> {
        let unique: HashSet<&String> = meter_ids.iter().collect();
        if feeder_id.is_empty()
            || cluster_seed.len() < 16
            || !(2..=65536).contains(&meter_ids.len())
            || unique.len() != meter_ids.len()
        {
            return Err(EnergyGridError::InvalidConfig(
                "Invalid DER aggregator parameters".into(),
            ));
        }
        let hk = Hkdf::<Sha256>::new(Some(b"Abir-Guard-DER-Commit-2026"), cluster_seed);
        let mut commit_key = [0u8; 32];
        hk.expand(feeder_id.as_bytes(), &mut commit_key)
            .map_err(|_| EnergyGridError::CryptoError("HKDF commit_key failed".into()))?;
        let mut sorted = meter_ids;
        sorted.sort();
        Ok(Self {
            feeder_id: feeder_id.to_owned(),
            seed: cluster_seed.to_vec(),
            commit_key,
            meter_ids: sorted,
        })
    }

    fn commitment_payload(&self, epoch: u64, meter_id: &str, blinded_value: u64) -> Vec<u8> {
        let parts: [&[u8]; 4] = [
            self.feeder_id.as_bytes(),
            &epoch.to_be_bytes(),
            meter_id.as_bytes(),
            &blinded_value.to_be_bytes(),
        ];
        let mut out = Vec::new();
        for p in parts {
            out.extend_from_slice(&(p.len() as u32).to_be_bytes());
            out.extend_from_slice(p);
        }
        out
    }

    fn compute_commitment(
        &self,
        epoch: u64,
        meter_id: &str,
        blinded_value: u64,
    ) -> Result<String, EnergyGridError> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.commit_key)
            .map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;
        mac.update(&self.commitment_payload(epoch, meter_id, blinded_value));
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn pair_mask(&self, m_a: &str, m_b: &str, epoch: u64) -> u64 {
        let (lo, hi) = if m_a < m_b { (m_a, m_b) } else { (m_b, m_a) };
        let hk = Hkdf::<Sha256>::new(Some(b"Abir-Guard-DER-Mask-2026"), &self.seed);
        let mut out = [0u8; 8];
        let info = format!("{}|{}|{}|{}", self.feeder_id, epoch, lo, hi);
        hk.expand(info.as_bytes(), &mut out).expect("HKDF 8 bytes");
        u64::from_be_bytes(out)
    }

    fn total_mask(&self, meter_id: &str, epoch: u64) -> u64 {
        let mut mask = 0u64;
        for other in &self.meter_ids {
            if other == meter_id {
                continue;
            }
            let pair = self.pair_mask(meter_id, other, epoch);
            if meter_id < other.as_str() {
                mask = mask.wrapping_add(pair);
            } else {
                mask = mask.wrapping_sub(pair);
            }
        }
        mask
    }

    pub fn blind_reading(
        &self,
        meter_id: &str,
        reading_wh: u64,
        epoch: u64,
    ) -> Result<BlindedMeterReport, EnergyGridError> {
        if !self.meter_ids.iter().any(|m| m == meter_id) {
            return Err(EnergyGridError::AggregationError(format!(
                "Unknown meter_id: {meter_id}"
            )));
        }
        if reading_wh >= (1u64 << 48) {
            return Err(EnergyGridError::AggregationError(
                "Reading exceeds 48-bit bound".into(),
            ));
        }
        let blinded = reading_wh.wrapping_add(self.total_mask(meter_id, epoch));
        let commit = self.compute_commitment(epoch, meter_id, blinded)?;
        Ok(BlindedMeterReport {
            meter_id: meter_id.to_owned(),
            feeder_id: self.feeder_id.clone(),
            epoch,
            blinded_value: blinded,
            commitment: commit,
        })
    }

    pub fn aggregate(
        &self,
        reports: &[BlindedMeterReport],
        epoch: u64,
    ) -> Result<u64, EnergyGridError> {
        if reports.len() != self.meter_ids.len() {
            return Err(EnergyGridError::AggregationError(
                "Incomplete feeder report set".into(),
            ));
        }
        let mut seen = HashSet::new();
        let mut total = 0u64;
        for r in reports {
            if r.feeder_id != self.feeder_id
                || r.epoch != epoch
                || !self.meter_ids.contains(&r.meter_id)
                || !seen.insert(&r.meter_id)
            {
                return Err(EnergyGridError::AggregationError(
                    "Invalid or duplicate meter report".into(),
                ));
            }
            let payload = self.commitment_payload(epoch, &r.meter_id, r.blinded_value);
            let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.commit_key)
                .map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;
            mac.update(&payload);
            let raw_commit = hex::decode(&r.commitment).map_err(|_| {
                EnergyGridError::AggregationError("Malformed report commitment".into())
            })?;
            mac.verify_slice(&raw_commit).map_err(|_| {
                EnergyGridError::AggregationError("Tampered report commitment".into())
            })?;
            total = total.wrapping_add(r.blinded_value);
        }
        Ok(total)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DispatchApproval {
    pub operator_id: String,
    pub substation_id: String,
    pub command: String,
    pub frequency_mhz: u32,
    pub epoch: u64,
    pub mac: String,
}

/// Threshold t-of-n authorization for black-start and microgrid switching
/// supporting HMAC-SHA256 and non-repudiable ML-DSA-87 operator public keys.
pub struct MicrogridQuorumGuard {
    pub threshold: usize,
    operator_keys: HashMap<String, Vec<u8>>,
    operator_pks: HashMap<String, Vec<u8>>,
    max_epoch_by_substation: HashMap<String, u64>,
}

impl Drop for MicrogridQuorumGuard {
    fn drop(&mut self) {
        for key in self.operator_keys.values_mut() {
            key.zeroize();
        }
    }
}

impl MicrogridQuorumGuard {
    pub fn new(
        threshold: usize,
        operator_keys: HashMap<String, Vec<u8>>,
    ) -> Result<Self, EnergyGridError> {
        if threshold == 0
            || threshold > operator_keys.len()
            || operator_keys
                .iter()
                .any(|(k, v)| k.is_empty() || v.len() < 16)
        {
            return Err(EnergyGridError::InvalidConfig(
                "Invalid microgrid quorum setup".into(),
            ));
        }
        Ok(Self {
            threshold,
            operator_keys,
            operator_pks: HashMap::new(),
            max_epoch_by_substation: HashMap::new(),
        })
    }

    pub fn new_pqc(
        threshold: usize,
        operator_public_keys: HashMap<String, Vec<u8>>,
    ) -> Result<Self, EnergyGridError> {
        if threshold == 0
            || threshold > operator_public_keys.len()
            || operator_public_keys
                .iter()
                .any(|(k, v)| k.is_empty() || v.len() != ml_dsa_87::PK_LEN)
        {
            return Err(EnergyGridError::InvalidConfig(
                "Invalid ML-DSA-87 microgrid quorum setup".into(),
            ));
        }
        Ok(Self {
            threshold,
            operator_keys: HashMap::new(),
            operator_pks: operator_public_keys,
            max_epoch_by_substation: HashMap::new(),
        })
    }

    fn canonical_msg(
        substation_id: &str,
        command: &str,
        frequency_mhz: u32,
        epoch: u64,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for p in [
            substation_id.as_bytes(),
            command.as_bytes(),
            &frequency_mhz.to_be_bytes(),
            &epoch.to_be_bytes(),
        ] {
            out.extend_from_slice(&(p.len() as u32).to_be_bytes());
            out.extend_from_slice(p);
        }
        out
    }

    pub fn sign_approval_pqc(
        operator_id: &str,
        substation_id: &str,
        command: &str,
        frequency_mhz: u32,
        epoch: u64,
        secret_key: &[u8],
    ) -> Result<DispatchApproval, EnergyGridError> {
        let sk_arr: [u8; ml_dsa_87::SK_LEN] = secret_key
            .try_into()
            .map_err(|_| EnergyGridError::CryptoError("Invalid ML-DSA-87 secret key".into()))?;
        let sk = ml_dsa_87::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;
        let msg = Self::canonical_msg(substation_id, command, frequency_mhz, epoch);
        let sig = sk
            .try_sign(&msg, &[])
            .map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;
        Ok(DispatchApproval {
            operator_id: operator_id.to_owned(),
            substation_id: substation_id.to_owned(),
            command: command.to_owned(),
            frequency_mhz,
            epoch,
            mac: BASE64.encode(sig),
        })
    }

    pub fn sign_approval(
        &self,
        operator_id: &str,
        substation_id: &str,
        command: &str,
        frequency_mhz: u32,
        epoch: u64,
    ) -> Result<DispatchApproval, EnergyGridError> {
        let key = self
            .operator_keys
            .get(operator_id)
            .ok_or_else(|| EnergyGridError::InvalidConfig("Unknown operator".into()))?;
        let msg = Self::canonical_msg(substation_id, command, frequency_mhz, epoch);
        let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
            .map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;
        mac.update(&msg);
        Ok(DispatchApproval {
            operator_id: operator_id.to_owned(),
            substation_id: substation_id.to_owned(),
            command: command.to_owned(),
            frequency_mhz,
            epoch,
            mac: hex::encode(mac.finalize().into_bytes()),
        })
    }

    pub fn authorize_dispatch(
        &mut self,
        substation_id: &str,
        command: &str,
        frequency_mhz: u32,
        epoch: u64,
        approvals: &[DispatchApproval],
    ) -> Result<bool, EnergyGridError> {
        if epoch == 0 {
            return Err(EnergyGridError::InvalidConfig(
                "dispatch epoch must be >= 1".into(),
            ));
        }
        if let Some(&prev) = self.max_epoch_by_substation.get(substation_id) {
            if epoch <= prev {
                return Err(EnergyGridError::ReplayDetected);
            }
        }
        let msg = Self::canonical_msg(substation_id, command, frequency_mhz, epoch);
        let mut valid_ops = HashSet::new();
        for app in approvals {
            if app.substation_id != substation_id
                || app.command != command
                || app.frequency_mhz != frequency_mhz
                || app.epoch != epoch
            {
                continue;
            }
            if let Some(pk_bytes) = self.operator_pks.get(&app.operator_id) {
                if let (Ok(pk_arr), Ok(sig_vec)) = (
                    <[u8; ml_dsa_87::PK_LEN]>::try_from(pk_bytes.as_slice()),
                    BASE64.decode(&app.mac),
                ) {
                    if let (Ok(pk), Ok(sig_arr)) = (
                        ml_dsa_87::PublicKey::try_from_bytes(pk_arr),
                        <[u8; ml_dsa_87::SIG_LEN]>::try_from(sig_vec.as_slice()),
                    ) {
                        if pk.verify(&msg, &sig_arr, &[]) {
                            valid_ops.insert(app.operator_id.clone());
                        }
                    }
                }
            } else if let Some(key) = self.operator_keys.get(&app.operator_id) {
                let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
                    .map_err(|e| EnergyGridError::CryptoError(e.to_string()))?;
                mac.update(&msg);
                if let Ok(sig) = hex::decode(&app.mac) {
                    if mac.verify_slice(&sig).is_ok() {
                        valid_ops.insert(app.operator_id.clone());
                    }
                }
            }
        }
        if valid_ops.len() < self.threshold {
            return Ok(false);
        }
        self.max_epoch_by_substation
            .insert(substation_id.to_owned(), epoch);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_iec62351_seals_and_enforces_freshness_and_replay() {
        let mut tx = Iec62351SubstationGuard::new(&[0x55u8; 32], "SUB-TX-400KV", 500).unwrap();
        let mut rx = Iec62351SubstationGuard::new(&[0x55u8; 32], "SUB-TX-400KV", 500).unwrap();

        let frame = tx
            .seal_command("PROTECTION_RELAY", b"TRIP_BREAKER_B7", 1_000_000, None)
            .unwrap();
        let pt = rx.verify_command(&frame, 1_000_120).unwrap();
        assert_eq!(pt, b"TRIP_BREAKER_B7");
        assert!(matches!(
            rx.verify_command(&frame, 1_000_130).unwrap_err(),
            EnergyGridError::ReplayDetected
        ));
        assert!(matches!(
            rx.verify_command(&frame, 1_001_000).unwrap_err(),
            EnergyGridError::ExpiredFrame
        ));
    }

    #[test]
    fn test_der_private_aggregator_exact_sum_and_tamper_detection() {
        let meters = vec!["INV-1".into(), "INV-2".into(), "EVSE-3".into()];
        let agg = DerPrivateAggregator::new("FEEDER-NORTH-12", &[0x99u8; 32], meters).unwrap();

        let r1 = agg.blind_reading("INV-1", 4_250, 7).unwrap();
        let r2 = agg.blind_reading("INV-2", 1_800, 7).unwrap();
        let mut r3 = agg.blind_reading("EVSE-3", 7_100, 7).unwrap();

        // Blinded values must mask raw values
        assert_ne!(r1.blinded_value, 4_250);
        let sum = agg
            .aggregate(&[r1.clone(), r2.clone(), r3.clone()], 7)
            .unwrap();
        assert_eq!(sum, 4_250 + 1_800 + 7_100);

        r3.blinded_value += 1;
        assert!(agg.aggregate(&[r1, r2, r3], 7).is_err());
    }

    #[test]
    fn test_microgrid_quorum_black_start_threshold() {
        let mut keys = HashMap::new();
        keys.insert("op-a".into(), vec![0xAAu8; 32]);
        keys.insert("op-b".into(), vec![0xBBu8; 32]);
        keys.insert("op-c".into(), vec![0xCCu8; 32]);
        let mut guard = MicrogridQuorumGuard::new(2, keys).unwrap();

        let a1 = guard
            .sign_approval("op-a", "ISLAND-WEST", "BLACK_START", 50_000, 1)
            .unwrap();
        let a2 = guard
            .sign_approval("op-b", "ISLAND-WEST", "BLACK_START", 50_000, 1)
            .unwrap();

        assert!(!guard
            .authorize_dispatch(
                "ISLAND-WEST",
                "BLACK_START",
                50_000,
                1,
                std::slice::from_ref(&a1)
            )
            .unwrap());
        assert!(guard
            .authorize_dispatch("ISLAND-WEST", "BLACK_START", 50_000, 1, &[a1, a2])
            .unwrap());
    }

    #[test]
    fn test_goose_sv_guard_and_pqc_quorum_and_substation_rekey() {
        // 1. IEC 62351-6 GOOSE/SV anti-spoof & S-bit simulation block
        let mut goose =
            GooseSvFrameGuard::new(&[0x19u8; 32], "SUB01/LLN0$GO$gcb01", 0x0001, 500, false)
                .unwrap();
        let gf = goose
            .authenticate_frame(1, 0, b"TRIP_CB1", 10_000, false)
            .unwrap();
        assert_eq!(goose.verify_frame(&gf, 10_100).unwrap(), b"TRIP_CB1");
        assert!(matches!(
            goose.verify_frame(&gf, 10_101).unwrap_err(),
            EnergyGridError::ReplayDetected
        ));
        assert!(goose
            .authenticate_frame(2, 0, b"SIM_SPOOF", 10_200, true)
            .is_err());

        // 2. ML-DSA-87 asymmetric operator quorum consensus
        let (pk1, sk1) = ml_dsa_87::try_keygen().unwrap();
        let (pk2, sk2) = ml_dsa_87::try_keygen().unwrap();
        let mut pks = HashMap::new();
        pks.insert("op-1".into(), pk1.into_bytes().to_vec());
        pks.insert("op-2".into(), pk2.into_bytes().to_vec());
        let mut pqc_q = MicrogridQuorumGuard::new_pqc(2, pks).unwrap();
        let sig1 = MicrogridQuorumGuard::sign_approval_pqc(
            "op-1",
            "HVDC-01",
            "BLACK_START",
            50_000,
            1,
            &sk1.into_bytes(),
        )
        .unwrap();
        let sig2 = MicrogridQuorumGuard::sign_approval_pqc(
            "op-2",
            "HVDC-01",
            "BLACK_START",
            50_000,
            1,
            &sk2.into_bytes(),
        )
        .unwrap();
        assert!(pqc_q
            .authorize_dispatch("HVDC-01", "BLACK_START", 50_000, 1, &[sig1, sig2])
            .unwrap());

        // 3. Substation key_epoch rotation + directional reflection guard
        let mut master = Iec62351SubstationGuard::new(&[0x55u8; 32], "SUB-TX", 500).unwrap();
        let mut relay = Iec62351SubstationGuard::new(&[0x55u8; 32], "SUB-TX", 500).unwrap();
        master.set_directions("MASTER_TO_RELAY", "RELAY_TO_MASTER");
        relay.set_directions("RELAY_TO_MASTER", "MASTER_TO_RELAY");
        let cmd = master
            .seal_command("SCADA_MASTER", b"CLOSE_B2", 50_000, None)
            .unwrap();
        assert!(master.verify_command(&cmd, 50_010).is_err());
        assert_eq!(relay.verify_command(&cmd, 50_010).unwrap(), b"CLOSE_B2");
        assert_eq!(master.rotate_session_key(&[0x77u8; 32]).unwrap(), 2);
        assert!(relay
            .verify_command(
                &master
                    .seal_command("SCADA_MASTER", b"NEW", 50_020, None)
                    .unwrap(),
                50_025
            )
            .is_err());

        // 4. GOOSE key_epoch rotation + old-epoch rejection + st_num reset
        let mut g_tx =
            GooseSvFrameGuard::new(&[0x19u8; 32], "SUB02/LLN0$GO$gcb01", 0x0002, 500, false)
                .unwrap();
        let mut g_rx =
            GooseSvFrameGuard::new(&[0x19u8; 32], "SUB02/LLN0$GO$gcb01", 0x0002, 500, false)
                .unwrap();
        let gf_old = g_tx
            .authenticate_frame(5, 0, b"OLD", 20_000, false)
            .unwrap();
        assert_eq!(g_rx.verify_frame(&gf_old, 20_010).unwrap(), b"OLD");
        assert_eq!(g_tx.rotate_session_key(&[0x29u8; 32]).unwrap(), 2);
        assert_eq!(g_rx.rotate_session_key(&[0x29u8; 32]).unwrap(), 2);
        assert!(g_rx.verify_frame(&gf_old, 20_020).is_err());
        let gf_new = g_tx
            .authenticate_frame(1, 0, b"NEW", 20_030, false)
            .unwrap();
        assert_eq!(g_rx.verify_frame(&gf_new, 20_035).unwrap(), b"NEW");

        // 5. MicrogridQuorumGuard monotonic epoch rejects stale lower epoch 1 after epoch 5
        let mut mkeys = HashMap::new();
        mkeys.insert("op-a".into(), vec![0xAAu8; 32]);
        let mut mg = MicrogridQuorumGuard::new(1, mkeys).unwrap();
        let app5 = mg.sign_approval("op-a", "SUB", "CMD", 50_000, 5).unwrap();
        let app1 = mg.sign_approval("op-a", "SUB", "CMD", 50_000, 1).unwrap();
        assert!(mg
            .authorize_dispatch("SUB", "CMD", 50_000, 5, &[app5])
            .unwrap());
        assert!(matches!(
            mg.authorize_dispatch("SUB", "CMD", 50_000, 1, &[app1])
                .unwrap_err(),
            EnergyGridError::ReplayDetected
        ));
    }
}
