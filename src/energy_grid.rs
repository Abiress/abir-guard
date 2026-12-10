//! Energy, Smart Grid & SCADA Security Primitives
//!
//! Implements IEC 62351 / DNP3-SA authenticated substation command sealing via
//! ChaCha20-Poly1305 with strict freshness windows, zero-sum pairwise additive
//! blinding for privacy-preserving DER smart-meter aggregation, and t-of-n
//! black-start/microgrid quorum dispatch authorization.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use thiserror::Error;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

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
}

impl SubstationFrame {
    fn aad(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}",
            self.substation_id, self.role, self.sequence, self.timestamp_ms
        )
        .into_bytes()
    }
}

/// IEC 62351 / DNP3-SA substation command protector using ChaCha20-Poly1305.
pub struct Iec62351SubstationGuard {
    pub substation_id: String,
    pub max_age_ms: u64,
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
            key,
            tx_seq: 0,
            last_rx_seq: 0,
        })
    }

    fn validate_role(role: &str) -> Result<(), EnergyGridError> {
        if matches!(
            role,
            "PROTECTION_RELAY" | "SCADA_MASTER" | "DER_GATEWAY" | "PMU_SYNCHRO"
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
                self.tx_seq = self.tx_seq.saturating_add(1);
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
    meter_ids: Vec<String>,
}

impl Drop for DerPrivateAggregator {
    fn drop(&mut self) {
        self.seed.zeroize();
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
            || meter_ids.len() < 2
            || unique.len() != meter_ids.len()
        {
            return Err(EnergyGridError::InvalidConfig(
                "Invalid DER aggregator parameters".into(),
            ));
        }
        let mut sorted = meter_ids;
        sorted.sort();
        Ok(Self {
            feeder_id: feeder_id.to_owned(),
            seed: cluster_seed.to_vec(),
            meter_ids: sorted,
        })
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
        let commit = hex::encode(Sha256::digest(
            format!("{}|{}|{}|{}", self.feeder_id, epoch, meter_id, blinded).as_bytes(),
        ));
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
            let expected = hex::encode(Sha256::digest(
                format!(
                    "{}|{}|{}|{}",
                    self.feeder_id, epoch, r.meter_id, r.blinded_value
                )
                .as_bytes(),
            ));
            if expected != r.commitment {
                return Err(EnergyGridError::AggregationError(
                    "Tampered report commitment".into(),
                ));
            }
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

/// Threshold t-of-n authorization for black-start and microgrid switching.
pub struct MicrogridQuorumGuard {
    pub threshold: usize,
    operator_keys: HashMap<String, Vec<u8>>,
    consumed_epochs: HashSet<(String, u64)>,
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
            consumed_epochs: HashSet::new(),
        })
    }

    fn canonical_msg(
        substation_id: &str,
        command: &str,
        frequency_mhz: u32,
        epoch: u64,
    ) -> Vec<u8> {
        format!("MICROGRID|{substation_id}|{command}|{frequency_mhz}|{epoch}").into_bytes()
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
        if self
            .consumed_epochs
            .contains(&(substation_id.to_owned(), epoch))
        {
            return Err(EnergyGridError::ReplayDetected);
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
            if let Some(key) = self.operator_keys.get(&app.operator_id) {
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
        self.consumed_epochs
            .insert((substation_id.to_owned(), epoch));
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
}
