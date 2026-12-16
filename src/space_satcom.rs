//! Space & NatSatCom Security Primitives
//!
//! Provides CCSDS Space Data Link Security (SDLS) framing with a 64-bit
//! sliding anti-replay window, forward-secure NatSatCom spot-beam handover
//! key derivation, GF(256) systematic Cauchy erasure coding (polynomial 0x11d),
//! and stateful Winternitz-SHA256 Merkle one-time firmware signatures.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

const GF256_POLY: u16 = 0x11D;
const W_STEPS: u8 = 15;

pub const LMOTS_SHA256_N32_W4: u32 = 0x0000_0003;
pub const LMOTS_SHA256_N32_W8: u32 = 0x0000_0004;
pub const LMS_SHA256_M32_H5: u32 = 0x0000_0005;
pub const LMS_SHA256_M32_H10: u32 = 0x0000_0006;

pub const XMSS_SHA2_10_256: u32 = 0x0000_0001;
pub const XMSS_SHA2_5_256: u32 = 0xFF00_0005;

const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;

#[derive(Debug, Error)]
pub enum SpaceSatComError {
    #[error("invalid shard configuration")]
    InvalidShardConfig,
    #[error("empty payload")]
    EmptyPayload,
    #[error("insufficient shards for recovery")]
    InsufficientShards,
    #[error("shard metadata mismatch")]
    ShardMismatch,
    #[error("replay or stale SDLS frame rejected")]
    ReplayDetected,
    #[error("SPI mismatch on SDLS frame")]
    SpiMismatch,
    #[error("invalid frame type: {0}")]
    InvalidFrameType(String),
    #[error("cryptographic failure: {0}")]
    CryptoError(String),
    #[error("non-monotonic beam handover epoch")]
    NonMonotonicEpoch,
    #[error("beam handover MAC verification failed")]
    InvalidHandoverTicket,
    #[error("Merkle OTS tree exhausted")]
    MerkleTreeExhausted,
    #[error("corrupted or tampered Merkle OTS state: {0}")]
    StateTampered(String),
}

fn gf_mul(a: u8, b: u8) -> u8 {
    let mut res: u8 = 0;
    let mut x = a;
    let mut y = b;
    while y != 0 {
        if (y & 1) != 0 {
            res ^= x;
        }
        y >>= 1;
        let carry = (x & 0x80) != 0;
        x <<= 1;
        if carry {
            x ^= (GF256_POLY & 0xFF) as u8;
        }
    }
    res
}

fn gf_pow(a: u8, mut exp: u8) -> u8 {
    let mut res: u8 = 1;
    let mut base = a;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

fn gf_inv(a: u8) -> Result<u8, SpaceSatComError> {
    if a == 0 {
        return Err(SpaceSatComError::CryptoError(
            "GF(256) divide by zero".into(),
        ));
    }
    Ok(gf_pow(a, 254))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErasureShard {
    pub index: usize,
    pub data_shards: usize,
    pub total_shards: usize,
    pub original_len: usize,
    pub payload: Vec<u8>,
}

/// Systematic Cauchy GF(256) erasure codec resilient to RF rain fade and solar bursts.
pub struct Gf256ErasureCodec {
    pub data_shards: usize,
    pub parity_shards: usize,
    pub total_shards: usize,
}

impl Gf256ErasureCodec {
    pub fn new(data_shards: usize, parity_shards: usize) -> Result<Self, SpaceSatComError> {
        if data_shards == 0 || parity_shards == 0 || data_shards + parity_shards > 255 {
            return Err(SpaceSatComError::InvalidShardConfig);
        }
        Ok(Self {
            data_shards,
            parity_shards,
            total_shards: data_shards + parity_shards,
        })
    }

    fn cauchy_coeff(&self, parity_row: usize, col: usize) -> Result<u8, SpaceSatComError> {
        let x_i = parity_row as u8;
        let y_j = (self.parity_shards + col) as u8;
        gf_inv(x_i ^ y_j)
    }

    fn encoding_row(&self, index: usize) -> Result<Vec<u8>, SpaceSatComError> {
        let mut row = vec![0u8; self.data_shards];
        if index < self.data_shards {
            row[index] = 1;
            return Ok(row);
        }
        let parity_row = index - self.data_shards;
        for (c, item) in row.iter_mut().enumerate() {
            *item = self.cauchy_coeff(parity_row, c)?;
        }
        Ok(row)
    }

    pub fn encode(&self, secret: &[u8]) -> Result<Vec<ErasureShard>, SpaceSatComError> {
        if secret.is_empty() {
            return Err(SpaceSatComError::EmptyPayload);
        }
        let k = self.data_shards;
        let shard_size = secret.len().div_ceil(k);
        let mut padded = secret.to_vec();
        padded.resize(shard_size * k, 0);

        let data_blocks: Vec<&[u8]> = (0..k)
            .map(|i| &padded[i * shard_size..(i + 1) * shard_size])
            .collect();

        let mut shards = Vec::with_capacity(self.total_shards);
        for (i, block) in data_blocks.iter().enumerate() {
            shards.push(ErasureShard {
                index: i,
                data_shards: k,
                total_shards: self.total_shards,
                original_len: secret.len(),
                payload: block.to_vec(),
            });
        }

        for r in 0..self.parity_shards {
            let mut parity = vec![0u8; shard_size];
            for (c, src) in data_blocks.iter().enumerate() {
                let coeff = self.cauchy_coeff(r, c)?;
                for (dst, &byte) in parity.iter_mut().zip(src.iter()) {
                    *dst ^= gf_mul(coeff, byte);
                }
            }
            shards.push(ErasureShard {
                index: k + r,
                data_shards: k,
                total_shards: self.total_shards,
                original_len: secret.len(),
                payload: parity,
            });
        }
        Ok(shards)
    }

    pub fn decode(&self, shards: &[ErasureShard]) -> Result<Vec<u8>, SpaceSatComError> {
        let k = self.data_shards;
        if shards.len() < k {
            return Err(SpaceSatComError::InsufficientShards);
        }

        let mut selected: Vec<&ErasureShard> = Vec::with_capacity(k);
        for s in shards {
            if s.data_shards != k
                || s.total_shards != self.total_shards
                || s.index >= self.total_shards
            {
                return Err(SpaceSatComError::ShardMismatch);
            }
            if !selected.iter().any(|existing| existing.index == s.index) {
                selected.push(s);
            }
            if selected.len() == k {
                break;
            }
        }
        if selected.len() < k {
            return Err(SpaceSatComError::InsufficientShards);
        }

        let shard_size = selected[0].payload.len();
        let original_len = selected[0].original_len;
        if shard_size == 0 || original_len == 0 || original_len > k * shard_size {
            return Err(SpaceSatComError::ShardMismatch);
        }
        if selected
            .iter()
            .any(|s| s.payload.len() != shard_size || s.original_len != original_len)
        {
            return Err(SpaceSatComError::ShardMismatch);
        }

        if selected.iter().all(|s| s.index < k) {
            selected.sort_by_key(|s| s.index);
            let mut raw = Vec::with_capacity(k * shard_size);
            for s in &selected {
                raw.extend_from_slice(&s.payload);
            }
            raw.truncate(original_len);
            return Ok(raw);
        }

        let mut mat: Vec<Vec<u8>> = selected
            .iter()
            .map(|s| self.encoding_row(s.index))
            .collect::<Result<Vec<_>, _>>()?;
        let mut inv: Vec<Vec<u8>> = (0..k)
            .map(|r| {
                let mut row = vec![0u8; k];
                row[r] = 1;
                row
            })
            .collect();

        for col in 0..k {
            let pivot = (col..k)
                .find(|&r| mat[r][col] != 0)
                .ok_or_else(|| SpaceSatComError::CryptoError("Singular Cauchy submatrix".into()))?;
            if pivot != col {
                mat.swap(col, pivot);
                inv.swap(col, pivot);
            }
            let inv_diag = gf_inv(mat[col][col])?;
            for j in 0..k {
                mat[col][j] = gf_mul(mat[col][j], inv_diag);
                inv[col][j] = gf_mul(inv[col][j], inv_diag);
            }
            for r in 0..k {
                if r != col && mat[r][col] != 0 {
                    let factor = mat[r][col];
                    let row_col = mat[col].clone();
                    let inv_col = inv[col].clone();
                    for j in 0..k {
                        mat[r][j] ^= gf_mul(factor, row_col[j]);
                        inv[r][j] ^= gf_mul(factor, inv_col[j]);
                    }
                }
            }
        }

        let mut out = Vec::with_capacity(k * shard_size);
        for inv_row in inv.iter().take(k) {
            let mut block = vec![0u8; shard_size];
            for (j, &coeff) in inv_row.iter().enumerate() {
                if coeff == 0 {
                    continue;
                }
                for (dst, &byte) in block.iter_mut().zip(selected[j].payload.iter()) {
                    *dst ^= gf_mul(coeff, byte);
                }
            }
            out.extend_from_slice(&block);
        }
        out.truncate(original_len);
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdlsFrame {
    pub spacecraft_id: u16,
    pub vcid: u8,
    pub spi: u32,
    pub frame_type: String,
    pub sequence: u64,
    pub nonce: String,
    pub ciphertext: String,
}

impl SdlsFrame {
    fn aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(20);
        aad.extend_from_slice(&self.spacecraft_id.to_be_bytes());
        aad.push(self.vcid);
        aad.extend_from_slice(&self.spi.to_be_bytes());
        aad.extend_from_slice(&self.sequence.to_be_bytes());
        aad.extend_from_slice(self.frame_type.as_bytes());
        aad
    }
}

/// CCSDS 355.0-B SDLS link protector with 64-bit sliding replay window.
pub struct SdlsFrameSealer {
    pub spi: u32,
    key: [u8; 32],
    kdf_sha384: bool,
    tx_seq: u64,
    highest_rx: Option<u64>,
    replay_bitmap: u128,
}

impl Drop for SdlsFrameSealer {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl SdlsFrameSealer {
    pub fn new(session_secret: &[u8], spi: u32) -> Result<Self, SpaceSatComError> {
        if session_secret.len() < 16 {
            return Err(SpaceSatComError::CryptoError(
                "session_secret must be at least 16 bytes".into(),
            ));
        }
        let hk = Hkdf::<Sha256>::new(Some(b"Abir-Guard-CCSDS-SDLS-2026"), session_secret);
        let mut key = [0u8; 32];
        hk.expand(&spi.to_be_bytes(), &mut key)
            .map_err(|_| SpaceSatComError::CryptoError("HKDF failed".into()))?;
        Ok(Self {
            spi,
            key,
            kdf_sha384: false,
            tx_seq: 0,
            highest_rx: None,
            replay_bitmap: 0,
        })
    }

    pub fn new_sha384(session_secret: &[u8], spi: u32) -> Result<Self, SpaceSatComError> {
        if session_secret.len() < 16 {
            return Err(SpaceSatComError::CryptoError(
                "session_secret must be at least 16 bytes".into(),
            ));
        }
        let hk = Hkdf::<Sha384>::new(Some(b"Abir-Guard-CCSDS-SDLS-2026"), session_secret);
        let mut key = [0u8; 32];
        hk.expand(&spi.to_be_bytes(), &mut key)
            .map_err(|_| SpaceSatComError::CryptoError("HKDF failed".into()))?;
        Ok(Self {
            spi,
            key,
            kdf_sha384: true,
            tx_seq: 0,
            highest_rx: None,
            replay_bitmap: 0,
        })
    }

    pub fn rekey(
        &mut self,
        new_session_secret: &[u8],
        new_spi: Option<u32>,
    ) -> Result<u32, SpaceSatComError> {
        if new_session_secret.len() < 16 {
            return Err(SpaceSatComError::CryptoError(
                "new_session_secret must be at least 16 bytes".into(),
            ));
        }
        let target_spi = match new_spi {
            Some(s) => s,
            None => self
                .spi
                .checked_add(1)
                .ok_or_else(|| SpaceSatComError::CryptoError("SPI overflow".into()))?,
        };
        if target_spi == self.spi {
            return Err(SpaceSatComError::CryptoError(
                "new_spi must differ from active spi".into(),
            ));
        }
        let mut key = [0u8; 32];
        if self.kdf_sha384 {
            let hk = Hkdf::<Sha384>::new(Some(b"Abir-Guard-CCSDS-SDLS-2026"), new_session_secret);
            hk.expand(&target_spi.to_be_bytes(), &mut key)
                .map_err(|_| SpaceSatComError::CryptoError("HKDF rekey failed".into()))?;
        } else {
            let hk = Hkdf::<Sha256>::new(Some(b"Abir-Guard-CCSDS-SDLS-2026"), new_session_secret);
            hk.expand(&target_spi.to_be_bytes(), &mut key)
                .map_err(|_| SpaceSatComError::CryptoError("HKDF rekey failed".into()))?;
        }
        self.key.zeroize();
        self.key = key;
        self.spi = target_spi;
        self.tx_seq = 0;
        self.highest_rx = None;
        self.replay_bitmap = 0;
        Ok(target_spi)
    }

    fn validate_frame_type(frame_type: &str) -> Result<(), SpaceSatComError> {
        if matches!(frame_type, "TM" | "TC" | "AOS" | "USLP") {
            Ok(())
        } else {
            Err(SpaceSatComError::InvalidFrameType(frame_type.to_owned()))
        }
    }

    pub fn seal_frame(
        &mut self,
        spacecraft_id: u16,
        vcid: u8,
        payload: &[u8],
        frame_type: &str,
        sequence: Option<u64>,
    ) -> Result<SdlsFrame, SpaceSatComError> {
        Self::validate_frame_type(frame_type)?;
        let seq = match sequence {
            Some(s) => s,
            None => {
                let cur = self.tx_seq;
                self.tx_seq = self.tx_seq.checked_add(1).ok_or_else(|| {
                    SpaceSatComError::CryptoError("SDLS sequence exhausted".into())
                })?;
                cur
            }
        };
        let mut frame = SdlsFrame {
            spacecraft_id,
            vcid,
            spi: self.spi,
            frame_type: frame_type.to_owned(),
            sequence: seq,
            nonce: String::new(),
            ciphertext: String::new(),
        };
        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| SpaceSatComError::CryptoError(e.to_string()))?;
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| SpaceSatComError::CryptoError(e.to_string()))?;
        let aad = frame.aad();
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: payload,
                    aad: &aad,
                },
            )
            .map_err(|e| SpaceSatComError::CryptoError(e.to_string()))?;
        frame.nonce = BASE64.encode(nonce_bytes);
        frame.ciphertext = BASE64.encode(ct);
        Ok(frame)
    }

    pub fn unseal_frame(&mut self, frame: &SdlsFrame) -> Result<Vec<u8>, SpaceSatComError> {
        if frame.spi != self.spi {
            return Err(SpaceSatComError::SpiMismatch);
        }
        Self::validate_frame_type(&frame.frame_type)?;
        let nonce_bytes = BASE64
            .decode(&frame.nonce)
            .map_err(|e| SpaceSatComError::CryptoError(e.to_string()))?;
        let ct_bytes = BASE64
            .decode(&frame.ciphertext)
            .map_err(|e| SpaceSatComError::CryptoError(e.to_string()))?;
        if nonce_bytes.len() != 12 {
            return Err(SpaceSatComError::CryptoError("Invalid nonce length".into()));
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|e| SpaceSatComError::CryptoError(e.to_string()))?;
        let aad = frame.aad();
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct_bytes,
                    aad: &aad,
                },
            )
            .map_err(|e| SpaceSatComError::CryptoError(e.to_string()))?;

        match self.highest_rx {
            None => {
                self.highest_rx = Some(frame.sequence);
                self.replay_bitmap = 1;
            }
            Some(hi) if frame.sequence > hi => {
                let shift = frame.sequence - hi;
                if shift >= 128 {
                    self.replay_bitmap = 1;
                } else {
                    self.replay_bitmap = (self.replay_bitmap << shift) | 1;
                }
                self.highest_rx = Some(frame.sequence);
            }
            Some(hi) => {
                let diff = hi - frame.sequence;
                if diff >= 128 || ((self.replay_bitmap >> diff) & 1) != 0 {
                    return Err(SpaceSatComError::ReplayDetected);
                }
                self.replay_bitmap |= 1u128 << diff;
            }
        }
        Ok(plaintext)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeamHandoverTicket {
    pub satellite_id: String,
    pub source_beam: String,
    pub target_beam: String,
    pub epoch: u64,
    pub handover_nonce: String,
    pub mac: String,
}

/// Forward-secure NatSatCom spot-beam handover key manager.
pub struct BeamHandoverManager {
    root_key: Vec<u8>,
    auth_key: Vec<u8>,
    epochs: std::collections::HashMap<String, u64>,
    revoked_beams: HashSet<String>,
    revoked_satellites: HashSet<String>,
}

impl Drop for BeamHandoverManager {
    fn drop(&mut self) {
        self.root_key.zeroize();
        self.auth_key.zeroize();
    }
}

impl BeamHandoverManager {
    pub fn new(root_key: &[u8], auth_key: &[u8]) -> Result<Self, SpaceSatComError> {
        if root_key.len() < 16 || auth_key.len() < 16 {
            return Err(SpaceSatComError::CryptoError(
                "Root and auth keys must be >= 16 bytes".into(),
            ));
        }
        Ok(Self {
            root_key: root_key.to_vec(),
            auth_key: auth_key.to_vec(),
            epochs: std::collections::HashMap::new(),
            revoked_beams: HashSet::new(),
            revoked_satellites: HashSet::new(),
        })
    }

    pub fn revoke_beam(&mut self, beam_id: &str) {
        self.revoked_beams.insert(beam_id.to_owned());
    }

    pub fn revoke_satellite(&mut self, satellite_id: &str) {
        self.revoked_satellites.insert(satellite_id.to_owned());
    }

    fn ticket_payload(sat: &str, src: &str, dst: &str, epoch: u64, nonce_hex: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for s in [
            sat.as_bytes(),
            src.as_bytes(),
            dst.as_bytes(),
            nonce_hex.as_bytes(),
        ] {
            out.extend_from_slice(&(s.len() as u32).to_be_bytes());
            out.extend_from_slice(s);
        }
        out.extend_from_slice(&epoch.to_be_bytes());
        out
    }

    pub fn issue_handover(
        &mut self,
        satellite_id: &str,
        source_beam: &str,
        target_beam: &str,
        epoch: u64,
    ) -> Result<(BeamHandoverTicket, [u8; 32]), SpaceSatComError> {
        if self.revoked_satellites.contains(satellite_id)
            || self.revoked_beams.contains(source_beam)
            || self.revoked_beams.contains(target_beam)
        {
            return Err(SpaceSatComError::InvalidHandoverTicket);
        }
        let prev = *self.epochs.get(satellite_id).unwrap_or(&0);
        if epoch <= prev {
            return Err(SpaceSatComError::NonMonotonicEpoch);
        }
        self.epochs.insert(satellite_id.to_owned(), epoch);

        let mut nonce_raw = [0u8; 16];
        getrandom::fill(&mut nonce_raw)
            .map_err(|e| SpaceSatComError::CryptoError(e.to_string()))?;
        let nonce_hex = hex::encode(nonce_raw);
        let payload =
            Self::ticket_payload(satellite_id, source_beam, target_beam, epoch, &nonce_hex);
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.auth_key)
            .map_err(|e| SpaceSatComError::CryptoError(e.to_string()))?;
        mac.update(&payload);
        let mac_hex = hex::encode(mac.finalize().into_bytes());

        let ticket = BeamHandoverTicket {
            satellite_id: satellite_id.to_owned(),
            source_beam: source_beam.to_owned(),
            target_beam: target_beam.to_owned(),
            epoch,
            handover_nonce: nonce_hex,
            mac: mac_hex,
        };
        let beam_key = self.derive_beam_key(&ticket)?;
        Ok((ticket, beam_key))
    }

    pub fn derive_beam_key(
        &self,
        ticket: &BeamHandoverTicket,
    ) -> Result<[u8; 32], SpaceSatComError> {
        if self.revoked_satellites.contains(&ticket.satellite_id)
            || self.revoked_beams.contains(&ticket.source_beam)
            || self.revoked_beams.contains(&ticket.target_beam)
        {
            return Err(SpaceSatComError::InvalidHandoverTicket);
        }
        let payload = Self::ticket_payload(
            &ticket.satellite_id,
            &ticket.source_beam,
            &ticket.target_beam,
            ticket.epoch,
            &ticket.handover_nonce,
        );
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.auth_key)
            .map_err(|e| SpaceSatComError::CryptoError(e.to_string()))?;
        mac.update(&payload);
        let raw_mac =
            hex::decode(&ticket.mac).map_err(|_| SpaceSatComError::InvalidHandoverTicket)?;
        mac.verify_slice(&raw_mac)
            .map_err(|_| SpaceSatComError::InvalidHandoverTicket)?;

        let hk = Hkdf::<Sha256>::new(Some(b"Abir-Guard-NatSatCom-Handover-2026"), &self.root_key);
        let mut beam_key = [0u8; 32];
        hk.expand(&payload, &mut beam_key)
            .map_err(|_| SpaceSatComError::CryptoError("HKDF expand failed".into()))?;
        Ok(beam_key)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleOtsSignature {
    pub leaf_index: usize,
    pub ots_blocks: Vec<[u8; 32]>,
    pub auth_path: Vec<([u8; 32], bool)>,
}

/// Disk-persisted monotonic leaf counter bound by HMAC-SHA256 to the tree root and seed.
#[derive(Debug, Serialize, Deserialize)]
struct MerkleOtsStateFile {
    root_hex: String,
    height: usize,
    next_leaf: usize,
    tag: String,
}

/// Stateful hash-based Winternitz-SHA256 Merkle signature keypair (experimental).
///
/// With `new_with_state_file`, monotonic `next_leaf` updates persist atomically
/// (`sync_all` + `fs::rename`, `0o600` on Unix) prior to signing; VM snapshot
/// rollbacks or disk backup restores still require hardware NV counters to prevent reuse.
#[deprecated(
    since = "4.4.0",
    note = "Prefer NIST SP 800-208 LmsKeypair, HssKeypair, or XmssKeypair"
)]
pub struct MerkleOtsKeypair {
    pub height: usize,
    pub capacity: usize,
    seed: Vec<u8>,
    next_leaf: usize,
    layers: Vec<Vec<[u8; 32]>>,
    pub root: [u8; 32],
    state_file: Option<PathBuf>,
    state_key: [u8; 32],
}

#[allow(deprecated)]
impl Drop for MerkleOtsKeypair {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.state_key.zeroize();
    }
}

#[allow(deprecated)]
impl MerkleOtsKeypair {
    pub fn new(height: usize, seed: &[u8]) -> Result<Self, SpaceSatComError> {
        Self::build(height, seed, None)
    }

    /// Create or reload a Merkle OTS keypair bound to a persistent monotonic leaf counter file.
    pub fn new_with_state_file(
        height: usize,
        seed: &[u8],
        state_file: impl AsRef<Path>,
    ) -> Result<Self, SpaceSatComError> {
        Self::build(height, seed, Some(state_file.as_ref().to_path_buf()))
    }

    fn build(
        height: usize,
        seed: &[u8],
        state_file: Option<PathBuf>,
    ) -> Result<Self, SpaceSatComError> {
        if !(1..=10).contains(&height) || seed.len() < 16 {
            return Err(SpaceSatComError::CryptoError(
                "Invalid Merkle height or short seed".into(),
            ));
        }
        let capacity = 1usize << height;
        let mut leaves = Vec::with_capacity(capacity);
        for idx in 0..capacity {
            let mut h = Sha256::new();
            h.update(b"LEAF|");
            h.update((idx as u32).to_be_bytes());
            for c in 0..68usize {
                let sk = Self::ots_secret(seed, idx, c);
                let pk = Self::chain(&sk, idx, c, 0, W_STEPS);
                h.update(pk);
            }
            leaves.push(h.finalize().into());
        }

        let mut layers = vec![leaves];
        while layers.last().unwrap().len() > 1 {
            let cur = layers.last().unwrap();
            let mut nxt = Vec::with_capacity(cur.len() / 2);
            for pair in cur.chunks_exact(2) {
                let mut h = Sha256::new();
                h.update(b"NODE|");
                h.update(pair[0]);
                h.update(pair[1]);
                nxt.push(h.finalize().into());
            }
            layers.push(nxt);
        }
        let root = layers.last().unwrap()[0];
        let mut kh = Sha256::new();
        kh.update(b"ABIR_MERKLE_STATE|");
        kh.update(seed);
        kh.update(root);
        let state_key: [u8; 32] = kh.finalize().into();

        let mut kp = Self {
            height,
            capacity,
            seed: seed.to_vec(),
            next_leaf: 0,
            layers,
            root,
            state_file,
            state_key,
        };
        if kp.state_file.is_some() {
            kp.load_or_init_state()?;
        }
        Ok(kp)
    }

    fn compute_state_tag(&self, next_leaf: usize) -> Result<String, SpaceSatComError> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.state_key)
            .map_err(|_| SpaceSatComError::CryptoError("HMAC init failure".into()))?;
        let msg = format!("{}:{}:{}", hex::encode(self.root), self.height, next_leaf);
        mac.update(msg.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn load_or_init_state(&mut self) -> Result<(), SpaceSatComError> {
        let path = match &self.state_file {
            Some(p) => p.clone(),
            None => return Ok(()),
        };
        if !path.exists() {
            return self.persist_state();
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        let parsed: MerkleOtsStateFile = serde_json::from_str(&raw)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        if parsed.root_hex != hex::encode(self.root)
            || parsed.height != self.height
            || parsed.next_leaf > self.capacity
        {
            return Err(SpaceSatComError::StateTampered(
                "state metadata mismatch".into(),
            ));
        }
        let tag_bytes = hex::decode(&parsed.tag)
            .map_err(|_| SpaceSatComError::StateTampered("invalid state MAC hex".into()))?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.state_key)
            .map_err(|_| SpaceSatComError::CryptoError("HMAC init failure".into()))?;
        let msg = format!(
            "{}:{}:{}",
            hex::encode(self.root),
            self.height,
            parsed.next_leaf
        );
        mac.update(msg.as_bytes());
        mac.verify_slice(&tag_bytes)
            .map_err(|_| SpaceSatComError::StateTampered("state integrity check failed".into()))?;
        self.next_leaf = parsed.next_leaf;
        Ok(())
    }

    fn persist_state(&self) -> Result<(), SpaceSatComError> {
        let path = match &self.state_file {
            Some(p) => p,
            None => return Ok(()),
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
            }
        }
        let state = MerkleOtsStateFile {
            root_hex: hex::encode(self.root),
            height: self.height,
            next_leaf: self.next_leaf,
            tag: self.compute_state_tag(self.next_leaf)?,
        };
        let payload = serde_json::to_vec(&state)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("merkle_state");
        let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_path =
            path.with_file_name(format!(".{file_name}.{}.{}.tmp", std::process::id(), seq));
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        file.write_all(&payload)
            .and_then(|()| file.sync_all())
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        drop(file);
        fs::rename(&tmp_path, path).map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        Ok(())
    }

    fn ots_secret(seed: &[u8], leaf_idx: usize, chain_idx: usize) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"OTS-SK|");
        h.update(seed);
        h.update((leaf_idx as u32).to_be_bytes());
        h.update((chain_idx as u32).to_be_bytes());
        h.finalize().into()
    }

    fn chain(
        start: &[u8; 32],
        leaf_idx: usize,
        chain_idx: usize,
        start_step: u8,
        steps: u8,
    ) -> [u8; 32] {
        let mut cur = *start;
        for step in start_step..start_step.saturating_add(steps) {
            let mut h = Sha256::new();
            h.update(b"CHAIN|");
            h.update((leaf_idx as u32).to_be_bytes());
            h.update((chain_idx as u32).to_be_bytes());
            h.update((step as u32).to_be_bytes());
            h.update(cur);
            cur = h.finalize().into();
        }
        cur
    }

    fn digest_nibbles(message: &[u8]) -> [u8; 68] {
        let digest: [u8; 32] = Sha256::digest(message).into();
        let mut out = [0u8; 68];
        let mut checksum: u16 = 0;
        for (i, &b) in digest.iter().enumerate() {
            let hi = (b >> 4) & 0x0F;
            let lo = b & 0x0F;
            out[2 * i] = hi;
            out[2 * i + 1] = lo;
            checksum += (W_STEPS - hi) as u16 + (W_STEPS - lo) as u16;
        }
        out[64] = ((checksum >> 12) & 0x0F) as u8;
        out[65] = ((checksum >> 8) & 0x0F) as u8;
        out[66] = ((checksum >> 4) & 0x0F) as u8;
        out[67] = (checksum & 0x0F) as u8;
        out
    }

    pub fn sign(&mut self, message: &[u8]) -> Result<MerkleOtsSignature, SpaceSatComError> {
        if self.next_leaf >= self.capacity {
            return Err(SpaceSatComError::MerkleTreeExhausted);
        }
        let leaf_idx = self.next_leaf;
        self.next_leaf += 1;
        if let Err(err) = self.persist_state() {
            self.next_leaf = leaf_idx;
            return Err(err);
        }

        let digits = Self::digest_nibbles(message);
        let mut ots_blocks = Vec::with_capacity(68);
        for (c, &d) in digits.iter().enumerate() {
            let sk = Self::ots_secret(&self.seed, leaf_idx, c);
            ots_blocks.push(Self::chain(&sk, leaf_idx, c, 0, d));
        }

        let mut auth_path = Vec::with_capacity(self.height);
        let mut pos = leaf_idx;
        for layer in self.layers.iter().take(self.height) {
            let sibling_is_right = (pos % 2) == 0;
            let sibling_idx = if sibling_is_right { pos + 1 } else { pos - 1 };
            auth_path.push((layer[sibling_idx], sibling_is_right));
            pos /= 2;
        }
        Ok(MerkleOtsSignature {
            leaf_index: leaf_idx,
            ots_blocks,
            auth_path,
        })
    }

    pub fn verify(message: &[u8], sig: &MerkleOtsSignature, expected_root: &[u8; 32]) -> bool {
        if sig.ots_blocks.len() != 68 {
            return false;
        }
        if sig.auth_path.is_empty()
            || sig.auth_path.len() > 10
            || sig.leaf_index >= (1usize << sig.auth_path.len())
        {
            return false;
        }
        let Ok(leaf_u32) = u32::try_from(sig.leaf_index) else {
            return false;
        };
        let digits = Self::digest_nibbles(message);
        let mut h = Sha256::new();
        h.update(b"LEAF|");
        h.update(leaf_u32.to_be_bytes());
        for (c, &d) in digits.iter().enumerate() {
            let pk_c = Self::chain(&sig.ots_blocks[c], sig.leaf_index, c, d, W_STEPS - d);
            h.update(pk_c);
        }
        let mut node: [u8; 32] = h.finalize().into();
        for (level, &(sibling, sibling_is_right)) in sig.auth_path.iter().enumerate() {
            let expected_is_right = ((sig.leaf_index >> level) & 1) == 0;
            if sibling_is_right != expected_is_right {
                return false;
            }
            let mut nh = Sha256::new();
            nh.update(b"NODE|");
            if sibling_is_right {
                nh.update(node);
                nh.update(sibling);
            } else {
                nh.update(sibling);
                nh.update(node);
            }
            node = nh.finalize().into();
        }
        let diff = node
            .iter()
            .zip(expected_root.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        diff == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gf256_erasure_recovers_with_parity_only() {
        let codec = Gf256ErasureCodec::new(4, 3).unwrap();
        let secret = b"CCSDS-PQC-DOWNLINK-MASTER-KEY-2026-ABIR-GUARD";
        let shards = codec.encode(secret).unwrap();
        // Drop first 3 systematic data shards, keep shard 3 and all 3 parity shards
        let surviving = shards[3..7].to_vec();
        let recovered = codec.decode(&surviving).unwrap();
        assert_eq!(recovered, secret);
    }

    #[test]
    fn test_sdls_frame_replay_rejected_and_reordering_tolerated() {
        let secret = [0x42u8; 32];
        let mut tx = SdlsFrameSealer::new(&secret, 9001).unwrap();
        let mut rx = SdlsFrameSealer::new(&secret, 9001).unwrap();

        let f10 = tx
            .seal_frame(512, 2, b"BURN_CMD_10", "TC", Some(10))
            .unwrap();
        let f12 = tx
            .seal_frame(512, 2, b"BURN_CMD_12", "TC", Some(12))
            .unwrap();
        let f11 = tx
            .seal_frame(512, 2, b"BURN_CMD_11", "TC", Some(11))
            .unwrap();

        assert_eq!(rx.unseal_frame(&f10).unwrap(), b"BURN_CMD_10");
        assert_eq!(rx.unseal_frame(&f12).unwrap(), b"BURN_CMD_12");
        // Out-of-order within window succeeds once
        assert_eq!(rx.unseal_frame(&f11).unwrap(), b"BURN_CMD_11");
        // Replay rejected
        assert!(matches!(
            rx.unseal_frame(&f11).unwrap_err(),
            SpaceSatComError::ReplayDetected
        ));
    }

    #[test]
    fn test_beam_handover_epoch_and_key_derivation() {
        let mut mgr = NatSatComTest::make();
        let (t1, k1) = mgr
            .issue_handover("LEO-SAT-1", "BEAM-DEL", "BEAM-BOM", 1)
            .unwrap();
        let (_, k2) = mgr
            .issue_handover("LEO-SAT-1", "BEAM-BOM", "BEAM-BLR", 2)
            .unwrap();
        assert_ne!(k1, k2);
        assert_eq!(mgr.derive_beam_key(&t1).unwrap(), k1);
        assert!(matches!(
            mgr.issue_handover("LEO-SAT-1", "BEAM-BLR", "BEAM-DEL", 2)
                .unwrap_err(),
            SpaceSatComError::NonMonotonicEpoch
        ));
    }

    struct NatSatComTest;
    impl NatSatComTest {
        fn make() -> BeamHandoverManager {
            BeamHandoverManager::new(&[0x11u8; 32], &[0x22u8; 32]).unwrap()
        }
    }

    #[test]
    #[allow(deprecated)]
    fn test_merkle_ots_sign_verify_and_exhaustion() {
        let mut kp = MerkleOtsKeypair::new(2, &[0x7Au8; 32]).unwrap();
        for i in 0..4 {
            let msg = format!("FIRMWARE-IMAGE-v3.5.{i}");
            let sig = kp.sign(msg.as_bytes()).unwrap();
            assert!(MerkleOtsKeypair::verify(msg.as_bytes(), &sig, &kp.root));
            assert!(!MerkleOtsKeypair::verify(b"TAMPERED", &sig, &kp.root));
        }
        assert!(matches!(
            kp.sign(b"overflow").unwrap_err(),
            SpaceSatComError::MerkleTreeExhausted
        ));
    }

    #[test]
    #[allow(deprecated)]
    fn test_merkle_ots_persisted_state_prevents_reuse_and_detects_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("merkle_state.json");
        let seed = [0x91u8; 32];

        let mut kp1 = MerkleOtsKeypair::new_with_state_file(2, &seed, &state_path).unwrap();
        let s0 = kp1.sign(b"SAT-CMD-0").unwrap();
        let s1 = kp1.sign(b"SAT-CMD-1").unwrap();
        assert_eq!(s0.leaf_index, 0);
        assert_eq!(s1.leaf_index, 1);

        let mut kp2 = MerkleOtsKeypair::new_with_state_file(2, &seed, &state_path).unwrap();
        let s2 = kp2.sign(b"SAT-CMD-2").unwrap();
        let s3 = kp2.sign(b"SAT-CMD-3").unwrap();
        assert_eq!(s2.leaf_index, 2);
        assert_eq!(s3.leaf_index, 3);
        assert!(MerkleOtsKeypair::verify(b"SAT-CMD-0", &s0, &kp1.root));
        assert!(MerkleOtsKeypair::verify(b"SAT-CMD-3", &s3, &kp1.root));

        let mut kp3 = MerkleOtsKeypair::new_with_state_file(2, &seed, &state_path).unwrap();
        assert!(matches!(
            kp3.sign(b"SAT-CMD-4").unwrap_err(),
            SpaceSatComError::MerkleTreeExhausted
        ));

        let mut parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        parsed["next_leaf"] = serde_json::json!(0);
        fs::write(&state_path, serde_json::to_vec(&parsed).unwrap()).unwrap();
        assert!(matches!(
            MerkleOtsKeypair::new_with_state_file(2, &seed, &state_path),
            Err(SpaceSatComError::StateTampered(_))
        ));
    }

    #[test]
    #[allow(deprecated)]
    fn test_merkle_ots_rejects_aliased_index_and_bad_direction() {
        let seed = [0x22u8; 32];
        let mut kp = MerkleOtsKeypair::new(2, &seed).unwrap();
        let mut sig = kp.sign(b"sat-payload").unwrap();
        assert!(MerkleOtsKeypair::verify(b"sat-payload", &sig, &kp.root));

        sig.auth_path[0].1 = !sig.auth_path[0].1;
        assert!(!MerkleOtsKeypair::verify(b"sat-payload", &sig, &kp.root));

        sig.auth_path[0].1 = !sig.auth_path[0].1;
        sig.leaf_index = usize::MAX;
        assert!(!MerkleOtsKeypair::verify(b"sat-payload", &sig, &kp.root));
    }

    #[test]
    fn test_lms_hss_xmss_and_sdls_rekey_parity() {
        let dir = tempfile::tempdir().unwrap();
        // 1. LMS W8 + state persistence
        let lms_state = dir.path().join("lms_state.json");
        let mut lms = LmsKeypair::new_with_state_file(
            LMS_SHA256_M32_H5,
            LMOTS_SHA256_N32_W8,
            &[0x41u8; 32],
            &lms_state,
            None,
        )
        .unwrap();
        let pk = lms.public_key_bytes();
        let sig0 = lms.sign(b"OBC-FW-v1.0").unwrap();
        let raw_sig = sig0.to_bytes();
        assert!(LmsKeypair::verify_bytes(b"OBC-FW-v1.0", &raw_sig, &pk));
        assert!(!LmsKeypair::verify_bytes(b"OBC-FW-v2.0", &raw_sig, &pk));

        let mut lms_reloaded = LmsKeypair::new_with_state_file(
            LMS_SHA256_M32_H5,
            LMOTS_SHA256_N32_W8,
            &[0x41u8; 32],
            &lms_state,
            None,
        )
        .unwrap();
        let sig1 = lms_reloaded.sign(b"OBC-FW-v1.1").unwrap();
        assert_eq!(sig1.q, 1);

        // 2. HSS 2-level rollover across parent leaf 0 -> parent leaf 1 (34 signatures)
        let hss_state = dir.path().join("hss_state.json");
        let mut hss = HssKeypair::new_with_state_file(
            LMS_SHA256_M32_H5,
            LMS_SHA256_M32_H5,
            LMOTS_SHA256_N32_W4,
            &[0x42u8; 32],
            &hss_state,
        )
        .unwrap();
        let hss_pk = hss.public_key_bytes();
        for i in 0..34 {
            let msg = format!("DEEP-SPACE-CMD-{i}");
            let hsig = hss.sign(msg.as_bytes()).unwrap();
            let hraw = hsig.to_bytes();
            assert!(HssKeypair::verify_bytes(msg.as_bytes(), &hraw, &hss_pk));
            assert!(!HssKeypair::verify_bytes(b"wrong", &hraw, &hss_pk));
        }

        // 3. XMSS standard RFC 8391 OID (XMSS-SHA2_10_256)
        let xmss_state = dir.path().join("xmss_state.json");
        let mut xmss =
            XmssKeypair::new_with_state_file(XMSS_SHA2_5_256, &[0x43u8; 32], &xmss_state).unwrap();
        let xpk = xmss.public_key_bytes();
        let xsig = xmss.sign(b"SAT-MANIFEST-0").unwrap();
        let xraw = xsig.to_bytes();
        assert!(XmssKeypair::verify_bytes(b"SAT-MANIFEST-0", &xraw, &xpk));
        assert!(!XmssKeypair::verify_bytes(b"SAT-MANIFEST-1", &xraw, &xpk));

        // 4. SDLS rekey resets replay window cleanly
        let mut sealer = SdlsFrameSealer::new_sha384(&[0x55u8; 32], 10).unwrap();
        let new_spi = sealer.rekey(&[0x66u8; 32], None).unwrap();
        assert_eq!(new_spi, 11);
    }

    #[test]
    fn test_cross_language_python_to_rust_lms_and_xmss_verification() {
        let dir = tempfile::tempdir().unwrap();
        let msg = b"CROSS-SDK-KAT";

        // Golden vectors generated verbatim by Python LmsSigner(LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8, seed=[0x41; 32])
        const PY_LMS_PK_HEX: &str = "0000000500000004be5a6a6e4741f2e99d4daa7b7cf17c1050de42e983ef1a2767efbe66d09416cbca1677d8dd28e24319126c5d664b9df8";
        const PY_LMS_SIG_HEX: &str = "0000000000000004c04418295ff859b9cd936510a4adcb9d05d29912010ff83e26b5b5ec515767a6029fac52cd4b8ef5a84db68cce5632a2876f498407de9d4f6a6163c1e8f00b08b16ed8b14117b92b075c76faef86a2ade583727da2d48bd81ab4290210b9e1eb53fe933ddb504aa1e35e1a337af5546c140a7998c393d44cffc909d60c1e02dfdc0ece2ab4e640816aa37be7db4c8aa0ce05d1ebf09feb31d96883512d1aa6422faf4124ed9414240350e428f526fb97b3a26e43d4375dcc0758198fb21551929580ae789482a410022cbd769116153b0a8164e4d1b3f513f61aa7beaaa612c5f3e532bbed0768f84c2d400b609b0a7d20cd67e20274da0c1368807a33dc9c9c7c85220bfa85ba5abab32fc775790bdf5edf8ee22273393d1b5d4b1837e0c7fa19d83e0988f577ac0565d1a4cc2795005f5a6a5fd3f73cbef7098d8999f2acaffee18fb603571ccfbec8b1dc249d1c2d1adf8082924bf622b749bd5e0082559a7e57765463bc1283f3d1a676d34adfa208748a409a6c19a4bf0a13c588cb5ae12651a8c6194470e36b7a35f66d25084ae6e3060ce670876af0b900b705f6f6f11f7de4753bf65134d8e9820582cf712640a5b9bcf9ae3cfa34f2b99ab76480e5bbda744cb21cda7cba868dd93ead888864a8713accb4416b49bbd45349040dcd6a996646fa716c3df2d6588ae23711e653d4a663f93a5f7904441116e686854bf4abed74deef17a4c67a9154487f744e44510552332bf13c727bda04bdadfc0ad2d7e5af0ca887e00f7c6649212f83ad78cd4deed68f265e89b2645facb3e90b1dae62fb0b4de31051341ca742f78a8f29fc14bb8744cfdd5b0821bfc6f587f63748c25c0ef66501b774697e950b3af1cfd327e2f4442cec3a8a9cc806040774001941a115469f636e78800c813ff3fffe40fea3ff5607fe76ed4f25e2e92b162ee26e1114d751e2cd44c8922771bda3d2bafc511d249d8574ce28118b90def908a781de9ee82a2895ad4b0a04a01b5b05afce3f18aa2c8304a97d1af7260152ce92b180de7494d5b984cc886efed5f539c7d7c8937cb2532837d179a148d185535ac995d85e0da90797edf0e5b17815853cc1c468e6be95c072ab11712d1f362a837621a3cc5c5241ed0b2eab3796962a551703b714add064b5a5b34c028e3a6f7f882a74d0312a185065c97de20a9a109a1a46b9bfd8009edd27e27d54eb7d132e63333cf4430b80edb425c1b329f71ba9cb08a906121ed2041270fc33caeab99f9a87c85f754e056e9c04e77fab5addaab440bce937fa345a1204a6b964a7fec4ed9985de73babcc409632d61553202b464a3aab41ef081163546daff14590159893f3366769be4816e5d13d78608fed12663da369a9fbc476b5c6d6114d7b5e3a5a537ef614f4f1a97a90321297b5e067966e47027b05026fe2d86cfd52a8871fe8bad7967c193902c51b98fad3a2a5e341037ff4e9f00666660cf44f9d453e42d6a1df270cb4c55361b1063d347be82e2bb690fe0eca231b5936390328d637d4ec1118508d851c62578203d502eecce97c1b014b00548625b9aa01db0a20000000544084f2bbfc3525f18cde1dae3af031cb4be043984dfe4f4993ed5eab8fb1c2e5cc159f686b783f9448a34377d08052e82797fc68ac9813953462c7e7e9a9539db305d9c301649a001ffd463ebfba1fa1f4be0c3d0a4942c9cee08da2d48bf3d39d55ad904a4c1fc04965d263f47fe3641bba85f3cfb80f72bb8958425593e31733fac4ed9d478c2fd29f0ec303f56f5a2613064fd4786f5cfb3a11ccb5fa6f3";

        let lms_state = dir.path().join("py_kat_lms.json");
        let lms = LmsKeypair::new_with_state_file(
            LMS_SHA256_M32_H5,
            LMOTS_SHA256_N32_W8,
            &[0x41u8; 32],
            &lms_state,
            None,
        )
        .unwrap();
        let py_lms_pk = hex::decode(PY_LMS_PK_HEX).unwrap();
        let py_lms_sig = hex::decode(PY_LMS_SIG_HEX).unwrap();
        assert_eq!(lms.public_key_bytes().as_slice(), py_lms_pk.as_slice());
        assert!(LmsKeypair::verify_bytes(msg, &py_lms_sig, &py_lms_pk));
        assert!(!LmsKeypair::verify_bytes(
            b"WRONG-MSG",
            &py_lms_sig,
            &py_lms_pk
        ));

        // Golden vectors generated verbatim by Python XmssSigner(XMSS_SHA2_5_256, seed=[0x43; 32])
        const PY_XMSS_PK_HEX: &str = "ff00000524b60219668d6b39b81713a447def9952f6c1703447fbc9d3a0bad73a94cdbad4c02ece072edf14638321744320077a3c3834a7ba21de6a0127854d8e91407a2";
        const PY_XMSS_SIG_HEX: &str = "00000000b1dc88e6024265ab85bce8f196a53e0263412e842198d482921b40ef1caece1b0e18db3969384cf566639eddc7f6ab4fd59b87d8ee3a1aff15ac0f0f7b70220fd80e8b6cd841e889eb5d052dfed73581dd5270297ee121841cba66c95060bcee957f679137201039b3c727181e6fa4670c86c2efeae17d39ef8cb09fc5f9326fcf0de8af771762cd391a3ffed2038f5d681b8babfadbdee10c904298123d40458b77316ee97b256a2f84c02ca9fa045520b24f62850926a8a5f9bbb22877c5bc8c96dec895d29229c4a97f1e363eb3f216d67b082f7cbf0534dd94e377e1b6807ae513d23821817799ad16bb257f665856cc074dbd8cb72f9223d0aa2df52490962404fb0e86286510cf07ccf5ec1cbea0f9d30ef81e4fbebd5d65ad19ae680f2693a35904aedcbeb96fd63a86dea6ce57f6f241878cbca18ff3644ad46203f2694855b49e37142e9728ed9864ca8635c1ff3c0e92618d38633c0913bfb7714e72f8aac894477420479754753e04015bccbb8467dd7055aa3db50b21e859b643c11d3c6c8a39304b45247923204db0abaee45743164e8ce90292b114cb211694c8a87c6759af8327fcfcfa96306388efbe4439cd0fecea10eab1783d58f2299b5cb75060e317f79cf578df8fa865b3378c55b9f1da02328fa1f8229f86a8bc01a2195481b011a02f58f78bcfc9f2e1cb55ee31c4c5aa87f03c2530a28b15bd20ef7caa9d94c4447969da8e39e9601dd2b79a982326a9c48b15602b1eae87d83e0076450a15ed35a7fab2579c87aad811d0beb4e4da5d2c2783651726931ca1518b04fb61ebcdf35d0cb0a72b7d28be8dafb1a81c15bb1656942b336df538733c77e3515c08a4b545b657437a0b6cd834c512544c601d365ec367dccaba5c60d90e9122635ec4c8d52b19c8cd4f4a1522629da8c9a87623008f0472c858030e111b252898126ee8026d10b94ffdcf0c37dc740f84dcf7fe71162c6274dfe272445263b076cd86bec53ce12e3e2b1250cc97e4ca107fbf688a2137dfc730319e22acff34362f844ef880f188dfe314f6f6b65a6f69eea024ef185f285016631ccb46c90c7d8c437d45e479f8087217c4fe62d8b0e2826cb57c1662deb9dbfefce3376cdb9b3746b5be9ef6100d25cb25a617b334ddbef32bb0b3f0d858575fa6050daee1145b307d61efab287e3f91d1784067a532facb7a5cfcc9a423b170ca3bdb183f96fe37792e98be663370a42357df2430620d3f5c14bfb35ca0279620c86787adb86540ddb11437b5abb7945a803eec37a5d865f212b2dbed31ff757e49fcf930072561dbf64d43a53b8c208ece180eee1a888b360005981737b29c60127c431cdbf9acc76402bc163cd12c8f03dc795ec00b80bc42191145b44f8eab8cc67f3daf86eb1814b8e8e311e2cd0f063952e540d27cba4f0acf6198dc43df1936e7cc81cb59905b4082029c4ce8a1fe25c7117a34d74e95d5af712751288cd4c60cd60c22baa1de0019e4e03b14f95cace98e8c2d66a15741e5005604b43d1288e5af253ee1553b948592fc72b593b5dece290c3cc62e4a0350fa7e09b0c8c8d51aa82a48c26702979a3c728b99041291558efa797adbc8ea96a89ed558bba46cc3e9f7c04613184e45e64bf9ef8732ec2a4037490fbcf927299d8bfa5b85bc1c2e5b5e658cd921354772449f5ff446e7067280d57c4d64c90a7c08b807504195618a4a3cdb16ed2ca73c749a208e124af98e14ce6ced203b5caeaa1c787b644e01e16f5204b41fbd6d396ca361fb11efdb838ba0e7238000db73a9c63853d4e61ffaf20b65a65670ad175ced1437b3791b6a3fcb9222e50e0e8a365552c9d53a669a8d6fa7f1f2f18101a52dbaf29f75679c8c3481d4c99670a34ef38d72c79949c86fa184088346b9bcc5c26893c4a943cd2d7ccc2fc9682384c14385d46329154f309ee210127583fb4c26ad6ca77487df32d4583f1d7ce1f551d82b447cddf915c82ad80e3e87c37c7bfc917813f55a113f134296c6952897eec048372654f78845df75793747dc478c51928d4a1488ee5f53e925d3d2d95a5dfddbd0aa7ffb099173f4b2d36d75af2e5b18ef9dc60a6ad9b12c924b2680246a1bdd88debc52443887c0547694b92ccf034847145c987827bd6147117a780dd0b89c19da287a7ced2da86d7559b1d0ce48b8fcf9e45bb346abaff7c63083117f633b7a695e432a45fbc4ee5d1729ea3cdb9f4a41b2e3e82603aa8672b9754ce6d9d82a8a3423dc58cfe168c657b6255418fa770e939a8f801deb51538db1d77e3de9004bcfbb5017b2333c8aaccd3492bd43352bfa61e972b1dc194ff8e89ec5faeab2a53609ae9cb414d8dcaca33c5f75d22fcd945f92bef575107072caba3fcc60bd76a8171eb77132b3da4f31fb244f9e8871c0924e16ec2d12345e041b52ac3e46adbd69042fdf0115375ffe0e1315465e35165ff8e91868d756eb2f9381137d66e798f4780c0887ab56d4ae27a1f504eba8ea948caa237034f14647b047ea2796a8594003fe117376d7c917757133444a414cafb37baa5933785c3a4c9be91289034a800e315508a867e5266c23edc0e9fec447591dba29c21e64a2b27f5aaea33a9b69a4353b2a77b6bdcae82ce8f6e07ab31e092a2d003814e6e8353754df0a53d6af9cf934e541f8a03c6c40aa621d6058478babdff724c499654eca2c09d6c589873b43352ebfac055dccc39901139f8dbfd9e9adbd18d9fdaf40b9be77d1e12cf9a05888ad6650c32a7389c40366615ab8c9b0181e839c6af741865af3670030a02afc7e1b7e572179674231d38966fbe77401738d264916263e9b63bc7d1af8a1acad76553cdafead6879c48d267a9569f08912101a24926c302311d93d6ea794c108e1e39438618bbd66ba8adf9e70254333df4304db7ebffcf0fedb8fd5ddb110e80978b12e2229120e9a9204b6b1469e1d6ef3e4a8ec187a44aaab7f09c1a58c8bfd70c810e22b27d4be90f92064b25471e9ca2a73072a06a11f4afcc58660b01a73b52292218e728d4a790675cf60fe9b7abb0ad3cdaa3959cb15462ff5eef325fd10c35538ea74d7453e70ca8fed0ad34dcc837a3744a9bf0a0f3148cdd4a850847adc898881b377b81992752c0640ee270ce178a4e7a713814e5ae9cdc1142f3671797eef22fa3f0dccb7a8029ea8afeecdc8f6632a42320f1ab42bfa9f4f427610e045d037904bc3090d51c7fc26f5dbf4d513a8ec4068f5a4ae37a293c3328b5cb03fbe08399b5e4a196c411811c54584ef76ae9139dc47940140";

        let xmss_state = dir.path().join("py_kat_xmss.json");
        let xmss =
            XmssKeypair::new_with_state_file(XMSS_SHA2_5_256, &[0x43u8; 32], &xmss_state).unwrap();
        let py_xmss_pk = hex::decode(PY_XMSS_PK_HEX).unwrap();
        let py_xmss_sig = hex::decode(PY_XMSS_SIG_HEX).unwrap();
        assert_eq!(xmss.public_key_bytes().as_slice(), py_xmss_pk.as_slice());
        assert!(XmssKeypair::verify_bytes(msg, &py_xmss_sig, &py_xmss_pk));
        assert!(!XmssKeypair::verify_bytes(
            b"WRONG-MSG",
            &py_xmss_sig,
            &py_xmss_pk
        ));
    }

    #[test]
    fn test_hss_reload_persists_cert_and_sdls_sha256_rekey() {
        let dir = tempfile::tempdir().unwrap();
        let hss_state = dir.path().join("hss_reload.json");
        let mut h1 = HssKeypair::new_with_state_file(
            LMS_SHA256_M32_H5,
            LMS_SHA256_M32_H5,
            LMOTS_SHA256_N32_W8,
            &[0x61u8; 32],
            &hss_state,
        )
        .unwrap();
        let s1 = h1.sign(b"m1").unwrap();
        let pk = h1.public_key_bytes();

        let mut h2 = HssKeypair::new_with_state_file(
            LMS_SHA256_M32_H5,
            LMS_SHA256_M32_H5,
            LMOTS_SHA256_N32_W8,
            &[0x61u8; 32],
            &hss_state,
        )
        .unwrap();
        let s2 = h2.sign(b"m2").unwrap();
        assert_eq!(s1.parent_sig.to_bytes(), s2.parent_sig.to_bytes());
        assert_eq!(s2.bottom_sig.q, 1);
        assert!(HssKeypair::verify_bytes(b"m2", &s2.to_bytes(), &pk));

        // SDLS SHA-256 preserves SHA-256 KDF across rekey (not hardcoded SHA-384)
        let mut s_tx = SdlsFrameSealer::new(&[0x55u8; 32], 1).unwrap();
        let mut s_rx = SdlsFrameSealer::new(&[0x55u8; 32], 1).unwrap();
        assert_eq!(s_tx.rekey(&[0x77u8; 32], None).unwrap(), 2);
        assert_eq!(s_rx.rekey(&[0x77u8; 32], None).unwrap(), 2);
        let frame = s_tx.seal_frame(1, 0, b"ok", "TM", None).unwrap();
        assert_eq!(s_rx.unseal_frame(&frame).unwrap(), b"ok");
    }
}

fn lmots_params(lmots_type: u32) -> Result<(usize, u8, usize, u8), SpaceSatComError> {
    match lmots_type {
        LMOTS_SHA256_N32_W4 => Ok((32, 4, 67, 4)),
        LMOTS_SHA256_N32_W8 => Ok((32, 8, 34, 0)),
        _ => Err(SpaceSatComError::CryptoError(
            "Unsupported LM-OTS type".into(),
        )),
    }
}

fn lms_params(lms_type: u32) -> Result<(usize, usize), SpaceSatComError> {
    match lms_type {
        LMS_SHA256_M32_H5 => Ok((32, 5)),
        LMS_SHA256_M32_H10 => Ok((32, 10)),
        _ => Err(SpaceSatComError::CryptoError("Unsupported LMS type".into())),
    }
}

fn xmss_params(oid: u32) -> Result<(usize, usize), SpaceSatComError> {
    match oid {
        XMSS_SHA2_10_256 => Ok((32, 10)),
        XMSS_SHA2_5_256 => Ok((32, 5)),
        _ => Err(SpaceSatComError::CryptoError("Unsupported XMSS OID".into())),
    }
}

fn write_atomic_json_state(path: &Path, payload: &[u8]) -> Result<(), SpaceSatComError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        }
    }
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.{}.tmp", std::process::id(), seq));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
    file.write_all(payload)
        .and_then(|()| file.sync_all())
        .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
    drop(file);
    fs::rename(&tmp_path, path).map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
    Ok(())
}

fn lms_coef(s: &[u8], i: usize, w: u8) -> usize {
    let w_usize = w as usize;
    let mask = (1usize << w_usize) - 1;
    let per_byte = 8 / w_usize;
    let byte_idx = (i * w_usize) / 8;
    let shift = 8 - (w_usize * (i % per_byte) + w_usize);
    ((s[byte_idx] as usize) >> shift) & mask
}

fn lmots_base_w_digits(q_digest: &[u8; 32], w: u8, p: usize, ls: u8) -> Vec<usize> {
    let max_digit = (1usize << w) - 1;
    let u = (32 * 8) / (w as usize);
    let mut cksm: usize = 0;
    for i in 0..u {
        cksm += max_digit - lms_coef(q_digest, i, w);
    }
    let shifted = ((cksm << ls) & 0xFFFF) as u16;
    let mut extended = [0u8; 34];
    extended[..32].copy_from_slice(q_digest);
    extended[32..34].copy_from_slice(&shifted.to_be_bytes());
    (0..p).map(|i| lms_coef(&extended, i, w)).collect()
}

fn lms_chain(
    tree_id: &[u8; 16],
    q: u32,
    chain_idx: u16,
    start_step: u8,
    end_step: u8,
    val: &[u8; 32],
) -> [u8; 32] {
    let mut cur = *val;
    for j in start_step..end_step {
        let mut h = Sha256::new();
        h.update(tree_id);
        h.update(q.to_be_bytes());
        h.update(chain_idx.to_be_bytes());
        h.update([j]);
        h.update(cur);
        cur = h.finalize().into();
    }
    cur
}

fn lms_ots_secret(tree_id: &[u8; 16], q: u32, chain_idx: u16, seed: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tree_id);
    h.update(q.to_be_bytes());
    h.update(chain_idx.to_be_bytes());
    h.update([0xFF]);
    h.update(seed);
    h.finalize().into()
}

fn lms_ots_pk(tree_id: &[u8; 16], q: u32, seed: &[u8], w: u8, p: usize) -> [u8; 32] {
    let max_step = ((1u16 << w) - 1) as u8;
    let mut h_pk = Sha256::new();
    h_pk.update(tree_id);
    h_pk.update(q.to_be_bytes());
    h_pk.update(D_PBLC.to_be_bytes());
    for i in 0..p {
        let x_i = lms_ots_secret(tree_id, q, i as u16, seed);
        let y_i = lms_chain(tree_id, q, i as u16, 0, max_step, &x_i);
        h_pk.update(y_i);
    }
    h_pk.finalize().into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LmsSignature {
    pub q: u32,
    pub lmots_type: u32,
    pub c_nonce: [u8; 32],
    pub y: Vec<[u8; 32]>,
    pub lms_type: u32,
    pub auth_path: Vec<[u8; 32]>,
}

impl LmsSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.q.to_be_bytes());
        out.extend_from_slice(&self.lmots_type.to_be_bytes());
        out.extend_from_slice(&self.c_nonce);
        for elem in &self.y {
            out.extend_from_slice(elem);
        }
        out.extend_from_slice(&self.lms_type.to_be_bytes());
        for node in &self.auth_path {
            out.extend_from_slice(node);
        }
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, SpaceSatComError> {
        if raw.len() < 44 {
            return Err(SpaceSatComError::CryptoError(
                "Truncated LMS signature".into(),
            ));
        }
        let q = u32::from_be_bytes(raw[0..4].try_into().unwrap());
        let lmots_type = u32::from_be_bytes(raw[4..8].try_into().unwrap());
        let (n, _w, p, _ls) = lmots_params(lmots_type)?;
        let ots_end = 8 + n + p * n;
        if raw.len() < ots_end + 4 {
            return Err(SpaceSatComError::CryptoError(
                "Truncated LM-OTS block".into(),
            ));
        }
        let mut c_nonce = [0u8; 32];
        c_nonce.copy_from_slice(&raw[8..8 + n]);
        let mut y = Vec::with_capacity(p);
        for i in 0..p {
            let mut blk = [0u8; 32];
            blk.copy_from_slice(&raw[8 + n + i * n..8 + n + (i + 1) * n]);
            y.push(blk);
        }
        let lms_type = u32::from_be_bytes(raw[ots_end..ots_end + 4].try_into().unwrap());
        let (m, h) = lms_params(lms_type)?;
        let expected = ots_end + 4 + h * m;
        if raw.len() != expected {
            return Err(SpaceSatComError::CryptoError(
                "Invalid LMS signature length".into(),
            ));
        }
        let mut auth_path = Vec::with_capacity(h);
        for i in 0..h {
            let mut blk = [0u8; 32];
            blk.copy_from_slice(&raw[ots_end + 4 + i * m..ots_end + 4 + (i + 1) * m]);
            auth_path.push(blk);
        }
        Ok(Self {
            q,
            lmots_type,
            c_nonce,
            y,
            lms_type,
            auth_path,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct LmsStateFile {
    pk_hex: String,
    lms_type: u32,
    lmots_type: u32,
    next_leaf: u32,
    tag: String,
}

/// NIST SP 800-208 / RFC 8554 stateful LMS keypair.
pub struct LmsKeypair {
    pub lms_type: u32,
    pub lmots_type: u32,
    pub height: usize,
    pub capacity: u32,
    w: u8,
    p: usize,
    ls: u8,
    pub tree_id: [u8; 16],
    seed: Vec<u8>,
    tree: Vec<[u8; 32]>,
    pub root: [u8; 32],
    next_leaf: u32,
    state_file: Option<PathBuf>,
    state_key: [u8; 32],
}

impl Drop for LmsKeypair {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.state_key.zeroize();
    }
}

impl LmsKeypair {
    pub fn new_with_state_file(
        lms_type: u32,
        lmots_type: u32,
        seed: &[u8],
        state_file: impl AsRef<Path>,
        tree_id: Option<[u8; 16]>,
    ) -> Result<Self, SpaceSatComError> {
        Self::build(
            lms_type,
            lmots_type,
            seed,
            Some(state_file.as_ref().to_path_buf()),
            tree_id,
        )
    }

    fn build_managed(
        lms_type: u32,
        lmots_type: u32,
        seed: &[u8],
        tree_id: [u8; 16],
    ) -> Result<Self, SpaceSatComError> {
        Self::build(lms_type, lmots_type, seed, None, Some(tree_id))
    }

    fn build(
        lms_type: u32,
        lmots_type: u32,
        seed: &[u8],
        state_file: Option<PathBuf>,
        tree_id: Option<[u8; 16]>,
    ) -> Result<Self, SpaceSatComError> {
        if seed.len() < 16 {
            return Err(SpaceSatComError::CryptoError(
                "seed must be >= 16 bytes".into(),
            ));
        }
        let (_m, height) = lms_params(lms_type)?;
        let (_n, w, p, ls) = lmots_params(lmots_type)?;
        let cap = 1u32 << height;
        let tid = match tree_id {
            Some(id) => id,
            None => {
                let mut h = Sha256::new();
                h.update(b"ABIR_LMS_I|");
                h.update(seed);
                let digest: [u8; 32] = h.finalize().into();
                let mut id = [0u8; 16];
                id.copy_from_slice(&digest[..16]);
                id
            }
        };

        let mut tree = vec![[0u8; 32]; (2 * cap) as usize];
        for q in 0..cap {
            let ots_pk = lms_ots_pk(&tid, q, seed, w, p);
            let r = cap + q;
            let mut lh = Sha256::new();
            lh.update(tid);
            lh.update(r.to_be_bytes());
            lh.update(D_LEAF.to_be_bytes());
            lh.update(ots_pk);
            tree[r as usize] = lh.finalize().into();
        }
        for r in (1..cap).rev() {
            let mut nh = Sha256::new();
            nh.update(tid);
            nh.update(r.to_be_bytes());
            nh.update(D_INTR.to_be_bytes());
            nh.update(tree[(2 * r) as usize]);
            nh.update(tree[(2 * r + 1) as usize]);
            tree[r as usize] = nh.finalize().into();
        }
        let root = tree[1];
        let mut kh = Sha256::new();
        kh.update(b"ABIR_LMS_STATE|");
        kh.update(seed);
        kh.update(tid);
        kh.update(root);
        let state_key: [u8; 32] = kh.finalize().into();

        let mut kp = Self {
            lms_type,
            lmots_type,
            height,
            capacity: cap,
            w,
            p,
            ls,
            tree_id: tid,
            seed: seed.to_vec(),
            tree,
            root,
            next_leaf: 0,
            state_file,
            state_key,
        };
        if kp.state_file.is_some() {
            kp.load_or_init_state()?;
        }
        Ok(kp)
    }

    pub fn public_key_bytes(&self) -> [u8; 56] {
        let mut pk = [0u8; 56];
        pk[0..4].copy_from_slice(&self.lms_type.to_be_bytes());
        pk[4..8].copy_from_slice(&self.lmots_type.to_be_bytes());
        pk[8..24].copy_from_slice(&self.tree_id);
        pk[24..56].copy_from_slice(&self.root);
        pk
    }

    fn state_tag(&self, next_leaf: u32) -> Result<String, SpaceSatComError> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.state_key)
            .map_err(|_| SpaceSatComError::CryptoError("HMAC failure".into()))?;
        let msg = format!(
            "{}:{}:{}:{}",
            hex::encode(self.public_key_bytes()),
            self.lms_type,
            self.lmots_type,
            next_leaf
        );
        mac.update(msg.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn persist_state(&self) -> Result<(), SpaceSatComError> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        let state = LmsStateFile {
            pk_hex: hex::encode(self.public_key_bytes()),
            lms_type: self.lms_type,
            lmots_type: self.lmots_type,
            next_leaf: self.next_leaf,
            tag: self.state_tag(self.next_leaf)?,
        };
        let payload = serde_json::to_vec(&state)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        write_atomic_json_state(path, &payload)
    }

    fn load_or_init_state(&mut self) -> Result<(), SpaceSatComError> {
        let Some(path) = self.state_file.clone() else {
            return Ok(());
        };
        if !path.exists() {
            return self.persist_state();
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        let parsed: LmsStateFile = serde_json::from_str(&raw)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        if parsed.pk_hex != hex::encode(self.public_key_bytes())
            || parsed.lms_type != self.lms_type
            || parsed.lmots_type != self.lmots_type
            || parsed.next_leaf > self.capacity
        {
            return Err(SpaceSatComError::StateTampered("LMS state mismatch".into()));
        }
        let tag_bytes =
            hex::decode(&parsed.tag).map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        let msg = format!(
            "{}:{}:{}:{}",
            hex::encode(self.public_key_bytes()),
            self.lms_type,
            self.lmots_type,
            parsed.next_leaf
        );
        let mut state_mac = <HmacSha256 as Mac>::new_from_slice(&self.state_key)
            .map_err(|_| SpaceSatComError::CryptoError("HMAC failure".into()))?;
        state_mac.update(msg.as_bytes());
        state_mac
            .verify_slice(&tag_bytes)
            .map_err(|_| SpaceSatComError::StateTampered("LMS state tag mismatch".into()))?;
        self.next_leaf = parsed.next_leaf;
        Ok(())
    }

    pub fn sign(&mut self, message: &[u8]) -> Result<LmsSignature, SpaceSatComError> {
        if self.next_leaf >= self.capacity {
            return Err(SpaceSatComError::MerkleTreeExhausted);
        }
        let q = self.next_leaf;
        self.next_leaf += 1;
        if let Err(err) = self.persist_state() {
            self.next_leaf = q;
            return Err(err);
        }

        let mut c_nonce = [0u8; 32];
        getrandom::fill(&mut c_nonce).map_err(|e| SpaceSatComError::CryptoError(e.to_string()))?;

        let mut qh = Sha256::new();
        qh.update(self.tree_id);
        qh.update(q.to_be_bytes());
        qh.update(D_MESG.to_be_bytes());
        qh.update(c_nonce);
        qh.update(message);
        let q_digest: [u8; 32] = qh.finalize().into();

        let digits = lmots_base_w_digits(&q_digest, self.w, self.p, self.ls);
        let mut y = Vec::with_capacity(self.p);
        for (i, &a_i) in digits.iter().enumerate() {
            let x_i = lms_ots_secret(&self.tree_id, q, i as u16, &self.seed);
            y.push(lms_chain(&self.tree_id, q, i as u16, 0, a_i as u8, &x_i));
        }

        let mut auth_path = Vec::with_capacity(self.height);
        let mut node = self.capacity + q;
        for _ in 0..self.height {
            auth_path.push(self.tree[(node ^ 1) as usize]);
            node /= 2;
        }

        Ok(LmsSignature {
            q,
            lmots_type: self.lmots_type,
            c_nonce,
            y,
            lms_type: self.lms_type,
            auth_path,
        })
    }

    pub fn verify_bytes(message: &[u8], sig_bytes: &[u8], public_key_bytes: &[u8]) -> bool {
        if public_key_bytes.len() != 56 {
            return false;
        }
        let Ok(sig) = LmsSignature::from_bytes(sig_bytes) else {
            return false;
        };
        Self::verify(message, &sig, public_key_bytes)
    }

    pub fn verify(message: &[u8], sig: &LmsSignature, public_key_bytes: &[u8]) -> bool {
        if public_key_bytes.len() != 56 {
            return false;
        }
        let lms_type = u32::from_be_bytes(public_key_bytes[0..4].try_into().unwrap());
        let lmots_type = u32::from_be_bytes(public_key_bytes[4..8].try_into().unwrap());
        if sig.lms_type != lms_type || sig.lmots_type != lmots_type {
            return false;
        }
        let Ok((_m, h)) = lms_params(lms_type) else {
            return false;
        };
        let Ok((_n, w, p, ls)) = lmots_params(lmots_type) else {
            return false;
        };
        if sig.q >= (1u32 << h) || sig.y.len() != p || sig.auth_path.len() != h {
            return false;
        }
        let mut tree_id = [0u8; 16];
        tree_id.copy_from_slice(&public_key_bytes[8..24]);
        let expected_root = &public_key_bytes[24..56];

        let mut qh = Sha256::new();
        qh.update(tree_id);
        qh.update(sig.q.to_be_bytes());
        qh.update(D_MESG.to_be_bytes());
        qh.update(sig.c_nonce);
        qh.update(message);
        let q_digest: [u8; 32] = qh.finalize().into();
        let digits = lmots_base_w_digits(&q_digest, w, p, ls);
        let max_step = ((1u16 << w) - 1) as u8;

        let mut kh = Sha256::new();
        kh.update(tree_id);
        kh.update(sig.q.to_be_bytes());
        kh.update(D_PBLC.to_be_bytes());
        for (i, &a_i) in digits.iter().enumerate() {
            kh.update(lms_chain(
                &tree_id, sig.q, i as u16, a_i as u8, max_step, &sig.y[i],
            ));
        }
        let kc: [u8; 32] = kh.finalize().into();

        let mut r = (1u32 << h) + sig.q;
        let mut lh = Sha256::new();
        lh.update(tree_id);
        lh.update(r.to_be_bytes());
        lh.update(D_LEAF.to_be_bytes());
        lh.update(kc);
        let mut tmp: [u8; 32] = lh.finalize().into();

        for sibling in &sig.auth_path {
            let parent = r / 2;
            let mut nh = Sha256::new();
            nh.update(tree_id);
            nh.update(parent.to_be_bytes());
            nh.update(D_INTR.to_be_bytes());
            if r % 2 == 1 {
                nh.update(sibling);
                nh.update(tmp);
            } else {
                nh.update(tmp);
                nh.update(sibling);
            }
            tmp = nh.finalize().into();
            r = parent;
        }
        tmp.iter()
            .zip(expected_root.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HssSignature {
    pub parent_sig: LmsSignature,
    pub child_pk: Vec<u8>,
    pub bottom_sig: LmsSignature,
}

impl HssSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&self.parent_sig.to_bytes());
        out.extend_from_slice(&self.child_pk);
        out.extend_from_slice(&self.bottom_sig.to_bytes());
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, SpaceSatComError> {
        if raw.len() < 4 {
            return Err(SpaceSatComError::CryptoError(
                "Truncated HSS signature".into(),
            ));
        }
        let nspk = u32::from_be_bytes(raw[0..4].try_into().unwrap());
        if nspk != 1 {
            return Err(SpaceSatComError::CryptoError(
                "Unsupported HSS levels".into(),
            ));
        }
        let peek = &raw[4..];
        if peek.len() < 44 {
            return Err(SpaceSatComError::CryptoError(
                "Truncated HSS parent sig".into(),
            ));
        }
        let ots_t = u32::from_be_bytes(peek[4..8].try_into().unwrap());
        let (n, _w, p, _ls) = lmots_params(ots_t)?;
        let lms_pos = 8 + n + p * n;
        if peek.len() < lms_pos + 4 {
            return Err(SpaceSatComError::CryptoError(
                "Truncated HSS parent header".into(),
            ));
        }
        let lms_t = u32::from_be_bytes(peek[lms_pos..lms_pos + 4].try_into().unwrap());
        let (m, h) = lms_params(lms_t)?;
        let p_sig_len = lms_pos + 4 + h * m;
        if raw.len() < 4 + p_sig_len + 56 {
            return Err(SpaceSatComError::CryptoError(
                "Truncated HSS child pk".into(),
            ));
        }
        let parent_sig = LmsSignature::from_bytes(&raw[4..4 + p_sig_len])?;
        let child_pk = raw[4 + p_sig_len..4 + p_sig_len + 56].to_vec();
        let bottom_sig = LmsSignature::from_bytes(&raw[4 + p_sig_len + 56..])?;
        Ok(Self {
            parent_sig,
            child_pk,
            bottom_sig,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct HssStateFile {
    pk_hex: String,
    global_index: u64,
    total_capacity: u64,
    #[serde(default)]
    active_child_idx: Option<u32>,
    #[serde(default)]
    active_child_cert_hex: Option<String>,
    tag: String,
}

/// Two-level RFC 8554 / NIST SP 800-208 Hierarchical LMS keypair.
pub struct HssKeypair {
    child_lms_type: u32,
    lmots_type: u32,
    seed: Vec<u8>,
    parent: LmsKeypair,
    child_cap: u64,
    pub total_capacity: u64,
    global_index: u64,
    active_child_idx: Option<u32>,
    active_child: Option<LmsKeypair>,
    active_child_cert: Option<LmsSignature>,
    persisted_child_idx: Option<u32>,
    persisted_child_cert: Option<Vec<u8>>,
    state_file: PathBuf,
    state_key: [u8; 32],
}

impl Drop for HssKeypair {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.state_key.zeroize();
    }
}

impl HssKeypair {
    pub fn new_with_state_file(
        parent_lms_type: u32,
        child_lms_type: u32,
        lmots_type: u32,
        seed: &[u8],
        state_file: impl AsRef<Path>,
    ) -> Result<Self, SpaceSatComError> {
        if seed.len() < 16 {
            return Err(SpaceSatComError::CryptoError(
                "seed must be >= 16 bytes".into(),
            ));
        }
        let (_cm, ch) = lms_params(child_lms_type)?;
        let child_cap = 1u64 << ch;

        let mut p_seed_h = Sha256::new();
        p_seed_h.update(b"HSS-L0|");
        p_seed_h.update(seed);
        let p_seed: [u8; 32] = p_seed_h.finalize().into();

        let mut p_id_h = Sha256::new();
        p_id_h.update(b"HSS-L0-ID|");
        p_id_h.update(seed);
        let p_id_full: [u8; 32] = p_id_h.finalize().into();
        let mut p_id = [0u8; 16];
        p_id.copy_from_slice(&p_id_full[..16]);

        let parent = LmsKeypair::build_managed(parent_lms_type, lmots_type, &p_seed, p_id)?;
        let total_capacity = (parent.capacity as u64) * child_cap;
        let mut pk_bytes = [0u8; 60];
        pk_bytes[0..4].copy_from_slice(&2u32.to_be_bytes());
        pk_bytes[4..60].copy_from_slice(&parent.public_key_bytes());

        let mut sk_h = Sha256::new();
        sk_h.update(b"ABIR_HSS_STATE|");
        sk_h.update(seed);
        sk_h.update(pk_bytes);
        let state_key: [u8; 32] = sk_h.finalize().into();

        let mut kp = Self {
            child_lms_type,
            lmots_type,
            seed: seed.to_vec(),
            parent,
            child_cap,
            total_capacity,
            global_index: 0,
            active_child_idx: None,
            active_child: None,
            active_child_cert: None,
            persisted_child_idx: None,
            persisted_child_cert: None,
            state_file: state_file.as_ref().to_path_buf(),
            state_key,
        };
        let existed = kp.state_file.exists();
        if existed {
            kp.load_or_init_state()?;
        }
        if kp.global_index < kp.total_capacity {
            let c_idx = (kp.global_index / kp.child_cap) as u32;
            let c_leaf = (kp.global_index % kp.child_cap) as u32;
            kp.activate_child(c_idx, c_leaf)?;
        }
        if !existed {
            kp.persist_state()?;
        }
        Ok(kp)
    }

    pub fn public_key_bytes(&self) -> [u8; 60] {
        let mut pk = [0u8; 60];
        pk[0..4].copy_from_slice(&2u32.to_be_bytes());
        pk[4..60].copy_from_slice(&self.parent.public_key_bytes());
        pk
    }

    fn activate_child(
        &mut self,
        child_idx: u32,
        initial_leaf: u32,
    ) -> Result<(), SpaceSatComError> {
        let mut cs_h = Sha256::new();
        cs_h.update(b"HSS-L1|");
        cs_h.update(child_idx.to_be_bytes());
        cs_h.update(&self.seed);
        let c_seed: [u8; 32] = cs_h.finalize().into();

        let mut ci_h = Sha256::new();
        ci_h.update(b"HSS-L1-ID|");
        ci_h.update(child_idx.to_be_bytes());
        ci_h.update(&self.seed);
        let ci_full: [u8; 32] = ci_h.finalize().into();
        let mut c_id = [0u8; 16];
        c_id.copy_from_slice(&ci_full[..16]);

        let mut child =
            LmsKeypair::build_managed(self.child_lms_type, self.lmots_type, &c_seed, c_id)?;
        child.next_leaf = initial_leaf;

        let cert = if self.persisted_child_idx == Some(child_idx) {
            if let Some(cert_bytes) = &self.persisted_child_cert {
                let parsed_cert = LmsSignature::from_bytes(cert_bytes)?;
                if !LmsKeypair::verify(
                    &child.public_key_bytes(),
                    &parsed_cert,
                    &self.parent.public_key_bytes(),
                ) {
                    return Err(SpaceSatComError::StateTampered(
                        "Persisted HSS child certificate invalid".into(),
                    ));
                }
                parsed_cert
            } else {
                self.parent.next_leaf = child_idx;
                let signed = self.parent.sign(&child.public_key_bytes())?;
                self.persisted_child_idx = Some(child_idx);
                self.persisted_child_cert = Some(signed.to_bytes());
                signed
            }
        } else {
            self.parent.next_leaf = child_idx;
            let signed = self.parent.sign(&child.public_key_bytes())?;
            self.persisted_child_idx = Some(child_idx);
            self.persisted_child_cert = Some(signed.to_bytes());
            signed
        };
        self.active_child_idx = Some(child_idx);
        self.active_child_cert = Some(cert);
        self.active_child = Some(child);
        Ok(())
    }

    fn state_msg(
        &self,
        global_index: u64,
        child_idx: Option<u32>,
        child_cert_hex: Option<&str>,
    ) -> String {
        let base = format!(
            "{}:{}:{}",
            hex::encode(self.public_key_bytes()),
            global_index,
            self.total_capacity
        );
        if let (Some(c_idx), Some(c_hex)) = (child_idx, child_cert_hex) {
            format!("{base}:{c_idx}:{c_hex}")
        } else {
            base
        }
    }

    fn state_tag_for(&self, msg: &str) -> Result<String, SpaceSatComError> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.state_key)
            .map_err(|_| SpaceSatComError::CryptoError("HMAC failure".into()))?;
        mac.update(msg.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn persist_state(&self) -> Result<(), SpaceSatComError> {
        let cert_hex = self
            .active_child_cert
            .as_ref()
            .map(|c| hex::encode(c.to_bytes()));
        let child_idx = if cert_hex.is_some() {
            self.active_child_idx
        } else {
            None
        };
        let msg = self.state_msg(self.global_index, child_idx, cert_hex.as_deref());
        let state = HssStateFile {
            pk_hex: hex::encode(self.public_key_bytes()),
            global_index: self.global_index,
            total_capacity: self.total_capacity,
            active_child_idx: child_idx,
            active_child_cert_hex: cert_hex,
            tag: self.state_tag_for(&msg)?,
        };
        let payload = serde_json::to_vec(&state)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        write_atomic_json_state(&self.state_file, &payload)
    }

    fn load_or_init_state(&mut self) -> Result<(), SpaceSatComError> {
        if !self.state_file.exists() {
            return self.persist_state();
        }
        let raw = fs::read_to_string(&self.state_file)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        let parsed: HssStateFile = serde_json::from_str(&raw)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        if parsed.pk_hex != hex::encode(self.public_key_bytes())
            || parsed.total_capacity != self.total_capacity
            || parsed.global_index > self.total_capacity
        {
            return Err(SpaceSatComError::StateTampered(
                "HSS state tamper detected".into(),
            ));
        }
        let msg = match (
            parsed.active_child_idx,
            parsed.active_child_cert_hex.as_deref(),
        ) {
            (Some(c_idx), Some(c_hex)) => {
                self.state_msg(parsed.global_index, Some(c_idx), Some(c_hex))
            }
            (None, None) => self.state_msg(parsed.global_index, None, None),
            _ => {
                return Err(SpaceSatComError::StateTampered(
                    "Inconsistent HSS child certificate metadata".into(),
                ))
            }
        };
        let tag_bytes =
            hex::decode(&parsed.tag).map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.state_key)
            .map_err(|_| SpaceSatComError::CryptoError("HMAC failure".into()))?;
        mac.update(msg.as_bytes());
        mac.verify_slice(&tag_bytes)
            .map_err(|_| SpaceSatComError::StateTampered("HSS state tamper detected".into()))?;
        self.global_index = parsed.global_index;
        if let (Some(c_idx), Some(c_hex)) = (parsed.active_child_idx, parsed.active_child_cert_hex)
        {
            self.persisted_child_idx = Some(c_idx);
            self.persisted_child_cert = Some(
                hex::decode(&c_hex).map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?,
            );
        }
        Ok(())
    }

    pub fn sign(&mut self, message: &[u8]) -> Result<HssSignature, SpaceSatComError> {
        if self.global_index >= self.total_capacity {
            return Err(SpaceSatComError::MerkleTreeExhausted);
        }
        let curr = self.global_index;
        let c_idx = (curr / self.child_cap) as u32;
        if self.active_child_idx != Some(c_idx) || self.active_child.is_none() {
            self.activate_child(c_idx, 0)?;
        }
        self.global_index += 1;
        if let Err(err) = self.persist_state() {
            self.global_index = curr;
            return Err(err);
        }
        let cert = self
            .active_child_cert
            .clone()
            .ok_or_else(|| SpaceSatComError::CryptoError("Missing HSS child cert".into()))?;
        let child = self
            .active_child
            .as_mut()
            .ok_or_else(|| SpaceSatComError::CryptoError("Missing HSS child tree".into()))?;
        let child_pk = child.public_key_bytes().to_vec();
        let bottom_sig = child.sign(message)?;
        Ok(HssSignature {
            parent_sig: cert,
            child_pk,
            bottom_sig,
        })
    }

    pub fn verify_bytes(message: &[u8], sig_bytes: &[u8], public_key_bytes: &[u8]) -> bool {
        if public_key_bytes.len() != 60 {
            return false;
        }
        if u32::from_be_bytes(public_key_bytes[0..4].try_into().unwrap()) != 2 {
            return false;
        }
        let Ok(sig) = HssSignature::from_bytes(sig_bytes) else {
            return false;
        };
        LmsKeypair::verify(&sig.child_pk, &sig.parent_sig, &public_key_bytes[4..60])
            && LmsKeypair::verify(message, &sig.bottom_sig, &sig.child_pk)
    }
}

fn xmss_hash_fn(prefix_id: u8, key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut prefix = [0u8; 32];
    prefix[31] = prefix_id;
    let mut h = Sha256::new();
    h.update(prefix);
    h.update(key);
    h.update(msg);
    h.finalize().into()
}

#[allow(clippy::too_many_arguments)]
fn xmss_adrs(layer: u32, tree: u64, atype: u32, w4: u32, w5: u32, w6: u32, km: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..4].copy_from_slice(&layer.to_be_bytes());
    out[4..12].copy_from_slice(&tree.to_be_bytes());
    out[12..16].copy_from_slice(&atype.to_be_bytes());
    out[16..20].copy_from_slice(&w4.to_be_bytes());
    out[20..24].copy_from_slice(&w5.to_be_bytes());
    out[24..28].copy_from_slice(&w6.to_be_bytes());
    out[28..32].copy_from_slice(&km.to_be_bytes());
    out
}

fn xmss_rand_hash(
    left: &[u8; 32],
    right: &[u8; 32],
    seed: &[u8; 32],
    atype: u32,
    w4: u32,
    w5: u32,
    w6: u32,
) -> [u8; 32] {
    let key = xmss_hash_fn(3, seed, &xmss_adrs(0, 0, atype, w4, w5, w6, 0));
    let bm0 = xmss_hash_fn(3, seed, &xmss_adrs(0, 0, atype, w4, w5, w6, 1));
    let bm1 = xmss_hash_fn(3, seed, &xmss_adrs(0, 0, atype, w4, w5, w6, 2));
    let mut combined = [0u8; 64];
    for i in 0..32 {
        combined[i] = left[i] ^ bm0[i];
        combined[32 + i] = right[i] ^ bm1[i];
    }
    xmss_hash_fn(1, &key, &combined)
}

fn xmss_wots_chain(
    val: &[u8; 32],
    start: u8,
    steps: u8,
    seed: &[u8; 32],
    ots_idx: u32,
    chain_idx: u32,
) -> [u8; 32] {
    let mut cur = *val;
    for s in start..start.saturating_add(steps) {
        let key = xmss_hash_fn(
            3,
            seed,
            &xmss_adrs(0, 0, 0, ots_idx, chain_idx, s as u32, 0),
        );
        let bm = xmss_hash_fn(
            3,
            seed,
            &xmss_adrs(0, 0, 0, ots_idx, chain_idx, s as u32, 1),
        );
        let mut xored = [0u8; 32];
        for i in 0..32 {
            xored[i] = cur[i] ^ bm[i];
        }
        cur = xmss_hash_fn(0, &key, &xored);
    }
    cur
}

fn xmss_ltree(pk_elems: &[[u8; 32]], seed: &[u8; 32], ltree_idx: u32) -> [u8; 32] {
    let mut nodes = pk_elems.to_vec();
    let mut th = 0u32;
    while nodes.len() > 1 {
        let mut nxt = Vec::with_capacity(nodes.len().div_ceil(2));
        let pairs = nodes.len() / 2;
        for idx in 0..pairs {
            nxt.push(xmss_rand_hash(
                &nodes[2 * idx],
                &nodes[2 * idx + 1],
                seed,
                1,
                ltree_idx,
                th,
                idx as u32,
            ));
        }
        if nodes.len() % 2 == 1 {
            nxt.push(*nodes.last().unwrap());
        }
        nodes = nxt;
        th += 1;
    }
    nodes[0]
}

fn xmss_wots_digits(digest: &[u8; 32]) -> [u8; 67] {
    let mut out = [0u8; 67];
    let mut csum: u16 = 0;
    for (i, &b) in digest.iter().enumerate() {
        let hi = (b >> 4) & 0x0F;
        let lo = b & 0x0F;
        out[2 * i] = hi;
        out[2 * i + 1] = lo;
        csum += (15 - hi) as u16 + (15 - lo) as u16;
    }
    let shifted = csum << 4;
    out[64] = ((shifted >> 12) & 0x0F) as u8;
    out[65] = ((shifted >> 8) & 0x0F) as u8;
    out[66] = ((shifted >> 4) & 0x0F) as u8;
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XmssSignature {
    pub oid: u32,
    pub leaf_index: u32,
    pub randomizer: [u8; 32],
    pub wots_sig: Vec<[u8; 32]>,
    pub auth_path: Vec<[u8; 32]>,
}

impl XmssSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.leaf_index.to_be_bytes());
        out.extend_from_slice(&self.randomizer);
        for blk in &self.wots_sig {
            out.extend_from_slice(blk);
        }
        for node in &self.auth_path {
            out.extend_from_slice(node);
        }
        out
    }

    pub fn from_bytes(raw: &[u8], oid: u32) -> Result<Self, SpaceSatComError> {
        let (n, h) = xmss_params(oid)?;
        let expected = 4 + n + 67 * n + h * n;
        if raw.len() != expected {
            return Err(SpaceSatComError::CryptoError(
                "Invalid XMSS signature length".into(),
            ));
        }
        let leaf_index = u32::from_be_bytes(raw[0..4].try_into().unwrap());
        let mut randomizer = [0u8; 32];
        randomizer.copy_from_slice(&raw[4..4 + n]);
        let mut wots_sig = Vec::with_capacity(67);
        for i in 0..67 {
            let mut blk = [0u8; 32];
            blk.copy_from_slice(&raw[4 + n + i * n..4 + n + (i + 1) * n]);
            wots_sig.push(blk);
        }
        let path_start = 4 + n + 67 * n;
        let mut auth_path = Vec::with_capacity(h);
        for i in 0..h {
            let mut blk = [0u8; 32];
            blk.copy_from_slice(&raw[path_start + i * n..path_start + (i + 1) * n]);
            auth_path.push(blk);
        }
        Ok(Self {
            oid,
            leaf_index,
            randomizer,
            wots_sig,
            auth_path,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct XmssStateFile {
    pk_hex: String,
    oid: u32,
    next_leaf: u32,
    tag: String,
}

/// NIST SP 800-208 / RFC 8391 stateful XMSS keypair (`XMSS-SHA2_10_256` default).
pub struct XmssKeypair {
    pub oid: u32,
    pub height: usize,
    pub capacity: u32,
    sk_seed: [u8; 32],
    sk_prf: [u8; 32],
    pub pub_seed: [u8; 32],
    layers: Vec<Vec<[u8; 32]>>,
    pub root: [u8; 32],
    next_leaf: u32,
    state_file: PathBuf,
    state_key: [u8; 32],
}

impl Drop for XmssKeypair {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
        self.state_key.zeroize();
    }
}

impl XmssKeypair {
    pub fn new_with_state_file(
        oid: u32,
        seed: &[u8],
        state_file: impl AsRef<Path>,
    ) -> Result<Self, SpaceSatComError> {
        if seed.len() < 16 {
            return Err(SpaceSatComError::CryptoError(
                "seed must be >= 16 bytes".into(),
            ));
        }
        let (_n, height) = xmss_params(oid)?;
        let cap = 1u32 << height;

        let sk_seed: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"XMSS-SK|");
            h.update(seed);
            h.finalize().into()
        };
        let sk_prf: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"XMSS-PRF|");
            h.update(seed);
            h.finalize().into()
        };
        let pub_seed: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"XMSS-PUB|");
            h.update(seed);
            h.finalize().into()
        };

        let mut leaves = Vec::with_capacity(cap as usize);
        for idx in 0..cap {
            let mut pks = Vec::with_capacity(67);
            for c in 0..67u32 {
                let mut msg = [0u8; 64];
                msg[..32].copy_from_slice(&pub_seed);
                msg[32..].copy_from_slice(&xmss_adrs(0, 0, 0, idx, c, 0, 0));
                let sk_c = xmss_hash_fn(4, &sk_seed, &msg);
                pks.push(xmss_wots_chain(&sk_c, 0, 15, &pub_seed, idx, c));
            }
            leaves.push(xmss_ltree(&pks, &pub_seed, idx));
        }

        let mut layers = vec![leaves];
        for lvl in 0..height {
            let cur = layers.last().unwrap();
            let mut nxt = Vec::with_capacity(cur.len() / 2);
            for (k, pair) in cur.chunks_exact(2).enumerate() {
                nxt.push(xmss_rand_hash(
                    &pair[0], &pair[1], &pub_seed, 2, 0, lvl as u32, k as u32,
                ));
            }
            layers.push(nxt);
        }
        let root = layers.last().unwrap()[0];
        let mut pk_bytes = [0u8; 68];
        pk_bytes[0..4].copy_from_slice(&oid.to_be_bytes());
        pk_bytes[4..36].copy_from_slice(&root);
        pk_bytes[36..68].copy_from_slice(&pub_seed);

        let mut sk_h = Sha256::new();
        sk_h.update(b"ABIR_XMSS_STATE|");
        sk_h.update(seed);
        sk_h.update(pk_bytes);
        let state_key: [u8; 32] = sk_h.finalize().into();

        let mut kp = Self {
            oid,
            height,
            capacity: cap,
            sk_seed,
            sk_prf,
            pub_seed,
            layers,
            root,
            next_leaf: 0,
            state_file: state_file.as_ref().to_path_buf(),
            state_key,
        };
        kp.load_or_init_state()?;
        Ok(kp)
    }

    pub fn public_key_bytes(&self) -> [u8; 68] {
        let mut pk = [0u8; 68];
        pk[0..4].copy_from_slice(&self.oid.to_be_bytes());
        pk[4..36].copy_from_slice(&self.root);
        pk[36..68].copy_from_slice(&self.pub_seed);
        pk
    }

    fn state_tag(&self, next_leaf: u32) -> Result<String, SpaceSatComError> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.state_key)
            .map_err(|_| SpaceSatComError::CryptoError("HMAC failure".into()))?;
        let msg = format!(
            "{}:{}:{}",
            hex::encode(self.public_key_bytes()),
            self.oid,
            next_leaf
        );
        mac.update(msg.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    fn persist_state(&self) -> Result<(), SpaceSatComError> {
        let state = XmssStateFile {
            pk_hex: hex::encode(self.public_key_bytes()),
            oid: self.oid,
            next_leaf: self.next_leaf,
            tag: self.state_tag(self.next_leaf)?,
        };
        let payload = serde_json::to_vec(&state)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        write_atomic_json_state(&self.state_file, &payload)
    }

    fn load_or_init_state(&mut self) -> Result<(), SpaceSatComError> {
        if !self.state_file.exists() {
            return self.persist_state();
        }
        let raw = fs::read_to_string(&self.state_file)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        let parsed: XmssStateFile = serde_json::from_str(&raw)
            .map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        if parsed.pk_hex != hex::encode(self.public_key_bytes())
            || parsed.oid != self.oid
            || parsed.next_leaf > self.capacity
        {
            return Err(SpaceSatComError::StateTampered(
                "XMSS state tamper detected".into(),
            ));
        }
        let tag_bytes =
            hex::decode(&parsed.tag).map_err(|e| SpaceSatComError::StateTampered(e.to_string()))?;
        let msg = format!(
            "{}:{}:{}",
            hex::encode(self.public_key_bytes()),
            self.oid,
            parsed.next_leaf
        );
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.state_key)
            .map_err(|_| SpaceSatComError::CryptoError("HMAC failure".into()))?;
        mac.update(msg.as_bytes());
        mac.verify_slice(&tag_bytes)
            .map_err(|_| SpaceSatComError::StateTampered("XMSS state tamper detected".into()))?;
        self.next_leaf = parsed.next_leaf;
        Ok(())
    }

    pub fn sign(&mut self, message: &[u8]) -> Result<XmssSignature, SpaceSatComError> {
        if self.next_leaf >= self.capacity {
            return Err(SpaceSatComError::MerkleTreeExhausted);
        }
        let idx = self.next_leaf;
        self.next_leaf += 1;
        if let Err(err) = self.persist_state() {
            self.next_leaf = idx;
            return Err(err);
        }

        let mut idx_32 = [0u8; 32];
        idx_32[28..32].copy_from_slice(&idx.to_be_bytes());
        let r = xmss_hash_fn(3, &self.sk_prf, &idx_32);
        let mut hmsg_key = Vec::with_capacity(96);
        hmsg_key.extend_from_slice(&r);
        hmsg_key.extend_from_slice(&self.root);
        hmsg_key.extend_from_slice(&idx_32);
        let m_hash = xmss_hash_fn(2, &hmsg_key, message);
        let digits = xmss_wots_digits(&m_hash);

        let mut wots_sig = Vec::with_capacity(67);
        for (c, &step) in digits.iter().enumerate() {
            let mut msg = [0u8; 64];
            msg[..32].copy_from_slice(&self.pub_seed);
            msg[32..].copy_from_slice(&xmss_adrs(0, 0, 0, idx, c as u32, 0, 0));
            let sk_c = xmss_hash_fn(4, &self.sk_seed, &msg);
            wots_sig.push(xmss_wots_chain(
                &sk_c,
                0,
                step,
                &self.pub_seed,
                idx,
                c as u32,
            ));
        }

        let mut auth_path = Vec::with_capacity(self.height);
        for (lvl, layer) in self.layers.iter().enumerate().take(self.height) {
            let sib_idx = ((idx >> lvl) ^ 1) as usize;
            auth_path.push(layer[sib_idx]);
        }
        Ok(XmssSignature {
            oid: self.oid,
            leaf_index: idx,
            randomizer: r,
            wots_sig,
            auth_path,
        })
    }

    pub fn verify_bytes(message: &[u8], sig_bytes: &[u8], public_key_bytes: &[u8]) -> bool {
        if public_key_bytes.len() != 68 {
            return false;
        }
        let oid = u32::from_be_bytes(public_key_bytes[0..4].try_into().unwrap());
        let Ok((_n, h)) = xmss_params(oid) else {
            return false;
        };
        let Ok(sig) = XmssSignature::from_bytes(sig_bytes, oid) else {
            return false;
        };
        if sig.leaf_index >= (1u32 << h) || sig.auth_path.len() != h || sig.wots_sig.len() != 67 {
            return false;
        }
        let expected_root = &public_key_bytes[4..36];
        let mut pub_seed = [0u8; 32];
        pub_seed.copy_from_slice(&public_key_bytes[36..68]);

        let mut idx_32 = [0u8; 32];
        idx_32[28..32].copy_from_slice(&sig.leaf_index.to_be_bytes());
        let mut hmsg_key = Vec::with_capacity(96);
        hmsg_key.extend_from_slice(&sig.randomizer);
        hmsg_key.extend_from_slice(expected_root);
        hmsg_key.extend_from_slice(&idx_32);
        let m_hash = xmss_hash_fn(2, &hmsg_key, message);
        let digits = xmss_wots_digits(&m_hash);

        let mut wots_pks = Vec::with_capacity(67);
        for (c, &step) in digits.iter().enumerate() {
            wots_pks.push(xmss_wots_chain(
                &sig.wots_sig[c],
                step,
                15 - step,
                &pub_seed,
                sig.leaf_index,
                c as u32,
            ));
        }

        let mut node = xmss_ltree(&wots_pks, &pub_seed, sig.leaf_index);
        for (lvl, sib) in sig.auth_path.iter().enumerate() {
            let tree_idx = sig.leaf_index >> (lvl + 1);
            if ((sig.leaf_index >> lvl) & 1) == 0 {
                node = xmss_rand_hash(&node, sib, &pub_seed, 2, 0, lvl as u32, tree_idx);
            } else {
                node = xmss_rand_hash(sib, &node, &pub_seed, 2, 0, lvl as u32, tree_idx);
            }
        }
        node.iter()
            .zip(expected_root.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}
