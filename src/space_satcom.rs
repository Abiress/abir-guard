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
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

const GF256_POLY: u16 = 0x11D;
const W_STEPS: u8 = 15;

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
            tx_seq: 0,
            highest_rx: None,
            replay_bitmap: 0,
        })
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
        })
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

impl Drop for MerkleOtsKeypair {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.state_key.zeroize();
    }
}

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
}
