//! Abir-Guard: SHAMIR Secret Sharing
//!
//! (t, n) threshold scheme over GF(251) — prime field.
//! Split a secret into n shares, require any t shares to reconstruct.
//!
//! Uses polynomial interpolation with Lagrange polynomials over GF(251).
//! Each input byte b in 0..=255 is encoded as a fixed two-digit base-251 pair
//! `(b / 251, b % 251)` so arbitrary binary keys (e.g. 32-byte AES keys) split
//! cleanly with constant `2 * secret.len()` share length and no value-based panic.

/// Prime for GF(251) — largest prime < 256
const PRIME: u16 = 251;

fn sample_gf251() -> u8 {
    let mut b = [0u8; 1];
    loop {
        getrandom::fill(&mut b).expect("Failed to get random bytes");
        if b[0] < PRIME as u8 {
            return b[0];
        }
    }
}

use zeroize::{Zeroize, ZeroizeOnDrop};

/// A single share: (x-coordinate, y-byte-array)
#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct Share {
    pub index: u8,
    pub data: Vec<u8>,
}

/// GF(251) modular inverse using Fermat's little theorem: a^(p-2) mod p
fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        panic!("Cannot invert zero in GF(251)");
    }
    let mut result: u16 = 1;
    let mut base: u16 = a as u16;
    let mut exp: u16 = PRIME - 2;

    while exp > 0 {
        if exp % 2 == 1 {
            result = (result * base) % PRIME;
        }
        base = (base * base) % PRIME;
        exp /= 2;
    }
    result as u8
}

/// Split an arbitrary byte slice into `num_shares` shares, requiring any `threshold` to reconstruct.
///
/// Each byte `b` is encoded as two base-251 elements `(b / 251, b % 251)` over `GF(251)`,
/// producing constant-length shares (`2 * secret.len()`) for any `0..=255` binary input.
///
/// # Panics
/// - If `secret` is empty, `threshold < 2`, `num_shares < threshold`, or `num_shares > 250`
pub fn split(secret: &[u8], threshold: usize, num_shares: usize) -> Vec<Share> {
    assert!(!secret.is_empty(), "Secret cannot be empty");
    assert!(threshold >= 2, "Threshold must be >= 2");
    assert!(num_shares >= threshold, "Shares must be >= threshold");
    assert!(num_shares <= 250, "Shares must be <= 250 in GF(251)");

    let encoded_len = secret.len() * 2;
    let mut shares: Vec<Share> = (0..num_shares)
        .map(|i| Share {
            index: (i + 1) as u8,
            data: vec![0u8; encoded_len],
        })
        .collect();

    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        let digits = [secret_byte / (PRIME as u8), secret_byte % (PRIME as u8)];

        for (sub_idx, &digit) in digits.iter().enumerate() {
            let elem_idx = byte_idx * 2 + sub_idx;

            // Sample all random coefficients c_1..c_{t-1} uniformly over GF(251)
            // (including 0) to preserve Shamir information-theoretic secrecy.
            let mut coeffs = vec![0u8; threshold];
            coeffs[0] = digit;
            for coeff in coeffs.iter_mut().take(threshold).skip(1) {
                *coeff = sample_gf251();
            }

            // Evaluate polynomial at each x = 1, 2, ..., n
            for share in shares.iter_mut() {
                let x = share.index as u16;
                let mut y: u16 = 0;
                let mut x_pow: u16 = 1;

                for &coeff in &coeffs {
                    let term = (coeff as u16 * x_pow) % PRIME;
                    y = (y + term) % PRIME;
                    x_pow = (x_pow * x) % PRIME;
                }

                share.data[elem_idx] = y as u8;
            }
            coeffs.zeroize();
        }
    }

    shares
}

/// Reconstruct the secret safely, validating threshold >= 2, GF(251) field bounds,
/// and decoded byte range `0..=255` without silent truncation.
pub fn try_reconstruct(shares: &[Share]) -> Result<Vec<u8>, String> {
    if shares.len() < 2 {
        return Err("Need at least two shares".to_string());
    }

    let encoded_len = shares[0].data.len();
    if encoded_len == 0 || encoded_len % 2 != 0 {
        return Err(format!(
            "Invalid share data length {} (must be positive even base-251 pair count)",
            encoded_len
        ));
    }
    let mut seen_indices = std::collections::HashSet::with_capacity(shares.len());
    for share in shares {
        if share.index < 1 || (share.index as u16) >= PRIME {
            return Err(format!(
                "Invalid share index {} (must be in 1..250)",
                share.index
            ));
        }
        if !seen_indices.insert(share.index) {
            return Err(format!("Duplicate share index {}", share.index));
        }
        if share.data.len() != encoded_len {
            return Err(format!(
                "Mismatched share lengths ({} vs {})",
                share.data.len(),
                encoded_len
            ));
        }
        if let Some(&bad) = share.data.iter().find(|&&b| (b as u16) >= PRIME) {
            return Err(format!("Invalid GF(251) element {} in share", bad));
        }
    }
    let t = shares.len();
    let mut elements = vec![0u8; encoded_len];

    for (elem_idx, elem_out) in elements.iter_mut().enumerate().take(encoded_len) {
        let mut result: u16 = 0;

        for (i, share_i) in shares.iter().enumerate().take(t) {
            let xi = share_i.index as u16;
            let yi = share_i.data[elem_idx] as u16;

            let mut numerator: u16 = 1;
            let mut denominator: u16 = 1;

            for (j, share_j) in shares.iter().enumerate().take(t) {
                if i == j {
                    continue;
                }
                let xj = share_j.index as u16;
                numerator = (numerator * ((PRIME - xj) % PRIME)) % PRIME;
                denominator = (denominator * ((xi + PRIME - xj) % PRIME)) % PRIME;
            }

            let lagrange_coef = (numerator * gf_inv(denominator as u8) as u16) % PRIME;
            let term = (lagrange_coef * yi) % PRIME;
            result = (result + term) % PRIME;
        }

        *elem_out = result as u8;
    }

    let mut out = Vec::with_capacity(encoded_len / 2);
    for pair in elements.chunks_exact(2) {
        let val = (pair[0] as u16) * PRIME + (pair[1] as u16);
        if val > 255 {
            elements.zeroize();
            return Err("Corrupted share pair decodes outside byte range 0..=255".to_string());
        }
        out.push(val as u8);
    }
    elements.zeroize();
    Ok(out)
}

/// Reconstruct the secret from at least `threshold` shares using Lagrange interpolation.
///
/// # Panics
/// - If validation in [`try_reconstruct`] fails.
pub fn reconstruct(shares: &[Share]) -> Vec<u8> {
    try_reconstruct(shares).unwrap_or_else(|e| panic!("{e}"))
}

/// Encode shares to base64 strings for storage/transmission.
/// Format: "index:base64data"
pub fn encode_shares(shares: &[Share]) -> Vec<String> {
    shares
        .iter()
        .map(|s| {
            let encoded =
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &s.data);
            format!("{}:{}", s.index, encoded)
        })
        .collect()
}

/// Decode shares from base64 strings.
pub fn decode_shares(encoded: &[&str]) -> Result<Vec<Share>, String> {
    encoded
        .iter()
        .map(|s| {
            let parts: Vec<&str> = s.splitn(2, ':').collect();
            if parts.len() != 2 {
                return Err(format!("Invalid share format: {}", s));
            }
            let index: u8 = parts[0]
                .parse()
                .map_err(|e| format!("Invalid index: {}", e))?;
            if index < 1 || (index as u16) >= PRIME {
                return Err(format!("Share index {} out of range 1..250", index));
            }
            let data = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, parts[1])
                .map_err(|e| format!("Invalid base64: {}", e))?;
            if data.len() % 2 != 0 || data.iter().any(|&b| (b as u16) >= PRIME) {
                return Err("Corrupted or out-of-field share payload".to_string());
            }
            Ok(Share { index, data })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_split_and_reconstruct() {
        // ASCII secret (all bytes < 128, safely within GF(251))
        let secret = b"top-secret-api-key";
        let shares = split(secret, 3, 5);

        assert_eq!(shares.len(), 5);

        // Reconstruct with exactly 3 shares (threshold)
        let subset = vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];
        let recovered = reconstruct(&subset);

        assert_eq!(recovered, secret.to_vec());
    }

    #[test]
    fn test_reconstruct_with_different_shares() {
        let secret = b"another-secret";
        let shares = split(secret, 2, 4);

        // Use different 2-share combinations
        let recovered1 = reconstruct(&[shares[0].clone(), shares[1].clone()]);
        let recovered2 = reconstruct(&[shares[2].clone(), shares[3].clone()]);
        let recovered3 = reconstruct(&[shares[1].clone(), shares[3].clone()]);

        assert_eq!(recovered1, secret.to_vec());
        assert_eq!(recovered2, secret.to_vec());
        assert_eq!(recovered3, secret.to_vec());
    }

    #[test]
    fn test_insufficient_shares_fail() {
        let secret = b"secret";
        let shares = split(secret, 3, 5);

        // Only 2 shares (below threshold of 3) — either errs on out-of-range pair or mismatches
        if let Ok(recovered) = try_reconstruct(&[shares[0].clone(), shares[1].clone()]) {
            assert_ne!(recovered, secret.to_vec());
        }
    }

    #[test]
    fn test_encode_decode() {
        let secret = b"test-secret";
        let shares = split(secret, 2, 3);
        let encoded = encode_shares(&shares);

        assert_eq!(encoded.len(), 3);

        let refs: Vec<&str> = encoded.iter().map(|s| s.as_str()).collect();
        let decoded = decode_shares(&refs).unwrap();

        let recovered = reconstruct(&decoded);
        assert_eq!(recovered, secret.to_vec());
    }

    #[test]
    fn test_all_shares_reconstruct() {
        let secret = b"full-reconstruction";
        let shares = split(secret, 4, 4);
        let recovered = reconstruct(&shares);
        assert_eq!(recovered, secret.to_vec());
    }

    #[test]
    fn test_threshold_2_of_3() {
        let secret = b"abir-guard-test";
        let shares = split(secret, 2, 3);

        // Any 2 of 3 should work
        for i in 0..3 {
            for j in (i + 1)..3 {
                let recovered = reconstruct(&[shares[i].clone(), shares[j].clone()]);
                assert_eq!(
                    recovered,
                    secret.to_vec(),
                    "Failed with shares {} and {}",
                    i,
                    j
                );
            }
        }
    }

    #[test]
    #[should_panic(expected = "Duplicate share index")]
    fn test_duplicate_share_index_rejected() {
        let shares = split(b"secret", 2, 3);
        let _ = reconstruct(&[shares[0].clone(), shares[0].clone()]);
    }

    #[test]
    fn test_arbitrary_binary_keys_including_high_bytes_over_250() {
        // Explicit high bytes (251..=255) and full 0xFF 32-byte key
        let edge_secret = [0u8, 250u8, 251u8, 252u8, 253u8, 254u8, 255u8];
        let edge_shares = split(&edge_secret, 3, 5);
        assert_eq!(edge_shares[0].data.len(), edge_secret.len() * 2);
        assert_eq!(reconstruct(&edge_shares[1..4]), edge_secret.to_vec());

        // 2,000 random 32-byte keys (covers bytes >= 251 across full binary distribution)
        for iter in 0..2000u32 {
            let mut key = [0u8; 32];
            getrandom::fill(&mut key).expect("RNG should succeed");
            key[0] = ((iter % 5) + 251) as u8;
            let shares = split(&key, 3, 5);
            let recovered = reconstruct(&[shares[0].clone(), shares[2].clone(), shares[4].clone()]);
            assert_eq!(recovered, key.to_vec());
        }
    }

    #[test]
    fn test_try_reconstruct_rejects_single_share_and_out_of_range_bytes() {
        let shares = split(b"abc", 2, 3);
        assert!(try_reconstruct(&shares[..1]).is_err());

        let mut bad_elem = shares.clone();
        bad_elem[0].data[0] = 251;
        assert!(try_reconstruct(&bad_elem[..2]).is_err());

        let corrupted = vec![
            Share {
                index: 1,
                data: vec![250, 0],
            },
            Share {
                index: 2,
                data: vec![250, 0],
            },
        ];
        assert!(try_reconstruct(&corrupted).is_err());
    }

    #[test]
    #[should_panic(expected = "Secret cannot be empty")]
    fn test_split_empty_secret_rejected() {
        let _ = split(&[], 2, 3);
    }

    #[test]
    fn test_t2_uniform_zero_slope_coefficient_allowed() {
        // With threshold=2 over GF(251), uniform c_1 in 0..251 MUST allow c_1 == 0 (~1/251 per digit)
        // so share y_0 can match the high base-251 digit without deterministic elimination leaks.
        let secret = [252u8; 32]; // high digits are all 1, low digits are all 1
        let mut saw_equal_digit = false;
        for _ in 0..64 {
            let shares = split(&secret, 2, 3);
            if shares[0].data.contains(&1) {
                saw_equal_digit = true;
                break;
            }
        }
        assert!(
            saw_equal_digit,
            "c_1=0 must be reachable in GF(251) uniform sampling"
        );
    }
}
