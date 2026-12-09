//! Abir-Guard: SHAMIR Secret Sharing
//!
//! (t, n) threshold scheme over GF(251) — prime field.
//! Split a secret into n shares, require any t shares to reconstruct.
//!
//! Uses polynomial interpolation with Lagrange polynomials.
//! Each byte is mapped to GF(251) element (bytes >250 split into two shares).

/// Prime for GF(251) — largest prime < 256
const PRIME: u16 = 251;

fn sample_gf251_nonzero() -> u8 {
    let mut b = [0u8; 1];
    loop {
        getrandom::fill(&mut b).expect("Failed to get random bytes");
        // Rejection sampling over 1..=250 eliminates modulo bias
        if b[0] >= 1 && b[0] < PRIME as u8 {
            return b[0];
        }
    }
}

fn sample_gf251() -> u8 {
    let mut b = [0u8; 1];
    loop {
        getrandom::fill(&mut b).expect("Failed to get random bytes");
        if b[0] < PRIME as u8 {
            return b[0];
        }
    }
}

/// A single share: (x-coordinate, y-byte-array)
#[derive(Debug, Clone)]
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

/// Split a secret into n shares, requiring any t to reconstruct.
///
/// # Panics
/// - If threshold < 2 or shares < threshold
/// - If shares > 250 (x-coordinate limit in GF(251))
/// - If any secret byte exceeds 250 (GF(251) field limit)
pub fn split(secret: &[u8], threshold: usize, num_shares: usize) -> Vec<Share> {
    assert!(threshold >= 2, "Threshold must be >= 2");
    assert!(num_shares >= threshold, "Shares must be >= threshold");
    assert!(num_shares <= 250, "Shares must be <= 250 in GF(251)");
    assert!(
        secret.iter().all(|&b| b < PRIME as u8),
        "Secret bytes must all be < 251 (GF(251) field limit). \
         For arbitrary binary data, split into ASCII-safe chunks first."
    );

    // Create share structures
    let mut shares: Vec<Share> = (0..num_shares)
        .map(|i| Share {
            index: (i + 1) as u8,
            data: vec![0u8; secret.len()],
        })
        .collect();

    // For each byte of the secret
    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        // All bytes guaranteed < 251 by assertion above
        let b1 = secret_byte;

        // Generate random polynomial coefficients: p(x) = c0 + c1*x + ... + c(t-1)*x^(t-1)
        let mut coeffs = vec![0u8; threshold];
        coeffs[0] = b1;

        // Generate uniform random polynomial coefficients in GF(251).
        // Highest-degree term is sampled non-zero so degree == threshold - 1.
        let mut coeffs = vec![0u8; threshold];
        coeffs[0] = b1;
        for coeff in coeffs.iter_mut().take(threshold - 1).skip(1) {
            *coeff = sample_gf251();
        }
        coeffs[threshold - 1] = sample_gf251_nonzero();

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

            share.data[byte_idx] = y as u8;
        }
    }

    shares
}

/// Reconstruct the secret from at least t shares using Lagrange interpolation.
///
/// # Panics
/// - If `shares` is empty, contains duplicate or out-of-range (`0` or `>= 251`) indices,
///   or has mismatched share lengths.
pub fn reconstruct(shares: &[Share]) -> Vec<u8> {
    assert!(!shares.is_empty(), "Need at least one share");

    let secret_len = shares[0].data.len();
    let mut seen_indices = std::collections::HashSet::with_capacity(shares.len());
    for share in shares {
        assert!(
            share.index >= 1 && (share.index as u16) < PRIME,
            "Invalid share index {} (must be in 1..250)",
            share.index
        );
        assert!(
            seen_indices.insert(share.index),
            "Duplicate share index {}",
            share.index
        );
        assert_eq!(
            share.data.len(),
            secret_len,
            "Mismatched share lengths ({} vs {})",
            share.data.len(),
            secret_len
        );
    }
    let t = shares.len();
    let mut secret = vec![0u8; secret_len];

    for (byte_idx, secret_byte) in secret.iter_mut().enumerate().take(secret_len) {
        // Lagrange interpolation at x=0
        let mut result: u16 = 0;

        for (i, share_i) in shares.iter().enumerate().take(t) {
            let xi = share_i.index as u16;
            let yi = share_i.data[byte_idx] as u16;

            // Compute Lagrange basis polynomial L_i(0)
            let mut numerator: u16 = 1;
            let mut denominator: u16 = 1;

            for (j, share_j) in shares.iter().enumerate().take(t) {
                if i == j {
                    continue;
                }
                let xj = share_j.index as u16;

                // L_i(0) = product of (0 - xj) / (xi - xj)
                // In GF(p): (0 - xj) mod p = (p - xj) mod p
                numerator = (numerator * ((PRIME - xj) % PRIME)) % PRIME;
                denominator = (denominator * ((xi + PRIME - xj) % PRIME)) % PRIME;
            }

            let lagrange_coef = (numerator * gf_inv(denominator as u8) as u16) % PRIME;
            let term = (lagrange_coef * yi) % PRIME;
            result = (result + term) % PRIME;
        }

        *secret_byte = result as u8;
    }

    secret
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
            let data = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, parts[1])
                .map_err(|e| format!("Invalid base64: {}", e))?;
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

        // Only 2 shares (below threshold of 3) — should NOT match
        let recovered = reconstruct(&[shares[0].clone(), shares[1].clone()]);
        assert_ne!(recovered, secret.to_vec());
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
}
