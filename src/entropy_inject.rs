use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::hint::black_box;
use std::time::Instant;

const ENTROPY_POOL_SIZE: usize = 256;
const MIN_ENTROPY_BITS: usize = 256;

pub struct EntropyCollector {
    buffer: VecDeque<u64>,
    sample_count: usize,
}

impl EntropyCollector {
    pub fn new() -> Self {
        Self {
            buffer: VecDeque::with_capacity(ENTROPY_POOL_SIZE),
            sample_count: 0,
        }
    }

    pub fn collect(&mut self) -> usize {
        let mut collected = 0;

        // CPU timing jitter (black_box prevents dead-code elimination in release builds)
        for _ in 0..10 {
            let start = Instant::now();
            let mut acc = 0u64;
            for x in 0..100u64 {
                acc = acc.wrapping_add(black_box(x));
            }
            black_box(acc);
            let end = Instant::now();
            let jitter = (end - start).as_nanos() as u64;
            self.buffer.push_back(jitter);
            collected += 1;
        }

        // Add process timing counter
        self.buffer.push_back(collected as u64);
        self.buffer.push_back(self.sample_count as u64);

        self.sample_count += collected;

        while self.buffer.len() > ENTROPY_POOL_SIZE {
            self.buffer.pop_front();
        }

        collected
    }

    pub fn is_ready(&self) -> bool {
        self.sample_count >= MIN_ENTROPY_BITS / 8
    }

    pub fn get_seed(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for &val in &self.buffer {
            hasher.update(val.to_le_bytes());
        }
        hasher.update((self.sample_count as u64).to_le_bytes());
        let mut os_rand = [0u8; 32];
        getrandom::fill(&mut os_rand).expect("Failed to read OS CSPRNG");
        hasher.update(os_rand);
        hasher.finalize().into()
    }
}

impl Default for EntropyCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entropy_collection() {
        let mut collector = EntropyCollector::new();

        for _ in 0..5 {
            collector.collect();
        }

        assert!(collector.sample_count > 0);

        let seed = collector.get_seed();
        assert!(!seed.iter().all(|&x| x == 0));
    }
}
