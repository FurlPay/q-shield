//! Cross-chain PQC benchmark registry.
//!
//! Falcon/FN-DSA is a general-purpose post-quantum signature scheme. QShield has
//! not verified it as native to Bitcoin, Ethereum, TRON, Solana, Algorand or
//! Polkadot, so it lives here, in the cross-chain benchmarking layer, and NOT
//! under any single chain's module.
//!
//! Two independent Rust implementations of the same scheme are registered so the
//! benchmark can measure whether their wire formats actually agree. Only
//! measurement decides that; QShield does not assume it.

use std::time::Instant;

/// Deterministic, platform-independent statistics over measured samples.
pub fn stats(samples: &mut Vec<f64>) -> (f64, f64, f64) {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = samples.len();
    assert!(n > 0, "statistics requested on an empty sample set");
    let at = |q: f64| samples[((n - 1) as f64 * q).round() as usize];
    (at(0.50), at(0.95), at(0.99))
}

/// A measured benchmark for one algorithm and one implementation.
#[derive(Clone, Debug)]
pub struct BenchRecord {
    pub scheme: String,
    pub variant: String,
    pub implementation: String,
    pub implementation_version: String,
    pub standard: String,
    pub standard_final: bool,
    pub security_category: Option<u32>,
    pub post_quantum: bool,
    pub samples: usize,
    pub keygen_us: (f64, f64, f64),
    pub sign_us: (f64, f64, f64),
    pub verify_us: (f64, f64, f64),
    pub public_key_bytes: usize,
    pub secret_key_bytes: usize,
    pub signature_bytes: usize,
    pub all_signatures_verified: bool,
    pub caveats: Vec<String>,
}

impl BenchRecord {
    pub fn summary_line(&self) -> String {
        format!(
            "{:<26} kg {:>10.1} us | sign {:>10.1} us | vrfy {:>9.1} us | pk {:>5} B | sig {:>5} B",
            self.variant,
            self.keygen_us.0,
            self.sign_us.0,
            self.verify_us.0,
            self.public_key_bytes,
            self.signature_bytes
        )
    }
}

/// Timing loop shared by every scheme so no scheme gets a different harness.
pub fn time_it<F: FnMut()>(warmup: usize, samples: usize, mut f: F) -> (f64, f64, f64) {
    for _ in 0..warmup {
        f();
    }
    let mut v = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t = Instant::now();
        f();
        v.push(t.elapsed().as_nanos() as f64 / 1000.0);
    }
    stats(&mut v)
}
pub mod falcon;
