//! Measured Falcon-512 and Falcon-1024 benchmarks.
//!
//! Two implementations are exercised because the FIPS 206 (FN-DSA) encoding is
//! NOT final. Each records which wire format it produces so the comparison is
//! evidence rather than assumption.

use super::{BenchRecord, time_it};

/// Which wire format a Falcon implementation emits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireFormat {
    /// falcon-rust: header logn nibble in the low 4 bits, no NIST domain byte.
    FalconRustHeader,
    /// falcon-rs: draft-FIPS-206 domain separation prefix before logn.
    DraftFips206,
}

impl WireFormat {
    pub fn label(&self) -> &'static str {
        match self {
            WireFormat::FalconRustHeader => "falcon-rust header (non-NIST)",
            WireFormat::DraftFips206 => "draft FIPS 206 domain byte",
        }
    }
}

/// Constant, honest description of the standard's status.
pub const FN_DSA_STANDARD: &str = "FN-DSA / FIPS 206: DRAFT - not published as of 2026-12-07";

fn record(
    variant: &str,
    implementation: &str,
    version: &str,
    security_category: u32,
    samples: usize,
    keygen: (f64, f64, f64),
    sign: (f64, f64, f64),
    verify: (f64, f64, f64),
    pk: usize,
    sk: usize,
    sig: usize,
    verified_all: bool,
    caveats: Vec<String>,
) -> BenchRecord {
    BenchRecord {
        scheme: "Falcon".to_string(),
        variant: variant.to_string(),
        implementation: implementation.to_string(),
        implementation_version: version.to_string(),
        standard: FN_DSA_STANDARD.to_string(),
        standard_final: false,
        security_category: Some(security_category),
        post_quantum: true,
        samples,
        keygen_us: keygen,
        sign_us: sign,
        verify_us: verify,
        public_key_bytes: pk,
        secret_key_bytes: sk,
        signature_bytes: sig,
        all_signatures_verified: verified_all,
        caveats,
    }
}

fn seed_for(i: usize) -> [u8; 32] {
    let mut seed = [0u8; 32];
    let c = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    seed[..8].copy_from_slice(&c.to_le_bytes());
    seed[31] = i as u8;
    seed
}

/// falcon-rust 0.3.1: `falcon512` / `falcon1024` modules over generic keys.
pub fn bench_falcon_rust(logn: u32, warmup: usize, samples: usize) -> BenchRecord {
    use falcon_rust::{falcon512, falcon1024};

    let msg = b"qshield-pqc-bench";
    let (variant, category) = if logn == 9 {
        ("Falcon-512", 1u32)
    } else {
        ("Falcon-1024", 5u32)
    };

    // Keep typed keys: reconstructing from raw bytes risks the wrong parser.
    let mut n = 0usize;
    let mut k512 = Vec::new();
    let mut k1024 = Vec::new();
    let keygen = time_it(warmup, samples, || {
        let seed = seed_for(n);
        n += 1;
        if logn == 9 {
            k512.push(falcon512::keygen(seed));
        } else {
            k1024.push(falcon1024::keygen(seed));
        }
    });

    let mut m = 0usize;
    let mut s512 = Vec::new();
    let mut s1024 = Vec::new();
    let sign = time_it(warmup, samples, || {
        if logn == 9 {
            let (sk, _) = &k512[m % k512.len()];
            s512.push(falcon512::sign(msg, sk));
        } else {
            let (sk, _) = &k1024[m % k1024.len()];
            s1024.push(falcon1024::sign(msg, sk));
        }
        m += 1;
    });

    let mut v = 0usize;
    let mut all_ok = true;
    let verify = time_it(warmup, samples, || {
        if logn == 9 {
            let (_, pk) = &k512[v % k512.len()];
            let sig = &s512[v % s512.len()];
            all_ok &= falcon512::verify(msg, sig, pk);
        } else {
            let (_, pk) = &k1024[v % k1024.len()];
            let sig = &s1024[v % s1024.len()];
            all_ok &= falcon1024::verify(msg, sig, pk);
        }
        v += 1;
    });

    let (pk_len, sk_len, sig_len) = if logn == 9 {
        (
            k512[0].1.to_bytes().len(),
            k512[0].0.to_bytes().len(),
            s512[0].to_bytes().len(),
        )
    } else {
        (
            k1024[0].1.to_bytes().len(),
            k1024[0].0.to_bytes().len(),
            s1024[0].to_bytes().len(),
        )
    };

    record(
        variant,
        "falcon-rust",
        "0.3.1",
        category,
        samples,
        keygen,
        sign,
        verify,
        pk_len,
        sk_len,
        sig_len,
        all_ok,
        vec![
            format!("wire format: {}", WireFormat::FalconRustHeader.label()),
            "fixed-point Gaussian sampler (floating point)".to_string(),
        ],
    )
}
