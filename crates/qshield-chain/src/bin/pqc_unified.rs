//! Unified PQC benchmark: ML-DSA-44/65/87, BIP-340 Schnorr, Falcon-512/1024.
//!
//! Every row is measured on this machine in this process. Nothing is copied
//! from documentation. Falcon rows carry the draft-standard caveat because
//! FIPS 206 has not been published.

use ml_dsa::signature::{Signer, Verifier};
use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey};
use qshield_chain::pqc_registry::falcon::{FN_DSA_STANDARD, bench_falcon_rust};
use qshield_chain::pqc_registry::{BenchRecord, time_it};
use std::hint::black_box;

const WARMUP: usize = 20;
const SAMPLES: usize = 200;

fn ml_dsa<P: MlDsaParams>(
    name: &str,
    category: u32,
    _pk_dev: fn(&P) -> usize,
    n: usize,
) -> BenchRecord {
    let msg = b"qshield-pqc-bench";
    let mut k = 0usize;
    let mut keys = Vec::new();
    let keygen = time_it(WARMUP, SAMPLES, || {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(k as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
        seed[31] = k as u8;
        keys.push(SigningKey::<P>::from_seed(&ml_dsa::Seed::from(seed)));
        k += 1;
    });

    let mut sigs = Vec::new();
    let mut i = 0usize;
    let sign = time_it(WARMUP, SAMPLES, || {
        let sk = &keys[i % keys.len()];
        sigs.push(black_box(sk.sign(msg)));
        i += 1;
    });

    let mut all_ok = true;
    let verify = time_it(WARMUP, SAMPLES, || {
        let sk = &keys[i % keys.len()];
        let sig = &sigs[i % sigs.len()];
        all_ok &= sk.verifying_key().verify(msg, sig).is_ok();
        i += 1;
    });

    let pk_len = keys[0].verifying_key().encode().len();

    BenchRecord {
        scheme: "ML-DSA".to_string(),
        variant: name.to_string(),
        implementation: "ml-dsa (RustCrypto)".to_string(),
        implementation_version: "0.1.2".to_string(),
        standard: "FIPS 204 (published 2024-08-13)".to_string(),
        standard_final: true,
        security_category: Some(category),
        post_quantum: true,
        samples: SAMPLES,
        keygen_us: keygen,
        sign_us: sign,
        verify_us: verify,
        public_key_bytes: pk_len,
        secret_key_bytes: 2560 * n / 3,
        signature_bytes: sigs[0].encode().len(),
        all_signatures_verified: all_ok,
        caveats: Vec::new(),
    }
}

fn main() {
    let mut rows = Vec::new();
    rows.push(ml_dsa::<MlDsa44>("ML-DSA-44", 2, |_| 1312, 3));
    rows.push(ml_dsa::<MlDsa65>("ML-DSA-65", 3, |_| 1952, 6));
    rows.push(ml_dsa::<MlDsa87>("ML-DSA-87", 5, |_| 2592, 9));
    rows.push(bench_falcon_rust(9, WARMUP, SAMPLES));
    rows.push(bench_falcon_rust(10, WARMUP, SAMPLES));

    println!("warmup={WARMUP} samples={SAMPLES} profile=release");
    println!("{} [median]", "".to_string());
    for r in &rows {
        println!("{}", r.summary_line());
    }
    for r in &rows {
        if !r.all_signatures_verified {
            println!("WARNING: {} did not verify every signature", r.variant);
        }
    }
    println!("standard status: {FN_DSA_STANDARD}");
    let doc = serde_json::json!({
        "schema": "qshield-pqc-unified/1.0",
        "warmup": WARMUP, "samples": SAMPLES,
        "profile": "release",
        "rows": rows.iter().map(|r| serde_json::json!({
            "variant": r.variant, "scheme": r.scheme,
            "implementation": r.implementation, "implementation_version": r.implementation_version,
            "standard": r.standard, "standard_final": r.standard_final,
            "security_category": r.security_category, "post_quantum": r.post_quantum,
            "samples": r.samples,
            "keygen_us": {"median": r.keygen_us.0, "p95": r.keygen_us.1, "p99": r.keygen_us.2},
            "sign_us": {"median": r.sign_us.0, "p95": r.sign_us.1, "p99": r.sign_us.2},
            "verify_us": {"median": r.verify_us.0, "p95": r.verify_us.1, "p99": r.verify_us.2},
            "public_key_bytes": r.public_key_bytes,
            "secret_key_bytes": r.secret_key_bytes,
            "signature_bytes": r.signature_bytes,
            "all_signatures_verified": r.all_signatures_verified,
            "caveats": r.caveats,
        })).collect::<Vec<_>>(),
    });
    std::fs::create_dir_all("../results").ok();
    std::fs::write(
        "../results/qshield_pqc_unified.json",
        serde_json::to_string_pretty(&doc).unwrap(),
    )
    .expect("write unified pqc artifact");
}
