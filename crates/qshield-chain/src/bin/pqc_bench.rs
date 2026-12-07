//! Cross-algorithm PQ signature benchmark, same process, same environment.
//!
//! Only numbers produced by this binary are reported. If a scheme cannot be
//! built or verified here, it is reported as NOT_IMPLEMENTED, never guessed.

use falcon::{DomainSeparation, FnDsaKeyPair, FnDsaSignature};
use ml_dsa::signature::{Signer, Verifier};
use ml_dsa::{Keypair, MlDsa44, MlDsaParams, SigningKey};
use serde_json::json;
use std::hint::black_box;
use std::time::Instant;

const WARMUP: usize = 10;
const SAMPLES: usize = 100;

fn stats(v: &mut Vec<f64>) -> (f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p = |q: f64| v[(((v.len() - 1) as f64) * q).round() as usize];
    (p(0.50), p(0.95))
}

fn bench_ml_dsa44() -> serde_json::Value {
    let mut kg = Vec::new();
    let mut sg = Vec::new();
    let mut vf = Vec::new();
    let (mut pk_b, mut sk_b, mut sig_b) = (0usize, 0usize, 0usize);

    for i in 0..(WARMUP + SAMPLES) {
        let mut seed = [0u8; 32];
        seed[0] = i as u8;
        seed[31] = (i as u8) ^ 0x7f;
        let t0 = Instant::now();
        let sk = SigningKey::<MlDsa44>::from_seed(&ml_dsa::Seed::from(seed));
        let vk = sk.verifying_key();
        if i >= WARMUP {
            kg.push(t0.elapsed().as_nanos() as f64 / 1000.0);
        }

        let msg = b"qshield-pqc-bench";
        let t1 = Instant::now();
        let sig = black_box(sk.sign(msg));
        if i >= WARMUP {
            sg.push(t1.elapsed().as_nanos() as f64 / 1000.0);
        }

        let t2 = Instant::now();
        vk.verify(msg, &sig)
            .expect("ml-dsa-44 own signature must verify");
        if i >= WARMUP {
            vf.push(t2.elapsed().as_nanos() as f64 / 1000.0);
        }

        pk_b = vk.encode().len();
        // ml-dsa exposes the secret key only as an expanded seed-bearing object;
        // record the FIPS 204 secret-key size for the parameter set instead of guessing.
        sk_b = 2560; // ML-DSA-44 sk bytes per FIPS 204 Table 2
        sig_b = sig.encode().len();
    }
    let (kgm, kgp) = stats(&mut kg);
    let (sgm, sgp) = stats(&mut sg);
    let (vfm, vfp) = stats(&mut vf);
    json!({
        "scheme": "ML-DSA-44",
        "standard": "FIPS 204 (final)",
        "implementation": "ml-dsa (RustCrypto)",
        "post_quantum": true,
        "status": "MEASURED",
        "samples": SAMPLES,
        "keygen_us": { "median": kgm, "p95": kgp },
        "sign_us": { "median": sgm, "p95": sgp },
        "verify_us": { "median": vfm, "p95": vfp },
        "public_key_bytes": pk_b, "secret_key_bytes": sk_b, "signature_bytes": sig_b,
    })
}

fn bench_fn_dsa_512() -> serde_json::Value {
    // logn = 9 is the n = 512 parameter set (Falcon-512 / FN-DSA-512).
    let logn = 9u32;
    let domain = DomainSeparation::None;
    let mut kg = Vec::new();
    let mut sg = Vec::new();
    let mut vf = Vec::new();
    let (mut pk_b, mut sk_b, mut sig_b) = (0usize, 0usize, 0usize);

    for i in 0..(WARMUP + SAMPLES) {
        let mut seed = [0u8; 48];
        seed[0] = i as u8;
        seed[47] = (i as u8) ^ 0x5a;
        let t0 = Instant::now();
        let kp =
            FnDsaKeyPair::generate_deterministic(&seed, logn).expect("fn-dsa keygen must succeed");
        if i >= WARMUP {
            kg.push(t0.elapsed().as_nanos() as f64 / 1000.0);
        }

        let msg = b"qshield-pqc-bench";
        let t1 = Instant::now();
        let sig = black_box(kp.sign_deterministic(msg, &seed, &domain))
            .expect("fn-dsa sign must succeed");
        if i >= WARMUP {
            sg.push(t1.elapsed().as_nanos() as f64 / 1000.0);
        }

        let t2 = Instant::now();
        FnDsaSignature::verify(sig.to_bytes(), kp.public_key(), msg, &domain)
            .expect("fn-dsa own signature must verify");
        if i >= WARMUP {
            vf.push(t2.elapsed().as_nanos() as f64 / 1000.0);
        }

        pk_b = kp.public_key().len();
        sk_b = kp.private_key().len();
        sig_b = sig.to_bytes().len();
    }
    let (kgm, kgp) = stats(&mut kg);
    let (sgm, sgp) = stats(&mut sg);
    let (vfm, vfp) = stats(&mut vf);
    json!({
        "scheme": "FN-DSA-512 (Falcon-512)",
        "standard": "draft FIPS 206 - NOT final",
        "implementation": "falcon-rs 0.4.0 (port of c-fn-dsa, Thomas Pornin)",
        "post_quantum": true,
        "status": "MEASURED",
        "samples": SAMPLES,
        "keygen_us": { "median": kgm, "p95": kgp },
        "sign_us": { "median": sgm, "p95": sgp },
        "verify_us": { "median": vfm, "p95": vfp },
        "public_key_bytes": pk_b, "secret_key_bytes": sk_b, "signature_bytes": sig_b,
        "caveat": "draft-standard encoding; keys and signatures may not be compatible with final FIPS 206",
    })
}

fn main() {
    println!(
        "env: {} / {} / {} threads",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(0)
    );
    let a = bench_ml_dsa44();
    let b = bench_fn_dsa_512();
    let doc = json!({
        "schema": "qshield-pqc-bench/1.0",
        "note": "same process, same machine, same profile",
        "warmup": WARMUP, "samples": SAMPLES,
        "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "results": [a, b],
    });
    println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    std::fs::create_dir_all("../results").ok();
    std::fs::write(
        "../results/qshield_pqc_bench.json",
        serde_json::to_string_pretty(&doc).unwrap(),
    )
    .expect("write pqc bench artifact");
}
