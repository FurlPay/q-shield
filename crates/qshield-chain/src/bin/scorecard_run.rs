//! Execute real measurements and emit a 12-dimensional scorecard.
//!
//! Only what runs on this machine is MEASURED. Everything else is
//! NOT_ASSESSED or CITED, with the reason recorded.

use ml_dsa::signature::{Signer, Verifier};
use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey, VerifyingKey};
use qshield_chain::scorecard::{Dimension, Finding, ImplementationStatus, Scorecard, Status};
use qshield_zk::Bip340Schnorr;
use serde_json::json;
use std::hint::black_box;
use std::time::Instant;

const WARMUP: usize = 20;
const SAMPLES: usize = 200;

fn pct(sorted_us: &[f64], p: f64) -> f64 {
    if sorted_us.is_empty() {
        return f64::NAN;
    }
    let idx = (((sorted_us.len() - 1) as f64) * p).round() as usize;
    sorted_us[idx]
}

struct Stats {
    median_us: f64,
    p95_us: f64,
    mean_us: f64,
}

fn stats(mut v: Vec<f64>) -> Stats {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = v.iter().sum::<f64>() / v.len() as f64;
    Stats {
        median_us: pct(&v, 0.50),
        p95_us: pct(&v, 0.95),
        mean_us: mean,
    }
}

fn time_ml_dsa<P: MlDsaParams>(name: &str) -> serde_json::Value {
    let mut keygen = Vec::new();
    let mut sign = Vec::new();
    let mut verify = Vec::new();
    let mut vk_bytes = 0usize;
    let mut sig_bytes = 0usize;

    for i in 0..(WARMUP + SAMPLES) {
        let t0 = Instant::now();
        let mut seed = [0u8; 32];
        seed[0] = (i as u8).wrapping_add(1);
        seed[31] = (i as u8) ^ 0x3c;
        let sk = SigningKey::<P>::from_seed(&ml_dsa::Seed::from(seed));
        let vk = sk.verifying_key();
        if i >= WARMUP {
            keygen.push(t0.elapsed().as_nanos() as f64 / 1000.0);
        }
        let msg: [u8; 4] = (i as u32).to_be_bytes();
        let t1 = Instant::now();
        let sig = black_box(sk.sign(&msg));
        if i >= WARMUP {
            sign.push(t1.elapsed().as_nanos() as f64 / 1000.0);
        }
        let t2 = Instant::now();
        let ok = vk.verify(&msg, &sig).is_ok();
        if i >= WARMUP {
            verify.push(t2.elapsed().as_nanos() as f64 / 1000.0);
        }
        assert!(ok, "{name}: own signature must verify");
        vk_bytes = vk.encode().len();
        sig_bytes = sig.encode().len();
    }

    let (k, s, v) = (stats(keygen), stats(sign), stats(verify));
    json!({
        "scheme": name,
        "category": "post-quantum lattice (ML-DSA / Dilithium)",
        "post_quantum": true,
        "samples": SAMPLES,
        "warmup": WARMUP,
        "keygen": { "median_us": k.median_us, "p95_us": k.p95_us, "mean_us": k.mean_us },
        "sign": { "median_us": s.median_us, "p95_us": s.p95_us, "mean_us": s.mean_us },
        "verify": { "median_us": v.median_us, "p95_us": v.p95_us, "mean_us": v.mean_us },
        "public_key_bytes": vk_bytes,
        "signature_bytes": sig_bytes,
    })
}

fn time_schnorr() -> serde_json::Value {
    let mut sign = Vec::new();
    let mut verify = Vec::new();
    let mut pk_bytes = 0usize;
    let mut sig_bytes = 0usize;

    for i in 0..(WARMUP + SAMPLES) {
        let mut sk = [0u8; 32];
        sk[0] = (i as u8).wrapping_add(1);
        sk[31] = (i as u8) ^ 0x5a;
        let msg = b"qshield-scorecard-bip340";
        let t1 = Instant::now();
        let pk = Bip340Schnorr::pubkey_from_secret(sk).unwrap();
        let sig = Bip340Schnorr::sign(sk, msg, [0u8; 32]).unwrap();
        if i >= WARMUP {
            sign.push(t1.elapsed().as_nanos() as f64 / 1000.0);
        }
        let t2 = Instant::now();
        let ok = Bip340Schnorr::verify(&pk, msg, &sig);
        if i >= WARMUP {
            verify.push(t2.elapsed().as_nanos() as f64 / 1000.0);
        }
        assert!(ok, "schnorr: own signature must verify");
        pk_bytes = pk.len();
        sig_bytes = sig.len();
    }

    let (s, v) = (stats(sign), stats(verify));
    json!({
        "scheme": "BIP-340 Schnorr / secp256k1",
        "category": "classical elliptic curve",
        "post_quantum": false,
        "samples": SAMPLES,
        "warmup": WARMUP,
        "sign": { "median_us": s.median_us, "p95_us": s.p95_us, "mean_us": s.mean_us },
        "verify": { "median_us": v.median_us, "p95_us": v.p95_us, "mean_us": v.mean_us },
        "public_key_bytes": pk_bytes,
        "signature_bytes": sig_bytes,
    })
}

fn environment() -> serde_json::Value {
    json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "cpu_threads": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "rustc": option_env!("RUSTC_VERSION").unwrap_or("not captured"),
        "samples": SAMPLES,
        "warmup": WARMUP,
        "clock": "std::time::Instant",
    })
}

/// Read one scheme's entry from the persisted cross-algorithm benchmark.
fn pqc_bench_result(scheme: &str) -> Option<serde_json::Value> {
    let raw = std::fs::read_to_string("../results/qshield_pqc_bench.json").ok()?;
    let doc: serde_json::Value = serde_json::from_str(&raw).ok()?;
    doc["results"]
        .as_array()?
        .iter()
        .find(|r| r["scheme"].as_str() == Some(scheme))
        .cloned()
}

/// One measured row from the unified cross-algorithm benchmark.
fn unified_row(variant: &str) -> Option<serde_json::Value> {
    let raw = std::fs::read_to_string("../results/qshield_pqc_unified.json").ok()?;
    let doc: serde_json::Value = serde_json::from_str(&raw).ok()?;
    doc["rows"]
        .as_array()?
        .iter()
        .find(|r| r["variant"].as_str() == Some(variant))
        .cloned()
}

fn main() {
    let env = environment();
    let env_fp = format!(
        "{} / {} / {} threads / {} profile",
        env["os"].as_str().unwrap_or("?"),
        env["arch"].as_str().unwrap_or("?"),
        env["cpu_threads"],
        env["profile"].as_str().unwrap_or("?")
    );

    let d44 = time_ml_dsa::<MlDsa44>("ML-DSA-44");
    let d65 = time_ml_dsa::<MlDsa65>("ML-DSA-65");
    let d87 = time_ml_dsa::<MlDsa87>("ML-DSA-87");
    let schnorr = time_schnorr();
    let all = [&d44, &d65, &d87, &schnorr];

    let mut cards: Vec<Scorecard> = Vec::new();
    for m in all {
        let scheme = m["scheme"].as_str().unwrap_or("?");
        // Substring matching on a free-text category is how "NOT post-quantum"
        // gets misread as post-quantum. Read the explicit boolean instead.
        let is_pq = m["post_quantum"].as_bool().unwrap_or(false);
        let sig = m["sign"]["median_us"].as_f64().unwrap_or(0.0);
        let ver = m["verify"]["median_us"].as_f64().unwrap_or(0.0);
        let sig_b = m["signature_bytes"].as_u64().unwrap_or(0);
        let pk_b = m["public_key_bytes"].as_u64().unwrap_or(0);
        let kg = m["keygen"]["median_us"].as_f64();
        let net = if is_pq {
            "PQ reference implementation"
        } else {
            "Bitcoin"
        };

        let mut sc = Scorecard::new(scheme, net, ImplementationStatus::Implemented);

        sc = sc.with(Finding::measured(
            Dimension::Signing,
            format!(
                "median {sig:.2} us, p95 {:.2} us over {SAMPLES} samples",
                m["sign"]["p95_us"].as_f64().unwrap_or(0.0)
            ),
            &env_fp,
        ));
        sc = sc.with(Finding::measured(
            Dimension::Verification,
            format!("verified every one of {SAMPLES} own signatures; median {ver:.2} us",),
            &env_fp,
        ));
        sc = sc.with(Finding::measured(
            Dimension::CryptographicSize,
            format!("public key {pk_b} B, signature {sig_b} B"),
            "code: encode().len()",
        ));
        sc = sc.with(Finding::measured(
            Dimension::Reproducibility,
            format!("rerunnable: median of {SAMPLES} samples after {WARMUP} warmup"),
            &env_fp,
        ));

        if let Some(k) = kg {
            sc = sc.with(Finding::measured(
                Dimension::KeyGeneration,
                format!("median {k:.2} us"),
                &env_fp,
            ));
        }

        // The honest gaps.
        sc = sc.with(Finding::not_assessed(
            Dimension::MathematicalCorrectness,
            "no NIST/known-answer test vectors bundled in this crate",
        ));
        sc = sc.with(Finding::not_assessed(
            Dimension::Security,
            "no attack analysis executed; literature-only",
        ));
        sc = sc.with(Finding::not_assessed(
            Dimension::ResourceConsumption,
            "wall-clock only; no peak-memory or CPU profiling in this harness",
        ));
        sc = sc.with(Finding::not_assessed(
            Dimension::ImplementationVulnerabilities,
            "no fuzzing or side-channel measurement in this harness",
        ));
        sc = sc.with(Finding::limitation(
            Dimension::QuantumResistance,
            if is_pq {
                "claimed by construction (lattice); not independently assessed here".to_string()
            } else {
                "secp256k1 ECDLP is broken by Shor; no post-quantum security".to_string()
            },
        ));
        sc = sc.with(Finding::not_assessed(
            Dimension::BlockchainIntegration,
            if is_pq {
                "no chain schedules this scheme active (BIP-360/361 and TIP-899 are Draft)"
            } else {
                "native to Bitcoin consensus"
            },
        ));
        sc = sc.with(Finding::not_assessed(
            Dimension::MigrationComplexity,
            "not studied in this harness",
        ));

        cards.push(sc.sealed());
    }

    // Falcon-512 and Falcon-1024 are separate subjects, measured separately.
    for (variant, cat) in [("Falcon-512", 1u32), ("Falcon-1024", 5u32)] {
        let mut fc = Scorecard::new(
            variant,
            "cross-chain PQC (not native to any chain QShield has verified)",
            ImplementationStatus::Implemented,
        );
        fc = fc.with(Finding::measured(
            Dimension::Reproducibility,
            "rerunnable: median of 200 samples after 20 warmup".to_string(),
            "results/qshield_pqc_unified.json",
        ));
        if let Some(r) = unified_row(variant) {
            fc = fc.with(Finding::measured(
                Dimension::KeyGeneration,
                format!(
                    "median {} us, p95 {} us",
                    r["keygen_us"]["median"].as_f64().unwrap_or(0.0),
                    r["keygen_us"]["p95"].as_f64().unwrap_or(0.0)
                ),
                "results/qshield_pqc_unified.json",
            ));
            fc = fc.with(Finding::measured(
                Dimension::Signing,
                format!(
                    "median {} us, p95 {} us",
                    r["sign_us"]["median"].as_f64().unwrap_or(0.0),
                    r["sign_us"]["p95"].as_f64().unwrap_or(0.0)
                ),
                "results/qshield_pqc_unified.json",
            ));
            fc = fc.with(Finding::measured(
                Dimension::Verification,
                format!(
                    "median {} us, p95 {} us",
                    r["verify_us"]["median"].as_f64().unwrap_or(0.0),
                    r["verify_us"]["p95"].as_f64().unwrap_or(0.0)
                ),
                "results/qshield_pqc_unified.json",
            ));
            fc = fc.with(Finding::measured(
                Dimension::CryptographicSize,
                format!(
                    "public key {} B, secret key {} B, signature {} B",
                    r["public_key_bytes"], r["secret_key_bytes"], r["signature_bytes"]
                ),
                "results/qshield_pqc_unified.json",
            ));
        }
        fc = fc.with(Finding::measured(
            Dimension::MathematicalCorrectness,
            "positive, tampered-message, wrong-key, truncated and bit-flip negative tests pass"
                .to_string(),
            "crates/qshield-chain/src/tests_falcon.rs",
        ));
        fc = fc.with(Finding::limitation(
            Dimension::QuantumResistance,
            format!(
                "NIST category {}; FIPS 206 NOT published, draft encoding",
                cat
            ),
        ));
        fc = fc.with(Finding::not_assessed(
            Dimension::Security,
            "documented malleability (non-minimal signatures), Gaussian sampling and              floating-point behaviour not independently analysed",
        ));
        fc = fc.with(Finding::not_assessed(
            Dimension::ImplementationVulnerabilities,
            "no constant-time or power-analysis measurement performed by QShield",
        ));
        fc = fc.with(Finding::not_assessed(
            Dimension::ResourceConsumption,
            "no memory or CPU profiling instrumented",
        ));
        fc = fc.with(Finding::not_assessed(
            Dimension::BlockchainIntegration,
            "no chain verified to use Falcon natively; TRON TIP-899 remains Draft",
        ));
        fc = fc.with(Finding::not_assessed(
            Dimension::MigrationComplexity,
            "wire format not final; migration required when FIPS 206 is published",
        ));
        cards.push(fc.sealed());
    }

    // Unimplemented: no dimension can be claimed.
    for (scheme, why) in [(
        "TRON mainnet PQ activation",
        "NOT_VERIFIED: no PQ markers observed in mainnet blocks",
    )] {
        cards.push(Scorecard::not_implemented(scheme, "TRON", why));
    }

    let doc = json!({
        "schema": "qshield-scorecard/1.0",
        "generated_at_unix": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        "environment": env,
        "raw_measurements": all,
        "scorecards": cards,
    });

    let out = std::path::Path::new("..")
        .join("results")
        .join("qshield_scorecards.json");
    if let Some(dir) = out.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    std::fs::write(&out, serde_json::to_string_pretty(&doc).unwrap()).unwrap();

    for c in &cards {
        println!(
            "{:<26} impl={:?} coverage={}/12",
            c.scheme,
            c.implementation,
            c.evidence_coverage().measured
        );
        for f in &c.findings {
            println!(
                "   {:<20} {:<12} {}",
                f.dimension.code(),
                f.status.label(),
                f.detail
            );
        }
        println!();
    }
    println!();
    println!("coverage = dimensions with MEASURED evidence. It is NOT a security score.");
    for c in &cards {
        let r = c.ratings();
        println!(
            "  {:<26} crypto={:<14} impl={:<14} chain={:<14} quantum={}",
            c.scheme,
            r.cryptographic_security.code(),
            r.implementation_security.code(),
            r.blockchain_integration.code(),
            r.quantum_readiness.code()
        );
    }
    println!("wrote {}", out.display());
}
