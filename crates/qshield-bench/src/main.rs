#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD Global Benchmarking Engine (Pure Rust, Release Profile)
//!
//! Enforces Section 5 statistical discipline:
//!   - Warmup + N >= 30 independent timing samples per primitive
//!   - Exact Min, Median, P95, Mean, StdDev, 95% Confidence Interval, and Throughput (ops/s)
//!   - Quantum Circuit resource breakdown (qubits, Toffolis, T-count, Clifford, depth, S*T volume)
//!   - Recursive ZK aggregation overhead per recursion level
//!   - Welch t-test constant-time leakage telemetry on signing routines

use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey, VerifyingKey};
use ml_kem::{Decapsulate, Encapsulate, Kem, MlKem512, MlKem768, MlKem1024};
use qshield_auth::{
    HybridVaultSigner, generate_kem768_relay_keys, open_from_private_relay, seal_for_private_relay,
};
use qshield_qa::{
    CircuitVariant, HardwarePlatform, estimate_ecdlp_resources, magic_factory_qubits,
    on_spend_interception_probability,
};
use qshield_zk::{
    Bip340Schnorr, build_cuccaro_adder, fold_attestations_recursive, prove_adder_attestation,
    verify_attestation, verify_recursive_batch,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StatSummary {
    division: String,
    benchmark: String,
    operation: String,
    samples: usize,
    pubkey_bytes: Option<usize>,
    sig_or_proof_bytes: Option<usize>,
    min_us: f64,
    median_us: f64,
    p95_us: f64,
    mean_us: f64,
    stddev_us: f64,
    ci95_low_us: f64,
    ci95_high_us: f64,
    throughput_ops_s: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CircuitProfileRecord {
    name: String,
    num_wires: u16,
    width_bits: u16,
    toffoli_gates: usize,
    t_count: usize,
    clifford_count: usize,
    circuit_depth: usize,
    space_time_volume: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeakageCheck {
    primitive: String,
    samples_per_class: usize,
    mean_fixed_us: f64,
    mean_random_us: f64,
    welch_t_stat: f64,
    within_4_5_sigma: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RustGlobalResults {
    metadata: Metadata,
    benchmarks: Vec<StatSummary>,
    circuit_profiles: Vec<CircuitProfileRecord>,
    side_channel_checks: Vec<LeakageCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Metadata {
    engine: String,
    os: String,
    arch: String,
    cpu_threads: usize,
    min_sample_policy: usize,
    compiler_profile: String,
}

fn compute_stats(
    division: &str,
    benchmark: &str,
    operation: &str,
    pubkey_bytes: Option<usize>,
    sig_or_proof_bytes: Option<usize>,
    raw: &[f64],
) -> StatSummary {
    assert!(
        raw.len() >= 30,
        "Section 5 requires N >= 30 independent samples"
    );
    let mut sorted = raw.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = sorted.len();
    let min_us = sorted[0];
    let median_us = if n % 2 == 0 {
        0.5 * (sorted[n / 2 - 1] + sorted[n / 2])
    } else {
        sorted[n / 2]
    };
    let p95_idx = ((n as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1);
    let p95_us = sorted[p95_idx];

    let mean_us = sorted.iter().sum::<f64>() / (n as f64);
    let var = sorted
        .iter()
        .map(|&x| (x - mean_us) * (x - mean_us))
        .sum::<f64>()
        / ((n - 1) as f64);
    let stddev_us = var.sqrt();
    let half_ci = 1.96 * stddev_us / (n as f64).sqrt();
    let throughput_ops_s = if mean_us > 0.0 {
        1_000_000.0 / mean_us
    } else {
        0.0
    };

    StatSummary {
        division: division.to_string(),
        benchmark: benchmark.to_string(),
        operation: operation.to_string(),
        samples: n,
        pubkey_bytes,
        sig_or_proof_bytes,
        min_us,
        median_us,
        p95_us,
        mean_us,
        stddev_us,
        ci95_low_us: (mean_us - half_ci).max(0.0),
        ci95_high_us: mean_us + half_ci,
        throughput_ops_s,
    }
}

fn sample<F: FnMut()>(warmup: usize, n: usize, mut f: F) -> Vec<f64> {
    for _ in 0..warmup {
        f();
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let t0 = Instant::now();
        f();
        out.push(t0.elapsed().as_secs_f64() * 1e6);
    }
    out
}

fn bench_mldsa_suite<P: MlDsaParams>(name: &str, n: usize, out: &mut Vec<StatSummary>) {
    let msg = b"FURLPAY-QSHIELD-GLOBAL-BENCH-V1|secp256k1|mldsa";
    let mut seed_idx = 0u8;
    let kg_samples = sample(5, n, || {
        let mut s = [0x42u8; 32];
        s[0] = seed_idx;
        seed_idx = seed_idx.wrapping_add(1);
        let sk = SigningKey::<P>::from_seed(&ml_dsa::Seed::from(s));
        black_box(sk);
    });

    let sk = SigningKey::<P>::from_seed(&ml_dsa::Seed::from([0x42u8; 32]));
    let vk_bytes = sk.verifying_key().encode();
    let vk = VerifyingKey::<P>::decode(&vk_bytes);
    let pk_len = vk_bytes.len();

    let mut sig = sk
        .expanded_key()
        .sign_deterministic(msg, b"QSHIELD")
        .unwrap();
    let sig_len = sig.encode().len();

    let sign_samples = sample(5, n, || {
        sig = black_box(
            sk.expanded_key()
                .sign_deterministic(msg, b"QSHIELD")
                .unwrap(),
        );
    });
    let ver_samples = sample(5, n, || {
        assert!(black_box(vk.verify_with_context(msg, b"QSHIELD", &sig)));
    });

    out.push(compute_stats(
        "Q-SHIELD-PQC",
        name,
        "keygen",
        Some(pk_len),
        Some(sig_len),
        &kg_samples,
    ));
    out.push(compute_stats(
        "Q-SHIELD-PQC",
        name,
        "sign",
        Some(pk_len),
        Some(sig_len),
        &sign_samples,
    ));
    out.push(compute_stats(
        "Q-SHIELD-PQC",
        name,
        "verify",
        Some(pk_len),
        Some(sig_len),
        &ver_samples,
    ));
}

macro_rules! bench_mlkem_suite {
    ($kem_ty:ty, $name:expr, $n:expr, $out:expr) => {{
        let kg = sample(5, $n, || {
            let pair = <$kem_ty as Kem>::generate_keypair();
            black_box(pair);
        });
        let (dk, ek) = <$kem_ty as Kem>::generate_keypair();
        let (mut ct, mut ss_exp) = ek.encapsulate();
        let ct_len = ct.len();
        let enc = sample(5, $n, || {
            let res = ek.encapsulate();
            ct = res.0;
            ss_exp = res.1;
            black_box(&ss_exp);
        });
        let dec = sample(5, $n, || {
            let ss = dk.decapsulate(&ct);
            assert_eq!(ss, ss_exp);
            black_box(ss);
        });
        $out.push(compute_stats(
            "Q-SHIELD-PQC",
            $name,
            "keygen",
            None,
            Some(ct_len),
            &kg,
        ));
        $out.push(compute_stats(
            "Q-SHIELD-PQC",
            $name,
            "encap",
            None,
            Some(ct_len),
            &enc,
        ));
        $out.push(compute_stats(
            "Q-SHIELD-PQC",
            $name,
            "decap",
            None,
            Some(ct_len),
            &dec,
        ));
    }};
}

fn welch_t_test(name: &str, a: &[f64], b: &[f64]) -> LeakageCheck {
    let na = a.len() as f64;
    let nb = b.len() as f64;
    let ma = a.iter().sum::<f64>() / na;
    let mb = b.iter().sum::<f64>() / nb;
    let va = a.iter().map(|x| (x - ma) * (x - ma)).sum::<f64>() / (na - 1.0);
    let vb = b.iter().map(|x| (x - mb) * (x - mb)).sum::<f64>() / (nb - 1.0);
    let denom = (va / na + vb / nb).sqrt();
    let t = if denom > 0.0 { (ma - mb) / denom } else { 0.0 };
    LeakageCheck {
        primitive: name.to_string(),
        samples_per_class: a.len(),
        mean_fixed_us: ma,
        mean_random_us: mb,
        welch_t_stat: t,
        within_4_5_sigma: t.abs() < 4.5,
    }
}

fn main() {
    let n = 40usize; // Strictly >= 30 samples for every benchmark
    let mut results = Vec::new();
    let mut circuit_profiles = Vec::new();

    // 1. Q-SHIELD-CIRCUIT & Q-SHIELD-QA
    for bits in [16u16, 32u16, 64u16] {
        let circ = build_cuccaro_adder(bits);
        let stats = circ.audit_structure().unwrap();
        circuit_profiles.push(CircuitProfileRecord {
            name: circ.name.clone(),
            num_wires: circ.num_wires,
            width_bits: circ.width_bits,
            toffoli_gates: stats.toffoli_count,
            t_count: stats.t_count,
            clifford_count: stats.clifford_count,
            circuit_depth: stats.circuit_depth,
            space_time_volume: stats.space_time_volume,
        });
    }

    let c64 = build_cuccaro_adder(64);
    let init_w = vec![0u8; c64.num_wires as usize];
    let sim_samples = sample(5, n, || {
        let rows = c64.execute_trace(&init_w).unwrap();
        black_box(rows.len());
    });
    results.push(compute_stats(
        "Q-SHIELD-CIRCUIT",
        "Reversible Cuccaro 64b Sim",
        "execute_trace",
        Some(c64.num_wires as usize),
        Some(c64.gates.len()),
        &sim_samples,
    ));

    let fast = HardwarePlatform::fast_superconducting();
    let qa_samples = sample(5, 100, || {
        let e = estimate_ecdlp_resources(256, CircuitVariant::LowGate, "secp256k1", &fast, true, 1);
        let p = on_spend_interception_probability(e.online_runtime_min, 10.0, true);
        let m = magic_factory_qubits(1.0, 500_000.0);
        black_box((e.toffoli_gates, p, m));
    });
    results.push(compute_stats(
        "Q-SHIELD-QA",
        "Babbush26 + Poisson Model",
        "evaluate",
        None,
        None,
        &qa_samples,
    ));

    // 2. Q-SHIELD-ZK (Single proof + 2-level Recursive Batch Folding)
    let att_proto = prove_adder_attestation(&c64, 16, 16, 256, 256).unwrap();
    let zk_proof_bytes = serde_json::to_vec(&att_proto).unwrap().len();
    let zk_prove_samples = sample(3, 30, || {
        let p = prove_adder_attestation(&c64, 16, 16, 256, 256).unwrap();
        black_box(p.trace_merkle_root);
    });
    let zk_ver_samples = sample(5, n, || {
        verify_attestation(&att_proto, 256, 256).unwrap();
    });
    results.push(compute_stats(
        "Q-SHIELD-ZK",
        "KoalaBear+SHA256 64b Adder",
        "prove",
        Some(c64.num_wires as usize),
        Some(zk_proof_bytes),
        &zk_prove_samples,
    ));
    results.push(compute_stats(
        "Q-SHIELD-ZK",
        "KoalaBear+SHA256 64b Adder",
        "verify",
        Some(c64.num_wires as usize),
        Some(zk_proof_bytes),
        &zk_ver_samples,
    ));

    let leaves4 = vec![
        att_proto.clone(),
        att_proto.clone(),
        att_proto.clone(),
        att_proto.clone(),
    ];
    let rec_proto = fold_attestations_recursive(leaves4.clone(), 256, 256).unwrap();
    let rec_prove_samples = sample(3, 30, || {
        let r = fold_attestations_recursive(leaves4.clone(), 256, 256).unwrap();
        black_box(r.aggregated_root);
    });
    let rec_ver_samples = sample(3, 30, || {
        verify_recursive_batch(&rec_proto, 256, 256).unwrap();
    });
    let rec_bytes = serde_json::to_vec(&rec_proto).unwrap().len();
    results.push(compute_stats(
        "Q-SHIELD-ZK",
        "Recursive Fold (4 leaves / L=2)",
        "fold_and_prove",
        Some(rec_proto.max_qubits as usize),
        Some(rec_bytes),
        &rec_prove_samples,
    ));
    results.push(compute_stats(
        "Q-SHIELD-ZK",
        "Recursive Fold (4 leaves / L=2)",
        "verify_batch",
        Some(rec_proto.max_qubits as usize),
        Some(rec_bytes),
        &rec_ver_samples,
    ));

    // 3. Q-SHIELD-PQC: BIP-340 Schnorr + ML-DSA-44/65/87 + ML-KEM-512/768/1024
    let sk_b = [3u8; 32];
    let pk_b = Bip340Schnorr::pubkey_from_secret(sk_b).unwrap();
    let msg_b = b"FURLPAY-QSHIELD-BIP340-BENCH";
    let mut sig_b = Bip340Schnorr::sign(sk_b, msg_b, [0u8; 32]).unwrap();
    let bip_sign = sample(3, 30, || {
        sig_b = black_box(Bip340Schnorr::sign(sk_b, msg_b, [0u8; 32]).unwrap());
    });
    let bip_ver = sample(3, 30, || {
        assert!(black_box(Bip340Schnorr::verify(&pk_b, msg_b, &sig_b)));
    });
    results.push(compute_stats(
        "Q-SHIELD-PQC",
        "BIP-340 Schnorr secp256k1",
        "sign",
        Some(32),
        Some(64),
        &bip_sign,
    ));
    results.push(compute_stats(
        "Q-SHIELD-PQC",
        "BIP-340 Schnorr secp256k1",
        "verify",
        Some(32),
        Some(64),
        &bip_ver,
    ));

    bench_mldsa_suite::<MlDsa44>("Rust ML-DSA-44", n, &mut results);
    bench_mldsa_suite::<MlDsa65>("Rust ML-DSA-65", n, &mut results);
    bench_mldsa_suite::<MlDsa87>("Rust ML-DSA-87", n, &mut results);
    bench_mlkem_suite!(MlKem512, "Rust ML-KEM-512", n, &mut results);
    bench_mlkem_suite!(MlKem768, "Rust ML-KEM-768", n, &mut results);
    bench_mlkem_suite!(MlKem1024, "Rust ML-KEM-1024", n, &mut results);

    // 4. Q-SHIELD-FIN: Stateful Dual-PQ Hybrid Auth + Monotonic Verification + ML-KEM Relay
    let mut signer = HybridVaultSigner::from_seeds("QSHIELD", 0, "vault-01", [7; 32], [9; 32], 8);
    let mut policy = signer.verifying_key_material();
    let mut pkts = Vec::with_capacity(n + 5);
    let fin_sign = sample(5, n, || {
        let p = signer
            .authorize_withdrawal("btc-p2mr", "bc1zrecipient", 100_000_000)
            .unwrap();
        pkts.push(p);
    });
    let mut ver_idx = 0usize;
    let fin_ver = sample(0, n, || {
        policy.verify_and_apply(&pkts[ver_idx]).unwrap();
        ver_idx += 1;
    });
    let hyb_sig_len = pkts[0].mldsa65_sig.len()
        + pkts[0].wots_sig.sig_elements.len() * 32
        + pkts[0].wots_sig.merkle_siblings.len() * 32;
    let hyb_pk_len = policy.mldsa65_vk.len() + 32;
    results.push(compute_stats(
        "Q-SHIELD-FIN",
        "ML-DSA-65+Merkle-WOTS+ (H=8)",
        "authorize_withdrawal",
        Some(hyb_pk_len),
        Some(hyb_sig_len),
        &fin_sign,
    ));
    results.push(compute_stats(
        "Q-SHIELD-FIN",
        "ML-DSA-65+Merkle-WOTS+ (H=8)",
        "verify_and_apply",
        Some(hyb_pk_len),
        Some(hyb_sig_len),
        &fin_ver,
    ));

    let (dk, ek) = generate_kem768_relay_keys();
    let payload = serde_json::to_vec(&pkts[0]).unwrap();
    let relay_samples = sample(5, n, || {
        let env = seal_for_private_relay(&ek, b"RELAY", &payload);
        let out_b = open_from_private_relay(&dk, b"RELAY", &env).unwrap();
        black_box(out_b.len());
    });
    results.push(compute_stats(
        "Q-SHIELD-FIN",
        "ML-KEM-768 Settlement Relay",
        "seal_and_open",
        None,
        Some(payload.len()),
        &relay_samples,
    ));

    // 5. Interleaved Dudect-style Side-Channel Timing Uniformity Telemetry (N=200 per class)
    let mut side_checks = Vec::new();

    // 5a. FIPS 204 ML-DSA-65 KeyGen: fixed seed vs varying high-Hamming seeds (interleaved A/B)
    let (mut kg_a, mut kg_b) = (Vec::with_capacity(200), Vec::with_capacity(200));
    for i in 0..200u64 {
        let fixed_seed = ml_dsa::Seed::from([0x11u8; 32]);
        let t0 = Instant::now();
        let sk_a = SigningKey::<MlDsa65>::from_seed(&fixed_seed);
        black_box(sk_a.verifying_key().encode()[0]);
        kg_a.push(t0.elapsed().as_secs_f64() * 1e6);

        let mut var_bytes = [0xFFu8; 32];
        var_bytes[0..8].copy_from_slice(&(i.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
        let var_seed = ml_dsa::Seed::from(var_bytes);
        let t1 = Instant::now();
        let sk_b = SigningKey::<MlDsa65>::from_seed(&var_seed);
        black_box(sk_b.verifying_key().encode()[0]);
        kg_b.push(t1.elapsed().as_secs_f64() * 1e6);
    }
    side_checks.push(welch_t_test(
        "ML-DSA-65 KeyGen (Fixed vs Varying Seed)",
        &kg_a[20..],
        &kg_b[20..],
    ));

    // 5b. FIPS 203 ML-KEM-768 FO Implicit-Rejection Decapsulation (KyberSlash timing check)
    let (dk_ct, ek_ct) = MlKem768::generate_keypair();
    let (valid_ct, _) = ek_ct.encapsulate();
    let mut bad_ct = valid_ct;
    bad_ct[17] ^= 0x5A;
    let (mut dec_ok, mut dec_bad) = (Vec::with_capacity(200), Vec::with_capacity(200));
    for _ in 0..200 {
        let t0 = Instant::now();
        let ss0 = dk_ct.decapsulate(&valid_ct);
        black_box(ss0[0]);
        dec_ok.push(t0.elapsed().as_secs_f64() * 1e6);

        let t1 = Instant::now();
        let ss1 = dk_ct.decapsulate(&bad_ct);
        black_box(ss1[0]);
        dec_bad.push(t1.elapsed().as_secs_f64() * 1e6);
    }
    side_checks.push(welch_t_test(
        "ML-KEM-768 FO Decap (Valid vs Invalid CT)",
        &dec_ok[20..],
        &dec_bad[20..],
    ));

    let threads = std::thread::available_parallelism()
        .map(|x| x.get())
        .unwrap_or(1);

    let doc = RustGlobalResults {
        metadata: Metadata {
            engine: "qshield-bench (Pure Rust #![forbid(unsafe_code)])".into(),
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            cpu_threads: threads,
            min_sample_policy: 30,
            compiler_profile: "cargo --release (opt-level=3)".into(),
        },
        benchmarks: results,
        circuit_profiles,
        side_channel_checks: side_checks,
    };

    // Write structured results JSON to repo root `results/rust_benchmarks.json`
    let out_dir = if Path::new("README.md").exists() {
        Path::new("results")
    } else {
        Path::new("../results")
    };
    fs::create_dir_all(out_dir).unwrap();
    let out_path = out_dir.join("rust_benchmarks.json");
    fs::write(&out_path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();

    println!(
        "FurlPay Q-SHIELD Rust Global Benchmark Complete (N >= {} samples/bench, wrote {:?})\n",
        doc.metadata.min_sample_policy, out_path
    );
    println!("| Division | Benchmark | Op | N | Median (us) | P95 (us) | 95% CI (us) | Ops/sec |");
    println!("|---|---|---|---:|---:|---:|---|---:|");
    for r in &doc.benchmarks {
        println!(
            "| {} | {} | {} | {} | {:.1} | {:.1} | [{:.1}, {:.1}] | {:.1} |",
            r.division,
            r.benchmark,
            r.operation,
            r.samples,
            r.median_us,
            r.p95_us,
            r.ci95_low_us,
            r.ci95_high_us,
            r.throughput_ops_s
        );
    }
    println!("\nSide-Channel Welch t-test:");
    for c in &doc.side_channel_checks {
        println!(
            "- {}: N={} | fixed={:.1} us, var={:.1} us | t={:.3} | pass(|t|<4.5)={}",
            c.primitive,
            c.samples_per_class,
            c.mean_fixed_us,
            c.mean_random_us,
            c.welch_t_stat,
            c.within_4_5_sigma
        );
    }
}
