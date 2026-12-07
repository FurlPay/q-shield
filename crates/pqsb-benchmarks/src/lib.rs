#![forbid(unsafe_code)]

//! Reproducible N >= 30 statistical benchmark library for PQSB & alternative hash-based PQ schemes.

use pqsb_core::{pqsb_segwit_catalog, segwit_forgery_bound, segwit_owner_expected_tries};
use pqsb_signatures::{
    LamportSigner, PqsbPinLock, SignatureSchemeSummary, WotsPlusSigner, XmssSigner,
    scheme_comparison_table,
};
use pqsb_transaction::{BitcoinTx, SEQ_NO_RELATIVE_TIMELOCK, TxInput, TxOutput};
use pqsb_verifier::verify_p2wsh_spend;
use serde::{Deserialize, Serialize};
use std::hint::black_box;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatSummary {
    pub name: String,
    pub category: String,
    pub samples: usize,
    pub median_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub mean_us: f64,
    pub stddev_us: f64,
    pub ops_per_sec: f64,
    pub sig_bytes: usize,
    pub pubkey_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqsbEconomicRow {
    pub id: String,
    pub level_bits: u32,
    pub script_bytes: usize,
    pub spend_vbytes_est: usize,
    pub fee_1sat_vb: usize,
    pub fee_5sat_vb: usize,
    pub fee_20sat_vb: usize,
    pub owner_expected_tries_log2: f64,
    pub forgery_bound_log2: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Phase3BenchmarkReport {
    pub os: String,
    pub arch: String,
    pub cpu_threads: usize,
    pub min_samples_enforced: usize,
    pub benchmarks: Vec<StatSummary>,
    pub pqsb_solver_rate_tries_per_sec: f64,
    pub pqsb_economic_catalog: Vec<PqsbEconomicRow>,
    pub scheme_summaries: Vec<SignatureSchemeSummary>,
}

fn summarize(
    name: &str,
    category: &str,
    mut vals: Vec<f64>,
    sig_bytes: usize,
    pubkey_bytes: usize,
) -> StatSummary {
    vals.sort_by(|a, b| a.total_cmp(b));
    let n = vals.len();
    let median_us = if n % 2 == 1 {
        vals[n / 2]
    } else {
        0.5 * (vals[n / 2 - 1] + vals[n / 2])
    };
    let p95_us = vals[((n as f64) * 0.95).floor() as usize % n];
    let p99_us = vals[((n as f64) * 0.99).floor() as usize % n];
    let mean_us = vals.iter().sum::<f64>() / (n as f64);
    let var = vals.iter().map(|x| (x - mean_us).powi(2)).sum::<f64>() / ((n - 1).max(1) as f64);
    let stddev_us = var.sqrt();
    StatSummary {
        name: name.to_string(),
        category: category.to_string(),
        samples: n,
        median_us,
        p95_us,
        p99_us,
        mean_us,
        stddev_us,
        ops_per_sec: 1e6 / median_us.max(0.001),
        sig_bytes,
        pubkey_bytes,
    }
}

fn sample_op<F: FnMut()>(warmup: usize, n: usize, mut f: F) -> Vec<f64> {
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

pub fn run_phase3_benchmarks(samples: usize) -> Phase3BenchmarkReport {
    let n = samples.max(30);
    let mut benchmarks = Vec::new();
    let digest = [0x42u8; 32];

    // 1. WOTS+ w=16 sign & verify
    let w16 = WotsPlusSigner::new([0x11; 32], 16);
    let pk16 = w16.pk_digest(0);
    let sig16 = w16.sign(0, &digest);
    benchmarks.push(summarize(
        "WOTS+ (w=16, SHA-256)",
        "sign",
        sample_op(5, n, || {
            let s = w16.sign(0, &digest);
            black_box(s.sig_elements[0][0]);
        }),
        67 * 32,
        32,
    ));
    benchmarks.push(summarize(
        "WOTS+ (w=16, SHA-256)",
        "verify",
        sample_op(5, n, || {
            assert!(WotsPlusSigner::verify_pk_digest(&sig16, &digest, &pk16));
        }),
        67 * 32,
        32,
    ));

    // 2. WOTS+ w=4 sign & verify
    let w4 = WotsPlusSigner::new([0x12; 32], 4);
    let pk4 = w4.pk_digest(0);
    let sig4 = w4.sign(0, &digest);
    benchmarks.push(summarize(
        "WOTS+ (w=4, SHA-256)",
        "sign",
        sample_op(5, n, || {
            let s = w4.sign(0, &digest);
            black_box(s.sig_elements[0][0]);
        }),
        133 * 32,
        32,
    ));
    benchmarks.push(summarize(
        "WOTS+ (w=4, SHA-256)",
        "verify",
        sample_op(5, n, || {
            assert!(WotsPlusSigner::verify_pk_digest(&sig4, &digest, &pk4));
        }),
        133 * 32,
        32,
    ));

    // 3. Lamport OTS
    let lsig_bytes = 256 * 32;
    let l_signer = LamportSigner::new([0x13; 32]);
    let mut l_mut = LamportSigner::new([0x13; 32]);
    let l_sig = l_mut.sign(&digest).unwrap();
    benchmarks.push(summarize(
        "Lamport OTS (SHA-256)",
        "verify",
        sample_op(5, n, || {
            assert!(l_signer.verify(&digest, &l_sig));
        }),
        lsig_bytes,
        32,
    ));

    // 4. XMSS (H=8, w=16, 256 leaves)
    let xmss_build_times = sample_op(2, n, || {
        let x = XmssSigner::new([0x14; 32], 4, 16); // H=4 keygen fast bench; H=8 verify measured below
        black_box(x.root());
    });
    benchmarks.push(summarize(
        "XMSS (H=4, w=16)",
        "keygen",
        xmss_build_times,
        67 * 32 + 4 * 32,
        32,
    ));
    let mut xmss8 = XmssSigner::new([0x15; 32], 8, 16);
    let xmss8_root = xmss8.root();
    let xmss8_sig = xmss8.sign(&digest).unwrap();
    benchmarks.push(summarize(
        "XMSS (H=8, w=16)",
        "verify",
        sample_op(5, n, || {
            assert!(XmssSigner::verify(&xmss8_root, &digest, &xmss8_sig));
        }),
        67 * 32 + 8 * 32,
        32,
    ));

    // 5. PQSB SegWit-Pin KeyGen, Consensus Script Verify, & Pure-Rust Solver Rate
    benchmarks.push(summarize(
        "PQSB SegWit-Pin (N=79, h=9, k=4)",
        "keygen+script",
        sample_op(2, n, || {
            let l = PqsbPinLock::from_seed([0x21; 32], vec![59; 9], 79, 4).unwrap();
            black_box(l.witness_script.len());
        }),
        3420,
        32,
    ));

    let lock = PqsbPinLock::from_seed([0x22; 32], vec![59; 9], 79, 4).unwrap();
    let prevout_spk = pqsb_bitcoin_script::p2wsh_script_pubkey(&lock.witness_script);
    let amount_sat = 100_000i64;
    let tmpl = BitcoinTx {
        version: 2,
        inputs: vec![TxInput {
            txid_le: [0x22; 32],
            vout: 0,
            script_sig: Vec::new(),
            sequence: SEQ_NO_RELATIVE_TIMELOCK | 1,
            witness: Vec::new(),
        }],
        outputs: vec![TxOutput {
            value_sat: 98_500,
            script_pubkey: [&[0x00u8, 0x14][..], &[0x44u8; 20]].concat(),
        }],
        locktime: 500_000_000,
    };
    let (solved_tx, _) = lock.solve_parallel(&tmpl, amount_sat, 4, 200_000).unwrap();

    benchmarks.push(summarize(
        "PQSB SegWit-Pin (N=79, h=9, k=4)",
        "consensus_vm_verify",
        sample_op(3, n, || {
            let r =
                verify_p2wsh_spend(&solved_tx, 0, &prevout_spk, amount_sat, true, None).unwrap();
            black_box(r.script_report.ops_counted);
        }),
        solved_tx.serialize(true).len(),
        34,
    ));

    // Pure-Rust multi-thread solver rate on fixed search budget of 200,000 tries
    let threads = std::thread::available_parallelism()
        .map(|x| x.get())
        .unwrap_or(4);
    let lv80_lock = PqsbPinLock::from_seed(
        [0x80; 32],
        pqsb_segwit_catalog()
            .into_iter()
            .find(|c| c.level_bits == 80)
            .unwrap()
            .limits,
        79,
        4,
    )
    .unwrap();
    let t_s0 = Instant::now();
    let budget = 250_000u64;
    let _ = lv80_lock.solve_parallel(&tmpl, amount_sat, threads, budget);
    let s_elapsed = t_s0.elapsed().as_secs_f64();
    let rate = (budget as f64) / s_elapsed.max(1e-6);

    let mut econ = Vec::new();
    for c in pqsb_segwit_catalog() {
        let cutoff = if c.pins_k == 4 && c.positions_h == 8 {
            24.0
        } else if c.pins_k == 6 {
            2.0
        } else {
            120.0
        };
        let fb = segwit_forgery_bound(&c.limits, cutoff).unwrap().log2();
        let et = segwit_owner_expected_tries(c.commitments_n, c.pins_k, &c.limits, c.kept_fraction)
            .unwrap()
            .log2();
        // Exact vBytes estimate matching P2WSH pinned formula with P2WPKH output
        let wit_len: usize = 73
            + c.pins_k * 33
            + c.limits
                .iter()
                .map(|&d| d + 2 + 33 + 1 + 72 + 1 + 33 + 1 + 2)
                .sum::<usize>()
            + c.script_bytes_expected
            + 10;
        let vbytes = (4 * 85 + wit_len).div_ceil(4);
        econ.push(PqsbEconomicRow {
            id: c.id.to_string(),
            level_bits: c.level_bits,
            script_bytes: c.script_bytes_expected,
            spend_vbytes_est: vbytes,
            fee_1sat_vb: vbytes,
            fee_5sat_vb: vbytes * 5,
            fee_20sat_vb: vbytes * 20,
            owner_expected_tries_log2: et,
            forgery_bound_log2: fb,
        });
    }

    Phase3BenchmarkReport {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cpu_threads: threads,
        min_samples_enforced: n,
        benchmarks,
        pqsb_solver_rate_tries_per_sec: rate,
        pqsb_economic_catalog: econ,
        scheme_summaries: scheme_comparison_table(),
    }
}
