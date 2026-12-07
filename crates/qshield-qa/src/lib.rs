#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD-QA & Q-SHIELD-CIRCUIT (Pure-Rust Core Engine)
//!
//! Production-grade, zero-unsafe implementation of:
//!   - Babbush et al. (arXiv:2603.28846, March 30, 2026) ECDLP resource estimator
//!   - Gidney & Ekera (2021) + Gidney (2025, arXiv:2505.15917) RSA-2048 reference baselines
//!   - Fast-clock vs Slow-clock T-state cultivation factory model
//!   - Poisson on-spend mempool interception probability `exp(-t_attack / mu_block)`
//!   - RBF scorched-earth bidding bound, Grover PoW slowdown check, and PQSB F-01/F-03/F-05 audit

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub mod ecdlp_model;

#[cfg(test)]
mod tests_ecdlp_model;

#[cfg(test)]
mod tests_spend_viability;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClockArchitecture {
    FastClock, // Superconducting, photonic, silicon spin (~1 us QEC cycles)
    SlowClock, // Neutral atom, trapped ion (~100 us QEC cycles)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CircuitVariant {
    LowQubit, // <= 1200 logical, <= 90M Toffolis @ 256-bit secp256k1
    LowGate,  // <= 1450 logical, <= 70M Toffolis @ 256-bit secp256k1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwarePlatform {
    pub name: String,
    pub clock: ClockArchitecture,
    pub qec_cycle_us: f64,
    pub control_reaction_us: f64,
    pub physical_error_rate: f64,
}

impl HardwarePlatform {
    pub fn fast_superconducting() -> Self {
        Self {
            name: "Superconducting Planar-Deg4 Yoked Surface (1e-3)".into(),
            clock: ClockArchitecture::FastClock,
            qec_cycle_us: 1.0,
            control_reaction_us: 10.0,
            physical_error_rate: 1e-3,
        }
    }

    pub fn slow_neutral_atom() -> Self {
        Self {
            name: "Neutral Atom / Trapped Ion (100 us QEC cycle)".into(),
            clock: ClockArchitecture::SlowClock,
            qec_cycle_us: 100.0,
            control_reaction_us: 1000.0,
            physical_error_rate: 1e-3,
        }
    }
}

/// Result of asking whether an on-spend attack is actually achievable.
///
/// A logical circuit estimate cannot establish this. Physical resources, a
/// mempool competition window and an explicit feasibility criterion are all
/// required, and none of them are derived by this crate. The previous
/// implementation returned platform.clock == FastClock, which reported
/// viable purely because a fast-clock hardware profile had been selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpendViability {
    /// Part of the required model is missing. Not a yes and not a no.
    Unverified,
    /// A complete physical model exists but execution is infeasible.
    NotViable,
    /// A complete physical model exists and the criterion is met.
    Viable,
}

impl SpendViability {
    pub fn label(&self) -> &'static str {
        match self {
            SpendViability::Unverified => "UNVERIFIED",
            SpendViability::NotViable => "NOT_VIABLE",
            SpendViability::Viable => "VIABLE",
        }
    }

    pub fn is_established(&self) -> bool {
        !matches!(self, SpendViability::Unverified)
    }
}

/// Always Unverified today: no sourced error-correction model, no scheduling
/// model and no competition-window criterion are bundled with this crate.
/// Parameters are accepted so call sites stay stable once a sourced model is
/// integrated; they are deliberately unused rather than guessed at.
pub fn on_spend_viability(_platform: &HardwarePlatform, _primed: bool) -> SpendViability {
    SpendViability::Unverified
}

pub struct EcdlpResourceEstimate {
    pub curve_name: String,
    pub field_bits: u32,
    pub variant: CircuitVariant,
    pub logical_qubits: u64,
    pub toffoli_gates: u64,
    pub physical_qubits_surface: u64,
    pub magic_factory_qubits_for_500k_tps: u64,
    pub unprimed_runtime_min: f64,
    pub online_runtime_min: f64,
    /// Four-state viability. Unverified is the only value reachable from a
    /// logical circuit estimate; see on_spend_viability.
    pub on_spend_viable: SpendViability,
}

/// Computes physical qubits required for 500k T-states/sec at 50,000 qubit-rounds per T state.
pub fn magic_factory_qubits(qec_cycle_us: f64, target_t_per_sec: f64) -> u64 {
    assert!(qec_cycle_us > 0.0 && target_t_per_sec >= 0.0);
    let cycles_per_sec = 1_000_000.0 / qec_cycle_us;
    let t_per_sec_per_qubit = cycles_per_sec / 50_000.0;
    (target_t_per_sec / t_per_sec_per_qubit).ceil() as u64
}

pub fn estimate_ecdlp_resources(
    field_bits: u32,
    variant: CircuitVariant,
    curve_name: &str,
    platform: &HardwarePlatform,
    primed: bool,
    parallel_machines: u32,
) -> EcdlpResourceEstimate {
    assert!(field_bits >= 16 && parallel_machines >= 1);
    let (base_logical, base_toffoli) = match variant {
        CircuitVariant::LowQubit => (1200.0_f64, 90_000_000.0_f64),
        CircuitVariant::LowGate => (1450.0_f64, 70_000_000.0_f64),
    };
    let scale = (field_bits as f64) / 256.0;
    let logical_qubits = (base_logical * scale).round() as u64;
    let toffoli_gates = (base_toffoli * scale.powi(3)).round() as u64;

    let magic_q = magic_factory_qubits(platform.qec_cycle_us, 500_000.0);
    let physical_qubits_surface =
        ((logical_qubits as f64) * 320.0).round() as u64 + magic_q.min(50_000);

    let reaction_overhead = 1.5_f64;
    let unprimed_sec = match platform.clock {
        ClockArchitecture::FastClock => {
            (toffoli_gates as f64) * (platform.control_reaction_us * 1e-6) * reaction_overhead
        }
        ClockArchitecture::SlowClock => {
            (toffoli_gates as f64) * (platform.control_reaction_us * 1e-6) * reaction_overhead * 2.0
        }
    };
    let unprimed_runtime_min = unprimed_sec / 60.0;
    let mut online_runtime_min = unprimed_runtime_min * if primed { 0.5 } else { 1.0 };

    if parallel_machines >= 11 {
        let speedup = 6.5 * ((parallel_machines as f64) / 11.0);
        online_runtime_min /= speedup;
    } else if parallel_machines > 1 {
        online_runtime_min /= 1.0 + 0.55 * ((parallel_machines - 1) as f64);
    }

    EcdlpResourceEstimate {
        curve_name: curve_name.to_string(),
        field_bits,
        variant,
        logical_qubits,
        toffoli_gates,
        physical_qubits_surface,
        magic_factory_qubits_for_500k_tps: magic_q,
        unprimed_runtime_min,
        online_runtime_min,
        on_spend_viable: on_spend_viability(platform, primed),
    }
}

/// RSA-2048 reference milestone comparison: Gidney & Ekera (2021) -> Gidney (2025).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RsaBaseline {
    pub label: &'static str,
    pub physical_qubits: u64,
    pub runtime_hours: f64,
}

pub const RSA2048_BASELINES: &[RsaBaseline] = &[
    RsaBaseline {
        label: "Gidney & Ekera (2021)",
        physical_qubits: 20_000_000,
        runtime_hours: 8.0,
    },
    RsaBaseline {
        label: "Gidney (2025, arXiv:2505.15917)",
        physical_qubits: 990_000,
        runtime_hours: 120.0,
    },
];

/// Poisson mempool race interception probability `exp(-t_attack / mu_block)`.
pub fn on_spend_interception_probability(
    attack_time_minutes: f64,
    mean_block_time_minutes: f64,
    is_stochastic_pow: bool,
) -> f64 {
    assert!(attack_time_minutes >= 0.0 && mean_block_time_minutes > 0.0);
    if is_stochastic_pow {
        (-attack_time_minutes / mean_block_time_minutes).exp()
    } else if attack_time_minutes <= 2.0 * mean_block_time_minutes {
        1.0
    } else {
        0.0
    }
}

/// Evaluates Grover mining vs ASIC S19 Pro (110 TH/s) per Babbush et al. III.D.
pub fn grover_pow_slowdown_factor(qec_cycle_us: f64, asic_th_s: f64) -> (f64, f64) {
    let fantastical_th_s = 0.25 * (1.0 / qec_cycle_us);
    let realistic_th_s = fantastical_th_s * 1e-10;
    (asic_th_s / fantastical_th_s, asic_th_s / realistic_th_s)
}

/// Audits PQSB parameter safety (`F-01`, `F-03`, `F-05`) natively in Rust.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqsbProfileAudit {
    pub ots_capacity: u64,
    pub safe: bool,
    pub findings: Vec<String>,
}

pub fn audit_pqsb_profile(
    merkle_height: u32,
    expected_withdrawals: u64,
    sunset_block: Option<u64>,
    uses_fork_pool: bool,
    uses_max_hits_one: bool,
) -> PqsbProfileAudit {
    let cap = 1u64.checked_shl(merkle_height).unwrap_or(u64::MAX);
    let mut findings = Vec::new();
    if cap < expected_withdrawals {
        findings.push(format!(
            "F-01 CAPACITY_EXHAUSTION: 2^{merkle_height}={cap} < {expected_withdrawals}"
        ));
    }
    if sunset_block == Some(978_653) {
        findings.push("F-01 MAGIC_BLOCK_SUNSET: hardcoded block 978,653".to_string());
    }
    if uses_max_hits_one {
        findings
            .push("F-03 SCAN_TRUNCATION: --max-hits 1 terminates UTXO search early".to_string());
    }
    if uses_fork_pool {
        findings.push("F-05 FORK_UNSAFE_POOL: require spawn context".to_string());
    }
    let safe = findings.is_empty();
    PqsbProfileAudit {
        ots_capacity: cap,
        safe,
        findings,
    }
}

/// Deterministic resume cursor replacing PQSB `--max-hits 1`.
#[derive(Debug, Default)]
pub struct ResumeScanCursor {
    pub last_height: Option<u64>,
    pub seen: BTreeSet<String>,
    pub ordered: Vec<String>,
}

impl ResumeScanCursor {
    pub fn ingest_block(&mut self, height: u64, txids: &[&str]) -> Result<usize, &'static str> {
        if let Some(prev) = self.last_height {
            if height <= prev {
                return Err("non-monotonic block height");
            }
        }
        let mut added = 0usize;
        for &txid in txids {
            if self.seen.insert(txid.to_string()) {
                self.ordered.push(txid.to_string());
                added += 1;
            }
        }
        self.last_height = Some(height);
        Ok(added)
    }
}

/// Checked non-panicking PQSB SegWit pool-assignment count `log2(W)` per Espresso Systems Sec 6.3-6.4.
/// Returns `None` if parameters violate collision/pinning positivity (`N + 2 <= 3*c` or `N <= h + c`).
pub fn try_pqsb_segwit_ways_log2(n_comms: u32, h_positions: u32, c_pins: u32) -> Option<f64> {
    if c_pins > h_positions
        || n_comms <= h_positions.saturating_add(c_pins)
        || n_comms.saturating_add(2) <= c_pins.saturating_mul(3)
    {
        return None;
    }
    let mut log2_w = 0.0_f64;
    for i in 1..=c_pins {
        let term = (n_comms as f64) - 3.0 * (i as f64) + 2.0;
        if term <= 0.0 {
            return None;
        }
        log2_w += term.log2();
    }
    for l in (c_pins + 1)..=h_positions {
        let term = (n_comms as f64) - (c_pins as f64) - (l as f64) + 1.0;
        if term <= 0.0 {
            return None;
        }
        log2_w += term.log2();
    }
    Some(log2_w)
}

/// Exact PQSB SegWit pool-assignment count W = prod_{i=1..c} (N-3i+2) * prod_{l=c+1..h} (N-c-l+1)
/// per Espresso Systems (Dec 2026) Section 6.3 & 6.4.
pub fn pqsb_segwit_ways_log2(n_comms: u32, h_positions: u32, c_pins: u32) -> f64 {
    try_pqsb_segwit_ways_log2(n_comms, h_positions, c_pins)
        .expect("invalid PQSB SegWit pool combinatorics: require c <= h, N > h + c, N + 2 > 3*c")
}

/// Mining-reward forgery opportunity cost per Espresso Systems (Dec 2026) Section 8.3.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqsbForgeryEconomics {
    pub forgery_target_bits: f64,
    pub equivalent_bitcoin_blocks: f64,
    pub subsidy_cost_btc: f64,
    pub grover_serial_depth_bits: f64,
}

pub fn pqsb_forgery_economics(
    forgery_target_bits: f64,
    block_hashes_log2: f64,
    subsidy_btc: f64,
) -> PqsbForgeryEconomics {
    // 1 forgery trial ~ 2 double-SHA256 header hashes => equiv_blocks = 2^(beta + 1 - block_hashes_log2)
    let log2_blocks = forgery_target_bits + 1.0 - block_hashes_log2;
    let equivalent_bitcoin_blocks = log2_blocks.exp2();
    PqsbForgeryEconomics {
        forgery_target_bits,
        equivalent_bitcoin_blocks,
        subsidy_cost_btc: equivalent_bitcoin_blocks * subsidy_btc,
        grover_serial_depth_bits: forgery_target_bits * 0.5,
    }
}

/// Complete catalog of Espresso Systems PQSB Tables 1 & 2 configurations (incl. block 978,653).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqsbBenchmarkProfile {
    pub id: &'static str,
    pub kind: &'static str,
    pub target_bits: f64,
    pub script_bytes: u32,
    pub counted_ops: u32,
    pub log2_expected_trials: f64,
    pub rtx5090_mean_s: Option<f64>,
    pub m3_laptop_mean_s: Option<f64>,
}

pub const PQSB_REFERENCE_PROFILES: &[PqsbBenchmarkProfile] = &[
    PqsbBenchmarkProfile {
        id: "pqsb-segwit-80",
        kind: "SegWit v0 (P2WSH)",
        target_bits: 80.09,
        script_bytes: 1985,
        counted_ops: 201,
        log2_expected_trials: 31.79,
        rtx5090_mean_s: Some(0.30),
        m3_laptop_mean_s: Some(72.0),
    },
    PqsbBenchmarkProfile {
        id: "pqsb-segwit-88",
        kind: "SegWit v0 (P2WSH b.978542)",
        target_bits: 88.09,
        script_bytes: 1985,
        counted_ops: 201,
        log2_expected_trials: 39.79,
        rtx5090_mean_s: Some(157.5),
        m3_laptop_mean_s: Some(18360.0),
    },
    PqsbBenchmarkProfile {
        id: "pqsb-segwit-91",
        kind: "SegWit v0 (110,8,4 b.978653)",
        target_bits: 91.42,
        script_bytes: 2629,
        counted_ops: 201,
        log2_expected_trials: 42.64,
        rtx5090_mean_s: Some(1800.0),
        m3_laptop_mean_s: None,
    },
    PqsbBenchmarkProfile {
        id: "pqsb-legacy-124",
        kind: "Legacy (4,4,4 b.978535/560)",
        target_bits: 124.0,
        script_bytes: 9987,
        counted_ops: 199,
        log2_expected_trials: 28.71,
        rtx5090_mean_s: Some(0.76),
        m3_laptop_mean_s: Some(16.7),
    },
    PqsbBenchmarkProfile {
        id: "pqsb-legacy-132",
        kind: "Legacy (4,4,4)",
        target_bits: 132.0,
        script_bytes: 10000,
        counted_ops: 199,
        log2_expected_trials: 35.15,
        rtx5090_mean_s: Some(12.6),
        m3_laptop_mean_s: Some(43.6),
    },
    PqsbBenchmarkProfile {
        id: "pqsb-legacy-140",
        kind: "Legacy (3,4,5 proj)",
        target_bits: 140.0,
        script_bytes: 9995,
        counted_ops: 198,
        log2_expected_trials: 41.27,
        rtx5090_mean_s: None,
        m3_laptop_mean_s: None,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reproduces_babbush_2026_ecdlp_and_poisson_table() {
        let fast = HardwarePlatform::fast_superconducting();
        let lg =
            estimate_ecdlp_resources(256, CircuitVariant::LowGate, "secp256k1", &fast, true, 1);
        let lq =
            estimate_ecdlp_resources(256, CircuitVariant::LowQubit, "secp256k1", &fast, true, 1);
        assert_eq!(lg.logical_qubits, 1450);
        assert_eq!(lg.toffoli_gates, 70_000_000);
        assert_eq!(lq.logical_qubits, 1200);
        assert_eq!(lq.toffoli_gates, 90_000_000);
        assert!(lg.physical_qubits_surface < 500_000);
        assert_eq!(magic_factory_qubits(1.0, 500_000.0), 25_000);
        assert_eq!(magic_factory_qubits(100.0, 500_000.0), 2_500_000);

        let p_btc = on_spend_interception_probability(9.0, 10.0, true);
        let p_ltc = on_spend_interception_probability(9.0, 2.5, true);
        let p_zec = on_spend_interception_probability(9.0, 1.25, true);
        let p_doge = on_spend_interception_probability(9.0, 1.0, true);
        assert!((p_btc - 0.40657).abs() < 0.002);
        assert!(p_ltc < 0.03);
        assert!(p_zec < 1.0 / 1300.0);
        assert!(p_doge < 1.0 / 8000.0);
    }

    #[test]
    fn grover_pow_and_pqsb_hardening_invariants() {
        let (fant, real) = grover_pow_slowdown_factor(1.0, 110.0);
        assert!(fant > 400.0);
        assert!(real > 1e12);

        let bad = audit_pqsb_profile(4, 256, Some(978_653), true, true);
        assert!(!bad.safe);
        assert_eq!(bad.findings.len(), 4);

        let good = audit_pqsb_profile(10, 512, None, false, false);
        assert!(good.safe);

        let mut cur = ResumeScanCursor::default();
        assert_eq!(cur.ingest_block(100, &["tx1", "tx2", "tx1"]).unwrap(), 2);
        assert!(cur.ingest_block(100, &["tx3"]).is_err());

        // PQSB Section 6.4 exact W counts & Section 8.3 mining-reward forgery costs
        assert!((pqsb_segwit_ways_log2(79, 9, 4) - 55.33).abs() < 0.05);
        assert!((pqsb_segwit_ways_log2(110, 8, 4) - 53.43).abs() < 0.05);
        // Fuzz-discovered combinatorics boundary: 23 > 11 + 11 yet 23 - 3*11 + 2 <= 0
        assert!(try_pqsb_segwit_ways_log2(23, 11, 11).is_none());
        let econ91 = pqsb_forgery_economics(91.42, 79.04, 3.125);
        assert!((econ91.equivalent_bitcoin_blocks - 10660.0).abs() < 500.0);
        assert!(econ91.subsidy_cost_btc > 30_000.0);
        assert_eq!(PQSB_REFERENCE_PROFILES.len(), 6);
    }
}
