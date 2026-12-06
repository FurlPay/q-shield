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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub on_spend_viable: bool,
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
    let physical_qubits_surface = ((logical_qubits as f64) * 320.0).round() as u64 + magic_q.min(50_000);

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
        on_spend_viable: platform.clock == ClockArchitecture::FastClock,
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
        findings.push("F-03 SCAN_TRUNCATION: --max-hits 1 terminates UTXO search early".to_string());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reproduces_babbush_2026_ecdlp_and_poisson_table() {
        let fast = HardwarePlatform::fast_superconducting();
        let lg = estimate_ecdlp_resources(256, CircuitVariant::LowGate, "secp256k1", &fast, true, 1);
        let lq = estimate_ecdlp_resources(256, CircuitVariant::LowQubit, "secp256k1", &fast, true, 1);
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
    }
}
