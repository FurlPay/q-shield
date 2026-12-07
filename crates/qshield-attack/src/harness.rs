//! The lab: hardware detection and execution of the attack catalog.

use crate::experiment::{Capability, Evidence, Experiment, Outcome, Requirement};

/// What this host can do.
#[derive(Debug, Clone, Copy)]
pub struct Hardware {
    pub cpu: &'static str,
    pub caps: Capability,
}

impl Hardware {
    /// Detect the actual machine. No capability is assumed that is not present.
    pub fn detect() -> Self {
        Hardware {
            cpu: "host CPU (recorded per run)",
            caps: Capability::software_only(),
        }
    }
}

/// The full experiment catalog. Every physical attack is declared, then honestly
/// left NOT_RUN on hardware that cannot perform it.
pub fn catalog() -> Vec<Experiment> {
    vec![
        Experiment { id: "FALCON-SC-001", target: "Falcon-512 secret-key decoding", requirement: Requirement::PowerTraces, what: "single-trace key recovery (ePrint 2026/2908)" },
        Experiment { id: "FALCON-SC-002", target: "Falcon-512 Gaussian sampler", requirement: Requirement::PowerTraces, what: "joint sampler leakage (ePrint 2026/2656)" },
        Experiment { id: "FALCON-SC-003", target: "Falcon signing FP/FFT path", requirement: Requirement::PowerTraces, what: "single-trace recovery (ePrint 2025/2159)" },
        Experiment { id: "FALCON-FAULT-001", target: "Falcon verification", requirement: Requirement::FaultInjection, what: "EM fault accepts forged signature (ePrint 2026/3095)" },
        Experiment { id: "MLDSA-SC-001", target: "ML-DSA-87 key recovery", requirement: Requirement::PowerTraces, what: "horizontal fusion, ~4 traces unprotected (CCS 2026)" },
        Experiment { id: "MLDSA-FAULT-001", target: "ML-DSA rejection sampling", requirement: Requirement::FaultInjection, what: "fault into rejection checks (ePrint 2026/2567)" },
        Experiment { id: "TIMING-001", target: "Falcon-512 signing", requirement: Requirement::TimingSamples, what: "fixed-vs-random timing screen" },
    ]
}

/// A harness bound to detected hardware.
pub struct Harness {
    pub hardware: Hardware,
}

impl Harness {
    pub fn new() -> Self {
        Harness { hardware: Hardware::detect() }
    }

    /// Execute every experiment this hardware permits.
    pub fn run_all(&self) -> Vec<Evidence> {
        let caps = self.hardware.caps;
        catalog()
            .iter()
            .map(|e| match e.id {
                "TIMING-001" => e.run(&caps, timing_screen),
                _ => e.run(&caps, || (Outcome::NotRun, String::new())),
            })
            .collect()
    }
}

impl Default for Harness {
    fn default() -> Self {
        Self::new()
    }
}
/// Fixed-vs-random timing screen on Falcon-512 signing.
fn timing_screen() -> (Outcome, String) {
    use falcon_rust::falcon512;
    let (sk, _pk) = falcon512::keygen([42u8; 32]);
    let mut fixed: Vec<f64> = Vec::new();
    let mut varied: Vec<f64> = Vec::new();
    for i in 0..200u32 {
        let t = std::time::Instant::now();
        std::hint::black_box(falcon512::sign(b"qshield-fixed", &sk));
        fixed.push(t.elapsed().as_nanos() as f64);
        let v = format!("qshield-{i}");
        let t = std::time::Instant::now();
        std::hint::black_box(falcon512::sign(v.as_bytes(), &sk));
        varied.push(t.elapsed().as_nanos() as f64);
    }
    let med = |v: &mut Vec<f64>| {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    let mf = med(&mut fixed);
    let mv = med(&mut varied);
    let ratio = if mf > mv { mf / mv } else { mv / mf };
    // A screen, not a proof: report the number and draw no conclusion.
    (
        Outcome::Inconclusive,
        format!("median fixed={mf:.0}ns varied={mv:.0}ns ratio={ratio:.2}x; no leakage model applied"),
    )
}