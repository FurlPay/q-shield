//! Negative tests: the framework must refuse to fabricate observations.

use qshield_attack::experiment::{Capability, Experiment, Outcome, Requirement};

fn exp(req: Requirement) -> Experiment {
    Experiment { id: "NEG-001", target: "none", requirement: req, what: "negative test" }
}

#[test]
fn a_missing_device_cannot_produce_an_observed_result() {
    let caps = Capability::software_only();
    // The closure would claim OBSERVED if it were ever called.
    let e = exp(Requirement::PowerTraces).run(&caps, || (Outcome::Observed, "fabricated".into()));
    assert_eq!(e.outcome, Outcome::NotRun, "absent hardware must yield NOT_RUN");
    assert!(!e.outcome.executed());
    assert!(e.note.contains("hardware absent"));
}

#[test]
fn fault_injection_cannot_run_without_a_glitcher() {
    let caps = Capability::software_only();
    let e = exp(Requirement::FaultInjection).run(&caps, || (Outcome::Observed, String::new()));
    assert_eq!(e.outcome.code(), "NOT_RUN");
}

#[test]
fn a_present_capability_does_execute() {
    let caps = Capability::software_only();
    let e = exp(Requirement::Software).run(&caps, || (Outcome::NotObserved, "ran".into()));
    assert!(e.outcome.executed());
    assert_eq!(e.outcome.code(), "NOT_OBSERVED");
}

#[test]
fn capability_gating_is_per_requirement() {
    let full = Capability { software: true, timing_samples: true, power_traces: true, em_traces: false, fault_injection: false };
    assert!(full.supports(Requirement::PowerTraces));
    assert!(!full.supports(Requirement::EmTraces));
    assert!(!full.supports(Requirement::FaultInjection));
}

#[test]
fn only_a_capture_counts_as_physical() {
    use qshield_attack::traces::TraceSource;
    assert!(TraceSource::Captured.is_physical());
    assert!(!TraceSource::Simulated.is_physical(), "a simulation is never a physical reproduction");
    assert!(!TraceSource::Imported.is_physical(), "an imported trace is not our own evidence");
}

#[test]
fn a_single_timing_ratio_is_not_reported_as_leakage() {
    use qshield_attack::timing::{welch, Stats};
    // 0.2% difference with tight variance reaches significance but must not
    // be called material.
    let a: Vec<f64> = (0..300).map(|_| 1_200_000.0).collect();
    let b: Vec<f64> = (0..300).map(|i| 1_202_400.0 + (i % 3) as f64).collect();
    let c = welch(&Stats::of(a), &Stats::of(b));
    assert!(!c.materially_different, "sub-1% difference flagged as material: t={}", c.t_statistic);
}