//! Regression and negative tests for the provenance-first ECDLP model.
//!
//! These pin the published anchors, the model-independence requirement, and the
//! fail-closed behaviour of every layer that has no bundled source.

use crate::ecdlp_model::*;

// ---- regression: published anchors are reproducible byte-for-byte ----

#[test]
fn modern_low_gate_anchor_matches_its_publication() {
    let (q, t) = modern_anchor(ModelId::Modern2026LowGate).unwrap();
    assert_eq!(*q.value(), 1450.0);
    assert_eq!(*t.value(), 70_000_000.0);
    assert_eq!(
        q.provenance().describe(),
        format!("{SRC_MODERN_2026} [abstract, n=256 LowGate variant]")
    );
}

#[test]
fn modern_low_qubit_anchor_matches_its_publication() {
    let (q, t) = modern_anchor(ModelId::Modern2026LowQubit).unwrap();
    assert_eq!(*q.value(), 1200.0);
    assert_eq!(*t.value(), 90_000_000.0);
}

#[test]
fn rwz2017_qubit_bound_reproduces_the_paper_at_256_bits() {
    // 9n + 2*ceil(log2 n) + 10 at n=256 -> 2304 + 16 + 10 = 2330.
    let q = rwz2017_logical_qubits(256);
    assert!((*q.value() - 2330.0).abs() < 1e-9);
    assert!(q.provenance().describe().contains("1706.06752"));
}

#[test]
fn rwz2017_small_fields_are_exact_integers() {
    for n in [128u32, 192, 224, 256, 384, 512] {
        let q = rwz2017_logical_qubits_raw(n);
        assert_eq!(q, q.round(), "bound must be integral at n={n}");
    }
}

// ---- the two models must never be merged ----

#[test]
fn each_model_reports_only_its_own_construction() {
    for m in [
        ModelId::Modern2026LowGate,
        ModelId::Modern2026LowQubit,
        ModelId::Rwz2017,
    ] {
        let r = logical_resources(m, 256);
        assert_eq!(r.model, m);
        assert_eq!(
            r.logical_qubits
                .provenance()
                .describe()
                .contains(m.source_id()),
            true
        );
        // No model may borrow another model's numbers.
        let others = [ModelId::Modern2026LowGate, ModelId::Modern2026LowQubit];
        if others.contains(&m) {
            let (q, _) = modern_anchor(m).unwrap();
            assert_eq!(*r.logical_qubits.value(), *q.value());
        }
    }
}

#[test]
fn modern_anchors_are_not_a_universal_scaling_law() {
    // Published at n=256 only. Off-basis use must degrade to EXTRAPOLATED.
    let at_256 = logical_resources(ModelId::Modern2026LowGate, 256);
    assert_eq!(at_256.status, EstimateStatus::Verified);
    let at_384 = logical_resources(ModelId::Modern2026LowGate, 384);
    assert_eq!(at_384.status, EstimateStatus::Extrapolated);
    assert!(
        at_384
            .caveats
            .iter()
            .any(|c| c.contains("published for n=256"))
    );
    // And it must not invent a scaled-up number.
    assert_eq!(*at_384.logical_qubits.value(), 1450.0);
}

// ---- fail closed: physical + feasibility ----

#[test]
fn physical_layer_fails_closed() {
    let p = physical_resources();
    assert_eq!(p.status, EstimateStatus::Unverified);
    assert!(p.physical_qubits.is_none(), "must not invent a qubit count");
    assert!(p.execution_time_secs.is_none(), "gates are not a duration");
    assert!(p.why_unverified.contains("NOT DERIVABLE"));
}

#[test]
fn on_spend_viability_is_unverified_not_true_or_false() {
    let f = attack_feasibility();
    assert_eq!(f.on_spend_viable, EstimateStatus::Unverified);
    assert_eq!(f.on_spend_viable.label(), "UNVERIFIED");
}

#[test]
fn a_full_report_never_collapses_into_one_verdict() {
    let r = report("secp256k1", 256, ModelId::Modern2026LowGate);
    assert_eq!(r.logical.status, EstimateStatus::Verified);
    assert_eq!(r.physical.status, EstimateStatus::Unverified);
    assert_eq!(r.feasibility.on_spend_viable, EstimateStatus::Unverified);
    // The logical layer being verified must never promote the others.
    assert!(r.logical.status != r.physical.status);
}

// ---- negative: assumptions are not evidence ----

#[test]
fn an_assumption_is_not_evidence() {
    let s = Sourced::assumed(320u64, "physical qubits = 320x logical");
    assert!(!s.is_evidence());
    assert!(s.provenance().describe().starts_with("ASSUMPTION"));
}

#[test]
fn citations_and_derivations_are_evidence() {
    assert!(Sourced::cited(1u64, "X", "y").is_evidence());
    assert!(Sourced::derived(1u64, "f", &["a"]).is_evidence());
}

#[test]
fn rwz2017_has_no_modern_anchor_and_must_not_borrow_one() {
    assert!(modern_anchor(ModelId::Rwz2017).is_none());
}

#[test]
fn depth_is_absent_rather_than_guessed() {
    for m in [
        ModelId::Modern2026LowGate,
        ModelId::Modern2026LowQubit,
        ModelId::Rwz2017,
    ] {
        assert!(logical_resources(m, 256).circuit_depth.is_none());
    }
}
// ---- structural: an unsourced number cannot be constructed at all ----

#[test]
fn sourced_has_no_plain_constructor() {
    // The guarantee is structural, not stylistic: `Sourced { value, .. }` is
    // rejected because the fields are private, and there is no `new`. This
    // test documents that a bare f64 cannot be smuggled into an estimate.
    let s = Sourced::cited(1.0_f64, SRC_MODERN_2026, "test");
    assert_eq!(*s.value(), 1.0);
}
