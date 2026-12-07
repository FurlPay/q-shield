//! The estimate must not be able to claim on-spend viability from a logical
//! circuit estimate. These tests pin that boundary.

use crate::*;

const PLATFORMS: [(&str, fn() -> HardwarePlatform); 2] = [
    (
        "fast/superconducting",
        HardwarePlatform::fast_superconducting,
    ),
    ("slow/neutral-atom", HardwarePlatform::slow_neutral_atom),
];

#[test]
fn no_hardware_profile_yields_a_viable_verdict() {
    for (name, make) in PLATFORMS {
        let hw = make();
        for primed in [true, false] {
            let v = on_spend_viability(&hw, primed);
            assert_eq!(v, SpendViability::Unverified, "{name} primed={primed}");
            assert!(!v.is_established(), "{name} must not be established");
        }
    }
}

#[test]
fn the_old_false_claim_is_unreachable() {
    // Regression: the previous implementation returned
    // on_spend_viable == true whenever the platform was fast-clock.
    // Selecting a fast clock must no longer produce a positive verdict.
    let fast = HardwarePlatform::fast_superconducting();
    let est = estimate_ecdlp_resources(256, CircuitVariant::LowGate, "secp256k1", &fast, true, 1);
    assert_eq!(est.on_spend_viable, SpendViability::Unverified);
    assert_ne!(est.on_spend_viable.label(), "VIABLE");
}

#[test]
fn a_logical_estimate_never_promotes_viability() {
    // Every field the logical model does produce may be populated; the verdict
    // must still be UNVERIFIED because the physical layer is absent.
    let fast = HardwarePlatform::fast_superconducting();
    let est = estimate_ecdlp_resources(256, CircuitVariant::LowGate, "secp256k1", &fast, true, 1);
    assert!(est.logical_qubits > 0);
    assert!(est.toffoli_gates > 0);
    assert_eq!(est.on_spend_viable, SpendViability::Unverified);
}

#[test]
fn viability_labels_are_distinct() {
    let labels = [
        SpendViability::Unverified.label(),
        SpendViability::NotViable.label(),
        SpendViability::Viable.label(),
    ];
    assert_eq!(labels, ["UNVERIFIED", "NOT_VIABLE", "VIABLE"]);
    assert!(!SpendViability::Unverified.is_established());
    assert!(SpendViability::NotViable.is_established());
    assert!(SpendViability::Viable.is_established());
}
