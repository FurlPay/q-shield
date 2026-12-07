//! Coverage must never become a security score.

use qshield_chain::scorecard::*;

fn card_with(dims: &[Dimension]) -> Scorecard {
    let mut c = Scorecard::new("X", "test", ImplementationStatus::Implemented);
    for d in dims {
        c = c.with(Finding::measured(*d, "measured".to_string(), "test"));
    }
    c.sealed()
}

#[test]
fn full_coverage_does_not_imply_a_security_verdict() {
    // Measure every dimension EXCEPT security and implementation vulns.
    let skip = [
        Dimension::Security,
        Dimension::ImplementationVulnerabilities,
    ];
    let dims: Vec<Dimension> = Dimension::all()
        .into_iter()
        .filter(|d| !skip.contains(d))
        .collect();
    let card = card_with(&dims);
    assert_eq!(card.evidence_coverage().measured, 10);
    let r = card.ratings();
    assert_eq!(
        r.cryptographic_security.code(),
        "NOT_ASSESSED",
        "coverage must not produce a security verdict"
    );
    assert_eq!(r.implementation_security.code(), "NOT_ASSESSED");
}

#[test]
fn coverage_explicitly_refuses_to_be_a_score() {
    let c = card_with(&[Dimension::Signing, Dimension::Verification]);
    assert!(!c.evidence_coverage().is_security_score());
    assert_eq!(c.evidence_coverage().label(), "2/12");
}

#[test]
fn zero_coverage_yields_no_assessed_verdicts() {
    let card = Scorecard::new("Y", "t", ImplementationStatus::Implemented).sealed();
    let r = card.ratings();
    assert_eq!(r.assessment_completeness.measured, 0);
    assert_eq!(r.cryptographic_security.code(), "NOT_ASSESSED");
    assert_eq!(r.blockchain_integration.code(), "NOT_ASSESSED");
    assert_eq!(r.quantum_readiness.code(), "NOT_ASSESSED");
}

#[test]
fn an_unimplemented_subject_can_never_report_a_verdict() {
    let card = Scorecard::not_implemented("Z", "chain", "no code").sealed();
    let r = card.ratings();
    assert_eq!(r.implementation, ImplementationStatus::NotImplemented);
    assert_eq!(r.cryptographic_security.code(), "NOT_ASSESSED");
    assert_eq!(r.assessment_completeness.measured, 0);
}

#[test]
fn limitation_is_not_measured_evidence() {
    // A LIMITATION note must not inflate coverage.
    let mut c = Scorecard::new("L", "t", ImplementationStatus::Implemented);
    c = c.with(Finding::limitation(
        Dimension::QuantumResistance,
        "draft".to_string(),
    ));
    let card = c.sealed();
    assert_eq!(card.evidence_coverage().measured, 0);
    assert_eq!(card.ratings().quantum_readiness.code(), "NOT_READY");
}
