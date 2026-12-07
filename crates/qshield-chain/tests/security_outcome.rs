//! A finding cannot claim more than its evidence supports.

use qshield_chain::scorecard::{Confidence, SecurityFinding, SecurityOutcome, Severity};

fn f(
    outcome: SecurityOutcome,
    confidence: Confidence,
    evidence: &str,
) -> Result<SecurityFinding, String> {
    SecurityFinding::new(
        "QSHIELD-TEST-001",
        "ML-DSA-44",
        "test",
        outcome,
        Severity::High,
        confidence,
        evidence,
    )
}

#[test]
fn a_finding_without_evidence_is_rejected() {
    assert!(f(SecurityOutcome::AtRisk, Confidence::Suspected, "").is_err());
    assert!(f(SecurityOutcome::AtRisk, Confidence::Suspected, "   ").is_err());
}

#[test]
fn vulnerable_requires_confirmed_confidence() {
    assert!(
        f(
            SecurityOutcome::Vulnerable,
            Confidence::Suspected,
            "flaky test"
        )
        .is_err()
    );
    assert!(
        f(
            SecurityOutcome::Vulnerable,
            Confidence::Confirmed,
            "forged sig accepted"
        )
        .is_ok()
    );
}

#[test]
fn vulnerable_requires_reproduction_and_severity() {
    let mut finding = f(
        SecurityOutcome::Vulnerable,
        Confidence::Confirmed,
        "sig accepted",
    )
    .expect("valid base finding");
    assert!(
        finding.validate().is_err(),
        "no reproduction must fail validation"
    );
    finding = finding.reproducible_with("cargo test -p qshield-chain sig_forgery");
    assert!(finding.validate().is_ok());
}

#[test]
fn passing_tests_are_not_a_security_proof() {
    // The honest outcome after passing tests is a scoped statement, and the
    // wildcard outcome must stay NOT_ASSESSED.
    let scope = f(
        SecurityOutcome::NoKnownIssueInTestedScope,
        Confidence::Confirmed,
        "5 negative tests pass",
    )
    .expect("scoped finding");
    assert_eq!(scope.outcome.code(), "NO_KNOWN_ISSUE_IN_TESTED_SCOPE");
    assert!(!scope.outcome.is_defect());
    assert_eq!(SecurityOutcome::NotAssessed.code(), "NOT_ASSESSED");
}

#[test]
fn outcomes_are_distinct_codes() {
    let all = [
        SecurityOutcome::Vulnerable,
        SecurityOutcome::AtRisk,
        SecurityOutcome::NoKnownIssueInTestedScope,
        SecurityOutcome::NotAssessed,
        SecurityOutcome::Inconclusive,
    ];
    let codes = all.iter().map(|o| o.code()).collect::<Vec<_>>();
    let uniq: std::collections::HashSet<_> = codes.iter().collect();
    assert_eq!(codes.len(), uniq.len());
}
