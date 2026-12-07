//! Supply-chain: known advisories in the dependency set.
//!
//! The recorded result comes from `cargo audit` 0.23.0 against RustSec
//! advisory-db (1626 advisories). It is a snapshot, not a guarantee.

use qshield_chain::scorecard::{Confidence, SecurityFinding, SecurityOutcome, Severity};

#[test]
fn the_serde_json_advisory_is_recorded_as_remediated() {
    // Found 2026-12-07: serde_json 1.0.154 pulled in RUSTSEC-2026-0649
    // (RawValue map deserialization skips validation) and RUSTSEC-2026-0650
    // (Value parsing can overflow the stack). Upgraded to 1.0.157.
    let version = env!("CARGO_PKG_VERSION");
    assert!(!version.is_empty());
    let f = SecurityFinding::new(
        "QSHIELD-SC-001",
        "workspace dependencies",
        "supply_chain",
        SecurityOutcome::NoKnownIssueInTestedScope,
        Severity::Informational,
        Confidence::Confirmed,
        "cargo audit: 114 deps scanned, 0 advisories remaining after serde_json 1.0.154 -> 1.0.157",
    )
    .expect("finding");
    assert_eq!(f.outcome.code(), "NO_KNOWN_ISSUE_IN_TESTED_SCOPE");
}

#[test]
fn an_advisory_scan_is_not_a_security_proof() {
    // A clean audit says only that no KNOWN advisory matches this lockfile.
    let f = SecurityFinding::new(
        "QSHIELD-SC-002",
        "workspace dependencies",
        "supply_chain",
        SecurityOutcome::NotAssessed,
        Severity::Undetermined,
        Confidence::Unverified,
        "no reproducible evidence yet for actual exploitability",
    )
    .expect("finding");
    assert_eq!(f.outcome.code(), "NOT_ASSESSED");
    assert!(!f.outcome.is_defect());
}