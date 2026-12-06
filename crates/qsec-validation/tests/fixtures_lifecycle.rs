#![forbid(unsafe_code)]

//! Integration coverage for QSEC-02 using the repository's safe fixtures.
//!
//! These tests drive the real pipeline — `qshield-crypto` scan →
//! `qsec-orchestrator` finding + evidence case → `qsec-validation` lifecycle —
//! against the intentionally vulnerable `fixtures/vulnerable-dapp` tree and the
//! clean `fixtures/clean-service` negative control. Nothing here executes a
//! vulnerability: every fixture is inert source text inspected lexically.

use qsec_core::{Exploitability, FindingStatus, now_rfc3339, parse_rfc3339_millis};
use qsec_evidence::{EvidenceLifecycle, EvidenceReference};
use qsec_findings::Finding;
use qsec_orchestrator::findings_from_scan;
use qsec_validation::{
    RuleId, VALIDATION_SCHEMA_VERSION, ValidationError, ValidationReport, Validator,
    ValidatorPolicy,
};
use qshield_crypto::{ScanConfig, scan_path};
use std::path::{Path, PathBuf};

const REVIEWER: &str = "reviewer@example.test";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join(name)
}

fn scan_fixture(name: &str) -> Vec<Finding> {
    let root = fixture(name);
    assert!(root.is_dir(), "missing fixture at {}", root.display());
    let report = scan_path(&root, &ScanConfig::default()).expect("scan");
    findings_from_scan(&report, "ENG-QSEC-02").expect("findings")
}

fn reference(name: &str) -> EvidenceReference {
    EvidenceReference::new(name, "c".repeat(64), REVIEWER, now_rfc3339())
}

#[test]
fn vulnerable_fixture_starts_at_evidence_collected_and_is_not_validated() {
    let findings = scan_fixture("vulnerable-dapp");
    assert!(!findings.is_empty(), "vulnerable fixture must produce hits");

    let validator = Validator::default();
    for finding in &findings {
        finding
            .validate()
            .expect("scanner finding is structurally valid");
        assert_eq!(finding.status, FindingStatus::Discovered);
        assert_eq!(finding.exploitability, Exploitability::NotDemonstrated);
        assert!(!finding.is_alertable());
        assert_eq!(
            finding.evidence_lifecycle(),
            Some(EvidenceLifecycle::EvidenceCollected)
        );
        let report = validator.evaluate(
            &finding.clone(),
            EvidenceLifecycle::Validated,
            REVIEWER,
            &now_rfc3339(),
            "independent review",
        );
        assert_eq!(report.outcomes.len(), RuleId::ALL.len());
        assert!(
            report.passed,
            "unexpected rejection for {}: {}",
            finding.id,
            report.summary()
        );
    }
}

#[test]
fn clean_fixture_never_yields_a_demonstrated_finding() {
    let findings = scan_fixture("clean-service");
    for finding in &findings {
        assert_eq!(finding.exploitability, Exploitability::NotDemonstrated);
        assert!(!finding.is_alertable());
        assert_ne!(
            finding.evidence_lifecycle(),
            Some(EvidenceLifecycle::Validated)
        );
        assert_ne!(
            finding.evidence_lifecycle(),
            Some(EvidenceLifecycle::Demonstrated)
        );
    }
}

#[test]
fn full_lifecycle_from_a_real_scan_reaches_remediated() {
    let findings = scan_fixture("vulnerable-dapp");
    let mut finding = findings.first().expect("at least one finding").clone();
    let validator = Validator::default();
    let at = now_rfc3339();

    validator
        .advance(
            &mut finding,
            EvidenceLifecycle::Validated,
            REVIEWER,
            &at,
            "deterministic checks passed on a controlled fixture",
        )
        .expect("validate");
    assert_eq!(finding.status, FindingStatus::Confirmed);
    assert_eq!(finding.exploitability, Exploitability::NotDemonstrated);

    let case = finding.evidence_case.as_mut().expect("case");
    case.set_reproduction_reference(reference("repro/fixture-run.json"));
    case.set_verification_reference(reference("verify/fixture-run.json"));
    validator
        .advance(
            &mut finding,
            EvidenceLifecycle::Demonstrated,
            REVIEWER,
            &at,
            "controlled reproduction evidenced",
        )
        .expect("demonstrate");
    assert_eq!(
        finding.exploitability,
        Exploitability::PresentDayExploitable
    );

    finding
        .evidence_case
        .as_mut()
        .expect("case")
        .set_remediation_reference(reference("remediation/fixture.patch"));
    validator
        .advance(
            &mut finding,
            EvidenceLifecycle::Remediated,
            "engineer@example.test",
            &at,
            "patch applied and regression re-tested",
        )
        .expect("remediate");

    assert_eq!(finding.status, FindingStatus::Verified);
    assert_eq!(
        finding.evidence_case.as_ref().expect("case").state,
        EvidenceLifecycle::Remediated
    );
    finding.validate().expect("final postcondition");
}

#[test]
fn serialized_finding_round_trips_and_detects_excerpt_tampering() {
    let mut finding = scan_fixture("vulnerable-dapp")
        .into_iter()
        .next()
        .expect("finding");
    let original = serde_json::to_string(&finding).expect("serialize");

    let reloaded: Finding = serde_json::from_str(&original).expect("deserialize");
    assert_eq!(reloaded.id, finding.id);
    reloaded.validate().expect("round-trip is valid");

    let tampered = original.replacen(
        finding.evidence[0].excerpt.as_str(),
        "tampered-excerpt-value",
        1,
    );
    assert_ne!(tampered, original, "fixture excerpt must appear verbatim");
    let tampered_finding: Finding = serde_json::from_str(&tampered).expect("deserialize");
    assert!(
        tampered_finding.validate().is_err(),
        "a modified excerpt must fail evidence verification"
    );

    finding.evidence[0].excerpt = "tampered-excerpt-value".to_string();
    assert!(finding.validate().is_err());
}

#[test]
fn stale_fixture_evidence_is_refused_with_a_full_report() {
    let mut finding = scan_fixture("vulnerable-dapp")
        .into_iter()
        .next()
        .expect("finding");
    for item in &mut finding.evidence {
        item.captured_at = "2026-01-01T00:00:00Z".to_string();
        item.seal_record();
    }
    let validator = Validator::default();
    let error = validator
        .advance(
            &mut finding,
            EvidenceLifecycle::Validated,
            REVIEWER,
            &now_rfc3339(),
            "stale evidence",
        )
        .expect_err("stale evidence must be refused");
    let ValidationError::Hold { report, .. } = error else {
        panic!("stale evidence must be held, not rejected");
    };
    assert!(!report.passed);
    assert!(
        report
            .failed_rules()
            .any(|outcome| outcome.rule == RuleId::EvidenceFreshness)
    );
    report.verify().expect("rejection report is sealed");
    assert_eq!(finding.status, FindingStatus::Discovered);
}

#[test]
fn false_positive_from_a_clean_scan_is_rejected_with_a_reason() {
    let mut finding = scan_fixture("vulnerable-dapp")
        .into_iter()
        .next()
        .expect("finding");
    let validator = Validator::default();
    validator
        .advance(
            &mut finding,
            EvidenceLifecycle::Rejected,
            REVIEWER,
            &now_rfc3339(),
            "lexical match only; not reachable from an untrusted entry point",
        )
        .expect("reject");
    assert_eq!(finding.status, FindingStatus::FalsePositive);
    assert_eq!(
        finding.evidence_case.as_ref().expect("case").state,
        EvidenceLifecycle::Rejected
    );
    finding.validate().expect("rejected finding is still valid");
}

#[test]
fn report_is_reproducible_for_identical_inputs() {
    let finding = scan_fixture("vulnerable-dapp")
        .into_iter()
        .next()
        .expect("finding");
    let validator = Validator::default();
    let at = "2026-12-06T20:00:00Z";
    let first = validator.evaluate(&finding, EvidenceLifecycle::Validated, REVIEWER, at, "ok");
    let second = validator.evaluate(&finding, EvidenceLifecycle::Validated, REVIEWER, at, "ok");
    assert_eq!(first, second);
    assert_eq!(
        serde_json::to_string(&first).expect("json"),
        serde_json::to_string(&second).expect("json")
    );

    let later = validator.evaluate(
        &finding,
        EvidenceLifecycle::Validated,
        REVIEWER,
        "2026-12-06T20:00:01Z",
        "ok",
    );
    assert_ne!(first.report_id, later.report_id);
}

#[test]
fn policy_relaxation_is_explicit_and_still_requires_integrity() {
    let mut finding = scan_fixture("vulnerable-dapp")
        .into_iter()
        .next()
        .expect("finding");
    let at = "2026-12-06T20:00:00Z";
    let relaxed = Validator::new(ValidatorPolicy {
        max_evidence_age_seconds: 0,
        max_clock_skew_seconds: 0,
        require_provenance: false,
        require_independent_origin: false,
        require_fresh_evidence: false,
        require_claim_bounds: false,
    });
    // Freshness, provenance and origin become not-applicable, clearly labelled.
    let report = relaxed.evaluate(&finding, EvidenceLifecycle::Validated, REVIEWER, at, "ok");
    assert!(
        report
            .outcomes
            .iter()
            .any(|outcome| outcome.rule == RuleId::EvidenceFreshness
                && outcome.status == qsec_validation::RuleStatus::NotApplicable)
    );

    finding.evidence[0].excerpt.push_str(" tampered");
    let tampered = relaxed.evaluate(&finding, EvidenceLifecycle::Validated, REVIEWER, at, "ok");
    assert!(
        tampered
            .failed_rules()
            .any(|outcome| outcome.rule == RuleId::EvidenceIntegrity),
        "integrity can never be disabled by policy"
    );
}

#[test]
fn report_schema_contract_matches_the_rust_type() {
    let finding = scan_fixture("vulnerable-dapp")
        .into_iter()
        .next()
        .expect("finding");
    let report = Validator::default().evaluate(
        &finding,
        EvidenceLifecycle::Validated,
        REVIEWER,
        "2026-12-06T20:00:00Z",
        "ok",
    );
    let value = serde_json::to_value(&report).expect("serialize");
    for key in [
        "schema_version",
        "report_id",
        "finding_id",
        "case_id",
        "product",
        "validator",
        "validated_at",
        "target",
        "passed",
        "outcomes",
        "record_sha256",
    ] {
        assert!(value.get(key).is_some(), "report is missing '{key}'");
    }
    assert_eq!(value["schema_version"], VALIDATION_SCHEMA_VERSION);
    assert_eq!(value["target"], "VALIDATED");

    let reloaded: ValidationReport = serde_json::from_value(value).expect("deserialize");
    reloaded
        .verify()
        .expect("sealed report verifies after round-trip");

    // The timestamp contract is UTC-only; a local offset must be refused.
    let parsed = parse_rfc3339_millis(&report.validated_at).expect("RFC 3339 UTC");
    assert_eq!(
        qsec_core::rfc3339_from_millis(parsed),
        report.validated_at,
        "timestamp round-trips through Unix milliseconds"
    );
    assert_eq!(parse_rfc3339_millis("2026-12-06T20:00:00+05:30"), None);
}

#[test]
fn committed_schemas_document_the_lifecycle_contract() {
    let schemas = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("schemas");

    let case_schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(schemas.join("qsec-evidence-case.schema.json"))
            .expect("evidence case schema"),
    )
    .expect("valid json");
    let states = case_schema["properties"]["state"]["enum"]
        .as_array()
        .expect("state enum");
    let labels: Vec<&str> = states.iter().filter_map(|value| value.as_str()).collect();
    for expected in [
        "DISCOVERED",
        "EVIDENCE_COLLECTED",
        "VALIDATED",
        "DEMONSTRATED",
        "REMEDIATED",
        "REJECTED",
    ] {
        assert!(labels.contains(&expected), "schema is missing {expected}");
    }

    let report_schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(schemas.join("qsec-validation-report.schema.json"))
            .expect("validation report schema"),
    )
    .expect("valid json");
    let rules = report_schema["$defs"]["rule_id"]["enum"]
        .as_array()
        .expect("rule enum");
    assert_eq!(rules.len(), RuleId::ALL.len());
}
