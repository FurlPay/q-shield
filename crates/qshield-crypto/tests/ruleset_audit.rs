// Rule-catalogue audit: the 100 rules are a security contract, so their IDs,
// metadata and severity assignment must be verifiable rather than assumed.
#![forbid(unsafe_code)]

use qsec_core::{QuantumRisk, Severity};
use qshield_crypto::available_rules;
use std::collections::HashSet;

fn crypto_rules() -> Vec<&'static qshield_crypto::rules::CryptoRule> {
    available_rules()
        .into_iter()
        .filter(|rule| rule.id.starts_with("QS-CRYPTO-"))
        .collect()
}

fn pattern_rules() -> Vec<&'static qshield_crypto::rules::CryptoRule> {
    available_rules()
        .into_iter()
        .filter(|rule| rule.id.starts_with("QS-VULN-"))
        .collect()
}

#[test]
fn the_catalogue_is_exactly_one_hundred_rules() {
    let all = available_rules();
    assert_eq!(all.len(), 100);
    assert_eq!(crypto_rules().len(), 40);
    assert_eq!(pattern_rules().len(), 60);
}

#[test]
fn rule_ids_are_unique_dense_and_namespaced() {
    let all = available_rules();
    let mut ids = HashSet::new();
    for rule in &all {
        assert!(ids.insert(rule.id), "duplicate rule id {}", rule.id);
    }

    for (prefix, expected_count) in [("QS-CRYPTO-", 40usize), ("QS-VULN-", 60)] {
        let mut numbers: Vec<u32> = all
            .iter()
            .filter(|rule| rule.id.starts_with(prefix))
            .map(|rule| {
                rule.id
                    .strip_prefix(prefix)
                    .expect("prefix")
                    .parse::<u32>()
                    .expect("numeric suffix")
            })
            .collect();
        numbers.sort_unstable();
        let expected: Vec<u32> = (1..=expected_count as u32).collect();
        assert_eq!(
            numbers, expected,
            "{prefix} ids must be dense 001..{expected_count:03}"
        );
    }
}

#[test]
fn every_rule_declares_complete_metadata() {
    for rule in available_rules() {
        assert!(!rule.title.trim().is_empty(), "{} has no title", rule.id);
        assert!(
            !rule.category.trim().is_empty(),
            "{} has no category",
            rule.id
        );
        assert!(!rule.family.trim().is_empty(), "{} has no family", rule.id);
        assert!(
            !rule.algorithm.trim().is_empty(),
            "{} has no algorithm",
            rule.id
        );
        assert!(
            !rule.description.trim().is_empty(),
            "{} has no description",
            rule.id
        );
        assert!(!rule.impact.trim().is_empty(), "{} has no impact", rule.id);
        assert!(
            !rule.remediation.trim().is_empty(),
            "{} has no remediation",
            rule.id
        );
        assert!(!rule.tags.is_empty(), "{} has no tags", rule.id);
        if rule.id.starts_with("QS-VULN-") {
            assert!(
                rule.tags.iter().any(|tag| tag.starts_with("cwe-")),
                "{} has no CWE tag",
                rule.id
            );
        }
        assert!(
            rule.max_hits_per_file >= 1,
            "{} has a zero hit cap",
            rule.id
        );
        assert!(!rule.needles.is_empty(), "{} has no needles", rule.id);
        for needle in rule.needles {
            assert!(!needle.is_empty(), "{} has an empty needle", rule.id);
            assert_eq!(
                *needle,
                needle.to_ascii_lowercase(),
                "{} has a non-lowercase needle '{needle}': matching is case-insensitive",
                rule.id
            );
        }
    }
}

#[test]
fn present_day_patterns_never_claim_quantum_risk() {
    for rule in pattern_rules() {
        assert_eq!(
            rule.quantum_risk,
            QuantumRisk::NotApplicable,
            "{} must not carry a quantum classification",
            rule.id
        );
        assert!(
            matches!(
                rule.severity,
                Severity::Low | Severity::Medium | Severity::High | Severity::Critical
            ),
            "{} has an inventory-only severity despite being a vulnerability pattern",
            rule.id
        );
    }
}

#[test]
fn severity_assignment_matches_impact_class() {
    // Secrets are exposure-equals-compromise, so none may be informational or
    // low. A time-limited JWT literal can honestly sit at medium; a durable
    // credential cannot.
    for rule in pattern_rules()
        .iter()
        .filter(|rule| rule.family == "secret")
    {
        assert!(
            rule.severity >= Severity::Medium,
            "secret rule {} is only '{}'",
            rule.id,
            rule.severity
        );
    }
    for id in [
        "QS-VULN-001",
        "QS-VULN-002",
        "QS-VULN-003",
        "QS-VULN-004",
        "QS-VULN-005",
        "QS-VULN-006",
        "QS-VULN-007",
        "QS-VULN-008",
    ] {
        let rule = available_rules()
            .into_iter()
            .find(|rule| rule.id == id)
            .expect("rule");
        assert!(
            rule.severity >= Severity::High,
            "durable credential {id} should be high or critical"
        );
    }
    // Memory-corruption primitives that are trivially reachable stay critical/high.
    for id in ["QS-VULN-019", "QS-VULN-020", "QS-VULN-021", "QS-VULN-024"] {
        let rule = available_rules()
            .into_iter()
            .find(|rule| rule.id == id)
            .expect("rule");
        assert!(
            rule.severity >= Severity::High,
            "{id} should be high or critical"
        );
    }
    // Nothing in the present-day set may be reduced to informational noise.
    for rule in pattern_rules() {
        assert!(
            rule.severity >= Severity::Low,
            "{} is informational; pattern hits must carry actionable severity",
            rule.id
        );
    }
}

#[test]
fn no_needle_is_shared_by_two_rules_in_the_same_family() {
    // Two rules in one family with an identical needle would double-report the
    // same line, inflating counts without adding signal.
    let mut seen: HashSet<(&str, &str)> = HashSet::new();
    for rule in available_rules() {
        for needle in rule.needles {
            assert!(
                seen.insert((rule.family, needle)),
                "needle '{needle}' is duplicated inside family '{}'",
                rule.family
            );
        }
    }
}
