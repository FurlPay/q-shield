// Verifies that each present-day pattern family is reachable from real fixture
// files, and that detected secrets never survive into the report.
#![forbid(unsafe_code)]

use qshield_crypto::{ScanConfig, available_rule_count, scan_path};
use std::path::{Path, PathBuf};

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("vulnerable-patterns")
}

#[test]
fn every_pattern_family_is_detected_in_the_seeded_fixture() {
    let report = scan_path(&fixture(), &ScanConfig::default()).expect("scan");

    // One representative rule per family must fire.
    let expected = [
        ("QS-VULN-001", "aws key id"),
        ("QS-VULN-003", "github token"),
        ("QS-VULN-006", "pem block"),
        ("QS-VULN-007", "mnemonic"),
        ("QS-VULN-008", "password literal"),
        ("QS-VULN-011", "dynamic eval"),
        ("QS-VULN-012", "shell execution"),
        ("QS-VULN-013", "regex replace"),
        ("QS-VULN-014", "sql assembly"),
        ("QS-VULN-015", "html sink"),
        ("QS-VULN-017", "path traversal"),
        ("QS-VULN-018", "ssrf"),
        ("QS-VULN-019", "strcpy"),
        ("QS-VULN-020", "sprintf"),
        ("QS-VULN-021", "gets"),
        ("QS-VULN-022", "memcpy"),
        ("QS-VULN-023", "alloca"),
        ("QS-VULN-024", "format string"),
        ("QS-VULN-025", "unsafe block"),
        ("QS-VULN-026", "transmute"),
        ("QS-VULN-027", "static mut"),
        ("QS-VULN-028", "unwrap"),
        ("QS-VULN-029", "tls verify disabled"),
        ("QS-VULN-031", "invalid certs accepted"),
        ("QS-VULN-032", "jwt none"),
        ("QS-VULN-033", "jwt decode"),
        ("QS-VULN-034", "client identity header"),
        ("QS-VULN-036", "pickle/yaml load"),
        ("QS-VULN-041", "weak rng"),
        ("QS-VULN-045", "cache key"),
        ("QS-VULN-046", "32-bit position"),
        ("QS-VULN-048", "reissuance"),
        ("QS-VULN-049", "blinding"),
        ("QS-VULN-051", "version gate"),
        ("QS-VULN-052", "cors wildcard"),
        ("QS-VULN-054", "chmod 777"),
        ("QS-VULN-055", "bind all"),
        ("QS-VULN-056", "host key check off"),
        ("QS-VULN-057", "cli secret"),
        ("QS-VULN-059", "download and execute"),
        ("QS-VULN-060", "unverified download"),
    ];
    let mut missing = Vec::new();
    for (rule_id, label) in expected {
        if report.hits_for_rule(rule_id) == 0 {
            missing.push(format!("{rule_id} ({label})"));
        }
    }
    assert!(
        missing.is_empty(),
        "undetected pattern families: {missing:?}"
    );
    assert!(available_rule_count() >= 100);
}

#[test]
fn detected_secret_values_never_reach_the_report() {
    let report = scan_path(&fixture(), &ScanConfig::default()).expect("scan");
    let leaked: Vec<&str> = report
        .hits
        .iter()
        .flat_map(|hit| {
            [
                "AKIAIOSFODNN7EXAMPLE",
                "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345",
                "sk_live_51H8xkLmNoPqRsTuVwXyZ",
                "xoxb-1234567890-abcdefghijkl",
                "correct-horse-battery-staple",
                "hunter2",
                "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ",
            ]
            .into_iter()
            .filter(|needle| hit.snippet.contains(needle))
            .collect::<Vec<_>>()
        })
        .collect();
    assert!(leaked.is_empty(), "secret material leaked: {leaked:?}");
}

// Regression: leak #3 — a credential reached through an environment fallback
// (`AWS_SECRET_ACCESS_KEY || "value"`) was detected but the literal survived,
// because redaction only handled direct assignments. Secret-family rules now
// mask every string literal in the excerpt.
#[test]
fn fallback_expression_secret_is_masked() {
    let root = std::env::temp_dir().join(format!(
        "qshield-pattern-leak-{}-{}",
        std::process::id(),
        qsec_core::now_millis()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("temp dir");
    std::fs::write(
        root.join("cfg.ts"),
        b"export const awsSecret = process.env.AWS_SECRET_ACCESS_KEY || \"wJalrXUtnFEMIK7MDENGbPxRfiCY\";\n",
    )
    .expect("write");

    let report = scan_path(&root, &ScanConfig::default()).expect("scan");
    let hit = report
        .hits
        .iter()
        .find(|hit| hit.rule_id == "QS-VULN-002")
        .expect("aws secret field detected");
    assert!(
        !hit.snippet.contains("wJalrXUtnFEMIK7MDENGbPxRfiCY"),
        "secret literal leaked into the snippet: {}",
        hit.snippet
    );
    assert!(hit.tags.iter().any(|tag| tag == "redacted"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn seeded_fixture_findings_are_inventory_only() {
    let report = scan_path(&fixture(), &ScanConfig::default()).expect("scan");
    for hit in &report.hits {
        if hit.rule_id.starts_with("QS-VULN-") {
            assert_eq!(
                hit.quantum_risk,
                qsec_core::QuantumRisk::NotApplicable,
                "{} should not claim quantum risk",
                hit.rule_id
            );
        }
        assert!(
            hit.family != "secret" || hit.tags.iter().any(|tag| tag == "redacted"),
            "secret rule {} emitted an unredacted snippet",
            hit.rule_id
        );
    }
}
