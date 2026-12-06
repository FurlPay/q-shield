//! R2 acceptance tests: the validation CLI must invoke the real engine and
//! enforce fail-closed evidence controls.
#![forbid(unsafe_code)]

use qshield_cli::{CliError, run};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

fn temp_dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "qshield-r2-{name}-{}-{}",
        std::process::id(),
        qsec_core::now_millis()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("temp dir");
    path
}

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join(name)
        .display()
        .to_string()
}

/// Scan the clean fixture and return the report directory plus its findings.
fn scanned(name: &str) -> (PathBuf, Value) {
    let root = temp_dir(name);
    let reports = root.join("reports");
    let execution = run(&[
        "scan".to_string(),
        fixture("clean-service"),
        "--no-store".to_string(),
        "--out".to_string(),
        reports.display().to_string(),
        "--json".to_string(),
    ])
    .expect("scan");
    assert_eq!(execution.code, 0, "scan failed: {}", execution.stderr);
    let findings: Value = serde_json::from_str(
        &std::fs::read_to_string(reports.join("findings.json")).expect("read"),
    )
    .expect("parse");
    assert!(
        !findings["findings"].as_array().expect("array").is_empty(),
        "fixture must produce findings"
    );
    (reports, findings)
}

fn write_findings(path: &Path, findings: &Value) {
    std::fs::write(
        path,
        serde_json::to_string_pretty(findings).expect("serialise"),
    )
    .expect("write findings");
}

#[test]
fn validate_promotes_clean_fixture_findings() {
    let (reports, _) = scanned("promote");
    let out = reports.parent().expect("parent").join("validation");

    let execution = run(&[
        "validate".to_string(),
        reports.display().to_string(),
        "--out".to_string(),
        out.display().to_string(),
        "--json".to_string(),
    ])
    .expect("validate");
    assert_eq!(execution.code, 0, "validation failed: {}", execution.stdout);

    let document: Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("validation.json")).expect("read"))
            .expect("parse");
    assert_eq!(document["schema_version"], "qshield-validation-run/1.0");
    assert!(document["passed"].as_u64().expect("passed") > 0);
    assert_eq!(document["held"], 0);
    assert_eq!(document["rejected"], 0);
    let entries = document["findings"].as_array().expect("entries");
    for entry in entries {
        assert_eq!(entry["verdict"], "pass", "unexpected verdict: {entry}");
        let report = &entry["report"];
        assert_eq!(report["target"], "VALIDATED");
        assert_eq!(report["passed"], true);
        assert!(
            report["record_sha256"].as_str().expect("digest").len() == 64,
            "each report must be sealed"
        );
        assert_eq!(
            report["outcomes"].as_array().expect("outcomes").len(),
            17,
            "all seventeen rules must be evaluated"
        );
    }
}

#[test]
fn missing_evidence_case_is_held_not_rejected() {
    let (reports, mut findings) = scanned("hold");
    findings["findings"][0]
        .as_object_mut()
        .expect("object")
        .remove("evidence_case");
    let target = reports.join("findings.json");
    write_findings(&target, &findings);

    let execution = run(&[
        "validate".to_string(),
        target.display().to_string(),
        "--json".to_string(),
    ])
    .expect("validate");
    assert_eq!(execution.code, 5, "expected HOLD: {}", execution.stdout);
    let document: Value = serde_json::from_str(&execution.stdout).expect("parse");
    assert_eq!(document["rejected"], 0);
    assert!(document["held"].as_u64().expect("held") >= 1);
}

#[test]
fn tampered_evidence_is_rejected() {
    let (reports, mut findings) = scanned("tamper");
    findings["findings"][0]["evidence"][0]["excerpt"] = json!("tampered excerpt value");
    let target = reports.join("findings.json");
    write_findings(&target, &findings);

    let execution = run(&[
        "validate".to_string(),
        target.display().to_string(),
        "--json".to_string(),
    ])
    .expect("validate");
    assert_eq!(execution.code, 6, "expected REJECT: {}", execution.stdout);
    let document: Value = serde_json::from_str(&execution.stdout).expect("parse");
    assert!(document["rejected"].as_u64().expect("rejected") >= 1);
    assert!(
        execution.stdout.contains("evidence_integrity"),
        "the failing rule must be named: {}",
        execution.stdout
    );
}

#[test]
fn severity_escalation_is_rejected() {
    let (reports, mut findings) = scanned("severity");
    findings["findings"][0]["severity"] = json!("critical");
    let target = reports.join("findings.json");
    write_findings(&target, &findings);

    let execution = run(&[
        "validate".to_string(),
        target.display().to_string(),
        "--json".to_string(),
    ])
    .expect("validate");
    assert_eq!(execution.code, 6);
    assert!(
        execution.stdout.contains("severity_escalation"),
        "escalation must be named: {}",
        execution.stdout
    );
}

#[test]
fn quantum_escalation_is_rejected() {
    let (reports, mut findings) = scanned("quantum");
    findings["findings"][0]["quantum_risk"] = json!("SHOR_BROKEN");
    let target = reports.join("findings.json");
    write_findings(&target, &findings);

    let execution = run(&[
        "validate".to_string(),
        target.display().to_string(),
        "--json".to_string(),
    ])
    .expect("validate");
    assert_eq!(execution.code, 6);
    assert!(
        execution.stdout.contains("quantum_escalation"),
        "escalation must be named: {}",
        execution.stdout
    );
}

#[test]
fn no_promote_evaluates_without_mutating() {
    let (reports, _) = scanned("dryrun");
    let execution = run(&[
        "validate".to_string(),
        reports.display().to_string(),
        "--no-promote".to_string(),
        "--json".to_string(),
    ])
    .expect("validate");
    assert_eq!(execution.code, 0);
    let document: Value = serde_json::from_str(&execution.stdout).expect("parse");
    assert!(document["passed"].as_u64().expect("passed") > 0);
}

#[test]
fn audit_log_is_hash_chained_and_verifiable() {
    let root = temp_dir("audit");
    let reports = root.join("reports");
    let store = root.join("findings.jsonl");
    let audit = root.join("audit.jsonl");
    let execution = run(&[
        "scan".to_string(),
        fixture("clean-service"),
        "--store".to_string(),
        store.display().to_string(),
        "--out".to_string(),
        reports.display().to_string(),
        "--validate".to_string(),
        "--audit".to_string(),
        audit.display().to_string(),
        "--json".to_string(),
    ])
    .expect("scan --validate");
    assert_eq!(execution.code, 0, "{}", execution.stderr);
    assert!(audit.is_file(), "audit log must be written");

    let verification = run(&[
        "verify-chain".to_string(),
        audit.display().to_string(),
        "--json".to_string(),
    ])
    .expect("verify-chain");
    assert_eq!(verification.code, 0);
    let document: Value = serde_json::from_str(&verification.stdout).expect("parse");
    assert_eq!(document["kind"], "audit-log");
    assert_eq!(document["verified"], true);

    // Now break the chain and confirm it is detected.
    let content = std::fs::read_to_string(&audit).expect("read");
    let tampered = content.replacen("qshield-cli-validator", "impostor", 1);
    assert_ne!(content, tampered);
    std::fs::write(&audit, tampered).expect("write");
    assert!(run(&["verify-chain".to_string(), audit.display().to_string(),]).is_err());
}

#[test]
fn findings_store_chain_verifies_and_detects_tampering() {
    let root = temp_dir("store");
    let store = root.join("findings.jsonl");
    let reports = root.join("reports");
    run(&[
        "scan".to_string(),
        fixture("clean-service"),
        "--store".to_string(),
        store.display().to_string(),
        "--out".to_string(),
        reports.display().to_string(),
    ])
    .expect("scan");

    let verification = run(&[
        "verify-chain".to_string(),
        store.display().to_string(),
        "--json".to_string(),
    ])
    .expect("verify");
    assert_eq!(verification.code, 0);
    let document: Value = serde_json::from_str(&verification.stdout).expect("parse");
    assert_eq!(document["kind"], "findings-store");
    assert_eq!(document["verified"], true);

    // Whitespace is irrelevant because the chain hashes the canonical record;
    // a changed value must break it.
    let content = std::fs::read_to_string(&store).expect("read");
    let tampered = content.replacen(
        "\"severity\":\"informational\"",
        "\"severity\":\"critical\"",
        1,
    );
    assert_ne!(content, tampered, "expected a severity field to rewrite");
    std::fs::write(&store, tampered).expect("write");
    assert!(
        run(&["verify-chain".to_string(), store.display().to_string()]).is_err(),
        "an edited store record must fail verification"
    );
}

#[test]
fn secret_material_blocks_persistence() {
    let (reports, mut findings) = scanned("leak");
    findings["findings"][0]["evidence"][0]["excerpt"] =
        json!("const key = \"AKIAIOSFODNN7EXAMPLE\";");
    let target = reports.join("findings.json");
    write_findings(&target, &findings);

    match run(&["validate".to_string(), target.display().to_string()]) {
        Err(CliError::Report(message)) => {
            assert!(message.contains("unredacted credential"), "{message}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn validation_is_reproducible_in_its_verdicts() {
    let (reports, _) = scanned("determinism");
    let first = run(&[
        "validate".to_string(),
        reports.display().to_string(),
        "--json".to_string(),
    ])
    .expect("first");
    let second = run(&[
        "validate".to_string(),
        reports.display().to_string(),
        "--json".to_string(),
    ])
    .expect("second");
    assert_eq!(first.code, second.code);
    let a: Value = serde_json::from_str(&first.stdout).expect("parse");
    let b: Value = serde_json::from_str(&second.stdout).expect("parse");
    assert_eq!(a["passed"], b["passed"]);
    assert_eq!(a["held"], b["held"]);
    assert_eq!(a["rejected"], b["rejected"]);
    let verdicts = |value: &Value| -> Vec<String> {
        value["findings"]
            .as_array()
            .expect("entries")
            .iter()
            .map(|entry| {
                let mut text = entry["verdict"].as_str().unwrap_or_default().to_string();
                if let Some(report) = entry.get("report")
                    && let Some(outcomes) = report["outcomes"].as_array()
                {
                    for outcome in outcomes.iter().filter(|item| item["status"] == "failed") {
                        text.push(':');
                        text.push_str(outcome["rule"].as_str().unwrap_or_default());
                    }
                }
                text
            })
            .collect()
    };
    assert_eq!(
        verdicts(&a),
        verdicts(&b),
        "failed-rule sets must be stable"
    );
}
