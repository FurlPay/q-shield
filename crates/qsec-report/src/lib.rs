#![forbid(unsafe_code)]

//! `qsec-report` — report generation for normalized findings.
//!
//! All formats are generated from the same validated finding set. SARIF output
//! preserves quantum classification and present-day exploitability as separate
//! properties so downstream consumers cannot accidentally merge them.

use qsec_core::{Severity, now_rfc3339};
use qsec_findings::Finding;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const REPORT_SCHEMA_VERSION: &str = "qsec-report/1.0";

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("report I/O error: {0}")]
    Io(String),
    #[error("report serialization error: {0}")]
    Json(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportSummary {
    pub total: usize,
    pub open: usize,
    pub alertable: usize,
    pub evidence_items: usize,
    pub by_severity: BTreeMap<String, usize>,
    pub by_status: BTreeMap<String, usize>,
    pub by_quantum_risk: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrittenReports {
    pub json: PathBuf,
    pub csv: PathBuf,
    pub sarif: PathBuf,
    pub markdown: PathBuf,
}

pub fn summarize(findings: &[Finding]) -> ReportSummary {
    let mut summary = ReportSummary {
        total: findings.len(),
        open: 0,
        alertable: 0,
        evidence_items: 0,
        by_severity: BTreeMap::new(),
        by_status: BTreeMap::new(),
        by_quantum_risk: BTreeMap::new(),
    };
    for finding in findings {
        if finding.status.is_open() {
            summary.open += 1;
        }
        if finding.is_alertable() {
            summary.alertable += 1;
        }
        summary.evidence_items += finding.evidence.len();
        *summary
            .by_severity
            .entry(finding.severity.label().to_string())
            .or_insert(0) += 1;
        *summary
            .by_status
            .entry(finding.status.label().to_string())
            .or_insert(0) += 1;
        *summary
            .by_quantum_risk
            .entry(finding.quantum_risk.label().to_string())
            .or_insert(0) += 1;
    }
    summary
}

pub fn to_json(findings: &[Finding]) -> Result<String, ReportError> {
    let value = json!({
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": now_rfc3339(),
        "summary": summarize(findings),
        "findings": findings,
    });
    serde_json::to_string_pretty(&value).map_err(|error| ReportError::Json(error.to_string()))
}

pub fn to_csv(findings: &[Finding]) -> String {
    let mut output = String::new();
    output.push_str(
        "id,product,module,rule_id,title,category,severity,confidence,status,quantum_risk,exploitability,asset_kind,asset_identifier,criticality,exposure,file,line,column,discovered_at,updated_at,occurrences,evidence_count,fingerprint,engagement_id\n",
    );
    for finding in findings {
        let location = finding.location.as_ref();
        let fields: Vec<String> = vec![
            finding.id.clone(),
            finding.product.label().to_string(),
            finding.module.clone(),
            finding.rule_id.clone(),
            finding.title.clone(),
            finding.category.clone(),
            finding.severity.label().to_string(),
            finding.confidence.label().to_string(),
            finding.status.label().to_string(),
            finding.quantum_risk.label().to_string(),
            finding.exploitability.label().to_string(),
            finding.asset.kind.label().to_string(),
            finding.asset.identifier.clone(),
            finding.asset.criticality.label().to_string(),
            finding.asset.exposure.label().to_string(),
            location.map(|value| value.file.clone()).unwrap_or_default(),
            location
                .map(|value| value.line.to_string())
                .unwrap_or_default(),
            location
                .map(|value| value.column.to_string())
                .unwrap_or_default(),
            finding.discovered_at.clone(),
            finding.updated_at.clone(),
            finding.occurrences.to_string(),
            finding.evidence.len().to_string(),
            finding.fingerprint.clone(),
            finding.engagement_id.clone(),
        ];
        let line = fields
            .iter()
            .map(|field| csv_escape(field))
            .collect::<Vec<_>>()
            .join(",");
        output.push_str(&line);
        output.push('\n');
    }
    output
}

pub fn to_sarif(findings: &[Finding]) -> Result<String, ReportError> {
    let mut rules: Vec<&Finding> = Vec::new();
    let mut seen_rules = std::collections::BTreeSet::new();
    for finding in findings {
        if seen_rules.insert(finding.rule_id.as_str()) {
            rules.push(finding);
        }
    }
    rules.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));

    let sarif_rules: Vec<Value> = rules
        .iter()
        .map(|finding| {
            json!({
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": { "text": finding.title },
                "fullDescription": { "text": finding.description },
                "help": { "text": finding.remediation },
                "defaultConfiguration": { "level": sarif_level(finding) },
                "properties": {
                    "qsec:algorithm": finding.tags.iter().find_map(|tag| tag.strip_prefix("needle:").map(str::to_string)).unwrap_or_default(),
                    "qsec:quantumRisk": finding.quantum_risk.label(),
                    "qsec:family": finding.category,
                }
            })
        })
        .collect();

    let rule_indexes: BTreeMap<&str, usize> = rules
        .iter()
        .enumerate()
        .map(|(index, finding)| (finding.rule_id.as_str(), index))
        .collect();

    let results: Vec<Value> = findings
        .iter()
        .map(|finding| {
            let mut properties = json!({
                "qsec:severity": finding.severity.label(),
                "qsec:confidence": finding.confidence.label(),
                "qsec:status": finding.status.label(),
                "qsec:quantumRisk": finding.quantum_risk.label(),
                "qsec:exploitability": finding.exploitability.label(),
                "qsec:evidenceCount": finding.evidence.len(),
                "qsec:occurrences": finding.occurrences,
                "qsec:assetKind": finding.asset.kind.label(),
                "qsec:assetIdentifier": finding.asset.identifier,
                "qsec:engagementId": finding.engagement_id,
            });
            if let Some(risk) = &finding.risk {
                properties["qsec:operationalScore"] = json!(risk.operational_score);
                properties["qsec:quantumScore"] = json!(risk.quantum_score);
                properties["qsec:quantumPlanning"] = json!(risk.quantum_planning.label());
            }

            let mut result = json!({
                "ruleId": finding.rule_id,
                "ruleIndex": rule_indexes.get(finding.rule_id.as_str()).copied().unwrap_or(0),
                "level": sarif_level(finding),
                "message": { "text": format!("{}: {}", finding.title, finding.description) },
                "partialFingerprints": { "qsecFindingId/v1": finding.id },
                "properties": properties,
            });

            if let Some(location) = &finding.location {
                result["locations"] = json!([{
                    "physicalLocation": {
                        "artifactLocation": { "uri": sarif_uri(&location.file) },
                        "region": {
                            "startLine": location.line.max(1),
                            "startColumn": location.column.max(1),
                            "snippet": { "text": location.snippet }
                        }
                    }
                }]);
            }

            if matches!(
                finding.status,
                qsec_core::FindingStatus::FalsePositive | qsec_core::FindingStatus::AcceptedRisk
            ) {
                result["suppressions"] = json!([{
                    "kind": "external",
                    "justification": finding
                        .false_positive_reason
                        .clone()
                        .unwrap_or_else(|| "suppressed by lifecycle status".to_string())
                }]);
            }
            result
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Q-SHIELD",
                    "informationUri": "https://github.com/FurlPay/q-shield",
                    "semanticVersion": env!("CARGO_PKG_VERSION"),
                    "rules": sarif_rules,
                }
            },
            "automationDetails": { "id": "qshield/crypto-inventory" },
            "results": results,
            "properties": {
                "qsec:generatedAt": now_rfc3339(),
                "qsec:quantumRiskSeparateFromExploitability": true,
                "qsec:evidenceSchema": "qsec-evidence/1.0",
            }
        }]
    });
    serde_json::to_string_pretty(&sarif).map_err(|error| ReportError::Json(error.to_string()))
}

pub fn to_markdown(findings: &[Finding], title: &str) -> String {
    let summary = summarize(findings);
    let mut output = String::new();
    let _ = writeln!(output, "# {title}\n");
    let _ = writeln!(
        output,
        "Generated: {}  \nFindings: {} ({} open, {} alertable, {} evidence items)\n",
        now_rfc3339(),
        summary.total,
        summary.open,
        summary.alertable,
        summary.evidence_items
    );

    let _ = writeln!(output, "## Summary\n");
    write_count_table(&mut output, "Severity", &summary.by_severity);
    write_count_table(&mut output, "Quantum risk", &summary.by_quantum_risk);
    write_count_table(&mut output, "Lifecycle status", &summary.by_status);

    let _ = writeln!(output, "## Findings\n");
    let _ = writeln!(
        output,
        "| ID | Severity | Quantum | Status | Rule | Asset | Title |"
    );
    let _ = writeln!(output, "|---|---|---|---|---|---|---|");
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| left.id.cmp(&right.id))
    });
    for finding in sorted.iter().take(250) {
        let location = finding
            .location
            .as_ref()
            .map(|location| format!("{}:{}", location.file, location.line))
            .unwrap_or_else(|| finding.asset.identifier.clone());
        let _ = writeln!(
            output,
            "| {} | {} | {} | {} | {} | {} | {} |",
            finding.id,
            finding.severity.label(),
            finding.quantum_risk.label(),
            finding.status.label(),
            finding.rule_id,
            escape_markdown(&location),
            escape_markdown(&finding.title)
        );
    }
    if sorted.len() > 250 {
        let _ = writeln!(
            output,
            "\n_Only the first 250 of {} findings are shown in this table; the JSON and CSV reports contain all findings._",
            sorted.len()
        );
    }

    let _ = writeln!(output, "\n## Evidence and limitations\n");
    let _ = writeln!(
        output,
        "- Every evidence item carries a SHA-256 digest of its stored, redacted excerpt; findings with confirmed status must include evidence."
    );
    let _ = writeln!(
        output,
        "- Quantum risk and present-day exploitability are separate fields. A `SHOR_BROKEN` classification is a migration requirement, not proof of an active vulnerability."
    );
    let _ = writeln!(
        output,
        "- Pattern matching identifies usage, not implementation correctness. PQ primitive names are marked `PQ_IMPLEMENTED_UNVERIFIED` until KAT, interoperability and downgrade tests are independently completed."
    );
    let _ = writeln!(
        output,
        "- Provider capabilities (KMS, HSM, MPC, identity providers, public blockchains) are outside this scanner's evidence and must be marked UNVERIFIED until separately tested."
    );
    output
}

pub fn write_all(
    directory: &Path,
    findings: &[Finding],
    title: &str,
) -> Result<WrittenReports, ReportError> {
    std::fs::create_dir_all(directory).map_err(|error| ReportError::Io(error.to_string()))?;
    let json_path = directory.join("findings.json");
    let csv_path = directory.join("findings.csv");
    let sarif_path = directory.join("findings.sarif");
    let markdown_path = directory.join("SUMMARY.md");

    std::fs::write(&json_path, to_json(findings)?)
        .map_err(|error| ReportError::Io(error.to_string()))?;
    std::fs::write(&csv_path, to_csv(findings))
        .map_err(|error| ReportError::Io(error.to_string()))?;
    std::fs::write(&sarif_path, to_sarif(findings)?)
        .map_err(|error| ReportError::Io(error.to_string()))?;
    std::fs::write(&markdown_path, to_markdown(findings, title))
        .map_err(|error| ReportError::Io(error.to_string()))?;

    Ok(WrittenReports {
        json: json_path,
        csv: csv_path,
        sarif: sarif_path,
        markdown: markdown_path,
    })
}

fn write_count_table(output: &mut String, heading: &str, counts: &BTreeMap<String, usize>) {
    let _ = writeln!(output, "### {heading}\n");
    let _ = writeln!(output, "| {heading} | Count |");
    let _ = writeln!(output, "|---|---|");
    for (key, count) in counts {
        let _ = writeln!(output, "| {key} | {count} |");
    }
    let _ = writeln!(output);
}

fn csv_escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn sarif_level(finding: &Finding) -> &'static str {
    if matches!(
        finding.status,
        qsec_core::FindingStatus::FalsePositive | qsec_core::FindingStatus::AcceptedRisk
    ) {
        return "none";
    }
    match finding.severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Informational => "note",
    }
}

fn sarif_uri(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    if normalized.len() > 1
        && normalized.as_bytes()[1] == b':'
        && normalized.as_bytes()[0].is_ascii_alphabetic()
    {
        format!("file:///{normalized}")
    } else {
        normalized
    }
}

fn escape_markdown(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use qsec_core::{AssetCriticality, Confidence, Product, QuantumRisk};
    use qsec_evidence::{Evidence, EvidenceKind};
    use qsec_findings::{AssetKind, AssetRef};

    fn finding(severity: Severity) -> Finding {
        let evidence = Evidence::from_snippet(
            EvidenceKind::FileSnippet,
            "src/sign.ts",
            "line 4",
            "secp256k1.sign(message, key)",
        )
        .expect("evidence");
        Finding::new(
            Product::QShield,
            "qshield-crypto",
            "QS-CRYPTO-001",
            "secp256k1 elliptic-curve cryptography",
            "cryptographic",
            AssetRef::new(AssetKind::SourceFile, "src/sign.ts")
                .with_criticality(AssetCriticality::High),
            severity,
            Confidence::High,
            QuantumRisk::ShorBroken,
            "secp256k1 is used for signing.",
            "Future key recovery is possible.",
            "Plan a verified hybrid migration.",
            "ENG-001",
        )
        .with_location("src/sign.ts", 4, 9, "secp256k1.sign(message, key)")
        .with_evidence(evidence)
    }

    #[test]
    fn summary_separates_quantum_and_lifecycle_counts() {
        let findings = vec![finding(Severity::High), finding(Severity::Critical)];
        let summary = summarize(&findings);
        assert_eq!(summary.total, 2);
        assert_eq!(summary.open, 2);
        assert_eq!(summary.evidence_items, 2);
        assert_eq!(summary.by_severity.get("high"), Some(&1));
        assert_eq!(summary.by_quantum_risk.get("SHOR_BROKEN"), Some(&2));
        assert_eq!(summary.by_status.get("discovered"), Some(&2));
    }

    #[test]
    fn json_report_contains_all_findings() {
        let output = to_json(&[finding(Severity::High)]).expect("json");
        let value: Value = serde_json::from_str(&output).expect("parse");
        assert_eq!(value["schema_version"], REPORT_SCHEMA_VERSION);
        assert_eq!(value["findings"].as_array().expect("array").len(), 1);
        assert_eq!(value["findings"][0]["quantum_risk"], "SHOR_BROKEN");
        assert_eq!(value["findings"][0]["exploitability"], "NOT_DEMONSTRATED");
    }

    #[test]
    fn csv_escapes_problem_fields() {
        let mut item = finding(Severity::High);
        item.title = "A title with, comma and \"quotes\"".to_string();
        let output = to_csv(&[item]);
        assert!(output.contains("\"A title with, comma and \"\"quotes\"\"\""));
        assert_eq!(output.lines().count(), 2);
    }

    #[test]
    fn sarif_is_2_1_0_with_separate_properties() {
        let output = to_sarif(&[finding(Severity::High)]).expect("sarif");
        let value: Value = serde_json::from_str(&output).expect("parse");
        assert_eq!(value["version"], "2.1.0");
        let run = &value["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "Q-SHIELD");
        assert_eq!(run["results"][0]["level"], "error");
        assert_eq!(
            run["results"][0]["properties"]["qsec:quantumRisk"],
            "SHOR_BROKEN"
        );
        assert_eq!(
            run["results"][0]["properties"]["qsec:exploitability"],
            "NOT_DEMONSTRATED"
        );
        assert_eq!(
            run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/sign.ts"
        );
    }

    #[test]
    fn markdown_states_limits_and_escapes_pipes() {
        let mut item = finding(Severity::High);
        item.title = "pipe | in title".to_string();
        let output = to_markdown(&[item], "Test Report");
        assert!(output.starts_with("# Test Report"));
        assert!(output.contains("not proof of an active vulnerability"));
        assert!(output.contains("pipe \\| in title"));
    }

    #[test]
    fn write_all_creates_four_artifacts() {
        let directory = std::env::temp_dir().join(format!(
            "qsec-report-{}-{}",
            std::process::id(),
            qsec_core::now_millis()
        ));
        let written = write_all(&directory, &[finding(Severity::High)], "Test").expect("write");
        for path in [
            &written.json,
            &written.csv,
            &written.sarif,
            &written.markdown,
        ] {
            assert!(path.exists(), "{} missing", path.display());
        }
        let _ = std::fs::remove_dir_all(&directory);
    }
}
