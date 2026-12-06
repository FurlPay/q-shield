#![forbid(unsafe_code)]

//! `qsec-orchestrator` — convert deterministic scanner hits into validated
//! findings, score them, and ingest them into append-only storage.
//!
//! Scanner output is always `Discovered` with `High` confidence: a pattern match
//! is evidence of usage, not proof of exploitability. Promotion to `Confirmed`
//! or `Verified` is a human or independent-review workflow.

use qsec_core::{
    AssetCriticality, Confidence, Exploitability, Exposure, FindingStatus, Product, QuantumRisk,
    now_rfc3339, sha256_hex,
};
use qsec_evidence::{Evidence, EvidenceCase, EvidenceProvenance, EvidenceReference};
use qsec_findings::{AssetKind, AssetRef, Finding};
use qsec_risk::{RiskInput, assess};
use qsec_storage::{JsonlStore, StoreError};
use qshield_crypto::ScanReport;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum OrchestratorError {
    #[error("evidence construction failed for '{rule_id}': {message}")]
    Evidence { rule_id: String, message: String },
    #[error("finding validation failed for '{id}': {message}")]
    Finding { id: String, message: String },
    #[error("lifecycle transition failed for '{id}': {message}")]
    Transition { id: String, message: String },
    #[error("source read failed for '{file}': {message}")]
    SourceRead { file: String, message: String },
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngestResult {
    pub new: usize,
    pub updated: usize,
    pub reopened: usize,
    pub stored: usize,
    pub alertable: Vec<String>,
}

/// Convert every scanner hit into a validated finding. The asset is the source
/// file; the evidence is the redacted snippet with a SHA-256 digest of both the
/// excerpt and the complete source artifact. Scanner output enters the
/// `EVIDENCE_COLLECTED` lifecycle state and can never self-advance to
/// `VALIDATED` or `DEMONSTRATED`.
pub fn findings_from_scan(
    report: &ScanReport,
    engagement_id: &str,
) -> Result<Vec<Finding>, OrchestratorError> {
    let mut findings = Vec::with_capacity(report.hits.len());
    for hit in &report.hits {
        let source_path = Path::new(&report.root).join(&hit.file);
        let source_bytes =
            std::fs::read(&source_path).map_err(|error| OrchestratorError::SourceRead {
                file: hit.file.clone(),
                message: error.to_string(),
            })?;
        let source_sha256 = sha256_hex(&source_bytes);
        let collected_at = now_rfc3339();
        let provenance = EvidenceProvenance::scanner(
            "qshield-crypto",
            env!("CARGO_PKG_VERSION"),
            &report.ruleset_version,
            format!("qshield scan {}", report.root),
            "qshield-crypto",
        );

        let criticality = match hit.quantum_risk {
            QuantumRisk::ShorBroken | QuantumRisk::ClassicallyBroken => AssetCriticality::High,
            QuantumRisk::GroverReduced | QuantumRisk::PqImplementedUnverified => {
                AssetCriticality::Medium
            }
            _ => AssetCriticality::Low,
        };
        let long_lived =
            hit.quantum_risk == QuantumRisk::ShorBroken || hit.tags.iter().any(|tag| tag == "hndl");
        let exposure = if hit.tags.iter().any(|tag| tag == "hndl") {
            Exposure::External
        } else {
            Exposure::Local
        };
        let risk = assess(&RiskInput {
            severity: hit.severity,
            confidence: Confidence::High,
            exploitability: Exploitability::NotDemonstrated,
            quantum_risk: hit.quantum_risk,
            criticality,
            exposure,
            long_lived_confidentiality: long_lived,
        });

        let mut finding = Finding::new(
            Product::QShield,
            "qshield-crypto",
            &hit.rule_id,
            &hit.title,
            &hit.category,
            AssetRef::new(AssetKind::SourceFile, hit.file.clone())
                .with_criticality(criticality)
                .with_exposure(exposure),
            hit.severity,
            Confidence::High,
            hit.quantum_risk,
            &hit.description,
            &hit.impact,
            &hit.remediation,
            engagement_id,
        )
        .with_location(&hit.file, hit.line, hit.column, &hit.snippet)
        .with_risk(risk.snapshot())
        .with_tag(format!("algorithm:{}", hit.algorithm))
        .with_tag(format!("family:{}", hit.family))
        .with_tag(format!("ruleset:{}", report.ruleset_version));
        for tag in &hit.tags {
            finding = finding.with_tag(tag.clone());
        }

        let evidence =
            Evidence::from_file_snippet(Path::new(&hit.file), hit.line, hit.column, &hit.snippet)
                .map_err(|error| OrchestratorError::Evidence {
                    rule_id: hit.rule_id.clone(),
                    message: error.to_string(),
                })?
                .bind_to_finding(&finding.id)
                .with_source_sha256(source_sha256.clone())
                .with_provenance(provenance)
                .with_confidence(Confidence::High);
        finding = finding.with_evidence(evidence);

        let mut case = EvidenceCase::collect(
            &finding.id,
            &finding.evidence,
            "qshield-crypto",
            &collected_at,
        )
        .map_err(|error| OrchestratorError::Evidence {
            rule_id: hit.rule_id.clone(),
            message: error.to_string(),
        })?;
        case.set_reproduction_reference(EvidenceReference::new(
            hit.file.clone(),
            source_sha256,
            "qshield-crypto",
            &collected_at,
        ));
        finding = finding.with_evidence_case(case);

        finding
            .validate()
            .map_err(|error| OrchestratorError::Finding {
                id: finding.id.clone(),
                message: error.to_string(),
            })?;
        findings.push(finding);
    }
    Ok(findings)
}

/// Ingest findings at the current time.
pub fn ingest(
    store: &mut JsonlStore,
    findings: Vec<Finding>,
) -> Result<IngestResult, OrchestratorError> {
    ingest_at(store, findings, &now_rfc3339())
}

/// Ingest findings with an explicit timestamp (for deterministic tests).
pub fn ingest_at(
    store: &mut JsonlStore,
    findings: Vec<Finding>,
    at: &str,
) -> Result<IngestResult, OrchestratorError> {
    let mut result = IngestResult::default();
    for finding in findings {
        finding
            .validate()
            .map_err(|error| OrchestratorError::Finding {
                id: finding.id.clone(),
                message: error.to_string(),
            })?;

        let existing = store
            .find_latest_by_fingerprint(&finding.fingerprint)
            .cloned();

        if let Some(existing) = existing {
            if existing.status.is_open() {
                let mut record = existing;
                if record.status == FindingStatus::Fixed {
                    record
                        .transition(
                            FindingStatus::Reopened,
                            "qshield-scanner",
                            "finding observed again after a recorded fix",
                            at,
                        )
                        .map_err(|error| OrchestratorError::Transition {
                            id: record.id.clone(),
                            message: error.to_string(),
                        })?;
                    result.reopened += 1;
                } else {
                    record.observe_again(at);
                    result.updated += 1;
                }
                if record.is_alertable() {
                    result.alertable.push(record.id.clone());
                }
                store.append(&record)?;
                result.stored += 1;
            } else {
                let mut record = existing;
                record
                    .transition(
                        FindingStatus::Reopened,
                        "qshield-scanner",
                        "finding observed again after resolution",
                        at,
                    )
                    .map_err(|error| OrchestratorError::Transition {
                        id: record.id.clone(),
                        message: error.to_string(),
                    })?;
                result.reopened += 1;
                store.append(&record)?;
                result.stored += 1;
            }
        } else {
            if finding.is_alertable() {
                result.alertable.push(finding.id.clone());
            }
            store.append(&finding)?;
            result.new += 1;
            result.stored += 1;
        }
    }
    Ok(result)
}

/// Convenience summary for CI logs.
pub fn summarize_ingest(result: &IngestResult) -> String {
    format!(
        "new={} updated={} reopened={} stored={} alertable={}",
        result.new,
        result.updated,
        result.reopened,
        result.stored,
        result.alertable.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use qsec_storage::JsonlStore;
    use qshield_crypto::{ScanConfig, scan_path};

    fn temp_root(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "qsec-orch-{name}-{}-{}",
            std::process::id(),
            qsec_core::now_millis()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temp dir");
        std::fs::canonicalize(&path).expect("canonical")
    }

    fn scan_fixture(root: &std::path::Path) -> ScanReport {
        std::fs::write(
            root.join("sign.ts"),
            b"const signature = secp256k1.sign(message, key);\nconst digest = sha256(data);\n",
        )
        .expect("write");
        scan_path(root, &ScanConfig::default()).expect("scan")
    }

    #[test]
    fn scan_hits_become_validated_findings_with_evidence_and_scores() {
        let root = temp_root("convert");
        let report = scan_fixture(&root);
        let findings = findings_from_scan(&report, "ENG-TEST").expect("convert");
        assert!(!findings.is_empty());
        for finding in &findings {
            finding.validate().expect("valid");
            assert_eq!(finding.product, Product::QShield);
            assert_eq!(finding.status, FindingStatus::Discovered);
            assert_eq!(finding.confidence, Confidence::High);
            assert!(!finding.evidence.is_empty());
            assert!(finding.risk.is_some());
            assert_eq!(finding.engagement_id, "ENG-TEST");
            finding
                .evidence_bundle()
                .expect("evidence bundle")
                .verify()
                .expect("sealed");
        }
        let secp = findings
            .iter()
            .find(|finding| finding.rule_id == "QS-CRYPTO-001")
            .expect("secp finding");
        assert_eq!(secp.quantum_risk, QuantumRisk::ShorBroken);
        assert_eq!(secp.exploitability, Exploitability::NotDemonstrated);
        assert!(secp.risk.as_ref().expect("risk").quantum_score >= 80);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn ingestion_deduplicates_and_counts_occurrences() {
        let root = temp_root("dedup");
        let report = scan_fixture(&root);
        let findings = findings_from_scan(&report, "ENG-TEST").expect("convert");
        let store_path = root.join("findings.jsonl");
        let mut store = JsonlStore::open(&store_path).expect("store");

        let first =
            ingest_at(&mut store, findings.clone(), "2026-12-06T20:00:00Z").expect("first ingest");
        assert_eq!(first.new, findings.len());
        assert_eq!(first.updated, 0);
        assert_eq!(store.record_count(), findings.len());

        let second =
            ingest_at(&mut store, findings, "2026-12-06T20:05:00Z").expect("second ingest");
        assert_eq!(second.new, 0);
        assert_eq!(second.updated, 2);
        assert_eq!(second.reopened, 0);
        assert_eq!(store.record_count(), 4);
        for finding in store.latest_findings() {
            assert_eq!(finding.occurrences, 2);
            assert_eq!(finding.last_seen_at, "2026-12-06T20:05:00Z");
        }
        store.verify().expect("chain");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn reappearing_finding_reopens_after_fix() {
        let root = temp_root("reopen");
        let report = scan_fixture(&root);
        let findings = findings_from_scan(&report, "ENG-TEST").expect("convert");
        let store_path = root.join("findings.jsonl");
        let mut store = JsonlStore::open(&store_path).expect("store");
        ingest_at(&mut store, findings.clone(), "2026-12-06T20:00:00Z").expect("ingest");

        let target_id = findings
            .iter()
            .find(|finding| finding.rule_id == "QS-CRYPTO-001")
            .expect("target")
            .id
            .clone();
        let mut fixed = store.get_latest(&target_id).expect("latest").clone();
        fixed.status = FindingStatus::Fixed;
        fixed.updated_at = "2026-12-06T21:00:00Z".to_string();
        store.append(&fixed).expect("append fixed");

        let result = ingest_at(&mut store, findings, "2026-12-06T22:00:00Z").expect("reingest");
        assert_eq!(result.reopened, 1);
        assert_eq!(result.updated, 1);
        let latest = store.get_latest(&target_id).expect("reopened");
        assert_eq!(latest.status, FindingStatus::Reopened);
        store.verify().expect("chain");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scanner_findings_are_not_alertable_until_confirmed() {
        let root = temp_root("alert");
        let report = scan_fixture(&root);
        let findings = findings_from_scan(&report, "ENG-TEST").expect("convert");
        assert!(findings.iter().all(|finding| !finding.is_alertable()));
        let _ = std::fs::remove_dir_all(&root);
    }
}
