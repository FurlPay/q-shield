#![forbid(unsafe_code)]

//! `qsec-alerts` — adapt normalized Q-SECURITY findings to the existing
//! `qshield-alerts` engine (SMTP + GitHub Actions summaries + fingerprint
//! deduplication).
//!
//! Conversion does not send anything. Delivery remains gated by
//! `qshield-alerts`, which suppresses suspected findings and requires confirmed
//! status before an immediate alert.

use qsec_core::{Confidence, FindingStatus, QuantumRisk, Severity};
use qsec_findings::Finding;
use qshield_alerts::{
    EventKind, FindingRecord, FindingStatus as AlertStatus, QuantumRiskClass,
    Severity as AlertSeverity,
};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AlertBridgeError {
    #[error("finding '{id}' is invalid for alert conversion: {message}")]
    InvalidFinding { id: String, message: String },
}

pub fn should_alert(finding: &Finding) -> bool {
    finding.is_alertable()
}

/// Convert a finding to the alert engine's canonical record. The record is
/// validated before it is returned; a conversion never silently upgrades
/// confidence or verification state.
pub fn to_alert_record(finding: &Finding) -> Result<FindingRecord, AlertBridgeError> {
    let mut record = FindingRecord {
        id: finding.id.clone(),
        title: finding.title.clone(),
        category: finding.category.clone(),
        component: finding.asset.identifier.clone(),
        affected_version: "unreported".to_string(),
        severity: map_severity(finding.severity),
        confidence: map_confidence(finding.confidence),
        cwe: finding
            .tags
            .iter()
            .filter(|tag| tag.to_ascii_uppercase().starts_with("CWE-"))
            .cloned()
            .collect(),
        cve: None,
        description: finding.description.clone(),
        reproduction: finding
            .location
            .as_ref()
            .map(|location| format!("{}:{}:{}", location.file, location.line, location.column))
            .unwrap_or_else(|| finding.asset.identifier.clone()),
        evidence: finding
            .evidence
            .iter()
            .map(|item| format!("{} ({})", item.source, item.locator))
            .collect(),
        impact: finding.impact.clone(),
        remediation: finding.remediation.clone(),
        regression_test: String::new(),
        verification_status: map_verification_status(finding.status).to_string(),
        authorization_scope: finding.engagement_id.clone(),
        discovered_at: finding.discovered_at.clone(),
        verified_at: (finding.status == FindingStatus::Verified)
            .then(|| finding.updated_at.clone()),
        event_kind: map_event_kind(finding.status),
        fingerprint: String::new(),
        acknowledged: false,
        acknowledged_at: None,
        acknowledged_by: None,
        quantum_risk_class: map_quantum_class(finding.quantum_risk),
        current_exploitability: finding.exploitability.label().to_string(),
        quantum_exposure: finding.quantum_risk.is_quantum_exposure(),
        human_approval_required: finding.product.is_offensive()
            || finding.severity == Severity::Critical,
    };
    record.ensure_fingerprint();
    record
        .validate()
        .map_err(|error| AlertBridgeError::InvalidFinding {
            id: finding.id.clone(),
            message: error.to_string(),
        })?;
    Ok(record)
}

fn map_severity(severity: Severity) -> AlertSeverity {
    match severity {
        Severity::Critical => AlertSeverity::Critical,
        Severity::High => AlertSeverity::High,
        Severity::Medium => AlertSeverity::Medium,
        Severity::Low => AlertSeverity::Low,
        Severity::Informational => AlertSeverity::Informational,
    }
}

fn map_confidence(confidence: Confidence) -> AlertStatus {
    match confidence {
        Confidence::Confirmed => AlertStatus::Confirmed,
        Confidence::High => AlertStatus::Reproduced,
        Confidence::Medium => AlertStatus::UnderInvestigation,
        Confidence::Low | Confidence::Suspected => AlertStatus::Suspected,
    }
}

fn map_verification_status(status: FindingStatus) -> &'static str {
    match status {
        FindingStatus::Discovered => "pending",
        FindingStatus::Triaged => "under_investigation",
        FindingStatus::Confirmed | FindingStatus::RemediationPlanned => "confirmed",
        FindingStatus::Fixed | FindingStatus::Closed => "fixed",
        FindingStatus::Verified => "independently_verified",
        FindingStatus::FalsePositive => "false_positive",
        FindingStatus::AcceptedRisk => "not_reproducible",
        FindingStatus::Reopened => "under_investigation",
    }
}

fn map_event_kind(status: FindingStatus) -> EventKind {
    match status {
        FindingStatus::Reopened => EventKind::ReappearingVulnerability,
        FindingStatus::Verified => EventKind::RemediationCompleted,
        _ => EventKind::VulnerabilityFinding,
    }
}

fn map_quantum_class(risk: QuantumRisk) -> QuantumRiskClass {
    match risk {
        QuantumRisk::ShorBroken => QuantumRiskClass::QuantumVulnerable,
        QuantumRisk::GroverReduced => QuantumRiskClass::QuantumExposure,
        QuantumRisk::PqImplementedUnverified | QuantumRisk::Unknown => {
            QuantumRiskClass::PqcMigrationRequired
        }
        QuantumRisk::HybridPq | QuantumRisk::PqAcceptable => QuantumRiskClass::PqcReady,
        QuantumRisk::ClassicallyBroken => QuantumRiskClass::HighCryptoRisk,
        QuantumRisk::NotApplicable => QuantumRiskClass::GeneralSecurity,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qsec_core::{AssetCriticality, Exploitability, Product};
    use qsec_evidence::{Evidence, EvidenceKind};
    use qsec_findings::{AssetKind, AssetRef};

    fn finding() -> Finding {
        let evidence = Evidence::from_snippet(
            EvidenceKind::FileSnippet,
            "src/sign.ts",
            "line 10",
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
            Severity::High,
            Confidence::High,
            QuantumRisk::ShorBroken,
            "secp256k1 is used.",
            "Future key recovery.",
            "Plan a verified hybrid migration.",
            "ENG-001",
        )
        .with_location("src/sign.ts", 10, 1, "secp256k1.sign(message, key)")
        .with_evidence(evidence)
    }

    #[test]
    fn conversion_validates_and_preserves_quantum_classification() {
        let record = to_alert_record(&finding()).expect("convert");
        record.validate().expect("valid");
        assert_eq!(record.severity, AlertSeverity::High);
        assert_eq!(
            record.quantum_risk_class,
            QuantumRiskClass::QuantumVulnerable
        );
        assert!(record.quantum_exposure);
        assert_eq!(record.current_exploitability, "NOT_DEMONSTRATED");
        assert_eq!(record.verification_status, "pending");
        assert!(!record.fingerprint.is_empty());
    }

    #[test]
    fn alerting_requires_confirmation() {
        let mut item = finding();
        assert!(!should_alert(&item));
        item.status = FindingStatus::Confirmed;
        assert!(should_alert(&item));
        let record = to_alert_record(&item).expect("convert");
        assert_eq!(record.verification_status, "confirmed");
    }

    #[test]
    fn suspected_findings_never_claim_confirmation() {
        let mut item = finding();
        item.confidence = Confidence::Suspected;
        item.status = FindingStatus::Discovered;
        let record = to_alert_record(&item).expect("convert");
        assert_eq!(record.confidence, AlertStatus::Suspected);
        assert_eq!(record.verification_status, "pending");
    }

    #[test]
    fn exploitability_labels_are_preserved() {
        let mut item = finding();
        item.exploitability = Exploitability::PresentDayExploitable;
        let record = to_alert_record(&item).expect("convert");
        assert_eq!(record.current_exploitability, "PRESENT_DAY_EXPLOITABLE");
    }
}
