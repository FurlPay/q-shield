use crate::severity::{FindingStatus, QuantumRiskClass, Severity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("required field '{0}' must not be empty")]
    EmptyField(&'static str),
    #[error(
        "unverified finding with confidence '{confidence}' cannot declare verification_status '{verification_status}'"
    )]
    UnverifiedStatusConflict {
        confidence: String,
        verification_status: String,
    },
    #[error("invalid verification_status '{0}'")]
    InvalidVerificationStatus(String),
    #[error("invalid current_exploitability '{0}'")]
    InvalidExploitability(String),
    #[error("fingerprint mismatch: expected {expected}, got {actual}")]
    FingerprintMismatch { expected: String, actual: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    #[default]
    VulnerabilityFinding,
    ReappearingVulnerability,
    CryptographicRegression,
    FormalVerificationFailure,
    FuzzCrashReproduced,
    DependencyCve,
    RemediationCompleted,
    IndependentVerificationPassed,
    ScannerFailure,
}

impl EventKind {
    pub const fn is_operational_or_regression_trigger(self) -> bool {
        matches!(
            self,
            Self::ReappearingVulnerability
                | Self::CryptographicRegression
                | Self::FormalVerificationFailure
                | Self::FuzzCrashReproduced
                | Self::DependencyCve
                | Self::ScannerFailure
        )
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::VulnerabilityFinding => "vulnerability_finding",
            Self::ReappearingVulnerability => "reappearing_vulnerability",
            Self::CryptographicRegression => "cryptographic_regression",
            Self::FormalVerificationFailure => "formal_verification_failure",
            Self::FuzzCrashReproduced => "fuzz_crash_reproduced",
            Self::DependencyCve => "dependency_cve",
            Self::RemediationCompleted => "remediation_completed",
            Self::IndependentVerificationPassed => "independent_verification_passed",
            Self::ScannerFailure => "scanner_failure",
        }
    }
}

/// Canonical vulnerability / security event record persisted in `findings.jsonl` and `findings.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingRecord {
    pub id: String,
    pub title: String,
    pub category: String,
    pub component: String,
    pub affected_version: String,
    pub severity: Severity,
    pub confidence: FindingStatus,
    #[serde(default)]
    pub cwe: Vec<String>,
    #[serde(default)]
    pub cve: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub reproduction: String,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default)]
    pub impact: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub regression_test: String,
    #[serde(default = "default_verification_status")]
    pub verification_status: String,
    #[serde(default = "default_scope")]
    pub authorization_scope: String,
    pub discovered_at: String,
    #[serde(default)]
    pub verified_at: Option<String>,
    #[serde(default)]
    pub event_kind: EventKind,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub acknowledged: bool,
    #[serde(default)]
    pub acknowledged_at: Option<String>,
    #[serde(default)]
    pub acknowledged_by: Option<String>,
    #[serde(default)]
    pub quantum_risk_class: QuantumRiskClass,
    #[serde(default = "default_exploitability")]
    pub current_exploitability: String,
    #[serde(default)]
    pub quantum_exposure: bool,
    #[serde(default = "default_human_approval")]
    pub human_approval_required: bool,
}

fn default_verification_status() -> String {
    "pending".to_string()
}

fn default_scope() -> String {
    "local-test-environment".to_string()
}

fn default_exploitability() -> String {
    "NOT_DEMONSTRATED".to_string()
}

fn default_human_approval() -> bool {
    true
}

impl FindingRecord {
    /// Deterministic cross-language SHA-256 fingerprint for deduplication across Rust & Python.
    pub fn compute_fingerprint(&self) -> String {
        let id_anchor = self
            .cve
            .as_deref()
            .filter(|c| !c.trim().is_empty())
            .or_else(|| self.cwe.first().map(String::as_str))
            .unwrap_or(self.id.as_str());
        let material = format!(
            "{}|{}|{}|{}",
            self.category.trim().to_ascii_lowercase(),
            self.component.trim().to_ascii_lowercase(),
            self.title.trim().to_ascii_lowercase(),
            id_anchor.trim().to_ascii_lowercase()
        );
        let digest = Sha256::digest(material.as_bytes());
        let mut hex = String::with_capacity(64);
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        hex
    }

    pub fn ensure_fingerprint(&mut self) {
        if self.fingerprint.trim().is_empty() {
            self.fingerprint = self.compute_fingerprint();
        }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.id.trim().is_empty() {
            return Err(ValidationError::EmptyField("id"));
        }
        if self.title.trim().is_empty() {
            return Err(ValidationError::EmptyField("title"));
        }
        if self.category.trim().is_empty() {
            return Err(ValidationError::EmptyField("category"));
        }
        if self.component.trim().is_empty() {
            return Err(ValidationError::EmptyField("component"));
        }
        if self.discovered_at.trim().is_empty() {
            return Err(ValidationError::EmptyField("discovered_at"));
        }

        let ver = self
            .verification_status
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' '], "_");
        let valid_verification = ver == "pending" || ver.parse::<FindingStatus>().is_ok();
        if !valid_verification {
            return Err(ValidationError::InvalidVerificationStatus(
                self.verification_status.clone(),
            ));
        }

        if self.confidence.is_unverified()
            && matches!(ver.as_str(), "confirmed" | "independently_verified")
        {
            return Err(ValidationError::UnverifiedStatusConflict {
                confidence: self.confidence.to_string(),
                verification_status: self.verification_status.clone(),
            });
        }

        if !self.current_exploitability.trim().is_empty()
            && !matches!(
                self.current_exploitability.trim(),
                "NOT_DEMONSTRATED" | "PRESENT_DAY_EXPLOITABLE" | "UNKNOWN"
            )
        {
            return Err(ValidationError::InvalidExploitability(
                self.current_exploitability.clone(),
            ));
        }

        if !self.fingerprint.trim().is_empty() {
            let expected = self.compute_fingerprint();
            if self.fingerprint != expected {
                return Err(ValidationError::FingerprintMismatch {
                    expected,
                    actual: self.fingerprint.clone(),
                });
            }
        }
        Ok(())
    }
}
