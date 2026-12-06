use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EnumParseError {
    #[error("invalid severity '{0}': expected one of critical, high, medium, low, informational")]
    InvalidSeverity(String),
    #[error("invalid finding status '{0}'")]
    InvalidStatus(String),
}

/// Controlled vulnerability / alert severity classification ordered by ascending urgency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Informational = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    pub const fn rank(self) -> u8 {
        self as u8
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub const fn is_immediate_email(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for Severity {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "informational" | "info" => Ok(Self::Informational),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(EnumParseError::InvalidSeverity(s.to_string())),
        }
    }
}

/// Controlled lifecycle and confidence states matching the Q-SHIELD findings schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Suspected,
    UnderInvestigation,
    Reproduced,
    Confirmed,
    RemediationProposed,
    Fixed,
    IndependentlyVerified,
    FalsePositive,
    NotReproducible,
}

impl FindingStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Suspected => "suspected",
            Self::UnderInvestigation => "under_investigation",
            Self::Reproduced => "reproduced",
            Self::Confirmed => "confirmed",
            Self::RemediationProposed => "remediation_proposed",
            Self::Fixed => "fixed",
            Self::IndependentlyVerified => "independently_verified",
            Self::FalsePositive => "false_positive",
            Self::NotReproducible => "not_reproducible",
        }
    }

    /// Only reproduced/confirmed/remediation_proposed findings may emit open vulnerability alerts.
    pub const fn is_confirmed_alert_eligible(self) -> bool {
        matches!(
            self,
            Self::Reproduced | Self::Confirmed | Self::RemediationProposed
        )
    }

    pub const fn is_unverified(self) -> bool {
        matches!(self, Self::Suspected | Self::UnderInvestigation)
    }

    pub const fn is_resolved(self) -> bool {
        matches!(self, Self::Fixed | Self::IndependentlyVerified)
    }

    pub const fn is_suppressed_terminal(self) -> bool {
        matches!(self, Self::FalsePositive | Self::NotReproducible)
    }
}

impl fmt::Display for FindingStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for FindingStatus {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match norm.as_str() {
            "suspected" => Ok(Self::Suspected),
            "under_investigation" => Ok(Self::UnderInvestigation),
            "reproduced" => Ok(Self::Reproduced),
            "confirmed" => Ok(Self::Confirmed),
            "remediation_proposed" => Ok(Self::RemediationProposed),
            "fixed" => Ok(Self::Fixed),
            "independently_verified" => Ok(Self::IndependentlyVerified),
            "false_positive" => Ok(Self::FalsePositive),
            "not_reproducible" => Ok(Self::NotReproducible),
            _ => Err(EnumParseError::InvalidStatus(s.to_string())),
        }
    }
}

/// Distinguishes present-day exploitable software flaws from theoretical future quantum exposure
/// and NIST IR 8547 migration states so ECC usage is never misclassified as active key compromise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuantumRiskClass {
    CriticalExploitable,
    HighCryptoRisk,
    QuantumVulnerable,
    QuantumExposure,
    PqcMigrationRequired,
    PqcReady,
    #[default]
    GeneralSecurity,
}

impl QuantumRiskClass {
    pub const fn label(self) -> &'static str {
        match self {
            Self::CriticalExploitable => "CRITICAL_EXPLOITABLE",
            Self::HighCryptoRisk => "HIGH_CRYPTO_RISK",
            Self::QuantumVulnerable => "QUANTUM_VULNERABLE",
            Self::QuantumExposure => "QUANTUM_EXPOSURE",
            Self::PqcMigrationRequired => "PQC_MIGRATION_REQUIRED",
            Self::PqcReady => "PQC_READY",
            Self::GeneralSecurity => "GENERAL_SECURITY",
        }
    }

    pub const fn is_theoretical_quantum_risk(self) -> bool {
        matches!(
            self,
            Self::QuantumVulnerable | Self::QuantumExposure | Self::PqcMigrationRequired
        )
    }
}

impl fmt::Display for QuantumRiskClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Redacts explicit secret values and common credential markers before writing logs or emails.
pub fn redact_secrets(input: &str, secrets: &[&str]) -> String {
    let mut out = input.to_string();
    for secret in secrets {
        if !secret.is_empty() && secret.len() >= 3 {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    for marker in [
        "QSHIELD_SMTP_PASSWORD=",
        "password=",
        "Authorization: Bearer ",
    ] {
        if let Some(idx) = out.find(marker) {
            let start = idx + marker.len();
            let tail = &out[start..];
            let end_rel = tail
                .find(|c: char| c.is_whitespace() || c == '&' || c == ';' || c == '"' || c == '\'')
                .unwrap_or(tail.len());
            out.replace_range(start..start + end_rel, "[REDACTED]");
        }
    }
    out
}

/// Masks an email address (e.g. `se***@domain.com`) for public logs and CI summaries.
pub fn mask_email(addr: &str) -> String {
    let trimmed = addr.trim();
    if let Some((local, domain)) = trimmed.split_once('@') {
        let prefix: String = local.chars().take(2).collect();
        format!("{prefix}***@{domain}")
    } else if trimmed.is_empty() {
        "<unconfigured>".to_string()
    } else {
        "[MASKED-RECIPIENT]".to_string()
    }
}
