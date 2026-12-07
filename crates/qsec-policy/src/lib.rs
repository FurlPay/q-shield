#![forbid(unsafe_code)]

//! `qsec-policy` — declarative execution and release policy.
//!
//! Policies decide whether a finding set blocks a release and which findings
//! are eligible for alerts. They do not authorize targets; that is the job of
//! `qsec-scope`, and no policy can widen a scope.

use qsec_core::{Product, Severity};
use qsec_findings::Finding;
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

pub const POLICY_SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("policy I/O error: {0}")]
    Io(String),
    #[error("policy JSON error: {0}")]
    Json(String),
    #[error("policy is invalid: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    Defensive,
    Research,
    OffensiveAuthorized,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub schema_version: String,
    pub id: String,
    pub description: String,
    pub mode: PolicyMode,
    pub allowed_products: Vec<Product>,
    pub fail_on: Severity,
    pub alert_min_severity: Severity,
    pub require_scope: bool,
    pub require_evidence_for_confirmation: bool,
    pub block_present_day_exploitable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseDecision {
    pub passed: bool,
    pub fail_on: Severity,
    pub highest_severity: Option<Severity>,
    pub blocker_ids: Vec<String>,
    pub reason: String,
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self, PolicyError> {
        let content =
            std::fs::read_to_string(path).map_err(|error| PolicyError::Io(error.to_string()))?;
        let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
        let policy: Self =
            serde_json::from_str(content).map_err(|error| PolicyError::Json(error.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(PolicyError::Invalid(format!(
                "unsupported schema_version '{}'",
                self.schema_version
            )));
        }
        if self.id.trim().is_empty() {
            return Err(PolicyError::Invalid("id must not be empty".to_string()));
        }
        if self.allowed_products.is_empty() {
            return Err(PolicyError::Invalid(
                "allowed_products must not be empty".to_string(),
            ));
        }
        if self.alert_min_severity < Severity::Medium {
            return Err(PolicyError::Invalid(
                "alert_min_severity below medium is not permitted".to_string(),
            ));
        }
        if self
            .allowed_products
            .iter()
            .any(|product| product.is_offensive())
            && !self.require_scope
        {
            return Err(PolicyError::Invalid(
                "offensive products require require_scope = true".to_string(),
            ));
        }
        Ok(())
    }

    pub fn allows(&self, product: Product) -> bool {
        self.allowed_products.contains(&product)
    }

    pub fn is_alert_eligible(&self, finding: &Finding) -> bool {
        finding.is_alertable() && finding.severity >= self.alert_min_severity
    }

    pub fn evaluate(&self, findings: &[Finding]) -> ReleaseDecision {
        let mut blockers = Vec::new();
        let mut highest: Option<Severity> = None;
        for finding in findings {
            if !finding.status.is_open() {
                continue;
            }
            highest =
                Some(highest.map_or(finding.severity, |current| current.max(finding.severity)));
            let severity_blocks = finding.severity >= self.fail_on;
            let exploitability_blocks = self.block_present_day_exploitable
                && finding.exploitability == qsec_core::Exploitability::PresentDayExploitable;
            if severity_blocks || exploitability_blocks {
                blockers.push(finding.id.clone());
            }
        }
        blockers.sort();
        blockers.dedup();
        let passed = blockers.is_empty();
        let reason = if passed {
            format!(
                "no open finding meets or exceeds the '{}' threshold",
                self.fail_on
            )
        } else {
            format!(
                "{} open finding(s) meet or exceed the '{}' threshold or violate present-day exploitability policy",
                blockers.len(),
                self.fail_on
            )
        };
        ReleaseDecision {
            passed,
            fail_on: self.fail_on,
            highest_severity: highest,
            blocker_ids: blockers,
            reason,
        }
    }
}

pub fn builtin_defensive() -> Policy {
    Policy {
        schema_version: POLICY_SCHEMA_VERSION.to_string(),
        id: "qsec-defensive-default".to_string(),
        description: "Default defensive policy: read-only inventory, evidence-backed confirmation, high-severity release gate.".to_string(),
        mode: PolicyMode::Defensive,
        allowed_products: vec![
            Product::QShield,
            Product::QThreat,
            Product::QExpose,
            Product::QBreak,
        ],
        fail_on: Severity::High,
        alert_min_severity: Severity::High,
        require_scope: false,
        require_evidence_for_confirmation: true,
        block_present_day_exploitable: true,
    }
}

pub fn builtin_research() -> Policy {
    Policy {
        schema_version: POLICY_SCHEMA_VERSION.to_string(),
        id: "qsec-research-default".to_string(),
        description: "Research policy: scoped experiments, critical-only release gate, present-day findings reported but not release-blocking by default.".to_string(),
        mode: PolicyMode::Research,
        allowed_products: vec![Product::QShield, Product::QBreak, Product::QExpose],
        fail_on: Severity::Critical,
        alert_min_severity: Severity::High,
        require_scope: true,
        require_evidence_for_confirmation: true,
        block_present_day_exploitable: false,
    }
}

pub fn builtin_offensive() -> Policy {
    Policy {
        schema_version: POLICY_SCHEMA_VERSION.to_string(),
        id: "qsec-offensive-authorized".to_string(),
        description: "Offensive policy: explicit authorization required, high-severity gate, present-day exploitation blocks release.".to_string(),
        mode: PolicyMode::OffensiveAuthorized,
        allowed_products: vec![
            Product::QShield,
            Product::QAttack,
            Product::QUnshield,
            Product::QBreach,
        ],
        fail_on: Severity::High,
        alert_min_severity: Severity::High,
        require_scope: true,
        require_evidence_for_confirmation: true,
        block_present_day_exploitable: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qsec_core::{AssetCriticality, Confidence, QuantumRisk};
    use qsec_evidence::{Evidence, EvidenceKind};
    use qsec_findings::{AssetKind, AssetRef};

    fn finding(severity: Severity) -> Finding {
        let evidence = Evidence::from_snippet(
            EvidenceKind::FileSnippet,
            "src/lib.rs",
            "line 1",
            "use rsa::RsaPrivateKey;",
        )
        .expect("evidence");
        Finding::new(
            Product::QShield,
            "qshield-crypto",
            "QS-CRYPTO-004",
            "RSA usage",
            "cryptographic",
            AssetRef::new(AssetKind::SourceFile, "src/lib.rs")
                .with_criticality(AssetCriticality::High),
            severity,
            Confidence::High,
            QuantumRisk::ShorBroken,
            "RSA is used.",
            "Quantum key recovery.",
            "Migrate with verification.",
            "ENG-001",
        )
        .with_location("src/lib.rs", 1, 1, "use rsa::RsaPrivateKey;")
        .with_evidence(evidence)
    }

    #[test]
    fn high_severity_blocks_release() {
        let policy = builtin_defensive();
        policy.validate().expect("valid");
        let decision = policy.evaluate(&[finding(Severity::High)]);
        assert!(!decision.passed);
        assert_eq!(decision.blocker_ids.len(), 1);
    }

    #[test]
    fn low_severity_does_not_block_default_policy() {
        let policy = builtin_defensive();
        let decision = policy.evaluate(&[finding(Severity::Low)]);
        assert!(decision.passed);
        assert!(decision.blocker_ids.is_empty());
    }

    #[test]
    fn resolved_findings_do_not_block() {
        let policy = builtin_defensive();
        let mut item = finding(Severity::Critical);
        item.status = qsec_core::FindingStatus::Fixed;
        assert!(!policy.evaluate(&[item.clone()]).passed);
        item.status = qsec_core::FindingStatus::Verified;
        assert!(policy.evaluate(&[item]).passed);
    }

    #[test]
    fn offensive_policy_requires_scope() {
        let mut policy = builtin_offensive();
        assert!(policy.require_scope);
        policy.require_scope = false;
        assert!(matches!(policy.validate(), Err(PolicyError::Invalid(_))));
    }

    #[test]
    fn policy_json_round_trip() {
        let policy = builtin_defensive();
        let json = serde_json::to_string(&policy).expect("serialize");
        let parsed: Policy = serde_json::from_str(&json).expect("parse");
        assert_eq!(policy, parsed);
    }

    #[test]
    fn utf8_bom_policy_file_loads() {
        let directory = std::env::temp_dir().join(format!(
            "qsec-policy-bom-{}-{}",
            std::process::id(),
            qsec_core::now_millis()
        ));
        std::fs::create_dir_all(&directory).expect("temp dir");
        let path = directory.join("policy.json");
        let json = serde_json::to_string(&builtin_defensive()).expect("serialize");
        std::fs::write(&path, format!("\u{feff}{json}")).expect("write");
        let loaded = Policy::load(&path).expect("load with BOM");
        assert_eq!(loaded.id, "qsec-defensive-default");
        let _ = std::fs::remove_dir_all(&directory);
    }
}
