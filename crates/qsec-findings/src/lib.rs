#![forbid(unsafe_code)]

//! `qsec-findings` — the normalized finding contract shared by all Q-SECURITY
//! products.
//!
//! The model keeps four concepts distinct:
//! - severity (business/technical impact),
//! - confidence (strength of evidence),
//! - lifecycle status (human workflow),
//! - quantum exposure and present-day exploitability.
//!
//! Validation refuses to let a suspected finding claim confirmation, and refuses
//! verification without evidence. A scanner can therefore create findings but
//! cannot self-certify them.

use qsec_core::{
    AssetCriticality, Confidence, Exploitability, Exposure, FindingStatus, Product, QuantumRisk,
    RiskSnapshot, Severity, now_rfc3339, sha256_hex, stable_id,
};
use qsec_evidence::{
    Evidence, EvidenceBundle, EvidenceCase, EvidenceError, EvidenceLifecycle,
    EvidenceValidationStatus,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FindingError {
    #[error("required field '{0}' must not be empty")]
    EmptyField(&'static str),
    #[error("suspected findings cannot be marked '{0}'")]
    UnverifiedConfirmation(String),
    #[error("status '{0}' requires at least one evidence item")]
    EvidenceRequired(String),
    #[error("verified findings require confirmed confidence")]
    VerificationRequiresConfirmedConfidence,
    #[error("false positives require a reason")]
    FalsePositiveReasonRequired,
    #[error("invalid lifecycle transition: {from} -> {to}")]
    InvalidTransition { from: String, to: String },
    #[error("fingerprint mismatch: expected {expected}, got {actual}")]
    FingerprintMismatch { expected: String, actual: String },
    #[error("history tail status '{tail}' does not match finding status '{status}'")]
    HistoryMismatch { tail: String, status: String },
    #[error("evidence case '{case_id}' does not belong to finding '{finding_id}'")]
    EvidenceCaseMismatch { case_id: String, finding_id: String },
    #[error("evidence case references evidence '{0}' that is not attached to the finding")]
    MissingCaseEvidence(String),
    #[error("evidence '{id}' is not bound to finding '{finding_id}'")]
    UnboundEvidence { id: String, finding_id: String },
    #[error("evidence '{id}' is not independently validated while the case is {state}")]
    UnvalidatedEvidence { id: String, state: String },
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    SourceFile,
    Dependency,
    Configuration,
    Endpoint,
    TlsEndpoint,
    Wallet,
    SmartContract,
    OnChainAddress,
    CloudResource,
    IdentityProvider,
    Repository,
    Other,
}

impl AssetKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::SourceFile => "source_file",
            Self::Dependency => "dependency",
            Self::Configuration => "configuration",
            Self::Endpoint => "endpoint",
            Self::TlsEndpoint => "tls_endpoint",
            Self::Wallet => "wallet",
            Self::SmartContract => "smart_contract",
            Self::OnChainAddress => "on_chain_address",
            Self::CloudResource => "cloud_resource",
            Self::IdentityProvider => "identity_provider",
            Self::Repository => "repository",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetRef {
    pub kind: AssetKind,
    pub identifier: String,
    #[serde(default)]
    pub criticality: AssetCriticality,
    #[serde(default)]
    pub exposure: Exposure,
}

impl AssetRef {
    pub fn new(kind: AssetKind, identifier: impl Into<String>) -> Self {
        Self {
            kind,
            identifier: identifier.into(),
            criticality: AssetCriticality::Medium,
            exposure: Exposure::Local,
        }
    }

    pub fn with_criticality(mut self, criticality: AssetCriticality) -> Self {
        self.criticality = criticality;
        self
    }

    pub fn with_exposure(mut self, exposure: Exposure) -> Self {
        self.exposure = exposure;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub file: String,
    pub line: usize,
    pub column: usize,
    /// Redacted source excerpt retained for human review.
    pub snippet: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusChange {
    pub from: FindingStatus,
    pub to: FindingStatus,
    pub actor: String,
    pub reason: String,
    pub at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub product: Product,
    pub module: String,
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub asset: AssetRef,
    #[serde(default)]
    pub location: Option<Location>,
    pub severity: Severity,
    pub confidence: Confidence,
    pub status: FindingStatus,
    pub quantum_risk: QuantumRisk,
    #[serde(default)]
    pub exploitability: Exploitability,
    pub description: String,
    pub impact: String,
    pub remediation: String,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    pub engagement_id: String,
    pub discovered_at: String,
    pub updated_at: String,
    pub last_seen_at: String,
    #[serde(default = "default_occurrences")]
    pub occurrences: u32,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub history: Vec<StatusChange>,
    #[serde(default)]
    pub false_positive_reason: Option<String>,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub risk: Option<RiskSnapshot>,
    /// QSEC-02 versioned evidence lifecycle. `None` only for legacy findings
    /// created before the lifecycle existed; such findings fail validation
    /// closed rather than being treated as validated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_case: Option<EvidenceCase>,
}

fn default_occurrences() -> u32 {
    1
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        product: Product,
        module: impl Into<String>,
        rule_id: impl Into<String>,
        title: impl Into<String>,
        category: impl Into<String>,
        asset: AssetRef,
        severity: Severity,
        confidence: Confidence,
        quantum_risk: QuantumRisk,
        description: impl Into<String>,
        impact: impl Into<String>,
        remediation: impl Into<String>,
        engagement_id: impl Into<String>,
    ) -> Self {
        let module = module.into();
        let rule_id = rule_id.into();
        let fingerprint = compute_fingerprint(product, &module, &rule_id, &asset, None);
        let id = stable_id(
            product.id_prefix(),
            &[
                "finding",
                &module,
                &rule_id,
                &asset.identifier,
                &fingerprint,
            ],
        );
        let timestamp = now_rfc3339();
        Self {
            id,
            product,
            module,
            rule_id,
            title: title.into(),
            category: category.into(),
            asset,
            location: None,
            severity,
            confidence,
            status: FindingStatus::Discovered,
            quantum_risk,
            exploitability: Exploitability::NotDemonstrated,
            description: description.into(),
            impact: impact.into(),
            remediation: remediation.into(),
            evidence: Vec::new(),
            engagement_id: engagement_id.into(),
            discovered_at: timestamp.clone(),
            updated_at: timestamp.clone(),
            last_seen_at: timestamp,
            occurrences: 1,
            owner: None,
            tags: Vec::new(),
            history: Vec::new(),
            false_positive_reason: None,
            fingerprint,
            risk: None,
            evidence_case: None,
        }
    }

    pub fn with_location(
        mut self,
        file: impl Into<String>,
        line: usize,
        column: usize,
        snippet: &str,
    ) -> Self {
        let (snippet, _) = qsec_core::redact_excerpt(snippet.trim());
        self.location = Some(Location {
            file: file.into(),
            line,
            column,
            snippet,
        });
        self.refresh_identity();
        self
    }

    pub fn with_evidence(mut self, evidence: Evidence) -> Self {
        self.evidence.push(evidence);
        self
    }

    /// Attach a hash-sealed evidence case. The binding is checked by
    /// [`Finding::validate`] so a case cannot be attached to the wrong finding.
    pub fn with_evidence_case(mut self, case: EvidenceCase) -> Self {
        self.evidence_case = Some(case);
        self
    }

    pub fn evidence_lifecycle(&self) -> Option<EvidenceLifecycle> {
        self.evidence_case.as_ref().map(|case| case.state)
    }

    pub fn is_independently_validated(&self) -> bool {
        self.evidence_case
            .as_ref()
            .is_some_and(|case| case.state.is_independently_validated())
    }

    pub fn with_exploitability(mut self, exploitability: Exploitability) -> Self {
        self.exploitability = exploitability;
        self
    }

    pub fn with_risk(mut self, risk: RiskSnapshot) -> Self {
        self.risk = Some(risk);
        self
    }

    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.push(tag.into());
        self
    }

    pub fn with_owner(mut self, owner: impl Into<String>) -> Self {
        self.owner = Some(owner.into());
        self
    }

    /// Recompute the fingerprint and ID after identity-bearing fields change.
    /// Line numbers are intentionally excluded so code motion does not create a
    /// new finding.
    pub fn refresh_identity(&mut self) {
        self.fingerprint = compute_fingerprint(
            self.product,
            &self.module,
            &self.rule_id,
            &self.asset,
            self.location
                .as_ref()
                .map(|location| location.snippet.as_str()),
        );
        self.id = stable_id(
            self.product.id_prefix(),
            &[
                "finding",
                &self.module,
                &self.rule_id,
                &self.asset.identifier,
                &self.fingerprint,
            ],
        );
    }

    pub fn compute_fingerprint(&self) -> String {
        compute_fingerprint(
            self.product,
            &self.module,
            &self.rule_id,
            &self.asset,
            self.location
                .as_ref()
                .map(|location| location.snippet.as_str()),
        )
    }

    pub fn validate(&self) -> Result<(), FindingError> {
        for (value, name) in [
            (self.id.as_str(), "id"),
            (self.module.as_str(), "module"),
            (self.rule_id.as_str(), "rule_id"),
            (self.title.as_str(), "title"),
            (self.category.as_str(), "category"),
            (self.asset.identifier.as_str(), "asset.identifier"),
            (self.engagement_id.as_str(), "engagement_id"),
            (self.discovered_at.as_str(), "discovered_at"),
        ] {
            if value.trim().is_empty() {
                return Err(FindingError::EmptyField(name));
            }
        }

        if self.occurrences == 0 {
            return Err(FindingError::EmptyField("occurrences"));
        }

        if self.confidence.is_unverified()
            && matches!(
                self.status,
                FindingStatus::Confirmed | FindingStatus::Verified
            )
        {
            return Err(FindingError::UnverifiedConfirmation(
                self.status.label().to_string(),
            ));
        }

        if matches!(
            self.status,
            FindingStatus::Confirmed
                | FindingStatus::RemediationPlanned
                | FindingStatus::Fixed
                | FindingStatus::Verified
        ) && self.evidence.is_empty()
        {
            return Err(FindingError::EvidenceRequired(
                self.status.label().to_string(),
            ));
        }

        if self.status == FindingStatus::Verified && self.confidence != Confidence::Confirmed {
            return Err(FindingError::VerificationRequiresConfirmedConfidence);
        }

        if self.status == FindingStatus::FalsePositive
            && self
                .false_positive_reason
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
        {
            return Err(FindingError::FalsePositiveReasonRequired);
        }

        if let Some(tail) = self.history.last()
            && tail.to != self.status
        {
            return Err(FindingError::HistoryMismatch {
                tail: tail.to.label().to_string(),
                status: self.status.label().to_string(),
            });
        }

        let expected = self.compute_fingerprint();
        if !self.fingerprint.is_empty() && self.fingerprint != expected {
            return Err(FindingError::FingerprintMismatch {
                expected,
                actual: self.fingerprint.clone(),
            });
        }

        for item in &self.evidence {
            item.verify()?;
        }

        if let Some(case) = &self.evidence_case {
            case.verify()?;
            if case.finding_id != self.id {
                return Err(FindingError::EvidenceCaseMismatch {
                    case_id: case.case_id.clone(),
                    finding_id: self.id.clone(),
                });
            }
            let attached: std::collections::BTreeSet<&str> =
                self.evidence.iter().map(|item| item.id.as_str()).collect();
            for evidence_id in &case.evidence_ids {
                if !attached.contains(evidence_id.as_str()) {
                    return Err(FindingError::MissingCaseEvidence(evidence_id.clone()));
                }
            }
            for item in &self.evidence {
                if item.finding_id != self.id {
                    return Err(FindingError::UnboundEvidence {
                        id: item.id.clone(),
                        finding_id: self.id.clone(),
                    });
                }
                item.verify_record()?;
                if case.state.is_independently_validated()
                    && item.validation_status != EvidenceValidationStatus::Validated
                {
                    return Err(FindingError::UnvalidatedEvidence {
                        id: item.id.clone(),
                        state: case.state.label().to_string(),
                    });
                }
            }
        }

        Ok(())
    }

    /// Move the finding through the lifecycle. Rejected transitions leave the
    /// finding unchanged.
    pub fn transition(
        &mut self,
        next: FindingStatus,
        actor: impl Into<String>,
        reason: impl Into<String>,
        at: impl Into<String>,
    ) -> Result<(), FindingError> {
        let actor = actor.into();
        let reason = reason.into();
        if self.status == next {
            return Err(FindingError::InvalidTransition {
                from: self.status.label().to_string(),
                to: next.label().to_string(),
            });
        }
        if !self.status.can_transition_to(next) {
            return Err(FindingError::InvalidTransition {
                from: self.status.label().to_string(),
                to: next.label().to_string(),
            });
        }
        if matches!(next, FindingStatus::Confirmed | FindingStatus::Verified)
            && self.confidence.is_unverified()
        {
            return Err(FindingError::UnverifiedConfirmation(
                next.label().to_string(),
            ));
        }
        if matches!(
            next,
            FindingStatus::Confirmed
                | FindingStatus::RemediationPlanned
                | FindingStatus::Fixed
                | FindingStatus::Verified
        ) && self.evidence.is_empty()
        {
            return Err(FindingError::EvidenceRequired(next.label().to_string()));
        }
        if next == FindingStatus::Verified && self.confidence != Confidence::Confirmed {
            return Err(FindingError::VerificationRequiresConfirmedConfidence);
        }
        if next == FindingStatus::FalsePositive && reason.trim().is_empty() {
            return Err(FindingError::FalsePositiveReasonRequired);
        }

        let previous = self.status;
        let at = at.into();
        self.status = next;
        self.updated_at = at.clone();
        if next == FindingStatus::FalsePositive {
            self.false_positive_reason = Some(reason.clone());
        }
        if next == FindingStatus::Reopened {
            self.false_positive_reason = None;
        }
        self.history.push(StatusChange {
            from: previous,
            to: next,
            actor,
            reason,
            at,
        });
        Ok(())
    }

    /// A finding may trigger an immediate alert only when it is confirmed, high
    /// or critical, backed by evidence, not marked as a false positive, and its
    /// attached evidence case has passed independent validation. Legacy findings
    /// without a case keep the previous behavior; new scanner findings cannot be
    /// alerted on unvalidated evidence.
    pub fn is_alertable(&self) -> bool {
        let evidence_validated = self
            .evidence_case
            .as_ref()
            .is_none_or(|case| case.state.is_independently_validated());
        self.status.is_confirmed()
            && self.severity.is_alert_eligible()
            && self.confidence >= Confidence::High
            && !self.evidence.is_empty()
            && evidence_validated
    }

    pub fn evidence_bundle(&self) -> Result<EvidenceBundle, FindingError> {
        EvidenceBundle::seal(self.evidence.clone()).map_err(FindingError::Evidence)
    }

    /// Mark that the same finding was observed again without changing its
    /// lifecycle state.
    pub fn observe_again(&mut self, at: impl Into<String>) {
        self.occurrences = self.occurrences.saturating_add(1);
        self.last_seen_at = at.into();
    }
}

fn compute_fingerprint(
    product: Product,
    module: &str,
    rule_id: &str,
    asset: &AssetRef,
    snippet: Option<&str>,
) -> String {
    let normalized_snippet = snippet
        .map(normalize_whitespace)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let material = format!(
        "{}|{}|{}|{}|{}|{}",
        product.label(),
        module.trim().to_ascii_lowercase(),
        rule_id.trim().to_ascii_lowercase(),
        asset.kind.label(),
        asset.identifier.trim().to_ascii_lowercase(),
        normalized_snippet
    );
    sha256_hex(material.as_bytes())
}

fn normalize_whitespace(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use qsec_evidence::EvidenceKind;

    fn build() -> Finding {
        let evidence = Evidence::from_snippet(
            EvidenceKind::FileSnippet,
            "src/sign.ts",
            "line 10",
            "const sig = secp256k1.sign(msg, key);",
        )
        .expect("evidence");
        Finding::new(
            Product::QShield,
            "qshield-crypto",
            "QS-CRYPTO-001",
            "secp256k1 public-key cryptography",
            "cryptographic",
            AssetRef::new(AssetKind::SourceFile, "src/sign.ts"),
            Severity::High,
            Confidence::High,
            QuantumRisk::ShorBroken,
            "secp256k1 is used.",
            "Shor's algorithm can recover the private key from a public key.",
            "Plan hybrid ML-DSA migration; do not claim PQ security yet.",
            "ENG-TEST",
        )
        .with_location(
            "src/sign.ts",
            10,
            1,
            "const sig = secp256k1.sign(msg, key);",
        )
        .with_evidence(evidence)
    }

    #[test]
    fn identity_is_stable_across_line_motion_and_whitespace() {
        let first = build();
        let second = build().with_location(
            "src/sign.ts",
            99,
            2,
            "const  sig  =  secp256k1.sign(msg, key);",
        );
        assert_eq!(first.id, second.id);
        assert_eq!(first.fingerprint, second.fingerprint);
    }

    #[test]
    fn new_finding_is_valid_but_not_alertable() {
        let finding = build();
        finding.validate().expect("valid");
        assert_eq!(finding.status, FindingStatus::Discovered);
        assert!(!finding.is_alertable());
    }

    #[test]
    fn confirmed_finding_requires_evidence_and_confidence() {
        let mut finding = build();
        finding
            .transition(
                FindingStatus::Triaged,
                "analyst",
                "initial review",
                "2026-12-06T18:00:00Z",
            )
            .expect("triage");
        finding
            .transition(
                FindingStatus::Confirmed,
                "analyst",
                "pattern reproduced",
                "2026-12-06T18:05:00Z",
            )
            .expect("confirm");
        assert!(finding.validate().is_ok());
        assert!(finding.is_alertable());

        let mut unverified = build();
        unverified.confidence = Confidence::Suspected;
        assert!(matches!(
            unverified.transition(
                FindingStatus::Confirmed,
                "scanner",
                "automatic",
                "2026-12-06T18:06:00Z"
            ),
            Err(FindingError::UnverifiedConfirmation(_))
        ));
    }

    #[test]
    fn verified_requires_confirmed_confidence() {
        let mut finding = build();
        for (next, actor, reason) in [
            (FindingStatus::Triaged, "analyst", "review"),
            (FindingStatus::Confirmed, "analyst", "reproduced"),
            (FindingStatus::Fixed, "engineer", "migrated"),
        ] {
            finding
                .transition(next, actor, reason, "2026-12-06T18:10:00Z")
                .expect("transition");
        }
        assert!(matches!(
            finding.transition(
                FindingStatus::Verified,
                "reviewer",
                "retested",
                "2026-12-06T18:20:00Z"
            ),
            Err(FindingError::VerificationRequiresConfirmedConfidence)
        ));
    }

    #[test]
    fn false_positive_requires_reason() {
        let mut finding = build();
        assert!(matches!(
            finding.transition(
                FindingStatus::FalsePositive,
                "analyst",
                "  ",
                "2026-12-06T18:30:00Z"
            ),
            Err(FindingError::FalsePositiveReasonRequired)
        ));
        finding
            .transition(
                FindingStatus::FalsePositive,
                "analyst",
                "test fixture only",
                "2026-12-06T18:31:00Z",
            )
            .expect("false positive with reason");
        finding.validate().expect("valid false positive");
    }

    #[test]
    fn tampered_evidence_invalidates_finding() {
        let mut finding = build();
        finding.evidence[0].excerpt.push_str(" tampered");
        assert!(finding.validate().is_err());
    }

    #[test]
    fn occurrences_increment_without_lifecycle_change() {
        let mut finding = build();
        finding.observe_again("2026-12-06T19:00:00Z");
        assert_eq!(finding.occurrences, 2);
        assert_eq!(finding.last_seen_at, "2026-12-06T19:00:00Z");
        assert_eq!(finding.status, FindingStatus::Discovered);
    }
}
