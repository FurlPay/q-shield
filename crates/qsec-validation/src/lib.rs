#![forbid(unsafe_code)]

//! `qsec-validation` — deterministic, independent validation of QSEC-02
//! evidence cases.
//!
//! The crate is the **only** component allowed to advance an
//! [`EvidenceLifecycle`] case past `EVIDENCE_COLLECTED`. It never executes
//! offensive actions, never performs network I/O and never consults a clock
//! implicitly: the validator timestamp is always supplied by the caller, so the
//! same finding and timestamp produce byte-identical reports.
//!
//! # Fail-closed contract
//!
//! Every rule fails closed. Missing provenance, a missing evidence record seal,
//! a stale capture time, a disconnected case history or an AI-only evidence set
//! all block promotion. A rejection returns the full [`ValidationReport`] so the
//! evidence of the refusal is preserved and auditable.
//!
//! # Rules
//!
//! [`RuleId`] enumerates the fifteen deterministic checks. Rules that do not
//! apply to the requested target state report [`RuleStatus::NotApplicable`]
//! rather than silently passing.
//!
//! # Audit
//!
//! [`Validator::advance_and_audit`] appends one hash-chained
//! [`qsec_audit::AuditLog`] record for the decision (allowed or denied) and then
//! re-verifies the chain.

use qsec_audit::{AuditDecision, AuditError, AuditLog, NewAuditEvent};
use qsec_core::{
    Confidence, Exploitability, FindingStatus, Product, QuantumRisk, Severity, now_rfc3339,
    parse_rfc3339_millis, sha256_hex, stable_id,
};
use qsec_evidence::{
    EVIDENCE_SCHEMA_VERSION, EvidenceCase, EvidenceError, EvidenceLifecycle,
    EvidenceValidationStatus,
};
use qsec_findings::{Finding, FindingError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Version of the validation report contract.
pub const VALIDATION_SCHEMA_VERSION: &str = "qsec-validation/1.0";

/// Default maximum age of collected evidence before it is considered stale.
pub const DEFAULT_MAX_EVIDENCE_AGE_SECONDS: i64 = 30 * 24 * 60 * 60;

/// Default tolerance for evidence captured slightly after the validation clock.
pub const DEFAULT_MAX_CLOCK_SKEW_SECONDS: i64 = 300;

#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("finding '{0}' has no evidence case; run collect() first")]
    MissingCase(String),
    #[error("validation held at {target} (evidence needs re-collection): {detail}")]
    Hold {
        target: EvidenceLifecycle,
        detail: String,
        report: Box<ValidationReport>,
    },
    #[error("validation rejected at {target}: {detail}")]
    Rejected {
        target: EvidenceLifecycle,
        detail: String,
        report: Box<ValidationReport>,
    },
    #[error("finding postcondition failed after transition: {0}")]
    Postcondition(String),
    #[error("validation report digest mismatch for {report_id}")]
    ReportTampered { report_id: String },
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error(transparent)]
    Finding(#[from] FindingError),
    #[error("audit error: {0}")]
    Audit(String),
}

impl From<AuditError> for ValidationError {
    fn from(error: AuditError) -> Self {
        Self::Audit(error.to_string())
    }
}

/// The fifteen deterministic validation rules, in evaluation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleId {
    EvidencePresent,
    CaseBinding,
    CaseIntegrity,
    EvidenceIntegrity,
    EvidenceBinding,
    ProvenanceComplete,
    IndependentOrigin,
    EvidenceFreshness,
    FindingConsistency,
    SeverityEscalation,
    QuantumEscalation,
    ValidatorIndependence,
    LifecyclePrecondition,
    ReproductionReference,
    VerificationReference,
    RemediationReference,
    DecisionReason,
}

impl RuleId {
    pub const ALL: [RuleId; 17] = [
        Self::EvidencePresent,
        Self::CaseBinding,
        Self::CaseIntegrity,
        Self::EvidenceIntegrity,
        Self::EvidenceBinding,
        Self::ProvenanceComplete,
        Self::IndependentOrigin,
        Self::EvidenceFreshness,
        Self::FindingConsistency,
        Self::SeverityEscalation,
        Self::QuantumEscalation,
        Self::ValidatorIndependence,
        Self::LifecyclePrecondition,
        Self::ReproductionReference,
        Self::VerificationReference,
        Self::RemediationReference,
        Self::DecisionReason,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::EvidencePresent => "evidence_present",
            Self::CaseBinding => "case_binding",
            Self::CaseIntegrity => "case_integrity",
            Self::EvidenceIntegrity => "evidence_integrity",
            Self::EvidenceBinding => "evidence_binding",
            Self::ProvenanceComplete => "provenance_complete",
            Self::IndependentOrigin => "independent_origin",
            Self::EvidenceFreshness => "evidence_freshness",
            Self::FindingConsistency => "finding_consistency",
            Self::SeverityEscalation => "severity_escalation",
            Self::QuantumEscalation => "quantum_escalation",
            Self::ValidatorIndependence => "validator_independence",
            Self::LifecyclePrecondition => "lifecycle_precondition",
            Self::ReproductionReference => "reproduction_reference",
            Self::VerificationReference => "verification_reference",
            Self::RemediationReference => "remediation_reference",
            Self::DecisionReason => "decision_reason",
        }
    }
}

impl std::fmt::Display for RuleId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleStatus {
    Passed,
    Failed,
    NotApplicable,
}

impl RuleStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::NotApplicable => "not_applicable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleOutcome {
    pub rule: RuleId,
    pub status: RuleStatus,
    pub detail: String,
}

impl RuleOutcome {
    pub fn passed(rule: RuleId, detail: impl Into<String>) -> Self {
        Self {
            rule,
            status: RuleStatus::Passed,
            detail: detail.into(),
        }
    }

    pub fn failed(rule: RuleId, detail: impl Into<String>) -> Self {
        Self {
            rule,
            status: RuleStatus::Failed,
            detail: detail.into(),
        }
    }

    pub fn not_applicable(rule: RuleId, detail: impl Into<String>) -> Self {
        Self {
            rule,
            status: RuleStatus::NotApplicable,
            detail: detail.into(),
        }
    }

    pub const fn is_failed(&self) -> bool {
        matches!(self.status, RuleStatus::Failed)
    }
}

/// A sealed, reproducible record of one validation decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub schema_version: String,
    pub report_id: String,
    pub finding_id: String,
    pub case_id: String,
    pub product: Product,
    pub validator: String,
    pub validated_at: String,
    pub target: EvidenceLifecycle,
    pub passed: bool,
    pub outcomes: Vec<RuleOutcome>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub record_sha256: String,
}

impl ValidationReport {
    pub fn failed_rules(&self) -> impl Iterator<Item = &RuleOutcome> {
        self.outcomes.iter().filter(|outcome| outcome.is_failed())
    }

    pub fn passed_rule_count(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|outcome| outcome.status == RuleStatus::Passed)
            .count()
    }

    pub fn failed_rule_count(&self) -> usize {
        self.failed_rules().count()
    }

    /// One-line summary used in audit reasons and CI logs.
    pub fn summary(&self) -> String {
        let verdict = if self.passed { "PASSED" } else { "FAILED" };
        let mut summary = format!(
            "{verdict} target={} rules={} failed={}",
            self.target,
            self.outcomes.len(),
            self.failed_rule_count()
        );
        if self.passed {
            return summary;
        }
        for outcome in self.failed_rules() {
            summary.push_str(&format!("; {}: {}", outcome.rule, outcome.detail));
        }
        summary
    }

    /// Classify the decision: pass, re-collectable hold, or outright rejection.
    pub fn verdict(&self) -> Verdict {
        if self.passed {
            return Verdict::Pass;
        }
        if self
            .failed_rules()
            .all(|outcome| HOLD_RULES.contains(&outcome.rule))
        {
            Verdict::Hold
        } else {
            Verdict::Reject
        }
    }

    pub fn seal(&mut self) {
        self.record_sha256.clear();
        self.record_sha256 = self.compute_record_sha256();
    }

    fn compute_record_sha256(&self) -> String {
        let mut clone = self.clone();
        clone.record_sha256.clear();
        serde_json::to_vec(&clone)
            .map(|bytes| sha256_hex(&bytes))
            .unwrap_or_default()
    }

    /// Verify the schema version and the report seal.
    pub fn verify(&self) -> Result<(), ValidationError> {
        if self.schema_version != VALIDATION_SCHEMA_VERSION {
            return Err(ValidationError::ReportTampered {
                report_id: self.report_id.clone(),
            });
        }
        if self.record_sha256.is_empty() || self.compute_record_sha256() != self.record_sha256 {
            return Err(ValidationError::ReportTampered {
                report_id: self.report_id.clone(),
            });
        }
        Ok(())
    }
}

/// Outcome class for a validation decision.
///
/// `Hold` is deliberately distinct from `Reject`: a finding whose evidence is
/// merely incomplete or stale can be re-collected, whereas a finding that fails
/// an integrity, binding, independence or claim check is rejected outright.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Hold,
    Reject,
}

impl Verdict {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Hold => "hold",
            Self::Reject => "reject",
        }
    }
}

/// Rules whose failure means "come back with better evidence" rather than
/// "this claim is invalid".
pub const HOLD_RULES: [RuleId; 2] = [RuleId::ProvenanceComplete, RuleId::EvidenceFreshness];

/// Upper bounds a finding's claims must not exceed, supplied by the caller from
/// its detection catalogue. Keeping this as plain data avoids coupling the
/// validator to any particular scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimBounds {
    pub rule_id: String,
    pub max_severity: Severity,
    pub quantum_risk: QuantumRisk,
}

impl ClaimBounds {
    pub fn new(
        rule_id: impl Into<String>,
        max_severity: Severity,
        quantum_risk: QuantumRisk,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            max_severity,
            quantum_risk,
        }
    }
}

/// Validator policy. Defaults are the safe, fail-closed configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorPolicy {
    pub max_evidence_age_seconds: i64,
    pub max_clock_skew_seconds: i64,
    pub require_provenance: bool,
    pub require_independent_origin: bool,
    pub require_fresh_evidence: bool,
    /// When true, a finding whose rule has no supplied [`ClaimBounds`] fails
    /// closed instead of being treated as unverifiable. The library default is
    /// false so the engine stays catalog-neutral; product callers (the CLI)
    /// enable it and supply bounds for every rule they ship.
    pub require_claim_bounds: bool,
}

impl Default for ValidatorPolicy {
    fn default() -> Self {
        Self {
            max_evidence_age_seconds: DEFAULT_MAX_EVIDENCE_AGE_SECONDS,
            max_clock_skew_seconds: DEFAULT_MAX_CLOCK_SKEW_SECONDS,
            require_provenance: true,
            require_independent_origin: true,
            require_fresh_evidence: true,
            require_claim_bounds: false,
        }
    }
}

fn requires_reproduction(target: EvidenceLifecycle) -> bool {
    matches!(
        target,
        EvidenceLifecycle::Demonstrated | EvidenceLifecycle::Remediated
    )
}

fn requires_verification(target: EvidenceLifecycle) -> bool {
    matches!(
        target,
        EvidenceLifecycle::Demonstrated | EvidenceLifecycle::Remediated
    )
}

fn requires_remediation(target: EvidenceLifecycle) -> bool {
    matches!(target, EvidenceLifecycle::Remediated)
}

fn default_reason(target: EvidenceLifecycle) -> &'static str {
    match target {
        EvidenceLifecycle::Discovered => "case re-opened at discovery",
        EvidenceLifecycle::EvidenceCollected => "evidence collected and hash-sealed",
        EvidenceLifecycle::Validated => "independent deterministic validation passed",
        EvidenceLifecycle::Demonstrated => "reproduction and verification references recorded",
        EvidenceLifecycle::Remediated => "remediation and verification references recorded",
        EvidenceLifecycle::Rejected => "evidence rejected by independent validation",
    }
}

/// The deterministic validator.
#[derive(Debug, Clone, Default)]
pub struct Validator {
    policy: ValidatorPolicy,
    /// Claim limits supplied by the caller from its detection catalogue.
    claims: Vec<ClaimBounds>,
}

impl Validator {
    pub fn new(policy: ValidatorPolicy) -> Self {
        Self {
            policy,
            claims: Vec::new(),
        }
    }

    /// Attach claim bounds so severity and quantum classification can be
    /// checked against what the producing rule is allowed to assert.
    pub fn with_claims(mut self, claims: Vec<ClaimBounds>) -> Self {
        self.claims = claims;
        self
    }

    fn bounds_for(&self, rule_id: &str) -> Option<&ClaimBounds> {
        self.claims.iter().find(|bounds| bounds.rule_id == rule_id)
    }

    pub fn policy(&self) -> &ValidatorPolicy {
        &self.policy
    }

    /// Build the evidence case for a finding that has none, entering
    /// `EVIDENCE_COLLECTED`. Scanner output therefore starts here and cannot
    /// jump to `VALIDATED` without passing [`Validator::advance`].
    pub fn collect(
        &self,
        finding: &mut Finding,
        actor: &str,
        at: &str,
    ) -> Result<EvidenceLifecycle, ValidationError> {
        if finding.evidence.is_empty() {
            return Err(ValidationError::Evidence(EvidenceError::EvidenceCaseEmpty));
        }
        if actor.trim().is_empty() {
            return Err(ValidationError::Evidence(EvidenceError::EmptyCaseField(
                "actor",
            )));
        }
        let case = EvidenceCase::collect(&finding.id, &finding.evidence, actor, at)?;
        let state = case.state;
        finding.evidence_case = Some(case);
        finding.validate()?;
        Ok(state)
    }

    /// Evaluate every rule without mutating the finding. Never panics and never
    /// fails: a rule failure is reported inside the returned report.
    pub fn evaluate(
        &self,
        finding: &Finding,
        target: EvidenceLifecycle,
        actor: &str,
        at: &str,
        reason: &str,
    ) -> ValidationReport {
        let case = finding.evidence_case.as_ref();
        let mut outcomes = Vec::with_capacity(RuleId::ALL.len());

        // Rejection is a statement about the finding, not a certification of
        // its evidence, so evidence-quality rules do not gate it.
        let quality_rules_apply = target != EvidenceLifecycle::Rejected;

        outcomes.push(self.check_evidence_present(finding, case, quality_rules_apply));
        outcomes.push(self.check_case_binding(finding, case));
        outcomes.push(self.check_case_integrity(case));
        outcomes.push(self.check_evidence_integrity(finding, quality_rules_apply));
        outcomes.push(self.check_evidence_binding(finding, quality_rules_apply));
        outcomes.push(self.check_provenance(finding, quality_rules_apply));
        outcomes.push(self.check_independent_origin(finding, quality_rules_apply));
        outcomes.push(self.check_freshness(finding, at, quality_rules_apply));
        outcomes.push(self.check_finding_consistency(finding, target, quality_rules_apply));
        outcomes.push(self.check_severity_escalation(finding, quality_rules_apply));
        outcomes.push(self.check_quantum_escalation(finding, quality_rules_apply));
        outcomes.push(self.check_validator_independence(finding, actor));
        outcomes.push(self.check_lifecycle_precondition(case, target));
        outcomes.push(self.check_reference(
            RuleId::ReproductionReference,
            case.and_then(|case| case.reproduction.as_ref()),
            requires_reproduction(target) && quality_rules_apply,
        ));
        outcomes.push(self.check_reference(
            RuleId::VerificationReference,
            case.and_then(|case| case.verification.as_ref()),
            requires_verification(target) && quality_rules_apply,
        ));
        outcomes.push(self.check_reference(
            RuleId::RemediationReference,
            case.and_then(|case| case.remediation.as_ref()),
            requires_remediation(target) && quality_rules_apply,
        ));
        outcomes.push(self.check_decision_reason(target, reason));

        let passed = !outcomes.iter().any(RuleOutcome::is_failed);
        let case_id = case.map(|case| case.case_id.clone()).unwrap_or_default();
        let validated_at = if at.trim().is_empty() {
            now_rfc3339()
        } else {
            at.to_string()
        };
        let mut report = ValidationReport {
            schema_version: VALIDATION_SCHEMA_VERSION.to_string(),
            report_id: stable_id("QVAL", &[&finding.id, target.label(), &validated_at, actor]),
            finding_id: finding.id.clone(),
            case_id,
            product: finding.product,
            validator: actor.to_string(),
            validated_at,
            target,
            passed,
            outcomes,
            record_sha256: String::new(),
        };
        report.seal();
        report
    }

    /// Evaluate and, only if every applicable rule passes, advance the case.
    /// On failure the finding is left byte-identical.
    pub fn advance(
        &self,
        finding: &mut Finding,
        target: EvidenceLifecycle,
        actor: &str,
        at: &str,
        reason: &str,
    ) -> Result<ValidationReport, ValidationError> {
        let report = self.evaluate(finding, target, actor, at, reason);
        self.apply(finding, &report, target, actor, at, reason)?;
        Ok(report)
    }

    /// [`Validator::advance`] plus a hash-chained audit record and chain
    /// verification. Denials are audited too.
    pub fn advance_and_audit(
        &self,
        finding: &mut Finding,
        audit: &mut AuditLog,
        target: EvidenceLifecycle,
        actor: &str,
        at: &str,
        reason: &str,
    ) -> Result<ValidationReport, ValidationError> {
        let result = self.advance(finding, target, actor, at, reason);
        match &result {
            Ok(report) => {
                append_validation_audit(audit, finding, report)?;
                Ok(report.clone())
            }
            Err(ValidationError::Rejected { report, .. }) => {
                append_validation_audit(audit, finding, report)?;
                Err(ValidationError::Rejected {
                    target,
                    detail: report.summary(),
                    report: report.clone(),
                })
            }
            Err(ValidationError::Hold { report, .. }) => {
                append_validation_audit(audit, finding, report)?;
                Err(ValidationError::Hold {
                    target,
                    detail: report.summary(),
                    report: report.clone(),
                })
            }
            Err(error) => {
                // Still record the refusal so a broken evidence chain cannot
                // silently skip the audit trail.
                let report = self.evaluate(finding, target, actor, at, reason);
                append_validation_audit(audit, finding, &report)?;
                Err(match error {
                    ValidationError::Evidence(_) => {
                        ValidationError::Postcondition(report.summary())
                    }
                    other => ValidationError::Postcondition(other.to_string()),
                })
            }
        }
    }

    fn apply(
        &self,
        finding: &mut Finding,
        report: &ValidationReport,
        target: EvidenceLifecycle,
        actor: &str,
        at: &str,
        reason: &str,
    ) -> Result<(), ValidationError> {
        if !report.passed {
            let detail = report.summary();
            let boxed = Box::new(report.clone());
            return Err(match report.verdict() {
                Verdict::Hold => ValidationError::Hold {
                    target,
                    detail,
                    report: boxed,
                },
                _ => ValidationError::Rejected {
                    target,
                    detail,
                    report: boxed,
                },
            });
        }

        // Mutate a clone so a postcondition failure cannot leave a half-applied
        // lifecycle change behind.
        let mut next = finding.clone();
        let mut case = next
            .evidence_case
            .clone()
            .ok_or_else(|| ValidationError::MissingCase(next.id.clone()))?;

        if target == EvidenceLifecycle::Validated {
            next.evidence = next
                .evidence
                .iter()
                .cloned()
                .map(|item| {
                    item.with_validation_status(EvidenceValidationStatus::Validated, actor, at)
                })
                .collect();
            next.confidence = Confidence::Confirmed;
        }

        let transition_reason = if reason.trim().is_empty() {
            default_reason(target).to_string()
        } else {
            reason.to_string()
        };
        case.transition(target, actor, transition_reason.clone(), at)?;
        next.evidence_case = Some(case);

        match target {
            EvidenceLifecycle::Validated => {
                if next.status != FindingStatus::Confirmed {
                    next.transition(
                        FindingStatus::Confirmed,
                        actor,
                        "independent evidence validation passed",
                        at,
                    )?;
                }
            }
            EvidenceLifecycle::Demonstrated => {
                next.exploitability = Exploitability::PresentDayExploitable;
            }
            EvidenceLifecycle::Remediated => {
                if !matches!(next.status, FindingStatus::Verified | FindingStatus::Closed) {
                    if next.status == FindingStatus::Confirmed {
                        next.transition(
                            FindingStatus::Fixed,
                            actor,
                            transition_reason.as_str(),
                            at,
                        )?;
                    }
                    next.transition(
                        FindingStatus::Verified,
                        actor,
                        "remediation independently re-verified",
                        at,
                    )?;
                }
            }
            EvidenceLifecycle::Rejected => {
                if !matches!(next.status, FindingStatus::FalsePositive) {
                    if next.status == FindingStatus::Reopened {
                        next.transition(
                            FindingStatus::Triaged,
                            actor,
                            "re-opened finding re-triaged before rejection",
                            at,
                        )?;
                    }
                    next.transition(
                        FindingStatus::FalsePositive,
                        actor,
                        transition_reason.as_str(),
                        at,
                    )?;
                }
            }
            EvidenceLifecycle::Discovered | EvidenceLifecycle::EvidenceCollected => {}
        }

        next.validate()
            .map_err(|error| ValidationError::Postcondition(error.to_string()))?;
        *finding = next;
        Ok(())
    }

    fn check_evidence_present(
        &self,
        finding: &Finding,
        case: Option<&EvidenceCase>,
        applies: bool,
    ) -> RuleOutcome {
        if !applies {
            return RuleOutcome::not_applicable(
                RuleId::EvidencePresent,
                "not required for rejection",
            );
        }
        let Some(case) = case else {
            return RuleOutcome::failed(RuleId::EvidencePresent, "finding has no evidence case");
        };
        if case.evidence_ids.is_empty() || finding.evidence.is_empty() {
            return RuleOutcome::failed(
                RuleId::EvidencePresent,
                "case or finding carries no evidence items",
            );
        }
        let missing: Vec<&str> = case
            .evidence_ids
            .iter()
            .filter(|id| !finding.evidence.iter().any(|item| &&item.id == id))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            return RuleOutcome::failed(
                RuleId::EvidencePresent,
                format!(
                    "{} referenced evidence item(s) not attached: {}",
                    missing.len(),
                    missing.join(",")
                ),
            );
        }
        RuleOutcome::passed(
            RuleId::EvidencePresent,
            format!(
                "{} evidence item(s) attached and referenced",
                finding.evidence.len()
            ),
        )
    }

    fn check_case_binding(&self, finding: &Finding, case: Option<&EvidenceCase>) -> RuleOutcome {
        let Some(case) = case else {
            return RuleOutcome::failed(RuleId::CaseBinding, "finding has no evidence case");
        };
        if case.finding_id != finding.id {
            return RuleOutcome::failed(
                RuleId::CaseBinding,
                format!(
                    "case.finding_id '{}' does not match finding '{}'",
                    case.finding_id, finding.id
                ),
            );
        }
        if case.case_id.trim().is_empty() {
            return RuleOutcome::failed(RuleId::CaseBinding, "case_id is empty");
        }
        if case.schema_version != EVIDENCE_SCHEMA_VERSION {
            return RuleOutcome::failed(
                RuleId::CaseBinding,
                format!(
                    "case schema '{}' is not '{EVIDENCE_SCHEMA_VERSION}'",
                    case.schema_version
                ),
            );
        }
        RuleOutcome::passed(RuleId::CaseBinding, "case is bound to this finding")
    }

    fn check_case_integrity(&self, case: Option<&EvidenceCase>) -> RuleOutcome {
        let Some(case) = case else {
            return RuleOutcome::failed(RuleId::CaseIntegrity, "finding has no evidence case");
        };
        match case.verify() {
            Ok(()) => RuleOutcome::passed(
                RuleId::CaseIntegrity,
                format!(
                    "case seal and {} transition(s) verified",
                    case.history.len()
                ),
            ),
            Err(error) => RuleOutcome::failed(RuleId::CaseIntegrity, error.to_string()),
        }
    }

    fn check_evidence_integrity(&self, finding: &Finding, applies: bool) -> RuleOutcome {
        if !applies {
            return RuleOutcome::not_applicable(
                RuleId::EvidenceIntegrity,
                "not required for rejection",
            );
        }
        if finding.evidence.is_empty() {
            return RuleOutcome::failed(RuleId::EvidenceIntegrity, "no evidence items to verify");
        }
        for item in &finding.evidence {
            if let Err(error) = item.verify() {
                return RuleOutcome::failed(
                    RuleId::EvidenceIntegrity,
                    format!("excerpt digest: {error}"),
                );
            }
            if let Err(error) = item.verify_record() {
                return RuleOutcome::failed(
                    RuleId::EvidenceIntegrity,
                    format!("record digest: {error}"),
                );
            }
        }
        RuleOutcome::passed(
            RuleId::EvidenceIntegrity,
            format!("{} evidence record(s) sealed", finding.evidence.len()),
        )
    }

    fn check_evidence_binding(&self, finding: &Finding, applies: bool) -> RuleOutcome {
        if !applies {
            return RuleOutcome::not_applicable(
                RuleId::EvidenceBinding,
                "not required for rejection",
            );
        }
        let unbound: Vec<&str> = finding
            .evidence
            .iter()
            .filter(|item| item.finding_id != finding.id)
            .map(|item| item.id.as_str())
            .collect();
        if !unbound.is_empty() {
            return RuleOutcome::failed(
                RuleId::EvidenceBinding,
                format!("unbound evidence: {}", unbound.join(",")),
            );
        }
        RuleOutcome::passed(
            RuleId::EvidenceBinding,
            "all evidence is bound to the finding",
        )
    }

    fn check_provenance(&self, finding: &Finding, applies: bool) -> RuleOutcome {
        if !applies {
            return RuleOutcome::not_applicable(
                RuleId::ProvenanceComplete,
                "not required for rejection",
            );
        }
        if !self.policy.require_provenance {
            return RuleOutcome::not_applicable(
                RuleId::ProvenanceComplete,
                "policy disables the provenance requirement",
            );
        }
        for item in &finding.evidence {
            match &item.provenance {
                None => {
                    return RuleOutcome::failed(
                        RuleId::ProvenanceComplete,
                        format!("evidence '{}' has no provenance", item.id),
                    );
                }
                Some(provenance) => {
                    if let Err(error) = provenance.validate() {
                        return RuleOutcome::failed(
                            RuleId::ProvenanceComplete,
                            format!("evidence '{}': {error}", item.id),
                        );
                    }
                }
            }
        }
        RuleOutcome::passed(
            RuleId::ProvenanceComplete,
            "tool and scanner provenance complete",
        )
    }

    fn check_independent_origin(&self, finding: &Finding, applies: bool) -> RuleOutcome {
        if !applies {
            return RuleOutcome::not_applicable(
                RuleId::IndependentOrigin,
                "not required for rejection",
            );
        }
        if !self.policy.require_independent_origin {
            return RuleOutcome::not_applicable(
                RuleId::IndependentOrigin,
                "policy disables the independent-origin requirement",
            );
        }
        if finding
            .evidence
            .iter()
            .any(|item| item.provenance.is_none())
        {
            // ProvenanceComplete already fails; independence is not assessable,
            // so this must not turn a re-collectable hold into a rejection.
            return RuleOutcome::not_applicable(
                RuleId::IndependentOrigin,
                "provenance is missing, so independence cannot be assessed",
            );
        }
        let independent = finding.evidence.iter().any(|item| {
            item.provenance.as_ref().is_some_and(|provenance| {
                provenance.origin.is_independent() && !provenance.ai_assisted
            })
        });
        if !independent {
            return RuleOutcome::failed(
                RuleId::IndependentOrigin,
                "every evidence item is AI-generated; a model claim alone cannot promote a finding",
            );
        }
        RuleOutcome::passed(
            RuleId::IndependentOrigin,
            "at least one independently collected evidence item",
        )
    }

    fn check_freshness(&self, finding: &Finding, at: &str, applies: bool) -> RuleOutcome {
        if !applies {
            return RuleOutcome::not_applicable(
                RuleId::EvidenceFreshness,
                "not required for rejection",
            );
        }
        if !self.policy.require_fresh_evidence {
            return RuleOutcome::not_applicable(
                RuleId::EvidenceFreshness,
                "policy disables the freshness requirement",
            );
        }
        let Some(now_millis) = parse_rfc3339_millis(at) else {
            return RuleOutcome::failed(
                RuleId::EvidenceFreshness,
                format!("validator timestamp '{at}' is not RFC 3339 UTC"),
            );
        };
        let now_millis = now_millis as i128;
        let skew = i128::from(self.policy.max_clock_skew_seconds) * 1_000;
        let max_age = i128::from(self.policy.max_evidence_age_seconds) * 1_000;
        for item in &finding.evidence {
            let Some(captured) = parse_rfc3339_millis(&item.captured_at) else {
                return RuleOutcome::failed(
                    RuleId::EvidenceFreshness,
                    format!(
                        "evidence '{}' capture time '{}' is not RFC 3339 UTC",
                        item.id, item.captured_at
                    ),
                );
            };
            let captured = captured as i128;
            if captured - now_millis > skew {
                return RuleOutcome::failed(
                    RuleId::EvidenceFreshness,
                    format!("evidence '{}' is dated in the future", item.id),
                );
            }
            if now_millis - captured > max_age {
                return RuleOutcome::failed(
                    RuleId::EvidenceFreshness,
                    format!(
                        "evidence '{}' is stale (max age {}s)",
                        item.id, self.policy.max_evidence_age_seconds
                    ),
                );
            }
        }
        RuleOutcome::passed(
            RuleId::EvidenceFreshness,
            "all evidence is within the age window",
        )
    }

    fn check_finding_consistency(
        &self,
        finding: &Finding,
        target: EvidenceLifecycle,
        applies: bool,
    ) -> RuleOutcome {
        if !applies {
            return RuleOutcome::not_applicable(
                RuleId::FindingConsistency,
                "not required for rejection",
            );
        }
        if let Err(error) = finding.validate() {
            return RuleOutcome::failed(RuleId::FindingConsistency, error.to_string());
        }
        let Some(case) = finding.evidence_case.as_ref() else {
            return RuleOutcome::failed(RuleId::FindingConsistency, "finding has no evidence case");
        };
        let status_ok = lifecycle_consistent_with_status(case.state, finding.status);
        if !status_ok {
            return RuleOutcome::failed(
                RuleId::FindingConsistency,
                format!(
                    "case state {} contradicts finding status {}",
                    case.state, finding.status
                ),
            );
        }
        if case.state != EvidenceLifecycle::Demonstrated
            && case.state != EvidenceLifecycle::Remediated
            && finding.exploitability != Exploitability::NotDemonstrated
        {
            return RuleOutcome::failed(
                RuleId::FindingConsistency,
                format!(
                    "exploitability {} is claimed while the case is only {}",
                    finding.exploitability, case.state
                ),
            );
        }
        if target != case.state && !case.state.can_transition_to(target) {
            return RuleOutcome::failed(
                RuleId::FindingConsistency,
                format!("{} cannot transition to {target}", case.state),
            );
        }
        RuleOutcome::passed(
            RuleId::FindingConsistency,
            format!("case {} agrees with status {}", case.state, finding.status),
        )
    }

    fn check_severity_escalation(&self, finding: &Finding, applies: bool) -> RuleOutcome {
        if !applies {
            return RuleOutcome::not_applicable(
                RuleId::SeverityEscalation,
                "not required for rejection",
            );
        }
        let Some(bounds) = self.bounds_for(&finding.rule_id) else {
            return if self.policy.require_claim_bounds {
                RuleOutcome::failed(
                    RuleId::SeverityEscalation,
                    format!(
                        "no severity bound supplied for rule '{}'; the claim cannot be verified",
                        finding.rule_id
                    ),
                )
            } else {
                RuleOutcome::not_applicable(
                    RuleId::SeverityEscalation,
                    "no claim bounds supplied; severity left unverified",
                )
            };
        };
        if finding.severity > bounds.max_severity {
            RuleOutcome::failed(
                RuleId::SeverityEscalation,
                format!(
                    "severity '{}' exceeds the catalogue bound '{}' for rule '{}'",
                    finding.severity, bounds.max_severity, finding.rule_id
                ),
            )
        } else {
            RuleOutcome::passed(
                RuleId::SeverityEscalation,
                format!(
                    "severity '{}' within the catalogue bound '{}'",
                    finding.severity, bounds.max_severity
                ),
            )
        }
    }

    fn check_quantum_escalation(&self, finding: &Finding, applies: bool) -> RuleOutcome {
        if !applies {
            return RuleOutcome::not_applicable(
                RuleId::QuantumEscalation,
                "not required for rejection",
            );
        }
        let Some(bounds) = self.bounds_for(&finding.rule_id) else {
            return if self.policy.require_claim_bounds {
                RuleOutcome::failed(
                    RuleId::QuantumEscalation,
                    format!(
                        "no quantum classification supplied for rule '{}'; the claim cannot be verified",
                        finding.rule_id
                    ),
                )
            } else {
                RuleOutcome::not_applicable(
                    RuleId::QuantumEscalation,
                    "no claim bounds supplied; quantum class left unverified",
                )
            };
        };
        if finding.quantum_risk != bounds.quantum_risk {
            RuleOutcome::failed(
                RuleId::QuantumEscalation,
                format!(
                    "quantum class '{}' is not the catalogue class '{}' for rule '{}'",
                    finding.quantum_risk, bounds.quantum_risk, finding.rule_id
                ),
            )
        } else {
            RuleOutcome::passed(
                RuleId::QuantumEscalation,
                format!(
                    "quantum class '{}' matches the catalogue",
                    finding.quantum_risk
                ),
            )
        }
    }

    fn check_validator_independence(&self, finding: &Finding, actor: &str) -> RuleOutcome {
        if actor.trim().is_empty() {
            return RuleOutcome::failed(RuleId::ValidatorIndependence, "validator is empty");
        }
        if actor == finding.module {
            return RuleOutcome::failed(
                RuleId::ValidatorIndependence,
                format!(
                    "producing module '{}' cannot validate its own output",
                    actor
                ),
            );
        }
        if !finding.evidence.is_empty()
            && finding.evidence.iter().all(|item| {
                item.provenance
                    .as_ref()
                    .is_some_and(|provenance| provenance.collected_by == actor)
            })
        {
            return RuleOutcome::failed(
                RuleId::ValidatorIndependence,
                format!("validator '{actor}' collected every evidence item"),
            );
        }
        RuleOutcome::passed(
            RuleId::ValidatorIndependence,
            format!("validator '{actor}' is independent of the producing module"),
        )
    }

    fn check_lifecycle_precondition(
        &self,
        case: Option<&EvidenceCase>,
        target: EvidenceLifecycle,
    ) -> RuleOutcome {
        let Some(case) = case else {
            return RuleOutcome::failed(
                RuleId::LifecyclePrecondition,
                "finding has no evidence case",
            );
        };
        if case.state == target {
            return RuleOutcome::failed(
                RuleId::LifecyclePrecondition,
                format!("case is already in {target}"),
            );
        }
        if !case.state.can_transition_to(target) {
            return RuleOutcome::failed(
                RuleId::LifecyclePrecondition,
                format!("{} cannot transition to {target}", case.state),
            );
        }
        RuleOutcome::passed(
            RuleId::LifecyclePrecondition,
            format!("{} -> {target}", case.state),
        )
    }

    fn check_reference(
        &self,
        rule: RuleId,
        reference: Option<&qsec_evidence::EvidenceReference>,
        required: bool,
    ) -> RuleOutcome {
        if !required {
            return RuleOutcome::not_applicable(rule, "not required for this target state");
        }
        let Some(reference) = reference else {
            return RuleOutcome::failed(rule, "required evidence reference is missing");
        };
        match reference.validate() {
            Ok(()) => RuleOutcome::passed(
                rule,
                format!("{} @ {}", reference.reference, reference.sha256),
            ),
            Err(error) => RuleOutcome::failed(rule, error.to_string()),
        }
    }

    fn check_decision_reason(&self, target: EvidenceLifecycle, reason: &str) -> RuleOutcome {
        if target != EvidenceLifecycle::Rejected {
            return RuleOutcome::not_applicable(
                RuleId::DecisionReason,
                "only rejection requires a written reason",
            );
        }
        if reason.trim().is_empty() {
            return RuleOutcome::failed(
                RuleId::DecisionReason,
                "rejection requires a written reason",
            );
        }
        RuleOutcome::passed(RuleId::DecisionReason, "rejection reason recorded")
    }
}

fn lifecycle_consistent_with_status(state: EvidenceLifecycle, status: FindingStatus) -> bool {
    match state {
        EvidenceLifecycle::Discovered => {
            matches!(status, FindingStatus::Discovered | FindingStatus::Triaged)
        }
        EvidenceLifecycle::EvidenceCollected => matches!(
            status,
            FindingStatus::Discovered
                | FindingStatus::Triaged
                | FindingStatus::Reopened
                | FindingStatus::AcceptedRisk
        ),
        EvidenceLifecycle::Validated | EvidenceLifecycle::Demonstrated => matches!(
            status,
            FindingStatus::Confirmed
                | FindingStatus::RemediationPlanned
                | FindingStatus::Fixed
                | FindingStatus::Verified
                | FindingStatus::Closed
        ),
        EvidenceLifecycle::Remediated => {
            matches!(status, FindingStatus::Verified | FindingStatus::Closed)
        }
        EvidenceLifecycle::Rejected => matches!(
            status,
            FindingStatus::FalsePositive | FindingStatus::AcceptedRisk
        ),
    }
}

/// Append one hash-chained audit record for a validation decision.
pub fn append_validation_audit(
    audit: &mut AuditLog,
    finding: &Finding,
    report: &ValidationReport,
) -> Result<(), ValidationError> {
    audit.append(NewAuditEvent {
        actor: report.validator.clone(),
        action: "evidence-validation".to_string(),
        product: finding.product,
        engagement_id: finding.engagement_id.clone(),
        target: finding.asset.identifier.clone(),
        decision: if report.passed {
            AuditDecision::Allowed
        } else {
            AuditDecision::Denied
        },
        reason: report.summary(),
        scope_token: report.case_id.clone(),
        approval_reference: String::new(),
    })?;
    audit.verify()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qsec_core::{AssetCriticality, Exposure, QuantumRisk, Severity};
    use qsec_evidence::{Evidence, EvidenceKind, EvidenceProvenance, EvidenceReference};
    use qsec_findings::{AssetKind, AssetRef};

    const AT: &str = "2026-12-06T20:00:00Z";

    fn bound_evidence(finding_id: &str) -> Evidence {
        Evidence::from_snippet(
            EvidenceKind::FileSnippet,
            "src/signing.rs",
            "line 12",
            "let sig = secp256k1.sign(msg, key);",
        )
        .expect("evidence")
        .bind_to_finding(finding_id)
        .with_source_sha256("a".repeat(64))
        .with_provenance(EvidenceProvenance::scanner(
            "qshield-crypto",
            "0.1.0",
            "qshield-crypto-rules/2026.12.1",
            "qshield scan fixtures",
            "qshield-crypto",
        ))
        .with_confidence(Confidence::High)
    }

    fn base_finding() -> Finding {
        let placeholder = "QSH-0000000000000000000";
        let evidence = bound_evidence(placeholder);
        let mut finding = Finding::new(
            Product::QShield,
            "qshield-crypto",
            "QS-CRYPTO-001",
            "secp256k1 public-key cryptography",
            "cryptographic",
            AssetRef::new(AssetKind::SourceFile, "src/signing.rs")
                .with_criticality(AssetCriticality::High)
                .with_exposure(Exposure::Local),
            Severity::High,
            Confidence::High,
            QuantumRisk::ShorBroken,
            "secp256k1 is used for signing.",
            "Shor's algorithm recovers the private key.",
            "Plan hybrid ML-DSA migration.",
            "ENG-TEST",
        )
        .with_location(
            "src/signing.rs",
            12,
            5,
            "let sig = secp256k1.sign(msg, key);",
        );
        let fresh = bound_evidence(&finding.id);
        finding = finding.with_evidence(fresh);
        let _ = evidence;
        finding
    }

    fn collected() -> (Validator, Finding) {
        let validator = Validator::default();
        let mut finding = base_finding();
        validator
            .collect(&mut finding, "qshield-crypto", AT)
            .expect("collect");
        (validator, finding)
    }

    fn validated() -> (Validator, Finding) {
        let (validator, mut finding) = collected();
        validator
            .advance(
                &mut finding,
                EvidenceLifecycle::Validated,
                "reviewer@example.test",
                AT,
                "deterministic checks passed",
            )
            .expect("validate");
        (validator, finding)
    }

    fn reference(name: &str) -> EvidenceReference {
        EvidenceReference::new(name, "b".repeat(64), "reviewer@example.test", AT)
    }

    #[test]
    fn collect_enters_evidence_collected_and_never_validates() {
        let (validator, finding) = collected();
        let case = finding.evidence_case.as_ref().expect("case");
        assert_eq!(case.state, EvidenceLifecycle::EvidenceCollected);
        assert_eq!(finding.status, FindingStatus::Discovered);
        assert_eq!(finding.exploitability, Exploitability::NotDemonstrated);
        assert!(
            !validator
                .evaluate(
                    &finding,
                    EvidenceLifecycle::Validated,
                    "reviewer@example.test",
                    AT,
                    "x"
                )
                .failed_rules()
                .any(|outcome| outcome.rule == RuleId::LifecyclePrecondition)
        );
    }

    #[test]
    fn validation_is_deterministic_and_sealed() {
        let (validator, finding) = collected();
        let first = validator.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        let second = validator.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert_eq!(first, second);
        first.verify().expect("sealed report");
        assert_eq!(first.outcomes.len(), RuleId::ALL.len());
        assert!(first.passed);
    }

    #[test]
    fn advancing_to_validated_stamps_evidence_and_confirms_status() {
        let (_validator, finding) = validated();
        let case = finding.evidence_case.as_ref().expect("case");
        assert_eq!(case.state, EvidenceLifecycle::Validated);
        assert_eq!(finding.status, FindingStatus::Confirmed);
        assert_eq!(finding.confidence, Confidence::Confirmed);
        assert_eq!(finding.exploitability, Exploitability::NotDemonstrated);
        assert!(
            finding
                .evidence
                .iter()
                .all(|item| item.validation_status == EvidenceValidationStatus::Validated)
        );
        finding.validate().expect("postcondition holds");
    }

    #[test]
    fn tampered_excerpt_is_rejected() {
        let (validator, mut finding) = collected();
        finding.evidence[0].excerpt.push_str(" tampered");
        let report = validator.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert!(!report.passed);
        assert!(
            report
                .failed_rules()
                .any(|outcome| outcome.rule == RuleId::EvidenceIntegrity)
        );
        let before = finding.evidence_case.clone();
        let error = validator
            .advance(
                &mut finding,
                EvidenceLifecycle::Validated,
                "reviewer@example.test",
                AT,
                "ok",
            )
            .expect_err("rejected");
        assert!(matches!(error, ValidationError::Rejected { .. }));
        assert_eq!(finding.evidence_case, before);
    }

    #[test]
    fn tampered_case_state_is_rejected() {
        let (validator, mut finding) = collected();
        finding.evidence_case.as_mut().expect("case").state = EvidenceLifecycle::Validated;
        let report = validator.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert!(
            report
                .failed_rules()
                .any(|outcome| outcome.rule == RuleId::CaseIntegrity)
        );
    }

    #[test]
    fn stale_evidence_is_rejected() {
        let (validator, mut finding) = collected();
        for item in &mut finding.evidence {
            item.captured_at = "2026-01-01T00:00:00Z".to_string();
            item.seal_record();
        }
        let report = validator.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert!(
            report
                .failed_rules()
                .any(|outcome| outcome.rule == RuleId::EvidenceFreshness)
        );
    }

    #[test]
    fn future_dated_evidence_is_rejected() {
        let (validator, mut finding) = collected();
        for item in &mut finding.evidence {
            item.captured_at = "2026-12-31T00:00:00Z".to_string();
            item.seal_record();
        }
        let report = validator.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert!(
            report
                .failed_rules()
                .any(|outcome| outcome.rule == RuleId::EvidenceFreshness)
        );
    }

    #[test]
    fn ai_only_evidence_can_never_promote_a_finding() {
        let validator = Validator::default();
        let mut finding = base_finding();
        finding.evidence = finding
            .evidence
            .iter()
            .cloned()
            .map(|item| {
                item.with_provenance(EvidenceProvenance::ai_claim("model-x", "agent-session"))
            })
            .collect();
        validator
            .collect(&mut finding, "agent-session", AT)
            .expect("collect");
        let report = validator.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert!(!report.passed);
        assert!(
            report
                .failed_rules()
                .any(|outcome| outcome.rule == RuleId::IndependentOrigin)
        );
        assert!(
            validator
                .advance(
                    &mut finding,
                    EvidenceLifecycle::Validated,
                    "reviewer@example.test",
                    AT,
                    "ok",
                )
                .is_err()
        );
        assert_eq!(
            finding.evidence_case.as_ref().expect("case").state,
            EvidenceLifecycle::EvidenceCollected
        );
    }

    #[test]
    fn producing_module_cannot_validate_itself() {
        let (validator, finding) = collected();
        let report = validator.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "qshield-crypto",
            AT,
            "ok",
        );
        assert!(
            report
                .failed_rules()
                .any(|outcome| outcome.rule == RuleId::ValidatorIndependence)
        );
    }

    #[test]
    fn missing_provenance_is_rejected() {
        let (validator, mut finding) = collected();
        for item in &mut finding.evidence {
            item.provenance = None;
            item.seal_record();
        }
        let report = validator.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert!(
            report
                .failed_rules()
                .any(|outcome| outcome.rule == RuleId::ProvenanceComplete)
        );
    }

    #[test]
    fn demonstration_requires_reproduction_and_verification() {
        let (validator, mut finding) = validated();
        let report = validator.evaluate(
            &finding,
            EvidenceLifecycle::Demonstrated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert!(
            report
                .failed_rules()
                .any(|outcome| outcome.rule == RuleId::ReproductionReference)
        );
        assert!(
            report
                .failed_rules()
                .any(|outcome| outcome.rule == RuleId::VerificationReference)
        );

        let case = finding.evidence_case.as_mut().expect("case");
        case.set_reproduction_reference(reference("repro/run-1.json"));
        case.set_verification_reference(reference("verify/run-1.json"));
        validator
            .advance(
                &mut finding,
                EvidenceLifecycle::Demonstrated,
                "reviewer@example.test",
                AT,
                "impact demonstrated",
            )
            .expect("demonstrate");
        assert_eq!(
            finding.exploitability,
            Exploitability::PresentDayExploitable
        );
        finding.validate().expect("postcondition");
    }

    #[test]
    fn remediation_requires_references_and_reaches_verified() {
        let (validator, mut finding) = validated();
        let case = finding.evidence_case.as_mut().expect("case");
        case.set_reproduction_reference(reference("repro/run-1.json"));
        case.set_verification_reference(reference("verify/run-1.json"));
        validator
            .advance(
                &mut finding,
                EvidenceLifecycle::Demonstrated,
                "reviewer@example.test",
                AT,
                "impact demonstrated",
            )
            .expect("demonstrate");
        assert!(
            validator
                .advance(
                    &mut finding,
                    EvidenceLifecycle::Remediated,
                    "engineer@example.test",
                    AT,
                    "patch applied",
                )
                .is_err()
        );
        finding
            .evidence_case
            .as_mut()
            .expect("case")
            .set_remediation_reference(reference("remediation/patch-1.diff"));
        validator
            .advance(
                &mut finding,
                EvidenceLifecycle::Remediated,
                "engineer@example.test",
                AT,
                "patch applied and re-verified",
            )
            .expect("remediate");
        assert_eq!(finding.status, FindingStatus::Verified);
        assert_eq!(
            finding.evidence_case.as_ref().expect("case").state,
            EvidenceLifecycle::Remediated
        );
        finding.validate().expect("postcondition");
    }

    #[test]
    fn false_positive_requires_a_reason_and_reaches_rejected() {
        let (validator, mut finding) = collected();
        assert!(
            validator
                .advance(
                    &mut finding,
                    EvidenceLifecycle::Rejected,
                    "reviewer@example.test",
                    AT,
                    "   ",
                )
                .is_err()
        );
        validator
            .advance(
                &mut finding,
                EvidenceLifecycle::Rejected,
                "reviewer@example.test",
                AT,
                "test fixture only, not reachable from a network path",
            )
            .expect("reject");
        assert_eq!(finding.status, FindingStatus::FalsePositive);
        assert!(finding.false_positive_reason.is_some());
        assert_eq!(
            finding.evidence_case.as_ref().expect("case").state,
            EvidenceLifecycle::Rejected
        );
        finding.validate().expect("postcondition");
    }

    #[test]
    fn tampered_payload_blocks_every_transition_including_rejection() {
        let (validator, mut finding) = collected();
        finding.evidence[0].excerpt.push_str(" tampered");
        for target in [
            EvidenceLifecycle::Validated,
            EvidenceLifecycle::Demonstrated,
            EvidenceLifecycle::Remediated,
            EvidenceLifecycle::Rejected,
        ] {
            assert!(
                validator
                    .advance(&mut finding, target, "reviewer@example.test", AT, "reason",)
                    .is_err(),
                "{target} must be refused for a corrupted record"
            );
        }
        assert_eq!(
            finding.evidence_case.as_ref().expect("case").state,
            EvidenceLifecycle::EvidenceCollected
        );
    }

    #[test]
    fn non_adjacent_transitions_are_refused() {
        let (validator, mut finding) = collected();
        let error = validator
            .advance(
                &mut finding,
                EvidenceLifecycle::Demonstrated,
                "reviewer@example.test",
                AT,
                "skip a stage",
            )
            .expect_err("must refuse");
        match error {
            ValidationError::Rejected { report, .. } => assert!(
                report
                    .failed_rules()
                    .any(|outcome| outcome.rule == RuleId::LifecyclePrecondition)
            ),
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn audit_chain_records_both_grant_and_denial() {
        let (validator, mut finding) = collected();
        let path = std::env::temp_dir().join(format!(
            "qsec-validation-audit-{}-{}.jsonl",
            std::process::id(),
            qsec_core::now_millis()
        ));
        let mut audit = AuditLog::open(&path).expect("open audit");
        validator
            .advance_and_audit(
                &mut finding,
                &mut audit,
                EvidenceLifecycle::Validated,
                "reviewer@example.test",
                AT,
                "ok",
            )
            .expect("validated and audited");
        let second = validator.advance_and_audit(
            &mut finding,
            &mut audit,
            EvidenceLifecycle::Demonstrated,
            "reviewer@example.test",
            AT,
            "missing references",
        );
        assert!(second.is_err());
        assert_eq!(audit.record_count(), 2);
        audit.verify().expect("hash chain");
        assert_eq!(audit.events()[0].decision, AuditDecision::Allowed);
        assert_eq!(audit.events()[1].decision, AuditDecision::Denied);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn missing_provenance_holds_rather_than_rejecting() {
        let (validator, mut finding) = collected();
        for item in &mut finding.evidence {
            item.provenance = None;
            item.seal_record();
        }
        let error = validator
            .advance(
                &mut finding,
                EvidenceLifecycle::Validated,
                "reviewer@example.test",
                AT,
                "ok",
            )
            .expect_err("hold expected");
        assert!(
            matches!(error, ValidationError::Hold { .. }),
            "expected a hold, got {error}"
        );
        assert_eq!(
            finding.evidence_case.as_ref().expect("case").state,
            EvidenceLifecycle::EvidenceCollected,
            "a hold must not mutate the case"
        );
    }

    #[test]
    fn severity_escalation_beyond_the_catalogue_is_rejected() {
        let (validator, mut finding) = collected();
        // The finding is High; the catalogue allows only Medium for this rule.
        let bounded = validator.with_claims(vec![ClaimBounds::new(
            "QS-CRYPTO-001",
            Severity::Medium,
            QuantumRisk::ShorBroken,
        )]);
        let error = bounded
            .advance(
                &mut finding,
                EvidenceLifecycle::Validated,
                "reviewer@example.test",
                AT,
                "ok",
            )
            .expect_err("escalation must be rejected");
        match error {
            ValidationError::Rejected { report, .. } => assert!(
                report
                    .failed_rules()
                    .any(|outcome| outcome.rule == RuleId::SeverityEscalation)
            ),
            other => panic!("expected rejection, got {other}"),
        }
    }

    #[test]
    fn quantum_class_must_match_the_catalogue() {
        let (validator, mut finding) = collected();
        let bounded = validator.with_claims(vec![ClaimBounds::new(
            "QS-CRYPTO-001",
            Severity::Critical,
            QuantumRisk::PqAcceptable,
        )]);
        let report = bounded.evaluate(
            &finding.clone(),
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert!(
            report
                .failed_rules()
                .any(|outcome| outcome.rule == RuleId::QuantumEscalation)
        );
        assert!(
            bounded
                .advance(
                    &mut finding,
                    EvidenceLifecycle::Validated,
                    "reviewer@example.test",
                    AT,
                    "ok",
                )
                .is_err()
        );
    }

    #[test]
    fn missing_claim_bounds_fail_closed_only_when_required() {
        let strict = Validator::new(ValidatorPolicy {
            require_claim_bounds: true,
            ..ValidatorPolicy::default()
        });
        let mut finding = base_finding();
        strict
            .collect(&mut finding, "qshield-crypto", AT)
            .expect("collect");
        let report = strict.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert!(!report.passed);
        assert!(
            report
                .failed_rules()
                .any(|outcome| outcome.rule == RuleId::QuantumEscalation)
        );

        let lenient = Validator::default();
        let report = lenient.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert!(report.passed, "default policy must stay catalog-neutral");
    }

    #[test]
    fn verdict_distinguishes_hold_from_reject() {
        let (validator, _finding) = collected();
        let mut stale = base_finding();
        validator
            .collect(&mut stale, "qshield-crypto", AT)
            .expect("collect");
        for item in &mut stale.evidence {
            item.captured_at = "2026-01-01T00:00:00Z".to_string();
            item.seal_record();
        }
        let report = validator.evaluate(
            &stale,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert_eq!(report.verdict(), Verdict::Hold);

        let mut tampered = base_finding();
        validator
            .collect(&mut tampered, "qshield-crypto", AT)
            .expect("collect");
        tampered.evidence[0].excerpt.push_str("tampered");
        let report = validator.evaluate(
            &tampered,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        assert_eq!(report.verdict(), Verdict::Reject);
    }

    #[test]
    fn report_tampering_is_detected() {
        let (validator, finding) = collected();
        let mut report = validator.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        report.passed = false;
        assert!(matches!(
            report.verify(),
            Err(ValidationError::ReportTampered { .. })
        ));
    }

    #[test]
    fn report_serializes_with_the_uppercase_target_contract() {
        let (validator, finding) = collected();
        let report = validator.evaluate(
            &finding,
            EvidenceLifecycle::Validated,
            "reviewer@example.test",
            AT,
            "ok",
        );
        let value = serde_json::to_value(&report).expect("serialize");
        assert_eq!(value["target"], "VALIDATED");
        assert_eq!(value["schema_version"], VALIDATION_SCHEMA_VERSION);
        assert_eq!(
            value["outcomes"].as_array().expect("outcomes").len(),
            RuleId::ALL.len()
        );
        assert_eq!(value["outcomes"][0]["rule"], "evidence_present");
        assert_eq!(value["outcomes"][0]["status"], "passed");
    }
}
