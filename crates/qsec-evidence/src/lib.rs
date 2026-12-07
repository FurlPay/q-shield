#![forbid(unsafe_code)]

//! `qsec-evidence` — tamper-evident evidence records and lifecycle cases.
//!
//! A finding without reproducible evidence is only a hypothesis. Each
//! [`Evidence`] item stores a redacted excerpt, its SHA-256 digest and a
//! record digest over all mutable metadata, and an [`EvidenceBundle`] seals the
//! ordered set into a manifest digest. Verification detects excerpt tampering,
//! metadata tampering and item insertion/removal/reordering.
//!
//! [`EvidenceCase`] adds the QSEC-02 versioned lifecycle:
//! `DISCOVERED` → `EVIDENCE_COLLECTED` → `VALIDATED` → `DEMONSTRATED` →
//! `REMEDIATED`, with an explicit `REJECTED` terminal state. The case is a
//! hash-sealed append-only history; qsec-validation is the only component that
//! advances it, and it never executes offensive actions.

use qsec_core::{Confidence, now_rfc3339, sha256_hex, stable_id};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;
use thiserror::Error;

const MAX_EXCERPT_CHARS: usize = 2_000;

/// Version of the evidence item/case contract. Manifest versioning remains
/// separate so existing sealed manifests are still readable.
pub const EVIDENCE_SCHEMA_VERSION: &str = "qsec-evidence/2.0";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    #[error("evidence excerpt is empty")]
    EmptyExcerpt,
    #[error("evidence source is empty")]
    EmptySource,
    #[error("evidence digest mismatch for {id}: expected {expected}, got {actual}")]
    DigestMismatch {
        id: String,
        expected: String,
        actual: String,
    },
    #[error("evidence record digest is missing for {0}")]
    RecordDigestMissing(String),
    #[error("evidence record digest mismatch for {id}: expected {expected}, got {actual}")]
    RecordDigestMismatch {
        id: String,
        expected: String,
        actual: String,
    },
    #[error("evidence manifest digest mismatch: expected {expected}, got {actual}")]
    ManifestMismatch { expected: String, actual: String },
    #[error("evidence case digest is missing")]
    CaseDigestMissing,
    #[error("evidence case digest mismatch: expected {expected}, got {actual}")]
    CaseDigestMismatch { expected: String, actual: String },
    #[error("evidence case field '{0}' must not be empty")]
    EmptyCaseField(&'static str),
    #[error("evidence case must contain at least one evidence item")]
    EvidenceCaseEmpty,
    #[error("evidence item '{0}' is not bound to its finding")]
    UnboundEvidence(String),
    #[error("evidence item '{0}' referenced by the case is not attached to the finding")]
    CaseEvidenceMissing(String),
    #[error("required evidence reference '{0}' is missing")]
    MissingReference(&'static str),
    #[error("invalid evidence lifecycle transition: {from} -> {to}")]
    InvalidLifecycleTransition { from: String, to: String },
    #[error("evidence lifecycle history does not end at state '{0}'")]
    LifecycleHistoryMismatch(String),
    #[error("evidence lifecycle history is not a connected sequence")]
    LifecycleHistoryDisconnected,
    #[error("evidence schema mismatch: expected {expected}, got {actual}")]
    SchemaMismatch { expected: String, actual: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// A snippet from a source, configuration or lock file.
    FileSnippet,
    /// Captured stdout/stderr from a deterministic command.
    CommandOutput,
    /// A hash or digest observed independently.
    HashObservation,
    /// An HTTP response summary or header observation.
    HttpObservation,
    /// A log excerpt with secrets redacted.
    LogExcerpt,
    /// A generated report/artifact with its own digest.
    Artifact,
}

impl EvidenceKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::FileSnippet => "file_snippet",
            Self::CommandOutput => "command_output",
            Self::HashObservation => "hash_observation",
            Self::HttpObservation => "http_observation",
            Self::LogExcerpt => "log_excerpt",
            Self::Artifact => "artifact",
        }
    }
}

/// Who produced the evidence. AI-generated text can inform a hypothesis, but it
/// can never be the sole basis for independent validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceOrigin {
    Scanner,
    Human,
    IndependentValidation,
    AiGenerated,
}

impl EvidenceOrigin {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Scanner => "scanner",
            Self::Human => "human",
            Self::IndependentValidation => "independent_validation",
            Self::AiGenerated => "ai_generated",
        }
    }

    pub const fn is_independent(self) -> bool {
        matches!(
            self,
            Self::Scanner | Self::Human | Self::IndependentValidation
        )
    }
}

/// Tool and scanner provenance. Missing fields fail validation closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceProvenance {
    pub tool: String,
    pub tool_version: String,
    pub ruleset_version: String,
    pub invocation: String,
    pub collected_by: String,
    pub origin: EvidenceOrigin,
    #[serde(default)]
    pub ai_assisted: bool,
}

impl EvidenceProvenance {
    pub fn scanner(
        tool: impl Into<String>,
        tool_version: impl Into<String>,
        ruleset_version: impl Into<String>,
        invocation: impl Into<String>,
        collected_by: impl Into<String>,
    ) -> Self {
        Self {
            tool: tool.into(),
            tool_version: tool_version.into(),
            ruleset_version: ruleset_version.into(),
            invocation: invocation.into(),
            collected_by: collected_by.into(),
            origin: EvidenceOrigin::Scanner,
            ai_assisted: false,
        }
    }

    pub fn ai_claim(tool: impl Into<String>, collected_by: impl Into<String>) -> Self {
        Self {
            tool: tool.into(),
            tool_version: String::new(),
            ruleset_version: String::new(),
            invocation: String::new(),
            collected_by: collected_by.into(),
            origin: EvidenceOrigin::AiGenerated,
            ai_assisted: true,
        }
    }

    pub fn validate(&self) -> Result<(), EvidenceError> {
        for (value, name) in [
            (self.tool.as_str(), "provenance.tool"),
            (self.tool_version.as_str(), "provenance.tool_version"),
            (self.ruleset_version.as_str(), "provenance.ruleset_version"),
            (self.invocation.as_str(), "provenance.invocation"),
            (self.collected_by.as_str(), "provenance.collected_by"),
        ] {
            if value.trim().is_empty() {
                return Err(EvidenceError::EmptyCaseField(name));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceValidationStatus {
    #[default]
    Unvalidated,
    Validated,
    Invalidated,
}

impl EvidenceValidationStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unvalidated => "UNVALIDATED",
            Self::Validated => "VALIDATED",
            Self::Invalidated => "INVALIDATED",
        }
    }
}

fn default_evidence_confidence() -> Confidence {
    Confidence::Medium
}

fn is_default_evidence_confidence(confidence: &Confidence) -> bool {
    *confidence == Confidence::Medium
}

fn is_unvalidated(status: &EvidenceValidationStatus) -> bool {
    *status == EvidenceValidationStatus::Unvalidated
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub kind: EvidenceKind,
    /// File path, URL, command identifier or artifact name.
    pub source: String,
    /// Line/column, byte range, HTTP header name or equivalent locator.
    pub locator: String,
    /// Redacted excerpt. Never store credentials here.
    pub excerpt: String,
    /// SHA-256 of the stored excerpt.
    pub sha256: String,
    pub captured_at: String,
    pub redacted: bool,
    /// Stable finding ID this evidence supports.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub finding_id: String,
    /// SHA-256 of the complete source artifact at collection time.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_sha256: String,
    /// Tool/scanner provenance. Missing provenance cannot be validated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<EvidenceProvenance>,
    /// Confidence in this individual evidence item.
    #[serde(
        default = "default_evidence_confidence",
        skip_serializing_if = "is_default_evidence_confidence"
    )]
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "is_unvalidated")]
    pub validation_status: EvidenceValidationStatus,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub validated_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub validated_by: String,
    /// SHA-256 over all evidence metadata except this field. Empty only for
    /// legacy records created before QSEC-02.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub record_sha256: String,
}

impl Evidence {
    /// Create a sealed evidence item from a snippet. The excerpt is redacted and
    /// truncated before hashing, so the digest always describes stored bytes.
    pub fn from_snippet(
        kind: EvidenceKind,
        source: impl Into<String>,
        locator: impl Into<String>,
        excerpt: &str,
    ) -> Result<Self, EvidenceError> {
        let source = source.into();
        if source.trim().is_empty() {
            return Err(EvidenceError::EmptySource);
        }
        if excerpt.trim().is_empty() {
            return Err(EvidenceError::EmptyExcerpt);
        }
        let (redacted_excerpt, redacted) = qsec_core::redact_excerpt(excerpt);
        let excerpt = truncate_chars(redacted_excerpt.trim(), MAX_EXCERPT_CHARS);
        let locator = locator.into();
        let sha256 = sha256_hex(excerpt.as_bytes());
        let id = stable_id("EV", &[kind.label(), &source, &locator, &sha256]);
        Ok(Self {
            id,
            kind,
            source,
            locator,
            excerpt,
            sha256,
            captured_at: now_rfc3339(),
            redacted,
            finding_id: String::new(),
            source_sha256: String::new(),
            provenance: None,
            confidence: Confidence::Medium,
            validation_status: EvidenceValidationStatus::Unvalidated,
            validated_at: String::new(),
            validated_by: String::new(),
            record_sha256: String::new(),
        }
        .reseal())
    }

    pub fn from_file_snippet(
        path: &Path,
        line: usize,
        column: usize,
        excerpt: &str,
    ) -> Result<Self, EvidenceError> {
        Self::from_snippet(
            EvidenceKind::FileSnippet,
            path.display().to_string(),
            format!("line {line}, column {column}"),
            excerpt,
        )
    }

    pub fn bind_to_finding(mut self, finding_id: impl Into<String>) -> Self {
        self.finding_id = finding_id.into();
        self.reseal()
    }

    pub fn with_source_sha256(mut self, source_sha256: impl Into<String>) -> Self {
        self.source_sha256 = source_sha256.into();
        self.reseal()
    }

    pub fn with_provenance(mut self, provenance: EvidenceProvenance) -> Self {
        self.provenance = Some(provenance);
        self.reseal()
    }

    pub fn with_confidence(mut self, confidence: Confidence) -> Self {
        self.confidence = confidence;
        self.reseal()
    }

    pub fn with_validation_status(
        mut self,
        status: EvidenceValidationStatus,
        validator: impl Into<String>,
        at: impl Into<String>,
    ) -> Self {
        self.validation_status = status;
        self.validated_by = validator.into();
        self.validated_at = at.into();
        self.reseal()
    }

    /// Verify that the stored excerpt still matches its digest.
    pub fn verify(&self) -> Result<(), EvidenceError> {
        let actual = sha256_hex(self.excerpt.as_bytes());
        if actual != self.sha256 {
            return Err(EvidenceError::DigestMismatch {
                id: self.id.clone(),
                expected: self.sha256.clone(),
                actual,
            });
        }
        Ok(())
    }

    /// Verify that no metadata (source hash, provenance, confidence, timestamps
    /// or validation state) has changed since the record was sealed.
    pub fn verify_record(&self) -> Result<(), EvidenceError> {
        if self.record_sha256.is_empty() {
            return Err(EvidenceError::RecordDigestMissing(self.id.clone()));
        }
        let actual = self.compute_record_sha256();
        if actual != self.record_sha256 {
            return Err(EvidenceError::RecordDigestMismatch {
                id: self.id.clone(),
                expected: self.record_sha256.clone(),
                actual,
            });
        }
        Ok(())
    }

    /// Recompute the record digest after a deliberate, validated metadata
    /// update. Callers must not use this to hide tampering.
    pub fn reseal(mut self) -> Self {
        self.seal_record();
        self
    }

    pub fn seal_record(&mut self) {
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBundle {
    pub items: Vec<Evidence>,
    pub sealed_at: String,
    /// Digest over the ordered `(id, sha256)` pairs.
    pub manifest_sha256: String,
}

impl EvidenceBundle {
    /// Create and seal a bundle. Items are sorted by ID so the manifest is
    /// independent of discovery order.
    pub fn seal(mut items: Vec<Evidence>) -> Result<Self, EvidenceError> {
        for item in &items {
            item.verify()?;
        }
        items.sort_by(|left, right| left.id.cmp(&right.id));
        let manifest_sha256 = manifest_digest(&items);
        Ok(Self {
            items,
            sealed_at: now_rfc3339(),
            manifest_sha256,
        })
    }

    /// Verify every item digest and the bundle manifest.
    pub fn verify(&self) -> Result<(), EvidenceError> {
        for item in &self.items {
            item.verify()?;
        }
        let actual = manifest_digest(&self.items);
        if actual != self.manifest_sha256 {
            return Err(EvidenceError::ManifestMismatch {
                expected: self.manifest_sha256.clone(),
                actual,
            });
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// The QSEC-02 versioned evidence lifecycle. Serialized state names are the
/// uppercase contract used by schemas, audit records and reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceLifecycle {
    Discovered,
    EvidenceCollected,
    Validated,
    Demonstrated,
    Remediated,
    Rejected,
}

impl EvidenceLifecycle {
    pub const ALL: [EvidenceLifecycle; 6] = [
        Self::Discovered,
        Self::EvidenceCollected,
        Self::Validated,
        Self::Demonstrated,
        Self::Remediated,
        Self::Rejected,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Discovered => "DISCOVERED",
            Self::EvidenceCollected => "EVIDENCE_COLLECTED",
            Self::Validated => "VALIDATED",
            Self::Demonstrated => "DEMONSTRATED",
            Self::Remediated => "REMEDIATED",
            Self::Rejected => "REJECTED",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Remediated | Self::Rejected)
    }

    pub const fn is_independently_validated(self) -> bool {
        matches!(
            self,
            Self::Validated | Self::Demonstrated | Self::Remediated
        )
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        use EvidenceLifecycle::{
            Demonstrated, Discovered, EvidenceCollected, Rejected, Remediated, Validated,
        };
        match self {
            Discovered => matches!(next, EvidenceCollected | Rejected),
            EvidenceCollected => matches!(next, Validated | Rejected),
            Validated => matches!(next, Demonstrated | Remediated | Rejected),
            Demonstrated => matches!(next, Remediated | Rejected),
            Remediated => matches!(next, Rejected),
            Rejected => false,
        }
    }
}

impl std::fmt::Display for EvidenceLifecycle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceReference {
    /// Artifact path relative to the validation root, or an opaque run
    /// identifier when a path is not available.
    pub reference: String,
    /// SHA-256 of the referenced artifact bytes.
    pub sha256: String,
    pub recorded_at: String,
    pub recorded_by: String,
}

impl EvidenceReference {
    pub fn new(
        reference: impl Into<String>,
        sha256: impl Into<String>,
        recorded_by: impl Into<String>,
        recorded_at: impl Into<String>,
    ) -> Self {
        Self {
            reference: reference.into(),
            sha256: sha256.into(),
            recorded_at: recorded_at.into(),
            recorded_by: recorded_by.into(),
        }
    }

    pub fn validate(&self) -> Result<(), EvidenceError> {
        for (value, name) in [
            (self.reference.as_str(), "reference.reference"),
            (self.recorded_by.as_str(), "reference.recorded_by"),
            (self.recorded_at.as_str(), "reference.recorded_at"),
        ] {
            if value.trim().is_empty() {
                return Err(EvidenceError::EmptyCaseField(name));
            }
        }
        if !is_sha256_hex(&self.sha256) {
            return Err(EvidenceError::EmptyCaseField("reference.sha256"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceTransition {
    pub from: EvidenceLifecycle,
    pub to: EvidenceLifecycle,
    pub actor: String,
    pub reason: String,
    pub at: String,
}

/// Hash-sealed lifecycle case for one finding. The case records only evidence
/// references and decisions; evidence payloads live on the finding itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceCase {
    pub schema_version: String,
    pub case_id: String,
    pub finding_id: String,
    pub state: EvidenceLifecycle,
    pub evidence_ids: Vec<String>,
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reproduction: Option<EvidenceReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<EvidenceReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<EvidenceReference>,
    #[serde(default)]
    pub history: Vec<EvidenceTransition>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub case_sha256: String,
}

impl EvidenceCase {
    /// Create a case in `DISCOVERED` and immediately collect the supplied,
    /// finding-bound evidence, leaving it at `EVIDENCE_COLLECTED`. Scanner
    /// output always starts here; it cannot claim validation.
    pub fn collect(
        finding_id: impl Into<String>,
        evidence: &[Evidence],
        actor: impl Into<String>,
        at: impl Into<String>,
    ) -> Result<Self, EvidenceError> {
        let finding_id = finding_id.into();
        if finding_id.trim().is_empty() {
            return Err(EvidenceError::EmptyCaseField("finding_id"));
        }
        if evidence.is_empty() {
            return Err(EvidenceError::EvidenceCaseEmpty);
        }
        let at = at.into();
        if at.trim().is_empty() {
            return Err(EvidenceError::EmptyCaseField("created_at"));
        }
        for item in evidence {
            item.verify()?;
            item.verify_record()?;
            if item.finding_id != finding_id {
                return Err(EvidenceError::UnboundEvidence(item.id.clone()));
            }
        }
        let mut evidence_ids: Vec<String> = evidence
            .iter()
            .map(|item| item.id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        evidence_ids.sort();
        let confidence = evidence
            .iter()
            .map(|item| item.confidence)
            .max()
            .unwrap_or(Confidence::Suspected);
        let mut case = Self {
            schema_version: EVIDENCE_SCHEMA_VERSION.to_string(),
            case_id: stable_id("EVC", &[&finding_id]),
            finding_id,
            state: EvidenceLifecycle::Discovered,
            evidence_ids,
            confidence,
            reproduction: None,
            remediation: None,
            verification: None,
            history: Vec::new(),
            created_at: at.clone(),
            updated_at: at.clone(),
            case_sha256: String::new(),
        };
        case.transition(
            EvidenceLifecycle::EvidenceCollected,
            actor,
            "evidence collected and hash-sealed",
            at,
        )?;
        Ok(case)
    }

    /// Advance the case. Rejected transitions leave the case unchanged.
    pub fn transition(
        &mut self,
        next: EvidenceLifecycle,
        actor: impl Into<String>,
        reason: impl Into<String>,
        at: impl Into<String>,
    ) -> Result<(), EvidenceError> {
        let actor = actor.into();
        let reason = reason.into();
        let at = at.into();
        if actor.trim().is_empty() {
            return Err(EvidenceError::EmptyCaseField("actor"));
        }
        if reason.trim().is_empty() {
            return Err(EvidenceError::EmptyCaseField("reason"));
        }
        if at.trim().is_empty() {
            return Err(EvidenceError::EmptyCaseField("at"));
        }
        if self.state == next || !self.state.can_transition_to(next) {
            return Err(EvidenceError::InvalidLifecycleTransition {
                from: self.state.label().to_string(),
                to: next.label().to_string(),
            });
        }
        if matches!(
            next,
            EvidenceLifecycle::EvidenceCollected | EvidenceLifecycle::Validated
        ) && self.evidence_ids.is_empty()
        {
            return Err(EvidenceError::EvidenceCaseEmpty);
        }
        if next == EvidenceLifecycle::Demonstrated
            && (self.reproduction.is_none() || self.verification.is_none())
        {
            return Err(EvidenceError::MissingReference(
                "reproduction and verification",
            ));
        }
        if next == EvidenceLifecycle::Remediated && self.remediation.is_none() {
            return Err(EvidenceError::MissingReference("remediation"));
        }
        if next == EvidenceLifecycle::Remediated && self.verification.is_none() {
            return Err(EvidenceError::MissingReference("verification"));
        }

        let previous = self.state;
        self.state = next;
        self.updated_at = at.clone();
        self.history.push(EvidenceTransition {
            from: previous,
            to: next,
            actor,
            reason,
            at,
        });
        self.seal();
        Ok(())
    }

    pub fn set_reproduction_reference(&mut self, reference: EvidenceReference) {
        self.reproduction = Some(reference);
        self.seal();
    }

    pub fn set_remediation_reference(&mut self, reference: EvidenceReference) {
        self.remediation = Some(reference);
        self.seal();
    }

    pub fn set_verification_reference(&mut self, reference: EvidenceReference) {
        self.verification = Some(reference);
        self.seal();
    }

    /// Verify the case metadata, hash seal and transition history.
    pub fn verify(&self) -> Result<(), EvidenceError> {
        if self.schema_version != EVIDENCE_SCHEMA_VERSION {
            return Err(EvidenceError::SchemaMismatch {
                expected: EVIDENCE_SCHEMA_VERSION.to_string(),
                actual: self.schema_version.clone(),
            });
        }
        for (value, name) in [
            (self.case_id.as_str(), "case_id"),
            (self.finding_id.as_str(), "finding_id"),
            (self.created_at.as_str(), "created_at"),
            (self.updated_at.as_str(), "updated_at"),
        ] {
            if value.trim().is_empty() {
                return Err(EvidenceError::EmptyCaseField(name));
            }
        }
        if self.case_sha256.is_empty() {
            return Err(EvidenceError::CaseDigestMissing);
        }
        let actual = self.compute_case_sha256();
        if actual != self.case_sha256 {
            return Err(EvidenceError::CaseDigestMismatch {
                expected: self.case_sha256.clone(),
                actual,
            });
        }
        if self.state != EvidenceLifecycle::Discovered && self.evidence_ids.is_empty() {
            return Err(EvidenceError::EvidenceCaseEmpty);
        }
        let unique: BTreeSet<&str> = self.evidence_ids.iter().map(String::as_str).collect();
        if unique.len() != self.evidence_ids.len() {
            return Err(EvidenceError::EvidenceCaseEmpty);
        }
        if self.state == EvidenceLifecycle::Discovered {
            if !self.history.is_empty() {
                return Err(EvidenceError::LifecycleHistoryMismatch(
                    "DISCOVERED must not have history".to_string(),
                ));
            }
        } else {
            if self.history.is_empty() {
                return Err(EvidenceError::LifecycleHistoryMismatch(
                    self.state.label().to_string(),
                ));
            }
            let mut previous = EvidenceLifecycle::Discovered;
            for transition in &self.history {
                if transition.from != previous || !transition.from.can_transition_to(transition.to)
                {
                    return Err(EvidenceError::LifecycleHistoryDisconnected);
                }
                if transition.actor.trim().is_empty()
                    || transition.reason.trim().is_empty()
                    || transition.at.trim().is_empty()
                {
                    return Err(EvidenceError::EmptyCaseField("history"));
                }
                previous = transition.to;
            }
            if previous != self.state {
                return Err(EvidenceError::LifecycleHistoryMismatch(
                    self.state.label().to_string(),
                ));
            }
            if self.updated_at
                != self
                    .history
                    .last()
                    .map(|item| item.at.as_str())
                    .unwrap_or("")
            {
                return Err(EvidenceError::LifecycleHistoryMismatch(
                    "updated_at".to_string(),
                ));
            }
        }
        for (name, reference) in [
            ("reproduction", self.reproduction.as_ref()),
            ("remediation", self.remediation.as_ref()),
            ("verification", self.verification.as_ref()),
        ] {
            if let Some(reference) = reference {
                reference.validate().map_err(|_| {
                    EvidenceError::EmptyCaseField(match name {
                        "reproduction" => "reproduction",
                        "remediation" => "remediation",
                        _ => "verification",
                    })
                })?;
            }
        }
        Ok(())
    }

    pub fn seal(&mut self) {
        self.case_sha256.clear();
        self.case_sha256 = self.compute_case_sha256();
    }

    fn compute_case_sha256(&self) -> String {
        let mut clone = self.clone();
        clone.case_sha256.clear();
        serde_json::to_vec(&clone)
            .map(|bytes| sha256_hex(&bytes))
            .unwrap_or_default()
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn manifest_digest(items: &[Evidence]) -> String {
    let mut hasher = Sha256::new();
    for item in items {
        hasher.update(item.id.as_bytes());
        hasher.update([0x1f]);
        hasher.update(item.sha256.as_bytes());
        hasher.update([0x1e]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn truncate_chars(input: &str, limit: usize) -> String {
    if input.chars().count() <= limit {
        return input.to_string();
    }
    let truncated: String = input.chars().take(limit).collect();
    format!("{truncated}…[truncated]")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Evidence {
        Evidence::from_file_snippet(
            Path::new("src/sign.ts"),
            42,
            9,
            "const signature = secp256k1.sign(message, key);",
        )
        .expect("evidence")
    }

    fn bound() -> Evidence {
        sample().bind_to_finding("QSH-0123456789abcdef0123")
    }

    #[test]
    fn evidence_digest_is_deterministic() {
        let first = sample();
        let second = sample();
        assert_eq!(first.id, second.id);
        assert_eq!(first.sha256, second.sha256);
        first.verify().expect("valid digest");
        first.verify_record().expect("valid record digest");
    }

    #[test]
    fn tampering_is_detected() {
        let mut item = sample();
        item.excerpt.push_str(" tampered");
        assert!(matches!(
            item.verify(),
            Err(EvidenceError::DigestMismatch { .. })
        ));
    }

    #[test]
    fn metadata_tampering_is_detected_by_record_digest() {
        let mut item = sample().with_source_sha256("a".repeat(64));
        item.captured_at = "2020-01-01T00:00:00Z".to_string();
        assert!(matches!(
            item.verify_record(),
            Err(EvidenceError::RecordDigestMismatch { .. })
        ));
    }

    #[test]
    fn bundle_detects_removed_items() {
        let mut bundle = EvidenceBundle::seal(vec![sample()]).expect("seal");
        bundle.items.clear();
        assert!(matches!(
            bundle.verify(),
            Err(EvidenceError::ManifestMismatch { .. })
        ));
    }

    #[test]
    fn secrets_are_redacted_before_hashing() {
        let item = Evidence::from_snippet(
            EvidenceKind::FileSnippet,
            "config.env",
            "line 1",
            "API_TOKEN=super-secret-value",
        )
        .expect("evidence");
        assert!(item.redacted);
        assert!(!item.excerpt.contains("super-secret-value"));
        item.verify().expect("digest of redacted value");
    }

    #[test]
    fn empty_excerpt_is_rejected() {
        assert!(matches!(
            Evidence::from_snippet(EvidenceKind::FileSnippet, "x", "1", "   "),
            Err(EvidenceError::EmptyExcerpt)
        ));
    }

    #[test]
    fn lifecycle_states_serialize_as_the_uppercase_contract() {
        for (state, label) in [
            (EvidenceLifecycle::Discovered, "DISCOVERED"),
            (EvidenceLifecycle::EvidenceCollected, "EVIDENCE_COLLECTED"),
            (EvidenceLifecycle::Validated, "VALIDATED"),
            (EvidenceLifecycle::Demonstrated, "DEMONSTRATED"),
            (EvidenceLifecycle::Remediated, "REMEDIATED"),
            (EvidenceLifecycle::Rejected, "REJECTED"),
        ] {
            assert_eq!(state.label(), label);
            assert_eq!(
                serde_json::to_string(&state).expect("serialize"),
                format!("\"{label}\"")
            );
        }
    }

    #[test]
    fn lifecycle_transitions_are_ordered() {
        assert!(
            EvidenceLifecycle::Discovered.can_transition_to(EvidenceLifecycle::EvidenceCollected)
        );
        assert!(!EvidenceLifecycle::Discovered.can_transition_to(EvidenceLifecycle::Validated));
        assert!(
            EvidenceLifecycle::EvidenceCollected.can_transition_to(EvidenceLifecycle::Validated)
        );
        assert!(EvidenceLifecycle::Validated.can_transition_to(EvidenceLifecycle::Demonstrated));
        assert!(EvidenceLifecycle::Demonstrated.can_transition_to(EvidenceLifecycle::Remediated));
        assert!(!EvidenceLifecycle::Rejected.can_transition_to(EvidenceLifecycle::Discovered));
    }

    #[test]
    fn case_starts_at_evidence_collected_and_is_hash_sealed() {
        let case = EvidenceCase::collect(
            "QSH-0123456789abcdef0123",
            &[bound()],
            "qshield-crypto",
            "2026-12-06T20:00:00Z",
        )
        .expect("case");
        assert_eq!(case.state, EvidenceLifecycle::EvidenceCollected);
        assert_eq!(case.history.len(), 1);
        assert!(!case.case_sha256.is_empty());
        case.verify().expect("case seal");
    }

    #[test]
    fn case_requires_bound_evidence() {
        assert!(matches!(
            EvidenceCase::collect(
                "QSH-0123456789abcdef0123",
                &[sample()],
                "qshield-crypto",
                "2026-12-06T20:00:00Z"
            ),
            Err(EvidenceError::UnboundEvidence(_))
        ));
    }

    #[test]
    fn case_tampering_is_detected() {
        let mut case = EvidenceCase::collect(
            "QSH-0123456789abcdef0123",
            &[bound()],
            "qshield-crypto",
            "2026-12-06T20:00:00Z",
        )
        .expect("case");
        case.state = EvidenceLifecycle::Validated;
        assert!(matches!(
            case.verify(),
            Err(EvidenceError::CaseDigestMismatch { .. })
        ));
    }

    #[test]
    fn demonstration_and_remediation_require_references() {
        let mut case = EvidenceCase::collect(
            "QSH-0123456789abcdef0123",
            &[bound()],
            "qshield-crypto",
            "2026-12-06T20:00:00Z",
        )
        .expect("case");
        case.transition(
            EvidenceLifecycle::Validated,
            "validator",
            "deterministic checks passed",
            "2026-12-06T20:01:00Z",
        )
        .expect("validate");
        assert!(matches!(
            case.transition(
                EvidenceLifecycle::Demonstrated,
                "validator",
                "missing verification",
                "2026-12-06T20:02:00Z"
            ),
            Err(EvidenceError::MissingReference(_))
        ));
        let hash = "b".repeat(64);
        case.set_reproduction_reference(EvidenceReference::new(
            "src/sign.ts",
            hash.clone(),
            "qshield-crypto",
            "2026-12-06T20:00:00Z",
        ));
        case.set_verification_reference(EvidenceReference::new(
            "verification.txt",
            hash.clone(),
            "validator",
            "2026-12-06T20:02:00Z",
        ));
        case.transition(
            EvidenceLifecycle::Demonstrated,
            "validator",
            "verification artifact checked",
            "2026-12-06T20:02:00Z",
        )
        .expect("demonstrate");
        assert!(matches!(
            case.transition(
                EvidenceLifecycle::Remediated,
                "engineer",
                "missing remediation",
                "2026-12-06T20:03:00Z"
            ),
            Err(EvidenceError::MissingReference("remediation"))
        ));
        case.set_remediation_reference(EvidenceReference::new(
            "remediation.patch",
            hash,
            "engineer",
            "2026-12-06T20:03:00Z",
        ));
        case.transition(
            EvidenceLifecycle::Remediated,
            "engineer",
            "patch and verification recorded",
            "2026-12-06T20:03:00Z",
        )
        .expect("remediate");
        case.verify().expect("valid history");
    }

    #[test]
    fn legacy_evidence_round_trips_without_new_fields() {
        let legacy = serde_json::json!({
            "id": "EV-0123456789abcdef0123",
            "kind": "file_snippet",
            "source": "src/sign.ts",
            "locator": "line 42",
            "excerpt": "secp256k1.sign(message, key)",
            "sha256": qsec_core::sha256_hex(b"secp256k1.sign(message, key)"),
            "captured_at": "2026-12-06T20:00:00Z",
            "redacted": false
        });
        let item: Evidence = serde_json::from_value(legacy.clone()).expect("legacy evidence");
        let serialized = serde_json::to_value(&item).expect("serialize");
        assert_eq!(serialized, legacy);
        assert!(matches!(
            item.verify_record(),
            Err(EvidenceError::RecordDigestMissing(_))
        ));
    }

    #[test]
    fn ai_origin_is_explicit_and_not_independent() {
        let provenance = EvidenceProvenance::ai_claim("model-x", "agent");
        assert_eq!(provenance.origin, EvidenceOrigin::AiGenerated);
        assert!(!provenance.origin.is_independent());
        assert!(provenance.ai_assisted);
    }
}
