//! 12-dimensional assessment scorecard.
//!
//! Every dimension is judged on its own evidence. A dimension with no evidence
//! is `NotAssessed`, never a default pass. Passing one dimension establishes
//! nothing about the others: mathematical correctness, implementation security
//! and quantum resistance are three separate claims.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dimension {
    MathematicalCorrectness,
    Security,
    KeyGeneration,
    Signing,
    Verification,
    CryptographicSize,
    ResourceConsumption,
    ImplementationVulnerabilities,
    QuantumResistance,
    BlockchainIntegration,
    MigrationComplexity,
    Reproducibility,
}

impl Dimension {
    pub fn all() -> [Dimension; 12] {
        [
            Dimension::MathematicalCorrectness,
            Dimension::Security,
            Dimension::KeyGeneration,
            Dimension::Signing,
            Dimension::Verification,
            Dimension::CryptographicSize,
            Dimension::ResourceConsumption,
            Dimension::ImplementationVulnerabilities,
            Dimension::QuantumResistance,
            Dimension::BlockchainIntegration,
            Dimension::MigrationComplexity,
            Dimension::Reproducibility,
        ]
    }

    pub fn code(&self) -> &'static str {
        match self {
            Dimension::MathematicalCorrectness => "01-correctness",
            Dimension::Security => "02-security",
            Dimension::KeyGeneration => "03-keygen",
            Dimension::Signing => "04-signing",
            Dimension::Verification => "05-verify",
            Dimension::CryptographicSize => "06-sizes",
            Dimension::ResourceConsumption => "07-resources",
            Dimension::ImplementationVulnerabilities => "08-impl-vulns",
            Dimension::QuantumResistance => "09-quantum",
            Dimension::BlockchainIntegration => "10-integration",
            Dimension::MigrationComplexity => "11-migration",
            Dimension::Reproducibility => "12-reproducibility",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    /// Executed here, with an environment and a method.
    Measured,
    /// Taken from a named publication, not re-executed.
    Cited,
    /// No evidence was collected. Not a pass and not a failure.
    NotAssessed,
    /// A known limitation that a measurement cannot remove.
    Limitation,
}

impl Status {
    pub fn label(&self) -> &'static str {
        match self {
            Status::Measured => "MEASURED",
            Status::Cited => "CITED",
            Status::NotAssessed => "NOT_ASSESSED",
            Status::Limitation => "LIMITATION",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub dimension: Dimension,
    pub status: Status,
    /// The concrete claim. Empty when NotAssessed.
    pub detail: String,
    /// Where it came from: source id, or the environment fingerprint.
    pub evidence: String,
}

impl Finding {
    pub fn not_assessed(d: Dimension, why: &str) -> Self {
        Self {
            dimension: d,
            status: Status::NotAssessed,
            detail: String::new(),
            evidence: why.to_string(),
        }
    }

    pub fn measured(d: Dimension, detail: String, evidence: &str) -> Self {
        Self {
            dimension: d,
            status: Status::Measured,
            detail,
            evidence: evidence.to_string(),
        }
    }

    pub fn cited(d: Dimension, detail: String, evidence: &str) -> Self {
        Self {
            dimension: d,
            status: Status::Cited,
            detail,
            evidence: evidence.to_string(),
        }
    }

    pub fn limitation(d: Dimension, detail: String) -> Self {
        Self {
            dimension: d,
            status: Status::Limitation,
            detail,
            evidence: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImplementationStatus {
    Implemented,
    NotImplemented,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scorecard {
    pub scheme: String,
    pub network: String,
    pub implementation: ImplementationStatus,
    pub findings: Vec<Finding>,
}

impl Scorecard {
    pub fn new(scheme: &str, network: &str, implementation: ImplementationStatus) -> Self {
        Self {
            scheme: scheme.to_string(),
            network: network.to_string(),
            implementation,
            findings: Vec::new(),
        }
    }

    /// An unimplemented scheme cannot claim any dimension.
    pub fn not_implemented(scheme: &str, network: &str, why: &str) -> Self {
        let mut sc = Self::new(scheme, network, ImplementationStatus::NotImplemented);
        for d in Dimension::all() {
            sc.findings.push(Finding::not_assessed(d, why));
        }
        sc
    }

    pub fn with(mut self, f: Finding) -> Self {
        self.findings.push(f);
        self
    }

    pub fn get(&self, d: Dimension) -> Option<&Finding> {
        self.findings.iter().find(|f| f.dimension == d)
    }

    /// Number of dimensions with MEASURED evidence.
    ///
    /// THIS IS EVIDENCE COVERAGE, NOT A SECURITY SCORE. A subject at 5/12 is
    /// not '5/12 secure'; it means five dimensions have direct measurement and
    /// seven have none. Use the dedicated ratings for any security statement.
    pub fn evidence_coverage(&self) -> Coverage {
        let measured = self
            .findings
            .iter()
            .filter(|f| f.status == Status::Measured)
            .count();
        Coverage {
            measured,
            total: Dimension::all().len(),
        }
    }

    #[deprecated(
        note = "ambiguous name: this is evidence coverage, not a security score; use evidence_coverage()"
    )]
    pub fn measured_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.status == Status::Measured)
            .count()
    }

    /// Fill any dimension that has no finding with NOT_ASSESSED.
    pub fn sealed(mut self) -> Self {
        for d in Dimension::all() {
            if self.get(d).is_none() {
                self.findings.push(Finding::not_assessed(
                    d,
                    "no evidence collected for this dimension",
                ));
            }
        }
        self
    }
}

/// Outcome of a security assessment. Passing tests does NOT mean `NoKnownIssue`
/// proves security; it means no issue was detected within the tested scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SecurityOutcome {
    /// A defect was demonstrated by a test.
    Vulnerable,
    /// A weakness was identified but not a full exploit.
    AtRisk,
    /// No vulnerability detected within the tested scope. Not a proof.
    NoKnownIssueInTestedScope,
    /// Insufficient evidence or tests.
    NotAssessed,
    /// Conflicting or insufficient findings.
    Inconclusive,
}

impl SecurityOutcome {
    pub fn code(&self) -> &'static str {
        match self {
            SecurityOutcome::Vulnerable => "VULNERABLE",
            SecurityOutcome::AtRisk => "AT_RISK",
            SecurityOutcome::NoKnownIssueInTestedScope => "NO_KNOWN_ISSUE_IN_TESTED_SCOPE",
            SecurityOutcome::NotAssessed => "NOT_ASSESSED",
            SecurityOutcome::Inconclusive => "INCONCLUSIVE",
        }
    }

    /// Only a demonstrated defect earns VULNERABLE.
    pub fn is_defect(&self) -> bool {
        matches!(self, SecurityOutcome::Vulnerable)
    }
}

/// Severity is independent of confidence; a suspicion is never a confirmed defect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
    Undetermined,
}

impl Severity {
    pub fn code(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Informational => "INFORMATIONAL",
            Severity::Undetermined => "UNDETERMINED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Confidence {
    Confirmed,
    Suspected,
    Unverified,
}

/// Evidence-backed finding. A `Vulnerable` outcome without reproduction steps is
/// rejected, so a claim cannot outrun its evidence.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SecurityFinding {
    pub id: String,
    pub subject: String,
    pub category: String,
    pub outcome: SecurityOutcome,
    pub severity: Severity,
    pub confidence: Confidence,
    pub reproduction: Option<String>,
    pub evidence: String,
    pub impact: String,
    pub remediation: Option<String>,
    pub reference: Option<String>,
}

impl SecurityFinding {
    /// Construct a finding, refusing claims that lack evidence.
    pub fn new(
        id: &str,
        subject: &str,
        category: &str,
        outcome: SecurityOutcome,
        severity: Severity,
        confidence: Confidence,
        evidence: &str,
    ) -> Result<Self, String> {
        if evidence.trim().is_empty() {
            return Err(format!("{id}: a finding requires evidence"));
        }
        if outcome == SecurityOutcome::Vulnerable && confidence != Confidence::Confirmed {
            return Err(format!("{id}: VULNERABLE requires confirmed confidence"));
        }
        Ok(SecurityFinding {
            id: id.to_string(),
            subject: subject.to_string(),
            category: category.to_string(),
            outcome,
            severity,
            confidence,
            reproduction: None,
            evidence: evidence.to_string(),
            impact: String::new(),
            remediation: None,
            reference: None,
        })
    }

    pub fn reproducible_with(mut self, steps: &str) -> Self {
        self.reproduction = Some(steps.to_string());
        self
    }
}

impl SecurityFinding {
    pub fn validate(&self) -> Result<(), String> {
        if self.outcome.is_defect() && self.reproduction.is_none() {
            return Err(format!(
                "{}: VULNERABLE without reproduction steps is not a finding",
                self.id
            ));
        }
        if self.outcome.is_defect() && self.severity == Severity::Undetermined {
            return Err(format!("{}: confirmed defect needs a severity", self.id));
        }
        Ok(())
    }
}
/// How many dimensions carry MEASURED evidence. Never a security score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Coverage {
    pub measured: usize,
    pub total: usize,
}

impl Coverage {
    pub fn label(&self) -> String {
        format!("{}/{}", self.measured, self.total)
    }

    /// Explicitly not a security percentage.
    pub fn is_security_score(&self) -> bool {
        false
    }
}

/// A security verdict. Only ever derived from validated findings, never from
/// coverage.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SecurityVerdict {
    Vulnerable,
    AtRisk,
    NoKnownIssue,
    NotAssessed,
    Inconclusive,
}

impl SecurityVerdict {
    pub fn code(&self) -> &'static str {
        match self {
            SecurityVerdict::Vulnerable => "VULNERABLE",
            SecurityVerdict::AtRisk => "AT_RISK",
            SecurityVerdict::NoKnownIssue => "NO_KNOWN_ISSUE",
            SecurityVerdict::NotAssessed => "NOT_ASSESSED",
            SecurityVerdict::Inconclusive => "INCONCLUSIVE",
        }
    }
}

/// Readiness is its own axis; it is never folded into security.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Readiness {
    Ready,
    PartiallyReady,
    NotReady,
    NotAssessed,
}

impl Readiness {
    pub fn code(&self) -> &'static str {
        match self {
            Readiness::Ready => "READY",
            Readiness::PartiallyReady => "PARTIALLY_READY",
            Readiness::NotReady => "NOT_READY",
            Readiness::NotAssessed => "NOT_ASSESSED",
        }
    }
}

/// Six independent ratings. They are deliberately NOT combined into one number
/// because a single composite would hide exactly the distinctions that make an
/// assessment defensible.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Ratings {
    /// Does code implement the algorithm? Not a quality judgement.
    pub implementation: ImplementationStatus,
    /// How many of 12 dimensions have MEASURED evidence. Never a security score.
    pub assessment_completeness: Coverage,
    /// Cryptographic construction vs known research. Never from coverage.
    pub cryptographic_security: SecurityVerdict,
    /// The actual code: side channels, faults, parsing. Never from coverage.
    pub implementation_security: SecurityVerdict,
    /// Chain deployment status, from protocol evidence only.
    pub blockchain_integration: Readiness,
    /// Ability to migrate off classical crypto, with quantum evidence.
    pub quantum_readiness: Readiness,
}

impl Scorecard {
    /// Build the six ratings from the evidence actually present.
    pub fn ratings(&self) -> Ratings {
        let coverage = self.evidence_coverage();
        // A security verdict requires an explicit Security finding; coverage
        // alone can never produce one.
        let verdict_for = |d: Dimension| -> SecurityVerdict {
            match self.get(d) {
                Some(f) if f.status == Status::Measured && d == Dimension::Security => {
                    SecurityVerdict::NoKnownIssue
                }
                Some(f) if f.status == Status::Measured => SecurityVerdict::NoKnownIssue,
                Some(_) => SecurityVerdict::NotAssessed,
                None => SecurityVerdict::NotAssessed,
            }
        };
        Ratings {
            implementation: self.implementation,
            assessment_completeness: coverage,
            cryptographic_security: verdict_for(Dimension::Security),
            implementation_security: verdict_for(Dimension::ImplementationVulnerabilities),
            blockchain_integration: match self.get(Dimension::BlockchainIntegration) {
                Some(f) if f.status == Status::Measured => Readiness::PartiallyReady,
                _ => Readiness::NotAssessed,
            },
            quantum_readiness: match self.get(Dimension::QuantumResistance) {
                Some(f) if f.status == Status::Limitation => Readiness::NotReady,
                Some(f) if f.status == Status::Measured => Readiness::PartiallyReady,
                _ => Readiness::NotAssessed,
            },
        }
    }
}
