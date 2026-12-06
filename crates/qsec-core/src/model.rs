use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ParseError {
    #[error("invalid {kind} '{value}'")]
    Invalid { kind: &'static str, value: String },
}

fn invalid(kind: &'static str, value: &str) -> ParseError {
    ParseError::Invalid {
        kind,
        value: value.to_string(),
    }
}

/// The seven independently deployable Q-SECURITY products.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Product {
    QShield,
    QThreat,
    QAttack,
    QBreak,
    QExpose,
    QUnshield,
    QBreach,
}

impl Product {
    pub const ALL: [Product; 7] = [
        Self::QShield,
        Self::QThreat,
        Self::QAttack,
        Self::QBreak,
        Self::QExpose,
        Self::QUnshield,
        Self::QBreach,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::QShield => "q-shield",
            Self::QThreat => "q-threat",
            Self::QAttack => "q-attack",
            Self::QBreak => "q-break",
            Self::QExpose => "q-expose",
            Self::QUnshield => "q-unshield",
            Self::QBreach => "q-breach",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::QShield => "Q-SHIELD",
            Self::QThreat => "Q-THREAT",
            Self::QAttack => "Q-ATTACK",
            Self::QBreak => "Q-BREAK",
            Self::QExpose => "Q-EXPOSE",
            Self::QUnshield => "Q-UNSHIELD",
            Self::QBreach => "Q-BREACH",
        }
    }

    pub const fn id_prefix(self) -> &'static str {
        match self {
            Self::QShield => "QSH",
            Self::QThreat => "QTH",
            Self::QAttack => "QAT",
            Self::QBreak => "QBK",
            Self::QExpose => "QEX",
            Self::QUnshield => "QUN",
            Self::QBreach => "QBR",
        }
    }

    /// Products that perform offensive or externally observable testing and
    /// therefore always require an explicit, unexpired authorization scope.
    pub const fn requires_authorization(self) -> bool {
        matches!(
            self,
            Self::QAttack | Self::QBreak | Self::QExpose | Self::QUnshield | Self::QBreach
        )
    }

    pub const fn is_offensive(self) -> bool {
        matches!(self, Self::QAttack | Self::QUnshield | Self::QBreach)
    }
}

impl fmt::Display for Product {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for Product {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "q-shield" | "qshield" | "shield" => Ok(Self::QShield),
            "q-threat" | "qthreat" | "threat" => Ok(Self::QThreat),
            "q-attack" | "qattack" | "attack" => Ok(Self::QAttack),
            "q-break" | "qbreak" | "break" => Ok(Self::QBreak),
            "q-expose" | "qexpose" | "expose" => Ok(Self::QExpose),
            "q-unshield" | "qunshield" | "unshield" => Ok(Self::QUnshield),
            "q-breach" | "qbreach" | "breach" => Ok(Self::QBreach),
            _ => Err(invalid("product", value)),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Only high and critical findings can trigger an immediate alert, and only
    /// after the finding has passed confirmation. Severity alone is not proof.
    pub const fn is_alert_eligible(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }

    pub const fn weight(self) -> u8 {
        match self {
            Self::Informational => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for Severity {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "informational" | "info" => Ok(Self::Informational),
            "low" => Ok(Self::Low),
            "medium" | "moderate" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(invalid("severity", value)),
        }
    }
}

/// Evidence strength, deliberately separate from lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Suspected,
    Low,
    Medium,
    High,
    Confirmed,
}

impl Confidence {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Suspected => "suspected",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Confirmed => "confirmed",
        }
    }

    pub const fn is_unverified(self) -> bool {
        matches!(self, Self::Suspected)
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for Confidence {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "suspected" | "unverified" => Ok(Self::Suspected),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "confirmed" | "verified" => Ok(Self::Confirmed),
            _ => Err(invalid("confidence", value)),
        }
    }
}

/// Canonical finding lifecycle. `Verified` means remediation was independently
/// re-tested; it is never set by a scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Discovered,
    Triaged,
    Confirmed,
    RemediationPlanned,
    Fixed,
    Verified,
    Closed,
    FalsePositive,
    AcceptedRisk,
    Reopened,
}

impl FindingStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Discovered => "discovered",
            Self::Triaged => "triaged",
            Self::Confirmed => "confirmed",
            Self::RemediationPlanned => "remediation_planned",
            Self::Fixed => "fixed",
            Self::Verified => "verified",
            Self::Closed => "closed",
            Self::FalsePositive => "false_positive",
            Self::AcceptedRisk => "accepted_risk",
            Self::Reopened => "reopened",
        }
    }

    pub const fn is_open(self) -> bool {
        matches!(
            self,
            Self::Discovered
                | Self::Triaged
                | Self::Confirmed
                | Self::RemediationPlanned
                | Self::Fixed
                | Self::Reopened
        )
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Verified | Self::Closed | Self::FalsePositive | Self::AcceptedRisk
        )
    }

    pub const fn is_confirmed(self) -> bool {
        matches!(self, Self::Confirmed | Self::RemediationPlanned)
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        use FindingStatus::{
            AcceptedRisk, Closed, Confirmed, Discovered, FalsePositive, Fixed, RemediationPlanned,
            Reopened, Triaged, Verified,
        };
        match self {
            Discovered => matches!(next, Triaged | Confirmed | FalsePositive | AcceptedRisk),
            Triaged => matches!(next, Confirmed | FalsePositive | AcceptedRisk | Closed),
            Confirmed => matches!(
                next,
                RemediationPlanned | Fixed | FalsePositive | AcceptedRisk
            ),
            RemediationPlanned => matches!(next, Fixed | AcceptedRisk),
            Fixed => matches!(next, Verified | Reopened),
            Verified => matches!(next, Closed | Reopened),
            Closed => matches!(next, Reopened),
            FalsePositive | AcceptedRisk => matches!(next, Reopened),
            Reopened => matches!(next, Triaged | Confirmed | Closed),
        }
    }
}

impl fmt::Display for FindingStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for FindingStatus {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' '], "_")
            .as_str()
        {
            "discovered" => Ok(Self::Discovered),
            "triaged" => Ok(Self::Triaged),
            "confirmed" => Ok(Self::Confirmed),
            "remediation_planned" => Ok(Self::RemediationPlanned),
            "fixed" => Ok(Self::Fixed),
            "verified" => Ok(Self::Verified),
            "closed" => Ok(Self::Closed),
            "false_positive" => Ok(Self::FalsePositive),
            "accepted_risk" => Ok(Self::AcceptedRisk),
            "reopened" => Ok(Self::Reopened),
            _ => Err(invalid("finding_status", value)),
        }
    }
}

/// Cryptographic exposure category. This classification is not an
/// exploitability claim: a Shor-broken algorithm is not "currently exploitable"
/// unless a separate present-day vulnerability exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuantumRisk {
    /// No cryptographic relevance (e.g. plain configuration).
    NotApplicable,
    /// Symmetric/hash primitive with adequate parameters (e.g. AES-256, SHA-256).
    PqAcceptable,
    /// Symmetric security reduced by Grover but still economically safe.
    GroverReduced,
    /// Public-key primitive broken by Shor (RSA, ECC, finite-field DH).
    ShorBroken,
    /// Hybrid construction with both classical and PQ components.
    HybridPq,
    /// A PQ primitive is referenced, but implementation and configuration are unverified.
    PqImplementedUnverified,
    /// Broken for classical reasons (MD5, SHA-1 collisions, weak randomness).
    ClassicallyBroken,
    /// Cannot be determined from available evidence.
    Unknown,
}

impl QuantumRisk {
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotApplicable => "NOT_APPLICABLE",
            Self::PqAcceptable => "PQ_ACCEPTABLE",
            Self::GroverReduced => "GROVER_REDUCED",
            Self::ShorBroken => "SHOR_BROKEN",
            Self::HybridPq => "HYBRID_PQ",
            Self::PqImplementedUnverified => "PQ_IMPLEMENTED_UNVERIFIED",
            Self::ClassicallyBroken => "CLASSICALLY_BROKEN",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub const fn is_quantum_exposure(self) -> bool {
        matches!(self, Self::ShorBroken | Self::GroverReduced)
    }

    pub const fn requires_pq_migration(self) -> bool {
        matches!(
            self,
            Self::ShorBroken | Self::GroverReduced | Self::PqImplementedUnverified
        )
    }
}

impl fmt::Display for QuantumRisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for QuantumRisk {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value
            .trim()
            .to_ascii_uppercase()
            .replace(['-', ' '], "_")
            .as_str()
        {
            "NOT_APPLICABLE" | "NONE" => Ok(Self::NotApplicable),
            "PQ_ACCEPTABLE" | "ACCEPTABLE" => Ok(Self::PqAcceptable),
            "GROVER_REDUCED" => Ok(Self::GroverReduced),
            "SHOR_BROKEN" | "QUANTUM_VULNERABLE" => Ok(Self::ShorBroken),
            "HYBRID_PQ" | "HYBRID" => Ok(Self::HybridPq),
            "PQ_IMPLEMENTED_UNVERIFIED" | "PQC_UNVERIFIED" => Ok(Self::PqImplementedUnverified),
            "CLASSICALLY_BROKEN" => Ok(Self::ClassicallyBroken),
            "UNKNOWN" => Ok(Self::Unknown),
            _ => Err(invalid("quantum_risk", value)),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum AssetCriticality {
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl AssetCriticality {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub const fn weight(self) -> i16 {
        match self {
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }
}

impl fmt::Display for AssetCriticality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for AssetCriticality {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" | "moderate" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            _ => Err(invalid("asset_criticality", value)),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    #[default]
    Local,
    Internal,
    Partner,
    External,
}

impl Exposure {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Internal => "internal",
            Self::Partner => "partner",
            Self::External => "external",
        }
    }
}

impl fmt::Display for Exposure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for Exposure {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "internal" => Ok(Self::Internal),
            "partner" => Ok(Self::Partner),
            "external" | "internet" => Ok(Self::External),
            _ => Err(invalid("exposure", value)),
        }
    }
}

/// Present-day exploitability. This is intentionally independent of quantum
/// classification so reports never imply that a future quantum capability is an
/// active vulnerability today.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Exploitability {
    #[default]
    NotDemonstrated,
    Unknown,
    PresentDayExploitable,
}

impl Exploitability {
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotDemonstrated => "NOT_DEMONSTRATED",
            Self::Unknown => "UNKNOWN",
            Self::PresentDayExploitable => "PRESENT_DAY_EXPLOITABLE",
        }
    }
}

impl fmt::Display for Exploitability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for Exploitability {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value
            .trim()
            .to_ascii_uppercase()
            .replace(['-', ' '], "_")
            .as_str()
        {
            "NOT_DEMONSTRATED" | "NONE" => Ok(Self::NotDemonstrated),
            "UNKNOWN" => Ok(Self::Unknown),
            "PRESENT_DAY_EXPLOITABLE" | "EXPLOITABLE" => Ok(Self::PresentDayExploitable),
            _ => Err(invalid("exploitability", value)),
        }
    }
}

/// Quantum migration urgency, derived only from cryptographic exposure and
/// data/asset lifetime — never from present-day exploitability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumPlanning {
    Immediate,
    Planned,
    Monitor,
    #[default]
    None,
}

impl QuantumPlanning {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::Planned => "planned",
            Self::Monitor => "monitor",
            Self::None => "none",
        }
    }
}

/// A snapshot of the scoring model at discovery time. Derived scores are stored
/// so historical reports remain reproducible if scoring rules later change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RiskSnapshot {
    pub operational_score: u8,
    pub quantum_score: u8,
    pub priority: Severity,
    #[serde(default)]
    pub quantum_planning: QuantumPlanning,
    #[serde(default)]
    pub rationale: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering_and_alert_gate() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High.is_alert_eligible());
        assert!(!Severity::Medium.is_alert_eligible());
        assert_eq!("INFO".parse::<Severity>().unwrap(), Severity::Informational);
    }

    #[test]
    fn quantum_risk_labels_are_stable() {
        for label in [
            "NOT_APPLICABLE",
            "PQ_ACCEPTABLE",
            "GROVER_REDUCED",
            "SHOR_BROKEN",
            "HYBRID_PQ",
            "PQ_IMPLEMENTED_UNVERIFIED",
            "CLASSICALLY_BROKEN",
            "UNKNOWN",
        ] {
            let parsed: QuantumRisk = label.parse().expect("known label");
            assert_eq!(parsed.label(), label);
        }
        assert!(QuantumRisk::ShorBroken.is_quantum_exposure());
        assert!(!QuantumRisk::ClassicallyBroken.is_quantum_exposure());
    }

    #[test]
    fn lifecycle_transitions_are_one_way_where_required() {
        assert!(FindingStatus::Discovered.can_transition_to(FindingStatus::Triaged));
        assert!(FindingStatus::Confirmed.can_transition_to(FindingStatus::Fixed));
        assert!(FindingStatus::Fixed.can_transition_to(FindingStatus::Verified));
        assert!(!FindingStatus::Discovered.can_transition_to(FindingStatus::Verified));
        assert!(!FindingStatus::Closed.can_transition_to(FindingStatus::Confirmed));
        assert!(FindingStatus::Verified.can_transition_to(FindingStatus::Reopened));
    }

    #[test]
    fn product_authorization_classes_are_explicit() {
        assert!(!Product::QShield.requires_authorization());
        assert!(Product::QAttack.requires_authorization());
        assert!(Product::QAttack.is_offensive());
        assert!(!Product::QBreak.is_offensive());
        assert!("qshield".parse::<Product>().is_ok());
    }
}
