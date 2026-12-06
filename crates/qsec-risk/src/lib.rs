#![forbid(unsafe_code)]

//! `qsec-risk` — transparent, deterministic risk scoring.
//!
//! Two scores are produced and never merged:
//! - `operational_score` estimates present-day business risk from severity,
//!   evidence confidence, demonstrated exploitability, exposure and asset
//!   criticality.
//! - `quantum_score` estimates migration urgency from the cryptographic
//!   classification, asset criticality and data lifetime.
//!
//! This separation prevents a theoretical quantum exposure from being reported
//! as a currently exploitable vulnerability, and prevents a present-day bug from
//! being hidden inside a "quantum readiness" number.

use qsec_core::{
    AssetCriticality, Confidence, Exploitability, Exposure, QuantumPlanning, QuantumRisk,
    RiskSnapshot, Severity,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskInput {
    pub severity: Severity,
    pub confidence: Confidence,
    pub exploitability: Exploitability,
    pub quantum_risk: QuantumRisk,
    pub criticality: AssetCriticality,
    pub exposure: Exposure,
    /// Whether the protected data must remain confidential for decades (for
    /// example identity documents or long-term signing keys).
    pub long_lived_confidentiality: bool,
}

impl Default for RiskInput {
    fn default() -> Self {
        Self {
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            exploitability: Exploitability::NotDemonstrated,
            quantum_risk: QuantumRisk::Unknown,
            criticality: AssetCriticality::Medium,
            exposure: Exposure::Local,
            long_lived_confidentiality: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub operational_score: u8,
    pub quantum_score: u8,
    pub priority: Severity,
    pub quantum_planning: QuantumPlanning,
    pub rationale: Vec<String>,
}

impl RiskAssessment {
    pub fn snapshot(&self) -> RiskSnapshot {
        RiskSnapshot {
            operational_score: self.operational_score,
            quantum_score: self.quantum_score,
            priority: self.priority,
            quantum_planning: self.quantum_planning,
            rationale: self.rationale.clone(),
        }
    }
}

pub fn assess(input: &RiskInput) -> RiskAssessment {
    let (operational_score, mut rationale) = operational_score(input);
    let (quantum_score, quantum_rationale, quantum_planning) = quantum_score(input);
    rationale.extend(quantum_rationale);
    let priority = priority_for(operational_score);
    RiskAssessment {
        operational_score,
        quantum_score,
        priority,
        quantum_planning,
        rationale,
    }
}

fn operational_score(input: &RiskInput) -> (u8, Vec<String>) {
    let base = match input.severity {
        Severity::Critical => 80,
        Severity::High => 60,
        Severity::Medium => 40,
        Severity::Low => 20,
        Severity::Informational => 5,
    };
    let confidence = match input.confidence {
        Confidence::Confirmed => 15,
        Confidence::High => 10,
        Confidence::Medium => 0,
        Confidence::Low => -10,
        Confidence::Suspected => -25,
    };
    let exploitability = match input.exploitability {
        Exploitability::PresentDayExploitable => 20,
        Exploitability::Unknown => 0,
        Exploitability::NotDemonstrated => -10,
    };
    let criticality = match input.criticality {
        AssetCriticality::Critical => 10,
        AssetCriticality::High => 5,
        AssetCriticality::Medium => 0,
        AssetCriticality::Low => -5,
    };
    let exposure = match input.exposure {
        Exposure::External => 10,
        Exposure::Partner => 5,
        Exposure::Internal => 0,
        Exposure::Local => -5,
    };
    let score = clamp(base + confidence + exploitability + criticality + exposure);
    let rationale = vec![
        format!("operational base {} from severity {}", base, input.severity),
        format!(
            "operational modifiers: confidence {confidence:+}, exploitability {exploitability:+}, criticality {criticality:+}, exposure {exposure:+}"
        ),
    ];
    (score, rationale)
}

fn quantum_score(input: &RiskInput) -> (u8, Vec<String>, QuantumPlanning) {
    let base = match input.quantum_risk {
        QuantumRisk::ShorBroken => 80,
        QuantumRisk::PqImplementedUnverified => 50,
        QuantumRisk::GroverReduced => 40,
        QuantumRisk::Unknown => 30,
        QuantumRisk::HybridPq => 10,
        QuantumRisk::PqAcceptable | QuantumRisk::ClassicallyBroken | QuantumRisk::NotApplicable => {
            0
        }
    };
    if base == 0 {
        return (
            0,
            vec![format!(
                "quantum score 0: {} requires no quantum migration",
                input.quantum_risk
            )],
            QuantumPlanning::None,
        );
    }
    let criticality = match input.criticality {
        AssetCriticality::Critical => 10,
        AssetCriticality::High => 5,
        _ => 0,
    };
    let lifetime = if input.long_lived_confidentiality && input.quantum_risk.is_quantum_exposure() {
        10
    } else {
        0
    };
    let exposure =
        if input.quantum_risk == QuantumRisk::ShorBroken && input.exposure == Exposure::External {
            5
        } else {
            0
        };
    let score = clamp(base + criticality + lifetime + exposure);
    let planning = match input.quantum_risk {
        QuantumRisk::ShorBroken
            if input.exposure == Exposure::External
                || input.criticality == AssetCriticality::Critical
                || input.long_lived_confidentiality =>
        {
            QuantumPlanning::Immediate
        }
        QuantumRisk::ShorBroken | QuantumRisk::PqImplementedUnverified => QuantumPlanning::Planned,
        QuantumRisk::GroverReduced | QuantumRisk::HybridPq | QuantumRisk::Unknown => {
            QuantumPlanning::Monitor
        }
        _ => QuantumPlanning::None,
    };
    let rationale = vec![
        format!(
            "quantum base {base} from {}; criticality +{criticality}, long-lived data +{lifetime}, external exposure +{exposure}",
            input.quantum_risk
        ),
        format!(
            "quantum planning '{}' is migration urgency, not present-day exploitability",
            planning.label()
        ),
    ];
    (score, rationale, planning)
}

fn priority_for(score: u8) -> Severity {
    match score {
        85..=100 => Severity::Critical,
        65..=84 => Severity::High,
        40..=64 => Severity::Medium,
        20..=39 => Severity::Low,
        _ => Severity::Informational,
    }
}

fn clamp(value: i16) -> u8 {
    value.clamp(0, 100) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shor_external() -> RiskInput {
        RiskInput {
            severity: Severity::High,
            confidence: Confidence::High,
            exploitability: Exploitability::NotDemonstrated,
            quantum_risk: QuantumRisk::ShorBroken,
            criticality: AssetCriticality::Critical,
            exposure: Exposure::External,
            long_lived_confidentiality: true,
        }
    }

    #[test]
    fn quantum_exposure_does_not_become_present_day_exploitability() {
        let input = RiskInput {
            exploitability: Exploitability::NotDemonstrated,
            ..shor_external()
        };
        let assessment = assess(&input);
        assert!(assessment.quantum_score >= 80);
        assert!(assessment.operational_score < 100);
        assert!(
            assessment
                .rationale
                .iter()
                .any(|line| line.contains("not present-day exploitability"))
        );
    }

    #[test]
    fn present_day_exploitability_raises_operational_score() {
        let low = assess(&RiskInput {
            exploitability: Exploitability::NotDemonstrated,
            quantum_risk: QuantumRisk::PqAcceptable,
            ..RiskInput::default()
        });
        let high = assess(&RiskInput {
            exploitability: Exploitability::PresentDayExploitable,
            quantum_risk: QuantumRisk::PqAcceptable,
            ..RiskInput::default()
        });
        assert!(high.operational_score > low.operational_score);
        assert_eq!(high.quantum_score, 0);
    }

    #[test]
    fn external_shor_broken_is_immediate_planning() {
        let assessment = assess(&shor_external());
        assert_eq!(assessment.quantum_planning, QuantumPlanning::Immediate);
        assert_eq!(assessment.quantum_score, 100);
    }

    #[test]
    fn symmetric_acceptance_yields_zero_quantum_score() {
        let assessment = assess(&RiskInput {
            quantum_risk: QuantumRisk::PqAcceptable,
            severity: Severity::Low,
            ..RiskInput::default()
        });
        assert_eq!(assessment.quantum_score, 0);
        assert_eq!(assessment.quantum_planning, QuantumPlanning::None);
    }

    #[test]
    fn scores_are_bounded() {
        let assessment = assess(&RiskInput {
            severity: Severity::Critical,
            confidence: Confidence::Confirmed,
            exploitability: Exploitability::PresentDayExploitable,
            quantum_risk: QuantumRisk::ShorBroken,
            criticality: AssetCriticality::Critical,
            exposure: Exposure::External,
            long_lived_confidentiality: true,
        });
        assert!(assessment.operational_score <= 100);
        assert!(assessment.quantum_score <= 100);
        assert_eq!(assessment.priority, Severity::Critical);
    }
}
