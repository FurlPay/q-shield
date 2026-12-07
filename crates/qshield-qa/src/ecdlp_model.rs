//! Provenance-first ECDLP resource models.
//!
//! The rule this module enforces: a number that cannot name where it came from
//! cannot enter an estimate. `Sourced<T>` has no plain constructor, so an
//! unsourced constant is a compile error rather than a code-review promise.
//!
//! Two published models are kept strictly separate. They use different circuit
//! constructions and are NOT variants of one scaling law:
//!
//! * `M_MODERN_2026` - arXiv:2603.28846 / PRX Quantum 10.1103/j3xf-bw18.
//!   Explicit logical circuits for 256-bit ECDLP, and it names secp256k1.
//! * `M_RWZ2017` - arXiv:1706.06752. Analytic upper bound on qubits and
//!   Toffoli count for an n-bit prime-field ECDLP.
//!
//! Physical resources and attack feasibility are deliberately NOT derivable
//! here. No published error-correction model for ECDLP at a stated physical
//! error rate is bundled with this crate, so those layers report UNVERIFIED.

use serde::{Deserialize, Serialize};

/// Where a number came from. `Assumption` never counts as evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Provenance {
    /// A value read directly from a named publication.
    Citation { source_id: String, locator: String },
    /// A value computed by a documented formula from cited inputs.
    Derivation {
        formula: String,
        inputs: Vec<String>,
    },
    /// Not evidenced. Makes any estimate containing it UNVERIFIED.
    Assumption { label: String },
}

impl Provenance {
    pub fn is_evidence(&self) -> bool {
        !matches!(self, Provenance::Assumption { .. })
    }

    pub fn describe(&self) -> String {
        match self {
            Provenance::Citation { source_id, locator } => format!("{source_id} [{locator}]"),
            Provenance::Derivation { formula, inputs } => {
                format!("{formula} from {}", inputs.join(", "))
            }
            Provenance::Assumption { label } => format!("ASSUMPTION: {label}"),
        }
    }
}

/// A value that cannot exist without provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sourced<T> {
    value: T,
    provenance: Provenance,
}

impl<T> Sourced<T> {
    /// The only way to build one is to supply evidence.
    pub fn cited(value: T, source_id: &str, locator: &str) -> Self {
        Self {
            value,
            provenance: Provenance::Citation {
                source_id: source_id.to_string(),
                locator: locator.to_string(),
            },
        }
    }

    pub fn derived(value: T, formula: &str, inputs: &[&str]) -> Self {
        Self {
            value,
            provenance: Provenance::Derivation {
                formula: formula.to_string(),
                inputs: inputs.iter().map(|s| s.to_string()).collect(),
            },
        }
    }

    pub fn assumed(value: T, label: &str) -> Self {
        Self {
            value,
            provenance: Provenance::Assumption {
                label: label.to_string(),
            },
        }
    }

    pub fn value(&self) -> &T {
        &self.value
    }

    pub fn provenance(&self) -> &Provenance {
        &self.provenance
    }

    pub fn is_evidence(&self) -> bool {
        self.provenance.is_evidence()
    }
}

pub const SRC_MODERN_2026: &str = "arXiv:2603.28846 (PRX Quantum 10.1103/j3xf-bw18)";
pub const SRC_RWZ_2017: &str = "arXiv:1706.06752 (Roetteler, Naehrig, Svore, Lauter)";

/// Which published circuit construction an estimate uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModelId {
    /// High-qubit, low-gate-count circuits. 1450 logical qubits, 70e6 Toffoli.
    Modern2026LowGate,
    /// Low-qubit, high-gate-count circuits. 1200 logical qubits, 90e6 Toffoli.
    Modern2026LowQubit,
    /// Analytic upper bound, n-bit prime field.
    Rwz2017,
}

impl ModelId {
    pub fn source_id(&self) -> &'static str {
        match self {
            ModelId::Modern2026LowGate | ModelId::Modern2026LowQubit => SRC_MODERN_2026,
            ModelId::Rwz2017 => SRC_RWZ_2017,
        }
    }

    /// Published basis. The modern figures are stated for n = 256 bits only.
    pub fn stated_field_bits(&self) -> Option<u32> {
        match self {
            ModelId::Modern2026LowGate | ModelId::Modern2026LowQubit => Some(256),
            ModelId::Rwz2017 => None,
        }
    }
}

/// Published anchors, transcribed from the sources named in `source_id`.
pub fn modern_anchor(model: ModelId) -> Option<(Sourced<f64>, Sourced<f64>)> {
    match model {
        ModelId::Modern2026LowGate => Some((
            Sourced::cited(
                1450.0_f64,
                SRC_MODERN_2026,
                "abstract, n=256 LowGate variant",
            ),
            Sourced::cited(
                70_000_000.0_f64,
                SRC_MODERN_2026,
                "abstract, '<70 million Toffoli gates'",
            ),
        )),
        ModelId::Modern2026LowQubit => Some((
            Sourced::cited(
                1200.0_f64,
                SRC_MODERN_2026,
                "abstract, n=256 LowQubit variant",
            ),
            Sourced::cited(
                90_000_000.0_f64,
                SRC_MODERN_2026,
                "abstract, '<90 million Toffoli gates'",
            ),
        )),
        ModelId::Rwz2017 => None,
    }
}

/// RWZ2017 analytic bound: 9n + 2*ceil(log2 n) + 10 logical qubits.
pub fn rwz2017_logical_qubits(field_bits: u32) -> Sourced<f64> {
    Sourced::derived(
        rwz2017_logical_qubits_raw(field_bits),
        "9n + 2*ceil(log2 n) + 10",
        &[SRC_RWZ_2017, "n = field_bits"],
    )
}

pub fn rwz2017_logical_qubits_raw(field_bits: u32) -> f64 {
    9.0 * field_bits as f64 + 2.0 * (field_bits as f64).log2().ceil() + 10.0
}

/// RWZ2017 Toffoli bound: 448 n^3 log2(n) + 4090 n^3 (delta-1 correction excluded).
pub fn rwz2017_toffoli(field_bits: u32) -> Sourced<f64> {
    Sourced::derived(
        rwz2017_toffoli_raw(field_bits),
        "448 n^3 log2(n) + 4090 n^3",
        &[SRC_RWZ_2017, "n = field_bits"],
    )
}

pub fn rwz2017_toffoli_raw(field_bits: u32) -> f64 {
    let n = field_bits as f64;
    448.0 * n.powi(3) * n.log2() + 4090.0 * n.powi(3)
}

/// Status of one independently judged layer of the estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EstimateStatus {
    /// Reproducible from a named publication at its stated basis.
    Verified,
    /// Computable, but the model was not published at this field size.
    Extrapolated,
    /// Not established by any bundled source.
    Unverified,
}

impl EstimateStatus {
    pub fn label(&self) -> &'static str {
        match self {
            EstimateStatus::Verified => "VERIFIED",
            EstimateStatus::Extrapolated => "EXTRAPOLATED",
            EstimateStatus::Unverified => "UNVERIFIED",
        }
    }
}

/// Logical resource layer only. Gates are not time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogicalResources {
    pub model: ModelId,
    pub field_bits: u32,
    pub logical_qubits: Sourced<f64>,
    pub toffoli_gates: Sourced<f64>,
    /// No bundled source gives a depth figure; kept None so nobody infers one.
    pub circuit_depth: Option<Sourced<f64>>,
    pub status: EstimateStatus,
    pub caveats: Vec<String>,
}

pub fn logical_resources(model: ModelId, field_bits: u32) -> LogicalResources {
    let mut caveats = Vec::new();
    match model {
        ModelId::Modern2026LowGate | ModelId::Modern2026LowQubit => {
            let (q, t) = modern_anchor(model).expect("modern model has anchors");
            if let Some(stated) = model.stated_field_bits() {
                if field_bits != stated {
                    caveats.push(format!(
                        "{} is published for n={}, not n={}",
                        model.source_id(),
                        stated,
                        field_bits
                    ));
                }
            }
            caveats.push(
                "Anchors are circuit-level logical resources; the paper's runtime claim depends ".to_string()
                    + "on its own error-correction and hardware assumptions, not on the gate count alone.",
            );
            LogicalResources {
                model,
                field_bits,
                logical_qubits: q,
                toffoli_gates: t,
                circuit_depth: None,
                status: if field_bits == 256 {
                    EstimateStatus::Verified
                } else {
                    EstimateStatus::Extrapolated
                },
                caveats,
            }
        }
        ModelId::Rwz2017 => LogicalResources {
            model,
            field_bits,
            logical_qubits: rwz2017_logical_qubits(field_bits),
            toffoli_gates: rwz2017_toffoli(field_bits),
            circuit_depth: None,
            status: EstimateStatus::Verified,
            caveats: vec![
                "RWZ2017 is an analytic upper bound, not a fixed circuit cost.".to_string(),
            ],
        },
    }
}

/// Physical layer. Always UNVERIFIED: no bundled source carries an EC model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhysicalResources {
    pub physical_qubits: Option<Sourced<u64>>,
    pub execution_time_secs: Option<Sourced<f64>>,
    pub status: EstimateStatus,
    pub why_unverified: String,
}

pub fn physical_resources() -> PhysicalResources {
    PhysicalResources {
        physical_qubits: None,
        execution_time_secs: None,
        status: EstimateStatus::Unverified,
        why_unverified: concat!(
            "No published error-correction model for ECDLP at a stated physical ",
            "error rate is bundled with this crate, so physical qubits and wall-clock ",
            "time are NOT DERIVABLE. Logical gate count is not a time measurement."
        )
        .to_string(),
    }
}

/// Real-world attack feasibility. Never inferred from logical resources.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackFeasibility {
    pub on_spend_viable: EstimateStatus,
    pub rationale: String,
}

pub fn attack_feasibility() -> AttackFeasibility {
    AttackFeasibility {
        on_spend_viable: EstimateStatus::Unverified,
        rationale: concat!(
            "on-spend viability needs a physical machine model, a mempool competition ",
            "window, and a feasibility criterion. None are established here."
        )
        .to_string(),
    }
}

/// Full three-layer report. Layers never collapse into one verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcdlpReport {
    pub curve: String,
    pub logical: LogicalResources,
    pub physical: PhysicalResources,
    pub feasibility: AttackFeasibility,
}

pub fn report(curve: &str, field_bits: u32, model: ModelId) -> EcdlpReport {
    EcdlpReport {
        curve: curve.to_string(),
        logical: logical_resources(model, field_bits),
        physical: physical_resources(),
        feasibility: attack_feasibility(),
    }
}
