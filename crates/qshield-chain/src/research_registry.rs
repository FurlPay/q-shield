//! Research registry: published attacks, and whether they apply HERE.
//!
//! A paper describing an attack is never recorded as a vulnerability in a
//! local implementation. Each paper carries a `ReproductionStatus` that only
//! moves to `Reproduced` after a local experiment demonstrates it.
//!
//! Every entry below was fetched and read during this session; nothing is
//! transcribed from memory or from a summary.

/// How far QShield got in reproducing a paper's claim LOCALLY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ReproductionStatus {
    /// Not started.
    NotAttempted,
    /// The paper targets hardware or conditions not present here.
    NotApplicable,
    /// A local experiment produced the reported effect.
    Reproduced,
    /// A local experiment did not produce the effect.
    NotReproduced,
    /// Some but not all of the claim was observed.
    PartiallyReproduced,
    /// The attempt could not settle the question.
    Inconclusive,
}

impl ReproductionStatus {
    pub fn code(&self) -> &'static str {
        match self {
            ReproductionStatus::NotAttempted => "NOT_ATTEMPTED",
            ReproductionStatus::NotApplicable => "NOT_APPLICABLE",
            ReproductionStatus::Reproduced => "REPRODUCED",
            ReproductionStatus::NotReproduced => "NOT_REPRODUCED",
            ReproductionStatus::PartiallyReproduced => "PARTIALLY_REPRODUCED",
            ReproductionStatus::Inconclusive => "INCONCLUSIVE",
        }
    }

    /// Only a demonstrated local effect may raise a security verdict.
    pub fn supports_finding(&self) -> bool {
        matches!(self, ReproductionStatus::Reproduced)
    }
}

/// What kind of evidence an attack needs. Determines whether a software-only
/// host can even attempt it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttackRequirement {
    /// Runs in software on this machine.
    Software,
    /// Needs timing measurement of a local binary.
    TimingMeasurement,
    /// Needs power or EM trace capture from physical hardware.
    PhysicalLeakage,
    /// Needs physical fault injection equipment.
    FaultInjection,
}

impl AttackRequirement {
    pub fn code(&self) -> &'static str {
        match self {
            AttackRequirement::Software => "SOFTWARE",
            AttackRequirement::TimingMeasurement => "TIMING_MEASUREMENT",
            AttackRequirement::PhysicalLeakage => "PHYSICAL_LEAKAGE",
            AttackRequirement::FaultInjection => "FAULT_INJECTION",
        }
    }

    /// A desktop can attempt these; the others require a lab.
    pub fn is_attemptable_here(&self) -> bool {
        matches!(
            self,
            AttackRequirement::Software | AttackRequirement::TimingMeasurement
        )
    }
}

/// One published result, with the metadata QShield actually verified.
#[derive(Debug, Clone)]
pub struct Paper {
    pub id: &'static str,
    pub title: &'static str,
    pub authors: &'static [&'static str],
    pub venue: &'static str,
    pub url: &'static str,
    pub targets: &'static str,
    pub requirement: AttackRequirement,
    pub claim: &'static str,
    pub status: ReproductionStatus,
    pub status_reason: &'static str,
}

/// Papers whose metadata was fetched and read from the publisher during the
/// December 2026 research pass.
pub const PAPERS: &[Paper] = &[
    Paper {
        id: "ePrint-2025-2159",
        title: "One Fell Swoop: A Single-Trace Key-Recovery Attack on the Falcon Signing Algorithm",
        authors: &["Kang Li", "Shouran Ma", "Haochen Dou", "Qian Guo"],
        venue: "IACR ePrint 2025/2159",
        url: "https://eprint.iacr.org/2025/2159",
        targets: "Falcon / FN-DSA signing",
        requirement: AttackRequirement::PhysicalLeakage,
        claim: "single power trace recovers the key from FP conversion and FFT leakage",
        status: ReproductionStatus::NotApplicable,
        status_reason: "requires power-trace capture hardware; none on this host",
    },
    Paper {
        id: "ePrint-2026-2656",
        title: "Falcon Key Recovery from Joint Sampler Leakages",
        authors: &[
            "Youngchang Kim",
            "Yongseong Park",
            "Jaeho Jeon",
            "Young-Sik Kim",
        ],
        venue: "IACR ePrint 2026/2656",
        url: "https://eprint.iacr.org/2026/2656",
        targets: "Falcon / FN-DSA, c-fn-dsa",
        requirement: AttackRequirement::PhysicalLeakage,
        claim: "fusing three sampler observations recovers the key",
        status: ReproductionStatus::NotApplicable,
        status_reason: "requires power measurement of discrete Gaussian sampling",
    },
    Paper {
        id: "ePrint-2026-3095",
        title: "Falcon Punch: A Practical Electromagnetic Fault Attack on Falcon Signature Verification",
        authors: &["Gaspard Billaud", "Alexis Viandon", "Gauthier Cler"],
        venue: "IACR ePrint 2026/3095",
        url: "https://eprint.iacr.org/2026/3095",
        targets: "Falcon / FN-DSA verification",
        requirement: AttackRequirement::FaultInjection,
        claim: "EM fault injection makes the verifier accept a forged signature",
        status: ReproductionStatus::NotApplicable,
        status_reason: "requires EM fault injection equipment",
    },
    Paper {
        id: "ePrint-2026-2567",
        title: "A Systematic Evaluation of Fault Attacks and Countermeasures on ML-DSA Rejection Sampling",
        authors: &["Yulong Meng"],
        venue: "IACR ePrint 2026/2567",
        url: "https://eprint.iacr.org/2026/2567",
        targets: "ML-DSA (FIPS 204)",
        requirement: AttackRequirement::FaultInjection,
        claim: "the third rejection check re-verifies a condition already implied by check 2",
        status: ReproductionStatus::NotApplicable,
        status_reason: "requires fault injection into rejection sampling",
    },
];

impl Paper {
    /// Honest one-line status for reports.
    pub fn status_line(&self) -> String {
        format!(
            "{}: {} ({})",
            self.id,
            self.status.code(),
            self.status_reason
        )
    }
}

pub fn find(id: &str) -> Option<&'static Paper> {
    PAPERS.iter().find(|p| p.id == id)
}

/// Papers that could in principle be attempted on software-only hardware.
pub fn attemptable_here() -> Vec<&'static Paper> {
    PAPERS
        .iter()
        .filter(|p| p.requirement.is_attemptable_here())
        .collect()
}
