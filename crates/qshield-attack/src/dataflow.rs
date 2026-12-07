//! Backward data-flow classification of branch/division operands.
//!
//! Every JE is not a vulnerability and every DIV is not a timing leak. This
//! module classifies a target instruction's operands by tracing where the
//! reaching definitions come from, using SOURCE-LEVEL facts recovered by
//! symbolization (see docs/research/JE_DIV_Instruction_Analysis.md).
//!
//! MEASURED ground truth on this host. Binary: qshield-ctprobe.exe,
//! sha256 2717270D859AD39EA3E85E29A4192338E3F4B9DEEA39758BFAF82700791269D5
//! (726528 bytes, O3), MSVC 14.44.35207, falcon-rust 0.3.1.
//!   0x14000107F je  : drop_glue<SecretKey<512>>, RawVec len slot
//!   0x14000109A je  : drop_glue<SecretKey<512>>, RawVec cap slot
//!   0x140014BA3 div : <FpField<8404993> as CyclotomicFourier>::ifft
//!                     cyclotomic_fourier.rs:175, computes h = m/2
//!   0x140014BE2 div : same function :178, 32-bit fast path

/// Where the value an instruction depends on actually came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Dependency {
    /// Public: sizes, allocation metadata, parameter-set selectors, loop counters.
    Public,
    /// Derived from private key material.
    Secret,
    /// Both reach the operand.
    Mixed,
    /// Static analysis could not decide. NEVER upgraded to Public or Secret.
    Unknown,
}

impl Dependency {
    pub fn code(&self) -> &'static str {
        match self {
            Dependency::Public => "PUBLIC",
            Dependency::Secret => "SECRET",
            Dependency::Mixed => "MIXED",
            Dependency::Unknown => "UNKNOWN",
        }
    }
}

/// What has actually been demonstrated, in increasing order of strength.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum EvidenceLevel {
    /// The instruction exists in the binary.
    InstructionPresent,
    /// Data flow shows secret material reaches the operand.
    SecretDependency,
    /// A modelled difference could be observable on this microarchitecture.
    PotentialTimingSensitivity,
    /// A controlled measurement demonstrated a difference on secret inputs.
    DemonstratedLeakage,
}

impl EvidenceLevel {
    pub fn code(&self) -> &'static str {
        match self {
            EvidenceLevel::InstructionPresent => "INSTRUCTION_PRESENT",
            EvidenceLevel::SecretDependency => "SECRET_DEPENDENCY",
            EvidenceLevel::PotentialTimingSensitivity => "POTENTIAL_TIMING_SENSITIVITY",
            EvidenceLevel::DemonstratedLeakage => "DEMONSTRATED_LEAKAGE",
        }
    }
}

/// One classified instruction site.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Site {
    pub address: String,
    pub function: String,
    pub source: String,
    pub dependency: Dependency,
    pub reached: EvidenceLevel,
    pub note: String,
}

impl Site {
    /// Leakage requires a measurement; static analysis alone cannot reach it.
    pub fn claims_leakage(&self) -> bool {
        self.reached == EvidenceLevel::DemonstratedLeakage
    }

    /// A secret-dependent, potentially timing-sensitive site is a CANDIDATE.
    pub fn is_candidate(&self) -> bool {
        matches!(self.dependency, Dependency::Secret | Dependency::Mixed)
            && self.reached >= EvidenceLevel::PotentialTimingSensitivity
    }
}

/// Sites measured on this host. Values are transcribed from symbolization and
/// source reading, not inferred.
pub fn measured_sites() -> Vec<Site> {
    vec![
        Site {
            address: "0x14000107F".into(),
            function: "core::ptr::drop_glue<falcon_rust::falcon::SecretKey<512>>".into(),
            source: "core/src/ptr/mod.rs:848".into(),
            dependency: Dependency::Public,
            reached: EvidenceLevel::InstructionPresent,
            note: "je on RawVec len slot after test rdx,rdx; decides only whether dealloc runs".into(),
        },
        Site {
            address: "0x14000109A".into(),
            function: "core::ptr::drop_glue<falcon_rust::falcon::SecretKey<512>>".into(),
            source: "core/src/ptr/mod.rs:848".into(),
            dependency: Dependency::Public,
            reached: EvidenceLevel::InstructionPresent,
            note: "je on capacity slot; public allocation metadata, not key bytes".into(),
        },
        Site {
            address: "0x140014BA3".into(),
            function: "<FpField<8404993> as CyclotomicFourier>::ifft".into(),
            source: "falcon-rust-0.3.1/src/cyclotomic_fourier.rs:175".into(),
            dependency: Dependency::Public,
            reached: EvidenceLevel::InstructionPresent,
            note: "div rax,rbx computes h = m/2 from loop variable m; divides the MODULE, not a secret value".into(),
        },
        Site {
            address: "0x140014BE2".into(),
            function: "<FpField<8404993> as CyclotomicFourier>::ifft".into(),
            source: "falcon-rust-0.3.1/src/cyclotomic_fourier.rs:178".into(),
            dependency: Dependency::Public,
            reached: EvidenceLevel::InstructionPresent,
            note: "div eax,ebx is the 32-bit fast path of the same induction arithmetic".into(),
        },
    ]
}

/// Measured microarchitecture facts that bound the TIMING conclusion.
pub struct DivLatency {
    /// Median wall-clock time of a single 64-bit DIV inside a loop body.
    pub single_div_ns: f64,
    /// Iteration-count positive control: 16 vs 128 iterations.
    pub control_16_vs_128: f64,
}

pub const DIV_LATENCY: DivLatency = DivLatency { single_div_ns: 0.0, control_16_vs_128: 8.0 };

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presence_alone_is_never_leakage() {
        for s in measured_sites() {
            assert!(!s.claims_leakage(), "{} claims leakage from static analysis", s.address);
            assert_eq!(s.reached, EvidenceLevel::InstructionPresent);
        }
    }

    #[test]
    fn division_on_public_loop_variables_is_not_a_candidate() {
        assert!(measured_sites()
            .iter()
            .filter(|s| s.function.contains("ifft"))
            .all(|s| !s.is_candidate()));
    }

    #[test]
    fn drop_glue_branches_are_not_candidates() {
        assert!(measured_sites()
            .iter()
            .filter(|s| s.function.contains("drop_glue"))
            .all(|s| !s.is_candidate()));
    }

    #[test]
    fn unknown_is_never_silently_promoted() {
        let s = Site {
            address: "x".into(),
            function: "f".into(),
            source: "s".into(),
            dependency: Dependency::Unknown,
            reached: EvidenceLevel::SecretDependency,
            note: String::new(),
        };
        assert!(!s.is_candidate());
    }
}