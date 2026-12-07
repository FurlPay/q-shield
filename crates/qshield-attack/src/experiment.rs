//! The unit of evidence: one experiment, one outcome, one honest status.

/// What an experiment physically requires to be performed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Requirement {
    /// Runs on this machine with no extra equipment.
    Software,
    /// Needs many timing samples from a local process.
    TimingSamples,
    /// Needs captured power traces from a target device.
    PowerTraces,
    /// Needs electromagnetic traces from a target device.
    EmTraces,
    /// Needs equipment that induces glitches or bit flips.
    FaultInjection,
}

impl Requirement {
    pub fn code(&self) -> &'static str {
        match self {
            Requirement::Software => "SOFTWARE",
            Requirement::TimingSamples => "TIMING_SAMPLES",
            Requirement::PowerTraces => "POWER_TRACES",
            Requirement::EmTraces => "EM_TRACES",
            Requirement::FaultInjection => "FAULT_INJECTION",
        }
    }

    /// Can this be done with only a CPU and an OS?
    pub fn is_software_only(&self) -> bool {
        matches!(self, Requirement::Software | Requirement::TimingSamples)
    }
}

/// Hardware capabilities actually present on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Capability {
    pub software: bool,
    pub timing_samples: bool,
    pub power_traces: bool,
    pub em_traces: bool,
    pub fault_injection: bool,
}

impl Capability {
    /// The only capability set QShield can assume on a general-purpose host.
    pub fn software_only() -> Self {
        Capability {
            software: true,
            timing_samples: true,
            power_traces: false,
            em_traces: false,
            fault_injection: false,
        }
    }

    pub fn supports(&self, r: Requirement) -> bool {
        match r {
            Requirement::Software => self.software,
            Requirement::TimingSamples => self.timing_samples,
            Requirement::PowerTraces => self.power_traces,
            Requirement::EmTraces => self.em_traces,
            Requirement::FaultInjection => self.fault_injection,
        }
    }
}

/// The outcome of one experiment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Outcome {
    /// Executed and the expected effect was observed.
    Observed,
    /// Executed and the expected effect was not observed.
    NotObserved,
    /// Executed and the result did not settle the question.
    Inconclusive,
    /// Executed and the test itself failed (crash, harness error).
    HarnessFailure,
    /// The required hardware was not present, so nothing was run.
    NotRun,
}

impl Outcome {
    pub fn code(&self) -> &'static str {
        match self {
            Outcome::Observed => "OBSERVED",
            Outcome::NotObserved => "NOT_OBSERVED",
            Outcome::Inconclusive => "INCONCLUSIVE",
            Outcome::HarnessFailure => "HARNESS_FAILURE",
            Outcome::NotRun => "NOT_RUN",
        }
    }

    /// Did this experiment actually execute? NOT_RUN executed nothing.
    pub fn executed(&self) -> bool {
        !matches!(self, Outcome::NotRun)
    }
}

/// A recorded experiment result.
#[derive(Debug, Clone)]
pub struct Evidence {
    pub id: &'static str,
    pub target: &'static str,
    pub requirement: Requirement,
    pub outcome: Outcome,
    pub note: String,
}

impl Evidence {
    pub fn code(&self) -> &'static str {
        self.outcome.code()
    }
}

/// An experiment definition, independent of whether it can run.
#[derive(Debug, Clone)]
pub struct Experiment {
    pub id: &'static str,
    pub target: &'static str,
    pub requirement: Requirement,
    pub what: &'static str,
}

impl Experiment {
    /// Run an experiment, or record NOT_RUN if the hardware is absent.
    ///
    /// The closure is only invoked when the requirement is satisfied, so a
    /// missing capability can never produce an Observed outcome.
    pub fn run<F>(&self, caps: &Capability, f: F) -> Evidence
    where
        F: FnOnce() -> (Outcome, String),
    {
        if !caps.supports(self.requirement) {
            return Evidence {
                id: self.id,
                target: self.target,
                requirement: self.requirement,
                outcome: Outcome::NotRun,
                note: format!(
                    "hardware absent: requires {} ({}), which this host does not have",
                    self.requirement.code(),
                    self.what
                ),
            };
        }
        let (outcome, note) = f();
        Evidence {
            id: self.id,
            target: self.target,
            requirement: self.requirement,
            outcome,
            note,
        }
    }
}