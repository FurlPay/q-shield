//! Trace metadata: a standard record for future physical acquisition.
//!
//! No trace is produced on this host. The format exists so that a trace
//! recorded later, or imported from a public dataset, carries its provenance.

/// Where a trace came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TraceSource {
    /// Captured on hardware by QShield.
    Captured,
    /// Imported from a published dataset.
    Imported,
    /// Produced by a simulator, never by real hardware.
    Simulated,
}

impl TraceSource {
    pub fn code(&self) -> &'static str {
        match self { TraceSource::Captured => "CAPTURED", TraceSource::Imported => "IMPORTED", TraceSource::Simulated => "SIMULATED" }
    }

    /// Only a real capture can count as a physical reproduction.
    pub fn is_physical(&self) -> bool {
        matches!(self, TraceSource::Captured)
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TraceMeta {
    pub experiment_id: String,
    pub hardware_model: String,
    pub firmware_hash: String,
    pub implementation_commit: String,
    pub algorithm: String,
    pub parameter_set: String,
    pub compiler: String,
    pub optimization: String,
    pub source: TraceSource,
    pub sample_rate_hz: Option<u64>,
    pub n_traces: Option<u64>,
    pub input_class: String,
    pub analysis_method: String,
    pub reproduction_status: String,
}

impl TraceMeta {
    /// A record is complete only when provenance fields are filled in.
    pub fn is_complete(&self) -> bool {
        !self.hardware_model.is_empty()
            && !self.implementation_commit.is_empty()
            && !self.firmware_hash.is_empty()
            && !self.experiment_id.is_empty()
    }
}