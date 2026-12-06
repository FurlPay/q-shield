#![forbid(unsafe_code)]

//! `qsec-core` — shared domain vocabulary for the Q-SECURITY ecosystem.
//!
//! This crate deliberately contains no product logic. It defines the common
//! classifications, deterministic identifiers, UTC timestamps and redaction
//! primitives used by every product so that findings produced by different
//! engines remain comparable and machine-readable.
//!
//! Design rules enforced here:
//! - Present-day exploitability and quantum exposure are separate types and are
//!   never collapsed into a single score.
//! - Identifiers are deterministic, so repeated scans of unchanged code produce
//!   the same finding ID.
//! - All serialized enums use explicit stable labels.

pub mod ids;
pub mod model;
pub mod redact;
pub mod time;

pub use ids::{sha256_hex, stable_id};
pub use model::{
    AssetCriticality, Confidence, Exploitability, Exposure, FindingStatus, ParseError, Product,
    QuantumPlanning, QuantumRisk, RiskSnapshot, Severity,
};
pub use redact::{redact_excerpt, redact_secrets, redact_string_literals};
pub use time::{now_millis, now_rfc3339, parse_rfc3339_millis, rfc3339_from_millis};
