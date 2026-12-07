#![forbid(unsafe_code)]

//! Q-SHIELD automated benchmark intelligence.
//!
//! Turns benchmark artifacts into a monitored, validated, compared history.
//! One pipeline, in order:
//!
//! 1. `ingest` - discover files, hash them, parse, de-duplicate.
//! 2. `stats` - validate each row, then compare runs with a Welch
//!    t-test gated by alpha, |t| and a practical-effect floor.
//! 3. `report` - serialize history, comparison CSV, validation JSON,
//!    trends, the markdown report and the dashboard.
//!
//! Integrity rules enforced throughout:
//!
//! * Raw benchmark files are opened read-only and never modified.
//! * A missing measurement is `None` and renders as `UNKNOWN`.
//!   Nothing is interpolated, defaulted or copied from another operation.
//! * A discrepancy between a reported value and its recomputation is
//!   *flagged*, never corrected in place.
//! * A change is only `CONFIRMED` when the t-test supports it; everything
//!   else stays `PRELIMINARY`.

pub mod demo;
pub mod ingest;
pub mod model;
pub mod parse;
pub mod report;
pub mod stats;
pub mod watch;

#[cfg(test)]
mod tests;

pub use model::{AlgorithmClass, BenchRow, BenchRun, RunProvenance, classify};
pub use stats::{GateConfig, Reliability, RowComparison, RunValidation, Verdict};
