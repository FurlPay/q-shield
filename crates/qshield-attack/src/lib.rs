//! PSIAB — PQC Signature Implementation Attack Benchmark.
//!
//! The central discipline of this crate: an experiment records what hardware
//! it needs, and the framework refuses to report any result for an experiment
//! whose hardware is absent. There is no path that turns a missing power trace
//! into a security conclusion.

pub mod experiment;
pub mod harness;
pub mod papers;
pub mod state;
pub mod dataflow;
pub mod disasm;
pub mod evidence;
pub mod timing;
pub mod toolchain;
pub mod traces;

pub use experiment::{Capability, Evidence, Experiment, Outcome, Requirement};
pub use harness::{Hardware, Harness};