#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD read-only multi-chain mainnet adapter layer (`qshield-chain`).
//!
//! # Safety model
//!
//! This crate performs **read-only** network I/O only. Every request issued by an adapter is a
//! documented read method (block height, block header, health, status). There is deliberately no
//! code path that can sign, submit, or mutate on-chain state:
//!
//! * No key material type exists in this crate.
//! * No adapter exposes a generic `send_transaction` / `eth_sendRawTransaction` / `sendRawTransaction`.
//! * [`guard::assert_read_only_method`] rejects any RPC method that is not on the explicit allow-list,
//!   so a future edit that attempts to call a write method fails at runtime and in CI.
//!
//! # Reproducibility
//!
//! Adapters are pure functions over a [`Transport`]. The real transport is implemented by
//! [`http::HttpTransport`]; tests and CI use [`http::RecordingHttpTransport`] with captured fixtures,
//! so every adapter behaviour is reproducible offline from a pinned transcript.

pub mod adapters;
pub mod btc_intel;
pub mod btc_l1;
pub mod btc_supply;
pub mod evidence;
pub mod guard;
pub mod http;
pub mod incident;
pub mod pqc;
pub mod pqc_collect;
pub mod registry;
pub mod schedule;
pub mod scorecard;

#[cfg(test)]
mod tests_btc_intel;
#[cfg(test)]
mod tests_supply;

#[cfg(test)]
mod tests_shieldcore;

pub use adapters::{
    AdapterError, AlgorandAdapter, BitcoinAdapter, ChainAdapter, EthereumAdapter, ProviderEndpoint,
    SolanaAdapter, TronAdapter,
};
pub use btc_intel::{BtcDomain, Finding, Level, Routed, page_count, route};
pub use btc_l1::{L1Evidence, L1Provider, Mempool, ProviderFamily, TipObservation};
pub use evidence::{
    Assessment, Evidence, EvidenceOutcome, IntervalStats, Observation, ProbeFacts, Quorum,
    VerificationStatus, classify, explain, interval_stats, quorum,
};
pub use guard::{ReadOnlyViolation, WriteAttempt, assert_read_only_method, is_read_only_method};
pub use http::{HttpResponse, HttpTransport, RecordingHttpTransport, Transport};
pub use incident::{
    Incident, IncidentKind, IncidentState, IncidentStore, Transition, parse_epoch, severity_rank,
};
pub use pqc::{Attribution, DeploymentStatus, IntelligenceItem, Stream, ThreatClass};
pub use registry::{ChainDescriptor, NetworkHealth, RegistryReport, default_registry};

/// The one-sentence summary of this crate's contract, quoted in generated reports.
pub const TRUTH_BOUNDARY_RULE: &str =
    "a blockchain failure and a monitoring failure are different incidents";
#[cfg(test)]
mod tests_schedule;

pub mod pqc_registry;

#[cfg(test)]
mod tests_falcon;

pub mod research_registry;
