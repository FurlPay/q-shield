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
pub mod guard;
pub mod http;
pub mod registry;

pub use adapters::{
    AdapterError, AlgorandAdapter, BitcoinAdapter, ChainAdapter, EthereumAdapter, ProviderEndpoint,
    SolanaAdapter, TronAdapter,
};
pub use guard::{WriteAttempt, ReadOnlyViolation, assert_read_only_method, is_read_only_method};
pub use http::{HttpResponse, HttpTransport, RecordingHttpTransport, Transport};
pub use registry::{default_registry, ChainDescriptor, NetworkHealth, RegistryReport};
