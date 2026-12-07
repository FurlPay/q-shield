//! Read-only chain adapters. One module per family; all obey [`crate::guard`].

pub mod algorand;
pub mod bitcoin;
pub mod ethereum;
pub mod solana;
pub mod tron;

use crate::guard::assert_read_only_method;
use crate::http::{HttpRequest, HttpResponse, Transport, redact_url};
use qshield_alerts::Severity;
use qshield_alerts::chain::{ChainEvent, ChainEventType, Finality, Verification};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use algorand::AlgorandAdapter;
pub use bitcoin::BitcoinAdapter;
pub use ethereum::EthereumAdapter;
pub use solana::SolanaAdapter;
pub use tron::TronAdapter;

/// Every way an adapter call can fail. No variant ever represents a write attempt succeeding.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub enum AdapterError {
    /// The read-only gate rejected the method (should be unreachable in-tree).
    #[error("read-only violation: {0}")]
    ReadOnly(#[from] crate::guard::WriteAttempt),
    #[error("transport failure against {provider}: {detail}")]
    Transport { provider: String, detail: String },
    #[error("HTTP {status} from {provider}")]
    HttpStatus { provider: String, status: u16 },
    #[error("malformed response from {provider}: {detail}")]
    Malformed { provider: String, detail: String },
    #[error("no provider endpoint is configured for {0}")]
    NoProvider(String),
    #[error("all providers failed for {network}: {detail}")]
    AllProvidersFailed { network: String, detail: String },
}

/// One RPC endpoint for one network. `label` is a stable identifier, never a credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderEndpoint {
    pub label: String,
    pub url: String,
    /// Conventional block time used to decide whether the observer is lagging.
    #[serde(default = "default_block_time")]
    pub expected_block_time_secs: u64,
}

fn default_block_time() -> u64 {
    12
}

/// A provider's answer for one probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub provider: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub error: Option<String>,
    pub payload: Option<String>,
}

/// A cipher suite the observed network is known to depend on, with its quantum status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherDependency {
    pub primitive: String,
    pub purpose: String,
    pub quantum_status: QuantumStatus,
    pub evidence: String,
}

/// Cryptographic quantum posture of a deployed primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumStatus {
    /// Broken by Shor's algorithm given a cryptographically relevant quantum computer.
    BrokenByShor,
    /// Quadratic Grover speedup only; effective security halved but not reduced to zero.
    WeakenedByGrover,
    /// Believed resistant to both Shor and Grover at deployed parameters.
    PostQuantum,
    /// Not yet assessed by Q-SHIELD.
    Unassessed,
}

impl QuantumStatus {
    /// Human/CI readable label. Used in reports and generated dashboards.
    pub const fn label(self) -> &'static str {
        match self {
            Self::BrokenByShor => "BROKEN_BY_SHOR",
            Self::WeakenedByGrover => "WEAKENED_BY_GROVER",
            Self::PostQuantum => "POST_QUANTUM",
            Self::Unassessed => "UNASSESSED",
        }
    }
}

impl std::fmt::Display for QuantumStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// Result of probing one network: every provider answer plus the canonical tip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub network: String,
    pub chain_id: String,
    pub providers: Vec<ProbeResult>,
    /// Highest tip any provider reported (None when every provider failed).
    #[serde(default)]
    pub tip_height: Option<u64>,
    /// Consecutive block hash/provider disagreement indicator.
    pub verification: Verification,
    pub observed_at: String,
    pub latency_ms: u64,
}

impl HealthReport {
    /// True when at least one provider answered successfully.
    pub fn is_reachable(&self) -> bool {
        self.providers.iter().any(|p| p.ok)
    }

    /// True when every configured provider failed: the fail-visible P1 condition.
    pub fn is_total_outage(&self) -> bool {
        !self.is_reachable()
    }

    pub fn successful(&self) -> impl Iterator<Item = &ProbeResult> {
        self.providers.iter().filter(|p| p.ok)
    }
}

/// The uniform interface every chain adapter implements.
///
/// The trait is deliberately `dyn`-compatible: the transport arrives as a trait object so the
/// registry can hold `Box<dyn ChainAdapter>` and new networks can be registered at runtime without
/// a recompile. There is exactly one method group per adapter, and none of them can write.
pub trait ChainAdapter {
    /// Stable network label, e.g. `ethereum-mainnet`.
    fn network(&self) -> &str;

    /// CAIP-2 style chain identifier.
    fn chain_id(&self) -> &str;

    /// Documented cryptographic dependencies of the deployed network.
    fn cipher_dependencies(&self) -> Vec<CipherDependency>;

    /// Probe every configured provider, with automatic failover semantics.
    fn health(&self, transport: &dyn Transport, observed_at: &str) -> HealthReport;

    /// Network properties reported by the provider (finality, slots, versions).
    fn profile(&self, transport: &dyn Transport) -> Result<Vec<(String, String)>, AdapterError>;

    /// Emit normalized observations describing the current head of the chain.
    fn observe_head(
        &self,
        transport: &dyn Transport,
        observed_at: &str,
    ) -> Result<Vec<ChainEvent>, AdapterError>;
}

/// Shared helper: issue one gated request and normalize failures.
///
/// Takes `&dyn Transport` so adapter methods can stay `dyn`-compatible while the helper stays
/// monomorphic at the call site.
pub(crate) fn call<T: Transport + ?Sized>(
    transport: &T,
    request: &HttpRequest,
    provider: &str,
) -> Result<HttpResponse, AdapterError> {
    assert_read_only_method(&request.rpc_method).map_err(AdapterError::ReadOnly)?;
    let response = transport
        .execute(request)
        .map_err(|detail| AdapterError::Transport {
            provider: provider.to_string(),
            detail,
        })?;
    if !response.is_success() {
        return Err(AdapterError::HttpStatus {
            provider: provider.to_string(),
            status: response.status,
        });
    }
    Ok(response)
}

/// Shared helper: build a `BlockObserved` event from an adapter observation.
pub(crate) fn block_event(
    network: &str,
    chain_id: &str,
    height: u64,
    block_hash: &str,
    provider: &str,
    verification: Verification,
    finality: Finality,
    observed_at: &str,
    summary: &str,
    evidence_ref: &str,
) -> ChainEvent {
    let mut event = ChainEvent {
        event_id: format!("CHAIN-{}-{}", chain_id, height),
        network: network.to_string(),
        chain_id: chain_id.to_string(),
        event_type: ChainEventType::BlockObserved,
        block_height: Some(height),
        block_hash: if block_hash.is_empty() {
            None
        } else {
            Some(block_hash.to_string())
        },
        transaction_hash: None,
        observed_at: observed_at.to_string(),
        source_provider: redact_url(provider),
        verification,
        finality,
        severity: Severity::Informational,
        evidence_ref: evidence_ref.to_string(),
        summary: summary.to_string(),
        fingerprint: String::new(),
    };
    event.ensure_fingerprint();
    event
}

/// Shared helper: derive provider-agreement verification from probe results.
///
/// Providers are probed sequentially, so two honest providers observing the same chain
/// milliseconds apart legitimately differ by one or two blocks. Agreement is therefore defined as
/// **every successful provider within `tolerance` of the others**, not as bit-identical tips.
/// A tolerance of 0 recovers strict equality, which is what hash-level comparisons need.
pub(crate) fn verification_from(payloads: &[&ProbeResult]) -> Verification {
    verification_with_tolerance(payloads, 2)
}

/// As [`verification_from`], with an explicit block-tolerance window.
pub(crate) fn verification_with_tolerance(
    payloads: &[&ProbeResult],
    tolerance: u64,
) -> Verification {
    let mut heights: Vec<u64> = Vec::new();
    let mut failed = 0usize;
    for p in payloads {
        if !p.ok {
            failed += 1;
            continue;
        }
        match p.payload.as_deref().and_then(|raw| raw.parse::<u64>().ok()) {
            Some(h) => heights.push(h),
            None => failed += 1,
        }
    }
    if heights.is_empty() {
        return Verification::Unavailable;
    }
    let min = heights.iter().copied().min().unwrap_or(0);
    let max = heights.iter().copied().max().unwrap_or(0);
    if max - min > tolerance {
        return Verification::Conflicting;
    }
    if heights.len() == 1 {
        return Verification::SingleSource;
    }
    let _ = failed;
    Verification::MultiSource
}

#[cfg(test)]
mod tests;
