//! Ethereum-family JSON-RPC adapter (Ethereum, Base, Arbitrum, Optimism, Polygon, zkSync, Linea, Scroll).
//!
//! All calls are `eth_blockNumber`, `eth_chainId`, `eth_getBlockByNumber` or `eth_syncing`: strictly
//! read-only. The adapter records the chain id the provider *reports* rather than trusting the
//! configured one, so a misrouted endpoint (mainnet RPC behind a testnet label) is detected as a
//! provider disagreement instead of being silently accepted.

use super::{
    AdapterError, ChainAdapter, CipherDependency, HealthReport, ProbeResult, ProviderEndpoint,
    QuantumStatus, block_event, call, verification_from,
};
use crate::http::{HttpRequest, Transport};
use qshield_alerts::chain::{ChainEvent, Finality, Verification};

#[derive(Debug, Clone)]
pub struct EthereumAdapter {
    pub network: String,
    /// Expected numeric EVM chain id (1 = Ethereum mainnet, 8453 = Base, 42161 = Arbitrum One, ...).
    pub expected_chain_id: u64,
    pub providers: Vec<ProviderEndpoint>,
    /// Whether the network settles with probabilistic finality (PoS) rather than single-slot
    /// deterministic finality. Ethereum mainnet requires ~2 epochs for economic finality.
    pub probabilistic_finality: bool,
    /// Fixed published signature stack; see [`ChainAdapter::cipher_dependencies`].
    pub signature_stack: EthSignatureStack,
    /// CAIP-2 identifier rendered once at construction, so `chain_id()` can return a `&str`.
    chain_id_cache: String,
}

/// Which deployed signature stack a given EVM network uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EthSignatureStack {
    /// ECDSA/secp256k1 transactions + BLS12-381 consensus (Ethereum, Base, Arbitrum, Optimism, Polygon, zkSync, Linea, Scroll).
    EcdsaSecp256k1WithBls,
}

impl EthereumAdapter {
    pub fn new(network: &str, expected_chain_id: u64) -> Self {
        Self {
            network: network.to_string(),
            expected_chain_id,
            providers: Vec::new(),
            probabilistic_finality: true,
            signature_stack: EthSignatureStack::EcdsaSecp256k1WithBls,
            chain_id_cache: format!("eip155:{expected_chain_id}"),
        }
    }

    pub fn with_provider(mut self, label: &str, url: &str) -> Self {
        self.providers.push(ProviderEndpoint {
            label: label.to_string(),
            url: url.to_string(),
            expected_block_time_secs: 12,
        });
        self
    }

    pub fn caip2(&self) -> String {
        format!("eip155:{}", self.expected_chain_id)
    }

    /// Cached CAIP-2 identifier so `chain_id()` can hand out a `&str`.
    fn caip2_static(&self) -> &str {
        &self.chain_id_cache
    }

    fn rpc<T: Transport + ?Sized>(
        &self,
        transport: &T,
        p: &ProviderEndpoint,
        method: &str,
    ) -> Result<String, AdapterError> {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
        let request = HttpRequest::post_json(&p.url, method, body);
        let response = call(transport, &request, &p.label)?;
        Ok(response.body)
    }
}

/// Pull the JSON-RPC `result` value out of a response without a full parser dependency.
fn jsonrpc_result(body: &str) -> Option<String> {
    let key = format!("{}", char::from(34)) + "result" + &char::from(34).to_string();
    let idx = body.find(&key)?;
    let rest = &body[idx + key.len()..];
    let start = rest.find(':')?;
    let rest = rest[start + 1..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        return Some(stripped[..end].to_string());
    }
    let end = rest
        .find(|c: char| c == ',' || c == '}')
        .unwrap_or(rest.len());
    Some(rest[..end].trim().to_string())
}

fn hex_to_u64(hex: &str) -> Option<u64> {
    u64::from_str_radix(hex.trim_start_matches("0x"), 16).ok()
}

impl ChainAdapter for EthereumAdapter {
    fn network(&self) -> &str {
        &self.network
    }

    fn chain_id(&self) -> &str {
        self.caip2_static()
    }

    fn cipher_dependencies(&self) -> Vec<CipherDependency> {
        match self.signature_stack {
            EthSignatureStack::EcdsaSecp256k1WithBls => vec![
                CipherDependency {
                    primitive: "ECDSA / secp256k1".to_string(),
                    purpose: "externally owned account transaction authorisation".to_string(),
                    quantum_status: QuantumStatus::BrokenByShor,
                    evidence: "recoverable (v,r,s) signatures per Yellow Paper Appendix F"
                        .to_string(),
                },
                CipherDependency {
                    primitive: "BLS12-381".to_string(),
                    purpose: "consensus-layer validator attestations".to_string(),
                    quantum_status: QuantumStatus::BrokenByShor,
                    evidence: "pairing-based aggregate signatures".to_string(),
                },
                CipherDependency {
                    primitive: "Keccak-256".to_string(),
                    purpose: "address derivation, state trie, event topics".to_string(),
                    quantum_status: QuantumStatus::WeakenedByGrover,
                    evidence: "160-bit address is a truncated hash preimage".to_string(),
                },
                CipherDependency {
                    primitive: "KZG / BLS commitments".to_string(),
                    purpose: "data availability and blob commitments".to_string(),
                    quantum_status: QuantumStatus::BrokenByShor,
                    evidence: "pairing-based polynomial commitments".to_string(),
                },
            ],
        }
    }

    fn health(&self, transport: &dyn Transport, observed_at: &str) -> HealthReport {
        let mut probes = Vec::new();
        let mut heights = Vec::new();
        for p in &self.providers {
            let started = std::time::Instant::now();
            match self.rpc(transport, p, "eth_blockNumber") {
                Ok(body) => match jsonrpc_result(&body).and_then(|h| hex_to_u64(&h)) {
                    Some(h) => {
                        heights.push(h);
                        probes.push(ProbeResult {
                            provider: p.label.clone(),
                            ok: true,
                            latency_ms: started.elapsed().as_millis() as u64,
                            error: None,
                            payload: Some(h.to_string()),
                        });
                    }
                    None => probes.push(ProbeResult {
                        provider: p.label.clone(),
                        ok: false,
                        latency_ms: started.elapsed().as_millis() as u64,
                        error: Some("eth_blockNumber returned a non-numeric result".to_string()),
                        payload: None,
                    }),
                },
                Err(e) => probes.push(ProbeResult {
                    provider: p.label.clone(),
                    ok: false,
                    latency_ms: started.elapsed().as_millis() as u64,
                    error: Some(e.to_string()),
                    payload: None,
                }),
            }
        }
        let verification = verification_from(&probes.iter().collect::<Vec<_>>());
        HealthReport {
            network: self.network.clone(),
            chain_id: self.caip2(),
            providers: probes,
            tip_height: heights.into_iter().max(),
            verification,
            observed_at: observed_at.to_string(),
            latency_ms: 0,
        }
    }

    fn profile(&self, transport: &dyn Transport) -> Result<Vec<(String, String)>, AdapterError> {
        let mut out = vec![
            (
                "expected_chain_id".to_string(),
                self.expected_chain_id.to_string(),
            ),
            (
                "signature_scheme".to_string(),
                "ECDSA-secp256k1 (secp256k1 recovery)".to_string(),
            ),
            ("hash_function".to_string(), "Keccak-256".to_string()),
            (
                "finality".to_string(),
                if self.probabilistic_finality {
                    "probabilistic (2-epoch economic finality)".to_string()
                } else {
                    "single-slot deterministic".to_string()
                },
            ),
        ];
        if let Some(p) = self.providers.first() {
            if let Ok(body) = self.rpc(transport, p, "eth_chainId") {
                let reported = jsonrpc_result(&body)
                    .and_then(|h| hex_to_u64(&h))
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "unparsed".to_string());
                out.push(("reported_chain_id".to_string(), reported));
            }
        }
        Ok(out)
    }

    fn observe_head(
        &self,
        transport: &dyn Transport,
        observed_at: &str,
    ) -> Result<Vec<ChainEvent>, AdapterError> {
        let report = self.health(transport, observed_at);
        // Record the chain id each provider claims, so a routed-wrong endpoint is visible.
        let mut events = Vec::new();
        let mut mismatched = false;
        for p in &self.providers {
            if let Ok(body) = self.rpc(transport, p, "eth_chainId") {
                let reported = jsonrpc_result(&body).and_then(|h| hex_to_u64(&h));
                if reported != Some(self.expected_chain_id) {
                    mismatched = true;
                    let mut ev = block_event(
                        &self.network,
                        &self.caip2(),
                        0,
                        "",
                        &p.label,
                        Verification::Conflicting,
                        Finality::NotApplicable,
                        observed_at,
                        &format!(
                            "provider reported chain id {:?}, expected {}",
                            reported, self.expected_chain_id
                        ),
                        "crates/qshield-chain/src/adapters/ethereum.rs",
                    );
                    ev.event_type = qshield_alerts::chain::ChainEventType::ProviderDisagreement;
                    ev.severity = qshield_alerts::Severity::High;
                    ev.fingerprint.clear();
                    ev.ensure_fingerprint();
                    events.push(ev);
                }
            }
        }
        let finality = if mismatched {
            Finality::NotApplicable
        } else {
            Finality::Unfinalized
        };
        let Some(height) = report.tip_height else {
            return Err(AdapterError::AllProvidersFailed {
                network: self.network.clone(),
                detail: format!("{:?}", report.providers),
            });
        };
        let provider = report
            .successful()
            .map(|p| p.provider.clone())
            .next()
            .unwrap_or_else(|| "unknown".to_string());
        events.push(block_event(
            &self.network,
            &self.caip2(),
            height,
            "",
            &provider,
            report.verification,
            finality,
            observed_at,
            "EVM tip height observed from read-only providers",
            "crates/qshield-chain/src/adapters/ethereum.rs",
        ));
        Ok(events)
    }
}
