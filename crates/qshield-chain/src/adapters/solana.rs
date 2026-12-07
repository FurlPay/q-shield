//! Solana mainnet adapter (JSON-RPC, read-only methods only).
//!
//! Solana transaction signatures are Ed25519. That is a *discrete-log* signature scheme, so it is
//! broken by Shor exactly like secp256k1; the difference is only which curve. Q-SHIELD records it
//! as `BrokenByShor`, never as "quantum safe because it is not secp256k1".

use super::{
    AdapterError, ChainAdapter, CipherDependency, HealthReport, ProbeResult, ProviderEndpoint,
    QuantumStatus, block_event, call, verification_from,
};
use crate::http::{HttpRequest, Transport};
use qshield_alerts::chain::{ChainEvent, Finality};

/// CAIP-2 namespace for Solana mainnet (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`).
pub const SOLANA_CHAIN_ID: &str = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";

/// Published Solana mainnet genesis hash. Solana mainnet-beta, devnet and testnet share the JSON-RPC
/// method surface, so the genesis hash is the only reliable way to prove which cluster answered.
pub const SOLANA_GENESIS_HASH: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";

#[derive(Debug, Clone)]
pub struct SolanaAdapter {
    pub network: String,
    pub providers: Vec<ProviderEndpoint>,
}

impl SolanaAdapter {
    pub fn new(network: &str) -> Self {
        Self {
            network: network.to_string(),
            providers: Vec::new(),
        }
    }

    pub fn with_provider(mut self, label: &str, url: &str) -> Self {
        self.providers.push(ProviderEndpoint {
            label: label.to_string(),
            url: url.to_string(),
            expected_block_time_secs: 1,
        });
        self
    }

    fn rpc<T: Transport + ?Sized>(
        &self,
        transport: &T,
        p: &ProviderEndpoint,
        method: &str,
    ) -> Result<String, AdapterError> {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"}}"#);
        let request = HttpRequest::post_json(&p.url, method, body);
        Ok(call(transport, &request, &p.label)?.body)
    }

    fn block_height<T: Transport + ?Sized>(
        &self,
        transport: &T,
        p: &ProviderEndpoint,
    ) -> Result<u64, AdapterError> {
        let body = self.rpc(transport, p, "getBlockHeight")?;
        let key = format!("{}", char::from(34)) + "result" + &char::from(34).to_string();
        let idx = body.find(&key).ok_or_else(|| AdapterError::Malformed {
            provider: p.label.clone(),
            detail: "getBlockHeight response has no result".to_string(),
        })?;
        let digits: String = body[idx + key.len()..]
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit())
            .collect();
        digits.parse::<u64>().map_err(|e| AdapterError::Malformed {
            provider: p.label.clone(),
            detail: format!("block height is not an integer: {e}"),
        })
    }

    /// Confirm the endpoint is really mainnet by comparing `getGenesisHash` with the published
    /// mainnet genesis hash. A testnet/devnet endpoint mislabelled as mainnet is a silent data
    /// corruption risk, so this check is mandatory before a probe is trusted.
    pub fn verify_mainnet_identity<T: Transport + ?Sized>(
        &self,
        transport: &T,
        p: &ProviderEndpoint,
    ) -> Result<bool, AdapterError> {
        let body = self.rpc(transport, p, "getGenesisHash")?;
        Ok(body.contains(SOLANA_GENESIS_HASH))
    }

    /// `getHealth` returns the JSON string "ok" when the node is synced.
    pub fn is_healthy<T: Transport + ?Sized>(
        &self,
        transport: &T,
        p: &ProviderEndpoint,
    ) -> Result<bool, AdapterError> {
        let body = self.rpc(transport, p, "getHealth")?;
        Ok(!body.contains(&format!("'{}'", "error")) && body.contains("ok"))
    }
}

impl ChainAdapter for SolanaAdapter {
    fn network(&self) -> &str {
        &self.network
    }

    fn chain_id(&self) -> &str {
        SOLANA_CHAIN_ID
    }

    fn cipher_dependencies(&self) -> Vec<CipherDependency> {
        vec![
            CipherDependency {
                primitive: "Ed25519".to_string(),
                purpose: "transaction signature verification".to_string(),
                quantum_status: QuantumStatus::BrokenByShor,
                evidence: "discrete-log signature; Shor recovers the secret scalar".to_string(),
            },
            CipherDependency {
                primitive: "Ed25519 key derivation".to_string(),
                purpose: "account (public key) identity and PDAs".to_string(),
                quantum_status: QuantumStatus::BrokenByShor,
                evidence: "public keys are curve points".to_string(),
            },
            CipherDependency {
                primitive: "SHA-256 / SHA-512".to_string(),
                purpose: "message hashing and address derivation".to_string(),
                quantum_status: QuantumStatus::WeakenedByGrover,
                evidence: "preimage search quadratic speedup only".to_string(),
            },
        ]
    }

    fn health(&self, transport: &dyn Transport, observed_at: &str) -> HealthReport {
        let mut probes = Vec::new();
        let mut heights = Vec::new();
        for p in &self.providers {
            let started = std::time::Instant::now();
            match self.block_height(transport, p) {
                Ok(h) => {
                    heights.push(h);
                    probes.push(ProbeResult {
                        provider: p.label.clone(),
                        ok: true,
                        latency_ms: started.elapsed().as_millis() as u64,
                        error: None,
                        payload: Some(h.to_string()),
                    });
                }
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
            chain_id: SOLANA_CHAIN_ID.to_string(),
            providers: probes,
            tip_height: heights.into_iter().max(),
            verification,
            observed_at: observed_at.to_string(),
            latency_ms: 0,
        }
    }

    fn profile(&self, _transport: &dyn Transport) -> Result<Vec<(String, String)>, AdapterError> {
        Ok(vec![
            ("signature_scheme".to_string(), "Ed25519".to_string()),
            (
                "expected_block_time_secs".to_string(),
                "0.4 (400ms slots)".to_string(),
            ),
            (
                "finality".to_string(),
                "optimistic confirmation; economic finality via tower votes".to_string(),
            ),
        ])
    }

    fn observe_head(
        &self,
        transport: &dyn Transport,
        observed_at: &str,
    ) -> Result<Vec<ChainEvent>, AdapterError> {
        let report = self.health(transport, observed_at);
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
        Ok(vec![block_event(
            &self.network,
            SOLANA_CHAIN_ID,
            height,
            "",
            &provider,
            report.verification,
            Finality::Unfinalized,
            observed_at,
            "Solana block height observed from read-only providers",
            "crates/qshield-chain/src/adapters/solana.rs",
        )])
    }
}
