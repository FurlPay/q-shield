//! Bitcoin mainnet adapter: Bitcoin Core JSON-RPC and Esplora REST (both read-only).
//!
//! Cipher dependencies are the *deployed* Bitcoin signature stack, not a proposal:
//! ECDSA over secp256k1 (P2PKH/P2WPKH), Schorr/BIP-340 over secp256k1 (P2TR), SHA-256.

use super::{
    AdapterError, ChainAdapter, CipherDependency, HealthReport, ProbeResult, ProviderEndpoint,
    QuantumStatus, block_event, call, verification_from,
};
use crate::http::{HttpRequest, Transport};
use qshield_alerts::chain::{ChainEvent, Finality};

/// CAIP-2 namespace for Bitcoin transaction-reference chains (SLIP-0132 genesis hash prefix).
pub const BITCOIN_CHAIN_ID: &str = "bip122:000000000019d6689c085ae165831e93";

#[derive(Debug, Clone)]
pub struct BitcoinAdapter {
    pub network: String,
    /// Bitcoin Core JSON-RPC endpoints (`getblockcount`).
    pub rpc_providers: Vec<ProviderEndpoint>,
    /// Esplora/electrs REST endpoints (`blocks/tip/height`).
    pub esplora_providers: Vec<ProviderEndpoint>,
}

impl BitcoinAdapter {
    pub fn new(network: &str) -> Self {
        Self {
            network: network.to_string(),
            rpc_providers: Vec::new(),
            esplora_providers: Vec::new(),
        }
    }

    pub fn with_esplora(mut self, label: &str, url: &str) -> Self {
        self.esplora_providers.push(ProviderEndpoint {
            label: label.to_string(),
            url: url.trim_end_matches("/").to_string(),
            expected_block_time_secs: 600,
        });
        self
    }

    pub fn with_rpc(mut self, label: &str, url: &str) -> Self {
        self.rpc_providers.push(ProviderEndpoint {
            label: label.to_string(),
            url: url.to_string(),
            expected_block_time_secs: 600,
        });
        self
    }

    fn esplora_height<T: Transport + ?Sized>(
        &self,
        transport: &T,
        p: &ProviderEndpoint,
    ) -> Result<u64, AdapterError> {
        let request = HttpRequest::get(
            &format!("{}/blocks/tip/height", p.url),
            "esplora:blocks/tip/height",
        );
        let response = call(transport, &request, &p.label)?;
        response
            .body
            .trim()
            .parse::<u64>()
            .map_err(|e| AdapterError::Malformed {
                provider: p.label.clone(),
                detail: format!("tip height is not an integer: {e}"),
            })
    }

    fn rpc_height<T: Transport + ?Sized>(
        &self,
        transport: &T,
        p: &ProviderEndpoint,
    ) -> Result<u64, AdapterError> {
        // Bitcoin Core JSON-RPC: {"jsonrpc":"1.0","id":"qshield","method":"getblockcount","params":[]}
        let body = r#"{{"jsonrpc":"1.0","id":"qshield","method":"getblockcount","params":[]}}"#
            .to_string();
        let request = HttpRequest::post_json(&p.url, "getblockcount", body);
        let response = call(transport, &request, &p.label)?;
        extract_jsonrpc_u64(&response.body).map_err(|detail| AdapterError::Malformed {
            provider: p.label.clone(),
            detail,
        })
    }

    /// Esplora `GET /block-height/{n}` returns the block hash at height n.
    pub fn block_hash_at<T: Transport + ?Sized>(
        &self,
        transport: &T,
        height: u64,
        provider_index: usize,
    ) -> Result<String, AdapterError> {
        let p = self
            .esplora_providers
            .get(provider_index)
            .ok_or_else(|| AdapterError::NoProvider(format!("bitcoin-esplora#{provider_index}")))?;
        let request = HttpRequest::get(
            &format!("{}/block-height/{height}", p.url),
            "esplora:block-height",
        );
        Ok(call(transport, &request, &p.label)?.body.trim().to_string())
    }
}

fn extract_jsonrpc_u64(body: &str) -> Result<u64, String> {
    let needle = format!("{}", char::from(34)) + "result" + &char::from(34).to_string();
    let idx = body
        .find(&needle)
        .ok_or_else(|| "JSON-RPC response has no result field".to_string())?;
    let rest = &body[idx + needle.len()..];
    let digits: String = rest
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits
        .parse::<u64>()
        .map_err(|e| format!("result is not an integer: {e}"))
}

impl ChainAdapter for BitcoinAdapter {
    fn network(&self) -> &str {
        &self.network
    }

    fn chain_id(&self) -> &str {
        BITCOIN_CHAIN_ID
    }

    fn cipher_dependencies(&self) -> Vec<CipherDependency> {
        vec![
            CipherDependency {
                primitive: "ECDSA / secp256k1".to_string(),
                purpose: "legacy P2PKH and P2WPKH spend authorisation".to_string(),
                quantum_status: QuantumStatus::BrokenByShor,
                evidence: "deployed consensus rule; every pre-Taproot output".to_string(),
            },
            CipherDependency {
                primitive: "Schnorr / BIP-340 secp256k1".to_string(),
                purpose: "Taproot key-path spends".to_string(),
                quantum_status: QuantumStatus::BrokenByShor,
                evidence: "BIP-340 specifies secp256k1; exposed x-only public keys".to_string(),
            },
            CipherDependency {
                primitive: "SHA-256".to_string(),
                purpose: "block header PoW, txids, addresses".to_string(),
                quantum_status: QuantumStatus::WeakenedByGrover,
                evidence: "preimage search quadratic speedup only".to_string(),
            },
        ]
    }

    fn health(&self, transport: &dyn Transport, observed_at: &str) -> HealthReport {
        let mut probes = Vec::new();
        let mut heights = Vec::new();
        for p in &self.esplora_providers {
            let started = std::time::Instant::now();
            match self.esplora_height(transport, p) {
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
        for p in &self.rpc_providers {
            let started = std::time::Instant::now();
            match self.rpc_height(transport, p) {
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
            chain_id: BITCOIN_CHAIN_ID.to_string(),
            providers: probes,
            tip_height: heights.into_iter().max(),
            verification,
            observed_at: observed_at.to_string(),
            latency_ms: 0,
        }
    }

    fn profile(&self, _transport: &dyn Transport) -> Result<Vec<(String, String)>, AdapterError> {
        Ok(vec![
            (
                "signature_scheme".to_string(),
                "ECDSA-secp256k1 + BIP-340 Schnorr".to_string(),
            ),
            ("hash_function".to_string(), "SHA-256 (double)".to_string()),
            (
                "address_encoding".to_string(),
                "Base58Check / bech32 / bech32m".to_string(),
            ),
            ("expected_block_time_secs".to_string(), "600".to_string()),
            (
                "post_quantum_status".to_string(),
                "no adopted PQ transaction-signature standard".to_string(),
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
        let hash = self.block_hash_at(transport, height, 0).unwrap_or_default();
        // A single-provider tip is not irreversible: Bitcoin only becomes final through
        // accumulated work, which Q-SHIELD does not independently recompute here.
        Ok(vec![block_event(
            &self.network,
            BITCOIN_CHAIN_ID,
            height,
            &hash,
            &provider,
            report.verification,
            Finality::Unfinalized,
            observed_at,
            "bitcoin tip height observed from read-only providers",
            "crates/qshield-chain/src/adapters/bitcoin.rs",
        )])
    }
}
