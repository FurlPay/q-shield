//! TRON mainnet adapter (HTTP API / TronGrid, read-only endpoints only).
//!
//! TRON is an Ethereum-forked chain: account transactions are ECDSA over secp256k1 today.
//! TIP-899 proposes Falcon-512 (FN-DSA) and ML-DSA-44, but Q-SHIELD records that as a
//! *proposal* and never as deployed cryptography.

use super::{
    AdapterError, ChainAdapter, CipherDependency, HealthReport, ProbeResult, ProviderEndpoint,
    QuantumStatus, block_event, call, verification_from,
};
use crate::http::{HttpRequest, Transport};
use qshield_alerts::chain::{ChainEvent, Finality};

/// TRON does not publish a CAIP-2 reference; Q-SHIELD uses an explicit namespaced identifier.
pub const TRON_CHAIN_ID: &str = "tron:mainnet";

#[derive(Debug, Clone)]
pub struct TronAdapter {
    pub network: String,
    pub providers: Vec<ProviderEndpoint>,
}

impl TronAdapter {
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
            expected_block_time_secs: 3,
        });
        self
    }

    /// Providers either speak the native `wallet/getnowblock` HTTP API (TronGrid) or the
    /// TronScan REST API (`/api/block`). Both are documented read endpoints.
    fn now_block<T: Transport + ?Sized>(
        &self,
        transport: &T,
        p: &ProviderEndpoint,
    ) -> Result<u64, AdapterError> {
        if p.url.contains("/api/block") {
            let body = call(
                transport,
                &HttpRequest::get(&p.url, "tron:wallet/getnowblock"),
                &p.label,
            )?
            .body;
            let key = format!("{}", char::from(34)) + "number" + &char::from(34).to_string();
            let idx = body.find(&key).ok_or_else(|| AdapterError::Malformed {
                provider: p.label.clone(),
                detail: "TronScan /api/block has no number".to_string(),
            })?;
            let digits: String = body[idx + key.len()..]
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit())
                .collect();
            return digits.parse::<u64>().map_err(|e| AdapterError::Malformed {
                provider: p.label.clone(),
                detail: format!("block number is not an integer: {e}"),
            });
        }
        let request = HttpRequest::get(
            &format!("{}/wallet/getnowblock", p.url),
            "tron:wallet/getnowblock",
        );
        let body = call(transport, &request, &p.label)?.body;
        let key = format!("{}", char::from(34)) + "number" + &char::from(34).to_string();
        let idx = body.find(&key).ok_or_else(|| AdapterError::Malformed {
            provider: p.label.clone(),
            detail: "response has no block number".to_string(),
        })?;
        let digits: String = body[idx + key.len()..]
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit())
            .collect();
        digits.parse::<u64>().map_err(|e| AdapterError::Malformed {
            provider: p.label.clone(),
            detail: format!("block number is not an integer: {e}"),
        })
    }
}

impl ChainAdapter for TronAdapter {
    fn network(&self) -> &str {
        &self.network
    }

    fn chain_id(&self) -> &str {
        TRON_CHAIN_ID
    }

    fn cipher_dependencies(&self) -> Vec<CipherDependency> {
        vec![
            CipherDependency {
                primitive: "ECDSA / secp256k1".to_string(),
                purpose: "transaction and block signature (deployed mainnet)".to_string(),
                quantum_status: QuantumStatus::BrokenByShor,
                evidence: "TRON mainnet is an Ethereum-fork transaction model".to_string(),
            },
            CipherDependency {
                primitive: "Falcon-512 (FN-DSA) [PROPOSED]".to_string(),
                purpose: "TIP-899 post-quantum transaction signatures".to_string(),
                quantum_status: QuantumStatus::PostQuantum,
                evidence: "TRON TIP-899 proposal; NOT independently verified as deployed"
                    .to_string(),
            },
            CipherDependency {
                primitive: "ML-DSA-44 (Dilithium2) [PROPOSED]".to_string(),
                purpose: "TIP-899 post-quantum alternative".to_string(),
                quantum_status: QuantumStatus::PostQuantum,
                evidence: "FIPS 204 lattice signature; proposal status only".to_string(),
            },
            CipherDependency {
                primitive: "SHA-256 / Keccak-256".to_string(),
                purpose: "address derivation and block hashing".to_string(),
                quantum_status: QuantumStatus::WeakenedByGrover,
                evidence: "symmetric primitives: Grover speedup only".to_string(),
            },
        ]
    }

    fn health(&self, transport: &dyn Transport, observed_at: &str) -> HealthReport {
        let mut probes = Vec::new();
        let mut heights = Vec::new();
        for p in &self.providers {
            let started = std::time::Instant::now();
            match self.now_block(transport, p) {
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
            chain_id: TRON_CHAIN_ID.to_string(),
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
                "ECDSA-secp256k1".to_string(),
            ),
            (
                "post_quantum_proposal".to_string(),
                "TIP-899 (Falcon-512, ML-DSA-44) - status: proposal".to_string(),
            ),
            ("expected_block_time_secs".to_string(), "3".to_string()),
            (
                "finality".to_string(),
                "probabilistic (DPoS, 19-of-27 confirmation)".to_string(),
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
            TRON_CHAIN_ID,
            height,
            "",
            &provider,
            report.verification,
            Finality::Unfinalized,
            observed_at,
            "TRON tip block observed from read-only providers",
            "crates/qshield-chain/src/adapters/tron.rs",
        )])
    }
}
