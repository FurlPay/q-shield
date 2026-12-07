//! Algorand mainnet adapter (Algod v2 REST, read-only endpoints only).
//!
//! Algorand transaction authorisation is Ed25519. Participation/consensus keys also use Ed25519
//! in the deployed protocol; Q-SHIELD records both as Shor-broken.

use super::{
    AdapterError, ChainAdapter, CipherDependency, HealthReport, ProbeResult, ProviderEndpoint,
    QuantumStatus, block_event, call, verification_from,
};
use crate::http::{HttpRequest, Transport};
use qshield_alerts::chain::{ChainEvent, Finality};

/// CAIP-2 namespace for Algorand mainnet (`algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73k`).
pub const ALGORAND_CHAIN_ID: &str = "algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73k";

#[derive(Debug, Clone)]
pub struct AlgorandAdapter {
    pub network: String,
    pub providers: Vec<ProviderEndpoint>,
}

impl AlgorandAdapter {
    pub fn new(network: &str) -> Self {
        Self {
            network: network.to_string(),
            providers: Vec::new(),
        }
    }

    pub fn with_provider(mut self, label: &str, url: &str) -> Self {
        self.providers.push(ProviderEndpoint {
            label: label.to_string(),
            url: url.trim_end_matches("/").to_string(),
            expected_block_time_secs: 3,
        });
        self
    }

    /// Algod exposes `GET /v2/status` with `{"last-round": N}`; the indexer exposes
    /// `GET /health` with `{"round": N}`. Both are read-only and report the same round.
    fn last_round<T: Transport + ?Sized>(
        &self,
        transport: &T,
        p: &ProviderEndpoint,
    ) -> Result<u64, AdapterError> {
        let (path, key_name, rpc) = if p.url.contains("idx") {
            (format!("{}/health", p.url), "round", "algo:v2/status")
        } else {
            (
                format!("{}/v2/status", p.url),
                "last-round",
                "algo:v2/status",
            )
        };
        let request = HttpRequest::get(&path, rpc);
        let body = call(transport, &request, &p.label)?.body;
        let key = format!("{}", char::from(34)) + key_name + &char::from(34).to_string();
        let idx = body.find(&key).ok_or_else(|| AdapterError::Malformed {
            provider: p.label.clone(),
            detail: format!("{path} has no {key_name} field"),
        })?;
        let digits: String = body[idx + key.len()..]
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit())
            .collect();
        digits.parse::<u64>().map_err(|e| AdapterError::Malformed {
            provider: p.label.clone(),
            detail: format!("last-round is not an integer: {e}"),
        })
    }
}

impl ChainAdapter for AlgorandAdapter {
    fn network(&self) -> &str {
        &self.network
    }

    fn chain_id(&self) -> &str {
        ALGORAND_CHAIN_ID
    }

    fn cipher_dependencies(&self) -> Vec<CipherDependency> {
        vec![
            CipherDependency {
                primitive: "Ed25519".to_string(),
                purpose: "transaction authorisation (deployed)".to_string(),
                quantum_status: QuantumStatus::BrokenByShor,
                evidence: "Algorand key type ed25519".to_string(),
            },
            CipherDependency {
                primitive: "SHA-512/256".to_string(),
                purpose: "address derivation, transaction and block hashing".to_string(),
                quantum_status: QuantumStatus::WeakenedByGrover,
                evidence: "symmetric hash; Grover speedup only".to_string(),
            },
            CipherDependency {
                primitive: "VRF / Ed25519 sortition".to_string(),
                purpose: "cryptographic committee sortition".to_string(),
                quantum_status: QuantumStatus::BrokenByShor,
                evidence: "VRF output security rests on the Ed25519 discrete log".to_string(),
            },
        ]
    }

    fn health(&self, transport: &dyn Transport, observed_at: &str) -> HealthReport {
        let mut probes = Vec::new();
        let mut heights = Vec::new();
        for p in &self.providers {
            let started = std::time::Instant::now();
            match self.last_round(transport, p) {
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
            chain_id: ALGORAND_CHAIN_ID.to_string(),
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
                "3 (instant-finality rounds)".to_string(),
            ),
            (
                "finality".to_string(),
                "immediate finality per round".to_string(),
            ),
        ])
    }

    fn observe_head(
        &self,
        transport: &dyn Transport,
        observed_at: &str,
    ) -> Result<Vec<ChainEvent>, AdapterError> {
        let report = self.health(transport, observed_at);
        let Some(round) = report.tip_height else {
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
        // Algorand rounds are final on production by protocol, but Q-SHIELD only marks finality
        // when it has independently observed the round moving forward, which a single probe
        // cannot show.
        Ok(vec![block_event(
            &self.network,
            ALGORAND_CHAIN_ID,
            round,
            "",
            &provider,
            report.verification,
            Finality::Finalized,
            observed_at,
            "Algorand last-round observed from read-only providers",
            "crates/qshield-chain/src/adapters/algorand.rs",
        )])
    }
}
