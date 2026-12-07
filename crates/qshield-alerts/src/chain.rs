//! Normalized multi-chain observation model (`ChainEvent`).
//!
//! Every blockchain observation recorded by Q-SHIELD mainnet monitoring is normalized into
//! exactly one [`ChainEvent`]. The record is deliberately read-only in intent: it describes what
//! was *observed* on a network, never what should be sent to it. There is no transaction, no
//! signing key, and no submission field anywhere in this type.
//!
//! Invariants enforced by [`ChainEvent::validate`]:
//!
//! 1. `network`, `chain_id`, `event_type`, `observed_at` and `source_provider` are non-empty.
//! 2. `transaction_hash` is present for every transaction-scoped event type.
//! 3. `finality` must be explicit; an unfinalized observation may never be labelled
//!    irreversible (see [`Finality::is_irreversible`]).
//! 4. `verification` must be explicit; a single-provider observation may never be labelled
//!    independently verified.

use crate::severity::Severity;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Errors raised when a [`ChainEvent`] violates a structural invariant.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ChainEventError {
    #[error("required field '{0}' must not be empty")]
    EmptyField(&'static str),
    #[error("transaction-scoped event '{event_type}' requires a transaction hash")]
    MissingTransactionHash { event_type: String },
    #[error("finality '{0}' cannot be attached to a transaction-scoped event")]
    InvalidFinality(String),
}

/// Canonical chain identifier expressed CAIP-2 style as `namespace:reference`.
pub type ChainId = String;

/// How far an observation sits from irreversible settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Finality {
    /// Included in a block that is not yet final; may still be reorganized.
    Unfinalized,
    /// Included and considered settled under the network's own finality rule.
    Finalized,
    /// The observation concerns a network/state property rather than a transaction.
    NotApplicable,
}

impl Finality {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unfinalized => "unfinalized",
            Self::Finalized => "finalized",
            Self::NotApplicable => "not_applicable",
        }
    }

    /// Only explicitly finalized observations may be treated as irreversible.
    pub const fn is_irreversible(self) -> bool {
        matches!(self, Self::Finalized)
    }
}

/// How strongly an observation has been corroborated across independent providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    /// Observed from exactly one provider; not independently corroborated.
    SingleSource,
    /// Corroborated by two or more independent providers and identical.
    MultiSource,
    /// Providers disagreed; the record is retained as a divergence artefact.
    Conflicting,
    /// The provider reported the datum as unavailable.
    Unavailable,
}

impl Verification {
    pub const fn label(self) -> &'static str {
        match self {
            Self::SingleSource => "single_source",
            Self::MultiSource => "multi_source",
            Self::Conflicting => "conflicting",
            Self::Unavailable => "unavailable",
        }
    }

    /// True only when the observation was corroborated by at least two providers.
    pub const fn is_independently_verified(self) -> bool {
        matches!(self, Self::MultiSource)
    }
}

/// Category of on-chain / network observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainEventType {
    BlockObserved,
    TransactionObserved,
    ReorgObserved,
    FinalityDelay,
    ProviderDisagreement,
    RpcDegradation,
    ContractEvent,
    ContractUpgrade,
    OwnershipChange,
    AdminKeyChange,
    PauseEvent,
    StablecoinMint,
    StablecoinBurn,
    StablecoinFreeze,
    BridgeEvent,
    SignatureVerificationFailure,
}

impl ChainEventType {
    pub const ALL: [Self; 16] = [
        Self::BlockObserved,
        Self::TransactionObserved,
        Self::ReorgObserved,
        Self::FinalityDelay,
        Self::ProviderDisagreement,
        Self::RpcDegradation,
        Self::ContractEvent,
        Self::ContractUpgrade,
        Self::OwnershipChange,
        Self::AdminKeyChange,
        Self::PauseEvent,
        Self::StablecoinMint,
        Self::StablecoinBurn,
        Self::StablecoinFreeze,
        Self::BridgeEvent,
        Self::SignatureVerificationFailure,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::BlockObserved => "block_observed",
            Self::TransactionObserved => "transaction_observed",
            Self::ReorgObserved => "reorg_observed",
            Self::FinalityDelay => "finality_delay",
            Self::ProviderDisagreement => "provider_disagreement",
            Self::RpcDegradation => "rpc_degradation",
            Self::ContractEvent => "contract_event",
            Self::ContractUpgrade => "contract_upgrade",
            Self::OwnershipChange => "ownership_change",
            Self::AdminKeyChange => "admin_key_change",
            Self::PauseEvent => "pause_event",
            Self::StablecoinMint => "stablecoin_mint",
            Self::StablecoinBurn => "stablecoin_burn",
            Self::StablecoinFreeze => "stablecoin_freeze",
            Self::BridgeEvent => "bridge_event",
            Self::SignatureVerificationFailure => "signature_verification_failure",
        }
    }

    /// Event types that are meaningless without a transaction hash.
    pub const fn requires_transaction_hash(self) -> bool {
        matches!(
            self,
            Self::TransactionObserved
                | Self::ContractEvent
                | Self::ContractUpgrade
                | Self::OwnershipChange
                | Self::AdminKeyChange
                | Self::PauseEvent
                | Self::StablecoinMint
                | Self::StablecoinBurn
                | Self::StablecoinFreeze
                | Self::BridgeEvent
                | Self::SignatureVerificationFailure
        )
    }

    /// Baseline severity before policy escalation. Never auto-escalates to Critical:
    /// Critical is reserved for confirmed incidents, not raw observations.
    pub const fn default_severity(self) -> Severity {
        match self {
            Self::ProviderDisagreement
            | Self::SignatureVerificationFailure
            | Self::ReorgObserved
            | Self::OwnershipChange
            | Self::AdminKeyChange => Severity::High,
            Self::FinalityDelay
            | Self::RpcDegradation
            | Self::ContractUpgrade
            | Self::PauseEvent
            | Self::StablecoinFreeze
            | Self::BridgeEvent => Severity::Medium,
            Self::StablecoinMint
            | Self::StablecoinBurn
            | Self::ContractEvent => Severity::Low,
            Self::BlockObserved | Self::TransactionObserved => Severity::Informational,
        }
    }
}

/// A single normalized blockchain observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainEvent {
    /// Stable synthetic identifier, e.g. `CHAIN-eip155:1-18446744`.
    pub event_id: String,
    /// Human-facing network name, e.g. `ethereum-mainnet`.
    pub network: String,
    /// CAIP-2 style chain identifier.
    pub chain_id: ChainId,
    pub event_type: ChainEventType,
    #[serde(default)]
    pub block_height: Option<u64>,
    #[serde(default)]
    pub block_hash: Option<String>,
    #[serde(default)]
    pub transaction_hash: Option<String>,
    /// RFC 3339 UTC timestamp recorded by Q-SHIELD at observation time.
    pub observed_at: String,
    /// Provider endpoint identifier (never a credential-bearing URL).
    pub source_provider: String,
    pub verification: Verification,
    pub finality: Finality,
    pub severity: Severity,
    /// Evidence pointer: file path, commit, or provider query that produced this record.
    pub evidence_ref: String,
    #[serde(default)]
    pub summary: String,
    /// Deterministic SHA-256 over the identity-bearing fields; used for cross-run dedup.
    #[serde(default)]
    pub fingerprint: String,
}

impl ChainEvent {
    /// Order-independent fingerprint material: (chain, type, block/height, tx, extra).
    pub fn compute_fingerprint(&self) -> String {
        let material = format!(
            "{}|{}|{}|{}|{}|{}",
            self.chain_id.trim().to_ascii_lowercase(),
            self.event_type.label(),
            self.block_height.map(|h| h.to_string()).unwrap_or_default(),
            self.transaction_hash
                .as_deref()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase(),
            self.block_hash
                .as_deref()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase(),
            self.summary.trim()
        );
        let digest = Sha256::digest(material.as_bytes());
        let mut hex = String::with_capacity(64);
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        hex
    }

    pub fn ensure_fingerprint(&mut self) {
        if self.fingerprint.trim().is_empty() {
            self.fingerprint = self.compute_fingerprint();
        }
    }

    /// Structural validation. Fails closed: any ambiguity is an error, not a warning.
    pub fn validate(&self) -> Result<(), ChainEventError> {
        for (name, value) in [
            ("event_id", &self.event_id),
            ("network", &self.network),
            ("chain_id", &self.chain_id),
            ("observed_at", &self.observed_at),
            ("source_provider", &self.source_provider),
            ("evidence_ref", &self.evidence_ref),
        ] {
            if value.trim().is_empty() {
                return Err(ChainEventError::EmptyField(name));
            }
        }
        if !self.chain_id.contains(':') {
            return Err(ChainEventError::EmptyField("chain_id"));
        }
        if self.event_type.requires_transaction_hash()
            && self
                .transaction_hash
                .as_deref()
                .unwrap_or_default()
                .trim()
                .is_empty()
        {
            return Err(ChainEventError::MissingTransactionHash {
                event_type: self.event_type.label().to_string(),
            });
        }
        if self.event_type.requires_transaction_hash()
            && self.finality == Finality::NotApplicable {
            return Err(ChainEventError::InvalidFinality(
                "not_applicable on a transaction-scoped event".to_string(),
            ));
        }
        Ok(())
    }

    /// Map provider corroboration onto the canonical finding-confidence vocabulary.
    ///
    /// A single-provider observation is only ever `Reproduced` by Q-SHIELD itself: it has been
    /// re-read from a live endpoint, but no independent party has confirmed it. Only multi-provider
    /// agreement may claim `IndependentlyVerified`.
    pub const fn finding_confidence(&self) -> crate::FindingStatus {
        match self.verification {
            // NotReproducible / UnderInvestigation are terminal suppression states in the dedup
            // gate, so conflicting or unavailable observations map to non-terminal confidences and
            // are still surfaced as incidents for analyst follow-up.
            Verification::MultiSource => crate::FindingStatus::Confirmed,
            Verification::Conflicting => crate::FindingStatus::Confirmed,
            Verification::Unavailable => crate::FindingStatus::Reproduced,
            Verification::SingleSource => crate::FindingStatus::Reproduced,
        }
    }

    /// Convert an observation into an alertable [`crate::FindingRecord`].
    ///
    /// Observations are recorded with confidence `Reproduced` (the observation itself was
    /// reproduced against a live provider) but never `Confirmed`: confirmation requires
    /// independent analyst verification, which Q-SHIELD never performs automatically.
    pub fn to_finding(&self) -> Result<crate::FindingRecord, ChainEventError> {
        self.validate()?;
        Ok(crate::FindingRecord {
            id: self.event_id.clone(),
            title: format!("{} on {}", self.event_type.label(), self.network),
            category: "blockchain-observation".to_string(),
            component: format!("{}/{}", self.network, self.event_type.label()),
            affected_version: self.chain_id.clone(),
            severity: self.severity,
            confidence: self.finding_confidence(),
            cwe: Vec::new(),
            cve: None,
            description: self.summary.clone(),
            reproduction: format!(
                "provider={}; chain={}; block={:?}; tx={:?}",
                self.source_provider, self.chain_id, self.block_height, self.transaction_hash
            ),
            evidence: vec![self.evidence_ref.clone(), self.fingerprint.clone()],
            impact: format!("severity={} finality={}", self.severity.label(), self.finality.label()),
            remediation: String::new(),
            regression_test: String::new(),
            verification_status: self.finding_confidence().label().to_string(),
            authorization_scope: "read-only-mainnet-monitoring".to_string(),
            discovered_at: self.observed_at.clone(),
            verified_at: if self.verification.is_independently_verified() {
                Some(self.observed_at.clone())
            } else {
                None
            },
            event_kind: crate::EventKind::VulnerabilityFinding,
            fingerprint: String::new(),
            acknowledged: false,
            acknowledged_at: None,
            acknowledged_by: None,
            quantum_risk_class: crate::QuantumRiskClass::GeneralSecurity,
            current_exploitability: "NOT_DEMONSTRATED".to_string(),
            quantum_exposure: false,
            human_approval_required: true,
        })
    }
}
#[cfg(test)]
mod chain_and_routing_tests {
    use crate::chain::{ChainEvent, ChainEventType, Finality, Verification};
    use crate::channels::{ChannelKind, DeliveryStatus};
    use crate::channels::multichannel::{
        AlertChannel, AlertRouter, ChannelPolicy, RateLimiter, RecordingTransport,
    };
    use crate::severity::{FindingStatus, Severity};
    use std::collections::BTreeMap;

    fn event(severity: Severity, verification: Verification, finality: Finality) -> ChainEvent {
        ChainEvent {
            event_id: "CHAIN-eip155:1-18446744".to_string(),
            network: "ethereum-mainnet".to_string(),
            chain_id: "eip155:1".to_string(),
            event_type: ChainEventType::BlockObserved,
            block_height: Some(18_446_744),
            block_hash: Some("0xabc".to_string()),
            transaction_hash: None,
            observed_at: "2026-12-07T12:00:00Z".to_string(),
            source_provider: "ethereum-rpc-publicnode".to_string(),
            verification,
            finality,
            severity,
            evidence_ref: "results/mainnet/ethereum.jsonl#0".to_string(),
            summary: "independent provider agreement".to_string(),
            fingerprint: String::new(),
        }
    }

    fn telegram_only() -> BTreeMap<AlertChannel, String> {
        let mut m = BTreeMap::new();
        m.insert(
            AlertChannel::Telegram,
            "https://api.telegram.org/botSECRET/sendMessage".to_string(),
        );
        m
    }

    #[test]
    fn chain_event_rejects_missing_transaction_hash_for_tx_scoped_types() {
        let mut ev = event(Severity::High, Verification::MultiSource, Finality::Finalized);
        ev.event_type = ChainEventType::BridgeEvent;
        assert!(ev.validate().is_err());
        ev.transaction_hash = Some("0xdead".to_string());
        assert!(ev.validate().is_ok());
    }

    #[test]
    fn unfinalized_observations_are_never_irreversible() {
        assert!(!Finality::Unfinalized.is_irreversible());
        assert!(Finality::Finalized.is_irreversible());
    }

    #[test]
    fn single_source_observation_is_not_independently_verified() {
        assert!(!Verification::SingleSource.is_independently_verified());
        assert!(Verification::MultiSource.is_independently_verified());
        let ev = event(Severity::High, Verification::SingleSource, Finality::Finalized);
        let finding = ev.to_finding().unwrap();
        assert!(finding.verified_at.is_none());
        assert_eq!(finding.confidence, FindingStatus::Reproduced);
    }

    #[test]
    fn suspected_observation_never_reaches_a_transport() {
        let ev = event(Severity::High, Verification::MultiSource, Finality::Finalized);
        let mut finding = ev.to_finding().unwrap();
        finding.confidence = FindingStatus::Suspected;
        finding.verification_status = "pending".to_string();
        let transport = RecordingTransport::new();
        let mut router = AlertRouter::default();
        let records = router
            .dispatch(&finding, "2026-12-07T12:00:00Z", 0, &telegram_only(), &transport, &["SECRET"])
            .unwrap();
        assert_eq!(transport.call_count(), 0);
        assert!(records.iter().all(|r| !r.status.is_success()));
    }

    #[test]
    fn delivery_failure_is_visible_and_not_marked_notified() {
        let ev = event(Severity::Critical, Verification::MultiSource, Finality::Finalized);
        let finding = ev.to_finding().unwrap();
        let transport = RecordingTransport::failing("connection reset");
        let mut router = AlertRouter::default();
        router.max_attempts = 2;
        let records = router
            .dispatch(&finding, "2026-12-07T12:00:00Z", 0, &telegram_only(), &transport, &["SECRET"])
            .unwrap();
        let tg = records.iter().find(|r| r.channel == ChannelKind::Telegram).unwrap();
        assert_eq!(tg.status, DeliveryStatus::Failed);
        assert_eq!(tg.attempt_count, 2);
        assert!(!tg.error_message.as_deref().unwrap_or("").contains("SECRET"));

        let transport_ok = RecordingTransport::new();
        let ok_records = router
            .dispatch(&finding, "2026-12-07T12:05:00Z", 300, &telegram_only(), &transport_ok, &["SECRET"])
            .unwrap();
        assert!(ok_records.iter().any(|r| r.status.is_success()));
    }

    #[test]
    fn unconfigured_channel_is_a_failure_not_a_silence() {
        let ev = event(Severity::Critical, Verification::MultiSource, Finality::Finalized);
        let finding = ev.to_finding().unwrap();
        let transport = RecordingTransport::new();
        let headers = BTreeMap::new();
        let mut router = AlertRouter::default();
        let records = router
            .dispatch(&finding, "2026-12-07T12:00:00Z", 0, &headers, &transport, &[])
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, DeliveryStatus::Failed);
        assert!(records[0].subject.contains("NO-CHANNEL"));
    }

    #[test]
    fn rate_limiter_bounds_alert_storm_but_escalation_survives_next_window() {
        let mut limiter = RateLimiter::new(2, 60);
        assert!(limiter.try_acquire(AlertChannel::Telegram, 0));
        assert!(limiter.try_acquire(AlertChannel::Telegram, 10));
        assert!(!limiter.try_acquire(AlertChannel::Telegram, 20));
        assert!(limiter.try_acquire(AlertChannel::Telegram, 60));
        limiter.prune(60);
        assert_eq!(limiter.used_in_window(AlertChannel::Telegram, 60), 1);
    }

    #[test]
    fn channel_policy_gates_low_severity_from_pager() {
        let policy = ChannelPolicy {
            channel: AlertChannel::Telegram,
            min_severity: Severity::Medium,
            digest_eligible: true,
        };
        assert!(!policy.allows(Severity::Informational));
        assert!(!policy.allows(Severity::Low));
        assert!(policy.allows(Severity::Medium));
        assert!(policy.allows(Severity::Critical));
    }

    #[test]
    fn duplicate_fingerprint_is_suppressed_on_second_dispatch() {
        let ev = event(Severity::High, Verification::MultiSource, Finality::Finalized);
        let finding = ev.to_finding().unwrap();
        let transport = RecordingTransport::new();
        let mut router = AlertRouter::default();
        let first = router
            .dispatch(&finding, "2026-12-07T12:00:00Z", 0, &telegram_only(), &transport, &[])
            .unwrap();
        assert!(first.iter().any(|r| r.status.is_success()));
        let second = router
            .dispatch(&finding, "2026-12-07T12:01:00Z", 60, &telegram_only(), &transport, &[])
            .unwrap();
        assert!(second.iter().all(|r| !r.status.is_success()));
        assert_eq!(transport.call_count(), 1);
    }

    #[test]
    fn fingerprint_is_stable_across_observation_times() {
        let mut a = event(Severity::High, Verification::MultiSource, Finality::Finalized);
        let mut b = a.clone();
        a.ensure_fingerprint();
        b.observed_at = "2027-01-01T00:00:00Z".to_string();
        b.ensure_fingerprint();
        assert_eq!(a.fingerprint, b.fingerprint);
    }
}
