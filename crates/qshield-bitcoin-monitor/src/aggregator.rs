use crate::tracker::{BlockEvents, KeyReuseEvent};
use qshield_alerts::{EventKind, FindingRecord, FindingStatus, QuantumRiskClass, Severity};
use serde::{Deserialize, Serialize};

/// Configurable threshold policy preventing per-UTXO email fatigue while alerting on material risk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertThresholdPolicy {
    pub network_label: String,
    pub large_utxo_threshold_sats: u64,
    pub material_exposure_delta_sats: u64,
    pub emit_informational_p2tr_summary: bool,
}

impl Default for AlertThresholdPolicy {
    fn default() -> Self {
        Self {
            network_label: "bitcoin-regtest".to_string(),
            large_utxo_threshold_sats: 10_000_000_000, // 100 BTC default
            material_exposure_delta_sats: 50_000_000_000, // 500 BTC block delta default
            emit_informational_p2tr_summary: false,
        }
    }
}

pub fn build_findings_from_block_events(
    events: &BlockEvents,
    policy: &AlertThresholdPolicy,
    timestamp: &str,
) -> Vec<FindingRecord> {
    let mut findings = Vec::new();

    // 1. Optional aggregate informational summary for P2TR (NEVER one alert per UTXO!)
    if policy.emit_informational_p2tr_summary && events.new_p2tr_count > 0 {
        let mut f = FindingRecord {
            id: format!("QSH-BTC-P2TR-BLK-{}", events.height),
            title: format!(
                "Block {} observed {} new P2TR outputs (active total: {} sats)",
                events.height, events.new_p2tr_count, events.active_p2tr_sats
            ),
            category: "bitcoin-quantum-exposure".to_string(),
            component: "qshield-bitcoin-monitor".to_string(),
            affected_version: policy.network_label.clone(),
            severity: Severity::Informational,
            confidence: FindingStatus::Confirmed,
            cwe: vec!["CWE-327".to_string()],
            cve: None,
            description: format!(
                "Verified block {} ({}) added {} Taproot P2TR outputs. Active P2TR UTXOs: {} ({} sats). Public key exposure indicates long-term Shor vulnerability, not an active private-key compromise.",
                events.height,
                events.block_hash,
                events.new_p2tr_count,
                events.active_p2tr_count,
                events.active_p2tr_sats
            ),
            reproduction: format!("qshield bitcoin scan-blocks --height {}", events.height),
            evidence: vec![
                format!("block_height={}", events.height),
                format!("block_hash={}", events.block_hash),
                "rule=019".to_string(),
            ],
            impact: "Structural x-only public key exposure in output ScriptPubKey (no immediate key theft implied).".to_string(),
            remediation: "Track active UTXO migration readiness toward P2MR / hash-based post-quantum outputs.".to_string(),
            regression_test: "cargo test -p qshield-bitcoin-monitor".to_string(),
            verification_status: "confirmed".to_string(),
            authorization_scope: policy.network_label.clone(),
            discovered_at: timestamp.to_string(),
            verified_at: Some(timestamp.to_string()),
            event_kind: EventKind::VulnerabilityFinding,
            fingerprint: String::new(),
            acknowledged: false,
            acknowledged_at: None,
            acknowledged_by: None,
            quantum_risk_class: QuantumRiskClass::QuantumExposure,
            current_exploitability: "NOT_DEMONSTRATED".to_string(),
            quantum_exposure: true,
            human_approval_required: true,
        };
        f.ensure_fingerprint();
        findings.push(f);
    }

    // 2. Large individual exposed UTXO crossing configured BTC threshold -> Medium (digest / tracked)
    for utxo in &events.large_exposed_utxos {
        let rule = utxo.script_type.rule_id();
        let mut f = FindingRecord {
            id: format!(
                "QSH-BTC-{}-{}-{}",
                rule,
                &utxo.outpoint.txid[..utxo.outpoint.txid.len().min(8)],
                utxo.outpoint.vout
            ),
            title: format!(
                "Large {} quantum-exposed UTXO ({} sats) at block {}",
                utxo.script_type.label(),
                utxo.value_sats,
                utxo.block_height
            ),
            category: "bitcoin-quantum-exposure".to_string(),
            component: "qshield-bitcoin-monitor".to_string(),
            affected_version: policy.network_label.clone(),
            severity: Severity::Medium,
            confidence: FindingStatus::Confirmed,
            cwe: vec!["CWE-327".to_string()],
            cve: None,
            description: format!(
                "Outpoint {}:{} holds {} sats in a {} output at block {}. Raw/tweaked public key is structurally visible on-chain.",
                utxo.outpoint.txid,
                utxo.outpoint.vout,
                utxo.value_sats,
                utxo.script_type.label(),
                utxo.block_height
            ),
            reproduction: format!(
                "Inspect block {} tx {} vout {}",
                utxo.block_height, utxo.outpoint.txid, utxo.outpoint.vout
            ),
            evidence: vec![
                format!("rule={rule}"),
                format!("txid={}", utxo.outpoint.txid),
                format!("vout={}", utxo.outpoint.vout),
                format!("scriptPubKey={}", utxo.script_pubkey_hex),
            ],
            impact:
                "Long-term quantum exposure threshold crossed; UTXO remains monitored until spent."
                    .to_string(),
            remediation:
                "Consolidate or rotate high-value UTXOs under post-quantum custody roadmap."
                    .to_string(),
            regression_test: "qshield bitcoin exposure-summary".to_string(),
            verification_status: "confirmed".to_string(),
            authorization_scope: policy.network_label.clone(),
            discovered_at: timestamp.to_string(),
            verified_at: Some(timestamp.to_string()),
            event_kind: EventKind::VulnerabilityFinding,
            fingerprint: String::new(),
            acknowledged: false,
            acknowledged_at: None,
            acknowledged_by: None,
            quantum_risk_class: QuantumRiskClass::QuantumExposure,
            current_exploitability: "NOT_DEMONSTRATED".to_string(),
            quantum_exposure: true,
            human_approval_required: true,
        };
        f.ensure_fingerprint();
        findings.push(f);
    }

    // 3. Cross-address key reuse detected -> High finding (immediate email alert!)
    for reuse in &events.newly_detected_reuse {
        findings.push(finding_from_key_reuse(reuse, policy, timestamp));
    }

    // 4. Material total exposed BTC delta -> Medium alert
    let abs_delta = events
        .total_exposed_sats_after
        .abs_diff(events.total_exposed_sats_before);
    if policy.material_exposure_delta_sats > 0 && abs_delta >= policy.material_exposure_delta_sats {
        let mut f = FindingRecord {
            id: format!("QSH-BTC-DELTA-{}", events.height),
            title: format!(
                "Material quantum-exposed BTC change ({} sats delta at block {})",
                abs_delta, events.height
            ),
            category: "bitcoin-quantum-exposure".to_string(),
            component: "qshield-bitcoin-monitor".to_string(),
            affected_version: policy.network_label.clone(),
            severity: Severity::Medium,
            confidence: FindingStatus::Confirmed,
            cwe: vec!["CWE-327".to_string()],
            cve: None,
            description: format!(
                "Total active quantum-exposed balance changed from {} sats to {} sats at block {}.",
                events.total_exposed_sats_before, events.total_exposed_sats_after, events.height
            ),
            reproduction: format!("qshield bitcoin exposure-summary --block {}", events.height),
            evidence: vec![
                format!("block_height={}", events.height),
                format!("delta_sats={abs_delta}"),
            ],
            impact: "Material change in aggregate monitored UTXO quantum exposure.".to_string(),
            remediation: "Review newly created or spent large UTXOs in snapshot log.".to_string(),
            regression_test: "cargo test -p qshield-bitcoin-monitor".to_string(),
            verification_status: "confirmed".to_string(),
            authorization_scope: policy.network_label.clone(),
            discovered_at: timestamp.to_string(),
            verified_at: Some(timestamp.to_string()),
            event_kind: EventKind::VulnerabilityFinding,
            fingerprint: String::new(),
            acknowledged: false,
            acknowledged_at: None,
            acknowledged_by: None,
            quantum_risk_class: QuantumRiskClass::QuantumExposure,
            current_exploitability: "NOT_DEMONSTRATED".to_string(),
            quantum_exposure: true,
            human_approval_required: true,
        };
        f.ensure_fingerprint();
        findings.push(f);
    }

    findings
}

pub fn finding_from_key_reuse(
    reuse: &KeyReuseEvent,
    policy: &AlertThresholdPolicy,
    timestamp: &str,
) -> FindingRecord {
    let mut f = FindingRecord {
        id: format!(
            "QSH-BTC-022-{}",
            &reuse.x_only_key[..reuse.x_only_key.len().min(12)]
        ),
        title: format!(
            "Cross-address public-key reuse detected across [{}]",
            reuse.address_types.join(", ")
        ),
        category: "bitcoin-key-reuse".to_string(),
        component: "qshield-bitcoin-monitor".to_string(),
        affected_version: policy.network_label.clone(),
        severity: Severity::High,
        confidence: FindingStatus::Confirmed,
        cwe: vec!["CWE-323".to_string()],
        cve: None,
        description: format!(
            "Public key (x-only {}) appeared across multiple address/script types ({}) at block {}. Once revealed on-chain, unspent outputs sharing that key forfeit hash protection.",
            reuse.x_only_key,
            reuse.address_types.join(", "),
            reuse.trigger_block_height
        ),
        reproduction: format!(
            "Verify revealed_key_types for x_only_key={} at block {}",
            reuse.x_only_key, reuse.trigger_block_height
        ),
        evidence: vec![
            "rule=022".to_string(),
            format!("x_only_key={}", reuse.x_only_key),
            format!(
                "active_outpoints_affected={}",
                reuse.active_outpoints_affected
            ),
            format!("active_sats_affected={}", reuse.active_sats_affected),
        ],
        impact:
            "Operational key reuse weakens hash privacy and exposes multiple outputs permanently."
                .to_string(),
        remediation:
            "Stop reusing keys across address types and rotate affected unspent outputs cleanly."
                .to_string(),
        regression_test: "cargo test -p qshield-bitcoin-monitor".to_string(),
        verification_status: "confirmed".to_string(),
        authorization_scope: policy.network_label.clone(),
        discovered_at: timestamp.to_string(),
        verified_at: Some(timestamp.to_string()),
        event_kind: EventKind::VulnerabilityFinding,
        fingerprint: String::new(),
        acknowledged: false,
        acknowledged_at: None,
        acknowledged_by: None,
        quantum_risk_class: QuantumRiskClass::QuantumExposure,
        current_exploitability: "NOT_DEMONSTRATED".to_string(),
        quantum_exposure: true,
        human_approval_required: true,
    };
    f.ensure_fingerprint();
    f
}

pub fn finding_for_chain_reorg(
    keep_height: u64,
    rolled_back_hashes: &[String],
    policy: &AlertThresholdPolicy,
    timestamp: &str,
) -> FindingRecord {
    let mut f = FindingRecord {
        id: format!("QSH-BTC-REORG-{}", keep_height),
        title: format!(
            "Bitcoin chain reorganization reconciled ({} block(s) rolled back to height {})",
            rolled_back_hashes.len(),
            keep_height
        ),
        category: "bitcoin-chain-reconciliation".to_string(),
        component: "qshield-bitcoin-monitor".to_string(),
        affected_version: policy.network_label.clone(),
        severity: Severity::Medium,
        confidence: FindingStatus::Confirmed,
        cwe: vec![],
        cve: None,
        description: format!(
            "Canonical tip discontinuity triggered UTXO rollback of {} block(s) ({}). Active exposure totals were reconciled.",
            rolled_back_hashes.len(),
            rolled_back_hashes.join(", ")
        ),
        reproduction: format!("Reconcile canonical chain at height {keep_height}."),
        evidence: rolled_back_hashes.to_vec(),
        impact: "Previously reported block-level UTXO exposure snapshots adjusted for reorg."
            .to_string(),
        remediation:
            "Wait for confirmation depth >= 6 before treating exposure movements as settled."
                .to_string(),
        regression_test: "cargo test -p qshield-bitcoin-monitor".to_string(),
        verification_status: "confirmed".to_string(),
        authorization_scope: policy.network_label.clone(),
        discovered_at: timestamp.to_string(),
        verified_at: Some(timestamp.to_string()),
        event_kind: EventKind::ScannerFailure,
        fingerprint: String::new(),
        acknowledged: false,
        acknowledged_at: None,
        acknowledged_by: None,
        quantum_risk_class: QuantumRiskClass::GeneralSecurity,
        current_exploitability: "NOT_DEMONSTRATED".to_string(),
        quantum_exposure: false,
        human_approval_required: false,
    };
    f.ensure_fingerprint();
    f
}
