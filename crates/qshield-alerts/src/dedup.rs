use crate::event::{EventKind, FindingRecord};
use crate::severity::{FindingStatus, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupEntry {
    pub finding_id: String,
    pub fingerprint: String,
    pub last_severity: Severity,
    pub last_confidence: FindingStatus,
    pub last_notified_severity: Option<Severity>,
    pub last_notified_at: Option<String>,
    pub notified_count: u32,
    pub was_fixed: bool,
    pub acknowledged: bool,
    pub acknowledged_at: Option<String>,
    pub acknowledged_by: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertAction {
    Immediate,
    Escalation,
    Reappearing,
    Operational,
    Resolution,
    DigestOnly,
    SuppressedDuplicate,
    BlockedUnverified,
    SuppressedClosed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DedupDecision {
    Dispatch { action: AlertAction, reason: String },
    HoldForDigest { reason: String },
    BlockedUnverified { reason: String },
    SuppressedDuplicate { reason: String },
    SuppressedClosed { reason: String },
}

/// Deterministic alert deduplication, gating, escalation, and acknowledgement state tracker.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DedupIndex {
    entries_by_fingerprint: BTreeMap<String, DedupEntry>,
    fingerprint_by_id: BTreeMap<String, String>,
}

impl DedupIndex {
    pub fn evaluate(&mut self, record: &FindingRecord) -> DedupDecision {
        let mut r = record.clone();
        r.ensure_fingerprint();
        let fp = r.fingerprint.clone();

        if r.acknowledged || r.confidence.is_suppressed_terminal() {
            return DedupDecision::SuppressedClosed {
                reason: format!(
                    "finding {} is acknowledged or terminal ({})",
                    r.id, r.confidence
                ),
            };
        }

        // Unverified gate: suspected / under_investigation must NEVER fire confirmed immediate alerts.
        if r.confidence.is_unverified() && r.event_kind != EventKind::ScannerFailure {
            return DedupDecision::BlockedUnverified {
                reason: format!(
                    "finding {} has confidence '{}'; unverified findings are blocked from confirmed alerts",
                    r.id, r.confidence
                ),
            };
        }

        let existing = self
            .entries_by_fingerprint
            .get(&fp)
            .or_else(|| {
                self.fingerprint_by_id
                    .get(&r.id)
                    .and_then(|mapped_fp| self.entries_by_fingerprint.get(mapped_fp))
            })
            .cloned();

        // Transition to Fixed / IndependentlyVerified after prior alert emits a resolution message once.
        if r.confidence.is_resolved() {
            if let Some(prev) = &existing
                && !prev.was_fixed
                && prev.notified_count > 0
            {
                return DedupDecision::Dispatch {
                    action: AlertAction::Resolution,
                    reason: format!("finding {} marked {}", r.id, r.confidence),
                };
            }
            return DedupDecision::SuppressedClosed {
                reason: format!("finding {} already closed ({})", r.id, r.confidence),
            };
        }

        if let Some(prev) = existing {
            if prev.acknowledged {
                return DedupDecision::SuppressedClosed {
                    reason: format!("finding {} acknowledged", r.id),
                };
            }
            if prev.was_fixed && r.confidence.is_confirmed_alert_eligible() {
                return DedupDecision::Dispatch {
                    action: AlertAction::Reappearing,
                    reason: format!("previously resolved finding {} reappeared", r.id),
                };
            }
            let escalated_from = prev
                .last_notified_severity
                .filter(|&old_sev| r.severity > old_sev)
                .or_else(|| (r.severity > prev.last_severity).then_some(prev.last_severity));
            if let Some(prev_sev) = escalated_from
                && (r.severity.is_immediate_email()
                    || r.event_kind.is_operational_or_regression_trigger())
            {
                return DedupDecision::Dispatch {
                    action: AlertAction::Escalation,
                    reason: format!("severity escalated from {} to {}", prev_sev, r.severity),
                };
            }
            if prev.notified_count > 0
                && prev.last_notified_severity == Some(r.severity)
                && prev.last_confidence == r.confidence
            {
                return DedupDecision::SuppressedDuplicate {
                    reason: format!(
                        "unchanged finding {} (fingerprint {}...) already notified",
                        r.id,
                        &fp[..fp.len().min(12)]
                    ),
                };
            }
        }

        if r.event_kind == EventKind::ScannerFailure {
            return DedupDecision::Dispatch {
                action: AlertAction::Operational,
                reason: format!("fail-visible operational alert for {}", r.id),
            };
        }

        if r.severity.is_immediate_email() && r.confidence.is_confirmed_alert_eligible() {
            let action = if r.event_kind == EventKind::ReappearingVulnerability {
                AlertAction::Reappearing
            } else {
                AlertAction::Immediate
            };
            return DedupDecision::Dispatch {
                action,
                reason: format!("confirmed {} finding {}", r.severity, r.id),
            };
        }

        DedupDecision::HoldForDigest {
            reason: format!(
                "finding {} ({}/{}) queued for scheduled digest and CI summary",
                r.id, r.severity, r.confidence
            ),
        }
    }

    pub fn record_outcome(&mut self, record: &FindingRecord, notified: bool, timestamp: &str) {
        let mut r = record.clone();
        r.ensure_fingerprint();
        let fp = r.fingerprint.clone();
        let existing = self.entries_by_fingerprint.get(&fp).cloned();
        let mut entry = existing.unwrap_or(DedupEntry {
            finding_id: r.id.clone(),
            fingerprint: fp.clone(),
            last_severity: r.severity,
            last_confidence: r.confidence,
            last_notified_severity: None,
            last_notified_at: None,
            notified_count: 0,
            was_fixed: r.confidence.is_resolved(),
            acknowledged: r.acknowledged,
            acknowledged_at: r.acknowledged_at.clone(),
            acknowledged_by: r.acknowledged_by.clone(),
        });

        entry.last_severity = r.severity;
        entry.last_confidence = r.confidence;
        entry.was_fixed = r.confidence.is_resolved();
        if r.acknowledged {
            entry.acknowledged = true;
            entry.acknowledged_at = r.acknowledged_at.clone();
            entry.acknowledged_by = r.acknowledged_by.clone();
        }
        if notified {
            entry.last_notified_severity = Some(r.severity);
            entry.last_notified_at = Some(timestamp.to_string());
            entry.notified_count = entry.notified_count.saturating_add(1);
        }

        self.fingerprint_by_id.insert(r.id.clone(), fp.clone());
        self.entries_by_fingerprint.insert(fp, entry);
    }

    pub fn acknowledge(&mut self, finding_id: &str, actor: &str, timestamp: &str) -> bool {
        let Some(fp) = self.fingerprint_by_id.get(finding_id).cloned() else {
            return false;
        };
        if let Some(entry) = self.entries_by_fingerprint.get_mut(&fp) {
            entry.acknowledged = true;
            entry.acknowledged_by = Some(actor.to_string());
            entry.acknowledged_at = Some(timestamp.to_string());
            true
        } else {
            false
        }
    }

    pub fn get_by_id(&self, finding_id: &str) -> Option<&DedupEntry> {
        self.fingerprint_by_id
            .get(finding_id)
            .and_then(|fp| self.entries_by_fingerprint.get(fp))
    }
}
