//! Multi-channel alert delivery: Telegram, Slack, Discord, generic HTTPS webhook.
//!
//! Design rules enforced here (mirroring the existing SMTP engine in `channels::email`):
//!
//! * **Fail visible.** A channel that cannot deliver produces `DeliveryStatus::Failed`, never a
//!   silent drop. If *some* channel delivered, the record says so explicitly.
//! * **No unverified alerts.** `ChainEvent::to_finding` stamps `Reproduced` confidence; anything
//!   weaker is blocked by the dedup gate before a transport is ever constructed.
//! * **No credential leakage.** Bot tokens and webhook URLs are redacted from every payload,
//!   error message, and log line via [`redact_secrets`].
//! * **Bounded fan-out.** A token-bucket limiter prevents alert storms.

use crate::channels::{ChannelKind, DeliveryRecord, DeliveryStatus};
use crate::dedup::{AlertAction, DedupDecision, DedupIndex};
use crate::event::FindingRecord;
use crate::severity::{Severity, redact_secrets};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Errors raised while constructing or driving the alert router.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RouterError {
    #[error("finding validation failed: {0}")]
    Validation(String),
    #[error("channel '{0}' is not configured")]
    NotConfigured(String),
}

/// A single configured notification destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertChannel {
    Telegram,
    Slack,
    Discord,
    Webhook,
    CiSummary,
}

impl AlertChannel {
    pub const ALL: [Self; 5] = [
        Self::Telegram,
        Self::Slack,
        Self::Discord,
        Self::Webhook,
        Self::CiSummary,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Telegram => "telegram",
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Webhook => "webhook",
            Self::CiSummary => "ci_summary",
        }
    }

    pub const fn channel_kind(self) -> ChannelKind {
        match self {
            Self::Telegram => ChannelKind::Telegram,
            Self::Slack => ChannelKind::Slack,
            Self::Discord => ChannelKind::Discord,
            Self::Webhook => ChannelKind::Webhook,
            Self::CiSummary => ChannelKind::CiSummary,
        }
    }
}

/// Severity threshold per channel, so P3 noise never reaches a pager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelPolicy {
    pub channel: AlertChannel,
    /// Minimum severity that triggers an immediate delivery on this channel.
    pub min_severity: Severity,
    /// Whether this channel receives lower-severity events in the digest instead.
    pub digest_eligible: bool,
}

impl ChannelPolicy {
    pub fn allows(&self, severity: Severity) -> bool {
        severity.rank() >= self.min_severity.rank()
    }
}

/// Per-channel token-bucket limiter preventing alert storms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimiter {
    /// Maximum deliveries per channel per window.
    pub capacity: u32,
    /// Window length in seconds.
    pub window_secs: u64,
    /// Observed counters keyed by `channel@window_start`.
    used: BTreeMap<String, u32>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self {
            capacity: 20,
            window_secs: 3600,
            used: BTreeMap::new(),
        }
    }
}

impl RateLimiter {
    pub fn new(capacity: u32, window_secs: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            window_secs: window_secs.max(1),
            used: BTreeMap::new(),
        }
    }

    /// Returns `true` when a slot was consumed, `false` when the channel is saturated.
    /// `epoch_secs` is a caller-supplied monotonic-ish clock so tests are deterministic.
    pub fn try_acquire(&mut self, channel: AlertChannel, epoch_secs: u64) -> bool {
        let window_start = epoch_secs / self.window_secs * self.window_secs;
        let key = format!("{}@{}", channel.label(), window_start);
        let slot = self.used.entry(key).or_insert(0);
        if *slot >= self.capacity {
            return false;
        }
        *slot += 1;
        true
    }

    pub fn used_in_window(&self, channel: AlertChannel, epoch_secs: u64) -> u32 {
        let window_start = epoch_secs / self.window_secs * self.window_secs;
        let key = format!("{}@{}", channel.label(), window_start);
        self.used.get(&key).copied().unwrap_or(0)
    }

    /// Drop counters for windows strictly older than `epoch_secs`, bounding memory.
    pub fn prune(&mut self, epoch_secs: u64) {
        let current = epoch_secs / self.window_secs * self.window_secs;
        self.used.retain(|key, _| {
            key.rsplit_once('@')
                .and_then(|(_, w)| w.parse::<u64>().ok())
                .map(|w| w >= current)
                .unwrap_or(false)
        });
    }
}

/// The outcome of attempting one delivery on one channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelAttempt {
    pub channel: AlertChannel,
    pub status: DeliveryStatus,
    pub attempts: usize,
    pub error: Option<String>,
    /// The exact request the transport would issue (URL redacted, body intact).
    pub request_preview: String,
}

/// Transport abstraction. Implementations must never panic and must never retry forever.
pub trait AlertTransport {
    /// Deliver one payload to one channel. `url` and `body` are transport-agnostic.
    fn deliver(&self, channel: AlertChannel, url: &str, body: &str) -> Result<(), String>;
}

/// A transport that records deliveries instead of sending them (used for offline/CI dry-runs).
#[derive(Debug, Clone, Default)]
pub struct RecordingTransport {
    pub calls: std::cell::RefCell<Vec<(AlertChannel, String, String)>>,
    pub fail_with: Option<String>,
}

impl RecordingTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn failing(message: &str) -> Self {
        Self {
            calls: std::cell::RefCell::new(Vec::new()),
            fail_with: Some(message.to_string()),
        }
    }

    pub fn call_count(&self) -> usize {
        self.calls.borrow().len()
    }
}

impl AlertTransport for RecordingTransport {
    fn deliver(&self, channel: AlertChannel, url: &str, body: &str) -> Result<(), String> {
        if let Some(err) = &self.fail_with {
            return Err(err.clone());
        }
        self.calls
            .borrow_mut()
            .push((channel, url.to_string(), body.to_string()));
        Ok(())
    }
}

/// Routing engine: dedup gate -> per-channel policy -> rate limit -> transport.
#[derive(Debug, Clone)]
pub struct AlertRouter {
    pub policies: Vec<ChannelPolicy>,
    pub limiter: RateLimiter,
    pub dedup: DedupIndex,
    pub max_attempts: usize,
}

impl Default for AlertRouter {
    fn default() -> Self {
        Self {
            policies: vec![
                ChannelPolicy {
                    channel: AlertChannel::Telegram,
                    min_severity: Severity::Medium,
                    digest_eligible: true,
                },
                ChannelPolicy {
                    channel: AlertChannel::Slack,
                    min_severity: Severity::High,
                    digest_eligible: true,
                },
                ChannelPolicy {
                    channel: AlertChannel::Discord,
                    min_severity: Severity::High,
                    digest_eligible: false,
                },
                ChannelPolicy {
                    channel: AlertChannel::Webhook,
                    min_severity: Severity::Medium,
                    digest_eligible: false,
                },
            ],
            limiter: RateLimiter::default(),
            dedup: DedupIndex::default(),
            max_attempts: 3,
        }
    }
}

impl AlertRouter {
    /// Render the transport-agnostic message body for a finding.
    pub fn render_body(record: &FindingRecord, timestamp: &str) -> String {
        let evidence = record.evidence.join(", ");
        format!(
            "[SEV:{}] {}\ncategory: {}\ncomponent: {}\nfingerprint: {}\nobserved_at: {}\nconfidence: {}\nverification: {}\nsummary: {}\nevidence: {}\nreproduction: {}\nscope: {} (read-only)",
            record.severity.label().to_ascii_uppercase(),
            record.title,
            record.category,
            record.component,
            record.fingerprint,
            timestamp,
            record.confidence,
            record.verification_status,
            record.description,
            evidence,
            record.reproduction,
            record.authorization_scope
        )
    }

    /// Dispatch one finding across all configured channels.
    ///
    /// `endpoints` maps a channel to its fully-qualified HTTPS endpoint (already credential-
    /// bearing, e.g. a Telegram bot URL). `epoch_secs` drives the rate limiter deterministically.
    pub fn dispatch<T: AlertTransport>(
        &mut self,
        record: &FindingRecord,
        timestamp: &str,
        epoch_secs: u64,
        endpoints: &BTreeMap<AlertChannel, String>,
        transport: &T,
        secrets: &[&str],
    ) -> Result<Vec<DeliveryRecord>, RouterError> {
        let mut checked = record.clone();
        checked.ensure_fingerprint();
        checked.validate().map_err(|e| RouterError::Validation(e.to_string()))?;

        let decision = self.dedup.evaluate(&checked);
        if !matches!(decision, DedupDecision::Dispatch { .. }) {
            // Dedup/gating suppressed the alert: record why, deliver nothing.
            let status = match &decision {
                DedupDecision::SuppressedDuplicate { .. } => DeliveryStatus::SuppressedDuplicate,
                DedupDecision::BlockedUnverified { .. } => DeliveryStatus::BlockedUnverified,
                DedupDecision::SuppressedClosed { .. } => DeliveryStatus::SuppressedClosed,
                DedupDecision::HoldForDigest { .. } => DeliveryStatus::HeldForDigest,
                DedupDecision::Dispatch { .. } => unreachable!(),
            };
            let action = match &decision {
                DedupDecision::BlockedUnverified { .. } => AlertAction::BlockedUnverified,
                DedupDecision::SuppressedDuplicate { .. } => AlertAction::SuppressedDuplicate,
                DedupDecision::SuppressedClosed { .. } => AlertAction::SuppressedClosed,
                DedupDecision::HoldForDigest { .. } => AlertAction::DigestOnly,
                DedupDecision::Dispatch { .. } => unreachable!(),
            };
            return Ok(vec![DeliveryRecord {
                delivery_id: format!("DLV-{}-0000", checked.id),
                finding_id: checked.id.clone(),
                fingerprint: checked.fingerprint.clone(),
                channel: ChannelKind::CiSummary,
                action,
                severity: checked.severity,
                status,
                attempt_count: 0,
                recipient_masked: "n/a".to_string(),
                subject: format!("[{}] {}", status.label(), checked.title),
                error_message: Some(redact_secrets(&describe(&decision), secrets)),
                created_at: timestamp.to_string(),
            }]);
        }

        let (action, reason) = match &decision {
            DedupDecision::Dispatch { action, reason } => (*action, reason.clone()),
            _ => unreachable!(),
        };

        let body = Self::render_body(&checked, timestamp);
        let mut out = Vec::new();
        let mut any_sent = false;
        let mut any_failed = false;
        let mut any_attempted = false;

        for policy in &self.policies {
            if !policy.allows(checked.severity) {
                continue;
            }
            let Some(url) = endpoints.get(&policy.channel) else {
                continue;
            };
            any_attempted = true;
            if !self.limiter.try_acquire(policy.channel, epoch_secs) {
                any_failed = true;
                out.push(DeliveryRecord {
                    delivery_id: format!("DLV-{}-{}", checked.id, policy.channel.label()),
                    finding_id: checked.id.clone(),
                    fingerprint: checked.fingerprint.clone(),
                    channel: policy.channel.channel_kind(),
                    action,
                    severity: checked.severity,
                    status: DeliveryStatus::Failed,
                    attempt_count: 0,
                    recipient_masked: mask_endpoint(url),
                    subject: format!("[RATE-LIMITED] {}", checked.title),
                    error_message: Some(format!(
                        "rate limit {} per {}s exceeded for channel {}",
                        self.limiter.capacity,
                        self.limiter.window_secs,
                        policy.channel.label()
                    )),
                    created_at: timestamp.to_string(),
                });
                continue;
            }

            let mut last_err = None;
            let mut attempts = 0usize;
            let mut ok = false;
            while attempts < self.max_attempts {
                attempts += 1;
                match transport.deliver(policy.channel, url, &body) {
                    Ok(()) => {
                        ok = true;
                        break;
                    }
                    Err(e) => last_err = Some(redact_secrets(&e, secrets)),
                }
            }
            if ok {
                any_sent = true;
            } else {
                any_failed = true;
            }
            out.push(DeliveryRecord {
                delivery_id: format!("DLV-{}-{}", checked.id, policy.channel.label()),
                finding_id: checked.id.clone(),
                fingerprint: checked.fingerprint.clone(),
                channel: policy.channel.channel_kind(),
                action,
                severity: checked.severity,
                status: if ok {
                    DeliveryStatus::Sent
                } else {
                    DeliveryStatus::Failed
                },
                attempt_count: attempts,
                recipient_masked: mask_endpoint(url),
                subject: format!("{} {}", checked.id, checked.title),
                error_message: last_err,
                created_at: timestamp.to_string(),
            });
        }

        if any_sent {
            self.dedup.record_outcome(&checked, true, timestamp);
        } else if !any_attempted {
            // No channel configured for this severity: this is a failure, not a silence.
            out.push(DeliveryRecord {
                delivery_id: format!("DLV-{}-none", checked.id),
                finding_id: checked.id.clone(),
                fingerprint: checked.fingerprint.clone(),
                channel: ChannelKind::CiSummary,
                action,
                severity: checked.severity,
                status: DeliveryStatus::Failed,
                attempt_count: 0,
                recipient_masked: "n/a".to_string(),
                subject: format!("[NO-CHANNEL] {}", checked.title),
                error_message: Some(redact_secrets(
                    &format!("severity {} exceeded no configured channel threshold: {}", checked.severity.label(), reason),
                    secrets,
                )),
                created_at: timestamp.to_string(),
            });
        } else if any_failed {
            // Fail visible: do not mark notified so the next run retries.
        }

        Ok(out)
    }
}

fn describe(decision: &DedupDecision) -> String {
    match decision {
        DedupDecision::Dispatch { reason, .. }
        | DedupDecision::HoldForDigest { reason }
        | DedupDecision::BlockedUnverified { reason }
        | DedupDecision::SuppressedDuplicate { reason }
        | DedupDecision::SuppressedClosed { reason } => reason.clone(),
    }
}

/// Show only the destination host and a short suffix, never a token or webhook path.
pub fn mask_endpoint(url: &str) -> String {
    let without_scheme = url.split("://").nth(1).unwrap_or(url);
    let host = without_scheme.split('/').next().unwrap_or(without_scheme);
    let tail: String = url.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{host}/…{tail}")
}
