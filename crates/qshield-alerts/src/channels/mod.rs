pub mod ci_summary;
pub mod email;
pub mod live;
pub mod multichannel;

use crate::dedup::AlertAction;
use crate::severity::Severity;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Email,
    CiSummary,
    Telegram,
    Slack,
    Discord,
    Webhook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Sent,
    SuppressedDuplicate,
    BlockedUnverified,
    HeldForDigest,
    SuppressedClosed,
    Failed,
    SkippedDisabled,
}

impl DeliveryStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::SuppressedDuplicate => "suppressed_duplicate",
            Self::BlockedUnverified => "blocked_unverified",
            Self::HeldForDigest => "held_for_digest",
            Self::SuppressedClosed => "suppressed_closed",
            Self::Failed => "failed",
            Self::SkippedDisabled => "skipped_disabled",
        }
    }

    /// True only when the payload actually reached the transport.
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Sent)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub delivery_id: String,
    pub finding_id: String,
    pub fingerprint: String,
    pub channel: ChannelKind,
    pub action: AlertAction,
    pub severity: Severity,
    pub status: DeliveryStatus,
    pub attempt_count: usize,
    pub recipient_masked: String,
    pub subject: String,
    pub error_message: Option<String>,
    pub created_at: String,
}
