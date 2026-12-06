pub mod ci_summary;
pub mod email;

use crate::dedup::AlertAction;
use crate::severity::Severity;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Email,
    CiSummary,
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
