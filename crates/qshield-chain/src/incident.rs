//! Persistent incident lifecycle.
//!
//! The problem this solves: a monitor that re-alerts every minute on an unchanged
//! condition trains its operators to mute the channel, which is strictly worse than
//! having no monitor. An incident here is a *state*, not an event: it is created
//! once, updated in place while the condition persists, and resolved once when it
//! clears. Everything that reaches a human is a lifecycle transition, never a poll.
//!
//! Identity is `(network, kind)` — deliberately not the block height, because a
//! height-based identity would create a fresh incident on every tick and reproduce
//! exactly the flood this module exists to prevent.

use crate::evidence::Assessment;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Where an incident is in its life. Transitions are the only things worth sending.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IncidentState {
    /// Observed, not yet corroborated by a second cycle.
    Detected,
    /// Being investigated: evidence collected, no conclusion yet.
    Investigating,
    /// Corroborated by repeated observation or multiple providers.
    Confirmed,
    /// A human has seen it; escalation stops until the severity changes.
    Acknowledged,
    /// The condition cleared. Terminal unless it returns.
    Resolved,
    /// It came back after resolving. Carries the prior incident's id.
    Reopened,
}

impl IncidentState {
    pub const fn is_open(self) -> bool {
        !matches!(self, Self::Resolved)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Detected => "DETECTED",
            Self::Investigating => "INVESTIGATING",
            Self::Confirmed => "CONFIRMED",
            Self::Acknowledged => "ACKNOWLEDGED",
            Self::Resolved => "RESOLVED",
            Self::Reopened => "REOPENED",
        }
    }
}

/// What kind of condition an incident tracks. Kind is part of incident identity,
/// so a provider outage and a chain stall on the same network never merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentKind {
    /// The chain is not advancing, on corroborated evidence.
    ChainStalled,
    /// No provider answered. Explicitly *not* a statement about the chain.
    MonitoringOutage,
    /// Providers disagree beyond the propagation window.
    ProviderConflict,
    /// A non-consensus read path (indexer, explorer) is down.
    AuxiliaryDegraded,
    /// Ingest has stopped; the observer cannot describe the present.
    ObservationStale,
    /// Observation is uncorroborated but not wrong.
    CorroborationMissing,
}

impl IncidentKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ChainStalled => "chain_stalled",
            Self::MonitoringOutage => "monitoring_outage",
            Self::ProviderConflict => "provider_conflict",
            Self::AuxiliaryDegraded => "auxiliary_degraded",
            Self::ObservationStale => "observation_stale",
            Self::CorroborationMissing => "corroboration_missing",
        }
    }
}

/// A lifecycle transition — the only unit that ever becomes a notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Transition {
    /// First sighting. Always notifies.
    Opened,
    /// Severity increased. Always notifies: this is the escalation path.
    Escalated { from: u8, to: u8 },
    /// Still open, unchanged. Updates the record; does not notify.
    Observed,
    /// A human acknowledged. Silences re-escalation until severity changes.
    Acknowledged,
    /// Cleared. Notifies exactly once.
    Resolved,
    /// Returned after resolving. Notifies as a new page.
    Reopened,
}

impl Transition {
    /// The single rule the alerting layer depends on: does this wake someone?
    pub const fn notifies(&self) -> bool {
        matches!(
            self,
            Self::Opened | Self::Escalated { .. } | Self::Resolved | Self::Reopened
        )
    }
}

/// One incident, with the evidence history that justifies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    /// Stable across the whole life of the condition: `INC-<network>-<kind>`.
    pub id: String,
    pub network: String,
    pub kind: IncidentKind,
    pub state: IncidentState,
    /// Monotonic severity rank; higher is worse. Compared, never displayed raw.
    pub severity_rank: u8,
    pub first_detected_at: String,
    pub last_observed_at: String,
    /// Consecutive observation cycles in which the condition held.
    pub consecutive_observations: u32,
    /// Set once corroborated by a second cycle or a second provider.
    pub provider_agreement: String,
    /// Why the incident exists, newest last. Bounded by the caller.
    pub evidence: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
    /// How many notifications this incident has produced. The dedup audit trail.
    pub notifications_sent: u32,
}

impl Incident {
    pub fn new(
        network: &str,
        kind: IncidentKind,
        severity_rank: u8,
        at: &str,
        provider_agreement: &str,
    ) -> Self {
        Self {
            id: format!("INC-{}-{}", network, kind.label()),
            network: network.to_string(),
            kind,
            state: IncidentState::Detected,
            severity_rank,
            first_detected_at: at.to_string(),
            last_observed_at: at.to_string(),
            consecutive_observations: 1,
            provider_agreement: provider_agreement.to_string(),
            evidence: Vec::new(),
            resolved_at: None,
            notifications_sent: 0,
        }
    }

    pub fn duration_secs(&self, now: &str) -> i64 {
        parse_epoch(now) - parse_epoch(&self.first_detected_at)
    }
}

/// Parse the adapter timestamp format (`YYYY-MM-DDTHH:MM:SSZ`) into epoch seconds.
///
/// Kept local rather than pulling a date crate for one format that this workspace
/// itself generates.
pub fn parse_epoch(ts: &str) -> i64 {
    let b = ts.as_bytes();
    if b.len() < 19 {
        return 0;
    }
    let num = |s: usize, e: usize| -> i64 {
        ts.get(s..e)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0)
    };
    let (y, m, d) = (num(0, 4), num(5, 7), num(8, 10));
    let (hh, mm, ss) = (num(11, 13), num(14, 16), num(17, 19));
    // Days from civil, Howard Hinnant's algorithm, matching the CLI's inverse.
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + hh * 3600 + mm * 60 + ss
}

/* ------------------------------------------------------------------ */
/* The store                                                           */
/* ------------------------------------------------------------------ */

/// Build the rank used to compare severities. Higher is worse.
///
/// The mapping is fixed rather than derived from `Severity` so incident ordering
/// is stable across releases: changing it would silently re-open acknowledged
/// incidents when a rank shifts.
pub const fn severity_rank(assessment: Assessment) -> u8 {
    match assessment {
        Assessment::Healthy => 0,
        Assessment::Degraded => 1,
        Assessment::Stale => 2,
        Assessment::ProviderConflict => 3,
        Assessment::MonitoringOutage => 3,
        Assessment::ChainAnomaly => 4,
    }
}

/// The persistent incident ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentStore {
    /// Keyed by incident id, which is `(network, kind)` — so one condition is one
    /// record no matter how many times it is observed.
    pub incidents: BTreeMap<String, Incident>,
    /// Monotonic counter of notifications produced. Compare across runs to prove
    /// dedup: a stable system's counter stops climbing while a condition persists.
    pub total_notifications: u32,
    /// Observations that were folded into an existing incident. The dedup scoreboard.
    pub total_suppressed: u32,
}

impl IncidentStore {
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Persist atomically: write a sibling temp file, then rename.
    ///
    /// A crash mid-write must not corrupt the ledger, because a corrupt ledger
    /// replays every open incident as new on restart — the exact failure this
    /// module exists to prevent.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let body =
            serde_json::to_string_pretty(self).map_err(|e| std::io::Error::other(e.to_string()))?;
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, path)
    }

    /// Fold one observation into the ledger and return the transition, if any.
    ///
    /// This is the whole dedup policy in one function:
    ///
    /// * absent -> `Opened` (notifies)
    /// * present, worse -> `Escalated` (notifies)
    /// * present, resolved state returning -> `Reopened` (notifies)
    /// * present, same or better -> `Observed` (does not notify)
    /// * present but this cycle is healthy -> `Resolved` (notifies once)
    pub fn observe(
        &mut self,
        id_network: &str,
        kind: IncidentKind,
        assessment: Assessment,
        at: &str,
        evidence: &str,
        agreement: &str,
    ) -> Option<Transition> {
        let id = format!("INC-{}-{}", id_network, kind.label());
        let rank = severity_rank(assessment);
        let healthy = assessment == Assessment::Healthy;

        let Some(existing) = self.incidents.get_mut(&id) else {
            if healthy {
                return None;
            }
            let mut inc = Incident::new(id_network, kind, rank, at, agreement);
            inc.evidence.push(evidence.to_string());
            inc.notifications_sent = 1;
            self.incidents.insert(id, inc);
            self.total_notifications += 1;
            return Some(Transition::Opened);
        };

        // Resolved incidents that recur become Reopened, keeping their history.
        if !existing.state.is_open() {
            if healthy {
                return None;
            }
            existing.state = IncidentState::Reopened;
            existing.resolved_at = None;
            existing.last_observed_at = at.to_string();
            existing.consecutive_observations = 1;
            existing.severity_rank = rank;
            existing.evidence.push(evidence.to_string());
            existing.notifications_sent += 1;
            self.total_notifications += 1;
            return Some(Transition::Reopened);
        }

        if healthy {
            existing.state = IncidentState::Resolved;
            existing.resolved_at = Some(at.to_string());
            existing.last_observed_at = at.to_string();
            existing.notifications_sent += 1;
            self.total_notifications += 1;
            return Some(Transition::Resolved);
        }

        // Still open and still present: fold, do not notify.
        let previous_rank = existing.severity_rank;
        existing.last_observed_at = at.to_string();
        existing.consecutive_observations = existing.consecutive_observations.saturating_add(1);
        existing.provider_agreement = agreement.to_string();
        existing.evidence.push(evidence.to_string());
        // Keep the history bounded; a ledger that grows without limit becomes
        // its own outage.
        if existing.evidence.len() > 32 {
            existing.evidence.remove(0);
        }
        if existing.consecutive_observations >= 2 && existing.state == IncidentState::Detected {
            existing.state = IncidentState::Confirmed;
        }
        existing.severity_rank = existing.severity_rank.max(rank);

        if rank > previous_rank {
            existing.notifications_sent += 1;
            self.total_notifications += 1;
            return Some(Transition::Escalated {
                from: previous_rank,
                to: rank,
            });
        }
        self.total_suppressed += 1;
        Some(Transition::Observed)
    }

    /// Suppress further escalation for an incident until its severity increases.
    pub fn acknowledge(&mut self, id: &str) -> bool {
        match self.incidents.get_mut(id) {
            Some(inc) if inc.state.is_open() => {
                inc.state = IncidentState::Acknowledged;
                true
            }
            _ => false,
        }
    }

    pub fn open(&self) -> impl Iterator<Item = &Incident> {
        self.incidents.values().filter(|i| i.state.is_open())
    }

    /// Share of observations folded rather than notified, in [0, 1].
    ///
    /// This is the headline operational metric: a healthy steady state suppresses
    /// almost everything, and a value near zero means the pager is being spammed.
    pub fn suppression_rate(&self) -> f64 {
        let total = self.total_notifications + self.total_suppressed;
        if total == 0 {
            0.0
        } else {
            f64::from(self.total_suppressed) / f64::from(total)
        }
    }
}
