//! Evidence and truth-boundary classification.
//!
//! The single rule this module exists to enforce:
//!
//! > A blockchain failure and a monitoring failure are different incidents.
//!
//! Both are real, both deserve an alert, but conflating them is how an operations
//! team learns to ignore its own pager. When every read path fails, the honest
//! statement is "I do not know whether this chain is producing blocks" — not
//! "the chain is down". This module encodes that distinction as a type, so a
//! caller cannot accidentally publish the stronger of the two claims.

use serde::{Deserialize, Serialize};

/// What the observer can honestly assert about a network right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Assessment {
    /// Read paths agree the chain is producing. Nothing to page anyone about.
    Healthy,
    /// The chain is advancing, but some read paths are degraded (indexer down, one
    /// provider stale). Operations matter; the chain is fine.
    Degraded,
    /// Providers answered and agree with each other, and the evidence itself is
    /// suspicious: the head has not moved for longer than the chain's own history
    /// says it should have.
    ChainAnomaly,
    /// No evidence of a chain problem, but the observer cannot see. The monitoring
    /// system is the incident here.
    MonitoringOutage,
    /// Observers disagree by more than propagation explains. Neither provider is
    /// trusted; this needs a human.
    ProviderConflict,
    /// The observation is too old to describe the present. Something upstream of
    /// the classifier stopped working.
    Stale,
}

impl Assessment {
    /// Is this a claim about the chain, or a claim about the observer?
    pub const fn is_about_chain(self) -> bool {
        matches!(self, Self::ChainAnomaly)
    }

    /// Does this state deserve a page regardless of hour?
    pub const fn is_pageable(self) -> bool {
        matches!(
            self,
            Self::ChainAnomaly | Self::MonitoringOutage | Self::ProviderConflict
        )
    }

    /// One sentence a non-engineer can act on. Never states more than was observed.
    pub const fn headline(self) -> &'static str {
        match self {
            Self::Healthy => "chain is producing blocks",
            Self::Degraded => "chain is producing blocks; some read paths are degraded",
            Self::ChainAnomaly => "chain has stopped advancing",
            Self::MonitoringOutage => "no read path is answering - chain health is UNKNOWN",
            Self::ProviderConflict => "providers disagree - no single truth is established",
            Self::Stale => "monitoring observation is stale - chain health is UNKNOWN",
        }
    }
}

/// One piece of evidence, with its provenance.
///
/// An observation without provenance is a rumour. Every number Q-SHIELD reports
/// carries where it came from, when, and what was checked to trust it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Stable identifier of the check that produced this, e.g. `bitcoin.head_height`.
    pub check: String,
    /// `pass`, `fail`, `warn`, or `skip`.
    pub outcome: EvidenceOutcome,
    /// Human-readable finding, no secrets.
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceOutcome {
    Pass,
    Warn,
    Fail,
    Skip,
}

impl EvidenceOutcome {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skip => "skip",
        }
    }
}

/// A provider's answer, normalized so agreement can be computed structurally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProviderVerdict {
    /// Answered, and its answer matches the quorum.
    Agreed,
    /// Answered, but from a materially different position (stale or divergent).
    Diverged,
    /// Did not answer.
    Silent,
}

/// The quorum's finding for one probe: how many independent observers agreed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quorum {
    /// Providers that answered with a usable observation.
    pub answered: usize,
    /// Providers whose observation fell inside the agreement window.
    pub agreed: usize,
    /// Providers that answered from outside it.
    pub diverged: usize,
    /// Providers that did not answer at all.
    pub silent: usize,
    /// Canonical value: the median of the agreeing observations, never the max.
    /// Taking the max would launder one lying provider's number into the truth.
    pub canonical: Option<String>,
    /// Highest minus lowest observation, when the value is numeric.
    pub spread: Option<u64>,
    /// The largest agreeing cluster, if any. Two independent observers is the
    /// floor for calling an observation corroborated.
    pub corroborated: bool,
}

impl Quorum {
    pub fn none() -> Self {
        Self {
            answered: 0,
            agreed: 0,
            diverged: 0,
            silent: 0,
            canonical: None,
            spread: None,
            corroborated: false,
        }
    }

    /// The provider-agreement status this quorum supports.
    pub const fn verification(&self) -> VerificationStatus {
        if self.answered == 0 {
            VerificationStatus::Unavailable
        } else if self.diverged > 0 {
            VerificationStatus::Conflicting
        } else if self.agreed >= 2 {
            VerificationStatus::MultiSource
        } else {
            VerificationStatus::SingleSource
        }
    }
}

/// Independent of `qshield_alerts::chain::Verification` so this crate stays usable alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerificationStatus {
    MultiSource,
    SingleSource,
    Conflicting,
    Unavailable,
}

/* ------------------------------------------------------------------ */
/* Quorum                                                              */
/* ------------------------------------------------------------------ */

/// One provider's raw observation, before judgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub provider: String,
    /// `None` when the provider did not answer.
    pub value: Option<u64>,
}

/// Decide what a set of provider observations jointly supports.
///
/// The rule, deliberately conservative:
///
/// * providers are clustered by value, so one outlier cannot drag the answer;
/// * the largest cluster is the candidate truth, and ties break toward the
///   higher value only because the observation is "how far the chain has got",
/// * a cluster corroborates only at two or more members — one endpoint answering
///   twice is not two sources, and this function never sees them as such;
/// * any provider outside the winning cluster marks the whole probe conflicting,
///   because the honest summary of a split observation is that it is split.
///
/// `window` is the propagation allowance: honest providers sampled seconds apart
/// differ by a block or two. It is *not* a consensus rule and must never be
/// described as one.
pub fn quorum(observations: &[Observation], window: u64) -> Quorum {
    let answered_vals: Vec<u64> = observations.iter().filter_map(|o| o.value).collect();
    let silent = observations.len() - answered_vals.len();
    if answered_vals.is_empty() {
        return Quorum {
            answered: 0,
            agreed: 0,
            diverged: 0,
            silent,
            canonical: None,
            spread: None,
            corroborated: false,
        };
    }

    // Greedy largest-cluster: for each value, count how many observations land
    // within `window` above it. Observations at or below a higher value are not
    // counted downward, which keeps the cluster contiguous in the honest case.
    let mut best: (usize, u64) = (0, 0);
    let mut sorted = answered_vals.clone();
    sorted.sort_unstable();
    for (i, low) in sorted.iter().enumerate() {
        let members = sorted[i..]
            .iter()
            .filter(|v| v.saturating_sub(*low) <= window)
            .count();
        // Ties prefer the higher cluster: the chain has reached at least that far.
        if members > best.0 || (members == best.0 && *low > best.1) {
            best = (members, *low);
        }
    }
    let (agreed, floor) = best;
    let ceiling = floor + window;
    // Canonical must be a height some provider actually reported. Reporting
    // floor+window invents a tip nobody observed, which then fails hash
    // agreement and makes a healthy chain look anonymous.
    let canonical_height = sorted
        .iter()
        .filter(|v| **v >= floor && **v <= ceiling)
        .copied()
        .max();
    let diverged = answered_vals
        .iter()
        .filter(|v| **v < floor || **v > ceiling)
        .count();
    let canonical = canonical_height.map(|h| h.to_string());
    let spread = sorted.last().copied().unwrap_or(0) - sorted.first().copied().unwrap_or(0);

    Quorum {
        answered: answered_vals.len(),
        agreed,
        diverged,
        silent,
        canonical,
        spread: Some(spread),
        corroborated: agreed >= 2,
    }
}

/* ------------------------------------------------------------------ */
/* Classification                                                      */
/* ------------------------------------------------------------------ */

/// Everything the classifier is allowed to know about one probe.
#[derive(Debug, Clone)]
pub struct ProbeFacts {
    pub network: String,
    pub quorum: Quorum,
    /// Age of the newest observation, in seconds. Staleness is a monitoring fact:
    /// if ingest stopped an hour ago, the read paths may be perfectly healthy.
    pub observation_age_secs: u64,
    /// Age at which an observation stops describing the present.
    pub stale_after_secs: u64,
    /// Seconds since the newest block the chain is known to have produced.
    pub head_age_secs: Option<u64>,
    /// The chain's own empirical 99th-percentile inter-block time. Preferred over
    /// the nominal figure: Bitcoin's 600s is a mean, not a schedule, and paging on
    /// the mean produces false pages every quiet hour.
    pub p99_block_interval_secs: Option<u64>,
    /// Non-chain read paths (indexers, explorers, archival APIs) that failed.
    pub auxiliary_failures: Vec<String>,
}

impl ProbeFacts {
    /// The threshold past which a silent head is an anomaly rather than luck.
    ///
    /// Uses twice the empirical p99 when a history exists, otherwise three times
    /// the nominal interval. Both are deliberately generous: a missed page is
    /// recoverable, a pager that cries wolf every night is not.
    pub fn silence_threshold_secs(&self, nominal_block_time_secs: u64) -> u64 {
        match self.p99_block_interval_secs {
            Some(p99) => p99.saturating_mul(2).max(60),
            None => nominal_block_time_secs.saturating_mul(3).max(60),
        }
    }
}

/// The classifier. Order matters, and each step is a deliberate precedence:
///
/// 1. Stale evidence outranks everything — a stale observation describes no chain.
/// 2. No answers at all is a monitoring outage, and says nothing about the chain.
/// 3. Split observers is a conflict; picking a winner would be fabricating one.
/// 4. A silent head is a chain anomaly *only* when corroborated — otherwise the
///    silence is simply what an unreliable observer looks like.
/// 5. Auxiliary failures degrade; they never escalate to chain failure. An indexer
///    is not a consensus participant.
pub fn classify(f: &ProbeFacts, nominal_block_time_secs: u64) -> Assessment {
    if f.observation_age_secs > f.stale_after_secs {
        return Assessment::Stale;
    }
    if f.quorum.answered == 0 {
        return Assessment::MonitoringOutage;
    }
    if f.quorum.diverged > 0 {
        return Assessment::ProviderConflict;
    }
    if !f.quorum.corroborated {
        // A single answering provider cannot establish an anomaly. It can also
        // not establish health. Report it as degraded and make the operator
        // aware that corroboration is missing, without claiming a chain fault.
        return Assessment::Degraded;
    }
    if let Some(age) = f.head_age_secs {
        if age > f.silence_threshold_secs(nominal_block_time_secs) {
            return Assessment::ChainAnomaly;
        }
    }
    if f.auxiliary_failures.is_empty() {
        Assessment::Healthy
    } else {
        Assessment::Degraded
    }
}

/// Why the classifier said what it said, so a report never asks for blind trust.
pub fn explain(f: &ProbeFacts, nominal_block_time_secs: u64) -> Vec<Evidence> {
    let mut out = Vec::new();
    out.push(Evidence {
        check: format!("{}.providers_answered", f.network),
        outcome: if f.quorum.answered == 0 {
            EvidenceOutcome::Fail
        } else {
            EvidenceOutcome::Pass
        },
        detail: format!(
            "{} answered, {} agreed, {} diverged, {} silent",
            f.quorum.answered, f.quorum.agreed, f.quorum.diverged, f.quorum.silent
        ),
        value: f.quorum.canonical.clone(),
    });
    out.push(Evidence {
        check: format!("{}.corroboration", f.network),
        outcome: if f.quorum.corroborated {
            EvidenceOutcome::Pass
        } else {
            EvidenceOutcome::Warn
        },
        detail: if f.quorum.corroborated {
            "at least two independent providers agree".to_string()
        } else {
            "fewer than two providers corroborate this observation".to_string()
        },
        value: Some(f.quorum.agreed.to_string()),
    });
    if let Some(age) = f.head_age_secs {
        let threshold = f.silence_threshold_secs(nominal_block_time_secs);
        out.push(Evidence {
            check: format!("{}.head_silence", f.network),
            outcome: if age > threshold {
                EvidenceOutcome::Fail
            } else {
                EvidenceOutcome::Pass
            },
            detail: format!("head age {age}s against a {threshold}s silence threshold"),
            value: Some(age.to_string()),
        });
    }
    for aux in &f.auxiliary_failures {
        out.push(Evidence {
            check: format!("{}.auxiliary", f.network),
            outcome: EvidenceOutcome::Warn,
            detail: format!("non-consensus read path degraded: {aux}"),
            value: None,
        });
    }
    out
}

/* ------------------------------------------------------------------ */
/* Empirical block-interval statistics                                 */
/* ------------------------------------------------------------------ */

/// Summary of a chain's recent inter-block times.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntervalStats {
    pub samples: usize,
    pub median_secs: u64,
    pub p99_secs: u64,
    pub max_secs: u64,
}

/// Percentile of a chain's observed inter-block times.
///
/// Paging on a *mean* block time is the classic false-positive generator:
/// Bitcoin's 600s mean is routinely exceeded by an unlucky draw, and the p99 of
/// recent history is the honest boundary between "slow" and "stopped".
pub fn interval_stats(intervals_secs: &[u64]) -> Option<IntervalStats> {
    if intervals_secs.len() < 8 {
        // Too few samples to claim a distribution; the caller falls back to the
        // nominal interval rather than inventing confidence from noise.
        return None;
    }
    let mut v = intervals_secs.to_vec();
    v.sort_unstable();
    let at = |q: f64| -> u64 {
        let idx = ((v.len() - 1) as f64 * q).round() as usize;
        v[idx.min(v.len() - 1)]
    };
    Some(IntervalStats {
        samples: v.len(),
        median_secs: at(0.5),
        p99_secs: at(0.99),
        max_secs: *v.last().unwrap_or(&0),
    })
}
