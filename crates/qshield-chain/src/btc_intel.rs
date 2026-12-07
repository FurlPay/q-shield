//! Bitcoin intelligence: six monitoring domains, one engine.
//!
//! Bitcoin is not six blockchains. It is one base layer (Bitcoin mainnet) with
//! protocol upgrades that live *inside* it (Taproot), a sidechain with its own
//! blocks and federation (Liquid), a market venue (Coinbase), and a research
//! surface (post-quantum readiness). Those are different *kinds* of thing, with
//! different failure modes and different owners.
//!
//! Separate domains must not become separate monitors. There is one engine; each
//! domain is an [`BtcDomain`] carrying the same incident lifecycle, and one
//! correlator sits on top so that a Bitcoin mainnet stall does not also page
//! about provider staleness, Taproot metrics and Coinbase latency.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The six Bitcoin monitoring domains and the channel each one owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BtcDomain {
    /// Layer 1 consensus health: height, block interval, reorgs, mempool depth.
    Mainnet,
    /// RPC and explorer endpoints: latency, staleness, agreement. Never a claim
    /// about the chain itself.
    Provider,
    /// Blockstream Liquid sidechain: its own blocks and its own federation.
    Liquid,
    /// Taproot/Schnorr activation status and script activity. A consensus rule
    /// inside Bitcoin, not a network.
    Taproot,
    /// Coinbase exchange services. An infrastructure dependency, not a chain.
    Coinbase,
    /// Post-quantum readiness research surface.
    Pqc,
}

impl BtcDomain {
    pub const fn channel(self) -> &'static str {
        match self {
            Self::Mainnet => "btc-mainnet-alerts",
            Self::Provider => "btc-provider-alerts",
            Self::Liquid => "btc-liquid-alerts",
            Self::Taproot => "btc-taproot-alerts",
            Self::Coinbase => "btc-coinbase-alerts",
            Self::Pqc => "btc-pqc-alerts",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Mainnet => "BTC Mainnet (L1)",
            Self::Provider => "BTC Providers",
            Self::Liquid => "Liquid Sidechain",
            Self::Taproot => "Taproot / Schnorr",
            Self::Coinbase => "Coinbase Infrastructure",
            Self::Pqc => "Bitcoin Quantum Readiness",
        }
    }

    /// Is this domain's health a statement about Bitcoin itself?
    pub const fn is_consensus_domain(self) -> bool {
        matches!(self, Self::Mainnet)
    }

    /// Does a failure here imply users cannot transact or verify?
    pub const fn is_fund_path(self) -> bool {
        matches!(self, Self::Mainnet | Self::Liquid | Self::Coinbase)
    }

    pub const fn all() -> [Self; 6] {
        [
            Self::Mainnet,
            Self::Provider,
            Self::Liquid,
            Self::Taproot,
            Self::Coinbase,
            Self::Pqc,
        ]
    }
}

/// One correlated finding, before it becomes a channel message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub domain: BtcDomain,
    /// Severity ladder, worst last.
    pub level: Level,
    /// Incident id shared across every domain touched by the same root cause.
    pub root_cause: Option<String>,
    pub title: String,
    /// What was observed, and from where.
    pub detail: String,
    /// Evidence references, e.g. `bitcoin.head_height=979150`.
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Does this level justify waking a human?
    pub const fn pages(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

/// A finding routed to its channel, with the correlation applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Routed {
    pub channel: String,
    pub domain: BtcDomain,
    pub level: Level,
    pub title: String,
    pub detail: String,
    /// Channels that were deliberately not notified, and why. Published so an
    /// operator can always see what was suppressed on their behalf.
    pub suppressed: Vec<(BtcDomain, String)>,
}

/// Suppression rule: a lower-severity domain on the same root cause yields to a
/// higher one, but only informational/lower levels. High and Critical always
/// reach their own channel — a correlation is a hint, never a licence to hide a
/// funding-path failure.
pub fn route(findings: &[Finding]) -> Vec<Routed> {
    let mut worst: BTreeMap<String, Level> = BTreeMap::new();
    for f in findings {
        if let Some(root) = &f.root_cause {
            let cur = worst.entry(root.clone()).or_insert(Level::Info);
            if f.level > *cur {
                *cur = f.level;
            }
        }
    }

    let mut out = Vec::new();
    for f in findings {
        let mut suppressed = Vec::new();
        let dominated = f
            .root_cause
            .as_ref()
            .and_then(|r| worst.get(r))
            .is_some_and(|w| *w > f.level && !f.level.pages());

        if dominated {
            // Fold into the root incident, record it, do not page twice.
            suppressed.push((
                f.domain,
                format!(
                    "dominated by the same root cause at a higher level: {}",
                    f.detail
                ),
            ));
            out.push(Routed {
                channel: f.domain.channel().to_string(),
                domain: f.domain,
                level: f.level,
                title: format!("[correlated] {}", f.title),
                detail: format!(
                    "{}
(root cause {} already reported at a higher level; this is an update, not a new page)",
                    f.detail,
                    f.root_cause.clone().unwrap_or_default()
                ),
                suppressed,
            });
            continue;
        }

        out.push(Routed {
            channel: f.domain.channel().to_string(),
            domain: f.domain,
            level: f.level,
            title: f.title.clone(),
            detail: f.detail.clone(),
            suppressed,
        });
    }
    out
}

/// How many distinct pages a set of findings produces after correlation.
///
/// The headline number for the six-channel architecture: without correlation this
/// equals `findings.len()`; with it, one root cause costs one page.
pub fn page_count(findings: &[Finding]) -> usize {
    findings
        .iter()
        .filter(|f| f.level.pages())
        .map(|f| f.root_cause.clone().unwrap_or(format!("{:?}", f.domain)))
        .collect::<std::collections::BTreeSet<_>>()
        .len()
}
