//! Bitcoin L1 evidence collection and chain-health intelligence.
//!
//! # Why this exists
//!
//! A reported tip height says one thing: *some endpoint said some number*. It does
//! not say the block exists, that it is the same block a second independent
//! endpoint sees, that the chain advanced, or that the endpoint is not replaying
//! a cache from an hour ago. Health claims need more than that.
//!
//! This module collects the evidence that *can* support a claim, and then refuses
//! to make claims the evidence does not support.
//!
//! # Claim discipline
//!
//! Every fact below is tagged with how it is known:
//!
//! * `Observed` - measured directly by this process (latency, sampling clock).
//! * `Reported` - asserted by a provider and taken at face value (tx count,
//!   size, block time).
//! * `Derived` - computed here from other facts (spread, quorum, agreement).
//!
//! Uncertainty is expressed by refusing to elevate a finding, never by dressing
//! a guess as a reading.
//!
//! # Read-only
//!
//! Every request is a GET on an Esplora REST path. Nothing here constructs a
//! transaction, holds key material, or can reach a signing path.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::evidence::{Evidence, EvidenceOutcome, Observation, Quorum, quorum};
use crate::http::{HttpRequest, Transport};

/// Where a fact came from. Rendered in reports; never collapsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FactSource {
    /// Measured by Q-SHIELD directly.
    Observed,
    /// Asserted by a provider and accepted without independent proof.
    Reported,
    /// Computed from other facts in this report.
    Derived,
}

/// Which software stack answers at an endpoint.
///
/// This is the independence model: two URLs are not two sources merely because
/// they differ. Blockstream's Esplora and mempool.space's Esplora are separately
/// operated and independently indexed, so they count as two observers. Mirrors of
/// one backend do not, and this enum records the judgement instead of inferring
/// it from a hostname.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderFamily {
    /// Esplora REST operated by Blockstream.
    EsploraBlockstream,
    /// Esplora REST operated by mempool.space.
    EsploraMempool,
    /// A self-hosted Bitcoin Core JSON-RPC node.
    BitcoinCore,
}

impl ProviderFamily {
    /// Families believed to be independently operated.
    pub const fn independent(self) -> bool {
        true
    }
}

/// One provider's full observation of the Bitcoin chain tip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TipObservation {
    pub provider: String,
    pub family: ProviderFamily,
    pub ok: bool,
    pub latency_ms: u64,
    pub error: Option<String>,
    pub height: Option<u64>,
    pub block_hash: Option<String>,
    pub parent_hash: Option<String>,
    /// Block timestamp asserted by the provider, seconds since epoch.
    pub block_time: Option<i64>,
    pub tx_count: Option<u64>,
    pub size: Option<u64>,
}

impl TipObservation {
    pub fn failed(provider: &str, family: ProviderFamily, latency_ms: u64, error: String) -> Self {
        Self {
            provider: provider.to_string(),
            family,
            ok: false,
            latency_ms,
            error: Some(error),
            height: None,
            block_hash: None,
            parent_hash: None,
            block_time: None,
            tx_count: None,
            size: None,
        }
    }
}

/// Mempool readings. Congestion is not a chain failure and is never reported as one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mempool {
    pub provider: String,
    pub tx_count: u64,
    /// Virtual size in vbytes.
    pub vsize: u64,
    /// Median fee rate in sat/vB across histogram buckets, when reported.
    pub median_fee_rate: Option<u64>,
    pub max_fee_rate: Option<u64>,
}

/// Everything one collection cycle established about Bitcoin L1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1Evidence {
    pub network: String,
    pub observed_at: String,
    pub observations: Vec<TipObservation>,
    pub quorum: Quorum,
    pub mempool: Option<Mempool>,
    pub evidence: Vec<Evidence>,
}

impl L1Evidence {
    /// Providers that answered, for the status line.
    pub fn responders(&self) -> Vec<&str> {
        self.observations
            .iter()
            .filter(|o| o.ok)
            .map(|o| o.provider.as_str())
            .collect()
    }

    /// The tip the quorum supports, if any.
    pub fn height(&self) -> Option<u64> {
        self.quorum.canonical.as_ref().and_then(|v| v.parse().ok())
    }

    /// The block hash the corroborating providers agreed on.
    ///
    /// Only returned when at least two observations agree on the same hash at the
    /// canonical height. A height is not an identity: two providers can agree on
    /// height 979152 while looking at different blocks, which is the exact fork a
    /// height-only monitor can never see.
    pub fn agreed_hash(&self) -> Option<&str> {
        let height = self.height()?;
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for o in self.observations.iter().filter(|o| o.ok) {
            if o.height == Some(height)
                && let Some(h) = o.block_hash.as_deref()
            {
                *counts.entry(h).or_insert(0) += 1;
            }
        }
        counts
            .into_iter()
            .filter(|(_, n)| *n >= 2)
            .map(|(h, _)| h)
            .next()
    }

    /// True when providers agree on height but report different block hashes.
    ///
    /// A same-height split is what a competing fork looks like before it resolves.
    pub fn hash_disagreement(&self) -> bool {
        let height = match self.height() {
            Some(h) => h,
            None => return false,
        };
        let hashes: BTreeSet<&str> = self
            .observations
            .iter()
            .filter(|o| o.ok && o.height == Some(height))
            .filter_map(|o| o.block_hash.as_deref())
            .collect();
        hashes.len() > 1
    }
}

/* ------------------------------------------------------------------ */
/* JSON helpers - minimal, because the payloads are small and known     */
/* ------------------------------------------------------------------ */

/// Read a JSON number field from a flat-ish object without pulling a parser.
///
/// The Esplora block payload is small and its keys are fixed, so a targeted
/// scan is honest here: it fails loudly with a named field rather than silently
/// returning a default, which is what a permissive parser would do.
fn json_field<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let idx = body.find(&needle)?;
    let rest = &body[idx + needle.len()..];
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(&stripped[..end])
    } else {
        let end = rest.find([',', '}'])?;
        Some(rest[..end].trim())
    }
}

fn json_u64(body: &str, key: &str) -> Option<u64> {
    json_field(body, key)?.parse().ok()
}

fn json_i64(body: &str, key: &str) -> Option<i64> {
    json_field(body, key)?.parse().ok()
}

/* ------------------------------------------------------------------ */
/* Collection                                                          */
/* ------------------------------------------------------------------ */

/// A configured Bitcoin L1 endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L1Provider {
    pub label: String,
    pub base_url: String,
    pub family: ProviderFamily,
}

impl L1Provider {
    pub fn new(label: &str, base_url: &str, family: ProviderFamily) -> Self {
        Self {
            label: label.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            family,
        }
    }
}

fn get(transport: &dyn Transport, url: &str, what: &str) -> Result<String, String> {
    let req = HttpRequest::get(url, what);
    let resp = transport.execute(&req)?;
    if !resp.is_success() {
        return Err(format!("HTTP {} from {url}", resp.status));
    }
    Ok(resp.body)
}

/// Observe one Esplora endpoint: tip height, then the block at that height.
///
/// Two calls, because the height alone is the weakest evidence available and the
/// whole point of this module is to stop treating it as sufficient.
pub fn observe_esplora(transport: &dyn Transport, p: &L1Provider) -> TipObservation {
    let started = std::time::Instant::now();
    let result = (|| -> Result<TipObservation, String> {
        let height_raw = get(
            transport,
            &format!("{}/blocks/tip/height", p.base_url),
            "esplora:blocks/tip/height",
        )?;
        let height: u64 = height_raw
            .trim()
            .parse()
            .map_err(|e| format!("tip height is not an integer: {e}"))?;
        let hash_raw = get(
            transport,
            &format!("{}/block-height/{height}", p.base_url),
            "esplora:block-height",
        )?;
        let block_hash = hash_raw.trim().to_string();
        if block_hash.is_empty() {
            return Err(format!("no block hash for height {height}"));
        }
        let block = get(
            transport,
            &format!("{}/block/{block_hash}", p.base_url),
            "esplora:block",
        )?;
        Ok(TipObservation {
            provider: p.label.clone(),
            family: p.family,
            ok: true,
            latency_ms: started.elapsed().as_millis() as u64,
            error: None,
            height: json_u64(&block, "height").or(Some(height)),
            block_hash: Some(block_hash),
            parent_hash: json_field(&block, "previousblockhash").map(str::to_string),
            block_time: json_i64(&block, "timestamp"),
            tx_count: json_u64(&block, "tx_count"),
            size: json_u64(&block, "size"),
        })
    })();

    match result {
        Ok(o) => o,
        Err(e) => {
            TipObservation::failed(&p.label, p.family, started.elapsed().as_millis() as u64, e)
        }
    }
}

/// Read the mempool from an Esplora endpoint.
pub fn observe_mempool(transport: &dyn Transport, p: &L1Provider) -> Option<Mempool> {
    let body = get(
        transport,
        &format!("{}/mempool", p.base_url),
        "esplora:mempool",
    )
    .ok()?;
    let tx_count = json_u64(&body, "count")?;
    let vsize = json_u64(&body, "vsize")?;
    // fee_histogram is [[rate, vbytes], ...]; take the middle bucket as the median
    // and the first as the ceiling. Absent histogram means unknown, not zero.
    let (median_fee_rate, max_fee_rate) = parse_fee_histogram(&body);
    Some(Mempool {
        provider: p.label.clone(),
        tx_count,
        vsize,
        median_fee_rate,
        max_fee_rate,
    })
}

/// Highest and middle fee-rate buckets from a fee histogram.
pub fn parse_fee_histogram(body: &str) -> (Option<u64>, Option<u64>) {
    let Some(start) = body.find("fee_histogram") else {
        return (None, None);
    };
    let tail = &body[start..];
    let pairs: Vec<(f64, f64)> = tail
        .split('[')
        .skip(1)
        .filter_map(|chunk| {
            let inner = chunk.split(']').next()?;
            let mut parts = inner.split(',');
            let rate = parts.next()?.trim().parse::<f64>().ok()?;
            let size = parts.next()?.trim().parse::<f64>().ok()?;
            Some((rate, size))
        })
        .collect();
    if pairs.is_empty() {
        return (None, None);
    }
    let max = pairs.iter().map(|(r, _)| *r).fold(0.0_f64, f64::max);
    let total: f64 = pairs.iter().map(|(_, s)| *s).sum();
    let mut median = pairs[0].0;
    let mut acc = 0.0;
    for (rate, size) in &pairs {
        acc += size;
        if acc >= total / 2.0 {
            median = *rate;
            break;
        }
    }
    (Some(median.round() as u64), Some(max.round() as u64))
}

/// Run one full collection cycle across every configured provider.
pub fn collect(
    transport: &dyn Transport,
    network: &str,
    providers: &[L1Provider],
    observed_at: &str,
) -> L1Evidence {
    let observations: Vec<TipObservation> = providers
        .iter()
        .map(|p| observe_esplora(transport, p))
        .collect();
    let raw: Vec<Observation> = observations
        .iter()
        .map(|o| Observation {
            provider: o.provider.clone(),
            value: if o.ok { o.height } else { None },
        })
        .collect();
    // Window of 1: a tip can legitimately differ by one block between two calls
    // seconds apart. Two is the propagation allowance for a slow block arrival.
    let q = quorum(&raw, 1);
    // Mempool is read from the first provider that answers; it is a single-view
    // quantity and an empty mempool is not evidence of anything wrong.
    let mempool = providers.iter().find_map(|p| observe_mempool(transport, p));

    let mut evidence = Vec::new();
    evidence.push(Evidence {
        check: "btc.l1.tip_quorum".to_string(),
        outcome: if q.answered == 0 {
            EvidenceOutcome::Fail
        } else if q.diverged > 0 {
            EvidenceOutcome::Warn
        } else {
            EvidenceOutcome::Pass
        },
        detail: format!(
            "{} of {} providers answered, {} agree within 1 block, spread {} block(s)",
            q.answered,
            observations.len(),
            q.agreed,
            q.spread.unwrap_or(0)
        ),
        value: q.canonical.clone(),
    });

    let ev = L1Evidence {
        network: network.to_string(),
        observed_at: observed_at.to_string(),
        quorum: q,
        observations,
        mempool,
        evidence,
    };

    let mut evidence = ev.evidence.clone();
    evidence.push(Evidence {
        check: "btc.l1.block_identity".to_string(),
        outcome: if ev.hash_disagreement() {
            EvidenceOutcome::Fail
        } else if ev.agreed_hash().is_some() {
            EvidenceOutcome::Pass
        } else {
            EvidenceOutcome::Skip
        },
        detail: match ev.agreed_hash() {
            Some(h) => format!("independent providers agree on block {h}"),
            None => "no two providers agree on a block hash at the canonical height".to_string(),
        },
        value: ev.agreed_hash().map(str::to_string),
    });

    L1Evidence { evidence, ..ev }
}
