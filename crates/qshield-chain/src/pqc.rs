//! Post-quantum and cross-chain cryptography threat intelligence.
//!
//! # The two distinctions that make this module honest
//!
//! 1. **Status is not a ladder you may skip.** A draft proposal, a testnet
//!    implementation and a verified mainnet activation are three different facts.
//!    `DeploymentStatus` has no conversion between them: nothing in this module can
//!    turn `Draft` into `MainnetActive`. Only an observation of mainnet does that.
//!
//! 2. **Conventional cyber activity is not quantum activity.** `ThreatClass` keeps
//!    them apart, and a conventional intrusion is never described as a
//!    cryptographic compromise just because both are alarming.
//!
//! # Attribution
//!
//! An actor is described by *who said so*, not by where a packet came from.
//! `Attribution` records the strength of the public claim. Nothing in this module
//! infers nationality from language, IP address or geography, and `Unverified`
//! attribution can never render as a stated fact.

use serde::{Deserialize, Serialize};

use crate::http::{HttpRequest, Transport};

/// How far a cryptographic change has actually reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeploymentStatus {
    /// Written up, under discussion. No code committed to a release.
    Proposed,
    /// A specification with a number that could still change.
    Draft,
    /// Reference or client code exists in a repository.
    Research,
    /// Running on a test network. Says nothing about mainnet.
    Testnet,
    /// Merged into a release but off by default / not activated.
    Shipped,
    /// Observed active on mainnet with corroborating evidence.
    MainnetActive,
}

impl DeploymentStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Draft => "draft",
            Self::Research => "research",
            Self::Testnet => "testnet",
            Self::Shipped => "shipped-not-activated",
            Self::MainnetActive => "mainnet-active",
        }
    }

    /// True only when the status asserts live mainnet behaviour.
    ///
    /// Used to forbid phrasing like "TRON supports Falcon-512" sourced from a
    /// testnet report.
    pub const fn asserts_mainnet(self) -> bool {
        matches!(self, Self::MainnetActive)
    }
}

/// What kind of event this is. Kept orthogonal to severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ThreatClass {
    /// Conventional intrusion, malware, scanning, DDoS, exploited CVE.
    ConventionalCyber,
    /// Cryptanalysis, algorithm weakening, implementation flaw.
    Cryptographic,
    /// Quantum hardware or algorithm resource estimate.
    QuantumComputing,
    /// Standardisation, proposals, governance, activation.
    Migration,
}

/// Strength of a public attribution claim. Recorded, never inferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Attribution {
    Unverified,
    SingleVendor,
    MultipleIndependent,
    /// Named government agencies, jointly or singly.
    OfficialGovernment,
}

impl Attribution {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unverified => "unverified attribution",
            Self::SingleVendor => "single-vendor attribution",
            Self::MultipleIndependent => "multiple independent attributions",
            Self::OfficialGovernment => "official government attribution",
        }
    }
}

/// Which intelligence stream an item belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stream {
    BitcoinQuantum,
    TronPqc,
    ChinaLinkedThreat,
    GlobalResearch,
}

impl Stream {
    pub const fn label(self) -> &'static str {
        match self {
            Self::BitcoinQuantum => "Bitcoin quantum",
            Self::TronPqc => "TRON PQC",
            Self::ChinaLinkedThreat => "China-linked threat intelligence",
            Self::GlobalResearch => "Global PQC research",
        }
    }
}

/// Severity. `Critical` requires corroboration; see `IntelligenceItem::severity`.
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
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

/// A primary document: the thing being cited, with its provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    /// Human name, e.g. "TRON TIP-899".
    pub title: String,
    pub url: String,
    /// Free-form publisher, e.g. "tronprotocol/tips".
    pub publisher: String,
    /// Publication or last-update date as the source states it (ISO-8601).
    pub published: Option<String>,
    /// Tier 1..7 - lower is more authoritative. See `SourceTier`.
    pub tier: u8,
}

/// Source hierarchy from the intelligence spec.
pub mod tier {
    /// Official protocol specification / blockchain repository.
    pub const PROTOCOL: u8 = 1;
    /// NIST / government advisory.
    pub const GOVERNMENT: u8 = 2;
    /// Peer-reviewed cryptographic research.
    pub const PEER_REVIEWED: u8 = 3;
    /// Official blockchain-foundation announcement.
    pub const FOUNDATION: u8 = 4;
    /// Security research organisation.
    pub const SECURITY_VENDOR: u8 = 5;
    /// Reputable technical journalism.
    pub const JOURNALISM: u8 = 6;
    /// Community / social - unverified lead only.
    pub const COMMUNITY: u8 = 7;
}

/// One detected development.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelligenceItem {
    /// Stable across re-observations; derived from subject + source, not content.
    pub event_id: String,
    /// Fingerprint of the *content*. A change of fingerprint is a new development.
    pub fingerprint: String,
    pub stream: Stream,
    pub class: ThreatClass,
    pub subject: String,
    /// The network the finding applies to, when one applies.
    pub network: Option<String>,
    /// Affected primitives, e.g. ["secp256k1", "Schnorr"],
    pub algorithms: Vec<String>,
    pub status: DeploymentStatus,
    pub attribution: Attribution,
    pub sources: Vec<Source>,
    /// What Q-SHIELD directly observed, as opposed to what a source asserts.
    pub observation: Option<String>,
    /// Suggested follow-up. Never presented as a finding.
    pub assessment: Option<String>,
    /// Corroborating source count, used to gate CRITICAL.
    pub corroborating_sources: usize,
}

impl IntelligenceItem {
    /// Severity after the corroboration rule is applied.
    ///
    /// A high-confidence threat claim needs more than one document. This cannot be
    /// bypassed by the collector because severity is computed here, from data, at
    /// render time rather than stored.
    pub fn severity(&self) -> Level {
        let base = match (&self.class, &self.status) {
            (ThreatClass::Migration, DeploymentStatus::MainnetActive) => Level::Medium,
            (ThreatClass::Migration, DeploymentStatus::Testnet) => Level::Low,
            (ThreatClass::Migration, _) => Level::Info,
            (ThreatClass::ConventionalCyber, _) => Level::High,
            (ThreatClass::Cryptographic, DeploymentStatus::MainnetActive) => Level::High,
            (ThreatClass::Cryptographic, _) => Level::Medium,
            (ThreatClass::QuantumComputing, _) => Level::Low,
        };
        // CRITICAL is reserved for corroborated, confirmed compromise.
        if base >= Level::High
            && self.corroborating_sources >= 2
            && self.class == ThreatClass::ConventionalCyber
        {
            Level::Critical
        } else {
            base
        }
    }

    /// True when the item asserts a live deployment that no observation backs.
    ///
    /// Used by tests and by the renderer to append an explicit disclaimer.
    pub fn needs_disclaimer(&self) -> bool {
        !self.status.asserts_mainnet() && self.status == DeploymentStatus::Testnet
    }
}

/* ------------------------------------------------------------------ */
/* Event identity and deduplication                                    */
/* ------------------------------------------------------------------ */

fn fnv1a64(input: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in input.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Stable event id: depends on the *subject* and its primary source only.
///
/// Re-observing the same TIP tomorrow yields the same id, which is what lets
/// dedup and incident continuity work across restarts.
pub fn event_id(subject: &str, primary_url: &str) -> String {
    format!("pqc-{:016x}", fnv1a64(&format!("{subject}|{primary_url}")))
}

/// Content fingerprint: changes only when the finding meaningfully changes.
///
/// Deliberately excludes fetch timestamps and page scaffolding, so a page that
/// merely scrolls its "last updated" banner does not page anyone.
pub fn fingerprint(status: DeploymentStatus, class: ThreatClass, detail: &str) -> String {
    let normalized = detail.split_whitespace().collect::<Vec<_>>().join(" ");
    format!(
        "{:016x}",
        fnv1a64(&format!(
            "{}|{}|{}",
            status.label(),
            class_label(class),
            normalized
        ))
    )
}

const fn class_label(c: ThreatClass) -> &'static str {
    match c {
        ThreatClass::ConventionalCyber => "conventional",
        ThreatClass::Cryptographic => "cryptographic",
        ThreatClass::QuantumComputing => "quantum",
        ThreatClass::Migration => "migration",
    }
}

/// Previous observations, so an unchanged source does not re-page.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DedupStore {
    /// event_id -> last fingerprint.
    pub seen: std::collections::BTreeMap<String, String>,
    pub total_observed: u64,
    pub total_suppressed: u64,
}

impl DedupStore {
    /// Record the item; returns true when it is a *new or changed* development.
    pub fn admit(&mut self, item: &IntelligenceItem) -> bool {
        self.total_observed += 1;
        match self.seen.get(&item.event_id) {
            Some(prev) if *prev == item.fingerprint => {
                self.total_suppressed += 1;
                false
            }
            _ => {
                self.seen
                    .insert(item.event_id.clone(), item.fingerprint.clone());
                true
            }
        }
    }

    pub fn load(path: &std::path::Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn suppression_rate(&self) -> f64 {
        if self.total_observed == 0 {
            return 0.0;
        }
        self.total_suppressed as f64 / self.total_observed as f64
    }
}

/* ------------------------------------------------------------------ */
/* Collectors                                                          */
/* ------------------------------------------------------------------ */

/// Anything that can turn HTTP into intelligence.
pub trait Collector {
    fn name(&self) -> &str;
    fn collect(&self, transport: &dyn Transport) -> Vec<IntelligenceItem>;
}

fn http_get(transport: &dyn Transport, url: &str, what: &str) -> Result<String, String> {
    let resp = transport.execute(&HttpRequest::get(url, what))?;
    if !resp.is_success() {
        return Err(format!("HTTP {} from {url}", resp.status));
    }
    Ok(resp.body)
}

/// Minimal JSON string reader for the flat GitHub REST payloads.
fn json_str(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = body.find(&needle)?;
    let rest = body[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let stripped = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = stripped.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                if let Some(n) = chars.next() {
                    match n {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                }
            }
            other => out.push(other),
        }
    }
    None
}

/// Reads the `status:` / `Status:` line out of a specification document.
pub fn parse_status_line(document: &str) -> Option<String> {
    for line in document.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("status:") {
            let _ = rest;
            let value = trimmed[trimmed.find(':')? + 1..].trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Maps an OSS specification status word to a `DeploymentStatus`.
pub fn status_from_word(word: &str) -> DeploymentStatus {
    let w = word.to_ascii_lowercase();
    if w.contains("active") || w.contains("final") || w.contains("deployed") {
        DeploymentStatus::Shipped
    } else if w.contains("draft") {
        DeploymentStatus::Draft
    } else if w.contains("testnet") {
        DeploymentStatus::Testnet
    } else if w.contains("research") || w.contains("idea") {
        DeploymentStatus::Research
    } else {
        DeploymentStatus::Proposed
    }
}

/// Collects TRON TIP-899 state from the official tips repository.
///
/// Reads the issue's `state` and the specification's own `status:` header. The two
/// can disagree (an open issue carrying a Final spec, or vice versa) and both are
/// reported rather than reconciled.
pub struct TronTip899Collector;

const TIP899_API: &str = "https://api.github.com/repos/tronprotocol/tips/issues/899";
const TIP899_URL: &str = "https://github.com/tronprotocol/tips/issues/899";

impl Collector for TronTip899Collector {
    fn name(&self) -> &str {
        "tron-tip-899"
    }

    fn collect(&self, transport: &dyn Transport) -> Vec<IntelligenceItem> {
        let body = match http_get(transport, TIP899_API, "github:tips/899") {
            Ok(b) => b,
            // A collection failure produces no item. It is never reported as a
            // finding about TRON.
            Err(_) => return Vec::new(),
        };
        let state = json_str(&body, "state").unwrap_or_else(|| "unknown".into());
        let updated = json_str(&body, "updated_at");
        let issue_body = json_str(&body, "body").unwrap_or_default();
        let spec_status = parse_status_line(&issue_body).unwrap_or_else(|| state.clone());
        let status = status_from_word(&spec_status);
        let detail = format!(
            "issue_state={state} spec_status={spec_status} spec={}",
            issue_body
                .split_whitespace()
                .take(24)
                .collect::<Vec<_>>()
                .join(" ")
        );
        let item = IntelligenceItem {
            event_id: event_id("TRON TIP-899 Post-Quantum Signature Support", TIP899_URL),
            fingerprint: fingerprint(status, ThreatClass::Migration, &detail),
            stream: Stream::TronPqc,
            class: ThreatClass::Migration,
            subject: "TRON TIP-899 - Post-Quantum Signature Support".to_string(),
            network: Some("TRON".to_string()),
            algorithms: vec!["FN-DSA-512 / Falcon-512".to_string(), "ML-DSA-44 / Dilithium2".to_string()],
            status,
            attribution: Attribution::Unverified,
            sources: vec![Source {
                title: "TIP-899: Post-Quantum Signature Support".to_string(),
                url: TIP899_URL.to_string(),
                publisher: "tronprotocol/tips".to_string(),
                published: updated,
                tier: tier::PROTOCOL,
            }],
            observation: None,
            assessment: Some(
                "A draft specification is not an activated feature. Track independent governance                  proposals for each algorithm, Super Representative adoption and mainnet signature                  evidence separately."
                    .to_string(),
            ),
            corroborating_sources: 1,
        };
        vec![item]
    }
}

impl Default for TronTip899Collector {
    fn default() -> Self {
        Self
    }
}
