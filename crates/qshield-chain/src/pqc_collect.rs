//! Post-quantum source collectors.
//!
//! Each collector turns a *primary document* into an `IntelligenceItem`.
//! A collector that cannot reach its source returns nothing: a failed fetch is
//! a gap in coverage, never a finding about the network.

use crate::http::Transport;
use crate::pqc::{
    Attribution, Collector, IntelligenceItem, Source, Stream, ThreatClass, event_id, fingerprint,
    parse_status_line, status_from_word, tier,
};

use serde::{Deserialize, Serialize};

/// Standing assessment attached to every BIP finding.
const BIP_ASSESSMENT: &str = "A draft BIP is a proposal, not protocol behaviour. Track review outcomes and consensus activation separately.";

/// Standing assessment attached to TIP-899.
const TIP_ASSESSMENT: &str = "A draft specification is not an activated feature. Track per-algorithm governance proposals, Super Representative adoption and mainnet signature evidence separately.";

pub(crate) fn http_get(transport: &dyn Transport, url: &str, what: &str) -> Result<String, String> {
    let resp = transport.execute(&crate::http::HttpRequest::get(url, what))?;
    if !resp.is_success() {
        return Err(format!("HTTP {} from {url}", resp.status));
    }
    Ok(resp.body)
}

/// Read a JSON string value, handling the common escapes.
pub fn json_str(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = body.find(&needle)?;
    let rest = body[idx + needle.len()..].trim_start();
    let stripped = rest.strip_prefix(':')?.trim_start().strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = stripped.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(o) => out.push(o),
                None => break,
            },
            o => out.push(o),
        }
    }
    None
}

/// First integer following a quoted key.
pub fn json_u64_any(body: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let idx = body.find(&needle)?;
    let rest = body[idx + needle.len()..]
        .trim_start()
        .trim_start_matches('"');
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

const TIP899_API: &str = "https://api.github.com/repos/tronprotocol/tips/issues/899";
const TIP899_URL: &str = "https://github.com/tronprotocol/tips/issues/899";

/// Collects TRON TIP-899 state from the official tips repository.
pub struct TronTip899Collector;

impl Default for TronTip899Collector {
    fn default() -> Self {
        Self
    }
}

impl Collector for TronTip899Collector {
    fn name(&self) -> &str {
        "tron-tip-899"
    }

    fn collect(&self, transport: &dyn Transport) -> Vec<IntelligenceItem> {
        let body = match http_get(transport, TIP899_API, "github:tips/899") {
            Ok(b) => b,
            Err(_) => return Vec::new(),
        };
        let state = json_str(&body, "state").unwrap_or_else(|| "unknown".into());
        let updated = json_str(&body, "updated_at");
        let issue_body = json_str(&body, "body").unwrap_or_default();
        let spec_status = parse_status_line(&issue_body).unwrap_or_else(|| state.clone());
        let status = status_from_word(&spec_status);
        let detail = format!("issue_state={state} spec_status={spec_status}");
        vec![IntelligenceItem {
            event_id: event_id("TRON TIP-899 Post-Quantum Signature Support", TIP899_URL),
            fingerprint: fingerprint(status, ThreatClass::Migration, &detail),
            stream: Stream::TronPqc,
            class: ThreatClass::Migration,
            subject: "TRON TIP-899 - Post-Quantum Signature Support".to_string(),
            network: Some("TRON".to_string()),
            algorithms: vec![
                "FN-DSA-512 / Falcon-512".to_string(),
                "ML-DSA-44 / Dilithium2".to_string(),
            ],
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
            assessment: Some(TIP_ASSESSMENT.to_string()),
            corroborating_sources: 1,
        }]
    }
}

fn bips_raw(number: u32) -> String {
    format!("https://raw.githubusercontent.com/bitcoin/bips/master/bip-{number:04}.mediawiki")
}

/// Collects Bitcoin post-quantum proposals from the official BIPs repository.
///
/// The BIPs `Status:` header is the authority. Presence in the repository says
/// nothing about activation, and this collector never yields `MainnetActive`:
/// only observing a block can do that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitcoinBipCollector {
    pub numbers: Vec<u32>,
}

impl Default for BitcoinBipCollector {
    fn default() -> Self {
        Self {
            numbers: vec![360, 361],
        }
    }
}

fn header_field<'a>(doc: &'a str, key: &str) -> Option<&'a str> {
    doc.lines()
        .find(|l| l.trim_start().starts_with(key))
        .map(|l| l.trim_start()[key.len()..].trim())
}

impl Collector for BitcoinBipCollector {
    fn name(&self) -> &str {
        "bitcoin-bips"
    }

    fn collect(&self, transport: &dyn Transport) -> Vec<IntelligenceItem> {
        let mut out = Vec::new();
        for number in &self.numbers {
            let url = bips_raw(*number);
            let doc = match http_get(transport, &url, &format!("bips:bip-{number}")) {
                Ok(d) => d,
                Err(_) => continue,
            };
            let status_word = parse_status_line(&doc).unwrap_or_else(|| "Unknown".into());
            let status = status_from_word(&status_word);
            let title = header_field(&doc, "Title:")
                .map(str::to_string)
                .unwrap_or_else(|| format!("BIP-{number}"));
            let assigned = header_field(&doc, "Assigned:").map(str::to_string);
            let detail = format!("bip={number} header_status={status_word} title={title}");
            out.push(IntelligenceItem {
                event_id: event_id(&format!("Bitcoin BIP-{number}"), &url),
                fingerprint: fingerprint(status, ThreatClass::Migration, &detail),
                stream: Stream::BitcoinQuantum,
                class: ThreatClass::Migration,
                subject: format!("Bitcoin BIP-{number} - {title}"),
                network: Some("Bitcoin".to_string()),
                algorithms: vec!["ECDSA/secp256k1".to_string(), "Schnorr BIP-340".to_string()],
                status,
                attribution: Attribution::Unverified,
                sources: vec![Source {
                    title: format!("BIP-{number} {title}"),
                    url: format!(
                        "https://github.com/bitcoin/bips/blob/master/bip-{number:04}.mediawiki"
                    ),
                    publisher: "bitcoin/bips".to_string(),
                    published: assigned,
                    tier: tier::PROTOCOL,
                }],
                observation: None,
                assessment: Some(BIP_ASSESSMENT.to_string()),
                corroborating_sources: 1,
            });
        }
        out
    }
}

/// What TRON mainnet actually reports about PQ activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TronActivationProbe {
    pub block_height: Option<u64>,
    pub block_time_ms: Option<i64>,
    /// True only when PQ markers appear in the live block answer.
    pub pq_marker_seen: bool,
    pub error: Option<String>,
}

const TRON_NOW_BLOCK: &str = "https://api.trongrid.io/wallet/getnowblock";

/// Ask TRON mainnet whether PQ signature parameters are visible.
///
/// The only function here allowed to touch the activation question, and it can
/// only ever answer *not verified*. A node cannot prove a negative.
pub fn probe_tron_activation(transport: &dyn Transport) -> TronActivationProbe {
    let body = match http_get(transport, TRON_NOW_BLOCK, "trongrid:getnowblock") {
        Ok(b) => b,
        Err(e) => {
            return TronActivationProbe {
                block_height: None,
                block_time_ms: None,
                pq_marker_seen: false,
                error: Some(e),
            };
        }
    };
    let upper = body.to_uppercase();
    let marker = ["FALCON", "ML_DSA", "FN_DSA", "POST_QUANTUM"]
        .iter()
        .any(|m| upper.contains(m));
    TronActivationProbe {
        block_height: json_u64_any(&body, "number"),
        block_time_ms: json_u64_any(&body, "timestamp").map(|v| v as i64),
        pq_marker_seen: marker,
        error: None,
    }
}
