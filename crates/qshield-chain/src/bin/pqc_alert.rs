//! Collect PQC intelligence and publish evidence-backed alerts.
//!
//! cargo run -p qshield-chain --bin pqc_alert -- --post

use qshield_chain::http::{HttpRequest, HttpResponse, Transport};
use qshield_chain::pqc::{Collector, DedupStore, IntelligenceItem};
use qshield_chain::pqc_collect::{BitcoinBipCollector, TronTip899Collector, probe_tron_activation};

struct LiveHttp;

impl Transport for LiveHttp {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, String> {
        let out = std::process::Command::new("curl.exe")
            .arg("-sS")
            .arg("--max-time")
            .arg("30")
            .arg("-H")
            .arg("User-Agent: qshield-intel")
            .arg("-w")
            .arg("\n__STATUS__%{http_code}")
            .arg(&request.url)
            .output()
            .map_err(|e| e.to_string())?;
        let body = String::from_utf8_lossy(&out.stdout).to_string();
        let (content, status) = match body.rsplit_once("__STATUS__") {
            Some((c, s)) => (
                c.trim_end().to_string(),
                s.trim().parse::<u16>().unwrap_or(0),
            ),
            None => (body, 0),
        };
        Ok(HttpResponse {
            status,
            body: content,
            latency_ms: 0,
        })
    }
}

/// One item as the Discord description block.
fn render(item: &IntelligenceItem, probe: &str) -> String {
    let mut s = String::new();
    s.push_str("**Q-SHIELD - PQC THREAT INTELLIGENCE**\n\n");
    s.push_str(&format!("Category   : {}\n", item.stream.label()));
    s.push_str(&format!("Subject    : {}\n", item.subject));
    s.push_str(&format!("Classification: {}\n", item.severity().label()));
    s.push_str(&format!(
        "Network    : {}\n",
        item.network.as_deref().unwrap_or("n/a")
    ));
    s.push_str(&format!("Algorithm  : {}\n", item.algorithms.join(", ")));
    s.push_str(&format!("Status     : {}\n\n", item.status.label()));
    s.push_str("**Evidence**\n");
    if let Some(obs) = &item.observation {
        s.push_str(&format!("- observed : {obs}\n"));
    }
    s.push_str(&format!("- tron-l1 : {probe}\n"));
    for src in &item.sources {
        s.push_str(&format!(
            "- source  : [{}]({}) ({}, tier {})\n",
            src.title, src.url, src.publisher, src.tier
        ));
    }
    s.push_str(&format!(
        "- corroboration: {} source(s)\n\n",
        item.corroborating_sources
    ));
    if let Some(a) = &item.assessment {
        s.push_str("**QShield assessment**\n");
        s.push_str(&format!("{a}\n\n"));
    }
    s.push_str(
        "Not an activation claim: a draft specification is not deployed protocol behaviour.",
    );
    s
}

fn main() {
    let post = std::env::args().any(|a| a == "--post");
    let t = LiveHttp;
    let store_path = std::path::Path::new(".qshield/pqc-dedup.json");
    let mut store = DedupStore::load(store_path);

    let probe = probe_tron_activation(&t);
    let probe_line = match (&probe.error, probe.pq_marker_seen) {
        (Some(e), _) => format!("unreachable ({e})"),
        (None, true) => format!("height {:?}, PQ markers PRESENT", probe.block_height),
        (None, false) => format!(
            "height {:?}, no PQ activation markers observed -> mainnet activation NOT VERIFIED",
            probe.block_height
        ),
    };

    let mut items: Vec<IntelligenceItem> = Vec::new();
    items.extend(TronTip899Collector.collect(&t));
    items.extend(BitcoinBipCollector::default().collect(&t));

    let mut fresh = 0;
    for item in &items {
        let is_new = store.admit(item);
        println!(
            "[{}] {} :: {} (new={})",
            item.severity().label(),
            item.subject,
            item.status.label(),
            is_new
        );
        if is_new && post {
            let body = render(item, &probe_line);
            println!("----- would post -----\n{body}\n");
            fresh += 1;
        }
    }

    if let Err(e) = store.save(store_path) {
        eprintln!("dedup store not saved: {e}");
    }
    println!();
    println!(
        "collected={} new={} suppressed={} rate={:.2}",
        items.len(),
        fresh,
        store.total_suppressed,
        store.suppression_rate()
    );
}
