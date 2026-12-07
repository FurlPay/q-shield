//! Live PQC intelligence collection against real primary sources.
//!
//! Run: cargo run -p qshield-chain --example pqc_live

use qshield_chain::http::{HttpRequest, HttpResponse, Transport};
use qshield_chain::pqc::{Collector, DedupStore};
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

fn main() {
    let t = LiveHttp;
    let mut store = DedupStore::default();
    let mut total = 0;

    for item in TronTip899Collector.collect(&t) {
        total += 1;
        println!("[{}] {}", item.status.label(), item.subject);
        println!(
            "    ev={} fp={} severity={}",
            item.event_id,
            item.fingerprint,
            item.severity().label()
        );
        println!("    new={}", store.admit(&item));
    }
    for item in BitcoinBipCollector::default().collect(&t) {
        total += 1;
        println!("[{}] {}", item.status.label(), item.subject);
        println!(
            "    ev={} fp={} severity={}",
            item.event_id,
            item.fingerprint,
            item.severity().label()
        );
        println!("    new={}", store.admit(&item));
    }

    let probe = probe_tron_activation(&t);
    println!();
    println!(
        "TRON mainnet probe: height={:?} pq_markers={} error={:?}",
        probe.block_height, probe.pq_marker_seen, probe.error
    );

    println!();
    println!(
        "collected={total} suppressed={} rate={:.2}",
        store.total_suppressed,
        store.suppression_rate()
    );
}
