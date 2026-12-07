//! Collect Bitcoin L1 evidence and print the supply intelligence report.
//!
//! cargo run -p qshield-chain --bin supply_report -- --post

use qshield_chain::btc_l1::{L1Provider, ProviderFamily, collect};
use qshield_chain::btc_supply::{MAX_SUPPLY_SATS, SATS_PER_BTC, iso_utc, percent, report};
use qshield_chain::http::{HttpRequest, HttpResponse, Transport};
use qshield_chain::schedule::{DailyWindow, Tick, plan};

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
    let providers = vec![
        L1Provider::new(
            "blockstream",
            "https://blockstream.info/api",
            ProviderFamily::EsploraBlockstream,
        ),
        L1Provider::new(
            "mempool.space",
            "https://mempool.space/api",
            ProviderFamily::EsploraMempool,
        ),
    ];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let observed_at = iso_utc(now);
    let ev = collect(&LiveHttp, "bitcoin-mainnet", &providers, &observed_at);

    println!("providers answered: {:?}", ev.responders());
    for o in &ev.observations {
        println!(
            "  {:<14} ok={} latency={}ms height={:?} hash={:?}",
            o.provider,
            o.ok,
            o.latency_ms,
            o.height,
            o.block_hash.as_deref().map(|h| &h[..16])
        );
    }
    let height = ev.height().unwrap_or(0);
    println!("quorum canonical height: {}", height);
    println!("agreed hash: {:?}", ev.agreed_hash());
    println!("hash disagreement: {}", ev.hash_disagreement());
    if let Some(m) = &ev.mempool {
        println!("mempool: {} tx, {} vbytes", m.tx_count, m.vsize);
    }

    let r = report(height, now, Some(600));
    println!();
    println!(
        "MAX   {}.{:08} BTC",
        MAX_SUPPLY_SATS / SATS_PER_BTC,
        MAX_SUPPLY_SATS % SATS_PER_BTC
    );
    println!(
        "issued {} BTC ({}%)",
        qshield_chain::btc_supply::format_btc(r.issued_sats),
        percent(r.issued_sats, MAX_SUPPLY_SATS)
    );
    println!(
        "remain {} BTC ({}%)",
        qshield_chain::btc_supply::format_btc(r.remaining_sats),
        percent(r.remaining_sats, MAX_SUPPLY_SATS)
    );
    println!(
        "subsidy {} BTC/block",
        qshield_chain::btc_supply::format_btc(r.current_subsidy_sats)
    );
    println!(
        "epoch {} next halving {} blocks={} at {} ({})",
        r.halving_epoch,
        r.next_halving_height,
        r.blocks_to_halving,
        r.projected_halving_at,
        r.basis.label()
    );

    let w = DailyWindow::default();
    let ticks = plan(now, &w, None, Vec::new());
    println!();
    println!("cadence now={} ticks={:?}", observed_at, ticks);
    assert!(matches!(ticks[0], Tick::DailyReport | Tick::Monitor));
}
