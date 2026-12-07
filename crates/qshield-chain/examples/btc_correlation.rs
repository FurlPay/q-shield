//! Demonstrate cross-domain correlation for one Bitcoin root cause.
//!
//! Run with `cargo run -p qshield-chain --example btc_correlation`.
//!
//! Scenario: Bitcoin L1 stops advancing. Provider staleness, a Taproot adoption
//! metric that flat-lines, and Coinbase API latency are all consequences of that
//! one cause. Six channel messages still go out - each domain owns its channel -
//! but only ONE is a page. The rest are marked correlated updates, so an operator
//! reading #btc-coinbase-alerts knows the latency is not their emergency.

use qshield_chain::btc_intel::{BtcDomain, Finding, Level, page_count, route};

fn finding(domain: BtcDomain, level: Level, root: &str, title: &str, detail: &str) -> Finding {
    Finding {
        domain,
        level,
        root_cause: Some(root.to_string()),
        title: title.to_string(),
        detail: detail.to_string(),
        evidence: Vec::new(),
    }
}

fn main() {
    let root = "INC-bitcoin-mainnet-chain_stalled";
    let findings = vec![
        finding(
            BtcDomain::Mainnet,
            Level::Critical,
            root,
            "head stalled for 52m",
            "Bitcoin mainnet has not advanced past height 979,150 for 52 minutes. Two independent providers corroborate the same height, so this is not a single stale endpoint.",
        ),
        finding(
            BtcDomain::Provider,
            Level::Medium,
            root,
            "providers reporting a frozen head",
            "Both configured providers return height 979,150; neither is faulted, they agree, and the chain is simply not moving.",
        ),
        finding(
            BtcDomain::Taproot,
            Level::Info,
            root,
            "P2TR output share unavailable",
            "No new blocks means no new script activity to measure. Nothing is wrong with Taproot.",
        ),
        finding(
            BtcDomain::Liquid,
            Level::High,
            root,
            "LBTC peg-outs delayed",
            "Liquid federation is waiting on Bitcoin mainnet confirmations, so peg-outs exceed their service level.",
        ),
        finding(
            BtcDomain::Coinbase,
            Level::Low,
            root,
            "deposit confirmations slow",
            "Coinbase credits Bitcoin deposits after a confirmation depth that mainnet is not currently reaching.",
        ),
    ];

    println!(
        "findings: {} across {} domains",
        findings.len(),
        BtcDomain::all().len()
    );
    println!(
        "pages (deduplicated by root cause): {}",
        page_count(&findings)
    );
    println!();
    for r in route(&findings) {
        println!("#{:<20} {:<9} {}", r.channel, r.level.label(), r.title);
        if !r.suppressed.is_empty() {
            println!("    correlated: {}", r.suppressed[0].1);
        }
    }

    // The invariant this example exists to prove.
    let pages = page_count(&findings);
    assert_eq!(pages, 1, "one root cause must cost exactly one page");
    assert_eq!(
        route(&findings).len(),
        findings.len(),
        "every domain keeps its own message"
    );
    println!();
    println!(
        "OK: {} findings produced {} page and {} channel updates.",
        findings.len(),
        pages,
        findings.len()
    );
}
