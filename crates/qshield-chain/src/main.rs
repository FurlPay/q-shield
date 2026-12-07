//! `qshield-chain` read-only monitoring CLI.
//!
//! Subcommands:
//!
//! * `status`  - probe every P0 network and print the JSON registry report.
//! * `probe`   - probe a single network by name.
//! * `profile` - print the declared cipher dependencies and network profile.
//! * `observe` - emit normalized `ChainEvent`s for the current chain heads.
//!
//! Exit codes: `0` success, `2` partial outage (at least one P0 network unreachable),
//! `3` configuration error. There is no command that can write to a chain.

use qshield_chain::adapters::ChainAdapter;
use qshield_chain::http::HttpTransport;
use qshield_chain::registry::{default_registry, probe_all};
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage: qshield-chain <status|probe <network>|profile <network>|observe>");
    ExitCode::from(3)
}

fn now_utc() -> String {
    // Deterministic ISO-8601 UTC timestamp without pulling a time crate.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days as i64);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant's days-from-civil inverse; exact for all dates Q-SHIELD will ever use.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn find(network: &str) -> Option<Box<dyn ChainAdapter>> {
    default_registry()
        .into_iter()
        .find(|a| a.network() == network)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let transport = HttpTransport::new();
    let observed_at = now_utc();
    match args.first().map(|s| s.as_str()) {
        Some("status") => {
            let report = probe_all(&transport, &observed_at);
            match serde_json::to_string_pretty(&report) {
                Ok(json) => {
                    println!("{json}");
                    if report.p0_all_reachable() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(2)
                    }
                }
                Err(e) => {
                    eprintln!("serialisation failure: {e}");
                    ExitCode::from(3)
                }
            }
        }
        Some("probe") => {
            let Some(network) = args.get(1) else {
                return usage();
            };
            let Some(adapter) = find(network) else {
                eprintln!("unknown network: {network}");
                return ExitCode::from(3);
            };
            let report = adapter.health(&transport, &observed_at);
            match serde_json::to_string_pretty(&report) {
                Ok(json) => {
                    println!("{json}");
                    if report.is_reachable() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(2)
                    }
                }
                Err(e) => {
                    eprintln!("serialisation failure: {e}");
                    ExitCode::from(3)
                }
            }
        }
        Some("profile") => {
            let Some(network) = args.get(1) else {
                return usage();
            };
            let Some(adapter) = find(network) else {
                eprintln!("unknown network: {network}");
                return ExitCode::from(3);
            };
            println!("network: {}", adapter.network());
            println!("chain_id: {}", adapter.chain_id());
            println!();
            println!("cipher dependencies:");
            for dep in adapter.cipher_dependencies() {
                println!(
                    "  - {} [{}] for {} ({})",
                    dep.primitive, dep.quantum_status, dep.purpose, dep.evidence
                );
            }
            if let Ok(rows) = adapter.profile(&transport) {
                println!();
                println!("network profile:");
                for (k, v) in rows {
                    println!("  {k}: {v}");
                }
            }
            ExitCode::SUCCESS
        }
        Some("observe") => {
            let mut all = Vec::new();
            for adapter in default_registry() {
                match adapter.observe_head(&transport, &observed_at) {
                    Ok(events) => all.extend(events),
                    Err(e) => eprintln!("{}: {e}", adapter.network()),
                }
            }
            match serde_json::to_string_pretty(&all) {
                Ok(json) => {
                    println!("{json}");
                    if all.is_empty() {
                        ExitCode::from(2)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!("serialisation failure: {e}");
                    ExitCode::from(3)
                }
            }
        }
        _ => usage(),
    }
}
