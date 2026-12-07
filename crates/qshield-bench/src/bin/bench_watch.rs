#![forbid(unsafe_code)]

//! `bench_watch` - automatic benchmark ingestion, comparison and reporting.
//!
//! Usage:
//!   bench_watch --once             single scan; exit 1 if a critical alert is raised
//!   bench_watch --interval 30      poll forever, one scan every 30 seconds
//!   bench_watch --prepare-demo     write two synthetic runs into the input dir
//!
//! Exit codes: 0 clean, 1 critical alert raised, 2 usage/IO error.

use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use qshield_bench::watch::{Alert, Engine};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut input = PathBuf::from("results/benchmark_runs/2026-12-07-qshield-bench");
    let mut output = PathBuf::from("results/benchmark_intelligence");
    let mut once = false;
    let mut interval: Option<u64> = None;
    let mut prepare_demo = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--once" => once = true,
            "--input" => {
                i += 1;
                input = PathBuf::from(args.get(i).cloned().unwrap_or_default());
            }
            "--output" => {
                i += 1;
                output = PathBuf::from(args.get(i).cloned().unwrap_or_default());
            }
            "--interval" => {
                i += 1;
                interval = args.get(i).and_then(|v| v.parse().ok());
            }
            "--prepare-demo" => prepare_demo = true,
            "-h" | "--help" => {
                eprintln!(
                    "usage: bench_watch [--once] [--interval SECS] [--input DIR] [--output DIR]"
                );
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if prepare_demo {
        if let Err(e) = qshield_bench::demo::prepare(&input) {
            eprintln!("could not prepare demo data: {e}");
            std::process::exit(2);
        }
    }

    if !input.exists() {
        eprintln!("watched directory does not exist: {}", input.display());
        std::process::exit(2);
    }

    let mut engine = Engine::new(input, output);
    if once || interval.is_none() {
        std::process::exit(run_once(&mut engine));
    }
    let period = interval.unwrap_or(30).max(1);
    loop {
        run_once(&mut engine);
        thread::sleep(Duration::from_secs(period));
    }
}

fn run_once(engine: &mut Engine) -> i32 {
    let outcome = match engine.scan_once() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("scan failed: {e}");
            return 2;
        }
    };

    if outcome.changed {
        println!(
            "ingested {} new run(s), {} duplicate(s), {} rejected; outputs: {}",
            outcome.new_runs.len(),
            outcome.duplicates.len(),
            outcome.rejected.len(),
            outcome.outputs_written.len()
        );
    } else {
        println!("no new benchmark data (scan complete)");
    }
    match (&outcome.latest, &outcome.previous) {
        (Some(latest), Some(previous)) => println!("latest: {latest}  |  previous: {previous}"),
        (Some(latest), None) => println!("latest: {latest}  |  previous: UNKNOWN"),
        _ => println!("latest: UNKNOWN  |  previous: UNKNOWN"),
    }

    print_alerts(&outcome.alerts);
    if outcome.alerts.iter().any(|a| a.severity == "critical") {
        1
    } else {
        0
    }
}

fn print_alerts(alerts: &[Alert]) {
    let shown: Vec<&Alert> = alerts.iter().filter(|a| a.severity != "info").collect();
    if shown.is_empty() {
        println!("alerts: none");
    }
    for a in shown {
        println!(
            "[{}] {} :: {} - {}",
            a.severity, a.kind, a.subject, a.detail
        );
    }
    let info = alerts.iter().filter(|a| a.severity == "info").count();
    if info > 0 {
        println!("{info} preliminary (non-finding) note(s)");
    }
}
