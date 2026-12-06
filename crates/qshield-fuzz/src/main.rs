#![forbid(unsafe_code)]

use qshield_auth::WithdrawalIntent;
use qshield_fuzz::{intent_canonical_hex, intent_digest_hex, run_all_fuzz_targets};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

#[derive(serde::Serialize)]
struct DiffOutput {
    canonical_hex: String,
    digest_hex: String,
}

fn main() {
    let args: Vec<String> = env::args().collect();

    // Mode 1: Differential serialization oracle (`--diff-intent <path.json>`)
    if let Some(pos) = args.iter().position(|a| a == "--diff-intent") {
        let Some(path) = args.get(pos + 1) else {
            eprintln!("Usage: qshield-fuzz --diff-intent <intent.json>");
            process::exit(2);
        };
        let raw = fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("failed to read {path}: {e}");
            process::exit(2);
        });
        let intent: WithdrawalIntent = serde_json::from_str(&raw).unwrap_or_else(|e| {
            eprintln!("invalid intent JSON: {e}");
            process::exit(2);
        });
        let out = DiffOutput {
            canonical_hex: intent_canonical_hex(&intent),
            digest_hex: intent_digest_hex(&intent),
        };
        println!("{}", serde_json::to_string(&out).unwrap());
        return;
    }

    // Mode 2: Structure-aware offline fuzzer (`--seed <u64> --iters <usize> --out <path.json>`)
    let mut seed: u64 = 0x2026_1206;
    let mut iters: usize = 2000;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" => {
                if let Some(v) = args.get(i + 1) {
                    seed = v.parse().expect("valid u64 seed");
                    i += 1;
                }
            }
            "--iters" => {
                if let Some(v) = args.get(i + 1) {
                    iters = v.parse().expect("valid usize iters");
                    i += 1;
                }
            }
            "--out" => {
                if let Some(v) = args.get(i + 1) {
                    out_path = Some(PathBuf::from(v));
                    i += 1;
                }
            }
            other => {
                eprintln!("Unknown flag: {other}");
                process::exit(2);
            }
        }
        i += 1;
    }

    let report = run_all_fuzz_targets(seed, iters);
    let json = serde_json::to_string_pretty(&report).unwrap();
    if let Some(ref p) = out_path {
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, format!("{json}\n")).unwrap();
    }
    println!("{json}");

    if !report.all_passed {
        eprintln!(
            "FUZZ FAILURE: {} invariant violations detected",
            report.total_invariant_violations
        );
        process::exit(1);
    }
}
