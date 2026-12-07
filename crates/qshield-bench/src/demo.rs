#![forbid(unsafe_code)]

//! Synthetic benchmark runs used by tests and by `bench_watch --prepare-demo`.
//!
//! These are **synthetic**. They exist to exercise the pipeline end to end and
//! must never be presented as measurements of any real implementation. Every
//! document says so in its own metadata.

use std::fs;
use std::io;
use std::path::Path;

use serde_json::{Value, json};

fn row(
    division: &str,
    benchmark: &str,
    operation: &str,
    mean: f64,
    sd: f64,
    samples: u32,
) -> Value {
    json!({
        "division": division,
        "benchmark": benchmark,
        "operation": operation,
        "samples": samples,
        "language": "Rust",
        "min_us": (mean - 3.0 * sd).max(0.0),
        "median_us": mean,
        "p95_us": mean + 1.645 * sd,
        "mean_us": mean,
        "stddev_us": sd,
        "ci95_low_us": mean - 1.96 * sd / (samples as f64).sqrt(),
        "ci95_high_us": mean + 1.96 * sd / (samples as f64).sqrt(),
        "throughput_ops_s": 1_000_000.0 / mean,
    })
}

/// A complete synthetic global-results document.
pub fn synthetic_run(label: &str, seed: u32, samples: u32, drift: f64) -> Value {
    json!({
        "metadata": {
            "engine": "qshield-bench (SYNTHETIC - not a real measurement)",
            "label": label,
            "seed": seed,
            "os": "windows",
            "arch": "x86_64",
            "cpu_threads": 12,
            "profile": "release",
            "compiler": format!("synthetic seed {seed}"),
        },
        "benchmarks": [
            row("Q-SHIELD-PQC", "Rust ML-DSA-65", "sign", 1336.8 * drift, 120.0, samples),
            row("Q-SHIELD-PQC", "Rust ML-DSA-65", "verify", 169.3 * drift, 7.0, samples),
            row("Q-SHIELD-PQC", "Rust ML-KEM-768", "decap", 128.3 * drift, 9.0, samples),
            row("Q-SHIELD-PQC", "Rust ML-KEM-768", "encap", 97.8, 6.0, samples),
            row("Q-SHIELD-PQC", "X25519MLKEM768", "encap", 98.5, 11.0, samples),
        ],
    })
}

fn write(dir: &Path, name: &str, doc: &Value) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let text = serde_json::to_string_pretty(doc).map_err(io::Error::other)?;
    fs::write(dir.join(name), text)
}

/// Write an older baseline run and a newer regressed run into `dir`.
/// Running `bench_watch --input dir` afterwards ingests, compares and
/// renders both without any manual data entry.
pub fn prepare(dir: &Path) -> io::Result<()> {
    write(
        dir,
        "run-baseline-synthetic.json",
        &synthetic_run("baseline", 1, 40, 1.0),
    )?;
    write(
        dir,
        "run-regressed-synthetic.json",
        &synthetic_run("regressed", 2, 40, 1.5),
    )?;
    Ok(())
}
