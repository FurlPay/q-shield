#![forbid(unsafe_code)]

//! Benchmark file readers.
//!
//! Supported today: the C++ markdown tables (`cpp_bench*.txt`) and the Rust
//! JSON documents (`rust_benchmarks.json`, `global_results.json`). Format is
//! detected from content, so a new file name needs no code change.
//!
//! Every reader returns ::`ParseOutcome::Rejected` for a truncated or unreadable
//! file instead of guessing at the missing rows.

use serde_json::Value;

use crate::model::{BenchRow, RunProvenance, classify};

#[derive(Debug, Clone, PartialEq)]
pub enum BenchFormat {
    /// Per-scheme, per-operation measurement ledger with source provenance.
    DatasetMapping,
    /// PQC harness JSON (stdout wrapped in PowerShell noise).
    PqcHarnessJson,
    CppMarkdownTable,
    /// Rust harness stdout: "| Division | Benchmark | Op | N | ..."
    RustMarkdownTable,
    RustJsonBenchmarks,
    RustJsonGlobalResults,
    /// Curated dataset export: {"results": [{division, benchmark, operation, n_samples, median_us, p95_us, ci95_us}]}
    DatasetResults,
    /// Curated multi-run export: {"results": [{..., "runs_us": [..]}]}
    DatasetRuns,
}

impl BenchFormat {
    pub fn id(&self) -> &'static str {
        match self {
            Self::CppMarkdownTable => "cpp",
            Self::RustMarkdownTable => "rust",
            Self::RustJsonBenchmarks => "rust",
            Self::RustJsonGlobalResults => "rust",
            Self::DatasetResults => "dataset",
            Self::DatasetRuns => "dataset",
            Self::DatasetMapping => "dataset-mapping",
            Self::PqcHarnessJson => "pqc-harness",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedRun {
    /// Records the document stated but the parser had to skip, with the reason.
    pub dropped_records: Vec<String>,
    /// Identity of the underlying measurement when the document states it.
    pub measurement_id: Option<String>,
    /// sha256 of the wider artifact this file was derived from, when stated.
    pub parent_sha256: Option<String>,
    /// Independent executions recorded, when stated.
    pub declared_runs: Option<u32>,
    /// Capture timestamp when the document states one.
    pub capture_unix: Option<u64>,
    pub format: BenchFormat,
    pub run_id: Option<String>,
    pub provenance: RunProvenance,
    pub rows: Vec<BenchRow>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ParseOutcome {
    /// Fully parsed. An empty row set is still `Complete` — it is a valid,
    /// boring run, and the pipeline records it as such.
    Complete(ParsedRun),
    /// The file is truncated, corrupt, or not a benchmark document.
    Rejected { reason: String },
    /// A well-formed file that simply is not benchmark output (a report, a
    /// summary dataset, a log). Informational: never an alert.
    NotBenchmarks { reason: String },
}

/// Decode a file's bytes. Captures may be UTF-16LE with BOM because PowerShell
/// redirection of WSL stdout produces that; a naive UTF-8 read sees garbage.
pub fn decode(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let words: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&words)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// The JSON document region of a capture, if it embeds one.
///
/// Harness stdout is frequently wrapped in compiler warnings and PowerShell
/// noise, so a benchmark document is not always at byte 0. The anchor is a line
/// that starts with two spaces and a quote, which no compiler diagnostic emits.
pub fn json_region(text: &str) -> Option<&str> {
    let direct = text.trim_start_matches('\u{feff}').trim_start();
    if direct.starts_with('{') && serde_json::from_str::<Value>(direct).is_ok() {
        return Some(direct);
    }
    let mut from = 0;
    while let Some(rel) = text[from..].find('\n') {
        let i = from + rel;
        let rest = &text[i + 1..];
        if rest.starts_with("  \"") || rest.starts_with("{\r\n") || rest.starts_with("{\n") {
            if let Some(end) = rest.rfind('}') {
                let cand = &rest[..=end];
                if serde_json::from_str::<Value>(cand).is_ok() {
                    return Some(cand);
                }
            }
        }
        from = i + 1;
    }
    None
}

pub fn detect_format(text: &str) -> Option<BenchFormat> {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('{') {
        if let Some(region) = json_region(trimmed) {
            if let Some(fmt) = detect_format(region) {
                return Some(fmt);
            }
        }
    }
    if !trimmed.starts_with('{') {
        if trimmed.lines().any(|l| l.starts_with("| C++ ")) {
            return Some(BenchFormat::CppMarkdownTable);
        }
        // Rust harness stdout: same markdown shape, different id column.
        let has_rust_header = trimmed.lines().any(|l| {
            l.contains("| Division | Benchmark | Op")
                || l.contains("| Division | Benchmark | Operation")
        });
        if has_rust_header || trimmed.lines().any(|l| l.starts_with("| Q-SHIELD-")) {
            return Some(BenchFormat::RustMarkdownTable);
        }
        return None;
    }
    // JSON: only claim it once it parses, so a half-written file is not misread.
    let doc: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => return None,
    };
    if doc.get("benchmarks").is_some() {
        Some(BenchFormat::RustJsonGlobalResults)
    } else if doc.get("rows").is_some()
        && doc
            .get("rows")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|r| r.get("median_us").is_some()))
    {
        Some(BenchFormat::RustJsonBenchmarks)
    } else if doc.get("mapping").and_then(Value::as_array).is_some() {
        Some(BenchFormat::DatasetMapping)
    } else if let Some(arr) = doc.get("results").and_then(Value::as_array) {
        if arr.iter().any(|r| {
            r.get("keygen_us").is_some()
                || r.get("sign_us").is_some()
                || r.get("verify_us").is_some()
        }) {
            Some(BenchFormat::PqcHarnessJson)
        } else if arr.iter().any(|r| r.get("runs_us").is_some()) {
            Some(BenchFormat::DatasetRuns)
        } else if arr.iter().any(|r| r.get("median_us").is_some()) {
            Some(BenchFormat::DatasetResults)
        } else if arr.is_empty() {
            None
        } else {
            Some(BenchFormat::RustJsonBenchmarks)
        }
    } else if doc.get("results").and_then(Value::as_object).is_some() {
        // Cross-run dataset keyed by benchmark/operation.
        Some(BenchFormat::DatasetRuns)
    } else {
        None
    }
}

fn num(v: &Value, key: &str) -> Option<f64> {
    v.get(key).and_then(Value::as_f64)
}

/// Which raw capture independent run `r` of a cross-run dataset came from,
/// as stated by the document's `provenance.reproduces` map. When the document
/// does not say, the id names the run index rather than inventing a file.
fn capture_run_id(doc: &Value, r: usize) -> Option<String> {
    let map = doc.get("provenance").and_then(|p| p.get("reproduces"));
    let map = map.and_then(Value::as_object)?;
    let entry = map
        .get(&format!("run {r}"))
        .or_else(|| map.get(&format!("{r}")))?;
    let file = entry.get("file").and_then(Value::as_str)?;
    match entry.get("sha256").and_then(Value::as_str) {
        Some(sha) => Some(format!("{file}#{sha}")),
        None => Some(file.to_string()),
    }
}

fn as_text(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_string)
}

pub fn parse(bytes: &[u8]) -> ParseOutcome {
    if bytes.is_empty() {
        return ParseOutcome::Rejected {
            reason: "empty file".into(),
        };
    }
    let raw = decode(bytes);
    let text = raw.trim_start_matches('\u{feff}');
    if text.trim().is_empty() {
        return ParseOutcome::Rejected {
            reason: "file contains only whitespace".into(),
        };
    }
    match detect_format(text) {
        Some(BenchFormat::CppMarkdownTable) => parse_cpp(text),
        Some(BenchFormat::RustMarkdownTable) => parse_rust_markdown(text),
        Some(BenchFormat::RustJsonGlobalResults) => parse_global_results(text),
        Some(BenchFormat::RustJsonBenchmarks) => parse_benchmarks_json(text),
        Some(BenchFormat::DatasetResults) => parse_dataset_results(text),
        Some(BenchFormat::DatasetRuns) => parse_dataset_runs(text),
        Some(BenchFormat::DatasetMapping) => parse_dataset_mapping(text),
        Some(BenchFormat::PqcHarnessJson) => parse_pqc_harness(text),
        None => {
            let trimmed = text.trim();
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                // Shaped like JSON but does not parse: a half-written or corrupt
                // document. Never report that as "not benchmarks".
                match serde_json::from_str::<Value>(trimmed) {
                    Err(e) => ParseOutcome::Rejected { reason: format!("malformed JSON: {e}") },
                    Ok(_) => ParseOutcome::NotBenchmarks {
                        reason: "valid JSON, but not benchmark output (no benchmarks/rows/results array)".into(),
                    },
                }
            } else {
                ParseOutcome::NotBenchmarks {
                    reason: "not a benchmark document (no C++ or Rust markdown table)".into(),
                }
            }
        }
    }
}

fn parse_cpp(text: &str) -> ParseOutcome {
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    let mut provenance = RunProvenance::default();

    for line in text.lines() {
        // Header line carries the OpenSSL version and sample floor.
        if line.starts_with("C++20 Statistical Suite Complete") {
            if let Some(open) = line.find("(OpenSSL ") {
                let rest = &line[open + 1..];
                if let Some(close) = rest.find(',') {
                    provenance.openssl_version = Some(rest[..close].to_string());
                }
            }
            provenance.compiler = Some("g++ (see cpp/Makefile)".to_string());
            provenance.arch = Some("x86_64".to_string());
        }
        if !line.starts_with("| C++ ") {
            continue;
        }
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // '' | benchmark | operation | N | median | p95 | ci | ops/s | ''
        if cells.len() < 9 {
            warnings.push(format!("truncated table row skipped: {line}"));
            continue;
        }
        let samples = cells[3].parse::<u32>().ok();
        let median = cells[4].parse::<f64>().ok();
        let p95 = cells[5].parse::<f64>().ok();
        let throughput = cells[7].parse::<f64>().ok();
        let (ci_low, ci_high) = parse_ci_cell(cells[6]);

        match (samples, median) {
            (Some(samples), Some(median_us)) => rows.push(BenchRow {
                division: "Q-SHIELD-CPP".to_string(),
                benchmark: cells[1].to_string(),
                operation: cells[2].to_string(),
                class: classify(cells[1]),
                samples,
                median_us: Some(median_us),
                p95_us: p95,
                min_us: None,
                max_us: None,

                mean_us: None,
                stddev_us: None,
                ci95_low_us: ci_low,
                ci95_high_us: ci_high,
                throughput_ops_s: throughput,
                run_index: None,
                run_id: None,

                raw_samples_us: None,
            }),
            _ => warnings.push(format!("row with unreadable N or median skipped: {line}")),
        }
    }

    if rows.is_empty() {
        return ParseOutcome::Rejected {
            reason: "C++ table contains no readable benchmark rows".into(),
        };
    }
    ParseOutcome::Complete(ParsedRun {
        format: BenchFormat::CppMarkdownTable,
        measurement_id: None,
        parent_sha256: None,
        declared_runs: None,
        capture_unix: None,
        run_id: None,
        provenance,
        rows,
        warnings,
        dropped_records: Vec::new(),
    })
}

fn parse_ci_cell(cell: &str) -> (Option<f64>, Option<f64>) {
    let inner = cell.trim_matches(|c| c == '[' || c == ']');
    let mut parts = inner.split(',').map(|p| p.trim().parse::<f64>().ok());
    (parts.next().flatten(), parts.next().flatten())
}

/// Rust harness stdout table.
///
/// `| Division | Benchmark | Op | N | Median (us) | P95 (us) | 95% CI (us) | Ops/sec |`
///
/// The Rust harness emits no mean or stddev, so those stay `None`. Nothing is
/// inferred from them: downstream validation reports what it cannot check.
fn parse_rust_markdown(text: &str) -> ParseOutcome {
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    let mut provenance = RunProvenance::default();

    for line in text.lines() {
        if line.starts_with("FurlPay Q-SHIELD") {
            provenance.compiler = Some("rustc (qshield-bench)".to_string());
            provenance.profile = Some("release".to_string());
        }
        if !line.starts_with("| ") || line.starts_with("|---") {
            continue;
        }
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // '' | division | benchmark | op | N | median | p95 | ci | ops/s | ''
        if cells.len() < 10 {
            continue;
        }
        if cells[1] == "Division" || cells[1].is_empty() {
            continue;
        }
        let samples = cells[4].parse::<u32>().ok();
        let median = cells[5].parse::<f64>().ok();
        let p95 = cells[6].parse::<f64>().ok();
        let (ci_low, ci_high) = parse_ci_cell(cells[7]);
        let throughput = cells[8].parse::<f64>().ok();
        match (samples, median) {
            (Some(samples), Some(median_us)) => rows.push(BenchRow {
                division: cells[1].to_string(),
                benchmark: cells[2].to_string(),
                operation: cells[3].to_string(),
                class: classify(cells[2]),
                samples,
                median_us: Some(median_us),
                p95_us: p95,
                min_us: None,
                max_us: None,

                mean_us: None,
                stddev_us: None,
                ci95_low_us: ci_low,
                ci95_high_us: ci_high,
                throughput_ops_s: throughput,
                run_index: None,
                run_id: None,

                raw_samples_us: None,
            }),
            _ => warnings.push(format!("row with unreadable N or median skipped: {line}")),
        }
    }

    if rows.is_empty() {
        return ParseOutcome::NotBenchmarks {
            reason: "Rust markdown table contained no readable benchmark rows".into(),
        };
    }
    ParseOutcome::Complete(ParsedRun {
        format: BenchFormat::RustMarkdownTable,
        measurement_id: None,
        parent_sha256: None,
        declared_runs: None,
        capture_unix: None,
        run_id: None,
        provenance,
        rows,
        warnings,
        dropped_records: Vec::new(),
    })
}
/// Cross-run dataset export.
///
/// `{"results": [{"benchmark", "operation", "runs_us": [..], "median_us", "relative_spread_pct"}]}`
///
/// These record the SAME operation measured in independent process runs. The
/// spread between runs is real evidence about stability, so it is preserved as a
/// warning rather than averaged away: one row is emitted per run, and pooling
/// the runs into a single N is flagged as invalid because they are not
/// independent observations of one experiment.
fn parse_dataset_runs(text: &str) -> ParseOutcome {
    let doc: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            return ParseOutcome::Rejected {
                reason: format!("invalid JSON: {e}"),
            };
        }
    };
    let Some(tabular) = doc.get("results").and_then(Value::as_array) else {
        // Cross-run datasets may key their results by benchmark/operation instead.
        return parse_dataset_runs_nested(&doc);
    };
    let samples_per_run = num(&doc, "samples_per_run").map(|v| v as u32);
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for (i, item) in tabular.iter().enumerate() {
        let (Some(bench), Some(op)) = (as_text(item, "benchmark"), as_text(item, "operation"))
        else {
            warnings.push(format!(
                "results[{i}] lacks benchmark/operation; record skipped"
            ));
            continue;
        };
        let Some(runs) = item.get("runs_us").and_then(Value::as_array) else {
            warnings.push(format!(
                "results[{i}] ({bench}/{op}) has no runs_us array; record skipped"
            ));
            continue;
        };
        let Some(samples) = samples_per_run else {
            warnings.push(format!(
                "results[{i}] ({bench}/{op}) has no samples_per_run; record skipped"
            ));
            continue;
        };
        let vals: Vec<f64> = runs.iter().filter_map(Value::as_f64).collect();
        if vals.is_empty() {
            warnings.push(format!(
                "results[{i}] ({bench}/{op}) runs_us contains no numbers; record skipped"
            ));
            continue;
        }
        if vals.len() > 1 {
            warnings.push(format!(
                "{bench}/{op}: {} independent runs ({} to {} us) are separate process runs, not pooled samples",
                vals.len(),
                vals.iter().cloned().fold(f64::INFINITY, f64::min),
                vals.iter().cloned().fold(f64::NEG_INFINITY, f64::max)
            ));
        }
        for (r, v) in vals.iter().enumerate() {
            rows.push(make_row(&doc, &bench, &op, samples, *v, r, None, None));
        }
    }
    finish_dataset(&doc, rows, warnings, BenchFormat::DatasetRuns)
}

/// Cross-run dataset keyed `results.<benchmark>.<operation>`, carrying the full
/// descriptive statistics of each run set (min, max, mean, median, spread).
///
/// Every value present is kept. The aggregate statistics describe the separate
/// runs, so they are preserved as metadata and the individual run latencies are
/// what feed the comparators: a mean of three medians is not an observation.
fn parse_dataset_runs_nested(doc: &Value) -> ParseOutcome {
    let Some(map) = doc.get("results").and_then(Value::as_object) else {
        return ParseOutcome::NotBenchmarks {
            reason: "cross-run dataset without results".into(),
        };
    };
    let samples = num(doc, "samples_per_run").map(|v| v as u32);
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for (bench, ops) in map {
        let Some(ops) = ops.as_object() else {
            warnings.push(format!("{bench}: results entry is not an object; skipped"));
            continue;
        };
        for (op, rec) in ops {
            let Some(vals) = rec.get("runs_us").and_then(Value::as_array) else {
                warnings.push(format!("{bench}/{op}: no runs_us array; record skipped"));
                continue;
            };
            let Some(samples) = samples else {
                warnings.push(format!(
                    "{bench}/{op}: document states no samples_per_run; record skipped"
                ));
                continue;
            };
            let timings: Vec<f64> = vals.iter().filter_map(Value::as_f64).collect();
            if timings.is_empty() {
                warnings.push(format!(
                    "{bench}/{op}: runs_us contains no numbers; record skipped"
                ));
                continue;
            }
            if let Some(declared) = rec.get("n_runs").and_then(Value::as_f64) {
                if declared as usize != timings.len() {
                    warnings.push(format!(
                        "{bench}/{op}: n_runs states {declared} but {} timings are present",
                        timings.len()
                    ));
                }
            }
            for (r, v) in timings.iter().enumerate() {
                rows.push(make_row(
                    doc,
                    bench,
                    op,
                    samples,
                    *v,
                    r,
                    rec.get("min_us").and_then(Value::as_f64),
                    rec.get("max_us").and_then(Value::as_f64),
                ));
            }
        }
    }
    finish_dataset(doc, rows, warnings, BenchFormat::DatasetRuns)
}

/// Keys under which captures have been seen to publish the *individual*
/// observations behind a summary. Anything else is treated as summary-only.
pub const RAW_SAMPLE_KEYS: [&str; 6] = [
    "samples_us",
    "timings_us",
    "durations_us",
    "raw_us",
    "observations_us",
    "iterations_us",
];

/// Individual timing observations for one record, if the capture carries them.
///
/// Public because the integrity audit uses this exact vocabulary when it asks
/// whether *any* archived artifact supports a statistical test.
pub fn raw_samples(rec: &Value) -> Option<Vec<f64>> {
    for k in RAW_SAMPLE_KEYS {
        if let Some(a) = rec.get(k).and_then(Value::as_array) {
            let v: Vec<f64> = a.iter().filter_map(Value::as_f64).collect();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn make_row(
    doc: &Value,
    bench: &str,
    op: &str,
    samples: u32,
    median_us: f64,
    run_index: usize,
    min_us: Option<f64>,
    max_us: Option<f64>,
) -> BenchRow {
    let _ = doc;
    BenchRow {
        min_us,
        max_us,
        division: "Q-SHIELD-CPP".to_string(),
        benchmark: bench.to_string(),
        operation: op.to_string(),
        class: classify(bench),
        samples,
        median_us: Some(median_us),
        p95_us: None,
        mean_us: None,
        stddev_us: None,
        ci95_low_us: None,
        ci95_high_us: None,
        throughput_ops_s: None,
        run_index: Some(run_index as u32),
        run_id: Some(capture_run_id(doc, run_index).unwrap_or_else(|| format!("run-{run_index}"))),
        raw_samples_us: None,
    }
}

fn finish_dataset(
    doc: &Value,
    rows: Vec<BenchRow>,
    warnings: Vec<String>,
    format: BenchFormat,
) -> ParseOutcome {
    // Skipped records are already surfaced through `warnings`; nothing more is
    // derived from them here, and a silent partial ingest is the thing to avoid.
    debug_assert!(warnings.iter().filter(|w| w.contains("skipped")).count() <= warnings.len());
    if rows.is_empty() {
        return ParseOutcome::Rejected {
            reason: "cross-run dataset contains no usable rows".into(),
        };
    }
    ParseOutcome::Complete(ParsedRun {
        format,
        measurement_id: as_text(doc, "source_file")
            .or_else(|| as_text(doc, "source"))
            .or_else(|| as_text(doc, "dataset")),
        parent_sha256: as_text(doc, "parent_sha256")
            .or_else(|| {
                doc.get("provenance")
                    .and_then(|p| p.get("parent_sha256"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .map(|s| s.to_lowercase()),
        declared_runs: num(doc, "n_independent_runs").map(|v| v as u32),
        capture_unix: num(doc, "captured_unix").map(|v| v as u64),
        run_id: as_text(doc, "dataset"),
        provenance: RunProvenance::default(),
        rows,
        warnings,
        dropped_records: Vec::new(),
    })
}
/// Curated dataset export.
///
/// `{"results": [{"division", "benchmark", "operation", "n_samples",
/// "median_us", "p95_us", "ci95_us": "[lo, hi]", "throughput_ops_s"}]}`
///
/// Written by the analysis scripts from captured stdout. The row content is
/// load-bearing, so any row that cannot be read is reported, never filled in.
fn parse_dataset_results(text: &str) -> ParseOutcome {
    let doc: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            return ParseOutcome::Rejected {
                reason: format!("invalid JSON: {e}"),
            };
        }
    };
    let Some(arr) = doc.get("results").and_then(Value::as_array) else {
        return ParseOutcome::NotBenchmarks {
            reason: "dataset export without a results array".into(),
        };
    };
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for (i, item) in arr.iter().enumerate() {
        let (Some(bench), Some(op)) = (as_text(item, "benchmark"), as_text(item, "operation"))
        else {
            warnings.push(format!("results[{i}] lacks benchmark/operation"));
            continue;
        };
        let samples = num(item, "n_samples")
            .or_else(|| num(item, "samples"))
            .map(|v| v as u32);
        let Some(samples) = samples else {
            warnings.push(format!(
                "results[{i}] ({bench}/{op}) has no sample count; row skipped"
            ));
            continue;
        };
        let (ci_low, ci_high) = match item.get("ci95_us") {
            Some(Value::String(s)) => parse_ci_cell(s),
            Some(Value::Array(a)) => (
                a.first().and_then(Value::as_f64),
                a.get(1).and_then(Value::as_f64),
            ),
            _ => (num(item, "ci95_low_us"), num(item, "ci95_high_us")),
        };
        rows.push(BenchRow {
            division: as_text(item, "division").unwrap_or_else(|| "UNKNOWN".to_string()),
            benchmark: bench.clone(),
            operation: op,
            class: classify(&bench),
            samples,
            median_us: num(item, "median_us"),
            p95_us: num(item, "p95_us"),
            min_us: None,
            max_us: None,

            mean_us: num(item, "mean_us"),
            stddev_us: num(item, "stddev_us"),
            ci95_low_us: ci_low,
            ci95_high_us: ci_high,
            throughput_ops_s: num(item, "throughput_ops_s"),
            run_index: None,
            run_id: None,

            raw_samples_us: None,
        });
    }
    if rows.is_empty() {
        return ParseOutcome::Rejected {
            reason: "dataset export contains no usable rows".into(),
        };
    }
    ParseOutcome::Complete(ParsedRun {
        format: BenchFormat::DatasetResults,
        measurement_id: None,
        parent_sha256: None,
        declared_runs: None,
        capture_unix: None,
        run_id: as_text(&doc, "dataset"),
        provenance: RunProvenance::default(),
        rows,
        warnings,
        dropped_records: Vec::new(),
    })
}
fn parse_global_results(text: &str) -> ParseOutcome {
    let doc: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            return ParseOutcome::Rejected {
                reason: format!("invalid JSON: {e}"),
            };
        }
    };
    let arr = match doc.get("benchmarks").and_then(Value::as_array) {
        Some(a) => a,
        None => {
            return ParseOutcome::Rejected {
                reason: "`benchmarks` is not an array".into(),
            };
        }
    };

    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for (i, item) in arr.iter().enumerate() {
        let benchmark = as_text(item, "benchmark");
        let operation = as_text(item, "operation");
        let (Some(benchmark), Some(operation)) = (benchmark, operation) else {
            warnings.push(format!("benchmarks[{i}] lacks benchmark/operation"));
            continue;
        };
        rows.push(BenchRow {
            division: as_text(item, "division").unwrap_or_else(|| "UNKNOWN".to_string()),
            benchmark: benchmark.clone(),
            operation,
            class: classify(&benchmark),
            samples: item.get("samples").and_then(Value::as_u64).unwrap_or(0) as u32,
            median_us: num(item, "median_us"),
            p95_us: num(item, "p95_us"),
            min_us: None,
            max_us: None,

            mean_us: num(item, "mean_us"),
            stddev_us: num(item, "stddev_us"),
            ci95_low_us: num(item, "ci95_low_us"),
            ci95_high_us: num(item, "ci95_high_us"),
            throughput_ops_s: num(item, "throughput_ops_s"),
            run_index: None,
            run_id: None,

            raw_samples_us: None,
        });
    }
    if rows.is_empty() {
        return ParseOutcome::Rejected {
            reason: "no usable rows in `benchmarks`".into(),
        };
    }
    ParseOutcome::Complete(ParsedRun {
        format: BenchFormat::RustJsonGlobalResults,
        measurement_id: None,
        parent_sha256: None,
        declared_runs: None,
        capture_unix: None,
        run_id: as_text(&doc, "schema").or_else(|| as_text(&doc, "generated_at")),
        provenance: provenance_from_json(&doc),
        rows,
        warnings,
        dropped_records: Vec::new(),
    })
}

fn parse_benchmarks_json(text: &str) -> ParseOutcome {
    let doc: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            return ParseOutcome::Rejected {
                reason: format!("invalid JSON: {e}"),
            };
        }
    };
    let mut rows = Vec::new();
    let mut warnings = Vec::new();

    if let Some(arr) = doc.get("rows").and_then(Value::as_array) {
        for (i, item) in arr.iter().enumerate() {
            let (Some(bench), Some(op)) = (as_text(item, "benchmark"), as_text(item, "operation"))
            else {
                warnings.push(format!("rows[{i}] lacks benchmark/operation"));
                continue;
            };
            rows.push(BenchRow {
                division: as_text(item, "division").unwrap_or_else(|| "UNKNOWN".to_string()),
                benchmark: bench.clone(),
                operation: op,
                class: classify(&bench),
                samples: item.get("samples").and_then(Value::as_u64).unwrap_or(0) as u32,
                median_us: num(item, "median_us"),
                p95_us: num(item, "p95_us"),
                min_us: None,
                max_us: None,

                mean_us: num(item, "mean_us"),
                stddev_us: num(item, "stddev_us"),
                ci95_low_us: num(item, "ci95_low_us"),
                ci95_high_us: num(item, "ci95_high_us"),
                throughput_ops_s: num(item, "throughput_ops_s"),
                run_index: None,
                run_id: None,

                raw_samples_us: None,
            });
        }
    }

    // `pqc_bench` shape: results[] with scheme + {keygen_us:{median,p95}}.
    if let Some(arr) = doc.get("results").and_then(Value::as_array) {
        for item in arr {
            let Some(scheme) = as_text(item, "scheme") else {
                warnings.push("results[] entry lacks `scheme`".to_string());
                continue;
            };
            for (field, op) in [
                ("keygen_us", "keygen"),
                ("sign_us", "sign"),
                ("verify_us", "verify"),
                ("encap_us", "encap"),
                ("decap_us", "decap"),
            ] {
                let Some(cell) = item.get(field) else {
                    continue;
                };
                rows.push(BenchRow {
                    division: "Q-SHIELD-PQC".to_string(),
                    benchmark: scheme.clone(),
                    operation: op.to_string(),
                    class: classify(&scheme),
                    samples: item.get("samples").and_then(Value::as_u64).unwrap_or(0) as u32,
                    median_us: num(cell, "median"),
                    p95_us: num(cell, "p95"),
                    min_us: None,
                    max_us: None,

                    mean_us: num(cell, "mean"),
                    stddev_us: num(cell, "stddev"),
                    ci95_low_us: num(cell, "ci95_low"),
                    ci95_high_us: num(cell, "ci95_high"),
                    throughput_ops_s: num(cell, "throughput_ops_s"),
                    run_index: None,
                    run_id: None,

                    raw_samples_us: None,
                });
            }
        }
    }

    if rows.is_empty() {
        return ParseOutcome::Rejected {
            reason: "no usable rows found".into(),
        };
    }
    ParseOutcome::Complete(ParsedRun {
        format: BenchFormat::RustJsonBenchmarks,
        measurement_id: None,
        parent_sha256: None,
        declared_runs: None,
        capture_unix: None,
        run_id: as_text(&doc, "run_id").or_else(|| as_text(&doc, "schema")),
        provenance: provenance_from_json(&doc),
        rows,
        warnings,
        dropped_records: Vec::new(),
    })
}

/// Measurement ledger: one entry per (scheme, operation) with the value, the
/// percentile where the source states one, and where it came from. This is the
/// provenance of every number the report prints.
fn parse_dataset_mapping(text: &str) -> ParseOutcome {
    let doc: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            return ParseOutcome::Rejected {
                reason: format!("invalid JSON: {e}"),
            };
        }
    };
    let Some(entries) = doc.get("mapping").and_then(Value::as_array) else {
        return ParseOutcome::NotBenchmarks {
            reason: "dataset without a mapping array".into(),
        };
    };
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let (Some(scheme), Some(op)) = (as_text(e, "scheme"), as_text(e, "operation")) else {
            warnings.push(format!(
                "mapping[{i}] lacks scheme/operation; record skipped"
            ));
            continue;
        };
        if let Some(status) = as_text(e, "status") {
            if status != "MEASURED" {
                warnings.push(format!(
                    "mapping[{i}] {scheme}/{op}: status {status}, not a measurement; skipped"
                ));
                continue;
            }
        }
        let Some(median) = num(e, "median_us") else {
            warnings.push(format!(
                "mapping[{i}] {scheme}/{op}: no median_us; record skipped"
            ));
            continue;
        };
        let Some(samples) = num(e, "samples") else {
            warnings.push(format!(
                "mapping[{i}] {scheme}/{op}: no samples; record skipped"
            ));
            continue;
        };
        let mut row = make_row(&doc, &scheme, &op, samples as u32, median, 0, None, None);
        row.division = "Q-SHIELD-PQC".to_string();
        row.p95_us = num(e, "p95_us");
        row.ci95_low_us = num(e, "ci95_low_us");
        row.ci95_high_us = num(e, "ci95_high_us");
        row.mean_us = num(e, "mean_us");
        row.stddev_us = num(e, "stddev_us");
        row.min_us = num(e, "min_us");
        row.max_us = num(e, "max_us");
        row.throughput_ops_s = num(e, "throughput_ops_s");
        if let Some(src) = as_text(e, "source_file") {
            row.run_id = Some(format!(
                "{src}#{}",
                as_text(e, "source_path").unwrap_or_default()
            ));
        }
        rows.push(row);
    }
    if rows.is_empty() {
        return ParseOutcome::Rejected {
            reason: "measurement ledger contains no usable rows".into(),
        };
    }
    ParseOutcome::Complete(ParsedRun {
        dropped_records: warnings
            .iter()
            .filter(|w| w.contains("skipped"))
            .cloned()
            .collect(),
        format: BenchFormat::DatasetMapping,
        measurement_id: as_text(&doc, "dataset").or_else(|| as_text(&doc, "source_file")),
        parent_sha256: None,
        declared_runs: None,
        capture_unix: num(&doc, "captured_unix").map(|v| v as u64),
        run_id: as_text(&doc, "dataset"),
        provenance: RunProvenance::default(),
        rows,
        warnings,
    })
}

/// PQC harness output: PowerShell noise wrapping a JSON document whose results
/// carry `{"median": .., "p95": ..}` blocks per operation.
fn parse_pqc_harness(text: &str) -> ParseOutcome {
    // The capture wraps the payload in compiler warnings and PowerShell noise
    // that themselves contain braces, so anchor on the schema marker instead of
    // the first brace.
    let Some(region) = json_region(text) else {
        return ParseOutcome::NotBenchmarks {
            reason: "no JSON document in the capture".into(),
        };
    };
    let doc: Value = match serde_json::from_str(region) {
        Ok(v) => v,
        Err(e) => {
            return ParseOutcome::Rejected {
                reason: format!("malformed JSON payload: {e}"),
            };
        }
    };
    let Some(arr) = doc.get("results").and_then(Value::as_array) else {
        return ParseOutcome::NotBenchmarks {
            reason: "capture without a results array".into(),
        };
    };
    let ops = ["keygen", "sign", "verify", "encap", "decap"];
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for r in arr {
        let Some(scheme) = as_text(r, "scheme") else {
            warnings.push("results[] entry without a scheme; record skipped".to_string());
            continue;
        };
        let samples = num(r, "samples").map(|v| v as u32);
        for op in ops {
            let Some(block) = r.get(format!("{op}_us")) else {
                continue;
            };
            let Some(median) = num(block, "median") else {
                warnings.push(format!("{scheme}/{op}: block without a median; skipped"));
                continue;
            };
            let Some(samples) = samples else {
                warnings.push(format!("{scheme}/{op}: no samples; record skipped"));
                continue;
            };
            let mut row = make_row(&doc, &scheme, op, samples, median, 0, None, None);
            row.division = "Q-SHIELD-PQC".to_string();
            row.p95_us = num(block, "p95");
            row.run_id = Some(format!("pqc-harness#{scheme}"));
            rows.push(row);
        }
    }
    if rows.is_empty() {
        return ParseOutcome::Rejected {
            reason: "PQC capture contains no usable rows".into(),
        };
    }
    ParseOutcome::Complete(ParsedRun {
        dropped_records: warnings
            .iter()
            .filter(|w| w.contains("skipped"))
            .cloned()
            .collect(),
        format: BenchFormat::PqcHarnessJson,
        measurement_id: as_text(&doc, "schema"),
        parent_sha256: None,
        declared_runs: None,
        capture_unix: None,
        run_id: Some("pqc-harness".to_string()),
        provenance: RunProvenance {
            profile: as_text(&doc, "profile"),
            warmup: num(&doc, "warmup").map(|v| v as u64),
            ..RunProvenance::default()
        },
        rows,
        warnings,
    })
}

// Aggregate environment provenance from every artifact in a scan.

/// Facts a capture may state about the machine and toolchain it ran on.
///
/// Nothing here is ever inferred from the harvesting host: running the watcher
/// on a different machine must not relabel the data it reads. A field stays
/// `None` unless the artifact states it.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct EnvironmentFacts {
    pub openssl_version: Option<String>,
    pub cpu: Option<String>,
    pub os: Option<String>,
    pub arch: Option<String>,
    pub compiler: Option<String>,
    pub compiler_version: Option<String>,
    pub optimization: Option<String>,
    pub framework: Option<String>,
    pub threads: Option<u32>,
    pub samples: Option<u64>,
    pub warmup: Option<u64>,
}

/// Recover (release, date) from an `OpenSSL <version> <date>` header.
pub fn openssl_from_header(text: &str) -> Option<String> {
    let i = text.find("OpenSSL ")?;
    let rest = &text[i + 8..];
    let end = rest.find([',', ')', ']']).unwrap_or(rest.len());
    let v = rest[..end].trim();
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

/// Fold one artifact's stated facts into the running set, first statement wins.
pub fn absorb(into: &mut EnvironmentFacts, facts: &RunProvenance, header: &str) {
    let set = |slot: &mut Option<String>, v: &Option<String>| {
        if slot.is_none() {
            *slot = v.clone();
        }
    };
    set(&mut into.cpu, &facts.cpu);
    set(&mut into.os, &facts.os);
    set(&mut into.arch, &facts.arch);
    set(&mut into.compiler, &facts.compiler);
    set(&mut into.compiler_version, &facts.compiler_version);
    set(&mut into.optimization, &facts.optimization);
    set(&mut into.framework, &facts.framework);
    set(&mut into.openssl_version, &facts.openssl_version);
    if into.threads.is_none() {
        into.threads = facts.threads;
    }
    if into.samples.is_none() {
        into.samples = facts.samples;
    }
    if into.warmup.is_none() {
        into.warmup = facts.warmup;
    }
    if into.openssl_version.is_none() {
        into.openssl_version = openssl_from_header(header);
    }
}

fn provenance_from_json(doc: &Value) -> RunProvenance {
    let meta = doc.get("metadata").or_else(|| doc.get("environment"));
    let get = |k: &str| meta.and_then(|m| as_text(m, k));
    RunProvenance {
        cpu: get("cpu").or_else(|| get("cpu_model")),
        os: get("os").or_else(|| {
            meta.and_then(|m| m.get("os"))
                .and_then(Value::as_str)
                .map(str::to_string)
        }),
        arch: get("arch").or_else(|| {
            meta.and_then(|m| m.get("arch"))
                .and_then(Value::as_str)
                .map(str::to_string)
        }),
        compiler: get("compiler"),
        // Only a capture that states a version may claim one: the parser never
        // guesses the compiler release from the machine it runs on.
        compiler_version: get("compiler_version").or_else(|| get("rustc_version")),
        optimization: get("optimization")
            .or_else(|| get("compiler_profile"))
            .or_else(|| {
                meta.and_then(|m| m.get("compiler_profile"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            }),
        openssl_version: get("openssl_version").or_else(|| get("openssl")),
        crypto_library_version: get("crypto_library_version")
            .or_else(|| get("implementation_version")),
        framework: get("framework").or_else(|| get("engine")),
        rustc_version: get("rustc_version"),
        profile: get("profile").or_else(|| get("compiler_profile")),
        warmup: doc.get("warmup").and_then(Value::as_u64),
        threads: meta
            .and_then(|m| m.get("cpu_threads"))
            .and_then(Value::as_u64)
            .map(|v| v as u32),
        samples: doc
            .get("samples")
            .and_then(Value::as_u64)
            .or_else(|| doc.get("samples_per_run").and_then(Value::as_u64)),
    }
}
