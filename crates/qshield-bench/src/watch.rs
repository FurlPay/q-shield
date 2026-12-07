#![forbid(unsafe_code)]

//! The watch loop: scan, ingest, validate, compare, write, alert.
//!
//! Persistence lives under the output directory. The watched directory itself is
//! only ever read, so a benchmark file cannot be altered by this pipeline.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ingest::{self, IngestIndex, IngestOutcome, SourceFile};
use crate::model::BenchRun;
use crate::report::{self, Comparison};
use crate::stats::{self, GateConfig, Severity};

pub const OUTPUTS: [&str; 8] = [
    "benchmark-history.json",
    "benchmark-comparison.csv",
    "benchmark-report.md",
    "benchmark-validation.json",
    "performance-trends.json",
    "statistical-evidence.json",
    "run-manifest.json",
    "dashboard.html",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// Stable kind, e.g. `confirmed_regression`.
    pub kind: String,
    /// `critical` | `warning` | `info`
    pub severity: String,
    pub subject: String,
    pub detail: String,
}

impl Alert {
    pub fn new(
        kind: &str,
        severity: &str,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.to_string(),
            severity: severity.to_string(),
            subject: subject.into(),
            detail: detail.into(),
        }
    }
}

pub fn write_atomic(path: &Path, contents: &str) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&tmp, contents)?;
    fs::rename(&tmp, path)
}

pub fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".to_string())
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Current persisted-state schema. See `PersistentState::schema`.
pub const STATE_SCHEMA: u32 = 2;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct PersistentState {
    /// Environment facts the ingested artifacts stated about the machines they
    /// ran on. Aggregated at ingestion, never probed from the watcher's host.
    #[serde(default)]
    pub environment: crate::parse::EnvironmentFacts,
    /// Bumped whenever the record shape changes in a way that invalidates
    /// earlier entries. A state written by an older version is re-ingested
    /// rather than trusted, because a record with missing identity fields
    /// cannot be proven independent.
    #[serde(default)]
    pub schema: u32,
    pub index: IngestIndex,
    pub runs: Vec<BenchRun>,
    /// source_path -> sha256 at the time of the last completed scan.
    pub seen_files: BTreeMap<String, String>,
    pub last_scan_unix: u64,
    /// Files rejected in the most recent scan, with reason.
    pub rejected: BTreeMap<String, String>,
}

impl PersistentState {
    pub fn load(output_dir: &Path) -> Self {
        let path = output_dir.join("benchmark-state.json");
        let loaded: Option<Self> = match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).ok(),
            Err(_) => None,
        };
        match loaded {
            Some(state) if state.schema == STATE_SCHEMA => state,
            Some(state) => {
                // Keep the detection cache but discard the stale run records.
                eprintln!(
                    "state schema {} != {}; discarding {} stale run record(s) so identity can be re-established",
                    state.schema,
                    STATE_SCHEMA,
                    state.runs.len()
                );
                Self {
                    schema: STATE_SCHEMA,
                    index: IngestIndex::default(),
                    runs: Vec::new(),
                    environment: crate::parse::EnvironmentFacts::default(),
                    seen_files: BTreeMap::new(),
                    last_scan_unix: 0,
                    rejected: state.rejected,
                }
            }
            None => Self {
                schema: STATE_SCHEMA,
                ..Self::default()
            },
        }
    }

    pub fn save(&self, output_dir: &Path) -> std::io::Result<()> {
        fs::create_dir_all(output_dir)?;
        let text = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        write_atomic(&output_dir.join("benchmark-state.json"), &text)
    }

    /// Latest and previous runs, by file modification time.
    pub fn latest_and_previous(&self) -> (Option<&BenchRun>, Option<&BenchRun>) {
        let mut ordered: Vec<&BenchRun> = self.runs.iter().collect();
        ordered.sort_by(|a, b| {
            b.modified_unix
                .cmp(&a.modified_unix)
                .then_with(|| b.ingested_unix.cmp(&a.ingested_unix))
        });
        (ordered.first().copied(), ordered.get(1).copied())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ScanOutcome {
    pub new_runs: Vec<String>,
    pub duplicates: Vec<String>,
    pub not_benchmarks: Vec<String>,
    /// Newer runs that could not be compared with the chosen baseline.
    pub uncompared_skipped: Vec<String>,
    pub rejected: Vec<String>,
    pub alerts: Vec<Alert>,
    pub latest: Option<String>,
    pub previous: Option<String>,
    pub outputs_written: Vec<String>,
    pub changed: bool,
}

pub struct Engine {
    pub input_dir: PathBuf,
    pub output_dir: PathBuf,
    pub gate: GateConfig,
    pub state: PersistentState,
}

impl Engine {
    pub fn new(input_dir: impl Into<PathBuf>, output_dir: impl Into<PathBuf>) -> Self {
        let output_dir = output_dir.into();
        let state = PersistentState::load(&output_dir);
        Self {
            input_dir: input_dir.into(),
            output_dir,
            gate: GateConfig::default(),
            state,
        }
    }

    /// One scan cycle. Idempotent: an unchanged directory ingests nothing and
    /// rewrites nothing.
    pub fn scan_once(&mut self) -> std::io::Result<ScanOutcome> {
        let files: Vec<SourceFile> = ingest::scan_dir(&self.input_dir)?;
        let mut outcome = ScanOutcome::default();
        let mut rejected_now: BTreeMap<String, String> = BTreeMap::new();
        let mut seen_now: BTreeMap<String, String> = BTreeMap::new();

        for file in &files {
            let bytes = match ingest::read_complete(&file.path) {
                Ok(b) => b,
                Err(e) => {
                    rejected_now.insert(file.name.clone(), format!("read failed: {e}"));
                    outcome.rejected.push(file.name.clone());
                    continue;
                }
            };
            let sha = ingest::sha256_hex(&bytes);
            seen_now.insert(file.name.clone(), sha.clone());
            if self.state.seen_files.get(&file.name) == Some(&sha) {
                continue;
            }
            match ingest::ingest_file_with_env(
                &file.path,
                &mut self.state.index,
                ingest::now_unix(),
                None,
                Some(&mut self.state.environment),
            ) {
                IngestOutcome::Ingested(run) => {
                    outcome.new_runs.push(run.source_path.clone());
                    self.state.runs.push(run);
                }
                IngestOutcome::Duplicate { path, .. } => outcome.duplicates.push(path),
                IngestOutcome::NotBenchmarks { reason, .. } => outcome.not_benchmarks.push(reason),
                IngestOutcome::Rejected { path, reason } => {
                    rejected_now.insert(path.clone(), reason.clone());
                    outcome.rejected.push(path);
                }
            }
        }

        self.state.seen_files = seen_now;
        outcome.changed = !outcome.new_runs.is_empty()
            || rejected_now != self.state.rejected
            || !self.output_dir.join("benchmark-history.json").exists();
        self.state.rejected = rejected_now;
        self.state.last_scan_unix = ingest::now_unix();

        let (latest, previous) = self.comparable_pair();
        outcome.latest = latest.map(|r| r.source_path.clone());
        outcome.previous = previous.map(|r| r.source_path.clone());
        outcome.uncompared_skipped = self.skipped_for_comparison(latest);

        if outcome.changed {
            outcome.alerts = self.build_alerts(latest, previous);
            self.write_outputs(latest, previous)?;
            outcome.outputs_written = OUTPUTS.iter().map(|s| s.to_string()).collect();
        }
        self.state.save(&self.output_dir)?;
        Ok(outcome)
    }

    /// The newest run and the newest *independent* run it can be compared with.
    ///
    /// Selection is by measurement identity, never by file name: a curated
    /// dataset is not "previous" to the capture it was derived from just
    /// because its name sorts later. If no independent historical run exists,
    /// the previous slot stays empty and the comparison reports
    /// `BASELINE_UNAVAILABLE`.
    pub fn comparable_pair(&self) -> (Option<&BenchRun>, Option<&BenchRun>) {
        // The subject of the report is always the newest capture. Choosing the
        // subject from the baseline filter instead would silently promote an
        // older run to "latest" whenever a newer one had no partner.
        let Some(newest) = self.state.latest_and_previous().0 else {
            return (None, None);
        };
        let baseline = self.state.runs.iter().filter(|r| {
            let newer =
                (r.modified_unix, r.ingested_unix) < (newest.modified_unix, newest.ingested_unix);
            newer
                && !r.source_path.eq(&newest.source_path)
                && !newest.shared_keys(r).is_empty()
                && independence(newest, r).is_independent()
        });
        (
            Some(newest),
            baseline.max_by_key(|r| (r.modified_unix, r.ingested_unix)),
        )
    }

    /// Runs newer than the one used as the comparison source, listed so that a
    /// gap in the record is visible rather than silent.
    pub fn skipped_for_comparison(&self, compared: Option<&BenchRun>) -> Vec<String> {
        let Some(compared) = compared else {
            return Vec::new();
        };
        self.state
            .runs
            .iter()
            .filter(|r| r.modified_unix > compared.modified_unix)
            .map(|r| r.source_path.clone())
            .collect()
    }

    /// Artifacts that describe the same capture as the latest run.
    pub fn same_measurement_as_latest(&self) -> Vec<String> {
        let (latest, _) = self.state.latest_and_previous();
        let Some(latest) = latest else {
            return Vec::new();
        };
        self.state
            .runs
            .iter()
            .filter(|r| {
                r.source_path != latest.source_path && !independence(latest, r).is_independent()
            })
            .map(|r| r.source_path.clone())
            .collect()
    }
    fn build_alerts(&self, latest: Option<&BenchRun>, previous: Option<&BenchRun>) -> Vec<Alert> {
        let mut alerts = Vec::new();
        for (path, reason) in &self.state.rejected {
            alerts.push(Alert::new(
                "corrupted_benchmark_data",
                "critical",
                path.clone(),
                format!("rejected at ingestion: {reason}"),
            ));
        }
        let Some(latest) = latest else {
            alerts.push(Alert::new(
                "no_benchmark_data",
                "warning",
                self.input_dir.display().to_string(),
                "no ingestible benchmark file found in the watched directory",
            ));
            return alerts;
        };

        let validation = stats::validate_run(&latest.rows);
        for row in &validation.rows {
            for check in &row.checks {
                match check.severity {
                    Severity::Fail => alerts.push(Alert::new(
                        "invalid_measurement",
                        "critical",
                        row.key.clone(),
                        format!("{}: {}", check.name, check.detail),
                    )),
                    Severity::Warn if check.name == "throughput" => alerts.push(Alert::new(
                        "throughput_inconsistency",
                        "warning",
                        row.key.clone(),
                        format!("{}: {}", check.name, check.detail),
                    )),
                    Severity::Warn if check.name == "median_in_ci" => alerts.push(Alert::new(
                        "invalid_confidence_interval",
                        "warning",
                        row.key.clone(),
                        format!("{}: {}", check.name, check.detail),
                    )),
                    Severity::Warn if check.name == "variability" => alerts.push(Alert::new(
                        "high_variability",
                        "warning",
                        row.key.clone(),
                        format!("{}: {}", check.name, check.detail),
                    )),
                    _ => {}
                }
            }
        }

        // Dataset integrity is reported separately from statistical confidence:
        // a comparison against the same measurement is a data problem, not a
        // performance result.
        let same = self.same_measurement_as_latest();
        if !same.is_empty() {
            alerts.push(Alert::new(
                "self_comparison",
                "warning",
                latest.source_path.clone(),
                format!(
                    "{}; excluded from comparison: {}",
                    if let Some(p) = &latest.parent_sha256 {
                        format!("derived from capture {p}")
                    } else {
                        "same measurement".to_string()
                    },
                    same.join(", ")
                ),
            ));
        }

        if let Some(previous) = previous {
            let cmp = compare(latest, previous, self.gate);
            if !cmp.independence.is_independent() {
                alerts.push(Alert::new(
                    "self_comparison",
                    "critical",
                    latest.source_path.clone(),
                    format!(
                        "{}: no finding can be drawn; {} rows suppressed",
                        if latest.parent_sha256.is_some() {
                            "identical measurement"
                        } else {
                            "same measurement identity"
                        },
                        cmp.rows.len()
                    ),
                ));
            }
            if cmp.headline() == "BASELINE_UNAVAILABLE" {
                alerts.push(Alert::new("baseline_unavailable", "warning",
                    latest.source_path.clone(),
                    format!("no independent historical capture of measurement {} exists; no change can be established",
                        latest.measurement_id),
                ));
            }
            for row in cmp.confirmed_regressions() {
                alerts.push(Alert::new(
                    "confirmed_regression",
                    "critical",
                    row.key.clone(),
                    row.rationale.clone(),
                ));
            }
            for row in cmp.inconclusive() {
                alerts.push(Alert::new(
                    "inconclusive_comparison",
                    "info",
                    row.key.clone(),
                    row.rationale.clone(),
                ));
            }
            for key in &cmp.missing {
                alerts.push(Alert::new(
                    "missing_operation",
                    "warning",
                    key.clone(),
                    "present in the previous run, absent from the latest",
                ));
            }
            for row in cmp.rows.iter().filter(|r| r.samples_changed) {
                alerts.push(Alert::new(
                    "sample_count_changed",
                    "warning",
                    row.key.clone(),
                    format!("N {} -> {}", row.samples_previous, row.samples_current),
                ));
            }
        }
        alerts
    }

    fn write_outputs(
        &self,
        latest: Option<&BenchRun>,
        previous: Option<&BenchRun>,
    ) -> std::io::Result<()> {
        fs::create_dir_all(&self.output_dir)?;
        let runs = &self.state.runs;
        write_atomic(
            &self.output_dir.join("benchmark-history.json"),
            &pretty(&report::history_json(runs)),
        )?;
        write_atomic(
            &self.output_dir.join("performance-trends.json"),
            &pretty(&report::trends_json(runs)),
        )?;

        let mut csv = report::CSV_HEADER.to_string();
        csv.push('\n');
        if let (Some(latest), Some(previous)) = (latest, previous) {
            let cmp = compare(latest, previous, self.gate);
            for line in report::comparison_csv("latest_vs_previous", &cmp.rows)
                .lines()
                .skip(1)
            {
                csv.push_str(line);
                csv.push('\n');
            }
            let baseline = report::baseline_rows(latest, runs, self.gate);
            for line in report::comparison_csv("latest_vs_baseline", &baseline)
                .lines()
                .skip(1)
            {
                csv.push_str(line);
                csv.push('\n');
            }
        }
        write_atomic(&self.output_dir.join("benchmark-comparison.csv"), &csv)?;

        let validation = match latest {
            Some(run) => report::validation_json(run, &stats::validate_run(&run.rows)),
            None => {
                json!({ "schema": "qshield-bench-validation/1", "reliability": "LOW (no runs)" })
            }
        };
        write_atomic(
            &self.output_dir.join("benchmark-validation.json"),
            &pretty(&validation),
        )?;

        let comparison = match (latest, previous) {
            (Some(latest), Some(previous)) => Some(compare(latest, previous, self.gate)),
            _ => None,
        };
        write_atomic(
            &self.output_dir.join("statistical-evidence.json"),
            &pretty(&report::statistical_evidence_json(
                latest,
                previous,
                comparison.as_ref(),
                &self.gate,
            )),
        )?;
        write_atomic(
            &self.output_dir.join("run-manifest.json"),
            &pretty(&report::run_manifest_json(
                runs,
                latest,
                previous,
                &self.state.environment,
            )),
        )?;

        write_atomic(
            &self.output_dir.join("benchmark-report.md"),
            &self.render_report(latest, previous, runs),
        )?;
        write_atomic(
            &self.output_dir.join("dashboard.html"),
            &self.render_dashboard(latest, previous, runs),
        )?;
        Ok(())
    }

    pub fn render_report(
        &self,
        latest: Option<&BenchRun>,
        previous: Option<&BenchRun>,
        runs: &[BenchRun],
    ) -> String {
        let mut md = String::new();
        md.push_str("# Q-SHIELD Benchmark Report\n\n");
        md.push_str(
            "Generated automatically by the `qshield-bench` benchmark intelligence pipeline.\n\n",
        );
        md.push_str(&format!("* Generated (Unix): {}\n", ingest::now_unix()));
        md.push_str(&format!("* Runs ingested: {}\n", runs.len()));
        md.push_str(&format!(
            "* Watched directory: `{}`\n",
            self.input_dir.display()
        ));
        md.push_str(&format!(
            "* Regression gate: Welch t-test, alpha={}, |t|>={}, effect floor {}%\n\n",
            self.gate.alpha, self.gate.min_abs_t, self.gate.min_relative_change_pct
        ));

        let Some(latest) = latest else {
            md.push_str("## No runs available\n\nNo ingestible benchmark file was found.\n");
            return md;
        };
        md.push_str("## Latest run\n\n");
        md.push_str(&format!(
            "* Source: `{}`\n* Run key: `{}`\n* SHA-256: `{}`\n* Measurement: `{}`\n* Format: {}\n* Rows: {}\n* Capture (Unix): {}\n\n",
            latest.source_path,
            latest.run_key,
            latest.source_sha256,
            latest.measurement_id,
            latest.source_format,
            latest.rows.len(),
            latest.capture_unix
        ));
        let v = stats::validate_run(&latest.rows);
        md.push_str(&format!("**Reliability:** {}\n\n", v.reliability.label()));
        if let Some(previous) = previous {
            let cmp = compare(latest, previous, self.gate);
            let indep = independence(latest, previous);
            let headline = if current_rows_have_no_baseline(latest, previous) {
                "BASELINE_UNAVAILABLE"
            } else {
                cmp.headline()
            };
            md.push_str(&format!("## Comparison: **{}**\n\n", headline));
            md.push_str(&format!(
                "Compared: `{}`\n\nPrevious: `{}`\n\n",
                latest.source_path, previous.source_path
            ));
            if !indep.is_independent() {
                md.push_str(&format!(
                    "> **This is not a comparison.** {}. Every row is labelled SELF_COMPARISON and carries no finding.\n\n",
                    indep.reason()
                ));
            }
            let fp = cmp.field_presence();
            let n = latest.rows.len();
            md.push_str(&format!(
                "Shared with the previous run: {} of {} latest rows.\n\n",
                cmp.rows.len(),
                n
            ));
            md.push_str(&format!(
                "Measurements present in **both** runs: median {}/{}, P95 {}/{}, CI {}/{}, ops/s {}/{}. Welch t-test performed on {}/{}.\n\n",
                fp["median_both_runs"], n,
                fp["p95_both_runs"], n,
                fp["ci_both_runs"], n,
                fp["throughput_both_runs"], n,
                fp["welch_test_performed"], n
            ));
            // Where one side simply does not record a metric, say which side and
            // how often, so an UNKNOWN column is explained rather than puzzling.
            for (metric, prev_key, cur_key) in [
                ("P95", "p95_previous", "p95_current"),
                ("CI", "ci_previous", "ci_current"),
                ("ops/s", "throughput_previous", "throughput_current"),
            ] {
                let count_of = |k: &str| fp.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
                let (p, c) = (count_of(prev_key), count_of(cur_key));
                if p != c {
                    md.push_str(&format!(
                        "> {metric} recorded by {p}/{n} rows of the previous run and {c}/{n} rows of the latest run. \
A metric absent from one side is UNKNOWN there; it is not zero and not unchanged.

"
                    ));
                }
            }
            // State the verdict basis in words, so no reader has to infer how
            // strong the claim is.
            let tested = cmp.tests_performed();
            if tested == 0 {
                md.push_str(
                    "> **Evidence basis: INSUFFICIENT_DATA. PRELIMINARY descriptive comparison.** No Welch t-test could be run, because \
the archived artifacts contain summary statistics (median/P95) and not individual timing observations. No significance, improvement \
or regression is claimed; the percentages below are descriptive only.

",
                );
            } else {
                md.push_str(&format!(
                    "> **Evidence basis: TESTED.** {tested} Welch two-sample test(s) ran on individual timing observations, against \
the gate alpha={}, |t|>={}, floor {}%.

",
                    self.gate.alpha, self.gate.min_abs_t, self.gate.min_relative_change_pct
                ));
            }
            if fp["p95_and_ci_absent_everywhere"].as_bool() == Some(true) {
                md.push_str(
                    "> The latest run records **no P95 and no confidence interval**. Those columns stay UNKNOWN; nothing is inferred.\n\n",
                );
            }
            let skipped = self.skipped_for_comparison(Some(latest));
            if !skipped.is_empty() {
                md.push_str(&format!(
                    "> Newer runs holding only part of a measurement were not used as the comparison source: {}. They remain in the history.\n\n",
                    skipped.join(", ")
                ));
            }
            let same = self.same_measurement_as_latest();
            if !same.is_empty() {
                md.push_str(&format!(
                    "> Excluded because they record the **same measurement** as the latest run (verified via parent capture hash {}): {}. A difference between them would measure file derivation, not performance.\n\n",
                    latest.parent_sha256.as_deref().unwrap_or("unknown"),
                    same.join(", ")
                ));
            }
            if previous.measurement_id != latest.measurement_id {
                md.push_str(&format!(
                    "> **No independent baseline exists for this measurement.** The latest run is a `{}` artifact and no historical run is an independent capture of it, so no per-operation change can be established.\n\n",
                    latest.source_format
                ));
            }
            md.push_str("| Class | Benchmark / operation | Median prev | Median now | Delta | P95 prev | P95 now | Verdict |\n");
            md.push_str("|---|---|---:|---:|---:|---:|---:|---|\n");
            for row in &cmp.rows {
                let (_, bench, op) = report::split_key(&row.key);
                md.push_str(&format!(
                    "| {} | {} / {} | {} | {} | {} | {} | {} | {} |\n",
                    row.class,
                    bench,
                    op,
                    report::disp(row.median.previous),
                    report::disp(row.median.current),
                    stats::fmt_delta(&row.median),
                    report::disp(row.p95.previous),
                    report::disp(row.p95.current),
                    row.verdict.label()
                ));
            }

            md.push_str("\n### Machine-readable evidence\n\n");
            md.push_str(&format!(
                "* `statistical-evidence.json` - per-operation verdicts, evidence mode and the exact test, if any ({}/{} rows carry a completed test).\n",
                cmp.tests_performed(),
                cmp.rows.len()
            ));
            md.push_str(
                "* `run-manifest.json` - every ingested run with its SHA-256, measurement id, parent hash and stated environment.\n",
            );
            md.push_str(
                "* `benchmark-validation.json` - per-row schema findings, including metrics no row states.\n\n",
            );
            md.push_str("\n### Regression evidence\n\n");
            let confirmed: Vec<&stats::RowComparison> = cmp
                .confirmed_regressions()
                .into_iter()
                .chain(cmp.confirmed_improvements())
                .collect();
            if confirmed.is_empty() {
                md.push_str("* No change cleared the significance gates this cycle.\n");
            }
            for row in confirmed {
                md.push_str(&format!("* **{}** - {}\n", row.key, row.rationale));
            }
            md.push_str("\n### Preliminary (explicitly not findings)\n\n");
            if cmp.inconclusive().is_empty() {
                md.push_str("* none\n");
            }
            for row in cmp.inconclusive() {
                md.push_str(&format!("* {} - {}\n", row.key, row.rationale));
            }
            if !cmp.missing.is_empty() {
                md.push_str("\n### Missing operations\n\n");
                for key in &cmp.missing {
                    md.push_str(&format!("* {key}\n"));
                }
            }
        }

        md.push_str("\n## Cryptographic classification coverage\n\n");
        for (class, label) in [
            ("classical-ecdsa", "ECDSA secp256k1"),
            ("classical-ed25519", "Ed25519"),
            ("lattice-ml-dsa", "ML-DSA"),
            ("hash-slh-dsa", "SLH-DSA"),
            ("pq-kem-ml-kem", "ML-KEM"),
            ("hybrid-kx", "X25519MLKEM768"),
            ("unclassified", "Unclassified (still processed)"),
        ] {
            let n = runs
                .iter()
                .flat_map(|r| r.rows.iter())
                .filter(|r| r.class.label() == class)
                .count();
            md.push_str(&format!("* {label}: {n}\n"));
        }
        let unclassified = report::unclassified_names(&latest.rows);
        if !unclassified.is_empty() {
            md.push_str(&format!(
                "\nUnclassified benchmarks: {}\n",
                unclassified.join(", ")
            ));
        }
        md
    }

    pub fn render_dashboard(
        &self,
        latest: Option<&BenchRun>,
        previous: Option<&BenchRun>,
        runs: &[BenchRun],
    ) -> String {
        let title = "Q-SHIELD Benchmark Intelligence";
        let mut body = String::new();
        body.push_str(&format!(
            "<p class=\"meta\">Runs ingested <b>{}</b> &middot; watched <code>{}</code> &middot; generated {}</p>",
            runs.len(),
            html_escape(&self.input_dir.display().to_string()),
            ingest::now_unix()
        ));

        let Some(latest) = latest else {
            body.push_str("<section><h2>Latest run</h2><p class=\"unknown\">No benchmark data ingested yet.</p></section>");
            return wrap_html(title, &body);
        };

        let v = stats::validate_run(&latest.rows);
        let prev_label = previous
            .map(|p| p.source_path.clone())
            .unwrap_or_else(|| "UNKNOWN".to_string());
        body.push_str(&format!(
            "<section class=\"card\"><h2>Latest run</h2><p><code>{}</code></p><p>SHA-256 <code>{}</code></p><p>Previous run <code>{}</code></p><p>Reliability <b class=\"rel\">{}</b></p></section>",
            html_escape(&latest.source_path),
            &latest.source_sha256,
            html_escape(&prev_label),
            html_escape(&v.reliability.label())
        ));

        if let Some(previous) = previous {
            let cmp = compare(latest, previous, self.gate);
            let headline = cmp.headline();
            body.push_str(&format!(
                "<section><h2>Median and P95 comparison</h2><p class=\"headline\">Comparison: <strong>{}</strong></p><p class=\"meta\">compared <code>{}</code> against <code>{}</code></p>",
                headline,
                html_escape(&latest.source_path),
                html_escape(&previous.source_path)
            ));
            if !independence(latest, previous).is_independent() {
                body.push_str(&format!(
                    "<p class=\"warn\">This is not a comparison: {}</p>",
                    html_escape(independence(latest, previous).reason())
                ));
            }
            let skipped = self.skipped_for_comparison(Some(latest));
            if !skipped.is_empty() {
                body.push_str(&format!(
                    "<p class=\"warn\">Newer runs carrying only part of a measurement were not used as the comparison source: {}</p>",
                    html_escape(&skipped.join(", "))
                ));
            }
            body.push_str("<table><thead><tr>");
            body.push_str("<th>Class</th><th>Benchmark</th><th>Op</th><th>Median prev</th><th>Median now</th>");
            body.push_str("<th>Change</th><th>P95 prev</th><th>P95 now</th><th>Verdict</th></tr></thead><tbody>");
            for row in &cmp.rows {
                let (_, bench, op) = report::split_key(&row.key);
                let cls = match row.verdict {
                    stats::Verdict::Regression => "v-reg",
                    stats::Verdict::Improvement => "v-imp",
                    stats::Verdict::Inconclusive => "v-prel",
                    _ => "v-none",
                };
                body.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"{}\">{}</td></tr>",
                    row.class,
                    html_escape(&bench),
                    html_escape(&op),
                    report::disp(row.median.previous),
                    report::disp(row.median.current),
                    html_escape(&stats::fmt_delta(&row.median)),
                    report::disp(row.p95.previous),
                    report::disp(row.p95.current),
                    cls,
                    row.verdict.label()
                ));
            }
            body.push_str("</tbody></table></section>");

            body.push_str("<section><h2>Alerts</h2><ul class=\"alerts\">");
            if cmp.confirmed_regressions().is_empty() && cmp.inconclusive().is_empty() {
                body.push_str("<li class=\"ok\">No regression alerts.</li>");
            }
            for row in cmp.confirmed_regressions() {
                body.push_str(&format!(
                    "<li class=\"crit\"><b>{}</b> {}</li>",
                    html_escape(&row.key),
                    html_escape(&row.rationale)
                ));
            }
            for row in cmp.inconclusive() {
                body.push_str(&format!(
                    "<li class=\"warn\"><b>{}</b> {}</li>",
                    html_escape(&row.key),
                    html_escape(&row.rationale)
                ));
            }
            body.push_str("</ul></section>");
        }

        body.push_str("<section><h2>Statistical validation</h2><ul>");
        for check in &v.checks {
            body.push_str(&format!("<li>{}</li>", html_escape(&check.detail)));
        }
        let fails: Vec<&stats::RowValidation> = v.rows.iter().filter(|r| r.contaminated).collect();
        if fails.is_empty() {
            body.push_str("<li class=\"ok\">No row failed validation.</li>");
        }
        for r in fails {
            body.push_str(&format!(
                "<li class=\"crit\">{} is self-contradictory</li>",
                html_escape(&r.key)
            ));
        }
        body.push_str("</ul></section>");

        body.push_str("<section><h2>Historical trends</h2><table><thead><tr>");
        body.push_str("<th>Key</th><th>Median series (us, oldest first)</th><th>Points</th><th>Note</th></tr></thead><tbody>");
        let mut ordered = runs.to_vec();
        ordered.sort_by_key(|r| r.modified_unix);
        let mut series: std::collections::BTreeMap<String, Vec<Option<f64>>> = Default::default();
        for run in &ordered {
            for row in &run.rows {
                series.entry(row.key()).or_default().push(row.median_us);
            }
        }
        for (key, points) in &series {
            let cells: Vec<String> = points
                .iter()
                .map(|p| {
                    p.map(|x| format!("{x:.1}"))
                        .unwrap_or_else(|| "UNKNOWN".to_string())
                })
                .collect();
            let note = if points.len() < 3 {
                "insufficient points for a trend"
            } else {
                " "
            };
            body.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(key),
                html_escape(&cells.join(" &rarr; ")),
                points.len(),
                note
            ));
        }
        body.push_str("</tbody></table></section>");
        wrap_html(title, &body)
    }
}

fn wrap_html(title: &str, body: &str) -> String {
    format!(
        concat!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title><style>body{{font:15px/1.5 system-ui,sans-serif;margin:2rem;max-width:1100px}}table{{border-collapse:collapse;width:100%;margin:1rem 0}}th,td{{border:1px solid #ccc;padding:6px 8px;text-align:left;font-size:13px}}.card{{background:#f7f7f7;padding:1rem;border-radius:8px}}.v-reg{{color:#b00020;font-weight:700}}.v-imp{{color:#0a6b2b;font-weight:700}}.v-prel{{color:#8a6d00}}.v-none{{color:#555}}.crit{{color:#b00020}}.warn{{color:#8a6d00}}.ok{{color:#0a6b2b}}.unknown{{font-style:italic;color:#777}}.meta{{color:#666;font-size:13px}}code{{background:#eee;padding:1px 4px;border-radius:3px;font-size:12px}}</style></head><body><h1>{title}</h1>{body}</body></html>"
        ),
        title = html_escape(title),
        body = body
    )
}

/// Why two runs cannot be treated as independent evidence, if they cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Independence {
    /// Distinct artifacts covering distinct executions.
    Independent,
    /// The same artifact twice.
    SameArtifact,
    /// Distinct artifacts that are the same measurement (a curated dataset and
    /// the capture it was derived from).
    SameMeasurement,
    /// Distinct artifacts whose rows carry identical provenance.
    SameRows,
}

impl Independence {
    pub fn is_independent(&self) -> bool {
        matches!(self, Self::Independent)
    }

    pub fn reason(&self) -> &'static str {
        match self {
            Self::Independent => "independent artifacts over distinct captures",
            Self::SameArtifact => {
                "the previous and latest artifacts are the same file content (identical SHA-256)"
            }
            Self::SameMeasurement => {
                "the previous and latest artifacts record the same measurement"
            }
            Self::SameRows => "the previous and latest artifacts carry rows from the same capture",
        }
    }
}

/// Decide whether two runs may be compared at all.
///
/// An artifact derived from another one is the *same data*, so comparing them
/// yields a perfect zero difference that says nothing. That case must be
/// classified, never reported as a successful no-change result.
pub fn independence(a: &BenchRun, b: &BenchRun) -> Independence {
    if a.source_sha256 == b.source_sha256 {
        return Independence::SameArtifact;
    }
    if a.measurement_id == b.measurement_id {
        return Independence::SameMeasurement;
    }
    // A derived artifact that names the other artifact as its parent is the same
    // data as that artifact, whatever the file names or row ids say.
    if a.parent_sha256.as_deref() == Some(b.source_sha256.as_str())
        || b.parent_sha256.as_deref() == Some(a.source_sha256.as_str())
    {
        return Independence::SameMeasurement;
    }
    if let (Some(p), Some(q)) = (&a.parent_sha256, &b.parent_sha256) {
        if p == q {
            return Independence::SameMeasurement;
        }
    }
    // If every shared row names the same capture, the files are derived from one run.
    let shared: Vec<String> = a.shared_keys(b);
    if !shared.is_empty() {
        let ids: std::collections::BTreeSet<Option<&String>> = shared
            .iter()
            .map(|k| a.row(k).and_then(|r| r.run_id.as_ref()))
            .collect();
        let prev_ids: std::collections::BTreeSet<Option<&String>> = shared
            .iter()
            .map(|k| b.row(k).and_then(|r| r.run_id.as_ref()))
            .collect();
        if ids.len() == 1 && ids == prev_ids && !ids.contains(&None) {
            return Independence::SameRows;
        }
    }
    Independence::Independent
}

/// Compare two runs over their shared keys.
///
/// Refuses to produce per-operation findings when the runs are not independent:
/// every row is then marked `SELF_COMPARISON` and the record says so.
pub fn compare(latest: &BenchRun, previous: &BenchRun, gate: GateConfig) -> Comparison {
    let mut latest_rows: BTreeMap<String, &crate::model::BenchRow> = BTreeMap::new();
    for row in &latest.rows {
        latest_rows.insert(row.key(), row);
    }
    let mut previous_rows: BTreeMap<String, &crate::model::BenchRow> = BTreeMap::new();
    for row in &previous.rows {
        previous_rows.insert(row.key(), row);
    }

    let found = independence(latest, previous);
    let rows: Vec<stats::RowComparison> = latest_rows
        .iter()
        .filter_map(|(k, cur)| previous_rows.get(k).map(|prev| (prev, cur)))
        .map(|(prev, cur)| {
            // A Welch test is only legal when both sides carry individual
            // observations. Summary statistics get a descriptive comparison.
            let mut cmp = stats::compare_rows_with_samples(
                prev,
                cur,
                prev.raw_samples_us.as_deref(),
                cur.raw_samples_us.as_deref(),
                gate,
            );
            if !found.is_independent() {
                cmp.verdict = stats::Verdict::SelfComparison;
                cmp.welch = None;
                cmp.rationale = format!(
                    "{}; a difference of {:.2}% between them measures file derivation, not performance",
                    found.reason(),
                    cmp.median.percent.unwrap_or(0.0).abs()
                );
            }
            cmp
        })
        .collect();
    let missing: Vec<String> = previous_rows
        .keys()
        .filter(|k| !latest_rows.contains_key(*k))
        .cloned()
        .collect();
    let added: Vec<String> = latest_rows
        .keys()
        .filter(|k| !previous_rows.contains_key(*k))
        .cloned()
        .collect();

    Comparison {
        latest: Some(latest.clone()),
        previous: Some(previous.clone()),
        rows,
        missing,
        added,
        gate,
        independence: found,
    }
}

/// True when the previous run shares no measurable field with the latest one,
/// i.e. the record holds no usable baseline for this measurement.
fn current_rows_have_no_baseline(latest: &BenchRun, previous: &BenchRun) -> bool {
    let shared = latest.shared_keys(previous);
    shared.is_empty()
        || shared.iter().all(|k| {
            let m = |r: &BenchRun| r.row(k).and_then(|x| x.median_us);
            m(latest).is_none() || m(previous).is_none()
        })
}
