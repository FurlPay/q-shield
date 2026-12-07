#![forbid(unsafe_code)]

//! Computer output: history, comparison CSV, validation JSON, trends, report,
//! and the dashboard. Serializers are here so outputs and tests share one
//! definition of each format.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::model::{AlgorithmClass, BenchRun};
use crate::stats::{Check, Delta, GateConfig, RowComparison, Severity, Verdict};

/// Result of comparing the latest run against the preceding one.
#[derive(Debug, Clone, PartialEq)]
pub struct Comparison {
    pub latest: Option<BenchRun>,
    pub previous: Option<BenchRun>,
    pub rows: Vec<RowComparison>,
    /// Keys present in the previous run but absent from the latest.
    pub missing: Vec<String>,
    /// Keys present in the latest run but not the previous.
    pub added: Vec<String>,
    pub gate: GateConfig,
    /// Whether these two runs are independent evidence at all.
    pub independence: crate::watch::Independence,
}

impl Comparison {
    pub fn confirmed_regressions(&self) -> Vec<&RowComparison> {
        self.rows
            .iter()
            .filter(|r| r.verdict.is_confirmed_regression())
            .collect()
    }
    pub fn confirmed_improvements(&self) -> Vec<&RowComparison> {
        self.rows
            .iter()
            .filter(|r| r.verdict == Verdict::Improvement)
            .collect()
    }
    pub fn inconclusive(&self) -> Vec<&RowComparison> {
        self.rows
            .iter()
            .filter(|r| r.verdict == Verdict::Inconclusive)
            .collect()
    }
    pub fn incomplete_data(&self) -> Vec<&RowComparison> {
        self.rows
            .iter()
            .filter(|r| r.verdict == Verdict::IncompleteData)
            .collect()
    }
    pub fn insufficient_data(&self) -> Vec<&RowComparison> {
        self.rows
            .iter()
            .filter(|r| r.verdict == Verdict::InsufficientData)
            .collect()
    }
    /// How many rows actually completed a statistical test.
    pub fn tests_performed(&self) -> usize {
        let tested = self
            .rows
            .iter()
            .filter(|r| r.statistical_status.test_performed())
            .count();
        let _ = tested;
        self.rows
            .iter()
            .filter(|r| r.statistical_status.test_performed())
            .count()
    }
    pub fn no_significant_change(&self) -> Vec<&RowComparison> {
        self.rows
            .iter()
            .filter(|r| r.verdict == Verdict::NoSignificantChange)
            .collect()
    }
    /// Present, per row, of the fields a comparison needs. Recorded so that an
    /// observer can see exactly which measurements were absent rather than
    /// inferring them from a verdict.
    pub fn field_presence(&self) -> serde_json::Map<String, Value> {
        let mut m = serde_json::Map::new();
        let count = |f: fn(&RowComparison) -> bool| self.rows.iter().filter(|r| f(r)).count();
        m.insert("rows".into(), json!(self.rows.len()));
        m.insert(
            "median_both_runs".into(),
            json!(count(
                |r| r.median.previous.is_some() && r.median.current.is_some()
            )),
        );
        m.insert(
            "p95_both_runs".into(),
            json!(count(
                |r| r.p95.previous.is_some() && r.p95.current.is_some()
            )),
        );
        m.insert(
            "ci_both_runs".into(),
            json!(count(
                |r| r.ci95_previous.0.is_some() && r.ci95_current.0.is_some()
            )),
        );
        m.insert(
            "throughput_both_runs".into(),
            json!(count(
                |r| r.throughput.previous.is_some() && r.throughput.current.is_some()
            )),
        );
        m.insert(
            "welch_test_performed".into(),
            json!(count(|r| r.welch.is_some())),
        );
        // Per-side presence, so an asymmetry ("the previous run recorded P95,
        // the latest did not") can be stated instead of being implied.
        m.insert(
            "median_previous".into(),
            json!(count(|r| r.median.previous.is_some())),
        );
        m.insert(
            "median_current".into(),
            json!(count(|r| r.median.current.is_some())),
        );
        m.insert(
            "p95_previous".into(),
            json!(count(|r| r.p95.previous.is_some())),
        );
        m.insert(
            "p95_current".into(),
            json!(count(|r| r.p95.current.is_some())),
        );
        m.insert(
            "ci_previous".into(),
            json!(count(|r| r.ci95_previous.0.is_some())),
        );
        m.insert(
            "ci_current".into(),
            json!(count(|r| r.ci95_current.0.is_some())),
        );
        m.insert(
            "throughput_previous".into(),
            json!(count(|r| r.throughput.previous.is_some())),
        );
        m.insert(
            "throughput_current".into(),
            json!(count(|r| r.throughput.current.is_some())),
        );
        m.insert(
            "p95_and_ci_absent_everywhere".into(),
            json!(count(|r| r.p95.current.is_none()) == self.rows.len() && !self.rows.is_empty()),
        );
        m
    }
    /// The one-line outcome of this comparison, so no surface can imply a
    /// change when none was established.
    /// The overall verdict, derived only from comparisons that are valid.
    ///
    /// The states are mutually exclusive and checked in this order, so a weaker
    /// answer can never mask a stronger condition:
    ///   1. SELF_COMPARISON       the two runs are the same measurement
    ///   2. BASELINE_UNAVAILABLE  no independent earlier run exists
    ///   3. INVALID_STATISTICS     the numbers on record contradict themselves
    ///   4. INCOMPLETE_DATA        a measurement exists on one side only
    ///   5. UNSTABLE_MEASUREMENT   distinct runs disagree beyond the noise floor
    ///   6. REGRESSION             a confirmed, tested slowdown
    ///   7. IMPROVEMENT            a confirmed, tested speedup
    ///   8. NO_SIGNIFICANT_CHANGE  only when a test actually ran and found none
    ///   9. INSUFFICIENT_DATA      everything else: nothing could be tested
    pub fn headline(&self) -> &'static str {
        if !self.independence.is_independent() {
            return "SELF_COMPARISON";
        }
        if self.previous.is_none()
            || self
                .rows
                .iter()
                .all(|r| r.verdict == Verdict::BaselineUnavailable)
        {
            return "BASELINE_UNAVAILABLE";
        }
        if !self.rows.is_empty()
            && self
                .rows
                .iter()
                .all(|r| r.verdict == Verdict::InvalidStatistics)
        {
            return "INVALID_STATISTICS";
        }
        if !self.rows.is_empty()
            && self
                .rows
                .iter()
                .all(|r| r.verdict == Verdict::IncompleteData)
        {
            return "INCOMPLETE_DATA";
        }
        // A verdict of change is only reachable from a completed test.
        if !self.confirmed_regressions().is_empty() {
            return "REGRESSION";
        }
        if !self.confirmed_improvements().is_empty() {
            return "IMPROVEMENT";
        }
        if !self.rows.is_empty()
            && self
                .rows
                .iter()
                .all(|r| r.verdict == Verdict::UnstableMeasurement)
        {
            return "UNSTABLE_MEASUREMENT";
        }
        // NO_SIGNIFICANT_CHANGE requires an actual test. Without one the honest
        // answer is that the data does not support any claim.
        if self.tests_performed() == 0 {
            return "INSUFFICIENT_DATA";
        }
        if !self.no_significant_change().is_empty()
            && self.inconclusive().len() + self.no_significant_change().len() == self.rows.len()
        {
            return "NO_SIGNIFICANT_CHANGE";
        }
        if self.no_significant_change().is_empty() {
            return "INSUFFICIENT_DATA";
        }
        "INCONCLUSIVE"
    }
}

pub fn num(v: Option<f64>) -> Value {
    match v {
        Some(x) if x.is_finite() => json!(round4(x)),
        _ => Value::String("UNKNOWN".to_string()),
    }
}

/// Render a value for a human-facing surface (markdown, HTML). A missing
/// measurement prints as UNKNOWN without JSON quoting.
pub fn disp(v: Option<f64>) -> String {
    match v {
        Some(x) if x.is_finite() => format!("{x:.1}"),
        _ => "UNKNOWN".to_string(),
    }
}

pub fn round4(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

/// The statistical record: which tests ran, on what data, and what each one
/// supports. Every entry names both source runs and their artifact hashes, so a
/// reader can re-derive every number without trusting this file.
pub fn statistical_evidence_json(
    latest: Option<&crate::model::BenchRun>,
    previous: Option<&crate::model::BenchRun>,
    comparison: Option<&Comparison>,
    gate: &crate::stats::GateConfig,
) -> Value {
    let gate_json = json!({
        "alpha": gate.alpha,
        "min_abs_t": gate.min_abs_t,
        "min_relative_change_pct": gate.min_relative_change_pct,
    });
    let Some(cmp) = comparison else {
        return json!({
            "schema": "qshield-bench-statistical-evidence/1",
            "verdict": "BASELINE_UNAVAILABLE",
            "reason": "no two independent runs are available to compare",
            "gate": gate_json,
            "tests_performed": 0,
            "claim": "No statistical test was performed and no comparison exists.",
            "comparison": Value::Null,
            "operations": Vec::<Value>::new(),
        });
    };
    let tests = cmp.tests_performed();
    let operations: Vec<Value> = cmp
        .rows
        .iter()
        .map(|r| {
            let status = match &r.statistical_status {
                crate::stats::StatisticalStatus::Tested => Value::String("TESTED".into()),
                crate::stats::StatisticalStatus::Insufficient(why) => {
                    json!({ "status": "INSUFFICIENT_DATA", "reason": why })
                }
                crate::stats::StatisticalStatus::NotApplicable(why) => {
                    json!({ "status": "NOT_APPLICABLE", "reason": why })
                }
            };
            json!({
                "operation": r.key,
                "verdict": r.verdict.label(),
                "evidence_mode": r.evidence.label(),
                "statistical_status": status,
                "test": match &r.welch {
                    Some(w) => json!({
                        "name": "welch_t_test",
                        "t": round4(w.t),
                        "dof": round4(w.dof),
                        "p_value": num(w.p_value),
                        "inputs": "individual timing observations",
                    }),
                    None => Value::Null,
                },
                "effect_size": num(r.effect_size),
                "difference_ci95": match r.difference_ci {
                    Some((lo, hi)) => json!({ "low_us": round4(lo), "high_us": round4(hi) }),
                    None => Value::Null,
                },
                "median_us": {
                    "previous": num(r.median.previous),
                    "current": num(r.median.current),
                    "change_pct": num(r.median.percent),
                },
                "rationale": r.rationale,
            })
        })
        .collect();
    let claim = if tests == 0 {
        "No statistical test was performed. Descriptive comparison only: no significance, change or regression is claimed."
            .to_string()
    } else {
        format!("{tests} Welch two-sample test(s) ran on individual timing observations.")
    };
    json!({
        "schema": "qshield-bench-statistical-evidence/1",
        "verdict": cmp.headline(),
        "gate": gate_json,
        "surface": cmp.rows.first().map(|r| r.key.clone()).unwrap_or_default(),
        "tests_performed": tests,
        "operations_compared": cmp.rows.len(),
        "comparison": json!({
            "latest": latest.map(run_identity),
            "previous": previous.map(run_identity),
            "independence": format!("{:?}", cmp.independence),
            "independence_detail": cmp.independence.reason(),
        }),
        "claim": claim,
        "operations": operations,
    })
}

/// Identity of a run, for citing it in another artifact.
pub fn run_identity(run: &crate::model::BenchRun) -> Value {
    json!({
        "source_path": run.source_path,
        "run_id": run.run_id,
        "source_sha256": run.source_sha256,
        "measurement_id": run.measurement_id,
        "parent_sha256": run.parent_sha256,
        "captured_unix": run.capture_unix,
        "rows": run.rows.len(),
        "source_format": run.source_format,
    })
}

/// Environment fields the artifacts never stated. Listed rather than filled in,
/// because an absent fact is UNKNOWN and must read as UNKNOWN.
fn unknown_fields(f: &crate::parse::EnvironmentFacts) -> Vec<Value> {
    let table: [(&str, bool); 10] = [
        ("cpu_model", f.cpu.is_none()),
        ("arch", f.arch.is_none()),
        ("os", f.os.is_none()),
        ("compiler", f.compiler.is_none()),
        ("compiler_version", f.compiler_version.is_none()),
        ("optimization", f.optimization.is_none()),
        ("openssl_version", f.openssl_version.is_none()),
        ("threads", f.threads.is_none()),
        ("samples_per_benchmark", f.samples.is_none()),
        ("warmup", f.warmup.is_none()),
    ];
    table
        .iter()
        .filter(|(_, unknown)| *unknown)
        .map(|(field, _)| Value::String(field.to_string()))
        .collect()
}

/// Everything needed to judge whether two runs may be compared at all: what was
/// measured, on what machine, with what toolchain, and what each artifact is.
pub fn run_manifest_json(
    runs: &[crate::model::BenchRun],
    latest: Option<&crate::model::BenchRun>,
    previous: Option<&crate::model::BenchRun>,
    facts: &crate::parse::EnvironmentFacts,
) -> Value {
    let env = latest
        .map(|r| &r.provenance)
        .or_else(|| previous.map(|r| &r.provenance));
    let (difference, caveat) = match (latest, previous) {
        (Some(a), Some(b)) => {
            let d = a.provenance.differences(&b.provenance);
            if d.is_empty() {
                (Value::Null, Value::Null)
            } else {
                (
                    json!(d),
                    Value::String(
                        "the two runs were captured in materially different environments; a difference between them may reflect the environment rather than the code"
                            .to_string(),
                    ),
                )
            }
        }
        _ => (Value::Null, Value::Null),
    };
    json!({
        "schema": "qshield-bench-run-manifest/1",
        "latest": latest.map(run_identity),
        "previous": previous.map(run_identity),
        "environment": json!({
            "cpu_model": facts.cpu,
            "arch": facts.arch,
            "os": facts.os,
            "compiler": facts.compiler,
            "compiler_version": facts.compiler_version,
            "optimization": facts.optimization,
            "openssl_version": facts.openssl_version,
            "framework": facts.framework,
            "threads": facts.threads,
            "samples_per_benchmark": facts.samples,
            "warmup": facts.warmup,
        }),
        "environment_unknown_fields": unknown_fields(facts),
        "environment_previous_unused": match env {
            Some(p) => json!({
                "cpu_model": p.cpu,
                "arch": p.arch,
                "os": p.os,
                "compiler": p.compiler,
                "compiler_version": p.compiler_version,
                "optimization": p.optimization,
                "openssl_version": p.openssl_version,
                "crypto_library_version": p.crypto_library_version,
                "framework": p.framework,
                "threads": p.threads,
                "samples_per_benchmark": p.samples,
                "warmup": p.warmup,
                "profile": p.profile,
            }),
            None => Value::Null,
        },
        "environment_differences": difference,
        "comparison_caveat": caveat,
        "runs": runs.iter().map(run_identity).collect::<Vec<_>>(),
    })
}

fn row_json(r: &crate::model::BenchRow) -> Value {
    json!({
        "division": r.division,
        "benchmark": r.benchmark,
        "operation": r.operation,
        "class": r.class.label(),
        "post_quantum": r.class.is_post_quantum(),
        "samples": r.samples,
        "median_us": num(r.median_us),
        "p95_us": num(r.p95_us),
        "mean_us": num(r.mean_us),
        "stddev_us": num(r.stddev_us),
        "ci95_low_us": num(r.ci95_low_us),
        "ci95_high_us": num(r.ci95_high_us),
        "throughput_ops_s": num(r.throughput_ops_s),
        "derived_ops_s_from_median": num(r.derived_throughput_from_median()),
    })
}

pub fn run_json(run: &BenchRun) -> Value {
    json!({
        "run_id": run.identity(),
        "source_path": run.source_path,
        "source_sha256": run.source_sha256,
        "source_format": run.source_format,
        "modified_unix": run.modified_unix,
        "ingested_unix": run.ingested_unix,
        "provenance": {
            "cpu": run.provenance.cpu,
            "os": run.provenance.os,
            "arch": run.provenance.arch,
            "compiler": run.provenance.compiler,
            "openssl_version": run.provenance.openssl_version,
            "rustc_version": run.provenance.rustc_version,
            "profile": run.provenance.profile,
            "warmup": run.provenance.warmup,
            "threads": run.provenance.threads,
        },
        "row_count": run.rows.len(),
        "warnings": run.warnings,
        "rows": run.rows.iter().map(row_json).collect::<Vec<_>>(),
    })
}

pub fn delta_json(d: &Delta) -> Value {
    json!({
        "previous": num(d.previous),
        "current": num(d.current),
        "absolute": num(d.absolute),
        "percent": num(d.percent),
    })
}

pub fn comparison_row_json(r: &RowComparison) -> Value {
    json!({
        "key": r.key,
        "class": r.class,
        "operation": r.operation,
        "median": delta_json(&r.median),
        "p95": delta_json(&r.p95),
        "throughput": delta_json(&r.throughput),
        "verdict": r.verdict.label(),
        "welch_t": r.welch.as_ref().map(|w| round4(w.t)),
        "welch_dof": r.welch.as_ref().map(|w| round4(w.dof)),
        "p_value": r.welch.as_ref().and_then(|w| w.p_value).map(round4),
        "samples_previous": r.samples_previous,
        "samples_current": r.samples_current,
        "samples_changed": r.samples_changed,
        "rationale": r.rationale,
    })
}

pub fn history_json(runs: &[BenchRun]) -> Value {
    let mut sorted = runs.to_vec();
    sorted.sort_by(|a, b| a.modified_unix.cmp(&b.modified_unix));
    json!({
        "schema": "qshield-bench-history/1",
        "generated_unix": crate::ingest::now_unix(),
        "run_count": sorted.len(),
        "note": "Append-only record of every ingested run. Historical runs are never rewritten or removed.",
        "runs": sorted.iter().map(run_json).collect::<Vec<_>>(),
    })
}

/// Comparison CSV. One row per (algorithm, operation, view) where view is
/// latest-vs-previous or latest-vs-baseline. Columns are fixed so spreadsheets
/// and the dashboard agree.
pub const CSV_HEADER: &str = "view,division,benchmark,operation,class,previous_median_us,current_median_us,median_delta_us,median_delta_pct,previous_p95_us,current_p95_us,p95_delta_us,p95_delta_pct,previous_ops_s,current_ops_s,ops_delta_pct,samples_previous,samples_current,verdict,welch_t,welch_dof,p_value,rationale";

pub fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn csv_num(v: Option<f64>) -> String {
    match v {
        Some(x) if x.is_finite() => format!("{x:.4}"),
        _ => "UNKNOWN".to_string(),
    }
}

pub fn comparison_csv(view: &str, rows: &[RowComparison]) -> String {
    let mut out = String::from(CSV_HEADER);
    out.push('\n');
    for r in rows {
        let (division, benchmark, operation) = split_key(&r.key);
        let cells = [
            csv_escape(view),
            csv_escape(&division),
            csv_escape(&benchmark),
            csv_escape(&operation),
            csv_escape(r.class),
            csv_num(r.median.previous),
            csv_num(r.median.current),
            csv_num(r.median.absolute),
            csv_num(r.median.percent),
            csv_num(r.p95.previous),
            csv_num(r.p95.current),
            csv_num(r.p95.absolute),
            csv_num(r.p95.percent),
            csv_num(r.throughput.previous),
            csv_num(r.throughput.current),
            csv_num(r.throughput.percent),
            r.samples_previous.to_string(),
            r.samples_current.to_string(),
            csv_escape(r.verdict.label()),
            csv_num(r.welch.as_ref().map(|w| w.t)),
            csv_num(r.welch.as_ref().map(|w| w.dof)),
            csv_num(r.welch.as_ref().and_then(|w| w.p_value)),
            csv_escape(&r.rationale),
        ];
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    out
}

pub fn split_key(key: &str) -> (String, String, String) {
    let parts: Vec<&str> = key.split('/').collect();
    match parts.len() {
        3 => (parts[0].into(), parts[1].into(), parts[2].into()),
        _ => ("UNKNOWN".into(), key.into(), "UNKNOWN".into()),
    }
}

fn check_json(c: &Check) -> Value {
    json!({
        "name": c.name,
        "severity": match c.severity { Severity::Pass => "pass", Severity::Warn => "warn", Severity::Fail => "fail" },
        "detail": c.detail,
    })
}

pub fn validation_json(run: &BenchRun, v: &crate::stats::RunValidation) -> Value {
    json!({
        "schema": "qshield-bench-validation/1",
        "generated_unix": crate::ingest::now_unix(),
        "run_id": run.identity(),
        "source_sha256": run.source_sha256,
        "reliability": v.reliability.label(),
        "checks": v.checks.iter().map(check_json).collect::<Vec<_>>(),
        "rows": v.rows.iter().map(|r| json!({
            "key": r.key,
            "class": r.class,
            "consistent": r.consistent,
            "contaminated": r.contaminated,
            "variability_cv": r.variability.map(round4),
            "outliers": r.outliers,
            "checks": r.checks.iter().map(check_json).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "methodology": {
            "confidence_interval": "mean +/- 1.96*stddev/sqrt(n), computed by qshield-bench around the MEAN",
            "median_in_ci": "reported when the median falls outside the CI; legitimate for skewed/long-tailed distributions",
            "throughput": "expected = 1e6/median_us; the harness derives ops/s from the mean, so divergence is flagged, never corrected",
            "outliers": "p95/median >= 4 or stddev/mean >= 1",
            "high_variability": "coefficient of variation >= 0.30",
        },
    })
}

pub fn trends_json(history: &[BenchRun]) -> Value {
    let mut series: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut ordered = history.to_vec();
    ordered.sort_by_key(|r| r.modified_unix);
    for run in &ordered {
        for row in &run.rows {
            series.entry(row.key()).or_default().push(json!({
                "source_path": run.source_path,
                "modified_unix": run.modified_unix,
                "class": row.class.label(),
                "median_us": num(row.median_us),
                "p95_us": num(row.p95_us),
                "samples": row.samples,
            }));
        }
    }
    json!({
        "schema": "qshield-bench-trends/1",
        "generated_unix": crate::ingest::now_unix(),
        "series_count": series.len(),
        "note": "Per-(algorithm, operation) medians in run order. Fewer than three points is not a trend.",
        "series": series,
    })
}

/// Baseline comparison: latest run against the earliest recorded runs.
pub fn baseline_rows(
    latest: &BenchRun,
    history: &[BenchRun],
    gate: GateConfig,
) -> Vec<RowComparison> {
    let mut older: Vec<&BenchRun> = history
        .iter()
        .filter(|r| {
            r.modified_unix < latest.modified_unix
                || (r.modified_unix == latest.modified_unix
                    && r.source_sha256 != latest.source_sha256)
        })
        .collect();
    older.sort_by_key(|r| r.modified_unix);
    let Some(base) = older.first().copied() else {
        return Vec::new();
    };
    latest
        .rows
        .iter()
        .filter_map(|cur| {
            base.row(&cur.key())
                .map(|prev| crate::stats::compare_rows(prev, cur, gate))
        })
        .collect()
}

pub fn class_summary(runs: &[BenchRun]) -> Value {
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for run in runs {
        for row in &run.rows {
            *counts.entry(row.class.label()).or_insert(0) += 1;
        }
    }
    json!(counts)
}

pub fn unclassified_names(rows: &[crate::model::BenchRow]) -> Vec<String> {
    rows.iter()
        .filter(|r| r.class == AlgorithmClass::Unclassified)
        .map(|r| r.benchmark.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}
