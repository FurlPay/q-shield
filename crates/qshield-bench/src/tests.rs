//! Automated tests for the benchmark intelligence pipeline.
//!
//! Organised by the property being protected, not by module:
//! parsing, statistics, comparison, ingestion, duplicate detection,
//! interrupted files, and the end-to-end acceptance path.

use std::fs;
use std::path::PathBuf;

use crate::ingest::{self, IngestIndex, IngestOutcome};
use crate::model::{AlgorithmClass, BenchRow, classify};
use crate::parse::{self, BenchFormat, ParseOutcome};
use crate::stats::{self, GateConfig, Severity, Verdict};
use crate::watch::{Alert, Engine, PersistentState, compare};

// ---------------------------------------------------------------- fixtures ----

fn tempdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "qshield-bench-test-{tag}-{}-{}",
        std::process::id(),
        crate::ingest::now_unix()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn cpp_capture(median_44_verify: f64) -> String {
    format!(
        concat!(
            "C++20 Statistical Suite Complete (OpenSSL 3.5.5 27 Jan 2026, Peak RSS = 9472 KB, N >= 30)\n\n",
            "| C++20 Benchmark | Op | N | Median (us) | P95 (us) | 95% CI (us) | Ops/sec |\n",
            "|---|---|---:|---:|---:|---|---:|\n",
            "| C++ ML-DSA-44 | verify | 50 | {m} | 149.3 | [126.5, 134.5] | 7663.6 |\n",
            "| C++ ML-DSA-65 | verify | 50 | 191.3 | 215.9 | [191.6, 200.7] | 5097.5 |\n"
        ),
        m = median_44_verify
    )
}

fn rust_capture() -> String {
    let mut s =
        String::from("FurlPay Q-SHIELD Rust Global Benchmark Complete (N >= 30 samples/bench)\n\n");
    s.push_str(
        "| Division | Benchmark | Op | N | Median (us) | P95 (us) | 95% CI (us) | Ops/sec |\n",
    );
    s.push_str("|---|---|---|---:|---:|---:|---|---:|\n");
    s.push_str("| Q-SHIELD-PQC | Rust ML-KEM-768 | decap | 40 | 128.3 | 181.5 | [125.5, 131.1] | 7794.2 |\n");
    s.push_str("| Q-SHIELD-PQC | Rust SLH-DSA-SHA2-128f | verify | 40 | 934.5 | 997.9 | [934.6, 997.9] | 1070.1 |\n");
    s
}

fn global_results() -> String {
    serde_json::to_string(&crate::demo::synthetic_run("test", 7, 40, 1.0)).expect("json")
}

fn json_dataset() -> String {
    serde_json::to_string(&serde_json::json!({
        "dataset": "unit-test",
        "results": [
            {"division": "Q-SHIELD-FIN", "benchmark": "ML-DSA-65+Merkle-WOTS+ (H=8)",
             "operation": "authorize_withdrawal", "n_samples": 40, "median_us": 1701.6,
             "p95_us": 4382.1, "ci95_us": "[1649.3, 2485.2]", "throughput_ops_s": 483.7}
        ]
    }))
    .expect("json")
}

fn multi_run_dataset() -> String {
    serde_json::to_string(&serde_json::json!({
        "dataset": "unit-test-runs",
        "samples_per_run": 50,
        "results": [
            {"benchmark": "C++ ECDSA secp256k1", "operation": "verify", "runs_us": [375.3, 372.4]},
            {"benchmark": "C++ ML-DSA-65", "operation": "sign", "runs_us": [732.6, 1071.4]}
        ]
    }))
    .expect("json")
}

fn find_row<'a>(run: &'a crate::parse::ParsedRun, key: &str) -> Option<&'a BenchRow> {
    run.rows.iter().find(|r| r.key() == key)
}

fn row(median: f64, p95: f64, samples: u32, sd: Option<f64>) -> BenchRow {
    BenchRow {
        run_index: None,
        min_us: None,
        max_us: None,
        run_id: Some("fixture".into()),
        raw_samples_us: None,
        division: "Q-SHIELD-PQC".into(),
        benchmark: "Rust ML-DSA-65".into(),
        operation: "sign".into(),
        class: classify("Rust ML-DSA-65"),
        samples,
        median_us: Some(median),
        p95_us: Some(p95),
        mean_us: Some(median),
        stddev_us: sd,
        ci95_low_us: sd.map(|s| median - s),
        ci95_high_us: sd.map(|s| median + s),
        throughput_ops_s: Some(1_000_000.0 / median),
    }
}

// ------------------------------------------------------------- classification ----

#[test]
fn classification_covers_the_required_families() {
    let cases: &[(&str, AlgorithmClass)] = &[
        ("ECDSA secp256k1", AlgorithmClass::ClassicalEcdsa),
        ("C++ ECDSA secp256k1", AlgorithmClass::ClassicalEcdsa),
        ("Ed25519", AlgorithmClass::ClassicalEd25519),
        ("C++ Ed25519", AlgorithmClass::ClassicalEd25519),
        ("ML-DSA-44", AlgorithmClass::LatticeSignatureMlDsa),
        ("Rust ML-DSA-87", AlgorithmClass::LatticeSignatureMlDsa),
        ("SLH-DSA-SHA2-128f", AlgorithmClass::HashSignatureSlhDsa),
        ("SPHINCS+", AlgorithmClass::HashSignatureSlhDsa),
        ("ML-KEM-768", AlgorithmClass::PostQuantumKemMlKem),
        ("X25519MLKEM768", AlgorithmClass::HybridKeyExchange),
        ("Falcon-512", AlgorithmClass::Unclassified),
    ];
    for (name, expected) in cases {
        assert_eq!(&classify(name), expected, "classification of {name}");
    }
    assert!(AlgorithmClass::LatticeSignatureMlDsa.is_post_quantum());
    assert!(AlgorithmClass::HybridKeyExchange.is_post_quantum());
    assert!(!AlgorithmClass::ClassicalEcdsa.is_post_quantum());
    // An unknown algorithm is still ingested, never silently dropped.
    assert_eq!(classify("Falcon-512").label(), "unclassified");
}

// ------------------------------------------------------------------- parsing ----

#[test]
fn parses_cpp_markdown_table() {
    let outcome = parse::parse(cpp_capture(124.7).as_bytes());
    let ParseOutcome::Complete(run) = outcome else {
        panic!("expected a complete parse, got {outcome:?}");
    };
    assert_eq!(run.format, BenchFormat::CppMarkdownTable);
    assert_eq!(run.rows.len(), 2);
    let r = find_row(&run, "Q-SHIELD-CPP/C++ ML-DSA-44/verify").expect("ML-DSA-44 verify row");
    assert_eq!(r.samples, 50);
    assert_eq!(r.median_us, Some(124.7));
    assert_eq!(r.p95_us, Some(149.3));
    assert_eq!(r.ci95_low_us, Some(126.5));
    assert_eq!(r.ci95_high_us, Some(134.5));
    assert_eq!(r.throughput_ops_s, Some(7663.6));
    // The C++ harness reports no mean or stddev. They must stay absent.
    assert_eq!(r.mean_us, None);
    assert_eq!(r.stddev_us, None);
    assert_eq!(
        run.provenance.openssl_version.as_deref(),
        Some("OpenSSL 3.5.5 27 Jan 2026")
    );
}

#[test]
fn parses_rust_stdout_table_without_inventing_mean_or_sigma() {
    let outcome = parse::parse(rust_capture().as_bytes());
    let ParseOutcome::Complete(run) = outcome else {
        panic!("expected a complete parse, got {outcome:?}");
    };
    assert_eq!(run.format, BenchFormat::RustMarkdownTable);
    assert_eq!(run.rows.len(), 2);
    let r = find_row(&run, "Q-SHIELD-PQC/Rust ML-KEM-768/decap").expect("ML-KEM-768 decap");
    assert_eq!(r.median_us, Some(128.3));
    assert_eq!(
        r.stddev_us, None,
        "the Rust table carries no stddev; it must not be fabricated"
    );
    assert_eq!(r.class, AlgorithmClass::PostQuantumKemMlKem);
}

#[test]
fn parses_json_and_dataset_shapes() {
    for (name, text, expected_rows, format) in [
        (
            "global_results",
            global_results(),
            5,
            BenchFormat::RustJsonGlobalResults,
        ),
        ("dataset", json_dataset(), 1, BenchFormat::DatasetResults),
        (
            "multi-run",
            multi_run_dataset(),
            4,
            BenchFormat::DatasetRuns,
        ),
    ] {
        match parse::parse(text.as_bytes()) {
            ParseOutcome::Complete(run) => {
                assert_eq!(run.format, format, "format of {name}");
                assert_eq!(run.rows.len(), expected_rows, "row count of {name}");
                for r in &run.rows {
                    assert!(r.median_us.is_some(), "{name} row without median");
                    assert!(r.samples > 0, "{name} row without samples");
                }
            }
            other => panic!("{name} did not parse: {other:?}"),
        }
    }
}

#[test]
fn cross_run_dataset_preserves_every_run_and_flags_non_independence() {
    let ParseOutcome::Complete(run) = parse::parse(multi_run_dataset().as_bytes()) else {
        panic!("multi-run dataset did not parse");
    };
    let verify: Vec<&BenchRow> = run
        .rows
        .iter()
        .filter(|r| r.operation == "verify")
        .collect();
    assert_eq!(verify.len(), 2, "both runs must survive ingestion");
    assert_eq!(verify[0].median_us, Some(375.3));
    assert_eq!(verify[1].median_us, Some(372.4));
    assert_eq!(verify[0].run_index, Some(0));
    assert_eq!(verify[1].run_index, Some(1));
    assert_eq!(verify[0].samples, 50, "samples come from samples_per_run");
    assert!(
        run.warnings
            .iter()
            .any(|w| w.contains("not pooled samples")),
        "pooling independent runs into one N must be flagged, not assumed"
    );
}

#[test]
fn utf16le_capture_is_decoded_not_read_as_garbage() {
    let text = cpp_capture(124.7);
    let mut bytes = vec![0xFF, 0xFE];
    for u in text.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    match parse::parse(&bytes) {
        ParseOutcome::Complete(run) => {
            assert_eq!(run.rows.len(), 2);
            assert_eq!(
                find_row(&run, "Q-SHIELD-CPP/C++ ML-DSA-44/verify").map(|r| r.median_us),
                Some(Some(124.7))
            );
        }
        other => panic!("UTF-16LE capture did not parse: {other:?}"),
    }
}

#[test]
fn non_benchmark_files_are_classified_not_called_corrupt() {
    for text in [
        "{\n  \"dataset\": \"summary\",\n  \"note\": \"analysis output\"\n}",
        "# Just a report\n\nNothing to see here.\n",
    ] {
        match parse::parse(text.as_bytes()) {
            ParseOutcome::NotBenchmarks { .. } => {}
            other => panic!("expected NotBenchmarks for {text:.30}, got {other:?}"),
        }
    }
}

// ----------------------------------------------------------------- interrupted ----

#[test]
fn truncated_capture_is_rejected_not_partially_accepted() {
    let full = cpp_capture(124.7);
    let mut accepted = 0;
    let mut rejected = 0;
    for cut in 1..full.len() {
        match parse::parse(&full.as_bytes()[..cut]) {
            ParseOutcome::Complete(run) => {
                accepted += 1;
                // A prefix may legitimately contain whole rows; what must never
                // happen is a row that is not in the original file.
                for r in &run.rows {
                    assert!(
                        full.contains(&format!("{}", r.median_us.unwrap_or(f64::NAN))),
                        "truncated parse invented a measurement: {r:?}"
                    );
                }
            }
            ParseOutcome::Rejected { .. } | ParseOutcome::NotBenchmarks { .. } => rejected += 1,
        }
    }
    assert!(rejected > 0, "no truncation was rejected at all");
    assert!(
        accepted > 0,
        "every prefix was rejected; the test is vacuous"
    );
}

#[test]
fn empty_and_whitespace_files_are_rejected_with_a_reason() {
    for (bytes, why) in [(&b""[..], "empty"), (&b"   \n\t \r\n"[..], "whitespace")] {
        match parse::parse(bytes) {
            ParseOutcome::Rejected { reason } => assert!(!reason.is_empty(), "{why}: empty reason"),
            other => panic!("{why} file should be rejected, got {other:?}"),
        }
    }
}

#[test]
fn half_written_json_is_rejected() {
    let full = global_results();
    let half = &full.as_bytes()[..full.len() / 2];
    match parse::parse(half) {
        ParseOutcome::Rejected { reason } => assert!(
            reason.contains("JSON") || reason.contains("json"),
            "{reason}"
        ),
        other => panic!("truncated JSON must be rejected, got {other:?}"),
    }
}

// ------------------------------------------------------------- statistics/CI ----

#[test]
fn confidence_interval_check_flags_median_outside_ci() {
    // CI is centred on the mean; when median != mean the median may fall
    // outside. That is a documented property, so it must be reported at
    // WARN level and never silently corrected.
    let mut r = row(100.0, 150.0, 40, Some(5.0));
    r.mean_us = Some(120.0);
    r.ci95_low_us = Some(118.0);
    r.ci95_high_us = Some(122.0);
    let v = stats::validate_row(&r, r.derived_throughput_from_median());
    let check = v
        .checks
        .iter()
        .find(|c| c.name == "median_in_ci")
        .expect("median_in_ci check");
    assert_eq!(check.severity, Severity::Warn);
    // The source values are untouched by validation.
    assert_eq!(r.median_us, Some(100.0));
    assert_eq!(r.ci95_low_us, Some(118.0));
}

#[test]
fn inverted_confidence_interval_is_a_hard_failure() {
    let mut r = row(100.0, 150.0, 40, Some(5.0));
    r.ci95_low_us = Some(120.0);
    r.ci95_high_us = Some(80.0);
    let v = stats::validate_row(&r, r.derived_throughput_from_median());
    assert!(
        v.contaminated,
        "inverted CI must mark the row self-contradictory"
    );
    assert!(
        v.checks
            .iter()
            .any(|c| c.name == "ci_ordering" && c.severity == Severity::Fail)
    );
}

#[test]
fn throughput_is_recomputed_from_median_and_disagreement_is_flagged_not_corrected() {
    // median 100 us => 10_000 ops/s exactly.
    let mut honest = row(100.0, 150.0, 40, Some(5.0));
    honest.throughput_ops_s = Some(10_000.0);
    let v = stats::validate_row(&honest, honest.derived_throughput_from_median());
    assert!(
        !v.checks
            .iter()
            .any(|c| c.name == "throughput" && c.severity != Severity::Pass),
        "consistent throughput must not be flagged: {:?}",
        v.checks
    );
    let reported = 9_000.0;
    let mut wrong = row(100.0, 150.0, 40, Some(5.0));
    wrong.throughput_ops_s = Some(reported);
    let v = stats::validate_row(&wrong, wrong.derived_throughput_from_median());
    let check = v
        .checks
        .iter()
        .find(|c| c.name == "throughput")
        .expect("throughput check");
    assert!(
        check.severity != Severity::Pass,
        "10% disagreement must be flagged: {check:?}"
    );
    assert_eq!(
        wrong.throughput_ops_s,
        Some(reported),
        "the reported value must not be overwritten"
    );
    assert_eq!(
        wrong.median_us,
        Some(100.0),
        "the source median must not be touched"
    );
}

#[test]
fn p95_below_median_is_inconsistent() {
    let r = row(200.0, 150.0, 40, Some(5.0));
    let v = stats::validate_row(&r, r.derived_throughput_from_median());
    assert!(
        v.checks
            .iter()
            .any(|c| c.name == "p95_ordering" && c.severity == Severity::Fail)
    );
    assert!(v.contaminated);
}

#[test]
fn outlier_and_variability_flags_are_raised_from_the_data() {
    let wild = row(100.0, 900.0, 40, Some(400.0));
    let v = stats::validate_row(&wild, wild.derived_throughput_from_median());
    assert!(
        !v.outliers.is_empty(),
        "p95 9x the median and CV 4.0 is an outlier"
    );
    let hv = v
        .checks
        .iter()
        .find(|c| c.name == "variability")
        .expect("variability check");
    assert_eq!(hv.severity, Severity::Warn);
    let calm = row(100.0, 110.0, 40, Some(3.0));
    assert!(
        stats::validate_row(&calm, calm.derived_throughput_from_median())
            .outliers
            .is_empty()
    );
}

// ------------------------------------------------------- regression detection ----

#[test]
fn large_consistent_change_is_a_confirmed_regression() {
    let previous = row(1000.0, 1400.0, 40, Some(80.0));
    let current = row(1300.0, 1800.0, 40, Some(90.0));
    let cmp = stats::compare_rows(&previous, &current, GateConfig::default());
    assert_eq!(cmp.verdict, Verdict::Regression, "{}", cmp.rationale);
    assert!(
        cmp.rationale.contains("Welch"),
        "rationale must name the test: {}",
        cmp.rationale
    );
}

#[test]
fn noise_that_looks_large_does_not_raise_a_confirmed_regression() {
    // 10% slower, but the spread is so wide that the difference is noise.
    let previous = row(1000.0, 1400.0, 40, Some(400.0));
    let current = row(1100.0, 1500.0, 40, Some(420.0));
    let cmp = stats::compare_rows(&previous, &current, GateConfig::default());
    assert!(
        !cmp.verdict.is_confirmed_regression(),
        "noise must not be a confirmed regression (verdict {:?})",
        cmp.verdict
    );
    assert_eq!(cmp.verdict, Verdict::Inconclusive, "{}", cmp.rationale);
}

#[test]
fn tiny_difference_is_negligible_even_when_statistically_significant() {
    // A difference that is statistically indicated but only 1%: below the practical-effect floor.
    let previous = row(1000.0, 1400.0, 40, Some(1.0));
    let current = row(1010.0, 1410.0, 40, Some(1.0));
    let cmp = stats::compare_rows(&previous, &current, GateConfig::default());
    // NO_SIGNIFICANT_CHANGE is legitimate here: a test really ran (stddev is
    // present) and the effect is below the practical floor.
    assert_eq!(
        cmp.verdict,
        Verdict::NoSignificantChange,
        "{}",
        cmp.rationale
    );
}

#[test]
fn missing_standard_deviation_can_never_confirm_a_regression() {
    let previous = row(1000.0, 1400.0, 40, None);
    let current = row(2000.0, 2800.0, 40, None);
    let cmp = stats::compare_rows(&previous, &current, GateConfig::default());
    assert_eq!(cmp.verdict, Verdict::InsufficientData, "{}", cmp.rationale);
    assert!(cmp.welch.is_none());
    assert!(cmp.rationale.contains("PRELIMINARY"));
    assert!(!cmp.statistical_status.test_performed());
}

#[test]
fn changed_sample_count_downgrades_any_finding_to_preliminary() {
    let previous = row(1000.0, 1400.0, 40, Some(50.0));
    let current = row(1400.0, 1900.0, 200, Some(50.0));
    let cmp = stats::compare_rows(&previous, &current, GateConfig::default());
    assert!(cmp.samples_changed);
    assert_eq!(cmp.verdict, Verdict::Inconclusive, "{}", cmp.rationale);
    assert!(
        cmp.rationale.contains("sample counts differ"),
        "{}",
        cmp.rationale
    );
}

// ---------------------------------------------------- ingest and duplicates ----

#[test]
fn duplicate_content_is_detected_by_sha256_and_by_run_identity() {
    let dir = tempdir("dup");
    let text = global_results();
    let a = dir.join("a-bench.json");
    let b = dir.join("a-bench-copy.json");
    fs::write(&a, &text).expect("write a");
    fs::write(&b, &text).expect("write b");
    let mut index = IngestIndex::default();
    let first = ingest::ingest_file(&a, &mut index, 1, None);
    assert!(
        matches!(first, IngestOutcome::Ingested(_)),
        "first ingest: {first:?}"
    );
    let again = ingest::ingest_file(&a, &mut index, 2, None);
    assert!(
        matches!(again, IngestOutcome::Duplicate { .. }),
        "same file twice: {again:?}"
    );
    let copy = ingest::ingest_file(&b, &mut index, 3, None);
    assert!(
        matches!(copy, IngestOutcome::Duplicate { .. }),
        "same bytes, new name: {copy:?}"
    );
    // A reused run identity is also a duplicate even when bytes differ.
    let mut index2 = IngestIndex::default();
    let _ = ingest::ingest_file(&a, &mut index2, 4, Some("run-42".into()));
    let other = dir.join("a-bench-other.json");
    fs::write(&other, text.replace("\"seed\": 7", "\"seed\": 8")).expect("write other");
    let by_id = ingest::ingest_file(&other, &mut index2, 5, Some("run-42".into()));
    assert!(
        matches!(by_id, IngestOutcome::Duplicate { .. }),
        "reused run id: {by_id:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_complete_refuses_a_short_read() {
    let dir = tempdir("short");
    let p = dir.join("bench.txt");
    fs::write(&p, cpp_capture(1.0)).expect("write");
    let ok = ingest::read_complete(&p).expect("complete read");
    assert!(!ok.is_empty());
    let missing = ingest::read_complete(&dir.join("nope.txt"));
    assert!(
        missing.is_err(),
        "a missing file must be an error, not an empty read"
    );
    let _ = fs::remove_dir_all(&dir);
}

// ------------------------------------------- monitoring and acceptance path ----

#[test]
fn newly_generated_file_is_detected_parsed_validated_compared_and_reported() {
    // The acceptance criterion, executed exactly as an operator would meet it:
    // drop a file into the watched directory and run one scan. No manual data
    // entry, no manual comparison values, no second command.
    let dir = tempdir("accept");
    let watched = dir.join("runs");
    let output = dir.join("out");
    fs::create_dir_all(&watched).expect("watched dir");

    fs::write(watched.join("bench-run-1.txt"), cpp_capture(124.7)).expect("write run 1");
    // Give run 1 an older timestamp so the second file is unambiguously newer.
    let mut engine = Engine::new(&watched, &output);
    let first = engine.scan_once().expect("first scan");
    assert_eq!(first.new_runs.len(), 1, "{first:?}");
    assert!(output.join("benchmark-history.json").exists());

    // A second scan with nothing new must be a no-op.
    let idle = engine.scan_once().expect("idle scan");
    assert!(
        !idle.changed,
        "unchanged directory must not rewrite outputs: {idle:?}"
    );
    assert!(idle.new_runs.is_empty());

    // Now the operator drops in a slower run.
    let second_path = watched.join("bench-run-2.txt");
    fs::write(&second_path, cpp_capture(160.0)).expect("write run 2");
    let second = engine.scan_once().expect("second scan");
    assert_eq!(
        second.new_runs.len(),
        1,
        "the new file must be picked up automatically: {second:?}"
    );
    assert!(second.changed);

    let history: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(output.join("benchmark-history.json")).expect("history"),
    )
    .expect("history json");
    assert_eq!(
        history["run_count"], 2,
        "both runs must be preserved: {history}"
    );

    let csv = fs::read_to_string(output.join("benchmark-comparison.csv")).expect("csv");
    assert!(csv.starts_with(crate::report::CSV_HEADER));
    assert!(
        csv.contains("latest_vs_previous"),
        "the comparison row must exist: {csv}"
    );
    let slower_row = csv
        .lines()
        .find(|l| l.contains("C++ ML-DSA-44") && l.starts_with("latest_vs_previous"))
        .expect("ML-DSA-44 comparison row");
    assert!(
        slower_row.contains("124.7") && slower_row.contains("160"),
        "{slower_row}"
    );

    let report = fs::read_to_string(output.join("benchmark-report.md")).expect("report");
    assert!(
        report.contains("bench-run-2.txt"),
        "the report must name the newest run"
    );
    assert!(
        report.contains("Evidence basis:"),
        "the report must state the verdict basis"
    );

    let dashboard = fs::read_to_string(output.join("dashboard.html")).expect("dashboard");
    assert!(dashboard.contains("bench-run-2.txt") || dashboard.contains("Latest run"));
    assert!(
        dashboard.contains("ML-DSA-44"),
        "the dashboard must show the compared operation"
    );

    let validation: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(output.join("benchmark-validation.json")).expect("validation"),
    )
    .expect("validation json");
    assert!(validation["reliability"].is_string());
    assert!(validation["rows"].as_array().is_some_and(|a| a.len() == 2));

    let trends: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(output.join("performance-trends.json")).expect("trends"),
    )
    .expect("trends json");
    assert!(trends["series"].is_object());

    // State must survive a restart without re-ingesting.
    let state = PersistentState::load(&output);
    assert_eq!(state.runs.len(), 2);
    let mut reopened = Engine::new(&watched, &output);
    let after_restart = reopened.scan_once().expect("scan after restart");
    assert!(
        after_restart.new_runs.is_empty(),
        "restart must not re-ingest: {after_restart:?}"
    );
    assert_eq!(reopened.state.runs.len(), 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn confirmed_regression_raises_an_alert_and_preliminary_does_not_cry_wolf() {
    let dir = tempdir("alerts");
    let watched = dir.join("runs");
    let output = dir.join("out");
    fs::create_dir_all(&watched).expect("watched dir");

    let baseline = crate::demo::synthetic_run("baseline", 1, 400, 1.0);
    fs::write(
        watched.join("a-bench.json"),
        serde_json::to_string(&baseline).expect("json"),
    )
    .expect("write");
    let mut engine = Engine::new(&watched, &output);
    let _ = engine.scan_once().expect("baseline scan");

    let regressed = crate::demo::synthetic_run("regressed", 2, 400, 3.0);
    fs::write(
        watched.join("b-bench.json"),
        serde_json::to_string(&regressed).expect("json"),
    )
    .expect("write");
    let scan = engine.scan_once().expect("regressed scan");
    let regressions: Vec<&Alert> = scan
        .alerts
        .iter()
        .filter(|a| a.kind == "confirmed_regression")
        .collect();
    assert!(
        !regressions.is_empty(),
        "a 3x median increase must alert: {:?}",
        scan.alerts
    );
    assert!(regressions.iter().all(|a| a.severity == "critical"));
    assert!(regressions.iter().all(|a| a.detail.contains("Welch")));

    // Identical content is a duplicate, not a second observation.
    fs::write(
        watched.join("c-bench.json"),
        serde_json::to_string(&regressed).expect("json"),
    )
    .expect("write");
    let dup = engine.scan_once().expect("duplicate scan");
    assert_eq!(
        dup.new_runs.len(),
        0,
        "identical bytes must not be re-ingested: {dup:?}"
    );
    assert!(
        dup.alerts.iter().all(|a| a.kind != "confirmed_regression"),
        "a duplicate must not re-alert"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn corrupted_file_alerts_but_does_not_stop_ingestion_of_good_files() {
    let dir = tempdir("corrupt");
    let watched = dir.join("runs");
    let output = dir.join("out");
    fs::create_dir_all(&watched).expect("watched dir");
    fs::write(watched.join("good-bench.txt"), cpp_capture(124.7)).expect("good");
    fs::write(watched.join("bad-bench.txt"), "{\"benchmarks\": [\n").expect("bad");
    let mut engine = Engine::new(&watched, &output);
    let scan = engine.scan_once().expect("scan");
    assert_eq!(
        scan.new_runs.len(),
        1,
        "the good file must still ingest: {scan:?}"
    );
    assert!(
        scan.alerts
            .iter()
            .any(|a| a.kind == "corrupted_benchmark_data"),
        "a truncated capture must alert: {:?}",
        scan.alerts
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_operations_and_sample_changes_are_reported_between_runs() {
    let dir = tempdir("missing");
    let watched = dir.join("runs");
    let output = dir.join("out");
    fs::create_dir_all(&watched).expect("watched dir");

    fs::write(watched.join("run-1-bench.txt"), cpp_capture(124.7)).expect("run 1");
    let mut engine = Engine::new(&watched, &output);
    let _ = engine.scan_once().expect("first");

    // Same file, one fewer operation and a different N.
    let trimmed = cpp_capture(124.7)
        .lines()
        .filter(|l| !l.starts_with("| C++ ML-DSA-65"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("| 50 |", "| 80 |");
    fs::write(watched.join("run-2-bench.txt"), trimmed).expect("run 2");
    let scan = engine.scan_once().expect("second");
    let (latest, previous) = engine.state.latest_and_previous();
    let cmp = compare(
        latest.expect("latest"),
        previous.expect("previous"),
        GateConfig::default(),
    );
    assert!(
        cmp.missing.iter().any(|k| k.contains("ML-DSA-65")),
        "the dropped operation must be reported: {:?}",
        cmp.missing
    );
    assert!(
        scan.alerts.iter().any(|a| a.kind == "missing_operation"),
        "a missing operation must alert: {:?}",
        scan.alerts
    );
    assert!(
        scan.alerts.iter().any(|a| a.kind == "sample_count_changed"),
        "N 50 -> 80 must alert: {:?}",
        scan.alerts
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn raw_source_files_are_never_modified() {
    let dir = tempdir("readonly");
    let watched = dir.join("runs");
    let output = dir.join("out");
    fs::create_dir_all(&watched).expect("watched dir");
    let path = watched.join("bench-run.txt");
    let original = cpp_capture(124.7);
    fs::write(&path, &original).expect("write");
    let before = fs::metadata(&path)
        .expect("meta")
        .modified()
        .expect("mtime");
    let before_sha = ingest::sha256_hex(&fs::read(&path).expect("read"));

    let mut engine = Engine::new(&watched, &output);
    let _ = engine.scan_once().expect("scan");
    let _ = engine.scan_once().expect("second scan");

    assert_eq!(
        fs::read_to_string(&path).expect("reread"),
        original,
        "source bytes changed"
    );
    assert_eq!(
        ingest::sha256_hex(&fs::read(&path).expect("read")),
        before_sha
    );
    assert_eq!(
        fs::metadata(&path)
            .expect("meta")
            .modified()
            .expect("mtime"),
        before
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn every_cli_output_file_is_written_by_one_scan() {
    let dir = tempdir("outputs");
    let watched = dir.join("runs");
    let output = dir.join("out");
    fs::create_dir_all(&watched).expect("watched dir");
    fs::write(watched.join("a-bench.txt"), cpp_capture(1.0)).expect("write");
    let mut engine = Engine::new(&watched, &output);
    let _ = engine.scan_once().expect("scan");
    for name in crate::watch::OUTPUTS {
        let p = output.join(name);
        assert!(p.exists(), "{name} was not written");
        assert!(fs::metadata(&p).expect("meta").len() > 0, "{name} is empty");
    }
    // No temporary files left behind by the atomic writes.
    let leftovers: Vec<String> = fs::read_dir(&output)
        .expect("read out dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.contains(".tmp"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temporary files left behind: {leftovers:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// ================================ P0 statistical integrity =====================

/// The exact shape of `dataset-cpp-runs.json`: 24 operations x 2 independent runs,
/// summary statistics only, no P95, no CI, no throughput.
fn cpp_runs_dataset() -> String {
    let mut results = Vec::new();
    for i in 0..24 {
        results.push(serde_json::json!({
            "benchmark": format!("C++ Op {i}"),
            "operation": "verify",
            "runs_us": [375.3 + i as f64, 372.4 + i as f64],
            "median_us": 372.4 + i as f64,
            "absolute_spread_us": 2.9,
            "relative_spread_pct": 0.77,
        }));
    }
    serde_json::to_string(&serde_json::json!({
        "dataset": "cpp runs",
        "n_independent_runs": 2,
        "samples_per_run": 50,
        "results": results,
    }))
    .expect("json")
}

#[test]
fn forty_eight_record_dataset_parses_completely() {
    let out = parse::parse(cpp_runs_dataset().as_bytes());
    let ParseOutcome::Complete(run) = out else {
        panic!("must parse: {out:?}")
    };
    assert_eq!(run.rows.len(), 48, "24 operations x 2 runs");
    assert!(
        run.dropped_records.is_empty(),
        "nothing may be dropped: {:?}",
        run.dropped_records
    );
    // both independent runs are kept, distinguishable by index
    let indices: std::collections::BTreeSet<u32> =
        run.rows.iter().filter_map(|r| r.run_index).collect();
    assert_eq!(indices.len(), 2, "each independent run must survive");
    assert!(
        run.rows.iter().all(|r| r.samples == 50),
        "per-run sample count preserved"
    );
}

#[test]
fn p95_and_ci_are_preserved_when_the_source_states_them() {
    let out = parse::parse(json_dataset().as_bytes());
    let ParseOutcome::Complete(run) = out else {
        panic!("must parse")
    };
    let r = find_row(
        &run,
        "Q-SHIELD-FIN/ML-DSA-65+Merkle-WOTS+ (H=8)/authorize_withdrawal",
    )
    .expect("row");
    assert_eq!(r.p95_us, Some(4382.1), "P95 must not be lost");
    assert_eq!(r.ci95_low_us, Some(1649.3));
    assert_eq!(r.ci95_high_us, Some(2485.2));
    // and they survive the comparison layer unchanged
    let cmp = stats::compare_rows(r, r, GateConfig::default());
    assert_eq!(cmp.p95.current, Some(4382.1));
    assert_eq!(cmp.ci95_current, (Some(1649.3), Some(2485.2)));
}

#[test]
fn throughput_is_preserved_and_never_invented() {
    let out = parse::parse(json_dataset().as_bytes());
    let ParseOutcome::Complete(run) = out else {
        panic!("must parse")
    };
    let r = find_row(
        &run,
        "Q-SHIELD-FIN/ML-DSA-65+Merkle-WOTS+ (H=8)/authorize_withdrawal",
    )
    .expect("row");
    assert_eq!(
        r.throughput_ops_s,
        Some(483.7),
        "stated throughput must survive parsing"
    );
    // A source that states no throughput must yield none, not a guessed value.
    let out = parse::parse(cpp_runs_dataset().as_bytes());
    let ParseOutcome::Complete(runs) = out else {
        panic!("must parse")
    };
    assert!(runs.rows.iter().all(|r| r.throughput_ops_s.is_none()));
}

#[test]
fn missing_measurements_stay_missing_and_are_reported() {
    let out = parse::parse(cpp_runs_dataset().as_bytes());
    let ParseOutcome::Complete(run) = out else {
        panic!("must parse")
    };
    assert!(
        run.rows.iter().all(|r| r.p95_us.is_none()),
        "absent P95 must stay absent"
    );
    assert!(run.rows.iter().all(|r| r.ci95_low_us.is_none()));
    assert!(run.rows.iter().all(|r| r.throughput_ops_s.is_none()));
    // The validation record must say so explicitly rather than stay silent.
    let v = crate::stats::validate_run(&run.rows);
    // The validation record must report the absence rather than pass over it.
    for metric in ["p95_us", "ci95", "throughput_ops_s", "raw_samples"] {
        assert!(
            v.checks
                .iter()
                .any(|c| c.name == format!("metric_absent:{metric}")),
            "validation must state that {metric} is absent: {:?}",
            v.checks.iter().map(|c| &c.name).collect::<Vec<_>>()
        );
    }
}

#[test]
fn identical_artifacts_are_detected_and_never_compared() {
    let dir = tempdir("identical");
    let input = dir.join("in");
    fs::create_dir_all(&input).expect("in");
    let body = cpp_capture(124.7);
    fs::write(input.join("capture.txt"), &body).expect("write");
    // Same bytes under a different name: the same measurement, twice.
    fs::write(input.join("capture-copy.txt"), &body).expect("write copy");
    let mut index = IngestIndex::default();
    let a = ingest::ingest_file(&input.join("capture.txt"), &mut index, 1, None);
    let b = ingest::ingest_file(&input.join("capture-copy.txt"), &mut index, 2, None);
    let (IngestOutcome::Ingested(a), IngestOutcome::Duplicate { .. }) = (a, b) else {
        panic!("a byte-identical artifact is a duplicate, not a second run")
    };
    assert_eq!(
        crate::watch::independence(&a, &a.clone()),
        crate::watch::Independence::SameArtifact
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_preceding_independent_run_is_selected_not_a_derived_dataset() {
    let dir = tempdir("select");
    let input = dir.join("in");
    fs::create_dir_all(&input).expect("in");
    fs::write(input.join("bench-run-1.txt"), cpp_capture(100.0)).expect("r1");
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(input.join("bench-run-2.txt"), cpp_capture(160.0)).expect("r2");
    let mut engine = Engine::new(&input, dir.join("out"));
    let out = engine.scan_once().expect("scan");
    // The newest capture is r2, and its predecessor is r1 - a different file
    // over a different execution.
    assert_eq!(out.latest.as_deref(), Some("bench-run-2.txt"), "{out:?}");
    assert_eq!(out.previous.as_deref(), Some("bench-run-1.txt"), "{out:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn welch_runs_on_individual_observations_only() {
    let a: Vec<f64> = (0..40).map(|i| 100.0 + (i % 5) as f64).collect();
    let b: Vec<f64> = (0..40).map(|i| 160.0 + (i % 5) as f64).collect();
    let (t, dof, p) = stats::welch_on_samples(&a, &b).expect("test runs on real samples");
    assert!(
        t < -40.0,
        "a 60% shift over tight samples must be enormous: t={t}"
    );
    assert!(dof > 70.0 && dof <= 78.0, "Welch-Satterthwaite dof: {dof}");
    assert!(p < 1e-30, "p must be tiny: {p}");
    let (_, ci, effect) = stats::welch_difference_ci(&a, &b);
    // b is slower, so the difference is positive and the effect is positive.
    assert!(ci.0 > 55.0 && ci.1 < 65.0, "CI of the difference: {ci:?}");
    assert_eq!(
        effect, 1.0,
        "every current observation is slower than every previous one"
    );
    // And a single observation per side is not a sample.
    assert!(stats::welch_on_samples(&[1.0], &[2.0]).is_none());
}

#[test]
fn summaries_alone_yield_insufficient_data_never_a_p_value() {
    let previous = row(1000.0, 1400.0, 40, None);
    let current = row(1300.0, 1800.0, 40, None);
    let cmp =
        stats::compare_rows_with_samples(&previous, &current, None, None, GateConfig::default());
    assert!(cmp.welch.is_none(), "no test may be run on two medians");
    assert!(matches!(
        cmp.statistical_status,
        stats::StatisticalStatus::Insufficient(_)
    ));
    assert_eq!(cmp.verdict, Verdict::InsufficientData);
    assert_eq!(cmp.evidence, stats::EvidenceMode::SummaryOnly);
    // Even a large, eye-catching gap is reported as untested.
    assert!(cmp.rationale.contains("PRELIMINARY"), "{}", cmp.rationale);
}

#[test]
fn a_regression_is_detected_only_from_raw_observations() {
    let a: Vec<f64> = (0..40).map(|i| 100.0 + (i % 5) as f64).collect();
    let b: Vec<f64> = (0..40).map(|i| 160.0 + (i % 5) as f64).collect();
    let previous = row(102.0, 140.0, 40, Some(1.5));
    let current = row(162.0, 220.0, 40, Some(1.5));
    let cmp = stats::compare_rows_with_samples(
        &previous,
        &current,
        Some(&a),
        Some(&b),
        GateConfig::default(),
    );
    assert_eq!(cmp.verdict, Verdict::Regression, "{}", cmp.rationale);
    assert!(cmp.statistical_status.test_performed());
    assert_eq!(cmp.evidence, stats::EvidenceMode::RawObservations);
    assert!(cmp.difference_ci.is_some() && cmp.effect_size.is_some());
}

#[test]
fn an_improvement_is_detected_only_from_raw_observations() {
    let a: Vec<f64> = (0..40).map(|i| 160.0 + (i % 5) as f64).collect();
    let b: Vec<f64> = (0..40).map(|i| 100.0 + (i % 5) as f64).collect();
    let previous = row(162.0, 220.0, 40, Some(1.5));
    let current = row(102.0, 140.0, 40, Some(1.5));
    let cmp = stats::compare_rows_with_samples(
        &previous,
        &current,
        Some(&a),
        Some(&b),
        GateConfig::default(),
    );
    assert_eq!(cmp.verdict, Verdict::Improvement, "{}", cmp.rationale);
    assert!(
        cmp.effect_size.unwrap() < 0.0,
        "a speedup is a negative latency effect"
    );
}

#[test]
fn materially_different_environments_are_flagged_not_silently_compared() {
    use crate::model::RunProvenance;
    let mut a = RunProvenance::default();
    a.cpu = Some("AMD Ryzen 5 4600H".into());
    a.os = Some("linux".into());
    a.threads = Some(12);
    a.compiler = Some("g++".into());
    let mut b = a.clone();
    b.os = Some("windows".into());
    b.threads = Some(4);
    let diff = a.differences(&b);
    let fields: Vec<String> = diff
        .iter()
        .map(|d| d["field"].as_str().unwrap_or_default().to_string())
        .collect();
    assert!(fields.contains(&"os".to_string()), "{diff:?}");
    assert!(fields.contains(&"threads".to_string()), "{diff:?}");
    // A field neither run states is not a difference, but a field only one
    // states is (absent is UNKNOWN, never equal).
    assert!(a.differences(&a).is_empty());
    let mut c = RunProvenance::default();
    let d = a.differences(&c);
    assert!(
        d.iter().any(|x| x["latest"] == "UNKNOWN"),
        "absence must read as UNKNOWN: {d:?}"
    );
    c.os = Some("linux".into());
}

#[test]
fn an_interrupted_capture_is_rejected_not_partially_ingested() {
    let full = cpp_runs_dataset();
    let cut = &full.as_bytes()[..full.len() / 2];
    let out = parse::parse(cut);
    assert!(
        matches!(out, ParseOutcome::Rejected { .. }),
        "a half-written file must not parse: {out:?}"
    );
    // A truncated experiment is not a shorter experiment.
    let empty: &[u8] = b"";
    assert!(matches!(parse::parse(empty), ParseOutcome::Rejected { .. }));
}

#[test]
fn duplicate_ingestion_is_recorded_once() {
    let dir = tempdir("dupe");
    let path = dir.join("capture.txt");
    fs::write(&path, cpp_capture(124.7)).expect("write");
    let mut index = IngestIndex::default();
    assert!(matches!(
        ingest::ingest_file(&path, &mut index, 1, None),
        IngestOutcome::Ingested(_)
    ));
    assert!(matches!(
        ingest::ingest_file(&path, &mut index, 2, None),
        IngestOutcome::Duplicate { .. }
    ));
    assert_eq!(index.by_hash.len(), 1, "one artifact, one record");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn zero_completed_tests_can_never_produce_a_no_change_verdict() {
    let dir = tempdir("zero-tests");
    let input = dir.join("in");
    fs::create_dir_all(&input).expect("in");
    // Two genuinely independent captures of the same operations...
    fs::write(input.join("bench-run-1.txt"), cpp_capture(124.7)).expect("r1");
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(input.join("bench-run-2.txt"), cpp_capture(125.0)).expect("r2");
    let out_dir = dir.join("out");
    let mut engine = Engine::new(&input, &out_dir);
    let outcome = engine.scan_once().expect("scan");
    assert_eq!(outcome.latest.as_deref(), Some("bench-run-2.txt"));
    // ...but with no individual observations, so no test can run.
    let evidence: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("statistical-evidence.json")).expect("evidence"),
    )
    .expect("json");
    assert_eq!(evidence["tests_performed"], 0, "{evidence}");
    let verdict = evidence["verdict"].as_str().unwrap_or_default();
    assert_ne!(
        verdict, "NO_SIGNIFICANT_CHANGE",
        "a zero-test comparison must never claim stability"
    );
    assert_eq!(verdict, "INSUFFICIENT_DATA", "{evidence}");
    assert!(
        evidence["claim"]
            .as_str()
            .unwrap_or_default()
            .contains("No statistical test")
    );
    // Every per-operation verdict agrees with that: none is a change.
    for op in evidence["operations"].as_array().expect("ops") {
        let v = op["verdict"].as_str().unwrap_or_default();
        assert!(!matches!(v, "REGRESSION" | "IMPROVEMENT"), "{op}");
        assert_eq!(op["evidence_mode"], "SUMMARY_ONLY", "{op}");
    }
    let _ = fs::remove_dir_all(&dir);
}
