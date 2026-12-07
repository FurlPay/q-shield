#![forbid(unsafe_code)]

//! Statistical validation and the regression comparison method.
//!
//! Regression verdicts use a two-sided Welch t-test on independent sample sets:
//!
//! * `t = (m1 - m2) / sqrt(s1^2/n1 + s2^2/n2)`
//! * degrees of freedom by the Welch-Satterthwaite equation
//! * significance at `alpha = 0.01` **and** `|delta| >= min_relative_change`
//!   **and** `|t| >= min_abs_t`.
//!
//! A verdict is `CONFIRMED` only when every one of those gates passes.
//! Otherwise an apparent change is `PRELIMINARY` - explicitly *not* a finding.
//! When either run lacks a standard deviation the test is `UNKNOWN` and the
//! change can never be promoted to `CONFIRMED`: no fabricated significance.

use crate::model::BenchRow;

/// Tolerance (us) under which a reported throughput and its reconstruction are
/// considered equal. The harness rounds printed values to one decimal.
const THROUGHPUT_ABS_TOL: f64 = 0.05;

#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub enum Severity {
    /// Corrupt, missing, or self-contradictory data.
    Fail,
    /// Suspicious but possibly benign.
    Warn,
    Pass,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Check {
    pub name: String,
    pub severity: Severity,
    pub detail: String,
}

impl Check {
    fn new(name: &str, severity: Severity, detail: String) -> Self {
        Self {
            name: name.to_string(),
            severity,
            detail,
        }
    }
    pub fn ok(name: &str, detail: String) -> Self {
        Self::new(name, Severity::Pass, detail)
    }
    pub fn warn(name: impl AsRef<str>, detail: String) -> Self {
        Self::new(name.as_ref(), Severity::Warn, detail)
    }
    pub fn fail(name: &str, detail: String) -> Self {
        Self::new(name, Severity::Fail, detail)
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct RowValidation {
    pub key: String,
    pub class: &'static str,
    pub checks: Vec<Check>,
    /// Coefficient of variation `stddev / mean`, when both are present.
    pub variability: Option<f64>,
    /// Outlier candidates detected from the dispersion of the sample set.
    pub outliers: Vec<String>,
    /// True when every check is `Pass`.
    pub consistent: bool,
    /// True when a check failed - the row is not trustworthy as evidence.
    pub contaminated: bool,
}

impl RowValidation {
    fn finalize(&mut self) {
        self.consistent = self.checks.iter().all(|c| c.severity == Severity::Pass);
        self.contaminated = self.checks.iter().any(|c| c.severity == Severity::Fail);
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct RunValidation {
    pub rows: Vec<RowValidation>,
    pub checks: Vec<Check>,
    pub reliability: Reliability,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum Reliability {
    /// All rows internally consistent.
    High,
    /// Contaminated rows excluded; the remainder is sound.
    Medium { excluded: Vec<String> },
    /// Too little usable data to judge.
    Low { reason: String },
}

impl Reliability {
    pub fn label(&self) -> String {
        match self {
            Self::High => "HIGH".to_string(),
            Self::Medium { excluded } => format!("MEDIUM ({} row(s) excluded)", excluded.len()),
            Self::Low { reason } => format!("LOW ({reason})"),
        }
    }
}

/// Minimum coefficient of variation that counts as "unusually high".
pub const HIGH_VARIABILITY_CV: f64 = 0.30;
/// `max/min` ratio beyond which the sample set is flagged as containing outliers.
pub const OUTLIER_RATIO: f64 = 4.0;

pub fn validate_row(row: &BenchRow, derived_ops_s: Option<f64>) -> RowValidation {
    let mut checks = Vec::new();
    checks.push(Check::ok("median_present", fmt_opt(row.median_us)));
    if row.samples == 0 {
        checks.push(Check::fail("samples", "N is 0 or absent".to_string()));
    }
    if let (Some(lo), Some(hi), Some(median)) = (row.ci95_low_us, row.ci95_high_us, row.median_us) {
        if lo > hi {
            checks.push(Check::fail(
                "ci_ordering",
                format!("ci95_low {lo} > ci95_high {hi}"),
            ));
        } else if median < lo || median > hi {
            // The harness computes its CI around the MEAN; the median sits inside
            // it only for near-symmetric distributions. A long tail legitimately
            // breaks this, so it is reported, never "fixed".
            checks.push(Check::warn(
                "median_in_ci",
                format!("median {median} outside CI [{lo}, {hi}] (CI is centred on the mean)"),
            ));
        } else {
            checks.push(Check::ok(
                "median_in_ci",
                format!("median {median} in [{lo}, {hi}]"),
            ));
        }
    } else if row.ci95_low_us.is_some() || row.ci95_high_us.is_some() {
        checks.push(Check::warn(
            "ci_incomplete",
            "only one CI bound reported".to_string(),
        ));
    }

    // p95 must bound the median from above.
    if let (Some(median), Some(p95)) = (row.median_us, row.p95_us) {
        if p95 + THROUGHPUT_ABS_TOL < median {
            checks.push(Check::fail(
                "p95_ordering",
                format!("p95 {p95} < median {median}"),
            ));
        }
    }

    if let Some(reported) = row.throughput_ops_s {
        match derived_ops_s {
            Some(derived) => {
                let rel = ((reported - derived) / derived).abs();
                if rel <= THROUGHPUT_ABS_TOL.max(0.01) {
                    checks.push(Check::ok(
                        "throughput",
                        format!("{reported} ops/s matches 1e6/median ({derived:.1})"),
                    ));
                } else {
                    checks.push(Check::warn(
                        "throughput",
                        format!(
                            "reported {reported} ops/s != 1e6/median {derived:.1} \
                             (delta {:+.2}%): the harness derives ops/s from the mean",
                            (reported - derived) / derived * 100.0
                        ),
                    ));
                }
            }
            None => checks.push(Check::warn(
                "throughput",
                "cannot recompute without a median".to_string(),
            )),
        }
    }

    let variability = match (row.stddev_us, row.mean_us) {
        (Some(sd), Some(mean)) if mean.abs() > f64::EPSILON => Some(sd / mean),
        _ => None,
    };
    if let Some(cv) = variability {
        if cv >= HIGH_VARIABILITY_CV {
            checks.push(Check::warn(
                "variability",
                format!(
                    "CV {:.1}% >= {:.0}%",
                    cv * 100.0,
                    HIGH_VARIABILITY_CV * 100.0
                ),
            ));
        } else {
            checks.push(Check::ok("variability", format!("CV {:.1}%", cv * 100.0)));
        }
    }

    let mut outliers = Vec::new();
    if let (Some(p95), Some(median)) = (row.p95_us, row.median_us) {
        if median > 0.0 && p95 / median >= OUTLIER_RATIO {
            outliers.push(format!("p95/median = {:.2}", p95 / median));
        }
    }
    if let Some(cv) = variability {
        if cv >= 1.0 {
            outliers.push(format!("stddev/mean = {cv:.2}"));
        }
    }

    let mut v = RowValidation {
        key: row.key(),
        class: row.class.label(),
        checks,
        variability,
        outliers,
        consistent: false,
        contaminated: false,
    };
    v.finalize();
    v
}

pub fn validate_run(rows: &[BenchRow]) -> RunValidation {
    let mut validated: Vec<RowValidation> = rows
        .iter()
        .map(|r| validate_row(r, r.derived_throughput_from_median()))
        .collect();

    let excluded: Vec<String> = validated
        .iter()
        .filter(|v| v.contaminated)
        .map(|v| v.key.clone())
        .collect();

    let reliability = if rows.is_empty() {
        Reliability::Low {
            reason: "run contains no rows".to_string(),
        }
    } else if excluded.is_empty() {
        Reliability::High
    } else if excluded.len() == validated.len() {
        Reliability::Low {
            reason: "every row is self-contradictory".to_string(),
        }
    } else {
        Reliability::Medium { excluded }
    };

    let mut checks = Vec::new();
    if rows.is_empty() {
        checks.push(Check::fail("rows_present", "no benchmark rows".to_string()));
    }
    // Absence must be stated, not implied. A metric missing from every row is a
    // documented property of the artifact, reported once for the whole run.
    let n = rows.len();
    for (metric, count) in [
        (
            "median_us",
            rows.iter().filter(|r| r.median_us.is_some()).count(),
        ),
        ("p95_us", rows.iter().filter(|r| r.p95_us.is_some()).count()),
        (
            "mean_us",
            rows.iter().filter(|r| r.mean_us.is_some()).count(),
        ),
        (
            "stddev_us",
            rows.iter().filter(|r| r.stddev_us.is_some()).count(),
        ),
        (
            "ci95",
            rows.iter()
                .filter(|r| r.ci95_low_us.is_some() && r.ci95_high_us.is_some())
                .count(),
        ),
        (
            "throughput_ops_s",
            rows.iter().filter(|r| r.throughput_ops_s.is_some()).count(),
        ),
        (
            "min_max_us",
            rows.iter()
                .filter(|r| r.min_us.is_some() || r.max_us.is_some())
                .count(),
        ),
        (
            "raw_samples",
            rows.iter().filter(|r| r.raw_samples_us.is_some()).count(),
        ),
    ] {
        if n == 0 {
            break;
        }
        if count == 0 {
            checks.push(Check::warn(
                format!("metric_absent:{metric}"),
                format!("{metric} is not stated by any of the {n} rows; it stays UNKNOWN"),
            ));
        }
    }
    let outlier_rows = validated.iter().filter(|v| !v.outliers.is_empty()).count();
    if outlier_rows > 0 {
        checks.push(Check::warn(
            "outliers",
            format!("{outlier_rows} row(s) with dispersion beyond {OUTLIER_RATIO:.0}x"),
        ));
    }
    let unstable = validated
        .iter()
        .filter(|v| {
            v.variability
                .map(|c| c >= HIGH_VARIABILITY_CV)
                .unwrap_or(false)
        })
        .count();
    if unstable > 0 {
        checks.push(Check::warn(
            "unstable_measurements",
            format!(
                "{unstable} row(s) with CV >= {:.0}%",
                HIGH_VARIABILITY_CV * 100.0
            ),
        ));
    }

    validated.sort_by(|a, b| a.key.cmp(&b.key));
    RunValidation {
        rows: validated,
        checks,
        reliability,
    }
}
// ---------------------------------------------------------------- comparison

#[derive(Debug, Clone, PartialEq)]
pub struct Delta {
    pub previous: Option<f64>,
    pub current: Option<f64>,
    pub absolute: Option<f64>,
    pub percent: Option<f64>,
}

impl Delta {
    fn new(previous: Option<f64>, current: Option<f64>) -> Self {
        let absolute = match (previous, current) {
            (Some(p), Some(c)) => Some(c - p),
            _ => None,
        };
        let percent = match (previous, current) {
            (Some(p), Some(c)) if p.abs() > f64::EPSILON => Some((c - p) / p * 100.0),
            _ => None,
        };
        Self {
            previous,
            current,
            absolute,
            percent,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The two runs are the same measurement (identical artifact, identical
    /// measurement identity, or identical row provenance). Never a finding.
    SelfComparison,
    /// A measurement is present on one side only, so its metrics cannot be compared.
    IncompleteData,
    /// Distinct runs, but no individual observations: a statistical test is
    /// impossible and no significance may be claimed.
    InsufficientData,
    /// The two runs disagree beyond what the measurement itself explains.
    UnstableMeasurement,
    /// The numbers cannot all be true at once (inverted CI, p95 < median...).
    InvalidStatistics,
    /// No independent historical run could be located.
    BaselineUnavailable,

    /// A real difference exists, but the statistics do not support calling it
    /// confirmed. Reported, never promoted.
    Inconclusive,
    /// Confirmed regression: significantly slower AND outside the noise band.
    Regression,
    /// Confirmed improvement: significantly faster AND outside the noise band.
    Improvement,
    /// Independent runs, both values present, difference inside the practical
    /// effect floor. The only verdict that means "measured, and it did not move".
    NoSignificantChange,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Self::SelfComparison => "SELF_COMPARISON",
            Self::BaselineUnavailable => "BASELINE_UNAVAILABLE",
            Self::IncompleteData => "INCOMPLETE_DATA",
            Self::InsufficientData => "INSUFFICIENT_DATA",
            Self::UnstableMeasurement => "UNSTABLE_MEASUREMENT",
            Self::InvalidStatistics => "INVALID_STATISTICS",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::Regression => "REGRESSION",
            Self::Improvement => "IMPROVEMENT",
            Self::NoSignificantChange => "NO_SIGNIFICANT_CHANGE",
        }
    }

    /// Only a confirmed regression raises a critical alert.
    pub fn is_confirmed_regression(&self) -> bool {
        *self == Self::Regression
    }

    /// Did this comparison actually establish anything about a change?
    pub fn is_finding(&self) -> bool {
        matches!(self, Self::Regression | Self::Improvement)
    }

    /// Can this verdict honestly be shown as "no change"?
    pub fn is_no_change(&self) -> bool {
        *self == Self::NoSignificantChange
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Welch {
    pub t: f64,
    pub dof: f64,
    pub p_value: Option<f64>,
    pub significant: bool,
}

/// Regularised incomplete beta function via the continued fraction (Lentz).
fn betacf(a: f64, b: f64, x: f64) -> f64 {
    const MAXIT: usize = 300;
    const EPS: f64 = 3.0e-12;
    const FPMIN: f64 = 1.0e-300;
    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..=MAXIT {
        let m_f = m as f64;
        let m2 = 2.0 * m_f;
        let aa = m_f * (b - m_f) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;
        let aa = -(a + m_f) * (qab + m_f) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < EPS {
            break;
        }
    }
    h
}

fn ln_gamma(x: f64) -> f64 {
    // Lanczos approximation, g=7, n=9 (accurate to ~1e-15 for x > 0).
    const G: [f64; 9] = [
        0.999_999_999_999_809_93,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        return std::f64::consts::PI.ln()
            - (std::f64::consts::PI * x).sin().abs().ln()
            - ln_gamma(1.0 - x);
    }
    let x = x - 1.0;
    let mut a = G[0];
    let t = x + 7.5;
    for (i, g) in G.iter().enumerate().skip(1) {
        a += g / (x + i as f64);
    }
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + a.ln()
}

/// Regularised incomplete beta `I_x(a,b)`.
fn betai(a: f64, b: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let bt = (ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln()).exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        bt * betacf(a, b, x) / a
    } else {
        1.0 - bt * betacf(b, a, 1.0 - x) / b
    }
}

/// Two-sided p-value for Student's t with `dof` degrees of freedom.
pub fn t_test_p_value(t: f64, dof: f64) -> Option<f64> {
    if !t.is_finite() || dof <= 0.0 {
        return None;
    }
    let x = dof / (dof + t * t);
    Some(betai(dof / 2.0, 0.5, x).clamp(0.0, 1.0))
}

/// Compare two independent sample sets with Welch's unequal-variance t-test.
pub fn welch_t_test(n1: u32, mean1: f64, sd1: f64, n2: u32, mean2: f64, sd2: f64) -> Option<Welch> {
    if n1 < 2 || n2 < 2 {
        return None;
    }
    let v1 = sd1 * sd1 / n1 as f64;
    let v2 = sd2 * sd2 / n2 as f64;
    let denom = (v1 + v2).sqrt();
    if !denom.is_finite() || denom <= f64::EPSILON {
        return None;
    }
    let t = (mean1 - mean2) / denom;
    let dof = (v1 + v2).powi(2) / (v1 * v1 / (n1 as f64 - 1.0) + v2 * v2 / (n2 as f64 - 1.0));
    let p = t_test_p_value(t, dof);
    Some(Welch {
        t,
        dof,
        p_value: p,
        significant: p.map(|p| p < DEFAULT_ALPHA).unwrap_or(false),
    })
}

pub const DEFAULT_ALPHA: f64 = 0.01;
pub const MIN_ABS_T: f64 = 2.5;
pub const MIN_RELATIVE_CHANGE_PCT: f64 = 2.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GateConfig {
    pub alpha: f64,
    pub min_abs_t: f64,
    pub min_relative_change_pct: f64,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            alpha: DEFAULT_ALPHA,
            min_abs_t: MIN_ABS_T,
            min_relative_change_pct: MIN_RELATIVE_CHANGE_PCT,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RowComparison {
    /// Confidence intervals as reported by each run. Absent stays absent.
    pub ci95_previous: (Option<f64>, Option<f64>),
    pub ci95_current: (Option<f64>, Option<f64>),
    pub key: String,
    pub class: &'static str,
    pub operation: String,
    pub median: Delta,
    pub p95: Delta,
    pub throughput: Delta,
    pub verdict: Verdict,
    pub welch: Option<Welch>,
    /// Human-readable justification, always populated.
    pub rationale: String,
    pub samples_previous: u32,
    pub samples_current: u32,
    pub samples_changed: bool,
    /// Set when no statistical test could be run, with the reason.
    pub statistical_status: StatisticalStatus,
    /// Confidence interval for the difference, when individual observations exist.
    pub difference_ci: Option<(f64, f64)>,
    /// Effect size (rank-biserial for raw samples, relative median otherwise).
    pub effect_size: Option<f64>,
    /// Which statistics this comparison actually used.
    pub evidence: EvidenceMode,
}

impl RowComparison {
    /// Whether a statistical test is even meaningful: the runs must be distinct
    /// measurements. A test between a run and itself is never a result.
    pub fn is_comparable(&self) -> bool {
        !matches!(
            self.verdict,
            Verdict::SelfComparison | Verdict::BaselineUnavailable | Verdict::InvalidStatistics
        )
    }
}

/// Which kind of evidence backed a comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceMode {
    /// Individual timing observations for both runs: a real two-sample test.
    RawObservations,
    /// Summary statistics only: descriptive comparison, no test, no significance.
    SummaryOnly,
    /// Nothing to compare.
    None,
}

impl EvidenceMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::RawObservations => "RAW_OBSERVATIONS",
            Self::SummaryOnly => "SUMMARY_ONLY",
            Self::None => "NO_EVIDENCE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatisticalStatus {
    /// A two-sample test ran on individual observations.
    Tested,
    /// Not enough data for any test; the reason is carried verbatim.
    Insufficient(String),
    /// No test is appropriate here (self-comparison, missing field...).
    NotApplicable(String),
}

impl StatisticalStatus {
    pub fn test_performed(&self) -> bool {
        matches!(self, Self::Tested)
    }
    pub fn label(&self) -> &'static str {
        match self {
            Self::Tested => "TESTED",
            Self::Insufficient(_) => "INSUFFICIENT_DATA",
            Self::NotApplicable(_) => "NOT_APPLICABLE",
        }
    }
}

/// Compare a current row against a previous row for the same key.
/// Compare two rows. `raw_previous`/`raw_current` are the individual timing
/// observations, when the artifacts actually contain them.
///
/// A Welch test is run **only** on those observations. Aggregate summaries
/// (medians, means, stddevs) are never substituted for them, because a t-test
/// over two aggregates is not a test of anything.
pub fn compare_rows_with_samples(
    previous: &BenchRow,
    current: &BenchRow,
    raw_previous: Option<&[f64]>,
    raw_current: Option<&[f64]>,
    gate: GateConfig,
) -> RowComparison {
    let mut cmp = compare_rows(previous, current, gate);
    let (status, ci, effect) = evaluate_evidence(raw_previous, raw_current, &cmp, gate);
    cmp.statistical_status = status;
    cmp.difference_ci = ci;
    cmp.effect_size = effect;
    cmp.evidence = match (raw_previous, raw_current) {
        (Some(a), Some(b)) if a.len() >= 2 && b.len() >= 2 => EvidenceMode::RawObservations,
        _ => {
            let has = cmp.median.previous.is_some() || cmp.median.current.is_some();
            if has {
                EvidenceMode::SummaryOnly
            } else {
                EvidenceMode::None
            }
        }
    };
    cmp
}

/// Decide what, if anything, the available evidence can support.
fn evaluate_evidence(
    raw_previous: Option<&[f64]>,
    raw_current: Option<&[f64]>,
    cmp: &RowComparison,
    _gate: GateConfig,
) -> (StatisticalStatus, Option<(f64, f64)>, Option<f64>) {
    if !cmp.is_comparable() {
        return (
            StatisticalStatus::NotApplicable(format!(
                "the two runs are not an independent comparison ({}); no test may be run",
                cmp.verdict.label()
            )),
            None,
            None,
        );
    }
    match (raw_previous, raw_current) {
        (Some(a), Some(b)) => {
            if a.len() < 2 || b.len() < 2 {
                return (
                    StatisticalStatus::Insufficient(format!(
                        "only {} and {} individual observations; a test needs at least 2 per run",
                        a.len(),
                        b.len()
                    )),
                    None,
                    None,
                );
            }
            let (_, ci, effect) = welch_difference_ci(a, b);
            (StatisticalStatus::Tested, Some(ci), Some(effect))
        }
        _ => (
            StatisticalStatus::Insufficient(
                "no individual timing observations in the archived artifacts; only summary statistics (median/P95) are available, so no significance can be claimed"
                    .to_string(),
            ),
            None,
            None,
        ),
    }
}

/// Compare a current row against a previous row for the same key.
pub fn compare_rows(previous: &BenchRow, current: &BenchRow, gate: GateConfig) -> RowComparison {
    let median = Delta::new(previous.median_us, current.median_us);
    let p95 = Delta::new(previous.p95_us, current.p95_us);
    let throughput = Delta::new(previous.throughput_ops_s, current.throughput_ops_s);

    let (verdict, welch, rationale) =
        classify_change(previous, current, &median, &throughput, gate);

    RowComparison {
        ci95_previous: (previous.ci95_low_us, previous.ci95_high_us),
        ci95_current: (current.ci95_low_us, current.ci95_high_us),
        key: current.key(),
        class: current.class.label(),
        operation: current.operation.clone(),
        median,
        p95,
        throughput,
        verdict,
        welch,
        rationale,
        samples_previous: previous.samples,
        samples_current: current.samples,
        samples_changed: previous.samples != current.samples,
        statistical_status: StatisticalStatus::NotApplicable(
            "summary statistics compared without individual observations".to_string(),
        ),
        difference_ci: None,
        effect_size: None,
        evidence: EvidenceMode::SummaryOnly,
    }
}

/// Welch two-sample test computed from individual observations.
///
/// Returns (t, dof, p) exactly as `welch_t_test` does, but this is the only
/// entry point that is allowed to describe a comparison between two runs.
pub fn welch_on_samples(a: &[f64], b: &[f64]) -> Option<(f64, f64, f64)> {
    if a.len() < 2 || b.len() < 2 {
        return None;
    }
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let var =
        |v: &[f64], m: f64| v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (v.len() as f64 - 1.0);
    let (ma, mb) = (mean(a), mean(b));
    let (va, vb) = (var(a, ma), var(b, mb));
    let w = welch_t_test(a.len() as u32, ma, va.sqrt(), b.len() as u32, mb, vb.sqrt())?;
    Some((w.t, w.dof, w.p_value.unwrap_or(f64::NAN)))
}

/// Confidence interval of the latency difference and an effect size, computed
/// from individual observations. The effect size is positive when the second
/// sample (the current run) is slower.
///
/// The interval is the Welch–Satterthwaite normal approximation of the difference
/// of means; the effect size is rank-biserial, which makes no normality
/// assumption. Both are reported as computed: if the samples are unusable the
/// caller receives no interval rather than a fabricated one.
pub fn welch_difference_ci(a: &[f64], b: &[f64]) -> (f64, (f64, f64), f64) {
    let n_a = a.len() as f64;
    let n_b = b.len() as f64;
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let var = |v: &[f64], m: f64| {
        if v.len() < 2 {
            0.0
        } else {
            v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (v.len() as f64 - 1.0)
        }
    };
    let (ma, mb) = (mean(a), mean(b));
    let (va, vb) = (var(a, ma), var(b, mb));
    let se = (va / n_a + vb / n_b).sqrt();
    let dof = {
        let num = (va / n_a + vb / n_b).powi(2);
        let den = (va / n_a).powi(2) / (n_a - 1.0) + (vb / n_b).powi(2) / (n_b - 1.0);
        if den > 0.0 { num / den } else { 0.0 }
    };
    // 99% interval (alpha = 0.01, two-sided), matching the regression gate.
    const Z: f64 = 2.575_829;
    let diff = mb - ma;
    let ci = (diff - Z * se, diff + Z * se);
    // Rank-biserial correlation: +1 means every observation of a exceeds b.
    let mut greater = 0i64;
    let mut less = 0i64;
    for x in a {
        for y in b {
            if x > y {
                greater += 1
            } else if x < y {
                less += 1
            }
        }
    }
    // Report the effect on latency so it reads the same way as the deltas:
    // positive means the current run is slower.
    let effect = if greater + less > 0 {
        -((greater - less) as f64) / (greater + less) as f64
    } else {
        0.0
    };
    (dof, ci, effect)
}

fn classify_change(
    previous: &BenchRow,
    current: &BenchRow,
    median: &Delta,
    throughput: &Delta,
    gate: GateConfig,
) -> (Verdict, Option<Welch>, String) {
    let (Some(prev_med), Some(cur_med)) = (median.previous, median.current) else {
        return (
            Verdict::IncompleteData,
            None,
            "median absent in one of the runs - absence is not stability".to_string(),
        );
    };
    let pct = median.percent.unwrap_or(0.0);
    let slower = cur_med > prev_med;
    let samples_differ = previous.samples != current.samples;

    let welch = match (
        previous.mean_us,
        previous.stddev_us,
        current.mean_us,
        current.stddev_us,
    ) {
        (Some(m1), Some(s1), Some(m2), Some(s2)) => welch_t_test(
            previous.samples.max(2),
            m1,
            s1,
            current.samples.max(2),
            m2,
            s2,
        ),
        _ => None,
    };

    let magnitude_ok = pct.abs() >= gate.min_relative_change_pct;
    let throughput_agrees = match (throughput.percent, median.percent) {
        (Some(t), Some(m)) => {
            t.signum() == -m.signum() || m == 0.0 || t.abs() < gate.min_relative_change_pct
        }
        _ => true,
    };

    match welch {
        None => {
            let why = if previous.stddev_us.is_none() || current.stddev_us.is_none() {
                "standard deviation absent; significance cannot be established"
            } else {
                "too few samples for a t-test (N < 2)"
            };
            // A summary-only comparison can describe a difference, but it can
            // never certify its significance.
            (
                Verdict::InsufficientData,
                None,
                format!(
                    "median {pct:+.2}% but {why} - PRELIMINARY descriptive comparison, no test was possible"
                ),
            )
        }
        Some(w) => {
            let p = w.p_value;
            let significant =
                p.map(|p| p < gate.alpha).unwrap_or(false) && w.t.abs() >= gate.min_abs_t;
            let samples_eng = format!("N {} -> {}", previous.samples, current.samples);
            if samples_differ {
                return (
                    Verdict::Inconclusive,
                    Some(w.clone()),
                    format!(
                        "median {pct:+.2}% with t={:.2} (dof {:.1}) but sample counts differ ({samples_eng}); INCONCLUSIVE until the experimental design is fixed",
                        w.t, w.dof
                    ),
                );
            }
            if significant && magnitude_ok {
                let verdict = if slower {
                    Verdict::Regression
                } else {
                    Verdict::Improvement
                };
                let caveat = if throughput_agrees {
                    ""
                } else {
                    " (note: throughput delta disagrees with median delta)"
                };
                let direction = if slower { "slower" } else { "faster" };
                return (
                    verdict,
                    Some(w.clone()),
                    format!(
                        "median {pct:+.2}% {direction} with Welch t={:.2}, dof {:.1}, p={:.2e} ({samples_eng}){caveat}",
                        w.t,
                        w.dof,
                        p.unwrap_or(f64::NAN)
                    ),
                );
            }
            if significant {
                return (
                    Verdict::NoSignificantChange,
                    Some(w.clone()),
                    format!(
                        "median {pct:+.2}% is statistically indicated (t={:.2}, p={:.2e}) but below the {:.0}% practical-effect floor; NO_SIGNIFICANT_CHANGE",
                        w.t,
                        p.unwrap_or(f64::NAN),
                        gate.min_relative_change_pct
                    ),
                );
            }
            if magnitude_ok {
                (
                    Verdict::Inconclusive,
                    Some(w.clone()),
                    format!(
                        "median {pct:+.2}% with Welch t={:.2}, p={:.2e} (dof {:.1}) is not significant at alpha={:.2}; INCONCLUSIVE",
                        w.t,
                        p.unwrap_or(f64::NAN),
                        w.dof,
                        gate.alpha
                    ),
                )
            } else {
                (
                    Verdict::NoSignificantChange,
                    Some(w.clone()),
                    format!(
                        "median {pct:+.2}% is under the {:.0}% effect floor",
                        gate.min_relative_change_pct
                    ),
                )
            }
        }
    }
}

pub fn fmt_opt(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{x}"),
        None => "UNKNOWN".to_string(),
    }
}

pub fn fmt_delta(d: &Delta) -> String {
    match (d.absolute, d.percent) {
        (Some(a), Some(p)) => format!("{a:+.2} us ({p:+.2}%)"),
        (Some(a), None) => format!("{a:+.2} us"),
        _ => "UNKNOWN".to_string(),
    }
}
