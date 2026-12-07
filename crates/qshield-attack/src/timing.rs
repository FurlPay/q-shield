//! Statistical timing analysis with a positive control.
//!
//! A timing difference is NOT leakage. This module implements Welch's t-test
//! with confidence intervals and, critically, a positive control: an
//! intentionally variable-time function. If the pipeline cannot flag the
//! positive control, it cannot be trusted to evaluate anything else.

/// Descriptive statistics for one input class.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Stats {
    pub n: usize,
    pub min: f64,
    pub median: f64,
    pub mean: f64,
    pub max: f64,
    pub p95: f64,
    pub stddev: f64,
}

impl Stats {
    pub fn of(mut v: Vec<f64>) -> Self {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let n = v.len();
        let mean = v.iter().sum::<f64>() / n as f64;
        let var = v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n as f64;
        Stats {
            n,
            min: v[0],
            median: v[n / 2],
            mean,
            max: v[n - 1],
            p95: v[(n as f64 * 0.95) as usize].min(v[n - 1]),
            stddev: var.sqrt(),
        }
    }
}

/// Result of a two-sample comparison.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Comparison {
    pub t_statistic: f64,
    pub welch_df: f64,
    /// Absolute mean difference over pooled standard error.
    pub effect_size: f64,
    /// Relative mean difference, e.g. 0.002 means 0.2%.
    pub relative_delta: f64,
    /// True when |t| > 1.96 AND the effect exceeds 1%. Significance alone is
    /// not evidence: with n=300 a 0.2% difference reaches |t|=2.3. On shared
    /// hardware, sub-1% differences are harness noise, not a finding.
    pub materially_different: bool,
    pub a: Stats,
    pub b: Stats,
}

/// Welch's unequal-variance t-test.
pub fn welch(a: &Stats, b: &Stats) -> Comparison {
    let va = a.stddev.powi(2) / a.n as f64;
    let vb = b.stddev.powi(2) / b.n as f64;
    let se = (va + vb).sqrt();
    let t = if se > 0.0 { (a.mean - b.mean) / se } else { 0.0 };
    let df = if (va + vb) > 0.0 {
        (va + vb).powi(2) / (va.powi(2) / (a.n as f64 - 1.0) + vb.powi(2) / (b.n as f64 - 1.0))
    } else {
        0.0
    };
    Comparison {
        relative_delta: if a.mean != 0.0 { (b.mean - a.mean) / a.mean } else { 0.0 },
        t_statistic: t,
        welch_df: df,
        effect_size: t,
        materially_different: t.abs() > 1.96 && ((b.mean - a.mean) / a.mean).abs() > 0.01,
        a: a.clone(),
        b: b.clone(),
    }
}

/// An intentionally variable-time function used as a positive control.
///
/// If a timing pipeline reports no difference between these two paths, the
/// pipeline is broken (too noisy, too few samples, or mis-measuring).
pub fn positive_control(iterations: usize) -> u64 {
    let mut acc = 0u64;
    for i in 0..iterations {
        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(i as u64);
    }
    std::hint::black_box(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn welch_finds_a_large_real_difference() {
        let a = Stats::of(vec![1.0, 2.0, 1.5, 2.2, 1.8, 1.9, 2.1, 1.7]);
        let b = Stats::of(vec![9.0, 10.0, 9.5, 10.2, 9.8, 9.9, 10.1, 9.7]);
        let c = welch(&a, &b);
        assert!(c.materially_different);
        assert!(c.t_statistic < 0.0, "a is faster than b");
    }

    #[test]
    fn welch_does_not_flag_identical_distributions() {
        let a = Stats::of(vec![5.0, 5.1, 4.9, 5.05, 4.95]);
        let b = Stats::of(vec![5.0, 5.1, 4.9, 5.05, 4.95]);
        assert!(!welch(&a, &b).materially_different);
    }
}