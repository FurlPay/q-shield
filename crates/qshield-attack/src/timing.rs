//! Robust timing methodology (Phase 1).
//!
//! What the earlier flaw taught us: a single 2.3x scheduling outlier moves the
//! MEAN by 7% while the MEDIAN stays within 0.2%. Welch's t-test uses means,
//! so it reports scheduling noise as a code property.
//!
//! Therefore: central estimate = median, dispersion = median absolute
//! deviation, and significance is NEVER sufficient on its own.

/// Robust summary statistics.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Robust {
    pub n: usize,
    pub median: f64,
    pub mad: f64,
    pub p95: f64,
    pub p99: f64,
    pub min: f64,
    pub max: f64,
    /// Relative MAD, a scale-free dispersion measure.
    pub rel_dispersion: f64,
}

impl Robust {
    pub fn of(mut v: Vec<f64>) -> Self {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let n = v.len();
        let median = v[n / 2];
        let mut dev: Vec<f64> = v.iter().map(|x| (x - median).abs()).collect();
        dev.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let mad = dev[n / 2];
        Robust {
            n,
            median,
            mad,
            p95: v[((n as f64 * 0.95) as usize).min(n - 1)],
            p99: v[((n as f64 * 0.99) as usize).min(n - 1)],
            min: v[0],
            max: v[n - 1],
            rel_dispersion: if median > 0.0 { mad / median } else { 0.0 },
        }
    }
}

/// A decision that states both the effect and the evidence strength.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Verdict {
    pub relative_delta: f64,
    pub beyond_noise_band: bool,
    pub above_effect_floor: bool,
    /// Both conditions met.
    pub material: bool,
    pub a: Robust,
    pub b: Robust,
}

/// Engineering policy, NOT a cryptographic theorem.
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    /// Required relative median difference to consider two distributions
    /// apart. Chosen because observed scheduling outliers reach 7%.
    pub effect_floor: f64,
    /// Required multiple of pooled MAD.
    pub noise_sigma: f64,
}

impl Default for Policy {
    fn default() -> Self {
        Policy { effect_floor: 0.01, noise_sigma: 3.0 }
    }
}

impl Policy {
    pub fn assess(&self, a: &Robust, b: &Robust) -> Verdict {
        let delta = if a.median != 0.0 { (b.median - a.median) / a.median } else { 0.0 };
        // Pooled MAD scaled to a standard error proxy: MAD is ~0.67 sigma for
        // a normal, so convert before scaling by sqrt(n).
        let sigma = (a.mad / 0.6745).powi(2) / a.n as f64 + (b.mad / 0.6745).powi(2) / b.n as f64;
        let se = sigma.sqrt();
        // Floor the noise band at one timer tick. With sub-tick distributions
        // (median 0 ns) the MAD is 0, so a zero-SE test would divide by nothing
        // and call an 800% difference "not beyond noise" — a false NEGATIVE.
        let se = se.max(1.0);
        let beyond = (b.median - a.median).abs() > self.noise_sigma * se;
        let floor = delta.abs() > self.effect_floor;
        Verdict {
            relative_delta: delta,
            beyond_noise_band: beyond,
            above_effect_floor: floor,
            material: beyond && floor,
            a: a.clone(),
            b: b.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_median_ignores_a_single_huge_outlier() {
        let mut v: Vec<f64> = vec![100.0; 99];
        v.push(10_000.0);
        let r = Robust::of(v);
        assert_eq!(r.median, 100.0);
        assert!((r.mad).abs() < 1e-9);
    }

    #[test]
    fn a_tiny_difference_is_not_material_even_if_statistically_detectable() {
        // 0.2% apart with zero dispersion: mathematically different, but the
        // policy must refuse to call it a finding.
        let a = Robust::of(vec![1_000_000.0; 400]);
        let b = Robust::of(vec![1_002_000.0; 400]);
        let v = Policy::default().assess(&a, &b);
        assert!(v.above_effect_floor == false);
        assert!(!v.material);
    }

    #[test]
    fn a_large_difference_beyond_noise_is_material() {
        let a = Robust::of((0..400).map(|i| 100.0 + (i % 5) as f64).collect());
        let b = Robust::of((0..400).map(|i| 150.0 + (i % 5) as f64).collect());
        let v = Policy::default().assess(&a, &b);
        assert!(v.beyond_noise_band && v.above_effect_floor && v.material);
    }
}