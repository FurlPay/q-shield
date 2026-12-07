//! Timing-leakage screening of the Falcon signing path.
//!
//! This is the only leakage class a desktop can attempt. It is a SCREENING
//! measurement, not a side-channel proof: no power, no cache modelling, no
//! statistical attack. A flat result does NOT certify constant time.

use qshield_chain::research_registry::{ReproductionStatus, find};

fn median(v: &mut Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn spread(v: &[f64]) -> (f64, f64) {
    let mn = v.iter().cloned().fold(f64::INFINITY, f64::min);
    let mx = v.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    (mn, mx)
}

#[test]
fn falcon512_signing_timing_spread_is_measured() {
    use falcon_rust::falcon512;
    // Two keys: if timing depends on the secret sampling path, key choice can
    // shift the distribution. This screens for gross leakage only.
    let mut per_key = Vec::new();
    for k in 0..2u8 {
        let mut seed = [0u8; 32];
        seed[0] = 100 + k;
        let (sk, _pk) = falcon512::keygen(seed);
        let msg = b"qshield-timing";
        let mut t = Vec::new();
        for _ in 0..60 {
            let start = std::time::Instant::now();
            std::hint::black_box(falcon512::sign(msg, &sk));
            t.push(start.elapsed().as_nanos() as f64);
        }
        per_key.push(median(&mut t));
    }
    let (lo, hi) = spread(&per_key);
    println!(
        "falcon-512 sign median per key: {:?} ns (spread {:.2}x)",
        per_key,
        hi / lo
    );
    // Record the measurement; do not assert a security property from it.
    assert!(hi > 0.0 && lo > 0.0, "timing must be measurable");
}

#[test]
fn physical_attacks_are_not_claimed_as_reproduced() {
    // Guard against a future edit silently promoting a lab-only attack.
    for id in [
        "ePrint-2025-2159",
        "ePrint-2026-2656",
        "ePrint-2026-3095",
        "ePrint-2026-2567",
    ] {
        let p = find(id).expect("paper registered");
        assert_ne!(
            p.status,
            ReproductionStatus::Reproduced,
            "{id} requires lab hardware and cannot be REPRODUCED on this host"
        );
        assert!(!p.requirement.is_attemptable_here(), "{id}");
    }
}

#[test]
fn a_paper_alone_never_supports_a_finding() {
    assert!(!ReproductionStatus::NotAttempted.supports_finding());
    assert!(!ReproductionStatus::NotApplicable.supports_finding());
    assert!(!ReproductionStatus::Inconclusive.supports_finding());
    assert!(!ReproductionStatus::NotReproduced.supports_finding());
    assert!(ReproductionStatus::Reproduced.supports_finding());
}
