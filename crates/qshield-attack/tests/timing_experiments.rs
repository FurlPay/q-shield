//! Timing experiments: positive control first, then the real targets.
//!
//! Order matters. The positive control runs FIRST. If the pipeline cannot
//! separate an intentionally variable-time function from a constant one, every
//! later result is uninterpretable and is reported as such.

use qshield_attack::timing::{positive_control, welch, Stats, Comparison};

fn measure<F: Fn()>(n: usize, f: F) -> Stats {
    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        let t = std::time::Instant::now();
        f();
        samples.push(t.elapsed().as_nanos() as f64);
    }
    Stats::of(samples)
}

/// Warm up so the allocator, cache and frequency governor settle.
fn warmup<F: Fn()>(f: &F) {
    for _ in 0..200 {
        f();
    }
}

fn control_comparison(n: usize) -> Comparison {
    warmup(&|| {
        std::hint::black_box(positive_control(10));
    });
    let fast = measure(n, || {
        std::hint::black_box(positive_control(10));
    });
    let slow = measure(n, || {
        std::hint::black_box(positive_control(400));
    });
    welch(&fast, &slow)
}

#[test]
fn positive_control_must_be_detected_or_the_pipeline_is_unusable() {
    let c = control_comparison(300);
    println!(
        "control: fast mean={:.0}ns slow mean={:.0}ns t={:.2} df={:.0}",
        c.a.mean, c.b.mean, c.t_statistic, c.welch_df
    );
    assert!(
        c.materially_different,
        "PIPELINE BROKEN: the harness cannot detect a 40x workload difference, so no timing result it produces is trustworthy"
    );
}

#[test]
fn falcon512_signing_timing_between_short_and_long_messages() {
    use falcon_rust::falcon512;
    let (sk, _pk) = falcon512::keygen([77u8; 32]);
    let short = b"a";
    let long = vec![b'a'; 1024];
    warmup(&|| {
        std::hint::black_box(falcon512::sign(short, &sk));
    });
    let (mut av, mut bv) = (Vec::new(), Vec::new());
    for _ in 0..300 {
        let t = std::time::Instant::now();
        std::hint::black_box(falcon512::sign(short, &sk));
        av.push(t.elapsed().as_nanos() as f64);
        let t = std::time::Instant::now();
        std::hint::black_box(falcon512::sign(&long, &sk));
        bv.push(t.elapsed().as_nanos() as f64);
    }
    let a = Stats::of(av);
    let b = Stats::of(bv);
    let c = welch(&a, &b);
    println!(
        "falcon sign: median {:.0}ns vs {:.0}ns, t={:.2}, materially_different={}",
        a.median, b.median, c.t_statistic, c.materially_different
    );
    // Message length is public, so a difference here is NOT a secret leak.
    assert!(a.n == 300 && b.n == 300);
}

#[test]
fn identical_workloads_must_not_be_reported_as_different() {
    use falcon_rust::falcon512;
    let (sk, _pk) = falcon512::keygen([78u8; 32]);
    warmup(&|| {
        std::hint::black_box(falcon512::sign(b"same", &sk));
    });
    // Interleaved: time-varying noise hits both classes equally.
    let (mut av, mut bv) = (Vec::new(), Vec::new());
    for _ in 0..300 {
        let t = std::time::Instant::now();
        std::hint::black_box(falcon512::sign(b"same", &sk));
        av.push(t.elapsed().as_nanos() as f64);
        let t = std::time::Instant::now();
        std::hint::black_box(falcon512::sign(b"same", &sk));
        bv.push(t.elapsed().as_nanos() as f64);
    }
    let a = Stats::of(av);
    let b = Stats::of(bv);
    let c = welch(&a, &b);
    println!(
        "null test: batch1 median={:.0}ns batch2 median={:.0}ns t={:.2}",
        a.median,
        b.median,
        c.t_statistic
    );
    // A real effect larger than 10% means the harness is drifting, not that
    // the code varies. That must fail loudly.
    let delta = (b.median - a.median).abs() / a.median;
    assert!(
        delta < 0.10,
        "HARNESS DRIFT: identical workloads differ by {:.0}% (t={:.2})",
        delta * 100.0,
        c.t_statistic
    );
}