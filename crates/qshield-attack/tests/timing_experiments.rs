//! Positive/negative control validation of the timing pipeline.
//!
//! Order matters: the positive control runs FIRST. If the pipeline cannot
//! separate a 40x workload difference, no later result is interpretable.

use qshield_attack::timing::{Policy, Robust};

fn measure(n: usize, f: &dyn Fn()) -> Robust {
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let t = std::time::Instant::now();
        f();
        v.push(t.elapsed().as_nanos() as f64);
    }
    Robust::of(v)
}

fn workload(iterations: u64) {
    let mut a = 0u64;
    for i in 0..iterations {
        a = a.wrapping_mul(6364136223846793005).wrapping_add(i);
    }
    std::hint::black_box(a);
}

#[test]
fn positive_control_must_be_detected() {
    for _ in 0..200 {
        workload(1);
        workload(400);
    }
    // Workloads large enough to exceed the timer tick, still 256x apart.
    let a = measure(300, &|| workload(1_000));
    let b = measure(300, &|| workload(256_000));
    let v = Policy::default().assess(&a, &b);
    println!(
        "positive control: {:.0}ns vs {:.0}ns delta={:.0}%",
        a.median,
        b.median,
        v.relative_delta * 100.0
    );
    assert!(v.material, "PIPELINE BROKEN: 256x workload not detectable");
}

#[test]
fn negative_control_identical_workloads_are_not_flagged() {
    use falcon_rust::falcon512;
    let (sk, _pk) = falcon512::keygen([78u8; 32]);
    let f = || {
        std::hint::black_box(falcon512::sign(b"same", &sk));
    };
    for _ in 0..100 {
        f();
    }
    // Randomized interleaved ordering: each sample is assigned to class A or B
    // by a reproducible permutation, so ambient drift cannot favour a class.
    let mut va = Vec::new();
    let mut vb = Vec::new();
    let mut s = 0x9E3779B97F4A7C15u64;
    for _ in 0..800 {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let t = std::time::Instant::now();
        f();
        let ns = t.elapsed().as_nanos() as f64;
        if s % 2 == 0 {
            va.push(ns);
        } else {
            vb.push(ns);
        }
    }
    let a = Robust::of(va);
    let b = Robust::of(vb);
    let v = Policy::default().assess(&a, &b);
    println!(
        "negative control: {:.0}ns vs {:.0}ns delta={:.2}%",
        a.median,
        b.median,
        v.relative_delta * 100.0
    );
    assert!(!v.material, "identical workloads reported as different");
}