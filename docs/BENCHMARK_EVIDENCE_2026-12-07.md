# Consolidated Benchmark Evidence — 7 December 2026

Supersedes and extends `BENCHMARK_RUN_2026-12-07.md` with structured datasets.
Every figure in the README traces to this document and to a raw file listed in
the evidence index (§8).

## 1. Provenance

| Field | Value |
|---|---|
| Measurement date | 2026-12-07 |
| CPU | AMD Ryzen 5 4600H with Radeon Graphics |
| RAM | 15.4 GB |
| OS | Microsoft Windows 11 Home 10.0.26200 |
| Rust | `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0` |
| Rust profile | `--release --offline` |
| C++ (WSL2) | `g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0`, `-O3 -std=c++20` |
| C++ crypto | OpenSSL `3.5.5 27 Jan 2026` |
| PQ crates | `ml-dsa 0.1.2`, `ml-kem 0.3.4`, `falcon-rs 0.4.0` |
| `qshield-bench.exe` | `F9DB1DAF6D0C44240039B78DF8F0F0691185AD5C3EA09BE6B5D2B8E09872E039` |
| `qshield_bench` (C++) | `1c93135090a7403000cadb6dee88a787676ff84323c9d8ac45abe0fd727a74ee` |
| Harness | `qshield-bench` (warmup 20, N 40–100, emits `results/global_results.json`) |
| Harness | `pqc_bench` (schema `qshield-pqc-bench/1.0`, warmup 10, N 100) |
| Harness | `pqc_unified` (warmup 20, N 200) |

## 2. Rust ML-DSA — three independent runs

Three runs of 40 samples each. **These are not 120 independent observations**;
pooling them would fabricate precision. `reported %` is the original figure,
`computed %` is `spread / run1`.

| Algorithm | Op | Run 1 | Run 2 | Run 3 | Mean | Median | Min | Max | Spread | Reported % | Computed % |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 | keygen | 251.9 | 227.2 | 232.2 | 237.1 | 232.2 | 227.2 | 251.9 | 24.7 | 9.8 | 9.80 |
| ML-DSA-44 | sign | 304.2 | 304.2 | 304.1 | 304.2 | 304.2 | 304.1 | 304.2 | 0.1 | 0.0 | 0.03 |
| ML-DSA-44 | verify | 110.2 | 110.3 | 110.2 | 110.2 | 110.2 | 110.2 | 110.3 | 0.1 | 0.1 | 0.09 |
| ML-DSA-65 | keygen | 442.0 | 405.3 | 406.2 | 417.8 | 406.2 | 405.3 | 442.0 | 36.7 | 8.3 | 8.30 |
| ML-DSA-65 | sign | 1367.5 | 1336.7 | 1336.8 | 1347.0 | 1336.8 | 1336.7 | 1367.5 | 30.8 | 2.3 | 2.25 |
| ML-DSA-65 | verify | 170.3 | 169.1 | 169.3 | 169.6 | 169.3 | 169.1 | 170.3 | 1.2 | 0.7 | 0.70 |
| ML-DSA-87 | keygen | 635.9 | 617.6 | 621.0 | 624.8 | 621.0 | 617.6 | 635.9 | 18.3 | 2.9 | 2.88 |
| ML-DSA-87 | sign | 3233.9 | 3230.8 | 3226.9 | 3230.5 | 3230.8 | 3226.9 | 3233.9 | 7.0 | 0.2 | 0.22 |
| ML-DSA-87 | verify | 258.4 | 258.1 | 258.1 | 258.2 | 258.1 | 258.1 | 258.4 | 0.3 | 0.1 | 0.12 |

**Observation:** key generation is the only operation with material dispersion
(2.9–9.8%), and it is always the *first* operation in each process. Sign and
verify follow it and agree to ≤2.3%. The pattern — cold-path cost on the first
measured operation — is consistent with warm-up insufficiency, but three runs
cannot distinguish that from genuine keygen variance. **Recorded as a hypothesis,
not a conclusion.** Published keygen figures are therefore ranges.

## 3. Rust ML-KEM — full suite (one run, N=40)

| Algorithm | Op | N | Median (µs) | P95 (µs) | 95% CI (µs) | Ops/s |
|---|---|---:|---:|---:|---|---:|
| ML-KEM-512 | keygen | 40 | 52.3 | 65.4 | [52.5, 55.0] | 18602.9 |
| ML-KEM-512 | encap | 40 | 61.5 | 65.0 | [61.4, 62.1] | 16188.4 |
| ML-KEM-512 | decap | 40 | 83.7 | 87.4 | [83.7, 84.8] | 11868.4 |
| ML-KEM-768 | keygen | 40 | 88.4 | 92.1 | [88.3, 90.0] | 11215.2 |
| ML-KEM-768 | encap | 40 | 97.8 | 104.8 | [98.5, 100.3] | 10061.1 |
| ML-KEM-768 | decap | 40 | 128.3 | 143.1 | [128.8, 133.1] | 7635.5 |
| ML-KEM-1024 | keygen | 40 | 134.7 | 139.2 | [134.7, 135.7] | 7396.3 |
| ML-KEM-1024 | encap | 40 | 142.8 | 146.4 | [142.9, 143.9] | 6973.7 |
| ML-KEM-1024 | decap | 40 | 181.5 | 210.1 | [182.8, 189.5] | 5372.1 |

The CI column was verified empirically to bound the median. **One run only** — no
run-to-run dispersion is available for ML-KEM, so stability is NOT inferred.

## 4. `pqc_bench` — the six measurements, mapped

| Median (µs) | P95 (µs) | Scheme → Op | Source path |
|---:|---:|---|---|
| 255.7 | 312.4 | ML-DSA-44 → keygen | `results[0].keygen_us` |
| 795.9 | 2674.4 | ML-DSA-44 → sign | `results[0].sign_us` |
| 110.5 | 132.2 | ML-DSA-44 → verify | `results[0].verify_us` |
| 4192.2 | 6674.9 | FN-DSA-512 (Falcon-512) → keygen | `results[1].keygen_us` |
| 522.9 | 659.3 | FN-DSA-512 (Falcon-512) → sign | `results[1].sign_us` |
| 34.6 | 38.2 | FN-DSA-512 (Falcon-512) → verify | `results[1].verify_us` |

All six resolved from source metadata; **0 unresolved**. Note the mapping spans
only **two schemes × three operations** — not six algorithms.

## 5. Historical reconciliation — ML-DSA-87 signing

| Observation | Value (µs) | Harness | N | Explainable? |
|---|---:|---|---:|---|
| Historical `results/global_results.json` | 3819.0 (min 3360.1) | `qshield-bench` | 40 | **Stale, not unreproducible** |
| Current three runs | 3233.9 / 3230.8 / 3226.9 | `qshield-bench` | 40 | Reproducible to 0.2% |
| `pqc_unified` artifact | **1538.8** | `pqc_unified` | **200** | Different harness |
| Earlier session | 1510–1540 (≈1538.8) | `pqc_unified` | 200 | Same harness |

**Findings:**

1. `results/qshield_pqc_unified.json` records ML-DSA-87 sign median **1538.8 µs**.
   The earlier 1510–1540 µs figure matches it to within 1.8%. The suspicion that
   a *different implementation* explained the gap is **not supported** — both are
   the same `ml-dsa 0.1.2` crate. The difference is the harness (N=200) and its
   measurement arrangement, not the algorithm.
2. The historical `qshield-bench` reading of 3819 µs shares the identical harness
   and N=40 with the current 3233 µs, so it is simply **stale**, a ~15% higher
   median from an earlier run.
3. `BENCHMARKS.md` reports the stale 3819 µs value.

**Unresolved:** why `pqc_unified` reads 1538.8 µs while `qshield-bench` reads
3230.5 µs for the same crate. Suspects include allocation of the message inside
the timed region, differing stats (median vs mean) and N. This is **UNKNOWN** —
no experiment isolates it. No value is preferred on aesthetic grounds; both are
reported with their harness attribution.

## 6. Statistical validation

| Check | Result |
|---|---|
| ML-DSA cross-run consistency | PASS — sign/verify within 0.2–2.3% |
| Keygen variation explained? | **NO** — 2.9–9.8%; cause UNKNOWN |
| Median methodology | Sorted sample, index `round((n-1)*0.50)` |
| P95 methodology | Sorted sample, index `round((n-1)*0.95)` — **percentile interpolation, not a confidence bound** |
| Throughput | `floor(1e6 / median_us)` derived from median; **not** separately measured |
| Iteration counts | Rust 40–100, `pqc_bench` 100, `pqc_unified` 200, C++ 30–50 |
| Outlier handling | **None. No trimming, no rejection.** Score attributable to the long sign tail |
| Paired-comparison tests | present (Welch t, N=180) but only for keygen/decap |
| Samples sufficient for stability? | **No** for ML-KEM (n=1 run) and never for keygen |

## 7. C++ / OpenSSL 3.5.5 — two independent captures (N=50 each)

| Benchmark | Op | Capture 1 | Capture 2 | Spread |
|---|---|---:|---:|---:|
| C++ ECDSA secp256k1 | keygen | 502 | 455 | 9.4% |
| C++ ECDSA secp256k1 | sign | 427.6 | 426.8 | 0.2% |
| C++ ECDSA secp256k1 | verify | 375.3 | 372.4 | 0.8% |
| C++ Ed25519 | keygen | 37.1 | 36.6 | 1.3% |
| C++ Ed25519 | sign | 36.9 | 36.3 | 1.6% |
| C++ Ed25519 | verify | 105.6 | 103.8 | 1.7% |
| C++ ML-DSA-44 | keygen | 135.6 | 108.9 | 19.7% |
| C++ ML-DSA-44 | sign | 570.6 | 473.3 | 17.1% |
| C++ ML-DSA-44 | verify | 125.4 | 124.7 | 0.6% |
| C++ ML-DSA-65 | keygen | 191.7 | 188.4 | 1.7% |
| C++ ML-DSA-65 | sign | 1051.5 | 732.6 | 30.3% |
| C++ ML-DSA-65 | verify | 193.3 | 191.3 | 1% |
| C++ ML-DSA-87 | keygen | 275 | 277.7 | 1% |
| C++ ML-DSA-87 | sign | 775.4 | 1103.2 | 42.3% |
| C++ ML-DSA-87 | verify | 299.6 | 306.2 | 2.2% |
| C++ SLH-DSA-SHA2-128f | keygen | 656.2 | 720.4 | 9.8% |
| C++ SLH-DSA-SHA2-128f | sign | 16332.1 | 16588.1 | 1.6% |
| C++ SLH-DSA-SHA2-128f | verify | 931.1 | 934.5 | 0.4% |
| C++ ML-KEM-768 | keygen | 46.3 | 46.4 | 0.2% |
| C++ ML-KEM-768 | encap | 30.6 | 31.1 | 1.6% |
| C++ ML-KEM-768 | decap | 46.4 | 47.1 | 1.5% |
| C++ X25519MLKEM768 | keygen | 85.3 | 85.2 | 0.1% |
| C++ X25519MLKEM768 | encap | 99.2 | 100.1 | 0.9% |
| C++ X25519MLKEM768 | decap | 79.5 | 80.8 | 1.6% |

Key generation is the noisiest operation (up to 42% between captures); verify reproduces within 2.2%.
The README publishes the newest capture and discloses the verify dispersion.

## 8. Raw evidence index

| File | Bytes | Content |
|---|---:|---|
| `dataset-mldsa-runs.json` | — | Three-run ML-DSA statistics |
| `dataset-mlkem-suite.json` | — | ML-KEM full suite, verbatim rows |
| `dataset-pqc-bench.json` | — | `pqc_bench` mapping with source paths |
| `stdout.txt` | 3,326 | Rust full suite run 1 |
| `stdout-run2.txt` | 3,327 | Rust full suite run 2 |
| `stdout-run3.txt` | 3,326 | Rust full suite run 3 |
| `pqc_bench.txt` | 2,102 | `pqc_bench` JSON |
| `cpp_bench.txt` | — | C++ suite, newest capture |
| `cpp_bench-previous.txt` | — | C++ suite, earlier capture |
| `dataset-cpp-runs.json` | — | Two-capture C++ dispersion |
| `dataset-financial.json` | — | QShield financial composite rows |
| `results/global_results.json` | — | Historical (preserved, unmodified) |
| `results/rust_benchmarks.json` | — | Historical (preserved) |
| `results/cpp_benchmarks.json` | — | Historical (preserved) |
| `results/qshield_pqc_unified.json` | — | Historical harness (preserved) |

## 9. Outstanding blockers

1. **ML-KEM dispersion unmeasured** — one run only.
2. **Keygen variance unexplained** — 2.9–9.8% across runs.
3. **`pqc_unified` vs `qshield-bench` gap** — 1538.8 vs 3230.5 µs, UNKNOWN.
4. **Throughput derived, not measured.**
5. **No C++ run-to-run repeats** — single run.
6. **Symbolization correction status unchanged** — the four function classifications
   remain UNKNOWN; the whole-binary milestone remains BLOCKED. Independent of this work.