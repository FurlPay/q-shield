# Q-SHIELD Benchmark Report

Generated automatically by the `qshield-bench` benchmark intelligence pipeline.

* Generated (Unix): 1796654702
* Runs ingested: 10
* Watched directory: `C:\Users\ashut\Downloads\ECC security research\q-shield\crates\..\results\benchmark_runs\2026-12-07-qshield-bench`
* Regression gate: Welch t-test, alpha=0.01, |t|>=2.5, effect floor 2%

## Latest run

* Source: `dataset-cpp-runs.json`
* Run key: `derived:057ca03250cd703a6a12406de79ad4422afda9e70bf51560a0165b86fe6c920d:05ac1226f373864aca2a6144c85b59d242e5a2a9811d5917750a6a289cfa7fb5:1796654702`
* SHA-256: `05ac1226f373864aca2a6144c85b59d242e5a2a9811d5917750a6a289cfa7fb5`
* Measurement: `derived:057ca03250cd703a6a12406de79ad4422afda9e70bf51560a0165b86fe6c920d`
* Format: dataset
* Rows: 48
* Capture (Unix): 1796652997143

**Reliability:** HIGH

## Comparison: **INSUFFICIENT_DATA**

Compared: `dataset-cpp-runs.json`

Previous: `cpp_bench-previous.txt`

Shared with the previous run: 24 of 48 latest rows.

Measurements present in **both** runs: median 24/48, P95 0/48, CI 0/48, ops/s 0/48. Welch t-test performed on 0/48.

> P95 recorded by 24/48 rows of the previous run and 0/48 rows of the latest run. A metric absent from one side is UNKNOWN there; it is not zero and not unchanged.

> CI recorded by 24/48 rows of the previous run and 0/48 rows of the latest run. A metric absent from one side is UNKNOWN there; it is not zero and not unchanged.

> ops/s recorded by 24/48 rows of the previous run and 0/48 rows of the latest run. A metric absent from one side is UNKNOWN there; it is not zero and not unchanged.

> **Evidence basis: INSUFFICIENT_DATA. PRELIMINARY descriptive comparison.** No Welch t-test could be run, because the archived artifacts contain summary statistics (median/P95) and not individual timing observations. No significance, improvement or regression is claimed; the percentages below are descriptive only.

> The latest run records **no P95 and no confidence interval**. Those columns stay UNKNOWN; nothing is inferred.

> Excluded because they record the **same measurement** as the latest run (verified via parent capture hash 057ca03250cd703a6a12406de79ad4422afda9e70bf51560a0165b86fe6c920d): cpp_bench.txt. A difference between them would measure file derivation, not performance.

> **No independent baseline exists for this measurement.** The latest run is a `dataset` artifact and no historical run is an independent capture of it, so no per-operation change can be established.

| Class | Benchmark / operation | Median prev | Median now | Delta | P95 prev | P95 now | Verdict |
|---|---|---:|---:|---:|---:|---:|---|
| classical-ecdsa | C++ ECDSA secp256k1 / keygen | 502.0 | 455.0 | -47.00 us (-9.36%) | 829.7 | UNKNOWN | INSUFFICIENT_DATA |
| classical-ecdsa | C++ ECDSA secp256k1 / sign | 427.6 | 426.8 | -0.80 us (-0.19%) | 667.0 | UNKNOWN | INSUFFICIENT_DATA |
| classical-ecdsa | C++ ECDSA secp256k1 / verify | 375.3 | 372.4 | -2.90 us (-0.77%) | 471.8 | UNKNOWN | INSUFFICIENT_DATA |
| classical-ed25519 | C++ Ed25519 / keygen | 37.1 | 36.6 | -0.50 us (-1.35%) | 56.8 | UNKNOWN | INSUFFICIENT_DATA |
| classical-ed25519 | C++ Ed25519 / sign | 36.9 | 36.3 | -0.60 us (-1.63%) | 37.0 | UNKNOWN | INSUFFICIENT_DATA |
| classical-ed25519 | C++ Ed25519 / verify | 105.6 | 103.8 | -1.80 us (-1.70%) | 124.5 | UNKNOWN | INSUFFICIENT_DATA |
| lattice-ml-dsa | C++ ML-DSA-44 / keygen | 135.6 | 108.9 | -26.70 us (-19.69%) | 228.7 | UNKNOWN | INSUFFICIENT_DATA |
| lattice-ml-dsa | C++ ML-DSA-44 / sign | 570.6 | 473.3 | -97.30 us (-17.05%) | 1702.2 | UNKNOWN | INSUFFICIENT_DATA |
| lattice-ml-dsa | C++ ML-DSA-44 / verify | 125.4 | 124.7 | -0.70 us (-0.56%) | 151.8 | UNKNOWN | INSUFFICIENT_DATA |
| lattice-ml-dsa | C++ ML-DSA-65 / keygen | 191.7 | 188.4 | -3.30 us (-1.72%) | 296.0 | UNKNOWN | INSUFFICIENT_DATA |
| lattice-ml-dsa | C++ ML-DSA-65 / sign | 1051.5 | 732.6 | -318.90 us (-30.33%) | 2716.2 | UNKNOWN | INSUFFICIENT_DATA |
| lattice-ml-dsa | C++ ML-DSA-65 / verify | 193.3 | 191.3 | -2.00 us (-1.03%) | 273.8 | UNKNOWN | INSUFFICIENT_DATA |
| lattice-ml-dsa | C++ ML-DSA-87 / keygen | 275.0 | 277.7 | +2.70 us (+0.98%) | 436.2 | UNKNOWN | INSUFFICIENT_DATA |
| lattice-ml-dsa | C++ ML-DSA-87 / sign | 775.4 | 1103.2 | +327.80 us (+42.27%) | 2366.1 | UNKNOWN | INSUFFICIENT_DATA |
| lattice-ml-dsa | C++ ML-DSA-87 / verify | 299.6 | 306.2 | +6.60 us (+2.20%) | 331.3 | UNKNOWN | INSUFFICIENT_DATA |
| pq-kem-ml-kem | C++ ML-KEM-768 / decap | 46.4 | 47.1 | +0.70 us (+1.51%) | 51.7 | UNKNOWN | INSUFFICIENT_DATA |
| pq-kem-ml-kem | C++ ML-KEM-768 / encap | 30.6 | 31.1 | +0.50 us (+1.63%) | 32.8 | UNKNOWN | INSUFFICIENT_DATA |
| pq-kem-ml-kem | C++ ML-KEM-768 / keygen | 46.3 | 46.4 | +0.10 us (+0.22%) | 67.3 | UNKNOWN | INSUFFICIENT_DATA |
| hash-slh-dsa | C++ SLH-DSA-SHA2-128f / keygen | 656.2 | 720.4 | +64.20 us (+9.78%) | 792.7 | UNKNOWN | INSUFFICIENT_DATA |
| hash-slh-dsa | C++ SLH-DSA-SHA2-128f / sign | 16332.1 | 16588.1 | +256.00 us (+1.57%) | 18906.6 | UNKNOWN | INSUFFICIENT_DATA |
| hash-slh-dsa | C++ SLH-DSA-SHA2-128f / verify | 931.1 | 934.5 | +3.40 us (+0.37%) | 1049.2 | UNKNOWN | INSUFFICIENT_DATA |
| hybrid-kx | C++ X25519MLKEM768 / decap | 79.5 | 80.8 | +1.30 us (+1.64%) | 95.7 | UNKNOWN | INSUFFICIENT_DATA |
| hybrid-kx | C++ X25519MLKEM768 / encap | 99.2 | 100.1 | +0.90 us (+0.91%) | 121.5 | UNKNOWN | INSUFFICIENT_DATA |
| hybrid-kx | C++ X25519MLKEM768 / keygen | 85.3 | 85.2 | -0.10 us (-0.12%) | 136.3 | UNKNOWN | INSUFFICIENT_DATA |

### Machine-readable evidence

* `statistical-evidence.json` - per-operation verdicts, evidence mode and the exact test, if any (0/24 rows carry a completed test).
* `run-manifest.json` - every ingested run with its SHA-256, measurement id, parent hash and stated environment.
* `benchmark-validation.json` - per-row schema findings, including metrics no row states.


### Regression evidence

* No change cleared the significance gates this cycle.

### Preliminary (explicitly not findings)

* none

## Cryptographic classification coverage

* ECDSA secp256k1: 16
* Ed25519: 12
* ML-DSA: 93
* SLH-DSA: 12
* ML-KEM: 43
* X25519MLKEM768: 12
* Unclassified (still processed): 18
