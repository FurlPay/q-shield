# FurlPay Q-SHIELD — Phase 03 Statistical Benchmark Report

**Programme:** FurlPay Q-SHIELD (Phase 03 Independent Cryptographic Laboratory)  
**Measurement Policy:** Primary comparisons execute **$N = 30$ independent timed runs** (after warm-up iterations), recording median, mean, standard deviation, and P95 on identical CPU hardware, never comparing GPU runs against CPU runs as equivalent workloads and explicitly marking unavailable backends (`BLOCKED`).

---

## 1. Test Environment & Compiler Baselines

| Parameter | Host Specification |
|---|---|
| **CPU** | AMD Ryzen 5 4600H (x86-64, 12 logical Windows threads; 10 WSL2 vCPUs; AVX2 + hardware SHA-NI + BMI1/2; **no AVX-512**) |
| **OS (Rust Lab)** | Windows 11 x86-64 (`cargo 1.100.0 --release`) |
| **OS (C++20 / Upstream CPU Solvers)** | WSL2 Ubuntu Linux (`6.6.87.2-microsoft-standard-WSL2 x86_64`), `g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0`, `OpenSSL 3.5.5 27 Jan 2026` |
| **Warm-up Protocol** | 2 warm-ups before upstream `search_*` batches; 3 warm-ups before C++20 `qshield_pqsb_opt` suites; 2–5 warm-ups in Rust `pqsb-benchmarks` |

---

## 2. Matched-Workload C++ Mode-4 Solver Comparison (`PQSB` CPU vs. `qshield_pqsb_opt`)

**Workload:** PQSB SegWit-Pin Level 80 Mode-4 BIP-143 double-SHA256 P2WSH midstate search ($2^{21} = 2,097,152$ tries/sample for upstream binaries & 1-thread Q-SHIELD; $N \times 2^{20}$ tries/sample for Q-SHIELD $N$-thread runs; $N=30$ measured samples each). Source data: [`results/phase3/cpp_solver_comparison.json`](../../results/phase3/cpp_solver_comparison.json).

### Correctness Verification Pre-Gate (Before Timing)
- `self_test_openssl_bit_exact: true` — 4-way interleaved SHA-NI Mode-4 compressor matches OpenSSL `SHA256(SHA256(preimage))` bit-for-bit across all 4 lanes on real 156-byte BIP-143 preimages.
- `portable_shani_hit_agreement: true` — Over $131,072$ Mode-4 candidate evaluations, both the portable C++ fallback (`run_mode4_portable`) and 4-way SHA-NI (`bench_mode4_interleaved_shani`) detect the exact same `2` hits (`hit_sample_128k: 2`).
- `F-04` `uint32_t` locktime range overflow guard verified (`g_start + span > 2^32` rejected cleanly).

### Empirical Throughput Table (`M tries/sec`, Higher Is Better)

| Implementation & Flags | Threads | Median (`M/s`) | Mean (`M/s`) | StdDev (`M/s`) | P95 (`M/s`) | Notes & Workload Status |
|---|---:|---:|---:|---:|---:|---|
| Upstream `PQSB` `search_cpu` (`-O2`, `--lanes 8` AVX2) | 1 | 2.589 | 2.545 | 0.376 | 3.084 | **BENCHMARKED** (`2.587 M/s` wall median) |
| Upstream `PQSB` `search_cpu` (`-O2`, `--lanes 8` AVX2) | 4 | 9.986 | 9.725 | 0.535 | 10.486 | **BENCHMARKED** (`9.732 M/s` wall median) |
| Upstream `PQSB` `search_cpu` (`-O3 -march=native`, `--lanes 8` AVX2) | 4 | 11.651 | 11.444 | 0.707 | 12.336 | **BENCHMARKED** (`11.219 M/s` wall median) |
| Upstream `PQSB` `search_cpu` (`-O3 -march=native`, `--lanes 8` AVX2) | 10 | 17.476 | 16.907 | 0.809 | 17.476 | **BENCHMARKED** (`16.472 M/s` wall median) |
| Upstream `PQSB` `search_shani_cpu` (`-O2`, `--lanes 1` SHA-NI) | 1 | **3.813** | 3.813 | 0.279 | 4.194 | **BENCHMARKED** (Fastest 1-thread via `sha256_compress_from` skip-round optimization) |
| Upstream `PQSB` `search_shani_cpu` (`-O2`, `--lanes 1` SHA-NI) | 4 | 13.107 | 12.677 | 1.304 | 13.981 | **BENCHMARKED** (`12.739 M/s` wall median) |
| Upstream `PQSB` `search_shani_cpu` (`-O3 -march=native`, `--lanes 1` SHA-NI) | 4 | **14.980** | 14.818 | 2.291 | 17.476 | **BENCHMARKED** (Fastest 4-thread CPU) |
| Upstream `PQSB` `search_shani_cpu` (`-O3 -march=native`, `--lanes 1` SHA-NI) | 10 | 26.214 | 25.061 | 3.123 | 29.959 | **BENCHMARKED** (`24.365 M/s` wall median) |
| **Q-SHIELD `qshield_pqsb_opt` (`-O3 -march=native`, 4-Way SHA-NI)** | 1 | 3.092–3.420 | 3.208–3.590 | 0.761–0.786 | 4.426–4.663 | **BENCHMARKED** (`~1.2–1.3x` faster than upstream AVX2 1T; slower than upstream SHA-NI `skip`-round 1T) |
| **Q-SHIELD `qshield_pqsb_opt` (`-O3 -march=native`, 4-Way SHA-NI)** | 4 | 12.314 | 12.655 | 2.044 | 16.672 | **BENCHMARKED** (`3.982x` 4T scaling; beats `search_cpu` `-O3`, trails `search_shani_o3`) |
| **Q-SHIELD `qshield_pqsb_opt` (`-O3 -march=native`, 4-Way SHA-NI)** | 10 | **30.174** | **29.439** | 4.019 | 34.016 | **BENCHMARKED** (`8.823x` 10T scaling; **`+15.1%` over upstream `search_shani_o3` 10T** and **`1.73x` over AVX2 10T**) |

### Honest Architectural Analysis
1. **Why upstream `search_shani_cpu` leads at `1` and `4` threads (`3.813 / 14.980 M/s` vs `3.092–3.420 / 12.314 M/s`):** Upstream `sha256_x86.h::sha256_compress_from` pre-computes intermediate working variables `(a..h)` up to word `skip` before `nLockTime`, allowing 1-thread instances to skip the initial quad(s) of each inner block while reusing `K + W` tables when invariant.
2. **Why Q-SHIELD 4-way interleaving pulls ahead at `10` threads (`30.174 M/s` vs `26.214 M/s`):** At full SMT saturation (10 logical workers on 6 Zen 2 cores), interleaving 4 independent digests overlaps dependent SHA-NI round pipeline stalls cleanly and avoids single-process dispatch/job-loop overhead (`8.82x` scaling vs upstream's `6.87x`).
3. **Combined Frontier Opportunity:** Merging upstream's `skip`-round `sha256_compress_from` prefix skipping **with** Q-SHIELD's register-only 4-way interleaved SHA-NI pipeline is a clear follow-on optimization candidate cleanly separated for future testing.

---

## 3. Pure-Rust Phase 03 Hash-Based Signature & PQSB Consensus Benchmarks (`N = 30`)

Source: [`results/phase3/pqsb_benchmarks.json`](../../results/phase3/pqsb_benchmarks.json) (`cargo run --release --offline -p pqsb-benchmarks -- --samples 30`). Note: Pure-Rust multi-threaded Level-80 Mode-4 midstate solver is an unoptimized portable reference (`220,484 tries/s` over a 250k budget on 12 threads), demonstrating why native x86-64 SHA-NI / GPU acceleration (`>130x` faster in C++20) is mandatory for Mode-4 search.

| Scheme / Operation (`pqsb-benchmarks`) | Samples | Median (`us`) | P95 (`us`) | Mean (`us`) | StdDev (`us`) | Ops/s (at Median) | Sig / Proof (B) | PK (B) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `WOTS+ (w=16, SHA-256)` Sign | 30 | 26.90 | 29.70 | 27.48 | 2.05 | 37,174.7 | 2,144 | 32 |
| `WOTS+ (w=16, SHA-256)` Verify | 30 | 81.80 | 85.30 | 82.06 | 1.15 | 12,224.9 | 2,144 | 32 |
| `WOTS+ (w=4, SHA-256)` Sign | 30 | 24.30 | 24.40 | 24.34 | 0.05 | 41,152.3 | 4,256 | 32 |
| `WOTS+ (w=4, SHA-256)` Verify | 30 | 33.70 | 34.00 | 33.82 | 0.74 | 29,673.6 | 4,256 | 32 |
| `Lamport OTS (SHA-256)` Verify | 30 | 137.35 | 155.80 | 141.33 | 8.49 | 7,280.7 | 8,192 | 32 |
| `XMSS (H=4, w=16)` KeyGen (16 leaves) | 30 | 1,769.90 | 2,157.10 | 1,817.77 | 146.02 | 565.0 | 2,272 | 32 |
| `XMSS (H=8, w=16)` Verify | 30 | 83.30 | 98.60 | 86.03 | 5.86 | 12,004.8 | 2,400 | 32 |
| `PQSB SegWit-Pin (N=79, h=9, k=4)` KeyGen + Script | 30 | 200.50 | 301.40 | 214.91 | 42.54 | 4,987.5 | 3,420 | 32 |
| `PQSB SegWit-Pin (N=79, h=9, k=4)` Consensus VM Verify (37 ECDSA checks) | 30 | 94,427.25 | 152,595.10 | 104,890.89 | 22,760.75 | 10.6 | 3,997 (raw tx) | 34 (`scriptPubKey`) |

---

## 4. OpenSSL `3.5.5` C++20 & Phase 2 Cryptographic Baselines (`N = 30..50`)

Reproduced baseline references from [`results/cpp_benchmarks.json`](../../results/cpp_benchmarks.json) and [`results/rust_benchmarks.json`](../../results/rust_benchmarks.json):
- **C++20 OpenSSL `3.5.5` (`WSL2 x86_64`, `N=50`):**
  - `ML-DSA-65` Verify median **`237.67 us`** (`3,626.05 ops/s`, P95 `405.10 us`, 3,309 B sig / 1,952 B pk) vs `ECDSA secp256k1` Verify median **`482.48 us`** (`2,052.93 ops/s`, 70 B sig / 88 B DER pk) vs `Ed25519` Verify **`108.91 us`** (`8,385.58 ops/s`, 64 B / 32 B).
  - `X25519MLKEM768` Encap **`102.48 us`** / Decap **`81.41 us`**; `SLH-DSA-SHA2-128f` (`N=30`) Sign **`17,342.90 us`** / Verify **`994.60 us`** (`17,088` B sig).
- **Pure-Rust `qshield-bench` (`Windows x86_64`, `N=30..40`):**
  - Hybrid `ML-DSA-65 + Merkle-WOTS+ (H=8)` `authorize_withdrawal`: median **`1,880.05 us`** (`5,709` B composite); `verify_and_apply`: median **`374.15 us`** (`2,458.24 ops/s`).
  - Side-channel Welch `t`-tests (`N=180` samples/class): `ML-DSA-65` KeyGen (`t = -0.541`) and `ML-KEM-768` FO Decap (`t = -0.579`) pass `|t| < 4.5`.

---

## 5. Architecture & Hardware Backend Availability (Task 03.3)

| Backend Architecture | Availability on Current Host | Observed Result / Action |
|---|---|---|
| **x86-64 AVX2 + SHA-NI (`qshield_pqsb_opt`, `search_shani_cpu`)** | **Available (AMD Ryzen 5 4600H)** | **BENCHMARKED** (`30.174 M/s` Q-SHIELD 10T; `26.214 M/s` PQSB `-O3` 10T) |
| **x86-64 Portable C++ Fallback (`run_mode4_portable`)** | **Available** | **TESTED** (Bit-exact hit match vs SHA-NI over `131,072` tries) |
| **x86-64 AVX-512** | **Unavailable (Ryzen 5 4600H lacks `avx512f`)** | **BLOCKED** — No AVX-512 emulation claims made |
| **NVIDIA CUDA (`nvcc` / `search.cu`)** | **Unavailable (`nvcc` / NVIDIA GPU absent)** | **BLOCKED** — Upstream CUDA `search.cu` preserved untouched; build steps documented; published PQSB RTX 5090 rates (`4.05 G/s` Mode-4) remain strictly **attributed to upstream documentation** and never compared 1:1 against CPU cores |
| **Apple Metal (`macOS arm64`)** | **Unavailable (Windows / WSL2 host)** | **BLOCKED** — `search_metal` preserved untouched in `PQSB-main/` |
| **ARMv8 NEON+SHA2 (`sha256_armv8.h`)** | **Unavailable (x86-64 CPU)** | **BLOCKED** — Matches Finding `F-13`; zero fabricated ARM measurements |
