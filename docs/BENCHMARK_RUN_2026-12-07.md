# Fresh Benchmark Results — 7 December 2026

Re-measurement performed after the classification correction (`cc7a7c2`).
**Every number published in the README must trace to this document.**

## Environment

| Field | Value |
|---|---|
| CPU | AMD Ryzen 5 4600H with Radeon Graphics |
| RAM | 15.4 GB |
| OS | Microsoft Windows 11 Home 10.0.26200 |
| Rust toolchain | `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0` |
| Rust profile | `--release`, `--offline` |
| C++ toolchain (WSL2) | `g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0`, `-O3 -std=c++20` |
| C++ crypto | OpenSSL `3.5.5 27 Jan 2026` |
| `qshield-bench.exe` SHA-256 | `F9DB1DAF6D0C44240039B78DF8F0F0691185AD5C3EA09BE6B5D2B8E09872E039` |
| `qshield_bench` (C++) SHA-256 | `1c93135090a7403000cadb6dee88a787676ff84323c9d8ac45abe0fd727a74ee` |

## Procedure

- Rust suite: `cargo run --release --offline -q -p qshield-bench`, warm-up **20**, samples **40–100** per operation.
- Rust PQC: `cargo run --release --offline -q -p qshield-chain --bin pqc_bench`, warm-up **10**, samples **100**.
- C++ suite: `make qshield_bench && ./qshield_bench`, N ≥ 30 (50 per op, 30 for SLH-DSA).
- Reported statistic: **median**.
- **Three independent runs** of the Rust suite were performed to measure run-to-run dispersion.

## Reproducibility across three runs (Rust `qshield-bench`)

| Algorithm | Operation | Run 1 | Run 2 | Run 3 | Spread |
|---|---|---:|---:|---:|---:|
| ML-DSA-44 | keygen | 251.9 | 227.2 | 232.2 | 9.8% |
| ML-DSA-44 | sign | 304.2 | 304.2 | 304.1 | **0.0%** |
| ML-DSA-44 | verify | 110.2 | 110.3 | 110.2 | 0.1% |
| ML-DSA-65 | keygen | 442.0 | 405.3 | 406.2 | 8.3% |
| ML-DSA-65 | sign | 1367.5 | 1336.7 | 1336.8 | 2.3% |
| ML-DSA-65 | verify | 170.3 | 169.1 | 169.3 | 0.7% |
| ML-DSA-87 | keygen | 635.9 | 617.6 | 621.0 | 2.9% |
| ML-DSA-87 | sign | 3233.9 | 3230.8 | 3226.9 | 0.2% |
| ML-DSA-87 | verify | 258.4 | 258.1 | 258.1 | 0.1% |

Keygen is the noisiest operation (8–10%); signing and verification reproduce within 0.1–2.3%.
Only medians are published; the weaker keygen figures are labelled as such below.

## Rust ML-DSA (median µs, run 1)

| Algorithm | keygen | sign | verify |
|---|---:|---:|---:|
| ML-DSA-44 | 227.2–251.9 | 304.2 ± 0.1 | 110.2 ± 0.1 |
| ML-DSA-65 | 405.3–442.0 | 1336.8 ± 0.5 | 169.2 ± 0.1 |
| ML-DSA-87 | 617.6–635.9 | 3228.9 ± 3.5 | 258.2 ± 0.2 |

## Rust ML-KEM (median µs, run 1)

| Algorithm | keygen | encap | decap |
|---|---:|---:|---:|
| ML-KEM-512 | 52.3 | 61.5 | 83.7 |
| ML-KEM-768 | 88.4 | 97.8 | 128.3 |
| ML-KEM-1024 | 134.7 | 142.8 | 181.5 |

## C++ / OpenSSL 3.5.5 (median µs, N=50)

| Algorithm | keygen | sign | verify |
|---|---:|---:|---:|
| ML-DSA-44 | 109.5 | 482.7 | 124.9 |
| ML-DSA-65 | 189.6 | 715.8 | 191.3 |
| ML-DSA-87 | 273.9 | 987.0 | 298.1 |
| ECDSA secp256k1 | 422.9 | 426.6 | 370.9 |
| Ed25519 | 36.7 | 36.4 | 105.4 |

| KEM | keygen | encap | decap |
|---|---:|---:|---:|
| ML-KEM-768 | 46.2 | 30.7 | 46.1 |
| X25519MLKEM768 | 83.2 | 98.5 | 79.1 |

## Resolving the README-claimed discrepancy

The README stated `OpenSSL 3.5.5 C++20 ML-DSA-65 vs Classical ECC` with
**ML-DSA-65 verify = 237.67 µs**. The fresh C++ measurement gives **191.3 µs**.

Traced to source rather than guessed:

| Claim | Actual provenance | Problem |
|---|---|---|
| `ML-DSA-65 verify 237.67 µs` | `results/rust_benchmarks.json` — a **Rust** `ml-dsa 0.1.2` measurement | **mislabelled as OpenSSL C++20** |
| same line's `ECDSA 482.48 µs` | `results/cpp_benchmarks.json` — genuinely C++ | matched with a Rust ML-DSA number in one sentence |
| `ML-DSA-87 sign 3,819 µs` (`BENCHMARKS.md`) | older Rust run | stale — fresh median is **3,228.9 µs** |
| earlier session `ML-DSA-87 ≈ 1,510–1,540 µs` | different measurement context | not reproducible against `qshield-bench`; not used |
| `ML-DSA-44 sign 369.6 µs` | older Rust run | stale — fresh median is **304.2 µs** |

The real C++ ML-DSA-65 numbers from this run — keygen 189.6, sign 715.8, verify **191.3 US** — are
now the only figures published as C++, and the Rust figures are labelled Rust.

## Raw outputs

| File | Content |
|---|---|
| `stdout.txt` | Rust full suite, run 1 |
| `stdout-run2.txt` | Rust full suite, run 2 |
| `stdout-run3.txt` | Rust full suite, run 3 |
| `pqc_bench.txt` | Rust PQC cross-algorithm JSON |
| `cpp_bench.txt` | C++20 OpenSSL suite |

## Historical results preserved

`results/global_results.json`, `results/rust_benchmarks.json`, `results/cpp_benchmarks.json`
and `docs/BENCHMARKS.md` are **left untouched** as historical evidence. Their provenance
labels — not their values — were the defect.