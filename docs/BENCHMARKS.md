# FurlPay Q-SHIELD Verified Benchmarks & Formal Audit Results

All measurements below were executed directly on local hardware (Windows 11 x86-64 for Rust `1.100.0` `--release` & Lean `4.35.0`; WSL2 Linux x86-64 GCC `15.2.0` `-O3 -std=c++20` + OpenSSL `3.5.5 27 Jan 2026` for C++20 and C11). Every benchmark suite below complies with the Global Benchmarking Programme Rule 5 (**$N \ge 30$ independent iterations**, reporting **median, P95, 95% confidence interval, throughput ops/s**, compiler flags, and negative/tamper validation).

Machine-readable datasets live in [`../results/global_results.json`](../results/global_results.json), [`../results/benchmarks_summary.csv`](../results/benchmarks_summary.csv), [`../results/rust_benchmarks.json`](../results/rust_benchmarks.json), and [`../results/cpp_benchmarks.json`](../results/cpp_benchmarks.json).

---

## 1. Pure-Rust Global Statistical Benchmarks (`cargo run --release --offline -p qshield-bench`)

Measured across **`29` benchmarks** (`N = 30..100` samples per benchmark, `#![forbid(unsafe_code)]`, `rustc --release`):

| Division | Benchmark | Op | N | Median (us) | P95 (us) | 95% CI (us) | Ops/sec |
|---|---|---|---:|---:|---:|---|---:|
| `Q-SHIELD-CIRCUIT` | Reversible Cuccaro 64b Sim | `execute_trace` | 40 | 115.8 | 136.9 | [109.9, 125.3] | 8,501.8 |
| `Q-SHIELD-QA` | Babbush26 + Poisson Model | `evaluate` | 100 | 0.2 | 0.2 | [0.2, 0.2] | 5,464,480.9 |
| `Q-SHIELD-ZK` | KoalaBear+SHA256 64b Adder | `prove` | 30 | 2,141.4 | 2,536.4 | [2,115.4, 2,241.8] | 459.0 |
| `Q-SHIELD-ZK` | KoalaBear+SHA256 64b Adder | `verify` | 40 | 16.2 | 16.2 | [16.2, 16.2] | 61,785.6 |
| `Q-SHIELD-ZK` | Recursive Fold (4 leaves / L=2) | `fold_and_prove` | 30 | 72.0 | 89.9 | [73.1, 77.6] | 13,276.7 |
| `Q-SHIELD-ZK` | Recursive Fold (4 leaves / L=2) | `verify_batch` | 30 | 75.0 | 92.2 | [74.2, 79.4] | 13,013.5 |
| `Q-SHIELD-PQC` | BIP-340 Schnorr secp256k1 (ref U256) | `sign` | 30 | 7,065.8 | 8,492.9 | [7,045.2, 7,477.2] | 137.7 |
| `Q-SHIELD-PQC` | BIP-340 Schnorr secp256k1 (ref U256) | `verify` | 30 | 6,931.7 | 8,521.0 | [7,003.1, 7,555.8] | 137.4 |
| `Q-SHIELD-PQC` | Rust `ML-DSA-44` | `keygen` | 40 | 242.1 | 362.7 | [256.5, 290.8] | 3,654.1 |
| `Q-SHIELD-PQC` | Rust `ML-DSA-44` | `sign` | 40 | 369.6 | 398.5 | [349.2, 368.6] | 2,786.3 |
| `Q-SHIELD-PQC` | Rust `ML-DSA-44` | `verify` | 40 | 134.9 | 153.6 | [128.9, 163.4] | 6,843.3 |
| `Q-SHIELD-PQC` | Rust `ML-DSA-65` | `keygen` | 40 | 463.8 | 670.9 | [465.8, 569.6] | 1,931.4 |
| `Q-SHIELD-PQC` | Rust `ML-DSA-65` | `sign` | 40 | 1,460.6 | 1,851.9 | [1,470.8, 1,570.7] | 657.6 |
| `Q-SHIELD-PQC` | Rust `ML-DSA-65` | `verify` | 40 | 177.8 | 243.0 | [181.1, 198.3] | 5,271.7 |
| `Q-SHIELD-PQC` | Rust `ML-DSA-87` | `keygen` | 40 | 699.9 | 957.9 | [711.1, 793.1] | 1,329.6 |
| `Q-SHIELD-PQC` | Rust `ML-DSA-87` | `sign` | 40 | 3,819.0 | 5,392.9 | [3,735.7, 4,453.5] | 244.2 |
| `Q-SHIELD-PQC` | Rust `ML-DSA-87` | `verify` | 40 | 293.8 | 351.0 | [293.2, 317.3] | 3,276.0 |
| `Q-SHIELD-PQC` | Rust `ML-KEM-512` | `keygen` | 40 | 62.1 | 140.7 | [65.1, 82.8] | 13,524.5 |
| `Q-SHIELD-PQC` | Rust `ML-KEM-512` | `encap` | 40 | 65.4 | 86.3 | [65.5, 75.1] | 14,230.8 |
| `Q-SHIELD-PQC` | Rust `ML-KEM-512` | `decap` | 40 | 115.2 | 145.5 | [110.7, 120.4] | 8,653.3 |
| `Q-SHIELD-PQC` | Rust `ML-KEM-768` | `keygen` | 40 | 101.8 | 183.2 | [105.1, 125.1] | 8,686.6 |
| `Q-SHIELD-PQC` | Rust `ML-KEM-768` | `encap` | 40 | 103.3 | 136.1 | [101.1, 131.8] | 8,584.8 |
| `Q-SHIELD-PQC` | Rust `ML-KEM-768` | `decap` | 40 | 134.4 | 162.2 | [136.5, 143.8] | 7,135.0 |
| `Q-SHIELD-PQC` | Rust `ML-KEM-1024` | `keygen` | 40 | 141.9 | 185.8 | [144.8, 154.4] | 6,683.4 |
| `Q-SHIELD-PQC` | Rust `ML-KEM-1024` | `encap` | 40 | 153.4 | 196.6 | [156.3, 168.1] | 6,164.8 |
| `Q-SHIELD-PQC` | Rust `ML-KEM-1024` | `decap` | 40 | 229.3 | 256.4 | [227.7, 238.2] | 4,293.6 |
| `Q-SHIELD-FIN` | `ML-DSA-65+Merkle-WOTS+ (H=8)` | `authorize_withdrawal` | 40 | 1,880.0 | 4,904.8 | [1,913.4, 2,824.9] | 422.1 |
| `Q-SHIELD-FIN` | `ML-DSA-65+Merkle-WOTS+ (H=8)` | `verify_and_apply` | 40 | 374.1 | 506.0 | [376.1, 437.5] | 2,458.2 |
| `Q-SHIELD-FIN` | `ML-KEM-768` Settlement Relay | `seal_and_open` | 40 | 460.8 | 636.1 | [439.3, 588.8] | 1,945.4 |

### Constant-Time Welch `t`-Test Telemetry (`N = 180` interleaved samples/class)
- **`ML-DSA-65 KeyGen` (Fixed vs Varying Seed):** `mean_fixed = 564.5 us`, `mean_var = 579.3 us`, **`t = -0.541`** (`|t| < 4.5` PASS).
- **`ML-KEM-768 FO Decap` (Valid vs Tampered Ciphertext):** `mean_valid = 153.4 us`, `mean_invalid = 155.8 us`, **`t = -0.579`** (`|t| < 4.5` PASS).

---

## 2. C++20 Global Statistical Benchmarks (`cpp/qshield_bench`, OpenSSL `3.5.5 27 Jan 2026`)

Measured across **`24` benchmarks** (`g++ -O3 -std=c++20 -Wall -Wextra -Werror`, **`Peak RSS = 9,344 KB`** via `getrusage(RUSAGE_SELF)`):

| C++20 Benchmark | Op | N | Median (us) | P95 (us) | 95% CI (us) | Ops/sec |
|---|---|---:|---:|---:|---|---:|
| `C++ ECDSA secp256k1` | `keygen` | 50 | 437.3 | 618.8 | [383.8, 690.7] | 1,861.3 |
| `C++ ECDSA secp256k1` | `sign` | 50 | 444.6 | 637.8 | [450.2, 519.0] | 2,063.5 |
| `C++ ECDSA secp256k1` | `verify` | 50 | 482.5 | 613.1 | [464.3, 509.9] | 2,052.9 |
| `C++ Ed25519` | `keygen` | 50 | 37.8 | 99.5 | [40.0, 48.6] | 22,579.4 |
| `C++ Ed25519` | `sign` | 50 | 37.8 | 60.0 | [38.2, 42.2] | 24,895.0 |
| `C++ Ed25519` | `verify` | 50 | 108.9 | 157.7 | [114.3, 124.2] | 8,385.6 |
| `C++ ML-DSA-44` | `keygen` | 50 | 111.9 | 281.2 | [119.7, 177.1] | 6,738.8 |
| `C++ ML-DSA-44` | `sign` | 50 | 566.6 | 1,964.6 | [563.1, 850.5] | 1,414.8 |
| `C++ ML-DSA-44` | `verify` | 50 | 170.4 | 216.8 | [167.0, 179.2] | 5,775.8 |
| `C++ ML-DSA-65` | `keygen` | 50 | 229.3 | 312.9 | [225.5, 256.7] | 4,147.1 |
| `C++ ML-DSA-65` | `sign` | 50 | 1,044.3 | 4,429.9 | [1,242.2, 2,005.0] | 615.9 |
| `C++ ML-DSA-65` | `verify` | 50 | 237.7 | 405.1 | [253.3, 298.3] | 3,626.0 |
| `C++ ML-DSA-87` | `keygen` | 50 | 349.1 | 490.7 | [359.0, 395.0] | 2,652.5 |
| `C++ ML-DSA-87` | `sign` | 50 | 1,547.2 | 3,888.9 | [1,465.4, 1,964.0] | 583.2 |
| `C++ ML-DSA-87` | `verify` | 50 | 482.3 | 934.4 | [474.2, 579.0] | 1,898.8 |
| `C++ SLH-DSA-SHA2-128f` | `keygen` | 30 | 898.3 | 1,571.6 | [862.5, 1,065.0] | 1,037.6 |
| `C++ SLH-DSA-SHA2-128f` | `sign` | 30 | 17,342.9 | 22,139.9 | [17,320.0, 18,481.1] | 55.9 |
| `C++ SLH-DSA-SHA2-128f` | `verify` | 30 | 994.6 | 1,290.1 | [981.5, 1,075.8] | 972.1 |
| `C++ ML-KEM-768` | `keygen` | 50 | 46.6 | 63.2 | [45.5, 60.1] | 18,936.1 |
| `C++ ML-KEM-768` | `encap` | 50 | 31.0 | 35.9 | [30.9, 33.4] | 31,146.9 |
| `C++ ML-KEM-768` | `decap` | 50 | 47.0 | 60.5 | [47.0, 51.2] | 20,384.6 |
| `C++ X25519MLKEM768` | `keygen` | 50 | 85.3 | 119.1 | [87.1, 93.3] | 11,089.3 |
| `C++ X25519MLKEM768` | `encap` | 50 | 102.5 | 227.5 | [110.5, 137.4] | 8,068.2 |
| `C++ X25519MLKEM768` | `decap` | 50 | 81.4 | 105.0 | [81.8, 87.9] | 11,790.5 |

- **Key Size Summary (`native-bench/pqc_bench`):** `ECDSA secp256k1` (`88 B pk / 72 B sig`), `BIP-340 Schnorr` (`32 B pk / 64 B sig`), `Ed25519` (`32 B pk / 64 B sig`), `ML-DSA-44` (`1,312 B pk / 2,420 B sig`), `ML-DSA-65` (`1,952 B pk / 3,309 B sig`), `ML-DSA-87` (`2,592 B pk / 4,627 B sig`), `SLH-DSA-SHA2-128f` (`32 B pk / 17,088 B sig`), `Hybrid ECDSA+ML-DSA-65` (`2,040 B pk / 3,379 B sig`), `ML-DSA-65+Merkle-WOTS+ (H=8)` (`1,984 B pk / 5,709 B sig`), `ML-KEM-768` (`1,088 B ct / 32 B ss`), `X25519MLKEM768` (`1,120 B ct / 64 B ss`).

---

## 3. Lean `4.35.0` Formal Verification Audit (`lean/Audit.lean`)

- **Compiled source theorems across `lean/QShield/*.lean`:** `17` (`0` `sorry`s), with `13` top-level theorems explicitly audited in `Audit.lean` under standard axioms only (`[]`, `[propext]`, and `[propext, Quot.sound]`):
  - `QShield.DomainSeparation.{decode_encodeIntent, encodeIntent_injective}`
  - `QShield.HybridCombiner.{composite_forgery_implies_both, finite_win_count_le_min}`
  - `QShield.ReplayMonotonicity.{applyTx_preserves_valid, applyTx_strict_monotonicity, tx_cannot_replay_immediately, sequential_ots_leaves_distinct}`
  - `QShield.ScriptStack.{clampedIdx_bounded, opRoll_preserves_length, pick_past_comms_not_commit20, roll_past_comms_not_commit20, hashChain_no_backward_opening}`

---

## 4. Quantum Circuit Space-Time & Calibrated Models (`qshield-qa` / `qshield-zk` / Python)

- **Cuccaro Reversible Adder Executable Circuit Metrics (`qshield-zk`):**
  - 64-bit (`cuccaro_mod_add_64b`): `129` wires, `128` Toffoli gates, `512` T-count, `256` Clifford gates, `321` ASAP depth, `41,409` space-time volume.
- **Calibrated Babbush et al. (`arXiv:2603.28846`, Mar 30, 2026) ECDLP Resource Frontiers:**
  - Low-Gate 256-bit `secp256k1`: `1,450` logical qubits, `70M` Toffoli gates (`17.5m unprimed / 8.75m primed`, `25k` fast-clock magic qubits).
  - Low-Qubit 256-bit `secp256k1`: `1,200` logical qubits, `90M` Toffoli gates (`22.5m unprimed / 11.25m primed`).
  - Poisson `9m` On-Spend Probabilities: Bitcoin (`40.66%`), Litecoin (`2.73%`), Zcash (`0.07%`), Dogecoin (`0.01%`), Ethereum (`0.00%`).
