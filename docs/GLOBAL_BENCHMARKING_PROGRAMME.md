# FurlPay Q-SHIELD — Global Benchmarking Programme & Statistical Audit

This document records the live methodology, statistical datasets, opponent baseline separation, and verification gates for **FurlPay Q-SHIELD** across its six engineering and research divisions.

**Strict Epistemic Discipline (Rule 5 Compliance):**
- Every benchmark executed locally uses **$N \ge 30$ independent iterations** (`N = 30`, `N = 40`, `N = 50`, `N = 100`, `N = 180` across components) under explicit compiler flags (`rustc` `--release` opt-level 3; `g++ -O3 -std=c++20 -Wall -Wextra -Werror` on `OpenSSL 3.5.5`).
- Raw measurements and distributions (`min`, `median`, `p95`, `mean`, `stddev`, `95% CI`, `ops/s`) are checked into [`../results/`](../results/):
  - [`results/rust_benchmarks.json`](../results/rust_benchmarks.json) (`29` statistical benchmarks + circuit space-time profiles + Welch t-test telemetry)
  - [`results/cpp_benchmarks.json`](../results/cpp_benchmarks.json) (`24` statistical benchmarks + kernel `ru_maxrss = 9,344 KB`)
  - [`results/global_results.json`](../results/global_results.json) & [`results/benchmarks_summary.csv`](../results/benchmarks_summary.csv) (`53` unified statistical rows)
- External dependencies not installed locally (`qiskit_aer`, `succinct-sp1`, standalone `groth16`) are explicitly marked as **Literature Reference Baselines** rather than fabricated head-to-head runs.

---

## 1. Six Divisions & Measured Capabilities

| Division | Core Code | Metrics Collected Locally | Statistical Compliance |
|---|---|---|---|
| **Q-SHIELD-QA** | `crates/qshield-qa`, `cpp/qshield_cpp.cpp`, `python/qshield/attack_model.py` | Babbush et al. (2026) Fast vs Slow clock, Poisson `on-spend` risk (`exp(-t_attack/mu_block)`), Grover PoW slowdown | `N = 100` (`median = 0.2 us`, `5.46M evals/s`) |
| **Q-SHIELD-CIRCUIT** | `crates/qshield-zk` (`GateStats`), `crates/qshield-qa`, `python/qshield/circuit_model.py` | Exact reversible `num_wires`, `toffoli_gates`, `t_count` (`4*Toffoli`), `clifford_count`, ASAP `circuit_depth`, `space_time_volume`, trace simulator throughput | `N = 40` (`median = 115.8 us`, `8,501.8 sims/s` on 64b Cuccaro) |
| **Q-SHIELD-ZK** | `crates/qshield-zk` (`TransparentAttestation`, `RecursiveBatchProof`) | Transparent `KoalaBear` + `SHA-256` prove (`N=30`), verify (`N=40`), 2-level 4-leaf recursive folding (`N=30`), proof bytes | Zero `unsafe`, Zero pairings, `0-Toffoli` & alias tests enforced |
| **Q-SHIELD-PQC** | `crates/qshield-bench`, `cpp/qshield_bench.cpp`, `native-bench/pqc_bench.c` | `BIP-340 Schnorr secp256k1`, `ECDSA secp256k1`, `Ed25519`, `ML-DSA-44/65/87`, `SLH-DSA-SHA2-128f/128s`, `ML-KEM-512/768/1024`, `X25519MLKEM768` + Dudect Welch `t`-test | `N = 30..50` latency + `N = 180` interleaved leakage test |
| **Q-SHIELD-FORMAL** | `lean/QShield/*.lean`, `lean/Audit.lean` | Theorem count, `sorry` count, axiom dependency audit | `17` Lean `4.35.0` theorems compiled (`13` audited in `Audit.lean`), `0` `sorry`s |
| **Q-SHIELD-FIN** | `crates/qshield-auth`, `python/qshield/{pqsb_hardening,posture}.py` | Stateful `ML-DSA-65 + Merkle-WOTS+ (H=8)` withdrawal signing/verification + `ML-KEM-768` sealed private relay + `BIP-360`/`PQSB` hardening | `N = 40` end-to-end SLA telemetry |

---

## 2. Reversible Circuit & Space-Time Metrics (`Q-SHIELD-CIRCUIT`)

Measured directly from executable gate lists via `ReversibleCircuit::audit_structure`:

| Reversible Circuit | Logical Qubits (`num_wires`) | Toffoli Gates | T-Count (`4 * Toffoli`) | Clifford Gates (`CNOT + X`) | ASAP Depth | Space-Time Volume (`qubits * depth`) |
|---|---:|---:|---:|---:|---:|---:|
| `cuccaro_mod_add_16b` | 33 | 32 | 128 | 64 | 81 | 2,673 |
| `cuccaro_mod_add_32b` | 65 | 64 | 256 | 128 | 161 | 10,465 |
| `cuccaro_mod_add_64b` | 129 | 128 | 512 | 256 | 321 | 41,409 |

---

## 3. Baseline Opponents: Local Reproduction vs. Literature Frontier

| Opponent / Baseline | Status | Verified Finding / Comparison |
|---|---|---|
| **Google Quantum AI (`arXiv:2603.28846`) `1,200 / 90M` & `1,450 / 70M`** | **Reproduced & Calibrated Locally** | Exact parametric reproduction in Rust (`qshield-qa`), C++20 (`qshield_cpp`), and Python (`circuit_model.py`); fast-clock (`25k` magic qubits) vs slow-clock (`2.5M` magic qubits) coupled to live Poisson mempool races (`40.66%` BTC at 9m). |
| **Succinct `SP1` + `BN254 Groth16`** | **Audit Gaps Fixed; External `sp1-sdk` Literature Only** | Q-SHIELD-ZK closes the Trail of Bits v1 `0-Toffoli` / unsafe deserialization / jump-table / aliasing flaws and eliminates `BN254` trusted setup & pairings via transparent `KoalaBear` + `SHA-256` (`2,141.4 us` median prove, `16.2 us` median verify, `72.0 us` 2-level recursive fold). Direct runtime comparison against `sp1-sdk` awaits GPU/zkVM host provisioning. |
| **NIST `ML-DSA` & `SLH-DSA` vs Classical `ECDSA` / `BIP-340 Schnorr`** | **Measured Live (`N >= 30`, Rust & C++20 OpenSSL `3.5.5`)** | C++20 OpenSSL `ML-DSA-65` verifies in `237.7 us` median (`3,626.0 ops/s`) vs `ECDSA secp256k1` `482.5 us` (`2,052.9 ops/s`) — **2.03x faster verification**; Rust `ML-DSA-65` verifies in `177.8 us` median (`5,271.7 ops/s`) and hybrid `ML-DSA-65 + Merkle-WOTS+ (H=8)` verifies + applies monotonic replay lock in `374.1 us` median (`2,458.2 ops/s`). |
| **Qiskit Aer Simulator** | **Not Installed Locally** | `python/qshield/benchmark_lab.py` checks `qiskit_aer` at runtime (`qiskit_aer_available = false`) to avoid fabricating external Aer benchmarks. Local pure-Rust reversible 64-bit trace execution (`129` wires, `384` gates) runs at `115.8 us` median (`8,501.8 traces/s`). |
| **Lean 4 / `PQSB-lean`** | **Verified & Extended Locally** | `17` compiled theorems (`13` audited in `Audit.lean`), `0` `sorry`s, closing `PQSB-lean`'s unproved `OP_PICK`/`OP_ROLL` boundary (`ScriptStack`), forward-only hash-chain directionality (`hashChain_no_backward_opening`), replay monotonicity, AND-combiner, and canonical framing. |

---

## 4. Constant-Time Side-Channel Telemetry (Welch t-Test)

Executed via interleaved sampling (`N = 180` warm samples per class in `qshield-bench`):

| Primitive Tested | Class A vs Class B | Mean A (us) | Mean B (us) | Welch `t` | Threshold (`|t| < 4.5`) |
|---|---|---:|---:|---:|---|
| `ML-DSA-65 KeyGen` | Fixed `[0x11;32]` vs Varying High-Hamming Seeds | 564.5 | 579.3 | `-0.541` | **PASS** |
| `ML-KEM-768 FO Decap` | Valid Ciphertext vs Tampered Ciphertext (Implicit Rejection) | 153.4 | 155.8 | `-0.579` | **PASS** |

---

## 5. No-Fork Bitcoin Introspection (`PQSB`) vs. Native PQC (`FurlPay Q-SHIELD`)

Reproduced directly from Espresso Systems' *Practical Quantum Safe Bitcoin* (Dec 2026) and measured locally in `qshield-qa` / `qshield-bench`:

| Axis | `PQSB-segwit` (`91.42b`, b.978653) | `PQSB-legacy` (`124b`, b.978560) | **FurlPay Q-SHIELD (`ML-DSA-65 + Merkle-WOTS+`)** |
|---|---|---|---|
| **Protocol Compatibility** | Bitcoin Mainnet Today (SegWit v0 P2WSH) | Bitcoin Mainnet Today (Non-standard Legacy) | Soft-fork (`OP_CAT`/PQ opcodes), L2, Custody & Cross-Chain |
| **Signing Latency** | `~30 min` RTX 5090 / `36.9 h` M3 laptop (est.) | `0.76 s` solver (`2.36 s` wall) RTX 5090 / `17.1 s` M3 laptop | **`1.88 ms` median** (Pure-Rust CPU, zero GPU search) |
| **In-Flight Security** | `91.42` bits classical (`~10,600` BTC blocks / `~33k BTC` subsidy); Grover serial depth `~45.7` bits | `124` bits classical (`>2^46` blocks); Grover depth `~62` bits | **`>= 192` bits NIST Cat 3** (Module-LWE/SIS + SHA-256) |
| **At-Rest Security** | `~150` bits (`HASH160` preimage across pool) | `~150` bits (`SHA1` / `HASH160`) | `>= 192` bits (SHA-256 Merkle root + `ML-DSA-65`) |
| **Pool / Script Size** | `2,629 B` script (`1,173 vB` spend, `log2(W) = 53.43`) | `9,987 B` script (`<=1,795 vB` spend) | `1,984 B` pk / `5,709 B` hybrid sig (`H=8`) |
| **Q-SHIELD Formal Coverage** | `QShield.ScriptStack.{pick,roll}_past_comms_not_commit20` | `hashChain_no_backward_opening` (closed Appendix G gap) | Full `DomainSeparation`, `HybridCombiner`, `ReplayMonotonicity` |
