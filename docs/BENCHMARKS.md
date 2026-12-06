# FurlPay Q-SHIELD Verified Benchmarks & Formal Audit Results

All measurements below were executed directly on local hardware (Windows 11 x86-64 for Rust `1.100.0` & Lean `4.35.0`; WSL2 Linux x86-64 GCC `15.2.0` + OpenSSL `3.5.5 27 Jan 2026` for C++20 and C11). Every cryptographic benchmark includes automated negative tamper/corruption verification.

---

## 1. Pure-Rust PQC, Hybrid Engine & Zero-Knowledge Core (`#![forbid(unsafe_code)]`)

Executed via `cargo run --release --offline -p qshield-auth` (`target/release/qshield-auth.exe`):

### 1.1 Signatures & Stateful Dual-PQ Hybrid Engine (FIPS 204 + SHA-256 Merkle-WOTS+)

| Scheme | PubKey | Sig | Keygen | Sign | Verify | Unit Tests |
|---|---:|---:|---:|---:|---:|---|
| Rust `ML-DSA-44` | 1,312 B | 2,420 B | 255.0 us | 2,191.1 us | 113.3 us | PASS |
| Rust `ML-DSA-65` | 1,952 B | 3,309 B | 403.3 us | 4,288.2 us | 174.1 us | PASS |
| Rust `ML-DSA-87` | 2,592 B | 4,627 B | 691.0 us | 2,514.0 us | 267.5 us | PASS |
| **`ML-DSA-65 + Merkle-WOTS+`** (`H=4`) | **1,984 B** | **5,581 B** | 2,208.2 us | 1,017.7 us | **441.9 us** | PASS (AND-combiner + replay lock) |

### 1.2 FIPS 203 ML-KEM & Private Settlement Relay

| KEM | Ciphertext | Keygen | Encap | Decap |
|---|---:|---:|---:|---:|
| Rust `ML-KEM-512` | 768 B | 55.4 us | 66.2 us | 91.8 us |
| Rust `ML-KEM-768` | 1,088 B | 95.5 us | 112.3 us | 158.8 us |
| Rust `ML-KEM-1024` | 1,568 B | 169.6 us | 171.9 us | 215.5 us |

- **End-to-End `ML-KEM-768` Sealed Private Mempool Relay** (`encapsulate + SHA256-CTR + MAC + decapsulate + verify MAC + open`): **402.9 us** (warm repeat: **367.4 us**).

### 1.3 Q-SHIELD-ZK: Pairing-Free `KoalaBear` + `SHA-256` Reversible Circuit Attestation

Replaces vulnerable SP1+Groth16 (`BN254` trusted setup + unsafe deserialization) with `#![forbid(unsafe_code)]` AIR polynomial checks over $p = 2^{31} - 2^{24} + 1$ and `SHA-256` Merkle commitments:

- **Circuit:** 64-bit Reversible Cuccaro Modular Adder (`129` wires, `128` Toffoli gates, clean carry ancilla uncomputation verified)
- **Fiat-Shamir Trials:** `32` arithmetic trials + `32` random Merkle query openings
- **Prove Time:** **3.59 ms** (warm: **3.43 ms**)
- **Verify Time:** **34.5 us** (warm: **31.6 us**)
- **Proof Size:** **49,151 B**
- **Adversarial Negative Suite (`cargo test -p qshield-zk`):** 6/6 passed (`secp256k1` `1G/2G/3G` SEC2 exact arithmetic, rejects `0-Toffoli` forgery, rejects register aliasing & OOB wires, rejects dirty ancilla leakage, rejects tampered KoalaBear trace & Merkle opening).

---

## 2. C++20 Engine & OpenSSL 3.5.5 Native Benchmarks

### 2.1 C++20 `qshield_cpp` Suite (`g++ -O3 -std=c++20 -Wall -Wextra -Werror`)

| C++20 Scheme | PubKey | Sig | Keygen | Sign | Verify | Negative Check |
|---|---:|---:|---:|---:|---:|---|
| `C++ ECDSA secp256k1` | 88 B | 72 B | 506.3 us | 479.0 us | 481.8 us | PASS |
| `C++ Ed25519` | 32 B | 64 B | 50.7 us | 48.5 us | 123.3 us | PASS |
| `C++ ML-DSA-44` | 1,312 B | 2,420 B | 153.4 us | 1,028.0 us | 295.9 us | PASS |
| `C++ ML-DSA-65` | 1,952 B | 3,309 B | 439.5 us | 1,318.3 us | 253.6 us | PASS |
| `C++ ML-DSA-87` | 2,592 B | 4,627 B | 396.1 us | 1,305.5 us | 320.3 us | PASS |
| `C++ SLH-DSA-SHA2-128f` | 32 B | 17,088 B | 767.5 us | 20,766.9 us | 1,050.1 us | PASS |

- **Verification insight:** Native OpenSSL 3.5.5 `ML-DSA-65` verifies in **253.6 us** in C++20 (**1.90x faster than OpenSSL `ECDSA secp256k1` at `481.8 us`**).

### 2.2 C11 `native-bench/pqc_bench` Full KEM, SLH-DSA-128s & Hybrid ECDSA+ML-DSA-65 Matrix

| Scheme / KEM | Size | Keygen | Sign / Encap | Verify / Decap | NegativeCheck |
|---|---:|---:|---:|---:|---|
| `ECDSA secp256k1` | pk 88 B / sig 72 B | 499.4 us | 542.2 us | 389.2 us | tamper=REJECT |
| `ML-DSA-65` | pk 1,952 B / sig 3,309 B | 203.5 us | 1,035.0 us | 220.2 us | tamper=REJECT |
| `SLH-DSA-SHA2-128s` | pk 32 B / sig 7,856 B | 46,951.0 us | 379,328.8 us | 312.8 us | tamper=REJECT |
| `Hybrid ECDSA+ML-DSA-65` | pk 2,040 B / sig 3,379 B | 760.2 us | 1,636.1 us | 608.0 us | tamper=REJECT |
| `ML-KEM-512` | ct 768 B / ss 32 B | 34.3 us | 24.3 us | 36.2 us | ss==ss |
| `ML-KEM-768` | ct 1,088 B / ss 32 B | 50.8 us | 32.9 us | 50.0 us | ss==ss |
| `ML-KEM-1024` | ct 1,568 B / ss 32 B | 76.6 us | 47.4 us | 63.9 us | ss==ss |
| `X25519MLKEM768` | ct 1,120 B / ss 64 B | 108.9 us | 106.1 us | 84.5 us | ss==ss |

---

## 3. Lean `4.35.0` Formal Verification Audit (`lean/Audit.lean`)

Built across all 7 Lake targets with zero warnings, zero `sorryAx`, and strictly standard Lean axioms:

| Theorem | Module | Axioms Used |
|---|---|---|
| `decode_encodeIntent` | `QShield.DomainSeparation` | `[propext]` |
| `encodeIntent_injective` | `QShield.DomainSeparation` | `[propext]` |
| `composite_forgery_implies_both` | `QShield.HybridCombiner` | `[propext]` |
| `finite_win_count_le_min` | `QShield.HybridCombiner` | `[propext, Quot.sound]` |
| `applyTx_preserves_valid` | `QShield.ReplayMonotonicity` | `[propext, Quot.sound]` |
| `applyTx_strict_monotonicity` | `QShield.ReplayMonotonicity` | `[propext, Quot.sound]` |
| `tx_cannot_replay_immediately` | `QShield.ReplayMonotonicity` | `[propext, Quot.sound]` |
| `sequential_ots_leaves_distinct` | `QShield.ReplayMonotonicity` | `[propext, Quot.sound]` |
| `clampedIdx_bounded` | `QShield.ScriptStack` | `[propext]` |
| `opRoll_preserves_length` | `QShield.ScriptStack` | `[propext]` |
| `pick_past_comms_not_commit20` | `QShield.ScriptStack` | `[propext]` |

---

## 4. Calibrated Quantum Resource & On-Spend Validation (`qshield-qa` / Python)

Reproducing Babbush et al. (`arXiv:2603.28846`, March 30, 2026) and Gidney & Ekerå (2021) / Gidney (2025):

- **Fast-Clock Superconducting (`1 us` QEC cycle, `10 us` reaction, planar deg-4 yoked surface code, `10^-3` error):**
  - Low-Gate 256-bit `secp256k1`: **1,450 logical qubits**, **70,000,000 Toffolis**, **17.5m unprimed / 8.75m primed**, **25,000 magic-factory qubits** for `500k T/s`, `< 500,000` total physical qubits.
  - Low-Qubit 256-bit `secp256k1`: **1,200 logical qubits**, **90,000,000 Toffolis**, **22.5m unprimed / 11.25m primed**.
- **Slow-Clock Neutral Atom / Ion Trap (`100 us` QEC cycle):**
  - **2,500,000 magic-factory qubits** required for `500k T/s` -> `on-spend` infeasible; `at-rest` only (`~14h - 12d/key`).
- **Poisson 9-Minute On-Spend Interception Probabilities (`exp(-t_attack / mu_block)`):**
  - Bitcoin (`10m` PoW): **40.66%** (`~41%`)
  - Litecoin (`2.5m` PoW): **2.73%** (`< 3%`)
  - Zcash (`75s` PoW): **0.07%** (`< 1 in 1,300`)
  - Dogecoin (`1.0m` PoW): **0.01%** (`< 1 in 8,000`)
  - Ethereum (`12s` fixed slot + BuilderNet TEE): **0.00%** on-spend (`at-rest` & `on-setup` KZG/BLS remain critical).
