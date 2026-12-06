# FurlPay Q-SHIELD

> **Research before claims, proof before trust, security before speed, and independent verification before deployment.**

FurlPay **Q-SHIELD** is an open-source, multi-language post-quantum financial security engineering and formal verification framework spanning six integrated workstreams:

| Workstream | Scope | Primary Implementation |
|---|---|---|
| **Q-SHIELD-QA** | Poisson mempool on-spend race, `at-rest`, `on-setup` SRS toxic waste, RBF bidding, Grover PoW limits | [crates/qshield-qa](./crates/qshield-qa/src/lib.rs), [cpp/qshield_cpp.cpp](./cpp/qshield_cpp.cpp), [python/qshield/attack_model.py](./python/qshield/attack_model.py) |
| **Q-SHIELD-CIRCUIT** | Parametric ECDLP & RSA-2048 resource estimation, fast-clock vs slow-clock magic factories | [crates/qshield-qa](./crates/qshield-qa/src/lib.rs), [python/qshield/circuit_model.py](./python/qshield/circuit_model.py) |
| **Q-SHIELD-ZK** | `#![forbid(unsafe_code)]` reversible gate VM, non-Clifford (`Toffoli > 0`) invariants, `KoalaBear` + `SHA-256` Merkle AIR verifier (eliminating BN254 & SP1+Groth16 audit bugs) | [crates/qshield-zk](./crates/qshield-zk/src/lib.rs) |
| **Q-SHIELD-PQC** | FIPS 204 `ML-DSA`, FIPS 203 `ML-KEM`, `SLH-DSA`, `X25519MLKEM768`, Hybrid `ML-DSA-65 + Merkle-WOTS+`, OpenSSL 3.5.5 C++20/C11 benchmarks | [crates/qshield-auth](./crates/qshield-auth/src/lib.rs), [cpp/qshield_cpp.cpp](./cpp/qshield_cpp.cpp), [native-bench/pqc_bench.c](./native-bench/pqc_bench.c) |
| **Q-SHIELD-FORMAL** | Machine-checked Lean `4.35.0` proofs (`DomainSeparation`, `HybridCombiner`, `ReplayMonotonicity`, `ScriptStack`) | [lean/Audit.lean](./lean/Audit.lean), [lean/QShield](./lean/QShield) |
| **Q-SHIELD-FIN** | Canonical multi-chain withdrawal engine, `ML-KEM-768` private settlement relay, BIP-360 P2MR & `PQSB` audit hardening (`F-01`, `F-03`, `F-05`) | [crates/qshield-auth](./crates/qshield-auth/src/lib.rs), [python/qshield/pqsb_hardening.py](./python/qshield/pqsb_hardening.py), [python/qshield/posture.py](./python/qshield/posture.py) |

---

## Architecture Overview

1. **Core Engines (Rust & C++20):** Zero-unsafe Rust crates (`qshield-zk`, `qshield-qa`, `qshield-auth`) and a warning-free C++20 + OpenSSL 3.5.5 engine (`cpp/qshield_cpp.cpp`) execute all production-critical cryptographic primitives, reversible-circuit constraint checks, hybrid AND-combiners, and encrypted relay channels.
2. **Mathematical Verification Layer (Lean `4.35.0`):** 11 formally verified theorems proving canonical pre-image injectivity across rails/chains, composite combiner security bounds, monotonic nonce/OTS leaf non-reuse, and Bitcoin Script `OP_ROLL` stack boundary preservation.
3. **Research Lab (Python):** Reproducible calibration against Babbush et al. (`arXiv:2603.28846`, March 30, 2026), Gidney & Ekerå (2021) / Gidney (`arXiv:2505.15917`, 2025), PQSB `F-01..F-05` audit hardenings, and cross-chain institutional exposure analytics.

---

## Key Headline Results

- **`ML-DSA-65` verifies 1.8x–2.2x faster than `ECDSA secp256k1`** (`174.1 us` in pure-Rust, `220.2 us`–`253.6 us` in C11/C++20 OpenSSL 3.5.5 vs `389.2 us`–`481.8 us` for `ECDSA secp256k1`).
- **Dual-PQ Stateful Hybrid (`ML-DSA-65 + Merkle-WOTS+`, AND-combiner):** `441.9 us` total Rust verification time with mandatory monotonic sequence + single-use OTS leaf lock.
- **`Q-SHIELD-ZK` blocks Trail of Bits' SP1+Groth16 forge class (`0-Toffoli`, jump-table bypass, register aliasing, unsafe bincode):** `3.59 ms` prove, `34.5 us` verify (`49,151 B` transparent `KoalaBear` + `SHA-256` proof, zero trusted setup, zero pairings).
- **11/11 Lean 4 theorems compiled with zero `sorry` and strictly standard axioms (`[propext]`, `[propext, Quot.sound]`).**

Full tables and methodologies are recorded in [docs/BENCHMARKS.md](./docs/BENCHMARKS.md), [docs/STRATEGY_AND_GAP_ANALYSIS.md](./docs/STRATEGY_AND_GAP_ANALYSIS.md), and [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md).

---

## Reproducing All Verification Suites

```bash
# 1. Rust Core Workspace (unit tests + release benchmarks)
cd crates
cargo test --workspace --offline
cargo run --release --offline -p qshield-auth

# 2. C++20 Engine & OpenSSL 3.5.5 Benchmarks (Linux / WSL2)
cd cpp && make && ./qshield_cpp
cd ../native-bench && make && ./pqc_bench

# 3. Lean 4.35.0 Formal Verification
cd ../lean
elan run leanprover/lean4:v4.35.0 lake build
elan run leanprover/lean4:v4.35.0 lake env lean Audit.lean

# 4. Python Research Lab Tests & CLI Assessment
cd ../python
python -m unittest discover -s tests -v
python -m qshield.cli
```

---

## Documentation Index

- [Implementation Plan](./IMPLEMENTATION_PLAN.md)
- [Strategy & State-of-the-Art Gap Analysis](./docs/STRATEGY_AND_GAP_ANALYSIS.md)
- [Measured Benchmarks & Formal Audit](./docs/BENCHMARKS.md)
- [Research Reports](./docs/research-reports):
  - [Six-Programme Research Charter (2026)](./docs/research-reports/FurlPay_QSHIELD_Six_Programme_Research_Charter_2026.md)
  - [ECC & `libsecp256k1 v0.8.0` 12-Phase Baseline](./docs/research-reports/FurlPay_ECC_Security_Research_Report_2026.md)
  - [Multi-Layer Bitcoin & Ethereum Quantum Assessment](./docs/research-reports/FurlPay_QSHIELD_Master_Research_Report_2026.md)
  - [Bitcoin Quantum Security Assessment](./docs/research-reports/FurlPay_QSHIELD_Bitcoin_Security_Research_Report_2026.md)
  - [Ethereum Quantum Security Assessment](./docs/research-reports/FurlPay_QSHIELD_Ethereum_Security_Research_Report_2026.md)
  - [PQSB Codebase Audit & Benchmarks](./docs/research-reports/PQSB_Codebase_Audit_and_Benchmarks_Report.md)

## License

MIT License — see [LICENSE](./LICENSE).
