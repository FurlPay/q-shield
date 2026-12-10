# FurlPay Q-SHIELD

> **Research before claims, proof before trust, security before speed, and independent verification before deployment.**

FurlPay **Q-SHIELD** is an open-source, multi-language post-quantum financial security engineering and formal verification framework spanning seven integrated workstreams:

| Workstream | Scope | Primary Implementation |
|---|---|---|
| **Q-SHIELD-QA** | Poisson mempool on-spend race, `at-rest`, `on-setup` SRS toxic waste, RBF bidding, Grover PoW limits | [crates/qshield-qa](./crates/qshield-qa/src/lib.rs), [cpp/qshield_cpp.cpp](./cpp/qshield_cpp.cpp), [python/qshield/attack_model.py](./python/qshield/attack_model.py) |
| **Q-SHIELD-CIRCUIT** | Parametric ECDLP & RSA-2048 resource estimation, fast-clock vs slow-clock magic factories | [crates/qshield-qa](./crates/qshield-qa/src/lib.rs), [python/qshield/circuit_model.py](./python/qshield/circuit_model.py) |
| **Q-SHIELD-ZK** | `#![forbid(unsafe_code)]` reversible gate VM, non-Clifford (`Toffoli > 0`) invariants, `KoalaBear` + `SHA-256` Merkle AIR verifier (eliminating BN254 & SP1+Groth16 audit bugs) | [crates/qshield-zk](./crates/qshield-zk/src/lib.rs) |
| **Q-SHIELD-PQC** | FIPS 204 `ML-DSA`, FIPS 203 `ML-KEM`, `SLH-DSA`, `X25519MLKEM768`, Hybrid `ML-DSA-65 + Merkle-WOTS+`, OpenSSL 3.5.5 C++20/C11 benchmarks | [crates/qshield-auth](./crates/qshield-auth/src/lib.rs), [cpp/qshield_cpp.cpp](./cpp/qshield_cpp.cpp), [native-bench/pqc_bench.c](./native-bench/pqc_bench.c) |
| **Q-SHIELD-FORMAL** | Machine-checked Lean `4.35.0` proofs (`DomainSeparation`, `HybridCombiner`, `ReplayMonotonicity`, `ScriptStack`) | [lean/Audit.lean](./lean/Audit.lean), [lean/QShield](./lean/QShield) |
| **Q-SHIELD-FIN** | Canonical multi-chain withdrawal engine, `ML-KEM-768` private settlement relay, BIP-360 P2MR & `PQSB` audit hardening (`F-01`, `F-03`, `F-05`) | [crates/qshield-auth](./crates/qshield-auth/src/lib.rs), [python/qshield/pqsb_hardening.py](./python/qshield/pqsb_hardening.py), [python/qshield/posture.py](./python/qshield/posture.py) |
| **Q-SHIELD-WALLET** | Evidence-based, fail-closed wallet security assessment across six domains (supply chain, key storage, provider & session, transaction security, quantum exposure, PQC readiness), with an explicit `NOT_ASSESSED` status | [crates/qshield-wallet](./crates/qshield-wallet/src/lib.rs) |

---

## Q-SHIELD-WALLET: what it will not tell you

A wallet can have a perfectly sound key store and still expose its user through a malicious
extension, provider injection, transaction deception, or a compromised update channel. That is why
this workstream assesses *findings*, not brands.

Three conflations are forbidden by the type system, not by documentation:

1. **A successful connection is not an assessment.** `Domain::observable_from_web()` returns `true`
   for exactly one of six domains. A dapp can see provider announcements and permission state; it
   cannot read an extension's code, key store, or signing path. Those are reported as
   `NOT_ASSESSED`, never as passes.
2. **A quantum-exposed public key is not a compromised wallet.** `QuantumExposure` is a separate
   type from `Finding`, and `QuantumExposure::is_wallet_vulnerability()` always returns `false`.
   An exposure record always carries its caveat text.
3. **A formally verified component is not a verified application.** A Lean theorem about
   `DomainSeparation` says nothing about a deployed extension's build pipeline.

Decisions are fail-closed. `assess()` returns `DENY` on any blocking finding, `HOLD` when a required
check did not run or did not clear, and `ALLOW` only when every required check ran and cleared —
and even then reports `AllChecksClear { checks }` so a caller must state how narrow that is. An
empty assessment is `HOLD`, never `ALLOW`.

`FindingStatus::ConfirmedVulnerable` is additionally gated on evidence: a vendor advisory alone, a
non-peer-reviewed publication, or a missing version demotes it to `POTENTIALLY_VULNERABLE` at read
time. A finding belongs to a `(wallet, version, platform, check)` tuple — the 2026 KU Leuven study
retested wallets and found specific issues fixed in specific versions, which is precisely why a
brand-level verdict ages into a falsehood.

Primary source for the browser-extension threat model: Wang, Dimova, Vansteenkiste, Van Goethem,
Van Cutsem, *The Masks We (Think We) Wear: Privacy Threats of Browser-Extension Wallets in the Web3
Ecosystem*, PoPETs 2026, `doi:10.56553/popets-2026-0094` (85 wallets, 35.16M users).

---

## Architecture Overview

1. **Core Engines (Rust & C++20):** Zero-unsafe Rust crates (`qshield-zk`, `qshield-qa`, `qshield-auth`) and a warning-free C++20 + OpenSSL 3.5.5 engine (`cpp/qshield_cpp.cpp`) execute all production-critical cryptographic primitives, reversible-circuit constraint checks, hybrid AND-combiners, and encrypted relay channels.
2. **Mathematical Verification Layer (Lean `4.35.0`):** 17 formally verified theorems (`13` audited in `Audit.lean`) proving canonical pre-image injectivity across rails/chains, composite combiner security bounds, monotonic nonce/OTS leaf non-reuse, Bitcoin Script `OP_ROLL`/`OP_PICK` stack boundary preservation, and forward-only hash-chain directionality.
3. **Research Lab (Python):** Reproducible calibration against Babbush et al. (`arXiv:2603.28846`, March 30, 2026), Gidney & Ekerå (2021) / Gidney (`arXiv:2505.15917`, 2025), PQSB `F-01..F-05` audit hardenings, and cross-chain institutional exposure analytics.

---

## Key Headline Results (Rule 5 Statistical Suite: $N \ge 30$ Samples)

- **OpenSSL `3.5.5` C++20 `ML-DSA-65` verifies 2.03x faster than `ECDSA secp256k1` (`N=50`):** `237.7 us` median (`3,626.0 ops/s`, P95 `405.1 us`, peak RSS `9,344 KB`) vs `ECDSA secp256k1` `482.5 us` median (`2,052.9 ops/s`).
- **Pure-Rust `ML-DSA-65` (`N=40`) & Dual-PQ Hybrid Auth (`H=8` Merkle-WOTS+):** `ML-DSA-65` verifies in `177.8 us` median (`5,271.7 ops/s`); stateful `ML-DSA-65 + Merkle-WOTS+` verifies and enforces monotonic sequence/OTS lock in `374.1 us` median (`2,458.2 ops/s`); `ML-KEM-768` settlement relay seals and opens in `460.8 us` median (`1,945.4 ops/s`).
- **`Q-SHIELD-ZK` (`N=30..40`, pairing-free `KoalaBear` + `SHA-256`):** Blocks Trail of Bits' SP1+Groth16 forge vectors (`0-Toffoli`, aliasing, dirty ancilla, unsafe deserialization); 64-bit reversible Cuccaro adder (`129` wires, `128` Toffolis, `512` T-count, ASAP depth `321`) proves in `2,141.4 us` median, verifies in `16.2 us` median, and folds 4 proofs (`L=2` recursion) in `72.0 us` median.
- **Constant-Time Leakage Welch `t`-Tests (`N=180` interleaved/class):** `ML-DSA-65` KeyGen (`t = -0.541`) and `ML-KEM-768` FO implicit-rejection Decap (`t = -0.579`) pass `|t| < 4.5`.
- **Lean `4.35.0` Formal Audit:** `17` compiled theorems (`0` `sorry`s), `13` top-level security proofs audited strictly under standard axioms (`[]`, `[propext]`, `[propext, Quot.sound]`), closing PQSB's `OP_ROLL`/`OP_PICK` Script stack boundary and forward-only hash-chain invariants.

Full distributions, 95% confidence intervals, C++20/Rust comparisons, and honest opponent separation are recorded in [docs/BENCHMARKS.md](./docs/BENCHMARKS.md), [docs/GLOBAL_BENCHMARKING_PROGRAMME.md](./docs/GLOBAL_BENCHMARKING_PROGRAMME.md), and [results/benchmarks_summary.csv](./results/benchmarks_summary.csv).

---

## Reproducing All Verification Suites

```bash
# 1. Rust Core Workspace (unit tests + Rule-5 N>=30 global benchmarks)
cd crates
cargo test --workspace --offline
cargo run --release --offline -p qshield-bench

# 2. C++20 Engine & Statistical OpenSSL 3.5.5 Benchmarks (Linux / WSL2)
cd ../cpp && make && ./qshield_cpp && ./qshield_bench
cd ../native-bench && make && ./pqc_bench

# 3. Lean 4.35.0 Formal Verification
cd ../lean
elan run leanprover/lean4:v4.35.0 lake build
elan run leanprover/lean4:v4.35.0 lake env lean Audit.lean

# 4. Python Research Lab, Results DB Aggregation & Tests
cd ../python
python -m qshield.benchmark_lab
python -m unittest discover -s tests -v
python -m qshield.cli
```

---

## Documentation Index

- [Global Benchmarking Programme & Rule 5 Audit](./docs/GLOBAL_BENCHMARKING_PROGRAMME.md)
- [Measured Benchmarks & Formal Audit](./docs/BENCHMARKS.md)
- [Implementation Plan](./IMPLEMENTATION_PLAN.md)
- [Strategy & State-of-the-Art Gap Analysis](./docs/STRATEGY_AND_GAP_ANALYSIS.md)
- [Global Results Dataset (JSON / CSV)](./results/benchmarks_summary.csv)
- [Research Reports](./docs/research-reports):
  - [Six-Programme Research Charter (2026)](./docs/research-reports/FurlPay_QSHIELD_Six_Programme_Research_Charter_2026.md)
  - [ECC & `libsecp256k1 v0.8.0` 12-Phase Baseline](./docs/research-reports/FurlPay_ECC_Security_Research_Report_2026.md)
  - [Multi-Layer Bitcoin & Ethereum Quantum Assessment](./docs/research-reports/FurlPay_QSHIELD_Master_Research_Report_2026.md)
  - [Bitcoin Quantum Security Assessment](./docs/research-reports/FurlPay_QSHIELD_Bitcoin_Security_Research_Report_2026.md)
  - [Ethereum Quantum Security Assessment](./docs/research-reports/FurlPay_QSHIELD_Ethereum_Security_Research_Report_2026.md)
  - [PQSB Codebase Audit & Benchmarks](./docs/research-reports/PQSB_Codebase_Audit_and_Benchmarks_Report.md)

## License

MIT License — see [LICENSE](./LICENSE).
