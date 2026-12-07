<div align="center">

# FurlPay Q-SHIELD

### Post-Quantum Cryptographic Engineering, Adversarial Testing & Formal Verification Lab

> **Research before claims, proof before trust, security before speed, and independent verification before deployment.**

<p>
  <img src="https://img.shields.io/badge/Rust-1.100%20(%23!%5Bforbid(unsafe__code)%5D)-000000?style=for-the-badge&logo=rust&logoColor=DEA584" alt="Rust 1.100 Zero Unsafe" />
  <img src="https://img.shields.io/badge/C%2B%2B20-OpenSSL%203.5.5-00599C?style=for-the-badge&logo=cplusplus&logoColor=white" alt="C++20 OpenSSL 3.5.5" />
  <img src="https://img.shields.io/badge/Lean%204-v4.35.0%20(27%2F27%20Axiom--Audited)-3B82F6?style=for-the-badge&logo=lean&logoColor=white" alt="Lean 4.35.0" />
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=FFD43B" alt="Python 3.12+" />
</p>
<p>
  <img src="https://img.shields.io/badge/Bitcoin-Script%20%2F%20BIP--360%20P2MR-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white" alt="Bitcoin Script and BIP-360" />
  <img src="https://img.shields.io/badge/NIST%20PQC-FIPS%20203%20%C2%B7%20204%20%C2%B7%20205-0F766E?style=for-the-badge&logo=shield&logoColor=white" alt="NIST FIPS 203 204 205" />
  <img src="https://img.shields.io/badge/x86__64%20SIMD-AVX2%20%2B%20SHA--NI-ED1C24?style=for-the-badge&logo=amd&logoColor=white" alt="x86_64 AVX2 SHA-NI" />
  <img src="https://img.shields.io/badge/Sanitizers-ASan%20%C2%B7%20UBSan%20%C2%B7%20TSan-16A34A?style=for-the-badge&logo=githubactions&logoColor=white" alt="Sanitizers and CI" />
</p>

</div>

---

## Technology Stack

| Layer | Icon | Technology & Version | Verification Scope | Primary Paths |
|---|---|---|---|---|
| **Core Cryptography & Consensus VM** | <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@latest/icons/rust/rust-original.svg" width="24" height="24" alt="Rust" /> | **Rust `1.100.0`** (`#![forbid(unsafe_code)]`, 15 offline crates) | Clean-room PQSB (`pqsb-*`), PQC hybrid auth (`qshield-auth`), KoalaBear ZK (`qshield-zk`), QA/Circuit models (`qshield-qa`), fuzzing & `N>=30` benches | [`crates/`](./crates/Cargo.toml) |
| **Native Crypto & Solver Engine** | <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@latest/icons/cplusplus/cplusplus-original.svg" width="24" height="24" alt="C++" /> | **C++20 / C11** (`g++ 15.2`, **OpenSSL `3.5.5`**, **x86-64 SHA-NI**) | `ML-DSA-44/65/87`, `ML-KEM-768`, `SLH-DSA`, `ECDSA secp256k1`, `Ed25519`, 4-way interleaved Mode-4 solver, `ASan+UBSan` & `TSan` | [`cpp/`](./cpp/Makefile), [`native-bench/`](./native-bench/Makefile) |
| **Formal Proofs & Conformance** | <img src="https://img.shields.io/badge/-Lean%204.35-3B82F6?style=flat-square&logo=lean&logoColor=white" alt="Lean 4" /> | **Lean `4.35.0`** (`lake build`, `#print axioms`) | `27/27` zero-`sorry` theorems (standard axioms only): domain framing, hybrid combiners, OTS/WAL monotonicity, stack index bounds, Merkle folds, 4 wire vectors | [`lean/Audit.lean`](./lean/Audit.lean), [`lean/QShield/`](./lean/QShield) |
| **Research Lab & Differential Harness** | <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@latest/icons/python/python-original.svg" width="24" height="24" alt="Python" /> | **Python `3.12` / `3.14`** (`pytest`, `unittest`) | Shor/Grover quantum resource modeling, cross-language differential checks, crash/concurrency verification, PQSB `F-01`–`F-13` hardening & regression guard | [`python/qshield/`](./python/qshield), [`tests/`](./tests/run_phase3_verification.py) |
| **Bitcoin Protocol Integration** | <img src="https://img.shields.io/badge/-Bitcoin%20Script-F7931A?style=flat-square&logo=bitcoin&logoColor=white" alt="Bitcoin" /> | **P2WSH / Legacy / BIP-360 (`P2MR`)** | SegWit-Pin (`79,9,4`, `88,8,6`, Paper `110,8,4`), Legacy 4-component (`FindAndDelete + CHECKMULTISIGVERIFY`), mainnet fixture verification *(no local `bitcoind`)* | [`crates/pqsb-bitcoin-script/`](./crates/pqsb-bitcoin-script/src/lib.rs), [`crates/pqsb-verifier/`](./crates/pqsb-verifier/src/lib.rs) |
| **Build, Sanitizers & CI** | <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@latest/icons/linux/linux-original.svg" width="24" height="24" alt="Linux" /> <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@latest/icons/githubactions/githubactions-original.svg" width="24" height="24" alt="GitHub Actions" /> | **Windows + WSL2 Ubuntu x86-64**, **GitHub Actions** | Offline deterministic verification pipelines, benchmark regression checks, memory/thread sanitizers, automated PII & secret hygiene scans | [`.github/workflows/`](./.github/workflows) |

---

## Six Research Programmes

FurlPay **Q-SHIELD** is an open-source, multi-language post-quantum financial security engineering and formal verification framework spanning six integrated workstreams:

| Workstream | Scope | Primary Implementation |
|---|---|---|
| **Q-SHIELD-QA** | Poisson mempool on-spend race, `at-rest`, `on-setup` SRS toxic waste, RBF bidding, Grover PoW limits | [`crates/qshield-qa`](./crates/qshield-qa/src/lib.rs), [`cpp/qshield_cpp.cpp`](./cpp/qshield_cpp.cpp), [`python/qshield/attack_model.py`](./python/qshield/attack_model.py) |
| **Q-SHIELD-CIRCUIT** | Parametric ECDLP & RSA-2048 resource estimation, fast-clock vs slow-clock magic factories, reversible Cuccaro checks | [`crates/qshield-qa`](./crates/qshield-qa/src/lib.rs), [`python/qshield/circuit_model.py`](./python/qshield/circuit_model.py) |
| **Q-SHIELD-ZK** | `#![forbid(unsafe_code)]` reversible gate VM, non-Clifford (`Toffoli > 0`) invariants, `KoalaBear` + `SHA-256` Merkle AIR verifier | [`crates/qshield-zk`](./crates/qshield-zk/src/lib.rs) |
| **Q-SHIELD-PQC** | FIPS 204 `ML-DSA`, FIPS 203 `ML-KEM`, `SLH-DSA`, `X25519MLKEM768`, `WOTS+`/`XMSS`/`Lamport`, `PQSB` (`PinLock` + SHA-NI Mode-4), OpenSSL `3.5.5` | [`crates/qshield-auth`](./crates/qshield-auth/src/lib.rs), [`crates/pqsb-signatures`](./crates/pqsb-signatures/src/lib.rs), [`cpp/`](./cpp/Makefile) |
| **Q-SHIELD-FORMAL** | Machine-checked Lean `4.35.0` proofs (`DomainSeparation`, `HybridCombiner`, `ReplayMonotonicity`, `ScriptStack`, `Conformance`, `PqsbFormal`) | [`lean/Audit.lean`](./lean/Audit.lean), [`lean/QShield/`](./lean/QShield), [`docs/research-reports/QSHIELD_FORMAL_VERIFICATION_GAPS.md`](./docs/research-reports/QSHIELD_FORMAL_VERIFICATION_GAPS.md) |
| **Q-SHIELD-FIN** | Canonical multi-chain withdrawal engine, `ML-KEM-768` private settlement relay, BIP-360 P2MR & PQSB `F-01`–`F-13` remediation, encrypted WAL vaults | [`crates/pqsb-key-management`](./crates/pqsb-key-management/src/lib.rs), [`python/qshield/pqsb_hardening.py`](./python/qshield/pqsb_hardening.py), [`python/qshield/posture.py`](./python/qshield/posture.py) |

---

## Q-SECURITY Product Platform (Implemented Foundation)

Q-SECURITY extends the same repository with a shared foundation and six additional product identities. It is deliberately separate from the six research programmes above: research claims are unchanged, and no FurlPay production configuration is modified.

| Layer | Implemented status |
|---|---|
| **Findings & evidence** | `qsec-core`, `qsec-findings`, `qsec-evidence`: normalized findings, separate operational/quantum risk, redacted evidence with SHA-256 digests and sealed manifests |
| **Scope, policy & authorization** | `qsec-scope`, `qsec-policy`, `qsec-products`: expiring targets, defensive/research/offensive modes, fail-closed offensive permits |
| **Storage & reporting** | `qsec-storage`, `qsec-report`: append-only SHA-256 hash-chained JSONL, JSON/CSV/SARIF 2.1.0/Markdown |
| **Scanning & orchestration** | `qshield-crypto`, `qsec-orchestrator`, `qshield-cli`: 40-rule versioned lexical inventory (`qshield-crypto-rules/2026.12.1`), dedup/reopen, `scan`/`findings`/`verify-store` |
| **Alerting & audit** | `qsec-alerts`, `qsec-audit`: confirmation-gated bridge to `qshield-alerts`, hash-chained audit log for every offensive decision |
| **Product CLIs** | `qsec-product-cli` binaries `q-threat`, `q-expose`, `q-break`, `q-attack`, `q-unshield`, `q-breach` |

Verified on 2026-12-06: `155` tests pass across all 18 tested packages (`16` platform crates plus the existing `qshield-alerts` and `qshield-bitcoin-monitor`), and `193` pass across the whole workspace in `80` suites, with `0` failures; `cargo fmt --check` and `clippy -D warnings` are clean for that slice. The vulnerable-dapp fixture produces `32` findings (`27` high) with `32` evidence items, exits `2` under the default defensive policy. The adversarial `vulnerable-patterns` fixture produces `67` findings across every present-day pattern family. The clean-service fixture produces `6` low/informational findings with no `SHOR_BROKEN` and exits `0` — all 60 new pattern rules are silent on it. Every scanner finding remains `discovered` / `NOT_DEMONSTRATED`; scanner output is never alertable.

Only Q-SHIELD's cryptographic inventory, alert bridge, Bitcoin exposure monitor and the offensive authorization gate claim `implemented`. Q-THREAT, Q-EXPOSE, Q-BREAK, Q-ATTACK, Q-UNSHIELD and Q-BREACH are scaffolded: each ships its own CLI, module registry and permission model, while the engine modules are marked planned. A test forbids any other module from claiming implementation.

Offensive execution is fail-closed. It requires a scope listing the product and target, `offensive_authorized: true`, `allowed_actions` containing `authorized-offensive-testing`, an exact written approval reference, a non-empty actor and a writable audit log. `q-attack execute` validates and audits authorization and then exits `4` with `refused_not_implemented`; **no offensive engine runs in this milestone**. A permit is an audit artifact and never expands scope.

See [`docs/QSECURITY_PLATFORM.md`](./docs/QSECURITY_PLATFORM.md) for invariants, CLI commands and limitations.

---

## Verified Highlights (`N >= 30` Rule 5 Suite & Phase 01/03 Closure)

- **Clean-Room PQSB Reproduction & Mainnet Fixtures (`feat/phase-3-pqsb-research`):** `10` offline `#![forbid(unsafe_code)]` `pqsb-*` Rust crates pass debug, `--release`, strict `clippy -D warnings`, and `rustfmt --check`, validating synthetic solves plus all 4 real mainnet `PQSB` spend fixtures (`p2wsh`, `p2wsh-2`, `pins-88-1`, `legacy-124-1`) against our clean-room Script VM *(external `bitcoind`/`libbitcoinconsensus` absent locally -> `BLOCKED`)*.
- **Matched-Workload C++20 SHA-NI Mode-4 Solver (`AMD Ryzen 5 4600H`, `N=30`):** Bit-exact against OpenSSL `SHA256`, achieving **`30.174 M tries/s`** median (`8.82x` scaling at 10 threads, `+15.1%` over upstream `search_shani_cpu -O3` **`26.214 M/s`** and `1.73x` over AVX2 `search_cpu -O3` **`17.476 M/s`**; upstream `sha256_compress_from` leads at `1–4` threads).
#### Benchmark Measurements — 2026-12-07 (`AMD Ryzen 5 4600H`, Windows 11, `rustc 1.100.0`)

All figures below are medians measured on this host; provenance, raw files and statistical caveats in [`docs/BENCHMARK_EVIDENCE_2026-12-07.md`](./docs/BENCHMARK_EVIDENCE_2026-12-07.md).

**Rust ML-DSA** (`ml-dsa 0.1.2`, `--release`, N=40, **three independent runs**):

| Algorithm | KeyGen (us) | Sign (us) | Verify (us) |
|---|---:|---:|---:|
| ML-DSA-44 | 227.2–251.9 | 304.2 | 110.2 |
| ML-DSA-65 | 405.3–442.0 | 1336.8 | 169.3 |
| ML-DSA-87 | 617.6–635.9 | 3230.8 | 258.1 |

Sign and verify reproduce within `0.2–2.3%` across runs. KeyGen varies `2.9–9.8%` and is therefore published as a range, not a point estimate.

**Rust ML-KEM** (`ml-kem 0.3.4`, `--release`, N=40, single run):

| Algorithm | KeyGen (us) | Encaps (us) | Decaps (us) |
|---|---:|---:|---:|
| ML-KEM-512 | 52.3 | 61.5 | 83.7 |
| ML-KEM-768 | 88.4 | 97.8 | 128.3 |
| ML-KEM-1024 | 134.7 | 142.8 | 181.5 |

**QShield financial integration** (composite, N=40): `ML-DSA-65 + Merkle-WOTS+ (H=8)` authorizes a withdrawal in `1,701.6 us` and verifies + applies it in `354.4 us`; `ML-KEM-768 Settlement Relay` seals and opens in `362.6 us`.

**`pqc_bench` cross-algorithm** (`qshield-pqc-bench/1.0`, warmup 10, N=100, median / P95 us): ML-DSA-44 keygen `255.7 / 312.4`, sign `795.9 / 2674.4`, verify `110.5 / 132.2`; Falcon-512 (draft FIPS 206) keygen `4192.2 / 6674.9`, sign `522.9 / 659.3`, verify `34.6 / 38.2`.

**OpenSSL C++20 comparison** (WSL2, `g++ 15.2.0`, OpenSSL `3.5.5`, N=50, median us): `ML-DSA-65` verifies in `191.3` vs `ECDSA secp256k1` `372.4`, while pure-Rust `ML-DSA-65` verifies in `169.3`. C++ verify across the set: `ML-DSA-44` `124.7`, `ML-DSA-87` `306.2`. Two independent C++ captures differ by up to `2.2%`, so C++ figures are single-capture.
- **Side-channel Welch `t`-Tests (`N=180` interleaved/class):** `ML-DSA-65` KeyGen `t = -0.888` and `ML-KEM-768` FO implicit-rejection Decap `t = -0.387`, both pass `|t| < 4.5`.
- **Deterministic Offline Fuzzing (`--release`, seed `20261206`):** `pqsb-fuzz` (`2,000` iters -> `8,200` valid checks, `8,159` rejections, `0` violations) + `qshield-fuzz` (`10,000` iters across 5 targets -> `8,373` valid checks, `16,812` rejections, `0` violations).

- **Lean `4.35.0` Formal Audit (`27 / 27` Theorems):** `100.0%` audit coverage in [`Audit.lean`](./lean/Audit.lean) (`0` `sorry`s, standard Lean axioms only) plus `4` canonical little-endian conformance vectors matching Lean, Rust, C++20, and Python; formal proof boundaries (`secp256k1`, raw Script opcodes, `FindAndDelete`) documented explicitly in [`QSHIELD_FORMAL_VERIFICATION_GAPS.md`](./docs/research-reports/QSHIELD_FORMAL_VERIFICATION_GAPS.md).


#### Benchmark Statistical Integrity (`qshield-bench`, automated)

`bench_watch` monitors the benchmark directory, verifies each new artifact (stability, SHA-256, run id), parses it, validates its schema, stores it, and compares it against the preceding **independent** run. It writes eight artifacts to `results/benchmark_intelligence/`, including `statistical-evidence.json` and `run-manifest.json`.

**What it refuses to claim.** A Welch `t`-test is run **only** on individual timing observations from independent executions. The archived captures store summary statistics (median/P95) and no per-iteration timings, so the current comparison completes **`0` of `24`** statistical tests and returns **`INSUFFICIENT_DATA`** — never `NO_SIGNIFICANT_CHANGE`. Deltas are reported as descriptive only. A comparison with zero completed tests cannot receive a stability verdict.

**What is preserved and what is stated.** All `48` records of `dataset-cpp-runs.json` parse, with `0` rejected. Median, P95, min/max, 95% CI, ops/s and sample counts are kept wherever a capture states them; nothing is imputed. Where a metric is absent the report says so per side, e.g. *"P95 recorded by 24/48 rows of the previous run and 0/48 rows of the latest run"*, and the column stays `UNKNOWN`. Identical artifacts and derived datasets are detected by SHA-256 and parent hash and excluded from comparison as `SELF_COMPARISON`.

**Verdicts** are drawn from nine states (`SELF_COMPARISON`, `BASELINE_UNAVAILABLE`, `INCOMPLETE_DATA`, `INSUFFICIENT_DATA`, `NO_SIGNIFICANT_CHANGE`, `IMPROVEMENT`, `REGRESSION`, `UNSTABLE_MEASUREMENT`, `INVALID_STATISTICS`), decided per operation and aggregated only from valid comparisons. `run-manifest.json` records each run's CPU/OS/compiler/OpenSSL/threads/sample/warm-up provenance where the artifact states it, and lists the fields it does not state as `UNKNOWN` rather than inferring them.

Verified by `42` tests in `crates/qshield-bench/src/tests.rs`, including raw-observation Welch tests, summary-only `INSUFFICIENT_DATA`, regression/improvement detection, duplicate ingestion, interrupted-file rejection, and the zero-completed-tests guarantee.
---

## Reproducing All Verification Suites

```powershell
# Unified Phase 01, Phase 03 & Phase 06 Verification Gate Pipeline (Windows + WSL2)
py -3 tests/run_phase3_verification.py
```

See [`docs/research-reports/QSHIELD_REPRODUCTION_GUIDE.md`](./docs/research-reports/QSHIELD_REPRODUCTION_GUIDE.md) for individual Rust, Lean `4.35.0`, C++20 (`ASan+UBSan`, `TSan`, `qshield_pqsb_opt`), and Python test commands, plus native CUDA / Metal / ARMv8 instructions.

---

## Documentation Index

- **Phase 01, Phase 03 & Phase 06 Research & Security Reports:**
  - [PQSB Independent Reproduction Report](./docs/research-reports/PQSB_INDEPENDENT_REPRODUCTION_REPORT.md)
  - [PQSB Findings F-01 through F-13 Remediation Register](./docs/security/PQSB_REMEDIATION_REGISTER.md)
  - [Phase 03 Statistical Benchmark Report](./docs/research-reports/QSHIELD_PHASE_03_BENCHMARK_REPORT.md)
  - [Cross-Language Differential Test Report](./docs/research-reports/QSHIELD_DIFFERENTIAL_TEST_REPORT.md)
  - [Fuzzing & Adversarial Testing Report](./docs/security/QSHIELD_FUZZING_REPORT.md)
  - [Phase 06 Formal Verification Gap Analysis](./docs/research-reports/QSHIELD_FORMAL_VERIFICATION_GAPS.md)
  - [Reproduction Guide](./docs/research-reports/QSHIELD_REPRODUCTION_GUIDE.md)
  - [Machine-Readable Phase 3 Results](./results/phase3/phase3_verification_report.json)
- **Foundational Programme Architecture & Research Dossiers:**
  - [Q-SECURITY Platform Status](./docs/QSECURITY_PLATFORM.md)
  - [Implementation Plan](./IMPLEMENTATION_PLAN.md)
  - [Global Benchmarking Programme & Rule 5 Audit](./docs/GLOBAL_BENCHMARKING_PROGRAMME.md)
  - [Phase 2 Measured Benchmarks](./docs/BENCHMARKS.md)
  - [Phase 2.1 Security & Verification Report](./docs/PHASE_2_VERIFICATION.md)
  - [Strategy & State-of-the-Art Gap Analysis](./docs/STRATEGY_AND_GAP_ANALYSIS.md)
  - [Formal Conformance & Invariant Registry](./formal/invariant_registry/invariants.json)
  - [Research Reports Directory](./docs/research-reports)
    - [Six-Programme Research Charter (2026)](./docs/research-reports/FurlPay_QSHIELD_Six_Programme_Research_Charter_2026.md)
    - [ECC & `libsecp256k1 v0.8.0` Baseline](./docs/research-reports/FurlPay_ECC_Security_Research_Report_2026.md)
    - [Multi-Layer Bitcoin & Ethereum Quantum Assessment](./docs/research-reports/FurlPay_QSHIELD_Master_Research_Report_2026.md)
    - [Bitcoin Quantum Security Assessment](./docs/research-reports/FurlPay_QSHIELD_Bitcoin_Security_Research_Report_2026.md)
    - [Ethereum Quantum Security Assessment](./docs/research-reports/FurlPay_QSHIELD_Ethereum_Security_Research_Report_2026.md)
    - [PQSB Codebase Audit & Benchmarks](./docs/research-reports/PQSB_Codebase_Audit_and_Benchmarks_Report.md)

## License

MIT License — see [LICENSE](./LICENSE).
