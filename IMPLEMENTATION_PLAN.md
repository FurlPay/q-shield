# FurlPay Q-SHIELD Implementation Plan & Superiority Strategy

**Manifesto:** *We study the strongest, challenge the established, engineer what comes next, and prove every breakthrough. Research before claims, mathematical proof before trust, and independent verification before deployment.*

**Baseline Date:** December 6, 2026  
**Target Repository:** [`https://github.com/FurlPay/q-shield`](https://github.com/FurlPay/q-shield)

---

## 1. Synthesis of Prior Research Reports & Identified Gaps

Before engineering Q-SHIELD, our research team audited the complete primary baseline across four workspace technical dossiers plus the [`PQSB-main`](https://github.com/EspressoSystems/PQSB) implementation & formal proofs:

1. **Google Quantum AI, Justin Drake & Dan Boneh (`arXiv:2603.28846`, March 2026):**
   - *Breakthrough:* Compressed `secp256k1` (`ECDLP-256`) Shor estimates to `<= 1,200` logical qubits (`<= 90M` Toffoli gates) or `<= 1,450` logical qubits (`<= 70M` Toffoli gates), fitting `< 500,000` superconducting physical qubits in **minutes** (overlapping Bitcoin's 10-minute confirmation window), while Cain et al. (`arXiv:2603.28627`) compressed reconfigurable neutral-atom `qLDPC` bounds to `10,000–26,000` physical qubits.
   - *Verified Limitation #1 (ZK Guest Exploit):* Google's v1 `SP1` circuit verifier permitted **Trail of Bits** to forge a proof claiming `8.3M` ops, `1,164` qubits, and **`0` Toffoli gates** via `unsafe` Rust memory deserialization, out-of-bounds jump tables, and register aliasing.
   - *Verified Limitation #2 (Pairing-Dependent Outer Wrapper):* Wrapping `SP1` inside `BN254` **Groth16** re-introduces an elliptic-curve pairing assumption vulnerable to Shor's algorithm and requires a trusted setup.
   - *Verified Limitation #3 (Static Physics vs. Settlement Windows):* The physical estimates do not directly compute confirmation-race interception probabilities across multi-chain settlement delays (`Bitcoin 10 min`, `Ethereum 12 s`, `L2 optimistic/ZK finality`, `custody SLA`).

2. **Uma Roy & Succinct (`SP1` / `SP1 Hypercube`) & Justin Drake (`leanXMSS` / `leanVM`):**
   - *Breakthrough:* Multilinear `Jagged PCS` over `KoalaBear` proved `99.7%` of Ethereum L1 blocks under 12 s on 16× RTX 5090 GPUs; Ethereum's `leanVM` achieved end-to-end Lean 4 formal verification aggregating `> 1,000` `leanXMSS` (`~3,072 B`) signatures/sec and pivoted L1 PQ hashing back toward `SHA-2`/`Keccak`/`BLAKE2` via binary-field efficiency gains.
   - *Verified Limitation:* Lattice-only (`ML-DSA`) signatures lack assumption diversity under theoretical Ring/Module-LWE scrutiny (e.g., Nov 2026 frontier lattice preprints), while stateless `SLH-DSA` carries `7.8–17.1 KB` overhead and up to `~68 ms` signing latency (`128s`).

3. **Espresso Systems' Practical Quantum Safe Bitcoin (`PQSB`) Codebase Audit:**
   - *Breakthrough:* Verified `359` Lean 4 theorems (`pqsb-lean`, `7,056` lines) + `326` Lean 4 theorems (`introspection-lean`, `8,375` lines) with zero `sorry`s, plus RTX 5090 (`0.76 s` Legacy 124 mean) and mainnet block proofs (`978,245`–`978,653`).
   - *Verified Limitations (`F-01`–`F-13` from our codebase audit):*
     - **Spec Divergence (`F-01`):** `implementation-app` omitted Paper Table 1's `(110, 8, 4)` `91.42`-bit layout (spent in block `978,653`), replacing it with `(88, 8, 6)` (`87`/`95`), while `scan.py` misclassifies block `978,653` as `"unknown"`.
     - **Formal Semantics Gap (`F-02`):** Zero mechanized Bitcoin Script operational semantics (`Lemma 2` & `FindAndDelete`), zero end-to-end Lean theorem chaining `Theorem 2 + Proposition 1 + Counting`, and unmodeled `(88, 8, 6)` cutoff probabilities.
     - **Solver & Platform Bugs (`F-03`–`F-09`):** `solver.py` drops sequence batches on rejected `--max-hits 1` hits; CUDA `MODE_POOL` `load_job` lacks a `g_start` uint32 overflow check; `legacy_four.py` crashes on Windows (`fork`); secret `lock.json` is stored unencrypted in plaintext.

---

## 2. How FurlPay Q-SHIELD Challenges & Beats Existing Approaches

| Research Axis | Established Baseline Limitation | FurlPay Q-SHIELD Superior Architecture |
|---|---|---|
| **ZK Proof Integrity (`Q-SHIELD-ZK`)** | Google QAI v1 `SP1` + `BN254` Groth16 suffered memory/jump-table forgery (`0 Toffoli`) & depends on Shor-vulnerable pairings. | `#![forbid(unsafe_code)]` Rust **`KoalaBear` + `SHA-256` Transparent Merkle-PCS & Conservation Auditor** (`crates/qshield-zk`): enforces **non-Clifford Toffoli lower bounds**, **wire bijection**, and **zero trusted setups / zero pairings**. |
| **Quantum Resource Engine (`Q-SHIELD-CIRCUIT` + `Q-SHIELD-QA`)** | Static qubit/gate tables divorced from real-time mempool races and cross-chain finality SLAs. | Parameterized **`Qualtran`-faithful estimator + confirmation-window race calculator** (`python/qshield/`): reproduces Gidney '19/'25, Roetteler '17, Litinski '23, Google QAI '26, and Cain '26 `qLDPC` across surface-code noise `p_phys`, cycle time, and live chain finality budgets. |
| **Post-Quantum Auth (`Q-SHIELD-PQC`)** | Single-primitive bets: `ECDSA` breaks under Shor; `ML-DSA` rests solely on Module-LWE; `SLH-DSA` hits 8–17 KB & slow signing; `PQSB-segwit` tops at 88–95 bits on-chain. | **Multi-Assumption Defense (`crates/qshield-auth`)**: sub-millisecond **`RFC 10082` Composite (`ECDSA + ML-DSA-65`)** for hot operational settlement + **Stateful SHA-256 Merkle-OTS/XMSS (`SP 800-208`-aligned)** root contingency + **PQSB Audit Hardening** (`F-01/F-03/F-05` remediations & `BIP-360` P2MR sizing). |
| **Formal Verification (`Q-SHIELD-FORMAL`)** | `pqsb-lean` stops above Bitcoin Script opcodes; `ECDSA`/`PQ` wallet dispatchers lack mechanized replay-protection & combiner proofs. | Executable & kernel-verified **Lean 4.35.0 suite** (`lean/QShield/`, standard axioms only): proves **canonical framing injectivity (`DomainSeparation`)**, **AND-combiner security (`HybridCombiner`)**, **strict nonce/UTXO/OTS monotonicity (`ReplayMonotonicity`)**, and **Bitcoin Script stack depth/size guards (`ScriptStack`)**. |
| **Multi-Chain Financial Ops (`Q-SHIELD-FIN`)** | Siloed L1/L2 roadmaps leave custody, APIs, HSMs, and TLS exposed prior to NIST IR 8547 (`2030/2035`) & Chrome's `Mar 15, 2027` P-256 CA distrust. | Unified **Withdrawal Authorization Engine** & **Custody Posture Scorer** integrating **Bitcoin (`BIP-360`, `libsecp256k1 v0.8.0`)**, **Ethereum (`EIP-8141`, fresh EOAs, EIP-2)**, **TLS (`OpenSSL 3.5.5+ / 4.1.1` `X25519MLKEM768`)**, and **deterministic offline-reproducible benchmarks**. |

---

## 3. Repository Architecture & Execution Deliverables

1. **Lean 4 Formal Verification Suite (`lean/`):**
   - `QShield/DomainSeparation.lean` — Prefix-free binary framing & injectivity proof (`decode_encode`).
   - `QShield/HybridCombiner.lean` — Rigorous AND-combiner unforgeability reduction.
   - `QShield/ReplayMonotonicity.lean` — Vault transition invariants (`seq' = seq + 1`, spent-set inclusion, OTS leaf strictly increasing).
   - `QShield/ScriptStack.lean` — Formalized small-step Script stack safety closing `PQSB-main`'s `Lemma 2` gap.
   - `Audit.lean` — Prints `#print axioms` verification confirming `propext`, `Classical.choice`, `Quot.sound` only.
2. **Rust Memory-Safe Cryptographic, QA & ZK Crates (`crates/`):**
   - `crates/qshield-zk` — `#![forbid(unsafe_code)]` circuit conservation & reversible-bijection auditor (`secp256k1` `1G/2G/3G` SEC2 arithmetic + Cuccaro reversible adder) paired with transparent `KoalaBear` ($p = 2^{31}-2^{24}+1$) + `SHA-256` Merkle commitment & Fiat-Shamir query opening prover/verifier. Includes explicit **adversarial Trail-of-Bits regression tests** rejecting `0-Toffoli`, register-aliasing/OOB, and dirty-ancilla witnesses.
   - `crates/qshield-qa` — `#![forbid(unsafe_code)]` pure-Rust `Q-SHIELD-QA` & `Q-SHIELD-CIRCUIT` engine implementing Babbush et al. (2026) & Gidney (2021/2025) resource models, fast-clock vs slow-clock magic factory sizing, Poisson mempool `on-spend` race probabilities (`exp(-t_attack / mu_block)`), Grover PoW bounds, and PQSB `F-01`/`F-03`/`F-05` audits.
   - `crates/qshield-auth` — Production-grade withdrawal authorization combining RustCrypto **FIPS 204 `ML-DSA-65`** (`ml-dsa 0.1.2`), **FIPS 203 `ML-KEM-768`** (`ml-kem 0.3.4`), **Stateful SHA-256 Winternitz `Merkle-WOTS+`** with strict monotonic leaf consumption (`zeroize` hardened), canonical binary domain serialization matching our Lean 4 specification, and built-in release benchmarks.
3. **C++20 Engine & Native C11 OpenSSL 3.5.5 Benchmark Suite (`cpp/` & `native-bench/`):**
   - `cpp/qshield_cpp.cpp` — Warning-free C++20 (`-O3 -std=c++20 -Wall -Wextra -Werror`) core implementation of canonical `WithdrawalIntent`, Babbush et al. (2026) ECDLP + Poisson mempool verification, and live `OpenSSL 3.5.5` signing/tamper-rejection benchmarks.
   - `native-bench/pqc_bench.c` — C11 harness measuring full keygen/sign/verify/encap/decap latencies across `ECDSA secp256k1`, `Ed25519`, `ML-DSA-44/65/87`, `SLH-DSA-SHA2-128f/128s`, `ML-KEM-512/768/1024`, `X25519MLKEM768`, and composite `ECDSA + ML-DSA-65`.
4. **Python Quantum Modeling, PQSB Hardening & Financial Risk Suite (`python/qshield/`):**
   - `circuit_model.py` & `attack_model.py` (`Q-SHIELD-QA` & `Q-SHIELD-CIRCUIT`),
   - `pqsb_hardening.py` (recognizes `(110, 8, 4)` `91.42`-bit SegWit layout from mainnet block `978,653`, eliminates job-skip loss, calculates `BIP-360` P2MR vs `PQSB` weights),
   - `posture.py` (automated custody exposure & NIST IR 8547 / Chrome 2027 compliance scoring),
   - Complete unit & adversarial negative test suite (`python/tests/test_qshield.py`).

## 3.1 Q-SECURITY shared platform (implemented 2026-12-06)

The Q-SECURITY programme extends this repository with a product-neutral foundation and one complete pipeline: deterministic scan → validated finding → sealed evidence → separate operational/quantum risk → hash-chained store → JSON/CSV/SARIF/Markdown reports → policy gate → alert bridge.

Implemented crates: `qsec-core`, `qsec-evidence`, `qsec-findings`, `qsec-risk`, `qsec-scope`, `qsec-storage`, `qsec-report`, `qsec-policy`, `qshield-crypto`, `qsec-orchestrator`, `qsec-alerts`, `qshield-cli`, `qsec-products`, `qsec-audit`, `qsec-product-cli`, `qsec-validation`. Invariants, commands and current limitations are documented in [`docs/QSECURITY_PLATFORM.md`](./docs/QSECURITY_PLATFORM.md).

**QSEC-02 (evidence intelligence and independent validation) is implemented.** Findings now carry a versioned, hash-sealed evidence case (`DISCOVERED → EVIDENCE_COLLECTED → VALIDATED → DEMONSTRATED → REMEDIATED`, with `REJECTED` terminal from any non-terminal state). `qsec-validation` is the only component that may advance a case; it runs fifteen deterministic rules, is fail-closed on missing, malformed, stale or inconsistent evidence, refuses to promote on AI-generated claims alone, records every decision in the hash-chained audit log, and produces a sealed reproducible report. Scanner output still stops at `EVIDENCE_COLLECTED` with `NOT_DEMONSTRATED` exploitability. Measured on 2026-12-06: 149 tests pass across the 18-package QSEC slice and 187 across the workspace, with 0 failures.

This section does not change any FurlPay PQC claim or production configuration. Offensive products remain scaffold-only until fail-closed scope, audit logging and human-authorization controls are exercised by tests.

---

## 4. Phased Verification & External Challenge Protocol

- **Stage I (Executed in This Release):** Build and pass all Lean 4 proofs (`lake build` + `Audit.lean`), Rust tests & ZK anti-forgery tests (`cargo test --workspace --offline` + `cargo run --release`), C++20 & C11 OpenSSL `3.5.5` engines/benchmarks, and Python QA/Circuit/PQSB test vectors; archive measured outputs in [`docs/BENCHMARKS.md`](./docs/BENCHMARKS.md).
- **Stage II (Open Cryptographic Challenge):** Publish repository to `https://github.com/FurlPay/q-shield` under MIT license inviting independent cryptographers to challenge:
  1. Lean 4 specification-to-Rust serializer correspondence;
  2. KoalaBear / SHA-256 Merkle-PCS soundness bounds and parameter choices;
  3. Reversible-circuit Toffoli conservation checks under arbitrary gate re-encodings;
  4. Hybrid `ECDSA + ML-DSA-65` + Stateful OTS withdrawal authorization resilience under concurrent/fault models.
- **Stage III (2027–2030 Deployment Gates):** Enforce CI `AFL++` / `LibFuzzer` + `Valgrind` / `dudect` checks, migrate production TLS/RPC off ECDSA P-256 prior to March 15, 2027, stage `BIP-360` / `EIP-8141` adapters, and maintain full NIST IR 8547 compliance ahead of December 31, 2030.
