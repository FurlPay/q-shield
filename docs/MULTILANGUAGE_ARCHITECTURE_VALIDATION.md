# Multi-language architecture validation

Read-only audit. No source file, branch, CI configuration or PR was modified.
Audited revision: branch `maintenance/rust-format-cleanup`, HEAD `920f4f8`
(the R2 release branch is `release/r2-evidence-validation` at `ec569b8`).
Working tree: 18 pre-existing modified files, 0 staged. All preserved.

Classification key: **VERIFIED IMPLEMENTED** / **VERIFIED TESTED** /
**PARTIALLY IMPLEMENTED** / **EXPERIMENTAL** / **INTERFACE ONLY** /
**DOCUMENTATION ONLY** / **NOT IMPLEMENTED** / **UNVERIFIED**.

## 1. Executive summary

Q-SHIELD is genuinely multi-language in *content* but **not** in *integration*.
Four languages carry real code; a fifth (Lean) holds proofs I did not execute.

The single most important finding: **there is no cross-language interface of any
kind.** A repository-wide search for `extern "C"`, `#[no_mangle]` and `pyo3`
returns **zero hits**. The languages are parallel silos, not a platform.

Second finding, which corrects a common assumption: **Bitcoin logic is not in
C++.** `cpp/` contains no Bitcoin, Taproot or Schnorr code at all. Bitcoin
appears in Python (live node/exposure monitor) and in Rust (detection rules and
the `qshield-bitcoin-monitor` crate).

## 2. Repository inventory — VERIFIED

| Path | Files | Composition | Role |
|---|---|---|---|
| `crates/` | 110 | 75 `.rs`, 34 `.toml`, 1 `.lock` | Rust workspace, 23 members |
| `cpp/` | 12 | 5 `.cpp`, Makefile, 6 build outputs | PQC benchmark + sanitiser harness |
| `native-bench/` | 3 | 1 `.c`, 2 others | C11 OpenSSL benchmark |
| `python/` | 28 | 27 `.py` | Bitcoin monitor, alerts, research models |
| `lean/` | 67 | **8 `.lean`**, 21 `.hash`, 8 `.json` | Formal proofs + toolchain artefacts |
| `formal/` | 2 | 1 `.py`, 1 `.json` | Lean↔Rust conformance checker |
| `tests/` | 7 | 7 `.py` | Cross-language differential tests |

Build systems: Cargo (edition 2024, workspace root `crates/`), Make (cpp),
setuptools/pyproject (python), Lake (lean).

## 3. Rust assessment — VERIFIED IMPLEMENTED / VERIFIED TESTED

- 23 workspace members: 18 Q-SECURITY/R2 crates + `qshield-zk`, `-auth`, `-qa`,
  `-bench`, `-fuzz`.
- Dependency graph is layered and acyclic: `qsec-core` → evidence/findings →
  policy/report/storage/risk/scope → orchestrator/alerts → validation → CLI.
- Unsafe code: `#![forbid(unsafe_code)]` present across the audited crates.
- Tests: `cargo test --workspace` → **198 passed / 0 failed / 59 suites**
  (measured this session on the 23-member workspace).
- Formatting: `cargo fmt --all -- --check` clean **on this branch** (workstream A
  applied 54 diffs); the R2 branch still carries the 54 pre-existing diffs.
- Ten `pqsb-*` research crates exist on disk but are **not** workspace members
  (deliberately excluded from R2).

## 4. C/C++ "Bitcoin" assessment — NOT IMPLEMENTED

`cpp/` contains exactly: `qshield_bench.cpp`, `qshield_cpp.cpp`,
`qshield_diff.cpp`, `qshield_pqsb_opt.cpp`, `qshield_tsan.cpp`, a `Makefile`,
and six compiled binaries.

| Capability | Status | Evidence |
|---|---|---|
| Bitcoin transaction parsing | **NOT IMPLEMENTED** in C++ | 0 hits for `taproot`/`schnorr`/`bip341` across `cpp/` |
| Bitcoin Script evaluation | **NOT IMPLEMENTED** in C++ | no script/opcode code in `cpp/` |
| Taproot / Tapscript | **NOT IMPLEMENTED** in C++ | 0 hits |
| Schnorr signatures | **NOT IMPLEMENTED** in C++ | 0 hits |
| PQC benchmarking (ML-DSA/KEM via OpenSSL) | **VERIFIED IMPLEMENTED** | 4 `cpp/` files reference ML-DSA/ML-KEM |
| Sanitiser harness (ASan/TSan) | **VERIFIED IMPLEMENTED** | `qshield_san`, `qshield_tsan` targets |
| Native C11 OpenSSL benchmark | **PARTIALLY IMPLEMENTED** | `native-bench/pqc_bench.c` |

Conclusion: **C++ is the PQC/native benchmark tier, not a Bitcoin tier.** No
Bitcoin Core compatibility can be claimed; there is no C++ Bitcoin code to be
compatible with.

## 5. Python AI and research assessment — PARTIALLY IMPLEMENTED

27 modules. Two clusters carry real code:

- `python/qshield/bitcoin_monitor/` — `classifier.py`, `esplora.py`, `rpc.py`,
  `tracker.py`, `zmq_listener.py` (**this is where live Bitcoin integration
  lives**).
- `python/qshield/alerts/` — `notifier.py`, `scheduler.py`, `cli.py`, `models.py`.
- `python/qshield/circuit_model.py`, `attack_model.py`, `pqsb_hardening.py`,
  `posture.py` — quantum resource and PQSB models.

| Claimed capability | Status |
|---|---|
| AI security agents | **NOT IMPLEMENTED** — no agent loop, no tool dispatch |
| LLM integrations | **NOT IMPLEMENTED** — no provider SDK in `pyproject.toml` |
| Agent orchestration / RAG / ML models | **NOT IMPLEMENTED** |
| Vulnerability analysis | **PARTIALLY IMPLEMENTED** (via the Rust scanner) |
| Evaluation harness / benchmarks | **PARTIALLY IMPLEMENTED** (`tests/`, `qshield-bench`) |

No `openai`, `anthropic`, `langchain` or equivalent dependency was found. The
"AI" tier is currently modelling code, not an agent.

## 6. PQC assessment — VERIFIED IMPLEMENTED (as dependency use, not own crypto)

| Algorithm | Where | Status |
|---|---|---|
| ML-DSA (FIPS 204) | `qshield-auth`, `qshield-bench`, `cpp/` | **VERIFIED IMPLEMENTED** via RustCrypto `ml-dsa 0.1.2`; C++ via OpenSSL |
| ML-KEM (FIPS 203) | `qshield-auth`, `qshield-bench` | **VERIFIED IMPLEMENTED** via `ml-kem 0.3.4` |
| SLH-DSA (FIPS 205) | `cpp/`, `native-bench/` | **PARTIALLY IMPLEMENTED** (benchmark paths only) |
| Hybrid classical/PQC | `qshield-auth` (ECDSA + ML-DSA-65) | **PARTIALLY IMPLEMENTED** — custom composite, **not** a standardized profile |
| Stateful Merkle-OTS/XMSS | `qshield-auth` | **EXPERIMENTAL** — custom WOTS+ construction; **not** SP 800-208 conformant |

Reference counts: 13 Rust files, 4 C++ files, 4 Python files mention
ML-DSA/ML-KEM/SLH-DSA. No PQC algorithm is implemented from scratch — all use
libraries. That is the correct engineering choice and should be stated as such,
not presented as in-house cryptography.

**PQSB independence — VERIFIED:** the ten `pqsb-*` crates have no dependents
inside the 23-member workspace (confirmed by the dependency graph and by
Cargo metadata). They are a separate research programme, correctly excluded.

## 7. Lean 4 assessment — UNVERIFIED

Eight proof files exist: `DomainSeparation.lean`, `HybridCombiner.lean`,
`ReplayMonotonicity.lean`, `ScriptStack.lean`, `Conformance.lean`,
`PqsbFormal.lean`, `QShield.lean`, `Audit.lean`. Of the 67 files under `lean/`,
only 8 are proofs — the rest are toolchain hashes and JSON artefacts.

I did **not** run `lake build`. Therefore: proofs present, **contents and
compile status UNVERIFIED**. No claim of proved properties is made here.

Crucially, no artifact links a Lean theorem to a Rust function body.
`formal/lean_rust_conformance/verify_conformance.py` is a script that *claims*
to check correspondence; whether it runs or passes is **UNVERIFIED**.

## 8. Cross-language integration matrix — VERIFIED (all absent)

| Integration | Exists? | Tested? | Evidence | Gap |
|---|---|---|---|---|
| Rust ↔ C++ | **No** | No | 0 `extern "C"`, 0 `#[no_mangle]` | No ABI, no shared types |
| Rust ↔ Python | **No** | No | 0 `pyo3` references | Python runs as separate process |
| Rust ↔ Lean | **No** | No | no proof-to-code link | `verify_conformance.py` unverified |
| Rust ↔ PQC | **Yes (library)** | Yes | RustCrypto crates | — |
| C++ ↔ PQC | **Yes (library)** | Yes | OpenSSL 3.5.5 | — |
| Python ↔ PQC | **No** | No | references only | No PQC binding in Python |

The only real integrations are through **vendored libraries**, not through
Q-SHIELD's own interfaces. JSON schemas exist (`schemas/`) but are documentation
artifacts; no code enforces them at a language boundary.

## 9. Security findings

1. **Tamper-evidence ≠ authenticity.** The findings store and audit log are
   SHA-256 hash chains. A writer who controls the store can recompute the chain.
   No signature, no external anchoring. Must not be described as authenticated.
2. **No secret leakage detected** — 19 pattern hits, all synthetic fixtures and
   redaction patterns (verified by inspection and by passing redaction tests).
3. **Offensive execution is refused, not absent-by-accident**: `q-attack execute`
   validates authorization, audits, then exits `4` with `refused_not_implemented`.
4. **Email alerting is not operational.** `qshield-alerts` has
   `MockEmailTransport` as the only `EmailTransport`; dependencies are `sha2`,
   `thiserror`, `zeroize` — no SMTP or HTTP client.
5. **GitGuardian status unresolved**; no allowlist added.

## 10. Dependency and build inventory

- Rust: `serde`, `serde_json`, `sha2`, `thiserror`, `zeroize`, `subtle`,
  `ml-dsa 0.1.2`, `ml-kem 0.3.4`; `deny.toml` present for supply-chain policy.
- C++: OpenSSL 3.5.5, C++20, `-Wall -Wextra -Werror` per Makefile.
- C: OpenSSL 3.5.5, C11.
- Python: `pyproject.toml`; no LLM/provider dependencies.
- Lean: `lean-toolchain` pinned (4.35.0 per docs), Lake manifest present.

## 11. CI coverage matrix

| Workflow | Language | Configured | Last real execution |
|---|---|---|---|
| rust-ci | Rust | yes | **none** — blocked before execution |
| cpp-ci | C++20 | yes | **none** |
| python-tests | Python | yes | **none** |
| lean-verify | Lean 4 | yes | **none** |
| fuzzing | Rust | yes | **none** |
| benchmark-regression | Rust | yes | **none** |
| security-audit | mixed | yes | **none** |
| gitguardian | — | app | failed, unresolved |

**The GitHub billing lock blocks every job at `steps: 0`.** Verified message:
"The job was not started because your account is locked due to a billing issue."
Missing CI execution is neither a pass nor a failure of the source.

## 12. Missing capabilities

Bitcoin/Taproot analysis engine; Schnorr conformance vectors; Bitcoin Core
differential tests; any FFI or IPC bridge; Python AI agents; PQC Python bindings;
Lean↔Rust correspondence proof; email transport; remote evidence sink.

## 13. Technical debt

- 54 formatting diffs on the R2 branch (fixed on the maintenance branch).
- 9 pre-existing Clippy lints in `qshield-zk`/`qshield-qa`.
- `pqsb-*` crates sit on disk outside the workspace — drift risk.
- Checked-in build outputs in `cpp/` (six binaries).
- `lean/` contains 59 non-source artefacts.

## 14. Recommended implementation sequence

1. Resolve the billing lock (only path to any CI evidence).
2. Close R2 after CI actually runs.
3. C++ Bitcoin tier: BIP-340/341/342 conformance against Bitcoin Core vectors.
4. Define one cross-language boundary (canonical JSON or C ABI) before adding more.
5. Python PQC/python-bitcoin binding only after that boundary exists.

## 15. Risks and blockers

- **Blocking:** account billing lock; GitGuardian unresolved.
- **High:** no integration layer means every future cross-language claim is
  unverifiable; hash chains are not authenticated evidence.
- **Medium:** no Taproot implementation anywhere; PQSB drift.

## 13. Final assessment — direct answers

1. **Genuinely multi-language today?** In *content* yes (Rust, C++, Python, Lean);
   in *integration* no — zero FFI, zero ABI, zero bindings.
2. **Is Rust the central platform?** **Yes.** The security platform, evidence
   pipeline, validation engine and CLI are Rust. 198 tests pass there.
3. **Is Bitcoin analysis implemented in C++?** **No.** C++ is PQC benchmarks and
   sanitisers. Bitcoin appears in Python (`bitcoin_monitor/`) and Rust
   (detection rules, `qshield-bitcoin-monitor`). Taproot/Schnorr: **not
   implemented in any language** — only referenced by detection rules.
4. **Does Python contain working AI security agents?** **No.** Monitoring, alert
   and modelling code exists; no agent loop, no LLM dependency.
5. **Which PQC algorithms are genuinely implemented?** ML-DSA and ML-KEM via
   RustCrypto; SLH-DSA in benchmark paths. None implemented in-house. The hybrid
   `ECDSA + ML-DSA-65` composite is custom, not a standardized profile.
6. **Are implementations interoperable?** **No.** No boundary exists.
7. **Which capabilities have independent test evidence?** Rust workspace (198
   tests); R2 validation acceptance suite; redaction guarantees. Lean, C++ and
   the live Bitcoin monitor have **no** execution evidence in this session.
8. **What is required before production deployment?** CI actually running; an
   authenticated evidence sink; an email transport; a documented integration
   boundary; Taproot/Schnorr conformance tests.
9. **Which components should stay separate research programmes?** The ten
   `pqsb-*` crates and the Lean/PQSB formal work — they have no workspace
   dependents and should integrate through reviewed interfaces.
10. **Next engineering phase?** Unblock CI, finish R2, then build the C++ Bitcoin
    conformance tier — before any cross-language expansion.
