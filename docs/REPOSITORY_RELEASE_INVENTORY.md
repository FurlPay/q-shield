# Q-SHIELD repository release inventory

Status date: 2026-12-06. Prepared for the R2 release authorization gate.
No staging, commit, push or history rewrite was performed while producing this
document.

## 1. Git state at inventory time

| Item | Value |
|---|---|
| Local branch | `feat/phase-3-pqsb-research` (no upstream; local only) |
| Local HEAD | `322383e` — feat(phase-2.1): continuous verification, WAL OTS hardening… |
| `origin/main` | `43881ee` — feat(pqsb,formal): extend Lean ScriptStack/hash-chain proofs… |
| Remote | `https://github.com/FurlPay/q-shield.git` |
| Auth available | `gh` logged in as `Ashutosh0x` (`repo`, `workflow`) |
| Modified tracked files | 20 (+515 / −162 lines) |
| Untracked paths | 62 (110 files under `crates/`) |
| Workspace members declared | 33 |

`origin/main` contains only five entries under `crates/`: `Cargo.toml`,
`qshield-auth`, `qshield-bench`, `qshield-qa`, `qshield-zk`. Everything else in
`crates/` is local-only.

## 2. Path classification

| Path | Files | Size | Class | Commit in R2 release? |
|---|---|---|---|---|
| `crates/qsec-*` (14 crates) | — | — | source | **yes** — R2 closure |
| `crates/qshield-crypto` | — | — | source | **yes** — R2 closure |
| `crates/qshield-cli` | — | — | source | **yes** — R2 closure |
| `crates/qshield-alerts` | — | — | source | **yes** — R2 closure |
| `crates/qshield-bitcoin-monitor` | — | — | source | **yes** — R2 closure |
| `crates/pqsb-*` (10 crates) | — | — | source (separate programme) | **conditional** — only if the manifest keeps them |
| `crates/qshield-fuzz/src/lib.rs` | 1 | — | source, modified | **yes** (already tracked) |
| `fixtures/` | 13 | 11 KB | **fixtures** (intentional, synthetic) | **yes** |
| `schemas/` | 10 | 24 KB | schema | **yes** |
| `docs/` | 20 | 343 KB | documentation | **yes** |
| `policies/` | 4 | 3 KB | configuration | **yes** |
| `config/` | 2 | 3 KB | configuration | review before staging |
| `scripts/` | 2 | 26 KB | tooling | review before staging |
| `tests/` | 7 | 32 KB | test | review before staging |
| `qshield-data/` | 17 | 393 KB | **generated data** | **no** |
| `results/` | 14 | 227 KB | mixed: some tracked | see §5 |
| `python/`, `lean/`, `cpp/` | 107 | 4.1 MB | other programmes | **no** — out of R2 scope |
| `.github/workflows/` | 9 | 18 KB | CI | `rust-ci.yml` only |

## 3. Dependency graph (path dependencies only)

```
pqsb-core            -> (none)
pqsb-merkle          -> pqsb-core
pqsb-serialization   -> pqsb-core
pqsb-transaction     -> pqsb-core, pqsb-serialization
pqsb-bitcoin-script  -> pqsb-core, pqsb-serialization, pqsb-transaction
pqsb-signatures      -> pqsb-core, pqsb-merkle, pqsb-serialization, pqsb-transaction, pqsb-bitcoin-script
pqsb-verifier        -> pqsb-core, pqsb-serialization, pqsb-transaction, pqsb-bitcoin-script, pqsb-signatures
pqsb-benchmarks      -> all pqsb-*
pqsb-fuzz            -> all pqsb-*
pqsb-key-management  -> (none)

qsec-core            -> (none)
qsec-evidence        -> qsec-core
qsec-findings        -> qsec-core, qsec-evidence
qsec-risk            -> qsec-core
qsec-scope           -> qsec-core
qsec-audit           -> qsec-core
qsec-report          -> qsec-core, qsec-findings, qsec-evidence
qsec-policy          -> qsec-core, qsec-findings, qsec-evidence
qsec-storage         -> qsec-core, qsec-findings, qsec-evidence
qsec-products        -> qsec-core, qsec-scope
qsec-orchestrator    -> qsec-core, qsec-evidence, qsec-findings, qsec-risk, qsec-storage, qshield-crypto
qsec-alerts          -> qsec-core, qsec-findings, qsec-evidence, qshield-alerts
qsec-product-cli     -> qsec-audit, qsec-core, qsec-products, qsec-scope
qsec-validation      -> qsec-audit, qsec-core, qsec-evidence, qsec-findings,
                        qsec-orchestrator (dev), qshield-crypto
qshield-alerts       -> (none)
qshield-bitcoin-monitor -> qshield-alerts
qshield-crypto       -> qsec-core
qshield-cli          -> qsec-{audit,core,evidence,findings,orchestrator,policy,
                        report,scope,storage,validation}, qshield-crypto
```

### R2 dependency closure (must ship together)

`qsec-core`, `qsec-evidence`, `qsec-findings`, `qsec-risk`, `qsec-scope`,
`qsec-storage`, `qsec-report`, `qsec-policy`, `qsec-audit`, `qsec-products`,
`qsec-product-cli`, `qsec-orchestrator`, `qsec-alerts`, `qsec-validation`,
`qshield-crypto`, `qshield-cli`, `qshield-alerts`, `qshield-bitcoin-monitor`
— **18 crates**.

Outside the closure: the 10 `pqsb-*` crates and `qshield-auth`, `qshield-bench`,
`qshield-zk`, `qshield-qa`, `qshield-fuzz`.

## 4. The manifest problem

`crates/Cargo.toml` declares **33 members**. Cargo refuses to parse a workspace
whose member directories are absent. Therefore a branch that contains only the
18-crate closure **cannot build** unless the manifest is also changed.

Three options, all requiring approval:

| Option | Content | Consequence |
|---|---|---|
| **A** | Commit all 33 crates | Complete, buildable, but publishes the PQSB research crates in an R2 release commit |
| **B** | Commit the 18-crate closure **and** trim `crates/Cargo.toml` to those members | Smallest coherent release; edits the 28-line manifest diff from a prior session |
| **C** | Commit nothing yet; split PQSB into its own branch first | Cleanest history, most work |

Recommendation: **B**, with the trimmed manifest recorded as an explicit,
reviewed change — it keeps the R2 commit to the platform it describes.

## 5. Generated and sensitive artifacts

`qshield-data/` (17 files, 393 KB) contains generated scan output and audit
records and **must not be committed**:

- `demo/findings.jsonl` (146 KB) — scan findings
- `demo/audit.jsonl` — hash-chained audit log of demo operations
- `demo/scope-offensive.json` — local authorization scope with an absolute host path
- `demo-reports/`, `clean-reports/` — SARIF, CSV, JSON, Markdown reports

`.gitignore` did **not** exclude `qshield-data/`. This has been corrected.

`results/` is mixed: `results/benchmarks_summary.csv`,
`results/fuzzing/rust_fuzz_report.json` and `results/global_results.json` are
**tracked and modified**; `results/phase3/` is untracked. Tracked results stay
tracked; only generated additions are excluded.

## 6. Secret scan

A pattern scan of `crates/**/src`, `crates/**/tests`, `fixtures/**` and
`docs/*.md` for AWS key ids, GitHub tokens, PEM private-key headers and Stripe
live keys returned **19 hits, all synthetic**:

| Location | Nature |
|---|---|
| `qsec-core/src/redact.rs:327-351` | The redaction patterns themselves |
| `qshield-crypto/src/patterns.rs:142-145` | Detection needles |
| `qshield-cli/tests/validation_r2.rs:292` | Deliberate fake key in the leak-refusal test |
| `qshield-crypto/tests/pattern_coverage.rs:85-87` | Assertions that fake keys are redacted |
| `fixtures/vulnerable-patterns/secrets/config.ts:3,6,8,19` | Intentional test fixture |

No live credential was found. The fixture file is inert, documented as synthetic,
and its credentials are proven redacted in scan output by
`pattern_coverage::detected_secret_values_never_reach_the_report`.

## 7. Verification evidence already obtained

| Gate | Result |
|---|---|
| `cargo test --workspace` | 217 passed / 0 failed / 82 suites |
| QSEC slice (18 crates) | 179 passed / 0 failed |
| `cargo fmt --check` (4 touched crates) | clean |
| `cargo clippy -D warnings` (4 touched crates) | 0 errors |
| `cargo clippy --workspace` | 9 pre-existing lints (`qshield-zk` ×8, `qshield-qa` ×1) |

## 8. Release authorization gate

**Not approved for push.** Publication is blocked pending an explicit decision on
§4 (which option) and confirmation that publishing the `qsec-*` implementation —
currently unreviewed outside this session — is intended.

## 9. Known inconsistencies

- `README.md` and `IMPLEMENTATION_PLAN.md` are among the 20 modified tracked files
  and contain changes from prior sessions, not only the R2 documentation updates.
- `crates/qshield-fuzz/src/lib.rs` was modified before this session and was
  normalised by `cargo fmt`; its diff mixes prior work with formatting.
- The `-walletnotify`/rangeproof findings referenced in earlier research are not
  implemented as rules; `QS-VULN-045` remains the weaker lexical form.
- No email transport exists: `qshield-alerts` ships `MockEmailTransport` only, and
  its dependencies are `sha2`, `thiserror`, `zeroize` — no SMTP or HTTP client.
