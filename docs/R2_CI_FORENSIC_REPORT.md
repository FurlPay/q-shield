# R2 CI forensic report

Assessment date: 2026-12-06. Forensic phase only: no file in the release was
modified, nothing was staged, committed, pushed, reverted or disabled, and PR #1
was not merged.

## 1. Verified repository state — VERIFIED

| Item | Value |
|---|---|
| Branch | `release/r2-evidence-validation` |
| Local HEAD | `ec569b8e326539aa9e3e49b71470ae1838cab0e5` |
| Remote branch SHA | `ec569b8e326539aa9e3e49b71470ae1838cab0e5` (identical) |
| PR head SHA | `ec569b8e326539aa9e3e49b71470ae1838cab0e5` (identical) |
| PR mergeable | `MERGEABLE` |
| PR merge state | `UNSTABLE` |
| Index | clean (0 staged) |
| Working tree | 18 modified, 38 untracked — all pre-existing, none from this phase |

## 2. Failing runs and jobs — VERIFIED

All seven workflows failed. Every job recorded `steps: 0` and completed in 1–2 s.

| Workflow | Run ID | Job ID |
|---|---|---|
| Rust CI (Tests, Forbid-Unsafe & Offline Fuzzer) | 47685440595 | 146195788720 |
| C++20 CI (OpenSSL PQC & ASan/UBSan) | 47685440687 | 146195788855 |
| Benchmark & Statistical Regression Gate | 47685440667 | 146195788796 |
| Security Audit & Cross-Language Differential | 47685440589 | 146195788797 |
| Python CI | 47685440586 | 146195788731 |
| Lean 4 Formal Verification CI | 47685440665 | 146195788905 |
| Continuous Fuzzing Harness | 47685440604 | 146195788899 |
| GitGuardian Security Checks | — (app check) | 146195785384 |

## 3. Exact failure message — VERIFIED

From the check-run annotation on `rust-test-and-fuzz` (job 146195788720), and
independently on `benchmark-regression` (job 146195788796):

> **"The job was not started because your account is locked due to a billing
> issue."**

Corroborating evidence:

- `gh run view 47685440595 --log-failed` → `log not found` — no step logs exist.
- Job record: `"steps": 0`, `started_at` 18:28:03Z, `completed_at` 18:28:05Z.
- `repos/FurlPay/q-shield/actions/permissions` → `{"enabled":true,"allowed_actions":"all","sha_pinning_required":false}`.

## 4. Root cause — VERIFIED

The job scheduler refuses to assign a runner because the **account is locked for
billing**. No workflow file is ever parsed and no step executes.

This is an **account/owner action**, not a repository defect. No change to
`crates/Cargo.toml`, the workflows, or any source file can affect it.

**Refuted hypothesis (NOT REPRODUCED):** the earlier suspicion that the three
two-second failures were caused by removing the ten `pqsb-*` crates from the
workspace manifest. Evidence against it:

- All seven workflows failed identically, including Python, Lean and C++, which
  do not consume the Cargo workspace at all.
- Every job failed with `steps: 0`, i.e. before checkout.
- The scheduler-level billing annotation explains the uniform 1–2 s timing
  without needing any per-workflow cause.

## 5. GitGuardian — UNRESOLVED (class D)

| Property | Value |
|---|---|
| Check-run ID | 146195785384 |
| Conclusion | `failure` |
| Annotations on GitHub | **0** |
| Duration | 1 s |
| Detail location | `dashboard.gitguardian.com` (requires GitGuardian credentials) |

Because the check publishes no finding to GitHub, the earlier hypothesis that it
flags `fixtures/vulnerable-patterns/secrets/config.ts` remains **UNVERIFIED**.
A one-second failure with zero annotations is equally consistent with the scan
not running at all as with a detection.

**Classification of the known fixture: B — synthetic test credential** (by
inspection: fake AWS/GitHub/Slack/Stripe tokens, documented synthetic, and
proven redacted by `pattern_coverage::detected_secret_values_never_reach_the_report`).
**Classification of the GitGuardian failure itself: D — unresolved.** It must not
be allowlisted, excluded or disabled until the GitGuardian incident record is read.

## 6. Workflow / component dependency matrix — VERIFIED (static inspection)

| Workflow | Referenced component | Present in PR? | Verdict |
|---|---|---|---|
| rust-ci | `crates/` workspace (23 members) | yes | would run; blocked by billing |
| rust-ci | `crates/qshield-fuzz` release run | yes (tracked) | would run; blocked by billing |
| cpp-ci | `cpp/`, `native-bench/` | yes (tracked) | would run; blocked by billing |
| python CI | `python/`, `pyproject.toml` | yes (tracked) | would run; blocked by billing |
| lean CI | `lean/`, `lakefile` | yes (tracked) | would run; blocked by billing |
| benchmark gate | `crates/qshield-bench` | yes (member retained) | would run; blocked by billing |
| security-audit | differential tests, `tests/` | yes (tracked) | would run; blocked by billing |
| gitguardian | whole PR diff | yes | failed; cause unresolved |

No workflow was observed to fail because of a missing `pqsb-*` crate. Several
workflows do reference `pqsb-*` scripts; those references would matter only once
runners start, and must be re-checked then — **UNVERIFIED** at this time.

## 7. Formatting and Clippy baseline — VERIFIED (local)

| Gate | Result |
|---|---|
| `cargo test --workspace` (23 members) | 198 passed / 0 failed / 59 suites |
| `cargo fmt --all --check` | **54 diffs** — pre-existing drift in `qshield-auth`, `qshield-bench`, `qshield-qa`, `qshield-zk` |
| `cargo clippy -p qshield-cli -p qsec-validation -p qshield-crypto -p qsec-core -D warnings` | 0 errors |
| `cargo clippy --workspace -D warnings` | 9 pre-existing lints (`qshield-zk` ×8, `qshield-qa` ×1) |

The R2 slice is fmt- and clippy-clean. The 54 formatting diffs and 9 Clippy lints
predate R2 and were deliberately not reformatted. Local success is **not**
evidence of remote CI success; no remote step ran.

## 8. Security findings

- **No live credential found.** Pattern scan of staged sources returned 19 hits,
  all synthetic: redaction patterns, detection needles, one deliberate fake key in
  a leak-refusal test, fixture assertions, and the documented fixture file.
- **Evidence validation is intact**: 17 rules, HOLD/REJECT separation,
  claim-bound enforcement, fail-closed unknown rules, secret-leak refusal before
  artifact writes.
- **`qshield-alerts` has no transport.** `MockEmailTransport` is the only
  `EmailTransport` implementation; dependencies are `sha2`, `thiserror`,
  `zeroize`. Email alerting must not be described as operational.
- **Tamper-evidence, not authenticity.** The hash chain cannot resist a writer who
  can recompute it; a signed or externally anchored sink is still required.

## 9. Minimal remediation, in dependency order

| # | Blocker | Action | Owner |
|---|---|---|---|
| 1 | Account billing lock | Resolve the billing issue on the `FurlPay` account, then re-run all seven workflows | **Account owner (human) — required before any CI evidence can exist** |
| 2 | GitGuardian failure | Read the GitGuardian incident record; classify the finding; only then decide on a narrow, documented exclusion | Human with GitGuardian access |
| 3 | Unknown pqsb workflow references | Once runners execute, confirm whether any workflow invokes `pqsb-*`; if so, restore those members or update the workflow deliberately | Engineering, after #1 |
| 4 | Formatting drift (54 diffs) | Decide whether to reformat the four crates in a separate, reviewed commit — do not bundle into R2 | Engineering |
| 5 | Clippy (9 lints) | Same: separate commit, requires renaming public methods in `qshield-zk` | Engineering |

No remediation was implemented.

## 10. Risk and impact

- **Merging now** would land a 97-file, +20 048-line change with **zero CI evidence**.
  The local suite passes, but local ≠ remote, and the repository's own gates have
  never executed on this commit. Risk: **high**.
- The billing lock also means the project currently has **no CI coverage at all** on
  any branch — not only R2. That is the material finding of this phase.
- Nothing in the R2 change set is implicated in any failure.

## 11. Remaining unknowns — UNVERIFIED

1. Whether GitGuardian detected anything, and what.
2. Whether any workflow script references `pqsb-*` in a way that would fail once
   runners start.
3. Whether the account lock is account-wide or repository-specific.
4. Whether branch protection would block merge even with green checks.

## 12. Merge recommendation

**DO NOT MERGE PR #1.**

Not because the R2 code is suspect — the local evidence is favourable — but
because no remote gate has executed. The blocker is an account billing lock, which
is outside the repository and outside this agent's authority.

Re-evaluate after: (1) billing resolved, (2) all seven workflows actually run,
(3) GitGuardian classified.

## 13. Evidence classification summary

| Claim | Class |
|---|---|
| Branch/remote/PR SHAs all equal `ec569b8e…` | VERIFIED |
| All seven workflows failed with `steps: 0` in 1–2 s | VERIFIED |
| Failure message is the account billing lock | VERIFIED |
| pqsb removal caused the failures | NOT REPRODUCED (refuted) |
| GitGuardian flagged the synthetic fixture | UNVERIFIED |
| GitGuardian failure cause | UNRESOLVED |
| R2 local suite passes (198/0/59) | VERIFIED (local only) |
| fmt/clippy baselines as stated | VERIFIED |
| No live credential in the staged change set | VERIFIED by pattern scan; UNVERIFIED by GitGuardian |
