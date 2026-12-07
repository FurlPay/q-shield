# R4 Phase 1 — Release status

Branch `maintenance/rust-format-cleanup` · HEAD `920f4f8` · 2026-12-07

## Acceptance matrix
| Requirement | Classification |
|---|---|
| Official BIP-341 vector | VERIFIED TESTED |
| Independent NUMS derivation | INDEPENDENTLY REPRODUCED |
| Curve validation | VERIFIED TESTED |
| Accounting and conservation | VERIFIED TESTED |
| Lockfile reproducibility (`--locked` green) | VERIFIED TESTED |
| Package tests | VERIFIED TESTED — 10 passed |
| Workspace tests | VERIFIED TESTED — 203 passed, 0 failed |
| Formatting | VERIFIED TESTED — exit 0 |
| Clippy `-D warnings` | VERIFIED TESTED — 0 issues |
| Five evidence reports | VERIFIED IMPLEMENTED |
| CI | **BLOCKED** — account billing lock, zero workflow executions |

## Decision
**R4_PHASE1_LOCAL_COMPLETE_CI_BLOCKED**

## Outstanding blockers
1. CI cannot run — GitHub Actions jobs fail at `steps: 0` with an account billing lock. Requires the account owner.
2. F-1, F-2, F-3 above remain open by design in this evidence phase.

## Future hardening (not tested)
Invalid x-only points beyond one case; invalid tweak scalars and overflow; point-at-infinity; malformed script pushes; P2MS curve-membership validation; differential testing and fuzzing.

## Git state at closure
HEAD `920f4f8` unchanged. Staged 1 (`crates/Cargo.lock`), modified 21, untracked 41. No commit, no push, PR #1 untouched.

## Claim boundary
This establishes correctness against one published standard case and internal consistency of the accounting. It does **not** establish comprehensive vulnerability resistance, and no CI verification has occurred.