# R4 Phase 1 — Test evidence

Branch `maintenance/rust-format-cleanup` · HEAD `920f4f8` · 2026-12-07

## Commands and actual results
| Command | Exit | Result |
|---|---|---|
| `cargo test --workspace --locked` | 0 | 203 passed, 0 failed, 0 ignored |
| `cargo test -p qshield-bitcoin-monitor --locked` | 0 | 10 passed, 0 failed |
| `cargo fmt -p qshield-bitcoin-monitor -- --check` | 0 | clean |
| `cargo clippy -p qshield-bitcoin-monitor --all-targets --locked -- -D warnings` | 0 | 0 issues |

## Tests added this phase
- `invalid_x_only_key_is_provably_unspendable` — VERIFIED TESTED
- `nums_internal_key_output_remains_structurally_exposed` — VERIFIED TESTED
- `conservation_holds_and_nothing_is_dropped` — VERIFIED TESTED
- `unspendable_p2tr_still_counts_as_structurally_exposed` — VERIFIED TESTED
- `official_bip341_wallet_vector_matches` — VERIFIED TESTED

Workspace count rose 198 ? 203; no existing test was modified to accommodate new ones.

## Limitations
- All results are LOCAL. CI has never executed (billing lock).
- No fuzzing or differential harness has been run.