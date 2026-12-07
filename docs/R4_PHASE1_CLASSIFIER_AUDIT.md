# R4 Phase 1 — Classifier audit

Branch `maintenance/rust-format-cleanup` · HEAD `920f4f8` · 2026-12-07

Read-only audit of `crates/qshield-bitcoin-monitor/src/classifier.rs` (all 363 original lines plus appended Phase 1 code).

## Findings
| ID | Finding | Severity | Status |
|---|---|---|---|
| F-1 | P2MS keys validated by encoding only (length/prefix), not curve membership — asymmetric with P2TR | Medium | OPEN, not fixed |
| F-2 | `scan_script_pushes_for_pubkeys` uses `slice.contains(&0xac)` byte scan; 0xac can appear as data | Low | OPEN |
| F-3 | `canonical_x_only_key` accepts any 32-byte value and falls back to SHA-256 of the input string | Low | OPEN |
| F-4 | No bypass path: `classify_p2tr_spendability` has exactly one consumer (the ledger) | Positive | Verified |

## Structural exposure vs spendability
`ScriptExposureType::P2tr` + `exposed_at_rest = true` are set from the script pattern alone and are never downgraded by curve validity. Curve status is a separate accounting axis (`P2trSpendability`), consumed only by `ExposureLedger`.

## Not changed
No classifier logic was modified in this evidence phase.