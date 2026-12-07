# R4 Phase 1 — Accounting evidence

Branch `maintenance/rust-format-cleanup` · HEAD `920f4f8` · 2026-12-07

## Implementation
`ExposureLedger` in `classifier.rs`: integer `u64` satoshis, saturating arithmetic, no floating point.

## Conservation invariants — VERIFIED TESTED
- `total_observed_sats == p2tr_structural_sats + non_p2tr_sats`
- `p2tr_structural_sats == p2tr_spendable_sats + p2tr_unspendable_sats`

`conservation_holds_and_nothing_is_dropped` records 0.5 BTC spendable P2TR, 12,345 sats unspendable P2TR, OP_RETURN and 0.07 BTC P2PKH; asserts total 57,012,345 sats with exact buckets.

`unspendable_p2tr_still_counts_as_structurally_exposed` proves an invalid-key output remains in `p2tr_structural_sats` and `p2tr_unspendable_sats` — no silent disappearance, no double counting.

## Core-vs-consensus distinction
Bitcoin Core `IsUnspendable()` (OP_RETURN, oversized scripts) is NOT the same as Q-SHIELD consensus-level unspendability via x-only lift. The two must not be conflated in any census.

## Limitation
The ledger is exercised by unit tests only; it has not been run against chain data.