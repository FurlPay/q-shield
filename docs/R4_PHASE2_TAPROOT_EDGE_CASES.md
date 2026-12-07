# R4 Phase 2 - Taproot edge cases

HEAD 920f4f8 | branch maintenance/rust-format-cleanup | 2026-12-07

Package command: cargo test -p qshield-bitcoin-monitor --locked
Actual result: 21 passed, 0 failed.

| Test | Expected | Actual |
|---|---|---|
| tweak_scalar_out_of_range_is_rejected | t = n and t > n rejected | rejected, no silent reduction |
| zero_tweak_preserves_x_only_key | x unchanged, even parity | unchanged |
| infinity_from_inverse_points_is_an_error | explicit error | combine returns Err |
| malformed_p2tr_scripts_are_not_p2tr | not P2TR | not P2TR; non-lifting key stays P2TR + ProvablyUnspendable |
| witness_v2_is_not_p2tr | P2MR, not P2TR | P2mrResearch |

No production change was required by any of these five cases.