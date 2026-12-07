# R4 Phase 2 - Test evidence

HEAD 920f4f8 | branch maintenance/rust-format-cleanup | 2026-12-07

| Command | Exit | Result |
|---|---|---|
| cargo fmt -p qshield-bitcoin-monitor -- --check | 0 | clean |
| cargo clippy -p qshield-bitcoin-monitor --all-targets --locked -- -D warnings | 0 | 0 issues |
| cargo test -p qshield-bitcoin-monitor --locked | 0 | 21 passed, 0 failed |
| cargo test --workspace --locked | 0 | 214 passed, 0 failed |

Tests added in Phase 2: five Taproot edge cases and six F-2/F-3 fixtures.
None of the added tests modifies production behaviour; all document current
behaviour, including two expected-false-negative assertions.

All results are LOCAL. CI has never executed on this repository.