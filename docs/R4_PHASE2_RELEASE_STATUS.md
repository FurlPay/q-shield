# R4 Phase 2 - Release status

HEAD 920f4f8 | branch maintenance/rust-format-cleanup | 2026-12-07

| Requirement | Classification |
|---|---|
| Taproot edge cases (5) | VERIFIED TESTED |
| F-2 P2PK positive control | VERIFIED TESTED |
| F-2 multisig missed | CONFIRMED FINDING |
| F-2 PUSHDATA skipped | CONFIRMED FINDING |
| F-3 non-lifting accepted | CONFIRMED FINDING |
| F-3 fabricated SHA-256 identity | CONFIRMED FINDING |
| F-1 spendability design | VERIFIED IMPLEMENTED (design only) |
| Phase 2 reports (5) | VERIFIED IMPLEMENTED |
| Quality gates | fmt 0 / clippy 0 / crate 21 / workspace 214 |
| CI | BLOCKED (billing lock, zero executions) |

## Status
R4_PHASE2_FINDINGS_REQUIRE_REMEDIATION

## Outstanding
1. F-2 opcode-aware parser with a before/after fixture matrix (not implemented).
2. F-3 invalid-input semantics (not implemented).
3. F-1 P2msSpendability type (design only).
4. CI blocked on account billing; no external verification exists.

## Claim boundary
Structural exposure is not spendability. Curve validity is not spendability.
No recall percentage is claimed from a synthetic fixture set.