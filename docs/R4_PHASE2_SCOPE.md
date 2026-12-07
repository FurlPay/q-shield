# R4 Phase 2 - Scope and baseline

HEAD 920f4f8 | branch maintenance/rust-format-cleanup | 2026-12-07

## Scope
Adversarial validation and classifier hardening for the Bitcoin quantum-exposure layer.
No production classification logic is changed in this phase.

## Initial Git state
HEAD 920f4f8, staged 1 (crates/Cargo.lock), modified 21, untracked 46.

## Approved decisions
- F-1 Option 1: structural exposure and spendability are separate axes.
- Phase 1 reports are immutable historical evidence.
- Phase 2 evidence uses the R4_PHASE2_ prefix.

## Boundaries
- No Q-ATTACK, no SMTP, no production TapTweak, no parser rewrite yet.
- CI remains BLOCKED (account billing lock).

## Tooling incident
An em dash written by PowerShell Add-Content became Windows-1252 byte 0x97,
making classifier.rs invalid UTF-8. Repaired: one character replaced with a
hyphen, file rewritten as UTF-8 without BOM, crate rebuilt, tests passed.
Classification: repaired tooling incident, not a cryptographic defect.