# Classification Withdrawal — Record

**Date:** 7 December 2026  
**Reference commit:** `753316c` "JE/DIV secret-dependency investigation"  
**Branch:** `feature/mainnet-monitoring-and-multichannel-alerts`

## The correction (canonical wording)

### Research Correction — 7 December 2026

Previous function-level classifications are withdrawn pending independent
symbolization verification.

The corresponding executable and PDB GUIDs match for all four binaries,
eliminating PDB/EXE GUID mismatch as the current explanation.

However, LLVM symbolization continues to produce disputed function attribution
that has not been reconciled with independently verified executable instruction
bytes.

The underlying cause remains UNKNOWN.

All affected classifications are therefore reverted to UNKNOWN.

No conclusions about function attribution, source mapping, secret dependency, or
timing sensitivity should be inferred from the previous classifications.

This correction references commit `753316c` and supersedes unsupported
function-level conclusions derived from its unverified address mappings.

## Files corrected

| File | What changed |
|---|---|
| `docs/research/JE_DIV_Instruction_Analysis.md` | §4 table 4× PUBLIC → UNKNOWN; evidence ladder; §9 historical record; O3-corroboration claim withdrawn |
| `docs/research/Constant_Time_Candidate_Findings.md` | header verdict; three-property table; rung ladder; status table; two "why not" sections marked withdrawn |
| `docs/research/JE_DIV_Source_Mapping.json` | `status: WITHDRAWN`; 4× `confidence: EXACT` → `UNKNOWN`; originals under `historical_mappings` |
| `docs/research/JE_DIV_Dataflow_Results.json` | `status: WITHDRAWN`; 4× `dependency: PUBLIC` → `UNKNOWN`; originals under `historical_results` |
| `crates/qshield-attack/src/dataflow.rs` | 4× `Dependency::Public` → `Dependency::Unknown`; module doc; test retargeted |

## The four affected records

| Address | Instruction (verified) | Previous | Current |
|---|---|---|---|
| `0x14000107F` | `je` | PUBLIC | **UNKNOWN** |
| `0x14000109A` | `je` | PUBLIC | **UNKNOWN** |
| `0x140014BA3` | `div rax,rbx` | PUBLIC | **UNKNOWN** |
| `0x140014BE2` | `div` (32-bit path) | PUBLIC | **UNKNOWN** |

## Historical evidence preserved

Nothing was deleted. Every withdrawn claim is retained inside the corrected
document, under an explicitly marked historical section, quoting the original
commit `753316c`. The two JSON records keep the original site objects verbatim
under `historical_mappings` / `historical_results`.

## Correction commit

See the commit subject `research: withdraw unverified symbol classifications` on
this branch. The commit that introduced this directory is the correction commit.