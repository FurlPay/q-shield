# Symbolization Correction — Evidence Directory

**Status: OPEN / UNRESOLVED**  
**Reference commit:** `753316c`  
**Correction commit:** recorded in `correction.md`  
**Date opened:** 7 December 2026

This directory records the withdrawal of four function-level classifications and
the evidence that forced it. It exists so that a reader can distinguish, at a
glance, what was **verified** from what was **asserted and then withdrawn**.

## The one-paragraph version

Commit `753316c` classified four instructions (`0x14000107F`, `0x14000109A`,
`0x140014BA3`, `0x140014BE2`) as **PUBLIC** dependencies, on the strength of
`llvm-symbolizer --obj` output. That symbolization could not be reproduced
against independently verified instruction bytes. All four classifications are
now **UNKNOWN**. The cause of the discrepancy remains UNKNOWN.

## What is and is not established

| Property | Status |
|---|---|
| Instruction bytes present at each address | VERIFIED (independent disassembler) |
| Executable ↔ PDB GUID match | VERIFIED (all four binaries) |
| Function attribution | **UNKNOWN** |
| Source mapping | **UNKNOWN** |
| Secret dependency | **UNKNOWN** |
| Timing sensitivity | **UNKNOWN** |
| Demonstrated leakage | NOT DEMONSTRATED |
| MAP-file verification | NOT PERFORMED — see `methodology/map-verification.md` |
| Independent PDB parse | NOT PERFORMED — see `methodology/pdb-verification.md` |
| Whole-binary milestone | **BLOCKED** |

## Contents

| File | Contents |
|---|---|
| [`correction.md`](./correction.md) | The withdrawal, files changed, commit hashes |
| [`baseline/verified-observations.md`](./baseline/verified-observations.md) | What was independently reproduced |
| [`methodology/map-verification.md`](./methodology/map-verification.md) | MAP route: approach and status |
| [`methodology/pdb-verification.md`](./methodology/pdb-verification.md) | PDB route: approach and status |
| [`evidence/evidence-index.md`](./evidence/evidence-index.md) | Artefact hashes and provenance |
| [`validation/classification-validation.md`](./validation/classification-validation.md) | Fail-closed validator and results |

## Research integrity rule applied here

An unresolved address-to-source mapping is **UNKNOWN**, never PUBLIC, PRIVATE or
safe. UNKNOWN means the available evidence cannot establish the conclusion;
NOT_ASSESSED means the assessment was never performed. This directory uses both
terms deliberately.