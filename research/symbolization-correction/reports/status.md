# Status — what is done, what is blocked

**Last updated:** 7 December 2026

| Workstream | Item | Status |
|---|---|---|
| A | Revert four classifications to UNKNOWN | DONE |
| A | Correction block inserted in 3 documents | DONE |
| A | Both JSON records withdrawn, originals preserved | DONE |
| A | `dataflow.rs` classifications withdrawn | DONE |
| A | Fail-closed validator | DONE |
| A | Correction commit | DONE |
| B | Toolchain inventory | DONE (see baseline) |
| B | PDB/EXE GUID binding | DONE — mismatch eliminated |
| B | Instruction bytes at disputed address | DONE — independent disassembler |
| B | MAP generation / parse | **BLOCKED** — build equivalence unestablished |
| B | Independent MSF/PDB parse | **BLOCKED** — structure never validated |
| B | DIA third-tool cross-check | **BLOCKED** — `REGDB_E_CLASSNOTREG` |
| B | Root cause of disputed attribution | **UNKNOWN — not reproduced** |
| — | Whole-binary milestone | **BLOCKED** |

## Stop conditions hit

- *Build provenance cannot be established* — no recorded linker flags, no
  reproducible build inputs, no MAP file from the original link.
- *MSF directory structure cannot be validated* — three parser attempts failed;
  assumed offsets are not verified.

Both stop conditions were respected by **not** producing a proxy result.