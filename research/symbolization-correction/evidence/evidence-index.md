# Evidence Index

Artifacts referenced by this correction, with provenance. Hashes are SHA-256
prefixes; full values are in `baseline/verified-observations.md`.

| Artifact | Source | Tool | Reproducibility |
|---|---|---|---|
| `target/release/qshield-ctprobe.exe` | built from this repo | `cargo` + MSVC 14.44.35207 | PRESERVED, hash recorded |
| `target-o3/release/qshield-ctprobe.exe` | second O3 tree | same | PRESERVED, hash recorded |
| `target-o2/release/qshield-ctprobe.exe` | O2 tree | same | PRESERVED, hash recorded |
| `target-o0/release/qshield-ctprobe.exe` | O0 tree | same | PRESERVED, hash recorded |
| PDBs (4) | produced with each build | MSVC linker | PRESERVED, hash recorded |
| `dumpbin /disasm` output | derived | `dumpbin 14.44.35222.0` | REPRODUCIBLE from preserved EXEs |
| RSDS GUID extraction | derived | inline reader over PE bytes | REPRODUCIBLE |
| `llvm-symbolizer` output | derived | `llvm-symbolizer` from MSVC 14.44 | **DISPUTED** — not evidence |

## Artifacts deliberately NOT produced

| Artifact | Why not |
|---|---|
| MAP file | Route not performed; see `methodology/map-verification.md` |
| Parsed PDB symbol list | Route not performed; see `methodology/pdb-verification.md` |
| New symbolization from a third tool | DIA blocked (`REGDB_E_CLASSNOTREG`) |

No original executable or PDB was modified during this investigation.