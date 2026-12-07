# Verified Observations (baseline)

Every entry below was reproduced on this host on 7 December 2026 from the
artefacts in `crates/qshield-attack/targets/ctprobe/`. Nothing here is an
inference.

## 1. Artefact hashes

| Artefact | SHA-256 | Bytes |
|---|---|---|
| `target/release/qshield-ctprobe.exe` | `2717270D859AD39EA3E85E29A4192338E3F4B9DEEA39758BFAF82700791269D5` | 726,528 |
| `target/release/qshield_ctprobe.pdb` | `69B795AC6261F01B7AEB8F5996354B87…` | 1,536,000 |
| `target-o3/release/qshield-ctprobe.exe` | `F2447CC40474DB31D14D46730F440E1FE63388BB4E45792ED08C50B882815CA4` | 726,528 |
| `target-o3/release/qshield_ctprobe.pdb` | `9E3ADEE8BBAF70341D6CB83F75D362F5…` | 7,630,848 |
| `target-o2/release/qshield-ctprobe.exe` | `822CF2C76E63BD2CF09912052B3CF377…` | 730,624 |
| `target-o0/release/qshield-ctprobe.exe` | `DF182BD19626E4D38A71FA601ABF75B5…` | 1,450,496 |

## 2. CodeView RSDS GUIDs (read from the PE debug directory)

| Binary | RSDS GUID | Age |
|---|---|---|
| `target` | `BF5126B8-4B4A-44A8-AA3E-40CA97658A78` | 1 |
| `target-o3` | `83E39CCF-19DF-43F6-8397-8E57FF50B88F` | 1 |
| `target-o2` | `93A868C8-E170-40AB-BEA1-70F005680890` | 1 |
| `target-o0` | `498C9EA7-EF89-45AD-9C6F-5B416EEF3959` | 1 |

Each binary's GUID was then located **inside its own PDB** (primary hit at file
offset 20492, plus additional copies for O3/O2/O0).

**What this eliminates:** PDB/EXE mismatch.  
**What this does NOT establish:** that symbol records inside the PDB map to the
correct addresses. A matching GUID proves the PDB belongs to the image; it says
nothing about symbolization correctness.

## 3. Instruction bytes at the disputed address (independent disassembler)

`dumpbin /disasm:nobytes /range:0x140014BA3,0x140014BA8` — output verbatim:

```
target    0000000140014BA3: div         rax,rbx
target-o3 0000000140014BA3: neg         rax
target-o2 0000000140014BA3: add         byte ptr [rax],al
target-o0 0000000140014BA3: and         al,90h
```

Only `target/release` reproduces the bytes from the original sample
(`48 F7 F3` → `div rax,rbx`). The other three build trees hold different bytes at
that preferred VA, so **they are not interchangeable with `target`** and cannot
corroborate any mapping for it.

This is an instruction-level observation ONLY. It does not establish function
ownership, source attribution, secret dependency, or timing sensitivity.

## 4. Symbolizer behaviour

| Experiment | Result |
|---|---|
| `llvm-symbolizer --obj <relative path>` | attribution A |
| `llvm-symbolizer --obj <absolute path>` | attribution A (identical) |
| Positive control: entry point `0x140082340` | resolves to `mainCRTStartup` — tool is functional |

Identical output for relative and absolute paths eliminates path resolution as
the explanation for the disputed attribution. The passing positive control
means the tool works; it does **not** mean its attribution at the disputed
addresses is correct.

## 5. DIA SDK

| Step | Result |
|---|---|
| `regsvr32 /s msdia140.dll` | no usable registration |
| `Activator::CreateInstance(CLSID_DiaSource)` | `0x80040154 REGDB_E_CLASSNOTREG` |

Status: **BLOCKED**. DIA is not operational on this host and must not be assumed
available.

## 6. Node.js MSF/PDB parser attempts

Three attempts failed. The MSF stream-directory location was never independently
established. The assumed offset `39720` used in those scripts is **not a
verified fact** and must not be reused without structural validation.