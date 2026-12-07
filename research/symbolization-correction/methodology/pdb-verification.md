# Independent PDB / MSF Verification — Approach and Status

**Status: NOT PERFORMED.** No MSF header field, directory entry or symbol
record has been successfully read on this host.

## What is independent about this route

Reading the PDB directly shares no code path with the MAP parser and only the
CodeView format with `llvm-symbolizer`. That makes it an independent second
check — and it must be validated structurally rather than by trying offsets
until plausible values appear.

## Structural prerequisites, in order

1. Verify the `Microsoft C/C++ MSF 7.00` magic and read the superblock.
2. Read block size, free-block-map address, block count, directory size and
   directory block map from the superblock — **from the superblock**, not from a
   guessed constant offset.
3. Assemble the stream directory from its block map.
4. Validate the stream count and every stream size against the file length.
5. Identify streams by inspecting their contents (PDB info, TPI, DBI, public
   symbols), never by hardcoded index.

## Previous attempts — why they are not evidence

Three Node.js scripts were attempted (`targets/pdbprobe/*.js`). All three failed.
One of them assumed the stream directory lived at a fixed offset (39720) on the
basis of a brute-force search that found plausible-looking integers.

That is exactly the anti-pattern this document forbids: a plausible number is
not a validated structure. Those scripts are retained as negative evidence and
their offset must not be trusted.

## Unresolved hypothesis regarding the disputed attribution

One hypothesis is that `llvm-symbolizer` was resolving addresses against symbol
records whose module or section-relative base was computed differently from the
address supplied. If true, the same discrepancy would appear for any
independent reader that replicates the same arithmetic — so agreement between
two readers would not by itself prove correctness.

This remains a **hypothesis**. It has not been reproduced and is not a
conclusion.