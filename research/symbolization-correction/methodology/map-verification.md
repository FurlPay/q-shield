# MAP Verification — Approach and Status

**Status: NOT PERFORMED.** No MAP file has been generated, parsed or compared.

## Why this route was chosen as primary

A linker-generated MAP file is an artefact of the link itself. It states symbol
addresses without going through CodeView at all, so it shares no failure mode
with `llvm-symbolizer`. That makes it the strongest available independent check
on an address-to-function claim.

## Prerequisite: is a MAP file equivalent to the artefact under dispute?

This is the step that decides whether the route is admissible at all, and it has
not been completed.

| Question | Status |
|---|---|
| Does the installed `link.exe` support `/MAP`? | UNKNOWN |
| Can the original build be reproduced bit-for-bit with the same source | UNKNOWN |
| revision, flags and toolchain version? |  |
| Does the original link use `/INCREMENTAL` or LTCG/COMDAT folding? | UNKNOWN |

If the original build cannot be reproduced exactly, any MAP file describes a
**new** binary. It must then be labelled a comparative reproduction and must not
be presented as ground truth for `target/release/qshield-ctprobe.exe`.

## Address normalization — how it must be done when performed

```
RVA = VA - PE ImageBase        // ImageBase parsed from the optional header
```

The PE image base is read from the optional header for each binary, not assumed
to be `0x140000000`. There is already evidence that assuming it is unsafe: the
`target-o0` binary has a different preferred base layout. Every conversion must
be validated against the section table before any symbol comparison is made.

## Known limitation, stated before work begins

A MAP public-symbol list does not necessarily contain every function, and it does
not give exact function end addresses. When an address cannot be bounded by two
independently-established symbol boundaries, the outcome must be recorded as:

```
PUBLIC SYMBOL RANGE — INSUFFICIENT TO PROVE FUNCTION OWNERSHIP
```

Nearest-symbol matching alone is not proof of ownership and will not be used as
if it were.