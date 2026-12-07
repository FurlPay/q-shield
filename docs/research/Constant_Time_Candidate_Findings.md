# Constant-Time Candidate Findings

Verdict for the four sampled sites:

> Function attribution, source mapping, secret dependency and timing
> sensitivity are **UNKNOWN** for all four sites. The instruction bytes are
> confirmed present; no further property can be asserted. No secret-dependent
> leakage was demonstrated, and none is ruled out.

---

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

See [`research/symbolization-correction/`](../../research/symbolization-correction/README.md).

These are three separate properties, and collapsing them would overstate what
was shown:

| Property | Result on these four sites |
|---|---|
| Function attribution | **UNKNOWN** (withdrawn) |
| Secret dependency | **UNKNOWN** (withdrawn) |
| Operand-dependent timing sensitivity | **UNKNOWN** |
| Secret-dependent leakage | **NOT DEMONSTRATED** |

A public-dependent division may well be variable-time. That would not make it a
secret-dependent timing leak, and a 0 ns median does not establish
constant-time execution: it establishes that this harness cannot resolve the
individual operation.

## The four-level ladder

Every claim below states which rung it reaches.

| Site | Present | Secret-dependent | Potential sensitivity | Demonstrated leakage |
|---|---|---|---|---|
| `0x14000107F` je | yes | UNKNOWN | UNKNOWN | NOT DEMONSTRATED |
| `0x14000109A` je | yes | UNKNOWN | UNKNOWN | NOT DEMONSTRATED |
| `0x140014BA3` div | yes | UNKNOWN | UNKNOWN | NOT DEMONSTRATED |
| `0x140014BE2` div | yes | UNKNOWN | UNKNOWN | NOT DEMONSTRATED |

The instructions exist. Nothing else about them is established, because the
operand provenance that would support those columns came from the withdrawn
function attribution.

## Why the JE instructions were argued to be non-secret (WITHDRAWN)

> The following reasoning is retained for audit only. Its premise — that these
> branches sit in `drop_glue<SecretKey<512>>` — is unverified. It must not be
> cited as evidence.

`test rdx,rdx` / `je` in `drop_glue<SecretKey<512>>` branch on `RawVec`
capacity and length. These are fixed by the Falcon parameter set (512), not by
key content. A timing signal here would reveal "a 512-bit Falcon secret key was
freed", which is already public from the algorithm choice.

## Why the DIV instructions were argued not to leak (WITHDRAWN)

> Retained for audit only. The premise that these divisions sit in the Falcon
> cyclotomic Fourier transform is unverified, so none of the three reasons below
> can currently be relied upon.

Three independent reasons, each of which alone would be disqualifying:

1. **The operand is public.** The dividend `m` is the NTT stage size from
   `a.len()`; the divisor is the constant 2.
2. **The instruction is not where field multiplication happens.** Alpha
   `div` appears in the cyclotomic Fourier transform's index arithmetic.
   Falcon's actual constant-time concern is the `fp_field` modular multiply
   (the 0x80200 reduction constant), which uses no `div` at all.
3. **The primitive is not measurable here.** A single 64-bit DIV inside a loop
   body measured a 0 ns median against 1e9+7. That is an instrument limit, not
   evidence of constant latency, so the operand-dependent latency of these DIV
   instructions is recorded as **uncharacterized**.

A divisor of 2 is also the best case for Intel division; but no claim of
"equal latency" is made — the claim is only that nothing secret reaches it.

## Measurement methodology, validated

Before drawing conclusions the pipeline was checked in both directions:

| Control | Result | Interpretation |
|---|---|---|
| Positive: 1,000 vs 256,000 iterations | 200 ns vs 48,100 ns, **+23950%** | the harness does detect real workload differences |
| Negative: same workload, randomized interleaved | **-0.03%** | the harness does not invent differences |

Both controls pass. Without them the negative results above would be
worthless.

## A defect found in our own measurement policy during this study

The first negative-control attempt, measuring two contiguous blocks, reported
a **1.78% difference on identical work**. Interleaving alone was not enough
(2.22%). Randomizing the class assignment across interleaved samples removed
it (-0.03%). Separately, the noise band in `Policy::assess` was floored at one
timer tick after it initially reported an 800% loop-count difference as
`material=false` — a false negative caused by zero MAD on sub-tick samples.
Both defects are fixed and covered by tests.

## Status

| Deliverable | Status |
|---|---|
| Binary identity + hash | MEASURED |
| Function resolution | **UNKNOWN** (withdrawn) |
| Source mapping | **UNKNOWN** (withdrawn) |
| Backward data flow | MEASURED but premised on withdrawn attribution |
| Dependency classification | **UNKNOWN** (4/4 withdrawn) |
| Secret-dependent branches | **UNKNOWN** |
| Secret-dependent DIV operands | **UNKNOWN** |
| O0/O2/O3 instruction/DIV counts | MEASURED (counts are byte-level, unaffected) |
| Instructions analysed | 4 of 14702 branches + 135 DIV — **coverage 4 sites, exhaustive status: NO** |
| Whole-binary milestone | **BLOCKED** |

## Historical record (superseded — retained for audit)

The following is the claim published in commit `753316c`, preserved verbatim and
**no longer supported**:

```
Secret dependency:  PUBLIC for all four sites
Evidence basis:     llvm-symbolizer --obj --no-inlines (UNVERIFIED)
```

## Scope limit, stated plainly

Four instructions were sampled. The binary contains 14,702 branch-valued
instructions and 135 `div` instructions. Finding nothing secret-dependent in
four of them does not clear the other 14,833; reaching a whole-binary statement
requires running the same symbolization-plus-data-flow pipeline over every
site, which this study did not do.