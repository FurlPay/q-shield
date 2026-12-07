# Constant-Time Candidate Findings

Verdict for the four sampled sites: **no candidate found**, on the evidence
available. This is a finding of *absence of a demonstrated problem*, not a
proof of constant-time behaviour of the whole binary.

## The four-level ladder

Every claim below states which rung it reaches.

| Site | Present | Secret-dependent | Potential sensitivity | Demonstrated leakage |
|---|---|---|---|---|
| `0x14000107F` je | yes | no | no | no |
| `0x14000109A` je | yes | no | no | no |
| `0x140014BA3` div | yes | no | no | no |
| `0x140014BE2` div | yes | no | no | no |

The instructions exist. Their operands were traced to public allocation
metadata and to an NTT stage length. Neither is secret-derived, so the
ladder stops at the first rung in every case.

## Why the JE instructions are not secret-dependent

`test rdx,rdx` / `je` in `drop_glue<SecretKey<512>>` branch on `RawVec`
capacity and length. These are fixed by the Falcon parameter set (512), not by
key content. A timing signal here would reveal "a 512-bit Falcon secret key was
freed", which is already public from the algorithm choice.

## Why the DIV instructions are not a timing leak

Three independent reasons, each of which alone would be disqualifying:

1. **The operand is public.** The dividend `m` is the NTT stage size from
   `a.len()`; the divisor is the constant 2.
2. **The instruction is not where field multiplication happens.** Alpha
   `div` appears in the cyclotomic Fourier transform's index arithmetic.
   Falcon's actual constant-time concern is the `fp_field` modular multiply
   (the 0x80200 reduction constant), which uses no `div` at all.
3. **The primitive is not measurable here.** A single 64-bit DIV inside a loop
   body measured a 0 ns median against 1e9+7; operand-guided timing signal is
   below this host's timer resolution.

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
| Function resolution | MEASURED |
| Source mapping | MEASURED (EXACT, 4/4) |
| Backward data flow | MEASURED |
| Dependency classification | MEASURED (4 PUBLIC, 0 SECRET, 0 MIXED, 0 UNKNOWN) |
| Secret-dependent branches | NOT FOUND in 2 samples |
| Secret-dependent DIV operands | NOT FOUND in 2 samples |
| O0/O2/O3 comparison | MEASURED |
| Instructions analysed | 4 of 14702 branches + 135 DIV — **coverage 4 sites, exhaustive status: NO** |

## Scope limit, stated plainly

Four instructions were sampled. The binary contains 14,702 branch-valued
instructions and 135 `div` instructions. Finding nothing secret-dependent in
four of them does not clear the other 14,833; reaching a whole-binary statement
requires running the same symbolization-plus-data-flow pipeline over every
site, which this study did not do.