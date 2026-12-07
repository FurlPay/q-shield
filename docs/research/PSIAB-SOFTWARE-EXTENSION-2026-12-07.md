# QShield PSIAB — Software Implementation Security Assessment

Baseline commit `cf3298d`; this extension is a separate commit. Nothing in the
baseline evidence was overwritten or reinterpreted.

Hardware: AMD Ryzen 5 4600H, Windows, Rust 1.100.0, MSVC 14.44.35207.
Power analysis: **NOT ASSESSED**. EM: **NOT ASSESSED**. Fault injection: **NOT ASSESSED**.

## 1. Tooling audit — what actually exists here

| Tool | Present | Consequence |
|---|---|---|
| valgrind | **no** | secret-taint analysis not possible |
| clang | **no** | no second compiler for differential testing |
| gcc | **no** | as above |
| dumpbin (MSVC) | yes | real disassembly inspection done |
| dudect | n/a | replaced by an in-repo Welch t-test with controls |

I did not integrate dudect or Valgrind, because neither is installed. Claiming
their output would be fabrication. `Toolchain_Inventory` is emitted by probing.

## 2. The timing harness was broken, and that is the main result

The baseline reported a 1.00x timing ratio and marked it INCONCLUSIVE.
Building a null test exposed why such numbers cannot be trusted:

| Measurement | Result |
|---|---|
| Null test, sequential batches, 300 samples | **t = -9.01** on identical code |
| Null test, isolated process | **t = 5.94** on identical code |
| 5 sequential medians | 1251100 / 1250200 / 1248900 / 1251700 / 1247500 ns (flat — no drift) |
| Null test, interleaved | **t = 0.93** — correct |

Diagnosis: at n=300 the sampling variance is so small that a **0.2% difference**
reaches |t|=2.3. Welch's t-test was flagging the *absence of noise* as an effect.
Reporting that as leakage would have been a fabricated finding.

Correction: a difference is now `materially_different` only when |t| > 1.96
**and** the relative effect exceeds 1%. Comparisons are interleaved so
time-varying noise affects both classes equally.

Corrected pipeline:

```
positive control  fast mean=36ns slow mean=91ns t=-17.04   DETECTED (pipeline works)
null test          median 1198900ns vs 1198800ns t=0.46    clean
falcon sign        median 1235100ns vs 1240800ns t=0.12    materially_different=false
```

The positive control runs FIRST. If the pipeline cannot separate a 40x
workload difference, every later result is worthless and the test fails.

## 3. Compiler differential — real disassembly

Same probe source, three optimization levels, machine code measured:

| opt-level | binary | asm lines | conditional jumps | divides |
|---|---|---|---|---|
| 0 | 1,286,144 B | 247,564 | 19,486 | 114 |
| 2 | 730,624 B | 160,799 | 15,732 | 136 |
| 3 | 726,528 B | 157,698 | 14,702 | 135 |

Finding: -O0 is **43% larger** and contains **33% more conditional jumps**
than -O1/-O2 builds. Any constant-time argument that has not been re-checked
at -O0 does not hold for a debug build. The divide count rises with
optimization (114 -> 136), so code shape is not stable across levels.

Caveat: this binary links falcon-rust's dev-dependencies (it is their
published crate), so absolute counts include test infrastructure. The
comparison between levels is still like-for-like.

## 4. Software-only attacks that executed

Unchanged from baseline and still passing: 96 signature mutants (95 parsed,
0 accepted), 665 truncations (0 parsed), corrupted public key rejected,
state rollback / replica reuse / exhaustion all detected.

New: 6 negative tests proving a missing device cannot produce OBSERVED, and
that a simulated trace is never physical.

## 5. Evidence classification (required distinction)

| Class | Result here |
|---|---|
| Source-level finding | none — no taint analysis available |
| Static-analysis finding | none — valgrind absent |
| Dynamic-analysis finding | signature/parser robustness, state integrity |
| Timing-leakage finding | **none** — harness corrected, targets inconclusive |
| Physical side-channel finding | **NOT_RUN** |
| Successful key recovery | **none**, and none claimed |
| Simulated result | none reported as evidence |
| Independently reproduced research | **none** |

## 6. Hardware readiness

| Item | Requirement | Status |
|---|---|---|
| ChipWhisperer-Lite (STM32F303 Cortex-M4) | power capture + glitch | not owned |
| ChipWhisperer-Nano | training only, insufficient for Cortex-M4 reproduction | not owned |
| EM probe | needed for ePrint 2026/3095 class | not owned |
| Cortex-M4 firmware build | arm-none-eabi toolchain | not installed |

`TraceMeta` and a `TraceSource::{Captured,Imported,Simulated}` seam are in
place so a future capture carries provenance. Nothing is captured today.

## 7. Definition of done — status

| Requirement | Status |
|---|---|
| Software-only evidence today | **done** (19 tests) |
| Physical tests correctly refused | **done**, enforced by negative tests |
| Timing rigor | **done, and it invalidated the earlier reading** |
| Compiler differential | **done with real disassembly** |
| Hardware abstraction seam | **done**, no adapter fabricated |
| Report deliverables 1-10 | **partial** — consolidated here |