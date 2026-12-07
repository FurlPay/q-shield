# QShield — Evidence-Based Rating Engine Correction

Date: 2026-12-07. Branch `feature/mainnet-monitoring-and-multichannel-alerts`.

## 1. How `measured=N/12` was calculated (audit result)

`Scorecard::measured_count()` in `crates/qshield-chain/src/scorecard.rs` counted
`findings` whose `status == Status::Measured`. One finding = one `Dimension`.
Its ONLY consumers were two print statements in `src/bin/scorecard_run.rs` and
the JSON dump. **No code ever derived a security verdict from it.** The number
was evidence coverage; the risk was that the label `measured=6/12` invited the
reading "6/12 secure".

## 2. Corrections applied

1. `measured_count()` deprecated; replaced by `evidence_coverage() -> Coverage`,
   whose doc comment states it is not a security score, and which exposes
   `is_security_score() -> false` so the intent is executable, not just prose.
2. New `Ratings` struct with six INDEPENDENT axes, none derived from coverage:
   `implementation`, `assessment_completeness`, `cryptographic_security`,
   `implementation_security`, `blockchain_integration`, `quantum_readiness`.
3. `SecurityVerdict` = VULNERABLE / AT_RISK / NO_KNOWN_ISSUE / NOT_ASSESSED /
   INCONCLUSIVE. `Readiness` = READY / PARTIALLY_READY / NOT_READY / NOT_ASSESSED.
4. `SecurityFinding` requires evidence, and refuses `Vulnerable` unless
   `Confidence::Confirmed` and a reproduction command are present.
5. Severity and confidence are separate types; neither implies the other.

## 3. What the corrected output says

```
ML-DSA-44                  impl=Implemented coverage=5/12
ML-DSA-65                  impl=Implemented coverage=5/12
ML-DSA-87                  impl=Implemented coverage=5/12
BIP-340 Schnorr / secp256k1 impl=Implemented coverage=4/12
Falcon-512                 impl=Implemented coverage=6/12
Falcon-1024                impl=Implemented coverage=6/12
TRON mainnet PQ activation impl=NotImplemented coverage=0/12

  Falcon-512   crypto=NOT_ASSESSED impl=NOT_ASSESSED chain=NOT_ASSESSED quantum=NOT_READY
```

Note the deliberate result: coverage 6/12 while every security verdict is
**NOT_ASSESSED**. Six measured dimensions produced no security conclusion,
because none of them tested for a vulnerability. This is the distinction the
correction exists to enforce.

## 4. Evidence — tests added (all passing)

| Suite | Tests | What it locks down |
|---|---|---|
| `tests/rating_separation.rs` | 5 | 10/12 coverage still gives NOT_ASSESSED; LIMITATION is not counted; unimplemented subject never gets a verdict |
| `tests/security_outcome.rs` | 5 | findings need evidence; VULNERABLE needs Confirmed + reproduction |
| `tests/falcon_interop.rs` | 4 | two independent Falcon impls agree on key sizes and header bytes |
| `tests/timing_screen.rs` | 3 | physical-attack papers can never be marked REPRODUCED here |
| `tests/supply_chain_audit.rs` | 2 | audit result recorded; a clean audit is NOT_ASSESSED, not proof |

Full run: `qshield-chain` 77 passed / 0 failed; `qshield-qa` 20/0;
`qsec-evidence` 14/0; `qsec-findings` 7/0; `cargo fmt --check` clean.

## 5. Real finding: two dependency advisories (fixed)

`cargo audit` 0.23.0 against RustSec advisory-db (1626 advisories), 114 crates:

- RUSTSEC-2026-0649 — `serde_json` 1.0.154: RawValue map deserialization skips JSON validation.
- RUSTSEC-2026-0650 — `serde_json` 1.0.154: `Value` parsing of untrusted input can overflow the stack.

Both fixed by `serde_json 1.0.154 -> 1.0.157`. Re-audit exits 0.
Scope: this proves no *known* advisory matches the lockfile. It is not a
security proof, and QShield records it as NO_KNOWN_ISSUE_IN_TESTED_SCOPE with
severity INFORMATIONAL.

## 6. Research papers — verified before citing

Each ePrint below was fetched during this session and its title, authors and
abstract read from eprint.iacr.org. None was transcribed from a summary.

| ID | Title | Requirement | Reproduction status |
|---|---|---|---|
| 2025/2159 | One Fell Swoop — single-trace Falcon signing key recovery (Li, Ma, Dou, Guo) | Physical leakage | NOT_APPLICABLE — no power-trace hardware |
| 2026/2656 | Falcon Key Recovery from Joint Sampler Leakages (Kim et al.) | Physical leakage | NOT_APPLICABLE |
| 2026/3095 | Falcon Punch — EM fault attack on Falcon verification (Billaud, Viandon, Cler) | Fault injection | NOT_APPLICABLE |
| 2026/2567 | Fault Attacks and Countermeasures on ML-DSA Rejection Sampling (Meng) | Fault injection | NOT_APPLICABLE |

Rule enforced in code (`ReproductionStatus::supports_finding`): only
`Reproduced` may raise a security verdict. A citation alone never does.

### Timing screen (the one leakage class this host CAN attempt)

`tests/timing_screen.rs` measured Falcon-512 signing medians across two keys:
1,398,200 ns vs 1,589,500 ns — a 1.14x spread. That is a screening observation
only. It tests no hypothesis, uses no power model, and does not detect or
exclude the attacks in the papers above. Recorded as a measurement, not a
finding.

## 7. Not assessed, and why (no fabrication)

- Power / EM side-channel: no capture hardware.
- Fault injection: no injection equipment.
- Masking effectiveness: no masked implementation to test.
- `SHIFT SNARE`, `When Module Lattice Leaks`, `Rejection Matters`, PRX Quantum
  resource estimates: not yet independently verified by fetch; deliberately
  absent from the registry rather than cited on trust.
- TIP-899 signature-domain review: must be reproduced against the actual
  revision before any verdict. Currently NOT_ASSESSED.

## 8. Open items

1. `estimate_ecdlp_resources` superseded paths still reachable.
2. TIP-899 domain-separation review not yet performed.
3. Physical side-channel and fault work blocked on hardware.
4. Discord publication of the corrected scorecard not yet done.