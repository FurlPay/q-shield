# Audit — ECDLP estimator and scorecard baseline

Date: 2026-12-07. Repository commit at audit time: `76cb708` (branch
`feature/mainnet-monitoring-and-multichannel-alerts`). All figures below were
produced by running the code in this repository, not read from documentation.

## 1. What existed before

| Area | Present at audit |
|---|---|
| `qshield-qa::estimate_ecdlp_resources` | Yes, 2017-derived scaling with 2026 anchors |
| `qshield-qa::EcdlpResourceEstimate` | Yes, 9 fields |
| `qshield-bench` | Yes, consumes the estimator |
| `qshield-chain` BTC L1 adapters | Yes, read-only, 55 tests |
| `pqc` / `pqc_collect` | Added this session |
| 12-dimension scorecard | Added this session (`scorecard.rs`) |
| `qsec-validation` | Present, 7 pre-existing failures |

## 2. Every numerical constant in the estimator, traced

| Constant | Value | Provenance | Verdict |
|---|---|---|---|
| LowQubit logical qubits | 1200 | arXiv:2603.28846 abstract | **CITED** |
| LowQubit Toffoli | 90e6 | arXiv:2603.28846 abstract | **CITED** |
| LowGate logical qubits | 1450 | arXiv:2603.28846 abstract | **CITED** |
| LowGate Toffoli | 70e6 | arXiv:2603.28846 abstract | **CITED** |
| qubit scale | `n/256` | O(n) Shor scaling | DERIVED |
| gate scale | `(n/256)^3` | O(n^3) Shor scaling | DERIVED |
| physical qubits | `logical * 320.0` | **none found anywhere** | **UNSOURCED** |
| reaction overhead | `1.5` | none (roughly ~n/2 surface code distance) | **UNSOURCED** |
| priming factor | `0.5` | none | **UNSOURCED** |
| parallel speedup | `6.5 * (m/11)` | none | **UNSOURCED** |
| sub-11 speedup | `1/(1 + 0.55(m-1))` | none | **UNSOURCED** |
| magic factory cap | `min(50_000)` | none | **UNSOURCED** |
| viability | `clock == FastClock` | none | **FALSE CLAIM** |

Verification that the cited anchors are real, not remembered:
[arXiv:2603.28846](https://arxiv.org/abs/2603.28846) abstract states
*"<1200 logical qubits and <90 million Toffoli gates or <1450 logical qubits
and <70 million Toffoli gates"*, *"executed in minutes using fewer than half
a million physical qubits"*, and *"our findings apply directly to ECDLP on
secp256k1"*. The crate header at `lib.rs:6` already named this source.

Independent cross-check against [arXiv:1706.06752](https://arxiv.org/abs/1706.06752)
`9n + 2*ceil(log2 n) + 10` qubits:

```
    n |  q(qubits)   q(RWZ17)    match |      toffoli toffoli(RWZ17)    ratio
  128 |        725       1176     true |      8.750e6     1.515e10   1731.9
  256 |       1450       2330     true |      7.000e7     1.287e11   1839.3
  512 |       2900       4636     true |      5.600e8     1.090e12   1946.6
```

The estimator stays below the 2017 upper bound at every n, so it is not
violating a published constraint. The ~1800x gap is the order-of-magnitude
improvement the 2026 paper claims. **The anchors are legitimate.**

## 3. Defects found

1. **`on_spend_viable = platform.clock == FastClock`** (`lib.rs:135`). Any
   fast-clock hardware selection yields `true`. This is not a feasibility
   argument; it is a restatement of the clock enum. It is the single worst
   defect: a sourced logical model silently became an unsourced physical claim.
2. **Physical qubits `logical * 320.0`** has no source in the repository.
3. **Runtime = gates x reaction time.** No layout, routing, or scheduling model.
4. **Unsupported parallel speedup** for an algorithm whose exponentiation is
   essentially serial (`2n` sequential point additions).
5. **No circuit depth** in the result type at all.
6. **No provenance** on any field, so nothing can fail closed.

## 4. Consumers (must not break)

| Consumer | Use |
|---|---|
| `qshield-bench/src/main.rs:323` | calls estimator, feeds `on_spend_viable` |
| `qshield-qa/src/lib.rs:393,395` | internal tests |
| `qshield-chain/examples/ecdlp_audit.rs` | cross-check added this session |

## 5. Baseline test results (before this stage's changes)

| Crate | Result |
|---|---|
| `qshield-qa` | 16 passed, 0 failed |
| `qshield-chain` | 55 passed, 0 failed |
| `qsec-evidence` | 14 passed, 0 failed |
| `qsec-findings` | 7 passed, 0 failed |
| `qsec-validation` | **16 passed, 7 failed** |
| workspace | 115 passed, 7 failed |

The 7 failures are confined to `qsec-validation` and are caused by a hardcoded
fixture timestamp `2026-12-06T20:00:00Z` compared against the wall clock
(`evidence_freshness: evidence 'EV-...' is dated in the future`). They are
pre-existing and unrelated to the estimator: that crate does not depend on
`qshield-qa`.

## 6. Scorecard gaps at audit

| Subject | Measured | Missing |
|---|---|---|
| ML-DSA-44/65/87 | 5/12 | correctness (no FIPS 204 KATs), security, resources, impl-vulns, integration, migration |
| BIP-340 Schnorr | 4/12 | same, plus key generation |
| Falcon-512 | 0/12 | no implementation available offline |
| TRON mainnet PQ | 0/12 | no PQ markers observed in mainnet blocks |

## 7. Next task

Make provenance structural so an unsourced constant cannot enter an estimate,
and make `on_spend_viable` unreachable from logical resources alone.