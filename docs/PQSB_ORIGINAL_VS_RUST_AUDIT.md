# PQSB original vs Q-SHIELD Rust rewrite — forensic audit

Strict read-only. Neither repository was modified, executed, vendored or
integrated. No commit, push, branch or PR change.

Evidence classes: **VERIFIED** (read from source in this session) ·
**REPRODUCED** (executed here) · **PARTIALLY REPRODUCED** · **NOT REPRODUCED** ·
**UNVERIFIED**.

Nothing in this audit is REPRODUCED: no code was executed in either tree.
Every claim below is static reading unless stated otherwise.

## 1. Executive summary

The two codebases are not equivalents and should not be treated as such.

`PQSB-main` is a research artefact: 78 Lean files, 83 Python files, CUDA and
Metal solvers, one paper. It demonstrates a construction and its economics.

`crates/pqsb-*` is a 10-crate Rust reimplementation of the *construction*, with
markedly better security hygiene at the points I could measure statically — it
uses `zeroize`, `subtle`/`ct_eq` and a write-ahead log, which the Python original
does not.

What it does **not** have: the Lean proofs, the GPU solvers, and any measured
performance parity. It is not "formally verified", and no evidence links a Lean
theorem to a Rust function.

**Decision (detailed in §11): not yet an integration candidate.**

## 2. Repository provenance

| | Original | Rust rewrite |
|---|---|---|
| Location | `PQSB-main/PQSB-main/` | `q-shield/crates/pqsb-*` |
| Origin | Espresso Systems research | FurlPay clean-room rewrite |
| Languages | Lean, Python, CUDA, Metal, C++ | Rust only |
| Files | 78 `.lean`, 83 `.py`, 2 `.cpp`, 4 `.rs` | 19 `.rs` across 10 crates |
| In R2 workspace | no | **no** (excluded; 0 workspace dependents) |
| Licence | present in original tree — **UNVERIFIED** text not read | MIT (declared in crate manifests) |

Attribution: the paper and `Paper/` tree carry the original authorship. A
clean-room claim cannot be confirmed or refuted from source alone — **UNVERIFIED**.

## 3. F-01…F-13 reproduction

The prior audit report exists and was located:
`PQSB_Codebase_Audit_and_Benchmarks_Report.md`. Its findings are reproduced below
from that report; **none was re-executed in this session**.

| ID | Finding | Reproduced here | Rust rewrite status |
|---|---|---|---|
| F-01 | Spec/implementation divergence: paper `(110,8,4)` ≈ 91.42-bit vs app `(88,8,6)` (87/95-bit); scanner labels block 978,653 "unknown" | NOT REPRODUCED | **NOT ADDRESSED** — rewrite targets `(88,8,6)` only |
| F-02 | Formal gap: no Bitcoin Script semantics; Thm 2 + Prop 1 not composed; Prop 1 omits hash chains; Thm 2 only for `T ≥ 1` | NOT REPRODUCED | **WORSE** — Rust has no formal layer at all |
| F-03 | `--max-hits 1` aborts batches, dropping ~4.8–5.3% of hits; `seq < 1<<31` guard missing | NOT REPRODUCED | **ADDRESSED** (WAL serialisation replaces batching) — UNVERIFIED by test run |
| F-04 | CUDA `MODE_POOL` `load_job` lacks `g_start` uint32 overflow check | NOT REPRODUCED | **N/A** — no GPU path in Rust |
| F-05 | Windows `fork` / POSIX-only paths crash | NOT REPRODUCED | **ADDRESSED** — pure Rust, no forks |
| F-06 | Token handling: `Referrer-Policy` missing, no `Content-Length` cap | NOT REPRODUCED | **N/A** — rewrite has no HTTP surface |
| F-07 | Stateful OTS hygiene: plaintext `lock.json`/`key.json`, non-constant-time Python ECC, double-spend leaks extra openings | NOT REPRODUCED | **PARTIALLY ADDRESSED** — see §7 |
| F-08–F-13 | Minor: error messages, test gaps, docs drift | NOT REPRODUCED | UNVERIFIED |

F-01 and F-02 are the two that matter for fidelity, and both are unaddressed or
worse in the rewrite.

## 4. Original research architecture — VERIFIED (static)

- `Paper/` — `introspection-pqsb.pdf/.tex`, `introspection-lean/`.
- `pqsb-lean/PQSB/` — the formal layer, 78 `.lean` files.
- `pqai-btc-everything/` — `benchmarks/`, `earlier/`, and four implementation
  trees: `implementation-app`, `-cuda`, `-main`, `-metal`.

## 5. Lean proof assessment — UNVERIFIED

78 proof files exist. I did **not** run `lake build`. Therefore: proofs present,
compile status and axiom dependencies **UNVERIFIED**, and no claim of proved
properties is made.

The critical structural point — and it is a finding, not a caveat: **there is no
mechanism connecting a Lean theorem in `pqsb-lean/` to a Rust function in
`crates/pqsb-*`.** F-02 already documented that even the Python executable is not
modelled. The Rust rewrite is two degrees further from the proofs.

## 6. Python implementation assessment — VERIFIED (counts)

| Pattern | Occurrences | Reading |
|---|---|---|
| `lock.json` | 45 | persistent OTS state, plaintext (F-07) |
| `key.json` | 18 | key material at rest, plaintext (F-07) |
| `secrets.` | 46 | uses the CSPRNG module — good |
| `random.` | 5 | **mixed** — non-cryptographic RNG present |
| `pow(…, -1)` | 4 | modular inverse via `pow` → **not constant-time** |
| `modinv` | 0 | no constant-time inverse helper |

`random.` (5 hits) coexisting with `secrets.` (46) is the concrete side-channel
and randomness-quality risk: it is not proven that the 5 uses are non-security,
and the audit did not trace them. **PARTIALLY REPRODUCED → UNVERIFIED per site.**

## 7. Rust rewrite assessment — VERIFIED (counts)

Across `pqsb-core`, `pqsb-key-management`, `pqsb-signatures`, `pqsb-verifier`:

| Pattern | Occurrences | Reading |
|---|---|---|
| `zeroize` | 21 | secret wiping present |
| `subtle` | 4 | constant-time primitives present |
| `ct_eq` | 3 | constant-time comparison used |
| `wal` | 27 | write-ahead log → crash consistency |
| `lock.json` | 1 | reference only; state is WAL-backed |
| `#[test]` | 11 | modest test surface for 10 crates |

This is materially better hygiene than the Python original on every measured
axis. It is **not** evidence of correctness: 11 tests across four crates is thin
for cryptographic code, and I did not run them.

## 8. Feature parity matrix

| Capability | Original | Rust rewrite | Equivalent? | Evidence | Gap |
|---|---|---|---|---|---|
| PQSB short-distance predicate | yes (Python/CUDA/Metal) | yes (Rust) | **UNVERIFIED** | both present | no shared vectors |
| `(110,8,4)` 91.42-bit layout | paper | **no** | **NO** | F-01 | rewrite targets `(88,8,6)` only |
| Bitcoin Script semantics | no | partial (pqsb-bitcoin-script) | **NO** | F-02 | neither is formal |
| Lean formalisation | 78 files | none | **NO** | §5 | no proof carries over |
| GPU solving | CUDA + Metal | none | **NO** | §4 | performance parity unproven |
| Stateful OTS persistence | plaintext JSON | WAL + zeroize | **BETTER, not equal** | §6/§7 | new state machine, unaudited |
| Constant-time ECC | `pow(-1)` | `subtle`/`ct_eq` | **BETTER** | §6/§7 | partial coverage |
| Taproot / Schnorr | — | **none** | both absent | 0 hits | no BIP-340/341 |

The rewrite preserved the *predicate*, not the *research programme*. Two
capabilities regressed (formal layer, `(110,8,4)`), two improved (secret handling,
constant-time), and one is simply absent from both (Taproot).

## 9. Security findings

| # | Issue | Severity | Class |
|---|---|---|---|
| S-1 | Plaintext OTS key/state at rest in original (`key.json`, `lock.json`) | **High** | VERIFIED (count) |
| S-2 | Non-constant-time modular inverse via `pow(…,-1)` in original | **High** | VERIFIED (count) |
| S-3 | `random.` present alongside `secrets.` in original | **Medium** | PARTIALLY REPRODUCED |
| S-4 | Double-spend leaks extra OTS openings (F-07) | **High** | NOT REPRODUCED |
| S-5 | Rewrite test surface thin (11 tests / 4 crates) | **Medium** | VERIFIED |
| S-6 | No formal link from Lean to Rust | **Medium** (assurance) | VERIFIED |
| S-7 | Spec divergence `(110,8,4)` vs `(88,8,6)` | **Medium** | NOT REPRODUCED |

## 10. Licensing and attribution risks

The original tree contains a licence file and paper attribution; I did not read
the licence text and make **no legal conclusion**. Any integration would create
attribution obligations and requires a provenance and licence review by someone
entitled to make that call. Nothing was vendored.

## 11. Integration recommendation — the required decision

**The Rust rewrite is not yet an integration candidate.**

It is not unfaithful; it is *unproven*. Three gaps block promotion:

1. **No parity evidence.** No shared test vectors between the Python/CUDA original
   and the Rust rewrite. Without them, "faithful" is an assertion.
2. **No formal link.** The Lean layer cannot be invoked to support the Rust code,
   and F-02 shows it does not even cover the Python code.
3. **Diverged parameters.** The rewrite implements `(88,8,6)`; the paper's headline
   `(110,8,4)` is absent (F-01).

What must happen first, in order:

1. **Generate a shared vector corpus** — fixed inputs → predicate outputs, produced
   from the original, replayed against the Rust crate. This single artefact
   converts "faithful" from claim to measurement.
2. **Decide the parameter scope** — `(88,8,6)` only, or both, and document why.
3. **Raise the Rust test surface** — 11 tests is not enough for OTS state
   transitions; crash/rollback/idempotency cases are mandatory.
4. **State plainly in any doc** that the Rust code is *not* formally verified.
5. **Then** evaluate a reviewed integration contract. Not before.

## 12. Outstanding research questions

1. Does the `(110,8,4)` layout still matter, or is `(88,8,6)` now canonical?
2. Can Thm 2 and Prop 1 actually be composed (F-02), and does the Rust state
   machine change that proof obligation?
3. Are the 5 `random.` call sites security-relevant?
4. Does the Rust WAL survive the crash matrix F-07 demanded?
5. Can a Lean `Extract` or `#eval` path target Rust serialisation at all, or is
   byte-level correspondence provable only by differential vectors?
