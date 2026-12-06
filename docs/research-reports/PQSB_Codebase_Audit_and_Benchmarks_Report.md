# Practical Quantum Safe Bitcoin (`PQSB-main`) — Comprehensive Codebase Security Audit & Benchmarks Report

**Target Repository:** ``PQSB-main/PQSB-main`` (`PQSB-main/README.md`) (`EspressoSystems/PQSB` snapshot, dated December 2026)  
**Audit Scope:** Full-stack audit of Bitcoin Script constructions (``qsb2/`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/__init__.py`)), C++/CUDA/Metal/SIMD solvers (``solver/`` (`PQSB-main/pqai-btc-everything/implementation-app/solver/README.md`)), Rust libbitcoinconsensus wrapper (``verifier/`` (`PQSB-main/pqai-btc-everything/implementation-app/verifier/src/main.rs`)), local web UI / CLI / explorer (``tools/`` (`PQSB-main/pqai-btc-everything/implementation-app/tools/pqsb_app.py`), ``explorer/`` (`PQSB-main/pqai-btc-everything/implementation-app/explorer/index.html`)), Lean 4 formalizations (``pqsb-lean/`` (`PQSB-main/pqsb-lean/README.md`), ``Paper/introspection-lean/`` (`PQSB-main/Paper/introspection-lean/README.md`)), technical paper (``Paper/introspection-pqsb.tex`` (`PQSB-main/Paper/introspection-pqsb.tex`)), historical snapshots, and all documented benchmark records.  
**Audit Date:** 6 December 2026  

---

## 1. Executive Summary & Audit Verdict

**PQSB** (*Practical Quantum Safe Bitcoin: Introspection Signatures*) implements one-time post-quantum-capable Bitcoin locking scripts using **existing Bitcoin Script opcodes** without requiring soft forks or trusting the hardness of the Elliptic Curve Discrete Logarithm Problem (ECDLP). Instead, PQSB converts ECDSA verification into an algebraic **short-signature distance puzzle** over `secp256k1` (`r = X(((q + 1)/2)G)`), forcing an attacker who observes a valid spend to solve a hash/transaction-grinding problem whose difficulty scales exponentially with the number of slots/positions while remaining efficiently solvable off-chain via precomputed SHA-256 states, prefix filters, and sorted scalar lookups.

### Overall Audit Assessment
- **Cryptographic Core & Protocol Design:** Sound under the explicitly stated random-oracle, hash-preimage (`HASH160` / `SHA1` / `SHA256`), single-use UTXO, and Bitcoin Script consensus assumptions (``docs/security.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/security.md`)). Unlike classical P2PK/P2WPKH addresses, PQSB coins at rest rely on ~150-bit commitment preimage resistance (`b = 160` bits across fewer than 1,000 hashes), while **in-flight spends** rely on 64–95 bits (`PQSB-segwit`) or 92–140 bits (`PQSB-legacy`) of classical search work during the confirmation window.
- **Software Readiness:** Explicitly labeled **experimental research software** (``README.md`` (`PQSB-main/README.md#L107-L119`)). No secret vault keys exist in the archive, `lock.json` secret files store unencrypted scalars/openings in plaintext, and several concrete implementation gaps exist between the paper, the Lean formalizations, and the current application code.
- **Headline Findings:**
  1. **Paper / Lean vs. Codebase Divergence (High Architectural Gap):** The paper (Table 1, block `978,653`) and ``PinsLevel91.lean`` (`PQSB-main/pqsb-lean/PQSB/PinsLevel91.lean`) specify a 91.42-bit SegWit configuration `(N=110, h=8, k=4)` (`2,629` bytes, `2^42.64` expected trials). In `implementation-app/`, ``p2wsh_pins.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/p2wsh_pins.py`) omits that configuration entirely—replacing higher-than-88 targets with `(N=88, h=8, k=6)` at levels `87` and `95`—and ``scan.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/scan.py`) lacks a classifier entry for `(110, 8, 4)`, causing mainnet transaction `d3bbe66...` (block `978,653`) to be labeled `"unknown"`. Conversely, `pqsb-lean` does not formalize levels `87`/`95` or the empirically sampled `0.952`/`0.947` acceptance factors.
  2. **Segmented Trust Boundary in Formal Proofs (High Assurance Caveat):** Across `7,056` lines (`359` theorems) in `pqsb-lean` and `8,375` lines (`326` theorems) in `introspection-lean`, **zero `sorry` placeholders or custom axioms** exist (standard Lean axioms only). However, neither Lean suite formalizes **Bitcoin Script stack semantics** (Lemma 2, unclamped index bounds, `OP_CHECKMULTISIG`, `FindAndDelete`), end-to-end composition of Theorem 2 + Proposition 1 + PQSB counting, or hash-chain commitments in Proposition 1.
  3. **Production Code Bugs & Edge Cases (Medium/Low Severity):** Identified `13` concrete code/security issues including Windows `multiprocessing.get_context('fork')` crashes (causing `tests/run.py` to exit `1` natively on Windows while passing in WSL2), premature batch abortion in `qsb2/solver.py` under `--max-hits 1`, missing uint32 overflow check in CUDA `MODE_POOL` `load_job`, hardcoded UNIX binary paths (`bitcoind`, `~/.config/pqsb`, `/proc/cpuinfo`), missing `Referrer-Policy` on tokenized localhost URL redirects, and `qsb2/rpc.py`/`verifier` crash-on-bad-input issues.
  4. **Local Verification Scope:** Under WSL2 Python 3.14.4 (`0 failed` in all three scripts, `8 skipped` in `tests/run.py`), all pure-Python cryptographic, stack-model, negative-fuzz, Esplora validation, and explorer tests pass cleanly; **native C++/CUDA/Metal solvers (`solver/`) and Rust `bitcoinconsensus` (`verifier/`) are unbuilt in this source checkout**, so GPU/SIMD kernels, `qsb_verify`, and live `bitcoind` regtest tests were not executed locally and rely on documented measurements verified against the source code.

---

## 2. Repository Topology & Evolution Across Snapshots

The repository root ``PQSB-main/PQSB-main`` (`PQSB-main/README.md`) contains **337 files** partitioned across three top-level trees:

| Directory / File | File Count | Role & Verification Notes |
|---|---:|---|
| ``Paper/`` (`PQSB-main/Paper/introspection-pqsb.tex`) | 64 | Research paper (`introspection-pqsb.tex` / `.pdf`, `references.bib`) + `introspection-lean/` (`57` `.lean` files, `8,375` lines, `326` `theorem` decls). |
| ``pqai-btc-everything/`` (`PQSB-main/pqai-btc-everything/README.md`) | 246 | Implementation snapshots (`implementation-main`, `implementation-cuda`, `implementation-metal`, `implementation-app`), `earlier/` archives, and `benchmarks/`. |
| ``pqsb-lean/`` (`PQSB-main/pqsb-lean/README.md`) | 26 | Lean 4.36.0 / Mathlib `v4.36.0` formalization of counting, ECDSA distance lemma, simulator & PQSB parameters (`21` `.lean` files, `7,056` lines, `359` `theorem` decls). |
| ``README.md`` (`PQSB-main/README.md`) | 1 | Top-level project overview and quickstart (`212` lines). |

### Evolution of Implementation Snapshots (`pqai-btc-everything/`)
1. **``earlier/`` (`PQSB-main/pqai-btc-everything/earlier/segwit/qsb2-draft-differences.md`)** (`11` files): Contains historical drafts (`segwit/qsb2-draft-differences.md`, `segwit-best-versions.md`) and early 3-component legacy script listings (`7x7` openings at `205` and `201` ops).
2. **`implementation-main/`** (`37` files): First integrated snapshot introducing unpinned SegWit PQSB (`p2wsh.py`: `90` commitments, `10` positions, `2,205` B) alongside Python-searched 4-component Legacy PQSB and mainnet spend `aa73b48...` (block `978,456`).
3. **`implementation-cuda/`** (`40` files): Branched concurrently with Metal to add CUDA modes `7` and `8` (`search.cu`) for Legacy PQSB using an earlier snapshot-specific job format. Measured on RTX 5090 in ``benchmarks/rtx5090.md`` (`PQSB-main/pqai-btc-everything/benchmarks/rtx5090.md`).
4. **`implementation-metal/`** (`49` files): Branched concurrently to add Apple Silicon Metal modes `7` and `8` using a **different, incompatible job format**. As ``BENCHMARKS.md`` (`PQSB-main/pqai-btc-everything/BENCHMARKS.md#L13-L32`) warns, its report in ``benchmarks/macbook-m3-metal.md`` (`PQSB-main/pqai-btc-everything/benchmarks/macbook-m3-metal.md`) selectively reported only the **fastest 4 of 8 runs** (`22.9` s mean, biased low) and is kept separate from the paper.
5. **``implementation-app/`` (`PQSB-main/pqai-btc-everything/implementation-app/README.md`)** (`103` files): The unified, actively optimized application containing unified CUDA + Metal + wide-SIMD CPU solvers (`modes 4, 7, 8`), pinned SegWit (`p2wsh_pins.py`), 4-component Legacy (`legacy_four.py`), localhost web UI (``tools/pqsb_app.py`` (`PQSB-main/pqai-btc-everything/implementation-app/tools/pqsb_app.py`)), CLI (``tools/pqsb_cli.py`` (`PQSB-main/pqai-btc-everything/implementation-app/tools/pqsb_cli.py`)), chain scanner (``qsb2/scan.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/scan.py`)), and static mainnet explorer (``explorer/index.html`` (`PQSB-main/pqai-btc-everything/implementation-app/explorer/index.html`)).

---

## 3. Cryptographic & Protocol Architecture Audit

### 3.1 The ECDSA Algebraic Distance Predicate (``qsb2/predicate.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/predicate.py`))
PQSB relies on ECDSA verification equation `U = s^-1 * (z*G + r*Q) mod q`, with `X(U) mod q = r`, **strictly for its group-law algebra rather than ECDLP hardness** (`docs/security.md:42`):
- **Fixed Public Nonce Point:** ``predicate.py:17-22`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/predicate.py#L17-L22`) fixes `K = (N + 1) // 2` (`2^-1 mod q`), `R = K*G`, and `r = X(R) mod N = 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63`. Because `r < 2^168` (`21` bytes unsigned BE, high bit clear, so `der_len(r) == 21`), a DER-encoded ECDSA signature with `SIGHASH_ALL` (`0x01`) has total length `7 + 21 + der_len(u) = 28 + b` bytes, where `b = D - 28` bytes encodes the folded low-`s` scalar `u = min(t, N - t)`.
- **Four-Check Witness Bind:** For secret scalar opening `Sigma = (r, s)` committed in Script via hash commitment and two digest challenges `(z1, z0)` (`OP_CODESEPARATOR` boundaries), the signer chooses witness public keys:
  - `a = (e*s*K - z1) * r^-1 mod N`, `A = a*G`
  - `b = (-e*s*K - z0) * r^-1 mod N`, `B = b*G`
  where sign `e in {+1, -1}`. Script executes four `OP_CHECKSIGVERIFY` checks: `(Sigma, A)` on `z1`, `(T, B)` on `z1`, `(Sigma, B)` on `z0`, and `(T, A)` on `z0`, plus `OP_SIZE <D> OP_EQUALVERIFY` on `T`.
- **Soundness Without ECDLP (`Lemma 1` & ``predicate.delta`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/predicate.py#L96-L111`)):** Any accepted `(A, B, T)` with `|T| <= D` forces:
  - If `T` uses `x = r` and `SIGHASH_ALL`: `d = (z0 - z1)*KINV mod N` must satisfy `dist_q(d + e*s) <= L_b` (`L_b = 2^(8*b - 1) - 1`), occurring with probability `p_D = 4 * L_b / q` per uniform pair (`bounds(D)` checks `b = D - 28 >= 2`, i.e., `D >= 30`).
  - Relaxation Term `Delta_D`: Accounts for adversarial choices `x = -r` (`N - r` has `der_len == 33`, leaving `c = D - 40` bytes -> `4*L_c/q`), other `x != ±r` across `256` hash types (`KD` pairs, `16*KD / q^2`), and `x < p - q` four-point fibers (`48*JD / q^2`). Values verified by `qsb2 count`: **`Delta_58 = 2^-90.197`**, **`Delta_59 = 2^-82.304`**.
- **Zero-Key Guard (``predicate.py:48`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/predicate.py#L48`)):** `items()` explicitly returns `None` if `a == 0 or b == 0` (the degenerate point-at-infinity event `~2h/q`), signaling the signer to discard that candidate and continue searching.

### 3.2 SegWit PQSB (`p2wsh.py` vs. `p2wsh_pins.py`)
SegWit PQSB places `N` `HASH160(Sigma_j)` commitments in the witness script (behind a standard `32`-byte P2WSH output) and executes `h` neighboring positions sharing `h + 1` BIP-143 digests `D_0 .. D_h` via `OP_CODESEPARATOR`, finishing with `<ordinary pubkey> OP_CHECKSIG` (`201` counted ops max).
- **Superseded Unpinned Lock (``qsb2/p2wsh.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/p2wsh.py`)):** Allows an adversary who observes `h` openings to permute them across all `h!` positions (`10! = 3,628,800` ~ `21.79` bits). Built with `N=90, h=10` (`2,205` B) or `N=121, h=9` (`2,861` B), requiring `2^37.89` signer trials at 80-bit security. Removed from vault creation; retained in CLI only to spend existing funding or verify mainnet blocks `978,245`, `978,324`, and `978,456`. Note that in `p2wsh.py`, removing the final `<N-h> OP_MIN` clamp freed 1 op for one extra `OP_2DROP`, expanding commitments from `88` (`2,165` B first mainnet version) to `90`.
- **Current Pinned Lock (``qsb2/p2wsh_pins.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/p2wsh_pins.py`) & ``docs/pins.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/pins.md`)):** Stores `C_j = RIPEMD160(SHA256(Sigma_j))` and defines the **tag** of entry `j` as `tau_j = SHA256(Sigma_j)`. For the first `k` ("pinned") positions `i = 0 .. k-1`:
  1. The position pops opening `Sigma` for commitment at pool index `d` (`HASH160` check), removing `C_{j_i}` from the remaining commitment stack.
  2. Using the **same index** `d`, it adds offset `i` (`d + i`), picks and removes the neighbor commitment `i` slots deeper in the remaining list, and checks `OP_RIPEMD160(tag_i) == C_neighbor`. Because `tau_i` reveals `SHA256(Sigma_neighbor)` without revealing `Sigma_neighbor` (preimage resistance of SHA-256), a forger cannot supply the opening of that neighbor at another gate unless that neighbor itself was one of the `h` disclosed openings — reducing valid forger arrangements from `h!` to a minimum of **`(h - k)!`** (`5! = 120` for `h=9, k=4`; `2! = 2` for `h=8, k=6`).
  3. **Signer Cutoff Rejection:** Approximately `~95.2%` (`(79,9,4)`) or `~94.7%` (`(88,8,6)`) of random signer solutions leave the minimum `(h - k)!` arrangements; `PinLock.witness` (`p2wsh_pins.py:127`) refuses any solution where `self.left > self.cutoff`.

| Level | Positions (`h`) | Commitments (`N`) | Pins (`k`) | Target `D` Lengths | Script Size | Counted Ops | Forger Cutoff (`mu`) | Kept Rate (`KEPT`) | Signer Trials (`E[Q]`) | Forger Bound (`/try`) | Spend vSize (P2WPKH / P2WSH) |
|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| **64** | 9 | 79 | 4 | `58, 8×59` | 1,985 B | 201 | 120 | 0.952 | `2^15.79` | `2^-64.09` | 1,061 / 1,073 vB |
| **72** | 9 | 79 | 4 | `57, 8×59` | 1,985 B | 201 | 120 | 0.952 | `2^23.79` | `2^-72.09` | 1,061 / 1,073 vB |
| **80** | 9 | 79 | 4 | `56, 8×59` | 1,985 B | 201 | 120 | 0.952 | `2^31.79` | `2^-80.09` | 1,061 / 1,073 vB |
| **87** | 8 | 88 | 6 | `55, 7×59` | 2,176 B | 201 | 2 | 0.947 | `2^37.79` | `2^-87.00` | 1,077 / 1,089 vB |
| **88** | 9 | 79 | 4 | `55, 8×59` | 1,985 B | 201 | 120 | 0.952 | `2^39.79` | `2^-88.09` | 1,060 / 1,072 vB |
| **95** | 8 | 88 | 6 | `55, 58, 6×59` | 2,176 B | 201 | 2 | 0.947 | `2^45.79` | `2^-95.00` | 1,077 / 1,089 vB |
| *91.42 (Paper only)* | 8 | 110 | 4 | `54, 7×59` (Paper Table 1) | 2,629 B | 201 | 24 | ~0.95 (`f`) | `2^42.64` | `2^-91.42` | 1,173 vB (w/ `OP_RETURN`) |

### 3.3 Legacy PQSB — Four-Component Script Composition (``qsb2/legacy_four.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/legacy_four.py`))
Because legacy Bitcoin Script supports up to `10,000`-byte bare outputs and `OP_CHECKMULTISIG` with `FindAndDelete` (while remaining **nonstandard for mempool relay**, requiring direct miner submission), Legacy PQSB splits the puzzle across `4` sequential slots (`0..3`), making signing work additive across components while multiplying forgery bounds:
- **Co-signature & Stack Guard:** Starts with `OP_DEPTH <57> OP_EQUALVERIFY` and an ordinary ECDSA `OP_CHECKSIGVERIFY` (`38`th byte check; note that because bare legacy `scriptPubKey` reveals the classical public key upon funding, ECDSA provides no post-quantum protection at rest or in flight — ``docs/security.md:51-53`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/security.md#L51-L53`)).
- **Scalar Vectors (`OP_SHA1`):** Components `0..3` hold disjoint vectors of size `N_i`, committed via `OP_SHA1(Sigma_j)`. `legacy_four.check_setup` explicitly rejects any secret scalar whose `Sigma` parses as strict DER (or causes a strict-DER collision risk; note `Paper §7.2.1` relies on preimage/2nd-preimage resistance of SHA-1 rather than collision resistance). Scalar indices are clamped using `<c_i> OP_MIN`.
- **Shared Forward Hash-Chain Auxiliary List:** Stores `K` entries of `9`-byte dummy signature pushes `J_e = (r_dummy, s=1)` (`DUMMY_X` contains `58` x-coordinates `< 128`) directly preceding `C_e = HASH160(SHA256(x_e))`:
  - Slot `1` opens `t_1` entries via `x_e` checked with `OP_SHA256 OP_HASH160 OP_EQUALVERIFY`, then checks `OP_CHECKMULTISIGVERIFY` (deleting selected `J_e` pushes from scriptCode via `FindAndDelete`).
  - Slot `2` opens `t_2` entries via `SHA256(x_e)` checked with `OP_HASH160 OP_EQUALVERIFY`.
  - Slot `3` opens `t_3` entries via `SHA256(SHA256(x_e))` checked with `OP_RIPEMD160 OP_EQUALVERIFY`.
  - List selectors are **unclamped**; ``docs/legacy.md:71-76`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/legacy.md#L71-L76`) and `tests/run.py` verify that stack items retained by earlier checks trap any out-of-range index into non-20-byte items or key-as-signature `CHECKMULTISIG` failures.

| Level | `D` Lengths | `t` Allocations | List `K` | Scalar Counts `(N_0..N_3)` | Script Size | Ops | Peak Stack | Signer Trials Total (`Q_0, Q_1, Q_2, Q_3`) | Spend Size Bound |
|---:|---|---|---:|---|---:|---:|---:|---|---:|
| **92** | `(57,57,57,57)` | `(4,4,4)` | 206 | `(30,37,40,43)` | 9,987 B | 199 | 617 | `2^19.80 = 2^18.10, 2^17.80, 2^17.68, 2^17.58` | 1,754 B |
| **100** | `(56,57,57,57)` | `(4,4,4)` | 206 | `(30,37,40,43)` | 9,987 B | 199 | 617 | `2^26.11 = 2^26.10, 2^17.80, 2^17.68, 2^17.58` | 1,753 B |
| **108** | `(56,56,57,57)` | `(4,4,4)` | 206 | `(30,37,40,43)` | 9,987 B | 199 | 617 | `2^27.25 = 2^26.59, 2^25.80, 2^17.68, 2^17.58` | 1,752 B |
| **116** | `(56,56,56,57)` | `(4,4,4)` | 206 | `(30,37,40,43)` | 9,987 B | 199 | 617 | `2^28.05 = 2^27.07, 2^26.28, 2^25.68, 2^17.58` | 1,751 B |
| **124** | `(56,56,56,56)` | `(4,4,4)` | 206 | `(30,37,40,43)` | 9,987 B | 199 | 617 | `2^28.71 = 2^27.57, 2^26.78, 2^26.18, 2^25.58` | 1,750 B |
| **132** | `(55,56,56,56)` | `(4,4,4)` | 222 | `(48,26,26,27)` | 10,000 B | 199 | — | `2^35.15 = 2^35.14, 2^27.50, 2^26.92, 2^26.25` | 1,749 B |
| **140** | `(56,56,55,55)` | `(3,4,5)` | 230 | `(28,29,30,28)` | 9,995 B | 198 | — | `2^41.27 = 2^41.18, 2^35.89, 2^36.42, 2^34.20` | 1,748 B |

---

## 4. Solver, Tooling & Security/Correctness Audit Findings

Every module in `implementation-app/` (`qsb2/`, `solver/`, `verifier/`, `tools/`, `explorer/`), `pqsb-lean/`, and `Paper/introspection-lean/` was audited line-by-line. Key findings are ranked by severity below.

### Summary Finding Register

| ID | Severity | Component / Location | Summary |
|---|---|---|---|
| **F-01** | **High** (Spec/Scanner Gap) | ``p2wsh_pins.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/p2wsh_pins.py`), ``scan.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/scan.py`) vs. ``Paper/introspection-pqsb.tex`` (`PQSB-main/Paper/introspection-pqsb.tex#L984-L1000`), ``PinsLevel91.lean`` (`PQSB-main/pqsb-lean/PQSB/PinsLevel91.lean`) | Paper Table 1 & `PinsLevel91.lean` specify `(N=110, h=8, k=4)` 91.42-bit SegWit (spent in mainnet block `978,653`), whereas `implementation-app/` replaced it with `(88, 8, 6)` levels `87` and `95` (not proven in Lean) and `scan.py` fails to recognize block `978,653`'s spend (reporting `"unknown"`). |
| **F-02** | **High** (Formal Gap) | ``pqsb-lean/README.md`` (`PQSB-main/pqsb-lean/README.md#L173-L202`), ``Paper/introspection-lean/README.md`` (`PQSB-main/Paper/introspection-lean/README.md#L85-L90`) | Zero proof of Bitcoin Script execution (`Lemma 2` stack soundness, unclamped list selections, `OP_CHECKMULTISIG`, `FindAndDelete`), no end-to-end composed theorem linking `theorem_five` / `Script.Construction.unforgeable` + `Proposition 1` + `pqsb-lean`, and runtime nonces (`locktime`/`sequence`) fall outside Theorem 2's uniform-nonce model (`rem:predictable`). |
| **F-03** | **Medium** (Correctness / Hang Risk) | ``qsb2/solver.py:186-209`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/solver.py#L186-L209`), ``solver/search.cu:1560`` (`PQSB-main/pqai-btc-everything/implementation-app/solver/search.cu#L1560`) | P2WSH `search()` runs up to `JOBS_A_RUN=32` sequence-number jobs with `--max-hits 1`. When the CUDA/Metal solver hits on job 0 and terminates remaining jobs, if `PinLock.try_tx` rejects that locktime (occurs ~4.8–5.3% of hits due to cutoff/pin collisions), `solver.py` jumps `first += group` instead of resuming at `lt + 1` or checking jobs `1..31`, silently skipping valid solutions, and lacks a `seq < 1 << 31` overflow check before `SEQ_NO_RELATIVE | seq`. |
| **F-04** | **Medium** (Integer Overflow) | ``solver/search.cu:984`` (`PQSB-main/pqai-btc-everything/implementation-app/solver/search.cu#L984`) | In `MODE_POOL` (mode 4), `load_job` only checks `job->gate_count > 0x100000000ULL`, omitting the `(uint64_t)d->g_start + job->gate_count > 0x100000000ULL` check present in modes 5 and 7 — enabling 32-bit `lock` wraparound on malformed binary job files. |
| **F-05** | **Medium** (Platform Breakage) | ``qsb2/legacy_four.py:350,425`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/legacy_four.py#L350`), `tests/run.py:468`, ``tools/pqsb_app.py`` (`PQSB-main/pqai-btc-everything/implementation-app/tools/pqsb_app.py`), ``tools/pqsb_cli.py`` (`PQSB-main/pqai-btc-everything/implementation-app/tools/pqsb_cli.py`), ``qsb2/solver.py:116-120`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/solver.py#L116-L120`), ``qsb2/check.py:11,36`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/check.py#L11`) | Hardcoded POSIX assumptions: `multiprocessing.get_context('fork')` crashes on Windows (`ValueError`); `pqsb_app.py`, `pqsb_cli.py`, and `check.py` look for `bitcoind`/`qsb_verify` without `.exe`; `solver.py` checks `/proc/cpuinfo` and `sysctl` (never detects SHA-NI on Windows); `os.open(..., 0o600)` does not lock Windows file ACLs on secret vaults; `pqsb_app.py:81` hardcodes `~/.config/pqsb/settings.json`. |
| **F-06** | **Medium** (Local App Token / DoS) | ``tools/pqsb_app.py:950-954,983`` (`PQSB-main/pqai-btc-everything/implementation-app/tools/pqsb_app.py`) | Browser dashboard opens `http://127.0.0.1:PORT/?t=TOKEN` without sending `Referrer-Policy: no-referrer`, risking `Referer` leakage of the session `TOKEN` if users click external links (e.g., mempool/explorer/broadcast pages). `do_POST` calls `rfile.read(n)` on `Content-Length` without a size cap (mitigated by `127.0.0.1` binding + `Host` allowlist + `X-Token` check). |
| **F-07** | **Medium** (Key & Runtime Safety) | ``qsb2/ecc.py:1-5`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/ecc.py#L1-L5`), ``qsb2/cli.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/cli.py`), ``docs/security.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/security.md`) | Secret scalars/openings and co-signing private keys are persisted in plaintext JSON (`lock.json`, `key.json`). Pure-Python `ecc.py` arithmetic is non-constant-time. Coin loss occurs permanently if `lock.json` is lost or spent twice (double-spend leaks extra openings, collapsing forgery resistance). |
| **F-08** | **Low** (Assertive Crash / Edge Case) | ``solver/cpu_wide.h:458-460,500-505`` (`PQSB-main/pqai-btc-everything/implementation-app/solver/cpu_wide.h`) | `wide_sub_takes` accepts `2 <= picks <= 7`, whereas `wide_sub_decide` calls `die()` unless `picks` is `3, 4, or 5` (safe in practice today because `load_subset` enforces `3..5` for mode 8 and mode 6 has `n_keys=0`). |
| **F-09** | **Low** (Unhandled Edge Cases) | ``qsb2/scan.py:261-262,595`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/scan.py`) | `scan.py:595` evaluates `self.tip_height() + 1`, raising `TypeError` if `rollback` drops below block 0 (`d['tip'] = None`); `scan.py:261` `pool.pop(d)` does not validate `d >= 0` on corrupted witness stacks before popping. |
| **F-10** | **Low** (Panic on Bad Input) | ``qsb2/rpc.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/rpc.py`), ``verifier/src/main.rs`` (`PQSB-main/pqai-btc-everything/implementation-app/verifier/src/main.rs`) | `rpc.batch()` indexes `out[r['id']]` without checking JSON-RPC response shape or bounds; `qsb_verify` Rust binary uses `.expect()` on stdin tokens/hex, panicking rather than exiting cleanly on malformed input. |
| **F-11** | **Low** (Race / Temp File) | ``qsb2/cli.py:51-53`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/cli.py`) | When updating an existing `lock.json` (`new=False`), `_write_secret` creates `.tmp` without `O_EXCL` before `os.replace` (whereas `new=True` properly uses `O_EXCL`). |
| **F-12** | **Info** (Dead Code & Leaks) | ``solver/search.cu`` (`PQSB-main/pqai-btc-everything/implementation-app/solver/search.cu`), `search.metal`, `shared.h` | Deprecated modes 5 and 6 remain compiled into `search.cu`/`search.metal` (`load_job`, kernels, `shared.h` structs), and static heap/device allocations (`tab`, `d_tab`, `d_seg`, `d_cut`, `wide.buckets`) are held until process exit. |
| **F-13** | **Info** (Unverified ARM SIMD) | ``solver/sha256_armv8.h`` (`PQSB-main/pqai-btc-everything/implementation-app/solver/sha256_armv8.h`), ``docs/opt-cpu.md:93,117`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/opt-cpu.md#L93`) | `sha256_compress_kw_x4` (ARMv8 SHA-256 4-way vector optimization for `search_armsha_cpu --lanes 1`) was only compiled by an `aarch64` compiler front-end and **never executed on physical ARM hardware**. |

### Additional Module Security Observations
- **Chain Scanner & Dual-Source Esplora Verification (``qsb2/esplora.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/esplora.py`)):** Strong defense-in-depth design when scanning without a local Bitcoin Core node. Cross-verifies tip agreement across independent explorers (`mempool.space`, `blockstream.info`), enforces minimum cumulative PoW (`MIN_WORK['main'] = 2**70`), recomputes header hashes down to checkpoint, validates BIP-34 coinbase height, checks block Merkle roots, ensures unique txids, validates the coinbase SegWit witness commitment (`6a24aa21a9ed`), and re-hashes raw predecessor transactions by txid. All tamper-rejection cases (altered block, mutated witness with identical txid, swapped prev-tx, differing explorer tips, regtest header on mainnet) passed cleanly in `tests/scan.py`.
- **Static Explorer Frontend (``explorer/index.html`` (`PQSB-main/pqai-btc-everything/implementation-app/explorer/index.html`)):** Strictly self-contained static HTML/JS with no external HTTP requests, verified by `tests/scan.py` (including HTML/CSS `src`/`href`/`url()` external-link audit on `explainer.html`).
- **Base58 / Script Parser (``qsb2/tx.py:168-177`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/tx.py#L168-L177`), ``qsb2/script.py:60-71`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/script.py#L60-L71`)):** `script_of_address` relies on `n.to_bytes(25, 'big')` after Base58 decode + double-SHA256 checksum; malformed Base58 lengths can raise `OverflowError` (`>25` bytes) or invalid characters raise `ValueError`, while leading zero-byte padding only verifies if the decoded checksum holds (P2PKH `0x00` version only). Safe for CLI address parsing, though strict prefix leading-`1` preservation is best practice.

---

## 5. Formal Verification Audit (`pqsb-lean` & `introspection-lean`)

Both Lean 4 projects compile against **Lean 4.36.0** (`lean-toolchain`). Independent static scans across **every `.lean` file** confirmed **zero occurrences** of `sorry`, custom `axiom`, `admit` (the 3 regex hits were English prose in docstrings: `Lemma1.lean:355`, `RowClient.lean:130`, `Step3.lean:7`), `unsafe`, `implemented_by`, `opaque`, `native_decide`, `lcProof`, `csimp`, or `extern`.

| Repository | Files | Lines | `theorem` Decls | Dependencies & Proof Scope |
|---|---:|---:|---:|---|
| ``pqsb-lean/`` (`PQSB-main/pqsb-lean/README.md`) | 21 | 7,056 | 359 | Mathlib `v4.36.0`. README notes `20` files / `6,915` lines / `349` theorems (measured before adding ``PinsLevel91.lean`` (`PQSB-main/pqsb-lean/PQSB/PinsLevel91.lean`), `128` lines). Covers `Work`, `Distance`, `ECDSA`, `Lemma1` (`lemma1_secp`), `Counting`, `Packing`, `Shared`, `Alpha`, `Search` (`Strategy.search_bound`), `Legacy`, `DER`, `Params`, `Resources`, `Simulate` (`Proposition 3`), `Pins`, `PinsAlpha`, `PinsParams`, `PinsResources`, `PinsLevel91`, `Toy`. Verified using `leanchecker` per README. |
| ``Paper/introspection-lean/`` (`PQSB-main/Paper/introspection-lean/README.md`) | 57 | 8,375 | 326 | VCVio (pinned commit `341b29d92a73002b3593a9ef34f0ad1cbd6126d1`). Audited in ``Audit.lean`` (`PQSB-main/Paper/introspection-lean/Audit.lean`) (`propext`, `Classical.choice`, `Quot.sound` only). Proves `TheoremFive.lean` (`Introspection.theorem_five`, Theorem 1), `Retry/Corollary.lean` (`Retry.corollary_one`, `corollary_one_uniform`), `Malleable/CommitReveal` (`Proposition 1` for plain hashes), and `Script/Main.lean` (`Script.Construction.unforgeable`, Theorem 2). |

### Exact Boundaries of Formal Guarantees
1. **No Formal Bitcoin Script Interpreter:** Neither Lean repository proves that the emitted Bitcoin Script opcodes enforce the modeled mathematical relations (`Lemma 2` in Paper Appendix D.3 and Appendix C's pin/pool selection argument remain informal arguments validated by exhaustive model/`libbitcoinconsensus` fuzz tests).
2. **Assumed Curve & Primality Hypotheses (`CurveData`):** `pqsb-lean` parameterizes secp256k1 via `CurveData` (primality of `q`, `xcoord` fiber bounds, and `secpR = X((q+1)/2 * G)`, with `R + R = G` verified outside Lean). Noticeable positive property: **ECDLP hardness is never assumed anywhere**.
3. **Theorem 2 Restrictions:** `Script.Construction.unforgeable` is proved for a capped retry count `T >= 1` (`epsilon_hid = 0`, covering PQSB but not PQB), where all-rounds-fail contributes `Adv_base(B_2)`, whereas the paper models an uncapped signer.
4. **Uncomposed Components & Excluded Parameters:** Theorem 2, Proposition 1 (without hash chains), and `pqsb-lean` counting bounds have not yet been glued into one monolithic Lean theorem; equal-subset reuse loss beyond `1.07` (Proposition 3 note), empirical `0.952`/`0.947` SegWit kept fractions, `Legacy` `2^28.712` Poisson approximations (`m ~ 7e7`), and SegWit `(88, 8, 6)` levels `87` and `95` remain unformalized in Lean.

---

## 6. Complete Verified Benchmarks Compendium

All benchmark figures below preserve the repository's strict distinction between **[measured]** empirical hardware runs, **[estimate]** values (`E[Q] / rate`), and **[paper]** projections.

### 6.1 Summary Cross-Hardware Matrix (Optimised `implementation-app/` Solvers vs. Baseline)

Verified directly from ``BENCHMARKS.md`` (`PQSB-main/pqai-btc-everything/BENCHMARKS.md`), ``implementation-app/README.md`` (`PQSB-main/pqai-btc-everything/implementation-app/README.md`), ``qsb2/estimates.py`` (`PQSB-main/pqai-btc-everything/implementation-app/qsb2/estimates.py`), and `py -3.12 -m qsb2 count`:

#### Optimised Component Trial Rates (`implementation-app/` **[measured]**)

| Platform & Solver Binary | SegWit Mode 4 | Legacy Mode 7 (Nonce) | Legacy Mode 8 (Subsets 1, 2, 3) | Measurement Basis |
|---|---:|---:|---:|---|
| **RTX 5090** (CUDA 12.9 `search`, WSL2, driver 610.88) | **4.05 G/s** *(was 3.36 G/s)* | **4.34 G/s** *(was 3.67 G/s)* | **624 / 580 / 582 M/s** (`2^21` batch) <br> **730 / 663 / 659 M/s** (`2^24` batch) | ``docs/opt-cuda.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/opt-cuda.md#L35-L45`) |
| **Apple M3 10-core GPU** (`search_metal`, macOS 15.6.1, faster build) | **51.2 M/s** (L72 `2^30`) <br> **51.6 M/s** (L80 pins) | **53.3 M/s** *(was 34.1 M/s)* | **12.1 / 12.0 / 11.8 M/s** *(stops earlier after hit)* | ``BENCHMARKS.md`` (`PQSB-main/pqai-btc-everything/BENCHMARKS.md#L53-L56`), ``docs/bench-macbook-metal.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/bench-macbook-metal.md#L176-L183`) |
| **4 x86-64 Xeon vCPUs** (`search_shani_cpu`, 2.1 GHz, AVX-512 + SHA-NI) | **42.1 M/s** (L64) | **33.4 M/s** (L124) <br> **39.9 M/s** (L140) | **7.19 / 6.61 / 6.59 M/s** (L124) <br> **6.12 M/s** (L140 C3) | ``docs/opt-cpu.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/opt-cpu.md#L35-L44`) |
| **4 x86-64 Xeon vCPUs** (`search_cpu`, 16-lane AVX-512, no SHA-NI) | **37.3 M/s** (L64) | **33.1 M/s** (L124) | **5.92 / 5.69 / 5.68 M/s** (L124) | ``docs/opt-cpu.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/opt-cpu.md#L47-L54`) |
| **Apple M3 8 CPU Cores** (`search_armsha_cpu`, measured **before** `cpu_wide.h`) | **15.3–15.9 M/s** (~17 M/s) | **15.2–15.7 M/s** (longer runs) | **4.46–4.58 / 4.33–4.42 / 4.32–4.33 M/s** | ``docs/bench-macbook-metal.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/bench-macbook-metal.md#L195-L200`) |
| **Apple M3 8 CPU Cores** (Python multiprocessing, 8 procs) | — | **2.18 M/s** (0.48–0.49 1-proc) | **1.95 / 1.80 / 1.70 M/s** | ``benchmarks/macbook-m3-metal.md`` (`PQSB-main/pqai-btc-everything/benchmarks/macbook-m3-metal.md#L59-L65`) |
| **4 x86-64 Cores** (Python multiprocessing, 4 procs, post-host-opt) | **0.54–0.75 M/s** (1-proc SegWit) | **1.96–2.55 M/s** (2.50–2.52 batch) | **1.40–1.55 / 1.54–1.71 / 1.27–1.47 M/s** | ``docs/opt-host.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/opt-host.md#L88-L100`) |

#### Expected Signing Time Across All Levels (`[estimate]` at Optimised Rates, `qsb2 count`)

| Mode / Level | Forgery Target | Expected Signer Trials | RTX 5090 (CUDA) | Apple M3 GPU (Metal) | 4 x86 Cores (AVX-512+SHA-NI) | RTX 5090 Rental Cost (`\$0.69/hr`, Paper Fig. 1) |
|---|---|---:|---:|---:|---:|---:|
| **SegWit 64** *(pins)* | `2^-64.09` | `2^15.79` | < 1 s *(14.0 us)* | < 1 s | < 1 s | `\$2.68e-9` |
| **SegWit 72** *(pins)* | `2^-72.09` | `2^23.79` | < 1 s *(3.58 ms)* | < 1 s | < 1 s | `\$6.85e-7` |
| **SegWit 80** *(pins)* | `2^-80.09` | `2^31.79` | < 1 s *(0.916 s)* | 72–73 s | 88 s | `\$0.000175` |
| **SegWit 87** *(6 pins)* | `2^-87.00` | `2^37.79` | 59 s | 77 min | 94 min | — |
| **SegWit 88** *(pins)* | `2^-88.09` | `2^39.79` | 4 min *(3.9 min / 234 s)* | 5.2 h *(5.1 h)* | 6.3 h | `\$0.0449` |
| **SegWit 91.42** *(Paper only)* | `2^-91.42` | `2^42.64` | 28 min | 36.9 h | — | ~`\$0.32` |
| **SegWit 95** *(6 pins)* | `2^-95.00` | `2^45.79` | 4.2 h | 14 days | 17 days | — |
| **SegWit 96.09** *(Paper Fig. 1)* | `2^-96.09` | `2^47.79` | 16.7–17.7 h *(60,002 s opt)* | 55 days *(pre-opt `3.83/51.6` ratios)* | — | `\$11.50` |
| **Legacy 92** | `2^-92.00` | `2^19.80` | < 1 s *(1.13 ms)* | < 1 s | < 1 s | `\$2.17e-7` |
| **Legacy 100** | `2^-100.00` | `2^26.11` | < 1 s *(17.6 ms)* | 1 s | 2 s | `\$3.37e-6` |
| **Legacy 108** | `2^-108.00` | `2^27.25` | < 1 s *(117 ms)* | 7 s | 11 s | `\$2.24e-5` |
| **Legacy 116** | `2^-116.00` | `2^28.05` | < 1 s *(257 ms)* | 14 s | 24 s | `\$4.93e-5` |
| **Legacy 124** *(K=206)* | `2^-124.00` | `2^28.71` | < 1 s *(447 ms)* | 24 s | 41 s | `\$8.57e-5` |
| **Legacy 132** *(K=222)* | `2^-132.00` | `2^35.15` | 9 s *(9.37 s)* | 12 min | 20 min | `\$0.00180` |
| **Legacy 140** *(K=230)* | `2^-140.00` | `2^41.27` | 14 min *(848 s)* | 17.0 h | 28 h | `\$0.1625` |

---

### 6.2 NVIDIA RTX 5090 CUDA Detailed Benchmarks & Optimisations (``docs/opt-cuda.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/opt-cuda.md`), ``benchmarks/rtx5090.md`` (`PQSB-main/pqai-btc-everything/benchmarks/rtx5090.md`))

#### RTX 5090 Pre-Opt vs. Post-Opt Throughput (`nvcc 12.9.86`, no `-arch`, PTX JIT ~10% faster than `-arch=sm_120`)
- Empty driver JIT cache cold start: `4.2 s`; warm start: `0.19 s` (`0.155 s` CUDA context creation).
- **Optimisation commit breakdown (`docs/opt-cuda.md:101-121`):**
  1. **Remove 16 KB/thread stack limit:** largest frame (`mode 4`) is `672` B (under default `1` KB); startup drops `0.245 s -> 0.19 s`.
  2. **Mode 8 Warp Tiling (`launch_tiles`):** Threads in a warp share deletion `t - 3` and vary last deletion uniformly in tiles, reading constant-block `K + W` from shared table (`+2%`). Eliminates warp divergence (`0.63` utilization before). **`2^24` launches:** `0.50–0.51 G/s -> 0.67–0.74 G/s`; **`2^21` launches:** `0.45 G/s -> 0.54 G/s`.
  3. **Precompute second block `K + W` on host (modes 4 & 7):** When nonce fits in first SHA-256 block, second block is constant. Mode 4: `3.46–3.59 G/s -> 3.96–3.97 G/s`; Mode 7: `3.87 G/s -> 4.52 G/s`.
  4. **64-bit top-word early filter (mode 4):** Screens up to 6 targets near difference before full limb subtraction. `2^35` tries time: `8.97–8.99 s -> 8.30–8.32 s`.
  5. **64-bit top-word early filter (modes 7 & 8):** Mode 7 `4.34 G/s -> 4.43–4.47 G/s`; Mode 8 C1 `0.726 G/s -> 0.735–0.741 G/s`.
  6. **Overlap edge runs on second CUDA stream (mode 8):** Hides boundary serial tail behind tile kernel. `2^30` tries (`2^21` batch): `2.07–2.09 s -> 1.74–1.75 s`; (`2^24` batch): `1.50–1.51 s -> 1.45–1.49 s`.
- **Whole Level-124 Spend Latency Breakdown (30 paired outpoints, no node, mean seconds per spend):**
  - Whole search: `2.54 s -> 2.02 s`
  - GPU kernel time (`DONE` records): `0.84 s -> 0.56 s`
  - Process/CUDA context startup & job loading: `1.61 s -> 1.36 s` (`6.87 -> 6.73` starts/spend @ `0.235 -> 0.202 s/start`)
  - Python job building `0.078 s`, file I/O `0.001 s`, hit checking `0.001 s`, setup `0.006 s`, rest `0.004 s`.
  - Residual bottleneck: **67% of total wall time (`1.36 / 2.02 s`) is cold process + CUDA context restarts**.

#### Complete Measured Regtest & Real-Parameter Runs on RTX 5090 (`[measured]`, Bitcoin Core 28.1)
1. **Legacy PQSB Level 124 (`D=(56,56,56,56)`, `t=(4,4,4)`):**
   - **30-spend batch (`benchmarks/rtx5090.md:52-54`, pre-opt CUDA):** All 30 mined & accepted (`libbitcoinconsensus` + model, `1 sat` less refused). Mean solver search **`0.76 s`** (median **`0.60 s`**, range `0.4–2.2 s`), mean total search **`2.36 s`**, mean **`2^28.78` trials** (vs. `2^28.71` expected), average **`2.23` nonces** tried.
   - **3 detailed regtest spends:** `(0.6 s / 2.1 s total, 2^28.46, 2 nonces, 1,748 B, 9c1b91d6...)`, `(0.4 s / 1.4 s, 2^27.81, 1 nonce, 1,744 B, 8252e75f...)`, `(2.5 s / 7.2 s, 2^30.50, 7 nonces, 1,743 B, 2c2d625a...)`.
   - **5 post-opt regtest demo runs (`--D 58`, `2^11.8` trials, `docs/opt-cuda.md:80-86`):** `3,582–8,802` tries, `1.1–1.2 s` search (dominated by startup), `3.85–3.92 s` full command.
2. **Legacy PQSB Level 132 (`D=(55,56,56,56)`):** 3 runs on regtest (`benchmarks/rtx5090.md:48-50`):
   - Run 1: **`19.5 s`** solver (`27.6 s` total), `76,021,543,098` nonce + `273.6M/284.9M/50.8M` subset = `2^36.16` tries, `5` nonces, `1,745 B` (`648c607e...`).
   - Run 2: **`7.6 s`** solver (`10.9 s` total), `29,756,186,037` nonce + `42.2M/147.3M/45.4M` subset = `2^34.80` tries, `2` nonces, `1,748 B` (`62655f56...`).
   - Run 3: **`10.7 s`** solver (`16.7 s` total), `38,411,926,069` nonce + `340.0M/31.5M/232.3M` subset = `2^35.18` tries, `5` nonces, `1,745 B` (`f16f48a9...`).
   - **Mean:** **`12.6 s`** solver, **`18.4 s`** wall-clock search.
3. **SegWit PQSB (Pinned, Level 80 & 88, ``docs/pins.md:108-135`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/pins.md#L108-L135`)):**
   - **5 documented Level 80 regtest spends (`1,060 vB`, `51` witness items):** `0.53 s` (`2^30.75`, `3.7 s` cmd, `bf62db8e...`), `0.09 s` (`2^27.32`, `3.0 s` cmd, `e2dbe87f...`), `0.55 s` (`2^30.89`, `3.4 s` cmd, `9a4c82e4...`), `0.10 s` (`2^27.81`, `3.0 s` cmd, `376110e5...`), `0.21 s` (`2^29.29`, `3.1 s` cmd, `3791c281...`). Mean = **`0.30 s`**, median = **`0.21 s`**.
   - **5 earlier Level 80 spends (no txid retained):** `8.15B` (`2^32.92`), `5.03B` (`2^32.23`), `3.66B` (`2^31.77`), `218M` (`2^27.70`), `1.90B` (`2^30.82`) tries; `0.11–2.21 s` solver (`3.1–5.4 s` cmd). Overall 10-run mean = `2^31.15` tries; 4 of 11 total attempts had a rejected hit dropped by Python due to pin/arrangement cutoff.
   - **Post-opt Level 80 runs (`p2wsh demo --level 80 --real`, actually running pre-pin/unpinned or real lengths? Note `docs/opt-cuda.md:88-95`):** 3 runs hitting `4.09, 4.05, 3.99 G/s` (`2^38.8` / `118 s`, `2^39.2` / `158 s`, `2^36.7` / `28 s`; failing `1 sat` less at byte `2023`, which corresponds to unpinned `2,205` B script vs `1,818` in pinned `1,985` B).
   - **Unpinned Level 80 regtest spends (`90` coms, `2,205` B, `1,129–1,130 vB`, ``docs/p2wsh.md:149-153`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/p2wsh.md#L149-L153`)):** `291 s` (earlier solver, `3.11 G/s`, `2^39.72`), `30 s` (`3.55 G/s`, `2^36.63`), `46 s` (`3.62 G/s`, `2^37.28`).
   - **Level 88 Regtest (`pins.md:115`):** `628,038,303,744` tries (`2^39.19`), **`168.0 s`** solver (`183.4 s` cmd, `3.74 G/s`), `a7375bf0...`.

---

### 6.3 Apple M3 (10-Core GPU Metal & 8 CPU Cores) Benchmarks (``docs/bench-macbook-metal.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/bench-macbook-metal.md`), ``benchmarks/macbook-m3-metal-main.md`` (`PQSB-main/pqai-btc-everything/benchmarks/macbook-m3-metal-main.md`))

Tested on **MacBook Pro 14-inch (`Mac15,3`, Nov 2023)**, Apple M3 (`4P + 4E` CPU, `10`-core Metal 3 GPU, `8 GB` RAM, macOS `15.6.1`, Apple clang `14.0.3`, mains power, no Xcode — runtime Metal compilation).

- **Metal Optimization Progression (`implementation-app/` before -> faster build):**
  - Precompute 2nd-block `K + W` on host (`metal_shim.h`): Mode 7 `33.4 -> 51.4 M/s`; Mode 4 (L68) `39.2 -> 49.2 M/s`.
  - Two 16-word arrays instead of 32-word schedule array in registers: Mode 7 `51.4 -> 51.9 M/s`.
  - Threadgroup size `32` instead of `256` (`QSB_METAL_GROUP`): Mode 4 `49.3 -> 49.7–50.0 M/s`; Mode 7 `51.0–51.9 -> 52.8–52.9 M/s`; Mode 8 `11.6–11.8 -> 12.0 M/s`.
  - Double-buffered lookahead subset launch (`metal_runtime.mm` prefetches next `2^21` chunk while current finishes): Keeps `11.7–12.1 M/s` while cutting batch-tail latency `4×` (L92 hit time: `1.6 s -> 0.39 s` subset; `0.50 s -> 0.08 s` nonce).
  - Launch size sweep (Mode 8 `--run`): `16: 9.6`, `32: 11.1`, **`64: 11.6` (default)**, `128: 11.6`, `256: 11.1 M/s`.
- **Measured M3 Regtest Spends (`implementation-app/`):**
  - **Legacy Level 124 (5 runs, pre-opt Metal):** `23.0 s`, `16.5 s`, `10.1 s`, `14.0 s`, `19.9 s` -> **mean `16.7 s`** (`17.1 s` total), **`2^28.05`** avg trials (fast 1-in-10 random sample vs `2^28.71` expected; scaled to faster Metal build: `8.8–21.4 s`, mean `14.4 s`).
  - **Legacy Level 124 (5 runs, faster Metal build, ``docs/bench-macbook-metal.md:214-220`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/bench-macbook-metal.md#L214-L220`)):** `22.7 s` (`28.1 s` total, `2^28.72`), `21.7 s` (`27.6 s`, `2^28.78`), `45.3 s` (`50.8 s`, `2^29.54`), `5.7 s` (`11.2 s`, `2^26.70`), `12.0 s` (`17.4 s`, `2^28.32`) -> **mean `21.5 s`**, **`2^28.67` trials**.
  - **Legacy Level 132 (1 lucky run):** `43.6 s` (`44.0 s` total, `2^30.34` tries, vs `~12 min` expected at faster build).
  - **SegWit Unpinned Levels 64 & 68 (5 runs each, pre-opt Metal):** L64 (`0.43–0.88 s`, `< 1 s`); L68 (`0.84–2.50 s`), combined rate `39.2 M/s`. **Level 72 (3 runs on faster Metal):** `9 s` (`15.4 s` cmd), `42 s` (`47.6 s` cmd), `43 s` (`48.8 s` cmd).
  - **SegWit Pinned Level 80 (7 runs total, `docs/pins.md:154-184`):** 5 runs before opt (`0.44, 116.54, 5.41, 17.20, 119.82 s` @ `40.0 M/s`), **2 runs on faster Metal build**: **`77.92 s`** (`51.4 M/s`, `2^31.90`, `83.3 s` cmd, `345d41ba...`) and **`75.37 s`** (`51.9 M/s`, `2^31.86`, `80.5 s` cmd, `51f6464d...`) -> **`51.6 M/s`**, `~78×` slower than RTX 5090.
- **Note on Biased Earlier Snapshot (`benchmarks/macbook-m3-metal.md`):** Recorded `33.67 M/s` nonce and `11.43/11.41/11.52 M/s` subset rates (`implementation-metal/`), and selectively printed the fastest 4 of 8 runs (`14.9, 22.1, 25.1, 29.3 s`; mean `22.9 s`). Do not mix with `implementation-app/` figures.

---

### 6.4 CPU Wide-Vector SIMD, SHA-NI & Python Host Benchmarks (``docs/opt-cpu.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/opt-cpu.md`), ``docs/opt-host.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/opt-host.md`), ``solver/README.md`` (`PQSB-main/pqai-btc-everything/implementation-app/solver/README.md`))

#### x86-64 Wide-Vector Solver Width Scaling (4 Xeon vCPUs @ 2.1 GHz, medians in M/s **[measured]**)

| Solver & Width Flag (`--threads 4`) | Mode 7 (L124 Nonce) | Mode 8 (L124 Subset C1) | Mode 4 (L64 Locktime) | Improvement vs. Legacy `--lanes 0` |
|---|---:|---:|---:|---|
| `search_cpu --lanes 0` *(before `cpu_wide.h`)* | 2.07 M/s | 0.463 M/s | 2.41 M/s | 1.0× |
| `search_cpu --lanes 1` *(scalar C fallback)* | 3.23 M/s | 0.61 M/s | 3.98 M/s | 1.3–1.65× |
| `search_cpu --lanes 4` *(SSE2 / 4-lane vector)* | 4.53 M/s | 1.38 M/s | 5.42 M/s | 2.2–3.0× |
| `search_shani_cpu --lanes 0` *(1-lane SHA-NI old)* | 5.84 M/s | 1.60 M/s | 6.25 M/s | 2.6–3.5× |
| `search_shani_cpu --lanes 1` *(SHA-NI + `x4` shared blk)* | 10.2 M/s | 3.05 M/s | 12.1 M/s | 5.0–6.6× |
| `search_cpu --lanes 8` *(AVX2)* | 11.4 M/s | 2.60 M/s | 13.6 M/s | 5.5–5.6× |
| `search_cpu` default (`16`-lane AVX-512) | **33.1 M/s** | **5.92 M/s** | **37.3 M/s** | **13–16×** |
| `search_shani_cpu` default (`16`-lane AVX-512 + SHA-NI tail) | **33.4 M/s** | **7.19 M/s** | **42.1 M/s** | *(Note: C2 `6.61`, C3 `6.59`; L140 N `39.9`, C3 `6.12`)* |

- **Additional CPU Real-Length Regtest/Model Spends:**
  - `search_shani_cpu` (4 Xeon vCPUs): **Legacy L124** solved in **`54 s`** (`2^29.0` tries, model-checked); **SegWit L68** solved in **`1.8 s`** (`2^26.2` tries).
  - Unpinned **SegWit L80** (`pins.md:85-89`, 4 cloud vCPUs, real lengths, `1,060 vB`, `120` arrangements): `2.77B` tries (`58 s`), `2.33B` tries (`51 s`), `1.15B` tries (`27 s`).
  - Older CPU unpinned spends (`docs/p2wsh.md:48-49`): L68 `27.3M` tries in `19 s`; L72 `355.4M` tries in `304 s`.
  - Earlier Linux 4-core **pure Python** lucky L124 run (`BENCHMARKS.md:34`): `97.4 s` (`2^26.5` tries).

#### Host-Side Python Optimizations (`qsb2/`, 4 Xeon vCPUs, `docs/opt-host.md`)
- **`ecc.py` Jacobian + Fixed-Base Table (`_G_TABLE`):** `k * G` dropped from **`5.8 ms` -> `0.28 ms`** (`20.7×`); ECDSA verify dropped from **`14.6 ms` -> `1.1 ms`** (`13.3×`).
- **End-to-End Non-Solver Overhead (`legacy spend` L92):** Cut **`0.843 s` -> `0.158 s`** (lock gen `24->4 ms`, job writes `100->41 ms`, scriptSig `314->38 ms`, model `348->45 ms`, libbitcoinconsensus check `5 ms`); full CLI command dropped `1.53 s -> 0.64 s`.
- **SegWit L64 Host Overhead (`p2wsh spend`):** Cut **`0.78 s` -> `0.12 s`** (`items_ok` `119->6 ms`, witness build `125->6 ms`, model `474->64 ms`); `tests/run.py` duration fell `84 s -> 16–22 s`.
- **Pure-Python Search Rate Gains:** Legacy nonce `1.05–1.07 M/s -> 2.50–2.52 M/s` (batch mode, 4 procs); Legacy subsets `0.85–1.12 M/s -> 1.27–1.71 M/s`; SegWit single-process `50.4k–54.6k -> 543k–749k` tries/s (`10–14×`).

---

### 6.5 Paper RTX 4090 Baseline, Comparison vs. QSB/PQB & Alternate Parameterizations (``extrapolation.txt`` (`PQSB-main/pqai-btc-everything/benchmarks/extrapolation.txt`), ``Paper/introspection-pqsb.tex`` (`PQSB-main/Paper/introspection-pqsb.tex`))

1. **Speedup Over Prior Work (`Paper §1`, line 105):**
   - **QSB** (`~118`-bit classical mainnet demo): **`3,100` GPU-hours**.
   - **PQB** (`128`-bit classical target): **`8` RTX 4090-hours** expected.
   - **PQSB-legacy (`124`-bit):** `2.36 s` wall-clock on 1 RTX 5090 (`0.76 s` solver mean); **`17.1 s`** mean (`16.7 s` solver) on an **Apple M3 laptop GPU** — **`~650,000×` faster than QSB** and **`~1,700×` faster than PQB**.
2. **Legacy Alternate Parameterizations & RTX 4090 Transfer Model (`R_0=1.0365e9`, `R_S=0.7536e9` -> `R in [0.188e9, 0.754e9]`, `app:performance`):**
   - **L124 (`K=206`, `9,987 B`):** `2^28.71` trials -> Paper RTX 4090 `0.7–1.7 s` | RTX 5090 `0.45 s` (opt) | M3 Metal `24 s` (opt) | M3 Python 8-core `4 min`. *(Average of `2.766` slot-0 successes needed per completed signature due to `theta_1..3 ~ (0.714, 0.713, 0.710)`).*
   - **L124 (`K=157`, `6,998 B`):** `2^34.32` trials -> Paper RTX 4090 `39–55 s` | RTX 5090 `10.4–12 s` | M3 Metal `11–14 min` | M3 Python `2.8 h`.
   - **L124 (`K=110`, `4,992 B`):** `2^42.40` trials -> Paper RTX 4090 `3.1–3.3 h` | RTX 5090 `27–31 min` | M3 Metal `34–51 h` | M3 Python `31 days`.
   - **L132 Main (`(4,4,4)`, `K=222`, `10,000 B`):** `2^35.15` trials -> Paper RTX 4090 `73–75 s` | RTX 5090 `9.4 s` | M3 Metal `12–19 min` | M3 Python `4.9 h`.
   - **L132 Alt (`(3,4,5)`, `K=220`, `10,000 B`):** `2^34.87` trials -> Paper RTX 4090 `53–101 s` | RTX 5090 `27.5–32 s` | M3 Metal `23–27 min` | M3 Python `4.4 h`.
   - **L140 (`(3,4,5)`, `K=230`, `9,995 B`):** `2^41.27` trials (`(theta_1..3) ~ (0.0266, 0.00584, 0.200)`) -> Paper RTX 4090 `84–95 min` | RTX 5090 `14.1–16 min` (`Q = 2.485T` nonce, `63.7B / 92.1B / 19.7B` subsets) | M3 Metal `17.0–24.7 h` | M3 Python `14 days`.
3. **Why RTX 5090 Beats Paper's RTX 4090 Projection by `5–7×` (`BENCHMARKS.md:123-127`):** Paper conservatively assumed `~0.52 G/s` for nonce double-digest hashing (`2*Q_0 / R_0`), whereas `implementation-app/` hashes only trailing blocks after preimage cuts, achieving `3.77–4.34 G/s` (pre/post-opt CUDA) — dramatically speeding up nonce-heavy L132/L140 levels.
4. **Transaction Fees & Economics (`Paper §§8.2–8.3`):**
   - *Illustrative Fee (`2.3 sat/vB`, w/ 32-byte `OP_RETURN` nonce):* SegWit P2WSH output (`43` B) `99 sats`, spend (`1,103 vB`) `2,537 sats` (real `locktime`/`sequence` spends shrink to `1,060 vB`); Legacy output (`9,998` B bare) `22,996 sats`, spend (`1,795 vB`) `4,129 sats` (real spend `1,749 B`).
   - *Classical Mining Opportunity Cost (`2^79.04` header hashes/block @ `3.125 BTC`):* Expected SegWit forgery at `91` bits costs `~10,600` network-blocks (`~33,000 BTC`), at `88` bits `~1,060` blocks (`~3,300 BTC`), and at Legacy `124` bits `~2^46` blocks (`>1` billion years of network hashrate).
   - *Quantum Threats (`Grover vs. Shor`):* Secp256k1 ECDLP requires `~2^37` Toffoli gates on `2,330` logical qubits (Shor). PQSB forces sequential Grover depth of `~2^46` evaluations (SegWit `91`), `~2^62` (Legacy `124`), or `~2^75` at rest (NIST Category 1 comparison: AES-128 = `2^143` classical / `2^170` quantum `MAXDEPTH`-adjusted gates).

---

### 6.6 Bitcoin Mainnet On-Chain Deployment Ledger (``implementation-app/mainnet/`` (`PQSB-main/pqai-btc-everything/implementation-app/mainnet/pins-88-1-spend.hex`), ``docs/mainnet.md`` (`PQSB-main/pqai-btc-everything/implementation-app/docs/mainnet.md`), ``Paper/references.bib`` (`PQSB-main/Paper/references.bib`))

Six mainnet spends (5 archived as `.hex` fixtures in `implementation-app/mainnet/`, 1 additional referenced in the paper and explorer) are documented:

| Variant / Level | Funding Block & Txid | Spend Block & Txid | Size / Weight | Fee (Rate) | Miner Pool | Fixture / Notes |
|---|---|---|---|---|---|---|
| **SegWit First-Gen** (88 coms, clamped, L80) | `978,243` <br> `eba4784c157f531ea4152defaaef7fbe6ec4aba9b136c256c39709f1612eea9d:6` (`40,000 sats`) | `978,245` <br> `9e663c2323a03d2f1aa9580739eeb1b0401c2fd8ee7ba8a5fefe806e8d478448` | `1,120 vB` (`4,477` W, `2,165` B script) | `4,488 sats` (`4.01 sat/vB`) | Foundry USA | `p2wsh-spend.hex`; `210 s` @ `1.66 G/s` RTX 5090 (`2^38.35`) |
| **SegWit First-Gen** (88 coms, clamped, L80) | `978,320` <br> `792a34aeb26ba66e170aef3d6289a0f28cc614500b680b41e650f682e125cd67:16` (`20,300 sats`) | `978,324` <br> `664cbbc55362fcd6bd5dda5ae4dea346a09c911b27593a64a68f9b925e8f01ac` | `1,120 vB` (`4,477` W, `2,165` B script) | `6,720 sats` (`6.0 sat/vB`) | SpiderPool | `p2wsh-2-spend.hex`; `95 s` solver (`104 s` total) @ `3.53 G/s` (`2^38.29`) |
| **SegWit Unpinned** (`90` coms, unclamped, L80) | `978,454` | `978,456` <br> `aa73b4816285c47069c989753a756c0afe24924a7140fd4456d8c1459e3bc8b7` | `1,130 vB` (`2,205` B script) | `3,400 sats` | Luxor | `p2wsh-80-spend.hex` (`tests/scan.py` checks `aa73b481...` fixture) |
| **SegWit Pinned** (`79` coms, `9` pos, `4` pins, **L88**) | `978,540` <br> `0f48e4ae9a71dc1848fe33c69057a09d33b640bb22e38e91bcf74565cc14266a:11` (`31,614 sats`) | `978,542` <br> `fa160ab0659890d7d6945f63fd84448b074f1592d476b4fed931254778cd57b4` | `1,060 vB` (`4,238` W, `1,985` B script, `120` arr) | `2,120 sats` (`2.00 sat/vB`) | F2Pool | `pins-88-1-spend.hex`; `147 s` solver (`159 s` total) on RTX 5090 (`2^39.07`) |
| **Legacy 4-Comp** (**L124**, bare nonstandard) | `978,535` <br> `7a7d29122b77a77e42b7f3f2f371ceb9d34dfcf071fdf61e899c2568793c1f21:0` (`66,428 sats`, fund tx `10,077 vB`, fee `30,231 sats`) | `978,560` <br> `ec6e77343c41b96a5bd141687aabf792ef4d2dd151bb6d439701372249b445f2` | `1,749 B` (`1,665` B scriptSig, `57` items, `9,987` B script) | `5,250 sats` (`3.0 sat/vB`) | MARA Pool | `legacy-124-1-spend.hex`; nonstandard mined directly by MARA Pool |
| **SegWit Pinned** (`110` coms, `8` pos, `4` pins, **L91.42**) | *(Paper ref only; no `.hex` fixture in `mainnet/`)* | `978,653` <br> `d3bbe66...` *(Paper ref `pqsb-segwit-mainnet-91`)* | `1,173 vB` (`4,690` W, `45` witness items, `2,629` B script) | — | — | `~30 min` RTX 5090 solver (`Paper §8.1`); **omitted in `implementation-app/`** |

---

## 7. Local Test Execution & Verification Results

All automated test scripts and CLI verifications in `pqai-btc-everything/implementation-app/` were executed during this audit in both native Windows and WSL2 (Linux) without modifying any source files. Because neither `solver/` (`gcc`/`nvcc`/`metal`) nor `verifier/` (`cargo` / `libbitcoinconsensus`) was compiled in this checkout, C++/GPU solver differential checks, Rust `libbitcoinconsensus` checks, and live `bitcoind` regtest runs were skipped or not exercised natively.

| Check / Test Suite | Environment | Outcome | Observed Coverage & Exact Failures / Skips |
|---|---|---|---|
| `py -3.12 -m qsb2 count` | Windows (Python 3.12.2) | **Pass (Exit 0)** | Printed SegWit pinned levels `64, 72, 80, 87, 88, 95` and Legacy levels `92..140` with expected trial counts, script bytes, op counts, and RTX 5090 / M3 estimates. |
| `py -3.12 -m qsb2 check-mainnet` | Windows (Python 3.12.2) | **Pass (Exit 0)** | Rebuilt scripts and passed Python model + P2WSH relay checks for both first-gen mainnet spends (`9e663c...`, `664cbbc...`). Skipped `verifier/ not built`. |
| `py -3.12 tests\pins.py` | Windows (Python 3.12.2) | **Pass (Exit 0)** | **`0 failed`** (`the consensus library was not built, so only the model judged`). Verified levels `64..95`, `60` arrangement-count pools, `17,640` script-vs-model exhaustive tries, `6,000` fuzzed damaged witnesses (`0 taken`), full test-limit lock, mainnet L88 `pins-88-1` fixture, and P2WSH/Legacy size bounds. |
| `py -3.12 tests\scan.py --no-regtest` | Windows (Python 3.12.2) | **Pass (Exit 0)** | **`0 failed, 0 skipped`** (`verifier/ not built: the consensus check was not run`). Verified all 5 mainnet fixtures, negative non-PQSB scripts, reorg/rollback state checks, dual-source Esplora PoW/Merkle/witness-commitment tamper rejection, `pqsb_app.py` Explorer tab embedding, and offline `explainer.html`. |
| `py -3.12 tests\run.py` | Windows (Python 3.12.2) | **Fail (Exit 1)** | Passed `basics`, `curve`, `figures`, `mainnet`, `p2wsh_spends`, `legacy_fundtx_key`, `legacy_default_solver`, `p2wsh_levels`, and first 6 checks of `legacy_four_spends`, then **crashed at `qsb2/legacy_four.py:350`** with `ValueError: cannot find context for 'fork'`. |
| `python3 tests/run.py` | WSL2 Linux (Python 3.14.4) | **Pass (Exit 0)** | **`0 failed, 8 skipped`** (skips: `verifier/ not built` [3 checks] and `solver/ not built` [5 checks]: P2WSH solver spend, mode 4 diff, mode 7/8 diff, legacy solver spend). Executed full `legacy_four_spends()` (all unclamped selector/scalar bounds across reps 1–3, cross-slot hash tampering, depth guard, wrong co-sig) + `legacy_mainnet()` (`legacy-124-1`). |
| `python3 tests/pins.py` | WSL2 Linux (Python 3.14.4) | **Pass (Exit 0)** | **`0 failed`** (`verifier/ not built`). Full pin, damaged-witness, and mainnet L88 verification passed identically to Windows. |
| `python3 tests/scan.py --no-regtest` | WSL2 Linux (Python 3.14.4) | **Pass (Exit 0)** | **`0 failed, 0 skipped`** (`verifier/ not built`). All mainnet classification, Esplora tamper, and Explorer tests passed. |

---

## 8. Remediation & Hardening Recommendations

1. **Reconcile Paper / Lean / Scanner Parameters (F-01):** Add the 91.42-bit `(N=110, h=8, k=4)` layout (`2,629` B) as a recognized classifier pattern in `qsb2/scan.py` (so mainnet block `978,653` validates instead of reporting `"unknown"`) and align `pqsb-lean` with `p2wsh_pins.py` levels `87` and `95` `(88, 8, 6)` alongside formalizing the `KEPT` filtering fraction.
2. **Fix Multi-Job `--max-hits 1` Drop Behavior & Sequence Overflow in `qsb2/solver.py` (F-03):** Instead of skipping all remaining `group` sequence jobs (`first += group`) when `PinLock.try_tx` rejects an arrangement/pin hit, resume within the hit job from `lt + 1` or re-run skipped subsequent jobs in `[first + job_idx + 1, first + group)` and enforce `seq < 1 << 31`.
3. **Add `g_start` Overflow Guard in `solver/search.cu:984` (F-04):** Enforce `(uint64_t)d->g_start + job->gate_count <= 0x100000000ULL` inside `MODE_POOL`'s `load_job` path to match modes 5 and 7 and prevent 32-bit locktime wraparound.
4. **Harden Windows & Cross-Platform Compatibility (F-05):** Replace `multiprocessing.get_context('fork')` with `'spawn'`/`get_context()` fallback cleanly passing picklable worker arguments, add `.exe` suffix resolution for `bitcoind` and `qsb_verify` on `os.name == 'nt'`, restrict Windows ACLs via `icacls`/DPAPI or explicit warning instead of `0o600`, and either implement Windows `IsProcessorFeaturePresent` SHA detection or deprecate `cpu_has_sha()` heuristics cleanly.
5. **Harden Localhost Web App & IPC Boundaries (F-06, F-10, F-11):** Add `Referrer-Policy: no-referrer` on tokenized `pqsb_app.py` HTTP responses (and clear `?t=TOKEN` from browser URL via `history.replaceState` after session cookie/header bootstrap), enforce a strict `Content-Length` upper bound in `do_POST`, use `O_EXCL` cleanly across temporary secret writes in `cli.py`, and return structured errors instead of panicking/indexing blindly in `rpc.py` and `verifier/src/main.rs`.
6. **Advance Formal Verification & Operational Wallet Security (F-02, F-07):** Prioritize mechanizing `Lemma 2` (Bitcoin Script stack execution semantics for `legacy_four` and `p2wsh_pins` including `FindAndDelete`) in Lean 4, compose `Theorem 2 + Proposition 1 + pqsb-lean` into one top-level artifact, encrypt `lock.json`/`key.json` at rest with user key derivation, and document/verify ARMv8 (`sha256_armv8.h`) on physical `aarch64` hardware before any real-value mainnet use beyond experimental sums.

---

*End of Audit & Benchmarks Report. All paths, symbol names, file counts, line numbers, test outputs, and benchmark numbers in this document were directly observed in the inspected files and test runs of `PQSB-main/PQSB-main`.*
