# FurlPay Q-SHIELD — Phase 06 Formal Verification Foundation & Gap Analysis

**Toolchain Verified:** `leanprover/lean4:v4.35.0` (`lake build` — 9 jobs succeeded, 0 warnings, 0 `sorry`)  
**Audited Theorems:** `27 / 27` (`100.0%` registered in [formal/invariant_registry/invariants.json](../../formal/invariant_registry/invariants.json) and `#print axioms` checked in [lean/Audit.lean](../../lean/Audit.lean))  
**Conformance Vectors Verified:** `4` canonical little-endian `WithdrawalIntent` wire framing vectors matching Lean, Rust, C++20, and Python bit-for-bit.

---

## 1. Epistemic Scope Rule: What Is Proven vs. Not Proven

> Following Phase 06 completion criteria strictly: **`27/27` zero-`sorry` Lean theorems represent an early verified foundation (canonical serialization framing, abstract combiners, state monotonicity, stack index bounds, and Merkle fold structure) — NOT formal verification of complete Bitcoin Script consensus semantics, `secp256k1` elliptic-curve arithmetic, hash-function cryptography, or code-level Rust equivalence.**

---

## 2. Inventory of Verified Lean `4.35.0` Theorems (`27 / 27`)

Verified directly via `elan run leanprover/lean4:v4.35.0 lake env lean Audit.lean` and [verify_conformance.py](../../formal/lean_rust_conformance/verify_conformance.py):

| Module | Theorem Count | Axioms Used (Verified) | Mathematical Property Formally Proven |
|---|---:|---|---|
| [QShield.DomainSeparation](../../lean/QShield/DomainSeparation.lean) | 4 | `[]` / `[propext]` | Length-prefixed encoding roundtrip (`decode_encodeChunk`, `decode_encodeIntent`) and injectivity (`encodeIntent_injective`). |
| [QShield.HybridCombiner](../../lean/QShield/HybridCombiner.lean) | 3 | `[propext]` / `[propext, Quot.sound]` | Abstract AND-combiner soundness (`composite_forgery_implies_both`: composite forgery entails fresh-message forgeries in both component schemes; finite counting `finite_win_count_le_min`). |
| [QShield.ReplayMonotonicity](../../lean/QShield/ReplayMonotonicity.lean) | 4 | `[propext, Quot.sound]` | Monotonic state invariants (`applyTx_preserves_valid`, `applyTx_strict_monotonicity`, `tx_cannot_replay_immediately`, `sequential_ots_leaves_distinct`). |
| [QShield.ScriptStack](../../lean/QShield/ScriptStack.lean) | 6 | `[]` / `[propext]` | Abstract stack typing (`StackItem`), index clamp bound (`clampedIdx_bounded`), length reduction (`opRoll_preserves_length`), stack-boundary isolation (`pick_past_comms_not_commit20`, `roll_past_comms_not_commit20`), and forward-only hash chains (`hashChain_no_backward_opening`). |
| [QShield.Conformance](../../lean/QShield/Conformance.lean) | 5 | `[propext]` / `[propext, Classical.choice, Quot.sound]` | Exact `u32`/`u64` little-endian octet framing invertibility (`decodeLE_encodeLE`, `decodeChunkLE_encodeChunkLE`, `decodeIntentLE_encodeIntentLE`, `encodeIntentLE_injective`) evaluated on Vectors `0..3`. |
| [QShield.PqsbFormal](../../lean/QShield/PqsbFormal.lean) | 5 | `[propext]` (checked in `Audit.lean`) | WAL reservation & crash quarantine preservation (`walReserve_preserves_invariant`, `reserved_slot_never_reallocated`), equality-based verifier determinism (`deterministic_verify_accepts_and_rejects`), binary Merkle fold determinism (`merkleFoldStep_deterministic`), and spent-outpoint anti-replay (`spendOutpoint_prevents_replay`). |

---

## 3. Relationship Between Lean Models and Executable Rust / C++ Code

| Lean Abstraction | Executable Rust / C++ Counterpart | Nature of Correspondence |
|---|---|---|
| `QShield.Conformance.encodeIntentLE` | `qshield_auth::WithdrawalIntent::canonical_bytes`, `cpp/qshield_diff`, `qshield.canonical` | **Differential Vector Equivalence (Tested):** Bit-for-bit hex match verified automatically across Lean `#eval`, Rust, C++20, and Python for Vectors `0..3` + adversarial boundary shifts in [test_cross_lang_differential.py](../../tests/differential/test_cross_lang_differential.py). **Not proven via formal code extraction.** |
| `QShield.ScriptStack` (`opRoll`, `opPick`, `StackItem`) | `pqsb-bitcoin-script::execute_script` (`OP_PICK`, `OP_ROLL`, `OP_DEPTH`, `OP_MIN`) | **Abstract Functional Model Only:** Lean models a typed algebraic stack (`commit20`, `scalarSig`, `pubkey33`, `scriptNum`) — NOT byte-level Bitcoin Script parsing, little-endian `CScriptNum` encoding, or `execute_script` interpreter control flow. |
| `QShield.PqsbFormal.walReserve` & `spendOutpoint` | `pqsb-key-management::DurableSlotManager`, `pqsb-verifier::SpentOutpointTracker`, `qshield-auth::persistent` | **State-Machine Specification Alignment:** Lean proves the state transition rule over `Nat` lists preserves non-reuse/anti-replay invariants; disk serialization, mutex locking, `sync_all`, and file I/O remain outside Lean's TCB. |
| `QShield.HybridCombiner` | `qshield-auth` (`ML-DSA-65 + Merkle-WOTS+`) | **Abstract Bool Combiner Only:** Lean takes verifier booleans abstractly; it does NOT model `ML-DSA-65` lattice assumptions or QROM reductions. |

---

## 4. Explicit Proof Gaps (What Is NOT Proven in Lean 4 Today)

1. **No Formal Bitcoin Script Consensus Interpreter:**
   - Opcode decoding (`OP_PUSHDATA1/2/4`, minimal push rules), `CScriptNum` 4-byte minimal integer rules, stack size/element limits (`520 B`, `1,000` stack items, `201` op limit), and P2WSH `CLEANSTACK` are implemented in Rust (`pqsb-bitcoin-script`) and tested differentially against Python `qsb2/model.py`, **not formalized in Lean 4**.
2. **No `OP_CHECKMULTISIG(VERIFY)` or `FindAndDelete` Mechanization:**
   - Legacy PQSB relies on `OP_CHECKMULTISIGVERIFY` key/signature ordering, dummy `OP_0` (`NULLDUMMY`), and opcode-boundary `FindAndDelete` mutation of `scriptCode` before hashing. None of these byte-rewriting semantics exist in `lean/QShield/`.
3. **No Transaction Serialization or Sighash Formalization:**
   - BIP-143 SegWit v0 preimage hashing (`hashPrevouts`, `hashSequence`, `hashOutputs`, `scriptCode`, `amount`, `nLockTime`, `nHashType`) and Legacy sighash stripping `OP_CODESEPARATOR` are untested against formal Lean specs.
4. **No `secp256k1`, ECDSA, BIP-340 Schnorr, or Hash-Function Formalization:**
   - Finite-field arithmetic ($\mathbb{F}_p$, scalar field $\mathbb{Z}_q$), Jacobian/affine point laws, strict BIP-66 DER parsing (including 33-byte `0x00`-prefixed high-bit coordinates), BIP-146 low-$s$, RFC 6979 nonces, SHA-256, SHA-1, and RIPEMD-160 are unformalized inside `q-shield/lean/`.
5. **No End-to-End Composed PQSB Soundness Theorem (`F-02`):**
   - Just as upstream `pqsb-lean` and `introspection-lean` stopped short of composing ECDSA distance bounds (`Lemma 1`), stack soundness (`Lemma 2`), commitment hiding (`Proposition 1`), and arrangement combinatorics into one monolithic theorem, Q-SHIELD has not yet closed that end-to-end composition theorem.
6. **Zero Formal Extraction / Compiler-Correspondence Guarantee:**
   - We rely on differential testing and fuzzing rather than verified extraction (e.g., Aeneas/Charon/Lean-to-Rust refinement proofs) to link executable Rust binaries to Lean definitions.

---

## 5. Phase 06 Follow-Up Formalization Roadmap

1. **Milestone 06.1 — Full Byte-Level Bitcoin Script VM in Lean 4:**
   - Define `ByteScript := List UInt8`, opcode lexer (`parseScript`), minimal `CScriptNum` codec, `findAndDelete` opcode-boundary filter, `evalOp` small-step state machine, and prove `ScriptStack` equivalence as a concrete refinement theorem over `pqsb-bitcoin-script` vectors (`Lemma 2` closure).
2. **Milestone 06.2 — BIP-143 & Legacy Sighash Spec + `OP_CHECKMULTISIG` Semantics:**
   - Formalize `Tx`, `bip143Preimage`, `legacyPreimage` (post-`FindAndDelete`), and prove digest domain separation across `OP_CODESEPARATOR` boundaries in PQSB P2WSH & Legacy 4-component scripts.
3. **Milestone 06.3 — `secp256k1` Group Law, Strict BIP-66 DER & Distance Lemma Integration:**
   - Import/verify `secp256k1` group law in Lean `4.35.0`, formally verify `isStrictDer` <-> `encodeDer` roundtrips (handling 33-byte high-bit coordinates), and link algebraic distance bounds directly to verified Script `OP_SIZE` constraints.
4. **Milestone 06.4 — Automated Lean-to-Rust Extraction / Conformance Vectors Expansion:**
   - Generate deterministic Script VM + TX + DER + Merkle conformance corpora directly evaluated by Lean `#eval` and verified bit-for-bit by Rust `pqsb-verifier` in CI.
