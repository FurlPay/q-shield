# FurlPay Q-SHIELD — Phase 2.1 Continuous Cryptographic Verification & Adversarial Testing

**Document ID:** `FURLPAY-QSHIELD-PHASE2-VERIFICATION`  
**Toolchain:** Rust `1.100.0` (`#![forbid(unsafe_code)]`), Lean `4.35.0`, GCC `15.2.0` C++20 (`ASan + UBSan`), OpenSSL `3.5.5`, Python `3.12.2`

---

## 1. Phase 2.1 Security Architecture & Hardening Closures

Phase 2.1 closes single-use signature concurrency hazards, crash-recovery state rollbacks, ZK proof metadata cheats, and combinatorial boundary panics prior to external audit:

1. **Atomic Single-Use WOTS+ Signer Boundary (`crates/qshield-auth/src/lib.rs`):**
   - `MerkleOtsSigner::sign_leaf(&mut self, leaf_idx, digest)` now enforces mutual exclusion (`&mut self`) and atomically inserts `leaf_idx` into `consumed_leaves: BTreeSet<u64>` **before** revealing any WOTS+ signature chain elements, returning `AuthError::OtsLeafReused { index }` on any duplicate signing attempt.
   - Added `mark_quarantined`, `is_consumed`, and `consumed_count` for durable WAL replay.

2. **Thread-Safe Crash-Safe WAL Signer (`crates/qshield-auth/src/persistent.rs`):**
   - Added `PersistentHybridVault` backed by `Arc<Mutex<_>>` and an append-only JSON-lines write-ahead log (`WalRecord::Reserved` → `File::sync_all()` → `sign` → `WalRecord::Committed` → `File::sync_all()`).
   - If a crash/abort occurs between `Reserved` and `Committed`, `open_or_create()` permanently quarantines the interrupted `ots_index` and advances `next_seq`/`next_ots` past the interrupted slot (`crash_recovery_quarantines_uncommitted_ots_leaf_permanently`).
   - Eight concurrent threads hammering a 16-leaf vault (`concurrent_multithread_vault_never_reuses_ots_leaf`) issue 16 strictly unique `(seq_nonce, ots_index)` packets with 8 clean `OtsLeafOutOfRange` rejections and 0 leaf collisions.

3. **ZK Proof Verifier & Field Boundary Hardening (`crates/qshield-zk/src/lib.rs`):**
   - Added `KoalaBear::is_canonical()` and `KoalaBear::checked()` rejecting non-canonical field wraparound (`>= KOALABEAR_P`).
   - Strengthened `verify_attestation` to enforce non-zero `trial_count`, `width_bits > 0`, `num_wires >= 2 * width_bits`, exact `gate_stats` (`x_count + cnot_count == clifford_count`, `clifford_count + toffoli_count == trace_len`, `t_count == 4 * toffoli_count`), duplicate step rejection, and per-row wire-bounds/non-aliasing.
   - Strengthened `verify_recursive_batch` to compare recomputed `leaf_count`, `total_t_count`, and `max_qubits` alongside `aggregated_root`, `total_toffoli_count`, and `recursion_levels`.

4. **Fuzzer-Discovered Combinatorial Bound Bug Fix (`crates/qshield-qa/src/lib.rs` & `python/qshield/pqsb_hardening.py`):**
   - During the initial 2,000-iteration fuzz sweep, `qshield-fuzz` triggered an assertion panic in `pqsb_segwit_ways_log2(23, 11, 11)`: while `n_comms > h_positions + c_pins` (`23 > 22`) passed the original guard, the pinned candidate factor `n_comms - 3*c_pins + 2 = -8` was negative whenever `(n_comms + 2) <= 3 * c_pins`.
   - Added non-panicking `try_pqsb_segwit_ways_log2 -> Option<f64>` in Rust and tightened parameter validation `(n_comms + 2) > 3 * c_pins` in both Rust and Python.

---

## 2. Continuous Verification Repository Layout

- **CI Workflows (`.github/workflows/`):** `rust-ci.yml`, `cpp-ci.yml`, `python-ci.yml`, `lean-ci.yml`, `fuzzing.yml`, `security-audit.yml`, `benchmark-regression.yml`
- **Formal Conformance (`lean/QShield/Conformance.lean`, `formal/`):** Maps 22 zero-`sorry` Lean 4.35.0 theorems (`Audit.lean` + `formal/invariant_registry/invariants.json`) to canonical implementations across Lean 4, Rust, C++20, and Python (`formal/lean_rust_conformance/verify_conformance.py`).
- **Offline Structure-Aware Fuzzer (`crates/qshield-fuzz/`, `fuzz/`):** Deterministic PRNG fuzz suites across `withdrawal_intent`, `serialization`, `signatures`, `bitcoin_script`, and `zk_verifier` (`results/fuzzing/rust_fuzz_report.json`) plus CI LibFuzzer targets (`fuzz/targets/*.rs`).
- **Cross-Language Test Suites (`tests/`):** `differential/`, `adversarial/`, `concurrency/`, `recovery/`.
- **C++20 Sanitizers (`cpp/qshield_diff.cpp`, `cpp/Makefile`):** `-O1 -g -std=c++20 -Wall -Wextra -Werror -fsanitize=address,undefined` validating OpenSSL `3.5.5` ML-DSA-44/65/87, ECDSA secp256k1, Ed25519, ML-KEM-768 implicit rejection, and 500 boundary intents.

---

## 3. Literature & Standards Precision Notes

- **Quantum Architecture Citations:** *Pinnacle* (`arXiv:2602.11457`) and Cain et al. (`arXiv:2603.28627`) are distinct preprints.
- **Chrome P-256 Action (March 15, 2027):** Applies specifically to CA keys in certificate chains, not leaf TLS certificates broadly.
- **NIST FIPS 206 (`FN-DSA`):** Remains draft/pending final standard publication (whereas FIPS 203 `ML-KEM`, FIPS 204 `ML-DSA`, and FIPS 205 `SLH-DSA` are finalized).
