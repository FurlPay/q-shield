# FurlPay Q-SHIELD — Cross-Language Differential Testing Report

**Scope:** Bit-for-bit wire parity, digest equivalence, parameter bounds consistency, and PQSB model vs. clean-room Rust parity across **Lean `4.35.0`**, **Rust (`#![forbid(unsafe_code)]`)**, **C++20 + OpenSSL `3.5.5`**, and **Python `3.12`/`3.14`**.

---

## 1. Cross-Language Parity Matrix

| Test Vector / Invariant | Languages Verified | Reference Oracle | Verification Suite | Result |
|---|---|---|---|---|
| **Canonical `WithdrawalIntent` Serialization & SHA-256 Digest (`CONFORMANCE_VECTOR_0..3`)** | Lean `4.35.0` (`QShield.Conformance`), Rust (`qshield-auth` / `qshield-fuzz --diff-intent`), C++20 (`qshield_diff --intent-hex`), Python (`qshield.canonical`) | Lean `#eval` + Rust bytes | [`tests/differential/test_cross_lang_differential.py`](../../tests/differential/test_cross_lang_differential.py), [`verify_conformance.py`](../../formal/lean_rust_conformance/verify_conformance.py) | **PASS** (100% hex equality on empty strings, `u64::MAX`, normal intents, Unicode payloads) |
| **Adversarial Framing Boundary Shifts (`btc-p2m / rbc1ztest` vs `btc-p2mr / bc1ztest`)** | Rust, C++20, Python | Length-prefixed collision impossibility | `test_adversarial_corpus_parity_across_rust_cpp_python` | **PASS** (`4/4` distinct SHA-256 digests) |
| **KoalaBear Field Boundary (`KOALABEAR_P - 1` vs `KOALABEAR_P`) & PQSB Combinatorial Formula `W(N, h, c)`** | Rust (`qshield-qa`, `qshield-zk`), Python (`qshield.canonical`, `qshield.pqsb_hardening`), Upstream `qsb2` | Exact closed-form formulas & PQSB `LEVELS` / `predicate.delta` | `test_boundary_validation_parity`, [`test_pqsb_remediation.py`](../../tests/adversarial/test_pqsb_remediation.py) | **PASS** (`55.33` bits for `(79,9,4)`, `53.43` bits for `(110,8,4)`, invalid `(23,11,11)` safely raises/returns `None`) |
| **OpenSSL SHA-256 vs C++20 4-Way Interleaved SHA-NI vs Portable Scalar** | C++20 OpenSSL `SHA256`, x86-64 SHA-NI `_mm_sha256rnds2_epu32`, C++20 portable | OpenSSL `3.5.5` | [`cpp/qshield_pqsb_opt.cpp`](../../cpp/qshield_pqsb_opt.cpp) (`self_test_4way_shani_vs_openssl` + `run_mode4_portable`) | **PASS** (`self_test_openssl_bit_exact=true`, `portable_shani_hit_agreement=true`) |
| **OpenSSL PQC / Classical Negative Tamper Corpus (500 Boundary Intents + ML-DSA / ECDSA / Ed25519 / ML-KEM FO Rejection)** | C++20 (`qshield_san` under `ASan + UBSan`) & Rust (`qshield-auth`) | OpenSSL `3.5.5` & RustCrypto FIPS 203/204 | `test_cpp20_asan_ubsan_negative_suite` | **PASS** (`cpp_diff_self_test: PASS`) |
| **PQSB SegWit & Legacy Construction vs Mainnet Fixtures (`p2wsh`, `p2wsh-2`, `pins-88-1`, `legacy-124-1`)** | Upstream Python (`qsb2/model.py`, `tests/pins.py`, `tests/scan.py`) vs Clean-Room Rust (`pqsb-verifier`) | Real mainnet `.hex` fixtures (`blocks 978,245–978,560`) | [`crates/pqsb-verifier/tests/end_to_end_pqsb.rs`](../../crates/pqsb-verifier/tests/end_to_end_pqsb.rs) | **PASS** (`0` discrepancies on internal Script VM; external `bitcoind`/`libbitcoinconsensus` **BLOCKED**) |

---

## 2. Differential Discrepancies Discovered & Resolved

Every differential failure uncovered during testing represented a genuine bug rather than test noise:
1. **`qsb2` Legacy Co-Signature vs Clean-Room `pqsb-core` (`legacy-124-1-spend.hex`):**
   - Upstream Python `qsb2/ecc.py::parse_der` decoded `33`-byte high-bit DER coordinates (`0x00 || 32B`), whereas `pqsb-core::U256::from_be_slice` initially capped length at `<= 32` bytes even after strict DER verification passed. Fixed in [`crates/pqsb-core/src/ec.rs`](../../crates/pqsb-core/src/ec.rs) (`parse_der_sig`) with strict redundant-zero rejection intact.
2. **Upstream Windows `fork()` Crash vs Cross-Platform Spawn (`F-05`):**
   - Running upstream `PQSB-main/.../tests/run.py` natively on Windows crashed with `ValueError: cannot find context for 'fork'` in `qsb2/legacy_four.py:350`, whereas `q-shield`'s `run_spawn_safe_workers` and pure-Rust multi-threading execute cleanly on both Windows and Linux.
3. **Lean `count_lean_theorems` Comment Matcher:**
   - The Python theorem-auditor flagged the word `sorry` inside a multi-line comment header of `PqsbFormal.lean`; updated prose cleanly while confirming `0` actual `sorryAx` dependencies in `lean/Audit.lean`.

---

## 3. Verification Boundaries

- **External Bitcoin Core Parity (`bitcoind` / `libbitcoinconsensus`):** Cannot run on this host because neither binary is built/installed. Differential consensus claims are strictly bounded to **Rust `pqsb-verifier` vs. Python `qsb2/model.py` vs. archived mainnet `.hex` spends**.
- **Ethereum (`Keccak-256`, `ecrecover`, `BLS12-381`, `KZG`) & Solana (`Ed25519`) Cross-Client Parity:** Out of scope for Phase 01/03 PQSB closure (`NOT STARTED` as executable cross-client differential suites; tracked under Roadmap Phases 02 and 09).
