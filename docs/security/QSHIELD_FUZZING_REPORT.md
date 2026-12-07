# FurlPay Q-SHIELD — Phase 03 Fuzzing & Adversarial Security Testing Report

**Workspace Scope:** Pure-Rust `#![forbid(unsafe_code)]` crates (`pqsb-fuzz`, `qshield-fuzz`) and C++20 Sanitizers (`qshield_san` `ASan+UBSan`, `qshield_tsan` `TSan`)  
**Execution Policy:** Zero mocks; all reported counts reflect deterministic seeded runs in `--release` compiled binaries after final code edits.

---

## 1. Fuzzing Toolchain Availability & Constraints

| Fuzzer / Sanitizer | Availability in Current Host Environment | Status & Action Taken |
|---|---|---|
| **Offline Deterministic Structure-Aware Rust Fuzzers (`pqsb-fuzz`, `qshield-fuzz`)** | **Available (Cargo 1.100.0 offline)** | **EXECUTED** (`--release`, seed `20261206`, `2,000` iterations per target) |
| **LibFuzzer (`cargo-fuzz`)** | **Unavailable (`cargo-fuzz` / LLVM sanitizer runtime missing on Windows target)** | **BLOCKED** — CI target skeletons preserved under `fuzz/targets/*.rs` (not executed locally) |
| **AFL++ (`afl-fuzz`)** | **Unavailable locally (`not in PATH` on Windows or WSL2)** | **BLOCKED** — Documented without claiming coverage |
| **GCC `15.2.0` `ASan + UBSan`** (`qshield_san`) | **Available in WSL2 (`-fsanitize=address,undefined`)** | **EXECUTED / PASS** |
| **GCC `15.2.0` `TSan`** (`qshield_tsan`) | **Available in WSL2 (`-fsanitize=thread -pthread`)** | **EXECUTED / PASS** |

---

## 2. Phase 03 Deterministic Fuzzing Results (`--release --seed 20261206`)

### 2.1 PQSB Protocol & Consensus Primitive Fuzzer (`crates/pqsb-fuzz`)
Source JSON: [`results/phase3/pqsb_fuzz_report.json`](../../results/phase3/pqsb_fuzz_report.json)  
Command: `cargo run --manifest-path q-shield/crates/Cargo.toml --release --offline -p pqsb-fuzz -- --seed 20261206 --iters 2000 --out q-shield/results/phase3/pqsb_fuzz_report.json`

- **Covered Targets per Iteration:**
  1. CompactSize `VarInt` minimal roundtrips + non-minimal (`0xfd 0x05 0x00`) rejection
  2. `CScriptNum` integer roundtrips + non-minimal negative zero (`0x80`) rejection
  3. Arbitrary byte streams (`0..255 B`) and single/multi-byte bit-flipped real P2WSH transactions fed to `BitcoinTx::parse_raw` (no-panic guarantee)
  4. Strict BIP-66 DER parsing, bit-flipped DER rejection, and ECDSA low-$S$ checks
  5. SegWit P2WSH valid spend acceptance vs `1`-satoshi underpay rejection
  6. Merkle proof openings (`37`-leaf SHA-256 tree) + corrupted sibling rejection + `FindAndDelete` boundary fuzzing
- **Observed Result:**
  - Iterations: `2,000`
  - `valid_checks`: **`8,200`**
  - `malicious_rejections`: **`8,159`**
  - `invariant_violations`: **`0`** (`all_passed: true`)

### 2.2 Q-SHIELD Core Multi-Target Fuzzer (`crates/qshield-fuzz`)
Source JSON: [`results/phase3/qshield_fuzz_report.json`](../../results/phase3/qshield_fuzz_report.json)  
Command: `cargo run --manifest-path q-shield/crates/Cargo.toml --release --offline -p qshield-fuzz -- --seed 20261206 --iters 2000 --out q-shield/results/phase3/qshield_fuzz_report.json`

| Target | Iterations | Valid Checks | Adversarial Rejections | Invariant Violations |
|---|---:|---:|---:|---:|
| `withdrawal_intent` | 2,000 | 2,000 | 2,000 | **0** |
| `serialization` | 2,000 | 200 | 1,800 | **0** |
| `signatures` | 2,000 | 483 | 4,200 | **0** |
| `bitcoin_script` | 2,000 | 1,688 | 4,312 | **0** |
| `zk_verifier` | 2,000 | 4,002 | 4,500 | **0** |
| **Total** | **10,000** | **8,373** | **16,812** | **0 (`all_passed: true`)** |

---

## 3. Targeted Adversarial & Mutation Coverage

Complementing seeded fuzzing, deterministic adversarial tests directly validate failure modes across crates and Python modules:
1. **Mainnet Transaction Mutation (`pqsb-verifier/tests/end_to_end_pqsb.rs`):**
   - `1`-satoshi output underpayment rejected on all 4 real mainnet fixtures (`p2wsh`, `p2wsh-2`, `pins-88-1`, `legacy-124-1`).
   - Witness `CLEANSTACK` extra item injection rejected (`VerifyError::ScriptRejected`).
   - Witness program hash mutation rejected (`VerifyError::WitnessProgramMismatch`).
   - Pin tag corruption rejected (`OP_RIPEMD160 OP_EQUALVERIFY`).
   - Trailing raw transaction byte rejected (`BitcoinTx::parse_raw`).
   - Immediate UTXO outpoint double-spend rejected (`VerifyError::OutpointAlreadySpent`).
2. **Solver Bounds & Multi-Job Fault Tolerance (`pqsb-signatures`):**
   - `F-04` uint32 locktime range overflow `[start + count > 2^32)` and `gate_count == 0` rejected cleanly.
   - `F-03` BIP-68 sequence overflow (`seq >= 2^31`) rejected; multi-job sequence search resumes across candidate/cutoff rejections without dropping jobs.
3. **Encrypted Vault & WAL Quarantine (`pqsb-key-management`, `qshield-auth`):**
   - Tampered ciphertext & wrong passphrase fail MAC verification fail-closed (`KeyError::MacAuthFailed`).
   - Crash simulated between `Reserved` and `Committed` permanently quarantines reserved slot across reload.
   - Atomic `create_new` (`O_EXCL`) vault write + passphrase rotation invalidates old passphrase immediately (`atomic_vault_save_load_and_passphrase_rotation_f07_f11`).
4. **Fuzzing Limits & Honest Scope Caveat:**
   - Deterministic `2,000`-iteration structure-aware PRNG sweeps demonstrate absence of panics or invariant breaks on the modeled input grammar; they do **not** achieve coverage-guided LibFuzzer/AFL++ path saturation across arbitrary `bitcoinconsensus` C++ edge paths, nor did this campaign execute solver job-file binary fuzzing on upstream CUDA/C `load_job` directly.
