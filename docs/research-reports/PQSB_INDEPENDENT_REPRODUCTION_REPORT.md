# Practical Quantum Safe Bitcoin (PQSB) — Independent Reproduction Report

**Programme:** FurlPay Q-SHIELD — Phase 01 Closure  
**Reference Audited:** `PQSB-main/PQSB-main` (`implementation-app/`, `pqsb-lean/`, `Paper/introspection-lean/`)  
**Workspace Verification Branch:** `feat/phase-3-pqsb-research`  
**Epistemic Boundary Policy:** Upstream `PQSB-main/` was kept read-only and unmodified. Internal Q-SHIELD Rust Script VM checks (`pqsb-verifier`) are **NOT** represented as independent Bitcoin Core consensus validation because neither `bitcoind` nor `libbitcoinconsensus` (`qsb_verify`) is built/installed in this host environment.

---

## 1. Reproduction Methodology

FurlPay Q-SHIELD independently re-implemented PQSB's mathematical predicate, Bitcoin transaction serializer, Script compiler, Stack VM, Merkle commitment & pin-tag prover, and parallel midstate solver cleanly in safe pure Rust (`#![forbid(unsafe_code)]`, offline registry crates):

| Q-SHIELD Crate | Independent Module Responsibility | Verification Status |
|---|---|---|
| [`crates/pqsb-core`](../../crates/pqsb-core/src/lib.rs) | SHA-256 / SHA-1 / RIPEMD-160 / HASH160, 256-bit `secp256k1` scalar & point arithmetic, `PQSB_FIXED_R`, strict BIP-66 DER (21–33 B integers), RFC 6979 signing, `Lemma 1` `delta_correction` & `der_scalar_bounds` | **TESTED** |
| [`crates/pqsb-serialization`](../../crates/pqsb-serialization/src/lib.rs) | Minimal CompactSize VarInt, minimal `CScriptNum`, Bech32 / Bech32m (`BIP-360` `bc1z`), little-endian Lean conformance vectors | **TESTED** |
| [`crates/pqsb-transaction`](../../crates/pqsb-transaction/src/lib.rs) | Raw tx & witness parsing (zero trailing-byte tolerance), txid/wtxid, BIP-143 SegWit v0 & Legacy sighash preimages, default P2WSH relay checks | **TESTED** |
| [`crates/pqsb-bitcoin-script`](../../crates/pqsb-bitcoin-script/src/lib.rs) | Script lexer, `FindAndDelete` (opcode-boundary safe), SegWit-Pin script builder (`N=79,h=9,k=4`, `88,8,6`, and Paper Table 1 `110,8,4`), full opcode evaluator (`OP_CHECKMULTISIGVERIFY`, `CLEANSTACK`, `201` op limit) | **TESTED** |
| [`crates/pqsb-merkle`](../../crates/pqsb-merkle/src/lib.rs) | Binary SHA-256 Merkle single proofs & deduplicated multi-proofs (`ct_eq` root verification), PQSB tag/pool binding | **TESTED** |
| [`crates/pqsb-signatures`](../../crates/pqsb-signatures/src/lib.rs) | `PqsbPinLock` cell-disjoint keygen (`gap > 2*L`), exact arrangement DP counter, multi-sequence resumable solver (`F-03`/`F-04`), plus `WOTS+` (`w=4/16`), `Lamport`, and `XMSS` (`H=4/8`) | **TESTED** |
| [`crates/pqsb-key-management`](../../crates/pqsb-key-management/src/lib.rs) | Authenticated encrypted vault (`F-07`), atomic `create_new` write + passphrase rotation (`F-11`), fsync WAL slot quarantine | **TESTED** |
| [`crates/pqsb-verifier`](../../crates/pqsb-verifier/src/lib.rs) | Fail-closed P2WSH & Legacy spend verification, `SpentOutpointTracker` anti-replay, external `bitcoind`/`qsb_verify` probe ([external_consensus.rs](../../crates/pqsb-verifier/src/external_consensus.rs)) | **TESTED** (Internal VM) / **BLOCKED** (External Core) |

---

## 2. Environment & Dependency Versions

- **Operating System:** Windows 11 x86_64 host + WSL2 Ubuntu Linux (`6.6.87.2-microsoft-standard-WSL2 x86_64`)
- **CPU / Hardware:** AMD Ryzen 5 4600H (12 Windows logical threads; 10 WSL2 vCPUs; x86-64 `avx2`, `sha_ni`, `bmi1/2`; no `avx512`; no NVIDIA CUDA GPU; no Apple Silicon / ARMv8 core)
- **Rust Toolchain:** `cargo 1.100.0`, `clippy 0.1.100`, `rustfmt 1.11.0-stable` (100% offline workspace `--offline`)
- **C++ / OpenSSL:** `g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0`, `OpenSSL 3.5.5 27 Jan 2026`
- **Python:** Python `3.12.2` (Windows) / Python `3.14` (WSL2)
- **Formal Prover:** `leanprover/lean4:v4.35.0`
- **Unavailable External Dependencies (`BLOCKED`):** `bitcoind`, `bitcoin-cli`, `qsb_verify` (`libbitcoinconsensus` Rust wrapper unbuilt in `PQSB-main`), `nvcc` (NVIDIA CUDA), `afl-fuzz`, `cargo-fuzz`

---

## 3. Verification of Upstream Mainnet Transaction Fixtures

Four real Bitcoin mainnet funding + spending transaction pairs bundled inside `PQSB-main/PQSB-main/pqai-btc-everything/implementation-app/mainnet/` were re-validated in **both** the upstream Python test scripts and our independent Rust verifier ([end_to_end_pqsb.rs](../../crates/pqsb-verifier/tests/end_to_end_pqsb.rs)):

| Fixture Pair (`mainnet/`) | Variant & Parameters | Mainnet Block | Upstream Python (`qsb2`) Result | Q-SHIELD Rust Verifier Result | External Core (`libbitcoinconsensus`) |
|---|---|---|---|---|---|
| `p2wsh-funding.hex` + `p2wsh-spend.hex` | First-gen SegWit Unpinned (`88` coms, clamped, L80) | `978,243 -> 978,245` (`1,120 vB`, `2,165` B script) | **TESTED / PASS** (`tests/scan.py` & `qsb2 check-mainnet`: `model=True`, `consensus=None`) | **TESTED / PASS** (`41` ECDSA checks, `relay_standard=true`; `1`-satoshi mutation rejected; `CLEANSTACK` & wrong witness-program rejected) | **BLOCKED** (`qsb_verify` / `bitcoind` absent) |
| `p2wsh-2-funding.hex` + `p2wsh-2-spend.hex` | First-gen SegWit Unpinned (`88` coms, clamped, L80) | `978,320 -> 978,324` (`1,120 vB`, `2,165` B script) | **TESTED / PASS** (`tests/scan.py` & `qsb2 check-mainnet`: `model=True`, `consensus=None`) | **TESTED / PASS** (`41` ECDSA checks, `relay_standard=true`; `1`-satoshi mutation rejected) | **BLOCKED** |
| `pins-88-1-funding.hex` + `pins-88-1-spend.hex` | SegWit Pinned (`N=79, h=9, k=4`, L88, `120` arr) | `978,540 -> 978,542` (`1,060 vB`, `1,985` B script) | **TESTED / PASS** (`tests/pins.py` & `tests/scan.py`: `model=True`, `120` arr) | **TESTED / PASS** (`37` ECDSA checks, `relay_standard=true`; `1`-satoshi mutation rejected) | **BLOCKED** |
| `legacy-124-1-funding.hex` + `legacy-124-1-spend.hex` | Legacy 4-Component (`K=206, t=(4,4,4)`, L124, bare nonstandard) | `978,535 -> 978,560` (`1,749` B, `9,987` B script, `FindAndDelete`) | **TESTED / PASS** (`tests/scan.py` & WSL2 `tests/run.py`: `model=True`; Windows `tests/run.py` crashed on `fork`) | **TESTED / PASS** (verified post BIP-66 33-B integer fix; `relay_standard=false`; `1`-satoshi mutation rejected) | **BLOCKED** |

*Note:* The fifth mainnet transaction referenced in PQSB Paper Table 1 (`978,653`, `(N=110, h=8, k=4)`, `2,629` B script) has no `.hex` dump inside `implementation-app/mainnet/` (`F-01`); Q-SHIELD reproduced its `2,629`-byte, `201`-op script construction and `2^-91.42` bound mathematically (`pqsb-bitcoin-script` & `pqsb-core` tests). Note also `implementation-main/` separately archives `p2wsh-80-*` (`978,456`, verified by `tests/scan.py`).

---

## 4. Construction-Level Verification & Defect Catch Log

During independent Rust implementation and testing, two real defects were exposed and resolved cleanly rather than bypassed:
1. **33-Byte Strict BIP-66 DER Integer Handling (`crates/pqsb-core/src/ec.rs`):**
   - When validating `legacy-124-1-spend.hex` (`block 978,560`), `verify_legacy_spend` initially rejected the real mainnet co-signature with `"signature is not strict BIP-66 DER"`.
   - Inspection proved the co-signature's `secp256k1` `r` value (`58183621... >= 2^255`) required a strict DER sign-padding leading `0x00` byte (`33` bytes payload), whereas `U256::from_be_slice` previously required `<= 32` bytes even after `is_strict_der_with_hashtype` confirmed strict minimal DER rules.
   - Stripping one canonical leading `0x00` sign byte inside `parse_der_sig` (while preserving non-minimal padding rejection inside `is_strict_der_with_hashtype`) resolved `legacy-124-1-spend.hex` cleanly and is guarded by `secp256k1_and_pqsb_fixed_r_and_ecdsa_roundtrip`.
2. **Cell-Disjoint Window Separation at High Width `D=59` (`crates/pqsb-signatures/src/pqsb_lock.rs`):**
   - For `N=79, D=59` (`2*L ≈ 0x00ff... * 2^192`), uniform half-cell placement allowed adjacent cell gaps to dip below `2*L`.
   - Enforcing explicit `width_top - (two_l.0[3] + 2)` offset margins guarantees non-overlapping `2*N` acceptance windows across every cataloged PQSB parameter set (`N=79`, `88`, and `110`).

---

## 5. Key Differences vs. Upstream `PQSB-main`

1. **Unified Language & Memory Safety:** Replaced pure-Python reference consensus script checks (`ecc.py`, `model.py`) with zero-`unsafe` safe Rust crates (`#![forbid(unsafe_code)]`) passing `cargo clippy -- -D warnings`.
2. **Full Parameter Coverage (`F-01`):** Restored Paper Table 1 `(110, 8, 4)` `91.42`-bit P2WSH construction in `pqsb-core` / `pqsb-bitcoin-script` / `pqsb_hardening.py` alongside `87` and `95`.
3. **Resumable Solver & Overflow Safety (`F-03`, `F-04`):** Replaced `--max-hits 1` batch skipping with `solve_multi_sequence`, added BIP-68 sequence bit `< 2^31` checks, and added checked `u32` locktime range validation across Rust, C++20, and Python.
4. **Encrypted Keys & WAL Quarantine (`F-07`, `F-11`):** Replaced plaintext JSON secrets (`lock.json`) with salted SHA-256 CTR+MAC encrypted envelopes, `create_new` (`O_EXCL`) atomic writes, key rotation, and fsync slot quarantine.
5. **Cross-Platform Behavior (`F-05`):** Replaced POSIX-only `fork()` with `spawn` workers and added OS-aware `.exe` tool probing.

---

## 6. External Consensus Limitations (`Task 01.2`)

- Upstream `verifier/` (`libbitcoinconsensus 0.106.0`) and Bitcoin Core (`bitcoind` / `bitcoin-cli`) are **not present** in this environment.
- Consequently:
  - Both upstream Python `tests/pins.py` / `tests/scan.py --no-regtest` and Q-SHIELD's [external_consensus.rs](../../crates/pqsb-verifier/src/external_consensus.rs) report consensus validation as **BLOCKED** (`consensus=None` / `ExternalConsensusOutcome::Blocked`).
  - `pqsb-verifier` provides an independent clean-room Rust implementation matching `qsb2/model.py` and the 4 mainnet hex spends, **not** an authoritative `bitcoind` consensus test.
- See [PQSB_REMEDIATION_REGISTER.md](../security/PQSB_REMEDIATION_REGISTER.md) for the complete `F-01`–`F-13` status table and [QSHIELD_REPRODUCTION_GUIDE.md](./QSHIELD_REPRODUCTION_GUIDE.md) for exact commands.
