# FurlPay Q-SHIELD — Phase 01 & Phase 03 Reproduction Guide

**Verification Branch:** `feat/phase-3-pqsb-research`  
**Toolchain Pinned:** Rust `1.100.0` (offline crates), Lean `4.35.0`, GCC `15.2.0` (`C++20`, `OpenSSL 3.5.5`), Python `3.12` (Windows) / `3.14` (WSL2 Ubuntu).

---

## 1. Environment Preparation

- **Offline Rust dependencies:** Workspace dependencies are vendored/cached locally; every Cargo command uses `--offline` cleanly without network access.
- **Lean toolchain:** `elan run leanprover/lean4:v4.35.0 lake ...` inside `q-shield/lean/`.
- **WSL2 Linux C++ build:** Requires `g++` (`C++20`, x86-64 AVX2/SHA-NI host for `qshield_pqsb_opt`) and `libssl-dev` (`-lcrypto`).

---

## 2. Reproducing All Verification Gates

### A. Rust 15-Crate Workspace (Tests, Clippy, Formatting, Benchmarks, Fuzzing)
```powershell
# 1. Debug & Release unit + integration tests across all 15 crates
cargo test --manifest-path q-shield/crates/Cargo.toml --workspace --offline
cargo test --manifest-path q-shield/crates/Cargo.toml --workspace --release --offline

# 2. Strict Clippy (-D warnings) and formatting check on all 10 Phase 3 PQSB crates
cargo clippy --manifest-path q-shield/crates/Cargo.toml --offline `
  -p pqsb-core -p pqsb-merkle -p pqsb-serialization -p pqsb-transaction `
  -p pqsb-bitcoin-script -p pqsb-signatures -p pqsb-verifier `
  -p pqsb-key-management -p pqsb-benchmarks -p pqsb-fuzz --all-targets -- -D warnings

cargo fmt --manifest-path q-shield/crates/Cargo.toml `
  -p pqsb-core -p pqsb-merkle -p pqsb-serialization -p pqsb-transaction `
  -p pqsb-bitcoin-script -p pqsb-signatures -p pqsb-verifier `
  -p pqsb-key-management -p pqsb-benchmarks -p pqsb-fuzz --check

# 3. Phase 03 N>=30 statistical benchmarks & deterministic fuzzers
cargo run --manifest-path q-shield/crates/Cargo.toml --release --offline -p pqsb-benchmarks -- --samples 30 --out q-shield/results/phase3/pqsb_benchmarks.json
cargo run --manifest-path q-shield/crates/Cargo.toml --release --offline -p pqsb-fuzz -- --seed 20261206 --iters 2000 --out q-shield/results/phase3/pqsb_fuzz_report.json
cargo run --manifest-path q-shield/crates/Cargo.toml --release --offline -p qshield-fuzz -- --seed 20261206 --iters 2000 --out q-shield/results/phase3/qshield_fuzz_report.json
```

### B. Lean `4.35.0` Proof Build & Cross-Language Conformance
```powershell
Push-Location q-shield/lean
elan run leanprover/lean4:v4.35.0 lake build
elan run leanprover/lean4:v4.35.0 lake env lean Audit.lean
Pop-Location
py -3 q-shield/formal/lean_rust_conformance/verify_conformance.py
```

### C. C++20 Sanitizers (`ASan+UBSan`, `TSan`), OpenSSL Benches & Matched PQSB Solver (WSL2 / Linux)
```bash
cd q-shield/cpp
make clean && make
make test-sanitizers     # -fsanitize=address,undefined
make test-tsan           # -fsanitize=thread
./qshield_pqsb_opt --threads 4 --samples 30
```
For NVIDIA CUDA / Apple Metal / ARMv8 builds (not runnable in the local x86-64 Windows/WSL2 host due to missing `nvcc` GPU, macOS Metal SDK, and `aarch64` SHA2 core), follow `PQSB-main/PQSB-main/pqai-btc-everything/implementation-app/solver/build.sh` on native target hardware:
- **CUDA (`nvcc`):** `nvcc -O3 -std=c++17 -arch=sm_XX -lineinfo -o search search.cu`
- **Apple Metal (`macOS arm64`):** `clang++ -O3 -std=c++17 -framework Metal -framework Foundation -o search_metal search_metal.cpp metal_runtime.mm`
- **ARMv8 (`aarch64 +sha2`):** `g++ -O3 -std=gnu++17 -march=armv8-a+sha2 -x c++ -DQSB_HOST_BUILD -DQSB_ARM_SHA -pthread -o search_armsha_cpu search.cu`

### D. Upstream PQSB Python Baseline & Q-SHIELD Python/Differential Test Suites
```powershell
# Upstream read-only PQSB validation (Windows skips consensus/solver; run.py reproduces F-05 fork crash natively)
Push-Location PQSB-main/PQSB-main/pqai-btc-everything/implementation-app
py -3 -m qsb2 count
py -3 tests/pins.py
py -3 tests/scan.py --no-regtest
Pop-Location

# Full Q-SHIELD unified Phase 03 verification gate script (regenerates results/phase3/phase3_verification_report.json)
py -3 q-shield/tests/run_phase3_verification.py
```

### E. Optional External Bitcoin Core Consensus Verification (When Installed)
When `bitcoind` (`>= 28.x`) or `qsb_verify` (`verifier/target/release/qsb_verify` built against `libbitcoinconsensus`) is present on `PATH`:
- `pqsb-verifier`'s `probe_external_consensus()` / `validate_via_qsb_verify()` automatically switches from `ExternalConsensusOutcome::Blocked` to live verification.
