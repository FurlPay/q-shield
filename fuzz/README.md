# FurlPay Q-SHIELD Fuzzing Infrastructure (`fuzz/`)

Offline-reproducible + LibFuzzer / sanitizer continuous fuzzing harnesses covering the five primary Q-SHIELD attack surfaces:

1. `withdrawal_intent`: domain separation, length-prefixed framing injectivity, nonce/OTS index boundary validation
2. `serialization`: malformed/arbitrary JSON and raw-byte deserialization across `WithdrawalIntent`, `HybridAuthorizationPacket`, `TransparentAttestation`, `RecursiveBatchProof`, and `SealedSettlementEnvelope`
3. `signatures`: `ML-DSA-65`, `Merkle-WOTS+`, `ML-KEM-768` envelope MACs, and `BIP-340` Schnorr verification resistance against bit-flips and out-of-range scalars
4. `bitcoin_script`: PQSB capacity/sunset/fork-safety parameter checks, monotonic block cursor deduplication, and SegWit combinatorial bounds
5. `zk_verifier`: 0-Toffoli circuits, register aliasing, OOB wires, KoalaBear `p = 2^31 - 2^24 + 1` wraparound boundaries, trace mutations, Merkle tampering, and recursive conservation cheats

## Quick Execution (Offline)

```bash
cargo run --manifest-path crates/Cargo.toml --release --offline -p qshield-fuzz -- --seed 20261206 --iters 2000 --out results/fuzzing/rust_fuzz_report.json
```

Or run the cross-language fuzz orchestrator (Rust offline structure-aware fuzzer + C++20 ASan/UBSan negative corpus runner):

```bash
python3 fuzz/run_fuzz_suite.py
```

## Continuous LibFuzzer Targets (`fuzz/targets/`)

Individual `cargo-fuzz` / LibFuzzer entrypoints live in `fuzz/targets/*.rs` for long-horizon nightly coverage in CI.
