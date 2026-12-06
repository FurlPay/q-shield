# Gap Analysis & Strategy: Challenging and Advancing the 2026 Cryptographic State of the Art

FurlPay Q-SHIELD follows four engineering principles:
> **We study the strongest, challenge the established, engineer what comes next, and prove every breakthrough. Research before claims, mathematical proof before trust, and independent verification before deployment.**

Below is our technical critique of the four foundational systems we studied, and the concrete improvements built directly into `q-shield`.

---

## 1. Critique of Google Quantum AI & Succinct `SP1` Verification (`arXiv:2603.28846`)

### Established Achievement
Google Quantum AI (`R. Babbush, A. Zalcman, C. Gidney, M. Broughton, T. Khattar, H. Neven, T. Bergamaschi`), Justin Drake, and Dan Boneh reduced fault-tolerant `secp256k1` ECDLP estimates to `<= 1,200` logical qubits / `<= 90M` Toffoli gates (`< 500k` physical surface-code qubits, minutes runtime) and pioneered responsible disclosure via **Succinct's `SP1` zkVM** in `Groth16` mode.

### Identified Vulnerabilities & Limitations
1. **Guest Soundness Collapse (Trail of Bits Exploit):** Using complex general-purpose RISC-V zkVM guest code without complete memory/counter constraints enabled Trail of Bits to forge a valid proof against Google's v1 verification key claiming **`8.3M` ops, `1,164` qubits, and `0` Toffoli gates** via `unsafe` Rust deserialization, out-of-bounds jump tables, and register aliasing.
2. **Pre-Quantum Wrapper Dependency (`BN254` Groth16):** `SP1`'s final `Groth16` compression step relies on discrete-log pairings over `BN254` plus a multi-party trusted setup. A CRQC capable of running the `secp256k1` attack can likewise break `BN254` pairings — invalidating future proof-of-integrity / settlement privacy.
3. **Missing Financial Confirmation-Window Coupling:** Physical estimates were not directly mapped onto per-rail attack win-probabilities (e.g., Bitcoin 10-min block variance & RBF vs. Ethereum 12-s slot vs. L2 withdrawal finality).

### FurlPay Q-SHIELD Counter-Design (`crates/qshield-zk` + `crates/qshield-qa` + `python/qshield/attack_model.py`)
- Eliminates `unsafe` guest patterns completely (`#![forbid(unsafe_code)]`), checks wire bounds and non-aliasing (`ReversibleCircuit::audit_structure`), verifies clean ancilla uncomputation (`DirtyAncillaLeakage`), and enforces algebraic **Toffoli/T-count conservation invariants** directly inside the circuit verifier (`prove_adder_attestation` / `verify_attestation`).
- Implements a **transparent, pairing-free `KoalaBear` + `SHA-256` Merkle commitment & algebraic evaluation prover/verifier** immune to Shor's algorithm and free of trusted setups.
- Models Poisson confirmation races directly in both Rust (`qshield-qa`) and Python (`attack_model.py`) via `exp(-t_attack / mu_block)` across Bitcoin, Litecoin, Zcash, Dogecoin, Ethereum, and custodial SLAs.

---

## 2. Critique of Single-Primitive PQC & Espresso `PQSB` (`PQSB-main`)

### Established Achievement
NIST standardized `ML-DSA` (FIPS 204) and `SLH-DSA` (FIPS 205), Ethereum built `leanXMSS` + end-to-end verified `leanVM`, and Espresso Systems proved Bitcoin Script can emulate hash-based introspection signatures today without soft forks (`PQSB`).

### Identified Vulnerabilities & Limitations
1. **Single-Assumption Fragility (`ML-DSA` / `ECDSA` / `BLS`):**
   - Pure `ECDSA`/`BLS` collapses under Shor.
   - Pure `ML-DSA` relies exclusively on Module-LWE/SIS lattices (which drew intense mathematical attention in Nov 2026 frontier theoretical lattice work).
   - Pure `SLH-DSA` incurs `7,856–17,088` B signatures and ~65 ms signing (`128s`), punishing high-frequency payment/settlement rails.
2. **Concrete Bugs & Formal Gaps Found in Our Audit of `PQSB-main`:**
   - **91.42-bit Layout Missing (`F-01`):** `p2wsh_pins.py` and `scan.py` omit Paper Table 1's `(110, 8, 4)` layout spent in mainnet block `978,653`, replacing it with unformalized `(88, 8, 6)` levels `87` and `95`.
   - **Bitcoin Script Formal Gap (`F-02`):** Neither `pqsb-lean` nor `introspection-lean` proves `Lemma 2` (stack/index execution + `FindAndDelete` semantics).
   - **Batch Skip Bug (`F-03`) & CUDA Overflow (`F-04`):** `qsb2/solver.py` drops sequence batches under `--max-hits 1` when `PinLock.try_tx` rejects an arrangement hit; CUDA `MODE_POOL` `load_job` omits uint32 `g_start` overflow protection (`search.cu:984`).
   - **Windows `fork` Failure (`F-05`) & Plaintext Secrets (`F-07`):** `legacy_four.py` crashes on Windows; vault files store secrets in unencrypted JSON.

### FurlPay Q-SHIELD Counter-Design (`crates/qshield-auth` + `cpp/` + `lean/QShield/` + `pqsb_hardening.py`)
- **Dual-Defense Authorization:** Fuses **FIPS 204 `ML-DSA-65`** with **stateful SHA-256 `Merkle-WOTS+`** (`HybridCombiner.lean` AND-combiner + `ReplayMonotonicity.lean` enforcing strict single-use index bounds) alongside `OpenSSL 3.5.5` C11/C++20 `ECDSA + ML-DSA-65` and `X25519MLKEM768` benchmarks.
- **Machine-Checked Script Stack & Replay Proofs:** Closes `PQSB`'s missing stack semantics (`ScriptStack.lean`) and verifies length-prefixed multi-chain domain separation (`DomainSeparation.lean` + `Conformance.lean`) in `Lean 4.35.0` with **22 zero-`sorry` theorems and standard axioms only**.
- **PQSB Parameter & Resume Remediation:** `crates/qshield-qa` and `python/qshield/pqsb_hardening.py` enforce `F-01` capacity/sunset/combinatorics checks (`audit_pqsb_profile`, `try_pqsb_segwit_ways_log2`), monotonic `ResumeScanCursor` replacing `--max-hits 1`, `run_spawn_safe_workers` eliminating `fork` hazards (`F-05`), and `BIP-360` P2MR vs P2TR script safety comparison.
- **Lean 4.35.0 & Continuous Verification Scope:** Core Q-SHIELD mathematical proofs cover domain separation, hybrid combiners, OTS monotonicity, stack bounds, and little-endian canonical wire framing (`Conformance.lean`); side-channel hardware measurements, external zkVM guest RISC-V instruction completeness (`SP1`), and CUDA search kernels remain outside the verified Lean trusted computing base.

---

## 3. Literature & Standards Precision Notes (Phase 2.1 Audit Clarifications)

1. **Quantum Factoring & Discrete-Log Preprints (Distinct Citations):** *Pinnacle* (low-overhead QLDPC quantum architecture paper, `arXiv:2602.11457`) and **Cain et al.** (*Factoring & ECDLP on reconfigurable neutral-atom arrays*, `arXiv:2603.28627`) are separate preprints and are never conflated in Q-SHIELD resource models.
2. **Chrome Quantum-Readiness Root Store Action (March 15, 2027):** Google Chrome's announced March 15, 2027 distrust date for `P-256` keys specifically targets **Certification Authority (CA) keys in certificate chains** (root and intermediate CA signatures), not a blanket ban on all TLS leaf keys.
3. **`FIPS 206` (`FN-DSA` / FALCON) Standard Status:** Unlike finalized **FIPS 203** (`ML-KEM`), **FIPS 204** (`ML-DSA`), and **FIPS 205** (`SLH-DSA`), **FIPS 206 (`FN-DSA`) remains a draft/pending standard** awaiting final publication; therefore Q-SHIELD's production hybrid authorization defaults strictly to finalized **FIPS 204 (`ML-DSA-65`) + FIPS 203 (`ML-KEM-768`) + SHA-256 `Merkle-WOTS+`**.
4. **External Baseline Policy:** Literature metrics (e.g., Succinct `SP1 Hypercube`, Google Quantum AI `arXiv:2603.28846`, Espresso `PQSB` RTX 5090 / M3 measurements, NIST PQC references) remain attributed to their primary sources alongside locally executable calibrations rather than simulated or fabricated numbers.

See [PHASE_2_VERIFICATION.md](./PHASE_2_VERIFICATION.md) for Phase 2.1 continuous verification, WAL crash recovery, C++20 ASan/UBSan sanitizers, fuzzing bug captures, and 4-language differential conformance results.
