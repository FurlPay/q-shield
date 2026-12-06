# FurlPay Q-SHIELD: Six-Programme Independent Quantum-Resistant Financial Security Research Charter & Technical Blueprint (2026)

**Document ID:** `FURLPAY-QSHIELD-6PROG-RESEARCH-2026`  
**Research Baseline Date:** December 6, 2026  
**Founding Ethos:** *Research before claims, proof before trust, security before speed, and independent verification before deployment.*  
**Workspace Reference Companions:**
- [`PQSB_Codebase_Audit_and_Benchmarks_Report.md`](./PQSB_Codebase_Audit_and_Benchmarks_Report.md) — Complete codebase audit, formal-verification gap analysis, and measured RTX 5090 / Apple M3 / Xeon AVX-512 benchmarks for *Practical Quantum Safe Bitcoin* (`PQSB-main`).
- [`FurlPay_QSHIELD_Master_Research_Report_2026.md`](./FurlPay_QSHIELD_Master_Research_Report_2026.md) — Multi-layer Bitcoin & Ethereum cryptographic threat and CVE baseline.
- [`FurlPay_ECC_Security_Research_Report_2026.md`](./FurlPay_ECC_Security_Research_Report_2026.md) — 12-phase ECC / `secp256k1 v0.8.0` / Bitcoin Core `v31.3` / AFL++ `v5.03c` / LLVM `23.1.7` research baseline.

---

## 1. Executive Vision & Strategic Mandate

**FurlPay Q-SHIELD** is an independent financial security research programme engineered to protect digital-asset payments, trading, clearing, settlement, custody, and multi-chain treasury infrastructure against both classical software/protocol failures and fault-tolerant quantum cryptanalysis.

Rather than relying on marketing assertions or single-vendor trust, Q-SHIELD synthesizes three pillars of modern cryptographic rigor:
1. **Fault-Tolerant Quantum Resource Estimation & Circuit Optimization** pioneered by **Google Quantum AI** (**Ryan Babbush, Adam Zalcman, Craig Gidney, Michael Broughton, Tanuj Khattar, Hartmut Neven, Thiago Bergamaschi**) alongside collaborators **Justin Drake** (Ethereum Foundation) and **Dan Boneh** (Stanford University), exemplified by `arXiv:2603.28846` (*Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities*, March 30–31, 2026).
2. **Zero-Knowledge Verifiable Computing Infrastructure** pioneered by **Uma Roy** and **Succinct Labs** (**SP1 zkVM**, **SP1 Turbo**, **SP1 Hypercube**, STARK recursion, and Groth16 SNARK wrapping), including critical lessons from real-world ZK soundness failures—most notably **Trail of Bits' SP1 proof-forgery exploit** against Google Quantum AI's v1 circuit verifier.
3. **Machine-Checked Formal Verification & Post-Quantum Consensus/Protocol Cryptography**, integrating **Justin Drake's** *Lean Ethereum* (`leanXMSS`, `leanVM`, hash conservatism), **Dan Boneh's** foundational work spanning BLS/threshold crypto, lattice SNARKs (`BISW17/18`, `Greyhound`/`LaBRADOR` lineage), and quantum-transition policy, **Lean 4 / Mathlib / VCVio / ArkLib / Clean** proof pipelines, and Bitcoin-compatible post-quantum constructions such as **`BIP-360`** and **Introspection Signatures (`PQSB`)**.

Q-SHIELD executes this mandate through **six tightly coupled research programmes** (`Q-SHIELD-QA`, `Q-SHIELD-CIRCUIT`, `Q-SHIELD-ZK`, `Q-SHIELD-PQC`, `Q-SHIELD-FORMAL`, `Q-SHIELD-FIN`), culminating in reproducible benchmarks, open verification artifacts, quantum-resistant withdrawal authorization, and formal adversarial review by independent cryptographers.

---

## 2. Research Foundations & Key Thought Leaders Studied

### 2.1 Google Quantum AI & Collaborators (`arXiv:2603.28846`, RSA-2048, QEC & Qualtran)

The 2025–2026 compression in fault-tolerant quantum resource estimates fundamentally altered institutional timelines for elliptic-curve financial security:

| Researcher | Institution / Role | Core Contributions Studied by FurlPay Q-SHIELD |
|---|---|---|
| **Hartmut Neven** | Founder & VP of Engineering, Google Quantum AI | Strategic direction of superconducting fault-tolerant processors (Willow-era error correction milestones) and physical-to-logical scaling realism. |
| **Ryan Babbush** | Director of Quantum Algorithms, Google Quantum AI | Fault-tolerant algorithm compilation, `Qualtran` ("Bloqs" resource-estimation graphs), and bridging abstract quantum speedups to exact physical surface-code costs. |
| **Craig Gidney** | Staff Quantum Computer Scientist, Google Quantum AI | `Stim` stabilizer simulator, **Magic State Cultivation** (Gidney, Shutty, Jones, 2024), **Yoked Surface Codes** (2023), May 2025 RSA-2048 factoring with **<1 million noisy qubits** in under a week (`arXiv:2505.15917` — a ~20× drop vs. Gidney–Ekerå 2019's ~20M qubits), and `arXiv:2603.28846` ECDLP-256 estimates. |
| **Michael Broughton** | Software & Quantum Research Engineer, Google Quantum AI | Core architect behind Google Quantum AI simulation/compilation software (**TensorFlow Quantum**, **`Qualtran`**) translating high-level arithmetic circuits into audited DAG resource profiles. |
| **Tanuj Khattar** | Quantum Research Engineer, Google Quantum AI | Core **`Qualtran`** & quantum compilation engineering, conditionally clean ancillae reuse, and surface-code modular/elliptic-curve arithmetic compilation (`arXiv:2603.28846`). |
| **Adam Zalcman** | Research Scientist, Google Quantum AI | Quantum circuit optimization for Shor's algorithm over `secp256k1`, state reuse, division batching, and spacetime volume reduction (`arXiv:2603.28846`). |
| **Thiago Bergamaschi** | Researcher (UC Berkeley / Google Quantum AI collaborator) | Fault-tolerant architectural mapping, slow-clock vs. fast-clock runtime modeling, and circuit compilation in `arXiv:2603.28846`. |
| **Justin Drake** | Researcher, Ethereum Foundation | Cross-chain quantum risk modeling (`arXiv:2603.28846`), **Lean Ethereum / Lean Consensus** (`leanXMSS`, `leanVM`), binary-field STARK breakthroughs prompting Ethereum's 2026 pivot back from Poseidon2 toward SHA-2/Keccak/BLAKE2, and **December 2028** accelerated post-quantum consensus target. |
| **Dan Boneh** | Professor, Stanford Applied Cryptography Group | Co-author of `arXiv:2603.28846`; co-creator of **BLS** pairing signatures (assessing BLS12-381 vulnerability); **BISW17/18** lattice SNARGs/SNARKs; **FROST** / threshold crypto; VDFs; and cryptographic policy/Formal verification leadership. |

#### Deep Dive: What Google Quantum AI's March 2026 Paper Changed (`arXiv:2603.28846`)
Published March 30–31, 2026 (*"Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations"*), the 57-page study cut the estimated resources required for **Shor's algorithm against 256-bit ECDLP (`secp256k1`)** by **~10×–20×** over historical baselines:
- **Historical Progression of 256-Bit ECC Shor Estimates:**
  - *Roetteler et al. (2017):* Upper bound around **~2,330 logical qubits** and ~$2^{37}$–$10^{11}$ Toffoli gates (unoptimized modular arithmetic).
  - *Litinski (2023) / Active-Volume & Windowed Arithmetic:* Reduced spacetime costs dramatically using active-volume/lattice-surgery scheduling (~tens of millions of Toffoli gates; ~9M–tens of millions of physical qubits on prior distillation assumptions).
  - *Google Quantum AI et al. (March 2026, `arXiv:2603.28846`):* Combines **state reuse**, **division batching (Montgomery trick across parallel instances)**, and **magic state cultivation**:
    - **Low-Qubit Variant:** **$\le 1,200$ logical qubits** and **$\le 90$ million Toffoli gates**.
    - **Low-Gate Variant:** **$\le 1,450$ logical qubits** and **$\le 70$ million Toffoli gates**.
    - **Physical Superconducting Footprint:** At $10^{-3}$ physical gate error, planar connectivity, and $1\ \mu\text{s}$ surface-code cycle time, **fewer than 500,000 physical qubits** execute the attack in **minutes** (~**9–18 minutes** post-precomputation window) — overlapping Bitcoin's ~10-minute confirmation interval.
  - *Parallel Neutral-Atom qLDPC Breakthrough (`arXiv:2603.28627`, Cain, Xu, Bluvstein, Preskill et al., March 2026):* High-rate quantum LDPC codes over reconfigurable neutral-atom arrays drop physical thresholds even further to **10,000–20,000 physical qubits** (space-optimized) or **~26,000 physical qubits** (solving 256-bit ECDLP in **a few days** due to slower atom-shuttling clock cycles).
- **Fast-Clock vs. Slow-Clock Threat Dichotomy:** Fast-clock superconducting and photonic platforms threaten **"in-flight" mempool transactions** (turning unexposed `P2PKH`/`P2WPKH` spends into live front-running races during block confirmation), whereas slow-clock neutral-atom and trapped-ion architectures threaten **at-rest exposed public keys** (`P2PK`, reused addresses, Taproot `P2TR` key-paths, and any Ethereum EOA that has ever sent a transaction).

---

### 2.2 Uma Roy & Succinct (`SP1` zkVM, `SP1 Hypercube`, STARKs & `Groth16`)

Led by co-founder and CEO **Uma Roy**, **Succinct Labs** proved that general-purpose Rust programs compiled to RISC-V (`RV32IM`) can achieve production-grade proving latency without brittle custom circuits:

- **Architectural Evolution:**
  1. **`SP1` / `SP1 Turbo` (`v4.0.0`, Jan 2025):** Built on Polygon's **Plonky3** modular STARK toolkit over 31-bit prime fields (**BabyBear**: $p = 2^{31} - 2^{27} + 1$) with LogUp permutation lookups, precompile STARK tables (`sha256`, `keccak256`, `secp256k1`, `secp256r1`, `bn254`, `rsa`), CUDA GPU acceleration, and a $2.5\times$–$6.4\times$ speedup over v1–v3 releases.
  2. **`SP1 Hypercube` (Mid–Late 2025):** Redesigned from univariate FRI-STARKs to **multilinear polynomials** paired with the **Jagged Polynomial Commitment Scheme (Jagged PCS)** over extension fields (utilizing **KoalaBear**: $p = 2^{31} - 2^{24} + 1$, and Poseidon2 hashing) for pay-for-what-you-use column trace tables, delivering up to **$5\times$ faster proving** than `SP1 Turbo`.
  3. **Real-Time Ethereum Proving Milestones:** First achieved >93% of Ethereum L1 blocks proved under the 12-second slot window (~10.3 s average); subsequent cluster engineering (e.g., **16 NVIDIA RTX 5090 GPUs**) reached **99.7% of Ethereum mainnet blocks in under 12 seconds** and **95.4% under 10 seconds**.
  4. **Recursive STARK Tree + `Groth16` SNARK Wrapper:** Tree-structured STARK recursion collapses arbitrary trace shards into one final STARK, which is wrapped via `gnark` into a constant-size **Groth16 proof over `BN254`** (~**300,000 EVM verification gas**). Importantly for Q-SHIELD: raw STARKs inside `SP1` are **succinct execution proofs, not inherently zero-knowledge** without blinding; wrapping in Groth16 provides both **constant-size verification** and **zero-knowledge witness hiding** — the exact reason Google Quantum AI invoked `SP1` in Groth16 mode for `arXiv:2603.28846`.
- **The Critical Soundness Case Study — Trail of Bits vs. Google Quantum AI's v1 SP1 Verifier:**
  - Google Quantum AI used `SP1` + Groth16 to prove possession of a `secp256k1` point-addition reversible circuit within claimed qubit/Toffoli limits without leaking the circuit design.
  - **Trail of Bits audited Google's open-source prover/guest code and forged a valid proof** passing Google's verification key, claiming impossible bounds: **8.3 million operations, 1,164 qubits, and 0 Toffoli gates**.
  - **Root Causes Exploited:** Memory-safety flaws (`unsafe` Rust deserialization), out-of-bounds jump-table indexing that bypassed the Toffoli-gate counter, and register aliasing that let non-reversible classical operations impersonate valid quantum gates — paired with custom algorithmic tweaks (hybrid binary EEA + Proos–Zalka register sharing).
  - **Q-SHIELD Takeaway:** Proving *something* inside `SP1` guarantees only that the prover satisfied the compiled guest program's constraints **modulo guest memory safety, constraint completeness (`Picus` determinism / Cantina / Veridise / Kalos audits), and Groth16 trusted-setup integrity**. Moreover, **`Groth16` on `BN254` is itself Shor-vulnerable** — safe today for succinct verification of classical statements, but requiring hash/lattice-based replacement for long-term post-quantum ZK privacy (`Q-SHIELD-ZK`).

---

### 2.3 Justin Drake (`Lean Ethereum`), Dan Boneh (Stanford), & Lean 4 Verification

- **Justin Drake (Ethereum Foundation):**
  - **`leanXMSS` / `leanSig`:** Minimalist stateful/bounded hash-based validator signatures targeting BLS12-381 replacement. **Benchmark parameters:** **~3,072-byte signature** (~30× larger than 96-byte BLS aggregate signatures), **~50-byte PK**, **~32-byte SK**, stress-tested on **`pq-devnet-2`** (65,536 validators, 182 nodes).
  - **`leanVM`:** Ultra-minimal, **end-to-end formally verified in Lean 4** (milestone announced Nov 2026), capable of aggregating **>1,000 `leanXMSS`/`leanSig` signatures per second** into compact proofs.
  - **2026 Cryptographic Conservatism Pivot (Poseidon2 -> SHA-2 / SHA-3 / BLAKE2):** Binary-field SNARK breakthroughs (e.g., Binius-class tower-field designs) enabled traditional binary hashes to rival algebraic hashes inside ZK circuits, prompting Drake and the EF to pivot Ethereum's L1 PQ consensus hashing back toward battle-tested **SHA-2, Keccak, and BLAKE2** rather than relying long-term on newer algebraic arithmetizations like Poseidon2, while pulling Ethereum's aggressive PQ readiness target forward toward **December 2028** (`I*` fork planning alongside `Dec 2029` roadmap target).
- **Dan Boneh (Stanford University):**
  - Author/co-author spanning pairing-based **BLS signatures** (the exact consensus primitive PQ systems must now retire), **threshold signatures (`FROST`)**, lattice-based zero-knowledge (**BISW17/18** compiling linear PCPs + module-LWE linear-only vector encryption), and `arXiv:2603.28846` cross-disciplinary quantum mitigation.
  - Contextualized alongside the 2023–2026 post-quantum SNARK revolution: **`LaBRADOR`** (CRYPTO 2023, Module-SIS R1CS proofs), **`Greyhound`** (2024, lattice PCS shrinking PQ SNARK sizes orders of magnitude), **`HyperNova`** (CCS folding), and **`Binius`** (binary field towers $\mathbb{F}_{2^k}$).
- **Lean 4 Cryptographic Verification Ecosystem:**
  - **`Lean 4 + Mathlib`** (v4.36.0+), **`VCVio`** (Verified Cryptography via Oracle Effects and Handlers — modeling game-based security, Bellare–Neven forking, query caches, lazy/eager random oracles), **`ArkLib`** (formalized IORs, sum-check, FRI, STIR, WHIR, Ligero, Binius, Fiat-Shamir under Ethereum's `Verified-zkEVM`), **`Clean`** (Lean 4 embedded circuit DSL for AIR/lookups/opcodes), **`CompPoly`**, and Rust extraction (`Aeneas` / `Hax`).

---

## 3. The Six Dedicated FurlPay Q-SHIELD Research Programmes

```mermaid
flowchart TB
    subgraph QA["1. Q-SHIELD-QA<br/>Quantum Attack Modeling"]
        QA1["Shor (Fast vs Slow Clock)<br/>Grover MAXDEPTH & BHT Collisions"]
        QA2["Bitcoin Mempool Races vs Exposed P2PK/P2TR<br/>Ethereum Permanent EOA Exposure"]
    end
    subgraph CIR["2. Q-SHIELD-CIRCUIT<br/>Quantum Resource Estimation"]
        C1["Qualtran / Stim / PyMatching<br/>Magic State Cultivation & Yoked Codes"]
        C2["Reproduce arXiv:2603.28846 & arXiv:2603.28627<br/>Track Superconducting vs Neutral Atom vs Photonic"]
    end
    subgraph ZK["3. Q-SHIELD-ZK<br/>Zero-Knowledge Verification"]
        Z1["SP1 Hypercube / Jagged PCS<br/>Groth16 Wrapper & Post-Quantum WHIR/Binius/Lattice SNARKs"]
        Z2["Zero-Trust Prover Auditing<br/>Preventing Trail-of-Bits Memory/Counter Forgeries"]
    end
    subgraph PQC["4. Q-SHIELD-PQC<br/>Post-Quantum Cryptography"]
        P1["ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203)"]
        P2["Hash-Based: XMSS/LMS, leanXMSS, BIP-360, PQSB Introspection Sigs"]
    end
    subgraph FORMAL["5. Q-SHIELD-FORMAL<br/>Lean 4 Formal Verification"]
        F1["Lean 4 + Mathlib + VCVio + ArkLib + Clean"]
        F2["Machine-Checked Transaction Integrity,<br/>Replay Protection & Stack/EVM Semantics"]
    end
    subgraph FIN["6. Q-SHIELD-FIN<br/>Multi-Chain Financial Protection"]
        FI1["Bitcoin, Ethereum (EIP-8141), L2s, Settlement & Custody"]
        FI2["Quantum-Safe Withdrawal Auth, HSM Policy & Key Rotation"]
    end

    QA --> CIR
    CIR --> PQC
    PQC --> FORMAL
    ZK --> FORMAL
    FORMAL --> FIN
    ZK --> FIN
```

### 3.1 `Q-SHIELD-QA` — Quantum Attack Modeling
- **Mission:** Quantify realistic adversarial attack timelines and failure modes across classical-vulnerable and PQ-migrating financial rails without sensationalism or hand-waving.
- **Core Workstreams:**
  1. **Bitcoin UTXO & Mempool Window Modeling:** Partition the UTXO set into *at-rest exposed* (~30%–34% of circulating BTC, ~6.0M–6.9M BTC across `P2PK`, reused addresses, and Taproot `P2TR` key-path outputs) vs. *on-spend exposed* (`P2PKH`, `P2WPKH`, `P2WSH`). Model the mempool race where an attacker observing a broadcast public key must solve `secp256k1` Shor ECDLP and outbid via RBF/miner collusion inside Bitcoin's ~10-minute block interval — directly overlapping Google QAI's **9–18 minute** superconducting post-precomputation window.
  2. **Ethereum Account Persistence & Consensus Modeling:** Model irreversible EOA key exposure after any outgoing transaction, validator key compromise over **BLS12-381** (forging attestations/finality), and future **KZG** blob-proof vulnerability vs. legacy ceremony soundness.
  3. **Grover Depth Bounds (`MAXDEPTH`) & 160-Bit Truncation:** Model sequential reversible-circuit gate depth for Grover (`2^128` sequential evals on SHA-256/Keccak-256; `2^80` on `HASH160`/160-bit Ethereum addresses) and multi-target (`E`-factor) bounds in multi-key vaults (where $Q$ evaluations over $E < 1,000$ targets yields ~150-bit effective security at rest for 160-bit commitments, as analyzed in `PQSB` §8.3).
  4. **Quantum Economic Opportunity Cost:** Extend `PQSB` mining-equivalence modeling ($2^{79.04}$ Bitcoin header hashes/block @ `3.125 BTC`) to compare Grover/Shor attack hardware CapEx+OpEx against block-reward opportunity cost and settlement value limits.

### 3.2 `Q-SHIELD-CIRCUIT` — Quantum Circuit Optimization & Resource Estimation
- **Mission:** Independently reproduce, parameterize, and stress-test published fault-tolerant quantum cryptanalysis budgets using transparent open-source tooling.
- **Core Workstreams:**
  1. **Independent Reproduction of Google QAI & qLDPC Papers:** Build parameterized **Qualtran** (`Bloqs`) models reproducing:
     - Gidney & Ekerå (2019) vs. Gidney (2025, `arXiv:2505.15917` RSA-2048 <1M qubits),
     - Roetteler et al. (2017) -> Litinski (2023) -> `arXiv:2603.28846` (`secp256k1` $\le 1,200$ logical / $\le 90\text{M}$ Toffoli and $\le 1,450$ logical / $\le 70\text{M}$ Toffoli) sensitivity curves across $p_{\text{phys}} \in [10^{-4}, 5 \times 10^{-3}]$, surface-code distances $d$, cycle times ($0.1\ \mu\text{s}$–$1\ \text{ms}$), and magic state cultivation rates,
     - Cain et al. (`arXiv:2603.28627`) reconfigurable neutral-atom qLDPC resource envelopes (`10,000`–`26,000` physical qubits).
  2. **Error Correction & Decoding Simulation:** Benchmark surface-code and cultivation error-suppression curves using **`Stim`** and **`PyMatching`**; evaluate how decoder throughput bottlenecks affect real-time Shor reaction times (`10 us` control latency baseline).
  3. **Zero-Knowledge Attested Circuit Benchmarking:** Develop a hardened Rust/`SP1` + RISC-V circuit-verifier harness for reversible arithmetic cost verification — explicitly remediating all memory-safety, register-aliasing, and unchecked-jump vulnerabilities exposed by Trail of Bits against Google's v1 verifier.

### 3.3 `Q-SHIELD-ZK` — Zero-Knowledge Verification Infrastructure
- **Mission:** Build independently auditable, formally verified, and post-quantum-ready zero-knowledge proving and verification pipelines for cryptographic claims, proof-of-reserves, batch withdrawal validity, and rollup/bridge state verification.
- **Core Workstreams:**
  1. **`SP1` / `SP1 Hypercube` Proving & Audit Hardening:** Evaluate multilinear **Jagged PCS** over `KoalaBear` (`p = 2^31 - 2^24 + 1`) and `BabyBear`, measure RTX 5090 / multi-GPU proving cycles, and integrate deterministic constraint checks (**Veridise `Picus`** invariants, bounds validation on all host hints/reads, non-bypassable cycle/gate accounting).
  2. **Post-Quantum ZK Migration (Eliminating Pairing Assumptions in Recursive Wrappers):** Replace `BN254`-based **Groth16** outer wrappers (which are **Shor-vulnerable** under a CRQC) for long-lived privacy/validity claims with **transparent post-quantum polynomial commitments** — benchmarking **hash-based FRI / STIR / WHIR** and **`Binius` binary-field** SNARKs alongside lattice **Greyhound / LaBRADOR** designs.
  3. **Conservative Hash Selection:** Benchmark SHA-256 / Keccak-256 / BLAKE2 inside binary-field SNARKs vs. Poseidon2 over `KoalaBear`/`BabyBear` in light of Ethereum's 2026 shift toward binary-hash cryptographic conservatism and recent algebraic cryptanalysis risks.

### 3.4 `Q-SHIELD-PQC` — Post-Quantum Signatures, KEMs & Script-Level Introspection
- **Mission:** Benchmark standardized NIST PQC algorithms, stateful/stateless hash-based schemes, hybrid architectures, and Bitcoin-compatible introspection constructions across latency, bandwidth, side channels, and verification cost.
- **Core Workstreams:**
  1. **Head-to-Head Benchmark Matrix (Classical vs. PQC vs. Hybrid vs. Hash-Based):** Establish reproducible C/AVX2/ARM64/GPU microbenchmarks (LLVM/Clang `23.1.7`, OpenSSL `4.1.1`, `liboqs v0.16.0`, `libsecp256k1 v0.8.0`).
  2. **Hybrid Classical + PQC Transition Designs:** Standardize **RFC 10082 / IETF LAMPS Composite Signatures** (`ECDSA + ML-DSA`) and TLS 1.3 **`X25519MLKEM768`** (`OpenSSL 4.1.1`), guaranteeing defense against both classical ECDLP/Shor breaks and any structural lattice breakthroughs (contextualized by Nov 2026 theoretical lattice papers).
  3. **Hash-Based Signatures & Bitcoin-Compatible PQ Research:** Investigate **SLH-DSA (FIPS 205)**, stateful **XMSS/LMS (NIST SP 800-208)**, **`leanXMSS`**, **`BIP-360` (P2MR)**, and **PQSB Introspection Signatures** (extending our completed audit in [`PQSB_Codebase_Audit_and_Benchmarks_Report.md`](./PQSB_Codebase_Audit_and_Benchmarks_Report.md) by profiling Script semantics, SegWit relay boundaries, GPU search throughput, and pin-cutoff completeness).

### 3.5 `Q-SHIELD-FORMAL` — Lean 4 Formal Verification
- **Mission:** Eliminate "math-to-code" and "spec-to-circuit" trust gaps through machine-checked **Lean 4** proofs checked solely against Lean's standard kernel axioms (`propext`, `Classical.choice`, `Quot.sound`).
- **Core Workstreams:**
  1. **Mechanized Cryptographic Games (`VCVio` + `pqsb-lean` Architecture):** Formalize EUF-CMA, SUF-CMA, hybrid-combiner unforgeability, and introspection signature bounds without unverified informal steps.
  2. **Closing the PQSB & Script Semantics Gap:** In our codebase audit of `PQSB-main`, we found `7,056` lines (`359` theorems) in `pqsb-lean` and `8,375` lines (`326` theorems) in `introspection-lean` with zero `sorry`s, **yet zero mechanized Bitcoin Script stack operational semantics** (`Lemma 2` / `FindAndDelete` / `CHECKMULTISIG`) and unverified `(88, 8, 6)` pinned layouts (`87`/`95`-bit). `Q-SHIELD-FORMAL` explicitly closes that boundary by formalizing **transaction byte parsing, stack-machine execution, and signature-digest domain separation**.
  3. **Transaction Integrity, Replay Protection & zkVM Circuit Equivalence (`ArkLib` + `Clean`):** Machine-verify domain-separated signing (`chainId`, `network`, nonce/sequence anti-replay, UTXO outpoint uniqueness, EIP-2 / BIP-66 canonicalization) and AIR/lookup equivalence for ZK withdrawal verification circuits, modeled on Ethereum's end-to-end verified `leanVM`.

### 3.6 `Q-SHIELD-FIN` — Multi-Chain Financial Infrastructure Protection
- **Mission:** Translate research breakthroughs into deployable protections for **FurlPay** payments, institutional trading, custody vaults, cross-chain settlement, and HSM operations.
- **Core Workstreams:**
  1. **Quantum-Resistant Withdrawal Authorization:** Architect staged authorization combining:
     - Hardware-backed **NIST SP 800-208 stateful XMSS / LMS** root/cold-tier signing (enforcing monotonic index non-reuse in FIPS HSM / TEEs),
     - High-throughput **Composite `ECDSA + ML-DSA` (`RFC 10082`)** operational signing for APIs/settlement messages,
     - **Emergency Hash-Locked / Taproot-Hardened / P2MR (`BIP-360`) / AA Frame (`EIP-8141`)** on-chain recovery paths with pre-committed quantum-safe fallback witnesses (or time-locked PQSB recovery vaults for pre-soft-fork Bitcoin).
  2. **Multi-Chain Architecture Defense:** Track and test client/protocol readiness across **Bitcoin** (`Bitcoin Core v31.3`/`v32.1`, `libsecp256k1 v0.8.0`, `BIP-360`), **Ethereum** (`geth v1.17.10`, `reth v2.8.1`, `EIP-8141`, `leanXMSS`/`pq-devnet-2`), L2 ZK-rollups (`SP1` / `OP-Succinct`), and TLS/MPC transport (`OpenSSL 4.1.1` before Chrome's **March 15, 2027** ECDSA P-256 CA distrust and **NIST IR 8547** 2030/2035 gates).

---

## 4. Quantitative Benchmark Compendium

### 4.1 Quantum Circuit & Hardware Resource Estimates (ECC & RSA Baselines)

| Target Problem | Paper / Author Baseline | Logical Qubits | Quantum Gates / Metric | Physical Qubits & Architecture | Estimated Execution Time |
|---|---|---:|---|---|---|
| **RSA-2048 Factoring** | Gidney & Ekerå (2019) | ~4,099–6,189 | ~2.7B Toffoli | **~20M** noisy planar qubits (`0.1%` error, `1 us` cycle) | ~**8 hours** |
| **RSA-2048 Factoring** | **Craig Gidney (May 2025, `arXiv:2505.15917`)** | Reduced via approx. RNS & yoked codes | Higher gate count; magic state cultivation | **< 1,000,000** noisy planar qubits (`0.1%` error, `1 us` cycle) | **< 1 week** (~20× fewer qubits) |
| **ECDLP-256 (`secp256k1`)** | Roetteler et al. (2017) | **~2,330** | ~$2^{37}$–$10^{11}$ Toffoli | Unfactored distillation baselines (tens of millions) | Hours |
| **ECDLP-256 (`secp256k1`)** | **Google QAI, Drake & Boneh (Mar 2026, `arXiv:2603.28846` — Low-Qubit)** | **$\le 1,200$** | **$\le 90$ million** Toffoli | **$< 500,000$** physical superconducting surface-code qubits ($p=10^{-3}$) | **Minutes** *(~9–18 min post-precompute window)* |
| **ECDLP-256 (`secp256k1`)** | **Google QAI, Drake & Boneh (Mar 2026, `arXiv:2603.28846` — Low-Gate)** | **$\le 1,450$** | **$\le 70$ million** Toffoli | **$< 500,000$** physical superconducting surface-code qubits ($p=10^{-3}$) | **Minutes** *(fastest superconducting path)* |
| **ECDLP-256 (`secp256k1`)** | **Cain, Xu, Bluvstein, Preskill et al. (Mar 2026, `arXiv:2603.28627`)** | High-rate qLDPC encoded | Reconfigurable atom shuttling | **10,000–20,000** (space-opt) / **~26,000** (time-opt) neutral-atom qubits | **A few days** (slow-clock) |

### 4.2 Classical vs. NIST Post-Quantum & Hash-Based Signatures (`ML-DSA`, `SLH-DSA`, `leanXMSS`, `PQSB`)

*Note: Microsecond/cycle estimates for NIST PQC come from typical AVX2 x86-64 (~3.0 GHz) `liboqs` measurements; `libsecp256k1` values reflect Apple Silicon / x86-64 optimized builds; PQSB values reflect audited `implementation-app/` measurements (`PQSB-main`).*

| Signature Scheme | Security Basis (PQ Resistance) | Public Key Size | Secret Key Size | Signature / Spend Size | Sign Time / Cycles | Verify Time / Cycles | Primary Financial Use Case |
|---|---|---:|---:|---:|---|---|---|
| **ECDSA (`secp256k1`)** | ECDLP (**Broken by Shor**) | 33 B *(comp.)* | 32 B | 64–72 B *(DER)* | ~15–30 $\mu\text{s}$ | ~20–23.4 $\mu\text{s}$ *(M1–M3)* | Legacy baseline (retire per NIST IR 8547) |
| **BIP-340 Schnorr** | ECDLP (**Broken by Shor**) | 32 B *(x-only)* | 32 B | **64 B** | ~15–30 $\mu\text{s}$ | < 20–23 $\mu\text{s}$ | Taproot baseline (retire / mitigate w/ BIP-360) |
| **ML-DSA-44** *(FIPS 204)* | Module-LWE + SIS (**Cat. 2**) | 1,312 B | 2,560 B | **2,420 B** *(~38×)* | ~250–290 $\mu\text{s}$ *(~0.85M cyc)* | ~70–80 $\mu\text{s}$ *(~0.24M cyc)* | High-throughput API/settlement auth & hybrids |
| **ML-DSA-65** *(FIPS 204)* | Module-LWE + SIS (**Cat. 3**) | 1,952 B | 4,032 B | **3,309 B** *(~52×)* | ~400–450 $\mu\text{s}$ *(~1.3M cyc)* | ~115–130 $\mu\text{s}$ *(~0.38M cyc)* | Institutional default PQ PKI / hybrid sigs |
| **ML-DSA-87** *(FIPS 204)* | Module-LWE + SIS (**Cat. 5**) | 2,592 B | 4,896 B | **4,627 B** *(~72×)* | ~600–660 $\mu\text{s}$ *(~1.9M cyc)* | ~180–200 $\mu\text{s}$ *(~0.58M cyc)* | Ultra-high assurance treasury & long-lived roots |
| **SLH-DSA-128f** *(FIPS 205)* | Stateless Hash (**Cat. 1 Fast**) | **32 B** | 64 B | **17,088 B** *(~267×)* | ~1.1–1.2 ms *(~3.5M cyc)* | ~3.0–3.15 ms *(~9.5M cyc)* | Conservative non-lattice online signing fallback |
| **SLH-DSA-128s** *(FIPS 205)* | Stateless Hash (**Cat. 1 Small**) | **32 B** | 64 B | **7,856 B** *(~123×)* | ~65–68 ms *(~200M cyc)* | ~1.1–1.15 ms *(~3.4M cyc)* | Cold-storage root & firmware artifacts |
| **FN-DSA-512** *(FIPS 206 Draft)* | NTRU Lattice + FFT (**Cat. 1**) | ~897 B | — | **~666 B** *(~10×)* | Sub-ms–few ms *(FP caveats)* | Fast | Constrained bandwidth (needs side-channel hardened FP) |
| **`leanXMSS` / `leanSig`** | Stateful Hash (**Ethereum PQ**) | ~50 B | ~32 B | **~3,072 B** | Fast stateful tree auth | **>1,000 agg/s** via `leanVM` | Ethereum consensus attestation replacement |
| **PQSB-SegWit (`L88` pinned)** | One-Time Script Hash (**88-bit**) | 32 B P2WSH (`1,985` B script) | — *(79 scalars)* | **1,060 vB** total tx | **147–168 s** RTX 5090 *(5.2 h M3)* | Bitcoin Core standard P2WSH (~5 ms) | Experimental un-forked Bitcoin L1 PQ vault |
| **PQSB-Legacy (`L124`)** | One-Time Script Hash (**124-bit**) | 9,987 B bare SPK | — *(150 scalars + 206 aux)* | **1,749 B** total tx | **0.76 s** RTX 5090 *(24 s M3, 41 s Xeon)* | Nonstandard miner submission (~5 ms) | Maximum pre-fork Bitcoin security (nonstandard) |

### 4.3 Zero-Knowledge Proving & Verification Benchmarks (`SP1` vs. `leanVM`)

| System / Version | Architecture & Fields | Measured Throughput / Latency | Verification Output & Size / Gas | Soundness & Audit Lessons |
|---|---|---|---|---|
| **Succinct `SP1 Turbo`** *(v4.0, Jan 2025)* | RISC-V `RV32IM`, Plonky3 univariate STARK (`BabyBear`), CUDA precompiles | $2.5\times$–$6.4\times$ faster than earlier SP1; minutes-scale EVM blocks | Recursive STARK -> BN254 Groth16 (~300k gas) | Exposed need for `Picus` constraint determinism & memory-bound auditing. |
| **Succinct `SP1 Hypercube`** *(Mid–Late 2025/2026)* | Multilinear polynomials + **Jagged PCS**, `KoalaBear` + Poseidon2 | Up to **$5\times$ faster** than Turbo; **99.7% Ethereum L1 blocks <12 s** (~10.3 s avg, **95.4% <10 s**) on **16× RTX 5090** cluster | Constant-size BN254 Groth16 (**~300,000 gas**) | Requires strict guest memory safety (avoiding Trail of Bits' v1 jump-table / register-aliasing forge against `arXiv:2603.28846`). |
| **Google QAI `arXiv:2603.28846` Proof** | `SP1` in Groth16 mode proving reversible `secp256k1` circuit bounds | Verified independently by anyone holding VK without leaking circuits | **Groth16 SNARK** *(v1 forged by Trail of Bits -> **0 Toffoli, 1,164 qubits**; fixed in v2)* | Proved that ZK proofs over bug-prone Rust guests do not verify physical truth if guest constraints can be subverted. |
| **Ethereum `leanVM`** *(Nov 2026 milestone)* | Minimalist hash-aggregation zkVM, **`Clean` DSL + Lean 4** | **>1,000 `leanXMSS`/`leanSig` aggregations / sec** | Succinct PQ hash-based proof *(transitioning to SHA-2/Keccak/BLAKE2)* | First production consensus zkVM claiming **end-to-end Lean 4 formal verification**. |

### 4.4 Measured Hash-Based Bitcoin Signing Solver Benchmarks (`PQSB-main` Audit Subset)
*(Verified directly from `implementation-app/` docs and `BENCHMARKS.md`; see [`PQSB_Codebase_Audit_and_Benchmarks_Report.md`](./PQSB_Codebase_Audit_and_Benchmarks_Report.md) for full multi-level tables and regtest/mainnet transaction IDs):*
- **RTX 5090 (CUDA 12.9):** SegWit Mode 4 **`4.05 G/s`**; Legacy Nonce Mode 7 **`4.34 G/s`**; Legacy Subsets Mode 8 **`624 / 580 / 582 M/s`** (`2^21` batch). Measured 30-spend Legacy L124 mean **`0.76 s`** solver (`2.36 s` total, vs. PQB `8` RTX 4090-hours and QSB `3,100` GPU-hours); mainnet L88 pinned SegWit (`block 978,542`) solved in **`147 s`** (`1,060 vB`); L124 legacy (`block 978,560`, MARA Pool) **`1,749 B`**.
- **Apple M3 10-Core GPU (Metal):** SegWit Mode 4 **`51.2–51.6 M/s`**; Legacy Nonce **`53.3 M/s`**; Legacy Subsets **`12.1 / 12.0 / 11.8 M/s`**. 5-spend faster-Metal L124 mean **`21.5 s`** (`2^28.67` trials).
- **Intel Xeon 4 vCPUs (AVX-512 + SHA-NI):** SegWit Mode 4 **`42.1 M/s`**; Legacy Nonce **`33.4 M/s`**; Subsets **`7.19 / 6.61 / 6.59 M/s`** (L124 solved in **`54 s`**).

---

## 5. Multi-Chain Financial Protection & Withdrawal Architecture (`Q-SHIELD-FIN`)

To defend real-world **FurlPay** payments, trading, settlement, and custodial reserves without waiting helplessly for global Layer-1 upgrades, `Q-SHIELD-FIN` enforces a **Defense-in-Depth Withdrawal & Key Lifecycle Architecture**:

```mermaid
flowchart LR
    REQ["Withdrawal / Settlement Request"] --> AUTH["1. Multi-Party Authorization Tier"]
    AUTH -->|"Hot/Warm Operational Auth"| HYBRID["RFC 10082 Composite Signature<br/>(ECDSA secp256k1 + ML-DSA-65)"]
    AUTH -->|"Treasury / Cold Root Auth"| STATELESS_STATEFUL["HSM Stateful NIST SP 800-208 (XMSS/LMS)<br/>+ SLH-DSA Offline Disaster Backup"]
    HYBRID --> ZKVERIFY["2. Integrity & Policy Verification<br/>(Reproducible ZK Proof + Lean 4 Replay Invariants)"]
    STATELESS_STATEFUL --> ZKVERIFY
    ZKVERIFY --> RAIL{"3. Target Settlement Rail"}
    RAIL -->|"Bitcoin"| BTC["Strict libsecp256k1 v0.8.0 + Zero Address Reuse<br/>Stage BIP-360 (P2MR) / PQSB Timelocked Escapes"]
    RAIL -->|"Ethereum / EVM"| ETH["EIP-8141 Frame Accounts (PQ Wallet Module)<br/>Fresh EOAs + Strict ecrecover EIP-2 Guards"]
    RAIL -->|"TLS / API / Custody IPC"| TLS["OpenSSL 4.1.1 X25519MLKEM768<br/>(Ready for Chrome Mar 2027 P-256 Distrust)"]
```

### Actionable Engineering Standards by Layer
1. **Zero Address Reuse & Public-Key Minimizing Custody (Bitcoin & Ethereum):**
   - Never hold treasury or customer pooled balances on exposed Bitcoin `P2PK`, reused addresses, or unguarded `P2TR` key-path scripts; prepare `BIP-360` (`P2MR`, `bc1z`) migration and evaluate script-locked **PQSB fallback recovery paths** for ultra-long time horizons if soft forks stall.
   - Treat every **Ethereum EOA** that executes one outbound transaction as permanently public-key-exposed; sweep and rotate, or migrate custody vaults onto **`EIP-8141` Frame Transaction** smart accounts supporting PQC verification modules (`leanSPHINCS` / hash-based or verified lattice verifiers).
2. **Quantum-Resistant Withdrawal Authorization (Off-Chain API & Custody Quorum):**
   - Authorize internal treasury transfers and institutional settlement instructions using **Hybrid Composite Signatures (`ECDSA secp256k1 + ML-DSA-65` per `RFC 10082`)** paired with monotonic anti-replay nonces, explicit `chainId`/rail domain separation, and hardware-enforced **`XMSS`/`LMS` (NIST SP 800-208)** root approvals inside FIPS HSMs.
   - Secure all inter-service transport and signing enclaves with **`X25519MLKEM768`** (`OpenSSL 4.1.1`) against Harvest-Now-Decrypt-Later (HNDL) traffic capture and eliminate ECDSA P-256 CA roots prior to Chrome's **March 15, 2027** distrust cutoff.
3. **Strict Implementation Safety & Anti-Fuzz Baseline:**
   - Prohibit unvalidated JS/WASM `secp256k1` wrappers (`CVE-2024-48930`, `CVE-2024-49364`) and pure-Python timing-leaky crypto in production paths; pin **`libsecp256k1 v0.8.0`** cleanly audited via **`AFL++ v5.03c` + LLVM `23.1.7` ASan/UBSan + `dudect`/`ctgrind`**.

---

## 6. Execution Roadmap, Prioritized Deliverables & Adversarial Challenge Protocol

To uphold **"Research before claims, proof before trust, security before speed, and independent verification before deployment,"** Q-SHIELD executes in **4 verifiable phases (2026–2029+)**:

| Phase | Target Window | Key Programme Deliverables & Exit Gates | Independent Verification Gate |
|---|---|---|---|
| **Phase 1: Reproducibility & Baseline** | **Q4 2026 – Q1 2027** | 1. Reproduce `arXiv:2603.28846` & `arXiv:2505.15917` resource models in open `Qualtran` notebooks (`Q-SHIELD-CIRCUIT`).<br/>2. Publish reproducible microbenchmark suite: `libsecp256k1 v0.8.0` vs. `ML-DSA` vs. `SLH-DSA` (`OpenSSL 4.1.1` / `liboqs v0.16.0`) (`Q-SHIELD-PQC`).<br/>3. Roll out `X25519MLKEM768` & rotate P-256 TLS CAs pre-March 15, 2027 (`Q-SHIELD-FIN`). | Public Docker/Nix reproducible benchmark artifacts + diff harness checks. |
| **Phase 2: ZK Integrity & Hardening** | **Q2 – Q4 2027** | 1. Deploy audited `SP1 Hypercube` proof verification pipeline enforcing **Veridise `Picus`** determinism & strict memory bounds (`Q-SHIELD-ZK`).<br/>2. Prototype **post-quantum recursive wrapper** benchmarks replacing BN254 Groth16 (WHIR / Binius / Greyhound comparison).<br/>3. Complete hybrid **`ECDSA + ML-DSA`** & **`SP 800-208` XMSS** withdrawal-auth specification (`Q-SHIELD-FIN`). | Red-team guest-forgery challenge explicitly modeled on Trail of Bits' v1 exploit. |
| **Phase 3: Lean 4 Formalization** | **2028** | 1. Publish **Lean 4 + `VCVio`** machine-checked proofs of **withdrawal transaction integrity, chain/txid domain separation, anti-replay monotonicity, and hybrid combiner soundness** (`Q-SHIELD-FORMAL`).<br/>2. Formalize Bitcoin Script stack/signature semantics (extending `pqsb-lean`) and ZK circuit equivalence (`ArkLib`/`Clean`). | Kernel replay verification via `leanchecker` with zero `sorry` / custom axioms (`propext`, `Classical.choice`, `Quot.sound` only). |
| **Phase 4: Multi-Chain Migration & External Challenge** | **2028 – 2030+** *(NIST IR 8547 Cutoff)* | 1. Integrate **`BIP-360` (`P2MR`)**, **`EIP-8141` PQ accounts**, and **Ethereum `leanXMSS`/`leanVM`** monitoring (`Dec 2028 / Dec 2029` targets).<br/>2. Host open cryptographic challenge bounties inviting independent researchers (academic, protocol, and security audit teams) to attempt key recovery, circuit forgery, or proof breaks prior to full institutional settlement rollout. | Zero unresolved P0/P1 findings across independent external audits & bug-bounty freezes before NIST Dec 31, 2030 classical deprecation. |

### Independent Challenge Invitation Criteria
No Q-SHIELD primitive, prover circuit, or authorization contract enters production custody until external cryptographers are publicly supplied:
1. Complete mathematical assumptions, pinned Lean 4 axiom dependency outputs (`#print axioms`), and exact `lake-manifest.json` locks;
2. Full reproducible C/Rust/Python benchmark harnesses (`AVX2`/`AVX-512`/`NEON`/CUDA + `AFL++` fuzz corpora);
3. Explicit negative test suites (tampered witnesses, integer wraps, register aliasing probes, mempool race simulations, and reorg/replay vectors).

---

## 7. Primary Verified Reference Index

1. **Google Quantum AI, Ethereum Foundation & Stanford (March 30–31, 2026):** R. Babbush, A. Zalcman, C. Gidney, M. Broughton, T. Khattar, H. Neven, T. Bergamaschi, J. Drake, D. Boneh — *"Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations"* (`arXiv:2603.28846`), plus **Trail of Bits** v1 SP1 zkVM proof-forgery analysis and v2 patches.
2. **Fault-Tolerant QEC & Neutral-Atom Resource Papers:** C. Gidney — *"How to factor 2048 bit RSA integers with less than a million noisy qubits"* (`arXiv:2505.15917`, May 2025); C. Gidney, N. Shutty, C. Jones — *Magic State Cultivation* (2024); M. Cain, Q. Xu, D. Bluvstein, J. Preskill et al. — *"Shor's algorithm is possible with as few as 10,000 reconfigurable atomic qubits"* (`arXiv:2603.28627`, March 2026); `Qualtran` (*Bloqs*) resource estimation framework.
3. **Succinct & ZK Infrastructure:** Uma Roy & Succinct Labs — `SP1`, `SP1 Turbo` (`v4.0`), `SP1 Hypercube` (`Jagged PCS`, `KoalaBear`, 16× RTX 5090 Ethereum real-time proving benchmarks), `Plonky3`, `Veridise Picus` / Cantina / Kalos audits.
4. **Ethereum Foundation Post-Quantum & Lean 4 Ecosystem:** Justin Drake — *Lean Ethereum*, `leanXMSS` / `leanSig`, `pq-devnet-2`, `leanVM` end-to-end formal verification (Nov 2026), binary-hash pivot (`SHA-2`/`Keccak`/`BLAKE2`), `EIP-8141` (Frame Transactions), `EIP-7932`, `Verified-zkEVM`, `ArkLib`, `Clean`, `CompPoly`, `VCVio`.
5. **NIST & Regulatory Standards (Checked Dec 2026):** FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), FIPS 206 Draft (`FN-DSA`), SP 800-208 (`XMSS`/`LMS`), **NIST IR 8547** (Oct 27, 2026), **RFC 10082** (Composite PQ Signatures), **EO 14412**, **OMB M-26-15**, NSA/CISA/ONCD Dec 2, 2026 Advisories, and Google Chrome's March 15, 2027 P-256 CA distrust policy.
6. **Bitcoin Cryptographic Baselines & Audits:** `bitcoin-core/secp256k1 v0.8.0`, Bitcoin Core `v31.3` / `v32.1`, `BIP-340/341/342/327/352`, `BIP-360` (`P2MR`), `BIP-361`, and Espresso Systems' *Practical Quantum Safe Bitcoin* (`PQSB-main` audit in [`PQSB_Codebase_Audit_and_Benchmarks_Report.md`](./PQSB_Codebase_Audit_and_Benchmarks_Report.md)).
