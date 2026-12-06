# FurlPay Q-SHIELD: Bitcoin Cryptographic & Post-Quantum Security Research Report

**Report ID:** `FURLPAY-QSHIELD-BTC-2026`  
**Research Baseline Date:** December 6, 2026  
**Target Scope:** Bitcoin Layer-1 & Wallet Infrastructure — **ECDSA (`secp256k1`)**, **Schnorr (`BIP-340` / Taproot)**, **MuSig2 (`BIP-327`)**, **Silent Payments (`BIP-352`)**, **SHA-256 / SHA-256d**, and **RIPEMD-160 (`HASH160`)**  
**Primary Software Baselines:** `bitcoin-core/secp256k1 v0.8.0` (with `v0.5.1`–`v0.7.1` regression matrix), Bitcoin Core `v31.3` / `v32.1`, AFL++ `v5.03c`, LLVM/Clang `23.1.7`, OpenSSL `4.1.1`, `liboqs v0.16.0`, NIST FIPS 203/204/205, NIST IR 8547 (Oct 27, 2026)

---

## Executive Summary & Core Bitcoin ECDSA Assessment

### What Matters Most for ECDSA in Bitcoin (Summary)

In Bitcoin, **ECDSA over the `secp256k1` curve** remains the dominant authorization mechanism for legacy (`P2PKH`, `P2SH`) and SegWit v0 (`P2WPKH`, `P2WSH`) UTXOs, making its implementation and cryptographic security critical to transaction integrity and private-key protection. Classically, `secp256k1` retains an unbroken ~128-bit security margin, so the primary near-term risks to Bitcoin ECDSA stem from **implementation and nonce-handling flaws**—specifically **nonce reuse or sub-bit nonce bias** (which enables private-key extraction via Hidden Number Problem lattice attacks, mitigated by RFC 6979 deterministic nonces), **signature malleability** (mitigated by strict BIP-66 DER encoding and BIP-62/146 low-$S$ enforcement in `libsecp256k1 v0.8.0`), and **missing curve validation in JS/WASM wrapper libraries** (such as `CVE-2024-48930` and `CVE-2024-49364`). From a **quantum-security perspective** for **FurlPay Q-SHIELD**, ECDSA (alongside BIP-340 Schnorr) is the single highest-priority vulnerability because **Shor's algorithm** breaks the Elliptic Curve Discrete Logarithm Problem in polynomial time—with March 2026 resource estimates dropping superconducting requirements to $< 500,000$ physical qubits (9–18 minute "on-spend" attack windows) and neutral-atom qLDPC estimates to 10,000–26,000 physical qubits—whereas Bitcoin's hash functions (**SHA-256** and **RIPEMD-160**) face only a milder quadratic speedup under **Grover's algorithm**.

### Key December 2026 Research Takeaways for Bitcoin

1. **Shor vs. Grover Asymmetry:** Shor's algorithm collapses `secp256k1` ECDSA and Schnorr security completely once a Cryptographically Relevant Quantum Computer (CRQC) exists; Grover's algorithm merely halves hash preimage bit-security (SHA-256: $256 \to 128$ bits; RIPEMD-160: $160 \to 80$ bits), constrained further by massive reversible-oracle qubit, ancilla, and $T$-depth overheads.
2. **Bitcoin's Dual Exposure ("At-Rest" vs. "On-Spend"):** Analytics from **Project Eleven** and Glassnode indicate **30%–34% of circulating BTC (~6.0M–6.9M BTC)** sits in outputs with public keys already exposed on-chain (`P2PK`, reused addresses, and **Taproot `P2TR` key-path outputs**). Meanwhile, unexposed hashed outputs (`P2PKH`, `P2WPKH`) still expose their public key in the mempool upon spending—falling inside the March 2026 **9–18 minute** superconducting Shor window relative to Bitcoin's ~10-minute block time.
3. **2026 Protocol & Regulatory Acceleration:** Draft **BIP-360 (Pay-to-Merkle-Root / P2MR, `bc1z`)** eliminates Taproot's exposed key-path to neutralize long-exposure risk, while **BIP-361** (authored by Jameson Lopp et al.) proposes a multi-phase sunset and freeze of legacy signatures. Concurrently, **NIST IR 8547** (finalized Oct 27, 2026) and the **Dec 2, 2026 NSA/CISA/ONCD advisories** reinforce deprecating classical ECC by **Dec 31, 2030** and disallowing it by **Dec 31, 2035**.

---

## 1. Bitcoin Cryptographic Primitives & Pinned 2026 Baseline

### 1.1 Cryptographic Primitive Threat Matrix

| Primitive | Bitcoin Role | Classical Security | Quantum Algorithm | Post-Quantum Residual Security | Q-SHIELD Priority |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ECDSA (`secp256k1`)** | Legacy (`P2PKH`, `P2SH`) & SegWit v0 (`P2WPKH`, `P2WSH`) sigs | ~128 bits (Pollard rho + GLV) | **Shor's Algorithm** | **0 bits (Broken on CRQC)** | **P0 — Critical** |
| **Schnorr (`BIP-340` / `secp256k1`)** | Taproot (`P2TR`, BIP-341/342), MuSig2 (`BIP-327`) sigs | ~128 bits (ROM/AGM tighter than ECDSA) | **Shor's Algorithm** | **0 bits (Broken on CRQC)** | **P0 — Critical** |
| **SHA-256 / SHA-256d** | Block PoW, TxID/wtxid, Merkle trees, `OP_SHA256`, `OP_HASH256`, tagged hashes | 256-bit preimage / 128-bit collision | **Grover's Algorithm** (+ BHT collision) | **128-bit preimage** / ~85–128-bit collision (depth-bound) | **P2 — Monitor / Long-term widen** |
| **RIPEMD-160 (`HASH160`)** | Address commitments: `RIPEMD160(SHA256(pk))` (`P2PKH`, `P2WPKH`, `P2SH`) | 160-bit preimage / 80-bit collision | **Grover's Algorithm** (+ BHT collision) | **80-bit preimage** / ~53-bit BHT collision | **P1 — Migrate to 256-bit script hashes** |

### 1.2 Pinned Software, Standards & Research Toolchain (December 6, 2026)

| Layer | Component | Pinned Version / Standard | Notes & Provenance |
| :--- | :--- | :--- | :--- |
| **ECC Library** | `bitcoin-core/secp256k1` | **`v0.8.0`** (commit `6e2c8bc`, Aug 3, 2026) | Baseline; regression compare against `v0.5.1` (Aug 2024), `v0.6.0` (Nov 2024), `v0.7.0` (Jul 2025), `v0.7.1` (Jan 2026) |
| **Bitcoin Node** | `bitcoin/bitcoin` | **`v31.3`** (Nov 20, 2026) / **`v32.1`** (Oct 27, 2026) | `v31.3` fixes `CVE-2026-117348`; test vendored `src/secp256k1` **independently** from standalone `v0.8.0` (Nov 2026 PR #36890 synced master to `a0e2e23...`) |
| **Compiler & Fuzzers** | LLVM/Clang & AFL++ | **Clang/LibFuzzer/ASan/UBSan `23.1.7`** (Dec 1, 2026); **AFL++ `v5.03c`** (Sep 2026) | Use exact `-O2`/`-O3` flags when testing `v0.8.0` `5x52` inlining |
| **Supporting Crypto & PQC** | OpenSSL & `liboqs` | **OpenSSL `4.1.1`** (Dec 1, 2026); **`liboqs v0.16.0`** (Jul 9, 2026) | Native FIPS 203/204/205 + `oqs-provider v0.12.0` |
| **Math, RNG & SCA Tools** | SageMath / PARI / Valgrind / RNG | **SageMath `10.10`**, **PARI/GP `2.19.1`**, **GMP `6.3.0`**, **Valgrind `3.28.0`**, **CMake `4.5.1`**, **Git `2.56.1`**, **Python `3.15.2`** | Pin commits for `oreparaz/dudect`, `agl/ctgrind`, `PractRand` (`0.94`/`pre0.95`), `usnistgov/SP800-90B_EntropyAssessment` |
| **Quantum Stack** | Qiskit & Cirq | **Qiskit `v2.6.2`**, **Qiskit Aer `v0.18.2`–`v0.18.4`**, **`qiskit-ibm-runtime v0.52.x`**, **Cirq `v1.7.0`** | Test hardware telemetry on IBM **Nighthawk R2** (`ibm_phoenix`/`ibm_chicago`, 120 qubits) / **Nighthawk R3** (520 qubits, Nov 2026) |
| **Standards** | Classical & PQ Standards | SEC 1 v2.0, SEC 2 v2.0, FIPS 186-5, RFC 6979, BIP-340/341/342/327/352/360/361, SP 800-90A/B/C (90C Final Sep 2025), FIPS 203/204/205, **NIST IR 8547** (Oct 27, 2026) | EO 14412 (Jun 2026), OMB M-26-15, NSA/CISA/ONCD Dec 2, 2026 advisory |

---

## 2. Classical & Implementation Security Analysis (ECDSA, Schnorr, Hash Layers)

### 2.1 `secp256k1` Domain Parameters & GLV Constants

- **Equation:** $y^2 \equiv x^3 + 7 \pmod p$ ($a = 0$, $b = 7$, cofactor $h = 1$).
- **Prime $p$:** `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F`
- **Order $n$:** `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141`
- **Generator $G$:**
  - $G_x = \texttt{0x79BE667EF9DCBBAC55A06295CE870B07029BFCCB2DCE28D959F2815B16F81798}$
  - $G_y = \texttt{0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8}$
- **GLV Endomorphism ($\psi(x,y) = (\beta x \bmod p, y) = \lambda P$):**
  - $\beta = \texttt{0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EE}$
  - $\lambda = \texttt{0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72}$
- **Classical ECDLP Status:** Pollard's rho with negation ($\sqrt{\pi/4} \approx 0.886$) and the 6-fold GLV symmetry offers only a constant factor speedup ($\approx \sqrt{2}$ to $2\times$), leaving `secp256k1` at ~128-bit classical strength. The largest public interval-restricted classical record remains **114 bits** (2020 GPU Kangaroo cluster).

### 2.2 Bitcoin ECDSA & Schnorr Implementation Vectors

1. **`libsecp256k1 v0.8.0` Behavioral & Security Changes:**
   - **No CVEs** have been discovered in `bitcoin-core/secp256k1` through `v0.8.0`.
   - **Performance & Codegen:** `v0.8.0` force-inlines 64-bit `5x52` field multiplication/squaring (~11% speedup in ECDSA/Schnorr verify). FurlPay must re-run `valgrind_ctime_test` / `ctgrind` and `dudect` on Clang `23.1.7` `-O2`/`-O3` binaries to verify the optimizer does not introduce secret-dependent branches.
   - **Removed Symbols:** `v0.8.0` drops `secp256k1_schnorrsig_sign` (use `secp256k1_schnorrsig_sign32`) and `secp256k1_context_no_precomp` (use `secp256k1_context_static`), and fixes `secp256k1_ellswift_xdh` to reject secret keys $\ge n$.
   - **Silent Payments (`BIP-352`) & MuSig2 (`BIP-327`):** `v0.8.0` adds `secp256k1_silentpayments.h`, while `v0.6.0+` provides `secp256k1_musig.h`. MuSig2 requires strictly single-use `secnonce` objects to prevent Wagner $k$-sum concurrent-session attacks.
2. **Wrapper Library Failures (Critical Risk):**
   - **`secp256k1-node` (`CVE-2024-48930`):** Missing curve-membership checks on compressed public keys during ECDH enabled private-key recovery in ~10 minutes.
   - **`tiny-secp256k1` (`CVE-2024-49364`):** Unsafe input/WASM boundary handling risked key leakage. FurlPay must never rely on unverified JS/WASM shims over native `libsecp256k1 v0.8.0`.
3. **Nonce Security & Lattice Attacks (HNP):**
   - Repeating $k$ or leaking even **$<1$ bit per signature** (e.g., *LadderLeak* via cache/timing) turns ECDSA recovery into a Hidden Number Problem solvable via LLL/BKZ or lattice sieving with predicates.
   - Enforce RFC 6979 for ECDSA and BIP-340 `aux_rand32` for Schnorr, and prohibit reusing keys/nonces across ECDSA and Schnorr without domain separation.
4. **Bitcoin Core Advisories & Disclosure Policy (2024–2026):**
   - **Bitcoin Core v31.3** (Nov 20, 2026) fixes **`CVE-2026-117348`** (duplicate orphan tx announcement stall discovered via AI-assisted scanning in Project Loupe).
   - **Oct 2026 Advisories (`v31.2`/`v32.1`):** Fixed `CVE-2026-117349` (pre-BIP31 OOM), `CVE-2026-117350` (non-Linux TCP urgent OOM, CVSS 6.5), and `CVE-2026-117346` (undo file overflow), alongside **PR #1281** (Oct 22, 2026) accelerating public disclosure for easily discoverable flaws.
   - Note that the late-2025 Brink-funded **Quarkslab/OSTIF audit** covered Bitcoin Core P2P, mempool, and validation—not standalone `libsecp256k1`.

---

## 3. Quantum Threat Assessment: Shor vs. Grover on Bitcoin

```mermaid
flowchart TD
    BTC["Bitcoin Cryptographic Stack"] --> ECC["ECDSA & BIP-340 Schnorr (secp256k1)"]
    BTC --> HASH["SHA-256 / SHA-256d & RIPEMD-160"]
    ECC -->|"Shor's Algorithm (Polynomial)"| E1["At-Rest Exposure: ~30-34% BTC<br/>(P2PK, Reused Addresses, P2TR Key-Path)"]
    ECC -->|"Shor's Algorithm (Polynomial)"| E2["On-Spend Mempool Window:<br/>9-18 min (Mar 2026 Google QAI est.) vs ~10 min Block"]
    HASH -->|"Grover's Algorithm (Quadratic)"| H1["SHA-256: 256 -> 128-bit Preimage<br/>Sequential Oracle / High T-Depth"]
    HASH -->|"Grover's Algorithm (Quadratic)"| H2["RIPEMD-160 (HASH160): 160 -> 80-bit Preimage<br/>~53-bit BHT Collision"]
```

### 3.1 Shor's Algorithm on Bitcoin (`secp256k1`) — 2026 Resource Breakthroughs

| Research Milestone | Error Correction & Hardware Model | Logical Qubits | Physical Qubits | Gate Cost & Estimated Runtime | Bitcoin Operational Impact |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Roetteler et al. (2017) / Häner et al. (2020)** | Baseline surface codes | ~2,330 | Tens of millions | ~$10^{10}$–$10^{11}$ Toffoli gates | Long-horizon multi-decade threat |
| **Litinski (2023)** | Photonic / active-volume | ~2,000 | ~9,000,000 | ~50M Toffoli gates | First major active-volume compression |
| **Google Quantum AI, Stanford & EF (Mar 30, 2026)** | Planar surface code ($p_{\text{phys}} \approx 10^{-3}$, $1\mu\text{s}$ cycle) | **$\le 1,200$** (low-qubit) / **$\le 1,450$** (low-gate) | **$< 500,000$** | **$\le 90\text{M}$ / $\le 70\text{M}$ Toffoli gates**; **9–18 min** post-precomputation | **Encroaches on Bitcoin's ~10-min block window** ("on-spend" mempool interception once CRQC exists). Verified via ZK-proof. |
| **Cain et al. — Caltech / UC Berkeley / Oratomic (`arXiv:2603.28627`, Mar 2026)** | Reconfigurable neutral atoms + high-rate **qLDPC** codes | Encoded via qLDPC | **10,000–20,000** (space-opt) / **~26,000** (time-opt) | **Few days** for 256-bit ECC at ~26,000 physical qubits | Drops physical qubit threshold by ~2 orders of magnitude; threatens **at-rest exposed pubkeys** first. |

- **Current Hardware Gap (Dec 2026):** IBM's **Nighthawk R2** (120 qubits, 100 kHz reset) and **Nighthawk R3** (520 qubits, Nov 2026) remain 2–3 orders of magnitude below fault-tolerant CRQC thresholds. Small-curve Qiskit/Cirq Shor tests validate compilation pipelines only.

### 3.2 Grover's Algorithm on SHA-256 and RIPEMD-160

- **SHA-256 / SHA-256d (PoW, Merkle Trees, `OP_SHA256`, `OP_HASH256`):**
  - Grover's algorithm reduces unstructured preimage search from $2^{256}$ to $2^{128}$ oracle evaluations.
  - Evaluating 64 rounds of SHA-256 inside a reversible quantum oracle (studied by **Grassl**, **Amy**, and **Jaques**) requires hundreds of data qubits plus thousands of ancilla qubits to uncompute intermediate additions ($\boxplus$), rotations, and Choice/Majority gates, creating enormous **$T$-gate counts** and **$T$-depth** under surface-code magic-state distillation.
  - Because Grover is inherently sequential (non-parallelizable without losing quadratic speedup) and Bitcoin difficulty adjusts automatically, quantum PoW mining remains vastly slower and costlier than classical SHA-256 ASICs across foreseeable hardware generations.
- **RIPEMD-160 (`HASH160` = `RIPEMD160(SHA256(pk))`):**
  - Used in `P2PKH`, `P2SH`, and `P2WPKH` address commitments. Grover lowers preimage resistance from $2^{160}$ to **$2^{80}$**, and BHT quantum collision scaling shrinks 80-bit classical collision security to roughly **$2^{53}$**.
  - **Crucial Mitigation Nuance:** While 80-bit quantum preimage is weaker than SHA-256's 128-bit margin, an attacker searching for a colliding `HASH160` preimage for a *funded address* must find a hash matching a *valid `secp256k1` public key whose private key they know* (or break ECDSA via Shor anyway). Still, FurlPay Q-SHIELD should prefer 256-bit script hashes (`P2WSH` / future `P2MR`) over 160-bit commitments for long-lived custody.

### 3.3 Bitcoin Address Exposure Breakdown

| Script / Address Type | Public Key Exposed Before Spend? | Hash Wrapper | Quantum Attack Vector |
| :--- | :--- | :--- | :--- |
| **`P2PK`** (Early/Satoshi coins) | **Yes (On-chain at rest)** | None | Immediate long-exposure Shor target |
| **Reused `P2PKH` / `P2WPKH`** | **Yes (Exposed by prior spend)** | `HASH160` bypassed | Long-exposure Shor target (~30–34% supply total with `P2PK`/`P2TR`) |
| **`P2TR` (Taproot Key-Path)** | **Yes (Tweaked pubkey in scriptPubKey)** | None on key-path | Long-exposure Shor target even without address reuse |
| **Unspent Fresh `P2PKH` / `P2WPKH` / `P2WSH`** | **No (Hidden until spend)** | `HASH160` / `SHA-256` | Short-exposure "on-spend" mempool race (9–18 min superconducting window) |
| **Draft `BIP-360` (`P2MR`, `bc1z`)** | **No (Key-path removed)** | Merkle root (`SHA-256`) | Blocks long-exposure; awaits PQ opcodes for short-exposure |

---

## 4. Bitcoin Post-Quantum Migration: BIP-360, BIP-361 & Q-SHIELD Architecture

### 4.1 Consensus Proposals & Block-Weight Economics

- **BIP-360 — Pay-to-Merkle-Root (`P2MR`, `bc1z`, SegWit v2):** Co-authored by Hunter Beast, Ethan Heilman, and Isabel Foxen Duke. Retains Taproot's script-tree Merkle commitment while removing the key-path spend completely—protecting cold storage from long-exposure Shor attacks without immediately changing consensus signature opcodes.
- **BIP-361 — Post Quantum Migration and Legacy Signature Sunset:** Authored by Jameson Lopp and collaborators. Proposes (A) disallowing sends to vulnerable legacy addresses, (B) freezing unmigrated legacy ECDSA/Schnorr UTXOs after ~5 years post-activation, and (C) ZK-based HD wallet recovery mechanisms. Sparks fierce governance debate over immutability vs. preventing quantum market collapse.
- **PQC Signature Block-Weight Impact (4,000,000 WU Block Limit):**
  - Classical ECDSA / BIP-340 Schnorr: **64–71 bytes** (16–18 vbytes in witness).
  - **ML-DSA (FIPS 204):** `ML-DSA-44` = **2,420 B** (PK 1,312 B); `ML-DSA-65` = **3,309 B** (PK 1,952 B); `ML-DSA-87` = **4,627 B** (PK 2,592 B) — ~38×–72× larger signatures.
  - **SLH-DSA (FIPS 205):** Conservative hash-only security (`128s`/`f`–`256s`/`f`), PK 32–128 B, but **~7,856–49,856 B signatures** (~123×–700× larger), severely compressing block throughput unless paired with witness discounts or STARK aggregation.
  - **FN-DSA (FIPS 206 Draft / Falcon-512):** ~666 B signature / ~897 B PK, but complex floating-point constant-time signing.

### 4.2 FurlPay Q-SHIELD Actionable Bitcoin Roadmap (2026–2035)

| Phase | Target Window | Action Items for FurlPay Q-SHIELD (Bitcoin) |
| :--- | :--- | :--- |
| **Phase A: Immediate Classical & Transport Hardening** | **2026–2027** | 1. Link wallets strictly to `libsecp256k1 v0.8.0` (eliminate JS/WASM wrappers).<br>2. Upgrade Bitcoin Core nodes to **`v31.3`** / **`v32.1`**.<br>3. Enforce strict non-reuse of addresses and migrate high-value custody away from key-path-exposed `P2TR` toward multi-sig/script-hash custody (`P2WSH` until `BIP-360` activates).<br>4. Deploy **OpenSSL `4.1.1` `X25519MLKEM768`** for all Bitcoin node RPC, custody API, and backup channels, plus **ML-DSA-65/87** & **SLH-DSA** for HSM/firmware signing (`liboqs v0.16.0` / OpenSSL `4.1.1`). |
| **Phase B: Protocol Readiness & Testing** | **2028–2029** | 1. Implement `BIP-360` (`bc1z` P2MR) signet/testnet support and automated UTXO sweep tooling.<br>2. Maintain CI fuzzing (`AFL++ v5.03c` + `LLVM 23.1.7`), `dudect`, and `valgrind 3.28.0` taint tests across standalone `libsecp256k1` and Bitcoin Core's `src/secp256k1` subtree. |
| **Phase C: NIST IR 8547 Compliance & On-Chain PQC** | **2030–2035** | 1. Meet **Dec 31, 2030** NIST IR 8547 deprecation gate for all off-chain ECC/RSA infrastructure (retaining hybrid modes where permitted).<br>2. Execute mainnet UTXO migration to quantum-safe Bitcoin script opcodes once consensus soft forks stabilize, prior to the **Dec 31, 2035** classical disallowance boundary. |

---

## 5. Verification & Provenance Checklist

Every FurlPay Q-SHIELD Bitcoin audit run must archive a signed manifest recording: `bitcoin-core/secp256k1` tag/commit (`v0.8.0` / `6e2c8bc`), `bitcoin/bitcoin` tag (`v31.3`), standalone vs. subtree isolation flag, Clang `23.1.7` flags, AFL++ `v5.03c` / LibFuzzer seeds and SHA-256 corpus hashes, SageMath `10.10` / PARI `2.19.1` / Valgrind `3.28.0` logs, `dudect` Welch $t$-statistics, and Qiskit `v2.6.2` / IBM backend calibration records.

### Primary References (Verified Dec 2026)
- `bitcoin-core/secp256k1` Releases (`v0.5.1`–`v0.8.0`): https://github.com/bitcoin-core/secp256k1/releases
- Bitcoin Core Releases (`v31.3`, `v32.1`) & Advisories: https://github.com/bitcoin/bitcoin/releases and https://bitcoincore.org/en/security-advisories
- BIP-340 / BIP-341 / BIP-342 / BIP-327 / BIP-352 / BIP-360 (P2MR) / BIP-361
- NIST FIPS 203, 204, 205; NIST SP 800-90A/B/C; **NIST IR 8547** (Oct 27, 2026); EO 14412; OMB M-26-15; NSA/CISA/ONCD Advisory (Dec 2, 2026)
- Google Quantum AI, Stanford & EF (Mar 30, 2026): *"Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities"*
- Cain et al. (Mar 2026): *"Shor's algorithm is possible with as few as 10,000 reconfigurable atomic qubits"* (`arXiv:2603.28627`)
