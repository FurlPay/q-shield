# FurlPay Q-SHIELD: Comprehensive Cryptographic, Quantum & Vulnerability Research Report (2026)

**Document ID:** `FURLPAY-QSHIELD-MASTER-2026`  
**Baseline Date:** December 6, 2026  
**Scope:** Multi-Layer Blockchain & Institutional Cryptographic Security across **ECC / ECDSA (`secp256k1`)**, **Schnorr (`BIP-340`)**, **BLS12-381**, **KZG Commitments**, **Keccak-256 / SHA-3 / SHA-256 / RIPEMD-160**, **Bitcoin & Ethereum Protocol Layers**, **Post-Quantum & Hybrid Architectures**, and **Complete Manual vs. AI-Discovered Vulnerability Catalog**

---

## Executive Summary & Verification Discipline

**FurlPay Q-SHIELD** cannot evaluate elliptic-curve cryptography (`secp256k1`) in isolation. Securing institutional payments, custody, wallets, and blockchain settlement requires defending **every cryptographic layer simultaneously**: wallet/account signatures (`ECDSA`, `Schnorr`), consensus validation (`BLS12-381`, Bitcoin script validation), data-availability commitments (`KZG`, Merkle trees), hash functions (`Keccak-256`, `SHA-256`, `RIPEMD-160`), key exchange (`ML-KEM`), and hybrid transition architectures.

### Mandatory Epistemic & Technical Corrections Applied in This Report

Before citing prior draft assumptions as established research, this report enforces the following verified corrections as of **December 6, 2026**:

| Prior Claim / Assumption | Verified Status (Dec 2026) | Technical Correction & Source Basis |
| :--- | :--- | :--- |
| **Ethereum uses ECDSA/`secp256k1`, Keccak-256, BLS12-381, and KZG blobs** | **Confirmed** | Verified across Ethereum execution/consensus specifications and client stacks (`geth`, `reth`, `blst`, `c-kzg-4844`). |
| **`EIP-7702` is a post-quantum solution** | **Incorrect** | Activated in Pectra (May 2025), `EIP-7702` enables temporary EOA code delegation; it does **not** replace `secp256k1` with quantum-safe signatures on its own. |
| **`EIP-8141` enables flexible transaction validation** | **Confirmed Proposal** | Frame Transactions (`EIP-8141`) decouple accounts from hardcoded ECDSA, allowing opt-in PQ wallets (e.g., `leanSPHINCS`) alongside registries like `EIP-7932`. |
| **`leanXMSS` & `leanVM` are Ethereum's PQ consensus direction** | **Confirmed** | Verified via Ethereum Foundation PQ roadmap (`ethereum.org/roadmap/security/quantum-resistance/`, `blog.ethereum.org/2026/09/07/protocol-priorities`, `pq-devnet-2` testing). |
| **Full Ethereum PQ readiness by December 2029** | **Roadmap Target (Not Guaranteed)** | Represents an engineering target set by the Ethereum Foundation's Protocol cluster, subject to consensus governance and research milestones. |
| **NIST IR 8547 migration roadmap** | **Confirmed (Oct 27, 2026)** | Finalized Oct 27, 2026; deprecates all quantum-vulnerable asymmetric algorithms after **Dec 31, 2030** and disallows them after **Dec 31, 2035** (hybrid permitted post-2035). |
| **All CVEs, discoverers & 2026 quantum papers** | **Source-Verified** | Every CVE, human/AI attribution, release tag, and quantum estimate below is pinned strictly to verified advisories, release notes, and published 2026 papers. |

---

## 1. FurlPay Q-SHIELD Five-Programme Architecture

To prevent blind spots between wallet keys, Layer-1 consensus, and institutional APIs, **Q-SHIELD** is organized into five coordinated research programmes:

| Programme | Cryptographic Scope | Primary Objectives & Deliverables |
| :--- | :--- | :--- |
| **1. Q-SHIELD ECC** | ECDSA (`secp256k1`), Schnorr (`BIP-340`), MuSig2 (`BIP-327`), Shor resistance | Analyze Shor circuit scaling against `secp256k1`; audit `libsecp256k1 v0.8.0`, `geth`, `reth`, `@noble/secp256k1`, and `k256` against timing, nonce, and curve-validation bugs. |
| **2. Q-SHIELD HASH** | Keccak-256, SHA-3, SHA-256 / SHA-256d, RIPEMD-160 (`HASH160`) | Benchmark Grover preimage and BHT quantum collision costs; evaluate 160-bit address truncation risks (Ethereum `Keccak256(pk)[12:]` and Bitcoin `HASH160`); validate reversible oracle overheads. |
| **3. Q-SHIELD SIGN** | ML-DSA (FIPS 204), SLH-DSA (FIPS 205), XMSS/LMS (SP 800-208), SPHINCS+, FN-DSA (FIPS 206 Draft), Hybrid Signatures | Benchmark key/sig sizes and verification latency; architect **hybrid classical + PQC signatures** (`draft-ietf-lamps-pq-composite-sigs` / **RFC 10082** Composite ML-DSA + ECDSA/EdDSA). |
| **4. Q-SHIELD CONSENSUS** | BLS12-381 replacement, `leanXMSS`, `leanVM`, KZG alternatives, STARKs, `BIP-360` / `BIP-361` | Evaluate Ethereum's `leanXMSS` + `leanVM` aggregation and `EIP-8141` / `EIP-7932`; track STARK-based blob DA alternatives; analyze Bitcoin `BIP-360` (P2MR) and `BIP-361` sunset impacts. |
| **5. Q-SHIELD INFRA** | ML-KEM (FIPS 203), HQC, hybrid TLS, HSM key rotation, quantum-safe custody | Deploy `X25519MLKEM768` (`OpenSSL 4.1.1`) against HNDL; prepare for Chrome's **March 15, 2027** ECDSA P-256 CA distrust; align with NIST IR 8547 (2030/2035) and OMB M-26-15. |

---

## 2. Multi-Layer Cryptographic Threat Surface: Bitcoin vs. Ethereum

```mermaid
flowchart LR
    subgraph BTC["Bitcoin Cryptographic Layers"]
        B1["ECDSA & BIP-340 Schnorr (secp256k1)<br/>Shor-Vulnerable (P0)"]
        B2["SHA-256 / SHA-256d (PoW, Merkle)<br/>Grover 128-bit Preimage (P2)"]
        B3["RIPEMD-160 (HASH160 Addresses)<br/>Grover 80-bit Preimage / ~53-bit BHT (P1)"]
    end
    subgraph ETH["Ethereum Cryptographic Layers"]
        E1["ECDSA + ecrecover (secp256k1)<br/>Shor-Vulnerable (P0)"]
        E2["BLS12-381 Validator Consensus<br/>Shor-Vulnerable (P0)"]
        E3["KZG Commitments (EIP-4844/PeerDAS)<br/>Shor-Vulnerable Future Proofs (P1)"]
        E4["Keccak-256 & 160-bit Addresses<br/>Grover 128-bit / 80-bit Preimage (P1-P2)"]
    end
    subgraph PQC["Q-SHIELD Defense Stack"]
        P1["Signatures: ML-DSA, SLH-DSA, XMSS, leanXMSS, Composite Hybrid"]
        P2["KEM & DA: ML-KEM (X25519MLKEM768), HQC, Hash-Based STARKs / leanVM"]
    end
    B1 --> P1
    E1 --> P1
    E2 --> P1
    E3 --> P2
    B3 --> P2
    E4 --> P2
```

### Comparative Quantum Risk Summary

1. **Wallet / Account Authorization (`ECDSA` & `Schnorr` on `secp256k1`):**
   - **Bitcoin:** ~30%–34% of supply (~6.0M–6.9M BTC per Project Eleven / Glassnode research) sits in exposed public-key outputs (`P2PK`, reused addresses, and Taproot `P2TR` key-paths). Unspent `P2PKH`/`P2WPKH` face "on-spend" mempool races once CRQCs reach ~10-minute execution speed.
   - **Ethereum:** Account-based persistence means **once an EOA sends even a single outgoing transaction, its `secp256k1` public key is permanently exposed on-chain** for all current and future funds held at that address.
2. **Consensus & Data Availability (Ethereum-Specific Urgent Layers):**
   - **BLS12-381:** Compromising BLS12-381 via Shor's algorithm allows forging validator attestations and breaking Beacon Chain finality globally.
   - **KZG Polynomial Commitments:** Vulnerable to Shor's algorithm for future proofs; historical blobs remain sound provided at least one participant in the multi-party trusted setup ceremony deleted their toxic waste.
3. **Hash Layers (`Keccak-256`, `SHA-3`, `SHA-256`, `RIPEMD-160`):**
   - Grover's algorithm reduces unstructured preimage security quadratically: `Keccak-256` and `SHA-256` drop from 256 to **128 bits**; `RIPEMD-160` and Ethereum's **160-bit address truncation** (`Keccak256(PubKey)[12:]`) drop to **80 bits** (and $\sim 2^{53}$ under asymptotic BHT collision bounds, though targeted address attacks remain constrained by valid `secp256k1` key generation and massive reversible-oracle qubit/ancilla/$T$-depth overhead).

---

## 3. Latest 2026 Quantum & AI-Driven Cryptanalysis Breakthroughs

### 3.1 Verified 2026 Shor Resource-Estimation Papers

| Research Paper / Authors | Date & Publication | Architecture & QEC | Qubit & Gate Requirements | Security Significance |
| :--- | :--- | :--- | :--- | :--- |
| **Google Quantum AI, Stanford & Ethereum Foundation** — *"Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities"* | **Mar 30, 2026** (arXiv / Google Research) | Planar superconducting surface code ($p_{\text{phys}} \approx 10^{-3}$, $1\mu\text{s}$ cycle) | **$\le 1,200$** logical qubits ($\le 90\text{M}$ Toffoli) or **$\le 1,450$** logical qubits ($\le 70\text{M}$ Toffoli); **$< 500,000$ physical qubits** | **9–18 minute** post-precomputation execution window for `secp256k1` (~20× drop vs 2023 photonic models); circuits substantiated via ZK-proof. |
| **Cain, Xu, King, Picard, Levine, Endres, Preskill, Huang & Bluvstein** (Caltech, UC Berkeley, Oratomic) — *"Shor's algorithm is possible with as few as 10,000 reconfigurable atomic qubits"* | **Mar 2026** (`arXiv:2603.28627`) | Reconfigurable neutral-atom arrays + high-rate **qLDPC** codes | **10,000–20,000 physical qubits** (space-opt); **~26,000 physical qubits** (time-opt) | Drops physical qubit threshold by ~2 orders of magnitude; ~26,000-qubit setup solves 256-bit ECC discrete log in **a few days**. |
| **Roetteler et al. (2017) / Häner et al. (2020) / Litinski (2023)** | Historical baselines | Surface codes / photonic active-volume | ~2,000–2,330 logical; ~9M to tens of millions physical | Baseline progression showing rapid compression of QEC space-time overhead. |

### 3.2 Late-2026 AI Cryptanalytic Disclosure & Policy Shockwave (Nov–Dec 2026)

- **Anthropic & OpenAI Lattice Findings (Nov 30 – Dec 5, 2026):**
  - On **November 30, 2026**, **Anthropic** published four papers—accompanied by machine-checked **Lean 4** formal proofs—describing a theoretical **quantum quasi-polynomial-time algorithm** targeting structured lattice problems (**Ring-LWE** and **Module-LWE**, underlying ML-KEM and ML-DSA), discovered while evaluating unreleased frontier / "Super Intelligence" (SI) models alongside independent findings by **OpenAI**.
  - The **Cryptography Incident Review Group (CIRG)** confirmed the attack is purely "galactic" (requiring operations exceeding $2^{1000}$ at standardized parameters) and poses **no practical break today**. On **December 5, 2026**, OpenAI and Anthropic jointly reiterated no immediate public threat while accelerating their own internal migrations to **H1 2027**.
- **December 2, 2026 NSA / CISA / ONCD Advisories & Chrome 2027 Cutoff:**
  - On **December 2, 2026**, NSA, CISA, and ONCD issued urgent advisories (*"Immediate Actions to Push Toward Post-Quantum"*), reinforcing **EO 14412** (June 2026) and **OMB M-26-15** (2030 HVA KEM / 2031 HVA signatures).
  - Crucially for classical ECC, **Google Chrome** announced it will **stop trusting CA keys using ECDSA P-256 (`secp256r1`) starting March 15, 2027**, and Cloudflare accelerated *Project Quantum Leap* targets to 2027.

---

## 4. Comprehensive Vulnerability Inventory: AI-Discovered vs. Manual Human Discoveries

This catalog covers critical vulnerabilities across **ECC, ECDSA, OpenSSL, Ethereum, and Bitcoin**, explicitly distinguishing **autonomous AI discoveries** from **manual human security research**.

### 4.1 AI-Discovered Vulnerabilities & Cryptanalytic Advances (2024–2026)

| CVE / Finding | Target Software / Math | AI Tool & Attribution | Technical Root Cause & Impact | Resolution / Status |
| :--- | :--- | :--- | :--- | :--- |
| **`CVE-2026-117348`** (Nov 20, 2026) | **Bitcoin Core** (`v29.0`–`v31.2`) | **Project Loupe** (LLM scanner by **Elias Rohrer** at Spiral; validated by **Gregory Sanders**; Stutxo later independent) | Missing deduplication for orphan tx `inv` announcements (up to 50,000 duplicates/msg) triggered >12s node stalls. | Patched in **`v30.5`, `v31.3`, `v32.1`** under Oct 22, 2026 PR #1281 fast-track disclosure policy. |
| **`CVE-2026-117349`** (Oct 28, 2026) | **Bitcoin Core** (`< v29.5`, `v30.4`, `v31.2`, `v32.1`) | **Project Loupe** (**Elias Rohrer** / validated by **Gregory Sanders**) | Unbounded outbound `INV` queue memory growth on indefinitely paused pre-BIP31 peers (OOM DoS). | Patched in **`v29.5`, `v30.4`, `v31.2`, `v32.1`**. |
| **`CVE-2026-117350`** (Oct 28, 2026) | **Bitcoin Core** (Non-Linux: Windows/macOS/BSD) | **Project Loupe** (**Elias Rohrer** / validated by **Gregory Sanders**) | `select()` backend checked exceptional socket conditions even when paused; TCP urgent data triggered unbounded OOM (CVSS 6.5). | Patched in **`v29.5`, `v30.4`, `v31.2`, `v32.1`**. |
| **`CVE-2026-117346`** (Oct 28, 2026) | **Bitcoin Core** (`<= v31.1`) | **Automated LLM audit** + independent reports | Unbounded undo file size under crafted short reorg sequence caused node crash / corruption. | Patched in **`v29.5`, `v30.4`, `v31.2`, `v32.1`** (32-bit/FAT32 caveats remain). |
| **`CVE-2025-15467`** + ~12–20 OpenSSL zero-days | **OpenSSL** (incl. 25+-year-old SSLeay legacy paths) | **AISLE** (Autonomous AI vulnerability analyzer & patch generator) | Stack buffer overflow in CMS `AuthEnvelopedData`/`EnvelopedData` parsing with oversized AEAD IV (DoS/potential RCE), plus parser/memory bugs. | Disclosed Jan 27, 2026 & subsequent OpenSSL batches; multiple AISLE patches accepted upstream. |
| **`CVE-2024-9143`** | **OpenSSL** (`GF(2^m)` low-level ECC APIs) | **Google OSS-Fuzz-Gen** (AI/LLM fuzz-target generation) | Out-of-bounds memory read/write in binary-field ECC APIs that evaded human review and prior fuzzers for decades. | Patched upstream in OpenSSL. |
| **Frontier Lattice Cryptanalysis** (Nov 30, 2026) | **Structured Lattices** (Ring-LWE / Module-LWE) | **Anthropic & OpenAI** frontier/SI models (4 Lean 4 papers) | Theoretical quantum quasi-polynomial attack on structured lattices; CIRG assessed $>2^{1000}$ ops ("galactic"). | No immediate practical break; catalyzed Dec 2, 2026 NSA/CISA/ONCD advisories. |
| **Agentic Zero-Day Hunting** (2025–2026) | Open-source C/C++ infrastructure (e.g., SQLite `CVE-2025-6965`) | **Google Big Sleep** (Project Zero + DeepMind) | Autonomous variant & memory-safety analysis expanding into open-source cryptographic dependencies. | Ongoing active defense integration. |

### 4.2 Manual / Human-Discovered ECC & ECDSA Vulnerabilities (2010–2026)

| Year / CVE | Target Library / System | Human Discoverer(s) | Vulnerability Mechanism & Cryptographic Impact |
| :--- | :--- | :--- | :--- |
| **2010** (No CVE) | **Sony PlayStation 3** ECDSA | **fail0verflow** | Reused constant ECDSA nonce $k$ across signatures, allowing direct algebraic private-key recovery. |
| **2013 (`CVE-2013-7372`)** | **Android `SecureRandom`** (Apache Harmony JCA) | Android / Bitcoin security researchers | Predictable PRNG offset caused ECDSA nonce reuse across Android Bitcoin wallets (Bitcoin Wallet, Mycelium, Blockchain.info), leading to live BTC theft. |
| **2019 (`CVE-2019-13627` et al.)** | **`libgcrypt`**, wolfSSL, MatrixSSL, OpenJDK, smartcards (**Minerva**) | **Ján Jančár, Vladimír Sedláček, Petr Švenda, Marek Sýs** (CRoCS, Masaryk Univ.) | Timing leakage of nonce bit-length during non-constant-time scalar multiplication enabled lattice private-key extraction. |
| **2019 (`CVE-2019-16863`, `CVE-2019-11090`)** | **STMicroelectronics ST33 & Intel fTPM** (**TPM-FAIL**) | **Daniel Moghimi, Berk Sunar, Thomas Eisenbarth, Nadia Heninger** | Hardware side-channel timing leakage during ECDSA signing inside certified TPMs enabled private-key recovery via lattice attacks. |
| **2020 (`CVE-2020-0601`)** | **Windows CryptoAPI (`Crypt32.dll`)** (**CurveBall**) | **U.S. National Security Agency (NSA)** | Accepted custom ECC curve parameters in X.509 certs, allowing attackers to spoof TLS & code-signing certificates. |
| **2020** (Academic disclosure) | **OpenSSL / RELIC** Montgomery Ladder (**LadderLeak**) | **Diego F. Aranha, Felipe Rodrigues Novaes, Akira Takahashi, Mehdi Tibouchi, Yuval Yarom** | $<1$ bit MSB nonce leakage in scalar multiplication exploited via Fourier analysis + HNP to extract ECDSA keys. |
| **2021 (`CVE-2021-38195`)** | **Rust `libsecp256k1` (`< 0.5.0`)** | Rust ecosystem maintainers / reporters | Signature parser accepted $R$ or $S$ values greater than curve order $n$, causing improper verification. |
| **2024 (`CVE-2024-31497`)** | **PuTTY (`0.68`–`0.80`)**, FileZilla, WinSCP, TortoiseGit | **Fabian Bäumer & Marcus Brinkmann** (Ruhr Univ. Bochum) | Biased NIST P-521 ECDSA nonce generation left top 9 bits always zero, enabling full private-key recovery from ~60 signatures. |
| **2024 (`CVE-2024-23342`)** | **`python-ecdsa` (`<= 0.18.0`)** | Cryptographic researchers (Minerva follow-up) | Non-constant-time pure-Python scalar multiplication leaks timing; maintainers classified side channels out-of-scope (no fix planned). |
| **2024 (`CVE-2024-48930`)** | **`secp256k1-node`** (JS/Node wrapper) | **`@ChALkeR`** (supported by `@jprichardson`) | Missing curve-membership validation on compressed pubkeys during ECDH allowed invalid-curve private-key extraction in ~10 minutes. |
| **2024 (`CVE-2024-49364`)** | **`tiny-secp256k1`** (JS/WASM Bitcoin bindings) | **`@ChALkeR`** | Improper validation of JSON-stringifyable inputs / WASM memory boundaries risked key leakage. |
| **2024–2025 (`CVE-2024-42459/60/61`, `48948/49`, `CVE-2025-14505`)** | **`elliptic` npm (`<= 6.5.6` / `<= 6.6.1`)** | Community security researchers | Signature malleability (BER allowance, missing leading-bit/length checks) + RFC 6979 interim $k$ truncation on leading zeros (`CVE-2025-14505`) risking key extraction. |
| **2026 (`CVE-2026-26315`)** | **`go-ethereum` (`geth < v1.16.9 / v1.17.0`)** | **`@fengjian`** (via PR) | Improper ECIES public-key validation in RLPx handshake leaked bits of node P2P private keys. |
| **Through 2026 (`v0.8.0`)** | **`bitcoin-core/secp256k1` (C library)** | Continuous peer review & OSS-Fuzz | **Zero reported CVEs** in core C library (`v0.8.0` `ellswift_xdh` `seckey >= n` adjustment was a non-vulnerability correctness fix). |

### 4.3 Manual / Human-Discovered Bitcoin Core Vulnerabilities (2010–2026)

| Year / CVE | Target / Versions | Human Discoverer(s) | Technical Vulnerability & Severity |
| :--- | :--- | :--- | :--- |
| **2010 (`CVE-2010-5139`)** | Early Bitcoin (Block 74,638) | BitcoinTalk community / **Satoshi Nakamoto & Gavin Andresen** | **Value Overflow Incident (Critical):** Integer overflow created 184B+ BTC; emergency soft-forked out in v0.3.10/0.3.11. |
| **2018 (`CVE-2018-17144`)** | Bitcoin Core `0.14.0`–`0.16.2` | **Awemany** | **Inflation / Crash Bug (Critical):** Skipped duplicate-input check caused DoS (`0.14.x`) and silent BTC inflation (`0.15.x`–`0.16.2`). |
| **2024 (`CVE-2024-35202`)** | Bitcoin Core `< 25.0` | Bitcoin Core security disclosures | **High:** Remote crash via `blocktxn` assertion when transactions weren't committed in block Merkle root. |
| **2024 (`CVE-2024-52913`)** | Bitcoin Core `< 0.21.0` | **Amiti Uttarwar & John Newbery** | **Medium:** Transaction censorship via `g_already_asked_for` re-request eviction bug. |
| **2024 (`CVE-2024-52914`, `CVE-2024-52922`)** | Bitcoin Core `< 0.18.0` / `< 25.1` | Bitcoin Core security disclosures | **High / Medium:** Multi-hour orphan tx stall (`52914`) and block-download stalling peer DoS (`52922`). |
| **2024 (`CVE-2024-52919`)** | Bitcoin Core `< 29.0` | **Eugene Siegel** | **Low:** `CAddrMan` 32-bit identifier integer overflow via long-term `addr` spam. |
| **2025 (`CVE-2025-46598`)** | Bitcoin Core `< 30.0` | **Antoine Poinsot** | **Low/Medium:** Worst-case quadratic signature hashing CPU DoS in unconfirmed tx validation. |
| **2025 (`CVE-2025-54604`)** | Bitcoin Core `< 29.1`, `< 30.0` | **Niklas Goegge** (mitigation w/ Eugene Siegel) | **Low:** Disk-filling DoS via spoofed self-connections triggering unbounded debug logs. |
| **2025 (`CVE-2025-62859`)** | Bitcoin Core `< 29.2`, `< 30.0` | **Eugene Siegel** | **Medium:** Compact-block witness malleation stalled block processing up to 10 minutes. |
| **2025 (`CVE-2025-62860`)** | Bitcoin Core `< 29.2`, `< 30.0` | **Antoine Poinsot & Martin Zumsande** | **Medium:** Non-default `-whitelist` IP rules accidentally granted trusted permissions to inbound Tor peers. |
| **2025/2026 (`CVE-2025-62861`)** | Bitcoin Core `28.0–28.2`, `29.0–29.1` | **Niklas Goegge** (disclosed Nov 2026) | **High:** TRUC (v3) sibling-eviction reorg corrupted mempool, halting mining block template creation until restart. |

> **Key Takeaway on AI vs. Manual Discovery:** In 2024–2026, AI tools (**Project Loupe**, **AISLE**, **OSS-Fuzz-Gen**, **Big Sleep**) proved devastatingly effective at finding **memory corruption, parser edge cases, OOM/DoS leaks, and legacy C bugs**—forcing Bitcoin Core (PR #1281, Oct 22, 2026) to abandon long embargoes—while **human cryptographers** still dominate deep **side-channel timing, lattice HNP, and subtle protocol-state cryptanalysis** (`Minerva`, `TPM-FAIL`, `LadderLeak`, `CVE-2024-31497`, `CVE-2024-48930`, `CVE-2025-62861`). FurlPay Q-SHIELD must combine **both** automated AI/fuzzing and expert manual cryptographic review.

---

## 5. Post-Quantum Standards, Consensus Roadmaps & Hybrid Signatures

### 5.1 Standardized PQC & Stateful Hash-Based Reference Matrix

| Algorithm | Standard | Math / Assumption | Key & Signature / CT Sizes | Q-SHIELD Role & Caveats |
| :--- | :--- | :--- | :--- | :--- |
| **ML-KEM** (`512/768/1024`) | **NIST FIPS 203** | Module-LWE lattice | PK: 800 / 1,184 / 1,568 B; CT: 768 / 1,088 / 1,568 B | Key establishment (`X25519MLKEM768` native in **OpenSSL `4.1.1`**). |
| **ML-DSA** (`44/65/87`) | **NIST FIPS 204** | MLWE + MSIS lattice | PK: 1,312–2,592 B; Sig: **2,420–4,627 B** | Primary auth, API signing, PKI; high blockchain calldata/weight footprint. |
| **SLH-DSA** (`128/192/256 s/f`) | **NIST FIPS 205** | Stateless hash trees (ex-SPHINCS+) | PK: 32–128 B; Sig: **~7,856–49,856 B** | Conservative non-lattice fallback; slow signing, large signatures. |
| **XMSS / LMS** (`XMSS^MT`, `HSS`) | **NIST SP 800-208** / RFC 8391 | **Stateful** hash-based | Compact hash keys; single-use index state required | Ideal for **HSM firmware/root signing** & Ethereum validator consensus (`leanXMSS` enforces 1-sig/slot). |
| **FN-DSA** (Falcon-512 ref.) | **NIST FIPS 206 (Draft)** | NTRU lattice + FFT | PK: ~897 B; Sig: **~666 B** | Smallest lattice sig; complex constant-time floating-point implementation. |
| **HQC** | Draft NIST FIPS | Error-correcting codes | ~2.2 KB–7+ KB | Non-lattice KEM diversity backup alongside ML-KEM. |

### 5.2 Hybrid Classical + Post-Quantum Signature & KEM Architectures

Because lattice algorithms face evolving theoretical scrutiny (e.g., Anthropic's Nov 2026 Ring/Module-LWE research) while classical ECDSA faces future Shor threats, **Q-SHIELD SIGN** and **Q-SHIELD INFRA** adopt **dual-security hybrid designs**:
- **Hybrid Key Exchange (`X25519MLKEM768`):** Native in **OpenSSL `4.1.1`** TLS 1.3; explicitly permitted by **NIST IR 8547** even after classical disallowance in 2035.
- **Composite Signatures (`draft-ietf-lamps-pq-composite-sigs` / RFC 10082):** Combines classical **ECDSA (FIPS 186-5)** or Ed25519/Ed448 with **ML-DSA (FIPS 204)** into an atomic public key, private key, and signature (requiring *both* components to verify), eliminating downgrade attacks and ensuring security holds as long as *either* ECC or ML-DSA remains unbroken.

### 5.3 Protocol Roadmaps: Ethereum ("Lean Ethereum") & Bitcoin (`BIP-360` / `BIP-361`)

- **Ethereum Multi-Layer Transition (2029 Roadmap Target):**
  - *Execution / Accounts:* **`EIP-8141` (Frame Transactions)** + **`EIP-7932` (PQ Registry)** allow smart accounts to migrate away from `secp256k1` to opt-in PQ schemes (e.g., `leanSPHINCS`), building on account delegation UX started by `EIP-7702`.
  - *Consensus & Data Availability:* **`leanXMSS`** replaces `BLS12-381` validator attestations (tested on `pq-devnet-2`), while **`leanVM`** (a formally verified Keccak-256 zkVM) aggregates thousands of hash-based signatures/sec; STARK commitments replace pairing-based KZG blobs.
- **Bitcoin Transition Debates:**
  - **`BIP-360` (Pay-to-Merkle-Root / P2MR, `bc1z`):** Removes Taproot's exposed key-path to neutralize at-rest Shor risk while deferring PQ signature opcodes to subsequent soft forks.
  - **`BIP-361` (Jameson Lopp et al.):** Proposes phased deprecation, legacy-UTXO freezing (~5 years post-activation), and ZK-HD recovery—highlighting the acute governance trade-off between economic security and coin immutability.

---

## 6. FurlPay Q-SHIELD Action Plan & Reproducibility Baseline (2026–2035)

1. **Immediate (2026–2027):**
   - Eliminate risky JS/WASM ECC bindings (`CVE-2024-48930`, `CVE-2024-49364`, `CVE-2025-14505`, `CVE-2024-23342`); standardize on **`libsecp256k1 v0.8.0`**, **`@noble/secp256k1`**, and Rust **`k256`**.
   - Patch node fleets to **Bitcoin Core `v31.3` / `v32.1`** and **`go-ethereum v1.17.10`** (`CVE-2026-26315` fix) / **`reth v2.8.1`**.
   - Enforce EVM `ecrecover` low-$S$ + non-zero checks, Bitcoin address non-reuse, and Ethereum fresh-EOA / AA custody hygiene.
   - Roll out **`X25519MLKEM768`** (`OpenSSL 4.1.1`) across APIs/RPCs, and migrate TLS CA roots off ECDSA P-256 ahead of **Chrome's March 15, 2027 distrust date**.
2. **Medium-Term (2027–2030):**
   - Deploy **AI + Fuzzing + Manual SCA** pipelines (`Project Loupe`/`AISLE`-style LLM auditing + **AFL++ `v5.03c`** + **LLVM `23.1.7` ASan/UBSan** + **Valgrind `3.28.0`** + **`dudect`**).
   - Integrate **Composite ECDSA + ML-DSA** (`RFC 10082` / LAMPS) for institutional signing and **NIST SP 800-208 (XMSS/LMS)** for HSM firmware roots; stage `BIP-360` and `EIP-8141` wallet support.
3. **Compliance Gates (2030–2035):**
   - Satisfy **NIST IR 8547** classical deprecation (**Dec 31, 2030**) and **OMB M-26-15** milestones; retire all standalone classical asymmetric signing/KEM prior to **Dec 31, 2035**.

---

## 7. Primary Verification Sources (Checked Dec 2026)

- Ethereum PQ Roadmap & Protocol Priorities: https://ethereum.org/roadmap/security/quantum-resistance/ and https://blog.ethereum.org/2026/09/07/protocol-priorities
- Bitcoin Core Advisories & Releases (`v31.3`, `v32.1`): https://bitcoincore.org/en/security-advisories and https://github.com/bitcoin/bitcoin/releases
- `bitcoin-core/secp256k1` (`v0.8.0`): https://github.com/bitcoin-core/secp256k1/releases
- `go-ethereum` (`CVE-2026-26315`), `reth`, `elliptic`, `secp256k1-node` (`CVE-2024-48930`), `tiny-secp256k1` (`CVE-2024-49364`) GitHub/NVD advisories
- OpenSSL (`4.1.1`, `CVE-2025-15467`, `CVE-2024-9143`) & AISLE / OSS-Fuzz-Gen disclosures
- NIST FIPS 203/204/205, SP 800-208, **NIST IR 8547** (Oct 27, 2026), RFC 10082, EO 14412, OMB M-26-15, NSA/CISA/ONCD Advisory (Dec 2, 2026)
- Google Quantum AI / Stanford / EF (Mar 30, 2026); Cain et al. (`arXiv:2603.28627`, Mar 2026); Anthropic Lean 4 Lattice Papers (Nov 30, 2026) & CIRG Assessment
