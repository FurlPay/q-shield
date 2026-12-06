# FurlPay Q-SHIELD: Ethereum Cryptographic & Post-Quantum Security Research Report

**Report ID:** `FURLPAY-QSHIELD-ETH-2026`  
**Research Baseline Date:** December 6, 2026  
**Target Scope:** Ethereum Execution, Account & Consensus Cryptography — **ECDSA (`secp256k1`, `ecrecover`, EIP-2)**, **Keccak-256 (Hashing, State Tries & 160-Bit Address Derivation)**, **BLS12-381 (Beacon Chain Consensus)**, **KZG Commitments (EIP-4844 / PeerDAS)**, and **Post-Quantum Account Abstraction (`EIP-7702`, `EIP-7932`, `EIP-8141`, `leanXMSS`, `leanVM`)**  
**Primary Baselines:** `go-ethereum` (`geth`) `v1.17.10`, `reth` `v2.8.0`/`v2.8.1`, `@noble/secp256k1`, `k256`, `blst`, `c-kzg-4844`, `libsecp256k1 v0.8.0`, OpenSSL `4.1.1`, `liboqs v0.16.0`, AFL++ `v5.03c`, LLVM/Clang `23.1.7`, NIST IR 8547 (Oct 27, 2026)

---

## Executive Summary

For **FurlPay Q-SHIELD**, Ethereum's cryptographic attack surface spans **ECDSA over `secp256k1`** (traditional Externally Owned Account [EOA] transaction signing and EVM `ecrecover`), **Keccak-256** (transaction/state hashing and 20-byte address derivation), and two consensus/data-availability primitives built on pairing-friendly elliptic curves (**BLS12-381** and **KZG commitments**). From a quantum-security standpoint, **ECDSA, BLS12-381, and KZG** carry the highest urgency because **Shor's algorithm** breaks Abelian elliptic-curve discrete logarithms in polynomial time, whereas **Keccak-256** faces only a milder quadratic speedup under **Grover's algorithm**.

### Key December 2026 Research Findings for Ethereum

1. **Account-Model Persistence Amplifies EOA Exposure:** Unlike Bitcoin's unspent-transaction-output (UTXO) model, Ethereum uses persistent account balances. An EOA that has **never sent a transaction** hides behind its 160-bit Keccak-256 address commitment; however, **once a single outgoing transaction is broadcast, the account's `secp256k1` public key becomes permanently exposed on-chain** for all current and future balances held at that address.
2. **2026 Quantum Estimates & Ethereum Foundation Involvement:** On **March 30, 2026**, **Google Quantum AI**, **Stanford**, and the **Ethereum Foundation** published updated Shor resource estimates reducing `secp256k1` fault-tolerant requirements to **$\le 1,200$–$1,450$ logical qubits** ($70\text{M}$–$90\text{M}$ Toffoli gates) and **$< 500,000$ superconducting physical qubits** (9–18 minute post-precomputation execution), while **Caltech / UC Berkeley / Oratomic** (`arXiv:2603.28627`) demonstrated **10,000–26,000 reconfigurable neutral-atom qubits** with qLDPC codes.
3. **"Lean Ethereum" & 2029 Post-Quantum Readiness Target:** The Ethereum Foundation formalized a dedicated Post-Quantum Security team targeting full protocol PQC readiness by **December 2029**, centered on **EIP-7702** (live since Pectra, May 2025), **EIP-7932** (PQ Algorithm Registry), **EIP-8141** (Frame Transactions for PQ wallets such as `leanSPHINCS`), **`leanXMSS`** (replacing BLS12-381 validator signatures), and **`leanVM`** (a formally verified Keccak-based zkVM aggregating thousands of hash-based signatures per second).
4. **Active Classical CVEs in Ethereum Infrastructure (2026):** Client and library bugs remain an immediate classical risk—highlighted by **`CVE-2026-26315`** in `go-ethereum` (RLPx ECIES public-key validation flaw leaking bits of the P2P node key, patched in `v1.16.9`/`v1.17.0`), alongside P2P DoS flaws (`CVE-2026-26314`, `CVE-2026-22868`) and JS/WASM `secp256k1` wrapper CVEs (`CVE-2024-48930`, `CVE-2024-49364`).

---

## 1. Ethereum Cryptographic Stack & Pinned 2026 Baseline

### 1.1 Cryptographic Primitive Threat Matrix

| Primitive | Ethereum Protocol Role | Classical Security | Quantum Algorithm | Post-Quantum Residual Security | Q-SHIELD Priority |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ECDSA (`secp256k1` + `ecrecover`)** | EOA transaction signatures, EIP-712 typed signatures, `0x01` precompile | ~128 bits (Pollard rho + GLV) | **Shor's Algorithm** | **0 bits (Broken on CRQC)** | **P0 — Critical** |
| **BLS12-381 Signatures (`blst`)** | Beacon Chain validator attestations & sync committees | ~128-bit pairing curve | **Shor's Algorithm** | **0 bits (Finality forgery on CRQC)** | **P0 — Critical (Protocol L1)** |
| **KZG Commitments (`c-kzg-4844`)** | EIP-4844 blobs & Fusaka PeerDAS data availability | ~128-bit pairing curve + trusted setup | **Shor's Algorithm** | **0 bits for future proofs** (past blobs protected if 1 trusted participant was honest) | **P1 — Protocol transition to STARKs** |
| **Keccak-256 (Full 256-bit)** | Tx hashes, block/state/storage MPT tries, `CREATE2`, signature digests | 256-bit preimage / 128-bit collision | **Grover's Algorithm** (+ BHT collision) | **128-bit preimage** / ~85-bit BHT collision (depth/QEC limited) | **P2 — Quantum-robust** |
| **Keccak-256 Address Truncation (160-bit)** | EOA/contract address: `Keccak256(PubKey)[12:]` | 160-bit preimage / 80-bit birthday collision | **Grover's / BHT** | **80-bit preimage** / ~53-bit BHT collision (bound by valid `secp256k1` keygen) | **P1 — Avoid unmigrated reliance; adopt AA** |

### 1.2 Ethereum Network Upgrades & Client/Library Baseline (December 6, 2026)

| Component | Version / Milestone (Dec 2026) | Technical & Security Context |
| :--- | :--- | :--- |
| **Network Upgrades** | **Pectra** (May 2025); **Fusaka** (Dec 3, 2025); **Glamsterdam** (Hoodi testnet Dec 15, 2026; Mainnet target Jan 26, 2027) | Pectra activated **EIP-7702**; Fusaka activated **PeerDAS**; Glamsterdam combines *Amsterdam* EL (EIP-7928 block-level access lists) + *Gloas* CL (EIP-7732 ePBS). |
| **`go-ethereum` (`geth`)** | **`v1.17.10`** (*Soil Reducer*) | Patches **`CVE-2026-26315`** (fixed in `v1.16.9`/`v1.17.0` — ECIES RLPx pubkey validation leak), `CVE-2026-26314`, `CVE-2026-22868`. |
| **`reth` (Rust Ethereum)** | **`v2.8.0` / `v2.8.1`** (Reth 2.0 line) | Supports Amsterdam/Hoodi configs; uses pure-Rust **`k256`** / Alloy crypto stack. |
| **JS/TS ECC Library** | **`@noble/secp256k1`** | Pure-TS/JS, zero-dependency, Cure53-audited, RFC 6979 deterministic; avoids `secp256k1-node` (`CVE-2024-48930`) & `tiny-secp256k1` (`CVE-2024-49364`) risks. |
| **Rust ECC Library** | **`k256` (`RustCrypto/elliptic-curves`)** | Pure-Rust `no_std`, constant-time & low-$S$ normalized following historical NCC Group audits (avoid legacy Rust `libsecp256k1 <0.5.0` `CVE-2021-38195`). |
| **C / BLS / KZG Stack** | **`libsecp256k1 v0.8.0`**, **`blst`**, **`c-kzg-4844`** | Core C ECC reference (`v0.8.0` commit `6e2c8bc`), BLS12-381 signatures, and EIP-4844/7594 KZG multi-scalar ops (`g1_lincomb_fast`). |
| **Fuzzing, Math & PQC Toolchain** | **AFL++ `v5.03c`**, **LLVM/Clang `23.1.7`**, **OpenSSL `4.1.1`**, **`liboqs v0.16.0`**, **Valgrind `3.28.0`**, **SageMath `10.10`**, **Qiskit `v2.6.2`**, **Cirq `v1.7.0`** | Aligned with NIST FIPS 203/204/205, **NIST IR 8547** (Oct 27, 2026), EO 14412, OMB M-26-15, and Dec 2, 2026 NSA/CISA/ONCD advisories. |

---

## 2. Classical & Implementation Security Analysis (ECDSA, `ecrecover`, Keccak-256)

### 2.1 Ethereum ECDSA Protocol Rules & EVM Pitfalls

1. **EIP-2 Low-$S$ Enforcement & `ecrecover` (`0x01`) Divergence:**
   - Since Homestead (**EIP-2**), Ethereum consensus rejects **transaction signatures** with $s > n/2$ to prevent transaction-hash malleability.
   - **Critical Smart-Contract Gotcha:** The EVM **`ecrecover` precompile (`0x01`) itself still accepts high-$S$ signatures** for backward compatibility, and returns `0x0000...0000` on invalid signatures rather than reverting. Smart contracts or relayers verifying off-chain EIP-712 / permit signatures without enforcing $s \le n/2$ and checking `recovered != address(0)` remain vulnerable to **signature malleability and zero-address bypasses**.
2. **RLPx Network Handshake Vulnerability (`CVE-2026-26315`):**
   - `go-ethereum` disclosed a critical cryptographic vulnerability in RLPx P2P handshakes caused by improper **ECIES public-key validation**, enabling malicious peers to extract bits of a node's P2P private key. Patched in `v1.16.9` and `v1.17.0` (`v1.17.10` current). This demonstrates the exact same invalid-curve / missing-validation bug class seen in `secp256k1-node` (`CVE-2024-48930`).
3. **Nonce Leakage & Lattice Attacks (HNP):**
   - Like Bitcoin, Ethereum ECDSA uses $k$ per signature; reusing $k$ across two transactions (e.g., faulty hardware wallet RNGs, bad custom signers) leaks the private key algebraically in one step, while sub-bit side-channel leakage (*LadderLeak*) enables LLL/BKZ Hidden Number Problem recovery. Enforcing **RFC 6979** (as in `@noble/secp256k1`, `k256`, and `libsecp256k1 v0.8.0`) eliminates RNG-induced bias.
4. **Differential & Fuzz Testing Targets for FurlPay (Ethereum):**
   - Fuzz `ecrecover` (`0x01`), EIP-155 `v` encoding, EIP-2718/1559/7702 RLP/typed-tx signature parsing, and EIP-712 domain-separator hashing across `geth v1.17.10`, `reth v2.8.x`, `k256`, `@noble/secp256k1`, and `libsecp256k1 v0.8.0` using **AFL++ `v5.03c`** + **LLVM `23.1.7` ASan/UBSan** + **Valgrind `3.28.0`**.

---

## 3. Quantum Threat Assessment: Shor vs. Grover on Ethereum

```mermaid
flowchart TD
    ETH["Ethereum Cryptographic Stack"] --> SHOR["Shor-Vulnerable Primitives"]
    ETH --> GROVER["Grover-Resistant Hash Layer"]
    SHOR --> EOA["ECDSA (secp256k1 / ecrecover)<br/>Exposed forever after 1st outgoing tx"]
    SHOR --> BLS["BLS12-381 Consensus<br/>Validator finality forgery risk"]
    SHOR --> KZG["KZG Commitments (EIP-4844/PeerDAS)<br/>Future DA proof risk"]
    GROVER --> K256["Keccak-256 (256-bit)<br/>128-bit quantum preimage"]
    GROVER --> ADDR["160-bit Address Truncation<br/>80-bit preimage / ~53-bit BHT bound"]
```

### 3.1 Shor's Algorithm on Ethereum's Elliptic Curves (`secp256k1` & `BLS12-381`)

- **March 2026 Resource Thresholds:**
  - **Google Quantum AI, Stanford & Ethereum Foundation (Mar 30, 2026):** Demonstrated that 256-bit `secp256k1` Shor circuits fit within **$\le 1,200$ logical qubits** ($\le 90\text{M}$ Toffoli gates) or **$\le 1,450$ logical qubits** ($\le 70\text{M}$ Toffoli gates), translating to **$< 500,000$ superconducting physical qubits** and a **9–18 minute** post-precomputation attack window.
  - **Caltech / UC Berkeley / Oratomic (`arXiv:2603.28627`, Mar 2026):** Reconfigurable neutral-atom arrays with high-rate qLDPC codes require **10,000–20,000 physical qubits** (space-efficient) or **~26,000 physical qubits** (solving 256-bit ECDLP in days).
- **Ethereum-Specific Attack Windows:**
  - **Active EOAs (Long-Exposure):** Any EOA that has signed $\ge 1$ transaction has already revealed its `secp256k1` public key via `(v, r, s)` recovery on-chain. Once a CRQC arrives, attackers can systematically drain active EOAs without waiting for new transactions.
  - **Fresh/Dormant EOAs (Short-Exposure):** An EOA that has only *received* ETH/tokens keeps its public key hidden behind `Keccak256(PubKey)[12:]` until it broadcasts its first outgoing tx. Because Ethereum slots occur every **12 seconds** (far shorter than the 9–18 minute CRQC window), a pre-mined/unconfirmed mempool race is harder on single blocks—**unless** the first outgoing transaction leaves funds behind or stalls in a congested mempool.
  - **Beacon Chain (`BLS12-381`) & KZG (`EIP-4844`):** Breaking BLS12-381 threatens **protocol consensus finality** globally rather than individual balances. For KZG, multi-party trusted-setup randomness prevents retroactive forgery of historical blobs (assuming $\ge 1$ honest ceremony participant), though future DA layers must migrate off pairings.

### 3.2 Grover's Algorithm on Keccak-256 and 160-Bit Address Derivation

- **Keccak-256 (Full 256-Bit Digest):**
  - Grover's algorithm halves effective preimage bit-security from **256 bits to 128 bits** ($\mathcal{O}(2^{128})$ oracle evaluations), while Brassard–Høyer–Tapp (BHT) quantum collision finding scales asymptotically as $2^{256/3} \approx 2^{85}$.
  - **Reversible Quantum Circuit Reality:** Translating the 24-round `Keccak-f[1600]` sponge permutation into a reversible quantum oracle requires thousands of **logical qubits** (1,600-bit state plus massive ancilla workspace to explicitly uncompute intermediate garbage bits), scaling to **millions of physical surface-code qubits** and extreme circuit depths/decoherence barriers. Full Keccak-256 remains **robustly post-quantum secure**.
- **Ethereum 160-Bit Address Truncation (`Keccak256(PubKey)[12:]`):**
  - Truncating Keccak-256 to the last 20 bytes (160 bits) caps classical collision resistance at $2^{80}$ (birthday) and Grover preimage resistance at **$2^{80}$** (with theoretical $n/3$ BHT collision near $\sim 2^{53}$).
  - **Practical Constraint:** An attacker cannot pick arbitrary 64-byte strings to invert an address—the preimage must be a **valid `secp256k1` public key whose private key is known**, coupling any preimage search to elliptic-curve key generation and multi-million-qubit Keccak reversible circuits. Nevertheless, long-term post-quantum account designs should move to 256-bit (or 256-bit-equivalent) address/script commitments rather than 160-bit legacy addresses.

---

## 4. Ethereum Post-Quantum Roadmap ("Lean Ethereum") & FurlPay Q-SHIELD Architecture

### 4.1 Core Ethereum PQ Initiatives & EIPs (2025–2026)

- **Ethereum Foundation 2029 Target & "Lean Ethereum":** The EF Post-Quantum Security team aims for full post-quantum readiness across execution, consensus, and data availability by **December 2029**, simplifying protocol complexity ("Lean Ethereum") across four pillars: validator signatures, data availability, account signatures, and L2 ZK-proof systems.
- **Key Protocol Building Blocks:**
  1. **`EIP-7702` (Activated in Pectra, May 2025):** Lets EOAs delegate execution to smart-contract code within transactions—an essential bridge for wallet UX and key rotation, though legacy EOA keys themselves remain `secp256k1`-bound at the protocol layer unless migrated completely.
  2. **`EIP-7932` (PQ Algorithm Registry):** Establishes a standardized registry and precompile interface for plugging non-ECDSA/post-quantum signature verification schemes into Ethereum accounts and address derivation.
  3. **`EIP-8141` (Frame Transactions):** Splits transactions into ordered call frames, enabling **Post-Quantum Account Infrastructure (PQAI)** where smart accounts validate transactions using quantum-safe schemes (such as `leanSPHINCS`) natively without disruptive one-off transaction types.
  4. **`leanXMSS` & `leanVM` (Consensus Layer):** Replaces Shor-vulnerable **BLS12-381** validator attestations with hash-based **`leanXMSS`** signatures, batched and compressed at thousands of signatures/sec by **`leanVM`**—a minimal Keccak-256-optimized zkVM that achieved end-to-end formal verification milestones in 2026.

### 4.2 FurlPay Q-SHIELD PQC Sizing & Off-Chain Integration

| Algorithm | Role in FurlPay Q-SHIELD (Ethereum) | Key / Signature Sizes | Trade-offs & Deployment Status |
| :--- | :--- | :--- | :--- |
| **ML-KEM-768 / 1024** (FIPS 203) | RPC / JSON-RPC / Validator & Custody TLS 1.3 (`OpenSSL 4.1.1`) | PK: 1,184 / 1,568 B; CT: 1,088 / 1,568 B | Deploy **now** via `X25519MLKEM768` to defeat Harvest-Now-Decrypt-Later. |
| **ML-DSA-44 / 65 / 87** (FIPS 204) | Custody API auth, signing services, smart-account off-chain verification | PK: 1,312–2,592 B; Sig: **2,420–4,627 B** | Fast verification; high EVM calldata/gas cost unless paired with ZK aggregation or EIP-7932 precompiles. |
| **SLH-DSA / `leanXMSS` / `leanSPHINCS`** (FIPS 205 / EF) | Hash-based fallback & EF consensus/wallet target | PK: 32–128 B; Sig: **~7,856–49,856 B** | Pure hash assumptions; requires `leanVM` / ZK batching on-chain. |
| **FN-DSA (Falcon-512, FIPS 206 Draft)** | Compact EVM PQ candidate | PK: ~897 B; Sig: **~666 B** | Lowest EVM calldata footprint among lattice sigs; requires constant-time FP implementation. |

### 4.3 FurlPay Q-SHIELD Ethereum Risk Register & Roadmap (2026–2035)

| Risk ID | Target | Threat / Finding | Severity | FurlPay Q-SHIELD Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| **ETH-R1** | Execution Nodes (`geth`) | `CVE-2026-26315` RLPx ECIES pubkey validation leaks node key bits; P2P DoS CVEs | **Critical** | Patch `go-ethereum` to **`v1.17.10`** (`>= v1.17.0`) and monitor `reth v2.8.x` releases. |
| **ETH-R2** | Smart Contracts & Signers | `ecrecover` (`0x01`) accepts high-$S$ and returns `address(0)` on error; JS wrappers suffered `CVE-2024-48930` | **High** | Enforce EIP-2 low-$S$ + non-zero signer checks in all contracts; standardize on Cure53-audited **`@noble/secp256k1`**, Rust **`k256`**, or `libsecp256k1 v0.8.0`. |
| **ETH-R3** | Active EOA Custody | Once an EOA sends $\ge 1$ tx, its `secp256k1` pubkey is permanently exposed on-chain to future Shor attacks | **High (Strategic)** | Use **fresh single-use EOAs** for intermediate custody or migrate to **ERC-4337 / EIP-7702 smart accounts** prepared for EIP-7932/8141 PQ key rotation; zero-out/retire exposed EOAs during PQ transition. |
| **ETH-R4** | API & Node Transport | HNDL interception against RPC, sequencer, and key-share channels | **High** | Enable **`X25519MLKEM768`** (`OpenSSL 4.1.1`) across all node, wallet, and custody APIs immediately. |
| **ETH-R5** | Governance Compliance | **NIST IR 8547** (Oct 27, 2026) deprecates classical ECC post-Dec 31, 2030 and disallows post-Dec 31, 2035 | **Medium–High** | Complete off-chain PQC migration (`ML-KEM`, `ML-DSA`) before **2030**; align on-chain wallet transition with EF's **2029** Lean Ethereum / EIP-8141 target. |

---

## 5. Verification, Fuzzing & Provenance Requirements

All FurlPay Q-SHIELD Ethereum evaluations must run differential tests across `go-ethereum v1.17.10`, `reth v2.8.x`, `@noble/secp256k1`, `k256`, and `libsecp256k1 v0.8.0` using **AFL++ `v5.03c`**, **LLVM/Clang `23.1.7` (ASan/UBSan/LibFuzzer)**, **Valgrind `3.28.0`**, **`dudect`**, **SageMath `10.10`**, and **Qiskit `v2.6.2` / Cirq `v1.7.0`**, archiving commit hashes, compiler flags, corpus SHA-256 digests, and quantum calibration snapshots.

### Primary References (Verified Dec 2026)
- Ethereum Foundation Post-Quantum & Lean Ethereum Roadmap (`leanXMSS`, `leanVM`, `EIP-7702`, `EIP-7932`, `EIP-8141`): https://ethereum.org
- Ethereum Client Releases & Advisories: `go-ethereum` (`v1.17.10`, `CVE-2026-26315`), `reth` (`v2.8.0`/`v2.8.1`), `c-kzg-4844`, `blst`, `@noble/secp256k1`, `RustCrypto/elliptic-curves` (`k256`)
- NIST FIPS 203, 204, 205; NIST SP 800-90A/B/C; **NIST IR 8547** (Oct 27, 2026); EO 14412; OMB M-26-15; NSA/CISA/ONCD Advisory (Dec 2, 2026)
- Google Quantum AI, Stanford & Ethereum Foundation (Mar 30, 2026): *"Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities"*
- Cain et al. (Mar 2026): *"Shor's algorithm is possible with as few as 10,000 reconfigurable atomic qubits"* (`arXiv:2603.28627`)
