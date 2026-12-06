# FurlPay ECC Security Research Report & 12-Phase Technical Baseline

**Document Version:** v1.0 (Compiled Research Baseline)  
**Research Baseline Date:** December 6, 2026  
**Target Organization:** FurlPay (Wallet, Key-Management & Transaction Infrastructure)  
**Scope:** Bitcoin Elliptic-Curve Cryptography (`secp256k1`, ECDSA, BIP-340 Schnorr, BIP-327 MuSig2, BIP-352 Silent Payments), `libsecp256k1`, Bitcoin Core, Fuzzing & Side-Channel Engineering, Mathematical Cryptanalysis, Quantum Threat Resource Estimation, and Post-Quantum Cryptography (PQC) Migration

---

## Executive Summary

This report synthesizes the **FurlPay 12-Phase ECC Security Research Framework** against verified **December 2026** software releases, cryptographic standards, vulnerability disclosures, quantum cryptanalysis milestones, and post-quantum transition mandates.

### Key Research Conclusions (As of December 6, 2026)

1. **Core Classical Cryptography Remains Mathematically Sound—Implementation & Wrapper Layers Are the Primary Classical Risk:**
   - The `secp256k1` elliptic curve retains an unbroken ~128-bit classical security margin against Pollard's rho with negation and GLV endomorphism optimizations (the largest public range-restricted classical ECDLP record remains 114 bits).
   - `bitcoin-core/secp256k1` (**v0.8.0**, released August 3, 2026) shows **no known CVEs** in the core C library. Its v0.8.0 release added native **Silent Payments (BIP-352)**, a runtime SHA-256 compression hook, an ~11% verification speedup in the 64-bit `5x52` field arithmetic path, and a correctness fix in `secp256k1_ellswift_xdh` for secret keys $\ge n$.
   - Conversely, downstream wrapper ecosystems (such as `secp256k1-node` **CVE-2024-48930** and `tiny-secp256k1` **CVE-2024-49364**) suffered critical key-recovery flaws due to missing curve/point validation or unsafe bindings, reinforcing why FurlPay must isolate and verify exact C/wrapper boundaries.

2. **Bitcoin Core Disclosure & Subtree Architecture Evolved Significantly in Late 2026:**
   - **Bitcoin Core v31.3** (released November 20, 2026) patches **CVE-2026-117348** (orphan transaction announcement deduplication DoS, discovered via AI-assisted scanning in Project Loupe). Following Bitcoin Core's October 22, 2026 disclosure policy update (PR #1281), "easily discoverable" bugs receive immediate coordinated releases rather than prolonged embargoes.
   - Bitcoin Core's parallel **v32.1** release (October 27, 2026; `v32.0` was pulled) and November 2026 PR #36890 (`src/secp256k1` subtree sync to upstream commit `a0e2e23a71bf2aaae910f81cb2bd8aa0ae49d544` addressing Clang 24 volatile unsequenced warnings) highlight why FurlPay must **never conflate standalone `libsecp256k1` tags with Bitcoin Core's vendored `src/secp256k1` subtree**.

3. **2026 Quantum Resource Estimates Dramatically Compressed the Projected Hardware Threshold for Breaking `secp256k1`:**
   - **Google Quantum AI / Stanford / Ethereum Foundation (March 2026)** reduced superconducting surface-code Shor estimates for `secp256k1` to **$\le 1,200$–$1,450$ logical qubits** ($70\text{M}$–$90\text{M}$ Toffoli gates) and **$< 500,000$ physical qubits**, with a precomputed **"on-spend" attack window of 9–18 minutes**—overlapping Bitcoin's ~10-minute block interval.
   - **Caltech / UC Berkeley / Oratomic (arXiv:2603.28627, March 2026)** showed that reconfigurable neutral-atom qubits paired with high-rate qLDPC codes could run Shor's algorithm with **10,000–20,000 physical qubits** (and solve 256-bit ECDLP in a few days at **~26,000 physical qubits**).
   - IBM's **Nighthawk R2** (120 qubits, 100 kHz reset) and **Nighthawk R3** (520 qubits, November 2026 QDC) remain far below fault-tolerant CRQC scale, so small-curve Shor experiments validate quantum circuit compilation rather than breaking 256-bit `secp256k1`.

4. **Regulatory & Bitcoin Post-Quantum Deadlines Accelerated sharply in Q4 2026:**
   - **NIST IR 8547** (finalized **October 27, 2026**) **deprecates all quantum-vulnerable public-key algorithms (including all ECC/RSA key sizes) after December 31, 2030**, and **disallows them after December 31, 2035**—while explicitly permitting hybrid cryptography post-2035.
   - **Executive Order 14412** (June 2026), **OMB M-26-15**, and the **December 2, 2026 NSA/CISA/ONCD advisories** (issued after AI labs disclosed novel cryptanalytic insights on lattice assumptions—which officials confirmed pose *no immediate break* to deployed ECC or ML-KEM/ML-DSA) mandate accelerated migration toward **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)**, and **FIPS 205 (SLH-DSA)**.
   - Within Bitcoin, **BIP-360 (Pay-to-Merkle-Root / P2MR, `bc1z`)** removes the Taproot key-path to mitigate long-exposure attacks, while full short-exposure mitigation awaits PQC opcodes (where 2,420–49,856-byte signatures impose major block-weight trade-offs against 64–71-byte ECDSA/Schnorr signatures).

> **Critical Epistemic Distinctions**
> - A clean fuzzing campaign establishes implementation robustness within its tested harness and input space; it does **not** prove mathematical unbreakability of the ECDLP.
> - Demonstrating Shor's algorithm or Pollard's rho on small/weakened curves validates attack tooling; it is **not** evidence of breaking full 256-bit `secp256k1`.

---

## 1. Core Cryptographic, Software & Tooling Version Baseline

### 1.1 Cryptographic Algorithms & Official Standards Baseline

| Component | Standard / Specification | Status (Dec 2026) | Research & FurlPay Purpose |
| :--- | :--- | :--- | :--- |
| **Elliptic Curve** | `secp256k1` (SEC 2 v2.0) | Fixed Standard | 256-bit Koblitz curve parameters ($y^2 = x^3 + 7 \pmod p$) |
| **ECDSA** | SEC 1 v2.0; NIST FIPS 186-5 (2023) | Active (Deprecated post-2030 per NIST IR 8547) | Legacy & SegWit v0 Bitcoin transaction signatures |
| **Deterministic Nonce** | RFC 6979 | Active Standard | HMAC-DRBG deterministic ECDSA $k$ generation |
| **Schnorr** | BIP-340 | Active Standard | 64-byte x-only Taproot signatures |
| **Taproot / Tapscript** | BIP-341 / BIP-342 | Active Standard | SegWit v1 key-path & Merkle script-tree spending |
| **MuSig2** | BIP-327 | Active Standard | 2-round Schnorr multi-signature aggregation |
| **Silent Payments** | BIP-352 | Active (`libsecp256k1` v0.8.0) | Non-interactive reusable payment codes |
| **P2MR (Quantum-Hardened)** | BIP-360 (Draft) | Draft (2026) | Pay-to-Merkle-Root (`bc1z`, SegWit v2) eliminating key-path exposure |
| **Hashing / MAC / KDF** | SHA-256 (FIPS 180-4); HMAC (FIPS 198-1); HKDF (RFC 5869) | Active Standards | Message digests, tagged hashes, RFC 6979, BIP-32/352 key derivation |
| **RBG & Entropy** | NIST SP 800-90A Rev. 1; SP 800-90B; SP 800-90C | SP 800-90C Finalized **Sep 2025** | CSPRNG, entropy source min-entropy & RBG constructions |
| **ECC Math Reference** | RFC 6090 | Informational RFC | Fundamental ECC group & arithmetic definitions |
| **PQC Key Encapsulation** | NIST FIPS 203 (**ML-KEM**) | Final Standard | Lattice KEM (`ML-KEM-512/768/1024`) for TLS/API transport |
| **PQC Signatures (Lattice)** | NIST FIPS 204 (**ML-DSA**) | Final Standard | Lattice signatures (`ML-DSA-44/65/87`) |
| **PQC Signatures (Hash)** | NIST FIPS 205 (**SLH-DSA**) | Final Standard | Stateless hash-based fallback signatures (`128/192/256`, `s/f`) |
| **PQC Signatures (Compact)** | NIST FIPS 206 Draft (**FN-DSA** / Falcon) | Draft (Expected late 2026–2027) | Compact NTRU-lattice signatures (~666 B sig for Falcon-512) |
| **PQC Backup KEM** | **HQC** (Hamming Quasi-Cyclic) | Draft FIPS in development | Code-based KEM backup to diversify away from lattices |
| **PQC Transition Roadmap** | **NIST IR 8547** | Finalized **Oct 27, 2026** | Deprecates classical asymmetric crypto after **Dec 31, 2030**; disallows after **Dec 31, 2035** |

### 1.2 `libsecp256k1` & Bitcoin Core Release Testing Matrix

| Software / Release | Release Date | Key Technical / Security Changes | Research Role |
| :--- | :--- | :--- | :--- |
| **`libsecp256k1` v0.5.1** | Aug 1, 2024 | Stability & patch release for downstream subtree integration | Historical regression baseline |
| **`libsecp256k1` v0.6.0** | Nov 4, 2024 | Added **MuSig** (`secp256k1_musig.h`); stronger stack secret clearing; removed `secp256k1_scratch_space` | Historical MuSig & secret-clearing baseline |
| **`libsecp256k1` v0.7.0** | Jul 21, 2025 | CMake promoted to full support; `const` static context pointers; removed `ec_privkey_*` aliases; ECDH optimizations | API & arithmetic regression baseline |
| **`libsecp256k1` v0.7.1** | Jan 26, 2026 | Minor stack-secret clearing security improvements; parallel unit test framework; build fixes | Maintenance & security comparison |
| **`libsecp256k1` v0.8.0** | **Aug 3, 2026** (commit `6e2c8bc`) | **Silent Payments (BIP-352)** module; `secp256k1_context_set_sha256_compression`; ~11% 64-bit `5x52` field speedup; `secp256k1_ellswift_xdh` rejects `seckey >= n`; removed `secp256k1_context_no_precomp` & `secp256k1_schnorrsig_sign` | **Primary standalone ECC baseline** |
| **Bitcoin Core v31.0** | Apr 20, 2026 | Major 31.x branch point | Branch reference |
| **Bitcoin Core v31.3** | **Nov 20, 2026** | Patches **CVE-2026-117348** (orphan tx announcement DoS) & PR #35878 (unique tx INVs) | **Primary Bitcoin Core baseline** |
| **Bitcoin Core v32.1 / Master** | **Oct 27, 2026** (v32.1) | Current 32.x line (`v32.0` pulled); Nov 2026 PR #36890 updated `src/secp256k1` subtree to upstream `a0e2e23a71bf2aaae910f81cb2bd8aa0ae49d544` (Clang 24 volatile fix) | Forward compatibility & subtree tracking |

> **Subtree Isolation Rule:** FurlPay must compile and test standalone `libsecp256k1 v0.8.0` **separately** from Bitcoin Core `v31.3`'s vendored `src/secp256k1` directory. Minor Bitcoin Core point releases (`v31.1`–`v31.3`) backport P2P/consensus patches without necessarily pulling newer upstream `bitcoin-core/secp256k1` feature tags.

### 1.3 Complete Pinned Research Toolchain (December 6, 2026)

In the original specification, supporting math, side-channel, randomness, and quantum tools were marked for exact environment pinning. The table below captures verified **December 2026** stable versions alongside the framework's primary compiler and fuzzer baseline:

| Category | Tool | Pinned Version / Release (Dec 2026) | Release / Provenance Notes |
| :--- | :--- | :--- | :--- |
| **Fuzzer** | **AFL++** | **`v5.03c`** | Released Sep 2026; PCGUARD allowlist/denylist fixes, shared-mem LLVM passing, aarch64 Frida parity |
| **Compiler / Sanitizers** | **LLVM / Clang / LibFuzzer / ASan / UBSan** | **`23.1.7`** (`llvmorg-23.1.7`) | Released Dec 1, 2026 (`23.1.8` scheduled mid-Dec 2026) |
| **Supporting Crypto** | **OpenSSL** | **`4.1.1`** | Released Dec 1, 2026; native FIPS 203/204/205 + `X25519MLKEM768` TLS 1.3 default; fixes 16 CVEs |
| **Build & VCS** | **CMake / Git / Python** | **CMake `4.5.1`** / **Git `2.56.1`** / **Python `3.15.2`** | CMake (Nov 19/30, 2026); Git (Nov 30, 2026); Python (Oct 25, 2026) |
| **Math / Algebra** | **SageMath / PARI/GP / GMP** | **SageMath `10.10`** / **PARI/GP `2.19.1`** / **GMP `6.3.0`** | SageMath 10.10 (Sep 28, 2026); PARI/GP 2.19.1 (Nov 15, 2026) |
| **Memory & Timing** | **Valgrind** | **`3.28.0`** | Released Oct 23, 2026 |
| **Side-Channel Tools** | **dudect / ctgrind** | Pin exact Git commit (`oreparaz/dudect`, `agl/ctgrind`) | For modern Valgrind 3.28.0, use direct Valgrind `VALGRIND_MAKE_MEM_UNDEFINED` client requests or Timecop if `ctgrind` patches lag |
| **Randomness Suites** | **PractRand / NIST 90B Tool** | **PractRand `0.94` / `pre0.95`** (or C++23 forks); **`usnistgov/SP800-90B_EntropyAssessment`** | Pin exact Git commit hash of fork/NIST repo and `sp800-90b` PyPI package |
| **Post-Quantum Library** | **Open Quantum Safe (`liboqs`)** | **`v0.16.0`** (`oqs-provider v0.12.0`) | `liboqs` Jul 9, 2026 (removed legacy SPHINCS+, patched CVE-2026-44519); `oqs-provider` Oct 2026 |
| **Quantum SDKs** | **Qiskit / Qiskit Aer / Cirq** | **Qiskit `v2.6.2`** / **Aer `v0.18.2`–`v0.18.4`** / **Cirq `v1.7.0`** | Qiskit v2.6.2 (Nov 2026, C API core); Aer (Oct 2026, reduced maintenance); Cirq v1.7.0 (Jun 29, 2026); `qiskit-ibm-runtime v0.52.x` |

---

## 2. Three Research Tracks & 12-Phase Deep-Dive Findings

```mermaid
flowchart LR
    T1["Track 1: Mathematical & ECC Core<br/>Phases 1, 2, 3, 9"] --> P12["Phase 12: Independent Validation,<br/>Provenance & FurlPay Audit"]
    T2["Track 2: Implementation, Fuzzing & Side-Channels<br/>Phases 4, 5, 6, 7, 8"] --> P12
    T3["Track 3: Quantum & Post-Quantum Migration<br/>Phases 10, 11"] --> P12
```

---

### Track 1: ECC Breaking and Mathematical Research (Phases 1, 2, 3, and 9)

#### Phase 1 — ECDSA Security Testing

- **Objective:** Evaluate Bitcoin's ECDSA implementation for mathematical edge cases, encoding malleability, differential discrepancies, and wrapper-layer bypasses.
- **Pinned Standards & Software:** `secp256k1`, SEC 1 v2.0, FIPS 186-5 (2023), RFC 6979, `libsecp256k1 v0.8.0`, Bitcoin Core `v31.3`, OpenSSL `4.1.1`, AFL++ `v5.03c`, LibFuzzer/ASan/UBSan (LLVM `23.1.7`), Python `3.15.2`.
- **2026 Research Findings & Threat Landscape:**
  - `libsecp256k1 v0.8.0` continues to enforce Bitcoin consensus strictness—most notably **low-$S$ normalization** ($s \le n/2$, preventing third-party transaction malleability per BIP-62/146) and **strict DER signature parsing** (BIP-66)—via `secp256k1_ecdsa_verify` and `secp256k1_ecdsa_signature_parse_der`.
  - In `v0.8.0`, aggressive force-inlining of the 64-bit `5x52` field multiplication and squaring routines delivered up to an **~11% speedup** on ECDSA verification under GCC and MSVC without altering consensus outputs.
  - Real-world ECDSA compromises between 2024 and 2026 occurred **not** in `libsecp256k1`, but in JavaScript/WASM wrappers (`tiny-secp256k1` **CVE-2024-49364** involving JSON-stringifyable objects/WASM memory boundaries, and `secp256k1-node` **CVE-2024-48930**).
- **Research Test Matrix:**
  1. **Signing & Deterministic Verification:** Validate `secp256k1_ecdsa_sign` against RFC 6979 test vectors and verify `secp256k1_ecdsa_verify` handles high-$S$ rejection by default (vs explicit `secp256k1_ecdsa_signature_normalize`).
  2. **DER Malformation & Parsing:** Fuzz `secp256k1_ecdsa_signature_parse_der` and `_parse_compact` against non-minimal length bytes, negative $r$/$s$ sign bits, trailing garbage, and zero components ($r = 0$ or $s = 0$, or $r \ge n$, $s \ge n$).
  3. **Project Wycheproof Vectors:** Run `ecdsa_secp256k1_sha256_bitcoin_test.json` across `libsecp256k1 v0.8.0`, `v0.5.1`–`v0.7.1`, and `OpenSSL 4.1.1` (accounting for OpenSSL accepting high-$S$ and non-Bitcoin DER laxness where applicable—critical for differential fuzzing invariants!).
  4. **Signature Recovery (`recovery` module):** Test `secp256k1_ecdsa_recover` across recovery IDs $0$–$3$, especially edge cases where $x = r + n < p$ (recovery IDs 2 and 3, probability $\approx 2^{-128}$ but explicitly testable via constructed values).
- **Deliverable:** ECDSA security assessment, differential oracle matrix (`libsecp256k1` vs OpenSSL `4.1.1` vs Python reference), and minimized AFL++/LibFuzzer corpus.

---

#### Phase 2 — Schnorr Signature Security (BIP-340 / Taproot / MuSig2)

- **Objective:** Evaluate Bitcoin's Taproot Schnorr implementation, x-only public-key semantics, tagged hashing, and MuSig2 multi-signature aggregation.
- **Pinned Standards & Software:** BIP-340 (Schnorr), BIP-341 (Taproot), BIP-342 (Tapscript), BIP-327 (MuSig2), `libsecp256k1 v0.8.0`, Bitcoin Core `v31.3`, AFL++ `v5.03c`, LLVM `23.1.7`.
- **2026 Research Findings & API Changes:**
  - **`libsecp256k1 v0.8.0` Breaking Cleanup:** Removed the deprecated `secp256k1_schnorrsig_sign` alias; all signing workflows must use **`secp256k1_schnorrsig_sign32`** (or `_sign_custom`) with explicit 32-byte message length enforcement.
  - **MuSig2 (BIP-327) Native Module:** Introduced in `libsecp256k1 v0.6.0` (`secp256k1_musig.h`) and refined through `v0.8.0`. Security critically depends on **single-use secret nonces** (`secp256k1_musig_secnonce`) that are invalidated/zeroized after partial signing to defeat Wagner's $k$-sum / concurrent-session attacks, plus strict key-aggregation coefficient sorting (`KeyAgg`) to prevent rogue-key attacks.
  - **Batch Verification & Key-Path Interaction:** Unlike ECDSA, BIP-340 uses x-only 32-byte public keys (implicitly choosing the even-$Y$ lift) and BIP-340 tagged hashes (`SHA256(SHA256(tag) || SHA256(tag) || msg)`).
- **Research Test Matrix:**
  1. **Official BIP-340 Vectors:** Execute all official BIP-340 signing and verification vectors (valid, invalid $R \notin E(\mathbb{F}_p)$, odd $Y$-coordinate for $R$, $s \ge n$, $r \ge p$, empty/arbitrary message lengths via `sign_custom`).
  2. **BIP-341/342 Taproot Tweaking:** Validate `secp256k1_xonly_pubkey_tweak_add` and `tweak_add_check` for parity flips when internal keys are tweaked with Tapscript Merkle roots.
  3. **BIP-327 MuSig2 Protocol Testing:** Execute official BIP-327 test vectors covering key aggregation (`musig_pubkey_agg`), nonce generation (`musig_nonce_gen`), aggregation (`musig_nonce_agg`), partial signing, and partial signature verification; fuzz malformed `pubnonce` / `aggnonce` / `partial_sig` inputs and verify reuse of `secnonce` fails safely.
  4. **Differential Testing:** Cross-check `libsecp256k1 v0.8.0` Schnorr & MuSig2 outputs against Bitcoin Core `v31.3`'s `src/secp256k1` and independent Python BIP-340/BIP-327 reference scripts.
- **Deliverable:** Schnorr & MuSig2 validation report, API migration audit (ensuring zero reliance on removed `v0.8.0` symbols), and BIP-340/BIP-327 test harness.

---

#### Phase 3 — `secp256k1` Elliptic Curve Mathematical Implementation

- **Objective:** Verify exactness of field arithmetic ($\mathbb{F}_p$), scalar arithmetic ($\mathbb{Z}_n$), group laws, GLV endomorphism, and boundary conditions.
- **Pinned Standards & Software:** SEC 2 v2.0, SEC 1 v2.0, `libsecp256k1 v0.8.0`, Bitcoin Core `v31.3`, SageMath `10.10`, PARI/GP `2.19.1`, Python `3.15.2`, AFL++ `v5.03c`, LibFuzzer/ASan/UBSan (`23.1.7`).
- **Verified `secp256k1` Domain & GLV Parameters:**
  - Curve equation: $y^2 \equiv x^3 + 7 \pmod p$ ($a = 0$, $b = 7$, cofactor $h = 1$).
  - Field prime $p$: `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F` ($2^{256} - 2^{32} - 977$).
  - Base point $G_x$: `0x79BE667EF9DCBBAC55A06295CE870B07029BFCCB2DCE28D959F2815B16F81798`.
  - Base point $G_y$: `0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8`.
  - Group order $n$: `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141`.
  - GLV endomorphism $\psi(x,y) = (\beta x \bmod p,\, y)$ where $\psi(P) = \lambda P$:
    - $\beta = \texttt{0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EE}$ ($\beta^3 \equiv 1 \pmod p$).
    - $\lambda = \texttt{0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72}$ ($\lambda^3 \equiv 1 \pmod n$).
- **2026 Implementation & Formal Verification Context:**
  - `libsecp256k1` avoids general-purpose bignum heap allocation by using fixed-limb representations (`5x52` bits on 64-bit platforms; `10x26` bits on 32-bit platforms) and Jacobian coordinates $(X, Y, Z)$ with Z-normalization only when serializing.
  - The **`v0.8.0` `5x52` force-inlining** change modifies compiler code generation on GCC/MSVC; FurlPay should specifically verify Clang `23.1.7` and GCC builds using `libsecp256k1`'s built-in `exhaustive_tests` (which tests arithmetic laws on a smaller subgroup curve) alongside SageMath `10.10` differential vectors.
  - Active community formal verification projects (such as `secp256k1-scalar-fv-test` using the Verified Software Toolchain [VST] and **Rocq / Coq**) provide mechanical proofs for scalar modular multiplication subroutines.
- **Research Test Matrix:**
  1. **Group Laws & Special Cases:** Verify $P + (-P) = \mathcal{O}$, $P + \mathcal{O} = P$, $2P$ when $y = 0$ (not possible on prime-order secp256k1 over $\mathbb{F}_p$, check symbolic rejection), $P + Q$ when $P = Q$ (edge case in unified vs non-unified addition formulas), and $(n)G = \mathcal{O}$.
  2. **Boundary Limbs:** Construct scalars near $0$, $1$, $n-1$, $n$, $n+1$, $2^{256}-1$, and field elements near $p-1$, $p$, $2^{256}-1$, verifying zero carry-propagation bugs across `5x52` and `10x26` backends.
  3. **Differential Math Oracle:** Generate 100,000+ randomized & boundary $(k, P, Q)$ operations in SageMath `10.10` / PARI/GP `2.19.1` and assert bit-exact agreement with `libsecp256k1 v0.8.0`.
- **Deliverable:** `secp256k1` arithmetic correctness & boundary verification report.

---

#### Phase 9 — Mathematical ECC Security Research

- **Objective:** Evaluate the theoretical and empirical hardness of the Elliptic Curve Discrete Logarithm Problem (ECDLP) on `secp256k1` and analyze ECDSA/Schnorr mathematical assumptions.
- **Pinned Standards & Tools:** `secp256k1`, SEC 1 v2.0, SEC 2 v2.0, FIPS 186-5, BIP-340, RFC 6090, SageMath `10.10`, PARI/GP `2.19.1`, GMP `6.3.0`, Python `3.15.2` (plus Magma if licensed).
- **2026 Cryptanalytic State of the Art:**
  - **Generic ECDLP Complexity:** Pollard's rho / distinguished-points parallel kangaroo requires $\mathcal{O}(\sqrt{n}) \approx 2^{128}$ group operations.
  - **Symmetries & GLV Endomorphism:** Exploiting point negation ($P \leftrightarrow -P$) reduces the Pollard rho constant from $\sqrt{\pi/2} \approx 1.253$ to $\sqrt{\pi/4} \approx 0.886$. Combining negation with the 6-fold equivalence class enabled by the GLV automorphism ($\pm P, \pm \psi(P), \pm \psi^2(P)$) yields roughly a **$\sqrt{2}$ to $2\times$ speedup**—strictly a constant factor that leaves `secp256k1` anchored near **~127–128 bits of classical security**.
  - **Empirical Classical Records:** No full 256-bit `secp256k1` key has ever been broken classically. The largest publicly documented interval-restricted `secp256k1` breakthrough remains **114 bits** (solved via GPU Pollard Kangaroo clusters in 2020 on Bitcoin puzzle transactions), with research boundaries in the 112–114 bit regime.
  - **Dec 2026 Advisory Distinction:** The December 2, 2026 NSA/CISA/ONCD advisories noted AI-assisted mathematical breakthroughs primarily affecting lattice-parameter/theoretical research; **no classical polynomial or sub-exponential break of `secp256k1` ECDLP exists**.
  - **Assumption Comparison (ECDSA vs Schnorr):** Schnorr (BIP-340) admits a tighter security reduction in the Random Oracle Model (ROM) / Algebraic Group Model (AGM) than ECDSA, which relies on stronger non-standard assumptions (conversion function $r = x \bmod n$) and suffers from signature malleability without external low-$S$ rules.
- **Research Test Matrix:**
  1. **Curve Parameter Audit:** Independently verify in SageMath `10.10` / PARI/GP `2.19.1` that $p$ and $n$ are prime, $h = 1$, $p \nmid n$ (non-anomalous: trace $t = p + 1 - n \neq 1$), embedding degree $k$ w.r.t. $n$ is huge (immune to MOV/Frey-Rück pairing reductions), and quadratic twist order is verified.
  2. **Toy-Curve Pollard's Rho + GLV Validation:** Implement and benchmark Pollard's rho (with negation & GLV walk) on small 32-bit to 56-bit Koblitz toy curves ($j$-invariant $0$) to validate empirical $\sqrt{\pi n / 6}$ scaling without extrapolating toy success as a break of 256-bit `secp256k1`.
- **Deliverable:** Mathematical ECC research report with verified parameter proofs, complexity tables, and reproducible SageMath/PARI scripts.

---

### Track 2: Implementation Security and Fuzzing (Phases 4, 5, 6, 7, and 8)

#### Phase 4 — Private-Key Generation Security

- **Objective:** Verify private-key entropy sufficiency, DRBG compliance, weak/duplicate-key protections, and secret-material memory hygiene.
- **Pinned Standards & Tools:** NIST SP 800-90A Rev. 1, SP 800-90B, SP 800-90C (Final **Sep 2025**), `libsecp256k1 v0.8.0`, OpenSSL `4.1.1`, PractRand (`0.94`/`pre0.95`), `SP800-90B_EntropyAssessment`, AFL++ `v5.03c`, ASan/UBSan (`23.1.7`).
- **2026 Findings & Changes:**
  - **NIST SP 800-90C Finalization (September 2025):** Completed the SP 800-90 trilogy by formalizing RBG1, RBG2, and RBG3 constructions (how physical entropy sources and conditioning components bind to DRBGs). FurlPay's HSM/wallet key generators should be mapped directly to SP 800-90C RBG2/RBG3 requirements (health tests, continuous entropy checks, reseeding).
  - **`libsecp256k1` Secret-Memory Hardening:** `v0.6.0` introduced stronger stack secret zeroization (`secp256k1_memclear_explicit`), and `v0.7.1` added further stack-secret clearing hardening.
  - **`v0.8.0` Key-Range Correctness:** `secp256k1_ellswift_xdh` previously reduced secret keys $\ge n$ modulo $n$; `v0.8.0` fixes this to reject out-of-range keys (`return 0`), aligning with `secp256k1_ec_seckey_verify` (which requires $1 \le d < n$).
- **Research Test Matrix:**
  1. **Entropy & Statistical Testing:** Capture raw hardware/OS entropy samples into `SP800-90B_EntropyAssessment` (IID and non-IID tracks) and stream gigabytes of DRBG output through PractRand (`RNG_test stdin64 -tlmax 4G+`) to confirm zero statistical bias.
  2. **Range & Rejection Sampling:** Verify FurlPay key generation strictly rejects $d = 0$ and $d \ge n$ without modulo bias (rejection sampling vs naive `mod n`, which introduces $2^{-128}$ bias on 256-bit raw outputs—though small, proper rejection sampling is mandatory for clean compliance).
  3. **Memory Residue Inspection:** Instrument key generation and signing under ASan/Valgrind to confirm zero secret key leakage in freed heap buffers, unzeroed stack frames, or core dumps.
- **Deliverable:** Private-key generation & entropy compliance report (mapped to SP 800-90A/B/C).

---

#### Phase 5 — Nonce Generation Security

- **Objective:** Detect nonce reuse, predictability, bit-bias, and subtle side-channel leakage capable of enabling private-key recovery via lattice attacks.
- **Pinned Standards & Tools:** RFC 6979, FIPS 186-5, BIP-340, `libsecp256k1 v0.8.0`, Python `3.15.2`, SageMath `10.10`, AFL++ `v5.03c`, LibFuzzer (`23.1.7`).
- **2026 Cryptanalytic Context:**
  - **Hidden Number Problem (HNP) & Lattice Sieving:** Any bias or partial bit leakage in ECDSA nonces $k$ reduces key recovery to HNP, solvable via LLL/BKZ or modern lattice sieving with predicates. Landmark results (such as *LadderLeak*) proved that **less than 1 bit of nonce leakage per signature** across sufficient signatures suffices to extract a 256-bit private key.
  - **Deterministic Nonce Defense:** `libsecp256k1 v0.8.0` defaults to **RFC 6979** for ECDSA (`secp256k1_nonce_function_rfc6979`) and **BIP-340 tagged-hash auxiliary randomness** (`secp256k1_nonce_function_bip340`) for Schnorr.
  - **Fault-Injection Warning:** Deterministic nonces eliminate RNG failure modes, *but* if a fault attack perturbs one of two signatures over the same message/nonce, $k$ cancels out or repeats—making randomized `ndata` / BIP-340 `aux_rand32` defense-in-depth essential where fault attacks are in scope.
- **Research Test Matrix:**
  1. **RFC 6979 & BIP-340 Determinism:** Validate exact bit-for-bit reproduction of `k` against RFC 6979 & BIP-340 vectors, including custom `algo16` / extra entropy parameters.
  2. **Nonce Reuse & Cross-Algorithm Audit:** Verify FurlPay never reuses keys/nonces across ECDSA and Schnorr simultaneously without domain separation (a known cross-scheme $k$ reuse pitfall if custom nonces are misconfigured).
  3. **Controlled Lattice Recovery Simulation:** Build a SageMath `10.10` BKZ-20/40 HNP harness in an isolated test lab to confirm detection of simulated 4-bit, 2-bit, and sub-bit nonce biases (verifying FurlPay's production outputs exhibit zero detectable bias in MSB/LSB/Hamming-weight distributions).
- **Deliverable:** Nonce-generation security & HNP exposure assessment.

---

#### Phase 6 — Public-Key Validation

- **Objective:** Ensure strict rejection of off-curve points, point-at-infinity, non-canonical encodings, and malformed serializations across ECDSA, Schnorr, ECDH, and Silent Payments.
- **Pinned Standards & Tools:** SEC 1 v2.0, SEC 2 v2.0, BIP-340, BIP-352, `libsecp256k1 v0.8.0`, AFL++ `v5.03c`, LibFuzzer/ASan/UBSan (`23.1.7`), Valgrind `3.28.0`.
- **2026 Vulnerability Context:**
  - **CVE-2024-48930 (`secp256k1-node`):** Missing curve-membership validation on compressed public keys during ECDH permitted **small-subgroup/invalid-curve attacks**, allowing private-key extraction in ~10 minutes. Although `libsecp256k1` itself validates on-curve membership during `secp256k1_ec_pubkey_parse`, any custom serialization layer, wrapper, or deserialization shortcut in FurlPay must be audited for the same bug class.
  - **Silent Payments (BIP-352) in `v0.8.0`:** Introduces new public-key scan/spend parsing paths (`secp256k1_silentpayments.h`) requiring thorough invalid-input fuzzing.
- **Research Test Matrix:**
  1. **Serialization Formats:** Test compressed (33-byte `0x02`/`0x03`), uncompressed (65-byte `0x04`), hybrid (`0x06`/`0x07`—must be rejected by `libsecp256k1`), and BIP-340 x-only (32-byte).
  2. **Invalid Points:** Test $x \ge p$, $x^3 + 7$ quadratic non-residue mod $p$ (off-curve points), point at infinity (all-zeros / `0x00`), uncompressed points where $y^2 \not\equiv x^3 + 7 \pmod p$, and $y \ge p$.
  3. **Round-Trip Consistency:** Fuzz parse $\rightarrow$ serialize $\rightarrow$ parse across `v0.5.1`–`v0.8.0` and verify zero acceptance divergence.
- **Deliverable:** Public-key validation security report & malformed-key corpus.

---

#### Phase 7 — Memory Safety and Implementation Fuzzing

- **Objective:** Uncover buffer overflows, heap/stack corruption, integer overflows, UB, and memory leaks across `libsecp256k1 v0.8.0` and Bitcoin Core `v31.3`'s cryptographic integration.
- **Pinned Software & Tools:** `libsecp256k1 v0.8.0`, Bitcoin Core `v31.3`, AFL++ `v5.03c`, LLVM/Clang `23.1.7` (LibFuzzer, ASan, UBSan), Valgrind `3.28.0`.
- **2026 Security & Fuzzing Landscape:**
  - **`libsecp256k1` Architecture:** Zero runtime dependencies, zero `malloc`/heap allocations inside core cryptographic operations, and continuous **OSS-Fuzz** integration.
  - **Quarkslab / OSTIF Audit Context (Late 2025):** Brink-funded Quarkslab/OSTIF audit of **Bitcoin Core** covered P2P, mempool, block validation, and fuzzing harnesses—explicitly **not** `libsecp256k1` itself (which relies on peer review, OSS-Fuzz, and emerging Rocq/VST formal verification).
  - **Bitcoin Core 2024–2026 Advisories & AI Bug Scanning:**
    - **CVE-2026-117348** (fixed in **v31.3**, Nov 20, 2026): Found via AI-assisted scanning (Project Loupe); duplicate orphan tx announcements caused node stalls.
    - **CVE-2026-117349 / CVE-2026-117350 / CVE-2026-117346** (disclosed late Oct 2026, fixed in `v31.2` / `v32.1`): Pre-BIP31 OOM, non-Linux TCP urgent data OOM (CVSS 6.5), and undo file overflow.
    - **CVE-2025-62861 / 62859 / 62860** (TRUC reorg mining halt, compact-block witness stall, Tor whitelist bypass) and **CVE-2024-35202 / 52914 / 52922**.
    - **Oct 22, 2026 Policy Shift (PR #1281):** Bitcoin Core accelerated disclosure for easily discoverable vulnerabilities due to AI-assisted vulnerability discovery.
  - **Compiler Warning Sync:** Bitcoin Core PR #36890 (Nov 2026) updated `src/secp256k1` to address **Clang 24** unsequenced volatile access warnings—FurlPay should compile with Clang `23.1.7` (`-Wall -Wextra -Wpedantic -Werror -fsanitize=address,undefined`).
- **Research Test Matrix:**
  1. **AFL++ `v5.03c` & LibFuzzer (`23.1.7`) Harnesses:** Fuzz all `libsecp256k1 v0.8.0` public APIs (ECDSA, Schnorr, MuSig2, Silent Payments, EllSwift, ECDH, Recovery, Extrakeys) with `-fsanitize=address,undefined,fuzzer`.
  2. **Valgrind `3.28.0` Memcheck:** Execute unit tests and minimized fuzz corpora under `--leak-check=full --track-origins=yes` to confirm zero memory leaks or uninitialized reads.
  3. **Historical Regression Replay:** Replay minimized crash/edge corpora across `v0.5.1`, `v0.6.0`, `v0.7.0`, `v0.7.1`, `v0.8.0`, and Bitcoin Core `v31.3`'s `src/secp256k1`.
- **Deliverable:** Fuzzing coverage report, sanitizer logs, and reproducible vulnerability/PoC dossiers (if any issues are found).

---

#### Phase 8 — Side-Channel Security Testing

- **Objective:** Verify constant-time execution and secret-independent memory access patterns in `libsecp256k1 v0.8.0` and FurlPay's build configuration.
- **Pinned Software & Tools:** `libsecp256k1 v0.8.0`, LLVM/Clang `23.1.7`, `oreparaz/dudect` (exact commit), `agl/ctgrind` / Valgrind `3.28.0` (`VALGRIND_MAKE_MEM_UNDEFINED` / Timecop).
- **2026 Side-Channel Findings:**
  - `libsecp256k1` enforces branch-free, table-scan constant-time scalar multiplication (`secp256k1_ecmult_const`) and uses `secp256k1_declassify` boundaries explicitly for taint-tracking verification (tested in upstream CI via `valgrind_ctime_test`).
  - **Compiler Optimization Risk in `v0.8.0`:** Because `v0.8.0` aggressively force-inlines `5x52` field multiplication/squaring and Clang/LLVM 23+ performs sophisticated cmov/branch-conversion optimizations, FurlPay **must re-verify the compiled machine code** (assembly + `dudect` + Valgrind taint check) at the exact production optimization flags (`-O2` / `-O3` on Clang `23.1.7`), rather than assuming source-level constant-time C guarantees constant-time binary output.
  - **Volatile Variable Sequencing (PR #36890 / `secp256k1#1998`):** Upstream refactored volatile accesses (`v`-prefixed variables) used for compiler barrier / declassification patterns to avoid unsequenced UB in newer Clang toolchains.
- **Research Test Matrix:**
  1. **Taint-Based Verification (`valgrind_ctime_test` / `ctgrind`):** Mark private keys, nonces, and `musig_secnonce` as undefined via Valgrind `3.28.0` client requests and verify zero conditional jumps or secret-indexed memory loads occur prior to explicit `declassify` calls.
  2. **Statistical Timing Verification (`dudect`):** Run fixed-vs-random Welch's $t$-test timing campaigns ($>10^7$ traces) on ECDSA signing, Schnorr signing, MuSig2 partial signing, ECDH, and Silent Payments scanning; enforce $|t| < 4.5$ across percentiles.
  3. **Microarchitectural / Hardware Scope:** Note software-level limits (cache/timing covered; power/EM DPA requires physical oscilloscope/ChipWhisperer access if FurlPay deploys hardware wallets/HSMs).
- **Deliverable:** Constant-time & side-channel verification report tied to exact Clang `23.1.7` flags and CPU architecture.

---

### Track 3: Quantum and Post-Quantum Research (Phases 10 and 11)

#### Phase 10 — Quantum Cryptography Research

- **Objective:** Quantify the quantum threat to `secp256k1` (Shor's algorithm) and SHA-256 (Grover's algorithm), benchmark small-curve circuit simulations, and evaluate 2026 quantum hardware capability.
- **Pinned Standards & Tools:** Shor (1994), Grover (1996), `secp256k1`, ECDSA, BIP-340 Schnorr, IBM Quantum Platform, Qiskit `v2.6.2`, Qiskit Aer `v0.18.2`–`v0.18.4`, `qiskit-ibm-runtime v0.52.x`, Cirq `v1.7.0`, Python `3.15.2`, SageMath `10.10`.
- **2026 Quantum Cryptanalysis Breakthroughs (Critical Updates):**

  | Study / Milestone | Architecture & QEC | Logical Qubits | Physical Qubits | Non-Clifford Cost / Runtime | Key Cryptographic Implication |
  | :--- | :--- | :--- | :--- | :--- | :--- |
  | **Roetteler et al. (2017) / Häner et al. (2020)** | Baseline surface-code estimates | ~2,330 | Tens of millions | ~$10^{10}$–$10^{11}$ Toffoli gates | Historical reference baseline |
  | **Litinski (2023)** | Photonic / active-volume | ~2,000 | ~9M (photonic) | ~50M Toffoli gates | Cut space-time volume dramatically |
  | **Google Quantum AI, Stanford & Ethereum Foundation (Mar 30, 2026)** | Planar surface code ($p_{\text{phys}} \approx 10^{-3}$, $1\mu\text{s}$ cycle) | **$\le 1,200$** (low-qubit) / **$\le 1,450$** (low-gate) | **$< 500,000$** | **$\le 90\text{M}$ / $\le 70\text{M}$ Toffoli gates**; **9–18 minutes** post-precomputation | **Sub-block-time "on-spend" mempool risk** once CRQC exists (~20× drop vs 2023). Circuits verified via ZK-proof. |
  | **Cain, Xu, King, Picard, Levine, Endres, Preskill, Huang & Bluvstein (Caltech / UC Berkeley / Oratomic, arXiv:2603.28627, Mar 2026)** | Reconfigurable neutral atoms + high-rate **qLDPC** codes | Encoded via qLDPC | **10,000–20,000** (space-opt) / **~26,000** (time-opt) | **Few days** for 256-bit ECC at ~26,000 physical qubits | Drops physical qubit threshold by ~2 orders of magnitude via long-range connectivity & qLDPC. |

- **2026 Quantum Hardware Reality vs CRQC Gap:**
  - **IBM Quantum (2026):** **Nighthawk R2** (`ibm_phoenix`, `ibm_chicago`: 120 programmable qubits, 218 couplers, 100 kHz reset, >7,500 gates) and **Nighthawk R3** (unveiled at November 2026 QDC: **520 programmable qubits**, ~10,000 gates, dual-chip coupling planned for 2027, Starling fault-tolerant blueprint later in decade).
  - **Gap Assessment:** While 2026 resource theory dropped CRQC requirements from millions to $<500\text{k}$ superconducting or $10\text{k}$–$26\text{k}$ neutral-atom qubits, **current 2026 NISQ hardware (120–520 physical noisy qubits) remains 2–3 orders of magnitude below breaking 256-bit `secp256k1`**.
- **Bitcoin Exposure Taxonomy:**
  - **Long-Exposure Attacks:** Exposed public keys sitting on-chain (P2PK, reused P2PKH/P2WPKH/P2SH, and **Taproot P2TR key-path commitments**, which expose the tweaked public key in the output scriptPubKey).
  - **Short-Exposure ("On-Spend") Attacks:** Unexposed hashed addresses (`OP_HASH160` / `OP_SHA256`) expose their public key in the mempool during spending; the March 2026 Google Quantum AI 9–18 minute runtime makes mempool front-running realistic *once* fast-clock CRQCs materialize.
  - **Grover's Algorithm on SHA-256 / HASH160:** Reduces preimage search from $2^{256}$ to $2^{128}$ (SHA-256) and $2^{160}$ to $2^{80}$ (RIPEMD-160)—far less catastrophic than Shor's exponential collapse, though P2WSH/P2TR/P2MR 256-bit script hashes offer stronger Grover margins than 160-bit P2PKH.
- **Research Test Matrix:**
  1. **Small-Curve Shor Validation:** Implement Shor's ECDLP circuit for a tiny toy curve (e.g., 3-bit to 5-bit prime field) in Qiskit `v2.6.2` / Qiskit Aer `v0.18.4` and transpile/run on IBM Quantum Nighthawk R2 (`qiskit-ibm-runtime v0.52.x`) to compare ideal simulation vs noisy hardware fidelity, recording backend calibration snapshots.
  2. **Resource Estimator Verification:** Reproduce logical-qubit & Toffoli-gate scaling curves across key sizes ($n = 4 \dots 256$ bits) and map surface-code vs qLDPC error-correction overhead.
- **Deliverable:** Quantum threat assessment & `secp256k1` resource-estimation report (explicitly distinguishing toy-curve telemetry from 256-bit cryptographic feasibility).

---

#### Phase 11 — Post-Quantum Cryptography Evaluation & FurlPay Migration Roadmap

- **Objective:** Benchmark standardized PQC signature and KEM algorithms, quantify Bitcoin block-weight/transaction constraints, and architect FurlPay's post-quantum migration roadmap.
- **Pinned Standards & Implementations (Dec 2026):**
  - **NIST Standards:** FIPS 203 (**ML-KEM**), FIPS 204 (**ML-DSA**), FIPS 205 (**SLH-DSA**), FIPS 206 Draft (**FN-DSA** / Falcon), **HQC** (backup KEM), **NIST IR 8547** (Final Oct 27, 2026).
  - **Software:** **OpenSSL `4.1.1`** (native FIPS 203/204/205 + `X25519MLKEM768` TLS 1.3 default), **`liboqs v0.16.0`** (Jul 9, 2026; removed legacy SPHINCS+, patched CVE-2026-44519) + **`oqs-provider v0.12.0`** (Oct 2026).
- **2026 Regulatory & Policy Drivers:**
  - **NIST IR 8547 (Oct 27, 2026):** Deprecates **all** classical asymmetric algorithms (regardless of key size) after **December 31, 2030**, and disallows them after **December 31, 2035**. Crucially, **hybrid key establishment remains permitted post-2035**.
  - **EO 14412 (Jun 2026) & OMB M-26-15:** Federal HVAs must deploy PQC key establishment by **Dec 31, 2030** and PQC digital signatures by **Dec 31, 2031**.
  - **Dec 2, 2026 NSA/CISA/ONCD Advisories:** Urged immediate migration to CNSA 2.0 (`ML-KEM-1024`, `ML-DSA-87`) after AI labs reported theoretical cryptanalytic findings on lattice structures (confirmed *not* to break ML-KEM/ML-DSA today).

- **Verified PQC Parameter & Size Comparison Matrix:**

| Algorithm (Standard) | Role & Math Basis | Security Level | Public / Encap Key | Private Key | Signature / Ciphertext | Classical Baseline (`secp256k1` / X25519) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`secp256k1` ECDSA / Schnorr** | Classical Sig (ECDLP) | ~128-bit classical (0-bit CRQC) | 32–33 B | 32 B | **64–71 B** | 1× baseline |
| **ML-KEM-512** (FIPS 203) | KEM (MLWE lattice) | Level 1 (AES-128) | 800 B | — | 768 B (CT), 32 B (SS) | ~25× larger key |
| **ML-KEM-768** *(Default)* | KEM (MLWE lattice) | Level 3 (AES-192) | **1,184 B** | — | **1,088 B** (CT), 32 B (SS) | Standard TLS 1.3 (`X25519MLKEM768`) |
| **ML-KEM-1024** *(CNSA 2.0)* | KEM (MLWE lattice) | Level 5 (AES-256) | 1,568 B | — | 1,568 B (CT), 32 B (SS) | High-assurance transport |
| **ML-DSA-44** (FIPS 204) | Signature (MLWE/MSIS) | Level 2 | 1,312 B | 2,560 B | **2,420 B** | ~38× larger sig |
| **ML-DSA-65** *(Default)* | Signature (MLWE/MSIS) | Level 3 | **1,952 B** | 4,032 B | **3,309 B** | ~52× larger sig |
| **ML-DSA-87** *(CNSA 2.0)* | Signature (MLWE/MSIS) | Level 5 | 2,592 B | 4,864 B | **4,627 B** | ~72× larger sig |
| **SLH-DSA-128 (`s`/`f`)** (FIPS 205) | Signature (Stateless Hash) | Level 1 | 32–64 B | 64–128 B | **~7,856–17,088 B** | ~123×–267× larger sig |
| **SLH-DSA-192 (`s`/`f`)** | Signature (Stateless Hash) | Level 3 | 48–96 B | 96–192 B | **~16,224–35,664 B** | Slow signing; fast verify |
| **SLH-DSA-256 (`s`/`f`)** | Signature (Stateless Hash) | Level 5 | 64–128 B | 128–256 B | **~29,792–49,856 B** | Conservative fallback |
| **FN-DSA (Falcon-512 ref.)** | Signature (NTRU lattice) | Level 1 (FIPS 206 Draft) | ~897 B | — | **~666 B** | Compact sig; tricky FP constant-time impl |
| **HQC** | KEM (Error-Correcting Codes) | Levels 1–5 (Draft FIPS) | ~2.2 KB–7+ KB | — | ~2.2 KB–7+ KB | Non-lattice KEM backup |

> **Algorithm Role Separation:** **ML-DSA / SLH-DSA / FN-DSA** are authentication/signing primitives (for API auth, firmware/code signing, transaction authorization); **ML-KEM / HQC** are key-encapsulation primitives (for TLS 1.3, wallet-to-node transport, encrypted backups). They are complementary, **never** drop-in substitutes for each other.

- **Bitcoin & FurlPay Transaction Architecture Impact (2026):**
  - **BIP-360 (Pay-to-Merkle-Root / P2MR):** Co-authored by Hunter Beast, Ethan Heilman, and Isabel Foxen Duke; introduces SegWit v2 `bc1z` addresses committing directly to a Tapscript Merkle root without a key-path spend. Eliminates *long-exposure* UTXO vulnerabilities, while leaving *short-exposure* protection to future soft forks adding PQC verification opcodes (e.g., SLH-DSA or ML-DSA). Companion **BIP-361** debates legacy coin sunset schedules.
  - **Block-Weight Constraint:** Bitcoin blocks cap at **4,000,000 Weight Units (WU)**. Even with the 1:4 witness discount, replacing 64-byte Schnorr signatures with 2,420–4,627-byte ML-DSA or 7,856+ byte SLH-DSA signatures drastically compresses transactions per block unless witness discounts, aggregation, or STARK-based signature compression are introduced.
  - **FurlPay Off-Chain vs On-Chain Strategy:** FurlPay can deploy **ML-KEM (`X25519MLKEM768`)** and **ML-DSA / SLH-DSA** immediately across internal RPCs, TLS 1.3 (`OpenSSL 4.1.1`), custodial API signing, HSM firmware, and encrypted seed backups—without waiting for Bitcoin Layer-1 consensus soft forks.
- **Deliverable:** FurlPay PQC benchmark report (CPU, latency, memory, bandwidth via `OpenSSL 4.1.1` & `liboqs v0.16.0`) and staged 2026–2035 migration architecture.

---

### Final Phase: Security Validation, Reproducibility & Audit Methodology (Phase 12)

#### Phase 12 — Final Security Validation and Reporting

- **Objective:** Independently reproduce all findings across Phases 1–11, verify provenance, classify severity, validate historical regressions, and finalize the FurlPay auditable security baseline.
- **Mandatory Reproducibility Manifest (Section 4 Compliance):** Every experiment executed under this framework must emit a signed JSON/YAML provenance manifest recording:

| Provenance Field | Required Record Format |
| :--- | :--- |
| `source_repo_commit` | Exact URL + SHA-256/SHA-1 Git commit hash (e.g., `bitcoin-core/secp256k1` `v0.8.0` -> `6e2c8bc...`; `bitcoin/bitcoin` `v31.3`) |
| `subtree_isolation_tag` | Explicit flag separating standalone `libsecp256k1` vs `bitcoin/bitcoin:src/secp256k1` |
| `compiler_toolchain` | Exact `clang --version` (`23.1.7`), `cmake --version` (`4.5.1`), `git --version` (`2.56.1`) |
| `build_flags` | Exact CMake options, `-O2`/`-O3`, `-fsanitize=address,undefined`, module enablement flags |
| `fuzzer_engine` | `afl-fuzz` (`v5.03c`) / LibFuzzer (`23.1.7`) + seed + dictionary hash |
| `supporting_versions` | Exact installed versions/commits of `openssl` (`4.1.1`), `sagemath` (`10.10`), `pari` (`2.19.1`), `gmp` (`6.3.0`), `valgrind` (`3.28.0`), `liboqs` (`v0.16.0`), `dudect`, `ctgrind`, `PractRand`, `SP800-90B_EntropyAssessment` |
| `corpus_sha256` | SHA-256 digests of all test vector files, minimized corpora, and crash PoCs |
| `hardware_env` | CPU model/microcode, ISA (`x86_64` / `aarch64`), RAM, OS kernel |
| `quantum_backend` | Simulator (`qiskit-aer v0.18.4`) or IBM Quantum backend name, calibration timestamp, transpiler optimization level |
| `verification_logs` | Full stdout/stderr logs, ASan/UBSan/Valgrind reports, `dudect` $t$-statistics |

---

## 3. Consolidated FurlPay Cryptographic Risk Register & Migration Roadmap (2026–2035)

### 3.1 Prioritized Risk Register

| Risk ID | Domain | Finding / Threat Description | Severity | Mitigation / Action for FurlPay |
| :--- | :--- | :--- | :--- | :--- |
| **FP-R1** | Wallet / Wrappers | Downstream JS/WASM `secp256k1` bindings suffered key-extraction flaws (`CVE-2024-48930`, `CVE-2024-49364`) | **Critical** | Eliminate unverified JS wrappers for signing/ECDH; link directly against verified `libsecp256k1 v0.8.0` (`secp256k1_ec_pubkey_parse` enforced). |
| **FP-R2** | Nonce / Side-Channel | Sub-bit nonce bias enables HNP lattice key extraction; Clang `23.1.7` + `v0.8.0` `5x52` inlining could alter timing behavior | **High** | Enforce RFC 6979 / BIP-340 (`aux_rand32`), disallow nonce reuse across schemes, gate CI on Valgrind `3.28.0` taint tests & `dudect`. |
| **FP-R3** | Node Infrastructure | Bitcoin Core pre-v31.3 vulnerable to `CVE-2026-117348` (AI-discovered orphan DoS) & late-2026 memory DoS CVEs | **High** | Upgrade node fleet to **Bitcoin Core v31.3** (or **v32.1**); subscribe to same-day advisories per PR #1281 policy. |
| **FP-R4** | API / Transport HNDL | Long-lived confidential traffic/backups vulnerable to Harvest-Now-Decrypt-Later ahead of CRQCs | **High** | Enable **`X25519MLKEM768`** (OpenSSL `4.1.1`) across all external/internal TLS 1.3 endpoints immediately. |
| **FP-R5** | On-Chain UTXO Exposure | Reused addresses & Taproot P2TR key-paths suffer long-exposure quantum risk (compressed by Mar 2026 Shor estimates) | **Medium–High (Strategic)** | Never reuse addresses; track **BIP-360 (P2MR)** readiness for future non-key-path cold storage; prepare UTXO migration tooling. |
| **FP-R6** | PQC Compliance | **NIST IR 8547** deprecates all classical ECC/RSA post-2030 and disallows post-2035; **OMB M-26-15** sets 2030/2031 HVA cutoffs | **Medium (Governance)** | Build cryptographic agility layer now supporting **ML-DSA-65/87**, **SLH-DSA** (firmware/root keys), and **ML-KEM-768/1024**. |

### 3.2 Phased Execution & Migration Timeline

```mermaid
flowchart LR
    A["2026–2027: Foundation<br/>Pin libsecp256k1 v0.8.0 & Core v31.3<br/>CI Fuzzing + dudect + OpenSSL 4.1.1 Hybrid TLS"] --> B["2028–2029: Off-Chain PQC<br/>ML-DSA Auth & Code Signing<br/>Crypto-Agility & BIP-360 Staging"]
    B --> C["2030–2031: Deprecation Gate<br/>NIST IR 8547 ECC Deprecation (Dec 2030)<br/>Full ML-KEM & ML-DSA Enforcement"]
    C --> D["2032–2035: Full Disallowance<br/>On-Chain PQC Script Adoption<br/>Retire Classical Asymmetric Keys (Dec 2035)"]
```

---

## 4. Official & Verified Research References

### Core Software & Tooling Repositories
- **libsecp256k1 Releases (`v0.5.1`–`v0.8.0`):** https://github.com/bitcoin-core/secp256k1/releases
- **Bitcoin Core Releases (`v31.3`, `v32.1`) & Security Advisories:** https://github.com/bitcoin/bitcoin/releases and https://bitcoincore.org/en/security-advisories
- **AFL++ Releases (`v5.03c`):** https://github.com/AFLplusplus/AFLplusplus/releases
- **LLVM Project Releases (`23.1.7`):** https://github.com/llvm/llvm-project/releases
- **OpenSSL Releases (`4.1.1`):** https://github.com/openssl/openssl/releases
- **Open Quantum Safe (`liboqs v0.16.0`):** https://github.com/open-quantum-safe/liboqs/releases
- **NIST SP 800-90B Entropy Assessment:** https://github.com/usnistgov/SP800-90B_EntropyAssessment
- **Side-Channel Tools (`dudect` / `ctgrind`):** https://github.com/oreparaz/dudect and https://github.com/agl/ctgrind
- **Quantum Frameworks (`Qiskit v2.6.2` / `Cirq v1.7.0`):** https://github.com/Qiskit/qiskit and https://github.com/quantumlib/Cirq

### Standards, BIPs & Government Guidance (Verified through Dec 2026)
- **NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA):** https://csrc.nist.gov/pubs/fips/204/final and https://csrc.nist.gov/pubs/fips/205/final
- **NIST IR 8547 (Final, Oct 27, 2026 — *Transition to Post-Quantum Cryptography Standards*):** https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- **NIST SP 800-90C (Final, Sep 2025 — *Recommendation for RBG Constructions*):** https://csrc.nist.gov/pubs/sp/800/90/c/final
- **Bitcoin Improvement Proposals:** BIP-340 (Schnorr), BIP-341 (Taproot), BIP-342 (Tapscript), BIP-327 (MuSig2), BIP-352 (Silent Payments), BIP-360 (Draft — Pay-to-Merkle-Root / P2MR)
- **U.S. PQC Directives (2026):** Executive Order 14412 (Jun 2026), OMB Memorandum M-26-15, and NSA/CISA/ONCD Coordinated PQC Advisory (*"Immediate Actions to Push Toward Post-Quantum"*, Dec 2, 2026)

### Key 2026 Quantum & Audit Literature
- **Google Quantum AI, Stanford & Ethereum Foundation (Mar 30, 2026):** *"Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations"*
- **Cain, Xu, King, Picard, Levine, Endres, Preskill, Huang & Bluvstein (Mar 2026):** *"Shor's algorithm is possible with as few as 10,000 reconfigurable atomic qubits"* (arXiv:2603.28627)
- **Quarkslab / OSTIF / Brink (Late 2025):** *Bitcoin Core P2P, Mempool, and Validation Security Audit*
- **Project Wycheproof:** `ecdsa_secp256k1_sha256_bitcoin_test.json` & `ecdh_secp256k1_test.json`
