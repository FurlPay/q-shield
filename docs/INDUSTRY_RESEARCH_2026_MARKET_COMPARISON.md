# 2026 Industry Research: FurlPay Q-SHIELD and the Post-Quantum Security Market

**Research Snapshot:** December 6, 2026  
**Repository Assessed:** `Ashutosh0x/q-shield` (branch `feat/phase-3-pqsb-research`)

> [!IMPORTANT]
> This market intelligence report synthesizes official vendor documentation retrieved on December 6, 2026 against the verified contents of the local Q-SHIELD repository. Implementation capabilities listed for external vendors reflect publicly documented products and advisories; implementation capabilities listed for Q-SHIELD distinguish **implemented & locally tested** research modules from **in-progress / planned** operational components and make **no claim of independent external security certification or FIPS validation**.

---

## 1. Strategic Market Intersection

FurlPay Q-SHIELD sits at the intersection of four distinct market segments that are frequently conflated but address separate layers of the cryptographic security stack:

1. **Bitcoin & Blockchain Quantum Resistance:** Researching `secp256k1` / Taproot public-key exposure, UTXO spend-window timing risk, BIP-360 (`P2MR`) migration structures, and hash-based or lattice-based transaction authentication.
2. **Post-Quantum Cryptography (PQC) Assurance:** Implementing and cross-testing NIST-standardized primitives — FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`) — alongside hybrid combiners and stateful Merkle/OTS authorization.
3. **Enterprise PQC Discovery & Cryptographic Agility:** Inventorying cryptographic assets (CBOM generation), prioritizing risk, and orchestrating policy-driven algorithm transitions across PKI, APIs, and transport layers.
4. **Security Auditing, Formal Verification & CI/CD Operations:** Combining differential fuzzing, constant-time statistical leakage checks (`|t| < 4.5`), machine-checked proofs (Lean 4), persistent findings databases, and fail-visible automated notifications.

---

## 2. Official-Source Landscape & Side-by-Side Comparison

### 2.1 Bitcoin & Blockchain Quantum Resistance (Closest Research Benchmarks)

| Platform / Entity | Documented Core Technology | Bitcoin / L1 / L2 Scope | PQC / Hash Scheme | Observed Public Milestone (2026 Official Sources) | Direct Overlap with Q-SHIELD |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Blockstream** ([blockstream.com/quantum](https://blockstream.com/quantum)) | **SHRINCS** (*Stateful Hash-based Reduced-size Incremental CoSign Scheme*) & **Simplicity** | Bitcoin research (`OP_CHECKSHRINCS` draft BIP) + **Liquid Network** | Compact stateful SHA-256 hash path (starting at ~324 B) + stateless fallback | Reported broadcasting live post-quantum-signed SHRINCS transactions on Liquid mainnet via Simplicity (March 2026) | **Very High** — direct benchmark for Q-SHIELD PQSB Script size/semantics and SHA-256 stateful/stateless trade-offs |
| **BTQ Technologies** ([btq.com](https://btq.com), [bitcoinquantum.com](https://bitcoinquantum.com)) | **Bitcoin Quantum** & **BIP-360 / P2MR** (*Pay-to-Merkle-Root*) | Separate forked testnet / CLI implementation; not Bitcoin Core mainnet activation | CRYSTALS-Dilithium (`ML-DSA`) opcodes & `bc1z` / `tbtq1z` P2MR formats | Operating Bitcoin Quantum testnet v0.3.0 with CLI wallet/P2MR tooling referenced in 2026 disclosures | **Very High** — benchmark for P2MR (`bc1z`) & ML-DSA transaction sizing and Script safety |
| **Quantum Resistant Ledger (QRL)** ([theqrl.org](https://www.theqrl.org)) | Custom quantum-resistant L1 blockchain + `qrypto.js` | Native L1 chain + QRL 2.0 smart-contract transition | RFC 8391 **XMSS** (stateful hash-based) + `ML-DSA` library for QRL 2.0 | **Halborn** published security assessment of `qrypto.js` reporting only informational findings (2026) | **High** — benchmark for production XMSS statefulness and third-party audit transparency |
| **FurlPay Q-SHIELD** *(Local Repo Baseline)* | Rust (`pqsb-*`, `qshield-*`), C++20 (`OpenSSL 3.5.5`), Python, Lean `4.35.0` | BIP-341/342 vs BIP-360 research (`P2WSH`/`P2MR`), Script VM, PQSB solver reproduction | `ML-DSA-44/65/87`, `ML-KEM`, SHA-256 Merkle-OTS, WOTS+, Lamport, XMSS research | 15 unsafe-free Rust crates + 27 Lean `4.35.0` theorems (0 `sorry`) + deterministic fuzzers & C++20 sanitizers | **Reference Baseline** — research verification engine; **no mainnet deployment or third-party external audit yet** |

#### Capability Matrix (Bitcoin Quantum Security Subset)

| Capability | Blockstream | BTQ Technologies | QRL | FurlPay Q-SHIELD (Observed Local State) |
| :--- | :---: | :---: | :---: | :--- |
| Bitcoin Script Research | Yes (Simplicity / draft BIP) | Yes (Bitcoin Quantum) | Not core | **Implemented** (`pqsb-bitcoin-script`, `P2WSH`/pin checks) |
| BIP-360 / P2MR Analysis | Researched / adjacent | Yes (Bitcoin Quantum testnet) | Not core | **Implemented** (research estimator & `bc1z` Bech32m conformance) |
| Hash-Based Stateful Schemes | Yes (SHRINCS) | Secondary | Yes (RFC 8391 XMSS) | **Implemented** (`qshield-auth` Merkle-OTS + WOTS+/XMSS models) |
| ZK Verification | Not primary focus | Not primary focus | Not primary focus | **Implemented** (`qshield-zk` KoalaBear + reversible circuit audit) |
| Differential Cross-Language Fuzzing | Internal testing | Internal testing | External audits | **Implemented** (`qshield-fuzz`, `pqsb-fuzz`, C++20 ASan/UBSan/TSan) |
| Live Mainnet / Production Network | Yes (Liquid Network) | Testnet / separate network | Yes (QRL Mainnet) | **Not applicable** (local research framework only) |

---

### 2.2 Enterprise Post-Quantum Cryptography & Discovery Platforms

Unlike Q-SHIELD's low-level Bitcoin/cryptographic assurance focus, these vendors specialize in enterprise-wide **Cryptography Bills of Materials (CBOM)**, PKI lifecycle automation, and network-layer crypto-agility:

| Company | Documented Product Suite | Core Capabilities (Official Docs) | Regulatory / Compliance Alignment | Overlap with Q-SHIELD |
| :--- | :--- | :--- | :--- | :--- |
| **SandboxAQ** | **AQtive Guard** ([aqtiveguard.com](https://www.aqtiveguard.com), [sandboxaq.com](https://www.sandboxaq.com)) | Discovery sensors (filesystem, JVM tracer, network analyzers), CBOM generation, non-human identity observability, IDE/GitHub integration | NSM-10, OMB mandates, FIPS 140-3, CNSA 2.0 | **High** (adjacent CI/finding inventory, not Bitcoin-specific) |
| **IBM** | **IBM Quantum Safe Explorer & Remediator** ([ibm.com](https://www.ibm.com/products/quantum-safe)) | Source/binary cryptographic scanning for CBOMs, IDE Insights, perimeter Adaptive Proxy for hybrid PQC without source rewrites | Enterprise IT governance & NIST transition | **High** (CBOM + orchestration vs Q-SHIELD code assurance) |
| **Arqit** | **Encryption Intelligence** & **NetworkSecure** ([arqit.uk](https://www.arqit.uk)) | Passive gigabit network traffic analysis for runtime CBOMs and risk prioritization; symmetric key orchestration | NSM-10, enterprise transit protection | **Medium** (network transit focus) |
| **Keyfactor** | **Command / EJBCA / PQC Lab** ([keyfactor.com](https://www.keyfactor.com)) | Enterprise PKI, X.509 certificate lifecycle automation, dual-signed hybrid/PQC CA issuance, HSM integration | Enterprise PKI & machine identity | **Medium** (PKI/CA automation) |
| **ISARA** | **Advance** (CPM) & **Radiate** (SDK) ([isara.com](https://www.isara.com)) | Cryptographic Posture Management discovery + embedded/standard NIST PQC C/SDK libraries (MISRA-C oriented) | Embedded, automotive, IoT, NIST PQC | **High** (SDK + CPM posture) |
| **PQShield** | **PQSDK**, **PQCryptoLib**, **PQPlatform-TrustSys** ([pqshield.com](https://www.pqshield.com)) | Side-channel-hardened FIPS 203/204 & Falcon software SDKs (`OpenSSL`/`mbedTLS`) + semiconductor RTL hardware roots of trust | Defense, semiconductor, TLS/PKI | **High** (implementation & SCA hardening benchmark) |
| **CryptoNext Security** | **COMPASS** & **PQC Library** ([cryptonext-security.com](https://www.cryptonext-security.com)) | Automated cryptographic discovery/mapping into CycloneDX CBOMs + agile NIST PQC evaluation libraries | DORA, NIS2, NIST compliance | **High** (CBOM + evaluation toolbox) |
| **QuSecure** | **QuProtect** (R3 architecture) ([qusecure.com](https://www.qusecure.com)) | Passive traffic *Recon* + network-layer *Resilience* service mesh injecting ML-KEM/ML-DSA without source changes | CNSA 2.0, OMB, NSA guidance | **High** (network crypto-agility orchestration) |

---

### 2.3 Cryptographic Auditing, Validation & Formal Verification Firms

Listed across official practice portals and the independent [PQC Audit Index](https://pqaudit.org/auditors/), these firms represent the assurance bar Q-SHIELD aims to complement and verify against:

| Firm | Primary Specialty | PQC / Formal / SCA Focus | Main Assurance Benchmark for Q-SHIELD |
| :--- | :--- | :--- | :--- |
| **Trail of Bits** ([trailofbits.com](https://trailofbits.com)) | Cryptographic & systems security audits | PQC libraries (timing/division-leak avoidance), Rust/C/Go fuzzing, ZK audits | Side-channel-free PQC implementation & structure-aware fuzzing |
| **Cryspen** ([cryspen.com](https://cryspen.com)) | Formally verified open-source crypto | `libcrux-ml-kem` / PQC crates verified via **hax** & **F\*** for panic-freedom and constant-time execution | Machine-checked functional & constant-time Rust proofs (beyond Q-SHIELD's current Lean protocol proofs) |
| **zkSecurity** ([zksecurity.xyz](https://zksecurity.xyz)) | ZK, MPC, & PQC protocol audits | Advanced cryptographic protocol reviews, lattice/ZK soundness, AI-assisted audit workflows | Composing ZK soundness + PQC signature assurance |
| **Galois** ([pqaudit.org](https://pqaudit.org)) | Formal methods & specification proofs | `Cryptol` & `SAW` equivalence proofs linking math specs to compiled C/Rust code | Full spec-to-implementation formal equivalence |
| **NCC Group** | Cryptographic engineering reviews | Protocol architecture reviews, PQC implementation audits, enterprise migration | Architectural threat modeling |
| **Kudelski Security** | Enterprise & quantum assessments | Quantum Computing Security Assessments, asset prioritization, NIST roadmaps | Enterprise readiness methodology |
| **Riscure (Keysight)** | Hardware & embedded security | Physical power/EM side-channel analysis (SCA) and fault injection on HSMs/chips | Beyond pure timing tests when physical traces exist |
| **atsec information security** | Accredited validation laboratory | Official **FIPS 140-3** and **CAVP** algorithm validation testing | Regulatory compliance (formal validation ≠ unit/fuzz testing) |
| **Quarkslab / Least Authority / Cure53 / X41 D-Sec / Halborn** | Specialized audits & RE | Reverse engineering, protocol transparency audits, Web3/PQC library audits | Independent third-party reporting rigor |

> [!NOTE]
> Having Rust crates (`ml-dsa`, `ml-kem`), Welch t-tests, or 27 Lean 4.35.0 protocol theorems does **not** constitute Cryspen/Galois-level full-implementation equivalence proofs or atsec FIPS 140-3 / CAVP certification. Each assurance layer requires separate verification.

---

### 2.4 India & Singapore Emerging Quantum-Safe Ecosystem

| Company | Base | Documented Focus Areas (Public Sources) | Assessment Note |
| :--- | :--- | :--- | :--- |
| **QNu Labs** ([qnulabs.com](https://qnulabs.com)) | Bengaluru, India | Hybrid QKD, QRNG, and PQC security platforms (*Hodos*, *QShield*) aligned with India's National Quantum Mission | Hardware/quantum-communications heavy; complementary rather than identical to Q-SHIELD's Bitcoin/Rust auditor |
| **Synergy Quantum** ([synergyquantum.in](https://www.synergyquantum.in)) | India & Switzerland | Sovereign PQC + QKD stack (*SynQ Suite*), threat intelligence (*SynQ-TIP*), public-sector cryptographic discovery (e.g., C-DOT) | Relevant benchmark for regional discovery & sovereign enterprise stack |
| **AvinyaSQ Technologies** ([avinyasq.com](https://avinyasq.com)) | India | Enterprise quantum-safe migration, automated cryptographic discovery, and *QRAM* risk scoring | Direct regional benchmark for software-based crypto risk assessment |
| **pQCee** ([pqcee.com](https://pqcee.com)) | Singapore | *PacketQC* cryptographic inventory governance, *SafeQuard* PQC web encryption, *QKDLite* HSM key integration | Relevant regional benchmark for PQC governance and HSM/browser migration |
| **QNNX** | India | Post-quantum networking, threat simulation, QCBOM, and QRNG hardware R&D | Emerging startup; product maturity requires independent verification |
| **QClairvoyance Quantum Labs** | India | Quantum software & security R&D (*QAegis*) | Emerging benchmark to monitor |

---

### 2.5 Adjacent DevSecOps & AppSec Platforms (Alerting / CI Benchmark)

Platforms such as **GitHub Advanced Security**, **Semgrep**, and **Snyk** already provide mature findings databases, SARIF ingestion, PR gates, and notifications for general application security. Q-SHIELD should **not** rebuild generic web AppSec scanners; instead, Q-SHIELD differentiates by applying specialized cryptographic, PQC, Script/Bitcoin, ZK, and formal-verification intelligence into a deterministic findings pipeline with fail-visible SMTP email alerting and sanitized GitHub Actions job summaries.

---

## 3. Repository Inventory: Observed Reality vs. Strategic Positioning

| Capability Domain | Current Local Repository State (`Ashutosh0x/q-shield`) | Classification |
| :--- | :--- | :--- |
| Rust PQC & PQSB Core (`crates/qshield-*`, `crates/pqsb-*`) | 15 `#![forbid(unsafe_code)]` crates covering ML-DSA, ML-KEM, KoalaBear ZK trace verifier, OTS WAL keystore, Script VM, P2WSH/BIP-360 research | **Implemented & Locally Tested** |
| Lean 4 Formal Protocol Proofs (`lean/QShield/`) | Lean `4.35.0`: `27/27` theorems verified with `0 sorry` (`ScriptStack`, `DomainSeparation`, `HybridCombiner`, `ReplayMonotonicity`, `PqsbFormal`) + Python conformance checks | **Implemented & Locally Verified** |
| Differential & Adversarial Testing (`qshield-fuzz`, `pqsb-fuzz`, C++20 sanitizers) | `qshield-fuzz` (10k iters), `pqsb-fuzz` (2k iters), C++20 `OpenSSL 3.5.5` ASan/UBSan/TSan differential harnesses, Python `pytest` | **Implemented & Locally Tested** |
| Findings Database & Alerting (`qshield-alerts`, `python/qshield/alerts/`, `config/*.toml`) | Offline Rust crate `qshield-alerts` (`7/7` tests + `clippy` clean), `config/alerts.toml` & `severity.toml` (SMTP Email + GitHub CI Summaries ONLY; no Dashboard/Telegram/GitHub Issues), Python SQLite/JSONL DB | **In Progress (Immediate Release Priority)** |
| Python SMTP Notifier, Delivery/Outage Tests & CI Workflows | SMTP STARTTLS dispatcher, bounded backoff retry, escalation/dedup/redaction CLI, mock-server outage recovery tests, `.github/workflows/qshield-*.yml` | **In Progress (Immediate Release Priority)** |
| Enterprise CBOM Discovery & 12-Module Institutional Suite | Deferred per architecture decision until core findings store, alerting, and existing suite integration are fully verified | **Planned (Deferred)** |
| Independent External Audit & Live Production Credentials | Not yet executed; SMTP credentials intentionally kept outside repository | **Not Established / External Config Required** |

---

## 4. Recommended Strategic & Technical Roadmap

### 4.1 Three-Layer Target Architecture (Focused Immediate Execution First)

1. **Layer 1 — Core Cryptographic & Bitcoin Research Engine *(Implemented Baseline)***  
   Preserved `Q-SHIELD-QA`, `CIRCUIT`, `ZK`, `PQC`, `FORMAL`, and `FIN/PQSB` crates, C++20 OpenSSL solvers, Lean `4.35.0` proofs, and `N >= 30` Welch `t`-test benchmarks.
2. **Layer 2 — Persistent Findings & Evidence Engine *(Immediate Focus)***  
   Unified SQLite (`results/security/findings.db`) + canonical JSONL (`results/security/findings.jsonl`) with cross-language SHA-256 fingerprinting, strict enum/unverified-status gating (`suspected` cannot masquerade as `confirmed`), and finding history transitions.
3. **Layer 3 — Fail-Visible Alerting & CI Automation *(Immediate Focus)***  
   Authenticated SMTP Email alerts (`QSHIELD_SMTP_*` secrets) for immediate `critical`/`high`/escalation/reappearing/regression/operational alerts + daily/weekly digests + sanitized GitHub Actions Step Summaries (`$GITHUB_STEP_SUMMARY`).

### 4.2 Highest-Leverage Industry Benchmarks to Study Ongoing

1. **Blockstream (`SHRINCS` / Simplicity):** Benchmark Liquid witness overhead and stateful/stateless fallback safety models against Q-SHIELD's `pqsb-signatures`.
2. **BTQ Technologies (`Bitcoin Quantum` / BIP-360 P2MR):** Benchmark `ML-DSA` + `P2MR` transaction sizes against Q-SHIELD's Bitcoin Script/TX estimators.
3. **Cryspen (`hax` / `F*`) & Galois (`Cryptol`/`SAW`):** Use their verified Rust/C extraction methodologies as the north star for graduating Q-SHIELD from protocol proofs in Lean to full implementation equivalence proofs.
4. **Trail of Bits & zkSecurity:** Adopt their constant-time division/branch verification and ZK arithmetization audit patterns across Q-SHIELD's PQC and ZK fuzz targets.
5. **SandboxAQ (`AQtive Guard`) & IBM (`Quantum Safe`):** Reference their CycloneDX CBOM schemas when Q-SHIELD later adds cryptographic asset discovery after the alerting core is battle-tested.

---

## 5. Primary Sources Consulted (Retrieved December 6, 2026)

- Blockstream Quantum Defense & SHRINCS/Simplicity disclosures: `https://blockstream.com/quantum`
- BTQ Technologies & Bitcoin Quantum / BIP-360 documentation: `https://btq.com`, `https://bitcoinquantum.com`, `https://bip360.org`
- Quantum Resistant Ledger (QRL) & Halborn 2026 audit announcement: `https://www.theqrl.org`
- SandboxAQ AQtive Guard: `https://www.sandboxaq.com`, `https://www.aqtiveguard.com`
- IBM Quantum Safe Explorer & Remediator: `https://www.ibm.com/products/quantum-safe`
- PQShield PQSDK & PQCryptoLib: `https://www.pqshield.com`
- QuSecure QuProtect: `https://www.qusecure.com`
- ISARA Advance & Radiate: `https://www.isara.com`
- CryptoNext Security COMPASS: `https://www.cryptonext-security.com`
- Keyfactor Command / EJBCA PQC Lab: `https://www.keyfactor.com`
- Arqit Encryption Intelligence: `https://www.arqit.uk`
- Cryspen (`hax` / `F*` verified PQC) & Trail of Bits Cryptography Practice: `https://cryspen.com`, `https://trailofbits.com/services/cryptography`
- zkSecurity & PQC Audit Index (Galois, NCC Group, Kudelski Security, Riscure/Keysight, atsec, Quarkslab, Least Authority): `https://zksecurity.xyz`, `https://pqaudit.org/auditors`
- Regional Quantum Security Ecosystem (India & Singapore): `https://qnulabs.com`, `https://www.synergyquantum.in`, `https://avinyasq.com`, `https://pqcee.com`
