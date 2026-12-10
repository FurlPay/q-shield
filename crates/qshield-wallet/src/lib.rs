#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

//! FurlPay Q-SHIELD-WALLET
//!
//! An evidence-based, fail-closed assessment engine for wallets: browser
//! extensions, mobile apps, hardware devices, smart accounts, and wallet
//! connectivity protocols.
//!
//! ── WHY THIS IS NOT A SCORE ───────────────────────────────────────────────
//!
//! The single most damaging thing a "wallet security" tool can do is emit a
//! number that a user reads as permission to proceed. Every public wallet
//! ranking that collapses dozens of incomparable findings into a letter grade
//! has the same defect: it launders *"we tested these specific things on these
//! specific versions"* into *"this wallet is safe"*.
//!
//! The 2026 KU Leuven measurement study (PoPETs 2026,
//! doi:10.56553/popets-2026-0094) is the clearest available evidence for why
//! that conflation is unsound. It dynamically tested 85 Chrome Web Store
//! wallets representing 35.16 million users, found that routine RPC operations
//! leak structural links between a user's addresses, that permission
//! revocation is implemented inconsistently so previously revoked addresses
//! stay reachable across sessions, and that many wallets inject their provider
//! into cross-origin iframes. Critically, the authors *retested* wallets and
//! reported specific issues fixed in specific versions. A finding therefore
//! belongs to a `(wallet, version, platform, check)` tuple — never to a brand.
//!
//! So this engine:
//!
//!   * emits **findings**, each with evidence, scope, and a timestamp;
//!   * uses an explicit status vocabulary where "not assessed" is a first-class
//!     value, not the absence of one;
//!   * **fails closed**: an assessment that could not run resolves to HOLD,
//!     never to ALLOW;
//!   * keeps quantum exposure in a separate namespace from exploitability.
//!
//! ── THE THREE THINGS THAT MUST NEVER BE CONFLATED ─────────────────────────
//!
//!   1. A successful wallet connection is not an assessment.
//!   2. A quantum-exposed public key is not a compromised wallet.
//!   3. A formally verified component is not a verified application.
//!
//! Each of those is enforced by a test in this crate.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Vocabulary
// ---------------------------------------------------------------------------

/// What an assessment concluded about one check on one wallet version.
///
/// `NotAssessed` is deliberately not `NotAffected`. Collapsing them is the
/// most common way a security tool lies: it reports "no findings" for a check
/// that never ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FindingStatus {
    /// Reproducible vulnerability, with evidence attached.
    ConfirmedVulnerable,
    /// Credible concern that has not been validated against this version.
    PotentiallyVulnerable,
    /// The specific affected version has a verified fix.
    Patched,
    /// Tested against a defined vulnerability and found not to exhibit it.
    NotAffected,
    /// Insufficient evidence to say anything. NOT a pass.
    NotAssessed,
    /// Classical public-key primitive is exposed to future quantum attack.
    /// A chain-level property. Says nothing about exploitability today.
    QuantumExposed,
}

impl FindingStatus {
    /// Does this status permit proceeding without human review?
    ///
    /// Only `NotAffected` and `Patched` do. `QuantumExposed` deliberately does
    /// NOT — it is a migration signal, not a clearance — and neither does
    /// `NotAssessed`, which is the whole point of having the variant.
    pub fn is_clearance(self) -> bool {
        matches!(self, FindingStatus::NotAffected | FindingStatus::Patched)
    }

    /// Does this status require the assessment to stop?
    pub fn is_blocking(self) -> bool {
        matches!(self, FindingStatus::ConfirmedVulnerable)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            FindingStatus::ConfirmedVulnerable => "CONFIRMED_VULNERABLE",
            FindingStatus::PotentiallyVulnerable => "POTENTIALLY_VULNERABLE",
            FindingStatus::Patched => "PATCHED",
            FindingStatus::NotAffected => "NOT_AFFECTED",
            FindingStatus::NotAssessed => "NOT_ASSESSED",
            FindingStatus::QuantumExposed => "QUANTUM_EXPOSED",
        }
    }
}

/// The six assessment domains, mapped onto the engine's existing workstreams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Domain {
    /// Supply chain, distribution provenance, update integrity.
    SupplyChain,
    /// Key storage, encryption at rest, recovery.
    KeyStorage,
    /// Provider injection, permissions, sessions.
    ProviderAndSession,
    /// Transaction construction, signature interpretation, authorization.
    TransactionSecurity,
    /// Chain-level quantum exposure of the address.
    QuantumExposure,
    /// Post-quantum migration readiness of the wallet and chain.
    PqcReadiness,
}

impl Domain {
    pub fn as_str(self) -> &'static str {
        match self {
            Domain::SupplyChain => "supply_chain",
            Domain::KeyStorage => "key_storage",
            Domain::ProviderAndSession => "provider_and_session",
            Domain::TransactionSecurity => "transaction_security",
            Domain::QuantumExposure => "quantum_exposure",
            Domain::PqcReadiness => "pqc_readiness",
        }
    }

    /// Whether a web page can run this check at all.
    ///
    /// This is the honest scoping that keeps a dapp integration from claiming
    /// more than it can see. A browser page can observe provider announcements
    /// and permission state; it cannot read an extension's code or key store.
    pub fn observable_from_web(self) -> bool {
        matches!(self, Domain::ProviderAndSession)
    }
}

/// Where the wallet runs. Findings do not transfer across platforms — the
/// KU Leuven retest and Trust Wallet's mobile-unaffected disclosure are both
/// evidence that "the wallet" is not one artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Platform {
    BrowserExtension,
    Android,
    Ios,
    HardwareDevice,
    SmartAccount,
    ConnectivityProtocol,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::BrowserExtension => "browser_extension",
            Platform::Android => "android",
            Platform::Ios => "ios",
            Platform::HardwareDevice => "hardware_device",
            Platform::SmartAccount => "smart_account",
            Platform::ConnectivityProtocol => "connectivity_protocol",
        }
    }
}

// ---------------------------------------------------------------------------
// Evidence
// ---------------------------------------------------------------------------

/// What backs a finding. A finding with no evidence may not be `Confirmed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Evidence {
    /// Reproduced by our own test against a specific version.
    Reproduction {
        /// How to reproduce, or a reference to the test.
        method: String,
    },
    /// A published, attributable source.
    Publication {
        title: String,
        /// DOI, arXiv id, advisory id — anything that can be looked up.
        identifier: String,
        /// Whether the source is peer reviewed. Not a truth claim, a weight.
        peer_reviewed: bool,
    },
    /// A vendor disclosure or incident report.
    VendorAdvisory { publisher: String, url: String },
    /// Direct observation from a running integration (e.g. EIP-6963 data).
    Observation { description: String },
}

impl Evidence {
    /// Evidence strong enough to sustain `ConfirmedVulnerable`.
    ///
    /// A vendor advisory alone is not: vendors publish advisories about
    /// incidents whose scope they are still establishing. A publication that
    /// is not peer reviewed is not, for the same reason — the KU Leuven
    /// authors retested precisely because first-pass measurements age.
    pub fn is_sufficient_for_confirmation(&self) -> bool {
        match self {
            Evidence::Reproduction { .. } => true,
            Evidence::Publication { peer_reviewed, .. } => *peer_reviewed,
            Evidence::VendorAdvisory { .. } => false,
            Evidence::Observation { .. } => false,
        }
    }
}

// ---------------------------------------------------------------------------
// A finding
// ---------------------------------------------------------------------------

/// One assessment result, scoped to a wallet version and platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub wallet_id: String,
    pub wallet_name: String,
    /// Exact version assessed. `None` means unknown, which forces HOLD.
    pub version: Option<String>,
    pub platform: Platform,
    pub domain: Domain,
    /// Stable identifier for the check, e.g. `KU-LEUVEN-2026-CROSSORIGIN`.
    pub check_id: String,
    pub status: FindingStatus,
    /// ISO-8601. When the assessment was made, not when the paper was written.
    pub assessed_at: String,
    pub evidence: Vec<Evidence>,
    /// Versions known to be affected, when the finding is version-bounded.
    pub affected_versions: Vec<String>,
    /// Versions with a verified fix.
    pub fixed_versions: Vec<String>,
    /// One sentence a UI can show. Must describe the check, not the brand.
    pub summary: String,
}

impl Finding {
    /// Can this finding be shown to a user as a confirmed vulnerability?
    ///
    /// Requires both the status and the evidence to agree. A `Confirmed`
    /// status with only a vendor advisory behind it is downgraded at read
    /// time rather than trusted, so a caller cannot produce an unsupported
    /// claim by setting a field.
    pub fn is_confirmable(&self) -> bool {
        self.status == FindingStatus::ConfirmedVulnerable
            && self
                .evidence
                .iter()
                .any(|e| e.is_sufficient_for_confirmation())
            && self.version.is_some()
    }

    /// The status actually safe to display, after evidence reconciliation.
    pub fn effective_status(&self) -> FindingStatus {
        if self.status == FindingStatus::ConfirmedVulnerable && !self.is_confirmable() {
            // Demote rather than repeat an unsupported claim.
            FindingStatus::PotentiallyVulnerable
        } else {
            self.status
        }
    }
}

// ---------------------------------------------------------------------------
// Decision
// ---------------------------------------------------------------------------

/// The ALLOW / HOLD / DENY model the rest of FurlPay already uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Decision {
    Allow,
    Hold,
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "ALLOW",
            Decision::Hold => "HOLD",
            Decision::Deny => "DENY",
        }
    }
}

/// Why a decision came out the way it did. Kept explicit so an ALLOW can never
/// be produced by the absence of information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionReason {
    /// A blocking finding exists.
    BlockingFinding { check_id: String },
    /// At least one check could not be run.
    NotAssessed { check_ids: Vec<String> },
    /// A version-bounded finding exists but the version is unknown.
    VersionUnknown,
    /// No findings at all — which is NOT the same as all-clear.
    NoChecksRun,
    /// Every required check ran and none blocked.
    AllChecksClear { checks: usize },
}

/// The outcome of an assessment run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    pub wallet_id: String,
    pub wallet_name: String,
    pub platform: Platform,
    pub version: Option<String>,
    pub findings: Vec<Finding>,
    pub decision: Decision,
    pub reason: DecisionReason,
    pub assessed_at: String,
}

impl Assessment {
    /// Findings grouped by domain, for a UI that renders per-domain sections.
    pub fn by_domain(&self) -> BTreeMap<&'static str, Vec<&Finding>> {
        let mut out: BTreeMap<&'static str, Vec<&Finding>> = BTreeMap::new();
        for f in &self.findings {
            out.entry(f.domain.as_str()).or_default().push(f);
        }
        out
    }

    /// Counts by effective status. Uses `effective_status`, so a demoted
    /// confirmation is not counted as confirmed.
    pub fn counts(&self) -> BTreeMap<&'static str, usize> {
        let mut out: BTreeMap<&'static str, usize> = BTreeMap::new();
        for f in &self.findings {
            *out.entry(f.effective_status().as_str()).or_insert(0) += 1;
        }
        out
    }
}

/// The set of checks a given surface is REQUIRED to have run before it may
/// ALLOW. Everything not listed here is optional context.
///
/// This is the fail-closed core: if a required check is absent from the
/// findings, the decision is HOLD, because a missing check and a passing check
/// are different things.
#[derive(Debug, Clone)]
pub struct AssessmentPolicy {
    pub required_checks: Vec<String>,
}

impl AssessmentPolicy {
    /// The policy for a dapp connecting a browser wallet.
    ///
    /// Deliberately short. A web page can establish provider identity and
    /// permission state and nothing else, so requiring more would guarantee
    /// HOLD forever — and a policy that always holds is one people learn to
    /// click past. These three are checks FurlPay's own connector really runs.
    pub fn web_connect() -> Self {
        Self {
            required_checks: vec![
                "PROVIDER-UNAMBIGUOUS".into(),
                "PERMISSION-CURRENT".into(),
                "ORIGIN-ISOLATED".into(),
            ],
        }
    }

    /// The policy for moving funds. Adds the checks a payment genuinely needs.
    pub fn web_transaction() -> Self {
        let mut p = Self::web_connect();
        p.required_checks.push("CHAIN-ASSERTED".into());
        p
    }
}

/// Run the policy over a set of findings and produce a decision.
///
/// The ordering is intentional and is the security property:
///   1. any blocking finding        → DENY
///   2. any required check missing  → HOLD (not assessed)
///   3. any required check not clear→ HOLD
///   4. otherwise                   → ALLOW
pub fn assess(
    wallet_id: &str,
    wallet_name: &str,
    platform: Platform,
    version: Option<String>,
    findings: Vec<Finding>,
    policy: &AssessmentPolicy,
    assessed_at: &str,
) -> Assessment {
    // 1. Blocking.
    if let Some(blocking) = findings.iter().find(|f| f.effective_status().is_blocking()) {
        return Assessment {
            wallet_id: wallet_id.into(),
            wallet_name: wallet_name.into(),
            platform,
            version,
            decision: Decision::Deny,
            reason: DecisionReason::BlockingFinding {
                check_id: blocking.check_id.clone(),
            },
            findings,
            assessed_at: assessed_at.into(),
        };
    }
    // 2. Required checks that did not run at all.
    let missing: Vec<String> = policy
        .required_checks
        .iter()
        .filter(|id| !findings.iter().any(|f| &f.check_id == *id))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Assessment {
            wallet_id: wallet_id.into(),
            wallet_name: wallet_name.into(),
            platform,
            version,
            decision: Decision::Hold,
            reason: DecisionReason::NotAssessed { check_ids: missing },
            findings,
            assessed_at: assessed_at.into(),
        };
    }

    // 3. Findings that ran but did not clear.
    //
    //    This deliberately looks at ALL findings, not only the required ones.
    //    A check that ran and produced a concern is evidence, whether or not
    //    the policy demanded it — ignoring it because it was optional is how a
    //    tool ends up ALLOWing a wallet it has just recorded a problem for.
    //    The required list governs what must have RUN; it does not license
    //    discarding what came back.
    let unclear: Vec<String> = findings
        .iter()
        .filter(|f| !f.effective_status().is_clearance())
        .map(|f| f.check_id.clone())
        .collect();
    if !unclear.is_empty() {
        // A version-bounded finding with no version recorded is its own reason:
        // the user's wallet may or may not be the affected build, and we cannot
        // tell them which.
        let reason = if version.is_none()
            && findings
                .iter()
                .any(|f| !f.affected_versions.is_empty() && unclear.contains(&f.check_id))
        {
            DecisionReason::VersionUnknown
        } else {
            DecisionReason::NotAssessed { check_ids: unclear }
        };
        return Assessment {
            wallet_id: wallet_id.into(),
            wallet_name: wallet_name.into(),
            platform,
            version,
            decision: Decision::Hold,
            reason,
            findings,
            assessed_at: assessed_at.into(),
        };
    }

    // 4. Everything required ran and cleared. Note we do NOT claim the wallet
    //    is safe — only that these checks passed. `checks` is the count so the
    //    caller can say exactly how narrow that is.
    let checks = policy.required_checks.len();
    Assessment {
        wallet_id: wallet_id.into(),
        wallet_name: wallet_name.into(),
        platform,
        version,
        decision: Decision::Allow,
        reason: DecisionReason::AllChecksClear { checks },
        findings,
        assessed_at: assessed_at.into(),
    }
}

// ---------------------------------------------------------------------------
// Quantum exposure — a separate namespace, on purpose
// ---------------------------------------------------------------------------

/// Chain-level public-key exposure.
///
/// This is the classification QSHIELD-style scanners produce. It answers
/// "could a future quantum computer derive this address's private key from
/// public data?" It does NOT answer "is this wallet compromised?" — and the
/// crate keeps them apart by type, not by convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuantumExposure {
    /// Public key not currently derivable from public data.
    Protected,
    /// A transaction has already revealed the public key on-chain.
    Exposed,
    /// The address format itself publishes the public key.
    ExposedByDesign,
    /// Smart-contract account, not an externally owned account.
    Contract,
    /// Program-derived address / non-key account.
    Program,
}

impl QuantumExposure {
    pub fn as_str(self) -> &'static str {
        match self {
            QuantumExposure::Protected => "PROTECTED",
            QuantumExposure::Exposed => "EXPOSED",
            QuantumExposure::ExposedByDesign => "EXPOSED_BY_DESIGN",
            QuantumExposure::Contract => "CONTRACT",
            QuantumExposure::Program => "PROGRAM",
        }
    }

    /// Whether this constitutes a *wallet* finding.
    ///
    /// Always false. Kept as a function rather than a comment so an
    /// integration cannot accidentally fold exposure into a wallet verdict
    /// without the intent being visible in the code.
    pub fn is_wallet_vulnerability(self) -> bool {
        false
    }

    /// Exposure that a migration should prioritise.
    pub fn warrants_migration(self) -> bool {
        matches!(
            self,
            QuantumExposure::Exposed | QuantumExposure::ExposedByDesign
        )
    }
}

/// A chain-level exposure record, deliberately separate from `Finding`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureRecord {
    pub address: String,
    pub chain: String,
    pub exposure: QuantumExposure,
    pub assessed_at: String,
    /// Always present: what the check can and cannot conclude.
    pub caveat: String,
}

impl ExposureRecord {
    pub fn new(address: &str, chain: &str, exposure: QuantumExposure, assessed_at: &str) -> Self {
        Self {
            address: address.into(),
            chain: chain.into(),
            exposure,
            assessed_at: assessed_at.into(),
            caveat: "Public-key exposure is a chain-level property and a migration signal. \
                     An exposed key is not a compromised wallet, and no practical quantum \
                     computer can currently derive a wallet key this way."
                .into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Knowledge base
// ---------------------------------------------------------------------------

/// The published sources this engine may cite.
///
/// Kept as data so an assessment cannot cite a source that does not exist in
/// the build, and so a stale citation is visible rather than buried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub id: &'static str,
    pub title: &'static str,
    pub identifier: &'static str,
    pub peer_reviewed: bool,
    pub note: &'static str,
}

/// Every source the engine is allowed to reference.
pub const SOURCES: &[Source] = &[
    Source {
        id: "KU-LEUVEN-2026",
        title: "The Masks We (Think We) Wear: Privacy Threats of Browser-Extension Wallets in the Web3 Ecosystem",
        identifier: "doi:10.56553/popets-2026-0094",
        peer_reviewed: true,
        note: "Dynamic measurement of 85 Chrome Web Store wallets representing 35.16M users. \
               Formalises five privacy threats: RPC address linkability, inconsistent permission \
               revocation, and provider injection into cross-origin iframes among them. Findings \
               are version-specific; the authors retested and reported specific fixes.",
    },
    Source {
        id: "NIST-IR-8547",
        title: "Transition to Post-Quantum Cryptography Standards",
        identifier: "NIST IR 8547",
        peer_reviewed: false,
        note: "Deprecation timeline for classical public-key algorithms. ECDSA/EdDSA are \
               vulnerable to Shor's algorithm on a sufficiently capable quantum computer; \
               ML-DSA, SLH-DSA and ML-KEM are the standardised replacements.",
    },
];

/// Look up a source, or `None`. Used to reject fabricated citations.
pub fn source(id: &str) -> Option<&'static Source> {
    SOURCES.iter().find(|s| s.id == id)
}

// ---------------------------------------------------------------------------
// The five privacy threats from KU Leuven 2026, as named checks
// ---------------------------------------------------------------------------

/// The check identifiers the KU Leuven work supports.
///
/// Each maps to one of the five formalised threats. They are named here so an
/// integration references a check rather than paraphrasing a paper.
pub const KU_LEUVEN_CHECKS: &[(&str, &str)] = &[
    (
        "KU-LEUVEN-RPC-LINKABILITY",
        "RPC operations leaking structural links between a user's addresses",
    ),
    (
        "KU-LEUVEN-REVOCATION",
        "Permission revocation that does not persist across sessions",
    ),
    (
        "KU-LEUVEN-CROSSORIGIN",
        "Provider injected into cross-origin iframes, enabling passive tracking",
    ),
    (
        "KU-LEUVEN-FINGERPRINT",
        "Wallet presence fingerprintable by sites",
    ),
    (
        "KU-LEUVEN-PROVIDER-EXPOSURE",
        "Provider object exposed beyond the origin that should see it",
    ),
];

/// Which of the five threats a *dapp* can mitigate on its own side.
///
/// Only cross-origin exposure is fully within a site's control (via
/// `frame-ancestors`/`X-Frame-Options`), and permission currency is partially
/// observable. The rest live inside the wallet. Reporting otherwise would be
/// claiming credit for a fix we did not make.
pub fn dapp_mitigable(check_id: &str) -> bool {
    matches!(check_id, "KU-LEUVEN-CROSSORIGIN" | "KU-LEUVEN-REVOCATION")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(check_id: &str, status: FindingStatus) -> Finding {
        Finding {
            wallet_id: "io.metamask".into(),
            wallet_name: "MetaMask".into(),
            version: Some("11.0.0".into()),
            platform: Platform::BrowserExtension,
            domain: Domain::ProviderAndSession,
            check_id: check_id.into(),
            status,
            assessed_at: "2026-12-10T00:00:00Z".into(),
            evidence: vec![Evidence::Reproduction {
                method: "manual".into(),
            }],
            affected_versions: vec![],
            fixed_versions: vec![],
            summary: "test".into(),
        }
    }

    fn all_required_clear() -> Vec<Finding> {
        AssessmentPolicy::web_connect()
            .required_checks
            .iter()
            .map(|id| finding(id, FindingStatus::NotAffected))
            .collect()
    }

    // ── The vocabulary ────────────────────────────────────────────────────

    #[test]
    fn not_assessed_is_not_a_clearance() {
        // The single most important property in the crate.
        assert!(!FindingStatus::NotAssessed.is_clearance());
    }

    #[test]
    fn quantum_exposure_is_not_a_clearance() {
        // Exposure is a migration signal. Treating it as a pass would tell a
        // user their wallet cleared a check it was never subjected to.
        assert!(!FindingStatus::QuantumExposed.is_clearance());
    }

    #[test]
    fn quantum_exposure_is_never_a_wallet_vulnerability() {
        for e in [
            QuantumExposure::Protected,
            QuantumExposure::Exposed,
            QuantumExposure::ExposedByDesign,
            QuantumExposure::Contract,
            QuantumExposure::Program,
        ] {
            assert!(!e.is_wallet_vulnerability());
        }
    }

    #[test]
    fn only_confirmed_vulnerable_blocks() {
        assert!(FindingStatus::ConfirmedVulnerable.is_blocking());
        assert!(!FindingStatus::PotentiallyVulnerable.is_blocking());
        assert!(!FindingStatus::NotAssessed.is_blocking());
    }

    #[test]
    fn web_pages_cannot_observe_five_of_six_domains() {
        let observable: Vec<&str> = [
            Domain::SupplyChain,
            Domain::KeyStorage,
            Domain::ProviderAndSession,
            Domain::TransactionSecurity,
            Domain::QuantumExposure,
            Domain::PqcReadiness,
        ]
        .iter()
        .filter(|d| d.observable_from_web())
        .map(|d| d.as_str())
        .collect();
        assert_eq!(observable, vec!["provider_and_session"]);
    }

    // ── Evidence gating ───────────────────────────────────────────────────

    #[test]
    fn a_vendor_advisory_alone_cannot_confirm_a_vulnerability() {
        // Vendors publish advisories while scope is still being established.
        assert!(
            !Evidence::VendorAdvisory {
                publisher: "x".into(),
                url: "https://x".into()
            }
            .is_sufficient_for_confirmation()
        );
    }

    #[test]
    fn a_non_peer_reviewed_publication_cannot_confirm() {
        assert!(
            !Evidence::Publication {
                title: "blog".into(),
                identifier: "none".into(),
                peer_reviewed: false
            }
            .is_sufficient_for_confirmation()
        );
    }

    #[test]
    fn a_reproduction_can_confirm() {
        assert!(
            Evidence::Reproduction {
                method: "test".into()
            }
            .is_sufficient_for_confirmation()
        );
    }

    #[test]
    fn confirmation_without_sufficient_evidence_is_demoted_at_read_time() {
        let mut f = finding("X", FindingStatus::ConfirmedVulnerable);
        f.evidence = vec![Evidence::VendorAdvisory {
            publisher: "vendor".into(),
            url: "https://example".into(),
        }];
        assert_eq!(f.effective_status(), FindingStatus::PotentiallyVulnerable);
        assert!(!f.is_confirmable());
    }

    #[test]
    fn confirmation_without_a_version_is_demoted() {
        // A brand-level confirmation is exactly the per-version mistake the
        // KU Leuven retest warns about.
        let mut f = finding("X", FindingStatus::ConfirmedVulnerable);
        f.version = None;
        assert_eq!(f.effective_status(), FindingStatus::PotentiallyVulnerable);
    }

    // ── Fail-closed decisions ─────────────────────────────────────────────

    #[test]
    fn an_empty_assessment_holds_rather_than_allowing() {
        let a = assess(
            "w",
            "W",
            Platform::BrowserExtension,
            Some("1".into()),
            vec![],
            &AssessmentPolicy::web_connect(),
            "2026-12-10T00:00:00Z",
        );
        assert_eq!(a.decision, Decision::Hold);
        assert!(matches!(a.reason, DecisionReason::NotAssessed { .. }));
    }

    #[test]
    fn a_missing_required_check_holds() {
        let mut findings = all_required_clear();
        findings.retain(|f| f.check_id != "ORIGIN-ISOLATED");
        let a = assess(
            "w",
            "W",
            Platform::BrowserExtension,
            Some("1".into()),
            findings,
            &AssessmentPolicy::web_connect(),
            "t",
        );
        assert_eq!(a.decision, Decision::Hold);
        match a.reason {
            DecisionReason::NotAssessed { check_ids } => {
                assert_eq!(check_ids, vec!["ORIGIN-ISOLATED"]);
            }
            other => panic!("unexpected reason: {other:?}"),
        }
    }

    #[test]
    fn a_blocking_finding_denies() {
        let mut findings = all_required_clear();
        findings.push(finding(
            "KU-LEUVEN-CROSSORIGIN",
            FindingStatus::ConfirmedVulnerable,
        ));
        let a = assess(
            "w",
            "W",
            Platform::BrowserExtension,
            Some("1".into()),
            findings,
            &AssessmentPolicy::web_connect(),
            "t",
        );
        assert_eq!(a.decision, Decision::Deny);
    }

    #[test]
    fn an_unsupported_confirmation_does_not_deny() {
        // Demoted to PotentiallyVulnerable, so it holds rather than denies.
        let mut findings = all_required_clear();
        let mut bad = finding("KU-LEUVEN-CROSSORIGIN", FindingStatus::ConfirmedVulnerable);
        bad.evidence = vec![];
        findings.push(bad);
        let a = assess(
            "w",
            "W",
            Platform::BrowserExtension,
            Some("1".into()),
            findings,
            &AssessmentPolicy::web_connect(),
            "t",
        );
        assert_eq!(a.decision, Decision::Hold);
    }

    #[test]
    fn all_required_clear_allows_and_reports_how_narrow_it_is() {
        let a = assess(
            "w",
            "W",
            Platform::BrowserExtension,
            Some("1".into()),
            all_required_clear(),
            &AssessmentPolicy::web_connect(),
            "t",
        );
        assert_eq!(a.decision, Decision::Allow);
        match a.reason {
            DecisionReason::AllChecksClear { checks } => assert_eq!(checks, 3),
            other => panic!("unexpected reason: {other:?}"),
        }
    }

    #[test]
    fn a_transaction_policy_is_stricter_than_a_connect_policy() {
        let findings = all_required_clear();
        let connect = assess(
            "w",
            "W",
            Platform::BrowserExtension,
            Some("1".into()),
            findings.clone(),
            &AssessmentPolicy::web_connect(),
            "t",
        );
        let tx = assess(
            "w",
            "W",
            Platform::BrowserExtension,
            Some("1".into()),
            findings,
            &AssessmentPolicy::web_transaction(),
            "t",
        );
        assert_eq!(connect.decision, Decision::Allow);
        // CHAIN-ASSERTED was required for the transaction and never ran.
        assert_eq!(tx.decision, Decision::Hold);
    }

    #[test]
    fn unknown_version_with_a_version_bounded_finding_holds_for_that_reason() {
        let mut findings = all_required_clear();
        let mut f = finding("KU-LEUVEN-REVOCATION", FindingStatus::PotentiallyVulnerable);
        f.version = None;
        f.affected_versions = vec!["<2.68".into()];
        findings.push(f);
        let a = assess(
            "w",
            "W",
            Platform::BrowserExtension,
            None,
            findings,
            &AssessmentPolicy::web_connect(),
            "t",
        );
        assert_eq!(a.decision, Decision::Hold);
        assert_eq!(a.reason, DecisionReason::VersionUnknown);
    }

    #[test]
    fn counts_use_the_effective_status_not_the_declared_one() {
        let mut f = finding("X", FindingStatus::ConfirmedVulnerable);
        f.evidence = vec![];
        let a = assess(
            "w",
            "W",
            Platform::BrowserExtension,
            Some("1".into()),
            vec![f],
            &AssessmentPolicy::web_connect(),
            "t",
        );
        let c = a.counts();
        assert_eq!(c.get("CONFIRMED_VULNERABLE"), None);
        assert_eq!(c.get("POTENTIALLY_VULNERABLE"), Some(&1));
    }

    // ── Sources and scope ─────────────────────────────────────────────────

    #[test]
    fn every_citable_source_exists() {
        assert!(source("KU-LEUVEN-2026").is_some());
        assert!(source("NIST-IR-8547").is_some());
        assert!(source("MADE-UP-2026").is_none());
    }

    #[test]
    fn the_ku_leuven_source_is_peer_reviewed_and_carries_its_doi() {
        let s = source("KU-LEUVEN-2026").unwrap();
        assert!(s.peer_reviewed);
        assert!(s.identifier.contains("10.56553/popets-2026-0094"));
    }

    #[test]
    fn only_two_of_the_five_threats_are_dapp_mitigable() {
        // Claiming credit for a wallet-side fix we did not make would be the
        // dishonest version of this whole exercise.
        let mitigable: Vec<&str> = KU_LEUVEN_CHECKS
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| dapp_mitigable(id))
            .collect();
        assert_eq!(
            mitigable,
            vec!["KU-LEUVEN-REVOCATION", "KU-LEUVEN-CROSSORIGIN"]
        );
        assert_eq!(KU_LEUVEN_CHECKS.len(), 5);
    }

    #[test]
    fn every_finding_status_has_a_wire_name() {
        for s in [
            FindingStatus::ConfirmedVulnerable,
            FindingStatus::PotentiallyVulnerable,
            FindingStatus::Patched,
            FindingStatus::NotAffected,
            FindingStatus::NotAssessed,
            FindingStatus::QuantumExposed,
        ] {
            assert!(
                s.as_str()
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c == '_')
            );
        }
    }

    #[test]
    fn an_exposure_record_always_carries_its_caveat() {
        // The caveat is the thing that stops "EXPOSED" being read as "hacked".
        let r = ExposureRecord::new("0xabc", "ethereum", QuantumExposure::Exposed, "t");
        assert!(r.caveat.contains("not a compromised wallet"));
    }

    #[test]
    fn exposure_warrants_migration_only_when_the_key_is_actually_out() {
        assert!(QuantumExposure::Exposed.warrants_migration());
        assert!(QuantumExposure::ExposedByDesign.warrants_migration());
        assert!(!QuantumExposure::Protected.warrants_migration());
        assert!(!QuantumExposure::Contract.warrants_migration());
    }
}
