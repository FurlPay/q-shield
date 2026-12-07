#![forbid(unsafe_code)]

//! `qsec-products` — the product registry and the offensive authorization gate.
//!
//! Product profiles are descriptive. They never grant permission. Offensive
//! execution additionally requires a scope that names the product and target,
//! `offensive_authorized = true`, a matching written approval reference, and an
//! explicit required action. The resulting permit is an audit artifact, not a
//! capability by itself.

use qsec_core::{Product, now_millis, sha256_hex};
use qsec_scope::ScopeDocument;
use serde::Serialize;
use thiserror::Error;

/// Action that an offensive scope must explicitly list. A scope that only says
/// "read-only" cannot be escalated by supplying `--approval`.
pub const OFFENSIVE_ACTION: &str = "authorized-offensive-testing";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Readiness {
    Implemented,
    Scaffolded,
    Planned,
}

impl Readiness {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Implemented => "implemented",
            Self::Scaffolded => "scaffolded",
            Self::Planned => "planned",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub readiness: Readiness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProductProfile {
    pub product: Product,
    pub tagline: &'static str,
    pub domain: &'static str,
    pub offensive: bool,
    /// Scope actions that must be present for offensive execution.
    pub required_actions: &'static [&'static str],
    pub modules: &'static [ModuleSpec],
    pub readiness: Readiness,
}

const NONE: &[&str] = &[];

pub const PROFILES: &[ProductProfile] = &[
    ProductProfile {
        product: Product::QShield,
        tagline: "Deterministic cryptographic inventory, exposure tracking and remediation verification.",
        domain: "cryptographic security",
        offensive: false,
        required_actions: NONE,
        modules: &[
            ModuleSpec {
                id: "q-crypto",
                name: "Cryptographic inventory",
                description: "Rule-based source/config discovery with evidence and lifecycle tracking.",
                readiness: Readiness::Implemented,
            },
            ModuleSpec {
                id: "q-alerts",
                name: "Finding alert delivery",
                description: "Confirmation-gated delivery through qshield-alerts.",
                readiness: Readiness::Implemented,
            },
            ModuleSpec {
                id: "q-bitcoin-monitor",
                name: "Bitcoin exposure monitor",
                description: "P2TR/P2PK public-key exposure classification.",
                readiness: Readiness::Implemented,
            },
            ModuleSpec {
                id: "q-dependency",
                name: "Dependency and supply chain",
                description: "Dependency risk and provenance analysis.",
                readiness: Readiness::Planned,
            },
            ModuleSpec {
                id: "q-secret",
                name: "Secret detection",
                description: "Credential and key material discovery with redaction.",
                readiness: Readiness::Planned,
            },
            ModuleSpec {
                id: "q-formal",
                name: "Formal verification bridge",
                description: "Connect Lean obligations to finding verification status.",
                readiness: Readiness::Scaffolded,
            },
        ],
        readiness: Readiness::Implemented,
    },
    ProductProfile {
        product: Product::QThreat,
        tagline: "Threat intelligence correlation and exposure prioritization.",
        domain: "threat intelligence",
        offensive: false,
        required_actions: NONE,
        modules: &[
            ModuleSpec {
                id: "q-intel",
                name: "Threat intelligence",
                description: "Advisory, CVE and research ingestion with provenance.",
                readiness: Readiness::Planned,
            },
            ModuleSpec {
                id: "q-correlate",
                name: "Exposure correlation",
                description: "Link assets, crypto inventory and actor targeting.",
                readiness: Readiness::Scaffolded,
            },
            ModuleSpec {
                id: "q-triage",
                name: "Alert triage",
                description: "Evidence-first triage with duplicate suppression.",
                readiness: Readiness::Scaffolded,
            },
        ],
        readiness: Readiness::Scaffolded,
    },
    ProductProfile {
        product: Product::QAttack,
        tagline: "Authorized offensive testing under explicit human approval.",
        domain: "offensive security",
        offensive: true,
        required_actions: &[OFFENSIVE_ACTION],
        modules: &[
            ModuleSpec {
                id: "q-authorization",
                name: "Authorization gate",
                description: "Fail-closed scope, approval and audit validation.",
                readiness: Readiness::Implemented,
            },
            ModuleSpec {
                id: "q-planning",
                name: "Attack planning",
                description: "Scope-constrained test planning; no execution engine yet.",
                readiness: Readiness::Scaffolded,
            },
            ModuleSpec {
                id: "q-web",
                name: "Authorized web testing",
                description: "Active web/API checks against approved targets.",
                readiness: Readiness::Planned,
            },
            ModuleSpec {
                id: "q-exploit-verify",
                name: "Exploit verification",
                description: "Controlled reproduction with evidence capture.",
                readiness: Readiness::Planned,
            },
        ],
        readiness: Readiness::Scaffolded,
    },
    ProductProfile {
        product: Product::QBreak,
        tagline: "Cryptanalysis research and reproducible weakness validation.",
        domain: "cryptanalysis",
        offensive: false,
        required_actions: NONE,
        modules: &[
            ModuleSpec {
                id: "q-lab",
                name: "Cryptanalysis lab",
                description: "Isolated experiments with reproducible inputs and outputs.",
                readiness: Readiness::Scaffolded,
            },
            ModuleSpec {
                id: "q-ecc",
                name: "ECC analysis",
                description: "Curve, nonce and key-recovery research.",
                readiness: Readiness::Planned,
            },
            ModuleSpec {
                id: "q-rsa",
                name: "RSA analysis",
                description: "Parameter, padding and implementation weakness research.",
                readiness: Readiness::Planned,
            },
            ModuleSpec {
                id: "q-protocol",
                name: "Protocol analysis",
                description: "Transcript and composition analysis.",
                readiness: Readiness::Planned,
            },
        ],
        readiness: Readiness::Scaffolded,
    },
    ProductProfile {
        product: Product::QExpose,
        tagline: "Public-key, registry and provider capability exposure intelligence.",
        domain: "exposure intelligence",
        offensive: false,
        required_actions: NONE,
        modules: &[
            ModuleSpec {
                id: "q-registry",
                name: "Registry inventory",
                description: "Track on-chain and registry-published keys and algorithms.",
                readiness: Readiness::Scaffolded,
            },
            ModuleSpec {
                id: "q-chain",
                name: "Chain exposure",
                description: "Public-key exposure and migration-state classification.",
                readiness: Readiness::Planned,
            },
            ModuleSpec {
                id: "q-provider",
                name: "Provider capability",
                description: "KMS/HSM/MPC roadmap and contract evidence tracking.",
                readiness: Readiness::Planned,
            },
        ],
        readiness: Readiness::Scaffolded,
    },
    ProductProfile {
        product: Product::QUnshield,
        tagline: "Authorized evaluation of defensive controls and downgrade resistance.",
        domain: "defense evaluation",
        offensive: true,
        required_actions: &[OFFENSIVE_ACTION],
        modules: &[
            ModuleSpec {
                id: "q-authorization",
                name: "Authorization gate",
                description: "Fail-closed scope, approval and audit validation.",
                readiness: Readiness::Implemented,
            },
            ModuleSpec {
                id: "q-controls",
                name: "Control evaluation",
                description: "Test whether configured controls hold under approved conditions.",
                readiness: Readiness::Planned,
            },
            ModuleSpec {
                id: "q-downgrade",
                name: "Downgrade validation",
                description: "Evidence that hybrid negotiation cannot silently downgrade.",
                readiness: Readiness::Planned,
            },
        ],
        readiness: Readiness::Scaffolded,
    },
    ProductProfile {
        product: Product::QBreach,
        tagline: "Authorized breach simulation and containment validation.",
        domain: "breach simulation",
        offensive: true,
        required_actions: &[OFFENSIVE_ACTION],
        modules: &[
            ModuleSpec {
                id: "q-authorization",
                name: "Authorization gate",
                description: "Fail-closed scope, approval and audit validation.",
                readiness: Readiness::Implemented,
            },
            ModuleSpec {
                id: "q-simulation",
                name: "Breach simulation",
                description: "Scope-limited scenario execution; no engine yet.",
                readiness: Readiness::Planned,
            },
            ModuleSpec {
                id: "q-containment",
                name: "Containment validation",
                description: "Verify detection, isolation and recovery controls.",
                readiness: Readiness::Planned,
            },
        ],
        readiness: Readiness::Scaffolded,
    },
];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProductError {
    #[error("product '{0}' is not an offensive product; offensive authorization is unavailable")]
    NotOffensive(String),
    #[error("actor must not be empty")]
    MissingActor,
    #[error("approval reference must not be empty")]
    MissingApproval,
    #[error("scope is not marked offensive_authorized")]
    ScopeNotOffensive,
    #[error("approval reference '{provided}' does not match the scope approval '{expected}'")]
    ApprovalMismatch { provided: String, expected: String },
    #[error("scope does not include the required action '{0}'")]
    MissingRequiredAction(String),
    #[error("scope authorization failed: {0}")]
    Scope(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OffensivePermit {
    pub permit_id: String,
    pub product: Product,
    pub engagement_id: String,
    pub target: String,
    pub actor: String,
    pub approval_reference: String,
    pub action: String,
    pub issued_at_epoch: u64,
    pub expires_at_epoch: u64,
    pub authorization_token: String,
    /// The permit is an audit artifact. It does not expand the scope.
    pub scope_expanding: bool,
}

pub fn profile(product: Product) -> &'static ProductProfile {
    PROFILES
        .iter()
        .find(|profile| profile.product == product)
        .expect("every product has a profile")
}

pub fn all_products() -> Vec<Product> {
    PROFILES.iter().map(|profile| profile.product).collect()
}

/// Validate an offensive scope and produce an auditable permit. This function
/// does not execute anything and does not widen the scope.
pub fn authorize_offensive(
    scope: &ScopeDocument,
    product: Product,
    target: &str,
    approval_reference: &str,
    actor: &str,
    now_epoch: u64,
) -> Result<OffensivePermit, ProductError> {
    if !product.is_offensive() {
        return Err(ProductError::NotOffensive(product.label().to_string()));
    }
    if actor.trim().is_empty() {
        return Err(ProductError::MissingActor);
    }
    if approval_reference.trim().is_empty() {
        return Err(ProductError::MissingApproval);
    }
    if !scope.offensive_authorized {
        return Err(ProductError::ScopeNotOffensive);
    }
    if approval_reference != scope.approval_reference {
        return Err(ProductError::ApprovalMismatch {
            provided: approval_reference.to_string(),
            expected: scope.approval_reference.clone(),
        });
    }
    if !scope
        .allowed_actions
        .iter()
        .any(|action| action == OFFENSIVE_ACTION)
    {
        return Err(ProductError::MissingRequiredAction(
            OFFENSIVE_ACTION.to_string(),
        ));
    }

    let authorization = scope
        .authorize(product, target, now_epoch)
        .map_err(|error| ProductError::Scope(error.to_string()))?;

    let permit_material = format!(
        "qsec-offensive-permit/1.0|{}|{}|{}|{}|{}|{}",
        authorization.token,
        product.label(),
        target,
        approval_reference,
        actor.trim(),
        now_epoch
    );
    Ok(OffensivePermit {
        permit_id: sha256_hex(permit_material.as_bytes()),
        product,
        engagement_id: authorization.engagement_id,
        target: authorization.target,
        actor: actor.trim().to_string(),
        approval_reference: authorization.approval_reference,
        action: OFFENSIVE_ACTION.to_string(),
        issued_at_epoch: authorization.issued_at_epoch,
        expires_at_epoch: authorization.expires_at_epoch,
        authorization_token: authorization.token,
        scope_expanding: false,
    })
}

pub fn now_epoch() -> u64 {
    now_millis() / 1_000
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn offensive_scope() -> ScopeDocument {
        let root = std::env::current_dir().expect("cwd");
        let mut scope =
            ScopeDocument::local_read_only("ENG-OFFENSIVE", Path::new(&root)).expect("local scope");
        scope.products.push(Product::QAttack);
        scope.products.push(Product::QUnshield);
        scope.products.push(Product::QBreach);
        scope.offensive_authorized = true;
        scope.approval_reference = "APPROVAL-2026-001".to_string();
        scope.allowed_actions = vec![OFFENSIVE_ACTION.to_string()];
        scope
    }

    #[test]
    fn every_product_has_exactly_one_profile() {
        let mut seen = std::collections::BTreeSet::new();
        for product in Product::ALL {
            assert!(seen.insert(product), "duplicate profile for {product}");
            let profile = profile(product);
            assert_eq!(profile.product, product);
            assert!(!profile.modules.is_empty());
            assert_eq!(profile.offensive, product.is_offensive());
            if profile.offensive {
                assert_eq!(profile.required_actions, &[OFFENSIVE_ACTION]);
            }
        }
        assert_eq!(seen.len(), Product::ALL.len());
    }

    #[test]
    fn implemented_modules_never_claim_absent_engines() {
        for profile in PROFILES {
            for module in profile.modules {
                if module.readiness == Readiness::Implemented {
                    assert!(
                        matches!(
                            module.id,
                            "q-crypto" | "q-alerts" | "q-bitcoin-monitor" | "q-authorization"
                        ),
                        "module '{}' claims implementation without a tested engine",
                        module.id
                    );
                }
            }
        }
    }

    #[test]
    fn offensive_authorization_requires_every_control() {
        let scope = offensive_scope();
        let now = now_epoch();
        let permit = authorize_offensive(
            &scope,
            Product::QAttack,
            &scope.targets[0].value,
            "APPROVAL-2026-001",
            "operator@example.test",
            now,
        )
        .expect("authorized");
        assert_eq!(permit.product, Product::QAttack);
        assert!(!permit.scope_expanding);
        assert_eq!(permit.permit_id.len(), 64);
        assert_eq!(permit.action, OFFENSIVE_ACTION);
    }

    #[test]
    fn defensive_products_cannot_use_offensive_gate() {
        let scope = offensive_scope();
        assert!(matches!(
            authorize_offensive(
                &scope,
                Product::QShield,
                &scope.targets[0].value,
                "APPROVAL-2026-001",
                "operator",
                now_epoch()
            ),
            Err(ProductError::NotOffensive(_))
        ));
    }

    #[test]
    fn missing_offensive_flag_approval_or_action_fails_closed() {
        let target = offensive_scope().targets[0].value.clone();
        let now = now_epoch();

        let mut scope = offensive_scope();
        scope.offensive_authorized = false;
        assert!(matches!(
            authorize_offensive(
                &scope,
                Product::QAttack,
                &target,
                "APPROVAL-2026-001",
                "op",
                now
            ),
            Err(ProductError::ScopeNotOffensive)
        ));

        let scope = offensive_scope();
        assert!(matches!(
            authorize_offensive(&scope, Product::QAttack, &target, "WRONG", "op", now),
            Err(ProductError::ApprovalMismatch { .. })
        ));

        let mut scope = offensive_scope();
        scope.allowed_actions.clear();
        assert!(matches!(
            authorize_offensive(
                &scope,
                Product::QAttack,
                &target,
                "APPROVAL-2026-001",
                "op",
                now
            ),
            Err(ProductError::MissingRequiredAction(_))
        ));

        let scope = offensive_scope();
        assert!(matches!(
            authorize_offensive(&scope, Product::QAttack, &target, "", "op", now),
            Err(ProductError::MissingApproval)
        ));
        assert!(matches!(
            authorize_offensive(
                &scope,
                Product::QAttack,
                &target,
                "APPROVAL-2026-001",
                " ",
                now
            ),
            Err(ProductError::MissingActor)
        ));
    }

    #[test]
    fn out_of_scope_target_and_expired_scope_fail() {
        let scope = offensive_scope();
        let now = now_epoch();
        assert!(matches!(
            authorize_offensive(
                &scope,
                Product::QAttack,
                "https://not-in-scope.example",
                "APPROVAL-2026-001",
                "op",
                now
            ),
            Err(ProductError::Scope(_))
        ));

        let mut expired = offensive_scope();
        expired.expires_at_epoch = now.saturating_sub(1);
        assert!(matches!(
            authorize_offensive(
                &expired,
                Product::QAttack,
                &expired.targets[0].value,
                "APPROVAL-2026-001",
                "op",
                now
            ),
            Err(ProductError::Scope(_))
        ));
    }
}
