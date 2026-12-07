#![forbid(unsafe_code)]

//! `qsec-scope` — explicit, expiring, fail-closed authorization.
//!
//! Every external or offensive operation must present an [`Authorization`]
//! derived from an approved [`ScopeDocument`]. Checks fail closed: an unknown
//! target kind, expired window, unlisted product, missing approval reference, or
//! ambiguous path/domain boundary is a denial, never an implicit allow.
//!
//! Scope documents are data, not signatures. Cryptographic signing of scope
//! documents belongs to the platform identity layer and is a follow-up control;
//! the current contract assumes the scope file is delivered through an approved
//! channel and records its approval reference in every authorization token.

use qsec_core::{Product, now_millis, sha256_hex};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;
use thiserror::Error;

pub const SCOPE_SCHEMA_VERSION: &str = "1.0";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ScopeError {
    #[error("scope document is invalid: {0}")]
    InvalidDocument(String),
    #[error("scope document has expired")]
    Expired,
    #[error("scope document is not yet valid")]
    NotYetValid,
    #[error("product '{0}' is not authorized by this scope")]
    ProductNotAllowed(String),
    #[error(
        "offensive product '{0}' requires explicit offensive authorization and approval reference"
    )]
    OffensiveNotAuthorized(String),
    #[error("target '{0}' is outside the authorized scope")]
    TargetNotAllowed(String),
    #[error("target path could not be resolved: {0}")]
    TargetUnresolvable(String),
    #[error("scope target '{0}' is not a valid {1}")]
    InvalidTarget(String, &'static str),
    #[error("scope file could not be read: {0}")]
    Io(String),
    #[error("scope file is not valid JSON: {0}")]
    Json(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Path,
    Domain,
    IpCidr,
    Repository,
    WalletAddress,
    Chain,
    Endpoint,
}

impl TargetKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Domain => "domain",
            Self::IpCidr => "ip_cidr",
            Self::Repository => "repository",
            Self::WalletAddress => "wallet_address",
            Self::Chain => "chain",
            Self::Endpoint => "endpoint",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeTarget {
    pub kind: TargetKind,
    pub value: String,
    #[serde(default)]
    pub allow_children: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeDocument {
    pub schema_version: String,
    pub engagement_id: String,
    pub organization: String,
    pub operator: String,
    pub authorized_by: String,
    pub approval_reference: String,
    pub created_at: String,
    pub not_before_epoch: u64,
    pub expires_at_epoch: u64,
    pub products: Vec<Product>,
    pub targets: Vec<ScopeTarget>,
    #[serde(default)]
    pub offensive_authorized: bool,
    #[serde(default)]
    pub allowed_actions: Vec<String>,
    #[serde(default = "default_retention")]
    pub evidence_retention_days: u32,
    #[serde(default)]
    pub emergency_stop: String,
}

fn default_retention() -> u32 {
    90
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorization {
    pub token: String,
    pub engagement_id: String,
    pub product: Product,
    pub target: String,
    pub issued_at_epoch: u64,
    pub expires_at_epoch: u64,
    pub approval_reference: String,
    pub offensive_authorized: bool,
}

impl Authorization {
    /// Recompute the token to detect field tampering.
    pub fn verify(&self) -> bool {
        self.token
            == authorization_token(
                &self.engagement_id,
                self.product,
                &self.target,
                self.issued_at_epoch,
                self.expires_at_epoch,
                &self.approval_reference,
                self.offensive_authorized,
            )
    }
}

impl ScopeDocument {
    pub fn load(path: &Path) -> Result<Self, ScopeError> {
        let content =
            std::fs::read_to_string(path).map_err(|error| ScopeError::Io(error.to_string()))?;
        let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
        let document: Self =
            serde_json::from_str(content).map_err(|error| ScopeError::Json(error.to_string()))?;
        document.validate_structure()?;
        Ok(document)
    }

    /// Create an implicit, one-hour, local-only defensive scope. This does not
    /// authorize any offensive or external action and is recorded as such in
    /// findings (`approval_reference = local-read-only`).
    pub fn local_read_only(engagement_id: &str, root: &Path) -> Result<Self, ScopeError> {
        let canonical = std::fs::canonicalize(root)
            .map_err(|error| ScopeError::TargetUnresolvable(error.to_string()))?;
        let now = now_millis() / 1_000;
        let document = Self {
            schema_version: SCOPE_SCHEMA_VERSION.to_string(),
            engagement_id: engagement_id.to_string(),
            organization: "local".to_string(),
            operator: "local-operator".to_string(),
            authorized_by: "local-operator".to_string(),
            approval_reference: "local-read-only".to_string(),
            created_at: qsec_core::now_rfc3339(),
            not_before_epoch: now.saturating_sub(60),
            expires_at_epoch: now + 3_600,
            products: vec![Product::QShield],
            targets: vec![ScopeTarget {
                kind: TargetKind::Path,
                value: canonical.display().to_string(),
                allow_children: true,
            }],
            offensive_authorized: false,
            allowed_actions: vec!["read-only-scan".to_string()],
            evidence_retention_days: 90,
            emergency_stop: "not-applicable-local-read-only".to_string(),
        };
        document.validate_structure()?;
        Ok(document)
    }

    /// Structural validation independent of the current time.
    pub fn validate_structure(&self) -> Result<(), ScopeError> {
        if self.schema_version != SCOPE_SCHEMA_VERSION {
            return Err(ScopeError::InvalidDocument(format!(
                "unsupported schema_version '{}'",
                self.schema_version
            )));
        }
        for (value, field) in [
            (&self.engagement_id, "engagement_id"),
            (&self.organization, "organization"),
            (&self.operator, "operator"),
            (&self.authorized_by, "authorized_by"),
            (&self.approval_reference, "approval_reference"),
            (&self.created_at, "created_at"),
        ] {
            if value.trim().is_empty() {
                return Err(ScopeError::InvalidDocument(format!(
                    "{field} must not be empty"
                )));
            }
        }
        if self.expires_at_epoch <= self.not_before_epoch {
            return Err(ScopeError::InvalidDocument(
                "expires_at_epoch must be after not_before_epoch".to_string(),
            ));
        }
        if self.products.is_empty() {
            return Err(ScopeError::InvalidDocument(
                "products must list at least one authorized product".to_string(),
            ));
        }
        if self.targets.is_empty() {
            return Err(ScopeError::InvalidDocument(
                "targets must list at least one authorized target".to_string(),
            ));
        }
        if self.evidence_retention_days == 0 {
            return Err(ScopeError::InvalidDocument(
                "evidence_retention_days must be greater than zero".to_string(),
            ));
        }
        if self.offensive_authorized && self.approval_reference.trim().is_empty() {
            return Err(ScopeError::InvalidDocument(
                "offensive authorization requires a non-empty approval_reference".to_string(),
            ));
        }
        for target in &self.targets {
            validate_target_shape(target)?;
        }
        Ok(())
    }

    pub fn validate_at(&self, now_epoch: u64) -> Result<(), ScopeError> {
        self.validate_structure()?;
        if now_epoch < self.not_before_epoch {
            return Err(ScopeError::NotYetValid);
        }
        if now_epoch >= self.expires_at_epoch {
            return Err(ScopeError::Expired);
        }
        if self.offensive_authorized && self.approval_reference.trim().is_empty() {
            return Err(ScopeError::InvalidDocument(
                "approval_reference is required for offensive authorization".to_string(),
            ));
        }
        Ok(())
    }

    /// Authorize a product/target pair for an explicit instant. Fails closed.
    pub fn authorize(
        &self,
        product: Product,
        target: &str,
        now_epoch: u64,
    ) -> Result<Authorization, ScopeError> {
        self.validate_at(now_epoch)?;
        if !self.products.contains(&product) {
            return Err(ScopeError::ProductNotAllowed(product.label().to_string()));
        }
        if product.is_offensive() && !self.offensive_authorized {
            return Err(ScopeError::OffensiveNotAuthorized(
                product.label().to_string(),
            ));
        }

        if !self
            .targets
            .iter()
            .any(|scope| target_matches(scope, target))
        {
            return Err(ScopeError::TargetNotAllowed(target.to_string()));
        }

        let token = authorization_token(
            &self.engagement_id,
            product,
            target,
            now_epoch,
            self.expires_at_epoch,
            &self.approval_reference,
            self.offensive_authorized,
        );
        Ok(Authorization {
            token,
            engagement_id: self.engagement_id.clone(),
            product,
            target: target.to_string(),
            issued_at_epoch: now_epoch,
            expires_at_epoch: self.expires_at_epoch,
            approval_reference: self.approval_reference.clone(),
            offensive_authorized: self.offensive_authorized,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn authorization_token(
    engagement_id: &str,
    product: Product,
    target: &str,
    issued_at_epoch: u64,
    expires_at_epoch: u64,
    approval_reference: &str,
    offensive_authorized: bool,
) -> String {
    sha256_hex(
        format!(
            "qsec-scope-v1|{engagement_id}|{}|{target}|{issued_at_epoch}|{expires_at_epoch}|{approval_reference}|{offensive_authorized}",
            product.label()
        )
        .as_bytes(),
    )
}

fn validate_target_shape(target: &ScopeTarget) -> Result<(), ScopeError> {
    if target.value.trim().is_empty() {
        return Err(ScopeError::InvalidDocument(
            "scope target value must not be empty".to_string(),
        ));
    }
    match target.kind {
        TargetKind::Path => {
            if !Path::new(&target.value).is_absolute() {
                return Err(ScopeError::InvalidTarget(
                    target.value.clone(),
                    "absolute path",
                ));
            }
        }
        TargetKind::Domain => {
            if target.value.contains("://")
                || target.value.contains('/')
                || target.value.contains('@')
                || target.value.contains(char::is_whitespace)
            {
                return Err(ScopeError::InvalidTarget(
                    target.value.clone(),
                    "bare domain",
                ));
            }
        }
        TargetKind::IpCidr => {
            if parse_cidr(&target.value).is_none() {
                return Err(ScopeError::InvalidTarget(
                    target.value.clone(),
                    "CIDR range",
                ));
            }
        }
        TargetKind::Repository => {
            if target.value.contains(char::is_whitespace)
                || target.value.starts_with('/')
                || target.value.ends_with('/')
            {
                return Err(ScopeError::InvalidTarget(
                    target.value.clone(),
                    "repository slug",
                ));
            }
        }
        TargetKind::WalletAddress | TargetKind::Chain => {
            if target.value.contains(char::is_whitespace) {
                return Err(ScopeError::InvalidTarget(
                    target.value.clone(),
                    target.kind.label(),
                ));
            }
        }
        TargetKind::Endpoint => {
            let lower = target.value.to_ascii_lowercase();
            if (!lower.starts_with("https://") && !lower.starts_with("http://"))
                || target.value.contains('@')
                || target.value.contains(char::is_whitespace)
            {
                return Err(ScopeError::InvalidTarget(
                    target.value.clone(),
                    "http(s) endpoint",
                ));
            }
        }
    }
    Ok(())
}

fn target_matches(scope: &ScopeTarget, target: &str) -> bool {
    match scope.kind {
        TargetKind::Path => path_matches(&scope.value, target, scope.allow_children),
        TargetKind::Domain => domain_matches(&scope.value, target, scope.allow_children),
        TargetKind::IpCidr => cidr_matches(&scope.value, target),
        TargetKind::Repository => repository_matches(&scope.value, target, scope.allow_children),
        TargetKind::WalletAddress => scope.value == target,
        TargetKind::Chain => scope.value.eq_ignore_ascii_case(target),
        TargetKind::Endpoint => endpoint_matches(&scope.value, target, scope.allow_children),
    }
}

fn path_matches(scope_value: &str, target: &str, allow_children: bool) -> bool {
    let Ok(scope_path) = std::fs::canonicalize(scope_value) else {
        return false;
    };
    let Ok(target_path) = std::fs::canonicalize(target) else {
        return false;
    };
    path_starts_with(&target_path, &scope_path, allow_children)
}

fn path_starts_with(target: &Path, scope: &Path, allow_children: bool) -> bool {
    let normalize = |path: &Path| -> String {
        path.to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase()
    };
    let target = normalize(target);
    let scope = normalize(scope);
    if !allow_children {
        return target == scope;
    }
    target == scope
        || target
            .strip_prefix(&scope)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn domain_matches(scope_value: &str, target: &str, allow_children: bool) -> bool {
    let scope = scope_value
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let target = target.trim().trim_end_matches('.').to_ascii_lowercase();
    if target.contains("://") || target.contains('/') || target.contains('@') {
        return false;
    }
    if target == scope {
        return true;
    }
    allow_children
        && target.len() > scope.len()
        && target.ends_with(&scope)
        && target
            .as_bytes()
            .get(target.len() - scope.len() - 1)
            .is_some_and(|byte| *byte == b'.')
}

fn endpoint_matches(scope_value: &str, target: &str, allow_children: bool) -> bool {
    let normalize = |value: &str| {
        let lower = value.trim().to_ascii_lowercase();
        lower.trim_end_matches('/').to_string()
    };
    let scope = normalize(scope_value);
    let target = normalize(target);
    if target.contains('@') {
        return false;
    }
    if target == scope {
        return true;
    }
    allow_children
        && target
            .strip_prefix(&scope)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn repository_matches(scope_value: &str, target: &str, allow_children: bool) -> bool {
    let scope = scope_value
        .trim()
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let target = target.trim().trim_end_matches('/').to_ascii_lowercase();
    target == scope
        || (allow_children
            && target
                .strip_prefix(&scope)
                .is_some_and(|rest| rest.starts_with('/')))
}

fn parse_cidr(value: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = value.split_once('/')?;
    let address: IpAddr = address.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    let max = if address.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return None;
    }
    Some((address, prefix))
}

fn cidr_matches(scope_value: &str, target: &str) -> bool {
    let Some((network, prefix)) = parse_cidr(scope_value) else {
        return false;
    };
    let Ok(address) = target.parse::<IpAddr>() else {
        return false;
    };
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            (u32::from(network) & mask) == (u32::from(address) & mask)
        }
        (IpAddr::V6(network), IpAddr::V6(address)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            (u128::from(network) & mask) == (u128::from(address) & mask)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_root(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "qsec-scope-{name}-{}-{}",
            std::process::id(),
            now_millis()
        ));
        std::fs::create_dir_all(&path).expect("temp dir");
        std::fs::canonicalize(&path).expect("canonical temp dir")
    }

    fn document(root: &Path) -> ScopeDocument {
        ScopeDocument {
            schema_version: SCOPE_SCHEMA_VERSION.to_string(),
            engagement_id: "ENG-001".to_string(),
            organization: "FurlPay".to_string(),
            operator: "security".to_string(),
            authorized_by: "ciso".to_string(),
            approval_reference: "CHG-2026-001".to_string(),
            created_at: "2026-12-06T18:00:00Z".to_string(),
            not_before_epoch: 1_000,
            expires_at_epoch: 2_000,
            products: vec![Product::QShield],
            targets: vec![ScopeTarget {
                kind: TargetKind::Path,
                value: root.display().to_string(),
                allow_children: true,
            }],
            offensive_authorized: false,
            allowed_actions: vec!["read-only-scan".to_string()],
            evidence_retention_days: 30,
            emergency_stop: "contact security".to_string(),
        }
    }

    #[test]
    fn valid_scope_authorizes_child_path() {
        let root = temp_root("child");
        let child = root.join("nested");
        std::fs::create_dir_all(&child).expect("child");
        let scope = document(&root);
        let authorization = scope
            .authorize(Product::QShield, child.to_str().expect("path"), 1_500)
            .expect("authorized");
        assert!(authorization.verify());
        assert_eq!(authorization.engagement_id, "ENG-001");
    }

    #[test]
    fn sibling_prefix_is_not_authorized() {
        let root = temp_root("boundary");
        let sibling = root.with_file_name(format!(
            "{}-sibling",
            root.file_name().expect("name").to_string_lossy()
        ));
        std::fs::create_dir_all(&sibling).expect("sibling");
        let scope = document(&root);
        let result = scope.authorize(Product::QShield, sibling.to_str().expect("path"), 1_500);
        assert!(matches!(result, Err(ScopeError::TargetNotAllowed(_))));
    }

    #[test]
    fn expired_scope_is_denied() {
        let root = temp_root("expired");
        let scope = document(&root);
        assert!(matches!(
            scope.authorize(Product::QShield, root.to_str().expect("path"), 2_000),
            Err(ScopeError::Expired)
        ));
    }

    #[test]
    fn unlisted_product_is_denied() {
        let root = temp_root("product");
        let scope = document(&root);
        assert!(matches!(
            scope.authorize(Product::QAttack, root.to_str().expect("path"), 1_500),
            Err(ScopeError::ProductNotAllowed(_))
        ));
    }

    #[test]
    fn offensive_product_requires_explicit_authorization() {
        let root = temp_root("offensive");
        let mut scope = document(&root);
        scope.products.push(Product::QAttack);
        assert!(matches!(
            scope.authorize(Product::QAttack, root.to_str().expect("path"), 1_500),
            Err(ScopeError::OffensiveNotAuthorized(_))
        ));
    }

    #[test]
    fn domain_matching_rejects_suffix_confusion() {
        assert!(domain_matches("example.com", "api.example.com", true));
        assert!(domain_matches("example.com", "example.com", false));
        assert!(!domain_matches("example.com", "evil-example.com", true));
        assert!(!domain_matches(
            "example.com",
            "example.com.evil.test",
            true
        ));
        assert!(!domain_matches("example.com", "https://example.com", true));
        assert!(!domain_matches("example.com", "api.example.com", false));
    }

    #[test]
    fn cidr_matching_is_exact() {
        assert!(cidr_matches("10.0.0.0/8", "10.4.5.6"));
        assert!(!cidr_matches("10.0.0.0/8", "11.4.5.6"));
        assert!(cidr_matches("2001:db8::/32", "2001:db8::1"));
        assert!(!cidr_matches("2001:db8::/32", "2001:db9::1"));
    }

    #[test]
    fn endpoint_matching_respects_host_boundaries() {
        assert!(endpoint_matches(
            "https://api.example.com",
            "https://api.example.com/v1",
            true
        ));
        assert!(!endpoint_matches(
            "https://api.example.com",
            "https://api.example.com.evil.test",
            true
        ));
        assert!(!endpoint_matches(
            "https://api.example.com",
            "https://user@api.example.com",
            true
        ));
    }

    #[test]
    fn tampered_authorization_is_detected() {
        let root = temp_root("tamper");
        let scope = document(&root);
        let mut authorization = scope
            .authorize(Product::QShield, root.to_str().expect("path"), 1_500)
            .expect("authorized");
        authorization.target = "/somewhere/else".to_string();
        assert!(!authorization.verify());
    }

    #[test]
    fn relative_scope_paths_are_rejected() {
        let mut scope = document(Path::new("."));
        scope.targets[0].value = "relative/path".to_string();
        assert!(scope.validate_structure().is_err());
    }

    #[test]
    fn utf8_bom_scope_file_loads() {
        let root = temp_root("bom");
        let scope = document(&root);
        let path = root.join("scope.json");
        let content = serde_json::to_string_pretty(&scope).expect("serialize");
        std::fs::write(&path, format!("\u{feff}{content}")).expect("write");
        let loaded = ScopeDocument::load(&path).expect("load with BOM");
        assert_eq!(loaded.engagement_id, "ENG-001");
        let _ = std::fs::remove_dir_all(&root);
    }
}
