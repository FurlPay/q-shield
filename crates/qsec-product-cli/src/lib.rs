#![forbid(unsafe_code)]

//! `qsec-product-cli` — the shared implementation behind the six product
//! binaries. Each product gets its own executable and release lifecycle while
//! sharing authorization, audit and formatting code.
//!
//! Defensive products expose `status`, `modules`, `scope-check` and
//! `verify-audit`. Offensive products additionally expose `authorize` and
//! `execute`; both require a scope, an approval reference, an actor and an audit
//! log. `execute` never runs an engine in this milestone: it validates the
//! permit, records `not_implemented`, and exits 4.

use qsec_audit::{AuditDecision, AuditLog, NewAuditEvent};
use qsec_core::{Product, now_millis};
use qsec_products::{Readiness, authorize_offensive, profile};
use qsec_scope::ScopeDocument;
use serde_json::json;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CliError {
    #[error("usage error: {0}")]
    Usage(String),
    #[error("scope error: {0}")]
    Scope(String),
    #[error("authorization error: {0}")]
    Authorization(String),
    #[error("audit error: {0}")]
    Audit(String),
    #[error("I/O error: {0}")]
    Io(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Execution {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
struct OffensiveArgs {
    scope_path: PathBuf,
    target: String,
    approval: String,
    actor: String,
    audit_path: PathBuf,
}

pub fn run(product: Product, args: &[String]) -> Result<Execution, CliError> {
    match args.first().map(String::as_str) {
        None | Some("help") | Some("--help") | Some("-h") => Ok(help(product)),
        Some("status") => status(product),
        Some("modules") => modules(product),
        Some("scope-check") => scope_check(product, &args[1..]),
        Some("verify-audit") => verify_audit(&args[1..]),
        Some("authorize") => authorize(product, &args[1..]),
        Some("execute") => execute(product, &args[1..]),
        Some(other) => Err(CliError::Usage(format!(
            "unknown command '{other}' for {}",
            product.display_name()
        ))),
    }
}

/// Entry point shared by the six small binaries.
pub fn main_for(product: Product) -> ! {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(product, &args) {
        Ok(execution) => {
            print!("{}", execution.stdout);
            eprint!("{}", execution.stderr);
            std::process::exit(execution.code);
        }
        Err(error) => {
            eprintln!("{}: {error}", product.label());
            std::process::exit(3);
        }
    }
}

fn status(product: Product) -> Result<Execution, CliError> {
    let profile = profile(product);
    let implemented = profile
        .modules
        .iter()
        .filter(|module| module.readiness == Readiness::Implemented)
        .count();
    let mut output = String::new();
    let _ = writeln!(output, "{} — {}", product.display_name(), profile.tagline);
    let _ = writeln!(output, "product: {}", product.label());
    let _ = writeln!(output, "domain: {}", profile.domain);
    let _ = writeln!(output, "readiness: {}", profile.readiness.label());
    let _ = writeln!(output, "offensive: {}", profile.offensive);
    let _ = writeln!(
        output,
        "authorization: {}",
        if profile.offensive {
            "scope + written approval + actor + audit log required"
        } else {
            "read-only scope; offensive gate unavailable"
        }
    );
    let _ = writeln!(
        output,
        "modules: {} total, {} implemented, {} scaffolded, {} planned",
        profile.modules.len(),
        implemented,
        profile
            .modules
            .iter()
            .filter(|module| module.readiness == Readiness::Scaffolded)
            .count(),
        profile
            .modules
            .iter()
            .filter(|module| module.readiness == Readiness::Planned)
            .count()
    );
    Ok(Execution {
        code: 0,
        stdout: output,
        stderr: String::new(),
    })
}

fn modules(product: Product) -> Result<Execution, CliError> {
    let profile = profile(product);
    let mut output = String::new();
    let _ = writeln!(output, "{:<24} {:<12} DESCRIPTION", "MODULE", "STATUS");
    for module in profile.modules {
        let _ = writeln!(
            output,
            "{:<24} {:<12} {}",
            module.id,
            module.readiness.label(),
            module.description
        );
    }
    Ok(Execution {
        code: 0,
        stdout: output,
        stderr: String::new(),
    })
}

fn scope_check(product: Product, args: &[String]) -> Result<Execution, CliError> {
    if args.len() != 2 {
        return Err(CliError::Usage(
            "scope-check requires <scope.json> <target>".to_string(),
        ));
    }
    let scope = ScopeDocument::load(Path::new(&args[0]))
        .map_err(|error| CliError::Scope(error.to_string()))?;
    let authorization = scope
        .authorize(product, &args[1], now_millis() / 1_000)
        .map_err(|error| CliError::Scope(error.to_string()))?;
    Ok(Execution {
        code: 0,
        stdout: format!(
            "AUTHORIZED product={} engagement={} target={} expires_at_epoch={} token={}\n",
            authorization.product,
            authorization.engagement_id,
            authorization.target,
            authorization.expires_at_epoch,
            authorization.token
        ),
        stderr: String::new(),
    })
}

fn verify_audit(args: &[String]) -> Result<Execution, CliError> {
    let path = match args {
        [path] => PathBuf::from(path),
        _ => {
            return Err(CliError::Usage(
                "verify-audit requires an audit log path".to_string(),
            ));
        }
    };
    let log = AuditLog::open(&path).map_err(|error| CliError::Audit(error.to_string()))?;
    log.verify()
        .map_err(|error| CliError::Audit(error.to_string()))?;
    Ok(Execution {
        code: 0,
        stdout: format!(
            "audit verified: {} records, last_hash={}\n",
            log.record_count(),
            log.last_hash()
        ),
        stderr: String::new(),
    })
}

fn authorize(product: Product, args: &[String]) -> Result<Execution, CliError> {
    if !product.is_offensive() {
        return Err(CliError::Usage(format!(
            "{} is not an offensive product; authorize is unavailable",
            product.label()
        )));
    }
    let parsed = parse_offensive_args(args, "authorize")?;
    let scope = match ScopeDocument::load(&parsed.scope_path) {
        Ok(scope) => scope,
        Err(error) => {
            return deny(
                &parsed,
                product,
                String::new(),
                format!("scope could not be loaded: {error}"),
            );
        }
    };
    match authorize_offensive(
        &scope,
        product,
        &parsed.target,
        &parsed.approval,
        &parsed.actor,
        now_millis() / 1_000,
    ) {
        Ok(permit) => {
            append_audit(
                &parsed,
                product,
                &scope.engagement_id,
                AuditDecision::Allowed,
                "offensive authorization granted; no execution performed",
                &permit.authorization_token,
            )?;
            Ok(Execution {
                code: 0,
                stdout: serde_json::to_string_pretty(&json!({
                    "status": "authorized",
                    "executed": false,
                    "permit": permit,
                }))
                .map_err(|error| CliError::Authorization(error.to_string()))?
                    + "\n",
                stderr: String::new(),
            })
        }
        Err(error) => deny(
            &parsed,
            product,
            scope.engagement_id.clone(),
            error.to_string(),
        ),
    }
}

fn execute(product: Product, args: &[String]) -> Result<Execution, CliError> {
    if !product.is_offensive() {
        return Err(CliError::Usage(format!(
            "{} is not an offensive product; execute is unavailable",
            product.label()
        )));
    }
    let parsed = parse_offensive_args(args, "execute")?;
    let scope = match ScopeDocument::load(&parsed.scope_path) {
        Ok(scope) => scope,
        Err(error) => {
            return deny(
                &parsed,
                product,
                String::new(),
                format!("scope could not be loaded: {error}"),
            );
        }
    };
    match authorize_offensive(
        &scope,
        product,
        &parsed.target,
        &parsed.approval,
        &parsed.actor,
        now_millis() / 1_000,
    ) {
        Ok(permit) => {
            append_audit(
                &parsed,
                product,
                &scope.engagement_id,
                AuditDecision::NotImplemented,
                "offensive execution engine is not implemented; execution refused after authorization",
                &permit.authorization_token,
            )?;
            Ok(Execution {
                code: 4,
                stdout: serde_json::to_string_pretty(&json!({
                    "status": "refused_not_implemented",
                    "executed": false,
                    "permit": permit,
                    "reason": "No offensive engine is implemented in this milestone. Authorization was validated and audited, but nothing was executed."
                }))
                .map_err(|error| CliError::Authorization(error.to_string()))?
                    + "\n",
                stderr: String::from("execution refused: no offensive engine is implemented\n"),
            })
        }
        Err(error) => deny(
            &parsed,
            product,
            scope.engagement_id.clone(),
            error.to_string(),
        ),
    }
}

fn parse_offensive_args(args: &[String], command: &str) -> Result<OffensiveArgs, CliError> {
    let mut positional = Vec::new();
    let mut approval = None;
    let mut actor = None;
    let mut audit_path = None;
    let mut iterator = args.iter();
    while let Some(argument) = iterator.next() {
        match argument.as_str() {
            "--approval" => approval = Some(next_value(&mut iterator, "--approval")?),
            "--actor" => actor = Some(next_value(&mut iterator, "--actor")?),
            "--audit" => audit_path = Some(PathBuf::from(next_value(&mut iterator, "--audit")?)),
            other if other.starts_with("--") => {
                return Err(CliError::Usage(format!("unknown option '{other}'")));
            }
            other => positional.push(other.to_string()),
        }
    }
    if positional.len() != 2 {
        return Err(CliError::Usage(format!(
            "{command} requires <scope.json> <target>"
        )));
    }
    Ok(OffensiveArgs {
        scope_path: PathBuf::from(&positional[0]),
        target: positional[1].clone(),
        approval: approval
            .ok_or_else(|| CliError::Usage(format!("{command} requires --approval <reference>")))?,
        actor: actor
            .ok_or_else(|| CliError::Usage(format!("{command} requires --actor <identity>")))?,
        audit_path: audit_path
            .ok_or_else(|| CliError::Usage(format!("{command} requires --audit <file>")))?,
    })
}

fn next_value<'a>(
    iterator: &mut impl Iterator<Item = &'a String>,
    option: &str,
) -> Result<String, CliError> {
    iterator
        .next()
        .cloned()
        .ok_or_else(|| CliError::Usage(format!("{option} requires a value")))
}

fn deny(
    args: &OffensiveArgs,
    product: Product,
    engagement_id: String,
    reason: String,
) -> Result<Execution, CliError> {
    append_audit(
        args,
        product,
        &engagement_id,
        AuditDecision::Denied,
        &reason,
        "",
    )?;
    Ok(Execution {
        code: 3,
        stdout: String::new(),
        stderr: format!("DENIED: {reason}\n"),
    })
}

fn append_audit(
    args: &OffensiveArgs,
    product: Product,
    engagement_id: &str,
    decision: AuditDecision,
    reason: &str,
    scope_token: &str,
) -> Result<(), CliError> {
    let mut log =
        AuditLog::open(&args.audit_path).map_err(|error| CliError::Audit(error.to_string()))?;
    log.append(NewAuditEvent {
        actor: args.actor.clone(),
        action: "offensive-execution".to_string(),
        product,
        engagement_id: engagement_id.to_string(),
        target: args.target.clone(),
        decision,
        reason: reason.to_string(),
        scope_token: scope_token.to_string(),
        approval_reference: args.approval.clone(),
    })
    .map_err(|error| CliError::Audit(error.to_string()))?;
    log.verify()
        .map_err(|error| CliError::Audit(error.to_string()))?;
    Ok(())
}

fn help(product: Product) -> Execution {
    let mut output = String::new();
    let _ = writeln!(
        output,
        "{} — Q-SECURITY product CLI",
        product.display_name()
    );
    let _ = writeln!(output, "Usage:");
    let _ = writeln!(output, "  {} status", product.label());
    let _ = writeln!(output, "  {} modules", product.label());
    let _ = writeln!(
        output,
        "  {} scope-check <scope.json> <target>",
        product.label()
    );
    let _ = writeln!(output, "  {} verify-audit <audit.jsonl>", product.label());
    if product.is_offensive() {
        let _ = writeln!(
            output,
            "  {} authorize <scope.json> <target> --approval <ref> --actor <id> --audit <file>",
            product.label()
        );
        let _ = writeln!(
            output,
            "  {} execute <scope.json> <target> --approval <ref> --actor <id> --audit <file>",
            product.label()
        );
        let _ = writeln!(
            output,
            "\nOffensive execution requires an offensive_authorized scope, the exact written\napproval reference, action '{}', and an audit log. No offensive engine\nis implemented in this milestone, so execute validates and then refuses.",
            qsec_products::OFFENSIVE_ACTION
        );
    }
    let _ = writeln!(
        output,
        "\nExit codes: 0 success, 3 denied/error, 4 not implemented"
    );
    Execution {
        code: 0,
        stdout: output,
        stderr: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qsec_products::OFFENSIVE_ACTION;
    use std::path::PathBuf;

    fn temp_root(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "qshield-product-cli-{name}-{}-{}",
            std::process::id(),
            now_millis()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temp dir");
        std::fs::canonicalize(&path).expect("canonical")
    }

    fn write_scope(root: &Path, offensive: bool) -> PathBuf {
        let mut scope = ScopeDocument::local_read_only("ENG-PRODUCT", root).expect("scope");
        scope.products.push(Product::QAttack);
        scope.products.push(Product::QUnshield);
        scope.products.push(Product::QBreach);
        scope.offensive_authorized = offensive;
        scope.approval_reference = "APPROVAL-2026-009".to_string();
        scope.allowed_actions = if offensive {
            vec![OFFENSIVE_ACTION.to_string()]
        } else {
            vec!["read-only".to_string()]
        };
        let path = root.join(if offensive {
            "scope-offensive.json"
        } else {
            "scope-defensive.json"
        });
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&scope).expect("serialize"),
        )
        .expect("write scope");
        path
    }

    fn offensive_args(scope: &Path, target: &str, audit: &Path, approval: &str) -> Vec<String> {
        vec![
            "authorize".to_string(),
            scope.display().to_string(),
            target.to_string(),
            "--approval".to_string(),
            approval.to_string(),
            "--actor".to_string(),
            "operator@example.test".to_string(),
            "--audit".to_string(),
            audit.display().to_string(),
        ]
    }

    #[test]
    fn status_and_modules_work_for_every_product() {
        for product in Product::ALL {
            let status = run(product, &["status".to_string()]).expect("status");
            assert_eq!(status.code, 0);
            assert!(status.stdout.contains(product.display_name()));
            let modules = run(product, &["modules".to_string()]).expect("modules");
            assert_eq!(modules.code, 0);
            assert!(modules.stdout.contains("STATUS"));
        }
    }

    #[test]
    fn defensive_products_cannot_invoke_offensive_commands() {
        assert!(matches!(
            run(Product::QThreat, &["authorize".to_string()]),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(
            run(Product::QExpose, &["execute".to_string()]),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn valid_offensive_authorization_is_audited() {
        let root = temp_root("grant");
        let scope_path = write_scope(&root, true);
        let audit_path = root.join("audit.jsonl");
        let execution = run(
            Product::QAttack,
            &offensive_args(
                &scope_path,
                &root.display().to_string(),
                &audit_path,
                "APPROVAL-2026-009",
            ),
        )
        .expect("authorize");
        assert_eq!(execution.code, 0, "stderr: {}", execution.stderr);
        assert!(execution.stdout.contains("\"status\": \"authorized\""));
        assert!(execution.stdout.contains("\"scope_expanding\": false"));
        let log = AuditLog::open(&audit_path).expect("audit");
        assert_eq!(log.events()[0].decision, AuditDecision::Allowed);
        assert!(!log.events()[0].scope_token.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wrong_approval_is_denied_and_audited() {
        let root = temp_root("deny");
        let scope_path = write_scope(&root, true);
        let audit_path = root.join("audit.jsonl");
        let execution = run(
            Product::QAttack,
            &offensive_args(
                &scope_path,
                &root.display().to_string(),
                &audit_path,
                "WRONG-APPROVAL",
            ),
        )
        .expect("deny");
        assert_eq!(execution.code, 3);
        assert!(execution.stderr.contains("DENIED"));
        let log = AuditLog::open(&audit_path).expect("audit");
        assert_eq!(log.events()[0].decision, AuditDecision::Denied);
        assert!(log.events()[0].scope_token.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn non_offensive_scope_is_denied() {
        let root = temp_root("defensive-scope");
        let scope_path = write_scope(&root, false);
        let audit_path = root.join("audit.jsonl");
        let execution = run(
            Product::QAttack,
            &offensive_args(
                &scope_path,
                &root.display().to_string(),
                &audit_path,
                "APPROVAL-2026-009",
            ),
        )
        .expect("deny");
        assert_eq!(execution.code, 3);
        let log = AuditLog::open(&audit_path).expect("audit");
        assert_eq!(log.events()[0].decision, AuditDecision::Denied);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn execute_validates_then_refuses_without_running_anything() {
        let root = temp_root("execute");
        let scope_path = write_scope(&root, true);
        let audit_path = root.join("audit.jsonl");
        let mut args = offensive_args(
            &scope_path,
            &root.display().to_string(),
            &audit_path,
            "APPROVAL-2026-009",
        );
        args[0] = "execute".to_string();
        let execution = run(Product::QAttack, &args).expect("execute");
        assert_eq!(execution.code, 4);
        assert!(execution.stdout.contains("refused_not_implemented"));
        let log = AuditLog::open(&audit_path).expect("audit");
        assert_eq!(log.events()[0].decision, AuditDecision::NotImplemented);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn audit_logs_verify_from_the_cli() {
        let root = temp_root("verify");
        let scope_path = write_scope(&root, true);
        let audit_path = root.join("audit.jsonl");
        run(
            Product::QAttack,
            &offensive_args(
                &scope_path,
                &root.display().to_string(),
                &audit_path,
                "APPROVAL-2026-009",
            ),
        )
        .expect("authorize");
        let execution = run(
            Product::QAttack,
            &["verify-audit".to_string(), audit_path.display().to_string()],
        )
        .expect("verify");
        assert_eq!(execution.code, 0);
        assert!(execution.stdout.contains("audit verified: 1 records"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
