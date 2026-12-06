#![forbid(unsafe_code)]

//! `qshield-cli` — the first Q-SHIELD product CLI.
//!
//! Implemented commands:
//! - `scan` — deterministic cryptographic inventory with evidence, storage and reports
//! - `findings` — list the latest stored findings
//! - `verify-store` — verify the append-only hash chain
//! - `validate` — run the deterministic evidence validator over stored findings
//! - `verify-chain` — verify a findings-store or audit-log hash chain
//! - `rules` — print the versioned rule set
//! - `scope-check` — verify an authorization scope for a product/target
//!
//! Without `--validate` the CLI never promotes findings: scanning only records
//! inventory. With `--validate` the deterministic validator acts as the
//! independent check and may advance a passing finding to `confirmed`, but never
//! to `verified` — that still requires remediation evidence.
//!
//! Exit codes: `0` pass, `2` policy gate failed, `3` usage/IO/verification
//! error, `5` evidence held (re-collect), `6` evidence rejected.

use qsec_audit::AuditLog;
use qsec_core::{FindingStatus, Product, Severity, now_millis};
use qsec_findings::Finding;
use qsec_orchestrator::{IngestResult, findings_from_scan, ingest};
use qsec_policy::{Policy, builtin_defensive};
use qsec_report::{summarize, write_all};
use qsec_scope::ScopeDocument;
use qsec_storage::JsonlStore;
use qshield_crypto::{ScanConfig, ScanReport, available_rules, scan_path};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub mod validation;

const DEFAULT_STORE: &str = "qshield-data/findings.jsonl";
const DEFAULT_OUT: &str = "qshield-data/reports";

#[derive(Debug, Error)]
pub enum CliError {
    #[error("usage error: {0}")]
    Usage(String),
    #[error("scan error: {0}")]
    Scan(String),
    #[error("scope error: {0}")]
    Scope(String),
    #[error("policy error: {0}")]
    Policy(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("report error: {0}")]
    Report(String),
    #[error("validation error: {0}")]
    Validation(String),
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
pub struct ScanArgs {
    pub path: String,
    pub store: PathBuf,
    pub out: PathBuf,
    pub engagement: Option<String>,
    pub scope: Option<PathBuf>,
    pub policy: Option<PathBuf>,
    pub fail_on: Option<Severity>,
    pub no_store: bool,
    pub json: bool,
    pub validate: bool,
    pub validator: Option<String>,
    pub audit: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ValidateArgs {
    pub input: PathBuf,
    pub validator: Option<String>,
    pub audit: Option<PathBuf>,
    pub out: Option<PathBuf>,
    pub promote: bool,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct FindingsArgs {
    pub store: PathBuf,
    pub json: bool,
    pub status: Option<FindingStatus>,
}

#[derive(Debug, Clone)]
pub enum Command {
    Scan(ScanArgs),
    Validate(ValidateArgs),
    VerifyChain {
        path: PathBuf,
        json: bool,
    },
    Findings(FindingsArgs),
    VerifyStore {
        store: PathBuf,
    },
    Rules {
        json: bool,
    },
    ScopeCheck {
        scope: PathBuf,
        target: String,
        product: Product,
    },
    Version,
    Help,
}

pub fn parse(args: &[String]) -> Result<Command, CliError> {
    let Some(first) = args.first() else {
        return Ok(Command::Help);
    };
    match first.as_str() {
        "scan" => parse_scan(&args[1..]),
        "validate" => parse_validate(&args[1..]),
        "verify-chain" => parse_verify_chain(&args[1..]),
        "findings" => parse_findings(&args[1..]),
        "verify-store" => {
            let mut store = PathBuf::from(DEFAULT_STORE);
            let mut iterator = args[1..].iter();
            while let Some(argument) = iterator.next() {
                match argument.as_str() {
                    "--store" => store = PathBuf::from(next_value(&mut iterator, "--store")?),
                    other => return Err(usage(format!("unknown argument '{other}'"))),
                }
            }
            Ok(Command::VerifyStore { store })
        }
        "rules" => {
            let json = args[1..].iter().any(|argument| argument == "--json");
            Ok(Command::Rules { json })
        }
        "scope-check" => parse_scope_check(&args[1..]),
        "version" | "--version" | "-V" => Ok(Command::Version),
        "help" | "--help" | "-h" => Ok(Command::Help),
        other => Err(usage(format!("unknown command '{other}'"))),
    }
}

fn parse_scan(args: &[String]) -> Result<Command, CliError> {
    let mut path = None;
    let mut store = PathBuf::from(DEFAULT_STORE);
    let mut out = PathBuf::from(DEFAULT_OUT);
    let mut engagement = None;
    let mut scope = None;
    let mut policy = None;
    let mut fail_on = None;
    let mut no_store = false;
    let mut json = false;
    let mut validate = false;
    let mut validator = None;
    let mut audit = None;
    let mut iterator = args.iter();

    while let Some(argument) = iterator.next() {
        match argument.as_str() {
            "--store" => store = PathBuf::from(next_value(&mut iterator, "--store")?),
            "--out" => out = PathBuf::from(next_value(&mut iterator, "--out")?),
            "--engagement" => engagement = Some(next_value(&mut iterator, "--engagement")?),
            "--scope" => scope = Some(PathBuf::from(next_value(&mut iterator, "--scope")?)),
            "--policy" => policy = Some(PathBuf::from(next_value(&mut iterator, "--policy")?)),
            "--fail-on" => {
                let value = next_value(&mut iterator, "--fail-on")?;
                fail_on = Some(value.parse::<Severity>().map_err(|_| {
                    usage(format!(
                        "invalid --fail-on value '{value}'; expected informational, low, medium, high or critical"
                    ))
                })?);
            }
            "--no-store" => no_store = true,
            "--json" => json = true,
            "--validate" => validate = true,
            "--validator" => validator = Some(next_value(&mut iterator, "--validator")?),
            "--audit" => audit = Some(PathBuf::from(next_value(&mut iterator, "--audit")?)),
            other if other.starts_with("--") => {
                return Err(usage(format!("unknown option '{other}'")));
            }
            other => {
                if path.is_some() {
                    return Err(usage("scan accepts exactly one path".to_string()));
                }
                path = Some(other.to_string());
            }
        }
    }

    Ok(Command::Scan(ScanArgs {
        path: path.ok_or_else(|| usage("scan requires a path".to_string()))?,
        store,
        out,
        engagement,
        scope,
        policy,
        fail_on,
        no_store,
        json,
        validate,
        validator,
        audit,
    }))
}

fn parse_validate(args: &[String]) -> Result<Command, CliError> {
    let mut input = None;
    let mut validator = None;
    let mut audit = None;
    let mut out = None;
    let mut promote = true;
    let mut json = false;
    let mut iterator = args.iter();
    while let Some(argument) = iterator.next() {
        match argument.as_str() {
            "--validator" => validator = Some(next_value(&mut iterator, "--validator")?),
            "--audit" => audit = Some(PathBuf::from(next_value(&mut iterator, "--audit")?)),
            "--out" => out = Some(PathBuf::from(next_value(&mut iterator, "--out")?)),
            "--no-promote" => promote = false,
            "--json" => json = true,
            other if other.starts_with("--") => {
                return Err(usage(format!("unknown option '{other}'")));
            }
            other => {
                if input.is_some() {
                    return Err(usage("validate accepts exactly one path".to_string()));
                }
                input = Some(PathBuf::from(other));
            }
        }
    }
    Ok(Command::Validate(ValidateArgs {
        input: input.unwrap_or_else(|| PathBuf::from(DEFAULT_STORE)),
        validator,
        audit,
        out,
        promote,
        json,
    }))
}

fn parse_verify_chain(args: &[String]) -> Result<Command, CliError> {
    let mut path = None;
    let mut json = false;
    for argument in args {
        match argument.as_str() {
            "--json" => json = true,
            other if other.starts_with("--") => {
                return Err(usage(format!("unknown option '{other}'")));
            }
            other => {
                if path.is_some() {
                    return Err(usage(
                        "verify-chain accepts exactly one artifact path".to_string(),
                    ));
                }
                path = Some(PathBuf::from(other));
            }
        }
    }
    Ok(Command::VerifyChain {
        path: path.unwrap_or_else(|| PathBuf::from(DEFAULT_STORE)),
        json,
    })
}

fn parse_findings(args: &[String]) -> Result<Command, CliError> {
    let mut store = PathBuf::from(DEFAULT_STORE);
    let mut json = false;
    let mut status = None;
    let mut iterator = args.iter();
    while let Some(argument) = iterator.next() {
        match argument.as_str() {
            "--store" => store = PathBuf::from(next_value(&mut iterator, "--store")?),
            "--json" => json = true,
            "--status" => {
                let value = next_value(&mut iterator, "--status")?;
                status = Some(
                    value
                        .parse::<FindingStatus>()
                        .map_err(|_| usage(format!("invalid --status value '{value}'")))?,
                );
            }
            other => return Err(usage(format!("unknown argument '{other}'"))),
        }
    }
    Ok(Command::Findings(FindingsArgs {
        store,
        json,
        status,
    }))
}

fn parse_scope_check(args: &[String]) -> Result<Command, CliError> {
    let mut scope = None;
    let mut target = None;
    let mut product = Product::QShield;
    let mut iterator = args.iter();
    while let Some(argument) = iterator.next() {
        match argument.as_str() {
            "--product" => {
                let value = next_value(&mut iterator, "--product")?;
                product = value
                    .parse::<Product>()
                    .map_err(|_| usage(format!("invalid --product value '{value}'")))?;
            }
            other if other.starts_with("--") => {
                return Err(usage(format!("unknown option '{other}'")));
            }
            other => {
                if scope.is_none() {
                    scope = Some(PathBuf::from(other));
                } else if target.is_none() {
                    target = Some(other.to_string());
                } else {
                    return Err(usage(
                        "scope-check accepts a scope file and a target".to_string(),
                    ));
                }
            }
        }
    }
    Ok(Command::ScopeCheck {
        scope: scope.ok_or_else(|| usage("scope-check requires a scope file".to_string()))?,
        target: target.ok_or_else(|| usage("scope-check requires a target".to_string()))?,
        product,
    })
}

fn next_value<'a>(
    iterator: &mut impl Iterator<Item = &'a String>,
    option: &str,
) -> Result<String, CliError> {
    iterator
        .next()
        .cloned()
        .ok_or_else(|| usage(format!("{option} requires a value")))
}

fn usage(message: impl Into<String>) -> CliError {
    CliError::Usage(message.into())
}

pub fn run(args: &[String]) -> Result<Execution, CliError> {
    execute(parse(args)?)
}

pub fn execute(command: Command) -> Result<Execution, CliError> {
    match command {
        Command::Scan(args) => execute_scan(args),
        Command::Validate(args) => execute_validate(args),
        Command::VerifyChain { path, json } => execute_verify_chain(&path, json),
        Command::Findings(args) => execute_findings(args),
        Command::VerifyStore { store } => execute_verify_store(&store),
        Command::Rules { json } => execute_rules(json),
        Command::ScopeCheck {
            scope,
            target,
            product,
        } => execute_scope_check(&scope, &target, product),
        Command::Version => Ok(Execution {
            code: 0,
            stdout: format!("qshield {}\n", env!("CARGO_PKG_VERSION")),
            stderr: String::new(),
        }),
        Command::Help => Ok(Execution {
            code: 0,
            stdout: help_text(),
            stderr: String::new(),
        }),
    }
}

fn execute_scan(args: ScanArgs) -> Result<Execution, CliError> {
    let root = Path::new(&args.path);
    if !root.exists() {
        return Err(CliError::Scan(format!(
            "path does not exist: {}",
            root.display()
        )));
    }
    let canonical = std::fs::canonicalize(root)
        .map_err(|error| CliError::Scan(format!("cannot resolve path: {error}")))?;
    let target = canonical.display().to_string();

    let scope = match &args.scope {
        Some(path) => {
            let document =
                ScopeDocument::load(path).map_err(|error| CliError::Scope(error.to_string()))?;
            if let Some(requested) = &args.engagement
                && requested != &document.engagement_id
            {
                return Err(CliError::Usage(format!(
                    "--engagement '{}' does not match scope engagement '{}'",
                    requested, document.engagement_id
                )));
            }
            document
        }
        None => {
            let engagement = args
                .engagement
                .clone()
                .unwrap_or_else(|| "local-read-only".to_string());
            ScopeDocument::local_read_only(&engagement, &canonical)
                .map_err(|error| CliError::Scope(error.to_string()))?
        }
    };
    let authorization = scope
        .authorize(Product::QShield, &target, now_millis() / 1_000)
        .map_err(|error| CliError::Scope(error.to_string()))?;

    let mut policy = match &args.policy {
        Some(path) => Policy::load(path).map_err(|error| CliError::Policy(error.to_string()))?,
        None => builtin_defensive(),
    };
    if !policy.allows(Product::QShield) {
        return Err(CliError::Policy(
            "policy does not authorize q-shield".to_string(),
        ));
    }
    if let Some(severity) = args.fail_on {
        policy.fail_on = severity;
    }

    let report = scan_path(&canonical, &ScanConfig::default())
        .map_err(|error| CliError::Scan(error.to_string()))?;
    let findings = findings_from_scan(&report, &authorization.engagement_id)
        .map_err(|error| CliError::Scan(error.to_string()))?;
    let mut findings = findings;

    // R2: `--validate` invokes the real engine. A finding that fails a rule is
    // never promoted; a hold leaves the finding exactly as scanned.
    let mut validation_run: Option<validation::ValidationRun> = None;
    if args.validate {
        let actor = args
            .validator
            .clone()
            .unwrap_or_else(validation::default_actor);
        let at = validation::now();
        let validator = validation::cli_validator();
        let mut audit = match &args.audit {
            Some(path) => Some(
                AuditLog::open(path).map_err(|error| CliError::Validation(error.to_string()))?,
            ),
            None => None,
        };
        let run = validation::validate_findings(
            &mut findings,
            &validator,
            &actor,
            &at,
            true,
            audit.as_mut(),
        )
        .map_err(CliError::Validation)?;
        std::fs::create_dir_all(&args.out).map_err(|error| CliError::Io(error.to_string()))?;
        std::fs::write(
            args.out.join("validation.json"),
            serde_json::to_string_pretty(&run.to_json(&actor, &at))
                .map_err(|error| CliError::Report(error.to_string()))?,
        )
        .map_err(|error| CliError::Io(error.to_string()))?;
        validation_run = Some(run);
    }

    validation::assert_no_secret_leakage(&findings).map_err(CliError::Report)?;

    let mut ingest_result = None;
    if !args.no_store {
        let mut store =
            JsonlStore::open(&args.store).map_err(|error| CliError::Storage(error.to_string()))?;
        let result = ingest(&mut store, findings.clone())
            .map_err(|error| CliError::Storage(error.to_string()))?;
        store
            .verify()
            .map_err(|error| CliError::Storage(error.to_string()))?;
        ingest_result = Some(result);
    }

    let reports = write_all(&args.out, &findings, "Q-SHIELD Cryptographic Inventory")
        .map_err(|error| CliError::Report(error.to_string()))?;
    let evidence_manifest = build_evidence_manifest(&findings)?;
    std::fs::write(
        args.out.join("evidence-manifest.json"),
        serde_json::to_string_pretty(&evidence_manifest)
            .map_err(|error| CliError::Report(error.to_string()))?,
    )
    .map_err(|error| CliError::Io(error.to_string()))?;
    std::fs::write(
        args.out.join("scan.json"),
        serde_json::to_string_pretty(&report)
            .map_err(|error| CliError::Report(error.to_string()))?,
    )
    .map_err(|error| CliError::Io(error.to_string()))?;

    let decision = policy.evaluate(&findings);
    let run_metadata = json!({
        "schema_version": "qshield-run/1.0",
        "engagement_id": authorization.engagement_id,
        "approval_reference": authorization.approval_reference,
        "scope_token": authorization.token,
        "offensive_authorized": authorization.offensive_authorized,
        "root": report.root,
        "ruleset_version": report.ruleset_version,
        "started_at": report.started_at,
        "finished_at": report.finished_at,
        "files_scanned": report.files_scanned,
        "files_skipped": report.files_skipped,
        "hits": report.hits.len(),
        "findings": findings.len(),
        "summary": summarize(&findings),
        "policy": {
            "id": policy.id,
            "fail_on": policy.fail_on.label(),
            "passed": decision.passed,
            "reason": decision.reason,
            "blocker_ids": decision.blocker_ids,
        },
        "limitations": [
            "Pattern matches identify cryptographic usage, not implementation correctness or exploitability.",
            "PQ primitive names are unverified until known-answer, interoperability and downgrade tests pass.",
            "External provider and blockchain capabilities are not tested by this scan.",
        ],
    });
    std::fs::write(
        args.out.join("run.json"),
        serde_json::to_string_pretty(&run_metadata)
            .map_err(|error| CliError::Report(error.to_string()))?,
    )
    .map_err(|error| CliError::Io(error.to_string()))?;

    let code = match validation_run.as_ref().map(|run| run.exit_code()) {
        Some(validation_code) if validation_code != 0 => validation_code,
        _ => {
            if decision.passed {
                0
            } else {
                2
            }
        }
    };
    let stdout = if args.json {
        let ingest_json = match &ingest_result {
            Some(result) => ingest_json(result),
            None => Value::Null,
        };
        serde_json::to_string_pretty(&json!({
            "run": run_metadata,
            "ingest": ingest_json,
            "validation": validation_run
                .as_ref()
                .map(|run| run.to_json(
                    &args.validator.clone().unwrap_or_else(validation::default_actor),
                    &qsec_core::now_rfc3339(),
                ))
                .unwrap_or(Value::Null),
            "reports": {
                "json": reports.json,
                "csv": reports.csv,
                "sarif": reports.sarif,
                "markdown": reports.markdown,
                "evidence_manifest": args.out.join("evidence-manifest.json"),
                "scan": args.out.join("scan.json"),
                "run": args.out.join("run.json"),
            }
        }))
        .map_err(|error| CliError::Report(error.to_string()))?
            + "\n"
    } else {
        let mut summary = render_scan_summary(
            &report,
            &findings,
            ingest_result.as_ref(),
            &policy,
            &decision,
            &reports,
        );
        if let Some(run) = &validation_run {
            let _ = writeln!(
                summary,
                "validation: passed={} held={} rejected={}",
                run.passed, run.held, run.rejected
            );
        }
        summary
    };

    Ok(Execution {
        code,
        stdout,
        stderr: String::new(),
    })
}

fn execute_validate(args: ValidateArgs) -> Result<Execution, CliError> {
    let mut findings = validation::load_findings(&args.input).map_err(CliError::Validation)?;
    if findings.is_empty() {
        return Ok(Execution {
            code: 0,
            stdout: "validation: no findings to validate\n".to_string(),
            stderr: String::new(),
        });
    }
    validation::assert_no_secret_leakage(&findings).map_err(CliError::Report)?;

    let actor = args
        .validator
        .clone()
        .unwrap_or_else(validation::default_actor);
    let at = validation::now();
    let validator = validation::cli_validator();
    let mut audit = match &args.audit {
        Some(path) => {
            Some(AuditLog::open(path).map_err(|error| CliError::Validation(error.to_string()))?)
        }
        None => None,
    };
    let run = validation::validate_findings(
        &mut findings,
        &validator,
        &actor,
        &at,
        args.promote,
        audit.as_mut(),
    )
    .map_err(CliError::Validation)?;

    let document = run.to_json(&actor, &at);
    if let Some(out) = &args.out {
        std::fs::create_dir_all(out).map_err(|error| CliError::Io(error.to_string()))?;
        std::fs::write(
            out.join("validation.json"),
            serde_json::to_string_pretty(&document)
                .map_err(|error| CliError::Report(error.to_string()))?,
        )
        .map_err(|error| CliError::Io(error.to_string()))?;
    }

    let code = run.exit_code();
    let stdout = if args.json {
        serde_json::to_string_pretty(&document)
            .map_err(|error| CliError::Report(error.to_string()))?
            + "\n"
    } else {
        let mut output = String::new();
        for entry in &run.findings {
            let _ = writeln!(
                output,
                "{:<24} {:<7} {:<13} {}",
                entry.finding_id,
                entry.verdict.label(),
                entry.rule_id,
                failure_reason(entry)
            );
        }
        let _ = writeln!(
            output,
            "validation: passed={} held={} rejected={} (exit {code})",
            run.passed, run.held, run.rejected
        );
        output
    };
    let stderr = if code == 0 {
        String::new()
    } else {
        format!(
            "validation did not pass: held={} rejected={}\n",
            run.held, run.rejected
        )
    };
    Ok(Execution {
        code,
        stdout,
        stderr,
    })
}

fn failure_reason(entry: &validation::FindingVerdict) -> String {
    match &entry.report {
        Some(report) => {
            let failed: Vec<&str> = report
                .failed_rules()
                .map(|outcome| outcome.rule.label())
                .collect();
            if failed.is_empty() {
                entry.detail.clone()
            } else {
                failed.join(",")
            }
        }
        None => entry.detail.clone(),
    }
}

fn execute_verify_chain(path: &Path, json: bool) -> Result<Execution, CliError> {
    let store_failure = match JsonlStore::open(path) {
        Ok(store) => match store.verify() {
            Ok(()) => {
                return Ok(chain_verdict(
                    json,
                    "findings-store",
                    path,
                    store.record_count(),
                    store.last_hash(),
                ));
            }
            Err(error) => error.to_string(),
        },
        Err(error) => error.to_string(),
    };
    let audit_failure = match AuditLog::open(path) {
        Ok(log) => match log.verify() {
            Ok(()) => {
                return Ok(chain_verdict(
                    json,
                    "audit-log",
                    path,
                    log.record_count(),
                    log.last_hash(),
                ));
            }
            Err(error) => error.to_string(),
        },
        Err(error) => error.to_string(),
    };
    Err(CliError::Validation(format!(
        "chain verification failed for {}: findings-store: {store_failure}; audit-log: {audit_failure}",
        path.display()
    )))
}

fn chain_verdict(
    json: bool,
    kind: &str,
    path: &Path,
    records: usize,
    last_hash: &str,
) -> Execution {
    let stdout = if json {
        serde_json::to_string_pretty(&json!({
            "schema_version": "qshield-chain-verification/1.0",
            "kind": kind,
            "path": path,
            "verified": true,
            "records": records,
            "last_hash": last_hash,
        }))
        .unwrap_or_default()
            + "\n"
    } else {
        format!(
            "chain verified: {kind} {} records={records} last_hash={last_hash}\n",
            path.display()
        )
    };
    Execution {
        code: 0,
        stdout,
        stderr: String::new(),
    }
}

fn build_evidence_manifest(findings: &[Finding]) -> Result<Value, CliError> {
    let mut bundles = Vec::new();
    for finding in findings {
        let bundle = finding
            .evidence_bundle()
            .map_err(|error| CliError::Report(error.to_string()))?;
        bundle
            .verify()
            .map_err(|error| CliError::Report(error.to_string()))?;
        bundles.push(json!({
            "finding_id": finding.id,
            "manifest_sha256": bundle.manifest_sha256,
            "items": bundle.items.len(),
        }));
    }
    Ok(json!({
        "schema_version": "qsec-evidence-manifest/1.0",
        "generated_at": qsec_core::now_rfc3339(),
        "bundles": bundles,
    }))
}

fn ingest_json(result: &IngestResult) -> Value {
    json!({
        "new": result.new,
        "updated": result.updated,
        "reopened": result.reopened,
        "stored": result.stored,
        "alertable": result.alertable,
    })
}

fn render_scan_summary(
    report: &ScanReport,
    findings: &[Finding],
    ingest_result: Option<&IngestResult>,
    policy: &Policy,
    decision: &qsec_policy::ReleaseDecision,
    reports: &qsec_report::WrittenReports,
) -> String {
    let summary = summarize(findings);
    let mut output = String::new();
    let _ = writeln!(output, "Q-SHIELD cryptographic inventory");
    let _ = writeln!(output, "root: {}", report.root);
    let _ = writeln!(
        output,
        "files: {} scanned, {} skipped, {} bytes",
        report.files_scanned, report.files_skipped, report.bytes_scanned
    );
    let _ = writeln!(
        output,
        "hits: {} across {} rules (ruleset {})",
        report.hits.len(),
        report
            .hits
            .iter()
            .map(|hit| hit.rule_id.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        report.ruleset_version
    );
    let _ = writeln!(
        output,
        "findings: {} ({} open, {} alertable, {} evidence items)",
        summary.total, summary.open, summary.alertable, summary.evidence_items
    );
    let _ = writeln!(
        output,
        "severity: {}",
        format_counts(&report.hits_by_severity())
    );
    let _ = writeln!(
        output,
        "quantum:  {}",
        format_counts(&report.quantum_counts())
    );
    if let Some(result) = ingest_result {
        let _ = writeln!(
            output,
            "store: new={} updated={} reopened={} stored={} alertable={}",
            result.new,
            result.updated,
            result.reopened,
            result.stored,
            result.alertable.len()
        );
    } else {
        let _ = writeln!(output, "store: disabled (--no-store)");
    }
    let _ = writeln!(
        output,
        "policy: {} (fail_on={}, {})",
        if decision.passed { "PASS" } else { "FAIL" },
        policy.fail_on,
        decision.reason
    );
    if !decision.blocker_ids.is_empty() {
        let _ = writeln!(
            output,
            "blocking findings: {}",
            decision.blocker_ids.join(", ")
        );
    }
    let _ = writeln!(output, "reports: {}", reports.markdown.display());
    let _ = writeln!(output, "         {}", reports.sarif.display());
    output
}

fn format_counts(counts: &std::collections::BTreeMap<String, usize>) -> String {
    if counts.is_empty() {
        return "none".to_string();
    }
    counts
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn execute_findings(args: FindingsArgs) -> Result<Execution, CliError> {
    let store =
        JsonlStore::open(&args.store).map_err(|error| CliError::Storage(error.to_string()))?;
    store
        .verify()
        .map_err(|error| CliError::Storage(error.to_string()))?;
    let findings: Vec<Finding> = store
        .latest_findings()
        .into_iter()
        .filter(|finding| args.status.is_none_or(|status| finding.status == status))
        .collect();

    let stdout = if args.json {
        serde_json::to_string_pretty(&findings)
            .map_err(|error| CliError::Report(error.to_string()))?
            + "\n"
    } else if findings.is_empty() {
        "No findings.\n".to_string()
    } else {
        let mut output = String::new();
        let _ = writeln!(
            output,
            "{:<24} {:<13} {:<11} {:<20} {:<15} TITLE",
            "ID", "SEVERITY", "STATUS", "QUANTUM", "RULE"
        );
        for finding in &findings {
            let _ = writeln!(
                output,
                "{:<24} {:<13} {:<11} {:<20} {:<15} {}",
                finding.id,
                finding.severity.label(),
                finding.status.label(),
                finding.quantum_risk.label(),
                finding.rule_id,
                finding.title
            );
        }
        output
    };
    Ok(Execution {
        code: 0,
        stdout,
        stderr: String::new(),
    })
}

fn execute_verify_store(store_path: &Path) -> Result<Execution, CliError> {
    let store =
        JsonlStore::open(store_path).map_err(|error| CliError::Storage(error.to_string()))?;
    store
        .verify()
        .map_err(|error| CliError::Storage(error.to_string()))?;
    let distinct = store.latest_findings().len();
    Ok(Execution {
        code: 0,
        stdout: format!(
            "store verified: {} records, {} distinct findings, last_hash={}\n",
            store.record_count(),
            distinct,
            store.last_hash()
        ),
        stderr: String::new(),
    })
}

fn execute_rules(json_output: bool) -> Result<Execution, CliError> {
    let rules = available_rules();
    let stdout = if json_output {
        let values: Vec<Value> = rules
            .iter()
            .map(|rule| {
                json!({
                    "id": rule.id,
                    "title": rule.title,
                    "algorithm": rule.algorithm,
                    "family": rule.family,
                    "severity": rule.severity.label(),
                    "quantum_risk": rule.quantum_risk.label(),
                    "max_hits_per_file": rule.max_hits_per_file,
                })
            })
            .collect();
        serde_json::to_string_pretty(&values)
            .map_err(|error| CliError::Report(error.to_string()))?
            + "\n"
    } else {
        let mut output = String::new();
        for rule in rules {
            let _ = writeln!(
                output,
                "{:<15} {:<10} {:<26} {}",
                rule.id,
                rule.severity.label(),
                rule.quantum_risk.label(),
                rule.title
            );
        }
        output
    };
    Ok(Execution {
        code: 0,
        stdout,
        stderr: String::new(),
    })
}

fn execute_scope_check(
    scope_path: &Path,
    target: &str,
    product: Product,
) -> Result<Execution, CliError> {
    let scope =
        ScopeDocument::load(scope_path).map_err(|error| CliError::Scope(error.to_string()))?;
    let authorization = scope
        .authorize(product, target, now_millis() / 1_000)
        .map_err(|error| CliError::Scope(error.to_string()))?;
    Ok(Execution {
        code: 0,
        stdout: format!(
            "AUTHORIZED engagement={} product={} target={} expires_at_epoch={} token={}\n",
            authorization.engagement_id,
            authorization.product,
            authorization.target,
            authorization.expires_at_epoch,
            authorization.token
        ),
        stderr: String::new(),
    })
}

fn help_text() -> String {
    let mut text = String::new();
    text.push_str("Q-SHIELD — deterministic cryptographic inventory\n\n");
    text.push_str("Usage:\n");
    text.push_str("  qshield scan <path> [options]\n");
    text.push_str("  qshield findings [--store <file>] [--status <status>] [--json]\n");
    text.push_str("  qshield verify-store [--store <file>]\n");
    text.push_str("  qshield validate [<findings.json|findings.jsonl|dir>] [options]\n");
    text.push_str("  qshield verify-chain <audit.jsonl|findings.jsonl> [--json]\n");
    text.push_str("  qshield rules [--json]\n");
    text.push_str("  qshield scope-check <scope.json> <target> [--product q-shield]\n");
    text.push_str("  qshield version | help\n\n");
    text.push_str("Scan options:\n");
    text.push_str("  --store <file>       finding store (default: qshield-data/findings.jsonl)\n");
    text.push_str("  --out <dir>          report directory (default: qshield-data/reports)\n");
    text.push_str("  --engagement <id>    engagement identifier for local scans\n");
    text.push_str(
        "  --scope <file>       explicit authorization scope (default: local read-only)\n",
    );
    text.push_str("  --policy <file>      policy JSON (default: built-in defensive policy)\n");
    text.push_str("  --fail-on <level>    override policy release gate\n");
    text.push_str("  --no-store           do not write findings to the store\n");
    text.push_str(
        "  --validate           run the evidence validator and promote only passing findings\n",
    );
    text.push_str("  --validator <id>     validator identity (default: qshield-cli-validator)\n");
    text.push_str("  --audit <file>       append each validation decision to a hash-chained log\n");
    text.push_str("  --json               machine-readable summary\n\n");
    text.push_str("Validate options:\n");
    text.push_str("  --no-promote         evaluate only; never advance the lifecycle state\n");
    text.push_str("  --out <dir>          write validation.json here\n");
    text.push_str(
        "  --validator <id>     validator identity (must be independent of the producer)\n",
    );
    text.push_str("  --audit <file>       append decisions to a hash-chained audit log\n\n");
    text.push_str(
        "Exit codes: 0 pass, 2 policy gate failed, 3 error, 5 evidence held, 6 evidence rejected\n",
    );
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "qshield-cli-{name}-{}-{}",
            std::process::id(),
            now_millis()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temp dir");
        std::fs::canonicalize(&path).expect("canonical")
    }

    fn write_fixture(root: &Path) {
        std::fs::write(
            root.join("sign.ts"),
            b"const signature = secp256k1.sign(message, key);\n",
        )
        .expect("write fixture");
    }

    #[test]
    fn parses_scan_arguments() {
        let command = parse(&[
            "scan".to_string(),
            "src".to_string(),
            "--fail-on".to_string(),
            "critical".to_string(),
            "--no-store".to_string(),
        ])
        .expect("parse");
        match command {
            Command::Scan(args) => {
                assert_eq!(args.path, "src");
                assert_eq!(args.fail_on, Some(Severity::Critical));
                assert!(args.no_store);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn missing_scan_path_is_a_usage_error() {
        assert!(matches!(
            parse(&["scan".to_string()]),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn end_to_end_scan_store_and_reports() {
        let root = temp_root("e2e");
        write_fixture(&root);
        let store = root.join("data/findings.jsonl");
        let out = root.join("data/reports");
        let execution = run(&[
            "scan".to_string(),
            root.display().to_string(),
            "--store".to_string(),
            store.display().to_string(),
            "--out".to_string(),
            out.display().to_string(),
            "--fail-on".to_string(),
            "critical".to_string(),
            "--engagement".to_string(),
            "ENG-CLI".to_string(),
        ])
        .expect("scan");
        assert_eq!(execution.code, 0, "stdout: {}", execution.stdout);
        assert!(
            execution
                .stdout
                .contains("Q-SHIELD cryptographic inventory")
        );
        assert!(execution.stdout.contains("files:"));
        for file in [
            "findings.json",
            "findings.csv",
            "findings.sarif",
            "SUMMARY.md",
            "scan.json",
            "run.json",
            "evidence-manifest.json",
        ] {
            assert!(out.join(file).exists(), "{file} missing");
        }
        let stored: Vec<Value> = serde_json::from_str(
            &std::fs::read_to_string(out.join("findings.json")).expect("read"),
        )
        .map(|value: Value| value["findings"].as_array().cloned().unwrap_or_default())
        .expect("parse");
        assert!(!stored.is_empty());
        assert_eq!(stored[0]["engagement_id"], "ENG-CLI");

        let verify = run(&[
            "verify-store".to_string(),
            "--store".to_string(),
            store.display().to_string(),
        ])
        .expect("verify");
        assert_eq!(verify.code, 0);
        assert!(verify.stdout.contains("store verified"));

        let findings = run(&[
            "findings".to_string(),
            "--store".to_string(),
            store.display().to_string(),
            "--json".to_string(),
        ])
        .expect("findings");
        assert_eq!(findings.code, 0);
        let parsed: Value = serde_json::from_str(&findings.stdout).expect("json");
        assert!(parsed.as_array().is_some_and(|items| !items.is_empty()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn default_high_gate_blocks_release() {
        let root = temp_root("gate");
        write_fixture(&root);
        let execution = run(&[
            "scan".to_string(),
            root.display().to_string(),
            "--no-store".to_string(),
            "--out".to_string(),
            root.join("reports").display().to_string(),
        ])
        .expect("scan");
        assert_eq!(execution.code, 2);
        assert!(execution.stdout.contains("policy: FAIL"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn scope_file_is_enforced() {
        let root = temp_root("scope");
        write_fixture(&root);
        let scope = ScopeDocument::local_read_only("ENG-SCOPE", &root).expect("scope");
        let scope_path = root.join("scope.json");
        std::fs::write(
            &scope_path,
            serde_json::to_string_pretty(&scope).expect("serialize"),
        )
        .expect("write scope");
        let execution = run(&[
            "scan".to_string(),
            root.display().to_string(),
            "--scope".to_string(),
            scope_path.display().to_string(),
            "--no-store".to_string(),
            "--out".to_string(),
            root.join("reports").display().to_string(),
        ])
        .expect("scan with scope");
        assert_eq!(execution.code, 2);
        assert!(execution.stdout.contains("Q-SHIELD"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rules_command_lists_the_ruleset() {
        let execution = run(&["rules".to_string()]).expect("rules");
        assert_eq!(execution.code, 0);
        assert!(execution.stdout.contains("QS-CRYPTO-001"));
        assert!(execution.stdout.contains("SHOR_BROKEN"));
    }
}
