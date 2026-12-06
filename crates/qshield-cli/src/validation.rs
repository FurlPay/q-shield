#![forbid(unsafe_code)]

//! Validation workflow wiring for the `qshield` CLI.
//!
//! The CLI is a thin driver: it builds [`ClaimBounds`] from the detection
//! catalogue, hands findings to [`qsec_validation::Validator`], and renders the
//! sealed reports. No policy decision is made here that the engine does not
//! already make, so `--validate` cannot become cosmetic.

use qsec_audit::{AuditLog, NewAuditEvent};
use qsec_core::now_rfc3339;
use qsec_evidence::EvidenceLifecycle;
use qsec_findings::Finding;
use qsec_storage::JsonlStore;
use qsec_validation::{
    ClaimBounds, RuleId, ValidationError, ValidationReport, Validator, ValidatorPolicy, Verdict,
};
use qshield_crypto::available_rules;
use serde_json::{Value, json};
use std::path::Path;

/// Default validator identity. Deliberately different from the producing
/// module (`qshield-crypto`) so the independence rule has real work to do.
pub const DEFAULT_VALIDATOR: &str = "qshield-cli-validator";

/// Token shapes that must never survive into a persisted artifact.
const SECRET_SHAPES: &[&str] = &[
    "akia",
    "ghp_",
    "gho_",
    "ghs_",
    "xoxb-",
    "xoxp-",
    "sk_live_",
    "rk_live_",
    "private key-----",
    "eyjhbgcioijiuzi1niis",
];

#[derive(Debug)]
pub struct FindingVerdict {
    pub finding_id: String,
    pub rule_id: String,
    pub verdict: Verdict,
    pub detail: String,
    pub report: Option<Box<ValidationReport>>,
}

#[derive(Debug, Default)]
pub struct ValidationRun {
    pub passed: usize,
    pub held: usize,
    pub rejected: usize,
    pub findings: Vec<FindingVerdict>,
}

impl ValidationRun {
    /// Dominant exit class: any rejection wins over a hold.
    pub fn exit_code(&self) -> i32 {
        if self.rejected > 0 {
            6
        } else if self.held > 0 {
            5
        } else {
            0
        }
    }

    pub fn to_json(&self, validator: &str, at: &str) -> Value {
        json!({
            "schema_version": "qshield-validation-run/1.0",
            "validated_at": at,
            "validator": validator,
            "passed": self.passed,
            "held": self.held,
            "rejected": self.rejected,
            "findings": self.findings.iter().map(|entry| json!({
                "finding_id": entry.finding_id,
                "rule_id": entry.rule_id,
                "verdict": entry.verdict.label(),
                "detail": entry.detail,
                "report": entry.report.as_ref().map(|report| {
                    serde_json::to_value(report.as_ref()).unwrap_or(Value::Null)
                }),
            })).collect::<Vec<_>>(),
        })
    }
}

/// Claim bounds derived from the shipped detection catalogue.
pub fn claim_bounds() -> Vec<ClaimBounds> {
    available_rules()
        .into_iter()
        .map(|rule| ClaimBounds::new(rule.id, rule.severity, rule.quantum_risk))
        .collect()
}

/// The fail-closed validator used by every CLI entry point: unknown rules have
/// no bound and therefore cannot be promoted.
pub fn cli_validator() -> Validator {
    let policy = ValidatorPolicy {
        require_claim_bounds: true,
        ..ValidatorPolicy::default()
    };
    Validator::new(policy).with_claims(claim_bounds())
}

/// Scan an artifact for credential shapes that should have been redacted.
pub fn find_secret_leakage(findings: &[Finding]) -> Vec<String> {
    let mut leaks = Vec::new();
    for finding in findings {
        let mut surfaces: Vec<(&str, &str)> = finding
            .evidence
            .iter()
            .map(|item| (item.id.as_str(), item.excerpt.as_str()))
            .collect();
        if let Some(location) = &finding.location {
            surfaces.push((location.file.as_str(), location.snippet.as_str()));
        }
        for (origin, text) in surfaces {
            let lowered = text.to_ascii_lowercase();
            for shape in SECRET_SHAPES {
                if lowered.contains(shape) {
                    leaks.push(format!("{} in {}", shape, origin));
                }
            }
        }
    }
    leaks.sort();
    leaks.dedup();
    leaks
}

/// Refuse to persist or export anything that still carries a credential.
pub fn assert_no_secret_leakage(findings: &[Finding]) -> Result<(), String> {
    let leaks = find_secret_leakage(findings);
    if leaks.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "refusing to write reports: unredacted credential material detected ({})",
            leaks.join(", ")
        ))
    }
}

/// Load findings from a store file, a findings report, or a directory
/// containing either.
pub fn load_findings(path: &Path) -> Result<Vec<Finding>, String> {
    let resolved = if path.is_dir() {
        let jsonl = path.join("findings.jsonl");
        let json = path.join("findings.json");
        if jsonl.is_file() {
            jsonl
        } else if json.is_file() {
            json
        } else {
            return Err(format!(
                "no findings.jsonl or findings.json in {}",
                path.display()
            ));
        }
    } else if path.is_file() {
        path.to_path_buf()
    } else {
        return Err(format!("path does not exist: {}", path.display()));
    };

    if resolved.extension().and_then(|value| value.to_str()) == Some("jsonl") {
        let store = JsonlStore::open(&resolved).map_err(|error| error.to_string())?;
        return Ok(store.latest_findings().to_vec());
    }

    let content = std::fs::read_to_string(&resolved).map_err(|error| error.to_string())?;
    let value: Value = serde_json::from_str(&content).map_err(|error| error.to_string())?;
    let items = match value {
        Value::Array(items) => items,
        Value::Object(ref map) => map
            .get("findings")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| "JSON artifact has no 'findings' array".to_string())?,
        _ => return Err("unrecognised findings artifact".to_string()),
    };
    items
        .into_iter()
        .map(|item| serde_json::from_value::<Finding>(item).map_err(|error| error.to_string()))
        .collect()
}

fn reason_for(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Pass => "independent deterministic validation passed",
        Verdict::Hold => "evidence held: re-collection required",
        Verdict::Reject => "evidence rejected by independent validation",
    }
}

/// Validate every finding. With `promote`, passing findings advance to
/// `VALIDATED`; holds and rejections leave the finding untouched.
pub fn validate_findings(
    findings: &mut [Finding],
    validator: &Validator,
    actor: &str,
    at: &str,
    promote: bool,
    mut audit: Option<&mut AuditLog>,
) -> Result<ValidationRun, String> {
    let mut run = ValidationRun::default();

    for finding in findings.iter_mut() {
        if finding.evidence_case.is_none() {
            // No case means no provenance record at all: HOLD, not reject.
            run.held += 1;
            run.findings.push(FindingVerdict {
                finding_id: finding.id.clone(),
                rule_id: finding.rule_id.clone(),
                verdict: Verdict::Hold,
                detail: "finding has no evidence case; evidence must be collected first"
                    .to_string(),
                report: None,
            });
            continue;
        }

        let target = EvidenceLifecycle::Validated;
        let outcome = if promote {
            match audit {
                Some(ref mut log) => validator.advance_and_audit(
                    finding,
                    log,
                    target,
                    actor,
                    at,
                    reason_for(Verdict::Pass),
                ),
                None => validator.advance(finding, target, actor, at, reason_for(Verdict::Pass)),
            }
        } else {
            Ok(validator.evaluate(finding, target, actor, at, reason_for(Verdict::Pass)))
        };

        match outcome {
            Ok(report) => {
                run.passed += 1;
                run.findings.push(FindingVerdict {
                    finding_id: finding.id.clone(),
                    rule_id: finding.rule_id.clone(),
                    verdict: Verdict::Pass,
                    detail: report.summary(),
                    report: Some(Box::new(report)),
                });
            }
            Err(ValidationError::Hold { report, .. }) => {
                run.held += 1;
                run.findings.push(FindingVerdict {
                    finding_id: finding.id.clone(),
                    rule_id: finding.rule_id.clone(),
                    verdict: Verdict::Hold,
                    detail: report.summary(),
                    report: Some(report),
                });
            }
            Err(ValidationError::Rejected { report, .. }) => {
                run.rejected += 1;
                run.findings.push(FindingVerdict {
                    finding_id: finding.id.clone(),
                    rule_id: finding.rule_id.clone(),
                    verdict: Verdict::Reject,
                    detail: report.summary(),
                    report: Some(report),
                });
            }
            Err(error) => {
                run.rejected += 1;
                run.findings.push(FindingVerdict {
                    finding_id: finding.id.clone(),
                    rule_id: finding.rule_id.clone(),
                    verdict: Verdict::Reject,
                    detail: error.to_string(),
                    report: None,
                });
            }
        }
    }

    Ok(run)
}

/// Append a single audit record describing a CLI validation decision.
pub fn audit_decision(
    log: &mut AuditLog,
    finding: &Finding,
    actor: &str,
    verdict: Verdict,
    reason: &str,
) -> Result<(), String> {
    log.append(NewAuditEvent {
        actor: actor.to_string(),
        action: "evidence-validation".to_string(),
        product: finding.product,
        engagement_id: finding.engagement_id.clone(),
        target: finding.asset.identifier.clone(),
        decision: if verdict == Verdict::Pass {
            qsec_audit::AuditDecision::Allowed
        } else {
            qsec_audit::AuditDecision::Denied
        },
        reason: reason.to_string(),
        scope_token: finding
            .evidence_case
            .as_ref()
            .map(|case| case.case_id.clone())
            .unwrap_or_default(),
        approval_reference: String::new(),
    })
    .map_err(|error| error.to_string())?;
    log.verify().map_err(|error| error.to_string())?;
    Ok(())
}

/// Rules that produced a hold or rejection, for human-readable summaries.
pub fn failing_rules(report: &ValidationReport) -> Vec<RuleId> {
    report.failed_rules().map(|outcome| outcome.rule).collect()
}

pub fn default_actor() -> String {
    DEFAULT_VALIDATOR.to_string()
}

pub fn now() -> String {
    now_rfc3339()
}
