use crate::channels::ci_summary::render_ci_summary;
use crate::channels::email::{EmailConfig, EmailTransport, format_alert_email};
use crate::channels::{ChannelKind, DeliveryRecord, DeliveryStatus};
use crate::dedup::{AlertAction, DedupDecision, DedupIndex};
use crate::event::FindingRecord;
use crate::retry::{RetryPolicy, execute_with_retry};
use crate::severity::{FindingStatus, Severity, mask_email, redact_secrets};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DispatcherError {
    #[error("validation failed: {0}")]
    Validation(#[from] crate::event::ValidationError),
}

pub struct AlertDispatcher<T: EmailTransport> {
    pub email_config: EmailConfig,
    pub retry_policy: RetryPolicy,
    pub transport: T,
    pub dedup: DedupIndex,
    pub delivery_log: Vec<DeliveryRecord>,
    sequence_counter: u64,
}

impl<T: EmailTransport> AlertDispatcher<T> {
    pub fn new(email_config: EmailConfig, retry_policy: RetryPolicy, transport: T) -> Self {
        Self {
            email_config,
            retry_policy,
            transport,
            dedup: DedupIndex::default(),
            delivery_log: Vec::new(),
            sequence_counter: 0,
        }
    }

    fn next_delivery_id(&mut self, finding_id: &str) -> String {
        self.sequence_counter = self.sequence_counter.saturating_add(1);
        format!("DLV-{finding_id}-{:04}", self.sequence_counter)
    }

    pub fn process_finding(
        &mut self,
        input: &FindingRecord,
        timestamp: &str,
    ) -> Result<DeliveryRecord, DispatcherError> {
        let mut record = input.clone();
        record.validate()?;
        record.ensure_fingerprint();

        let decision = self.dedup.evaluate(&record);
        let delivery_id = self.next_delivery_id(&record.id);
        let masked = mask_email(&self.email_config.recipient);
        let secrets = self.email_config.secret_values();

        let delivery = match decision {
            DedupDecision::BlockedUnverified { reason } => {
                self.dedup.record_outcome(&record, false, timestamp);
                DeliveryRecord {
                    delivery_id,
                    finding_id: record.id.clone(),
                    fingerprint: record.fingerprint.clone(),
                    channel: ChannelKind::Email,
                    action: AlertAction::BlockedUnverified,
                    severity: record.severity,
                    status: DeliveryStatus::BlockedUnverified,
                    attempt_count: 0,
                    recipient_masked: masked,
                    subject: format!("[GATED] {} - {}", record.id, record.title),
                    error_message: Some(redact_secrets(&reason, &secrets)),
                    created_at: timestamp.to_string(),
                }
            }
            DedupDecision::SuppressedDuplicate { reason } => DeliveryRecord {
                delivery_id,
                finding_id: record.id.clone(),
                fingerprint: record.fingerprint.clone(),
                channel: ChannelKind::Email,
                action: AlertAction::SuppressedDuplicate,
                severity: record.severity,
                status: DeliveryStatus::SuppressedDuplicate,
                attempt_count: 0,
                recipient_masked: masked,
                subject: format!("[DEDUP] {} - {}", record.id, record.title),
                error_message: Some(redact_secrets(&reason, &secrets)),
                created_at: timestamp.to_string(),
            },
            DedupDecision::SuppressedClosed { reason } => {
                self.dedup.record_outcome(&record, false, timestamp);
                DeliveryRecord {
                    delivery_id,
                    finding_id: record.id.clone(),
                    fingerprint: record.fingerprint.clone(),
                    channel: ChannelKind::Email,
                    action: AlertAction::Immediate,
                    severity: record.severity,
                    status: DeliveryStatus::SuppressedClosed,
                    attempt_count: 0,
                    recipient_masked: masked,
                    subject: format!("[CLOSED] {} - {}", record.id, record.title),
                    error_message: Some(redact_secrets(&reason, &secrets)),
                    created_at: timestamp.to_string(),
                }
            }
            DedupDecision::HoldForDigest { reason } => {
                self.dedup.record_outcome(&record, false, timestamp);
                DeliveryRecord {
                    delivery_id,
                    finding_id: record.id.clone(),
                    fingerprint: record.fingerprint.clone(),
                    channel: ChannelKind::Email,
                    action: AlertAction::DigestOnly,
                    severity: record.severity,
                    status: DeliveryStatus::HeldForDigest,
                    attempt_count: 0,
                    recipient_masked: masked,
                    subject: format!("[DIGEST QUEUE] {} - {}", record.id, record.title),
                    error_message: Some(redact_secrets(&reason, &secrets)),
                    created_at: timestamp.to_string(),
                }
            }
            DedupDecision::Dispatch { action, reason } => {
                if !self.email_config.enabled || !self.email_config.is_configured() {
                    DeliveryRecord {
                        delivery_id,
                        finding_id: record.id.clone(),
                        fingerprint: record.fingerprint.clone(),
                        channel: ChannelKind::Email,
                        action,
                        severity: record.severity,
                        status: DeliveryStatus::SkippedDisabled,
                        attempt_count: 0,
                        recipient_masked: masked,
                        subject: format!("[SKIPPED] {} - {}", record.id, record.title),
                        error_message: Some(
                            "email channel disabled or missing SMTP configuration".to_string(),
                        ),
                        created_at: timestamp.to_string(),
                    }
                } else {
                    let payload = format_alert_email(&self.email_config, &record, action, &reason);
                    let result = execute_with_retry(
                        &self.retry_policy,
                        |_| self.transport.send(&payload),
                        |_| {},
                    );
                    if result.delivered {
                        self.dedup.record_outcome(&record, true, timestamp);
                        DeliveryRecord {
                            delivery_id,
                            finding_id: record.id.clone(),
                            fingerprint: record.fingerprint.clone(),
                            channel: ChannelKind::Email,
                            action,
                            severity: record.severity,
                            status: DeliveryStatus::Sent,
                            attempt_count: result.attempts,
                            recipient_masked: masked,
                            subject: payload.subject,
                            error_message: None,
                            created_at: timestamp.to_string(),
                        }
                    } else {
                        // Fail-visible: failed dispatch does NOT mark notified so subsequent
                        // runs after service recovery can deliver cleanly.
                        self.dedup.record_outcome(&record, false, timestamp);
                        let err_redacted = result.last_error.map(|e| redact_secrets(&e, &secrets));
                        DeliveryRecord {
                            delivery_id,
                            finding_id: record.id.clone(),
                            fingerprint: record.fingerprint.clone(),
                            channel: ChannelKind::Email,
                            action,
                            severity: record.severity,
                            status: DeliveryStatus::Failed,
                            attempt_count: result.attempts,
                            recipient_masked: masked,
                            subject: payload.subject,
                            error_message: err_redacted,
                            created_at: timestamp.to_string(),
                        }
                    }
                }
            }
        };

        self.delivery_log.push(delivery.clone());
        Ok(delivery)
    }

    pub fn dispatch_digest(
        &mut self,
        period_label: &str,
        findings: &[FindingRecord],
        timestamp: &str,
    ) -> DeliveryRecord {
        let mut eligible = Vec::new();
        for f in findings {
            if !f.confidence.is_unverified()
                && !f.confidence.is_suppressed_terminal()
                && !matches!(f.severity, Severity::Informational)
            {
                eligible.push(f.clone());
            }
        }

        let summary_lines = if eligible.is_empty() {
            "No actionable open findings during this digest window.".to_string()
        } else {
            eligible
                .iter()
                .map(|f| {
                    format!(
                        "- {} [{} / {}] {} ({})",
                        f.id, f.severity, f.confidence, f.title, f.component
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };

        let digest_record = FindingRecord {
            id: format!("QSHIELD-DIGEST-{}", period_label.to_ascii_uppercase()),
            title: format!(
                "{} Security Digest ({} items)",
                period_label,
                eligible.len()
            ),
            category: "security-digest".to_string(),
            component: "qshield-pipeline".to_string(),
            affected_version: "workspace".to_string(),
            severity: eligible
                .iter()
                .map(|f| f.severity)
                .max()
                .unwrap_or(Severity::Low),
            confidence: FindingStatus::Confirmed,
            cwe: vec![],
            cve: None,
            description: summary_lines,
            reproduction: "See persistent findings store (results/security/findings.db)."
                .to_string(),
            evidence: vec![format!("eligible_findings={}", eligible.len())],
            impact: "Consolidated reporting digest".to_string(),
            remediation: "Review open findings and verify remediations.".to_string(),
            regression_test: "qshield alerts list".to_string(),
            verification_status: "confirmed".to_string(),
            authorization_scope: "local-test-environment".to_string(),
            discovered_at: timestamp.to_string(),
            verified_at: Some(timestamp.to_string()),
            event_kind: crate::event::EventKind::VulnerabilityFinding,
            fingerprint: String::new(),
            acknowledged: false,
            acknowledged_at: None,
            acknowledged_by: None,
            quantum_risk_class: crate::severity::QuantumRiskClass::GeneralSecurity,
            current_exploitability: "NOT_DEMONSTRATED".to_string(),
            quantum_exposure: false,
            human_approval_required: false,
        };

        let payload = format_alert_email(
            &self.email_config,
            &digest_record,
            AlertAction::DigestOnly,
            &format!("Scheduled {period_label} summary digest"),
        );
        let delivery_id = self.next_delivery_id(&digest_record.id);
        let masked = mask_email(&self.email_config.recipient);
        let secrets = self.email_config.secret_values();
        let res = execute_with_retry(
            &self.retry_policy,
            |_| self.transport.send(&payload),
            |_| {},
        );
        let digest_fp = digest_record.compute_fingerprint();
        let rec = DeliveryRecord {
            delivery_id,
            finding_id: digest_record.id,
            fingerprint: digest_fp,
            channel: ChannelKind::Email,
            action: AlertAction::DigestOnly,
            severity: digest_record.severity,
            status: if res.delivered {
                DeliveryStatus::Sent
            } else {
                DeliveryStatus::Failed
            },
            attempt_count: res.attempts,
            recipient_masked: masked,
            subject: payload.subject,
            error_message: res.last_error.map(|e| redact_secrets(&e, &secrets)),
            created_at: timestamp.to_string(),
        };
        self.delivery_log.push(rec.clone());
        rec
    }

    /// Parses canonical JSONL findings records, validating every entry strictly.
    pub fn parse_findings_jsonl(content: &str) -> Result<Vec<FindingRecord>, DispatcherError> {
        let mut records = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut rec: FindingRecord = serde_json::from_str(trimmed).map_err(|e| {
                crate::event::ValidationError::InvalidVerificationStatus(e.to_string())
            })?;
            rec.validate()?;
            rec.ensure_fingerprint();
            records.push(rec);
        }
        Ok(records)
    }

    /// Serializes the in-memory delivery audit log as canonical JSONL lines.
    pub fn export_delivery_jsonl(&self) -> Result<String, serde_json::Error> {
        let mut out = String::new();
        for rec in &self.delivery_log {
            out.push_str(&serde_json::to_string(rec)?);
            out.push('\n');
        }
        Ok(out)
    }

    pub fn build_ci_summary(&self, findings: &[FindingRecord]) -> String {
        render_ci_summary(findings, &self.delivery_log, &self.email_config.recipient)
    }

    pub fn acknowledge(&mut self, finding_id: &str, actor: &str, timestamp: &str) -> bool {
        self.dedup.acknowledge(finding_id, actor, timestamp)
    }
}
