use crate::dedup::AlertAction;
use crate::event::FindingRecord;
use crate::retry::DeliveryAttemptOutcome;
use crate::severity::{Severity, mask_email, redact_secrets};
use std::cell::RefCell;
use std::fmt;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct EmailConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Zeroizing<String>,
    pub recipient: String,
    pub from_addr: String,
    pub timeout_secs: u64,
}

impl fmt::Debug for EmailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailConfig")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("recipient", &mask_email(&self.recipient))
            .field("from_addr", &mask_email(&self.from_addr))
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            host: String::new(),
            port: 587,
            username: String::new(),
            password: Zeroizing::new(String::new()),
            recipient: String::new(),
            from_addr: "qshield-alerts@localhost".to_string(),
            timeout_secs: 15,
        }
    }
}

impl EmailConfig {
    pub fn secret_values(&self) -> Vec<&str> {
        let mut out = Vec::new();
        if !self.password.is_empty() {
            out.push(self.password.as_str());
        }
        out
    }

    pub fn is_configured(&self) -> bool {
        !self.host.trim().is_empty() && !self.recipient.trim().is_empty() && self.port > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailPayload {
    pub from_addr: String,
    pub to_addr: String,
    pub subject: String,
    pub finding_id: String,
    pub severity: Severity,
    pub action: AlertAction,
    pub body: String,
}

pub fn format_alert_email(
    config: &EmailConfig,
    record: &FindingRecord,
    action: AlertAction,
    note: &str,
) -> EmailPayload {
    let prefix = match action {
        AlertAction::Escalation => "[Q-SHIELD ESCALATION]",
        AlertAction::Reappearing => "[Q-SHIELD REAPPEARING]",
        AlertAction::Operational => "[Q-SHIELD OPERATIONAL ALERT]",
        AlertAction::Resolution => "[Q-SHIELD RESOLVED]",
        AlertAction::Immediate => "[Q-SHIELD SECURITY ALERT]",
        AlertAction::DigestOnly => "[Q-SHIELD SECURITY DIGEST]",
        _ => "[Q-SHIELD NOTICE]",
    };
    let subject = format!(
        "{prefix} [{}] {} - {}",
        record.severity.label().to_ascii_uppercase(),
        record.id,
        record.title
    );

    let evidence_lines = if record.evidence.is_empty() {
        "  - (none attached)".to_string()
    } else {
        record
            .evidence
            .iter()
            .map(|e| format!("  - {e}"))
            .collect::<Vec<_>>()
            .join("\n")
    };

    let cwe_str = if record.cwe.is_empty() {
        "none".to_string()
    } else {
        record.cwe.join(", ")
    };

    let body = format!(
        "FurlPay Q-SHIELD Automated Security Alert\n\
         =========================================\n\
         Action            : {action:?}\n\
         Finding ID        : {id}\n\
         Title             : {title}\n\
         Severity          : {severity}\n\
         Confidence        : {confidence}\n\
         Verification      : {ver}\n\
         Category          : {category}\n\
         Component         : {component} ({version})\n\
         CWE / CVE         : {cwe} / {cve}\n\
         Scope             : {scope}\n\
         Discovered At     : {discovered}\n\
         Fingerprint       : {fp}\n\n\
         Trigger Reason:\n\
         {note}\n\n\
         Description:\n\
         {desc}\n\n\
         Reproduction:\n\
         {repro}\n\n\
         Evidence:\n\
         {evidence_lines}\n\n\
         Impact:\n\
         {impact}\n\n\
         Recommended Remediation:\n\
         {remediation}\n\n\
         Regression Test:\n\
         {regression}\n",
        id = record.id,
        title = record.title,
        severity = record.severity,
        confidence = record.confidence,
        ver = record.verification_status,
        category = record.category,
        component = record.component,
        version = record.affected_version,
        cwe = cwe_str,
        cve = record.cve.as_deref().unwrap_or("none"),
        scope = record.authorization_scope,
        discovered = record.discovered_at,
        fp = record.fingerprint,
        desc = if record.description.is_empty() {
            "(none)"
        } else {
            &record.description
        },
        repro = if record.reproduction.is_empty() {
            "(none)"
        } else {
            &record.reproduction
        },
        impact = if record.impact.is_empty() {
            "(none)"
        } else {
            &record.impact
        },
        remediation = if record.remediation.is_empty() {
            "(pending triage)"
        } else {
            &record.remediation
        },
        regression = if record.regression_test.is_empty() {
            "(pending)"
        } else {
            &record.regression_test
        },
    );

    let secrets = config.secret_values();
    EmailPayload {
        from_addr: config.from_addr.clone(),
        to_addr: config.recipient.clone(),
        subject: redact_secrets(&subject, &secrets),
        finding_id: record.id.clone(),
        severity: record.severity,
        action,
        body: redact_secrets(&body, &secrets),
    }
}

pub trait EmailTransport {
    fn send(&self, payload: &EmailPayload) -> DeliveryAttemptOutcome;
}

/// Deterministic in-memory email transport for Rust offline tests (outage, auth failure, recovery).
#[derive(Debug, Default)]
pub struct MockEmailTransport {
    pub transient_failures_remaining: RefCell<usize>,
    pub force_auth_error: RefCell<bool>,
    pub service_down: RefCell<bool>,
    pub sent_payloads: RefCell<Vec<EmailPayload>>,
    pub secret_to_scrub: String,
}

impl MockEmailTransport {
    pub fn new(secret_to_scrub: &str) -> Self {
        Self {
            secret_to_scrub: secret_to_scrub.to_string(),
            ..Default::default()
        }
    }

    pub fn set_transient_failures(&self, count: usize) {
        *self.transient_failures_remaining.borrow_mut() = count;
    }

    pub fn set_auth_error(&self, enabled: bool) {
        *self.force_auth_error.borrow_mut() = enabled;
    }

    pub fn set_service_down(&self, down: bool) {
        *self.service_down.borrow_mut() = down;
    }

    pub fn sent_count(&self) -> usize {
        self.sent_payloads.borrow().len()
    }
}

impl EmailTransport for MockEmailTransport {
    fn send(&self, payload: &EmailPayload) -> DeliveryAttemptOutcome {
        if *self.force_auth_error.borrow() {
            let raw_err = format!(
                "SMTPAuthenticationError(535, b'Authentication failed for password={}')",
                self.secret_to_scrub
            );
            return DeliveryAttemptOutcome::PermanentFailure {
                reason: redact_secrets(&raw_err, &[self.secret_to_scrub.as_str()]),
            };
        }

        if *self.service_down.borrow() {
            return DeliveryAttemptOutcome::TransientFailure {
                reason: "SMTPConnectError: simulated SMTP outage (421 service unavailable)"
                    .to_string(),
            };
        }

        let mut rem = self.transient_failures_remaining.borrow_mut();
        if *rem > 0 {
            *rem -= 1;
            return DeliveryAttemptOutcome::TransientFailure {
                reason: "SMTPServerDisconnected: simulated transient timeout".to_string(),
            };
        }

        self.sent_payloads.borrow_mut().push(payload.clone());
        DeliveryAttemptOutcome::Success
    }
}
