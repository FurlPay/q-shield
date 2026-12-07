#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD Central Security Alert & Email Notification Engine (`qshield-alerts`).
//!
//! Configured exclusively for authenticated SMTP email alerts and sanitized GitHub Actions
//! CI job summaries. Enforces verification gating (`suspected` findings never trigger
//! confirmed alerts), cross-language SHA-256 fingerprint deduplication, severity escalation,
//! bounded transient retry, fail-visible delivery logging, and secret redaction.

pub mod chain;
pub mod channels;
pub mod dedup;
pub mod dispatcher;
pub mod event;
pub mod retry;
pub mod severity;

pub use chain::{
    ChainEvent, ChainEventError, ChainEventType, ChainId, Finality, Verification,
};
pub use channels::{ChannelKind, DeliveryRecord, DeliveryStatus};
pub use dedup::{AlertAction, DedupDecision, DedupEntry, DedupIndex};
pub use dispatcher::{AlertDispatcher, DispatcherError};
pub use event::{EventKind, FindingRecord, ValidationError};
pub use retry::{DeliveryAttemptOutcome, RetryPolicy, RetryResult, execute_with_retry};
pub use severity::{FindingStatus, QuantumRiskClass, Severity, mask_email, redact_secrets};

#[cfg(test)]
mod tests {
    use super::*;
    use channels::email::{EmailConfig, MockEmailTransport};
    use zeroize::Zeroizing;

    fn sample_finding(id: &str, severity: Severity, confidence: FindingStatus) -> FindingRecord {
        FindingRecord {
            id: id.to_string(),
            title: "Synthetic ECDSA nonce reuse test finding".to_string(),
            category: "cryptographic-security".to_string(),
            component: "qshield-auth".to_string(),
            affected_version: "0.1.0-test".to_string(),
            severity,
            confidence,
            cwe: vec!["CWE-330".to_string()],
            cve: None,
            description: "Controlled test finding verifying email alert routing.".to_string(),
            reproduction: "Run synthetic alert verification test.".to_string(),
            evidence: vec!["synthetic-vector-0".to_string()],
            impact: "Test impact".to_string(),
            remediation: "Use RFC 6979 deterministic nonces.".to_string(),
            regression_test: "tests/test_alerts.py".to_string(),
            verification_status: confidence.to_string(),
            authorization_scope: "local-test-environment".to_string(),
            discovered_at: "2026-12-06T14:00:00Z".to_string(),
            verified_at: if confidence == FindingStatus::Confirmed {
                Some("2026-12-06T14:01:00Z".to_string())
            } else {
                None
            },
            event_kind: EventKind::VulnerabilityFinding,
            fingerprint: String::new(),
            acknowledged: false,
            acknowledged_at: None,
            acknowledged_by: None,
            quantum_risk_class: QuantumRiskClass::HighCryptoRisk,
            current_exploitability: "PRESENT_DAY_EXPLOITABLE".to_string(),
            quantum_exposure: false,
            human_approval_required: true,
        }
    }

    fn test_config() -> EmailConfig {
        EmailConfig {
            enabled: true,
            host: "127.0.0.1".to_string(),
            port: 2525,
            username: "alerts-bot".to_string(),
            password: Zeroizing::new("super-secret-smtp-pass-9876".to_string()),
            recipient: "security-team@example.org".to_string(),
            from_addr: "qshield@example.org".to_string(),
            timeout_secs: 5,
        }
    }

    #[test]
    fn suspected_finding_is_blocked_from_confirmed_email_alert() {
        let mut dispatcher = AlertDispatcher::new(
            test_config(),
            RetryPolicy::default(),
            MockEmailTransport::new("super-secret-smtp-pass-9876"),
        );
        let suspected = sample_finding(
            "QSHIELD-TEST-0001",
            Severity::Critical,
            FindingStatus::Suspected,
        );
        let delivery = dispatcher
            .process_finding(&suspected, "2026-12-06T14:00:00Z")
            .expect("valid suspected record");
        assert_eq!(delivery.status, DeliveryStatus::BlockedUnverified);
        assert_eq!(dispatcher.transport.sent_count(), 0);
    }

    #[test]
    fn duplicate_confirmed_finding_is_suppressed_while_escalation_dispatches() {
        let mut dispatcher = AlertDispatcher::new(
            test_config(),
            RetryPolicy::default(),
            MockEmailTransport::new("super-secret-smtp-pass-9876"),
        );

        let mut finding = sample_finding(
            "QSHIELD-TEST-0002",
            Severity::High,
            FindingStatus::Confirmed,
        );
        let d1 = dispatcher
            .process_finding(&finding, "2026-12-06T14:00:00Z")
            .unwrap();
        assert_eq!(d1.status, DeliveryStatus::Sent);
        assert_eq!(d1.action, AlertAction::Immediate);
        assert_eq!(dispatcher.transport.sent_count(), 1);

        // Identical duplicate suppressed.
        let d2 = dispatcher
            .process_finding(&finding, "2026-12-06T14:05:00Z")
            .unwrap();
        assert_eq!(d2.status, DeliveryStatus::SuppressedDuplicate);
        assert_eq!(dispatcher.transport.sent_count(), 1);

        // Escalation from High -> Critical triggers immediate escalation email.
        finding.severity = Severity::Critical;
        let d3 = dispatcher
            .process_finding(&finding, "2026-12-06T14:10:00Z")
            .unwrap();
        assert_eq!(d3.status, DeliveryStatus::Sent);
        assert_eq!(d3.action, AlertAction::Escalation);
        assert_eq!(dispatcher.transport.sent_count(), 2);
    }

    #[test]
    fn medium_held_for_digest_then_escalating_to_critical_fires_immediate_email() {
        let mut dispatcher = AlertDispatcher::new(
            test_config(),
            RetryPolicy::default(),
            MockEmailTransport::new("super-secret-smtp-pass-9876"),
        );
        let mut f = sample_finding(
            "QSHIELD-TEST-0003",
            Severity::Medium,
            FindingStatus::Confirmed,
        );
        let d1 = dispatcher
            .process_finding(&f, "2026-12-06T14:00:00Z")
            .unwrap();
        assert_eq!(d1.status, DeliveryStatus::HeldForDigest);
        assert_eq!(dispatcher.transport.sent_count(), 0);

        f.severity = Severity::Critical;
        let d2 = dispatcher
            .process_finding(&f, "2026-12-06T14:02:00Z")
            .unwrap();
        assert_eq!(d2.status, DeliveryStatus::Sent);
        assert_eq!(d2.action, AlertAction::Escalation);
        assert_eq!(dispatcher.transport.sent_count(), 1);
    }

    #[test]
    fn retry_recovers_after_transient_failures_and_outage_recovery_delivers() {
        let transport = MockEmailTransport::new("super-secret-smtp-pass-9876");
        transport.set_transient_failures(2);
        let mut dispatcher = AlertDispatcher::new(
            test_config(),
            RetryPolicy {
                max_attempts: 4,
                backoff_seconds: vec![1, 2, 4, 8],
            },
            transport,
        );

        let f1 = sample_finding(
            "QSHIELD-TEST-0004",
            Severity::Critical,
            FindingStatus::Confirmed,
        );
        let d1 = dispatcher
            .process_finding(&f1, "2026-12-06T14:00:00Z")
            .unwrap();
        assert_eq!(d1.status, DeliveryStatus::Sent);
        assert_eq!(d1.attempt_count, 3);

        // Full service outage fails visibly on f2 without marking notified, then recovers.
        let mut f2 = sample_finding(
            "QSHIELD-TEST-0005",
            Severity::High,
            FindingStatus::Confirmed,
        );
        f2.title = "Simulated outage recovery alert".to_string();
        dispatcher.transport.set_service_down(true);
        let d2 = dispatcher
            .process_finding(&f2, "2026-12-06T14:10:00Z")
            .unwrap();
        assert_eq!(d2.status, DeliveryStatus::Failed);
        assert_eq!(d2.attempt_count, 4);

        dispatcher.transport.set_service_down(false);
        let d3 = dispatcher
            .process_finding(&f2, "2026-12-06T14:15:00Z")
            .unwrap();
        assert_eq!(d3.status, DeliveryStatus::Sent);
    }

    #[test]
    fn auth_failure_aborts_without_retriable_backoff_and_redacts_secret() {
        let secret = "super-secret-smtp-pass-9876";
        let transport = MockEmailTransport::new(secret);
        transport.set_auth_error(true);
        let mut dispatcher = AlertDispatcher::new(test_config(), RetryPolicy::default(), transport);

        let f = sample_finding(
            "QSHIELD-TEST-0006",
            Severity::Critical,
            FindingStatus::Confirmed,
        );
        let d = dispatcher
            .process_finding(&f, "2026-12-06T14:00:00Z")
            .unwrap();
        assert_eq!(d.status, DeliveryStatus::Failed);
        assert_eq!(d.attempt_count, 1);
        let err = d.error_message.unwrap_or_default();
        assert!(!err.contains(secret));
        assert!(err.contains("[REDACTED]"));
        assert!(!format!("{:?}", dispatcher.email_config).contains(secret));
    }

    #[test]
    fn reappearing_finding_and_acknowledgement_and_ci_summary_work() {
        let mut dispatcher = AlertDispatcher::new(
            test_config(),
            RetryPolicy::default(),
            MockEmailTransport::new("super-secret-smtp-pass-9876"),
        );

        let mut f = sample_finding(
            "QSHIELD-TEST-0007",
            Severity::Critical,
            FindingStatus::Confirmed,
        );
        dispatcher
            .process_finding(&f, "2026-12-06T14:00:00Z")
            .unwrap();

        f.confidence = FindingStatus::Fixed;
        f.verification_status = "fixed".to_string();
        let d_fix = dispatcher
            .process_finding(&f, "2026-12-06T14:10:00Z")
            .unwrap();
        assert_eq!(d_fix.action, AlertAction::Resolution);
        assert_eq!(d_fix.status, DeliveryStatus::Sent);

        f.confidence = FindingStatus::Confirmed;
        f.verification_status = "confirmed".to_string();
        let d_reappear = dispatcher
            .process_finding(&f, "2026-12-06T14:20:00Z")
            .unwrap();
        assert_eq!(d_reappear.action, AlertAction::Reappearing);
        assert_eq!(d_reappear.status, DeliveryStatus::Sent);

        assert!(dispatcher.acknowledge("QSHIELD-TEST-0007", "secops", "2026-12-06T14:25:00Z"));
        let d_after_ack = dispatcher
            .process_finding(&f, "2026-12-06T14:30:00Z")
            .unwrap();
        assert_eq!(d_after_ack.status, DeliveryStatus::SuppressedClosed);

        let md = dispatcher.build_ci_summary(&[f]);
        assert!(md.contains("Email Alerts Delivered"));
        assert!(md.contains("se***@example.org"));
        assert!(!md.contains("super-secret-smtp-pass-9876"));

        let jsonl = dispatcher.export_delivery_jsonl().expect("delivery jsonl");
        assert!(jsonl.contains("QSHIELD-TEST-0007"));
        assert!(!jsonl.contains("super-secret-smtp-pass-9876"));
    }

    #[test]
    fn jsonl_validation_blocks_unverified_claiming_confirmed_verification_status() {
        let bad = r#"{"id":"QSHIELD-BAD-1","title":"Bad","category":"crypto","component":"auth","affected_version":"0.1.0","severity":"critical","confidence":"suspected","verification_status":"confirmed","discovered_at":"2026-12-06T14:00:00Z"}"#;
        let err = AlertDispatcher::<MockEmailTransport>::parse_findings_jsonl(bad).unwrap_err();
        assert!(matches!(
            err,
            DispatcherError::Validation(ValidationError::UnverifiedStatusConflict { .. })
        ));
    }
}
