"""Pytest suite for Q-SHIELD Email Alerts, Persistent Findings DB, and Schema Integrity."""

from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "scripts"))

from qshield.alerts.ci_summary import render_ci_summary
from qshield.alerts.models import (
    DeliveryStatus,
    EventKind,
    FindingRecord,
    FindingsDatabase,
    FindingStatus,
    Severity,
    compute_finding_fingerprint,
    utc_now_iso,
)
from qshield.alerts.notifier import EmailAlertDispatcher, SmtpEmailConfig, load_alert_config
from test_email import run_email_delivery_checks
from test_alert_pipeline import run_pipeline_verification


def test_controlled_enums_reject_invalid_values() -> None:
    with pytest.raises(ValueError):
        Severity.parse("catastrophic")
    with pytest.raises(ValueError):
        FindingStatus.parse("auto-fixed-by-magic")


def test_unverified_finding_cannot_claim_confirmed_verification_status() -> None:
    with pytest.raises(ValueError, match="unverified finding"):
        FindingRecord(
            id="QSHIELD-2026-BAD1",
            title="Conflicting unverified claim",
            category="crypto",
            component="qshield-auth",
            affected_version="0.1.0",
            severity="critical",
            confidence="suspected",
            verification_status="confirmed",
            discovered_at=utc_now_iso(),
        )


def test_deterministic_fingerprint_stable_and_matches_fields() -> None:
    fp1 = compute_finding_fingerprint(
        category="Cryptographic-Security",
        component="QSHIELD-AUTH",
        title="ECDSA Nonce Reuse",
        finding_id="QSHIELD-2026-0001",
        cwe=["CWE-330"],
    )
    fp2 = compute_finding_fingerprint(
        category="cryptographic-security",
        component="qshield-auth",
        title="ecdsa nonce reuse",
        finding_id="QSHIELD-2026-9999",
        cwe=["CWE-330"],
    )
    assert fp1 == fp2
    assert len(fp1) == 64


def test_findings_database_sqlite_and_jsonl_roundtrip(tmp_path: Path) -> None:
    db = FindingsDatabase(
        tmp_path / "findings.db",
        tmp_path / "findings.jsonl",
        tmp_path / "notification_delivery.jsonl",
    )
    rec = FindingRecord(
        id="QSHIELD-2026-1001",
        title="Reversible test finding",
        category="cryptographic-security",
        component="qshield-zk",
        affected_version="0.1.0",
        severity=Severity.HIGH,
        confidence=FindingStatus.REPRODUCED,
        cwe=["CWE-345"],
        verification_status="reproduced",
        discovered_at="2026-12-06T12:00:00Z",
        verified_at="2026-12-06T12:05:00Z",
    )
    db.upsert_finding(rec)
    rows = db.list_findings()
    assert len(rows) == 1
    assert rows[0].fingerprint == rec.fingerprint
    assert db.findings_jsonl_path.read_text(encoding="utf-8").count("\n") == 1

    # Re-import cleanly into a fresh DB
    db2 = FindingsDatabase(
        tmp_path / "findings2.db",
        tmp_path / "findings2.jsonl",
        tmp_path / "notification_delivery2.jsonl",
    )
    imported = db2.import_jsonl_findings(db.findings_jsonl_path)
    assert len(imported) == 1
    assert imported[0].id == "QSHIELD-2026-1001"


def test_reappearing_finding_after_fix_triggers_reappearing_alert(tmp_path: Path) -> None:
    db = FindingsDatabase(
        tmp_path / "findings.db",
        tmp_path / "findings.jsonl",
        tmp_path / "notification_delivery.jsonl",
    )
    cfg = SmtpEmailConfig(
        enabled=True,
        host="127.0.0.1",
        port=2525,
        username="",
        password="",
        recipient="sec@example.org",
        tls_mode="plain_local_test",
    )
    dispatcher = EmailAlertDispatcher(db=db, config=cfg, sleep_fn=lambda _: None)
    sent_subjects: list[str] = []

    def fake_send_once(msg: object) -> None:
        sent_subjects.append(str(getattr(msg, "get")("Subject")))

    dispatcher._send_smtp_once = fake_send_once  # type: ignore[method-assign]

    finding = FindingRecord(
        id="QSHIELD-2026-2001",
        title="Transient vulnerability lifecycle check",
        category="bitcoin-script",
        component="pqsb-bitcoin-script",
        affected_version="0.1.0",
        severity=Severity.CRITICAL,
        confidence=FindingStatus.CONFIRMED,
        verification_status="confirmed",
        discovered_at=utc_now_iso(),
    )
    d1 = dispatcher.process_finding(finding)
    assert d1.status == DeliveryStatus.SENT

    # Fix -> triggers resolution email
    finding.confidence = FindingStatus.FIXED
    finding.verification_status = "fixed"
    d_fix = dispatcher.process_finding(finding)
    assert d_fix.status == DeliveryStatus.SENT
    assert "[Q-SHIELD RESOLVED]" in d_fix.subject

    # Reappears -> triggers reappearing email
    finding.confidence = FindingStatus.CONFIRMED
    finding.verification_status = "confirmed"
    d_re = dispatcher.process_finding(finding)
    assert d_re.status == DeliveryStatus.SENT
    assert "[Q-SHIELD REAPPEARING]" in d_re.subject
    assert len(sent_subjects) == 3


def test_non_loopback_plaintext_smtp_is_rejected() -> None:
    cfg = SmtpEmailConfig(
        enabled=True,
        host="smtp.external-example.org",
        port=25,
        recipient="sec@example.org",
        tls_mode="plain_local_test",
    )
    with pytest.raises(ValueError, match="refusing plaintext SMTP"):
        cfg.validate_transport_security()


def test_config_loads_email_ci_summary_and_multichannel() -> None:
    cfg = load_alert_config(repo_root=ROOT)
    assert cfg.enabled is True
    assert cfg.retry_attempts == 5
    assert cfg.tls_mode == "starttls"

    alerts_toml = (ROOT / "config" / "alerts.toml").read_text(encoding="utf-8")
    assert "[channels.email]" in alerts_toml
    assert "[channels.ci_summary]" in alerts_toml
    # Email + CI summary remain the default vuln-scan path; Telegram/Discord are the ops paging path
    # and are policy-enabled but credential-gated (they report PENDING_CREDENTIALS without env vars).
    assert "[channels.telegram]" in alerts_toml
    assert "[channels.discord]" in alerts_toml
    assert "[channels.dashboard]" not in alerts_toml


def test_ci_summary_hides_recipient_domain_prefix_and_marks_unverified() -> None:
    md = render_ci_summary(
        findings=[
            FindingRecord(
                id="QSHIELD-2026-3001",
                title="Unverified probe",
                category="crypto",
                component="qshield-auth",
                affected_version="0.1.0",
                severity=Severity.HIGH,
                confidence=FindingStatus.SUSPECTED,
                discovered_at=utc_now_iso(),
            )
        ],
        deliveries=[],
        recipient_email="securityteam@example.org",
        scan_info={"scan_id": "SCAN-1", "overall_status": "PASS", "checks_passed": 3, "checks_failed": 0},
    )
    assert "se***@example.org" in md
    assert "Unverified / Suspected Findings (Not Alerted) | 1" in md
    assert "securityteam@example.org" not in md


def test_end_to_end_mock_starttls_delivery_and_cli_pipeline() -> None:
    res_email = run_email_delivery_checks()
    assert res_email["status"] == "PASS"

    res_pipe = run_pipeline_verification()
    assert res_pipe["status"] == "PASS"
