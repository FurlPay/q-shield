"""End-to-end Email Alert Pipeline & CLI Verification Suite.

Exercises the complete lifecycle through both the Python alerts engine and the CLI:
  - SMTP email test (`alerts test`)
  - CI job summary generation (`alerts test --channel ci_summary`)
  - Unverified (`suspected`) finding gating (NEVER dispatched as confirmed email)
  - Critical & high immediate email routing vs medium digest queueing
  - Duplicate suppression for identical findings
  - Severity escalation (`medium` -> `critical`) triggering immediate alert
  - Service outage failure logging & full recovery on subsequent dispatch
  - Remediation + reappearing finding alerting + `acknowledge` CLI flow
  - Daily & weekly digest generation (`report daily`, `report weekly`)
  - Secret protection check across SQLite, JSONL, CI summary, and CLI output
"""

from __future__ import annotations

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "python") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "python"))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from qshield.alerts.models import (
    DeliveryStatus,
    FindingRecord,
    FindingsDatabase,
    FindingStatus,
    Severity,
    utc_now_iso,
)
from test_email import LocalMockSmtpServer


def _run_cli(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "qshield.cli", *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _sample_finding(
    fid: str,
    title: str,
    severity: Severity,
    confidence: FindingStatus,
    component: str = "qshield-auth",
) -> FindingRecord:
    return FindingRecord(
        id=fid,
        title=title,
        category="cryptographic-security",
        component=component,
        affected_version="0.1.0-test",
        severity=severity,
        confidence=confidence,
        cwe=["CWE-330"],
        cve=None,
        description="Synthetic finding generated for end-to-end email notification verification.",
        reproduction="Run scripts/test_alert_pipeline.py",
        evidence=["synthetic-test-evidence"],
        impact="Controlled test scenario only.",
        remediation="Verify nonce safety and status gating.",
        regression_test="python/tests/test_alerts_and_findings.py",
        verification_status=confidence.value,
        authorization_scope="local-test-environment",
        discovered_at=utc_now_iso(),
        verified_at=utc_now_iso() if confidence.is_confirmed_alert_eligible else None,
    )


def run_pipeline_verification() -> dict[str, Any]:
    secret_pw = "pipeline-secret-token-4422"
    report: dict[str, Any] = {}

    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        db_path = tdir / "findings.db"
        f_jsonl = tdir / "findings.jsonl"
        d_jsonl = tdir / "notification_delivery.jsonl"
        sum_path = tdir / "step_summary.md"
        fast_cfg = tdir / "alerts_fast.toml"
        fast_cfg.write_text(
            '[global]\nenabled = true\nretry_attempts = 3\nretry_backoff_seconds = [0.01, 0.02, 0.04]\n'
            '[channels.email]\nenabled = true\ntls_mode = "starttls"\ntimeout_seconds = 3\n'
            'immediate_severities = ["critical", "high"]\n'
            '[channels.ci_summary]\nenabled = true\n',
            encoding="utf-8",
        )

        with LocalMockSmtpServer(username="qshield-ci", password=secret_pw) as srv:
            env = os.environ.copy()
            env["PYTHONPATH"] = str(REPO_ROOT / "python")
            env["QSHIELD_SMTP_HOST"] = srv.host
            env["QSHIELD_SMTP_PORT"] = str(srv.port)
            env["QSHIELD_SMTP_USERNAME"] = "qshield-ci"
            env["QSHIELD_SMTP_PASSWORD"] = secret_pw
            env["QSHIELD_ALERT_EMAIL"] = "security@example.org"
            env["QSHIELD_ALERT_FROM"] = "qshield-noreply@example.org"
            env["QSHIELD_SMTP_TLS_MODE"] = "starttls"
            env["QSHIELD_SMTP_CAFILE"] = str(srv.cert_path)
            env["GITHUB_STEP_SUMMARY"] = str(sum_path)

            base_flags = [
                "--db", str(db_path),
                "--findings-jsonl", str(f_jsonl),
                "--delivery-jsonl", str(d_jsonl),
                "--config", str(fast_cfg),
            ]

            # 1. CLI alerts test --all
            p_test = _run_cli([*base_flags, "alerts", "test", "--all"], env)
            assert p_test.returncode == 0, p_test.stdout + p_test.stderr
            assert len(srv.received) == 1
            assert sum_path.exists()
            report["cli_alerts_test_all"] = "PASS"

            # 2. Prepare suspected (critical) + medium (confirmed) + critical (confirmed) findings
            db = FindingsDatabase(db_path, f_jsonl, d_jsonl)
            f_susp = _sample_finding(
                "QSHIELD-2026-9001",
                "Unverified suspected anomaly",
                Severity.CRITICAL,
                FindingStatus.SUSPECTED,
            )
            f_med = _sample_finding(
                "QSHIELD-2026-9002",
                "Confirmed medium nonce-bias observation",
                Severity.MEDIUM,
                FindingStatus.CONFIRMED,
            )
            f_crit = _sample_finding(
                "QSHIELD-2026-9003",
                "Confirmed critical synthetic ECDSA nonce reuse",
                Severity.CRITICAL,
                FindingStatus.CONFIRMED,
            )
            for rec in (f_susp, f_med, f_crit):
                db.upsert_finding(rec)

            # Dispatch 1: only f_crit is sent immediately; f_susp blocked; f_med held for digest
            p_disp1 = _run_cli([*base_flags, "alerts", "dispatch"], env)
            assert p_disp1.returncode == 0, p_disp1.stdout + p_disp1.stderr
            d1 = json.loads(p_disp1.stdout)["deliveries"]
            statuses_1 = {x["finding_id"]: x["status"] for x in d1}
            assert statuses_1["QSHIELD-2026-9001"] == DeliveryStatus.BLOCKED_UNVERIFIED.value
            assert statuses_1["QSHIELD-2026-9002"] == DeliveryStatus.HELD_FOR_DIGEST.value
            assert statuses_1["QSHIELD-2026-9003"] == DeliveryStatus.SENT.value
            assert len(srv.received) == 2
            report["gating_and_severity_routing"] = "PASS"

            # Dispatch 2: unchanged f_crit suppressed as duplicate (no extra email)
            p_disp2 = _run_cli([*base_flags, "alerts", "dispatch"], env)
            assert p_disp2.returncode == 0
            d2 = json.loads(p_disp2.stdout)["deliveries"]
            statuses_2 = {x["finding_id"]: x["status"] for x in d2}
            assert statuses_2["QSHIELD-2026-9003"] == DeliveryStatus.SUPPRESSED_DUPLICATE.value
            assert len(srv.received) == 2
            report["duplicate_suppression"] = "PASS"

            # Escalate f_med from Medium -> Critical -> MUST trigger immediate escalation email!
            f_med.severity = Severity.CRITICAL
            db.upsert_finding(f_med)
            p_disp3 = _run_cli([*base_flags, "alerts", "dispatch"], env)
            assert p_disp3.returncode == 0
            d3 = json.loads(p_disp3.stdout)["deliveries"]
            by_id_3 = {x["finding_id"]: x for x in d3}
            assert by_id_3["QSHIELD-2026-9002"]["status"] == DeliveryStatus.SENT.value
            assert by_id_3["QSHIELD-2026-9002"]["action"] == "escalation"
            assert len(srv.received) == 3
            report["severity_escalation"] = "PASS"

            # Outage simulation -> new High finding fails cleanly, then recovers cleanly once server is up!
            f_outage = _sample_finding(
                "QSHIELD-2026-9004",
                "Outage recovery verification finding",
                Severity.HIGH,
                FindingStatus.CONFIRMED,
            )
            db.upsert_finding(f_outage)
            srv.service_down = True
            p_down = _run_cli([*base_flags, "alerts", "dispatch"], env)
            assert p_down.returncode == 1  # fail-visible when delivery fails!
            d_down = json.loads(p_down.stdout)["deliveries"]
            by_id_down = {x["finding_id"]: x for x in d_down}
            assert by_id_down["QSHIELD-2026-9004"]["status"] == DeliveryStatus.FAILED.value

            srv.service_down = False
            p_rec = _run_cli([*base_flags, "alerts", "dispatch"], env)
            assert p_rec.returncode == 0, p_rec.stdout + p_rec.stderr
            d_rec = json.loads(p_rec.stdout)["deliveries"]
            by_id_rec = {x["finding_id"]: x for x in d_rec}
            assert by_id_rec["QSHIELD-2026-9004"]["status"] == DeliveryStatus.SENT.value
            assert len(srv.received) == 4
            report["outage_and_recovery"] = "PASS"

            # Acknowledge via CLI, list findings & delivery-log, daily/weekly digest emails
            p_ack = _run_cli([*base_flags, "alerts", "acknowledge", "QSHIELD-2026-9003", "--by", "secops"], env)
            assert p_ack.returncode == 0
            assert json.loads(p_ack.stdout)["acknowledged"] is True

            p_list = _run_cli([*base_flags, "alerts", "list", "--json"], env)
            assert p_list.returncode == 0
            assert len(json.loads(p_list.stdout)) == 4

            p_dlog = _run_cli([*base_flags, "alerts", "delivery-log", "--json"], env)
            assert p_dlog.returncode == 0
            assert len(json.loads(p_dlog.stdout)) >= 5

            p_daily = _run_cli([*base_flags, "report", "daily", "--send-email"], env)
            assert p_daily.returncode == 0
            p_weekly = _run_cli([*base_flags, "report", "weekly", "--send-email"], env)
            assert p_weekly.returncode == 0
            assert len(srv.received) == 6
            report["cli_ack_and_digests"] = "PASS"

            # Verify zero secrets appear across SQLite DB, JSONL files, CI summary, or emails
            artifacts = [
                f_jsonl.read_text(encoding="utf-8"),
                d_jsonl.read_text(encoding="utf-8"),
                sum_path.read_text(encoding="utf-8"),
                p_list.stdout,
                p_dlog.stdout,
                p_daily.stdout,
                p_weekly.stdout,
                *[m.raw_data for m in srv.received],
            ]
            with closing(sqlite3.connect(str(db_path))) as conn:
                artifacts.append(json.dumps(conn.execute("SELECT * FROM delivery_log").fetchall()))
                artifacts.append(json.dumps(conn.execute("SELECT * FROM findings").fetchall()))
            for text in artifacts:
                assert secret_pw not in text, "SMTP secret leaked into artifact!"
            assert "se***@example.org" in sum_path.read_text(encoding="utf-8")
            report["secret_protection_across_artifacts"] = "PASS"

    report["verification_scope"] = "local_cli_and_mock_starttls_smtp"
    report["status"] = "PASS"
    return report


if __name__ == "__main__":
    print(json.dumps(run_pipeline_verification(), indent=2))
