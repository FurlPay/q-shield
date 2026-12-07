"""Authenticated SMTP Email Alert Dispatcher & Retry Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from email.message import EmailMessage
import logging
import os
from pathlib import Path
import smtplib
import ssl
import time
import tomllib
from typing import Any, Callable

from .models import (
    AlertAction,
    DeliveryRecord,
    DeliveryStatus,
    EventKind,
    FindingRecord,
    FindingsDatabase,
    FindingStatus,
    Severity,
    mask_email,
    redact_secrets,
    utc_now_iso,
)


class CredentialRedactingFilter(logging.Filter):
    """Logging filter that scrubs SMTP passwords or secret env values before output."""

    def __init__(self, secrets_to_hide: list[str] | None = None) -> None:
        super().__init__()
        self.secrets = [s for s in (secrets_to_hide or []) if s]

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_secrets(record.msg, self.secrets)
        if isinstance(record.args, tuple):
            record.args = tuple(
                redact_secrets(arg, self.secrets) if isinstance(arg, str) else arg
                for arg in record.args
            )
        elif isinstance(record.args, dict):
            record.args = {
                k: redact_secrets(v, self.secrets) if isinstance(v, str) else v
                for k, v in record.args.items()
            }
        return True


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class SmtpEmailConfig:
    enabled: bool = True
    host: str = ""
    port: int = 587
    username: str = ""
    password: str = ""
    recipient: str = ""
    from_addr: str = "qshield-alerts@localhost"
    tls_mode: str = "starttls"  # starttls | ssl | plain_local_test (loopback only)
    timeout_seconds: float = 15.0
    cafile: str | None = None
    immediate_severities: tuple[str, ...] = ("critical", "high")
    digest_severities: tuple[str, ...] = ("critical", "high", "medium", "low")
    retry_attempts: int = 5
    retry_backoff_seconds: tuple[float, ...] = (5.0, 30.0, 120.0, 300.0, 900.0)

    def __repr__(self) -> str:
        return (
            f"SmtpEmailConfig(enabled={self.enabled}, host={self.host!r}, port={self.port}, "
            f"username={self.username!r}, password='[REDACTED]', recipient={mask_email(self.recipient)!r}, "
            f"tls_mode={self.tls_mode!r})"
        )

    @property
    def secrets(self) -> list[str]:
        return [s for s in (self.password,) if s]

    @property
    def is_configured(self) -> bool:
        return bool(self.host.strip() and self.recipient.strip() and self.port > 0)

    def validate_transport_security(self) -> None:
        mode = self.tls_mode.strip().lower()
        if mode == "plain_local_test":
            host_norm = self.host.strip().lower()
            if host_norm not in {"127.0.0.1", "localhost", "::1"}:
                raise ValueError(
                    "refusing plaintext SMTP connection to non-loopback host; enable STARTTLS or SSL"
                )
        elif mode not in {"starttls", "ssl"}:
            raise ValueError(f"unsupported tls_mode '{self.tls_mode}'; expected starttls, ssl, or plain_local_test")


def load_alert_config(config_path: Path | None = None, repo_root: Path | None = None) -> SmtpEmailConfig:
    root = repo_root or Path(__file__).resolve().parents[3]
    cfg_file = config_path or (root / "config" / "alerts.toml")
    data: dict[str, Any] = {}
    if cfg_file.exists():
        with cfg_file.open("rb") as fh:
            data = tomllib.load(fh)

    g = data.get("global", {})
    email_sec = data.get("channels", {}).get("email", {})

    host_env = str(email_sec.get("host_env", "QSHIELD_SMTP_HOST"))
    port_env = str(email_sec.get("port_env", "QSHIELD_SMTP_PORT"))
    user_env = str(email_sec.get("username_env", "QSHIELD_SMTP_USERNAME"))
    pass_env = str(email_sec.get("password_env", "QSHIELD_SMTP_PASSWORD"))
    rcpt_env = str(email_sec.get("recipient_env", "QSHIELD_ALERT_EMAIL"))
    from_env = str(email_sec.get("from_env", "QSHIELD_ALERT_FROM"))

    raw_port = os.getenv(port_env, "").strip()
    port = int(raw_port) if raw_port else 587
    username = os.getenv(user_env, "").strip()
    from_addr = os.getenv(from_env, "").strip() or username or "qshield-alerts@localhost"

    tls_override = os.getenv("QSHIELD_SMTP_TLS_MODE", "").strip().lower()
    tls_mode = tls_override or str(email_sec.get("tls_mode", "starttls")).strip().lower()
    cafile = os.getenv("QSHIELD_SMTP_CAFILE", "").strip() or None

    raw_backoff = g.get("retry_backoff_seconds", [5, 30, 120, 300, 900])
    retry_attempts = int(g.get("retry_attempts", 5))
    if not _parse_bool_env("QSHIELD_ALERTS_ENABLED", bool(g.get("enabled", True))):
        enabled = False
    else:
        enabled = bool(email_sec.get("enabled", True))

    return SmtpEmailConfig(
        enabled=enabled,
        host=os.getenv(host_env, "").strip(),
        port=port,
        username=username,
        password=os.getenv(pass_env, ""),
        recipient=os.getenv(rcpt_env, "").strip(),
        from_addr=from_addr,
        tls_mode=tls_mode,
        timeout_seconds=float(email_sec.get("timeout_seconds", 15.0)),
        cafile=cafile,
        immediate_severities=tuple(email_sec.get("immediate_severities", ["critical", "high"])),
        digest_severities=tuple(email_sec.get("digest_severities", ["critical", "high", "medium", "low"])),
        retry_attempts=retry_attempts,
        retry_backoff_seconds=tuple(float(x) for x in raw_backoff),
    )


class SmtpSendError(RuntimeError):
    def __init__(self, message: str, retriable: bool) -> None:
        super().__init__(message)
        self.retriable = retriable


class EmailAlertDispatcher:
    """Centralized finding validator, deduplicator, escalation engine, and SMTP email sender."""

    def __init__(
        self,
        db: FindingsDatabase,
        config: SmtpEmailConfig,
        sleep_fn: Callable[[float], None] = time.sleep,
        logger: logging.Logger | None = None,
    ) -> None:
        self.db = db
        self.config = config
        self.sleep_fn = sleep_fn
        self.logger = logger or logging.getLogger("qshield.alerts")
        self._seq = 0
        self._redactor = CredentialRedactingFilter(config.secrets)
        self.logger.addFilter(self._redactor)

    def _next_delivery_id(self, finding_id: str) -> str:
        self._seq += 1
        ts_compact = datetime_compact_tag()
        return f"DLV-{finding_id}-{ts_compact}-{self._seq:04d}"

    def _build_ssl_context(self) -> ssl.SSLContext:
        if self.config.cafile:
            return ssl.create_default_context(cafile=self.config.cafile)
        return ssl.create_default_context()

    def _build_email_message(self, subject: str, body: str, headers: dict[str, str] | None = None) -> EmailMessage:
        msg = EmailMessage()
        msg["Subject"] = redact_secrets(subject, self.config.secrets)
        msg["From"] = self.config.from_addr
        msg["To"] = self.config.recipient
        for k, v in (headers or {}).items():
            msg[k] = redact_secrets(v, self.config.secrets)
        msg.set_content(redact_secrets(body, self.config.secrets))
        return msg

    def _send_smtp_once(self, msg: EmailMessage) -> None:
        self.config.validate_transport_security()
        mode = self.config.tls_mode.strip().lower()
        try:
            if mode == "ssl":
                ctx = self._build_ssl_context()
                with smtplib.SMTP_SSL(
                    self.config.host,
                    self.config.port,
                    timeout=self.config.timeout_seconds,
                    context=ctx,
                ) as server:
                    server.ehlo()
                    if self.config.username:
                        server.login(self.config.username, self.config.password)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(
                    self.config.host,
                    self.config.port,
                    timeout=self.config.timeout_seconds,
                ) as server:
                    server.ehlo()
                    if mode == "starttls":
                        if not server.has_extn("starttls"):
                            raise SmtpSendError(
                                "SMTP server does not advertise STARTTLS; aborting",
                                retriable=False,
                            )
                        ctx = self._build_ssl_context()
                        server.starttls(context=ctx)
                        server.ehlo()
                    if self.config.username:
                        server.login(self.config.username, self.config.password)
                    server.send_message(msg)
        except SmtpSendError:
            raise
        except (
            smtplib.SMTPAuthenticationError,
            smtplib.SMTPRecipientsRefused,
            smtplib.SMTPSenderRefused,
            ssl.SSLError,
            ValueError,
        ) as exc:
            clean = redact_secrets(f"{type(exc).__name__}: {exc}", self.config.secrets)
            raise SmtpSendError(clean, retriable=False) from exc
        except smtplib.SMTPResponseException as exc:
            code = getattr(exc, "smtp_code", 0)
            retriable = 400 <= int(code) < 500
            clean = redact_secrets(f"SMTPResponseException({code}): {exc.smtp_error!r}", self.config.secrets)
            raise SmtpSendError(clean, retriable=retriable) from exc
        except (
            smtplib.SMTPConnectError,
            smtplib.SMTPServerDisconnected,
            smtplib.SMTPHeloError,
            TimeoutError,
            OSError,
        ) as exc:
            clean = redact_secrets(f"{type(exc).__name__}: {exc}", self.config.secrets)
            raise SmtpSendError(clean, retriable=True) from exc

    def _send_with_retry(self, msg: EmailMessage) -> tuple[bool, int, str | None]:
        max_attempts = max(1, self.config.retry_attempts)
        backoffs = self.config.retry_backoff_seconds or (5.0,)
        last_err: str | None = None

        for attempt in range(1, max_attempts + 1):
            try:
                self._send_smtp_once(msg)
                return True, attempt, None
            except SmtpSendError as exc:
                last_err = redact_secrets(str(exc), self.config.secrets)
                if not exc.retriable:
                    self.logger.error("Non-retriable SMTP error on attempt %d: %s", attempt, last_err)
                    return False, attempt, last_err
                if attempt < max_attempts:
                    delay = backoffs[min(attempt - 1, len(backoffs) - 1)]
                    self.logger.warning(
                        "Transient SMTP error on attempt %d/%d (%s). Retrying in %.2fs",
                        attempt,
                        max_attempts,
                        last_err,
                        delay,
                    )
                    if delay > 0:
                        self.sleep_fn(delay)

        return False, max_attempts, last_err

    def _evaluate_action(self, record: FindingRecord, prior: dict[str, Any]) -> tuple[AlertAction, DeliveryStatus | None, str]:
        sev = Severity(record.severity)
        conf = FindingStatus(record.confidence)
        ek = EventKind(record.event_kind)

        if record.acknowledged or prior["acknowledged"] or conf.is_suppressed_terminal:
            return (
                AlertAction.SUPPRESSED_CLOSED,
                DeliveryStatus.SUPPRESSED_CLOSED,
                f"finding {record.id} is acknowledged or terminal ({conf.value})",
            )

        if conf.is_unverified and ek != EventKind.SCANNER_FAILURE:
            return (
                AlertAction.BLOCKED_UNVERIFIED,
                DeliveryStatus.BLOCKED_UNVERIFIED,
                f"finding {record.id} is unverified ({conf.value}); blocked from confirmed email alert",
            )

        if conf.is_resolved:
            if prior["existed"] and not prior["was_fixed"] and prior["notified_count"] > 0:
                return (
                    AlertAction.RESOLUTION,
                    None,
                    f"finding {record.id} transitioned to {conf.value}",
                )
            return (
                AlertAction.SUPPRESSED_CLOSED,
                DeliveryStatus.SUPPRESSED_CLOSED,
                f"finding {record.id} closed ({conf.value})",
            )

        if prior["existed"]:
            if prior["was_fixed"] and conf.is_confirmed_alert_eligible:
                return (
                    AlertAction.REAPPEARING,
                    None,
                    f"previously fixed finding {record.id} reappeared",
                )
            prev_rank = prior["last_notified_severity_rank"]
            pending_esc_from = prior.get("pending_escalation_from")
            if (prev_rank is not None and sev.rank > int(prev_rank) or pending_esc_from) and (
                sev.is_immediate_email or ek.is_operational_or_regression_trigger
            ):
                from_label = pending_esc_from or prior["last_notified_severity"]
                return (
                    AlertAction.ESCALATION,
                    None,
                    f"severity escalated from {from_label} to {sev.value}",
                )
            if (
                prior["notified_count"] > 0
                and prior["last_notified_severity"] == sev.value
                and prior["last_notified_confidence"] == conf.value
            ):
                return (
                    AlertAction.SUPPRESSED_DUPLICATE,
                    DeliveryStatus.SUPPRESSED_DUPLICATE,
                    f"unchanged finding {record.id} already notified",
                )

        if ek == EventKind.SCANNER_FAILURE:
            return (
                AlertAction.OPERATIONAL,
                None,
                f"fail-visible scanner operational alert for {record.id}",
            )

        if sev.value in self.config.immediate_severities and conf.is_confirmed_alert_eligible:
            action = (
                AlertAction.REAPPEARING
                if ek == EventKind.REAPPEARING_VULNERABILITY
                else AlertAction.IMMEDIATE
            )
            return (
                action,
                None,
                f"confirmed {sev.value} security finding {record.id}",
            )

        return (
            AlertAction.DIGEST_ONLY,
            DeliveryStatus.HELD_FOR_DIGEST,
            f"finding {record.id} ({sev.value}/{conf.value}) held for scheduled digest and CI summary",
        )

    def _format_body(self, record: FindingRecord, action: AlertAction, reason: str) -> tuple[str, str]:
        prefix_map = {
            AlertAction.ESCALATION: "[Q-SHIELD ESCALATION]",
            AlertAction.REAPPEARING: "[Q-SHIELD REAPPEARING]",
            AlertAction.OPERATIONAL: "[Q-SHIELD OPERATIONAL ALERT]",
            AlertAction.RESOLUTION: "[Q-SHIELD RESOLVED]",
            AlertAction.IMMEDIATE: "[Q-SHIELD SECURITY ALERT]",
            AlertAction.DIGEST_ONLY: "[Q-SHIELD SECURITY DIGEST]",
            AlertAction.TEST: "[Q-SHIELD TEST]",
        }
        prefix = prefix_map.get(action, "[Q-SHIELD ALERT]")
        sev = Severity(record.severity).value
        conf = FindingStatus(record.confidence).value
        subject = f"{prefix} [{sev.upper()}] {record.id} - {record.title}"

        evidence_str = "\n".join(f"  - {e}" for e in record.evidence) if record.evidence else "  - (none)"
        cwe_str = ", ".join(record.cwe) if record.cwe else "none"
        body = (
            "FurlPay Q-SHIELD Automated Security Alert\n"
            "=========================================\n"
            f"Action            : {action.value}\n"
            f"Finding ID        : {record.id}\n"
            f"Title             : {record.title}\n"
            f"Severity          : {sev}\n"
            f"Confidence        : {conf}\n"
            f"Verification      : {record.verification_status}\n"
            f"Category          : {record.category}\n"
            f"Component         : {record.component} ({record.affected_version})\n"
            f"CWE / CVE         : {cwe_str} / {record.cve or 'none'}\n"
            f"Scope             : {record.authorization_scope}\n"
            f"Discovered At     : {record.discovered_at}\n"
            f"Fingerprint       : {record.fingerprint}\n\n"
            f"Trigger Reason:\n{reason}\n\n"
            f"Description:\n{record.description or '(none)'}\n\n"
            f"Reproduction:\n{record.reproduction or '(none)'}\n\n"
            f"Evidence:\n{evidence_str}\n\n"
            f"Impact:\n{record.impact or '(none)'}\n\n"
            f"Recommended Remediation:\n{record.remediation or '(pending triage)'}\n\n"
            f"Regression Test:\n{record.regression_test or '(pending)'}\n"
        )
        return redact_secrets(subject, self.config.secrets), redact_secrets(body, self.config.secrets)

    def process_finding(self, record: FindingRecord) -> DeliveryRecord:
        now = utc_now_iso()
        prior = self.db.upsert_finding(record, secrets_to_redact=self.config.secrets)
        canonical_id = str(prior["existing_id"])
        if canonical_id != record.id:
            record.id = canonical_id
        sev = Severity(record.severity)
        conf = FindingStatus(record.confidence)

        action, short_circuit_status, reason = self._evaluate_action(record, prior)
        delivery_id = self._next_delivery_id(record.id)
        masked = mask_email(self.config.recipient)

        if short_circuit_status is not None:
            self.db.mark_notification_outcome(record.id, sev, conf, notified=False, timestamp=now)
            dlv = DeliveryRecord(
                delivery_id=delivery_id,
                finding_id=record.id,
                fingerprint=record.fingerprint,
                channel="email",
                action=action,
                severity=sev,
                status=short_circuit_status,
                attempt_count=0,
                recipient_masked=masked,
                subject=f"[{short_circuit_status.value.upper()}] {record.id} - {record.title}",
                error_message=reason,
                created_at=now,
            )
            self.db.record_delivery(dlv, secrets_to_redact=self.config.secrets)
            return dlv

        subject, body = self._format_body(record, action, reason)
        if not self.config.enabled or not self.config.is_configured:
            self.db.mark_notification_outcome(record.id, sev, conf, notified=False, timestamp=now)
            dlv = DeliveryRecord(
                delivery_id=delivery_id,
                finding_id=record.id,
                fingerprint=record.fingerprint,
                channel="email",
                action=action,
                severity=sev,
                status=DeliveryStatus.SKIPPED_DISABLED,
                attempt_count=0,
                recipient_masked=masked,
                subject=subject,
                error_message="email alerts disabled or missing QSHIELD_SMTP_HOST / QSHIELD_ALERT_EMAIL",
                created_at=now,
            )
            self.db.record_delivery(dlv, secrets_to_redact=self.config.secrets)
            return dlv

        msg = self._build_email_message(
            subject,
            body,
            headers={
                "X-QShield-Finding-ID": record.id,
                "X-QShield-Severity": sev.value,
                "X-QShield-Action": action.value,
            },
        )
        ok, attempts, err = self._send_with_retry(msg)
        self.db.mark_notification_outcome(record.id, sev, conf, notified=ok, timestamp=now)
        dlv = DeliveryRecord(
            delivery_id=delivery_id,
            finding_id=record.id,
            fingerprint=record.fingerprint,
            channel="email",
            action=action,
            severity=sev,
            status=DeliveryStatus.SENT if ok else DeliveryStatus.FAILED,
            attempt_count=attempts,
            recipient_masked=masked,
            subject=subject,
            error_message=err,
            created_at=now,
        )
        self.db.record_delivery(dlv, secrets_to_redact=self.config.secrets)
        return dlv

    def dispatch_all(self, input_jsonl: Path | None = None) -> list[DeliveryRecord]:
        if input_jsonl is not None and input_jsonl.exists():
            self.db.import_jsonl_findings(input_jsonl, secrets_to_redact=self.config.secrets)
        results: list[DeliveryRecord] = []
        for finding in self.db.list_findings():
            results.append(self.process_finding(finding))
        return results

    def send_test_email(self) -> DeliveryRecord:
        now = utc_now_iso()
        delivery_id = self._next_delivery_id("TEST")
        masked = mask_email(self.config.recipient)
        subject = "[Q-SHIELD TEST] SMTP Email Notification Verification"
        body = (
            "FurlPay Q-SHIELD Email Notification Test\n"
            "=========================================\n"
            f"Timestamp : {now}\n"
            f"Recipient : {masked}\n"
            f"TLS Mode  : {self.config.tls_mode}\n\n"
            "This harmless synthetic verification email confirms authenticated SMTP delivery routing.\n"
        )
        if not self.config.enabled or not self.config.is_configured:
            dlv = DeliveryRecord(
                delivery_id=delivery_id,
                finding_id="QSHIELD-TEST-EMAIL",
                fingerprint="test-email",
                channel="email",
                action=AlertAction.TEST,
                severity=Severity.INFORMATIONAL,
                status=DeliveryStatus.SKIPPED_DISABLED,
                attempt_count=0,
                recipient_masked=masked,
                subject=subject,
                error_message="missing QSHIELD_SMTP_HOST or QSHIELD_ALERT_EMAIL",
                created_at=now,
            )
            self.db.record_delivery(dlv, secrets_to_redact=self.config.secrets)
            return dlv

        msg = self._build_email_message(
            subject,
            body,
            headers={"X-QShield-Test": "true"},
        )
        ok, attempts, err = self._send_with_retry(msg)
        dlv = DeliveryRecord(
            delivery_id=delivery_id,
            finding_id="QSHIELD-TEST-EMAIL",
            fingerprint="test-email",
            channel="email",
            action=AlertAction.TEST,
            severity=Severity.INFORMATIONAL,
            status=DeliveryStatus.SENT if ok else DeliveryStatus.FAILED,
            attempt_count=attempts,
            recipient_masked=masked,
            subject=subject,
            error_message=err,
            created_at=now,
        )
        self.db.record_delivery(dlv, secrets_to_redact=self.config.secrets)
        return dlv

    def build_digest_text(self, period: str) -> str:
        findings = self.db.list_findings()
        latest_scan = self.db.latest_scan()
        deliveries = self.db.list_deliveries(limit=50)

        verified_open = [
            f for f in findings
            if FindingStatus(f.confidence).is_confirmed_alert_eligible and not f.acknowledged
        ]
        suspected = [f for f in findings if FindingStatus(f.confidence).is_unverified]
        fixed = [f for f in findings if FindingStatus(f.confidence).is_resolved]
        failed_dlv = [d for d in deliveries if d["status"] == DeliveryStatus.FAILED.value]

        lines = [
            f"FurlPay Q-SHIELD {period.title()} Security Digest",
            "=" * 48,
            f"Generated At               : {utc_now_iso()}",
            f"Open Verified Findings     : {len(verified_open)}",
            f"Unverified / Suspected     : {len(suspected)}",
            f"Fixed / Independently Ver. : {len(fixed)}",
            f"Failed Delivery Log Count  : {len(failed_dlv)}",
        ]
        if latest_scan:
            lines.append(
                f"Latest Scan                : {latest_scan['completed_at']} "
                f"({latest_scan['overall_status']}, {latest_scan['checks_passed']} passed / "
                f"{latest_scan['checks_failed']} failed)"
            )
        else:
            lines.append("Latest Scan                : none recorded yet")

        lines.append("")
        if verified_open:
            lines.append("Open Verified Findings:")
            for f in verified_open:
                lines.append(
                    f"  - {f.id} [{Severity(f.severity).value}/{FindingStatus(f.confidence).value}] "
                    f"{f.title} ({f.component})"
                )
        else:
            lines.append("No open verified vulnerabilities recorded.")
        return "\n".join(lines) + "\n"

    def send_digest_email(self, period: str) -> DeliveryRecord:
        now = utc_now_iso()
        report_text = self.build_digest_text(period)
        findings = self.db.list_findings()
        max_sev = max(
            (Severity(f.severity) for f in findings if FindingStatus(f.confidence).is_confirmed_alert_eligible),
            default=Severity.LOW,
            key=lambda s: s.rank,
        )
        subject = f"[Q-SHIELD {period.upper()} DIGEST] Security Posture Summary"
        delivery_id = self._next_delivery_id(f"DIGEST-{period.upper()}")
        masked = mask_email(self.config.recipient)

        if not self.config.enabled or not self.config.is_configured:
            dlv = DeliveryRecord(
                delivery_id=delivery_id,
                finding_id=f"QSHIELD-DIGEST-{period.upper()}",
                fingerprint=f"digest-{period.lower()}",
                channel="email",
                action=AlertAction.DIGEST_ONLY,
                severity=max_sev,
                status=DeliveryStatus.SKIPPED_DISABLED,
                attempt_count=0,
                recipient_masked=masked,
                subject=subject,
                error_message="email channel disabled or unconfigured",
                created_at=now,
            )
            self.db.record_delivery(dlv, secrets_to_redact=self.config.secrets)
            return dlv

        msg = self._build_email_message(subject, report_text)
        ok, attempts, err = self._send_with_retry(msg)
        dlv = DeliveryRecord(
            delivery_id=delivery_id,
            finding_id=f"QSHIELD-DIGEST-{period.upper()}",
            fingerprint=f"digest-{period.lower()}",
            channel="email",
            action=AlertAction.DIGEST_ONLY,
            severity=max_sev,
            status=DeliveryStatus.SENT if ok else DeliveryStatus.FAILED,
            attempt_count=attempts,
            recipient_masked=masked,
            subject=subject,
            error_message=err,
            created_at=now,
        )
        self.db.record_delivery(dlv, secrets_to_redact=self.config.secrets)
        return dlv


def datetime_compact_tag() -> str:
    return utc_now_iso().replace("-", "").replace(":", "")
