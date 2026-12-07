"""Controlled schemas, validation, secret redaction, and SQLite/JSONL persistence."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterator


class Severity(str, Enum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.INFORMATIONAL: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def is_immediate_email(self) -> bool:
        return self in {Severity.HIGH, Severity.CRITICAL}

    @classmethod
    def parse(cls, value: str) -> "Severity":
        norm = value.strip().lower()
        if norm == "info":
            norm = "informational"
        try:
            return cls(norm)
        except ValueError as exc:
            raise ValueError(
                f"invalid severity '{value}': expected critical, high, medium, low, informational"
            ) from exc


class FindingStatus(str, Enum):
    SUSPECTED = "suspected"
    UNDER_INVESTIGATION = "under_investigation"
    REPRODUCED = "reproduced"
    CONFIRMED = "confirmed"
    REMEDIATION_PROPOSED = "remediation_proposed"
    FIXED = "fixed"
    INDEPENDENTLY_VERIFIED = "independently_verified"
    FALSE_POSITIVE = "false_positive"
    NOT_REPRODUCIBLE = "not_reproducible"

    @property
    def is_confirmed_alert_eligible(self) -> bool:
        return self in {
            FindingStatus.REPRODUCED,
            FindingStatus.CONFIRMED,
            FindingStatus.REMEDIATION_PROPOSED,
        }

    @property
    def is_unverified(self) -> bool:
        return self in {
            FindingStatus.SUSPECTED,
            FindingStatus.UNDER_INVESTIGATION,
        }

    @property
    def is_resolved(self) -> bool:
        return self in {
            FindingStatus.FIXED,
            FindingStatus.INDEPENDENTLY_VERIFIED,
        }

    @property
    def is_suppressed_terminal(self) -> bool:
        return self in {
            FindingStatus.FALSE_POSITIVE,
            FindingStatus.NOT_REPRODUCIBLE,
        }

    @classmethod
    def parse(cls, value: str) -> "FindingStatus":
        norm = value.strip().lower().replace("-", "_").replace(" ", "_")
        try:
            return cls(norm)
        except ValueError as exc:
            raise ValueError(f"invalid finding status '{value}'") from exc


class EventKind(str, Enum):
    VULNERABILITY_FINDING = "vulnerability_finding"
    REAPPEARING_VULNERABILITY = "reappearing_vulnerability"
    CRYPTOGRAPHIC_REGRESSION = "cryptographic_regression"
    FORMAL_VERIFICATION_FAILURE = "formal_verification_failure"
    FUZZ_CRASH_REPRODUCED = "fuzz_crash_reproduced"
    DEPENDENCY_CVE = "dependency_cve"
    REMEDIATION_COMPLETED = "remediation_completed"
    INDEPENDENT_VERIFICATION_PASSED = "independent_verification_passed"
    SCANNER_FAILURE = "scanner_failure"

    @property
    def is_operational_or_regression_trigger(self) -> bool:
        return self in {
            EventKind.REAPPEARING_VULNERABILITY,
            EventKind.CRYPTOGRAPHIC_REGRESSION,
            EventKind.FORMAL_VERIFICATION_FAILURE,
            EventKind.FUZZ_CRASH_REPRODUCED,
            EventKind.DEPENDENCY_CVE,
            EventKind.SCANNER_FAILURE,
        }


class AlertAction(str, Enum):
    IMMEDIATE = "immediate"
    ESCALATION = "escalation"
    REAPPEARING = "reappearing"
    OPERATIONAL = "operational"
    RESOLUTION = "resolution"
    DIGEST_ONLY = "digest_only"
    SUPPRESSED_DUPLICATE = "suppressed_duplicate"
    BLOCKED_UNVERIFIED = "blocked_unverified"
    SUPPRESSED_CLOSED = "suppressed_closed"
    TEST = "test"


class DeliveryStatus(str, Enum):
    SENT = "sent"
    SUPPRESSED_DUPLICATE = "suppressed_duplicate"
    BLOCKED_UNVERIFIED = "blocked_unverified"
    HELD_FOR_DIGEST = "held_for_digest"
    SUPPRESSED_CLOSED = "suppressed_closed"
    FAILED = "failed"
    SKIPPED_DISABLED = "skipped_disabled"


class QuantumRiskClass(str, Enum):
    """Distinguishes present-day exploitable flaws from theoretical future quantum risk."""

    CRITICAL_EXPLOITABLE = "CRITICAL_EXPLOITABLE"
    HIGH_CRYPTO_RISK = "HIGH_CRYPTO_RISK"
    QUANTUM_VULNERABLE = "QUANTUM_VULNERABLE"
    QUANTUM_EXPOSURE = "QUANTUM_EXPOSURE"
    PQC_MIGRATION_REQUIRED = "PQC_MIGRATION_REQUIRED"
    PQC_READY = "PQC_READY"
    GENERAL_SECURITY = "GENERAL_SECURITY"

    @property
    def is_theoretical_quantum_risk(self) -> bool:
        return self in {
            QuantumRiskClass.QUANTUM_VULNERABLE,
            QuantumRiskClass.QUANTUM_EXPOSURE,
            QuantumRiskClass.PQC_MIGRATION_REQUIRED,
        }


VALID_EXPLOITABILITY_VALUES = {
    "NOT_DEMONSTRATED",
    "PRESENT_DAY_EXPLOITABLE",
    "UNKNOWN",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def redact_secrets(text: str, extra_secrets: list[str] | None = None) -> str:
    if not text:
        return text
    out = text
    for secret in extra_secrets or []:
        if secret and len(secret) >= 3:
            out = out.replace(secret, "[REDACTED]")
    patterns = [
        r"(QSHIELD_SMTP_PASSWORD\s*=\s*)(\S+)",
        r"(password\s*[:=]\s*)([^\s,;'\"]+)",
        r"(Authorization:\s*Bearer\s+)(\S+)",
        r"(AUTH\s+(?:PLAIN|LOGIN)\s+)(\S+)",
    ]
    for pat in patterns:
        out = re.sub(pat, r"\1[REDACTED]", out, flags=re.IGNORECASE)
    return out


def mask_email(addr: str) -> str:
    cleaned = addr.strip()
    if "@" in cleaned:
        local, domain = cleaned.split("@", 1)
        return f"{local[:2]}***@{domain}"
    if not cleaned:
        return "<unconfigured>"
    return "[MASKED-RECIPIENT]"


def compute_finding_fingerprint(
    category: str,
    component: str,
    title: str,
    finding_id: str,
    cwe: list[str] | None = None,
    cve: str | None = None,
) -> str:
    """Deterministic SHA-256 fingerprint matching Rust `FindingRecord::compute_fingerprint`."""
    id_anchor = (cve or "").strip()
    if not id_anchor and cwe:
        id_anchor = cwe[0].strip()
    if not id_anchor:
        id_anchor = finding_id
    material = "|".join([
        category.strip().lower(),
        component.strip().lower(),
        title.strip().lower(),
        id_anchor.strip().lower(),
    ])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass
class FindingRecord:
    id: str
    title: str
    category: str
    component: str
    affected_version: str
    severity: Severity | str
    confidence: FindingStatus | str
    discovered_at: str
    cwe: list[str] = field(default_factory=list)
    cve: str | None = None
    description: str = ""
    reproduction: str = ""
    evidence: list[str] = field(default_factory=list)
    impact: str = ""
    remediation: str = ""
    regression_test: str = ""
    verification_status: str = "pending"
    authorization_scope: str = "local-test-environment"
    verified_at: str | None = None
    event_kind: EventKind | str = EventKind.VULNERABILITY_FINDING
    fingerprint: str = ""
    acknowledged: bool = False
    acknowledged_at: str | None = None
    acknowledged_by: str | None = None
    quantum_risk_class: QuantumRiskClass | str = QuantumRiskClass.GENERAL_SECURITY
    current_exploitability: str = "NOT_DEMONSTRATED"
    quantum_exposure: bool = False
    human_approval_required: bool = True

    def __post_init__(self) -> None:
        if isinstance(self.severity, str):
            self.severity = Severity.parse(self.severity)
        if isinstance(self.confidence, str):
            self.confidence = FindingStatus.parse(self.confidence)
        if isinstance(self.event_kind, str):
            self.event_kind = EventKind(self.event_kind.strip().lower())
        if isinstance(self.quantum_risk_class, str):
            self.quantum_risk_class = QuantumRiskClass(self.quantum_risk_class.strip().upper())
        self.current_exploitability = str(self.current_exploitability).strip().upper()
        self.validate()
        if not self.fingerprint:
            self.fingerprint = self.compute_fingerprint()

    def compute_fingerprint(self) -> str:
        return compute_finding_fingerprint(
            self.category,
            self.component,
            self.title,
            self.id,
            cwe=self.cwe,
            cve=self.cve,
        )

    def validate(self) -> None:
        for name in ("id", "title", "category", "component", "discovered_at"):
            if not str(getattr(self, name)).strip():
                raise ValueError(f"required field '{name}' must not be empty")
        ver = self.verification_status.strip().lower().replace("-", "_").replace(" ", "_")
        if ver != "pending":
            FindingStatus.parse(ver)
        assert isinstance(self.confidence, FindingStatus)
        if self.confidence.is_unverified and ver in {"confirmed", "independently_verified"}:
            raise ValueError(
                f"unverified finding ({self.confidence.value}) cannot have verification_status '{self.verification_status}'"
            )
        if self.current_exploitability not in VALID_EXPLOITABILITY_VALUES:
            raise ValueError(f"invalid current_exploitability '{self.current_exploitability}'")
        expected_fp = self.compute_fingerprint()
        if self.fingerprint and self.fingerprint != expected_fp:
            raise ValueError(
                f"fingerprint mismatch: expected {expected_fp}, got {self.fingerprint}"
            )

    def to_dict(self) -> dict[str, Any]:
        raw = asdict(self)
        raw["severity"] = self.severity.value if isinstance(self.severity, Severity) else self.severity
        raw["confidence"] = self.confidence.value if isinstance(self.confidence, FindingStatus) else self.confidence
        raw["event_kind"] = self.event_kind.value if isinstance(self.event_kind, EventKind) else self.event_kind
        raw["quantum_risk_class"] = (
            self.quantum_risk_class.value
            if isinstance(self.quantum_risk_class, QuantumRiskClass)
            else self.quantum_risk_class
        )
        return raw

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FindingRecord":
        return cls(
            id=str(data["id"]),
            title=str(data["title"]),
            category=str(data["category"]),
            component=str(data["component"]),
            affected_version=str(data.get("affected_version", "unknown")),
            severity=data["severity"],
            confidence=data["confidence"],
            discovered_at=str(data["discovered_at"]),
            cwe=list(data.get("cwe", [])),
            cve=data.get("cve"),
            description=str(data.get("description", "")),
            reproduction=str(data.get("reproduction", "")),
            evidence=list(data.get("evidence", [])),
            impact=str(data.get("impact", "")),
            remediation=str(data.get("remediation", "")),
            regression_test=str(data.get("regression_test", "")),
            verification_status=str(data.get("verification_status", "pending")),
            authorization_scope=str(data.get("authorization_scope", "local-test-environment")),
            verified_at=data.get("verified_at"),
            event_kind=data.get("event_kind", EventKind.VULNERABILITY_FINDING.value),
            fingerprint=str(data.get("fingerprint", "")),
            acknowledged=bool(data.get("acknowledged", False)),
            acknowledged_at=data.get("acknowledged_at"),
            acknowledged_by=data.get("acknowledged_by"),
            quantum_risk_class=data.get("quantum_risk_class", QuantumRiskClass.GENERAL_SECURITY.value),
            current_exploitability=str(data.get("current_exploitability", "NOT_DEMONSTRATED")),
            quantum_exposure=bool(data.get("quantum_exposure", False)),
            human_approval_required=bool(data.get("human_approval_required", True)),
        )


@dataclass
class DeliveryRecord:
    delivery_id: str
    finding_id: str
    fingerprint: str
    channel: str
    action: AlertAction | str
    severity: Severity | str
    status: DeliveryStatus | str
    attempt_count: int
    recipient_masked: str
    subject: str
    error_message: str | None
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "delivery_id": self.delivery_id,
            "finding_id": self.finding_id,
            "fingerprint": self.fingerprint,
            "channel": self.channel,
            "action": self.action.value if isinstance(self.action, AlertAction) else self.action,
            "severity": self.severity.value if isinstance(self.severity, Severity) else self.severity,
            "status": self.status.value if isinstance(self.status, DeliveryStatus) else self.status,
            "attempt_count": self.attempt_count,
            "recipient_masked": self.recipient_masked,
            "subject": self.subject,
            "error_message": self.error_message,
            "created_at": self.created_at,
        }


class FindingsDatabase:
    """SQLite-backed security findings & notification delivery log synchronized with JSONL."""

    def __init__(
        self,
        db_path: Path,
        findings_jsonl_path: Path,
        delivery_jsonl_path: Path,
    ) -> None:
        self.db_path = db_path
        self.findings_jsonl_path = findings_jsonl_path
        self.delivery_jsonl_path = delivery_jsonl_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.findings_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self.delivery_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    component TEXT NOT NULL,
                    affected_version TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    severity_rank INTEGER NOT NULL,
                    confidence TEXT NOT NULL,
                    verification_status TEXT NOT NULL,
                    event_kind TEXT NOT NULL,
                    cwe_json TEXT NOT NULL,
                    cve TEXT,
                    description TEXT NOT NULL,
                    reproduction TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    impact TEXT NOT NULL,
                    remediation TEXT NOT NULL,
                    regression_test TEXT NOT NULL,
                    authorization_scope TEXT NOT NULL,
                    discovered_at TEXT NOT NULL,
                    verified_at TEXT,
                    acknowledged INTEGER NOT NULL DEFAULT 0,
                    acknowledged_at TEXT,
                    acknowledged_by TEXT,
                    last_notified_severity TEXT,
                    last_notified_severity_rank INTEGER,
                    last_notified_confidence TEXT,
                    last_notified_at TEXT,
                    notified_count INTEGER NOT NULL DEFAULT 0,
                    was_fixed INTEGER NOT NULL DEFAULT 0,
                    pending_escalation_from TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS finding_history (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_id TEXT NOT NULL,
                    old_severity TEXT,
                    new_severity TEXT NOT NULL,
                    old_confidence TEXT,
                    new_confidence TEXT NOT NULL,
                    changed_at TEXT NOT NULL,
                    note TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS delivery_log (
                    delivery_id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    action TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL,
                    recipient_masked TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    error_message TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_runs (
                    scan_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL,
                    overall_status TEXT NOT NULL,
                    checks_passed INTEGER NOT NULL,
                    checks_failed INTEGER NOT NULL,
                    findings_count INTEGER NOT NULL,
                    tool_availability_json TEXT NOT NULL
                );
                """
            )
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(findings)").fetchall()
            }
            if "pending_escalation_from" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN pending_escalation_from TEXT")
            if "quantum_risk_class" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN quantum_risk_class TEXT NOT NULL DEFAULT 'GENERAL_SECURITY'")
            if "current_exploitability" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN current_exploitability TEXT NOT NULL DEFAULT 'NOT_DEMONSTRATED'")
            if "quantum_exposure" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN quantum_exposure INTEGER NOT NULL DEFAULT 0")
            if "human_approval_required" not in cols:
                conn.execute("ALTER TABLE findings ADD COLUMN human_approval_required INTEGER NOT NULL DEFAULT 1")

    def upsert_finding(self, record: FindingRecord, secrets_to_redact: list[str] | None = None) -> dict[str, Any]:
        """Inserts or updates a validated finding cleanly while returning prior notification state."""
        record.validate()
        now = utc_now_iso()
        sev = Severity(record.severity)
        conf = FindingStatus(record.confidence)
        ek = EventKind(record.event_kind)

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM findings WHERE id = ? OR fingerprint = ?",
                (record.id, record.fingerprint),
            ).fetchone()

            prior_state: dict[str, Any] = {
                "existed": existing is not None,
                "last_notified_severity": existing["last_notified_severity"] if existing else None,
                "last_notified_severity_rank": existing["last_notified_severity_rank"] if existing else None,
                "last_notified_confidence": existing["last_notified_confidence"] if existing else None,
                "pending_escalation_from": existing["pending_escalation_from"] if existing else None,
                "notified_count": int(existing["notified_count"]) if existing else 0,
                "was_fixed": bool(existing["was_fixed"]) if existing else False,
                "acknowledged": bool(existing["acknowledged"]) if existing else False,
                "existing_id": existing["id"] if existing else record.id,
            }

            ack = int(record.acknowledged or prior_state["acknowledged"])
            ack_at = record.acknowledged_at or (existing["acknowledged_at"] if existing else None)
            ack_by = record.acknowledged_by or (existing["acknowledged_by"] if existing else None)
            target_id = prior_state["existing_id"]

            clean_desc = redact_secrets(record.description, secrets_to_redact)
            clean_repro = redact_secrets(record.reproduction, secrets_to_redact)

            if existing is None:
                conn.execute(
                    """
                    INSERT INTO findings (
                        id, fingerprint, title, category, component, affected_version,
                        severity, severity_rank, confidence, verification_status, event_kind,
                        cwe_json, cve, description, reproduction, evidence_json,
                        impact, remediation, regression_test, authorization_scope,
                        discovered_at, verified_at, acknowledged, acknowledged_at, acknowledged_by,
                        was_fixed, quantum_risk_class, current_exploitability,
                        quantum_exposure, human_approval_required, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        target_id,
                        record.fingerprint,
                        record.title,
                        record.category,
                        record.component,
                        record.affected_version,
                        sev.value,
                        sev.rank,
                        conf.value,
                        record.verification_status,
                        ek.value,
                        json.dumps(record.cwe),
                        record.cve,
                        clean_desc,
                        clean_repro,
                        json.dumps([redact_secrets(e, secrets_to_redact) for e in record.evidence]),
                        record.impact,
                        record.remediation,
                        record.regression_test,
                        record.authorization_scope,
                        record.discovered_at,
                        record.verified_at,
                        ack,
                        ack_at,
                        ack_by,
                        int(conf.is_resolved),
                        QuantumRiskClass(record.quantum_risk_class).value,
                        record.current_exploitability,
                        int(record.quantum_exposure),
                        int(record.human_approval_required),
                        now,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO finding_history
                    (finding_id, old_severity, new_severity, old_confidence, new_confidence, changed_at, note)
                    VALUES (?, NULL, ?, NULL, ?, ?, 'finding discovered')
                    """,
                    (target_id, sev.value, conf.value, now),
                )
            else:
                new_escalation_from = existing["pending_escalation_from"]
                if sev.rank > int(existing["severity_rank"]):
                    new_escalation_from = existing["severity"]
                    prior_state["pending_escalation_from"] = new_escalation_from
                conn.execute(
                    """
                    UPDATE findings SET
                        title = ?, category = ?, component = ?, affected_version = ?,
                        severity = ?, severity_rank = ?, confidence = ?, verification_status = ?,
                        event_kind = ?, cwe_json = ?, cve = ?, description = ?, reproduction = ?,
                        evidence_json = ?, impact = ?, remediation = ?, regression_test = ?,
                        authorization_scope = ?, verified_at = ?, acknowledged = ?,
                        acknowledged_at = ?, acknowledged_by = ?, pending_escalation_from = ?,
                        quantum_risk_class = ?, current_exploitability = ?,
                        quantum_exposure = ?, human_approval_required = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        record.title,
                        record.category,
                        record.component,
                        record.affected_version,
                        sev.value,
                        sev.rank,
                        conf.value,
                        record.verification_status,
                        ek.value,
                        json.dumps(record.cwe),
                        record.cve,
                        clean_desc,
                        clean_repro,
                        json.dumps([redact_secrets(e, secrets_to_redact) for e in record.evidence]),
                        record.impact,
                        record.remediation,
                        record.regression_test,
                        record.authorization_scope,
                        record.verified_at,
                        ack,
                        ack_at,
                        ack_by,
                        new_escalation_from,
                        QuantumRiskClass(record.quantum_risk_class).value,
                        record.current_exploitability,
                        int(record.quantum_exposure),
                        int(record.human_approval_required),
                        now,
                        target_id,
                    ),
                )
                if existing["severity"] != sev.value or existing["confidence"] != conf.value:
                    conn.execute(
                        """
                        INSERT INTO finding_history
                        (finding_id, old_severity, new_severity, old_confidence, new_confidence, changed_at, note)
                        VALUES (?, ?, ?, ?, ?, ?, 'finding status or severity updated')
                        """,
                        (
                            target_id,
                            existing["severity"],
                            sev.value,
                            existing["confidence"],
                            conf.value,
                            now,
                        ),
                    )
        self.export_findings_jsonl()
        return prior_state

    def mark_notification_outcome(
        self,
        finding_id: str,
        severity: Severity,
        confidence: FindingStatus,
        notified: bool,
        timestamp: str | None = None,
    ) -> None:
        ts = timestamp or utc_now_iso()
        with self._connect() as conn:
            if notified:
                conn.execute(
                    """
                    UPDATE findings SET
                        last_notified_severity = ?,
                        last_notified_severity_rank = ?,
                        last_notified_confidence = ?,
                        last_notified_at = ?,
                        notified_count = notified_count + 1,
                        was_fixed = ?,
                        pending_escalation_from = NULL,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        severity.value,
                        severity.rank,
                        confidence.value,
                        ts,
                        int(confidence.is_resolved),
                        ts,
                        finding_id,
                    ),
                )
            else:
                conn.execute(
                    "UPDATE findings SET was_fixed = ?, updated_at = ? WHERE id = ?",
                    (int(confidence.is_resolved), ts, finding_id),
                )
        self.export_findings_jsonl()

    def acknowledge_finding(self, finding_id: str, actor: str = "operator") -> bool:
        ts = utc_now_iso()
        with self._connect() as conn:
            row = conn.execute("SELECT severity, confidence FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if row is None:
                return False
            conn.execute(
                """
                UPDATE findings SET acknowledged = 1, acknowledged_at = ?, acknowledged_by = ?, updated_at = ?
                WHERE id = ?
                """,
                (ts, actor, ts, finding_id),
            )
            conn.execute(
                """
                INSERT INTO finding_history
                (finding_id, old_severity, new_severity, old_confidence, new_confidence, changed_at, note)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    row["severity"],
                    row["severity"],
                    row["confidence"],
                    row["confidence"],
                    ts,
                    f"acknowledged by {actor}",
                ),
            )
        self.export_findings_jsonl()
        return True

    def record_delivery(self, record: DeliveryRecord, secrets_to_redact: list[str] | None = None) -> None:
        clean_err = (
            redact_secrets(record.error_message, secrets_to_redact)
            if record.error_message
            else None
        )
        clean_subject = redact_secrets(record.subject, secrets_to_redact)
        sanitized = DeliveryRecord(
            delivery_id=record.delivery_id,
            finding_id=record.finding_id,
            fingerprint=record.fingerprint,
            channel=record.channel,
            action=record.action,
            severity=record.severity,
            status=record.status,
            attempt_count=record.attempt_count,
            recipient_masked=record.recipient_masked,
            subject=clean_subject,
            error_message=clean_err,
            created_at=record.created_at,
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO delivery_log (
                    delivery_id, finding_id, fingerprint, channel, action,
                    severity, status, attempt_count, recipient_masked,
                    subject, error_message, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sanitized.delivery_id,
                    sanitized.finding_id,
                    sanitized.fingerprint,
                    sanitized.channel,
                    sanitized.action.value if isinstance(sanitized.action, AlertAction) else sanitized.action,
                    sanitized.severity.value if isinstance(sanitized.severity, Severity) else sanitized.severity,
                    sanitized.status.value if isinstance(sanitized.status, DeliveryStatus) else sanitized.status,
                    sanitized.attempt_count,
                    sanitized.recipient_masked,
                    sanitized.subject,
                    sanitized.error_message,
                    sanitized.created_at,
                ),
            )
        with self.delivery_jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(sanitized.to_dict()) + "\n")

    def list_findings(self) -> list[FindingRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM findings ORDER BY severity_rank DESC, discovered_at DESC, id ASC"
            ).fetchall()
        out: list[FindingRecord] = []
        for r in rows:
            out.append(
                FindingRecord(
                    id=r["id"],
                    title=r["title"],
                    category=r["category"],
                    component=r["component"],
                    affected_version=r["affected_version"],
                    severity=Severity(r["severity"]),
                    confidence=FindingStatus(r["confidence"]),
                    cwe=json.loads(r["cwe_json"]),
                    cve=r["cve"],
                    description=r["description"],
                    reproduction=r["reproduction"],
                    evidence=json.loads(r["evidence_json"]),
                    impact=r["impact"],
                    remediation=r["remediation"],
                    regression_test=r["regression_test"],
                    verification_status=r["verification_status"],
                    authorization_scope=r["authorization_scope"],
                    discovered_at=r["discovered_at"],
                    verified_at=r["verified_at"],
                    event_kind=EventKind(r["event_kind"]),
                    fingerprint=r["fingerprint"],
                    acknowledged=bool(r["acknowledged"]),
                    acknowledged_at=r["acknowledged_at"],
                    acknowledged_by=r["acknowledged_by"],
                    quantum_risk_class=QuantumRiskClass(r["quantum_risk_class"]),
                    current_exploitability=str(r["current_exploitability"]),
                    quantum_exposure=bool(r["quantum_exposure"]),
                    human_approval_required=bool(r["human_approval_required"]),
                )
            )
        return out

    def list_deliveries(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM delivery_log ORDER BY rowid DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def record_scan_run(
        self,
        scan_id: str,
        started_at: str,
        completed_at: str,
        overall_status: str,
        checks_passed: int,
        checks_failed: int,
        findings_count: int,
        tool_availability: dict[str, Any],
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scan_runs (
                    scan_id, started_at, completed_at, overall_status,
                    checks_passed, checks_failed, findings_count, tool_availability_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    started_at,
                    completed_at,
                    overall_status,
                    checks_passed,
                    checks_failed,
                    findings_count,
                    json.dumps(tool_availability),
                ),
            )

    def latest_scan(self) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scan_runs ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["tool_availability"] = json.loads(d.pop("tool_availability_json"))
        return d

    def export_findings_jsonl(self) -> None:
        findings = self.list_findings()
        lines = [json.dumps(f.to_dict()) for f in findings]
        content = ("\n".join(lines) + "\n") if lines else ""
        self.findings_jsonl_path.write_text(content, encoding="utf-8")

    def import_jsonl_findings(self, jsonl_path: Path, secrets_to_redact: list[str] | None = None) -> list[FindingRecord]:
        if not jsonl_path.exists():
            return []
        imported: list[FindingRecord] = []
        for raw_line in jsonl_path.read_text(encoding="utf-8").splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            data = json.loads(stripped)
            rec = FindingRecord.from_dict(data)
            self.upsert_finding(rec, secrets_to_redact=secrets_to_redact)
            imported.append(rec)
        return imported
