"""Sanitized GitHub Actions Job Summary ($GITHUB_STEP_SUMMARY) Markdown renderer."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable

from .models import (
    DeliveryRecord,
    DeliveryStatus,
    FindingRecord,
    FindingStatus,
    Severity,
    mask_email,
    redact_secrets,
)


def render_ci_summary(
    findings: Iterable[FindingRecord],
    deliveries: Iterable[DeliveryRecord | dict[str, object]],
    recipient_email: str = "",
    scan_info: dict[str, object] | None = None,
    secrets_to_redact: list[str] | None = None,
) -> str:
    findings_list = list(findings)
    dlv_list = list(deliveries)

    confirmed_crit_high = 0
    medium_low = 0
    suspected = 0
    resolved = 0

    for f in findings_list:
        conf = FindingStatus(f.confidence)
        sev = Severity(f.severity)
        if conf.is_unverified:
            suspected += 1
        elif conf.is_resolved:
            resolved += 1
        elif conf.is_confirmed_alert_eligible:
            if sev in {Severity.CRITICAL, Severity.HIGH}:
                confirmed_crit_high += 1
            else:
                medium_low += 1

    def _get(d: DeliveryRecord | dict[str, object], key: str) -> object:
        return getattr(d, key) if isinstance(d, DeliveryRecord) else d.get(key)

    def _status_val(d: DeliveryRecord | dict[str, object]) -> str:
        s = _get(d, "status")
        return s.value if isinstance(s, DeliveryStatus) else str(s)

    email_sent = sum(1 for d in dlv_list if _get(d, "channel") == "email" and _status_val(d) == DeliveryStatus.SENT.value)
    email_failed = sum(1 for d in dlv_list if _get(d, "channel") == "email" and _status_val(d) == DeliveryStatus.FAILED.value)
    gated = sum(1 for d in dlv_list if _status_val(d) == DeliveryStatus.BLOCKED_UNVERIFIED.value)
    suppressed = sum(1 for d in dlv_list if _status_val(d) == DeliveryStatus.SUPPRESSED_DUPLICATE.value)

    lines = [
        "## FurlPay Q-SHIELD Security & Email Notification Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Confirmed Critical / High Findings | {confirmed_crit_high} |",
        f"| Medium / Low Findings (Digest Queue) | {medium_low} |",
        f"| Unverified / Suspected Findings (Not Alerted) | {suspected} |",
        f"| Resolved / Fixed Findings | {resolved} |",
        f"| Email Alerts Delivered ({mask_email(recipient_email)}) | {email_sent} |",
        f"| Email Delivery Failures | {email_failed} |",
        f"| Unverified Findings Gated | {gated} |",
        f"| Duplicate Alerts Suppressed | {suppressed} |",
        "",
    ]

    if scan_info:
        lines.extend([
            "### Latest Verification Scan",
            f"- **Scan ID:** `{scan_info.get('scan_id', 'unknown')}`",
            f"- **Overall Status:** `{scan_info.get('overall_status', 'unknown')}`",
            f"- **Checks Passed / Failed:** `{scan_info.get('checks_passed', 0)}` / `{scan_info.get('checks_failed', 0)}`",
        ])
        tools = scan_info.get("tool_availability")
        if isinstance(tools, dict) and tools:
            found = [k for k, v in sorted(tools.items()) if v]
            missing = [k for k, v in sorted(tools.items()) if not v]
            lines.append(f"- **Available Tools:** {', '.join(f'`{x}`' for x in found) if found else 'none'}")
            lines.append(f"- **Unavailable / Not Run:** {', '.join(f'`{x}`' for x in missing) if missing else 'none'}")
        lines.append("")

    if not findings_list:
        lines.append("No open security findings or regressions recorded in this run.")
    else:
        lines.extend([
            "### Recorded Security Findings",
            "| Finding ID | Severity | Confidence | Component | Title | Acknowledged |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for f in findings_list:
            safe_title = f.title.replace("|", "\\|")
            lines.append(
                f"| {f.id} | {Severity(f.severity).value} | {FindingStatus(f.confidence).value} | "
                f"`{f.component}` | {safe_title} | {'yes' if f.acknowledged else 'no'} |"
            )

    return redact_secrets("\n".join(lines) + "\n", secrets_to_redact)


def write_ci_summary(
    markdown: str,
    summary_path: Path | None = None,
    append: bool = True,
) -> Path | None:
    target = summary_path
    if target is None:
        env_path = os.getenv("GITHUB_STEP_SUMMARY", "").strip()
        if not env_path:
            return None
        target = Path(env_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if append and target.exists() else "w"
    with target.open(mode, encoding="utf-8") as fh:
        fh.write(markdown)
        if not markdown.endswith("\n"):
            fh.write("\n")
    return target
