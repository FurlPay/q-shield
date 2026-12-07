"""Send a probe message to every configured alert channel and report the real status.

This is the operator-facing "did my alerts actually arrive" command. It:

1. resolves each channel from ``config/alerts.toml`` + environment,
2. probes the credential (Telegram ``getMe``) without posting an alert,
3. posts one clearly-marked synthetic probe finding through the same router the monitors use,
4. writes the delivery records to the findings database so nothing is silent.

Exit codes: ``0`` every enabled channel delivered, ``2`` at least one enabled channel failed or is
missing credentials, ``3`` nothing is configured at all.
"""

from __future__ import annotations

import argparse
import json
import uuid
from pathlib import Path

from ..alerts.models import EventKind, FindingRecord, FindingsDatabase
from ..alerts.multichannel import (
    Channel,
    IntegrationStatus,
    load_channel_config,
    probe_all,
    route_finding,
)


def _probe_finding() -> FindingRecord:
    return FindingRecord(
        id=f"QSHIELD-ALERT-TEST-{uuid.uuid4().hex[:8]}",
        title="Q-SHIELD alert channel verification (synthetic)",
        category="blockchain-monitoring",
        component="alerting",
        affected_version="monitoring",
        severity="critical",
        confidence="confirmed",
        discovered_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        description=(
            "Synthetic critical alert used to verify the delivery path. No chain state was modified; "
            "Q-SHIELD only performs read-only mainnet observation."
        ),
        reproduction="python -m qshield.cli chain test-alert",
        evidence=["results/security/notification_delivery.jsonl"],
        verification_status="confirmed",
        event_kind=EventKind.VULNERABILITY_FINDING,
        authorization_scope="read-only-mainnet-monitoring",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="qshield chain test-alert", description=__doc__)
    parser.add_argument("--db", default="results/security/findings.db")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--dry-run", action="store_true", help="resolve config only, send nothing")
    args = parser.parse_args(argv)

    rows = probe_all()
    enabled = [c for c in load_channel_config() if c.enabled]
    if not enabled:
        print("no alert channel is enabled in config/alerts.toml", file=__import__("sys").stderr)
        return 3

    if args.dry_run:
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for row in rows:
                print(f"{row['channel']:10} {row['status']:20} {row['detail'][:80]}")
        return 0 if any(r["status"] == IntegrationStatus.CONNECTED.value for r in rows) else 2

    finding = _probe_finding()
    result = route_finding(finding, channels=load_channel_config())

    db = FindingsDatabase(
        db_path=Path(args.db),
        findings_jsonl_path=Path(args.db).with_name("findings.jsonl"),
        delivery_jsonl_path=Path(args.db).with_name("notification_delivery.jsonl"),
    )
    delivered = 0
    for record in result.records:
        db.record_delivery(record)
        if record.status.value == "sent":
            delivered += 1

    summary = {
        "finding_id": finding.id,
        "sent": [c.value for c in result.sent],
        "failed": [c.value for c in result.failed],
        "skipped": [c.value for c in result.skipped],
        "probes": rows,
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"synthetic alert {finding.id}")
        print(f"  delivered : {', '.join(summary['sent']) or 'none'}")
        print(f"  failed    : {', '.join(summary['failed']) or 'none'}")
        print(f"  skipped   : {', '.join(summary['skipped']) or 'none'}")
        for row in rows:
            print(f"  {row['channel']:10} {row['status']:20} {row['detail'][:70]}")

    return 0 if delivered and not result.failed else 2


if __name__ == "__main__":
    raise SystemExit(main())
