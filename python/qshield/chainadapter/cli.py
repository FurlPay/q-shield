"""Operations CLI for read-only multi-chain mainnet monitoring.

Subcommands (all read-only):

* ``status``   - probe every network, print the provider table, exit 2 on any P0 outage
* ``profile``  - declared cipher dependencies for one network
* ``ingest``   - probe + normalize + persist observations and derived findings
* ``incidents``- list open monitoring incidents from the findings database
* ``verify``   - per-network pass/fail gate used by CI
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ..alerts.models import FindingsDatabase
from . import (
    ChainAdapterError,
    degraded_findings,
    observe_heads,
    outage_findings,
    persist,
    probe_networks,
    render_status_table,
    resolve_binary,
    to_finding,
)


def _db(args: argparse.Namespace) -> FindingsDatabase:
    """Open the shared findings database plus its JSONL mirrors."""
    db_path = Path(args.db)
    return FindingsDatabase(
        db_path=db_path,
        findings_jsonl_path=db_path.with_name("findings.jsonl"),
        delivery_jsonl_path=db_path.with_name("notification_delivery.jsonl"),
    )


def cmd_status(args: argparse.Namespace) -> int:
    run = probe_networks(binary=args.binary)
    if args.json:
        payload = {
            "observed_at": run.observed_at,
            "exit_code": run.exit_code,
            "networks": [s.__dict__ for s in run.snapshots],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(render_status_table(run))
    outages = run.unreachable_networks
    if outages:
        print(f"OUTAGE: {len(outages)} network(s) unreachable: {', '.join(outages)}", file=sys.stderr)
        return 2
    return 0


def cmd_profile(args: argparse.Namespace) -> int:
    exe = resolve_binary(args.binary)
    import subprocess

    completed = subprocess.run(
        [str(exe), "profile", args.network], capture_output=True, text=True, check=False
    )
    sys.stdout.write(completed.stdout)
    sys.stderr.write(completed.stderr)
    return completed.returncode


def cmd_ingest(args: argparse.Namespace) -> int:
    run = probe_networks(binary=args.binary)
    events = observe_heads(binary=args.binary)
    findings = [to_finding(e) for e in events]
    findings.extend(outage_findings(run))
    findings.extend(degraded_findings(run))
    db = _db(args)
    written = persist(run, db, findings)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "latest-status.json").write_text(
        json.dumps(
            {"observed_at": run.observed_at, "networks": [s.__dict__ for s in run.snapshots]},
            indent=2,
        ),
        encoding="utf-8",
    )
    (out_dir / "latest-events.json").write_text(
        json.dumps([e.__dict__ for e in events], indent=2), encoding="utf-8"
    )
    print(
        f"ingested {len(events)} observations and {written} findings at {run.observed_at} "
        f"({len(run.reachable_networks)}/{len(run.snapshots)} networks reachable)"
    )
    notify = []
    if not args.no_notify:
        from ..alerts.multichannel import route_finding

        for finding in outage_findings(run) + degraded_findings(run):
            routed = route_finding(finding)
            for record in routed.records:
                db.record_delivery(record)
            notify.append(
                {
                    "finding_id": finding.id,
                    "sent": [c.value for c in routed.sent],
                    "failed": [c.value for c in routed.failed],
                }
            )
        for item in notify:
            if item["failed"]:
                print(
                    f"alert {item['finding_id']} failed on: {', '.join(item['failed'])}",
                    file=sys.stderr,
                )
    if args.fail_on_outage and run.unreachable_networks:
        print(f"OUTAGE: {', '.join(run.unreachable_networks)}", file=sys.stderr)
        return 2
    return 0


def cmd_incidents(args: argparse.Namespace) -> int:
    db = _db(args)
    rows = [f for f in db.list_findings() if getattr(f, "category", "") == "blockchain-monitoring"]
    if args.json:
        print(json.dumps([r.to_dict() for r in rows], indent=2, default=str))
        return 0
    if not rows:
        print("no monitoring incidents recorded")
        return 0
    print(f"{len(rows)} monitoring incident(s):")
    for row in rows:
        print(
            "  {sev:13} {net:20} {title}  ack={ack}".format(
                sev=str(getattr(row.severity, "value", row.severity)),
                net=str(row.affected_version),
                title=row.title,
                ack=row.acknowledged,
            )
        )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """CI gate: every required network must have at least one live provider."""
    run = probe_networks(binary=args.binary)
    failures = []
    for snap in run.snapshots:
        ok = snap.reachable
        print(f"{snap.network:22} {'PASS' if ok else 'FAIL'}  tip={snap.tip_height} providers={snap.providers_ok}/{snap.providers_total}")
        if not ok:
            failures.append(snap.network)
    if failures:
        print(f"unreachable: {', '.join(failures)}", file=sys.stderr)
        return 2
    print("all registered mainnets are reachable (read-only)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="qshield chain", description=__doc__)
    parser.add_argument("--db", default="results/security/findings.db")
    parser.add_argument("--binary", default=None)
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status")
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=cmd_status)

    p_profile = sub.add_parser("profile")
    p_profile.add_argument("network")
    p_profile.set_defaults(func=cmd_profile)

    p_ingest = sub.add_parser("ingest")
    p_ingest.add_argument("--out", default="results/mainnet")
    p_ingest.add_argument("--fail-on-outage", action="store_true")
    p_ingest.add_argument("--no-notify", action="store_true", help="record findings without paging")
    p_ingest.set_defaults(func=cmd_ingest)

    p_inc = sub.add_parser("incidents")
    p_inc.add_argument("--json", action="store_true")
    p_inc.set_defaults(func=cmd_incidents)

    p_verify = sub.add_parser("verify")
    p_verify.set_defaults(func=cmd_verify)

    p_alert = sub.add_parser("test-alert", help="send a synthetic alert through every channel")
    p_alert.add_argument("--json", action="store_true")
    p_alert.add_argument("--dry-run", action="store_true")
    p_alert.set_defaults(func=lambda a: __import__("qshield.chainadapter.alerttest", fromlist=["main"]).main(
        [x for x in ([] if not a.json else ["--json"]) + ([] if not a.dry_run else ["--dry-run"])]
    ))

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ChainAdapterError as exc:
        print(f"chain adapter error: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
