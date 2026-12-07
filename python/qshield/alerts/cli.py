"""CLI commands for Q-SHIELD scanning, alert management, and daily/weekly digests."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from ..bitcoin_monitor.esplora import EsploraCrossCheckClient, EsploraUnavailableError
from ..bitcoin_monitor.rpc import BitcoinCoreRpcClient, BitcoinCoreRpcConfig, NodeUnavailableError
from ..bitcoin_monitor.tracker import BitcoinExposureTracker, ExposureThresholdPolicy
from ..cbom.scanner import scan_cryptographic_inventory
from .ci_summary import render_ci_summary, write_ci_summary
from .models import DeliveryStatus, FindingsDatabase, FindingStatus, Severity
from .notifier import EmailAlertDispatcher, load_alert_config
from .scheduler import execute_security_scan

REPO_ROOT = Path(__file__).resolve().parents[3]


def default_db(
    db_path: Path | None = None,
    findings_jsonl: Path | None = None,
    delivery_jsonl: Path | None = None,
) -> FindingsDatabase:
    sec_dir = REPO_ROOT / "results" / "security"
    return FindingsDatabase(
        db_path=db_path or (sec_dir / "findings.db"),
        findings_jsonl_path=findings_jsonl or (sec_dir / "findings.jsonl"),
        delivery_jsonl_path=delivery_jsonl or (sec_dir / "notification_delivery.jsonl"),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qshield",
        description="FurlPay Q-SHIELD Security Scanner & SMTP Email Notification CLI",
    )
    parser.add_argument("--db", type=Path, default=None, help="Path to SQLite findings DB")
    parser.add_argument("--findings-jsonl", type=Path, default=None, help="Path to findings.jsonl")
    parser.add_argument("--delivery-jsonl", type=Path, default=None, help="Path to notification_delivery.jsonl")
    parser.add_argument("--config", type=Path, default=None, help="Path to config/alerts.toml")

    sub = parser.add_subparsers(dest="command")

    # qshield scan
    p_scan = sub.add_parser("scan", help="Run Q-SHIELD verification scan and update findings DB")
    p_scan.add_argument("--profile", choices=["fast", "full"], default="fast")
    p_scan.add_argument("--strict-tools", action="store_true", help="Alert if external scanners (osv-scanner/cargo-audit/gitleaks) are missing")
    p_scan.add_argument("--dispatch", action="store_true", help="Immediately dispatch email alerts for confirmed failures")
    p_scan.add_argument("--summary-out", type=Path, default=None, help="Optional Markdown file path for CI summary")

    # qshield alerts ...
    p_alerts = sub.add_parser("alerts", help="Manage findings, delivery tests, dispatch, and acknowledgements")
    alerts_sub = p_alerts.add_subparsers(dest="alerts_cmd", required=True)

    p_test = alerts_sub.add_parser("test", help="Test SMTP email delivery and CI job summary generation")
    p_test.add_argument("--channel", choices=["email", "ci_summary"], default="email")
    p_test.add_argument("--all", action="store_true", help="Test both email and CI summary")
    p_test.add_argument("--summary-out", type=Path, default=None)

    p_dispatch = alerts_sub.add_parser("dispatch", help="Validate and dispatch eligible alerts via SMTP email")
    p_dispatch.add_argument("--input", type=Path, default=None, help="Optional findings.jsonl path to ingest first")
    p_dispatch.add_argument("--summary-out", type=Path, default=None, help="Optional CI summary Markdown path")
    p_dispatch.add_argument("--fail-on-critical", action="store_true", help="Exit non-zero if confirmed open critical finding exists")

    p_list = alerts_sub.add_parser("list", help="List persisted security findings")
    p_list.add_argument("--json", action="store_true")

    p_dlog = alerts_sub.add_parser("delivery-log", help="View alert delivery history")
    p_dlog.add_argument("--limit", type=int, default=50)
    p_dlog.add_argument("--json", action="store_true")

    p_ack = alerts_sub.add_parser("acknowledge", help="Acknowledge a finding ID to suppress duplicate reminders")
    p_ack.add_argument("finding_id", help="Finding ID, e.g. QSHIELD-2026-0001")
    p_ack.add_argument("--by", default="operator", help="Operator identity recording acknowledgement")

    # qshield report ...
    p_rep = sub.add_parser("report", help="Generate daily or weekly security reports")
    rep_sub = p_rep.add_subparsers(dest="report_period", required=True)
    for period in ("daily", "weekly"):
        p_per = rep_sub.add_parser(period, help=f"Generate {period} consolidated security digest")
        p_per.add_argument("--send-email", action="store_true", help="Email digest via configured SMTP transport")

    # qshield bitcoin ...
    p_btc = sub.add_parser("bitcoin", help="Bitcoin quantum exposure monitoring (RPC / ZMQ / UTXO tracker)")
    btc_sub = p_btc.add_subparsers(dest="btc_cmd", required=True)

    btc_sub.add_parser("status", help="Probe Bitcoin Core RPC & optional Esplora cross-check availability")

    p_btc_scan = btc_sub.add_parser("scan-blocks", help="Scan Bitcoin blocks from RPC or JSON fixture into UTXO exposure tracker")
    p_btc_scan.add_argument("--start-height", type=int, default=0)
    p_btc_scan.add_argument("--end-height", type=int, default=0)
    p_btc_scan.add_argument("--blocks-file", type=Path, default=None, help="Optional JSON file containing array of blocks (for isolated/fixture testing)")
    p_btc_scan.add_argument("--large-threshold-sats", type=int, default=10_000_000_000)
    p_btc_scan.add_argument("--material-delta-sats", type=int, default=50_000_000_000)
    p_btc_scan.add_argument("--network-label", default="bitcoin-regtest")
    p_btc_scan.add_argument("--dispatch", action="store_true", help="Dispatch new verified exposure findings via SMTP email")
    p_btc_scan.add_argument("--summary-out", type=Path, default=None)

    btc_sub.add_parser("exposure-summary", help="Print active UTXO quantum exposure totals & tip block height")

    # qshield cbom ...
    p_cbom = sub.add_parser("cbom", help="Cryptographic inventory (OWASP CycloneDX 1.6 CBOM) & NIST IR 8547 PQC readiness")
    cbom_sub = p_cbom.add_subparsers(dest="cbom_cmd", required=True)
    p_cbom_scan = cbom_sub.add_parser("scan", help="Scan workspace or multi-chain service manifest into CycloneDX 1.6 CBOM JSON")
    p_cbom_scan.add_argument("--manifest", type=Path, default=None, help="Optional JSON service/multi-chain cryptographic manifest")
    p_cbom_scan.add_argument("--out", type=Path, default=None, help="Output path for CycloneDX 1.6 CBOM JSON")
    p_cbom_scan.add_argument("--record-findings", action="store_true", help="Record NIST IR 8547 migration findings into findings.db")
    p_cbom_scan.add_argument("--dispatch", action="store_true", help="Evaluate new CBOM findings against email alert policy")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    db = default_db(args.db, args.findings_jsonl, args.delivery_jsonl)
    cfg = load_alert_config(config_path=args.config, repo_root=REPO_ROOT)

    if args.command == "scan":
        result = execute_security_scan(
            db=db,
            repo_root=REPO_ROOT,
            profile=args.profile,
            strict_tools=args.strict_tools,
            dispatch_alerts=args.dispatch,
            config=cfg,
            summary_out=args.summary_out,
        )
        print(json.dumps(result, indent=2))
        return 0 if result["overall_status"] == "PASS" else 1

    if args.command == "alerts":
        dispatcher = EmailAlertDispatcher(db=db, config=cfg)

        if args.alerts_cmd == "test":
            out: dict[str, object] = {}
            ok = True
            if args.all or args.channel == "email":
                dlv = dispatcher.send_test_email()
                out["email"] = dlv.to_dict()
                if dlv.status == DeliveryStatus.FAILED:
                    ok = False
            if args.all or args.channel == "ci_summary":
                md = render_ci_summary(
                    findings=db.list_findings(),
                    deliveries=db.list_deliveries(limit=25),
                    recipient_email=cfg.recipient,
                    scan_info=db.latest_scan(),
                    secrets_to_redact=cfg.secrets,
                )
                written = write_ci_summary(md, summary_path=args.summary_out)
                out["ci_summary"] = {
                    "written_to": str(written) if written else None,
                    "preview_chars": len(md),
                }
            print(json.dumps(out, indent=2))
            return 0 if ok else 1

        if args.alerts_cmd == "dispatch":
            input_path = args.input or db.findings_jsonl_path
            results = dispatcher.dispatch_all(input_jsonl=input_path)
            md = render_ci_summary(
                findings=db.list_findings(),
                deliveries=db.list_deliveries(limit=50),
                recipient_email=cfg.recipient,
                scan_info=db.latest_scan(),
                secrets_to_redact=cfg.secrets,
            )
            written = write_ci_summary(md, summary_path=args.summary_out)
            payload = {
                "dispatched_count": len(results),
                "deliveries": [r.to_dict() for r in results],
                "summary_path": str(written) if written else None,
            }
            print(json.dumps(payload, indent=2))

            has_failed = any(r.status == DeliveryStatus.FAILED for r in results)
            has_open_crit = args.fail_on_critical and any(
                Severity(f.severity) == Severity.CRITICAL
                and FindingStatus(f.confidence).is_confirmed_alert_eligible
                and not f.acknowledged
                for f in db.list_findings()
            )
            return 1 if (has_failed or has_open_crit) else 0

        if args.alerts_cmd == "list":
            findings = [f.to_dict() for f in db.list_findings()]
            if args.json:
                print(json.dumps(findings, indent=2))
            elif not findings:
                print("No security findings recorded.")
            else:
                for f in findings:
                    print(
                        f"{f['id']} | {f['severity']} | {f['confidence']} | ack={f['acknowledged']} | "
                        f"{f['component']} | {f['title']}"
                    )
            return 0

        if args.alerts_cmd == "delivery-log":
            rows = db.list_deliveries(limit=args.limit)
            if args.json:
                print(json.dumps(rows, indent=2))
            elif not rows:
                print("No notification deliveries recorded.")
            else:
                for r in rows:
                    print(
                        f"{r['created_at']} | {r['delivery_id']} | {r['finding_id']} | "
                        f"{r['action']} | {r['status']} | attempts={r['attempt_count']} | {r['recipient_masked']}"
                    )
            return 0

        if args.alerts_cmd == "acknowledge":
            ok = db.acknowledge_finding(args.finding_id, actor=args.by)
            print(json.dumps({"finding_id": args.finding_id, "acknowledged": ok, "by": args.by}, indent=2))
            return 0 if ok else 1

    if args.command == "report":
        dispatcher = EmailAlertDispatcher(db=db, config=cfg)
        digest_text = dispatcher.build_digest_text(args.report_period)
        print(digest_text)
        if args.send_email:
            dlv = dispatcher.send_digest_email(args.report_period)
            print(json.dumps(dlv.to_dict(), indent=2))
            return 0 if dlv.status != DeliveryStatus.FAILED else 1
        return 0

    if args.command == "bitcoin":
        tracker = BitcoinExposureTracker(db=db)
        if args.btc_cmd == "status":
            rpc_cfg = BitcoinCoreRpcConfig.from_env()
            rpc_status: dict[str, object] = {"configured": rpc_cfg.is_configured, "reachable": False, "status": "BLOCKED"}
            if rpc_cfg.is_configured:
                try:
                    info = BitcoinCoreRpcClient(rpc_cfg).get_blockchain_info()
                    rpc_status = {
                        "configured": True,
                        "reachable": True,
                        "status": "CONNECTED",
                        "chain": info.get("chain"),
                        "blocks": info.get("blocks"),
                    }
                except NodeUnavailableError as exc:
                    rpc_status["error"] = str(exc)
            esplora = EsploraCrossCheckClient()
            esplora_status: dict[str, object] = {"configured": esplora.is_configured, "reachable": False}
            if esplora.is_configured:
                try:
                    esplora_status["tip_height"] = esplora.get_tip_height()
                    esplora_status["reachable"] = True
                except EsploraUnavailableError as exc:
                    esplora_status["error"] = str(exc)
            print(json.dumps({
                "bitcoin_core_rpc": rpc_status,
                "secondary_esplora": esplora_status,
                "exposure_summary": tracker.exposure_summary(),
            }, indent=2))
            return 0

        if args.btc_cmd == "scan-blocks":
            policy = ExposureThresholdPolicy(
                network_label=args.network_label,
                large_utxo_threshold_sats=args.large_threshold_sats,
                material_exposure_delta_sats=args.material_delta_sats,
            )
            tracker = BitcoinExposureTracker(db=db, policy=policy)
            findings = []
            if args.blocks_file is not None:
                blocks = json.loads(args.blocks_file.read_text(encoding="utf-8"))
                for blk in blocks:
                    findings.extend(tracker.process_block(blk))
            else:
                rpc_cfg = BitcoinCoreRpcConfig.from_env()
                rpc = BitcoinCoreRpcClient(rpc_cfg)
                try:
                    findings.extend(tracker.sync_from_rpc(rpc, args.start_height, args.end_height))
                except NodeUnavailableError as exc:
                    print(json.dumps({"status": "BLOCKED", "error": str(exc)}, indent=2))
                    return 1
            deliveries = []
            if args.dispatch and findings:
                dispatcher = EmailAlertDispatcher(db=db, config=cfg)
                for f in findings:
                    deliveries.append(dispatcher.process_finding(f).to_dict())
            md = render_ci_summary(
                findings=db.list_findings(),
                deliveries=db.list_deliveries(limit=50),
                recipient_email=cfg.recipient,
                scan_info=db.latest_scan(),
                secrets_to_redact=cfg.secrets,
            )
            write_ci_summary(md, summary_path=args.summary_out)
            print(json.dumps({
                "status": "PASS",
                "findings_recorded": len(findings),
                "deliveries": deliveries,
                "exposure_summary": tracker.exposure_summary(),
            }, indent=2))
            return 0

        if args.btc_cmd == "exposure-summary":
            print(json.dumps(tracker.exposure_summary(), indent=2))
            return 0

    if args.command == "cbom":
        if args.cbom_cmd == "scan":
            res = scan_cryptographic_inventory(
                repo_root=REPO_ROOT,
                service_manifest=args.manifest,
                db=db,
                record_findings=args.record_findings,
            )
            out_path = args.out or (REPO_ROOT / "results" / "security" / "cbom-cyclonedx-1.6.json")
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(res["cbom"], indent=2) + "\n", encoding="utf-8")
            deliveries = []
            if args.dispatch and args.record_findings and res["findings_created"]:
                dispatcher = EmailAlertDispatcher(db=db, config=cfg)
                for rec_dict in res["findings_created"]:
                    from .models import FindingRecord
                    deliveries.append(dispatcher.process_finding(FindingRecord.from_dict(rec_dict)).to_dict())
            print(json.dumps({
                "cbom_path": out_path.relative_to(REPO_ROOT).as_posix() if out_path.is_relative_to(REPO_ROOT) else str(out_path),
                "summary": res["summary"],
                "findings_recorded": len(res["findings_created"]),
                "deliveries": deliveries,
            }, indent=2))
            return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
