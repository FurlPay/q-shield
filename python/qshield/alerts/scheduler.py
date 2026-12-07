"""Q-SHIELD Security Scan Orchestrator: Integrates Existing Suites into Findings DB & Alerts."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

from ..benchmark_lab import aggregate_results_database
from ..cbom.scanner import scan_cryptographic_inventory
from ..regression_guard import check_regression
from .ci_summary import render_ci_summary, write_ci_summary
from .models import (
    EventKind,
    FindingRecord,
    FindingsDatabase,
    FindingStatus,
    Severity,
    utc_now_iso,
)
from .notifier import EmailAlertDispatcher, SmtpEmailConfig, load_alert_config

REPO_ROOT = Path(__file__).resolve().parents[3]


@dataclass
class CheckOutcome:
    name: str
    passed: bool
    category: str
    component: str
    severity_on_fail: Severity
    event_kind_on_fail: EventKind
    details: str


def probe_external_tools() -> dict[str, bool]:
    """Probes availability of external static/supply-chain/formal tools honestly without fabricating scans."""
    tools: dict[str, bool] = {}
    for cmd in (
        "cargo",
        "rustc",
        "lake",
        "elan",
        "osv-scanner",
        "trivy",
        "semgrep",
        "gitleaks",
        "syft",
        "grype",
    ):
        tools[cmd] = shutil.which(cmd) is not None

    for sub in ("audit", "deny", "fuzz"):
        proc = subprocess.run(
            ["cargo", sub, "--version"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        tools[f"cargo-{sub}"] = proc.returncode == 0
    return tools


def run_pii_secret_scan(repo_root: Path) -> CheckOutcome:
    skip_dirs = {".git", ".lake", "target", "__pycache__", ".pytest_cache"}
    user_dir_prefix = "C:" + "\\Users\\"
    home_prefix = "/ho" + "me/"
    priv_pem_a = "BEGIN " + "PRIVATE KEY"
    priv_pem_b = "BEGIN EC " + "PRIVATE KEY"
    forbidden = [user_dir_prefix, user_dir_prefix.lower(), priv_pem_a, priv_pem_b]
    user_name = Path.home().name
    if len(user_name) >= 3 and user_name not in {"runner", "docker", "root", "Administrator"}:
        forbidden.append(user_name)
        forbidden.append(home_prefix + user_name)

    exts = {".rs", ".py", ".cpp", ".h", ".c", ".lean", ".yml", ".yaml", ".md", ".json", ".toml", ".csv"}
    hits: list[str] = []
    scanned = 0
    for p in repo_root.rglob("*"):
        if any(part in skip_dirs for part in p.parts) or not p.is_file():
            continue
        if p.suffix.lower() not in exts:
            continue
        scanned += 1
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(pat in text for pat in forbidden):
            hits.append(p.relative_to(repo_root).as_posix())

    if hits:
        return CheckOutcome(
            name="pii_and_secret_scan",
            passed=False,
            category="secret-hygiene",
            component="repository-tree",
            severity_on_fail=Severity.HIGH,
            event_kind_on_fail=EventKind.CRYPTOGRAPHIC_REGRESSION,
            details=f"Detected {len(hits)} sensitive path/key pattern match(es): {', '.join(hits[:10])}",
        )
    return CheckOutcome(
        name="pii_and_secret_scan",
        passed=True,
        category="secret-hygiene",
        component="repository-tree",
        severity_on_fail=Severity.HIGH,
        event_kind_on_fail=EventKind.CRYPTOGRAPHIC_REGRESSION,
        details=f"Scanned {scanned} tracked/source files cleanly (0 hits).",
    )


def _run_subprocess_check(
    name: str,
    cmd: list[str],
    cwd: Path,
    category: str,
    component: str,
    severity_on_fail: Severity,
    event_kind_on_fail: EventKind,
    env: dict[str, str] | None = None,
) -> CheckOutcome:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            env=env,
            timeout=600,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return CheckOutcome(
            name=name,
            passed=False,
            category=category,
            component=component,
            severity_on_fail=severity_on_fail,
            event_kind_on_fail=EventKind.SCANNER_FAILURE,
            details=f"Failed executing {cmd[0]}: {exc}",
        )

    if proc.returncode != 0:
        tail = "\n".join((proc.stdout + "\n" + proc.stderr).strip().splitlines()[-15:])
        return CheckOutcome(
            name=name,
            passed=False,
            category=category,
            component=component,
            severity_on_fail=severity_on_fail,
            event_kind_on_fail=event_kind_on_fail,
            details=f"Exit code {proc.returncode} running {' '.join(cmd)}:\n{tail}",
        )
    return CheckOutcome(
        name=name,
        passed=True,
        category=category,
        component=component,
        severity_on_fail=severity_on_fail,
        event_kind_on_fail=event_kind_on_fail,
        details=f"Passed: {' '.join(cmd)}",
    )


def execute_security_scan(
    db: FindingsDatabase,
    repo_root: Path = REPO_ROOT,
    profile: str = "fast",
    strict_tools: bool = False,
    dispatch_alerts: bool = False,
    config: SmtpEmailConfig | None = None,
    summary_out: Path | None = None,
) -> dict[str, Any]:
    """Executes integrated Q-SHIELD checks, updates FindingsDatabase, and optionally dispatches emails."""
    started_at = utc_now_iso()
    scan_id = f"SCAN-{started_at.replace('-', '').replace(':', '')}"
    tools = probe_external_tools()
    outcomes: list[CheckOutcome] = []

    py_env = os.environ.copy()
    py_env["PYTHONPATH"] = str(repo_root / "python")

    # 1. PII / secret hygiene scan (always runs locally)
    outcomes.append(run_pii_secret_scan(repo_root))

    # 2. Benchmark & Welch t-test regression guard
    try:
        reg = check_regression(
            repo_root / "results" / "rust_benchmarks.json",
            repo_root / "results" / "benchmark_regressions" / "baseline_thresholds.json",
        )
        reg_ok = reg.get("status") == "PASS"
        outcomes.append(
            CheckOutcome(
                name="benchmark_welch_t_regression_guard",
                passed=reg_ok,
                category="side-channel-and-regression",
                component="qshield-bench",
                severity_on_fail=Severity.HIGH,
                event_kind_on_fail=EventKind.CRYPTOGRAPHIC_REGRESSION,
                details=json.dumps(reg),
            )
        )
    except Exception as exc:
        outcomes.append(
            CheckOutcome(
                name="benchmark_welch_t_regression_guard",
                passed=False,
                category="side-channel-and-regression",
                component="qshield-bench",
                severity_on_fail=Severity.HIGH,
                event_kind_on_fail=EventKind.SCANNER_FAILURE,
                details=f"Failed evaluating benchmark thresholds: {exc}",
            )
        )

    # 3c. OWASP CycloneDX 1.6 CBOM generation & NIST IR 8547 inventory readiness
    try:
        cbom_res = scan_cryptographic_inventory(repo_root=repo_root, record_findings=False)
        cbom_path = repo_root / "results" / "security" / "cbom-cyclonedx-1.6.json"
        cbom_path.parent.mkdir(parents=True, exist_ok=True)
        cbom_path.write_text(json.dumps(cbom_res["cbom"], indent=2) + "\n", encoding="utf-8")
        outcomes.append(
            CheckOutcome(
                name="cbom_cyclonedx_1_6_inventory",
                passed=True,
                category="cryptographic-inventory",
                component="python/qshield/cbom",
                severity_on_fail=Severity.MEDIUM,
                event_kind_on_fail=EventKind.SCANNER_FAILURE,
                details=json.dumps(cbom_res["summary"]),
            )
        )
    except Exception as exc:
        outcomes.append(
            CheckOutcome(
                name="cbom_cyclonedx_1_6_inventory",
                passed=False,
                category="cryptographic-inventory",
                component="python/qshield/cbom",
                severity_on_fail=Severity.MEDIUM,
                event_kind_on_fail=EventKind.SCANNER_FAILURE,
                details=str(exc),
            )
        )

    # 3. Lean <-> Python canonical serialization byte conformance
    outcomes.append(
        _run_subprocess_check(
            name="lean_conformance_verifier",
            cmd=[sys.executable, str(repo_root / "formal" / "lean_rust_conformance" / "verify_conformance.py")],
            cwd=repo_root,
            category="formal-verification",
            component="lean/QShield",
            severity_on_fail=Severity.CRITICAL,
            event_kind_on_fail=EventKind.FORMAL_VERIFICATION_FAILURE,
            env=py_env,
        )
    )

    # 3b. Supply-chain license, ban & source policy via cargo-deny (when installed + deny.toml exists)
    if tools.get("cargo-deny") and (repo_root / "deny.toml").exists():
        outcomes.append(
            _run_subprocess_check(
                name="cargo_deny_licenses_bans_sources",
                cmd=[
                    "cargo",
                    "deny",
                    "--offline",
                    "--manifest-path",
                    str(repo_root / "crates" / "Cargo.toml"),
                    "check",
                    "licenses",
                    "bans",
                    "sources",
                ],
                cwd=repo_root,
                category="supply-chain-policy",
                component="deny.toml",
                severity_on_fail=Severity.HIGH,
                event_kind_on_fail=EventKind.DEPENDENCY_CVE,
            )
        )

    if profile == "full":
        # 4. Rust workspace tests (--offline)
        outcomes.append(
            _run_subprocess_check(
                name="rust_workspace_tests",
                cmd=[
                    "cargo",
                    "test",
                    "--manifest-path",
                    str(repo_root / "crates" / "Cargo.toml"),
                    "--workspace",
                    "--offline",
                ],
                cwd=repo_root,
                category="cryptographic-implementation",
                component="crates/workspace",
                severity_on_fail=Severity.CRITICAL,
                event_kind_on_fail=EventKind.CRYPTOGRAPHIC_REGRESSION,
            )
        )

        # 5. Deterministic Rust fuzzers
        fuzz_report = repo_root / "results" / "fuzzing" / "rust_fuzz_report.json"
        outcomes.append(
            _run_subprocess_check(
                name="qshield_fuzz_5_targets",
                cmd=[
                    "cargo",
                    "run",
                    "--manifest-path",
                    str(repo_root / "crates" / "Cargo.toml"),
                    "--release",
                    "--offline",
                    "-p",
                    "qshield-fuzz",
                    "--",
                    "--seed",
                    "20261206",
                    "--iters",
                    "2000",
                    "--out",
                    str(fuzz_report),
                ],
                cwd=repo_root,
                category="fuzzing",
                component="qshield-fuzz",
                severity_on_fail=Severity.CRITICAL,
                event_kind_on_fail=EventKind.FUZZ_CRASH_REPRODUCED,
            )
        )

        # 6. Lean 4.35.0 lake build check
        if tools.get("elan") or tools.get("lake"):
            lean_cmd = (
                ["elan", "run", "leanprover/lean4:v4.35.0", "lake", "build"]
                if tools.get("elan")
                else ["lake", "build"]
            )
            outcomes.append(
                _run_subprocess_check(
                    name="lean_lake_build",
                    cmd=lean_cmd,
                    cwd=repo_root / "lean",
                    category="formal-verification",
                    component="lean/Audit.lean",
                    severity_on_fail=Severity.HIGH,
                    event_kind_on_fail=EventKind.FORMAL_VERIFICATION_FAILURE,
                )
            )
        else:
            outcomes.append(
                CheckOutcome(
                    name="lean_lake_build",
                    passed=False,
                    category="scanner-operations",
                    component="lean-toolchain",
                    severity_on_fail=Severity.MEDIUM,
                    event_kind_on_fail=EventKind.SCANNER_FAILURE,
                    details="Lean / elan toolchain missing on PATH; formal verification gate could not run.",
                )
            )

        # 7. Global results aggregation consistency
        try:
            lab = aggregate_results_database(repo_root)
            sorry_ok = lab.lean_sorry_count == 0 and lab.passes_n30_rule and lab.welch_t_all_passed
            outcomes.append(
                CheckOutcome(
                    name="global_results_db_consistency",
                    passed=sorry_ok,
                    category="formal-and-statistical-governance",
                    component="python/qshield/benchmark_lab.py",
                    severity_on_fail=Severity.HIGH,
                    event_kind_on_fail=EventKind.FORMAL_VERIFICATION_FAILURE,
                    details=(
                        f"verified_theorems={lab.lean_verified_theorems}, "
                        f"sorry={lab.lean_sorry_count}, min_samples={lab.min_sample_observed}, "
                        f"welch_t_all_passed={lab.welch_t_all_passed}"
                    ),
                )
            )
        except Exception as exc:
            outcomes.append(
                CheckOutcome(
                    name="global_results_db_consistency",
                    passed=False,
                    category="scanner-operations",
                    component="python/qshield/benchmark_lab.py",
                    severity_on_fail=Severity.HIGH,
                    event_kind_on_fail=EventKind.SCANNER_FAILURE,
                    details=str(exc),
                )
            )
    else:
        # Fast profile still validates existing Rust qshield-alerts tests offline
        outcomes.append(
            _run_subprocess_check(
                name="qshield_alerts_rust_tests",
                cmd=[
                    "cargo",
                    "test",
                    "--manifest-path",
                    str(repo_root / "crates" / "Cargo.toml"),
                    "-p",
                    "qshield-alerts",
                    "--offline",
                ],
                cwd=repo_root,
                category="security-notifications",
                component="crates/qshield-alerts",
                severity_on_fail=Severity.HIGH,
                event_kind_on_fail=EventKind.CRYPTOGRAPHIC_REGRESSION,
            )
        )

    # Optional strict external scanner visibility (never silently fail-open if strict_tools requested)
    if strict_tools:
        missing_external = [
            name for name in ("cargo-audit", "osv-scanner", "gitleaks") if not tools.get(name)
        ]
        if missing_external:
            outcomes.append(
                CheckOutcome(
                    name="external_scanner_availability",
                    passed=False,
                    category="scanner-operations",
                    component="supply-chain-scanners",
                    severity_on_fail=Severity.HIGH,
                    event_kind_on_fail=EventKind.SCANNER_FAILURE,
                    details=f"Strict tool gate enabled; missing external scanners: {', '.join(missing_external)}",
                )
            )

    cfg = config or load_alert_config(repo_root=repo_root)
    new_findings: list[FindingRecord] = []
    idx = 1
    for out in outcomes:
        if not out.passed:
            f = FindingRecord(
                id=f"QSHIELD-SCAN-{started_at[:10].replace('-', '')}-{idx:04d}",
                title=f"Verification failure in {out.name}",
                category=out.category,
                component=out.component,
                affected_version="workspace",
                severity=out.severity_on_fail,
                confidence=FindingStatus.CONFIRMED,
                cwe=[],
                cve=None,
                description=out.details,
                reproduction=f"Re-run `qshield scan --profile {profile}` to reproduce {out.name}.",
                evidence=[f"check={out.name}"],
                impact=f"Security/verification gate `{out.name}` reported failure.",
                remediation=f"Investigate `{out.component}` regression and verify fix with `qshield scan`.",
                regression_test=f"python -m qshield.cli scan --profile {profile}",
                verification_status="confirmed",
                authorization_scope="local-repository",
                discovered_at=started_at,
                verified_at=utc_now_iso(),
                event_kind=out.event_kind_on_fail,
            )
            db.upsert_finding(f, secrets_to_redact=cfg.secrets)
            new_findings.append(f)
            idx += 1

    completed_at = utc_now_iso()
    passed_count = sum(1 for o in outcomes if o.passed)
    failed_count = len(outcomes) - passed_count
    overall_status = "PASS" if failed_count == 0 else "FAIL"

    db.record_scan_run(
        scan_id=scan_id,
        started_at=started_at,
        completed_at=completed_at,
        overall_status=overall_status,
        checks_passed=passed_count,
        checks_failed=failed_count,
        findings_count=len(new_findings),
        tool_availability=tools,
    )

    deliveries = []
    if dispatch_alerts and new_findings:
        dispatcher = EmailAlertDispatcher(db=db, config=cfg)
        for f in new_findings:
            deliveries.append(dispatcher.process_finding(f).to_dict())

    summary_md = render_ci_summary(
        findings=db.list_findings(),
        deliveries=db.list_deliveries(limit=50),
        recipient_email=cfg.recipient,
        scan_info=db.latest_scan(),
        secrets_to_redact=cfg.secrets,
    )
    write_ci_summary(summary_md, summary_path=summary_out)

    return {
        "scan_id": scan_id,
        "profile": profile,
        "overall_status": overall_status,
        "checks_passed": passed_count,
        "checks_failed": failed_count,
        "outcomes": [
            {
                "name": o.name,
                "passed": o.passed,
                "category": o.category,
                "component": o.component,
                "details": o.details,
            }
            for o in outcomes
        ],
        "external_tool_availability": tools,
        "new_findings_recorded": len(new_findings),
        "dispatched_deliveries": deliveries,
    }
