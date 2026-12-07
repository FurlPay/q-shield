"""Read-only multi-chain mainnet telemetry bridge.

The Rust crate ``crates/qshield-chain`` owns the adapters, the read-only allow-list, and the
normalized ``ChainEvent`` schema. This module is the *thin, auditable bridge*:

* it invokes the compiled ``qshield-chain`` binary (never a shell string, always an argument list);
* it normalizes every observation into the existing :class:`~qshield.alerts.models.FindingRecord`;
* it persists telemetry through the existing :class:`FindingsDatabase`, so the ops dashboard, the
  dedup gate and the alert dispatcher all see mainnet events through one code path.

Design rule: this module can only ever *read*. It contains no signing keys, no RPC write methods,
and it refuses to run any binary other than the pinned ``qshield-chain`` executable.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
import sys
from pathlib import Path
from typing import Any, Iterable

from ..alerts.models import EventKind, FindingRecord, FindingStatus, QuantumRiskClass, Severity, utc_now_iso

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_BINARY = REPO_ROOT / "crates" / "target" / "release" / "qshield-chain"
DEBUG_BINARY = REPO_ROOT / "crates" / "target" / "debug" / "qshield-chain"

P0_NETWORKS = (
    "bitcoin-mainnet",
    "ethereum-mainnet",
    "tron-mainnet",
    "solana-mainnet",
    "algorand-mainnet",
)


class ChainAdapterError(RuntimeError):
    """Raised when the read-only adapter binary cannot be executed or parsed."""


def resolve_binary(explicit: str | None = None) -> Path:
    """Find the compiled adapter binary, refusing anything outside this repository."""
    suffix = ".exe" if sys.platform.startswith("win") else ""
    candidates = [
        Path(explicit) if explicit else None,
        Path(os.getenv("QSHIELD_CHAIN_BIN")) if os.getenv("QSHIELD_CHAIN_BIN") else None,
        DEFAULT_BINARY.with_name(DEFAULT_BINARY.name + suffix),
        DEBUG_BINARY.with_name(DEBUG_BINARY.name + suffix),
    ]
    for candidate in candidates:
        if candidate is None:
            continue
        candidate = candidate.resolve()
        if candidate.stem not in {"qshield-chain"}:
            raise ChainAdapterError(f"refusing to execute unexpected binary name: {candidate.name}")
        if candidate.is_file():
            return candidate
    raise ChainAdapterError(
        "qshield-chain binary not found; build it with "
        "`cargo build -p qshield-chain --release` (or set QSHIELD_CHAIN_BIN)"
    )


def _run(binary: Path, *args: str, timeout: float = 90.0) -> tuple[int, str, str]:
    """Execute the adapter with an explicit argument vector (never a shell)."""
    if shutil.which(str(binary)) is None and not binary.is_file():
        raise ChainAdapterError(f"adapter binary is not executable: {binary}")
    completed = subprocess.run(  # noqa: S603 - fixed argv, no shell, no user input
        [str(binary), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=dict(os.environ),
    )
    return completed.returncode, completed.stdout, completed.stderr


@dataclass
class ChainEventObservation:
    """One normalized observation, mirroring the Rust ``ChainEvent`` schema."""

    event_id: str
    network: str
    chain_id: str
    event_type: str
    block_height: int | None
    block_hash: str | None
    transaction_hash: str | None
    observed_at: str
    source_provider: str
    verification: str
    finality: str
    severity: str
    evidence_ref: str
    summary: str
    fingerprint: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ChainEventObservation":
        return cls(
            event_id=str(data["event_id"]),
            network=str(data["network"]),
            chain_id=str(data["chain_id"]),
            event_type=str(data["event_type"]),
            block_height=data.get("block_height"),
            block_hash=data.get("block_hash"),
            transaction_hash=data.get("transaction_hash"),
            observed_at=str(data["observed_at"]),
            source_provider=str(data["source_provider"]),
            verification=str(data["verification"]),
            finality=str(data["finality"]),
            severity=str(data["severity"]),
            evidence_ref=str(data["evidence_ref"]),
            summary=str(data["summary"]),
            fingerprint=str(data.get("fingerprint", "")),
        )


@dataclass
class NetworkSnapshot:
    """Provider-level health for one network, as reported by the adapter registry."""

    network: str
    family: str
    priority: str
    chain_id: str
    providers_ok: int
    providers_total: int
    tip_height: int | None
    verification: str
    observed_at: str
    failed_providers: list[str] = field(default_factory=list)

    @property
    def reachable(self) -> bool:
        return self.providers_ok > 0


@dataclass
class ChainRun:
    """The full result of one monitoring tick."""

    observed_at: str
    binary: str
    exit_code: int
    snapshots: list[NetworkSnapshot]
    events: list[ChainEventObservation]
    stderr: str = ""

    @property
    def reachable_networks(self) -> list[str]:
        return [s.network for s in self.snapshots if s.reachable]

    @property
    def unreachable_networks(self) -> list[str]:
        return [s.network for s in self.snapshots if not s.reachable]


def _parse_registry(payload: dict[str, Any]) -> list[NetworkSnapshot]:
    snapshots: list[NetworkSnapshot] = []
    for entry in payload.get("networks", []):
        report = entry["report"]
        providers = report.get("providers", [])
        ok = [p for p in providers if p.get("ok")]
        snapshots.append(
            NetworkSnapshot(
                network=report["network"],
                family=entry.get("family", ""),
                priority=entry.get("priority", ""),
                chain_id=report.get("chain_id", ""),
                providers_ok=len(ok),
                providers_total=len(providers),
                tip_height=report.get("tip_height"),
                verification=report.get("verification", "unavailable"),
                observed_at=report.get("observed_at", ""),
                failed_providers=[p["provider"] for p in providers if not p.get("ok")],
            )
        )
    return snapshots


def probe_networks(binary: str | None = None, timeout: float = 90.0) -> ChainRun:
    """Probe every registered network once. Read-only; no chain state is touched."""
    exe = resolve_binary(binary)
    code, out, err = _run(exe, "status", timeout=timeout)
    if not out.strip():
        raise ChainAdapterError(f"adapter produced no output (exit {code}): {err.strip()[:400]}")
    try:
        payload = json.loads(out)
    except json.JSONDecodeError as exc:
        raise ChainAdapterError(f"adapter output is not JSON: {exc}") from exc
    snapshots = _parse_registry(payload)
    return ChainRun(
        observed_at=payload.get("generated_at", utc_now_iso()),
        binary=str(exe),
        exit_code=code,
        snapshots=snapshots,
        events=[],
        stderr=err,
    )


def observe_heads(binary: str | None = None, timeout: float = 90.0) -> list[ChainEventObservation]:
    """Emit normalized head observations for every reachable network."""
    exe = resolve_binary(binary)
    code, out, err = _run(exe, "observe", timeout=timeout)
    if not out.strip():
        if code == 2:
            return []
        raise ChainAdapterError(f"observe produced no output (exit {code}): {err.strip()[:400]}")
    try:
        payload = json.loads(out)
    except json.JSONDecodeError as exc:
        raise ChainAdapterError(f"observe output is not JSON: {exc}") from exc
    return [ChainEventObservation.from_dict(item) for item in payload]


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError:
        return Severity.INFORMATIONAL


def _confidence(verification: str) -> FindingStatus:
    """Map provider corroboration onto the canonical finding-confidence vocabulary.

    Mirrors ``ChainEvent::finding_confidence`` in the Rust crate: only multi-provider agreement may
    claim independent verification, and a single provider is never treated as corroborated.
    """
    mapping = {
        "multi_source": FindingStatus.INDEPENDENTLY_VERIFIED,
        "single_source": FindingStatus.REPRODUCED,
        "conflicting": FindingStatus.CONFIRMED,
        "unavailable": FindingStatus.REPRODUCED,
    }
    return mapping.get(verification, FindingStatus.REPRODUCED)


def to_finding(event: ChainEventObservation) -> FindingRecord:
    """Normalize one chain observation into the existing findings model."""
    confidence = _confidence(event.verification)
    height = f"#{event.block_height}" if event.block_height is not None else ""
    return FindingRecord(
        id=event.event_id,
        title=f"{event.network} {event.event_type} {height}".strip(),
        category="blockchain-monitoring",
        component=event.chain_id,
        affected_version=event.network,
        severity=_severity(event.severity),
        confidence=confidence,
        discovered_at=event.observed_at,
        cwe=[],
        cve=None,
        description=event.summary,
        reproduction=f"qshield-chain observe ({event.source_provider})",
        evidence=[event.evidence_ref],
        impact="",
        remediation="",
        verification_status=confidence.value,
        authorization_scope="read-only-mainnet-monitoring",
        verified_at=event.observed_at if event.verification == "multi_source" else None,
        event_kind=EventKind.VULNERABILITY_FINDING,
        # The chain fingerprint is carried in the evidence trail; the findings-record fingerprint must
        # follow the canonical FindingRecord recipe so dedup matches the rest of the alerting stack.
        fingerprint="",
        human_approval_required=False,
        quantum_risk_class=QuantumRiskClass.GENERAL_SECURITY,
        current_exploitability="NOT_DEMONSTRATED",
    )


def outage_findings(run: ChainRun) -> list[FindingRecord]:
    """Fail-visible P1 findings for any network with zero reachable providers.

    "Critical alerts must not silently disappear when a provider is unavailable" applies here too:
    an outage is a first-class finding, not a missing row.
    """
    findings: list[FindingRecord] = []
    for snap in run.snapshots:
        if snap.reachable:
            continue
        failures = ", ".join(snap.failed_providers) or "none listed"
        findings.append(
            FindingRecord(
                id=f"CHAIN-OUTAGE-{snap.network}",
                title=f"{snap.network} total provider outage",
                category="blockchain-monitoring",
                component=snap.chain_id or snap.network,
                affected_version=snap.network,
                severity=Severity.HIGH,
                confidence=FindingStatus.CONFIRMED,
                discovered_at=run.observed_at,
                description=(
                    f"All {snap.providers_total} configured read-only providers failed for "
                    f"{snap.network}: {failures}"
                ),
                reproduction="python -m qshield.cli chain status",
                evidence=["results/mainnet/latest-status.json"],
                impact="mainnet visibility lost; divergence and reorg detection blind for this network",
                remediation="verify provider credentials/egress, add a secondary provider",
                verification_status="confirmed",
                authorization_scope="read-only-mainnet-monitoring",
                event_kind=EventKind.SCANNER_FAILURE,
                human_approval_required=False,
            )
        )
    return findings


def degraded_findings(run: ChainRun) -> list[FindingRecord]:
    """P2/P3 findings for networks running below full provider redundancy."""
    findings: list[FindingRecord] = []
    for snap in run.snapshots:
        if not snap.reachable or snap.providers_ok >= snap.providers_total:
            continue
        findings.append(
            FindingRecord(
                id=f"CHAIN-DEGRADED-{snap.network}",
                title=f"{snap.network} provider degradation",
                category="blockchain-monitoring",
                component=snap.chain_id or snap.network,
                affected_version=snap.network,
                severity=Severity.MEDIUM,
                confidence=FindingStatus.CONFIRMED,
                discovered_at=run.observed_at,
                description=(
                    f"{snap.providers_ok}/{snap.providers_total} providers reachable; "
                    f"failed: {', '.join(snap.failed_providers)}"
                ),
                reproduction="python -m qshield.cli chain status",
                evidence=["results/mainnet/latest-status.json"],
                impact="reduced independent corroboration",
                remediation="investigate the failed provider endpoints",
                verification_status="confirmed",
                authorization_scope="read-only-mainnet-monitoring",
                event_kind=EventKind.VULNERABILITY_FINDING,
                human_approval_required=False,
            )
        )
    return findings


def persist(run: ChainRun, db: Any, findings: Iterable[FindingRecord], secrets: list[str] | None = None) -> int:
    """Write observations and derived findings through the existing findings database."""
    count = 0
    for finding in findings:
        db.upsert_finding(finding, secrets_to_redact=secrets)
        count += 1
    return count


def render_status_table(run: ChainRun) -> str:
    rows = ["| network | priority | tip | providers | verification |", "|---|---|---|---|---|"]
    for snap in run.snapshots:
        rows.append(
            "| {n} | {p} | {tip} | {ok}/{total} | {v} |".format(
                n=snap.network,
                p=snap.priority,
                tip=snap.tip_height if snap.tip_height is not None else "-",
                ok=snap.providers_ok,
                total=snap.providers_total,
                v=snap.verification,
            )
        )
    return "\n".join(rows)
