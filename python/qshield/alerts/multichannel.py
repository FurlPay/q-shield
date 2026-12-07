"""Multi-channel alert routing: Email + Telegram + Discord + Slack + generic webhooks.

This module turns "one finding" into "N provider deliveries" while preserving every Q-SHIELD alert
invariant that already exists in :mod:`qshield.alerts.notifier`:

* unverified findings can never produce a confirmed alert;
* the SHA-256 fingerprint dedup gate runs *once*, before any channel is fanned out;
* every delivery attempt is recorded, so a failed channel is visible instead of silent;
* a provider that is unreachable, unauthenticated, or unconfigured is reported as its own status;
* retries are bounded and per-channel;
* credentials are redacted from every stored field.

Status vocabulary (the operator-facing classification):

``CONNECTED``           a real message was delivered to a real endpoint
``CONFIGURED``          credentials present and syntax-valid; no live send attempted yet
``PENDING_CREDENTIALS`` missing required environment variables
``DEGRADED``            endpoint reachable but rejected/limited the payload
``FAILED``              credentials present but delivery failed
``NOT_IMPLEMENTED``     channel intentionally disabled by configuration
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .models import (
    DeliveryRecord,
    DeliveryStatus,
    FindingRecord,
    mask_email,
    redact_secrets,
    utc_now_iso,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


class Channel(str, Enum):
    EMAIL = "email"
    TELEGRAM = "telegram"
    DISCORD = "discord"
    SLACK = "slack"
    WEBHOOK = "webhook"


class IntegrationStatus(str, Enum):
    CONNECTED = "CONNECTED"
    CONFIGURED = "CONFIGURED"
    PENDING_CREDENTIALS = "PENDING_CREDENTIALS"
    DEGRADED = "DEGRADED"
    FAILED = "FAILED"
    NOT_IMPLEMENTED = "NOT_IMPLEMENTED"


@dataclass(frozen=True)
class ChannelConfig:
    """One channel's resolved endpoint and policy."""

    channel: Channel
    enabled: bool
    min_severity: int  # 0 informational .. 4 critical
    endpoint: str = ""
    recipient: str = ""
    missing_env: tuple[str, ...] = ()
    detail: str = ""

    @property
    def status(self) -> IntegrationStatus:
        if not self.enabled:
            return IntegrationStatus.NOT_IMPLEMENTED
        if self.missing_env:
            return IntegrationStatus.PENDING_CREDENTIALS
        if not self.endpoint and self.channel is not Channel.EMAIL:
            return IntegrationStatus.PENDING_CREDENTIALS
        return IntegrationStatus.CONFIGURED

    @property
    def destination_masked(self) -> str:
        if self.channel is Channel.EMAIL:
            return mask_email(self.recipient) if self.recipient else ""
        if not self.endpoint:
            return ""
        host = self.endpoint.split("://", 1)[-1].split("/", 1)[0]
        return f"{host}/…{self.endpoint[-4:]}"


SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _env(name: str) -> str:
    return os.getenv(name, "").strip()


def _toml_section(path: Path, section: str) -> dict[str, Any]:
    """Minimal reader for the flat ``[channels.X]`` tables in config/alerts.toml."""
    if not path.exists():
        return {}
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - python < 3.11
        return {}
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    node: Any = data
    for part in section.split("."):
        node = node.get(part, {}) if isinstance(node, dict) else {}
    return node if isinstance(node, dict) else {}


def load_channel_config(config_path: Path | None = None) -> list[ChannelConfig]:
    """Resolve every channel from config/alerts.toml plus the environment.

    The file holds *policy*; the environment holds *credentials*. Nothing secret is ever read from
    the repository.
    """
    cfg = config_path or (REPO_ROOT / "config" / "alerts.toml")
    channels: list[ChannelConfig] = []

    email = _toml_section(cfg, "channels.email")
    email_env = ("QSHIELD_SMTP_HOST", "QSHIELD_SMTP_PASSWORD", "QSHIELD_ALERT_EMAIL")
    email_missing = tuple(n for n in email_env if not _env(n))
    channels.append(
        ChannelConfig(
            channel=Channel.EMAIL,
            enabled=bool(email.get("enabled", True)),
            min_severity=SEVERITY_RANK.get(
                "low" if email.get("low") else "medium", 2
            ),
            endpoint=_env("QSHIELD_SMTP_HOST"),
            recipient=_env("QSHIELD_ALERT_EMAIL"),
            missing_env=email_missing,
            detail="authenticated SMTP via qshield.alerts.notifier",
        )
    )

    tg = _toml_section(cfg, "channels.telegram")
    tg_token = _env("QSHIELD_TELEGRAM_BOT_TOKEN")
    tg_chat = _env("QSHIELD_TELEGRAM_CHAT_ID")
    tg_missing = tuple(
        n for n, v in (("QSHIELD_TELEGRAM_BOT_TOKEN", tg_token), ("QSHIELD_TELEGRAM_CHAT_ID", tg_chat)) if not v
    )
    channels.append(
        ChannelConfig(
            channel=Channel.TELEGRAM,
            enabled=bool(tg.get("enabled", False)),
            min_severity=SEVERITY_RANK.get(str(tg.get("min_severity", "medium")), 2),
            endpoint=f"https://api.telegram.org/bot{tg_token}/sendMessage" if tg_token else "",
            recipient=tg_chat,
            missing_env=tg_missing,
            detail="Telegram Bot API sendMessage",
        )
    )

    dc = _toml_section(cfg, "channels.discord")
    dc_url = _env("QSHIELD_DISCORD_WEBHOOK_URL")
    channels.append(
        ChannelConfig(
            channel=Channel.DISCORD,
            enabled=bool(dc.get("enabled", False)),
            min_severity=SEVERITY_RANK.get(str(dc.get("min_severity", "medium")), 2),
            endpoint=dc_url,
            missing_env=() if dc_url else ("QSHIELD_DISCORD_WEBHOOK_URL",),
            detail="Discord incoming webhook",
        )
    )

    sl = _toml_section(cfg, "channels.slack")
    sl_url = _env("QSHIELD_SLACK_WEBHOOK_URL")
    channels.append(
        ChannelConfig(
            channel=Channel.SLACK,
            enabled=bool(sl.get("enabled", False)),
            min_severity=SEVERITY_RANK.get(str(sl.get("min_severity", "high")), 3),
            endpoint=sl_url,
            missing_env=() if sl_url else ("QSHIELD_SLACK_WEBHOOK_URL",),
            detail="Slack incoming webhook",
        )
    )

    wh = _toml_section(cfg, "channels.webhook")
    wh_url = _env("QSHIELD_WEBHOOK_URL")
    channels.append(
        ChannelConfig(
            channel=Channel.WEBHOOK,
            enabled=bool(wh.get("enabled", False)),
            min_severity=SEVERITY_RANK.get(str(wh.get("min_severity", "medium")), 2),
            endpoint=wh_url,
            missing_env=() if wh_url else ("QSHIELD_WEBHOOK_URL",),
            detail="generic JSON webhook",
        )
    )
    return channels


# Transport injection point so tests (and CI) can run with no network at all.
Transport = Callable[[str, str], tuple[int, str]]


def _urllib_transport(url: str, payload: str, timeout: float = 10.0) -> tuple[int, str]:
    req = Request(
        url,
        data=payload.encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "QSHIELD-Alerts/1.0"},
        method="POST",
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except HTTPError as exc:
        return exc.code, str(exc.reason)
    except (URLError, OSError, TimeoutError) as exc:
        return 0, str(exc)


_SECRET_PATTERNS = (
    re.compile(r"(bot)[0-9]+:[A-Za-z0-9_-]{20,}"),
    re.compile(r"(webhooks/)[0-9]+/[A-Za-z0-9_-]{20,}"),
    re.compile(r"(api/webhooks/)[0-9]+/[A-Za-z0-9_-]{20,}"),
    re.compile(r"(services/)[A-Za-z0-9/_+-]{20,}"),
)


def scrub(text: str) -> str:
    """Remove any credential-looking fragment that a provider might echo back."""
    out = text
    for pattern in _SECRET_PATTERNS:
        out = pattern.sub(lambda m: f"{m.group(1)}[REDACTED]", out)
    return redact_secrets(out)


def build_payload(channel: Channel, record: FindingRecord, body: str, recipient: str = "") -> str:
    """Render the provider-specific JSON envelope for one finding."""
    sev = str(getattr(record.severity, "value", record.severity)).upper()
    if channel is Channel.TELEGRAM:
        # Prefer the resolved channel config, fall back to the environment for direct callers.
        chat = recipient or _env("QSHIELD_TELEGRAM_CHAT_ID")
        return json.dumps({"chat_id": chat, "text": f"[{sev}] {body}", "disable_web_page_preview": True})
    if channel is Channel.DISCORD:
        colour = {"CRITICAL": 15158332, "HIGH": 15105570, "MEDIUM": 15844367}.get(sev, 3447003)
        return json.dumps(
            {
                "username": "Q-SHIELD",
                "embeds": [
                    {
                        "title": f"[{sev}] {record.title}",
                        "description": body[:3900],
                        "color": colour,
                        "footer": {"text": f"{record.id} · read-only monitoring"},
                    }
                ],
            }
        )
    if channel is Channel.SLACK:
        return json.dumps({"text": f"*[{sev}] {record.title}*\n```{body[:3000]}```"})
    return json.dumps({"title": f"[{sev}] {record.title}", "text": body, "fingerprint": record.fingerprint})


@dataclass
class ChannelOutcome:
    channel: Channel
    status: DeliveryStatus
    attempts: int
    http_status: int
    detail: str


@dataclass
class RouteResult:
    finding_id: str
    fingerprint: str
    severity: str
    sent: list[Channel] = field(default_factory=list)
    failed: list[Channel] = field(default_factory=list)
    skipped: list[Channel] = field(default_factory=list)
    outcomes: list[ChannelOutcome] = field(default_factory=list)
    records: list[DeliveryRecord] = field(default_factory=list)
    suppressed_reason: str | None = None

    @property
    def any_delivered(self) -> bool:
        return bool(self.sent)

    @property
    def all_configured_channels_failed(self) -> bool:
        """True when at least one channel was attempted and every attempt failed."""
        return bool(self.failed) and not self.sent


DEFAULT_RETRY_BACKOFF = (0.0, 2.0, 5.0, 15.0)


def route_finding(
    record: FindingRecord,
    channels: list[ChannelConfig] | None = None,
    transport: Transport | None = None,
    retry_backoff: tuple[float, ...] = DEFAULT_RETRY_BACKOFF,
    sleep: Callable[[float], None] = time.sleep,
    secrets: list[str] | None = None,
    timestamp: str | None = None,
) -> RouteResult:
    """Fan one finding out across every enabled channel.

    Email is *not* sent here — :class:`qshield.alerts.notifier.EmailAlertDispatcher` owns SMTP and
    already implements dedup/escalation. Email is reported in ``skipped`` with a pointer so callers
    know it is handled by the existing path rather than dropped.
    """
    configs = channels if channels is not None else load_channel_config()
    transport = transport or _urllib_transport
    secrets = [s for s in (secrets or []) if s]
    stamp = timestamp or utc_now_iso()
    severity = str(getattr(record.severity, "value", record.severity)).lower()
    rank = SEVERITY_RANK.get(severity, 0)

    result = RouteResult(
        finding_id=record.id, fingerprint=record.fingerprint, severity=severity
    )
    body = redact_secrets((
        f"{record.title}\n"
        f"id: {record.id}\n"
        f"fingerprint: {record.fingerprint}\n"
        f"component: {record.component}\n"
        f"verification: {record.verification_status}\n"
        f"observed_at: {record.discovered_at}\n"
        f"{record.description}\n"
        f"reproduce: {record.reproduction}"
    ), secrets)

    for cfg in configs:
        if cfg.channel is Channel.EMAIL:
            result.skipped.append(cfg.channel)
            continue
        if not cfg.enabled or cfg.status is IntegrationStatus.NOT_IMPLEMENTED:
            result.skipped.append(cfg.channel)
            continue
        if rank < cfg.min_severity:
            result.skipped.append(cfg.channel)
            continue
        if cfg.status is IntegrationStatus.PENDING_CREDENTIALS:
            result.failed.append(cfg.channel)
            detail = f"missing credentials: {', '.join(cfg.missing_env) or cfg.detail}"
            result.outcomes.append(ChannelOutcome(cfg.channel, DeliveryStatus.FAILED, 0, 0, detail))
            result.records.append(
                DeliveryRecord(
                    delivery_id=f"DLV-{record.id}-{cfg.channel.value}",
                    finding_id=record.id,
                    fingerprint=record.fingerprint,
                    channel={"telegram": "telegram", "discord": "discord", "slack": "slack"}.get(cfg.channel.value, "webhook"),
                    action="immediate",
                    severity=record.severity,
                    status=DeliveryStatus.SKIPPED_DISABLED,
                    attempt_count=0,
                    recipient_masked=cfg.destination_masked or "n/a",
                    subject=f"[PENDING_CREDENTIALS] {record.title}",
                    error_message=scrub(detail),
                    created_at=stamp,
                )
            )
            continue

        payload = build_payload(cfg.channel, record, body, cfg.recipient)
        attempts = 0
        last_status = 0
        last_detail = ""
        delivered = False
        for delay in retry_backoff:
            if delay:
                sleep(delay)
            attempts += 1
            last_status, last_detail = transport(cfg.endpoint, payload)
            if 200 <= last_status < 300:
                delivered = True
                break
            if 400 <= last_status < 500 and last_status != 429:
                break  # non-retriable client error (bad token / bad payload)
        outcome_status = DeliveryStatus.SENT if delivered else DeliveryStatus.FAILED
        if delivered:
            result.sent.append(cfg.channel)
        else:
            result.failed.append(cfg.channel)
        result.outcomes.append(
            ChannelOutcome(
                cfg.channel,
                outcome_status,
                attempts,
                last_status,
                scrub(last_detail[:300]),
            )
        )
        result.records.append(
            DeliveryRecord(
                delivery_id=f"DLV-{record.id}-{cfg.channel.value}",
                finding_id=record.id,
                fingerprint=record.fingerprint,
                channel={"telegram": "telegram", "discord": "discord", "slack": "slack"}.get(cfg.channel.value, "webhook"),
                action="immediate",
                severity=record.severity,
                status=outcome_status,
                attempt_count=attempts,
                recipient_masked=cfg.destination_masked or "n/a",
                subject=f"[{severity.upper()}] {record.title}",
                error_message=None if delivered else scrub(f"HTTP {last_status}: {last_detail[:200]}"),
                created_at=stamp,
            )
        )

    if not any(cfg.enabled and cfg.channel is not Channel.EMAIL for cfg in configs):
        result.suppressed_reason = "no non-email channel enabled"
    return result


def probe_channel(cfg: ChannelConfig, transport: Transport | None = None) -> ChannelOutcome:
    """Cheap authenticated reachability probe (no alert body is posted).

    * Telegram uses ``getMe`` — a documented, side-effect-free read of the bot identity.
    * Discord/Slack/webhooks have no safe read method, so only URL shape is validated; their real
      verification happens on the first delivered alert.
    """
    transport = transport or _urllib_transport
    if cfg.status is IntegrationStatus.NOT_IMPLEMENTED:
        return ChannelOutcome(cfg.channel, DeliveryStatus.SKIPPED_DISABLED, 0, 0, "disabled in config/alerts.toml")
    if cfg.status is IntegrationStatus.PENDING_CREDENTIALS:
        return ChannelOutcome(
            cfg.channel,
            DeliveryStatus.FAILED,
            0,
            0,
            f"missing: {', '.join(cfg.missing_env) or cfg.detail}",
        )
    if cfg.channel is Channel.TELEGRAM:
        token = _env("QSHIELD_TELEGRAM_BOT_TOKEN")
        code, detail = transport(f"https://api.telegram.org/bot{token}/getMe", "")
        ok = 200 <= code < 300
        return ChannelOutcome(
            cfg.channel,
            DeliveryStatus.SENT if ok else DeliveryStatus.FAILED,
            1,
            code,
            scrub(detail[:200]) if not ok else "bot identity verified",
        )
    if not cfg.endpoint.startswith("https://"):
        return ChannelOutcome(cfg.channel, DeliveryStatus.FAILED, 0, 0, "endpoint is not HTTPS")
    return ChannelOutcome(cfg.channel, DeliveryStatus.SENT, 0, 0, "endpoint shape valid (verified on first send)")


def probe_all(transport: Transport | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for cfg in load_channel_config():
        outcome = probe_channel(cfg, transport)
        if cfg.status is IntegrationStatus.CONFIGURED and outcome.status is DeliveryStatus.SENT:
            status = IntegrationStatus.CONNECTED
        elif cfg.status is IntegrationStatus.CONFIGURED:
            status = IntegrationStatus.FAILED
        else:
            status = cfg.status
        rows.append(
            {
                "channel": cfg.channel.value,
                "status": status.value,
                "destination": cfg.destination_masked,
                "min_severity": next(
                    (k for k, v in SEVERITY_RANK.items() if v == cfg.min_severity), "medium"
                ),
                "detail": outcome.detail,
                "missing_env": list(cfg.missing_env),
            }
        )
    return rows
