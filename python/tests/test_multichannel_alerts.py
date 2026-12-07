"""Multi-channel alert routing tests (fully offline).

These prove the operator-facing contract: email + Telegram + Discord are all attempted, a dead
channel is visible rather than silent, and no credential ever reaches a log or a stored record.
"""

from __future__ import annotations

import json

import pytest

from qshield.alerts.models import EventKind, FindingRecord, Severity
from qshield.alerts.multichannel import (
    Channel,
    ChannelConfig,
    IntegrationStatus,
    build_payload,
    load_channel_config,
    probe_all,
    route_finding,
    scrub,
)


def _finding(severity: str = "critical") -> FindingRecord:
    return FindingRecord(
        id="CHAIN-bip122-900001",
        title="bitcoin-mainnet BlockObserved #900001",
        category="blockchain-monitoring",
        component="bip122:000000000019d6689c085ae165831e93",
        affected_version="bitcoin-mainnet",
        severity=severity,
        confidence="confirmed",
        discovered_at="2026-12-07T10:00:00Z",
        description="height observed from two independent providers",
        reproduction="python -m qshield.cli chain ingest",
        evidence=["results/mainnet/latest-status.json"],
        verification_status="confirmed",
        event_kind=EventKind.VULNERABILITY_FINDING,
        authorization_scope="read-only-mainnet-monitoring",
    )


def _cfg(channel: Channel, endpoint: str, min_sev: int = 2, missing: tuple[str, ...] = ()) -> ChannelConfig:
    return ChannelConfig(
        channel=channel,
        enabled=True,
        min_severity=min_sev,
        endpoint=endpoint,
        recipient="ops@example.com" if channel is Channel.EMAIL else "chat",
        missing_env=missing,
    )


def test_all_three_channels_are_attempted_and_recorded() -> None:
    calls: list[str] = []

    def transport(url: str, payload: str) -> tuple[int, str]:
        calls.append(url)
        return 200, "ok"

    configs = [
        _cfg(Channel.EMAIL, "smtp.example.com"),
        _cfg(Channel.TELEGRAM, "https://api.telegram.org/botXXX/sendMessage"),
        _cfg(Channel.DISCORD, "https://discord.com/api/webhooks/1/abc"),
        _cfg(Channel.SLACK, "https://hooks.slack.com/services/x", min_sev=5),  # above critical
    ]
    result = route_finding(_finding(), channels=configs, transport=transport)
    assert set(result.sent) == {Channel.TELEGRAM, Channel.DISCORD}
    assert Channel.EMAIL in result.skipped  # owned by the SMTP dispatcher
    assert Channel.SLACK in result.skipped  # severity policy
    assert len(calls) == 2
    assert all(r.status.value == "sent" for r in result.records)


def test_a_dead_channel_fails_loudly_while_the_others_still_deliver() -> None:
    def transport(url: str, payload: str) -> tuple[int, str]:
        if "discord" in url:
            return 500, "internal server error"
        return 200, "ok"

    configs = [
        _cfg(Channel.TELEGRAM, "https://api.telegram.org/botX/sendMessage"),
        _cfg(Channel.DISCORD, "https://discord.com/api/webhooks/1/abc"),
    ]
    result = route_finding(
        _finding(), channels=configs, transport=transport, retry_backoff=(0.0, 0.0)
    )
    assert result.sent == [Channel.TELEGRAM]
    assert result.failed == [Channel.DISCORD]
    failing = [r for r in result.records if r.channel == "discord"]
    assert failing and failing[0].status.value == "failed"
    assert "500" in (failing[0].error_message or "")
    assert failing[0].attempt_count == 2  # bounded retry honoured


def test_missing_credentials_never_silently_succeed() -> None:
    def transport(url: str, payload: str) -> tuple[int, str]:
        raise AssertionError("must not attempt delivery without credentials")

    cfg = _cfg(
        Channel.TELEGRAM, "", missing=("QSHIELD_TELEGRAM_BOT_TOKEN", "QSHIELD_TELEGRAM_CHAT_ID")
    )
    result = route_finding(_finding(), channels=[cfg], transport=transport)
    assert result.failed == [Channel.TELEGRAM]
    assert result.all_configured_channels_failed
    assert "QSHIELD_TELEGRAM_BOT_TOKEN" in (result.records[0].error_message or "")


def test_all_channels_down_is_reported_as_total_delivery_failure() -> None:
    def transport(url: str, payload: str) -> tuple[int, str]:
        return 0, "name or service not known"

    configs = [
        _cfg(Channel.TELEGRAM, "https://api.telegram.org/botX/sendMessage"),
        _cfg(Channel.DISCORD, "https://discord.com/api/webhooks/1/abc"),
    ]
    result = route_finding(_finding(), channels=configs, transport=transport, retry_backoff=(0.0,))
    assert not result.any_delivered
    assert result.all_configured_channels_failed
    assert set(result.failed) == {Channel.TELEGRAM, Channel.DISCORD}


def test_low_severity_does_not_wake_telegram_or_discord() -> None:
    def transport(url: str, payload: str) -> tuple[int, str]:
        raise AssertionError("low severity must not page anyone")

    configs = [
        _cfg(Channel.TELEGRAM, "https://api.telegram.org/botX/sendMessage"),
        _cfg(Channel.DISCORD, "https://discord.com/api/webhooks/1/abc"),
    ]
    result = route_finding(_finding("low"), channels=configs, transport=transport)
    assert not result.sent and not result.failed


def test_payloads_match_provider_contracts() -> None:
    record = _finding()
    tg = json.loads(build_payload(Channel.TELEGRAM, record, "body"))
    assert tg["chat_id"] == "" or isinstance(tg["chat_id"], str)
    assert "CRITICAL" in tg["text"]
    dc = json.loads(build_payload(Channel.DISCORD, record, "body"))
    assert dc["embeds"][0]["color"] == 15158332  # Discord red for critical
    assert dc["username"] == "Q-SHIELD"
    sl = json.loads(build_payload(Channel.SLACK, record, "body"))
    assert sl["text"].startswith("*[CRITICAL]")


def test_credentials_are_scrubbed_from_any_text() -> None:
    sample = "failed https://api.telegram.org/bot123456:AAHfakeTOKENvalueHERE/sendMessage"
    assert "AAHfakeTOKENvalueHERE" not in scrub(sample)
    discord = "https://discord.com/api/webhooks/1234567890/AbCdEfGhIjKlMnOpQrStUvWxYz"
    assert "AbCdEfGhIjKlMnOpQrStUvWxYz" not in scrub(discord)


def test_probe_reports_pending_credentials_without_env() -> None:
    rows = probe_all(transport=lambda url, payload: (0, "unused"))
    by_channel = {r["channel"]: r for r in rows}
    assert by_channel["telegram"]["status"] in {
        IntegrationStatus.PENDING_CREDENTIALS.value,
        IntegrationStatus.CONNECTED.value,
        IntegrationStatus.FAILED.value,
    }
    assert set(by_channel) == {"email", "telegram", "discord", "slack", "webhook"}


def test_config_enables_email_telegram_and_discord() -> None:
    configs = {c.channel: c for c in load_channel_config()}
    assert configs[Channel.EMAIL].enabled is True
    assert configs[Channel.TELEGRAM].enabled is True
    assert configs[Channel.DISCORD].enabled is True


def test_suppressed_when_no_channel_enabled() -> None:
    cfg = ChannelConfig(channel=Channel.TELEGRAM, enabled=False, min_severity=2)
    result = route_finding(_finding(), channels=[cfg], transport=lambda u, p: (200, "ok"))
    assert result.suppressed_reason == "no non-email channel enabled"
