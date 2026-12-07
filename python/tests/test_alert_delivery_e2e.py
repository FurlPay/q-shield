"""End-to-end proof that a critical alert really leaves the process.

The sink stands in for Telegram and Discord so the *entire* production code path runs: payload
building, HTTPS-free loopback POST, retry accounting and delivery-record persistence. Nothing about
the alert pipeline is stubbed out except the remote host itself.
"""

from __future__ import annotations

import json
from pathlib import Path

from qshield.alerts.models import EventKind, FindingRecord, FindingsDatabase
from qshield.alerts.multichannel import Channel, ChannelConfig, route_finding
from qshield.alerts.sink import LocalSink


def _db(tmp_path: Path) -> FindingsDatabase:
    return FindingsDatabase(
        db_path=tmp_path / "findings.db",
        findings_jsonl_path=tmp_path / "findings.jsonl",
        delivery_jsonl_path=tmp_path / "notification_delivery.jsonl",
    )


def _finding() -> FindingRecord:
    return FindingRecord(
        id="CHAIN-E2E-0001",
        title="ethereum-mainnet reorg burst detected",
        category="blockchain-monitoring",
        component="eip155:1",
        affected_version="ethereum-mainnet",
        severity="critical",
        confidence="confirmed",
        discovered_at="2026-12-07T10:30:00Z",
        description="three consecutive head regressions observed by two independent providers",
        reproduction="python -m qshield.cli chain status",
        evidence=["results/mainnet/latest-status.json"],
        verification_status="confirmed",
        event_kind=EventKind.VULNERABILITY_FINDING,
        authorization_scope="read-only-mainnet-monitoring",
    )


def test_critical_alert_reaches_a_real_socket(tmp_path: Path) -> None:
    with LocalSink() as sink:
        configs = [
            ChannelConfig(
                channel=Channel.TELEGRAM,
                enabled=True,
                min_severity=2,
                endpoint=f"{sink.base_url}/botTESTTOKEN/sendMessage",
                recipient="-1001234567890",
            ),
            ChannelConfig(
                channel=Channel.DISCORD,
                enabled=True,
                min_severity=2,
                endpoint=f"{sink.base_url}/api/webhooks/1/DISCORDTOKEN",
            ),
        ]
        result = route_finding(_finding(), channels=configs, retry_backoff=(0.0,))

        assert result.any_delivered, "a critical alert must reach at least one channel"
        assert Channel.TELEGRAM in result.sent
        assert Channel.DISCORD in result.sent
        assert len(sink.state.requests) == 2

        telegram = json.loads(sink.state.payloads()[0])
        assert "CRITICAL" in telegram["text"]
        assert telegram["chat_id"] == "-1001234567890"

        discord = json.loads(sink.state.payloads()[1])
        assert discord["embeds"][0]["title"].startswith("[CRITICAL]")

        db = _db(tmp_path)
        for record in result.records:
            db.record_delivery(record)
        stored = db.list_deliveries(limit=10)
        assert {row["channel"] for row in stored} == {"telegram", "discord"}
        assert all(row["status"] == "sent" for row in stored)


def test_total_channel_failure_is_recorded_as_failed(tmp_path: Path) -> None:
    with LocalSink() as sink:
        cfg = ChannelConfig(
            channel=Channel.TELEGRAM,
            enabled=True,
            min_severity=2,
            endpoint=f"{sink.base_url}/fail/botTESTTOKEN/sendMessage",
            recipient="-1001234567890",
        )
        result = route_finding(_finding(), channels=[cfg], retry_backoff=(0.0, 0.0, 0.0))
        assert not result.any_delivered
        assert result.all_configured_channels_failed
        assert len(sink.state.requests) == 3  # bounded retry, then visible failure

        db = _db(tmp_path)
        for record in result.records:
            db.record_delivery(record)
        stored = db.list_deliveries(limit=5)
        assert stored and stored[0]["status"] == "failed"
        assert stored[0]["attempt_count"] == 3
