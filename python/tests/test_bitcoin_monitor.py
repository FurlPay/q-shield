"""Tests for Q-SHIELD Bitcoin Quantum-Exposure Classifier, Live UTXO Tracker, RPC/ZMQ/Esplora Adapters & Email Alerting."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import threading

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "scripts"))

from qshield.alerts.models import DeliveryStatus, FindingsDatabase
from qshield.alerts.notifier import EmailAlertDispatcher, SmtpEmailConfig
from qshield.bitcoin_monitor import (
    BitcoinCoreRpcClient,
    BitcoinCoreRpcConfig,
    BitcoinExposureTracker,
    EsploraCrossCheckClient,
    ExposureThresholdPolicy,
    NodeUnavailableError,
    ScriptExposureType,
    ZmqSequenceMonitor,
    classify_script_pubkey_hex,
    parse_zmq_multipart,
)
from test_email import LocalMockSmtpServer


def _p2tr_hex(seed: int) -> str:
    return "5120" + (bytes([seed]) * 32).hex()


def _p2pk_hex(seed: int) -> str:
    return "21" + ("02" + (bytes([seed]) * 32).hex()) + "ac"


def _p2wpkh_hex(hash_seed: int) -> str:
    return "0014" + (bytes([hash_seed]) * 20).hex()


def _p2ms_hex(seed_a: int, seed_b: int) -> str:
    return "512102" + (bytes([seed_a]) * 32).hex() + "2102" + (bytes([seed_b]) * 32).hex() + "52ae"


def test_script_classification_covers_015_through_021_and_p2mr() -> None:
    p2tr = classify_script_pubkey_hex(_p2tr_hex(0x11))
    assert p2tr.script_type == ScriptExposureType.P2TR
    assert p2tr.exposed_at_rest is True
    assert p2tr.rule_id == "019"

    p2pk = classify_script_pubkey_hex(_p2pk_hex(0x22))
    assert p2pk.script_type == ScriptExposureType.P2PK
    assert p2pk.exposed_at_rest is True
    assert p2pk.rule_id == "015"

    p2ms = classify_script_pubkey_hex(_p2ms_hex(0x33, 0x44))
    assert p2ms.script_type == ScriptExposureType.P2MS
    assert p2ms.exposed_at_rest is True
    assert len(p2ms.extracted_pubkeys_hex) == 2

    p2wpkh = classify_script_pubkey_hex(_p2wpkh_hex(0x55))
    assert p2wpkh.script_type == ScriptExposureType.P2WPKH
    assert p2wpkh.exposed_at_rest is False

    # Research BIP-360 P2MR check (witness v2 commitment-only) is not key-path exposed at rest
    p2mr = classify_script_pubkey_hex("5220" + ("aa" * 32))
    assert p2mr.script_type == ScriptExposureType.P2MR_RESEARCH
    assert p2mr.exposed_at_rest is False


def test_zmq_sequence_decoder_and_gap_detection() -> None:
    blk_hash = bytes(range(32))
    seq0 = (0).to_bytes(8, "little")
    seq2 = (2).to_bytes(8, "little")  # skipped seq 1!

    mon = ZmqSequenceMonitor()
    f0 = parse_zmq_multipart([b"sequence", blk_hash + b"C" + seq0])
    assert f0.event_code == "C"
    assert f0.sequence_num == 0
    _, gap0 = mon.observe(f0)
    assert gap0 is False

    f2 = parse_zmq_multipart([b"sequence", blk_hash + b"C" + seq2])
    _, gap2 = mon.observe(f2)
    assert gap2 is True


def test_mock_bitcoin_core_rpc_esplora_reorg_and_reuse_triggers_email(tmp_path: Path) -> None:
    shared_seed = 0x7E
    shared_pk = "02" + (bytes([shared_seed]) * 32).hex()

    # Define a synthetic 2-block chain, then a reorg fork at block 2!
    blocks_by_hash = {
        "h1": {
            "height": 1,
            "hash": "h1",
            "previousblockhash": "h0",
            "time": 1700000001,
            "tx": [
                {
                    "txid": "tx_seed",
                    "vin": [{"coinbase": "00"}],
                    "vout": [
                        {"n": 0, "value": 1.5, "scriptPubKey": {"hex": _p2tr_hex(shared_seed)}},
                        {"n": 1, "value": 0.5, "scriptPubKey": {"hex": _p2wpkh_hex(0x41)}},
                    ],
                }
            ],
        },
        "h2_stale": {
            "height": 2,
            "hash": "h2_stale",
            "previousblockhash": "h1",
            "time": 1700000600,
            "tx": [
                {
                    "txid": "tx_stale_only",
                    "vin": [],
                    "vout": [{"n": 0, "value": 2.0, "scriptPubKey": {"hex": _p2pk_hex(0x21)}}],
                }
            ],
        },
        "h2_canon": {
            "height": 2,
            "hash": "h2_canon",
            "previousblockhash": "h1",
            "time": 1700000610,
            "tx": [
                {
                    "txid": "tx_reuse_spend",
                    "vin": [
                        {
                            "txid": "tx_seed",
                            "vout": 1,
                            "scriptSig": {"hex": ""},
                            "txinwitness": ["304400", shared_pk],
                        }
                    ],
                    "vout": [],
                }
            ],
        },
    }
    chain_hashes = {1: "h1", 2: "h2_stale"}

    class MockRpcAndEsploraHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            if self.path == "/blocks/tip/height":
                body = str(max(chain_hashes)).encode("utf-8")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)
            elif self.path.startswith("/tx/") and self.path.endswith("/outspends"):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps([{"spent": False}]).encode("utf-8"))
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            method = req["method"]
            params = req.get("params", [])
            if method == "getblockchaininfo":
                res: object = {"chain": "regtest", "blocks": max(chain_hashes)}
            elif method == "getblockhash":
                res = chain_hashes[int(params[0])]
            elif method == "getblock":
                res = blocks_by_hash[str(params[0])]
            else:
                res = {}
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"result": res, "error": None, "id": req["id"]}).encode("utf-8"))

    httpd = HTTPServer(("127.0.0.1", 0), MockRpcAndEsploraHandler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        db = FindingsDatabase(
            tmp_path / "findings.db",
            tmp_path / "findings.jsonl",
            tmp_path / "notification_delivery.jsonl",
        )
        policy = ExposureThresholdPolicy(
            network_label="bitcoin-regtest-test",
            large_utxo_threshold_sats=10_000_000_000,
            material_exposure_delta_sats=50_000_000_000,
            emit_informational_p2tr_summary=False,
        )
        tracker = BitcoinExposureTracker(db=db, policy=policy)
        rpc = BitcoinCoreRpcClient(
            BitcoinCoreRpcConfig(
                rpc_url=f"http://127.0.0.1:{port}",
                rpc_user="rpcuser",
                rpc_password="rpcpassword",
            )
        )
        esplora = EsploraCrossCheckClient(base_url=f"http://127.0.0.1:{port}")
        assert esplora.get_tip_height() == 2

        # Sync stale chain 1..2
        tracker.sync_from_rpc(rpc, 1, 2)
        summary_stale = tracker.exposure_summary()
        assert summary_stale["total_exposed_sats"] == 350_000_000

        # Simulate canonical chain tip at height 2 switching to h2_canon and syncing height 2 automatically!
        chain_hashes[2] = "h2_canon"
        findings_canon = tracker.sync_from_rpc(rpc, 2, 2)
        summary_canon = tracker.exposure_summary()
        # Only h1 P2TR 1.5 BTC remains active; stale 2.0 BTC P2PK automatically rolled back!
        assert summary_canon["total_exposed_sats"] == 150_000_000
        assert summary_canon["cross_address_reused_keys"] == 1
        assert any(f.category == "bitcoin-chain-reconciliation" for f in findings_canon)
        assert any(f.category == "bitcoin-key-reuse" and f.severity.value == "high" for f in findings_canon)

        # Deliver resulting High key-reuse alert via local STARTTLS SMTP server
        secret_pw = "btc-alert-secret-7711"
        with LocalMockSmtpServer(username="btc-bot", password=secret_pw) as srv:
            cfg = SmtpEmailConfig(
                enabled=True,
                host=srv.host,
                port=srv.port,
                username="btc-bot",
                password=secret_pw,
                recipient="sec@example.org",
                from_addr="qshield@example.org",
                tls_mode="starttls",
                cafile=str(srv.cert_path),
                retry_attempts=2,
                retry_backoff_seconds=(0.01,),
            )
            dispatcher = EmailAlertDispatcher(db=db, config=cfg, sleep_fn=lambda _: None)
            reuse_finding = next(f for f in findings_canon if f.category == "bitcoin-key-reuse")
            dlv = dispatcher.process_finding(reuse_finding)
            assert dlv.status == DeliveryStatus.SENT
            assert len(srv.received) == 1
            assert "QSH-BTC-022-" in srv.received[0].raw_data
            assert secret_pw not in srv.received[0].raw_data
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_unconfigured_node_fails_closed() -> None:
    rpc = BitcoinCoreRpcClient(BitcoinCoreRpcConfig(rpc_url=""))
    with pytest.raises(NodeUnavailableError):
        rpc.get_blockchain_info()

    proc = subprocess.run(
        [sys.executable, "-m", "qshield.cli", "bitcoin", "status"],
        cwd=str(ROOT),
        env={**os.environ, "PYTHONPATH": str(ROOT / "python"), "QSHIELD_BTC_RPC_URL": ""},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["bitcoin_core_rpc"]["status"] == "BLOCKED"
