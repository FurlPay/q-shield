"""Tests for QuantumRiskClass Taxonomy, 3-Category BTC Exposure, CycloneDX 1.6 CBOM & NIST IR 8547 Readiness."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from qshield.alerts.models import (
    FindingRecord,
    FindingsDatabase,
    FindingStatus,
    QuantumRiskClass,
    Severity,
    utc_now_iso,
)
from qshield.bitcoin_monitor import BitcoinExposureTracker, ExposureThresholdPolicy
from qshield.cbom import scan_cryptographic_inventory


def test_quantum_risk_class_separates_exploitable_from_theoretical_quantum_exposure() -> None:
    rec = FindingRecord(
        id="QSHIELD-CRYPTO-0001",
        title="furlpay-wallet uses ECDSA secp256k1",
        category="QUANTUM_VULNERABLE",
        component="wallet-signing",
        affected_version="0.2.0",
        severity=Severity.HIGH,
        confidence=FindingStatus.CONFIRMED,
        discovered_at=utc_now_iso(),
        verification_status="confirmed",
        quantum_risk_class=QuantumRiskClass.QUANTUM_VULNERABLE,
        current_exploitability="NOT_DEMONSTRATED",
        quantum_exposure=True,
        human_approval_required=True,
    )
    assert rec.quantum_risk_class.is_theoretical_quantum_risk is True
    assert rec.current_exploitability == "NOT_DEMONSTRATED"
    assert rec.human_approval_required is True

    with pytest.raises(ValueError, match="invalid current_exploitability"):
        FindingRecord(
            id="QSHIELD-BAD-EXP",
            title="Invalid exploitability flag",
            category="crypto",
            component="wallet",
            affected_version="0.1.0",
            severity="medium",
            confidence="confirmed",
            discovered_at=utc_now_iso(),
            current_exploitability="MAGIC_CRACKED",
        )


def test_bitcoin_three_category_summary_tracks_p2tr_p2pk_and_address_reuse(tmp_path: Path) -> None:
    db = FindingsDatabase(
        tmp_path / "findings.db",
        tmp_path / "findings.jsonl",
        tmp_path / "notification_delivery.jsonl",
    )
    tracker = BitcoinExposureTracker(db=db, policy=ExposureThresholdPolicy())

    p2tr_spk = "5120" + ("11" * 32)
    p2pk_spk = "21" + ("02" + ("22" * 32)) + "ac"
    p2pkh_hash = "33" * 20
    p2pkh_spk = f"76a914{p2pkh_hash}88ac"
    pubkey_reveal = "02" + ("33" * 32)

    tracker.process_block({
        "height": 1,
        "hash": "b1",
        "prev_hash": "b0",
        "timestamp": 1000,
        "transactions": [{
            "txid": "tx_seed",
            "inputs": [],
            "outputs": [
                {"vout": 0, "value_sats": 100_000, "script_pubkey_hex": p2tr_spk},
                {"vout": 1, "value_sats": 250_000, "script_pubkey_hex": p2pk_spk},
                {"vout": 2, "value_sats": 300_000, "script_pubkey_hex": p2pkh_spk},
                {"vout": 3, "value_sats": 450_000, "script_pubkey_hex": p2pkh_spk},
            ],
        }],
    })
    s1 = tracker.exposure_summary()
    assert s1["categories"]["P2TR_STRUCTURAL"]["exposed_sats"] == 100_000
    assert s1["categories"]["P2PK_LEGACY"]["exposed_sats"] == 250_000
    assert s1["categories"]["ADDRESS_REUSE"]["exposed_sats"] == 0

    # Spending vout 2 exposes pubkey -> remaining 450_000 on same P2PKH hash becomes ADDRESS_REUSE!
    tracker.process_block({
        "height": 2,
        "hash": "b2",
        "prev_hash": "b1",
        "timestamp": 1600,
        "transactions": [{
            "txid": "tx_spend",
            "inputs": [{
                "prev_txid": "tx_seed",
                "prev_vout": 2,
                "script_sig_hex": f"21{pubkey_reveal}",
                "witness_hex": [],
            }],
            "outputs": [],
        }],
    })
    s2 = tracker.exposure_summary()
    assert s2["categories"]["P2TR_STRUCTURAL"]["exposed_sats"] == 100_000
    assert s2["categories"]["P2PK_LEGACY"]["exposed_sats"] == 250_000
    assert s2["categories"]["ADDRESS_REUSE"]["exposed_sats"] == 450_000
    assert s2["categories"]["ADDRESS_REUSE"]["first_exposure_block"] == 1
    assert s2["categories"]["ADDRESS_REUSE"]["last_activity_block"] == 1


def test_cyclonedx_1_6_cbom_and_multichain_service_inventory(tmp_path: Path) -> None:
    manifest = tmp_path / "furlpay_services.json"
    manifest.write_text(
        json.dumps({
            "services": [
                {"service": "wallet-btc-eth-tron", "chain_or_surface": "bitcoin-ethereum-tron", "algorithms": ["ecdsa-secp256k1", "ml-dsa"]},
                {"service": "wallet-solana", "chain_or_surface": "solana", "algorithms": ["ed25519"]},
                {"service": "mpc-custody-kex", "chain_or_surface": "institutional-mpc", "algorithms": ["ecdh", "ml-kem"]},
            ]
        }),
        encoding="utf-8",
    )
    db = FindingsDatabase(
        tmp_path / "findings.db",
        tmp_path / "findings.jsonl",
        tmp_path / "notification_delivery.jsonl",
    )
    res = scan_cryptographic_inventory(
        repo_root=ROOT,
        service_manifest=manifest,
        db=db,
        record_findings=True,
    )
    cbom = res["cbom"]
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    names = {c["name"] for c in cbom["components"]}
    assert "ML-KEM-768" in names
    assert "ML-DSA-65" in names
    assert "ECDSA-secp256k1" in names
    assert "Ed25519" in names

    # Check CycloneDX 1.6 cryptoProperties shape & FIPS 203 KEM-only rule
    mlkem = next(c for c in cbom["components"] if c["name"] == "ML-KEM-768")
    assert mlkem["cryptoProperties"]["assetType"] == "algorithm"
    assert mlkem["cryptoProperties"]["algorithmProperties"]["primitive"] == "kem"
    assert mlkem["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3

    ed25519 = next(c for c in cbom["components"] if c["name"] == "Ed25519")
    assert ed25519["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0

    # Verify automated CBOM findings NEVER auto-modify wallets and NEVER fake present-day exploitability!
    stored = db.list_findings()
    assert any(f.id == "QSHIELD-CBOM-ECDSA-SECP256K1" for f in stored)
    for f in stored:
        assert f.current_exploitability == "NOT_DEMONSTRATED"
        assert f.human_approval_required is True
