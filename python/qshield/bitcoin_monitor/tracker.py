"""SQLite-backed Live Bitcoin UTXO Quantum Exposure Tracker & Reorg Reconciler."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator

from ..alerts.models import (
    EventKind,
    FindingRecord,
    FindingsDatabase,
    FindingStatus,
    QuantumRiskClass,
    Severity,
    utc_now_iso,
)
from .classifier import (
    ScriptExposureType,
    canonical_x_only_key,
    classify_script_pubkey_hex,
    extract_revealed_pubkeys_from_spend,
)
from .rpc import BitcoinCoreRpcClient


@dataclass(frozen=True)
class ExposureThresholdPolicy:
    network_label: str = "bitcoin-regtest"
    large_utxo_threshold_sats: int = 10_000_000_000  # 100 BTC default
    material_exposure_delta_sats: int = 50_000_000_000  # 500 BTC block delta default
    emit_informational_p2tr_summary: bool = False


class ChainReorgError(RuntimeError):
    def __init__(self, height: int, expected_prev: str, got_prev: str) -> None:
        super().__init__(
            f"chain reorg detected at height {height}: expected prev_hash={expected_prev}, got {got_prev}"
        )
        self.height = height
        self.expected_prev = expected_prev
        self.got_prev = got_prev


class BitcoinExposureTracker:
    """Persistent SQLite UTXO & key-exposure engine linked directly to FindingsDatabase."""

    def __init__(
        self,
        db: FindingsDatabase,
        policy: ExposureThresholdPolicy | None = None,
    ) -> None:
        self.db = db
        self.policy = policy or ExposureThresholdPolicy()
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db.db_path))
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS bitcoin_blocks (
                    height INTEGER PRIMARY KEY,
                    block_hash TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    undo_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS bitcoin_utxos (
                    outpoint TEXT PRIMARY KEY,
                    txid TEXT NOT NULL,
                    vout INTEGER NOT NULL,
                    value_sats INTEGER NOT NULL,
                    block_height INTEGER NOT NULL,
                    script_type TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    script_pubkey_hex TEXT NOT NULL,
                    exposed_at_rest INTEGER NOT NULL,
                    pubkeys_json TEXT NOT NULL,
                    script_hash_hex TEXT
                );

                CREATE TABLE IF NOT EXISTS revealed_pubkeys (
                    x_only_key TEXT NOT NULL,
                    address_type TEXT NOT NULL,
                    first_seen_height INTEGER NOT NULL,
                    PRIMARY KEY (x_only_key, address_type)
                );

                CREATE TABLE IF NOT EXISTS revealed_hashes (
                    script_hash_hex TEXT PRIMARY KEY,
                    first_seen_height INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS exposure_snapshots (
                    height INTEGER PRIMARY KEY,
                    block_hash TEXT NOT NULL,
                    network TEXT NOT NULL,
                    active_exposed_utxos INTEGER NOT NULL,
                    total_exposed_sats INTEGER NOT NULL,
                    p2tr_utxos INTEGER NOT NULL,
                    p2tr_sats INTEGER NOT NULL,
                    p2pk_sats INTEGER NOT NULL,
                    p2ms_sats INTEGER NOT NULL,
                    reused_keys_count INTEGER NOT NULL,
                    recorded_at TEXT NOT NULL
                );
                """
            )

    def current_tip(self) -> tuple[int, str] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT height, block_hash FROM bitcoin_blocks ORDER BY height DESC LIMIT 1"
            ).fetchone()
        return (int(row["height"]), str(row["block_hash"])) if row else None

    def exposure_summary(self) -> dict[str, Any]:
        with self._connect() as conn:
            tip = conn.execute(
                "SELECT height, block_hash FROM bitcoin_blocks ORDER BY height DESC LIMIT 1"
            ).fetchone()
            revealed_hashes = {
                r["script_hash_hex"]
                for r in conn.execute("SELECT script_hash_hex FROM revealed_hashes").fetchall()
            }
            utxos = conn.execute("SELECT * FROM bitcoin_utxos").fetchall()
            reuse_rows = conn.execute(
                """
                SELECT x_only_key, GROUP_CONCAT(address_type) AS types
                FROM revealed_pubkeys
                GROUP BY x_only_key
                HAVING COUNT(DISTINCT address_type) > 1
                """
            ).fetchall()

        by_type: dict[str, dict[str, int]] = {}
        categories: dict[str, dict[str, Any]] = {
            "P2TR_STRUCTURAL": {
                "utxo_count": 0,
                "exposed_sats": 0,
                "exposed_btc": 0.0,
                "pubkey_visibility": "visible_x_only_tweak_at_rest",
                "first_exposure_block": None,
                "last_activity_block": None,
            },
            "P2PK_LEGACY": {
                "utxo_count": 0,
                "exposed_sats": 0,
                "exposed_btc": 0.0,
                "pubkey_visibility": "visible_raw_pubkey_in_scriptpubkey",
                "first_exposure_block": None,
                "last_activity_block": None,
            },
            "ADDRESS_REUSE": {
                "utxo_count": 0,
                "exposed_sats": 0,
                "exposed_btc": 0.0,
                "pubkey_visibility": "revealed_via_prior_spend_witness_or_scriptsig",
                "first_exposure_block": None,
                "last_activity_block": None,
            },
        }
        total_exposed_utxos = 0
        total_exposed_sats = 0
        for u in utxos:
            exposed = bool(u["exposed_at_rest"]) or (
                u["script_hash_hex"] is not None and u["script_hash_hex"] in revealed_hashes
            )
            if not exposed:
                continue
            stype = str(u["script_type"])
            val = int(u["value_sats"])
            blk_h = int(u["block_height"])
            total_exposed_utxos += 1
            total_exposed_sats += val
            bucket = by_type.setdefault(stype, {"utxo_count": 0, "sats": 0})
            bucket["utxo_count"] += 1
            bucket["sats"] += val

            if stype == ScriptExposureType.P2TR.value:
                cat_key = "P2TR_STRUCTURAL"
            elif stype in {ScriptExposureType.P2PK.value, ScriptExposureType.P2MS.value}:
                cat_key = "P2PK_LEGACY"
            else:
                cat_key = "ADDRESS_REUSE"

            cat = categories[cat_key]
            cat["utxo_count"] += 1
            cat["exposed_sats"] += val
            cat["first_exposure_block"] = (
                blk_h
                if cat["first_exposure_block"] is None
                else min(cat["first_exposure_block"], blk_h)
            )
            cat["last_activity_block"] = (
                blk_h
                if cat["last_activity_block"] is None
                else max(cat["last_activity_block"], blk_h)
            )

        observed_at = utc_now_iso()
        for cat in categories.values():
            cat["exposed_btc"] = round(cat["exposed_sats"] / 100_000_000.0, 8)
            cat["observed_at"] = observed_at

        return {
            "network": self.policy.network_label,
            "tip_height": int(tip["height"]) if tip else None,
            "tip_hash": str(tip["block_hash"]) if tip else None,
            "observed_at": observed_at,
            "active_exposed_utxos": total_exposed_utxos,
            "total_exposed_sats": total_exposed_sats,
            "total_exposed_btc": round(total_exposed_sats / 100_000_000.0, 8),
            "categories": categories,
            "by_script_type": by_type,
            "cross_address_reused_keys": len(reuse_rows),
        }

    def _normalize_rpc_or_fixture_block(self, raw_block: dict[str, Any]) -> dict[str, Any]:
        height = int(raw_block["height"])
        bhash = str(raw_block["hash"])
        prev_hash = str(raw_block.get("previousblockhash") or raw_block.get("prev_hash") or "")
        timestamp = int(raw_block.get("time") or raw_block.get("timestamp") or 0)
        txs = raw_block.get("tx") or raw_block.get("transactions") or []
        norm_txs = []
        for tx in txs:
            txid = str(tx["txid"])
            norm_in = []
            for vin in tx.get("vin") or tx.get("inputs") or []:
                if "coinbase" in vin:
                    continue
                if "prev_txid" in vin:
                    norm_in.append({
                        "prev_txid": str(vin["prev_txid"]),
                        "prev_vout": int(vin["prev_vout"]),
                        "script_sig_hex": vin.get("script_sig_hex"),
                        "witness_hex": list(vin.get("witness_hex") or []),
                    })
                else:
                    ss = vin.get("scriptSig", {}).get("hex") if isinstance(vin.get("scriptSig"), dict) else None
                    norm_in.append({
                        "prev_txid": str(vin["txid"]),
                        "prev_vout": int(vin["vout"]),
                        "script_sig_hex": ss,
                        "witness_hex": list(vin.get("txinwitness") or []),
                    })
            norm_out = []
            for vout in tx.get("vout") or tx.get("outputs") or []:
                if "value_sats" in vout:
                    sats = int(vout["value_sats"])
                    spk_hex = str(vout["script_pubkey_hex"])
                    idx = int(vout["vout"])
                else:
                    sats = int(round(float(vout["value"]) * 100_000_000))
                    spk_hex = str(vout["scriptPubKey"]["hex"])
                    idx = int(vout["n"])
                norm_out.append({
                    "vout": idx,
                    "value_sats": sats,
                    "script_pubkey_hex": spk_hex,
                })
            norm_txs.append({"txid": txid, "inputs": norm_in, "outputs": norm_out})
        return {
            "height": height,
            "hash": bhash,
            "prev_hash": prev_hash,
            "timestamp": timestamp,
            "transactions": norm_txs,
        }

    def process_block(self, raw_block: dict[str, Any]) -> list[FindingRecord]:
        block = self._normalize_rpc_or_fixture_block(raw_block)
        height = block["height"]
        bhash = block["hash"]
        prev_hash = block["prev_hash"]

        tip = self.current_tip()
        if tip is not None:
            tip_h, tip_hash = tip
            if height <= tip_h:
                raise ChainReorgError(height, tip_hash, prev_hash)
            if height != tip_h + 1:
                raise ValueError(f"non-contiguous block height: tip={tip_h}, got {height}")
            if prev_hash != tip_hash:
                raise ChainReorgError(height, tip_hash, prev_hash)

        before_summary = self.exposure_summary()
        total_before = int(before_summary["total_exposed_sats"])

        created_ops: list[str] = []
        spent_rows: list[dict[str, Any]] = []
        large_utxos: list[dict[str, Any]] = []
        reuse_keys_triggered: set[str] = set()
        new_p2tr_count = 0

        with self._connect() as conn:
            for tx in block["transactions"]:
                txid = tx["txid"]
                for inp in tx["inputs"]:
                    op = f"{inp['prev_txid']}:{inp['prev_vout']}"
                    prev_row = conn.execute(
                        "SELECT * FROM bitcoin_utxos WHERE outpoint = ?",
                        (op,),
                    ).fetchone()
                    revealed = extract_revealed_pubkeys_from_spend(
                        inp["script_sig_hex"], inp["witness_hex"]
                    )

                    if prev_row is not None:
                        spent_rows.append(dict(prev_row))
                        conn.execute("DELETE FROM bitcoin_utxos WHERE outpoint = ?", (op,))
                        if prev_row["script_hash_hex"] and revealed:
                            conn.execute(
                                "INSERT OR IGNORE INTO revealed_hashes (script_hash_hex, first_seen_height) VALUES (?, ?)",
                                (prev_row["script_hash_hex"], height),
                            )
                        stype_label = str(prev_row["script_type"])
                    else:
                        stype_label = "SPEND_UNKNOWN_PREVOUT"

                    for pk in revealed:
                        xk = canonical_x_only_key(pk)
                        conn.execute(
                            "INSERT OR IGNORE INTO revealed_pubkeys (x_only_key, address_type, first_seen_height) VALUES (?, ?, ?)",
                            (xk, stype_label, height),
                        )
                        distinct = conn.execute(
                            "SELECT COUNT(DISTINCT address_type) AS cnt FROM revealed_pubkeys WHERE x_only_key = ?",
                            (xk,),
                        ).fetchone()["cnt"]
                        if int(distinct) > 1:
                            reuse_keys_triggered.add(xk)

                for out in tx["outputs"]:
                    cls = classify_script_pubkey_hex(out["script_pubkey_hex"])
                    if cls.script_type == ScriptExposureType.OP_RETURN:
                        continue
                    op = f"{txid}:{out['vout']}"
                    created_ops.append(op)
                    if cls.script_type == ScriptExposureType.P2TR:
                        new_p2tr_count += 1

                    conn.execute(
                        """
                        INSERT OR REPLACE INTO bitcoin_utxos (
                            outpoint, txid, vout, value_sats, block_height,
                            script_type, rule_id, script_pubkey_hex,
                            exposed_at_rest, pubkeys_json, script_hash_hex
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            op,
                            txid,
                            out["vout"],
                            out["value_sats"],
                            height,
                            cls.script_type.value,
                            cls.rule_id,
                            out["script_pubkey_hex"],
                            int(cls.exposed_at_rest),
                            json.dumps(list(cls.extracted_pubkeys_hex)),
                            cls.script_hash_hex,
                        ),
                    )
                    for pk in cls.extracted_pubkeys_hex:
                        xk = canonical_x_only_key(pk)
                        conn.execute(
                            "INSERT OR IGNORE INTO revealed_pubkeys (x_only_key, address_type, first_seen_height) VALUES (?, ?, ?)",
                            (xk, cls.script_type.value, height),
                        )
                        distinct = conn.execute(
                            "SELECT COUNT(DISTINCT address_type) AS cnt FROM revealed_pubkeys WHERE x_only_key = ?",
                            (xk,),
                        ).fetchone()["cnt"]
                        if int(distinct) > 1:
                            reuse_keys_triggered.add(xk)

                    if cls.exposed_at_rest and (
                        self.policy.large_utxo_threshold_sats > 0
                        and out["value_sats"] >= self.policy.large_utxo_threshold_sats
                    ):
                        large_utxos.append({
                            "txid": txid,
                            "vout": out["vout"],
                            "value_sats": out["value_sats"],
                            "script_type": cls.script_type.value,
                            "rule_id": cls.rule_id,
                            "script_pubkey_hex": out["script_pubkey_hex"],
                        })

            undo_payload = json.dumps({
                "created_outpoints": created_ops,
                "spent_rows": spent_rows,
            })
            conn.execute(
                """
                INSERT OR REPLACE INTO bitcoin_blocks (height, block_hash, prev_hash, timestamp, undo_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (height, bhash, prev_hash, block["timestamp"], undo_payload),
            )

        after_summary = self.exposure_summary()
        total_after = int(after_summary["total_exposed_sats"])
        p2tr_info = after_summary["by_script_type"].get("P2TR", {"utxo_count": 0, "sats": 0})
        p2pk_info = after_summary["by_script_type"].get("P2PK", {"utxo_count": 0, "sats": 0})
        p2ms_info = after_summary["by_script_type"].get("P2MS", {"utxo_count": 0, "sats": 0})
        now = utc_now_iso()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO exposure_snapshots (
                    height, block_hash, network, active_exposed_utxos, total_exposed_sats,
                    p2tr_utxos, p2tr_sats, p2pk_sats, p2ms_sats, reused_keys_count, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    height,
                    bhash,
                    self.policy.network_label,
                    after_summary["active_exposed_utxos"],
                    total_after,
                    p2tr_info["utxo_count"],
                    p2tr_info["sats"],
                    p2pk_info["sats"],
                    p2ms_info["sats"],
                    after_summary["cross_address_reused_keys"],
                    now,
                ),
            )

        findings: list[FindingRecord] = []

        if self.policy.emit_informational_p2tr_summary and new_p2tr_count > 0:
            findings.append(
                FindingRecord(
                    id=f"QSH-BTC-P2TR-BLK-{height}",
                    title=f"Block {height} observed {new_p2tr_count} new P2TR outputs",
                    category="bitcoin-quantum-exposure",
                    component="qshield-bitcoin-monitor",
                    affected_version=self.policy.network_label,
                    severity=Severity.INFORMATIONAL,
                    confidence=FindingStatus.CONFIRMED,
                    cwe=["CWE-327"],
                    description=(
                        f"Block {height} ({bhash}) created {new_p2tr_count} Taproot outputs. "
                        f"Active P2TR exposure: {p2tr_info['sats']} sats across {p2tr_info['utxo_count']} UTXOs."
                    ),
                    reproduction=f"qshield bitcoin scan-blocks --start-height {height} --end-height {height}",
                    evidence=[f"block_height={height}", f"block_hash={bhash}", "rule=019"],
                    impact="Structural public key exposure on-chain; does not imply private-key recovery.",
                    remediation="Monitor active P2TR balance against post-quantum migration roadmap.",
                    regression_test="cargo test -p qshield-bitcoin-monitor",
                    verification_status="confirmed",
                    authorization_scope=self.policy.network_label,
                    discovered_at=now,
                    verified_at=now,
                    quantum_risk_class=QuantumRiskClass.QUANTUM_EXPOSURE,
                    current_exploitability="NOT_DEMONSTRATED",
                    quantum_exposure=True,
                    human_approval_required=True,
                )
            )

        for u in large_utxos:
            findings.append(
                FindingRecord(
                    id=f"QSH-BTC-{u['rule_id']}-{u['txid'][:8]}-{u['vout']}",
                    title=f"Large {u['script_type']} quantum-exposed UTXO ({u['value_sats']} sats) at block {height}",
                    category="bitcoin-quantum-exposure",
                    component="qshield-bitcoin-monitor",
                    affected_version=self.policy.network_label,
                    severity=Severity.MEDIUM,
                    confidence=FindingStatus.CONFIRMED,
                    cwe=["CWE-327"],
                    description=(
                        f"Outpoint {u['txid']}:{u['vout']} holds {u['value_sats']} sats in {u['script_type']} "
                        f"at block {height}, exceeding threshold {self.policy.large_utxo_threshold_sats} sats."
                    ),
                    reproduction=f"Inspect outpoint {u['txid']}:{u['vout']} at block {height}",
                    evidence=[f"rule={u['rule_id']}", f"scriptPubKey={u['script_pubkey_hex']}"],
                    impact="Long-term quantum key-exposure concentration above alert threshold.",
                    remediation="Track output until spent or migrated to hash/PQC-protected custody.",
                    regression_test="qshield bitcoin exposure-summary",
                    verification_status="confirmed",
                    authorization_scope=self.policy.network_label,
                    discovered_at=now,
                    verified_at=now,
                    quantum_risk_class=QuantumRiskClass.QUANTUM_EXPOSURE,
                    current_exploitability="NOT_DEMONSTRATED",
                    quantum_exposure=True,
                    human_approval_required=True,
                )
            )

        with self._connect() as conn:
            for xk in sorted(reuse_keys_triggered):
                trows = conn.execute(
                    "SELECT address_type FROM revealed_pubkeys WHERE x_only_key = ? ORDER BY address_type",
                    (xk,),
                ).fetchall()
                types = [str(r["address_type"]) for r in trows]
                findings.append(
                    FindingRecord(
                        id=f"QSH-BTC-022-{xk[:12]}",
                        title=f"Cross-address public-key reuse detected across [{', '.join(types)}]",
                        category="bitcoin-key-reuse",
                        component="qshield-bitcoin-monitor",
                        affected_version=self.policy.network_label,
                        severity=Severity.HIGH,
                        confidence=FindingStatus.CONFIRMED,
                        cwe=["CWE-323"],
                        description=(
                            f"Public key {xk} observed across distinct address types ({', '.join(types)}) "
                            f"at block {height}, losing hash-only protection for shared outputs."
                        ),
                        reproduction=f"Inspect revealed_pubkeys row x_only_key={xk}",
                        evidence=["rule=022", f"x_only_key={xk}", f"block_height={height}"],
                        impact="Multiple address classes share a revealed secp256k1 key.",
                        remediation="Rotate keys and avoid address/pubkey reuse across script types.",
                        regression_test="python/tests/test_bitcoin_monitor.py",
                        verification_status="confirmed",
                        authorization_scope=self.policy.network_label,
                        discovered_at=now,
                        verified_at=now,
                        quantum_risk_class=QuantumRiskClass.QUANTUM_EXPOSURE,
                        current_exploitability="NOT_DEMONSTRATED",
                        quantum_exposure=True,
                        human_approval_required=True,
                    )
                )

        delta = abs(total_after - total_before)
        if self.policy.material_exposure_delta_sats > 0 and delta >= self.policy.material_exposure_delta_sats:
            findings.append(
                FindingRecord(
                    id=f"QSH-BTC-DELTA-{height}",
                    title=f"Material quantum-exposed BTC delta ({delta} sats at block {height})",
                    category="bitcoin-quantum-exposure",
                    component="qshield-bitcoin-monitor",
                    affected_version=self.policy.network_label,
                    severity=Severity.MEDIUM,
                    confidence=FindingStatus.CONFIRMED,
                    cwe=["CWE-327"],
                    description=f"Total exposed balance shifted from {total_before} to {total_after} sats at block {height}.",
                    reproduction=f"qshield bitcoin exposure-summary",
                    evidence=[f"block_height={height}", f"delta_sats={delta}"],
                    impact="Significant aggregate shift in quantum-exposed UTXO set.",
                    remediation="Review exposure_snapshots table at block height.",
                    regression_test="python/tests/test_bitcoin_monitor.py",
                    verification_status="confirmed",
                    authorization_scope=self.policy.network_label,
                    discovered_at=now,
                    verified_at=now,
                    quantum_risk_class=QuantumRiskClass.QUANTUM_EXPOSURE,
                    current_exploitability="NOT_DEMONSTRATED",
                    quantum_exposure=True,
                    human_approval_required=True,
                )
            )

        for rec in findings:
            self.db.upsert_finding(rec)
        return findings

    def rollback_to_height(self, keep_height: int) -> tuple[list[str], FindingRecord | None]:
        rolled_hashes: list[str] = []
        with self._connect() as conn:
            stale = conn.execute(
                "SELECT * FROM bitcoin_blocks WHERE height > ? ORDER BY height DESC",
                (keep_height,),
            ).fetchall()
            if not stale:
                return [], None
            for blk in stale:
                rolled_hashes.append(str(blk["block_hash"]))
                undo = json.loads(blk["undo_json"])
                for op in undo.get("created_outpoints", []):
                    conn.execute("DELETE FROM bitcoin_utxos WHERE outpoint = ?", (op,))
                for row in undo.get("spent_rows", []):
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO bitcoin_utxos (
                            outpoint, txid, vout, value_sats, block_height,
                            script_type, rule_id, script_pubkey_hex,
                            exposed_at_rest, pubkeys_json, script_hash_hex
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            row["outpoint"],
                            row["txid"],
                            row["vout"],
                            row["value_sats"],
                            row["block_height"],
                            row["script_type"],
                            row["rule_id"],
                            row["script_pubkey_hex"],
                            row["exposed_at_rest"],
                            row["pubkeys_json"],
                            row["script_hash_hex"],
                        ),
                    )
            conn.execute("DELETE FROM bitcoin_blocks WHERE height > ?", (keep_height,))
            conn.execute("DELETE FROM exposure_snapshots WHERE height > ?", (keep_height,))

        now = utc_now_iso()
        reorg_finding = FindingRecord(
            id=f"QSH-BTC-REORG-{keep_height}",
            title=f"Bitcoin chain reorganization reconciled ({len(rolled_hashes)} block(s) rolled back to height {keep_height})",
            category="bitcoin-chain-reconciliation",
            component="qshield-bitcoin-monitor",
            affected_version=self.policy.network_label,
            severity=Severity.MEDIUM,
            confidence=FindingStatus.CONFIRMED,
            description=(
                f"Rolled back disconnected block(s): {', '.join(rolled_hashes)}. "
                "UTXO exposure snapshots reconciled cleanly."
            ),
            reproduction=f"Inspect bitcoin_blocks and exposure_snapshots after height {keep_height}.",
            evidence=rolled_hashes,
            impact="Transient exposure changes from orphaned blocks reverted.",
            remediation="Require confirmation depth >= 6 for settled exposure accounting.",
            regression_test="python/tests/test_bitcoin_monitor.py",
            verification_status="confirmed",
            authorization_scope=self.policy.network_label,
            discovered_at=now,
            verified_at=now,
            event_kind=EventKind.SCANNER_FAILURE,
        )
        self.db.upsert_finding(reorg_finding)
        return rolled_hashes, reorg_finding

    def sync_from_rpc(
        self,
        rpc: BitcoinCoreRpcClient,
        start_height: int,
        end_height: int,
    ) -> list[FindingRecord]:
        all_findings: list[FindingRecord] = []
        for h in range(start_height, end_height + 1):
            bhash = rpc.get_block_hash(h)
            raw_blk = rpc.get_block(bhash, verbosity=2)
            try:
                all_findings.extend(self.process_block(raw_blk))
            except ChainReorgError as err:
                # Step backwards until canonical parent matches
                rewind_h = err.height - 1
                while rewind_h > 0:
                    canon_hash = rpc.get_block_hash(rewind_h)
                    with self._connect() as conn:
                        local_row = conn.execute(
                            "SELECT block_hash FROM bitcoin_blocks WHERE height = ?",
                            (rewind_h,),
                        ).fetchone()
                    if local_row and local_row["block_hash"] == canon_hash:
                        break
                    rewind_h -= 1
                _, reorg_f = self.rollback_to_height(rewind_h)
                if reorg_f is not None:
                    all_findings.append(reorg_f)
                for replay_h in range(rewind_h + 1, h + 1):
                    replay_hash = rpc.get_block_hash(replay_h)
                    replay_blk = rpc.get_block(replay_hash, verbosity=2)
                    all_findings.extend(self.process_block(replay_blk))
        return all_findings
