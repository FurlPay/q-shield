"""Crash Recovery, WAL Quarantine & State Restart Persistence Suite."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from qshield.pqsb_hardening import ResumeScanCursor  # noqa: E402


class CrashRecoveryTests(unittest.TestCase):
    def test_rust_wal_crash_quarantine_prevents_ots_reuse(self) -> None:
        subprocess.run(
            [
                "cargo",
                "test",
                "--manifest-path",
                str(ROOT / "crates" / "Cargo.toml"),
                "--offline",
                "-p",
                "qshield-auth",
                "--test",
                "phase2_security",
                "crash_recovery_quarantines_uncommitted_ots_leaf_permanently",
            ],
            check=True,
        )

    def test_python_utxo_cursor_checkpoint_reload_resumes_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ckpt = Path(td) / "cursor.json"
            c1 = ResumeScanCursor()
            self.assertEqual(c1.ingest_batch(900_001, ["tx_a", "tx_b", "tx_a"]), ["tx_a", "tx_b"])
            self.assertEqual(c1.ingest_batch(900_002, ["tx_b", "tx_c"]), ["tx_c"])

            # Persist checkpoint atomically and reload fresh cursor after simulated crash
            ckpt.write_text(
                json.dumps(
                    {
                        "last_completed_height": c1.last_completed_height,
                        "matched_txids": c1.matched_txids,
                    }
                ),
                encoding="utf-8",
            )
            loaded = json.loads(ckpt.read_text(encoding="utf-8"))
            c2 = ResumeScanCursor(
                last_completed_height=loaded["last_completed_height"],
                matched_txids=list(loaded["matched_txids"]),
                seen_txids=set(loaded["matched_txids"]),
            )
            self.assertEqual(c2.last_completed_height, 900_002)
            self.assertEqual(c2.matched_txids, ["tx_a", "tx_b", "tx_c"])
            with self.assertRaises(ValueError):
                c2.ingest_batch(900_002, ["tx_rollback"])
            self.assertEqual(c2.ingest_batch(900_003, ["tx_c", "tx_d"]), ["tx_d"])


if __name__ == "__main__":
    unittest.main()
