"""Concurrency & OTS Single-Use Safety Verification Suite."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from qshield.pqsb_hardening import run_spawn_safe_workers  # noqa: E402


def _eval_slot(idx: int) -> dict[str, int]:
    return {"chunk_id": idx, "doubled": idx * 2}


class ConcurrencySafetyTests(unittest.TestCase):
    def test_rust_8_thread_vault_zero_ots_reuse(self) -> None:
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
                "concurrent_multithread_vault_never_reuses_ots_leaf",
            ],
            check=True,
        )

    def test_python_spawn_context_worker_isolation(self) -> None:
        results = run_spawn_safe_workers(_eval_slot, [11, 22, 33, 44], max_workers=2)
        self.assertEqual(len(results), 4)
        self.assertEqual([r["chunk_id"] for r in results], [11, 22, 33, 44])
        self.assertEqual([r["doubled"] for r in results], [22, 44, 66, 88])


if __name__ == "__main__":
    unittest.main()
