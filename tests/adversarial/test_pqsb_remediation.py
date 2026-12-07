"""Phase 01 & Phase 03 PQSB Remediation & Differential Verification Tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE_ROOT = ROOT.parent
sys.path.insert(0, str(ROOT / "python"))

from qshield.pqsb_hardening import (  # noqa: E402
    PQSB_SCRIPT_LAYOUTS,
    ResumeScanCursor,
    audit_pqsb_profile,
    pqsb_forgery_mining_cost,
    pqsb_segwit_ways_log2,
    resolve_platform_tool,
    run_spawn_safe_workers,
    validate_solver_job_range,
)


def _square_worker(x: int) -> int:
    return x * x


class PqsbRemediationTests(unittest.TestCase):
    def test_f01_layout_reconciliation_and_capacity_audit(self) -> None:
        self.assertEqual(PQSB_SCRIPT_LAYOUTS["segwit_91"].params, (110, 8, 4))
        self.assertEqual(PQSB_SCRIPT_LAYOUTS["segwit_91"].script_bytes, 2629)
        self.assertEqual(PQSB_SCRIPT_LAYOUTS["segwit_91"].mainnet_block, 978_653)

        bad = audit_pqsb_profile(
            merkle_height=4,
            expected_lifetime_withdrawals=32,
            sunset_block=978_653,
            uses_fork_pool=True,
            uses_max_hits_one=True,
        )
        self.assertFalse(bad.is_capacity_safe)
        self.assertEqual(len(bad.issues), 4)

        good = audit_pqsb_profile(merkle_height=10, expected_lifetime_withdrawals=100)
        self.assertTrue(good.is_capacity_safe)
        self.assertEqual(len(good.issues), 0)

    def test_f03_resume_cursor_and_f04_uint32_overflow_guards(self) -> None:
        cur = ResumeScanCursor()
        self.assertEqual(cur.ingest_batch(978_542, ["tx1", "tx2"]), ["tx1", "tx2"])
        self.assertEqual(cur.ingest_batch(978_653, ["tx2", "tx3"]), ["tx3"])
        self.assertEqual(cur.matched_txids, ["tx1", "tx2", "tx3"])
        with self.assertRaises(ValueError):
            cur.ingest_batch(978_653, [])

        validate_solver_job_range(500_000_000, 1 << 29)
        validate_solver_job_range(0xFFFF_FFF0, 16)
        with self.assertRaises(OverflowError):
            validate_solver_job_range(0xFFFF_FFF0, 17)
        with self.assertRaises(ValueError):
            validate_solver_job_range(0, 0)

    def test_f05_cross_platform_spawn_and_exe_resolution(self) -> None:
        res = run_spawn_safe_workers(_square_worker, [2, 3, 5, 7], max_workers=2)
        self.assertEqual(res, [4, 9, 25, 49])
        self.assertEqual(resolve_platform_tool("bitcoind", is_windows=True), "bitcoind.exe")
        self.assertEqual(resolve_platform_tool("bitcoind", is_windows=False), "bitcoind")
        self.assertEqual(resolve_platform_tool("qsb_verify.exe", is_windows=True), "qsb_verify.exe")

    def test_differential_ways_and_economic_formulas_against_pqsb_model(self) -> None:
        self.assertAlmostEqual(pqsb_segwit_ways_log2(79, 9, 4), 55.33, delta=0.05)
        self.assertAlmostEqual(pqsb_segwit_ways_log2(110, 8, 4), 53.43, delta=0.05)
        with self.assertRaises(ValueError):
            pqsb_segwit_ways_log2(23, 11, 11)
        econ = pqsb_forgery_mining_cost(91.42)
        self.assertGreater(econ["subsidy_cost_btc"], 30_000.0)

        # Differential check against upstream qsb2 Python package if present in parent checkout
        app_dir = WORKSPACE_ROOT / "PQSB-main" / "PQSB-main" / "pqai-btc-everything" / "implementation-app"
        if app_dir.is_dir():
            out = subprocess.check_output(
                [
                    sys.executable,
                    "-c",
                    (
                        "import json, sys; sys.path.insert(0, r'" + str(app_dir) + "'); "
                        "from qsb2 import predicate, p2wsh_pins; "
                        "print(json.dumps({'d58': predicate.delta(58), 'd59': predicate.delta(59), "
                        "'l80': list(p2wsh_pins.LEVELS[80]), 'l88': list(p2wsh_pins.LEVELS[88])}))"
                    ),
                ],
                text=True,
            )
            upstream = json.loads(out.strip())
            self.assertEqual(upstream["l80"][1], 79)
            self.assertEqual(upstream["l88"][1], 79)
            self.assertGreater(upstream["d59"], upstream["d58"])

    def test_rust_pqsb_crates_targeted_f03_f04_f07_f11_pass(self) -> None:
        # Runs offline targeted unit suites verifying F-03/F-04 solver & F-07/F-11 vault defenses
        env = os.environ.copy()
        proc = subprocess.run(
            [
                "cargo",
                "test",
                "--manifest-path",
                str(ROOT / "crates" / "Cargo.toml"),
                "--offline",
                "-p",
                "pqsb-signatures",
                "-p",
                "pqsb-key-management",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
