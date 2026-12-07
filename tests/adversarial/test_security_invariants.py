"""Adversarial Phase 2.1 Security & Verification Regression Suite."""

from __future__ import annotations

import platform
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class AdversarialSecurityTests(unittest.TestCase):
    def test_zk_forgery_and_auth_replay_suites(self) -> None:
        subprocess.run(
            [
                "cargo",
                "test",
                "--manifest-path",
                str(ROOT / "crates" / "Cargo.toml"),
                "--offline",
                "-p",
                "qshield-zk",
                "-p",
                "qshield-auth",
            ],
            check=True,
        )

    def test_cpp20_asan_ubsan_negative_suite(self) -> None:
        san_bin = ROOT / "cpp" / "qshield_san"
        if platform.system() == "Windows":
            wsl_san = subprocess.check_output(["wsl", "wslpath", "-a", str(san_bin)], text=True).strip()
            cmd = ["wsl", wsl_san, "--self-test"]
        else:
            cmd = [str(san_bin), "--self-test"]
        out = subprocess.check_output(cmd, text=True)
        self.assertIn('"cpp_diff_self_test":"PASS"', out)

    def test_lean_axiom_audit_and_conformance(self) -> None:
        subprocess.run(
            [sys.executable, str(ROOT / "formal" / "lean_rust_conformance" / "verify_conformance.py")],
            check=True,
        )


if __name__ == "__main__":
    unittest.main()
