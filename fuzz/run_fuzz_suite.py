"""Cross-language Q-SHIELD Phase 2.1 offline fuzzing & sanitizer runner."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    out_rust = ROOT / "results" / "fuzzing" / "rust_fuzz_report.json"
    out_rust.parent.mkdir(parents=True, exist_ok=True)

    rust_proc = subprocess.run(
        [
            "cargo",
            "run",
            "--manifest-path",
            str(ROOT / "crates" / "Cargo.toml"),
            "--release",
            "--offline",
            "-p",
            "qshield-fuzz",
            "--",
            "--seed",
            "20261206",
            "--iters",
            "2000",
            "--out",
            str(out_rust),
        ],
        capture_output=True,
        text=True,
        timeout=300,
    )
    if rust_proc.returncode != 0:
        print(rust_proc.stdout)
        print(rust_proc.stderr, file=sys.stderr)
        return rust_proc.returncode

    report = json.loads(out_rust.read_text(encoding="utf-8"))
    if not report["all_passed"] or report["total_invariant_violations"] != 0:
        raise AssertionError(f"Rust fuzzer reported violations: {report}")

    print(f"Rust offline fuzzer: PASS ({report['total_iterations']} adversarial iterations across {len(report['targets'])} targets)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
