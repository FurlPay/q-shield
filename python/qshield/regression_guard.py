"""Statistical & Cryptographic Size/Performance Regression Guard for CI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def check_regression(rust_json_path: Path, thresholds_path: Path) -> dict[str, object]:
    rust_data = json.loads(rust_json_path.read_text(encoding="utf-8"))
    thresholds = json.loads(thresholds_path.read_text(encoding="utf-8"))

    rows = rust_data.get("benchmarks", [])
    side = rust_data.get("side_channel_checks", [])
    min_samples = int(thresholds["min_samples_required"])
    failures: list[str] = []

    if not rows:
        failures.append("No benchmark rows recorded")

    row_map = {(r["division"], r["benchmark"], r["operation"]): r for r in rows}

    for r in rows:
        if int(r["samples"]) < min_samples:
            failures.append(f"Row {r['benchmark']}/{r['operation']} has N={r['samples']} < {min_samples}")
        if float(r["median_us"]) <= 0.0:
            failures.append(f"Row {r['benchmark']}/{r['operation']} invalid median_us={r['median_us']}")

    for expected in thresholds["expected_benchmarks"]:
        key = (expected["division"], expected["benchmark"], expected["operation"])
        row = row_map.get(key)
        if row is None:
            failures.append(f"Missing expected benchmark: {key}")
            continue
        if expected.get("exact_sig_or_proof_bytes") is not None:
            got_sz = row.get("sig_or_proof_bytes")
            if got_sz != expected["exact_sig_or_proof_bytes"]:
                failures.append(
                    f"Size drift at {key}: got {got_sz} B != expected {expected['exact_sig_or_proof_bytes']} B"
                )
        max_median = float(expected["max_ci_median_us"])
        if float(row["median_us"]) > max_median:
            failures.append(
                f"Latency regression at {key}: median {row['median_us']:.1f} us > ceiling {max_median:.1f} us"
            )

    for c in side:
        if not c.get("within_4_5_sigma", False):
            failures.append(f"Welch t-test failed for {c['primitive']}: t={c['welch_t_stat']}")

    try:
        display_path = rust_json_path.resolve().relative_to(ROOT.resolve()).as_posix()
    except ValueError:
        display_path = rust_json_path.name

    summary = {
        "rust_json": display_path,
        "benchmark_rows_checked": len(rows),
        "side_channel_checks": len(side),
        "all_n30_passed": all(int(r["samples"]) >= min_samples for r in rows),
        "welch_t_passed": all(bool(c.get("within_4_5_sigma", False)) for c in side),
        "failures": failures,
        "status": "PASS" if not failures else "FAIL",
    }
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Q-SHIELD benchmark regression checker")
    parser.add_argument(
        "--rust-json",
        type=Path,
        default=ROOT / "results" / "rust_benchmarks.json",
    )
    parser.add_argument(
        "--thresholds",
        type=Path,
        default=ROOT / "results" / "benchmark_regressions" / "baseline_thresholds.json",
    )
    args = parser.parse_args()
    summary = check_regression(args.rust_json, args.thresholds)
    print(json.dumps(summary, indent=2))
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
