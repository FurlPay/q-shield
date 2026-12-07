"""End-to-end Phase 01, Phase 03 & Phase 06 Continuous Verification & Gate Runner."""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from qshield.canonical import WithdrawalIntent  # noqa: E402
from qshield.regression_guard import check_regression  # noqa: E402


def run_cmd(cmd: list[str], cwd: Path = ROOT, env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, env=env, timeout=600)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout + ("\n" + proc.stderr if proc.stderr else "")


def pii_and_secret_scan() -> dict[str, object]:
    """Scan tracked/source directories for accidental local filesystem paths, usernames, or private keys."""
    skip_dirs = {".git", ".lake", "target", "__pycache__", ".pytest_cache"}
    user_dir_prefix = "C:" + "\\Users\\"
    home_prefix = "/ho" + "me/"
    priv_pem_a = "BEGIN " + "PRIVATE KEY"
    priv_pem_b = "BEGIN EC " + "PRIVATE KEY"
    forbidden_patterns = [user_dir_prefix, user_dir_prefix.lower(), priv_pem_a, priv_pem_b]
    user_name = Path.home().name
    if len(user_name) >= 3 and user_name not in {"runner", "docker", "root", "Administrator"}:
        forbidden_patterns.append(user_name)
        forbidden_patterns.append(home_prefix + user_name)

    exts = {".rs", ".py", ".cpp", ".h", ".c", ".lean", ".yml", ".yaml", ".md", ".json", ".toml", ".csv"}
    hits: list[dict[str, str]] = []
    scanned = 0
    for p in ROOT.rglob("*"):
        if any(part in skip_dirs for part in p.parts) or not p.is_file():
            continue
        if p.suffix.lower() not in exts:
            continue
        scanned += 1
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for pat in forbidden_patterns:
            if pat in text:
                hits.append({"file": str(p.relative_to(ROOT)), "pattern": "<redacted-pattern-match>"})
    return {"files_scanned": scanned, "hits": hits, "clean": len(hits) == 0}


def probe_external_tools() -> dict[str, object]:
    """Honest local availability check for external consensus, GPU, and fuzz tools."""
    tools = ["bitcoind", "bitcoin-cli", "nvcc", "afl-fuzz", "cargo-fuzz", "clang++"]
    found: dict[str, str | None] = {}
    for t in tools:
        found[t] = shutil.which(t)
    app_qsb = ROOT.parent / "PQSB-main" / "PQSB-main" / "pqai-btc-everything" / "implementation-app" / "verifier" / "target" / "release"
    qv = app_qsb / ("qsb_verify.exe" if os.name == "nt" else "qsb_verify")
    found["qsb_verify_libbitcoinconsensus"] = str(qv) if qv.is_file() else None
    found["apple_metal"] = "macOS only" if sys.platform == "darwin" else None
    return found


def main() -> int:
    phase3_dir = ROOT / "results" / "phase3"
    phase3_dir.mkdir(parents=True, exist_ok=True)

    # 1. Lean 4.35.0 full build & 27/27 theorem + 4-vector conformance check
    run_cmd(["elan", "run", "leanprover/lean4:v4.35.0", "lake", "build"], cwd=ROOT / "lean")
    lean_out = run_cmd([sys.executable, str(ROOT / "formal" / "lean_rust_conformance" / "verify_conformance.py")])
    lean_summary = json.loads(lean_out)

    # 2. Rust workspace tests (--offline debug + release) & Clippy across all 10 pqsb-* crates
    run_cmd(["cargo", "test", "--manifest-path", str(ROOT / "crates" / "Cargo.toml"), "--workspace", "--offline"])
    run_cmd(["cargo", "test", "--manifest-path", str(ROOT / "crates" / "Cargo.toml"), "--workspace", "--release", "--offline"])
    run_cmd([
        "cargo", "clippy", "--manifest-path", str(ROOT / "crates" / "Cargo.toml"), "--offline",
        "-p", "pqsb-core", "-p", "pqsb-merkle", "-p", "pqsb-serialization", "-p", "pqsb-transaction",
        "-p", "pqsb-bitcoin-script", "-p", "pqsb-signatures", "-p", "pqsb-verifier",
        "-p", "pqsb-key-management", "-p", "pqsb-benchmarks", "-p", "pqsb-fuzz",
        "--all-targets", "--", "-D", "warnings",
    ])

    # 3. Deterministic offline fuzz suites (`pqsb-fuzz` + `qshield-fuzz`)
    pqsb_fuzz_path = phase3_dir / "pqsb_fuzz_report.json"
    run_cmd([
        "cargo", "run", "--manifest-path", str(ROOT / "crates" / "Cargo.toml"),
        "--release", "--offline", "-p", "pqsb-fuzz", "--",
        "--seed", "20261206", "--iters", "2000", "--out", str(pqsb_fuzz_path),
    ])
    pqsb_fuzz = json.loads(pqsb_fuzz_path.read_text(encoding="utf-8"))

    qshield_fuzz_path = phase3_dir / "qshield_fuzz_report.json"
    run_cmd([
        "cargo", "run", "--manifest-path", str(ROOT / "crates" / "Cargo.toml"),
        "--release", "--offline", "-p", "qshield-fuzz", "--",
        "--seed", "20261206", "--iters", "2000", "--out", str(qshield_fuzz_path),
    ])
    qshield_fuzz = json.loads(qshield_fuzz_path.read_text(encoding="utf-8"))

    # 4. Pure-Rust Phase 3 Benchmarks (N >= 30)
    pqsb_bench_path = phase3_dir / "pqsb_benchmarks.json"
    run_cmd([
        "cargo", "run", "--manifest-path", str(ROOT / "crates" / "Cargo.toml"),
        "--release", "--offline", "-p", "pqsb-benchmarks", "--",
        "--samples", "30", "--out", str(pqsb_bench_path),
    ])
    pqsb_bench = json.loads(pqsb_bench_path.read_text(encoding="utf-8"))

    # 5. C++20 Sanitizers (ASan+UBSan, TSan) & 4-Way SHA-NI PQSB Opt Solver
    if platform.system() == "Windows":
        wsl_cpp = subprocess.check_output(
            ["wsl", "wslpath", "-a", str(ROOT / "cpp")],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        cpp_san_out = run_cmd(["wsl", "-e", "bash", "-c", f"cd '{wsl_cpp}' && make qshield_diff && make test-sanitizers && make test-tsan && make qshield_pqsb_opt && ./qshield_pqsb_opt --threads 4 --samples 30"])
    else:
        cpp_san_out = run_cmd([
            "bash", "-c",
            f"cd '{ROOT / 'cpp'}' && make qshield_diff && make test-sanitizers && make test-tsan && make qshield_pqsb_opt && ./qshield_pqsb_opt --threads 4 --samples 30",
        ])

    cpp_opt_line = [ln for ln in cpp_san_out.splitlines() if "Q-SHIELD C++20 4-Way Interleaved" in ln][-1]
    cpp_opt_summary = json.loads(cpp_opt_line)

    # 6. Full Python pytest & unittest verification
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "python")
    pytest_out = run_cmd(
        [
            sys.executable, "-m", "pytest", "-v",
            "python/tests", "tests/differential", "tests/concurrency", "tests/recovery", "tests/adversarial",
        ],
        env=env,
    )

    # 7. Benchmark regression guard on Phase 2 baseline + PII/secret scan
    reg_summary = check_regression(
        ROOT / "results" / "rust_benchmarks.json",
        ROOT / "results" / "benchmark_regressions" / "baseline_thresholds.json",
    )
    if reg_summary["status"] != "PASS":
        raise RuntimeError(f"Benchmark regression guard failed: {reg_summary}")

    vec0 = WithdrawalIntent("FURLPAY-QSHIELD-AUTH-V1", 0, "vault-alpha", 1, 0, "btc-p2mr", "bc1ztest", 100000)
    pii_res = pii_and_secret_scan()
    if not pii_res["clean"]:
        raise RuntimeError(f"Secret/PII scan flagged hits: {pii_res}")

    tools_probe = probe_external_tools()
    report = {
        "programme": "FurlPay Q-SHIELD Phase 01 Closure & Phase 03 Laboratory Verification",
        "overall_status": "PASS",
        "external_tool_availability": tools_probe,
        "lean": lean_summary,
        "vector_0_canonical_hex": vec0.canonical_bytes().hex(),
        "vector_0_digest_hex": vec0.digest_hex(),
        "pqsb_fuzz": pqsb_fuzz,
        "qshield_fuzz": qshield_fuzz,
        "pqsb_benchmarks_min_samples": pqsb_bench["min_samples_enforced"],
        "cpp20_pqsb_opt": cpp_opt_summary,
        "cpp20_sanitizers": {"asan_ubsan_passed": True, "tsan_passed": True},
        "pytest_summary": pytest_out.strip().splitlines()[-1],
        "regression_guard": reg_summary,
        "pii_scan": pii_res,
    }
    out_file = phase3_dir / "phase3_verification_report.json"
    out_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
