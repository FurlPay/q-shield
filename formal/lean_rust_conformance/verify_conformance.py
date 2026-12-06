"""Formal Verification & Lean-to-Rust Conformance Verifier for Q-SHIELD Phase 2.1."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from qshield.canonical import WithdrawalIntent  # noqa: E402


def verify_lean_audit_and_extract_vector() -> tuple[list[str], str]:
    lean_dir = ROOT / "lean"
    proc = subprocess.run(
        ["elan", "run", "leanprover/lean4:v4.35.0", "lake", "env", "lean", "Audit.lean"],
        cwd=str(lean_dir),
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Lean audit failed:\n{proc.stdout}\n{proc.stderr}")

    combined = proc.stdout + "\n" + proc.stderr
    if "sorryAx" in combined:
        raise RuntimeError(f"Lean audit contains sorryAx:\n{combined}")

    audited_theorems = re.findall(
        r"'([^']+)' (?:depends on axioms:|does not depend on any axioms)", combined
    )
    match = re.search(r"CONFORMANCE_VECTOR_0_HEX=([0-9a-f]+)", combined)
    if not match:
        raise RuntimeError(f"Missing CONFORMANCE_VECTOR_0_HEX in Lean output:\n{combined}")
    return audited_theorems, match.group(1)


def main() -> int:
    registry_path = ROOT / "formal" / "invariant_registry" / "invariants.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8"))

    audited_theorems, lean_hex = verify_lean_audit_and_extract_vector()
    expected_python_intent = WithdrawalIntent(
        domain_tag="FURLPAY-QSHIELD-AUTH-V1",
        chain_id=0,
        vault_id="vault-alpha",
        seq_nonce=1,
        ots_index=0,
        rail_id="btc-p2mr",
        recipient="bc1ztest",
        amount_sat=100000,
    )
    py_hex = expected_python_intent.canonical_hex()
    if lean_hex != py_hex:
        raise AssertionError(f"Lean vs Python canonical hex mismatch!\nLean:   {lean_hex}\nPython: {py_hex}")

    # Verify every Lean theorem in registry is actually covered by Audit.lean
    missing_from_audit = []
    for inv in registry["invariants"]:
        for thm in inv["lean_theorems"]:
            if thm not in audited_theorems:
                missing_from_audit.append(thm)
    if missing_from_audit:
        raise AssertionError(f"Theorems in registry not audited in Audit.lean: {missing_from_audit}")

    summary = {
        "lean_toolchain": registry["lean_toolchain"],
        "audited_theorems_count": len(audited_theorems),
        "audited_theorems": audited_theorems,
        "conformance_vector_0_canonical_hex": lean_hex,
        "lean_python_canonical_match": True,
        "sorry_free": True,
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
