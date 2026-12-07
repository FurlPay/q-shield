"""Formal Verification & Lean-to-Rust Conformance Verifier for Q-SHIELD."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from qshield.benchmark_lab import count_lean_theorems  # noqa: E402
from qshield.canonical import WithdrawalIntent  # noqa: E402


EXPECTED_VECTORS: dict[str, WithdrawalIntent] = {
    "CONFORMANCE_VECTOR_0_HEX": WithdrawalIntent(
        domain_tag="FURLPAY-QSHIELD-AUTH-V1",
        chain_id=0,
        vault_id="vault-alpha",
        seq_nonce=1,
        ots_index=0,
        rail_id="btc-p2mr",
        recipient="bc1ztest",
        amount_sat=100000,
    ),
    "CONFORMANCE_VECTOR_1_HEX": WithdrawalIntent(
        domain_tag="FURLPAY-QSHIELD-AUTH-V1",
        chain_id=0,
        vault_id="",
        seq_nonce=0,
        ots_index=0,
        rail_id="",
        recipient="",
        amount_sat=0,
    ),
    "CONFORMANCE_VECTOR_2_HEX": WithdrawalIntent(
        domain_tag="FURLPAY-QSHIELD-AUTH-V1",
        chain_id=(1 << 64) - 1,
        vault_id="vault-max",
        seq_nonce=(1 << 64) - 1,
        ots_index=(1 << 64) - 1,
        rail_id="eth-erc4337",
        recipient="0xdeadbeef",
        amount_sat=(1 << 64) - 1,
    ),
    "CONFORMANCE_VECTOR_3_HEX": WithdrawalIntent(
        domain_tag="FURLPAY-QSHIELD-AUTH-V1",
        chain_id=1,
        vault_id="vault-a",
        seq_nonce=42,
        ots_index=7,
        rail_id="btc-p2m",
        recipient="rbc1ztest",
        amount_sat=100000,
    ),
}


def verify_lean_audit_and_extract_vectors() -> tuple[list[str], dict[str, str]]:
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
    vectors: dict[str, str] = {}
    for key in EXPECTED_VECTORS:
        match = re.search(rf"{key}=([0-9a-f]+)", combined)
        if not match:
            raise RuntimeError(f"Missing {key} in Lean output:\n{combined}")
        vectors[key] = match.group(1)
    return audited_theorems, vectors


def main() -> int:
    registry_path = ROOT / "formal" / "invariant_registry" / "invariants.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8"))

    theorem_count_source, sorry_source = count_lean_theorems(ROOT / "lean")
    audited_theorems, lean_vectors = verify_lean_audit_and_extract_vectors()

    for vec_name, intent in EXPECTED_VECTORS.items():
        lean_hex = lean_vectors[vec_name]
        py_hex = intent.canonical_hex()
        if lean_hex != py_hex:
            raise AssertionError(
                f"Lean vs Python canonical hex mismatch on {vec_name}!\nLean:   {lean_hex}\nPython: {py_hex}"
            )

    missing_from_audit = []
    for inv in registry["invariants"]:
        for thm in inv["lean_theorems"]:
            if thm not in audited_theorems:
                missing_from_audit.append(thm)
    if missing_from_audit:
        raise AssertionError(f"Theorems in registry not audited in Audit.lean: {missing_from_audit}")

    if len(audited_theorems) != theorem_count_source or sorry_source != 0:
        raise AssertionError(
            f"Incomplete theorem audit coverage: {len(audited_theorems)} audited != {theorem_count_source} declared (sorry={sorry_source})"
        )

    summary = {
        "lean_toolchain": registry["lean_toolchain"],
        "theorem_count_source": theorem_count_source,
        "audited_theorems_count": len(audited_theorems),
        "audit_coverage_percent": 100.0,
        "audited_theorems": audited_theorems,
        "conformance_vectors_verified": len(lean_vectors),
        "lean_python_canonical_match": True,
        "sorry_free": True,
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
