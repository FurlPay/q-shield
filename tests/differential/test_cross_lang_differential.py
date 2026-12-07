"""Cross-language Differential Serialization & Domain-Separation Test Suite.

Verifies bit-for-bit byte parity and identical SHA-256 intent digests across:
  1. Lean 4.35.0 (`QShield.Conformance`)
  2. Rust (`qshield-fuzz --diff-intent` / `qshield-auth`)
  3. C++20 + OpenSSL 3.5.x (`cpp/qshield_diff --intent-hex`)
  4. Python (`qshield.canonical.WithdrawalIntent`)
"""

from __future__ import annotations

import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from qshield.canonical import KOALABEAR_P, WithdrawalIntent, check_koalabear  # noqa: E402
from qshield.pqsb_hardening import pqsb_segwit_ways_log2  # noqa: E402


def _find_rust_diff_bin() -> Path:
    exe = ".exe" if os.name == "nt" else ""
    rel = ROOT / "crates" / "target" / "release" / f"qshield-fuzz{exe}"
    if rel.exists():
        return rel
    dbg = ROOT / "crates" / "target" / "debug" / f"qshield-fuzz{exe}"
    if dbg.exists():
        return dbg
    subprocess.run(
        [
            "cargo",
            "build",
            "--manifest-path",
            str(ROOT / "crates" / "Cargo.toml"),
            "--release",
            "--offline",
            "-p",
            "qshield-fuzz",
        ],
        check=True,
    )
    return rel


def _run_rust_diff(intent: WithdrawalIntent) -> dict[str, str]:
    bin_path = _find_rust_diff_bin()
    payload = {
        "domain_tag": intent.domain_tag,
        "chain_id": intent.chain_id,
        "vault_id": intent.vault_id,
        "seq_nonce": intent.seq_nonce,
        "ots_index": intent.ots_index,
        "rail_id": intent.rail_id,
        "recipient": intent.recipient,
        "amount_sat": intent.amount_sat,
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(payload, tf)
        tmp_path = tf.name
    try:
        out = subprocess.check_output([str(bin_path), "--diff-intent", tmp_path], text=True)
        return json.loads(out.strip())
    finally:
        Path(tmp_path).unlink(missing_ok=True)


def _run_cpp_diff(intent: WithdrawalIntent) -> dict[str, str]:
    args = [
        "--intent-hex",
        intent.domain_tag.encode("utf-8").hex(),
        str(intent.chain_id),
        intent.vault_id.encode("utf-8").hex(),
        str(intent.seq_nonce),
        str(intent.ots_index),
        intent.rail_id.encode("utf-8").hex(),
        intent.recipient.encode("utf-8").hex(),
        str(intent.amount_sat),
    ]
    cpp_bin = ROOT / "cpp" / "qshield_diff"
    if platform.system() == "Windows":
        wsl_cpp = subprocess.check_output(["wsl", "wslpath", "-a", str(cpp_bin)], text=True).strip()
        cmd = ["wsl", wsl_cpp, *args]
    else:
        cmd = [str(cpp_bin), *args]
    out = subprocess.check_output(cmd, text=True)
    return json.loads(out.strip())


class CrossLanguageDifferentialTests(unittest.TestCase):
    def test_lean_rust_cpp_python_canonical_vector_0_parity(self) -> None:
        vec0 = WithdrawalIntent(
            domain_tag="FURLPAY-QSHIELD-AUTH-V1",
            chain_id=0,
            vault_id="vault-alpha",
            seq_nonce=1,
            ots_index=0,
            rail_id="btc-p2mr",
            recipient="bc1ztest",
            amount_sat=100000,
        )
        py_canon = vec0.canonical_hex()
        py_dig = vec0.digest_hex()
        rs_res = _run_rust_diff(vec0)
        cpp_res = _run_cpp_diff(vec0)

        self.assertEqual(py_canon, rs_res["canonical_hex"])
        self.assertEqual(py_canon, cpp_res["canonical_hex"])
        self.assertEqual(py_dig, rs_res["digest_hex"])
        self.assertEqual(py_dig, cpp_res["digest_hex"])

        # Also compare all 4 canonical vectors against Lean 4 executable evaluator (`QShield.Conformance`)
        lean_proc = subprocess.run(
            ["elan", "run", "leanprover/lean4:v4.35.0", "lake", "env", "lean", "Audit.lean"],
            cwd=str(ROOT / "lean"),
            capture_output=True,
            text=True,
            check=True,
        )
        combined = lean_proc.stdout + "\n" + lean_proc.stderr
        self.assertNotIn("sorryAx", combined)
        m = re.search(r"CONFORMANCE_VECTOR_0_HEX=([0-9a-f]+)", combined)
        self.assertIsNotNone(m)
        self.assertEqual(py_canon, m.group(1))
        for tag, intent_v in [
            (
                "CONFORMANCE_VECTOR_1_HEX",
                WithdrawalIntent("FURLPAY-QSHIELD-AUTH-V1", 0, "", 0, 0, "", "", 0),
            ),
            (
                "CONFORMANCE_VECTOR_2_HEX",
                WithdrawalIntent(
                    "FURLPAY-QSHIELD-AUTH-V1",
                    (1 << 64) - 1,
                    "vault-max",
                    (1 << 64) - 1,
                    (1 << 64) - 1,
                    "eth-erc4337",
                    "0xdeadbeef",
                    (1 << 64) - 1,
                ),
            ),
            (
                "CONFORMANCE_VECTOR_3_HEX",
                WithdrawalIntent(
                    "FURLPAY-QSHIELD-AUTH-V1",
                    1,
                    "vault-a",
                    42,
                    7,
                    "btc-p2m",
                    "rbc1ztest",
                    100000,
                ),
            ),
        ]:
            mv = re.search(rf"{tag}=([0-9a-f]+)", combined)
            self.assertIsNotNone(mv)
            self.assertEqual(intent_v.canonical_hex(), mv.group(1))
            self.assertEqual(intent_v.canonical_hex(), _run_rust_diff(intent_v)["canonical_hex"])
            self.assertEqual(intent_v.canonical_hex(), _run_cpp_diff(intent_v)["canonical_hex"])

    def test_adversarial_corpus_parity_across_rust_cpp_python(self) -> None:
        corpus = [
            WithdrawalIntent("FURLPAY-QSHIELD-AUTH-V1", 0, "", 0, 0, "", "", 0),
            WithdrawalIntent(
                "FURLPAY-QSHIELD-AUTH-V1",
                (1 << 64) - 1,
                "vault-\u00fcmlaut-\U0001f511",
                (1 << 64) - 1,
                (1 << 64) - 1,
                "eth-erc4337",
                "0xdeadbeef",
                (1 << 64) - 1,
            ),
            WithdrawalIntent(
                "FURLPAY-QSHIELD-AUTH-V1",
                1,
                "vault-a",
                42,
                7,
                "btc-p2m",
                "rbc1ztest",
                100000,
            ),
            WithdrawalIntent(
                "FURLPAY-QSHIELD-AUTH-V1",
                1,
                "vault-a",
                42,
                7,
                "btc-p2mr",
                "bc1ztest",
                100000,
            ),
        ]
        digests = set()
        for intent in corpus:
            py_c = intent.canonical_hex()
            py_d = intent.digest_hex()
            rs = _run_rust_diff(intent)
            cpp = _run_cpp_diff(intent)
            self.assertEqual(py_c, rs["canonical_hex"])
            self.assertEqual(py_c, cpp["canonical_hex"])
            self.assertEqual(py_d, rs["digest_hex"])
            self.assertEqual(py_d, cpp["digest_hex"])
            digests.add(py_d)

        # Length-prefixed boundary shift inputs (index 2 vs 3) MUST yield distinct digests
        self.assertEqual(len(digests), len(corpus))

    def test_boundary_validation_parity(self) -> None:
        self.assertEqual(check_koalabear(KOALABEAR_P - 1), KOALABEAR_P - 1)
        with self.assertRaises(ValueError):
            check_koalabear(KOALABEAR_P)
        with self.assertRaises(ValueError):
            pqsb_segwit_ways_log2(23, 11, 11)


if __name__ == "__main__":
    unittest.main()
