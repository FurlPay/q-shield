"""CLI entry point for reproducible FurlPay Q-SHIELD simulations and audits."""

from __future__ import annotations

import json
import sys
from .alerts.cli import main as alerts_cli_main
from .chainadapter.cli import main as chain_cli_main
from .attack_model import (
    CHAIN_SPECS,
    grover_pow_comparison,
    on_spend_interception_probability,
    rbf_bidding_threshold,
    validator_supermajority_days,
)
from .circuit_model import (
    FAST_SUPERCONDUCTING_SURFACE,
    SLOW_NEUTRAL_ATOM_CULTIVATION,
    estimate_ecdlp_resources,
)
from .posture import assess_portfolio
from .pqsb_hardening import audit_pqsb_profile, compare_bip360_script_safety


def build_report() -> dict[str, object]:
    low_gate = estimate_ecdlp_resources(
        field_bits=256,
        variant="low_gate",
        curve_name="secp256k1",
        platform=FAST_SUPERCONDUCTING_SURFACE,
        primed=True,
    )
    low_qubit = estimate_ecdlp_resources(
        field_bits=256,
        variant="low_qubit",
        curve_name="secp256k1",
        platform=FAST_SUPERCONDUCTING_SURFACE,
        primed=True,
    )
    slow_ecdlp = estimate_ecdlp_resources(
        field_bits=256,
        variant="low_gate",
        curve_name="secp256k1",
        platform=SLOW_NEUTRAL_ATOM_CULTIVATION,
        primed=True,
    )
    parallel_11 = estimate_ecdlp_resources(
        field_bits=256,
        variant="low_gate",
        curve_name="secp256k1",
        platform=FAST_SUPERCONDUCTING_SURFACE,
        primed=True,
        parallel_machines=11,
    )

    on_spend = {
        key: on_spend_interception_probability(
            attack_time_minutes=low_gate.online_runtime_minutes,
            mean_block_time_minutes=spec.mean_block_interval_sec / 60.0,
            is_stochastic_pow=spec.is_stochastic_pow,
        )
        for key, spec in CHAIN_SPECS.items()
    }

    portfolio = assess_portfolio()
    pqsb_legacy_audit = audit_pqsb_profile(
        merkle_height=4,
        expected_lifetime_withdrawals=256,
        sunset_block=978_653,
        uses_fork_pool=True,
        uses_max_hits_one=True,
    )
    pqsb_hardened_audit = audit_pqsb_profile(
        merkle_height=10,
        expected_lifetime_withdrawals=512,
        sunset_block=None,
        uses_fork_pool=False,
        uses_max_hits_one=False,
    )

    return {
        "circuits": {
            "fast_low_gate_primed": low_gate.__dict__,
            "fast_low_qubit_primed": low_qubit.__dict__,
            "slow_neutral_atom_primed": slow_ecdlp.__dict__,
            "fast_11x_parallel": parallel_11.__dict__,
        },
        "on_spend_probabilities_9min": on_spend,
        "grover_pow": grover_pow_comparison(),
        "rbf_10_btc_utxo": rbf_bidding_threshold(10.0, 0.0005),
        "eth_beacon_2_3_supermajority": validator_supermajority_days(concentrated_operator_share=0.20),
        "pqsb_audits": {
            "legacy_gap_profile": pqsb_legacy_audit.__dict__,
            "qshield_hardened_profile": pqsb_hardened_audit.__dict__,
        },
        "bip360_comparison": [c.__dict__ for c in compare_bip360_script_safety()],
        "portfolio": portfolio.__dict__,
    }


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] == "chain":
        raise SystemExit(chain_cli_main(args[1:]))
    if args and args[0] in {"scan", "alerts", "report", "bitcoin", "cbom", "--db", "--findings-jsonl", "--delivery-jsonl", "--config"}:
        raise SystemExit(alerts_cli_main(args))
    print(json.dumps(build_report(), indent=2, default=str))


if __name__ == "__main__":
    main()
