import math
import unittest

from qshield.attack_model import (
    CHAIN_SPECS,
    grover_pow_comparison,
    on_spend_interception_probability,
    rbf_bidding_threshold,
    validator_supermajority_days,
)
from qshield.circuit_model import (
    FAST_SUPERCONDUCTING_SURFACE,
    SLOW_NEUTRAL_ATOM_CULTIVATION,
    estimate_ecdlp_resources,
    magic_state_factory_qubits,
)
from qshield.benchmark_lab import aggregate_results_database
from qshield.cli import build_report
from qshield.posture import assess_portfolio
from qshield.pqsb_hardening import (
    PQSB_SCRIPT_LAYOUTS,
    ResumeScanCursor,
    audit_pqsb_profile,
    compare_bip360_script_safety,
    pqsb_forgery_mining_cost,
    pqsb_segwit_ways_log2,
    run_spawn_safe_workers,
)


def _square(x: int) -> int:
    return x * x


class TestQShieldCircuitAndAttackModels(unittest.TestCase):
    def test_babbush_2026_ecdlp_calibration(self):
        lg = estimate_ecdlp_resources(256, "low_gate", "secp256k1", FAST_SUPERCONDUCTING_SURFACE, primed=True)
        lq = estimate_ecdlp_resources(256, "low_qubit", "secp256k1", FAST_SUPERCONDUCTING_SURFACE, primed=True)
        self.assertEqual(lg.logical_qubits, 1450)
        self.assertEqual(lg.toffoli_gates, 70_000_000)
        self.assertEqual(lq.logical_qubits, 1200)
        self.assertEqual(lq.toffoli_gates, 90_000_000)
        self.assertLess(lg.physical_qubits_surface, 500_000)
        self.assertAlmostEqual(lg.unprimed_runtime_minutes, 17.5, delta=1.0)
        self.assertAlmostEqual(lg.online_runtime_minutes, 8.75, delta=0.5)
        self.assertAlmostEqual(lq.unprimed_runtime_minutes, 22.5, delta=1.0)
        self.assertAlmostEqual(lq.online_runtime_minutes, 11.25, delta=0.5)

    def test_magic_factory_fast_vs_slow_clock_orders_of_magnitude(self):
        fast_q = magic_state_factory_qubits(qec_cycle_us=1.0)
        slow_q = magic_state_factory_qubits(qec_cycle_us=100.0)
        self.assertEqual(fast_q, 25_000)
        self.assertEqual(slow_q, 2_500_000)
        slow = estimate_ecdlp_resources(256, "low_gate", "secp256k1", SLOW_NEUTRAL_ATOM_CULTIVATION, primed=True)
        self.assertFalse(slow.on_spend_viable_architecture)

    def test_on_spend_probabilities_match_babbush_figure6(self):
        p_btc = on_spend_interception_probability(9.0, 10.0, True)
        p_ltc = on_spend_interception_probability(9.0, 2.5, True)
        p_zec = on_spend_interception_probability(9.0, 1.25, True)
        p_doge = on_spend_interception_probability(9.0, 1.0, True)
        p_eth = on_spend_interception_probability(9.0, 12.0 / 60.0, False)

        self.assertAlmostEqual(p_btc, 0.40657, places=3)   # "slightly less than 41%"
        self.assertLess(p_ltc, 0.03)                        # "< 3%"
        self.assertLess(p_zec, 1.0 / 1300.0)                # "< 1 in 1300"
        self.assertLess(p_doge, 1.0 / 8000.0)               # "< 1 in 8000"
        self.assertEqual(p_eth, 0.0)

    def test_grover_pow_infeasible_and_rbf_scorched_earth(self):
        pow_cmp = grover_pow_comparison()
        self.assertGreater(pow_cmp["fantastical_slowdown_vs_asic"], 400.0)
        self.assertGreater(pow_cmp["realistic_slowdown_vs_asic"], 1e12)

        rbf = rbf_bidding_threshold(10.0, 0.0005)
        self.assertGreater(rbf["miner_captured_fraction"], 0.999)

    def test_validator_concentration_reduces_beacon_campaign(self):
        res = validator_supermajority_days(concentrated_operator_share=0.20)
        self.assertGreater(res["uniform_crqc_campaign_days"], 270.0)  # > 9 months
        self.assertLess(res["concentrated_residual_days"], res["uniform_crqc_campaign_days"])

    def test_pqsb_hardening_catches_f01_f03_f05_and_spawn_works(self):
        legacy = audit_pqsb_profile(4, 32, sunset_block=978_653, uses_fork_pool=True, uses_max_hits_one=True)
        self.assertFalse(legacy.is_capacity_safe)
        self.assertEqual(len(legacy.issues), 4)

        hardened = audit_pqsb_profile(10, 512, sunset_block=None, uses_fork_pool=False, uses_max_hits_one=False)
        self.assertTrue(hardened.is_capacity_safe)

        cur = ResumeScanCursor()
        added1 = cur.ingest_batch(100, ["txa", "txb", "txa"])
        self.assertEqual(added1, ["txa", "txb"])
        with self.assertRaises(ValueError):
            cur.ingest_batch(100, ["txc"])

        # Windows/Linux spawn-safe pool verification
        res = run_spawn_safe_workers(_square, [2, 3, 4], max_workers=2)
        self.assertEqual(res, [4, 9, 16])

    def test_bip360_and_cli_report(self):
        scripts = {s.script_type: s for s in compare_bip360_script_safety()}
        self.assertTrue(scripts["P2TR (Taproot)"].exposes_pubkey_at_rest)
        self.assertFalse(scripts["P2MR (BIP-360)"].exposes_pubkey_at_rest)

        portfolio = assess_portfolio()
        self.assertGreater(portfolio.total_exposed_usd_billions, 2000.0)
        self.assertGreaterEqual(portfolio.on_setup_reusable_exploit_count, 2)

        report = build_report()
        self.assertIn("circuits", report)
        self.assertIn("on_spend_probabilities_9min", report)

    def test_global_benchmark_results_database(self):
        rep = aggregate_results_database()
        self.assertTrue(rep.passes_n30_rule)
        self.assertGreaterEqual(rep.min_sample_observed, 30)
        self.assertGreater(rep.rust_benchmark_count, 20)
        self.assertGreater(rep.cpp_benchmark_count, 20)
        self.assertTrue(rep.welch_t_all_passed)
        self.assertEqual(rep.lean_verified_theorems, 17)
        self.assertEqual(rep.lean_sorry_count, 0)

        self.assertAlmostEqual(pqsb_segwit_ways_log2(79, 9, 4), 55.33, delta=0.05)
        self.assertAlmostEqual(pqsb_segwit_ways_log2(110, 8, 4), 53.43, delta=0.05)
        self.assertEqual(PQSB_SCRIPT_LAYOUTS["segwit_91"].mainnet_block, 978_653)
        econ = pqsb_forgery_mining_cost(91.42)
        self.assertGreater(econ["subsidy_cost_btc"], 30_000.0)
        self.assertAlmostEqual(econ["grover_serial_depth_bits"], 45.71, delta=0.01)


if __name__ == "__main__":
    unittest.main()
