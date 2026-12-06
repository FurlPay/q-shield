"""Q-SHIELD-QA: Quantum attack dynamics, mempool race risk, PoW infeasibility, and stake drain modeling."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import math


class AttackMode(str, Enum):
    ON_SPEND = "on_spend"   # Mempool / short-range interception (fast-clock only)
    AT_REST = "at_rest"     # Exposed onchain/offchain public keys (fast or slow clock)
    ON_SETUP = "on_setup"   # One-time CRQC toxic-waste recovery -> reusable classical exploit


@dataclass(frozen=True)
class ChainTimingSpec:
    name: str
    symbol: str
    mean_block_interval_sec: float
    is_stochastic_pow: bool
    has_private_mempool_mitigation: bool
    has_p2tr_regression: bool
    supports_on_setup_risk: bool


CHAIN_SPECS: dict[str, ChainTimingSpec] = {
    "bitcoin": ChainTimingSpec(
        name="Bitcoin",
        symbol="BTC",
        mean_block_interval_sec=600.0,   # 10 min Poisson
        is_stochastic_pow=True,
        has_private_mempool_mitigation=False,
        has_p2tr_regression=True,
        supports_on_setup_risk=False,
    ),
    "litecoin": ChainTimingSpec(
        name="Litecoin",
        symbol="LTC",
        mean_block_interval_sec=150.0,   # 2.5 min Poisson
        is_stochastic_pow=True,
        has_private_mempool_mitigation=False,
        has_p2tr_regression=True,
        supports_on_setup_risk=True,     # Mimblewimble Pedersen fixed points
    ),
    "zcash": ChainTimingSpec(
        name="Zcash",
        symbol="ZEC",
        mean_block_interval_sec=75.0,    # 75s Poisson
        is_stochastic_pow=True,
        has_private_mempool_mitigation=False,
        has_p2tr_regression=False,
        supports_on_setup_risk=True,     # Sapling Groth16 SRS (Orchard eliminated SRS)
    ),
    "dogecoin": ChainTimingSpec(
        name="Dogecoin",
        symbol="DOGE",
        mean_block_interval_sec=60.0,    # 1 min Poisson
        is_stochastic_pow=True,
        has_private_mempool_mitigation=False,
        has_p2tr_regression=False,
        supports_on_setup_risk=False,
    ),
    "ethereum": ChainTimingSpec(
        name="Ethereum",
        symbol="ETH",
        mean_block_interval_sec=12.0,    # Deterministic 12s slot + BuilderNet TEE mempool
        is_stochastic_pow=False,
        has_private_mempool_mitigation=True,
        has_p2tr_regression=False,
        supports_on_setup_risk=True,     # KZG DAS SRS on BLS12-381
    ),
    "solana": ChainTimingSpec(
        name="Solana",
        symbol="SOL",
        mean_block_interval_sec=0.4,
        is_stochastic_pow=False,
        has_private_mempool_mitigation=False,
        has_p2tr_regression=False,
        supports_on_setup_risk=False,
    ),
}


def on_spend_interception_probability(
    attack_time_minutes: float,
    mean_block_time_minutes: float,
    is_stochastic_pow: bool = True,
) -> float:
    """Computes P(next block arrives AFTER attacker derives private key).

    Under memoryless Poisson PoW mining with zero congestion:
        P(T_block > t_attack) = exp(-t_attack / mu_block)
    At t_attack = 9.0 min:
      - Bitcoin (10.0m) -> exp(-0.9)   = 40.66% (~41% in Babbush et al. Fig 6)
      - Litecoin (2.5m) -> exp(-3.6)   =  2.73% (< 3%)
      - Zcash   (1.25m) -> exp(-7.2)   =  0.0747% (~1 in 1339 < 1/1300)
      - Dogecoin (1.0m) -> exp(-9.0)   =  0.0123% (~1 in 8103 < 1/8000)
    Deterministic fixed-slot PoS chains (Ethereum 12s) settle within 1-5 slots unless
    attack_time_minutes <= slot_time.
    """
    if attack_time_minutes < 0 or mean_block_time_minutes <= 0:
        raise ValueError("invalid timing parameters")
    if is_stochastic_pow:
        return math.exp(-attack_time_minutes / mean_block_time_minutes)
    # Deterministic slot bound (2 slots propagation/inclusion budget conservative upper bound)
    return 1.0 if attack_time_minutes <= (2.0 * mean_block_time_minutes) else 0.0


def rbf_bidding_threshold(utxo_value_btc: float, legitimate_fee_btc: float) -> dict[str, float]:
    """Models the RBF 'scorched earth' fee bidding war once an on-spend key is broken.

    Since the thief steals coins they do not own, their rational max fee bid approaches 100%
    of `utxo_value_btc` minus dust/relay margin, forcing legitimate owners into total fee loss
    unless mining policy or private submission intervenes.
    """
    if utxo_value_btc <= 0 or legitimate_fee_btc < 0:
        raise ValueError("invalid BTC values")
    attacker_rational_max = max(0.0, utxo_value_btc - 0.00001)
    victim_net_recovery_if_outbid = max(0.0, utxo_value_btc - attacker_rational_max)
    miner_captured_fraction = min(1.0, attacker_rational_max / utxo_value_btc)
    return {
        "utxo_value_btc": utxo_value_btc,
        "legitimate_fee_btc": legitimate_fee_btc,
        "attacker_rational_max_bid_btc": attacker_rational_max,
        "miner_captured_fraction": miner_captured_fraction,
        "victim_remaining_if_matched_btc": victim_net_recovery_if_outbid,
    }


def grover_pow_comparison(
    qec_cycle_us: float = 1.0,
    asic_reference_th_s: float = 110.0,
) -> dict[str, float]:
    """Quantifies Grover SHA-256 double-hash PoW infeasibility per Babbush et al. Section III.D.

    Even under the fantastical premise of an entire SHA-256 round finishing in a single 1 us
    error-correction cycle (with Grover root speedup over target difficulty ~2^32 leading-zero work),
    single-CRQC effective throughput is ~0.25 TH/s (>440x slower than an S19 Pro at 110 TH/s),
    and under realistic QEC cycle overheads drops >10 orders of magnitude further.
    """
    if qec_cycle_us <= 0 or asic_reference_th_s <= 0:
        raise ValueError("positive inputs required")
    fantastical_crqc_th_s = 0.25 * (1.0 / qec_cycle_us)
    # Realistic depth (~10^8 T-depth serial SHA-256 * 10 us overhead ~ 10 orders of magnitude slower)
    realistic_crqc_th_s = fantastical_crqc_th_s * 1e-10
    return {
        "asic_s19_pro_th_s": asic_reference_th_s,
        "fantastical_single_cycle_crqc_th_s": fantastical_crqc_th_s,
        "realistic_qec_crqc_th_s": realistic_crqc_th_s,
        "fantastical_slowdown_vs_asic": asic_reference_th_s / fantastical_crqc_th_s,
        "realistic_slowdown_vs_asic": asic_reference_th_s / realistic_crqc_th_s,
    }


def validator_supermajority_days(
    total_validators: int = 1_000_000,
    target_fraction: float = 2.0 / 3.0,
    crqc_machines: int = 20,
    minutes_per_bls_key: float = 12.0,
    concentrated_operator_share: float = 0.0,
) -> dict[str, float]:
    """Models Ethereum Beacon Chain BLS12-381 validator compromise timeline.

    Babbush et al. Section V.D notes ~1M validators require >9 months even with 20 fast-clock CRQCs
    to crack a 2/3 supermajority uniformly, EXCEPT if liquid-staking admin keys concentrate ~20%+
    into single custodial/multisig control paths.
    """
    keys_needed = math.ceil(total_validators * target_fraction)
    serial_days = (keys_needed * minutes_per_bls_key) / (crqc_machines * 60.0 * 24.0)
    # If an attacker first compromises an Admin-vulnerable large LST (~1-70 admin keys),
    # that fraction falls in hours rather than months:
    effective_independent_fraction = max(0.0, target_fraction - concentrated_operator_share)
    concentrated_keys = math.ceil(total_validators * effective_independent_fraction)
    with_admin_compromise_days = (concentrated_keys * minutes_per_bls_key) / (crqc_machines * 60.0 * 24.0)
    return {
        "keys_needed_uniform": float(keys_needed),
        "uniform_crqc_campaign_days": serial_days,
        "concentrated_residual_days": with_admin_compromise_days,
    }
