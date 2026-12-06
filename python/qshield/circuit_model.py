"""Q-SHIELD-CIRCUIT: Parametric ECDLP quantum resource estimation & hardware clock model.

Reproduces and parameterizes published ECDLP fault-tolerant compilations including
Babbush et al. (Google Quantum AI / EF / Stanford, arXiv:2603.28846, March 30, 2026),
Chevignard et al. (2026), Litinski (2023), Gouzien et al. (2023), Haner et al. (2020),
and Roetteler et al. (2017).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import math


class ClockArchitecture(str, Enum):
    FAST_CLOCK = "fast_clock"   # Superconducting, photonic, silicon spin (~1 us QEC rounds)
    SLOW_CLOCK = "slow_clock"   # Neutral atom, trapped ion (~100-1000 us QEC rounds)


@dataclass(frozen=True)
class HardwarePlatformSpec:
    name: str
    clock: ClockArchitecture
    qec_cycle_us: float
    control_reaction_us: float
    physical_error_rate: float
    magic_qubits_per_500k_t_per_s: int
    yoked_surface_overhead_factor: float = 340.0  # ~493k physical for 1450 logical on planar deg-4
    at_rest_key_time_min_range: tuple[float, float] = (9.0, 23.0)


FAST_SUPERCONDUCTING_SURFACE = HardwarePlatformSpec(
    name="Superconducting Planar-Deg4 Yoked Surface (10^-3)",
    clock=ClockArchitecture.FAST_CLOCK,
    qec_cycle_us=1.0,
    control_reaction_us=10.0,
    physical_error_rate=1e-3,
    magic_qubits_per_500k_t_per_s=25_000,
    yoked_surface_overhead_factor=340.0,
    at_rest_key_time_min_range=(9.0, 23.0),
)

SLOW_NEUTRAL_ATOM_CULTIVATION = HardwarePlatformSpec(
    name="Neutral Atom / Ion Trap (100 us rounds)",
    clock=ClockArchitecture.SLOW_CLOCK,
    qec_cycle_us=100.0,
    control_reaction_us=1000.0,
    physical_error_rate=1e-3,
    magic_qubits_per_500k_t_per_s=2_500_000,
    yoked_surface_overhead_factor=340.0,
    at_rest_key_time_min_range=(14.0 * 60.0, 12.0 * 24.0 * 60.0),  # ~14h - 12d
)


@dataclass(frozen=True)
class PublishedBaseline:
    label: str
    year: int
    logical_qubits: int
    toffoli_gates: int
    physical_qubits_est: int | None
    architecture_note: str


PUBLISHED_ECDLP_BASELINES: dict[str, PublishedBaseline] = {
    "roetteler_2017": PublishedBaseline(
        label="Roetteler et al. (2017)",
        year=2017,
        logical_qubits=2330,
        toffoli_gates=126_000_000_000,
        physical_qubits_est=None,
        architecture_note="Early reversible modular Montgomery baseline",
    ),
    "haner_2020": PublishedBaseline(
        label="Haner et al. (2020)",
        year=2020,
        logical_qubits=2124,
        toffoli_gates=12_000_000_000,
        physical_qubits_est=None,
        architecture_note="Windowed elliptic curve arithmetic",
    ),
    "gouzien_2023": PublishedBaseline(
        label="Gouzien et al. (2023)",
        year=2023,
        logical_qubits=2871,
        toffoli_gates=1_200_000_000,
        physical_qubits_est=126_000,
        architecture_note="Aggressive spin-qubit / all-to-all interconnect assumptions",
    ),
    "litinski_2023_single": PublishedBaseline(
        label="Litinski (2023) single-instance",
        year=2023,
        logical_qubits=2900,
        toffoli_gates=200_000_000,
        physical_qubits_est=9_000_000,
        architecture_note="Single-instance (50M title relies on x9 state reuse + div batching)",
    ),
    "chevignard_2026": PublishedBaseline(
        label="Chevignard et al. (2026)",
        year=2026,
        logical_qubits=1100,
        toffoli_gates=100_000_000_000,
        physical_qubits_est=None,
        architecture_note="3.12n + o(n) logical space at >100B Toffoli gate cost",
    ),
    "babbush_2026_low_qubit": PublishedBaseline(
        label="Babbush et al. (Mar 2026) Low-Qubit",
        year=2026,
        logical_qubits=1200,
        toffoli_gates=90_000_000,
        physical_qubits_est=450_000,
        architecture_note="Yoked surface code, planar deg-4, 10^-3 error; ~23m unprimed / ~12m primed",
    ),
    "babbush_2026_low_gate": PublishedBaseline(
        label="Babbush et al. (Mar 2026) Low-Gate",
        year=2026,
        logical_qubits=1450,
        toffoli_gates=70_000_000,
        physical_qubits_est=495_000,
        architecture_note="Yoked surface code, planar deg-4, 10^-3 error; ~18m unprimed / ~9m primed",
    ),
}


@dataclass(frozen=True)
class ResourceEstimate:
    curve_name: str
    field_bits: int
    variant: str
    logical_qubits: int
    toffoli_gates: int
    physical_qubits_surface: int
    unprimed_runtime_minutes: float
    online_runtime_minutes: float
    magic_factory_qubits: int
    on_spend_viable_architecture: bool


def magic_state_factory_qubits(
    qec_cycle_us: float,
    target_t_states_per_sec: float = 500_000.0,
    qubit_rounds_per_t_state: float = 50_000.0,
) -> int:
    """Computes physical qubits dedicated to T-state cultivation/distillation per Babbush et al. II.B.

    At 50,000 qubit-rounds/T and 1 us cycles -> 1 T/sec costs 0.05 qubit, so 500k T/s = 25,000 qubits.
    At 100 us slow-clock cycles -> 500k T/s = 2,500,000 qubits.
    """
    if qec_cycle_us <= 0:
        raise ValueError("qec_cycle_us must be positive")
    cycles_per_sec = 1_000_000.0 / qec_cycle_us
    t_states_per_sec_per_qubit = cycles_per_sec / qubit_rounds_per_t_state
    return math.ceil(target_t_states_per_sec / t_states_per_sec_per_qubit)


def estimate_ecdlp_resources(
    field_bits: int = 256,
    variant: str = "low_gate",
    curve_name: str = "secp256k1",
    platform: HardwarePlatformSpec = FAST_SUPERCONDUCTING_SURFACE,
    primed: bool = True,
    parallel_machines: int = 1,
    reaction_overhead: float = 1.5,
) -> ResourceEstimate:
    """Parametric ECDLP quantum resource & runtime estimator anchored to Babbush et al. (2026).

    Matches exact published calibration points at n=256 (low_qubit: 1200 logical / 90M Toffoli,
    low_gate: 1450 logical / 70M Toffoli), BLS12-381 (~381b register expansion), 1024-bit (~5000
    logical, 64x runtime scaling n^3), reaction-limited runtime (10 us reaction * 1.5),
    precomputation priming (halves online latency), and Ref [101] Table 7.8 parallel factor
    (11 primed machines: 208 -> 32 EC additions = 6.5x speedup).
    """
    if field_bits < 16:
        raise ValueError("field_bits must be >= 16")
    if parallel_machines < 1:
        raise ValueError("parallel_machines must be >= 1")

    if variant == "low_qubit":
        base_logical_256 = 1200.0
        base_toffoli_256 = 90_000_000.0
    elif variant == "low_gate":
        base_logical_256 = 1450.0
        base_toffoli_256 = 70_000_000.0
    else:
        raise ValueError(f"unknown circuit variant: {variant}")

    scale_n = field_bits / 256.0
    # Space scales ~linearly (4.5n baseline, n=1024 -> ~4600-5000 logical qubits)
    logical_qubits = int(round(base_logical_256 * scale_n))
    # Windowed Shor Toffoli count scales roughly O(n^3) (4x bits -> ~64x Toffolis per Section IV)
    toffoli_gates = int(round(base_toffoli_256 * (scale_n ** 3)))

    # Physical surface code footprint (<500k for 256-bit fast-clock planar degree-4 + magic factory)
    magic_qubits = magic_state_factory_qubits(platform.qec_cycle_us)
    data_routing_physical = int(round(logical_qubits * 320.0))
    physical_qubits_surface = data_routing_physical + min(magic_qubits, 50_000)

    # Reaction-limited execution: toffoli_gates * reaction_time_us * reaction_overhead / 1e6 s
    if platform.clock == ClockArchitecture.FAST_CLOCK:
        unprimed_sec = toffoli_gates * (platform.control_reaction_us * 1e-6) * reaction_overhead
    else:
        # Slow-clock limited by T-state production (~50x-2000x slower)
        unprimed_sec = toffoli_gates * (platform.control_reaction_us * 1e-6) * reaction_overhead * 2.0

    unprimed_min = unprimed_sec / 60.0
    online_min = unprimed_min * (0.5 if primed else 1.0)

    if parallel_machines >= 11:
        # Matches Ref [101] Table 7.8 cited in Section II.B: 11 primed machines give 208/32 = 6.5x
        speedup = 6.5 * (parallel_machines / 11.0)
        online_min /= speedup
    elif parallel_machines > 1:
        online_min /= (1.0 + 0.55 * (parallel_machines - 1))

    return ResourceEstimate(
        curve_name=curve_name,
        field_bits=field_bits,
        variant=variant,
        logical_qubits=logical_qubits,
        toffoli_gates=toffoli_gates,
        physical_qubits_surface=physical_qubits_surface,
        unprimed_runtime_minutes=unprimed_min,
        online_runtime_minutes=online_min,
        magic_factory_qubits=magic_qubits,
        on_spend_viable_architecture=(platform.clock == ClockArchitecture.FAST_CLOCK),
    )
