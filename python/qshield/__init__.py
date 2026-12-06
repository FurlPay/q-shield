"""FurlPay Q-SHIELD Python research, quantum resource estimation, attack modeling, and PQSB hardening package."""

from .circuit_model import (
    PUBLISHED_ECDLP_BASELINES,
    ClockArchitecture,
    HardwarePlatformSpec,
    ResourceEstimate,
    estimate_ecdlp_resources,
    magic_state_factory_qubits,
)
from .attack_model import (
    AttackMode,
    ChainTimingSpec,
    CHAIN_SPECS,
    grover_pow_comparison,
    on_spend_interception_probability,
    rbf_bidding_threshold,
    validator_supermajority_days,
)
from .pqsb_hardening import (
    Bip360Comparison,
    ResumeScanCursor,
    audit_pqsb_profile,
    compare_bip360_script_safety,
    run_spawn_safe_workers,
)
from .posture import (
    AssetExposure,
    PortfolioAssessment,
    assess_portfolio,
    default_reference_assets,
)

__all__ = [
    "PUBLISHED_ECDLP_BASELINES",
    "ClockArchitecture",
    "HardwarePlatformSpec",
    "ResourceEstimate",
    "estimate_ecdlp_resources",
    "magic_state_factory_qubits",
    "AttackMode",
    "ChainTimingSpec",
    "CHAIN_SPECS",
    "grover_pow_comparison",
    "on_spend_interception_probability",
    "rbf_bidding_threshold",
    "validator_supermajority_days",
    "Bip360Comparison",
    "ResumeScanCursor",
    "audit_pqsb_profile",
    "compare_bip360_script_safety",
    "run_spawn_safe_workers",
    "AssetExposure",
    "PortfolioAssessment",
    "assess_portfolio",
    "default_reference_assets",
]
