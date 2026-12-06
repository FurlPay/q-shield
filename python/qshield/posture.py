"""Q-SHIELD-FIN: Cross-chain financial quantum posture and migration readiness analyzer."""

from __future__ import annotations

from dataclasses import dataclass
from .attack_model import AttackMode


@dataclass(frozen=True)
class AssetExposure:
    ecosystem: str
    layer: str
    primitive: str
    value_at_risk_usd_billions: float
    dominant_attack_mode: AttackMode
    fast_clock_urgency: str
    slow_clock_urgency: str
    recommended_control: str


def default_reference_assets() -> list[AssetExposure]:
    """Canonical multi-chain exposure profile calibrated to Babbush et al. (Mar 30, 2026)."""
    return [
        AssetExposure(
            ecosystem="Bitcoin",
            layer="L1 UTXO (P2PK + Reused + P2TR ~6.9M BTC)",
            primitive="ECDSA / Schnorr (secp256k1)",
            value_at_risk_usd_billions=620.0,
            dominant_attack_mode=AttackMode.AT_REST,
            fast_clock_urgency="CRITICAL (9m key + on-spend ~41%)",
            slow_clock_urgency="CRITICAL (dormant/reused at rest)",
            recommended_control="Migrate P2TR -> BIP-360 P2MR; forbid address reuse; Hybrid ML-DSA + P2WSH/Tapscript PQ",
        ),
        AssetExposure(
            ecosystem="Bitcoin",
            layer="Fresh P2WPKH / P2WSH Mempool Spend",
            primitive="ECDSA (secp256k1)",
            value_at_risk_usd_billions=1280.0,
            dominant_attack_mode=AttackMode.ON_SPEND,
            fast_clock_urgency="HIGH (~40.7% on-spend window at 9m CRQC)",
            slow_clock_urgency="LOW (hidden behind HASH160 until broadcast)",
            recommended_control="ML-KEM-768 private miner submission + commit-reveal + soft-fork PQ",
        ),
        AssetExposure(
            ecosystem="Ethereum",
            layer="Account Model (Top 1000 EOAs ~20.5M ETH)",
            primitive="ECDSA (secp256k1)",
            value_at_risk_usd_billions=55.0,
            dominant_attack_mode=AttackMode.AT_REST,
            fast_clock_urgency="CRITICAL (< 9 days for Top 1000)",
            slow_clock_urgency="CRITICAL (exposed forever after first tx)",
            recommended_control="ERC-4337 / EIP-7702 AA + EIP-7932 PQ precompile + Hybrid ML-DSA-65",
        ),
        AssetExposure(
            ecosystem="Ethereum + RWA",
            layer="Smart Contract Admin (70 contracts ~2.5M ETH + $200B RWAs/Stablecoins)",
            primitive="ECDSA Multisig / Ownable / Proxy",
            value_at_risk_usd_billions=207.0,
            dominant_attack_mode=AttackMode.AT_REST,
            fast_clock_urgency="EXTREME (< 15 hours for Top 70 admins)",
            slow_clock_urgency="CRITICAL (infinite-lived admin keys onchain)",
            recommended_control="Q-SHIELD-FIN monotonic PQ vault signer + timelock + immutable PQ verification",
        ),
        AssetExposure(
            ecosystem="Ethereum L2 + Bridges",
            layer="Consensus & DAS (37M ETH PoS BLS12-381 + 15M ETH KZG Blobs)",
            primitive="BLS12-381 + KZG Trusted Setup SRS",
            value_at_risk_usd_billions=140.0,
            dominant_attack_mode=AttackMode.ON_SETUP,
            fast_clock_urgency="SYSTEMIC (KZG toxic waste 1-shot classical exploit)",
            slow_clock_urgency="SYSTEMIC (1-shot SRS backdoor offline)",
            recommended_control="Replace KZG with hash-based FRI/STARK DA; XMSS validator key rotation",
        ),
        AssetExposure(
            ecosystem="Zcash / Monero / Litecoin MW",
            layer="Privacy Pools (Sapling Groth16, ECDH notes, Pedersen commitments)",
            primitive="BN254/BLS12-381 + ECDH + Pedersen",
            value_at_risk_usd_billions=8.0,
            dominant_attack_mode=AttackMode.ON_SETUP,
            fast_clock_urgency="CRITICAL (retroactive deanonymization + inflation)",
            slow_clock_urgency="CRITICAL (SRS toxic waste & fixed Pedersen generators)",
            recommended_control="Enforce Zcash Turnstile accounting; eliminate Pedersen & Groth16; STARK proofs",
        ),
    ]


@dataclass(frozen=True)
class PortfolioAssessment:
    total_exposed_usd_billions: float
    critical_item_count: int
    on_setup_reusable_exploit_count: int
    prioritized_controls: tuple[str, ...]


def assess_portfolio(assets: list[AssetExposure] | None = None) -> PortfolioAssessment:
    items = assets if assets is not None else default_reference_assets()
    total_usd = sum(a.value_at_risk_usd_billions for a in items)
    critical = sum(
        1 for a in items if "CRITICAL" in a.fast_clock_urgency or "EXTREME" in a.fast_clock_urgency
    )
    on_setup = sum(1 for a in items if a.dominant_attack_mode == AttackMode.ON_SETUP)
    controls = tuple(dict.fromkeys(a.recommended_control for a in items))
    return PortfolioAssessment(
        total_exposed_usd_billions=total_usd,
        critical_item_count=critical,
        on_setup_reusable_exploit_count=on_setup,
        prioritized_controls=controls,
    )
