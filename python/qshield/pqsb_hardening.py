"""PQSB-main audit hardenings and BIP-360 script-safety verification.

Directly remediates findings discovered in FurlPay's audit of `PQSB-main`:
  - F-01: XMSS/Merkle parameter safety vs block-horizon exhaustion (flags hardcoded 978,653 ceiling
          or shallow (110, 8, 4) H=4 -> 16-leaf capacity exhaustion risk).
  - F-03: Checkpoint resume cursor replacing unsafe `--max-hits 1` single-hit scan termination.
  - F-05: Forced `multiprocessing.get_context("spawn")` eliminating Linux/Windows fork deadlocks.
  - BIP-360: Pay-to-Merkle-Root (`bc1z...`) removal of Taproot P2TR quantum-exposed key-path spend.
"""

from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
import math
import multiprocessing
from typing import Callable, TypeVar

T = TypeVar("T")
R = TypeVar("R")


@dataclass(frozen=True)
class PqsbAuditResult:
    ots_tree_height: int
    total_ots_capacity: int
    estimated_withdrawals_needed: int
    is_capacity_safe: bool
    hardcoded_sunset_block: int | None
    issues: tuple[str, ...]


def audit_pqsb_profile(
    merkle_height: int,
    expected_lifetime_withdrawals: int,
    sunset_block: int | None = None,
    uses_fork_pool: bool = False,
    uses_max_hits_one: bool = False,
) -> PqsbAuditResult:
    """Audits a stateful PQSB vault parameter profile against Q-SHIELD F-01..F-05 invariants."""
    capacity = 1 << merkle_height
    issues: list[str] = []
    if capacity < expected_lifetime_withdrawals:
        issues.append(
            f"F-01 CAPACITY_EXHAUSTION: 2^{merkle_height}={capacity} OTS leaves < {expected_lifetime_withdrawals} needed withdrawals"
        )
    if sunset_block == 978_653:
        issues.append(
            "F-01 MAGIC_BLOCK_SUNSET: hardcoded block 978,653 breaks cross-testnet/mainnet portability"
        )
    if uses_max_hits_one:
        issues.append(
            "F-03 SCAN_TRUNCATION: --max-hits 1 aborts UTXO scan after first match, risking missed funds or replay drift"
        )
    if uses_fork_pool:
        issues.append(
            "F-05 FORK_UNSAFE_POOL: implicit fork() pool hazards TLS/CUDA/OpenSSL state; require spawn context"
        )

    return PqsbAuditResult(
        ots_tree_height=merkle_height,
        total_ots_capacity=capacity,
        estimated_withdrawals_needed=expected_lifetime_withdrawals,
        is_capacity_safe=(capacity >= expected_lifetime_withdrawals and len(issues) == 0),
        hardcoded_sunset_block=sunset_block,
        issues=tuple(issues),
    )


@dataclass
class ResumeScanCursor:
    """F-03 remediation: deterministic resumable UTXO / public-key scan checkpointing."""

    last_completed_height: int = -1
    matched_txids: list[str] = field(default_factory=list)
    seen_txids: set[str] = field(default_factory=set)

    def ingest_batch(self, block_height: int, hits: list[str]) -> list[str]:
        if block_height <= self.last_completed_height:
            raise ValueError(
                f"non-monotonic resume scan height {block_height} <= {self.last_completed_height}"
            )
        newly_added: list[str] = []
        for txid in hits:
            if txid not in self.seen_txids:
                self.seen_txids.add(txid)
                self.matched_txids.append(txid)
                newly_added.append(txid)
        self.last_completed_height = block_height
        return newly_added


def run_spawn_safe_workers(fn: Callable[[T], R], items: list[T], max_workers: int = 2) -> list[R]:
    """F-05 remediation: always forces spawn multiprocessing context (never fork)."""
    ctx = multiprocessing.get_context("spawn")
    if len(items) <= 1 or max_workers <= 1:
        return [fn(x) for x in items]
    with ProcessPoolExecutor(max_workers=max_workers, mp_context=ctx) as pool:
        return list(pool.map(fn, items))


@dataclass(frozen=True)
class Bip360Comparison:
    script_type: str
    address_prefix: str
    exposes_pubkey_at_rest: bool
    vulnerable_to_on_spend: bool
    witness_vbytes_est: int
    security_assessment: str


def compare_bip360_script_safety() -> list[Bip360Comparison]:
    """Compares Bitcoin script families per Babbush et al. Table I and BIP-360 (P2MR)."""
    return [
        Bip360Comparison(
            script_type="P2PK",
            address_prefix="n/a",
            exposes_pubkey_at_rest=True,
            vulnerable_to_on_spend=True,
            witness_vbytes_est=74,
            security_assessment="CRITICAL: ~1.7M Satoshi-era BTC directly exposed onchain",
        ),
        Bip360Comparison(
            script_type="P2PKH / P2WPKH",
            address_prefix="1... / bc1q...",
            exposes_pubkey_at_rest=False,
            vulnerable_to_on_spend=True,
            witness_vbytes_est=68,
            security_assessment="MODERATE: Safe at rest ONLY if never reused; on-spend exposed",
        ),
        Bip360Comparison(
            script_type="P2TR (Taproot)",
            address_prefix="bc1p...",
            exposes_pubkey_at_rest=True,
            vulnerable_to_on_spend=True,
            witness_vbytes_est=58,
            security_assessment="REGRESSION: 21.68% of 2025 BTC TXs (16.8M BTC moved) expose tweaked pubkey at rest",
        ),
        Bip360Comparison(
            script_type="P2MR (BIP-360)",
            address_prefix="bc1z...",
            exposes_pubkey_at_rest=False,
            vulnerable_to_on_spend=True,
            witness_vbytes_est=108,
            security_assessment="MITIGATED AT REST: Removes vulnerable Taproot key-path spend; pair with PQ opcodes",
        ),
    ]


@dataclass(frozen=True)
class PqsbScriptLayout:
    profile_id: str
    params: tuple[int, int, int]
    target_bits: float
    script_bytes: int
    counted_ops: int
    mainnet_block: int | None
    at_rest_security_bits: float


PQSB_SCRIPT_LAYOUTS: dict[str, PqsbScriptLayout] = {
    "segwit_80": PqsbScriptLayout("pqsb-segwit-80", (79, 9, 4), 80.09, 1985, 201, None, 150.0),
    "segwit_88": PqsbScriptLayout("pqsb-segwit-88", (79, 9, 4), 88.09, 1985, 201, 978_542, 150.0),
    "segwit_91": PqsbScriptLayout("pqsb-segwit-91", (110, 8, 4), 91.42, 2629, 201, 978_653, 150.0),
    "legacy_124": PqsbScriptLayout("pqsb-legacy-124", (206, 4, 4), 124.0, 9987, 199, 978_560, 150.0),
}


def pqsb_segwit_ways_log2(n_comms: int, h_positions: int, c_pins: int) -> float:
    """Computes log2(W) = sum log2(N-3i+2) + sum log2(N-c-l+1) per PQSB Sec 6.3."""
    if not (
        0 <= c_pins <= h_positions
        and n_comms > h_positions + c_pins
        and (n_comms + 2) > 3 * c_pins
    ):
        raise ValueError("invalid PQSB SegWit pool parameters")
    log2_w = 0.0
    for i in range(1, c_pins + 1):
        log2_w += math.log2(n_comms - 3 * i + 2)
    for l in range(c_pins + 1, h_positions + 1):
        log2_w += math.log2(n_comms - c_pins - l + 1)
    return log2_w


def validate_solver_job_range(g_start: int, gate_count: int) -> None:
    """F-04 remediation: reject MODE_POOL / locktime ranges overflowing 32-bit unsigned space."""
    if g_start < 0 or gate_count <= 0:
        raise ValueError(f"invalid solver range g_start={g_start}, gate_count={gate_count}")
    if g_start + gate_count > 0x1_0000_0000:
        raise OverflowError(
            f"F-04 uint32 overflow: g_start ({g_start}) + gate_count ({gate_count}) > 2^32"
        )


def resolve_platform_tool(name: str, is_windows: bool | None = None) -> str:
    """F-05 remediation: resolve OS-native executable suffix (.exe on Windows)."""
    import os
    win = (os.name == "nt") if is_windows is None else is_windows
    if win and not name.lower().endswith(".exe"):
        return f"{name}.exe"
    return name


def pqsb_forgery_mining_cost(
    forgery_target_bits: float,
    block_hashes_log2: float = 79.04,
    subsidy_btc: float = 3.125,
) -> dict[str, float]:
    """Computes Bitcoin mining-reward opportunity cost & Grover depth per PQSB Sec 8.3."""
    blocks = math.pow(2.0, forgery_target_bits + 1.0 - block_hashes_log2)
    return {
        "forgery_target_bits": forgery_target_bits,
        "equivalent_blocks": blocks,
        "subsidy_cost_btc": blocks * subsidy_btc,
        "grover_serial_depth_bits": forgery_target_bits * 0.5,
    }
