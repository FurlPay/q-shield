"""Canonical domain-separated wire serialization & KoalaBear bounds matching Rust, C++20, and Lean 4."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

KOALABEAR_P = 2_130_706_433
INTENT_DOMAIN_PREFIX = b"QSHIELD-INTENT-V1"


@dataclass(frozen=True, slots=True)
class WithdrawalIntent:
    """Canonical multi-chain withdrawal intent matching Rust/C++20/Lean 4 wire framing."""

    domain_tag: str
    chain_id: int
    vault_id: str
    seq_nonce: int
    ots_index: int
    rail_id: str
    recipient: str
    amount_sat: int

    def canonical_bytes(self) -> bytes:
        def push_chunk(text: str) -> bytes:
            raw = text.encode("utf-8")
            if len(raw) > 0xFFFF_FFFF:
                raise ValueError("chunk exceeds u32 length bound")
            return struct.pack("<I", len(raw)) + raw

        for field_name, val in (
            ("chain_id", self.chain_id),
            ("seq_nonce", self.seq_nonce),
            ("ots_index", self.ots_index),
            ("amount_sat", self.amount_sat),
        ):
            if not (0 <= val <= 0xFFFF_FFFF_FFFF_FFFF):
                raise ValueError(f"{field_name} out of u64 bounds: {val}")

        return (
            push_chunk(self.domain_tag)
            + struct.pack("<Q", self.chain_id)
            + push_chunk(self.vault_id)
            + struct.pack("<QQ", self.seq_nonce, self.ots_index)
            + push_chunk(self.rail_id)
            + push_chunk(self.recipient)
            + struct.pack("<Q", self.amount_sat)
        )

    def digest(self) -> bytes:
        return hashlib.sha256(INTENT_DOMAIN_PREFIX + self.canonical_bytes()).digest()

    def canonical_hex(self) -> str:
        return self.canonical_bytes().hex()

    def digest_hex(self) -> str:
        return self.digest().hex()


def check_koalabear(value: int) -> int:
    """Validate canonical GF(KOALABEAR_P) representation without wraparound forgery."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError("KoalaBear element must be int")
    if not (0 <= value < KOALABEAR_P):
        raise ValueError(f"Non-canonical KoalaBear element: {value} >= {KOALABEAR_P}")
    return value
