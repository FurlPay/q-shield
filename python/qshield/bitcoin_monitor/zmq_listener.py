"""Bitcoin Core ZeroMQ frame decoder & missed-sequence continuity detector.

Implements Bitcoin Core doc/zmq.md framing (`hashblock`, `rawblock`, `sequence` `'C'`/`'D'`/`'A'`/`'R'`
with 8-byte little-endian uint64 sequence numbers). ZeroMQ is strictly an advisory trigger;
any missing sequence number forces RPC canonical reconciliation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence


@dataclass(frozen=True)
class ZmqFrame:
    topic: str
    event_code: str | None  # For `sequence`: 'C' (connect), 'D' (disconnect), 'A' (mempool add), 'R' (mempool remove)
    hash_hex: str
    sequence_num: int | None
    raw_payload_len: int


def parse_zmq_multipart(frames: Sequence[bytes]) -> ZmqFrame:
    if len(frames) < 2:
        raise ValueError(f"expected at least 2 ZMQ multipart frames (topic, body), got {len(frames)}")
    topic = frames[0].decode("ascii", errors="replace").strip()
    body = frames[1]
    seq_num: int | None = None
    if len(frames) >= 3 and len(frames[2]) == 4:
        seq_num = int.from_bytes(frames[2], "little")

    if topic == "sequence":
        if len(body) < 41:
            raise ValueError(f"sequence body length {len(body)} < 41 bytes")
        tx_or_blk_hash = body[:32].hex()
        label = chr(body[32])
        if label not in {"C", "D", "A", "R"}:
            raise ValueError(f"unknown ZMQ sequence label '{label}'")
        mempool_seq = int.from_bytes(body[33:41], "little")
        return ZmqFrame(
            topic=topic,
            event_code=label,
            hash_hex=tx_or_blk_hash,
            sequence_num=mempool_seq,
            raw_payload_len=len(body),
        )

    hash_hex = body[:32].hex() if len(body) >= 32 else body.hex()
    return ZmqFrame(
        topic=topic,
        event_code=None,
        hash_hex=hash_hex,
        sequence_num=seq_num,
        raw_payload_len=len(body),
    )


class ZmqSequenceMonitor:
    """Tracks per-topic monotonic ZMQ sequence counters and flags dropped notifications."""

    def __init__(self) -> None:
        self._last_seq: dict[str, int] = {}

    def observe(self, frame: ZmqFrame) -> tuple[ZmqFrame, bool]:
        """Returns `(frame, gap_detected)` so missed ZMQ triggers RPC backfill."""
        if frame.sequence_num is None:
            return frame, False
        key = frame.topic
        prev = self._last_seq.get(key)
        gap = prev is not None and frame.sequence_num != prev + 1
        self._last_seq[key] = frame.sequence_num
        return frame, gap
