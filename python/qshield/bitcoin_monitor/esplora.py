"""Secondary Esplora / Mempool.space REST API Cross-Check Client.

Strictly for independent verification cross-checks against an authoritative Bitcoin Core node.
Never overrides canonical Bitcoin Core chain state or UTXO totals on its own.
"""

from __future__ import annotations

import json
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class EsploraUnavailableError(RuntimeError):
    """Raised when an Esplora / Mempool.space endpoint cannot be reached."""


class EsploraCrossCheckClient:
    def __init__(
        self,
        base_url: str | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        raw = base_url if base_url is not None else os.getenv("QSHIELD_ESPLORA_URL", "").strip()
        self.base_url = raw.rstrip("/")
        self.timeout_seconds = timeout_seconds

    @property
    def is_configured(self) -> bool:
        return bool(self.base_url)

    def _get(self, path: str) -> str:
        if not self.is_configured:
            raise EsploraUnavailableError("QSHIELD_ESPLORA_URL is not configured.")
        url = f"{self.base_url}/{path.lstrip('/')}"
        req = Request(url, headers={"Accept": "application/json", "User-Agent": "QSHIELD-Bitcoin-Monitor/0.2"}, method="GET")
        try:
            with urlopen(req, timeout=self.timeout_seconds) as resp:
                return resp.read().decode("utf-8")
        except (HTTPError, URLError, OSError, TimeoutError) as exc:
            raise EsploraUnavailableError(f"Esplora query failed for {path}: {exc}") from exc

    def get_tip_height(self) -> int:
        return int(self._get("/blocks/tip/height").strip())

    def get_block_hash_at_height(self, height: int) -> str:
        return self._get(f"/block-height/{int(height)}").strip()

    def get_tx_outspends(self, txid: str) -> list[dict[str, Any]]:
        return list(json.loads(self._get(f"/tx/{txid}/outspends")))
