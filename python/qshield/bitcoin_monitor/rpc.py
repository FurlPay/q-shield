"""Authoritative Bitcoin Core JSON-RPC Client (fail-closed when node is unavailable)."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from ..alerts.models import redact_secrets


class NodeUnavailableError(RuntimeError):
    """Raised whenever Bitcoin Core RPC is unconfigured, unreachable, or rejects authentication."""


@dataclass
class BitcoinCoreRpcConfig:
    rpc_url: str = ""
    rpc_user: str = ""
    rpc_password: str = ""
    cookie_path: str = ""
    timeout_seconds: float = 15.0

    def __repr__(self) -> str:
        return (
            f"BitcoinCoreRpcConfig(rpc_url={self.rpc_url!r}, rpc_user={self.rpc_user!r}, "
            f"rpc_password='[REDACTED]', cookie_path={self.cookie_path!r})"
        )

    @property
    def secrets(self) -> list[str]:
        return [s for s in (self.rpc_password,) if s]

    @property
    def is_configured(self) -> bool:
        return bool(self.rpc_url.strip())

    @classmethod
    def from_env(cls) -> "BitcoinCoreRpcConfig":
        return cls(
            rpc_url=os.getenv("QSHIELD_BTC_RPC_URL", "").strip(),
            rpc_user=os.getenv("QSHIELD_BTC_RPC_USER", "").strip(),
            rpc_password=os.getenv("QSHIELD_BTC_RPC_PASS", ""),
            cookie_path=os.getenv("QSHIELD_BTC_COOKIE_PATH", "").strip(),
            timeout_seconds=float(os.getenv("QSHIELD_BTC_RPC_TIMEOUT", "15")),
        )

    def resolve_auth_header(self) -> str | None:
        if self.cookie_path:
            p = Path(self.cookie_path)
            if p.exists():
                creds = p.read_text(encoding="utf-8").strip()
                token = base64.b64encode(creds.encode("utf-8")).decode("ascii")
                return f"Basic {token}"
        if self.rpc_user or self.rpc_password:
            token = base64.b64encode(
                f"{self.rpc_user}:{self.rpc_password}".encode("utf-8")
            ).decode("ascii")
            return f"Basic {token}"
        return None


class BitcoinCoreRpcClient:
    """Thin JSON-RPC 2.0 client matching Bitcoin Core (`getblockchaininfo`, `getblock`, `gettxoutsetinfo`)."""

    def __init__(self, config: BitcoinCoreRpcConfig) -> None:
        self.config = config
        self._req_id = 0

    def call(self, method: str, params: list[Any] | None = None) -> Any:
        if not self.config.is_configured:
            raise NodeUnavailableError(
                "QSHIELD_BTC_RPC_URL is not configured; Bitcoin Core RPC is unavailable."
            )
        self._req_id += 1
        payload = json.dumps({
            "jsonrpc": "1.0",
            "id": f"qshield-{self._req_id}",
            "method": method,
            "params": params or [],
        }).encode("utf-8")

        headers = {"Content-Type": "application/json"}
        auth = self.config.resolve_auth_header()
        if auth:
            headers["Authorization"] = auth

        req = Request(self.config.rpc_url, data=payload, headers=headers, method="POST")
        try:
            with urlopen(req, timeout=self.config.timeout_seconds) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
            raise NodeUnavailableError(
                redact_secrets(
                    f"Bitcoin Core RPC HTTP {exc.code} calling {method}: {detail}",
                    self.config.secrets,
                )
            ) from exc
        except (URLError, OSError, TimeoutError, ValueError) as exc:
            raise NodeUnavailableError(
                redact_secrets(
                    f"Bitcoin Core RPC unreachable calling {method}: {exc}",
                    self.config.secrets,
                )
            ) from exc

        if body.get("error") is not None:
            raise NodeUnavailableError(
                redact_secrets(f"Bitcoin Core RPC error on {method}: {body['error']}", self.config.secrets)
            )
        return body.get("result")

    def get_blockchain_info(self) -> dict[str, Any]:
        return dict(self.call("getblockchaininfo"))

    def get_block_hash(self, height: int) -> str:
        return str(self.call("getblockhash", [int(height)]))

    def get_block(self, block_hash: str, verbosity: int = 2) -> dict[str, Any]:
        """Retrieves block JSON; verbosity 2 returns decoded txs, 3 includes prevouts."""
        return dict(self.call("getblock", [block_hash, int(verbosity)]))

    def get_tx_outset_info(self, hash_type: str = "none") -> dict[str, Any]:
        return dict(self.call("gettxoutsetinfo", [hash_type]))
