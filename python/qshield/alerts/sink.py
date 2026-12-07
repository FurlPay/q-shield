"""Local loopback sink that proves the alert delivery path end to end.

It binds ``127.0.0.1`` on an ephemeral port, accepts the exact JSON that the Telegram / Discord /
Slack payload builders emit, and records every request. CI uses it to prove that a critical finding
really is serialized, POSTed, retried and recorded — without any real credential and without leaving
the machine.

It also speaks a tiny dialect of the provider APIs:

* ``POST /bot<token>/sendMessage``         -> Telegram shape, returns ``{"ok": true}``
* ``GET  /bot<token>/getMe``               -> Telegram identity, returns a fake bot user
* ``POST /api/webhooks/<id>/<token>``      -> Discord shape, returns ``204``
* ``POST /services/<...>``                 -> Slack shape, returns ``{"ok": true}``
* ``POST /fail``                           -> always ``500`` so retry/visibility can be tested
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@dataclass
class SinkState:
    requests: list[dict[str, object]] = field(default_factory=list)

    def payloads(self) -> list[str]:
        return [str(r["body"]) for r in self.requests]


class _Handler(BaseHTTPRequestHandler):
    state: SinkState

    def log_message(self, *args: object) -> None:  # silence stderr chatter
        return

    def _record(self, body: str) -> None:
        self.state.requests.append({"path": self.path, "body": body, "method": self.command})

    def do_GET(self) -> None:  # noqa: N802
        self._record("")
        if self.path.endswith("/getMe"):
            payload = json.dumps({"ok": True, "result": {"id": 1, "username": "qshield_sink_bot"}})
            self.send_response(200)
        else:
            payload = json.dumps({"ok": False, "description": "unsupported"})
            self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload.encode())

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        self._record(body)
        if self.path.startswith("/fail"):
            self.send_response(500)
            payload = json.dumps({"ok": False, "description": "synthetic failure"})
        elif self.path.endswith("/sendMessage") or self.path.startswith("/api/webhooks") or self.path.startswith("/services"):
            self.send_response(204 if self.path.startswith("/api/webhooks") else 200)
            payload = "" if self.path.startswith("/api/webhooks") else json.dumps({"ok": True})
        else:
            self.send_response(404)
            payload = json.dumps({"ok": False, "description": "unknown route"})
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        if payload:
            self.wfile.write(payload.encode())


class LocalSink:
    """Context manager around a threaded loopback HTTP server."""

    def __init__(self) -> None:
        self.state = SinkState()
        handler = type("_BoundHandler", (_Handler,), {"state": self.state})
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "LocalSink":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"
