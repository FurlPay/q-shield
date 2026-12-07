"""Local authenticated STARTTLS mock SMTP server and delivery test suite.

Verifies real TLS-encrypted SMTP authentication, message delivery, transient failure retries,
invalid credential rejection, timeout handling, and strict secret redaction against an isolated
in-process loopback SMTP server (NOT a claim of live third-party provider credentials).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "python") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "python"))

from qshield.alerts.models import DeliveryStatus, FindingsDatabase
from qshield.alerts.notifier import EmailAlertDispatcher, SmtpEmailConfig


def _create_ephemeral_localhost_cert(temp_dir: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    cert_path = temp_dir / "mock_smtp_cert.pem"
    key_path = temp_dir / "mock_smtp_key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@dataclass
class MockReceivedEmail:
    mail_from: str
    rcpt_to: list[str]
    raw_data: str
    used_tls: bool
    authenticated_user: str | None


@dataclass
class LocalMockSmtpServer:
    username: str
    password: str
    enable_starttls: bool = True
    transient_421_count: int = 0
    service_down: bool = False
    simulate_timeout_secs: float = 0.0
    received: list[MockReceivedEmail] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._tmp_dir_obj = tempfile.TemporaryDirectory()
        self._tmp_dir = Path(self._tmp_dir_obj.name)
        self.cert_path, self.key_path = _create_ephemeral_localhost_cert(self._tmp_dir)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.host = "localhost"
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> "LocalMockSmtpServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        if self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._tmp_dir_obj.cleanup()

    def __enter__(self) -> "LocalMockSmtpServer":
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()

    def _serve(self) -> None:
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_client,
                args=(client, server_ctx),
                daemon=True,
            ).start()

    def _handle_client(self, conn: socket.socket, server_ctx: ssl.SSLContext) -> None:
        used_tls = False
        authed_user: str | None = None
        mail_from = ""
        rcpt_to: list[str] = []
        active_conn: socket.socket = conn
        try:
            active_conn.settimeout(5.0)
            with self._lock:
                down = self.service_down
                timeout_secs = self.simulate_timeout_secs
                rem_421 = self.transient_421_count
                if rem_421 > 0:
                    self.transient_421_count -= 1

            if timeout_secs > 0:
                time.sleep(timeout_secs)
                return
            if down:
                active_conn.sendall(b"421 4.3.2 Simulated SMTP outage\r\n")
                return
            if rem_421 > 0:
                active_conn.sendall(b"421 4.3.2 Simulated transient throttling\r\n")
                return

            active_conn.sendall(b"220 localhost Q-SHIELD Mock ESMTP ready\r\n")
            reader = active_conn.makefile("r", encoding="utf-8", errors="replace", newline="\n")

            while True:
                line = reader.readline()
                if not line:
                    break
                cmd_line = line.rstrip("\r\n")
                upper = cmd_line.upper()

                if upper.startswith("EHLO") or upper.startswith("HELO"):
                    caps = ["250-localhost hello"]
                    if self.enable_starttls and not used_tls:
                        caps.append("250-STARTTLS")
                    caps.append("250 AUTH PLAIN")
                    active_conn.sendall(("\r\n".join(caps) + "\r\n").encode("utf-8"))
                elif upper == "STARTTLS" and self.enable_starttls and not used_tls:
                    active_conn.sendall(b"220 2.0.0 Ready to start TLS\r\n")
                    reader.close()
                    tls_sock = server_ctx.wrap_socket(active_conn, server_side=True)
                    active_conn = tls_sock
                    used_tls = True
                    reader = active_conn.makefile("r", encoding="utf-8", errors="replace", newline="\n")
                elif upper.startswith("AUTH PLAIN"):
                    token = cmd_line[len("AUTH PLAIN"):].strip()
                    if not token:
                        active_conn.sendall(b"334 \r\n")
                        token = reader.readline().strip()
                    raw_auth = base64.b64decode(token.encode("ascii")).decode("utf-8", errors="replace")
                    parts = raw_auth.split("\x00")
                    user = parts[1] if len(parts) >= 3 else ""
                    pw = parts[2] if len(parts) >= 3 else ""
                    if user == self.username and pw == self.password:
                        authed_user = user
                        active_conn.sendall(b"235 2.7.0 Authentication successful\r\n")
                    else:
                        active_conn.sendall(
                            f"535 5.7.8 Invalid credentials for password={pw}\r\n".encode("utf-8")
                        )
                elif upper.startswith("MAIL FROM:"):
                    if self.username and authed_user is None:
                        active_conn.sendall(b"530 5.7.0 Authentication required\r\n")
                        continue
                    mail_from = cmd_line.split(":", 1)[1].strip()
                    active_conn.sendall(b"250 2.1.0 Ok\r\n")
                elif upper.startswith("RCPT TO:"):
                    rcpt_to.append(cmd_line.split(":", 1)[1].strip())
                    active_conn.sendall(b"250 2.1.5 Ok\r\n")
                elif upper == "DATA":
                    active_conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    data_lines: list[str] = []
                    while True:
                        dline = reader.readline()
                        if not dline:
                            break
                        stripped = dline.rstrip("\r\n")
                        if stripped == ".":
                            break
                        data_lines.append(stripped[1:] if stripped.startswith("..") else stripped)
                    with self._lock:
                        self.received.append(
                            MockReceivedEmail(
                                mail_from=mail_from,
                                rcpt_to=list(rcpt_to),
                                raw_data="\n".join(data_lines),
                                used_tls=used_tls,
                                authenticated_user=authed_user,
                            )
                        )
                    active_conn.sendall(b"250 2.0.0 Ok: queued cleanly\r\n")
                elif upper == "QUIT":
                    active_conn.sendall(b"221 2.0.0 Bye\r\n")
                    break
                else:
                    active_conn.sendall(b"250 Ok\r\n")
        except (OSError, ssl.SSLError, ValueError):
            pass
        finally:
            try:
                active_conn.close()
            except OSError:
                pass


def run_email_delivery_checks() -> dict[str, Any]:
    secret_pw = "synthetic-smtp-test-secret-0192"
    results: dict[str, Any] = {}

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        db = FindingsDatabase(
            root / "findings.db",
            root / "findings.jsonl",
            root / "notification_delivery.jsonl",
        )

        # 1. Authenticated STARTTLS delivery + TLS verification
        with LocalMockSmtpServer(username="qshield-bot", password=secret_pw) as srv:
            cfg = SmtpEmailConfig(
                enabled=True,
                host=srv.host,
                port=srv.port,
                username="qshield-bot",
                password=secret_pw,
                recipient="sec-alerts@example.org",
                from_addr="qshield@example.org",
                tls_mode="starttls",
                timeout_seconds=3.0,
                cafile=str(srv.cert_path),
                retry_attempts=3,
                retry_backoff_seconds=(0.01, 0.02),
            )
            dispatcher = EmailAlertDispatcher(db=db, config=cfg, sleep_fn=lambda _: None)
            dlv = dispatcher.send_test_email()
            assert dlv.status == DeliveryStatus.SENT, dlv
            assert len(srv.received) == 1
            assert srv.received[0].used_tls is True
            assert srv.received[0].authenticated_user == "qshield-bot"
            assert "[Q-SHIELD TEST]" in srv.received[0].raw_data
            assert secret_pw not in srv.received[0].raw_data
            results["starttls_authenticated_delivery"] = "PASS"

        # 2. Invalid credentials -> non-retriable immediate abort + secret redaction
        bad_pw = "wrong-secret-password-8844"
        with LocalMockSmtpServer(username="qshield-bot", password=secret_pw) as srv:
            cfg_bad = SmtpEmailConfig(
                enabled=True,
                host=srv.host,
                port=srv.port,
                username="qshield-bot",
                password=bad_pw,
                recipient="sec-alerts@example.org",
                from_addr="qshield@example.org",
                tls_mode="starttls",
                timeout_seconds=3.0,
                cafile=str(srv.cert_path),
                retry_attempts=4,
                retry_backoff_seconds=(0.01, 0.02),
            )
            dispatcher = EmailAlertDispatcher(db=db, config=cfg_bad, sleep_fn=lambda _: None)
            dlv_bad = dispatcher.send_test_email()
            assert dlv_bad.status == DeliveryStatus.FAILED
            assert dlv_bad.attempt_count == 1  # aborted on permanent auth error
            assert bad_pw not in (dlv_bad.error_message or "")
            assert secret_pw not in (dlv_bad.error_message or "")
            assert len(srv.received) == 0
            results["invalid_credentials_redacted"] = "PASS"

        # 3. Transient SMTP failures -> bounded backoff retry -> succeeds cleanly
        with LocalMockSmtpServer(username="qshield-bot", password=secret_pw, transient_421_count=2) as srv:
            cfg_retry = SmtpEmailConfig(
                enabled=True,
                host=srv.host,
                port=srv.port,
                username="qshield-bot",
                password=secret_pw,
                recipient="sec-alerts@example.org",
                from_addr="qshield@example.org",
                tls_mode="starttls",
                timeout_seconds=3.0,
                cafile=str(srv.cert_path),
                retry_attempts=4,
                retry_backoff_seconds=(0.01, 0.02, 0.04),
            )
            recorded_sleeps: list[float] = []
            dispatcher = EmailAlertDispatcher(db=db, config=cfg_retry, sleep_fn=recorded_sleeps.append)
            dlv_retry = dispatcher.send_test_email()
            assert dlv_retry.status == DeliveryStatus.SENT
            assert dlv_retry.attempt_count == 3
            assert recorded_sleeps == [0.01, 0.02]
            assert len(srv.received) == 1
            results["transient_retry_backoff"] = "PASS"

        # 4. SMTP timeout -> fails visibly after retries without leaking secrets
        with LocalMockSmtpServer(username="qshield-bot", password=secret_pw, simulate_timeout_secs=0.6) as srv:
            cfg_timeout = SmtpEmailConfig(
                enabled=True,
                host=srv.host,
                port=srv.port,
                username="qshield-bot",
                password=secret_pw,
                recipient="sec-alerts@example.org",
                from_addr="qshield@example.org",
                tls_mode="starttls",
                timeout_seconds=0.15,
                cafile=str(srv.cert_path),
                retry_attempts=2,
                retry_backoff_seconds=(0.01,),
            )
            dispatcher = EmailAlertDispatcher(db=db, config=cfg_timeout, sleep_fn=lambda _: None)
            dlv_to = dispatcher.send_test_email()
            assert dlv_to.status == DeliveryStatus.FAILED
            assert dlv_to.attempt_count == 2
            assert secret_pw not in (dlv_to.error_message or "")
            results["smtp_timeout_handling"] = "PASS"

        log_text = (root / "notification_delivery.jsonl").read_text(encoding="utf-8")
        assert secret_pw not in log_text
        assert bad_pw not in log_text
        results["delivery_log_secret_hygiene"] = "PASS"

    results["verification_scope"] = "mock_local_starttls_smtp_server"
    results["status"] = "PASS"
    return results


if __name__ == "__main__":
    print(json.dumps(run_email_delivery_checks(), indent=2))
