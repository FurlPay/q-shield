# Q-SHIELD Security Automation, Email Alerting & Bitcoin Quantum-Exposure Monitoring

## 1. Operational Notification Scope

Per explicit architectural configuration in `config/alerts.toml` and `config/severity.toml`, Q-SHIELD activates **two notification outputs only**:

1. **Authenticated SMTP Email (`[channels.email]`)** — immediate alerts for confirmed `critical` / `high` findings, severity escalations, reappearing vulnerabilities, operational scanner/reorg events, and consolidated daily/weekly digests (`critical`/`high`/`medium`/`low`).
2. **GitHub Actions CI Job Summaries (`[channels.ci_summary]`)** — sanitized Markdown posture tables rendered to `$GITHUB_STEP_SUMMARY`.

A standalone web dashboard, Telegram Bot API notifications, and automated GitHub Issue creation are intentionally omitted from the active configuration.

---

## 2. Core Components Added

| Component | Path | Language / Purpose |
| :--- | :--- | :--- |
| Alert Engine Core | `crates/qshield-alerts/` | `#![forbid(unsafe_code)]` offline crate enforcing controlled severity/status enums, unverified (`suspected`) blocking, cross-language SHA-256 deduplication, severity escalation, bounded backoff retry logic, CI summary rendering, and `Zeroizing<String>` secret redaction |
| Bitcoin Quantum Monitor | `crates/qshield-bitcoin-monitor/` | `#![forbid(unsafe_code)]` offline crate classifying ScriptPubKeys (`P2PK` rule `015`, `P2PKH`/`P2WPKH` key-spend `016`, `P2TR` `019`, `P2MS` `020`, `P2SH`/`P2WSH` script-reveal `021`, research `P2MR`), tracking active unspent UTXOs (removing spent outputs), detecting cross-address key reuse (`022`), rolling back chain reorganizations, and suppressing per-UTXO Taproot email fatigue |
| Python Alerting & Findings DB | `python/qshield/alerts/` | `models.py` (SQLite `findings.db` synced with canonical `results/security/findings.jsonl` & `notification_delivery.jsonl`), `notifier.py` (TLS/STARTTLS `smtplib` dispatcher with credential-scrubbing `logging.Filter`, retry/backoff, and digest generation), `scheduler.py` (integrated `scan` runner), `ci_summary.py`, `cli.py` |
| Python Bitcoin Adapters | `python/qshield/bitcoin_monitor/` | `classifier.py`, `rpc.py` (fail-closed Bitcoin Core JSON-RPC client), `zmq_listener.py` (`hashblock`/`rawblock`/`sequence` frame decoder + gap detection), `esplora.py` (secondary cross-check client only), `tracker.py` (SQLite `bitcoin_utxos`, `revealed_pubkeys`, `bitcoin_blocks`, `exposure_snapshots` tables) |
| Supply-Chain Policy | `deny.toml` | `cargo-deny` policy enforcing trusted crates.io registry (`sources`), approved SPDX licenses (`licenses`), and banned/wildcard dependency rules (`bans`) |
| CI/CD Automation | `.github/workflows/qshield-security.yml`, `qshield-alerts.yml`, `rust-ci.yml` | Least-privilege workflow structure (`permissions: {}` top-level deny with explicit per-job scopes), `cargo-deny` check, artifact transfer between producer (`Q-SHIELD Security`) and email dispatcher (`Q-SHIELD Email Notifications`), and fork-PR secret isolation on `workflow_run` |
| Delivery & Pipeline Tests | `scripts/test_email.py`, `scripts/test_alert_pipeline.py`, `python/tests/test_alerts_and_findings.py`, `python/tests/test_bitcoin_monitor.py` | Automated local STARTTLS mock SMTP server, CLI workflow, mock Bitcoin Core JSON-RPC / Esplora / reorg / key-reuse tests, and secret hygiene checks |

---

## 3. Verification Boundaries (Important Distinctions)

- **Tested via Local Mock Servers:** STARTTLS email authentication, invalid credential rejection, transient `421` backoff retries, SMTP timeouts, outage recovery, duplicate suppression, severity escalation, key-reuse email dispatch, and Bitcoin chain reorg rollback were all verified locally against isolated loopback mock servers (`LocalMockSmtpServer` and `MockRpcAndEsploraHandler`).
- **Live Credentials & External Node Setup Required:** Live third-party SMTP relays and live Bitcoin Core / `bitcoind` mainnet/regtest nodes are **not** connected in this repository. Without user-supplied runtime environment variables / GitHub Actions secrets, `qshield bitcoin status` and SMTP delivery fail visibly (`BLOCKED` / `skipped_disabled`) rather than fabricating live metrics or claiming production delivery.
- **Public Key Exposure vs. Key Compromise:** Identifying exposed public keys in `P2PK`, `P2TR`, `P2MS`, or reused addresses measures long-term Shor vulnerability exposure, **not** private-key compromise or active theft.

---

## 4. CLI Usage Reference

```bash
# Run integrated Q-SHIELD verification scan & update results/security/findings.db
python -m qshield.cli scan --profile full

# List persisted security findings and email delivery audit log
python -m qshield.cli alerts list
python -m qshield.cli alerts delivery-log

# Acknowledge a finding ID (suppresses repeated alerts for unchanged severity)
python -m qshield.cli alerts acknowledge QSHIELD-2026-0001 --by secops

# Test SMTP email & CI summary formatting
python -m qshield.cli alerts test --all

# Dispatch validated findings & generate consolidated digests
python -m qshield.cli alerts dispatch --input results/security/findings.jsonl
python -m qshield.cli report daily [--send-email]
python -m qshield.cli report weekly [--send-email]

# Bitcoin quantum-exposure monitor commands
python -m qshield.cli bitcoin status
python -m qshield.cli bitcoin scan-blocks --start-height 1 --end-height 100 [--dispatch]
python -m qshield.cli bitcoin exposure-summary
```

---

## 5. Runtime Environment Secrets (Configure Outside Git)

| Subsystem | Environment Variables | Notes |
| :--- | :--- | :--- |
| SMTP Email Alerts | `QSHIELD_SMTP_HOST`, `QSHIELD_SMTP_PORT`, `QSHIELD_SMTP_USERNAME`, `QSHIELD_SMTP_PASSWORD`, `QSHIELD_ALERT_EMAIL`, `QSHIELD_ALERT_FROM` | Configure as GitHub Actions secrets; defaults to `starttls` with certificate verification (`ssl.create_default_context()`) |
| Bitcoin Core Node (Optional) | `QSHIELD_BTC_RPC_URL`, `QSHIELD_BTC_RPC_USER`, `QSHIELD_BTC_RPC_PASS`, `QSHIELD_BTC_COOKIE_PATH`, `QSHIELD_BTC_ZMQ_HASHBLOCK`, `QSHIELD_ESPLORA_URL` | Bitcoin Core RPC is the authoritative canonical source; Esplora/Mempool.space is a secondary cross-check only |
