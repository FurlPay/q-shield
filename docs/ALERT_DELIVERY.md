# Alert Delivery: Email, Telegram, Discord

Q-SHIELD pages humans through **five** channels. Every one of them reports its real state —
`CONNECTED`, `CONFIGURED`, `PENDING_CREDENTIALS`, `DEGRADED`, `FAILED`, or `NOT_IMPLEMENTED` — and a
channel is never reported as connected until a real message has been delivered to it.

| Channel | Policy | Credentials |
|---|---|---|
| Email (SMTP) | critical/high immediate, medium/low digest | `QSHIELD_SMTP_HOST`, `QSHIELD_SMTP_PORT`, `QSHIELD_SMTP_USERNAME`, `QSHIELD_SMTP_PASSWORD`, `QSHIELD_ALERT_EMAIL`, `QSHIELD_ALERT_FROM` |
| Telegram | critical/high/medium immediate | `QSHIELD_TELEGRAM_BOT_TOKEN`, `QSHIELD_TELEGRAM_CHAT_ID` |
| Discord | critical/high/medium immediate | `QSHIELD_DISCORD_WEBHOOK_URL` |
| Slack | optional, critical/high | `QSHIELD_SLACK_WEBHOOK_URL` |
| Generic webhook | optional | `QSHIELD_WEBHOOK_URL` |

Policy lives in [`config/alerts.toml`](../config/alerts.toml); **credentials never do**. They are read
from the environment (locally) or from repository secrets (in CI).

## One-command setup

```powershell
./scripts/setup-alert-channels.ps1            # Telegram + Discord + Email, interactive, masked input
./scripts/setup-alert-channels.ps1 -Telegram  # just Telegram
./scripts/setup-alert-channels.ps1 -VerifyOnly # re-run the delivery probe only
```

The script stores the values as **User** environment variables (never in the repo), then runs
`python -m qshield.cli chain test-alert`, which posts one clearly-labelled synthetic critical alert
through the *same* code path the monitors use. Exit code `0` means every enabled channel accepted it.

## Getting the credentials

### Telegram
1. Message [@BotFather](https://t.me/BotFather) → `/newbot` → copy the **HTTP API token**.
2. Send the bot any message (or add it to a group and send `/start`).
3. Open `https://api.telegram.org/bot<TOKEN>/getUpdates` and read `result[0].message.chat.id`
   (group ids are negative, e.g. `-1001234567890`).

### Discord
Server Settings → **Integrations → Webhooks → New Webhook → Copy Webhook URL**.

### Email (Gmail example)
1. Enable 2-step verification, then create an **App Password**.
2. `QSHIELD_SMTP_HOST=smtp.gmail.com`, `QSHIELD_SMTP_PORT=587`, `QSHIELD_SMTP_USERNAME=you@gmail.com`,
   `QSHIELD_SMTP_PASSWORD=<app password>`, `QSHIELD_ALERT_EMAIL=<where you want alerts>`.

## Verifying without sending anything

```powershell
python -m qshield.cli chain test-alert --dry-run   # resolve config + probe credentials only
```

Prints one row per channel. `PENDING_CREDENTIALS` names the exact missing variable.

## How the delivery guarantee works

```
finding --> dedup gate (fingerprint) --> severity policy --> rate limit --> channel payload
              |                                                        |
              |                                                        +--> POST (bounded retry)
              |                                                        +--> DeliveryRecord
              +--> suppressed / blocked   (still recorded, never silent)
```

* **Unverified findings can never page anyone.**
* A channel that is down is recorded as `failed` with its HTTP status and attempt count — it does
  not disappear. `/fail` in the test sink exercises exactly this path.
* Credentials are scrubbed from every stored field, log line and error message.
* Critical alerts that reach *no* channel set `all_configured_channels_failed`, which the monitoring
  workflow turns into a job failure so the pipeline itself becomes the alarm of last resort.

## GitHub Actions

The same variables are read from repository secrets:

```powershell
gh secret set QSHIELD_TELEGRAM_BOT_TOKEN --repo FurlPay/q-shield
gh secret set QSHIELD_TELEGRAM_CHAT_ID    --repo FurlPay/q-shield
gh secret set QSHIELD_DISCORD_WEBHOOK_URL  --repo FurlPay/q-shield
gh secret set QSHIELD_SMTP_HOST            --repo FurlPay/q-shield
gh secret set QSHIELD_SMTP_USERNAME        --repo FurlPay/q-shield
gh secret set QSHIELD_SMTP_PASSWORD        --repo FurlPay/q-shield
gh secret set QSHIELD_ALERT_EMAIL          --repo FurlPay/q-shield
```

Like GitHub, sending an alert to a chat provider needs no repository permission — but it does need
a secret, so the workflows treat a missing secret as `PENDING_CREDENTIALS` (a warning, not a failure)
while a *present but broken* secret is a hard failure.
