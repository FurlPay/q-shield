//! Live HTTP delivery for the Telegram / Discord / Slack / webhook channels.
//!
//! This is the executable half of [`crate::channels::multichannel`]: the router decides *whether* and
//! *how* an alert is shaped, and this transport performs the actual network call. It is deliberately
//! tiny and auditable:
//!
//! * it only ever issues `POST` to the exact endpoint the operator configured;
//! * it never logs a credential — every error string is redacted before it leaves this module;
//! * it has a hard per-request timeout so a hung provider cannot stall the monitoring loop;
//! * retry accounting stays in [`AlertRouter`], not here.

use std::process::Command;
use std::time::Duration;

use crate::channels::multichannel::{AlertChannel, AlertTransport};

/// Per-request network ceiling. A stalled provider must never block the next monitoring tick.
pub const DELIVERY_TIMEOUT_SECS: u64 = 10;

/// Live transport that posts the rendered alert body to the provider endpoint via `curl`.
///
/// `curl` is used (rather than a TLS stack in-tree) so the delivery path has zero extra
/// cryptographic surface area; the binary is verified to exist before the first send.
#[derive(Debug, Clone)]
pub struct HttpAlertTransport {
    pub timeout_secs: u64,
    secrets: Vec<String>,
}

impl Default for HttpAlertTransport {
    fn default() -> Self {
        Self {
            timeout_secs: DELIVERY_TIMEOUT_SECS,
            secrets: Vec::new(),
        }
    }
}

impl HttpAlertTransport {
    /// Register credential substrings that must never appear in a returned error string.
    pub fn with_secrets(mut self, secrets: &[&str]) -> Self {
        self.secrets = secrets
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| (*s).to_string())
            .collect();
        self
    }

    fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for secret in &self.secrets {
            if !secret.is_empty() {
                out = out.replace(secret, "[REDACTED]");
            }
        }
        out
    }

    /// Render the provider-specific JSON envelope for a channel.
    ///
    /// Telegram and Discord accept a `content` field; Slack incoming webhooks require `text`;
    /// generic webhooks receive the full structured payload.
    pub fn payload(channel: AlertChannel, body: &str, title: &str) -> String {
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
        match channel {
            AlertChannel::Telegram | AlertChannel::Discord => {
                format!("{{\"content\":\"{}\"}}", esc(body))
            }
            AlertChannel::Slack => format!("{{\"text\":\"{}\"}}", esc(body)),
            AlertChannel::Webhook => format!(
                "{{\"title\":\"{}\",\"text\":\"{}\"}}",
                esc(title),
                esc(body)
            ),
            AlertChannel::CiSummary => "{}".to_string(),
        }
    }
}

impl AlertTransport for HttpAlertTransport {
    fn deliver(&self, channel: AlertChannel, url: &str, body: &str) -> Result<(), String> {
        if channel == AlertChannel::CiSummary {
            // CI summaries are written to the job summary file, never sent over the network.
            return Ok(());
        }
        if !url.starts_with("https://") {
            return Err(format!("refusing non-HTTPS endpoint for {}", channel.label()));
        }
        let payload = Self::payload(channel, body, body.lines().next().unwrap_or("Q-SHIELD alert"));
        let timeout = format!("{}", self.timeout_secs);
        let output = Command::new("curl")
            .args([
                "-sS",
                "--fail-with-body",
                "--proto",
                "=https",
                "--max-time",
                &timeout,
                "-H",
                "content-type: application/json",
                "--data-binary",
                &payload,
                url,
            ])
            .output()
            .map_err(|e| self.redact(&format!("cannot execute curl: {e}")))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let snippet: String = stderr.chars().take(200).collect();
        Err(self.redact(&format!(
            "{} delivery HTTP {}: {}",
            channel.label(),
            output.status.code().unwrap_or(-1),
            snippet
        )))
    }
}

/// Hard ceiling enforced by the OS-level curl timeout; exposed for the docs site.
pub const fn delivery_timeout() -> Duration {
    Duration::from_secs(DELIVERY_TIMEOUT_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_shapes_match_each_provider_contract() {
        let tg = HttpAlertTransport::payload(AlertChannel::Telegram, "line1\nline2", "t");
        assert_eq!(tg, "{\"content\":\"line1\\nline2\"}");
        let slack = HttpAlertTransport::payload(AlertChannel::Slack, "a\"b", "t");
        assert_eq!(slack, "{\"text\":\"a\\\"b\"}");
        let hook = HttpAlertTransport::payload(AlertChannel::Webhook, "b", "title");
        assert!(hook.contains("\"title\":\"title\""));
    }

    #[test]
    fn secrets_are_always_redacted() {
        let t = HttpAlertTransport::default().with_secrets(&["botTOKEN123"]);
        assert_eq!(t.redact("failed botTOKEN123 here"), "failed [REDACTED] here");
    }

    #[test]
    fn non_https_endpoints_are_refused_before_any_process_spawn() {
        let t = HttpAlertTransport::default();
        let err = t.deliver(AlertChannel::Telegram, "http://api.telegram.org/x", "b").unwrap_err();
        assert!(err.contains("non-HTTPS"));
    }

    #[test]
    fn ci_summary_channel_never_touches_the_network() {
        let t = HttpAlertTransport::default();
        assert!(t.deliver(AlertChannel::CiSummary, "https://example.invalid", "x").is_ok());
    }
}
