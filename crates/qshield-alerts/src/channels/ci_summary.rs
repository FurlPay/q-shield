use crate::channels::{ChannelKind, DeliveryRecord, DeliveryStatus};
use crate::event::FindingRecord;
use crate::severity::{Severity, mask_email};

/// Renders a sanitized Markdown GitHub Actions Job Summary (`$GITHUB_STEP_SUMMARY`).
/// Contains zero raw credentials, private PoC secrets, or unmasked recipient addresses.
pub fn render_ci_summary(
    findings: &[FindingRecord],
    deliveries: &[DeliveryRecord],
    recipient_email: &str,
) -> String {
    let mut confirmed_crit_high = 0usize;
    let mut suspected_count = 0usize;
    let mut resolved_count = 0usize;
    let mut medium_low_count = 0usize;

    for f in findings {
        if f.confidence.is_unverified() {
            suspected_count += 1;
        } else if f.confidence.is_resolved() {
            resolved_count += 1;
        } else if f.confidence.is_confirmed_alert_eligible() {
            if matches!(f.severity, Severity::Critical | Severity::High) {
                confirmed_crit_high += 1;
            } else {
                medium_low_count += 1;
            }
        }
    }

    let email_sent = deliveries
        .iter()
        .filter(|d| d.channel == ChannelKind::Email && d.status == DeliveryStatus::Sent)
        .count();
    let email_failed = deliveries
        .iter()
        .filter(|d| d.channel == ChannelKind::Email && d.status == DeliveryStatus::Failed)
        .count();
    let blocked_unverified = deliveries
        .iter()
        .filter(|d| d.status == DeliveryStatus::BlockedUnverified)
        .count();
    let suppressed_dup = deliveries
        .iter()
        .filter(|d| d.status == DeliveryStatus::SuppressedDuplicate)
        .count();

    let mut out = String::new();
    out.push_str("## FurlPay Q-SHIELD Security & Email Notification Summary\n\n");
    out.push_str("| Metric | Count |\n| --- | ---: |\n");
    out.push_str(&format!(
        "| Confirmed Critical / High Findings | {confirmed_crit_high} |\n"
    ));
    out.push_str(&format!(
        "| Medium / Low Findings (Digest Queue) | {medium_low_count} |\n"
    ));
    out.push_str(&format!(
        "| Unverified / Suspected Findings (Not Alerted) | {suspected_count} |\n"
    ));
    out.push_str(&format!(
        "| Resolved / Fixed Findings | {resolved_count} |\n"
    ));
    out.push_str(&format!(
        "| Email Alerts Delivered ({}) | {email_sent} |\n",
        mask_email(recipient_email)
    ));
    out.push_str(&format!("| Email Delivery Failures | {email_failed} |\n"));
    out.push_str(&format!(
        "| Unverified Findings Gated | {blocked_unverified} |\n"
    ));
    out.push_str(&format!(
        "| Duplicate Alerts Suppressed | {suppressed_dup} |\n\n"
    ));

    if findings.is_empty() {
        out.push_str("No security findings or regressions recorded in this run.\n");
        return out;
    }

    out.push_str("| Finding ID | Severity | Confidence | Component | Title | Acknowledged |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");
    for f in findings {
        out.push_str(&format!(
            "| {} | {} | {} | `{}` | {} | {} |\n",
            f.id,
            f.severity,
            f.confidence,
            f.component,
            f.title.replace('|', "\\|"),
            if f.acknowledged { "yes" } else { "no" }
        ));
    }
    out
}
