//! Reporting cadence for the Bitcoin intelligence engine.
//!
//! Three layers, as requested:
//!
//! 1. **Monitoring** - continuous, silent. Collects evidence on an interval and
//!    only speaks when something changes. Block advancement is not an event.
//! 2. **Daily report** - one consolidated snapshot at 09:00 IST (03:30 UTC).
//! 3. **Immediate alerts** - halving events and verified discrepancies, bypassing
//!    the daily window because a day-old halving notice is useless.
//!
//! The scheduler is clock-free: callers pass `now_unix`. That makes a 24-hour
//! cycle testable in microseconds and makes catch-up after downtime explicit.

use serde::{Deserialize, Serialize};

/// UTC offset for India Standard Time, in seconds (+05:30).
pub const IST_OFFSET_SECS: i64 = 5 * 3600 + 30 * 60;

/// Local clock time at which the daily report fires.
pub const DAILY_REPORT_HOUR_IST: i64 = 9;

/// How often providers are polled, seconds.
pub const MONITOR_INTERVAL_SECS: u64 = 600;

const DAY_SECS: i64 = 86_400;

/// The consolidated daily report window: 09:00 IST each day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyWindow {
    pub hour_ist: i64,
}

impl Default for DailyWindow {
    fn default() -> Self {
        Self {
            hour_ist: DAILY_REPORT_HOUR_IST,
        }
    }
}

impl DailyWindow {
    /// Unix time of the most recent 09:00 IST at or before `now`.
    pub fn last_fire(&self, now: i64) -> i64 {
        let local = now + IST_OFFSET_SECS;
        let day_start = local.div_euclid(DAY_SECS) * DAY_SECS;
        let fire_local = day_start + self.hour_ist * 3600;
        let fire = fire_local - IST_OFFSET_SECS;
        if fire > now { fire - DAY_SECS } else { fire }
    }

    /// Unix time of the next 09:00 IST strictly after `now`.
    pub fn next_fire(&self, now: i64) -> i64 {
        let last = self.last_fire(now);
        if last == now {
            last + DAY_SECS
        } else if last < now {
            // `last` already passed; the next one is a day later unless now is
            // exactly on the boundary, which the first branch handled.
            last + DAY_SECS
        } else {
            last
        }
    }

    /// True when a daily report is due given the last one emitted.
    ///
    /// Returns false when the previous report already covered this window, which
    /// is what stops a restart loop from re-sending the report at 09:01, 09:02...
    pub fn is_due(&self, now: i64, last_sent: Option<i64>) -> bool {
        let window = self.last_fire(now);
        match last_sent {
            Some(sent) => sent < window,
            None => true,
        }
    }
}

/// What the engine should do on this tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tick {
    /// Poll providers; emit only changed conditions.
    Monitor,
    /// Emit the consolidated daily snapshot.
    DailyReport,
    /// Bypass the cadence: halving or verified discrepancy.
    Immediate(String),
}

/// Decide what a tick at `now` should produce.
///
/// Immediate events win over the daily report because a halving notice that waits
/// for 09:00 is a worse alert than no alert.
pub fn plan(
    now: i64,
    window: &DailyWindow,
    last_daily_sent: Option<i64>,
    immediate: Vec<String>,
) -> Vec<Tick> {
    let mut out = Vec::new();
    for reason in immediate {
        out.push(Tick::Immediate(reason));
    }
    if window.is_due(now, last_daily_sent) {
        out.push(Tick::DailyReport);
    }
    if out.is_empty() {
        out.push(Tick::Monitor);
    }
    out
}

/// Format seconds until a future instant as a human duration.
pub fn humanise(secs: i64) -> String {
    if secs <= 0 {
        return "due now".to_string();
    }
    let d = secs / DAY_SECS;
    let h = (secs % DAY_SECS) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{d}d {h:02}h {m:02}m")
    } else if h > 0 {
        format!("{h}h {m:02}m")
    } else {
        format!("{m}m")
    }
}
