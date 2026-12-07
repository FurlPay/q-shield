//! Cadence tests: the daily report must fire once per day, and not twice.

use crate::schedule::*;

#[test]
fn daily_window_lands_on_09_00_ist() {
    let w = DailyWindow::default();
    // 2026-12-07T03:30:00Z is exactly 09:00 IST.
    let fire = w.last_fire(1_796_643_000);
    assert_eq!(crate::btc_supply::iso_utc(fire), "2026-12-07T03:30:00Z");
}

#[test]
fn next_fire_is_always_twenty_four_hours_after_last() {
    let w = DailyWindow::default();
    for now in [
        1_796_600_000i64,
        1_796_643_000,
        1_796_700_000,
        1_799_000_000,
    ] {
        let last = w.last_fire(now);
        let next = w.next_fire(now);
        assert_eq!(next - last, 86_400, "now={now}");
        assert!(last <= now, "last_fire must not be in the future");
        assert!(next > now, "next_fire must be in the future");
    }
}

#[test]
fn the_report_fires_exactly_once_per_day() {
    let w = DailyWindow::default();
    let now = 1_796_643_000; // 09:00 IST
    assert!(w.is_due(now, None));
    assert!(
        w.is_due(now + 60, None),
        "still inside the same window before any send"
    );
    // After sending once, every later tick in the same window is suppressed.
    assert!(!w.is_due(now + 60, Some(now)));
    assert!(!w.is_due(now + 3_600, Some(now)));
    // The next window opens 24h later; anything past it is due again.
    assert!(w.is_due(now + 86_400, Some(now)));
    // Still inside the following window, so a send in the previous one is stale.
    assert!(
        w.is_due(now + 86_000, Some(now)),
        "86_000s later is past the next 09:00 window"
    );
}

#[test]
fn a_restart_does_not_double_send_the_daily_report() {
    let w = DailyWindow::default();
    let sent_at = 1_796_643_000;
    // Simulate a crash loop: many ticks shortly after the send.
    for i in 1..20 {
        assert!(!w.is_due(sent_at + i * 30, Some(sent_at)));
    }
}

#[test]
fn immediate_events_preempt_the_daily_report() {
    let w = DailyWindow::default();
    let ticks = plan(
        1_796_643_000,
        &w,
        None,
        vec!["halving observed".to_string()],
    );
    assert_eq!(ticks[0], Tick::Immediate("halving observed".to_string()));
    assert!(ticks.contains(&Tick::DailyReport));
}

#[test]
fn a_quiet_tick_is_just_monitoring() {
    let w = DailyWindow::default();
    let after_daily = 1_796_643_000 + 3_600;
    assert_eq!(
        plan(after_daily, &w, Some(1_796_643_000), vec![]),
        vec![Tick::Monitor]
    );
}

#[test]
fn monitor_interval_is_ten_minutes() {
    assert_eq!(MONITOR_INTERVAL_SECS, 600);
}

#[test]
fn durations_read_naturally() {
    assert_eq!(humanise(0), "due now");
    assert_eq!(humanise(-5), "due now");
    assert_eq!(humanise(90), "1m");
    assert_eq!(humanise(3_900), "1h 05m");
    assert_eq!(humanise(86_400 + 3_600), "1d 01h 00m");
}
