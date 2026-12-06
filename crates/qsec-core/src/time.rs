use std::time::{SystemTime, UNIX_EPOCH};

/// Current Unix timestamp in milliseconds.
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// Current UTC timestamp formatted as RFC 3339 with second precision.
pub fn now_rfc3339() -> String {
    rfc3339_from_millis(now_millis())
}

/// Convert Unix milliseconds to an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// Implemented locally to keep the foundation dependency-free. Dates before the
/// Unix epoch are rendered as `1970-01-01T00:00:00Z` rather than producing an
/// invalid timestamp.
pub fn rfc3339_from_millis(millis: u64) -> String {
    let total_seconds = millis / 1_000;
    let days = i64::try_from(total_seconds / 86_400).unwrap_or(i64::MAX);
    let seconds_of_day = total_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Parse an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff]Z`) into Unix
/// milliseconds. Fractional seconds are truncated to millisecond precision.
///
/// Only UTC timestamps are accepted; numeric offsets are rejected so callers
/// cannot accidentally compare local times. Invalid dates, leap seconds and
/// timestamps before the Unix epoch return `None`.
pub fn parse_rfc3339_millis(input: &str) -> Option<u64> {
    let value = input.trim();
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }

    let year = parse_fixed_digits(&bytes[0..4])? as i64;
    let month = parse_fixed_digits(&bytes[5..7])?;
    let day = parse_fixed_digits(&bytes[8..10])?;
    let hour = parse_fixed_digits(&bytes[11..13])? as u64;
    let minute = parse_fixed_digits(&bytes[14..16])? as u64;
    let second = parse_fixed_digits(&bytes[17..19])? as u64;

    if !(1..=12).contains(&month) {
        return None;
    }
    if day == 0 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    let mut index = 19;
    let mut milliseconds = 0u64;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return None;
        }
        let fraction = &bytes[start..index];
        let mut digits = [b'0'; 3];
        for (slot, digit) in digits.iter_mut().zip(fraction.iter()) {
            *slot = *digit;
        }
        milliseconds = parse_fixed_digits(&digits)? as u64;
    }

    if bytes.get(index) != Some(&b'Z') || index + 1 != bytes.len() {
        return None;
    }

    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let seconds_of_day = hour * 3_600 + minute * 60 + second;
    Some((days as u64 * 86_400 + seconds_of_day) * 1_000 + milliseconds)
}

fn parse_fixed_digits(bytes: &[u8]) -> Option<u32> {
    let mut value = 0u32;
    for byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(byte - b'0');
    }
    Some(value)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Inverse of [`civil_from_days`] (Howard Hinnant's civil-to-days algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = if month > 2 {
        month as i64 - 3
    } else {
        month as i64 + 9
    };
    let day_of_year = (153 * month_prime + 2) / 5 + day as i64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Howard Hinnant's days-to-civil algorithm, valid for the proleptic Gregorian
/// calendar over the range used by Unix timestamps.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    if month <= 2 {
        year += 1;
    }
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_is_rendered_correctly() {
        assert_eq!(rfc3339_from_millis(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn known_timestamps_are_rendered_correctly() {
        assert_eq!(
            rfc3339_from_millis(1_767_225_600_000),
            "2026-01-01T00:00:00Z"
        );
        assert_eq!(
            rfc3339_from_millis(1_767_225_600_000 + 86_400_000 + 3_723_000),
            "2026-01-02T01:02:03Z"
        );
    }

    #[test]
    fn rfc3339_round_trips_through_milliseconds() {
        for millis in [
            0,
            1_767_225_600_000,
            1_767_225_600_000 + 86_400_000 + 3_723_000,
            1_709_164_800_000,
        ] {
            let rendered = rfc3339_from_millis(millis);
            assert_eq!(parse_rfc3339_millis(&rendered), Some(millis));
        }
        // `rfc3339_from_millis` renders whole seconds (documented), so
        // sub-second precision is truncated rather than preserved.
        let rendered = rfc3339_from_millis(1_767_225_600_999);
        assert_eq!(rendered, "2026-01-01T00:00:00Z");
        assert_eq!(parse_rfc3339_millis(&rendered), Some(1_767_225_600_000));
    }

    #[test]
    fn malformed_timestamps_are_rejected() {
        for value in [
            "",
            "2026-13-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00+00:00",
            "2026-01-01 00:00:00Z",
            "1969-12-31T23:59:59Z",
        ] {
            assert_eq!(parse_rfc3339_millis(value), None, "{value}");
        }
    }

    #[test]
    fn fractional_seconds_are_parsed() {
        assert_eq!(
            parse_rfc3339_millis("2026-01-01T00:00:00.123Z"),
            Some(1_767_225_600_123)
        );
        assert_eq!(
            parse_rfc3339_millis("2026-01-01T00:00:00.1Z"),
            Some(1_767_225_600_100)
        );
    }

    #[test]
    fn leap_day_is_rendered_correctly() {
        assert_eq!(
            rfc3339_from_millis(1_709_164_800_000),
            "2024-02-29T00:00:00Z"
        );
    }

    #[test]
    fn now_is_plausible() {
        let value = now_rfc3339();
        assert!(value.starts_with("20"));
        assert!(value.ends_with('Z'));
    }
}
