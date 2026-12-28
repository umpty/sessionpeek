//! Dates and durations, written out by hand so that nothing depends on a clock library or a time zone.

pub const MIN_TIME: i64 = -62_135_596_800;
pub const MAX_TIME: i64 = 253_402_300_799;

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

pub fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// `2026-12-20 14:02 UTC`, or a word when the time is outside the years 1 to 9999.
/// Whole seconds from a number in a token, or nothing when it is not a time that fits.
pub fn whole_seconds(value: f64) -> Option<i64> {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the range is checked before the cast"
    )]
    (value.is_finite() && value.abs() < 1e15).then(|| value.floor() as i64)
}

pub fn format_utc(time: i64) -> String {
    if time > MAX_TIME {
        return "after the year 9999".to_owned();
    }
    if time < MIN_TIME {
        return "before the year 1".to_owned();
    }
    let (year, month, day) = civil_from_days(time.div_euclid(86_400));
    let seconds = time.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        seconds / 3600,
        seconds % 3600 / 60
    )
}

pub fn format_duration(seconds: i64) -> String {
    let seconds = seconds.unsigned_abs();
    match seconds {
        0..=89 => format!("{seconds} s"),
        90..=5399 => format!("{} min", (seconds + 30) / 60),
        5400..=172_799 => format!("{} h", (seconds + 1800) / 3600),
        172_800..=63_071_999 => format!("{} days", (seconds + 43_200) / 86_400),
        _ => format!("{} years", seconds / 31_557_600),
    }
}

/// `in 5 days` or `3 h ago`.
pub fn relative(now: i64, time: i64) -> String {
    let difference = time.saturating_sub(now);
    if difference >= 0 {
        format!("in {}", format_duration(difference))
    } else {
        format!("{} ago", format_duration(difference))
    }
}

/// Seconds since 1970 from `1798474827` or `2026-12-20T14:02:00Z` or `2026-12-20 14:02`.
pub fn parse_instant(text: &str) -> Option<i64> {
    let text = text.trim();
    if text.bytes().all(|byte| byte.is_ascii_digit()) {
        return text
            .parse()
            .ok()
            .filter(|time| (0..=MAX_TIME).contains(time));
    }
    let text = text
        .strip_suffix('Z')
        .or_else(|| text.strip_suffix(" UTC"))
        .unwrap_or(text);
    let (date, clock) = text.split_once(['T', ' ']).unwrap_or((text, "00:00:00"));
    let mut date = date.split('-');
    let year: i64 = date.next()?.parse().ok()?;
    let month: i64 = date.next()?.parse().ok()?;
    let day: i64 = date.next()?.parse().ok()?;
    if date.next().is_some()
        || !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return None;
    }
    if civil_from_days(days_from_civil(year, month, day)) != (year, month, day) {
        return None;
    }
    let mut clock = clock.split(':');
    let hour: i64 = clock.next()?.parse().ok()?;
    let minute: i64 = clock.next().unwrap_or("0").parse().ok()?;
    let second: i64 = clock.next().unwrap_or("0").parse().ok()?;
    if clock.next().is_some()
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// `Mon, 28 Dec 2026 17:21:20 GMT` and the older `Monday, 28-Dec-26 17:21:20 GMT`.
pub fn parse_http_date(text: &str) -> Option<i64> {
    let text = text.trim();
    let text = text.split_once(',').map_or(text, |(_, rest)| rest).trim();
    let mut words = text.split([' ', '-']).filter(|word| !word.is_empty());
    let day: i64 = words.next()?.parse().ok()?;
    let month_name = words.next()?.to_ascii_lowercase();
    let month = i64::try_from(
        MONTHS
            .iter()
            .position(|name| month_name.starts_with(name))?,
    )
    .ok()?
        + 1;
    let mut year: i64 = words.next()?.parse().ok()?;
    if year < 70 {
        year += 2000;
    } else if year < 100 {
        year += 1900;
    }
    let clock = words.next()?;
    let zone = words.next().unwrap_or("GMT");
    if !zone.eq_ignore_ascii_case("GMT") && !zone.eq_ignore_ascii_case("UTC") {
        return None;
    }
    parse_instant(&format!("{year:04}-{month:02}-{day:02} {clock}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_known_dates() {
        assert_eq!(format_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_utc(1_798_474_827), "2026-12-28 16:20 UTC");
        assert_eq!(format_utc(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(parse_instant("2026-12-28T16:20:27Z"), Some(1_798_474_827));
        assert_eq!(parse_instant("1798474827"), Some(1_798_474_827));
        assert_eq!(parse_instant("2026-02-30 25:00"), None);
    }

    #[test]
    fn reads_http_dates() {
        assert_eq!(
            parse_http_date("Mon, 28 Dec 2026 17:21:20 GMT"),
            Some(1_798_478_480)
        );
        assert_eq!(
            parse_http_date("Monday, 28-Dec-26 17:21:20 GMT"),
            Some(1_798_478_480)
        );
        assert_eq!(parse_http_date("Mon, 28 Dec 2026 17:21:20 PST"), None);
        assert_eq!(parse_http_date("soon"), None);
    }

    #[test]
    fn writes_out_of_range_times_in_words() {
        assert_eq!(format_utc(i64::MAX), "after the year 9999");
        assert_eq!(format_utc(i64::MIN), "before the year 1");
    }

    #[test]
    fn writes_durations() {
        assert_eq!(format_duration(31 * 86_400), "31 days");
        assert_eq!(format_duration(3600 * 5), "5 h");
        assert_eq!(relative(100, 100 + 3 * 86_400), "in 3 days");
        assert_eq!(relative(100 + 3 * 86_400, 100), "3 days ago");
        assert_eq!(format_duration(i64::MIN), "292271023045 years");
    }
}
