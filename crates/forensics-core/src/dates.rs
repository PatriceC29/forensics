//! The calendar, once: every date the case keeps is a naive `YYYY-MM-DD HH:MM:SS`, written and
//! read here. No library for it: those stop at the year 9999, and a damaged field says what it
//! says (`+30000-01-02 03:04:05`). Time zones alone are `jiff`'s, their data built in.

use std::time::{SystemTime, UNIX_EPOCH};

use jiff::tz::{TimeZone, TimeZoneDatabase};
use jiff::Timestamp;

pub const DAY: i64 = 86_400;

/// Seconds from 1601-01-01 (FILETIME, Chromium) to 1970-01-01.
const FROM_1601: i64 = 11_644_473_600;

/// Years -262143 to 262142: beyond, a number is no date.
const YEARS: std::ops::RangeInclusive<i64> = -8_334_601_228_800..=8_210_266_876_799;

pub(crate) const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Days since 1970-01-01 of a proleptic Gregorian date.
pub(crate) fn days_of(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// The year, month and day of a number of days since 1970-01-01.
pub(crate) fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

fn month_len(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Seconds since 1970 of a date and a time, as if UTC; `None` when there is no such one.
pub(crate) fn seconds(date: (i64, i64, i64), time: (i64, i64, i64)) -> Option<i64> {
    let ((year, month, day), (hour, minute, second)) = (date, time);
    // A leap second (60) is told as the next one's start.
    ((1..=12).contains(&month)
        && (1..=month_len(year, month)).contains(&day)
        && (0..24).contains(&hour)
        && (0..60).contains(&minute)
        && (0..=60).contains(&second))
    .then(|| days_of(year, month, day) * DAY + hour * 3600 + minute * 60 + second)
}

/// `YYYY-MM-DD HH:MM:SS` of `secs` since 1970, as they are (no zone); a year of more than four
/// digits, or before the first, with its sign.
pub(crate) fn text(secs: i64) -> Option<String> {
    if !YEARS.contains(&secs) {
        return None;
    }
    let (year, month, day) = civil(secs.div_euclid(DAY));
    let time = secs.rem_euclid(DAY);
    let year = match year {
        0..=9999 => format!("{year:04}"),
        _ => format!("{year:+05}"),
    };
    Some(format!(
        "{year}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        time / 3600,
        time / 60 % 60,
        time % 60
    ))
}

/// [`text`] of a Unix time that is 0 or less when it is not known.
pub(crate) fn text_after_1970(secs: i64) -> Option<String> {
    (secs > 0).then(|| text(secs)).flatten()
}

/// [`text`] of milliseconds since 1970.
pub(crate) fn text_of_millis(ms: i64) -> Option<String> {
    text(ms.div_euclid(1000))
}

/// [`text`] of a Windows FILETIME (100 ns since 1601); 0 is no date.
pub(crate) fn text_of_filetime(ticks: u64) -> Option<String> {
    (ticks != 0)
        .then(|| text((ticks / 10_000_000) as i64 - FROM_1601))
        .flatten()
}

/// How finely a text says the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precision {
    /// A day, no time: never shown as midnight.
    Day,
    Minute,
    Second,
    /// Digits after the second.
    Fraction(u8),
}

impl Precision {
    pub fn as_str(self) -> &'static str {
        match self {
            Precision::Day => "day",
            Precision::Minute => "minute",
            Precision::Second => "second",
            Precision::Fraction(_) => "fraction",
        }
    }
}

/// Seconds since 1970 of a date taken as UTC (a local time keeps its own clock), and the
/// nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp {
    pub ts: i64,
    pub ns: u32,
}

/// A date read in a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Read {
    pub at: Stamp,
    pub precision: Precision,
    /// The seconds the text says its time is ahead of UTC: `at` is then in UTC.
    pub ahead: Option<i64>,
}

/// `YYYY-MM-DD[ HH:MM[:SS[.fraction]]][Z|±HH:MM|±HHMM]`, `/` in the day and a `T` accepted.
pub(crate) fn read(text: &str) -> Option<Read> {
    let s = text.trim().as_bytes();
    let time = s.get(11..).unwrap_or_default();
    let (ahead, len) = match zone(time) {
        Some((ahead, len)) => (Some(ahead), 11 + len),
        None => (None, s.len()),
    };
    let (at, precision) = naive(&s[..len])?;
    Some(Read {
        at: Stamp {
            ts: at.ts - ahead.unwrap_or(0),
            ..at
        },
        precision,
        ahead,
    })
}

/// What [`read`] reads, in seconds since 1970.
pub(crate) fn secs_of(text: &str) -> Option<i64> {
    read(text).map(|r| r.at.ts)
}

/// A date that says its offset (RFC 3339), as the UTC text the case keeps.
pub(crate) fn utc(zoned: &str) -> Option<String> {
    read(zoned)
        .filter(|r| r.ahead.is_some())
        .and_then(|r| self::text(r.at.ts))
}

/// Exactly `n` digits at the head of `s`, and what follows.
fn digits(s: &[u8], n: usize) -> Option<(i64, &[u8])> {
    let (head, rest) = s.split_at_checked(n)?;
    head.iter()
        .try_fold(0i64, |v, b| {
            b.is_ascii_digit().then(|| v * 10 + i64::from(b - b'0'))
        })
        .map(|v| (v, rest))
}

fn skip(s: &[u8], sep: u8) -> Option<&[u8]> {
    s.strip_prefix(&[sep])
}

/// The seconds a final `Z`, `±HH:MM` or `±HHMM` says `time` is ahead of UTC, and the length of
/// what comes before it.
fn zone(time: &[u8]) -> Option<(i64, usize)> {
    if let [head @ .., b'Z' | b'z'] = time {
        return Some((0, head.len()));
    }
    let (at, offset) = [6, 5].into_iter().find_map(|n| {
        let at = time.len().checked_sub(n)?;
        matches!(time[at], b'+' | b'-').then(|| (at, &time[at..]))
    })?;
    let (hours, rest) = digits(&offset[1..], 2)?;
    let (minutes, rest) = digits(skip(rest, b':').unwrap_or(rest), 2)?;
    if hours > 23 || minutes > 59 || !rest.is_empty() {
        return None;
    }
    let ahead = hours * 3600 + minutes * 60;
    let head = time[..at].strip_suffix(b" ").unwrap_or(&time[..at]);
    Some((if offset[0] == b'-' { -ahead } else { ahead }, head.len()))
}

fn naive(s: &[u8]) -> Option<(Stamp, Precision)> {
    let (year, s) = digits(s, 4)?;
    let sep = if s.first() == Some(&b'/') { b'/' } else { b'-' };
    let (month, s) = digits(skip(s, sep)?, 2)?;
    let (day, s) = digits(skip(s, sep)?, 2)?;
    let at = |time, ns| seconds((year, month, day), time).map(|ts| Stamp { ts, ns });
    if s.is_empty() {
        return Some((at((0, 0, 0), 0)?, Precision::Day));
    }
    let s = [b' ', b'T', b't'].iter().find_map(|sep| skip(s, *sep))?;
    let (hour, s) = digits(s, 2)?;
    let (minute, s) = digits(skip(s, b':')?, 2)?;
    if s.is_empty() {
        return Some((at((hour, minute, 0), 0)?, Precision::Minute));
    }
    let (second, s) = digits(skip(s, b':')?, 2)?;
    if s.is_empty() {
        return Some((at((hour, minute, second), 0)?, Precision::Second));
    }
    let fraction = skip(s, b'.')?;
    if fraction.is_empty() || !fraction.iter().all(u8::is_ascii_digit) {
        return None;
    }
    // Finer than a nanosecond: cut, the case keeps the text.
    let mut ns = 0u32;
    for i in 0..9 {
        ns = ns * 10 + fraction.get(i).map_or(0, |b| u32::from(b - b'0'));
    }
    let count = fraction.len().min(255) as u8;
    Some((at((hour, minute, second), ns)?, Precision::Fraction(count)))
}

/// Seconds since 1970 of `t`, and the nanoseconds.
pub(crate) fn of_system(t: SystemTime) -> (i64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        // Before 1970: the nanoseconds still count forward.
        Err(e) => match (e.duration().as_secs() as i64, e.duration().subsec_nanos()) {
            (s, 0) => (-s, 0),
            (s, ns) => (-s - 1, 1_000_000_000 - ns),
        },
    }
}

/// `t` as the case dates its own rows: RFC 3339 in UTC, `2026-01-02T03:04:05.678901+00:00`.
pub(crate) fn rfc3339(t: SystemTime) -> String {
    let (secs, ns) = of_system(t);
    let fraction = match ns {
        0 => String::new(),
        _ if ns % 1_000_000 == 0 => format!(".{:03}", ns / 1_000_000),
        _ if ns % 1_000 == 0 => format!(".{:06}", ns / 1_000),
        _ => format!(".{ns:09}"),
    };
    let text = text(secs).unwrap_or_default().replace(' ', "T");
    format!("{text}{fraction}+00:00")
}

/// Now, as the case dates its own rows.
pub fn now() -> String {
    rfc3339(SystemTime::now())
}

pub(crate) fn now_secs() -> i64 {
    of_system(SystemTime::now()).0
}

/// A UTC date as a mail's header writes it: `Tue, 14 Nov 2023 22:13:20 +0000`.
pub(crate) fn mail_date(secs: i64) -> Option<String> {
    let text = text(secs)?;
    let (_, time) = text.split_once(' ')?;
    let days = secs.div_euclid(DAY);
    let (year, month, day) = civil(days);
    // 1970-01-01 was a Thursday.
    let week = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let month = MONTHS[month as usize - 1];
    Some(format!("{week}, {day:02} {month} {year:04} {time} +0000"))
}

/// This machine's date and time in a file's name: `2026-01-02_030405`.
pub(crate) fn file_stamp() -> String {
    let now = now_secs();
    text(now + Zone::system().offset(now))
        .unwrap_or_default()
        .replace(':', "")
        .replace(' ', "_")
}

/// A time zone. The data of the named ones is built in: the same on every machine.
#[derive(Debug, Clone)]
pub struct Zone(TimeZone);

/// How a local time falls in a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fall {
    Exact,
    /// It happened twice (the hour repeated in autumn): placed at the first.
    Ambiguous,
    /// It never happened (the hour skipped in spring): placed at the change.
    Missing,
}

impl Zone {
    /// An IANA name; UTC for none.
    pub fn new(name: Option<&str>) -> Option<Zone> {
        match name {
            None => Some(Zone::utc()),
            Some(name) => TimeZoneDatabase::bundled().get(name).ok().map(Zone),
        }
    }

    pub fn utc() -> Zone {
        Zone(TimeZone::UTC)
    }

    /// This machine's.
    pub fn system() -> Zone {
        Zone(TimeZone::system())
    }

    /// Seconds to add to UTC at `utc`.
    pub fn offset(&self, utc: i64) -> i64 {
        Timestamp::from_second(utc).map_or(0, |at| i64::from(self.0.to_offset(at).seconds()))
    }

    /// The first change of offset in `]from, to]`.
    pub(crate) fn change(&self, from: i64, to: i64) -> Option<i64> {
        let before = self.offset(from);
        if self.offset(to) == before {
            return None;
        }
        let (mut a, mut b) = (from, to);
        while b - a > 1 {
            let mid = a + (b - a) / 2;
            if self.offset(mid) == before {
                a = mid;
            } else {
                b = mid;
            }
        }
        Some(b)
    }

    /// The instant of the local time `naive` (seconds as if UTC). Never
    /// decreases when `naive` grows.
    pub fn of_local(&self, naive: i64) -> (i64, Fall) {
        // Offsets go from -12 to +14 hours: the change that matters, if there
        // is one, is within a day of either side.
        let (from, to) = (naive - DAY, naive + DAY);
        let (before, after) = (self.offset(from), self.offset(to));
        let Some(change) = self.change(from, to) else {
            return (naive - before, Fall::Exact);
        };
        let (early, late) = (naive - before, naive - after);
        match (early < change, late >= change) {
            (true, true) => (early, Fall::Ambiguous),
            (true, false) => (early, Fall::Exact),
            (false, true) => (late, Fall::Exact),
            (false, false) => (change, Fall::Missing),
        }
    }

    /// The instant of a local time, the second time for one that came twice.
    pub fn of_local_again(&self, naive: i64) -> i64 {
        match self.of_local(naive) {
            (_, Fall::Ambiguous) => naive - self.offset(naive + DAY),
            (at, _) => at,
        }
    }

    /// The first local time placed at `utc` or later.
    pub fn local_from(&self, utc: i64) -> i64 {
        let (mut a, mut b) = (utc - 2 * DAY, utc + 2 * DAY);
        while b - a > 1 {
            let mid = a + (b - a) / 2;
            if self.of_local(mid).0 < utc {
                a = mid;
            } else {
                b = mid;
            }
        }
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_date_is_written_whatever_its_year() {
        for (secs, want) in [
            (0, "1970-01-01 00:00:00"),
            (-1, "1969-12-31 23:59:59"),
            (951_782_400, "2000-02-29 00:00:00"),
            (1_700_000_000, "2023-11-14 22:13:20"),
            (-62_135_596_800, "0001-01-01 00:00:00"),
            (-62_167_219_201, "-0001-12-31 23:59:59"),
            (253_402_300_799, "9999-12-31 23:59:59"),
            (253_402_300_800, "+10000-01-01 00:00:00"),
            (8_210_266_876_799, "+262142-12-31 23:59:59"),
            (-8_334_601_228_800, "-262143-01-01 00:00:00"),
        ] {
            assert_eq!(text(secs).as_deref(), Some(want), "{secs}");
        }
        for none in [8_210_266_876_800, -8_334_601_228_801, i64::MAX, i64::MIN] {
            assert_eq!(text(none), None, "{none}");
        }
        assert_eq!(text_of_millis(-1).as_deref(), Some("1969-12-31 23:59:59"));
        assert_eq!(text_after_1970(0), None);
        assert_eq!(text_of_filetime(0), None);
        assert_eq!(
            text_of_filetime(133_444_736_009_999_999).as_deref(),
            Some("2023-11-14 22:13:20")
        );
        // Never a panic, whatever the field holds.
        assert!(text_of_filetime(u64::MAX).is_some() && text_of_filetime(1 << 63).is_some());
    }

    #[test]
    fn a_date_that_says_its_offset_is_read_in_utc() {
        for (zoned, want) in [
            ("2023-11-14T22:13:20.924Z", "2023-11-14 22:13:20"),
            ("2023-11-14t22:13:20z", "2023-11-14 22:13:20"),
            ("2023-11-15T00:13:20+02:00", "2023-11-14 22:13:20"),
            ("2023-11-14 14:13:20 -0800", "2023-11-14 22:13:20"),
            ("2023-11-15T03:43:20.5+0530", "2023-11-14 22:13:20"),
        ] {
            assert_eq!(utc(zoned).as_deref(), Some(want), "{zoned}");
        }
        for none in [
            "2023-11-14T22:13:20",
            "2023-11-14T22:13:20+2:00",
            "2023-11-14T22:13:20+24:00",
            "2023-11-14Z",
            "Z",
            "",
        ] {
            assert_eq!(utc(none), None, "{none}");
        }
        assert_eq!(secs_of("2023-11-14 22:13:20"), Some(1_700_000_000));
        assert_eq!(secs_of("2023/11/14 22:13:20"), Some(1_700_000_000));
        assert_eq!(
            mail_date(1_700_000_000).as_deref(),
            Some("Tue, 14 Nov 2023 22:13:20 +0000")
        );
        assert_eq!(seconds((2023, 2, 29), (0, 0, 0)), None);
        assert_eq!(seconds((2024, 2, 29), (24, 0, 0)), None);
    }

    #[test]
    fn a_row_is_dated_in_rfc_3339() {
        let at = |ns| rfc3339(UNIX_EPOCH + Duration::new(1_700_000_000, ns));
        assert_eq!(at(0), "2023-11-14T22:13:20+00:00");
        assert_eq!(at(120_000_000), "2023-11-14T22:13:20.120+00:00");
        assert_eq!(at(120_000), "2023-11-14T22:13:20.000120+00:00");
        assert_eq!(at(100), "2023-11-14T22:13:20.000000100+00:00");
        let before = UNIX_EPOCH - Duration::new(1, 500_000_000);
        assert_eq!(rfc3339(before), "1969-12-31T23:59:58.500+00:00");
        assert_eq!(file_stamp().len(), "2026-01-02_030405".len());
    }
}
