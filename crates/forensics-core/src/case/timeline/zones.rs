//! Civil time: the bars of the chart follow the days, months and hours of the
//! zone shown (a day of 23 or 25 hours is one bar), and a time written without
//! its zone is placed as if it were that zone's -- an assumption the interface
//! says ("LT"), applied when asking, never stored.

use super::dates::DAY;
use crate::dates::{civil, days_of};
pub use crate::dates::{Fall, Zone};

/// What a bar of the chart covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    /// A number of seconds dividing the hour or the day.
    Seconds(i64),
    Day,
    /// From Monday.
    Week,
    Month,
    Year,
}

/// From the finest to the widest: what the automatic choice picks from.
pub const UNITS: &[(&str, Unit)] = &[
    ("second", Unit::Seconds(1)),
    ("second10", Unit::Seconds(10)),
    ("minute", Unit::Seconds(60)),
    ("minute5", Unit::Seconds(300)),
    ("minute15", Unit::Seconds(900)),
    ("hour", Unit::Seconds(3600)),
    ("hour6", Unit::Seconds(21_600)),
    ("day", Unit::Day),
    ("week", Unit::Week),
    ("month", Unit::Month),
    ("year", Unit::Year),
];

/// Bars drawn at most: a finer unit asked for by hand is refused, with the
/// one that fits.
pub const MAX_BARS: usize = 2_000;

fn seconds_of(unit: Unit) -> i64 {
    match unit {
        Unit::Seconds(n) => n,
        Unit::Day => DAY,
        Unit::Week => 7 * DAY,
        Unit::Month => 30 * DAY,
        Unit::Year => 365 * DAY,
    }
}

/// The finest unit whose bars over `[start, end[` are at most `bars`.
pub fn auto(start: i64, end: i64, bars: usize) -> &'static str {
    let span = end.saturating_sub(start).max(1);
    UNITS
        .iter()
        .find(|(_, u)| span / seconds_of(*u) < bars.max(1) as i64)
        .map_or("year", |(name, _)| *name)
}

pub fn unit(name: &str) -> Option<Unit> {
    UNITS.iter().find(|(n, _)| *n == name).map(|(_, u)| *u)
}

/// The start of the bar after the one holding `utc`.
fn next(zone: &Zone, unit: Unit, utc: i64) -> i64 {
    let naive = utc + zone.offset(utc);
    let at = match unit {
        Unit::Seconds(n) if n <= 3600 => {
            // Counted in elapsed time: an hour repeated in autumn is two bars.
            let end = utc + n - naive.rem_euclid(n);
            return match zone.change(utc, end) {
                // A change that is not a whole number of bars starts one.
                Some(change) if change < end => change,
                _ => end,
            };
        }
        Unit::Seconds(n) => naive - naive.rem_euclid(n) + n,
        Unit::Day => naive - naive.rem_euclid(DAY) + DAY,
        // 1970-01-01 was a Thursday.
        Unit::Week => naive - (naive + 3 * DAY).rem_euclid(7 * DAY) + 7 * DAY,
        Unit::Month | Unit::Year => {
            let (year, month, _) = civil(naive.div_euclid(DAY));
            let (year, month) = match unit {
                Unit::Month if month < 12 => (year, month + 1),
                _ => (year + 1, 1),
            };
            days_of(year, month, 1) * DAY
        }
    };
    // A bar never starts at or before the one it follows.
    zone.of_local(at).0.max(utc + 1)
}

/// The start of the bar holding `utc`.
fn floor(zone: &Zone, unit: Unit, utc: i64) -> i64 {
    // Walked from far enough before: `next` alone says where bars start.
    let back = match unit {
        Unit::Seconds(n) if n <= 3600 => 2 * n,
        Unit::Month => 32 * DAY,
        Unit::Year => 367 * DAY,
        other => seconds_of(other) + 2 * DAY,
    };
    let mut at = next(zone, unit, utc - back);
    loop {
        let after = next(zone, unit, at);
        if after > utc {
            return at.min(utc);
        }
        at = after;
    }
}

/// The bounds of the bars covering `[start, end[`: `n + 1` instants for `n`
/// bars, the first at or before `start`, the last at or after `end`. `None`
/// when they would be more than [`MAX_BARS`].
pub fn bounds(zone: &Zone, unit: Unit, start: i64, end: i64) -> Option<Vec<i64>> {
    let mut out = vec![floor(zone, unit, start)];
    let mut at = out[0];
    while at < end {
        if out.len() > MAX_BARS {
            return None;
        }
        at = next(zone, unit, at);
        out.push(at);
    }
    if out.len() < 2 {
        out.push(next(zone, unit, at));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::super::dates::tests::{at, text};
    use super::*;

    fn paris() -> Zone {
        Zone::new(Some("Europe/Paris")).unwrap()
    }
    fn shown(v: &[i64]) -> Vec<String> {
        v.iter().map(|t| text(*t)).collect()
    }

    #[test]
    fn a_local_time_falls_once_twice_or_never() {
        let z = paris();
        let of = |s: &str| {
            let (t, f) = z.of_local(at(s));
            (text(t), f)
        };
        assert_eq!(
            of("2026-07-01 12:00:00"),
            ("2026-07-01 10:00:00".into(), Fall::Exact)
        );
        assert_eq!(
            of("2026-01-01 12:00:00"),
            ("2026-01-01 11:00:00".into(), Fall::Exact)
        );
        // Spring: 02:00 -> 03:00 at 01:00 UTC. Autumn: 03:00 -> 02:00.
        assert_eq!(
            of("2026-03-29 02:30:00"),
            ("2026-03-29 01:00:00".into(), Fall::Missing)
        );
        assert_eq!(
            of("2026-03-29 03:00:00"),
            ("2026-03-29 01:00:00".into(), Fall::Exact)
        );
        assert_eq!(
            of("2026-10-25 02:30:00"),
            ("2026-10-25 00:30:00".into(), Fall::Ambiguous)
        );
        assert_eq!(
            of("2026-10-25 03:00:00"),
            ("2026-10-25 02:00:00".into(), Fall::Exact)
        );
        // The second time, where there is one.
        let again = |s: &str| text(z.of_local_again(at(s)));
        assert_eq!(again("2026-10-25 02:30:00"), "2026-10-25 01:30:00");
        assert_eq!(again("2026-10-25 03:00:00"), "2026-10-25 02:00:00");
        assert!(Zone::new(Some("Mars/Olympus")).is_none());
    }

    #[test]
    fn local_times_keep_their_order_in_every_zone() {
        for name in [
            "Europe/Paris",
            "America/New_York",
            "Australia/Lord_Howe",
            "Asia/Kathmandu",
            "Pacific/Apia",
            "UTC",
        ] {
            let z = Zone::new(Some(name)).unwrap();
            let mut last = i64::MIN;
            for naive in (at("2011-01-01")..at("2012-01-20")).step_by(577) {
                let (utc, _) = z.of_local(naive);
                assert!(utc >= last, "{name} {}", text(naive));
                last = utc;
            }
            for utc in (at("2011-12-25")..at("2012-01-05")).step_by(1_801) {
                let from = z.local_from(utc);
                assert!(z.of_local(from).0 >= utc && z.of_local(from - 1).0 < utc);
            }
        }
    }

    #[test]
    fn bars_follow_the_civil_calendar() {
        let z = paris();
        // The days the clocks change: 23 hours, then 25.
        let days = bounds(
            &z,
            Unit::Day,
            at("2026-03-28 23:00:00"),
            at("2026-03-29 22:00:00"),
        )
        .unwrap();
        assert_eq!(shown(&days), ["2026-03-28 23:00:00", "2026-03-29 22:00:00"]);
        let days = bounds(
            &z,
            Unit::Day,
            at("2026-10-24 22:00:00"),
            at("2026-10-25 23:00:00"),
        )
        .unwrap();
        assert_eq!(days[1] - days[0], 25 * 3600);
        let hours = bounds(&z, Unit::Seconds(3600), days[0], days[1]).unwrap();
        assert_eq!(hours.len(), 26);
        let months = bounds(
            &z,
            Unit::Month,
            at("2026-01-15 00:00:00"),
            at("2026-04-01 00:00:00"),
        )
        .unwrap();
        assert_eq!(
            shown(&months),
            [
                "2025-12-31 23:00:00",
                "2026-01-31 23:00:00",
                "2026-02-28 23:00:00",
                "2026-03-31 22:00:00",
                "2026-04-30 22:00:00"
            ]
        );
        let weeks = bounds(
            &Zone::utc(),
            Unit::Week,
            at("2026-12-22 10:00:00"),
            at("2026-12-23 00:00:00"),
        )
        .unwrap();
        assert_eq!(
            shown(&weeks),
            ["2026-12-21 00:00:00", "2026-12-28 00:00:00"]
        );
        assert!(bounds(&z, Unit::Seconds(1), 0, 10_000).is_none());
    }

    #[test]
    fn bounds_grow_and_cover_the_window_in_every_zone() {
        for name in [
            "Europe/Paris",
            "Australia/Lord_Howe",
            "Pacific/Apia",
            "America/St_Johns",
        ] {
            let z = Zone::new(Some(name)).unwrap();
            for (label, unit) in UNITS {
                let start = at("2011-12-20 13:07:09");
                let end = start + (seconds_of(*unit) * 40).min(400 * DAY);
                let b = bounds(&z, *unit, start, end).unwrap();
                assert!(b[0] <= start && *b.last().unwrap() >= end, "{name} {label}");
                assert!(b[1] > start && b[b.len() - 2] < end, "{name} {label}");
                assert!(b.windows(2).all(|w| w[0] < w[1]), "{name} {label}");
            }
        }
    }

    #[test]
    fn the_automatic_unit_fits_the_width() {
        assert_eq!(auto(0, 3600, 250), "minute");
        assert_eq!(auto(0, 30 * DAY, 250), "hour6");
        assert_eq!(auto(0, 200 * DAY, 250), "day");
        assert_eq!(auto(0, 20 * 365 * DAY, 250), "month");
        assert_eq!(auto(0, 0, 250), "second");
    }
}
