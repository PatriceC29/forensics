//! The dates of the case as the Timeline places them: read from the text the
//! case keeps (never through a floating-point number), with their precision,
//! or the reason they cannot be trusted -- a date that is not one is listed
//! apart (`odd`), never corrected.

pub use crate::dates::{Precision, Stamp, DAY};

/// Why a date is listed apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Odd {
    /// Not a date this application writes.
    Unreadable,
    /// The zero of a date format (1601, 1904, 1970, 1980, 2001...): a field
    /// never filled.
    Zero,
    /// Before 1980.
    TooOld,
    /// More than a year after the index was built.
    Future,
}

impl Odd {
    pub const ALL: [Odd; 4] = [Odd::Unreadable, Odd::Zero, Odd::TooOld, Odd::Future];

    pub fn as_str(self) -> &'static str {
        match self {
            Odd::Unreadable => "unreadable",
            Odd::Zero => "zero",
            Odd::TooOld => "tooOld",
            Odd::Future => "future",
        }
    }

    pub fn code(self) -> i64 {
        self as i64
    }

    pub fn from_code(code: i64) -> Option<Odd> {
        Odd::ALL.into_iter().find(|o| o.code() == code)
    }
}

/// 1980-01-01: FAT's first day, older than any file system read here.
const FIRST: i64 = 315_532_800;
/// How far after today a date is still taken as one (a clock ahead).
const AHEAD: i64 = 366 * DAY;
/// Midnights that are a format's zero: FILETIME, HFS, OLE, Unix, DOS, Apple.
const ZEROS: [i64; 6] = [
    -11_644_473_600,
    -2_082_844_800,
    -2_209_161_600,
    0,
    FIRST,
    978_307_200,
];

/// Whether `at` can be placed on the axis, `now` being when the index is built.
pub fn check(at: Stamp, now: i64) -> Result<(), Odd> {
    if at.ns == 0 && ZEROS.contains(&at.ts) {
        Err(Odd::Zero)
    } else if at.ts < FIRST {
        Err(Odd::TooOld)
    } else if at.ts > now + AHEAD {
        Err(Odd::Future)
    } else {
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::dates::read;

    pub fn at(s: &str) -> i64 {
        read(s).unwrap().at.ts
    }

    pub fn text(ts: i64) -> String {
        crate::dates::text(ts).unwrap()
    }

    #[test]
    fn dates_are_read_exactly_with_their_precision() {
        assert_eq!(at("1970-01-01 00:00:00"), 0);
        assert_eq!(at("2026-12-22 20:12:55"), 1_797_970_375);
        assert_eq!(at("2000-02-29"), 951_782_400);
        let precise = |s: &str| read(s).map(|r| (r.at.ns, r.precision));
        assert_eq!(
            precise("2023-11-14 22:13:20.1234567"),
            Some((123_456_700, Precision::Fraction(7)))
        );
        assert_eq!(
            precise("2023-11-14T22:13:20.5Z"),
            Some((500_000_000, Precision::Fraction(1)))
        );
        assert_eq!(at("2023/11/14"), at("2023-11-14"));
        for (zoned, utc) in [
            ("2026-01-02 13:48:00-08:00", "2026-01-02 21:48:00"),
            ("2026-01-02T13:48:00.5+05:30", "2026-01-02 08:18:00"),
            ("2026-01-02 13:48 +02:00", "2026-01-02 11:48"),
        ] {
            let read = read(zoned).unwrap();
            assert_eq!(
                (read.at.ts, read.ahead.is_some()),
                (at(utc), true),
                "{zoned}"
            );
        }
        assert!(read("2026-01-02 13:48:00").unwrap().ahead.is_none());
        assert_eq!(precise("2023-11-14"), Some((0, Precision::Day)));
        assert_eq!(precise("2023-11-14 22:13"), Some((0, Precision::Minute)));
        for bad in [
            "",
            "hier",
            "2024-13-01",
            "2023-02-29",
            "2024-01-01 24:00:00",
            "2024-01-01 10:00:00.",
            "2024-01-01 10:00:00 +99:00",
            "2024-01-01 -02:00",
            "2024-01-01x10:00",
            "2024-01-0110:00:00",
            "+30000-01-02 03:04:05",
            "é024-01-01",
        ] {
            assert!(read(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn every_day_goes_there_and_back() {
        for day in (-150_000..60_000).step_by(37) {
            let ts = day * DAY + 3_723;
            assert_eq!(at(&text(ts)), ts);
        }
    }

    #[test]
    fn a_date_that_cannot_be_one_says_why() {
        let now = at("2026-12-22 00:00:00");
        let odd = |s: &str| check(read(s).unwrap().at, now).err();
        for zero in [
            "1601-01-01 00:00:00",
            "1904-01-01 00:00:00",
            "1899-12-30 00:00:00",
            "1970-01-01 00:00:00",
            "1980-01-01 00:00:00",
            "2001-01-01 00:00:00",
        ] {
            assert_eq!(odd(zero), Some(Odd::Zero), "{zero}");
        }
        assert_eq!(odd("1970-01-02 03:04:05"), Some(Odd::TooOld));
        assert_eq!(odd("2099-01-01 00:00:00"), Some(Odd::Future));
        assert_eq!(odd("2027-06-01 00:00:00"), None);
        assert_eq!(odd("1980-01-01 00:00:02"), None);
    }
}
