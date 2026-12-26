use std::{
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

/// A UTC timestamp used for serialization to and from the plist date type.
///
/// Note that while this type implements `Serialize` and `Deserialize` it will behave strangely if
/// used with serializers from outside this crate.
///
/// Kept as the plist formats keep it -- a time since the plist epoch (2001-01-01) -- rather than
/// as a `SystemTime`: Windows' cannot go back before 1601, and a date of the year 1 (Apple's
/// "no date", `0001-01-01T00:00:00Z`) panicked there in `from_xml_format`, or made a binary plist
/// unreadable (`vendor/plist/NOTICE.md`).
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct Date {
    /// Whole seconds since the plist epoch (floored: negative before it).
    secs: i64,
    /// Nanoseconds after `secs`, below one second.
    nanos: u32,
}

/// An error indicating that a string was not a valid XML plist date.
#[derive(Debug)]
#[non_exhaustive]
pub struct InvalidXmlDate;

pub(crate) struct InfiniteOrNanDate;

impl Date {
    /// The unix timestamp of the plist epoch.
    const PLIST_EPOCH_UNIX_TIMESTAMP: Duration = Duration::from_secs(978_307_200);

    fn plist_epoch() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Date::PLIST_EPOCH_UNIX_TIMESTAMP
    }

    /// Converts an XML plist date string to a `Date`.
    pub fn from_xml_format(date: &str) -> Result<Self, InvalidXmlDate> {
        let offset: OffsetDateTime = OffsetDateTime::parse(date, &Rfc3339)
            .map_err(|_| InvalidXmlDate)?
            .to_offset(UtcOffset::UTC);
        let since = offset - Date::plist_epoch();
        // `time::Duration` keeps whole seconds and same-signed nanoseconds.
        let (mut secs, mut nanos) = (since.whole_seconds(), since.subsec_nanoseconds());
        if nanos < 0 {
            secs -= 1;
            nanos += 1_000_000_000;
        }
        Ok(Date {
            secs,
            nanos: nanos as u32,
        })
    }

    /// Converts the `Date` to an XML plist date string -- for a date beyond what RFC 3339 writes
    /// (years 0 to 9999), the seconds since the plist epoch.
    pub fn to_xml_format(&self) -> String {
        Date::plist_epoch()
            .checked_add(time::Duration::seconds(self.secs))
            .and_then(|t| t.checked_add(time::Duration::nanoseconds(i64::from(self.nanos))))
            .and_then(|t| t.format(&Rfc3339).ok())
            .unwrap_or_else(|| format!("{}", self.as_seconds_since_plist_epoch()))
    }

    pub(crate) fn from_seconds_since_plist_epoch(
        timestamp: f64,
    ) -> Result<Date, InfiniteOrNanDate> {
        // `timestamp` is the number of seconds since the plist epoch of 1/1/2001 00:00:00.
        // Out of `i64`'s range (some 292 billion years) is refused like an infinite one.
        if !timestamp.is_finite() || timestamp.abs() >= 9.2e18 {
            return Err(InfiniteOrNanDate);
        }
        let floor = timestamp.floor();
        let nanos = (((timestamp - floor) * 1e9) as u32).min(999_999_999);
        Ok(Date {
            secs: floor as i64,
            nanos,
        })
    }

    pub(crate) fn as_seconds_since_plist_epoch(&self) -> f64 {
        self.secs as f64 + f64::from(self.nanos) / 1e9
    }
}

impl fmt::Debug for Date {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        write!(f, "{}", self.to_xml_format())
    }
}

impl From<SystemTime> for Date {
    fn from(date: SystemTime) -> Self {
        let plist_epoch = UNIX_EPOCH + Date::PLIST_EPOCH_UNIX_TIMESTAMP;
        let (secs, nanos) = match date.duration_since(plist_epoch) {
            Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
            Err(e) => {
                let d = e.duration();
                match d.subsec_nanos() {
                    0 => (-(d.as_secs() as i64), 0),
                    n => (-(d.as_secs() as i64) - 1, 1_000_000_000 - n),
                }
            }
        };
        Date { secs, nanos }
    }
}

/// A date the platform's `SystemTime` cannot hold (before 1601 on Windows) is the nearest it can.
impl From<Date> for SystemTime {
    fn from(val: Date) -> Self {
        let plist_epoch = UNIX_EPOCH + Date::PLIST_EPOCH_UNIX_TIMESTAMP;
        let exact = if val.secs >= 0 {
            plist_epoch.checked_add(Duration::new(val.secs as u64, val.nanos))
        } else {
            plist_epoch
                .checked_sub(Duration::from_secs(val.secs.unsigned_abs()))
                .and_then(|t| t.checked_add(Duration::from_nanos(u64::from(val.nanos))))
        };
        exact.unwrap_or_else(|| {
            // The nearest representable instant, found by halving.
            let mut t = plist_epoch;
            let mut step = Duration::from_secs(val.secs.unsigned_abs());
            while step > Duration::from_secs(1) {
                let next = if val.secs >= 0 {
                    t.checked_add(step)
                } else {
                    t.checked_sub(step)
                };
                match next {
                    Some(n) => t = n,
                    None => step /= 2,
                }
            }
            t
        })
    }
}

impl fmt::Display for InvalidXmlDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("String was not a valid XML plist date")
    }
}

impl std::error::Error for InvalidXmlDate {}

#[cfg(feature = "serde")]
pub mod serde_impls {
    use serde::{
        de::{Deserialize, Deserializer, Error, Unexpected, Visitor},
        ser::{Serialize, Serializer},
    };
    use std::fmt;

    use crate::Date;

    pub const DATE_NEWTYPE_STRUCT_NAME: &str = "PLIST-DATE";

    impl Serialize for Date {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            let date_str = self.to_xml_format();
            serializer.serialize_newtype_struct(DATE_NEWTYPE_STRUCT_NAME, &date_str)
        }
    }

    struct DateNewtypeVisitor;

    impl<'de> Visitor<'de> for DateNewtypeVisitor {
        type Value = Date;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a plist date newtype")
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: Error,
        {
            DateStrVisitor.visit_str(v)
        }

        fn visit_newtype_struct<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_str(DateStrVisitor)
        }
    }

    struct DateStrVisitor;

    impl Visitor<'_> for DateStrVisitor {
        type Value = Date;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a plist date string")
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: Error,
        {
            Date::from_xml_format(v).map_err(|_| E::invalid_value(Unexpected::Str(v), &self))
        }
    }

    impl<'de> Deserialize<'de> for Date {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_newtype_struct(DATE_NEWTYPE_STRUCT_NAME, DateNewtypeVisitor)
        }
    }
}

#[cfg(test)]
mod testing {
    use super::*;

    #[test]
    fn date_roundtrip() {
        let date_str = "1981-05-16T11:32:06Z";

        let date = Date::from_xml_format(date_str).expect("should parse");

        let generated_str = date.to_xml_format();

        assert_eq!(date_str, generated_str);
    }

    #[test]
    fn dates_before_1601_and_far_away() {
        // Apple's "no date": a panic on Windows when the date was a `SystemTime`.
        let year_one = Date::from_xml_format("0001-01-01T00:00:00Z").expect("should parse");
        assert_eq!(year_one.to_xml_format(), "0001-01-01T00:00:00Z");
        assert_eq!(year_one.as_seconds_since_plist_epoch(), -63_113_904_000.0);
        let _ = SystemTime::from(year_one);
        let back = Date::from_seconds_since_plist_epoch(-63_113_904_000.0).ok().unwrap();
        assert_eq!(back, year_one);
        // Beyond RFC 3339's years: the seconds, never a panic.
        let far = Date::from_seconds_since_plist_epoch(1e15).ok().unwrap();
        assert_eq!(far.to_xml_format(), "1000000000000000");
        assert!(Date::from_seconds_since_plist_epoch(f64::NAN).is_err());
        assert!(Date::from_seconds_since_plist_epoch(1e19).is_err());
        // Fractions, before and after the epoch.
        let d = Date::from_seconds_since_plist_epoch(-1.5).ok().unwrap();
        assert_eq!(d.as_seconds_since_plist_epoch(), -1.5);
        assert_eq!(d.to_xml_format(), "2000-12-31T23:59:58.5Z");
        let st = UNIX_EPOCH + Duration::new(1_489_862_796, 250_000_000);
        assert_eq!(SystemTime::from(Date::from(st)), st);
        let st = UNIX_EPOCH - Duration::new(14_182_980, 250_000_000);
        assert_eq!(SystemTime::from(Date::from(st)), st);
    }

    #[test]
    fn far_past_date() {
        let date_str = "1920-01-01T00:00:00Z";
        Date::from_xml_format(date_str).expect("should parse");
    }
}
