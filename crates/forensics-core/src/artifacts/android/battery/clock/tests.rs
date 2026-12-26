use super::super::history::tests::{Writer, EIGHT};
use super::super::tests::{read_all, texts, zone};
use super::super::LATEST;
use super::*;

const MINUTE: i64 = 60_000;
/// 08:00:17: the right time is never a whole minute, as one set by hand is.
const NOW: i64 = EIGHT + 17_000;
/// The date of the phone's system, 2024-09-13 21:51:07.
const BUILD: i64 = 1_726_264_267_000;
const FILE: &str = "system/battery-history/1.bin";

/// A phone's history, from `clock` on.
fn from(clock: i64) -> Writer {
    let mut w = Writer::new(210);
    w.clock(clock, (50, 3, 0, 250));
    w
}

/// The changes told by a phone with these files, a line each: what, how it was set, from, to; until
/// when its dates are doubtful, what to add to them, until when they are given twice.
fn seen(files: &[(&str, Vec<u8>)]) -> Vec<String> {
    let of = |(path, bytes): &(&str, Vec<u8>)| (format!("/data/{path}"), bytes.clone());
    let (rows, errors) = read_all(&files.iter().map(of).collect());
    assert_eq!(errors, [""; 0]);
    let rows = rows.iter().filter(|r| r.kind == "android.clock_changes");
    let line = |r: &NewArtifact| {
        let columns = [
            "event",
            "how_set",
            "clock_before",
            "clock_after",
            "doubtful_until",
            "clock_correction",
            "given_twice_until",
        ];
        texts(r, &columns).join(" | ").replace("2026-03-01 ", "")
    };
    rows.map(line).collect()
}

/// `settings_global.xml` of a phone that sets its clock by itself, or not.
fn settings(auto_time: u8) -> (&'static str, Vec<u8>) {
    let xml = format!(
        "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n<settings version=\"1\">\n  \
         <setting id=\"9\" name=\"auto_time\" value=\"{auto_time}\" package=\"android\" />\n</settings>\n"
    );
    ("system/users/0/settings_global.xml", xml.into_bytes())
}

/// A whole minute is set by hand; the network gives the right time.
#[test]
fn a_clock_set_by_hand_is_wrong_until_the_network_puts_it_right() {
    let mut w = from(NOW);
    w.set(60 * MINUTE, EIGHT - 90 * MINUTE);
    w.set(10 * MINUTE, NOW + 70 * MINUTE);
    assert_eq!(
        seen(&[(FILE, w.file())]),
        [
            "clock changed | probably by hand | 09:00:17 | 06:30:00 | 06:40:00 | 9017 | 06:40:00",
            "clock corrected | probably automatic | 06:40:00 | 09:10:17 |  |  | ",
        ]
    );
}

/// The date alone moves the clock by whole days, and so does what puts it back: the right one is the
/// one it came back to and kept the longest, even when the history begins with the other.
#[test]
fn a_date_set_by_hand_is_told_from_the_right_one() {
    const TEN_DAYS: i64 = 10 * DAY;
    let mut w = from(NOW + TEN_DAYS);
    w.set(2 * MINUTE, NOW + 2 * MINUTE);
    w.set(20 * MINUTE, NOW + 22 * MINUTE - 2 * DAY);
    w.set(MINUTE, NOW + 23 * MINUTE);
    w.set(20 * MINUTE, NOW + 43 * MINUTE + TEN_DAYS);
    w.set(MINUTE, NOW + 44 * MINUTE);
    assert_eq!(
        seen(&[(FILE, w.file())]),
        [
            "clock changed | probably by hand | 08:22:17 | 2026-02-27 08:22:17 | \
             2026-02-27 08:23:17 | 172800 | 2026-02-27 08:23:17",
            "clock corrected |  | 2026-03-11 08:02:17 | 08:02:17 |  |  | ",
            "clock corrected |  | 2026-02-27 08:23:17 | 08:23:17 |  |  | ",
            "clock corrected |  | 2026-03-11 08:44:17 | 08:44:17 |  |  | ",
            "clock already wrong |  |  | 2026-03-11 08:00:17 | 2026-03-11 08:02:17 | -864000 | \
             2026-03-11 08:02:17",
            "clock changed | probably by hand | 08:43:17 | 2026-03-11 08:43:17 | \
             2026-03-11 08:44:17 | -864000 | 2026-03-11 08:44:17",
        ]
    );
}

/// A phone that lost the time counts from 1970, takes the date of its system seconds later, then the
/// network's; without a network it keeps that date.
#[test]
fn a_clock_that_was_lost_is_first_given_the_date_of_the_system() {
    let mut w = from(NOW);
    w.step(MINUTE, (50, 3, 0, 250)).stop().restart();
    w.set(100, 2_000).set(500, BUILD);
    let alone = w.clone();
    w.set(8_250, NOW + 5 * MINUTE);
    let lost = "clock lost at start |  | 08:01:22 | 1970-01-01 00:00:02 | 1970-01-01 00:00:02";
    assert_eq!(
        seen(&[(FILE, w.file())]),
        [
            "clock set to the date of its system |  | 1970-01-01 00:00:02 | 2024-09-13 21:51:07 | \
             2024-09-13 21:51:15 | 46088042 | 2024-09-13 21:51:15",
            &format!("{lost} | 1772352306 | "),
            "clock corrected | probably automatic | 2024-09-13 21:51:15 | 08:05:17 |  |  | ",
        ]
    );
    assert_eq!(
        seen(&[(FILE, alone.file())]),
        [
            "clock set to the date of its system, never corrected |  | 1970-01-01 00:00:02 | \
             2024-09-13 21:51:07 | 2024-09-14 21:51:07 |  | 2024-09-14 21:51:07",
            &format!("{lost} |  | "),
        ]
    );
}

/// Off for minutes only, the phone is given the time by the network at once: that is the right one,
/// though hardly later than the last one known.
#[test]
fn a_clock_that_was_lost_is_right_once_the_network_gives_it() {
    let mut w = from(NOW);
    w.step(MINUTE, (50, 3, 0, 250)).stop().restart();
    w.set(100, 2_000).set(8_250, NOW + 5 * MINUTE);
    assert_eq!(
        seen(&[(FILE, w.file())]),
        [
            "clock lost at start |  | 08:01:22 | 1970-01-01 00:00:02 | 1970-01-01 00:00:10 | \
             1772352307 | ",
            "clock set again | probably automatic | 1970-01-01 00:00:10 | 08:05:17 |  |  | ",
        ]
    );
}

/// Without a network someone sets the date, then the time: that is no proof, and all of it stays
/// doubtful until one is there.
#[test]
fn a_clock_that_was_lost_then_set_by_hand_is_not_believed() {
    let mut w = from(NOW);
    w.step(MINUTE, (50, 3, 0, 250)).stop().restart();
    w.set(100, 2_000).set(500, BUILD);
    // 534 days, then two o'clock.
    w.set(30_000, BUILD + 30_000 + 534 * DAY);
    w.set(20_000, EIGHT + DAY + 6 * HOUR);
    let alone = w.clone();
    w.set(MINUTE, NOW + 65 * MINUTE);
    let set = "clock changed | probably by hand | 21:51:57 | 2026-03-02 14:00:00";
    let rows = seen(&[(FILE, w.file())]);
    let known = format!("{set} | 2026-03-02 14:01:00 | -104143 | 2026-03-02 14:01:00");
    assert!(rows.contains(&known), "{rows:#?}");
    let rows = seen(&[(FILE, alone.file())]);
    let never = format!("{set} | 2026-03-03 14:00:00 |  | ");
    assert!(rows.iter().any(|r| r.starts_with(&never)), "{rows:#?}");
    assert!(rows.iter().all(|r| !r.contains("corrected |")), "{rows:#?}");
}

/// The network says that the clock was wrong before its history begins, by whole days too when the
/// phone sets its clock by itself; otherwise which of the two dates is right is not known.
#[test]
fn a_clock_wrong_since_its_history_begins_is_known_once_put_right() {
    let mut w = from(NOW + 3 * HOUR + 5 * DAY);
    w.set(60 * MINUTE, NOW + 60 * MINUTE);
    assert_eq!(
        seen(&[(FILE, w.file())]),
        [
            "clock corrected | probably automatic | 2026-03-06 12:00:17 | 09:00:17 |  |  | ",
            "clock already wrong |  |  | 2026-03-06 11:00:17 | 2026-03-06 12:00:17 | -442800 | \
             2026-03-06 12:00:17",
        ]
    );
    let mut w = from(NOW + 5 * DAY);
    w.set(60 * MINUTE, NOW + 60 * MINUTE);
    assert_eq!(
        seen(&[(FILE, w.file()), settings(1)]),
        [
            "clock corrected |  | 2026-03-06 09:00:17 | 09:00:17 |  |  | ",
            "clock already wrong |  |  | 2026-03-06 08:00:17 | 2026-03-06 09:00:17 | -432000 | \
             2026-03-06 09:00:17",
        ]
    );
    assert_eq!(
        seen(&[(FILE, w.file()), settings(0)]),
        [
            "clock changed |  | 2026-03-06 09:00:17 | 09:00:17 | 2026-03-02 09:00:17 |  | \
          2026-03-02 09:00:17"
        ]
    );
}

/// A network may be wrong too: it says so by giving the first time again.
#[test]
fn a_wrong_hour_of_the_network_is_told_by_its_return() {
    let mut w = from(NOW);
    w.set(60 * MINUTE, NOW - HOUR + 60 * MINUTE);
    w.set(5 * MINUTE, NOW + 65 * MINUTE);
    assert_eq!(
        seen(&[(FILE, w.file())]),
        [
            "clock changed | probably automatic | 09:00:17 | 08:00:17 | 08:05:17 | 3600 | 08:05:17",
            "clock corrected | probably automatic | 08:05:17 | 09:05:17 |  |  | ",
        ]
    );
}

/// What a change was worth shows in the next file, and each file tells its own changes. One that
/// cannot be read hides whether the phone was started: nothing is told across it.
#[test]
fn a_change_goes_on_from_a_file_to_the_next() {
    let mut one = from(NOW);
    one.set(60 * MINUTE, EIGHT - 90 * MINUTE);
    one.step(MINUTE, (49, 3, 0, 250));
    let mut two = one.next(EIGHT - 89 * MINUTE);
    two.set(9 * MINUTE, NOW + 70 * MINUTE);
    let changed = "clock changed | probably by hand | 09:00:17 | 06:30:00";
    let corrected = "clock corrected | probably automatic | 06:40:00 | 09:10:17 |  |  | ";
    let next = "system/battery-history/2.bin";
    let known = format!("{changed} | 06:40:00 | 9017 | 06:40:00");
    let files = [(FILE, one.file()), (next, two.file())];
    assert_eq!(seen(&files), [known.as_str(), corrected]);
    // The phone has just begun the last one.
    let files = [&files[..], &[("system/battery-history/3.bin", Vec::new())]].concat();
    assert_eq!(seen(&files), [known.as_str(), corrected]);

    // The first alone, or with one that comes from nowhere.
    let alone = format!("{changed} | 2026-03-02 06:31:00 |  | 09:00:17");
    assert_eq!(seen(&files[..1]), [alone.as_str()]);
    let mut three = two.next(NOW + 80 * MINUTE);
    three.step(MINUTE, (49, 3, 0, 250));
    let files = [
        ("/data/system/battery-history/1.bin", from(NOW).file()),
        ("/data/system/battery-history/2.bin", b"lost".to_vec()),
        ("/data/system/battery-history/3.bin", three.file()),
    ];
    let files = files.map(|(path, file)| (path.to_string(), file));
    let (rows, errors) = read_all(&files.into());
    assert!(rows.iter().all(|r| r.kind == "android.battery_levels"));
    assert_eq!(errors.len(), 1);
}

/// The network gave the time as the phone was starting, before the system could note it: only the next
/// mark shows it, here a new cycle's.
#[test]
fn a_change_nobody_noted_shows_at_the_next_mark() {
    let mut w = from(BUILD);
    w.step(8_000, (100, 3, 0, 250)).clock(NOW, (100, 3, 0, 250));
    w.step(MINUTE, (99, 3, 0, 250));
    let since = "2024-09-13 21:51:07 | 2024-09-13 21:51:15 | 46087742 | ";
    assert_eq!(
        seen(&[(FILE, w.file())]),
        [
            &format!("clock already wrong |  |  | {since}"),
            "clock corrected | probably automatic | 2024-09-13 21:51:15 | 08:00:17 |  |  | ",
        ]
    );
}

/// Samsung notes some marks late, and those of a log are in whole seconds.
#[test]
fn a_mark_noted_late_is_no_change() {
    let one = from(NOW);
    for late in [30_000, 5 * MINUTE] {
        let mut two = one.next(NOW + late);
        two.step(MINUTE, (49, 3, 0, 250));
        let mut three = two.next(NOW + MINUTE);
        // By less than a minute.
        three.set(MINUTE, NOW + 2 * MINUTE + 59_000);
        let files = [&one, &two, &three].map(Writer::file);
        let names = [1, 2, 3].map(|n| format!("system/battery-history/{n}.bin"));
        let files: Vec<_> = names.iter().map(String::as_str).zip(files).collect();
        assert_eq!(seen(&files), [""; 0], "{late}");
    }
}

const LOG: &str = "\
Battery History (0% used, 300 used of 512KB, 5 strings using 310):
                    0 (14) RESET:TIME: 2026-03-01-09-00-17
                    0 (2) 050 status=discharging health=good plug=none temp=250 volt=4209
           +1h0m0s0ms (14) TIME: 2026-03-01-07-30-00
          +1h10m0s0ms (14) TIME: 2026-03-01-10-10-17
          +1h30m0s0ms (2) 049

Per-PID Stats:
";
const LOG_FILE: &str = "log/batterystats/newbatterystats260301103017";

/// Samsung's logs say it too, in the phone's local time; what the history itself still holds is told
/// once, by it.
#[test]
fn samsungs_logs_tell_what_the_history_no_longer_holds() {
    let log = (LOG_FILE, LOG.as_bytes().to_vec());
    let paris = ("property/persistent_properties", zone("Europe/Paris"));
    let told = [
        "clock changed | probably by hand | 09:00:17 | 06:30:00 | 06:40:00 | 9017 | 06:40:00",
        "clock corrected | probably automatic | 06:40:00 | 09:10:17 |  |  | ",
    ];
    assert_eq!(seen(&[log.clone(), paris.clone()]), told);

    let mut same = from(NOW);
    same.set(60 * MINUTE, EIGHT - 90 * MINUTE);
    same.set(10 * MINUTE, NOW + 70 * MINUTE);
    assert_eq!(
        seen(&[log.clone(), paris.clone(), (FILE, same.file())]),
        told
    );

    // The history goes on from the log: a change there says that the clock was right before.
    let mut after = from(NOW + 91 * MINUTE);
    after.set(MINUTE, EIGHT);
    let seen = seen(&[log, paris, (FILE, after.file())]);
    assert_eq!(seen.len(), 3);
    assert!(seen[1].starts_with("clock changed | probably by hand | 09:32:17 | 08:00:00"));
}

/// The phone was in another zone: summer time begins here, not there. The log's own clock says that
/// nothing moved.
#[test]
fn a_log_of_another_zone_does_not_change_the_clock() {
    let log = LOG
        .replace(
            "+1h0m0s0ms (14) TIME: 2026-03-01-07-30-00",
            "+1d0h0m0s0ms (14) TIME: 2026-03-29-09-00-17",
        )
        .replace(
            "+1h10m0s0ms (14) TIME: 2026-03-01-10-10-17",
            "+1d1h0m0s0ms (2) 049 temp=240",
        )
        .replace("+1h30m0s0ms", "+1d1h30m0s0ms")
        .replace("2026-03-01-09-00-17", "2026-03-28-09-00-17");
    let files = [
        (LOG_FILE, log.into_bytes()),
        ("property/persistent_properties", zone("Europe/Paris")),
    ];
    assert_eq!(seen(&files), [""; 0]);
}

/// Marks that make no sense: what a damaged file may give, at the limits of what is read.
#[test]
fn marks_that_make_no_sense_never_panic() {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut random = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let paths = [
        "/data/log/batterystats/newbatterystats1",
        "/data/log/batterystats/newbatterystats2",
        "/data/system/batterystats.bin",
        "/data/system/battery-history/1.bin",
        "/data/system/battery-history/2.bin",
    ];
    let mut changes = 0;
    for _ in 0..20_000 {
        let mut time = |least: i64| match random(6) {
            0 => least + 1,
            1 => LATEST - 1,
            2 => 0,
            3 => random(100_000) as i64,
            _ => NOW + random(40) as i64 * HOUR,
        };
        let mark = |kind: u64, up: i64, now: i64| match kind {
            0 => Mark::Start,
            1 => Mark::Last(up),
            _ => Mark::Clock {
                up,
                now,
                set: kind.is_multiple_of(2),
            },
        };
        let files: Vec<File> = paths
            .iter()
            .map(|path| {
                let marks = (0..5).map(|_| {
                    let (up, now) = (time(-LATEST), time(-1));
                    mark((up ^ now) as u64 % 9, up, now)
                });
                (Arc::from(*path), marks.collect())
            })
            .collect();
        let mut who = HashMap::new();
        for mut records in chains(&files, &mut who) {
            judge(&mut records, &mut who, || true);
            changes += timesync::changes(records, JUMP).len();
        }
    }
    assert!(changes > 20_000);
}
