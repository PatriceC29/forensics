//! Biome, the system's event streams (`/private/var/db/biome/streams/<class>/<stream>/local/<segment>`,
//! SEGB files): when an iPhone was locked and unlocked, its screen lit, when it was started.
//!
//! A segment is a list of records, each with its state and date. The system erases old records in
//! place: the data is zeroed, the date stays. `local/tombstone/` lists what was erased, with the
//! segment and the date of each -- segments since removed included.

use std::collections::HashMap;

use super::*;
use crate::protobuf::{bytes_of, double_of, int_of as field_int, wire};

/// A segment read at most this big (they are 128 KiB to 1 MiB).
pub(super) const MAX_SEGMENT: u64 = 64 << 20;

const SCREEN_LOCKED: &str = "Device.ScreenLocked";
const KEYBAG_LOCKED: &str = "Device.KeybagLocked";
const BACKLIGHT: &str = "Device.Display.Backlight";
const BOOT_SESSION: &str = "Device.BootSession";

/// The stream a (lower-case, `/`-separated) path is a segment of, among `streams`, kept under `root`.
pub(super) fn stream_of(lower: &str, root: &str, streams: &[&'static str]) -> Option<&'static str> {
    let (_, rest) = lower.split_once(root)?;
    let mut parts = rest.split('/').skip(1);
    let name = parts.next()?;
    let stream = *streams.iter().find(|s| s.eq_ignore_ascii_case(name))?;
    // `remote/` holds what other devices of the account sent.
    let ("local", mut file) = (parts.next()?, parts.next()?) else {
        return None;
    };
    if file == "tombstone" {
        file = parts.next()?;
    }
    (parts.next().is_none() && is_segment_name(file)).then_some(stream)
}

pub(super) fn is_segment_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit())
}

fn lock_stream(lower: &str) -> Option<&'static str> {
    stream_of(
        lower,
        "/db/biome/streams/",
        &[SCREEN_LOCKED, KEYBAG_LOCKED, BACKLIGHT, BOOT_SESSION],
    )
}

pub(crate) fn is_lock_stream(lower: &str) -> bool {
    lock_stream(lower).is_some()
}

pub(super) struct Record<'a> {
    /// Cocoa seconds.
    pub(super) time: f64,
    /// `None`: erased.
    pub(super) data: Option<&'a [u8]>,
    /// The data's size, which an erased record keeps.
    pub(super) size: usize,
}

pub(super) const WRITTEN: u32 = 1;
pub(super) const ERASED: u32 = 3;

/// The records of a SEGB file, both versions; those that are neither whole nor erased are left out.
pub(super) fn records<'a>(b: &'a [u8]) -> Option<Vec<Record<'a>>> {
    let u32_at = |at: usize| Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?));
    let f64_at = |at: usize| Some(f64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?));
    let mut out = Vec::new();
    let mut keep = |state: u32, time: f64, crc: Option<u32>, data: Option<&'a [u8]>| {
        let whole = data.filter(|d| state == WRITTEN && crc == Some(crc32fast::hash(d)));
        if state == ERASED || whole.is_some() {
            out.push(Record {
                time,
                data: whole,
                size: data.map_or(0, <[u8]>::len),
            });
        }
    };
    if b.starts_with(b"SEGB") {
        // Version 2: the records (checksum, 4 bytes, data) from byte 32, aligned on 4; their ends,
        // states and dates in a list that grows from the end of the file.
        let count = (u32_at(4)? as usize).min(b.len().saturating_sub(32) / 16);
        let mut index: Vec<(usize, u32, f64)> = (1..=count)
            .filter_map(|k| {
                let at = b.len() - 16 * k;
                Some((u32_at(at)? as usize, u32_at(at + 4)?, f64_at(at + 8)?))
            })
            .collect();
        index.sort_by_key(|e| e.0);
        let mut at = 32;
        for (end, state, time) in index {
            let Some(end) = end.checked_add(32).filter(|e| *e <= b.len()) else {
                break;
            };
            keep(state, time, u32_at(at), b.get(at + 8..end));
            at = end.next_multiple_of(4);
        }
    } else if b.get(52..56) == Some(b"SEGB") {
        // Version 1: each record has its own header (length, state, two dates, checksum), aligned on 8.
        let stop = (u32_at(0)? as usize).saturating_add(56).min(b.len());
        let mut at = 56;
        while at + 32 <= stop {
            let (len, state) = (u32_at(at)? as usize, u32_at(at + 4)?);
            if len == 0 && state == 0 {
                break;
            }
            let Some(end) = (at + 32).checked_add(len).filter(|e| *e <= b.len()) else {
                break;
            };
            keep(state, f64_at(at + 8)?, u32_at(at + 24), b.get(at + 32..end));
            at = end.next_multiple_of(8);
        }
    } else {
        return None;
    }
    Some(out)
}

/// A record of `local/tombstone/`: what was erased, where and of when.
pub(super) struct Erased<'a> {
    pub(super) segment: &'a str,
    /// Cocoa seconds.
    pub(super) time: f64,
    pub(super) size: u64,
}

pub(super) fn tombstones<'a>(records: &[Record<'a>]) -> Vec<Erased<'a>> {
    let read = |r: &Record<'a>| {
        let fields = wire(r.data?)?;
        Some(Erased {
            segment: std::str::from_utf8(bytes_of(&fields, 1)?)
                .ok()
                .filter(|s| is_segment_name(s))?,
            time: double_of(&fields, 6)?,
            size: field_int(&fields, 3).unwrap_or(0),
        })
    };
    records.iter().filter_map(read).collect()
}

/// What an erased record was about: its state is gone, its date is not.
fn erased(stream: &str) -> &'static str {
    match stream {
        SCREEN_LOCKED => "screen lock changed (erased, state unknown)",
        KEYBAG_LOCKED => "keys lock changed (erased, state unknown)",
        BACKLIGHT => "screen light changed (erased, state unknown)",
        _ => "started or session ended (erased, state unknown)",
    }
}

/// Seconds within which the end of a session and the next start are one moment: the system
/// closed the session only when it started again, so when it stopped is not known.
const AT_NEXT_START: f64 = 2.0;

/// One row per event. `Device.KeybagLocked` is the lock of the data's protection keys, which a
/// code or a face opens; `Device.ScreenLocked` the lock screen's.
pub(crate) fn locks(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let path = input.path.replace('\\', "/");
    let lower = path.to_ascii_lowercase();
    let stream = lock_stream(&lower).ok_or("not a stream of the lock")?;
    // A Mac has the same folder.
    if is_a_mac(input, "/biome/streams/") {
        return Ok(Vec::new());
    }
    if input.source.len() > MAX_SEGMENT {
        return Err("Biome segment too large".into());
    }
    let bytes = input
        .source
        .read_range(0..input.source.len())
        .map_err(|e| e.to_string())?;
    let records = records(&bytes).ok_or("not a SEGB file")?;
    let line = |time: f64, event: &str| {
        let mut a = row("ios.lock_events");
        a.occurred = cocoa(time);
        a.title = Some(event.to_string());
        put(&mut a, "time", cocoa(time));
        put(&mut a, "event", Some(event.to_string()));
        put(&mut a, "stream", Some(stream.into()));
        a
    };
    if let Some(folder) = lower.find("/tombstone/").and_then(|i| path.get(..i)) {
        // What a segment still there erased is read in it.
        let mut still_there: HashMap<&str, bool> = HashMap::new();
        return Ok(tombstones(&records)
            .into_iter()
            .filter(|e| {
                !*still_there.entry(e.segment).or_insert_with(|| {
                    (input.sibling)(&format!("{folder}/{}", e.segment)).is_some()
                })
            })
            .map(|e| line(e.time, erased(stream)))
            .collect());
    }
    let mut rows = Vec::new();
    for (n, r) in records.iter().enumerate() {
        let Some(data) = r.data else {
            rows.push(line(r.time, erased(stream)));
            continue;
        };
        let Some(fields) = wire(data) else {
            continue;
        };
        // The backlight's records have their own date first.
        let (time, field) = match stream {
            BACKLIGHT => (double_of(&fields, 1).unwrap_or(r.time), 2),
            BOOT_SESSION => (r.time, 2),
            _ => (r.time, 1),
        };
        let event = match (stream, field_int(&fields, field)) {
            (SCREEN_LOCKED, Some(1)) => "screen locked",
            (SCREEN_LOCKED, Some(0)) => "screen unlocked",
            (KEYBAG_LOCKED, Some(1)) => "keys locked",
            (KEYBAG_LOCKED, Some(0)) => "keys unlocked",
            (BACKLIGHT, Some(1)) => "screen lit",
            (BACKLIGHT, Some(0)) => "screen off",
            (BOOT_SESSION, Some(1)) => "started",
            (BOOT_SESSION, Some(0))
                if records
                    .get(n + 1)
                    .is_some_and(|next| (next.time - r.time).abs() <= AT_NEXT_START) =>
            {
                "session ended (noted at the next start)"
            }
            (BOOT_SESSION, Some(0)) => "session ended",
            _ => continue,
        };
        let mut a = line(time, event);
        if stream == BOOT_SESSION {
            put(
                &mut a,
                "boot_session",
                bytes_of(&fields, 1)
                    .and_then(|b| b.try_into().ok())
                    .map(crate::util::uuid_upper),
            );
        }
        rows.push(a);
    }
    Ok(rows)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::datasource::DataSource;
    use std::sync::Arc;

    const LOCAL: &str = "/filesystem1/private/var/db/biome/streams/restricted";

    /// A version 2 file: state, date and data of each record (erased ones are zeroed).
    pub(in super::super) fn segb(list: &[(u32, f64, &[u8])]) -> Vec<u8> {
        let mut b = b"SEGB".to_vec();
        b.extend((list.len() as u32).to_le_bytes());
        b.resize(32, 0);
        let mut index = Vec::new();
        for (state, time, data) in list {
            b.resize(b.len().next_multiple_of(4), 0);
            b.extend(crc32fast::hash(data).to_le_bytes());
            b.extend([0; 4]);
            b.extend(*data);
            index.push(((b.len() - 32) as u32, *state, *time));
        }
        b.resize(b.len() + 64, 0);
        for (end, state, time) in index.into_iter().rev() {
            b.extend(end.to_le_bytes());
            b.extend(state.to_le_bytes());
            b.extend(time.to_le_bytes());
        }
        b
    }

    fn events(path: &str, bytes: Vec<u8>, there: &[&str]) -> Vec<(String, String)> {
        let source: Arc<dyn DataSource> =
            Arc::new(crate::datasource::memory::BytesSource::new(bytes));
        let beside = source.clone();
        let rows = locks(&Input {
            path,
            source,
            sibling: &|p| there.contains(&p).then(|| beside.clone()),
        })
        .unwrap();
        rows.iter()
            .map(|r| {
                assert_eq!(r.kind, "ios.lock_events");
                (
                    r.occurred.clone().unwrap(),
                    r.data["event"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn the_lock_the_light_and_the_starts_are_read_with_what_was_erased() {
        let at = |s: &str, e: &str| (format!("2020-11-25 12:{s}"), e.to_string());
        let path = format!("{LOCAL}/Device.ScreenLocked/local/800000000000001");
        let mut lock = segb(&[
            (ERASED, 628_000_000.0, &[0, 0]),
            (WRITTEN, 628_000_010.0, &[8, 0]),
            (WRITTEN, 628_000_020.0, &[8, 1]),
        ]);
        let expected = vec![
            at("26:40", "screen lock changed (erased, state unknown)"),
            at("26:50", "screen unlocked"),
            at("27:00", "screen locked"),
        ];
        assert_eq!(events(&path, lock.clone(), &[]), expected);
        // A Mac's is not a phone's.
        let mac = "/filesystem1/private/var/db/dslocal/nodes/Default/users/root.plist";
        assert!(events(&path, lock.clone(), &[mac]).is_empty());
        // A record that is not what its checksum says is left out.
        lock[32 + 12 + 8 + 1] ^= 1;
        assert_eq!(events(&path, lock, &[]).len(), 2);

        let mut light = vec![9];
        light.extend(628_000_005.0f64.to_le_bytes());
        light.extend([16, 1]);
        assert_eq!(
            events(
                &format!("{LOCAL}/Device.Display.Backlight/local/1"),
                segb(&[(WRITTEN, 628_000_006.0, &light)]),
                &[]
            ),
            [at("26:45", "screen lit")]
        );

        let session = |on: u8| [&[10, 16][..], &[7; 16], &[16, on]].concat();
        assert_eq!(
            events(
                &format!("{LOCAL}/Device.BootSession/local/1"),
                segb(&[
                    (WRITTEN, 628_000_000.0, &session(0)),
                    (WRITTEN, 628_000_060.0, &session(1)),
                    (WRITTEN, 628_000_120.0, &session(0)),
                    (WRITTEN, 628_000_120.0, &session(1)),
                ]),
                &[]
            ),
            [
                at("26:40", "session ended"),
                at("27:40", "started"),
                at("28:40", "session ended (noted at the next start)"),
                at("28:40", "started"),
            ]
        );
    }

    /// The list of what was erased adds only what the segments still there do not say.
    #[test]
    fn a_tombstone_gives_the_events_of_the_segments_that_are_gone() {
        let erased = |segment: &str, time: f64| {
            let mut d = vec![10, segment.len() as u8];
            d.extend(segment.as_bytes());
            d.push(0x31);
            d.extend(time.to_le_bytes());
            d
        };
        let (gone, there) = (erased("111", 628_000_000.0), erased("222", 628_000_010.0));
        let folder = format!("{LOCAL}/Device.KeybagLocked/local");
        assert_eq!(
            events(
                &format!("{folder}/tombstone/333"),
                segb(&[
                    (WRITTEN, 628_100_000.0, &gone),
                    (WRITTEN, 628_100_000.0, &there)
                ]),
                &[&format!("{folder}/222")]
            ),
            [(
                "2020-11-25 12:26:40".to_string(),
                "keys lock changed (erased, state unknown)".to_string()
            )]
        );
    }

    #[test]
    fn damaged_segments_never_panic() {
        let good = segb(&[(WRITTEN, 628_000_000.0, &[8, 0]), (ERASED, 1.0, &[0; 9])]);
        let mut old = vec![0; 56];
        old[0] = 200;
        old[52..].copy_from_slice(b"SEGB");
        old.extend([2, 0, 0, 0, 1, 0, 0, 0]);
        old.resize(300, 0);
        for file in [good, old] {
            for n in 0..file.len() {
                let _ = records(&file[..n]);
                for v in [0, 0x7f, 0xff] {
                    let mut bad = file.clone();
                    bad[n] = v;
                    let _ = records(&bad);
                }
            }
        }
    }

    /// `FORENSICS_BIOME=<a folder laid out as `/private/var/db/biome` is>`: the events of each file.
    #[test]
    #[ignore = "needs a real iPhone's Biome folder"]
    fn real_biome() {
        let root = std::path::PathBuf::from(std::env::var("FORENSICS_BIOME").unwrap());
        let mut folders = vec![root.clone()];
        while let Some(folder) = folders.pop() {
            for e in std::fs::read_dir(folder).unwrap().flatten() {
                if e.path().is_dir() {
                    folders.push(e.path());
                    continue;
                }
                let path = format!(
                    "/private/var/db/biome/{}",
                    e.path().strip_prefix(&root).unwrap().display()
                );
                let bytes = std::fs::read(e.path()).unwrap();
                if path.contains("/Clock.Alarm/") {
                    println!("{path}: {:?} records", records(&bytes).map(|r| r.len()));
                }
                if !is_lock_stream(&path.to_lowercase()) {
                    continue;
                }
                let source: Arc<dyn DataSource> =
                    Arc::new(crate::datasource::memory::BytesSource::new(bytes));
                let rows = locks(&Input {
                    path: &path,
                    source: source.clone(),
                    sibling: &|p| {
                        let p = p.strip_prefix("/private/var/db/biome/")?;
                        root.join(p).exists().then(|| source.clone())
                    },
                })
                .unwrap();
                let mut count = BTreeMap::new();
                for r in &rows {
                    let n = count
                        .entry(r.data["event"].as_str().unwrap().to_string())
                        .or_insert((0, r.occurred.clone(), None));
                    n.0 += 1;
                    n.2 = r.occurred.clone();
                }
                println!("{path}: {} rows {count:#?}", rows.len());
            }
        }
    }
}
