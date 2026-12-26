//! Timestamps that do not agree: the `$MFT`'s records keep two sets of times
//! for a file, `$STANDARD_INFORMATION` (what Explorer and every tool that sets
//! a file's dates change) and `$FILE_NAME` (written by NTFS itself when the
//! file is created, renamed or moved, and out of reach of the usual
//! "timestomping" tools). A file whose `$STANDARD_INFORMATION` creation is
//! *before* its `$FILE_NAME` creation, or whose times were set to whole seconds
//! while the `$FILE_NAME` ones were not, has had its dates rewritten.
//!
//! A volume built from an image (a deployment, a restore, a clone) has the
//! image's creation times on thousands of files and the deployment's on their
//! names: the first rule then fires on all of them at once. Records whose
//! `$FN` creation falls in the same minute as more than `CLUSTER` others that
//! only fired the first rule are left out (found on a real deployed volume:
//! 92 122 records, 63 % of the files, sharing a few creation minutes).
//!
//! Only the suspect records are rows: one for each file where a rule fires,
//! with both sets of times side by side and the rules that fired. These are
//! hints, not proofs: a file extracted from an archive by a tool that sets
//! times, or copied from a FAT/exFAT volume (two-second times), trips the same
//! rules. A modification *before* the creation is not a rule: a copy keeps
//! its modification time and is born now (found on a real volume). The folder's *path* is added
//! when the rows are stored, like the change journal's
//! (`case::windows_artifacts::resolve_usn_parents`).
//!
//! `FILE` records of 1 024 (or 4 096) bytes, each protected by an update
//! sequence (fixup) array that is undone on a copy; records of extension
//! (non-base records) are skipped, and so is any record that is damaged.

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::{filetime_utc, le16, le32, le64};

/// Bytes read at a time (a whole number of records), rows handed on at a
/// time, and rows at most (suspects, not records).
const CHUNK: usize = 8 << 20;
const BATCH: usize = 5_000;
const MAX_ROWS: usize = 1_000_000;
/// Records with only the first rule that share a creation minute before they
/// are taken for a deployment rather than for someone's work.
const CLUSTER: u32 = 100;
/// A `$SI` creation this much earlier than `$FN`'s is a difference: the two are
/// written together when a file is created, so only a rewrite separates them
/// (100-ns ticks: one second).
const MARGIN: u64 = 10_000_000;
/// Times NTFS can hold: 1993 to 2100.
const MIN_FILETIME: u64 = 124_000_000_000_000_000;
const MAX_FILETIME: u64 = 157_000_000_000_000_000;

/// The `$MFT`'s record size, from the first record (`bytes allocated`).
fn record_size(first: &[u8]) -> Option<usize> {
    let n = le32(first, 0x1C)? as usize;
    (n.is_power_of_two() && (1024..=4096).contains(&n)).then_some(n)
}

/// A record's bytes with the update sequence undone, or `None` when the
/// signature, the array or a sector's end does not agree.
fn unfixed(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.get(..4)? != b"FILE" {
        return None;
    }
    let (at, count) = (usize::from(le16(raw, 4)?), usize::from(le16(raw, 6)?));
    // One check value, then one replacement for each 512-byte sector.
    if count < 2 || at + count * 2 > raw.len() || (count - 1) * 512 != raw.len() {
        return None;
    }
    let mut rec = raw.to_vec();
    let check = [raw[at], raw[at + 1]];
    for i in 1..count {
        let end = i * 512;
        if rec[end - 2..end] != check {
            return None;
        }
        rec[end - 2..end].copy_from_slice(&raw[at + i * 2..at + i * 2 + 2]);
    }
    Some(rec)
}

/// The four times of an attribute's content, each a FILETIME.
fn times(b: &[u8], at: usize) -> Option<[u64; 4]> {
    let t = [
        le64(b, at)?,
        le64(b, at + 8)?,
        le64(b, at + 16)?,
        le64(b, at + 24)?,
    ];
    t.iter()
        .all(|x| (MIN_FILETIME..=MAX_FILETIME).contains(x))
        .then_some(t)
}

fn date(t: u64) -> Option<String> {
    filetime_utc(t)
}

/// One record: a row when a rule fires, and whether the first rule is the only
/// one (with the minute its `$FN` creation falls in).
fn check(rec: &[u8], number: u64) -> Option<(NewArtifact, Option<u64>)> {
    let flags = le16(rec, 0x16)?;
    // A base record only (an extension's base reference is not zero).
    if le64(rec, 0x20)? & 0xFFFF_FFFF_FFFF != 0 {
        return None;
    }
    let mut si = None;
    // Every name but the DOS one: the Win32 name and the POSIX/hard-link ones.
    let mut names: Vec<(String, [u64; 4], u64)> = Vec::new();
    let mut at = usize::from(le16(rec, 0x14)?);
    for _ in 0..64 {
        let kind = le32(rec, at)?;
        if kind == 0xFFFF_FFFF {
            break;
        }
        let len = le32(rec, at + 4)? as usize;
        if len < 0x18 || !len.is_multiple_of(8) || at + len > rec.len() {
            return None;
        }
        // Only resident content.
        if rec[at + 8] == 0 {
            let content = at + usize::from(le16(rec, at + 0x14)?);
            match kind {
                0x10 => si = times(rec, content),
                0x30 => {
                    let n = usize::from(*rec.get(content + 64)?);
                    let namespace = *rec.get(content + 65)?;
                    let units: Vec<u16> = rec
                        .get(content + 66..content + 66 + n * 2)?
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    if namespace != 2 {
                        if let Some(t) = times(rec, content + 8) {
                            names.push((String::from_utf16_lossy(&units), t, le64(rec, content)?));
                        }
                    }
                }
                _ => {}
            }
        }
        at += len;
    }
    let si = si?;
    // The name whose creation is the earliest says what the file was born as.
    let (name, fnt, parent) = names.iter().min_by_key(|(_, t, _)| t[0])?.clone();
    let mut why: Vec<&str> = Vec::new();
    let first = si[0] + MARGIN < fnt[0];
    if first {
        why.push("$SI created before $FN created");
    }
    // Set by a tool: whole seconds on creation and modification, while the
    // name's own times have the ticks a clock gives.
    let whole = |t: u64| t.is_multiple_of(10_000_000);
    if whole(si[0]) && whole(si[1]) && !whole(fnt[0]) {
        why.push("$SI times without sub-second part");
    }
    if why.is_empty() {
        return None;
    }
    let only_first = (why.len() == 1 && first).then_some(fnt[0] / (60 * 10_000_000));
    let mut row = NewArtifact {
        kind: "timestomp".into(),
        occurred: date(si[0]),
        title: Some(name.clone()),
        origin_locator: Some(format!("MFT record {number}")),
        ..Default::default()
    };
    let d = &mut row.data;
    d.insert("name".into(), name.into());
    d.insert("reasons".into(), why.join(", ").into());
    for (key, t) in [
        ("si_created", si[0]),
        ("si_modified", si[1]),
        ("si_mft_changed", si[2]),
        ("si_accessed", si[3]),
    ] {
        if let Some(s) = date(t) {
            d.insert(key.into(), s.into());
        }
    }
    for (key, t) in [
        ("fn_created", fnt[0]),
        ("fn_modified", fnt[1]),
        ("fn_mft_changed", fnt[2]),
        ("fn_accessed", fnt[3]),
    ] {
        if let Some(s) = date(t) {
            d.insert(key.into(), s.into());
        }
    }
    d.insert("file_record".into(), number.into());
    d.insert("file_sequence".into(), le16(rec, 0x10)?.into());
    d.insert("parent_record".into(), (parent & 0xFFFF_FFFF_FFFF).into());
    d.insert("parent_sequence".into(), (parent >> 48).into());
    d.insert(
        "state".into(),
        if flags & 1 != 0 { "in use" } else { "deleted" }.into(),
    );
    Some((row, only_first))
}

pub fn read(
    input: &Input,
    part: &mut dyn FnMut(Vec<NewArtifact>),
) -> Result<Vec<NewArtifact>, String> {
    let size = input.source.len();
    let head = input
        .source
        .read_range(0..size.min(4096))
        .map_err(|e| e.to_string())?;
    let Some(rec_size) = record_size(&head) else {
        return Ok(Vec::new());
    };
    let step = (CHUNK / rec_size * rec_size) as u64;
    let mut found: Vec<(NewArtifact, Option<u64>)> = Vec::new();
    let mut cursor = 0u64;
    while cursor < size && found.len() < MAX_ROWS {
        let bytes = input
            .source
            .read_range(cursor..(cursor + step).min(size))
            .map_err(|e| e.to_string())?;
        for (i, raw) in bytes.chunks_exact(rec_size).enumerate() {
            // The record's own number; older NTFS has none (its place in the file).
            let number = cursor / rec_size as u64 + i as u64;
            if let Some(hit) = unfixed(raw).and_then(|rec| check(&rec, number)) {
                found.push(hit);
            }
        }
        cursor += step;
    }
    // A creation minute that many files share is a deployment, not a rewrite.
    let mut minutes: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    for minute in found.iter().filter_map(|(_, m)| *m) {
        *minutes.entry(minute).or_default() += 1;
    }
    let mut batch: Vec<NewArtifact> = Vec::new();
    for (row, only_first) in found {
        if only_first.is_some_and(|m| minutes[&m] > CLUSTER) {
            continue;
        }
        batch.push(row);
        if batch.len() >= BATCH {
            part(std::mem::take(&mut batch));
        }
    }
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::datasource::memory::BytesSource;

    /// Six real records of a volume made on Windows 11 (`testdata/mft`).
    const RECORDS: &[u8] = include_bytes!("../../testdata/mft/records.bin");

    fn rows(mft: Vec<u8>) -> Vec<NewArtifact> {
        let input = Input {
            path: "/$MFT",
            source: Arc::new(BytesSource::new(mft)),
            sibling: &|_| None,
        };
        let mut all = Vec::new();
        let rest = read(&input, &mut |p| all.extend(p)).unwrap();
        all.extend(rest);
        all
    }

    fn text<'a>(r: &'a NewArtifact, k: &str) -> &'a str {
        r.data[k].as_str().unwrap()
    }

    #[test]
    fn rewritten_dates_are_found_and_the_rest_is_left_alone() {
        let r = rows(RECORDS.to_vec());
        let names: Vec<&str> = r.iter().map(|r| text(r, "name")).collect();
        // normal.txt, and the copy (which keeps its old modification time), are not suspects.
        assert_eq!(
            names,
            ["stomp_created.txt", "stomp_both.txt", "stomp_future.txt"]
        );
        assert_eq!(text(&r[0], "reasons"), "$SI created before $FN created");
        assert_eq!(text(&r[0], "si_created"), "2015-05-05 10:00:00");
        assert_eq!(text(&r[0], "fn_created"), "2026-10-25 00:03:52");
        assert_eq!(
            text(&r[1], "reasons"),
            "$SI created before $FN created, $SI times without sub-second part"
        );
        // A creation in the future is seen through the whole seconds only.
        assert_eq!(text(&r[2], "reasons"), "$SI times without sub-second part");
        assert_eq!(text(&r[2], "si_created"), "2029-12-31 23:00:00");
        assert_eq!(text(&r[0], "state"), "in use");
    }

    #[test]
    fn a_deployment_is_not_a_rewrite() {
        // A hundred and fifty files that only fire the first rule and were
        // created in the same minute: an image applied, not a hand at work.
        let one = &RECORDS[1024..2048];
        let many: Vec<u8> = RECORDS[..1024]
            .iter()
            .copied()
            .chain(std::iter::repeat_n(one, 150).flatten().copied())
            .collect();
        assert!(rows(many).is_empty());
        // ...unless the second rule fires too.
        let both = &RECORDS[2048..3072];
        let many: Vec<u8> = RECORDS[..1024]
            .iter()
            .copied()
            .chain(std::iter::repeat_n(both, 150).flatten().copied())
            .collect();
        assert_eq!(rows(many).len(), 150);
    }

    #[test]
    fn a_damaged_mft_never_panics() {
        let mut seed = 99u32;
        for _ in 0..400 {
            let mut b = RECORDS.to_vec();
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            b.truncate((seed as usize >> 8) % (b.len() + 1));
            for _ in 0..4 {
                if b.is_empty() {
                    break;
                }
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let at = (seed as usize >> 8) % b.len();
                b[at] ^= (seed >> 3) as u8 | 1;
            }
            let _ = rows(b);
        }
    }
}
