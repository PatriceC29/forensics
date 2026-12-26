//! BITS (Background Intelligent Transfer Service), the queue Windows Update
//! and many other components use for resumable downloads
//! (`ProgramData\Microsoft\Network\Downloader\qmgr.db`, ESE, read by
//! [`crate::ese`]): a job (an application's download or upload, with its
//! owner, retry settings and three "times") and the files it transfers (the
//! source URL, where it lands, how much of it has come in).
//!
//! The job's and the file's own record is a binary blob (ESE's `Blob` column
//! of the `Jobs` and `Files` tables, each keyed by a GUID), a Microsoft
//! format with no public documentation. Its shape -- a 16-byte magic, then
//! control fields, a file-reference list, then the "metadata" (errors, retry
//! settings, three timestamps) -- follows the one `bits_parser`
//! (<https://github.com/fireeye/BitsParser>, ANSSI, MIT) found in the older,
//! flat-file `qmgr0.dat`/`qmgr1.dat` format it never covered: a format
//! *description* taken as a reference, the Rust below written fresh and
//! checked against this project's own real `qmgr.db` files (the blob's own
//! 16-byte header, the per-job file list being GUIDs into the `Files` table
//! rather than inline records, and the exact byte layout of its "metadata"
//! -- `transient_error_count` as one shared field rather than one per error,
//! an error entry 21 bytes rather than 25 -- none of which the reference
//! documents, since its format is a different one). The job's three visible
//! times (creation, last change, and a third ~90 days later matching BITS'
//! documented default lifetime of a job in an error or inactive state) are
//! named with confidence; two further timestamp-shaped fields between them
//! are left out -- in every file at hand they only repeat a time already
//! shown, so a name for them would be a guess.
//!
//! Untrusted bytes: every field is read through a cursor that checks its
//! bound; a magic that doesn't match, a length past what is left, or a
//! `Jobs`/`Files` table absent from the database gives no rows, never a panic.

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::ese::{Database, Value};
use crate::filesystem::archive::filetime_utc;

/// Rows read at most (jobs, and separately files).
const MAX_ROWS: usize = 500_000;
/// A job or file blob is some kilobytes; this much is read of a `Blob` value
/// at most (an oversized one is left unparsed, never truncated into a wrong
/// read).
const MAX_BLOB: usize = 1 << 20;

/// The 16-byte magic every blob (job or file) opens with.
const BLOB_MAGIC_LEN: usize = 16;
/// The 16-byte magic that separates a job's control section from its file
/// list, and the file list from its metadata.
const SECTION_MAGIC: [u8; 16] = [
    0x36, 0xDA, 0x56, 0x77, 0x6F, 0x51, 0x5A, 0x43, 0xAC, 0xAC, 0x44, 0xA2, 0x48, 0xFF, 0xF3, 0x4D,
];

/// Bounds-checked little-endian reads over a job's or file's blob.
struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let v = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(v)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.bytes(8)?.try_into().ok()?))
    }

    /// A time this format never leaves at zero for "unset": `None` either way.
    fn filetime(&mut self) -> Option<Option<String>> {
        Some(filetime_utc(self.u64()?))
    }

    /// A length-prefixed (32-bit character count) UTF-16LE string, trimmed of
    /// a trailing NUL; `None` for an empty one.
    fn pascal_utf16(&mut self) -> Option<Option<String>> {
        let chars = self.u32()? as usize;
        // A corrupt or adversarial length never drives an allocation: bounded
        // by what the blob actually holds (two bytes per character).
        let bytes = self.bytes(chars.checked_mul(2)?)?;
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16_lossy(&units)
            .trim_end_matches('\0')
            .to_string();
        Some((!s.is_empty()).then_some(s))
    }

    /// Skips forward to (and past) the next [`SECTION_MAGIC`]; `None` when
    /// the blob doesn't have one left -- a damaged or truncated record.
    fn skip_to_section(&mut self) -> Option<()> {
        let rest = self.b.get(self.at..)?;
        let at = rest
            .windows(SECTION_MAGIC.len())
            .position(|w| w == SECTION_MAGIC)?;
        self.at += at + SECTION_MAGIC.len();
        Some(())
    }
}

/// A job's control section: name, who runs it, what for, and (`cmd`/`args`,
/// almost always empty) what it runs once the transfer completes.
struct Control {
    job_type: &'static str,
    priority: &'static str,
    state: &'static str,
    job_id: String,
    name: Option<String>,
    desc: Option<String>,
    cmd: Option<String>,
    args: Option<String>,
    sid: Option<String>,
}

fn enum_name(names: &[&'static str], value: u32) -> &'static str {
    names.get(value as usize).copied().unwrap_or("?")
}

fn control(c: &mut Cursor) -> Option<Control> {
    let job_type = enum_name(&["download", "upload", "upload reply"], c.u32()?);
    let priority = enum_name(&["foreground", "high", "normal", "low"], c.u32()?);
    let state = enum_name(
        &[
            "queued",
            "connecting",
            "transferring",
            "suspended",
            "error",
            "transient error",
            "transferred",
            "acknowledged",
            "cancelled",
        ],
        c.u32()?,
    );
    c.u32()?; // unknown
    let job_id = super::guid(c.bytes(16)?)?;
    let name = c.pascal_utf16()?;
    let desc = c.pascal_utf16()?;
    let cmd = c.pascal_utf16()?;
    let args = c.pascal_utf16()?;
    let sid = c.pascal_utf16()?;
    c.u32()?; // notification flags
    c.skip_to_section()?; // the access token, unread
    Some(Control {
        job_type,
        priority,
        state,
        job_id,
        name,
        desc,
        cmd,
        args,
        sid,
    })
}

/// The references (GUIDs into the `Files` table) a job's control section is
/// followed by, then its metadata (retry settings, the three named times, and
/// the most recent error when the job has one).
struct Metadata {
    error_code: Option<u32>,
    retry_delay_s: Option<u32>,
    timeout_s: Option<u32>,
    created: Option<String>,
    modified: Option<String>,
    expires: Option<String>,
}

fn file_refs(c: &mut Cursor) -> Option<Vec<String>> {
    let count = c.u32()? as usize;
    // A job has a handful of files; an adversarial count never drives work
    // past what the blob can possibly hold (16 bytes per reference).
    if count > c.b.len() / 16 {
        return None;
    }
    let refs = (0..count)
        .map(|_| super::guid(c.bytes(16)?))
        .collect::<Option<Vec<_>>>()?;
    c.skip_to_section()?;
    Some(refs)
}

fn metadata(c: &mut Cursor) -> Option<Metadata> {
    let error_count = c.u32()? as usize;
    c.u32()?; // transient_error_count, one shared field, not per error
    let mut error_code = None;
    for _ in 0..error_count.min(c.b.len() / 21 + 1) {
        let code = c.u32()?;
        c.bytes(16)?; // four status words, undocumented
        c.bytes(1)?;
        error_code = Some(code); // the most recent of the (usually one) errors
    }
    let retry_delay_s = c.u32()?;
    let timeout_s = c.u32()?;
    let created = c.filetime()?;
    let modified = c.filetime()?;
    c.filetime()?; // repeats `modified` in every file seen so far
    c.bytes(14)?; // two more fields, likewise unconfirmed
    c.filetime()?; // repeats `modified` again
    let expires = c.filetime()?;
    Some(Metadata {
        error_code: (error_count > 0).then_some(error_code).flatten(),
        retry_delay_s: Some(retry_delay_s).filter(|s| *s > 0),
        timeout_s: Some(timeout_s).filter(|s| *s > 0),
        created,
        modified,
        expires,
    })
}

/// A file's own record: where it came from, where it landed, how far the
/// transfer got.
struct FileEntry {
    source_url: Option<String>,
    destination: Option<String>,
    temp_file: Option<String>,
    downloaded_bytes: Option<u64>,
    total_bytes: Option<u64>,
}

fn file_entry(bytes: &[u8]) -> Option<FileEntry> {
    let mut c = Cursor { b: bytes, at: 0 };
    c.bytes(BLOB_MAGIC_LEN)?;
    let destination = c.pascal_utf16()?;
    let source_url = c.pascal_utf16()?;
    let temp_file = c.pascal_utf16()?;
    let downloaded_bytes = c.u64()?;
    // BITS' own sentinel for "not yet known" (a job that errored before
    // headers came back): never shown as a byte count.
    let total_bytes = c.u64()?;
    Some(FileEntry {
        source_url,
        destination,
        temp_file,
        downloaded_bytes: Some(downloaded_bytes).filter(|_| downloaded_bytes != u64::MAX),
        total_bytes: Some(total_bytes).filter(|t| *t != u64::MAX),
    })
}

/// The name Microsoft gives an HTTP-status-derived BITS error
/// (`BG_E_HTTP_ERROR_<status>`, `winerror.h`: `0x80190000 + status` for the
/// documented 100-599 range); the raw code otherwise.
fn error_text(code: u32) -> String {
    let status = code.wrapping_sub(0x8019_0000);
    if (100..600).contains(&status) {
        format!("0x{code:08x} (HTTP {status})")
    } else {
        format!("0x{code:08x}")
    }
}

fn job_row(control: &Control, meta: &Metadata) -> NewArtifact {
    let mut a = NewArtifact {
        kind: "bits_jobs".into(),
        occurred: meta.modified.clone().or_else(|| meta.created.clone()),
        origin_locator: Some(format!("Jobs {}", control.job_id)),
        ..Default::default()
    };
    a.title = control.name.clone().or_else(|| control.desc.clone());
    let d = &mut a.data;
    let mut put = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            d.insert(k.into(), v.into());
        }
    };
    put("job_name", control.name.clone());
    put("job_description", control.desc.clone());
    put("job_type", Some(control.job_type.into()));
    put("job_priority", Some(control.priority.into()));
    put("job_state", Some(control.state.into()));
    put("job_owner", control.sid.clone());
    put("command", control.cmd.clone());
    put("arguments", control.args.clone());
    put("created", meta.created.clone());
    put("modified", meta.modified.clone());
    put("expires", meta.expires.clone());
    put("error", meta.error_code.map(error_text));
    put("job_id", Some(control.job_id.clone()));
    if let Some(n) = meta.retry_delay_s {
        a.data.insert("retry_delay_s".into(), i64::from(n).into());
    }
    if let Some(n) = meta.timeout_s {
        a.data.insert("timeout_s".into(), i64::from(n).into());
    }
    a
}

/// Reads one `Jobs` or `Files` table, by its name and the column of its
/// binary record (`Blob`): every row's id, parsed.
fn blobs(db: &Database, table: &str) -> Vec<(String, Vec<u8>)> {
    let Some(t) = db.table(table) else {
        return Vec::new();
    };
    let (id_i, blob_i) = (t.column("Id"), t.column("Blob"));
    let mut out = Vec::new();
    db.read(t, &mut |row| {
        let get = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
        if let (Some(Value::Bytes(id)), Some(Value::Bytes(blob))) = (get(id_i), get(blob_i)) {
            if let Some(id) = super::guid(id) {
                if blob.len() <= MAX_BLOB {
                    out.push((id, blob.clone()));
                }
            }
        }
        crate::job::room(out.len(), MAX_ROWS, table)
    });
    out
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db =
        Database::open_with_logs(input.source.clone(), input.sibling).map_err(|e| e.to_string())?;
    let files: std::collections::HashMap<String, FileEntry> = blobs(&db, "Files")
        .into_iter()
        .filter_map(|(id, blob)| Some((id, file_entry(&blob)?)))
        .collect();
    let mut rows = Vec::new();
    for (_, blob) in blobs(&db, "Jobs") {
        let mut c = Cursor {
            b: &blob,
            at: BLOB_MAGIC_LEN,
        };
        let Some(control) = control(&mut c) else {
            continue;
        };
        let Some(refs) = file_refs(&mut c) else {
            continue;
        };
        let Some(meta) = metadata(&mut c) else {
            continue;
        };
        if refs.is_empty() {
            rows.push(job_row(&control, &meta));
            continue;
        }
        for file_id in &refs {
            let mut a = job_row(&control, &meta);
            if let Some(f) = files.get(file_id) {
                let d = &mut a.data;
                let mut put = |k: &str, v: Option<String>| {
                    if let Some(v) = v {
                        d.insert(k.into(), v.into());
                    }
                };
                put("source_url", f.source_url.clone());
                put("destination", f.destination.clone());
                put("temp_file", f.temp_file.clone());
                if let Some(n) = f.downloaded_bytes {
                    d.insert("downloaded_bytes".into(), (n as i64).into());
                }
                if let Some(n) = f.total_bytes {
                    d.insert("total_bytes".into(), (n as i64).into());
                }
                if let Some(src) = &f.source_url {
                    a.title = Some(src.clone());
                }
            }
            rows.push(a);
        }
    }
    super::mark_db_state(&mut rows, &super::ese_state(&db));
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn pascal(s: &str) -> Vec<u8> {
        let units: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut out = ((units.len() / 2) as u32).to_le_bytes().to_vec();
        out.extend(units);
        out
    }

    fn filetime(unix_seconds: i64) -> Vec<u8> {
        let ft = ((unix_seconds + 11_644_473_600) * 10_000_000) as u64;
        ft.to_le_bytes().to_vec()
    }

    /// A real job blob, built the way the reader expects: magic, control
    /// (type, priority, state, unknown, job_id, name, desc, cmd, args, sid,
    /// flags), a made-up access token ended by the section magic, one file
    /// reference, the section magic again, then metadata.
    fn job_blob(job_id: [u8; 16], file_id: [u8; 16], error: Option<u32>) -> Vec<u8> {
        let mut b = vec![0xAAu8; BLOB_MAGIC_LEN];
        b.extend(0u32.to_le_bytes()); // download
        b.extend(2u32.to_le_bytes()); // normal
        b.extend(if error.is_some() { 4u32 } else { 6u32 }.to_le_bytes()); // error/transferred
        b.extend(0u32.to_le_bytes()); // unknown
        b.extend(job_id);
        b.extend(pascal("A Job"));
        b.extend(pascal(""));
        b.extend(pascal(""));
        b.extend(pascal(""));
        b.extend(pascal("S-1-5-21-1-2-3-1001"));
        b.extend(1u32.to_le_bytes()); // flags
        b.extend([0x11u8; 40]); // access token, arbitrary
        b.extend(SECTION_MAGIC);
        b.extend(1u32.to_le_bytes()); // file_count
        b.extend(file_id);
        b.extend(SECTION_MAGIC);
        b.extend((error.is_some() as u32).to_le_bytes()); // error_count
        b.extend(0u32.to_le_bytes()); // transient_error_count
        if let Some(code) = error {
            b.extend(code.to_le_bytes());
            b.extend([0u8; 16]);
            b.push(0);
        }
        b.extend(60u32.to_le_bytes()); // retry_delay_s
        b.extend(86_400u32.to_le_bytes()); // timeout_s
        b.extend(filetime(1_700_000_000)); // created
        b.extend(filetime(1_700_003_600)); // modified
        b.extend(filetime(1_700_003_600)); // repeats modified
        b.extend([0u8; 14]);
        b.extend(filetime(1_700_003_600)); // repeats modified
        b.extend(filetime(1_700_003_600 + 90 * 86_400)); // expires
        b
    }

    fn file_blob(dest: &str, src: &str, downloaded: u64, total: u64) -> Vec<u8> {
        let mut b = vec![0xBBu8; BLOB_MAGIC_LEN];
        b.extend(pascal(dest));
        b.extend(pascal(src));
        b.extend(pascal("C:\\temp\\BIT1.tmp"));
        b.extend(downloaded.to_le_bytes());
        b.extend(total.to_le_bytes());
        b
    }

    fn rows(job_id: [u8; 16], file_id: [u8; 16], error: Option<u32>) -> Vec<NewArtifact> {
        // `ese::Database` needs a real ESE page layout to read a table from;
        // the job/file parsers are exercised directly on their own blobs
        // instead (the ESE reader already has its own real-file coverage).
        let mut c = Cursor {
            b: &job_blob(job_id, file_id, error),
            at: BLOB_MAGIC_LEN,
        };
        let control = control(&mut c).unwrap();
        let refs = file_refs(&mut c).unwrap();
        let meta = metadata(&mut c).unwrap();
        assert_eq!(refs, vec![crate::artifacts::guid(&file_id).unwrap()]);
        vec![job_row(&control, &meta)]
    }

    #[test]
    fn a_transferred_job_names_its_retry_settings_and_times() {
        let r = rows([1u8; 16], [2u8; 16], None);
        let a = &r[0];
        assert_eq!(a.data["job_name"], "A Job");
        assert_eq!(a.data["job_type"], "download");
        assert_eq!(a.data["job_state"], "transferred");
        assert_eq!(a.data["job_owner"], "S-1-5-21-1-2-3-1001");
        assert_eq!(a.data["created"], "2023-11-14 22:13:20");
        assert_eq!(a.data["modified"], "2023-11-14 23:13:20");
        assert_eq!(a.data["expires"], "2024-02-12 23:13:20");
        assert_eq!(a.data["retry_delay_s"], 60);
        assert_eq!(a.data["timeout_s"], 86_400);
        assert!(!a.data.contains_key("error"));
        assert_eq!(a.occurred.as_deref(), Some("2023-11-14 23:13:20"));
    }

    #[test]
    fn an_errored_job_names_its_http_status() {
        let r = rows([3u8; 16], [4u8; 16], Some(0x8019_0193));
        assert_eq!(r[0].data["error"], "0x80190193 (HTTP 403)");
        // A code outside the documented range is shown raw.
        let r = rows([5u8; 16], [6u8; 16], Some(0x8007_0005));
        assert_eq!(r[0].data["error"], "0x80070005");
    }

    #[test]
    fn a_file_entry_reads_its_url_and_sizes() {
        let f = file_entry(&file_blob(
            "C:\\dl\\x.exe",
            "https://example.org/x.exe",
            1_000,
            2_000,
        ))
        .unwrap();
        assert_eq!(f.destination.as_deref(), Some("C:\\dl\\x.exe"));
        assert_eq!(f.source_url.as_deref(), Some("https://example.org/x.exe"));
        assert_eq!(f.downloaded_bytes, Some(1_000));
        assert_eq!(f.total_bytes, Some(2_000));
        // The "not yet known" sentinel is never shown as a byte count.
        let f = file_entry(&file_blob("C:\\dl\\x", "http://x", 0, u64::MAX)).unwrap();
        assert_eq!(f.total_bytes, None);
    }

    #[test]
    fn damaged_blobs_never_panic() {
        let good = job_blob([9u8; 16], [8u8; 16], Some(0x8019_0193));
        for cut in 0..good.len() {
            let mut c = Cursor {
                b: &good[..cut],
                at: BLOB_MAGIC_LEN.min(cut),
            };
            if let Some(ctl) = control(&mut c) {
                if let Some(()) = file_refs(&mut c).map(|_| ()) {
                    let _ = metadata(&mut c);
                }
                let _ = ctl.job_id;
            }
            let _ = file_entry(&good[..cut]);
        }
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0xFF;
            let mut c = Cursor {
                b: &bad,
                at: BLOB_MAGIC_LEN,
            };
            if let Some(ctl) = control(&mut c) {
                if file_refs(&mut c).is_some() {
                    let _ = metadata(&mut c);
                }
                let _ = ctl.job_id;
            }
            let _ = file_entry(&bad);
        }
        // An adversarial file count never drives an oversized allocation.
        let mut huge = vec![0u8; BLOB_MAGIC_LEN];
        huge.extend(0u32.to_le_bytes());
        huge.extend(2u32.to_le_bytes());
        huge.extend(6u32.to_le_bytes());
        huge.extend(0u32.to_le_bytes());
        huge.extend([0u8; 16]);
        huge.extend(pascal(""));
        huge.extend(pascal(""));
        huge.extend(pascal(""));
        huge.extend(pascal(""));
        huge.extend(pascal(""));
        huge.extend(1u32.to_le_bytes());
        huge.extend(SECTION_MAGIC);
        huge.extend(u32::MAX.to_le_bytes());
        let mut c = Cursor {
            b: &huge,
            at: BLOB_MAGIC_LEN,
        };
        control(&mut c).unwrap();
        assert!(file_refs(&mut c).is_none());
    }

    /// `FORENSICS_BITS=<qmgr.db>`: a real BITS queue, every job and file read.
    #[test]
    #[ignore]
    fn real_bits_queue() {
        let Ok(path) = std::env::var("FORENSICS_BITS") else {
            return;
        };
        let source = Arc::new(
            crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path))
                .unwrap(),
        );
        let none = |_: &str| None;
        let input = Input {
            path: "/ProgramData/Microsoft/Network/Downloader/qmgr.db",
            source,
            sibling: &none,
        };
        let rows = read(&input).unwrap();
        eprintln!("{} rows", rows.len());
        for r in &rows {
            eprintln!("{:?} {:?}", r.title, r.data);
        }
    }
}
