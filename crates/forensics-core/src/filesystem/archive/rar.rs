//! RAR archives, versions 1.5–4.x and 5.0+ -- **listing** hand-written from
//! RARLAB's published format descriptions ("RAR 5.0 archive format"
//! technote; the classic `technote.txt` for 1.5–4.x): names (RAR 4's packed
//! Unicode names included), sizes, dates, attributes, encryption, solid and
//! split flags. **Content**: an entry stored without compression ("store")
//! reads straight from the archive; a compressed one is decoded by `rars`
//! (pure Rust, MIT/Apache-2.0, every RAR generation, PPMd and the RARVM
//! filters), vendored with a patch (`vendor/rars/NOTICE.md`) so it reads
//! the archive through the source piecemeal -- never loaded whole, whatever
//! its size. Entries are streamed out of the extraction callback by a pass
//! shared across reads ([`super::sequential`]: reading every entry in order
//! is one pass, not one per entry; solid archives decode what precedes an
//! entry, as they must). **Encrypted** entries, and archives whose headers
//! are encrypted, are opened with the case's passwords (the empty one, then
//! `crypto::document_passwords`: the trousseau, what was typed this session;
//! never guessed): the first that decodes the first encrypted entry -- its
//! CRC, or RAR 5's password check -- or parses the headers is kept for the
//! whole archive. A self-extractor (a Windows `.exe`, a Linux
//! ELF) is handled: behind its program header, the signature is looked for
//! within the first [`SFX_SEARCH`] bytes.

use std::io::{self, Write};
use std::sync::{Arc, OnceLock};

use super::sequential::{Cursor, Next, Sequential};
use super::SourceReader;
use super::{filetime_utc, fs_err, le16, le32, le64, unix_utc, ArchiveFs, Content, Item};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{FileSystem, MetadataField, TimeBasis};

const SIG4: &[u8] = b"Rar!\x1a\x07\x00";
const SIG5: &[u8] = b"Rar!\x1a\x07\x01\x00";
/// How far into a file (a self-extractor's stub) the signature is looked for.
const SFX_SEARCH: u64 = 4 * 1024 * 1024;
const MAX_ENTRIES: usize = 1_000_000;
/// A block header bigger than this is damage, not a header.
const MAX_HEADER: u64 = 2 * 1024 * 1024;

/// The archive as `rars` parsed it, once, on the first compressed read --
/// read through the source piecemeal (`rars::ArchiveReader::read_reader`,
/// the vendored patch), never loaded whole: only its headers stay in
/// memory, whatever the archive's size.
struct Decoder {
    source: Arc<dyn DataSource>,
    parsed: OnceLock<Result<Arc<rars::Archive>, String>>,
    /// The case's password that opens the archive's encrypted entries.
    // ponytail: one password an archive; per-entry passwords if one is met.
    password: OnceLock<Option<Vec<u8>>>,
}

/// Why an encrypted entry isn't read; until then, the mark that it is
/// decoded through `rars`.
const ENCRYPTED: &str = "encrypted RAR entry: no password of the case opens it";

impl Decoder {
    fn archive(&self) -> io::Result<Arc<rars::Archive>> {
        self.parsed
            .get_or_init(|| {
                rars::ArchiveReader::read_reader(self.opener(), self.source.len())
                    .map(Arc::new)
                    .map_err(|e| format!("RAR: {e}"))
            })
            .clone()
            .map_err(io::Error::other)
    }

    fn opener(&self) -> rars::ArchiveOpener {
        let source = Arc::clone(&self.source);
        Arc::new(move || {
            Ok(Box::new(SourceReader::whole(Arc::clone(&source))) as Box<dyn rars::ArchiveRead>)
        })
    }

    /// The password of the archive's encrypted entries: the first of the
    /// case's that decodes the first of them whole (its CRC checked).
    fn password(&self, archive: &rars::Archive) -> Option<&[u8]> {
        self.password
            .get_or_init(|| {
                let target = archive
                    .members()
                    .find(|m| m.meta.is_encrypted && !m.meta.is_directory)?
                    .meta
                    .name;
                super::password_candidates()
                    .into_iter()
                    .map(String::into_bytes)
                    .find(|p| {
                        let (mut seen, mut passed) = (false, false);
                        let r = archive.extract_to(Some(p), |meta| {
                            if seen {
                                // The callback of the next entry: the
                                // target was decoded and checked.
                                passed = true;
                                return Err(rars::Error::from(io::Error::other("checked")));
                            }
                            seen = meta.name == target;
                            Ok(Box::new(io::sink()) as Box<dyn Write>)
                        });
                        passed || (seen && r.is_ok())
                    })
            })
            .as_deref()
    }

    /// One extraction pass driving `cursor`: file `i` (folders not counted)
    /// is the cursor's entry `i`.
    fn pass(&self, cursor: Arc<Cursor>) {
        let archive = match self.archive() {
            Ok(a) => a,
            Err(e) => return cursor.finish(Some(e)),
        };
        let password = self.password(&archive);
        let mut seen = 0usize;
        let mut stopped = false;
        let result = archive.extract_to(password, |meta| {
            if meta.is_directory {
                return Ok(Box::new(io::sink()) as Box<dyn Write>);
            }
            let i = seen;
            seen += 1;
            match cursor.next_entry(i) {
                Next::Skip => Ok(Box::new(io::sink()) as Box<dyn Write>),
                Next::Write(w) => Ok(Box::new(w) as Box<dyn Write>),
                Next::Stop => {
                    stopped = true;
                    Err(rars::Error::from(io::Error::other("stopped")))
                }
            }
        });
        match result {
            Err(rars::Error::NeedPassword) => cursor.finish(Some(io::Error::other(ENCRYPTED))),
            Err(e) if !stopped => cursor.finish(Some(io::Error::other(format!("RAR: {e}")))),
            _ => cursor.finish(None),
        }
    }
}

/// `source` as a RAR archive, or `None` when it isn't one.
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    // The signature is searched for only behind a program (a self-extractor,
    // Windows or Linux): searched in every file, the probe read 4 MiB of each
    // archive of another kind -- a whole decoding pass over a stream.
    let start = source.read_range(0..8).map_err(ForensicsError::Io)?;
    let head = if start.starts_with(b"MZ") || start.starts_with(b"\x7fELF") {
        source
            .read_range(0..SFX_SEARCH.min(source.len()))
            .map_err(ForensicsError::Io)?
    } else {
        start
    };
    let Some(at) = head
        .windows(SIG4.len())
        .position(|w| w == SIG4 || w.starts_with(&SIG5[..7]))
    else {
        return Ok(None);
    };
    let at = at as u64;
    let rar5_format = head.get(at as usize..at as usize + 8) == Some(SIG5);
    let listed = if rar5_format {
        rar5(&source, at + SIG5.len() as u64)?
    } else {
        rar4(&source, at + SIG4.len() as u64)?
    };
    // Compressed and encrypted entries: decoded by `rars`, by their position
    // among the archive's files (folders not counted), in header order.
    let decoder = Arc::new(Decoder {
        source: Arc::clone(&source),
        parsed: OnceLock::new(),
        password: OnceLock::new(),
    });
    let mut items = match listed {
        Some(items) => items,
        None => sealed(&decoder, rar5_format)?,
    };
    let passes = Arc::new(Sequential::new(move |cursor| {
        let decoder = Arc::clone(&decoder);
        std::thread::spawn(move || decoder.pass(cursor));
    }));
    let mut k = 0usize;
    for item in &mut items {
        if item.is_dir {
            continue;
        }
        let index = k;
        k += 1;
        if let Content::Refused(why) = &item.content {
            if why.contains("listing only") || why == ENCRYPTED {
                let (passes, size, name) = (
                    Arc::clone(&passes),
                    item.size,
                    item.path
                        .rsplit(['/', '\\'])
                        .next()
                        .unwrap_or("")
                        .to_string(),
                );
                item.content = Content::Lazy(Box::new(move || {
                    let passes = Arc::clone(&passes);
                    Ok(Box::new(super::StreamSource::new(
                        move || Ok(passes.reader(index)),
                        size,
                        name.clone(),
                    )))
                }));
            }
        }
    }
    Ok(Some(Box::new(ArchiveFs::new("rar", items))))
}

/// An archive whose headers are encrypted, listed by `rars` with the first
/// of the case's passwords its headers open with (RAR 5 checks it; RAR 3's
/// headers, CRC'd, fail to parse with a wrong one).
fn sealed(decoder: &Decoder, rar5_format: bool) -> Result<Vec<Item>, ForensicsError> {
    let archive = super::password_candidates()
        .into_iter()
        .map(String::into_bytes)
        .find_map(|p| {
            let options = rars::ArchiveReadOptions::with_password(&p);
            let a = rars::ArchiveReader::read_reader_with_options(
                decoder.opener(),
                decoder.source.len(),
                options,
            )
            .ok()?;
            Some((a, p))
        });
    let Some((archive, password)) = archive else {
        return Err(fs_err(
            "RAR archive with encrypted headers: no password of the case opens it",
        ));
    };
    let items = archive
        .members()
        .take(MAX_ENTRIES)
        .map(|m| {
            let m = m.meta;
            let mut item = Item::new(
                if rar5_format {
                    m.name_lossy()
                } else {
                    unicode_name(&m.name)
                },
                m.is_directory,
                m.unpacked_size,
                if m.is_directory {
                    Content::Refused("a folder".into())
                } else if m.is_split_before || m.is_split_after {
                    Content::Refused("RAR entry continued in another volume".into())
                } else {
                    Content::Refused(ENCRYPTED.into())
                },
            );
            item.stored_size = m.packed_size;
            if rar5_format {
                item.modified = m.file_time.and_then(|t| unix_utc(t as i64));
            } else {
                item.modified = m.file_time.and_then(dos_datetime);
                item.time_basis = TimeBasis::Local;
            }
            item.attributes = vec!["encrypted"];
            if !m.is_stored {
                item.attributes.push("compressed");
            }
            item
        })
        .collect();
    let _ = decoder.parsed.set(Ok(Arc::new(archive)));
    let _ = decoder.password.set(Some(password));
    Ok(items)
}

fn refused_method(version: u32, method: u32) -> Content {
    Content::Refused(format!(
        "RAR compression (format {version}, method {method}) is not supported yet: listing only"
    ))
}

fn dos_attributes(attr: u32) -> Vec<&'static str> {
    [
        (0x01, "read-only"),
        (0x02, "hidden"),
        (0x04, "system"),
        (0x20, "archive"),
    ]
    .into_iter()
    .filter(|&(bit, _)| attr & bit != 0)
    .map(|(_, n)| n)
    .collect()
}

/// A DOS date/time (the writer's local time).
fn dos_datetime(v: u32) -> Option<String> {
    let (date, time) = ((v >> 16) as u16, v as u16);
    (date != 0).then(|| {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            1980 + (date >> 9),
            (date >> 5) & 0xF,
            date & 0x1F,
            time >> 11,
            (time >> 5) & 0x3F,
            (time & 0x1F) * 2
        )
    })
}

// --- RAR 5 -------------------------------------------------------------------

/// A RAR 5 variable-length integer at `*at` (7 bits per byte, low first).
fn vint(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *b.get(*at)?;
        *at += 1;
        v |= ((byte & 0x7f) as u64).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// The archive's entries; `None` when its headers are encrypted.
fn rar5(source: &Arc<dyn DataSource>, mut pos: u64) -> Result<Option<Vec<Item>>, ForensicsError> {
    let len = source.len();
    let mut items = Vec::new();
    let mut solid_archive = false;
    while pos + 7 <= len && items.len() < MAX_ENTRIES {
        // CRC32 (u32), then the header size (vint, at most 3 bytes).
        let pre = source
            .read_range(pos + 4..pos + 7)
            .map_err(ForensicsError::Io)?;
        let mut at = 0usize;
        let size = vint(&pre, &mut at).ok_or_else(|| fs_err("bad RAR 5 header size"))?;
        if size == 0 || size > MAX_HEADER {
            return Err(fs_err("bad RAR 5 header size"));
        }
        let start = pos + 4 + at as u64;
        let h = source
            .read_range(start..start + size)
            .map_err(ForensicsError::Io)?;
        if (h.len() as u64) < size {
            break; // truncated archive
        }
        let mut i = 0usize;
        let kind = vint(&h, &mut i).unwrap_or(0);
        let flags = vint(&h, &mut i).unwrap_or(0);
        let extra_size = if flags & 0x01 != 0 {
            vint(&h, &mut i).unwrap_or(0)
        } else {
            0
        };
        let data_size = if flags & 0x02 != 0 {
            vint(&h, &mut i).unwrap_or(0)
        } else {
            0
        };
        let data_at = start + size;
        let next = data_at.saturating_add(data_size);
        match kind {
            1 => {
                // Main header: archive flags (0x0004 solid).
                solid_archive = vint(&h, &mut i).is_some_and(|f| f & 0x04 != 0);
            }
            2 => {
                // An extra area larger than the header is damage: none read.
                let extra_at = size.checked_sub(extra_size).unwrap_or(size) as usize;
                items.push(rar5_file(
                    source,
                    &h,
                    i,
                    extra_at,
                    flags,
                    data_at,
                    data_size,
                    solid_archive,
                ));
            }
            4 => return Ok(None),
            5 => break, // end of archive
            _ => {}     // service headers (comments, quick open, ...)
        }
        if next <= pos {
            break;
        }
        pos = next;
    }
    Ok(Some(items))
}

#[allow(clippy::too_many_arguments)]
fn rar5_file(
    source: &Arc<dyn DataSource>,
    h: &[u8],
    mut i: usize,
    extra_at: usize,
    header_flags: u64,
    data_at: u64,
    data_size: u64,
    solid_archive: bool,
) -> Item {
    let file_flags = vint(h, &mut i).unwrap_or(0);
    let size = vint(h, &mut i).unwrap_or(0);
    let attributes = vint(h, &mut i).unwrap_or(0);
    let mtime = (file_flags & 0x02 != 0)
        .then(|| {
            let t = le32(h, i);
            i += 4;
            t
        })
        .flatten();
    let crc = (file_flags & 0x04 != 0)
        .then(|| {
            let c = le32(h, i);
            i += 4;
            c
        })
        .flatten();
    let compression = vint(h, &mut i).unwrap_or(0);
    let host = vint(h, &mut i).unwrap_or(0);
    let name_len = vint(h, &mut i).unwrap_or(0) as usize;
    let name = h
        .get(i..i + name_len)
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .unwrap_or_default();
    let is_dir = file_flags & 0x01 != 0;
    let version = (compression & 0x3f) as u32;
    let method = ((compression >> 7) & 0x07) as u32;
    let solid = compression & 0x40 != 0;

    let mut attrs = if host == 0 {
        dos_attributes(attributes as u32)
    } else {
        Vec::new()
    };
    let mut metadata = vec![
        MetadataField::new(
            "Compression",
            if method == 0 {
                "store".to_string()
            } else {
                format!("RAR {version} method {method}")
            },
        ),
        MetadataField::new("Created by", if host == 0 { "Windows" } else { "Unix" }),
    ];
    if host == 1 {
        metadata.push(MetadataField::new(
            "Permissions",
            format!("{:04o}", attributes & 0o7777),
        ));
    }
    if let Some(c) = crc {
        metadata.push(MetadataField::new("CRC-32", format!("{c:08x}")));
    }
    let (mut created, mut accessed) = (None, None);
    let mut modified = mtime.and_then(|t| unix_utc(t as i64));
    let mut encrypted = false;
    // Extra records: size (vint), type (vint), data.
    let mut e = extra_at;
    while e < h.len() {
        let Some(rec_size) = vint(h, &mut e) else {
            break;
        };
        let rec_end = e.saturating_add(rec_size as usize).min(h.len());
        let mut r = e;
        match vint(h, &mut r) {
            Some(1) => encrypted = true,
            Some(3) => {
                // File time: flags (0x01 Unix time_t, else FILETIME), then
                // mtime, ctime, atime as flagged.
                let tf = vint(h, &mut r).unwrap_or(0);
                let mut take = |present: bool| -> Option<String> {
                    if !present {
                        return None;
                    }
                    if tf & 0x01 != 0 {
                        let t = le32(h, r)?;
                        r += 4;
                        unix_utc(t as i64)
                    } else {
                        let t = le64(h, r)?;
                        r += 8;
                        filetime_utc(t)
                    }
                };
                if let Some(m) = take(tf & 0x02 != 0) {
                    modified = Some(m);
                }
                created = take(tf & 0x04 != 0);
                accessed = take(tf & 0x08 != 0);
            }
            Some(5) => {
                attrs.push("symlink");
                let _kind = vint(h, &mut r);
                let _flags = vint(h, &mut r);
                if let Some(n) = vint(h, &mut r) {
                    if let Some(t) = h.get(r..r + n as usize) {
                        metadata.push(MetadataField::new(
                            "Link target",
                            String::from_utf8_lossy(t),
                        ));
                    }
                }
            }
            _ => {}
        }
        e = rec_end;
    }
    let split = header_flags & (0x08 | 0x10) != 0;
    if method != 0 {
        attrs.push("compressed");
    }
    if encrypted {
        attrs.push("encrypted");
    }
    if solid || solid_archive {
        metadata.push(MetadataField::new("Solid", "yes"));
    }
    if split {
        attrs.push("split");
    }
    let content = if is_dir {
        Content::Refused("a folder".into())
    } else if split {
        Content::Refused("RAR entry continued in another volume".into())
    } else if encrypted {
        Content::Refused(ENCRYPTED.into())
    } else if method == 0 {
        Content::Range(Arc::clone(source), data_at, data_size.min(size))
    } else {
        refused_method(5, method)
    };
    Item {
        path: name,
        is_dir,
        size,
        stored_size: data_size,
        created,
        modified,
        accessed,
        time_basis: TimeBasis::Utc,
        attributes: attrs,
        metadata,
        content,
        raw: None,
    }
}

// --- RAR 1.5–4.x -----------------------------------------------------------

/// The archive's entries; `None` when its headers are encrypted.
fn rar4(source: &Arc<dyn DataSource>, mut pos: u64) -> Result<Option<Vec<Item>>, ForensicsError> {
    let len = source.len();
    let mut items = Vec::new();
    while pos + 7 <= len && items.len() < MAX_ENTRIES {
        let base = source
            .read_range(pos..pos + 7)
            .map_err(ForensicsError::Io)?;
        let kind = base[2];
        let flags = le16(&base, 3).unwrap_or(0);
        let head_size = le16(&base, 5).unwrap_or(0) as u64;
        if head_size < 7 {
            return Err(fs_err("bad RAR header size"));
        }
        let h = source
            .read_range(pos..pos + head_size)
            .map_err(ForensicsError::Io)?;
        if (h.len() as u64) < head_size {
            break;
        }
        let add_size = if flags & 0x8000 != 0 {
            le32(&h, 7).unwrap_or(0) as u64
        } else {
            0
        };
        match kind {
            0x73 if flags & 0x0080 != 0 => return Ok(None),
            0x74 => items.push(rar4_file(source, &h, flags, pos + head_size)),
            0x7b => break, // end of archive
            _ => {}
        }
        let next = pos + head_size + add_size;
        if next <= pos {
            break;
        }
        pos = next;
    }
    Ok(Some(items))
}

fn rar4_file(source: &Arc<dyn DataSource>, h: &[u8], flags: u16, data_at: u64) -> Item {
    let mut pack = le32(h, 7).unwrap_or(0) as u64;
    let mut size = le32(h, 11).unwrap_or(0) as u64;
    let host = h.get(15).copied().unwrap_or(0);
    let crc = le32(h, 16).unwrap_or(0);
    let ftime = le32(h, 20).unwrap_or(0);
    let version = h.get(24).copied().unwrap_or(0);
    let method = h.get(25).copied().unwrap_or(0x30);
    let name_len = le16(h, 26).unwrap_or(0) as usize;
    let attr = le32(h, 28).unwrap_or(0);
    let mut at = 32usize;
    if flags & 0x0100 != 0 {
        pack |= (le32(h, at).unwrap_or(0) as u64) << 32;
        size |= (le32(h, at + 4).unwrap_or(0) as u64) << 32;
        at += 8;
    }
    let raw_name = h.get(at..at + name_len).unwrap_or(&[]);
    let name = if flags & 0x0200 != 0 {
        unicode_name(raw_name)
    } else {
        raw_name.iter().map(|&b| b as char).collect()
    };
    let is_dir = flags & 0x00e0 == 0x00e0;
    let encrypted = flags & 0x0004 != 0;
    let split = flags & 0x0003 != 0;
    let mut attributes = if host == 0 || host == 2 {
        dos_attributes(attr)
    } else {
        Vec::new()
    };
    if method != 0x30 {
        attributes.push("compressed");
    }
    if encrypted {
        attributes.push("encrypted");
    }
    if split {
        attributes.push("split");
    }
    let mut metadata = vec![
        MetadataField::new(
            "Compression",
            if method == 0x30 {
                "store".to_string()
            } else {
                format!(
                    "RAR {}.{} method {}",
                    version / 10,
                    version % 10,
                    method.wrapping_sub(0x30)
                )
            },
        ),
        MetadataField::new("CRC-32", format!("{crc:08x}")),
        MetadataField::new(
            "Created by",
            match host {
                0 => "MS-DOS",
                1 => "OS/2",
                2 => "Windows",
                3 => "Unix",
                4 => "Mac OS",
                _ => "other",
            },
        ),
    ];
    if host == 3 {
        metadata.push(MetadataField::new(
            "Permissions",
            format!("{:04o}", attr & 0o7777),
        ));
    }
    if flags & 0x0010 != 0 {
        metadata.push(MetadataField::new("Solid", "yes"));
    }
    let content = if is_dir {
        Content::Refused("a folder".into())
    } else if split {
        Content::Refused("RAR entry continued in another volume".into())
    } else if encrypted {
        Content::Refused(ENCRYPTED.into())
    } else if method == 0x30 {
        Content::Range(Arc::clone(source), data_at, pack.min(size))
    } else {
        refused_method(4, method.wrapping_sub(0x30) as u32)
    };
    Item {
        path: name,
        is_dir,
        size,
        stored_size: pack,
        created: None,
        modified: dos_datetime(ftime),
        accessed: None,
        // DOS date: the writer's local time.
        time_basis: TimeBasis::Local,
        attributes,
        metadata,
        content,
        raw: None,
    }
}

/// RAR 1.5–4.x Unicode file name: the field holds an 8-bit name, a NUL,
/// then a compact encoding of the Unicode name against it (a high-byte
/// value, then 2-bit opcodes: a low byte alone, low byte + high byte, a full
/// 16-bit unit, or a run copied from the 8-bit name with a correction).
fn unicode_name(raw: &[u8]) -> String {
    let Some(nul) = raw.iter().position(|&b| b == 0) else {
        return String::from_utf8_lossy(raw).into_owned();
    };
    let (ascii, enc) = (&raw[..nul], &raw[nul + 1..]);
    if enc.is_empty() {
        return String::from_utf8_lossy(ascii).into_owned();
    }
    let mut out: Vec<u16> = Vec::new();
    let high = enc[0] as u16;
    let mut i = 1usize;
    let (mut flags, mut flag_bits) = (0u8, 0u32);
    while i < enc.len() && out.len() < 1024 {
        if flag_bits == 0 {
            flags = enc[i];
            i += 1;
            flag_bits = 8;
        }
        flag_bits -= 2;
        match (flags >> flag_bits) & 3 {
            0 => {
                let Some(&b) = enc.get(i) else { break };
                i += 1;
                out.push(b as u16);
            }
            1 => {
                let Some(&b) = enc.get(i) else { break };
                i += 1;
                out.push(b as u16 | (high << 8));
            }
            2 => {
                let (Some(&lo), Some(&hi)) = (enc.get(i), enc.get(i + 1)) else {
                    break;
                };
                i += 2;
                out.push(lo as u16 | ((hi as u16) << 8));
            }
            _ => {
                let Some(&len) = enc.get(i) else { break };
                i += 1;
                if len & 0x80 != 0 {
                    let Some(&correction) = enc.get(i) else { break };
                    i += 1;
                    for _ in 0..(len & 0x7f) + 2 {
                        let Some(&a) = ascii.get(out.len()) else {
                            break;
                        };
                        out.push((a.wrapping_add(correction) as u16) | (high << 8));
                    }
                } else {
                    for _ in 0..len + 2 {
                        let Some(&a) = ascii.get(out.len()) else {
                            break;
                        };
                        out.push(a as u16);
                    }
                }
            }
        }
    }
    String::from_utf16_lossy(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filesystem::archive::zip::tests::source;

    #[test]
    fn rar5_variable_integers_decode() {
        let mut at = 0;
        assert_eq!(vint(&[0x05], &mut at), Some(5));
        let mut at = 0;
        assert_eq!(vint(&[0x80 | 0x01, 0x01], &mut at), Some(129));
        assert_eq!(at, 2);
        let mut at = 0;
        assert_eq!(vint(&[0xff; 12], &mut at), None);
    }

    #[test]
    fn rar4_unicode_names_decode() {
        // "été.txt": 8-bit "?t?.txt", then high byte 0x00 and opcodes.
        // Built per the encoding: full units (op 2) for é, a copied run
        // (op 3, len 0 → 2 chars) for "t", ... keep it simple: all op 2.
        let mut raw = b"?t?.txt\0".to_vec();
        raw.push(0x00); // high byte
        let units: Vec<u16> = "été.txt".encode_utf16().collect();
        for chunk in units.chunks(4) {
            let mut flag = 0u8;
            for k in 0..chunk.len() {
                flag |= 2 << (6 - 2 * k);
            }
            raw.push(flag);
            for u in chunk {
                raw.extend(u.to_le_bytes());
            }
        }
        assert_eq!(unicode_name(&raw), "été.txt");
    }

    /// Encrypted entries, and encrypted headers, of RAR 5 and RAR 3: closed
    /// without a password of the case, opened by the right one among others.
    #[test]
    fn encrypted_archives_open_with_a_password_of_the_case() {
        let _guard = crate::crypto::document_passwords::test_guard();
        let text = "Le texte chiffré de la preuve.\n".repeat(50);
        let readable = |fs: &dyn FileSystem, path: &str| {
            fs.open_file(path)
                .ok()
                .and_then(|s| s.read_range(0..s.len()).ok())
        };
        for version in [rars::ArchiveVersion::Rar50, rars::ArchiveVersion::Rar30] {
            for headers in [false, true] {
                let mut b = rars::Builder::new(version)
                    .password(Some(b"motdepasse".to_vec()))
                    .header_encryption(headers);
                for name in ["a.txt", "secret.txt"] {
                    b.add_bytes(name.into(), text.clone().into_bytes(), None, None)
                        .unwrap();
                }
                let bytes = b.to_bytes().unwrap();
                let case = format!("{version:?}, headers {headers}");
                crate::crypto::document_passwords::set(Vec::new());
                match open(source(bytes.clone(), "s.rar")) {
                    Ok(Some(fs)) => {
                        assert!(!headers, "{case}");
                        assert!(readable(fs.as_ref(), "/secret.txt").is_none(), "{case}");
                    }
                    Err(e) => assert!(
                        headers && e.to_string().contains("no password of the case"),
                        "{case}: {e}"
                    ),
                    Ok(None) => panic!("a RAR"),
                }
                crate::crypto::document_passwords::set(vec!["autre".into(), "motdepasse".into()]);
                let fs = open(source(bytes, "s.rar")).unwrap().unwrap();
                for name in ["/a.txt", "/secret.txt"] {
                    assert_eq!(
                        readable(fs.as_ref(), name).as_deref(),
                        Some(text.as_bytes()),
                        "{case} {name}"
                    );
                }
            }
        }
        crate::crypto::document_passwords::set(Vec::new());
    }

    #[test]
    fn anything_else_is_not_a_rar() {
        assert!(open(source(b"not a rar".to_vec(), "x.rar"))
            .unwrap()
            .is_none());
    }
}
