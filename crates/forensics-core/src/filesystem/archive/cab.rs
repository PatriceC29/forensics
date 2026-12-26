//! Microsoft Cabinet (`.cab`) files -- hand-written from the Cabinet File
//! Format specification (MS-CAB): a header, *folders* (a run of compressed
//! data blocks, decompressed as one continuous stream) and *files* (slices
//! of one folder's stream).
//!
//! Folder methods: **none**, **MSZIP** (each block a deflate stream that
//! continues the previous block's 32 KiB history -- fed to `flate2` as an
//! uncompressed deflate block placed first, so the history is in the
//! window), **LZX** (`lzxd`'s design, written for exactly this: 32 KiB
//! frames, CAB's window sizes and E8 translation -- through this crate's
//! vendored copy, `crate::filesystem::lzx`, which fixes an upstream E8 bug).
//! Quantum is listed and
//! refused. A folder is decoded sequentially ([`super::StreamSource`]),
//! shared by its files, so reading them in order costs one pass. Files
//! continued from or into another cabinet of a set are refused.

use std::io::{self, Read};
use std::sync::Arc;

use super::{fs_err, le16, le32, ArchiveFs, Content, Item, StreamSource};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{FileSystem, MetadataField, RunFileSource, TimeBasis};

const MAGIC: &[u8] = b"MSCF";
const MAX_FILES: usize = 1_000_000;
const MAX_FOLDERS: usize = 65_535;
const BLOCK_MAX: usize = 32 * 1024;

/// A folder's data blocks: (offset of the compressed bytes, their length,
/// uncompressed length).
struct Folder {
    method: u16,
    blocks: Vec<(u64, u16, u16)>,
    size: u64,
    /// The compressed bytes of all its blocks.
    stored: u64,
}

/// `source` as a cabinet, or `None` when it isn't one.
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let h = source.read_range(0..60).map_err(ForensicsError::Io)?;
    if h.get(0..4) != Some(MAGIC) || h.len() < 36 || le32(&h, 4) != Some(0) {
        return Ok(None);
    }
    let files_at = le32(&h, 16).unwrap_or(0) as u64;
    let n_folders = le16(&h, 26).unwrap_or(0) as usize;
    let n_files = le16(&h, 28).unwrap_or(0) as usize;
    let flags = le16(&h, 30).unwrap_or(0);
    let mut at = 36u64;
    let (mut folder_reserve, mut data_reserve) = (0u64, 0u64);
    if flags & 0x0004 != 0 {
        let r = source.read_range(36..40).map_err(ForensicsError::Io)?;
        let header_reserve = le16(&r, 0).unwrap_or(0) as u64;
        folder_reserve = r.get(2).copied().unwrap_or(0) as u64;
        data_reserve = r.get(3).copied().unwrap_or(0) as u64;
        at = 40 + header_reserve;
    }
    // Previous/next cabinet names (NUL-terminated, twice each when present).
    let skip_strings = |at: &mut u64, count: usize| -> Result<(), ForensicsError> {
        for _ in 0..count {
            let s = source
                .read_range(*at..*at + 512)
                .map_err(ForensicsError::Io)?;
            let end = s
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| fs_err("bad CAB header"))?;
            *at += end as u64 + 1;
        }
        Ok(())
    };
    if flags & 0x0001 != 0 {
        skip_strings(&mut at, 2)?;
    }
    if flags & 0x0002 != 0 {
        skip_strings(&mut at, 2)?;
    }
    if n_folders > MAX_FOLDERS || n_files > MAX_FILES {
        return Err(fs_err("CAB header counts out of range"));
    }

    let mut folders = Vec::with_capacity(n_folders);
    // Block descriptors, all folders together: a cabinet's blocks follow one
    // another in the file, so there cannot be more than its bytes allow --
    // 65 535 folders naming the same 65 535 blocks are not 4 billion.
    let max_blocks = source.len() / 8 + 1;
    let mut all_blocks = 0u64;
    for _ in 0..n_folders {
        let f = source.read_range(at..at + 8).map_err(ForensicsError::Io)?;
        at += 8 + folder_reserve;
        let first = le32(&f, 0).unwrap_or(0) as u64;
        let count = le16(&f, 4).unwrap_or(0) as usize;
        let method = le16(&f, 6).unwrap_or(0);
        let mut blocks = Vec::with_capacity(count.min(1 << 20));
        let mut pos = first;
        let mut size = 0u64;
        let mut stored = 0u64;
        for _ in 0..count {
            all_blocks += 1;
            if all_blocks > max_blocks {
                return Err(fs_err("CAB blocks out of range (folders share them)"));
            }
            let b = source
                .read_range(pos..pos + 8)
                .map_err(ForensicsError::Io)?;
            if b.len() < 8 {
                break;
            }
            let (c, u) = (le16(&b, 4).unwrap_or(0), le16(&b, 6).unwrap_or(0));
            let data = pos + 8 + data_reserve;
            blocks.push((data, c, u));
            size += u as u64;
            stored += c as u64;
            pos = data + c as u64;
        }
        folders.push(Arc::new(Folder {
            method,
            blocks,
            size,
            stored,
        }));
    }
    // One shared decompressed stream per folder.
    let streams: Vec<Arc<dyn DataSource>> = folders
        .iter()
        .map(|f| folder_stream(Arc::clone(&source), Arc::clone(f)))
        .collect();

    let mut items = Vec::with_capacity(n_files);
    let mut at = files_at;
    for _ in 0..n_files {
        let f = source
            .read_range(at..at + 16 + 512)
            .map_err(ForensicsError::Io)?;
        if f.len() < 17 {
            break;
        }
        let size = le32(&f, 0).unwrap_or(0) as u64;
        let offset = le32(&f, 4).unwrap_or(0) as u64;
        let folder = le16(&f, 8).unwrap_or(0);
        let (date, time, attr) = (
            le16(&f, 10).unwrap_or(0),
            le16(&f, 12).unwrap_or(0),
            le16(&f, 14).unwrap_or(0),
        );
        let end = f[16..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| fs_err("bad CAB file name"))?;
        let raw = &f[16..16 + end];
        at += 16 + end as u64 + 1;
        // 0x80: the name is UTF-8; otherwise the writer's code page.
        let name = if attr & 0x80 != 0 || raw.is_ascii() {
            String::from_utf8_lossy(raw).into_owned()
        } else {
            raw.iter().map(|&b| b as char).collect()
        };
        let mut attributes: Vec<&'static str> = [
            (0x01, "read-only"),
            (0x02, "hidden"),
            (0x04, "system"),
            (0x20, "archive"),
        ]
        .into_iter()
        .filter(|&(bit, _)| attr & bit != 0)
        .map(|(_, n)| n)
        .collect();
        let content = match folder {
            0xFFFD..=0xFFFF => {
                attributes.push("split");
                Content::Refused("CAB file continued in another cabinet of the set".into())
            }
            i => match (folders.get(i as usize), streams.get(i as usize)) {
                (Some(fo), Some(st)) => match fo.method & 0x0f {
                    0..=1 | 3 => {
                        if fo.method & 0x0f != 0 {
                            attributes.push("compressed");
                        }
                        let (st, name) = (Arc::clone(st), name.clone());
                        Content::Lazy(Box::new(move || {
                            Ok(Box::new(RunFileSource::new(
                                Arc::clone(&st),
                                vec![(offset, size)],
                                size,
                                name.clone(),
                                None,
                                None,
                                None,
                            )))
                        }))
                    }
                    m => Content::Refused(format!(
                        "CAB compression {} is not supported",
                        method_name(m)
                    )),
                },
                _ => Content::Refused("CAB file in a folder that doesn't exist".into()),
            },
        };
        let method = folders
            .get(folder as usize)
            .map_or_else(|| "-".to_string(), |f| method_name(f.method & 0x0f));
        items.push(Item {
            path: name,
            is_dir: false,
            size,
            // A cabinet compresses a folder as a whole: a file's share of it,
            // so a folder of zeros shows its ratio like a ZIP entry does.
            stored_size: folders.get(folder as usize).map_or(size, |fo| {
                if fo.method & 0x0f == 0 || fo.size == 0 {
                    size
                } else {
                    ((size as u128 * fo.stored as u128) / fo.size as u128).max(1) as u64
                }
            }),
            created: None,
            modified: dos_datetime(date, time),
            accessed: None,
            // DOS date: the writer's local time.
            time_basis: TimeBasis::Local,
            attributes,
            metadata: vec![
                MetadataField::new("Compression", method),
                MetadataField::new("Folder", folder.to_string()),
            ],
            content,
            raw: None,
        });
    }
    Ok(Some(Box::new(ArchiveFs::new("cab", items))))
}

fn method_name(m: u16) -> String {
    match m {
        0 => "none".into(),
        1 => "MSZIP".into(),
        2 => "Quantum".into(),
        3 => "LZX".into(),
        m => format!("method {m}"),
    }
}

fn dos_datetime(date: u16, time: u16) -> Option<String> {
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

fn folder_stream(source: Arc<dyn DataSource>, folder: Arc<Folder>) -> Arc<dyn DataSource> {
    let size = folder.size;
    Arc::new(StreamSource::new(
        move || {
            Ok(Box::new(FolderReader {
                source: Arc::clone(&source),
                folder: Arc::clone(&folder),
                next: 0,
                history: Vec::new(),
                lzx: None,
                out: Vec::new(),
                at: 0,
            }) as Box<dyn Read + Send>)
        },
        size,
        "CAB folder".into(),
    ))
}

/// A folder's blocks decoded one after the other.
struct FolderReader {
    source: Arc<dyn DataSource>,
    folder: Arc<Folder>,
    next: usize,
    /// MSZIP: the last 32 KiB produced (the next block's dictionary).
    history: Vec<u8>,
    lzx: Option<crate::filesystem::lzx::Lzxd>,
    out: Vec<u8>,
    at: usize,
}

impl FolderReader {
    fn decode_next(&mut self) -> io::Result<bool> {
        let Some(&(data, clen, ulen)) = self.folder.blocks.get(self.next) else {
            return Ok(false);
        };
        self.next += 1;
        let input = self.source.read_range(data..data + clen as u64)?;
        let ulen = ulen as usize;
        self.out = match self.folder.method & 0x0f {
            0 => input,
            1 => {
                let body = input.strip_prefix(b"CK").ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "MSZIP block without CK")
                })?;
                // The previous block's tail as stored deflate blocks, then
                // this block's own data: one valid deflate stream whose
                // first bytes out are the history.
                let mut stream = Vec::with_capacity(self.history.len() + 5 + body.len());
                for chunk in self.history.chunks(65_535) {
                    stream.push(0x00); // BFINAL=0, BTYPE=00 (stored)
                    stream.extend((chunk.len() as u16).to_le_bytes());
                    stream.extend((!(chunk.len() as u16)).to_le_bytes());
                    stream.extend(chunk);
                }
                stream.extend(body);
                let mut all = Vec::with_capacity(self.history.len() + ulen);
                flate2::read::DeflateDecoder::new(&stream[..])
                    .take((self.history.len() + ulen) as u64)
                    .read_to_end(&mut all)?;
                all.split_off(self.history.len().min(all.len()))
            }
            3 => {
                let bits = ((self.folder.method >> 8) & 0x1f) as u32;
                let lzx = match &mut self.lzx {
                    Some(l) => l,
                    None => self
                        .lzx
                        .insert(crate::filesystem::lzx::Lzxd::new_cab(window(bits)?)),
                };
                lzx.decompress_next(&input, ulen)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("LZX: {e:?}")))?
                    .to_vec()
            }
            _ => return Err(io::Error::other("unsupported CAB compression")),
        };
        if self.out.len() > BLOCK_MAX {
            self.out.truncate(BLOCK_MAX);
        }
        self.history.extend_from_slice(&self.out);
        if self.history.len() > BLOCK_MAX {
            self.history.drain(..self.history.len() - BLOCK_MAX);
        }
        self.at = 0;
        Ok(true)
    }
}

fn window(bits: u32) -> io::Result<crate::filesystem::lzx::WindowSize> {
    use crate::filesystem::lzx::WindowSize::*;
    Ok(match bits {
        15 => KB32,
        16 => KB64,
        17 => KB128,
        18 => KB256,
        19 => KB512,
        20 => MB1,
        21 => MB2,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad LZX window size",
            ))
        }
    })
}

impl Read for FolderReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at >= self.out.len() {
            if !self.decode_next()? {
                return Ok(0);
            }
        }
        let n = buf.len().min(self.out.len() - self.at);
        buf[..n].copy_from_slice(&self.out[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}
