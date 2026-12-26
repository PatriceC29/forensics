//! LHA/LZH archives -- hand-written: headers of levels 0, 1, 2 and 3 (with
//! their extended headers: file and folder names, MS-DOS attributes,
//! Windows timestamps, Unix permissions and time), and the methods
//! `-lh0-`/`-lz4-` (stored) and `-lh4-` .. `-lh7-` (one algorithm with a
//! growing dictionary: LZSS with static Huffman codes per block -- Haruhiko
//! Okumura's public-domain `ar002` design, which LHa itself uses). The older
//! `-lh1-`/`-lh2-`/`-lh3-` and LArc methods are listed and refused.

use std::io::{self, Read};
use std::sync::Arc;

use super::{
    filetime_utc, le16, le32, le64, unix_utc, ArchiveFs, Content, Item, SourceReader, StreamSource,
};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{FileSystem, MetadataField, TimeBasis};

const MAX_MEMBERS: usize = 1_000_000;

/// `source` as an LHA archive, or `None` when it isn't one.
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let first = source.read_range(0..32).map_err(ForensicsError::Io)?;
    if !looks_like_header(&first) {
        return Ok(None);
    }
    let len = source.len();
    let mut items = Vec::new();
    let mut pos = 0u64;
    while pos < len && items.len() < MAX_MEMBERS {
        let h = source
            .read_range(pos..pos + 4096)
            .map_err(ForensicsError::Io)?;
        if h.first().is_none_or(|&b| b == 0) || !looks_like_header(&h) {
            break; // end marker (a 0 byte) or trailing data
        }
        let Some((item, next)) = member(&source, &h, pos) else {
            if items.is_empty() {
                return Ok(None);
            }
            break;
        };
        items.push(item);
        if next <= pos {
            break;
        }
        pos = next;
    }
    Ok(Some(Box::new(ArchiveFs::new("lzh", items))))
}

/// `-l??-` at offset 2: a method id.
fn looks_like_header(h: &[u8]) -> bool {
    h.len() >= 22 && h[2] == b'-' && h[3] == b'l' && h[6] == b'-' && h[20] <= 3
}

/// What a member's extended headers say.
#[derive(Default)]
struct Ext {
    name: Option<String>,
    dir: Option<String>,
    attributes: Vec<&'static str>,
    created: Option<String>,
    modified: Option<String>,
    accessed: Option<String>,
    unix_mtime: Option<String>,
    mode: Option<u16>,
}

/// The extended headers starting at `at`, the first `first` bytes long,
/// each ending with the next one's size (`word` bytes). Where they end.
fn read_ext(
    source: &Arc<dyn DataSource>,
    mut at: u64,
    mut next: u64,
    word: u64,
    x: &mut Ext,
) -> Option<u64> {
    let mut total = 0u64;
    while next > 0 {
        if next < word + 1 || total > 1 << 20 {
            return None;
        }
        let e = source.read_range(at..at + next).ok()?;
        if (e.len() as u64) < next {
            return None;
        }
        let body = &e[1..(next - word) as usize];
        match e[0] {
            0x01 => x.name = Some(decode_name(body)),
            0x02 => {
                x.dir = Some(
                    body.split(|&b| b == 0xff)
                        .filter(|s| !s.is_empty())
                        .map(decode_name)
                        .collect::<Vec<_>>()
                        .join("/"),
                )
            }
            0x40 => x.attributes = dos_attributes(body.first().copied().unwrap_or(0)),
            0x41 => {
                x.created = le64(body, 0).and_then(filetime_utc);
                x.modified = le64(body, 8).and_then(filetime_utc);
                x.accessed = le64(body, 16).and_then(filetime_utc);
            }
            // UTF-16LE name and folder (the folder's parts split by 0xFFFF).
            0x44 => x.name = Some(utf16(body)),
            0x45 => {
                let units: Vec<u16> = body
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                x.dir = Some(
                    units
                        .split(|&u| u == 0xffff)
                        .filter(|p| !p.is_empty())
                        .map(String::from_utf16_lossy)
                        .collect::<Vec<_>>()
                        .join("/"),
                )
            }
            0x50 => x.mode = le16(body, 0),
            0x54 => x.unix_mtime = le32(body, 0).and_then(|t| unix_utc(t as i64)),
            _ => {}
        }
        total += next;
        at += next;
        next = if word == 2 {
            le16(&e, (next - 2) as usize)? as u64
        } else {
            le32(&e, (next - 4) as usize)? as u64
        };
    }
    Some(at)
}

fn dos_attributes(a: u8) -> Vec<&'static str> {
    [
        (0x01, "read-only"),
        (0x02, "hidden"),
        (0x04, "system"),
        (0x20, "archive"),
    ]
    .into_iter()
    .filter(|&(bit, _)| a & bit != 0)
    .map(|(_, n)| n)
    .collect()
}

/// One member at `pos` (`h` its first bytes): the item and where the next
/// header starts.
fn member(source: &Arc<dyn DataSource>, h: &[u8], pos: u64) -> Option<(Item, u64)> {
    let method = String::from_utf8_lossy(&h[2..7]).into_owned();
    let mut packed = le32(h, 7)? as u64;
    let size = le32(h, 11)? as u64;
    let level = h[20];
    let mut x = Ext::default();
    let mut base_name = String::new();
    let mut basis = TimeBasis::Utc;
    let base_time;
    let data_at = match level {
        0 | 1 => {
            let hsize = h[0] as u64 + 2;
            let name_len = h[21] as usize;
            base_name = h.get(22..22 + name_len).map(decode_name)?;
            base_time = dos_datetime(le32(h, 15)?);
            basis = TimeBasis::Local;
            x.attributes = dos_attributes(h[19]);
            if level == 0 {
                pos + hsize
            } else {
                // Level 1: the base header ends with the first extended
                // header's size; their sizes count in `packed`.
                let first = le16(h, hsize as usize - 2)? as u64;
                let end = read_ext(source, pos + hsize, first, 2, &mut x)?;
                packed = packed.checked_sub(end - (pos + hsize))?;
                end
            }
        }
        2 => {
            base_time = le32(h, 15).and_then(|t| unix_utc(t as i64));
            read_ext(source, pos + 26, le16(h, 24)? as u64, 2, &mut x)?;
            pos + le16(h, 0)? as u64
        }
        3 => {
            base_time = le32(h, 15).and_then(|t| unix_utc(t as i64));
            read_ext(source, pos + 32, le32(h, 28)? as u64, 4, &mut x)?;
            pos + le32(h, 24)? as u64
        }
        _ => return None,
    };
    let name = x.name.take().unwrap_or(base_name).replace('\\', "/");
    let path = match x.dir.take() {
        Some(d) if !d.is_empty() => format!("{d}/{name}"),
        _ => name,
    };
    // Windows timestamps beat a Unix one, which beats the base header's.
    let modified = if x.modified.is_some() {
        basis = TimeBasis::Utc;
        x.modified.take()
    } else if x.unix_mtime.is_some() {
        basis = TimeBasis::Utc;
        x.unix_mtime.take()
    } else {
        base_time
    };
    let mut attributes = std::mem::take(&mut x.attributes);
    let mut metadata = vec![MetadataField::new("Compression", method.clone())];
    if let Some(m) = x.mode {
        metadata.push(MetadataField::new(
            "Permissions",
            format!("{:04o}", m & 0o7777),
        ));
    }
    let is_dir = method == "-lhd-";
    // (dictionary bits, position table size, its bit width)
    let lh = match method.as_str() {
        "-lh4-" => Some((12, 14, 4)),
        "-lh5-" => Some((13, 14, 4)),
        "-lh6-" => Some((15, 16, 5)),
        "-lh7-" => Some((16, 17, 5)),
        _ => None,
    };
    let content = match (method.as_str(), lh) {
        _ if is_dir => Content::Refused("a folder".into()),
        ("-lh0-" | "-lz4-", _) => Content::Range(Arc::clone(source), data_at, packed.min(size)),
        (_, Some((bits, np, pbit))) => {
            attributes.push("compressed");
            let source = Arc::clone(source);
            let name = path.rsplit('/').next().unwrap_or("").to_string();
            Content::Lazy(Box::new(move || {
                let source = Arc::clone(&source);
                Ok(Box::new(StreamSource::new(
                    move || {
                        let input = SourceReader {
                            source: Arc::clone(&source),
                            pos: data_at,
                            end: data_at + packed,
                        };
                        Ok(Box::new(Lh::new(input, bits, np, pbit, size)) as Box<dyn Read + Send>)
                    },
                    size,
                    name.clone(),
                )))
            }))
        }
        (m, _) => Content::Refused(format!("LHA method {m} is not supported")),
    };
    let next = data_at.checked_add(packed)?;
    Some((
        Item {
            path,
            is_dir,
            size: if is_dir { 0 } else { size },
            stored_size: packed,
            created: x.created,
            modified,
            accessed: x.accessed,
            time_basis: basis,
            attributes,
            metadata,
            content,
            raw: None,
        },
        next,
    ))
}

/// An 8-bit name: UTF-8 when it is, else Shift-JIS when it decodes cleanly
/// (LHA's de facto default -- the format is Japanese), else Latin-1.
fn decode_name(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    let (s, _, errors) = encoding_rs::SHIFT_JIS.decode(raw);
    if !errors {
        return s.into_owned();
    }
    raw.iter().map(|&b| b as char).collect()
}

fn utf16(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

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

// --- -lh4- .. -lh7- -----------------------------------------------------------

const NC: usize = 510; // 256 literals + 254 match lengths
const NT: usize = 19;
const TBIT: u32 = 5;
const CBIT: u32 = 9;

/// A canonical Huffman code from code lengths (codes assigned by length,
/// then symbol -- what LHa's `make_table` builds), decoded bit by bit.
/// `single`: a table where every code is one symbol, read with no bits.
struct Huff {
    single: Option<u16>,
    /// Per length: how many codes, and the symbols in code order.
    count: [u16; 17],
    symbols: Vec<u16>,
}

impl Huff {
    fn single(sym: u16) -> Self {
        Self {
            single: Some(sym),
            count: [0; 17],
            symbols: Vec::new(),
        }
    }

    fn new(lens: &[u8]) -> io::Result<Self> {
        let mut count = [0u16; 17];
        for &l in lens {
            if l > 16 {
                return Err(bad("bad LHA code length"));
            }
            count[l as usize] += 1;
        }
        count[0] = 0;
        let mut symbols = Vec::with_capacity(lens.len());
        for l in 1..=16 {
            for (s, &len) in lens.iter().enumerate() {
                if len as usize == l {
                    symbols.push(s as u16);
                }
            }
        }
        Ok(Self {
            single: None,
            count,
            symbols,
        })
    }

    fn decode<R: Read>(&self, bits: &mut Bits<R>) -> io::Result<u16> {
        if let Some(s) = self.single {
            return Ok(s);
        }
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=16 {
            code |= bits.get(1)? as i32;
            let count = self.count[len] as i32;
            if code - first < count {
                return self
                    .symbols
                    .get((index + code - first) as usize)
                    .copied()
                    .ok_or_else(|| bad("bad LHA code"));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(bad("bad LHA code"))
    }
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

/// MSB-first bit reader; past the end it reads zeros (LHa pads blocks).
struct Bits<R: Read> {
    input: R,
    buf: u64,
    n: u32,
}

impl<R: Read> Bits<R> {
    fn get(&mut self, k: u32) -> io::Result<u32> {
        if k == 0 {
            return Ok(0);
        }
        while self.n < k {
            let mut b = [0u8; 1];
            let byte = if self.input.read(&mut b)? == 0 {
                0
            } else {
                b[0]
            };
            self.buf = (self.buf << 8) | byte as u64;
            self.n += 8;
        }
        self.n -= k;
        Ok(((self.buf >> self.n) & ((1u64 << k) - 1)) as u32)
    }
}

struct Lh<R: Read> {
    bits: Bits<R>,
    np: usize,
    pbit: u32,
    window: Vec<u8>,
    pos: usize,
    remaining: u64,
    block: u32,
    c: Option<Huff>,
    p: Option<Huff>,
    /// A match still being copied: (distance back, bytes left).
    copy: Option<(usize, usize)>,
}

impl<R: Read> Lh<R> {
    fn new(input: R, dict_bits: u32, np: usize, pbit: u32, size: u64) -> Self {
        Self {
            bits: Bits {
                input,
                buf: 0,
                n: 0,
            },
            np,
            pbit,
            window: vec![0; 1 << dict_bits],
            pos: 0,
            remaining: size,
            block: 0,
            c: None,
            p: None,
            copy: None,
        }
    }

    /// A pre-tree or position table: `nn` lengths, `nbit`-bit count;
    /// `special`: after this many, a 2-bit run of zeros.
    fn read_pt(
        &mut self,
        nn: usize,
        nbit: u32,
        special: Option<usize>,
    ) -> io::Result<(Huff, Vec<u8>)> {
        let n = self.bits.get(nbit)? as usize;
        if n == 0 {
            let c = self.bits.get(nbit)? as u16;
            return Ok((Huff::single(c), vec![0; nn]));
        }
        if n > nn {
            return Err(bad("bad LHA table"));
        }
        let mut lens = vec![0u8; nn];
        let mut i = 0usize;
        while i < n {
            let mut c = self.bits.get(3)?;
            if c == 7 {
                while self.bits.get(1)? == 1 {
                    c += 1;
                    if c > 16 {
                        return Err(bad("bad LHA table"));
                    }
                }
            }
            lens[i] = c as u8;
            i += 1;
            if Some(i) == special {
                let zeros = self.bits.get(2)? as usize;
                i += zeros;
            }
        }
        Ok((Huff::new(&lens)?, lens))
    }

    fn read_c(&mut self, pt: &Huff) -> io::Result<Huff> {
        let n = self.bits.get(CBIT)? as usize;
        if n == 0 {
            return Ok(Huff::single(self.bits.get(CBIT)? as u16));
        }
        if n > NC {
            return Err(bad("bad LHA table"));
        }
        let mut lens = vec![0u8; NC];
        let mut i = 0usize;
        while i < n {
            let c = pt.decode(&mut self.bits)?;
            match c {
                0 => i += 1,
                1 => i += self.bits.get(4)? as usize + 3,
                2 => i += self.bits.get(CBIT)? as usize + 20,
                c => {
                    if i < NC {
                        lens[i] = (c - 2) as u8;
                    }
                    i += 1;
                }
            }
        }
        Huff::new(&lens)
    }

    fn start_block(&mut self) -> io::Result<()> {
        self.block = self.bits.get(16)?;
        // A block of no symbol makes no progress: damaged.
        if self.block == 0 {
            return Err(bad("LHA block of no symbol"));
        }
        let (pt, _) = self.read_pt(NT, TBIT, Some(3))?;
        self.c = Some(self.read_c(&pt)?);
        let (p, _) = self.read_pt(self.np, self.pbit, None)?;
        self.p = Some(p);
        Ok(())
    }

    fn put(&mut self, b: u8, out: &mut [u8], n: &mut usize) {
        let mask = self.window.len() - 1;
        self.window[self.pos & mask] = b;
        self.pos += 1;
        out[*n] = b;
        *n += 1;
        self.remaining -= 1;
    }
}

impl<R: Read> Read for Lh<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut n = 0usize;
        let mask = self.window.len() - 1;
        while n < out.len() && self.remaining > 0 {
            if let Some((dist, left)) = self.copy {
                let b = self.window[self.pos.wrapping_sub(dist) & mask];
                self.put(b, out, &mut n);
                self.copy = (left > 1).then_some((dist, left - 1));
                continue;
            }
            if self.block == 0 {
                self.start_block()?;
            }
            self.block -= 1;
            let c = self
                .c
                .as_ref()
                .ok_or_else(|| bad("LHA block"))?
                .decode(&mut self.bits)? as usize;
            if c < 256 {
                self.put(c as u8, out, &mut n);
            } else {
                let len = c - 256 + 3;
                let mut p = self
                    .p
                    .as_ref()
                    .ok_or_else(|| bad("LHA block"))?
                    .decode(&mut self.bits)? as u32;
                if p != 0 {
                    p = (1 << (p - 1)) + self.bits.get(p - 1)?;
                }
                self.copy = Some((p as usize + 1, len));
            }
        }
        Ok(n)
    }
}
