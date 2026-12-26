//! ISO 9660 disc images (ECMA-119) -- hand-written: volume descriptors from
//! sector 16, then the directory tree. Names, best available first:
//! **Rock Ridge** (SUSP `NM`, with `CE` continuation areas: POSIX names,
//! `PX` permissions, `SL` symlinks, `TF` times), **Joliet** (UCS-2 names
//! from the supplementary descriptor), else the plain 8.3-style names
//! (`;1` version suffix and trailing `.` removed). Files are contiguous
//! extents read straight from the image (multi-extent files joined). The
//! **El Torito** boot image, when there is one, is listed as
//! `[BOOT]/Boot-<kind>.img`, the way 7-Zip shows it. Dates carry their own
//! GMT offset and are converted to UTC. **zisofs** files (Rock Ridge `ZF`,
//! `mkisofs -z`) read decompressed: a block-pointer table, then each block
//! zlib-compressed on its own, decoded on demand ([`ZisofsSource`]). UDF
//! (most DVDs) isn't read here.

use std::collections::HashSet;
use std::sync::Arc;

use super::{fs_err, le16, le32, ArchiveFs, Content, Item};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{
    FileSystem, FsCreated, FsInfo, FsProperty, MetadataField, RunFileSource, TimeBasis,
};

const SECTOR: u64 = 2048;
const MAX_ITEMS: usize = 2_000_000;
const MAX_DEPTH: usize = 64;
/// One directory's extent bigger than this is damage.
const MAX_DIR: u64 = 64 * 1024 * 1024;

/// One directory record, decoded.
struct Record {
    extent: u64,
    size: u64,
    flags: u8,
    date: Option<String>,
    name: String,
    /// Rock Ridge: name, mode, symlink target.
    rr_name: Option<String>,
    rr_mode: Option<u32>,
    rr_link: Option<String>,
    /// zisofs (`ZF`): log2 of the block size, uncompressed size.
    rr_zf: Option<(u8, u64)>,
}

/// A 7-byte directory-record date: years since 1900, month, day, hour,
/// minute, second, GMT offset in 15-minute steps -- as UTC.
fn record_date(b: &[u8]) -> Option<String> {
    if b.len() < 7 || b[1] == 0 {
        return None;
    }
    let n = |i: usize| i64::from(b[i]);
    let local = crate::dates::seconds((1900 + n(0), n(1), n(2)), (n(3), n(4), n(5)))?;
    crate::dates::text(local - i64::from(b[6] as i8) * 15 * 60)
}

/// `source` as an ISO 9660 image, or `None` when it isn't one.
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    Ok(read(source)?.map(|(fs, _)| Box::new(fs) as Box<dyn FileSystem>))
}

/// `source` -- a whole disc image added as a disk image -- mounted as a
/// volume, with the primary (or Joliet) volume descriptor as its
/// "Propriétés".
pub fn open_volume(
    source: Arc<dyn DataSource>,
) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    let Some((fs, info)) = read(Arc::clone(&source))? else {
        return Ok(None);
    };
    Ok(Some(Box::new(fs.with_volume_info(info))))
}

/// The image's tree and its volume information.
fn read(source: Arc<dyn DataSource>) -> Result<Option<(ArchiveFs, FsInfo)>, ForensicsError> {
    let read = |lba: u64, len: u64| -> Result<Vec<u8>, ForensicsError> {
        source
            .read_range(lba * SECTOR..lba * SECTOR + len)
            .map_err(ForensicsError::Io)
    };
    let first = read(16, SECTOR)?;
    if first.get(1..6) != Some(b"CD001") {
        return Ok(None);
    }
    // Volume descriptors: primary, Joliet, El Torito boot record.
    let (mut primary, mut joliet, mut boot_catalog) = (None, None, None);
    for lba in 16..16 + 64 {
        let vd = read(lba, SECTOR)?;
        if vd.get(1..6) != Some(b"CD001") {
            break;
        }
        match vd[0] {
            0 if vd.get(7..30) == Some(b"EL TORITO SPECIFICATION") => {
                boot_catalog = le32(&vd, 71);
            }
            1 if primary.is_none() => primary = Some(vd),
            2 if matches!(vd.get(88..91), Some(b"%/@" | b"%/C" | b"%/E")) => joliet = Some(vd),
            255 => break,
            _ => {}
        }
    }
    let Some(primary) = primary else {
        return Err(fs_err("ISO 9660 image without a primary volume descriptor"));
    };
    // Rock Ridge shows up as SUSP entries in the primary tree's root `.`;
    // when it does, the primary tree is the richest. Else Joliet's.
    let root_of = |vd: &[u8]| {
        (
            le32(vd, 156 + 2).unwrap_or(0) as u64,
            le32(vd, 156 + 10).unwrap_or(0) as u64,
        )
    };
    let (proot, psize) = root_of(&primary);
    let rock_ridge = read(proot, SECTOR.min(psize.max(1)))
        .ok()
        .and_then(|d| parse_records(&d, &|_, _, _| None, false).into_iter().next())
        .is_some_and(|dot| dot.rr_name.is_some() || dot.rr_mode.is_some());
    let (root, root_size, ucs2) = match (&joliet, rock_ridge) {
        (Some(j), false) => {
            let (r, s) = root_of(j);
            (r, s, true)
        }
        _ => (proot, psize, false),
    };
    let ce_reader = |lba: u64, off: u64, len: u64| -> Option<Vec<u8>> {
        source
            .read_range(lba * SECTOR + off..lba * SECTOR + off + len.min(SECTOR))
            .ok()
    };

    let mut items: Vec<Item> = Vec::new();
    let mut visited = HashSet::new();
    let mut stack = vec![(String::new(), root, root_size, 0usize)];
    while let Some((prefix, extent, size, depth)) = stack.pop() {
        if depth > MAX_DEPTH
            || size > MAX_DIR
            || !visited.insert(extent)
            || items.len() >= MAX_ITEMS
        {
            continue;
        }
        let data = read(extent, size)?;
        let records = parse_records(&data, &ce_reader, ucs2);
        // Skip `.` and `..` (the first two), join multi-extent pieces.
        let mut i = 2usize;
        while i < records.len() {
            let r = &records[i];
            let mut runs = vec![(r.extent * SECTOR, r.size)];
            let mut j = i;
            while records[j].flags & 0x80 != 0 && j + 1 < records.len() {
                j += 1;
                runs.push((records[j].extent * SECTOR, records[j].size));
            }
            let name = r.rr_name.clone().unwrap_or_else(|| clean(&r.name));
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let is_dir = r.flags & 0x02 != 0;
            let mut attributes = Vec::new();
            if r.flags & 0x01 != 0 {
                attributes.push("hidden");
            }
            let mut metadata = vec![MetadataField::new("Extent (LBA)", r.extent.to_string())];
            if let Some(mode) = r.rr_mode {
                metadata.push(MetadataField::new(
                    "Permissions",
                    format!("{:04o}", mode & 0o7777),
                ));
            }
            if let Some(t) = &r.rr_link {
                attributes.push("symlink");
                metadata.push(MetadataField::new("Link target", t.clone()));
            }
            let total: u64 = runs.iter().map(|&(_, l)| l).sum();
            let zisofs = (!is_dir && runs.len() == 1).then_some(r.rr_zf).flatten();
            if zisofs.is_some() {
                attributes.push("compressed");
                metadata.push(MetadataField::new("Compression", "zisofs (zlib)"));
            }
            if is_dir {
                stack.push((path.clone(), r.extent, r.size, depth + 1));
            }
            let (size, content, raw) = match zisofs {
                Some((log2, real)) => {
                    let (src, start, name2) = (Arc::clone(&source), runs[0].0, name.clone());
                    (
                        real,
                        Content::Lazy(Box::new(move || {
                            Ok(Box::new(ZisofsSource::open(
                                Arc::clone(&src),
                                start,
                                total,
                                log2,
                                real,
                                &name2,
                            )?))
                        })),
                        Some((
                            "Compressed data (zisofs)".to_string(),
                            runs_content(&source, runs, total, &name),
                        )),
                    )
                }
                None => (total, runs_content(&source, runs, total, &name), None),
            };
            items.push(Item {
                path,
                is_dir,
                size,
                stored_size: total,
                created: None,
                modified: r.date.clone(),
                accessed: None,
                time_basis: TimeBasis::Utc,
                attributes,
                metadata,
                content,
                raw,
            });
            i = j + 1;
        }
    }
    let boot = boot_catalog.and_then(|cat| boot_image(&source, cat as u64));
    let has_boot = boot.is_some();
    items.extend(boot);
    let names = if rock_ridge {
        "Rock Ridge"
    } else if joliet.is_some() {
        "Joliet"
    } else {
        "ISO 9660"
    };
    let info = volume_info(&primary, joliet.as_deref(), names, has_boot, source.len());
    Ok(Some((ArchiveFs::new("iso", items), info)))
}

/// A `dec-datetime` (17 bytes: `YYYYMMDDHHMMSScc` digits, then the GMT
/// offset in 15-minute steps) as UTC; all zeros/blank means "not set".
fn descriptor_date(b: &[u8]) -> Option<String> {
    let digits = std::str::from_utf8(b.get(..14)?).ok()?;
    if !digits.bytes().all(|c| c.is_ascii_digit()) || digits.starts_with("0000") {
        return None;
    }
    let n = |at: std::ops::Range<usize>| digits[at].parse::<i64>().ok();
    let local = crate::dates::seconds(
        (n(0..4)?, n(4..6)?, n(6..8)?),
        (n(8..10)?, n(10..12)?, n(12..14)?),
    )?;
    crate::dates::text(local - i64::from(*b.get(16)? as i8) * 15 * 60)
}

/// A descriptor text field: `a-characters`, or UCS-2 in a Joliet one.
fn descriptor_text(b: &[u8], ucs2: bool) -> String {
    let s = if ucs2 {
        let units: Vec<u16> = b
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(b).into_owned()
    };
    s.trim_matches(|c: char| c == ' ' || c == '\0').to_string()
}

fn volume_info(
    primary: &[u8],
    joliet: Option<&[u8]>,
    names: &str,
    boot: bool,
    image_len: u64,
) -> FsInfo {
    // The Joliet descriptor holds the label as the user typed it.
    let (vd, ucs2) = match joliet {
        Some(j) => (j, true),
        None => (primary, false),
    };
    let text = |a: usize, b: usize| descriptor_text(&vd[a..b], ucs2);
    let blocks = le32(primary, 80).unwrap_or(0) as u64;
    let block = le16(primary, 128).unwrap_or(2048) as u64;
    let total = (blocks * block).max(image_len.min(blocks * block));
    let label = text(40, 72);
    let mut properties = vec![
        FsProperty::text("isoNames", names),
        FsProperty::byte_count("totalBytes", total),
        FsProperty::number("isoBlocks", blocks),
        FsProperty::bytes("isoBlockSize", block),
    ];
    for (key, a, b) in [
        ("isoSystem", 8, 40),
        ("isoVolumeSet", 190, 318),
        ("isoPublisher", 318, 446),
        ("isoPreparer", 446, 574),
        ("isoApplication", 574, 702),
    ] {
        let v = text(a, b);
        if !v.is_empty() {
            properties.push(FsProperty::text(key, v));
        }
    }
    let created = descriptor_date(&primary[813..830]);
    if let Some(m) = descriptor_date(&primary[830..847]) {
        properties.push(FsProperty::timestamp("isoModified", m));
    }
    properties.push(FsProperty::flag("isoBootable", boot));
    FsInfo {
        time_basis: TimeBasis::Utc,
        fs_type: "ISO 9660".to_string(),
        label: (!label.is_empty()).then_some(label),
        total_bytes: total,
        used_bytes: total,
        free_bytes: 0,
        properties,
        created: created.map(|timestamp| FsCreated {
            timestamp,
            source: "volume descriptor".to_string(),
            basis: TimeBasis::Utc,
        }),
    }
}

fn runs_content(
    source: &Arc<dyn DataSource>,
    runs: Vec<(u64, u64)>,
    total: u64,
    name: &str,
) -> Content {
    if runs.len() == 1 {
        return Content::Range(Arc::clone(source), runs[0].0, runs[0].1);
    }
    let (source, name) = (Arc::clone(source), name.to_string());
    Content::Lazy(Box::new(move || {
        Ok(Box::new(RunFileSource::new(
            Arc::clone(&source),
            runs.clone(),
            total,
            name.clone(),
            None,
            None,
            None,
        )))
    }))
}

/// A plain ISO 9660 name without its `;1` version and trailing `.`.
fn clean(name: &str) -> String {
    let n = name.split(';').next().unwrap_or(name);
    let n = n.strip_suffix('.').unwrap_or(n);
    if n.is_empty() {
        name.to_string()
    } else {
        n.to_string()
    }
}

/// Every record of one directory extent (records never cross a sector:
/// a zero length means "next sector").
fn parse_records(
    data: &[u8],
    ce: &dyn Fn(u64, u64, u64) -> Option<Vec<u8>>,
    ucs2: bool,
) -> Vec<Record> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < data.len() {
        let len = data[at] as usize;
        if len == 0 {
            at = (at / SECTOR as usize + 1) * SECTOR as usize;
            continue;
        }
        let Some(r) = data.get(at..at + len) else {
            break;
        };
        if len < 34 {
            break;
        }
        let name_len = r[32] as usize;
        let raw_name = r.get(33..33 + name_len).unwrap_or(&[]);
        let name = if name_len == 1 && (raw_name[0] == 0 || raw_name[0] == 1) {
            if raw_name[0] == 0 {
                ".".to_string()
            } else {
                "..".to_string()
            }
        } else if ucs2 {
            let units: Vec<u16> = raw_name
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(raw_name).into_owned()
        };
        let su_start = 33 + name_len + (name_len + 1) % 2;
        let mut rec = Record {
            extent: le32(r, 2).unwrap_or(0) as u64,
            size: le32(r, 10).unwrap_or(0) as u64,
            flags: r[25],
            date: record_date(&r[18..25]),
            name,
            rr_name: None,
            rr_mode: None,
            rr_link: None,
            rr_zf: None,
        };
        if !ucs2 {
            if let Some(su) = r.get(su_start..) {
                susp(su, ce, &mut rec, 0);
            }
        }
        out.push(rec);
        at += len;
    }
    out
}

/// Rock Ridge entries in a System Use area (and its `CE` continuations).
fn susp(su: &[u8], ce: &dyn Fn(u64, u64, u64) -> Option<Vec<u8>>, rec: &mut Record, depth: u32) {
    let mut at = 0usize;
    while at + 4 <= su.len() {
        let (sig, len) = (&su[at..at + 2], su[at + 2] as usize);
        if len < 4 || at + len > su.len() {
            break;
        }
        let e = &su[at..at + len];
        match sig {
            b"NM" if len >= 5 => {
                // Flags 0x02/0x04: the current/parent directory, no name.
                if e[4] & 0x06 == 0 {
                    let part = String::from_utf8_lossy(&e[5..]);
                    rec.rr_name.get_or_insert_with(String::new).push_str(&part);
                }
            }
            b"PX" if len >= 12 => rec.rr_mode = le32(e, 4),
            b"SL" if len >= 5 => {
                let mut target = rec.rr_link.take().unwrap_or_default();
                let mut c = 5usize;
                while c + 2 <= e.len() {
                    let (flags, clen) = (e[c], e[c + 1] as usize);
                    let comp = e.get(c + 2..c + 2 + clen).unwrap_or(&[]);
                    if !target.is_empty() && !target.ends_with('/') {
                        target.push('/');
                    }
                    match flags & 0x0e {
                        0x02 => target.push('.'),
                        0x04 => target.push_str(".."),
                        0x08 => target.push('/'),
                        _ => target.push_str(&String::from_utf8_lossy(comp)),
                    }
                    c += 2 + clen;
                }
                rec.rr_link = Some(target);
            }
            b"TF" if len >= 5 => {
                // Flags, then 7-byte times in order: creation, modify, ...
                let flags = e[4];
                if flags & 0x80 == 0 {
                    let mut t = 5usize;
                    if flags & 0x01 != 0 {
                        t += 7;
                    }
                    if flags & 0x02 != 0 {
                        if let Some(d) = e.get(t..t + 7).and_then(record_date) {
                            rec.date = Some(d);
                        }
                    }
                }
            }
            b"CE" if len >= 28 && depth < 8 => {
                let (lba, off, clen) = (le32(e, 4), le32(e, 12), le32(e, 20));
                if let (Some(lba), Some(off), Some(clen)) = (lba, off, clen) {
                    if let Some(more) = ce(lba as u64, off as u64, clen as u64) {
                        susp(&more, ce, rec, depth + 1);
                    }
                }
            }
            // zisofs: algorithm "pz", header size / 4, log2 block size,
            // uncompressed size (both-endian u32).
            b"ZF" if len >= 16 && &e[4..6] == b"pz" => {
                if let Some(size) = le32(e, 8) {
                    rec.rr_zf = Some((e[7], size as u64));
                }
            }
            b"ST" => break,
            _ => {}
        }
        at += len;
    }
}

/// El Torito: the default boot entry of the boot catalog at `lba`.
fn boot_image(source: &Arc<dyn DataSource>, lba: u64) -> Option<Item> {
    let cat = source.read_range(lba * SECTOR..lba * SECTOR + 64).ok()?;
    // Validation entry (32 bytes, 0x01 ... 0x55 0xAA), then the default entry.
    if cat.first() != Some(&0x01) || cat.get(30..32) != Some(&[0x55, 0xaa]) {
        return None;
    }
    let e = &cat[32..64];
    if e[0] != 0x88 {
        return None; // not bootable
    }
    let media = e[1] & 0x0f;
    let sectors = le16(e, 6).unwrap_or(0) as u64;
    let load = le32(e, 8).unwrap_or(0) as u64;
    let (kind, size) = match media {
        1 => ("1_2M", 1_228_800),
        2 => ("1_44M", 1_474_560),
        3 => ("2_88M", 2_949_120),
        4 => ("HardDisk", sectors.max(1) * 512),
        _ => ("NoEmul", sectors.max(1) * 512),
    };
    let name = format!("Boot-{kind}.img");
    Some(Item {
        attributes: vec!["boot image"],
        metadata: vec![MetadataField::new("Boot image (LBA)", load.to_string())],
        ..Item::new(
            format!("[BOOT]/{name}"),
            false,
            size,
            Content::Range(Arc::clone(source), load * SECTOR, size),
        )
    })
}

/// Bound on a zisofs block pointer table (entries): a 4 GiB file in the
/// smallest blocks (32 KiB).
const MAX_ZISOFS_BLOCKS: u64 = 131_072;

/// A zisofs file read decompressed: 16-byte header (magic, size, header
/// size / 4, log2 block size), then `n + 1` little-endian block pointers;
/// block `i` is the zlib stream between pointers `i` and `i + 1` (an empty
/// one is a block of zeros). One decoded block cached.
pub(super) struct ZisofsSource {
    source: Arc<dyn DataSource>,
    start: u64,
    block: u64,
    pointers: Vec<u32>,
    cache: std::sync::Mutex<Option<(usize, Vec<u8>)>>,
    metadata: crate::datasource::SourceMetadata,
}

impl ZisofsSource {
    fn open(
        source: Arc<dyn DataSource>,
        start: u64,
        stored: u64,
        log2: u8,
        size: u64,
        name: &str,
    ) -> Result<Self, ForensicsError> {
        let h = source
            .read_range(start..start + 16)
            .map_err(ForensicsError::Io)?;
        if h.get(0..8) != Some(&[0x37, 0xe4, 0x53, 0x96, 0xc9, 0xdb, 0xd6, 0x07]) {
            return Err(fs_err("zisofs header not found"));
        }
        let header = h[12] as u64 * 4;
        let log2 = if (15..=17).contains(&h[13]) {
            h[13]
        } else {
            log2
        };
        if !(15..=17).contains(&log2) {
            return Err(fs_err("bad zisofs block size"));
        }
        let block = 1u64 << log2;
        let n = size.div_ceil(block);
        if n > MAX_ZISOFS_BLOCKS {
            return Err(fs_err("zisofs file too large"));
        }
        let table = source
            .read_range(start + header..start + header + (n + 1) * 4)
            .map_err(ForensicsError::Io)?;
        let pointers: Vec<u32> = table
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        if pointers.len() as u64 != n + 1 || pointers.iter().any(|&p| p as u64 > stored) {
            return Err(fs_err("damaged zisofs block table"));
        }
        Ok(Self {
            source,
            start,
            block,
            pointers,
            cache: std::sync::Mutex::new(None),
            metadata: crate::datasource::SourceMetadata {
                display_name: name.to_string(),
                backend_kind: crate::datasource::BackendKind::FsFile,
                origin_path: None,
                size,
                created: None,
                modified: None,
                accessed: None,
                readonly_verified: true,
                platform_attributes: Default::default(),
            },
        })
    }
}

impl DataSource for ZisofsSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::Read;
        if offset >= self.metadata.size || buf.is_empty() {
            return Ok(0);
        }
        let i = (offset / self.block) as usize;
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.as_ref().is_none_or(|(c, _)| *c != i) {
            let (a, b) = (self.pointers[i] as u64, self.pointers[i + 1] as u64);
            let want = (self.metadata.size - i as u64 * self.block).min(self.block) as usize;
            let mut out = Vec::with_capacity(want);
            // A block never compresses to much more than its own size: a
            // larger gap is damage, not to be read into memory.
            if b > a && b - a > self.block * 2 + 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "zisofs block pointer out of range",
                ));
            }
            if b > a {
                let raw = self.source.read_range(self.start + a..self.start + b)?;
                flate2::read::ZlibDecoder::new(&raw[..])
                    .take(want as u64)
                    .read_to_end(&mut out)?;
            }
            out.resize(want, 0); // an empty block is zeros
            *cache = Some((i, out));
        }
        let (_, data) = cache.as_ref().expect("set above");
        let at = (offset - i as u64 * self.block) as usize;
        let n = buf.len().min(data.len() - at);
        buf[..n].copy_from_slice(&data[at..at + n]);
        Ok(n)
    }

    fn metadata(&self) -> &crate::datasource::SourceMetadata {
        &self.metadata
    }
}
