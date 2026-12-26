//! Linux LVM2 (§8/§9) — physical volume label, metadata area, and the
//! mono-PV case of resolving a logical volume's own segments into real
//! bytes. Verified against `libyal/libvslvm`'s format documentation (the de
//! facto community reference — Microsoft-style vendor docs don't exist for
//! this format either), not paraphrased from memory.
//!
//! **Two integration points, not one** — unlike VSS (always found *inside*
//! an NTFS volume, itself always inside a partition), a physical volume
//! shows up both directly on a whole disk/image with **no partition table
//! at all** (`pvcreate /dev/sdb`, the common real-world case) and inside a
//! partition typed `0x8E` (MBR) / `E6D6D379-...` (GPT), both already
//! labeled `"Linux LVM"` by `partition::{mbr,gpt}`. [`read_pv`] takes a
//! plain `offset` (0 for the whole-image case, a partition's own start for
//! the nested case) exactly like `apfs::read_container`/`vss::read_catalog`
//! already do, so both callers share the same function; only where a found
//! logical volume's case row gets nested under differs (the image's own row
//! vs. a partition's — see `case::sources::record_lvm_children`).
//!
//! **The metadata area's text format is the one genuinely new kind of
//! parsing in this codebase** — every other hand-rolled module here (FAT,
//! exFAT, ext2/3/4, VSS) parses fixed binary layouts; LVM2's volume-group
//! metadata is a small nested text configuration language (`block { key =
//! value }`, arrays, `#` comments). [`text::parse`] is a small hand-written
//! tokenizer + recursive-descent parser for exactly this grammar, not a
//! general-purpose config-format crate.
//!
//! **Segment resolution is deliberately narrower than the format allows.**
//! A `linear` segment (the common case: one logical volume occupying one
//! contiguous run of physical extents on one PV) resolves to a single byte
//! run. A `striped` segment with `stripe_count == 1` is structurally
//! identical to `linear` and resolves the same way. **Real multi-way
//! striping (`stripe_count > 1`) is refused, not guessed at**: the public
//! format documentation doesn't fully specify the sub-extent interleaving
//! granularity (`stripe_size` vs. `extent_size`), and getting it wrong
//! would silently hand back plausible-looking but scrambled file content —
//! worse than refusing outright. Likewise refused: `mirror`/`raid*`/`thin`/
//! `thin-pool`/`cache`/`snapshot` segment types (each a real sub-system of
//! its own) and any segment whose `stripes` names a physical volume other
//! than the one actually being read (the multi-PV case — correlating
//! several already-open sources by VG UUID is a separate architecture
//! decision, not attempted here). Enumeration (`read_pv`) always succeeds
//! and lists every logical volume regardless; only *opening* one with an
//! unsupported segment shape fails, with a clear reason.
//!
//! **Two real facts, found only by verifying against a genuine
//! `pvcreate`/`vgcreate`/`lvcreate` volume, not documented precisely enough
//! in the public spec to have been predicted**: a raw location's `size`
//! (and so its checksum) covers a trailing NUL terminator real lvm2 tools
//! always write after the metadata text — stripped only *after* the
//! checksum check, never before (the checksum was computed over the
//! on-disk bytes, terminator included). And a PV header's own UUID is 32
//! raw characters with no hyphens, while the *same* UUID inside the VG
//! metadata's `id` field is lvm2's usual hyphenated display form
//! (6-4-4-4-4-4-6) — matching `this_pv_name` (`read_pv`) strips hyphens
//! from both sides rather than assuming either is already normalized.

mod text;

#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;

use crate::datasource::{DataSource, SourceMetadata};
use crate::error::ForensicsError;
use crate::filesystem::RunFileSource;
use text::Value;

const SECTOR_SIZE: u64 = 512;
const LABEL_MAGIC: &[u8; 8] = b"LABELONE";
const LABEL_TYPE: &[u8; 8] = b"LVM2 001";
const LABEL_SCAN_SECTORS: u64 = 4;

// `LBL_SECTOR_NUM_OFF` (8, self-referential sector number) and
// `PVH_DEV_SIZE_OFF` (32, the PV's own size) exist in the real layout but
// this reader never needs to read either back -- omitted here, not just
// unused; `lvm/tests.rs` writes them directly by their literal offsets when
// building a synthetic label/PV header, since that's the only place that
// cares about producing a byte-accurate one.
const LBL_DATA_OFFSET_OFF: usize = 20;
const LBL_TYPE_OFF: usize = 24;
const LABEL_SIZE: usize = 32;

const PVH_UUID_OFF: usize = 0;
const PVH_UUID_LEN: usize = 32;
const PVH_DESCRIPTORS_OFF: usize = 40;
const DESCRIPTOR_SIZE: usize = 16;

const MDA_HEADER_SIZE: u64 = 512;
const MDA_SIGNATURE_OFF: usize = 4;
const MDA_SIGNATURE: &[u8; 16] = b" LVM2 x[5A%r0N*>";
// `MDA_START_OFF`/`MDA_SIZE_OFF` (24/32, the metadata area's own recorded
// start/size) are likewise never read back -- the PV header's own metadata
// area descriptor (already parsed in `find_label`) is what this reader
// actually uses for both.
const MDA_RAW_LOCATIONS_OFF: usize = 40;
const RAW_LOCATION_SIZE: usize = 24;
const RAW_LOCATIONS_MAX: usize = 4;
const RAW_LOCN_OFFSET_OFF: usize = 0;
const RAW_LOCN_SIZE_OFF: usize = 8;
const RAW_LOCN_CHECKSUM_OFF: usize = 16;

/// One logical volume this PV's metadata knows about. Always listed by
/// [`read_pv`] regardless of its segment type; only opening it
/// ([`LvSource::new`]) may refuse an unsupported shape.
#[derive(Debug, Clone)]
pub struct LogicalVolume {
    pub name: String,
    pub uuid: String,
    pub size_bytes: u64,
}

/// One physical volume's own enumeration: its identity plus every logical
/// volume its volume group's metadata lists.
#[derive(Debug, Clone)]
pub struct PhysicalVolume {
    pub uuid: String,
    pub vg_name: String,
    pub vg_uuid: String,
    logical_volumes: Vec<ResolvedLv>,
}

impl PhysicalVolume {
    pub fn logical_volumes(&self) -> Vec<LogicalVolume> {
        self.logical_volumes
            .iter()
            .map(|lv| LogicalVolume {
                name: lv.name.clone(),
                uuid: lv.uuid.clone(),
                size_bytes: lv.size_bytes,
            })
            .collect()
    }
}

#[derive(Debug, Clone)]
struct ResolvedLv {
    name: String,
    uuid: String,
    size_bytes: u64,
    /// `Err` (a fixed, human-readable reason) when this LV's segments
    /// aren't resolvable under this module's scope — recorded at
    /// enumeration time so [`LvSource::new`] can surface the *specific*
    /// reason rather than a generic "not found".
    runs: Result<Vec<(u64, u64)>, String>,
}

/// Reads the LVM2 physical volume label/metadata that starts at `offset` in
/// `source` and returns its identity plus every logical volume its volume
/// group's metadata lists. `Err` only for a PV that has a label but
/// structurally broken metadata; a volume with no LVM label at all (by far
/// the common case) is also `Err` (this format has no natural empty-but-
/// valid state the way VSS's "no shadow copies" does) — the caller treats
/// any error here as "not a physical volume", same convention as
/// `apfs::read_container`.
pub fn read_pv(source: &dyn DataSource, offset: u64) -> Result<PhysicalVolume, ForensicsError> {
    let (_label_sector, pv_uuid, mda_offset, mda_size) = find_label(source, offset)?;

    let mda_abs = offset + mda_offset;
    let header = read_at(source, mda_abs, MDA_HEADER_SIZE as usize)?;
    if header.get(MDA_SIGNATURE_OFF..MDA_SIGNATURE_OFF + 16) != Some(MDA_SIGNATURE.as_slice()) {
        return Err(lvm_err("metadata area header signature mismatch"));
    }

    let text = read_best_metadata_text(source, mda_abs, mda_size, &header)?;
    let doc = text::parse(&text).map_err(|e| lvm_err(format!("metadata text parse error: {e}")))?;

    let vg_block = doc
        .iter()
        .find_map(|(name, v)| match v {
            Value::Block(b) => Some((name.clone(), b)),
            _ => None,
        })
        .ok_or_else(|| lvm_err("no volume group block in metadata"))?;
    let (vg_name, vg) = vg_block;
    let vg_uuid = block_str(vg, "id").unwrap_or_default();
    let extent_size_sectors = block_int(vg, "extent_size").unwrap_or(0) as u64;

    let pvs = block_block(vg, "physical_volumes")
        .cloned()
        .unwrap_or_default();
    // The PV header stores its UUID as 32 raw characters (no hyphens); the
    // metadata text's own `id` field for it is the same UUID in lvm2's
    // usual hyphenated display form (6-4-4-4-4-4-6) -- compare with
    // hyphens stripped from both sides rather than assuming either form.
    let pv_uuid_bare: String = pv_uuid.chars().filter(|&c| c != '-').collect();
    let this_pv_name = pvs
        .iter()
        .find_map(|(name, v)| match v {
            Value::Block(b) => {
                let id = block_str(b, "id")?;
                let id_bare: String = id.chars().filter(|&c| c != '-').collect();
                (id_bare == pv_uuid_bare).then(|| name.clone())
            }
            _ => None,
        })
        .ok_or_else(|| {
            lvm_err("this physical volume isn't listed in its own volume group metadata")
        })?;
    let this_pv = pvs
        .iter()
        .find_map(|(name, v)| match v {
            Value::Block(b) if name == &this_pv_name => Some(b),
            _ => None,
        })
        .unwrap();
    let pe_start_sectors = block_int(this_pv, "pe_start").unwrap_or(0) as u64;

    let lvs_block = block_block(vg, "logical_volumes")
        .cloned()
        .unwrap_or_default();
    let mut logical_volumes = Vec::new();
    for (lv_name, lv_value) in &lvs_block {
        let Value::Block(lv) = lv_value else { continue };
        let lv_uuid = block_str(lv, "id").unwrap_or_default();
        let runs = resolve_lv_runs(lv, &this_pv_name, pe_start_sectors, extent_size_sectors);
        let extent_count_total: i64 = lv
            .iter()
            .filter_map(|(k, v)| {
                if k.starts_with("segment") {
                    if let Value::Block(seg) = v {
                        return block_int(seg, "extent_count");
                    }
                }
                None
            })
            .sum();
        let size_bytes = (extent_count_total as u64) * extent_size_sectors * SECTOR_SIZE;
        logical_volumes.push(ResolvedLv {
            name: lv_name.clone(),
            uuid: lv_uuid,
            size_bytes,
            runs,
        });
    }

    Ok(PhysicalVolume {
        uuid: pv_uuid,
        vg_name,
        vg_uuid,
        logical_volumes,
    })
}

/// Resolves every `segmentN` of `lv` into byte runs on `this_pv_name`, or a
/// human-readable reason it can't be -- see the module doc comment for
/// exactly which shapes are supported.
fn resolve_lv_runs(
    lv: &[(String, Value)],
    this_pv_name: &str,
    pe_start_sectors: u64,
    extent_size_sectors: u64,
) -> Result<Vec<(u64, u64)>, String> {
    if extent_size_sectors == 0 {
        return Err("volume group's extent_size is zero".to_string());
    }
    let mut segments: Vec<(&[(String, Value)],)> = Vec::new();
    let mut names: Vec<&String> = lv
        .iter()
        .filter(|(k, _)| k.starts_with("segment"))
        .map(|(k, _)| k)
        .collect();
    names.sort_by_key(|n| n.trim_start_matches("segment").parse::<u64>().unwrap_or(0));
    for name in names {
        let Some((_, Value::Block(seg))) = lv.iter().find(|(k, _)| k == name) else {
            continue;
        };
        segments.push((seg,));
    }

    let mut runs = Vec::new();
    for (seg,) in segments {
        let seg_type = block_str(seg, "type").unwrap_or_default();
        let stripe_count = block_int(seg, "stripe_count").unwrap_or(1);
        if seg_type != "linear" && seg_type != "striped" {
            return Err(format!("unsupported segment type {seg_type:?}"));
        }
        if stripe_count != 1 {
            return Err(format!(
                "striped across {stripe_count} physical volumes isn't supported (only single-PV segments are)"
            ));
        }
        let extent_count = block_int(seg, "extent_count").unwrap_or(0) as u64;
        let stripes = block_list(seg, "stripes").ok_or("segment has no stripes list")?;
        let [Value::Str(pv_name), Value::Int(start_pe)] = stripes.as_slice() else {
            return Err("malformed stripes list".to_string());
        };
        if pv_name != this_pv_name {
            return Err(format!(
                "segment lives on physical volume {pv_name:?}, not the one open here ({this_pv_name:?}) -- a multi-PV volume group isn't supported"
            ));
        }
        let start_byte =
            (pe_start_sectors + (*start_pe as u64) * extent_size_sectors) * SECTOR_SIZE;
        let len_bytes = extent_count * extent_size_sectors * SECTOR_SIZE;
        runs.push((start_byte, len_bytes));
    }
    Ok(runs)
}

fn block_str(b: &[(String, Value)], key: &str) -> Option<String> {
    b.iter().find(|(k, _)| k == key).and_then(|(_, v)| match v {
        Value::Str(s) => Some(s.clone()),
        _ => None,
    })
}
fn block_int(b: &[(String, Value)], key: &str) -> Option<i64> {
    b.iter().find(|(k, _)| k == key).and_then(|(_, v)| match v {
        Value::Int(n) => Some(*n),
        _ => None,
    })
}
fn block_block<'a>(b: &'a [(String, Value)], key: &str) -> Option<&'a Vec<(String, Value)>> {
    b.iter().find(|(k, _)| k == key).and_then(|(_, v)| match v {
        Value::Block(inner) => Some(inner),
        _ => None,
    })
}
fn block_list<'a>(b: &'a [(String, Value)], key: &str) -> Option<&'a Vec<Value>> {
    b.iter().find(|(k, _)| k == key).and_then(|(_, v)| match v {
        Value::List(items) => Some(items),
        _ => None,
    })
}

/// Scans the first few sectors for the `LABELONE` label and returns the
/// sector it was found at, the PV's own UUID, and where (and how large) its
/// metadata area is -- the first (and, in practice, only) metadata area
/// descriptor is used; a PV can in principle have more, not seen in
/// practice and not worth the extra complexity for a forensic reader. The
/// label's own CRC-32 (and the metadata area header's) is deliberately not
/// checked here -- magic + type-string already guard against reading
/// garbage as a label, and the one checksum that actually matters for
/// correctness is each raw location's own (see [`read_best_metadata_text`]),
/// since that's what picks the right text among stale circular-buffer
/// copies.
fn find_label(
    source: &dyn DataSource,
    offset: u64,
) -> Result<(u64, String, u64, u64), ForensicsError> {
    for sector in 0..LABEL_SCAN_SECTORS {
        let label = match read_at(source, offset + sector * SECTOR_SIZE, LABEL_SIZE) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if &label[0..8] != LABEL_MAGIC {
            continue;
        }
        if label.get(LBL_TYPE_OFF..LBL_TYPE_OFF + 8) != Some(LABEL_TYPE.as_slice()) {
            continue;
        }
        let data_offset = read_u32(&label, LBL_DATA_OFFSET_OFF)? as u64;
        let pvh_abs = offset + sector * SECTOR_SIZE + data_offset;
        // A generous upper bound on the header: UUID + size + up to a
        // handful of descriptor-list entries, comfortably under one sector
        // in every real PV.
        let pvh = read_at(source, pvh_abs, SECTOR_SIZE as usize)?;
        let pv_uuid = String::from_utf8_lossy(
            pvh.get(PVH_UUID_OFF..PVH_UUID_OFF + PVH_UUID_LEN)
                .ok_or_else(|| lvm_err("truncated PV header"))?,
        )
        .into_owned();

        // Data area descriptors first (terminated by an all-zero entry),
        // then metadata area descriptors the same way -- only the first
        // metadata area descriptor is used, see this function's own doc
        // comment.
        let mut pos = PVH_DESCRIPTORS_OFF;
        loop {
            let d = pvh
                .get(pos..pos + DESCRIPTOR_SIZE)
                .ok_or_else(|| lvm_err("truncated data area descriptor list"))?;
            pos += DESCRIPTOR_SIZE;
            if d.iter().all(|&b| b == 0) {
                break;
            }
        }
        let d = pvh
            .get(pos..pos + DESCRIPTOR_SIZE)
            .ok_or_else(|| lvm_err("truncated metadata area descriptor list"))?;
        if d.iter().all(|&b| b == 0) {
            return Err(lvm_err("PV header lists no metadata area"));
        }
        let mda_offset = read_u64(d, 0)?;
        let mda_size = read_u64(d, 8)?;
        return Ok((sector, pv_uuid, mda_offset, mda_size));
    }
    Err(lvm_err("no LVM2 label found"))
}

/// Reads the metadata area header at `mda_abs` (already validated by the
/// caller) and returns the text of its first raw location descriptor whose
/// content is checksum-valid: slot 0, the committed metadata -- the volume
/// group as it stands -- else, only when slot 0 can't be read, the next one.
fn read_best_metadata_text(
    source: &dyn DataSource,
    mda_abs: u64,
    mda_size: u64,
    header: &[u8],
) -> Result<String, ForensicsError> {
    // Slot 0 is the committed metadata, slot 1 a transaction prepared and
    // not yet committed (lvm2's `format-text.c`): the first valid one wins,
    // in slot order -- never the higher offset (the area is a ring).
    let mut best: Option<String> = None;
    for i in 0..RAW_LOCATIONS_MAX {
        let base = MDA_RAW_LOCATIONS_OFF + i * RAW_LOCATION_SIZE;
        let Some(loc) = header.get(base..base + RAW_LOCATION_SIZE) else {
            break;
        };
        let loc_offset = read_u64(loc, RAW_LOCN_OFFSET_OFF)?;
        let loc_size = read_u64(loc, RAW_LOCN_SIZE_OFF)?;
        let loc_checksum = read_u32(loc, RAW_LOCN_CHECKSUM_OFF)?;
        if loc_size == 0 {
            continue;
        }
        let Ok(mut bytes) = read_circular(source, mda_abs, mda_size, loc_offset, loc_size) else {
            continue;
        };
        if crc32_lvm(&bytes) != loc_checksum {
            continue; // a stale/torn copy -- skip rather than trust unchecksummed text
        }
        // `loc_size` (and so the checksum above) covers a trailing NUL
        // terminator real lvm2 tools always write after the text itself --
        // stripped only now, after the checksum (computed over the raw
        // on-disk bytes, terminator included) has already been verified.
        while bytes.last() == Some(&0) {
            bytes.pop();
        }
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        best = Some(text);
        break;
    }
    best.ok_or_else(|| lvm_err("no checksum-valid metadata text found in the metadata area"))
}

/// Reads `size` bytes starting at `offset` within the metadata area's own
/// circular buffer, wrapping back to right after the fixed 512-byte header
/// (never into the header itself) if the read would run past `mda_size` --
/// the public format documentation doesn't fully spell this wraparound out,
/// but it's how a metadata area that has been rewritten enough times to
/// fill its circular region necessarily behaves.
fn read_circular(
    source: &dyn DataSource,
    mda_abs: u64,
    mda_size: u64,
    offset: u64,
    size: u64,
) -> Result<Vec<u8>, ForensicsError> {
    // Metadata text is kilobytes in practice; anything past this cap, or not
    // fitting the area itself, is corruption -- refused before allocating.
    const MAX_METADATA_TEXT: u64 = 16 * 1024 * 1024;
    if size > MAX_METADATA_TEXT || size > mda_size || offset >= mda_size {
        return Err(lvm_err("metadata text location out of bounds"));
    }
    if offset + size <= mda_size {
        return read_at(source, mda_abs + offset, size as usize);
    }
    let first_len = mda_size.saturating_sub(offset);
    let mut out = read_at(source, mda_abs + offset, first_len as usize)?;
    let rest = size - first_len;
    out.extend(read_at(source, mda_abs + MDA_HEADER_SIZE, rest as usize)?);
    Ok(out)
}

/// LVM2's own CRC-32 variant (`lib/misc/crc.c` in the lvm2 source):
/// standard reflected CRC-32 (polynomial `0xEDB88320`), seeded with LVM's
/// own initial value rather than the usual `0xFFFFFFFF`, and — unlike the
/// zlib/gzip/PNG convention — the result is used as-is, with no final XOR.
fn crc32_lvm(data: &[u8]) -> u32 {
    const INITIAL: u32 = 0xf597_a6cf;
    let mut crc = INITIAL;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn read_at(source: &dyn DataSource, offset: u64, len: usize) -> Result<Vec<u8>, ForensicsError> {
    let mut buf = vec![0u8; len];
    let n = source.read_at(offset, &mut buf).map_err(io_err)?;
    if n < len {
        return Err(lvm_err(format!(
            "truncated read at {offset:#x}: expected {len} bytes, got {n}"
        )));
    }
    Ok(buf)
}

fn read_u32(b: &[u8], off: usize) -> Result<u32, ForensicsError> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| lvm_err("truncated u32 field"))
}

fn read_u64(b: &[u8], off: usize) -> Result<u64, ForensicsError> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| lvm_err("truncated u64 field"))
}

fn lvm_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::Lvm(msg.into())
}

fn io_err(e: io::Error) -> ForensicsError {
    ForensicsError::Lvm(format!("read error: {e}"))
}

/// One logical volume, reconstructed as its own [`DataSource`] -- feed this
/// straight into [`crate::filesystem::FileSystemRegistry::mount`], same
/// principle as `vss::VssSnapshotSource`.
pub struct LvSource {
    inner: RunFileSource,
}

impl LvSource {
    /// Re-reads and resolves `lv_uuid` fresh from `parent` -- cheap enough
    /// (one PV header + one metadata-area read) that, like every other
    /// mount in this codebase, there's no reason to cache it across calls.
    pub fn new(
        parent: Arc<dyn DataSource>,
        pv_offset: u64,
        lv_uuid: &str,
        display_name: String,
    ) -> Result<Self, ForensicsError> {
        let pv = read_pv(parent.as_ref(), pv_offset)?;
        let lv = pv
            .logical_volumes
            .iter()
            .find(|lv| lv.uuid == lv_uuid)
            .ok_or_else(|| lvm_err(format!("logical volume {lv_uuid} not found")))?;
        let runs = lv.runs.clone().map_err(|reason| {
            lvm_err(format!(
                "logical volume {lv_uuid:?} can't be opened: {reason}"
            ))
        })?;
        let runs_abs: Vec<(u64, u64)> = runs.into_iter().map(|(o, l)| (pv_offset + o, l)).collect();
        let size_bytes = lv.size_bytes;
        Ok(Self {
            inner: RunFileSource::new(parent, runs_abs, size_bytes, display_name, None, None, None),
        })
    }
}

impl DataSource for LvSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn metadata(&self) -> &SourceMetadata {
        self.inner.metadata()
    }
}
