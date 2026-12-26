//! OS-independent partition table reading (spec §6, §23/§24): unlike the
//! device/volume listing in `datasource::device_enum` (which leans on
//! `diskutil`/Windows device APIs and therefore only works against a live
//! device), everything here reads a partition table by parsing bytes
//! through the plain `DataSource` trait — so it works identically on a
//! live physical device, a raw/dd image file opened today, and any future
//! image-container backend (E01, VMDK, ...) without modification.
//!
//! Deliberately NOT filesystem parsing (Phase 3) and NOT APFS
//! container-internal volume parsing (Phase 4) — an APFS container disk
//! shows up here as a single GPT partition, same as `diskutil` treats it
//! as its own whole disk.

use crate::datasource::DataSource;
use crate::error::ForensicsError;

pub mod apm;
pub mod bsd;
pub mod dvh;
pub mod gpt;
pub mod mbr;
pub mod recovery;

/// [`detect_filesystem`]'s result: the filesystem name, plus its volume
/// label when one is both readable and actually set. Each filesystem
/// family keeps its label somewhere different -- FAT in the BPB and/or a
/// root-directory entry ([`root_directory_volume_label`]), exFAT in its
/// own differently-shaped root-directory entry
/// ([`exfat_volume_label`]), NTFS in the `$Volume` MFT record's
/// `$VOLUME_NAME` attribute ([`ntfs_volume_label`]) -- `detect_filesystem`
/// picks the right one once it knows which filesystem it's looking at.
pub(crate) struct BootSectorInfo {
    pub filesystem: String,
    pub volume_label: Option<String>,
}

/// Identifies exFAT/NTFS/FAT12/FAT16/FAT32 from an already-read 512-byte
/// boot sector via its BIOS Parameter Block -- the same signature check
/// `mbr::MbrScheme::detect` uses in the other direction (to reject a lone
/// BPB being misread as a real MBR). Reused here to name a filesystem a
/// bare partition type byte/GUID can't distinguish: MBR type 0x07 and
/// GPT's "Microsoft Basic Data" GUID are both shared by NTFS, exFAT, and
/// FAT32 alike. `None` for anything else -- no boot signature, or a
/// filesystem (ext4, APFS, HFS+, Linux swap, ...) that doesn't use this
/// DOS-compatible boot sector layout at all.
pub(crate) fn boot_sector_filesystem(sector: &[u8]) -> Option<BootSectorInfo> {
    if sector.len() < 512 || sector[510..512] != [0x55, 0xAA] {
        return None;
    }
    let oem_name = &sector[3..11];
    if oem_name == b"EXFAT   " {
        return Some(BootSectorInfo {
            filesystem: "exFAT".to_string(),
            // Populated by `detect_filesystem` below, which has the
            // `DataSource` access this pure, sector-only function doesn't.
            volume_label: None,
        });
    }
    if oem_name == b"NTFS    " {
        return Some(BootSectorInfo {
            filesystem: "NTFS".to_string(),
            volume_label: None,
        });
    }
    // BitLocker's Windows 7+ volume header (NTFS host) unambiguously
    // replaces the "NTFS    " OEM name with "-FVE-FS-" (`libyal/libbde`'s
    // own documented signature, see `crypto::bitlocker::format`) -- caught
    // live (2026-09-23): without this check, a locked BitLocker volume
    // fell straight through to the FAT32 heuristic below, which
    // misidentified it as "FAT32" (BitLocker's own header, borrowing the
    // FAT32 BPB layout, coincidentally repeats the literal bytes
    // "FAT32   " at the same offset FAT32 itself uses for its own FSType
    // label -- a red herring baked into the format, not a real FAT32
    // volume). The BitLocker To Go (FAT host) variant shares its OEM name
    // ("MSWIN4.1") with an ordinary, unencrypted FAT32 volume and so isn't
    // safe to call from sector bytes alone -- `detect_filesystem` below
    // confirms it against a real FVE metadata block before labeling it.
    if oem_name == b"-FVE-FS-" {
        return Some(BootSectorInfo {
            filesystem: "BitLocker".to_string(),
            volume_label: None,
        });
    }
    let bytes_per_sector = u16::from_le_bytes([sector[11], sector[12]]);
    let sectors_per_cluster = sector[13];
    let plausible_fat_bpb = [512u16, 1024, 2048, 4096].contains(&bytes_per_sector)
        && sectors_per_cluster != 0
        && sectors_per_cluster.is_power_of_two();
    if !plausible_fat_bpb {
        return None;
    }
    // FAT32 keeps its 8-byte "FSType" label at 0x52 (it repurposes the
    // classic FAT12/16 extended-BPB region at 0x36 for its own fields) and
    // its 11-byte volume label just before that, at 0x47; FAT12/16 keep
    // theirs at 0x36 and 0x2B respectively.
    if &sector[0x52..0x57] == b"FAT32" {
        return Some(BootSectorInfo {
            filesystem: "FAT32".to_string(),
            volume_label: fat_volume_label(sector, 0x47),
        });
    }
    if &sector[0x36..0x3B] == b"FAT16" {
        return Some(BootSectorInfo {
            filesystem: "FAT16".to_string(),
            volume_label: fat_volume_label(sector, 0x2B),
        });
    }
    if &sector[0x36..0x3B] == b"FAT12" {
        return Some(BootSectorInfo {
            filesystem: "FAT12".to_string(),
            volume_label: fat_volume_label(sector, 0x2B),
        });
    }
    // A plausible BPB whose FSType label isn't one of the three known
    // strings (missing, garbled, or a rarer FAT variant) -- still worth
    // reporting as *some* FAT-family volume rather than nothing. Its own
    // volume label, if any, is wherever FAT12/16 keeps it -- the same
    // extended-BPB region this fallback is already inferring from.
    Some(BootSectorInfo {
        filesystem: "FAT".to_string(),
        volume_label: fat_volume_label(sector, 0x2B),
    })
}

/// Reads the 11-byte, space-padded volume label field at `offset` (0x2B
/// for FAT12/16, 0x47 for FAT32).
fn fat_volume_label(sector: &[u8], offset: usize) -> Option<String> {
    parse_fat_label(sector.get(offset..offset + 11)?)
}

/// Decodes an 11-byte, space-padded FAT label field (the BPB's own copy, or
/// a root-directory volume-label entry's repurposed filename field --
/// same 11-byte shape either way). `None` for an unset label
/// (conventionally "NO NAME    "), a blank one, or anything outside
/// printable ASCII -- FAT labels are technically OEM-codepage encoded, not
/// fixed to ASCII, but decoding the right codepage would need to know
/// which one a given volume used; a byte-for-byte non-ASCII label is rare
/// enough in practice that refusing it beats guessing wrong.
fn parse_fat_label(raw: &[u8]) -> Option<String> {
    if raw.len() != 11 || raw.iter().any(|&b| !(0x20..=0x7E).contains(&b)) {
        return None;
    }
    let label = std::str::from_utf8(raw).ok()?.trim_end();
    if label.is_empty() || label.eq_ignore_ascii_case("no name") {
        return None;
    }
    Some(label.to_string())
}

/// FAT's volume label can live in two places: the BPB field
/// [`fat_volume_label`] reads (always present, but easy to leave stale --
/// many modern tools only update the copy below when relabeling a volume)
/// and a root-directory entry with attribute `ATTR_VOLUME_ID` (0x08) -- not
/// a real file, just an ordinary 32-byte directory entry whose own
/// "filename" field is repurposed to hold the label. This one wins over the
/// BPB's when both exist, since it's the one actually kept current.
///
/// FAT12/16 keeps its root directory in a fixed-size area right after the
/// FATs, no cluster chain to follow; FAT32's is an ordinary cluster chain
/// starting at `root_cluster`, of which only the first cluster is read
/// here -- the label entry is created once at format time and essentially
/// always ends up there, well short of a real directory-tree walk. Bounded
/// to 64 KiB either way as a sanity cap against a corrupted entry count.
fn root_directory_volume_label(
    source: &dyn DataSource,
    partition_start: u64,
    boot_sector: &[u8],
    filesystem: &str,
) -> Option<String> {
    const READ_CAP: u64 = 64 * 1024;

    let bytes_per_sector = u16::from_le_bytes([boot_sector[11], boot_sector[12]]) as u64;
    let sectors_per_cluster = boot_sector[13] as u64;
    let reserved_sectors = u16::from_le_bytes([boot_sector[14], boot_sector[15]]) as u64;
    let num_fats = boot_sector[16] as u64;
    if bytes_per_sector == 0 {
        return None;
    }

    let dir_bytes = if filesystem == "FAT32" {
        let sectors_per_fat32 = u32::from_le_bytes(boot_sector[0x24..0x28].try_into().ok()?) as u64;
        let root_cluster = u32::from_le_bytes(boot_sector[0x2C..0x30].try_into().ok()?) as u64;
        if root_cluster < 2 || sectors_per_cluster == 0 {
            return None;
        }
        let data_start =
            partition_start + (reserved_sectors + num_fats * sectors_per_fat32) * bytes_per_sector;
        let cluster_bytes = sectors_per_cluster * bytes_per_sector;
        let cluster_start = data_start + (root_cluster - 2) * cluster_bytes;
        source
            .read_range(cluster_start..cluster_start + cluster_bytes.min(READ_CAP))
            .ok()?
    } else {
        // FAT12/16 (and the unrecognized-FSType "FAT" fallback, assumed to
        // be FAT12/16-shaped -- same assumption `boot_sector_filesystem`
        // already makes for where it reads that fallback's own BPB label).
        let root_entry_count = u16::from_le_bytes([boot_sector[17], boot_sector[18]]) as u64;
        let sectors_per_fat16 = u16::from_le_bytes([boot_sector[22], boot_sector[23]]) as u64;
        let root_dir_start =
            partition_start + (reserved_sectors + num_fats * sectors_per_fat16) * bytes_per_sector;
        let root_dir_bytes = (root_entry_count * 32).min(READ_CAP);
        source
            .read_range(root_dir_start..root_dir_start + root_dir_bytes)
            .ok()?
    };

    dir_bytes
        .chunks_exact(32)
        .find(|entry| entry[11] == 0x08)
        .and_then(|entry| parse_fat_label(&entry[0..11]))
}

/// exFAT has no fixed-offset BPB label field like FAT -- its volume label
/// lives only as a "Volume Label" directory entry (`EntryType` 0x83) in the
/// root directory, which -- unlike FAT12/16's fixed area -- is an ordinary
/// cluster chain starting at `FirstClusterOfRootDirectory`. Only the first
/// cluster is read, same reasoning as FAT32's own root directory: the
/// label entry is written once at format time and essentially always
/// lands there. Offsets are exFAT's own Main Boot Sector layout
/// (Microsoft's exFAT specification, table 4) and Volume Label Directory
/// Entry (§7.3): `CharacterCount` (0 means "no label", not an empty one)
/// followed by up to 11 UTF-16LE characters -- exFAT preserves case and
/// trailing spaces, unlike FAT's space-padded 8.3-derived field, so this
/// only trims trailing whitespace rather than rejecting it as padding.
fn exfat_volume_label(
    source: &dyn DataSource,
    partition_start: u64,
    boot_sector: &[u8],
) -> Option<String> {
    const READ_CAP: u64 = 64 * 1024;

    let cluster_heap_offset = u32::from_le_bytes(boot_sector[88..92].try_into().ok()?) as u64;
    let root_cluster = u32::from_le_bytes(boot_sector[96..100].try_into().ok()?) as u64;
    let bytes_per_sector_shift = boot_sector[108];
    let sectors_per_cluster_shift = boot_sector[109];
    // exFAT's spec bounds these to 9..=12 and 0..=(25 - sector_shift); a
    // wider but still sane range guards the upcoming shifts against a
    // corrupted/non-exFAT sector without rejecting anything real.
    if root_cluster < 2 || bytes_per_sector_shift > 16 || sectors_per_cluster_shift > 32 {
        return None;
    }
    let bytes_per_sector = 1u64 << bytes_per_sector_shift;
    let bytes_per_cluster = bytes_per_sector << sectors_per_cluster_shift;
    let cluster_heap_start = partition_start + cluster_heap_offset * bytes_per_sector;
    let cluster_start = cluster_heap_start + (root_cluster - 2) * bytes_per_cluster;
    let dir_bytes = source
        .read_range(cluster_start..cluster_start + bytes_per_cluster.min(READ_CAP))
        .ok()?;

    dir_bytes.chunks_exact(32).find_map(|entry| {
        if entry[0] != 0x83 {
            return None;
        }
        let char_count = entry[1] as usize;
        if char_count == 0 || char_count > 11 {
            return None;
        }
        let utf16: Vec<u16> = entry[2..2 + char_count * 2]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let label = String::from_utf16(&utf16).ok()?;
        let trimmed = label.trim_end();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    })
}

/// NTFS keeps its volume label in the `$VOLUME_NAME` attribute (type
/// 0x60) of the `$Volume` system file -- MFT record index 3, one of a
/// handful of fixed, well-known indices (`$MFT`=0, `$MFTMirr`=1,
/// `$LogFile`=2, `$Volume`=3, ...). Located via the boot sector's own
/// `$MFT` cluster number and record size; only that one record's own
/// bytes are read, not the whole MFT, and no attempt is made to follow a
/// fragmented `$Volume` record via `$ATTRIBUTE_LIST` (type 0x20) -- it's
/// one of the very first system files ever created, essentially always
/// resident in the MFT's own first extent.
fn ntfs_volume_label(
    source: &dyn DataSource,
    partition_start: u64,
    boot_sector: &[u8],
) -> Option<String> {
    let bytes_per_sector = u16::from_le_bytes([boot_sector[11], boot_sector[12]]) as u64;
    let sectors_per_cluster = boot_sector[13] as u64;
    if bytes_per_sector == 0 || sectors_per_cluster == 0 {
        return None;
    }
    let bytes_per_cluster = sectors_per_cluster * bytes_per_sector;

    let mft_cluster = u64::from_le_bytes(boot_sector[0x30..0x38].try_into().ok()?);
    // A record's size is either directly in clusters (positive), or, far
    // more commonly, 2^|n| bytes when negative -- e.g. -10 means 1024 B --
    // per NTFS's own boot sector convention for this field.
    let clusters_per_mft_record = boot_sector[0x40] as i8;
    let record_size = if clusters_per_mft_record > 0 {
        clusters_per_mft_record as u64 * bytes_per_cluster
    } else {
        let shift = (-(clusters_per_mft_record as i32)) as u32;
        if shift >= 64 {
            return None;
        }
        1u64 << shift
    };
    if !(256..=4096).contains(&record_size) {
        return None; // sanity bound -- a real MFT record size always is
    }

    let mft_start = partition_start + mft_cluster * bytes_per_cluster;
    const VOLUME_RECORD_INDEX: u64 = 3;
    let record_start = mft_start + VOLUME_RECORD_INDEX * record_size;
    let mut record = source
        .read_range(record_start..record_start + record_size)
        .ok()?;
    if record.len() < 0x30 || &record[0..4] != b"FILE" {
        return None;
    }
    apply_ntfs_fixup(&mut record)?;

    let mut offset = u16::from_le_bytes([record[0x14], record[0x15]]) as usize;
    while offset + 8 <= record.len() {
        let attr_type = u32::from_le_bytes(record[offset..offset + 4].try_into().ok()?);
        if attr_type == 0xFFFF_FFFF {
            break; // end-of-attributes marker
        }
        let attr_len = u32::from_le_bytes(record[offset + 4..offset + 8].try_into().ok()?) as usize;
        if attr_len < 8 || offset + attr_len > record.len() {
            break; // corrupted length -- stop rather than read out of bounds
        }
        let non_resident = record[offset + 8];
        if attr_type == 0x60 && non_resident == 0 {
            let content_len =
                u32::from_le_bytes(record[offset + 0x10..offset + 0x14].try_into().ok()?) as usize;
            let content_offset =
                u16::from_le_bytes([record[offset + 0x14], record[offset + 0x15]]) as usize;
            let content_start = offset + content_offset;
            let content_end = content_start + content_len;
            if content_end > record.len() {
                return None;
            }
            let utf16: Vec<u16> = record[content_start..content_end]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let label = String::from_utf16(&utf16).ok()?;
            let trimmed = label.trim();
            return (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        offset += attr_len;
    }
    None
}

/// Restores an NTFS record's real per-sector trailing 2 bytes, replaced on
/// disk by the Update Sequence Number for multi-sector-write corruption
/// detection (the "fixup" mechanism every real MFT record uses) -- without
/// this, those bytes read as the USN placeholder rather than real record
/// content, which would corrupt attribute parsing for any attribute
/// crossing a 512-byte boundary. Fails, rather than silently parsing
/// corrupted bytes, if any sector's saved trailer doesn't match the USN --
/// either real corruption, or this code misread the record's own layout.
fn apply_ntfs_fixup(record: &mut [u8]) -> Option<()> {
    let usa_offset = u16::from_le_bytes([record[4], record[5]]) as usize;
    let usa_count = u16::from_le_bytes([record[6], record[7]]) as usize; // includes the USN itself
    if usa_count == 0 || usa_offset + usa_count * 2 > record.len() {
        return None;
    }
    let usn = [record[usa_offset], record[usa_offset + 1]];
    for i in 0..usa_count - 1 {
        let sector_end = i * 512 + 510;
        if sector_end + 2 > record.len() {
            break;
        }
        if record[sector_end] != usn[0] || record[sector_end + 1] != usn[1] {
            return None;
        }
        record[sector_end] = record[usa_offset + 2 + i * 2];
        record[sector_end + 1] = record[usa_offset + 3 + i * 2];
    }
    Some(())
}

/// Reads the 512-byte sector at `start` (a partition's own start offset),
/// runs [`boot_sector_filesystem`] against it, then looks for a volume
/// label beyond the boot sector itself: a root-directory entry
/// ([`root_directory_volume_label`], preferred over the BPB's own copy)
/// for the FAT family, exFAT's own root-directory entry
/// ([`exfat_volume_label`]), or NTFS's `$Volume` MFT record
/// ([`ntfs_volume_label`]).
pub(crate) fn detect_filesystem(source: &dyn DataSource, start: u64) -> Option<BootSectorInfo> {
    // An APFS container has no DOS boot sector -- its first block is an NX
    // superblock (`NXSB` magic). Recognized here so an "Apple APFS"
    // partition's "detected filesystem" column isn't blank (§7); the
    // volumes themselves are enumerated separately (`crate::apfs`).
    if crate::apfs::looks_like_container(source, start) {
        return Some(BootSectorInfo {
            filesystem: "APFS".to_string(),
            volume_label: None,
        });
    }

    // EFS (IRIX before XFS): superblock at block 1, no DOS boot sector.
    if crate::filesystem::efs::probe_signature(source, start) {
        return Some(BootSectorInfo {
            filesystem: "EFS".to_string(),
            volume_label: None,
        });
    }

    // ReFS has no boot signature either (its volume header carries "ReFS" at
    // byte 3 and "FSRS" at 16, but nothing at 510), so the DOS-sector test
    // below would never name it. Its label needs a mount, not read here.
    if crate::filesystem::refs::probe_signature(source, start) {
        return Some(BootSectorInfo {
            filesystem: "ReFS".to_string(),
            volume_label: None,
        });
    }

    // HFS+/HFSX has no DOS boot sector either -- its signature lives at byte
    // 1024, never in the first 512 bytes `boot_sector_filesystem` below
    // reads. Recognized here for the same reason as APFS above (an
    // `Apple_HFS`/GPT "Apple HFS" partition's detected-filesystem column);
    // the volume's own label needs a full mount (`filesystem::hfsplus`), not
    // fetched at this cheap probe stage.
    if let Some(fs_type) = crate::filesystem::hfsplus::probe_signature(source, start) {
        return Some(BootSectorInfo {
            filesystem: fs_type.to_string(),
            volume_label: None,
        });
    }

    // Classic HFS ("Mac OS Standard") shares HFS+'s own boot-sector-less,
    // byte-1024 signature convention -- same reasoning as the probe above,
    // just a different two-byte magic ("BD" vs "H+"/"HX").
    if let Some(fs_type) = crate::filesystem::hfs::probe_signature(source, start) {
        return Some(BootSectorInfo {
            filesystem: fs_type.to_string(),
            volume_label: None,
        });
    }

    // The Unix filesystems keep their signature inside the volume, not in a DOS
    // boot sector.
    if let Some(info) = linux_signature(source, start) {
        return Some(info);
    }

    // UFS1/UFS2 (the BSDs, Solaris): a superblock 8 or 64 KiB into the volume.
    if let Some(p) = crate::filesystem::ufs::probe_signature(source, start) {
        return Some(BootSectorInfo {
            filesystem: p.version.to_string(),
            volume_label: p.label,
        });
    }

    let sector = source.read_range(start..start + 512).ok()?;
    let mut info = boot_sector_filesystem(&sector)?;

    // BitLocker To Go (FAT host) shares its OEM name ("MSWIN4.1") with an
    // ordinary, unencrypted FAT32 volume, so `boot_sector_filesystem`
    // above can't tell them apart from the boot sector alone the way it
    // does for the NTFS-host variant's unambiguous "-FVE-FS-" OEM name.
    // Confirmed here instead: a real FVE metadata block must actually be
    // readable at one of the header's own claimed offsets before this
    // overrides the FAT32 guess.
    if info.filesystem == "FAT32" && &sector[3..11] == b"MSWIN4.1" {
        if let Ok(header) = crate::crypto::bitlocker::format::parse_volume_header(&sector) {
            let confirmed = header.metadata_block_offsets.iter().any(|&off| {
                off != 0
                    && source
                        .read_range(start + off..start + off + 8)
                        .map(|b| b.starts_with(b"-FVE-FS-"))
                        .unwrap_or(false)
            });
            if confirmed {
                return Some(BootSectorInfo {
                    filesystem: "BitLocker".to_string(),
                    volume_label: None,
                });
            }
        }
    }

    let bpb_label = info.volume_label.take();
    info.volume_label = match info.filesystem.as_str() {
        "FAT12" | "FAT16" | "FAT32" | "FAT" => {
            root_directory_volume_label(source, start, &sector, &info.filesystem).or(bpb_label)
        }
        "exFAT" => exfat_volume_label(source, start, &sector),
        "NTFS" => ntfs_volume_label(source, start, &sector),
        _ => None,
    };
    Some(info)
}

/// A Linux volume told by its signature: ext2/3/4 (the superblock's magic at
/// 1080, with a believable block count and size, and the feature flags that tell
/// the three apart), XFS, LUKS, an LVM2 physical volume, swap, Btrfs. The label
/// of an ext volume is its superblock's.
pub(crate) fn linux_signature(source: &dyn DataSource, start: u64) -> Option<BootSectorInfo> {
    let head = source.read_range(start..start.checked_add(4096)?).ok()?;
    if head.len() < 2048 {
        return None;
    }
    let le16 = |at: usize| Some(u16::from_le_bytes(head.get(at..at + 2)?.try_into().ok()?));
    let le32 = |at: usize| Some(u32::from_le_bytes(head.get(at..at + 4)?.try_into().ok()?));
    let named = |name: &str, label: Option<String>| BootSectorInfo {
        filesystem: name.to_string(),
        volume_label: label,
    };
    if le16(1024 + 56) == Some(0xEF53)
        && le32(1024 + 4).is_some_and(|b| b > 0)
        && le32(1024 + 24).is_some_and(|l| l <= 6)
    {
        let incompat = le32(1024 + 0x60).unwrap_or(0);
        let name = if incompat & 0x40 != 0 || le32(1024 + 0x64).unwrap_or(0) & 0x0F != 0 {
            "ext4"
        } else if le32(1024 + 0x5C).unwrap_or(0) & 4 != 0 {
            "ext3"
        } else {
            "ext2"
        };
        let label: String = head
            .get(1024 + 120..1024 + 136)?
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| char::from(b))
            .collect();
        return Some(named(name, Some(label).filter(|l| !l.is_empty())));
    }
    if head.starts_with(b"XFSB") {
        return Some(named("XFS", None));
    }
    if head.starts_with(b"LUKS\xba\xbe") {
        return Some(named("LUKS", None));
    }
    if head.get(512..520) == Some(b"LABELONE") {
        return Some(named("LVM2", None));
    }
    if head.get(4086..4096) == Some(b"SWAPSPACE2") {
        return Some(named("Linux swap", None));
    }
    if let Ok(sb) = source.read_range(start + 0x10000..start + 0x10000 + 0x48) {
        if sb.get(0x40..0x48) == Some(b"_BHRfS_M") {
            return Some(named("Btrfs", None));
        }
    }
    None
}

pub trait PartitionScheme: Send + Sync {
    fn name(&self) -> &'static str;
    fn detect(&self, source: &dyn DataSource) -> bool;
    fn parse(&self, source: &dyn DataSource) -> Result<Vec<PartitionEntry>, ForensicsError>;
}

#[derive(Debug, Clone)]
pub struct PartitionEntry {
    pub start: u64,
    pub end: u64,
    pub size: u64,
    pub partition_type: String,
    pub identifier: Option<String>,
    pub detected_filesystem: Option<String>,
    /// Per-partition label. GPT carries a UTF-16LE name for every entry;
    /// MBR has no such concept, so this is always `None` there.
    pub name: Option<String>,
    /// The filesystem's own volume label, read from the same boot sector
    /// [`detect_filesystem`] already reads for `detected_filesystem` --
    /// distinct from `name` above (a GPT partition-table-level label, set
    /// when the partition was created; this is set by whatever formatted
    /// the filesystem, and is the only label an MBR partition ever has).
    /// Only ever populated for FAT12/16/32 today -- see
    /// [`BootSectorInfo`]'s own doc comment for why exFAT/NTFS aren't yet.
    pub volume_label: Option<String>,
    /// GPT's 64 attribute bits (0: required by the platform, 1: ignored by
    /// firmware, 2: legacy-bootable, 48-63: the partition type's own); `None`
    /// for every other scheme.
    pub attributes: Option<u64>,
}

/// One row of a rendered partition table: either a real partition, or a
/// synthesized gap the schemes above don't produce directly.
#[derive(Debug, Clone)]
pub enum TableRow {
    Partition(PartitionEntry),
    Unallocated { start: u64, end: u64, size: u64 },
}

/// Sorts `entries` by `start` and synthesizes `TableRow::Unallocated` rows
/// for any gap before the first entry, between two entries, or after the
/// last entry and `total_len`. Touching/adjacent entries never produce a
/// spurious zero-size gap row.
pub fn layout_with_gaps(mut entries: Vec<PartitionEntry>, total_len: u64) -> Vec<TableRow> {
    entries.sort_by_key(|e| e.start);

    let mut rows = Vec::with_capacity(entries.len() * 2 + 1);
    let mut cursor = 0u64;
    for entry in entries {
        if entry.start > cursor {
            rows.push(TableRow::Unallocated {
                start: cursor,
                end: entry.start,
                size: entry.start - cursor,
            });
        }
        cursor = cursor.max(entry.end);
        rows.push(TableRow::Partition(entry));
    }
    if total_len > cursor {
        rows.push(TableRow::Unallocated {
            start: cursor,
            end: total_len,
            size: total_len - cursor,
        });
    }
    rows
}

/// Registered [`PartitionScheme`]s tried in order against a source, first
/// match wins. Order matters: a GPT disk's LBA0 is always a protective MBR
/// (boot signature + one `0xEE` entry spanning the disk), which would
/// satisfy a naive MBR detector run first — `gpt::GptScheme` is registered
/// ahead of `mbr::MbrScheme` specifically to resolve that, rather than
/// teaching `MbrScheme` to special-case GPT itself.
pub struct PartitionSchemeRegistry {
    schemes: Vec<Box<dyn PartitionScheme>>,
}

impl PartitionSchemeRegistry {
    pub fn with_defaults() -> Self {
        Self {
            schemes: vec![
                Box::new(gpt::GptScheme),
                Box::new(dvh::DvhScheme),
                Box::new(bsd::BsdLabelScheme),
                Box::new(mbr::MbrScheme),
                Box::new(apm::ApmScheme),
            ],
        }
    }

    /// Runs each registered scheme's `detect`, then `parse`, against
    /// `source`, returning the first match's name and entries. `None` if
    /// no registered scheme recognizes the source.
    pub fn identify(
        &self,
        source: &dyn DataSource,
    ) -> Result<Option<(&'static str, Vec<PartitionEntry>)>, ForensicsError> {
        for scheme in &self.schemes {
            // A scheme meeting a table it does not expect (untrusted bytes)
            // errs, never takes the caller down -- as `FileSystemRegistry`.
            let guarded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if scheme.detect(source) {
                    Some(scheme.parse(source))
                } else {
                    None
                }
            }));
            let parsed = match guarded {
                Ok(p) => p,
                Err(_) => Some(Err(ForensicsError::FileSystem(format!(
                    "{} : table de partitions illisible",
                    scheme.name()
                )))),
            };
            if let Some(entries) = parsed {
                // A table that is there but empty or unreadable (zeroed entries,
                // a damaged header) may still have its volumes on the disk.
                if !matches!(&entries, Ok(e) if !e.is_empty()) {
                    if let Some(found) = recovered(source) {
                        return Ok(Some(found));
                    }
                }
                let entries = entries?;
                return Ok(Some((scheme.name(), entries)));
            }
        }
        // No table at all: the volumes themselves, if there are any.
        Ok(recovered(source))
    }
}

/// The partitions [`recovery::fallback`] finds, none when it finds none -- a
/// source that makes it panic (an absurd size in a header) has none.
fn recovered(source: &dyn DataSource) -> Option<(&'static str, Vec<PartitionEntry>)> {
    let found =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| recovery::fallback(source)))
            .unwrap_or_default();
    (!found.is_empty()).then_some((recovery::SCHEME_NAME, found))
}

impl Default for PartitionSchemeRegistry {
    fn default() -> Self {
        Self::with_defaults()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn write_fixture(
        bytes: &[u8],
    ) -> (
        tempfile::TempDir,
        crate::datasource::file_source::FileDataSource,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fixture.img");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(bytes).unwrap();
        drop(file); // Windows: FileDataSource opens without FILE_SHARE_WRITE.
        let source = crate::datasource::file_source::FileDataSource::open(&path).unwrap();
        (dir, source)
    }

    fn entry(start: u64, end: u64) -> PartitionEntry {
        PartitionEntry {
            start,
            end,
            size: end - start,
            partition_type: "test".into(),
            identifier: None,
            detected_filesystem: None,
            name: None,
            volume_label: None,
            attributes: None,
        }
    }

    fn fat16_boot_sector_with_label(label: &[u8; 11]) -> [u8; 512] {
        let mut sector = [0u8; 512];
        sector[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes/sector
        sector[13] = 4; // sectors/cluster
        sector[0x36..0x3B].copy_from_slice(b"FAT16");
        sector[0x2B..0x36].copy_from_slice(label);
        sector[510..512].copy_from_slice(&[0x55, 0xAA]);
        sector
    }

    #[test]
    fn reads_a_fat16_volume_label_trimmed_of_padding() {
        let sector = fat16_boot_sector_with_label(b"MY USB     ");
        let info = boot_sector_filesystem(&sector).unwrap();
        assert_eq!(info.filesystem, "FAT16");
        assert_eq!(info.volume_label.as_deref(), Some("MY USB"));
    }

    #[test]
    fn an_unset_fat_volume_label_is_none_not_literally_no_name() {
        let sector = fat16_boot_sector_with_label(b"NO NAME    ");
        let info = boot_sector_filesystem(&sector).unwrap();
        assert_eq!(info.volume_label, None);
    }

    #[test]
    fn a_blank_fat_volume_label_is_none() {
        let sector = fat16_boot_sector_with_label(b"           ");
        let info = boot_sector_filesystem(&sector).unwrap();
        assert_eq!(info.volume_label, None);
    }

    #[test]
    fn a_fat32_volume_label_is_read_from_its_own_offset_not_fat16s() {
        let mut sector = [0u8; 512];
        sector[11..13].copy_from_slice(&512u16.to_le_bytes());
        sector[13] = 8;
        sector[0x52..0x57].copy_from_slice(b"FAT32");
        sector[0x47..0x52].copy_from_slice(b"BACKUP DISK");
        sector[510..512].copy_from_slice(&[0x55, 0xAA]);

        let info = boot_sector_filesystem(&sector).unwrap();
        assert_eq!(info.filesystem, "FAT32");
        assert_eq!(info.volume_label.as_deref(), Some("BACKUP DISK"));
    }

    #[test]
    fn a_bitlocker_ntfs_host_volume_is_never_misread_as_fat32() {
        // Regression: BitLocker's Windows 7+ volume header borrows the
        // FAT32 BPB layout and, at the exact offset FAT32 itself uses for
        // its own "FSType" label, happens to repeat the literal bytes
        // "FAT32   " -- a red herring in the format, not a real FAT32
        // volume. Caught live reloading a real BitLocker-encrypted image,
        // which showed up mislabeled as "FAT32" before this check.
        let mut sector = [0u8; 512];
        sector[0..3].copy_from_slice(b"\xeb\x58\x90");
        sector[3..11].copy_from_slice(b"-FVE-FS-");
        sector[11..13].copy_from_slice(&512u16.to_le_bytes());
        sector[13] = 8;
        sector[0x52..0x57].copy_from_slice(b"FAT32"); // the red herring itself
        sector[510..512].copy_from_slice(&[0x55, 0xAA]);

        let info = boot_sector_filesystem(&sector).unwrap();
        assert_eq!(info.filesystem, "BitLocker");
    }

    #[test]
    fn a_bitlocker_to_go_volume_is_confirmed_against_a_real_fve_metadata_block() {
        // BitLocker To Go shares its OEM name ("MSWIN4.1") with an
        // ordinary FAT32 volume, so this can't be decided from the boot
        // sector alone -- `detect_filesystem` confirms it by actually
        // reading a valid FVE metadata block at one of the header's own
        // claimed offsets.
        let mut sector = [0u8; 512];
        sector[0..3].copy_from_slice(b"\xeb\x58\x90");
        sector[3..11].copy_from_slice(b"MSWIN4.1");
        sector[11..13].copy_from_slice(&512u16.to_le_bytes());
        sector[13] = 8;
        sector[0x52..0x57].copy_from_slice(b"FAT32");
        let metadata_block_offset = 4096u64;
        sector[440..448].copy_from_slice(&metadata_block_offset.to_le_bytes());
        sector[510..512].copy_from_slice(&[0x55, 0xAA]);

        let mut bytes = sector.to_vec();
        bytes.resize(metadata_block_offset as usize + 8, 0);
        bytes[metadata_block_offset as usize..metadata_block_offset as usize + 8]
            .copy_from_slice(b"-FVE-FS-");
        let (_dir, source) = write_fixture(&bytes);

        let info = detect_filesystem(&source, 0).unwrap();
        assert_eq!(info.filesystem, "BitLocker");
    }

    #[test]
    fn an_ordinary_fat32_volume_with_the_mswin_oem_name_stays_fat32() {
        // The common, unencrypted case: no real FVE metadata block exists
        // at the (here, zero/unset) claimed offsets, so this must not be
        // mistaken for BitLocker To Go just from sharing its OEM name.
        let mut sector = [0u8; 512];
        sector[0..3].copy_from_slice(b"\xeb\x58\x90");
        sector[3..11].copy_from_slice(b"MSWIN4.1");
        sector[11..13].copy_from_slice(&512u16.to_le_bytes());
        sector[13] = 8;
        sector[0x52..0x57].copy_from_slice(b"FAT32");
        sector[510..512].copy_from_slice(&[0x55, 0xAA]);
        let (_dir, source) = write_fixture(&sector);

        let info = detect_filesystem(&source, 0).unwrap();
        assert_eq!(info.filesystem, "FAT32");
    }

    #[test]
    fn unix_volumes_are_named_by_their_own_signature() {
        let ext = |incompat: u32, compat: u32, label: &[u8]| {
            let mut v = vec![0u8; 4096];
            v[1024 + 4..1024 + 8].copy_from_slice(&1000u32.to_le_bytes());
            v[1024 + 56..1024 + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
            v[1024 + 0x5C..1024 + 0x60].copy_from_slice(&compat.to_le_bytes());
            v[1024 + 0x60..1024 + 0x64].copy_from_slice(&incompat.to_le_bytes());
            v[1024 + 120..1024 + 120 + label.len()].copy_from_slice(label);
            v
        };
        let name = |bytes: Vec<u8>| {
            let (_dir, source) = write_fixture(&bytes);
            detect_filesystem(&source, 0).map(|i| (i.filesystem, i.volume_label))
        };
        assert_eq!(name(ext(0, 0, b"")), Some(("ext2".into(), None)));
        assert_eq!(name(ext(0, 4, b"")), Some(("ext3".into(), None)));
        assert_eq!(
            name(ext(0x40, 4, b"DATA")),
            Some(("ext4".into(), Some("DATA".into())))
        );
        let mut xfs = vec![0u8; 4096];
        xfs[..4].copy_from_slice(b"XFSB");
        assert_eq!(name(xfs).map(|n| n.0), Some("XFS".into()));
        let mut lvm = vec![0u8; 4096];
        lvm[512..520].copy_from_slice(b"LABELONE");
        assert_eq!(name(lvm).map(|n| n.0), Some("LVM2".into()));
        // The magic alone, with no block count, is not a volume.
        let mut bare = vec![0u8; 4096];
        bare[1024 + 56..1024 + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
        assert_eq!(name(bare), None);
    }

    #[test]
    fn boot_sector_filesystem_alone_never_populates_exfat_or_ntfs_labels() {
        // `boot_sector_filesystem` only ever sees the 512-byte boot
        // sector -- both exFAT's and NTFS's label live elsewhere on disk
        // (`exfat_volume_label`/`ntfs_volume_label`, exercised via
        // `detect_filesystem` in the tests below, which alone has the
        // `DataSource` access needed to read past the boot sector).
        let mut exfat = [0u8; 512];
        exfat[3..11].copy_from_slice(b"EXFAT   ");
        exfat[510..512].copy_from_slice(&[0x55, 0xAA]);
        assert_eq!(boot_sector_filesystem(&exfat).unwrap().volume_label, None);

        let mut ntfs = [0u8; 512];
        ntfs[3..11].copy_from_slice(b"NTFS    ");
        ntfs[510..512].copy_from_slice(&[0x55, 0xAA]);
        assert_eq!(boot_sector_filesystem(&ntfs).unwrap().volume_label, None);
    }

    /// Writes an `ATTR_VOLUME_ID` (0x08) root-directory entry as the first
    /// 32-byte slot at `dir_start` -- everything but its own 11-byte
    /// "filename" field (the label) and attribute byte is left zeroed,
    /// which is fine: `root_directory_volume_label` only ever reads those
    /// two.
    fn write_volume_label_entry(image: &mut [u8], dir_start: usize, label: &[u8; 11]) {
        image[dir_start..dir_start + 11].copy_from_slice(label);
        image[dir_start + 11] = 0x08;
    }

    #[test]
    fn fat16_root_directory_label_wins_over_a_stale_bpb_one() {
        // reserved_sectors=1, num_fats=1, sectors_per_fat16=1 -> root dir
        // starts at sector 2 (byte 1024), sized root_entry_count(16)*32 =
        // 512 B, comfortably inside a 2048-byte image.
        let mut image = vec![0u8; 2048];
        image[11..13].copy_from_slice(&512u16.to_le_bytes());
        image[13] = 4;
        image[14..16].copy_from_slice(&1u16.to_le_bytes());
        image[16] = 1;
        image[17..19].copy_from_slice(&16u16.to_le_bytes());
        image[22..24].copy_from_slice(&1u16.to_le_bytes());
        image[0x36..0x3B].copy_from_slice(b"FAT16");
        image[0x2B..0x36].copy_from_slice(b"NO NAME    "); // stale BPB copy
        image[510..512].copy_from_slice(&[0x55, 0xAA]);
        write_volume_label_entry(&mut image, 1024, b"REAL LABEL ");

        let (_dir, source) = write_fixture(&image);
        let info = detect_filesystem(&source, 0).unwrap();
        assert_eq!(info.filesystem, "FAT16");
        assert_eq!(info.volume_label.as_deref(), Some("REAL LABEL"));
    }

    #[test]
    fn fat32_root_directory_label_is_read_from_its_first_cluster() {
        // reserved_sectors=1, num_fats=1, sectors_per_fat32=1 -> data area
        // starts at sector 2 (byte 1024); sectors_per_cluster=1 -> cluster
        // 2 (root_cluster) is that same first data sector.
        let mut image = vec![0u8; 2048];
        image[11..13].copy_from_slice(&512u16.to_le_bytes());
        image[13] = 1;
        image[14..16].copy_from_slice(&1u16.to_le_bytes());
        image[16] = 1;
        image[0x24..0x28].copy_from_slice(&1u32.to_le_bytes());
        image[0x2C..0x30].copy_from_slice(&2u32.to_le_bytes());
        image[0x52..0x57].copy_from_slice(b"FAT32");
        image[0x47..0x52].copy_from_slice(b"NO NAME    ");
        image[510..512].copy_from_slice(&[0x55, 0xAA]);
        write_volume_label_entry(&mut image, 1024, b"FAT32 DISK ");

        let (_dir, source) = write_fixture(&image);
        let info = detect_filesystem(&source, 0).unwrap();
        assert_eq!(info.filesystem, "FAT32");
        assert_eq!(info.volume_label.as_deref(), Some("FAT32 DISK"));
    }

    #[test]
    fn falls_back_to_the_bpb_label_when_no_root_directory_entry_exists() {
        let mut image = vec![0u8; 2048];
        image[11..13].copy_from_slice(&512u16.to_le_bytes());
        image[13] = 4;
        image[14..16].copy_from_slice(&1u16.to_le_bytes());
        image[16] = 1;
        image[17..19].copy_from_slice(&16u16.to_le_bytes());
        image[22..24].copy_from_slice(&1u16.to_le_bytes());
        image[0x36..0x3B].copy_from_slice(b"FAT16");
        image[0x2B..0x36].copy_from_slice(b"BPB ONLY   ");
        image[510..512].copy_from_slice(&[0x55, 0xAA]);
        // Root directory left all-zero -- no attribute byte is 0x08 there.

        let (_dir, source) = write_fixture(&image);
        let info = detect_filesystem(&source, 0).unwrap();
        assert_eq!(info.volume_label.as_deref(), Some("BPB ONLY"));
    }

    fn exfat_image_with_label(char_count: u8, utf16_bytes: &[u8]) -> Vec<u8> {
        // bytes_per_sector_shift=9 (512 B/sector), sectors_per_cluster_shift=3
        // (8 sectors/cluster = 4096 B/cluster), cluster_heap_offset=4 sectors
        // (byte 2048) -> root_cluster=2 is that same first heap cluster.
        let mut image = vec![0u8; 8192];
        image[3..11].copy_from_slice(b"EXFAT   ");
        image[88..92].copy_from_slice(&4u32.to_le_bytes());
        image[96..100].copy_from_slice(&2u32.to_le_bytes());
        image[108] = 9;
        image[109] = 3;
        image[510..512].copy_from_slice(&[0x55, 0xAA]);
        image[2048] = 0x83; // EntryType: Volume Label
        image[2049] = char_count;
        image[2050..2050 + utf16_bytes.len()].copy_from_slice(utf16_bytes);
        image
    }

    #[test]
    fn exfat_root_directory_label_is_read_from_its_first_cluster() {
        let label = "EXFAT VOL";
        let utf16: Vec<u8> = label.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let image = exfat_image_with_label(label.chars().count() as u8, &utf16);

        let (_dir, source) = write_fixture(&image);
        let info = detect_filesystem(&source, 0).unwrap();
        assert_eq!(info.filesystem, "exFAT");
        assert_eq!(info.volume_label.as_deref(), Some("EXFAT VOL"));
    }

    #[test]
    fn exfat_zero_character_count_means_explicitly_no_label() {
        // Distinct from FAT's "NO NAME" sentinel string -- exFAT's spec
        // gives "no label" an actual, unambiguous encoding (CharacterCount
        // == 0), so there's no trailing-content byte to inspect at all.
        let image = exfat_image_with_label(0, &[]);
        let (_dir, source) = write_fixture(&image);
        let info = detect_filesystem(&source, 0).unwrap();
        assert_eq!(info.volume_label, None);
    }

    #[test]
    fn ntfs_volume_name_is_read_from_the_volume_mft_record_via_fixup() {
        // mft_cluster=1, sectors_per_cluster=8 (4096 B/cluster) -> $MFT
        // starts at byte 4096; clusters_per_mft_record=-10 -> 1024 B/record
        // -> record 3 ($Volume) starts at 4096 + 3*1024 = 7168.
        const RECORD_START: usize = 7168;
        const RECORD_SIZE: usize = 1024;
        let mut image = vec![0u8; RECORD_START + RECORD_SIZE];

        // Boot sector.
        image[3..11].copy_from_slice(b"NTFS    ");
        image[11..13].copy_from_slice(&512u16.to_le_bytes());
        image[13] = 8;
        image[0x30..0x38].copy_from_slice(&1u64.to_le_bytes());
        image[0x40] = (-10i8) as u8;
        image[510..512].copy_from_slice(&[0x55, 0xAA]);

        // MFT record header, USA at 48 (3 entries: the USN itself + one
        // saved trailer per 512-byte sector -- this record spans 2).
        let r = &mut image[RECORD_START..RECORD_START + RECORD_SIZE];
        r[0..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&48u16.to_le_bytes()); // USA offset
        r[6..8].copy_from_slice(&3u16.to_le_bytes()); // USA count
        r[0x14..0x16].copy_from_slice(&56u16.to_le_bytes()); // first attribute
        let usn = [0x01u8, 0x00u8];
        r[48..50].copy_from_slice(&usn); // the USN itself
        r[50..52].copy_from_slice(&[0xAA, 0xBB]); // real sector-0 trailer
        r[52..54].copy_from_slice(&[0xCC, 0xDD]); // real sector-1 trailer
        r[510..512].copy_from_slice(&usn); // on-disk placeholder, sector 0
        r[1022..1024].copy_from_slice(&usn); // on-disk placeholder, sector 1

        // $VOLUME_NAME attribute (resident) at offset 56 -- field offsets
        // relative to the attribute's own start (56): type=0x00, len=0x04,
        // non_resident=0x08, content_length=0x10, content_offset=0x14.
        const ATTR: usize = 56;
        let label = "MY VOLUME";
        let content: Vec<u8> = label.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let attr_len = 24 + content.len();
        r[ATTR..ATTR + 4].copy_from_slice(&0x60u32.to_le_bytes()); // type $VOLUME_NAME
        r[ATTR + 4..ATTR + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        r[ATTR + 0x08] = 0; // non-resident = false
        r[ATTR + 0x10..ATTR + 0x14].copy_from_slice(&(content.len() as u32).to_le_bytes());
        r[ATTR + 0x14..ATTR + 0x16].copy_from_slice(&24u16.to_le_bytes()); // content offset
        r[ATTR + 24..ATTR + 24 + content.len()].copy_from_slice(&content);
        let end_marker_at = ATTR + attr_len;
        r[end_marker_at..end_marker_at + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

        let (_dir, source) = write_fixture(&image);
        let info = detect_filesystem(&source, 0).unwrap();
        assert_eq!(info.filesystem, "NTFS");
        assert_eq!(info.volume_label.as_deref(), Some("MY VOLUME"));
    }

    #[test]
    fn ntfs_fixup_mismatch_is_treated_as_unreadable_rather_than_parsed() {
        // Same layout as above, but the on-disk sector-0 trailer doesn't
        // match the USN the USA claims -- real corruption, or (just as
        // important to catch) this code misreading the record's own
        // offsets. Either way, must come back `None`, never a
        // silently-wrong label parsed from the wrong bytes.
        const RECORD_START: usize = 7168;
        const RECORD_SIZE: usize = 1024;
        let mut image = vec![0u8; RECORD_START + RECORD_SIZE];
        image[3..11].copy_from_slice(b"NTFS    ");
        image[11..13].copy_from_slice(&512u16.to_le_bytes());
        image[13] = 8;
        image[0x30..0x38].copy_from_slice(&1u64.to_le_bytes());
        image[0x40] = (-10i8) as u8;
        image[510..512].copy_from_slice(&[0x55, 0xAA]);

        let r = &mut image[RECORD_START..RECORD_START + RECORD_SIZE];
        r[0..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&48u16.to_le_bytes());
        r[6..8].copy_from_slice(&3u16.to_le_bytes());
        r[48..50].copy_from_slice(&[0x01, 0x00]);
        r[510..512].copy_from_slice(&[0x99, 0x99]); // wrong -- doesn't match the USN

        let (_dir, source) = write_fixture(&image);
        let info = detect_filesystem(&source, 0).unwrap();
        assert_eq!(info.volume_label, None);
    }

    #[test]
    fn no_partitions_is_a_single_full_disk_gap() {
        let rows = layout_with_gaps(vec![], 1000);
        assert!(matches!(
            rows.as_slice(),
            [TableRow::Unallocated {
                start: 0,
                end: 1000,
                size: 1000
            }]
        ));
    }

    #[test]
    fn gap_before_between_and_after() {
        let rows = layout_with_gaps(vec![entry(100, 200), entry(300, 400)], 500);
        assert_eq!(rows.len(), 5);
        assert!(matches!(
            rows[0],
            TableRow::Unallocated {
                start: 0,
                end: 100,
                ..
            }
        ));
        assert!(matches!(rows[1], TableRow::Partition(_)));
        assert!(matches!(
            rows[2],
            TableRow::Unallocated {
                start: 200,
                end: 300,
                ..
            }
        ));
        assert!(matches!(rows[3], TableRow::Partition(_)));
        assert!(matches!(
            rows[4],
            TableRow::Unallocated {
                start: 400,
                end: 500,
                ..
            }
        ));
    }

    #[test]
    fn adjacent_entries_produce_no_spurious_gap() {
        let rows = layout_with_gaps(vec![entry(0, 100), entry(100, 200)], 200);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| matches!(r, TableRow::Partition(_))));
    }

    #[test]
    fn unsorted_input_is_sorted_before_gap_computation() {
        let rows = layout_with_gaps(vec![entry(300, 400), entry(100, 200)], 400);
        let TableRow::Partition(first) = &rows[1] else {
            panic!("expected a partition row");
        };
        assert_eq!(first.start, 100);
    }

    #[test]
    fn gpt_disk_wins_over_its_own_protective_mbr() {
        // Reuses gpt::tests' fixture builder via a small local helper
        // instead of duplicating the byte-layout logic here.
        let image = gpt::tests_support::protective_mbr_and_valid_gpt();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.img");
        std::fs::write(&path, &image).unwrap();
        let source = crate::datasource::file_source::FileDataSource::open(&path).unwrap();

        let (scheme_name, entries) = PartitionSchemeRegistry::with_defaults()
            .identify(&source)
            .unwrap()
            .expect("a scheme should recognize this disk");
        assert_eq!(scheme_name, "GPT");
        assert_eq!(entries.len(), 1);
    }
}
