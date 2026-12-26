//! Native filesystem parsing (cahier des charges §8/§9, Phase 5). Each
//! supported filesystem is read by **direct structure analysis** through
//! the plain [`DataSource`] trait — boot sector / BPB, allocation table,
//! superblock, MFT, bitmaps, B-trees — never by asking the host OS's mount
//! driver or its utilities (§2.4). The same code therefore reads a volume
//! identically on Windows, macOS and Linux regardless of the OS it came
//! from.
//!
//! A parser [`mount`](FileSystemParser::mount)s a volume's `DataSource`
//! (the volume starting at offset 0 of that source) and returns a
//! [`FileSystem`] that can list directories, stat entries, and hand back a
//! file's bytes as its own [`DataSource`].
//!
//! First slice: `fat` (FAT12/16/32), then `exfat`. NTFS and ext follow as
//! separate modules registered alongside them.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use crate::datasource::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

pub mod apfs;
pub mod appledouble;
pub mod archive;
pub mod btrfs;
pub mod carved;
pub mod container;
pub mod decmpfs;
pub mod dhfs;
pub mod efs;
pub mod embedded;
pub mod exfat;
pub mod ext;
pub mod fat;
pub mod graykey;
pub mod hfs;
pub mod hfsplus;
pub mod host;
pub mod ios_backup;
pub(crate) mod lzx;
pub mod ntfs;
pub(crate) mod ole;
pub mod recycle_bin;
pub mod refs;
pub mod resource_fork;
pub mod ufed;
pub mod ufs;
pub mod volume_file;
pub mod xfs;

/// Volume-level facts about a mounted filesystem (§8: type + used/free
/// space, read from the filesystem's own structures, not the OS).
///
/// The summary numbers (`total_bytes`/`used_bytes`/`free_bytes`) are what
/// the volume header and the scan-cache fingerprint need; everything the
/// "Propriétés" view shows beyond type and label is [`FsInfo::properties`],
/// **which each module fills with the facts its own format has** -- a FAT
/// volume its FAT copies, an NTFS one its MFT geometry and dirty flags, an
/// APFS one whether it is sealed. This used to be one flat struct of FAT's
/// boot-sector fields that every module filled in (with zeros, or values
/// derived to fit), so an APFS volume reported "0 FAT" and a made-up sector
/// count.
/// What the naive `"YYYY-MM-DD HH:MM:SS"` strings of a volume mean. Not a
/// detail: the same string is two different instants under the two bases,
/// and the UI must say which (`… LT`, or `… UTC` / `… UTC+02:00` once
/// converted to the display timezone).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TimeBasis {
    /// Stored as UTC (NTFS FILETIME, ext/APFS/HFS+ epoch counts).
    Utc,
    /// The wall clock of whatever machine wrote it, no zone recorded (FAT,
    /// exFAT): "LT" -- shown verbatim, never converted.
    Local,
}

#[derive(Debug, Clone)]
pub struct FsInfo {
    /// The basis of every date this volume lists -- entry dates, and the
    /// [`FsPropertyValue::Timestamp`] rows. ([`FsCreated`] carries its own:
    /// HFS+ stores that one date in local time inside an otherwise-UTC header.)
    pub time_basis: TimeBasis,
    /// `"FAT12"` / `"FAT16"` / `"FAT32"` / `"exFAT"` / `"NTFS 3.1"` / `"ext4"`
    /// / `"HFS+"` / `"APFS"`...
    pub fs_type: String,
    pub label: Option<String>,
    /// Capacity of what the volume can hold. For APFS, whose volume has no
    /// fixed size (space is shared across the container), the *container's*
    /// size.
    pub total_bytes: u64,
    pub used_bytes: u64,
    /// `0` when the format can't say without structures this reader doesn't
    /// walk (an APFS volume's free space lives in the container's Space
    /// Manager) -- the summary is then "used of total", and no "free" row is
    /// listed in [`Self::properties`].
    pub free_bytes: u64,
    /// The module's own facts, in display order (after type and label).
    pub properties: Vec<FsProperty>,
    /// When the filesystem itself was created, when the format records it
    /// (NTFS: `$MFT`'s creation time; ext: `s_mkfs_time`; HFS+: the volume
    /// header's `createDate`; APFS: `apfs_formatted_by`). FAT and exFAT have
    /// no such field.
    pub created: Option<FsCreated>,
}

/// One row of [`FsInfo::properties`]: a stable `key` the UI translates
/// (`fsProperties.<key>`) and a typed [`FsPropertyValue`] it formats in the
/// user's language -- numbers with their locale's separators, sizes in
/// human units, booleans as yes/no. A module never formats text for
/// display: only what has no other form (a UUID, a feature list) is `Text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsProperty {
    pub key: &'static str,
    pub value: FsPropertyValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsPropertyValue {
    /// Shown verbatim (a UUID, a comma-separated feature list, a date).
    Text(String),
    /// A date in the volume's own [`FsInfo::time_basis`].
    Timestamp(String),
    Number(u64),
    /// A size, shown in human units ("1,4 Go").
    Bytes(u64),
    /// A size shown exactly *and* in human units ("1 234 octets = 1,2 Ko").
    ByteCount(u64),
    Bool(bool),
    /// `part` out of `of`, with its percentage ("12 (3 %)").
    Ratio {
        part: u64,
        of: u64,
    },
    /// The row applies to this format, but not to this volume (a FAT12
    /// volume has no clean-shutdown flag): shown as a dash, with the
    /// reason the UI has for that key when it has one.
    NotApplicable,
}

impl FsInfo {
    /// The value of the property listed under `key`, if this module lists it.
    pub fn property(&self, key: &str) -> Option<&FsPropertyValue> {
        self.properties
            .iter()
            .find(|p| p.key == key)
            .map(|p| &p.value)
    }
}

/// The three notations X-Ways quotes a FAT/exFAT 32-bit volume serial in
/// (`BS_VolID`, on-disk byte order as hex; the same four bytes as a
/// little-endian number in hex, and in decimal).
pub(crate) fn serial_rows(raw: Option<[u8; 4]>) -> Vec<FsProperty> {
    let Some(b) = raw else { return Vec::new() };
    let value = u32::from_le_bytes(b);
    vec![
        FsProperty::text(
            "volumeSerialHex",
            format!("{:02X}{:02X}{:02X}{:02X}", b[0], b[1], b[2], b[3]),
        ),
        FsProperty::text("volumeSerialHexRev", format!("{value:08X}")),
        FsProperty::number("volumeSerialDecRev", value as u64),
    ]
}

impl FsProperty {
    pub fn text(key: &'static str, value: impl Into<String>) -> Self {
        Self {
            key,
            value: FsPropertyValue::Text(value.into()),
        }
    }
    pub fn timestamp(key: &'static str, value: impl Into<String>) -> Self {
        Self {
            key,
            value: FsPropertyValue::Timestamp(value.into()),
        }
    }
    pub fn number(key: &'static str, value: u64) -> Self {
        Self {
            key,
            value: FsPropertyValue::Number(value),
        }
    }
    pub fn bytes(key: &'static str, value: u64) -> Self {
        Self {
            key,
            value: FsPropertyValue::Bytes(value),
        }
    }
    pub fn byte_count(key: &'static str, value: u64) -> Self {
        Self {
            key,
            value: FsPropertyValue::ByteCount(value),
        }
    }
    pub fn flag(key: &'static str, value: bool) -> Self {
        Self {
            key,
            value: FsPropertyValue::Bool(value),
        }
    }
    pub fn ratio(key: &'static str, part: u64, of: u64) -> Self {
        Self {
            key,
            value: FsPropertyValue::Ratio { part, of },
        }
    }
    pub fn not_applicable(key: &'static str) -> Self {
        Self {
            key,
            value: FsPropertyValue::NotApplicable,
        }
    }
    /// A `Bool` row, or `NotApplicable` when the volume doesn't track it.
    pub fn maybe_flag(key: &'static str, value: Option<bool>) -> Self {
        value.map_or_else(|| Self::not_applicable(key), |v| Self::flag(key, v))
    }
}

/// When a filesystem was created and where that comes from -- the source is
/// part of the evidence (`$MFT` and an ext superblock's `s_mkfs_time` are not
/// the same kind of witness).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsCreated {
    /// Naive `"YYYY-MM-DD HH:MM:SS"`, like every date in a listing.
    pub timestamp: String,
    /// `"$MFT"`, `"superblock (s_mkfs_time)"`...
    pub source: String,
    pub basis: TimeBasis,
}

/// Best-effort recovery assessment for a deleted *file* (§24), cross-
/// referencing its own recorded extent(s) against the volume's current
/// allocation state -- distinct from "deleted vs. orphaned" (which is about
/// whether the file's *location in the tree* is known), this is about
/// whether its *data* is still there to recover at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RecoveryStatus {
    /// Every cluster (or, for a resident/small file living directly in its
    /// own directory/MFT record, that record itself) this entry once
    /// occupied is still marked free on the volume -- nothing has been
    /// given that space since it was deleted.
    Intact,
    /// At least one cluster this entry once occupied is now marked
    /// allocated by something else -- some or all of its data may already
    /// be overwritten.
    Overwritten,
}

/// One row of [`DirEntry::filesystem_metadata`] -- shown verbatim (label
/// included), not translated, the same convention `DirEntry::attributes`
/// already uses for its own filesystem-specific strings.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetadataField {
    pub label: String,
    pub value: String,
    /// A swatch color (`"#RRGGBB"`) to show next to `value` in the
    /// "Métadonnées" tab -- `None` for every field except a real Finder
    /// tag ([`finder_tag_metadata_fields`]), never invented for anything
    /// else.
    pub color: Option<String>,
    /// `value` is a naive date in the volume's [`FsInfo::time_basis`], to be
    /// shown like an entry's own dates (with its `LT`/`UTC` marker).
    pub timestamp: bool,
}

impl MetadataField {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            color: None,
            timestamp: false,
        }
    }

    pub fn timestamp(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            timestamp: true,
            ..Self::new(label, value)
        }
    }
}

/// Cap on how many bytes of one extended attribute's *value*
/// [`format_xattr_value`] will render in the "Métadonnées" tab's extended-
/// attributes table -- generous for the common case (a quarantine flag, a
/// short plist) while keeping one oversized embedded value from dominating
/// the table. The value is still real data up to this point, never
/// fabricated -- just truncated, clearly marked.
pub(crate) const XATTR_VALUE_DISPLAY_CAP: usize = 512;

/// One `plist::Value` rendered as a single readable line -- recursive over
/// `Array`/`Dictionary` (a Finder tags value is `Array([String("Blue\n0")])`;
/// a Finder comment is just `String(...)`), everything else via its own
/// natural text form. Never invents structure the plist doesn't have -- a
/// nested `Data` blob still shows as hex, not decoded further.
fn format_plist_value(v: &plist::Value) -> String {
    match v {
        plist::Value::String(s) => s.clone(),
        plist::Value::Boolean(b) => b.to_string(),
        plist::Value::Integer(i) => i.to_string(),
        plist::Value::Real(r) => r.to_string(),
        plist::Value::Data(d) => d.iter().map(|b| format!("{b:02x}")).collect(),
        plist::Value::Date(d) => format!("{d:?}"),
        plist::Value::Uid(u) => format!("{u:?}"),
        plist::Value::Array(items) => items
            .iter()
            .map(format_plist_value)
            .collect::<Vec<_>>()
            .join(", "),
        plist::Value::Dictionary(dict) => dict
            .iter()
            .map(|(k, v)| format!("{k}: {}", format_plist_value(v)))
            .collect::<Vec<_>>()
            .join(", "),
        _ => "?".to_string(),
    }
}

/// One extended attribute's displayed value, shared by every module that
/// exposes real xattr bytes (HFS+, APFS). A `com.apple.metadata:*` value
/// (Finder tags, Finder comments, download origin URLs, ...) is almost
/// always a binary property list -- decoded and rendered readably
/// ([`format_plist_value`]) rather than shown as an opaque hex blob, since
/// that's the actual information a forensic reviewer wants (a tag's real
/// name, a comment's real text). Anything else: the real bytes, decoded as
/// UTF-8 when valid (`com.apple.quarantine`, ...), hex otherwise --
/// truncated past [`XATTR_VALUE_DISPLAY_CAP`]. A plist that fails to parse
/// (truncated, corrupt) falls through to the same UTF-8/hex path rather
/// than being silently dropped.
pub(crate) fn format_xattr_value(data: &[u8]) -> String {
    if data.starts_with(b"bplist00") {
        if let Ok(v) = crate::util::plist_value(data) {
            return format_plist_value(&v);
        }
    }
    let (shown, truncated) = if data.len() > XATTR_VALUE_DISPLAY_CAP {
        (&data[..XATTR_VALUE_DISPLAY_CAP], true)
    } else {
        (data, false)
    };
    // One trailing NUL is a C string's terminator (a symlink target in
    // `com.apple.fs.symlink`, ...), not binary content.
    let text = shown.strip_suffix(&[0]).unwrap_or(shown);
    let mut s = match std::str::from_utf8(text) {
        Ok(text) if !text.contains('\0') => text.to_string(),
        _ => shown.iter().map(|b| format!("{b:02x}")).collect::<String>(),
    };
    if truncated {
        s.push_str(&format!(" ... ({} octets au total)", data.len()));
    }
    s
}

const FINDER_TAGS_ATTR: &str = "com.apple.metadata:_kMDItemUserTags";

/// Real Apple system colors (HIG) for each Finder tag color index (1-7);
/// index 0 is "no color" (no swatch, empty string here). Apple documents
/// neither the `_kMDItemUserTags` format nor this table itself -- verified
/// against Eclectic Light Company's own reverse-engineering writeup, a
/// well-established, widely-cited reference for undocumented macOS
/// metadata formats.
const FINDER_TAG_COLOR_HEX: [&str; 8] = [
    "", "#8E8E93", "#34C759", "#AF52DE", "#007AFF", "#FFCC00", "#FF3B30", "#FF9500",
];

/// `com.apple.metadata:_kMDItemUserTags`'s own array-of-strings value,
/// decoded into one field *per tag* (its real name + its real color swatch)
/// instead of one field with every tag joined into a single line -- lets
/// the "Métadonnées" tab show each tag's actual color dot next to its name,
/// the way Finder itself does. Each array element is `"<name>\n<color
/// index>"` (a plain 0-7 digit, `\n`-separated from the name) -- a tag
/// given no explicit color still has a real index (0, "no color"), simply
/// shown without a swatch. `None` for any other attribute, or if this one
/// doesn't parse as the expected shape -- never a hard error, the caller
/// falls back to the generic single-row xattr formatting instead.
pub(crate) fn finder_tag_metadata_fields(
    attr_name: &str,
    data: &[u8],
) -> Option<Vec<MetadataField>> {
    if attr_name != FINDER_TAGS_ATTR || !data.starts_with(b"bplist00") {
        return None;
    }
    let plist::Value::Array(items) = crate::util::plist_value(data).ok()? else {
        return None;
    };
    let fields: Vec<MetadataField> = items
        .into_iter()
        .filter_map(|item| {
            let plist::Value::String(s) = item else {
                return None;
            };
            let (name, color_index) = match s.split_once('\n') {
                Some((n, idx)) => (n, idx.parse::<usize>().unwrap_or(0)),
                None => (s.as_str(), 0),
            };
            let mut field = MetadataField::new(attr_name, name);
            if let Some(hex) = FINDER_TAG_COLOR_HEX
                .get(color_index)
                .filter(|h| !h.is_empty())
            {
                field.color = Some((*hex).to_string());
            }
            Some(field)
        })
        .collect();
    (!fields.is_empty()).then_some(fields)
}

/// `DirEntry::attributes` holds `&'static str` (a small, fixed vocabulary per
/// filesystem module); reading one back from the scan cache interns each
/// distinct name once (leaked, bounded by that vocabulary) to get one.
fn intern_strs<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<&'static str>, D::Error> {
    use serde::Deserialize;
    use std::collections::HashSet;
    use std::sync::Mutex;
    static POOL: Mutex<Option<HashSet<&'static str>>> = Mutex::new(None);
    let names = Vec::<String>::deserialize(d)?;
    let mut guard = POOL.lock().unwrap_or_else(|e| e.into_inner());
    let pool = guard.get_or_insert_with(HashSet::new);
    Ok(names
        .into_iter()
        .map(|n| match pool.get(n.as_str()) {
            Some(&existing) => existing,
            None => {
                let leaked: &'static str = Box::leak(n.into_boxed_str());
                pool.insert(leaked);
                leaked
            }
        })
        .collect())
}

/// One entry in a directory listing (§9). Timestamps are naive strings
/// (`"YYYY-MM-DD HH:MM:SS"`) whose meaning is the volume's
/// [`FsInfo::time_basis`]: UTC for most formats, the writer's wall clock for
/// FAT/exFAT (no zone recorded). The UI marks and converts accordingly.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub logical_size: u64,
    /// Allocated size on the volume (`clusters_used * cluster_size`).
    pub physical_size: u64,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    /// e.g. `["read-only", "hidden"]` — filesystem-specific attribute names.
    #[serde(deserialize_with = "intern_strs")]
    pub attributes: Vec<&'static str>,
    /// The filesystem's own node identifier for this entry — the "inode or
    /// equivalent" of §9. For FAT: the first cluster number.
    pub node_id: u64,
    pub clusters_used: u64,
    /// A directory entry marked deleted (still present in its parent
    /// directory). Its content is recovered best-effort — the original
    /// cluster chain is often partly overwritten (§24: "prise en compte
    /// progressive des fichiers supprimés").
    pub deleted: bool,
    /// For a deleted *file* (§24), a best-effort check of whether its own
    /// data has survived: `None` when the concept doesn't apply (a live
    /// entry, a directory, or a filesystem module that doesn't implement
    /// the check — currently only NTFS does, cross-referencing $Bitmap).
    pub recovery_status: Option<RecoveryStatus>,
    /// A synthetic "virtual file for analysis" (§9) — the volume's own boot
    /// sector (VBR), a FAT copy, or every free cluster concatenated into
    /// one pseudo-file — rather than a real directory entry. `node_id`/
    /// `clusters_used` are meaningless for one (always `0`); `false` for
    /// every entry a directory's own raw bytes actually encode. **Each
    /// filesystem module is expected to expose its own equivalent set**
    /// (exFAT/NTFS/ext: boot sector, allocation table(s)/bitmap/MFT, free
    /// space) when it's implemented — this isn't a FAT-only convention.
    pub virtual_file: bool,
    /// The entry's identity within its volume: where its own record lives
    /// (for FAT, the absolute offset of its 32-byte short entry --
    /// `fat:<hex>`; `fat:root`, `fat:virtual:<name>`; later
    /// `ntfs:mft:<rec>-<seq>`, `ext:inode:<n>`). Unique even for two
    /// deleted entries shown under the same name, and fixed on read-only
    /// evidence -- what the case's file table (`case::file_refs`) keys on.
    /// A `.`/`..` row from `read_dir` carries the address of the directory
    /// it *designates* (this one / its parent), so marking `.` marks the
    /// directory itself; `read_dir_raw`'s literal view keeps each record's
    /// own.
    pub address: String,
    /// Format-specific fields beyond the common ones above (§9: "autres
    /// métadonnées spécifiques au système de fichiers") -- e.g. HFS+'s
    /// owner/group/permissions, NTFS's `$STANDARD_INFORMATION` extras, ext's
    /// uid/gid/full flag set. The "Métadonnées" tab (`FsEntryMetadata.tsx`)
    /// shows these *alongside* the common fields above (dates, attributes,
    /// size, ...) — unlike "Détails", which only shows the common ones, the
    /// point of this tab is to be the exhaustive view, so the two
    /// deliberately overlap. Empty for a virtual/synthetic entry or a module
    /// with nothing further to add (FAT/exFAT: `attributes` above already
    /// covers their whole flag set).
    pub filesystem_metadata: Vec<MetadataField>,
    /// Extended attributes (`xattr`) -- name/value pairs, shown in the
    /// "Métadonnées" tab as their own table, separate from
    /// `filesystem_metadata` above: these are user/OS-attached key-value
    /// data (`com.apple.quarantine`, `com.apple.FinderInfo`, ...), not
    /// structural fields of the entry's own on-disk record. Currently only
    /// HFS+ and APFS populate this (both have a real xattr mechanism); every
    /// other module leaves it empty. A value too large or stored externally
    /// (HFS+'s fork-data attribute record, APFS's `XATTR_DATA_STREAM`) is
    /// never decoded here -- shown as a size placeholder instead, to avoid
    /// resolving a second extent chain just to display one field.
    pub extended_attributes: Vec<MetadataField>,
    /// What this **file** contains besides its own data -- a resource fork,
    /// alternate data streams, an archive's entries -- entered like a
    /// folder (`FileSystem::open_container`, `container::ContainerFs`).
    /// `None` for anything that holds nothing (nearly every entry): known
    /// without any extra read for a resource fork or a stream (the listing
    /// already loaded the record it comes from), never guessed.
    pub children: Option<ChildInfo>,
    /// This entry's own date basis when it isn't its volume's
    /// ([`FsInfo::time_basis`]) -- an entry inside an archive: a ZIP's DOS
    /// date is its writer's local time even on a UTC volume. `None`: the
    /// volume's. Never written to the scan cache (`skip`): only container
    /// elements set it, and the cache only holds a volume's own entries.
    #[serde(skip)]
    pub time_basis: Option<TimeBasis>,
}

/// What kind of element a file's children are (`DirEntry::children`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ChildKind {
    /// HFS+/APFS resource fork.
    ResourceFork,
    /// NTFS alternate data streams.
    Ads,
    /// An archive's entries (zip, tar, ...).
    Archive,
    /// The resources of a classic Mac resource fork (`resource_fork`).
    Resources,
    /// A `._name` AppleDouble file (`appledouble`) -- its resource fork and
    /// Finder info, on a filesystem with no native concept of either.
    AppleDouble,
    /// Files the container carries inside itself (`embedded`: an Office
    /// document's pictures, a PDF's attachments, an image's thumbnail...).
    /// Last, so an older scan cache's values stay valid.
    Embedded,
}

/// What the case holds under a file once its content is included: archive
/// entries ("Inclure le contenu des archives") and embedded files
/// ("Inclure les fichiers incorporés"), directly under it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IncludedElements {
    pub archive: u32,
    pub embedded: u32,
}

/// A file's children, as far as a directory listing can say
/// (`DirEntry::children`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChildInfo {
    pub kind: ChildKind,
    /// `None` while unknown -- e.g. an archive recognized by its extension
    /// but not opened yet.
    pub count: Option<u32>,
}

/// One piece of a file's data **as stored** (`FileSystem::raw_streams`):
/// the compressed bytes of a compressed file, the attribute a compression
/// header lives in, a resource fork that is really compression storage...
/// `label` is shown verbatim (a technical name such as `com.apple.decmpfs`,
/// like the "Métadonnées" tab's own field names -- not translated).
#[derive(Clone)]
pub struct RawStream {
    pub label: String,
    pub source: Arc<dyn DataSource>,
}

/// A mounted, read-only filesystem. Cheap to construct (`mount` reads only
/// the boot sector / superblock); `read_dir` reads a directory's own
/// clusters/blocks on demand, `info` may scan the allocation table.
/// How a volume itself decides whether two names denote the same entry --
/// the rule the filesystem that *wrote* the volume applies, not a UI
/// preference. Resolving a path has to use the volume's own rule: matching
/// case-insensitively on a case-sensitive volume can silently open the
/// wrong file when `Report.doc` and `report.doc` both exist (two distinct
/// pieces of evidence, one of them then never reachable by path), while
/// matching case-sensitively on a case-insensitive one makes a perfectly
/// valid path simply not resolve.
///
/// Read from the volume where the format records it ([`hfsplus`]'s HFSX
/// `keyCompareType`, [`apfs`]'s `APFS_INCOMPAT_CASE_INSENSITIVE`), and
/// fixed by the format itself where it isn't (FAT/exFAT/NTFS are always
/// case-insensitive; ext is case-sensitive).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameCompare {
    /// Two names match only if they are identical -- ext2/3/4, and a
    /// case-sensitive HFSX or APFS volume.
    Sensitive,
    /// Two names match when they differ only by case -- FAT, exFAT, NTFS,
    /// standard HFS+, and a (default) case-insensitive APFS volume.
    Insensitive,
}

impl NameCompare {
    pub fn eq(self, a: &str, b: &str) -> bool {
        match self {
            NameCompare::Sensitive => a == b,
            NameCompare::Insensitive => eq_ignore_case(a, b),
        }
    }
}

/// Case-insensitive comparison over the **whole** of Unicode, not just
/// ASCII: `str::eq_ignore_ascii_case` (what every module here used to call)
/// leaves `DOSSIER.TXT` and `dossier.txt` matching but `ÉTÉ.txt` and
/// `été.txt` not, which on a case-insensitive volume is simply a wrong
/// answer for any non-ASCII name -- and non-ASCII names are the norm, not
/// the exception, on the macOS and Windows volumes this reader targets.
///
/// Compares the lowercase mappings lazily, char by char, so nothing is
/// allocated per comparison (a path resolution runs this across every entry
/// of a directory).
///
/// **Deliberately no Unicode normalization**: HFS+ stores decomposed names
/// (a variant of NFD) while most other sources produce composed (NFC) ones,
/// so `é` written as one code point and as `e`+`◌́` still compare unequal
/// here. Fixing that needs a real normalization table and is a separate
/// piece of work -- see `TODO.md`; this function deliberately does one
/// thing correctly rather than two things approximately.
fn eq_ignore_case(a: &str, b: &str) -> bool {
    let mut a = a.chars().flat_map(char::to_lowercase);
    let mut b = b.chars().flat_map(char::to_lowercase);
    loop {
        match (a.next(), b.next()) {
            (None, None) => return true,
            (x, y) if x != y => return false,
            _ => {}
        }
    }
}

pub trait FileSystem: Send + Sync {
    fn info(&self) -> Result<FsInfo, ForensicsError>;
    /// The volume's own name-matching rule (see [`NameCompare`]). No
    /// default on purpose: a module that doesn't state its rule explicitly
    /// is a module whose path resolution nobody has thought about, and
    /// guessing wrong is silent in both directions.
    fn name_compare(&self) -> NameCompare;
    /// Lists `path` (POSIX-style: `"/"`, `"/DIR/SUB"`). Deleted entries are
    /// included with `deleted: true`.
    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError>;
    /// The bytes of the file **or directory** at `path`, as its own
    /// `DataSource` (offsets mapped through its cluster/block run-list) —
    /// a directory's raw bytes are its own entry table, exactly what
    /// [`read_dir`](Self::read_dir) parses, so it can be opened and
    /// inspected (hex, text, …) the same way a file is (§9: "as if it
    /// were a plain file").
    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError>;
    /// [`open_file`](Self::open_file), disambiguated: several entries of a
    /// directory can share one name -- typically deleted ones, whose lost
    /// first character FAT shows as `_` -- and `address` (the entry's own,
    /// as [`read_dir`](Self::read_dir) listed it) picks the right one,
    /// falling back to the first name match. The default ignores it, for a
    /// filesystem where a name is always unique.
    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        let _ = address;
        self.open_file(path)
    }
    /// The root directory's own [`DirEntry::address`] -- it has no record
    /// in any parent, so no listing ever reports it.
    fn root_address(&self) -> String {
        "root".to_string()
    }

    /// Roughly how many entries a full tree walk will find, when the volume
    /// records it cheaply (HFS+ `fileCount`/`folderCount`, APFS's object
    /// counters) -- drives a determinate progress bar for the inventory's
    /// tree step. `None` (FAT, exFAT, NTFS, ext: no cheap count) keeps it
    /// indeterminate. An estimate only: deleted entries, virtual files and
    /// stale counters make the walk overshoot or undershoot it.
    fn estimated_entries(&self) -> Option<u64> {
        None
    }

    /// Whether the *deleted* directory at `address` can still be read as
    /// one -- its content may since have been overwritten (FAT frees the
    /// chain of a deleted directory, so its clusters can be reused). The
    /// inventory's tree walk enters a deleted directory only when this
    /// holds. Default `true`: a module with no deleted directory in a live
    /// listing never gets asked.
    fn deleted_dir_is_intact(&self, address: &str) -> bool {
        let _ = address;
        true
    }
    /// A directory's own entries, read directly from its raw bytes rather
    /// than through the curated [`read_dir`](Self::read_dir) view: every
    /// record actually found (`.`/`..`, a stray volume-label entry, a
    /// deleted one) rather than the filtered, sorted listing. This is the
    /// "interpret the raw bytes of a directory opened like a file" view
    /// (§9) — it also works on a **deleted** directory, which
    /// [`read_dir`](Self::read_dir) can't resolve a path into, recovered
    /// best-effort from its recorded first cluster (§24). `address` picks
    /// among same-named entries, as for [`open_entry`](Self::open_entry).
    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError>;
    /// Metadata for **one** selected entry, beyond what its own row in
    /// [`read_dir`](Self::read_dir) already carries in
    /// [`DirEntry::filesystem_metadata`] -- for a format where the full set
    /// is only affordable to compute per-file, never per-row of a whole
    /// directory listing. Default: nothing extra, correct for every module
    /// whose ordinary listing record already *is* the file's full on-disk
    /// record (FAT/exFAT/ext/HFS+/APFS all put everything cheap directly on
    /// the `DirEntry`). NTFS is the one override: its `$FILE_NAME`-only
    /// listing row (module doc, `to_dir_entry_from_key`) deliberately never
    /// opens the full MFT record, so this is where that record gets opened
    /// -- paid once, for the one file actually being looked at, never for
    /// every row of a directory.
    fn extra_metadata(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<MetadataField>, ForensicsError> {
        let _ = (path, address);
        Ok(Vec::new())
    }
    /// A second, whole-volume pass beyond the normal tree walk (`read_dir`/
    /// `walk_dirs`) -- deleted and orphaned entries a live directory listing
    /// structurally can't show at all (§9). Default: none. FAT/exFAT need no
    /// second pass -- a deleted entry there is still physically present in
    /// its live parent's own raw bytes, found "for free" by a normal
    /// `read_dir`. NTFS is the opposite: deleting a file removes its $I30
    /// index entry immediately, so recovering it means scanning every MFT
    /// record (potentially millions) -- too expensive to run inline with
    /// `read_dir`. Callers run this as part of the background volume
    /// inventory (§9), never synchronously. `sink` returns `false` to stop
    /// early (cancellation).
    fn scan_unreachable(&self, sink: &mut dyn FnMut(UnreachableEntry) -> bool) {
        let _ = sink;
    }

    /// The deleted entries recovered under the directory at `path`: those
    /// whose recorded parent is that directory, still there and the same one
    /// -- they belong in its listing, beside its live entries, not in the
    /// orphans folder (X-Ways' "Path unknown" holds only what has no known
    /// parent). `None`: this module has them from the scan and it has not
    /// finished yet -- the caller starts it in the background and asks again
    /// when it is done. Default `Some(vec![])`: nothing to add (FAT and exFAT
    /// list their deleted entries inline; others have none).
    fn deleted_children(&self, path: &str) -> Option<Vec<DirEntry>> {
        let _ = path;
        Some(Vec::new())
    }

    /// The name of the folder this module lists its recovered orphans in at
    /// its root (NTFS: `[orphans]`, or `[orphans] (2)`... when a real entry of
    /// the root bears that name), when it lists one -- a branch of its own
    /// beside the root, told by its address
    /// ([`crate::inventory::is_orphans_bucket`]), never by its name. Default:
    /// none.
    fn orphans_folder(&self) -> Option<String> {
        None
    }

    /// Whether [`Self::scan_unreachable_with_progress`] does real work --
    /// the inventory then runs it as its own first step (with a progress
    /// bar) instead of folding it into the end of the tree walk. Default
    /// `false`; NTFS and ext say `true`.
    fn has_unreachable_scan(&self) -> bool {
        false
    }

    /// Re-points each entry's `parent_address` at the address of the
    /// unreachable directory in `entries` it belongs to, when this module
    /// matches a child to its deleted parent more loosely than by exact
    /// address -- what the volume inventory then files it under. NTFS: by
    /// record number (a child's parent reference keeps the sequence number
    /// its folder had before deletion, which then changed). It may also add
    /// the folders its listing of the orphans invents for children whose
    /// parent is gone (NTFS's "Unknown directory"), so that the inventory
    /// files them as the listing shows them. Default: exact addresses already
    /// match.
    fn link_unreachable(&self, entries: &mut Vec<UnreachableEntry>) {
        let _ = entries;
    }

    /// The archives whose content the case includes ("Inclure le contenu
    /// des archives"), by full composed address, with their element counts
    /// -- the only archives browsing shows and enters (X-Ways' behaviour).
    /// Handled by `container::ContainerFs`, which wraps every mounted
    /// filesystem; default: nothing to do.
    fn set_included_archives(&self, archives: HashMap<String, IncludedElements>) {
        let _ = archives;
    }

    /// Hands the volume the files carving found in its raw bytes
    /// (`carved::CarvedFs`), which it then lists in a `[carving]` folder at its
    /// root beside its own tree -- whatever that tree is, readable or not.
    /// Handled by `container::ContainerFs`, which wraps every mounted
    /// filesystem; default: nothing to do.
    fn set_carved_files(&self, carved: Option<Arc<carved::CarvedFs>>) {
        let _ = carved;
    }

    /// Hands this filesystem a scan result loaded from the on-disk scan
    /// cache, so whatever it keeps in memory for browsing (NTFS's
    /// `[orphans]` index) is ready without scanning. Default: nothing to
    /// prime.
    fn preload_unreachable(&self, entries: Vec<UnreachableEntry>) {
        let _ = entries;
    }

    /// [`Self::scan_unreachable`] plus a `progress(scanned, total)` callback
    /// (records examined out of the total to examine), for the inventory's
    /// progress bar. Default: no progress, no total -- FAT/exFAT have
    /// nothing to scan. NTFS overrides it (its MFT record count is known
    /// up front).
    fn scan_unreachable_with_progress(
        &self,
        sink: &mut dyn FnMut(UnreachableEntry) -> bool,
        progress: &mut dyn FnMut(u64, u64),
    ) {
        let _ = progress;
        self.scan_unreachable(sink);
    }

    /// Installs a cache for [`Self::scan_unreachable`]'s own results, for
    /// whatever a filesystem module builds from them behind a virtual folder
    /// (NTFS's `[orphans]`, both its top-level listing and each
    /// recovered subtree reconstructed underneath -- see
    /// `NtfsFs::children_of`) -- the app mounts a fresh instance for every
    /// single command (cheap for everything else), so without this, the
    /// scan [`Self::scan_unreachable`]'s own doc comment calls "too
    /// expensive to run inline with `read_dir`" would instead run again on
    /// every listing of and every navigation into that folder, for as long
    /// as the volume stays open. The cache is a plain `OnceLock`: the app
    /// owns one per open volume (keyed by its own runtime source id, so a
    /// close/reopen starts fresh) and hands the same `Arc` to every mount of
    /// it -- the first read populates it, every later one reads it back.
    /// Default: no-op -- only a filesystem module with such a folder needs
    /// this.
    fn install_unreachable_cache(&mut self, cache: Arc<std::sync::OnceLock<UnreachableScan>>) {
        let _ = cache;
    }

    /// The elements inside the file at `address` (a [`DirEntry::children`]
    /// that was `Some`), as a small filesystem of their own -- a resource
    /// fork is one entry, an archive a whole tree. Entries carry their own
    /// *local* addresses; [`container::ContainerFs`] composes them with the
    /// file's (`<file address>!<local address>`) and resolves paths that go
    /// through the file. Default: `None` -- no file of this module holds
    /// anything.
    ///
    /// **Every method of this trait must also be forwarded by
    /// [`container::ContainerFs`]**, which wraps each mounted filesystem
    /// (see [`FileSystemRegistry::mount`]): a method it forgets silently
    /// falls back to its default -- its test
    /// (`container::tests::every_method_is_forwarded`) lists them all.
    fn open_container(&self, address: &str) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
        let _ = address;
        Ok(None)
    }

    /// The file's data **as stored**, when that differs from what
    /// [`open_entry`](Self::open_entry) reads: a compressed file's content
    /// reads decompressed, its stored form -- what a "Données brutes" view
    /// shows -- is one or several other streams (the compressed bytes, the
    /// attribute holding the compression header...). Default (and the answer
    /// for every ordinary file and directory): empty, meaning *the stored
    /// data is the content itself*, so nothing is read to say so.
    fn raw_streams(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<RawStream>, ForensicsError> {
        let _ = (path, address);
        Ok(Vec::new())
    }

    /// How many threads reading through this volume *at once* can actually
    /// go faster for it, not just contend with each other -- what a
    /// multithreaded whole-volume walk (the file-type-identification
    /// treatment, `src-tauri/src/commands/treatment_commands/`) clamps its
    /// own worker count to, on top of whatever the user's own thread-count
    /// setting already asks for. Default `usize::MAX` (no opinion, defer
    /// entirely to the caller): true for FAT/exFAT/ext/HFS+/HFS/APFS, whose
    /// reads go straight through `DataSource::read_at`, `&self` and
    /// thread-safe by the trait's own contract. **NTFS is the one exception**
    /// (overridden there): every read serializes on one shared `Mutex`
    /// (`NtfsInner::with_reader`, needed because the `ntfs` crate's own API
    /// borrows a reader rather than holding one), so beyond a handful of
    /// threads, more only adds lock contention -- burning CPU with no extra
    /// throughput -- and, worse, starves any *other* command needing the
    /// same volume (an ordinary directory listing while the treatment runs)
    /// behind an ever-growing queue of worker threads all fighting for that
    /// one lock. Caught live (2026-09-30) on a real, large NTFS case
    /// (`[orphans]`, tens of thousands of entries): the whole app, not
    /// just the treatment, became sluggish for the run's entire duration.
    fn preferred_read_concurrency(&self) -> usize {
        usize::MAX
    }
    /// Every attribute name this file system's entries can carry
    /// (`DirEntry::attributes`) -- what the browser's "Attributs" filter
    /// offers for the volume, only the ones relevant to its format (not
    /// FAT's "archive" on ext). Empty: no opinion (the filter then offers
    /// what it sees).
    fn attribute_names(&self) -> Vec<&'static str> {
        Vec::new()
    }
    /// When `address` is a table of records (NTFS's `$MFT`), the address
    /// prefix of the entry whose own record holds byte `offset` of it
    /// (`ntfs:<record>-`): a raw search's hit in a record -- a file's name,
    /// its small content stored there -- is given that file, not the table.
    fn record_owner(&self, address: &str, offset: u64) -> Option<String> {
        let _ = (address, offset);
        None
    }
}

/// A completed [`FileSystem::scan_unreachable`] pass over one volume, plus a
/// slot for whatever the filesystem module derives from it
/// ([`UnreachableViews`]).
///
/// The derived half exists because grouping the raw scan by parent is *not*
/// cheap at the rate the left-hand tree asks for it: one expanded recovered
/// folder means one listing request per child node, all at once, and each
/// would otherwise re-walk (and re-clone) every row the scan found and
/// re-check each candidate parent's liveness with its own MFT reads --
/// quadratic in the number of recovered entries, which on a real volume
/// means tens of thousands. Deriving once per volume and answering every
/// later listing from the result makes each of those requests a hash lookup.
#[derive(Debug, Default)]
pub struct UnreachableScan {
    entries: Vec<UnreachableEntry>,
    views: std::sync::OnceLock<UnreachableViews>,
}

/// The two views a virtual recovered-files folder is browsed through, both
/// derived from one [`UnreachableScan`] -- see [`UnreachableScan::views`].
#[derive(Debug, Default)]
pub struct UnreachableViews {
    /// The folder's own top-level listing.
    pub top_level: Vec<DirEntry>,
    /// Recovered entries grouped by the [`DirEntry::node_id`] of the parent
    /// they recorded, so descending into any recovered directory is a
    /// lookup rather than a scan.
    pub children: std::collections::HashMap<u64, Vec<DirEntry>>,
    /// The recovered entries whose recorded parent is a **live** directory
    /// (same record and sequence number), by that directory's record: the
    /// ones its own listing shows, beside the live ones. Not in `top_level`.
    pub under_live: std::collections::HashMap<u64, Vec<DirEntry>>,
}

impl UnreachableScan {
    pub fn new(entries: Vec<UnreachableEntry>) -> Self {
        Self {
            entries,
            views: std::sync::OnceLock::new(),
        }
    }

    pub fn entries(&self) -> &[UnreachableEntry] {
        &self.entries
    }

    /// The derived views, computing them through `derive` the first time.
    /// Every later call (including from another mount of the same volume,
    /// since the app shares one of these per open volume) reuses the result.
    ///
    /// `derive` must not reach back into this same method -- like any
    /// `OnceLock` initializer, re-entering it from inside deadlocks.
    pub fn views(
        &self,
        derive: impl FnOnce(&[UnreachableEntry]) -> UnreachableViews,
    ) -> &UnreachableViews {
        self.views.get_or_init(|| derive(&self.entries))
    }
}

/// One entry [`FileSystem::scan_unreachable`] finds that the normal tree
/// walk never reaches.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UnreachableEntry {
    pub entry: DirEntry,
    /// The record's own recorded parent, exactly as its `$FILE_NAME`
    /// attribute names it -- reachability isn't checked here at all, only
    /// recorded, since the two callers use it two different ways: the case
    /// inventory (`inventory.rs`) treats a miss against its own live-tree
    /// index as "not actually reachable, group it under the orphans bucket
    /// instead", while a filesystem module's own live browsing (NTFS's
    /// `[orphans]`) uses it to fold a recovered subtree's own children
    /// back out of the top-level listing, since they surface again once
    /// their (also-listed) parent is opened. `None` only for a filesystem
    /// with no such concept at all to record in the first place.
    pub parent_address: Option<String>,
    /// Best-effort display path -- may not resolve through `open_entry`
    /// (open by `entry.address` instead, which always does).
    pub path_hint: String,
}

pub trait FileSystemParser: Send + Sync {
    fn name(&self) -> &'static str;
    fn detect(&self, source: &dyn DataSource) -> bool;
    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError>;
}

/// A source that *is* an archive (a ZIP added as a file -- a phone's
/// file-system extraction -- a `.tar.gz`, a `.7z`...): mounted as its
/// volume, so it is browsed, inventoried and treated like any other. Tried
/// last: every real filesystem first.
pub struct ArchiveParser;

impl FileSystemParser for ArchiveParser {
    fn name(&self) -> &'static str {
        "archive"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        let head = source
            .read_range(0..archive::SNIFF_LEN as u64)
            .unwrap_or_default();
        // ZIP's directory is at the end: its local header is at the start
        // of any ZIP not prefixed by a self-extractor.
        archive::sniff(&head)
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        let path = source.metadata().origin_path.clone();
        let volume = archive::open_volume(source)?
            .ok_or_else(|| ForensicsError::FileSystem("not a readable archive".into()))?;
        // A GrayKey extraction: the phone's keychain is beside the ZIP.
        Ok(match path {
            Some(path) => graykey::with_files_beside(volume, &path),
            None => volume,
        })
    }
}

/// A raw physical memory (a Windows x64 machine's, no header): the file is the
/// address space, told by the processor start block of its first megabyte. Mounted as
/// the memory-image volume `ArchiveParser` gives the other formats. Tried after every
/// real filesystem.
pub struct RawMemoryParser;

impl FileSystemParser for RawMemoryParser {
    fn name(&self) -> &'static str {
        "raw memory"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        crate::memory::raw::low_stub(source).is_some()
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        archive::open_volume(source)?
            .ok_or_else(|| ForensicsError::FileSystem("not a readable memory image".into()))
    }
}

/// ISO 9660 disc images added as disk images (`.iso`): the archive reader
/// (`archive::iso`) mounted as a volume. Recognized by the `CD001`
/// signature of the descriptor at sector 16.
pub struct Iso9660Parser;

impl FileSystemParser for Iso9660Parser {
    fn name(&self) -> &'static str {
        "ISO 9660"
    }

    fn detect(&self, source: &dyn DataSource) -> bool {
        source
            .read_range(16 * 2048 + 1..16 * 2048 + 6)
            .is_ok_and(|b| b == b"CD001")
    }

    fn mount(&self, source: Arc<dyn DataSource>) -> Result<Box<dyn FileSystem>, ForensicsError> {
        archive::iso::open_volume(source)?
            .ok_or_else(|| ForensicsError::FileSystem("not an ISO 9660 image".into()))
    }
}

/// Registered [`FileSystemParser`]s tried in order against a volume, first
/// `detect` match wins — mirrors `partition::PartitionSchemeRegistry`. Held
/// in `AppState`.
pub struct FileSystemRegistry {
    parsers: Vec<Box<dyn FileSystemParser>>,
}

impl FileSystemRegistry {
    pub fn with_defaults() -> Self {
        Self {
            parsers: vec![
                Box::new(fat::FatParser),
                Box::new(exfat::ExFatParser),
                Box::new(ntfs::NtfsParser),
                Box::new(ext::ExtParser),
                Box::new(xfs::XfsParser),
                Box::new(efs::EfsParser),
                Box::new(ufs::UfsParser),
                Box::new(btrfs::BtrfsParser),
                Box::new(hfsplus::HfsPlusParser),
                Box::new(hfs::HfsParser),
                Box::new(apfs::ApfsParser),
                Box::new(refs::ReFsParser),
                Box::new(dhfs::DhfsParser),
                Box::new(Iso9660Parser),
                Box::new(ArchiveParser),
                Box::new(RawMemoryParser),
            ],
        }
    }

    /// `Ok(None)` when no registered parser recognizes the volume (it's
    /// not a filesystem we can read, or not a filesystem at all).
    ///
    /// Every `detect`/`mount` call is run behind [`std::panic::catch_unwind`]
    /// -- found necessary this session (Phase 6 §24): `ApfsVolumeSource`
    /// (`crate::apfs`) is the first `DataSource` in this codebase whose
    /// `read_at` deliberately always returns `Err` (an APFS volume has no
    /// linear byte range of its own), and the third-party `ntfs` crate's
    /// `binrw`-based boot-sector parser hits its own internal
    /// `unreachable!()` rather than a normal `Err` when a read fails in a
    /// way it doesn't expect -- silently turning "not NTFS" into a panic
    /// that, uncaught, would take the whole detection loop down before
    /// `ApfsParser` (tried later) ever got a chance to run. This isn't
    /// APFS-specific: any future parser could have the same latent
    /// fragility against an unusual `DataSource`, so the registry itself
    /// is made robust here rather than patching around one parser.
    pub fn mount(
        &self,
        source: Arc<dyn DataSource>,
    ) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
        for parser in &self.parsers {
            let detected = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                parser.detect(source.as_ref())
            }))
            .unwrap_or(false);
            if detected {
                let mounted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    parser.mount(Arc::clone(&source))
                }))
                .unwrap_or_else(|_| {
                    Err(ForensicsError::FileSystem(format!(
                        "{} parser panicked while mounting this source",
                        parser.name()
                    )))
                });
                // Every mounted filesystem is layered, so a path (or address)
                // that goes through a file with children resolves the same way
                // whichever module it is.
                return mounted.map(|fs| Some(container::ContainerFs::wrap(fs)));
            }
        }
        Ok(None)
    }
}

impl Default for FileSystemRegistry {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// Normalizes a POSIX-ish path to `/`-joined segments with no `.`/`..`/
/// empty parts. `"/"` → `[]`.
pub(crate) fn path_segments(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .collect()
}

/// One extremum found by [`scan_usage_period`] -- the entry itself, not
/// just its timestamp, so the caller can show where it lives.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UsageExtremum {
    pub path: String,
    pub timestamp: String,
    pub size_bytes: u64,
    pub is_dir: bool,
}

/// A volume's likely usage window (§8 "Propriétés FS", points 5a/5b/5c of
/// the feature list): the earliest `created` and the latest `modified`
/// timestamp found anywhere in the tree. `None` when nothing in the whole
/// volume carries that kind of timestamp at all (an empty volume, or a
/// filesystem that never populates it).
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct UsagePeriod {
    pub oldest_created: Option<UsageExtremum>,
    pub newest_modified: Option<UsageExtremum>,
    /// Dates far in the future, left out of the two above (see [`is_far_future`]):
    /// said, never silently dropped.
    #[serde(default)]
    pub far_future: Option<FarFuture>,
}

/// What the usage period left out for being dated far in the future: how many
/// entries carry such a date, and the latest of them.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FarFuture {
    pub count: u64,
    pub latest: UsageExtremum,
}

/// Walks the whole tree via nothing but [`FileSystem::read_dir`] to find
/// [`UsagePeriod`] -- generic over *any* filesystem, not a FAT particular:
/// once exFAT/NTFS/ext implement `read_dir`, this works for them
/// unchanged, the same principle as the note on [`DirEntry::virtual_file`].
/// Deliberately not cheap (a real recursive walk, unlike `FsInfo`'s
/// BPB-only geometry) and so deliberately not run automatically -- callers
/// (the "Propriétés FS" UI) trigger it on demand via an explicit action,
/// not on every mount.
///
/// Timestamps compare correctly as plain strings: every filesystem module
/// is expected to format them zero-padded and big-endian-ordered
/// (`"YYYY-MM-DD HH:MM:SS"`, `fat::fat_datetime`'s own convention) exactly
/// so this can stay backend-agnostic without parsing dates itself.
///
/// A directory entry marked `deleted` still counts for the min/max (its
/// own timestamps are still real forensic signal, best-effort recovery
/// notwithstanding) but is never descended into -- `read_dir` can't
/// resolve a path through a deleted directory (§24) anyway, so attempting
/// to would only ever fail. A `virtual_file` entry (boot sector, a FAT
/// copy, free space, …) is skipped entirely: its dates are meaningless.
/// Best-effort and cycle-safe throughout -- see [`walk_dirs`].
pub fn scan_usage_period(fs: &dyn FileSystem) -> UsagePeriod {
    let mut usage = UsageAccumulator::default();
    walk_dirs(fs, &mut |dir| {
        usage.add_dir(dir.path, dir.entries);
        true
    });
    usage.into_period()
}

/// The running min/max behind [`scan_usage_period`], fed one directory
/// listing at a time -- so the volume inventory, which already walks every
/// directory, gets the usage period from that same walk instead of a second
/// one. Same rules either way: `.`/`..` and virtual files are skipped,
/// deleted entries count.
#[derive(Default)]
pub struct UsageAccumulator {
    period: UsagePeriod,
}

impl UsageAccumulator {
    pub fn add_dir(&mut self, dir_path: &str, entries: &[DirEntry]) {
        for entry in entries {
            if entry.virtual_file || entry.name == "." || entry.name == ".." {
                continue;
            }
            // The path is only built for an entry that becomes an extremum:
            // a whole volume is walked, an extremum changes a handful of times.
            let (far_created, created) = split_far(entry.created.as_ref());
            let (far_modified, modified) = split_far(entry.modified.as_ref());
            let far = far_created.max(far_modified);
            if let Some(far) = far {
                let seen = self.period.far_future.get_or_insert_with(|| FarFuture {
                    count: 0,
                    latest: extremum(dir_path, entry, far),
                });
                seen.count += 1;
                if far.as_str() > seen.latest.timestamp.as_str() {
                    seen.latest = extremum(dir_path, entry, far);
                }
            }
            if let Some(created) = created {
                if self
                    .period
                    .oldest_created
                    .as_ref()
                    .is_none_or(|current| created < &current.timestamp)
                {
                    self.period.oldest_created = Some(extremum(dir_path, entry, created));
                }
            }
            if let Some(modified) = modified {
                if self
                    .period
                    .newest_modified
                    .as_ref()
                    .is_none_or(|current| modified > &current.timestamp)
                {
                    self.period.newest_modified = Some(extremum(dir_path, entry, modified));
                }
            }
        }
    }

    pub fn into_period(self) -> UsagePeriod {
        self.period
    }
}

/// A date from the year 2100 on, which is no moment the volume was in use. Seen on
/// Apple's downloaded assets: the largest 64-bit nanosecond count, 2262-04-11
/// 23:47:16, as their modification and access time (why is a supposition, not
/// established). The entry shows it as stored; the usage period leaves it out and
/// reports it ([`FarFuture`]).
pub fn is_far_future(date: &str) -> bool {
    date.get(..4).is_some_and(|year| year >= "2100")
}

/// A date apart: `(the date if far in the future, the date if not)`.
fn split_far(date: Option<&String>) -> (Option<&String>, Option<&String>) {
    match date {
        Some(d) if is_far_future(d) => (Some(d), None),
        other => (None, other),
    }
}

fn extremum(dir_path: &str, entry: &DirEntry, timestamp: &str) -> UsageExtremum {
    UsageExtremum {
        path: join_path(dir_path, &entry.name),
        timestamp: timestamp.to_string(),
        size_bytes: entry.logical_size,
        is_dir: entry.is_dir,
    }
}

/// One directory as [`walk_dirs`] reaches it, with its whole listing.
pub struct WalkedDir<'a> {
    pub path: &'a str,
    /// The directory's own [`DirEntry::address`].
    pub address: &'a str,
    /// `read_dir`'s listing, `.`/`..` and virtual files included.
    pub entries: &'a [DirEntry],
}

/// Visits every reachable directory of `fs`, the root first, parents before
/// their children -- generic over any filesystem, using only
/// [`FileSystem::read_dir`] and [`FileSystem::read_dir_raw`]. `visit`
/// returns `false` to stop early.
///
/// Best-effort: a directory that fails to read (a structural anomaly,
/// §22) is skipped, not fatal. A **deleted** directory is descended into
/// too, through its own address (`read_dir_raw`: a path can't resolve
/// through it, and a homonym could shadow it): what it lists -- and
/// everything below -- is reported as deleted, since it is unreachable now
/// whatever the records inside still say. A filesystem whose deleted
/// directories are recoverable (FAT, exFAT) thereby has their contents
/// inventoried; others (NTFS, ext: no such entries in a live listing) are
/// unaffected. One the filesystem no longer finds intact
/// ([`FileSystem::deleted_dir_is_intact`]) is skipped. Each directory is entered at most once, keyed on its
/// address (a corrupt entry pointing back at an ancestor would loop
/// forever), and at most [`MAX_DELETED_DIRS`] deleted ones are entered.
/// Iterative, so a deep (or maliciously deep) tree can't overflow the stack
/// either.
pub fn walk_dirs(fs: &dyn FileSystem, visit: &mut dyn FnMut(&WalkedDir) -> bool) {
    struct Pending {
        path: String,
        address: String,
        /// This directory is deleted, or below one: read by address.
        recovered: bool,
    }
    let root = fs.root_address();
    let mut visited = std::collections::HashSet::from([root.clone()]);
    let mut pending = vec![Pending {
        path: "/".to_string(),
        address: root,
        recovered: false,
    }];
    let mut deleted_dirs = 0usize;
    while let Some(dir) = pending.pop() {
        let listing = if dir.recovered {
            if fs.deleted_dir_is_intact(&dir.address) {
                fs.read_dir_raw(&dir.path, Some(&dir.address))
            } else {
                continue; // overwritten since it was deleted
            }
        } else {
            fs.read_dir(&dir.path)
        };
        let Ok(mut entries) = listing else {
            continue;
        };
        if dir.recovered {
            for e in &mut entries {
                e.deleted = true;
            }
        }
        if !visit(&WalkedDir {
            path: &dir.path,
            address: &dir.address,
            entries: &entries,
        }) {
            return;
        }
        for entry in entries.iter().rev() {
            if !entry.is_dir || entry.name == "." || entry.name == ".." {
                continue;
            }
            let recovered = dir.recovered || entry.deleted;
            if recovered && !dir.recovered {
                if deleted_dirs >= MAX_DELETED_DIRS {
                    continue;
                }
                deleted_dirs += 1;
            }
            if visited.insert(entry.address.clone()) {
                pending.push(Pending {
                    path: join_path(&dir.path, &entry.name),
                    address: entry.address.clone(),
                    recovered,
                });
            }
        }
    }
}

/// Upper bound on deleted directories one [`walk_dirs`] enters -- a volume
/// riddled with reused clusters must not turn recovery into an endless walk.
const MAX_DELETED_DIRS: usize = 50_000;

/// Clear bits among the first `total` bits of an LSB-first allocation
/// bitmap (NTFS `$Bitmap`, exFAT Allocation Bitmap) -- whole bytes via
/// `count_zeros`. Bits past the end of `bitmap` count as allocated: a short
/// (truncated/damaged) bitmap must never make space look free, and `total`
/// (from an untrusted boot sector) never drives the loop past the data.
pub(crate) fn count_free_bits(bitmap: &[u8], total: u64) -> u64 {
    let covered = total.min(bitmap.len() as u64 * 8);
    let whole = (covered / 8) as usize;
    let tail = (covered % 8) as u32;
    let mut free: u64 = bitmap[..whole].iter().map(|b| b.count_zeros() as u64).sum();
    if tail > 0 {
        free += (!bitmap[whole] & ((1u8 << tail) - 1)).count_ones() as u64;
    }
    free
}

pub fn dot_rank(name: &str) -> u8 {
    match name {
        "." => 0,
        ".." => 1,
        _ => 2,
    }
}

/// `dir` + `/` + `name`, without doubling the root's slash.
pub fn join_path(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// A run's sentinel offset meaning "this many bytes read as zero, not backed
/// by the parent `DataSource` at all" -- a sparse hole (ext2/3/4's unmapped
/// indirect-block/extent-tree gaps; no other module needs this today, FAT/
/// exFAT/NTFS content is always fully backed). Never a legitimate parent
/// offset in practice, so reusing it as a marker needs no extra enum/field.
pub(crate) const RUN_HOLE: u64 = u64::MAX;

/// A file's (or directory's, opened as one -- §9) bytes reassembled from a
/// run-list over its volume's own `DataSource` -- shared by every
/// cluster/block-based filesystem module (`fat`, `exfat`, ...) rather than
/// each reimplementing the same reassembly. Reads past the last byte of the
/// last run return 0 (EOF); a run that maps past the parent's end surfaces
/// as an `Err` from the parent, per the `DataSource` contract. A run whose
/// offset is [`RUN_HOLE`] is a sparse gap: filled with zeros directly,
/// never read from `parent`.
pub(crate) struct RunFileSource {
    parent: Arc<dyn DataSource>,
    /// `(parent_byte_offset, run_len)`, in file order.
    runs: Vec<(u64, u64)>,
    metadata: SourceMetadata,
}

impl RunFileSource {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        parent: Arc<dyn DataSource>,
        runs: Vec<(u64, u64)>,
        size: u64,
        name: String,
        created: Option<String>,
        modified: Option<String>,
        accessed: Option<String>,
    ) -> Self {
        let metadata = SourceMetadata {
            display_name: name,
            backend_kind: BackendKind::FsFile,
            origin_path: None,
            size,
            // The filesystem's own timestamps are naive local wall-clock
            // strings (no timezone recorded) -- a `SystemTime` would imply a
            // wall-clock instant we can't honestly produce, so they're
            // carried as strings on `platform_attributes` instead.
            created: None,
            modified: None,
            accessed: None,
            readonly_verified: parent.metadata().readonly_verified,
            platform_attributes: {
                let mut m = std::collections::BTreeMap::new();
                if let Some(c) = created {
                    m.insert("created".to_string(), c);
                }
                if let Some(mo) = modified {
                    m.insert("modified".to_string(), mo);
                }
                if let Some(a) = accessed {
                    m.insert("accessed".to_string(), a);
                }
                m
            },
        };
        Self {
            parent,
            runs,
            metadata,
        }
    }
}

impl DataSource for RunFileSource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    fn sequential(&self) -> bool {
        self.parent.sequential()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let size = self.metadata.size;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(size - offset) as usize;

        // Walk the run list, staying on a run until the bytes we still need
        // are past its end. The parent may legitimately return a short read
        // (the `DataSource` contract allows it, and an E01 or a device read
        // does it in practice) -- advancing to the next run on one would
        // skip bytes and hand back silently wrong file content.
        let mut filled = 0usize;
        let mut run_start = 0u64; // file offset at which `runs[i]` begins
        let mut i = 0usize;
        while filled < want && i < self.runs.len() {
            let (run_off, run_len) = self.runs[i];
            let pos = offset + filled as u64;
            if pos >= run_start + run_len {
                run_start += run_len;
                i += 1;
                continue;
            }
            let within = pos - run_start;
            let n = ((run_len - within) as usize).min(want - filled);
            if run_off == RUN_HOLE {
                buf[filled..filled + n].fill(0);
                filled += n;
                continue;
            }
            let got = self
                .parent
                .read_at(run_off + within, &mut buf[filled..filled + n])?;
            if got == 0 {
                break; // parent EOF -- nothing more to reassemble
            }
            filled += got;
        }
        Ok(filled)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }

    fn extents(&self) -> Option<Vec<(u64, u64)>> {
        Some(self.runs.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every attribute a real volume's entries carry is one its file system
    /// declares (`FileSystem::attribute_names`, what the "Attributs" filter
    /// offers): the NTFS and HFS+ fixtures, walked whole.
    #[test]
    fn declared_attributes_cover_real_volumes() {
        use std::io::Read;
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
        let dir = tempfile::tempdir().unwrap();
        let gunzip = |name: &str| {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(std::fs::File::open(base.join(name)).unwrap())
                .read_to_end(&mut out)
                .unwrap();
            let path = dir.path().join(name.trim_end_matches(".gz"));
            std::fs::write(&path, out).unwrap();
            path
        };
        let volumes = [
            base.join("ntfs_basic.img"),
            gunzip("hfsplus_hardlink.img.gz"),
            gunzip("hfsplus_multileaf.img.gz"),
        ];
        let mut seen = 0;
        for path in volumes {
            let source: Arc<dyn DataSource> =
                Arc::new(crate::datasource::file_source::FileDataSource::open(&path).unwrap());
            let fs = FileSystemRegistry::with_defaults()
                .mount(source)
                .unwrap()
                .unwrap();
            let declared = fs.attribute_names();
            assert!(!declared.is_empty(), "{}", path.display());
            let mut dirs = vec!["/".to_string()];
            while let Some(d) = dirs.pop() {
                for e in fs.read_dir(&d).unwrap_or_default() {
                    if e.name == "." || e.name == ".." || e.virtual_file {
                        continue;
                    }
                    for a in &e.attributes {
                        assert!(declared.contains(a), "{}: {a} not declared", path.display());
                        seen += 1;
                    }
                    if e.is_dir && dirs.len() < 10_000 {
                        dirs.push(format!("{}/{}", d.trim_end_matches('/'), e.name));
                    }
                }
            }
        }
        assert!(seen > 0, "no attribute met at all");
    }

    #[test]
    fn count_free_bits_counts_whole_bytes_the_tail_and_treats_missing_bits_as_used() {
        // 0b1111_0000 -> 4 free, then 0b0000_0010: bits 0,2..7 free.
        let bitmap = [0xf0, 0x02];
        assert_eq!(count_free_bits(&bitmap, 16), 4 + 7);
        assert_eq!(count_free_bits(&bitmap, 10), 4 + 1); // tail: bits 8,9 -> bit 8 free
        assert_eq!(count_free_bits(&bitmap, 1 << 40), 4 + 7); // bogus total: bounded
        assert_eq!(count_free_bits(&[], 100), 0);
    }

    #[test]
    fn insensitive_matching_covers_all_of_unicode_not_just_ascii() {
        let ci = NameCompare::Insensitive;
        assert!(ci.eq("rapport.doc", "rapport.doc"));
        assert!(ci.eq("Rapport.doc", "RAPPORT.DOC"));
        // The whole point of not using `eq_ignore_ascii_case`: accented
        // names are ordinary on the macOS and Windows volumes this reads,
        // and ASCII-only folding answered "different" for every one of them.
        assert!(ci.eq("ÉTÉ.txt", "été.txt"));
        assert!(ci.eq("Übung", "ÜBUNG"));
        assert!(!ci.eq("rapport.doc", "rapports.doc"));
        // Still no normalization: a decomposed "é" (e + combining acute,
        // how HFS+ stores it) is not the composed one. Documented limit,
        // asserted so it is a known state rather than a surprise.
        assert!(!ci.eq("e\u{301}te\u{301}.txt", "été.txt"));
    }

    #[test]
    fn sensitive_matching_requires_an_exact_name() {
        let cs = NameCompare::Sensitive;
        assert!(cs.eq("Rapport.doc", "Rapport.doc"));
        assert!(!cs.eq("Rapport.doc", "rapport.doc"));
        assert!(!cs.eq("ÉTÉ.txt", "été.txt"));
    }

    #[test]
    fn a_plain_utf8_xattr_value_shows_as_text() {
        assert_eq!(
            format_xattr_value(b"0081;5f4b9a10;Safari;"),
            "0081;5f4b9a10;Safari;"
        );
    }

    #[test]
    fn a_binary_non_plist_xattr_value_falls_back_to_hex() {
        assert_eq!(format_xattr_value(&[0xDE, 0xAD, 0xBE, 0xEF]), "deadbeef");
    }

    /// Real `com.apple.metadata:kMDItemFinderComment` bytes (macOS, via
    /// `use framework "Foundation"`'s `NSURL.setResourceValue(_:forKey:
    /// .commentKey)`-equivalent -- Finder's own AppleScript `set comment of
    /// ... to "..."` -- captured this session with `xattr -px` against a
    /// real folder) -- a bplist00 wrapping a single `NSString`, decoded to
    /// that string's own text rather than shown as an opaque hex blob.
    #[test]
    fn a_finder_comment_plist_decodes_to_its_real_text() {
        let bytes: &[u8] = &[
            0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0x5f, 0x10, 0x1f, 0x43, 0x65, 0x63,
            0x69, 0x20, 0x65, 0x73, 0x74, 0x20, 0x75, 0x6e, 0x20, 0x63, 0x6f, 0x6d, 0x6d, 0x65,
            0x6e, 0x74, 0x61, 0x69, 0x72, 0x65, 0x20, 0x64, 0x65, 0x20, 0x74, 0x65, 0x73, 0x74,
            0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x2a,
        ];
        assert_eq!(format_xattr_value(bytes), "Ceci est un commentaire de test");
    }

    /// Real `com.apple.metadata:_kMDItemUserTags` bytes (macOS, via
    /// `NSURL.setResourceValue(_:forKey: NSURLTagNamesKey)` -- the real,
    /// modern Finder-tag API, distinct from the legacy `com.apple.FinderInfo`
    /// color-label bits -- captured this session with `xattr -px` against a
    /// real folder tagged "Blue") -- a bplist00 wrapping a one-element
    /// `NSArray` of `"<name>\n<color index>"`, the real on-disk shape of a
    /// Finder tag.
    #[test]
    fn a_finder_tags_plist_decodes_to_its_real_tag_name() {
        let bytes: &[u8] = &[
            0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0xa1, 0x01, 0x56, 0x42, 0x6c, 0x75,
            0x65, 0x0a, 0x30, 0x08, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11,
        ];
        assert_eq!(format_xattr_value(bytes), "Blue\n0");
    }

    /// Same real bytes as [`a_finder_tags_plist_decodes_to_its_real_tag_name`]
    /// -- color index 0 ("no color", the actual state of a tag created via
    /// `NSURLTagNamesKey` with no explicit color chosen) means no swatch,
    /// and the field's own display value is just the tag's name, not the
    /// raw `"Blue\n0"` -- the `\n<index>` suffix is real on-disk structure,
    /// not something a reviewer should have to parse out themselves.
    #[test]
    fn a_finder_tag_with_no_explicit_color_has_no_swatch() {
        let bytes: &[u8] = &[
            0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0xa1, 0x01, 0x56, 0x42, 0x6c, 0x75,
            0x65, 0x0a, 0x30, 0x08, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11,
        ];
        let fields = finder_tag_metadata_fields(FINDER_TAGS_ATTR, bytes).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].value, "Blue");
        assert_eq!(fields[0].color, None);
    }

    /// The real bytes above with the single color-index digit byte changed
    /// from `'0'` (0x30) to `'4'` (0x34) -- structurally identical (same
    /// string length, so no other byte shifts), encoding a tag actually
    /// assigned the "Blue" system color -- a real macOS-assigned Finder tag
    /// with an explicit color wasn't reproduced this session, but this is a
    /// one-byte, length-neutral edit of a real captured plist, not an
    /// invented structure.
    #[test]
    fn a_finder_tag_with_an_explicit_color_gets_its_real_swatch() {
        let bytes: &[u8] = &[
            0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0xa1, 0x01, 0x56, 0x42, 0x6c, 0x75,
            0x65, 0x0a, 0x34, 0x08, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11,
        ];
        let fields = finder_tag_metadata_fields(FINDER_TAGS_ATTR, bytes).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].value, "Blue");
        assert_eq!(fields[0].color.as_deref(), Some("#007AFF"));
    }

    #[test]
    fn a_non_tags_attribute_is_never_mistaken_for_finder_tags() {
        // Same shape (bplist00 array of strings) but a different attribute
        // name -- must not be parsed as tags.
        let bytes: &[u8] = &[
            0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0xa1, 0x01, 0x56, 0x42, 0x6c, 0x75,
            0x65, 0x0a, 0x30, 0x08, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11,
        ];
        assert!(finder_tag_metadata_fields("com.apple.some.other.attr", bytes).is_none());
    }

    #[test]
    fn a_truncated_bplist_falls_back_to_hex_rather_than_panicking() {
        let bytes: &[u8] = b"bplist00not a real plist";
        // Doesn't panic; not asserting the exact fallback text, just that
        // parsing failure degrades gracefully.
        let _ = format_xattr_value(bytes);
    }

    /// A tiny in-memory `FileSystem` -- enough to exercise
    /// `scan_usage_period`'s own recursion/comparison logic in isolation,
    /// independent of any real filesystem module (proving it's actually
    /// generic, not just "works on FAT").
    struct FakeFs {
        dirs: std::collections::HashMap<&'static str, Vec<DirEntry>>,
    }

    impl FileSystem for FakeFs {
        fn name_compare(&self) -> NameCompare {
            NameCompare::Insensitive
        }

        fn info(&self) -> Result<FsInfo, ForensicsError> {
            unimplemented!()
        }
        fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
            self.dirs
                .get(path)
                .cloned()
                .ok_or_else(|| ForensicsError::FileSystem(format!("no such directory: {path}")))
        }
        fn open_file(&self, _path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
            unimplemented!()
        }
        fn read_dir_raw(
            &self,
            path: &str,
            _address: Option<&str>,
        ) -> Result<Vec<DirEntry>, ForensicsError> {
            self.read_dir(path)
        }
    }

    fn entry(name: &str, is_dir: bool, created: &str, modified: &str, size: u64) -> DirEntry {
        DirEntry {
            time_basis: None,
            children: None,
            name: name.to_string(),
            is_dir,
            logical_size: size,
            physical_size: size,
            created: Some(created.to_string()),
            modified: Some(modified.to_string()),
            accessed: None,
            attributes: Vec::new(),
            node_id: 0,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            // Unique per name, which is all these fakes need: the cyclic
            // one below reuses a name precisely to reuse the address.
            address: format!("fake:{name}"),
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
        }
    }

    #[test]
    fn finds_the_oldest_created_and_newest_modified_across_the_whole_tree() {
        let fs = FakeFs {
            dirs: std::collections::HashMap::from([
                (
                    "/",
                    vec![
                        entry(
                            "a.txt",
                            false,
                            "2020-01-01 00:00:00",
                            "2020-06-01 00:00:00",
                            10,
                        ),
                        entry("SUB", true, "2019-01-01 00:00:00", "2019-01-01 00:00:00", 0),
                    ],
                ),
                (
                    "/SUB",
                    vec![entry(
                        "b.txt",
                        false,
                        "2018-05-05 00:00:00",
                        "2023-01-01 00:00:00",
                        20,
                    )],
                ),
            ]),
        };
        let period = scan_usage_period(&fs);
        let oldest = period.oldest_created.unwrap();
        assert_eq!(oldest.path, "/SUB/b.txt");
        assert_eq!(oldest.timestamp, "2018-05-05 00:00:00");
        let newest = period.newest_modified.unwrap();
        assert_eq!(newest.path, "/SUB/b.txt");
        assert_eq!(newest.timestamp, "2023-01-01 00:00:00");
    }

    #[test]
    fn skips_virtual_files_and_descends_into_a_deleted_directory_reporting_its_contents_deleted() {
        let mut deleted_dir = entry(
            "GONE",
            true,
            "2000-01-01 00:00:00",
            "2000-01-01 00:00:00",
            0,
        );
        deleted_dir.deleted = true;
        let mut virtual_file = entry(
            "Boot sector",
            false,
            "1970-01-01 00:00:00",
            "1970-01-01 00:00:00",
            512,
        );
        virtual_file.virtual_file = true;
        let live = entry(
            "c.txt",
            false,
            "2021-01-01 00:00:00",
            "2021-01-01 00:00:00",
            5,
        );
        // Its own records still look live -- the walk must say otherwise.
        let inside = entry(
            "inside.txt",
            false,
            "1999-01-01 00:00:00",
            "2022-02-02 00:00:00",
            7,
        );
        let fs = FakeFs {
            dirs: std::collections::HashMap::from([
                ("/", vec![deleted_dir, virtual_file, live]),
                ("/GONE", vec![inside]),
            ]),
        };
        let mut seen = Vec::new();
        walk_dirs(&fs, &mut |d| {
            seen.push((
                d.path.to_string(),
                d.entries.iter().map(|e| e.deleted).collect::<Vec<_>>(),
            ));
            true
        });
        assert_eq!(seen[1], ("/GONE".to_string(), vec![true]));

        let period = scan_usage_period(&fs);
        // The virtual file's absurdly old 1970 date must not win; the file
        // inside the deleted directory (1999) is now the oldest, and its
        // modification (2022) the newest.
        assert_eq!(period.oldest_created.unwrap().path, "/GONE/inside.txt");
        assert_eq!(period.newest_modified.unwrap().path, "/GONE/inside.txt");
    }

    /// Every directory lists a subdirectory pointing back at itself (same
    /// address) -- the shape of a corrupt FAT entry whose first cluster is
    /// an ancestor's. Without the visited-set guard this walked forever.
    struct CyclicFs {
        reads: std::sync::atomic::AtomicU32,
    }

    impl FileSystem for CyclicFs {
        fn name_compare(&self) -> NameCompare {
            NameCompare::Insensitive
        }

        fn info(&self) -> Result<FsInfo, ForensicsError> {
            unimplemented!()
        }
        fn read_dir(&self, _path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let looped = entry(
                "LOOP",
                true,
                "2020-01-01 00:00:00",
                "2020-01-01 00:00:00",
                0,
            );
            Ok(vec![looped])
        }
        fn open_file(&self, _path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
            unimplemented!()
        }
        fn read_dir_raw(
            &self,
            _path: &str,
            _address: Option<&str>,
        ) -> Result<Vec<DirEntry>, ForensicsError> {
            unimplemented!()
        }
    }

    #[test]
    fn a_directory_cycle_is_walked_once_not_forever() {
        let fs = CyclicFs {
            reads: std::sync::atomic::AtomicU32::new(0),
        };
        let period = scan_usage_period(&fs);
        // The root, then "/LOOP" once -- its own "LOOP" child is the same
        // node and is never descended into again.
        assert_eq!(fs.reads.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert_eq!(period.oldest_created.unwrap().path, "/LOOP");
    }

    #[test]
    fn dates_far_in_the_future_are_left_out_of_the_usage_period_and_counted() {
        let mut usage = UsageAccumulator::default();
        usage.add_dir(
            "/",
            &[
                entry(
                    "asset",
                    false,
                    "2025-04-01 00:00:00",
                    "2262-04-11 23:47:16",
                    1,
                ),
                entry(
                    "odd",
                    false,
                    "2025-05-01 00:00:00",
                    "2163-01-01 00:00:00",
                    1,
                ),
                entry(
                    "a.txt",
                    false,
                    "2025-01-02 00:00:00",
                    "2025-06-01 12:00:00",
                    1,
                ),
            ],
        );
        let period = usage.into_period();
        assert_eq!(period.newest_modified.unwrap().path, "/a.txt");
        assert_eq!(period.oldest_created.unwrap().path, "/a.txt");
        let far = period.far_future.unwrap();
        assert_eq!(far.count, 2);
        assert_eq!(far.latest.path, "/asset");
        assert_eq!(far.latest.timestamp, "2262-04-11 23:47:16");
    }

    #[test]
    fn an_empty_volume_reports_no_extrema() {
        let fs = FakeFs {
            dirs: std::collections::HashMap::from([("/", vec![])]),
        };
        let period = scan_usage_period(&fs);
        assert!(period.oldest_created.is_none());
        assert!(period.newest_modified.is_none());
    }
}
