//! Catalog records: folders, files, threads, children listings and the
//! fields the "Métadonnées" tab shows for them. Moved out of `mod.rs` as is.

use super::*;

// --- Catalog records ---------------------------------------------------------

pub(super) fn catalog_key_parent(node: &[u8], key_start: usize) -> Result<u32, ForensicsError> {
    u32be_at(node, key_start + 2)
}

pub(super) fn decode_utf16be(node: &[u8], off: usize, units: usize) -> String {
    let mut u16s = Vec::with_capacity(units);
    for i in 0..units {
        let p = off + i * 2;
        if p + 2 > node.len() {
            break;
        }
        u16s.push(u16be(node, p));
    }
    String::from_utf16_lossy(&u16s)
}

pub(super) fn catalog_key_name(node: &[u8], key_start: usize) -> Result<String, ForensicsError> {
    let name_off = key_start + 6;
    let len = u16be_at(node, name_off)? as usize;
    Ok(decode_utf16be(node, name_off + 2, len))
}

/// `HFSPlusBSDInfo` (16 bytes) -- owner/group/admin/owner flags and the
/// BSD permission bits, present on both a folder and a file record at the
/// same relative offset. Never read at all before the "Métadonnées" tab
/// (module doc's original scope only checked `fileMode`'s `S_IFLNK` bit).
#[derive(Debug, Clone, Copy)]
pub(super) struct BsdInfo {
    pub(super) owner_id: u32,
    pub(super) group_id: u32,
    pub(super) admin_flags: u8,
    pub(super) owner_flags: u8,
    pub(super) file_mode: u16,
    /// The trailing 4-byte union (TN1150): `iNodeNum` for an indirect
    /// (hard-linked) file's own catalog entry, `linkCount` on the actual
    /// data file those indirect entries point to, or `rawDevice` for a
    /// block/character special file -- which one applies is decided by
    /// `file_mode`'s own type bits, not stored separately on disk.
    pub(super) special: u32,
}

pub(super) fn parse_bsd_info(node: &[u8], d: usize) -> BsdInfo {
    BsdInfo {
        owner_id: u32be(node, d + BSD_OWNER_ID),
        group_id: u32be(node, d + BSD_GROUP_ID),
        admin_flags: node[d + BSD_ADMIN_FLAGS],
        owner_flags: node[d + BSD_OWNER_FLAGS],
        file_mode: u16be(node, d + BSD_FILE_MODE),
        special: u32be(node, d + BSD_SPECIAL),
    }
}

/// The "Métadonnées" tab's rows for a [`BsdInfo`] block -- owner/group,
/// both flag bytes (hex, not individually decoded: their bit meanings are
/// BSD `chflags`/`chmod`-family conventions rarely relevant to a forensic
/// reader, unlike the permission bits below which are the actual access
/// rights), and the rwx permission bits as an octal string (the universal
/// Unix notation, e.g. `"755"`) from `fileMode`'s low 12 bits.
pub(super) fn bsd_metadata_fields(bsd: &BsdInfo) -> Vec<MetadataField> {
    let mut fields = vec![
        MetadataField::new("Owner UID", bsd.owner_id.to_string()),
        MetadataField::new("Group GID", bsd.group_id.to_string()),
        MetadataField::new("Admin flags", format!("0x{:02X}", bsd.admin_flags)),
        MetadataField::new("Owner flags", format!("0x{:02X}", bsd.owner_flags)),
        MetadataField::new("Permissions", format!("{:04o}", bsd.file_mode & 0o7777)),
    ];
    if bsd.special != 0 {
        let label = match bsd.file_mode & S_IFMT {
            S_IFCHR | S_IFBLK => "Special device (major/minor)",
            _ => "Indirect node / link count",
        };
        fields.push(MetadataField::new(label, bsd.special.to_string()));
    }
    fields
}

/// `attributeModDate`/`backupDate` -- present on both a folder and a file
/// record at the same relative offset, shown only when actually set (`0`
/// for backup means never backed up, the common case with no separate
/// backup tool in use -- not worth a row, unlike a genuine zero elsewhere).
pub(super) fn hfs_extra_date_fields(attribute_mod: u32, backup: u32) -> Vec<MetadataField> {
    let mut fields = Vec::new();
    if let Some(d) = hfs_datetime(attribute_mod) {
        fields.push(MetadataField::timestamp("Attributes last modified", d));
    }
    if let Some(d) = hfs_datetime(backup) {
        fields.push(MetadataField::timestamp("Last backed up", d));
    }
    fields
}

/// The "Métadonnées" tab's rows for a [`CatalogFile`] beyond dates/BSD info
/// already covered elsewhere: type/creator codes, Finder flags, text
/// encoding, and resource-fork presence/size.
pub(super) fn file_metadata_fields(file: &CatalogFile) -> Vec<MetadataField> {
    let mut fields = Vec::new();
    if let Some(t) = file.file_type {
        fields.push(MetadataField::new("File type (OSType)", format_ostype(t)));
    }
    if let Some(c) = file.file_creator {
        fields.push(MetadataField::new(
            "File creator (OSType)",
            format_ostype(c),
        ));
    }
    if let Some(flags) = file.finder_flags {
        let names = finder_flag_names(flags);
        if !names.is_empty() {
            fields.push(MetadataField::new("Finder flags", names.join(", ")));
        }
    }
    if let Some(flags) = file.extended_finder_flags {
        if flags != 0 {
            fields.push(MetadataField::new(
                "Extended Finder flags",
                format!("0x{flags:04X}"),
            ));
        }
    }
    if let Some(enc) = file.text_encoding {
        if enc != 0 {
            fields.push(MetadataField::new("Text encoding", enc.to_string()));
        }
    }
    if let Some(rf) = &file.resource_fork {
        if rf.logical_size > 0 {
            fields.push(MetadataField::new(
                "Resource fork size",
                rf.logical_size.to_string(),
            ));
        }
    }
    fields
}

pub(super) struct CatalogFolder {
    pub(super) folder_id: u32,
    pub(super) create: u32,
    pub(super) content_mod: u32,
    pub(super) access: u32,
    /// `attributeModDate`/`backupDate` -- `0` (shown as absent) on a record
    /// too short to carry them, exactly like a genuinely-unset date field;
    /// no record this reader has ever seen is that short in practice; this
    /// only guards a maximally defensive read.
    pub(super) attribute_mod: u32,
    pub(super) backup: u32,
    pub(super) bsd: BsdInfo,
}

pub(super) fn parse_catalog_folder(node: &[u8], d: usize) -> Result<CatalogFolder, ForensicsError> {
    if d + CF_MIN_SIZE > node.len() {
        return Err(fs_err("truncated HFS+ folder record"));
    }
    Ok(CatalogFolder {
        folder_id: u32be(node, d + CF_FOLDER_ID),
        create: u32be(node, d + CF_CREATE_DATE),
        content_mod: u32be(node, d + CF_CONTENT_MOD_DATE),
        access: u32be(node, d + CF_ACCESS_DATE),
        attribute_mod: u32be_at(node, d + CF_ATTRIBUTE_MOD_DATE).unwrap_or(0),
        backup: u32be_at(node, d + CF_BACKUP_DATE).unwrap_or(0),
        bsd: parse_bsd_info(node, d + CF_PERMISSIONS),
    })
}

pub(super) struct CatalogFile {
    pub(super) file_id: u32,
    pub(super) flags: u16,
    pub(super) create: u32,
    pub(super) content_mod: u32,
    pub(super) access: u32,
    pub(super) attribute_mod: u32,
    pub(super) backup: u32,
    pub(super) bsd: BsdInfo,
    pub(super) data_fork: ForkData,
    /// `userInfo.fileType`/`fileCreator` (TN1150) -- the classic four-char
    /// OSType codes identifying the originating application even when the
    /// name carries no extension at all. `None` when the record is too
    /// short to carry `userInfo`, or when both codes are all-zero (never
    /// set -- routine for a file a Carbon/classic app never touched).
    pub(super) file_type: Option<[u8; 4]>,
    pub(super) file_creator: Option<[u8; 4]>,
    /// `userInfo.finderFlags` -- classic Finder flags (`kIsInvisible`,
    /// `kIsAlias`, ...), decoded by [`finder_flag_names`].
    pub(super) finder_flags: Option<u16>,
    /// `finderInfo.extendedFinderFlags` -- shown as raw hex, not decoded
    /// bit-by-bit like `finder_flags`: its bit meanings are less widely
    /// and reliably documented than the classic Finder flags above.
    pub(super) extended_finder_flags: Option<u16>,
    pub(super) text_encoding: Option<u32>,
    /// The resource fork's own extent/size -- `None` when the record is
    /// too short to carry one at all, `Some` with `logical_size: 0` when
    /// the field is present but the file genuinely has no resource fork
    /// (the common case for anything not touched by classic/Carbon
    /// software). Only the fork's existence/size is surfaced; its content
    /// is never opened by this reader (module doc: data fork only).
    pub(super) resource_fork: Option<ForkData>,
}

pub(super) fn parse_catalog_file(node: &[u8], d: usize) -> Result<CatalogFile, ForensicsError> {
    if d + CFI_MIN_SIZE > node.len() {
        return Err(fs_err("truncated HFS+ file record"));
    }
    let file_type = read_ostype(node, d + CFI_USER_INFO + UI_FILE_TYPE);
    let file_creator = read_ostype(node, d + CFI_USER_INFO + UI_FILE_CREATOR);
    Ok(CatalogFile {
        file_id: u32be(node, d + CFI_FILE_ID),
        flags: u16be(node, d + CFI_FLAGS),
        create: u32be(node, d + CFI_CREATE_DATE),
        content_mod: u32be(node, d + CFI_CONTENT_MOD_DATE),
        access: u32be(node, d + CFI_ACCESS_DATE),
        attribute_mod: u32be_at(node, d + CFI_ATTRIBUTE_MOD_DATE).unwrap_or(0),
        backup: u32be_at(node, d + CFI_BACKUP_DATE).unwrap_or(0),
        bsd: parse_bsd_info(node, d + CFI_PERMISSIONS),
        data_fork: parse_fork_data(&node[d + CFI_DATA_FORK..d + CFI_DATA_FORK + FD_SIZE]),
        file_type: file_type.filter(|&t| t != [0; 4]),
        file_creator: file_creator.filter(|&t| t != [0; 4]),
        finder_flags: u16be_at(node, d + CFI_USER_INFO + UI_FINDER_FLAGS).ok(),
        extended_finder_flags: u16be_at(node, d + CFI_FINDER_INFO + FI_EXTENDED_FINDER_FLAGS).ok(),
        text_encoding: u32be_at(node, d + CFI_TEXT_ENCODING).ok(),
        resource_fork: node
            .get(d + CFI_RESOURCE_FORK..d + CFI_RESOURCE_FORK + FD_SIZE)
            .map(parse_fork_data),
    })
}

/// A 4-byte `OSType` (TN1150's `userInfo.fileType`/`fileCreator`) -- `None`
/// only when the record is too short to carry `userInfo` at all.
pub(super) fn read_ostype(node: &[u8], off: usize) -> Option<[u8; 4]> {
    node.get(off..off + 4)?.try_into().ok()
}

/// `(true parent CNID, own name)` from a thread record's data.
pub(super) fn parse_catalog_thread(node: &[u8], d: usize) -> Option<(u32, String)> {
    if d + CT_MIN_SIZE > node.len() {
        return None;
    }
    let true_parent = u32be(node, d + CT_PARENT_ID);
    let name_off = d + CT_NODE_NAME;
    let len = u16be(node, name_off) as usize;
    Some((true_parent, decode_utf16be(node, name_off + 2, len)))
}

pub(super) enum CatalogChild {
    Folder { name: String, folder: CatalogFolder },
    File { name: String, file: CatalogFile },
    Thread { true_parent: u32, name: String },
}

pub(super) fn child_name(c: &CatalogChild) -> Option<&str> {
    match c {
        CatalogChild::Folder { name, .. } | CatalogChild::File { name, .. } => Some(name),
        CatalogChild::Thread { .. } => None,
    }
}

/// Every catalog record with the given leading key field (`parentID` for a
/// real child, or a CNID for that CNID's own thread record -- see module
/// doc) -- unknown record types are skipped rather than failing the whole
/// listing (§22).
pub(super) fn catalog_children(
    source: &dyn DataSource,
    tree: &BTreeInfo,
    parent: u32,
) -> Result<Vec<CatalogChild>, ForensicsError> {
    let start = btree_lower_bound(source, tree, parent, &catalog_key_parent)?;
    let mut out = Vec::new();
    btree_collect(
        source,
        tree,
        start,
        &|node, key_start| Ok(catalog_key_parent(node, key_start)? == parent),
        &mut |node, key_start, data_start| {
            out.extend(parse_catalog_record(node, key_start, data_start));
            Ok(())
        },
    )?;
    Ok(out)
}

/// One catalog leaf record. A record whose own key or fixed part is
/// malformed is skipped (`None`), never fatal: one damaged entry must not
/// cost the caller every intact sibling in the same directory (§22 -- the
/// same choice `ext::read_dir` already makes for a dangling inode number).
pub(super) fn parse_catalog_record(
    node: &[u8],
    key_start: usize,
    data_start: usize,
) -> Option<CatalogChild> {
    let name = catalog_key_name(node, key_start).ok()?;
    match u16be_at(node, data_start).ok()? as i16 {
        REC_FOLDER => parse_catalog_folder(node, data_start)
            .ok()
            .map(|folder| CatalogChild::Folder { name, folder }),
        REC_FILE => parse_catalog_file(node, data_start)
            .ok()
            .map(|file| CatalogChild::File { name, file }),
        REC_FOLDER_THREAD | REC_FILE_THREAD => parse_catalog_thread(node, data_start)
            .map(|(true_parent, name)| CatalogChild::Thread { true_parent, name }),
        _ => None,
    }
}

/// The record named `name` directly in folder `parent`, found by a keyed
/// descent of the catalog (`(parentID, name)`) instead of listing the whole
/// folder -- a hard link's target sits in a private folder that holds one
/// record per linked file (hundreds of thousands on a Time Machine disk).
/// Names are compared the volume's way for the plain-ASCII names this is
/// used for (`iNode<n>`, `dir_<n>`): folded to lowercase unless the volume
/// is binary-ordered HFSX. Apple's full Unicode fold table isn't
/// reproduced: these names are plain ASCII, where folding to lowercase is
/// exactly the volume's own order.
pub(super) fn catalog_find(
    source: &dyn DataSource,
    tree: &BTreeInfo,
    parent: u32,
    name: &str,
    case_sensitive: bool,
) -> Result<Option<CatalogChild>, ForensicsError> {
    let fold = |n: String| if case_sensitive { n } else { n.to_lowercase() };
    let wanted = fold(name.to_string());
    let key_of = |node: &[u8], ks: usize| -> Result<(u32, String), ForensicsError> {
        Ok((
            catalog_key_parent(node, ks)?,
            fold(catalog_key_name(node, ks)?),
        ))
    };
    let start = btree_lower_bound(source, tree, (parent, wanted.clone()), &key_of)?;
    let mut found = None;
    btree_collect(
        source,
        tree,
        start,
        // Only the records up to the wanted key -- normally just one.
        &|node, ks| Ok(key_of(node, ks)? <= (parent, wanted.clone())),
        &mut |node, ks, ds| {
            if key_of(node, ks)? == (parent, wanted.clone()) {
                found = parse_catalog_record(node, ks, ds);
            }
            Ok(())
        },
    )?;
    Ok(found)
}

/// The exact on-disk bytes (key+data, back to back, verbatim) of every real
/// child record (folder/file only, never the directory's own thread record)
/// under `parent` -- see [`HfsPlusFs::open_child_content`]'s doc comment for
/// why this is what a directory's "raw content" means here. A separate small
/// walk rather than reusing [`btree_collect`] (which doesn't track each
/// record's own end offset, only `catalog_children`'s per-field needs).
pub(super) fn catalog_children_raw_bytes(
    source: &dyn DataSource,
    tree: &BTreeInfo,
    parent: u32,
) -> Result<Vec<u8>, ForensicsError> {
    let (mut node_index, mut record_index) =
        btree_lower_bound(source, tree, parent, &catalog_key_parent)?;
    let mut out = Vec::new();
    // Leaves already walked: a cyclic fLink (corrupt or crafted) is caught
    // on its first repeat, not after `MAX_LEAF_HOPS` nodes' worth of
    // records have piled up in the caller's output.
    let mut visited = std::collections::HashSet::from([node_index]);
    loop {
        let node = read_node(source, tree.node_size, node_index)?;
        let n = u16be(&node, BT_NUM_RECORDS);
        if record_index >= n {
            let flink = u32be(&node, BT_FLINK);
            if flink == 0 {
                return Ok(out);
            }
            if !visited.insert(flink) || visited.len() > MAX_LEAF_HOPS {
                return Err(fs_err("HFS+ leaf chain too long (cyclic fLink?)"));
            }
            node_index = flink;
            record_index = 0;
            continue;
        }
        let (start, end) = record_range(&node, tree.node_size, record_index)?;
        if catalog_key_parent(&node, start)? != parent {
            return Ok(out);
        }
        let key_len = u16be_at(&node, start)? as usize;
        let mut data_start = start + 2 + key_len;
        if !data_start.is_multiple_of(2) {
            data_start += 1;
        }
        // A record type that can't even be read is skipped, not fatal --
        // same per-record tolerance as `catalog_children` above.
        if let Ok(rt) = u16be_at(&node, data_start).map(|v| v as i16) {
            if rt == REC_FOLDER || rt == REC_FILE {
                out.extend_from_slice(&node[start..end]);
            }
        }
        record_index += 1;
    }
}
