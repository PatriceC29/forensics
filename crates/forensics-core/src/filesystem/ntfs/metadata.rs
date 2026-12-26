//! The "Métadonnées" tab's NTFS fields: `$STANDARD_INFORMATION`, owner and
//! group from `$Secure` (security descriptors, SIDs), reparse points and the
//! other per-record attributes. Moved out of `mod.rs` as is.

use super::*;

impl NtfsFs {
    /// Every "Métadonnées" tab field this reader can get from a fully-open
    /// MFT record: `$STANDARD_INFORMATION`'s NTFS 3.x extras
    /// ([`ntfs_metadata_fields`]), the owner/group SID resolved from
    /// `$Secure` ([`Self::owner_group_fields`]), the File Record's own
    /// header fields (hard link count, allocated/used record size -- the
    /// crate's own `NtfsFile` accessors, no parsing needed), and every
    /// attribute this reader can say something about beyond raw bytes
    /// ([`extra_attribute_metadata_fields`]: `$OBJECT_ID`, `$REPARSE_POINT`,
    /// an inline `$SECURITY_DESCRIPTOR`, `$EA`, `$LOGGED_UTILITY_STREAM`).
    /// Shared by [`Self::scan_record`] (the recovery scan, which already has
    /// `file` open) and [`FileSystem::extra_metadata`] (a live file, opened
    /// just for this).
    pub(super) fn full_record_metadata_fields(
        &self,
        file: &NtfsFile,
        fs: &mut DataSourceCursor<'static>,
    ) -> Vec<MetadataField> {
        let mut fields = Vec::new();
        if let Ok(info) = file.info() {
            fields.extend(ntfs_metadata_fields(&info));
            fields.extend(self.owner_group_fields(&info));
        }
        fields.push(MetadataField::new(
            "Hard link count",
            file.hard_link_count().to_string(),
        ));
        fields.push(MetadataField::new(
            "MFT record size (allocated)",
            file.allocated_size().to_string(),
        ));
        fields.push(MetadataField::new(
            "MFT record size (used)",
            file.data_size().to_string(),
        ));
        fields.extend(extra_attribute_metadata_fields(file, fs));
        fields
    }

    /// "Owner (SID)"/"Group (SID)", resolved from `$STANDARD_INFORMATION`'s
    /// `security_id` through `$Secure:$SDS` ([`Self::resolve_owner_group`])
    /// -- absent (rather than a raw numeric id with nothing to say what it
    /// means) is what the previous "Security ID"-only field amounted to in
    /// practice; this is the actual identity a forensic reviewer wants.
    pub(super) fn owner_group_fields(&self, info: &NtfsStandardInformation) -> Vec<MetadataField> {
        let Some(security_id) = info.security_id() else {
            return Vec::new();
        };
        let (owner, group) = self.resolve_owner_group(security_id);
        let mut fields = Vec::new();
        if let Some(owner) = owner {
            fields.push(MetadataField::new("Owner (SID)", owner));
        }
        if let Some(group) = group {
            fields.push(MetadataField::new("Group (SID)", group));
        }
        fields
    }

    /// Resolves `security_id` (from `$STANDARD_INFORMATION`) to its owner/
    /// group SID strings by reading `$Secure:$SDS` (MFT record 9, MS-FSCC's
    /// well-known "list of all Security Descriptors used by this
    /// filesystem") and linearly scanning its `SDS_ENTRY` headers for a
    /// matching id -- see [`find_security_descriptor`]'s own doc comment for
    /// why a linear scan rather than the $SII/$SDH index attributes.
    /// `(None, None)` on any failure (no $Secure, no match, a record too
    /// corrupt to parse) -- ownership is best-effort extra detail, never
    /// something the rest of the "Métadonnées" tab depends on.
    pub(super) fn resolve_owner_group(&self, security_id: u32) -> (Option<String>, Option<String>) {
        // Read and parsed once per volume, not once per file: the orphan
        // scan resolves an owner for every recovered record, and re-reading
        // the whole ($SDS, several MB on a Windows OS volume) stream for each
        // one was ~90% of a real scan's time (profiled: memmove/bzero).
        let owners = self.security_owners.get_or_init(|| {
            let Ok(stream) =
                self.open_stream(KnownNtfsFileRecordNumber::Secure as u64, Some("$SDS"))
            else {
                return SecurityOwners::new();
            };
            let len = stream.len().min(MAX_SDS_SCAN_BYTES);
            match stream.read_range(0..len) {
                Ok(sds) => index_security_owners(&sds),
                Err(_) => SecurityOwners::new(),
            }
        });
        owners.get(&security_id).cloned().unwrap_or((None, None))
    }
}

/// The "Métadonnées" tab's rows from `$STANDARD_INFORMATION`'s own NTFS 3.x
/// extension fields -- never read at all before this (only `file_attributes`/
/// the three timestamps already surfaced via `attr_names`/`ntfs_datetime`).
/// Owner/security id, quota and USN are each `None` on an NTFS 1.x-era
/// record (no such extension present) and simply omitted rather than shown
/// as a placeholder. The 4th timestamp (MFT record modification -- distinct
/// from $FILE_NAME's own created/modified/accessed) is always present.
pub(super) fn ntfs_metadata_fields(info: &NtfsStandardInformation) -> Vec<MetadataField> {
    let mut fields = Vec::new();
    if let Some(owner_id) = info.owner_id() {
        fields.push(MetadataField::new("Owner ID", owner_id.to_string()));
    }
    if let Some(security_id) = info.security_id() {
        fields.push(MetadataField::new("Security ID", security_id.to_string()));
    }
    if let Some(quota) = info.quota_charged() {
        fields.push(MetadataField::new("Quota charged", quota.to_string()));
    }
    if let Some(usn) = info.usn() {
        fields.push(MetadataField::new(
            "Update Sequence Number",
            usn.to_string(),
        ));
    }
    if let Some(mft_modified) = ntfs_datetime(info.mft_record_modification_time()) {
        fields.push(MetadataField::timestamp(
            "MFT record modification time",
            mft_modified,
        ));
    }
    fields
}

/// A `$FILE_NAME` namespace, in the same plain-English style as
/// `attr_names`'s own attribute labels rather than a raw Rust enum name.
pub(super) fn namespace_label(ns: NtfsFileNamespace) -> &'static str {
    match ns {
        NtfsFileNamespace::Posix => "POSIX",
        NtfsFileNamespace::Win32 => "Win32",
        NtfsFileNamespace::Dos => "DOS (8.3)",
        NtfsFileNamespace::Win32AndDos => "Win32 and DOS (8.3)",
    }
}

/// One attribute's raw value bytes, resident or not -- `attribute.value(fs)`
/// already abstracts over both, `.attach(fs)` turns it into a plain
/// [`Read`], so this is a bounded `read_to_end` rather than new I/O
/// machinery. `None` on any read failure (never something the rest of the
/// "Métadonnées" tab depends on).
pub(super) fn read_attribute_value(
    attribute: &NtfsAttribute,
    fs: &mut DataSourceCursor<'static>,
) -> Option<Vec<u8>> {
    let value = attribute.value(fs).ok()?;
    let cap = value.len().min(MAX_ATTRIBUTE_VALUE_READ);
    let mut buf = Vec::new();
    value.attach(fs).take(cap).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// `(substitute name, is relative)` from a Symbolic Link or Mount Point
/// Reparse Data Buffer (MS-FSCC 2.1.2.4/2.1.2.5, verified against the
/// primary spec) -- both share the same 8-byte common header (`ReparseTag`
/// u32, `ReparseDataLength` u16, `Reserved` u16) and the same
/// `SubstituteNameOffset`/`SubstituteNameLength`/`PrintNameOffset`/
/// `PrintNameLength` layout right after it (`header_start` = 8, this
/// function's own first parameter); they differ only in whether a 4-byte
/// `Flags` field sits between that and `PathBuffer` -- present for a
/// symlink (`SYMLINK_FLAG_RELATIVE`, bit 0), absent for a mount point
/// (MS-FSCC's own text: "does NOT include the Flags field"). Only the
/// substitute name is shown -- the real resolution target, as opposed to
/// `PrintName`, an optional display-only string.
pub(super) fn parse_reparse_path_buffer(
    data: &[u8],
    header_start: usize,
    has_flags: bool,
) -> Option<(String, bool)> {
    let sub_off =
        u16::from_le_bytes(data.get(header_start..header_start + 2)?.try_into().ok()?) as usize;
    let sub_len = u16::from_le_bytes(
        data.get(header_start + 2..header_start + 4)?
            .try_into()
            .ok()?,
    ) as usize;
    let flags_size = if has_flags { 4 } else { 0 };
    let path_buffer_start = header_start + 8 + flags_size;
    let relative = has_flags
        && u32::from_le_bytes(
            data.get(header_start + 8..header_start + 12)?
                .try_into()
                .ok()?,
        ) & 1
            != 0;
    let name_bytes =
        data.get(path_buffer_start + sub_off..path_buffer_start + sub_off + sub_len)?;
    let units: Vec<u16> = name_bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some((String::from_utf16_lossy(&units), relative))
}

/// `$REPARSE_POINT`'s own displayed value -- the real target path for a
/// symbolic link or a mount point/junction ([`parse_reparse_path_buffer`]);
/// the raw tag and size for anything else (OneDrive/cloud placeholder
/// files, WSL, ...) rather than guessing an unverified third-party layout.
pub(super) fn format_reparse_point(data: &[u8]) -> String {
    let Some(tag) = data
        .get(0..4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    else {
        return "(données illisibles)".to_string();
    };
    let path = match tag {
        REPARSE_TAG_SYMLINK => parse_reparse_path_buffer(data, 8, true),
        REPARSE_TAG_MOUNT_POINT => parse_reparse_path_buffer(data, 8, false),
        _ => None,
    };
    match path {
        Some((target, true)) => format!("Lien symbolique (relatif) → {target}"),
        Some((target, false)) if tag == REPARSE_TAG_SYMLINK => {
            format!("Lien symbolique → {target}")
        }
        Some((target, false)) => format!("Point de montage/jonction → {target}"),
        None => format!("Point de reparse (tag 0x{tag:08X}, {} octets)", data.len()),
    }
}

pub(super) fn extra_attribute_metadata_fields(
    file: &NtfsFile,
    fs: &mut DataSourceCursor<'static>,
) -> Vec<MetadataField> {
    let mut fields = Vec::new();
    let mut attrs = file.attributes();
    // Display-only extras, so bounded: a heavily fragmented file's
    // non-resident $ATTRIBUTE_LIST can hold thousands of entries, each
    // costing a fresh non-resident read to resolve -- caught live on a real
    // OS volume, where one such deleted record stalled the whole
    // `[orphans]` scan for minutes.
    let mut inspected = 0usize;
    while let Some(item) = attrs.next(fs) {
        inspected += 1;
        if inspected > MAX_ATTRIBUTES_INSPECTED {
            break;
        }
        let Ok(item) = item else { continue };
        let Ok(attribute) = item.to_attribute() else {
            continue;
        };
        let Ok(ty) = attribute.ty() else { continue };
        match ty {
            NtfsAttributeType::ObjectId => {
                if let Ok(oid) = attribute.resident_structured_value::<NtfsObjectId>() {
                    fields.push(MetadataField::new("Object ID", oid.object_id().to_string()));
                    if let Some(v) = oid.birth_object_id() {
                        fields.push(MetadataField::new("Birth Object ID", v.to_string()));
                    }
                    if let Some(v) = oid.birth_volume_id() {
                        fields.push(MetadataField::new("Birth Volume ID", v.to_string()));
                    }
                    if let Some(v) = oid.domain_id() {
                        fields.push(MetadataField::new("Domain ID", v.to_string()));
                    }
                }
            }
            NtfsAttributeType::ReparsePoint => {
                if let Some(data) = read_attribute_value(&attribute, fs) {
                    fields.push(MetadataField::new(
                        "Reparse point",
                        format_reparse_point(&data),
                    ));
                }
            }
            NtfsAttributeType::SecurityDescriptor => {
                if let Some(data) = read_attribute_value(&attribute, fs) {
                    let (owner, group) = parse_security_descriptor_owner_group(&data);
                    if let Some(owner) = owner {
                        fields.push(MetadataField::new(
                            "Owner (SID, $SECURITY_DESCRIPTOR)",
                            owner,
                        ));
                    }
                    if let Some(group) = group {
                        fields.push(MetadataField::new(
                            "Group (SID, $SECURITY_DESCRIPTOR)",
                            group,
                        ));
                    }
                }
            }
            NtfsAttributeType::EA => {
                fields.push(MetadataField::new(
                    "Attributs étendus ($EA)",
                    format!("{} octets", attribute.value_length()),
                ));
            }
            NtfsAttributeType::LoggedUtilityStream => {
                let name = attribute
                    .name()
                    .map(|n| n.to_string_lossy())
                    .unwrap_or_default();
                if name == "$EFS" {
                    fields.push(MetadataField::new("Chiffrement EFS", "$EFS présent"));
                } else {
                    fields.push(MetadataField::new(
                        "Logged utility stream",
                        format!("{name} ({} octets)", attribute.value_length()),
                    ));
                }
            }
            _ => {}
        }
    }
    fields
}

pub(super) fn index_security_owners(sds: &[u8]) -> SecurityOwners {
    let mut owners = SecurityOwners::new();
    let mut off = 0usize;
    for _ in 0..MAX_SDS_SCAN_ENTRIES {
        let Some(header) = sds.get(off..off + 20) else {
            break;
        };
        let security_id = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let size = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
        if size < 20 || off + size > sds.len() {
            off += 16;
            continue;
        }
        if let std::collections::hash_map::Entry::Vacant(slot) = owners.entry(security_id) {
            if let Some(sd) = sds.get(off + 20..off + size) {
                slot.insert(parse_security_descriptor_owner_group(sd));
            }
        }
        off += size.div_ceil(16) * 16;
    }
    owners
}

// Reference single-id lookup, kept for the tests that pin the scan's
// resync behavior; the app itself goes through `index_security_owners`.
#[cfg(test)]
pub(super) fn find_security_descriptor(sds: &[u8], target_id: u32) -> Option<&[u8]> {
    let mut off = 0usize;
    for _ in 0..MAX_SDS_SCAN_ENTRIES {
        let header = sds.get(off..off + 20)?;
        let security_id = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let size = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
        if size < 20 || off + size > sds.len() {
            off += 16;
            continue;
        }
        if security_id == target_id {
            return sds.get(off + 20..off + size);
        }
        off += size.div_ceil(16) * 16;
    }
    None
}

/// Owner/group SID strings from a self-relative `SECURITY_DESCRIPTOR`
/// (MS-DTYP 2.4.6), `sd` starting at the descriptor's own first byte (right
/// after the `SDS_ENTRY` header [`find_security_descriptor`] already
/// stripped): revision(1)@0x00, sbz1(1)@0x01, control(2)@0x02,
/// owner_offset(4)@0x04, group_offset(4)@0x08, sacl_offset(4)@0x0C,
/// dacl_offset(4)@0x10 -- offsets counted from `sd`'s own start, `0` meaning
/// "not present". DACL/SACL (the actual permission entries) are
/// deliberately not parsed -- identity (who owns this file) is the
/// forensically load-bearing part; a full ACE-by-ACE permission dump is a
/// separate, much larger undertaking with its own display design, not
/// bundled into this pass.
pub(super) fn parse_security_descriptor_owner_group(sd: &[u8]) -> (Option<String>, Option<String>) {
    if sd.len() < 20 {
        return (None, None);
    }
    let owner_off = u32::from_le_bytes(sd[4..8].try_into().unwrap()) as usize;
    let group_off = u32::from_le_bytes(sd[8..12].try_into().unwrap()) as usize;
    let owner = (owner_off != 0)
        .then(|| sd.get(owner_off..))
        .flatten()
        .and_then(parse_sid);
    let group = (group_off != 0)
        .then(|| sd.get(group_off..))
        .flatten()
        .and_then(parse_sid);
    (owner, group)
}

/// A self-relative Windows SID (MS-DTYP 2.4.2) into its canonical
/// `S-<revision>-<authority>-<sub-authority>-...` string, e.g.
/// `S-1-5-21-...-1001` -- revision(1)@0, sub_authority_count(1)@1,
/// identifier_authority(6, big-endian)@2, sub_authorities(4-each, little-
/// endian)@8. `data` starts at the SID's own first byte.
pub(super) fn parse_sid(data: &[u8]) -> Option<String> {
    let header = data.get(0..8)?;
    let revision = header[0];
    let sub_count = header[1] as usize;
    let authority = header[2..8]
        .iter()
        .fold(0u64, |acc, &b| (acc << 8) | b as u64);
    let subs = data.get(8..8 + sub_count * 4)?;
    let mut s = format!("S-{revision}-{authority}");
    for chunk in subs.chunks_exact(4) {
        let v = u32::from_le_bytes(chunk.try_into().unwrap());
        s.push('-');
        s.push_str(&v.to_string());
    }
    Some(s)
}
