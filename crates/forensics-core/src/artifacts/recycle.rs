//! The Recycle Bin: what Windows recorded of each file it was asked to delete
//! -- where the file was, its size and when it was deleted. Vista and later
//! keep one `$I<id>` per deleted file in `$Recycle.Bin\<SID>\`; before, a
//! single `INFO2` per `RECYCLER\<SID>\` (or `Recycled\`) lists them all.
//! Layouts: `filesystem::recycle_bin`, which the file browser's original-name
//! column reads too.

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::recycle_bin::{self, RecycleRecord};

/// The security identifier the entry's folder is named after
/// (`$Recycle.Bin\<SID>\`, `RECYCLER\<SID>\`): who deleted the file.
fn owner_sid(path: &str) -> Option<String> {
    let norm = path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    let at = parts.iter().position(|p| {
        p.eq_ignore_ascii_case("$Recycle.Bin") || p.eq_ignore_ascii_case("RECYCLER")
    })?;
    parts
        .get(at + 1)
        .filter(|p| p.to_ascii_uppercase().starts_with("S-1-"))
        .map(|p| p.to_string())
}

fn row(record: &RecycleRecord, recycled: &str, sid: Option<String>, format: &str) -> NewArtifact {
    let mut row = NewArtifact {
        kind: "recycle_bin".into(),
        occurred: record.deleted.clone(),
        title: Some(record.original_path.clone()),
        ..Default::default()
    };
    let d = &mut row.data;
    d.insert("original_path".into(), record.original_path.clone().into());
    d.insert("original_name".into(), record.original_name().into());
    d.insert("size".into(), record.size.into());
    if let Some(when) = &record.deleted {
        d.insert("deleted".into(), when.clone().into());
    }
    d.insert("recycled_name".into(), recycled.into());
    if let Some(sid) = sid {
        d.insert("owner_sid".into(), sid.into());
    }
    d.insert("format".into(), format.into());
    row
}

/// A `$I` file (Vista and later): one row.
pub fn read_i(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(recycle_bin::MAX_I_LEN as u64))
        .map_err(|e| e.to_string())?;
    let Some(record) = recycle_bin::parse_i(&bytes) else {
        // Not a `$I` (a stray file of the folder) or damaged: nothing to say.
        return Ok(Vec::new());
    };
    let name = input.path.rsplit(['/', '\\']).next().unwrap_or("");
    let version = u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8]));
    Ok(vec![row(
        &record,
        name,
        owner_sid(input.path),
        &format!("$I version {version}"),
    )])
}

/// An `INFO2` (before Vista): one row per record.
pub fn read_info2(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(recycle_bin::MAX_INFO2_LEN as u64))
        .map_err(|e| e.to_string())?;
    let sid = owner_sid(input.path);
    Ok(recycle_bin::info2_records(&bytes)
        .into_iter()
        .map(|(number, drive, record)| {
            // The deleted file is `D<drive letter><record number><ext>`.
            let ext = record
                .original_name()
                .rsplit_once('.')
                .map_or(String::new(), |(_, e)| format!(".{e}"));
            let letter = char::from(b'a' + (drive % 26) as u8);
            let mut r = row(
                &record,
                &format!("D{letter}{number}{ext}"),
                sid.clone(),
                "INFO2",
            );
            r.origin_locator = Some(format!("INFO2 record {number}"));
            r
        })
        .collect())
}
