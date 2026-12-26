//! The files [`crate::carving`] found, presented as a filesystem: one folder,
//! `[carving]`, at the root, a folder per kind of file in it (`jpeg`, `pdf`...),
//! and in each the files named by where they start in the source
//! (`0x00c5da000` as `00c5da000.pdf`). A file is a range of the source, nothing
//! more: its address `carve:<offset>:<size>` says it all, so opening it needs no
//! table -- the list below only gives the folders their content.
//!
//! Mounted over a volume whose own filesystem is not readable (or is not one):
//! the volume inventory then walks it like any other, so the file table, the
//! viewers, hashes, types, tags, searches and the extraction all reach what was
//! recovered. Read-only like every filesystem here; the source is never written.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{
    path_segments, DirEntry, FileSystem, FsInfo, FsProperty, NameCompare, RunFileSource, TimeBasis,
};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;

/// The folder every carved file is in.
pub const FOLDER: &str = "[carving]";

/// A file found: a range of the source and what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarvedFile {
    pub offset: u64,
    pub size: u64,
    pub kind: String,
    pub extension: String,
}

impl From<&crate::carving::CarvedItem> for CarvedFile {
    fn from(i: &crate::carving::CarvedItem) -> Self {
        Self {
            offset: i.offset,
            size: i.size,
            kind: i.kind.clone(),
            extension: i.extension.clone(),
        }
    }
}

impl CarvedFile {
    /// `00c5da000.pdf`: the offset in 10 hex digits, so a listing sorts by place.
    pub fn name(&self) -> String {
        format!("{:010x}.{}", self.offset, self.extension)
    }

    fn address(&self) -> String {
        format!("carve:{}:{}", self.offset, self.size)
    }
}

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

pub struct CarvedFs {
    source: Arc<dyn DataSource>,
    /// By kind, each list in the order of the source.
    kinds: BTreeMap<String, Vec<CarvedFile>>,
    count: u64,
    bytes: u64,
}

impl CarvedFs {
    pub fn new(source: Arc<dyn DataSource>, mut files: Vec<CarvedFile>) -> Self {
        files.sort_by_key(|f| f.offset);
        let (count, bytes) = (
            files.len() as u64,
            files.iter().fold(0u64, |a, f| a.saturating_add(f.size)),
        );
        let mut kinds: BTreeMap<String, Vec<CarvedFile>> = BTreeMap::new();
        for f in files {
            kinds.entry(f.kind.clone()).or_default().push(f);
        }
        Self {
            source,
            kinds,
            count,
            bytes,
        }
    }

    fn folder(&self, name: &str, address: String) -> DirEntry {
        DirEntry {
            time_basis: None,
            children: None,
            name: name.to_string(),
            is_dir: true,
            logical_size: 0,
            physical_size: 0,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: 0,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
            address,
        }
    }

    fn entry(&self, f: &CarvedFile) -> DirEntry {
        DirEntry {
            time_basis: None,
            children: None,
            name: f.name(),
            is_dir: false,
            logical_size: f.size,
            physical_size: f.size,
            created: None,
            modified: None,
            accessed: None,
            attributes: Vec::new(),
            node_id: f.offset,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: vec![super::MetadataField::new(
                "Offset in the source",
                format!("0x{:X}", f.offset),
            )],
            extended_attributes: Vec::new(),
            address: f.address(),
        }
    }

    fn open_range(&self, offset: u64, size: u64) -> Result<Box<dyn DataSource>, ForensicsError> {
        if offset
            .checked_add(size)
            .is_none_or(|e| e > self.source.len())
        {
            return Err(fs_err("a carved file outside its source"));
        }
        Ok(Box::new(RunFileSource::new(
            Arc::clone(&self.source),
            vec![(offset, size)],
            size,
            format!("carved at 0x{offset:X}"),
            None,
            None,
            None,
        )))
    }

    fn listing(&self, segments: &[&str]) -> Result<Vec<DirEntry>, ForensicsError> {
        match segments {
            [] => Ok(vec![self.folder(FOLDER, format!("carve:dir:{FOLDER}"))]),
            [f] if *f == FOLDER => Ok(self
                .kinds
                .keys()
                .map(|k| self.folder(k, format!("carve:dir:{FOLDER}/{k}")))
                .collect()),
            [f, kind] if *f == FOLDER => self
                .kinds
                .get(*kind)
                .map(|v| v.iter().map(|c| self.entry(c)).collect())
                .ok_or_else(|| fs_err(format!("no such folder: {kind}"))),
            _ => Err(fs_err("no such folder")),
        }
    }
}

/// `carve:<offset>:<size>`.
fn parse_address(addr: &str) -> Option<(u64, u64)> {
    let mut it = addr.strip_prefix("carve:")?.split(':');
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

impl FileSystem for CarvedFs {
    fn name_compare(&self) -> NameCompare {
        NameCompare::Sensitive
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let total = self.source.len();
        let used = self.bytes.min(total);
        Ok(FsInfo {
            time_basis: TimeBasis::Utc,
            fs_type: "carving".to_string(),
            label: None,
            total_bytes: total,
            used_bytes: used,
            free_bytes: total - used,
            properties: vec![
                FsProperty::number("carvedFiles", self.count),
                FsProperty::number("carvedKinds", self.kinds.len() as u64),
                FsProperty::bytes("carvedBytes", self.bytes),
            ],
            created: None,
        })
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        self.listing(&path_segments(path))
    }

    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.open_entry(path, None)
    }

    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        if let Some((offset, size)) = address.and_then(parse_address) {
            return self.open_range(offset, size);
        }
        let segments = path_segments(path);
        // A folder has no bytes of its own: it opens empty, as a directory of any
        // filesystem does when the browser shows what is selected (`.`, `..`...).
        if address.is_some_and(|a| a.starts_with("carve:dir:") || a == "carve:root")
            || (segments.len() <= 2 && self.listing(&segments).is_ok())
        {
            return Ok(Box::new(BytesSource::named(
                Vec::new(),
                "carved folder".to_string(),
            )));
        }
        let [folder, kind, name] = segments[..] else {
            return Err(fs_err("not a carved file"));
        };
        let file = (folder == FOLDER)
            .then(|| self.kinds.get(kind))
            .flatten()
            .and_then(|v| v.iter().find(|f| f.name() == name))
            .ok_or_else(|| fs_err(format!("no such file: {name}")))?;
        self.open_range(file.offset, file.size)
    }

    fn estimated_entries(&self) -> Option<u64> {
        Some(self.count + self.kinds.len() as u64 + 1)
    }

    fn root_address(&self) -> String {
        "carve:root".to_string()
    }

    fn read_dir_raw(
        &self,
        path: &str,
        _address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        self.read_dir(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    fn fs() -> CarvedFs {
        let mut bytes = vec![0u8; 4096];
        bytes[512..520].copy_from_slice(b"JPEGDATA");
        bytes[1024..1030].copy_from_slice(b"%PDF-1");
        let source: Arc<dyn DataSource> = Arc::new(BytesSource::named(bytes, "d".into()));
        let file = |offset, size, kind: &str, ext: &str| CarvedFile {
            offset,
            size,
            kind: kind.into(),
            extension: ext.into(),
        };
        CarvedFs::new(
            source,
            vec![
                file(1024, 6, "pdf", "pdf"),
                file(512, 8, "jpeg", "jpg"),
                file(2048, 100, "jpeg", "jpg"),
            ],
        )
    }

    #[test]
    fn the_root_holds_one_folder_with_a_folder_per_kind() {
        let fs = fs();
        let root = fs.read_dir("/").unwrap();
        assert_eq!(root.len(), 1);
        assert_eq!(root[0].name, "[carving]");
        let kinds: Vec<_> = fs
            .read_dir("/[carving]")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(kinds, ["jpeg", "pdf"]);
        let jpegs = fs.read_dir("/[carving]/jpeg").unwrap();
        assert_eq!(
            jpegs.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            ["0000000200.jpg", "0000000800.jpg"]
        );
        assert!(fs.read_dir("/[carving]/nothing").is_err());
        assert!(fs.read_dir("/elsewhere").is_err());
    }

    #[test]
    fn a_file_opens_by_its_name_or_its_address() {
        let fs = fs();
        let by_name = fs.open_file("/[carving]/jpeg/0000000200.jpg").unwrap();
        assert_eq!(by_name.read_range(0..by_name.len()).unwrap(), b"JPEGDATA");
        let by_address = fs.open_entry("/x", Some("carve:1024:6")).unwrap();
        assert_eq!(by_address.read_range(0..6).unwrap(), b"%PDF-1");
        assert!(fs.open_file("/[carving]/jpeg/nope.jpg").is_err());
        // A folder opens empty (the browser opens what is selected).
        for folder in ["/", "/[carving]", "/[carving]/jpeg"] {
            assert_eq!(fs.open_file(folder).unwrap().len(), 0, "{folder}");
        }
        for address in [
            "carve:root",
            "carve:dir:[carving]",
            "carve:dir:[carving]/pdf",
        ] {
            assert_eq!(
                fs.open_entry("/x", Some(address)).unwrap().len(),
                0,
                "{address}"
            );
        }
        assert!(fs.open_file("/[carving]/nothing").is_err());
        // An address outside the source is refused, never read.
        assert!(fs.open_entry("/x", Some("carve:4000:500")).is_err());
        assert!(fs
            .open_entry("/x", Some("carve:18446744073709551615:2"))
            .is_err());
    }

    #[test]
    fn the_volume_says_how_much_was_recovered() {
        let info = fs().info().unwrap();
        assert_eq!(info.fs_type, "carving");
        assert_eq!(info.total_bytes, 4096);
        assert_eq!(info.used_bytes, 114);
    }
}
