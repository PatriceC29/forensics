//! A folder (or a lone file) of the examiner's own machine as a read-only
//! volume: the case's `folder` sources and plain files, which have no
//! filesystem image behind them, listed, inventoried and treated like any
//! volume. Nothing is ever written: every open is `open_readonly`, a
//! symbolic link is listed as itself and never followed (no cycle, no
//! escape from the folder), and a path with a `..` segment is refused.
//!
//! Addresses are the entry's path below the root (`host:/dir/name`, root
//! `host:/`): stable for as long as the folder isn't moved.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::{
    DirEntry, FileSystem, FsCreated, FsInfo, FsProperty, FsPropertyValue, NameCompare, TimeBasis,
};
use crate::datasource::file_source::FileDataSource;
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

pub struct HostFolderFs {
    root: PathBuf,
    /// A lone file: the volume is a root listing that holds only it.
    single: bool,
    /// The only names of the root shown, when not all of it is.
    only: Option<Vec<String>>,
}

impl HostFolderFs {
    /// A folder, or (when `path` is a file) just that file.
    pub fn open(path: &Path) -> Result<Self, ForensicsError> {
        let meta =
            std::fs::metadata(path).map_err(|e| fs_err(format!("{}: {e}", path.display())))?;
        Ok(Self {
            root: path.to_path_buf(),
            single: meta.is_file(),
            only: None,
        })
    }

    /// The files `names` of `folder`, and nothing else of it.
    pub fn only(folder: &Path, names: Vec<String>) -> Self {
        Self {
            root: folder.to_path_buf(),
            single: false,
            only: Some(names),
        }
    }

    /// Whether the entry `name` of the root is one of those shown.
    fn shows(&self, name: &str) -> bool {
        self.only
            .as_ref()
            .is_none_or(|names| names.iter().any(|n| n == name))
    }

    /// The host path of `rel` (a path below the root, as the OS names it):
    /// plain names only, never through a link.
    fn resolve_rel(&self, rel: &Path) -> Result<PathBuf, ForensicsError> {
        use std::path::Component;
        let parts: Vec<_> = rel.components().collect();
        let shown = parts
            .first()
            .is_none_or(|c| self.shows(&c.as_os_str().to_string_lossy()));
        if parts.iter().any(|c| !matches!(c, Component::Normal(_))) || self.single || !shown {
            return Err(fs_err("path outside the folder"));
        }
        let mut out = self.root.clone();
        let last = parts.len().saturating_sub(1);
        for (i, c) in parts.iter().enumerate() {
            out.push(c.as_os_str());
            if i < last && std::fs::symlink_metadata(&out).is_ok_and(|m| m.file_type().is_symlink())
            {
                return Err(fs_err("path goes through a link"));
            }
        }
        Ok(out)
    }

    /// The host path of `path` (POSIX-style, `"/"` = the root).
    fn resolve(&self, path: &str) -> Result<PathBuf, ForensicsError> {
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        // `..` climbs out; on Windows a `\\` or a `:` (`C:`, `\\server`)
        // would make the segment a root of its own once joined (elsewhere
        // both are ordinary characters of a name).
        let rooted = |s: &str| cfg!(windows) && (s.contains('\\') || s.contains(':'));
        if segments
            .iter()
            .any(|s| *s == ".." || *s == "." || rooted(s))
            || segments.first().is_some_and(|s| !self.shows(s))
        {
            return Err(fs_err("path outside the folder"));
        }
        if self.single {
            return match segments.as_slice() {
                [] => Ok(self.root.clone()),
                [name]
                    if self
                        .root
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy() == *name) =>
                {
                    Ok(self.root.clone())
                }
                _ => Err(fs_err("no such file")),
            };
        }
        // Never through a link: each folder on the way must be a real
        // folder (a link to `/` would let a path leave the folder).
        let mut out = self.root.clone();
        let last = segments.len().saturating_sub(1);
        for (i, s) in segments.iter().enumerate() {
            out.push(s);
            if i < last && std::fs::symlink_metadata(&out).is_ok_and(|m| m.file_type().is_symlink())
            {
                return Err(fs_err("path goes through a link"));
            }
        }
        Ok(out)
    }

    /// `path`'s address: `host:/dir/name` -- its path below the root -- for
    /// any name that is text and holds no `!`; else `hostx:` and the path's
    /// own bytes in hexadecimal, which neither a name that is not text (shown
    /// with `�`, which would name another file) nor a `!` (which composes an
    /// element's address: `a.zip!zip:0`) can make ambiguous.
    fn address_of(&self, dir: &str, name: &str, path: &Path) -> String {
        let plain = format!("host:{}/{}", dir.trim_end_matches('/'), name);
        let Ok(rel) = path.strip_prefix(&self.root) else {
            return plain;
        };
        if rel.to_str().is_some_and(|t| !t.contains('!')) {
            return plain;
        }
        format!("hostx:{}", hex_of(rel.as_os_str()))
    }

    fn entry(&self, dir: &str, name: &str, path: &Path) -> Option<DirEntry> {
        // Never followed: a link is the link.
        let meta = std::fs::symlink_metadata(path).ok()?;
        let is_dir = meta.is_dir();
        let size = if meta.is_file() { meta.len() } else { 0 };
        let when = |t: std::io::Result<SystemTime>| {
            let secs = match t.ok()?.duration_since(SystemTime::UNIX_EPOCH) {
                Ok(d) => d.as_secs() as i64,
                Err(e) => -(e.duration().as_secs() as i64),
            };
            super::archive::unix_utc(secs)
        };
        let mut attributes = Vec::new();
        if meta.permissions().readonly() {
            attributes.push("read-only");
        }
        if meta.file_type().is_symlink() {
            attributes.push("symlink");
        }
        Some(DirEntry {
            time_basis: None,
            name: name.to_string(),
            is_dir,
            logical_size: size,
            physical_size: size,
            created: when(meta.created()),
            modified: when(meta.modified()),
            accessed: when(meta.accessed()),
            attributes,
            node_id: 0,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: Vec::new(),
            extended_attributes: Vec::new(),
            address: self.address_of(dir, name, path),
            children: None,
        })
    }
}

impl FileSystem for HostFolderFs {
    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let name = self
            .root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.root.to_string_lossy().into_owned());
        Ok(FsInfo {
            time_basis: TimeBasis::Utc,
            fs_type: if self.single { "File" } else { "Folder" }.to_string(),
            label: Some(name),
            total_bytes: 0,
            used_bytes: 0,
            free_bytes: 0,
            properties: vec![FsProperty {
                key: "hostPath",
                value: FsPropertyValue::Text(self.root.to_string_lossy().into_owned()),
            }],
            created: None::<FsCreated>,
        })
    }

    /// The host system's rule, which this reader can't know per folder:
    /// the lookup below goes through the host itself, so a name matches as
    /// the host matches it; `Sensitive` is the conservative answer for the
    /// examiner's own comparisons.
    fn name_compare(&self) -> NameCompare {
        NameCompare::Sensitive
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let dir = self.resolve(path)?;
        // A link to a folder is listed as itself, never entered.
        if std::fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(fs_err("not a directory"));
        }
        if self.single {
            if !path.split('/').all(str::is_empty) {
                return Err(fs_err("not a directory"));
            }
            let name = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            return Ok(self.entry("/", &name, &dir).into_iter().collect());
        }
        let shown = format!(
            "/{}",
            path.split('/')
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("/")
        );
        let mut out = Vec::new();
        let read = std::fs::read_dir(&dir).map_err(|e| fs_err(format!("{shown}: {e}")))?;
        for item in read.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if shown == "/" && !self.shows(&name) {
                continue;
            }
            // A damaged entry is skipped, not its whole folder.
            if let Some(e) = self.entry(&shown, &name, &item.path()) {
                out.push(e);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        let target = self.resolve(path)?;
        let meta =
            std::fs::symlink_metadata(&target).map_err(|e| fs_err(format!("{path}: {e}")))?;
        if !meta.is_file() {
            // A folder or a link has no bytes of its own to show.
            return Ok(Box::new(BytesSource::new(Vec::new())));
        }
        Ok(Box::new(FileDataSource::open(&target)?))
    }

    /// A host folder has no record bytes of its own: the same listing.
    fn read_dir_raw(
        &self,
        path: &str,
        _address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        self.read_dir(path)
    }

    /// The address *is* the path below the root: an entry reopened by
    /// address alone (a treatment passes a dummy path) resolves from it.
    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        if let Some(hex) = address.and_then(|a| a.strip_prefix("hostx:")) {
            let rel = os_of_hex(hex).ok_or_else(|| fs_err("bad host address"))?;
            let target = self.resolve_rel(Path::new(&rel))?;
            let meta = std::fs::symlink_metadata(&target)
                .map_err(|e| fs_err(format!("{}: {e}", target.display())))?;
            if !meta.is_file() {
                return Ok(Box::new(BytesSource::new(Vec::new())));
            }
            return Ok(Box::new(FileDataSource::open(&target)?));
        }
        self.open_file(
            address
                .and_then(|a| a.strip_prefix("host:"))
                .unwrap_or(path),
        )
    }

    fn root_address(&self) -> String {
        "host:/".to_string()
    }

    fn attribute_names(&self) -> Vec<&'static str> {
        vec!["read-only", "symlink"]
    }
}

/// An OS name's own units in hexadecimal: its bytes (Unix), its UTF-16 units
/// (Windows) -- whatever it holds, kept whole.
fn hex_of(name: &std::ffi::OsStr) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        name.encode_wide().map(|u| format!("{u:04x}")).collect()
    }
}

/// [`hex_of`] undone.
fn os_of_hex(hex: &str) -> Option<std::ffi::OsString> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        Some(std::ffi::OsString::from_vec(bytes))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        let units = (0..hex.len())
            .step_by(4)
            .map(|i| u16::from_str_radix(hex.get(i..i + 4)?, 16).ok())
            .collect::<Option<Vec<u16>>>()?;
        Some(std::ffi::OsString::from_wide(&units))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("a/b")).unwrap();
        std::fs::write(d.path().join("a/b/f.txt"), b"hello").unwrap();
        std::fs::write(d.path().join("top.bin"), b"xy").unwrap();
        d
    }

    #[test]
    fn a_folder_is_listed_and_its_files_read() {
        let d = tree();
        let fs = HostFolderFs::open(d.path()).unwrap();
        let root = fs.read_dir("/").unwrap();
        let names: Vec<_> = root.iter().map(|e| (e.name.as_str(), e.is_dir)).collect();
        assert_eq!(names, [("a", true), ("top.bin", false)]);
        assert_eq!(root[1].address, "host:/top.bin");
        let inner = fs.read_dir("/a/b").unwrap();
        assert_eq!(inner[0].address, "host:/a/b/f.txt");
        assert_eq!(inner[0].logical_size, 5);
        assert!(inner[0].modified.is_some());
        let f = fs
            .open_entry("/a/b/f.txt", Some("host:/a/b/f.txt"))
            .unwrap();
        assert_eq!(f.read_range(0..5).unwrap(), b"hello");
        // By address alone, whatever path is given (what a treatment does).
        let f = fs
            .open_entry("/__probe__", Some("host:/a/b/f.txt"))
            .unwrap();
        assert_eq!(f.read_range(0..5).unwrap(), b"hello");
        // A file's path is no directory.
        assert!(fs.read_dir("/top.bin").is_err());
    }

    #[test]
    fn nothing_outside_the_folder_is_reachable() {
        let d = tree();
        let fs = HostFolderFs::open(&d.path().join("a")).unwrap();
        assert!(fs.read_dir("/../").is_err());
        assert!(fs.open_file("/../top.bin").is_err());
        #[cfg(windows)]
        {
            assert!(fs.open_file("/C:/x").is_err());
            assert!(fs.open_file("/a\\..\\top.bin").is_err());
        }
    }

    #[test]
    fn a_lone_file_is_a_volume_of_one_file() {
        let d = tree();
        let fs = HostFolderFs::open(&d.path().join("top.bin")).unwrap();
        assert_eq!(fs.info().unwrap().fs_type, "File");
        let root = fs.read_dir("/").unwrap();
        assert_eq!(root.len(), 1);
        assert_eq!(root[0].name, "top.bin");
        assert_eq!(
            fs.open_file("/top.bin").unwrap().read_range(0..2).unwrap(),
            b"xy"
        );
        assert!(fs.open_file("/other").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_listed_as_itself_and_never_followed() {
        let d = tree();
        std::os::unix::fs::symlink(d.path(), d.path().join("loop")).unwrap();
        let fs = HostFolderFs::open(d.path()).unwrap();
        // Neither listed through nor read through.
        assert!(fs.read_dir("/loop").is_err());
        assert!(fs.read_dir("/loop/a").is_err());
        assert!(fs.open_file("/loop/top.bin").is_err());
        let loop_entry = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "loop")
            .unwrap();
        assert!(!loop_entry.is_dir);
        assert!(loop_entry.attributes.contains(&"symlink"));
        assert!(fs.open_file("/loop").unwrap().is_empty());
    }

    /// A name with `!` (it would read as an element's address) or one that is
    /// not text (shown with `�`, it would name another file): an address of
    /// its own, which reopens it -- never the other one.
    #[cfg(unix)]
    #[test]
    fn names_that_would_be_ambiguous_get_an_address_of_their_own() {
        use std::os::unix::ffi::OsStrExt;
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.zip!zip:0"), b"bang").unwrap();
        let raw = std::ffi::OsStr::from_bytes(b"\xff.txt");
        // Some filesystems (APFS) refuse names that are not UTF-8.
        let odd = std::fs::write(d.path().join(raw), b"odd").is_ok();
        std::fs::write(d.path().join("\u{fffd}.txt"), b"replacement").unwrap();
        let fs = HostFolderFs::open(d.path()).unwrap();
        let entries = fs.read_dir("/").unwrap();
        let read = |address: &str| {
            let s = fs.open_entry("/__x__", Some(address)).unwrap();
            s.read_range(0..s.len()).unwrap()
        };
        let bang = entries.iter().find(|e| e.name == "a.zip!zip:0").unwrap();
        assert!(bang.address.starts_with("hostx:"), "{}", bang.address);
        assert_eq!(read(&bang.address), b"bang");
        let plain = entries
            .iter()
            .find(|e| e.address == "host:/\u{fffd}.txt")
            .unwrap();
        assert_eq!(read(&plain.address), b"replacement");
        if odd {
            let e = entries
                .iter()
                .find(|e| e.address.starts_with("hostx:") && e.address != bang.address)
                .unwrap();
            assert_eq!(read(&e.address), b"odd");
        }
        assert!(fs
            .open_entry("/x", Some("hostx:2e2e2f6574632f706173737764"))
            .is_err());
    }
}
