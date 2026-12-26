//! Files that are not on the host: the files of a **volume** of the case, named as
//! if they were. The readers of virtual machine disks (VHD, VHDX, VMDK, VDI, QCOW2,
//! AFF4) and of their snapshots look for their parents, their extents and their
//! hypervisor's descriptors *beside the disk, by name*, through paths of the host; a
//! virtual disk the examiner found inside an image has to be read the same way, with
//! **no copy** of it (it may be a hundred gigabytes). A volume's files are therefore
//! given a place in the paths those readers use: `/__forensics_volume__/<n>/<path in
//! the volume>` -- [`register`] makes the volume a [`Namespace`] and returns that
//! prefix --, and every access the readers make to the host's files goes through
//! this module's [`open`], [`is_file`], [`read_dir`], [`read`] and [`canonical`],
//! which answer from the volume for such a path and from the host for any other.
//!
//! Read-only like everything: a namespace has no way to write.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use super::DataSource;

/// The folder every registered volume lives under.
pub const ROOT: &str = "/__forensics_volume__";

/// A volume whose files can be named by path.
pub trait Namespace: Send + Sync {
    /// The file at `path` (absolute in the volume, `/`-separated).
    fn open(&self, path: &str) -> Option<Arc<dyn DataSource>>;
    fn is_file(&self, path: &str) -> bool;
    /// The names of the files and folders of the folder `path`.
    fn list(&self, path: &str) -> Option<Vec<String>>;
}

fn registry() -> &'static Mutex<Vec<Arc<dyn Namespace>>> {
    static R: OnceLock<Mutex<Vec<Arc<dyn Namespace>>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(Vec::new()))
}

/// Registers `ns` and returns its prefix (`/__forensics_volume__/<n>`): its files are
/// the paths below it. Asked again for the same volume, a new prefix is returned
/// (a few bytes of registry, for the life of the process).
pub fn register(ns: Arc<dyn Namespace>) -> String {
    let mut all = registry().lock().unwrap_or_else(|p| p.into_inner());
    all.push(ns);
    format!("{ROOT}/{}", all.len() - 1)
}

/// The namespace and the path in it of `path`, when it is a virtual one.
fn resolve(path: &Path) -> Option<(Arc<dyn Namespace>, String)> {
    let text = path.to_string_lossy().replace('\\', "/");
    let rest = text.strip_prefix(ROOT)?.strip_prefix('/')?;
    let (index, inner) = match rest.split_once('/') {
        Some((i, p)) => (i, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let index: usize = index.parse().ok()?;
    let ns = registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(index)?
        .clone();
    Some((ns, inner))
}

/// Whether `path` is a virtual one.
pub fn is_virtual(path: &Path) -> bool {
    path.to_string_lossy()
        .replace('\\', "/")
        .starts_with(&format!("{ROOT}/"))
}

/// The file `path` as a source: a volume's, or `None` when it is the host's (the
/// caller opens it).
pub fn open(path: &Path) -> Option<io::Result<Arc<dyn DataSource>>> {
    let (ns, inner) = resolve(path)?;
    Some(
        ns.open(&inner)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file in the volume")),
    )
}

/// The root of the volume `path` is in (`/__forensics_volume__/<n>`), `None`
/// for a path of the machine.
pub fn volume_root(path: &Path) -> Option<std::path::PathBuf> {
    let text = path.to_string_lossy().replace('\\', "/");
    let rest = text.strip_prefix(ROOT)?.strip_prefix('/')?;
    let index = rest.split('/').next().filter(|i| !i.is_empty())?;
    Some(std::path::PathBuf::from(format!("{ROOT}/{index}")))
}

/// `path.is_file()`, for the volume's paths too.
pub fn is_file(path: &Path) -> bool {
    match resolve(path) {
        Some((ns, inner)) => ns.is_file(&inner),
        None => path.is_file(),
    }
}

/// The entries (full paths) of the folder `dir`, the volume's or the host's.
pub fn read_dir(dir: &Path) -> io::Result<Vec<PathBuf>> {
    match resolve(dir) {
        Some((ns, inner)) => {
            let names = ns
                .list(&inner)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such folder"))?;
            Ok(names.into_iter().map(|n| dir.join(n)).collect())
        }
        None => Ok(std::fs::read_dir(dir)?
            .flatten()
            .map(|e| e.path())
            .collect()),
    }
}

/// The bytes of a small file, at most `max` (a descriptor, a machine's file).
pub fn read(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    match open(path) {
        Some(file) => {
            let file = file?;
            if file.len() > max {
                return Err(io::Error::other("file too large"));
            }
            file.read_range(0..file.len())
        }
        None => {
            if std::fs::metadata(path)?.len() > max {
                return Err(io::Error::other("file too large"));
            }
            std::fs::read(path)
        }
    }
}

/// `std::fs::canonicalize`, but a volume's path is its own canonical form.
pub fn canonical(path: &Path) -> PathBuf {
    if is_virtual(path) {
        path.to_path_buf()
    } else {
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;
    use std::collections::BTreeMap;

    struct Folder(BTreeMap<String, Vec<u8>>);

    impl Namespace for Folder {
        fn open(&self, path: &str) -> Option<Arc<dyn DataSource>> {
            self.0
                .get(path)
                .map(|b| Arc::new(BytesSource::new(b.clone())) as Arc<dyn DataSource>)
        }
        fn is_file(&self, path: &str) -> bool {
            self.0.contains_key(path)
        }
        fn list(&self, path: &str) -> Option<Vec<String>> {
            let prefix = if path == "/" {
                "/".to_string()
            } else {
                format!("{path}/")
            };
            Some(
                self.0
                    .keys()
                    .filter_map(|k| k.strip_prefix(&prefix))
                    .filter(|r| !r.contains('/'))
                    .map(String::from)
                    .collect(),
            )
        }
    }

    #[test]
    fn a_volumes_files_have_paths_the_readers_can_use() {
        let mut files = BTreeMap::new();
        files.insert("/VMs/a.vmdk".to_string(), b"descriptor".to_vec());
        files.insert("/VMs/a-flat.vmdk".to_string(), vec![7u8; 100]);
        files.insert("/other.txt".to_string(), b"x".to_vec());
        let prefix = register(Arc::new(Folder(files)));
        let dir = PathBuf::from(&prefix).join("VMs");
        let file = dir.join("a.vmdk");
        assert!(is_virtual(&file) && !is_virtual(Path::new("/tmp/a.vmdk")));
        assert!(is_file(&file) && !is_file(&dir.join("missing.vmdk")));
        let mut names: Vec<String> = read_dir(&dir)
            .unwrap()
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["a-flat.vmdk", "a.vmdk"]);
        assert_eq!(read(&file, 1 << 20).unwrap(), b"descriptor");
        assert!(read(&file, 3).is_err());
        let opened = open(&dir.join("a-flat.vmdk")).unwrap().unwrap();
        assert_eq!(opened.len(), 100);
        // The folder of a file is found by the path, as for a host's.
        assert_eq!(file.parent(), Some(dir.as_path()));
        assert_eq!(canonical(&file), file);
        // A host path is the host's.
        assert!(open(Path::new("/tmp/x")).is_none());
        // A path under no registered volume is no file.
        assert!(!is_file(Path::new("/__forensics_volume__/99999/x")));
    }
}
