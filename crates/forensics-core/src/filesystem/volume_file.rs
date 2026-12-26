//! What a file found in a volume is, told from its content: the question asked when
//! the examiner adds it as a source of its own (a virtual machine's disk, a memory
//! dump, an archive, an image of a disk). **Content decides, never the name**; when
//! nothing does (`Detected::Unknown`) the examiner says, and what he says is
//! recorded with the source (`case::sources::FILE_KINDS`).

use std::sync::Arc;

use super::archive;
use super::FileSystemRegistry;
use crate::datasource::vdisk;
use crate::datasource::{BackendKind, DataSource, SourceMetadata};
use crate::partition::PartitionSchemeRegistry;

/// What a file is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detected {
    /// A memory image (crash dump, minidump, LiME, a raw Windows x64 memory): its
    /// name.
    Memory(String),
    /// A virtual machine disk (VHD, VHDX, VMDK, VDI, QCOW2) or an AFF4 container.
    VirtualDisk(String),
    /// An archive (ZIP, 7z, TAR, ...).
    Archive,
    /// A disk image or a volume: its partition scheme or its file system.
    Disk(String),
    /// None of them.
    Unknown,
}

impl Detected {
    /// The kind it is recorded as (`case::sources::FILE_KINDS`), `None` when unknown.
    pub fn kind(&self) -> Option<&'static str> {
        match self {
            Detected::Memory(_) => Some("memory"),
            Detected::VirtualDisk(_) => Some("virtual_disk"),
            Detected::Archive => Some("archive"),
            Detected::Disk(_) => Some("disk"),
            Detected::Unknown => None,
        }
    }

    /// The words the interface shows beside the kind (a format, a scheme).
    pub fn label(&self) -> String {
        match self {
            Detected::Memory(s) | Detected::VirtualDisk(s) | Detected::Disk(s) => s.clone(),
            Detected::Archive | Detected::Unknown => String::new(),
        }
    }
}

/// Tells what `source` is. Cheapest, most specific checks first; every check reads a
/// few kilobytes, and a registry that panics on a damaged structure counts as "no".
pub fn detect(source: &Arc<dyn DataSource>) -> Detected {
    if let Some(image) = crate::memory::open(source) {
        return Detected::Memory(image.format.name().to_string());
    }
    if let Ok(Some(format)) = vdisk::detect_source(source.as_ref()) {
        return Detected::VirtualDisk(format!("{format:?}").to_uppercase());
    }
    let head = source
        .read_range(0..archive::SNIFF_LEN as u64)
        .unwrap_or_default();
    if archive::sniff(&head) {
        return Detected::Archive;
    }
    let guarded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Ok(Some((scheme, entries))) =
            PartitionSchemeRegistry::with_defaults().identify(source.as_ref())
        {
            if !entries.is_empty() {
                return Some(scheme.to_string());
            }
        }
        // No table: a volume of its own.
        match FileSystemRegistry::with_defaults().mount(Arc::clone(source)) {
            Ok(Some(fs)) => fs.info().ok().map(|i| i.fs_type),
            _ => None,
        }
    }));
    match guarded {
        Ok(Some(label)) => Detected::Disk(label),
        _ => Detected::Unknown,
    }
}

/// A file of a volume read as the image of a disk: partitions, file systems and
/// treatments need nothing of their own. Reads go through the volume; nothing is
/// copied.
pub struct FileAsImage {
    inner: Arc<dyn DataSource>,
    metadata: SourceMetadata,
}

impl FileAsImage {
    pub fn new(inner: Arc<dyn DataSource>, name: &str) -> Self {
        let mut metadata = inner.metadata().clone();
        metadata.display_name = name.to_string();
        metadata.backend_kind = BackendKind::RawImage;
        metadata.origin_path = None;
        metadata.size = inner.len();
        Self { inner, metadata }
    }
}

impl DataSource for FileAsImage {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

/// The files of a volume as a namespace the virtual disk readers can name by path
/// ([`crate::datasource::vfs`]): a disk found in a volume is read in place, its
/// parents, its extents and its descriptors found beside it by name, **nothing
/// copied**.
pub struct VolumeNamespace {
    fs: Arc<dyn super::FileSystem>,
}

impl VolumeNamespace {
    pub fn new(fs: Arc<dyn super::FileSystem>) -> Self {
        Self { fs }
    }

    /// The entry named `name` of the folder `dir`, case aside (the volume's own rule
    /// is the file system's: a hypervisor's names are matched as Windows matches).
    fn entry(&self, dir: &str, name: &str) -> Option<super::DirEntry> {
        self.fs
            .read_dir(dir)
            .ok()?
            .into_iter()
            .find(|e| e.name.eq_ignore_ascii_case(name))
    }
}

impl crate::datasource::vfs::Namespace for VolumeNamespace {
    fn open(&self, path: &str) -> Option<Arc<dyn DataSource>> {
        let (dir, name) = path.rsplit_once('/')?;
        let entry = self.entry(if dir.is_empty() { "/" } else { dir }, name)?;
        if entry.is_dir {
            return None;
        }
        let file = self.fs.open_entry(path, Some(&entry.address)).ok()?;
        Some(Arc::from(file))
    }

    fn is_file(&self, path: &str) -> bool {
        path.rsplit_once('/')
            .and_then(|(dir, name)| self.entry(if dir.is_empty() { "/" } else { dir }, name))
            .is_some_and(|e| !e.is_dir)
    }

    fn list(&self, path: &str) -> Option<Vec<String>> {
        Some(
            self.fs
                .read_dir(path)
                .ok()?
                .into_iter()
                .map(|e| e.name)
                .filter(|n| n != "." && n != "..")
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    fn source(bytes: Vec<u8>) -> Arc<dyn DataSource> {
        Arc::new(BytesSource::new(bytes))
    }

    /// The whole chain: a real file system (a folder of the host standing for a
    /// volume), a differencing disk and its parent beside it, read through the
    /// namespace of the volume -- the same bytes as through the host's paths, and the
    /// volume's folder holds only what it had (nothing copied into it).
    #[test]
    fn a_virtual_disk_of_a_volume_is_read_in_place() {
        use std::io::Read;
        let dir = tempfile::tempdir().unwrap();
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/vdisk");
        std::fs::create_dir_all(dir.path().join("Users/ann/VMs")).unwrap();
        for name in ["vmdk-child.vmdk", "vmdk-sparse.vmdk"] {
            let gz = std::fs::File::open(base.join(format!("{name}.gz"))).unwrap();
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(gz)
                .read_to_end(&mut out)
                .unwrap();
            std::fs::write(dir.path().join("Users/ann/VMs").join(name), out).unwrap();
        }
        let fs: Arc<dyn super::super::FileSystem> =
            Arc::new(crate::filesystem::host::HostFolderFs::open(dir.path()).unwrap());
        let prefix = crate::datasource::vfs::register(Arc::new(VolumeNamespace::new(fs)));
        // A file's name is matched case aside, its folder's by the volume's own rule.
        let through = std::path::Path::new(&prefix).join("Users/ann/VMs/VMDK-CHILD.vmdk");
        let host = dir.path().join("Users/ann/VMs/vmdk-child.vmdk");
        let in_place = vdisk::open(&through).unwrap().expect("a virtual disk");
        let on_host = vdisk::open(&host).unwrap().unwrap();
        assert_eq!(in_place.len(), on_host.len());
        assert_eq!(
            in_place.read_range(0..1 << 20).unwrap(),
            on_host.read_range(0..1 << 20).unwrap()
        );
        assert_eq!(
            std::fs::read_dir(dir.path().join("Users/ann/VMs"))
                .unwrap()
                .count(),
            2
        );
    }

    #[test]
    fn a_file_is_told_by_its_content() {
        // A LiME header: a memory.
        let mut lime = vec![0u8; 4096];
        lime[..4].copy_from_slice(b"EMiL");
        lime[4] = 1;
        lime[16] = 0xff;
        lime[17] = 0x0f;
        assert!(matches!(detect(&source(lime)), Detected::Memory(_)));
        // A VHD (dynamic: the footer is also at the start).
        let mut vhd = vec![0u8; 4096];
        vhd[..8].copy_from_slice(b"conectix");
        assert_eq!(
            detect(&source(vhd)),
            Detected::VirtualDisk("VHD".to_string())
        );
        // A ZIP.
        let mut zip = vec![0u8; 100];
        zip[..4].copy_from_slice(b"PK\x03\x04");
        assert_eq!(detect(&source(zip)), Detected::Archive);
        // Nothing: the examiner says.
        let unknown = detect(&source(vec![0x5au8; 100_000]));
        assert_eq!(unknown, Detected::Unknown);
        assert_eq!(unknown.kind(), None);
        assert_eq!(Detected::Archive.kind(), Some("archive"));
        // A file read as a disk reads what it holds.
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let image = FileAsImage::new(source(data.clone()), "disk.img");
        assert_eq!(image.read_range(10..14).unwrap(), data[10..14].to_vec());
        assert_eq!(image.metadata().backend_kind, BackendKind::RawImage);
        // Never a panic, whatever the bytes.
        for fill in [0u8, 0xff, 0x55] {
            let _ = detect(&source(vec![fill; 70_000]));
        }
    }
}
