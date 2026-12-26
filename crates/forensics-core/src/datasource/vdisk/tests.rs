//! Every format and sub-format, made by `qemu-img`/`qemu-io` from one raw
//! disk (`testdata/vdisk/`, a random-and-repeated pattern at uneven
//! offsets of a 6 MiB + 1.5 KiB disk), read whole and compared with the MD5
//! of `qemu-img convert -O raw` of the same file. The children were written
//! to with `qemu-io` (data, and a zero write) over their parent.

use std::io::Read;
use std::path::Path;

use super::*;

/// `(file to open, every file of the set, MD5 of the disk, its size)`.
const CASES: &[(&str, &[&str], &str, u64)] = &[
    // qemu exposes a fixed VHD's footer as the disk's last 512 bytes
    // (its MD5 is dcbb84c8...); the disk is the footer's own size.
    ("vhd-fixed.vhd", &[], REF, REF_LEN),
    ("vhd-dynamic.vhd", &[], REF, REF_LEN),
    ("vhdx-dynamic.vhdx", &[], REF, REF_LEN),
    ("vhdx-fixed.vhdx", &[], REF, REF_LEN),
    ("vmdk-sparse.vmdk", &[], REF, REF_LEN),
    ("vmdk-flat.vmdk", &["vmdk-flat-flat.vmdk"], REF, REF_LEN),
    ("vmdk-split.vmdk", &["vmdk-split-s001.vmdk"], REF, REF_LEN),
    ("vmdk-stream.vmdk", &[], REF, REF_LEN),
    ("vdi-dynamic.vdi", &[], REF, REF_LEN),
    ("vdi-static.vdi", &[], REF, REF_LEN),
    ("qcow2-v2.qcow2", &[], REF, REF_LEN),
    ("qcow2-v3.qcow2", &[], REF, REF_LEN),
    ("qcow2-deflate.qcow2", &[], REF, REF_LEN),
    ("qcow2-zstd.qcow2", &[], REF, REF_LEN),
    (
        "vmdk-child.vmdk",
        &["vmdk-sparse.vmdk"],
        "d4d397b3a74fc3d20569d9ff6841289a",
        REF_LEN,
    ),
    (
        "qcow2-child.qcow2",
        &["qcow2-v3.qcow2"],
        "69b534aeb9676ae698ecbe792485ff6b",
        REF_LEN,
    ),
    (
        "qcow2-on-vmdk.qcow2",
        &["vmdk-split.vmdk", "vmdk-split-s001.vmdk"],
        "c4a33be5cd43c8b5ef3ee6e4cf380483",
        REF_LEN,
    ),
    (
        "qcow2-snap.qcow2",
        &[],
        "d4a556210d39c7a07c1a85b3bd84a1fc",
        REF_LEN,
    ),
];

const REF: &str = "bf11c6869d710d3be5a46b1d9c6037bc";
const REF_LEN: u64 = 6292992;

/// `names` decompressed from `testdata/vdisk` into `dir`.
fn unpack(dir: &Path, names: &[&str]) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/vdisk");
    for name in names {
        let gz = std::fs::File::open(base.join(format!("{name}.gz"))).unwrap();
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(gz)
            .read_to_end(&mut out)
            .unwrap();
        std::fs::write(dir.join(name), out).unwrap();
    }
}

fn md5_of(disk: &dyn DataSource, chunk: usize) -> String {
    let md5 = crate::hash::algorithm("MD5").unwrap();
    let mut h = md5.new_hasher();
    let mut buf = vec![0u8; chunk];
    let mut at = 0;
    while at < disk.len() {
        let n = disk.read_at(at, &mut buf).unwrap();
        assert!(n > 0, "read stopped at {at}");
        h.update(&buf[..n]);
        at += n as u64;
    }
    h.finalize_hex()
}

#[test]
fn every_format_reads_as_qemu_does() {
    for &(name, others, md5, size) in CASES {
        let dir = tempfile::tempdir().unwrap();
        unpack(dir.path(), &[name]);
        unpack(dir.path(), others);
        let disk = open(&dir.path().join(name))
            .unwrap_or_else(|e| panic!("{name}: {e}"))
            .unwrap_or_else(|| panic!("{name}: not recognized"));
        assert_eq!(disk.len(), size, "{name}: size");
        // Odd-sized reads cross every block, grain and cluster boundary.
        assert_eq!(md5_of(&disk, 1 << 20), md5, "{name}");
        assert_eq!(md5_of(&disk, 4093), md5, "{name} (small reads)");
    }
}

/// A volume of files by name, for the paths a volume's files are given
/// (`datasource::vfs`).
struct Volume(std::collections::BTreeMap<String, Vec<u8>>);

impl crate::datasource::vfs::Namespace for Volume {
    fn open(&self, path: &str) -> Option<Arc<dyn DataSource>> {
        self.0.get(path).map(|b| {
            Arc::new(crate::datasource::memory::BytesSource::new(b.clone())) as Arc<dyn DataSource>
        })
    }
    fn is_file(&self, path: &str) -> bool {
        self.0.contains_key(path)
    }
    fn list(&self, path: &str) -> Option<Vec<String>> {
        let prefix = format!("{}/", path.trim_end_matches('/'));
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

/// **A virtual disk found inside a volume is read in place, never copied**: every
/// format -- with its parents, its extents, its backing files, found beside it by
/// name -- gives the same disk through the paths of a volume as through the host's.
#[test]
fn every_format_reads_the_same_through_a_volumes_paths() {
    for &(name, others, md5, size) in CASES {
        let dir = tempfile::tempdir().unwrap();
        unpack(dir.path(), &[name]);
        unpack(dir.path(), others);
        // The files, in a folder of a volume with other files around them.
        let mut files = std::collections::BTreeMap::new();
        files.insert("/notes.txt".to_string(), b"unrelated".to_vec());
        for f in std::iter::once(&name).chain(others.iter()) {
            files.insert(
                format!("/VMs/{f}"),
                std::fs::read(dir.path().join(f)).unwrap(),
            );
        }
        let prefix = crate::datasource::vfs::register(Arc::new(Volume(files)));
        let path = Path::new(&prefix).join("VMs").join(name);
        assert!(detect(&path).unwrap().is_some(), "{name}: detected");
        let disk = open(&path)
            .unwrap_or_else(|e| panic!("{name}: {e}"))
            .unwrap_or_else(|| panic!("{name}: not recognized"));
        assert_eq!(disk.len(), size, "{name}: size");
        assert_eq!(md5_of(&disk, 1 << 20), md5, "{name} (through a volume)");
    }
}

/// A differencing disk whose parent isn't where it says is refused, and
/// so is a parent that isn't the one it recorded.
#[test]
fn a_missing_or_wrong_parent_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    unpack(dir.path(), &["vmdk-child.vmdk"]);
    let err = open(&dir.path().join("vmdk-child.vmdk"))
        .err()
        .expect("refused");
    assert!(err.to_string().contains("introuvable"), "{err}");
    // Another disk under the parent's name: its CID differs.
    unpack(dir.path(), &["vmdk-stream.vmdk"]);
    std::fs::rename(
        dir.path().join("vmdk-stream.vmdk"),
        dir.path().join("vmdk-sparse.vmdk"),
    )
    .unwrap();
    let err = open(&dir.path().join("vmdk-child.vmdk"))
        .err()
        .expect("refused");
    assert!(err.to_string().contains("identité"), "{err}");
}

/// A QCOW2 child names a plain file elsewhere on the examiner's machine as
/// its backing: refused (QCOW2 records no identity to check it by). The same
/// plain file beside the child is taken.
#[test]
fn a_qcow2_backing_that_is_a_plain_file_is_only_taken_beside_the_child() {
    let child_dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    unpack(child_dir.path(), &["qcow2-child.qcow2"]);
    let raw = vec![0x5Au8; 6 * 1024 * 1024 + 1536];
    std::fs::write(elsewhere.path().join("base.raw"), &raw).unwrap();
    std::fs::write(child_dir.path().join("base.raw"), &raw).unwrap();
    let child = child_dir.path().join("qcow2-child.qcow2");
    // Points the backing name at `name`, written at the end of the file.
    let point = |name: &str| {
        let mut d = std::fs::read(&child).unwrap();
        let at = d.len() as u64;
        d.extend(name.as_bytes());
        d[8..16].copy_from_slice(&at.to_be_bytes());
        d[16..20].copy_from_slice(&(name.len() as u32).to_be_bytes());
        std::fs::write(&child, d).unwrap();
    };
    point(&elsewhere.path().join("base.raw").to_string_lossy());
    // The absolute path is tried, refused (plain, not beside); then the name
    // beside the child, which exists: taken.
    assert!(open(&child).is_ok());
    std::fs::remove_file(child_dir.path().join("base.raw")).unwrap();
    let err = open(&child).err().expect("refused");
    assert!(err.to_string().contains("introuvable"), "{err}");
}

#[test]
fn content_not_names_decides() {
    let dir = tempfile::tempdir().unwrap();
    unpack(dir.path(), &["qcow2-v3.qcow2", "vhd-fixed.vhd"]);
    std::fs::rename(
        dir.path().join("qcow2-v3.qcow2"),
        dir.path().join("disk.img"),
    )
    .unwrap();
    std::fs::rename(
        dir.path().join("vhd-fixed.vhd"),
        dir.path().join("disk.raw"),
    )
    .unwrap();
    assert_eq!(
        detect(&dir.path().join("disk.img")).unwrap(),
        Some(Format::Qcow2)
    );
    assert_eq!(
        detect(&dir.path().join("disk.raw")).unwrap(),
        Some(Format::Vhd)
    );
    std::fs::write(dir.path().join("plain.dd"), vec![0u8; 4096]).unwrap();
    assert_eq!(detect(&dir.path().join("plain.dd")).unwrap(), None);
}

/// Damaged images: cut anywhere or with bytes flipped, they open or refuse,
/// read or fail -- never panic or allocate without bound.
#[test]
fn damaged_images_never_panic() {
    let dir = tempfile::tempdir().unwrap();
    let names = [
        "vhd-dynamic.vhd",
        "vhdx-dynamic.vhdx",
        "vmdk-sparse.vmdk",
        "vmdk-stream.vmdk",
        "vdi-dynamic.vdi",
        "qcow2-deflate.qcow2",
    ];
    unpack(dir.path(), &names);
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for name in names {
        let original = std::fs::read(dir.path().join(name)).unwrap();
        for round in 0..24 {
            let mut bytes = original.clone();
            if round % 3 == 0 {
                bytes.truncate((next() % bytes.len() as u64) as usize);
            } else {
                // Flips in the first 1 MiB, where every table lives.
                for _ in 0..8 {
                    let at = (next() % bytes.len().min(1 << 20) as u64) as usize;
                    bytes[at] ^= (next() as u8) | 1;
                }
            }
            let path = dir.path().join(format!("damaged-{name}"));
            std::fs::write(&path, &bytes).unwrap();
            if let Ok(Some(disk)) = open(&path) {
                let mut buf = vec![0u8; 1 << 16];
                let mut at = 0;
                while at < disk.len().min(8 << 20) {
                    match disk.read_at(at, &mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => at += n as u64,
                    }
                }
            }
        }
    }
}

#[test]
fn parent_paths_are_looked_for_relative_first() {
    let child = Path::new("/evidence/vm/Snapshots/child.avhdx");
    let found = parent_candidates(
        child,
        &[
            "..\\base.vhdx".to_string(),
            "C:\\Hyper-V\\VM\\base.vhdx".to_string(),
        ],
    );
    assert_eq!(found[0], Path::new("/evidence/vm/base.vhdx"));
    assert!(found.contains(&Path::new("/evidence/vm/Snapshots/base.vhdx").to_path_buf()));
    // Never the recorded absolute path, nor a share: only the name beside.
    assert!(!found
        .iter()
        .any(|p| p.to_string_lossy().contains("Hyper-V")));
    let shared = parent_candidates(child, &["\\\\server\\vms\\base.vhdx".to_string()]);
    assert_eq!(shared, [Path::new("/evidence/vm/Snapshots/base.vhdx")]);
}

/// A VMDK's extents are files of its own folder: no `..`, no absolute path
/// (`/etc/passwd` would join the disk). A `..` never leaves the volume a
/// child is in.
#[test]
fn extents_stay_in_their_folder_and_parents_in_their_volume() {
    let vmdk = Path::new("/evidence/vm/disk.vmdk");
    let found = candidates_within(
        vmdk,
        &[
            "../../secret.bin".to_string(),
            "/etc/passwd".to_string(),
            "disk-flat.vmdk".to_string(),
        ],
        false,
    );
    assert_eq!(
        found,
        [
            Path::new("/evidence/vm/secret.bin"),
            Path::new("/evidence/vm/passwd"),
            Path::new("/evidence/vm/disk-flat.vmdk")
        ]
    );
    let inside = Path::new("/__forensics_volume__/4/vm/child.vhdx");
    let found = parent_candidates(inside, &["../../../base.vhdx".to_string()]);
    assert_eq!(found, [Path::new("/__forensics_volume__/4/vm/base.vhdx")]);
}

/// Real images: `FORENSICS_VDISK_PROBE=<dir>` -- every disk in it opened,
/// its first partition mounted, its root listed and `change.txt` printed
/// (the Windows-made differencing VHD/VHDX checks: base and child).
#[test]
#[ignore]
fn vdisk_probe() {
    let Ok(dir) = std::env::var("FORENSICS_VDISK_PROBE") else {
        return;
    };
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    paths.sort();
    for path in paths {
        let Ok(Some(disk)) = open(&path) else {
            continue;
        };
        let disk: Arc<dyn DataSource> = Arc::new(disk);
        println!(
            "== {} ({} bytes) {:?}",
            path.display(),
            disk.len(),
            disk.metadata().platform_attributes
        );
        for snap in snapshots(&path).unwrap_or_default() {
            println!(
                "   snapshot {:?} {} {:?} key={}",
                snap.kind, snap.name, snap.created, snap.key
            );
        }
        let Some((scheme, parts)) = crate::partition::PartitionSchemeRegistry::with_defaults()
            .identify(disk.as_ref())
            .unwrap()
        else {
            println!("   no partition table");
            continue;
        };
        let Some(p) = parts.iter().find(|p| p.detected_filesystem.is_some()) else {
            continue;
        };
        println!("   {scheme}: {:?} at {}", p.detected_filesystem, p.start);
        let view: Arc<dyn DataSource> =
            Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
                disk.clone(),
                p.start,
                p.size,
                "p1".into(),
            ));
        let fs = crate::filesystem::FileSystemRegistry::with_defaults()
            .mount(view)
            .unwrap()
            .unwrap();
        let names: Vec<String> = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        println!("   / = {names:?}");
        if let Ok(f) = fs.open_file("/change.txt") {
            let text = f.read_range(0..f.len()).unwrap();
            println!(
                "   change.txt = {:?}",
                String::from_utf8_lossy(&text).trim()
            );
        }
    }
}

/// Differencing VHD and VHDX made by Windows itself (`diskpart`: a base
/// formatted NTFS with `base.txt` and `change.txt`, then a child where
/// `child.txt` was added and `change.txt` rewritten): each child reads
/// through its parent, found by its recorded relative path and checked by
/// identity.
#[test]
fn windows_differencing_disks_read_through_their_parent() {
    for ext in ["vhd", "vhdx"] {
        let dir = tempfile::tempdir().unwrap();
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/vdisk/windows");
        for name in [format!("base.{ext}"), format!("child.{ext}")] {
            let gz = std::fs::File::open(base.join(format!("{name}.gz"))).unwrap();
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(gz)
                .read_to_end(&mut out)
                .unwrap();
            std::fs::write(dir.path().join(&name), out).unwrap();
        }
        for (name, has_child, change) in [
            ("base", false, "version base"),
            ("child", true, "version enfant"),
        ] {
            let disk: Arc<dyn DataSource> = Arc::new(
                open(&dir.path().join(format!("{name}.{ext}")))
                    .unwrap()
                    .unwrap(),
            );
            let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
                .identify(disk.as_ref())
                .unwrap()
                .unwrap();
            let p = &parts[0];
            let view: Arc<dyn DataSource> =
                Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
                    disk.clone(),
                    p.start,
                    p.size,
                    "p1".into(),
                ));
            let fs = crate::filesystem::FileSystemRegistry::with_defaults()
                .mount(view)
                .unwrap()
                .unwrap();
            let names: Vec<String> = fs
                .read_dir("/")
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect();
            assert_eq!(
                names.contains(&"child.txt".to_string()),
                has_child,
                "{name}.{ext}"
            );
            let f = fs.open_file("/change.txt").unwrap();
            let text = f.read_range(0..f.len()).unwrap();
            assert_eq!(
                String::from_utf8_lossy(&text).trim(),
                change,
                "{name}.{ext}"
            );
        }
    }
}

/// Snapshots: QCOW2's internal one reads as the disk before the write made
/// after it; a VMDK snapshot chain lists its base as an earlier state and
/// the base lists the snapshot as a later one -- each opening as the disk
/// qemu reads for that file.
#[test]
fn snapshots_open_as_the_disk_they_froze() {
    let dir = tempfile::tempdir().unwrap();
    unpack(
        dir.path(),
        &["qcow2-snap.qcow2", "vmdk-sparse.vmdk", "vmdk-child.vmdk"],
    );

    let snap = dir.path().join("qcow2-snap.qcow2");
    let states = snapshots(&snap).unwrap();
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(
        (states[0].kind, states[0].name.as_str()),
        (SnapshotKind::Internal, "avant")
    );
    assert_eq!(
        md5_of(&open_snapshot(&snap, &states[0].key).unwrap(), 1 << 20),
        REF
    );

    let child = dir.path().join("vmdk-child.vmdk");
    let states = snapshots(&child).unwrap();
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].kind, SnapshotKind::Earlier);
    assert_eq!(states[0].key, "file:vmdk-sparse.vmdk");
    assert_eq!(
        md5_of(&open_snapshot(&child, &states[0].key).unwrap(), 1 << 20),
        REF
    );

    let base = dir.path().join("vmdk-sparse.vmdk");
    let states = snapshots(&base).unwrap();
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].kind, SnapshotKind::Later);
    assert_eq!(
        md5_of(&open_snapshot(&base, &states[0].key).unwrap(), 1 << 20),
        "d4d397b3a74fc3d20569d9ff6841289a"
    );
}

/// Hyper-V: the base VHDX finds its child (`.avhdx` or not) beside it.
#[test]
fn a_windows_base_lists_its_child() {
    let dir = tempfile::tempdir().unwrap();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/vdisk/windows");
    for name in ["base.vhdx", "child.vhdx"] {
        let gz = std::fs::File::open(src.join(format!("{name}.gz"))).unwrap();
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(gz)
            .read_to_end(&mut out)
            .unwrap();
        std::fs::write(dir.path().join(name), out).unwrap();
    }
    let states = snapshots(&dir.path().join("base.vhdx")).unwrap();
    assert_eq!(
        states
            .iter()
            .map(|s| (s.kind, s.key.as_str()))
            .collect::<Vec<_>>(),
        [(SnapshotKind::Later, "file:child.vhdx")]
    );
}

/// `FORENSICS_VDISK_MD5=<dir>`: the MD5 of every virtual disk in it, read
/// whole (to compare with `qemu-img convert -O raw`).
#[test]
#[ignore]
fn vdisk_md5() {
    let Ok(dir) = std::env::var("FORENSICS_VDISK_MD5") else {
        return;
    };
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    paths.sort();
    for path in paths {
        if let Ok(Some(disk)) = open(&path) {
            println!(
                "{} {} {}",
                path.display(),
                disk.len(),
                md5_of(&disk, 4 << 20)
            );
        }
    }
}

/// A VMDK split in 2 GB pieces (`twoGbMaxExtentSparse`, a 5 GiB disk in
/// three pieces made by qemu, its whole-disk MD5 checked in a release run:
/// `c70ccc066499ef04359817b65ec56d4a`): the data qemu-io wrote, inside a
/// piece and straddling each piece boundary, reads back; a piece opened on
/// its own is that piece, said so.
#[test]
fn a_split_vmdk_reads_across_its_pieces() {
    let dir = tempfile::tempdir().unwrap();
    let names = [
        "twoGbMaxExtentSparse.vmdk",
        "twoGbMaxExtentSparse-s001.vmdk",
        "twoGbMaxExtentSparse-s002.vmdk",
        "twoGbMaxExtentSparse-s003.vmdk",
    ];
    unpack(dir.path(), &names);
    let disk = open(&dir.path().join(names[0])).unwrap().unwrap();
    assert_eq!(disk.len(), 5 << 30);
    // (offset, length, byte) as written; zeros around each.
    for (at, len, byte) in [
        (1u64 << 20, 65536u64, 0x11u8),
        (2147450880, 65536, 0x22),
        (3 << 30, 131072, 0x33),
        (4294934528, 65536, 0x44),
        (5368643584, 65536, 0x55),
    ] {
        let data = disk.read_range(at - 512..at + len + 512).unwrap();
        let (before, rest) = data.split_at(512);
        let (body, after) = rest.split_at(len as usize);
        assert!(before.iter().all(|&b| b == 0), "before {at}");
        assert!(body.iter().all(|&b| b == byte), "at {at}");
        assert!(
            after.iter().all(|&b| b == 0) || at + len == 5 << 30,
            "after {at}"
        );
    }
    let piece = open(&dir.path().join(names[2])).unwrap().unwrap();
    assert_eq!(piece.len(), 2 << 30);
    assert!(piece.metadata().platform_attributes["format"].contains("découpé"));
}

#[test]
fn the_cache_keeps_the_most_recently_used_and_loads_each_entry_once() {
    let lru: super::Lru<u64> = super::Lru::new(2);
    let loads = std::cell::Cell::new(0);
    let get = |k: u64| {
        *lru.get(k, || {
            loads.set(loads.get() + 1);
            Ok(k * 10)
        })
        .unwrap()
    };
    assert_eq!(get(1), 10);
    assert_eq!(get(2), 20);
    assert_eq!(get(1), 10); // 1 is now the most recent
    assert_eq!(get(3), 30); // evicts 2, the least recent
    assert_eq!(loads.get(), 3);
    assert_eq!(get(1), 10);
    assert_eq!(loads.get(), 3);
    assert_eq!(get(2), 20); // was evicted: loaded again
    assert_eq!(loads.get(), 4);
}

/// A descriptor whose sector count overflows a byte count is an error, never
/// a panic (the core keeps overflow checks in release).
#[test]
fn a_vmdk_extent_too_large_to_count_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("huge.vmdk");
    std::fs::write(
        &path,
        "# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\n\
         createType=\"monolithicFlat\"\nRW 36028797018963968 ZERO\n",
    )
    .unwrap();
    assert!(open(&path).is_err());
}
