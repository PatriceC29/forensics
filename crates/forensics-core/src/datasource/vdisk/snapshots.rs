//! A virtual machine's **snapshots**, as states of its disk the examiner
//! can open beside the one added (each a disk of its own: partitions, file
//! systems, treatments):
//!
//! - **Earlier states** -- the disks below the added one in its chain. A
//!   snapshot freezes the disk then current and continues in a new child
//!   (VMware `-000001.vmdk`, Hyper-V `.avhdx`, VirtualBox `Snapshots/
//!   {uuid}.vdi`, a QCOW2 overlay), so each parent read on its own is the
//!   machine's disk when that snapshot was taken.
//! - **Later states** -- disks found beside it (its folder, `Snapshots/`,
//!   the folder above) whose chain contains it: the added file was a base
//!   or an intermediate snapshot, the machine went on (several branches
//!   are possible, each listed).
//! - **Internal snapshots** -- QCOW2 keeps them inside the file.
//!
//! A state's key is stable and relative (`file:<path from the image's
//! folder>`, `qcow2:<snapshot id>`), so it still opens after the evidence
//! folder moved. Names come from VMware's snapshot list (`.vmsd`: the name
//! and date of the snapshot that froze each disk) or QCOW2's own table;
//! otherwise the file's name says it.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use super::{detect, open, open_format, qcow2, unsupported, Format, VirtualDisk};
use crate::datasource::{downcast_source, DataSource};
use crate::error::ForensicsError;

/// Files looked at, at most, for later states.
const MAX_CANDIDATES: usize = 512;

/// One state of a virtual disk other than the one opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskSnapshot {
    /// What [`open_snapshot`] takes (stable, relative to the image).
    pub key: String,
    /// The snapshot's name, else the disk file's.
    pub name: String,
    /// When it was taken (UTC, `YYYY-MM-DD HH:MM:SS`), when recorded.
    pub created: Option<String>,
    pub kind: SnapshotKind,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotKind {
    /// A disk below the opened one in its chain.
    Earlier,
    /// A disk whose chain contains the opened one.
    Later,
    /// Kept inside the image file (QCOW2).
    Internal,
}

impl SnapshotKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SnapshotKind::Earlier => "earlier",
            SnapshotKind::Later => "later",
            SnapshotKind::Internal => "internal",
        }
    }
}

/// The other states of the virtual disk at `path` (none when it isn't
/// one): earlier first (oldest first), then internal, then later ones.
pub fn snapshots(path: &Path) -> Result<Vec<DiskSnapshot>, ForensicsError> {
    let Some(disk) = open(path)? else {
        return Ok(Vec::new());
    };
    let me = canonical(path);
    let names = vmware_names(path);
    let named = |p: &Path| -> (String, Option<String>) {
        let file = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        match names.get(&file.to_lowercase()) {
            Some((name, date)) => (format!("{name} ({file})"), date.clone()),
            None => (file, None),
        }
    };
    let mut out = Vec::new();
    let mut seen = vec![me.clone()];
    // Earlier: the chain below, oldest first.
    let mut chain = chain_of(&disk);
    chain.reverse();
    for (p, size) in chain {
        let c = canonical(&p);
        if seen.contains(&c) {
            continue;
        }
        seen.push(c);
        let (name, created) = named(&p);
        out.push(DiskSnapshot {
            key: format!("file:{}", relative(path, &p)),
            name,
            created,
            kind: SnapshotKind::Earlier,
            size,
        });
    }
    if detect(path)? == Some(Format::Qcow2) {
        for s in qcow2::internal_snapshots(path)? {
            out.push(DiskSnapshot {
                key: format!("qcow2:{}", s.id),
                name: if s.name.is_empty() {
                    s.id.clone()
                } else {
                    s.name
                },
                created: s.date,
                kind: SnapshotKind::Internal,
                size: s.size,
            });
        }
    }
    // Later: disks nearby whose chain holds this one.
    let mut later = Vec::new();
    for candidate in candidates(path) {
        let c = canonical(&candidate);
        if seen.contains(&c) {
            continue;
        }
        let Ok(Some(other)) = open(&candidate) else {
            continue;
        };
        let other_chain = chain_of(&other);
        if let Some(depth) = other_chain.iter().position(|(p, _)| canonical(p) == me) {
            seen.push(c);
            let (name, created) = named(&candidate);
            later.push((
                depth,
                DiskSnapshot {
                    key: format!("file:{}", relative(path, &candidate)),
                    name,
                    created,
                    kind: SnapshotKind::Later,
                    size: other.len(),
                },
            ));
        }
    }
    later.sort_by(|a, b| (a.0, &a.1.name).cmp(&(b.0, &b.1.name)));
    out.extend(later.into_iter().map(|(_, s)| s));
    Ok(out)
}

/// The state `key` (from [`snapshots`]) of the virtual disk at `path`.
pub fn open_snapshot(path: &Path, key: &str) -> Result<VirtualDisk, ForensicsError> {
    if let Some(id) = key.strip_prefix("qcow2:") {
        return qcow2::open_snapshot(path, id);
    }
    let rel = key
        .strip_prefix("file:")
        .ok_or_else(|| unsupported(format!("snapshot inconnu : {key}")))?;
    let mut target = path.parent().unwrap_or(Path::new(".")).to_path_buf();
    for part in rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                target.pop();
            }
            p => target.push(p),
        }
    }
    let format = detect(&target)?
        .ok_or_else(|| unsupported(format!("snapshot introuvable : {}", target.display())))?;
    open_format(&target, format, 0)
}

/// `(path, size)` of every disk below `disk` in its chain, nearest first.
fn chain_of(disk: &VirtualDisk) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    let mut next = disk.parent.clone();
    while let Some(parent) = next {
        if let Some(p) = &parent.metadata().origin_path {
            out.push((p.clone(), parent.len()));
        }
        next = downcast_source::<VirtualDisk>(parent.as_ref()).and_then(|d| d.parent.clone());
        if out.len() > super::MAX_CHAIN {
            break;
        }
    }
    out
}

/// The files that may be later states of `path`: in its folder, its
/// `Snapshots/`, the folder above and that one's `Snapshots/`.
fn candidates(path: &Path) -> Vec<PathBuf> {
    const EXTENSIONS: [&str; 9] = [
        "vhd", "vhdx", "avhd", "avhdx", "vmdk", "vdi", "qcow2", "qcow", "img",
    ];
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut dirs = vec![dir.to_path_buf(), dir.join("Snapshots")];
    if let Some(up) = dir.parent() {
        dirs.push(up.to_path_buf());
        dirs.push(up.join("Snapshots"));
    }
    let mut out = Vec::new();
    for d in dirs {
        let Ok(entries) = super::super::vfs::read_dir(&d) else {
            continue;
        };
        for p in entries {
            let known = p.extension().is_some_and(|x| {
                EXTENSIONS
                    .iter()
                    .any(|k| x.to_string_lossy().eq_ignore_ascii_case(k))
            });
            if known && super::super::vfs::is_file(&p) && !out.contains(&p) {
                out.push(p);
                if out.len() >= MAX_CANDIDATES {
                    return out;
                }
            }
        }
    }
    out.sort();
    out
}

fn canonical(p: &Path) -> PathBuf {
    super::super::vfs::canonical(p)
}

/// `to` relative to `from`'s folder, `/`-separated (`../x.vmdk`).
fn relative(from: &Path, to: &Path) -> String {
    let base = canonical(from.parent().unwrap_or(Path::new(".")));
    let to = canonical(to);
    let a: Vec<Component> = base.components().collect();
    let b: Vec<Component> = to.components().collect();
    let common = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let mut parts: Vec<String> = vec!["..".into(); a.len() - common];
    parts.extend(
        b[common..]
            .iter()
            .map(|c| c.as_os_str().to_string_lossy().into_owned()),
    );
    parts.join("/")
}

/// The names the hypervisor's own files give the disks' snapshots: VMware's
/// `.vmsd` and VirtualBox's `.vbox`, beside the disk or in the folder above.
/// Keyed by the disk file's name, lowercased.
fn vmware_names(path: &Path) -> BTreeMap<String, (String, Option<String>)> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut out = BTreeMap::new();
    for d in [Some(dir), dir.parent()].into_iter().flatten() {
        let Ok(entries) = super::super::vfs::read_dir(d) else {
            continue;
        };
        for p in entries {
            let ext = p
                .extension()
                .map(|x| x.to_string_lossy().to_ascii_lowercase());
            match ext.as_deref() {
                Some("vmsd") => {
                    if let Ok(bytes) = super::super::vfs::read(&p, MAX_VBOX as u64) {
                        out.extend(parse_vmsd(&String::from_utf8_lossy(&bytes)));
                    }
                }
                // A machine's file: read at most this far (a `.vbox` is a few
                // kilobytes; a huge file named so is not one).
                Some("vbox") => {
                    if let Ok(bytes) = super::super::vfs::read(&p, MAX_VBOX as u64) {
                        out.extend(parse_vbox(&bytes));
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// A `.vbox` read at most this large.
const MAX_VBOX: usize = 8 * 1024 * 1024;
/// Elements nested at most this deep in a `.vbox`.
const MAX_VBOX_DEPTH: usize = 256;

/// A VirtualBox machine file (`.vbox`): the disk each snapshot froze -> the
/// snapshot's name and date. A snapshot's `Hardware` lists the images
/// attached when it was taken (`<Image uuid=...>`); the media registry says
/// which file each image is (`<HardDisk uuid=... location=...>`, nested as
/// the differencing chain is).
fn parse_vbox(xml: &[u8]) -> BTreeMap<String, (String, Option<String>)> {
    use quick_xml::events::{BytesStart, Event};
    fn attr(e: &BytesStart, name: &[u8]) -> Option<String> {
        e.attributes()
            .flatten()
            .find(|a| a.key.local_name().as_ref() == name)
            // `&amp;` and the like decoded.
            .map(|a| {
                a.normalized_value(quick_xml::XmlVersion::default())
                    .map(|v| v.into_owned())
                    .unwrap_or_else(|_| String::from_utf8_lossy(&a.value).into_owned())
            })
    }
    // `{uuid}` as written, braces off, lowercased.
    let id = |s: String| s.trim_matches(['{', '}']).to_ascii_lowercase();
    let mut reader = quick_xml::Reader::from_reader(xml);
    let mut buf = Vec::new();
    let mut depth = 0usize;
    let mut locations: BTreeMap<String, String> = BTreeMap::new();
    // The snapshots open now (innermost last): (name, date).
    let mut open: Vec<(String, Option<String>)> = Vec::new();
    // Each element opened: whether it was a snapshot.
    let mut stack: Vec<bool> = Vec::new();
    let mut frozen: Vec<(String, (String, Option<String>))> = Vec::new();
    loop {
        let event = match reader.read_event_into(&mut buf) {
            Ok(Event::Eof) | Err(_) => break,
            Ok(ev) => ev,
        };
        let (start, empty) = match &event {
            Event::Start(e) => (Some(e), false),
            Event::Empty(e) => (Some(e), true),
            _ => (None, false),
        };
        if let Some(e) = start {
            match e.local_name().as_ref() {
                b"HardDisk" => {
                    if let (Some(uuid), Some(location)) = (attr(e, b"uuid"), attr(e, b"location")) {
                        locations.insert(id(uuid), location);
                    }
                }
                b"Image" => {
                    if let (Some(uuid), Some(snapshot)) = (attr(e, b"uuid"), open.last()) {
                        frozen.push((id(uuid), snapshot.clone()));
                    }
                }
                _ => {}
            }
        }
        match event {
            Event::Start(e) => {
                depth += 1;
                if depth > MAX_VBOX_DEPTH {
                    break;
                }
                let snapshot = e.local_name().as_ref() == b"Snapshot";
                if snapshot {
                    let date = attr(&e, b"timeStamp").map(|t| {
                        t.chars()
                            .take(19)
                            .map(|c| if c == 'T' { ' ' } else { c })
                            .collect::<String>()
                    });
                    open.push((attr(&e, b"name").unwrap_or_default(), date));
                }
                stack.push(snapshot);
            }
            Event::End(_) => {
                depth = depth.saturating_sub(1);
                if stack.pop() == Some(true) {
                    open.pop();
                }
            }
            _ => {}
        }
        let _ = empty;
        buf.clear();
    }
    let mut out = BTreeMap::new();
    for (uuid, snapshot) in frozen {
        let Some(location) = locations.get(&uuid) else {
            continue;
        };
        let file = location
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(location)
            .to_lowercase();
        // The oldest snapshot naming a disk keeps it.
        out.entry(file).or_insert(snapshot);
    }
    out
}

/// A `.vmsd`'s disk file names (lowercased) -> (snapshot name, date).
fn parse_vmsd(text: &str) -> BTreeMap<String, (String, Option<String>)> {
    let mut keys: BTreeMap<String, String> = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            keys.insert(
                k.trim().to_ascii_lowercase(),
                v.trim().trim_matches('"').to_string(),
            );
        }
    }
    let mut out = BTreeMap::new();
    for (k, file) in &keys {
        // snapshotN.diskM.filename
        let parts: Vec<&str> = k.split('.').collect();
        if parts.len() != 3 || !parts[0].starts_with("snapshot") || parts[2] != "filename" {
            continue;
        }
        let snap = parts[0];
        let Some(name) = keys.get(&format!("{snap}.displayname")) else {
            continue;
        };
        let high = keys
            .get(&format!("{snap}.createtimehigh"))
            .and_then(|v| v.parse::<i64>().ok());
        let low = keys
            .get(&format!("{snap}.createtimelow"))
            .and_then(|v| v.parse::<i64>().ok());
        let date = match (high, low) {
            (Some(h), Some(l)) => {
                let micros = (h << 32) | (l as u32 as i64);
                crate::dates::text(micros.div_euclid(1_000_000))
            }
            _ => None,
        };
        let file = Path::new(file)
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        out.insert(file, (name.clone(), date));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmsd_names_the_disks_snapshots_froze() {
        let text = r#".encoding = "UTF-8"
snapshot.lastUID = "2"
snapshot0.uid = "1"
snapshot0.filename = "vm-Snapshot1.vmsn"
snapshot0.displayName = "Avant mise à jour"
snapshot0.createTimeHigh = "395812"
snapshot0.createTimeLow = "404635648"
snapshot0.numDisks = "1"
snapshot0.disk0.fileName = "vm.vmdk"
snapshot0.disk0.node = "scsi0:0"
"#;
        let names = parse_vmsd(text);
        let (name, date) = &names["vm.vmdk"];
        assert_eq!(name, "Avant mise à jour");
        // The two halves of 1 700 000 000 000 000 microseconds.
        assert_eq!(date.as_deref(), Some("2023-11-14 22:13:20"));
    }

    #[test]
    fn vbox_names_the_disks_snapshots_froze() {
        let xml = r#"<?xml version="1.0"?>
<VirtualBox xmlns="http://www.virtualbox.org/" version="1.19-windows">
  <Machine uuid="{m}" name="Win10" currentSnapshot="{s2}">
    <MediaRegistry>
      <HardDisks>
        <HardDisk uuid="{base}" location="Win10.vdi" format="VDI" type="Normal">
          <HardDisk uuid="{d1}" location="Snapshots/{d1}.vdi" format="VDI">
            <HardDisk uuid="{d2}" location="C:\VMs\Win10\Snapshots\{D2}.vdi" format="VDI"/>
          </HardDisk>
        </HardDisk>
      </HardDisks>
    </MediaRegistry>
    <Snapshot uuid="{s1}" name="Avant mise &amp; jour" timeStamp="2024-03-01T10:20:30Z">
      <Hardware><StorageControllers><StorageController name="SATA">
        <AttachedDevice type="HardDisk" port="0"><Image uuid="{base}"/></AttachedDevice>
      </StorageController></StorageControllers></Hardware>
      <Snapshots>
        <Snapshot uuid="{s2}" name="Après" timeStamp="2024-03-05T08:00:00.123456000Z">
          <Hardware><StorageControllers><StorageController name="SATA">
            <AttachedDevice type="HardDisk" port="0"><Image uuid="{d1}"/></AttachedDevice>
          </StorageController></StorageControllers></Hardware>
        </Snapshot>
      </Snapshots>
    </Snapshot>
    <Hardware><StorageControllers><StorageController name="SATA">
      <AttachedDevice type="HardDisk" port="0"><Image uuid="{d2}"/></AttachedDevice>
    </StorageController></StorageControllers></Hardware>
  </Machine>
</VirtualBox>"#;
        let xml = xml.as_bytes();
        let names = parse_vbox(xml);
        // The disk each snapshot froze; the machine's own (current) disk none.
        assert_eq!(
            names["win10.vdi"],
            (
                "Avant mise & jour".to_string(),
                Some("2024-03-01 10:20:30".to_string())
            )
        );
        assert_eq!(
            names["{d1}.vdi"],
            ("Après".to_string(), Some("2024-03-05 08:00:00".to_string()))
        );
        assert_eq!(names.len(), 2, "{names:?}");
        // Damage and nonsense are harmless.
        for cut in [0, 10, 200, xml.len() / 2] {
            let _ = parse_vbox(&xml[..cut]);
        }
        assert!(parse_vbox(b"not xml at all").is_empty());
    }

    #[test]
    fn relative_paths_climb_folders() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("vm/Snapshots")).unwrap();
        std::fs::write(dir.path().join("vm/base.vdi"), b"x").unwrap();
        std::fs::write(dir.path().join("vm/Snapshots/s.vdi"), b"x").unwrap();
        assert_eq!(
            relative(
                &dir.path().join("vm/Snapshots/s.vdi"),
                &dir.path().join("vm/base.vdi")
            ),
            "../base.vdi"
        );
        assert_eq!(
            relative(
                &dir.path().join("vm/base.vdi"),
                &dir.path().join("vm/Snapshots/s.vdi")
            ),
            "Snapshots/s.vdi"
        );
    }
}
