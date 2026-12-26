//! Cellebrite UFED extractions: `EvidenceCollection.ufdx` (XML) lists the extractions, each a `.ufd` (INI)
//! describing the device (IMEI, model, OS, sometimes its unlock code), the tool, the dumps (`[Dumps]`: a name for
//! each, `FileDump`, and its file, a ZIP beside the `.ufd`), the SHA-256 of its files and, for an iPhone's logical
//! extraction, the password UFED gave the backup it made (`[General] BackupPassword`).
//!
//! An iPhone's "Advanced Logical" dump holds an encrypted iTunes backup (`Backup Service/<UDID>/Snapshot`), the
//! device's `Media` folder read through AFC (`AFC Service`: DCIM, PhotoData...), the lockdown values and UFED's
//! log. [`Grafted`] rebuilds the phone from them: the backup's device tree, the AFC folder grafted at
//! `/private/var/mobile/Media` (where the phone keeps it), the rest under `/_UFED`.

use std::sync::Arc;

use super::{DirEntry, FileSystem, FsInfo, FsProperty, MetadataField, NameCompare};
use crate::datasource::DataSource;
use crate::error::ForensicsError;

fn err(m: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(m.into())
}

/// A `.ufd` file: its sections, keys and values in order.
#[derive(Debug, Default, Clone)]
pub struct Ufd {
    pub sections: Vec<(String, Vec<(String, String)>)>,
}

impl Ufd {
    pub fn parse(text: &str) -> Self {
        let mut out = Ufd::default();
        for line in text.trim_start_matches('\u{feff}').lines().map(str::trim) {
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                out.sections.push((name.to_string(), Vec::new()));
            } else if let (Some((k, v)), Some(s)) = (line.split_once('='), out.sections.last_mut())
            {
                s.1.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        out
    }

    /// The keys of `section` that have a value, in order.
    fn section<'a: 'b, 'b>(
        &'a self,
        section: &'b str,
    ) -> impl Iterator<Item = (&'a str, &'a str)> + 'b {
        self.sections
            .iter()
            .filter(move |(s, _)| s.eq_ignore_ascii_case(section))
            .flat_map(|(_, kv)| kv)
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.section(section)
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    }

    /// The files of the dumps, each once: a full file system's ZIP is named again as its keychain's.
    pub fn dumps(&self) -> Vec<&str> {
        let mut files = Vec::new();
        for (_, file) in self.section("Dumps") {
            if !files.contains(&file) {
                files.push(file);
            }
        }
        files
    }

    pub fn backup_password(&self) -> Option<&str> {
        self.get("General", "BackupPassword")
    }

    /// What the `.ufd` says of the device and the extraction, as volume properties.
    pub fn properties(&self) -> Vec<FsProperty> {
        let mut p = Vec::new();
        for (section, key, code) in [
            ("DeviceInfo", "Vendor", "ufedVendor"),
            ("DeviceInfo", "Model", "ufedModel"),
            ("DeviceInfo", "OS", "ufedOs"),
            ("DeviceInfo", "IMEI1", "ufedImei"),
            ("DeviceInfo", "IMEI2", "ufedImei"),
            ("General", "ExtractionType", "ufedExtraction"),
            ("General", "AcquisitionTool", "ufedTool"),
            ("General", "Version", "ufedVersion"),
            ("General", "Date", "ufedStart"),
            ("General", "EndTime", "ufedEnd"),
            ("General", "MachineName", "ufedMachine"),
            ("ExtractionStatus", "ExtractionStatus", "ufedStatus"),
        ] {
            if let Some(v) = self.get(section, key) {
                p.push(FsProperty::text(code, v));
            }
        }
        // `Passcode_0` (the only one seen), and any other numbered like it.
        for (key, code) in self.section("DeviceInfo") {
            if key.to_ascii_lowercase().starts_with("passcode_") {
                p.push(FsProperty::text(PASSCODE, code));
            }
        }
        p
    }
}

/// The volume property that gives the phone's unlock code, which joins the case's secrets
/// (`windows_artifacts::phone_keychain_secrets`).
pub const PASSCODE: &str = "ufedPasscode";

/// The `.ufd` paths an `EvidenceCollection.ufdx` lists (`<Extraction Path="...">`), relative to it.
pub fn ufdx_extractions(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<Extraction ") {
        rest = &rest[i + 12..];
        let tag = rest.split('>').next().unwrap_or("");
        if let Some(p) = tag
            .split("Path=\"")
            .nth(1)
            .and_then(|t| t.split('"').next())
        {
            out.push(p.replace("&amp;", "&").replace('\\', "/"));
        }
        if out.len() >= 1024 {
            break;
        }
    }
    out
}

/// A `.ufdx`, a `.ufd` or the ZIP read at most (the ZIP is never read here).
const MAX_DESCRIPTOR: u64 = 1 << 20;

/// One dump of an extraction: its file (a ZIP, beside its `.ufd`) and what the `.ufd` says.
pub struct Extraction {
    pub file: std::path::PathBuf,
    pub ufd: Ufd,
}

/// Whether `p` stays below the folder it is joined to (no `..`, no root, no drive).
fn stays_inside(p: &std::path::Path) -> bool {
    p.components().all(|c| {
        matches!(
            c,
            std::path::Component::Normal(_) | std::path::Component::CurDir
        )
    })
}

fn read_small(p: &std::path::Path) -> Result<String, ForensicsError> {
    use std::io::Read;
    let f = crate::datasource::file_source::open_readonly(p)
        .map_err(|e| err(format!("{}: {e}", p.display())))?;
    let mut buf = Vec::new();
    f.take(MAX_DESCRIPTOR)
        .read_to_end(&mut buf)
        .map_err(|e| err(e.to_string()))?;
    // `.ufd`s are UTF-8 or UTF-16 (with its byte order mark).
    Ok(if buf.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = buf[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(&buf).into_owned()
    })
}

fn is_ufd(p: &std::path::Path) -> bool {
    p.extension().is_some_and(|x| x.eq_ignore_ascii_case("ufd"))
}

/// The dumps `path` gives -- a `.ufd` is one extraction, an `EvidenceCollection.ufdx` lists some -- and the files
/// named that are not there. A path leading out of `path`'s folder is refused (the files are the evidence's, not
/// trusted) and told with them. An extraction without a dump (a phone's code alone) gives nothing.
pub fn extractions(
    path: &std::path::Path,
) -> Result<(Vec<Extraction>, Vec<String>), ForensicsError> {
    let dir = path.parent().ok_or_else(|| err("no folder"))?;
    let text = read_small(path)?;
    let (mut ufds, mut missing) = (Vec::new(), Vec::new());
    if is_ufd(path) {
        ufds.push((std::path::PathBuf::new(), text));
    } else {
        for rel in ufdx_extractions(&text) {
            let ufd = std::path::PathBuf::from(&rel);
            match stays_inside(&ufd).then(|| read_small(&dir.join(&ufd))) {
                Some(Ok(text)) => {
                    ufds.push((ufd.parent().map(Into::into).unwrap_or_default(), text))
                }
                _ => missing.push(rel),
            }
        }
    }
    let mut found = Vec::new();
    // `below`: the folder of the `.ufd`, from `dir`; its dumps are beside it.
    for (below, text) in ufds {
        let ufd = Ufd::parse(&text);
        for name in ufd.dumps() {
            let file = below.join(name.replace('\\', "/"));
            if stays_inside(&file) && dir.join(&file).is_file() {
                found.push(Extraction {
                    file: dir.join(file),
                    ufd: ufd.clone(),
                });
            } else {
                missing.push(file.to_string_lossy().into_owned());
            }
        }
    }
    Ok((found, missing))
}

/// `.ufd`s of a folder read at most.
const MAX_UFDS: usize = 1000;

/// The files of `folder` with the extension `extension`.
fn files_with<'a>(
    folder: &std::path::Path,
    extension: &'a str,
) -> impl Iterator<Item = std::path::PathBuf> + 'a {
    let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
    entries.map(|e| e.path()).filter(move |p| {
        p.extension()
            .is_some_and(|x| x.eq_ignore_ascii_case(extension))
    })
}

/// The folder of the extraction `file` is a dump of, as its `.ufd` says: its own, or the one above when it
/// holds the list of the extractions (`EvidenceCollection.ufdx`), each in its folder.
pub fn folder_of(file: &std::path::Path) -> Option<&std::path::Path> {
    beside(file)?;
    let own = file.parent()?;
    let above = own.parent();
    above
        .filter(|a| files_with(a, "ufdx").next().is_some())
        .or(Some(own))
}

/// The `.ufd` beside `file` that names it as its dump.
pub fn beside(file: &std::path::Path) -> Option<Ufd> {
    let name = file.file_name()?.to_str()?;
    files_with(file.parent()?, "ufd")
        .take(MAX_UFDS)
        .filter_map(|p| read_small(&p).ok())
        .map(|text| Ufd::parse(&text))
        .find(|ufd| ufd.dumps().contains(&name))
}

/// A folder of another volume shown at `at` of the base one.
pub struct Graft {
    pub at: String,
    pub fs: Arc<dyn FileSystem>,
    pub dir: String,
}

/// A volume (the phone rebuilt from its backup) with folders of other volumes grafted in. A grafted entry's
/// address is `g<n>!<its address>`; a folder made only to reach a graft, `gdir:<path>`.
pub struct Grafted {
    base: Option<Arc<dyn FileSystem>>,
    grafts: Vec<Graft>,
    info: FsInfo,
}

fn norm(p: &str) -> String {
    let t = p.trim_end_matches('/');
    if t.is_empty() {
        "/".into()
    } else if t.starts_with('/') {
        t.into()
    } else {
        format!("/{t}")
    }
}

fn join(dir: &str, rest: &str) -> String {
    let d = dir.trim_end_matches('/');
    if rest.is_empty() {
        if d.is_empty() {
            "/".into()
        } else {
            d.into()
        }
    } else {
        format!("{d}/{}", rest.trim_start_matches('/'))
    }
}

fn synthetic_dir(name: &str, path: &str) -> DirEntry {
    DirEntry {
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
        virtual_file: true,
        address: format!("gdir:{path}"),
        filesystem_metadata: Vec::new(),
        extended_attributes: Vec::new(),
        time_basis: None,
    }
}

impl Grafted {
    /// `base`: the rebuilt phone, or none (a backup that did not open); `info`: what the volume says.
    pub fn new(base: Option<Arc<dyn FileSystem>>, grafts: Vec<Graft>, info: FsInfo) -> Self {
        let grafts = grafts
            .into_iter()
            .map(|g| Graft {
                at: norm(&g.at),
                ..g
            })
            .collect();
        Grafted { base, grafts, info }
    }

    /// The graft `path` is in, and its path there.
    fn inside(&self, path: &str) -> Option<(usize, String)> {
        let p = norm(path);
        self.grafts.iter().enumerate().find_map(|(i, g)| {
            let rest = if p == g.at {
                Some("")
            } else {
                p.strip_prefix(&g.at).and_then(|r| r.strip_prefix('/'))
            }?;
            Some((i, join(&g.dir, rest)))
        })
    }

    /// The graft and inner address an address names.
    fn route<'a>(&self, address: &'a str) -> Option<(usize, &'a str)> {
        let rest = address.strip_prefix('g')?;
        let (n, inner) = rest.split_once('!')?;
        let i = n.parse::<usize>().ok().filter(|i| *i < self.grafts.len())?;
        Some((i, inner))
    }
}

impl FileSystem for Grafted {
    fn info(&self) -> Result<FsInfo, ForensicsError> {
        Ok(self.info.clone())
    }

    fn name_compare(&self) -> NameCompare {
        self.base
            .as_ref()
            .map_or(NameCompare::Sensitive, |b| b.name_compare())
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let p = norm(path);
        let base = self.base.as_ref().map(|b| b.read_dir(&p));
        let mut out: Vec<DirEntry> = match &base {
            Some(Ok(v)) => v.clone(),
            _ => Vec::new(),
        };
        let mut found = matches!(base, Some(Ok(_)));
        if let Some((i, inner)) = self.inside(&p) {
            if let Ok(v) = self.grafts[i].fs.read_dir(&inner) {
                found = true;
                for mut e in v {
                    // A folder both have is listed once: reading it merges them.
                    if e.is_dir && out.iter().any(|o| o.is_dir && o.name == e.name) {
                        continue;
                    }
                    e.address = format!("g{i}!{}", e.address);
                    out.push(e);
                }
            }
        }
        // The folders that lead to a graft.
        for g in &self.grafts {
            let below = if p == "/" {
                g.at.strip_prefix('/')
            } else {
                g.at.strip_prefix(&p).and_then(|r| r.strip_prefix('/'))
            };
            if let Some(next) = below
                .and_then(|r| r.split('/').next())
                .filter(|n| !n.is_empty())
            {
                found = true;
                if !out.iter().any(|o| o.is_dir && o.name == next) {
                    out.push(synthetic_dir(next, &join(&p, next)));
                }
            }
        }
        if !found {
            return Err(match base {
                Some(Err(e)) => e,
                _ => err(format!("no such folder: {p}")),
            });
        }
        Ok(out)
    }

    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        if let Some(Ok(s)) = self.base.as_ref().map(|b| b.open_file(path)) {
            return Ok(s);
        }
        match self.inside(path) {
            Some((i, inner)) => self.grafts[i].fs.open_file(&inner),
            None => Err(err(format!("no such file: {path}"))),
        }
    }

    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        if let Some((i, inner)) = address.and_then(|a| self.route(a)) {
            let p = self.inside(path).map_or_else(|| path.to_string(), |x| x.1);
            return self.grafts[i].fs.open_entry(&p, Some(inner));
        }
        if address.is_some_and(|a| a.starts_with("gdir:")) {
            // No bytes of its own: opens empty, like every folder.
            return Ok(Box::new(crate::datasource::memory::BytesSource::new(
                Vec::new(),
            )));
        }
        match &self.base {
            Some(b) if address.is_some() => b.open_entry(path, address),
            // By its path alone: it may be in a graft.
            _ => self.open_file(path),
        }
    }

    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        if let Some((i, inner)) = address.and_then(|a| self.route(a)) {
            let p = self.inside(path).map_or_else(|| path.to_string(), |x| x.1);
            return self.grafts[i].fs.read_dir_raw(&p, Some(inner));
        }
        self.read_dir(path)
    }

    fn extra_metadata(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<MetadataField>, ForensicsError> {
        if let Some((i, inner)) = address.and_then(|a| self.route(a)) {
            let p = self.inside(path).map_or_else(|| path.to_string(), |x| x.1);
            return self.grafts[i].fs.extra_metadata(&p, Some(inner));
        }
        match &self.base {
            Some(b) => b.extra_metadata(path, address),
            None => Ok(Vec::new()),
        }
    }

    fn raw_streams(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<super::RawStream>, ForensicsError> {
        if let Some((i, inner)) = address.and_then(|a| self.route(a)) {
            let p = self.inside(path).map_or_else(|| path.to_string(), |x| x.1);
            return self.grafts[i].fs.raw_streams(&p, Some(inner));
        }
        match &self.base {
            Some(b) => b.raw_streams(path, address),
            None => Ok(Vec::new()),
        }
    }

    fn estimated_entries(&self) -> Option<u64> {
        self.base.as_ref()?.estimated_entries()
    }

    fn preferred_read_concurrency(&self) -> usize {
        self.base
            .iter()
            .chain(self.grafts.iter().map(|g| &g.fs))
            .map(|f| f.preferred_read_concurrency())
            .min()
            .unwrap_or(usize::MAX)
    }

    fn attribute_names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for f in self.base.iter().chain(self.grafts.iter().map(|g| &g.fs)) {
            for a in f.attribute_names() {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
        }
        out
    }

    fn root_address(&self) -> String {
        self.base
            .as_ref()
            .map_or_else(|| "gdir:/".to_string(), |b| b.root_address())
    }
}

#[cfg(test)]
mod tests;
