//! Files that contain other elements -- a resource fork, alternate data
//! streams, an archive's entries -- entered like a folder (`DirEntry::
//! children`, `FileSystem::open_container`).
//!
//! **[`ContainerFs`] wraps every mounted filesystem**
//! ([`super::FileSystemRegistry::mount`]) and adds the one thing no module
//! implements itself: paths and addresses that *go through a file*.
//!
//! - `/dir/doc.bin/:rsrc` -- a path whose middle segment is a file with
//!   children resolves into that file's container (itself a `FileSystem`,
//!   itself wrapped, so a zip inside a zip needs no extra code).
//! - `<file address>!<inner address>` -- how an element inside a file is
//!   identified for good (tags, notes, the case's file table): the file's
//!   own address, `!`, then whatever address the container gave the
//!   element. Composes at every level (`apfs:9!zip:sub/b.zip!zip:c.txt`).
//!
//! **The fast path costs nothing**: a directory listing that succeeds --
//! empty or not -- is returned as-is, with no extra read. Only a *failed*
//! one can mean "this path goes through a file", so only then is the parent
//! looked up -- one listing per path segment, and the container it finds is
//! cached by the file's address. **That contract binds every module**:
//! `read_dir` on a path that isn't a directory must be an `Err`, never an
//! empty `Ok` (APFS used to answer a file's path with an empty listing;
//! trusting an empty `Ok` here instead made every genuinely empty folder
//! cost a listing of all its ancestors -- a full-volume inventory went from
//! 66 s to 289 s on a real system volume, 2026-09-28).
//!
//! Bounded like every other walk here: [`MAX_CONTAINER_DEPTH`] levels of
//! nesting (an archive bomb is a nesting bomb too).

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, RwLock};

use super::carved::{CarvedFs, FOLDER as CARVING_FOLDER};
use super::{
    path_segments, ChildInfo, ChildKind, DirEntry, FileSystem, FsInfo, IncludedElements,
    MetadataField, NameCompare, RawStream, UnreachableEntry, UnreachableScan,
};
use crate::datasource::{BackendKind, DataSource, SourceMetadata};
use crate::error::ForensicsError;

/// Separates a file's address from an element's address inside it.
pub const ADDRESS_SEP: char = '!';

/// Levels of container-in-container this will follow.
pub const MAX_CONTAINER_DEPTH: u32 = 8;

/// Bound on the containers one [`ContainerFs`] keeps open at once; past it
/// the one used least recently goes (a walk's working set is the few it's
/// inside -- clearing the lot sent every worker back to scan its mailbox).
const MAX_CACHED_CONTAINERS: usize = 64;

/// The open containers by their file's address, the least recently used
/// evicted past [`MAX_CACHED_CONTAINERS`].
#[derive(Default)]
struct ContainerCache {
    entries: HashMap<String, (Arc<ContainerFs>, u64)>,
    tick: u64,
}

impl ContainerCache {
    /// The container of `address`, now the most recently used.
    fn get(&mut self, address: &str) -> Option<Arc<ContainerFs>> {
        self.tick += 1;
        let tick = self.tick;
        self.entries.get_mut(address).map(|(c, used)| {
            *used = tick;
            Arc::clone(c)
        })
    }

    fn insert(&mut self, address: &str, container: Arc<ContainerFs>) {
        if self.entries.len() >= MAX_CACHED_CONTAINERS && !self.entries.contains_key(address) {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.tick += 1;
        self.entries
            .insert(address.to_string(), (container, self.tick));
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

/// `<file address>!<inner address>`.
pub fn compose_address(file: &str, inner: &str) -> String {
    // An address that already extends its file's own (`file:...`) is
    // complete: NTFS keeps the stream addresses (`ntfs:5-1:data:s`) it had
    // before streams became children, so nothing marked under them is lost.
    if inner
        .strip_prefix(file)
        .is_some_and(|rest| rest.starts_with(':'))
    {
        return inner.to_string();
    }
    format!("{file}{ADDRESS_SEP}{inner}")
}

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

/// Archives whose content the case includes ("Inclure le contenu des
/// archives"), by their full composed address from the volume's root, with
/// how many elements each holds. Shared by a volume's whole tree of
/// containers.
type IncludedArchives = Arc<RwLock<HashMap<String, IncludedElements>>>;

/// See the module doc.
pub struct ContainerFs {
    inner: Box<dyn FileSystem>,
    depth: u32,
    /// Open containers by their file's address.
    containers: Mutex<ContainerCache>,
    /// A container being opened, by its file's address: workers asking for
    /// the same one at once wait for the first instead of each reading the
    /// whole file (a 3 GB mailbox is scanned for 7 s).
    mounting: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// **An archive is shown and entered only once its content is in the
    /// case** (X-Ways' "explore archives"): only these. A file system's own
    /// elements -- streams, forks, AppleDouble -- are always browsable.
    included: IncludedArchives,
    /// This container's file's own composed address (`""` at the root):
    /// what an inner address is composed with to look it up in `included`.
    base: String,
    /// The files carving found in the volume: its `[carving]` folder, listed
    /// at the root beside the volume's own tree (the volume's level only).
    carved: RwLock<Option<Arc<CarvedFs>>>,
    /// The name of that folder at the root (`carving_name`), once found.
    carving_name: std::sync::OnceLock<String>,
    /// The module's virtual root files a real entry shares a name with
    /// (`root_aliases`), once found.
    root_aliases: std::sync::OnceLock<RootAliases>,
}

/// A module's virtual files at the root ("Free space", "Boot sector",
/// "Superblock"...: `<scheme>:virtual:` addresses) whose name a real entry of
/// the root also bears -- a real file named "Free space" is possible: each is
/// shown as the first free `<name> (2)`, `<name> (3)`..., and a path names
/// the real entry, which the module is then handed by its address.
#[derive(Default)]
struct RootAliases {
    /// Shown name -> (the module's own name for it, its address).
    virtual_files: HashMap<String, (String, String)>,
    /// A real entry's name a virtual file also had -> its address.
    real: HashMap<String, String>,
}

fn is_virtual_address(address: &str) -> bool {
    address.contains(":virtual:")
}

impl RootAliases {
    fn of(entries: &[DirEntry], compare: NameCompare) -> Self {
        let mut out = Self::default();
        let mut taken: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
        for v in entries
            .iter()
            .filter(|e| e.virtual_file && is_virtual_address(&e.address))
        {
            let reals: Vec<&DirEntry> = entries
                .iter()
                .filter(|r| !is_virtual_address(&r.address) && compare.eq(&r.name, &v.name))
                .collect();
            if reals.is_empty() {
                continue;
            }
            for r in reals {
                out.real.insert(r.name.clone(), r.address.clone());
            }
            // The root's names are finite: a free one is always found.
            let alias = (2u64..)
                .map(|i| format!("{} ({i})", v.name))
                .find(|n| !taken.iter().any(|t| compare.eq(t, n)))
                .unwrap_or_default();
            taken.push(alias.clone());
            out.virtual_files
                .insert(alias, (v.name.clone(), v.address.clone()));
        }
        out
    }
}

impl ContainerFs {
    pub fn wrap(inner: Box<dyn FileSystem>) -> Box<dyn FileSystem> {
        Box::new(Self::new(inner, 0, Arc::default(), String::new()))
    }

    fn new(
        inner: Box<dyn FileSystem>,
        depth: u32,
        included: IncludedArchives,
        base: String,
    ) -> Self {
        Self {
            inner,
            depth,
            containers: Mutex::new(ContainerCache::default()),
            mounting: Mutex::new(HashMap::new()),
            included,
            base,
            carved: RwLock::new(None),
            carving_name: std::sync::OnceLock::new(),
            root_aliases: std::sync::OnceLock::new(),
        }
    }

    fn root_aliases(&self) -> &RootAliases {
        self.root_aliases.get_or_init(|| {
            self.inner
                .read_dir("/")
                .map(|entries| RootAliases::of(&entries, self.inner.name_compare()))
                .unwrap_or_default()
        })
    }

    /// The root's listing with its virtual files renamed where a real entry
    /// bears their name ([`RootAliases`]).
    fn alias_root(&self, mut entries: Vec<DirEntry>) -> Vec<DirEntry> {
        let aliases = self
            .root_aliases
            .get_or_init(|| RootAliases::of(&entries, self.inner.name_compare()));
        for e in &mut entries {
            if let Some((alias, _)) = aliases
                .virtual_files
                .iter()
                .find(|(_, (_, address))| *address == e.address)
            {
                e.name = alias.clone();
            }
        }
        entries
    }

    /// `(path, address)` as the module understands them: a renamed virtual
    /// file by its own name and address, a real entry it shared its name with
    /// by its address. A real address goes through as it is.
    fn unalias(&self, path: &str, address: Option<&str>) -> (String, Option<String>) {
        let unchanged = (path.to_string(), address.map(str::to_string));
        let segments = path_segments(path);
        let [name] = segments[..] else {
            return unchanged;
        };
        if address.is_some_and(|a| !is_virtual_address(a)) {
            return unchanged;
        }
        let aliases = self.root_aliases();
        if let Some((own, virtual_address)) = aliases.virtual_files.get(name) {
            return (
                format!("/{own}"),
                Some(address.unwrap_or(virtual_address).to_string()),
            );
        }
        match (address, aliases.real.get(name)) {
            (None, Some(real)) => (path.to_string(), Some(real.clone())),
            _ => unchanged,
        }
    }

    fn carved(&self) -> Option<Arc<CarvedFs>> {
        self.carved
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The name the carving's folder has at the root: `[carving]`, or the
    /// first of `[carving] (2)`, `[carving] (3)`... that no entry of the
    /// volume's own root bears (as the volume compares names). A real folder
    /// named `[carving]` keeps its path, and the carving's is still a branch
    /// of its own, told by its address (`carve:dir:`), never by its name.
    fn carving_name(&self) -> &str {
        self.carving_name.get_or_init(|| {
            let own = self.read_dir_plain("/").unwrap_or_default();
            let compare = self.inner.name_compare();
            let taken = |n: &str| own.iter().any(|e| compare.eq(&e.name, n));
            // The root's entries are finite: a free name is always found.
            std::iter::once(CARVING_FOLDER.to_string())
                .chain((2u64..).map(|i| format!("{CARVING_FOLDER} ({i})")))
                .find(|n| !taken(n))
                .unwrap_or_default()
        })
    }

    /// `path` as the carving knows it (`/[carving]/...`) when it is below the
    /// carving's folder at the root.
    fn carving_path(&self, path: &str) -> Option<String> {
        let segments = path_segments(path);
        let (first, rest) = segments.split_first()?;
        (*first == self.carving_name()).then(|| {
            std::iter::once(CARVING_FOLDER)
                .chain(rest.iter().copied())
                .fold(String::new(), |p, s| p + "/" + s)
        })
    }

    /// The carving's root listing: its folder, under its name at the root.
    fn carving_root(&self, carved: &CarvedFs) -> Result<Vec<DirEntry>, ForensicsError> {
        let mut entries = carved.read_dir("/")?;
        for e in &mut entries {
            e.name = self.carving_name().to_string();
        }
        Ok(entries)
    }

    /// The elements the case holds under the file at `address` (local to
    /// this level) once its content is included, `None` otherwise.
    fn included_archive(&self, address: &str) -> Option<IncludedElements> {
        let full = if self.base.is_empty() {
            address.to_string()
        } else {
            compose_address(&self.base, address)
        };
        self.included
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&full)
            .copied()
    }

    /// The container of the file at `file_address`, opened once. `None`
    /// when that file holds nothing, or nesting is already too deep.
    /// `name`: the file's own name when known (entered by path) -- what a
    /// compressed file's inner item is named after.
    fn container(
        &self,
        file_address: &str,
        name: Option<&str>,
    ) -> Result<Option<Arc<ContainerFs>>, ForensicsError> {
        if self.depth >= MAX_CONTAINER_DEPTH {
            return Ok(None);
        }
        if let Some(c) = self
            .containers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(file_address)
        {
            return Ok(Some(c));
        }
        let gate = Arc::clone(
            self.mounting
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .entry(file_address.to_string())
                .or_default(),
        );
        let _opening = gate.lock().unwrap_or_else(|p| p.into_inner());
        // The gate is forgotten once this open is over, whichever way.
        struct Forget<'a>(&'a Mutex<HashMap<String, Arc<Mutex<()>>>>, &'a str);
        impl Drop for Forget<'_> {
            fn drop(&mut self) {
                self.0
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(self.1);
            }
        }
        let _forget = Forget(&self.mounting, file_address);
        // Opened meanwhile by whoever held the gate.
        if let Some(c) = self
            .containers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(file_address)
        {
            return Ok(Some(c));
        }
        let included = self.included_archive(file_address);
        let Some(fs) = self.resolve_container(
            file_address,
            included.is_some(),
            included.is_some_and(|i| i.archive > 0),
            name,
        )?
        else {
            return Ok(None);
        };
        let base = if self.base.is_empty() {
            file_address.to_string()
        } else {
            compose_address(&self.base, file_address)
        };
        let container = Arc::new(Self::new(
            fs,
            self.depth + 1,
            Arc::clone(&self.included),
            base,
        ));
        self.containers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(file_address, Arc::clone(&container));
        Ok(Some(container))
    }

    /// A listing's elements flagged: AppleDouble companions (by name, any
    /// file system) and -- only those the case includes -- archives, with
    /// their element count. A file that also has elements of its own (a
    /// `.zip` with an NTFS stream) shows `(?)`: both are listed inside.
    fn flag_hints(&self, entries: Vec<DirEntry>) -> Vec<DirEntry> {
        let mut entries = flag_appledouble_hints(entries);
        for e in &mut entries {
            if e.is_dir {
                continue;
            }
            if let Some(inc) = self.included_archive(&e.address) {
                // Archive entries win; a file with only embedded files
                // (a picture with thumbnails, an Office document) is not
                // an archive in the examiner's eyes.
                let (kind, n) = if inc.archive > 0 || inc.embedded == 0 {
                    (ChildKind::Archive, inc.archive)
                } else {
                    (ChildKind::Embedded, inc.embedded)
                };
                e.children = Some(ChildInfo {
                    kind,
                    count: if e.children.is_some() { None } else { Some(n) },
                });
            }
        }
        entries
    }

    /// The file's own container: the wrapped filesystem's own
    /// `open_container` or, when that says no, an AppleDouble one (generic,
    /// on any filesystem). With `archives`, a ZIP too -- *merged* with the
    /// first when the file has both (a downloaded `.zip` with its
    /// `:Zone.Identifier` stream lists its stream and its entries). Each
    /// format is confirmed by its own signature.
    ///
    /// Browsing ([`Self::container`]) asks for archives -- only those whose
    /// content the case includes; the trait's `open_container` -- what the
    /// volume inventory uses to file a file's elements -- never does.
    fn resolve_container(
        &self,
        address: &str,
        archives: bool,
        archive_included: bool,
        name: Option<&str>,
    ) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
        let own = match self.inner.open_container(address)? {
            Some(fs) => Some(fs),
            None => super::appledouble::open_by_address(self.inner.as_ref(), address)?,
        };
        if !archives {
            return Ok(own);
        }
        // The file is opened once, and read at random once (a file inside a
        // compressed stream is copied: `archive::random_access`), for both
        // readers -- opened by each, the second one's read sent the stream
        // back to its start (2.8 s per nested ZIP of a 350 MB CAB).
        let Ok(source) = self.inner.open_entry("/container-probe", Some(address)) else {
            return Ok(own);
        };
        let source = super::archive::random_access_for_containers(Arc::from(source), name);
        let archive = super::archive::open(Arc::clone(&source), name)?;
        let embedded = super::embedded::open(source, name)?;
        // A ZIP-based document is both an archive (its whole package tree)
        // and a holder of embedded files (addressed `emb:`). Only what the
        // case included is *listed*; the other half is only reached by
        // address -- listing both would repeat the folders.
        let (archive, embedded) = match (archive, embedded) {
            (Some(a), Some(e)) if archive_included => (
                Some(a),
                Some(Box::new(AddressOnly(e)) as Box<dyn FileSystem>),
            ),
            (Some(a), Some(e)) => (
                Some(Box::new(AddressOnly(a)) as Box<dyn FileSystem>),
                Some(e),
            ),
            other => other,
        };
        let mut parts: Vec<Box<dyn FileSystem>> =
            [own, archive, embedded].into_iter().flatten().collect();
        Ok(match parts.len() {
            0 => None,
            1 => parts.pop(),
            _ => Some(Box::new(UnionFs(parts))),
        })
    }

    /// `(container, address inside it)` for a composed `address`. A `!` that
    /// doesn't follow a file with a container is just part of the address
    /// (an NTFS stream may legitimately be named `a!b`), so it's handed to
    /// the wrapped filesystem whole.
    fn through_address(
        &self,
        address: Option<&str>,
    ) -> Result<Option<(Arc<ContainerFs>, String)>, ForensicsError> {
        let Some((file, rest)) = address.and_then(|a| a.split_once(ADDRESS_SEP)) else {
            return Ok(None);
        };
        Ok(self.container(file, None)?.map(|c| (c, rest.to_string())))
    }

    /// `(container, its file's address, path inside it)` when `path` goes
    /// through -- or ends at -- a file that has children; `None` for any
    /// other path. One listing per ancestor, from the root down: the
    /// *outermost* such file wins, deeper levels resolve inside its own
    /// container.
    #[allow(clippy::type_complexity)]
    fn through_path(
        &self,
        path: &str,
    ) -> Result<Option<(Arc<ContainerFs>, String, String)>, ForensicsError> {
        let segs = path_segments(path);
        let same = self.inner.name_compare();
        for k in 1..=segs.len() {
            let parent = if k == 1 {
                "/".to_string()
            } else {
                format!("/{}", segs[..k - 1].join("/"))
            };
            let Ok(entries) = self.inner.read_dir(&parent) else {
                return Ok(None);
            };
            let entries = self.flag_hints(entries);
            let named = |e: &&DirEntry| same.eq(&e.name, segs[k - 1]);
            let Some(entry) = entries
                .iter()
                .filter(named)
                .find(|e| !e.deleted)
                .or_else(|| entries.iter().find(named))
            else {
                return Ok(None);
            };
            if entry.is_dir {
                continue;
            }
            if entry.children.is_none() {
                return Ok(None);
            }
            return Ok(self.container(&entry.address, Some(&entry.name))?.map(|c| {
                (
                    c,
                    entry.address.clone(),
                    format!("/{}", segs[k..].join("/")),
                )
            }));
        }
        Ok(None)
    }
}

/// The last segment of `path` as a path of its own -- what a composed
/// address is opened with when the container-relative path isn't known
/// (the address itself always wins there).
fn tail(path: &str) -> String {
    format!("/{}", path_segments(path).last().copied().unwrap_or(""))
}

/// Several containers of one file seen as one (`resolve_container`): the
/// root lists them all, anything else is answered by the first that can.
/// Their addresses never collide (a stream's `ntfs:…:data:…`, an archive
/// entry's `zip:…`), so an address finds its own part.
struct UnionFs(Vec<Box<dyn FileSystem>>);

/// A container reached by address only: it lists nothing at its root, but
/// opens its elements.
struct AddressOnly(Box<dyn FileSystem>);

impl FileSystem for AddressOnly {
    fn info(&self) -> Result<FsInfo, ForensicsError> {
        self.0.info()
    }
    fn name_compare(&self) -> NameCompare {
        self.0.name_compare()
    }
    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        if path_segments(path).is_empty() {
            Ok(Vec::new())
        } else {
            Err(fs_err("not listed"))
        }
    }
    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.0.open_file(path)
    }
    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.0.open_entry(path, address)
    }
    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        self.0.read_dir_raw(path, address)
    }
    fn raw_streams(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<RawStream>, ForensicsError> {
        self.0.raw_streams(path, address)
    }
    fn extra_metadata(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<MetadataField>, ForensicsError> {
        self.0.extra_metadata(path, address)
    }
}

impl UnionFs {
    /// `f` on each part in turn: the first `Ok`, else the last error.
    fn first<T>(
        &self,
        f: impl Fn(&dyn FileSystem) -> Result<T, ForensicsError>,
    ) -> Result<T, ForensicsError> {
        let mut last = Err(fs_err("empty container"));
        for part in &self.0 {
            last = f(part.as_ref());
            if last.is_ok() {
                return last;
            }
        }
        last
    }
}

impl FileSystem for UnionFs {
    fn info(&self) -> Result<FsInfo, ForensicsError> {
        Err(fs_err("a container has no volume information of its own"))
    }

    fn name_compare(&self) -> NameCompare {
        NameCompare::Sensitive
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        if !path_segments(path).is_empty() {
            return self.first(|p| p.read_dir(path));
        }
        let mut all = Vec::new();
        for part in &self.0 {
            all.extend(part.read_dir(path)?);
        }
        Ok(all)
    }

    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.first(|p| p.open_file(path))
    }

    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.first(|p| p.open_entry(path, address))
    }

    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        self.first(|p| p.read_dir_raw(path, address))
    }

    fn open_container(&self, address: &str) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
        for part in &self.0 {
            if let Ok(Some(c)) = part.open_container(address) {
                return Ok(Some(c));
            }
        }
        Ok(None)
    }

    fn raw_streams(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<RawStream>, ForensicsError> {
        self.first(|p| p.raw_streams(path, address))
    }

    fn extra_metadata(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<MetadataField>, ForensicsError> {
        self.first(|p| p.extra_metadata(path, address))
    }
}

/// Flags every `._name` entry of a listing as a candidate AppleDouble
/// container (`ChildKind::AppleDouble`, count `None` -- confirmed only on
/// entry, by `appledouble::open`'s own signature check) and marks one with
/// no `name`-without-prefix sibling as orphaned: a real Mac-usage trace even
/// when the file it once accompanied is gone. Name-only, no extra read --
/// the listing is already in hand, same cost class as an archive's `(?)`
/// hint by extension. Never overrides a real container a module already
/// reported (HFS+/APFS never name a resource fork's own file `._...`, but a
/// future module might legitimately use children for something else).
fn flag_appledouble_hints(entries: Vec<DirEntry>) -> Vec<DirEntry> {
    if !entries
        .iter()
        .any(|e| e.children.is_none() && super::appledouble::looks_like_appledouble(&e.name))
    {
        return entries;
    }
    let names: std::collections::HashSet<String> = entries.iter().map(|e| e.name.clone()).collect();
    entries
        .into_iter()
        .map(|mut e| {
            if e.children.is_none() && super::appledouble::looks_like_appledouble(&e.name) {
                if !names.contains(&e.name[2..]) {
                    e.attributes.push("orphaned apple double");
                }
                e.children = Some(ChildInfo {
                    kind: ChildKind::AppleDouble,
                    count: None,
                });
            }
            e
        })
        .collect()
}

/// `entries` -- listed inside the container of the file at `file_address` --
/// with their addresses composed with the file's (`compose_address`).
pub fn compose_all(file_address: &str, entries: Vec<DirEntry>) -> Vec<DirEntry> {
    entries
        .into_iter()
        .map(|mut e| {
            e.address = compose_address(file_address, &e.address);
            e
        })
        .collect()
}

impl ContainerFs {
    fn open_entry_plain(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        let (path, address) = self.unalias(path, address);
        let (path, address) = (path.as_str(), address.as_deref());
        if let Some((c, rest)) = self.through_address(address)? {
            return c.open_entry(&tail(path), Some(&rest));
        }
        match self.inner.open_entry(path, address) {
            Ok(source) => Ok(source),
            Err(e) => match self.through_path(path)? {
                Some((c, _, inner_path)) => c.open_entry(&inner_path, None),
                None => Err(e),
            },
        }
    }

    fn read_dir_plain(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let direct = self.inner.read_dir(path);
        if let Ok(entries) = direct {
            let entries = if path_segments(path).is_empty() {
                self.alias_root(entries)
            } else {
                entries
            };
            return Ok(self.flag_hints(entries));
        }
        match self.through_path(path)? {
            Some((c, file, inner_path)) => c
                .read_dir(&inner_path)
                .map(|entries| compose_all(&file, entries)),
            None => direct,
        }
    }

    fn read_dir_raw_plain(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        if let Some((c, rest)) = self.through_address(address)? {
            let file = address
                .and_then(|a| a.split_once(ADDRESS_SEP))
                .map_or("", |(f, _)| f);
            return c
                .read_dir_raw(&tail(path), Some(&rest))
                .map(|entries| compose_all(file, entries));
        }
        let direct = self.inner.read_dir_raw(path, address);
        if let Ok(entries) = direct {
            return Ok(if path_segments(path).is_empty() {
                self.alias_root(entries)
            } else {
                entries
            });
        }
        match self.through_path(path)? {
            Some((c, file, inner_path)) => c
                .read_dir_raw(&inner_path, None)
                .map(|entries| compose_all(&file, entries)),
            None => direct,
        }
    }

    fn extra_metadata_plain(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<MetadataField>, ForensicsError> {
        let (path, address) = self.unalias(path, address);
        let (path, address) = (path.as_str(), address.as_deref());
        if let Some((c, rest)) = self.through_address(address)? {
            return c.extra_metadata(&tail(path), Some(&rest));
        }
        match self.inner.extra_metadata(path, address) {
            Ok(fields) => Ok(fields),
            Err(e) => match self.through_path(path)? {
                Some((c, _, inner_path)) => c.extra_metadata(&inner_path, None),
                None => Err(e),
            },
        }
    }
}

impl FileSystem for ContainerFs {
    fn info(&self) -> Result<FsInfo, ForensicsError> {
        self.inner.info()
    }

    fn name_compare(&self) -> NameCompare {
        self.inner.name_compare()
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let Some(carved) = self.carved() else {
            return self.read_dir_plain(path);
        };
        if path_segments(path).is_empty() {
            // The root: the volume's own, then `[carving]` -- which stands alone
            // when the volume's root cannot be read (a filesystem that mounts
            // but whose tree is damaged must not keep the carving from view).
            let mut entries = self.read_dir_plain(path).unwrap_or_default();
            entries.extend(self.carving_root(&carved)?);
            return Ok(entries);
        }
        match self.carving_path(path) {
            Some(inner) => carved.read_dir(&inner),
            None => self.read_dir_plain(path),
        }
    }

    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.open_entry(path, None)
    }

    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        if let Some(carved) = self.carved() {
            // A real address wins over the path: a folder of the volume that
            // happens to be named `[carving]` is the volume's, never the
            // carving's.
            let inner = self.carving_path(path);
            let carving = match address {
                Some(a) => a.starts_with("carve:"),
                None => inner.is_some(),
            };
            if carving {
                return carved.open_entry(inner.as_deref().unwrap_or(path), address);
            }
            // The volume's own root, when it cannot be opened: empty, like the
            // folder beside it, so that selecting it shows nothing instead of an error.
            if path_segments(path).is_empty() {
                return Ok(self.open_entry_plain(path, address).unwrap_or_else(|_| {
                    Box::new(crate::datasource::memory::BytesSource::named(
                        Vec::new(),
                        "volume root".to_string(),
                    ))
                }));
            }
        }
        self.open_entry_plain(path, address)
    }

    fn root_address(&self) -> String {
        self.inner.root_address()
    }

    fn estimated_entries(&self) -> Option<u64> {
        let carved = self.carved().and_then(|c| c.estimated_entries());
        self.inner
            .estimated_entries()
            .map(|n| n + carved.unwrap_or(0))
    }

    fn preferred_read_concurrency(&self) -> usize {
        self.inner.preferred_read_concurrency()
    }

    fn attribute_names(&self) -> Vec<&'static str> {
        self.inner.attribute_names()
    }

    fn set_carved_files(&self, carved: Option<Arc<CarvedFs>>) {
        *self.carved.write().unwrap_or_else(|p| p.into_inner()) = carved;
    }

    fn record_owner(&self, address: &str, offset: u64) -> Option<String> {
        self.inner.record_owner(address, offset)
    }

    fn deleted_dir_is_intact(&self, address: &str) -> bool {
        self.inner.deleted_dir_is_intact(address)
    }

    fn read_dir_raw(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        if let Some(carved) = self.carved() {
            let real = address.is_some_and(|a| !a.starts_with("carve:"));
            if path_segments(path).is_empty() {
                let mut entries = self.read_dir_raw_plain(path, address).unwrap_or_default();
                entries.extend(self.carving_root(&carved)?);
                return Ok(entries);
            }
            if let Some(inner) = self.carving_path(path).filter(|_| !real) {
                return carved.read_dir_raw(&inner, address);
            }
        }
        self.read_dir_raw_plain(path, address)
    }

    fn extra_metadata(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<MetadataField>, ForensicsError> {
        if self.carved().is_some() && address.is_some_and(|a| a.starts_with("carve:")) {
            return Ok(Vec::new());
        }
        self.extra_metadata_plain(path, address)
    }

    fn scan_unreachable(&self, sink: &mut dyn FnMut(UnreachableEntry) -> bool) {
        self.inner.scan_unreachable(sink);
    }

    fn has_unreachable_scan(&self) -> bool {
        self.inner.has_unreachable_scan()
    }

    fn orphans_folder(&self) -> Option<String> {
        self.inner.orphans_folder()
    }

    fn deleted_children(&self, path: &str) -> Option<Vec<DirEntry>> {
        self.inner.deleted_children(path)
    }

    fn preload_unreachable(&self, entries: Vec<UnreachableEntry>) {
        self.inner.preload_unreachable(entries);
    }

    /// Replaces the volume's list (shared by every level below) and drops
    /// the containers opened so far: an archive no longer included must
    /// not stay enterable through a cached one.
    fn set_included_archives(&self, archives: HashMap<String, IncludedElements>) {
        *self.included.write().unwrap_or_else(|p| p.into_inner()) = archives;
        self.containers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    fn link_unreachable(&self, entries: &mut Vec<UnreachableEntry>) {
        self.inner.link_unreachable(entries);
    }

    fn scan_unreachable_with_progress(
        &self,
        sink: &mut dyn FnMut(UnreachableEntry) -> bool,
        progress: &mut dyn FnMut(u64, u64),
    ) {
        self.inner.scan_unreachable_with_progress(sink, progress);
    }

    fn install_unreachable_cache(&mut self, cache: Arc<std::sync::OnceLock<UnreachableScan>>) {
        self.inner.install_unreachable_cache(cache);
    }

    fn open_container(&self, address: &str) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
        match self.through_address(Some(address))? {
            Some((c, rest)) => c.open_container(&rest),
            None => self.resolve_container(address, false, false, None),
        }
    }

    fn raw_streams(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<RawStream>, ForensicsError> {
        let (path, address) = self.unalias(path, address);
        let (path, address) = (path.as_str(), address.as_deref());
        if let Some((c, rest)) = self.through_address(address)? {
            return c.raw_streams(&tail(path), Some(&rest));
        }
        match self.inner.raw_streams(path, address) {
            Ok(streams) => Ok(streams),
            Err(e) => match self.through_path(path)? {
                Some((c, _, inner_path)) => c.raw_streams(&inner_path, None),
                None => Err(e),
            },
        }
    }
}

// --- a ready-made container of a few fixed elements --------------------------

/// A shared [`DataSource`] as an owned one -- `open_file` hands out `Box`es.
pub struct SharedSource(pub Arc<dyn DataSource>);

impl DataSource for SharedSource {
    fn len(&self) -> u64 {
        self.0.len()
    }

    fn sequential(&self) -> bool {
        self.0.sequential()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_at(offset, buf)
    }

    fn metadata(&self) -> &SourceMetadata {
        self.0.metadata()
    }
}

/// A source whose bytes are only *located* on first read: it advertises a
/// size known from a header (`size`) and builds the real source -- resolving
/// extents, reading a chunk table -- through `open` the first time anything
/// reads it. What a listing needs from an element is its name and size, and
/// a volume inventory lists hundreds of thousands of them: paying for every
/// element's extents and tables up front made a resource-fork inventory of a
/// real system volume 3x slower (148 s against 54 s), for bytes nobody read.
/// A failure is remembered and reported by every read (`open` runs once).
pub struct LazySource {
    metadata: SourceMetadata,
    open: Box<dyn Fn() -> Result<Arc<dyn DataSource>, ForensicsError> + Send + Sync>,
    resolved: std::sync::OnceLock<Result<Arc<dyn DataSource>, String>>,
}

impl LazySource {
    pub fn new(
        name: String,
        size: u64,
        readonly_verified: bool,
        open: impl Fn() -> Result<Arc<dyn DataSource>, ForensicsError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            metadata: element_metadata(name, size, readonly_verified),
            open: Box::new(open),
            resolved: std::sync::OnceLock::new(),
        }
    }

    fn source(&self) -> io::Result<&Arc<dyn DataSource>> {
        self.resolved
            .get_or_init(|| (self.open)().map_err(|e| e.to_string()))
            .as_ref()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.clone()))
    }
}

impl DataSource for LazySource {
    fn len(&self) -> u64 {
        self.metadata.size
    }

    /// Located now if it wasn't: what it reads through decides.
    fn sequential(&self) -> bool {
        self.source().is_ok_and(|s| s.sequential())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.source()?.read_at(offset, buf)
    }

    fn metadata(&self) -> &SourceMetadata {
        &self.metadata
    }
}

/// One element of a [`StaticContainer`].
pub struct StaticEntry {
    pub name: String,
    /// The element's own (local) address -- [`ContainerFs`] prefixes the
    /// file's.
    pub address: String,
    pub attributes: Vec<&'static str>,
    pub source: Arc<dyn DataSource>,
    /// The element's own data **as stored**, when that differs from
    /// `source` (which reads decompressed) -- a compressed resource fork:
    /// `source` its decompressed content, this its stored bytes. Empty for an
    /// element stored as it reads.
    pub raw: Vec<RawStream>,
    /// What this element itself may hold (a resource fork's resources), when
    /// that is worth trying: it is then listed with a `(?)` count and opened
    /// on demand -- never decoded at listing time, which a volume inventory
    /// pays for on every element.
    pub nested: Option<Nested>,
}

/// The `nested` of a resource fork that isn't compression storage.
pub const RESOURCE_FORK_CONTENT: Nested = Nested {
    kind: ChildKind::Resources,
    open: super::resource_fork::open,
};

/// How to open an element as a container of its own: `open` returns `None`
/// when its bytes turn out not to be that format (the caller then has
/// nothing to enter).
#[derive(Clone, Copy)]
pub struct Nested {
    pub kind: ChildKind,
    pub open: ContainerOpener,
}

/// Opens an element's bytes as a container, `None` if they aren't that format.
pub type ContainerOpener =
    fn(Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError>;

/// A container whose elements are all known up front and all directly under
/// its root -- what a resource fork or a set of alternate data streams is.
/// (An archive is a real filesystem of its own, not this.)
pub struct StaticContainer {
    entries: Vec<StaticEntry>,
}

impl StaticContainer {
    pub fn new(entries: Vec<StaticEntry>) -> Self {
        Self { entries }
    }

    fn listing(&self) -> Vec<DirEntry> {
        self.entries
            .iter()
            .map(|e| DirEntry {
                time_basis: None,
                name: e.name.clone(),
                is_dir: false,
                logical_size: e.source.len(),
                physical_size: e.source.len(),
                created: None,
                modified: None,
                accessed: None,
                attributes: e.attributes.clone(),
                node_id: 0,
                clusters_used: 0,
                deleted: false,
                recovery_status: None,
                virtual_file: false,
                filesystem_metadata: Vec::new(),
                extended_attributes: Vec::new(),
                address: e.address.clone(),
                children: e.nested.map(|n| ChildInfo {
                    kind: n.kind,
                    count: None,
                }),
            })
            .collect()
    }
}

impl FileSystem for StaticContainer {
    fn info(&self) -> Result<FsInfo, ForensicsError> {
        Err(fs_err("a container has no volume information of its own"))
    }

    fn name_compare(&self) -> NameCompare {
        NameCompare::Sensitive
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        if path_segments(path).is_empty() {
            Ok(self.listing())
        } else {
            Err(fs_err(format!(
                "no such directory in this container: {path}"
            )))
        }
    }

    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        self.open_entry(path, None)
    }

    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        let segs = path_segments(path);
        let hit = match address {
            Some(a) => self.entries.iter().find(|e| e.address == a),
            None => match segs.as_slice() {
                [name] => self.entries.iter().find(|e| e.name == *name),
                _ => None,
            },
        };
        hit.map(|e| Box::new(SharedSource(Arc::clone(&e.source))) as Box<dyn DataSource>)
            .ok_or_else(|| fs_err(format!("no such element in this container: {path}")))
    }

    fn open_container(&self, address: &str) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
        match self.entries.iter().find(|e| e.address == address) {
            Some(StaticEntry {
                nested: Some(n),
                source,
                ..
            }) => (n.open)(Arc::clone(source)),
            _ => Ok(None),
        }
    }

    fn root_address(&self) -> String {
        "container".to_string()
    }

    fn raw_streams(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Vec<RawStream>, ForensicsError> {
        let segs = path_segments(path);
        let hit = match address {
            Some(a) => self.entries.iter().find(|e| e.address == a),
            None => match segs.as_slice() {
                [name] => self.entries.iter().find(|e| e.name == *name),
                _ => None,
            },
        };
        hit.map(|e| e.raw.clone())
            .ok_or_else(|| fs_err(format!("no such element in this container: {path}")))
    }

    fn read_dir_raw(
        &self,
        path: &str,
        _address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        self.read_dir(path)
    }
}

/// A [`SourceMetadata`] for a synthetic element (a resource fork, ...) --
/// what a container hands its `DataSource`s as description.
pub fn element_metadata(name: String, size: u64, readonly_verified: bool) -> SourceMetadata {
    SourceMetadata {
        display_name: name,
        backend_kind: BackendKind::FsFile,
        origin_path: None,
        size,
        created: None,
        modified: None,
        accessed: None,
        readonly_verified,
        platform_attributes: Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filesystem::{ChildInfo, ChildKind};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// An in-memory filesystem: `dirs` maps a directory path to its
    /// entries; an entry may carry a whole nested filesystem
    /// (`container`) -- a file with children.
    #[derive(Clone, Default)]
    struct MemFs {
        dirs: BTreeMap<String, Vec<MemEntry>>,
        /// Counts `read_dir` calls on the *root* instance -- the fast-path
        /// test's evidence.
        reads: Arc<AtomicUsize>,
    }

    #[derive(Clone)]
    struct MemEntry {
        name: &'static str,
        is_dir: bool,
        data: Vec<u8>,
        container: Option<Box<MemFs>>,
    }

    fn file(name: &'static str, data: &[u8]) -> MemEntry {
        MemEntry {
            name,
            is_dir: false,
            data: data.to_vec(),
            container: None,
        }
    }

    fn dir(name: &'static str) -> MemEntry {
        MemEntry {
            name,
            is_dir: true,
            data: Vec::new(),
            container: None,
        }
    }

    fn holder(name: &'static str, data: &[u8], inside: MemFs) -> MemEntry {
        MemEntry {
            name,
            is_dir: false,
            data: data.to_vec(),
            container: Some(Box::new(inside)),
        }
    }

    fn fs(dirs: &[(&str, Vec<MemEntry>)]) -> MemFs {
        MemFs {
            dirs: dirs
                .iter()
                .map(|(p, e)| (p.to_string(), e.clone()))
                .collect(),
            reads: Arc::default(),
        }
    }

    /// Past its bound the cache lets the container used least recently go,
    /// not all of them: those other workers are inside stay mounted.
    #[test]
    fn the_container_cache_evicts_the_least_recently_used() {
        let container = || {
            Arc::new(ContainerFs::new(
                Box::new(fs(&[("/", vec![])])),
                1,
                Arc::default(),
                String::new(),
            ))
        };
        let mut cache = ContainerCache::default();
        for i in 0..MAX_CACHED_CONTAINERS {
            cache.insert(&format!("c{i}"), container());
        }
        // The first is used again: the second is now the oldest.
        assert!(cache.get("c0").is_some());
        cache.insert("one-more", container());
        assert_eq!(cache.entries.len(), MAX_CACHED_CONTAINERS);
        assert!(cache.get("c0").is_some(), "recently used: kept");
        assert!(cache.get("c1").is_none(), "least recently used: gone");
        assert!(cache.get("one-more").is_some());
        // Re-inserting an address already there evicts nothing.
        cache.insert("c0", container());
        assert_eq!(cache.entries.len(), MAX_CACHED_CONTAINERS);
        assert!(cache.get("c2").is_some());
        cache.clear();
        assert!(cache.get("c0").is_none());
    }

    fn addr(dir: &str, name: &str) -> String {
        format!("mem:{}", super::super::join_path(dir, name))
    }

    struct Bytes(Vec<u8>, SourceMetadata);

    impl DataSource for Bytes {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            let from = (offset as usize).min(self.0.len());
            let n = buf.len().min(self.0.len() - from);
            buf[..n].copy_from_slice(&self.0[from..from + n]);
            Ok(n)
        }
        fn metadata(&self) -> &SourceMetadata {
            &self.1
        }
    }

    fn bytes(data: &[u8]) -> Box<dyn DataSource> {
        Box::new(Bytes(
            data.to_vec(),
            element_metadata("t".into(), data.len() as u64, true),
        ))
    }

    impl MemFs {
        fn find(&self, path: &str) -> Option<(&str, &MemEntry)> {
            let segs = path_segments(path);
            let (name, parent) = segs.split_last()?;
            let parent = format!("/{}", parent.join("/"));
            let entries = self.dirs.get(&parent)?;
            entries
                .iter()
                .find(|e| e.name == *name)
                .map(|e| (e.name, e))
        }

        fn find_by_address(&self, address: &str) -> Option<&MemEntry> {
            self.dirs
                .iter()
                .find_map(|(d, entries)| entries.iter().find(|e| addr(d, e.name) == address))
        }

        fn listing(&self, dir: &str) -> Vec<DirEntry> {
            self.dirs[dir]
                .iter()
                .map(|e| DirEntry {
                    time_basis: None,
                    name: e.name.to_string(),
                    is_dir: e.is_dir,
                    logical_size: e.data.len() as u64,
                    physical_size: e.data.len() as u64,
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
                    address: addr(dir, e.name),
                    children: e.container.as_ref().map(|c| ChildInfo {
                        kind: ChildKind::Archive,
                        count: Some(c.dirs.get("/").map_or(0, Vec::len) as u32),
                    }),
                })
                .collect()
        }
    }

    impl FileSystem for MemFs {
        fn info(&self) -> Result<FsInfo, ForensicsError> {
            Err(fs_err("mem"))
        }
        fn name_compare(&self) -> NameCompare {
            NameCompare::Sensitive
        }
        fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let path = if path_segments(path).is_empty() {
                "/".to_string()
            } else {
                format!("/{}", path_segments(path).join("/"))
            };
            if self.dirs.contains_key(&path) {
                return Ok(self.listing(&path));
            }
            Err(fs_err(format!("no such directory: {path}")))
        }
        fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
            self.open_entry(path, None)
        }
        fn open_entry(
            &self,
            path: &str,
            address: Option<&str>,
        ) -> Result<Box<dyn DataSource>, ForensicsError> {
            let hit = match address {
                Some(a) => self.find_by_address(a),
                None => self.find(path).map(|(_, e)| e),
            };
            hit.map(|e| bytes(&e.data))
                .ok_or_else(|| fs_err(format!("no such entry: {path}")))
        }
        fn read_dir_raw(
            &self,
            path: &str,
            _address: Option<&str>,
        ) -> Result<Vec<DirEntry>, ForensicsError> {
            self.read_dir(path)
        }
        fn open_container(
            &self,
            address: &str,
        ) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
            Ok(self
                .find_by_address(address)
                .and_then(|e| e.container.as_ref())
                .map(|c| Box::new((**c).clone()) as Box<dyn FileSystem>))
        }
    }

    fn read(fs: &dyn FileSystem, path: &str, address: Option<&str>) -> Vec<u8> {
        let s = fs.open_entry(path, address).unwrap();
        s.read_range(0..s.len()).unwrap()
    }

    fn names(entries: &[DirEntry]) -> Vec<&str> {
        entries.iter().map(|e| e.name.as_str()).collect()
    }

    /// `/`: `a.zip` (holding `readme` and `sub/` -> `b.zip` -> `c.txt`),
    /// `plain.txt`, `docs/` -> `doc.bin` (holding `:rsrc`).
    fn sample() -> Box<dyn FileSystem> {
        let b_zip = fs(&[("/", vec![file("c.txt", b"deep")])]);
        let a_zip = fs(&[
            ("/", vec![file("readme", b"hello"), dir("sub")]),
            ("/sub", vec![holder("b.zip", b"BZIP", b_zip)]),
        ]);
        let rsrc = fs(&[("/", vec![file(":rsrc", b"RSRC")])]);
        ContainerFs::wrap(Box::new(fs(&[
            (
                "/",
                vec![
                    holder("a.zip", b"AZIP", a_zip),
                    file("plain.txt", b"plain"),
                    dir("docs"),
                ],
            ),
            ("/docs", vec![holder("doc.bin", b"DOC", rsrc)]),
        ])))
    }

    #[test]
    fn an_address_extending_its_files_own_stays_as_it_is() {
        // NTFS streams keep `ntfs:5-1:data:s` (no `!`); everything else is prefixed.
        assert_eq!(
            compose_address("ntfs:5-1", "ntfs:5-1:data:s"),
            "ntfs:5-1:data:s"
        );
        assert_eq!(compose_address("ntfs:5-1", "rsrc"), "ntfs:5-1!rsrc");
        // A different record that merely starts the same is not "its own".
        assert_eq!(
            compose_address("ntfs:5-1", "ntfs:5-10:data:s"),
            "ntfs:5-1!ntfs:5-10:data:s"
        );
    }

    #[test]
    fn a_file_with_children_is_entered_like_a_folder() {
        let fs = sample();
        let inside = fs.read_dir("/docs/doc.bin").unwrap();
        assert_eq!(names(&inside), [":rsrc"]);
        assert_eq!(inside[0].address, "mem:/docs/doc.bin!mem:/:rsrc");
        // The file itself is still an ordinary file.
        assert_eq!(read(fs.as_ref(), "/docs/doc.bin", None), b"DOC");
        assert_eq!(read(fs.as_ref(), "/docs/doc.bin/:rsrc", None), b"RSRC");
    }

    #[test]
    fn containers_nest_to_any_depth_by_path_and_by_address() {
        let fs = sample();
        assert_eq!(names(&fs.read_dir("/a.zip/sub/b.zip").unwrap()), ["c.txt"]);
        assert_eq!(read(fs.as_ref(), "/a.zip/sub/b.zip/c.txt", None), b"deep");

        let deep = fs.read_dir("/a.zip/sub/b.zip").unwrap();
        assert_eq!(
            deep[0].address, "mem:/a.zip!mem:/sub/b.zip!mem:/c.txt",
            "one composition per level"
        );
        // By address alone -- the path is only a fallback.
        assert_eq!(
            read(fs.as_ref(), "/ignored", Some(&deep[0].address)),
            b"deep"
        );
        // A container's own entry can be a container too (`b.zip` is a file
        // with children inside `a.zip`), and the address route reaches it.
        let sub = fs.read_dir("/a.zip/sub").unwrap();
        assert_eq!(sub[0].address, "mem:/a.zip!mem:/sub/b.zip");
        assert!(sub[0].children.is_some());
        assert!(fs.open_container(&sub[0].address).unwrap().is_some());
    }

    #[test]
    fn an_ordinary_listing_costs_no_extra_read() {
        let inner = fs(&[
            ("/", vec![dir("d"), file("f", b"x")]),
            ("/d", vec![file("g", b"y")]),
        ]);
        let reads = Arc::clone(&inner.reads);
        let fs = ContainerFs::wrap(Box::new(inner));
        assert_eq!(names(&fs.read_dir("/d").unwrap()), ["g"]);
        assert_eq!(reads.load(Ordering::SeqCst), 1, "one listing, no lookups");
    }

    /// Marks `archives` (address, element count) as included in the case.
    fn include(fs: &dyn FileSystem, archives: &[(&str, u32)]) {
        fs.set_included_archives(
            archives
                .iter()
                .map(|&(a, n)| {
                    (
                        a.to_string(),
                        IncludedElements {
                            archive: n,
                            embedded: 0,
                        },
                    )
                })
                .collect(),
        );
    }

    /// A document is also a ZIP, but what the case included decides what
    /// it shows: embedded files only -- their own kind, never the archive's
    /// -- or, once its entries are included, the package tree.
    #[test]
    fn a_document_shows_what_the_case_included() {
        let docx = include_bytes!("../../testdata/office/pics.docx");
        let inner = fs(&[("/", vec![file("report.docx", docx)])]);
        let fs = ContainerFs::wrap(Box::new(inner));
        let address = fs.read_dir("/").unwrap()[0].address.clone();
        let set = |archive, embedded| {
            fs.set_included_archives(HashMap::from([(
                address.clone(),
                IncludedElements { archive, embedded },
            )]));
            fs.read_dir("/").unwrap().remove(0)
        };
        let row = set(0, 1);
        assert_eq!(
            row.children,
            Some(ChildInfo {
                kind: ChildKind::Embedded,
                count: Some(1)
            })
        );
        // Only the embedded files are listed, the package's own parts aren't.
        let top = names(&fs.read_dir("/report.docx").unwrap()).join(",");
        assert_eq!(top, "word", "{top}");
        assert_eq!(
            names(&fs.read_dir("/report.docx/word/media").unwrap()),
            ["image1.png"]
        );
        let row = set(5, 1);
        assert_eq!(row.children.unwrap().kind, ChildKind::Archive);
        let listing = fs.read_dir("/report.docx").unwrap();
        let top = names(&listing);
        assert!(top.contains(&"[Content_Types].xml"), "{top:?}");
    }

    /// An ODT attached to a mail, its entries included in the case: the row
    /// announces them (mailbox element -> archive) and entering it lists them.
    #[test]
    fn an_attached_document_included_lists_its_entries() {
        use base64::Engine;
        let odt = include_bytes!("../../testdata/office/doc.odt");
        let b64 = base64::engine::general_purpose::STANDARD.encode(odt);
        let mbox = format!(
            "From - Wed Oct  7 10:03:11 2026\nFrom: a@x.org\nTo: b@x.org\nSubject: Fwd: texte\n\
             Date: Mon, 1 Jan 2024 10:00:00 +0000\nMessage-ID: <1@x>\nMIME-Version: 1.0\n\
             Content-Type: multipart/mixed; boundary=\"B\"\n\n--B\nContent-Type: text/plain\n\nhi\n\
             --B\nContent-Type: application/vnd.oasis.opendocument.text; name=\"doc.odt\"\n\
             Content-Disposition: attachment; filename=\"doc.odt\"\n\
             Content-Transfer-Encoding: base64\n\n{b64}\n--B--\n"
        );
        let fs = ContainerFs::wrap(Box::new(fs(&[("/", vec![file("INBOX", mbox.as_bytes())])])));
        let mailbox = fs.read_dir("/").unwrap().remove(0);
        fs.set_included_archives(HashMap::from([(
            mailbox.address.clone(),
            IncludedElements {
                archive: 0,
                embedded: 1,
            },
        )]));
        let message = fs.read_dir("/INBOX").unwrap();
        assert_eq!(names(&message), ["000001 Fwd: texte"], "{message:?}");
        let attachments = fs.read_dir("/INBOX/000001 Fwd: texte").unwrap();
        assert_eq!(names(&attachments), ["doc.odt"]);
        let address = attachments[0].address.clone();
        fs.set_included_archives(HashMap::from([
            (
                mailbox.address.clone(),
                IncludedElements {
                    archive: 0,
                    embedded: 1,
                },
            ),
            (
                address,
                IncludedElements {
                    archive: 8,
                    embedded: 0,
                },
            ),
        ]));
        let row = fs.read_dir("/INBOX/000001 Fwd: texte").unwrap().remove(0);
        assert_eq!(row.children.map(|c| c.kind), Some(ChildKind::Archive));
        let inside = fs.read_dir("/INBOX/000001 Fwd: texte/doc.odt").unwrap();
        assert!(inside.len() >= 8, "{:?}", names(&inside));
    }

    /// `FORENSICS_PROBE_E01=<image>` `FORENSICS_PROBE_CASE=<case .sqlite>`
    /// `FORENSICS_PROBE_DIRS=<path>;<path>`: lists those paths as the browser does.
    #[test]
    #[ignore]
    fn real_included_listing() {
        let (Ok(image), Ok(case), Ok(dirs)) = (
            std::env::var("FORENSICS_PROBE_E01"),
            std::env::var("FORENSICS_PROBE_CASE"),
            std::env::var("FORENSICS_PROBE_DIRS"),
        ) else {
            return;
        };
        let case = crate::case::Case::open(std::path::Path::new(&case)).unwrap();
        let included = crate::case::file_refs::included_archives(case.connection(), 1).unwrap();
        println!("included: {}", included.len());
        let source: Arc<dyn crate::datasource::DataSource> = Arc::new(
            crate::datasource::ewf_image::EwfDataSource::open(std::path::Path::new(&image))
                .unwrap(),
        );
        let fs = crate::filesystem::FileSystemRegistry::with_defaults()
            .mount(source)
            .unwrap()
            .expect("a filesystem");
        fs.set_included_archives(included.clone());
        // `DUMP:<path in the image>><file to write>`: copies one file out.
        if let Some(spec) = dirs.strip_prefix("DUMP:") {
            let (from, to) = spec.split_once('>').expect("DUMP:<from>><to>");
            let src = fs.open_file(from).unwrap();
            std::fs::write(to, src.read_range(0..src.len()).unwrap()).unwrap();
            return;
        }
        if dirs == "ALL" {
            let conn = case.connection();
            for (address, inc) in &included {
                let path: String = conn
                    .query_row(
                        "SELECT path FROM file_ref WHERE source_id = 1 AND address = ?1 AND deleted_on IS NULL",
                        [address],
                        |r| r.get(0),
                    )
                    .unwrap_or_default();
                let listed = fs.read_dir(&path).map(|l| l.len());
                println!(
                    "{} archive={} emb={} listed={:?} {path}",
                    if listed
                        .as_ref()
                        .is_ok_and(|&n| n == (inc.archive + inc.embedded) as usize)
                    {
                        "ok  "
                    } else {
                        "DIFF"
                    },
                    inc.archive,
                    inc.embedded,
                    listed.map_err(|e| e.to_string()),
                );
            }
            return;
        }
        for d in dirs.split(';') {
            match fs.read_dir(d) {
                Ok(list) => {
                    println!("{d}: {} entries", list.len());
                    for e in list.iter().take(if std::env::var("PROBE_ALLROWS").is_ok() {
                        usize::MAX
                    } else {
                        25
                    }) {
                        println!("  {} [{}] {:?}", e.name, e.address, e.children);
                    }
                }
                Err(e) => println!("{d}: ERR {e}"),
            }
        }
    }

    /// X-Ways' behaviour: an archive shows nothing until its content is
    /// included in the case -- no chevron, not enterable, not reachable by
    /// a composed address -- while a file system's own elements (an NTFS
    /// stream) always are.
    #[test]
    fn an_archive_is_browsable_only_once_included() {
        let stream = fs(&[("/", vec![file(":Zone.Identifier", b"[ZoneTransfer]")])]);
        let inner = fs(&[(
            "/",
            vec![
                file("sample.zip", super::super::archive::zip::tests::SAMPLE),
                holder("plain.bin", b"data", stream),
            ],
        )]);
        let fs = ContainerFs::wrap(Box::new(inner));
        let listing = fs.read_dir("/").unwrap();
        let zip = listing
            .iter()
            .find(|e| e.name == "sample.zip")
            .unwrap()
            .clone();
        assert!(zip.children.is_none(), "not included: no chevron");
        assert!(fs.read_dir("/sample.zip").is_err());
        assert!(fs
            .open_entry("/x", Some(&format!("{}!zip:0", zip.address)))
            .is_err());
        // A stream is the file system's own element: always there.
        assert_eq!(
            names(&fs.read_dir("/plain.bin").unwrap()),
            [":Zone.Identifier"]
        );

        include(fs.as_ref(), &[(&zip.address, 7)]);
        let zip = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "sample.zip")
            .unwrap();
        assert_eq!(
            zip.children,
            Some(ChildInfo {
                kind: ChildKind::Archive,
                count: Some(7)
            })
        );
        assert!(names(&fs.read_dir("/sample.zip").unwrap()).contains(&"stored.txt"));
        // Not the ZIP inside it: that one isn't included.
        let inner_zip = fs
            .read_dir("/sample.zip")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "inner.zip")
            .unwrap();
        assert!(inner_zip.children.is_none());
        assert!(fs.read_dir("/sample.zip/inner.zip").is_err());
        // Back out of the case (a reset): gone again.
        include(fs.as_ref(), &[]);
        assert!(fs.read_dir("/sample.zip").is_err());
    }

    /// A `.tar.gz` is a `.tar` inside a `.gz`: two levels, each format
    /// knowing nothing of the other, by path and by composed address.
    #[test]
    fn a_tar_gz_opens_as_a_tar_inside_a_gz() {
        let tgz: &[u8] = include_bytes!("../../testdata/compressed/sample.tar.gz");
        let inner = fs(&[("/", vec![file("sample.tar.gz", tgz)])]);
        let fs = ContainerFs::wrap(Box::new(inner));
        let row = fs.read_dir("/").unwrap().remove(0);
        include(fs.as_ref(), &[(&row.address, 1)]);
        let tar = fs.read_dir("/sample.tar.gz").unwrap().remove(0);
        assert_eq!(tar.name, "sample.tar");
        include(fs.as_ref(), &[(&row.address, 1), (&tar.address, 4)]);
        let row = fs.read_dir("/").unwrap().remove(0);
        assert_eq!(row.children.unwrap().kind, ChildKind::Archive);
        let tar = fs.read_dir("/sample.tar.gz").unwrap().remove(0);
        assert_eq!(tar.children.unwrap().count, Some(4));
        assert_eq!(
            read(fs.as_ref(), "/sample.tar.gz/sample.tar/hello.txt", None),
            b"hello tar\n"
        );
        let hello = fs
            .read_dir("/sample.tar.gz/sample.tar")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "hello.txt")
            .unwrap();
        assert_eq!(hello.address.matches('!').count(), 2, "{}", hello.address);
        assert_eq!(
            read(fs.as_ref(), "/x", Some(&hello.address)),
            b"hello tar\n"
        );
    }

    /// A file with elements of its own (an NTFS stream) that is also an
    /// included ZIP lists both when entered; the trait's `open_container` --
    /// the volume inventory's route -- still gives only its own elements.
    #[test]
    fn a_zip_with_a_stream_lists_both_but_the_inventory_route_only_the_stream() {
        let stream = fs(&[("/", vec![file(":Zone.Identifier", b"[ZoneTransfer]")])]);
        let inner = fs(&[(
            "/",
            vec![holder(
                "download.zip",
                super::super::archive::zip::tests::SAMPLE,
                stream,
            )],
        )]);
        let fs = ContainerFs::wrap(Box::new(inner));
        let row = fs.read_dir("/").unwrap().remove(0);
        include(fs.as_ref(), &[(&row.address, 7)]);
        let row = fs.read_dir("/").unwrap().remove(0);
        assert_eq!(row.children.unwrap().kind, ChildKind::Archive);
        assert_eq!(row.children.unwrap().count, None);

        let inside = fs.read_dir("/download.zip").unwrap();
        let listed = names(&inside);
        assert!(listed.contains(&":Zone.Identifier"), "{listed:?}");
        assert!(listed.contains(&"stored.txt"), "{listed:?}");
        assert_eq!(
            read(fs.as_ref(), "/download.zip/stored.txt", None),
            b"hello zip\n"
        );
        assert_eq!(
            read(fs.as_ref(), "/download.zip/docs/big.txt", None).len(),
            79_500
        );
        let zone = inside
            .iter()
            .find(|e| e.name == ":Zone.Identifier")
            .unwrap();
        assert_eq!(
            read(fs.as_ref(), "/x", Some(&zone.address)),
            b"[ZoneTransfer]"
        );

        let own = fs.open_container(&row.address).unwrap().unwrap();
        assert_eq!(names(&own.read_dir("/").unwrap()), [":Zone.Identifier"]);
    }

    /// An included ZIP is entered by signature, and an included ZIP inside
    /// it opens by path and by composed address.
    #[test]
    fn a_zip_inside_a_zip_opens_by_path_and_by_address() {
        let inner = fs(&[(
            "/",
            vec![
                file("sample.zip", super::super::archive::zip::tests::SAMPLE),
                file("fake.zip", b"not an archive"),
            ],
        )]);
        let fs = ContainerFs::wrap(Box::new(inner));
        let listing = fs.read_dir("/").unwrap();
        let zip = listing
            .iter()
            .find(|e| e.name == "sample.zip")
            .unwrap()
            .clone();
        let fake = listing
            .iter()
            .find(|e| e.name == "fake.zip")
            .unwrap()
            .clone();
        include(fs.as_ref(), &[(&zip.address, 7), (&fake.address, 1)]);
        // Even listed as included, a ".zip" that isn't one isn't enterable.
        assert!(fs.read_dir("/fake.zip").is_err());
        let inner_zip = fs
            .read_dir("/sample.zip")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "inner.zip")
            .unwrap();
        include(fs.as_ref(), &[(&zip.address, 7), (&inner_zip.address, 1)]);

        let content = fs.open_file("/sample.zip/inner.zip/inner.txt").unwrap();
        assert_eq!(
            content.read_range(0..content.len()).unwrap(),
            b"inside the inner zip\n"
        );
        let level = fs.read_dir("/sample.zip/inner.zip").unwrap();
        let txt = level.iter().find(|e| e.name == "inner.txt").unwrap();
        assert!(txt.address.starts_with(&format!("{}!zip:", zip.address)));
        assert_eq!(txt.address.matches('!').count(), 2, "{}", txt.address);
        let again = fs.open_entry("/x", Some(&txt.address)).unwrap();
        assert_eq!(
            again.read_range(0..again.len()).unwrap(),
            b"inside the inner zip\n"
        );
    }

    /// An AppleDouble `._name` file shows up on any ordinary filesystem
    /// (none of them know the format themselves) -- flagged at listing time
    /// by name, confirmed and entered generically, on the wrapped
    /// filesystem's own bytes, by address alone.
    #[test]
    fn an_appledouble_file_is_flagged_and_enterable_on_any_filesystem() {
        let appledouble = super::super::appledouble::sample_bytes(&[
            (9, &[0u8; 32]),
            (2, &super::super::resource_fork::tests::sample()),
        ]);
        let inner = fs(&[(
            "/",
            vec![
                file("plain.txt", b"real file"),
                file("._plain.txt", &appledouble),
                file(
                    "._orphan.bin",
                    &super::super::appledouble::sample_bytes(&[(9, &[0u8; 32])]),
                ),
            ],
        )]);
        let fs = ContainerFs::wrap(Box::new(inner));

        let listing = fs.read_dir("/").unwrap();
        let companion = listing.iter().find(|e| e.name == "._plain.txt").unwrap();
        assert_eq!(companion.children.unwrap().kind, ChildKind::AppleDouble);
        assert!(
            !companion.attributes.contains(&"orphaned apple double"),
            "plain.txt exists, so this one isn't orphaned"
        );
        let orphan = listing.iter().find(|e| e.name == "._orphan.bin").unwrap();
        assert!(orphan.attributes.contains(&"orphaned apple double"));
        // A real file never gets flagged just for existing.
        let real = listing.iter().find(|e| e.name == "plain.txt").unwrap();
        assert!(real.children.is_none());

        let inside = fs.read_dir("/._plain.txt").unwrap();
        assert_eq!(names(&inside), ["Finder info", "Resource fork"]);
        let rsrc = inside.iter().find(|e| e.name == "Resource fork").unwrap();
        assert!(fs.open_container(&rsrc.address).unwrap().is_some());
    }

    /// A genuinely empty folder is a plain `Ok` listing: one read, no parent
    /// lookups (the slow path used to run for every empty folder of a
    /// volume, which made a full inventory of a real one 4x slower).
    #[test]
    fn an_empty_folder_costs_one_listing() {
        let inner = fs_of_empty_dir();
        let reads = Arc::clone(&inner.reads);
        let fs = ContainerFs::wrap(Box::new(inner));
        assert!(fs.read_dir("/e").unwrap().is_empty());
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_path_that_leads_nowhere_keeps_the_original_error() {
        let fs = sample();
        let err = fs.read_dir("/plain.txt/whatever");
        // `plain.txt` is a file without children: not a container path.
        assert!(err.is_err(), "{err:?}");
        assert!(fs.open_entry("/plain.txt/x", None).is_err());
        assert!(fs.read_dir("/missing").is_err());
        // An empty real directory is still an (empty) directory.
        let empty = ContainerFs::wrap(Box::new(fs_of_empty_dir()));
        assert!(empty.read_dir("/e").unwrap().is_empty());
    }

    fn fs_of_empty_dir() -> MemFs {
        fs(&[("/", vec![dir("e")]), ("/e", vec![])])
    }

    #[test]
    fn nesting_is_bounded() {
        // A chain one deeper than the limit: the last level's children are
        // simply not reachable, never a stack overflow.
        let mut chain = fs(&[("/", vec![file("end", b"!")])]);
        for _ in 0..=MAX_CONTAINER_DEPTH {
            chain = fs(&[("/", vec![holder("n", b"n", chain)])]);
        }
        let fs = ContainerFs::wrap(Box::new(chain));
        let mut path = String::new();
        let mut reached = 0;
        for _ in 0..=MAX_CONTAINER_DEPTH + 1 {
            path.push_str("/n");
            match fs.read_dir(&path) {
                Ok(e) if !e.is_empty() => reached += 1,
                _ => break,
            }
        }
        assert_eq!(reached, MAX_CONTAINER_DEPTH as usize);
    }

    #[test]
    fn a_bang_inside_a_plain_address_is_left_alone() {
        // No container behind the part before the `!`: the address goes to
        // the wrapped filesystem whole (an NTFS stream may be named `a!b`).
        let inner = fs(&[("/", vec![file("x", b"data")])]);
        let fs = ContainerFs::wrap(Box::new(inner));
        assert!(fs.open_entry("/x", Some("mem:/x!odd")).is_err());
        assert_eq!(read(fs.as_ref(), "/x", Some("mem:/x")), b"data");
    }

    #[test]
    fn a_lazy_source_opens_once_and_only_when_read() {
        let opened = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&opened);
        let lazy = LazySource::new("f".into(), 5, true, move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::new(Bytes(
                b"hello".to_vec(),
                element_metadata("f".into(), 5, true),
            )) as Arc<dyn DataSource>)
        });
        assert_eq!(lazy.len(), 5, "the size is known without opening");
        assert_eq!(opened.load(Ordering::SeqCst), 0);
        assert_eq!(lazy.read_range(0..5).unwrap(), b"hello");
        assert_eq!(lazy.read_range(1..3).unwrap(), b"el");
        assert_eq!(opened.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_lazy_source_that_cannot_open_fails_every_read_with_the_reason() {
        let lazy = LazySource::new("f".into(), 5, true, || Err(fs_err("junk chunk table")));
        assert_eq!(lazy.len(), 5);
        for _ in 0..2 {
            let err = lazy.read_range(0..5).unwrap_err().to_string();
            assert!(err.contains("junk chunk table"), "{err}");
        }
    }

    #[test]
    fn a_static_container_serves_its_elements() {
        let src: Arc<dyn DataSource> = Arc::new(Bytes(
            b"fork bytes".to_vec(),
            element_metadata(":rsrc".into(), 10, true),
        ));
        let c = StaticContainer::new(vec![StaticEntry {
            raw: Vec::new(),
            name: ":rsrc".into(),
            address: "rsrc".into(),
            attributes: vec!["resource fork"],
            source: src,
            nested: None,
        }]);
        let listing = c.read_dir("/").unwrap();
        assert_eq!(listing[0].logical_size, 10);
        assert_eq!(listing[0].attributes, ["resource fork"]);
        assert!(c.read_dir("/sub").is_err());
        assert_eq!(read(&c, "/:rsrc", None), b"fork bytes");
        assert_eq!(read(&c, "/anything", Some("rsrc")), b"fork bytes");
        assert!(c.open_file("/nope").is_err());
    }

    // --- forwarding ------------------------------------------------------------

    #[derive(Default)]
    struct Flags {
        scan: AtomicBool,
        preload: AtomicBool,
        link: AtomicBool,
        progress: AtomicBool,
        cache: AtomicBool,
    }

    /// Overrides *every* method with a distinctive answer.
    struct Probe(Arc<Flags>);

    impl FileSystem for Probe {
        fn info(&self) -> Result<FsInfo, ForensicsError> {
            Err(fs_err("probe-info"))
        }
        fn name_compare(&self) -> NameCompare {
            NameCompare::Insensitive
        }
        fn read_dir(&self, _: &str) -> Result<Vec<DirEntry>, ForensicsError> {
            Ok(MemFs::default().listing_of(&[file("probe-read_dir", b"")]))
        }
        fn open_file(&self, _: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
            Err(fs_err("probe-open_file"))
        }
        fn open_entry(
            &self,
            _: &str,
            _: Option<&str>,
        ) -> Result<Box<dyn DataSource>, ForensicsError> {
            Err(fs_err("probe-open_entry"))
        }
        fn root_address(&self) -> String {
            "probe-root".into()
        }
        fn estimated_entries(&self) -> Option<u64> {
            Some(42)
        }
        fn preferred_read_concurrency(&self) -> usize {
            7
        }
        fn attribute_names(&self) -> Vec<&'static str> {
            vec!["probe-attribute"]
        }
        fn record_owner(&self, _: &str, _: u64) -> Option<String> {
            Some("probe-record".into())
        }
        fn deleted_dir_is_intact(&self, _: &str) -> bool {
            false
        }
        fn read_dir_raw(&self, _: &str, _: Option<&str>) -> Result<Vec<DirEntry>, ForensicsError> {
            Ok(MemFs::default().listing_of(&[file("probe-read_dir_raw", b"")]))
        }
        fn extra_metadata(
            &self,
            _: &str,
            _: Option<&str>,
        ) -> Result<Vec<MetadataField>, ForensicsError> {
            Ok(vec![MetadataField::new("probe", "1")])
        }
        fn scan_unreachable(&self, _: &mut dyn FnMut(UnreachableEntry) -> bool) {
            self.0.scan.store(true, Ordering::SeqCst);
        }
        fn has_unreachable_scan(&self) -> bool {
            true
        }
        fn orphans_folder(&self) -> Option<String> {
            Some("probe-orphans".into())
        }
        fn deleted_children(&self, _: &str) -> Option<Vec<DirEntry>> {
            None
        }
        fn preload_unreachable(&self, _: Vec<UnreachableEntry>) {
            self.0.preload.store(true, Ordering::SeqCst);
        }
        fn link_unreachable(&self, _: &mut Vec<UnreachableEntry>) {
            self.0.link.store(true, Ordering::SeqCst);
        }
        fn scan_unreachable_with_progress(
            &self,
            _: &mut dyn FnMut(UnreachableEntry) -> bool,
            progress: &mut dyn FnMut(u64, u64),
        ) {
            progress(1, 2);
            self.0.progress.store(true, Ordering::SeqCst);
        }
        fn install_unreachable_cache(&mut self, _: Arc<std::sync::OnceLock<UnreachableScan>>) {
            self.0.cache.store(true, Ordering::SeqCst);
        }
        fn open_container(
            &self,
            address: &str,
        ) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
            Ok((address == "x")
                .then(|| Box::new(StaticContainer::new(Vec::new())) as Box<dyn FileSystem>))
        }
        fn raw_streams(&self, _: &str, _: Option<&str>) -> Result<Vec<RawStream>, ForensicsError> {
            Ok(vec![RawStream {
                label: "probe-raw".into(),
                source: Arc::new(Bytes(Vec::new(), element_metadata("r".into(), 0, true))),
            }])
        }
    }

    impl MemFs {
        fn listing_of(&self, entries: &[MemEntry]) -> Vec<DirEntry> {
            let f = MemFs {
                dirs: BTreeMap::from([("/".to_string(), entries.to_vec())]),
                reads: Arc::default(),
            };
            f.listing("/")
        }
    }

    /// The wrapper must not silently swap any method for its default -- this
    /// lists every method of the trait and fails if one stops reaching the
    /// wrapped filesystem. (Adding a method to `FileSystem` means adding it
    /// here and in `ContainerFs`.)
    #[test]
    fn every_method_is_forwarded() {
        let flags = Arc::new(Flags::default());
        let mut fs = ContainerFs::wrap(Box::new(Probe(Arc::clone(&flags))));

        assert_eq!(
            fs.info().unwrap_err().to_string(),
            fs_err("probe-info").to_string()
        );
        assert_eq!(fs.name_compare(), NameCompare::Insensitive);
        assert_eq!(names(&fs.read_dir("/").unwrap()), ["probe-read_dir"]);
        let open_file = fs.open_file("/x").err().unwrap().to_string();
        assert!(open_file.contains("probe-open"), "{open_file}");
        let open_entry = fs.open_entry("/x", None).err().unwrap().to_string();
        assert!(open_entry.contains("probe-open_entry"), "{open_entry}");
        assert_eq!(fs.root_address(), "probe-root");
        assert_eq!(fs.estimated_entries(), Some(42));
        assert_eq!(fs.preferred_read_concurrency(), 7);
        assert_eq!(fs.attribute_names(), ["probe-attribute"]);
        assert_eq!(fs.record_owner("a", 0).as_deref(), Some("probe-record"));
        assert!(!fs.deleted_dir_is_intact("a"));
        assert_eq!(
            names(&fs.read_dir_raw("/", None).unwrap()),
            ["probe-read_dir_raw"]
        );
        assert_eq!(fs.extra_metadata("/", None).unwrap()[0].label, "probe");
        assert!(fs.has_unreachable_scan());
        assert_eq!(fs.orphans_folder().as_deref(), Some("probe-orphans"));
        assert!(fs.deleted_children("/").is_none(), "deleted_children");
        assert!(fs.open_container("x").unwrap().is_some());
        assert_eq!(fs.raw_streams("/", None).unwrap()[0].label, "probe-raw");
        assert!(fs.open_container("y").unwrap().is_none());

        fs.scan_unreachable(&mut |_| true);
        assert!(flags.scan.load(Ordering::SeqCst), "scan_unreachable");
        fs.preload_unreachable(Vec::new());
        assert!(flags.preload.load(Ordering::SeqCst), "preload_unreachable");
        fs.link_unreachable(&mut Vec::new());
        assert!(flags.link.load(Ordering::SeqCst), "link_unreachable");
        let mut reported = false;
        fs.scan_unreachable_with_progress(&mut |_| true, &mut |_, _| reported = true);
        assert!(
            flags.progress.load(Ordering::SeqCst) && reported,
            "scan_unreachable_with_progress"
        );
        fs.install_unreachable_cache(Arc::default());
        assert!(
            flags.cache.load(Ordering::SeqCst),
            "install_unreachable_cache"
        );
    }

    /// The files carving found are listed in `[carving]` beside the volume's own
    /// tree, and alone when that tree's root cannot be read.
    #[test]
    fn the_carving_folder_is_listed_with_the_volume_and_alone_when_its_root_fails() {
        use crate::datasource::memory::BytesSource;
        use crate::filesystem::carved::{CarvedFile, CarvedFs};
        let source: Arc<dyn DataSource> =
            Arc::new(BytesSource::named(b"PNGDATA-and-more".to_vec(), "d".into()));
        let carved = || {
            Arc::new(CarvedFs::new(
                Arc::clone(&source),
                vec![CarvedFile {
                    offset: 0,
                    size: 7,
                    kind: "png".into(),
                    extension: "png".into(),
                }],
            ))
        };
        // A readable volume: its own entries, then the folder.
        let fs = ContainerFs::wrap(Box::new(fs(&[("/", vec![file("a.txt", b"hi")])])));
        assert_eq!(names(&fs.read_dir("/").unwrap()), ["a.txt"]);
        fs.set_carved_files(Some(carved()));
        assert_eq!(names(&fs.read_dir("/").unwrap()), ["a.txt", "[carving]"]);
        assert_eq!(names(&fs.read_dir("/[carving]").unwrap()), ["png"]);
        let listed = fs.read_dir("/[carving]/png").unwrap();
        assert_eq!(names(&listed), ["0000000000.png"]);
        assert_eq!(
            read(fs.as_ref(), "/[carving]/png/0000000000.png", None),
            b"PNGDATA"
        );
        assert_eq!(
            read(fs.as_ref(), "/x", Some(&listed[0].address)),
            b"PNGDATA"
        );
        assert_eq!(read(fs.as_ref(), "/a.txt", None), b"hi");
        assert_eq!(
            names(&fs.read_dir_raw("/", None).unwrap()),
            ["a.txt", "[carving]"]
        );
        // A file of the volume opened by its own address is the volume's,
        // whatever its path says (a real folder named `[carving]`).
        let real = fs.read_dir("/").unwrap()[0].address.clone();
        assert_eq!(read(fs.as_ref(), "/[carving]/a.txt", Some(&real)), b"hi");
        // Taken away, it is gone.
        fs.set_carved_files(None);
        assert_eq!(names(&fs.read_dir("/").unwrap()), ["a.txt"]);

        // A volume that mounts but whose root cannot be listed: the folder alone.
        let broken = ContainerFs::wrap(Box::new(fs_without_root()));
        assert!(broken.read_dir("/").is_err());
        broken.set_carved_files(Some(carved()));
        assert_eq!(names(&broken.read_dir("/").unwrap()), ["[carving]"]);
        // Selecting the root, or a folder of the carving, opens nothing: no error.
        assert_eq!(broken.open_file("/").unwrap().len(), 0);
        assert_eq!(broken.open_file("/[carving]/png").unwrap().len(), 0);
        assert_eq!(
            read(broken.as_ref(), "/[carving]/png/0000000000.png", None),
            b"PNGDATA"
        );
    }

    /// A real folder named `[carving]` (in any case, on a volume that ignores
    /// it) keeps its path; the carving takes the next free name, its files
    /// their own addresses.
    #[test]
    fn a_real_carving_folder_keeps_its_path() {
        use crate::datasource::memory::BytesSource;
        use crate::filesystem::carved::{CarvedFile, CarvedFs};
        let source: Arc<dyn DataSource> =
            Arc::new(BytesSource::named(b"PNGDATA-and-more".to_vec(), "d".into()));
        let carved = Arc::new(CarvedFs::new(
            Arc::clone(&source),
            vec![CarvedFile {
                offset: 0,
                size: 7,
                kind: "png".into(),
                extension: "png".into(),
            }],
        ));
        let fs = ContainerFs::wrap(Box::new(fs(&[
            ("/", vec![dir("[carving]"), dir("[carving] (2)")]),
            ("/[carving]", vec![file("mine.txt", b"real")]),
            ("/[carving] (2)", vec![]),
        ])));
        fs.set_carved_files(Some(carved));
        let root = fs.read_dir("/").unwrap();
        assert_eq!(
            names(&root),
            ["[carving]", "[carving] (2)", "[carving] (3)"]
        );
        assert!(root[2].address.starts_with("carve:dir:"));
        assert!(!root[0].address.starts_with("carve:"));
        assert_eq!(names(&fs.read_dir("/[carving]").unwrap()), ["mine.txt"]);
        assert_eq!(read(fs.as_ref(), "/[carving]/mine.txt", None), b"real");
        assert_eq!(names(&fs.read_dir("/[carving] (3)").unwrap()), ["png"]);
        let listed = fs.read_dir("/[carving] (3)/png").unwrap();
        assert_eq!(names(&listed), ["0000000000.png"]);
        assert_eq!(
            read(fs.as_ref(), "/[carving] (3)/png/0000000000.png", None),
            b"PNGDATA"
        );
        assert_eq!(
            read(fs.as_ref(), "/x", Some(&listed[0].address)),
            b"PNGDATA"
        );
        assert_eq!(
            names(&fs.read_dir_raw("/[carving]", None).unwrap()),
            ["mine.txt"]
        );
    }

    /// Real volumes (`testdata/*_root_names.img.gz`, `ntfs_orphans_name`,
    /// made by `mkfs`) whose root holds real files named like the virtual
    /// files the readers add there: each keeps its name and its path, opens by
    /// it; the virtual one shows as `<name> (2)` and opens by that too, or by
    /// its address.
    #[test]
    fn a_real_file_named_like_a_virtual_one_keeps_its_path() {
        use crate::datasource::file_source::FileDataSource;
        use std::io::Read as _;
        let fixtures: [(&[u8], &str); 5] = [
            (
                include_bytes!("../../testdata/fat_root_names.img.gz"),
                "Boot sector",
            ),
            (
                include_bytes!("../../testdata/exfat_root_names.img.gz"),
                "Boot sector",
            ),
            (
                include_bytes!("../../testdata/ext4_root_names.img.gz"),
                "Superblock",
            ),
            (
                include_bytes!("../../testdata/ntfs_orphans_name.img.gz"),
                "Free space",
            ),
            (
                include_bytes!("../../testdata/hfsplus_root_names.img.gz"),
                "Volume Header",
            ),
        ];
        let dir = tempfile::tempdir().unwrap();
        for (i, (gz, other)) in fixtures.into_iter().enumerate() {
            let mut bytes = Vec::new();
            flate2::read::GzDecoder::new(gz)
                .read_to_end(&mut bytes)
                .unwrap();
            let path = dir.path().join(format!("{i}.img"));
            std::fs::write(&path, &bytes).unwrap();
            let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
            let fs = crate::filesystem::FileSystemRegistry::with_defaults()
                .mount(source)
                .unwrap()
                .unwrap();
            let kind = fs.info().unwrap().fs_type;
            let root = fs.read_dir("/").unwrap();
            for name in ["Free space", other] {
                let real = root
                    .iter()
                    .find(|e| e.name == name)
                    .unwrap_or_else(|| panic!("{kind}: {name} in {:?}", names(&root)));
                assert!(!real.virtual_file, "{kind}: {name}");
                let expected = if name == "Free space" {
                    b"real free\n".to_vec()
                } else {
                    format!("real {name}\n").into_bytes()
                };
                // By its path alone, and by its address.
                assert_eq!(
                    read(fs.as_ref(), &format!("/{name}"), None),
                    expected,
                    "{kind}"
                );
                assert_eq!(
                    read(fs.as_ref(), &format!("/{name}"), Some(&real.address)),
                    expected,
                    "{kind}"
                );
                // The virtual one, as `<name> (2)`.
                let alias = format!("{name} (2)");
                let v = root
                    .iter()
                    .find(|e| e.name == alias)
                    .unwrap_or_else(|| panic!("{kind}: {alias} in {:?}", names(&root)));
                assert!(v.virtual_file && is_virtual_address(&v.address), "{kind}");
                let by_path = fs.open_file(&format!("/{alias}")).unwrap();
                let by_address = fs
                    .open_entry(&format!("/{alias}"), Some(&v.address))
                    .unwrap();
                assert_eq!(by_path.len(), v.logical_size, "{kind}: {alias}");
                assert_eq!(by_address.len(), v.logical_size, "{kind}: {alias}");
                assert_ne!(
                    by_path.read_range(0..by_path.len().min(64)).unwrap(),
                    expected,
                    "{kind}: {alias} is the real file"
                );
            }
        }
    }

    fn fs_without_root() -> MemFs {
        fs(&[("/elsewhere", vec![])])
    }
}
