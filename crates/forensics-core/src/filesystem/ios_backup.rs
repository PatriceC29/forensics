//! An iPhone/iPad backup made by iTunes or Finder (`MobileSync/Backup/<UDID>`)
//! as a read-only volume, laid out as the device's own file system.
//!
//! A backup keeps no tree: every file sits flat in `<id[0..2]>/<id>` and
//! `Manifest.db` (a SQLite database, read by this application's own reader)
//! says which `domain` and `relativePath` each `fileID` (SHA-1 of
//! `domain-relativePath`) stands for. The volume rebuilds the device's
//! paths from them (`HomeDomain` + `Library/SMS/sms.db` is
//! `/private/var/mobile/Library/SMS/sms.db`), so that the rules written for
//! a phone's file-system extraction (`artifacts::ios`, the messengers)
//! recognise the files unchanged.
//!
//! Addresses: a file is `ibk:<fileID>` (stable, and the name of its bytes in
//! the backup), a folder `ibkd:<device path>`: folders of different domains
//! merge (`HomeDomain` and `MediaDomain` both live below
//! `/private/var/mobile`), so a folder is its path. The backup's own
//! `Info.plist`, `Manifest.plist` and `Status.plist` are listed under
//! `/_Backup` (`ibk:!<name>`).
//!
//! Not read: an encrypted backup (its `Manifest.db` is encrypted with a key
//! the password unlocks -- refused with a message saying so) and the
//! `Manifest.mbdb` of iOS 9 and older.

mod keybag;
pub(crate) mod keychain;

use std::collections::HashMap;
use std::sync::Arc;

use self::keybag::{CbcSource, ClassKeys, Keybag};
use super::host::HostFolderFs;
use super::{
    DirEntry, FileSystem, FsCreated, FsInfo, FsProperty, FsPropertyValue, MetadataField,
    NameCompare, TimeBasis,
};
use crate::datasource::memory::BytesSource;
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::keyed_archive::KeyedArchive;
use crate::sqlite::{table_columns, Database, Value};

fn fs_err(msg: impl Into<String>) -> ForensicsError {
    ForensicsError::FileSystem(msg.into())
}

/// Entries kept at most: a backup of a full phone holds a few hundred
/// thousand; the bound is what the damaged `Manifest.db` cannot exceed.
const MAX_ENTRIES: usize = 3_000_000;
/// Segments of one path at most (the folders are made recursively).
const MAX_DEPTH: usize = 128;
/// An `MBFile` record is a few hundred bytes.
const MAX_RECORD: usize = 64 * 1024;
const MAX_PLIST: u64 = 16 * 1024 * 1024;

/// The files of the backup's top folder shown under [`META_DIR`].
const META_FILES: [&str; 3] = ["Info.plist", "Manifest.plist", "Status.plist"];
const META_DIR: &str = "/_Backup";
/// The keychain a backup keeps, and the file (JSON) this application writes it out in.
const KEYCHAIN_PATH: &str = "/private/var/Keychains/keychain-backup.plist";
const KEYCHAIN_NAME: &str = "keychain-backup (decrypted).json";

const FLAG_FILE: i64 = 1;
const FLAG_DIR: i64 = 2;
const FLAG_LINK: i64 = 4;

/// Where a domain lives on the device. `rel` is the domain's own relative
/// path, appended by the caller.
fn domain_root(domain: &str) -> String {
    const MOBILE: &str = "/private/var/mobile";
    if let Some(app) = domain.strip_prefix("AppDomainGroup-") {
        return format!("{MOBILE}/Containers/Shared/AppGroup/{app}");
    }
    if let Some(app) = domain.strip_prefix("AppDomainPlugin-") {
        return format!("{MOBILE}/Containers/Data/PluginKitPlugin/{app}");
    }
    if let Some(app) = domain.strip_prefix("AppDomain-") {
        return format!("{MOBILE}/Containers/Data/Application/{app}");
    }
    if let Some(g) = domain.strip_prefix("SysSharedContainerDomain-") {
        return format!("/private/var/containers/Shared/SystemGroup/{g}");
    }
    if let Some(g) = domain.strip_prefix("SysContainerDomain-") {
        return format!("/private/var/containers/Data/System/{g}");
    }
    match domain {
        "HomeDomain" | "MediaDomain" | "CameraRollDomain" | "HealthDomain" => MOBILE.to_string(),
        "WirelessDomain" => "/private/var/wireless".to_string(),
        "SystemPreferencesDomain" => "/private/var/preferences".to_string(),
        "RootDomain" => "/private/var/root".to_string(),
        "KeychainDomain" => "/private/var/Keychains".to_string(),
        "DatabaseDomain" => "/private/var/db".to_string(),
        "ManagedPreferencesDomain" => "/private/var/Managed Preferences".to_string(),
        "MobileDeviceDomain" => "/private/var/MobileDevice".to_string(),
        "InstallDomain" => "/private/var/installd".to_string(),
        "ProtectedDomain" => "/private/var/protected".to_string(),
        // Unknown: kept apart, by its own name, rather than guessed.
        other => format!("/Domains/{}", other.replace('/', "_")),
    }
}

/// `HealthDomain` and `Media` files keep their folder in the relative path
/// (`Media/DCIM`, `Health/healthdb.sqlite`), except Health's, which lives in
/// `Library`.
fn device_path(domain: &str, rel: &str) -> Option<String> {
    let mut path = domain_root(domain);
    if domain == "HealthDomain" {
        path.push_str("/Library");
    }
    let mut depth = 0;
    for seg in rel.split('/') {
        // Nothing may climb out of its domain, or be nothing.
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        depth += 1;
        path.push('/');
        path.push_str(seg);
    }
    (depth <= MAX_DEPTH).then_some(path)
}

fn segments(path: &str) -> Option<Vec<&str>> {
    let s: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    (!s.iter().any(|s| *s == ".." || *s == ".")).then_some(s)
}

struct Node {
    name: String,
    dir: bool,
    link: bool,
    /// The backup's name for the bytes; empty for a folder no row stands for.
    file_id: String,
    domain: u16,
    /// Path relative to the domain, as `Manifest.db` has it.
    rel: Box<str>,
    size: u64,
    modified: Option<i64>,
    created: Option<i64>,
    changed: Option<i64>,
    children: Vec<u32>,
}

impl Node {
    fn folder(name: &str) -> Self {
        Node {
            name: name.to_string(),
            dir: true,
            link: false,
            file_id: String::new(),
            domain: u16::MAX,
            rel: "".into(),
            size: 0,
            modified: None,
            created: None,
            changed: None,
            children: Vec::new(),
        }
    }
}

/// What an `MBFile` record (an `NSKeyedArchiver` plist) says of a file.
#[derive(Default)]
struct Record {
    size: u64,
    modified: Option<i64>,
    created: Option<i64>,
    changed: Option<i64>,
    /// `EncryptionKey` of an encrypted backup's file: protection class and
    /// wrapped key.
    key: Option<Vec<u8>>,
}

fn record(blob: &[u8]) -> Record {
    let mut out = Record::default();
    if blob.len() > MAX_RECORD {
        return out;
    }
    let Ok(doc) = crate::util::plist_value(blob) else {
        return out;
    };
    let Some(archive) = KeyedArchive::new(&doc) else {
        return out;
    };
    let Some(root) = archive.root() else {
        return out;
    };
    let int = |name: &str| {
        archive
            .field(root, name)
            .and_then(plist::Value::as_signed_integer)
    };
    out.size = int("Size").and_then(|s| u64::try_from(s).ok()).unwrap_or(0);
    // A zero date is "never set", not 1970.
    let date = |name: &str| int(name).filter(|d| *d > 0);
    out.modified = date("LastModified");
    out.created = date("Birth");
    out.changed = date("LastStatusChange");
    out.key = archive
        .field(root, "EncryptionKey")
        .and_then(plist::Value::as_dictionary)
        .and_then(|d| d.get("NS.data"))
        .and_then(plist::Value::as_data)
        .map(<[u8]>::to_vec);
    out
}

/// A backup's folder on some volume, and the device tree rebuilt from its
/// `Manifest.db`.
pub struct IosBackupFs {
    store: Arc<dyn FileSystem>,
    /// The backup's folder in `store`.
    dir: String,
    nodes: Vec<Node>,
    by_path: HashMap<String, u32>,
    domains: Vec<String>,
    info: BackupInfo,
    /// An encrypted backup: its class keys, and each file's wrapped key by
    /// `fileID`.
    keys: Option<ClassKeys>,
    /// The password that opened an encrypted backup (one of the case's secrets, or
    /// typed for the session): shown in the volume's properties.
    password: Option<String>,
    /// The backup's keychain written out in the clear (`/_Backup`), when the
    /// backup is encrypted and its password opened some items.
    keychain: Option<Arc<Vec<u8>>>,
    file_keys: HashMap<Box<str>, Box<[u8]>>,
    /// What of `Manifest.db` could not be read (`job::left_out`): files missing
    /// from the tree, said in the volume's properties.
    left_out: Vec<String>,
    /// The `fileID` of each symbolic link: the backup keeps no file for one.
    links: std::collections::HashSet<Box<str>>,
    /// The files each of the folder's 256 subfolders (`00` to `ff`) really holds,
    /// listed the first time one is asked for: a file the manifest names and the
    /// folder lacks is refused at once. An iMazing version keeps only what changed
    /// (55 000 of 55 000 files missing in some): each missing file sent to the
    /// volume cost a listing of every folder on its path (`ContainerFs` looking for
    /// an archive to enter), a second a file, 50 hours of a case's indexing.
    present: Vec<std::sync::OnceLock<std::collections::HashSet<Box<str>>>>,
}

/// `Info.plist` and `Manifest.plist`: what the backup says of its phone.
#[derive(Default)]
struct BackupInfo {
    device_name: Option<String>,
    /// The model as people say it (`iPhone 13 Pro Max`).
    product_name: Option<String>,
    /// The model's identifier (`iPhone14,3`).
    product_type: Option<String>,
    product_version: Option<String>,
    build: Option<String>,
    serial: Option<String>,
    imei: Option<String>,
    phone: Option<String>,
    udid: Option<String>,
    backup_date: Option<String>,
    encrypted: bool,
    /// `Manifest.plist`'s `BackupKeyBag` and `ManifestKey`.
    keybag: Option<Vec<u8>>,
    manifest_key: Option<Vec<u8>>,
}

fn read_plist(store: &dyn FileSystem, path: &str) -> Option<plist::Value> {
    let src = store.open_file(path).ok()?;
    if src.len() > MAX_PLIST {
        return None;
    }
    let bytes = src.read_range(0..src.len()).ok()?;
    crate::util::plist_value(bytes).ok()
}

impl BackupInfo {
    fn read(store: &dyn FileSystem, dir: &str) -> Self {
        let mut info = BackupInfo::default();
        // `info.plist` in a UFED extraction's backup.
        let plist = read_plist(store, &join(dir, "Info.plist"))
            .or_else(|| read_plist(store, &join(dir, "info.plist")));
        if let Some(d) = plist {
            if let Some(d) = d.as_dictionary() {
                let text = |k: &str| {
                    d.get(k)
                        .and_then(plist::Value::as_string)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                };
                info.device_name = text("Device Name");
                info.product_name = text("Product Name");
                info.product_type = text("Product Type");
                info.product_version = text("Product Version");
                info.build = text("Build Version");
                info.serial = text("Serial Number");
                info.imei = text("IMEI");
                info.phone = text("Phone Number");
                info.udid = text("Unique Identifier").or_else(|| text("Target Identifier"));
                // `2024-05-01T10:20:30Z`, as a naive UTC string.
                info.backup_date = d
                    .get("Last Backup Date")
                    .and_then(plist::Value::as_date)
                    .map(|t| t.to_xml_format().replace('T', " ").replace('Z', ""))
                    .map(|s| s.chars().take(19).collect());
            }
        }
        if let Some(d) = read_plist(store, &join(dir, "Manifest.plist")) {
            info.encrypted = d
                .as_dictionary()
                .and_then(|d| d.get("IsEncrypted"))
                .and_then(plist::Value::as_boolean)
                .unwrap_or(false);
            let data = |k: &str| {
                d.as_dictionary()
                    .and_then(|d| d.get(k))
                    .and_then(plist::Value::as_data)
                    .map(<[u8]>::to_vec)
            };
            info.keybag = data("BackupKeyBag");
            info.manifest_key = data("ManifestKey");
        }
        info
    }
}

impl BackupInfo {
    /// What tells one backup from another in a list: the phone's name, its model
    /// and when the backup was made -- `iPhone · iPhone 13 Pro Max · 2025-01-02
    /// 03:04:05 UTC` (the date of `Info.plist` is UTC). `None` when the backup
    /// says none of the three.
    fn label(&self) -> Option<String> {
        let model = self.product_name.as_ref().or(self.product_type.as_ref());
        let date = self.backup_date.as_ref().map(|d| format!("{d} UTC"));
        let parts: Vec<&str> = [self.device_name.as_deref(), model.map(String::as_str)]
            .into_iter()
            .flatten()
            .chain(date.as_deref())
            .collect();
        (!parts.is_empty()).then(|| parts.join(" · "))
    }
}

fn join(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}

/// Whether `fileID` names bytes of the backup (a hex string, never a path).
fn is_file_id(id: &str) -> bool {
    id.len() >= 2 && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// What the refusal of an encrypted backup no password of the case opens
/// starts with: the interface, which only receives strings, tells a locked
/// volume (to ask for a password) by it (`ui/src/utils/lockedVolume.ts`).
const LOCKED_MARK: &str = "sauvegarde iOS chiffrée : aucun des";

fn locked(tried: usize) -> ForensicsError {
    ForensicsError::VolumeLocked(format!(
        "{LOCKED_MARK} {tried} secrets du cas ne l'ouvre. \
         Ajoutez le mot de passe de la sauvegarde aux secrets du cas."
    ))
}

impl IosBackupFs {
    /// The backup in the host folder `path`.
    pub fn open_host(path: &std::path::Path) -> Result<Self, ForensicsError> {
        Self::open_in(Arc::new(HostFolderFs::open(path)?), "/")
    }

    /// The backup in folder `dir` of `store` (a volume of the case). An
    /// encrypted one is opened with the case's passwords
    /// (`crypto::document_passwords`), or refused as locked.
    pub fn open_in(store: Arc<dyn FileSystem>, dir: &str) -> Result<Self, ForensicsError> {
        Self::open_preferring(store, dir, None)
    }

    /// [`open_in`](Self::open_in), `first` -- the password recorded as opening
    /// this backup -- tried before the others, then those that opened a backup
    /// this session, then the case's in their order: each wrong one costs a
    /// deliberately slow derivation (a second or more), and a case's trousseau
    /// can hold thousands.
    pub fn open_preferring(
        store: Arc<dyn FileSystem>,
        dir: &str,
        first: Option<&str>,
    ) -> Result<Self, ForensicsError> {
        let mut order: Vec<String> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for p in first
            .map(str::to_string)
            .into_iter()
            .chain(keybag::passwords_that_opened())
            .chain(crate::crypto::document_passwords::get())
        {
            if seen.insert(p.clone()) {
                order.push(p);
            }
        }
        Self::open_inner(store, dir, &order, true, usize::from(first.is_some()))
    }

    /// [`open_in`](Self::open_in), with `passwords` to try (and those only: no
    /// key bag remembered from the session).
    pub fn open_with(
        store: Arc<dyn FileSystem>,
        dir: &str,
        passwords: &[String],
    ) -> Result<Self, ForensicsError> {
        Self::open_inner(store, dir, passwords, false, 0)
    }

    /// `remembered`: a key bag opened earlier this session opens without a
    /// derivation, and one opened now is remembered. `leading`: how many of the
    /// first `passwords` are tried one at a time before the others (the recorded one).
    fn open_inner(
        store: Arc<dyn FileSystem>,
        dir: &str,
        passwords: &[String],
        remembered: bool,
        leading: usize,
    ) -> Result<Self, ForensicsError> {
        let info = BackupInfo::read(store.as_ref(), dir);
        let mut manifest: Arc<dyn DataSource> = Arc::from(
            store
                .open_file(&join(dir, "Manifest.db"))
                .map_err(|e| fs_err(format!("no Manifest.db (iOS 10 or newer only): {e}")))?,
        );
        let mut keys = None;
        let mut password = None;
        if info.encrypted {
            let raw = info.keybag.as_deref().unwrap_or_default();
            // Opened earlier this session: no derivation at all. Otherwise the
            // passwords, and the one that opens it is remembered.
            let (class_keys, found) = match keybag::opened(raw).filter(|_| remembered) {
                Some(done) => done,
                None => {
                    let (keys, which) = Keybag::parse(raw)
                        .ok_or_else(|| fs_err("encrypted iOS backup: unreadable key bag"))?
                        .unlock_leading(passwords, leading)
                        .ok_or_else(|| locked(passwords.len()))?;
                    let p = passwords.get(which).cloned().unwrap_or_default();
                    if remembered {
                        keybag::remember(raw, &keys, &p);
                    }
                    (keys, p)
                }
            };
            let which_password = found;
            manifest = Arc::new(
                info.manifest_key
                    .as_deref()
                    .and_then(|k| class_keys.unwrap(k))
                    .and_then(|k| CbcSource::new(manifest.clone(), k))
                    .ok_or_else(|| fs_err("encrypted iOS backup: unreadable Manifest.db"))?,
            );
            keys = Some(class_keys);
            password = Some(which_password);
        }
        let db = Database::open(manifest, None)?;
        let mut fs = IosBackupFs {
            store,
            dir: dir.to_string(),
            nodes: vec![Node::folder("")],
            by_path: HashMap::from([("/".to_string(), 0)]),
            domains: Vec::new(),
            info,
            keys,
            password,
            keychain: None,
            file_keys: HashMap::new(),
            left_out: Vec::new(),
            links: Default::default(),
            present: (0..256).map(|_| std::sync::OnceLock::new()).collect(),
        };
        let (loaded, left_out) = crate::job::noting_left_out(|| fs.load(&db));
        loaded?;
        for what in &left_out {
            tracing::warn!(dir, "iOS backup: Manifest.db read in part: {what}");
        }
        fs.left_out = left_out;
        fs.add_meta_files();
        fs.add_keychain();
        Ok(fs)
    }

    /// The plaintext of a keychain item of an encrypted backup (`v_Data` of
    /// `keychain-backup.plist`), when the backup's password opened the item's class.
    pub fn open_keychain_item(&self, v_data: &[u8]) -> Option<Vec<u8>> {
        self.keys.as_ref()?.open_keychain_item(v_data)
    }

    /// The password that opened this backup (none for one not encrypted).
    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }

    /// Whether `password` opens the encrypted backup in `dir` of `store`
    /// (false for one that is not encrypted: nothing to open).
    pub fn password_opens(
        store: &dyn FileSystem,
        dir: &str,
        password: &str,
    ) -> Result<bool, ForensicsError> {
        let info = BackupInfo::read(store, dir);
        if !info.encrypted {
            return Ok(false);
        }
        let raw = info.keybag.as_deref().unwrap_or_default();
        let bag =
            Keybag::parse(raw).ok_or_else(|| fs_err("encrypted iOS backup: unreadable key bag"))?;
        // The derivation costs seconds: a password that opens the backup is remembered for the session
        // (memory only), so that opening the backup with it next costs none.
        Ok(match bag.unlock(password) {
            Some(keys) => {
                keybag::remember(raw, &keys, password);
                true
            }
            None => false,
        })
    }

    fn domain_index(&mut self, domain: &str) -> u16 {
        if let Some(i) = self.domains.iter().position(|d| d == domain) {
            return i as u16;
        }
        // A backup has a few dozen domains; a damaged one cannot have more.
        if self.domains.len() >= u16::MAX as usize - 1 {
            return u16::MAX - 1;
        }
        self.domains.push(domain.to_string());
        (self.domains.len() - 1) as u16
    }

    fn load(&mut self, db: &Database) -> Result<(), ForensicsError> {
        let table = db
            .table("Files")?
            .ok_or_else(|| fs_err("Manifest.db has no Files table"))?;
        let cols = table_columns(&table.sql);
        let at = |name: &str| cols.iter().position(|c| c.eq_ignore_ascii_case(name));
        let (Some(id), Some(dom), Some(rel), Some(flags)) =
            (at("fileID"), at("domain"), at("relativePath"), at("flags"))
        else {
            return Err(fs_err("Manifest.db: unexpected Files columns"));
        };
        let file = at("file");
        let mut count = 0usize;
        db.scan(table.root, &mut |_, values| {
            count += 1;
            let text = |i: usize| match values.get(i) {
                Some(Value::Text(t)) => Some(t.as_str()),
                _ => None,
            };
            let (Some(file_id), Some(domain)) = (text(id), text(dom)) else {
                return count < MAX_ENTRIES;
            };
            let rel_path = text(rel).unwrap_or("");
            let flag = match values.get(flags) {
                Some(Value::Int(f)) => *f,
                _ => 0,
            };
            let rec = match file.and_then(|f| values.get(f)) {
                Some(Value::Blob(b)) => record(b),
                _ => Record::default(),
            };
            self.insert(file_id, domain, rel_path, flag, rec);
            count < MAX_ENTRIES
        })?;
        Ok(())
    }

    fn insert(&mut self, file_id: &str, domain: &str, rel: &str, flag: i64, mut rec: Record) {
        let Some(path) = device_path(domain, rel) else {
            return;
        };
        let domain_i = self.domain_index(domain);
        if flag == FLAG_DIR {
            let i = self.folder(&path);
            let n = &mut self.nodes[i as usize];
            if n.file_id.is_empty() {
                n.file_id = file_id.to_string();
                n.domain = domain_i;
                n.rel = rel.into();
            }
            n.modified = n.modified.or(rec.modified);
            n.created = n.created.or(rec.created);
            n.changed = n.changed.or(rec.changed);
            return;
        }
        if flag != FLAG_FILE && flag != FLAG_LINK {
            return;
        }
        // A file is never made over another entry of the same path.
        if self.by_path.contains_key(&path) {
            return;
        }
        let Some((parent, name)) = path.rsplit_once('/') else {
            return;
        };
        let parent = self.folder(if parent.is_empty() { "/" } else { parent });
        if let Some(key) = rec.key.take() {
            self.file_keys.insert(file_id.into(), key.into());
        }
        if flag == FLAG_LINK {
            self.links.insert(file_id.into());
        }
        let i = self.nodes.len() as u32;
        self.nodes.push(Node {
            name: name.to_string(),
            dir: false,
            link: flag == FLAG_LINK,
            file_id: file_id.to_string(),
            domain: domain_i,
            rel: rel.into(),
            size: rec.size,
            modified: rec.modified,
            created: rec.created,
            changed: rec.changed,
            children: Vec::new(),
        });
        self.nodes[parent as usize].children.push(i);
        self.by_path.insert(path, i);
    }

    /// The folder at `path`, with its parents, made when missing.
    fn folder(&mut self, path: &str) -> u32 {
        if let Some(&i) = self.by_path.get(path) {
            return i;
        }
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = self.folder(if parent.is_empty() { "/" } else { parent });
        let i = self.nodes.len() as u32;
        self.nodes.push(Node::folder(name));
        self.nodes[parent as usize].children.push(i);
        self.by_path.insert(path.to_string(), i);
        i
    }

    /// The backup's own plists, beside the device's tree.
    fn add_meta_files(&mut self) {
        let folder = self.folder(META_DIR);
        for name in META_FILES {
            let Ok(src) = self.store.open_file(&join(&self.dir, name)) else {
                continue;
            };
            let i = self.nodes.len() as u32;
            self.nodes.push(Node {
                name: name.to_string(),
                dir: false,
                link: false,
                file_id: format!("!{name}"),
                domain: u16::MAX,
                rel: "".into(),
                size: src.len(),
                modified: None,
                created: None,
                changed: None,
                children: Vec::new(),
            });
            self.nodes[folder as usize].children.push(i);
            self.by_path.insert(format!("{META_DIR}/{name}"), i);
        }
    }

    /// An encrypted backup's keychain, opened with its class keys: a file of its own
    /// beside the backup's (the original stays what it is).
    fn add_keychain(&mut self) {
        let Some(keys) = &self.keys else {
            return;
        };
        let Some(&original) = self.by_path.get(KEYCHAIN_PATH) else {
            return;
        };
        let Ok(raw) = self.open_id(&self.nodes[original as usize].file_id.clone()) else {
            return;
        };
        let len = raw.len().min(MAX_PLIST);
        let Ok(bytes) = raw.read_range(0..len) else {
            return;
        };
        let Some(plain) = keychain::decrypted(&bytes, keys) else {
            return;
        };
        let folder = self.folder(META_DIR);
        let i = self.nodes.len() as u32;
        self.nodes.push(Node {
            name: KEYCHAIN_NAME.to_string(),
            dir: false,
            link: false,
            file_id: "!keychain".to_string(),
            domain: u16::MAX,
            rel: "".into(),
            size: plain.len() as u64,
            modified: self.nodes[original as usize].modified,
            created: None,
            changed: None,
            children: Vec::new(),
        });
        self.nodes[folder as usize].children.push(i);
        self.by_path
            .insert(format!("{META_DIR}/{KEYCHAIN_NAME}"), i);
        self.keychain = Some(Arc::new(plain));
    }

    fn lookup(&self, path: &str) -> Result<&Node, ForensicsError> {
        let segs = segments(path).ok_or_else(|| fs_err("path outside the backup"))?;
        let key = format!("/{}", segs.join("/"));
        self.by_path
            .get(&key)
            .map(|&i| &self.nodes[i as usize])
            .ok_or_else(|| fs_err(format!("{path}: no such file")))
    }

    /// The device path of folder `n` is not stored: it is walked down from
    /// the listing's own path.
    fn entry(&self, dir: &str, n: &Node) -> DirEntry {
        let when = |t: Option<i64>| t.and_then(super::archive::unix_utc);
        let mut meta = Vec::new();
        if let Some(domain) = self.domains.get(n.domain as usize) {
            meta.push(MetadataField::new("Backup domain", domain.clone()));
            meta.push(MetadataField::new("Backup path", n.rel.to_string()));
        }
        if !n.file_id.is_empty() && !n.file_id.starts_with('!') {
            meta.push(MetadataField::new("Backup file ID", n.file_id.clone()));
        }
        if let Some(c) = n.changed.and_then(super::archive::unix_utc) {
            meta.push(MetadataField::timestamp("Status changed", c));
        }
        let size = if n.dir || n.link { 0 } else { n.size };
        DirEntry {
            time_basis: None,
            name: n.name.clone(),
            is_dir: n.dir,
            logical_size: size,
            physical_size: size,
            created: when(n.created),
            modified: when(n.modified),
            accessed: None,
            attributes: if n.link { vec!["symlink"] } else { Vec::new() },
            node_id: 0,
            clusters_used: 0,
            deleted: false,
            recovery_status: None,
            virtual_file: false,
            filesystem_metadata: meta,
            extended_attributes: Vec::new(),
            address: if n.dir {
                format!("ibkd:{}/{}", dir.trim_end_matches('/'), n.name)
            } else {
                format!("ibk:{}", n.file_id)
            },
            children: None,
        }
    }

    /// Whether the backup's folder holds the file `id` (a `fileID`: 40 hex digits).
    fn in_folder(&self, id: &str) -> bool {
        let Some(slot) = u8::from_str_radix(&id[..2], 16)
            .ok()
            .and_then(|i| self.present.get(i as usize))
        else {
            return false;
        };
        slot.get_or_init(|| {
            self.store
                .read_dir(&join(&self.dir, &id[..2].to_ascii_lowercase()))
                .unwrap_or_default()
                .into_iter()
                .filter(|e| !e.is_dir && !e.deleted)
                .map(|e| e.name.to_ascii_lowercase().into_boxed_str())
                .collect()
        })
        .contains(id.to_ascii_lowercase().as_str())
    }

    fn open_id(&self, id: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        if id == "!keychain" {
            return self
                .keychain
                .as_ref()
                .map(|k| Box::new(BytesSource::new(k.to_vec())) as Box<dyn DataSource>)
                .ok_or_else(|| fs_err("no keychain"));
        }
        if let Some(name) = id.strip_prefix('!') {
            if !META_FILES.contains(&name) {
                return Err(fs_err("no such file"));
            }
            return self.store.open_file(&join(&self.dir, name));
        }
        if !is_file_id(id) {
            return Err(fs_err("not a backup file ID"));
        }
        // A symbolic link has no file in the backup, only its manifest record:
        // no bytes, however it is asked for (by address, as the browser does).
        if self.links.contains(id) {
            return Ok(Box::new(BytesSource::new(Vec::new())));
        }
        if !self.in_folder(id) {
            return Err(fs_err(format!(
                "the backup's folder has no file {id} (a backup may leave some out; an iMazing version keeps only what changed)"
            )));
        }
        let stored = self
            .store
            .open_file(&join(&self.dir, &format!("{}/{id}", &id[..2])))
            .map_err(|e| {
                fs_err(format!(
                    "the backup's folder has no file {id} (a backup may leave some out): {e}"
                ))
            })?;
        let Some(keys) = &self.keys else {
            return Ok(stored);
        };
        // Encrypted: the file's own key, unwrapped by its class key.
        let key = self
            .file_keys
            .get(id)
            .and_then(|wrapped| keys.unwrap(wrapped))
            .ok_or_else(|| fs_err("no key for this file in the backup"))?;
        Ok(Box::new(
            CbcSource::new(Arc::from(stored), key)
                .ok_or_else(|| fs_err("this file does not decrypt (damaged, or a wrong key)"))?,
        ))
    }
}

impl FileSystem for IosBackupFs {
    /// The volume the backup is in is read: its own concurrency (NTFS: 4).
    fn preferred_read_concurrency(&self) -> usize {
        self.store.preferred_read_concurrency()
    }

    fn info(&self) -> Result<FsInfo, ForensicsError> {
        let i = &self.info;
        let text = |key: &'static str, v: &Option<String>| {
            v.as_ref().map(|v| FsProperty {
                key,
                value: FsPropertyValue::Text(v.clone()),
            })
        };
        let mut properties: Vec<FsProperty> = [
            text("backupDevice", &i.device_name),
            text(
                "backupModel",
                &i.product_name.clone().or(i.product_type.clone()),
            ),
            // The identifier too when the model has a name of its own.
            text(
                "backupModelId",
                &i.product_name.as_ref().and(i.product_type.clone()),
            ),
            text("backupIosVersion", &i.product_version),
            text("backupBuild", &i.build),
            text("backupSerial", &i.serial),
            text("backupImei", &i.imei),
            text("backupPhone", &i.phone),
            text("backupUdid", &i.udid),
        ]
        .into_iter()
        .flatten()
        .collect();
        if let Some(d) = &i.backup_date {
            properties.push(FsProperty {
                key: "backupDate",
                value: FsPropertyValue::Timestamp(d.clone()),
            });
        }
        // Where the backup was found: the volume it was in (when that volume has a
        // name) and its folder there.
        if let Some(label) = self.store.info().ok().and_then(|i| i.label) {
            properties.push(FsProperty {
                key: "backupVolume",
                value: FsPropertyValue::Text(label),
            });
        }
        properties.push(FsProperty {
            key: "backupFolder",
            value: FsPropertyValue::Text(self.dir.clone()),
        });
        properties.push(FsProperty {
            key: "backupEncrypted",
            value: FsPropertyValue::Bool(i.encrypted),
        });
        if let Some(p) = &self.password {
            properties.push(FsProperty {
                key: "backupPassword",
                value: FsPropertyValue::Text(p.clone()),
            });
        }
        properties.push(FsProperty {
            key: "backupFiles",
            value: FsPropertyValue::Number(
                self.nodes
                    .iter()
                    .filter(|n| !n.dir && n.domain != u16::MAX)
                    .count() as u64,
            ),
        });
        if !self.left_out.is_empty() {
            properties.push(FsProperty {
                key: "backupLeftOut",
                value: FsPropertyValue::Text(self.left_out.join(" ; ")),
            });
        }
        Ok(FsInfo {
            time_basis: TimeBasis::Utc,
            fs_type: "iOS backup".to_string(),
            label: i.device_name.clone(),
            total_bytes: 0,
            used_bytes: 0,
            free_bytes: 0,
            properties,
            created: i.backup_date.clone().map(|timestamp| FsCreated {
                timestamp,
                source: "Info.plist (Last Backup Date)".to_string(),
                basis: TimeBasis::Utc,
            }),
        })
    }

    /// The device's own file systems are case-sensitive (APFS as iOS
    /// formats it), and `Manifest.db` keeps the names as they are.
    fn name_compare(&self) -> NameCompare {
        NameCompare::Sensitive
    }

    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>, ForensicsError> {
        let node = self.lookup(path)?;
        if !node.dir {
            return Err(fs_err("not a directory"));
        }
        let shown = format!("/{}", segments(path).unwrap_or_default().join("/"));
        let mut out: Vec<DirEntry> = node
            .children
            .iter()
            .map(|&c| self.entry(&shown, &self.nodes[c as usize]))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn open_file(&self, path: &str) -> Result<Box<dyn DataSource>, ForensicsError> {
        let node = self.lookup(path)?;
        if node.dir || node.link {
            // A folder or a link has no bytes of its own to show.
            return Ok(Box::new(BytesSource::new(Vec::new())));
        }
        self.open_id(&node.file_id)
    }

    /// The address is the file's own name in the backup: an entry reopened
    /// by address alone (a treatment passes a dummy path) resolves from it.
    fn open_entry(
        &self,
        path: &str,
        address: Option<&str>,
    ) -> Result<Box<dyn DataSource>, ForensicsError> {
        match address {
            Some(a) if a.starts_with("ibk:") => self.open_id(&a["ibk:".len()..]),
            Some(a) if a.starts_with("ibkd:") => self.open_file(&a["ibkd:".len()..]),
            _ => self.open_file(path),
        }
    }

    fn read_dir_raw(
        &self,
        path: &str,
        _address: Option<&str>,
    ) -> Result<Vec<DirEntry>, ForensicsError> {
        self.read_dir(path)
    }

    fn root_address(&self) -> String {
        "ibkd:/".to_string()
    }

    fn estimated_entries(&self) -> Option<u64> {
        Some(self.nodes.len() as u64)
    }

    fn attribute_names(&self) -> Vec<&'static str> {
        vec!["symlink"]
    }
}

/// The name a backup in `dir` of `store` has in the tree -- its phone's name,
/// model and backup date (`Info.plist`), read without opening the manifest.
pub fn display_name(store: &dyn FileSystem, dir: &str) -> Option<String> {
    BackupInfo::read(store, dir).label()
}

/// Whether the folder listing `names` is an iOS backup: `Manifest.db` (iOS 10 and newer; older ones have
/// `Manifest.mbdb`) and `Manifest.plist` (its key bag, its apps). iTunes and Finder also write `Info.plist` and
/// `Status.plist`; a Cellebrite UFED extraction's `Backup Service/<UDID>/Snapshot` has an `info.plist` and no
/// `Status.plist`.
pub fn looks_like_backup<'a>(names: impl IntoIterator<Item = &'a str>) -> bool {
    let (mut manifest, mut db) = (false, false);
    for n in names {
        match n {
            "Manifest.plist" => manifest = true,
            "Manifest.db" => db = true,
            _ => {}
        }
    }
    manifest && db
}

#[cfg(test)]
mod tests;
