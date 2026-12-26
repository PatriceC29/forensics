use forensics_core::case::messenger as case_messenger;
use forensics_core::messenger::{
    self, airbnb, android_messages, bereal, burner, clubhouse, discord, discord_kryo, facebook,
    facebook_threads, gettr, google_chat, google_voice, groupme, groupme_android, imo, imo_android,
    instagram, ios_keychain, ios_messages, kik, kik_android, life360, line, mastodon, mattermost,
    mega, mewe, qtox, reddit, session, signal, signal_ios, silent_phone, skout, skype, slack,
    slack_android, snapchat, snapchat_android, snapchat_memories, teams, teams_android, telegram,
    telegram_android, teleguard, textnow, threema, threema_android, tiktok, truth_social, twitter,
    twitter_android, twitter_cache, venmo, viber, whatsapp, whatsapp_android, whatsapp_desktop,
    wickr, wire, wire_android, zoom, Account, Chat, Contact, Family, Located, Message, Role, Store,
};

use super::archives::{archive_rows, store_element_rows, ArchiveOutcome};
use super::*;

/// A picture of Slack's cache read at most this big, and at most this many entries examined.
const SLACK_PICTURE_MAX: u64 = 4 << 20;
const SLACK_CACHE_ENTRIES: usize = 20_000;
/// A Discord cache file read at most this big, and at most this many of them.
const DISCORD_FILE_MAX: u64 = 256 << 20;
const DISCORD_FILES_MAX: usize = 20_000;
/// A log read at most this big.
const DISCORD_LOG_MAX: u64 = 64 << 20;

/// Messages written to the case per part (a store's messages go out in parts,
/// written while the rest is made, in bounded transactions).
const MESSAGES_PER_PART: usize = 10_000;
/// Side, in pixels, of the miniature kept for a message (a link's preview...).
const MESSAGE_THUMB_SIDE: u32 = 240;
/// Files of the telephony provider's `app_parts` folder listed at most.
const MAX_PART_FILES: usize = 1_000_000;
/// A Kryo stream of Discord read at most.
const KRYO_MAX: u64 = 64 << 20;
/// A file of an application's code read at most.
const DEX_MAX: u64 = 256 << 20;
/// Bytes of a picture read to make its miniature at most.
const MAX_PICTURE_BYTES: u64 = 16 << 20;

/// "Messageries": reads the conversations kept by the messaging applications
/// found in the sources (WhatsApp now: `forensics_core::messenger`) into the
/// case -- one account per store, its conversations with their people, and
/// every message with what it carries (the file of the volume, a place, a
/// shared contact). A run replaces what an earlier one found in each source it
/// covers; the files messages name are linked once a source's stores are all in
/// (`finished`).
///
/// The same engine reads a phone extraction's own stores for the "Extractions
/// mobiles" treatment (`family`): the conversations of the iPhone's Messages,
/// written to the same tables, each family replacing only its own accounts.
#[derive(Default)]
pub(super) struct Messengers {
    /// Whose stores this run reads.
    family: Family,
    /// Where each candidate file sits in its application's store, worked out by
    /// `only`.
    located: std::sync::Mutex<std::collections::HashMap<i64, Located>>,
    /// The account and conversations written for a store, by its file, until its
    /// messages (the parts after the head) are all in.
    heads: std::sync::Mutex<std::collections::HashMap<i64, Head>>,
}

impl Messengers {
    /// The run over a phone extraction's own stores.
    pub(super) fn phone() -> Self {
        Messengers {
            family: Family::Phone,
            ..Default::default()
        }
    }
}

/// A store's account and the row of each of its conversations by key.
type Head = (i64, std::collections::HashMap<String, i64>);

/// What one file of a messenger's store gave.
pub(super) enum MessengerOutcome {
    /// A store's account and conversations, the first part of its result.
    Head {
        account: Account,
        chats: Vec<Chat>,
        contacts: Vec<Contact>,
        /// The folder a message's own file path is relative to.
        media_root: String,
        /// The profile pictures, reduced.
        pictures: Vec<case_messenger::StoredPicture>,
    },
    /// A batch of a store's messages.
    Messages(Vec<Message>),
    /// What the application keeps beside its store, as artefacts (qTox's log): their origin's path is
    /// set, the file is found by it.
    Artifacts(Vec<forensics_core::case::windows_artifacts::NewArtifact>),
    /// The store went out in parts: this many messages in all.
    Done,
    /// A file read together with another (the address book), or not what its
    /// path suggested.
    Skipped,
    Failed(String),
}

impl Messengers {
    fn open(
        fs: &dyn FileSystem,
        path: &str,
        src: Option<Arc<dyn DataSource>>,
    ) -> Option<forensics_core::sqlite::Database> {
        let main = match src {
            Some(s) => s,
            None => Arc::<dyn DataSource>::from(fs.open_file(path).ok()?),
        };
        let wal = fs
            .open_file(&format!("{path}-wal"))
            .ok()
            .map(Arc::<dyn DataSource>::from);
        forensics_core::sqlite::Database::open(main, wal).ok()
    }
}

impl Messengers {
    /// The model classes of Discord's code on the device, in `app` (`/data/app`): `com.discord-*/base.apk`'s
    /// `classes*.dex`, else `oat/<abi>/base.vdex` (Android 11 nests the folder in a `~~*` one).
    fn discord_code(fs: &dyn FileSystem, app: &str) -> Option<discord_kryo::Schema> {
        const PREFIXES: [&str; 1] = ["Lcom/discord/models/"];
        let mut folders: Vec<String> = Vec::new();
        for e in fs
            .read_dir(app)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.is_dir)
        {
            if e.name.starts_with("com.discord-") {
                folders.push(format!("{app}/{}", e.name));
            } else if e.name.starts_with("~~") {
                let outer = format!("{app}/{}", e.name);
                folders.extend(
                    fs.read_dir(&outer)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|i| i.is_dir && i.name.starts_with("com.discord-"))
                        .map(|i| format!("{outer}/{}", i.name)),
                );
            }
        }
        let whole = |path: &str| {
            let f = fs.open_file(path).ok()?;
            (f.len() <= DEX_MAX)
                .then(|| f.read_range(0..f.len()).ok())
                .flatten()
        };
        for folder in folders {
            // The package: its `classes*.dex`.
            if let Ok(apk) = fs.open_file(&format!("{folder}/base.apk")) {
                if let Ok(Some(zip)) =
                    forensics_core::filesystem::archive::zip::open(Arc::<dyn DataSource>::from(apk))
                {
                    let mut classes = std::collections::HashMap::new();
                    for e in zip.read_dir("/").unwrap_or_default() {
                        if e.name.starts_with("classes") && e.name.ends_with(".dex") {
                            if let Some(bytes) = zip
                                .open_file(&format!("/{}", e.name))
                                .ok()
                                .filter(|f| f.len() <= DEX_MAX)
                                .and_then(|f| f.read_range(0..f.len()).ok())
                            {
                                classes.extend(forensics_core::dex::classes(&bytes, &PREFIXES));
                            }
                        }
                    }
                    if let Some(s) = discord_kryo::Schema::from_code(
                        classes,
                        &format!("the application's code on the device ({folder}/base.apk)"),
                    ) {
                        return Some(s);
                    }
                }
            }
            // The code Android 9+ compiled from it, with the compact DEX files.
            for abi in ["arm64", "arm", "x86_64", "x86"] {
                let vdex = format!("{folder}/oat/{abi}/base.vdex");
                if let Some(bytes) = whole(&vdex) {
                    if let Some(s) = discord_kryo::Schema::from_code(
                        forensics_core::dex::classes(&bytes, &PREFIXES),
                        &format!("the application's code on the device ({vdex})"),
                    ) {
                        return Some(s);
                    }
                }
            }
        }
        None
    }

    /// The pictures the Windows 10 app kept beside its stores
    /// (`media_messaging/media_cache_v3`), by the address of their object.
    fn skype_media(fs: &dyn FileSystem, store: &str) -> skype::Media {
        let Some((account, _)) = store.rsplit_once(['/', '\\']) else {
            return Default::default();
        };
        let dir = format!("{account}/media_messaging/media_cache_v3");
        let files: Vec<(String, u64)> = fs
            .read_dir(&dir)
            .map(|entries| {
                entries
                    .into_iter()
                    .filter(|e| !e.is_dir && e.name.starts_with('^'))
                    .take(100_000)
                    .map(|e| {
                        (
                            format!("media_messaging/media_cache_v3/{}", e.name),
                            e.logical_size,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let cache = Self::open(fs, &format!("{dir}/asyncdb/cache_db.db"), None);
        skype::media(cache.as_ref(), &files)
    }

    /// The pictures Skype for Desktop 8 kept in its Chromium cache (`Cache`, in
    /// the folder that holds the store's `IndexedDB`), by the address of their
    /// object: the responses of `Cache/data_1` say which `f_…` file holds each
    /// view, and those files are the ones the folder lists.
    fn skype_desktop_media(fs: &dyn FileSystem, store: &str) -> skype::Media {
        let lower = store.to_lowercase();
        let Some(at) = lower.rfind("/indexeddb/") else {
            return Default::default();
        };
        let cache = format!("{}/Cache", &store[..at]);
        let Ok(blocks) = fs.open_file(&format!("{cache}/data_1")) else {
            return Default::default();
        };
        let entries = forensics_core::blockfile_cache::entries(&*blocks);
        let files: std::collections::HashMap<String, u64> = fs
            .read_dir(&cache)
            .map(|list| {
                list.into_iter()
                    .filter(|e| !e.is_dir && e.name.starts_with("f_"))
                    .take(1_000_000)
                    .map(|e| (e.name, e.logical_size))
                    .collect()
            })
            .unwrap_or_default();
        skype::desktop_media(&cache, &entries, &files)
    }

    /// The files of the Windows 10 app's picture cache (`LocalCache/image_cache/
    /// v2.ols100.1/<n>/<name>.cnt`, in the package folder that holds the store's
    /// `LocalState`), by name without the extension: path and size.
    fn skype_s4l_images(
        fs: &dyn FileSystem,
        store: &str,
    ) -> std::collections::HashMap<String, (String, u64)> {
        let lower = store.to_lowercase();
        // Android's Skype: the bodies of its HTTP cache (`files/http-cache/<md5>.1`), named by
        // the MD5 of the address they were fetched from.
        if let Some(at) = lower.rfind("/databases/") {
            if lower.contains("/com.skype.") {
                let dir = format!("{}/files/http-cache", &store[..at]);
                return fs
                    .read_dir(&dir)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.is_dir && !e.deleted)
                    .take(100_000)
                    .filter_map(|e| {
                        let name = e.name.strip_suffix(".1")?;
                        Some((
                            name.to_string(),
                            (format!("{dir}/{}", e.name), e.logical_size),
                        ))
                    })
                    .collect();
            }
        }
        let Some(at) = lower.rfind("/localstate/") else {
            return Default::default();
        };
        let cache = format!("{}/LocalCache/image_cache/v2.ols100.1", &store[..at]);
        let mut out = std::collections::HashMap::new();
        for folder in fs
            .read_dir(&cache)
            .unwrap_or_default()
            .into_iter()
            .take(10_000)
        {
            if !folder.is_dir {
                continue;
            }
            let dir = format!("{cache}/{}", folder.name);
            for f in fs.read_dir(&dir).unwrap_or_default() {
                if let (false, Some(name)) = (f.is_dir, f.name.strip_suffix(".cnt")) {
                    if out.len() >= 1_000_000 {
                        return out;
                    }
                    out.insert(
                        name.to_string(),
                        (format!("{dir}/{}", f.name), f.logical_size),
                    );
                }
            }
        }
        out
    }

    /// Snapchat's Memories of the user whose `arroyo.db` is at `store`: the saved snaps with their keys
    /// (`gallery.encrypteddb`, opened with the keychain's key), and the size of each file of the
    /// cache (`com.snap.file_manager_*_SCContent_*/<name>`, by its path under `documents`).
    fn snapchat_memories(
        fs: &dyn FileSystem,
        store: &str,
        documents: &str,
    ) -> (
        Vec<snapchat_memories::Memory>,
        std::collections::HashMap<String, u64>,
    ) {
        let mut sizes = std::collections::HashMap::new();
        for folder in fs.read_dir(documents).unwrap_or_default() {
            if folder.is_dir && folder.name.starts_with("com.snap.file_manager_") {
                for f in fs
                    .read_dir(&format!("{documents}/{}", folder.name))
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.is_dir && !e.deleted)
                    .take(200_000)
                {
                    sizes.insert(format!("{}/{}", folder.name, f.name), f.logical_size);
                }
            }
        }
        let user = store
            .rsplit_once("/arroyo/")
            .and_then(|(u, _)| u.rsplit('/').next());
        let keychain = Self::ios_keychain_find(fs, store, &|bytes| {
            snapchat_memories::keys(bytes)
                .is_some()
                .then(|| bytes.to_vec())
        });
        let (Some(user), Some(keychain)) = (user, keychain) else {
            return (Vec::new(), sizes);
        };
        let Some((ego, persisted)) = snapchat_memories::keys(&keychain) else {
            return (Vec::new(), sizes);
        };
        // `gallery_encrypted_db/<n>/<user>/gallery.encrypteddb`, whatever `<n>` is.
        for generation in fs
            .read_dir(&format!("{documents}/gallery_encrypted_db"))
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.is_dir)
            .take(16)
        {
            let path = format!(
                "{documents}/gallery_encrypted_db/{}/{user}/gallery.encrypteddb",
                generation.name
            );
            let Ok(src) = fs.open_file(&path) else {
                continue;
            };
            let wal = fs.open_file(&format!("{path}-wal")).ok();
            let src: Arc<dyn DataSource> = Arc::from(src);
            if let Some(db) = snapchat_memories::open(src, wal.as_deref(), &ego) {
                return (snapchat_memories::read(&db, persisted.as_deref()), sizes);
            }
        }
        (Vec::new(), sizes)
    }

    /// The files of an iPhone's Viber pictures: the previews beside the store, the pictures in the
    /// application's data container (`Documents/Attachments`, in whichever container has it).
    fn viber_ios_files(fs: &dyn FileSystem, store: &str) -> viber::IosFiles {
        let mut files = viber::IosFiles::default();
        let Some(folder) = viber::ios_folder(store) else {
            return files;
        };
        let list = |dir: &str| -> Vec<String> {
            fs.read_dir(dir)
                .unwrap_or_default()
                .into_iter()
                .filter(|e| !e.is_dir && !e.deleted)
                .take(100_000)
                .map(|e| format!("{dir}/{}", e.name))
                .collect()
        };
        files.previews = list(&format!("{folder}/AttachmentsPreview"));
        let lower = store.to_ascii_lowercase();
        if let Some(at) = lower.find("/containers/shared/appgroup/") {
            let apps = format!("{}/Containers/Data/Application", &store[..at]);
            for app in fs
                .read_dir(&apps)
                .unwrap_or_default()
                .into_iter()
                .take(10_000)
            {
                if app.is_dir {
                    let dir = format!("{apps}/{}/Documents/Attachments", app.name);
                    files.full.extend(list(&dir));
                }
            }
        }
        files
    }

    /// The pictures of an iPhone's TeleGuard: `Library/Caches/images/<id>.<ext>` and `images/thumb/` in
    /// the application's *data* container (the store is in its app group), each container looked into.
    fn teleguard_ios_files(fs: &dyn FileSystem, store: &str) -> Vec<String> {
        let lower = store.to_ascii_lowercase();
        let Some(at) = lower.find("/containers/shared/appgroup/") else {
            return Vec::new();
        };
        let apps = format!("{}/Containers/Data/Application", &store[..at]);
        let mut out = Vec::new();
        for app in fs
            .read_dir(&apps)
            .unwrap_or_default()
            .into_iter()
            .take(10_000)
        {
            if !app.is_dir {
                continue;
            }
            for dir in [
                format!("{apps}/{}/Library/Caches/images", app.name),
                format!("{apps}/{}/Library/Caches/images/thumb", app.name),
            ] {
                for f in fs.read_dir(&dir).unwrap_or_default() {
                    if !f.is_dir && !f.deleted && out.len() < 100_000 {
                        out.push(format!("{dir}/{}", f.name));
                    }
                }
            }
        }
        out
    }

    /// The files of an iPhone's LINE conversations: the miniatures in the app group beside the store
    /// (`Message Thumbnails/<chat>/<id>.thumb`), the pictures in the application's *data* container
    /// (`Library/Application Support/PrivateStore/P_<mid>/Message Attachments/<chat>/<id>.<ext>`), so
    /// each container of the phone is looked into for the account's folder.
    fn line_ios_files(fs: &dyn FileSystem, store: &str) -> Vec<String> {
        let (Some(folder), Some(mid)) = (line::ios_folder(store), line::ios_account(store)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut take = |dir: &str| {
            for chat in fs.read_dir(dir).unwrap_or_default() {
                if !chat.is_dir {
                    continue;
                }
                let inner = format!("{dir}/{}", chat.name);
                for f in fs.read_dir(&inner).unwrap_or_default() {
                    if !f.is_dir && !f.deleted && out.len() < 100_000 {
                        out.push(format!("{inner}/{}", f.name));
                    }
                }
            }
        };
        take(&format!("{folder}/Message Thumbnails"));
        take(&format!("{folder}/Message Attachments"));
        let lower = store.to_ascii_lowercase();
        if let Some(at) = lower.find("/containers/shared/appgroup/") {
            let apps = format!("{}/Containers/Data/Application", &store[..at]);
            for app in fs
                .read_dir(&apps)
                .unwrap_or_default()
                .into_iter()
                .take(10_000)
            {
                if app.is_dir {
                    take(&format!(
                        "{apps}/{}/Library/Application Support/PrivateStore/P_{mid}/Message Attachments",
                        app.name
                    ));
                }
            }
        }
        out
    }

    /// The files of an iPhone's Skype `FileCache` (the pictures and map snapshots it shows): in the
    /// application's data container, not in the app group the store is in, so each container of
    /// the phone is looked into for the folder named by the account's hash.
    fn skype_ios_file_cache(fs: &dyn FileSystem, store: &str) -> Vec<String> {
        let Some((apps, hash)) = skype::ios_file_cache(store) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for app in fs
            .read_dir(&apps)
            .unwrap_or_default()
            .into_iter()
            .take(10_000)
        {
            if !app.is_dir {
                continue;
            }
            let dir = format!(
                "{apps}/{}/Library/Application Support/{hash}/FileCache",
                app.name
            );
            for f in fs.read_dir(&dir).unwrap_or_default() {
                if !f.is_dir && !f.deleted && out.len() < 100_000 {
                    out.push(format!("{dir}/{}", f.name));
                }
            }
        }
        out
    }

    /// The miniature of a picture (`source`, named `name`), at most `side`
    /// pixels: decoded by the viewers and written again as a JPEG; none when
    /// they cannot decode it. What a profile picture and a message's miniature
    /// kept in a database both become.
    fn miniature(
        registry: &forensics_core::viewer::ViewerRegistry,
        source: &Arc<dyn DataSource>,
        name: &str,
        side: u32,
    ) -> Option<Vec<u8>> {
        use forensics_core::thumbnail::{make_picture, Outcome};
        match make_picture(registry, source, name, side) {
            Outcome::Made(t) => Some(t.jpeg),
            _ => None,
        }
    }

    /// A miniature a store keeps in its database, made again by
    /// [`Self::miniature`] (never the bytes the application wrote) on this
    /// worker -- the engine runs as many as the user allows, each with the
    /// decoders' stack ([`Treatment::stack_size`]); a decoder's panic is the
    /// viewers' own failure. None when too big, undecodable, or the run is
    /// cancelled.
    fn reduced(
        raw: &[u8],
        registry: &std::cell::OnceCell<forensics_core::viewer::ViewerRegistry>,
        cancel: &CancellationToken,
    ) -> Option<Arc<[u8]>> {
        if cancel.is_cancelled() || raw.len() as u64 > MAX_PICTURE_BYTES {
            return None;
        }
        let registry = registry.get_or_init(forensics_core::viewer::ViewerRegistry::with_defaults);
        let source: Arc<dyn DataSource> = Arc::new(
            forensics_core::datasource::memory::BytesSource::new(raw.to_vec()),
        );
        Self::miniature(registry, &source, "thumbnail.jpg", MESSAGE_THUMB_SIDE).map(Arc::from)
    }

    /// The profile pictures a store has, reduced to a miniature: read from the
    /// volume (`media_root` and the picture's path) or taken as they are. A
    /// source kept under several keys is read and reduced once.
    fn resolve_pictures(
        fs: &dyn FileSystem,
        media_root: &str,
        pictures: Vec<forensics_core::messenger::ProfilePicture>,
        registry: &std::cell::OnceCell<forensics_core::viewer::ViewerRegistry>,
    ) -> Vec<case_messenger::StoredPicture> {
        use forensics_core::messenger::PictureSource;
        /// Pictures kept at most.
        const MAX_PICTURES: usize = 50_000;
        /// Side of the miniature.
        const SIDE: u32 = 96;
        // A path of the volume: absolute when it starts with `/`, else under
        // the account's folder.
        let on_volume = |rel: &str| -> Option<Arc<dyn DataSource>> {
            let full = if rel.starts_with('/') {
                rel.to_string()
            } else {
                format!("{}/{rel}", media_root.trim_end_matches('/'))
            };
            let f = fs
                .open_file(&full)
                .ok()
                .filter(|f| f.len() <= MAX_PICTURE_BYTES)?;
            Some(Arc::<dyn DataSource>::from(f))
        };
        let miniature = |source: Arc<dyn DataSource>, path: Option<&str>| {
            let name = path.and_then(|p| p.rsplit('/').next()).unwrap_or("avatar");
            let registry =
                registry.get_or_init(forensics_core::viewer::ViewerRegistry::with_defaults);
            Self::miniature(registry, &source, name, SIDE)
        };
        let resolve = |source: PictureSource| -> (Option<String>, Option<Vec<u8>>) {
            match source {
                PictureSource::Path(candidates) => {
                    let found = candidates
                        .iter()
                        .find_map(|rel| Some((rel.clone(), on_volume(rel)?)));
                    match found {
                        Some((rel, src)) => {
                            let jpeg = miniature(src, Some(&rel));
                            (Some(rel), jpeg)
                        }
                        None => (candidates.into_iter().next(), None),
                    }
                }
                PictureSource::Encrypted { path, key, size } => {
                    let jpeg = on_volume(&path)
                        .and_then(|f| {
                            forensics_core::filesystem::embedded::decrypt_signal_attachment(
                                &f, &key, size,
                            )
                        })
                        .and_then(|plain| miniature(plain, Some(&path)));
                    (Some(path), jpeg)
                }
                PictureSource::Bytes(bytes) => {
                    let jpeg = (bytes.len() as u64 <= MAX_PICTURE_BYTES)
                        .then(|| {
                            Arc::new(forensics_core::datasource::memory::BytesSource::new(
                                bytes.to_vec(),
                            )) as Arc<dyn DataSource>
                        })
                        .and_then(|src| miniature(src, None));
                    (None, jpeg)
                }
            }
        };
        // What each source gave, by what names it. A blob is named by its
        // address, so the table keeps it alive: no other blob can take it.
        let mut done: std::collections::HashMap<String, (Option<String>, Option<Vec<u8>>)> =
            std::collections::HashMap::new();
        let mut alive: Vec<Arc<[u8]>> = Vec::new();
        pictures
            .into_iter()
            .take(MAX_PICTURES)
            .map(|p| {
                let id = match &p.source {
                    PictureSource::Path(c) => format!("p\0{}", c.join("\0")),
                    PictureSource::Encrypted { path, key, size } => {
                        format!("e\0{path}\0{key}\0{size:?}")
                    }
                    PictureSource::Bytes(b) => format!("b\0{:p}\0{}", b.as_ptr(), b.len()),
                };
                if !done.contains_key(&id) {
                    if let PictureSource::Bytes(b) = &p.source {
                        alive.push(Arc::clone(b));
                    }
                    let found = resolve(p.source);
                    done.insert(id.clone(), found);
                }
                let (path, jpeg) = done[&id].clone();
                case_messenger::StoredPicture {
                    owner: p.owner,
                    key: p.key,
                    path,
                    jpeg,
                }
            })
            .collect()
    }

    /// The IndexedDB of the LevelDB folder `dir`, read whole.
    fn indexed_db(
        fs: &dyn FileSystem,
        dir: &str,
    ) -> Result<forensics_core::indexeddb::IndexedDb, String> {
        let files: Vec<(String, Arc<dyn DataSource>)> = fs
            .read_dir(dir)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|e| !e.is_dir && !e.name.contains(':'))
            .filter_map(|e| {
                let f = fs.open_file(&format!("{dir}/{}", e.name)).ok()?;
                Some((e.name, Arc::<dyn DataSource>::from(f)))
            })
            .collect();
        Ok(forensics_core::indexeddb::IndexedDb::new(
            forensics_core::leveldb::read(&files),
        ))
    }

    /// Whether the Teams package of the `settings.dat` at `path` holds a
    /// database (`…/EBWebView/<profile>/IndexedDB/https_teams.*`).
    fn teams_has_data(fs: &dyn FileSystem, path: &str) -> bool {
        let Some(package) = teams::package_folder(path) else {
            return false;
        };
        let web = format!("{package}/LocalCache/Microsoft/MSTeams/EBWebView");
        fs.read_dir(&web)
            .unwrap_or_default()
            .into_iter()
            .any(|profile| {
                profile.is_dir
                    && fs
                        .read_dir(&format!("{web}/{}/IndexedDB", profile.name))
                        .unwrap_or_default()
                        .iter()
                        .any(|e| e.name.to_lowercase().starts_with("https_teams."))
            })
    }

    /// Zoom for macOS: `zoommeeting.enc.db` (and `zoomus.enc.db` beside it),
    /// opened with the "Zoom Safe Meeting Storage" secret of the user's login
    /// keychain (the case's passwords open it), their fields with the Mac's
    /// hardware UUID (the user's `~/Library/Keychains/<UUID>/` folders).
    fn read_zoom(fs: &dyn FileSystem, path: &str, src: Arc<dyn DataSource>) -> Store {
        let read = |p: &str| {
            let f = fs.open_file(p).ok()?;
            f.read_range(0..f.len().min(64 << 20)).ok()
        };
        let Some(home) = zoom::home_of(path) else {
            return zoom::locked(zoom::Locked::NoKeychain);
        };
        let keychains = format!("{home}/Library/Keychains");
        let keychain = ["login.keychain-db", "login.keychain"]
            .iter()
            .find_map(|n| read(&format!("{keychains}/{n}")));
        let Some(keychain) = keychain else {
            return zoom::locked(zoom::Locked::NoKeychain);
        };
        let entropy =
            forensics_core::crypto::keychain::Keychain::parse(&keychain).and_then(|chain| {
                let at = format!(
                    "{}{}",
                    forensics_core::crypto::keychain::volume_root(home),
                    chain.entropy_path()?
                );
                forensics_core::crypto::keychain::entropy_from_plist(&read(&at)?)
            });
        let passwords = forensics_core::crypto::document_passwords::get();
        let secret = match forensics_core::crypto::keychain::generic_secret(
            &keychain,
            zoom::KEYCHAIN_SERVICE,
            &passwords,
            entropy.as_deref(),
        ) {
            Ok(s) => s,
            Err(forensics_core::crypto::keychain::SafeStorageError::NoItem) => {
                return zoom::locked(zoom::Locked::NoKeychain)
            }
            Err(_) => return zoom::locked(zoom::Locked::PasswordRequired),
        };
        let wal = fs.open_file(&format!("{path}-wal")).ok();
        let meetings = match zoom::open(src, wal.as_deref(), &secret) {
            Ok(db) => db,
            Err(why) => return zoom::locked(why),
        };
        let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
        let client_path = format!("{dir}/zoomus.enc.db");
        let client = fs.open_file(&client_path).ok().and_then(|f| {
            let wal = fs.open_file(&format!("{client_path}-wal")).ok();
            zoom::open(Arc::<dyn DataSource>::from(f), wal.as_deref(), &secret).ok()
        });
        let uuids: Vec<String> = fs
            .read_dir(&keychains)
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.is_dir && zoom::is_uuid(&e.name))
            .map(|e| e.name)
            .collect();
        zoom::read(&meetings, client.as_ref(), &uuids)
    }

    /// Slack's IndexedDB: the LevelDB folder of `app.slack.com` and the snapshots
    /// of the client's state in the `.indexeddb.blob` folder beside it.
    fn read_slack(
        fs: &dyn FileSystem,
        path: &str,
        src: Arc<dyn DataSource>,
    ) -> Result<Store, String> {
        // Firefox: a SQLite database, its big values in the `.files` folder.
        if slack::is_firefox_database(path) {
            let db = Self::open(fs, path, Some(src)).ok_or("database unreadable")?;
            let folder = slack::firefox_files_folder(path).ok_or("no folder")?;
            let read = |id: u64| {
                let f = fs.open_file(&format!("{folder}/{id}")).ok()?;
                (f.len() <= slack::MAX_SNAPSHOT)
                    .then(|| f.read_range(0..f.len()).ok())
                    .flatten()
            };
            let states = slack::firefox_states(&db, &read);
            return slack::read(&states).ok_or_else(|| "no Slack state in the database".into());
        }
        let dir = skype::leveldb_folder(path).ok_or("no folder")?;
        let idb = Self::indexed_db(fs, dir)?;
        let mut blobs: Vec<(u64, Vec<u8>)> = Vec::new();
        if let Some(root) = slack::blob_folder(dir) {
            // `<db>/<high byte of the number>/<number>`, the number in hexadecimal:
            // each save writes a new file, the newest has the highest number.
            for database in fs.read_dir(&root).unwrap_or_default() {
                if !database.is_dir {
                    continue;
                }
                let db_dir = format!("{root}/{}", database.name);
                for group in fs.read_dir(&db_dir).unwrap_or_default() {
                    if !group.is_dir {
                        continue;
                    }
                    let group_dir = format!("{db_dir}/{}", group.name);
                    for file in fs.read_dir(&group_dir).unwrap_or_default() {
                        let Some(n) = slack::blob_number(&file.name) else {
                            continue;
                        };
                        if file.is_dir || file.logical_size > slack::MAX_SNAPSHOT {
                            continue;
                        }
                        let Ok(f) = fs.open_file(&format!("{group_dir}/{}", file.name)) else {
                            continue;
                        };
                        if let Ok(bytes) = f.read_range(0..f.len()) {
                            blobs.push((n, bytes));
                        }
                    }
                }
            }
        }
        let states = slack::states(&idb, &mut blobs);
        // Beside the state: the files downloaded, the pictures in the cache.
        let lower = dir.to_lowercase();
        let root = lower.find("/indexeddb/").and_then(|at| dir.get(..at));
        let mut extra = slack::Extra::default();
        if let Some(root) = root {
            if let Ok(f) = fs.open_file(&format!("{root}/storage/root-state.json")) {
                if f.len() <= 8 << 20 {
                    if let Ok(bytes) = f.read_range(0..f.len()) {
                        extra.downloads = slack::downloads(&bytes);
                    }
                }
            }
            let cache = format!("{root}/Cache/Cache_Data");
            for entry in fs
                .read_dir(&cache)
                .unwrap_or_default()
                .into_iter()
                .filter(|e| {
                    !e.is_dir
                        && !e.deleted
                        && e.name.ends_with("_0")
                        && e.logical_size <= SLACK_PICTURE_MAX
                })
                .take(SLACK_CACHE_ENTRIES)
            {
                let Ok(f) = fs.open_file(&format!("{cache}/{}", entry.name)) else {
                    continue;
                };
                let src: Arc<dyn DataSource> = Arc::from(f);
                let Some(parsed) = forensics_core::simple_cache::parse(src.as_ref()) else {
                    continue;
                };
                let image = slack::image_url(&parsed.key);
                let preview = slack::file_thumb_id(&parsed.key);
                if image.is_none() && preview.is_none() {
                    continue;
                }
                let Ok(body) = src.read_range(parsed.body.clone()) else {
                    continue;
                };
                let body: Arc<[u8]> = body.into();
                if let Some(id) = preview {
                    let larger = extra
                        .file_thumbs
                        .get(&id)
                        .is_none_or(|have| have.len() < body.len());
                    if larger {
                        extra.file_thumbs.insert(id, body.clone());
                    }
                }
                if let Some(url) = image {
                    extra.images.insert(url, body);
                }
            }
        }
        slack::read_with(&states, &extra).ok_or_else(|| "no Slack state in the folder".into())
    }

    /// Microsoft Teams' IndexedDB (the folder of its `CURRENT` file, read
    /// whole): an account per user signed in on it.
    fn read_teams(fs: &dyn FileSystem, path: &str) -> Result<Vec<Store>, String> {
        let dir = skype::leveldb_folder(path).ok_or("no folder")?;
        let idb = Self::indexed_db(fs, dir)?;
        let stores = teams::read(&idb);
        if stores.is_empty() {
            return Err("no Teams database in the folder".into());
        }
        Ok(stores)
    }

    /// Skype's store at `path`: `main.db`, `skype.db` (with its log) or the
    /// IndexedDB of Skype for Desktop (its folder is read whole).
    fn read_skype(
        fs: &dyn FileSystem,
        path: &str,
        src: Arc<dyn DataSource>,
    ) -> Result<Store, String> {
        match skype::format_of(path) {
            Some(format @ (skype::Format::Classic | skype::Format::Windows10)) => {
                let db = Self::open(fs, path, Some(src)).ok_or("database unreadable")?;
                let media = Self::skype_media(fs, path);
                Ok(if format == skype::Format::Classic {
                    skype::read_classic(&db, &media)
                } else {
                    skype::read_windows10(&db, &media)
                })
            }
            Some(skype::Format::S4l) => {
                let db = Self::open(fs, path, Some(src)).ok_or("database unreadable")?;
                let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
                skype::read_s4l(
                    &db,
                    name,
                    &Self::skype_s4l_images(fs, path),
                    &Self::skype_ios_file_cache(fs, path),
                )
                .ok_or_else(|| "no Skype tables in the database".into())
            }
            Some(skype::Format::Desktop) => {
                let dir = skype::leveldb_folder(path).ok_or("no folder")?;
                let idb = Self::indexed_db(fs, dir)?;
                let media = Self::skype_desktop_media(fs, path);
                skype::read_desktop(&idb, &media)
                    .ok_or_else(|| "no Skype database in the folder".into())
            }
            None => Err("not a Skype store".into()),
        }
    }

    /// WhatsApp Desktop for Windows: a session's message index and address
    /// book, opened with the keys the package's `session.db` and the machine's
    /// `SYSTEM` hive (its TPM's endorsement key) give. A store that does not
    /// open gives its account saying why, never nothing.
    fn read_whatsapp_desktop(fs: &dyn FileSystem, path: &str, index: Arc<dyn DataSource>) -> Store {
        let Some((local_state, folder)) = whatsapp_desktop::local_state_of(path) else {
            return whatsapp_desktop::locked(whatsapp_desktop::Locked::NoSession);
        };
        // The index is the file chosen (opened by its address), not whatever
        // sits at its path.
        let own = format!("sessions/{folder}/genericStorage.db");
        let open = |rel: &str| {
            if rel == own {
                return Some(index.clone());
            }
            fs.open_file(&format!("{local_state}/{rel}"))
                .ok()
                .map(Arc::<dyn DataSource>::from)
        };
        let oduid = Self::open_system_hive(fs)
            .as_ref()
            .and_then(whatsapp_desktop::oduid_from_hive);
        let web = Self::open_web_client(fs, local_state);
        let media = Self::media_cache(fs, local_state);
        let saved = Self::saved_files(fs, local_state, folder);
        let downloaded = Self::downloaded_media(fs, local_state);
        whatsapp_desktop::read(
            &whatsapp_desktop::Inputs {
                open: &open,
                oduid,
                web: web.as_ref(),
                media: &media,
                saved: &saved,
                downloaded: &downloaded,
            },
            folder,
        )
    }

    /// The encrypted media the web view's HTTP cache (`Cache/Cache_Data`, beside
    /// `LocalState`) kept, by the path of their address.
    fn downloaded_media(
        fs: &dyn FileSystem,
        local_state: &str,
    ) -> std::collections::HashMap<String, whatsapp_desktop::Downloaded> {
        let Some(package) = local_state.rsplit_once(['/', '\\']).map(|(p, _)| p) else {
            return Default::default();
        };
        let dir = format!("{package}/{}", whatsapp_desktop::HTTP_CACHE);
        let open = |name: &str| {
            fs.open_file(&format!("{dir}/{name}"))
                .ok()
                .map(Arc::<dyn DataSource>::from)
        };
        let Some(index) = open("data_1") else {
            return Default::default();
        };
        let entries = forensics_core::blockfile_cache::entries(&*index);
        let files: std::collections::HashSet<String> = fs
            .read_dir(&dir)
            .map(|list| {
                list.into_iter()
                    .filter(|e| !e.is_dir && e.name.starts_with("f_"))
                    .take(1_000_000)
                    .map(|e| e.name)
                    .collect()
            })
            .unwrap_or_default();
        whatsapp_desktop::downloaded(&entries, &files, &open)
    }

    /// What the user saved from the application: the files under the session's
    /// `transfers` folder, by path under the package's folder, with their size.
    fn saved_files(fs: &dyn FileSystem, local_state: &str, folder: &str) -> Vec<(String, u64)> {
        const MAX_DEPTH: usize = 3;
        const MAX_FILES: usize = 10_000;
        const MAX_FOLDERS: usize = 2_000;
        let Some(package) = local_state.rsplit_once(['/', '\\']).map(|(p, _)| p) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut folders = vec![(format!("{local_state}/sessions/{folder}/transfers"), 0)];
        let mut visited = 0usize;
        while let Some((dir, depth)) = folders.pop() {
            visited += 1;
            if visited > MAX_FOLDERS {
                break;
            }
            let Ok(entries) = fs.read_dir(&dir) else {
                continue;
            };
            for e in entries {
                if e.name == "." || e.name == ".." || e.name.contains(':') {
                    continue;
                }
                let path = format!("{dir}/{}", e.name);
                if e.is_dir {
                    if depth < MAX_DEPTH {
                        folders.push((path, depth + 1));
                    }
                } else if out.len() < MAX_FILES {
                    let relative = path.strip_prefix(&format!("{package}/")).unwrap_or(&path);
                    out.push((relative.to_string(), e.logical_size));
                }
            }
        }
        out
    }

    /// The files of the application's media cache, by id (the entries of the
    /// service worker's cache storage, `<hash>_0`).
    fn media_cache(
        fs: &dyn FileSystem,
        local_state: &str,
    ) -> std::collections::HashMap<String, String> {
        /// Folders walked and entries opened at most.
        const MAX_DEPTH: usize = 4;
        const MAX_FILES: usize = 50_000;
        /// Folders listed at most (aliases and loops end here).
        const MAX_FOLDERS: usize = 5_000;
        let Some(package) = local_state.rsplit_once(['/', '\\']).map(|(p, _)| p) else {
            return Default::default();
        };
        let mut media = std::collections::HashMap::new();
        let mut folders = vec![(format!("{package}/{}", whatsapp_desktop::MEDIA_CACHE), 0)];
        let (mut visited, mut files) = (0usize, 0usize);
        while let Some((dir, depth)) = folders.pop() {
            visited += 1;
            if visited > MAX_FOLDERS {
                break;
            }
            let Ok(entries) = fs.read_dir(&dir) else {
                continue;
            };
            for e in entries {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                let path = format!("{dir}/{}", e.name);
                if e.is_dir {
                    if depth < MAX_DEPTH {
                        folders.push((path, depth + 1));
                    }
                } else if e.name.ends_with("_0") && files < MAX_FILES {
                    files += 1;
                    // Read and let go: no file stays open past its own entry.
                    if let Some(id) = fs
                        .open_file(&path)
                        .ok()
                        .and_then(|src| whatsapp_desktop::media_id(src.as_ref()))
                    {
                        let relative = path.strip_prefix(&format!("{package}/")).unwrap_or(&path);
                        media.insert(id, relative.to_string());
                    }
                }
            }
        }
        media
    }

    /// The web client's IndexedDB (`LocalCache/EBWebView/Default/IndexedDB`,
    /// beside `LocalState`), when the package has one.
    fn open_web_client(
        fs: &dyn FileSystem,
        local_state: &str,
    ) -> Option<forensics_core::indexeddb::IndexedDb> {
        let package = local_state.rsplit_once(['/', '\\'])?.0;
        let dir = format!(
            "{package}/LocalCache/EBWebView/Default/IndexedDB/https_web.whatsapp.com_0.indexeddb.leveldb"
        );
        let files: Vec<(String, Arc<dyn DataSource>)> = fs
            .read_dir(&dir)
            .ok()?
            .into_iter()
            .filter(|e| !e.is_dir)
            .filter_map(|e| {
                let src = fs.open_file(&format!("{dir}/{}", e.name)).ok()?;
                Some((e.name, Arc::<dyn DataSource>::from(src)))
            })
            .collect();
        let records = forensics_core::leveldb::read(&files);
        (!records.is_empty()).then(|| forensics_core::indexeddb::IndexedDb::new(records))
    }

    /// The volume's `SYSTEM` hive with its transaction logs.
    fn open_system_hive(fs: &dyn FileSystem) -> Option<forensics_core::registry::Hive> {
        const SYSTEM: &str = "/Windows/System32/config/SYSTEM";
        let main = fs.open_file(SYSTEM).ok()?;
        let logs: Vec<Arc<dyn DataSource>> = [".LOG1", ".LOG2", ".LOG"]
            .iter()
            .filter_map(|ext| fs.open_file(&format!("{SYSTEM}{ext}")).ok())
            .map(Arc::from)
            .collect();
        let refs: Vec<&dyn DataSource> = logs.iter().map(|l| l.as_ref()).collect();
        forensics_core::registry::Hive::open_with_logs(main.as_ref(), &refs).ok()
    }

    /// The key spec of an iOS application's GRDB store (`GRDBDatabaseCipherKeySpec` of the
    /// access group ending with `group`): in the keychain of an encrypted backup
    /// (`/_Backup/keychain-backup (decrypted).json`), or in the one an extraction tool wrote
    /// beside the files (`*keychain*.plist`/`.json`, in the folder of the store or any folder
    /// above it, so that the one next to an archive of the phone's files is found), else typed
    /// into the case's secrets as 96 hexadecimal digits.
    /// Every candidate, the keychain's first: the store says which one opens it
    /// (two specs typed for two applications, the first is not always this one's).
    fn ios_key_specs(fs: &dyn FileSystem, db_path: &str, group: &str) -> Vec<Vec<u8>> {
        let mut specs: Vec<Vec<u8>> =
            Self::ios_keychain_find(fs, db_path, &|bytes| ios_keychain::key_spec(bytes, group))
                .into_iter()
                .collect();
        for p in forensics_core::crypto::document_passwords::get().iter() {
            if let Some(spec) = ios_keychain::spec_from_password(p) {
                if !specs.contains(&spec) {
                    specs.push(spec);
                }
            }
        }
        specs
    }

    /// The store opened with the first of `specs` that opens it; else why the
    /// first one did not.
    fn open_with_specs<T>(
        specs: &[Vec<u8>],
        open: impl Fn(&[u8]) -> Result<T, signal::Locked>,
    ) -> Result<T, signal::Locked> {
        let mut first = None;
        for spec in specs {
            match open(spec) {
                Ok(db) => return Ok(db),
                Err(why) => {
                    first.get_or_insert(why);
                }
            }
        }
        Err(first.unwrap_or(signal::Locked::NoKeySpec))
    }

    /// What `find` takes from the first keychain file of the phone `db_path` is on it finds
    /// something in (`ios_keychain::files_for`).
    fn ios_keychain_find(
        fs: &dyn FileSystem,
        db_path: &str,
        find: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        ios_keychain::files_for(fs, db_path)
            .into_iter()
            .find_map(|path| {
                let f = fs.open_file(&path).ok()?;
                find(&f.read_range(0..f.len()).ok()?)
            })
    }

    /// Signal on iOS: the store opened with the keychain's key spec; a store whose key is not
    /// to be found gives its account saying so (`noKeySpec`), never nothing.
    fn read_signal_ios(fs: &dyn FileSystem, path: &str, db: Arc<dyn DataSource>) -> Store {
        let specs = Self::ios_key_specs(fs, path, "org.whispersystems.signal");
        let wal = fs.open_file(&format!("{path}-wal")).ok();
        match Self::open_with_specs(&specs, |spec| {
            signal_ios::open(db.clone(), wal.as_deref(), spec)
        }) {
            Ok(db) => signal_ios::read(&db),
            Err(why) => signal::locked(why),
        }
    }

    /// Session on iOS, the same way.
    fn read_session(fs: &dyn FileSystem, path: &str, db: Arc<dyn DataSource>) -> Store {
        let specs = Self::ios_key_specs(fs, path, "com.loki-project.loki-messenger");
        let wal = fs.open_file(&format!("{path}-wal")).ok();
        match Self::open_with_specs(&specs, |spec| {
            session::open(db.clone(), wal.as_deref(), spec)
        }) {
            Ok(db) => session::read(&db),
            Err(why) => session::locked(why),
        }
    }

    /// Signal Desktop's store: its key from `config.json`, opened with the
    /// user's keychain and the case's secrets. A store that does not open
    /// gives its account saying why (`signal::locked`), never nothing.
    fn read_signal(fs: &dyn FileSystem, path: &str, db: Arc<dyn DataSource>, root: &str) -> Store {
        let read = |p: &str| {
            let f = fs.open_file(p).ok()?;
            f.read_range(0..f.len().min(64 << 20)).ok()
        };
        let Some(config) = read(&format!("{root}/config.json")) else {
            return signal::locked(signal::Locked::NoKey);
        };
        // Windows: the key is sealed for the user's DPAPI, not a keychain.
        if let Some(home) = signal::windows_home_of(root) {
            let passwords = forensics_core::crypto::document_passwords::get();
            let os_key = read(&format!("{root}/Local State")).map(|local_state| {
                signal::windows_os_key(
                    &local_state,
                    &|guid| {
                        let protect = format!("{home}/AppData/Roaming/Microsoft/Protect");
                        let folders = fs.read_dir(&protect).unwrap_or_default();
                        folders
                            .iter()
                            .filter(|e| e.is_dir && e.name.starts_with("S-1-"))
                            .filter_map(|e| {
                                Some((
                                    e.name.clone(),
                                    read(&format!("{protect}/{}/{guid}", e.name))?,
                                ))
                            })
                            .collect()
                    },
                    &passwords,
                )
            });
            let key = match os_key {
                Some(Ok(os_key)) => signal::database_key_windows(&config, Some(&os_key)),
                Some(Err(why)) => signal::database_key_windows(&config, None).map_err(|e| {
                    if e == signal::Locked::NoMasterKey {
                        why
                    } else {
                        e
                    }
                }),
                None => signal::database_key_windows(&config, None),
            };
            let key = match key {
                Ok(k) => k,
                Err(why) => return signal::locked(why),
            };
            let wal = fs.open_file(&format!("{path}-wal")).ok();
            return match signal::open(db, wal.as_deref(), &key) {
                Ok(db) => signal::read(&db),
                Err(why) => signal::locked(why),
            };
        }
        let keychain = signal::home_of(root).and_then(|home| {
            ["login.keychain-db", "login.keychain"]
                .iter()
                .find_map(|n| read(&format!("{home}/Library/Keychains/{n}")))
        });
        // macOS 26.4 and later: the keychain's entropy file, on the same volume.
        let entropy = keychain.as_deref().and_then(|k| {
            let chain = forensics_core::crypto::keychain::Keychain::parse(k)?;
            let at = format!(
                "{}{}",
                forensics_core::crypto::keychain::volume_root(root),
                chain.entropy_path()?
            );
            forensics_core::crypto::keychain::entropy_from_plist(&read(&at)?)
        });
        let passwords = forensics_core::crypto::document_passwords::get();
        let key = match signal::database_key(
            &config,
            keychain.as_deref(),
            entropy.as_deref(),
            &passwords,
        ) {
            Ok(k) => k,
            Err(why) => return signal::locked(why),
        };
        let wal = fs.open_file(&format!("{path}-wal")).ok();
        match signal::open(db, wal.as_deref(), &key) {
            Ok(db) => signal::read(&db),
            Err(why) => signal::locked(why),
        }
    }
}

/// The rows of the plain files under their encrypted ones (`<file>!emb:0`),
/// built from the case's data alone: nothing is opened.
pub(super) fn plain_attachment_rows(
    files: &[case_messenger::KeyedAttachment],
    cancel: &CancellationToken,
) -> Vec<(i64, ArchiveOutcome)> {
    use forensics_core::filesystem::archive::ArchiveFs;
    use forensics_core::filesystem::embedded;
    let rows_of = |items, address: &str, path: &str| {
        let fs = ArchiveFs::new(embedded::PREFIX, items);
        let mut rows = Vec::new();
        archive_rows(&fs, address, path, None, 0, cancel, &mut rows);
        ArchiveOutcome::Included(rows)
    };
    // The bodies inside a block file of Chromium's cache: all of a file's at
    // once, in the order its container lists them.
    let mut blocks: std::collections::BTreeMap<i64, Vec<&case_messenger::KeyedAttachment>> =
        Default::default();
    let mut out = Vec::new();
    for a in files {
        if a.entry.block.is_some() {
            blocks.entry(a.file_id).or_default().push(a);
        } else {
            out.push((
                a.file_id,
                rows_of(
                    embedded::attachment_items(&a.name, &a.entry),
                    &a.address,
                    &a.path,
                ),
            ));
        }
    }
    for (file_id, group) in blocks {
        let entries: Vec<_> = group
            .iter()
            .map(|a| (a.name.clone(), a.entry.clone()))
            .collect();
        out.push((
            file_id,
            rows_of(
                embedded::block_items(&entries),
                &group[0].address,
                &group[0].path,
            ),
        ));
    }
    out
}

impl Messengers {
    /// The attachments the application keeps encrypted (Signal Desktop) get
    /// their plain file listed under them, like a mailbox's attachments --
    /// `<file>!emb:0`, read through `filesystem::embedded` with the key the
    /// message holds -- and the messages point at that plain file. The keys are
    /// published first: the container reader finds them there.
    fn list_plain_attachments(state: &AppState, source_row: i64, cancel: &CancellationToken) {
        let files = match state.with_case_retrying(|case| {
            case_messenger::publish_attachment_keys(case.connection());
            case_messenger::encrypted_attachments(case.connection(), source_row)
        }) {
            Ok(files) => files,
            Err(e) => {
                tracing::warn!(source_row, "messengers: attachment keys not read: {e}");
                return;
            }
        };
        if files.is_empty() {
            return;
        }
        // Many files, few rows each: written in groups, a transaction apiece --
        // a block file's bodies all in one group (listed together, ranked).
        let (blocks, single): (Vec<_>, Vec<_>) =
            files.into_iter().partition(|a| a.entry.block.is_some());
        for group in single.chunks(500).chain(std::iter::once(&blocks[..])) {
            if group.is_empty() {
                continue;
            }
            if cancel.is_cancelled() {
                return;
            }
            let rows = plain_attachment_rows(group, cancel);
            let written = state.with_case_retrying(|case| {
                for (file_id, outcome) in &rows {
                    store_element_rows(case, *file_id, outcome)?;
                }
                Ok(())
            });
            if let Err(e) = written {
                tracing::warn!(source_row, "messengers: attachments not listed: {e}");
                return;
            }
        }
        if let Err(e) = state.with_case_retrying(|case| {
            case_messenger::link_plain_attachments(case.connection(), source_row)
        }) {
            tracing::warn!(source_row, "messengers: attachments not linked: {e}");
        }
        crate::commands::filesystem_commands::refresh_included_archives(state, source_row);
    }
}

impl Treatment for Messengers {
    type Out = MessengerOutcome;
    fn name(&self) -> &'static str {
        match self.family {
            Family::Messengers => "messengers",
            Family::Phone => "phone",
        }
    }
    /// The viewers' decoders (profile pictures, the miniatures a store keeps)
    /// recurse deeply: the thumbnails' stack.
    fn stack_size(&self) -> usize {
        forensics_core::thumbnail::VIEWER_STACK_SIZE
    }
    fn buffer_len(&self) -> usize {
        1
    }
    /// A store's weight is its size: the bar moves with the stores read.
    fn weight(&self, file: &FileForTreatment) -> u64 {
        file.size.max(1)
    }
    fn clear_some(&self, case: &Connection, source_row: i64) -> Result<bool, CaseError> {
        use forensics_core::{artifacts::MESSENGER_KINDS, case::windows_artifacts};
        let kinds = |k: &str| self.family == Family::Messengers && MESSENGER_KINDS.contains(&k);
        Ok(
            case_messenger::clear_some(case, source_row, self.family.apps())?
                || windows_artifacts::clear_some(case, source_row, kinds)?,
        )
    }
    fn prepare(&self, case: Parts, source_row: i64) -> Result<(), CaseError> {
        once(case, |conn| {
            case_messenger::replace_source_of(conn, source_row, self.family.apps())?;
            if self.family == Family::Messengers {
                forensics_core::case::windows_artifacts::replace_kinds(
                    conn,
                    source_row,
                    forensics_core::artifacts::MESSENGER_KINDS,
                )?;
            }
            Ok(())
        })
    }
    fn only(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<Option<std::collections::HashSet<i64>>, CaseError> {
        let candidates = file_refs::paths_matching(case, source_row, self.family.prefilters())?;
        let mut located = self
            .located
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut picked = std::collections::HashSet::new();
        for (id, path) in candidates {
            if let Some(l) = messenger::locate(&path).filter(|l| Family::of(l.app) == self.family) {
                located.insert(id, l);
                picked.insert(id);
            }
        }
        Ok(Some(picked))
    }
    fn process(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
    ) -> MessengerOutcome {
        // The engine reads through `process_parts`; this is its last result.
        self.process_parts(fs, file, buf, cancel, on_bytes, &mut |_| {})
    }
    fn process_parts(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        _buf: &mut [u8],
        cancel: &CancellationToken,
        _on_bytes: &mut dyn FnMut(u64),
        part: &mut dyn FnMut(MessengerOutcome),
    ) -> MessengerOutcome {
        let located = self
            .located
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&file.id)
            .cloned()
            // Called without `only` (a test): by its path alone.
            .or_else(|| messenger::locate(&file.path));
        let Some(located) = located else {
            return MessengerOutcome::Skipped;
        };
        // The address book is read with its store, not on its own.
        if located.role != Role::Store {
            return MessengerOutcome::Skipped;
        }
        let src: Arc<dyn DataSource> = match fs.open_entry(BY_ADDRESS_ONLY, Some(&file.address)) {
            Ok(s) => Arc::from(s),
            Err(e) => return MessengerOutcome::Failed(e.to_string()),
        };
        // The viewers, built for the first picture only: many stores have none.
        let registry = std::cell::OnceCell::new();
        // An Android store's `data` partition, and WhatsApp's media folder
        // (among those that exist), found once.
        let android = messenger::android_store_data(&file.path);
        let android_media = whatsapp_android::is_message_store(&file.path)
            .then(|| whatsapp_android::media_root(&file.path, &|f| fs.read_dir(f).is_ok()))
            .flatten();
        // Paths a reader found in the volume itself (an MMS's file): never taken
        // for paths of the phone below.
        let mut in_volume: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut artifacts = Vec::new();
        // The folder's other accounts, after the first (Teams: one a user).
        let mut more: Vec<Store> = Vec::new();
        let store = match located.app {
            whatsapp::APP if whatsapp_desktop::is_chat_index(&file.path) => {
                Self::read_whatsapp_desktop(fs, &file.path, src)
            }
            whatsapp::APP if whatsapp_android::is_message_store(&file.path) => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                if let Err(why) = whatsapp_android::check_layout(&db) {
                    return MessengerOutcome::Failed(why);
                }
                let (book, me) = whatsapp_android::companion_paths(&file.path).unwrap_or_default();
                let contacts = Self::open(fs, &book, None);
                let own = fs
                    .open_file(&me)
                    .ok()
                    .and_then(|f| f.read_range(0..f.len().min(64 * 1024)).ok())
                    .map(|b| whatsapp_android::own_from_me_file(&b))
                    .unwrap_or_default();
                // Whether the extraction has a message's file: its folder listed
                // once (a picture whose file is there keeps no miniature).
                let media = android_media.clone().unwrap_or_default();
                let listed: std::cell::RefCell<
                    std::collections::HashMap<String, std::collections::HashSet<String>>,
                > = Default::default();
                let has_file = |path: &str| {
                    let full = if path.starts_with('/') {
                        android
                            .and_then(|a| a.device_path(path))
                            .unwrap_or_else(|| path.to_string())
                    } else {
                        format!("{media}/{path}")
                    };
                    let Some((dir, name)) = full.rsplit_once('/') else {
                        return false;
                    };
                    listed
                        .borrow_mut()
                        .entry(dir.to_string())
                        .or_insert_with(|| {
                            fs.read_dir(dir)
                                .unwrap_or_default()
                                .into_iter()
                                .filter(|e| !e.is_dir && !e.deleted)
                                .map(|e| e.name)
                                .collect()
                        })
                        .contains(name)
                };
                whatsapp_android::read_with(
                    &db,
                    contacts.as_ref(),
                    own,
                    &mut |raw| Self::reduced(raw, &registry, cancel),
                    &has_file,
                )
            }
            whatsapp::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let contacts = Self::open(fs, &format!("{}/ContactsV2.sqlite", located.root), None);
                let calls = Self::open(fs, &format!("{}/CallHistory.sqlite", located.root), None);
                // An iPhone's own address book, in the user's library of the
                // same volume (the application's container is under `mobile/`).
                let book = located.root.split_once("/mobile/").and_then(|(volume, _)| {
                    Self::open(
                        fs,
                        &format!("{volume}/mobile/Library/AddressBook/AddressBook.sqlitedb"),
                        None,
                    )
                });
                whatsapp::read_with_book(&db, contacts.as_ref(), calls.as_ref(), book.as_ref())
            }
            ios_messages::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The phone's address book and its pictures, in its user library.
                let library = ios_messages::library_of(&file.path).unwrap_or_default();
                let book = Self::open(
                    fs,
                    &format!("{library}/AddressBook/AddressBook.sqlitedb"),
                    None,
                );
                let faces = Self::open(
                    fs,
                    &format!("{library}/AddressBook/AddressBookImages.sqlitedb"),
                    None,
                );
                let calls = Self::open(
                    fs,
                    &format!("{library}/CallHistoryDB/CallHistory.storedata"),
                    None,
                );
                ios_messages::read_with_calls(&db, book.as_ref(), faces.as_ref(), calls.as_ref())
            }
            android_messages::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The files of the MMS, kept by the telephony provider.
                let files: Vec<android_messages::PartFile> =
                    android_messages::mms_part_folders(&file.path)
                        .iter()
                        .flat_map(|dir| {
                            fs.read_dir(dir)
                                .unwrap_or_default()
                                .into_iter()
                                // Live files only (a deleted entry of the same size
                                // would take a part's place), a bounded number.
                                .filter(|e| !e.is_dir && !e.deleted)
                                .take(MAX_PART_FILES)
                                .map(move |e| android_messages::PartFile {
                                    path: format!("{dir}/{}", e.name),
                                    size: e.logical_size,
                                })
                        })
                        .collect();
                in_volume.extend(files.iter().map(|f| f.path.clone()));
                android_messages::read_with_parts(&db, &files)
            }
            signal::APP if signal_ios::is_database(&file.path) => {
                Self::read_signal_ios(fs, &file.path, src)
            }
            signal::APP => Self::read_signal(fs, &file.path, src, &located.root),
            session::APP => Self::read_session(fs, &file.path, src),
            snapchat::APP if snapchat_android::is_database(&file.path) => {
                // The newest rows are in the write-ahead log.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                snapchat_android::read(&db)
            }
            snapchat::APP => {
                // Deleted messages are looked for in the write-ahead log and the free pages.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The cache's index names the file of each picture; the people's names are in
                // `primary.docobjects`, beside the store.
                let cache = Self::open(
                    fs,
                    &format!(
                        "{}/global_scoped/cachecontroller/cache_controller.db",
                        located.root
                    ),
                    None,
                );
                let people = file.path.rsplit_once("/arroyo/").and_then(|(user, _)| {
                    Self::open(fs, &format!("{user}/DocObjects/primary.docobjects"), None)
                });
                // The Memories: the keychain's keys open `gallery.encrypteddb`, whose rows hold
                // each saved snap's key; the sizes of the cache's files are for the case.
                let (memories, sizes) = Self::snapchat_memories(fs, &file.path, &located.root);
                snapchat::read_with(
                    &db,
                    snapchat::Companions {
                        cache: cache.as_ref(),
                        people: people.as_ref(),
                        memories: &memories,
                        sizes: Some(&sizes),
                    },
                )
            }
            viber::APP if viber::is_android_database(&file.path) => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The pictures' folders on the shared storage: those that exist.
                let mut cache: Vec<String> = Vec::new();
                if let Some(a) = android {
                    let base = format!("{}/{}", a.media(), viber::ANDROID_FILES_UNDER_MEDIA);
                    for folder in [".image", ".thumbnails"] {
                        let dir = format!("{base}/{folder}");
                        cache.extend(
                            fs.read_dir(&dir)
                                .unwrap_or_default()
                                .into_iter()
                                .filter(|e| !e.is_dir && !e.deleted)
                                .take(MAX_PART_FILES)
                                .map(|e| format!("{dir}/{}", e.name)),
                        );
                    }
                }
                in_volume.extend(cache.iter().cloned());
                viber::read_android(&db, &cache)
            }
            viber::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let files = Self::viber_ios_files(fs, &file.path);
                viber::read_ios(&db, &files)
            }
            groupme::APP if groupme_android::is_database(&file.path) => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The application's image cache, on the shared storage: the files that exist
                // (a picture is named by the hash of its address).
                let cache: Vec<String> = android
                    .map(|a| format!("{}/{}", a.media(), groupme_android::CACHE_UNDER_MEDIA))
                    .map(|dir| {
                        fs.read_dir(&dir)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|e| !e.is_dir && !e.deleted)
                            .take(MAX_PART_FILES)
                            .map(|e| format!("{dir}/{}", e.name))
                            .collect()
                    })
                    .unwrap_or_default();
                in_volume.extend(cache.iter().cloned());
                groupme_android::read(&db, &cache)
            }
            groupme::APP => {
                // The newest rows, and the rows of a message rewritten, are in the write-ahead log.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                groupme::read(&db)
            }
            instagram::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The pictures are in the image library's disk cache, named by the hash of their address.
                let dir = format!(
                    "{}/cache/images",
                    instagram::app_folder(&file.path).unwrap_or_default()
                );
                let cache: Vec<String> = fs
                    .read_dir(&dir)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.is_dir && !e.deleted && e.name.ends_with(".clean"))
                    .take(MAX_PART_FILES)
                    .map(|e| format!("{dir}/{}", e.name))
                    .collect();
                in_volume.extend(cache.iter().cloned());
                instagram::read(&db, &cache)
            }
            line::APP if line::is_ios_database(&file.path) => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let files = Self::line_ios_files(fs, &file.path);
                in_volume.extend(files.iter().cloned());
                line::read_ios(&db, line::ios_account(&file.path), &files)
            }
            line::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let app = line::app_folder(&file.path).unwrap_or_default();
                let contacts = Self::open(fs, &format!("{app}/databases/contact"), None);
                // The conversations' files on the shared storage, the ones that exist.
                let mut files: Vec<String> = Vec::new();
                if let Some(a) = android {
                    let base = format!("{}/{}", a.media(), line::CHATS_UNDER_MEDIA);
                    for chat in fs
                        .read_dir(&base)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|e| e.is_dir)
                    {
                        let dir = format!("{base}/{}/messages", chat.name);
                        files.extend(
                            fs.read_dir(&dir)
                                .unwrap_or_default()
                                .into_iter()
                                .filter(|e| !e.is_dir && !e.deleted)
                                .take(MAX_PART_FILES)
                                .map(|e| format!("{dir}/{}", e.name)),
                        );
                    }
                }
                in_volume.extend(files.iter().cloned());
                line::read_android(&db, contacts.as_ref(), &files)
            }
            google_chat::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The folders the owner saves or picks pictures in: a message states the name.
                let mut files: Vec<String> = Vec::new();
                if let Some(a) = android {
                    let media = a.media();
                    for dir in [
                        format!("{media}/Download"),
                        format!("{media}/Pictures"),
                        format!(
                            "{media}/.transforms/synthetic/picker/0/com.android.providers.media.photopicker/media"
                        ),
                    ] {
                        files.extend(
                            fs.read_dir(&dir)
                                .unwrap_or_default()
                                .into_iter()
                                .filter(|e| !e.is_dir && !e.deleted)
                                .take(MAX_PART_FILES)
                                .map(|e| format!("{dir}/{}", e.name)),
                        );
                    }
                }
                in_volume.extend(files.iter().cloned());
                google_chat::read(&db, google_chat::account_of(&file.path), &files)
            }
            mewe::APP if mewe::is_ios_database(&file.path) => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                mewe::read_ios(&db)
            }
            mewe::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The image library's disk cache: a picture is named by the hash of its address.
                let cache: Vec<String> = mewe::app_folder(&file.path)
                    .map(|app| format!("{app}/{}", mewe::CACHE_FOLDER))
                    .map(|dir| {
                        fs.read_dir(&dir)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|e| !e.is_dir && !e.deleted)
                            .take(MAX_PART_FILES)
                            .map(|e| format!("{dir}/{}", e.name))
                            .collect()
                    })
                    .unwrap_or_default();
                in_volume.extend(cache.iter().cloned());
                mewe::read(&db, &cache)
            }
            clubhouse::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let dir = clubhouse::files_folder(&file.path).unwrap_or_default();
                let read = |p: &str| {
                    let f = fs.open_file(p).ok()?;
                    (f.len() <= 16 << 20)
                        .then(|| f.read_range(0..f.len()).ok())
                        .flatten()
                };
                // The application's replies (`/api/`), not every file of the cache.
                let entries = clubhouse::entries(&db, &dir, &|u| u.contains("/api/"), &read);
                in_volume.extend(entries.iter().filter_map(|e| e.file.clone()));
                clubhouse::read(&entries)
            }
            mega::APP => {
                // The newest rows are in the write-ahead log.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The files: the cache of the app group that keeps a copy of the same store (iPhone), else
                // the application's own folder (Android).
                let name = file.path.rsplit('/').next().unwrap_or_default().to_string();
                let mut caches: Vec<String> = Vec::new();
                if let Some(groups) = mega::app_groups(&file.path) {
                    for g in fs
                        .read_dir(&groups)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|e| e.is_dir)
                    {
                        let dir = format!("{groups}/{}", g.name);
                        if fs.open_file(&format!("{dir}/GroupSupport/{name}")).is_ok() {
                            caches.push(format!("{dir}/Library/Caches"));
                            break;
                        }
                    }
                }
                let mut files: Vec<String> = Vec::new();
                for cache in caches {
                    for kind in ["originalV3", "previewsV3", "thumbnailsV3"] {
                        let dir = format!("{cache}/{kind}");
                        for e in fs
                            .read_dir(&dir)
                            .unwrap_or_default()
                            .into_iter()
                            .take(MAX_PART_FILES)
                        {
                            let p = format!("{dir}/{}", e.name);
                            if e.is_dir {
                                // `originalV3/<handle>/<name>`.
                                files.extend(
                                    fs.read_dir(&p)
                                        .unwrap_or_default()
                                        .into_iter()
                                        .filter(|f| !f.is_dir && !f.deleted)
                                        .take(16)
                                        .map(|f| format!("{p}/{}", f.name)),
                                );
                            } else if !e.deleted {
                                files.push(p);
                            }
                        }
                    }
                }
                in_volume.extend(files.iter().cloned());
                mega::read(&db, &files)
            }
            qtox::APP => {
                // Plain SQLite when the profile has no password; SQLCipher otherwise (not read).
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed(
                        "history unreadable (a profile with a password is encrypted)".into(),
                    );
                };
                let name = file.path.rsplit('/').next().unwrap_or_default();
                let profile = name.strip_suffix(".db").unwrap_or(name);
                let exists = |p: &str| fs.open_file(p).is_ok();
                // `<profile>.tox` beside it: the account's identity, its friends (unencrypted only).
                let state_path = format!(
                    "{}.tox",
                    file.path.strip_suffix(".db").unwrap_or(&file.path)
                );
                let tox = fs
                    .open_file(&state_path)
                    .ok()
                    .filter(|s| s.len() <= qtox::MAX_STATE)
                    .and_then(|s| s.read_range(0..s.len()).ok())
                    .and_then(|b| qtox::profile(&b));
                if tox.is_some() {
                    in_volume.insert(state_path);
                }
                let store = qtox::read(&db, profile, tox.as_ref(), &exists);
                // The folder's log (one for all its profiles): read with the profile it names as the
                // current one, else the first.
                let dir = file.path.rsplit_once('/').map_or("", |(d, _)| d);
                let mut dbs: Vec<String> = fs
                    .read_dir(dir)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.is_dir && e.name.to_ascii_lowercase().ends_with(".db"))
                    .map(|e| e.name)
                    .collect();
                dbs.sort();
                let current = fs
                    .open_file(&format!("{dir}/qtox.ini"))
                    .ok()
                    .filter(|s| s.len() <= 1 << 20)
                    .and_then(|s| s.read_range(0..s.len()).ok())
                    .and_then(|b| {
                        String::from_utf8_lossy(&b).lines().find_map(|l| {
                            l.strip_prefix("currentProfile=")
                                .map(|p| format!("{}.db", p.trim()))
                        })
                    })
                    .filter(|c| dbs.contains(c));
                // A folder that does not list: this profile is the only one known.
                if current
                    .as_deref()
                    .or(dbs.first().map(String::as_str))
                    .unwrap_or(name)
                    == name
                {
                    let log_path = format!("{dir}/qtox.log");
                    if let Ok(log) = fs.open_file(&log_path) {
                        let sibling = |n: &str| -> Option<Arc<dyn DataSource>> {
                            fs.open_file(&format!("{dir}/{n}"))
                                .ok()
                                .map(|s| Arc::from(s) as Arc<dyn DataSource>)
                        };
                        let input = forensics_core::artifacts::Input {
                            path: &log_path,
                            source: Arc::from(log),
                            sibling: &sibling,
                        };
                        if let Ok(mut rows) = forensics_core::artifacts::qtox_log::read(&input) {
                            for r in &mut rows {
                                r.origin_path = Some(log_path.clone());
                                r.user = forensics_core::artifacts::user_of(&log_path);
                            }
                            artifacts = rows;
                        }
                    }
                }
                in_volume.extend(
                    store
                        .messages
                        .iter()
                        .filter_map(|m| m.attachment.as_ref()?.path.clone()),
                );
                store
            }
            mastodon::APP => {
                // `shared.sqlite` is a common name: the tables say whose it is.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                if !mastodon::is_store(&db) {
                    return MessengerOutcome::Failed("not Mastodon's store".into());
                }
                // The pictures are in the application's URL cache, in its data container (found by the
                // folder it keeps its cache in).
                let mut cached = std::collections::HashMap::new();
                if let Some(base) = mastodon::data_containers(&file.path) {
                    for c in fs
                        .read_dir(&base)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|e| e.is_dir)
                    {
                        let dir = format!("{base}/{}/Library/Caches/org.joinmastodon.app", c.name);
                        if let Some(cache) = Self::open(fs, &format!("{dir}/Cache.db"), None) {
                            cached = mastodon::cached_files(&cache, &format!("{dir}/fsCachedData"));
                            in_volume.extend(cached.values().cloned());
                            break;
                        }
                    }
                }
                mastodon::read(&db, &cached)
            }
            bereal::APP => {
                // The memories (the store), the account, the friends, and the media files named by digests.
                let read = |p: &str| {
                    let f = fs.open_file(p).ok()?;
                    (f.len() <= 64 << 20)
                        .then(|| f.read_range(0..f.len()).ok())
                        .flatten()
                };
                let Some(memories) = read(&file.path) else {
                    return MessengerOutcome::Failed("memories unreadable".into());
                };
                let container = bereal::container_of(&file.path)
                    .unwrap_or_default()
                    .to_string();
                let first_of = |dir: &str| {
                    fs.read_dir(&format!("{container}/Library/Caches/{dir}"))
                        .unwrap_or_default()
                        .into_iter()
                        .find(|e| !e.is_dir && !e.deleted)
                        .and_then(|e| read(&format!("{container}/Library/Caches/{dir}/{}", e.name)))
                };
                let (profile, friends) = (first_of(bereal::PROFILE), first_of(bereal::FRIENDS));
                let mut files: Vec<String> = Vec::new();
                for dir in bereal::MEDIA_FOLDERS {
                    let dir = format!("{container}/{dir}");
                    files.extend(
                        fs.read_dir(&dir)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|e| !e.is_dir && !e.deleted)
                            .take(MAX_PART_FILES)
                            .map(|e| format!("{dir}/{}", e.name)),
                    );
                }
                let store = bereal::read(&memories, profile.as_deref(), friends.as_deref(), &files);
                in_volume.extend(
                    store
                        .messages
                        .iter()
                        .filter_map(|m| m.attachment.as_ref()?.path.clone()),
                );
                store
            }
            life360::APP => {
                // The newest rows are in the write-ahead log; the name is common, the tables tell.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // Another application's `Messaging.sqlite`: not Life360's, nothing to say.
                if !life360::is_store(&db) {
                    return MessengerOutcome::Skipped;
                }
                // The check-ins: the server's replies the application's HTTP cache keeps.
                let cache = format!(
                    "{}/Library/Caches/com.life360.safetymap/Cache.db",
                    life360::container_of(&file.path).unwrap_or_default()
                );
                // A reply kept as a file of the cache (`fsCachedData`) is read too.
                let read = |p: &str| {
                    let f = fs.open_file(p).ok()?;
                    (f.len() <= 16 << 20)
                        .then(|| f.read_range(0..f.len()).ok())
                        .flatten()
                };
                let entries = Self::open(fs, &cache, None)
                    .map(|c| {
                        let dir = clubhouse::files_folder(&cache).unwrap_or_default();
                        clubhouse::entries(&c, &dir, &life360::is_checkin_url, &read)
                    })
                    .unwrap_or_default();
                let bodies: Vec<&[u8]> = entries
                    .iter()
                    .filter(|e| life360::is_checkin_url(&e.url))
                    .filter_map(|e| e.body.as_deref())
                    .collect();
                life360::read(&db, &life360::checkins(&bodies))
            }
            truth_social::APP => {
                // The newest rows, and a deleted message's earlier version, are in the write-ahead log.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // `attachments/<chat id>/<attachment id>.<ext>`, beside the store.
                let base = format!(
                    "{}/attachments",
                    truth_social::folder_of(&file.path).unwrap_or_default()
                );
                let mut files: Vec<String> = Vec::new();
                for chat in fs
                    .read_dir(&base)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| e.is_dir)
                {
                    let dir = format!("{base}/{}", chat.name);
                    files.extend(
                        fs.read_dir(&dir)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|e| !e.is_dir && !e.deleted)
                            .take(MAX_PART_FILES)
                            .map(|e| format!("{dir}/{}", e.name)),
                    );
                }
                in_volume.extend(files.iter().cloned());
                truth_social::read(&db, truth_social::account_of(&file.path), &files)
            }
            venmo::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let owner = venmo::preferences_path(&file.path)
                    .and_then(|p| fs.open_file(&p).ok())
                    .and_then(|f| f.read_range(0..f.len().min(1 << 20)).ok())
                    .map(|b| venmo::owner_of(&String::from_utf8_lossy(&b)))
                    .unwrap_or_default();
                venmo::read(&db, owner)
            }
            skout::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let owner = skout::preferences_path(&file.path)
                    .and_then(|p| fs.open_file(&p).ok())
                    .and_then(|f| f.read_range(0..f.len().min(1 << 20)).ok())
                    .map(|b| skout::owner_of(&String::from_utf8_lossy(&b)))
                    .unwrap_or_default();
                skout::read(&db, owner)
            }
            textnow::APP => {
                // The newest rows are in the write-ahead log; the account is in the preferences.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let owner = textnow::preferences_path(&file.path)
                    .and_then(|p| fs.open_file(&p).ok())
                    .and_then(|f| f.read_range(0..f.len().min(1 << 20)).ok())
                    .map(|b| textnow::owner_of(&String::from_utf8_lossy(&b)))
                    .unwrap_or_default();
                textnow::read(&db, owner)
            }
            burner::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let app = burner::app_folder(&file.path).unwrap_or_default();
                let book = Self::open(fs, &format!("{app}/databases/burnerDatabase.db"), None);
                // The image library's disk cache: a picture is named by the hash of its address.
                let dir = format!("{app}/{}", burner::CACHE_FOLDER);
                let cache: Vec<String> = fs
                    .read_dir(&dir)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.is_dir && !e.deleted)
                    .take(MAX_PART_FILES)
                    .map(|e| format!("{dir}/{}", e.name))
                    .collect();
                in_volume.extend(cache.iter().cloned());
                burner::read(&db, book.as_ref(), &cache)
            }
            tiktok::APP if tiktok::is_ios_database(&file.path) => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                tiktok::read_ios(&db, tiktok::ios_account_of(&file.path))
            }
            tiktok::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let app = tiktok::app_folder(&file.path).unwrap_or_default();
                let people = Self::open(fs, &format!("{app}/databases/db_im_contact"), None);
                tiktok::read(&db, tiktok::account_of(&file.path), people.as_ref())
            }
            reddit::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                reddit::read(&db)
            }
            teleguard::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let files = Self::teleguard_ios_files(fs, &file.path);
                in_volume.extend(files.iter().cloned());
                teleguard::read(&db, &files)
            }
            imo::APP if imo_android::is_database(&file.path) => {
                // The newest rows are in the write-ahead log; the account is in `accountdb.db`.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let app = imo_android::app_folder(&file.path).unwrap_or_default();
                let account = Self::open(fs, &format!("{app}/databases/accountdb.db"), None);
                imo_android::read(&db, account.as_ref())
            }
            imo::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The photos: `Library/Caches/videos/<media id>.webp` of the same container.
                let dir = format!(
                    "{}/Library/Caches/videos",
                    imo::container_of(&file.path).unwrap_or_default()
                );
                let files: Vec<String> = fs
                    .read_dir(&dir)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.is_dir && !e.deleted)
                    .take(MAX_PART_FILES)
                    .map(|e| format!("{dir}/{}", e.name))
                    .collect();
                in_volume.extend(files.iter().cloned());
                imo::read(&db, &files)
            }
            wire::APP if wire_android::is_database(&file.path) => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The assets the application cached, encrypted: named by their identifiers.
                let dir = wire_android::assets_folder(&file.path).unwrap_or_default();
                let files: Vec<String> = fs
                    .read_dir(&dir)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.is_dir && !e.deleted)
                    .take(MAX_PART_FILES)
                    .map(|e| format!("{dir}/{}", e.name))
                    .collect();
                in_volume.extend(files.iter().cloned());
                let account = file.path.rsplit('/').next().unwrap_or_default().to_string();
                wire_android::read(&db, &account, &files)
            }
            wire::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The account's cache: a picture is named by a hash of its message, sender and conversation.
                let dir = wire::cache_folder(&file.path).unwrap_or_default();
                let files: Vec<String> = fs
                    .read_dir(&dir)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.is_dir && !e.deleted)
                    .take(MAX_PART_FILES)
                    .map(|e| format!("{dir}/{}", e.name))
                    .collect();
                in_volume.extend(files.iter().cloned());
                wire::read(&db, wire::account_of(&file.path), &files)
            }
            gettr::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The people's pictures: the cache manager's table gives each address its file.
                let container = gettr::container_of(&file.path).unwrap_or_default();
                let images: Vec<(String, String)> = Self::open(
                    fs,
                    &format!("{container}/Library/Application Support/libCachedImageData.db"),
                    None,
                )
                .map(|cache| {
                    forensics_core::messenger::cached_images(
                        &cache,
                        &format!("{container}/Library/Caches/libCachedImageData"),
                    )
                })
                .unwrap_or_default();
                in_volume.extend(images.iter().map(|(_, f)| f.clone()));
                gettr::read(&db, gettr::account_of(&file.path), &images)
            }
            silent_phone::APP => {
                // The store's key: the keychain's PWDKey hashed with a salt, no password.
                let key = Self::ios_keychain_find(fs, &file.path, &|bytes| {
                    ios_keychain::secret(
                        bytes,
                        silent_phone::KEYCHAIN_GROUP,
                        silent_phone::KEYCHAIN_ACCOUNT,
                        Some(silent_phone::PWD_KEY_HEX_LEN),
                    )
                })
                .and_then(|item| silent_phone::store_key(&item));
                let wal = fs.open_file(&format!("{}-wal", file.path)).ok();
                match key.and_then(|k| {
                    silent_phone::open(Arc::clone(&src), wal.as_deref(), &k)
                        .ok()
                        .map(|db| (k, db))
                }) {
                    None => silent_phone::locked(),
                    Some((key, db)) => {
                        let group = silent_phone::group_folder(&file.path).unwrap_or_default();
                        // The user's name is in the name of a file beside the store.
                        let account = fs.read_dir(&format!("{group}/tivi")).ok().and_then(|es| {
                            es.iter()
                                .find_map(|e| silent_phone::account_of(&e.name).map(str::to_string))
                        });
                        // The attachments: `Chat/<attachment>.sc`, a property list with the file's name,
                        // size and a small picture of it (the file is in the application's cloud).
                        // The store's own folder (`Chat/`, whatever its case).
                        let chat = file
                            .path
                            .rsplit_once('/')
                            .map_or(String::new(), |(dir, _)| dir.to_string());
                        let mut previews = std::collections::HashMap::new();
                        for e in fs
                            .read_dir(&chat)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|e| !e.is_dir && !e.deleted && e.name.ends_with(".sc"))
                            .take(MAX_PART_FILES)
                        {
                            let path = format!("{chat}/{}", e.name);
                            // A preview is small; a bigger file is not one.
                            if e.logical_size > 32 << 20 {
                                continue;
                            }
                            let Ok(f) = fs.open_file(&path) else { continue };
                            let Ok(bytes) = f.read_range(0..f.len()) else {
                                continue;
                            };
                            if let (Some(name), Some(p)) =
                                (e.name.strip_suffix(".sc"), silent_phone::preview(&bytes))
                            {
                                previews.insert(name.to_lowercase(), p);
                            }
                        }
                        silent_phone::read(&db, &key, account.as_deref(), &previews)
                    }
                }
            }
            wickr::APP if wickr::is_android_database(&file.path) => {
                // The keys: the app's `files/kcd.wic` and `files/kck.wic`, opened with the app's
                // `android_id` (the system's `settings_ssaid.xml`); no password.
                let app = wickr::android_app_folder(&file.path).unwrap_or_default();
                // The application's package: its folder's name (Pro, Me...).
                let package = app.rsplit('/').next().unwrap_or_default();
                let read = |p: &str| {
                    let f = fs.open_file(p).ok()?;
                    (f.len() <= 1 << 20)
                        .then(|| f.read_range(0..f.len()).ok())
                        .flatten()
                };
                let android_id = android.and_then(|a| {
                    read(&format!(
                        "{}/system/users/{}/settings_ssaid.xml",
                        a.root, a.user
                    ))
                    .and_then(|x| {
                        // The folder's own name, else the known packages.
                        std::iter::once(package)
                            .chain(wickr::KNOWN_PACKAGES.iter().copied())
                            .find_map(|p| wickr::android_id_of(&x, p))
                    })
                });
                let keys = match (
                    read(&format!("{app}/files/kcd.wic")),
                    read(&format!("{app}/files/kck.wic")),
                    android_id,
                ) {
                    (Some(kcd), Some(kck), Some(id)) => wickr::android_keys(&kcd, &kck, &id),
                    _ => None,
                };
                let wal = fs.open_file(&format!("{}-wal", file.path)).ok();
                match keys.and_then(|k| {
                    wickr::open_android(Arc::clone(&src), wal.as_deref(), &k).map(|db| (k, db))
                }) {
                    None => wickr::locked(),
                    Some((keys, db)) => {
                        let enc = format!("{app}/files/enc");
                        let files: Vec<String> = fs
                            .read_dir(&enc)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|e| !e.is_dir && !e.deleted)
                            .take(MAX_PART_FILES)
                            .map(|e| format!("{enc}/{}", e.name))
                            .collect();
                        in_volume.extend(files.iter().cloned());
                        wickr::read_android(&db, &keys, &files)
                    }
                }
            }
            wickr::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The store's keys: the account's `ZPH`, opened with two items of the keychain, no
                // password. The bundle (the keychain's group and the device salt's) is the one the
                // group's preferences name, else a known one.
                let group = wickr::group_folder(&file.path).unwrap_or_default();
                let preferences: Vec<String> = fs
                    .read_dir(&format!("{group}/Library/Preferences"))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|e| e.name)
                    .collect();
                let bundles = wickr::bundles(&preferences);
                // The first keychain file, and in it the first bundle, whose two items open the
                // store (its index, then the items): a phone may hold more than one Wickr, an
                // extraction more than one keychain.
                let found = Self::ios_keychain_find(fs, &file.path, &|bytes| {
                    bundles.iter().enumerate().find_map(|(i, b)| {
                        let mut items =
                            ios_keychain::secret(bytes, b, "!devid!", Some(wickr::DEVID_LEN))?;
                        items.extend(ios_keychain::secret(
                            bytes,
                            b,
                            "activeAccount",
                            Some(wickr::ACTIVE_LEN),
                        )?);
                        wickr::keys_of(&db, &items, b)?;
                        let mut out = vec![u8::try_from(i).ok()?];
                        out.extend(items);
                        Some(out)
                    })
                });
                let keys = found.and_then(|found| {
                    let (i, items) = found.split_first()?;
                    wickr::keys_of(&db, items, bundles.get(usize::from(*i))?)
                });
                match keys {
                    None => wickr::locked(),
                    Some(keys) => {
                        // The files: `downloads/<guid>` beside the store, encrypted.
                        let downloads = format!(
                            "{}/downloads",
                            wickr::group_folder(&file.path).unwrap_or_default()
                        );
                        let files: Vec<String> = fs
                            .read_dir(&downloads)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|e| !e.is_dir && !e.deleted && !e.name.contains('@'))
                            .take(MAX_PART_FILES)
                            .map(|e| format!("{downloads}/{}", e.name))
                            .collect();
                        in_volume.extend(files.iter().cloned());
                        wickr::read(&db, &keys, &files)
                    }
                }
            }
            google_voice::APP if google_voice::ios::is_database(&file.path) => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The pictures: `Library/Caches/<account>/<attachment key>-original|large.jpeg`.
                let caches = google_voice::ios::caches_folder(&file.path).unwrap_or_default();
                let files: Vec<String> = fs
                    .read_dir(&caches)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.is_dir && !e.deleted)
                    .take(MAX_PART_FILES)
                    .map(|e| format!("{caches}/{}", e.name))
                    .collect();
                in_volume.extend(files.iter().cloned());
                google_voice::ios::read(&db, &files)
            }
            google_voice::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The pictures: the application's own cache names each one's file.
                let app = google_voice::app_folder(&file.path).unwrap_or_default();
                let cache = google_voice::account_folder(&file.path)
                    .map(|dir| format!("{dir}/SqliteKeyValueCache:MmsCache.db"))
                    .and_then(|p| Self::open(fs, &p, None));
                let photos = cache
                    .map(|c| google_voice::photo_paths(&c, app))
                    .unwrap_or_default();
                in_volume.extend(photos.values().cloned());
                google_voice::read(&db, &photos)
            }
            threema::APP if threema_android::is_database(&file.path) => {
                let app = threema_android::app_folder(&file.path).unwrap_or_default();
                let read_all = |p: String| {
                    fs.open_file(&p)
                        .ok()
                        .and_then(|f| f.read_range(0..f.len().min(1 << 20)).ok())
                };
                let key = match read_all(format!("{app}/files/key.dat")) {
                    Some(b) => threema_android::master_key(&b),
                    None => Err(threema_android::Locked::NoKeyFile),
                };
                let wal = fs.open_file(&format!("{}-wal", file.path)).ok();
                let db = key.and_then(|k| {
                    threema_android::open(src.clone(), wal.as_deref(), &k).map(|db| (db, k))
                });
                match db {
                    Err(why) => threema_android::locked(why),
                    Ok((db, key)) => {
                        let prefs =
                            read_all(format!("{app}/shared_prefs/ch.threema.app_preferences.xml"))
                                .map(|b| String::from_utf8_lossy(&b).into_owned());
                        // The files of the shared storage and the pictures' folders (legacy and
                        // current), among those that exist.
                        let mut files: Vec<String> = Vec::new();
                        if let Some(a) = android {
                            let base =
                                format!("{}/{}", a.media(), threema_android::DATA_UNDER_MEDIA);
                            for dir in [
                                base.clone(),
                                format!("{base}/.avatar"),
                                format!("{base}/.profile-pictures"),
                            ] {
                                files.extend(
                                    fs.read_dir(&dir)
                                        .unwrap_or_default()
                                        .into_iter()
                                        .filter(|e| !e.is_dir && !e.deleted)
                                        .take(MAX_PART_FILES)
                                        .map(|e| format!("{dir}/{}", e.name)),
                                );
                            }
                        }
                        in_volume.extend(files.iter().cloned());
                        threema_android::read(&db, &key, prefs.as_deref(), &files)
                    }
                }
            }
            threema::APP => {
                // The newest rows are in the write-ahead log; the media are inside the store.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                threema::read(&db)
            }
            kik::APP if kik_android::is_database(&file.path) => {
                // Deleted messages are in the write-ahead log and the free pages.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The account: the preferences file of the same account; the pictures the application
                // staged under `files/staging/`.
                let owner = kik_android::preferences_path(&file.path)
                    .and_then(|p| fs.open_file(&p).ok())
                    .and_then(|f| f.read_range(0..f.len().min(1 << 20)).ok())
                    .map(|b| kik_android::owner_of(&String::from_utf8_lossy(&b)))
                    .unwrap_or_default();
                let app = kik_android::app_folder(&file.path).unwrap_or_default();
                let mut files: Vec<String> = Vec::new();
                for folder in ["large", "small", "preview", ""] {
                    let dir = if folder.is_empty() {
                        format!("{app}/files/staging")
                    } else {
                        format!("{app}/files/staging/{folder}")
                    };
                    files.extend(
                        fs.read_dir(&dir)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|e| !e.is_dir && !e.deleted)
                            .take(MAX_PART_FILES)
                            .map(|e| format!("{dir}/{}", e.name)),
                    );
                }
                // Older versions keep a picture under `cache/<account>/chatPicsBig/<content id>.jpg`.
                if let Some(account) = file
                    .path
                    .rsplit('/')
                    .next()
                    .and_then(|n| n.strip_suffix(".kikDatabase.db"))
                {
                    let dir = format!("{app}/cache/{account}/chatPicsBig");
                    files.extend(
                        fs.read_dir(&dir)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|e| !e.is_dir && !e.deleted)
                            .take(MAX_PART_FILES)
                            .map(|e| format!("{dir}/{}", e.name)),
                    );
                }
                in_volume.extend(files.iter().cloned());
                kik_android::read(&db, owner, &files)
            }
            kik::APP => {
                // Deleted messages are in the write-ahead log and the free pages.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                kik::read(&db)
            }
            twitter::APP if twitter_android::is_database(&file.path) => {
                // The recent rows are in the write-ahead log.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                twitter_android::read(&db, twitter_android::account_of(&file.path))
            }
            twitter::APP if twitter_cache::is_archive(&file.path) => {
                // X 10.x keeps the inbox in an archive, not a database.
                let bytes = fs
                    .open_file(&file.path)
                    .ok()
                    .and_then(|f| f.read_range(0..f.len().min(256 << 20)).ok());
                match bytes.and_then(|b| twitter_cache::read(&b)) {
                    Some(store) => store,
                    None => return MessengerOutcome::Failed("inbox archive unreadable".into()),
                }
            }
            twitter::APP => {
                // The newest rows are in the write-ahead log: opened with it.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                twitter::read(&db, twitter::user_of(&file.path))
            }
            skype::APP => match Self::read_skype(fs, &file.path, src) {
                Ok(store) => store,
                Err(why) => return MessengerOutcome::Failed(why),
            },
            // The installation of the new Teams: its `settings.dat` stands for an
            // account with no data -- unless the package has a database, which is
            // the account's own file.
            zoom::APP => Self::read_zoom(fs, &file.path, src),
            slack::APP if slack_android::is_database(&file.path) => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The image cache of the workspace: a picture is `<sha256 of its address>.1`.
                let dir = format!(
                    "{}/{}/{}",
                    slack_android::app_folder(&file.path).unwrap_or_default(),
                    slack_android::CACHE_FOLDER,
                    slack_android::workspace_of(&file.path).unwrap_or_default()
                );
                let cache: Vec<String> = fs
                    .read_dir(&dir)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.is_dir && !e.deleted)
                    .take(MAX_PART_FILES)
                    .map(|e| format!("{dir}/{}", e.name))
                    .collect();
                in_volume.extend(cache.iter().cloned());
                slack_android::read(&db, &cache)
            }
            slack::APP => match Self::read_slack(fs, &file.path, src) {
                Ok(store) => store,
                Err(why) => return MessengerOutcome::Failed(why),
            },
            teams::APP if teams_android::is_database(&file.path) => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                // The HTTP cache: a picture is `<md5 of its address>.1`.
                let dir = format!(
                    "{}/{}",
                    teams_android::app_folder(&file.path).unwrap_or_default(),
                    teams_android::CACHE_FOLDER
                );
                let cache: Vec<String> = fs
                    .read_dir(&dir)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.is_dir && !e.deleted)
                    .take(MAX_PART_FILES)
                    .map(|e| format!("{dir}/{}", e.name))
                    .collect();
                in_volume.extend(cache.iter().cloned());
                teams_android::read(&db, &cache)
            }
            teams::APP if teams::is_settings(&file.path) => {
                if Self::teams_has_data(fs, &file.path) {
                    return MessengerOutcome::Skipped;
                }
                teams::installed(&file.path)
            }
            teams::APP => match Self::read_teams(fs, &file.path) {
                Ok(mut stores) => {
                    let first = stores.remove(0);
                    more = stores;
                    first
                }
                Err(why) => return MessengerOutcome::Failed(why),
            },
            telegram::APP if telegram_android::is_database(&file.path) => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                telegram_android::read(&db)
            }
            telegram::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                telegram::read(&db)
            }
            discord::APP if discord_kryo::is_messages_cache(&file.path) => {
                // The Kryo streams of `files/`: the newest of each kind.
                let dir = format!(
                    "{}/files",
                    discord_kryo::app_folder(&file.path).unwrap_or_default()
                );
                let names: Vec<String> = fs
                    .read_dir(&dir)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|e| !e.is_dir && !e.deleted)
                    .map(|e| e.name)
                    .collect();
                let whole = |s: &dyn DataSource| {
                    (s.len() <= KRYO_MAX)
                        .then(|| s.read_range(0..s.len()).ok())
                        .flatten()
                };
                let read = |kind: &str| {
                    discord_kryo::newest(&names, kind)
                        .and_then(|n| fs.open_file(&format!("{dir}/{n}")).ok())
                        .and_then(|f| whole(f.as_ref()))
                };
                let Some(messages) = whole(src.as_ref()) else {
                    return MessengerOutcome::Failed("Discord's message cache unreadable".into());
                };
                let files = discord_kryo::Files {
                    messages,
                    me: read("STORE_USERS_ME_V"),
                    channels: read("STORE_CHANNELS_V"),
                    private: read("STORE_CHANNELS_PRIVATE_V"),
                    guilds: read("STORE_GUILDS_V"),
                };
                // The classes from the application's own code on the device, else the table of 10.2.8.
                let schema = android
                    .and_then(|a| Self::discord_code(fs, &a.app_code()))
                    .unwrap_or_else(discord_kryo::Schema::builtin);
                match discord_kryo::read(&files, &schema) {
                    Ok(store) => store,
                    Err(why) => {
                        return MessengerOutcome::Failed(format!(
                            "Discord's Kryo store not followed ({}): {why}",
                            schema.origin
                        ))
                    }
                }
            }
            discord::APP if discord::is_android_cache(&file.path) => {
                // OkHttp's cache: `<md5>.0` names the address, `<md5>.1` is the body. The API's replies
                // are the messages; a picture's body is kept by its address, to be linked to its message.
                let mut carver = discord::Carver::new();
                let mut media: Vec<(String, String, u64)> = Vec::new();
                let entries = fs.read_dir(&located.root).unwrap_or_default();
                let sizes: std::collections::HashMap<&str, u64> = entries
                    .iter()
                    .map(|e| (e.name.as_str(), e.logical_size))
                    .collect();
                for e in entries
                    .iter()
                    .filter(|e| !e.is_dir && !e.deleted && e.name.ends_with(".0"))
                {
                    if cancel.is_cancelled() {
                        break;
                    }
                    let read = |name: &str, max: u64| {
                        let f = fs.open_file(&format!("{}/{name}", located.root)).ok()?;
                        f.read_range(0..f.len().min(max)).ok()
                    };
                    let Some(url) =
                        read(&e.name, 1 << 20).and_then(|m| discord::android_entry_url(&m))
                    else {
                        continue;
                    };
                    let body = format!("{}.1", e.name.trim_end_matches(".0"));
                    if discord::is_api_url(&url) {
                        if let Some(bytes) = read(&body, DISCORD_FILE_MAX) {
                            carver.feed_json(&bytes);
                        }
                    } else if let Some(size) = sizes.get(body.as_str()) {
                        media.push((url, format!("{}/{body}", located.root), *size));
                    }
                }
                // The account: the crash reporter keeps who was signed in (`cache/sentry/<id>/
                // .scope-cache/user.json`: the same `id`, `username` and `email` as `/users/@me`).
                if let Some((cache, _)) = located.root.rsplit_once('/') {
                    for d in fs
                        .read_dir(&format!("{cache}/sentry"))
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|d| d.is_dir && !d.deleted)
                        .take(8)
                    {
                        if let Ok(f) = fs
                            .open_file(&format!("{cache}/sentry/{}/.scope-cache/user.json", d.name))
                        {
                            if let Ok(b) = f.read_range(0..f.len().min(1 << 16)) {
                                carver.feed_json(&b);
                            }
                        }
                    }
                }
                let mut store = carver.finish();
                discord::link_cached_urls(&mut store, &media);
                in_volume.extend(media.iter().map(|(_, p, _)| p.clone()));
                store
            }
            discord::APP if discord::is_ios_cache(&file.path) => {
                // The phone's HTTP cache: the replies of the API, the big ones in `fsCachedData/`.
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let mut carver = discord::Carver::new();
                carver.feed_url_cache(&db, &|name| {
                    let f = fs
                        .open_file(&format!("{}/fsCachedData/{name}", located.root))
                        .ok()?;
                    f.read_range(0..f.len().min(DISCORD_FILE_MAX)).ok()
                });
                let mut store = carver.finish();
                // The pictures the user sent from the phone are kept by the name they went by,
                // in the folder above the cache's (`Library/Caches`).
                if let Some((caches, _)) = located.root.rsplit_once('/') {
                    let files: Vec<(String, u64)> = fs
                        .read_dir(caches)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|e| !e.is_dir && !e.deleted)
                        .take(100_000)
                        .map(|e| (format!("{caches}/{}", e.name), e.logical_size))
                        .collect();
                    discord::link_files(&mut store, &files);
                }
                store
            }
            discord::APP => {
                // The cache's files (`data_*`, `f_*`, or the simple cache's
                // entries), read one at a time: each can be tens of MB.
                let mut carver = discord::Carver::new();
                let mut seen = 0usize;
                for e in fs.read_dir(&located.root).unwrap_or_default() {
                    if e.is_dir || e.deleted || e.name == "index" || cancel.is_cancelled() {
                        continue;
                    }
                    // An external file of the cache is a media body: noted even
                    // when too big to read, so that its message finds it present.
                    carver.note_file(&e.name, e.logical_size);
                    if e.logical_size > DISCORD_FILE_MAX || seen >= DISCORD_FILES_MAX {
                        continue;
                    }
                    seen += 1;
                    let Ok(f) = fs.open_file(&format!("{}/{}", located.root, e.name)) else {
                        continue;
                    };
                    let mut at = 0u64;
                    let mut bytes = Vec::with_capacity(f.len() as usize);
                    while at < f.len() {
                        match f.read_range(at..(at + (8 << 20)).min(f.len())) {
                            Ok(chunk) if !chunk.is_empty() => {
                                at += chunk.len() as u64;
                                bytes.extend(chunk);
                            }
                            _ => break,
                        }
                    }
                    carver.feed_named(&e.name, bytes);
                }
                // Where the user went (the client's logs): a channel's server.
                if let Some(logs) = discord::logs_folder(&located.root) {
                    for e in fs.read_dir(&logs).unwrap_or_default() {
                        if e.is_dir
                            || e.deleted
                            || !discord::is_route_log(&e.name)
                            || e.logical_size > DISCORD_LOG_MAX
                            || cancel.is_cancelled()
                        {
                            continue;
                        }
                        if let Ok(f) = fs.open_file(&format!("{logs}/{}", e.name)) {
                            if let Ok(bytes) = f.read_range(0..f.len()) {
                                carver.feed_log(&bytes);
                            }
                        }
                    }
                }
                carver.finish()
            }
            facebook::APP if facebook_threads::is_database(&file.path) => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                let app = facebook_threads::app_folder(&file.path).unwrap_or_default();
                // The account: the application names its other databases after it.
                let names: Vec<String> = fs
                    .read_dir(&format!("{app}/databases"))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|e| e.name)
                    .collect();
                // The pictures saved with "Save".
                let mut files: Vec<String> = Vec::new();
                if let Some(a) = android {
                    let dir = format!("{}/Pictures/Messenger", a.media());
                    files.extend(
                        fs.read_dir(&dir)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|e| !e.is_dir && !e.deleted)
                            .take(MAX_PART_FILES)
                            .map(|e| format!("{dir}/{}", e.name)),
                    );
                }
                in_volume.extend(files.iter().cloned());
                facebook_threads::read(&db, facebook_threads::owner_of(&names).as_deref(), &files)
            }
            facebook::APP if facebook::is_encrypted(&file.path) => facebook::locked(&file.path),
            facebook::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                facebook::read_at(&db, &file.path)
            }
            airbnb::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                airbnb::read(&db, &file.path)
            }
            mattermost::APP => {
                let Some(db) = Self::open(fs, &file.path, Some(src)) else {
                    return MessengerOutcome::Failed("database unreadable".into());
                };
                mattermost::read(&db, &file.path)
            }
            _ => return MessengerOutcome::Skipped,
        };
        let media_root = if whatsapp_android::is_message_store(&file.path) {
            // Android: the shared storage's folder that exists (Android 11 moved
            // it); a message's path is relative to it, never to `Message/`.
            android_media.unwrap_or_else(|| located.root.clone())
        } else {
            match located.media_subfolder() {
                "" => located.root.clone(),
                _ if whatsapp_desktop::is_chat_index(&file.path) => {
                    whatsapp_desktop::package_of(&file.path)
                        .unwrap_or(&located.root)
                        .to_string()
                }
                // Signal on an iPhone: `attachment_files` in the newer app groups, `Attachments`
                // in the older (7.21 on iOS 17): whichever the group has.
                "attachment_files"
                    if fs
                        .read_dir(&format!("{}/attachment_files", located.root))
                        .is_err()
                        && fs
                            .read_dir(&format!("{}/Attachments", located.root))
                            .is_ok() =>
                {
                    format!("{}/Attachments", located.root)
                }
                sub => format!("{}/{sub}", located.root),
            }
        };
        // Cancelled before anything is written: no store read, nothing to count.
        if cancel.is_cancelled() {
            return MessengerOutcome::Skipped;
        }
        let pictures = Self::resolve_pictures(fs, &media_root, store.pictures, &registry);
        part(MessengerOutcome::Head {
            account: store.account,
            chats: store.chats,
            contacts: store.contacts,
            media_root: media_root.clone(),
            pictures,
        });
        if !artifacts.is_empty() {
            part(MessengerOutcome::Artifacts(artifacts));
        }
        // A file an Android store names by its path on the phone (an older
        // WhatsApp: `/storage/emulated/0/WhatsApp/...`, a Messages part on the
        // shared storage) is the extraction's own.
        let mut messages = store.messages;
        if let Some(android) = android {
            for a in messages.iter_mut().filter_map(|m| m.attachment.as_mut()) {
                for p in [&mut a.path, &mut a.thumbnail] {
                    if let Some(found) = p
                        .as_deref()
                        .filter(|d| d.starts_with('/') && !in_volume.contains(*d))
                        .and_then(|d| android.device_path(d))
                    {
                        *p = Some(found);
                    }
                }
            }
        }
        // A cancelled run stops between parts: what was handed on stays, the
        // engine records the run as cancelled (never as an unreadable store).
        let mut messages = messages.into_iter().peekable();
        while messages.peek().is_some() && !cancel.is_cancelled() {
            let batch: Vec<_> = messages.by_ref().take(MESSAGES_PER_PART).collect();
            part(MessengerOutcome::Messages(batch));
        }
        // Each further account: its head, then its messages (`store` files
        // them under the last head).
        for store in more {
            if cancel.is_cancelled() {
                break;
            }
            part(MessengerOutcome::Head {
                pictures: Self::resolve_pictures(fs, &media_root, store.pictures, &registry),
                account: store.account,
                chats: store.chats,
                contacts: store.contacts,
                media_root: media_root.clone(),
            });
            for batch in store.messages.chunks(MESSAGES_PER_PART) {
                if cancel.is_cancelled() {
                    break;
                }
                part(MessengerOutcome::Messages(batch.to_vec()));
            }
        }
        MessengerOutcome::Done
    }
    fn store(&self, case: &Case, file_id: i64, out: &MessengerOutcome) -> Result<(), CaseError> {
        let conn = case.connection();
        match out {
            MessengerOutcome::Head {
                account,
                chats,
                contacts,
                media_root,
                pictures,
            } => {
                let source = file_refs::source_of(conn, file_id)?;
                let account_id =
                    case_messenger::add_account(conn, source, account, file_id, media_root)?;
                let ids = case_messenger::add_chats(conn, account_id, chats)?;
                case_messenger::add_contacts(conn, account_id, contacts)?;
                case_messenger::add_pictures(conn, account_id, pictures)?;
                self.heads
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(file_id, (account_id, ids));
            }
            MessengerOutcome::Messages(messages) => {
                let heads = self
                    .heads
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some((_, chats)) = heads.get(&file_id) {
                    case_messenger::add_messages(conn, chats, messages)?;
                }
            }
            MessengerOutcome::Artifacts(rows) => {
                let source = file_refs::source_of(conn, file_id)?;
                let mut rows = rows.clone();
                for r in &mut rows {
                    r.origin_file_id = match r.origin_path.as_deref() {
                        Some(p) => file_refs::find_by_path(conn, source, p)?.map(|f| f.id),
                        None => None,
                    };
                }
                forensics_core::case::windows_artifacts::insert(conn, source, &rows)?;
            }
            MessengerOutcome::Failed(why) => {
                tracing::warn!(file_id, "messengers: file not read: {why}");
            }
            MessengerOutcome::Done | MessengerOutcome::Skipped => {}
        }
        Ok(())
    }
    fn rows(&self, out: &MessengerOutcome) -> usize {
        match out {
            MessengerOutcome::Head {
                chats, contacts, ..
            } => chats.len() + contacts.len() + 1,
            MessengerOutcome::Messages(m) => m.len().max(1),
            MessengerOutcome::Artifacts(a) => a.len().max(1),
            _ => 1,
        }
    }
    fn tally(&self, out: &MessengerOutcome) -> String {
        match out {
            MessengerOutcome::Head { .. }
            | MessengerOutcome::Messages(_)
            | MessengerOutcome::Artifacts(_)
            | MessengerOutcome::Done => "store",
            MessengerOutcome::Skipped => "skipped",
            MessengerOutcome::Failed(_) => "unreadable",
        }
        .into()
    }
    fn finished(
        &self,
        state: &AppState,
        source_row: i64,
        cancel: &CancellationToken,
    ) -> Result<(), String> {
        // An iPhone backup's applications whose store it does not hold (kept out of backups): said, not silent.
        if self.family == Family::Messengers && !cancel.is_cancelled() {
            let apps = self.family.apps();
            if let Err(e) = state.with_case_retrying(|case| {
                case_messenger::note_apps_without_store(case.connection(), source_row, apps)
            }) {
                tracing::warn!(
                    source_row,
                    "messengers: applications without a store not noted: {e}"
                );
            }
        }
        // The stores of this source are all in: conversations counted, the files
        // messages name linked to the volume's.
        if let Err(e) = case_messenger::finish_source(&state.in_parts(), source_row) {
            tracing::warn!(source_row, "messengers: conversations not counted: {e}");
        }
        Self::list_plain_attachments(state, source_row, cancel);
        self.heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        Ok(())
    }
}
