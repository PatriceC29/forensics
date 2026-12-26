//! Instant messengers: the conversations kept in a messenger application's own
//! store, read the way the application reads them (never the C library on
//! evidence: `crate::sqlite`). One module per application ([`whatsapp`]; Signal
//! next); this one is the model they all fill -- accounts, conversations and
//! their members, messages with their attachments, calls -- so the treatment,
//! the case tables and the interface know none of them in particular.
//!
//! Dates are naive UTC strings (`YYYY-MM-DD HH:MM:SS`), as everywhere.

pub mod address_book;
pub mod airbnb;
pub mod android_messages;
pub mod bereal;
pub mod burner;
pub mod clubhouse;
pub mod discord;
pub mod discord_kryo;
pub mod facebook;
pub mod facebook_threads;
pub mod gettr;
pub mod glide;
pub mod google_chat;
pub mod google_voice;
pub mod groupme;
pub mod groupme_android;
pub mod imo;
pub mod imo_android;
pub mod instagram;
pub mod ios_keychain;
pub mod ios_messages;
pub mod kik;
pub mod kik_android;
pub mod life360;
pub mod line;
pub mod mastodon;
pub mod mattermost;
pub mod mega;
pub mod mewe;
pub mod qtox;
pub mod reddit;
pub mod session;
pub mod signal;
pub mod signal_ios;
pub mod silent_phone;
pub mod skout;
pub mod skype;
pub mod slack;
pub mod slack_android;
pub mod snapchat;
pub mod snapchat_android;
pub mod snapchat_memories;
pub mod teams;
pub mod teams_android;
pub mod telegram;
pub mod telegram_android;
pub mod teleguard;
pub mod textnow;
pub mod threema;
pub mod threema_android;
pub mod tiktok;
pub mod truth_social;
pub mod twitter;
pub mod twitter_android;
pub mod twitter_cache;
pub mod venmo;
pub mod viber;
pub mod whatsapp;
pub mod whatsapp_android;
pub mod whatsapp_desktop;
pub mod wickr;
pub mod wire;
pub mod wire_android;
pub mod zoom;

/// Who reads an application's store: the Messageries treatment (the messaging
/// applications), or the phone's own (what the operating system keeps).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Family {
    #[default]
    Messengers,
    Phone,
}

impl Family {
    /// The family an application (the `app` of an account) belongs to.
    pub fn of(app: &str) -> Family {
        match app {
            ios_messages::APP | android_messages::APP => Family::Phone,
            _ => Family::Messengers,
        }
    }

    /// The applications of the family, as the case names them.
    pub fn apps(self) -> &'static [&'static str] {
        match self {
            Family::Messengers => &[
                whatsapp::APP,
                signal::APP,
                session::APP,
                twitter::APP,
                kik::APP,
                snapchat::APP,
                groupme::APP,
                viber::APP,
                threema::APP,
                google_voice::APP,
                gettr::APP,
                wickr::APP,
                silent_phone::APP,
                wire::APP,
                imo::APP,
                teleguard::APP,
                reddit::APP,
                tiktok::APP,
                burner::APP,
                textnow::APP,
                skout::APP,
                venmo::APP,
                truth_social::APP,
                mastodon::APP,
                life360::APP,
                bereal::APP,
                mega::APP,
                qtox::APP,
                clubhouse::APP,
                mewe::APP,
                google_chat::APP,
                line::APP,
                instagram::APP,
                telegram::APP,
                skype::APP,
                teams::APP,
                airbnb::APP,
                facebook::APP,
                discord::APP,
                zoom::APP,
                slack::APP,
                mattermost::APP,
            ],
            Family::Phone => &[ios_messages::APP, android_messages::APP],
        }
    }

    /// SQL `LIKE` patterns of the files the family reads.
    pub fn prefilters(self) -> &'static [&'static str] {
        match self {
            Family::Messengers => PATH_PREFILTERS,
            Family::Phone => PHONE_PREFILTERS,
        }
    }
}

/// SQL `LIKE` patterns of the files the phone's own treatment reads.
pub const PHONE_PREFILTERS: &[&str] = &[
    "%/library/sms/sms.db",
    "%/com.google.android.apps.messaging/databases/bugle_db",
];

/// SQL `LIKE` patterns of the files this reads (what a treatment narrows the
/// file table to before it looks at any).
pub const PATH_PREFILTERS: &[&str] = &[
    "%/group.net.whatsapp.whatsapp%.shared/chatstorage.sqlite",
    "%/group.net.whatsapp.whatsapp%.shared/contactsv2.sqlite",
    "%/shared/appgroup/%/chatstorage.sqlite",
    "%/shared/appgroup/%/contactsv2.sqlite",
    "%/5319275a.whatsappdesktop_cv1g1gvanyjgm/localstate/sessions/%/genericstorage.db",
    "%/com.whatsapp%/databases/msgstore.db",
    "%/signal/sql/db.sqlite",
    "%/grdb/signal.sqlite",
    "%/database/session.sqlite",
    "%/com.atebits.tweetie.databases/%-dmv2.db",
    "%/com.twitter.android/databases/%-66.db",
    "%/com.twitter.android/databases/%-60.db",
    "%/library/caches/com.atebits.tweetie.direct-message.cache/%",
    "%/cores/private/%/kik.sqlite",
    "%/kik.android/databases/%.kikdatabase.db",
    "%/threemadata.sqlite",
    "%/com.google.android.apps.googlevoice/files/accounts/%/legacymsgdbinstance.db",
    "%/library/application support/%/threadingstore.sqlite",
    "%/documents/db_u%.sqlite",
    "%/wickrlocal.sqlite",
    "%/com.wickr.%/databases/wickr_db",
    "%/com.mywickr.%/databases/wickr_db",
    "%/com.silentcircle.silentphone/chat/chatmessages_cipher.db",
    "%/accountdata/%/store/store.wiredatabase",
    "%/com.wire/databases/%-%-%-%-%",
    "%/documents/imodb2.sqlite",
    "%/com.imo.android.%/databases/imofriends.db",
    "%/library/teleguard_database.db",
    "%/com.reddit.frontpage/databases/matrix_session_%",
    "%/com.slack/databases/org_%",
    "%/com.microsoft.teams/databases/skypeteams.db",
    "%/com.zhiliaoapp.musically/databases/%_im.db",
    "%/application support/chatfiles/%/db.sqlite",
    "%/com.adhoclabs.burner/databases/com.adhoclabs.burner.messages.db",
    "%/com.enflick.android.textnow/databases/textnow_data.db",
    "%/com.skout.android/databases/skoutdatabase",
    "%/com.venmo/databases/venmo.sqlite",
    "%/com.discord/cache/http-cache/journal",
    "%/com.discord/files/store_messages_cache_v%",
    "%/com.mewe/databases/app_v3.db",
    "%/com.mewe/databases/app_database",
    "%/chat/v1/%/chatmodel.sqlite",
    "%/library/application support/messaging.sqlite",
    "%/library/caches/disk-bereal-memoriesrepository-subject-key/%",
    "%/containers/shared/appgroup/%/databases/shared.sqlite",
    "%/karere-%.db",
    "%/appdata/roaming/tox/%.db",
    "%/.config/tox/%.db",
    "%/application support/tox/%.db",
    "%/library/caches/co.alphaexploration.clubhouse/cache.db",
    "%/documents/sgrouplesdb.sqlite",
    "%/user_accounts/%/dynamite.db",
    "%/jp.naver.line.android/databases/naver_line",
    "%/privatestore/p_%/messages/line.sqlite",
    "%/com.instagram.android/databases/direct.db",
    "%/com.instagram.threadsapp/databases/direct.db",
    "%/ch.threema.app/databases/threema4.db",
    "%/com.facebook.orca/databases/msys_database_%",
    "%/com.facebook.orca/databases/threads_db2",
    "%/application support/groupme.sqlite",
    "%/com.groupme.android/databases/groupme.db",
    "%/com.viber/database/contacts.data",
    "%/com.viber.voip/databases/viber_messages",
    "%/org.telegram.messenger%/files/%cache4.db",
    "%/com.hammerandchisel.discord/cache.db",
    "%/user_scoped/%/arroyo/arroyo.db",
    "%/com.snapchat.android/databases/main.db",
    "%skype%/main.db",
    "%skype%/skype.db",
    "%skype%/s4l-%.db",
    "%/shared/appgroup/%/s4l-%.db",
    "%/skype for desktop/indexeddb/file__0.indexeddb.leveldb/current",
    "%/skypeforlinux/indexeddb/file__0.indexeddb.leveldb/current",
    "%/indexeddb/https_teams.%_0.indexeddb.leveldb/current",
    "%/packages/msteams_8wekyb3d8bbwe/settings/settings.dat",
    "%/zoom.us/data/zoommeeting.enc.db",
    "%/indexeddb/https_app.slack.com_0.indexeddb.leveldb/current",
    "%/https+++app.slack.com/idb/%.sqlite",
    "%/postbox/db/db_sqlite",
    "%/library/application support/user%messaging_core.sqlite3",
    "%/cache/cache_data/index",
    "%/lightspeed-userdatabases/%.db",
    "%/lightspeed-userdatabases/%.db.enc",
    "%/fbmessagingmailboxcaskstore/%/fb-msys-%.db",
    "%/group.com.mattermost/databases/%.db",
];

/// What a file is to a messenger's reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The conversations (WhatsApp's `ChatStorage.sqlite`).
    Store,
    /// The address book beside the store: read with it, nothing of its own.
    Contacts,
}

/// Where a file sits in a messenger's store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    pub app: &'static str,
    pub role: Role,
    /// The application's folder (the file's parent), which a message's own file
    /// path is relative to (`subfolder` of the application, then the path).
    pub root: String,
}

impl Located {
    /// The folder, under `root`, a message's file path starts in.
    pub fn media_subfolder(&self) -> &'static str {
        match self.app {
            whatsapp::APP => "Message",
            // The iPhone's app group keeps them in `attachment_files`.
            signal::APP if signal_ios::is_app_group(&self.root) => "attachment_files",
            signal::APP => "attachments.noindex",
            telegram::APP => "media",
            _ => "",
        }
    }
}

/// Rows of an Android store's table read at most: the messages, and every
/// table kept beside them (one row per message, per member, per call...).
pub(crate) const MAX_STORE_ROWS: usize = 3_000_000;

/// The rows of a store's `table`, as many as the messages may be (never the
/// readers' smaller default: a store's newest rows would be lost without a word).
pub(crate) fn store_rows(
    db: &crate::sqlite::Database,
    table: &str,
    key: Option<&str>,
) -> Vec<crate::sqlite::rows::Row> {
    crate::sqlite::rows::table_rows_up_to(db, table, key, MAX_STORE_ROWS)
}

/// A millisecond Unix time as a UTC time (a store writes -1, 0 or 1 for a
/// date it does not know).
pub(crate) fn utc_millis(ms: Option<i64>) -> Option<String> {
    crate::util::unix_millis_text(ms?)
}

/// Where an Android application's folder is: the root of its `data`
/// partition, whatever the extraction puts above it, and the user it belongs to
/// (0, or a second user's or a work profile's: 10...). The shared storage
/// (`media/<user>`) and the other applications' folders are found from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AndroidData<'a> {
    /// `/Dump/data` for `/Dump/data/data/<package>`; empty for the partition
    /// opened as a volume (`/data/<package>`, `/user/10/<package>`).
    pub root: &'a str,
    pub user: u32,
    /// The applications' folders are `user/<n>/` (an extraction of
    /// `data/user/0/` without `data/data/`), not `data/` for user 0.
    pub by_user: bool,
}

/// `<number>/<rest>`: the number and the rest.
fn numbered(path: &str) -> Option<(u32, &str)> {
    let (n, rest) = path.split_once('/')?;
    Some((n.parse().ok()?, rest))
}

impl<'a> AndroidData<'a> {
    /// The `data` of the application folder `app` (`.../data/data/<package>`,
    /// `.../data/user/<n>/<package>`).
    pub fn of_app(app: &'a str) -> Self {
        // The marker nearest the application's folder tells (a folder above the
        // extraction may have the same names).
        let flat = app.rfind("/data/data/").map(|i| AndroidData {
            root: &app[..i + "/data".len()],
            user: 0,
            by_user: false,
        });
        let by_user = app.rfind("/user/").and_then(|i| {
            let (user, _) = numbered(&app[i + "/user/".len()..])?;
            Some((
                i,
                AndroidData {
                    root: &app[..i],
                    user,
                    by_user: true,
                },
            ))
        });
        match (flat, by_user) {
            (Some(f), Some((i, u))) => {
                if i > f.root.len() {
                    u
                } else {
                    f
                }
            }
            (Some(f), None) => f,
            (None, Some((_, u))) => u,
            (None, None) => AndroidData {
                root: app.rfind("/data/").map_or("", |i| &app[..i]),
                user: 0,
                by_user: false,
            },
        }
    }

    /// The folder of the installed applications' code (`/data/app`).
    pub fn app_code(&self) -> String {
        format!("{}/app", self.root)
    }

    /// The user's shared storage (the phone's `/storage/emulated/<user>`).
    pub fn media(&self) -> String {
        format!("{}/media/{}", self.root, self.user)
    }

    /// The folder of the user's applications' credential-protected data.
    pub fn apps(&self) -> String {
        Self::apps_of(self.root, self.user, self.by_user)
    }

    /// The applications' folder of `user` in the partition at `root`.
    fn apps_of(root: &str, user: u32, by_user: bool) -> String {
        match (user, by_user) {
            (0, false) => format!("{root}/data"),
            (n, _) => format!("{root}/user/{n}"),
        }
    }

    /// The folder of the user's applications' device-protected data.
    pub fn apps_de(&self) -> String {
        format!("{}/user_de/{}", self.root, self.user)
    }

    /// Where a path of the phone (`/storage/emulated/<n>/...`, `/sdcard/...`,
    /// `/data/user/<n>/<package>/...`) is in the extraction; `None` for a path
    /// elsewhere.
    pub fn device_path(&self, device: &str) -> Option<String> {
        let root = self.root;
        for own in ["/storage/self/primary/", "/sdcard/", "/mnt/sdcard/"] {
            if let Some(rest) = device.strip_prefix(own) {
                return Some(format!("{}/{rest}", self.media()));
            }
        }
        for (prefix, folder) in [
            ("/storage/emulated/", "media"),
            ("/data/media/", "media"),
            ("/data/user_de/", "user_de"),
        ] {
            if let Some((n, rest)) = device.strip_prefix(prefix).and_then(numbered) {
                return Some(format!("{root}/{folder}/{n}/{rest}"));
            }
        }
        // An application's own folder, in the layout the extraction has.
        if let Some((n, rest)) = device.strip_prefix("/data/user/").and_then(numbered) {
            return Some(format!("{}/{rest}", Self::apps_of(root, n, self.by_user)));
        }
        let rest = device.strip_prefix("/data/data/")?;
        Some(format!("{}/{rest}", Self::apps_of(root, 0, self.by_user)))
    }
}

/// What a `shared_prefs` file (Android's XML preferences) says of `name`: the `value` of a number or a
/// boolean (`<long name="USERID" value="9"/>`), the text of a string (`<string name="u">x</string>`),
/// without its entities. `None` when it is absent or empty.
pub(crate) fn pref_value(prefs: &str, name: &str) -> Option<String> {
    let rest = &prefs[prefs.find(&format!("name=\"{name}\""))?..];
    let open = rest.find('>')?;
    let head = &rest[..open];
    let raw = if let Some(at) = head.find("value=\"") {
        let v = &head[at + 7..];
        &v[..v.find('"')?]
    } else if head.ends_with('/') {
        return None;
    } else {
        let body = &rest[open + 1..];
        &body[..body.find('<')?]
    };
    let v = raw
        .trim()
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    (!v.is_empty()).then_some(v)
}

/// An Android application's database path cut at its `databases/` folder,
/// whatever its case (`Databases/` in a host folder): the application's folder,
/// and the folder's own name as written.
pub(crate) fn split_databases(path: &str) -> Option<(&str, &str)> {
    // ASCII lower-casing keeps every byte where it is.
    let at = path.to_ascii_lowercase().rfind("/databases/")?;
    Some((&path[..at], &path[at + 1..at + "/databases".len()]))
}

/// The `data` of an Android store (`store_path`: WhatsApp's `msgstore.db`,
/// Messages' `bugle_db`), `None` for another store.
pub fn android_store_data(store_path: &str) -> Option<AndroidData<'_>> {
    if whatsapp_android::is_message_store(store_path) {
        whatsapp_android::app_folder(store_path).map(|(_, data)| data)
    } else if android_messages::is_database(store_path) {
        android_messages::app_folder(store_path).map(AndroidData::of_app)
    } else if groupme_android::is_database(store_path) {
        groupme_android::app_folder(store_path).map(AndroidData::of_app)
    } else if telegram_android::is_database(store_path) {
        telegram_android::app_folder(store_path).map(AndroidData::of_app)
    } else if viber::is_android_database(store_path) {
        viber::android_folder(store_path).map(AndroidData::of_app)
    } else if instagram::is_database(store_path) {
        instagram::app_folder(store_path).map(AndroidData::of_app)
    } else if imo_android::is_database(store_path) {
        imo_android::app_folder(store_path).map(AndroidData::of_app)
    } else if discord_kryo::is_messages_cache(store_path) {
        discord_kryo::app_folder(store_path).map(AndroidData::of_app)
    } else if facebook_threads::is_database(store_path) {
        facebook_threads::app_folder(store_path).map(AndroidData::of_app)
    } else if line::is_database(store_path) {
        line::app_folder(store_path).map(AndroidData::of_app)
    } else if google_chat::is_database(store_path) {
        google_chat::app_folder(store_path).map(AndroidData::of_app)
    } else if mewe::is_database(store_path) {
        mewe::app_folder(store_path).map(AndroidData::of_app)
    } else if burner::is_database(store_path) {
        burner::app_folder(store_path).map(AndroidData::of_app)
    } else if textnow::is_database(store_path) {
        textnow::app_folder(store_path).map(AndroidData::of_app)
    } else if skout::is_database(store_path) {
        skout::app_folder(store_path).map(AndroidData::of_app)
    } else if venmo::is_database(store_path) {
        venmo::app_folder(store_path).map(AndroidData::of_app)
    } else if tiktok::is_database(store_path) {
        tiktok::app_folder(store_path).map(AndroidData::of_app)
    } else if slack_android::is_database(store_path) {
        slack_android::app_folder(store_path).map(AndroidData::of_app)
    } else if teams_android::is_database(store_path) {
        teams_android::app_folder(store_path).map(AndroidData::of_app)
    } else if reddit::is_database(store_path) {
        reddit::app_folder(store_path).map(AndroidData::of_app)
    } else if google_voice::is_database(store_path) {
        google_voice::app_folder(store_path).map(AndroidData::of_app)
    } else if wickr::is_android_database(store_path) {
        wickr::android_app_folder(store_path).map(AndroidData::of_app)
    } else if threema_android::is_database(store_path) {
        threema_android::app_folder(store_path).map(AndroidData::of_app)
    } else {
        None
    }
}

/// The files of a Flutter application's image cache (`flutter_cache_manager`: `libCachedImageData.db`,
/// table `cacheObject`: `url`, `relativePath`) as `(address, file)`, the files being in `folder`.
pub fn cached_images(db: &crate::sqlite::Database, folder: &str) -> Vec<(String, String)> {
    use crate::sqlite::rows::text;
    store_rows(db, "cacheObject", Some("_id"))
        .iter()
        .filter_map(|r| {
            let rel = text(r, "relativePath")
                .filter(|p| !p.contains(['/', '\\']) && !p.contains(".."))?;
            Some((text(r, "url")?, format!("{folder}/{rel}")))
        })
        .collect()
}

/// The store `path` is, if it is one.
pub fn locate(path: &str) -> Option<Located> {
    let role = if ios_messages::is_sms_db(path) {
        (ios_messages::APP, Role::Store)
    } else if android_messages::is_database(path) {
        (android_messages::APP, Role::Store)
    } else if whatsapp_desktop::is_chat_index(path)
        || whatsapp::is_chat_storage(path)
        || whatsapp_android::is_message_store(path)
    {
        (whatsapp::APP, Role::Store)
    } else if signal::is_database(path) {
        (signal::APP, Role::Store)
    } else if session::is_database(path) {
        (session::APP, Role::Store)
    } else if twitter::is_database(path)
        || twitter_cache::is_archive(path)
        || twitter_android::is_database(path)
    {
        (twitter::APP, Role::Store)
    } else if kik::is_database(path) || kik_android::is_database(path) {
        (kik::APP, Role::Store)
    } else if viber::is_ios_database(path) || viber::is_android_database(path) {
        (viber::APP, Role::Store)
    } else if groupme::is_database(path) || groupme_android::is_database(path) {
        (groupme::APP, Role::Store)
    } else if instagram::is_database(path) {
        (instagram::APP, Role::Store)
    } else if line::is_database(path) || line::is_ios_database(path) {
        (line::APP, Role::Store)
    } else if google_chat::is_database(path) {
        (google_chat::APP, Role::Store)
    } else if mewe::is_database(path) || mewe::is_ios_database(path) {
        (mewe::APP, Role::Store)
    } else if burner::is_database(path) {
        (burner::APP, Role::Store)
    } else if textnow::is_database(path) {
        (textnow::APP, Role::Store)
    } else if skout::is_database(path) {
        (skout::APP, Role::Store)
    } else if truth_social::is_database(path) {
        (truth_social::APP, Role::Store)
    } else if mastodon::is_database(path) {
        (mastodon::APP, Role::Store)
    } else if life360::is_database(path) {
        (life360::APP, Role::Store)
    } else if bereal::is_database(path) {
        (bereal::APP, Role::Store)
    } else if mega::is_database(path) {
        (mega::APP, Role::Store)
    } else if qtox::is_database(path) {
        (qtox::APP, Role::Store)
    } else if clubhouse::is_database(path) {
        (clubhouse::APP, Role::Store)
    } else if venmo::is_database(path) {
        (venmo::APP, Role::Store)
    } else if tiktok::is_database(path) || tiktok::is_ios_database(path) {
        (tiktok::APP, Role::Store)
    } else if reddit::is_database(path) {
        (reddit::APP, Role::Store)
    } else if teleguard::is_database(path) {
        (teleguard::APP, Role::Store)
    } else if imo::is_database(path) || imo_android::is_database(path) {
        (imo::APP, Role::Store)
    } else if wire::is_database(path) || wire_android::is_database(path) {
        (wire::APP, Role::Store)
    } else if gettr::is_database(path) {
        (gettr::APP, Role::Store)
    } else if wickr::is_database(path) || wickr::is_android_database(path) {
        (wickr::APP, Role::Store)
    } else if silent_phone::is_database(path) {
        (silent_phone::APP, Role::Store)
    } else if google_voice::is_database(path) || google_voice::ios::is_database(path) {
        (google_voice::APP, Role::Store)
    } else if threema::is_database(path) || threema_android::is_database(path) {
        (threema::APP, Role::Store)
    } else if snapchat::is_database(path) || snapchat_android::is_database(path) {
        (snapchat::APP, Role::Store)
    } else if telegram::is_database(path) || telegram_android::is_database(path) {
        (telegram::APP, Role::Store)
    } else if skype::format_of(path).is_some() {
        (skype::APP, Role::Store)
    } else if teams::is_database(path)
        || teams::is_settings(path)
        || teams_android::is_database(path)
    {
        (teams::APP, Role::Store)
    } else if airbnb::is_database(path) {
        (airbnb::APP, Role::Store)
    } else if facebook::is_database(path)
        || facebook::is_encrypted(path)
        || facebook_threads::is_database(path)
    {
        (facebook::APP, Role::Store)
    } else if discord::is_database(path)
        || discord::is_ios_cache(path)
        || discord::is_android_cache(path)
        || discord_kryo::is_messages_cache(path)
    {
        (discord::APP, Role::Store)
    } else if zoom::is_database(path) {
        (zoom::APP, Role::Store)
    } else if slack::is_database(path)
        || slack::is_firefox_database(path)
        || slack_android::is_database(path)
    {
        (slack::APP, Role::Store)
    } else if mattermost::is_database(path) {
        (mattermost::APP, Role::Store)
    } else if whatsapp::is_contacts(path) {
        (whatsapp::APP, Role::Contacts)
    } else {
        return None;
    };
    // Signal's files sit in `sql/`; its folder is the application's.
    let root = match role.0 {
        signal::APP => signal::app_folder(path).unwrap_or_default(),
        session::APP => session::app_folder(path).unwrap_or_default(),
        // Snapchat's files are under `Documents`, which a path relative to the root starts in.
        snapchat::APP if snapchat_android::is_database(path) => {
            snapchat_android::app_folder(path).unwrap_or_default()
        }
        snapchat::APP => snapchat::documents_of(path).unwrap_or_default(),
        telegram::APP if telegram_android::is_database(path) => {
            telegram_android::app_folder(path).unwrap_or_default()
        }
        telegram::APP => telegram::postbox_folder(path).unwrap_or_default(),
        whatsapp::APP if whatsapp_desktop::is_chat_index(path) => {
            whatsapp_desktop::session_folder(path).unwrap_or_default()
        }
        // The application's folder, which a file's path is relative to.
        android_messages::APP => android_messages::app_folder(path).unwrap_or_default(),
        // The application's folder: where the files of the conversations are
        // (the shared storage) is the treatment's to find, among the folders
        // that exist (`whatsapp_android::media_root`).
        whatsapp::APP if whatsapp_android::is_message_store(path) => {
            whatsapp_android::app_folder(path)
                .map(|(folder, _)| folder)
                .unwrap_or_default()
        }
        viber::APP if viber::is_android_database(path) => {
            viber::android_folder(path).unwrap_or_default()
        }
        groupme::APP if groupme_android::is_database(path) => {
            groupme_android::app_folder(path).unwrap_or_default()
        }
        instagram::APP if instagram::is_database(path) => {
            instagram::app_folder(path).unwrap_or_default()
        }
        line::APP if line::is_database(path) => line::app_folder(path).unwrap_or_default(),
        line::APP if line::is_ios_database(path) => line::ios_folder(path).unwrap_or_default(),
        google_chat::APP if google_chat::is_database(path) => {
            google_chat::app_folder(path).unwrap_or_default()
        }
        mewe::APP if mewe::is_database(path) => mewe::app_folder(path).unwrap_or_default(),
        mewe::APP if mewe::is_ios_database(path) => mewe::container_of(path).unwrap_or_default(),
        burner::APP if burner::is_database(path) => burner::app_folder(path).unwrap_or_default(),
        textnow::APP if textnow::is_database(path) => textnow::app_folder(path).unwrap_or_default(),
        skout::APP if skout::is_database(path) => skout::app_folder(path).unwrap_or_default(),
        venmo::APP if venmo::is_database(path) => venmo::app_folder(path).unwrap_or_default(),
        bereal::APP if bereal::is_database(path) => bereal::container_of(path).unwrap_or_default(),
        life360::APP if life360::is_database(path) => {
            life360::container_of(path).unwrap_or_default()
        }
        truth_social::APP if truth_social::is_database(path) => path
            .to_ascii_lowercase()
            .rfind("/chat/v1/")
            .map_or("", |i| &path[..i]),
        tiktok::APP if tiktok::is_database(path) => tiktok::app_folder(path).unwrap_or_default(),
        tiktok::APP if tiktok::is_ios_database(path) => path
            .rsplit_once("/Library/")
            .map_or("", |(container, _)| container),
        slack::APP if slack_android::is_database(path) => {
            slack_android::app_folder(path).unwrap_or_default()
        }
        teams::APP if teams_android::is_database(path) => {
            teams_android::app_folder(path).unwrap_or_default()
        }
        reddit::APP if reddit::is_database(path) => reddit::app_folder(path).unwrap_or_default(),
        teleguard::APP if teleguard::is_database(path) => {
            teleguard::app_folder(path).unwrap_or_default()
        }
        imo::APP if imo::is_database(path) => imo::container_of(path).unwrap_or_default(),
        imo::APP if imo_android::is_database(path) => {
            imo_android::app_folder(path).unwrap_or_default()
        }
        wire::APP if wire::is_database(path) => wire::app_folder(path).unwrap_or_default(),
        wire::APP if wire_android::is_database(path) => {
            wire_android::app_folder(path).unwrap_or_default()
        }
        gettr::APP if gettr::is_database(path) => gettr::container_of(path).unwrap_or_default(),
        twitter::APP if twitter_android::is_database(path) => {
            twitter_android::app_folder(path).unwrap_or_default()
        }
        kik::APP if kik_android::is_database(path) => {
            kik_android::app_folder(path).unwrap_or_default()
        }
        wickr::APP if wickr::is_database(path) => wickr::group_folder(path).unwrap_or_default(),
        wickr::APP if wickr::is_android_database(path) => {
            wickr::android_app_folder(path).unwrap_or_default()
        }
        silent_phone::APP if silent_phone::is_database(path) => {
            silent_phone::group_folder(path).unwrap_or_default()
        }
        google_voice::APP if google_voice::is_database(path) => {
            google_voice::app_folder(path).unwrap_or_default()
        }
        google_voice::APP if google_voice::ios::is_database(path) => path
            .to_ascii_lowercase()
            .rfind("/library/")
            .map_or("", |i| &path[..i]),
        threema::APP if threema_android::is_database(path) => {
            threema_android::app_folder(path).unwrap_or_default()
        }
        _ => path.rsplit_once('/').map_or("", |(dir, _)| dir),
    }
    .to_string();
    Some(Located {
        app: role.0,
        role: role.1,
        root,
    })
}

/// What a conversation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatKind {
    /// Two people.
    Direct,
    Group,
    /// A broadcast list.
    Broadcast,
    /// The "status" (stories) of a contact, kept as a conversation.
    Status,
    /// A channel (WhatsApp's newsletters): one publishes, many read.
    Channel,
    /// A kind the application has that this does not know (its code).
    Other(i64),
}

impl ChatKind {
    /// The word the case stores.
    pub fn code(&self) -> String {
        match self {
            ChatKind::Direct => "direct".into(),
            ChatKind::Group => "group".into(),
            ChatKind::Broadcast => "broadcast".into(),
            ChatKind::Status => "status".into(),
            ChatKind::Channel => "channel".into(),
            ChatKind::Other(n) => format!("other:{n}"),
        }
    }
}

/// Characters of a quoted message kept.
pub(crate) const QUOTE_CHARS: usize = 300;

/// What a reply shows of the message it answers: `Ada: le plan`, or just one
/// of the two.
pub(crate) fn quote_line(who: Option<String>, words: Option<String>) -> Option<String> {
    let line = match (who, words) {
        (Some(w), Some(t)) => format!("{w}: {t}"),
        (None, Some(t)) => t,
        (Some(w), None) => w,
        (None, None) => return None,
    };
    Some(line.chars().take(QUOTE_CHARS).collect())
}

/// What `m` says, for a reply that quotes it: its text, else the name of its
/// file, else its kind (`[image]`).
pub(crate) fn words_of(m: &Message) -> String {
    m.text
        .clone()
        .or_else(|| m.attachment.as_ref()?.title.clone())
        .unwrap_or_else(|| format!("[{}]", m.kind.code()))
}

/// Who said `m`, for a reply that quotes it: `me` (the account's own name) when
/// the account sent it, else the sender's name or identifier.
pub(crate) fn author_label(m: &Message, me: Option<&str>) -> Option<String> {
    if m.from_me {
        me.map(String::from)
    } else {
        m.sender_name.clone().or_else(|| m.sender.clone())
    }
}

/// A call as the application's log words it: `call: voice, incoming, missed,
/// 12 s` -- `parts` are its kind, direction and outcome, `seconds` how long
/// it lasted when it did.
pub(crate) fn call_text(mut parts: Vec<String>, seconds: Option<i64>) -> String {
    if let Some(s) = seconds.filter(|s| *s >= 1) {
        parts.push(format!("{s} s"));
    }
    format!("call: {}", parts.join(", "))
}

/// Reactions grouped by emoji, in the order they were first seen:
/// `👍 Ada, Bob; ❤️ Eve`.
pub(crate) fn reactions_text(said: &[(String, String)]) -> Option<String> {
    let mut groups: Vec<(&str, Vec<&str>)> = Vec::new();
    for (emoji, who) in said {
        match groups.iter_mut().find(|(e, _)| e == emoji) {
            Some((_, people)) => people.push(who),
            None => groups.push((emoji, vec![who])),
        }
    }
    (!groups.is_empty()).then(|| {
        groups
            .iter()
            .map(|(e, people)| format!("{e} {}", people.join(", ")))
            .collect::<Vec<_>>()
            .join("; ")
    })
}

/// What a message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Text,
    Image,
    Video,
    /// A voice message or an audio file.
    Audio,
    Contact,
    Location,
    /// A link, with its preview.
    Link,
    Document,
    Gif,
    Sticker,
    /// What the application says itself: a member joined, the group was
    /// renamed, the encryption notice...
    System,
    /// A voice or video call (`call: voice, outgoing, 24 s`), from the
    /// application's call log.
    Call,
    /// A message its sender or the application deleted.
    Deleted,
    /// A kind the application has that this does not know (its code).
    Other(i64),
}

impl MessageKind {
    pub fn code(&self) -> String {
        match self {
            MessageKind::Text => "text".into(),
            MessageKind::Image => "image".into(),
            MessageKind::Video => "video".into(),
            MessageKind::Audio => "audio".into(),
            MessageKind::Contact => "contact".into(),
            MessageKind::Location => "location".into(),
            MessageKind::Link => "link".into(),
            MessageKind::Document => "document".into(),
            MessageKind::Gif => "gif".into(),
            MessageKind::Sticker => "sticker".into(),
            MessageKind::System => "system".into(),
            MessageKind::Call => "call".into(),
            MessageKind::Deleted => "deleted".into(),
            MessageKind::Other(n) => format!("other:{n}"),
        }
    }
}

/// The owner of the store.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Account {
    /// The application (`whatsapp`, `signal`).
    pub app: &'static str,
    /// The account's own identifier (a WhatsApp JID, a Signal number), when the
    /// store says it.
    pub id: Option<String>,
    pub name: Option<String>,
    /// What else the store says about its owner and the application
    /// (`Fact`), in the order they are shown.
    pub facts: Vec<Fact>,
}

/// One thing a store says about its account: `key` names it (the interface
/// has the words), `value` is as the store gives it.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Fact {
    pub key: String,
    pub value: String,
}

/// A person of a conversation.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Member {
    /// The identifier the application uses (`33612345678@s.whatsapp.net`).
    pub id: String,
    pub name: Option<String>,
    pub admin: bool,
    /// Still in the group (a member who left is kept, `false`).
    pub active: bool,
}

/// A person the application knows, whatever conversation they are in: the
/// address book's entries and the people met in conversations or groups.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Contact {
    /// The identifier the application uses: the phone-number one when there is
    /// one (`33612345678@s.whatsapp.net`), else the account-hiding one (`@lid`).
    pub id: String,
    /// The name the owner gave them (the address book's).
    pub name: Option<String>,
    /// The name they gave themselves.
    pub push_name: Option<String>,
    pub phone: Option<String>,
    /// How the address book labels that number (mobile, home...).
    pub phone_label: Option<String>,
    /// The second identifier (`@lid`) the application knows them by.
    pub lid: Option<String>,
    /// The text they show about themselves, and when they set it.
    pub about: Option<String>,
    pub about_date: Option<String>,
    /// When the application last saw them online (naive UTC).
    pub last_seen: Option<String>,
    /// In the owner's address book (`false`: only met in a conversation).
    pub address_book: bool,
    /// Conversations they are in (their own, and the groups they belong to).
    pub chats: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Chat {
    /// Its identifier in the store (a WhatsApp JID): what messages point to.
    pub key: String,
    pub kind: ChatKind,
    pub name: Option<String>,
    pub archived: bool,
    pub hidden: bool,
    /// Removed by the user (the conversation may still hold messages).
    pub removed: bool,
    pub unread: u32,
    pub last_message: Option<String>,
    /// A group's creation date and creator.
    pub created: Option<String>,
    pub creator: Option<String>,
    pub members: Vec<Member>,
}

impl Chat {
    /// A conversation the store has nothing but the key and the name of.
    pub(crate) fn new(key: String, kind: ChatKind, name: Option<String>) -> Self {
        Chat {
            key,
            kind,
            name,
            archived: false,
            hidden: false,
            removed: false,
            unread: 0,
            last_message: None,
            created: None,
            creator: None,
            members: Vec::new(),
        }
    }
}

/// What a message carries beyond its text.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Attachment {
    /// The file in the application's folder (relative to it), when the store
    /// names one.
    pub path: Option<String>,
    pub thumbnail: Option<String>,
    /// Where the application downloaded it from.
    pub url: Option<String>,
    pub title: Option<String>,
    pub size: Option<u64>,
    pub duration_s: Option<u64>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// A shared contact's name.
    pub contact: Option<String>,
    /// The key of the file when the application keeps it encrypted (Signal
    /// Desktop's `localKey`, base64): what `crypto::attachment_keys` opens it with.
    pub key: Option<String>,
    /// The miniature the store keeps in its own database (a link's preview, a
    /// place's map), as the application wrote it. Shared like a picture's bytes.
    pub thumbnail_data: Option<std::sync::Arc<[u8]>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// The conversation's key.
    pub chat: String,
    /// The row in the store, and the message's own identifier there (WhatsApp's
    /// stanza id): the identity a message is kept by across runs.
    pub row: i64,
    pub id: Option<String>,
    pub from_me: bool,
    /// Who sent it, when it is not the account: the identifier, the name.
    pub sender: Option<String>,
    pub sender_name: Option<String>,
    pub sent: Option<String>,
    pub kind: MessageKind,
    pub text: Option<String>,
    /// The application's code of the delivery status (sent, delivered, read).
    pub status: Option<i64>,
    pub starred: bool,
    /// What a system message is (the application's code of the group event).
    pub event: Option<i64>,
    pub attachment: Option<Attachment>,
    /// Who and what it answers (`Ada: le plan`), when it is a reply.
    pub quote: Option<String>,
    /// The reactions to it, by emoji (`👍 Ada, Bob; ❤️ Eve`).
    pub reactions: Option<String>,
    /// The versions it had before it was edited, oldest first, one line each
    /// (`2026-01-02 03:04:05 UTC: the text before`); `text` is the last.
    pub edits: Option<String>,
    /// Who it reached and when, one line each (`Ada: Read 2026-01-02 03:04:05
    /// UTC`), when the application keeps delivery states.
    pub receipts: Option<String>,
    /// How many times it was forwarded, when the application says (WhatsApp's
    /// forwarding score: 1 once, 5 and more "many times").
    pub forwarded: Option<i64>,
}

/// What a profile picture belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PictureOwner {
    /// The store's owner.
    Account,
    /// A person (`Contact::id`).
    Contact,
    /// A conversation, a group's (`Chat::key`).
    Chat,
}

impl PictureOwner {
    pub fn code(&self) -> &'static str {
        match self {
            PictureOwner::Account => "account",
            PictureOwner::Contact => "contact",
            PictureOwner::Chat => "chat",
        }
    }
}

/// Where a profile picture is.
#[derive(Debug, Clone, PartialEq)]
pub enum PictureSource {
    /// A file of the volume, by its path relative to the account's folder: the
    /// first of these that exists (the application keeps a picture in more than
    /// one size or name).
    Path(Vec<String>),
    /// A file of the volume the application keeps encrypted (Signal Desktop's
    /// `localKey`, base64), with its plain size when it says.
    Encrypted {
        path: String,
        key: String,
        size: Option<u64>,
    },
    /// The picture itself, when the store keeps it (a database's blob). Shared:
    /// one picture kept under several keys is one allocation, and one miniature.
    Bytes(std::sync::Arc<[u8]>),
}

/// A profile picture the store has for a person, a group or the account.
#[derive(Debug, Clone, PartialEq)]
pub struct ProfilePicture {
    pub owner: PictureOwner,
    /// The identifier of the owner: `Contact::id`, `Chat::key`, or empty for the account.
    pub key: String,
    pub source: PictureSource,
}

/// Everything read of one store.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Store {
    pub account: Account,
    pub chats: Vec<Chat>,
    pub contacts: Vec<Contact>,
    pub messages: Vec<Message>,
    pub pictures: Vec<ProfilePicture>,
}

/// What the files of an application are, as the Files list tells them apart,
/// in the order they are listed.
pub const FILE_CATEGORIES: [&str; 8] = [
    "database",
    "preferences",
    "log",
    "notification",
    "media",
    "thumbnail",
    "application",
    "other",
];

/// The words that make a path one of `app`'s (lower case, searched in the
/// whole path): its containers, its folders, its bundle (up to five, `|` apart).
pub fn app_path_marker(app: &str) -> &'static str {
    match app {
        "whatsapp" => "whatsapp",
        "signal" => "application support/signal/|group.org.whispersystems.signal|org.whispersystems.signal",
        "session" => "com.loki-project.loki-messenger|group.com.loki-project",
        "twitter" => "com.atebits.tweetie|com.atebits.tweetie2|com.twitter.android",
        "kik" => "com.kik.chat|group.com.kik.chat|/cores/private/|kik.android",
        "threema" => "threema",
        "google_voice" => "com.google.android.apps.googlevoice|/threadingstore.sqlite",
        "gettr" => "com.gettr",
        "wickr" => "wickr",
        "silent_phone" => "com.silentcircle.silentphone",
        "wire" => "/accountdata/|com.wire|wire-account",
        "imo" => "co.babypenguin.imo|/imodb2|com.imo.android",
        "teleguard" => "swisscows|teleguard",
        "reddit" => "com.reddit",
        "tiktok" => "com.zhiliaoapp.musically|/application support/chatfiles/",
        "burner" => "com.adhoclabs.burner",
        "textnow" => "com.enflick.android.textnow",
        "skout" => "com.skout.android",
        "venmo" => "com.venmo",
        "truth_social" => "com.tmediatech.truthsocial",
        "mastodon" => "joinmastodon|/databases/shared.sqlite",
        "life360" => "life360",
        "bereal" => "bereal|alexisbarreyat",
        "clubhouse" => "co.alphaexploration.clubhouse|group.alphaexploration.clubhouse",
        "mega" => "mega.ios|mega.privacy.android|/karere-|originalv3|thumbnailsv3",
        "qtox" => "/roaming/tox/|/.config/tox/|/application support/tox/|/qtox/",
        "mewe" => "com.mewe|com.sgrouples",
        "google_chat" => "com.google.android.apps.dynamite|/user_accounts/",
        "line" => "jp.naver.line|/privatestore/p_|group.com.linecorp",
        "instagram" => "com.instagram",
        "groupme" => "groupme",
        "viber" => "viber",
        "snapchat" => "com.toyopagroup.picaboo|group.snapchat.picaboo|/user_scoped/|com.snap.file_manager|com.snapchat.android",
        "telegram" => "telegram",
        "skype" => "skype",
        // Not "teams": "Steam" has it. Several words, `|` apart.
        "teams" => "msteams|/microsoft/teams/|/https_teams.",
        "airbnb" => "com.airbnb.app/",
        "facebook_messenger" => "com.facebook.",
        "discord" => "/discord|com.hammerandchisel.discord|/com.discord/",
        "zoom" => "zoom.us|/zoomchat.plist|us.zoom.",
        "slack" => "application support/slack/|/roaming/slack/|/slack.app/|https_app.slack.com|https+++app.slack.com|/com.slack/",
        "mattermost" => "group.com.mattermost|com.mattermost.rn",
        "ios_messages" => "library/sms/",
        "android_messages" => "com.google.android.apps.messaging/",
        _ => "",
    }
}

/// The category (of [`FILE_CATEGORIES`]) of a file of `app` by its path.
pub fn file_category(app: &str, path: &str) -> &'static str {
    let p = path.to_lowercase().replace('\\', "/");
    let ends = |suffixes: &[&str]| suffixes.iter().any(|s| p.ends_with(s));
    match app {
        "whatsapp" => {
            if p.contains("/whatsapp.app/") {
                "application"
            } else if p.contains("/whatsapp/media/") || p.contains("/whatsapp business/media/") {
                if ends(&[".thumb"]) || p.contains("/.thumbs/") {
                    "thumbnail"
                } else {
                    "media"
                }
            } else if ends(&[
                ".sqlite",
                ".sqlite-wal",
                ".sqlite-shm",
                ".sqlite3",
                ".db",
                ".db-wal",
                ".db-shm",
            ]) {
                "database"
            } else if p.contains("/message/media/") {
                if ends(&[".thumb"]) {
                    "thumbnail"
                } else {
                    "media"
                }
            } else if p.contains(".serviceextension/") && p.contains("/tmp/") {
                "notification"
            } else if ends(&[".plist", ".sfl", ".sfl2", ".sfl3", ".sfl4"]) {
                "preferences"
            } else if p.contains("/logs/") || ends(&[".log"]) {
                "log"
            } else {
                "other"
            }
        }
        "ios_messages" => {
            if ends(&[".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite-wal"]) {
                "database"
            } else if p.contains("/attachments/") {
                if ends(&[".ico", ".pluginpayloadattachment"]) {
                    "thumbnail"
                } else {
                    "media"
                }
            } else if ends(&[".plist"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "android_messages" => {
            if ends(&[
                "bugle_db",
                "bugle_backup_db",
                ".db",
                "-wal",
                "-shm",
                "-journal",
            ]) {
                "database"
            } else if p.contains("/telephony_cache/") || p.contains("/files/") {
                "media"
            } else if ends(&[".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "telegram" => {
            if p.contains("/postbox/db/") || p.contains("/accounts-metadata/db/") {
                "database"
            } else if p.contains("/postbox/media/") {
                if ends(&[".meta"]) {
                    "thumbnail"
                } else {
                    "media"
                }
            } else if ends(&[".plist"]) {
                "preferences"
            } else if p.contains("/logs/") || ends(&[".log"]) {
                "log"
            } else if p.contains("/telegram.app/") {
                "application"
            } else {
                "other"
            }
        }
        "signal" => {
            if ends(&[
                ".sqlite",
                ".sqlite-wal",
                ".sqlite-shm",
                ".db",
                ".db-wal",
                ".db-shm",
            ]) || p.contains("/indexeddb/")
            {
                "database"
            } else if p.contains("/attachments.noindex/")
                || p.contains("/drafts.noindex/")
                || p.contains("/downloads.noindex/")
                || p.contains("/attachment_files/")
            {
                "media"
            } else if p.contains("/avatarbuilder/") || p.contains("/megaphoneimages/") {
                "thumbnail"
            } else if p.contains("/logs/") || p.contains("/nselogs/") || ends(&[".log"]) {
                "log"
            } else if ends(&["config.json", "ephemeral.json", "/preferences", ".plist"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "snapchat" => {
            if ends(&[
                ".db",
                ".db-wal",
                ".db-shm",
                ".sqlite",
                ".sqlite3",
                ".sqlite3-wal",
            ]) {
                "database"
            } else if p.contains("/com.snap.file_manager_") {
                "media"
            } else if ends(&[".plist"]) {
                "preferences"
            } else if ends(&[".log"]) {
                "log"
            } else {
                "other"
            }
        }
        "viber" => {
            if ends(&[
                ".data",
                ".sqlite",
                ".db",
                "viber_messages",
                "-wal",
                "-shm",
                "-journal",
            ]) {
                "database"
            } else if p.contains("/attachmentspreview/")
                || p.contains("/documents/attachments/")
                || p.contains("/.image/")
            {
                "media"
            } else if p.contains("/.thumbnails/") || p.contains("/contacticons/") {
                "thumbnail"
            } else if ends(&[".plist"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "groupme" => {
            if ends(&[
                ".sqlite",
                ".sqlite-wal",
                ".sqlite-shm",
                ".db",
                ".db-journal",
            ]) {
                "database"
            } else if p.contains("/groupme_image_cache/") && !p.ends_with("/journal") {
                "media"
            } else if ends(&[".plist"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "instagram" => {
            if ends(&[".db", ".db-wal", ".db-shm", ".db-journal"]) {
                "database"
            } else if p.contains("/cache/images/") && p.ends_with(".clean") {
                "media"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "line" => {
            if ends(&[
                "/naver_line",
                "/naver_line-wal",
                "/naver_line-shm",
                "/contact",
                "/contact-wal",
                "/contact-shm",
                ".db",
                ".sqlite",
                ".sqlite-wal",
                ".sqlite-shm",
            ]) {
                "database"
            } else if p.contains("/message thumbnails/") {
                "thumbnail"
            } else if p.contains("/message attachments/") {
                "media"
            } else if p.contains("/files/chats/") {
                if p.ends_with(".thumb") {
                    "thumbnail"
                } else {
                    "media"
                }
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "google_chat" => {
            if ends(&[".db", ".db-wal", ".db-shm"]) {
                "database"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "mewe" => {
            if ends(&[
                ".sqlite",
                ".sqlite-wal",
                ".sqlite-shm",
                ".db",
                ".db-wal",
                ".db-shm",
            ]) {
                "database"
            } else if p.contains("/image_manager_disk_cache/") {
                "media"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "clubhouse" => {
            if ends(&["/cache.db", "/cache.db-wal", "/cache.db-shm"]) {
                "database"
            } else if p.contains("/fscacheddata/") || ends(&[".m4a"]) {
                "media"
            } else if ends(&[".plist"]) {
                "preferences"
            } else if ends(&[".log"]) {
                "log"
            } else {
                "other"
            }
        }
        "mega" => {
            if p.contains("/karere-")
                || p.contains("megaclient_statecache")
                || ends(&[".sqlite", ".sqlite-wal"])
            {
                "database"
            } else if p.contains("/originalv3/") || p.contains("/previewsv3/") {
                "media"
            } else if p.contains("/thumbnailsv3/") {
                "thumbnail"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "qtox" => {
            if ends(&[".db"]) {
                "database"
            } else if p.contains("/tox/images/") || p.contains("/avatars/") {
                "media"
            } else if ends(&[".ini", ".tox"]) {
                "preferences"
            } else if ends(&[".log"]) {
                "log"
            } else if ends(&[".exe", ".dll"]) {
                "application"
            } else {
                "other"
            }
        }
        "bereal" => {
            if p.contains("/disk-bereal-") {
                "database"
            } else if p.contains("sdimagecache")
                || p.contains("video_cache")
                || ends(&[".mp4", ".webp"])
            {
                "media"
            } else if ends(&[".sqlite", ".sqlite-wal", ".sqlite-shm"]) {
                "database"
            } else if ends(&[".plist"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "life360" => {
            if ends(&[".sqlite", ".sqlite-wal", ".sqlite-shm"]) {
                "database"
            } else if p.contains("/fscacheddata/") || p.contains("datakit.cache") {
                "media"
            } else if p.ends_with(".log") {
                "log"
            } else if ends(&[".plist"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "mastodon" => {
            if ends(&[".sqlite", ".sqlite-wal", ".sqlite-shm"]) {
                "database"
            } else if p.contains("/fscacheddata/") || p.contains("/sdimagecache/") {
                "media"
            } else if ends(&[".plist"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "truth_social" => {
            if ends(&[".sqlite", ".sqlite-wal", ".sqlite-shm"]) {
                "database"
            } else if p.contains("/chat/v1/") && p.contains("/attachments/") {
                "media"
            } else if ends(&[".plist"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "venmo" => {
            if ends(&[".sqlite", ".sqlite-wal", ".sqlite-shm", ".db", ".db-wal"]) {
                "database"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "skout" => {
            if p.ends_with("/skoutdatabase") || ends(&[".db", ".db-wal", ".db-shm", ".db-journal"])
            {
                "database"
            } else if p.contains("/cache/.cache/") {
                "media"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "textnow" => {
            if ends(&[".db", ".db-wal", ".db-shm", ".db-journal"]) {
                "database"
            } else if p.contains("/textnow images/") || p.contains("/files/textnow/") {
                "media"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "burner" => {
            if ends(&[".db", ".db-wal", ".db-shm", ".db-journal"]) {
                "database"
            } else if p.contains("/image_manager_disk_cache/") {
                "media"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "tiktok" => {
            if ends(&[
                "_im.db",
                "_im.db-wal",
                "_im.db-shm",
                "/db_im_contact",
                "/db_im_contact-wal",
                "/db.sqlite",
                "/db.sqlite-wal",
            ]) {
                "database"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "reddit" => {
            if p.contains("/com.reddit.frontpage/databases/") {
                "database"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "teleguard" => {
            if ends(&[".db", ".db-wal", ".db-shm"]) {
                "database"
            } else if p.contains("/library/caches/images/") {
                "media"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "imo" => {
            if ends(&[
                ".sqlite",
                ".sqlite-wal",
                ".sqlite-shm",
                "/imofriends.db",
                "/accountdb.db",
            ]) {
                "database"
            } else if p.contains("/library/caches/videos/")
                || (p.contains("/com.imo.android.") && p.contains("/cache/img_"))
            {
                "media"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "wire" => {
            if ends(&[
                ".wiredatabase",
                ".wiredatabase-wal",
                ".wiredatabase-shm",
                ".sqlite",
                ".sqlite-wal",
            ]) {
                "database"
            } else if p.contains("/library/caches/wire-account-") || p.contains("/cache/assets_") {
                "media"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "silent_phone" => {
            if ends(&[".db", ".db-wal", ".db-shm"]) {
                "database"
            } else if ends(&[".sc"]) {
                "media"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        // The Kryo streams of the version of 2020 (`files/STORE_*_V<n>`).
        "discord" if p.contains("/com.discord/files/store_") => "database",
        "discord" if p.contains("/com.discord/cache/http-cache/") => {
            // OkHttp's cache: `<md5>.0` names the address, `<md5>.1` is the body (an API reply or a file).
            if p.ends_with(".1") {
                "media"
            } else {
                "database"
            }
        }
        "wickr" => {
            if ends(&[
                ".sqlite",
                ".sqlite-wal",
                ".sqlite-shm",
                "/wickr_db",
                "/wickr_db-wal",
            ]) {
                "database"
            } else if p.contains("/downloads/") || p.contains("/files/enc/") {
                "media"
            } else if ends(&[".plist", ".wickr"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "gettr" => {
            if ends(&[".sqlite", ".sqlite-wal", ".sqlite-shm", ".db"]) {
                "database"
            } else if p.contains("/library/caches/libcachedimagedata/") {
                "media"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "google_voice" => {
            if ends(&[
                ".db",
                ".db-wal",
                ".db-shm",
                ".sqlite",
                ".sqlite-wal",
                ".sqlite-shm",
            ]) {
                "database"
            } else if p.contains("/photo mms images/") || p.contains("/library/caches/") {
                "media"
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "threema" => {
            if ends(&[
                ".sqlite",
                ".sqlite-wal",
                ".sqlite-shm",
                ".db",
                ".db-wal",
                ".db-shm",
            ]) {
                "database"
            } else if p.contains("/_external_data/") || p.contains("/ch.threema.app/files/data/") {
                // Android: the files are `.<uid>`, the pictures of the people in `.avatar/`.
                if p.contains("/.avatar/") || p.contains("/.profile-pictures/") {
                    "thumbnail"
                } else {
                    "media"
                }
            } else if ends(&[".plist", ".xml"]) {
                "preferences"
            } else if ends(&[".log"]) {
                "log"
            } else {
                "other"
            }
        }
        "kik" => {
            if ends(&[
                ".sqlite",
                ".sqlite-wal",
                ".sqlite-shm",
                ".kikdatabase.db",
                ".kikdatabase.db-wal",
            ]) {
                "database"
            } else if p.contains("/content_manager/data_cache/")
                || p.contains("/files/staging/")
                || p.contains("/chatpicsbig/")
            {
                "media"
            } else if p.contains("/profpix/") || p.contains("/smiley_storage/") {
                "thumbnail"
            } else if p.contains("/defaults/") || ends(&[".plist", ".defaults"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "twitter" => {
            if ends(&[
                ".db",
                ".db-wal",
                ".db-shm",
                ".sqlite",
                ".sqlite3",
                ".sqlite3-wal",
            ]) || p.contains("/com.atebits.tweetie.direct-message.cache/")
            {
                "database"
            } else if p.contains("/com.atebits.tweetie.direct-message.attachments/") {
                "media"
            } else if p.contains("/tipimagepipeline/") {
                "thumbnail"
            } else if p.contains("/logs/") || ends(&[".log", ".clsrecord"]) {
                "log"
            } else if ends(&[".plist"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "session" => {
            if ends(&[".sqlite", ".sqlite-wal", ".sqlite-shm"]) {
                "database"
            } else if p.contains("/attachments/") || p.contains("/displaypictures/") {
                "media"
            } else if p.contains("/profileavatars/") {
                "thumbnail"
            } else if p.contains("/logs/") || ends(&[".log"]) {
                "log"
            } else if ends(&[".plist"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "slack" => {
            if p.contains("/com.slack/databases/") {
                "database"
            } else if p.contains("/com.slack/cache/slack_image_cache/") {
                if p.ends_with(".1") {
                    "media"
                } else {
                    "other"
                }
            } else if p.contains("/indexeddb/")
                || p.contains("/local storage/")
                || p.contains("/session storage/")
                || p.contains("/service worker/database/")
                || ends(&[".sqlite", ".db", ".db-wal", "cookies"])
            {
                "database"
            } else if p.contains("/logs/") || p.contains("/crashpad/") || ends(&[".log", ".pma"]) {
                "log"
            } else if p.contains("ca.slack-edge.com") || p.contains("/avatars/") {
                "thumbnail"
            } else if p.contains("/cache/")
                || p.contains("/cachestorage/")
                || p.contains("/scriptcache/")
                || p.contains("/code cache/")
                || p.contains("/gpucache/")
            {
                "media"
            } else if p.contains("/slack.app/") {
                "application"
            } else if ends(&[".json", "/preferences", "installation"]) {
                "preferences"
            } else {
                "other"
            }
        }
        "zoom" => {
            if ends(&[".db", ".db-wal", ".db-shm", ".db-journal"]) {
                "database"
            } else if p.contains("/confavatar/") {
                "thumbnail"
            } else if p.contains("/zoom.us.app/") {
                "application"
            } else if ends(&[".plist", ".ini"]) {
                "preferences"
            } else if ends(&[".log", ".bin"]) || p.contains("/logs/") {
                "log"
            } else {
                "other"
            }
        }
        "skype" | "teams" => {
            if ends(&[
                ".db",
                ".db-wal",
                ".db-shm",
                ".db-journal",
                ".sqlite",
                ".ldb",
            ]) || p.contains("/indexeddb/")
            {
                "database"
            } else if p.contains("/avatar/") {
                "thumbnail"
            } else if p.contains("/media_messaging/")
                || p.contains("/predefinedimages/")
                || p.contains("/image_cache/")
                || (p.contains("/com.microsoft.teams/cache/") && p.ends_with(".1"))
            {
                "media"
            } else if ends(&[".etl", ".log"]) || p.contains("/logs/") || p.contains("diagoutputdir")
            {
                "log"
            } else if ends(&[
                ".conf",
                "config.xml",
                "shared.xml",
                "settings.json",
                "settings.dat",
                "/preferences",
            ]) {
                "preferences"
            } else if p.contains("/skype.app/") || p.contains("/windowsapps/") {
                "application"
            } else {
                "other"
            }
        }
        "mattermost" | "facebook_messenger" | "airbnb" => {
            if ends(&[
                ".db",
                ".db-wal",
                ".db-shm",
                ".sqlite",
                ".sqlite3",
                "/threads_db2",
                "/threads_db2-wal",
            ]) {
                "database"
            } else if p.contains("/pictures/messenger/") {
                "media"
            } else if ends(&[".plist"]) {
                "preferences"
            } else if ends(&[".log", ".txt"]) {
                "log"
            } else {
                "other"
            }
        }
        _ => "other",
    }
}
