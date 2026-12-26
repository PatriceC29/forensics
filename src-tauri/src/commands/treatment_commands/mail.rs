use forensics_core::case::mail as case_mail;
use forensics_core::mail::{
    self, apple_mail, mbox, message, thunderbird, windows_live_mail, Located, Role,
};

use super::*;

/// "Mail": reads the local stores of the mail clients found in the sources
/// (Thunderbird, Windows Live Mail: `forensics_core::mail`) into the case --
/// profiles,
/// accounts as the settings describe them, folders, and one row per
/// message with where its bytes are. A mailbox is read as it is (mbox,
/// Maildir): its messages, flags and, for the deleted ones the client left
/// in the file, their state. A run replaces the mail rows of each source it
/// covers; the discussions are grouped once a source's files are all in
/// (`finished`).
#[derive(Default)]
pub(super) struct MailArtifacts {
    /// Where each candidate file sits in its client's store, worked out by
    /// `only` for its own source -- the folders holding a `prefs.js` of that
    /// source are its profiles (a profile copied out and renamed is told by
    /// that alone), never another source's.
    located: std::sync::Mutex<std::collections::HashMap<i64, Located>>,
    /// The `profiles.ini` files read, with the profiles each lists: applied
    /// once the profiles themselves are in (`finished`) -- the list is no
    /// profile, it names and is kept with the ones it lists.
    listed: std::sync::Mutex<Vec<(i64, Vec<thunderbird::ListedProfile>)>>,
    /// The case's password secrets, read by `prepare`: passphrases to try on
    /// the OpenPGP keys of a profile, to give an encrypted message its subject.
    case_passwords: std::sync::Mutex<Vec<String>>,
    /// The OpenPGP keys of each profile, read and unlocked when the first of
    /// its encrypted messages needs them, for all its mailboxes (by volume and
    /// profile folder; `None`: the profile has no key).
    pgp_profiles: std::sync::Mutex<PgpProfiles>,
    /// The examiner asked not to open the encrypted messages: they are listed
    /// with the subject the envelope carries (`...`), no key is read.
    keep_subjects_encrypted: bool,
}

type PgpProfiles = std::collections::HashMap<
    (usize, String),
    Arc<std::sync::OnceLock<Option<crate::commands::mail_pgp::Profile>>>,
>;

/// How a message's cleartext subject is found: the decrypted subject of the
/// stored message `raw`, when the profile's keys open it.
type Clear<'a> = Option<&'a (dyn Fn(&[u8]) -> Option<ClearInfo> + Sync)>;

/// What opening an encrypted message gave: its real subject and the keys of
/// its `Autocrypt-Gossip` headers (written inside the encrypted part).
pub(super) struct ClearInfo {
    subject: Option<String>,
    gossip: Vec<String>,
}

/// Discussion positions written per case-lock hold.
const THREAD_WRITE_CHUNK: usize = 5_000;
/// How many messages of Apple Mail's index go to the case at once.
const INDEX_PART_ROWS: usize = 5_000;
/// Messages sent to the writer at a time.
const BATCH: usize = 2_000;
/// A folder index larger than this is not read.
const MAX_INDEX: u64 = 256 * 1024 * 1024;
/// A settings file larger than this is not read.
const MAX_SETTINGS: u64 = 16 * 1024 * 1024;
/// The start of a message too large to read whole: its headers.
const HEAD: u64 = 1024 * 1024;
/// A Maildir message read whole at most (its summary is from the headers
/// above this).
const MAX_MAILDIR_MESSAGE: u64 = 256 * 1024 * 1024;

/// What one file of a mail store gave.
pub(super) enum MailOutcome {
    /// Part of the file's content (a batch of messages) or all of it.
    Content(Box<Located>, Content),
    /// Every message went out in parts.
    Streamed,
    /// Not what its path suggested (a Firefox `prefs.js`, a mailbox that
    /// isn't an mbox).
    Skipped,
    Failed(String),
    /// A mailbox's attachments, as the embedded elements of its file
    /// (`<mailbox>!emb:<n>`, one folder per message that carries some).
    Attachments(ArchiveOutcome),
}

pub(super) enum Content {
    Profiles(Vec<thunderbird::ListedProfile>),
    Settings(Vec<thunderbird::Account>),
    Messages(Vec<case_mail::NewMessage>),
    /// A mailbox with no message: the folder exists.
    EmptyFolder,
    /// A folder's index file (`.msf`): the folder exists, nothing read.
    /// A folder's index (`.msf`): the messages its mailbox does not hold.
    FolderIndex(Vec<forensics_core::case::windows_artifacts::NewArtifact>),
    /// The profile's saved logins (`logins.json`).
    Logins(Vec<thunderbird::Login>),
    /// The key those logins are encrypted with (`key4.db`).
    KeyDb(mail::nss::KeyMaterial),
    /// The client's own database, kept with the profile and not read.
    Store,
    /// Apple Mail's `Envelope Index`: its messages as artefacts, in parts (the
    /// first one, `replace`, takes the place of what the file gave before).
    AppleIndex {
        items: Vec<forensics_core::case::windows_artifacts::NewArtifact>,
        replace: bool,
    },
    /// A folder's own file (Apple Mail's `Info.plist`): the folder exists,
    /// whether or not a message is in it.
    FolderInfo,
    /// An OpenPGP keyring of the profile: the keys it holds (`secret` or not).
    PgpKeys {
        secret: bool,
        keys: Vec<mail::pgp::KeyInfo>,
    },
    /// The keys the mailbox's `Autocrypt` headers carried, as artefacts.
    Autocrypt(Vec<forensics_core::case::windows_artifacts::NewArtifact>),
    /// A calendar database: its events and tasks as artefacts.
    Calendar(Vec<forensics_core::case::windows_artifacts::NewArtifact>),
    /// Windows 10's Mail app database: accounts, folders and messages, and the
    /// artefacts of its other tables (contacts, calendar...).
    Unistore(
        mail::windows_mail::Unistore,
        Vec<forensics_core::case::windows_artifacts::NewArtifact>,
    ),
}

/// A mailbox at least this big is read by several threads when some are free.
const PARALLEL_MIN_BYTES: u64 = 256 * 1024 * 1024;
/// A window of messages read at once holds at most this many bytes.
const WINDOW_BYTES: u64 = 128 * 1024 * 1024;
/// Threads one mailbox may add to its own.
const MAX_HELPERS: usize = 3;

/// One message read: its row, and the elements of its attachments.
pub(super) struct MessageRead {
    pub(super) message: case_mail::NewMessage,
    pub(super) elements: Vec<forensics_core::filesystem::archive::Item>,
    /// The value of its `Autocrypt` header, when it has one.
    pub(super) autocrypt: Option<String>,
    /// The values of its `Autocrypt-Gossip` headers (an encrypted message that opened).
    pub(super) gossip: Vec<String>,
    /// It is an Autocrypt Setup Message (a backup of a secret key).
    pub(super) setup: bool,
}

/// Message number `seq` of the mailbox `src` (at `e`): its summary and the
/// elements of its attachments, from one read and one parse.
fn read_message(src: &Arc<dyn DataSource>, e: &mbox::Entry, seq: u32, clear: Clear) -> MessageRead {
    let len = e.len();
    let mut whole: Option<Vec<u8>> = None;
    let autocrypt: Option<String>;
    let setup: bool;
    let mut gossip: Vec<String> = Vec::new();
    let (mut summary, list) = if len > message::FULL_PARSE_MAX as u64 {
        if len <= forensics_core::filesystem::embedded::MAX_MESSAGE_BYTES {
            // Big because of what it carries: read whole once.
            let raw = src.read_range(e.body..e.end).unwrap_or_default();
            let top = &raw[..raw.len().min(HEAD as usize)];
            autocrypt = mail::autocrypt::header_value(top);
            setup = mail::autocrypt::is_setup_message(top);
            let read = (
                message::summarize_head(&raw[..raw.len().min(HEAD as usize)]),
                message::attachment_list(&raw),
            );
            whole = Some(raw);
            read
        } else {
            let head = src
                .read_range(e.body..e.body + HEAD.min(len))
                .unwrap_or_default();
            autocrypt = mail::autocrypt::header_value(&head);
            setup = mail::autocrypt::is_setup_message(&head);
            (message::summarize_head(&head), Vec::new())
        }
    } else {
        let raw = src.read_range(e.body..e.end).unwrap_or_default();
        let top = &raw[..raw.len().min(HEAD as usize)];
        autocrypt = mail::autocrypt::header_value(top);
        setup = mail::autocrypt::is_setup_message(top);
        let read = message::summarize_with_attachments(&raw);
        whole = Some(raw);
        read
    };
    // A big message read whole for its attachments: the list says how many there
    // are (its headers alone said "one, if mixed").
    if whole.is_some() && !list.is_empty() {
        summary.attachments = list.len() as u32;
    }
    // An encrypted message the profile's keys open: its real subject (the
    // envelope's is `...`) is what the list shows.
    if let (Some(clear), Some(raw), Some(message::PgpKind::Encrypted)) =
        (clear, whole.as_deref(), summary.pgp)
    {
        if let Some(info) = clear(raw) {
            summary.subject_clear = info.subject.filter(|s| *s != summary.subject);
            gossip = info.gossip;
        }
    }
    let elements = if list.is_empty() {
        Vec::new()
    } else {
        forensics_core::filesystem::embedded::message_items(
            src,
            seq + 1,
            (e.body, e.end),
            &summary,
            list,
        )
    };
    let deleted = thunderbird::flags::is_deleted(summary.status);
    MessageRead {
        message: case_mail::NewMessage {
            offset: e.body,
            length: len,
            seq,
            summary,
            deleted,
        },
        elements,
        autocrypt,
        gossip,
        setup,
    }
}

/// The messages `entries` (numbered from `first`), read by `threads` threads
/// that each take a run of them of about the same bytes; results in order
/// (shorter than `entries` once `cancel` is set).
#[cfg(test)]
pub(super) fn read_window(
    src: &Arc<dyn DataSource>,
    entries: &[mbox::Entry],
    first: u32,
    threads: usize,
    cancel: &CancellationToken,
) -> Vec<MessageRead> {
    read_window_clear(src, entries, first, threads, cancel, None)
}

/// [`read_window`], giving the encrypted messages their decrypted subject.
fn read_window_clear(
    src: &Arc<dyn DataSource>,
    entries: &[mbox::Entry],
    first: u32,
    threads: usize,
    cancel: &CancellationToken,
    clear: Clear,
) -> Vec<MessageRead> {
    let serial = |range: std::ops::Range<usize>| -> Vec<MessageRead> {
        let mut out = Vec::with_capacity(range.len());
        for i in range {
            if cancel.is_cancelled() {
                break;
            }
            out.push(read_message(src, &entries[i], first + i as u32, clear));
        }
        out
    };
    if threads <= 1 || entries.len() < 2 {
        return serial(0..entries.len());
    }
    // Runs cut where the running total of bytes passes a share of the whole.
    let total: u64 = entries.iter().map(|e| e.len().max(1)).sum();
    let mut cuts = vec![0usize];
    let mut sum = 0u64;
    for (i, e) in entries.iter().enumerate() {
        sum += e.len().max(1);
        if cuts.len() < threads && sum * threads as u64 >= total * cuts.len() as u64 {
            cuts.push(i + 1);
        }
    }
    cuts.push(entries.len());
    cuts.dedup();
    std::thread::scope(|scope| {
        let handles: Vec<_> = cuts
            .windows(2)
            .map(|w| {
                let range = w[0]..w[1];
                let serial = &serial;
                scope.spawn(move || serial(range))
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    })
}

/// Threads lent to big mailboxes, across the whole run: half the cores, so
/// the workers on other files are not starved.
fn helper_budget() -> &'static std::sync::atomic::AtomicUsize {
    static BUDGET: std::sync::OnceLock<std::sync::atomic::AtomicUsize> = std::sync::OnceLock::new();
    BUDGET.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        std::sync::atomic::AtomicUsize::new((cores / 2).max(1))
    })
}

/// Helper threads taken from the budget for one window, given back on drop.
struct HelperLease(usize);

impl HelperLease {
    fn none() -> Self {
        HelperLease(0)
    }

    /// Up to `want` threads, as many as are free (maybe none).
    fn take(want: usize) -> Self {
        use std::sync::atomic::Ordering;
        let budget = helper_budget();
        let mut free = budget.load(Ordering::Relaxed);
        loop {
            let got = free.min(want);
            if got == 0 {
                return HelperLease(0);
            }
            match budget.compare_exchange(free, free - got, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return HelperLease(got),
                Err(now) => free = now,
            }
        }
    }

    fn count(&self) -> usize {
        self.0
    }
}

impl Drop for HelperLease {
    fn drop(&mut self) {
        if self.0 > 0 {
            helper_budget().fetch_add(self.0, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

impl MailArtifacts {
    /// Whether the encrypted messages' subjects are read decrypted (the
    /// default); `false`: the list keeps what is stored.
    pub(super) fn decrypting(mut self, on: bool) -> Self {
        self.keep_subjects_encrypted = !on;
        self
    }

    /// A mailbox's attachments as the rows of its embedded elements: a
    /// folder per message that carries some, under the mailbox's own row. The
    /// elements were built while the messages were read (one parse each).
    fn attachment_rows(
        elements: Vec<forensics_core::filesystem::archive::Item>,
        file: &FileForTreatment,
        cancel: &CancellationToken,
    ) -> ArchiveOutcome {
        let Some(tree) = forensics_core::filesystem::embedded::tree(elements) else {
            return ArchiveOutcome::Skipped;
        };
        let mut rows = Vec::new();
        archive_rows(
            tree.as_ref(),
            &file.address,
            &file.path,
            None,
            0,
            cancel,
            &mut rows,
        );
        ArchiveOutcome::Included(rows)
    }

    /// Whether the profile folder is a browser's (Firefox's), judged by its
    /// `prefs.js`: Firefox profiles look just like Thunderbird's, and a path alone
    /// does not always say (a folder added as the profile itself).
    fn in_a_browsers_profile(fs: &dyn FileSystem, profile_root: &str) -> bool {
        let prefs = format!("{}/prefs.js", profile_root.trim_end_matches('/'));
        fs.open_file(&prefs)
            .ok()
            .and_then(|f| Self::read_text(f.as_ref(), MAX_SETTINGS))
            .is_some_and(|t| thunderbird::prefs_are_a_browsers(&t))
    }

    fn read_text(src: &dyn DataSource, cap: u64) -> Option<String> {
        if src.len() > cap {
            return None;
        }
        let bytes = src.read_range(0..src.len()).ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

impl Treatment for MailArtifacts {
    type Out = MailOutcome;
    fn name(&self) -> &'static str {
        "mail_artifacts"
    }
    /// The attachments it writes as elements of the mailboxes count among the
    /// new elements of the end event.
    fn adds_rows(&self) -> bool {
        true
    }
    fn buffer_len(&self) -> usize {
        1
    }
    /// A mailbox's weight is its size: the bar moves with the bytes read.
    fn weight(&self, file: &FileForTreatment) -> u64 {
        file.size.max(1)
    }
    fn clear_some(&self, case: &Connection, source_row: i64) -> Result<bool, CaseError> {
        use forensics_core::{artifacts::is_mail_kind, case::windows_artifacts};
        Ok(case_mail::clear_some(case, source_row)?
            || windows_artifacts::clear_some(case, source_row, is_mail_kind)?)
    }
    fn prepare(&self, case: Parts, source_row: i64) -> Result<(), CaseError> {
        *self
            .case_passwords
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            once(case, forensics_core::case::secrets::password_candidates)?;
        once(case, |conn| case_mail::replace_source(conn, source_row))
    }
    fn only(
        &self,
        case: Parts,
        source_row: i64,
    ) -> Result<Option<std::collections::HashSet<i64>>, CaseError> {
        let candidates = file_refs::paths_matching(case, source_row, mail::PATH_PREFILTERS)?;
        let roots = mail::profile_roots(candidates.iter().map(|(_, p)| p.as_str()));
        let mut located = self
            .located
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut picked = std::collections::HashSet::new();
        for (id, path) in candidates {
            if let Some(l) = mail::locate_in(&path, &roots) {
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
    ) -> MailOutcome {
        let mut parts = Vec::new();
        let last = self.process_parts(fs, file, buf, cancel, on_bytes, &mut |p| parts.push(p));
        // Called outside the engine (tests): the parts and the last, as one.
        let mut messages = Vec::new();
        let mut index = Vec::new();
        let mut located = None;
        let mut is_index = false;
        for p in parts.into_iter().chain([last]) {
            match p {
                MailOutcome::Content(l, Content::Messages(m)) => {
                    located = Some(l);
                    messages.extend(m);
                }
                MailOutcome::Content(l, Content::AppleIndex { items, .. }) => {
                    located = Some(l);
                    is_index = true;
                    index.extend(items);
                }
                MailOutcome::Content(l, c) => return MailOutcome::Content(l, c),
                MailOutcome::Streamed | MailOutcome::Attachments(_) => {}
                other => return other,
            }
        }
        match located {
            Some(l) if is_index => MailOutcome::Content(
                l,
                Content::AppleIndex {
                    items: index,
                    replace: true,
                },
            ),
            Some(l) => MailOutcome::Content(l, Content::Messages(messages)),
            None => MailOutcome::Streamed,
        }
    }
    fn process_parts(
        &self,
        fs: &dyn FileSystem,
        file: &FileForTreatment,
        _buf: &mut [u8],
        cancel: &CancellationToken,
        on_bytes: &mut dyn FnMut(u64),
        part: &mut dyn FnMut(MailOutcome),
    ) -> MailOutcome {
        let located = self
            .located
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&file.id)
            .cloned()
            // Called without `only` (a test): by its path alone.
            .or_else(|| mail::locate(&file.path));
        let Some(located) = located else {
            return MailOutcome::Skipped;
        };
        let located = Box::new(located);
        let src = match fs.open_entry(BY_ADDRESS_ONLY, Some(&file.address)) {
            Ok(s) => s,
            Err(e) => return MailOutcome::Failed(e.to_string()),
        };
        match located.role {
            Role::ProfileList => match Self::read_text(src.as_ref(), MAX_SETTINGS) {
                Some(t) => MailOutcome::Content(
                    located,
                    Content::Profiles(thunderbird::parse_profiles_ini(&t)),
                ),
                None => MailOutcome::Skipped,
            },
            // Windows Live Mail's `account{GUID}.oeaccount` (XML, UTF-16): a
            // directory account (LDAP) gives none -- the file is kept all the
            // same; an account with no folder of its own (a newsgroup server)
            // is told by its file's name.
            Role::Settings if located.client == "windows_live_mail" => {
                if src.len() > MAX_SETTINGS {
                    return MailOutcome::Skipped;
                }
                let Ok(bytes) = src.read_range(0..src.len()) else {
                    return MailOutcome::Failed("account file unreadable".into());
                };
                let dir = if located.server_dir.is_empty() {
                    file.name
                        .strip_suffix(".oeaccount")
                        .unwrap_or(&file.name)
                        .to_string()
                } else {
                    located.server_dir.clone()
                };
                let accounts = windows_live_mail::parse_account(&bytes, &dir, &file.name)
                    .into_iter()
                    .collect();
                MailOutcome::Content(located, Content::Settings(accounts))
            }
            // Apple Mail's accounts are in the user's account database.
            Role::Settings if located.client == "apple_mail" => {
                // With its journal: a recent account lives only there until the
                // database is checkpointed.
                let wal = fs
                    .open_file(&format!("{}-wal", file.path))
                    .ok()
                    .map(Arc::<dyn DataSource>::from);
                match forensics_core::sqlite::Database::open(Arc::from(src), wal) {
                    Ok(db) => {
                        MailOutcome::Content(located, Content::Settings(apple_mail::accounts(&db)))
                    }
                    Err(e) => MailOutcome::Failed(e.to_string()),
                }
            }
            // Apple Mail's index: its messages as artefacts, read with its journal.
            Role::MessageStore
                if located.client == "apple_mail" && apple_mail::is_envelope_index(&file.name) =>
            {
                let wal = fs
                    .open_file(&format!("{}-wal", file.path))
                    .ok()
                    .map(Arc::<dyn DataSource>::from);
                match forensics_core::sqlite::Database::open(Arc::from(src), wal) {
                    Ok(db) => {
                        // Each part goes out when the next one is made, so that
                        // the last is the return value.
                        let mut pending = None;
                        let mut replace = true;
                        apple_mail::index::artifacts_in_parts(&db, INDEX_PART_ROWS, &mut |items| {
                            if let Some(before) = pending.replace(items) {
                                part(MailOutcome::Content(
                                    located.clone(),
                                    Content::AppleIndex {
                                        items: before,
                                        replace: std::mem::take(&mut replace),
                                    },
                                ));
                            }
                        });
                        MailOutcome::Content(
                            located,
                            Content::AppleIndex {
                                items: pending.unwrap_or_default(),
                                replace,
                            },
                        )
                    }
                    // Damaged: still the profile's file.
                    Err(_) => MailOutcome::Content(located, Content::Store),
                }
            }
            Role::MessageStore => MailOutcome::Content(located, Content::Store),
            Role::FolderInfo => MailOutcome::Content(located, Content::FolderInfo),
            Role::Settings => {
                let Some(text) = Self::read_text(src.as_ref(), MAX_SETTINGS) else {
                    return MailOutcome::Skipped;
                };
                // Firefox and others have a `prefs.js` too.
                if !text.contains("mail.account") && !text.contains("mail.server") {
                    return MailOutcome::Skipped;
                }
                let accounts = thunderbird::accounts(&thunderbird::parse_prefs(&text));
                MailOutcome::Content(located, Content::Settings(accounts))
            }
            Role::FolderIndex => {
                let data = src
                    .read_range(0..src.len().min(MAX_INDEX))
                    .unwrap_or_default();
                // IMAP folders only download a message's body for offline use.
                let imap = file.path.contains("/ImapMail/");
                let items =
                    mail::mork::artifacts(&data, &located.server_dir, &located.folder, imap);
                MailOutcome::Content(located, Content::FolderIndex(items))
            }
            // `logins.json`, or the legacy `signons.sqlite` (an SQLite file).
            Role::Logins => {
                if Self::in_a_browsers_profile(fs, &located.profile_root) {
                    return MailOutcome::Skipped;
                }
                if src
                    .read_range(0..16)
                    .is_ok_and(|h| h.starts_with(b"SQLite format 3\0"))
                {
                    match forensics_core::sqlite::Database::open(std::sync::Arc::from(src), None) {
                        Ok(db) => MailOutcome::Content(
                            located,
                            Content::Logins(thunderbird::read_signons(&db)),
                        ),
                        Err(e) => MailOutcome::Failed(e.to_string()),
                    }
                } else {
                    match Self::read_text(src.as_ref(), MAX_SETTINGS) {
                        Some(t) => MailOutcome::Content(
                            located,
                            Content::Logins(thunderbird::parse_logins(&t)),
                        ),
                        None => MailOutcome::Skipped,
                    }
                }
            }
            // `key4.db` (SQLite), or the legacy `key3.db` (Berkeley DB, a few pages).
            Role::KeyDb => {
                if Self::in_a_browsers_profile(fs, &located.profile_root) {
                    return MailOutcome::Skipped;
                }
                let read = if src
                    .read_range(0..4)
                    .is_ok_and(|h| h == [0x00, 0x06, 0x15, 0x61])
                {
                    src.read_range(0..src.len().min(MAX_SETTINGS))
                        .map_err(|e| e.to_string())
                        .and_then(|b| {
                            mail::nss::KeyMaterial::read_key3(&b).map_err(|e| e.to_string())
                        })
                } else {
                    // With its journal: the newest keys may be there only.
                    let wal = fs
                        .open_file(&format!("{}-wal", file.path))
                        .ok()
                        .map(Arc::<dyn DataSource>::from);
                    forensics_core::sqlite::Database::open(std::sync::Arc::from(src), wal)
                        .map_err(|e| e.to_string())
                        .and_then(|db| mail::nss::KeyMaterial::read(&db).map_err(|e| e.to_string()))
                };
                match read {
                    Ok(key) => MailOutcome::Content(located, Content::KeyDb(key)),
                    Err(why) => MailOutcome::Failed(why),
                }
            }
            Role::PgpKeys => {
                let secret = located.folder == "secret";
                match src.read_range(0..src.len().min(MAX_SETTINGS * 64)) {
                    Ok(bytes) => {
                        let keys = if secret {
                            let mut ring = mail::pgp::KeyRing::default();
                            ring.add(&bytes, &file.path);
                            ring.infos()
                        } else {
                            mail::pgp::public_infos(&bytes, &file.path)
                        };
                        MailOutcome::Content(located, Content::PgpKeys { secret, keys })
                    }
                    Err(e) => MailOutcome::Failed(e.to_string()),
                }
            }
            Role::Calendar => match forensics_core::sqlite::Database::open(Arc::from(src), None) {
                Ok(db) => {
                    let items = mail::calendar::read(&db, &located.folder);
                    MailOutcome::Content(located, Content::Calendar(items))
                }
                Err(e) => MailOutcome::Failed(e.to_string()),
            },
            Role::UnistoreDb => {
                // The transaction logs lie beside the store: replayed in memory.
                let dir = file
                    .path
                    .rsplit_once('/')
                    .map_or("", |(d, _)| d)
                    .to_string();
                let siblings = |name: &str| -> Option<Arc<dyn DataSource>> {
                    fs.open_file(&format!("{dir}/{name}"))
                        .ok()
                        .map(|s| Arc::from(s) as Arc<dyn DataSource>)
                };
                let read = forensics_core::ese::Database::open_with_logs(Arc::from(src), &siblings)
                    .map_err(|e| e.to_string())
                    .and_then(|db| {
                        let messages = mail::windows_mail::read_unistore(&db)?;
                        Ok((messages, forensics_core::artifacts::unistore_artifacts(&db)))
                    });
                match read {
                    Ok((u, artifacts)) => {
                        MailOutcome::Content(located, Content::Unistore(u, artifacts))
                    }
                    Err(why) => MailOutcome::Failed(why),
                }
            }
            Role::MaildirMessage => {
                let len = src.len();
                if len == 0 {
                    return MailOutcome::Skipped;
                }
                let take = len.min(MAX_MAILDIR_MESSAGE);
                let Ok(raw) = src.read_range(0..take) else {
                    return MailOutcome::Failed("message unreadable".into());
                };
                on_bytes(len);
                // An `.emlx` wraps its message: a byte count before it, the client's
                // property list (flags, date received) after.
                let emlx = if located.client == "apple_mail" {
                    let Some(e) = apple_mail::parse_emlx(&raw) else {
                        return MailOutcome::Skipped;
                    };
                    Some(e)
                } else {
                    None
                };
                let (offset, bytes) = match &emlx {
                    Some(e) => (e.offset, &raw[e.offset..e.offset + e.length]),
                    None => (0, &raw[..]),
                };
                let length = if emlx.is_some() {
                    bytes.len() as u64
                } else {
                    len
                };
                // Read whole all the same: a message big because of its attachments is
                // parsed to count them (its headers give "one, if mixed"), up to the
                // size an mbox message is.
                let mut summary =
                    if length > forensics_core::filesystem::embedded::MAX_MESSAGE_BYTES {
                        message::summarize_head(&bytes[..bytes.len().min(HEAD as usize)])
                    } else {
                        message::summarize_whole(bytes)
                    };
                if let Some(e) = &emlx {
                    summary.status = apple_mail::status(e.flags);
                    // A message with no `Date:` is dated when the client received it.
                    if summary.date.is_none() {
                        summary.date = e.received_text();
                    }
                }
                let deleted = thunderbird::flags::is_deleted(summary.status);
                MailOutcome::Content(
                    located,
                    Content::Messages(vec![case_mail::NewMessage {
                        offset: offset as u64,
                        length,
                        seq: 0,
                        summary,
                        deleted,
                    }]),
                )
            }
            Role::Mailbox => {
                if src.is_empty() {
                    return MailOutcome::Content(located, Content::EmptyFolder);
                }
                if !mbox::looks_like_mbox(src.as_ref()) {
                    return MailOutcome::Skipped;
                }
                // The messages are read through shared handles: the elements
                // listed below read their attachment back from the mailbox.
                let src: Arc<dyn DataSource> = Arc::from(src);
                // The mailbox is first cut into messages (1.4 GB/s: nothing is
                // read into them yet), then the messages are read -- by several
                // threads when the file is big enough to be worth it.
                let mut entries: Vec<mbox::Entry> = Vec::new();
                mbox::scan(src.as_ref(), &mut |e| {
                    entries.push(e);
                    !cancel.is_cancelled()
                });
                // The profile's OpenPGP keys, loaded when the first encrypted
                // message needs them, unlocked once for the whole mailbox.
                let passwords = self
                    .case_passwords
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let root = located.profile_root.clone();
                // One slot per profile for the whole run: its other mailboxes
                // find the keys already unlocked.
                let volume = fs as *const dyn FileSystem as *const () as usize;
                let keys = self
                    .pgp_profiles
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entry((volume, root.clone()))
                    .or_default()
                    .clone();
                let clear = |raw: &[u8]| -> Option<ClearInfo> {
                    // S/MIME: the case's certificates, not the profile's keys.
                    if let Some(merged) = crate::commands::mail_pgp::smime_decrypted(raw) {
                        let subject = message::summarize_head(&merged).subject;
                        return Some(ClearInfo {
                            subject: (!subject.trim().is_empty()).then_some(subject),
                            gossip: Vec::new(),
                        });
                    }
                    let profile = keys
                        .get_or_init(|| {
                            let read = |name: &str| {
                                let f = fs.open_file(&format!("{root}/{name}")).ok()?;
                                f.read_range(0..f.len().min(64 * 1024 * 1024)).ok()
                            };
                            let p =
                                crate::commands::mail_pgp::Profile::load(&read, &root, &passwords)
                                    .with_gnupg(crate::commands::mail_pgp::gnupg_home(fs, &root));
                            (!p.ring.is_empty()).then(|| p.unlocked())
                        })
                        .as_ref()?;
                    let merged = profile.decrypted(raw)?;
                    let head = &merged[..merged.len().min(HEAD as usize)];
                    let subject = message::summarize_head(&merged).subject;
                    Some(ClearInfo {
                        subject: (!subject.trim().is_empty()).then_some(subject),
                        gossip: mail::autocrypt::gossip_values(head),
                    })
                };
                let mut batch: Vec<case_mail::NewMessage> = Vec::new();
                // The keys of the `Autocrypt` headers, by correspondent.
                let mut autocrypt = mail::autocrypt::Collector::default();
                // The mailbox's attachments, listed from the parse that gave the
                // message its summary (one read, one parse).
                let mut elements: Vec<forensics_core::filesystem::archive::Item> = Vec::new();
                let seq = entries.len();
                let mut sent = false;
                let mut read = 0u64;
                let big = src.len() >= PARALLEL_MIN_BYTES;
                let mut at = 0;
                while at < entries.len() && !cancel.is_cancelled() {
                    // A window: some messages, and not too many bytes.
                    let mut end = at;
                    let mut bytes = 0u64;
                    while end < entries.len() && end - at < BATCH && bytes < WINDOW_BYTES {
                        bytes += entries[end].len();
                        end += 1;
                    }
                    let helpers = if big {
                        HelperLease::take(MAX_HELPERS)
                    } else {
                        HelperLease::none()
                    };
                    let reads = read_window_clear(
                        &src,
                        &entries[at..end],
                        at as u32,
                        1 + helpers.count(),
                        cancel,
                        (!self.keep_subjects_encrypted).then_some(&clear as _),
                    );
                    drop(helpers);
                    for (e, r) in entries[at..end].iter().zip(reads) {
                        if elements.len() < forensics_core::filesystem::embedded::MAX_ELEMENTS {
                            elements.extend(r.elements);
                        }
                        let (from, date) = (
                            r.message.summary.from_addr.as_str(),
                            r.message.summary.date.as_deref(),
                        );
                        if let Some(value) = &r.autocrypt {
                            autocrypt.add(value, from, date);
                        }
                        for value in &r.gossip {
                            autocrypt.add_gossip(value, date);
                        }
                        if r.setup {
                            autocrypt.add_setup(from, date);
                        }
                        batch.push(r.message);
                        // What was read since the last report.
                        on_bytes(e.end - read.max(e.start));
                        read = e.end;
                        if batch.len() >= BATCH {
                            sent = true;
                            part(MailOutcome::Content(
                                located.clone(),
                                Content::Messages(std::mem::take(&mut batch)),
                            ));
                        }
                    }
                    at = end;
                }
                if !elements.is_empty() && !cancel.is_cancelled() {
                    part(MailOutcome::Attachments(Self::attachment_rows(
                        elements, file, cancel,
                    )));
                }
                if !autocrypt.is_empty() && !cancel.is_cancelled() {
                    let keys = autocrypt.artifacts(&located.server_dir, &located.folder);
                    part(MailOutcome::Content(
                        located.clone(),
                        Content::Autocrypt(keys),
                    ));
                }
                if batch.is_empty() && sent {
                    MailOutcome::Streamed
                } else if batch.is_empty() && seq == 0 {
                    // An "mbox" with no message in it.
                    MailOutcome::Content(located, Content::EmptyFolder)
                } else {
                    MailOutcome::Content(located, Content::Messages(batch))
                }
            }
        }
    }
    fn store(&self, case: &Case, file_id: i64, out: &MailOutcome) -> Result<(), CaseError> {
        if let MailOutcome::Attachments(elements) = out {
            return store_element_rows(case, file_id, elements);
        }
        let MailOutcome::Content(located, content) = out else {
            if let MailOutcome::Failed(why) = out {
                tracing::warn!(file_id, "mail: file not read: {why}");
            }
            return Ok(());
        };
        let conn = case.connection();
        let source = file_refs::source_of(conn, file_id)?;
        if let Content::Profiles(listed) = content {
            self.listed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((file_id, listed.clone()));
            return Ok(());
        }
        let profile =
            case_mail::ensure_profile(conn, source, located.client, &located.profile_root)?;
        match content {
            Content::Profiles(_) => {}
            Content::Settings(accounts) => {
                case_mail::link_file(conn, profile, None, file_id, "config")?;
                for account in case_mail::set_accounts(conn, profile, accounts)? {
                    case_mail::link_file(conn, profile, Some(account), file_id, "config")?;
                }
            }
            Content::EmptyFolder => {
                let account = case_mail::ensure_account(conn, profile, &located.server_dir)?;
                case_mail::ensure_folder(conn, account, &located.folder, Some(file_id))?;
                case_mail::link_file(conn, profile, Some(account), file_id, "mailbox")?;
            }
            Content::Logins(logins) => {
                case_mail::link_file(conn, profile, None, file_id, "config")?;
                case_mail::set_profile_logins(conn, profile, logins)?;
            }
            Content::KeyDb(key) => {
                case_mail::link_file(conn, profile, None, file_id, "config")?;
                case_mail::set_profile_key(conn, profile, key)?;
            }
            Content::Store => case_mail::link_file(conn, profile, None, file_id, "config")?,
            Content::AppleIndex { items, replace } => {
                case_mail::link_file(conn, profile, None, file_id, "config")?;
                store_artifacts_of(
                    case,
                    source,
                    file_id,
                    apple_mail::index::KIND,
                    items,
                    *replace,
                )?;
            }
            Content::FolderInfo => {
                let account = case_mail::ensure_account(conn, profile, &located.server_dir)?;
                case_mail::ensure_folder(conn, account, &located.folder, None)?;
                case_mail::link_file(conn, profile, Some(account), file_id, "config")?;
            }
            Content::PgpKeys { secret, keys } => {
                case_mail::link_file(conn, profile, None, file_id, "config")?;
                let file_path: String = conn
                    .query_row("SELECT path FROM file_ref WHERE id = ?1", [file_id], |r| {
                        r.get(0)
                    })
                    .unwrap_or_default();
                case_mail::set_profile_pgp_keys(conn, profile, &file_path, *secret, keys)?;
            }
            Content::Autocrypt(items) => {
                store_artifacts_of(case, source, file_id, mail::autocrypt::KIND, items, true)?;
            }
            Content::Calendar(items) => {
                case_mail::link_file(conn, profile, None, file_id, "config")?;
                store_artifacts_of(case, source, file_id, mail::calendar::KINDS, items, true)?;
            }
            Content::Unistore(u, artifacts) => {
                store_unistore(case, source, profile, file_id, located, u)?;
                store_unistore_artifacts(case, source, file_id, artifacts)?;
            }
            Content::FolderIndex(items) => {
                let account = case_mail::ensure_account(conn, profile, &located.server_dir)?;
                case_mail::ensure_folder(conn, account, &located.folder, None)?;
                case_mail::link_file(conn, profile, Some(account), file_id, "config")?;
                store_artifacts_of(case, source, file_id, mail::mork::KIND, items, true)?;
            }
            Content::Messages(messages) => {
                let account = case_mail::ensure_account(conn, profile, &located.server_dir)?;
                let maildir = located.role == Role::MaildirMessage;
                let folder = case_mail::ensure_folder(
                    conn,
                    account,
                    &located.folder,
                    (!maildir).then_some(file_id),
                )?;
                case_mail::insert_messages(conn, source, folder, file_id, messages)?;
                // A Maildir has a file a message: linking each would be a
                // row per message beside the message's own.
                if !maildir {
                    case_mail::link_file(conn, profile, Some(account), file_id, "mailbox")?;
                }
            }
        }
        Ok(())
    }
    fn rows(&self, out: &MailOutcome) -> usize {
        match out {
            MailOutcome::Content(_, Content::Messages(m)) => m.len().max(1),
            MailOutcome::Content(_, Content::Unistore(u, _)) => u.messages.len().max(1),
            MailOutcome::Content(
                _,
                Content::Calendar(items)
                | Content::FolderIndex(items)
                | Content::Autocrypt(items)
                | Content::AppleIndex { items, .. },
            ) => items.len().max(1),
            MailOutcome::Attachments(ArchiveOutcome::Included(rows)) => rows.len().max(1),
            _ => 1,
        }
    }
    fn tally(&self, out: &MailOutcome) -> String {
        match out {
            MailOutcome::Content(_, Content::Messages(_)) | MailOutcome::Streamed => "mailbox",
            MailOutcome::Content(_, Content::EmptyFolder) => "empty",
            MailOutcome::Content(
                _,
                Content::FolderIndex(_) | Content::FolderInfo | Content::AppleIndex { .. },
            ) => "index",
            MailOutcome::Content(_, Content::Logins(_)) => "logins",
            MailOutcome::Content(_, Content::KeyDb(_)) => "key",
            MailOutcome::Content(_, Content::Store | Content::Unistore(..)) => "database",
            MailOutcome::Content(_, Content::Calendar(_)) => "calendar",
            MailOutcome::Content(_, Content::Autocrypt(_)) => "keys",
            MailOutcome::Content(_, Content::PgpKeys { .. }) => "keys",
            MailOutcome::Content(_, Content::Settings(_)) => "settings",
            MailOutcome::Content(_, Content::Profiles(_)) => "profiles",
            MailOutcome::Attachments(_) => "attachments",
            MailOutcome::Skipped => "skipped",
            MailOutcome::Failed(_) => "unreadable",
        }
        .into()
    }
    fn finished(
        &self,
        state: &AppState,
        source_row: i64,
        _cancel: &CancellationToken,
    ) -> Result<(), String> {
        // The folder indexes' rows, compared with the mailboxes now read: the
        // messages the mailbox has are its own rows, the others are the index's.
        if let Err(e) = state.with_case_retrying(|case| {
            case_mail::reconcile_folder_indexes(case.connection(), source_row)
        }) {
            tracing::warn!(source_row, "mail: folder indexes not compared: {e}");
        }
        // Apple Mail's index, told which of its messages the `.emlx` files hold.
        if let Err(e) = state.with_case_retrying(|case| {
            case_mail::reconcile_apple_index(case.connection(), source_row)
        }) {
            tracing::warn!(source_row, "mail: Apple Mail's index not compared: {e}");
        }
        // The attachments just written become browsable.
        crate::commands::filesystem_commands::refresh_included_archives(state, source_row);
        // The profiles.ini files of this source: names, and the file kept with
        // each profile it lists.
        let lists: Vec<_> = {
            let mut all = self
                .listed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *all)
        };
        for (file_id, listed) in lists {
            let applied = state.with_case_retrying(|case| {
                let conn = case.connection();
                if file_refs::source_of(conn, file_id)? != source_row {
                    return Ok(false);
                }
                for profile in case_mail::name_profiles(conn, source_row, &listed)? {
                    case_mail::link_file(conn, profile, None, file_id, "config")?;
                }
                Ok(true)
            });
            if !matches!(applied, Ok(true)) {
                // Another source's list, or a failure: kept for its own run.
                if let Ok(false) = applied {
                    self.listed
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((file_id, listed));
                }
            }
        }
        // The saved logins, with the empty master password or a password of
        // the case's secrets; a locked profile waits for the user's.
        if let Ok(profiles) = state
            .with_case_retrying(|case| case_mail::profiles_of_source(case.connection(), source_row))
        {
            for profile in profiles {
                if let Err(e) =
                    crate::commands::mail_commands::try_decrypt_logins(state, profile, None)
                {
                    tracing::warn!(profile, "mail: logins not decrypted: {e}");
                }
            }
        }
        // Discussions need every message of the source in. Read under the
        // case lock, grouped outside it, written in bounded batches.
        let grouped = state
            .with_case_retrying(|case| case_mail::thread_inputs(case.connection(), source_row))
            .map(|inputs| forensics_core::mail::threads::thread(&inputs))
            .and_then(|placed| {
                for chunk in placed.chunks(THREAD_WRITE_CHUNK) {
                    state.with_case_retrying(|case| {
                        case_mail::store_threads(case.connection(), chunk)
                    })?;
                }
                Ok(())
            });
        if let Err(e) = grouped {
            tracing::warn!(source_row, "mail: discussions not grouped: {e}");
        }
        Ok(())
    }
}

/// Windows 10's Mail app: the accounts, then each message pointing at its body
/// file (found by name among the app's `Unistore\data` files), or at the
/// database itself with a length of 0 when the app kept no body.
fn store_unistore(
    case: &Case,
    source: i64,
    profile: i64,
    file_id: i64,
    located: &mail::Located,
    unistore: &mail::windows_mail::Unistore,
) -> Result<(), CaseError> {
    let conn = case.connection();
    case_mail::link_file(conn, profile, None, file_id, "config")?;
    let mut accounts = std::collections::HashMap::new();
    for (account, id) in
        unistore
            .accounts
            .iter()
            .zip(case_mail::set_accounts(conn, profile, &unistore.accounts)?)
    {
        case_mail::link_file(conn, profile, Some(id), file_id, "config")?;
        accounts.insert(account.server_dir.clone(), id);
    }
    // The body files: file name (lower case) -> row and size.
    let pattern = format!("{}/unistore/data/%1013.dat", located.profile_root);
    let mut bodies = std::collections::HashMap::new();
    for (id, path) in file_refs::paths_matching(&parts::in_hand(conn), source, &[pattern.as_str()])?
    {
        let size: Option<i64> = conn
            .query_row("SELECT size_bytes FROM file_ref WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .ok()
            .flatten();
        if let Some(name) = path.rsplit('/').next() {
            bodies.insert(
                name.to_ascii_lowercase(),
                (id, size.unwrap_or(0).max(0) as u64),
            );
        }
    }
    for m in &unistore.messages {
        let Some(&account) = accounts.get(&m.account) else {
            continue;
        };
        let folder = case_mail::ensure_folder(conn, account, &m.folder, None)?;
        // A body file holds one message (offset 0); with none, the message is
        // at its row id in the database, length 0: its place stays unique.
        let (body_file, offset, length) = bodies
            .get(&mail::windows_mail::body_file_name(m.row_id))
            .map_or((file_id, m.row_id.max(0) as u64, 0), |&(id, size)| {
                (id, 0, size)
            });
        case_mail::insert_messages(
            conn,
            source,
            folder,
            body_file,
            &[case_mail::NewMessage {
                offset,
                length,
                seq: m.row_id as u32,
                summary: m.summary.clone(),
                deleted: false,
            }],
        )?;
    }
    Ok(())
}

/// The artefacts of Windows 10's Mail app database (contacts, calendar, tasks,
/// notes, calls, folders): they replace the source's earlier ones and point at
/// the database as their origin. They are shown under "Mail" in the Artefacts
/// tab (see `forensics_core::artifacts::MAIL_KINDS`).
fn store_unistore_artifacts(
    case: &Case,
    source: i64,
    file_id: i64,
    artifacts: &[forensics_core::case::windows_artifacts::NewArtifact],
) -> Result<(), CaseError> {
    use forensics_core::case::windows_artifacts;
    let conn = case.connection();
    windows_artifacts::replace_kinds(conn, source, forensics_core::artifacts::MAIL_KINDS)?;
    let path: Option<String> = conn
        .query_row("SELECT path FROM file_ref WHERE id = ?1", [file_id], |r| {
            r.get(0)
        })
        .ok()
        .flatten();
    let user = path.as_deref().and_then(forensics_core::artifacts::user_of);
    let rows: Vec<_> = artifacts
        .iter()
        .cloned()
        .map(|mut a| {
            a.origin_file_id = Some(file_id);
            a.origin_path = path.clone();
            a.user = user.clone();
            a
        })
        .collect();
    windows_artifacts::insert(conn, source, &rows)
}

/// One artefact kind, or several, as the list `replace_origin` takes.
trait AsKinds {
    fn as_kinds(&self) -> &[&str];
}
impl AsKinds for &str {
    fn as_kinds(&self) -> &[&str] {
        std::slice::from_ref(self)
    }
}
impl AsKinds for &[&str] {
    fn as_kinds(&self) -> &[&str] {
        self
    }
}

/// The artefacts a Thunderbird file gave (a calendar database's events and
/// tasks, a folder index's messages): they replace what the same file gave
/// before (another file's stay) -- with `replace`, which a file sent in parts
/// has on its first part only, point at the file as their origin, and are
/// shown under "Mail" in the Artefacts tab. `kinds`: what that file gives.
fn store_artifacts_of(
    case: &Case,
    source: i64,
    file_id: i64,
    kinds: impl AsKinds,
    items: &[forensics_core::case::windows_artifacts::NewArtifact],
    replace: bool,
) -> Result<(), CaseError> {
    use forensics_core::case::windows_artifacts;
    let conn = case.connection();
    if replace {
        windows_artifacts::replace_origin(conn, source, file_id, kinds.as_kinds())?;
    }
    let path: Option<String> = conn
        .query_row("SELECT path FROM file_ref WHERE id = ?1", [file_id], |r| {
            r.get(0)
        })
        .ok()
        .flatten();
    let rows: Vec<_> = items
        .iter()
        .cloned()
        .map(|mut a| {
            a.origin_file_id = Some(file_id);
            a.origin_path = path.clone();
            a
        })
        .collect();
    windows_artifacts::insert(conn, source, &rows)
}
