//! Mail artefacts: the messages of a mail client's local store, read the
//! way the client reads them. One module per client ([`thunderbird`],
//! [`windows_live_mail`], [`apple_mail`]...); the rest -- [`mbox`], [`message`], [`threads`] --
//! is shared, so a further client (Outlook's stores...) adds a module and an
//! entry in [`CLIENTS`] without changing the treatment, the case tables or
//! the reader.

use std::collections::HashSet;

pub mod apple_mail;
pub mod autocrypt;
pub mod calendar;
pub mod gnupg;
pub mod mbox;
pub mod message;
pub mod mork;
pub mod nss;
pub mod pgp;
pub mod proton;
pub mod smime;
pub mod threads;
pub mod thunderbird;
pub mod windows_live_mail;
pub mod windows_mail;

/// What a file is to a mail client's reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    /// Lists the client's profiles (Thunderbird's `profiles.ini`).
    ProfileList,
    /// A profile's settings: accounts, servers, identities (`prefs.js`).
    Settings,
    /// A folder stored as one file of messages (mbox).
    Mailbox,
    /// One message stored as a file of its own (Maildir `cur/` and `new/`,
    /// Windows Live Mail's `.eml`).
    MaildirMessage,
    /// The client's own database (Windows Live Mail's `Mail.MSMessageStore`,
    /// ESE): kept with the profile among the configuration files, not read.
    MessageStore,
    /// A folder's index (Thunderbird's `.msf`): it proves the folder exists
    /// -- an IMAP folder not downloaded has no other trace -- and is kept
    /// among the configuration files and databases. Not read yet.
    FolderIndex,
    /// A folder's own small file (Apple Mail's `<Mailbox>.mbox/Info.plist`):
    /// proves the folder exists -- an IMAP folder with no message has no other
    /// trace -- and is kept among the configuration files.
    FolderInfo,
    /// The profile's saved logins (`logins.json`): where and when each was
    /// used, with their encrypted user names and passwords.
    Logins,
    /// Windows 10's Mail app database (`Comms\UnistoreDB\store.vol`, ESE):
    /// the accounts, folders and every message's properties.
    UnistoreDb,
    /// An OpenPGP keyring of the profile (Thunderbird's `secring.gpg`,
    /// `pubring.gpg` and their `.old` copies): the keys it holds are listed
    /// in the profile's information, and the secret ones open its messages
    /// (`mail::pgp`). `Located::folder` is `secret` or `public`.
    PgpKeys,
    /// A calendar database of the client (Thunderbird's `calendar-data/`
    /// `local.sqlite`, `cache.sqlite`, and the backups): its events and tasks
    /// are artefacts (`mail::calendar`). `Located::folder` says which copy.
    Calendar,
    /// The key those logins are encrypted with (`key4.db`, or the legacy
    /// `key3.db`, NSS): kept in the profile so a master password can be tried
    /// later. The legacy logins are in `signons.sqlite` (same role).
    KeyDb,
}

/// Where a file sits in a client's store, from its path alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    pub client: &'static str,
    pub role: Role,
    /// The profile's folder.
    pub profile_root: String,
    /// The server folder under `Mail/` or `ImapMail/` (an account's local
    /// storage); empty for a settings file.
    pub server_dir: String,
    /// The folder's path under the server folder, `/`-separated, with the
    /// `.sbd` containers resolved: `Archives/2025`.
    pub folder: String,
}

/// A mail client: how its files are recognized.
pub trait MailClient: Sync {
    fn id(&self) -> &'static str;
    /// Where `path` (a volume path) sits in this client's store, if it does.
    /// `roots`: folders known to be a profile (they hold a `prefs.js`) --
    /// a profile copied out and renamed (`/Messagerie`) has no telltale name.
    fn locate(&self, path: &str, roots: &HashSet<String>) -> Option<Located>;
}

/// Every client the "Mail" artefact reads.
pub static CLIENTS: &[&dyn MailClient] = &[
    &apple_mail::AppleMail,
    &thunderbird::Thunderbird,
    &windows_live_mail::WindowsLiveMail,
    &windows_mail::WindowsMail,
];

/// SQL `LIKE` patterns a candidate file's path matches one of: lets the
/// case's file table narrow a volume to a few thousand rows.
pub const PATH_PREFILTERS: &[&str] = &[
    "%/profiles.ini",
    "%/prefs.js",
    "%/logins.json",
    "%/key4.db",
    "%/key3.db",
    "%/signons.sqlite",
    "%/calendar-data/%",
    "%/secring.gpg%",
    "%/pubring.gpg%",
    "%/mail/%",
    "%/imapmail/%",
    "%/windows live mail/%",
    "%/windows mail/%",
    "%/comms/unistoredb/store.vol",
    "%/library/accounts/accounts4.sqlite",
    "%/library/accounts/accounts3.sqlite",
];

/// Which client, if any, a path belongs to.
pub fn locate(path: &str) -> Option<Located> {
    locate_in(path, &HashSet::new())
}

/// [`locate`], also taking as a profile every folder of `roots`.
pub fn locate_in(path: &str, roots: &HashSet<String>) -> Option<Located> {
    CLIENTS.iter().find_map(|c| c.locate(path, roots))
}

/// The folders holding a `prefs.js` among `paths`: what `locate_in` takes
/// as profiles beyond the ones named like one.
pub fn profile_roots<'a>(paths: impl IntoIterator<Item = &'a str>) -> HashSet<String> {
    paths
        .into_iter()
        .filter_map(|p| {
            let p = p.replace('\\', "/");
            let (dir, name) = p.rsplit_once('/')?;
            // A profile at the root of its source (a folder added as the
            // profile itself) is `/`.
            name.eq_ignore_ascii_case("prefs.js").then(|| {
                if dir.is_empty() {
                    "/".to_string()
                } else {
                    dir.to_string()
                }
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::DataSource;
    use std::sync::Arc;

    /// `FORENSICS_MAIL_E01`: a disk image holding a mail client's profile.
    /// Walks every volume (skipping the system folders), reads what
    /// `locate` recognises and prints counts (`--nocapture`).
    #[test]
    #[ignore]
    fn real_mail_reads() {
        use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
        let Ok(path) = std::env::var("FORENSICS_MAIL_E01") else {
            return;
        };
        let image: Arc<dyn DataSource> =
            Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
        let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
            .identify(image.as_ref())
            .unwrap()
            .unwrap();
        let registry = crate::filesystem::FileSystemRegistry::with_defaults();
        for p in parts {
            let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
                image.clone(),
                p.start,
                p.size,
                "p".into(),
            ));
            let Ok(Some(fs)) = registry.mount(view) else {
                continue;
            };
            println!("== partition at {} ({} bytes)", p.start, p.size);
            probe(fs.as_ref());
        }
    }

    /// `FORENSICS_LS=<image.E01>|<path>|<depth>`: the tree under `path` of every
    /// partition that mounts (names, sizes), printed with `--nocapture`.
    #[test]
    #[ignore]
    fn real_ls() {
        use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
        let Ok(spec) = std::env::var("FORENSICS_LS") else {
            return;
        };
        let p: Vec<&str> = spec.split('|').collect();
        let depth: usize = p.get(2).and_then(|d| d.parse().ok()).unwrap_or(2);
        let image: Arc<dyn DataSource> =
            Arc::new(EwfDataSource::open(std::path::Path::new(p[0])).unwrap());
        let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
            .identify(image.as_ref())
            .unwrap()
            .unwrap();
        fn walk(fs: &dyn crate::filesystem::FileSystem, dir: &str, depth: usize, indent: usize) {
            let Ok(entries) = fs.read_dir(dir) else {
                return;
            };
            for e in entries
                .into_iter()
                .filter(|e| e.name != "." && e.name != "..")
                .take(200)
            {
                println!(
                    "{}{}{} {}",
                    " ".repeat(indent),
                    e.name,
                    if e.is_dir { "/" } else { "" },
                    e.logical_size
                );
                if e.is_dir && depth > 0 {
                    let sub = format!("{}/{}", dir.trim_end_matches('/'), e.name);
                    walk(fs, &sub, depth - 1, indent + 2);
                }
            }
        }
        for part in parts {
            let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
                image.clone(),
                part.start,
                part.size,
                "p".into(),
            ));
            let Ok(Some(fs)) = crate::filesystem::FileSystemRegistry::with_defaults().mount(view)
            else {
                continue;
            };
            if fs.read_dir(p[1]).is_err() {
                continue;
            }
            println!("== partition at {}", part.start);
            walk(fs.as_ref(), p[1], depth, 0);
        }
    }

    /// `FORENSICS_EXPORT=<image.E01>|<path>|<out dir>`: a file or a tree of the
    /// image, copied out (for working on a format with the files at hand).
    #[test]
    #[ignore]
    fn real_export() {
        use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
        let Ok(spec) = std::env::var("FORENSICS_EXPORT") else {
            return;
        };
        let p: Vec<&str> = spec.split('|').collect();
        let image: Arc<dyn DataSource> =
            Arc::new(EwfDataSource::open(std::path::Path::new(p[0])).unwrap());
        let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
            .identify(image.as_ref())
            .unwrap()
            .unwrap();
        fn copy(
            fs: &dyn crate::filesystem::FileSystem,
            path: &str,
            out: &std::path::Path,
            n: &mut usize,
        ) {
            if let Ok(entries) = fs.read_dir(path) {
                std::fs::create_dir_all(out).unwrap();
                for e in entries
                    .into_iter()
                    .filter(|e| e.name != "." && e.name != "..")
                {
                    let sub = format!("{}/{}", path.trim_end_matches('/'), e.name);
                    copy(fs, &sub, &out.join(&e.name), n);
                }
            } else if let Ok(f) = fs.open_file(path) {
                if let Ok(bytes) = f.read_range(0..f.len().min(256 << 20)) {
                    std::fs::create_dir_all(out.parent().unwrap()).unwrap();
                    std::fs::write(out, bytes).unwrap();
                    *n += 1;
                }
            }
        }
        for part in parts {
            let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
                image.clone(),
                part.start,
                part.size,
                "p".into(),
            ));
            let Ok(Some(fs)) = crate::filesystem::FileSystemRegistry::with_defaults().mount(view)
            else {
                continue;
            };
            let mut n = 0;
            copy(fs.as_ref(), p[1], std::path::Path::new(p[2]), &mut n);
            println!("{n} files copied from the partition at {}", part.start);
        }
    }

    /// `FORENSICS_MAIL_DIR`: a folder of this machine holding a profile.
    #[test]
    #[ignore]
    fn real_mail_folder_reads() {
        let Ok(dir) = std::env::var("FORENSICS_MAIL_DIR") else {
            return;
        };
        let fs = crate::filesystem::host::HostFolderFs::open(std::path::Path::new(&dir)).unwrap();
        probe(&fs);
    }

    fn probe(fs: &dyn crate::filesystem::FileSystem) {
        // Every file of the volume (system folders skipped), then what the
        // client's reader recognises among them.
        let mut files = Vec::new();
        let mut stack = vec!["/".to_string()];
        while let Some(d) = stack.pop() {
            let Ok(list) = fs.read_dir(&d) else { continue };
            for e in list {
                if e.name == "." || e.name == ".." || e.name.starts_with('$') {
                    continue;
                }
                let full = format!("{}/{}", d.trim_end_matches('/'), e.name);
                if e.is_dir {
                    let low = e.name.to_lowercase();
                    let skip = [
                        "windows",
                        "program files",
                        "program files (x86)",
                        "programdata",
                    ];
                    if !e.deleted && !skip.contains(&low.as_str()) {
                        stack.push(full);
                    }
                } else {
                    files.push((full, e.address));
                }
            }
        }
        let roots = profile_roots(files.iter().map(|(p, _)| p.as_str()));
        for (full, address) in &files {
            let Some(l) = locate_in(full, &roots) else {
                continue;
            };
            let src = match fs.open_entry(full, Some(address)) {
                Ok(s) => s,
                Err(err) => {
                    println!("ERR {full}: {err}");
                    continue;
                }
            };
            match l.role {
                Role::Settings if l.client == "windows_live_mail" => {
                    let bytes = src
                        .read_range(0..src.len().min(1 << 20))
                        .unwrap_or_default();
                    match windows_live_mail::parse_account(&bytes, &l.server_dir, "account") {
                        Some(a) => println!(
                            "ACCOUNT {full}: {} [{}] {}:{:?} {} dir={} ids={}",
                            a.name,
                            a.kind,
                            a.hostname,
                            a.port,
                            a.username,
                            a.server_dir,
                            a.identities.len()
                        ),
                        None => println!("ACCOUNT {full}: no mail account"),
                    }
                }
                Role::Settings => {
                    let text = String::from_utf8_lossy(&src.read_range(0..src.len()).unwrap())
                        .into_owned();
                    if !text.contains("mail.account") {
                        continue;
                    }
                    println!("SETTINGS {full}");
                    for a in thunderbird::accounts(&thunderbird::parse_prefs(&text)) {
                        println!(
                            "  {} [{}] {}:{:?} {} dir={} store={} ids={}",
                            a.name,
                            a.kind,
                            a.hostname,
                            a.port,
                            a.username,
                            a.server_dir,
                            a.store,
                            a.identities.len()
                        );
                    }
                }
                Role::ProfileList => println!("PROFILES {full}"),
                Role::MaildirMessage => {
                    let raw = src
                        .read_range(0..src.len().min(1 << 20))
                        .unwrap_or_default();
                    let s = message::summarize(&raw);
                    println!(
                        "EML [{}] {:?}: {:?} from {} {:?} att={}",
                        l.server_dir, l.folder, s.subject, s.from_addr, s.date, s.attachments
                    );
                }
                Role::MessageStore => println!("STORE {full} ({} bytes)", src.len()),
                Role::UnistoreDb => println!("UNISTORE {full} ({} bytes)", src.len()),
                Role::FolderIndex
                | Role::FolderInfo
                | Role::Logins
                | Role::KeyDb
                | Role::Calendar
                | Role::PgpKeys => {}
                Role::Mailbox => {
                    if src.is_empty() || !mbox::looks_like_mbox(src.as_ref()) {
                        let head = src.read_range(0..src.len().min(80)).unwrap_or_default();
                        println!(
                            "NOT-MBOX {full} ({} bytes) {:?}",
                            src.len(),
                            String::from_utf8_lossy(&head)
                        );
                        continue;
                    }
                    let (mut n, mut deleted, mut att, mut pgp) = (0, 0, 0, 0);
                    let mut inputs = Vec::new();
                    mbox::scan(src.as_ref(), &mut |m| {
                        let raw = src
                            .read_range(m.body..m.end.min(m.body + message::FULL_PARSE_MAX as u64))
                            .unwrap_or_default();
                        let s = message::summarize(&raw);
                        n += 1;
                        deleted += thunderbird::flags::is_deleted(s.status) as u32;
                        att += (s.attachments > 0) as u32;
                        pgp += s.pgp.is_some() as u32;
                        inputs.push(threads::Input {
                            id: n as i64,
                            message_id: s.message_id.clone(),
                            in_reply_to: s.in_reply_to.clone(),
                            references: s.references.clone(),
                            date: s.date.clone(),
                        });
                        true
                    });
                    let roots = threads::thread(&inputs)
                        .iter()
                        .filter(|p| p.depth == 0)
                        .count();
                    println!(
                        "MBOX [{}] {:?}: {n} msgs, {deleted} deleted, {att} w/ attachments, {pgp} pgp, {roots} threads",
                        l.server_dir, l.folder
                    );
                }
            }
        }
    }
}
