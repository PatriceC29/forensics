//! Apple Mail (macOS), read the way the client keeps its data.
//!
//! Everything is under the user's `~/Library/Mail/V<n>/` (`V8` for macOS 11 and
//! 12, `V9`, `V10`...): a folder an account (named by its UUID), a folder
//! `<Mailbox>.mbox` a mailbox (nested ones inside each other), and below it
//! `<GUID>/Data/[digits/]Messages/` **one `.emlx` file a message** -- or
//! `.partial.emlx` when the client has not downloaded the whole message: its
//! attachments are then files of their own in `Data/Attachments/<message>/<part>/`
//! and the message holds only their headers. An `.emlx` is the byte count of the
//! message on a first line, the message (RFC 822), and an XML property list
//! (`flags`, `date-received`, `remote-id`...). The accounts' own settings -- name,
//! server, user -- are in `~/Library/Accounts/Accounts4.sqlite` (the account's
//! `ZIDENTIFIER` is its folder's UUID); their passwords are in the keychain.
//!
//! `MailData/Envelope Index` (SQLite: the client's index, one row a message with
//! its mailbox, read state, last opening and snippet) is read by [`index`] as
//! the `apple_mail.index` artefacts; the small property lists beside it are kept
//! with the profile and **not read**. The messages and what they say of
//! themselves are in the `.emlx` files. Two version folders side by side (an upgrade keeps the
//! old one) are one profile: a message in both is listed twice.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::thunderbird::{flags, Account, Identity};
use super::{Located, MailClient, Role};
use crate::keyed_archive::KeyedArchive;
use crate::sqlite::rows::{int, table_rows_keyed, text, Row};
use crate::sqlite::Database;

pub mod index;

pub struct AppleMail;

/// Whether `name` (a file name, any case) is the index itself: not its `-wal`
/// or `-shm`, which are read with it.
pub fn is_envelope_index(name: &str) -> bool {
    name.eq_ignore_ascii_case("envelope index")
}

/// The profile of a user: `~/Library/Mail`, whichever version folder holds the messages.
fn profile(comps: &[&str], library: usize) -> String {
    format!("/{}/Mail", comps[..=library].join("/"))
}

/// A version folder of `~/Library/Mail` (`V2`... `V10`).
pub(crate) fn is_version_dir(name: &str) -> bool {
    name.strip_prefix(['V', 'v'])
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn mailbox_name(component: &str) -> Option<&str> {
    let n = component.len().checked_sub(5)?;
    component
        .is_char_boundary(n)
        .then(|| &component[..n])
        .filter(|_| component[n..].eq_ignore_ascii_case(".mbox"))
}

impl MailClient for AppleMail {
    fn id(&self) -> &'static str {
        "apple_mail"
    }

    fn locate(&self, path: &str, _roots: &HashSet<String>) -> Option<Located> {
        let norm = path.replace('\\', "/");
        let comps: Vec<&str> = norm.split('/').filter(|c| !c.is_empty()).collect();
        // `.../Library/Mail/...` or `.../Library/Accounts/Accounts4.sqlite`.
        let library = (0..comps.len().saturating_sub(2)).find(|&i| {
            comps[i].eq_ignore_ascii_case("library")
                && (comps[i + 1].eq_ignore_ascii_case("mail")
                    || comps[i + 1].eq_ignore_ascii_case("accounts"))
        })?;
        let located = |role, server: &str, folder: String| Located {
            client: "apple_mail",
            role,
            profile_root: profile(&comps, library),
            server_dir: server.to_string(),
            folder,
        };
        let real_rest = &comps[library + 2..];
        let name = real_rest.last()?.to_ascii_lowercase();
        // An iPhone's (`/private/var/mobile/Library/Mail/`): the index at the top, the
        // accounts' folders without a version folder -- one is supplied below.
        let phone = norm.to_ascii_lowercase().contains("/var/mobile/library/");
        if comps[library + 1].eq_ignore_ascii_case("accounts") {
            return (real_rest.len() == 1
                && (name == "accounts4.sqlite" || (phone && name == "accounts3.sqlite")))
                .then(|| located(Role::Settings, "", String::new()));
        }
        if real_rest.len() == 1 {
            return (name == "persistenceinfo.plist"
                || (phone && name.starts_with("envelope index")))
            .then(|| located(Role::MessageStore, "", String::new()));
        }
        let with_version: Vec<&str>;
        let rest: &[&str] = if phone {
            with_version = std::iter::once("V0")
                .chain(real_rest.iter().copied())
                .collect();
            &with_version
        } else {
            real_rest
        };
        if !is_version_dir(rest[0]) || rest.len() < 3 {
            return None;
        }
        let account = rest[1];
        // `MailData`: the index and the property lists beside it.
        if account.eq_ignore_ascii_case("maildata") {
            return (rest.len() == 3
                && (name.starts_with("envelope index") || name.ends_with(".plist")))
            .then(|| located(Role::MessageStore, "", String::new()));
        }
        if rest.len() == 3 && name == ".mboxcache.plist" {
            return Some(located(Role::MessageStore, account, String::new()));
        }
        // The mailboxes above a file: `<Mailbox>.mbox/<Sub>.mbox/...`.
        let folder: Vec<&str> = rest[2..].iter().map_while(|c| mailbox_name(c)).collect();
        if name == "info.plist" && mailbox_name(rest[rest.len() - 2]).is_some() {
            return Some(located(Role::FolderInfo, account, folder.join("/")));
        }
        // `<account>/<Mailbox>.mbox/.../<GUID>/Data/.../Messages/<id>.emlx`.
        if !name.ends_with(".emlx") || !rest[rest.len() - 2].eq_ignore_ascii_case("messages") {
            return None;
        }
        (!folder.is_empty()).then(|| located(Role::MaildirMessage, account, folder.join("/")))
    }
}

/// An `.emlx` file: where its message is, and what the client says of it.
#[derive(Debug, PartialEq, Eq)]
pub struct Emlx {
    /// The message's first byte in the file, and its length.
    pub offset: usize,
    pub length: usize,
    /// The client's flags (`flags` of its property list).
    pub flags: u64,
    /// When the client received it (Unix seconds, UTC).
    pub received: Option<i64>,
}

impl Emlx {
    /// When the client received the message, `YYYY-MM-DD HH:MM:SS` (UTC).
    pub fn received_text(&self) -> Option<String> {
        crate::dates::text(self.received?)
    }
}

/// The message of an `.emlx` and its property list; `None` when the first line is
/// not a byte count.
pub fn parse_emlx(bytes: &[u8]) -> Option<Emlx> {
    let line = bytes.iter().take(32).position(|&c| c == b'\n')?;
    let count: usize = std::str::from_utf8(&bytes[..line])
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let offset = line + 1;
    // A file cut short still gives what it has.
    let length = count.min(bytes.len() - offset);
    let (mut flags, mut received) = (0, None);
    if let Some(dict) = bytes
        .get(offset + length..)
        .filter(|t| !t.is_empty())
        .and_then(|t| crate::util::plist_value(t).ok())
        .and_then(|v| v.into_dictionary())
    {
        let int = |k: &str| dict.get(k)?.as_signed_integer();
        flags = int("flags").unwrap_or(0).max(0) as u64;
        received = int("date-received").filter(|&d| d > 0);
    }
    Some(Emlx {
        offset,
        length,
        flags,
        received,
    })
}

/// The folder holding the attachments of the partial message at `path`
/// (`.../Data/Messages/24.partial.emlx` -> `.../Data/Attachments/24`); `None`
/// for a complete one, which holds its attachments itself.
pub fn attachments_dir(path: &str) -> Option<String> {
    let (dir, name) = path.rsplit_once('/')?;
    let id = name.strip_suffix(".partial.emlx")?;
    let data = dir.strip_suffix("/Messages")?;
    Some(format!("{data}/Attachments/{id}"))
}

/// A partial message with its attachments put back: the client keeps each one
/// as a file of its own (`<id>/<part>/<name>`, the part numbered as MIME does
/// -- `2.2` is the second part of the second) and leaves the body of its part
/// empty. `file(part, name)` reads one; a part it gives nothing for stays as
/// stored. `None` when nothing was put back.
/// Attachment bytes put back into one message at most (the rest stay out, as
/// the client left them).
const MAX_PUT_BACK: usize = 256 << 20;

pub fn complete(raw: &[u8], file: &dyn Fn(&str, &str) -> Option<Vec<u8>>) -> Option<Vec<u8>> {
    use mail_parser::{Encoding, MessageParser, MimeHeaders, PartType};
    let message = MessageParser::default().parse(raw)?;
    // Every leaf with its number, the root having none.
    let mut leaves: Vec<(String, usize)> = Vec::new();
    let mut stack: Vec<(String, usize)> = vec![(String::new(), 0)];
    while let Some((path, id)) = stack.pop() {
        match &message.parts.get(id)?.body {
            PartType::Multipart(children) if path.len() < 64 => {
                for (n, child) in children.iter().enumerate().rev() {
                    let number = (n + 1).to_string();
                    let path = if path.is_empty() {
                        number
                    } else {
                        format!("{path}.{number}")
                    };
                    stack.push((path, *child as usize));
                }
            }
            _ => leaves.push((path, id)),
        }
    }
    let eol: &[u8] = if raw.windows(2).any(|w| w == b"\r\n") {
        b"\r\n"
    } else {
        b"\n"
    };
    let mut fills: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let mut put_back = 0usize;
    for (path, id) in leaves {
        let part = &message.parts[id];
        let (start, end) = (part.offset_body as usize, part.offset_end as usize);
        let empty = raw
            .get(start..end)
            .is_some_and(|b| b.iter().all(u8::is_ascii_whitespace));
        let Some(name) = part.attachment_name().filter(|_| empty) else {
            continue;
        };
        if part.encoding != Encoding::Base64 {
            continue;
        }
        let Some(data) = file(&path, name) else {
            continue;
        };
        // The message rebuilt whole, all its attachments together, within a
        // budget (each is capped where it is read; hundreds of them are not).
        put_back += data.len();
        if put_back > MAX_PUT_BACK {
            break;
        }
        let mut text = Vec::with_capacity(data.len() * 4 / 3 + 64);
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&data);
        for line in encoded.as_bytes().chunks(76) {
            text.extend_from_slice(line);
            text.extend_from_slice(eol);
        }
        fills.push((start, end, text));
    }
    if fills.is_empty() {
        return None;
    }
    fills.sort_by_key(|f| f.0);
    let mut out = Vec::with_capacity(raw.len() + fills.iter().map(|f| f.2.len()).sum::<usize>());
    let mut at = 0;
    for (start, end, text) in fills {
        if start < at {
            continue;
        }
        out.extend_from_slice(&raw[at..start]);
        out.extend_from_slice(&text);
        at = end;
    }
    out.extend_from_slice(&raw[at..]);
    Some(out)
}

/// The client's flags as Thunderbird's (what the list and the statistics read):
/// read, deleted, answered, flagged, forwarded.
pub fn status(flags: u64) -> u32 {
    [
        (1, flags::READ),
        (1 << 1, flags::IMAP_DELETED),
        (1 << 2, flags::REPLIED),
        (1 << 4, flags::MARKED),
        (1 << 8, flags::FORWARDED),
    ]
    .iter()
    .filter(|(bit, _)| flags & bit != 0)
    .fold(0, |s, (_, f)| s | f)
}

/// A value of an account's property (`ZACCOUNTPROPERTY.ZVALUE`: a binary
/// property list written by `NSKeyedArchiver`): the string, number or list the
/// archive's root stands for.
fn archived(bytes: &[u8]) -> Option<String> {
    use plist::Value;
    let value = crate::util::plist_value(bytes).ok()?;
    let ar = KeyedArchive::new(&value)?;
    let show = |v: &Value| -> Option<String> {
        Some(match v {
            Value::String(s) if s != "$null" => s.clone(),
            Value::Integer(i) => i.to_string(),
            Value::Boolean(b) => b.to_string(),
            Value::Real(r) => r.to_string(),
            _ => return None,
        })
    };
    let root = ar.root()?;
    if !matches!(root, Value::Uid(_)) {
        return None;
    }
    match ar.get(root) {
        // A collection (`NSArray`): its elements, by reference.
        Value::Dictionary(d) => {
            d.get("NS.objects")?.as_array()?;
            let shown: Vec<String> = ar
                .list(root)
                .into_iter()
                .filter_map(|u| match u {
                    Value::Uid(_) => show(ar.get(u)),
                    _ => None,
                })
                .collect();
            Some(shown.join(", "))
        }
        other => show(other),
    }
}

/// The account types that hold mail (`com.apple.account.<type>`). An account is
/// told a mail account by its *type*, not by its owner: the accounts a Mac inherited
/// from an older system (`internetAccountsMigrator`) or created by Internet Accounts
/// are not owned by `com.apple.mail`, yet their folders are the ones under
/// `~/Library/Mail/V<n>/<identifier>` (found on a real Mac: four mail accounts,
/// none owned by Mail).
const MAIL_KINDS: &[&str] = &[
    "IMAP",
    "IMAPMail",
    "POP",
    "OnMyDevice",
    "Exchange",
    "Hotmail",
    "Google",
    "Yahoo",
    "aol",
    "126",
    "163",
    "qq",
    "mso",
    "osxserver",
];

/// The mail accounts of `Accounts4.sqlite`, each with the settings the client
/// keeps in the account database (never a password: the keychain holds those).
pub fn accounts(db: &Database) -> Vec<Account> {
    let types: HashMap<i64, String> = table_rows_keyed(db, "ZACCOUNTTYPE", Some("Z_PK"))
        .iter()
        .filter_map(|r| Some((int(r, "Z_PK")?, text(r, "ZIDENTIFIER")?)))
        .collect();
    let mut props: HashMap<i64, BTreeMap<String, String>> = HashMap::new();
    for r in table_rows_keyed(db, "ZACCOUNTPROPERTY", None) {
        let (Some(owner), Some(key)) = (int(&r, "ZOWNER"), text(&r, "ZKEY")) else {
            continue;
        };
        if let Some(v) = r.get("ZVALUE").and_then(crate::sqlite::Value::as_blob) {
            if let Some(shown) = archived(v) {
                props.entry(owner).or_default().insert(key, shown);
            }
        }
    }
    let all: Vec<Row> = table_rows_keyed(db, "ZACCOUNT", Some("Z_PK"));
    let by_identifier: HashMap<String, i64> = all
        .iter()
        .filter_map(|r| Some((text(r, "ZIDENTIFIER")?, int(r, "Z_PK")?)))
        .collect();
    let kind_of = |r: &Row| {
        let ident = types.get(&int(r, "ZACCOUNTTYPE")?)?;
        Some(ident.strip_prefix("com.apple.account.")?.to_string())
    };
    all.iter()
        .filter_map(|r| {
            let kind = kind_of(r)?;
            // The outgoing server is an account of its own, not a mailbox; the others
            // are mail accounts by their type, or by being Mail's own.
            let owned = text(r, "ZOWNINGBUNDLEID").as_deref() == Some("com.apple.mail");
            if kind == "SMTP" || !(owned || MAIL_KINDS.contains(&kind.as_str())) {
                return None;
            }
            let pk = int(r, "Z_PK")?;
            let identifier = text(r, "ZIDENTIFIER")?;
            let own = props.get(&pk).cloned().unwrap_or_default();
            let get = |k: &str| own.get(k).cloned().unwrap_or_default();
            let username = text(r, "ZUSERNAME").unwrap_or_default();
            let smtp = own
                .get("SendingAccountIdentifier")
                .and_then(|id| by_identifier.get(id))
                .and_then(|pk| props.get(pk))
                .map(|p| {
                    let host = p.get("Hostname").cloned().unwrap_or_default();
                    match p.get("PortNumber") {
                        Some(port) if !host.is_empty() => format!("{host}:{port}"),
                        _ => host,
                    }
                })
                .unwrap_or_default();
            let email = Some(get("IdentityEmailAddress"))
                .filter(|e| !e.is_empty())
                .unwrap_or_else(|| username.clone());
            // A shadow of an account (another daemon's copy of the type, with nothing
            // of its own: no name, no user, no server) is no account to show.
            if text(r, "ZACCOUNTDESCRIPTION").is_none()
                && username.is_empty()
                && email.is_empty()
                && get("Hostname").is_empty()
            {
                return None;
            }
            Some(Account {
                key: identifier.clone(),
                name: text(r, "ZACCOUNTDESCRIPTION").unwrap_or_else(|| username.clone()),
                kind: match kind.as_str() {
                    "IMAP" => "imap".into(),
                    "POP" => "pop3".into(),
                    "OnMyDevice" => "none".into(),
                    other => other.to_lowercase(),
                },
                hostname: get("Hostname"),
                port: get("PortNumber").parse().ok(),
                username,
                server_dir: identifier.clone(),
                store: "emlx".into(),
                security: if get("SSLEnabled") == "true" || get("SSLEnabled") == "1" {
                    "ssl".into()
                } else {
                    "none".into()
                },
                settings: own.clone(),
                identities: vec![Identity {
                    key: identifier,
                    email,
                    name: get("ACPropertyFullName"),
                    smtp,
                    ..Default::default()
                }],
                ..Default::default()
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
