//! Windows Live Mail (and Windows Mail, Vista's: the same layout), read the way
//! the client keeps its data.
//!
//! The *storage folder* is `%LOCALAPPDATA%\Microsoft\Windows Live Mail` (or
//! `...\Windows Mail`). Each account has a folder of its own named for it
//! (`Gmail (alicemartin807)`), with its settings in an
//! `account{GUID}.oeaccount` file -- an XML file in UTF-16, one
//! `<Name type="SZ|DWORD|BINARY">value</Name>` a setting -- and its folders
//! below: a folder is a directory (IMAP's `[Gmail]/All Mail` included) holding
//! **one `.eml` file a message**, named `<8 hex>-<8 hex>.eml`. Directory
//! accounts (LDAP) have an `.oeaccount` beside the account folders, with no
//! mail. `Mail.MSMessageStore` is the client's database (ESE: the folder tree,
//! each message's flags, the deleted items): kept with the profile, **not
//! read** -- so the read/unread state and what the client deleted are not
//! known from here, only what the files say.
//!
//! The messages are read as Maildir messages are: a file, a message, no
//! envelope; the account and folder come from the path.

use std::collections::{BTreeMap, HashSet};

use super::thunderbird::{Account, Identity};
use super::{Located, MailClient, Role};

pub struct WindowsLiveMail;

/// Folders of the storage folder that hold no account.
const NOT_AN_ACCOUNT: &[&str] = &[
    "backup",
    "calendars",
    "contacts",
    "proof",
    "sentinel",
    "stationery",
];

/// The storage folder's own name, wherever the user profile is.
fn is_store_dir(comps: &[&str], at: usize) -> bool {
    let name = comps[at].to_ascii_lowercase();
    (name == "windows live mail" || name == "windows mail")
        && at > 0
        && comps[at - 1].eq_ignore_ascii_case("microsoft")
}

impl MailClient for WindowsLiveMail {
    fn id(&self) -> &'static str {
        "windows_live_mail"
    }

    fn locate(&self, path: &str, _roots: &HashSet<String>) -> Option<Located> {
        let norm = path.replace('\\', "/");
        let comps: Vec<&str> = norm.split('/').filter(|c| !c.is_empty()).collect();
        let store = (0..comps.len().saturating_sub(1)).find(|&i| is_store_dir(&comps, i))?;
        let rest = &comps[store + 1..];
        let name = rest.last()?.to_ascii_lowercase();
        let located = |role, server: &str, folder: String| Located {
            client: "windows_live_mail",
            role,
            profile_root: format!("/{}", comps[..=store].join("/")),
            server_dir: server.to_string(),
            folder,
        };
        let database = name == "mail.msmessagestore";
        match rest.len() {
            0 => None,
            // A file of the storage folder itself.
            1 if name.ends_with(".oeaccount") => Some(located(Role::Settings, "", String::new())),
            1 if database => Some(located(Role::MessageStore, "", String::new())),
            1 => None,
            _ => {
                let account = rest[0];
                if NOT_AN_ACCOUNT
                    .iter()
                    .any(|n| account.eq_ignore_ascii_case(n))
                {
                    // `Backup\new\Mail.MSMessageStore`: an earlier copy of the database.
                    return (account.eq_ignore_ascii_case("backup") && database)
                        .then(|| located(Role::MessageStore, "", String::new()));
                }
                if rest.len() == 2 && name.ends_with(".oeaccount") {
                    return Some(located(Role::Settings, account, String::new()));
                }
                // `<account>/<folder>/.../<message>.eml`; an element inside a
                // message (`x.eml/000001 subject/photo.jpg`) is not a message.
                let inside = &rest[1..rest.len() - 1];
                (name.ends_with(".eml")
                    && !inside.is_empty()
                    && !inside
                        .iter()
                        .any(|c| c.to_ascii_lowercase().ends_with(".eml")))
                .then(|| located(Role::MaildirMessage, account, inside.join("/")))
            }
        }
    }
}

/// The text of an `.oeaccount` file: UTF-16 with a byte-order mark (or
/// without: the `<?xml` declaration's own bytes tell), else UTF-8.
fn decode(bytes: &[u8]) -> String {
    let (text, _, _) = if bytes.starts_with(&[0xFF, 0xFE]) {
        encoding_rs::UTF_16LE.decode(&bytes[2..])
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        encoding_rs::UTF_16BE.decode(&bytes[2..])
    } else if bytes.get(1) == Some(&0) && bytes.get(3) == Some(&0) {
        encoding_rs::UTF_16LE.decode(bytes)
    } else {
        encoding_rs::UTF_8.decode(bytes)
    };
    text.into_owned()
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The settings of an `.oeaccount` file, as `(type, value)` by name. A
/// `DWORD` (eight hex digits) is its decimal value; a `BINARY` (a password,
/// encrypted with the user's key) is only its size -- the file stays in the
/// evidence.
pub fn parse_settings(bytes: &[u8]) -> BTreeMap<String, (String, String)> {
    let text = decode(bytes);
    let mut out = BTreeMap::new();
    let mut rest = text.as_str();
    while let Some(open) = rest.find('<') {
        rest = &rest[open + 1..];
        let Some(close) = rest.find('>') else { break };
        let tag = &rest[..close];
        rest = &rest[close + 1..];
        if tag.starts_with(['/', '?', '!']) || tag.ends_with('/') {
            continue;
        }
        let (name, attrs) = tag.split_once(char::is_whitespace).unwrap_or((tag, ""));
        let Some(end) = rest.find("</") else { break };
        let value = &rest[..end];
        if value.contains('<') || name == "MessageAccount" || attrs.is_empty() {
            continue;
        }
        let kind = attrs
            .split("type=\"")
            .nth(1)
            .and_then(|a| a.split('"').next())
            .unwrap_or("SZ");
        let shown = match kind {
            "DWORD" => u32::from_str_radix(value.trim(), 16)
                .map_or_else(|_| value.to_string(), |n| n.to_string()),
            "BINARY" => format!("<binary, {} bytes>", value.trim().len() / 2),
            _ => unescape(value),
        };
        out.insert(name.to_string(), (kind.to_string(), shown));
    }
    out
}

/// The mail account an `.oeaccount` file defines, `None` for a directory
/// account (LDAP) and the like. `server_dir`: its folder; `key`: the file's
/// name.
pub fn parse_account(bytes: &[u8], server_dir: &str, key: &str) -> Option<Account> {
    let all = parse_settings(bytes);
    let get = |k: &str| {
        all.get(k)
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.is_empty() && *v != "NULL")
            .unwrap_or_default()
            .to_string()
    };
    let (kind, prefix) = ["IMAP", "POP3", "NNTP", "HTTPMail"]
        .into_iter()
        .find(|p| !get(&format!("{p}_Server")).is_empty())
        .map(|p| (p.to_ascii_lowercase().replace("httpmail", "http"), p))?;
    let settings: BTreeMap<String, String> = all
        .iter()
        .map(|(k, (_, v))| (k.clone(), v.clone()))
        .collect();
    let smtp = get("SMTP_Server");
    let smtp_port = get("SMTP_Port");
    Some(Account {
        key: key.to_string(),
        server_key: String::new(),
        name: get("Account_Name"),
        kind,
        hostname: get(&format!("{prefix}_Server")),
        port: get(&format!("{prefix}_Port")).parse().ok(),
        username: get(&format!("{prefix}_User_Name")),
        server_dir: server_dir.to_string(),
        store: "eml".to_string(),
        security: if get(&format!("{prefix}_Secure_Connection")).parse::<u32>() == Ok(0)
            || get(&format!("{prefix}_Secure_Connection")).is_empty()
        {
            "none".to_string()
        } else {
            "ssl".to_string()
        },
        settings: settings.clone(),
        identities: vec![Identity {
            key: key.to_string(),
            email: get("SMTP_Email_Address"),
            name: get("SMTP_Display_Name"),
            reply_to: get("SMTP_Reply_To_Email_Address"),
            organization: get("SMTP_Organization_Name"),
            smtp: if smtp.is_empty() || smtp_port.is_empty() {
                smtp
            } else {
                format!("{smtp}:{smtp_port}")
            },
            ..Default::default()
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        let mut b = vec![0xFF, 0xFE];
        b.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        b
    }

    const GMAIL: &str = "<?xml version=\"1.0\" encoding=\"utf-16\" ?>\r\n<MessageAccount>\r\n\
        \t<Account_Name type=\"SZ\">Gmail (alicemartin807)</Account_Name>\r\n\
        \t<Connection_Type type=\"DWORD\">00000003</Connection_Type>\r\n\
        \t<IMAP_Server type=\"SZ\">imap.gmail.com</IMAP_Server>\r\n\
        \t<IMAP_User_Name type=\"SZ\">alicemartin807@example.org</IMAP_User_Name>\r\n\
        \t<IMAP_Password2 type=\"BINARY\">01000000d08c9ddf0115d1118c7a00c04fc297eb</IMAP_Password2>\r\n\
        \t<IMAP_Port type=\"DWORD\">000003e1</IMAP_Port>\r\n\
        \t<IMAP_Secure_Connection type=\"DWORD\">00000001</IMAP_Secure_Connection>\r\n\
        \t<SMTP_Server type=\"SZ\">smtp.gmail.com</SMTP_Server>\r\n\
        \t<SMTP_Port type=\"DWORD\">000001d1</SMTP_Port>\r\n\
        \t<SMTP_Display_Name type=\"SZ\">Alice &amp; Co</SMTP_Display_Name>\r\n\
        \t<SMTP_Email_Address type=\"SZ\">alicemartin807@example.org</SMTP_Email_Address>\r\n\
        </MessageAccount>\r\n";

    const LDAP: &str = "<?xml version=\"1.0\" encoding=\"utf-16\" ?>\r\n<MessageAccount>\r\n\
        \t<Account_Name type=\"SZ\">Active Directory</Account_Name>\r\n\
        \t<LDAP_Server type=\"SZ\">NULL</LDAP_Server>\r\n\
        \t<LDAP_Port type=\"DWORD\">00000cc4</LDAP_Port>\r\n</MessageAccount>\r\n";

    fn at(path: &str) -> Option<Located> {
        WindowsLiveMail.locate(path, &HashSet::new())
    }

    const BASE: &str = "/USERS/Alice Martin/AppData/Local/Microsoft/Windows Live Mail";

    #[test]
    fn an_account_file_gives_its_server_user_and_identity() {
        let a = parse_account(&utf16(GMAIL), "Gmail (alic 48a", "account{D0CC}.oeaccount").unwrap();
        assert_eq!(
            (
                a.name.as_str(),
                a.kind.as_str(),
                a.hostname.as_str(),
                a.port
            ),
            (
                "Gmail (alicemartin807)",
                "imap",
                "imap.gmail.com",
                Some(993)
            )
        );
        assert_eq!(a.username, "alicemartin807@example.org");
        assert_eq!(
            (a.server_dir.as_str(), a.security.as_str()),
            ("Gmail (alic 48a", "ssl")
        );
        assert_eq!(a.identities[0].email, "alicemartin807@example.org");
        assert_eq!(a.identities[0].name, "Alice & Co");
        assert_eq!(a.identities[0].smtp, "smtp.gmail.com:465");
        // A DWORD is a number; a password is its size, never its bytes.
        assert_eq!(a.settings["IMAP_Port"], "993");
        assert_eq!(a.settings["IMAP_Password2"], "<binary, 20 bytes>");
        // UTF-8 too.
        assert!(parse_account(GMAIL.as_bytes(), "x", "k").is_some());
        // A directory account is no mail account.
        assert!(parse_account(&utf16(LDAP), "", "k").is_none());
        assert!(parse_account(b"", "", "k").is_none());
    }

    #[test]
    fn files_are_placed_by_their_path() {
        let eml = format!("{BASE}/Gmail (alic 48a/[Gmail]/All Mail/1A2B3C4D-00000001.eml");
        let l = at(&eml).unwrap();
        assert_eq!(
            (l.client, l.role, l.server_dir.as_str(), l.folder.as_str()),
            (
                "windows_live_mail",
                Role::MaildirMessage,
                "Gmail (alic 48a",
                "[Gmail]/All Mail"
            )
        );
        assert_eq!(l.profile_root, BASE);
        assert_eq!(
            at(&format!(
                "{BASE}/Gmail (alic 48a/Inbox/5E6F7A8B-00000002.eml"
            ))
            .unwrap()
            .folder,
            "Inbox"
        );
        // Windows' backslashes, and Vista's Windows Mail.
        assert!(
            at(r"C:\Users\a\AppData\Local\Microsoft\Windows Mail\Local Folders\Inbox\x.eml")
                .is_some()
        );
        let account = at(&format!("{BASE}/Gmail (alic 48a/account{{D0CC}}.oeaccount")).unwrap();
        assert_eq!(
            (account.role, account.server_dir.as_str()),
            (Role::Settings, "Gmail (alic 48a")
        );
        let directory = at(&format!("{BASE}/account{{07CC}}.oeaccount")).unwrap();
        assert_eq!(
            (directory.role, directory.server_dir.as_str()),
            (Role::Settings, "")
        );
        for db in [
            format!("{BASE}/Mail.MSMessageStore"),
            format!("{BASE}/Backup/new/Mail.MSMessageStore"),
        ] {
            assert_eq!(at(&db).unwrap().role, Role::MessageStore, "{db}");
        }
        // Not mail: the calendar, the sentinel, the log, an element inside a
        // message, a message with no folder, another client's folder.
        for no in [
            format!("{BASE}/Calendars/DBStore/WLCalendarStore.edb"),
            format!("{BASE}/Sentinel/WLMailSearchSentinel.eml"),
            format!("{BASE}/WindowsLiveMail.log"),
            format!("{BASE}/Gmail (alic 48a/Inbox/x.eml/000001 Re: a/photo.jpg"),
            format!("{BASE}/Gmail (alic 48a/x.eml"),
            "/Users/a/Documents/Windows Live Mail/Inbox/x.eml".to_string(),
            "/Users/a/Windows Live Mail/Inbox/x.eml".to_string(),
        ] {
            assert!(at(&no).is_none(), "{no}");
        }
    }
}
