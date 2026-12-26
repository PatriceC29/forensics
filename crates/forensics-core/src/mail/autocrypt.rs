//! Autocrypt (<https://autocrypt.org>): a mail client puts its owner's OpenPGP
//! public key in the `Autocrypt` header of what it sends --
//! `Autocrypt: addr=ann@x.org; prefer-encrypt=mutual; keydata=<base64>` --
//! and keeps the keys it saw in the headers it received. The headers of a
//! mailbox are therefore a record of **which key each correspondent used and
//! when**, even when the keyrings of the profile never held it; and a signed
//! message's own key is what checks its signature when no keyring has it.
//!
//! [`Collector`] gathers, for a mailbox, each correspondent's keys with the
//! first and last message that carried them. Only a header whose `addr` is
//! the sender's own counts (the specification says so: a relayed header is
//! not the sender's key). Nothing is fetched: the key is what the message holds.

use std::collections::HashMap;

use base64::Engine;
use serde_json::{json, Value};

use crate::case::windows_artifacts::NewArtifact;

use super::pgp;

/// The artefact kind of a mailbox's Autocrypt keys.
pub const KIND: &str = "thunderbird.autocrypt";

/// A header value read at most this long (a key is a few KB).
const MAX_HEADER: usize = 64 * 1024;
/// Distinct keys kept per mailbox at most.
const MAX_KEYS: usize = 100_000;

/// What an `Autocrypt` header says.
#[derive(Debug, Clone, PartialEq)]
pub struct Header {
    pub addr: String,
    pub prefer_encrypt: Option<String>,
    /// The binary public key.
    pub keydata: Vec<u8>,
}

/// The values (unfolded) of every header `name` of the message `head`, in order.
pub fn header_values(head: &[u8], name: &str) -> Vec<String> {
    let end = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| head.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(head.len());
    let mut found: Vec<Vec<u8>> = Vec::new();
    let mut reading = false;
    for line in head[..end].split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if reading && matches!(line.first(), Some(b' ' | b'\t')) {
            // A continuation of the header being read.
            if let Some(v) = found.last_mut().filter(|v| v.len() < MAX_HEADER) {
                v.extend_from_slice(line);
            }
            continue;
        }
        reading = false;
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        if line[..colon].eq_ignore_ascii_case(name.as_bytes()) {
            found.push(line[colon + 1..].to_vec());
            reading = true;
        }
    }
    found
        .into_iter()
        .map(|v| String::from_utf8_lossy(&v).into_owned())
        .collect()
}

/// The value of the `Autocrypt` header of the message `head` (unfolded), not
/// `Autocrypt-Gossip` nor `Autocrypt-Setup-Message`: the first one.
pub fn header_value(head: &[u8]) -> Option<String> {
    header_values(head, "autocrypt").into_iter().next()
}

/// The values of the `Autocrypt-Gossip` headers of `head`: the keys of the
/// message's other recipients, as the sender knew them. They are written in the
/// encrypted part, so `head` is that of a message once decrypted.
pub fn gossip_values(head: &[u8]) -> Vec<String> {
    header_values(head, "autocrypt-gossip")
}

/// Whether `head` is that of an Autocrypt Setup Message: a backup of the
/// owner's secret key, sent to themselves, encrypted with a 36-digit code.
pub fn is_setup_message(head: &[u8]) -> bool {
    header_values(head, "autocrypt-setup-message")
        .iter()
        .any(|v| v.trim().eq_ignore_ascii_case("v1"))
}

/// The fields of an `Autocrypt` header value.
pub fn parse(value: &str) -> Option<Header> {
    let (mut addr, mut prefer, mut keydata) = (None, None, None);
    for field in value.split(';') {
        let Some((k, v)) = field.split_once('=') else {
            continue;
        };
        let v: String = v.split_whitespace().collect();
        match k.trim().to_ascii_lowercase().as_str() {
            "addr" => addr = Some(v),
            "prefer-encrypt" => prefer = Some(v),
            "keydata" => keydata = Some(v),
            _ => {}
        }
    }
    // Padded or not, as clients write it.
    let keydata = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(keydata?.trim_end_matches('='))
        .ok()?;
    Some(Header {
        addr: addr?,
        prefer_encrypt: prefer,
        keydata,
    })
}

/// The keys the message `raw` carries in its `Autocrypt` header, when the
/// header is the sender's own (`from`).
pub fn keys_of(raw: &[u8], from: &str) -> Vec<Vec<u8>> {
    header_value(&raw[..raw.len().min(1 << 20)])
        .and_then(|v| parse(&v))
        .filter(|h| h.addr.eq_ignore_ascii_case(from.trim()))
        .map(|h| vec![h.keydata])
        .unwrap_or_default()
}

/// The key of the `Autocrypt` header of the message `raw` -- the sender's own,
/// by its `From` -- when it has one: what checks a signature inside it.
pub fn keys_of_sender(raw: &[u8]) -> Vec<Vec<u8>> {
    let head = &raw[..raw.len().min(1 << 20)];
    if header_value(head).is_none() {
        return Vec::new();
    }
    let from = super::message::summarize_head(&head[..head.len().min(64 * 1024)]).from_addr;
    keys_of(raw, &from)
}

#[derive(Debug, Default)]
struct Seen {
    prefer: Option<String>,
    first: Option<String>,
    last: Option<String>,
    messages: u64,
}

impl Seen {
    /// One more message that carried it, sent on `date`.
    fn note(&mut self, prefer: Option<String>, date: Option<&str>) {
        self.messages += 1;
        self.prefer = prefer.or(self.prefer.take());
        if let Some(d) = date {
            if self.first.as_deref().is_none_or(|f| d < f) {
                self.first = Some(d.to_string());
            }
            if self.last.as_deref().is_none_or(|l| d > l) {
                self.last = Some(d.to_string());
            }
        }
    }
}

/// The keys of a mailbox's headers, by correspondent and key.
#[derive(Default)]
pub struct Collector {
    /// Key bytes already read: `None` for bytes that are no key.
    blobs: HashMap<Vec<u8>, Option<pgp::PublicDetail>>,
    /// By address, fingerprint (empty for a setup message) and where it came
    /// from: [`SENDER`], [`GOSSIP`] or [`SETUP`].
    seen: HashMap<(String, String, &'static str), (Option<pgp::PublicDetail>, Seen)>,
}

/// The sender's own key, from the `Autocrypt` header.
pub const SENDER: &str = "sender";
/// A recipient's key as the sender knew it, from an `Autocrypt-Gossip` header.
pub const GOSSIP: &str = "gossip";
/// A backup of the sender's secret key (an Autocrypt Setup Message).
pub const SETUP: &str = "setup message";

impl Collector {
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Takes the `Autocrypt` header `value` of a message sent by `from` on
    /// `date` (`YYYY-MM-DD HH:MM:SS`, when it has one).
    pub fn add(&mut self, value: &str, from: &str, date: Option<&str>) {
        let Some(h) = parse(value) else { return };
        if !h.addr.eq_ignore_ascii_case(from.trim()) {
            return;
        }
        self.add_key(h, SENDER, date);
    }

    /// Takes an `Autocrypt-Gossip` header `value` of a message sent on `date`:
    /// its address is a recipient's, not the sender's.
    pub fn add_gossip(&mut self, value: &str, date: Option<&str>) {
        if let Some(h) = parse(value) {
            self.add_key(h, GOSSIP, date);
        }
    }

    /// Takes an Autocrypt Setup Message sent by `from` on `date`: no key to
    /// read (it is encrypted), but a backup of a secret key exists.
    pub fn add_setup(&mut self, from: &str, date: Option<&str>) {
        let key = (from.trim().to_ascii_lowercase(), String::new(), SETUP);
        if self.seen.len() >= MAX_KEYS && !self.seen.contains_key(&key) {
            return;
        }
        let (_, seen) = self
            .seen
            .entry(key)
            .or_insert_with(|| (None, Seen::default()));
        seen.note(None, date);
    }

    fn add_key(&mut self, h: Header, source: &'static str, date: Option<&str>) {
        if h.keydata.len() > MAX_HEADER {
            return;
        }
        let detail = match self.blobs.get(&h.keydata) {
            Some(d) => d.clone(),
            None => {
                if self.blobs.len() >= MAX_KEYS {
                    return;
                }
                let d = pgp::public_details(&h.keydata, "Autocrypt")
                    .into_iter()
                    .next();
                self.blobs.insert(h.keydata.clone(), d.clone());
                d
            }
        };
        let Some(detail) = detail else { return };
        let key = (
            h.addr.to_ascii_lowercase(),
            detail.info.fingerprint.clone(),
            source,
        );
        if self.seen.len() >= MAX_KEYS && !self.seen.contains_key(&key) {
            return;
        }
        let (_, seen) = self
            .seen
            .entry(key)
            .or_insert_with(|| (Some(detail), Seen::default()));
        seen.note(h.prefer_encrypt, date);
    }

    /// The keys as artefacts, in the order of the correspondents.
    pub fn artifacts(self, account: &str, folder: &str) -> Vec<NewArtifact> {
        let mut rows: Vec<_> = self.seen.into_iter().collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.into_iter()
            .map(|((addr, fingerprint, source), (detail, s))| {
                let mut a = NewArtifact {
                    kind: KIND.into(),
                    title: Some(addr.clone()),
                    occurred: s.last.clone(),
                    origin_locator: Some(
                        format!("{source} {addr} {fingerprint}")
                            .trim_end()
                            .to_string(),
                    ),
                    ..Default::default()
                };
                let d = &mut a.data;
                let mut put = |k: &str, v: Option<String>| {
                    if let Some(v) = v.filter(|v| !v.is_empty()) {
                        d.insert(k.into(), Value::String(v));
                    }
                };
                put("address", Some(addr));
                put("key_source", Some(source.to_string()));
                put("fingerprint", Some(fingerprint));
                put("prefer_encrypt", s.prefer);
                put("first_seen", s.first);
                put("last_seen", s.last);
                put("account", Some(account.to_string()));
                put("folder", Some(folder.to_string()));
                if let Some(k) = &detail {
                    put("algorithm", Some(k.algorithm.clone()));
                    put("created", k.created.clone());
                }
                d.insert("messages".into(), json!(s.messages));
                if let Some(k) = detail {
                    d.insert("key_ids".into(), json!(k.info.key_ids));
                    d.insert("user_ids".into(), json!(k.info.user_ids));
                }
                a
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    fn header(addr: &str, key: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(key);
        // Folded the way clients write it: 76 columns, a tab or spaces.
        let folded: Vec<&str> = b64
            .as_bytes()
            .chunks(76)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "addr={addr}; prefer-encrypt=mutual; keydata=\n {}",
            folded.join("\n ")
        )
    }

    fn key() -> Vec<u8> {
        use std::io::Read;
        let mut bin = Vec::new();
        ::pgp::armor::Dearmor::new(std::io::Cursor::new(
            include_bytes!("../../testdata/pgp/test.pub.asc").as_slice(),
        ))
        .read_to_end(&mut bin)
        .unwrap();
        bin
    }

    #[test]
    fn a_folded_header_is_read_with_its_key() {
        let raw = format!(
            "From: Ann <ann@x.org>\r\nAutocrypt: {}\r\nSubject: s\r\n\r\nbody",
            header("ann@x.org", &key()).replace('\n', "\r\n")
        );
        let value = header_value(raw.as_bytes()).unwrap();
        let h = parse(&value).unwrap();
        assert_eq!(
            (h.addr.as_str(), h.prefer_encrypt.as_deref()),
            ("ann@x.org", Some("mutual"))
        );
        assert_eq!(h.keydata, key());
        assert_eq!(keys_of(raw.as_bytes(), "Ann@X.org").len(), 1);
        // Not the sender's address: not the sender's key.
        assert!(keys_of(raw.as_bytes(), "bob@x.org").is_empty());
        // Gossip and setup messages are not it.
        assert!(header_value(b"Autocrypt-Gossip: addr=a@x.org; keydata=AAAA\r\n\r\n").is_none());
        assert!(header_value(b"Subject: s\r\n\r\nAutocrypt: addr=a@x.org").is_none());
    }

    #[test]
    fn a_mailbox_gives_each_correspondents_key_with_when_it_was_seen() {
        let h = header("ann@x.org", &key());
        let mut c = Collector::default();
        c.add(&h, "ann@x.org", Some("2026-03-02 10:00:00"));
        c.add(&h, "Ann@x.org", Some("2026-01-05 08:00:00"));
        c.add(&h, "ann@x.org", Some("2026-05-09 18:30:00"));
        c.add(&h, "someone@else.org", Some("2026-06-01 00:00:00"));
        c.add("addr=ann@x.org; keydata=AAAA", "ann@x.org", None);
        let rows = c.artifacts("imap.x.org", "INBOX");
        assert_eq!(rows.len(), 1);
        let d = &rows[0].data;
        assert_eq!(d["address"], "ann@x.org");
        assert_eq!(d["fingerprint"], "E5F2B378700E6382F39E9D426A00C15D75C55E92");
        assert_eq!(d["messages"], 3);
        assert_eq!(
            (d["first_seen"].as_str(), d["last_seen"].as_str()),
            (Some("2026-01-05 08:00:00"), Some("2026-05-09 18:30:00"))
        );
        assert_eq!(d["prefer_encrypt"], "mutual");
        assert_eq!(d["user_ids"][0], "Test Key <test@example.org>");
        assert!(d["created"].as_str().unwrap().starts_with("20"));
    }

    #[test]
    fn gossip_and_setup_messages_are_told_from_the_senders_own_key() {
        let h = header("bob@x.org", &key());
        let head = format!(
            "From: ann@x.org\r\nAutocrypt-Gossip: {}\r\nAutocrypt-Gossip: addr=nokey@x.org; keydata=AAAA\r\nSubject: s\r\n\r\n",
            h.replace('\n', "\r\n")
        );
        let values = gossip_values(head.as_bytes());
        assert_eq!(values.len(), 2);
        assert!(header_value(head.as_bytes()).is_none());
        let mut c = Collector::default();
        for v in &values {
            c.add_gossip(v, Some("2026-04-01 12:00:00"));
        }
        // The sender's own header of another address does not count as gossip.
        c.add(&h, "ann@x.org", None);
        c.add_setup("Ann@x.org", Some("2026-02-01 09:00:00"));
        c.add_setup("ann@x.org", Some("2026-03-01 09:00:00"));
        let rows = c.artifacts("a", "f");
        let by_source = |s: &str| rows.iter().find(|r| r.data["key_source"] == s);
        let gossip = by_source(GOSSIP).expect("gossip");
        assert_eq!(gossip.data["address"], "bob@x.org");
        assert!(gossip.data["fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("E5F2"));
        let setup = by_source(SETUP).expect("setup");
        assert_eq!(setup.data["address"], "ann@x.org");
        assert_eq!(setup.data["messages"], 2);
        assert!(!setup.data.contains_key("fingerprint"));
        assert_eq!(rows.len(), 2);
        assert!(is_setup_message(b"Autocrypt-Setup-Message: v1\r\n\r\n"));
        assert!(!is_setup_message(b"Subject: s\r\n\r\n"));
    }

    #[test]
    fn damaged_headers_never_panic() {
        let h = header("ann@x.org", &key());
        for cut in 0..h.len() {
            let _ = parse(&h[..cut]);
            let mut c = Collector::default();
            c.add(&h[..cut], "ann@x.org", None);
        }
        let _ = header_value(b"");
        let _ = header_value(&vec![b'A'; 100_000]);
    }

    /// `FORENSICS_MBOX=<an mbox file>`: the keys a real mailbox's headers carry.
    #[test]
    #[ignore]
    fn real_mailbox_keys() {
        use crate::datasource::DataSource;
        let Ok(path) = std::env::var("FORENSICS_MBOX") else {
            return;
        };
        let src = crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path))
            .unwrap();
        let started = std::time::Instant::now();
        let mut entries = Vec::new();
        crate::mail::mbox::scan(&src, &mut |e| {
            entries.push(e);
            true
        });
        let mut c = Collector::default();
        let mut with_header = 0;
        for e in &entries {
            let head = src
                .read_range(e.body..e.body + (e.len().min(64 * 1024)))
                .unwrap_or_default();
            if let Some(v) = header_value(&head) {
                with_header += 1;
                let s = crate::mail::message::summarize_head(&head);
                c.add(&v, &s.from_addr, s.date.as_deref());
            }
        }
        let rows = c.artifacts("acct", "folder");
        println!(
            "{} messages, {with_header} with an Autocrypt header, {} keys in {:?}",
            entries.len(),
            rows.len(),
            started.elapsed()
        );
        for a in rows.iter().take(6) {
            println!("   {:?}", a.data);
        }
    }
}
