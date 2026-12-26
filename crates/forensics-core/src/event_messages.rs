//! The text of an event (what Event Viewer shows under "General"), from the
//! files of the volume the log was found in -- never from the machine
//! running this application.
//!
//! - **A manifest's provider** (Vista and later: `Provider@Guid`) is
//!   registered in SOFTWARE's `WINEVT\Publishers\{guid}`: its
//!   `ResourceFileName` holds the manifest (`WEVT_TEMPLATE` resource, a
//!   `CRIM` block), which gives each event (identifier, version) a message
//!   number; its `MessageFileName` holds the texts (`MESSAGETABLE`).
//! - **A classic source** is registered in SYSTEM's
//!   `Services\EventLog\<log>\<source>`: `EventMessageFile` (a list), the
//!   message number being the whole event identifier (`qualifiers << 16 | id`).
//! - The texts are in the DLL, or -- since Vista -- in its translation
//!   beside it (`<folder>\<language>\<name>.mui`), in the languages of the
//!   system's interface (`Control\MUI\UILanguages`), then `en-US`.
//! - A text is a `FormatMessage` pattern: `%1`... the event's values in
//!   order, `%n` a new line, `%t` a tab, `%%` a percent; a value `%%1234` is
//!   a parameter, taken from the provider's parameter file (`msobjs.dll` for
//!   Security).
//!
//! The manifest's layout: Joachim Metz's *Windows Event manifest binary
//! format* (libfwevt documentation; described, not copied).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use crate::datasource::DataSource;
use crate::filesystem::archive::{le16, le32};
use crate::pe::{Id, Resources, RT_MESSAGETABLE};
use crate::registry::Hive;

/// Opens a file of the volume by its path (`/Windows/System32/...`).
pub type Open<'a> = dyn Fn(&str) -> Option<Arc<dyn DataSource>> + 'a;

const SYSTEM_HIVE: &str = "/Windows/System32/config/SYSTEM";
const SOFTWARE_HIVE: &str = "/Windows/System32/config/SOFTWARE";
/// Message files a source names at most.
const MAX_FILES: usize = 16;
/// Events of a manifest read at most.
const MAX_EVENTS: usize = 200_000;
/// A message, formatted, is cut beyond this.
const MAX_MESSAGE: usize = 64 * 1024;

#[derive(Debug, Default, Clone)]
struct Publisher {
    message: Option<String>,
    resource: Option<String>,
    parameter: Option<String>,
}

#[derive(Debug, Default, Clone)]
struct Source {
    messages: Vec<String>,
    parameters: Vec<String>,
    guid: Option<String>,
}

/// What one message file gave: its texts, and the manifests it holds by
/// provider (`(event id, version)` -> message number).
#[derive(Default)]
struct Loaded {
    texts: HashMap<u32, String>,
    manifests: HashMap<String, HashMap<(u16, u8), u32>>,
}

/// The [`Messages`] of one volume, loaded by the first log that needs them
/// (the treatment keeps one a volume, shared by its workers).
#[derive(Default)]
pub struct MessageCache(std::sync::OnceLock<Messages>);

impl MessageCache {
    pub fn get(&self, open: &Open) -> &Messages {
        self.0.get_or_init(|| Messages::load(open))
    }
}

impl std::fmt::Debug for MessageCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MessageCache")
    }
}

/// The message files of one volume, read as they are asked for.
#[derive(Default)]
pub struct Messages {
    /// `{guid}` (lower case) -> its files.
    publishers: HashMap<String, Publisher>,
    /// `(log, source)` (lower case) -> its files; and by source alone.
    sources: HashMap<(String, String), Source>,
    by_source: HashMap<String, Source>,
    /// `%SystemRoot%`... (lower case, no `%`) -> a path of the volume.
    vars: HashMap<String, String>,
    languages: Vec<String>,
    files: Mutex<HashMap<String, Arc<Loaded>>>,
}

/// `{e249db2e-...}` from the 16 bytes of a GUID.
fn guid(b: &[u8]) -> Option<String> {
    let b: &[u8; 16] = b.get(..16)?.try_into().ok()?;
    Some(format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

fn hive(open: &Open, path: &str) -> Option<Hive> {
    let src = open(path)?;
    let logs: Vec<Arc<dyn DataSource>> = [".LOG1", ".LOG2", ".LOG"]
        .iter()
        .filter_map(|ext| open(&format!("{path}{ext}")))
        .collect();
    let refs: Vec<&dyn DataSource> = logs.iter().map(|l| l.as_ref()).collect();
    Hive::open_with_logs(src.as_ref(), &refs).ok()
}

fn text_value(h: &Hive, key: &crate::registry::Key, name: &str) -> Option<String> {
    h.value(key, name)
        .and_then(|v| v.as_string())
        .filter(|s| !s.trim().is_empty())
}

/// A message table resource: blocks of numbers, each number's text.
pub(crate) fn message_table(b: &[u8], out: &mut HashMap<u32, String>) {
    let Some(blocks) = le32(b, 0) else { return };
    for i in 0..(blocks as usize).min(b.len() / 12) {
        let at = 4 + i * 12;
        let (Some(low), Some(high), Some(mut off)) = (
            le32(b, at),
            le32(b, at + 4),
            le32(b, at + 8).map(|o| o as usize),
        ) else {
            return;
        };
        if high < low || high - low > 1_000_000 {
            continue;
        }
        for id in low..=high {
            let (Some(len), Some(flags)) = (le16(b, off), le16(b, off + 2)) else {
                break;
            };
            let len = len as usize;
            if len < 4 {
                break;
            }
            let Some(raw) = b.get(off + 4..off + len) else {
                break;
            };
            let text = if flags & 1 != 0 {
                String::from_utf16_lossy(
                    &raw.chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect::<Vec<_>>(),
                )
            } else {
                raw.iter().map(|&c| c as char).collect()
            };
            out.entry(id)
                .or_insert_with(|| text.trim_end_matches('\0').to_string());
            off += len;
        }
    }
}

/// A `WEVT_TEMPLATE` resource (`CRIM`): each provider's events, `(id,
/// version)` -> message number (none for an event without text).
pub(crate) fn manifest(b: &[u8]) -> HashMap<String, HashMap<(u16, u8), u32>> {
    let mut out = HashMap::new();
    if b.get(..4) != Some(b"CRIM") {
        return out;
    }
    let providers = le32(b, 12).unwrap_or(0) as usize;
    for p in 0..providers.min(b.len() / 20) {
        let at = 16 + p * 20;
        let (Some(id), Some(off)) = (b.get(at..at + 16).and_then(guid), le32(b, at + 16)) else {
            break;
        };
        let off = off as usize;
        if b.get(off..off + 4) != Some(b"WEVT") {
            continue;
        }
        let descriptors = le32(b, off + 12).unwrap_or(0) as usize;
        let mut events = HashMap::new();
        for d in 0..descriptors.min(64) {
            let Some(el) = le32(b, off + 20 + d * 8).map(|o| o as usize) else {
                break;
            };
            if b.get(el..el + 4) != Some(b"EVNT") {
                continue;
            }
            let n = le32(b, el + 8).unwrap_or(0) as usize;
            for e in 0..n.min(MAX_EVENTS) {
                let at = el + 16 + e * 48;
                let (Some(id), Some(&version), Some(message)) =
                    (le16(b, at), b.get(at + 2), le32(b, at + 16))
                else {
                    break;
                };
                if message != 0xFFFF_FFFF {
                    events.insert((id, version), message);
                }
            }
        }
        out.insert(id, events);
    }
    out
}

/// `FormatMessage`'s pattern with `args` (`%1` is `args[0]`).
pub fn format(pattern: &str, args: &[String]) -> String {
    let mut out = String::new();
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        if out.len() > MAX_MESSAGE {
            out.push('…');
            break;
        }
        if c == '\r' {
            continue;
        }
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('0') => break,
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => {}
            Some('b') => out.push(' '),
            Some(d @ '1'..='9') => {
                let mut n = d.to_digit(10).unwrap_or(0) as usize;
                if let Some(e) = chars.peek().and_then(|c| c.to_digit(10)) {
                    n = n * 10 + e as usize;
                    chars.next();
                }
                // A printf format (`!s!`, `!08X!`): the value is already text.
                if chars.peek() == Some(&'!') {
                    chars.next();
                    for c in chars.by_ref() {
                        if c == '!' {
                            break;
                        }
                    }
                }
                match args.get(n - 1) {
                    Some(v) => out.push_str(v),
                    None => out.push_str(&format!("%{n}")),
                }
            }
            Some(other) => out.push(other),
            None => out.push('%'),
        }
    }
    out.trim_end().to_string()
}

impl Messages {
    /// The registrations of the volume `open` reads (its SOFTWARE and
    /// SYSTEM hives); empty when it has none.
    pub fn load(open: &Open) -> Messages {
        let mut m = Messages::default();
        m.vars.insert("systemroot".into(), "/Windows".into());
        m.vars.insert("windir".into(), "/Windows".into());
        m.vars.insert("systemdrive".into(), String::new());
        if let Some(h) = hive(open, SOFTWARE_HIVE) {
            if let Some(cv) = h.key("Microsoft\\Windows\\CurrentVersion") {
                for (var, value) in [
                    ("programfiles", "ProgramFilesDir"),
                    ("commonprogramfiles", "CommonFilesDir"),
                    ("programfiles(x86)", "ProgramFilesDir (x86)"),
                ] {
                    if let Some(p) = text_value(&h, &cv, value) {
                        m.vars.insert(var.into(), p);
                    }
                }
            }
            if let Some(publishers) =
                h.key("Microsoft\\Windows\\CurrentVersion\\WINEVT\\Publishers")
            {
                for k in h.subkeys(&publishers) {
                    m.publishers.insert(
                        k.name.to_lowercase(),
                        Publisher {
                            message: text_value(&h, &k, "MessageFileName"),
                            resource: text_value(&h, &k, "ResourceFileName"),
                            parameter: text_value(&h, &k, "ParameterFileName"),
                        },
                    );
                }
            }
        }
        if let Some(h) = hive(open, SYSTEM_HIVE) {
            let ccs = h
                .key("Select")
                .and_then(|k| h.value(&k, "Current"))
                .and_then(|v| v.as_u32())
                .map(|n| format!("ControlSet{n:03}"))
                .filter(|n| h.key(n).is_some())
                .unwrap_or_else(|| "ControlSet001".into());
            if let Some(logs) = h.key(&format!("{ccs}\\Services\\EventLog")) {
                for log in h.subkeys(&logs) {
                    for src in h.subkeys(&log) {
                        let list = |name: &str| -> Vec<String> {
                            text_value(&h, &src, name)
                                .map(|v| {
                                    v.split(';')
                                        .map(|s| s.trim().to_string())
                                        .filter(|s| !s.is_empty())
                                        .take(MAX_FILES)
                                        .collect()
                                })
                                .unwrap_or_default()
                        };
                        let s = Source {
                            messages: list("EventMessageFile"),
                            parameters: list("ParameterMessageFile"),
                            guid: text_value(&h, &src, "ProviderGuid").map(|g| g.to_lowercase()),
                        };
                        let name = src.name.to_lowercase();
                        m.by_source.entry(name.clone()).or_insert_with(|| s.clone());
                        m.sources.insert((log.name.to_lowercase(), name), s);
                    }
                }
            }
            // The system's environment (`%PROCESSOR_ARCHITECTURE%`...).
            if let Some(env) = h.key(&format!("{ccs}\\Control\\Session Manager\\Environment")) {
                for v in h.values(&env) {
                    if let Some(text) = v.as_string().filter(|t| !t.contains('%')) {
                        m.vars.entry(v.name.to_lowercase()).or_insert(text);
                    }
                }
            }
            if let Some(ui) = h.key(&format!("{ccs}\\Control\\MUI\\UILanguages")) {
                m.languages = h.subkeys(&ui).into_iter().map(|k| k.name).collect();
            }
        }
        if !m.languages.iter().any(|l| l.eq_ignore_ascii_case("en-US")) {
            m.languages.push("en-US".into());
        }
        m
    }

    /// Whether anything is registered (a Windows volume).
    pub fn is_empty(&self) -> bool {
        self.publishers.is_empty() && self.sources.is_empty()
    }

    /// A registered file name as a path of this volume: `%SystemRoot%`,
    /// `\SystemRoot\`, a drive letter, a bare name (System32).
    fn path(&self, raw: &str) -> String {
        let mut p = raw.trim().trim_matches('"').to_string();
        while let Some(start) = p.find('%') {
            let Some(len) = p[start + 1..].find('%') else {
                break;
            };
            let var = p[start + 1..start + 1 + len].to_lowercase();
            let value = self.vars.get(&var).cloned().unwrap_or_default();
            p.replace_range(start..start + len + 2, &value);
        }
        let lower = p.to_lowercase();
        if let Some(rest) = lower.strip_prefix("\\systemroot\\") {
            p = format!("/Windows/{}", &p[p.len() - rest.len()..]);
        } else if p.as_bytes().get(1) == Some(&b':') {
            p = p[2..].to_string();
        } else if !p.contains(['\\', '/']) {
            p = format!("/Windows/System32/{p}");
        }
        let p = p.replace('\\', "/");
        if p.starts_with('/') {
            p
        } else {
            format!("/{p}")
        }
    }

    /// The texts and manifests of a message file and of its translations.
    fn load_file(&self, open: &Open, raw: &str) -> Arc<Loaded> {
        let path = self.path(raw);
        let key = path.to_lowercase();
        if let Some(l) = self
            .files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
        {
            return l.clone();
        }
        let mut loaded = Loaded::default();
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
        // The translations first: the system's language before the file's own.
        let mut candidates: Vec<String> = self
            .languages
            .iter()
            .map(|l| format!("{dir}/{l}/{name}.mui"))
            .collect();
        candidates.push(path.clone());
        for c in candidates {
            let Some(src) = open(&c) else { continue };
            let Some(res) = Resources::open(src.as_ref()) else {
                continue;
            };
            for r in res.of_type(&Id::Num(RT_MESSAGETABLE)) {
                if let Some(b) = res.data(&r) {
                    message_table(&b, &mut loaded.texts);
                }
            }
            for r in res.of_type(&Id::Name("WEVT_TEMPLATE".into())) {
                if let Some(b) = res.data(&r) {
                    for (g, events) in manifest(&b) {
                        loaded.manifests.entry(g).or_insert(events);
                    }
                }
            }
        }
        let loaded = Arc::new(loaded);
        self.files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, loaded.clone());
        loaded
    }

    /// The text number `id` in the first of `files` that has it.
    fn text(&self, open: &Open, files: &[String], id: u32) -> Option<String> {
        files
            .iter()
            .find_map(|f| self.load_file(open, f).texts.get(&id).cloned())
    }

    /// `%%1234` in a value: the parameter's text.
    fn parameters(&self, open: &Open, files: &[String], value: &str) -> String {
        if files.is_empty() || !value.contains("%%") {
            return value.to_string();
        }
        let mut out = String::new();
        let mut rest = value;
        while let Some(at) = rest.find("%%") {
            out.push_str(&rest[..at]);
            let digits: String = rest[at + 2..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            match digits
                .parse::<u32>()
                .ok()
                .and_then(|n| self.text(open, files, n))
            {
                Some(t) => out.push_str(t.trim_end()),
                None => out.push_str(&rest[at..at + 2 + digits.len()]),
            }
            rest = &rest[at + 2 + digits.len()..];
        }
        out.push_str(rest);
        out
    }

    /// The text of an event of a `.evtx` log, or `None` when its provider or
    /// its message is not on the volume.
    pub fn evtx(&self, open: &Open, ev: &crate::evtx::Event) -> Option<String> {
        let values: Vec<&str> = ev.data.iter().map(|(_, v)| v.as_str()).collect();
        // A classic source may name its manifest's provider (`ProviderGuid`).
        let mut g = ev.provider_guid.to_lowercase();
        if g.is_empty() {
            let source = ev.provider.to_lowercase();
            g = self
                .sources
                .get(&(ev.channel.to_lowercase(), source.clone()))
                .or_else(|| self.by_source.get(&source))
                .and_then(|s| s.guid.clone())
                .unwrap_or_default();
        }
        let id = ev.qualifiers.unwrap_or(0) << 16 | (ev.event_id & 0xFFFF);
        if let Some(p) = (!g.is_empty()).then(|| self.publishers.get(&g)).flatten() {
            let files: Vec<String> = p.message.iter().chain(p.resource.iter()).cloned().collect();
            let params: Vec<String> = p.parameter.iter().cloned().collect();
            let resource = p.resource.as_deref().or(p.message.as_deref())?;
            let loaded = self.load_file(open, resource);
            if let Some(events) = loaded.manifests.get(&g) {
                let version = ev.version.unwrap_or(0) as u8;
                let number = events.get(&(ev.event_id as u16, version)).or_else(|| {
                    // A version the manifest lacks: the event's other versions.
                    (0..=255u8).find_map(|v| events.get(&(ev.event_id as u16, v)))
                })?;
                let pattern = self.text(open, &files, *number)?;
                return Some(self.render(open, &pattern, &values, &params));
            }
            // Registered with a GUID but without a manifest (CAPI2,
            // EventSystem...): a classic event, numbered by its identifier.
            if let Some(pattern) = self.text(open, &files, id) {
                return Some(self.render(open, &pattern, &values, &params));
            }
        }
        let source = self.source(&ev.channel, &ev.provider)?;
        let pattern = self.text(open, &source.messages, id)?;
        Some(self.render(open, &pattern, &values, &source.parameters))
    }

    /// The text of an event of a `.evt` log (Windows XP/2003): its source,
    /// its whole identifier, its strings.
    pub fn evt(
        &self,
        open: &Open,
        log: &str,
        source: &str,
        identifier: u32,
        strings: &[String],
    ) -> Option<String> {
        let s = self.source(log, source)?;
        let pattern = self.text(open, &s.messages, identifier)?;
        let values: Vec<&str> = strings.iter().map(String::as_str).collect();
        Some(self.render(open, &pattern, &values, &s.parameters))
    }

    fn source(&self, log: &str, source: &str) -> Option<&Source> {
        let source = source.to_lowercase();
        self.sources
            .get(&(log.to_lowercase(), source.clone()))
            .or_else(|| self.by_source.get(&source))
            .filter(|s| !s.messages.is_empty())
    }

    fn render(&self, open: &Open, pattern: &str, values: &[&str], params: &[String]) -> String {
        let args: Vec<String> = values
            .iter()
            .map(|v| self.parameters(open, params, v))
            .collect();
        format(pattern, &args)
    }
}

#[cfg(test)]
mod tests;
