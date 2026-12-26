//! Windows Credential Manager (`AppData\{Local,Roaming}\Microsoft\Credentials\
//! <32 hex digits>`, and the same folder of the service profiles): the
//! passwords Windows and its programs keep for a user -- a network share, a
//! remote desktop server, Outlook, Teams, a mapped drive, a saved web sign-in.
//! One file is one entry: a small header and a DPAPI blob that holds the
//! target, the user name, the secret and the date it was written.
//!
//! The blob is **decrypted** whenever its master key opens: the user's own
//! (`Roaming\Microsoft\Protect\<SID>`) with the Windows password in the case's
//! secrets (the empty one tried too), a service profile's with the machine's
//! `DPAPI_SYSTEM` secret, as for the Wi-Fi keys. Otherwise the row says which
//! master key it waits for. The layout of the decrypted record is the one
//! `impacket` and `dpapick` document, checked on the files of a real Windows 11.

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::crypto::dpapi::Blob;
use crate::util::Cursor;

/// A credential file is some kilobytes; this much is read at most.
const MAX_BYTES: u64 = 1 << 20;
/// Characters of a secret kept.
const MAX_SECRET: usize = 1_000;
/// A string of the record is shorter than this.
const MAX_FIELD: usize = 1 << 16;

/// Whether `lower` (a lower-case path) is a credential file.
pub(super) fn is_file(lower: &str) -> bool {
    let Some((dir, name)) = lower.rsplit_once('/') else {
        return false;
    };
    dir.ends_with("/microsoft/credentials")
        && name.len() == 32
        && name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The blob of a credential file: `version, size, unknown`, then `size` bytes.
fn blob_of(file: &[u8]) -> Option<&[u8]> {
    let size = usize::try_from(u32::from_le_bytes(file.get(4..8)?.try_into().ok()?)).ok()?;
    file.get(12..)?.get(..size)
}

#[derive(Debug, PartialEq)]
struct Credential {
    kind: u32,
    persist: u32,
    last_written: i64,
    target: String,
    user: String,
    comment: String,
    secret: Vec<u8>,
}

fn utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string()
}

/// The record a credential blob holds once decrypted.
fn parse_record(b: &[u8]) -> Option<Credential> {
    let mut r = Cursor { b, at: 0 };
    r.u32()?; // flags
    r.u32()?; // size
    r.u32()?; // unknown
    let kind = r.u32()?;
    r.u32()?; // flags
    let last_written = i64::from_le_bytes(r.bytes(8)?.try_into().ok()?);
    r.u32()?; // unknown
    let persist = r.u32()?;
    r.bytes(12)?; // attribute count, unknown
    let target = utf16(r.field(MAX_FIELD)?);
    r.field(MAX_FIELD)?; // alias
    let comment = utf16(r.field(MAX_FIELD)?);
    r.field(MAX_FIELD)?; // unknown data
    let user = utf16(r.field(MAX_FIELD)?);
    let secret = r.field(MAX_FIELD)?.to_vec();
    Some(Credential {
        kind,
        persist,
        last_written,
        target,
        user,
        comment,
        secret,
    })
}

fn kind_name(kind: u32) -> &'static str {
    match kind {
        1 => "generic",
        2 => "domain password",
        3 => "domain certificate",
        4 => "domain visible password",
        5 => "generic certificate",
        6 => "domain extended",
        _ => "unknown",
    }
}

fn persist_name(persist: u32) -> &'static str {
    match persist {
        1 => "session",
        2 => "local machine",
        3 => "enterprise",
        _ => "unknown",
    }
}

/// A secret as text when it is text, else its size. UTF-16 is taken first only
/// when it looks like Latin UTF-16 (half the high bytes are zero): an even-length
/// ASCII password read as UTF-16 would be CJK garbage; text in another script
/// has no zero byte and is tried as UTF-16 after UTF-8 fails.
fn secret_text(s: &[u8]) -> Option<String> {
    if s.is_empty() {
        return None;
    }
    let printable =
        |t: &str| !t.is_empty() && !t.chars().any(|c| c.is_control() || c == '\u{fffd}');
    let even = s.len().is_multiple_of(2);
    let latin16 = even && s.chunks_exact(2).filter(|c| c[1] == 0).count() * 2 >= s.len() / 2;
    let wide = || Some(utf16(s)).filter(|t| even && printable(t));
    let narrow = || {
        std::str::from_utf8(s)
            .ok()
            .map(|t| t.trim_end_matches('\0').to_string())
            .filter(|t| printable(t))
    };
    let text = if latin16 {
        wide().or_else(narrow)
    } else {
        narrow().or_else(wide)
    };
    Some(match text {
        Some(t) => t.chars().take(MAX_SECRET).collect(),
        None => format!("(binary, {} bytes)", s.len()),
    })
}

/// The master key `guid` that protects the file: the machine's for a service
/// profile, the owner's -- opened with the case's passwords -- under `Users`.
pub(super) fn master_key(input: &Input, guid: &str) -> Option<Vec<u8>> {
    let path = input.path.replace('\\', "/");
    let lower = path.to_lowercase();
    if lower.contains("/users/") || lower.contains("/documents and settings/") {
        super::browsers::chromium_unlock_master_key(input, &path, guid)
    } else {
        super::wlan::system_master_key(input, guid)
    }
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_BYTES))
        .map_err(|e| e.to_string())?;
    let Some(blob) = blob_of(&bytes).and_then(Blob::parse) else {
        return Ok(Vec::new());
    };
    let mut a = NewArtifact {
        kind: "credential_manager".into(),
        ..Default::default()
    };
    a.data
        .insert("master_key".into(), blob.master_key.clone().into());
    let record = master_key(input, &blob.master_key)
        .and_then(|key| blob.decrypt(&key, None))
        .and_then(|plain| parse_record(&plain));
    match record {
        Some(c) => {
            a.title = Some(c.target.clone()).filter(|t| !t.is_empty());
            let mut put = |k: &str, v: String| {
                if !v.is_empty() {
                    a.data.insert(k.into(), v.into());
                }
            };
            put("target", c.target);
            put("username", c.user);
            put("comment", c.comment);
            put("credential_type", kind_name(c.kind).to_string());
            put("persistence", persist_name(c.persist).to_string());
            put("secret", secret_text(&c.secret).unwrap_or_default());
            if let Some(t) = crate::mail::windows_mail::filetime(c.last_written) {
                a.data.insert("credential_written".into(), t.clone().into());
                a.occurred = Some(t);
            }
        }
        None => {
            a.data.insert(
                "secret".into(),
                "(encrypted: the Windows password is not in the case's secrets)".into(),
            );
        }
    }
    Ok(vec![a])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn field(out: &mut Vec<u8>, b: &[u8]) {
        out.extend((b.len() as u32).to_le_bytes());
        out.extend(b);
    }

    fn record(target: &str, user: &str, secret: &[u8]) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend([0u8; 4]); // flags
        r.extend(0u32.to_le_bytes()); // size
        r.extend([0u8; 4]);
        r.extend(2u32.to_le_bytes()); // type
        r.extend([0u8; 4]);
        r.extend(132_223_104_000_000_000i64.to_le_bytes()); // 2020-01-01
        r.extend([0u8; 4]);
        r.extend(2u32.to_le_bytes()); // persist
        r.extend([0u8; 12]);
        field(&mut r, &wide(target));
        field(&mut r, b"");
        field(&mut r, &wide("note"));
        field(&mut r, b"");
        field(&mut r, &wide(user));
        field(&mut r, secret);
        r
    }

    #[test]
    fn a_record_gives_its_target_user_and_secret() {
        let c = parse_record(&record("Domain:target=srv", "DOM\\alice", &wide("pw2026"))).unwrap();
        assert_eq!(c.target, "Domain:target=srv");
        assert_eq!(c.user, "DOM\\alice");
        assert_eq!(c.comment, "note");
        assert_eq!(kind_name(c.kind), "domain password");
        assert_eq!(persist_name(c.persist), "local machine");
        assert_eq!(
            crate::mail::windows_mail::filetime(c.last_written).as_deref(),
            Some("2020-01-01 00:00:00")
        );
        assert_eq!(secret_text(&c.secret).as_deref(), Some("pw2026"));
    }

    #[test]
    fn a_secret_is_text_or_a_size() {
        assert_eq!(secret_text(b"plain").as_deref(), Some("plain"));
        // An even-length ASCII password stays itself (not four CJK characters);
        // UTF-16 of a Latin or a Cyrillic password is read as such.
        assert_eq!(secret_text(b"pass1234").as_deref(), Some("pass1234"));
        let wide = |t: &str| {
            t.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
        };
        assert_eq!(secret_text(&wide("pw2026")).as_deref(), Some("pw2026"));
        assert_eq!(secret_text(&wide("Привет")).as_deref(), Some("Привет"));
        assert_eq!(
            secret_text(&[0xff, 0x00, 0x80, 0x01, 0x02]).as_deref(),
            Some("(binary, 5 bytes)")
        );
        assert!(secret_text(b"").is_none());
    }

    #[test]
    fn credential_files_are_told_by_their_folder_and_name() {
        assert!(is_file(
            "/users/a/appdata/local/microsoft/credentials/dfbe70a7e5cc19a398ebf1b96859ce5d"
        ));
        assert!(!is_file(
            "/users/a/appdata/local/microsoft/credentials/policy.vpol"
        ));
        assert!(!is_file(
            "/users/a/appdata/local/microsoft/vault/dfbe70a7e5cc19a398ebf1b96859ce5d"
        ));
    }

    #[test]
    fn damaged_input_never_panics() {
        assert!(blob_of(&[0; 5]).is_none());
        assert!(parse_record(&[]).is_none());
        let good = record("t", "u", b"s");
        for cut in 0..good.len() {
            let _ = parse_record(&good[..cut]);
        }
        let mut huge = good.clone();
        huge[48..52].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_record(&huge).is_none());
    }

    /// `FORENSICS_CRED_DIR`: a credential file of SYSTEM from a real Windows
    /// (`DFBE70A7E5CC19A398EBF1B96859CE5D`), its `SYSTEM` and `SECURITY` hives and
    /// the `Protect\S-1-5-18` folder.
    #[test]
    #[ignore]
    fn real_system_credential_file() {
        use crate::datasource::memory::BytesSource;
        let Ok(dir) = std::env::var("FORENSICS_CRED_DIR") else {
            return;
        };
        let sibling = |n: &str| -> Option<std::sync::Arc<dyn crate::datasource::DataSource>> {
            let rel = n
                .strip_prefix("/Windows/System32/config/")
                .map(String::from)
                .or_else(|| {
                    n.strip_prefix("/Windows/System32/Microsoft/")
                        .map(String::from)
                })?;
            let bytes = std::fs::read(format!("{dir}/{rel}")).ok()?;
            Some(std::sync::Arc::new(BytesSource::new(bytes)))
        };
        let bytes = std::fs::read(format!("{dir}/DFBE70A7E5CC19A398EBF1B96859CE5D")).unwrap();
        let input = Input {
            path: "/Windows/System32/config/systemprofile/AppData/Local/Microsoft/Credentials/DFBE70A7E5CC19A398EBF1B96859CE5D",
            source: std::sync::Arc::new(BytesSource::new(bytes)),
            sibling: &sibling,
        };
        for r in read(&input).unwrap() {
            eprintln!("{:?} {:?}", r.title, r.data);
        }
    }
}
