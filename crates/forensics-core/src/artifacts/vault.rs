//! Windows Vault (`AppData\Local\Microsoft\Vault\<vault GUID>\*.vcrd` and
//! `ProgramData\Microsoft\Vault`): the older sibling of the Credential Manager,
//! where Internet Explorer and Edge keep their saved web sign-ins and Windows
//! its network and Hello secrets. One `.vcrd` is one entry -- a schema, a date
//! and a few attributes, each encrypted with one of the two AES keys of the
//! folder's `Policy.vpol`, a DPAPI blob under the user's (or the machine's)
//! master key. Attributes are **decrypted** whenever that master key opens.
//!
//! Layouts as `pypykatz` and `dpapick` document them (references, not copied).

use super::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::crypto::dpapi::{aes_cbc_decrypt, guid_text, Blob};
use crate::util::Cursor;

/// A file of the vault is some kilobytes; this much is read at most.
const MAX_BYTES: u64 = 1 << 20;
/// Attributes of one entry, and bytes of a name, at most.
const MAX_ATTRIBUTES: usize = 64;
const MAX_NAME: usize = 1 << 12;
/// Characters of an attribute kept.
const MAX_TEXT: usize = 1_000;

/// Whether `lower` (a lower-case path) is a vault entry.
pub(super) fn is_entry(lower: &str) -> bool {
    lower.ends_with(".vcrd") && lower.contains("/microsoft/vault/")
}

#[derive(Debug)]
struct Attribute {
    iv: Option<Vec<u8>>,
    data: Vec<u8>,
}

/// One attribute: `id`, 12 unknown bytes, then (when there is room) optional
/// padding, a second unknown for ids from 100, and the encrypted data with its IV.
fn parse_attribute(b: &[u8]) -> Option<Attribute> {
    let mut r = Cursor { b, at: 0 };
    let id = r.u32()?;
    r.bytes(12)?;
    let room = b.len().saturating_sub(1);
    if room > 20 {
        if b.get(r.at..r.at + 6) == Some(&[0u8; 6]) {
            r.at += 6;
        }
        if id >= 100 {
            r.u32()?;
        }
    }
    if room <= 25 {
        return None;
    }
    let size = r.len(b.len())?;
    let (iv, data) = if r.u8()? != 0 {
        let iv_len = r.len(64)?;
        let iv = r.bytes(iv_len)?.to_vec();
        let data = r.bytes(size.checked_sub(iv_len + 5)?)?.to_vec();
        (Some(iv), data)
    } else {
        (None, r.bytes(size.checked_sub(1)?)?.to_vec())
    };
    Some(Attribute { iv, data })
}

struct Entry {
    schema: String,
    last_written: i64,
    name: String,
    attributes: Vec<Attribute>,
}

fn parse_entry(b: &[u8]) -> Option<Entry> {
    let mut r = Cursor { b, at: 0 };
    let schema = guid_text(r.bytes(16)?)?;
    r.u32()?;
    let last_written = i64::from_le_bytes(r.bytes(8)?.try_into().ok()?);
    r.bytes(8)?;
    let name_len = r.len(MAX_NAME)?;
    let name_bytes = r.bytes(name_len)?;
    let name = String::from_utf16_lossy(
        &name_bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    )
    .trim_end_matches('\0')
    .to_string();
    let maps_len = r.len(12 * MAX_ATTRIBUTES)?;
    let maps = r.bytes(maps_len)?;
    let offsets: Vec<usize> = maps
        .chunks_exact(12)
        .map(|m| usize::try_from(u32::from_le_bytes([m[4], m[5], m[6], m[7]])).ok())
        .collect::<Option<_>>()?;
    let mut attributes = Vec::new();
    for (i, &start) in offsets.iter().enumerate() {
        let end = offsets.get(i + 1).copied().unwrap_or(b.len());
        if let Some(a) = b.get(start..end).and_then(parse_attribute) {
            attributes.push(a);
        }
    }
    Some(Entry {
        schema,
        last_written,
        name,
        attributes,
    })
}

/// The AES keys of a `Policy.vpol`, once its blob is decrypted: two
/// `size, version, unknown` records, each a key blob (`KDBM`: magic, version,
/// length, key) or the bare key (`KSSM`).
fn parse_keys(plain: &[u8]) -> Vec<Vec<u8>> {
    let mut r = Cursor { b: plain, at: 0 };
    let mut keys = Vec::new();
    for _ in 0..2 {
        let Some(size) = r.len(1 << 12) else { break };
        let Some(body) = r.bytes(size) else { break };
        let Some(body) = body.get(8..) else { break };
        let key = if size == 0x24 || size == 0x34 {
            let mut k = Cursor { b: body, at: 0 };
            (|| {
                k.bytes(8)?;
                let n = k.len(64)?;
                k.bytes(n).map(<[u8]>::to_vec)
            })()
        } else {
            Some(body.to_vec())
        };
        keys.extend(key.filter(|k| matches!(k.len(), 16 | 32)));
    }
    keys
}

/// The two keys of a `Policy.vpol`, given how to open a master key by GUID.
fn policy_keys(bytes: &[u8], master_key: &dyn Fn(&str) -> Option<Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    let mut r = Cursor { b: bytes, at: 0 };
    r.u32()?;
    r.bytes(16)?;
    let desc = r.len(MAX_NAME)?;
    r.bytes(desc)?;
    r.bytes(12)?;
    r.u32()?;
    r.bytes(32)?; // two GUIDs
    let key_size = r.len(1 << 16)?;
    let blob = Blob::parse(r.bytes(key_size)?)?;
    let master = master_key(&blob.master_key)?;
    let plain = blob.decrypt(&master, None)?;
    let keys = parse_keys(&plain);
    (!keys.is_empty()).then_some(keys)
}

/// The elements of a decrypted item: `version (1), count, unknown`, then per
/// element its schema id, its length and its bytes (a string, UTF-16). `None`
/// when the bytes are not an item -- the other key's output, or a binary id.
fn parse_item(clear: &[u8]) -> Option<Vec<(u32, String)>> {
    let mut r = Cursor { b: clear, at: 0 };
    if r.u32()? != 1 {
        return None;
    }
    let count = r.len(MAX_ATTRIBUTES)?;
    r.u32()?;
    let mut out = Vec::new();
    for _ in 0..count {
        let id = r.u32()?;
        let n = r.len(MAX_NAME * 4)?;
        let data = r.bytes(n)?;
        out.push((id, text_of(data)));
    }
    Some(out)
}

/// An element as text when it is UTF-16 text, else its size.
fn text_of(b: &[u8]) -> String {
    let wide = String::from_utf16_lossy(
        &b.chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    );
    let wide = wide.trim_end_matches('\0');
    if b.len().is_multiple_of(2)
        && !wide.is_empty()
        && !wide.chars().any(|c| c.is_control() || c == '\u{fffd}')
    {
        wide.chars().take(MAX_TEXT).collect()
    } else {
        format!("(binary, {} bytes)", b.len())
    }
}

/// The item an entry holds: the first attribute that decrypts, under one of the
/// two keys, into a well-formed item.
fn entry_item(entry: &Entry, keys: &[Vec<u8>]) -> Option<Vec<(u32, String)>> {
    entry.attributes.iter().find_map(|at| {
        let iv = at.iv.clone().unwrap_or_else(|| vec![0; 16]);
        keys.iter()
            .filter_map(|k| aes_cbc_decrypt(k, &iv, &at.data))
            .find_map(|clear| parse_item(&clear))
    })
}

fn schema_name(schema: &str) -> Option<&'static str> {
    Some(match schema {
        "3ccd5499-87a8-4b10-a215-608888dd3b55" => "Windows Web Password Credential",
        "e69d7838-91b5-4fc9-89d5-230d4d4cc2bc" => "Windows Secure Note",
        "3e0e35be-1b77-43e7-b873-aed901b6275b" => "Windows Domain Password Credential",
        "154e23d0-c644-4e6f-8ce6-5069272f999f" => "Windows Domain Certificate Credential",
        "2f1a6504-0641-44cf-8bb5-3612d865f2e5" => "Windows Domain Extended Credential",
        "a8fb7545-9029-4cb4-bc2c-7640bfaa234e" => "ActiveSync Credential",
        _ => return None,
    })
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_BYTES))
        .map_err(|e| e.to_string())?;
    let Some(entry) = parse_entry(&bytes) else {
        return Ok(Vec::new());
    };
    let mut a = NewArtifact {
        kind: "windows_vault".into(),
        ..Default::default()
    };
    a.data.insert("schema".into(), entry.schema.clone().into());
    if let Some(n) = schema_name(&entry.schema) {
        a.data.insert("schema_name".into(), n.into());
    }
    if !entry.name.is_empty() {
        a.data
            .insert("vault_item".into(), entry.name.clone().into());
    }
    if let Some(t) = crate::mail::windows_mail::filetime(entry.last_written) {
        a.data.insert("credential_written".into(), t.clone().into());
        a.occurred = Some(t);
    }
    let keys = (input.sibling)("Policy.vpol")
        .and_then(|f| f.read_range(0..f.len().min(MAX_BYTES)).ok())
        .and_then(|policy| policy_keys(&policy, &|g| super::credentials::master_key(input, g)));
    match keys.as_deref().and_then(|k| entry_item(&entry, k)) {
        Some(item) => {
            // The Web Password schema: 1 resource, 2 identity, 3 authenticator;
            // another schema's elements are listed as `id: value`.
            let known = entry.schema == "3ccd5499-87a8-4b10-a215-608888dd3b55";
            let mut rest = Vec::new();
            for (id, value) in item {
                match (known, id) {
                    (true, 1) => a.data.insert("target".into(), value.into()),
                    (true, 2) => a.data.insert("username".into(), value.into()),
                    (true, 3) => a.data.insert("secret".into(), value.into()),
                    _ => {
                        rest.push(format!("{id}: {value}"));
                        None
                    }
                };
            }
            if !rest.is_empty() {
                a.data.insert("details".into(), rest.join("; ").into());
            }
        }
        None => {
            a.data.insert(
                "secret".into(),
                "(encrypted: the Windows password is not in the case's secrets)".into(),
            );
        }
    }
    a.title = a
        .data
        .get("target")
        .or_else(|| a.data.get("vault_item"))
        .or_else(|| a.data.get("schema_name"))
        .and_then(|v| v.as_str())
        .map(String::from);
    Ok(vec![a])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u8> {
        let mut v: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        v.extend([0, 0]);
        v
    }

    fn item(parts: &[(u32, &str)]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(1u32.to_le_bytes());
        b.extend((parts.len() as u32).to_le_bytes());
        b.extend(1u32.to_le_bytes());
        for (id, text) in parts {
            let w = wide(text);
            b.extend(id.to_le_bytes());
            b.extend((w.len() as u32).to_le_bytes());
            b.extend(w);
        }
        b
    }

    #[test]
    fn an_item_gives_its_elements_by_schema_id() {
        let got = parse_item(&item(&[(2, "alice"), (1, "https://x.example"), (3, "pw")])).unwrap();
        assert_eq!(
            got,
            vec![
                (2, "alice".to_string()),
                (1, "https://x.example".to_string()),
                (3, "pw".to_string())
            ]
        );
        // Not an item: a wrong version, or a length past the end.
        assert!(parse_item(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
        let mut cut = item(&[(1, "abc")]);
        cut.truncate(cut.len() - 3);
        assert!(parse_item(&cut).is_none());
    }

    #[test]
    fn the_keys_of_a_policy_come_from_both_record_shapes() {
        let mut p = Vec::new();
        // KDBM, AES-128: size 0x24.
        p.extend(0x24u32.to_le_bytes());
        p.extend([1, 0, 0, 0, 2, 0, 0, 0]);
        p.extend(*b"KDBM");
        p.extend([1, 0, 0, 0]);
        p.extend(16u32.to_le_bytes());
        p.extend([7u8; 16]);
        // KSSM: the key bare.
        p.extend(0x18u32.to_le_bytes());
        p.extend([1, 0, 0, 0, 2, 0, 0, 0]);
        p.extend([9u8; 16]);
        let keys = parse_keys(&p);
        assert_eq!(keys, vec![vec![7u8; 16], vec![9u8; 16]]);
    }

    #[test]
    fn an_attribute_carries_its_iv_and_data() {
        let mut b = Vec::new();
        b.extend(3u32.to_le_bytes());
        b.extend([0u8; 12]);
        let (iv, data) = ([5u8; 16], [6u8; 32]);
        b.extend(((iv.len() + data.len() + 5) as u32).to_le_bytes());
        b.push(1);
        b.extend((iv.len() as u32).to_le_bytes());
        b.extend(iv);
        b.extend(data);
        let a = parse_attribute(&b).unwrap();
        assert_eq!((a.iv.as_deref(), a.data.len()), (Some(&iv[..]), 32));
    }

    #[test]
    fn damaged_input_never_panics() {
        let mut b = Vec::new();
        b.extend([0u8; 16]);
        b.extend([0u8; 4]);
        b.extend(0u64.to_le_bytes());
        b.extend([0u8; 8]);
        b.extend(0u32.to_le_bytes());
        b.extend(12u32.to_le_bytes());
        b.extend([0u8; 12]);
        for cut in 0..b.len() {
            let _ = parse_entry(&b[..cut]);
        }
        for byte in 0..=255u8 {
            let junk: Vec<u8> = (0..300).map(|i| (i as u8).wrapping_mul(byte)).collect();
            let _ = parse_entry(&junk);
            let _ = parse_item(&junk);
            let _ = parse_keys(&junk);
            let _ = parse_attribute(&junk);
        }
    }

    /// `FORENSICS_VAULT_SYSTEM_DIR`: `Vault\<GUID>\*` of SYSTEM's profile, `SYSTEM`,
    /// `SECURITY` and `Protect\S-1-5-18` of a real Windows.
    #[test]
    #[ignore]
    fn real_system_vault() {
        use crate::datasource::memory::BytesSource;
        let Ok(dir) = std::env::var("FORENSICS_VAULT_SYSTEM_DIR") else {
            return;
        };
        let vault = format!("{dir}/Vault/4BF4C442-9B8A-41A0-B380-DD4A704DDB28");
        let sibling = |n: &str| -> Option<std::sync::Arc<dyn crate::datasource::DataSource>> {
            let path = if n == "Policy.vpol" {
                format!("{vault}/{n}")
            } else if let Some(rel) = n.strip_prefix("/Windows/System32/config/") {
                format!("{dir}/{rel}")
            } else {
                format!("{dir}/{}", n.strip_prefix("/Windows/System32/Microsoft/")?)
            };
            Some(std::sync::Arc::new(BytesSource::new(
                std::fs::read(path).ok()?,
            )))
        };
        for f in std::fs::read_dir(&vault).unwrap().flatten() {
            let name = f.file_name().to_string_lossy().to_string();
            if !name.ends_with(".vcrd") {
                continue;
            }
            let bytes = std::fs::read(f.path()).unwrap();
            let input = Input {
                path: &format!("/Windows/System32/config/systemprofile/AppData/Local/Microsoft/Vault/4BF4C442-9B8A-41A0-B380-DD4A704DDB28/{name}"),
                source: std::sync::Arc::new(BytesSource::new(bytes)),
                sibling: &sibling,
            };
            for r in read(&input).unwrap() {
                eprintln!("{:?} {:?}", r.title, r.data);
                assert_eq!(r.data["target"], "https://forensics-test.example");
                assert_eq!(r.data["username"], "alice@example.org");
                assert_eq!(r.data["secret"], "V4ult-Pass-2026");
            }
        }
    }
}
