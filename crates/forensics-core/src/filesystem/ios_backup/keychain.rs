//! The keychain of an encrypted iOS backup (`private/var/Keychains/keychain-backup.plist`),
//! read with the backup's class keys.
//!
//! The file is a property list of four lists -- `genp` (generic passwords), `inet`
//! (internet passwords), `cert` and `keys` -- whose items hold only `v_Data` (and a
//! `v_PersistentRef`). `v_Data` is sealed (see [`ClassKeys::open_keychain_item`]):
//! what opens is a DER `SET` of `SEQUENCE { UTF8String name, value }`, the item's
//! attributes (`acct`, `svce`, `agrp`, `cdat`, `mdat`, `pdmn`, ...) and its secret
//! (`v_Data`). The items of the "this device only" classes (9 to 11) are bound to the
//! phone: they stay closed, and are counted.
//!
//! [`decrypted`] writes them as a property list the artefact reader takes like any
//! file: the volume lists it beside the backup's own files (`/_Backup`), never in
//! place of the original.

use plist::Value;
use serde_json::{json, Map, Value as Json};

use super::keybag::ClassKeys;

/// Items read at most.
const MAX_ITEMS: usize = 200_000;
/// Attributes of an item at most.
const MAX_ATTRIBUTES: usize = 256;

/// One TLV: its tag, its content, and what follows.
fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *data.first()?;
    let first = *data.get(1)?;
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7F);
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = data.get(2..2 + n)?;
        (
            bytes.iter().fold(0usize, |a, &b| (a << 8) | usize::from(b)),
            2 + n,
        )
    };
    let content = data.get(header..header.checked_add(len)?)?;
    Some((tag, content, &data[header + len..]))
}

/// Where [`insert`] keeps the bytes of a secret that is no text.
const KEPT: &str = "v_Data_b64";

/// Adds the attribute `name` to `item`, its DER value as JSON. Bytes that are text stay text, others are
/// hexadecimal; a secret's are only counted (`(binary N bytes)`: what the artefact readers write for a value
/// they leave closed) and kept beside, base64 (`v_Data_b64`), for the readers that open a store with it.
pub(crate) fn insert(item: &mut Map<String, Json>, name: &str, tag: u8, content: &[u8]) {
    use base64::Engine;
    // UTF8String, PrintableString, IA5String; GeneralizedTime / UTCTime (kept as the text the item has).
    let is_text = matches!(tag, 0x0C | 0x13 | 0x16 | 0x18 | 0x17);
    let text = std::str::from_utf8(content)
        .ok()
        .filter(|s| is_text || !s.is_empty() && !s.chars().any(|c| c.is_control() && c != '\n'));
    let shown = match (tag, text) {
        // An attribute of that name would pass for a secret.
        _ if name == KEPT => return,
        (0x01, _) => Json::Bool(content.first().is_some_and(|&b| b != 0)),
        (0x02, _) if !content.is_empty() && content.len() <= 8 => {
            let negative = content[0] & 0x80 != 0;
            let n = content
                .iter()
                .fold(if negative { -1i64 } else { 0 }, |a, &b| {
                    (a << 8) | i64::from(b)
                });
            json!(n)
        }
        (_, Some(s)) => s.into(),
        _ if name != "v_Data" => crate::crypto::x509::hex(content).into(),
        _ => {
            let bytes = base64::engine::general_purpose::STANDARD.encode(content);
            item.insert(KEPT.into(), bytes.into());
            format!("(binary {} bytes)", content.len()).into()
        }
    };
    item.insert(name.to_string(), shown);
}

/// The attributes of an opened item: its `SET` of name/value pairs.
fn attributes(plain: &[u8]) -> Option<Map<String, Json>> {
    let (tag, mut rest, _) = tlv(plain)?;
    if tag != 0x31 {
        return None;
    }
    let mut out = Map::new();
    while !rest.is_empty() && out.len() < MAX_ATTRIBUTES {
        let (t, pair, after) = tlv(rest)?;
        rest = after;
        if t != 0x30 {
            continue;
        }
        let (kt, name, value_part) = tlv(pair)?;
        let (vt, content, _) = tlv(value_part)?;
        if kt == 0x0C {
            insert(&mut out, &String::from_utf8_lossy(name), vt, content);
        }
    }
    Some(out)
}

/// `keychain-backup.plist` with each item the class keys open written out in the
/// clear, as JSON: `{ "items": [ { "table", "class", <attributes>... } ], "closed":
/// { "<table>:<class>": n } }`. `None` when `raw` is no such file.
pub(super) fn decrypted(raw: &[u8], keys: &ClassKeys) -> Option<Vec<u8>> {
    let doc = crate::util::plist_value(raw).ok()?;
    let root = doc.as_dictionary()?;
    let mut items = Vec::new();
    let mut closed: std::collections::BTreeMap<String, i64> = Default::default();
    'tables: for table in ["genp", "inet", "cert", "keys"] {
        for item in root
            .get(table)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(sealed) = item
                .as_dictionary()
                .and_then(|d| d.get("v_Data"))
                .and_then(Value::as_data)
            else {
                continue;
            };
            let class = sealed
                .get(4..8)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & 0xF)
                .unwrap_or(0);
            match keys.open_keychain_item(sealed).and_then(|p| attributes(&p)) {
                Some(mut attrs) => {
                    attrs.insert("table".into(), json!(table));
                    attrs.insert("class".into(), json!(class));
                    items.push(Json::Object(attrs));
                }
                None => *closed.entry(format!("{table}:{class}")).or_default() += 1,
            }
            if items.len() >= MAX_ITEMS {
                crate::job::left_out(format!("only the first {MAX_ITEMS} items were opened"));
                break 'tables;
            }
        }
    }
    serde_json::to_vec(&json!({ "items": items, "closed": closed })).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else {
            out.extend([0x82, (content.len() >> 8) as u8, content.len() as u8]);
        }
        out.extend(content);
        out
    }

    fn pair(name: &str, tag: u8, content: &[u8]) -> Vec<u8> {
        let mut inner = der(0x0C, name.as_bytes());
        inner.extend(der(tag, content));
        der(0x30, &inner)
    }

    #[test]
    fn an_items_attributes_are_read_from_their_der() {
        let mut set = pair("acct", 0x0C, b"jean");
        set.extend(pair("sync", 0x02, &[1]));
        set.extend(pair("v_Data", 0x04, b"s3cret"));
        set.extend(pair("v_Data2", 0x04, &[0xFF, 0x00, 0x01]));
        set.extend(pair("cdat", 0x18, b"20211121160636.092074Z"));
        let plain = der(0x31, &set);
        let a = attributes(&plain).unwrap();
        assert_eq!(a["acct"], "jean");
        assert_eq!(a["sync"], 1);
        assert_eq!(a["v_Data"], "s3cret");
        // An attribute that is not text is shown whole.
        assert_eq!(a["v_Data2"], "ff0001");
        assert_eq!(a["cdat"], "20211121160636.092074Z");
        // Bytes that are not the text they are said to be stay bytes; no attribute passes for them.
        let mut item = Map::new();
        insert(&mut item, "v_Data", 0x0C, &[0xC3, 0x28]);
        insert(&mut item, "v_Data_b64", 0x0C, b"AAAA");
        assert_eq!(item["v_Data"], "(binary 2 bytes)");
        assert_eq!(item["v_Data_b64"], "wyg=");
        // Not a SET, and a damaged one, are refused or cut -- never a panic.
        assert!(attributes(&der(0x30, &set)).is_none());
        for cut in 0..plain.len() {
            let _ = attributes(&plain[..cut]);
        }
        let mut damaged = plain.clone();
        for i in 0..damaged.len() {
            damaged[i] ^= 0xFF;
            let _ = attributes(&damaged);
            damaged[i] ^= 0xFF;
        }
    }
}
