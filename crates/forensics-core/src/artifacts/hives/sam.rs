//! `SAM`: the local accounts -- name, RID, last logon, password change,
//! failed logons, logon count -- from each account's `F` and `V` values
//! (undocumented by Microsoft; layouts per the public descriptions). A
//! Microsoft-account sign-in adds its own values beside `F`/`V`
//! (`InternetUserName`, `InternetProviderGUID`, `InternetSID`...): the
//! account's own email, in the clear, UTF-16LE like `F`/`V`'s own fields.

use md4::Md4;
use sha1::Digest;

use super::{put, Ctx};
use crate::artifacts::Input;
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::{filetime_utc, le16, le32, le64};

fn utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&u)
}

/// A `V` value's text field `index` (offset, length: 12 bytes each from 0,
/// the data starting at 0xCC).
fn v_field(v: &[u8], index: usize) -> Option<String> {
    let off = le32(v, index * 12)? as usize;
    let len = le32(v, index * 12 + 4)? as usize;
    let s = utf16(v.get(0xCC + off..0xCC + off + len)?);
    (!s.is_empty()).then_some(s)
}

/// The NT hash of a password, as Windows stores it (MD4 of the UTF-16LE text).
fn nt_hash_of(password: &str) -> [u8; 16] {
    let utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    Md4::digest(&utf16).into()
}

/// Whether `hash` is the NT hash of a password the case **keeps** (the
/// trousseau's, `document_passwords::kept`), or the empty one -- never a
/// session-only secret, since this password is written into the case in the
/// clear (`account_password`). **The NT hash cannot be reversed to a
/// password**: this only checks candidates already in the case, the same
/// comparison an actual logon makes, never a guess.
fn known_password(hash: [u8; 16]) -> Option<String> {
    crate::crypto::document_passwords::kept()
        .into_iter()
        .chain(std::iter::once(String::new()))
        .find(|p| nt_hash_of(p) == hash)
}

pub(super) fn users(c: &Ctx, input: &Input) -> Vec<NewArtifact> {
    let base = "SAM\\Domains\\Account\\Users";
    let Some(root) = c.hive.key(base) else {
        return Vec::new();
    };
    // The chain to the NT hashes: the volume's own SYSTEM hive for the boot
    // key, then the SAM hive itself for the hashed boot key. Absent either,
    // `password_known` stays unset -- never a guessed or displayed hash.
    let hashed_boot_key =
        crate::artifacts::hives::open_sibling_hive(input, "/Windows/System32/config/SYSTEM")
            .and_then(|system| crate::crypto::lsa::boot_key(&system))
            .and_then(|boot_key| crate::crypto::sam::hashed_boot_key(c.hive, &boot_key));
    let mut rows = Vec::new();
    for u in c.hive.subkeys(&root) {
        // `Names` lists names; the accounts are the hexadecimal RIDs.
        let Ok(rid) = u32::from_str_radix(&u.name, 16) else {
            continue;
        };
        let (Some(f), v) = (c.hive.value(&u, "F"), c.hive.value(&u, "V")) else {
            continue;
        };
        let f = f.data;
        let date = |at: usize| {
            le64(&f, at)
                .filter(|&t| t != 0 && t != i64::MAX as u64)
                .and_then(filetime_utc)
        };
        let flags = le16(&f, 56).unwrap_or(0);
        let path = format!("{base}\\{}", u.name);
        let mut row = c.row("user_accounts", &path, &u);
        let username = v.as_ref().and_then(|v| v_field(&v.data, 1));
        let last_login = date(8);
        row.title = username.clone().or_else(|| Some(format!("RID {rid}")));
        row.occurred = last_login.clone().or(row.occurred);
        put(&mut row, "username", username);
        put(
            &mut row,
            "full_name",
            v.as_ref().and_then(|v| v_field(&v.data, 2)),
        );
        put(
            &mut row,
            "connected_account",
            c.hive
                .value(&u, "InternetUserName")
                .map(|v| utf16(&v.data))
                .filter(|s| !s.is_empty()),
        );
        put(&mut row, "rid", Some(u64::from(rid)));
        put(&mut row, "last_login", last_login);
        put(&mut row, "password_set", date(24));
        put(&mut row, "account_expires", date(32));
        put(&mut row, "last_failed_login", date(40));
        put(&mut row, "failed_logins", le16(&f, 64).map(u64::from));
        put(&mut row, "login_count", le16(&f, 66).map(u64::from));
        put(
            &mut row,
            "disabled",
            Some(if flags & 1 != 0 { "yes" } else { "no" }),
        );
        let known = hashed_boot_key
            .and_then(|hbk| crate::crypto::sam::nt_hash(c.hive, &u, &hbk))
            .and_then(known_password);
        put(
            &mut row,
            "account_password",
            known.map(|p| {
                if p.is_empty() {
                    "(empty)".to_string()
                } else {
                    p
                }
            }),
        );
        rows.push(row);
    }
    rows
}
