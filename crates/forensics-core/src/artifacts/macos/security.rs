//! The keychains (`login.keychain-db`, `login.keychain`, `System.keychain`): the
//! generic and internet passwords they hold, their labels, accounts, services and
//! dates in the clear, and their secrets when a password of the case opens the
//! file (`crypto::keychain`; the passwords come from the case's secrets).

use super::*;
use crate::crypto::keychain::{Class, Keychain};

/// `YYYYMMDDhhmmssZ` as `YYYY-MM-DD hh:mm:ss`.
fn keychain_date(s: &str) -> Option<String> {
    let d = s.strip_suffix('Z')?;
    (d.len() == 14 && d.bytes().all(|b| b.is_ascii_digit())).then(|| {
        format!(
            "{}-{}-{} {}:{}:{}",
            &d[..4],
            &d[4..6],
            &d[6..8],
            &d[8..10],
            &d[10..12],
            &d[12..]
        )
    })
}

/// A secret shown as text when it is, else by its size.
fn secret_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(t) if !t.chars().any(|c| c.is_control()) => t.to_string(),
        _ => format!("({} bytes)", bytes.len()),
    }
}

pub(super) fn keychain(input: &Input) -> Result<Vec<NewArtifact>, String> {
    keychain_with(input, &crate::crypto::document_passwords::get())
}

/// [`keychain`] with the passwords given (what the case's secrets are, in practice).
pub(super) fn keychain_with(
    input: &Input,
    passwords: &[String],
) -> Result<Vec<NewArtifact>, String> {
    if input.source.len() > MAX_PLIST {
        return Ok(Vec::new());
    }
    let data = input
        .source
        .read_range(0..input.source.len())
        .map_err(|e| e.to_string())?;
    let Some(chain) = Keychain::parse(&data) else {
        return Ok(Vec::new());
    };
    // macOS 26.4 and later: an entropy file goes with the keychain's password.
    let entropy = chain
        .entropy_path()
        .and_then(|p| {
            (input.sibling)(&format!(
                "{}{p}",
                crate::crypto::keychain::volume_root(input.path)
            ))
        })
        .and_then(|f| f.read_range(0..f.len().min(4096)).ok())
        .and_then(|b| crate::crypto::keychain::entropy_from_plist(&b));
    // The empty password first (a keychain left without one), then the case's.
    let unlocked = std::iter::once(String::new())
        .chain(passwords.iter().cloned())
        .find_map(|p| {
            chain
                .unlock(&p)
                .or_else(|| chain.unlock_with_entropy(&p, entropy.as_deref()?))
        });
    let mut rows = Vec::new();
    for item in first(chain.items(), MAX_ROWS, "items") {
        let mut a = row("macos.keychain");
        let created = keychain_date(&item.created);
        a.occurred = created.clone();
        a.title = Some(item.label.clone()).filter(|l| !l.is_empty());
        put(&mut a, "label", Some(item.label.clone()));
        put(&mut a, "account", Some(item.account.clone()));
        put(&mut a, "service", Some(item.service.clone()));
        put(
            &mut a,
            "kind",
            Some(
                match item.class {
                    Class::Generic => "generic",
                    Class::Internet => "internet",
                }
                .into(),
            ),
        );
        put(&mut a, "protocol", Some(item.protocol.trim().to_string()));
        put_number(
            &mut a,
            "port",
            Some(i64::from(item.port)).filter(|p| *p > 0),
        );
        put(&mut a, "path", Some(item.path.clone()));
        put(&mut a, "description", Some(item.description.clone()));
        put(&mut a, "comment", Some(item.comment.clone()));
        put(&mut a, "created", created);
        put(&mut a, "modified", keychain_date(&item.modified));
        put(
            &mut a,
            "secret",
            unlocked
                .as_ref()
                .and_then(|u| u.secret(&item))
                .map(|s| secret_text(&s)),
        );
        rows.push(a);
    }
    Ok(rows)
}
