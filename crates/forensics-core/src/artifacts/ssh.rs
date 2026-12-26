//! SSH files of a user's `.ssh` folder (and of `ProgramData\ssh`, Windows'
//! own OpenSSH server): the hosts the user connected to (`known_hosts`), the
//! keys allowed to log in (`authorized_keys`), the public keys (`*.pub`) and
//! the private keys present. A key is identified by its fingerprint
//! (`SHA256:...`, the one `ssh-keygen -l` prints), so the same key can be
//! followed from one file and one machine to another. **A private key's
//! material is never read into the case**: only its type, whether a
//! passphrase protects it and, for the OpenSSH format, its public half.

use base64::Engine;
use sha2::{Digest, Sha256};

use super::Input;
use crate::case::windows_artifacts::NewArtifact;

/// A key file is small; this much is read at most, and rows given.
const MAX_BYTES: u64 = 4 << 20;
const MAX_ROWS: usize = 50_000;

fn fingerprint(blob: &[u8]) -> String {
    let digest = Sha256::digest(blob);
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

/// Whether `t` names a public key algorithm.
fn is_key_type(t: &str) -> bool {
    t.starts_with("ssh-") || t.starts_with("ecdsa-sha2-") || t.starts_with("sk-")
}

/// A public key of a line: `[options] <type> <base64> [comment]`.
struct PublicKey {
    options: String,
    key_type: String,
    fingerprint: Option<String>,
    comment: String,
}

fn public_key(tokens: &[&str]) -> Option<PublicKey> {
    let at = tokens.iter().position(|t| is_key_type(t))?;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(tokens.get(at + 1)?)
        .ok();
    Some(PublicKey {
        options: tokens[..at].join(" "),
        key_type: tokens[at].to_string(),
        fingerprint: blob.as_deref().map(fingerprint),
        comment: tokens.get(at + 2..)?.join(" "),
    })
}

fn row(entry_type: &str, file: &str) -> NewArtifact {
    let mut row = NewArtifact {
        kind: "ssh".into(),
        ..Default::default()
    };
    row.data.insert("entry_type".into(), entry_type.into());
    row.data.insert("file".into(), file.into());
    row
}

fn put_key(row: &mut NewArtifact, k: &PublicKey) {
    let d = &mut row.data;
    d.insert("key_type".into(), k.key_type.clone().into());
    if let Some(f) = &k.fingerprint {
        d.insert("fingerprint".into(), f.clone().into());
    }
    if !k.comment.is_empty() {
        d.insert("comment".into(), k.comment.clone().into());
    }
    if !k.options.is_empty() {
        d.insert("options".into(), k.options.clone().into());
    }
}

/// Reads a length-prefixed (u32, big-endian) string at `*at`.
fn ssh_string<'a>(b: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    let n = u32::from_be_bytes(b.get(*at..*at + 4)?.try_into().ok()?) as usize;
    let s = b.get(*at + 4..(*at + 4).checked_add(n)?)?;
    *at += 4 + n;
    Some(s)
}

/// A private key file: its type, whether a passphrase protects it and (OpenSSH
/// format) its public half -- no private material.
fn private_key(text: &str, file: &str) -> Option<NewArtifact> {
    let first = text.lines().next()?.trim();
    let kind = first
        .strip_prefix("-----BEGIN ")?
        .strip_suffix("-----")?
        .strip_suffix(" PRIVATE KEY")?
        .to_string();
    let mut row = row("private key", file);
    let mut encrypted = text.contains("ENCRYPTED");
    if kind == "OPENSSH" {
        let body: String = text
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .map(str::trim)
            .collect();
        if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(body) {
            const MAGIC: &[u8] = b"openssh-key-v1\0";
            if b.starts_with(MAGIC) {
                let mut at = MAGIC.len();
                let cipher = ssh_string(&b, &mut at);
                encrypted = cipher.is_some_and(|c| c != b"none");
                // KDF name and options, then the number of keys, then the public key.
                let _ = (ssh_string(&b, &mut at), ssh_string(&b, &mut at));
                at += 4;
                if let Some(public) = ssh_string(&b, &mut at) {
                    let mut p = 0;
                    if let Some(t) = ssh_string(public, &mut p) {
                        row.data.insert(
                            "key_type".into(),
                            String::from_utf8_lossy(t).into_owned().into(),
                        );
                    }
                    row.data
                        .insert("fingerprint".into(), fingerprint(public).into());
                }
            }
        }
        row.data.insert("format".into(), "OpenSSH".into());
    } else {
        row.data.insert("key_type".into(), kind.clone().into());
        row.data
            .insert("format".into(), format!("PEM ({kind})").into());
    }
    row.data.insert(
        "encrypted".into(),
        if encrypted { "yes" } else { "no" }.into(),
    );
    Some(row)
}

pub fn read(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let bytes = input
        .source
        .read_range(0..input.source.len().min(MAX_BYTES))
        .map_err(|e| e.to_string())?;
    let text = super::powershell::decode(&bytes);
    let file = input.path.rsplit(['/', '\\']).next().unwrap_or("");
    let lower = file.to_ascii_lowercase();
    if text.trim_start().starts_with("-----BEGIN") {
        return Ok(private_key(&text, file).into_iter().collect());
    }
    let (entry_type, hosts) = if lower.starts_with("known_hosts") {
        ("known host", true)
    } else if lower.ends_with("authorized_keys") {
        ("authorized key", false)
    } else if lower.ends_with(".pub") {
        ("public key", false)
    } else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens: Vec<&str> = line.split_whitespace().collect();
        let mut host = None;
        if hosts {
            // `@cert-authority` / `@revoked`, then the hosts.
            if tokens.first().is_some_and(|t| t.starts_with('@')) {
                tokens.remove(0);
            }
            if tokens.is_empty() {
                continue;
            }
            host = Some(tokens.remove(0));
        }
        let Some(key) = public_key(&tokens) else {
            continue;
        };
        let mut r = row(entry_type, file);
        put_key(&mut r, &key);
        if let Some(h) = host {
            // A hashed host (`|1|salt|hash`) cannot be read back.
            let shown = if h.starts_with("|1|") { "(hashed)" } else { h };
            r.data.insert("host".into(), shown.into());
            r.title = Some(shown.to_string());
        } else {
            r.title = key.fingerprint.clone().or(Some(key.key_type.clone()));
        }
        rows.push(r);
        if rows.len() >= MAX_ROWS {
            break;
        }
    }
    Ok(rows)
}
