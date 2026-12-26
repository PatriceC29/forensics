//! The secret keys of a GnuPG home (`~/.gnupg`, `%APPDATA%\gnupg`): since
//! GnuPG 2.1 a key is no longer in a keyring file but in the agent's store,
//! one file per key under `private-keys-v1.d` (an S-expression, protected by
//! the passphrase) and the public keys in `pubring.kbx`. This reads both and
//! rebuilds, in memory, the OpenPGP secret keys `gpg --export-secret-keys`
//! would give, so that [`super::pgp::KeyRing`] reads them like Thunderbird's
//! own keyring.
//!
//! * `pubring.kbx` ([`keyblocks`]): a file of blobs; those of type 2 hold a
//!   binary transferable public key.
//! * a key file ([`AgentKey`]): `(protected-private-key (rsa (n ..) (e ..)
//!   (protected MODE ((sha1 SALT COUNT) IV) CIPHERTEXT)))` or, with no
//!   passphrase, `(private-key (rsa (n ..) (e ..) (d ..) (p ..) (q ..) (u ..)))`.
//!   Modes: `openpgp-s2k3-sha1-aes-cbc` (GnuPG 2.1 and 2.2) and
//!   `openpgp-s2k3-ocb-aes` (2.3 and later).
//! * the match between the two is by the public parameter (`n` or the curve
//!   point `q`), the secret parameters then go into a secret-key packet
//!   written after the public one.
//!
//! Everything comes from evidence: lengths are checked, nesting is capped,
//! nothing is sized by a value read without a bound, nothing panics.

use aes::cipher::{BlockModeDecrypt, KeyIvInit};
use sha1::{Digest, Sha1};

/// Nesting of an S-expression at most.
const MAX_DEPTH: usize = 12;
/// Blobs of a `pubring.kbx` read at most.
const MAX_BLOBS: usize = 100_000;
/// Bytes hashed by the S2K at most: twice what GnuPG's calibration gives on
/// a fast machine (it writes ~65 million); a file asking for more is not
/// hashed (a crafted count would cost seconds per passphrase tried).
const MAX_COUNT: u64 = 1 << 27;

// ------------------------------------------------------------ S-expressions

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Sexp {
    Atom(Vec<u8>),
    List(Vec<Sexp>),
}

impl Sexp {
    fn atom(&self) -> Option<&[u8]> {
        match self {
            Sexp::Atom(a) => Some(a),
            Sexp::List(_) => None,
        }
    }

    fn list(&self) -> Option<&[Sexp]> {
        match self {
            Sexp::List(l) => Some(l),
            Sexp::Atom(_) => None,
        }
    }

    /// The value of the entry `(name value ..)` of a list of pairs.
    fn field(&self, name: &str) -> Option<&Sexp> {
        self.list()?.iter().find_map(|e| {
            let l = e.list()?;
            (l.first()?.atom()? == name.as_bytes()).then(|| l.get(1))?
        })
    }
}

/// An S-expression in either form GnuPG writes: canonical (`(3:rsa(1:n513:..))`,
/// every atom as `<length>:<bytes>`) or advanced (`(rsa (n #00C9..#))`: hex
/// between `#`, quoted strings, base64 between `|`, plain tokens, white space
/// anywhere between items). Returns the expression and where it ends.
pub(crate) fn parse_sexp(data: &[u8]) -> Option<(Sexp, usize)> {
    fn skip(data: &[u8], mut at: usize) -> usize {
        while data.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        at
    }
    fn hexval(b: u8) -> Option<u8> {
        char::from(b).to_digit(16).map(|d| d as u8)
    }
    fn item(data: &[u8], at: usize, depth: usize) -> Option<(Sexp, usize)> {
        if depth > MAX_DEPTH {
            return None;
        }
        let at = skip(data, at);
        match *data.get(at)? {
            b'(' => {
                let mut items = Vec::new();
                let mut i = at + 1;
                loop {
                    i = skip(data, i);
                    if *data.get(i)? == b')' {
                        return Some((Sexp::List(items), i + 1));
                    }
                    let (it, next) = item(data, i, depth + 1)?;
                    items.push(it);
                    i = next;
                }
            }
            b'#' => {
                let end = at + 1 + data.get(at + 1..)?.iter().position(|&b| b == b'#')?;
                let digits: Vec<u8> = data[at + 1..end]
                    .iter()
                    .copied()
                    .filter(|b| !b.is_ascii_whitespace())
                    .collect();
                if !digits.len().is_multiple_of(2) {
                    return None;
                }
                let bytes = digits
                    .chunks(2)
                    .map(|c| Some(hexval(c[0])? << 4 | hexval(c[1])?))
                    .collect::<Option<Vec<u8>>>()?;
                Some((Sexp::Atom(bytes), end + 1))
            }
            b'"' => {
                let mut out = Vec::new();
                let mut i = at + 1;
                loop {
                    match *data.get(i)? {
                        b'"' => return Some((Sexp::Atom(out), i + 1)),
                        b'\\' => {
                            out.push(match *data.get(i + 1)? {
                                b'n' => b'\n',
                                b'r' => b'\r',
                                b't' => b'\t',
                                other => other,
                            });
                            i += 2;
                        }
                        b => {
                            out.push(b);
                            i += 1;
                        }
                    }
                }
            }
            b'|' => {
                use base64::Engine;
                let end = at + 1 + data.get(at + 1..)?.iter().position(|&b| b == b'|')?;
                let text: Vec<u8> = data[at + 1..end]
                    .iter()
                    .copied()
                    .filter(|b| !b.is_ascii_whitespace())
                    .collect();
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(text)
                    .ok()?;
                Some((Sexp::Atom(bytes), end + 1))
            }
            b'0'..=b'9' => {
                // `<length>:<bytes>`, or a token that merely starts with a digit.
                let mut i = at;
                let mut len = 0usize;
                while data.get(i).is_some_and(u8::is_ascii_digit) {
                    len = len
                        .checked_mul(10)?
                        .checked_add(usize::from(data[i] - b'0'))?;
                    i += 1;
                }
                if data.get(i) == Some(&b':') {
                    let start = i + 1;
                    let end = start.checked_add(len)?;
                    return Some((Sexp::Atom(data.get(start..end)?.to_vec()), end));
                }
                token(data, at)
            }
            _ => token(data, at),
        }
    }
    /// A plain token: up to white space or a parenthesis.
    fn token(data: &[u8], at: usize) -> Option<(Sexp, usize)> {
        let end = at
            + data[at..]
                .iter()
                .position(|b| b.is_ascii_whitespace() || matches!(b, b'(' | b')'))
                .unwrap_or(data.len() - at);
        (end > at).then(|| (Sexp::Atom(data[at..end].to_vec()), end))
    }
    item(data, 0, 0)
}

/// The key of a file of the agent's store: a bare S-expression (GnuPG 2.1 and
/// 2.2) or, since 2.3, header lines (`Created: ..`) and `Key: ` holding it.
fn key_sexp(file: &[u8]) -> Option<Sexp> {
    let start = if file.first() == Some(&b'(') {
        0
    } else {
        let at = if file.starts_with(b"Key:") {
            0
        } else {
            file.windows(5).position(|w| w == b"\nKey:")? + 1
        };
        at + 4
    };
    parse_sexp(file.get(start..)?).map(|(s, _)| s)
}

// ------------------------------------------------------------- pubring.kbx

/// The home folder of the user a path is in (`/Users/<u>`, `/home/<u>`,
/// `/Documents and Settings/<u>`, `/root`), when it says.
pub fn user_home(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        match part.to_ascii_lowercase().as_str() {
            "users" | "home" | "documents and settings"
                if parts.get(i + 1).is_some_and(|u| !u.is_empty()) =>
            {
                return Some(parts[..=i + 1].join("/"));
            }
            "root" if i == 1 => return Some(parts[..=i].join("/")),
            _ => {}
        }
    }
    None
}

/// The folders a GnuPG home may be in for a file or mail profile at `path`:
/// the user's own, which is where `gpg` keeps it unless `GNUPGHOME` says
/// otherwise (not knowable here).
pub fn homes(path: &str) -> Vec<String> {
    user_home(path).map_or_else(Vec::new, |home| {
        [".gnupg", "AppData/Roaming/gnupg", "Application Data/gnupg"]
            .iter()
            .map(|d| format!("{home}/{d}"))
            .collect()
    })
}

/// The folders that hold a user's Thunderbird profiles, for the user whose
/// folder `path` is in: each of their subfolders is a profile.
pub fn thunderbird_profile_dirs(path: &str) -> Vec<String> {
    user_home(path).map_or_else(Vec::new, |home| {
        [
            ".thunderbird",
            "snap/thunderbird/common/.thunderbird",
            ".var/app/org.mozilla.Thunderbird/.thunderbird",
            "Library/Thunderbird/Profiles",
            "AppData/Roaming/Thunderbird/Profiles",
            "Application Data/Thunderbird/Profiles",
        ]
        .iter()
        .map(|d| format!("{home}/{d}"))
        .collect()
    })
}

/// The public keys of a `pubring.kbx` as a binary keyring (what `pubring.gpg`
/// was), without GnuPG's own trust packets.
pub fn public_keyring(kbx: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for block in keyblocks(kbx) {
        for (tag, _, body) in packets(block) {
            if tag != 12 {
                out.extend(packet(tag, body));
            }
        }
    }
    out
}

/// The binary public keys of a `pubring.kbx`: each blob of type 2 (OpenPGP)
/// says where its key block is.
pub(crate) fn keyblocks(kbx: &[u8]) -> Vec<&[u8]> {
    let be32 = |at: usize| -> Option<usize> {
        Some(u32::from_be_bytes(kbx.get(at..at + 4)?.try_into().ok()?) as usize)
    };
    let mut out = Vec::new();
    let mut at = 0usize;
    for _ in 0..MAX_BLOBS {
        let Some(len) = be32(at) else { break };
        if len < 16 || at.checked_add(len).is_none_or(|e| e > kbx.len()) {
            break;
        }
        // type 2, version 1: `u32 offset, u32 length` of the key block at +8.
        if kbx.get(at + 4) == Some(&2) {
            if let (Some(off), Some(klen)) = (be32(at + 8), be32(at + 12)) {
                if let Some(block) = off
                    .checked_add(klen)
                    .filter(|&e| e <= len)
                    .and_then(|e| kbx.get(at + off..at + e))
                {
                    out.push(block);
                }
            }
        }
        at += len;
    }
    out
}

// ------------------------------------------------------------ OpenPGP packets

/// `(tag, header length, body)` of each packet of `data`.
pub(crate) fn packets(data: &[u8]) -> Vec<(u8, &[u8], &[u8])> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < data.len() {
        let first = data[at];
        if first & 0x80 == 0 {
            break;
        }
        let (tag, hdr, len) = if first & 0x40 != 0 {
            // New format: tag in the low six bits, then 1, 2 or 5 length bytes.
            let tag = first & 0x3F;
            let Some(&l0) = data.get(at + 1) else { break };
            match l0 {
                0..=191 => (tag, 2, usize::from(l0)),
                192..=223 => {
                    let Some(&l1) = data.get(at + 2) else { break };
                    (
                        tag,
                        3,
                        ((usize::from(l0) - 192) << 8) + usize::from(l1) + 192,
                    )
                }
                255 => {
                    let Some(b) = data.get(at + 2..at + 6) else {
                        break;
                    };
                    (
                        tag,
                        6,
                        u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize,
                    )
                }
                _ => break, // partial lengths: not in keys
            }
        } else {
            // Old format: tag in bits 5-2, the length type in the low two.
            let tag = (first >> 2) & 0x0F;
            match first & 3 {
                0 => (tag, 2, usize::from(*data.get(at + 1).unwrap_or(&0))),
                1 => {
                    let Some(b) = data.get(at + 1..at + 3) else {
                        break;
                    };
                    (tag, 3, usize::from(u16::from_be_bytes([b[0], b[1]])))
                }
                2 => {
                    let Some(b) = data.get(at + 1..at + 5) else {
                        break;
                    };
                    (
                        tag,
                        5,
                        u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize,
                    )
                }
                _ => break,
            }
        };
        let Some(end) = (at + hdr).checked_add(len).filter(|&e| e <= data.len()) else {
            break;
        };
        out.push((tag, &data[at..at + hdr], &data[at + hdr..end]));
        at = end;
    }
    out
}

/// A packet of `tag` with `body`, in the new format.
pub(crate) fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xC0 | tag];
    match body.len() {
        n @ 0..=191 => out.push(n as u8),
        n @ 192..=8383 => {
            out.push((((n - 192) >> 8) + 192) as u8);
            out.push(((n - 192) & 0xFF) as u8);
        }
        n => {
            out.push(255);
            out.extend((n as u32).to_be_bytes());
        }
    }
    out.extend_from_slice(body);
    out
}

/// An OpenPGP multi-precision integer: its length in bits, then the bytes
/// without leading zeros.
fn mpi(bytes: &[u8]) -> Vec<u8> {
    let trimmed = &bytes[bytes.iter().take_while(|&&b| b == 0).count()..];
    let bits = match trimmed.first() {
        None => 0,
        Some(&b) => (trimmed.len() - 1) * 8 + (8 - b.leading_zeros() as usize),
    };
    let mut out = (bits as u16).to_be_bytes().to_vec();
    out.extend_from_slice(trimmed);
    out
}

/// The public parameter that tells a key: `n` of an RSA key, the point `q`
/// of an elliptic one, `y` of a DSA or ElGamal one -- the first MPI after the
/// algorithm's own header, without leading zeros -- from a public key body.
fn public_identity(body: &[u8]) -> Option<Vec<u8>> {
    // version 4: version, creation time (4), algorithm, parameters.
    if *body.first()? != 4 {
        return None;
    }
    let algo = *body.get(5)?;
    let mut at = 6usize;
    // Elliptic curves start with the curve's OID (length, bytes).
    if matches!(algo, 18 | 19 | 22) {
        at += 1 + usize::from(*body.get(at)?);
    }
    // The first MPI is `n` (RSA), `p` (DSA, ElGamal) or the point.
    let bits = usize::from(u16::from_be_bytes([*body.get(at)?, *body.get(at + 1)?]));
    let n = bits.div_ceil(8);
    let value = body.get(at + 2..at + 2 + n)?;
    Some(strip_zeros(value).to_vec())
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    &b[b.iter().take_while(|&&x| x == 0).count()..]
}

// ------------------------------------------------------------------ the keys

/// What a key file of the agent says.
#[derive(Debug, Clone)]
pub(crate) struct AgentKey {
    algo: String,
    /// The public parameter that tells the key (`n` or `q`), no leading zeros.
    identity: Vec<u8>,
    /// The secret parameters in clear (`d`, `p`, `q`, `u` for RSA), or what
    /// to decrypt to get them.
    secret: Secret,
}

#[derive(Debug, Clone)]
enum Secret {
    Clear(Vec<Vec<u8>>),
    Protected {
        mode: String,
        salt: Vec<u8>,
        count: u64,
        iv: Vec<u8>,
        ciphertext: Vec<u8>,
        /// The canonical forms of the key's public part GnuPG may have
        /// authenticated with OCB (which exactly depends on its version).
        aads: Vec<Vec<u8>>,
    },
}

/// The parameters of each algorithm, in the order OpenPGP writes the secret.
fn secret_names(algo: &str) -> &'static [&'static str] {
    match algo {
        "rsa" => &["d", "p", "q", "u"],
        "ecc" => &["d"],
        "dsa" | "elg" => &["x"],
        _ => &[],
    }
}

impl AgentKey {
    pub(crate) fn parse(data: &[u8]) -> Option<AgentKey> {
        let root = key_sexp(data)?;
        let items = root.list()?;
        let kind = items.first()?.atom()?;
        let protected = match kind {
            b"protected-private-key" => true,
            b"private-key" => false,
            _ => return None, // shadowed (a smart card), or another kind
        };
        let key = items.get(1)?;
        let parts = key.list()?;
        let algo = String::from_utf8_lossy(parts.first()?.atom()?).into_owned();
        let identity_name = if algo == "ecc" {
            "q"
        } else if algo == "rsa" {
            "n"
        } else {
            "y"
        };
        let identity = strip_zeros(key.field(identity_name)?.atom()?).to_vec();
        let names = secret_names(&algo);
        if names.is_empty() {
            return None;
        }
        let secret = if protected {
            // `(protected MODE ((sha1 SALT COUNT) IV) CIPHERTEXT)`.
            let list = parts.iter().find_map(|e| {
                let l = e.list()?;
                (l.first()?.atom()? == b"protected").then_some(l)
            })?;
            let mode = String::from_utf8_lossy(list.get(1)?.atom()?).into_owned();
            let params = list.get(2)?.list()?;
            let s2k = params.first()?.list()?;
            let salt = s2k.get(1)?.atom()?.to_vec();
            let count: u64 = std::str::from_utf8(s2k.get(2)?.atom()?)
                .ok()?
                .parse()
                .ok()?;
            let iv = params.get(1)?.atom()?.to_vec();
            let ciphertext = list.get(3)?.atom()?.to_vec();
            let aads = aad_candidates(kind, parts);
            Secret::Protected {
                mode,
                salt,
                count,
                iv,
                ciphertext,
                aads,
            }
        } else {
            Secret::Clear(
                names
                    .iter()
                    .map(|n| key.field(n).and_then(Sexp::atom).map(<[u8]>::to_vec))
                    .collect::<Option<Vec<_>>>()?,
            )
        };
        Some(AgentKey {
            algo,
            identity,
            secret,
        })
    }

    /// What a key file of the agent says without unlocking it: its algorithm and
    /// the protection mode (`None`: not protected).
    pub(crate) fn describe(data: &[u8]) -> Option<(String, Option<String>)> {
        let key = AgentKey::parse(data)?;
        let mode = match &key.secret {
            Secret::Clear(_) => None,
            Secret::Protected { mode, .. } => Some(mode.clone()),
        };
        Some((key.algo, mode))
    }

    #[cfg(test)]
    fn is_protected(&self) -> bool {
        matches!(self.secret, Secret::Protected { .. })
    }

    /// The secret parameters, unlocked with `passphrase` when protected.
    fn secrets(&self, passphrase: &str) -> Option<Vec<Vec<u8>>> {
        match &self.secret {
            Secret::Clear(v) => Some(v.clone()),
            Secret::Protected {
                mode,
                salt,
                count,
                iv,
                ciphertext,
                aads,
            } => {
                let key = s2k_sha1(passphrase.as_bytes(), salt, *count)?;
                let plain = match mode.as_str() {
                    "openpgp-s2k3-sha1-aes-cbc" => decrypt_cbc(&key, iv, ciphertext)?,
                    "openpgp-s2k3-ocb-aes" => decrypt_ocb(&key, iv, ciphertext, aads)?,
                    _ => return None,
                };
                // `(((d ..) (p ..) (q ..) (u ..)) (hash sha1 ..))`, perhaps padded.
                let (sexp, _) = parse_sexp(&plain)?;
                let params = sexp.list()?.first()?.clone();
                let names = secret_names(&self.algo);
                let values = names
                    .iter()
                    .map(|n| params.field(n).and_then(Sexp::atom).map(<[u8]>::to_vec))
                    .collect::<Option<Vec<_>>>()?;
                // OCB authenticates; CBC gives noise with a wrong passphrase,
                // which does not parse as this.
                Some(values)
            }
        }
    }
}

/// What OCB may have authenticated: the key as the agent holds it, in
/// canonical form, without the protected part (the "hole") and perhaps
/// without `protected-at`, with or without the outer `(protected-private-key`
/// and, whole or cut where the hole was.
fn aad_candidates(kind: &[u8], parts: &[Sexp]) -> Vec<Vec<u8>> {
    fn write(s: &Sexp, out: &mut Vec<u8>) {
        match s {
            Sexp::Atom(a) => {
                out.extend(a.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(a);
            }
            Sexp::List(l) => {
                out.push(b'(');
                for x in l {
                    write(x, out);
                }
                out.push(b')');
            }
        }
    }
    let mut out = Vec::new();
    for wrapper in [None, Some(kind), Some(&b"private-key"[..])] {
        for keep_at in [true, false] {
            for close in [true, false] {
                let mut v = Vec::new();
                if let Some(w) = wrapper {
                    v.push(b'(');
                    write(&Sexp::Atom(w.to_vec()), &mut v);
                }
                v.push(b'(');
                write(&parts[0], &mut v);
                for e in &parts[1..] {
                    let name = e.list().and_then(|l| l.first()).and_then(Sexp::atom);
                    match name {
                        Some(b"protected") => continue,
                        Some(b"protected-at") if !keep_at => continue,
                        _ => write(e, &mut v),
                    }
                }
                if close {
                    v.push(b')');
                    if wrapper.is_some() {
                        v.push(b')');
                    }
                }
                out.push(v);
            }
        }
    }
    out
}

/// OpenPGP's iterated and salted S2K with SHA-1, 16 bytes: the passphrase
/// and the salt, repeated up to `count` bytes, hashed.
fn s2k_sha1(passphrase: &[u8], salt: &[u8], count: u64) -> Option<[u8; 16]> {
    if salt.len() != 8 || count > MAX_COUNT {
        return None;
    }
    let unit: Vec<u8> = salt.iter().chain(passphrase).copied().collect();
    let total = count.max(unit.len() as u64) as usize;
    let mut hash = Sha1::new();
    let mut left = total;
    while left > 0 {
        let n = left.min(unit.len());
        hash.update(&unit[..n]);
        left -= n;
    }
    let digest = hash.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    Some(key)
}

fn decrypt_cbc(key: &[u8; 16], iv: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::block_padding::NoPadding;
    if iv.len() != 16 || !ciphertext.len().is_multiple_of(16) {
        return None;
    }
    let mut buf = ciphertext.to_vec();
    cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv)
        .ok()?
        .decrypt_padded::<NoPadding>(&mut buf)
        .ok()?;
    Some(buf)
}

/// AES-128-OCB, 12-byte nonce, the 16-byte tag at the end of `ciphertext`;
/// the first of `aads` that authenticates gives the plain text.
fn decrypt_ocb(
    key: &[u8; 16],
    nonce: &[u8],
    ciphertext: &[u8],
    aads: &[Vec<u8>],
) -> Option<Vec<u8>> {
    use ocb3::aead::{Aead, KeyInit, Payload};
    let cipher = ocb3::Ocb3::<aes::Aes128>::new(key.into());
    let nonce = nonce.try_into().ok()?;
    aads.iter().find_map(|aad| {
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok()
    })
}

// ------------------------------------------------------------------ assembly

/// What [`secret_keys`] made of a GnuPG home.
#[derive(Debug, Default)]
pub struct Unlocked {
    /// Binary transferable secret keys, ready for [`super::pgp::KeyRing::add`],
    /// with which of the passphrases given opened them (`None`: none needed).
    pub keys: Vec<(Vec<u8>, Option<usize>)>,
    /// The protected keys of the agent no passphrase opened.
    pub locked: usize,
}

/// The OpenPGP secret keys of a GnuPG home: `agent` (the contents of each file
/// of `private-keys-v1.d`) matched, by public parameter, to the keys of
/// `kbx` (`pubring.kbx`), unlocked with the first of `passphrases` (or none)
/// that opens each one. A key nothing opens, or that has no public part, is
/// left out (and counted).
pub fn secret_keys(kbx: &[u8], agent: &[Vec<u8>], passphrases: &[String]) -> Unlocked {
    let parsed: Vec<AgentKey> = agent.iter().filter_map(|k| AgentKey::parse(k)).collect();
    // The secret parameters of each key that opens, by identity.
    let mut unlocked: Vec<Opened> = Vec::new();
    let mut locked = 0;
    for key in &parsed {
        let tries = std::iter::once((None, "")).chain(
            passphrases
                .iter()
                .enumerate()
                .map(|(i, p)| (Some(i), p.as_str())),
        );
        match tries
            .filter_map(|(i, pass)| key.secrets(pass).map(|s| (i, s)))
            .next()
        {
            Some((index, secret)) => unlocked.push((key.identity.clone(), secret, index)),
            None => locked += 1,
        }
    }
    let keys = keyblocks(kbx)
        .into_iter()
        .filter_map(|block| assemble(block, &unlocked))
        .collect();
    Unlocked { keys, locked }
}

/// An agent key opened: its identity, its secret parameters, the passphrase
/// (index) that opened it.
type Opened = (Vec<u8>, Vec<Vec<u8>>, Option<usize>);

/// The key block `public` as a secret key made of the keys of `unlocked` it
/// matches, `None` when its primary key has no secret here; with the
/// passphrase that opened its parts (the last one, if several did).
fn assemble(public: &[u8], unlocked: &[Opened]) -> Option<(Vec<u8>, Option<usize>)> {
    let used = std::cell::Cell::new(None::<usize>);
    let secret_of = |body: &[u8]| -> Option<Vec<u8>> {
        let id = public_identity(body)?;
        let (_, params, index) = unlocked.iter().find(|(i, _, _)| *i == id)?;
        used.set(used.get().max(*index));
        let mut secret = vec![0u8]; // S2K usage 0: not protected
        let mut sum = 0u16;
        for p in params {
            let m = mpi(p);
            for b in &m {
                sum = sum.wrapping_add(u16::from(*b));
            }
            secret.extend(m);
        }
        let mut out = body.to_vec();
        out.extend(secret);
        out.extend(sum.to_be_bytes());
        Some(out)
    };
    let mut out = Vec::new();
    let mut skipping = false;
    let mut primary = false;
    for (tag, _, body) in packets(public) {
        match tag {
            6 => {
                // The primary key must have its secret here.
                let secret = secret_of(body)?;
                out.extend(packet(5, &secret));
                primary = true;
                skipping = false;
            }
            14 => match secret_of(body) {
                Some(secret) => {
                    out.extend(packet(7, &secret));
                    skipping = false;
                }
                // A subkey with no secret here goes, and its binding signature.
                None => skipping = true,
            },
            2 if skipping => {}
            // GnuPG's own trust packets: not part of a transferable key.
            12 => {}
            _ => {
                skipping = false;
                // User ids, signatures and the like are kept as they are.
                out.extend(packet(tag, body));
            }
        }
    }
    primary.then_some((out, used.get()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/gnupg");

    fn store() -> (Vec<u8>, Vec<Vec<u8>>) {
        let kbx = std::fs::read(format!("{DIR}/pubring.kbx")).unwrap();
        let keys = std::fs::read_dir(format!("{DIR}/private-keys-v1.d"))
            .unwrap()
            .map(|e| std::fs::read(e.unwrap().path()).unwrap())
            .collect();
        (kbx, keys)
    }

    #[test]
    fn the_agents_files_parse_in_the_extended_format() {
        let (_, keys) = store();
        let parsed: Vec<_> = keys.iter().filter_map(|k| AgentKey::parse(k)).collect();
        assert_eq!(parsed.len(), 6);
        assert_eq!(parsed.iter().filter(|k| k.is_protected()).count(), 4);
    }

    #[test]
    fn keys_open_with_their_passphrase_only() {
        let (kbx, keys) = store();
        let none = secret_keys(&kbx, &keys, &[]);
        let both = secret_keys(&kbx, &keys, &["agent rsa".into(), "agent ecc".into()]);
        let wrong = secret_keys(&kbx, &keys, &["nope".into()]);
        // The key written without a passphrase opens with none.
        assert_eq!((none.keys.len(), none.locked), (1, 4));
        assert_eq!((both.keys.len(), both.locked), (3, 0));
        assert_eq!((wrong.keys.len(), wrong.locked), (1, 4));
    }

    #[test]
    fn a_damaged_file_never_panics() {
        let (kbx, keys) = store();
        for (n, key) in keys.iter().enumerate() {
            for cut in (0..key.len()).step_by(7) {
                let _ = AgentKey::parse(&key[..cut]);
            }
            let mut bad = key.clone();
            let at = (n * 31) % bad.len();
            bad[at] ^= 0x55;
            let _ = secret_keys(&kbx, &[bad], &["agent rsa".into()]);
        }
        for cut in (0..kbx.len()).step_by(13) {
            let _ = keyblocks(&kbx[..cut]);
        }
    }

    #[test]
    fn messages_open_with_the_keys_rebuilt_from_the_agents_store() {
        use crate::mail::pgp::{KeyRing, PublicRing};
        let (kbx, keys) = store();
        let pass = ["agent rsa".to_string(), "agent ecc".to_string()];
        let mut ring = KeyRing::default();
        for (k, _) in secret_keys(&kbx, &keys, &pass).keys {
            ring.add(&k, "gnupg");
        }
        for name in ["to-rsa", "to-ecc", "to-open"] {
            let data = std::fs::read(format!("{DIR}/{name}.asc")).unwrap();
            let got = ring
                .decrypt(&data, &[], &PublicRing::default())
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(
                String::from_utf8_lossy(&got.plaintext),
                format!("hello agent {}\n", &name[3..])
            );
        }
    }

    #[test]
    fn the_home_is_found_from_the_profile() {
        assert_eq!(
            homes("/Users/marc/Library/Thunderbird/Profiles/x.default")[0],
            "/Users/marc/.gnupg"
        );
        assert_eq!(
            homes("/Users/Marc/AppData/Roaming/Thunderbird/Profiles/x")[1],
            "/Users/Marc/AppData/Roaming/gnupg"
        );
        assert!(homes("/data/profile").is_empty());
        assert_eq!(
            user_home("/Users/ann/Documents/x.gpg").as_deref(),
            Some("/Users/ann")
        );
        assert_eq!(user_home("/root/x").as_deref(), Some("/root"));
        assert!(user_home("/data/x").is_none());
        assert!(thunderbird_profile_dirs("/home/ann/Documents/x.gpg")
            .contains(&"/home/ann/.thunderbird".to_string()));
        let (kbx, _) = store();
        assert_eq!(keyblocks(&kbx).len(), 3);
        assert!(!public_keyring(&kbx).is_empty());
    }

    #[test]
    fn a_key_of_gnupg_2_2_in_cbc_mode_opens() {
        use aes::cipher::{block_padding::NoPadding, BlockModeEncrypt};
        // The agent's plain text: `(((d ..)(p ..)(q ..)(u ..))(hash sha1 ..))`, padded to 16.
        let mut plain = b"(((1:d2:dd)(1:p2:pp)(1:q2:qq)(1:u2:uu))(4:hash4:sha120:".to_vec();
        plain.extend([7u8; 20]);
        plain.extend(b"))");
        let pad = (16 - plain.len() % 16) % 16;
        plain.extend(vec![0u8; pad]);
        let (salt, iv) = (*b"saltsalt", [3u8; 16]);
        let key = s2k_sha1(b"old gpg", &salt, 65536).unwrap();
        let mut cipher = plain.clone();
        let len = cipher.len();
        cbc::Encryptor::<aes::Aes128>::new_from_slices(&key, &iv)
            .unwrap()
            .encrypt_padded::<NoPadding>(&mut cipher, len)
            .unwrap();
        let mut file = b"(21:protected-private-key(3:rsa(1:n2:nn)(1:e1:e)(9:protected25:openpgp-s2k3-sha1-aes-cbc((4:sha18:saltsalt5:65536)16:".to_vec();
        file.extend(iv);
        file.extend(format!("){}:", cipher.len()).as_bytes());
        file.extend(cipher);
        file.extend(b")))");
        let key = AgentKey::parse(&file).expect("parses");
        assert!(key.is_protected());
        let got = key.secrets("old gpg").expect("opens");
        assert_eq!(
            got,
            vec![
                b"dd".to_vec(),
                b"pp".to_vec(),
                b"qq".to_vec(),
                b"uu".to_vec()
            ]
        );
        assert!(key.secrets("other").is_none());
    }
}
