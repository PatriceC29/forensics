//! OpenPGP in the mail reader: the secret keys a profile holds
//! (Thunderbird's `secring.gpg`, a GnuPG keyring) and the decryption of the
//! messages written to them. Pure Rust (the `pgp` crate, never GnuPG nor a
//! C library on evidence): the keys are read from the evidence's own files,
//! unlocked with the passphrases the case knows, and a message is decrypted in
//! memory -- nothing is written back, nothing leaves the case.
//!
//! A message is told apart in `message` (`PgpKind`); here it is opened:
//! [`armored_payload`] finds the encrypted block (PGP/MIME's `encrypted.asc`
//! or an inline armored body), [`recipients`] says which keys it was written
//! to, and [`KeyRing::decrypt`] tries the profile's keys and passphrases.

use std::io::Cursor;

use pgp::composed::{
    CleartextSignedMessage, DecryptionOptions, Deserializable, DetachedSignature, Esk, Message,
    SignedPublicKey, SignedSecretKey, TheRing,
};
use pgp::packet::Signature;
use pgp::types::{KeyDetails, Password, VerifyingKey};

/// A message read at most this long (the armor of a huge attachment).
const MAX_MESSAGE: usize = 128 * 1024 * 1024;
/// Plaintext produced at most.
const MAX_PLAIN: u64 = 256 * 1024 * 1024;
/// Keys read from one keyring at most.
const MAX_KEYS: usize = 2_000;

const BEGIN: &[u8] = b"-----BEGIN PGP MESSAGE-----";
const END: &[u8] = b"-----END PGP MESSAGE-----";

/// What is known of a secret key without unlocking it.
#[derive(Debug, Clone, PartialEq)]
pub struct KeyInfo {
    /// The primary key's fingerprint, upper-case hexadecimal.
    pub fingerprint: String,
    /// The long key ids (16 hex digits) of the primary key and its subkeys.
    pub key_ids: Vec<String>,
    pub user_ids: Vec<String>,
    /// Where the key was read from (a file's path).
    pub origin: String,
}

struct Entry {
    key: SignedSecretKey,
    info: KeyInfo,
    /// In a ring [`KeyRing::unlocked`] made: which of the passphrases it was
    /// given opened this key (`None`: none, or the empty one).
    opened_with: Option<usize>,
}

/// The secret keys of a profile.
#[derive(Default)]
pub struct KeyRing {
    entries: Vec<Entry>,
}

/// Why a message was not decrypted.
#[derive(Debug, Clone, PartialEq)]
pub enum Failure {
    /// Not an OpenPGP message, or damaged.
    NotReadable(String),
    /// The message is written to keys the ring does not hold.
    NoKey,
    /// The ring holds a key for it, none of the passphrases opens it.
    Passphrase,
    /// Anything else (an algorithm this build does not do, a damaged packet).
    Other(String),
}

/// A message decrypted.
#[derive(Debug, Clone)]
pub struct Decrypted {
    pub plaintext: Vec<u8>,
    /// The key that opened it (`None`: a passphrase alone did).
    pub key: Option<KeyInfo>,
    /// It also carries a signature.
    pub signed: bool,
    /// What checking that signature came to.
    pub signature: Option<Verification>,
    /// Which of the passphrases given opened the key or the message (`None`:
    /// the empty one).
    pub passphrase: Option<usize>,
}

/// What checking a signature came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// A key of the profile verifies it.
    Valid,
    /// The key it names is known and does not verify it: the text was changed
    /// after signing, or the signature is not for it.
    Invalid,
    /// The key it names is in no keyring of the profile.
    UnknownKey,
    /// Signed, but which key signed is not told (a signature inside an
    /// encrypted message): no key of the profile verifies it.
    Unverified,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Verification {
    pub verdict: Verdict,
    /// The key that checked it is the one the message itself carries in its
    /// `Autocrypt` header (the profile's keyrings did not have it).
    pub autocrypt: bool,
    /// The key owner's first user id, when the key is known.
    pub signer: Option<String>,
    pub fingerprint: Option<String>,
    /// The signing key's id, when the signature names it.
    pub key_id: Option<String>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn info_of(key: &SignedSecretKey, origin: &str) -> KeyInfo {
    let mut key_ids = vec![hex(key.primary_key.legacy_key_id().as_ref())];
    key_ids.extend(
        key.secret_subkeys
            .iter()
            .map(|s| hex(s.key.legacy_key_id().as_ref())),
    );
    KeyInfo {
        fingerprint: hex(key.primary_key.fingerprint().as_bytes()),
        key_ids,
        user_ids: key
            .details
            .users
            .iter()
            .map(|u| String::from_utf8_lossy(u.id.id()).into_owned())
            .collect(),
        origin: origin.to_string(),
    }
}

impl KeyRing {
    /// Adds the secret keys of `data` (a binary keyring or armored keys);
    /// returns how many were read. What is not a key is skipped.
    pub fn add(&mut self, data: &[u8], origin: &str) -> usize {
        let keys: Vec<SignedSecretKey> = if is_armored(data) {
            SignedSecretKey::from_armor_many(Cursor::new(data))
                .map(|(it, _)| it.flatten().take(MAX_KEYS).collect())
                .unwrap_or_default()
        } else {
            SignedSecretKey::from_bytes_many(Cursor::new(data))
                .map(|it| it.flatten().take(MAX_KEYS).collect())
                .unwrap_or_default()
        };
        let n = keys.len();
        for key in keys {
            let info = info_of(&key, origin);
            // The same key twice (a backup copy of the keyring): once.
            if !self
                .entries
                .iter()
                .any(|e| e.info.fingerprint == info.fingerprint)
            {
                self.entries.push(Entry {
                    key,
                    info,
                    opened_with: None,
                });
            }
        }
        n
    }

    /// [`Self::add`] for keys already unlocked by `passphrase` (an index in the
    /// list later given to [`Self::decrypt`]): a decryption says it opened them.
    pub fn add_unlocked(&mut self, data: &[u8], origin: &str, passphrase: Option<usize>) -> usize {
        let before = self.entries.len();
        let n = self.add(data, origin);
        for e in &mut self.entries[before..] {
            e.opened_with = passphrase;
        }
        n
    }

    /// Takes the keys of `other` this ring does not hold yet.
    pub fn merge(&mut self, other: KeyRing) {
        for e in other.entries {
            if !self
                .entries
                .iter()
                .any(|m| m.info.fingerprint == e.info.fingerprint)
            {
                self.entries.push(e);
            }
        }
    }

    /// A copy of the ring whose keys are unlocked, in memory only, with the
    /// first of `passphrases` (or none) that opens each part: unlocking a key
    /// costs most of a decryption (millions of hash rounds), and a mailbox of
    /// thousands of messages would pay it for each. A part nothing opens
    /// stays locked.
    pub fn unlocked(&self, passphrases: &[String]) -> KeyRing {
        let tries: Vec<Password> = std::iter::once(Password::empty())
            .chain(passphrases.iter().map(|p| Password::from(p.as_str())))
            .collect();
        let entries = self
            .entries
            .iter()
            .map(|e| {
                let mut key = e.key.clone();
                // The index in `tries` of what opened a part (0: the empty one).
                let mut opened = 0;
                if let Some(i) = tries
                    .iter()
                    .position(|pw| key.primary_key.remove_password(pw).is_ok())
                {
                    opened = opened.max(i);
                }
                for sub in &mut key.secret_subkeys {
                    if let Some(i) = tries
                        .iter()
                        .position(|pw| sub.key.remove_password(pw).is_ok())
                    {
                        opened = opened.max(i);
                    }
                }
                Entry {
                    key,
                    info: e.info.clone(),
                    opened_with: opened.checked_sub(1).or(e.opened_with),
                }
            })
            .collect();
        KeyRing { entries }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn keys(&self) -> impl Iterator<Item = &KeyInfo> {
        self.entries.iter().map(|e| &e.info)
    }

    /// The keys among the ring's that hold one of `key_ids`.
    pub fn holding(&self, key_ids: &[String]) -> Vec<&KeyInfo> {
        self.entries
            .iter()
            .filter(|e| e.info.key_ids.iter().any(|k| key_ids.contains(k)))
            .map(|e| &e.info)
            .collect()
    }

    /// Decrypts the armored or binary message `data` with the ring's keys,
    /// trying each `passphrases` entry on the keys that hold a recipient of
    /// the message (all of them when it names none) -- or on the message
    /// itself when it was written to a passphrase. A signature inside is
    /// checked against `publics`.
    pub fn decrypt(
        &self,
        data: &[u8],
        passphrases: &[String],
        publics: &PublicRing,
    ) -> Result<Decrypted, Failure> {
        if data.len() > MAX_MESSAGE {
            return Err(Failure::Other("message too large".into()));
        }
        // Dearmored once: every try below reads these bytes without a copy.
        let bin = binary(data).map_err(Failure::NotReadable)?;
        let mut plaintext = Vec::new();
        let meta = self.decrypt_core(
            recipients_of(&bin),
            has_symmetric_packet(&bin),
            &mut || parse_binary(&bin),
            passphrases,
            publics,
            &mut plaintext,
            MAX_PLAIN,
            false,
        )?;
        Ok(Decrypted {
            plaintext,
            key: meta.key,
            signed: meta.signed,
            signature: meta.signature,
            passphrase: meta.passphrase,
        })
    }

    /// [`Self::decrypt`] for a message too big to hold: read from `source` as
    /// a stream (binary or armored), the plain text written to `out` as it
    /// comes, at most `cap` bytes (a compressed message can be a bomb).
    pub fn decrypt_stream(
        &self,
        source: std::sync::Arc<dyn crate::datasource::DataSource>,
        passphrases: &[String],
        publics: &PublicRing,
        out: &mut dyn std::io::Write,
        cap: u64,
    ) -> Result<Meta, Failure> {
        use crate::datasource::reader::SourceReader;
        let head = source
            .read_range(0..source.len().min(1 << 20))
            .map_err(|e| Failure::NotReadable(e.to_string()))?;
        let h = header_of(&head)
            .ok_or_else(|| Failure::NotReadable("not an encrypted OpenPGP message".into()))?;
        let armored = h.armored;
        self.decrypt_core(
            h.recipients,
            h.symmetric,
            &mut || {
                let reader = SourceReader::new(source.clone());
                if armored {
                    Message::from_armor(reader)
                        .map(|(m, _)| m)
                        .map_err(|e| e.to_string())
                } else {
                    Message::from_bytes(reader).map_err(|e| e.to_string())
                }
            },
            passphrases,
            publics,
            out,
            cap,
            true,
        )
    }

    /// The decryption itself: `open` makes the message afresh each try (it
    /// reads the session keys; the encrypted data is read once a key opened
    /// them), `wanted` the key ids it is written to. `streaming`: a message
    /// with the old integrity check (SEIPD v1) is read as it comes instead of
    /// held whole in memory to be checked first -- its text reaches `out`
    /// before the check at its end, so the caller must discard `out` when this
    /// returns an error (the one who reads a message in memory need not: the
    /// check is done before anything is released).
    #[allow(clippy::too_many_arguments)]
    fn decrypt_core<'a>(
        &self,
        wanted: Vec<String>,
        symmetric: bool,
        open: &mut dyn FnMut() -> Result<Message<'a>, String>,
        passphrases: &[String],
        publics: &PublicRing,
        out: &mut dyn std::io::Write,
        cap: u64,
        streaming: bool,
    ) -> Result<Meta, Failure> {
        // GnuPG's own AEAD packets (OCB, the default of 2.4 and later) and
        // the old unprotected ones are read: this is evidence, and what
        // the writer's software produced is what there is to open.
        let mut options = DecryptionOptions::new().enable_gnupg_aead().enable_legacy();
        if streaming {
            options = options.set_seipdv1_read_mode(pgp::types::Seipdv1ReadMode::Streaming);
        }
        // Written to a passphrase: the passphrases are tried on the message.
        if symmetric {
            for (i, p) in passphrases.iter().enumerate() {
                let Ok(message) = open() else { break };
                let password = Password::from(p.as_str());
                let ring = TheRing {
                    message_password: vec![&password],
                    decrypt_options: options,
                    ..Default::default()
                };
                if let Ok((plain, _)) = message.decrypt_the_ring(ring, true) {
                    let (signed, signature) = finish_to(plain, publics, out, cap)?;
                    return Ok(Meta {
                        key: None,
                        signed,
                        signature,
                        passphrase: Some(i),
                    });
                }
            }
            if wanted.is_empty() {
                return Err(Failure::Passphrase);
            }
        }
        let candidates: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| {
                wanted.is_empty()
                    || wanted
                        .iter()
                        .any(|w| w == "0000000000000000" || e.info.key_ids.contains(w))
            })
            .collect();
        if candidates.is_empty() {
            return Err(Failure::NoKey);
        }
        // The empty passphrase too: a key made without one, or already unlocked.
        let tries: Vec<(Option<usize>, Password)> = std::iter::once((None, Password::empty()))
            .chain(
                passphrases
                    .iter()
                    .enumerate()
                    .map(|(i, p)| (Some(i), Password::from(p.as_str()))),
            )
            .collect();
        let mut last: Option<String> = None;
        for entry in &candidates {
            for (index, password) in &tries {
                let message = open().map_err(Failure::NotReadable)?;
                let ring = TheRing {
                    secret_keys: vec![&entry.key],
                    key_passwords: vec![password],
                    decrypt_options: options,
                    ..Default::default()
                };
                match message.decrypt_the_ring(ring, true).map(|(m, _)| m) {
                    // A key opened the session key: the data is read now, once.
                    Ok(plain) => {
                        let (signed, signature) = finish_to(plain, publics, out, cap)?;
                        return Ok(Meta {
                            key: Some(entry.info.clone()),
                            signed,
                            signature,
                            passphrase: index.or(entry.opened_with),
                        });
                    }
                    Err(e) => last = Some(e.to_string()),
                }
            }
        }
        // Nothing opened it. If no passphrase unlocks a key that holds a
        // recipient, a passphrase is what is missing; if one does, the message
        // itself would not decrypt.
        let unlockable = candidates
            .iter()
            .any(|e| tries.iter().any(|(_, pw)| unlocks(&e.key, pw, &wanted)));
        Err(match last {
            Some(why) if unlockable => Failure::Other(why),
            _ => Failure::Passphrase,
        })
    }
}

/// How a message was opened, its content apart.
#[derive(Debug, Clone)]
pub struct Meta {
    pub key: Option<KeyInfo>,
    pub signed: bool,
    pub signature: Option<Verification>,
    pub passphrase: Option<usize>,
}

/// Whether `password` opens a part of `key` that holds one of `wanted` (any
/// part when the message names none, or hides it); an unprotected part
/// always opens.
fn unlocks(key: &SignedSecretKey, password: &Password, wanted: &[String]) -> bool {
    let holds = |id: String| {
        wanted.is_empty() || wanted.iter().any(|w| w == "0000000000000000" || *w == id)
    };
    (holds(hex(key.primary_key.legacy_key_id().as_ref()))
        && key.primary_key.clone().remove_password(password).is_ok())
        || key.secret_subkeys.iter().any(|s| {
            holds(hex(s.key.legacy_key_id().as_ref()))
                && s.key.clone().remove_password(password).is_ok()
        })
}

/// Whether the message is written to a passphrase (a symmetric-key packet).
pub fn has_symmetric(data: &[u8]) -> bool {
    binary(data).is_ok_and(|b| has_symmetric_packet(&b))
}

fn has_symmetric_packet(bin: &[u8]) -> bool {
    match parse_binary(bin) {
        Ok(Message::Encrypted { esk, .. }) => esk
            .iter()
            .any(|e| matches!(e, Esk::SymKeyEncryptedSessionKey(_))),
        _ => false,
    }
}

/// What a decrypted message holds: decompressed (and perhaps again), read
/// to the end into `out` -- at most `cap` bytes, more being an error -- and,
/// when it carries a signature, checked against `publics`.
fn finish_to(
    mut plain: Message<'_>,
    publics: &PublicRing,
    out: &mut dyn std::io::Write,
    cap: u64,
) -> Result<(bool, Option<Verification>), Failure> {
    struct Limited<'o> {
        out: &'o mut dyn std::io::Write,
        left: u64,
    }
    impl std::io::Write for Limited<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if buf.len() as u64 > self.left {
                return Err(std::io::Error::other(
                    "the plain text is larger than the limit",
                ));
            }
            self.left -= buf.len() as u64;
            self.out.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.out.flush()
        }
    }
    for _ in 0..4 {
        if !plain.is_compressed() {
            break;
        }
        plain = plain
            .decompress()
            .map_err(|e| Failure::Other(e.to_string()))?;
    }
    let signed = plain.is_signed() || plain.is_one_pass_signed();
    std::io::copy(&mut plain, &mut Limited { out, left: cap })
        .map_err(|e| Failure::Other(e.to_string()))?;
    let signature = signed.then(|| publics.verify_message(&plain));
    Ok((signed, signature))
}

/// The public keys that check signatures: the profile's public keyrings and
/// the public part of its secret keys.
pub struct PublicRing {
    keys: Vec<std::sync::Arc<SignedPublicKey>>,
    /// The keys from this index on are the ones a message carried in its
    /// `Autocrypt` header ([`Self::with_carried`]), not the profile's.
    carried_from: usize,
}

impl Default for PublicRing {
    fn default() -> Self {
        PublicRing {
            keys: Vec::new(),
            carried_from: usize::MAX,
        }
    }
}

impl PublicRing {
    /// Adds the public keys of `data` (a binary or armored keyring); returns
    /// how many were read.
    pub fn add(&mut self, data: &[u8]) -> usize {
        let keys = public_keys(data);
        let n = keys.len();
        self.keys.extend(keys.into_iter().map(std::sync::Arc::new));
        n
    }

    /// Adds the keys of `other` (shared, not copied).
    pub fn extend(&mut self, other: &PublicRing) {
        self.keys.extend(other.keys.iter().cloned());
    }

    /// Adds the public part of every secret key of `ring`.
    pub fn add_public_of(&mut self, ring: &KeyRing) {
        self.keys.extend(
            ring.entries
                .iter()
                .map(|e| std::sync::Arc::new(e.key.to_public_key())),
        );
    }

    /// This ring and the keys `carried` (the binary keys of a message's
    /// `Autocrypt` headers, its own and its gossip), after the ring's:
    /// a signature they check says so ([`Verification::autocrypt`]), and a
    /// key the ring already holds is not added again. Cheap: the keys are shared.
    pub fn with_carried(&self, carried: &[Vec<u8>]) -> PublicRing {
        let mut ring = PublicRing {
            keys: self.keys.clone(),
            carried_from: self.keys.len(),
        };
        for data in carried {
            for key in public_keys(data) {
                let fingerprint = key.primary_key.fingerprint();
                if !ring
                    .keys
                    .iter()
                    .any(|k| k.primary_key.fingerprint() == fingerprint)
                {
                    ring.keys.push(std::sync::Arc::new(key));
                }
            }
        }
        if ring.keys.len() == self.keys.len() {
            ring.carried_from = usize::MAX;
        }
        ring
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    fn found(
        &self,
        index: usize,
        key: &SignedPublicKey,
        key_id: Option<String>,
        verdict: Verdict,
    ) -> Verification {
        Verification {
            autocrypt: index >= self.carried_from,
            verdict,
            signer: key
                .details
                .users
                .first()
                .map(|u| String::from_utf8_lossy(u.id.id()).into_owned()),
            fingerprint: Some(hex(key.primary_key.fingerprint().as_bytes())),
            key_id,
        }
    }

    /// Checks one signature over the text `content` makes (read afresh for each
    /// key tried) with the key it names.
    fn verify_signature<'c>(
        &self,
        sig: &Signature,
        content: &dyn Fn() -> Box<dyn std::io::Read + 'c>,
    ) -> Verification {
        let mut ids: Vec<String> = sig
            .issuer_key_id()
            .iter()
            .map(|k| hex(k.as_ref()))
            .collect();
        // A version 4 signature names its key by fingerprint too: its last 8 bytes.
        ids.extend(sig.issuer_fingerprint().iter().map(|f| {
            let b = f.as_bytes();
            hex(&b[b.len().saturating_sub(8)..])
        }));
        let mut named = None;
        for (index, key) in self.keys.iter().enumerate() {
            let id = hex(key.primary_key.legacy_key_id().as_ref());
            if ids.contains(&id) {
                named = Some(id.clone());
                if sig.verify(&key.primary_key, content()).is_ok() {
                    return self.found(index, key, Some(id), Verdict::Valid);
                }
            }
            for sub in &key.public_subkeys {
                let id = hex(sub.key.legacy_key_id().as_ref());
                if ids.contains(&id) {
                    named = Some(id.clone());
                    if sig.verify(&sub.key, content()).is_ok() {
                        return self.found(index, key, Some(id), Verdict::Valid);
                    }
                }
            }
        }
        match named {
            Some(id) => Verification {
                // Named by a key that does not verify it: whose key it is says
                // where it came from.
                autocrypt: self.keys.iter().enumerate().any(|(i, k)| {
                    i >= self.carried_from
                        && (hex(k.primary_key.legacy_key_id().as_ref()) == id
                            || k.public_subkeys
                                .iter()
                                .any(|s| hex(s.key.legacy_key_id().as_ref()) == id))
                }),
                verdict: Verdict::Invalid,
                signer: None,
                fingerprint: None,
                key_id: Some(id),
            },
            None => Verification {
                autocrypt: false,
                verdict: Verdict::UnknownKey,
                signer: None,
                fingerprint: None,
                key_id: ids.into_iter().next(),
            },
        }
    }

    /// A detached signature (armored or binary) over `content`.
    pub fn verify_detached(&self, signature: &[u8], content: &[u8]) -> Verification {
        self.verify_detached_with(signature, &|| Box::new(content))
    }

    /// A detached signature over a text of any size: `content` opens it (it is
    /// read once for each key that the signature names).
    pub fn verify_detached_with<'c>(
        &self,
        signature: &[u8],
        content: &dyn Fn() -> Box<dyn std::io::Read + 'c>,
    ) -> Verification {
        let parsed = if is_armored(signature) {
            DetachedSignature::from_armor_single(Cursor::new(signature)).map(|(s, _)| s)
        } else {
            DetachedSignature::from_bytes(Cursor::new(signature))
        };
        match parsed {
            Ok(sig) => self.verify_signature(&sig.signature, content),
            Err(_) => Verification {
                autocrypt: false,
                verdict: Verdict::Unverified,
                signer: None,
                fingerprint: None,
                key_id: None,
            },
        }
    }

    /// A clear-signed text (`-----BEGIN PGP SIGNED MESSAGE-----`).
    pub fn verify_cleartext(&self, text: &str) -> Verification {
        let Ok((message, _)) = CleartextSignedMessage::from_string(text) else {
            return Verification {
                autocrypt: false,
                verdict: Verdict::Unverified,
                signer: None,
                fingerprint: None,
                key_id: None,
            };
        };
        let signed = message.signed_text();
        let mut result = None;
        for sig in message.signatures() {
            let v = self.verify_signature(sig, &|| Box::new(signed.as_bytes()));
            let valid = v.verdict == Verdict::Valid;
            result = Some(v);
            if valid {
                break;
            }
        }
        result.unwrap_or(Verification {
            autocrypt: false,
            verdict: Verdict::Unverified,
            signer: None,
            fingerprint: None,
            key_id: None,
        })
    }

    /// The signature inside a message read to the end: valid when one of the
    /// ring's keys verifies it. A one-pass signature names its key, but
    /// the message does not hand it out: without a match nothing more is known.
    fn verify_message(&self, plain: &Message) -> Verification {
        let mut verifying: Vec<&dyn VerifyingKey> = Vec::new();
        let mut owner: Vec<(usize, &SignedPublicKey, String)> = Vec::new();
        for (index, key) in self.keys.iter().enumerate() {
            verifying.push(&key.primary_key);
            owner.push((index, key, hex(key.primary_key.legacy_key_id().as_ref())));
            for s in &key.public_subkeys {
                verifying.push(&s.key);
                owner.push((index, key, hex(s.key.legacy_key_id().as_ref())));
            }
        }
        if let Ok(results) = plain.verify_nested(&verifying) {
            for (r, (index, key, id)) in results.iter().zip(owner) {
                if matches!(r, pgp::composed::VerificationResult::Valid(_)) {
                    return self.found(index, key, Some(id), Verdict::Valid);
                }
            }
        }
        Verification {
            autocrypt: false,
            verdict: Verdict::Unverified,
            signer: None,
            fingerprint: None,
            key_id: None,
        }
    }
}

/// An armor marker near the start: the data is ASCII armored.
fn is_armored(data: &[u8]) -> bool {
    data.windows(10).take(4096).any(|w| w == b"-----BEGIN")
}

/// The binary form of a message: as it is, or dearmored -- leniently when a
/// client flattened the block (no line breaks, no blank line after the headers).
fn binary(data: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>, String> {
    use std::io::Read;
    if !is_armored(data) {
        return Ok(std::borrow::Cow::Borrowed(data));
    }
    let mut out = Vec::new();
    let read = pgp::armor::Dearmor::new(Cursor::new(data))
        .take(MAX_MESSAGE as u64)
        .read_to_end(&mut out);
    match read {
        Ok(_) if !out.is_empty() => Ok(std::borrow::Cow::Owned(out)),
        _ => lenient_armor(data)
            .map(std::borrow::Cow::Owned)
            .ok_or_else(|| match read {
                Err(e) => e.to_string(),
                Ok(_) => "empty armor".to_string(),
            }),
    }
}

/// A binary message, read in place.
fn parse_binary(bin: &[u8]) -> Result<Message<'_>, String> {
    Message::from_bytes(Cursor::new(bin)).map_err(|e| e.to_string())
}

/// The binary message of an armored block read without its line structure:
/// the characters between the markers, whitespace dropped, the checksum
/// (`=` and four characters) cut off, decoded. Armor headers (`Version: ...`)
/// glued to the data cannot be told from it: only a block with none is read.
fn lenient_armor(data: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine;
    let text = std::str::from_utf8(data).ok()?;
    let start = text.find("-----BEGIN PGP MESSAGE-----")? + "-----BEGIN PGP MESSAGE-----".len();
    let end = text.find("-----END PGP MESSAGE-----")?;
    let body: String = text.get(start..end)?.split_whitespace().collect();
    // `=XXXX` closes the block (the CRC-24); the padding `=` come before it.
    let body = match body.len().checked_sub(5) {
        Some(at) if body.as_bytes()[at] == b'=' => &body[..at],
        _ => &body[..],
    };
    let body = body.trim_end_matches('=');
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(body)
        .ok()
}

/// The key ids (16 hex digits) a message is encrypted to; `0000000000000000`
/// stands for a recipient left hidden.
pub fn recipients(data: &[u8]) -> Vec<String> {
    binary(data).map_or_else(|_| Vec::new(), |b| recipients_of(&b))
}

fn recipients_of(bin: &[u8]) -> Vec<String> {
    let Ok(message) = parse_binary(bin) else {
        return Vec::new();
    };
    match message {
        Message::Encrypted { esk, .. } => esk
            .iter()
            .filter_map(|e| match e {
                Esk::PublicKeyEncryptedSessionKey(k) => k.id().ok().map(|id| hex(id.as_ref())),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The signature of a message that is signed but not encrypted, checked
/// against `publics`: PGP/MIME's `multipart/signed` (a detached signature over
/// the first part, headers included) or a clear-signed body. `None` when the
/// message is neither.
pub fn signature_of(raw: &[u8], publics: &PublicRing) -> Option<Verification> {
    use mail_parser::MimeHeaders;
    let message = mail_parser::MessageParser::default().parse(raw)?;
    let signed_mime = message.content_type().is_some_and(|ct| {
        ct.ctype().eq_ignore_ascii_case("multipart")
            && ct
                .subtype()
                .is_some_and(|s| s.eq_ignore_ascii_case("signed"))
            && ct
                .attribute("protocol")
                .is_some_and(|p| p.to_ascii_lowercase().contains("pgp"))
    });
    if signed_mime {
        let mail_parser::PartType::Multipart(children) = &message.parts.first()?.body else {
            return None;
        };
        let (content, signature) = (
            message.parts.get(*children.first()? as usize)?,
            message.parts.get(*children.get(1)? as usize)?,
        );
        let from = content.raw_header_offset() as usize;
        let to = (content.raw_end_offset() as usize).min(raw.len());
        let signed = raw.get(from..to)?;
        let sig = signature.contents();
        // RFC 3156: the part, line breaks as CRLF, without the one before the
        // boundary -- tried with and without it, parsers differ on where a part ends.
        let canonical = canonical_crlf(signed);
        let trimmed = canonical
            .strip_suffix(b"\r\n")
            .map(<[u8]>::to_vec)
            .unwrap_or_else(|| canonical.clone());
        let check = |ring: &PublicRing| {
            let first = ring.verify_detached(sig, &trimmed);
            if first.verdict == Verdict::Valid || trimmed == canonical {
                return first;
            }
            let second = ring.verify_detached(sig, &canonical);
            if second.verdict == Verdict::Valid {
                second
            } else {
                first
            }
        };
        // The signer's key may be the one the message carries in its `Autocrypt`
        // header (the sender's own), after the profile's keyrings.
        let from = message
            .from()
            .and_then(|a| a.first())
            .and_then(|a| a.address())
            .unwrap_or_default();
        let carried = super::autocrypt::keys_of(raw, from);
        return Some(if carried.is_empty() {
            check(publics)
        } else {
            check(&publics.with_carried(&carried))
        });
    }
    // A clear-signed body, in the text the message shows.
    for part in &message.parts {
        let text = String::from_utf8_lossy(part.contents());
        if let Some(start) = text.find("-----BEGIN PGP SIGNED MESSAGE-----") {
            let rest = &text[start..];
            let end = rest
                .find("-----END PGP SIGNATURE-----")
                .map_or(rest.len(), |e| e + "-----END PGP SIGNATURE-----".len());
            return Some(publics.verify_cleartext(&rest[..end]));
        }
    }
    None
}

/// `data` with every line break a CRLF.
fn canonical_crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 40);
    let mut prev = 0u8;
    for &b in data {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

/// What a file that starts an encrypted OpenPGP message says without any key.
#[derive(Debug, Clone, PartialEq)]
pub struct Header {
    /// The key ids it is encrypted to (`0000000000000000`: hidden).
    pub recipients: Vec<String>,
    /// Written to a passphrase (a symmetric-key packet).
    pub symmetric: bool,
    /// ASCII armored (`.asc`), not binary (`.gpg`, `.pgp`).
    pub armored: bool,
}

/// The first bytes of a binary encrypted message: a packet header whose tag
/// is a session key (public-key 1, symmetric-key 3) or encrypted data
/// (9, 18, 20) -- never a bare literal or a key.
fn binary_starts_encrypted(head: &[u8]) -> bool {
    let Some(&b) = head.first() else { return false };
    if b & 0x80 == 0 {
        return false;
    }
    let tag = if b & 0x40 != 0 {
        b & 0x3F
    } else {
        (b >> 2) & 0x0F
    };
    matches!(tag, 1 | 3 | 9 | 18 | 20)
}

/// The packets at the start of an armored block, decoded from its first
/// characters (a block cut short, or too big to read whole, still gives them).
fn armored_prefix(head: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine;
    let text = String::from_utf8_lossy(head);
    let at = text.find("-----BEGIN PGP MESSAGE-----")?;
    let mut lines = text[at..].lines().skip(1);
    // Armor headers (`Version: ...`) end at the first blank line.
    let mut first = lines.next()?;
    if first.contains(':') {
        for l in lines.by_ref() {
            if l.trim().is_empty() {
                break;
            }
        }
        first = lines.next()?;
    }
    let mut b64 = String::new();
    for l in std::iter::once(first).chain(lines) {
        let l = l.trim();
        if l.starts_with('=') || l.starts_with('-') {
            break;
        }
        b64.extend(
            l.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/'),
        );
        if b64.len() > 64 * 1024 {
            break;
        }
    }
    b64.truncate(b64.len() / 4 * 4);
    base64::engine::general_purpose::STANDARD.decode(b64).ok()
}

/// What a file of OpenPGP material is, told from its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// An encrypted message (`.gpg`, `.pgp`, armored `.asc`).
    Message,
    /// Public keys (a `.asc` export, `pubring.gpg`).
    PublicKeys,
    /// Secret keys (`secring.gpg`, an exported secret key).
    SecretKeys,
    /// A detached signature (`.sig`, `.asc` beside its file).
    Signature,
}

/// What an OpenPGP file is, `None` for anything else.
pub fn file_kind(head: &[u8]) -> Option<FileKind> {
    let at = |marker: &[u8]| head.windows(marker.len()).take(4096).any(|w| w == marker);
    if at(b"-----BEGIN PGP MESSAGE-----") {
        return header_of(head).map(|_| FileKind::Message);
    }
    if at(b"-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        return Some(FileKind::PublicKeys);
    }
    if at(b"-----BEGIN PGP PRIVATE KEY BLOCK-----") {
        return Some(FileKind::SecretKeys);
    }
    if at(b"-----BEGIN PGP SIGNATURE-----") {
        return Some(FileKind::Signature);
    }
    if is_armored(head) {
        return None;
    }
    let b = *head.first()?;
    if b & 0x80 == 0 {
        return None;
    }
    let tag = if b & 0x40 != 0 {
        b & 0x3F
    } else {
        (b >> 2) & 0x0F
    };
    match tag {
        1 | 3 | 9 | 18 | 20 => header_of(head).map(|_| FileKind::Message),
        6 if !public_keys(head).is_empty() => Some(FileKind::PublicKeys),
        5 if !secret_details(head, "").is_empty() => Some(FileKind::SecretKeys),
        2 if signature_info(head).is_some() => Some(FileKind::Signature),
        _ => None,
    }
}

/// What `head` (the first bytes of a file) says of an encrypted OpenPGP
/// message, `None` when it is not one (a key, a signature, anything else).
pub fn header_of(head: &[u8]) -> Option<Header> {
    let armored = head
        .windows(27)
        .take(4096)
        .any(|w| w == b"-----BEGIN PGP MESSAGE-----");
    let packets: std::borrow::Cow<[u8]> = if armored {
        armored_prefix(head)?.into()
    } else if binary_starts_encrypted(head) {
        head.into()
    } else {
        return None;
    };
    if !binary_starts_encrypted(&packets) {
        return None;
    }
    // The session keys come first, each a small complete packet; the data
    // packet that follows (cut short or huge) is not read.
    let mut recipients = Vec::new();
    let mut symmetric = false;
    for (tag, _, body) in super::gnupg::packets(&packets) {
        match tag {
            1 => recipients.push(match body.first() {
                // Version 3: the key id. Version 6: the first 8 bytes of the
                // key's fingerprint, when it is named at all.
                Some(3) if body.len() >= 10 => hex(&body[1..9]),
                Some(6) => match body.get(1) {
                    Some(&n) if n >= 9 => body.get(3..11).map_or_else(|| "0".repeat(16), hex),
                    _ => "0".repeat(16),
                },
                _ => continue,
            }),
            3 => symmetric = true,
            _ => break,
        }
    }
    (symmetric || !recipients.is_empty()).then_some(Header {
        recipients,
        symmetric,
        armored,
    })
}

/// The first armored `PGP MESSAGE` block in `text`, as bytes.
pub fn armored_payload(text: &[u8]) -> Option<Vec<u8>> {
    let start = text.windows(BEGIN.len()).position(|w| w == BEGIN)?;
    let rest = &text[start..];
    let end = rest.windows(END.len()).position(|w| w == END)? + END.len();
    Some(rest[..end].to_vec())
}

/// The public keys of `data` (a binary or armored keyring), at most [`MAX_KEYS`].
fn public_keys(data: &[u8]) -> Vec<SignedPublicKey> {
    if is_armored(data) {
        SignedPublicKey::from_armor_many(Cursor::new(data))
            .map(|(it, _)| it.flatten().take(MAX_KEYS).collect())
            .unwrap_or_default()
    } else {
        SignedPublicKey::from_bytes_many(Cursor::new(data))
            .map(|it| it.flatten().take(MAX_KEYS).collect())
            .unwrap_or_default()
    }
}

/// The keys the message `raw` carries in its own `Autocrypt` header (the
/// sender's), to check a signature inside it: see [`PublicRing::with_carried`].
pub fn autocrypt_keys_of_sender(raw: &[u8]) -> Vec<Vec<u8>> {
    super::autocrypt::keys_of_sender(raw)
}

/// What a detached signature says of itself, without any key.
#[derive(Debug, Clone, PartialEq)]
pub struct SignatureInfo {
    /// The key ids it names (16 hex digits).
    pub key_ids: Vec<String>,
    /// The fingerprints it names, upper-case hexadecimal.
    pub fingerprints: Vec<String>,
    /// `binary document`, `text document`...
    pub kind: String,
    pub hash: String,
    /// `YYYY-MM-DD HH:MM:SS` UTC.
    pub created: Option<String>,
    pub armored: bool,
}

/// A detached signature (armored or binary), read.
pub fn signature_info(data: &[u8]) -> Option<SignatureInfo> {
    let armored = is_armored(data);
    let sig = if armored {
        DetachedSignature::from_armor_single(Cursor::new(data)).map(|(s, _)| s)
    } else {
        DetachedSignature::from_bytes(Cursor::new(data))
    }
    .ok()?
    .signature;
    Some(SignatureInfo {
        key_ids: sig
            .issuer_key_id()
            .iter()
            .map(|k| hex(k.as_ref()))
            .collect(),
        fingerprints: sig
            .issuer_fingerprint()
            .iter()
            .map(|f| hex(f.as_bytes()))
            .collect(),
        kind: sig.typ().map_or_else(String::new, |t| format!("{t:?}")),
        hash: sig
            .hash_alg()
            .map_or_else(String::new, |h| format!("{h:?}")),
        created: sig
            .created()
            .and_then(|t| crate::dates::text(i64::from(t.as_secs()))),
        armored,
    })
}

/// The secret keys of `data` (a binary or armored keyring) in detail, without
/// unlocking any.
pub fn secret_details(data: &[u8], origin: &str) -> Vec<PublicDetail> {
    let mut ring = KeyRing::default();
    ring.add(data, origin);
    ring.entries
        .iter()
        .map(|e| PublicDetail {
            info: e.info.clone(),
            created: crate::dates::text(i64::from(e.key.primary_key.created_at().as_secs())),
            algorithm: format!("{:?}", e.key.primary_key.algorithm()),
        })
        .collect()
}

/// A public key with what a listing of keys says of it.
#[derive(Debug, Clone, PartialEq)]
pub struct PublicDetail {
    pub info: KeyInfo,
    /// When the key was made, `YYYY-MM-DD HH:MM:SS` UTC.
    pub created: Option<String>,
    /// The primary key's algorithm (`RSA`, `EdDSALegacy`...).
    pub algorithm: String,
}

/// The public keys of `data` (a binary or armored keyring) in detail.
pub fn public_details(data: &[u8], origin: &str) -> Vec<PublicDetail> {
    let keys = public_keys(data);
    public_infos(data, origin)
        .into_iter()
        .zip(keys.iter())
        .map(|(info, key)| PublicDetail {
            info,
            created: crate::dates::text(i64::from(key.primary_key.created_at().as_secs())),
            algorithm: format!("{:?}", key.primary_key.algorithm()),
        })
        .collect()
}

/// The user id of each public key of `data` (a binary or armored keyring),
/// by long key id, subkeys included: how a recipient key id is named.
pub fn public_names(data: &[u8]) -> std::collections::HashMap<String, String> {
    let keys = public_keys(data);
    let mut out = std::collections::HashMap::new();
    for key in keys {
        let Some(user) = key.details.users.first() else {
            continue;
        };
        let name = String::from_utf8_lossy(user.id.id()).into_owned();
        out.insert(hex(key.primary_key.legacy_key_id().as_ref()), name.clone());
        for sub in &key.public_subkeys {
            out.insert(hex(sub.key.legacy_key_id().as_ref()), name.clone());
        }
    }
    out
}

/// The public keys of `data` (a binary or armored keyring), named without
/// being checked: what the profile's information lists.
pub fn public_infos(data: &[u8], origin: &str) -> Vec<KeyInfo> {
    public_keys(data)
        .iter()
        .map(|key| {
            let mut key_ids = vec![hex(key.primary_key.legacy_key_id().as_ref())];
            key_ids.extend(
                key.public_subkeys
                    .iter()
                    .map(|s| hex(s.key.legacy_key_id().as_ref())),
            );
            KeyInfo {
                fingerprint: hex(key.primary_key.fingerprint().as_bytes()),
                key_ids,
                user_ids: key
                    .details
                    .users
                    .iter()
                    .map(|u| String::from_utf8_lossy(u.id.id()).into_owned())
                    .collect(),
                origin: origin.to_string(),
            }
        })
        .collect()
}

impl KeyRing {
    /// The summaries of the keys read.
    pub fn infos(&self) -> Vec<KeyInfo> {
        self.entries.iter().map(|e| e.info.clone()).collect()
    }
}

/// The armored encrypted block of a message, found where the message keeps
/// it once decoded (PGP/MIME's `encrypted.asc` part, an inline body), else
/// anywhere in the raw text.
pub fn payload_of(raw: &[u8]) -> Option<Vec<u8>> {
    if let Some(m) = mail_parser::MessageParser::default().parse(raw) {
        for part in &m.parts {
            if let Some(found) = armored_payload(part.contents()) {
                return Some(found);
            }
        }
    }
    armored_payload(raw)
}

/// Header fields of a message that describe its (encrypted) body: replaced
/// by the decrypted entity's own.
const BODY_HEADERS: &[&str] = &[
    "content-type",
    "content-transfer-encoding",
    "content-disposition",
    "content-description",
    "content-id",
    "mime-version",
];

/// `(name, whole field with its continuation lines)` of a header block.
fn fields(block: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    for line in block.split_inclusive(|&b| b == b'\n') {
        let text = line.trim_ascii_end();
        if text.is_empty() {
            continue;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if let Some(last) = out.last_mut() {
                last.1.extend_from_slice(line);
            }
        } else if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = String::from_utf8_lossy(&line[..colon])
                .trim()
                .to_ascii_lowercase();
            out.push((name, line.to_vec()));
        }
    }
    out
}

/// Where the header block ends: `(end of the headers, start of the body)`.
fn split(raw: &[u8]) -> (usize, usize) {
    for (i, w) in raw.windows(2).enumerate() {
        if w == b"\n\n" {
            return (i + 1, i + 2);
        }
        if raw.get(i..i + 4) == Some(b"\r\n\r\n") {
            return (i + 2, i + 4);
        }
    }
    (raw.len(), raw.len())
}

/// Whether `plain` starts with a header block that makes it a MIME entity
/// (as PGP/MIME's does), not just a body.
fn is_entity(plain: &[u8]) -> bool {
    let (end, _) = split(plain);
    let f = fields(&plain[..end]);
    !f.is_empty()
        && f.iter().all(|(n, _)| !n.contains(' ') && !n.is_empty())
        && f.iter()
            .any(|(n, _)| n == "content-type" || n == "mime-version" || n == "subject")
}

/// The protected headers (Subject, From, To, ...) of a `multipart/signed`
/// entity: the header fields of its first part when that part says
/// `protected-headers`, without the ones describing a body.
fn signed_part_headers(head: &[u8], body: &[u8]) -> Vec<(String, Vec<u8>)> {
    let content_type = fields(head)
        .into_iter()
        .find(|(n, _)| n == "content-type")
        .map(|(_, f)| String::from_utf8_lossy(&f).into_owned())
        .unwrap_or_default();
    if !content_type
        .to_ascii_lowercase()
        .contains("multipart/signed")
    {
        return Vec::new();
    }
    let lower = content_type.to_ascii_lowercase();
    let Some(at) = lower.find("boundary=") else {
        return Vec::new();
    };
    let rest = content_type[at + 9..].trim_start();
    let boundary: String = match rest.strip_prefix('"') {
        Some(q) => q.chars().take_while(|&c| c != '"').collect(),
        None => rest
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != ';')
            .collect(),
    };
    if boundary.is_empty() {
        return Vec::new();
    }
    let marker = format!("--{boundary}");
    let Some(start) = body
        .windows(marker.len())
        .position(|w| w == marker.as_bytes())
    else {
        return Vec::new();
    };
    let Some(eol) = body[start..].iter().position(|&b| b == b'\n') else {
        return Vec::new();
    };
    let part = &body[start + eol + 1..];
    let (end, _) = split(part);
    let part_fields = fields(&part[..end]);
    let protected = part_fields.iter().any(|(n, f)| {
        n == "content-type"
            && String::from_utf8_lossy(f)
                .to_ascii_lowercase()
                .contains("protected-headers")
    });
    if !protected {
        return Vec::new();
    }
    part_fields
        .into_iter()
        .filter(|(n, _)| !BODY_HEADERS.contains(&n.as_str()))
        .collect()
}

/// The message as it reads once decrypted: the original's headers, those
/// describing its body replaced by the decrypted entity's (its protected
/// headers win), then the entity's body -- or, for an inline message, the
/// decrypted text as a plain-text body. `note` is added as a header.
pub fn decrypted_message(outer: &[u8], plain: &[u8], note: &str) -> Vec<u8> {
    let outer = if outer.starts_with(b"From ") {
        outer
            .iter()
            .position(|&b| b == b'\n')
            .map_or(outer, |i| &outer[i + 1..])
    } else {
        outer
    };
    let (head_end, _) = split(outer);
    let entity = is_entity(plain);
    let (inner_head, inner_body): (&[u8], &[u8]) = if entity {
        let (e, b) = split(plain);
        (&plain[..e], &plain[b..])
    } else {
        (&[], plain)
    };
    // Signed then encrypted: the protected headers are those of the signed
    // content (the first part of the `multipart/signed`), not the entity's own.
    let protected = signed_part_headers(inner_head, inner_body);
    let defined: Vec<String> = fields(inner_head)
        .into_iter()
        .chain(protected.iter().cloned())
        .map(|(n, _)| n)
        .collect();
    let mut out = Vec::new();
    for (name, field) in fields(&outer[..head_end]) {
        if BODY_HEADERS.contains(&name.as_str()) || defined.contains(&name) {
            continue;
        }
        out.extend_from_slice(field.trim_ascii_end());
        out.extend_from_slice(b"\r\n");
    }
    for (_, field) in &protected {
        out.extend_from_slice(field.trim_ascii_end());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("X-Forensics-Decrypted: {note}\r\n").as_bytes());
    if entity {
        out.extend_from_slice(b"MIME-Version: 1.0\r\n");
        for (_, field) in fields(inner_head) {
            out.extend_from_slice(field.trim_ascii_end());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(inner_body);
    } else {
        let text = match std::str::from_utf8(plain) {
            Ok(t) => t.to_string(),
            Err(_) => crate::viewer::decode_codepage(plain, 1252),
        };
        out.extend_from_slice(
            b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
        );
        out.extend_from_slice(text.as_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = include_bytes!("../../testdata/pgp/test.sec.asc");
    const PUBLIC: &[u8] = include_bytes!("../../testdata/pgp/test.pub.asc");
    const ENTITY: &[u8] = include_bytes!("../../testdata/pgp/inner.eml.asc");
    const INLINE: &[u8] = include_bytes!("../../testdata/pgp/inline.asc");
    const INNER: &[u8] = include_bytes!("../../testdata/pgp/inner.eml");
    /// Made with GnuPG in a throwaway home: a test key, its passphrase is this.
    const PASS: &str = "correct horse";
    const KEY_ID: &str = "5CCAC98F65D81CED";

    fn ring() -> KeyRing {
        let mut r = KeyRing::default();
        assert_eq!(r.add(SECRET, "test.sec.asc"), 1);
        r
    }

    #[test]
    fn a_ring_names_its_keys_without_unlocking_them() {
        let r = ring();
        let k = r.keys().next().unwrap();
        assert_eq!(k.fingerprint, "E5F2B378700E6382F39E9D426A00C15D75C55E92");
        assert!(k.key_ids.contains(&KEY_ID.to_string()), "{:?}", k.key_ids);
        assert_eq!(k.user_ids, ["Test Key <test@example.org>"]);
        assert_eq!(r.holding(&[KEY_ID.to_string()]).len(), 1);
        assert!(r.holding(&["0000000000000001".into()]).is_empty());
        // The same keys read again are not added twice.
        let mut again = ring();
        assert_eq!(again.add(SECRET, "copy"), 1);
        assert_eq!(again.keys().count(), 1);
    }

    #[test]
    fn an_unlocked_copy_opens_messages_without_any_passphrase() {
        let open = ring().unlocked(&["wrong".into(), PASS.into()]);
        let ok = open
            .decrypt(ENTITY, &[], &PublicRing::default())
            .expect("decrypts");
        assert_eq!(ok.plaintext, INNER);
        // It still says which passphrase opened the key: the second given.
        assert_eq!(ok.passphrase, Some(1));
        // The original stays locked.
        assert_eq!(
            ring()
                .decrypt(ENTITY, &[], &PublicRing::default())
                .unwrap_err(),
            Failure::Passphrase
        );
        // Nothing opens a key: it stays locked.
        let shut = ring().unlocked(&["wrong".into()]);
        assert_eq!(
            shut.decrypt(ENTITY, &[], &PublicRing::default())
                .unwrap_err(),
            Failure::Passphrase
        );
    }

    #[test]
    fn a_block_flattened_by_a_mail_client_is_still_read() {
        // The armor with its line breaks, its headers and blank line gone.
        let text = std::str::from_utf8(ENTITY).unwrap();
        let begin = "-----BEGIN PGP MESSAGE-----";
        let end = "-----END PGP MESSAGE-----";
        let body: String = text
            .split(begin)
            .nth(1)
            .unwrap()
            .split(end)
            .next()
            .unwrap()
            .lines()
            .filter(|l| !l.contains(':') || l.starts_with('='))
            .collect::<Vec<_>>()
            .join("");
        let flat = format!("{begin}{body}{end}");
        assert!(!flat.contains('\n'));
        assert!(Message::from_armor(Cursor::new(flat.as_bytes().to_vec())).is_err());
        assert_eq!(recipients(flat.as_bytes()), [KEY_ID]);
        let ok = ring()
            .decrypt(flat.as_bytes(), &[PASS.into()], &PublicRing::default())
            .expect("decrypts");
        assert_eq!(ok.plaintext, INNER);
    }

    const SYMMETRIC: &[u8] = include_bytes!("../../testdata/pgp/symmetric.asc");
    const SIGNED_ENCRYPTED: &[u8] = include_bytes!("../../testdata/pgp/inner-signed.asc");
    const SIGNED_PART: &[u8] = include_bytes!("../../testdata/pgp/signed-part.txt");
    const SIGNED_PART_SIG: &[u8] = include_bytes!("../../testdata/pgp/signed-part.asc");
    const CLEARSIGNED: &str = include_str!("../../testdata/pgp/clearsigned.asc");
    const SIGNING_KEY_ID: &str = "B65AC639A7A75AED";

    fn publics() -> PublicRing {
        let mut p = PublicRing::default();
        assert_eq!(p.add(PUBLIC), 1);
        p
    }

    #[test]
    fn a_message_written_to_a_passphrase_alone_opens_with_it() {
        // No key at all in the ring: the passphrases are tried on the message.
        let none = KeyRing::default();
        let ok = none
            .decrypt(
                SYMMETRIC,
                &["wrong".into(), "open sesame".into()],
                &PublicRing::default(),
            )
            .expect("decrypts");
        assert_eq!(ok.plaintext, INNER);
        assert!(ok.key.is_none());
        assert_eq!(ok.passphrase, Some(1));
        assert_eq!(
            none.decrypt(SYMMETRIC, &["wrong".into()], &PublicRing::default())
                .unwrap_err(),
            Failure::Passphrase
        );
        assert_eq!(
            none.decrypt(SYMMETRIC, &[], &PublicRing::default())
                .unwrap_err(),
            Failure::Passphrase
        );
    }

    #[test]
    fn a_signature_inside_an_encrypted_message_is_checked() {
        let r = ring();
        let open = r
            .decrypt(SIGNED_ENCRYPTED, &[PASS.into()], &publics())
            .expect("decrypts");
        assert_eq!(open.plaintext, INNER);
        assert!(open.signed);
        let v = open.signature.unwrap();
        assert_eq!(v.verdict, Verdict::Valid);
        assert_eq!(v.signer.as_deref(), Some("Test Key <test@example.org>"));
        assert_eq!(
            v.fingerprint.as_deref(),
            Some("E5F2B378700E6382F39E9D426A00C15D75C55E92")
        );
        // Without the public key nothing is told but that it is signed.
        let blind = r
            .decrypt(SIGNED_ENCRYPTED, &[PASS.into()], &PublicRing::default())
            .unwrap();
        assert_eq!(blind.signature.unwrap().verdict, Verdict::Unverified);
        // The envelope carried the sender's key in its `Autocrypt` header: it
        // checks the signature inside, and the verdict says whose key it was.
        let mut key = Vec::new();
        {
            use std::io::Read;
            ::pgp::armor::Dearmor::new(Cursor::new(PUBLIC))
                .read_to_end(&mut key)
                .unwrap();
        }
        let carried = PublicRing::default().with_carried(&[key.clone()]);
        let v = r
            .decrypt(SIGNED_ENCRYPTED, &[PASS.into()], &carried)
            .unwrap()
            .signature
            .unwrap();
        assert_eq!((v.verdict, v.autocrypt), (Verdict::Valid, true), "{v:?}");
        // A key the ring already holds is the ring's, not told as carried.
        let both = publics().with_carried(&[key]);
        let v = r
            .decrypt(SIGNED_ENCRYPTED, &[PASS.into()], &both)
            .unwrap()
            .signature
            .unwrap();
        assert_eq!((v.verdict, v.autocrypt), (Verdict::Valid, false));
        // An unsigned message has no verdict.
        assert!(r
            .decrypt(ENTITY, &[PASS.into()], &publics())
            .unwrap()
            .signature
            .is_none());
    }

    #[test]
    fn a_detached_signature_is_valid_invalid_or_of_an_unknown_key() {
        let p = publics();
        let v = p.verify_detached(SIGNED_PART_SIG, SIGNED_PART);
        assert_eq!(v.verdict, Verdict::Valid);
        assert_eq!(v.signer.as_deref(), Some("Test Key <test@example.org>"));
        assert_eq!(v.key_id.as_deref(), Some(SIGNING_KEY_ID));
        // The text changed after signing.
        let altered = p.verify_detached(
            SIGNED_PART_SIG,
            b"Content-Type: text/plain\r\n\r\nHello, forged.",
        );
        assert_eq!(altered.verdict, Verdict::Invalid);
        assert_eq!(altered.key_id.as_deref(), Some(SIGNING_KEY_ID));
        // The signer's key is not in the ring.
        let unknown = PublicRing::default().verify_detached(SIGNED_PART_SIG, SIGNED_PART);
        assert_eq!(unknown.verdict, Verdict::UnknownKey);
        assert_eq!(unknown.key_id.as_deref(), Some(SIGNING_KEY_ID));
        // Not a signature at all.
        assert_eq!(
            p.verify_detached(b"junk", SIGNED_PART).verdict,
            Verdict::Unverified
        );
    }

    #[test]
    fn signed_messages_are_checked_as_mail_has_them() {
        let sig = std::str::from_utf8(SIGNED_PART_SIG).unwrap();
        let part = std::str::from_utf8(SIGNED_PART).unwrap();
        let mime = |part: &str| {
            format!(
                "From: a@x.org\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
                 Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha512; boundary=\"signed-9f3a\"\r\n\r\n\
                 --signed-9f3a\r\n{part}\r\n--signed-9f3a\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n{sig}\r\n--signed-9f3a--\r\n"
            )
        };
        let p = publics();
        let v = signature_of(mime(part).as_bytes(), &p).unwrap();
        assert_eq!(v.verdict, Verdict::Valid, "{v:?}");
        assert_eq!(v.signer.as_deref(), Some("Test Key <test@example.org>"));
        // Line feeds only (an mbox written by Unix tools): still the same text.
        let lf = mime(part).replace("\r\n", "\n");
        assert_eq!(
            signature_of(lf.as_bytes(), &p).unwrap().verdict,
            Verdict::Valid
        );
        // Altered after signing.
        let forged = mime(&part.replace("signed", "forged"));
        assert_eq!(
            signature_of(forged.as_bytes(), &p).unwrap().verdict,
            Verdict::Invalid
        );
        assert_eq!(
            signature_of(mime(part).as_bytes(), &PublicRing::default())
                .unwrap()
                .verdict,
            Verdict::UnknownKey
        );
        // No keyring has the signer's key, but the message carries it in its
        // `Autocrypt` header (the sender's own): it checks the signature.
        let mut key = Vec::new();
        {
            use std::io::Read;
            ::pgp::armor::Dearmor::new(Cursor::new(PUBLIC))
                .read_to_end(&mut key)
                .unwrap();
        }
        let ac = |addr: &str| {
            use base64::Engine;
            format!(
                "Autocrypt: addr={addr}; keydata={}\r\n",
                base64::engine::general_purpose::STANDARD.encode(&key)
            )
        };
        let carried = mime(part).replacen(
            "From: a@x.org\r\n",
            &format!("From: a@x.org\r\n{}", ac("a@x.org")),
            1,
        );
        let v = signature_of(carried.as_bytes(), &PublicRing::default()).unwrap();
        assert_eq!((v.verdict, v.autocrypt), (Verdict::Valid, true), "{v:?}");
        assert_eq!(v.signer.as_deref(), Some("Test Key <test@example.org>"));
        // The profile's own keyring comes first: not told as the header's.
        assert!(!signature_of(carried.as_bytes(), &p).unwrap().autocrypt);
        // A header of another address is nobody's key for this sender.
        let other = mime(part).replacen(
            "From: a@x.org\r\n",
            &format!("From: a@x.org\r\n{}", ac("evil@x.org")),
            1,
        );
        assert_eq!(
            signature_of(other.as_bytes(), &PublicRing::default())
                .unwrap()
                .verdict,
            Verdict::UnknownKey
        );
        // A forged text stays forged with the carried key.
        let forged_carried = mime(&part.replace("signed", "forged")).replacen(
            "From: a@x.org\r\n",
            &format!("From: a@x.org\r\n{}", ac("a@x.org")),
            1,
        );
        let v = signature_of(forged_carried.as_bytes(), &PublicRing::default()).unwrap();
        assert_eq!((v.verdict, v.autocrypt), (Verdict::Invalid, true), "{v:?}");
        // A clear-signed body.
        let inline = format!("From: a@x.org\r\nSubject: s\r\n\r\n{CLEARSIGNED}");
        assert_eq!(
            signature_of(inline.as_bytes(), &p).unwrap().verdict,
            Verdict::Valid
        );
        // Not signed.
        assert!(signature_of(b"Subject: x\r\n\r\nhello", &p).is_none());
    }

    #[test]
    fn a_clear_signed_text_is_checked() {
        let p = publics();
        assert_eq!(p.verify_cleartext(CLEARSIGNED).verdict, Verdict::Valid);
        let forged = CLEARSIGNED.replace("Texte signé", "Texte forgé");
        assert_eq!(p.verify_cleartext(&forged).verdict, Verdict::Invalid);
        assert_eq!(
            PublicRing::default().verify_cleartext(CLEARSIGNED).verdict,
            Verdict::UnknownKey
        );
        assert_eq!(
            p.verify_cleartext("plain text").verdict,
            Verdict::Unverified
        );
    }

    #[test]
    fn a_message_says_who_it_is_written_to() {
        assert_eq!(recipients(ENTITY), [KEY_ID]);
        assert!(recipients(b"not a message").is_empty());
    }

    #[test]
    fn the_right_passphrase_opens_a_message_and_the_wrong_ones_do_not() {
        let r = ring();
        let ok = r
            .decrypt(
                ENTITY,
                &["wrong".into(), PASS.into()],
                &PublicRing::default(),
            )
            .expect("decrypts");
        assert_eq!(ok.plaintext, INNER);
        assert_eq!(
            ok.key.unwrap().fingerprint,
            "E5F2B378700E6382F39E9D426A00C15D75C55E92"
        );
        assert_eq!(
            r.decrypt(ENTITY, &["wrong".into()], &PublicRing::default())
                .unwrap_err(),
            Failure::Passphrase
        );
        assert_eq!(
            r.decrypt(ENTITY, &[], &PublicRing::default()).unwrap_err(),
            Failure::Passphrase
        );
        // A body written inline.
        let inline = r
            .decrypt(INLINE, &[PASS.into()], &PublicRing::default())
            .unwrap();
        assert_eq!(inline.plaintext, b"Corps en ligne chiffr\xc3\xa9\n");
    }

    #[test]
    fn a_message_for_a_key_the_ring_lacks_is_no_key() {
        assert_eq!(
            KeyRing::default()
                .decrypt(ENTITY, &[PASS.into()], &PublicRing::default())
                .unwrap_err(),
            Failure::NoKey
        );
        assert!(matches!(
            ring().decrypt(b"nothing PGP here", &[PASS.into()], &PublicRing::default()),
            Err(Failure::NotReadable(_)) | Err(Failure::NoKey)
        ));
    }

    #[test]
    fn public_keys_name_their_recipients() {
        let names = public_names(PUBLIC);
        assert_eq!(
            names.get(KEY_ID).map(String::as_str),
            Some("Test Key <test@example.org>")
        );
    }

    #[test]
    fn the_block_is_found_in_a_pgp_mime_message_and_an_inline_one() {
        let armor = std::str::from_utf8(ENTITY).unwrap();
        let mime = format!(
            "From: a@x.org\r\nSubject: ...\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"B\"\r\n\r\n\
             --B\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\
             --B\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\r\n{armor}\r\n--B--\r\n"
        );
        let found = payload_of(mime.as_bytes()).unwrap();
        assert!(found.starts_with(BEGIN) && found.ends_with(END));
        assert_eq!(recipients(&found), [KEY_ID]);
        let inline = format!(
            "Subject: x\r\n\r\nhello\r\n{}\r\nbye",
            std::str::from_utf8(INLINE).unwrap()
        );
        assert!(payload_of(inline.as_bytes()).is_some());
        assert!(payload_of(b"Subject: x\r\n\r\nnothing").is_none());
    }

    #[test]
    fn the_decrypted_entity_replaces_the_body_and_its_headers_win() {
        let outer = b"From \nTo: b@x.org\nSubject: ...\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"\nMIME-Version: 1.0\n\nignored";
        let merged = decrypted_message(outer, INNER, "OpenPGP");
        let m = mail_parser::MessageParser::default()
            .parse(&merged)
            .unwrap();
        assert_eq!(m.subject(), Some("protected"));
        assert_eq!(
            m.to().and_then(|a| a.first()).and_then(|a| a.address()),
            Some("b@x.org")
        );
        assert_eq!(
            m.body_text(0).as_deref().map(str::trim),
            Some("Le message secret.")
        );
        assert!(String::from_utf8_lossy(&merged).contains("X-Forensics-Decrypted: OpenPGP"));
        assert!(!String::from_utf8_lossy(&merged).contains("multipart/encrypted"));
        // An inline message: the text becomes the body.
        let inline = decrypted_message(b"Subject: s\r\n\r\nbody", "caf\u{e9}".as_bytes(), "x");
        let m = mail_parser::MessageParser::default()
            .parse(&inline)
            .unwrap();
        assert_eq!(m.subject(), Some("s"));
        assert_eq!(m.body_text(0).as_deref(), Some("caf\u{e9}"));
    }

    #[test]
    fn the_protected_headers_of_a_signed_then_encrypted_message_win() {
        // Thunderbird signs then encrypts: the subject sits in the signed
        // content's first part, the entity itself only has multipart/signed.
        let outer = b"Subject: ...\nTo: b@x.org\nContent-Type: multipart/encrypted\n\nignored";
        let plain = b"Content-Type: multipart/signed; micalg=pgp-sha256;\r\n protocol=\"application/pgp-signature\"; boundary=\"sig-1\"\r\n\r\n--sig-1\r\nContent-Type: multipart/mixed; boundary=\"mix-2\";\r\n protected-headers=\"v1\"\r\nSubject: Re: the real one\r\n\r\n--mix-2\r\nContent-Type: text/plain\r\n\r\nsecret body\r\n--mix-2--\r\n\r\n--sig-1\r\nContent-Type: application/pgp-signature\r\n\r\nsig\r\n--sig-1--\r\n";
        let merged = decrypted_message(outer, plain, "OpenPGP");
        let m = mail_parser::MessageParser::default()
            .parse(&merged)
            .unwrap();
        assert_eq!(m.subject(), Some("Re: the real one"));
        assert_eq!(
            m.to().and_then(|a| a.first()).and_then(|a| a.address()),
            Some("b@x.org")
        );
        assert_eq!(
            crate::mail::message::summarize_head(&merged).subject,
            "Re: the real one"
        );
        // A signed part that does not say protected-headers is not trusted for headers.
        let plain = String::from_utf8_lossy(plain).replace("protected-headers", "x-other");
        let merged = decrypted_message(outer, plain.as_bytes(), "OpenPGP");
        assert_eq!(crate::mail::message::summarize_head(&merged).subject, "...");
    }

    #[test]
    fn a_message_is_decrypted_as_a_stream_to_a_writer() {
        use crate::datasource::memory::BytesSource;
        use std::io::Read;
        let src = |bytes: &[u8]| -> std::sync::Arc<dyn crate::datasource::DataSource> {
            std::sync::Arc::new(BytesSource::new(bytes.to_vec()))
        };
        let mut binary = Vec::new();
        ::pgp::armor::Dearmor::new(Cursor::new(ENTITY))
            .read_to_end(&mut binary)
            .unwrap();
        for (what, bytes) in [("armored", ENTITY.to_vec()), ("binary", binary)] {
            let mut out = Vec::new();
            let meta = ring()
                .decrypt_stream(
                    src(&bytes),
                    &["wrong".into(), PASS.into()],
                    &PublicRing::default(),
                    &mut out,
                    1 << 20,
                )
                .unwrap_or_else(|e| panic!("{what}: {e:?}"));
            assert_eq!(out, INNER, "{what}");
            assert_eq!(meta.passphrase, Some(1), "{what}");
            assert!(meta.key.is_some());
        }
        // A message altered after being written is an error at the end of the
        // stream (the integrity check), never a decrypted text taken for good.
        let mut bin = Vec::new();
        ::pgp::armor::Dearmor::new(Cursor::new(ENTITY))
            .read_to_end(&mut bin)
            .unwrap();
        let at = bin.len() - 3;
        bin[at] ^= 0x55;
        let r = ring().decrypt_stream(
            src(&bin),
            &[PASS.into()],
            &PublicRing::default(),
            &mut Vec::new(),
            1 << 20,
        );
        assert!(matches!(r, Err(Failure::Other(_))), "{r:?}");
        // A limit smaller than the plain text is an error, never a cut text.
        let mut out = Vec::new();
        let r = ring().decrypt_stream(
            src(ENTITY),
            &[PASS.into()],
            &PublicRing::default(),
            &mut out,
            10,
        );
        assert!(matches!(r, Err(Failure::Other(_))), "{r:?}");
        // No passphrase, or not a message at all.
        let r = ring().decrypt_stream(
            src(ENTITY),
            &[],
            &PublicRing::default(),
            &mut Vec::new(),
            1 << 20,
        );
        assert_eq!(r.unwrap_err(), Failure::Passphrase);
        let r = ring().decrypt_stream(
            src(b"plain text"),
            &[],
            &PublicRing::default(),
            &mut Vec::new(),
            1 << 20,
        );
        assert!(matches!(r, Err(Failure::NotReadable(_))));
        // The same message, written to a passphrase alone.
        let sym = include_bytes!("../../testdata/pgp/symmetric.asc");
        let mut out = Vec::new();
        let meta = KeyRing::default()
            .decrypt_stream(
                src(sym),
                &["open sesame".into()],
                &PublicRing::default(),
                &mut out,
                1 << 20,
            )
            .unwrap();
        assert_eq!((out.as_slice(), meta.passphrase), (INNER, Some(0)));
    }

    /// `FORENSICS_PGP_BIG=<an encrypted file>`, `FORENSICS_PGP_PASS=<its
    /// passphrase>`: a big file decrypted as a stream, hashed as it comes --
    /// the memory it takes is the point (run it under `/usr/bin/time -l`).
    #[test]
    #[ignore]
    fn real_big_file_streams() {
        use sha2::{Digest, Sha256};
        let (Ok(path), Ok(pass)) = (
            std::env::var("FORENSICS_PGP_BIG"),
            std::env::var("FORENSICS_PGP_PASS"),
        ) else {
            return;
        };
        struct Hashing(Sha256, u64);
        impl std::io::Write for Hashing {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.update(b);
                self.1 += b.len() as u64;
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let src: std::sync::Arc<dyn crate::datasource::DataSource> = std::sync::Arc::new(
            crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path))
                .unwrap(),
        );
        let started = std::time::Instant::now();
        let mut out = Hashing(Sha256::new(), 0);
        let meta = KeyRing::default()
            .decrypt_stream(src, &[pass], &PublicRing::default(), &mut out, 64 << 30)
            .unwrap();
        let digest: String = out
            .0
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        println!(
            "{} bytes in {:?}, sha256 {}, passphrase {:?}",
            out.1,
            started.elapsed(),
            &digest[..16],
            meta.passphrase
        );
    }

    #[test]
    fn damaged_messages_never_panic() {
        let r = ring();
        for cut in (0..ENTITY.len()).step_by(7) {
            let _ = r.decrypt(&ENTITY[..cut], &[PASS.into()], &PublicRing::default());
            let _ = recipients(&ENTITY[..cut]);
        }
        let mut noisy = ENTITY.to_vec();
        for i in (60..noisy.len()).step_by(11) {
            noisy[i] = noisy[i].wrapping_add(1);
        }
        let _ = r.decrypt(&noisy, &[PASS.into()], &PublicRing::default());
        let _ = public_names(&PUBLIC[..PUBLIC.len() / 2]);
        let mut half = KeyRing::default();
        half.add(&SECRET[..SECRET.len() / 2], "cut");
    }

    /// `FORENSICS_PGP_DIR=<folder with secring.gpg, encrypted-openpgp-passphrase.txt,
    /// key4.db and a mailbox file mbox>`: opens the profile's keys the way the
    /// application does and decrypts each message of the mailbox.
    #[test]
    #[ignore]
    fn real_profile_messages_decrypt() {
        let Ok(dir) = std::env::var("FORENSICS_PGP_DIR") else {
            return;
        };
        let read = |name: &str| std::fs::read(std::path::Path::new(&dir).join(name)).unwrap();
        let mut ring = KeyRing::default();
        println!(
            "KEYS read: {}",
            ring.add(&read("secring.gpg"), "secring.gpg")
        );
        for k in ring.keys() {
            println!("  {} {:?} {:?}", k.fingerprint, k.key_ids, k.user_ids);
        }
        // The passphrase Thunderbird keeps for its keyring, under the profile's key.
        let key4 = crate::sqlite::Database::open(
            std::sync::Arc::new(crate::datasource::memory::BytesSource::new(read("key4.db"))),
            None,
        )
        .unwrap();
        let material = crate::mail::nss::KeyMaterial::read(&key4).unwrap();
        let login_key = material.unlock("").expect("empty master password");
        let blob = String::from_utf8(read("encrypted-openpgp-passphrase.txt")).unwrap();
        let pass = login_key.decrypt(blob.trim());
        println!("PASSPHRASE found: {}", pass.is_some());
        let passphrases: Vec<String> = pass.into_iter().collect();

        let mbox = read("mbox");
        let text = String::from_utf8_lossy(&mbox).into_owned();
        let mut n = 0;
        for block in text.split("\nFrom ") {
            let Some(payload) = armored_payload(block.as_bytes()) else {
                continue;
            };
            n += 1;
            let ids = recipients(&payload);
            let started = std::time::Instant::now();
            match ring.decrypt(&payload, &passphrases, &PublicRing::default()) {
                Ok(d) => println!(
                    "#{n} to {ids:?}: DECRYPTED {} bytes by {} in {:?}\n{}",
                    d.plaintext.len(),
                    d.key
                        .as_ref()
                        .map(|k| k.fingerprint.clone())
                        .unwrap_or_default(),
                    started.elapsed(),
                    String::from_utf8_lossy(&d.plaintext)
                        .chars()
                        .take(300)
                        .collect::<String>()
                ),
                Err(f) => println!("#{n} to {ids:?}: {f:?}"),
            }
        }
    }
}
