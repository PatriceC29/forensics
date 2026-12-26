//! Opening an OpenPGP message of the Mail view: the secret keys the message's
//! own profile holds (`secring.gpg`, Thunderbird's keyring), the passphrases
//! the case knows for them -- the one Thunderbird keeps itself
//! (`encrypted-openpgp-passphrase.txt`, sealed with the profile's `key4.db` /
//! `key3.db`, opened by the empty or a known master password) and the case's
//! secrets -- and the decryption, in memory (`forensics_core::mail::pgp`).
//! Nothing is written to the evidence or to the case; the message is shown
//! decrypted and says by which key and passphrase.

use std::sync::Arc;

use forensics_core::case::file_refs;
use forensics_core::case::mail_query::MessageRow;
use forensics_core::datasource::memory::BytesSource;
use forensics_core::filesystem::FileSystem;
use forensics_core::mail::nss::KeyMaterial;
use forensics_core::mail::pgp::{self, Failure, KeyRing};
use serde::Serialize;

use crate::commands::filesystem_commands::mount_volume;
use crate::state::{AppState, SourceId};

/// Thunderbird profiles of a user read at most, for one of their files.
const MAX_PROFILES: usize = 16;
/// Key files of the GnuPG agent read at most.
const MAX_AGENT_KEYS: usize = 1000;
/// Bytes of one agent key file read at most (an RSA-4096 key is ~4 KB).
const MAX_AGENT_KEY: u64 = 64 * 1024;

/// A keyring or key store read at most this long.
const MAX_FILE: u64 = 64 * 1024 * 1024;

/// What opening a message came to, for the reader.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PgpDto {
    /// `openpgp`, or `smime` (opened with the case's certificates).
    pub scheme: &'static str,
    /// `decrypted`, `signed` (signed, not encrypted), `noKey` (written to keys the
    /// profile does not hold),
    /// `passphrase` (a key is there, no passphrase known opens it),
    /// `noKeyring` (the profile has no secret keyring) or `failed`.
    pub state: &'static str,
    pub recipients: Vec<PgpRecipientDto>,
    /// The key that opened it.
    pub key: Option<PgpKeyDto>,
    /// `profile` (the passphrase Thunderbird keeps), `case` (a secret of the
    /// case) or `empty`.
    pub passphrase_from: Option<&'static str>,
    pub signed: bool,
    /// What checking the signature of the message (inside the encrypted one, or
    /// of a signed message) came to.
    pub signature: Option<PgpSignatureDto>,
    /// Written to a passphrase alone, not to keys.
    pub symmetric: bool,
    pub detail: Option<String>,
}

/// A signature checked against the profile's public keys.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PgpSignatureDto {
    /// `valid`, `invalid` (the key is known, the text is not what was signed),
    /// `unknownKey` (the signer's key is in no keyring of the profile) or
    /// `unverified` (no key of the profile verifies it).
    pub verdict: &'static str,
    /// The key that checked it is the one the message carries in its
    /// `Autocrypt` header.
    pub autocrypt: bool,
    pub signer: Option<String>,
    pub fingerprint: Option<String>,
    pub key_id: Option<String>,
}

fn signature_dto(v: pgp::Verification) -> PgpSignatureDto {
    PgpSignatureDto {
        verdict: match v.verdict {
            pgp::Verdict::Valid => "valid",
            pgp::Verdict::Invalid => "invalid",
            pgp::Verdict::UnknownKey => "unknownKey",
            pgp::Verdict::Unverified => "unverified",
        },
        autocrypt: v.autocrypt,
        signer: v.signer,
        fingerprint: v.fingerprint,
        key_id: v.key_id,
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PgpRecipientDto {
    pub key_id: String,
    /// Whose key it is, when a keyring of the profile says.
    pub name: Option<String>,
    /// The profile holds the secret key.
    pub held: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PgpKeyDto {
    pub fingerprint: String,
    pub user_ids: Vec<String>,
    pub origin: String,
}

/// The message as the reader will show it, and what that took.
pub(crate) struct Opened {
    /// The decrypted message when it was, else the stored one.
    pub bytes: Vec<u8>,
    pub dto: PgpDto,
}

fn read_profile_file(
    state: &AppState,
    source_id: SourceId,
    row: &MessageRow,
    root: &str,
    name: &str,
) -> Option<Vec<u8>> {
    let path = format!("{root}/{name}");
    let found = state
        .with_case(|case| file_refs::find_by_path(case.connection(), row.source_id, &path))
        .ok()?
        .ok()??;
    let fs = mount_volume(state, source_id).ok()?;
    let file = fs.open_entry(&path, found.address.as_deref()).ok()?;
    file.read_range(0..file.len().min(MAX_FILE)).ok()
}

/// What the user's GnuPG home holds that opens messages: the agent's keys
/// (`private-keys-v1.d`) with `pubring.kbx`, and the legacy keyrings.
pub(crate) struct GnuPgHome {
    origin: String,
    kbx: Option<Vec<u8>>,
    agent_keys: Vec<Vec<u8>>,
    secring: Option<Vec<u8>>,
    pubring: Option<Vec<u8>>,
}

/// The GnuPG home of the user whose mail profile is `root`, on the volume `fs`.
pub(crate) fn gnupg_home(fs: &dyn FileSystem, root: &str) -> Option<GnuPgHome> {
    let read_at_most = |path: &str, max: u64| {
        let file = fs.open_file(path).ok()?;
        file.read_range(0..file.len().min(max)).ok()
    };
    let read = |path: &str| read_at_most(path, MAX_FILE);
    for home in forensics_core::mail::gnupg::homes(root) {
        let keys_dir = format!("{home}/private-keys-v1.d");
        let agent_keys: Vec<Vec<u8>> = fs
            .read_dir(&keys_dir)
            .unwrap_or_default()
            .iter()
            .filter(|e| !e.is_dir && e.name.ends_with(".key"))
            .take(MAX_AGENT_KEYS)
            .filter_map(|e| read_at_most(&format!("{keys_dir}/{}", e.name), MAX_AGENT_KEY))
            .collect();
        let found = GnuPgHome {
            kbx: read(&format!("{home}/pubring.kbx")),
            secring: read(&format!("{home}/secring.gpg")),
            pubring: read(&format!("{home}/pubring.gpg")),
            agent_keys,
            origin: home,
        };
        if found.secring.is_some() || !found.agent_keys.is_empty() {
            return Some(found);
        }
    }
    None
}

/// The Thunderbird profiles of the user whose folder `path` is in, on the
/// volume `fs`: the folders under their profiles' parent that hold a
/// keyring or a `prefs.js`.
pub(crate) fn thunderbird_profiles(fs: &dyn FileSystem, path: &str) -> Vec<String> {
    let mut out = Vec::new();
    for parent in forensics_core::mail::gnupg::thunderbird_profile_dirs(path) {
        for entry in fs.read_dir(&parent).unwrap_or_default() {
            if entry.is_dir && out.len() < MAX_PROFILES {
                let root = format!("{parent}/{}", entry.name);
                let has = |name: &str| fs.open_file(&format!("{root}/{name}")).is_ok();
                if has("secring.gpg") || has("prefs.js") {
                    out.push(root);
                }
            }
        }
    }
    out
}

/// A profile of the files of `root` read straight from the volume `fs`.
pub(crate) fn profile_on_volume(
    fs: &dyn FileSystem,
    root: &str,
    case_passwords: &[String],
) -> Profile {
    let read = |name: &str| {
        let file = fs.open_file(&format!("{root}/{name}")).ok()?;
        file.read_range(0..file.len().min(MAX_FILE)).ok()
    };
    Profile::load(&read, root, case_passwords)
}

/// The profile's key store (`key4.db`, else the legacy `key3.db`).
fn key_material(files: &[(&str, Vec<u8>)]) -> Option<KeyMaterial> {
    for (name, bytes) in files {
        if *name == "key4.db" {
            // With its journal, when the profile has one.
            let wal = files
                .iter()
                .find(|(n, _)| *n == "key4.db-wal")
                .map(|(_, b)| {
                    Arc::new(BytesSource::new(b.clone()))
                        as Arc<dyn forensics_core::datasource::DataSource>
                });
            let db = forensics_core::sqlite::Database::open(
                Arc::new(BytesSource::new(bytes.clone())),
                wal,
            )
            .ok()?;
            return KeyMaterial::read(&db).ok();
        }
        if *name == "key3.db" {
            return KeyMaterial::read_key3(bytes).ok();
        }
    }
    None
}

/// Opens `raw` (message `row` of volume `source_id`) when it carries an
/// OpenPGP encrypted block; `None` for any other message.
pub(crate) fn open(
    state: &AppState,
    source_id: SourceId,
    row: &MessageRow,
    raw: &[u8],
) -> Option<Opened> {
    open_typed(state, source_id, row, raw, None)
}

/// [`open`], also trying a passphrase the user just typed.
pub(crate) fn open_typed(
    state: &AppState,
    source_id: SourceId,
    row: &MessageRow,
    raw: &[u8],
    typed: Option<&str>,
) -> Option<Opened> {
    // Cheap first: most messages have nothing to open (the Mail treatment
    // marked the ones that use OpenPGP or S/MIME).
    row.pgp.as_ref()?;
    if let Some(opened) = smime_opened(raw) {
        return Some(opened);
    }
    let profile = mail_profile(state, source_id, row, typed)?;
    opened_by(&profile, raw)
}

/// `raw` opened when it is an S/MIME encrypted message: with the keys of the
/// case's certificates, not the profile's.
fn smime_opened(raw: &[u8]) -> Option<Opened> {
    use forensics_core::mail::smime::{self, Outcome};
    let (_, keys) = forensics_core::crypto::case_keys::get();
    let (recipients, outcome) = smime::open(raw, &keys)?;
    let recipients: Vec<PgpRecipientDto> = recipients
        .into_iter()
        .map(|r| PgpRecipientDto {
            key_id: r.key_id.unwrap_or_else(|| r.serial.clone()),
            name: (!r.issuer.is_empty()).then(|| format!("{} n° {}", r.issuer, r.serial)),
            held: false,
        })
        .collect();
    let dto = |state: &'static str, detail: Option<String>| PgpDto {
        scheme: "smime",
        state,
        recipients: recipients.clone(),
        key: None,
        passphrase_from: None,
        signed: false,
        signature: None,
        symmetric: false,
        detail,
    };
    Some(match outcome {
        Outcome::Decrypted { bytes, key, signed } => Opened {
            bytes,
            dto: PgpDto {
                key: Some(PgpKeyDto {
                    fingerprint: keys[key].thumbprint.clone(),
                    user_ids: vec![keys[key].subject.clone()],
                    origin: String::new(),
                }),
                signed,
                ..dto("decrypted", None)
            },
        },
        Outcome::NoKey => Opened {
            bytes: raw.to_vec(),
            dto: dto("noKey", None),
        },
        Outcome::Failed(why) => Opened {
            bytes: raw.to_vec(),
            dto: dto("failed", Some(why)),
        },
    })
}

/// `raw` decrypted when it is an S/MIME message a key of the case's certificates
/// opens (what the treatments read: its subject, its words).
pub(crate) fn smime_decrypted(raw: &[u8]) -> Option<Vec<u8>> {
    let (_, keys) = forensics_core::crypto::case_keys::get();
    match forensics_core::mail::smime::open(raw, &keys)?.1 {
        forensics_core::mail::smime::Outcome::Decrypted { bytes, .. } => Some(bytes),
        _ => None,
    }
}

/// The OpenPGP keys of message `row`'s mail profile (and the user's GnuPG
/// home), unlocked with the case's passphrases and `typed`; kept for the
/// next message of the same profile.
fn mail_profile(
    state: &AppState,
    source_id: SourceId,
    row: &MessageRow,
    typed: Option<&str>,
) -> Option<Arc<Profile>> {
    let root = forensics_core::mail::locate(&row.file_path)?.profile_root;
    let mut case_passwords = state
        .with_case(|case| forensics_core::case::secrets::password_candidates(case.connection()))
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    case_passwords.extend(forensics_core::crypto::document_passwords::session());
    case_passwords.extend(typed.map(str::to_string));
    // The keys read and unlocked once for the profile, not for each message
    // shown: a new secret of the case (or a typed passphrase) makes a new key.
    let key = std::iter::once(source_id.to_string())
        .chain([root.clone()])
        .chain(case_passwords.iter().cloned())
        .collect::<Vec<_>>()
        .join("\u{1}");
    Some(state.pgp_profile(key, || {
        let gnupg = mount_volume(state, source_id)
            .ok()
            .and_then(|fs| gnupg_home(&*fs, &root));
        let profile = Profile::load(
            &|name| read_profile_file(state, source_id, row, &root, name),
            &root,
            &case_passwords,
        );
        // The passphrase Thunderbird kept for its keyring, opened here, joins
        // the case's secrets like every password found in the clear.
        let found: Vec<String> = profile
            .passphrases
            .iter()
            .filter(|(from, _)| *from == "profile")
            .map(|(_, p)| p.clone())
            .collect();
        if !found.is_empty() {
            match state.with_case_retrying(|case| {
                forensics_core::case::secrets::add_discovered_passwords(case.connection(), &found)
            }) {
                Ok(0) => {}
                Ok(added) => crate::journal::case_secrets_discovered(state, added, "mail"),
                Err(e) => tracing::warn!("OpenPGP: passphrase found not kept: {e}"),
            }
        }
        profile.with_gnupg(gnupg).unlocked()
    }))
}

/// An attachment that is itself an OpenPGP file (`report.pdf.gpg`): opened
/// with the message's profile when its keys do, as `(name, bytes)` of what is
/// inside; `None` when it is anything else or nothing opens it (the stored
/// bytes are shown, which the viewer says are encrypted).
pub(crate) fn decrypted_attachment(
    state: &AppState,
    source_id: SourceId,
    row: &MessageRow,
    name: &str,
    data: &[u8],
) -> Option<(String, Vec<u8>)> {
    pgp::header_of(data.get(..data.len().min(1 << 20))?)?;
    let profile = mail_profile(state, source_id, row, None)?;
    let done = profile.decrypt_file(data).ok()?;
    crate::journal::mail_pgp_decrypted(
        state,
        row.id,
        done.key.as_ref().map(|k| k.fingerprint.as_str()),
    );
    Some((plain_name(name), done.plaintext))
}

/// The name of what a file `x.pdf.gpg` holds: without the OpenPGP extension.
pub(crate) fn plain_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    for ext in [".gpg", ".pgp", ".asc"] {
        if lower.ends_with(ext) && name.len() > ext.len() {
            return name[..name.len() - ext.len()].to_string();
        }
    }
    format!("{name}.decrypted")
}

/// A signature as its DTO.
pub(crate) fn signature_dto_of(v: pgp::Verification) -> PgpSignatureDto {
    signature_dto(v)
}

/// A passphrase that worked: added to the case's secrets when `remember` (every
/// module needing a password reads the same trousseau), else kept for the
/// session only, never written.
pub(crate) fn keep_passphrase(
    state: &AppState,
    passphrase: String,
    remember: bool,
) -> Result<(), String> {
    if !remember {
        forensics_core::crypto::document_passwords::add_session(passphrase);
        return Ok(());
    }
    let secret = state
        .with_case_retrying(|case| {
            forensics_core::case::secrets::add_secret(
                case.connection(),
                "password",
                &passphrase,
                passphrase.as_bytes(),
            )
        })
        .map_err(|e| e.to_string())?;
    crate::journal::case_secret_added(state, secret, "password");
    Ok(())
}

/// What a profile gives to open its messages: the secret keys, the names of
/// the keys the public keyrings know, the passphrases to try.
pub(crate) struct Profile {
    pub ring: KeyRing,
    /// The public keys that check signatures: the public keyrings and the
    /// public part of the secret keys.
    pub public: pgp::PublicRing,
    pub names: std::collections::HashMap<String, String>,
    /// Where each passphrase comes from, and the passphrase.
    pub passphrases: Vec<(&'static str, String)>,
    /// Keys of the user's GnuPG home that no passphrase known opens.
    pub gnupg_locked: usize,
}

impl Profile {
    /// The profile's keyrings and passphrases, read by name through `read`
    /// (`root`: its folder, for the keys' origin).
    pub(crate) fn load(
        read: &dyn Fn(&str) -> Option<Vec<u8>>,
        root: &str,
        case_passwords: &[String],
    ) -> Profile {
        // The secret keys (the current keyring and the copy Thunderbird keeps),
        // and the public ones, which name the recipients.
        let mut ring = KeyRing::default();
        for name in ["secring.gpg", "secring.gpg.old"] {
            if let Some(bytes) = read(name) {
                ring.add(&bytes, &format!("{root}/{name}"));
            }
        }
        let mut names = std::collections::HashMap::new();
        let mut public = pgp::PublicRing::default();
        public.add_public_of(&ring);
        for name in ["pubring.gpg", "pubring.gpg.old"] {
            if let Some(bytes) = read(name) {
                public.add(&bytes);
                for (k, v) in pgp::public_names(&bytes) {
                    names.entry(k).or_insert(v);
                }
            }
        }
        // The passphrases: Thunderbird's own for its keyring first, then the case's.
        let mut passphrases: Vec<(&'static str, String)> = Vec::new();
        if !ring.is_empty() {
            if let Some(sealed) = read("encrypted-openpgp-passphrase.txt") {
                let stores: Vec<(&str, Vec<u8>)> = ["key4.db", "key4.db-wal", "key3.db"]
                    .into_iter()
                    .filter_map(|n| read(n).map(|b| (n, b)))
                    .collect();
                if let (Some(material), Ok(sealed)) =
                    (key_material(&stores), String::from_utf8(sealed))
                {
                    let masters =
                        std::iter::once(String::new()).chain(case_passwords.iter().cloned());
                    for master in masters {
                        if let Some(key) = material.unlock(&master) {
                            if let Some(pass) = key.decrypt(sealed.trim()) {
                                passphrases.push(("profile", pass));
                            }
                            break;
                        }
                    }
                }
            }
        }
        passphrases.extend(case_passwords.iter().cloned().map(|p| ("case", p)));
        Profile {
            ring,
            public,
            names,
            passphrases,
            gnupg_locked: 0,
        }
    }

    /// The keys of the user's GnuPG home added to the profile's: unlocked with
    /// the passphrases known so far (the profile's, then the case's).
    pub(crate) fn with_gnupg(mut self, home: Option<GnuPgHome>) -> Profile {
        let Some(home) = home else { return self };
        let mut found = KeyRing::default();
        if let Some(bytes) = &home.secring {
            found.add(bytes, &format!("{}/secring.gpg", home.origin));
        }
        let origin = format!("{}/private-keys-v1.d", home.origin);
        let agent = home
            .kbx
            .as_deref()
            .map(|kbx| {
                forensics_core::mail::gnupg::secret_keys(kbx, &home.agent_keys, &self.texts())
            })
            .unwrap_or_default();
        self.gnupg_locked = agent.locked;
        for (key, passphrase) in agent.keys {
            found.add_unlocked(&key, &origin, passphrase);
        }
        self.public.add_public_of(&found);
        self.ring.merge(found);
        let publics = home
            .kbx
            .as_deref()
            .map(forensics_core::mail::gnupg::public_keyring)
            .into_iter()
            .chain(home.pubring);
        for bytes in publics {
            self.public.add(&bytes);
            for (k, v) in pgp::public_names(&bytes) {
                self.names.entry(k).or_insert(v);
            }
        }
        self
    }

    /// The encrypted block `payload` of the message `raw`, decrypted; a signature
    /// inside is checked against the profile's public keys and then the key the
    /// message itself carries in its `Autocrypt` header.
    pub(crate) fn decrypt_payload(
        &self,
        raw: &[u8],
        payload: &[u8],
    ) -> Result<pgp::Decrypted, Failure> {
        let carried = pgp::autocrypt_keys_of_sender(raw);
        if carried.is_empty() {
            return self.ring.decrypt(payload, &self.texts(), &self.public);
        }
        let public = self.public.with_carried(&carried);
        self.ring.decrypt(payload, &self.texts(), &public)
    }

    /// An OpenPGP file (not a mail) decrypted with the keys and passphrases held.
    pub(crate) fn decrypt_file(&self, data: &[u8]) -> Result<pgp::Decrypted, Failure> {
        self.ring.decrypt(data, &self.texts(), &self.public)
    }

    /// [`Self::decrypt_file`] for a file of any size: read as a stream, the
    /// plain text written to `out` as it comes (see `KeyRing::decrypt_stream`).
    pub(crate) fn decrypt_file_stream(
        &self,
        source: std::sync::Arc<dyn forensics_core::datasource::DataSource>,
        out: &mut dyn std::io::Write,
    ) -> Result<pgp::Meta, Failure> {
        self.ring
            .decrypt_stream(source, &self.texts(), &self.public, out, u64::MAX)
    }

    /// The keys, public keys, names and passphrases of `other` added to this
    /// profile's (a user's other Thunderbird profiles, for a file of theirs).
    pub(crate) fn merge(&mut self, other: Profile) {
        self.ring.merge(other.ring);
        self.public.extend(&other.public);
        for (k, v) in other.names {
            self.names.entry(k).or_insert(v);
        }
        for p in other.passphrases {
            if !self.passphrases.iter().any(|(_, q)| *q == p.1) {
                self.passphrases.push(p);
            }
        }
        self.gnupg_locked += other.gnupg_locked;
    }

    fn texts(&self) -> Vec<String> {
        self.passphrases.iter().map(|(_, p)| p.clone()).collect()
    }

    /// The same profile with its keys unlocked once, in memory: for a run over
    /// many messages (the content index), which would otherwise pay the key's
    /// passphrase hashing for each.
    pub(crate) fn unlocked(self) -> Profile {
        let ring = self.ring.unlocked(&self.texts());
        Profile { ring, ..self }
    }

    /// `raw` decrypted and merged with its envelope, as the reader shows it.
    pub(crate) fn decrypted(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let payload = pgp::payload_of(raw)?;
        let done = self.decrypt_payload(raw, &payload).ok()?;
        Some(pgp::decrypted_message(
            raw,
            &done.plaintext,
            &note_of(&done),
        ))
    }
}

/// What the decrypted message says of how it was opened.
fn note_of(done: &pgp::Decrypted) -> String {
    match &done.key {
        Some(key) => format!("OpenPGP, key {}", key.fingerprint),
        None => "OpenPGP, passphrase".to_string(),
    }
}

/// [`open`] over any way of reading the profile's files by name.
#[cfg(test)]
fn open_with(
    read: &dyn Fn(&str) -> Option<Vec<u8>>,
    root: &str,
    case_passwords: &[String],
    raw: &[u8],
) -> Option<Opened> {
    open_with_home(read, root, case_passwords, None, raw)
}

/// [`open`] over any way of reading the profile's files by name, and the
/// user's GnuPG home when there is one.
#[cfg(test)]
fn open_with_home(
    read: &dyn Fn(&str) -> Option<Vec<u8>>,
    root: &str,
    case_passwords: &[String],
    gnupg: Option<GnuPgHome>,
    raw: &[u8],
) -> Option<Opened> {
    opened_by(
        &Profile::load(read, root, case_passwords)
            .with_gnupg(gnupg)
            .unlocked(),
        raw,
    )
}

/// `raw` opened with `profile`'s keys and passphrases.
fn opened_by(profile: &Profile, raw: &[u8]) -> Option<Opened> {
    let Profile {
        ring,
        public,
        names,
        passphrases,
        gnupg_locked,
    } = profile;
    let gnupg_locked = *gnupg_locked;
    let Some(payload) = pgp::payload_of(raw) else {
        // Signed, not encrypted: its signature is checked.
        let v = pgp::signature_of(raw, public)?;
        return Some(Opened {
            bytes: raw.to_vec(),
            dto: PgpDto {
                scheme: "openpgp",
                state: "signed",
                recipients: Vec::new(),
                key: None,
                passphrase_from: None,
                signed: true,
                signature: Some(signature_dto(v)),
                symmetric: false,
                detail: None,
            },
        });
    };
    let ids = pgp::recipients(&payload);
    let symmetric = pgp::has_symmetric(&payload);
    let recipients = ids
        .iter()
        .map(|id| {
            let holders = ring.holding(std::slice::from_ref(id));
            PgpRecipientDto {
                key_id: id.clone(),
                name: names
                    .get(id)
                    .cloned()
                    .or_else(|| holders.first().and_then(|k| k.user_ids.first().cloned())),
                held: !holders.is_empty(),
            }
        })
        .collect::<Vec<_>>();
    let dto = |state: &'static str, detail: Option<String>| PgpDto {
        scheme: "openpgp",
        state,
        recipients: recipients.clone(),
        key: None,
        passphrase_from: None,
        signed: false,
        signature: None,
        symmetric,
        detail,
    };
    // Written to keys, the profile holds none (and no locked one of a GnuPG
    // home); to a passphrase alone, the passphrases of the case are what
    // there is to try.
    if ring.is_empty() && !symmetric && gnupg_locked == 0 {
        return Some(Opened {
            bytes: raw.to_vec(),
            dto: dto("noKeyring", None),
        });
    }

    Some(match profile.decrypt_payload(raw, &payload) {
        Ok(done) => Opened {
            bytes: pgp::decrypted_message(raw, &done.plaintext, &note_of(&done)),
            dto: PgpDto {
                scheme: "openpgp",
                state: "decrypted",
                recipients: recipients.clone(),
                key: done.key.as_ref().map(|k| PgpKeyDto {
                    fingerprint: k.fingerprint.clone(),
                    user_ids: k.user_ids.clone(),
                    origin: k.origin.clone(),
                }),
                passphrase_from: Some(done.passphrase.map_or("empty", |i| passphrases[i].0)),
                signed: done.signed,
                signature: done.signature.map(signature_dto),
                symmetric,
                detail: None,
            },
        },
        // A locked key of the GnuPG home may be the one: a passphrase may open it.
        Err(Failure::NoKey) if gnupg_locked > 0 => Opened {
            bytes: raw.to_vec(),
            dto: dto("passphrase", None),
        },
        Err(Failure::NoKey) => Opened {
            bytes: raw.to_vec(),
            dto: dto("noKey", None),
        },
        Err(Failure::Passphrase) => Opened {
            bytes: raw.to_vec(),
            dto: dto("passphrase", None),
        },
        Err(Failure::NotReadable(why) | Failure::Other(why)) => Opened {
            bytes: raw.to_vec(),
            dto: dto("failed", Some(why)),
        },
    })
}

/// The bytes the reader works on for `raw`: the decrypted message when it
/// opens, else the stored one -- what the attachments' indexes refer to.
pub(crate) fn displayed(
    state: &AppState,
    source_id: SourceId,
    row: &MessageRow,
    raw: Vec<u8>,
) -> Vec<u8> {
    match open(state, source_id, row, &raw) {
        Some(o) if o.dto.state == "decrypted" => o.bytes,
        _ => raw,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] =
        include_bytes!("../../../crates/forensics-core/testdata/pgp/test.sec.asc");
    const PUBLIC: &[u8] =
        include_bytes!("../../../crates/forensics-core/testdata/pgp/test.pub.asc");
    const ENTITY: &str = include_str!("../../../crates/forensics-core/testdata/pgp/inner.eml.asc");
    const PASS: &str = "correct horse";

    fn message() -> Vec<u8> {
        format!(
            "From: Ann <ann@x.org>\r\nTo: bob@x.org\r\nSubject: ...\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"B\"\r\n\r\n\
             --B\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\
             --B\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\r\n{ENTITY}\r\n--B--\r\n"
        )
        .into_bytes()
    }

    fn files<'a>(list: &'a [(&'a str, &'a [u8])]) -> impl Fn(&str) -> Option<Vec<u8>> + 'a {
        move |name| {
            list.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, b)| b.to_vec())
        }
    }

    #[test]
    fn a_message_opens_with_the_profiles_key_and_a_passphrase_of_the_case() {
        let read = files(&[("secring.gpg", SECRET), ("pubring.gpg", PUBLIC)]);
        let o = open_with(&read, "/p", &[PASS.to_string()], &message()).unwrap();
        assert_eq!(o.dto.state, "decrypted");
        assert_eq!(o.dto.passphrase_from, Some("case"));
        assert_eq!(o.dto.recipients.len(), 1);
        assert!(o.dto.recipients[0].held);
        assert_eq!(
            o.dto.recipients[0].name.as_deref(),
            Some("Test Key <test@example.org>")
        );
        let key = o.dto.key.unwrap();
        assert_eq!(key.fingerprint, "E5F2B378700E6382F39E9D426A00C15D75C55E92");
        assert!(key.origin.ends_with("/p/secring.gpg"));
        // The decrypted entity's own subject replaces the "..." of the envelope.
        let d = forensics_core::mail::message::detail(&o.bytes).unwrap();
        assert_eq!(d.text.as_deref().map(str::trim), Some("Le message secret."));
        assert!(d
            .headers
            .iter()
            .any(|h| h.name == "Subject" && h.value == "protected"));
    }

    #[test]
    fn what_stops_a_message_is_told_apart() {
        let m = message();
        // No secret keyring in the profile.
        let none = files(&[("pubring.gpg", PUBLIC)]);
        let o = open_with(&none, "/p", &[], &m).unwrap();
        assert_eq!(o.dto.state, "noKeyring");
        assert!(!o.dto.recipients[0].held);
        assert_eq!(o.bytes, m, "the stored message stays as it is");
        // A key, no passphrase that opens it.
        let keyring = files(&[("secring.gpg", SECRET)]);
        assert_eq!(
            open_with(&keyring, "/p", &["wrong".into()], &m)
                .unwrap()
                .dto
                .state,
            "passphrase"
        );
        // Not an encrypted message at all.
        assert!(open_with(&keyring, "/p", &[], b"Subject: x\r\n\r\nhello").is_none());
    }

    fn mime_with(encrypted_block: &str) -> Vec<u8> {
        format!(
            "From: Ann <ann@x.org>\r\nTo: bob@x.org\r\nSubject: ...\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"enc-77\"\r\n\r\n\
             --enc-77\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\
             --enc-77\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\r\n{encrypted_block}\r\n--enc-77--\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn a_signature_inside_an_encrypted_message_is_reported() {
        let signed = include_str!("../../../crates/forensics-core/testdata/pgp/inner-signed.asc");
        let read = files(&[("secring.gpg", SECRET), ("pubring.gpg", PUBLIC)]);
        let o = open_with(&read, "/p", &[PASS.to_string()], &mime_with(signed)).unwrap();
        assert_eq!(o.dto.state, "decrypted");
        let sig = o.dto.signature.expect("signed");
        assert_eq!(sig.verdict, "valid");
        assert_eq!(sig.signer.as_deref(), Some("Test Key <test@example.org>"));
        // Without any public keyring the secret key's own public part still checks it.
        let only_secret = files(&[("secring.gpg", SECRET)]);
        let o = open_with(&only_secret, "/p", &[PASS.to_string()], &mime_with(signed)).unwrap();
        assert_eq!(o.dto.signature.unwrap().verdict, "valid");
    }

    #[test]
    fn a_message_opens_with_a_key_of_the_users_gnupg_home() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crates/forensics-core/testdata/gnupg"
        );
        let home = || {
            let keys = std::fs::read_dir(format!("{dir}/private-keys-v1.d")).unwrap();
            GnuPgHome {
                origin: "/Users/ann/.gnupg".into(),
                kbx: std::fs::read(format!("{dir}/pubring.kbx")).ok(),
                agent_keys: keys
                    .map(|e| std::fs::read(e.unwrap().path()).unwrap())
                    .collect(),
                secring: None,
                pubring: None,
            }
        };
        let block = std::fs::read_to_string(format!("{dir}/to-ecc.asc")).unwrap();
        let none = files(&[]);
        let secrets = ["agent ecc".to_string()];
        let o = open_with_home(&none, "/p", &secrets, Some(home()), &mime_with(&block)).unwrap();
        assert_eq!(o.dto.state, "decrypted");
        assert!(String::from_utf8_lossy(&o.bytes).contains("hello agent ecc"));
        assert!(o.dto.key.is_some());
        // Without the passphrase the key stays locked; without the home there is no key.
        let o = open_with_home(&none, "/p", &[], Some(home()), &mime_with(&block)).unwrap();
        assert_eq!(o.dto.state, "passphrase");
        let o = open_with_home(&none, "/p", &secrets, None, &mime_with(&block)).unwrap();
        assert_eq!(o.dto.state, "noKeyring");
        // Only locked keys in the home, no keyring in the profile: still the
        // passphrase form, not "no keyring" -- and the right one opens it.
        let locked_only = || {
            let mut h = home();
            h.agent_keys
                .retain(|k| !k.starts_with(b"Created") || k.windows(9).any(|w| w == b"protected"));
            h
        };
        assert_eq!(locked_only().agent_keys.len(), 4);
        let o = open_with_home(&none, "/p", &[], Some(locked_only()), &mime_with(&block)).unwrap();
        assert_eq!(o.dto.state, "passphrase");
        let o = open_with_home(
            &none,
            "/p",
            &secrets,
            Some(locked_only()),
            &mime_with(&block),
        )
        .unwrap();
        assert_eq!(o.dto.state, "decrypted");
        assert_eq!(o.dto.passphrase_from, Some("case"));
    }

    #[test]
    fn a_file_is_decrypted_with_the_keys_of_a_gnupg_home() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crates/forensics-core/testdata/gnupg"
        );
        let home = || {
            let keys = std::fs::read_dir(format!("{dir}/private-keys-v1.d")).unwrap();
            GnuPgHome {
                origin: "/Users/ann/.gnupg".into(),
                kbx: std::fs::read(format!("{dir}/pubring.kbx")).ok(),
                agent_keys: keys
                    .map(|e| std::fs::read(e.unwrap().path()).unwrap())
                    .collect(),
                secring: None,
                pubring: None,
            }
        };
        let file = std::fs::read(format!("{dir}/to-rsa.asc")).unwrap();
        let profile = |passwords: &[String]| {
            Profile::load(&|_| None, "/Users/ann/Documents/x.gpg", passwords)
                .with_gnupg(Some(home()))
                .unlocked()
        };
        let done = profile(&["agent rsa".to_string()])
            .decrypt_file(&file)
            .unwrap();
        assert_eq!(done.plaintext, b"hello agent rsa\n");
        assert!(done.key.is_some());
        // No passphrase known: a locked key of the home holds it.
        let shut = profile(&[]);
        assert_eq!(shut.decrypt_file(&file).unwrap_err(), Failure::NoKey);
        assert!(shut.gnupg_locked > 0);
        // The same file as a stream, to a temporary file read back as a source.
        let src: std::sync::Arc<dyn forensics_core::datasource::DataSource> = std::sync::Arc::new(
            forensics_core::datasource::memory::BytesSource::new(file.clone()),
        );
        let mut sink = forensics_core::filesystem::archive::TempSink::new().unwrap();
        profile(&["agent rsa".to_string()])
            .decrypt_file_stream(src, &mut sink)
            .unwrap();
        let out = sink.finish("x").unwrap();
        assert_eq!(out.read_range(0..out.len()).unwrap(), b"hello agent rsa\n");
        // The attachment's header is read without any key.
        let h = pgp::header_of(&file).unwrap();
        assert_eq!(h.recipients.len(), 1);
    }

    #[test]
    fn the_keys_of_another_profile_are_merged_in() {
        let read = files(&[("secring.gpg", SECRET), ("pubring.gpg", PUBLIC)]);
        let mut profile = Profile::load(&|_| None, "/Users/ann/x.gpg", &[PASS.to_string()]);
        assert!(profile.ring.is_empty());
        profile.merge(Profile::load(
            &read,
            "/Users/ann/.thunderbird/p",
            &[PASS.to_string()],
        ));
        let profile = profile.unlocked();
        let armor = ENTITY.as_bytes();
        let done = profile.decrypt_file(armor).expect("opens");
        assert!(done.key.is_some());
        // The same passphrase from two profiles is tried once.
        assert_eq!(
            profile
                .passphrases
                .iter()
                .filter(|(_, p)| p == PASS)
                .count(),
            1
        );
    }

    #[test]
    fn a_message_written_to_a_passphrase_alone_opens_with_a_secret_of_the_case() {
        let symmetric = include_str!("../../../crates/forensics-core/testdata/pgp/symmetric.asc");
        // No keyring at all in the profile: the case's passwords are what there is.
        let none = files(&[]);
        let o = open_with(
            &none,
            "/p",
            &["open sesame".to_string()],
            &mime_with(symmetric),
        )
        .unwrap();
        assert_eq!(o.dto.state, "decrypted");
        assert!(o.dto.symmetric && o.dto.key.is_none());
        assert_eq!(o.dto.passphrase_from, Some("case"));
        let o = open_with(&none, "/p", &[], &mime_with(symmetric)).unwrap();
        assert_eq!((o.dto.state, o.dto.symmetric), ("passphrase", true));
    }

    #[test]
    fn a_signed_message_is_checked_without_being_opened() {
        let sig = include_str!("../../../crates/forensics-core/testdata/pgp/signed-part.asc");
        let part = include_str!("../../../crates/forensics-core/testdata/pgp/signed-part.txt");
        let raw = format!(
            "From: a@x.org\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha512; boundary=\"sig-31\"\r\n\r\n\
             --sig-31\r\n{part}\r\n--sig-31\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n{sig}\r\n--sig-31--\r\n"
        )
        .into_bytes();
        let read = files(&[("pubring.gpg", PUBLIC)]);
        let o = open_with(&read, "/p", &[], &raw).unwrap();
        assert_eq!(o.dto.state, "signed");
        assert_eq!(o.dto.signature.as_ref().unwrap().verdict, "valid");
        assert_eq!(o.bytes, raw, "the message is shown as stored");
        let o = open_with(&files(&[]), "/p", &[], &raw).unwrap();
        assert_eq!(o.dto.signature.unwrap().verdict, "unknownKey");
    }

    /// `FORENSICS_PGP_DIR=<secring.gpg, pubring.gpg, key4.db,
    /// encrypted-openpgp-passphrase.txt and a mailbox `mbox`>`: each message
    /// of a real profile opened the way the Mail view opens it.
    #[test]
    #[ignore]
    fn real_profile_messages_open() {
        let Ok(dir) = std::env::var("FORENSICS_PGP_DIR") else {
            return;
        };
        let read = |name: &str| std::fs::read(std::path::Path::new(&dir).join(name)).ok();
        let mbox = String::from_utf8_lossy(&read("mbox").unwrap()).into_owned();
        // Loaded and unlocked once, as the reader keeps it (`AppState::pgp_profile`).
        let profile = Profile::load(&read, "/profile", &[]).unlocked();
        let mut tally: std::collections::BTreeMap<String, usize> = Default::default();
        let quiet = std::env::var("PGP_QUIET").is_ok();
        for (n, block) in mbox.split("\nFrom ").enumerate() {
            let started = std::time::Instant::now();
            let Some(o) = opened_by(&profile, block.as_bytes()) else {
                println!("#{n}: nothing to open");
                continue;
            };
            let d = &o.dto;
            *tally.entry(d.state.to_string()).or_default() += 1;
            if d.state != "decrypted" {
                println!(
                    "NOT OPENED #{n}: {} {:?} {:?}",
                    d.state,
                    d.detail,
                    d.recipients.iter().map(|r| &r.key_id).collect::<Vec<_>>()
                );
            }
            if quiet {
                continue;
            }
            println!(
                "#{n}: {} by {:?} passphrase {:?} signed {} in {:?}; recipients {:?}",
                d.state,
                d.key.as_ref().map(|k| k.user_ids.clone()),
                d.passphrase_from,
                d.signed,
                started.elapsed(),
                d.recipients
                    .iter()
                    .map(|r| format!("{} {:?} held={}", r.key_id, r.name, r.held))
                    .collect::<Vec<_>>()
            );
            if d.state == "decrypted" {
                let m = forensics_core::mail::message::detail(&o.bytes).unwrap();
                println!(
                    "     subject: search={:?} summary={:?}",
                    forensics_core::mail::message::search_text(&o.bytes).subject,
                    forensics_core::mail::message::summarize_head(&o.bytes).subject
                );
                println!(
                    "     text: {:?} attachments: {}",
                    m.text
                        .as_deref()
                        .unwrap_or("")
                        .chars()
                        .take(120)
                        .collect::<String>(),
                    m.attachments.len()
                );
            }
        }
        println!("TALLY {tally:?}");
        // What the content index pays: the keys unlocked once, then each message.
        let started = std::time::Instant::now();
        let profile = Profile::load(&read, "/profile", &[]).unlocked();
        let unlocked_in = started.elapsed();
        let started = std::time::Instant::now();
        let (mut ok, mut all) = (0, 0);
        for block in mbox.split("\nFrom ") {
            if pgp::payload_of(block.as_bytes()).is_some() {
                all += 1;
                ok += usize::from(profile.decrypted(block.as_bytes()).is_some());
            }
        }
        println!(
            "INDEX unlock {unlocked_in:?}; {ok}/{all} messages in {:?} ({:?} each)",
            started.elapsed(),
            started.elapsed() / all.max(1) as u32
        );
    }
}
