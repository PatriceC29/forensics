//! OpenPGP material in the file viewer, told from the file's first bytes:
//! * an **encrypted message** (`.gpg`, `.pgp`, an armored `.asc`): the key ids
//!   it is written to, a passphrase, its size -- no key involved. Opening it
//!   needs keys and passphrases, which the application holds (the user's GnuPG
//!   home, the case's secrets): the preview offers that, this only identifies;
//! * **keys** (a `.asc` export, `pubring.gpg`, `secring.gpg`, GnuPG's
//!   `pubring.kbx`): a sheet of them -- identities, fingerprint, algorithm,
//!   creation date -- secret keys named without being unlocked;
//! * a key file of **GnuPG's agent** (`private-keys-v1.d/<keygrip>.key`): its
//!   algorithm and whether a passphrase protects it;
//! * a **detached signature** (`.sig`, `.asc` beside its file): who signed, the
//!   hash, when -- the preview offers to check it against the signed file.
//!
//! A clear-signed text is shown by the text viewer.

use std::sync::Arc;

use super::{Block, Run, ViewOptions, ViewerContent, ViewerOutput, ViewerProvider};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::mail::gnupg;
use crate::mail::pgp::{self, FileKind};

/// The head of a file read to name its recipients.
const HEAD: u64 = 1 << 20;
/// A keyring or signature read at most this long.
const MAX_FILE: u64 = 64 * 1024 * 1024;

pub struct PgpViewer;

fn paragraph(text: String) -> Block {
    Block::Paragraph {
        runs: vec![Run {
            text,
            ..Run::default()
        }],
    }
}

/// What a file is, from its head.
enum What {
    Pgp(FileKind),
    /// GnuPG's `pubring.kbx`.
    Keybox,
    /// A key of GnuPG's agent.
    Agent,
}

fn what(head: &[u8]) -> Option<What> {
    if let Some(kind) = pgp::file_kind(head) {
        return Some(What::Pgp(kind));
    }
    if head.get(8..12) == Some(b"KBXf") {
        return Some(What::Keybox);
    }
    gnupg::AgentKey::describe(head).map(|_| What::Agent)
}

fn document(properties: Vec<(String, String)>, blocks: Vec<Block>) -> ViewerOutput {
    ViewerOutput::content(
        "pgp",
        ViewerContent::Document {
            properties,
            blocks,
            page_labels: Vec::new(),
        },
        0,
        1,
        Vec::new(),
    )
}

/// A sheet of keys.
fn key_sheet(
    secret: bool,
    details: Vec<pgp::PublicDetail>,
    format: &str,
    size: u64,
) -> ViewerOutput {
    let mut rows = vec![vec![
        "type".to_string(),
        "identities".into(),
        "fingerprint".into(),
        "algorithm".into(),
        "created".into(),
        "key ids".into(),
    ]];
    for d in &details {
        rows.push(vec![
            if secret { "secret" } else { "public" }.to_string(),
            d.info.user_ids.join(", "),
            d.info.fingerprint.clone(),
            d.algorithm.clone(),
            d.created.clone().unwrap_or_default(),
            d.info.key_ids.join(", "),
        ]);
    }
    ViewerOutput::content(
        "pgp",
        ViewerContent::Sheet {
            properties: vec![
                ("Format".to_string(), format.to_string()),
                ("Keys".to_string(), details.len().to_string()),
                ("Size".to_string(), format!("{size} bytes")),
            ],
            sheet_names: vec!["keys".to_string()],
            rows,
        },
        0,
        1,
        Vec::new(),
    )
}

impl ViewerProvider for PgpViewer {
    fn name(&self) -> &'static str {
        "pgp"
    }

    fn accepts(&self, head: &[u8], _name: &str) -> bool {
        what(head).is_some()
    }

    fn render(
        &self,
        source: &Arc<dyn DataSource>,
        _name: &str,
        _options: &ViewOptions,
    ) -> Result<Option<ViewerOutput>, ForensicsError> {
        let head = source.read_range(0..source.len().min(HEAD))?;
        let Some(kind) = what(&head) else {
            return Ok(None);
        };
        let size = source.len();
        let whole = || source.read_range(0..size.min(MAX_FILE));
        Ok(Some(match kind {
            What::Pgp(FileKind::Message) => {
                let Some(h) = pgp::header_of(&head) else {
                    return Ok(None);
                };
                let mut properties = vec![
                    (
                        "Format".to_string(),
                        "OpenPGP encrypted message".to_string(),
                    ),
                    (
                        "Encoding".to_string(),
                        if h.armored { "ASCII armor" } else { "binary" }.to_string(),
                    ),
                    ("Size".to_string(), format!("{size} bytes")),
                ];
                if h.symmetric {
                    properties.push((
                        "Passphrase".to_string(),
                        "written to a passphrase".to_string(),
                    ));
                }
                let mut blocks = vec![Block::Section {
                    title: "Encrypted to".to_string(),
                }];
                for id in &h.recipients {
                    blocks.push(paragraph(if id.chars().all(|c| c == '0') {
                        "a hidden recipient (the key id is not recorded)".to_string()
                    } else {
                        format!("key {id}")
                    }));
                }
                if h.recipients.is_empty() {
                    blocks.push(paragraph("no key: a passphrase only".to_string()));
                }
                document(properties, blocks)
            }
            What::Pgp(FileKind::PublicKeys) => key_sheet(
                false,
                pgp::public_details(&whole()?, ""),
                "OpenPGP public keys",
                size,
            ),
            What::Pgp(FileKind::SecretKeys) => key_sheet(
                true,
                pgp::secret_details(&whole()?, ""),
                "OpenPGP secret keys (locked, not opened)",
                size,
            ),
            What::Keybox => {
                let data = whole()?;
                let details = gnupg::keyblocks(&data)
                    .into_iter()
                    .flat_map(|block| {
                        let mut clean = Vec::new();
                        for (tag, _, body) in gnupg::packets(block) {
                            if tag != 12 {
                                clean.extend(gnupg::packet(tag, body));
                            }
                        }
                        pgp::public_details(&clean, "")
                    })
                    .collect();
                key_sheet(false, details, "GnuPG keybox (pubring.kbx)", size)
            }
            What::Agent => {
                let (algo, mode) = gnupg::AgentKey::describe(&head).unwrap_or_default();
                document(
                    vec![
                        ("Format".to_string(), "GnuPG agent private key".to_string()),
                        ("Algorithm".to_string(), algo),
                        (
                            "Protection".to_string(),
                            mode.map_or("none (the key is stored in the clear)".to_string(), |m| {
                                format!("passphrase ({m})")
                            }),
                        ),
                        ("Size".to_string(), format!("{size} bytes")),
                    ],
                    vec![paragraph(
                        "The key's public part is in pubring.kbx; its keygrip is this file's name."
                            .to_string(),
                    )],
                )
            }
            What::Pgp(FileKind::Signature) => {
                let Some(info) = pgp::signature_info(&whole()?) else {
                    return Ok(None);
                };
                let mut properties = vec![
                    (
                        "Format".to_string(),
                        "OpenPGP detached signature".to_string(),
                    ),
                    (
                        "Encoding".to_string(),
                        if info.armored {
                            "ASCII armor"
                        } else {
                            "binary"
                        }
                        .to_string(),
                    ),
                    ("Signed document".to_string(), info.kind),
                    ("Hash".to_string(), info.hash),
                ];
                if let Some(c) = info.created {
                    properties.push(("Made".to_string(), format!("{c} UTC")));
                }
                let mut blocks = vec![Block::Section {
                    title: "Signed by".to_string(),
                }];
                for id in &info.key_ids {
                    blocks.push(paragraph(format!("key {id}")));
                }
                for f in &info.fingerprints {
                    blocks.push(paragraph(format!("fingerprint {f}")));
                }
                document(properties, blocks)
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    const ARMORED: &[u8] = include_bytes!("../../testdata/pgp/inner.eml.asc");

    fn view(bytes: &[u8]) -> Option<ViewerContent> {
        let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(bytes.to_vec()));
        PgpViewer
            .render(&src, "x.asc", &ViewOptions::default())
            .unwrap()
            .and_then(|o| o.content)
    }

    #[test]
    fn an_encrypted_message_names_its_recipients_without_a_key() {
        assert!(PgpViewer.accepts(ARMORED, "m.asc"));
        let Some(ViewerContent::Document {
            properties, blocks, ..
        }) = view(ARMORED)
        else {
            panic!("a document");
        };
        assert!(properties.iter().any(|(_, v)| v == "ASCII armor"));
        let text: Vec<String> = blocks
            .iter()
            .filter_map(|b| match b {
                Block::Paragraph { runs } => Some(runs.iter().map(|r| r.text.as_str()).collect()),
                _ => None,
            })
            .collect();
        assert_eq!(text, ["key 5CCAC98F65D81CED"]);
    }

    #[test]
    fn a_binary_message_and_a_message_cut_short_read_too() {
        let h = pgp::header_of(ARMORED).unwrap();
        // The binary form: the armor's packets (from the armor itself).
        let mut bin = Vec::new();
        {
            use std::io::Read;
            pgp_dearmor(ARMORED)
                .take(1 << 20)
                .read_to_end(&mut bin)
                .unwrap();
        }
        assert_eq!(pgp::header_of(&bin).unwrap().recipients, h.recipients);
        assert!(!pgp::header_of(&bin).unwrap().armored);
        // Cut inside the encrypted data, after the session key: still names it.
        let cut = &bin[..bin.len() - 10];
        assert_eq!(pgp::header_of(cut).unwrap().recipients, h.recipients);
    }

    fn pgp_dearmor(data: &[u8]) -> impl std::io::Read + '_ {
        ::pgp::armor::Dearmor::new(std::io::Cursor::new(data))
    }

    #[test]
    fn text_and_noise_are_not_openpgp_files() {
        assert!(!PgpViewer.accepts(b"just some text", "a.txt"));
        assert!(!PgpViewer.accepts(&[0x85, 0xFF, 0xFF], "a.gpg"));
        assert!(!PgpViewer.accepts(b"(just (some) parentheses)", "a.txt"));
        assert!(view(b"\x85\x00").is_none());
        for cut in 0..ARMORED.len().min(400) {
            let _ = pgp::header_of(&ARMORED[..cut]);
            let _ = PgpViewer.accepts(&ARMORED[..cut], "x");
        }
    }

    fn sheet(bytes: &[u8]) -> (Vec<(String, String)>, Vec<Vec<String>>) {
        match view(bytes) {
            Some(ViewerContent::Sheet {
                properties, rows, ..
            }) => (properties, rows),
            other => panic!("not a sheet: {other:?}"),
        }
    }

    #[test]
    fn keys_are_listed_public_secret_and_in_a_keybox() {
        let (p, rows) = sheet(include_bytes!("../../testdata/pgp/test.pub.asc"));
        assert!(p.iter().any(|(_, v)| v == "OpenPGP public keys"));
        assert_eq!(rows[1][0], "public");
        assert_eq!(rows[1][1], "Test Key <test@example.org>");
        assert_eq!(rows[1][2], "E5F2B378700E6382F39E9D426A00C15D75C55E92");
        assert!(rows[1][4].starts_with("20"), "{:?}", rows[1]);
        // A secret key is named without being opened.
        let (_, rows) = sheet(include_bytes!("../../testdata/pgp/test.sec.asc"));
        assert_eq!(
            (rows[1][0].as_str(), rows[1][2].as_str()),
            ("secret", "E5F2B378700E6382F39E9D426A00C15D75C55E92")
        );
        // GnuPG's keybox: its three keys.
        let (p, rows) = sheet(include_bytes!("../../testdata/gnupg/pubring.kbx"));
        assert!(p.iter().any(|(_, v)| v.contains("keybox")));
        assert_eq!(rows.len(), 4, "{rows:?}");
    }

    #[test]
    fn an_agent_key_and_a_detached_signature_are_described() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/gnupg/private-keys-v1.d"
        );
        let mut protection = Vec::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let bytes = std::fs::read(e.unwrap().path()).unwrap();
            assert!(PgpViewer.accepts(&bytes, "k.key"));
            let Some(ViewerContent::Document { properties, .. }) = view(&bytes) else {
                panic!("a document");
            };
            protection.push(
                properties
                    .iter()
                    .find(|(k, _)| k == "Protection")
                    .map(|(_, v)| v.clone())
                    .unwrap(),
            );
        }
        assert_eq!(
            protection
                .iter()
                .filter(|p| p.starts_with("passphrase (openpgp-s2k3-ocb-aes)"))
                .count(),
            4
        );
        assert_eq!(
            protection.iter().filter(|p| p.starts_with("none")).count(),
            2
        );
        let sig = include_bytes!("../../testdata/pgp/signed-part.asc");
        let Some(ViewerContent::Document {
            properties, blocks, ..
        }) = view(sig)
        else {
            panic!("a document");
        };
        assert!(properties
            .iter()
            .any(|(_, v)| v == "OpenPGP detached signature"));
        assert!(properties.iter().any(|(k, _)| k == "Made"));
        assert!(blocks.iter().any(|b| matches!(b, Block::Paragraph { runs } if runs.iter().any(|r| r.text.starts_with("key ")))));
    }
}
