//! S/MIME encrypted messages (RFC 8551): the body is a CMS `EnvelopedData`
//! (`application/pkcs7-mime; smime-type=enveloped-data`, `smime.p7m`), opened
//! with the RSA keys of the case's certificates (`crypto::case_keys`,
//! `crypto::cms`), in memory. What it holds is a MIME entity, shown in place of
//! the encrypted body (`pgp::decrypted_message`, as for OpenPGP); signed then
//! encrypted the way Outlook does (an opaque `signed-data` inside), the signed
//! content is shown -- its signature is not checked.

use mail_parser::{Message, MessageParser, MimeHeaders};

use crate::crypto::case_keys::CaseKey;
use crate::crypto::cms::{self, Recipient};

/// Whether a content type is S/MIME's `pkcs7-mime` (`x-pkcs7-mime` of the old clients).
fn is_pkcs7_mime(m: &Message) -> bool {
    m.content_type().is_some_and(|c| {
        c.ctype().eq_ignore_ascii_case("application")
            && c.subtype().is_some_and(|s| {
                s.eq_ignore_ascii_case("pkcs7-mime") || s.eq_ignore_ascii_case("x-pkcs7-mime")
            })
    })
}

/// The `smime-type` of a `pkcs7-mime` message (`enveloped-data`, `signed-data`),
/// empty when it says none.
fn smime_type(m: &Message) -> String {
    m.content_type()
        .and_then(|c| c.attribute("smime-type"))
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// Whether `m` is an encrypted S/MIME message: `pkcs7-mime` whose `smime-type`
/// is `enveloped-data` (or `authEnveloped-data`) -- not one signed, compressed,
/// or that only carries certificates. The old clients say no type: the
/// content's own then does, encrypted unless it says it is signed.
pub(crate) fn is_encrypted(m: &Message) -> bool {
    if !is_pkcs7_mime(m) {
        return false;
    }
    let kind = smime_type(m);
    if !kind.is_empty() {
        return kind.contains("enveloped");
    }
    !m.parts
        .first()
        .is_some_and(|p| cms::says_signed(p.contents()))
}

/// The CMS of an encrypted S/MIME message, decoded.
pub fn enveloped(raw: &[u8]) -> Option<Vec<u8>> {
    let m = MessageParser::default().parse(raw)?;
    if !is_encrypted(&m) {
        return None;
    }
    Some(m.parts.first()?.contents().to_vec())
}

/// What opening an S/MIME message came to.
#[derive(Debug)]
pub enum Outcome {
    /// The message as it reads decrypted, which key of the case's opened it, and
    /// whether the content was signed (not checked).
    Decrypted {
        bytes: Vec<u8>,
        key: usize,
        signed: bool,
    },
    /// Written to keys the case does not have.
    NoKey,
    /// Opened by a key, the content not readable (an old cipher).
    Failed(String),
}

/// An opaque signed entity's content (`pkcs7-mime; smime-type=signed-data`), else
/// `entity` itself.
fn unsigned(entity: Vec<u8>) -> (Vec<u8>, bool) {
    let inner = MessageParser::default().parse(&entity).and_then(|m| {
        (is_pkcs7_mime(&m) && smime_type(&m).contains("signed"))
            .then(|| cms::signed_content(m.parts.first()?.contents()))
            .flatten()
    });
    match inner {
        Some(content) => (content, true),
        None => {
            let signed = MessageParser::default().parse(&entity).is_some_and(|m| {
                m.content_type().is_some_and(|c| {
                    c.subtype()
                        .is_some_and(|s| s.eq_ignore_ascii_case("signed"))
                        && c.attribute("protocol")
                            .is_some_and(|p| p.to_ascii_lowercase().contains("pkcs7-signature"))
                })
            });
            (entity, signed)
        }
    }
}

/// Opens `raw` when it is an encrypted S/MIME message: who it was written to, and
/// what the case's `keys` made of it. `None` for any other message.
pub fn open(raw: &[u8], keys: &[CaseKey]) -> Option<(Vec<Recipient>, Outcome)> {
    let der = enveloped(raw)?;
    let recipients = cms::recipients(&der).ok()?;
    let outcome = match cms::open(&der, keys) {
        Ok(opened) => {
            let (entity, signed) = unsigned(opened.content);
            let note = format!("S/MIME, certificate {}", keys[opened.key].thumbprint);
            Outcome::Decrypted {
                bytes: super::pgp::decrypted_message(raw, &entity, &note),
                key: opened.key,
                signed,
            }
        }
        Err(cms::Error::NoKey | cms::Error::NotEnveloped) => Outcome::NoKey,
        Err(cms::Error::Unsupported(why)) => {
            Outcome::Failed(format!("the content is encrypted with {why}, not read"))
        }
    };
    Some((recipients, outcome))
}

#[cfg(test)]
mod tests;
