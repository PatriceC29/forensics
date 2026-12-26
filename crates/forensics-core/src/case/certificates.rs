//! The case's certificates and their private keys: imported by the user
//! (`.cer`/`.crt`/`.pem`, `.pfx`/`.p12` opened with the case's passwords) or
//! found in the evidence (an iPhone's keychain), once each by thumbprint -- one
//! the user deleted is not brought back by a treatment, only by importing it
//! again. Kept in the clear, like the trousseau's passwords. The RSA keys are
//! published (`crypto::case_keys`) for what decrypts with them (EFS).

use rusqlite::{params, Connection, OptionalExtension};

use super::CaseError;
use crate::crypto::{pkcs12, x509};

pub struct CertificateRow {
    pub id: i64,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub thumbprint: String,
    /// The private key's size in bits, when the case has it.
    pub key_bits: Option<usize>,
    pub origin: String,
    pub created_on: String,
}

/// Every live certificate, oldest first.
pub fn list(conn: &Connection) -> Result<Vec<CertificateRow>, CaseError> {
    let mut stmt = conn.prepare(
        "SELECT id, subject, issuer, serial, not_before, not_after, thumbprint,
                private_key, origin, created_on
         FROM case_certificate WHERE deleted_on IS NULL ORDER BY id",
    )?;
    let rows = stmt.query_map([], |r| {
        let key: Option<Vec<u8>> = r.get(7)?;
        Ok(CertificateRow {
            id: r.get(0)?,
            subject: r.get(1)?,
            issuer: r.get(2)?,
            serial: r.get(3)?,
            not_before: r.get(4)?,
            not_after: r.get(5)?,
            thumbprint: r.get(6)?,
            key_bits: key.map(|k| x509::rsa_private_key(&k).map_or(0, |k| k.n.len() * 8)),
            origin: r.get(8)?,
            created_on: r.get(9)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(CaseError::from)
}

/// Hands the store's RSA keys to `crypto::case_keys`. A failed read leaves the
/// list empty, never stale.
pub fn publish(conn: &Connection) {
    // The case's tests would change the keys under the EFS test.
    #[cfg(test)]
    let _guard = crate::crypto::document_passwords::test_guard();
    let keys = (|| -> rusqlite::Result<Vec<crate::crypto::case_keys::CaseKey>> {
        let mut stmt = conn.prepare(
            "SELECT private_key, subject, thumbprint FROM case_certificate
             WHERE deleted_on IS NULL AND private_key IS NOT NULL",
        )?;
        let keys = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .filter_map(|row| {
                let (key, subject, thumbprint) = row.ok()?;
                Some(crate::crypto::case_keys::CaseKey {
                    key: x509::rsa_private_key(&key)?,
                    subject,
                    thumbprint,
                })
            })
            .collect();
        Ok(keys)
    })();
    crate::crypto::case_keys::set(keys.unwrap_or_default());
}

/// What [`add`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Added {
    New,
    /// The certificate was there; its private key was not.
    KeyAdded,
    /// Nothing new (or deleted by the user, for a certificate found by a treatment).
    Known,
}

/// Adds `certificate` (DER) and its private key (PKCS#1 or PKCS#8 DER). `restore`:
/// the user imported it, so one deleted comes back. Not published: the caller does,
/// once for all it adds.
fn add(
    conn: &Connection,
    certificate: &[u8],
    key: Option<&[u8]>,
    origin: &str,
    restore: bool,
) -> Result<Option<Added>, CaseError> {
    let Some(c) = x509::certificate(certificate) else {
        return Ok(None);
    };
    let existing: Option<(i64, bool, bool)> = conn
        .query_row(
            "SELECT id, private_key IS NOT NULL, deleted_on IS NOT NULL
             FROM case_certificate WHERE thumbprint = ?1",
            [&c.thumbprint],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((id, has_key, deleted)) = existing else {
        conn.execute(
            "INSERT INTO case_certificate (thumbprint, subject, issuer, serial, not_before,
               not_after, certificate, private_key, origin, created_on)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                c.thumbprint,
                c.subject,
                c.issuer,
                c.serial,
                c.not_before.unwrap_or_default(),
                c.not_after.unwrap_or_default(),
                certificate,
                key,
                origin,
                crate::dates::now(),
            ],
        )?;
        return Ok(Some(Added::New));
    };
    // Found before 2026-12-22, its file was not said ("<volume> : ").
    conn.execute(
        "UPDATE case_certificate SET origin = ?1 WHERE id = ?2 AND origin LIKE '% : '",
        params![origin, id],
    )?;
    if deleted && !restore {
        return Ok(Some(Added::Known));
    }
    let mut added = Added::Known;
    if deleted {
        conn.execute(
            "UPDATE case_certificate SET deleted_on = NULL WHERE id = ?1",
            [id],
        )?;
        added = Added::New;
    }
    if let (false, Some(key)) = (has_key, key) {
        conn.execute(
            "UPDATE case_certificate SET private_key = ?1 WHERE id = ?2",
            params![key, id],
        )?;
        if added == Added::Known {
            added = Added::KeyAdded;
        }
    }
    Ok(Some(added))
}

/// Each certificate with the private key that goes with it: an RSA key by its
/// modulus, else the only key with the only certificate when neither is RSA's
/// (nothing here tells whether they go together).
fn pair(certificates: Vec<Vec<u8>>, keys: Vec<Vec<u8>>) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let only = (certificates.len() == 1 && keys.len() == 1)
        .then(|| keys[0].clone())
        .filter(|k| x509::rsa_private_key(k).is_none());
    certificates
        .into_iter()
        .map(|cert| {
            let modulus = x509::certificate(&cert).and_then(|c| c.rsa_modulus);
            let key = keys
                .iter()
                .find(|k| modulus.is_some() && x509::rsa_private_key(k).map(|k| k.n) == modulus)
                .cloned()
                .or_else(|| only.clone().filter(|_| modulus.is_none()));
            (cert, key)
        })
        .collect()
}

/// A certificate a treatment found in the evidence.
pub struct Found {
    /// DER.
    pub certificate: Vec<u8>,
    /// DER (PKCS#1 or PKCS#8).
    pub private_key: Option<Vec<u8>>,
    /// Where it was found.
    pub origin: String,
}

/// Adds what a treatment found, once each by thumbprint: a certificate the user
/// deleted does not come back; one already there gets its key if it lacked one.
/// How many were new.
pub fn add_discovered(conn: &Connection, found: &[Found]) -> Result<usize, CaseError> {
    let mut new = 0;
    let mut changed = false;
    for f in found {
        match add(
            conn,
            &f.certificate,
            f.private_key.as_deref(),
            &f.origin,
            false,
        )? {
            Some(Added::New) => {
                new += 1;
                changed = true;
            }
            Some(Added::KeyAdded) => changed = true,
            _ => {}
        }
    }
    if changed {
        publish(conn);
    }
    Ok(new)
}

/// What a file the user picked holds ([`read`]).
#[derive(Debug, PartialEq, Eq)]
pub enum Read {
    Certificates(Import),
    /// A PKCS#12 file none of the passwords open.
    NeedsPassword,
    /// A PKCS#12 file protected in a way this does not read.
    Unsupported,
    /// Neither a certificate nor a PKCS#12 file.
    NotACertificate,
}

/// The certificates of a file, each with its private key when it holds it.
#[derive(Debug, PartialEq, Eq)]
pub struct Import {
    pairs: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// What stayed closed in the file (a scheme this does not read).
    pub unread: usize,
    /// The typed password, when it opened the file and the case did not know it
    /// (worth offering to keep).
    pub password: Option<String>,
}

/// Reads a file the user picked: a certificate (DER or PEM, with the PEM's
/// unencrypted private keys) or a PKCS#12 file, opened with `typed`, the empty
/// password, then the `case`'s. Apart from [`store`], without the case: trying a
/// thousand passwords may take a while, and nothing else waits for it.
pub fn read(bytes: &[u8], case: &[String], typed: Option<&str>) -> Read {
    let mut password = None;
    let mut unread = 0;
    let (certificates, keys) = if let Some(der) = x509::certificate_der(bytes) {
        let mut certs: Vec<Vec<u8>> = x509::pem(bytes, "CERTIFICATE")
            .into_iter()
            .filter(|d| x509::certificate(d).is_some())
            .collect();
        if certs.is_empty() {
            certs.push(der);
        }
        let mut keys = x509::pem(bytes, "PRIVATE KEY");
        keys.extend(x509::pem(bytes, "RSA PRIVATE KEY"));
        (certs, keys)
    } else {
        let mut tried: Vec<String> = typed.map(str::to_string).into_iter().collect();
        tried.push(String::new());
        tried.extend(case.iter().cloned());
        match pkcs12::open(bytes, &tried) {
            Ok((contents, used)) => {
                if typed == Some(used.as_str()) && !used.is_empty() && !case.contains(&used) {
                    password = Some(used);
                }
                unread = contents.unread;
                (contents.certificates, contents.keys)
            }
            Err(pkcs12::Error::WrongPassword) => return Read::NeedsPassword,
            Err(pkcs12::Error::NotPkcs12) => return Read::NotACertificate,
        }
    };
    let mut pairs = pair(certificates, keys);
    pairs.retain(|(cert, _)| x509::certificate(cert).is_some());
    if pairs.is_empty() {
        return if unread > 0 {
            Read::Unsupported
        } else {
            Read::NotACertificate
        };
    }
    Read::Certificates(Import {
        pairs,
        unread,
        password,
    })
}

/// What [`store`] did.
#[derive(Debug, PartialEq, Eq)]
pub struct Stored {
    /// The file's certificates, new or already there.
    pub certificates: usize,
    pub with_key: usize,
    pub new: usize,
}

/// Puts what [`read`] found into the case. `origin`: what the store says it came
/// from.
pub fn store(conn: &Connection, import: &Import, origin: &str) -> Result<Stored, CaseError> {
    let mut stored = Stored {
        certificates: import.pairs.len(),
        with_key: 0,
        new: 0,
    };
    for (cert, key) in &import.pairs {
        let added = add(conn, cert, key.as_deref(), origin, true)?;
        stored.with_key += usize::from(key.is_some());
        stored.new += usize::from(added == Some(Added::New));
    }
    publish(conn);
    Ok(stored)
}

pub fn soft_delete(conn: &Connection, id: i64) -> Result<(), CaseError> {
    conn.execute(
        "UPDATE case_certificate SET deleted_on = ?1 WHERE id = ?2",
        params![crate::dates::now(), id],
    )?;
    publish(conn);
    Ok(())
}

#[cfg(test)]
mod tests;
