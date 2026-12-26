use std::collections::BTreeMap;

use super::*;
use crate::case::Case;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/certificates");

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}/{name}")).unwrap()
}

fn new_case() -> (tempfile::TempDir, Case) {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "CERT-1", &BTreeMap::new(), None).unwrap();
    (dir, case)
}

/// The file read then stored, as `import_case_certificate` does.
fn import(conn: &Connection, bytes: &[u8], origin: &str, typed: Option<&str>) -> (Stored, Import) {
    let case = super::super::secrets::password_candidates(conn).unwrap();
    let Read::Certificates(import) = read(bytes, &case, typed) else {
        panic!("not read");
    };
    (store(conn, &import, origin).unwrap(), import)
}

fn stored(new: usize) -> Stored {
    Stored {
        certificates: 1,
        with_key: 1,
        new,
    }
}

/// A `.pfx` asks for its password, opens with a typed one (offered to keep) or
/// with one of the case's (not offered again); the certificate is kept once.
#[test]
fn a_pfx_is_imported_with_the_typed_password_or_the_cases() {
    let (_dir, case) = new_case();
    let conn = case.connection();
    let pfx = fixture("aes.pfx");
    assert_eq!(read(&pfx, &[], None), Read::NeedsPassword);
    let (done, file) = import(conn, &pfx, "a.pfx", Some("Secret123"));
    assert_eq!(done, stored(1));
    assert_eq!(file.password.as_deref(), Some("Secret123"));
    super::super::secrets::add_passwords(conn, &["Secret123".to_string()]).unwrap();
    let (done, file) = import(conn, &fixture("des3.pfx"), "b.pfx", None);
    assert_eq!((done, file.password), (stored(0), None));
    let rows = list(conn).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].subject, "Alice Martin");
    assert_eq!(
        rows[0].thumbprint,
        "21242487527b88ed2f83d19a23fb61d56d964fff"
    );
    assert_eq!(rows[0].key_bits, Some(1024));
    assert_eq!(rows[0].origin, "a.pfx");
    assert_eq!(read(b"not a certificate", &[], None), Read::NotACertificate);
}

/// A certificate found by a treatment joins once, gets its key later; deleted by
/// the user, it is not brought back by a treatment -- only by importing it again.
#[test]
fn a_discovered_certificate_joins_once_and_a_deleted_one_stays_deleted() {
    let (_dir, case) = new_case();
    let conn = case.connection();
    let cert = fixture("cert.der");
    let key = fixture("key_pkcs1.der");
    let found = |key: Option<&Vec<u8>>| {
        [Found {
            certificate: cert.clone(),
            private_key: key.cloned(),
            origin: "iPhone : keychain".into(),
        }]
    };
    assert_eq!(add_discovered(conn, &found(None)).unwrap(), 1);
    assert_eq!(list(conn).unwrap()[0].key_bits, None);
    assert_eq!(add_discovered(conn, &found(Some(&key))).unwrap(), 0);
    assert_eq!(list(conn).unwrap()[0].key_bits, Some(1024));
    assert_eq!(list(conn).unwrap()[0].origin, "iPhone : keychain");
    soft_delete(conn, list(conn).unwrap()[0].id).unwrap();
    assert_eq!(add_discovered(conn, &found(Some(&key))).unwrap(), 0);
    assert!(list(conn).unwrap().is_empty());
    let (done, _) = import(conn, &fixture("cert.pem"), "cert.pem", None);
    assert_eq!((done.new, list(conn).unwrap().len()), (1, 1));
}

/// An RSA key goes with its own certificate only; an elliptic one, alone with the
/// only certificate, is taken for its key.
#[test]
fn a_key_is_paired_with_its_own_certificate() {
    let (_dir, case) = new_case();
    let conn = case.connection();
    let (done, _) = import(conn, &fixture("cert_other_key.pem"), "x.pem", None);
    assert_eq!(done.with_key, 0);
    let (done, _) = import(conn, &fixture("ec.pem"), "ec.pem", None);
    assert_eq!(done.with_key, 1);
}

/// A certificate of an iPhone's keychain says the file it was found in, and one
/// kept before without it gets it when the treatment is run again.
#[test]
fn a_discovered_certificate_says_its_file() {
    use super::super::{file_refs, hosts, sources, windows_artifacts as wa};
    use base64::Engine;
    let (_dir, case) = new_case();
    let conn = case.connection();
    let host_id = hosts::create_host(conn, "Phone").unwrap();
    let source = sources::add_source(
        conn,
        &sources::NewSource {
            host_id,
            display_name: "Phone",
            backend_kind: "raw",
            origin_path: Some("/x"),
            device_id: None,
            volume_uuid: None,
            size_bytes: None,
            parent_source_id: None,
            partition_offset: None,
            device_kind: None,
            is_snapshot: false,
            created_on: None,
            modified_on: None,
            accessed_on: None,
        },
    )
    .unwrap();
    let path = "/extra/KeychainDump/backup_keychain_v2.plist";
    let file = file_refs::NewFile {
        address: "zip:1".into(),
        name: "backup_keychain_v2.plist".into(),
        path: path.into(),
        is_dir: false,
        is_deleted: false,
        is_virtual: false,
        fs_node_id: None,
        size_bytes: None,
        created: None,
        modified: None,
        accessed: None,
        attributes: None,
        time_basis: None,
    };
    file_refs::upsert_files(conn, source, None, &[file]).unwrap();
    let id = conn
        .query_row("SELECT id FROM file_ref WHERE path = ?1", [path], |r| {
            r.get(0)
        })
        .unwrap();
    let der = base64::engine::general_purpose::STANDARD.encode(fixture("cert.der"));
    let row = wa::NewArtifact {
        kind: "ios.keychain".into(),
        data: BTreeMap::from([("certificate_der".to_string(), der.into())]),
        origin_file_id: Some(id),
        origin_path: Some(path.into()),
        ..Default::default()
    };
    wa::insert(conn, source, &[row]).unwrap();
    let mut found = wa::discovered_certificates(conn, source).unwrap();
    let origin = std::mem::replace(&mut found[0].origin, "Phone : ".into());
    assert_eq!(origin, format!("Phone : {path}"));
    add_discovered(conn, &found).unwrap();
    found[0].origin = origin.clone();
    add_discovered(conn, &found).unwrap();
    assert_eq!(list(conn).unwrap()[0].origin, origin);
}
