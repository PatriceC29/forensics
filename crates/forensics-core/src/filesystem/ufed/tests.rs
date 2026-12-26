use super::*;
use crate::datasource::file_source::FileDataSource;
use crate::datasource::memory::BytesSource;
use crate::filesystem::archive::{ArchiveFs, Content, Item};
use crate::filesystem::{FileSystemRegistry, FsPropertyValue, TimeBasis};

const UFD: &str = "[DeviceInfo]\r\nIMEI1=350000000000001\r\nModel=iPhone 12 Mini\r\nOS=26.1\r\nVendor=Apple\r\n\r\n[Dumps]\r\nFileDump=Apple_iPhone.zip\r\n\r\n[FileDump]\r\nType=ZIPfolder\r\nZIPLogicalPath=iPhoneDump\r\n\r\n[General]\r\nBackupPassword=4321\r\nExtractionType=AdvancedLogical\r\n";

/// A full file system's: one ZIP, named for the files and again for the key store.
const FFS: &str = "[DeviceInfo]\r\nModel=Phone X\r\nPasscodeLength_0=4\r\nPasscodeType_0=User Code\r\nPasscode_0=2580\r\nVendor=Maker\r\n\r\n[Dumps]\r\nFileDump=EXTRACTION_FFS.zip\r\nKeyStore=EXTRACTION_FFS.zip\r\n\r\n[FileDump]\r\nType=ZIPfolder\r\nZIPLogicalPath=Dump\r\n";

const UFDX: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<EvidenceCollection EvidenceID="x"><DeviceInfo Vendor="Apple" Model="iPhone" />
<Extractions><Extraction TransferType="AdvancedFileSystem" Path="AdvancedLogical File System 01\Apple_iPhone.ufd" /></Extractions>
</EvidenceCollection>"#;

#[test]
fn a_ufd_and_a_ufdx_say_the_dump_the_password_and_the_device() {
    let u = Ufd::parse(&format!("\u{feff}{UFD}"));
    assert_eq!(u.dumps(), ["Apple_iPhone.zip"]);
    assert_eq!(u.backup_password(), Some("4321"));
    let props = format!("{:?}", u.properties());
    assert!(
        props.contains("350000000000001") && props.contains("AdvancedLogical"),
        "{props}"
    );
    assert_eq!(
        ufdx_extractions(UFDX),
        ["AdvancedLogical File System 01/Apple_iPhone.ufd"]
    );
}

#[test]
fn a_ufdx_gives_its_dumps_and_never_a_path_out_of_its_folder() {
    let outside = tempfile::tempdir().unwrap();
    let dir = outside.path().join("Phone");
    let sub = dir.join("AdvancedLogical File System 01");
    std::fs::create_dir_all(&sub).unwrap();
    for folder in [outside.path(), &sub] {
        std::fs::write(folder.join("Apple_iPhone.ufd"), UFD).unwrap();
        std::fs::write(folder.join("Apple_iPhone.zip"), b"PK").unwrap();
    }
    // A second extraction, whole, but out of the folder, and a third that is not there.
    let ufdx = UFDX.replace(
        "</Extractions>",
        r#"<Extraction Path="..\Apple_iPhone.ufd" /><Extraction Path="Missing\x.ufd" /></Extractions>"#,
    );
    std::fs::write(dir.join("EvidenceCollection.ufdx"), ufdx).unwrap();
    let (found, missing) = extractions(&dir.join("EvidenceCollection.ufdx")).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].file, sub.join("Apple_iPhone.zip"));
    assert_eq!(
        found[0].ufd.get("DeviceInfo", "Model"),
        Some("iPhone 12 Mini")
    );
    assert_eq!(missing, ["../Apple_iPhone.ufd", "Missing/x.ufd"]);
}

#[test]
fn a_ufd_gives_its_own_dump_once_and_says_the_one_that_is_not_there() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("EXTRACTION_FFS.UFD");
    let read = |ufd: &str| {
        std::fs::write(&path, ufd).unwrap();
        let (found, missing) = extractions(&path).unwrap();
        let files: Vec<_> = found.into_iter().map(|e| e.file).collect();
        (files, missing)
    };
    assert_eq!(read(FFS), (vec![], vec!["EXTRACTION_FFS.zip".into()]));
    let zip = dir.path().join("EXTRACTION_FFS.zip");
    std::fs::write(&zip, b"PK").unwrap();
    assert_eq!(read(FFS), (vec![zip], vec![]));
    // The phone's code alone was looked for: no dump, and none missing.
    let code = "[General]\r\nExtractionType=PasswordExtraction\r\n";
    assert_eq!(read(code), (vec![], vec![]));
    // Out of its folder: this very file, by its whole path.
    let out = path.to_string_lossy().replace('\\', "/");
    let ufd = format!("[Dumps]\r\nFileDump={out}\r\n");
    assert_eq!(read(&ufd), (vec![], vec![out]));
    assert!(extractions(&dir.path().join("none.ufd")).is_err());
}

#[test]
fn the_volume_of_the_zip_says_what_its_ufd_does_and_the_code_joins_the_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("EXTRACTION_FFS.zip");
    let zip = crate::filesystem::archive::zip::tests::stored(&[("Dump/data/a.txt", b"a")], &[]);
    std::fs::write(&path, zip).unwrap();
    let said = || {
        let source = Arc::new(FileDataSource::open(&path).unwrap());
        let registry = FileSystemRegistry::with_defaults();
        let fs = registry.mount(source).unwrap().unwrap();
        let (codes, _) =
            crate::case::windows_artifacts::phone_keychain_secrets(fs.as_ref(), "phone");
        (fs.info().unwrap().property("ufedModel").cloned(), codes)
    };
    // The `.ufd` of another ZIP of the folder is not this one's.
    let other = FFS.replace("EXTRACTION_FFS", "Other");
    std::fs::write(dir.path().join("Other.ufd"), other).unwrap();
    assert_eq!(said(), (None, vec![]));
    std::fs::write(dir.path().join("EXTRACTION_FFS.ufd"), FFS).unwrap();
    let model = FsPropertyValue::Text("Phone X".into());
    assert_eq!(said(), (Some(model), vec!["2580".into()]));
}

fn tree(prefix: &'static str, files: &[(&str, &[u8])]) -> Arc<dyn FileSystem> {
    let items = files
        .iter()
        .map(|(p, b)| {
            let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(b.to_vec()));
            Item::new(
                p.to_string(),
                false,
                b.len() as u64,
                Content::Range(src, 0, b.len() as u64),
            )
        })
        .collect();
    Arc::new(ArchiveFs::new(prefix, items))
}

fn info() -> FsInfo {
    FsInfo {
        time_basis: TimeBasis::Utc,
        fs_type: "UFED".into(),
        label: None,
        total_bytes: 0,
        used_bytes: 0,
        free_bytes: 0,
        properties: Vec::new(),
        created: None,
    }
}

#[test]
fn the_afc_folder_is_grafted_where_the_phone_keeps_it() {
    // The rebuilt phone: a file of the backup in Media, another elsewhere.
    let phone = tree(
        "zip",
        &[
            ("private/var/mobile/Media/Recordings/a.m4a", b"rec"),
            ("private/var/mobile/Library/SMS/sms.db", b"sms"),
        ],
    );
    // The dump: AFC's Media folder, and the lockdown values.
    let dump = tree(
        "tar",
        &[
            ("iPhoneDump/AFC Service/PhotoData/Photos.sqlite", b"photos"),
            ("iPhoneDump/AFC Service/Recordings/b.m4a", b"afc"),
            ("iPhoneDump/Lockdown Service/PhoneInfo.xml", b"<x/>"),
        ],
    );
    let fs = Grafted::new(
        Some(phone),
        vec![
            Graft {
                at: "/private/var/mobile/Media".into(),
                fs: Arc::clone(&dump),
                dir: "/iPhoneDump/AFC Service".into(),
            },
            Graft {
                at: "/_UFED/Lockdown Service".into(),
                fs: dump,
                dir: "/iPhoneDump/Lockdown Service".into(),
            },
        ],
        info(),
    );
    let names = |p: &str| {
        let mut v: Vec<String> = fs
            .read_dir(p)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        v.sort();
        v
    };
    assert_eq!(names("/"), ["_UFED", "private"]);
    assert_eq!(
        names("/private/var/mobile/Media"),
        ["PhotoData", "Recordings"]
    );
    // A folder both have: the backup's and AFC's files together.
    assert_eq!(
        names("/private/var/mobile/Media/Recordings"),
        ["a.m4a", "b.m4a"]
    );
    assert_eq!(names("/_UFED"), ["Lockdown Service"]);
    // Opened by path and by the address the listing gives.
    let read = |p: &str| {
        let s = fs.open_file(p).unwrap();
        s.read_range(0..s.len()).unwrap()
    };
    assert_eq!(
        read("/private/var/mobile/Media/PhotoData/Photos.sqlite"),
        b"photos"
    );
    assert_eq!(read("/private/var/mobile/Library/SMS/sms.db"), b"sms");
    let e = fs
        .read_dir("/private/var/mobile/Media/Recordings")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "b.m4a")
        .unwrap();
    assert!(e.address.starts_with("g0!"));
    let s = fs
        .open_entry(
            "/private/var/mobile/Media/Recordings/b.m4a",
            Some(&e.address),
        )
        .unwrap();
    assert_eq!(s.read_range(0..3).unwrap(), b"afc");
    // No backup (it did not open): the grafts alone.
    let alone = Grafted::new(None, Vec::new(), info());
    assert!(alone.read_dir("/").is_err());
}

/// `FORENSICS_UFDX`: a real `EvidenceCollection.ufdx`. Its first extraction rebuilt as the application does it
/// (`source_commands::ufed_volume`): the dump's ZIP mounted, the backup opened with the `.ufd`'s password, AFC
/// grafted; a few files the phone's rules look for, and the keychain.
#[test]
#[ignore]
fn real_ufed_extraction() {
    let Ok(ufdx) = std::env::var("FORENSICS_UFDX") else {
        return;
    };
    let ufdx = std::path::PathBuf::from(ufdx);
    let dir = ufdx.parent().unwrap();
    let rel = ufdx_extractions(&std::fs::read_to_string(&ufdx).unwrap()).remove(0);
    let ufd_path = dir.join(&rel);
    let ufd = Ufd::parse(&String::from_utf8_lossy(&std::fs::read(&ufd_path).unwrap()));
    let root = ufd.get("FileDump", "ZIPLogicalPath").unwrap();
    let zip_path = ufd_path.parent().unwrap().join(ufd.dumps()[0]);
    let started = std::time::Instant::now();
    let src: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&zip_path).unwrap());
    let dump: Arc<dyn FileSystem> = Arc::from(
        crate::filesystem::archive::open_volume(src)
            .unwrap()
            .unwrap(),
    );
    println!("ZIP mounted in {:?}", started.elapsed());
    let backup_dir = format!("/{root}/Backup Service");
    let udid = dump.read_dir(&backup_dir).unwrap().remove(0).name;
    let snapshot = format!("{backup_dir}/{udid}/Snapshot");
    let started = std::time::Instant::now();
    let backup = crate::filesystem::ios_backup::IosBackupFs::open_preferring(
        Arc::clone(&dump),
        &snapshot,
        ufd.backup_password(),
    )
    .unwrap();
    println!(
        "backup opened in {:?}, password {:?}",
        started.elapsed(),
        backup.password()
    );
    let mut info = backup.info().unwrap();
    info.properties.extend(ufd.properties());
    let fs = Grafted::new(
        Some(Arc::new(backup)),
        vec![
            Graft {
                at: "/private/var/mobile/Media".into(),
                fs: Arc::clone(&dump),
                dir: format!("/{root}/AFC Service"),
            },
            Graft {
                at: "/_UFED/Lockdown Service".into(),
                fs: dump,
                dir: format!("/{root}/Lockdown Service"),
            },
        ],
        info,
    );
    for p in [
        "/private/var/mobile/Media/PhotoData/Photos.sqlite",
        "/private/var/mobile/Media/Downloads/downloads.28.sqlitedb",
        "/private/var/mobile/Library/SMS/sms.db",
        "/private/var/mobile/Library/AddressBook/AddressBook.sqlitedb",
        "/private/var/Keychains/keychain-backup.plist",
        "/_UFED/Lockdown Service/PhoneInfo.xml",
    ] {
        println!(
            "{p}: {:?}",
            fs.open_file(p).map(|s| s.len()).map_err(|e| e.to_string())
        );
    }
    let media: Vec<String> = fs
        .read_dir("/private/var/mobile/Media")
        .unwrap()
        .into_iter()
        .map(|e| {
            format!(
                "{}{}",
                e.name,
                if e.address.starts_with('g') {
                    " (AFC)"
                } else {
                    ""
                }
            )
        })
        .collect();
    println!("Media: {media:?}");
    println!("{:?}", fs.info().unwrap().properties);
}
