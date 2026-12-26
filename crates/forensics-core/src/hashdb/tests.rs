use super::*;
use crate::job::CancellationToken;

const SHA1_EMPTY: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
const SHA1_ONE: &str = "356a192b7913b04c54574d18c28d46e6395428ab";
const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const SHA256_ONE: &str = "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b";

fn algos(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

fn import(db: &mut HashDb, dir: &Path, csv: &str, plan: &ImportPlan) -> ImportReport {
    let path = dir.join("in.csv");
    std::fs::write(&path, csv).unwrap();
    db.import_csv(&path, plan, &CancellationToken::new(), &mut |_, _| {})
        .unwrap()
}

#[test]
fn a_base_is_created_listed_renamed_and_deleted() {
    let dir = tempfile::tempdir().unwrap();
    assert!(list(dir.path()).unwrap().is_empty());
    let info = create(
        dir.path(),
        " NSRL ",
        &algos(&["SHA-1"]),
        Category::Irrelevant,
    )
    .unwrap();
    assert_eq!(info.name, "NSRL");
    assert_eq!(info.counts, [0]);
    let other = create(dir.path(), "autres", &algos(&["MD5"]), Category::Notable).unwrap();
    assert_ne!(info.id, other.id);
    let names: Vec<String> = list(dir.path())
        .unwrap()
        .into_iter()
        .map(|i| i.name)
        .collect();
    assert_eq!(names, ["autres", "NSRL"]);

    let mut db = HashDb::open(dir.path(), &info.id).unwrap();
    db.update("NSRL 2026", Category::Uncategorized).unwrap();
    drop(db);
    let reopened = HashDb::open(dir.path(), &info.id).unwrap().info;
    assert_eq!(
        (reopened.name.as_str(), reopened.category),
        ("NSRL 2026", Category::Uncategorized)
    );

    delete(dir.path(), &info.id).unwrap();
    assert_eq!(list(dir.path()).unwrap().len(), 1);
    assert!(
        HashDb::open(dir.path(), "../x").is_err(),
        "an id is never a path"
    );
}

#[test]
fn algorithms_must_be_known_one_or_two_and_distinct() {
    let dir = tempfile::tempdir().unwrap();
    for bad in [
        algos(&[]),
        algos(&["SHA-1", "SHA-1"]),
        algos(&["SHA-1", "MD5", "SHA-256"]),
        algos(&["SHA-3"]),
    ] {
        assert!(
            create(dir.path(), "x", &bad, Category::Notable).is_err(),
            "{bad:?}"
        );
    }
    assert!(create(dir.path(), "  ", &algos(&["MD5"]), Category::Notable).is_err());
}

#[test]
fn digests_are_checked_for_form_and_length() {
    assert_eq!(
        parse_digest("SHA-1", &SHA1_EMPTY.to_uppercase())
            .unwrap()
            .len(),
        20
    );
    assert!(parse_digest("SHA-1", &format!(" {SHA1_EMPTY} ")).is_some());
    assert!(parse_digest("SHA-1", &SHA1_EMPTY[1..]).is_none());
    assert!(parse_digest("SHA-1", &SHA1_EMPTY.replace('d', "g")).is_none());
    assert!(parse_digest("SHA-256", SHA1_EMPTY).is_none());
    assert_eq!(digest_len("CRC-32"), Some(4));
    assert_eq!(digest_len("BLAKE2"), Some(64));
}

#[test]
fn manual_additions_refuse_duplicates_and_invalid_values() {
    let dir = tempfile::tempdir().unwrap();
    let info = create(
        dir.path(),
        "b",
        &algos(&["SHA-1", "SHA-256"]),
        Category::Notable,
    )
    .unwrap();
    let mut db = HashDb::open(dir.path(), &info.id).unwrap();
    assert_eq!(db.add(&[SHA1_EMPTY, SHA256_EMPTY]).unwrap(), Added::New);
    assert_eq!(
        db.add(&[&SHA1_EMPTY.to_uppercase(), SHA256_EMPTY]).unwrap(),
        Added::Duplicate
    );
    assert!(
        db.add(&[SHA1_EMPTY]).is_err(),
        "both algorithms are required"
    );
    assert!(
        db.add(&[SHA256_EMPTY, SHA1_EMPTY]).is_err(),
        "each in its own place"
    );
    assert!(db.contains(&[SHA1_EMPTY, SHA256_EMPTY]).unwrap());
    assert!(!db.contains(&[SHA1_ONE, SHA256_ONE]).unwrap());
    assert_eq!((db.info.entries, db.info.counts.clone()), (1, vec![1, 1]));
}

#[test]
fn an_import_reports_imported_duplicates_and_rejected_rows() {
    let dir = tempfile::tempdir().unwrap();
    let info = create(
        dir.path(),
        "b",
        &algos(&["SHA-1", "SHA-256"]),
        Category::Notable,
    )
    .unwrap();
    let mut db = HashDb::open(dir.path(), &info.id).unwrap();
    db.add(&[SHA1_ONE, SHA256_ONE]).unwrap();
    let csv = format!(
        "SHA256,FileName,SHA1\r\n\
         {SHA256_EMPTY},empty.txt,{SHA1_EMPTY}\r\n\
         \r\n\
         {SHA256_EMPTY},again.txt,{SHA1_EMPTY}\r\n\
         {SHA256_ONE},one.txt,{SHA1_ONE}\r\n\
         {SHA256_ONE},sha1-only.txt,\r\n\
         nothex,bad.txt,{SHA1_EMPTY}\r\n"
    );
    let path = dir.path().join("in.csv");
    std::fs::write(&path, &csv).unwrap();

    let analysis = analyze_csv(&path, &db.info.algorithms).unwrap();
    assert_eq!(analysis.delimiter, ',');
    assert!(analysis.has_header);
    assert_eq!(
        analysis.mapping,
        [Some(2), Some(0)],
        "by header name, in base order"
    );

    let report = import(
        &mut db,
        dir.path(),
        &csv,
        &ImportPlan {
            delimiter: ',',
            has_header: true,
            columns: vec![2, 0],
        },
    );
    assert_eq!(
        report,
        ImportReport {
            lines: 5,
            imported: 1,
            duplicates: 2,
            rejected: 2,
            cancelled: false
        }
    );
    assert_eq!(db.info.entries, 2);
}

#[test]
fn columns_without_a_header_are_recognized_by_their_values() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("in.csv");
    std::fs::write(
        &path,
        format!("x;{SHA256_EMPTY};{SHA1_EMPTY}\ny;{SHA256_ONE};{SHA1_ONE}\n"),
    )
    .unwrap();
    let analysis = analyze_csv(&path, &algos(&["SHA-1", "SHA-256"])).unwrap();
    assert_eq!(analysis.delimiter, ';');
    assert!(!analysis.has_header);
    assert_eq!(analysis.mapping, [Some(2), Some(1)]);
    assert_eq!(analysis.columns[1].samples, [SHA256_EMPTY, SHA256_ONE]);
}

#[test]
fn an_export_reimports_to_the_same_base() {
    let dir = tempfile::tempdir().unwrap();
    let info = create(
        dir.path(),
        "a/b",
        &algos(&["SHA-1", "SHA-256"]),
        Category::Notable,
    )
    .unwrap();
    let mut db = HashDb::open(dir.path(), &info.id).unwrap();
    db.add(&[SHA1_EMPTY, SHA256_EMPTY]).unwrap();
    db.add(&[SHA1_ONE, SHA256_ONE]).unwrap();

    let out = export_path(dir.path(), &db.info.name);
    assert_eq!(out.file_name().unwrap(), "a_b.csv");
    assert_eq!(db.export_csv(&out).unwrap(), 2);
    assert_eq!(
        export_path(dir.path(), "a/b").file_name().unwrap(),
        "a_b (2).csv"
    );

    let copy = create(
        dir.path(),
        "copie",
        &algos(&["SHA-1", "SHA-256"]),
        Category::Notable,
    )
    .unwrap();
    let mut copy = HashDb::open(dir.path(), &copy.id).unwrap();
    let analysis = analyze_csv(&out, &copy.info.algorithms).unwrap();
    let plan = ImportPlan {
        delimiter: analysis.delimiter,
        has_header: analysis.has_header,
        columns: analysis.mapping.iter().map(|c| c.unwrap()).collect(),
    };
    let report = copy
        .import_csv(&out, &plan, &CancellationToken::new(), &mut |_, _| {})
        .unwrap();
    assert_eq!((report.imported, report.rejected), (2, 0));
    assert!(copy.contains(&[SHA1_ONE, SHA256_ONE]).unwrap());
}

#[test]
fn a_cancelled_import_keeps_what_it_committed() {
    let dir = tempfile::tempdir().unwrap();
    let info = create(dir.path(), "b", &algos(&["CRC-32"]), Category::Notable).unwrap();
    let mut db = HashDb::open(dir.path(), &info.id).unwrap();
    let csv: String = (0..120_000u32).map(|i| format!("{i:08x}\n")).collect();
    let cancel = CancellationToken::new();
    cancel.cancel();
    let path = dir.path().join("in.csv");
    std::fs::write(&path, csv).unwrap();
    let plan = ImportPlan {
        delimiter: ',',
        has_header: false,
        columns: vec![0],
    };
    let report = db
        .import_csv(&path, &plan, &cancel, &mut |_, _| {})
        .unwrap();
    assert!(report.cancelled);
    assert_eq!(report.imported, 50_000, "stopped after the first batch");
    assert_eq!(
        HashDb::open(dir.path(), &info.id).unwrap().info.entries,
        50_000
    );
}

/// The NSRL RDS legacy layout: every field quoted, digests uppercase,
/// several algorithms and other columns side by side.
#[test]
fn an_nsrl_style_file_is_read_by_its_quoted_header() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("NSRLFile.txt");
    std::fs::write(
        &path,
        format!(
            "\"SHA-1\",\"MD5\",\"CRC32\",\"FileName\",\"FileSize\"\r\n\
             \"{}\",\"D41D8CD98F00B204E9800998ECF8427E\",\"00000000\",\"empty.txt\",0\r\n",
            SHA1_EMPTY.to_uppercase()
        ),
    )
    .unwrap();
    let analysis = analyze_csv(&path, &algos(&["MD5", "SHA-1"])).unwrap();
    assert!(analysis.has_header);
    assert_eq!(analysis.mapping, [Some(1), Some(0)]);
    assert_eq!(analysis.columns[3].header.as_deref(), Some("FileName"));
}

/// A base of the first (SQLite) format is converted on listing: same name,
/// category and entries, the old file gone.
#[test]
fn a_sqlite_base_of_the_first_format_is_converted() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("1a2b.hashdb");
    {
        let conn = rusqlite::Connection::open(&old).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE entry (h1 BLOB NOT NULL, h2 BLOB NOT NULL, PRIMARY KEY (h1, h2)) WITHOUT ROWID;",
        )
        .unwrap();
        for (k, v) in [
            ("format", "forensics-hashdb"),
            ("version", "1"),
            ("name", "Ancienne"),
            ("category", "irrelevant"),
            ("algorithms", "SHA-1,SHA-256"),
            ("created_on", "2026-10-02T10:00:00+00:00"),
            ("entries", "2"),
        ] {
            conn.execute("INSERT INTO meta VALUES (?1, ?2)", [k, v])
                .unwrap();
        }
        for (a, b) in [(SHA1_EMPTY, SHA256_EMPTY), (SHA1_ONE, SHA256_ONE)] {
            conn.execute(
                "INSERT INTO entry VALUES (?1, ?2)",
                [
                    parse_digest("SHA-1", a).unwrap(),
                    parse_digest("SHA-256", b).unwrap(),
                ],
            )
            .unwrap();
        }
    }
    assert!(
        list(dir.path()).unwrap().is_empty(),
        "listing converts nothing"
    );
    let pending = legacy::pending(dir.path());
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].name, "Ancienne");
    // A conversion cut short left this behind: cleared, never listed.
    std::fs::create_dir_all(dir.path().join(".converting/x.fhdb")).unwrap();
    let mut progress = Vec::new();
    legacy::convert(dir.path(), &pending[0], &mut |d, t| progress.push((d, t))).unwrap();
    assert_eq!(progress.last(), Some(&(2, 2)));
    assert!(!dir.path().join(".converting").exists());
    let bases = list(dir.path()).unwrap();
    assert_eq!(bases.len(), 1);
    let b = &bases[0];
    assert_eq!(
        (b.name.as_str(), b.category),
        ("Ancienne", Category::Irrelevant)
    );
    assert_eq!((b.entries, b.counts.clone()), (2, vec![2, 2]));
    assert_eq!(b.created_on, "2026-10-02T10:00:00+00:00");
    assert!(!old.exists());
    let db = HashDb::open(dir.path(), &b.id).unwrap();
    assert!(db.contains(&[SHA1_ONE, SHA256_ONE]).unwrap());
}

/// Entries added by hand are found at once, merged by the next import, and
/// each algorithm can be searched on its own.
#[test]
fn added_entries_are_found_then_merged_by_the_next_import() {
    let dir = tempfile::tempdir().unwrap();
    let info = create(
        dir.path(),
        "b",
        &algos(&["SHA-1", "SHA-256"]),
        Category::Notable,
    )
    .unwrap();
    let mut db = HashDb::open(dir.path(), &info.id).unwrap();
    db.add(&[SHA1_ONE, SHA256_ONE]).unwrap();
    let sha256 = |v: &str| parse_digest("SHA-256", v).unwrap();
    assert!(db.has_digest(1, &sha256(SHA256_ONE)).unwrap());
    let report = import(
        &mut db,
        dir.path(),
        &format!("{SHA1_EMPTY},{SHA256_EMPTY}\n{SHA1_ONE},{SHA256_ONE}\n"),
        &ImportPlan {
            delimiter: ',',
            has_header: false,
            columns: vec![0, 1],
        },
    );
    assert_eq!((report.imported, report.duplicates), (1, 1));
    assert!(!dir
        .path()
        .join(format!("{}.fhdb/added.bin", info.id))
        .exists());
    assert_eq!((db.info.entries, db.info.counts.clone()), (2, vec![2, 2]));
    assert!(db
        .has_digest(0, &parse_digest("SHA-1", SHA1_EMPTY).unwrap())
        .unwrap());
    assert!(db.has_digest(1, &sha256(SHA256_ONE)).unwrap());
    assert!(!db
        .has_digest(1, &sha256(&SHA256_ONE.replace('6', "7")))
        .unwrap());
}

/// A file is found by every digest the base has when it has them all (a
/// pair must match whole), by the one it has otherwise.
#[test]
fn find_matches_a_whole_pair_or_the_one_digest_known() {
    let dir = tempfile::tempdir().unwrap();
    let info = create(
        dir.path(),
        "b",
        &algos(&["SHA-1", "SHA-256"]),
        Category::Notable,
    )
    .unwrap();
    let mut db = HashDb::open(dir.path(), &info.id).unwrap();
    db.add(&[SHA1_ONE, SHA256_ONE]).unwrap();
    let known = |pairs: &[(&str, &str)]| -> std::collections::HashMap<String, String> {
        pairs
            .iter()
            .map(|(a, d)| (a.to_string(), d.to_string()))
            .collect()
    };
    let both = db
        .find(&known(&[("SHA-1", SHA1_ONE), ("SHA-256", SHA256_ONE)]))
        .unwrap();
    assert_eq!(
        both,
        Some((
            "SHA-1+SHA-256".to_string(),
            format!("{SHA1_ONE}+{SHA256_ONE}")
        ))
    );
    // Both known but not as a pair of the base: no match.
    assert_eq!(
        db.find(&known(&[("SHA-1", SHA1_ONE), ("SHA-256", SHA256_EMPTY)]))
            .unwrap(),
        None
    );
    // Only one known: that one decides.
    assert_eq!(
        db.find(&known(&[("SHA-256", SHA256_ONE), ("MD5", "x")]))
            .unwrap(),
        Some(("SHA-256".to_string(), SHA256_ONE.to_string()))
    );
    assert_eq!(
        db.find(&known(&[("MD5", "d41d8cd98f00b204e9800998ecf8427e")]))
            .unwrap(),
        None
    );
}

/// What an import cut short left in the base's folder is cleared by the
/// next one.
#[test]
fn an_import_clears_what_an_interrupted_one_left_behind() {
    let dir = tempfile::tempdir().unwrap();
    let info = create(dir.path(), "b", &algos(&["SHA-1"]), Category::Notable).unwrap();
    let base = dir.path().join(format!("{}.fhdb", info.id));
    for leftover in ["entries-0.tmp", "entries.bin.tmp", "entries.bin.tmp.idx"] {
        std::fs::write(base.join(leftover), b"x").unwrap();
    }
    let mut db = HashDb::open(dir.path(), &info.id).unwrap();
    let report = import(
        &mut db,
        dir.path(),
        &format!("{SHA1_EMPTY}\n"),
        &ImportPlan {
            delimiter: ',',
            has_header: false,
            columns: vec![0],
        },
    );
    assert_eq!(report.imported, 1);
    let left: Vec<String> = std::fs::read_dir(&base)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// Adding a case's digests in one go: a few are appended, more than
/// `APPEND_MAX` merged -- duplicates (in the base, or given twice) counted
/// either way, and everything findable afterwards.
#[test]
fn several_entries_are_added_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let info = create(dir.path(), "b", &algos(&["MD5"]), Category::Notable).unwrap();
    let mut db = HashDb::open(dir.path(), &info.id).unwrap();
    let md5 = |i: usize| vec![format!("{i:032x}")];
    db.add(&["00000000000000000000000000000001"]).unwrap();

    let few: Vec<_> = [1, 2, 3, 3].into_iter().map(md5).collect();
    let report = db.add_entries(&few).unwrap();
    assert_eq!((report.added, report.duplicates), (2, 2));
    assert_eq!((db.info.entries, db.info.counts.clone()), (3, vec![3]));

    let many: Vec<_> = (2..APPEND_MAX + 102).map(md5).collect();
    let report = db.add_entries(&many).unwrap();
    assert_eq!(report.added, APPEND_MAX as u64 + 100 - 2);
    assert_eq!(db.info.entries, APPEND_MAX as u64 + 101);
    for i in [1, 3, 500, APPEND_MAX + 101] {
        assert!(db.contains(&[&md5(i)[0]]).unwrap(), "{i}");
    }
    assert!(!db.contains(&[&md5(APPEND_MAX + 102)[0]]).unwrap());
}

fn flip(hex: &str, bits: usize) -> String {
    let mut bytes = parse_digest("PDQ", hex).unwrap();
    for b in 0..bits {
        bytes[b / 8] ^= 0x80 >> (b % 8);
    }
    crate::perceptual::to_hex(&bytes)
}

/// A base of perceptual hashes is a base like the others -- created,
/// imported (header recognized, rows checked by length), added to by hand,
/// exported -- searched by distance, and never mixed with another algorithm.
#[test]
fn a_perceptual_base_is_searched_by_distance() {
    let dir = tempfile::tempdir().unwrap();
    assert!(create(
        dir.path(),
        "x",
        &algos(&["PDQ", "SHA-1"]),
        Category::Notable
    )
    .is_err());
    assert!(create(
        dir.path(),
        "x",
        &algos(&["aHash", "dHash"]),
        Category::Notable
    )
    .is_err());
    let info = create(
        dir.path(),
        "PDQ notables",
        &algos(&["PDQ"]),
        Category::Notable,
    )
    .unwrap();
    let mut db = HashDb::open(dir.path(), &info.id).unwrap();
    assert_eq!(db.perceptual(), Some(crate::perceptual::Algorithm::Pdq));
    let a = "0f".repeat(32);
    let b = "f0".repeat(32);
    let c = "aa".repeat(32);
    let report = import(
        &mut db,
        dir.path(),
        &format!("pdq,quality\n{a},90\n{b},80\nnot a hash,1\n{a},50\n"),
        &ImportPlan {
            delimiter: ',',
            has_header: true,
            columns: vec![0],
        },
    );
    assert_eq!(
        (report.imported, report.duplicates, report.rejected),
        (2, 1, 1)
    );
    // A header and the column are found from the file.
    let path = dir.path().join("in.csv");
    let analysis = analyze_csv(&path, &algos(&["PDQ"])).unwrap();
    assert!(analysis.has_header);
    assert_eq!(analysis.mapping, [Some(0)]);

    let probe = |hex: &str| vec![parse_digest("PDQ", hex).unwrap()];
    // Twelve bits from `a`: found at 12, not within 11.
    let near = flip(&a, 12);
    let found = db.find_similar(&probe(&near), 31).unwrap().unwrap();
    assert_eq!(
        (crate::perceptual::to_hex(&found.hash), found.distance),
        (a.clone(), 12)
    );
    assert!(db.find_similar(&probe(&near), 11).unwrap().is_none());
    assert!(db.find_similar(&probe(&c), 31).unwrap().is_none());
    // Any orientation counts, and which one is said.
    let variants = vec![
        parse_digest("PDQ", &c).unwrap(),
        parse_digest("PDQ", &b).unwrap(),
    ];
    let found = db.find_similar(&variants, 0).unwrap().unwrap();
    assert_eq!((found.distance, found.orientation), (0, 1));
    // The exact lookup of the other algorithms still works on it.
    assert!(db.contains(&[&a]).unwrap());

    // Added by hand: searched at once, merged by the next import.
    assert_eq!(db.add(&[&c]).unwrap(), Added::New);
    assert!(db.find_similar(&probe(&c), 0).unwrap().is_some());
    assert_eq!(db.add(&[&c]).unwrap(), Added::Duplicate);
    assert!(db.add(&["0f0f"]).is_err());

    // A base of digests is no base for distances.
    let sha = create(dir.path(), "sha", &algos(&["SHA-1"]), Category::Notable).unwrap();
    let sha = HashDb::open(dir.path(), &sha.id).unwrap();
    assert!(sha.find_similar(&probe(&a), 31).is_err());

    // Exported, then read again by another base: the same entries.
    let out = dir.path().join("out.csv");
    assert_eq!(db.export_csv(&out).unwrap(), 3);
    let other = create(dir.path(), "copie", &algos(&["PDQ"]), Category::Notable).unwrap();
    let mut other = HashDb::open(dir.path(), &other.id).unwrap();
    let csv = std::fs::read_to_string(&out).unwrap();
    let report = import(
        &mut other,
        dir.path(),
        &csv,
        &ImportPlan {
            delimiter: ',',
            has_header: true,
            columns: vec![0],
        },
    );
    assert_eq!(report.imported, 3);
}

/// A new version of a base stopped after its files were complete and its
/// marker written, before the renames: the next opening puts it in place
/// whole -- both files, their indexes and its description together.
#[test]
fn a_publication_stopped_half_way_is_finished_on_opening() {
    let dir = tempfile::tempdir().unwrap();
    let pair = algos(&["SHA-1", "SHA-256"]);
    let csv = |rows: &[(&str, &str)]| {
        rows.iter()
            .map(|(a, b)| format!("{a},{b}\n"))
            .collect::<String>()
    };
    let plan = ImportPlan {
        delimiter: ',',
        has_header: false,
        columns: vec![0, 1],
    };
    let old = create(dir.path(), "old", &pair, Category::Notable).unwrap();
    let mut db = HashDb::open(dir.path(), &old.id).unwrap();
    import(
        &mut db,
        dir.path(),
        &csv(&[(SHA1_EMPTY, SHA256_EMPTY)]),
        &plan,
    );
    drop(db);
    // The version that was being published, built apart then copied in as
    // the temporary files a stop would have left.
    let new = create(dir.path(), "new", &pair, Category::Notable).unwrap();
    let mut db = HashDb::open(dir.path(), &new.id).unwrap();
    import(
        &mut db,
        dir.path(),
        &csv(&[(SHA1_EMPTY, SHA256_EMPTY), (SHA1_ONE, SHA256_ONE)]),
        &plan,
    );
    let (from, to) = (
        dir.path().join(format!("{}.fhdb", new.id)),
        dir.path().join(format!("{}.fhdb", old.id)),
    );
    for (src, dst) in [
        ("entries.bin", "entries.bin.tmp"),
        ("second.bin", "second.bin.tmp"),
    ] {
        std::fs::copy(from.join(src), to.join(dst)).unwrap();
        let _ = std::fs::copy(fence_path(&from.join(src)), fence_path(&to.join(dst)));
    }
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(to.join(META)).unwrap()).unwrap();
    meta["entries"] = 2.into();
    meta["counts"] = serde_json::json!([2, 2]);
    std::fs::write(to.join(META_NEXT), serde_json::to_vec(&meta).unwrap()).unwrap();
    std::fs::write(to.join(PENDING), b"").unwrap();

    let db = HashDb::open(dir.path(), &old.id).unwrap();
    assert_eq!((db.info.entries, db.info.counts.clone()), (2, vec![2, 2]));
    assert!(db.contains(&[SHA1_ONE, SHA256_ONE]).unwrap());
    assert!(!to.join(PENDING).exists() && !to.join(META_NEXT).exists());
    assert!(!to.join("entries.bin.tmp").exists());
}
