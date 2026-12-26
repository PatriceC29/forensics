//! The Photos library of a user (`~/Pictures/<name>.photoslibrary/database/`): which
//! pictures and videos it holds, when each was taken, imported and changed, where, in
//! which albums, with which keywords and people -- what the originals alone (`Masters/`
//! or `originals/`) do not say.
//!
//! Two layouts, one result:
//! * **`photos.db`** (Photos up to macOS 10.15, tables `RK*`): `RKMaster` the file,
//!   `RKVersion` what the user sees of it (a master can have an edited version),
//!   `RKAlbum`/`RKFolder`, `RKKeyword`, `RKPerson`/`RKFace`, `RKPlace`; dates are
//!   Apple's (seconds since 2001, UTC).
//! * **`Photos.sqlite`** (macOS 10.15 and later, Core Data: `ZASSET`,
//!   `ZADDITIONALASSETATTRIBUTES`, `ZGENERICALBUM`, `ZPERSON`, `ZDETECTEDFACE`); the
//!   join tables carry the entity numbers in their names (`Z_26ASSETS` with `Z_26ALBUMS`
//!   and `Z_3ASSETS`), which change from one macOS to the next: they are found by the
//!   shape of their columns.

use std::collections::{HashMap, HashSet};

use super::communication::{by_key, core_date};
use super::*;

/// The distance of the "no location" marker some versions store.
fn coordinate(v: Option<f64>, limit: f64) -> Option<String> {
    let v = v.filter(|v| v.is_finite() && v.abs() <= limit && *v != -180.0)?;
    Some(format!("{v:.6}"))
}

/// The albums Photos makes by itself (Slo-mo, Time-lapse...): a fixed identifier
/// ending with `Album`, where a user's album has a random one.
fn is_builtin_album(uuid: Option<&str>) -> bool {
    uuid.is_some_and(|u| {
        u.ends_with("Album") && u.starts_with(|c: char| c.is_ascii_lowercase()) && !u.contains('-')
    })
}

/// A video, by its type or, failing that, by having a duration.
fn is_video(uti: Option<&str>, duration: Option<f64>) -> bool {
    match uti {
        Some(u) => {
            let u = u.to_ascii_lowercase();
            u.contains("movie") || u.contains("video") || u.contains("mpeg-4")
        }
        None => duration.is_some_and(|d| d > 0.0),
    }
}

fn name_list(names: Option<&Vec<String>>) -> Option<Vec<String>> {
    let mut v: Vec<String> = names?.clone();
    v.sort();
    v.dedup();
    Some(v).filter(|v| !v.is_empty())
}

/// An album or a folder, read from either layout.
struct Album {
    name: String,
    folder: bool,
    created: Option<String>,
    photos: Option<i64>,
    hidden: Option<String>,
    trashed: Option<String>,
    uuid: Option<String>,
}

fn album_row(al: Album) -> NewArtifact {
    let mut a = row("macos.photos_albums");
    a.occurred = al.created.clone();
    a.title = Some(al.name.clone());
    put(&mut a, "name", Some(al.name));
    put(
        &mut a,
        "kind",
        Some(if al.folder { "folder" } else { "album" }.into()),
    );
    put(&mut a, "created", al.created);
    put_number(&mut a, "photos", al.photos);
    put(&mut a, "hidden", al.hidden);
    put(&mut a, "trashed", al.trashed);
    put(&mut a, "uuid", al.uuid);
    a
}

/// The people the user named, once each, in the order of their ids: `name` says
/// whom a row names, `fields` its faces, whether it is confirmed, its id.
fn named_people(
    persons: &HashMap<i64, BTreeMap<String, Value>>,
    name: impl Fn(&BTreeMap<String, Value>) -> Option<String>,
    fields: impl Fn(&BTreeMap<String, Value>) -> (Option<i64>, Option<String>, Option<String>),
) -> Vec<NewArtifact> {
    let mut ids: Vec<&i64> = persons.keys().collect();
    ids.sort();
    let mut seen: HashSet<String> = HashSet::new();
    let mut rows = Vec::new();
    for p in ids.into_iter().map(|id| &persons[id]) {
        let Some(n) = name(p).filter(|n| seen.insert(n.clone())) else {
            continue;
        };
        let (faces, verified, uuid) = fields(p);
        let mut a = row("macos.photos_people");
        a.title = Some(n.clone());
        put(&mut a, "name", Some(n));
        put_number(&mut a, "faces", faces);
        put(&mut a, "verified", verified);
        put(&mut a, "uuid", uuid);
        rows.push(a);
    }
    rows
}

pub(super) fn photos(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let objects = db.objects().map_err(|e| e.to_string())?;
    let has = |name: &str| {
        objects
            .iter()
            .any(|o| o.kind == "table" && o.name.eq_ignore_ascii_case(name))
    };
    if has("RKMaster") {
        Ok(legacy(&db))
    } else if has("ZASSET") {
        Ok(modern(&db, &objects))
    } else {
        Ok(Vec::new())
    }
}

/// One person or album a list of photos names: its row ids by name.
fn push(map: &mut HashMap<i64, Vec<String>>, key: Option<i64>, value: Option<String>) {
    if let (Some(k), Some(v)) = (key, value) {
        map.entry(k).or_default().push(v);
    }
}

// --- Photos up to macOS 10.15 (photos.db) ---------------------------------------

fn legacy(db: &Database) -> Vec<NewArtifact> {
    let masters = table_rows(db, "RKMaster", Some("modelid"));
    let mut version_of: HashMap<String, BTreeMap<String, Value>> = HashMap::new();
    for v in table_rows(db, "RKVersion", Some("modelid")) {
        let Some(master) = text_of(&v, "masteruuid") else {
            continue;
        };
        // The first version of a master (the lowest id) is the one it was imported as.
        version_of.entry(master).or_insert(v);
    }
    let imports: HashMap<String, i64> = table_rows(db, "RKImportGroup", Some("modelid"))
        .iter()
        .filter_map(|r| Some((text_of(r, "uuid")?, int_of(r, "importdate")?)))
        .collect();
    // Albums, keywords, places, people: names by the version they belong to.
    let albums = by_key(db, "RKAlbum", "modelid");
    let mut album_names: HashMap<i64, Vec<String>> = HashMap::new();
    let mut album_sizes: HashMap<i64, usize> = HashMap::new();
    for r in table_rows(db, "RKAlbumVersion", Some("modelid")) {
        let (Some(version), Some(album)) = (int_of(&r, "versionid"), int_of(&r, "albumid")) else {
            continue;
        };
        *album_sizes.entry(album).or_default() += 1;
        let a = albums.get(&album);
        let user_album = |a: &BTreeMap<String, Value>| {
            int_of(a, "isintrash") != Some(1) && !is_builtin_album(text_of(a, "uuid").as_deref())
        };
        if a.is_some_and(user_album) {
            push(
                &mut album_names,
                Some(version),
                a.and_then(|a| text_of(a, "name")),
            );
        }
    }
    let keywords: HashMap<i64, String> = table_rows(db, "RKKeyword", Some("modelid"))
        .iter()
        .filter_map(|r| Some((int_of(r, "modelid")?, text_of(r, "name")?)))
        .collect();
    let mut keyword_names: HashMap<i64, Vec<String>> = HashMap::new();
    for r in table_rows(db, "RKKeywordForVersion", Some("modelid")) {
        push(
            &mut keyword_names,
            int_of(&r, "versionid"),
            int_of(&r, "keywordid").and_then(|k| keywords.get(&k).cloned()),
        );
    }
    let places: HashMap<i64, String> = table_rows(db, "RKPlace", Some("modelid"))
        .iter()
        .filter_map(|r| Some((int_of(r, "modelid")?, text_of(r, "defaultname")?)))
        .collect();
    let mut place_names: HashMap<i64, Vec<String>> = HashMap::new();
    for r in table_rows(db, "RKPlaceForVersion", Some("modelid")) {
        push(
            &mut place_names,
            int_of(&r, "versionid"),
            int_of(&r, "placeid").and_then(|p| places.get(&p).cloned()),
        );
    }
    let persons = by_key(db, "RKPerson", "modelid");
    let person_name =
        |p: &BTreeMap<String, Value>| text_of(p, "displayname").or_else(|| text_of(p, "name"));
    let mut people: HashMap<i64, Vec<String>> = HashMap::new();
    for r in table_rows(db, "RKFace", Some("modelid")) {
        if int_of(&r, "isintrash") == Some(1) {
            continue;
        }
        let name = int_of(&r, "personid")
            .and_then(|p| persons.get(&p))
            .and_then(person_name);
        push(&mut people, int_of(&r, "imagemodelid"), name);
    }

    let mut rows = Vec::new();
    for m in &masters {
        let version = text_of(m, "uuid").and_then(|u| version_of.get(&u));
        let vid = version.and_then(|v| int_of(v, "modelid"));
        let mut a = row("macos.photos");
        let taken = version
            .and_then(|v| core_date(v, "imagedate"))
            .or_else(|| core_date(m, "imagedate"));
        let duration = real_of(m, "duration").filter(|d| *d > 0.0);
        let uti = text_of(m, "uti");
        let video = is_video(uti.as_deref(), duration);
        let name = text_of(m, "originalfilename")
            .or_else(|| text_of(m, "filename"))
            .or_else(|| text_of(m, "name"));
        a.occurred = taken.clone();
        a.title = name.clone();
        put(&mut a, "taken", taken);
        put(
            &mut a,
            "imported",
            text_of(m, "importgroupuuid")
                .and_then(|g| imports.get(&g).copied())
                .and_then(|s| cocoa(s as f64)),
        );
        put(&mut a, "added", core_date(m, "createdate"));
        put(
            &mut a,
            "modified",
            version.and_then(|v| core_date(v, "lastmodifieddate")),
        );
        put(&mut a, "file_name", name);
        put(
            &mut a,
            "path",
            text_of(m, "imagepath").map(|p| format!("Masters/{p}")),
        );
        put(
            &mut a,
            "kind",
            Some(if video { "video" } else { "photo" }.into()),
        );
        put_number(&mut a, "width", int_of(m, "width"));
        put_number(&mut a, "height", int_of(m, "height"));
        put_number(
            &mut a,
            "size",
            int_of(m, "originalfilesize").or_else(|| int_of(m, "filesize")),
        );
        put_number(&mut a, "duration", duration.map(|d| d.round() as i64));
        if let Some(v) = version {
            put(&mut a, "latitude", coordinate(real_of(v, "latitude"), 90.0));
            put(
                &mut a,
                "longitude",
                coordinate(real_of(v, "longitude"), 180.0),
            );
            put(&mut a, "time_zone", text_of(v, "imagetimezonename"));
            put(&mut a, "favorite", yes(int_of(v, "isfavorite")));
            put(&mut a, "hidden", yes(int_of(v, "ishidden")));
            put(&mut a, "edited", yes(int_of(v, "hasadjustments")));
            put(&mut a, "caption", text_of(v, "extendeddescription"));
            put(&mut a, "title", text_of(v, "name"));
        }
        let trashed = int_of(m, "isintrash") == Some(1)
            || version.is_some_and(|v| int_of(v, "isintrash") == Some(1));
        put(&mut a, "trashed", trashed.then(|| "yes".into()));
        put(
            &mut a,
            "trashed_on",
            core_date(m, "intrashdate")
                .or_else(|| version.and_then(|v| core_date(v, "intrashdate"))),
        );
        put(&mut a, "uuid", text_of(m, "uuid"));
        for (key, map) in [
            ("albums", &album_names),
            ("keywords", &keyword_names),
            ("places", &place_names),
            ("people", &people),
        ] {
            if let Some(list) = vid.and_then(|v| name_list(map.get(&v))) {
                a.data.insert(key.into(), list.into());
            }
        }
        rows.push(a);
    }

    // Albums and folders, named ones only (the system's carry no name).
    let mut album_ids: Vec<&i64> = albums.keys().collect();
    album_ids.sort();
    for id in album_ids {
        let r = &albums[id];
        let Some(name) =
            text_of(r, "name").filter(|_| !is_builtin_album(text_of(r, "uuid").as_deref()))
        else {
            continue;
        };
        rows.push(album_row(Album {
            name,
            folder: false,
            created: core_date(r, "createdate"),
            photos: album_sizes.get(id).map(|n| *n as i64),
            hidden: yes(int_of(r, "ishidden")),
            trashed: yes(int_of(r, "isintrash")),
            uuid: text_of(r, "uuid"),
        }));
    }
    for r in table_rows(db, "RKFolder", Some("modelid")) {
        let Some(name) = text_of(&r, "name") else {
            continue;
        };
        rows.push(album_row(Album {
            name,
            folder: true,
            created: core_date(&r, "createdate"),
            photos: None,
            hidden: yes(int_of(&r, "ishidden")),
            trashed: yes(int_of(&r, "isintrash")),
            uuid: text_of(&r, "uuid"),
        }));
    }
    rows.extend(named_people(&persons, person_name, |p| {
        (
            int_of(p, "facecount"),
            yes(int_of(p, "isverified")),
            text_of(p, "uuid"),
        )
    }));
    rows
}

// --- Photos since macOS 10.15 (Photos.sqlite) -----------------------------------

/// A join table of the Core Data model: the one whose columns end with the two
/// given words (`Z_26ASSETS` with `Z_26ALBUMS` and `Z_3ASSETS`), as the two columns.
fn join_table(
    db: &Database,
    tables: &[crate::sqlite::Object],
    left: &str,
    right: &str,
) -> Vec<(i64, i64)> {
    for t in tables.iter().filter(|t| t.kind == "table") {
        let cols: Vec<String> = table_columns(&t.sql)
            .into_iter()
            .map(|c| c.to_lowercase())
            .collect();
        if cols.len() != 2 || !t.name.starts_with("Z_") {
            continue;
        }
        let l = cols
            .iter()
            .position(|c| c.starts_with("z_") && c.ends_with(left));
        let r = cols
            .iter()
            .position(|c| c.starts_with("z_") && c.ends_with(right));
        let (Some(l), Some(r)) = (l, r) else {
            continue;
        };
        if l == r {
            continue;
        }
        return table_rows(db, &t.name, None)
            .iter()
            .filter_map(|row| Some((int_of(row, &cols[l])?, int_of(row, &cols[r])?)))
            .collect();
    }
    Vec::new()
}

fn modern(db: &Database, tables: &[crate::sqlite::Object]) -> Vec<NewArtifact> {
    let extra = by_key(db, "ZADDITIONALASSETATTRIBUTES", "z_pk");
    let extended = by_key(db, "ZEXTENDEDATTRIBUTES", "z_pk");
    let albums = by_key(db, "ZGENERICALBUM", "z_pk");
    let persons = by_key(db, "ZPERSON", "z_pk");
    let keywords = by_key(db, "ZKEYWORD", "z_pk");
    let person_name = |p: &BTreeMap<String, Value>| {
        text_of(p, "zdisplayname").or_else(|| text_of(p, "zfullname"))
    };

    let mut album_names: HashMap<i64, Vec<String>> = HashMap::new();
    let mut album_sizes: HashMap<i64, usize> = HashMap::new();
    for (album, asset) in join_table(db, tables, "albums", "assets") {
        *album_sizes.entry(album).or_default() += 1;
        let a = albums.get(&album);
        if a.is_some_and(|a| int_of(a, "ztrashedstate") != Some(1)) {
            push(
                &mut album_names,
                Some(asset),
                a.and_then(|a| text_of(a, "ztitle")),
            );
        }
    }
    let mut keyword_names: HashMap<i64, Vec<String>> = HashMap::new();
    for (attributes, keyword) in join_table(db, tables, "assetattributes", "keywords") {
        push(
            &mut keyword_names,
            Some(attributes),
            keywords.get(&keyword).and_then(|k| text_of(k, "ztitle")),
        );
    }
    let mut people: HashMap<i64, Vec<String>> = HashMap::new();
    for f in table_rows(db, "ZDETECTEDFACE", Some("z_pk")) {
        let name = int_of(&f, "zperson")
            .and_then(|p| persons.get(&p))
            .and_then(person_name);
        push(&mut people, int_of(&f, "zasset"), name);
    }

    let mut rows = Vec::new();
    for r in table_rows(db, "ZASSET", Some("z_pk")) {
        let pk = int_of(&r, "z_pk").unwrap_or(0);
        let more = int_of(&r, "zadditionalattributes").and_then(|e| extra.get(&e));
        let mut a = row("macos.photos");
        let taken = core_date(&r, "zdatecreated");
        let name = more
            .and_then(|e| text_of(e, "zoriginalfilename"))
            .or_else(|| text_of(&r, "zfilename"));
        a.occurred = taken.clone();
        a.title = name.clone();
        put(&mut a, "taken", taken);
        put(&mut a, "added", core_date(&r, "zaddeddate"));
        put(&mut a, "modified", core_date(&r, "zmodificationdate"));
        put(&mut a, "file_name", name);
        put(
            &mut a,
            "path",
            text_of(&r, "zfilename").map(|f| match text_of(&r, "zdirectory") {
                Some(d) => format!("originals/{d}/{f}"),
                None => f,
            }),
        );
        put(
            &mut a,
            "kind",
            Some(
                if int_of(&r, "zkind") == Some(1) {
                    "video"
                } else {
                    "photo"
                }
                .into(),
            ),
        );
        put_number(&mut a, "width", int_of(&r, "zwidth").filter(|w| *w > 0));
        put_number(&mut a, "height", int_of(&r, "zheight").filter(|h| *h > 0));
        put_number(
            &mut a,
            "size",
            more.and_then(|e| int_of(e, "zoriginalfilesize")),
        );
        put_number(
            &mut a,
            "duration",
            real_of(&r, "zduration")
                .filter(|d| *d > 0.0)
                .map(|d| d.round() as i64),
        );
        put(
            &mut a,
            "latitude",
            coordinate(real_of(&r, "zlatitude"), 90.0),
        );
        put(
            &mut a,
            "longitude",
            coordinate(real_of(&r, "zlongitude"), 180.0),
        );
        put(
            &mut a,
            "time_zone",
            more.and_then(|e| text_of(e, "ztimezonename")),
        );
        put(&mut a, "favorite", yes(int_of(&r, "zfavorite")));
        put(&mut a, "hidden", yes(int_of(&r, "zhidden")));
        put(&mut a, "edited", yes(int_of(&r, "zhasadjustments")));
        put(&mut a, "title", more.and_then(|e| text_of(e, "ztitle")));
        put(&mut a, "trashed", yes(int_of(&r, "ztrashedstate")));
        put(&mut a, "trashed_on", core_date(&r, "ztrasheddate"));
        put(&mut a, "uuid", text_of(&r, "zuuid"));
        put_number(
            &mut a,
            "imported_by",
            more.and_then(|e| int_of(e, "zimportedby")),
        );
        // The application that saved it (iOS 15 and later): its name and bundle identifier.
        let app = more.and_then(|e| text_of(e, "zimportedbydisplayname"));
        let bundle = more.and_then(|e| text_of(e, "zimportedbybundleidentifier"));
        put(
            &mut a,
            "imported_by_app",
            match (app, bundle) {
                (Some(n), Some(b)) if n != b => Some(format!("{n} ({b})")),
                (n, b) => n.or(b),
            },
        );
        // How it was looked at, and what shot it (iLEAPP's Ph006, EXIF analysis).
        put(
            &mut a,
            "last_viewed",
            more.and_then(|e| core_date(e, "zlastvieweddate")),
        );
        put_number(
            &mut a,
            "view_count",
            more.and_then(|e| int_of(e, "zviewcount"))
                .filter(|n| *n > 0),
        );
        put_number(
            &mut a,
            "play_count",
            more.and_then(|e| int_of(e, "zplaycount"))
                .filter(|n| *n > 0),
        );
        put_number(
            &mut a,
            "share_count",
            more.and_then(|e| int_of(e, "zsharecount"))
                .filter(|n| *n > 0),
        );
        put(
            &mut a,
            "burst",
            text_of(&r, "zavalancheuuid").map(|_| "yes".to_string()),
        );
        if let Some(x) = int_of(&r, "zextendedattributes").and_then(|e| extended.get(&e)) {
            let make = text_of(x, "zcameramake");
            let model = text_of(x, "zcameramodel");
            put(
                &mut a,
                "camera",
                match (make, model) {
                    (Some(m), Some(d)) if d.starts_with(&m) => Some(d),
                    (Some(m), Some(d)) => Some(format!("{m} {d}")),
                    (m, d) => m.or(d),
                },
            );
            put(&mut a, "lens", text_of(x, "zlensmodel"));
            let num = |c: &str| real_of(x, c).filter(|v| v.is_finite() && *v > 0.0);
            let exposure: Vec<String> = [
                num("ziso").map(|v| format!("ISO {}", v.round())),
                num("zaperture").map(|v| format!("f/{v:.1}")),
                num("zshutterspeed").map(|v| format!("{v:.4} s")),
                num("zfocallength").map(|v| format!("{v:.1} mm")),
            ]
            .into_iter()
            .flatten()
            .collect();
            put(
                &mut a,
                "exposure",
                (!exposure.is_empty()).then(|| exposure.join(", ")),
            );
        }
        let attributes = int_of(&r, "zadditionalattributes");
        for (key, list) in [
            ("albums", album_names.get(&pk)),
            ("keywords", attributes.and_then(|e| keyword_names.get(&e))),
            ("people", people.get(&pk)),
        ] {
            if let Some(list) = name_list(list) {
                a.data.insert(key.into(), list.into());
            }
        }
        rows.push(a);
    }

    let mut album_ids: Vec<&i64> = albums.keys().collect();
    album_ids.sort();
    for id in album_ids {
        let r = &albums[id];
        // User albums (kind 2) and folders (4000): the others are the system's
        // (the sync's `progress-sync`...), some with a title.
        let kind = int_of(r, "zkind");
        let Some(name) = text_of(r, "ztitle").filter(|_| matches!(kind, Some(2) | Some(4000)))
        else {
            continue;
        };
        rows.push(album_row(Album {
            name,
            folder: kind == Some(4000),
            created: core_date(r, "zcreationdate"),
            photos: album_sizes.get(id).map(|n| *n as i64),
            hidden: None,
            trashed: yes(int_of(r, "ztrashedstate")),
            uuid: text_of(r, "zuuid"),
        }));
    }
    rows.extend(named_people(&persons, person_name, |p| {
        (
            int_of(p, "zfacecount"),
            yes(int_of(p, "zverifiedtype").map(|t| i64::from(t > 0))),
            text_of(p, "zpersonuuid"),
        )
    }));
    rows
}
