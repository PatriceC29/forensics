use super::*;

#[test]
fn files_are_classified_by_path() {
    use Role::*;
    let c = |p: &str| classify(p);
    assert_eq!(
        c("/Windows/Prefetch/NOTEPAD.EXE-D8414F97.pf"),
        Some(Prefetch)
    );
    assert_eq!(c("/Windows/Prefetch/Layout.ini"), None);
    assert_eq!(
        c("/Users/a/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/1b4dd67f29cb1962.automaticDestinations-ms"),
        Some(JumpAutomatic)
    );
    assert_eq!(
        c("/Users/a/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/x.customDestinations-ms"),
        Some(JumpCustom)
    );
    assert_eq!(
        c("/Windows/System32/Tasks/Microsoft/Windows/UpdateOrchestrator/Reboot"),
        Some(Task)
    );
    assert_eq!(c("/Windows/System32/Tasks/readme.txt"), None);
    assert_eq!(
        c("/Users/a/AppData/Local/ConnectedDevicesPlatform/L.a/ActivitiesCache.db"),
        Some(Timeline)
    );
    assert_eq!(c("/Users/a/Documents/ActivitiesCache.db"), None);
    assert_eq!(c("/Windows/notepad.exe"), None);
    assert_eq!(
        c("/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/updater.lnk"),
        Some(Startup)
    );
    assert_eq!(
        c("/Users/a/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/desktop.ini"),
        None
    );
    // Elsewhere in the Start menu a shortcut is a "shortcut", not a startup item.
    assert_eq!(
        c("/Users/a/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Accessories/x.lnk"),
        Some(Shortcut)
    );
}

#[test]
fn a_user_comes_from_the_profile_path() {
    assert_eq!(
        user_of("/Users/Gaston/AppData/x").as_deref(),
        Some("Gaston")
    );
    assert_eq!(user_of("C:\\Users\\Setup\\a").as_deref(), Some("Setup"));
    assert_eq!(user_of("/Windows/Prefetch/a.pf"), None);
}

#[test]
fn a_group_stands_for_its_children_and_unwritten_readers_are_dropped() {
    let ids = expand(&[
        "mru".to_string(),
        "prefetch".to_string(),
        "srum".to_string(),
    ]);
    // The children of MRU then SRUM, in catalogue order.
    assert_eq!(
        ids,
        [
            "mru.folder_access",
            "mru.opened_saved",
            "mru.recent",
            "mru.run_commands",
            "mru.searches",
            "mru.typed_paths",
            "mru.typed_urls",
            "prefetch",
            "srum.application_usage",
            "srum.energy_usage",
            "srum.network_connections",
            "srum.network_usage",
            "srum.push_notifications"
        ]
    );
    let all: Vec<String> = CATALOG.iter().map(|d| d.id.to_string()).collect();
    let all = expand(&all);
    assert!(all.contains(&"jump_lists") && all.contains(&"timeline"));
    assert!(all.iter().all(|k| definition(k).unwrap().implemented));
}

#[test]
fn the_catalogue_is_consistent() {
    for d in CATALOG {
        if let Some(p) = d.parent {
            assert!(definition(p).is_some(), "{} has an unknown parent", d.id);
        }
        if d.implemented {
            assert!(!d.columns.is_empty(), "{} has no columns", d.id);
        }
    }
    let mut ids: Vec<&str> = CATALOG.iter().map(|d| d.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), CATALOG.len());
}

#[test]
fn a_dest_list_entry_is_read_in_both_layouts() {
    // Version 3: path size at 128.
    let mut b = vec![0u8; 32];
    b[0] = 3;
    b[4] = 1;
    let mut e = vec![0u8; 130];
    e[88] = 0x2a; // entry number
    let ft: u64 = (1_700_000_000 + 11_644_473_600) * 10_000_000;
    e[100..108].copy_from_slice(&ft.to_le_bytes());
    e[108..112].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    e[116] = 7; // access count
    e[128] = 5;
    e.extend("a.txt".encode_utf16().flat_map(u16::to_le_bytes));
    e.extend([0; 4]);
    b.extend(e);
    let list = jumplist::dest_list(&b);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].path, "a.txt");
    assert_eq!(list[0].number, 0x2a);
    assert_eq!(list[0].accesses, Some(7));
    assert!(!list[0].pinned);
    assert_eq!(list[0].modified.as_deref(), Some("2023-11-14 22:13:20"));
    // Damaged: a count promising more than the bytes hold stops cleanly.
    b[4] = 200;
    assert_eq!(jumplist::dest_list(&b).len(), 1);
}

/// The filesystem of a partition, a BitLocker volume whose protection is
/// suspended (a clear key) opened first: for the probes.
fn mount_probe(
    registry: &crate::filesystem::FileSystemRegistry,
    view: Arc<dyn DataSource>,
) -> Option<Box<dyn crate::filesystem::FileSystem>> {
    use crate::crypto::{bitlocker::BitLockerProvider, DecryptionProvider, Secret};
    registry.mount(view.clone()).ok().flatten().or_else(|| {
        let unlocked = BitLockerProvider.unlock(view, &Secret::clear_key()).ok()?;
        registry.mount(unlocked).ok().flatten()
    })
}

/// `FORENSICS_WINDOWS_E01` + `FORENSICS_EXTRACT` (paths of the volume, `;`-separated,
/// the first 64 MiB of each; a folder with a trailing `/`: its files) + `FORENSICS_OUT` (a folder): copies files out of an
/// image to look at their bytes while a reader is written. Delete the copies after.
#[test]
#[ignore]
fn extract_files_from_an_image() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let (Ok(path), Ok(wanted), Ok(out)) = (
        std::env::var("FORENSICS_WINDOWS_E01"),
        std::env::var("FORENSICS_EXTRACT"),
        std::env::var("FORENSICS_OUT"),
    ) else {
        return;
    };
    let path = std::path::Path::new(&path);
    let image: Arc<dyn DataSource> = match crate::datasource::vdisk::open(path).unwrap() {
        Some(disk) => Arc::new(disk),
        None => Arc::new(EwfDataSource::open(path).unwrap()),
    };
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let registry = crate::filesystem::FileSystemRegistry::with_defaults();
    for p in parts {
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            p.start,
            p.size,
            "p".into(),
        ));
        let Some(fs) = mount_probe(&registry, view) else {
            continue;
        };
        // A folder (a trailing `/`): its files, at any depth.
        let mut names: Vec<String> = Vec::new();
        for w in wanted.split(';') {
            let Some(dir) = w.strip_suffix('/') else {
                names.push(w.to_string());
                continue;
            };
            let mut stack = vec![dir.to_string()];
            let mut folders = 0;
            while let Some(d) = stack.pop() {
                folders += 1;
                if folders > 10_000 {
                    break;
                }
                for e in fs.read_dir(&d).unwrap_or_default() {
                    if e.name == "." || e.name == ".." {
                        continue;
                    }
                    let child = format!("{d}/{}", e.name);
                    if e.is_dir {
                        stack.push(child);
                    } else if names.len() < 1000 {
                        names.push(child);
                    }
                }
            }
        }
        for (i, name) in names.iter().enumerate() {
            let Ok(src) = fs.open_file(name) else {
                continue;
            };
            let len = src.len().min(64 << 20);
            let bytes = src.read_range(0..len).unwrap();
            let file = name.rsplit('/').next().unwrap();
            std::fs::write(
                std::path::Path::new(&out).join(format!("{i}_{file}")),
                bytes,
            )
            .unwrap();
            eprintln!("extracted {name} ({len} bytes)");
        }
    }
}

/// `FORENSICS_WINDOWS_E01`: a Windows disk image. Every artefact file the
/// readers know must read (printed with `--nocapture`).
#[test]
#[ignore]
fn real_artifacts_read() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(path) = std::env::var("FORENSICS_WINDOWS_E01") else {
        return;
    };
    let path = std::path::Path::new(&path);
    let image: Arc<dyn DataSource> = match crate::datasource::vdisk::open(path).unwrap() {
        Some(disk) => Arc::new(disk),
        None => Arc::new(EwfDataSource::open(path).unwrap()),
    };
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let registry = crate::filesystem::FileSystemRegistry::with_defaults();
    let wanted: HashSet<&str> = CATALOG
        .iter()
        .filter(|d| d.implemented)
        .map(|d| d.id)
        .collect();
    for p in parts {
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            p.start,
            p.size,
            "p".into(),
        ));
        let Ok(Some(fs)) = registry.mount(view) else {
            continue;
        };
        if fs.read_dir("/Windows").is_err() {
            continue;
        }
        let mut stack = vec![
            "/Windows/Prefetch".to_string(),
            "/Windows/System32/Tasks".into(),
            "/Windows/System32/winevt/Logs".into(),
            "/Users".into(),
            // Windows XP and 2003.
            "/Documents and Settings".into(),
            "/Windows/System32/config".into(),
            "/Recycler".into(),
            "/Windows/INF".into(),
            "/$Extend".into(),
            "/ProgramData/ssh".into(),
            "/ProgramData/Microsoft/Wlansvc".into(),
            "/ProgramData/Microsoft/Windows/WER".into(),
            "/ProgramData/Microsoft/Windows Defender/Support".into(),
            "/Recycled".into(),
            "/$Recycle.Bin".into(),
            "/Windows/Tasks".into(),
            "/Windows/System32/sru".into(),
            "/Windows/AppCompat".into(),
            "/ProgramData/Microsoft/Search".into(),
        ];
        let mut counts: std::collections::BTreeMap<String, (usize, usize, usize)> =
            Default::default();
        let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
        // Time and bytes read by role: where a run spends it.
        let mut cost: std::collections::BTreeMap<String, (std::time::Duration, u64)> =
            Default::default();
        while let Some(d) = stack.pop() {
            let Ok(list) = fs.read_dir(&d) else { continue };
            for e in list {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                let full = format!("{}/{}", d.trim_end_matches('/'), e.name);
                if e.is_dir {
                    if !e.deleted && stack.len() < 20_000 {
                        stack.push(full);
                    }
                    continue;
                }
                let Some(role) = classify(&full) else {
                    continue;
                };
                let src: Arc<dyn DataSource> =
                    Arc::from(fs.open_entry(&full, Some(&e.address)).unwrap());
                // A name beside the file, or -- starting with `/` -- a path of the volume.
                let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
                    let dir = full.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                    let path = if name.starts_with('/') {
                        name.to_string()
                    } else {
                        format!("{dir}/{name}")
                    };
                    fs.open_file(&path).ok().map(Arc::from)
                };
                let input = Input {
                    path: &full,
                    source: src,
                    sibling: &sibling,
                };
                let c = counts.entry(format!("{role:?}")).or_default();
                let started = std::time::Instant::now();
                let outcome = read(role, &input, &wanted, &EventFilter::default());
                let k = cost.entry(format!("{role:?}")).or_default();
                k.0 += started.elapsed();
                k.1 += e.logical_size;
                match outcome {
                    Ok(rows) => {
                        if rows.is_empty() && std::env::var("FORENSICS_SHOW_KINDS").is_ok() {
                            println!("EMPTY {role:?} {full} ({} bytes)", e.logical_size);
                        }
                        c.0 += 1;
                        c.1 += rows.len();
                        for r in &rows {
                            let detail = |k: &str| {
                                r.data
                                    .get(k)
                                    .and_then(|v| v.as_str())
                                    .map(|v| {
                                        format!(" [{}]", v.chars().take(24).collect::<String>())
                                    })
                                    .unwrap_or_default()
                            };
                            let key = if std::env::var("FORENSICS_SHOW_KINDS").is_ok() {
                                format!("{}{}{}", r.kind, detail("entry_type"), detail("state"))
                            } else {
                                r.kind.clone()
                            };
                            let n = kinds.entry(key).or_insert(0usize);
                            *n += 1;
                            if *n == 1 && std::env::var("FORENSICS_SHOW_KINDS").is_ok() {
                                let text = format!("{:?}", r.data);
                                println!(
                                    "KIND {} <- {full}\n  {:?} {:?}\n  {}",
                                    r.kind,
                                    r.occurred,
                                    r.title,
                                    text.chars().take(500).collect::<String>()
                                );
                            }
                        }
                    }
                    Err(e) => {
                        c.2 += 1;
                        println!("ERR {full}: {e}");
                    }
                }
            }
        }
        println!("(files read, rows, errors) per role: {counts:?}");
        println!("rows per kind: {kinds:?}");
        let mut by_time: Vec<_> = cost.iter().collect();
        by_time.sort_by_key(|(_, (d, _))| std::cmp::Reverse(*d));
        for (role, (took, bytes)) in by_time {
            println!(
                "COST {role}: {took:?} for {} MB ({:.1} MB/s)",
                bytes >> 20,
                *bytes as f64 / took.as_secs_f64().max(1e-9) / 1e6
            );
        }
    }
}

/// A startup entry that is not a shortcut is the program itself; the scope
/// comes from the folder.
#[test]
fn a_startup_item_names_its_program_and_scope() {
    let none = |_: &str| -> Option<Arc<dyn DataSource>> { None };
    let path = "/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/tool.exe";
    let input = Input {
        path,
        source: Arc::new(crate::datasource::memory::BytesSource::new(b"MZ".to_vec())),
        sibling: &none,
    };
    let wanted: HashSet<&str> = ["startup_items"].into();
    let rows = read(Role::Startup, &input, &wanted, &EventFilter::default()).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].data["name"], "tool.exe");
    assert_eq!(rows[0].data["scope"], "all users");
    assert_eq!(rows[0].data["path"], path);
    // Not asked for: nothing is read.
    assert!(read(
        Role::Startup,
        &input,
        &["prefetch"].into(),
        &EventFilter::default()
    )
    .unwrap()
    .is_empty());
}

/// The event log reader keeps every event, or the ones the examiner's
/// channel / id filter names -- no built-in list.
#[test]
fn event_logs_are_read_whole_or_filtered() {
    let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
        crate::evtx::tests::log(),
    ));
    let path = "/Windows/System32/winevt/Logs/Security.evtx";
    assert_eq!(classify(path), Some(Role::EventLog));
    let sibling = |_: &str| None;
    let input = Input {
        path,
        source: src,
        sibling: &sibling,
    };
    let wanted: HashSet<&str> = ["event_logs"].into();
    let run = |channels: &str, ids: &str| {
        read(
            Role::EventLog,
            &input,
            &wanted,
            &EventFilter::parse(channels, ids).unwrap(),
        )
        .unwrap()
    };
    let all = run("", "");
    assert_eq!(all.len(), 1);
    let r = &all[0];
    assert_eq!(r.occurred.as_deref(), Some("2023-11-14 22:13:20.1234567"));
    assert_eq!(r.data["event_id"], 4624);
    assert_eq!(r.data["channel"], "Security");
    assert_eq!(r.data["details"][0], "TargetUserName=alice");
    assert_eq!(r.origin_locator.as_deref(), Some("record 77"));
    assert_eq!(run("security", "4624").len(), 1);
    assert_eq!(run("Sec*", "4600-4700").len(), 1);
    assert_eq!(run("System", "").len(), 0);
    assert_eq!(run("", "4625, 4720-4730").len(), 0);
    assert!(EventFilter::parse("", "abc").is_err());

    // A full batch is handed on as soon as it is read, never held.
    let mut parts = Vec::new();
    let rest = eventlog::read_batched(&input, &EventFilter::default(), 1, &mut |rows| {
        parts.push(rows.len())
    })
    .unwrap();
    assert_eq!((parts, rest.len()), (vec![1], 0));
}

mod unistore {
    use std::sync::Arc;

    use crate::datasource::memory::BytesSource;
    use crate::ese::fixture::{tagged_database, Cell, FixtureTable};

    fn database() -> Vec<u8> {
        let utf16 = |s: &str| {
            s.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
        };
        let skype = utf16("8:echo123");
        // The leaked bytes must outlive the fixture: a test, a leak is fine.
        let skype: &'static [u8] = Box::leak(skype.into_boxed_slice());
        let ticks = (1_700_000_000i64 + 11_644_473_600) * 10_000_000;
        let store = FixtureTable {
            name: "Store",
            columns: &[(256, 4, "00010003"), (257, 12, "3001001f")],
            rows: vec![vec![(256, Cell::Int(7)), (257, Cell::Text("Gmail"))]],
        };
        let contact = FixtureTable {
            name: "Contact",
            columns: &[
                (256, 4, "00010003"),
                (257, 4, "00020003"),
                (258, 12, "01d0001f"),
                (259, 12, "0112001f"),
                (260, 11, "010a0041"),
                (261, 12, "3a08001f"),
                (262, 12, "3003001f"),
                (263, 12, "3a16001f"),
            ],
            rows: vec![
                vec![
                    (256, Cell::Int(4)),
                    (257, Cell::Int(7)),
                    (258, Cell::Text("Echo / Sound Test")),
                    (259, Cell::Text("Echo / Sound Test")),
                    (260, Cell::Bytes(skype)),
                    (261, Cell::Text("+33 1 23 45")),
                    (262, Cell::Text("echo@example.org")),
                    (263, Cell::Text("Skype")),
                ],
                // No name: not a contact.
                vec![(256, Cell::Int(5)), (257, Cell::Int(7))],
            ],
        };
        let calls = FixtureTable {
            name: "CallHistory",
            columns: &[
                (256, 4, "Id"),
                (257, 14, "Type"),
                (258, 15, "StartTime"),
                (259, 15, "EndTime"),
                (260, 12, "ResolvedName"),
                (261, 12, "RawNumber"),
            ],
            rows: vec![vec![
                (256, Cell::Int(3)),
                (257, Cell::Int(2)),
                (258, Cell::Time(ticks)),
                (259, Cell::Time(ticks + 600 * 10_000_000)),
                (260, Cell::Text("Jean")),
                (261, Cell::Text("0612345678")),
            ]],
        };
        let folders = FixtureTable {
            name: "Folders",
            columns: &[
                (256, 4, "00010003"),
                (257, 4, "00020003"),
                (258, 12, "3001001f"),
                (259, 14, "0e090013"),
            ],
            rows: vec![
                vec![
                    (256, Cell::Int(24)),
                    (257, Cell::Int(7)),
                    (258, Cell::Text("IPM.Root")),
                ],
                vec![
                    (256, Cell::Int(25)),
                    (257, Cell::Int(7)),
                    (258, Cell::Text("Inbox")),
                    (259, Cell::Int(24)),
                ],
            ],
        };
        let messages = FixtureTable {
            name: "Message",
            columns: &[(256, 4, "00010003"), (257, 14, "0e090013")],
            rows: vec![
                vec![(256, Cell::Int(0)), (257, Cell::Int(25))],
                vec![(256, Cell::Int(1)), (257, Cell::Int(25))],
            ],
        };
        // Two all-day events (a day long) as the app writes them, a start in UTC.
        let appointment = FixtureTable {
            name: "Appointment",
            columns: &[
                (256, 4, "00010003"),
                (257, 4, "00020003"),
                (258, 12, "0020001f"),
                (259, 15, "10420040"),
                (260, 14, "10400013"),
                (261, 15, "10440040"),
            ],
            rows: vec![
                vec![
                    (256, Cell::Int(0)),
                    (257, Cell::Int(7)),
                    (258, Cell::Text("Anniv Claire")),
                    // 2023-07-13 22:00:00 UTC, a day, then "never ends" (year 4500).
                    (259, Cell::Time(133_337_592_000_000_000)),
                    (260, Cell::Int(1440)),
                    (261, Cell::Time(915_151_392_000_000_000)),
                ],
                // No start: no dates, still an entry.
                vec![
                    (256, Cell::Int(1)),
                    (257, Cell::Int(7)),
                    (258, Cell::Text("Sans date")),
                ],
            ],
        };
        tagged_database(&[store, contact, calls, folders, messages, appointment])
    }

    #[test]
    fn the_contacts_calls_and_folders_of_a_unistore_database_are_read() {
        let db = crate::ese::Database::open(Arc::new(BytesSource::new(database()))).unwrap();
        // Not a file the Windows treatment reads: the Mail treatment does.
        assert_eq!(
            crate::artifacts::classify("/Users/zoe/AppData/Local/Comms/UnistoreDB/store.vol"),
            None
        );
        assert!(crate::artifacts::expand(&["windows_mail".to_string()]).is_empty());
        let rows = crate::artifacts::unistore_artifacts(&db);
        let of = |kind: &str| -> Vec<_> { rows.iter().filter(|r| r.kind == kind).collect() };

        let contacts = of("windows_mail.contacts");
        assert_eq!(contacts.len(), 1);
        let d = &contacts[0].data;
        assert_eq!(d["name"], "Echo / Sound Test");
        assert_eq!(d["identifier"], "8:echo123");
        assert_eq!(d["email"], "echo@example.org");
        assert_eq!(d["phone"], "+33 1 23 45");
        assert_eq!(d["account"], "Gmail");
        // The duplicates of the name are not repeated; the rest is kept.
        let props = d["properties"].to_string();
        assert!(props.contains("3A16001F: Skype") && !props.contains("0112001F"));

        let calls = of("windows_mail.calls");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].occurred.as_deref(), Some("2023-11-14 22:13:20"));
        assert_eq!(calls[0].data["end"], "2023-11-14 22:23:20");
        assert_eq!(calls[0].data["name"], "Jean");
        assert_eq!(calls[0].data["number"], "0612345678");
        assert_eq!(calls[0].data["call_type"], 2);

        // The root is no folder; the inbox counts its two messages.
        let folders = of("windows_mail.folders");
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].data["path"], "Inbox");
        assert_eq!(folders[0].data["messages"], 2);
        assert_eq!(folders[0].data["account"], "Gmail");
        // The calendar: start from `10420040`, end = start + the minutes of
        // `10400013`; those two are not repeated among the properties.
        let events = of("windows_mail.calendar");
        assert_eq!(events.len(), 2);
        let anniv = events
            .iter()
            .find(|e| e.data["title"] == "Anniv Claire")
            .unwrap();
        assert_eq!(anniv.data["start"], "2023-07-13 22:00:00");
        assert_eq!(anniv.data["end"], "2023-07-14 22:00:00");
        assert_eq!(anniv.occurred.as_deref(), Some("2023-07-13 22:00:00"));
        let props = anniv.data["properties"].to_string();
        assert!(
            !props.contains("10420040") && !props.contains("10400013"),
            "{props}"
        );
        let bare = events
            .iter()
            .find(|e| e.data["title"] == "Sans date")
            .unwrap();
        assert!(!bare.data.contains_key("start") && !bare.data.contains_key("end"));
        assert!(bare.occurred.is_none());
    }
}

/// `FORENSICS_UNISTORE=<store.vol>`: the rows each Windows Mail artefact gives
/// on a real database (printed with `--nocapture`).
#[test]
#[ignore]
fn real_unistore_artifacts() {
    use std::sync::Arc;

    let Ok(path) = std::env::var("FORENSICS_UNISTORE") else {
        return;
    };
    let src = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let rows = crate::artifacts::unistore_artifacts(&crate::ese::Database::open(src).unwrap());
    for kind in crate::artifacts::MAIL_KINDS {
        let of: Vec<_> = rows.iter().filter(|r| r.kind == *kind).collect();
        println!("{kind}: {} rows", of.len());
        for r in of.iter().take(3) {
            println!(
                "   {:?} {}",
                r.title,
                serde_json::to_string(&r.data).unwrap()
            );
        }
    }
}

mod srum {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{read_parts, EventFilter, Input, Role};
    use crate::datasource::memory::BytesSource;
    use crate::ese::fixture::{tagged_database, Cell, FixtureTable};

    fn utf16(s: &str) -> &'static [u8] {
        let b: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        Box::leak(b.into_boxed_slice())
    }

    fn database() -> Vec<u8> {
        let sid: &'static [u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        let map = FixtureTable {
            name: "SruDbIdMapTable",
            columns: &[(256, 2, "IdType"), (257, 4, "IdIndex"), (258, 11, "IdBlob")],
            rows: vec![
                vec![
                    (256, Cell::Int(0)),
                    (257, Cell::Int(3)),
                    (258, Cell::Bytes(utf16("!!svchost.exe!2036/11/16"))),
                ],
                vec![
                    (256, Cell::Int(3)),
                    (257, Cell::Int(4)),
                    (258, Cell::Bytes(sid)),
                ],
                // SRUM's "no application" and "no user": entries with no blob.
                vec![(256, Cell::Int(0)), (257, Cell::Int(1))],
                vec![(256, Cell::Int(3)), (257, Cell::Int(2))],
            ],
        };
        // 2025-10-20 12:00:00 UTC is OLE date 45950.5.
        let network = FixtureTable {
            name: "{973F5D5C-1D90-4944-BE8E-24B94231A174}",
            columns: &[
                (256, 4, "AutoIncId"),
                (257, 8, "TimeStamp"),
                (258, 4, "AppId"),
                (259, 4, "UserId"),
                (260, 15, "BytesSent"),
                (261, 15, "BytesRecvd"),
                (262, 4, "L2ProfileId"),
                (263, 15, "InterfaceLuid"),
            ],
            rows: vec![vec![
                (256, Cell::Int(11)),
                (257, Cell::Real(45950.5)),
                (258, Cell::Int(3)),
                (259, Cell::Int(4)),
                (260, Cell::Time(1234)),
                (261, Cell::Time(5678)),
                (262, Cell::Int(268435462)),
                // A Wi-Fi card: ifType 71 in the top 16 bits.
                (263, Cell::Time(0x0047_0000_0100_0000)),
            ]],
        };
        let push = FixtureTable {
            name: "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}",
            columns: &[
                (256, 4, "AutoIncId"),
                (257, 8, "TimeStamp"),
                (258, 4, "AppId"),
                (259, 4, "UserId"),
                (260, 4, "PayloadSize"),
            ],
            rows: vec![
                vec![
                    (256, Cell::Int(1)),
                    (257, Cell::Real(45950.75)),
                    (258, Cell::Int(99)),
                    (259, Cell::Int(4)),
                    (260, Cell::Int(4825)),
                ],
                vec![
                    (256, Cell::Int(2)),
                    (257, Cell::Real(45950.75)),
                    (258, Cell::Int(1)),
                    (259, Cell::Int(2)),
                    (260, Cell::Int(7)),
                ],
            ],
        };
        tagged_database(&[map, network, push])
    }

    /// A database left dirty says so on its rows (`db_state`) when no log
    /// could be replayed; a clean one says nothing.
    #[test]
    fn the_rows_of_a_dirty_database_say_how_it_was_read() {
        let wanted: HashSet<&str> = ["srum.network_usage"].into();
        let rows_of = |db: Vec<u8>| {
            let input = Input {
                path: "/Windows/System32/sru/SRUDB.dat",
                source: Arc::new(BytesSource::new(db)),
                sibling: &|_| None,
            };
            read_parts(
                Role::Srum,
                &input,
                &wanted,
                &EventFilter::default(),
                &mut |_| {},
            )
            .unwrap()
        };
        let clean = rows_of(database());
        assert!(!clean[0].data.contains_key("db_state"));
        let mut dirty = database();
        dirty[0x34..0x38].copy_from_slice(&2u32.to_le_bytes());
        let rows = rows_of(dirty);
        assert_eq!(
            rows[0].data["db_state"],
            "dirty, no usable transaction log: read as on disk"
        );
    }

    #[test]
    fn network_usage_and_notifications_are_read_with_names() {
        assert_eq!(
            crate::artifacts::classify("/Windows/System32/sru/SRUDB.dat"),
            Some(Role::Srum)
        );
        // A group stands for its five children.
        assert_eq!(crate::artifacts::expand(&["srum".to_string()]).len(), 5);
        let input = Input {
            path: "/Windows/System32/sru/SRUDB.dat",
            source: Arc::new(BytesSource::new(database())),
            sibling: &|_| None,
        };
        let wanted: HashSet<&str> = ["srum.network_usage", "srum.push_notifications"].into();
        let rows = read_parts(
            Role::Srum,
            &input,
            &wanted,
            &EventFilter::default(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(rows.len(), 3);
        let net = rows
            .iter()
            .find(|r| r.kind == "srum.network_usage")
            .unwrap();
        assert_eq!(net.occurred.as_deref(), Some("2025-10-20 12:00:00"));
        assert_eq!(net.data["application"], "!!svchost.exe!2036/11/16");
        assert_eq!(net.data["user"], "S-1-5-18");
        assert_eq!(net.data["bytes_sent"], 1234);
        assert_eq!(net.data["bytes_recvd"], 5678);
        assert_eq!(net.data["l2_profile_id"], 268435462);
        assert_eq!(net.data["interface_type"], "Wi-Fi (IEEE 802.11) (71)");
        // The entries SRUM keeps for "nobody" give no application or user.
        let nobody = rows
            .iter()
            .find(|r| r.kind == "srum.push_notifications" && r.data["payload_size"] == 7)
            .unwrap();
        assert!(!nobody.data.contains_key("application") && !nobody.data.contains_key("user"));
        let push = rows
            .iter()
            .find(|r| r.kind == "srum.push_notifications" && r.data["payload_size"] == 4825)
            .unwrap();
        assert_eq!(push.occurred.as_deref(), Some("2025-10-20 18:00:00"));
        // An application the map does not know is shown by its number.
        assert_eq!(push.data["application"], "#99");
        assert_eq!(push.data["payload_size"], 4825);
    }
}

/// `FORENSICS_SRUM=<SRUDB.dat>`: the rows of each SRUM artefact and a sample.
#[test]
#[ignore]
fn real_srum_artifacts() {
    use std::collections::{BTreeMap, HashSet};
    let Ok(path) = std::env::var("FORENSICS_SRUM") else {
        return;
    };
    let source = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let input = Input {
        path: "/Windows/System32/sru/SRUDB.dat",
        source,
        sibling: &|_| None,
    };
    let kinds = Role::Srum.kinds();
    let wanted: HashSet<&str> = kinds.iter().copied().collect();
    let rows = read_parts(
        Role::Srum,
        &input,
        &wanted,
        &EventFilter::default(),
        &mut |_| {},
    )
    .unwrap();
    let mut by: BTreeMap<&str, Vec<&crate::case::windows_artifacts::NewArtifact>> = BTreeMap::new();
    for r in &rows {
        by.entry(r.kind.as_str()).or_default().push(r);
    }
    for (kind, list) in by {
        let times: Vec<&str> = list.iter().filter_map(|r| r.occurred.as_deref()).collect();
        println!(
            "{kind}: {} rows, {:?} .. {:?}",
            list.len(),
            times.iter().min(),
            times.iter().max()
        );
        for r in list.iter().take(2) {
            println!("   {:?}", r.data);
        }
        // The network profiles the rows point at.
        let profiles: BTreeMap<(String, i64), usize> = list
            .iter()
            .filter_map(|r| {
                let id = r.data.get("l2_profile_id")?.as_i64()?;
                let ty = r.data.get("interface_type")?.as_str()?.to_string();
                Some(((ty, id), 1))
            })
            .fold(BTreeMap::new(), |mut m, (k, n)| {
                *m.entry(k).or_default() += n;
                m
            });
        if !profiles.is_empty() {
            println!("   (interface type, l2_profile_id): rows {profiles:?}");
        }
    }
}

mod windows_search {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{read_parts, EventFilter, Input, Role};
    use crate::datasource::file_source::FileDataSource;

    #[test]
    fn every_indexed_item_is_a_row_in_batches() {
        let path = "/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.db";
        assert_eq!(crate::artifacts::classify(path), Some(Role::Search));
        assert_eq!(
            crate::artifacts::classify("/Users/a/Windows.db"),
            None,
            "only the search index's folder"
        );
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Windows.db");
        let con = rusqlite::Connection::open(&file).unwrap();
        con.execute_batch(
            "CREATE TABLE SystemIndex_1_PropertyStore_Metadata (Id INTEGER PRIMARY KEY, UniqueKey TEXT NOT NULL UNIQUE, Name TEXT NOT NULL, PropertyId INTEGER NOT NULL, VariantType INTEGER NOT NULL, StorageType INTEGER NOT NULL, MaxSize INTEGER, Flags INTEGER NOT NULL);
             CREATE TABLE SystemIndex_1_PropertyStore (WorkId INTEGER NOT NULL, ColumnId INTEGER NOT NULL, Value BLOB NOT NULL, PRIMARY KEY (WorkId, ColumnId)) WITHOUT ROWID;
             INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES
              (39, 'a', 'System.ItemUrl', 33, 31, 1, NULL, 0),
              (40, 'b', 'System.ItemTypeText', 5, 31, 1, NULL, 0),
              (450, 'c', 'System.DateModified', 15, 64, 1, NULL, 0),
              (445, 'd', 'System.Size', 13, 21, 1, NULL, 0),
              (999, 'e', 'System.Unrelated', 1, 31, 1, NULL, 0);
             INSERT INTO SystemIndex_1_PropertyStore VALUES
              (7, 39, 'file:C:/Users/a/photo.jpg'), (7, 40, 'Image JPEG'),
              (7, 999, 'ignored'), (8, 39, 'file:C:/Users/a/notes.txt');",
        )
        .unwrap();
        // 2026-03-01 08:00:00 UTC.
        let ft = (((1_772_352_000i64 + 11_644_473_600) * 10_000_000) as u64).to_le_bytes();
        con.execute(
            "INSERT INTO SystemIndex_1_PropertyStore VALUES (7, 450, ?1)",
            [ft.to_vec()],
        )
        .unwrap();
        con.execute(
            "INSERT INTO SystemIndex_1_PropertyStore VALUES (7, 445, ?1)",
            [4450u64.to_le_bytes().to_vec()],
        )
        .unwrap();
        drop(con);
        let input = Input {
            path,
            source: Arc::new(FileDataSource::open(&file).unwrap()),
            sibling: &|_| None,
        };
        let wanted: HashSet<&str> = ["windows_search"].into();
        let mut parts = 0;
        let rows = read_parts(
            Role::Search,
            &input,
            &wanted,
            &EventFilter::default(),
            &mut |r| parts += r.len(),
        )
        .unwrap();
        assert_eq!(parts + rows.len(), 2);
        let photo = rows
            .iter()
            .find(|r| r.data["path"] == "C:/Users/a/photo.jpg");
        let photo = photo.expect("the picture's row");
        assert_eq!(photo.occurred.as_deref(), Some("2026-03-01 08:00:00"));
        assert_eq!(photo.data["item_type"], "Image JPEG");
        assert_eq!(photo.data["size"], 4450);
        assert_eq!(photo.origin_locator.as_deref(), Some("WorkId 7"));
    }

    /// `FORENSICS_WINSEARCH_EDB=<Windows.edb>`: the rows read and a sample.
    #[test]
    #[ignore]
    fn real_windows_search_rows() {
        let Ok(path) = std::env::var("FORENSICS_WINSEARCH_EDB") else {
            return;
        };
        let input = Input {
            path: "/ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb",
            source: Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap()),
            sibling: &|_| None,
        };
        let wanted: HashSet<&str> = ["windows_search"].into();
        let mut all = Vec::new();
        let rest = read_parts(
            Role::Search,
            &input,
            &wanted,
            &EventFilter::default(),
            &mut |r| all.extend(r),
        )
        .unwrap();
        all.extend(rest);
        println!("{} rows", all.len());
        for r in all.iter().step_by(all.len() / 6 + 1) {
            println!("  {:?} {:?}", r.occurred, r.data);
        }
    }
}

mod cortana {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{read_parts, EventFilter, Input, Role};
    use crate::datasource::memory::BytesSource;

    const PATH: &str = "/Users/martin/AppData/Local/Packages/Microsoft.Windows.Cortana_cw5n1h2txyewy/LocalState/DeviceSearchCache/AppCache132000000000000000.txt";

    fn read(json: &str) -> Vec<crate::case::windows_artifacts::NewArtifact> {
        let input = Input {
            path: PATH,
            source: Arc::new(BytesSource::new(json.as_bytes().to_vec())),
            sibling: &|_| None,
        };
        let wanted: HashSet<&str> = ["cortana.apps"].into();
        read_parts(
            Role::Cortana,
            &input,
            &wanted,
            &EventFilter::default(),
            &mut |_| {},
        )
        .unwrap()
    }

    #[test]
    fn launches_and_last_launch_of_each_application_are_read() {
        assert_eq!(crate::artifacts::classify(PATH), Some(Role::Cortana));
        assert_eq!(
            crate::artifacts::classify(
                &PATH.replace("AppCache132000000000000000", "SettingsCache")
            ),
            None
        );
        // 2020-01-01 00:00:00 UTC is FILETIME 132223104000000000.
        let rows = read(
            r#"[{"System.ItemNameDisplay":{"Value":"Bloc-notes","Type":12},
                 "System.Software.TimesUsed":{"Value":6,"Type":5},
                 "System.DateAccessed":{"Value":1.32223104e+17,"Type":14},
                 "System.Tile.EncodedTargetPath":{"Value":"N/A","Type":12},
                 "System.ItemType":{"Value":"Desktop","Type":12}},
                {"System.ParsingName":{"Value":"Microsoft.Maps","Type":12},
                 "System.Software.TimesUsed":{"Value":0,"Type":5},
                 "System.DateAccessed":{"Value":0,"Type":14}}]"#,
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].data["name"], "Bloc-notes");
        assert_eq!(rows[0].data["times_used"], 6);
        assert_eq!(rows[0].data["last_used"], "2020-01-01 00:00:00");
        assert_eq!(rows[0].occurred.as_deref(), Some("2020-01-01 00:00:00"));
        assert!(!rows[0].data.contains_key("target"), "N/A is no target");
        // Never launched: no date, and the name falls back to the identifier.
        assert_eq!(rows[1].data["name"], "Microsoft.Maps");
        assert!(rows[1].occurred.is_none());
        // Not a cache: no rows, no error.
        assert!(read("not json").is_empty());
    }

    /// `FORENSICS_CORTANA=<AppCache*.txt>`: the rows read.
    #[test]
    #[ignore]
    fn real_cortana_rows() {
        let Ok(path) = std::env::var("FORENSICS_CORTANA") else {
            return;
        };
        let json = std::fs::read_to_string(path).unwrap();
        let rows = read(json.trim_start_matches('\u{feff}'));
        println!("{} rows", rows.len());
        for r in rows.iter().filter(|r| r.occurred.is_some()).take(6) {
            println!("  {:?} {:?}", r.occurred, r.data);
        }
    }
}

mod timeline_deleted {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{read_parts, EventFilter, Input, Role};
    use crate::datasource::file_source::FileDataSource;

    #[test]
    fn deleted_activities_are_listed_and_marked() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ActivitiesCache.db");
        let con = rusqlite::Connection::open(&file).unwrap();
        con.execute_batch(
            "PRAGMA secure_delete=OFF; PRAGMA journal_mode=DELETE; PRAGMA auto_vacuum=0;
             CREATE TABLE Activity (Id BLOB, AppId TEXT, ActivityType INTEGER, StartTime INTEGER, EndTime INTEGER, LastModifiedTime INTEGER, ExpirationTime INTEGER, Payload BLOB, Tag TEXT);",
        )
        .unwrap();
        for i in 1..=600i64 {
            let app = format!(
                r#"[{{"application":"C:\\Users\\a\\app{i}.exe","platform":"windows_win32"}}]"#
            );
            let payload = format!(
                r#"{{"displayText":"document number {i}","activeDurationSeconds":{}}}"#,
                i % 90
            );
            con.execute(
                "INSERT INTO Activity VALUES (?1, ?2, 5, ?3, ?4, ?4, ?4, ?5, 'tag')",
                rusqlite::params![
                    vec![i as u8],
                    app,
                    1_700_000_000 + i,
                    1_700_000_100 + i,
                    payload.into_bytes()
                ],
            )
            .unwrap();
        }
        con.execute_batch("DELETE FROM Activity WHERE rowid BETWEEN 100 AND 400;")
            .unwrap();
        drop(con);
        let input = Input {
            path: "/Users/a/AppData/Local/ConnectedDevicesPlatform/L.a/ActivitiesCache.db",
            source: Arc::new(FileDataSource::open(&file).unwrap()),
            sibling: &|_| None,
        };
        let wanted: HashSet<&str> = ["timeline"].into();
        let rows = read_parts(
            Role::Timeline,
            &input,
            &wanted,
            &EventFilter::default(),
            &mut |_| {},
        )
        .unwrap();
        let live = rows
            .iter()
            .filter(|r| !r.data.contains_key("deleted"))
            .count();
        let gone: Vec<_> = rows
            .iter()
            .filter(|r| r.data.contains_key("deleted"))
            .collect();
        assert_eq!(live, 299);
        assert!(gone.len() * 100 >= 301 * 70, "{} recovered", gone.len());
        // A recovered activity reads like a live one.
        let sample = gone
            .iter()
            .find(|r| {
                r.data["display_name"]
                    .as_str()
                    .is_some_and(|d| d.starts_with("document number"))
            })
            .expect("a recovered activity with its payload");
        assert!(sample.occurred.is_some());
    }

    /// `FORENSICS_TIMELINE=<ActivitiesCache.db>` (its `-wal` beside it): live
    /// and recovered rows counted, a few recovered ones printed.
    #[test]
    #[ignore]
    fn real_timeline_deleted_rows() {
        let Ok(path) = std::env::var("FORENSICS_TIMELINE") else {
            return;
        };
        let wal = format!("{path}-wal");
        let wal_source = std::path::Path::new(&wal).exists().then(|| {
            Arc::new(FileDataSource::open(std::path::Path::new(&wal)).unwrap())
                as Arc<dyn crate::datasource::DataSource>
        });
        let input = Input {
            path: "/x/ActivitiesCache.db",
            source: Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap()),
            sibling: &|_| wal_source.clone(),
        };
        let wanted: HashSet<&str> = ["timeline"].into();
        let rows = read_parts(
            Role::Timeline,
            &input,
            &wanted,
            &EventFilter::default(),
            &mut |_| {},
        )
        .unwrap();
        let gone: Vec<_> = rows
            .iter()
            .filter(|r| r.data.contains_key("deleted"))
            .collect();
        println!("{} live, {} recovered", rows.len() - gone.len(), gone.len());
        for r in gone.iter().take(6) {
            println!("  {:?} {:?}", r.occurred, r.data);
        }
    }
}

mod windows_update {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{read_parts, EventFilter, Input, Role};
    use crate::datasource::memory::BytesSource;
    use crate::ese::fixture::{tagged_database, Cell, FixtureTable};

    const PATH: &str = "/Windows/SoftwareDistribution/DataStore/DataStore.edb";

    #[test]
    fn the_update_history_is_read() {
        assert_eq!(crate::artifacts::classify(PATH), Some(Role::Update));
        assert_eq!(crate::artifacts::classify("/x/DataStore.edb"), None);
        // 2025-12-15 06:00:00 UTC is OLE date 46006.25.
        let update_id: &[u8] = &[
            0xc4, 0x10, 0xd9, 0x9c, 0x18, 0x60, 0x02, 0x4f, 0x8b, 0x44, 0x33, 0x22, 0x11, 0x00,
            0xff, 0xee,
        ];
        let history = FixtureTable {
            name: "tbHistory",
            columns: &[
                (256, 4, "IdEvent"),
                (257, 4, "Status"),
                (258, 4, "MappedResult"),
                (259, 4, "UnmappedResult"),
                (260, 9, "UpdateId"),
                (261, 8, "Date"),
                (262, 12, "ClientId"),
                (263, 12, "Title"),
            ],
            rows: vec![vec![
                (256, Cell::Int(544)),
                (257, Cell::Int(7)),
                (258, Cell::Int(-2145124300)),
                (259, Cell::Int(0)),
                (260, Cell::Bytes(update_id)),
                (261, Cell::Real(46006.25)),
                (262, Cell::Text("MoUpdateOrchestrator")),
                (263, Cell::Text("2025-10 Mise à jour cumulative")),
            ]],
        };
        let input = Input {
            path: PATH,
            source: Arc::new(BytesSource::new(tagged_database(&[history]))),
            sibling: &|_| None,
        };
        let wanted: HashSet<&str> = ["windows_update.history"].into();
        let rows = read_parts(
            Role::Update,
            &input,
            &wanted,
            &EventFilter::default(),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r.occurred.as_deref(), Some("2025-12-15 06:00:00"));
        assert_eq!(r.data["title"], "2025-10 Mise à jour cumulative");
        assert_eq!(r.data["client"], "MoUpdateOrchestrator");
        assert_eq!(r.data["result"], "0x80240034");
        assert_eq!(r.data["result_name"], "WU_E_DOWNLOAD_FAILED");
        assert_eq!(r.data["status"], 7);
        assert_eq!(r.data["outcome"], "failed");
        assert!(!r.data.contains_key("detail_result"), "0 says nothing");
        assert_eq!(r.data["update_id"], "9cd910c4-6018-4f02-8b44-33221100ffee");
    }
}

/// `FORENSICS_DATASTORE=<DataStore.edb>`: Windows Update's history rows.
#[test]
#[ignore]
fn real_update_history_rows() {
    let Ok(path) = std::env::var("FORENSICS_DATASTORE") else {
        return;
    };
    let input = Input {
        path: "/Windows/SoftwareDistribution/DataStore/DataStore.edb",
        source: Arc::new(
            crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path))
                .unwrap(),
        ),
        sibling: &|_| None,
    };
    let wanted: std::collections::HashSet<&str> =
        ["windows_update.history", "windows_update.files"].into();
    let rows = read_parts(
        Role::Update,
        &input,
        &wanted,
        &EventFilter::default(),
        &mut |_| {},
    )
    .unwrap();
    let dates: Vec<_> = rows.iter().filter_map(|r| r.occurred.clone()).collect();
    println!(
        "{} rows, {:?} .. {:?}",
        rows.len(),
        dates.iter().min(),
        dates.iter().max()
    );
    for kind in ["windows_update.history", "windows_update.files"] {
        let of_kind: Vec<_> = rows.iter().filter(|r| r.kind == kind).collect();
        println!("{kind}: {} rows", of_kind.len());
        for r in of_kind.iter().step_by(of_kind.len() / 3 + 1).take(4) {
            println!("  {:?} {:?}", r.occurred, r.data);
        }
    }
}

/// `FORENSICS_DATASTORE=<DataStore.edb>` `FORENSICS_API_CSV=<history exported through the update API>`:
/// for each `Status` of the database, the operation and result code the API
/// gives the same entries (matched by date and HRESULT).
#[test]
#[ignore]
fn real_update_status_against_the_api() {
    let (Ok(path), Ok(csv)) = (
        std::env::var("FORENSICS_DATASTORE"),
        std::env::var("FORENSICS_API_CSV"),
    ) else {
        return;
    };
    let input = Input {
        path: "/Windows/SoftwareDistribution/DataStore/DataStore.edb",
        source: Arc::new(
            crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path))
                .unwrap(),
        ),
        sibling: &|_| None,
    };
    let wanted: std::collections::HashSet<&str> =
        ["windows_update.history", "windows_update.files"].into();
    let rows = read_parts(
        Role::Update,
        &input,
        &wanted,
        &EventFilter::default(),
        &mut |_| {},
    )
    .unwrap();
    // The API: Date, Operation, ResultCode, HResult, Unmapped, ServerSelection, Client, Title.
    let mut api =
        std::collections::HashMap::<(String, String), Vec<(String, String, String)>>::new();
    for line in std::fs::read_to_string(csv).unwrap().lines().skip(1) {
        let f: Vec<&str> = line
            .trim_start_matches('\u{feff}')
            .trim_matches('"')
            .split("\",\"")
            .collect();
        if f.len() < 7 {
            continue;
        }
        // The export converted dates that were already UTC, as if local
        // (Paris in summer: two hours back): put them right.
        let date = crate::dates::secs_of(f[0])
            .and_then(|d| crate::dates::text(d + 7200))
            .unwrap_or_default();
        api.entry((date, f[3].to_string())).or_default().push((
            f[1].to_string(),
            f[2].to_string(),
            f[5].to_string(),
        ));
    }
    let mut table = std::collections::BTreeMap::<String, usize>::new();
    let mut unmatched = 0;
    for r in &rows {
        let key = (
            r.data["date"].as_str().unwrap_or("").to_string(),
            r.data["result"].as_str().unwrap_or("").to_string(),
        );
        match api.get(&key) {
            Some(v) => {
                for (op, res, server) in v {
                    *table
                        .entry(format!(
                            "status {} -> operation {op} result {res} server {server}",
                            r.data["status"]
                        ))
                        .or_default() += 1;
                }
            }
            None => {
                unmatched += 1;
                *table
                    .entry(format!(
                        "status {} not in the API (client {}, result {})",
                        r.data["status"], r.data["client"], r.data["result"]
                    ))
                    .or_default() += 1;
            }
        }
    }
    println!(
        "{} database rows, {} without an API entry",
        rows.len(),
        unmatched
    );
    for (k, n) in table {
        println!("{k}: {n}");
    }
}

mod notifications {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{read_parts, EventFilter, Input, Role};
    use crate::datasource::file_source::FileDataSource;

    const PATH: &str = "/Users/a/AppData/Local/Microsoft/Windows/Notifications/wpndatabase.db";

    fn read(file: &std::path::Path) -> Vec<crate::case::windows_artifacts::NewArtifact> {
        let input = Input {
            path: PATH,
            source: Arc::new(FileDataSource::open(file).unwrap()),
            sibling: &|_| None,
        };
        let wanted: HashSet<&str> = ["notifications"].into();
        read_parts(
            Role::Notifications,
            &input,
            &wanted,
            &EventFilter::default(),
            &mut |_| {},
        )
        .unwrap()
    }

    #[test]
    fn toasts_and_tiles_give_their_text_and_app() {
        assert_eq!(crate::artifacts::classify(PATH), Some(Role::Notifications));
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("wpndatabase.db");
        let con = rusqlite::Connection::open(&file).unwrap();
        con.execute_batch(
            "PRAGMA secure_delete=OFF; PRAGMA journal_mode=DELETE; PRAGMA auto_vacuum=0;
             CREATE TABLE [NotificationHandler] ([RecordId] INTEGER PRIMARY KEY, [PrimaryId] TEXT NOT NULL COLLATE NOCASE, [WNSId] TEXT, [HandlerType] TEXT, [WNFEventName] INT64, [SystemDataPropertySet] BLOB, [CreatedTime] DATETIME, [ModifiedTime] DATETIME, [ParentId] TEXT);
             CREATE TABLE [Notification]([Order] INTEGER NOT NULL PRIMARY KEY, [Id] INTEGER NOT NULL, [HandlerId] INTEGER CONSTRAINT[NotificationToHandler] REFERENCES[NotificationHandler]([RecordId]) ON DELETE CASCADE ON UPDATE CASCADE, [ActivityId] GUID,[Type] TEXT NOT NULL, [Payload] BLOB, [Tag] TEXT, [Group] TEXT, [ExpiryTime] INT64, [ArrivalTime] INT64, [DataVersion] INT64 DEFAULT '0', UNIQUE([Id]) ON CONFLICT REPLACE);
             INSERT INTO NotificationHandler (RecordId, PrimaryId, HandlerType) VALUES (3, 'microsoft.windowscommunicationsapps_8wekyb3d8bbwe!microsoft.windowslive.mail', 'app:immersive');",
        )
        .unwrap();
        // 2026-03-01 08:00:00 UTC.
        let ft = (1_772_352_000i64 + 11_644_473_600) * 10_000_000;
        for i in 1..=500i64 {
            let xml = format!(
                "<toast><visual><binding template=\"ToastText02\"><text id=\"1\">Message {i}</text><text id=\"2\">Rendez-vous &amp; plan {i}</text></binding></visual></toast>"
            );
            con.execute(
                "INSERT INTO Notification (Id, HandlerId, Type, Payload, Tag, [Group], ExpiryTime, ArrivalTime) VALUES (?1, 3, 'toast', ?2, 'mail', 'g', 0, ?3)",
                rusqlite::params![i, xml.into_bytes(), ft + i * 10_000_000],
            )
            .unwrap();
        }
        con.execute_batch("DELETE FROM Notification WHERE Id BETWEEN 100 AND 400;")
            .unwrap();
        drop(con);
        let rows = read(&file);
        let live: Vec<_> = rows
            .iter()
            .filter(|r| !r.data.contains_key("deleted"))
            .collect();
        let gone = rows.len() - live.len();
        assert_eq!(live.len(), 199);
        let mut origins = std::collections::BTreeMap::<String, usize>::new();
        for r in rows.iter().filter(|r| r.data.contains_key("deleted")) {
            *origins.entry(r.data["deleted"].to_string()).or_default() += 1;
        }
        assert!(
            gone * 100 >= 301 * 60,
            "{gone} of 301 recovered: {origins:?}"
        );
        let r = live
            .iter()
            .find(|r| r.data["text"] == "Message 7 | Rendez-vous & plan 7")
            .unwrap();
        assert_eq!(r.data["notification_type"], "toast");
        assert_eq!(
            r.data["application"],
            "microsoft.windowscommunicationsapps_8wekyb3d8bbwe!microsoft.windowslive.mail"
        );
        assert_eq!(r.occurred.as_deref(), Some("2026-03-01 08:00:07"));
        assert_eq!(r.title.as_deref(), Some("Message 7"));
        assert!(!r.data.contains_key("expiry"), "0 is no expiry");
    }

    /// `FORENSICS_WPN=<wpndatabase.db>` (its `-wal` beside it): the rows read.
    #[test]
    #[ignore]
    fn real_notifications() {
        let Ok(path) = std::env::var("FORENSICS_WPN") else {
            return;
        };
        let wal = format!("{path}-wal");
        let wal_source = std::path::Path::new(&wal)
            .metadata()
            .is_ok_and(|m| m.len() > 0)
            .then(|| {
                Arc::new(FileDataSource::open(std::path::Path::new(&wal)).unwrap())
                    as Arc<dyn crate::datasource::DataSource>
            });
        let input = Input {
            path: PATH,
            source: Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap()),
            sibling: &|_| wal_source.clone(),
        };
        let wanted: HashSet<&str> = ["notifications"].into();
        let rows = read_parts(
            Role::Notifications,
            &input,
            &wanted,
            &EventFilter::default(),
            &mut |_| {},
        )
        .unwrap();
        let gone = rows
            .iter()
            .filter(|r| r.data.contains_key("deleted"))
            .count();
        println!("{} rows, {gone} recovered", rows.len());
        let mut kinds = std::collections::BTreeMap::<String, usize>::new();
        for r in &rows {
            *kinds
                .entry(
                    r.data
                        .get("notification_type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("?")
                        .to_string(),
                )
                .or_default() += 1;
        }
        println!("{kinds:?}");
        for r in rows.iter().filter(|r| r.data.contains_key("text")).take(5) {
            println!(
                "  {:?} {:?} | {:?}",
                r.occurred, r.data["application"], r.data["text"]
            );
        }
    }
}

/// `FORENSICS_CORTANA_FILE=<IndexedDB.edb | *.wav>`: the searches or recordings read.
#[test]
#[ignore]
fn real_cortana_searches_and_voice() {
    let Ok(path) = std::env::var("FORENSICS_CORTANA_FILE") else {
        return;
    };
    let wav = path.ends_with(".wav");
    let virtual_path = if path.contains("WebCache") {
        "/Users/zoe/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"
    } else if wav {
        "/Users/a/AppData/Local/Packages/Microsoft.Windows.Cortana_cw5n1h2txyewy/LocalState/LocalRecorder/Speech/x.wav"
    } else {
        "/Users/a/AppData/Local/Packages/Microsoft.Windows.Cortana_cw5n1h2txyewy/AppData/Indexed DB/IndexedDB.edb"
    };
    let role = crate::artifacts::classify(virtual_path).expect("classified");
    let input = Input {
        path: virtual_path,
        source: Arc::new(
            crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path))
                .unwrap(),
        ),
        sibling: &|_| None,
    };
    let wanted: std::collections::HashSet<&str> = role.kinds().iter().copied().collect();
    let rows = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |_| {}).unwrap();
    println!("{:?}: {} rows", role, rows.len());
    for r in &rows {
        println!("  {:?} {:?}", r.occurred, r.data);
    }
}

mod recycle_bin_and_shortcuts {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{classify, read, EventFilter, Input, Role};
    use crate::datasource::memory::BytesSource;

    fn filetime(unix: u64) -> [u8; 8] {
        ((unix + 11_644_473_600) * 10_000_000).to_le_bytes()
    }

    fn rows(
        role: Role,
        path: &str,
        bytes: Vec<u8>,
    ) -> Vec<crate::case::windows_artifacts::NewArtifact> {
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &|_| None,
        };
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        read(role, &input, &wanted, &EventFilter::default()).unwrap()
    }

    /// A `$I` of version 2 (Windows 10 1703+).
    fn dollar_i(path: &str, size: u64, unix: u64) -> Vec<u8> {
        let units: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let mut b = 2u64.to_le_bytes().to_vec();
        b.extend(size.to_le_bytes());
        b.extend(filetime(unix));
        b.extend((units.len() as u32).to_le_bytes());
        b.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        b
    }

    /// An `INFO2` of record size 800 with `(path, record, drive, unix, size)`.
    fn info2(records: &[(&str, u32, u32, u64, u32)]) -> Vec<u8> {
        let mut b = vec![0u8; 20];
        b[0] = 5;
        b[12..16].copy_from_slice(&800u32.to_le_bytes());
        for (path, n, drive, unix, size) in records {
            let mut r = vec![0u8; 800];
            r[..path.len()].copy_from_slice(path.as_bytes());
            r[260..264].copy_from_slice(&n.to_le_bytes());
            r[264..268].copy_from_slice(&drive.to_le_bytes());
            r[268..276].copy_from_slice(&filetime(*unix));
            r[276..280].copy_from_slice(&size.to_le_bytes());
            for (i, u) in path.encode_utf16().enumerate() {
                r[280 + 2 * i..282 + 2 * i].copy_from_slice(&u.to_le_bytes());
            }
            b.extend(r);
        }
        b
    }

    #[test]
    fn recycle_bin_and_shortcut_files_are_classified() {
        let c = classify;
        assert_eq!(
            c("/$Recycle.Bin/S-1-5-21-1-2-3-1001/$I1A2B3C.docx"),
            Some(Role::RecycleI)
        );
        // The deleted file itself, and a bin's own files, are not records.
        assert_eq!(c("/$Recycle.Bin/S-1-5-21-1-2-3-1001/$R1A2B3C.docx"), None);
        assert_eq!(c("/$Recycle.Bin/S-1-5-21-1-2-3-1001/desktop.ini"), None);
        assert_eq!(
            c("/RECYCLER/S-1-5-21-1-2-3-1003/INFO2"),
            Some(Role::RecycleInfo2)
        );
        assert_eq!(c("/Recycled/INFO2"), Some(Role::RecycleInfo2));
        assert_eq!(c("/Users/a/Documents/INFO2"), None);
        assert_eq!(
            c("/Users/a/AppData/Roaming/Microsoft/Windows/Recent/report.docx.lnk"),
            Some(Role::Shortcut)
        );
        assert_eq!(
            c("/Documents and Settings/a/Desktop/Word.lnk"),
            Some(Role::Shortcut)
        );
        // A startup shortcut is a startup item; a program's own are nobody's.
        assert_eq!(
            c("/Users/a/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/x.lnk"),
            Some(Role::Startup)
        );
        assert_eq!(c("/Program Files/Vendor/Vendor.lnk"), None);
    }

    #[test]
    fn a_dollar_i_gives_the_deleted_file_its_size_and_date() {
        let path = "/$Recycle.Bin/S-1-5-21-1-2-3-1001/$I1A2B3C.docx";
        let r = rows(
            Role::RecycleI,
            path,
            dollar_i("C:\\Users\\a\\Documents\\plan.docx", 20480, 1_700_000_000),
        );
        assert_eq!(r.len(), 1);
        let d = &r[0].data;
        assert_eq!(d["original_path"], "C:\\Users\\a\\Documents\\plan.docx");
        assert_eq!(d["original_name"], "plan.docx");
        assert_eq!(d["size"], 20480);
        assert_eq!(d["deleted"], "2023-11-14 22:13:20");
        assert_eq!(d["recycled_name"], "$I1A2B3C.docx");
        assert_eq!(d["owner_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(r[0].occurred.as_deref(), Some("2023-11-14 22:13:20"));
        // Neither a `$I` nor anything else: no row, no error.
        assert!(rows(Role::RecycleI, path, b"not a record".to_vec()).is_empty());
    }

    #[test]
    fn an_info2_gives_a_row_per_record_and_the_name_of_the_deleted_file() {
        let r = rows(
            Role::RecycleInfo2,
            "/RECYCLER/S-1-5-21-1-2-3-1003/INFO2",
            info2(&[
                (
                    "C:\\Documents and Settings\\a\\letter.doc",
                    1,
                    2,
                    1_100_000_000,
                    4096,
                ),
                ("D:\\photos\\img.jpg", 2, 3, 1_100_000_100, 999),
            ]),
        );
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].data["recycled_name"], "Dc1.doc");
        assert_eq!(r[0].data["original_name"], "letter.doc");
        assert_eq!(r[1].data["recycled_name"], "Dd2.jpg");
        assert_eq!(r[1].data["size"], 999);
        assert_eq!(r[1].data["format"], "INFO2");
        assert_eq!(r[1].origin_locator.as_deref(), Some("INFO2 record 2"));
        assert_eq!(r[0].data["owner_sid"], "S-1-5-21-1-2-3-1003");
    }

    #[test]
    fn a_shortcut_keeps_what_its_target_was() {
        let r = rows(
            Role::Shortcut,
            "/Users/a/AppData/Roaming/Microsoft/Windows/Recent/a.txt.lnk",
            crate::viewer::lnk::tests::sample(),
        );
        assert_eq!(r.len(), 1);
        let d = &r[0].data;
        assert_eq!(d["name"], "a.txt.lnk");
        assert_eq!(d["location"], "Recent");
        assert_eq!(d["linked_path"], "C:\\Docs\\a.txt");
        assert_eq!(d["target_size"], 4096);
        assert_eq!(d["volume_label"], "DATA");
        assert_eq!(d["drive_type"], "fixed");
        assert_eq!(d["machine_id"], "desktop-1");
        assert_eq!(d["mac_address"], "de:ad:be:ef:00:01");
        assert_eq!(d["target_modified"], "2023-11-14 22:16:40");
        assert_eq!(r[0].occurred.as_deref(), Some("2023-11-14 22:16:40"));
        // Not a shortcut: no row.
        assert!(rows(Role::Shortcut, "/Users/a/Recent/x.lnk", vec![0; 200]).is_empty());
    }

    #[test]
    fn damaged_recycle_bin_and_shortcut_files_never_panic() {
        let cases: [(Role, &str, Vec<u8>); 3] = [
            (
                Role::RecycleI,
                "/$Recycle.Bin/S-1-5-21-1/$I1.txt",
                dollar_i("C:\\a.txt", 1, 1_700_000_000),
            ),
            (
                Role::RecycleInfo2,
                "/RECYCLER/S-1-5-21-1/INFO2",
                info2(&[("C:\\a.txt", 1, 2, 1_100_000_000, 5)]),
            ),
            (
                Role::Shortcut,
                "/Users/a/Recent/a.lnk",
                crate::viewer::lnk::tests::sample(),
            ),
        ];
        for (role, path, good) in cases {
            for cut in 0..good.len() {
                let _ = rows(role, path, good[..cut].to_vec());
            }
            let mut bad = good.clone();
            for i in (0..bad.len()).step_by(3) {
                bad[i] = 0xFF;
                let _ = rows(role, path, bad.clone());
            }
        }
    }
}

mod history_installs_and_ssh {
    use std::collections::HashSet;
    use std::sync::Arc;

    use base64::Engine;

    use crate::artifacts::{classify, read, EventFilter, Input, Role};
    use crate::case::windows_artifacts::NewArtifact;
    use crate::datasource::memory::BytesSource;

    const ALICE: &str = include_str!("../../testdata/ssh/alice.pub");
    const BOB: &str = include_str!("../../testdata/ssh/bob.pub");
    // From `ssh-keygen -lf` on the same files.
    const ALICE_FP: &str = "SHA256:7J4xfvJcRCXh82KGYRYQUK8bs/AiNEU97gXbIfehLoE";
    const BOB_FP: &str = "SHA256:LrtgnDqrNFHXsXy7u1ebdXhLC1zzUtIfDhwLPLELjNU";

    fn rows(role: Role, path: &str, bytes: Vec<u8>) -> Vec<NewArtifact> {
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &|_| None,
        };
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        read(role, &input, &wanted, &EventFilter::default()).unwrap()
    }

    fn text<'a>(r: &'a NewArtifact, col: &str) -> Option<&'a str> {
        r.data.get(col).and_then(|v| v.as_str())
    }

    #[test]
    fn these_files_are_classified() {
        let c = classify;
        assert_eq!(
            c("/Users/a/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"),
            Some(Role::PowerShellHistory)
        );
        assert_eq!(c("/Users/a/Documents/notes_history.txt"), None);
        assert_eq!(c("/Windows/INF/setupapi.dev.log"), Some(Role::SetupApi));
        assert_eq!(
            c("/Windows/INF/setupapi.dev.20240102_030405.log"),
            Some(Role::SetupApi)
        );
        assert_eq!(c("/Windows/INF/setupapi.offline.log"), None);
        assert_eq!(c("/Users/a/.ssh/known_hosts"), Some(Role::Ssh));
        assert_eq!(
            c("/ProgramData/ssh/ssh_host_ed25519_key.pub"),
            Some(Role::Ssh)
        );
        assert_eq!(c("/Users/a/Documents/known_hosts"), None);
    }

    #[test]
    fn powershell_history_gives_a_row_per_command_in_order() {
        let r = rows(
            Role::PowerShellHistory,
            "/Users/a/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
            b"\xEF\xBB\xBFipconfig /release\r\n\r\n.\\sdelete.exe -z C:\r\n".to_vec(),
        );
        assert_eq!(r.len(), 2, "a blank line is no command");
        assert_eq!(text(&r[0], "command"), Some("ipconfig /release"));
        assert_eq!(text(&r[1], "command"), Some(".\\sdelete.exe -z C:"));
        assert_eq!(r[1].data["line"], 3);
        assert_eq!(text(&r[1], "host"), Some("ConsoleHost"));
    }

    const LOG: &str = "[Device Install Log]\n     OS Version = 10.0.19045\n\n\
[Boot Session: 2025/07/04 09:59:00.000]\n\n\
>>>  [Setup Import Driver Package - c:\\x.inf]\n\
>>>  Section start 2025/07/04 10:00:00.000\n\
<<<  Section end 2025/07/04 10:00:01.000\n\
<<<  [Exit status: SUCCESS]\n\n\
>>>  [Device Install (Hardware initiated) - USB\\VID_0781&PID_5567\\0123456789ABCDEF]\n\
>>>  Section start 2025/12/15 08:00:00.100\n\
     utl:           Driver INF     - usbstor.inf (C:\\Windows\\System32\\DriverStore\\usbstor.inf)\n\
<<<  Section end 2025/12/15 08:00:00.900\n\
<<<  [Exit status: SUCCESS]\n\n\
>>>  [Device Install (Hardware initiated) - SWD\\WPDBUSENUM\\_??_USBSTOR#Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00#0123456789ABCDEF&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}]\n\
>>>  Section start 2025/12/15 08:00:01.000\n\
<<<  Section end 2025/12/15 08:00:02.000\n\
<<<  [Exit status: FAILURE(0x00000005)]\n\n\
>>>  [Device Install (Hardware initiated) - PCI\\VEN_168C&DEV_0036\\4&1A2B3C4D&0&00E5]\n\
>>>  Section start 2025/12/16 08:00:00.000\n";

    #[test]
    fn the_device_installation_log_gives_each_device_with_its_serial_and_time() {
        let r = rows(
            Role::SetupApi,
            "/Windows/INF/setupapi.dev.log",
            LOG.as_bytes().to_vec(),
        );
        assert_eq!(
            r.len(),
            2,
            "driver imports and sections that never ended are no connection"
        );
        let usb = &r[0];
        assert_eq!(
            text(usb, "device"),
            Some("USB\\VID_0781&PID_5567\\0123456789ABCDEF")
        );
        assert_eq!(text(usb, "install_type"), Some("Hardware initiated"));
        assert_eq!(text(usb, "bus"), Some("USB"));
        assert_eq!(text(usb, "serial"), Some("0123456789ABCDEF"));
        assert_eq!(text(usb, "started"), Some("2025-12-15 08:00:00"));
        assert_eq!(text(usb, "ended"), Some("2025-12-15 08:00:00"));
        assert_eq!(text(usb, "status"), Some("SUCCESS"));
        assert_eq!(text(usb, "driver"), Some("usbstor.inf"));
        assert_eq!(usb.occurred.as_deref(), Some("2025-12-15 08:00:00"));
        let stor = &r[1];
        assert_eq!(text(stor, "bus"), Some("SWD"));
        assert_eq!(text(stor, "serial"), Some("0123456789ABCDEF"));
        assert_eq!(text(stor, "status"), Some("FAILURE(0x00000005)"));
    }

    /// An OpenSSH private key file around the public half of `public`
    /// (`ssh-<type> <base64>`), with the cipher named.
    fn private_key(public: &str, cipher: &str) -> Vec<u8> {
        let blob = base64::engine::general_purpose::STANDARD
            .decode(public.split_whitespace().nth(1).unwrap())
            .unwrap();
        let string = |b: &[u8]| {
            let mut v = (b.len() as u32).to_be_bytes().to_vec();
            v.extend(b);
            v
        };
        let mut b = b"openssh-key-v1\0".to_vec();
        b.extend(string(cipher.as_bytes()));
        b.extend(string(if cipher == "none" { b"none" } else { b"bcrypt" }));
        b.extend(string(b""));
        b.extend(1u32.to_be_bytes());
        b.extend(string(&blob));
        b.extend(string(b"PRIVATE MATERIAL THAT MUST NEVER BE COPIED"));
        let armored = base64::engine::general_purpose::STANDARD.encode(b);
        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{armored}\n-----END OPENSSH PRIVATE KEY-----\n"
        )
        .into_bytes()
    }

    #[test]
    fn ssh_keys_are_identified_by_the_fingerprint_ssh_keygen_gives() {
        let known = format!(
            "# comment\n|1|c2FsdA==|aGFzaA== {}\nexample.org,192.0.2.7 {}\n@cert-authority *.corp {}\n",
            ALICE.trim(),
            BOB.trim(),
            ALICE.trim()
        );
        let r = rows(Role::Ssh, "/Users/a/.ssh/known_hosts", known.into_bytes());
        assert_eq!(r.len(), 3);
        assert_eq!(
            text(&r[0], "host"),
            Some("(hashed)"),
            "a hashed host cannot be read back"
        );
        assert_eq!(text(&r[0], "fingerprint"), Some(ALICE_FP));
        assert_eq!(text(&r[1], "host"), Some("example.org,192.0.2.7"));
        assert_eq!(text(&r[1], "key_type"), Some("ssh-rsa"));
        assert_eq!(text(&r[1], "fingerprint"), Some(BOB_FP));
        assert_eq!(text(&r[2], "host"), Some("*.corp"));
        assert_eq!(text(&r[2], "entry_type"), Some("known host"));

        let authorized = format!(
            "command=\"/bin/true\",no-pty {}\n{}\n",
            ALICE.trim(),
            BOB.trim()
        );
        let r = rows(
            Role::Ssh,
            "/Users/a/.ssh/authorized_keys",
            authorized.into_bytes(),
        );
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "options"), Some("command=\"/bin/true\",no-pty"));
        assert_eq!(text(&r[0], "comment"), Some("alice@laptop"));
        assert_eq!(text(&r[0], "entry_type"), Some("authorized key"));
        assert_eq!(text(&r[1], "fingerprint"), Some(BOB_FP));

        let r = rows(
            Role::Ssh,
            "/Users/a/.ssh/id_ed25519.pub",
            ALICE.as_bytes().to_vec(),
        );
        assert_eq!(text(&r[0], "entry_type"), Some("public key"));
    }

    #[test]
    fn a_private_key_gives_its_type_and_fingerprint_never_its_material() {
        let open = rows(
            Role::Ssh,
            "/Users/a/.ssh/id_ed25519",
            private_key(ALICE, "none"),
        );
        assert_eq!(open.len(), 1);
        assert_eq!(text(&open[0], "entry_type"), Some("private key"));
        assert_eq!(text(&open[0], "key_type"), Some("ssh-ed25519"));
        assert_eq!(text(&open[0], "fingerprint"), Some(ALICE_FP));
        assert_eq!(text(&open[0], "encrypted"), Some("no"));
        let locked = rows(
            Role::Ssh,
            "/Users/a/.ssh/id_rsa",
            private_key(BOB, "aes256-ctr"),
        );
        assert_eq!(text(&locked[0], "encrypted"), Some("yes"));
        assert_eq!(text(&locked[0], "fingerprint"), Some(BOB_FP));
        for r in open.iter().chain(&locked) {
            assert!(!format!("{:?}", r.data).contains("MUST NEVER"));
        }
        // A PEM key of another format: its type and whether it is protected.
        let pem = rows(
            Role::Ssh,
            "/Users/a/.ssh/old",
            b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n".to_vec(),
        );
        assert_eq!(text(&pem[0], "key_type"), Some("RSA"));
        assert_eq!(text(&pem[0], "encrypted"), Some("yes"));
        // Anything else in the folder is not a key.
        assert!(rows(
            Role::Ssh,
            "/Users/a/.ssh/config",
            b"Host x\n  User y\n".to_vec()
        )
        .is_empty());
    }

    #[test]
    fn damaged_history_log_and_ssh_files_never_panic() {
        let cases: [(Role, &str, Vec<u8>); 4] = [
            (
                Role::PowerShellHistory,
                "/Users/a/PSReadLine/ConsoleHost_history.txt",
                b"a\nb\n".to_vec(),
            ),
            (
                Role::SetupApi,
                "/Windows/INF/setupapi.dev.log",
                LOG.as_bytes().to_vec(),
            ),
            (
                Role::Ssh,
                "/Users/a/.ssh/known_hosts",
                format!("h {}", ALICE).into_bytes(),
            ),
            (Role::Ssh, "/Users/a/.ssh/id", private_key(ALICE, "none")),
        ];
        for (role, path, good) in cases {
            for cut in 0..good.len() {
                let _ = rows(role, path, good[..cut].to_vec());
            }
            let mut bad = good.clone();
            for i in (0..bad.len()).step_by(3) {
                bad[i] = 0xFF;
                let _ = rows(role, path, bad.clone());
            }
        }
    }
}

/// `FORENSICS_SSH_FILE=<file>`: what the SSH reader makes of a real key,
/// `known_hosts` or `authorized_keys` (read as if it were in a `.ssh` folder).
#[test]
#[ignore]
fn real_ssh_file() {
    let Ok(path) = std::env::var("FORENSICS_SSH_FILE") else {
        return;
    };
    let name = std::path::Path::new(&path)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let input = Input {
        path: &format!("/Users/a/.ssh/{name}"),
        source: Arc::new(crate::datasource::memory::BytesSource::new(
            std::fs::read(&path).unwrap(),
        )),
        sibling: &|_| None,
    };
    let wanted: HashSet<&str> = ["ssh"].into();
    for r in read(Role::Ssh, &input, &wanted, &EventFilter::default()).unwrap() {
        println!("{:?}", r.data);
    }
}

/// `FORENSICS_USN_IMAGE=<image>` and `FORENSICS_USN_OFFSET=<partition offset>`:
/// the NTFS change journal of that volume, read as the treatment reads it --
/// rows, time, and a few records (the stored part of a sparse stream only).
#[test]
#[ignore]
fn real_usn_journal() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let (Ok(image), Ok(offset)) = (
        std::env::var("FORENSICS_USN_IMAGE"),
        std::env::var("FORENSICS_USN_OFFSET"),
    ) else {
        return;
    };
    let path = std::path::Path::new(&image);
    let mut source: Arc<dyn DataSource> = match crate::datasource::vdisk::open(path).unwrap() {
        Some(disk) => Arc::new(disk),
        None => Arc::new(EwfDataSource::open(path).unwrap()),
    };
    let offset: u64 = offset.parse().unwrap();
    if offset > 0 {
        source = Arc::new(PartitionViewSource::new(
            source.clone(),
            offset,
            source.len() - offset,
            "p".into(),
        ));
    }
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(source)
        .unwrap()
        .expect("a filesystem");
    let entry = fs
        .read_dir("/$Extend")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "$UsnJrnl")
        .expect("$UsnJrnl");
    let stream: Arc<dyn DataSource> = Arc::from(
        fs.open_entry(
            "/$Extend/$UsnJrnl/:$J",
            Some(&format!("{}:data:$J", entry.address)),
        )
        .unwrap(),
    );
    let ranges = stream.extents().map(|r| r.len());
    println!("$J: {} bytes, {:?} runs", stream.len(), ranges);
    let stream_again = stream.clone();
    let input = Input {
        path: "/$Extend/$UsnJrnl/:$J",
        source: stream,
        sibling: &|_| None,
    };
    // `FORENSICS_USN_DUMP=<file>`: the first 4 MiB of the first stored range
    // (a corpus for the fuzz test).
    if let Ok(out) = std::env::var("FORENSICS_USN_DUMP") {
        if let Some((at, len)) = super::usn::stored(&input).first().copied() {
            let bytes = input.source.read_range(at..at + len.min(4 << 20)).unwrap();
            std::fs::write(out, bytes).unwrap();
        }
    }
    let started = std::time::Instant::now();
    let mut rows = 0usize;
    let mut batches = 0usize;
    let mut sample = Vec::new();
    let mut by_reason: std::collections::BTreeMap<String, usize> = Default::default();
    // A record's USN is its offset in the stream: the next record's is the
    // previous one's plus its length, so a gap says a record was missed (or
    // that a stored range ended).
    let mut last_usn = None::<u64>;
    let mut gaps: std::collections::BTreeMap<u64, usize> = Default::default();
    let mut count = |batch: Vec<crate::case::windows_artifacts::NewArtifact>| {
        batches += 1;
        rows += batch.len();
        for r in &batch {
            let usn = r.data["usn"].as_u64().unwrap();
            if let Some(prev) = last_usn {
                let gap = usn.wrapping_sub(prev);
                *gaps.entry(if gap > 4096 { 4097 } else { gap }).or_default() += 1;
            }
            last_usn = Some(usn);
            let reasons = r.data["reasons"].as_str().unwrap_or("").to_string();
            *by_reason.entry(reasons).or_default() += 1;
        }
        if sample.len() < 4 {
            sample.extend(batch.into_iter().take(2));
        }
    };
    let rest = super::usn::read(&input, &mut count).unwrap();
    count(rest);
    // With `FORENSICS_USN_CASE=<a copy of the case>` and `FORENSICS_USN_SOURCE=<the
    // volume's source row>`: how many records get their folder's path.
    if let (Ok(db), Ok(source)) = (
        std::env::var("FORENSICS_USN_CASE"),
        std::env::var("FORENSICS_USN_SOURCE"),
    ) {
        let conn = rusqlite::Connection::open_with_flags(
            format!("file:{db}?immutable=1"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )
        .unwrap();
        let source: i64 = source.parse().unwrap();
        let mut all = Vec::new();
        let input = Input {
            path: "/$Extend/$UsnJrnl/:$J",
            source: stream_again.clone(),
            sibling: &|_| None,
        };
        let mut keep = |b: Vec<crate::case::windows_artifacts::NewArtifact>| all.extend(b);
        let rest = super::usn::read(&input, &mut keep).unwrap();
        keep(rest);
        let started = std::time::Instant::now();
        crate::case::windows_artifacts::resolve_usn_parents(
            &conn,
            source,
            &mut all,
            &mut Default::default(),
        )
        .unwrap();
        let resolved = all
            .iter()
            .filter(|r| r.data.contains_key("parent_path"))
            .count();
        println!(
            "  parent paths: {resolved} of {} records in {:?}",
            all.len(),
            started.elapsed()
        );
        for r in all
            .iter()
            .filter(|r| r.data.contains_key("parent_path"))
            .step_by(all.len() / 6 + 1)
        {
            println!(
                "    {} / {}  [{}]",
                r.data["parent_path"].as_str().unwrap(),
                r.data["name"].as_str().unwrap(),
                r.data["reasons"].as_str().unwrap()
            );
        }
        let unknown: std::collections::BTreeMap<u64, usize> = all
            .iter()
            .filter(|r| !r.data.contains_key("parent_path"))
            .fold(Default::default(), |mut m, r| {
                *m.entry(r.data["parent_record"].as_u64().unwrap())
                    .or_default() += 1;
                m
            });
        println!("  {} distinct parent records have no path", unknown.len());
    }
    println!("{rows} rows in {batches} batches, {:?}", started.elapsed());
    for r in &sample {
        println!("  {:?} {:?}", r.occurred, r.data);
    }
    let odd: usize = gaps
        .iter()
        .filter(|(g, _)| *g % 8 != 0)
        .map(|(_, n)| n)
        .sum();
    let long: usize = gaps
        .iter()
        .filter(|(g, _)| **g > 1024)
        .map(|(_, n)| n)
        .sum();
    println!("  gaps between USNs: {odd} not a multiple of 8, {long} above 1 KiB (a range ended, or a record missed), the others are record lengths");
    let mut top: Vec<_> = by_reason.into_iter().collect();
    top.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    for (reason, n) in top.iter().take(6) {
        println!("  {n:>8} {reason}");
    }
}

mod usn_journal {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use crate::artifacts::{classify, read_parts, EventFilter, Input, Role};
    use crate::case::windows_artifacts::NewArtifact;
    use crate::datasource::memory::BytesSource;
    use crate::datasource::{DataSource, SourceMetadata};
    use crate::filesystem::RUN_HOLE;

    fn filetime(unix: u64) -> u64 {
        (unix + 11_644_473_600) * 10_000_000
    }

    /// A `USN_RECORD_V2` of the file/parent references, the time, the
    /// reasons and the name, whose USN is `usn`.
    fn v2(usn: u64, file: u64, parent: u64, unix: u64, reason: u32, name: &str) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let len = (60 + name.len()).next_multiple_of(8);
        let mut r = vec![0u8; len];
        r[..4].copy_from_slice(&(len as u32).to_le_bytes());
        r[4..6].copy_from_slice(&2u16.to_le_bytes());
        r[8..16].copy_from_slice(&file.to_le_bytes());
        r[16..24].copy_from_slice(&parent.to_le_bytes());
        r[24..32].copy_from_slice(&usn.to_le_bytes());
        r[32..40].copy_from_slice(&filetime(unix).to_le_bytes());
        r[40..44].copy_from_slice(&reason.to_le_bytes());
        r[52..56].copy_from_slice(&0x20u32.to_le_bytes());
        r[56..58].copy_from_slice(&(name.len() as u16).to_le_bytes());
        r[58..60].copy_from_slice(&60u16.to_le_bytes());
        r[60..60 + name.len()].copy_from_slice(&name);
        r
    }

    /// A sparse stream: `stored` is where its bytes are, the rest a hole;
    /// counts what was read of it.
    struct Sparse {
        bytes: BytesSource,
        size: u64,
        stored: Vec<(u64, u64)>,
        read: AtomicU64,
        meta: SourceMetadata,
    }

    impl Sparse {
        /// `data` at `at`, in a stream `size` long.
        fn new(size: u64, at: u64, data: Vec<u8>) -> Self {
            let len = data.len() as u64;
            let mut all = vec![0u8; at as usize];
            all.extend(data);
            let bytes = BytesSource::new(all);
            Sparse {
                meta: bytes.metadata().clone(),
                bytes,
                size,
                stored: vec![(at, len)],
                read: AtomicU64::new(0),
            }
        }
    }

    impl DataSource for Sparse {
        fn len(&self) -> u64 {
            self.size
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            self.read.fetch_add(buf.len() as u64, Ordering::SeqCst);
            self.bytes.read_at(offset, buf)
        }
        fn metadata(&self) -> &SourceMetadata {
            &self.meta
        }
        fn extents(&self) -> Option<Vec<(u64, u64)>> {
            let (at, len) = self.stored[0];
            Some(vec![
                (RUN_HOLE, at),
                (4096, len),
                (RUN_HOLE, self.size - at - len),
            ])
        }
    }

    fn run(source: Arc<dyn DataSource>) -> (Vec<NewArtifact>, usize) {
        let input = Input {
            path: "/$Extend/$UsnJrnl/:$J",
            source,
            sibling: &|_| None,
        };
        let wanted = ["usn_journal"].into();
        let mut parts = 0;
        let mut rows = Vec::new();
        let rest = read_parts(
            Role::Usn,
            &input,
            &wanted,
            &EventFilter::default(),
            &mut |p| {
                parts += 1;
                rows.extend(p);
            },
        )
        .unwrap();
        rows.extend(rest);
        (rows, parts)
    }

    fn text<'a>(r: &'a NewArtifact, k: &str) -> Option<&'a str> {
        r.data.get(k).and_then(|v| v.as_str())
    }

    #[test]
    fn the_change_journal_is_recognised() {
        assert_eq!(classify("/$Extend/$UsnJrnl/:$J"), Some(Role::Usn));
        assert_eq!(classify("/$Extend/$UsnJrnl/:$Max"), None);
        assert_eq!(classify("/Users/a/:$J"), None);
    }

    #[test]
    fn records_give_the_name_time_reasons_and_references() {
        let mut j = Vec::new();
        let start = 4096u64;
        j.extend(v2(
            start,
            0x0007_0000_0000_1234,
            0x0004_0000_0000_00AB,
            1_700_000_000,
            0x100,
            "report.docx",
        ));
        // Zero padding between records, as at the end of a block.
        j.extend([0u8; 24]);
        let at = start + j.len() as u64;
        j.extend(v2(
            at,
            0x1235,
            0xAB,
            1_700_000_100,
            0x8000_0200,
            "report.docx",
        ));
        let (rows, _) = run(Arc::new(Sparse::new(1 << 20, start, j)));
        assert_eq!(rows.len(), 2);
        let first = &rows[0];
        assert_eq!(text(first, "name"), Some("report.docx"));
        assert_eq!(text(first, "reasons"), Some("file create"));
        assert_eq!(first.data["usn"], start);
        assert_eq!(first.data["file_record"], 0x1234);
        assert_eq!(first.data["file_sequence"], 7);
        assert_eq!(first.data["parent_record"], 0xAB);
        assert_eq!(first.data["parent_sequence"], 4);
        assert_eq!(text(first, "attributes"), Some("archive"));
        assert_eq!(first.occurred.as_deref(), Some("2023-11-14 22:13:20"));
        assert_eq!(text(&rows[1], "reasons"), Some("file delete, close"));
        assert_eq!(
            rows[1].data["usn"], at,
            "a USN is the record's offset in the journal"
        );
    }

    #[test]
    fn only_the_stored_part_of_a_huge_sparse_journal_is_read() {
        let records: Vec<u8> = (0..100)
            .flat_map(|i| v2(i, i + 1, 5, 1_700_000_000 + i, 0x2, &format!("f{i}.txt")))
            .collect();
        let size = 40u64 << 30; // 40 GiB, as a real journal can be
        let source = Arc::new(Sparse::new(size, 1 << 20, records.clone()));
        let (rows, _) = run(source.clone());
        assert_eq!(rows.len(), 100);
        assert!(
            source.read.load(Ordering::SeqCst) < 4 << 20,
            "the hole is not read: {} bytes read",
            source.read.load(Ordering::SeqCst)
        );
    }

    #[test]
    fn a_cut_start_garbage_and_other_versions_are_skipped_not_fatal() {
        let a = v2(0, 1, 5, 1_700_000_000, 0x1, "a");
        let mut j = a[16..].to_vec(); // the end of a record whose start was freed
        j.extend([0xAB; 16]); // garbage
        j.extend(v2(0, 2, 5, 1_700_000_001, 0x1, "b"));
        // A V4 record (no name): skipped.
        let mut v4 = vec![0u8; 64];
        v4[..4].copy_from_slice(&64u32.to_le_bytes());
        v4[4..6].copy_from_slice(&4u16.to_le_bytes());
        j.extend(v4);
        j.extend(v2(0, 3, 5, 1_700_000_002, 0x1, "c"));
        let (rows, _) = run(Arc::new(BytesSource::new(j)));
        let names: Vec<&str> = rows.iter().map(|r| text(r, "name").unwrap()).collect();
        assert_eq!(names, ["b", "c"]);
    }

    #[test]
    fn a_long_journal_is_handed_on_in_batches() {
        let records: Vec<u8> = (0..12_000)
            .flat_map(|i| v2(i * 8, i, 5, 1_700_000_000, 0x2, "f"))
            .collect();
        let (rows, parts) = run(Arc::new(BytesSource::new(records)));
        assert_eq!(rows.len(), 12_000);
        assert_eq!(parts, 2, "5 000 at a time, the rest returned");
    }

    #[test]
    fn a_damaged_journal_never_panics() {
        let good: Vec<u8> = (0..20)
            .flat_map(|i| v2(i * 8, i, 5, 1_700_000_000, 0x2, "file.txt"))
            .collect();
        for cut in 0..good.len() {
            let _ = run(Arc::new(BytesSource::new(good[..cut].to_vec())));
        }
        let mut bad = good.clone();
        for i in (0..bad.len()).step_by(5) {
            bad[i] = 0xFF;
            let _ = run(Arc::new(BytesSource::new(bad.clone())));
        }
    }
}

/// `FORENSICS_ZONE_IMAGE`, `FORENSICS_ZONE_OFFSET` (the volume), `FORENSICS_ZONE_CASE`
/// (the case's file, read-only) and `FORENSICS_ZONE_SOURCE` (the volume's source
/// row): every `Zone.Identifier` stream of the volume, read and dated as the
/// treatment does.
#[test]
#[ignore]
fn real_zone_identifiers() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let (Ok(image), Ok(offset), Ok(db), Ok(source_row)) = (
        std::env::var("FORENSICS_ZONE_IMAGE"),
        std::env::var("FORENSICS_ZONE_OFFSET"),
        std::env::var("FORENSICS_ZONE_CASE"),
        std::env::var("FORENSICS_ZONE_SOURCE"),
    ) else {
        return;
    };
    let path = std::path::Path::new(&image);
    let mut source: Arc<dyn DataSource> = match crate::datasource::vdisk::open(path).unwrap() {
        Some(disk) => Arc::new(disk),
        None => Arc::new(EwfDataSource::open(path).unwrap()),
    };
    let offset: u64 = offset.parse().unwrap();
    if offset > 0 {
        source = Arc::new(PartitionViewSource::new(
            source.clone(),
            offset,
            source.len() - offset,
            "p".into(),
        ));
    }
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(source)
        .unwrap()
        .expect("a filesystem");
    let conn = rusqlite::Connection::open_with_flags(
        format!("file:{db}?immutable=1"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .unwrap();
    let source_row: i64 = source_row.parse().unwrap();
    let streams: Vec<(String, String)> = conn
        .prepare("SELECT path, address FROM file_ref WHERE source_id = ?1 AND path LIKE '%/:Zone.Identifier' AND deleted_on IS NULL")
        .unwrap()
        .query_map([source_row], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let wanted: HashSet<&str> = ["zone_identifier"].into();
    let (mut rows, mut empty, mut failed) = (Vec::new(), 0, 0);
    for (path, address) in &streams {
        let Ok(src) = fs.open_entry(path, Some(address)) else {
            failed += 1;
            continue;
        };
        let input = Input {
            path,
            source: Arc::from(src),
            sibling: &|_| None,
        };
        let role = classify(path).expect("classified");
        match read(role, &input, &wanted, &EventFilter::default()) {
            Ok(r) if r.is_empty() => empty += 1,
            Ok(r) => rows.extend(r),
            Err(_) => failed += 1,
        }
    }
    crate::case::windows_artifacts::resolve_zone_files(&conn, source_row, &mut rows).unwrap();
    println!(
        "{} streams: {} rows, {empty} empty, {failed} unreadable; {} with a referrer, {} with a host, {} dated",
        streams.len(),
        rows.len(),
        rows.iter().filter(|r| r.data.contains_key("referrer_url")).count(),
        rows.iter().filter(|r| r.data.contains_key("host")).count(),
        rows.iter().filter(|r| r.occurred.is_some()).count(),
    );
    let mut zones: std::collections::BTreeMap<String, usize> = Default::default();
    for r in &rows {
        *zones
            .entry(
                r.data
                    .get("zone")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?")
                    .into(),
            )
            .or_default() += 1;
    }
    println!("  zones: {zones:?}");
    for r in rows.iter().step_by(rows.len() / 4 + 1) {
        println!("  {:?} {:?}", r.occurred, r.data);
    }
}

mod zone_identifier {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{classify, read, EventFilter, Input, Role};
    use crate::case::windows_artifacts::NewArtifact;
    use crate::datasource::memory::BytesSource;

    fn rows(path: &str, bytes: Vec<u8>) -> Vec<NewArtifact> {
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &|_| None,
        };
        let wanted: HashSet<&str> = ["zone_identifier"].into();
        read(Role::Zone, &input, &wanted, &EventFilter::default()).unwrap()
    }

    const PATH: &str = "/Users/a/Downloads/report.pdf/:Zone.Identifier";

    #[test]
    fn a_zone_stream_is_classified() {
        assert_eq!(classify(PATH), Some(Role::Zone));
        assert_eq!(
            classify("/Users/a/Downloads/report.pdf/:zone.identifier"),
            Some(Role::Zone)
        );
        assert_eq!(classify("/Users/a/Downloads/report.pdf/:Other"), None);
        assert_eq!(classify("/Users/a/Zone.Identifier.txt"), None);
    }

    #[test]
    fn a_stream_gives_the_zone_the_address_and_the_page_it_came_from() {
        let r = rows(
            PATH,
            b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.org/page\r\nHostUrl=https://User@Files.Example.org:8443/a/report.pdf?x=1\r\nLastWriterPackageFamilyName=Microsoft.MicrosoftEdge_8wekyb3d8bbwe\r\nAppZoneId=4\r\n".to_vec(),
        );
        assert_eq!(r.len(), 1);
        let d = &r[0].data;
        assert_eq!(d["file"], "/Users/a/Downloads/report.pdf");
        assert_eq!(d["zone"], "Internet (3)");
        assert_eq!(d["referrer_url"], "https://example.org/page");
        assert_eq!(d["host"], "files.example.org");
        assert_eq!(d["app"], "Microsoft.MicrosoftEdge_8wekyb3d8bbwe");
        assert_eq!(d["other"], "AppZoneId=4");
        assert_eq!(r[0].title.as_deref(), Some("report.pdf"));
    }

    #[test]
    fn the_old_short_form_a_utf16_stream_and_a_foreign_one_are_handled() {
        let r = rows(PATH, b"[ZoneTransfer]\nZoneId=2\n".to_vec());
        assert_eq!(r[0].data["zone"], "Trusted sites (2)");
        assert!(!r[0].data.contains_key("host"));
        let wide: Vec<u8> = [0xFFu8, 0xFE]
            .into_iter()
            .chain(
                "[ZoneTransfer]\r\nZoneId=3\r\n"
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes),
            )
            .collect();
        assert_eq!(rows(PATH, wide)[0].data["zone"], "Internet (3)");
        // Not a zone stream at all: no row, no error.
        assert!(rows(PATH, b"just some text".to_vec()).is_empty());
        assert!(rows(PATH, b"[Other]\nZoneId=3\n".to_vec()).is_empty());
    }

    #[test]
    fn damaged_zone_streams_never_panic() {
        let good = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://a.example/x\r\n".to_vec();
        for cut in 0..good.len() {
            let _ = rows(PATH, good[..cut].to_vec());
        }
        let mut bad = good.clone();
        for i in 0..bad.len() {
            bad[i] = 0xFF;
            let _ = rows(PATH, bad.clone());
        }
    }
}

/// `FORENSICS_BROWSER_FILE=<a copy of a History / places.sqlite>` and
/// `FORENSICS_BROWSER_AS=<the path it had in its volume>`: the three browser
/// artefacts of that file, with counts and a few rows.
#[test]
#[ignore]
fn real_browser_file() {
    let (Ok(file), Ok(as_path)) = (
        std::env::var("FORENSICS_BROWSER_FILE"),
        std::env::var("FORENSICS_BROWSER_AS"),
    ) else {
        return;
    };
    // A name beside the file: its `-wal`, or the logs of an ESE cache.
    let dir = std::path::Path::new(&file).parent().unwrap().to_path_buf();
    let base = std::path::Path::new(&file)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let sibling = move |name: &str| -> Option<Arc<dyn DataSource>> {
        let path = match name.strip_prefix(base.as_str()) {
            Some(suffix) => dir.join(format!("{base}{suffix}")),
            None => dir.join(name),
        };
        std::fs::read(path).ok().map(|b| {
            Arc::new(crate::datasource::memory::BytesSource::new(b)) as Arc<dyn DataSource>
        })
    };
    let input = Input {
        path: &as_path,
        source: Arc::new(crate::datasource::memory::BytesSource::new(
            std::fs::read(&file).unwrap(),
        )),
        sibling: &sibling,
    };
    let role = classify(&as_path).expect("a browser file");
    let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
    let started = std::time::Instant::now();
    let mut rows = Vec::new();
    let rest = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |p| {
        rows.extend(p)
    })
    .unwrap();
    rows.extend(rest);
    let mut by: std::collections::BTreeMap<(String, bool), usize> = Default::default();
    for r in &rows {
        *by.entry((r.kind.clone(), r.data.contains_key("deleted")))
            .or_default() += 1;
    }
    println!(
        "{role:?}: {} rows in {:?}: {by:?}",
        rows.len(),
        started.elapsed()
    );
    let mut shown: std::collections::BTreeSet<String> = Default::default();
    for r in &rows {
        let all = std::env::var("FORENSICS_BROWSER_ALL").is_ok();
        if shown.insert(format!("{}{}", r.kind, r.data.contains_key("deleted"))) || all {
            println!("  {} {:?} {:?}", r.kind, r.occurred, r.data);
        }
    }
}

mod browsers {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::browsers::{identify, Engine};
    use crate::artifacts::{classify, read_parts, EventFilter, Input, Role};
    use crate::case::windows_artifacts::NewArtifact;
    use crate::datasource::memory::BytesSource;

    fn text<'a>(r: &'a NewArtifact, k: &str) -> Option<&'a str> {
        r.data.get(k).and_then(|v| v.as_str())
    }

    /// The bytes of a database `sql` builds (and `after` changes), on a file.
    fn database(sql: &str, after: &str) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA secure_delete = OFF; PRAGMA journal_mode = DELETE;")
            .unwrap();
        conn.execute_batch(sql).unwrap();
        conn.execute_batch(after).unwrap();
        drop(conn);
        std::fs::read(path).unwrap()
    }

    fn rows(path: &str, bytes: Vec<u8>) -> Vec<NewArtifact> {
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &|_| None,
        };
        let role = classify(path).expect("a browser file");
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        let mut all = Vec::new();
        let rest = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |p| {
            all.extend(p)
        })
        .unwrap();
        all.extend(rest);
        all
    }

    fn of<'a>(rows: &'a [NewArtifact], kind: &str) -> Vec<&'a NewArtifact> {
        rows.iter().filter(|r| r.kind == kind).collect()
    }

    #[test]
    fn profiles_are_told_apart_from_other_files_of_the_same_name() {
        let c = |p: &str| identify(p, Engine::Chromium);
        let f = |p: &str| identify(p, Engine::Firefox);
        assert_eq!(
            c("/Users/a/AppData/Local/Google/Chrome/User Data/Default/History"),
            Some(("Chrome".into(), "Default".into()))
        );
        assert_eq!(
            c("/Users/a/AppData/Local/Microsoft/Edge/User Data/Profile 2/History"),
            Some(("Edge".into(), "Profile 2".into()))
        );
        // Copilot of Windows: its own Chromium profile, or its package's WebView2.
        assert_eq!(
            c("/Users/a/AppData/Local/Microsoft/Copilot/User Data/Default/History")
                .unwrap()
                .0,
            "Copilot"
        );
        assert_eq!(
            c("/Users/a/AppData/Local/Packages/Microsoft.Copilot_8wekyb3d8bbwe/LocalCache/Local/EBWebView/Default/History")
                .unwrap()
                .0,
            "Copilot"
        );
        assert_eq!(
            c("/Users/a/AppData/Local/BraveSoftware/Brave-Browser/User Data/Default/History")
                .unwrap()
                .0,
            "Brave"
        );
        assert_eq!(
            c("/Users/a/AppData/Roaming/Opera Software/Opera Stable/Default/History")
                .unwrap()
                .0,
            "Opera"
        );
        assert_eq!(
            c("/home/a/.config/google-chrome/Default/History")
                .unwrap()
                .0,
            "Chrome"
        );
        assert_eq!(
            c("/Users/a/AppData/Local/Acme/Weird Browser/User Data/Default/History")
                .unwrap()
                .0,
            "Weird Browser"
        );
        // Not Windows' layout: the same profile folders on every system, and the
        // package name of an Android browser; a path that tells nothing is a candidate.
        for (path, browser, profile) in [
            (
                "/Users/a/Library/Application Support/Google/Chrome/Default/History",
                "Chrome",
                "Default",
            ),
            (
                "/Users/a/Library/Application Support/Microsoft Edge/Profile 1/History",
                "Edge",
                "Profile 1",
            ),
            (
                "/home/a/.config/BraveSoftware/Brave-Browser/Default/History",
                "Brave",
                "Default",
            ),
            (
                "/home/a/snap/chromium/common/chromium/Default/History",
                "Chromium",
                "Default",
            ),
            (
                "/home/a/.var/app/com.google.Chrome/config/google-chrome/Default/History",
                "Chrome",
                "Default",
            ),
            (
                "/data/data/com.android.chrome/app_chrome/Default/History",
                "Chrome (Android)",
                "Default",
            ),
            (
                "/data/data/com.brave.browser/app_chrome/Default/History",
                "Brave (Android)",
                "Default",
            ),
            ("/Default/History", "Chromium", "Default"),
            ("/History", "Chromium", "(root)"),
        ] {
            assert_eq!(c(path), Some((browser.into(), profile.into())), "{path}");
        }
        for (path, browser, profile) in [
            ("/Users/a/Library/Application Support/Firefox/Profiles/k.default-release/places.sqlite", "Firefox", "k.default-release"),
            ("/home/a/.mozilla/firefox/k.default/places.sqlite", "Firefox", "k.default"),
            ("/data/data/org.mozilla.firefox/files/mozilla/k.default/places.sqlite", "Firefox (Android)", "k.default"),
            ("/places.sqlite", "Firefox", "(root)"),
        ] {
            assert_eq!(f(path), Some((browser.into(), profile.into())), "{path}");
        }
        assert_eq!(
            f("/Users/a/AppData/Roaming/Mozilla/Firefox/Profiles/x1.default-release/places.sqlite"),
            Some(("Firefox".into(), "x1.default-release".into()))
        );
        assert_eq!(f("/Users/a/Desktop/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default/places.sqlite").unwrap().0, "Tor Browser");
        assert_eq!(
            f("/Users/a/AppData/Roaming/Thunderbird/Profiles/x.default/places.sqlite"),
            None
        );
        // Firefox for iOS keeps the same schema in `places.db` of its app group.
        let ios = "/private/var/mobile/Containers/Shared/AppGroup/group.org.mozilla.ios.Firefox/profile.profile/places.db";
        assert_eq!(
            f(ios),
            Some(("Firefox (iOS)".into(), "profile.profile".into()))
        );
        assert_eq!(classify(ios), Some(Role::BrowserFirefox));
        assert_eq!(classify("/Users/a/places.db"), None);
        assert_eq!(
            classify("/Users/a/AppData/Local/Google/Chrome/User Data/Default/History"),
            Some(Role::BrowserChromium)
        );
        // Any file of this name is a candidate; its content decides.
        assert_eq!(
            classify("/Users/a/Documents/History"),
            Some(Role::BrowserChromium)
        );
    }

    const CHROMIUM: &str = "
        CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL);
        CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit INTEGER,transition INTEGER DEFAULT 0 NOT NULL,visit_duration INTEGER DEFAULT 0 NOT NULL);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,current_path LONGVARCHAR NOT NULL,target_path LONGVARCHAR NOT NULL,start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,total_bytes INTEGER NOT NULL,state INTEGER NOT NULL,end_time INTEGER NOT NULL,opened INTEGER NOT NULL,referrer VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,mime_type VARCHAR(255) NOT NULL);
        CREATE TABLE downloads_url_chains (id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index));
        INSERT INTO urls VALUES (1,'https://example.org/','Example',2,0,13348000000000000,0);
        INSERT INTO urls VALUES (2,'https://www.google.com/search?q=secret+plan%21&hl=fr','secret plan! - Google',1,0,13348000100000000,0);
        INSERT INTO urls VALUES (3,'https://files.example.net/report.pdf','',1,0,13348000200000000,0);
        INSERT INTO visits VALUES (1,1,13348000000000000,0,805306368,2500000);
        INSERT INTO visits VALUES (2,2,13348000100000000,1,570425345,0);
        INSERT INTO visits VALUES (3,3,13348000200000000,2,-1610612730,0);
        INSERT INTO downloads VALUES (1,'g','C:\\Users\\a\\Downloads\\report.pdf','C:\\Users\\a\\Downloads\\report.pdf',13348000200000000,1000,2000,1,13348000210000000,1,'https://example.org/','https://example.org/page','application/pdf');
        INSERT INTO downloads_url_chains VALUES (1,0,'https://files.example.net/redirect');
        INSERT INTO downloads_url_chains VALUES (1,1,'https://files.example.net/report.pdf');";
    const CHROMIUM_PATH: &str = "/Users/a/AppData/Local/Google/Chrome/User Data/Default/History";

    #[test]
    fn a_chromium_history_gives_visits_downloads_and_searches() {
        let r = rows(CHROMIUM_PATH, database(CHROMIUM, ""));
        let h = of(&r, "browsers.history");
        assert_eq!(h.len(), 3);
        assert_eq!(text(h[0], "web_browser"), Some("Chrome"));
        assert_eq!(text(h[0], "profile"), Some("Default"));
        assert_eq!(text(h[0], "url"), Some("https://example.org/"));
        assert_eq!(text(h[0], "title"), Some("Example"));
        assert_eq!(text(h[0], "visit_time"), Some("2023-12-25 17:46:40"));
        assert_eq!(text(h[0], "transition"), Some("link"));
        assert_eq!(h[0].data["visit_duration"], 2.5);
        // The second came from the first (`from_visit`); `typed` + qualifiers.
        assert_eq!(text(h[1], "from_url"), Some("https://example.org/"));
        assert_eq!(text(h[1], "transition"), Some("typed, from address bar"));
        assert_eq!(
            text(h[2], "transition"),
            Some("start page, server redirect")
        );
        assert_eq!(h[0].occurred.as_deref(), Some("2023-12-25 17:46:40"));

        let d = of(&r, "browsers.downloads");
        assert_eq!(d.len(), 1);
        assert_eq!(
            text(d[0], "file"),
            Some("C:\\Users\\a\\Downloads\\report.pdf")
        );
        assert_eq!(
            text(d[0], "url"),
            Some("https://files.example.net/report.pdf"),
            "the last of the chain"
        );
        assert_eq!(text(d[0], "state"), Some("complete"));
        assert_eq!(text(d[0], "opened"), Some("yes"));
        assert_eq!(d[0].data["total_bytes"], 2000);
        assert_eq!(text(d[0], "end_time"), Some("2023-12-25 17:50:10"));
        assert_eq!(d[0].title.as_deref(), Some("report.pdf"));

        let s = of(&r, "browsers.searches");
        assert_eq!(s.len(), 1);
        assert_eq!(text(s[0], "engine"), Some("Google"));
        assert_eq!(
            text(s[0], "term"),
            Some("secret plan!"),
            "`+` is a space, `%21` an exclamation mark"
        );
    }

    #[test]
    fn what_a_user_deleted_from_a_chromium_history_is_carved_and_marked() {
        // The real `visits` table of Chromium (a row is larger than the fixture's).
        let mut sql = String::from(CHROMIUM).replace(
            "CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit INTEGER,transition INTEGER DEFAULT 0 NOT NULL,visit_duration INTEGER DEFAULT 0 NOT NULL);",
            "CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit INTEGER,external_referrer_url TEXT,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL,incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL,opener_visit INTEGER,originator_cache_guid TEXT,originator_visit_id INTEGER,is_known_to_sync BOOLEAN DEFAULT FALSE NOT NULL);",
        ).replace("INSERT INTO visits VALUES (1,1,13348000000000000,0,805306368,2500000);","INSERT INTO visits VALUES (1,1,13348000000000000,0,NULL,805306368,0,2500000,0,0,NULL,0,0);")
        .replace("INSERT INTO visits VALUES (2,2,13348000100000000,1,570425345,0);","INSERT INTO visits VALUES (2,2,13348000100000000,1,NULL,570425345,0,0,0,0,NULL,0,0);")
        .replace("INSERT INTO visits VALUES (3,3,13348000200000000,2,-1610612730,0);","INSERT INTO visits VALUES (3,3,13348000200000000,2,NULL,-1610612730,0,0,0,0,NULL,0,0);");
        // Six hundred visits to pages, then the user removes some sites'.
        for i in 0..600 {
            sql.push_str(&format!(
                "INSERT INTO urls VALUES ({},'https://site{i}.example.org/some/long/path/{i}','Page number {i}',1,0,13349000000000000,0);",
                100 + i
            ));
            sql.push_str(&format!(
                "INSERT INTO visits VALUES ({},{},{},0,'https://ref{i}.example.org/from/page',805306368,0,{},0,0,'cache-guid-{i}',{i},0);",
                100 + i,
                100 + i,
                13_349_000_000_000_000u64 + i as u64 * 1_000_000,
                1_000_000 + i
            ));
        }
        let after = "DELETE FROM visits WHERE id % 3 = 0;";
        let r = rows(CHROMIUM_PATH, database(&sql, after));
        let h = of(&r, "browsers.history");
        let live = h.iter().filter(|r| !r.data.contains_key("deleted")).count();
        let gone: Vec<_> = h
            .iter()
            .filter(|r| r.data.contains_key("deleted"))
            .collect();
        // Of 600 visits and the 3 of the fixture, a third of the ids are gone.
        let deleted_ids = (100..700).filter(|i| i % 3 == 0).count();
        assert_eq!(
            live,
            2 + 600 - deleted_ids,
            "visit 3 of the fixture went too"
        );
        assert!(
            gone.len() * 10 >= deleted_ids * 8,
            "{} of {deleted_ids} carved",
            gone.len()
        );
        assert!(gone
            .iter()
            .all(|r| text(r, "url").unwrap().starts_with("https://")));
        // No row twice.
        let mut seen = HashSet::new();
        assert!(h.iter().all(|r| seen.insert((
            text(r, "url").unwrap().to_string(),
            text(r, "visit_time").map(String::from)
        ))));
    }

    const FIREFOX: &str = "
        CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0, last_visit_date INTEGER);
        CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER);
        CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL);
        CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0);
        INSERT INTO moz_places VALUES (1,'https://example.org/','Example',1,1700000000000000);
        INSERT INTO moz_places VALUES (2,'https://duckduckgo.com/?q=how+to+hide+files&t=h_','how to hide files at DuckDuckGo',1,1700000100000000);
        INSERT INTO moz_places VALUES (3,'https://files.example.net/tool.zip','',1,1700000200000000);
        INSERT INTO moz_historyvisits VALUES (1,0,1,1700000000000000,2,1);
        INSERT INTO moz_historyvisits VALUES (2,1,2,1700000100000000,1,1);
        INSERT INTO moz_historyvisits VALUES (3,2,3,1700000200000000,7,1);
        INSERT INTO moz_anno_attributes VALUES (1,'downloads/destinationFileURI');
        INSERT INTO moz_anno_attributes VALUES (2,'downloads/metaData');
        INSERT INTO moz_annos (place_id, anno_attribute_id, content, dateAdded) VALUES (3,1,'file:///C:/Users/a/Downloads/too%20l.zip',1700000210000000);
        INSERT INTO moz_annos (place_id, anno_attribute_id, content, dateAdded) VALUES (3,2,'{\"state\":1,\"deleted\":false,\"endTime\":1700000230000,\"fileSize\":4096}',1700000230000000);";
    const FIREFOX_PATH: &str =
        "/Users/a/AppData/Roaming/Mozilla/Firefox/Profiles/x1.default-release/places.sqlite";

    #[test]
    fn a_firefox_profile_gives_visits_downloads_and_searches() {
        let r = rows(FIREFOX_PATH, database(FIREFOX, ""));
        let h = of(&r, "browsers.history");
        assert_eq!(h.len(), 3);
        assert_eq!(text(h[0], "web_browser"), Some("Firefox"));
        assert_eq!(text(h[0], "profile"), Some("x1.default-release"));
        assert_eq!(text(h[0], "visit_time"), Some("2023-11-14 22:13:20"));
        assert_eq!(text(h[0], "transition"), Some("typed"));
        assert_eq!(text(h[1], "from_url"), Some("https://example.org/"));
        assert_eq!(text(h[2], "transition"), Some("download"));
        let d = of(&r, "browsers.downloads");
        assert_eq!(d.len(), 1);
        assert_eq!(
            text(d[0], "file"),
            Some("C:\\Users\\a\\Downloads\\too l.zip")
        );
        assert_eq!(
            text(d[0], "url"),
            Some("https://files.example.net/tool.zip")
        );
        assert_eq!(text(d[0], "start_time"), Some("2023-11-14 22:16:50"));
        assert_eq!(text(d[0], "end_time"), Some("2023-11-14 22:17:10"));
        assert_eq!(text(d[0], "state"), Some("complete"));
        assert_eq!(d[0].data["total_bytes"], 4096);
        let s = of(&r, "browsers.searches");
        assert_eq!(s.len(), 1);
        assert_eq!(text(s[0], "engine"), Some("DuckDuckGo"));
        assert_eq!(text(s[0], "term"), Some("how to hide files"));
    }

    /// Firefox for Android's places library writes milliseconds where the
    /// desktop writes microseconds: the same date either way (the year 1970
    /// was read from the phone's).
    #[test]
    fn firefox_for_android_dates_are_in_milliseconds() {
        let sql = "
            CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0, last_visit_date INTEGER);
            CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER);
            INSERT INTO moz_places VALUES (1,'https://example.org/','Example',1,1700000000000);
            INSERT INTO moz_historyvisits VALUES (1,0,1,1700000000000,2,1);";
        let r = rows(
            "/Dump/data/data/org.mozilla.firefox/files/places.sqlite",
            database(sql, ""),
        );
        let h = of(&r, "browsers.history");
        assert_eq!(h.len(), 1);
        assert_eq!(text(h[0], "visit_time"), Some("2023-11-14 22:13:20"));
        // The desktop's microseconds read as before.
        let r = rows(FIREFOX_PATH, database(FIREFOX, ""));
        assert_eq!(
            text(of(&r, "browsers.history")[0], "visit_time"),
            Some("2023-11-14 22:13:20")
        );
    }

    #[test]
    fn damaged_browser_databases_never_panic() {
        for (path, sql) in [(CHROMIUM_PATH, CHROMIUM), (FIREFOX_PATH, FIREFOX)] {
            let good = database(sql, "");
            for cut in (0..good.len()).step_by(97) {
                let _ = std::panic::catch_unwind(|| rows(path, good[..cut].to_vec()));
            }
            let mut bad = good.clone();
            for i in (0..bad.len()).step_by(61) {
                bad[i] = 0xFF;
                let _ = std::panic::catch_unwind(|| rows(path, bad.clone()));
            }
        }
    }
}

/// `FORENSICS_WEBCACHE=<WebCacheV01.dat>` (its `V01.log` beside it): the
/// containers of an Internet Explorer / Edge Legacy cache, their columns,
/// row counts and a sample address of each.
#[test]
#[ignore]
fn real_webcache_overview() {
    use crate::ese::{Database, Value};
    let Ok(file) = std::env::var("FORENSICS_WEBCACHE") else {
        return;
    };
    let dir = std::path::Path::new(&file).parent().unwrap().to_path_buf();
    let sibling = move |name: &str| -> Option<Arc<dyn DataSource>> {
        std::fs::read(dir.join(name)).ok().map(|b| {
            Arc::new(crate::datasource::memory::BytesSource::new(b)) as Arc<dyn DataSource>
        })
    };
    let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
        std::fs::read(&file).unwrap(),
    ));
    let db = Database::open_with_logs(src, &sibling).unwrap();
    let mut names = std::collections::HashMap::new();
    if let Some(t) = db.table("Containers") {
        let (id, name) = (t.column("ContainerId"), t.column("Name"));
        let _ = db.scan(t, &mut |row| {
            let g = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
            if let (Some(Value::Int(i)), Some(Value::Text(n))) = (g(id), g(name)) {
                names.insert(*i, n.clone());
            }
            true
        });
    }
    for t in db.tables() {
        let Some(n) = t
            .name
            .strip_prefix("Container_")
            .and_then(|n| n.parse::<i64>().ok())
        else {
            continue;
        };
        let url = t.column("Url");
        let mut count = 0usize;
        let mut sample = None;
        let _ = db.scan(t, &mut |row| {
            count += 1;
            if sample.is_none() {
                sample = url
                    .and_then(|i| row.get(i))
                    .and_then(Option::as_ref)
                    .map(|v| format!("{v:?}"));
            }
            true
        });
        println!(
            "{n:>4} {:<28} {count:>6} rows  {}",
            names.get(&n).cloned().unwrap_or_default(),
            sample
                .unwrap_or_default()
                .chars()
                .take(110)
                .collect::<String>()
        );
    }
    if let Some(t) = db
        .tables()
        .iter()
        .find(|t| t.name.starts_with("Container_"))
    {
        println!(
            "columns: {:?}",
            t.columns
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>()
        );
    }
}

/// `FORENSICS_WEBCACHE=<WebCacheV01.dat>`: the history rows of its caches, with
/// their four times, as stored.
#[test]
#[ignore]
fn real_webcache_history_times() {
    use crate::ese::{Database, Value};
    let Ok(file) = std::env::var("FORENSICS_WEBCACHE") else {
        return;
    };
    let dir = std::path::Path::new(&file).parent().unwrap().to_path_buf();
    let sibling = move |name: &str| -> Option<Arc<dyn DataSource>> {
        std::fs::read(dir.join(name)).ok().map(|b| {
            Arc::new(crate::datasource::memory::BytesSource::new(b)) as Arc<dyn DataSource>
        })
    };
    let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
        std::fs::read(&file).unwrap(),
    ));
    let db = Database::open_with_logs(src, &sibling).unwrap();
    for t in db.tables() {
        if !t.name.starts_with("Container_") {
            continue;
        }
        let url = t.column("Url");
        let times = [
            "CreationTime",
            "ModifiedTime",
            "AccessedTime",
            "SyncTime",
            "ExpiryTime",
        ]
        .map(|n| t.column(n));
        let count = t.column("AccessCount");
        let mut shown = 0;
        let _ = db.scan(t, &mut |row| {
            let g = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
            let Some(Value::Text(u)) = g(url) else {
                return true;
            };
            if !(u.starts_with("Visited:") || u.starts_with(":20")) || shown >= 2 {
                return true;
            }
            shown += 1;
            let ft = |v: Option<&Value>| {
                v.and_then(Value::as_int)
                    .and_then(|t| u64::try_from(t).ok())
                    .and_then(crate::filesystem::archive::filetime_utc)
                    .unwrap_or_default()
            };
            println!(
                "{} | created {} modified {} accessed {} sync {} expiry {} | count {:?}",
                u.chars().take(70).collect::<String>(),
                ft(g(times[0])),
                ft(g(times[1])),
                ft(g(times[2])),
                ft(g(times[3])),
                ft(g(times[4])),
                g(count).and_then(Value::as_int)
            );
            true
        });
    }
}

mod webcache_history {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{classify, read_parts, EventFilter, Input, Role};
    use crate::case::windows_artifacts::NewArtifact;
    use crate::datasource::memory::BytesSource;
    use crate::ese::fixture::{tagged_database, Cell, FixtureTable};

    fn ticks(unix: i64) -> i64 {
        (unix + 11_644_473_600) * 10_000_000
    }

    /// Container columns: the id, the counter, the times, the address.
    fn container(
        name: &'static str,
        rows: Vec<(i64, i64, i64, &'static str)>,
    ) -> FixtureTable<'static> {
        FixtureTable {
            name,
            columns: &[
                (256, 4, "EntryId"),
                (257, 4, "AccessCount"),
                (258, 15, "ModifiedTime"),
                (259, 15, "AccessedTime"),
                (260, 12, "Url"),
            ],
            rows: rows
                .into_iter()
                .enumerate()
                .map(|(i, (modified, accessed, count, url))| {
                    vec![
                        (256, Cell::Int(i as i32 + 1)),
                        (257, Cell::Int(count as i32)),
                        (258, Cell::Time(ticks(modified))),
                        (259, Cell::Time(ticks(accessed))),
                        (260, Cell::Text(url)),
                    ]
                })
                .collect(),
        }
    }

    fn database() -> Vec<u8> {
        let containers = FixtureTable {
            name: "Containers",
            columns: &[(256, 4, "ContainerId"), (257, 12, "Name")],
            rows: vec![
                vec![(256, Cell::Int(1)), (257, Cell::Text("History"))],
                vec![
                    (256, Cell::Int(2)),
                    (257, Cell::Text("MSHist012018040220180409")),
                ],
                vec![(256, Cell::Int(3)), (257, Cell::Text("Content"))],
            ],
        };
        // 2018-04-02 12:00:00 UTC is 1522670400.
        let base = 1_522_670_400i64;
        tagged_database(&[
            containers,
            container(
                "Container_1",
                vec![
                    (base, base + 60, 3, "Visited: zoe@https://example.org/page"),
                    (base, base + 120, 1, "Visited: zoe@file:///D:/disque.vhd"),
                    // An application, not a page of a site.
                    (
                        base,
                        base + 180,
                        1,
                        "Visited: zoe@ms-settings:network-proxy",
                    ),
                ],
            ),
            container(
                "Container_2",
                vec![
                    // Local time (UTC+2): the visit is at 14:05 on the clock, the cache was updated at 12:30 UTC.
                    (
                        base + 2 * 3600 + 300,
                        base + 1800,
                        2,
                        ":2018040220180409: zoe@https://www.google.com/search?q=hello+world",
                    ),
                    (base, base, 1, ":2018040220180409: zoe@:Host: Ce PC"),
                ],
            ),
            container(
                "Container_3",
                vec![(base, base, 1, "https://cdn.example.org/lib.js")],
            ),
        ])
    }

    const PATH: &str = "/Users/zoe/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat";

    fn run(wanted: &[&str]) -> Vec<NewArtifact> {
        let input = Input {
            path: PATH,
            source: Arc::new(BytesSource::new(database())),
            sibling: &|_| None,
        };
        let wanted: HashSet<&str> = wanted.iter().copied().collect();
        let mut all = Vec::new();
        let rest = read_parts(
            Role::WebCache,
            &input,
            &wanted,
            &EventFilter::default(),
            &mut |p| all.extend(p),
        )
        .unwrap();
        all.extend(rest);
        all
    }

    fn text<'a>(r: &'a NewArtifact, k: &str) -> Option<&'a str> {
        r.data.get(k).and_then(|v| v.as_str())
    }

    #[test]
    fn the_cache_of_internet_explorer_gives_pages_files_and_searches() {
        assert_eq!(classify(PATH), Some(Role::WebCache));
        let r = run(&["browsers.history", "browsers.searches"]);
        let h: Vec<&NewArtifact> = r.iter().filter(|r| r.kind == "browsers.history").collect();
        assert_eq!(
            h.len(),
            4,
            "the `:Host:` heading and the content cache are no visits"
        );
        let page = h
            .iter()
            .find(|r| text(r, "url") == Some("https://example.org/page"))
            .unwrap();
        assert_eq!(text(page, "web_browser"), Some("Internet Explorer / Edge"));
        assert_eq!(text(page, "profile"), Some("zoe"));
        assert_eq!(text(page, "container"), Some("History"));
        assert_eq!(page.data["visits"], 3);
        assert_eq!(
            text(page, "visit_time"),
            Some("2018-04-02 12:01:00"),
            "the page's last access, UTC"
        );
        // A local file or drive the user opened.
        assert!(h
            .iter()
            .any(|r| text(r, "url") == Some("file:///D:/disque.vhd")));
        // The weekly cache: the visit's time is the modification, in local time.
        let weekly = h
            .iter()
            .find(|r| text(r, "container") == Some("MSHist012018040220180409 20180402..20180409"))
            .unwrap();
        assert_eq!(
            text(weekly, "visit_time_local"),
            Some("2018-04-02 14:05:00")
        );
        assert!(!weekly.data.contains_key("visit_time"));
        assert_eq!(weekly.occurred.as_deref(), Some("2018-04-02 14:05:00"));
        let s: Vec<&NewArtifact> = r.iter().filter(|r| r.kind == "browsers.searches").collect();
        assert_eq!(s.len(), 1);
        assert_eq!(text(s[0], "term"), Some("hello world"));
        assert_eq!(text(s[0], "visit_time_local"), Some("2018-04-02 14:05:00"));
        // Only what was asked for.
        assert!(run(&["browsers.searches"])
            .iter()
            .all(|r| r.kind == "browsers.searches"));
    }
}

mod browser_data {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::browsers::{identify_data, Data, Engine};
    use crate::artifacts::{classify, read_parts, EventFilter, Input, Role};
    use crate::case::windows_artifacts::NewArtifact;
    use crate::datasource::memory::BytesSource;
    use crate::datasource::DataSource;

    fn text<'a>(r: &'a NewArtifact, k: &str) -> Option<&'a str> {
        r.data.get(k).and_then(|v| v.as_str())
    }

    fn database(sql: &str) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        std::fs::read(path).unwrap()
    }

    fn rows_with(
        path: &str,
        bytes: Vec<u8>,
        sibling: &dyn Fn(&str) -> Option<Arc<dyn DataSource>>,
    ) -> Vec<NewArtifact> {
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling,
        };
        let role = classify(path).expect("a browser file");
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        let mut all = Vec::new();
        let rest = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |p| {
            all.extend(p)
        })
        .unwrap();
        all.extend(rest);
        all
    }

    fn rows(path: &str, bytes: Vec<u8>) -> Vec<NewArtifact> {
        rows_with(path, bytes, &|_| None)
    }

    const CHROME: &str = "/Users/a/AppData/Local/Google/Chrome/User Data/Default";
    const FIREFOX: &str = "/Users/a/AppData/Roaming/Mozilla/Firefox/Profiles/x.default-release";

    #[test]
    fn a_profiles_data_files_are_recognised() {
        let id = identify_data;
        assert_eq!(
            id(&format!("{CHROME}/Network/Cookies")),
            Some((
                Data::Cookies,
                Engine::Chromium,
                "Chrome".into(),
                "Default".into()
            ))
        );
        assert_eq!(
            id(&format!("{CHROME}/Cookies")).map(|t| t.0),
            Some(Data::Cookies)
        );
        assert_eq!(
            id(&format!("{CHROME}/Login Data")).map(|t| t.0),
            Some(Data::Logins)
        );
        assert_eq!(
            id(&format!("{CHROME}/Web Data")).map(|t| t.0),
            Some(Data::Forms)
        );
        assert_eq!(
            id(&format!("{CHROME}/Bookmarks")).map(|t| t.0),
            Some(Data::Bookmarks)
        );
        assert_eq!(
            id(&format!("{CHROME}/Extensions/abcdefgh/1.0_0/manifest.json")).map(|t| t.0),
            Some(Data::Extensions)
        );
        // Another `manifest.json`, or a file of the same name outside a profile.
        assert_eq!(id("/Program Files/App/manifest.json"), None);
        // Anywhere, for the content to say: a file called `Cookies` is a candidate...
        assert_eq!(
            id("/Users/a/Documents/Cookies").map(|t| t.0),
            Some(Data::Cookies)
        );
        // ...which gives nothing when it is not a browser's database.
        assert!(rows("/Users/a/Documents/Cookies", b"just a text".to_vec()).is_empty());
        assert!(rows(
            "/Users/a/History",
            b"SQLite format 3\0 but no tables".to_vec()
        )
        .is_empty());
        assert_eq!(
            id(&format!("{FIREFOX}/cookies.sqlite")).map(|t| t.1),
            Some(Engine::Firefox)
        );
        assert_eq!(
            id("/Users/a/AppData/Roaming/Thunderbird/Profiles/x.default/cookies.sqlite"),
            None
        );
        assert_eq!(
            classify(&format!("{CHROME}/Login Data")),
            Some(Role::BrowserData(Data::Logins))
        );
    }

    #[test]
    fn cookies_are_listed_without_ever_reading_an_encrypted_value() {
        let sql = "CREATE TABLE cookies(creation_utc INTEGER NOT NULL,host_key TEXT NOT NULL,name TEXT NOT NULL,value TEXT NOT NULL,encrypted_value BLOB NOT NULL,path TEXT NOT NULL,expires_utc INTEGER NOT NULL,is_secure INTEGER NOT NULL,is_httponly INTEGER NOT NULL,last_access_utc INTEGER NOT NULL,has_expires INTEGER NOT NULL);
            INSERT INTO cookies VALUES (13344473600000000,'.example.org','sid','',X'763130AABBCC','/',13344473700000000,1,1,13344473650000000,1);
            INSERT INTO cookies VALUES (13344473600000000,'.example.org','theme','dark',X'','/',0,0,0,13344473650000000,0);";
        let r = rows(&format!("{CHROME}/Network/Cookies"), database(sql));
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "host"), Some(".example.org"));
        assert_eq!(text(&r[0], "protected"), Some("encrypted"));
        assert!(
            !r[0].data.contains_key("value"),
            "an encrypted value is not read"
        );
        assert_eq!(text(&r[0], "secure"), Some("yes"));
        assert_eq!(text(&r[0], "date_created"), Some("2023-11-14 22:13:20"));
        assert_eq!(text(&r[0], "date_expires"), Some("2023-11-14 22:15:00"));
        assert_eq!(text(&r[1], "value"), Some("dark"));
        assert!(
            !r[1].data.contains_key("date_expires"),
            "a session cookie does not expire on a date"
        );

        let ff = "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER);
            INSERT INTO moz_cookies VALUES (1,'uid','abc','.example.org','/',1700000100,1700000050000000,1700000000000000,0,1);";
        let r = rows(&format!("{FIREFOX}/cookies.sqlite"), database(ff));
        assert_eq!(text(&r[0], "value"), Some("abc"));
        assert_eq!(text(&r[0], "date_expires"), Some("2023-11-14 22:15:00"));
        assert_eq!(text(&r[0], "date_last_used"), Some("2023-11-14 22:14:10"));
    }

    fn key4(m: &crate::mail::nss::KeyMaterial) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key4.db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE metaData (id PRIMARY KEY, item1, item2);
             CREATE TABLE nssPrivate (a11, a102);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO metaData VALUES ('password', ?1, ?2)",
            rusqlite::params![m.global_salt, m.check],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO nssPrivate VALUES (?1, NULL)",
            rusqlite::params![m.wrapped_key],
        )
        .unwrap();
        drop(conn);
        std::fs::read(path).unwrap()
    }

    #[test]
    fn firefox_logins_are_decrypted_with_the_profiles_key() {
        let _passwords = crate::crypto::document_passwords::test_guard();
        use crate::mail::nss::tests::{login_field, material, pbes2};
        let key = [0x42u8; 24];
        let json = format!(
            r#"{{"logins":[{{"hostname":"https://mail.example","encryptedUsername":"{}","encryptedPassword":"{}","timesUsed":4}}]}}"#,
            login_field(&key, "jean@example.org"),
            login_field(&key, "p@ss wörd"),
        );
        let path = format!("{FIREFOX}/logins.json");
        let with = |m: &crate::mail::nss::KeyMaterial| {
            let store: Arc<dyn DataSource> = Arc::new(BytesSource::new(key4(m)));
            rows_with(&path, json.clone().into_bytes(), &move |n| {
                (n == "key4.db").then(|| store.clone())
            })
        };
        // The empty master password, which most profiles have.
        let r = with(&material(pbes2, "", &key));
        assert_eq!(text(&r[0], "username"), Some("jean@example.org"));
        assert_eq!(text(&r[0], "password"), Some("p@ss wörd"));
        // A master password nobody told us: left encrypted.
        let locked = material(pbes2, "s3cret-master", &key);
        let r = with(&locked);
        assert_eq!(text(&r[0], "username"), Some("(encrypted)"));
        assert_eq!(text(&r[0], "password"), Some("(encrypted)"));
        // ...until the case's secrets have it.
        crate::crypto::document_passwords::set(vec!["s3cret-master".into()]);
        let r = with(&locked);
        crate::crypto::document_passwords::set(Vec::new());
        assert_eq!(text(&r[0], "password"), Some("p@ss wörd"));
    }

    #[test]
    fn form_entries_logins_and_the_sites_never_saved_are_listed_without_secrets() {
        let forms = "CREATE TABLE autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER DEFAULT 0, date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1, PRIMARY KEY (name, value));
            INSERT INTO autofill VALUES ('email','a@example.org','a@example.org',1700000000,1700000100,3);";
        let r = rows(&format!("{CHROME}/Web Data"), database(forms));
        assert_eq!(text(&r[0], "field"), Some("email"));
        assert_eq!(text(&r[0], "value"), Some("a@example.org"));
        assert_eq!(r[0].data["times_used"], 3);
        assert_eq!(text(&r[0], "date_last_used"), Some("2023-11-14 22:15:00"));

        let logins = "CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_value VARCHAR, password_value BLOB, signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL, times_used INTEGER, date_last_used INTEGER NOT NULL DEFAULT 0, date_password_modified INTEGER NOT NULL DEFAULT 0);
            INSERT INTO logins VALUES ('https://bank.example/','https://bank.example/login','alice',X'763130DEADBEEF','https://bank.example/',13344473600000000,0,5,13344473650000000,13344473620000000);
            INSERT INTO logins VALUES ('https://never.example/','','',X'','https://never.example/',13344473600000000,1,0,0,0);";
        let r = rows(&format!("{CHROME}/Login Data"), database(logins));
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "site"), Some("https://bank.example/"));
        assert_eq!(text(&r[0], "username"), Some("alice"));
        assert_eq!(r[0].data["times_used"], 5);
        assert_eq!(
            text(&r[0], "date_password_changed"),
            Some("2023-11-14 22:13:40")
        );
        assert_eq!(text(&r[1], "blocked"), Some("never save for this site"));
        // No secret, in any column.
        let all = format!("{:?}", r.iter().map(|r| &r.data).collect::<Vec<_>>());
        assert!(!all.contains("DEADBEEF") && !all.contains("password_value"));

        let json = br#"{"logins":[{"hostname":"https://mail.example","formSubmitURL":"https://mail.example","encryptedUsername":"MDoEEPgA","encryptedPassword":"MDIEEPgA","timeCreated":1700000000000,"timeLastUsed":1700000100000,"timePasswordChanged":1700000050000,"timesUsed":4}],"disabledHosts":["https://nosave.example"]}"#;
        let r = rows(&format!("{FIREFOX}/logins.json"), json.to_vec());
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "site"), Some("https://mail.example"));
        assert_eq!(text(&r[0], "username"), Some("(encrypted)"));
        assert_eq!(r[0].data["times_used"], 4);
        assert_eq!(text(&r[0], "date_last_used"), Some("2023-11-14 22:15:00"));
        assert_eq!(text(&r[1], "blocked"), Some("never save for this site"));
        let all = format!("{:?}", r.iter().map(|r| &r.data).collect::<Vec<_>>());
        assert!(
            !all.contains("MDoEEPgA")
                && !all.contains("MDIEEPgA")
                && !all.contains("encryptedPassword")
        );
    }

    #[test]
    fn bookmarks_come_with_their_folders_and_firefox_tags_are_not_bookmarks() {
        let json = br#"{"roots":{"bookmark_bar":{"type":"folder","name":"Bar","children":[{"type":"url","name":"Site","url":"https://example.org/","date_added":"13344473600000000"},{"type":"folder","name":"Work","children":[{"type":"url","name":"Deep","url":"https://deep.example/","date_added":"13344473700000000","date_last_used":"13344473800000000"}]}]},"other":{"type":"folder","name":"Other","children":[]},"sync_transaction_version":"1"},"version":1}"#;
        let r = rows(&format!("{CHROME}/Bookmarks"), json.to_vec());
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "folder"), Some("Bar"));
        assert_eq!(text(&r[1], "folder"), Some("Bar/Work"));
        assert_eq!(text(&r[1], "date_last_used"), Some("2023-11-14 22:16:40"));
        assert_eq!(text(&r[0], "date_created"), Some("2023-11-14 22:13:20"));

        let ff = "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0, last_visit_date INTEGER);
            CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER, position INTEGER, title LONGVARCHAR, dateAdded INTEGER, lastModified INTEGER);
            INSERT INTO moz_places VALUES (1,'https://example.org/','Example',0,0);
            INSERT INTO moz_bookmarks VALUES (1,2,NULL,0,0,'',0,0);
            INSERT INTO moz_bookmarks VALUES (2,2,NULL,1,0,'menu',0,0);
            INSERT INTO moz_bookmarks VALUES (4,2,NULL,1,0,'tags',0,0);
            INSERT INTO moz_bookmarks VALUES (7,2,NULL,2,0,'Projects',0,0);
            INSERT INTO moz_bookmarks VALUES (8,1,1,7,0,'My site',1700000000000000,1700000100000000);
            INSERT INTO moz_bookmarks VALUES (9,2,NULL,4,0,'secret tag',0,0);
            INSERT INTO moz_bookmarks VALUES (10,1,1,9,0,NULL,1700000000000000,1700000000000000);";
        let r = rows(&format!("{FIREFOX}/places.sqlite"), database(ff));
        let b: Vec<&NewArtifact> = r
            .iter()
            .filter(|r| r.kind == "browsers.bookmarks")
            .collect();
        assert_eq!(
            b.len(),
            1,
            "the entry under a tag is the tag, not a bookmark"
        );
        assert_eq!(text(b[0], "title"), Some("My site"));
        assert_eq!(text(b[0], "folder"), Some("menu/Projects"));
        assert_eq!(text(b[0], "date_modified"), Some("2023-11-14 22:15:00"));
    }

    #[test]
    fn extensions_get_their_localised_name_and_firefox_builtin_ones_are_left_out() {
        let manifest = br#"{"name":"__MSG_extName__","version":"1.2.3","default_locale":"fr","description":"__MSG_extDesc__","permissions":["storage","tabs"],"host_permissions":["https://*/*"],"update_url":"https://clients2.google.com/service/update2/crx"}"#;
        let messages =
            br#"{"extNAME":{"message":"Mon extension"},"extDesc":{"message":"Fait des choses"}}"#
                .to_vec();
        let sibling = move |name: &str| -> Option<Arc<dyn DataSource>> {
            (name == "_locales/fr/messages.json")
                .then(|| Arc::new(BytesSource::new(messages.clone())) as Arc<dyn DataSource>)
        };
        let r = rows_with(
            &format!("{CHROME}/Extensions/abcdefghijklmnop/1.2.3_0/manifest.json"),
            manifest.to_vec(),
            &sibling,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(
            text(&r[0], "name"),
            Some("Mon extension"),
            "keys of messages.json ignore case"
        );
        assert_eq!(text(&r[0], "description"), Some("Fait des choses"));
        assert_eq!(text(&r[0], "extension_id"), Some("abcdefghijklmnop"));
        assert_eq!(
            text(&r[0], "permissions"),
            Some("storage, tabs, https://*/*")
        );

        let json = br#"{"schemaVersion":35,"addons":[
            {"id":"user@example","type":"extension","version":"2.0","active":true,"userDisabled":false,"installDate":1700000000000,"updateDate":1700000100000,"location":"app-profile","sourceURI":"https://addons.mozilla.org/x.xpi","defaultLocale":{"name":"Cool Tool","description":"Does it"},"userPermissions":{"permissions":["tabs"],"origins":["<all_urls>"]}},
            {"id":"lang@mozilla","type":"locale","version":"1","active":true,"location":"app-builtin"},
            {"id":"off@example","type":"extension","version":"1","active":false,"userDisabled":true,"location":"app-profile","defaultLocale":{"name":"Off"}}]}"#;
        let r = rows(&format!("{FIREFOX}/extensions.json"), json.to_vec());
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "name"), Some("Cool Tool"));
        assert_eq!(text(&r[0], "enabled"), Some("yes"));
        assert_eq!(text(&r[0], "permissions"), Some("tabs, <all_urls>"));
        assert_eq!(text(&r[0], "date_created"), Some("2023-11-14 22:13:20"));
        assert_eq!(text(&r[1], "enabled"), Some("disabled by the user"));
    }

    #[test]
    fn damaged_data_files_never_panic() {
        let json = br#"{"roots":{"bookmark_bar":{"type":"folder","name":"Bar","children":[{"type":"url","name":"S","url":"https://x/","date_added":"1"}]}}}"#.to_vec();
        let db = database("CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER); INSERT INTO moz_cookies VALUES (1,'a','b','h','/',1,2,3,0,0);");
        for (path, good) in [
            (format!("{CHROME}/Bookmarks"), json),
            (format!("{FIREFOX}/cookies.sqlite"), db),
            (
                format!("{FIREFOX}/logins.json"),
                br#"{"logins":[{"hostname":"h","timesUsed":1}],"disabledHosts":["x"]}"#.to_vec(),
            ),
            (
                format!("{FIREFOX}/extensions.json"),
                br#"{"addons":[{"id":"a","location":"app-profile"}]}"#.to_vec(),
            ),
        ] {
            for cut in 0..good.len() {
                let _ = std::panic::catch_unwind(|| rows(&path, good[..cut].to_vec()));
            }
            let mut bad = good.clone();
            for i in (0..bad.len()).step_by(7) {
                bad[i] = 0xFF;
                let _ = std::panic::catch_unwind(|| rows(&path, bad.clone()));
            }
        }
    }
}

mod browser_sessions {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::browsers::{identify_data, Data, Engine};
    use crate::artifacts::{classify, read_parts, EventFilter, Input, Role};
    use crate::case::windows_artifacts::NewArtifact;
    use crate::datasource::memory::BytesSource;

    const CHROME: &str = "/Users/a/AppData/Local/Google/Chrome/User Data/Default";
    const FIREFOX: &str = "/Users/a/AppData/Roaming/Mozilla/Firefox/Profiles/x.default-release";

    fn rows(path: &str, bytes: Vec<u8>) -> Vec<NewArtifact> {
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &|_| None,
        };
        let role = classify(path).expect("a session file");
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        let mut all = Vec::new();
        let rest = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |p| {
            all.extend(p)
        })
        .unwrap();
        all.extend(rest);
        all
    }

    fn text<'a>(r: &'a NewArtifact, k: &str) -> Option<&'a str> {
        r.data.get(k).and_then(|v| v.as_str())
    }

    fn pad(v: &mut Vec<u8>) {
        while !v.len().is_multiple_of(4) {
            v.push(0);
        }
    }

    fn command(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.extend((payload.len() as u16 + 1).to_le_bytes());
        out.push(id);
        out.extend(payload);
    }

    fn navigation(tab: i32, index: i32, url: &str, title: &str, windows_us: i64) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend(tab.to_le_bytes());
        p.extend(index.to_le_bytes());
        p.extend((url.len() as i32).to_le_bytes());
        p.extend(url.as_bytes());
        pad(&mut p);
        let units: Vec<u16> = title.encode_utf16().collect();
        p.extend((units.len() as i32).to_le_bytes());
        for u in units {
            p.extend(u.to_le_bytes());
        }
        pad(&mut p);
        p.extend(0i32.to_le_bytes()); // page state
        p.extend(1i32.to_le_bytes()); // transition: typed
        p.extend(0i32.to_le_bytes()); // type mask
        p.extend(0i32.to_le_bytes()); // referrer
        p.extend(0i32.to_le_bytes()); // policy
        p.extend(0i32.to_le_bytes()); // original url
        p.extend(0i32.to_le_bytes()); // user agent override
        p.extend(windows_us.to_le_bytes());
        let mut out = (p.len() as u32).to_le_bytes().to_vec();
        out.extend(p);
        out
    }

    fn snss() -> Vec<u8> {
        // 2024-03-05 10:20:30 UTC in microseconds since 1601.
        let t = (1_709_634_030i64 + 11_644_473_600) * 1_000_000;
        let mut f = b"SNSS".to_vec();
        f.extend(3i32.to_le_bytes());
        let mut tab_window = Vec::new();
        tab_window.extend(7i32.to_le_bytes());
        tab_window.extend(42i32.to_le_bytes());
        command(&mut f, 0, &tab_window);
        command(
            &mut f,
            6,
            &navigation(42, 0, "https://example.org/a", "Page A", t),
        );
        command(
            &mut f,
            6,
            &navigation(42, 1, "https://example.org/b", "Éé B", t + 5_000_000),
        );
        let mut selected = Vec::new();
        selected.extend(42i32.to_le_bytes());
        selected.extend(1i32.to_le_bytes());
        command(&mut f, 7, &selected);
        // A second tab, closed.
        let mut other = Vec::new();
        other.extend(7i32.to_le_bytes());
        other.extend(43i32.to_le_bytes());
        command(&mut f, 0, &other);
        command(
            &mut f,
            6,
            &navigation(43, 0, "https://closed.example/", "", t),
        );
        let mut closed = Vec::new();
        closed.extend(43i32.to_le_bytes());
        closed.extend(0i32.to_le_bytes());
        closed.extend((t + 9_000_000).to_le_bytes());
        command(&mut f, 16, &closed);
        f
    }

    const IOS_PROFILE: &str =
        "/private/var/mobile/Containers/Shared/AppGroup/group.org.mozilla.ios.Firefox/profile.profile";

    #[test]
    fn firefox_for_ios_gives_the_tabs_of_a_window_and_the_history_of_each_tab() {
        let window = format!("{IOS_PROFILE}/window-data/window-AB12");
        let json = br#"{"id":"AB12","activeTabId":"T2","tabData":[
            {"id":"T1","title":"Recherche","siteUrl":"https://www.google.com/search?q=a","isPrivate":false,
             "createdAtTime":680000000.8,"lastUsedTime":750000000.5},
            {"id":"T2","title":"","siteUrl":"https://example.org/","isPrivate":true,
             "createdAtTime":680000001.0,"lastUsedTime":750000004.0},
            {"id":"T3","title":"","siteUrl":""}]}"#;
        let r = rows(&window, json.to_vec());
        // A tab with neither address nor title is nothing.
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "web_browser"), Some("Firefox (iOS)"));
        assert_eq!(text(&r[0], "profile"), Some("profile.profile"));
        assert_eq!(
            text(&r[0], "url"),
            Some("https://www.google.com/search?q=a")
        );
        assert_eq!(r[0].occurred.as_deref(), Some("2024-10-07 13:20:00"));
        assert_eq!(text(&r[0], "created"), Some("2022-07-20 08:53:20"));
        assert_eq!(text(&r[0], "session_current"), None);
        assert_eq!(text(&r[1], "session_current"), Some("yes"));
        assert_eq!(text(&r[1], "transition"), Some("private tab"));
        assert_eq!(
            r[0].origin_locator.as_deref(),
            Some("window-data/window-AB12 tab T1")
        );
        // The backup copy of the window is read the same way.
        let backup = format!("{IOS_PROFILE}/window-data-backup/window-AB12");
        assert_eq!(rows(&backup, json.to_vec()).len(), 2);

        // A tab's navigation history: four bytes, then WebKit's property list.
        use plist::{Dictionary, Value};
        let entry = |url: &str, title: &str| {
            let mut e = Dictionary::new();
            e.insert("SessionHistoryEntryURL".into(), Value::String(url.into()));
            e.insert(
                "SessionHistoryEntryTitle".into(),
                Value::String(title.into()),
            );
            Value::Dictionary(e)
        };
        let mut history = Dictionary::new();
        history.insert(
            "SessionHistoryEntries".into(),
            Value::Array(vec![
                entry("internal://local/about/home", ""),
                entry("https://bakery.example/", "Les gâteaux"),
            ]),
        );
        history.insert(
            "SessionHistoryCurrentIndex".into(),
            Value::String("1".into()),
        );
        let mut state = Dictionary::new();
        state.insert("SessionHistory".into(), Value::Dictionary(history));
        let mut bytes = vec![0, 0, 0, 2];
        Value::Dictionary(state)
            .to_writer_binary(&mut bytes)
            .unwrap();
        let tab = format!("{IOS_PROFILE}/tab-session-data/tab-T1");
        let r = rows(&tab, bytes);
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[1], "title"), Some("Les gâteaux"));
        assert_eq!(text(&r[1], "session_current"), Some("yes"));
        assert_eq!(text(&r[0], "session_current"), None);
        assert_eq!(r[1].data["session_position"], 2);
        assert_eq!(text(&r[1], "profile"), Some("profile.profile"));
        // Damaged: nothing, no panic.
        assert!(rows(&tab, vec![0, 0, 0, 2, 1, 2, 3]).is_empty());
        assert!(rows(&window, b"{\"tabData\":".to_vec()).is_empty());
    }

    /// `FORENSICS_FFIOS_DIR=<folder with a `window-…` file and `tab-…` files of Firefox for
    /// iOS's profile.profile>`: the rows read from each.
    #[test]
    #[ignore]
    fn real_firefox_for_ios_sessions() {
        let Ok(dir) = std::env::var("FORENSICS_FFIOS_DIR") else {
            return;
        };
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let folder = if name.starts_with("window-") {
                "window-data"
            } else if name.starts_with("tab-") {
                "tab-session-data"
            } else {
                continue;
            };
            let r = rows(
                &format!("{IOS_PROFILE}/{folder}/{name}"),
                std::fs::read(e.path()).unwrap(),
            );
            println!("{name}: {} rows", r.len());
            for row in r.iter().take(3) {
                println!(
                    "   {:?} {:?} {:?}",
                    row.occurred,
                    row.title,
                    row.data.get("url")
                );
            }
        }
    }

    #[test]
    fn firefox_for_ios_logins_open_with_the_key_of_the_backups_keychain() {
        use aes_gcm::aead::{Aead, Payload};
        use aes_gcm::{Aes256Gcm, KeyInit};
        use base64::Engine;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let key = [7u8; 32];
        let header = b64.encode(br#"{"alg":"dir","enc":"A256GCM"}"#);
        let seal = |plain: &str| {
            let iv = [3u8; 12];
            let sealed = Aes256Gcm::new_from_slice(&key)
                .unwrap()
                .encrypt(
                    (&iv).into(),
                    Payload {
                        msg: plain.as_bytes(),
                        aad: header.as_bytes(),
                    },
                )
                .unwrap();
            let (ct, tag) = sealed.split_at(sealed.len() - 16);
            format!(
                "{header}..{}.{}.{}",
                b64.encode(iv),
                b64.encode(ct),
                b64.encode(tag)
            )
        };
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("loginsPerField.db");
        let con = rusqlite::Connection::open(&file).unwrap();
        con.execute_batch(
            "CREATE TABLE loginsM (id INTEGER PRIMARY KEY, origin TEXT, httpRealm TEXT, formActionOrigin TEXT,
               usernameField TEXT, passwordField TEXT, timesUsed INTEGER, timeCreated INTEGER, timeLastUsed INTEGER,
               timePasswordChanged INTEGER, secFields TEXT, guid TEXT);",
        )
        .unwrap();
        for (origin, sec) in [
            ("https://a.example", seal(r#"{"u":"ada","p":"s3cret"}"#)),
            ("https://b.example", "x.y.z".to_string()),
        ] {
            con.execute(
                "INSERT INTO loginsM (origin, formActionOrigin, timesUsed, timeCreated, timeLastUsed, timePasswordChanged, secFields)
                 VALUES (?1, ?1, 4, 1360000000000, 1650000000000, 1360000000000, ?2)",
                rusqlite::params![origin, sec],
            )
            .unwrap();
        }
        drop(con);
        let path = format!("{IOS_PROFILE}/loginsPerField.db");
        let keychain = |with_key: bool| {
            let items = if with_key {
                serde_json::json!([{
                    "table": "genp", "acct": "appservices.key.logins.perfield",
                    "agrp": "43AQ936H96.org.mozilla.ios.Firefox",
                    "v_Data": format!("{{\"kty\":\"oct\",\"k\":\"{}\"}}", b64.encode(key)),
                }])
            } else {
                serde_json::json!([])
            };
            serde_json::json!({ "items": items })
                .to_string()
                .into_bytes()
        };
        let read = |with_key: bool| {
            let bytes = keychain(with_key);
            let input = Input {
                path: &path,
                source: Arc::new(
                    crate::datasource::file_source::FileDataSource::open(&file).unwrap(),
                ),
                sibling: &|name| {
                    name.ends_with("keychain-backup (decrypted).json").then(|| {
                        Arc::new(BytesSource::new(bytes.clone()))
                            as Arc<dyn crate::datasource::DataSource>
                    })
                },
            };
            let role = classify(&path).expect("a login file");
            let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
            read_parts(role, &input, &wanted, &EventFilter::default(), &mut |_| {}).unwrap()
        };
        let opened = read(true);
        assert_eq!(opened.len(), 2);
        let a = opened
            .iter()
            .find(|r| text(r, "site") == Some("https://a.example"))
            .unwrap();
        assert_eq!(text(a, "username"), Some("ada"));
        assert_eq!(text(a, "password"), Some("s3cret"));
        assert_eq!(text(a, "web_browser"), Some("Firefox (iOS)"));
        assert_eq!(a.data["times_used"], 4);
        assert_eq!(text(a, "date_created"), Some("2013-02-04 17:46:40"));
        assert_eq!(a.occurred.as_deref(), Some("2022-04-15 05:20:00"));
        // A value that is no JWE stays closed, and says the key did not open it.
        let b = opened
            .iter()
            .find(|r| text(r, "site") == Some("https://b.example"))
            .unwrap();
        assert!(text(b, "password")
            .unwrap()
            .starts_with("(encrypted: the key did not open it"));
        // No keychain item: closed, and it says where the key is.
        let closed = read(false);
        let a = closed
            .iter()
            .find(|r| text(r, "site") == Some("https://a.example"))
            .unwrap();
        assert!(text(a, "password").unwrap().contains("keychain"));
        assert_eq!(text(a, "date_created"), Some("2013-02-04 17:46:40"));
    }

    /// `FORENSICS_FFIOS_LOGINS=<loginsPerField.db>` and `FORENSICS_FFIOS_KEY=<the `k` of the
    /// keychain's `appservices.key.logins.perfield` JWK>`: how many logins open, and a few
    /// sites (never the passwords).
    #[test]
    #[ignore]
    fn real_firefox_for_ios_logins() {
        let (Ok(file), Ok(k)) = (
            std::env::var("FORENSICS_FFIOS_LOGINS"),
            std::env::var("FORENSICS_FFIOS_KEY"),
        ) else {
            return;
        };
        let keychain = serde_json::json!({"items": [{
            "table": "genp",
            "acct": "appservices.key.logins.perfield",
            "agrp": "43AQ936H96.org.mozilla.ios.Firefox",
            "v_Data": format!("{{\"kty\":\"oct\",\"k\":\"{k}\"}}"),
        }]})
        .to_string()
        .into_bytes();
        let path = format!("{IOS_PROFILE}/loginsPerField.db");
        let input = Input {
            path: &path,
            source: Arc::new(
                crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&file))
                    .unwrap(),
            ),
            sibling: &|name| {
                name.ends_with("keychain-backup (decrypted).json").then(|| {
                    Arc::new(BytesSource::new(keychain.clone()))
                        as Arc<dyn crate::datasource::DataSource>
                })
            },
        };
        let role = classify(&path).expect("a login file");
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        let all = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |_| {}).unwrap();
        let sealed =
            |r: &&NewArtifact| text(r, "password").is_some_and(|p| p.starts_with("(encrypted"));
        println!(
            "{} logins, {} still sealed, {} with a username",
            all.len(),
            all.iter().filter(sealed).count(),
            all.iter()
                .filter(|r| text(r, "username").is_some_and(|u| !u.starts_with("(encrypted")))
                .count()
        );
        for r in all.iter().take(3) {
            println!(
                "  {:?} {:?} used {:?} user? {}",
                r.occurred,
                text(r, "site"),
                r.data.get("times_used"),
                text(r, "username").is_some_and(|u| !u.starts_with("(encrypted"))
            );
        }
    }

    #[test]
    fn session_files_are_recognised() {
        for (path, engine, data) in [
            (
                format!("{CHROME}/Sessions/Session_13344473600000000"),
                Engine::Chromium,
                Data::Sessions,
            ),
            (
                format!("{CHROME}/Sessions/Tabs_13344473600000000"),
                Engine::Chromium,
                Data::Sessions,
            ),
            (
                format!("{CHROME}/Current Session"),
                Engine::Chromium,
                Data::Sessions,
            ),
            (
                format!("{FIREFOX}/sessionstore.jsonlz4"),
                Engine::Firefox,
                Data::Sessions,
            ),
            (
                format!("{FIREFOX}/sessionstore-backups/recovery.jsonlz4"),
                Engine::Firefox,
                Data::Sessions,
            ),
        ] {
            let found = identify_data(&path).unwrap_or_else(|| panic!("{path}"));
            assert_eq!((found.0, found.1), (data, engine), "{path}");
            assert_eq!(classify(&path), Some(Role::BrowserData(Data::Sessions)));
        }
        let found =
            identify_data(&format!("{FIREFOX}/sessionstore-backups/recovery.jsonlz4")).unwrap();
        assert_eq!(
            (found.2.as_str(), found.3.as_str()),
            ("Firefox", "x.default-release")
        );
        let found = identify_data(&format!("{CHROME}/Sessions/Session_1")).unwrap();
        assert_eq!((found.2.as_str(), found.3.as_str()), ("Chrome", "Default"));
        assert!(identify_data(&format!("{CHROME}/Sessions/Other")).is_none());
    }

    /// A pinned tab in a named group, and a page pruned from its history: kept,
    /// marked, the pages after it moved down.
    #[test]
    fn a_chromium_tab_says_its_pin_its_group_and_its_pruned_pages() {
        let t = (1_709_634_030i64 + 11_644_473_600) * 1_000_000;
        let mut f = b"SNSS".to_vec();
        f.extend(3i32.to_le_bytes());
        let mut tab_window = Vec::new();
        tab_window.extend(7i32.to_le_bytes());
        tab_window.extend(42i32.to_le_bytes());
        command(&mut f, 0, &tab_window);
        for (i, url) in [
            "https://a.example/",
            "https://b.example/",
            "https://c.example/",
        ]
        .iter()
        .enumerate()
        {
            command(&mut f, 6, &navigation(42, i as i32, url, "", t));
        }
        // Pinned.
        let mut pinned = 42i32.to_le_bytes().to_vec();
        pinned.extend([1, 0, 0, 0]);
        command(&mut f, 12, &pinned);
        // In group (7, 9), titled "Travail".
        let mut group = 42i32.to_le_bytes().to_vec();
        group.extend([0; 4]);
        group.extend(7u64.to_le_bytes());
        group.extend(9u64.to_le_bytes());
        group.extend([1, 0, 0, 0, 0, 0, 0, 0]);
        command(&mut f, 25, &group);
        let mut meta = Vec::new();
        meta.extend(7i64.to_le_bytes());
        meta.extend(9i64.to_le_bytes());
        let title: Vec<u16> = "Travail".encode_utf16().collect();
        meta.extend((title.len() as i32).to_le_bytes());
        for u in title {
            meta.extend(u.to_le_bytes());
        }
        pad(&mut meta);
        let mut pickle = (meta.len() as u32).to_le_bytes().to_vec();
        pickle.extend(meta);
        command(&mut f, 27, &pickle);
        // Page 1 pruned: c moves to 1.
        let mut pruned = 42i32.to_le_bytes().to_vec();
        pruned.extend(1i32.to_le_bytes());
        pruned.extend(1i32.to_le_bytes());
        command(&mut f, 24, &pruned);
        let r = rows(&format!("{CHROME}/Sessions/Session_13344473600000000"), f);
        let row = |url: &str| r.iter().find(|x| text(x, "url") == Some(url)).unwrap();
        assert_eq!(
            text(row("https://a.example/"), "session_pinned"),
            Some("yes")
        );
        assert_eq!(
            text(row("https://a.example/"), "session_group"),
            Some("Travail")
        );
        assert_eq!(
            text(row("https://b.example/"), "session_pruned"),
            Some("yes")
        );
        assert_eq!(
            row("https://c.example/").data.get("session_position"),
            Some(&serde_json::json!(2))
        );
        assert_eq!(text(row("https://c.example/"), "session_pruned"), None);
    }

    /// Firefox for Android: its open tabs in `files/`, each tab's pages from its
    /// `GECKO_STATE` (desktop's shape, in a string), the page shown.
    #[test]
    fn firefox_for_android_gives_its_open_tabs() {
        let state = r#"{"history":{"entries":[{"url":"https://a.example/","title":"A"},{"url":"https://b.example/","title":"B"}],"index":2}}"#;
        let json = serde_json::json!({
            "version": 2,
            "selectedTabId": "t1",
            "sessionStateTuples": [
                {"session": {"url": "https://b.example/", "title": "B", "lastAccess": 1_720_896_129_849i64},
                 "engineSession": {"GECKO_STATE": state}},
                // No history kept: the tab's own page.
                {"session": {"url": "https://c.example/", "title": "C"}, "engineSession": {}}
            ]
        });
        let path =
            "/data/data/org.mozilla.firefox/files/mozilla_components_session_storage_gecko.json";
        let r = rows(path, json.to_string().into_bytes());
        let urls: Vec<_> = r.iter().filter_map(|x| text(x, "url")).collect();
        assert_eq!(
            urls,
            [
                "https://a.example/",
                "https://b.example/",
                "https://c.example/"
            ]
        );
        assert_eq!(text(&r[0], "web_browser"), Some("Firefox (Android)"));
        assert_eq!(text(&r[0], "profile"), Some("default"));
        assert_eq!(text(&r[1], "session_current"), Some("yes"));
        assert_eq!(text(&r[1], "visit_time"), Some("2024-07-13 18:42:09"));
    }

    /// The addresses of `Web Data`: the recent tables (tokens by field type) and
    /// the oldest (columns, names and e-mails apart).
    #[test]
    fn chromium_s_saved_addresses_are_read_in_both_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Web Data");
        let con = rusqlite::Connection::open(&file).unwrap();
        con.execute_batch(
            "CREATE TABLE autofill (name TEXT, value TEXT, count INTEGER, date_created INTEGER, date_last_used INTEGER);
             CREATE TABLE local_addresses (guid TEXT, use_count INTEGER, use_date INTEGER, date_modified INTEGER);
             CREATE TABLE local_addresses_type_tokens (guid TEXT, type INTEGER, value TEXT);
             INSERT INTO local_addresses VALUES ('g1', 3, 1700000000, 1699990000);
             INSERT INTO local_addresses_type_tokens VALUES ('g1', 9, 'a@b.example'), ('g1', 36, 'FR'), ('g1', 33, ''), ('g1', 200, 'x');
             CREATE TABLE autofill_profiles (guid TEXT, company_name TEXT, street_address TEXT, city TEXT, zipcode TEXT, country_code TEXT, use_count INTEGER, use_date INTEGER, date_modified INTEGER);
             CREATE TABLE autofill_profile_names (guid TEXT, first_name TEXT, last_name TEXT, full_name TEXT);
             INSERT INTO autofill_profiles VALUES ('g2', 'ACME', '1 rue A', 'Brest', '29200', 'FR', 1, 0, 0);
             INSERT INTO autofill_profile_names VALUES ('g2', 'Jean', 'Dupont', 'Jean Dupont');",
        )
        .unwrap();
        drop(con);
        let r = rows(&format!("{CHROME}/Web Data"), std::fs::read(&file).unwrap());
        let a: Vec<_> = r
            .iter()
            .filter(|x| x.kind == "browsers.addresses")
            .collect();
        assert_eq!(a.len(), 2);
        assert_eq!(text(a[0], "email"), Some("a@b.example"));
        assert_eq!(text(a[0], "country"), Some("FR"));
        assert_eq!(text(a[0], "other_fields"), Some("200 = x"));
        assert_eq!(text(a[0], "date_last_used"), Some("2023-11-14 22:13:20"));
        assert_eq!(text(a[1], "full_name"), Some("Jean Dupont"));
        assert_eq!(text(a[1], "postcode"), Some("29200"));
        assert_eq!(text(a[1], "company"), Some("ACME"));
    }

    /// Chrome for Android: a tab's file, its pages and the one shown; a tab another
    /// app opened says so.
    #[test]
    fn chrome_for_android_gives_a_tab_s_pages() {
        let t = (1_720_919_529i64 + 11_644_473_600) * 1_000_000;
        let entry = |index: i32, url: &str, title: &str, us: i64| {
            let mut e = Vec::new();
            e.extend(index.to_le_bytes());
            e.extend((url.len() as i32).to_le_bytes());
            e.extend(url.as_bytes());
            pad(&mut e);
            let units: Vec<u16> = title.encode_utf16().collect();
            e.extend((units.len() as i32).to_le_bytes());
            for u in units {
                e.extend(u.to_le_bytes());
            }
            pad(&mut e);
            for v in [0i32, 1, 0, 0, 2, 0, 0] {
                e.extend(v.to_le_bytes()); // state, transition, post, referrer, policy, original, ua
            }
            e.extend(us.to_le_bytes());
            let mut out = (e.len() as u32).to_le_bytes().to_vec();
            out.extend(e);
            out
        };
        let mut state = Vec::new();
        state.extend(0i32.to_le_bytes());
        state.extend(2i32.to_le_bytes());
        state.extend(1i32.to_le_bytes());
        for (i, (url, title)) in [
            ("chrome-native://newtab/", "New tab"),
            ("https://a.example/", "A"),
        ]
        .iter()
        .enumerate()
        {
            let e = entry(i as i32, url, title, t + i as i64 * 1_000_000);
            state.extend((e.len() as i32).to_le_bytes());
            state.extend(e);
        }
        let mut pickle = (state.len() as u32).to_le_bytes().to_vec();
        pickle.extend(state);
        let mut file = 1_720_919_600_000i64.to_be_bytes().to_vec();
        file.extend((pickle.len() as u32).to_be_bytes());
        file.extend(&pickle);
        file.extend([0xff; 8]);
        let r = rows(
            "/data/data/com.android.chrome/app_tabs/0/tab7",
            file.clone(),
        );
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[1], "url"), Some("https://a.example/"));
        assert_eq!(text(&r[1], "session_current"), Some("yes"));
        assert_eq!(text(&r[1], "last_shown"), Some("2024-07-14 01:13:20"));
        assert_eq!(text(&r[0], "visit_time"), Some("2024-07-14 01:12:09"));
        assert_eq!(text(&r[0], "web_browser"), Some("Chrome (Android)"));
        let custom = rows(
            "/data/data/com.android.chrome/app_tabs/custom_tabs/tab3",
            file.clone(),
        );
        assert_eq!(
            text(&custom[0], "session_closed"),
            Some("opened by an application")
        );
        // Cut anywhere: no panic.
        for n in 0..file.len() {
            let _ = rows(
                "/data/data/com.android.chrome/app_tabs/0/tab7",
                file[..n].to_vec(),
            );
        }
    }

    /// Payment cards: the account's (last four digits), the device's (its number,
    /// kept plain by Chrome for Android).
    #[test]
    fn chromium_s_payment_cards_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Web Data");
        let con = rusqlite::Connection::open(&file).unwrap();
        con.execute_batch(
            "CREATE TABLE autofill (name TEXT, value TEXT, count INTEGER, date_created INTEGER, date_last_used INTEGER);
             CREATE TABLE masked_credit_cards (id TEXT, name_on_card TEXT, network TEXT, last_four TEXT, exp_month INTEGER, exp_year INTEGER, bank_name TEXT, nickname TEXT, product_description TEXT);
             CREATE TABLE server_card_metadata (id TEXT, use_count INTEGER, use_date INTEGER);
             CREATE TABLE credit_cards (guid TEXT, name_on_card TEXT, expiration_month INTEGER, expiration_year INTEGER, card_number_encrypted BLOB, date_modified INTEGER, use_count INTEGER, use_date INTEGER, nickname TEXT);
             INSERT INTO masked_credit_cards VALUES ('i1', 'Jean Dupont', 'visa', '1234', 3, 2027, '', '', 'Banque');
             INSERT INTO server_card_metadata VALUES ('i1', 2, 1700000000);
             INSERT INTO credit_cards VALUES ('g1', 'Jean Dupont', 11, 2028, CAST('4970101234567890' AS BLOB), 0, 1, 0, 'perso');",
        )
        .unwrap();
        drop(con);
        let path = "/data/data/com.android.chrome/app_chrome/Default/Web Data";
        let r = rows(path, std::fs::read(&file).unwrap());
        let c: Vec<_> = r
            .iter()
            .filter(|x| x.kind == "browsers.payment_cards")
            .collect();
        assert_eq!(c.len(), 2);
        assert_eq!(text(c[0], "last_four"), Some("1234"));
        assert_eq!(text(c[0], "expiration"), Some("03/2027"));
        assert_eq!(text(c[0], "date_last_used"), Some("2023-11-14 22:13:20"));
        assert_eq!(text(c[1], "card_number"), Some("4970101234567890"));
        assert_eq!(text(c[1], "last_four"), Some("7890"));
        assert_eq!(text(c[1], "nickname"), Some("perso"));
    }

    /// Huawei Browser: its own database's visits and bookmarks (not its folders).
    #[test]
    fn huawei_browser_gives_its_visits_and_bookmarks() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("huawei_browser.db");
        let con = rusqlite::Connection::open(&file).unwrap();
        con.execute_batch(
            "CREATE TABLE history_record (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_time INTEGER);
             CREATE TABLE search_history_record (id INTEGER PRIMARY KEY, key TEXT, url_addr TEXT, time_stamp INTEGER);
             CREATE TABLE bookmark_new_item_record (id INTEGER PRIMARY KEY, name TEXT, url TEXT, is_directory INTEGER, create_time INTEGER, last_modify INTEGER);
             INSERT INTO history_record VALUES (1, 'https://a.example/', 'A', 1711123400000);
             INSERT INTO search_history_record VALUES (1, 'météo', NULL, 1711123500000);
             INSERT INTO bookmark_new_item_record VALUES (1, 'Favoris', '', 1, 0, 0), (2, 'B', 'https://b.example/', 0, 1711123600000, 0);",
        )
        .unwrap();
        drop(con);
        let path = "/data/data/com.huawei.browser/databases/huawei_browser.db";
        let r = rows(path, std::fs::read(&file).unwrap());
        let kinds: Vec<&str> = r.iter().map(|x| x.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "browsers.history",
                "browsers.searches",
                "browsers.bookmarks"
            ]
        );
        assert_eq!(text(&r[0], "web_browser"), Some("Huawei Browser"));
        assert_eq!(text(&r[0], "visit_time"), Some("2024-03-22 16:03:20"));
        assert_eq!(text(&r[1], "term"), Some("météo"));
        assert_eq!(text(&r[2], "url"), Some("https://b.example/"));
    }

    /// Opera for Android: its tabs in `app_opera/session_db`, titles in UTF-16.
    #[test]
    fn opera_for_android_gives_its_tabs_from_its_database() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("session_db");
        let con = rusqlite::Connection::open(&file).unwrap();
        con.execute_batch(
            "CREATE TABLE tab (session INT NOT NULL, tab INT UNIQUE NOT NULL, current_entry INT);
             CREATE TABLE recently_closed_tab (tab INT UNIQUE NOT NULL, ix INT NOT NULL, restored BOOL NOT NULL DEFAULT 0);
             CREATE TABLE navigation_entry (tab INT NOT NULL, ix INT NOT NULL, url TEXT NOT NULL, virtual_url TEXT NOT NULL, title BLOB);
             INSERT INTO tab VALUES (1, 7, 1), (1, 8, 0);
             INSERT INTO recently_closed_tab VALUES (8, 0, 0);",
        )
        .unwrap();
        let utf16 = |t: &str| {
            t.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
        };
        for (tab, ix, url, title) in [
            (7, 0, "operaui://startpage", ""),
            (7, 1, "https://a.example/", "Été"),
            (8, 0, "https://closed.example/", "Fermé"),
        ] {
            con.execute(
                "INSERT INTO navigation_entry VALUES (?1, ?2, ?3, ?3, ?4)",
                rusqlite::params![tab, ix, url, utf16(title)],
            )
            .unwrap();
        }
        drop(con);
        let path = "/data/data/com.opera.browser/app_opera/session_db";
        let r = rows(path, std::fs::read(&file).unwrap());
        let row = |url: &str| r.iter().find(|x| text(x, "url") == Some(url)).unwrap();
        assert_eq!(text(row("https://a.example/"), "title"), Some("Été"));
        assert_eq!(
            text(row("https://a.example/"), "session_current"),
            Some("yes")
        );
        assert_eq!(
            text(row("https://a.example/"), "web_browser"),
            Some("Opera (Android)")
        );
        assert_eq!(
            text(row("https://closed.example/"), "session_closed"),
            Some("recently closed")
        );
    }

    /// What a Firefox tab had typed in its forms: the tab's own (the page it
    /// shows), a page's and its frames'.
    #[test]
    fn a_firefox_tab_keeps_what_was_typed_in_its_forms() {
        let json = r#"{"windows":[{"tabs":[{"index":2,
            "entries":[
              {"url":"https://a.example/","title":"A",
               "formdata":{"id":{"q":"premier"}}},
              {"url":"https://b.example/","title":"B",
               "children":[{"url":"https://f.example/","formdata":{"xpath":{"//input[@name='nom']":"Dupont"}}}]}],
            "formdata":{"url":"https://b.example/","id":{"message":"bonjour"},"xpath":{"//textarea":""}}}]}]}"#;
        let r = rows(&format!("{FIREFOX}/sessionstore.jsonlz4"), mozlz4(json));
        let row = |url: &str| r.iter().find(|x| text(x, "url") == Some(url)).unwrap();
        assert_eq!(
            text(row("https://a.example/"), "form_data"),
            Some("q = premier")
        );
        assert_eq!(
            text(row("https://b.example/"), "form_data"),
            Some("//input[@name='nom'] = Dupont")
        );
    }

    #[test]
    fn a_chromium_session_gives_its_tabs_pages() {
        let r = rows(
            &format!("{CHROME}/Sessions/Session_13344473600000000"),
            snss(),
        );
        assert_eq!(r.len(), 3);
        let a = r
            .iter()
            .find(|x| text(x, "url") == Some("https://example.org/a"))
            .unwrap();
        assert_eq!(text(a, "title"), Some("Page A"));
        assert_eq!(text(a, "visit_time"), Some("2024-03-05 10:20:30"));
        assert_eq!(text(a, "session_current"), None);
        assert_eq!(a.data["session_tab"], 42);
        assert_eq!(a.data["session_window"], 7);
        assert_eq!(a.data["session_position"], 1);
        let b = r
            .iter()
            .find(|x| text(x, "url") == Some("https://example.org/b"))
            .unwrap();
        assert_eq!(text(b, "title"), Some("Éé B"));
        assert_eq!(text(b, "visit_time"), Some("2024-03-05 10:20:35"));
        assert_eq!(text(b, "session_current"), Some("yes"));
        assert_eq!(text(b, "web_browser"), Some("Chrome"));
        let c = r
            .iter()
            .find(|x| text(x, "url") == Some("https://closed.example/"))
            .unwrap();
        assert!(text(c, "session_closed")
            .unwrap()
            .starts_with("closed 2024-03-05 10:20:39"));
    }

    #[test]
    fn the_tab_restore_file_gives_the_recently_closed_tabs() {
        let t = (1_709_634_030i64 + 11_644_473_600) * 1_000_000;
        let mut f = b"SNSS".to_vec();
        f.extend(3i32.to_le_bytes());
        command(&mut f, 1, &navigation(5, 0, "https://x.example/", "X", t));
        let mut shown = Vec::new();
        shown.extend(5i32.to_le_bytes());
        shown.extend(0i32.to_le_bytes());
        shown.extend((t + 1_000_000).to_le_bytes());
        command(&mut f, 4, &shown);
        let r = rows(&format!("{CHROME}/Sessions/Tabs_1"), f);
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "url"), Some("https://x.example/"));
        assert_eq!(text(&r[0], "session_current"), Some("yes"));
        assert_eq!(
            text(&r[0], "session_closed"),
            Some("closed 2024-03-05 10:20:31")
        );
    }

    fn mozlz4(json: &str) -> Vec<u8> {
        let mut f = b"mozLz40\0".to_vec();
        f.extend((json.len() as u32).to_le_bytes());
        f.extend(lz4_flex::block::compress(json.as_bytes()));
        f
    }

    #[test]
    fn a_firefox_session_gives_its_tabs_pages() {
        let json = r#"{"windows":[{"tabs":[
            {"index":2,"lastAccessed":1709634030000,"entries":[
              {"url":"https://example.org/a","title":"A"},
              {"url":"https://example.org/b","title":"B"}]}],
          "_closedTabs":[{"closedAt":1709634090000,"state":{"index":1,"entries":[
              {"url":"https://gone.example/","title":"Gone"}]}}]}],
          "_closedWindows":[{"closedAt":1709634100000,"tabs":[{"index":1,"entries":[
              {"url":"https://oldwindow.example/","title":""}]}]}]}"#;
        let r = rows(
            &format!("{FIREFOX}/sessionstore-backups/recovery.jsonlz4"),
            mozlz4(json),
        );
        assert_eq!(r.len(), 4);
        let by = |u: &str| r.iter().find(|x| text(x, "url") == Some(u)).unwrap();
        assert_eq!(
            text(by("https://example.org/a"), "visit_time"),
            Some("2024-03-05 10:20:30")
        );
        assert_eq!(
            text(by("https://example.org/b"), "session_current"),
            Some("yes")
        );
        assert_eq!(text(by("https://example.org/a"), "session_current"), None);
        assert!(text(by("https://gone.example/"), "session_closed")
            .unwrap()
            .starts_with("tab closed 2024-03-05 10:21:30"));
        assert!(text(by("https://oldwindow.example/"), "session_closed")
            .unwrap()
            .starts_with("window closed"));
        assert_eq!(
            text(by("https://example.org/a"), "profile"),
            Some("x.default-release")
        );
    }

    #[test]
    fn damaged_session_files_never_panic() {
        let good = snss();
        let moz = mozlz4(r#"{"windows":[{"tabs":[{"entries":[{"url":"https://a/"}]}]}]}"#);
        for (path, base) in [
            (format!("{CHROME}/Sessions/Session_1"), good),
            (format!("{FIREFOX}/sessionstore.jsonlz4"), moz),
        ] {
            let mut seed = 12345u32;
            for _ in 0..300 {
                let mut b = base.clone();
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let cut = (seed as usize >> 8) % (b.len() + 1);
                b.truncate(cut);
                if !b.is_empty() {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let at = (seed as usize >> 8) % b.len();
                    b[at] ^= (seed >> 3) as u8 | 1;
                }
                let _ = rows(&path, b);
            }
        }
    }

    /// `FORENSICS_SESSION_FILES`: session files to read for real, one per line
    /// (`path` or `path|name it had in the profile`).
    #[test]
    #[ignore]
    fn real_sessions() {
        let list = std::env::var("FORENSICS_SESSION_FILES").expect("FORENSICS_SESSION_FILES");
        for line in list.lines() {
            let (file, as_name) = line.split_once('|').unwrap_or((line, ""));
            let name = match as_name {
                "" if file.ends_with(".jsonlz4") => format!("{FIREFOX}/sessionstore.jsonlz4"),
                "" => format!("{CHROME}/Sessions/Session_1"),
                n => format!("{CHROME}/Sessions/{n}"),
            };
            let r = rows(&name, std::fs::read(file).unwrap());
            println!("{file}: {} rows", r.len());
            for x in &r {
                println!(
                    "  tab {:?} pos {:?} cur {:?} {:?} {:?} {:?}",
                    x.data.get("session_tab"),
                    x.data.get("session_position"),
                    text(x, "session_current"),
                    text(x, "visit_time"),
                    text(x, "url"),
                    text(x, "title")
                );
            }
        }
    }
}

mod browser_dpapi {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{classify, read_parts, EventFilter, Input};
    use crate::case::windows_artifacts::NewArtifact;
    use crate::datasource::memory::BytesSource;
    use crate::datasource::DataSource;
    use crate::registry::testing::Bins;

    const CHROME: &str = "/Users/Lucas/AppData/Local/Google/Chrome/User Data/Default";

    fn text<'a>(r: &'a NewArtifact, k: &str) -> Option<&'a str> {
        r.data.get(k).and_then(|v| v.as_str())
    }

    /// A `SOFTWARE`-shaped hive with one `ProfileList` entry.
    fn software_hive(sid: &str, user: &str) -> Vec<u8> {
        let mut b = Bins::new();
        let image = b.key(
            sid,
            &[],
            &[(
                "ProfileImagePath",
                1,
                crate::registry::testing::utf16z(&format!("C:\\Users\\{user}")),
            )],
            0,
        );
        let list = b.nk("ProfileList", &[image], &[], 0);
        let version = b.nk("CurrentVersion", &[list], &[], 0);
        let nt = b.nk("Windows NT", &[version], &[], 0);
        let ms = b.nk("Microsoft", &[nt], &[], 0);
        let root = b.nk("ROOT", &[ms], &[], 0);
        b.file(root, false)
    }

    fn rows(
        sibling: impl Fn(&str) -> Option<Arc<dyn DataSource>> + 'static,
        path: &str,
        bytes: Vec<u8>,
    ) -> Vec<NewArtifact> {
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &sibling,
        };
        let role = classify(path).expect("a chromium data file");
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        let mut all = Vec::new();
        let rest = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |p| {
            all.extend(p)
        })
        .unwrap();
        all.extend(rest);
        all
    }

    /// The case's secrets are one global: the tests that set them run one at a time.
    fn secrets() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    const SID: &str = "S-1-5-21-3345648576-684554976-2149614977-1002";
    const GUID: &str = "9bcd0f80-907f-4c50-9824-d94d2be57fce";
    const PASSWORD: &str = "Dpapi-Test1!";

    /// A `sibling` that serves the real Windows-made fixtures at the paths
    /// `chromium_os_crypt_key`/`chromium_unlock_master_key`/`chromium_owner`
    /// look them up by -- everything a real volume would have beside a
    /// Chromium profile and a user's own `AppData`.
    fn real_sibling(name: &str) -> Option<Arc<dyn DataSource>> {
        let bytes = match name {
            "/Windows/System32/config/SOFTWARE" => software_hive(SID, "Lucas"),
            n if n.ends_with("/User Data/Local State") => {
                include_bytes!("../../testdata/dpapi/chromium/local_state.json").to_vec()
            }
            n if n.ends_with(&format!("Protect/{SID}/{GUID}")) => include_bytes!(
                "../../testdata/dpapi/masterkey-9bcd0f80-907f-4c50-9824-d94d2be57fce"
            )
            .to_vec(),
            _ => return None,
        };
        Some(Arc::new(BytesSource::new(bytes)))
    }

    fn key_bytes() -> Vec<u8> {
        include_bytes!("../../testdata/dpapi/chromium/key.bin").to_vec()
    }

    fn v10(plain: &str) -> Vec<u8> {
        use aes_gcm::aead::Aead;
        use aes_gcm::{Aes256Gcm, KeyInit};
        let key = key_bytes();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let nonce = [7u8; 12];
        let ct = cipher.encrypt((&nonce).into(), plain.as_bytes()).unwrap();
        [b"v10".as_slice(), &nonce, &ct].concat()
    }

    #[test]
    fn a_users_appdata_is_found_from_a_chromium_profile_path() {
        use crate::artifacts::browsers::user_data_dir;
        assert_eq!(
            user_data_dir(&format!("{CHROME}/Network/Cookies")),
            Some("/Users/Lucas/AppData/Local/Google/Chrome/User Data".to_string())
        );
        assert_eq!(user_data_dir("/no/user/data/here"), None);
    }

    fn chromium_cookie_db(encrypted_value: &[u8]) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE cookies(creation_utc INTEGER NOT NULL,host_key TEXT NOT NULL,name TEXT NOT NULL,value TEXT NOT NULL,encrypted_value BLOB NOT NULL,path TEXT NOT NULL,expires_utc INTEGER NOT NULL,is_secure INTEGER NOT NULL,is_httponly INTEGER NOT NULL,last_access_utc INTEGER NOT NULL,has_expires INTEGER NOT NULL);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cookies VALUES (13344473600000000,'.example.org','sid','',?1,'/',0,1,1,13344473650000000,0)",
            rusqlite::params![encrypted_value],
        )
        .unwrap();
        drop(conn);
        std::fs::read(path).unwrap()
    }

    fn chromium_login_db(password_value: &[u8]) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_value VARCHAR, password_value BLOB, signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL, times_used INTEGER, date_last_used INTEGER NOT NULL DEFAULT 0, date_password_modified INTEGER NOT NULL DEFAULT 0);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO logins VALUES ('https://bank.example/','https://bank.example/login','alice',?1,'https://bank.example/',13344473600000000,0,5,13344473650000000,13344473620000000)",
            rusqlite::params![password_value],
        )
        .unwrap();
        drop(conn);
        std::fs::read(path).unwrap()
    }

    #[test]
    fn chromium_cookies_and_passwords_decrypt_with_the_cases_secrets() {
        let _passwords = crate::crypto::document_passwords::test_guard();
        let _secrets = secrets();
        let cookies = chromium_cookie_db(&v10("s3ss10n-token"));
        let logins = chromium_login_db(&v10("hunter2"));

        // Without the password in the case's secrets: left encrypted.
        let r = rows(
            real_sibling,
            &format!("{CHROME}/Network/Cookies"),
            cookies.clone(),
        );
        assert_eq!(text(&r[0], "protected"), Some("encrypted"));
        let r = rows(
            real_sibling,
            &format!("{CHROME}/Login Data"),
            logins.clone(),
        );
        assert_eq!(
            text(&r[0], "password"),
            Some("(encrypted: the profile's key is not available)")
        );

        // Once it is: decrypted.
        crate::crypto::document_passwords::set(vec![PASSWORD.into()]);
        let r = rows(real_sibling, &format!("{CHROME}/Network/Cookies"), cookies);
        crate::crypto::document_passwords::set(Vec::new());
        assert_eq!(text(&r[0], "value"), Some("s3ss10n-token"));
        assert!(!r[0].data.contains_key("protected"));

        crate::crypto::document_passwords::set(vec![PASSWORD.into()]);
        let r = rows(real_sibling, &format!("{CHROME}/Login Data"), logins);
        crate::crypto::document_passwords::set(Vec::new());
        assert_eq!(text(&r[0], "username"), Some("alice"));
        assert_eq!(text(&r[0], "password"), Some("hunter2"));
    }

    /// Chrome on a Mac: the profile's key is the "Chrome Safe Storage" item of the
    /// user's login keychain (`testdata/keychain`, opened by its password).
    fn mac_sibling(name: &str) -> Option<Arc<dyn DataSource>> {
        (name == "/Users/Lucas/Library/Keychains/login.keychain-db").then(|| {
            Arc::new(BytesSource::new(
                include_bytes!("../../testdata/keychain/test.keychain-db").to_vec(),
            )) as Arc<dyn DataSource>
        })
    }

    /// `v10` + AES-128-CBC of `plain`, with Chromium's key for `password`.
    fn cbc_v10(password: &str, rounds: u32, plain: &[u8]) -> Vec<u8> {
        use aes::cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit};
        let mut key = [0u8; 16];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password.as_bytes(), b"saltysalt", rounds, &mut key);
        let mut buf = plain.to_vec();
        let n = buf.len();
        buf.resize(n + 16, 0);
        let ct = cbc::Encryptor::<aes::Aes128>::new_from_slices(&key, &[b' '; 16])
            .unwrap()
            .encrypt_padded::<Pkcs7>(&mut buf, n)
            .unwrap()
            .to_vec();
        [b"v10".as_slice(), &ct].concat()
    }

    #[test]
    fn chrome_on_a_mac_is_opened_with_the_keychain_and_the_users_password() {
        let _passwords = crate::crypto::document_passwords::test_guard();
        let _secrets = secrets();
        const LOGIN: &str =
            "/Users/Lucas/Library/Application Support/Google/Chrome/Default/Login Data";
        const COOKIES: &str =
            "/Users/Lucas/Library/Application Support/Google/Chrome/Default/Cookies";
        // The keychain's own "Chrome Safe Storage" secret is what Chrome derived its key from.
        let sealed = cbc_v10("dGVzdC1jaHJvbWUta2V5LTEyMw==", 1003, b"hunter2");
        let logins = chromium_login_db(&sealed);
        // Chrome 130+: a cookie's plaintext starts with the SHA-256 of its host.
        let cookie = cbc_v10(
            "dGVzdC1jaHJvbWUta2V5LTEyMw==",
            1003,
            &[&[0xFFu8; 32][..], b"s3ss10n"].concat(),
        );
        let cookies = chromium_cookie_db(&cookie);

        // Without the user's password in the case's secrets: left closed.
        let r = rows(mac_sibling, LOGIN, logins.clone());
        assert_eq!(
            text(&r[0], "password"),
            Some("(encrypted: the profile's key is not available)")
        );
        crate::crypto::document_passwords::set(vec!["tr0ub4dor-test".into()]);
        let one = rows(mac_sibling, LOGIN, logins);
        let two = rows(mac_sibling, COOKIES, cookies);
        crate::crypto::document_passwords::set(Vec::new());
        assert_eq!(text(&one[0], "password"), Some("hunter2"));
        assert_eq!(text(&two[0], "value"), Some("s3ss10n"));
    }

    #[test]
    fn chromium_on_linux_without_a_keyring_uses_the_peanuts_key() {
        let r = rows(
            |_| None,
            "/home/lucas/.config/google-chrome/Default/Login Data",
            chromium_login_db(&cbc_v10("peanuts", 1, b"hunter2")),
        );
        assert_eq!(text(&r[0], "password"), Some("hunter2"));
    }

    #[test]
    fn a_value_of_a_profile_from_before_chrome_80_is_a_dpapi_blob_of_its_own() {
        let _secrets = secrets();
        // `CryptProtectData`'s output, as such profiles store a password: here the
        // fixture's own blob (its master key is the user's, opened by the case's secrets).
        let blob = include_bytes!("../../testdata/dpapi/chromium/local_state.json").to_vec();
        let state: serde_json::Value = serde_json::from_slice(&blob).unwrap();
        let key = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(state["os_crypt"]["encrypted_key"].as_str().unwrap())
                .unwrap()
        };
        let value = key[5..].to_vec();
        assert_eq!(&value[..4], &[1, 0, 0, 0]);
        let r = rows(
            |_| None,
            &format!("{CHROME}/Login Data"),
            chromium_login_db(&value),
        );
        assert_eq!(
            text(&r[0], "password"),
            Some("(encrypted: the Windows password is not in the case's secrets)")
        );
    }

    #[test]
    fn a_password_the_profiles_key_does_not_open_says_so() {
        let _passwords = crate::crypto::document_passwords::test_guard();
        let _secrets = secrets();
        // Sealed with another key (a profile whose key was regenerated).
        let mut other = v10("hunter2");
        *other.last_mut().unwrap() ^= 1;
        // A real `v20` value: the wire shape is the same, but sealed with the
        // app-bound key, which the profile's own `Local State` key never is.
        let mut app_bound = v10("hunter2");
        app_bound[..3].copy_from_slice(b"v20");
        *app_bound.last_mut().unwrap() ^= 1;
        crate::crypto::document_passwords::set(vec![PASSWORD.into()]);
        let one = rows(
            real_sibling,
            &format!("{CHROME}/Login Data"),
            chromium_login_db(&other),
        );
        let two = rows(
            real_sibling,
            &format!("{CHROME}/Login Data"),
            chromium_login_db(&app_bound),
        );
        crate::crypto::document_passwords::set(Vec::new());
        assert_eq!(text(&one[0], "password"), Some("(encrypted: not this key)"));
        assert_eq!(
            text(&two[0], "password"),
            Some("(encrypted: app-bound key, not supported)")
        );
    }
}

mod browser_profiles {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{classify, read_parts, EventFilter, Input};
    use crate::case::windows_artifacts::NewArtifact;
    use crate::datasource::memory::BytesSource;

    fn rows(path: &str, bytes: Vec<u8>) -> Vec<NewArtifact> {
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &|_| None,
        };
        let role = classify(path).expect("a browser file");
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        let mut all = Vec::new();
        let rest = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |p| {
            all.extend(p)
        })
        .unwrap();
        all.extend(rest);
        all
    }

    fn text<'a>(r: &'a NewArtifact, k: &str) -> Option<&'a str> {
        r.data.get(k).and_then(|v| v.as_str())
    }

    /// `(category, name)` -> `value`, to read a profile's facts.
    fn facts(rows: &[NewArtifact]) -> std::collections::BTreeMap<(String, String), String> {
        rows.iter()
            .map(|r| {
                (
                    (
                        text(r, "category").unwrap().into(),
                        text(r, "name").unwrap().into(),
                    ),
                    text(r, "value").unwrap().into(),
                )
            })
            .collect()
    }

    const CHROME: &str = "/Users/Lucas/AppData/Local/Google/Chrome/User Data/Default";

    #[test]
    fn a_chromium_profile_tells_its_account_its_dates_and_its_settings() {
        let prefs = r#"{
            "profile": {"name": "Personne 1", "created_by_version": "123.0.6312.59",
                        "creation_time": "13344473600000000",
                        "last_engagement_time": "13345337600000000"},
            "account_info": [{"email": "lucas@example.org", "full_name": "Lucas P", "gaia": "1144"}],
            "google": {"services": {"signin": {"REFRESH_TOKEN_RECEIVED":
                       {"time": "2023-11-20T10:00:00.500Z", "value": "Successful (1144)"}}}},
            "sync": {"has_setup_completed": true, "last_synced_time": "13345424000000000"},
            "download": {"default_directory": "E:\\Downloads", "prompt_for_download": false},
            "session": {"restore_on_startup": 4, "startup_urls": ["https://a.example/", "https://b.example/"]},
            "intl": {"selected_languages": "fr-FR,fr"}
        }"#;
        let r = rows(&format!("{CHROME}/Preferences"), prefs.as_bytes().to_vec());
        let f = facts(&r);
        assert_eq!(f[&("account".into(), "email".into())], "lucas@example.org");
        assert_eq!(f[&("account".into(), "full_name".into())], "Lucas P");
        assert_eq!(
            f[&("download".into(), "download_directory".into())],
            "E:\\Downloads"
        );
        assert_eq!(
            f[&("startup".into(), "start_pages".into())],
            "https://a.example/, https://b.example/"
        );
        assert_eq!(
            f[&("profile".into(), "created".into())],
            "version 123.0.6312.59"
        );
        let at = |name: &str| {
            r.iter()
                .find(|x| text(x, "name") == Some(name))
                .and_then(|x| x.occurred.as_deref())
        };
        assert_eq!(at("created"), Some("2023-11-14 22:13:20"));
        assert_eq!(at("refresh_token_received"), Some("2023-11-20 10:00:00"));
        assert_eq!(at("last_synced"), Some("2023-11-25 22:13:20"));
        assert!(r
            .iter()
            .all(|x| text(x, "web_browser") == Some("Chrome")
                && text(x, "profile") == Some("Default")));
        // A `Preferences` file of some other program has none of it.
        assert!(rows(
            &format!("{CHROME}/Preferences"),
            br#"{"theme": "dark"}"#.to_vec()
        )
        .is_empty());
        assert!(rows(&format!("{CHROME}/Preferences"), b"not json".to_vec()).is_empty());
    }

    #[test]
    fn the_extensions_are_dated_by_their_installation_and_the_profiles_listed() {
        let secure = r#"{"extensions": {"settings": {
            "ghbmnnjooekpmoecnnnilnnbdlolhkhi": {
                "first_install_time": "13344473606000000", "last_update_time": "13344473606000000",
                "from_webstore": true, "state": 1, "was_installed_by_default": true,
                "manifest": {"name": "Google Docs hors connexion", "version": "1.75.4"}},
            "abc": {"first_install_time": "13367000000000000", "last_update_time": "13367100000000000",
                    "from_webstore": false, "state": 0}}}}"#;
        let r = rows(
            &format!("{CHROME}/Secure Preferences"),
            secure.as_bytes().to_vec(),
        );
        assert_eq!(r.len(), 2);
        let docs = r
            .iter()
            .find(|x| text(x, "name") == Some("Google Docs hors connexion"))
            .unwrap();
        assert_eq!(docs.occurred.as_deref(), Some("2023-11-14 22:13:26"));
        assert_eq!(
            text(docs, "value"),
            Some("id ghbmnnjooekpmoecnnnilnnbdlolhkhi; version 1.75.4; web store; installed by default; enabled")
        );
        let abc = r.iter().find(|x| text(x, "name") == Some("abc")).unwrap();
        assert!(text(abc, "value")
            .unwrap()
            .contains("not from the web store"));
        assert!(text(abc, "value").unwrap().contains("state 0"));
        assert!(text(abc, "value").unwrap().contains("updated 2024-"));

        let local = r#"{"profile": {"info_cache": {
            "Default": {"name": "Personne 1", "user_name": "lucas@example.org", "gaia_name": "Lucas",
                        "active_time": 1700000000.7},
            "Profile 2": {"name": "Travail"}}}, "os_crypt": {"encrypted_key": "x"}}"#;
        let r = rows(
            "/Users/Lucas/AppData/Local/Google/Chrome/User Data/Local State",
            local.as_bytes().to_vec(),
        );
        assert_eq!(r.len(), 2);
        let default = r
            .iter()
            .find(|x| text(x, "name") == Some("Default"))
            .unwrap();
        assert_eq!(
            text(default, "value"),
            Some("Personne 1; lucas@example.org; Lucas")
        );
        assert_eq!(default.occurred.as_deref(), Some("2023-11-14 22:13:20"));
    }

    #[test]
    fn a_firefox_profile_gives_its_settings_and_a_mail_profile_none() {
        let prefs = "user_pref(\"browser.startup.homepage\", \"https://example.org\");\n\
                     user_pref(\"services.sync.username\", \"lucas@example.org\");\n\
                     user_pref(\"extensions.lastAppVersion\", \"128.0\");\n\
                     user_pref(\"app.update.lastUpdateTime.background-update-timer\", 1700000000);\n\
                     user_pref(\"network.proxy.type\", 1);\n";
        let path =
            "/Users/Lucas/AppData/Roaming/Mozilla/Firefox/Profiles/x.default-release/prefs.js";
        let r = rows(path, prefs.as_bytes().to_vec());
        let f = facts(&r);
        assert_eq!(
            f[&("account".into(), "sync_account".into())],
            "lucas@example.org"
        );
        assert_eq!(
            f[&("startup".into(), "homepage".into())],
            "https://example.org"
        );
        assert_eq!(f[&("network".into(), "proxy_type".into())], "1");
        let update = r
            .iter()
            .find(|x| text(x, "name") == Some("update_background-update-timer"))
            .unwrap();
        assert_eq!(update.occurred.as_deref(), Some("2023-11-14 22:13:20"));
        assert!(r.iter().all(|x| text(x, "web_browser") == Some("Firefox")));
        // A mail client's `prefs.js` (renamed folder: no `thunderbird` in the path).
        let mail = format!("{prefs}user_pref(\"mail.account.account1.server\", \"server1\");\n");
        assert!(rows("/Users/Lucas/Documents/profile/prefs.js", mail.into_bytes()).is_empty());
    }

    #[test]
    fn the_most_visited_sites_come_in_rank_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE top_sites(url TEXT NOT NULL PRIMARY KEY,url_rank INTEGER NOT NULL,title TEXT NOT NULL);
             INSERT INTO top_sites VALUES ('https://b.example/', 1, 'B'), ('https://a.example/', 0, '');",
        )
        .unwrap();
        drop(conn);
        let r = rows(&format!("{CHROME}/Top Sites"), std::fs::read(path).unwrap());
        let urls: Vec<_> = r.iter().filter_map(|x| text(x, "url")).collect();
        assert_eq!(urls, ["https://a.example/", "https://b.example/"]);
        assert_eq!(r[0].data["rank"], 1);
        assert_eq!(text(&r[1], "title"), Some("B"));
    }

    #[test]
    fn what_was_typed_in_the_address_bar_comes_with_when_and_how_often() {
        let db = |sql: &str| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("db");
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(sql).unwrap();
            drop(conn);
            std::fs::read(path).unwrap()
        };
        let shortcuts = db(
            "CREATE TABLE omni_box_shortcuts (id VARCHAR PRIMARY KEY, text VARCHAR, fill_into_edit VARCHAR,
                url VARCHAR, document_type INTEGER, contents VARCHAR, contents_class VARCHAR, description VARCHAR,
                description_class VARCHAR, transition INTEGER, type INTEGER, keyword VARCHAR,
                last_access_time INTEGER, number_of_hits INTEGER);
             INSERT INTO omni_box_shortcuts VALUES ('a', 'exemple', 'exemple', 'https://www.example.org/', 0,
                'exemple', '', 'Exemple', '', 1, 2, '', 13344473600000000, 3);",
        );
        let r = rows(&format!("{CHROME}/Shortcuts"), shortcuts);
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "typed_text"), Some("exemple"));
        assert_eq!(text(&r[0], "url"), Some("https://www.example.org/"));
        assert_eq!(text(&r[0], "title"), Some("Exemple"));
        assert_eq!(r[0].data["times_used"], 3);
        assert_eq!(r[0].occurred.as_deref(), Some("2023-11-14 22:13:20"));
        assert_eq!(text(&r[0], "file"), Some("Shortcuts"));
        let predictor = db(
            "CREATE TABLE network_action_predictor (id TEXT PRIMARY KEY, user_text TEXT, url TEXT,
                number_of_hits INTEGER, number_of_misses INTEGER);
             INSERT INTO network_action_predictor VALUES ('a', 'm', 'https://example.org/', 0, 1);",
        );
        let r = rows(&format!("{CHROME}/Network Action Predictor"), predictor);
        assert_eq!(text(&r[0], "typed_text"), Some("m"));
        assert_eq!(r[0].data["misses"], 1);
        assert!(!r[0].data.contains_key("times_used"));
        assert_eq!(r[0].occurred, None);
        // A `Shortcuts` file of some other program is no table of the omnibox.
        assert!(rows(&format!("{CHROME}/Shortcuts"), db("CREATE TABLE t (x)")).is_empty());
    }

    #[test]
    fn the_pages_a_browser_has_an_icon_for_outlive_the_history() {
        let db = |sql: &str| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("db");
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(sql).unwrap();
            drop(conn);
            std::fs::read(path).unwrap()
        };
        let chromium = db(
            "CREATE TABLE favicons (id INTEGER PRIMARY KEY, url LONGVARCHAR NOT NULL, icon_type INTEGER);
             CREATE TABLE icon_mapping (id INTEGER PRIMARY KEY, page_url LONGVARCHAR NOT NULL, icon_id INTEGER,
                page_url_type INTEGER);
             CREATE TABLE favicon_bitmaps (id INTEGER PRIMARY KEY, icon_id INTEGER NOT NULL, last_updated INTEGER,
                image_data BLOB, width INTEGER, height INTEGER, last_requested INTEGER);
             INSERT INTO favicons VALUES (1, 'https://a.example/favicon.ico', 1);
             INSERT INTO icon_mapping VALUES (1, 'https://a.example/page', 1, 0), (2, 'https://b.example/', 9, 0);
             INSERT INTO favicon_bitmaps VALUES (1, 1, 13344473600000000, x'00', 16, 16, 0),
                (2, 1, 13344472000000000, x'00', 32, 32, 0);",
        );
        let r = rows(&format!("{CHROME}/Favicons"), chromium);
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "url"), Some("https://a.example/page"));
        assert_eq!(
            text(&r[0], "icon_url"),
            Some("https://a.example/favicon.ico")
        );
        // The latest of the icon's bitmaps.
        assert_eq!(r[0].occurred.as_deref(), Some("2023-11-14 22:13:20"));
        // An icon the file no longer has: the page is still known.
        assert_eq!(text(&r[1], "url"), Some("https://b.example/"));
        assert_eq!(text(&r[1], "icon_url"), None);
        let firefox = db(
            "CREATE TABLE moz_icons (id INTEGER PRIMARY KEY, icon_url TEXT NOT NULL);
             CREATE TABLE moz_pages_w_icons (id INTEGER PRIMARY KEY, page_url TEXT NOT NULL);
             CREATE TABLE moz_icons_to_pages (page_id INTEGER NOT NULL, icon_id INTEGER NOT NULL);
             INSERT INTO moz_icons VALUES (5, 'https://c.example/i.png');
             INSERT INTO moz_pages_w_icons VALUES (7, 'https://c.example/p');
             INSERT INTO moz_icons_to_pages VALUES (7, 5);",
        );
        let r = rows(
            "/Users/Lucas/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/favicons.sqlite",
            firefox,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "icon_url"), Some("https://c.example/i.png"));
    }

    #[test]
    fn safari_tells_its_own_top_sites_and_the_tabs_of_the_other_devices() {
        let plist = |body: &str| {
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
                 <key>TopSites</key><array>{body}</array></dict></plist>"
            )
            .into_bytes()
        };
        let site = |url: &str, title: &str, built_in: bool| {
            format!(
                "<dict><key>TopSiteIsBuiltIn</key><{b}/><key>TopSiteTitle</key><string>{title}</string>\
                 <key>TopSiteURLString</key><string>{url}</string></dict>",
                b = if built_in { "true" } else { "false" }
            )
        };
        let body = format!(
            "{}{}",
            site("https://www.apple.com/", "Apple", true),
            site("https://forum.example/", "Forum", false)
        );
        let r = rows("/Users/claire/Library/Safari/TopSites.plist", plist(&body));
        assert_eq!(r.len(), 1, "the built-in site is left out");
        assert_eq!(text(&r[0], "url"), Some("https://forum.example/"));
        assert_eq!(r[0].data["rank"], 2);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE cloud_tab_devices (device_uuid TEXT PRIMARY KEY NOT NULL, system_fields BLOB NOT NULL,
                device_name TEXT, has_duplicate_device_name BOOLEAN DEFAULT 0, is_ephemeral_device BOOLEAN DEFAULT 0,
                last_modified REAL NOT NULL);
             CREATE TABLE cloud_tabs (tab_uuid TEXT PRIMARY KEY NOT NULL, system_fields BLOB NOT NULL,
                device_uuid TEXT NOT NULL, position BLOB NOT NULL, title TEXT, url TEXT NOT NULL,
                is_showing_reader BOOLEAN DEFAULT 0, is_pinned BOOLEAN DEFAULT 0);
             INSERT INTO cloud_tab_devices VALUES ('D1', x'00', 'iPhone de Lucas', 0, 0, 628000000.0);
             INSERT INTO cloud_tabs VALUES ('T1', x'00', 'D1', x'00', 'Facture', 'https://shop.example/f', 0, 1);",
        )
        .unwrap();
        drop(conn);
        let r = rows(
            "/Users/claire/Library/Safari/CloudTabs.db",
            std::fs::read(path).unwrap(),
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "url"), Some("https://shop.example/f"));
        assert_eq!(text(&r[0], "file"), Some("CloudTabs.db: iPhone de Lucas"));
        assert_eq!(text(&r[0], "session_closed"), Some("pinned"));
        assert_eq!(r[0].occurred.as_deref(), Some("2020-11-25 12:26:40"));
    }
}

mod macos_artifacts {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{classify, read_parts, EventFilter, Input, Role};
    use crate::case::windows_artifacts::NewArtifact;
    use crate::datasource::memory::BytesSource;

    fn rows(path: &str, bytes: Vec<u8>) -> Vec<NewArtifact> {
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &|_| None,
        };
        let role = classify(path).expect("a macOS file");
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        let mut all = Vec::new();
        let rest = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |p| {
            all.extend(p)
        })
        .unwrap();
        all.extend(rest);
        all
    }

    /// [`rows`] for a file that may be refused.
    fn try_rows(path: &str, bytes: Vec<u8>) -> Result<Vec<NewArtifact>, String> {
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &|_| None,
        };
        let role = classify(path).expect("a macOS file");
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        let mut all = Vec::new();
        let rest = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |p| {
            all.extend(p)
        })?;
        all.extend(rest);
        Ok(all)
    }

    /// Every macOS file under `FORENSICS_MACOS_DIR` (a volume's files copied
    /// with their paths), read: rows by artefact, and what a few look like.
    #[test]
    #[ignore]
    fn real_macos_tree() {
        let _passwords = crate::crypto::document_passwords::test_guard();
        let Ok(root) = std::env::var("FORENSICS_MACOS_DIR") else {
            return;
        };
        let only = std::env::var("FORENSICS_MACOS_KIND").ok();
        // The case's passwords (keychains), separated by `:`.
        if let Ok(p) = std::env::var("FORENSICS_MACOS_PASSWORDS") {
            crate::crypto::document_passwords::set(p.split(':').map(String::from).collect());
        }
        let mut counts: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
        let mut shown: std::collections::BTreeMap<String, usize> = Default::default();
        // For each kind, how many rows have each field (the real data's coverage).
        let mut coverage: std::collections::BTreeMap<
            String,
            std::collections::BTreeMap<String, usize>,
        > = Default::default();
        let mut stack = vec![std::path::PathBuf::from(&root)];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = e.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let virtual_path = path.to_string_lossy().replacen(&root, "", 1);
                let Some(role) = classify(&virtual_path) else {
                    continue;
                };
                if !matches!(role, Role::Macos(_)) {
                    continue;
                }
                let bytes = std::fs::read(&path).unwrap();
                let wal = std::fs::read(format!("{}-wal", path.display())).ok();
                let input = Input {
                    path: &virtual_path,
                    source: Arc::new(BytesSource::new(bytes)),
                    sibling: &|_| {
                        wal.clone().map(|w| {
                            Arc::new(BytesSource::new(w)) as Arc<dyn crate::datasource::DataSource>
                        })
                    },
                };
                let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
                let mut all = Vec::new();
                let rest = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |p| {
                    all.extend(p)
                });
                match rest {
                    Ok(r) => all.extend(r),
                    Err(e) => {
                        println!("{virtual_path}: {e}");
                        continue;
                    }
                }
                for a in all {
                    if only.as_deref().is_some_and(|k| k != a.kind) {
                        continue;
                    }
                    for key in a.data.keys() {
                        *coverage
                            .entry(a.kind.clone())
                            .or_default()
                            .entry(key.clone())
                            .or_default() += 1;
                    }
                    let c = counts.entry(a.kind.clone()).or_default();
                    c.0 += 1;
                    c.1 += usize::from(a.occurred.is_some());
                    let n = shown.entry(a.kind.clone()).or_default();
                    if *n < 4 {
                        *n += 1;
                        println!("  {} {:?} {:?}", a.kind, a.occurred, a.data);
                    }
                }
            }
        }
        for (kind, (rows, dated)) in counts {
            println!("{kind}: {rows} rows, {dated} dated");
            if let Some(fields) = coverage.get(&kind) {
                println!("  fields: {fields:?}");
            }
        }
    }

    fn text<'a>(r: &'a NewArtifact, k: &str) -> Option<&'a str> {
        r.data.get(k).and_then(|v| v.as_str())
    }

    fn plist(body: &str) -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
             \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">{body}</plist>"
        )
        .into_bytes()
    }

    fn database(sql: &str) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        std::fs::read(path).unwrap()
    }

    #[test]
    fn the_files_are_told_by_their_paths() {
        for (path, kind) in [
            (
                "/Users/a/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
                "macos.quarantine",
            ),
            (
                "/Library/Receipts/InstallHistory.plist",
                "macos.install_history",
            ),
            ("/Users/a/.zsh_history", "macos.shell_history"),
            ("/Users/a/.zsh_sessions/ABC.history", "macos.shell_history"),
            ("/Users/a/.bash_history", "macos.shell_history"),
            (
                "/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist",
                "macos.wifi_networks",
            ),
            (
                "/Library/Preferences/com.apple.wifi.known-networks.plist",
                "macos.wifi_networks",
            ),
            (
                "/Library/Preferences/com.apple.Bluetooth.plist",
                "macos.bluetooth",
            ),
            (
                "/Library/Preferences/com.apple.TimeMachine.plist",
                "macos.time_machine",
            ),
            (
                "/Library/Preferences/com.apple.loginwindow.plist",
                "macos.login_window",
            ),
            (
                "/Library/Preferences/.GlobalPreferences.plist",
                "macos.regional",
            ),
            (
                "/Users/a/Library/Preferences/.GlobalPreferences.plist",
                "macos.regional",
            ),
            (
                "/Users/a/Library/Preferences/ByHost/.GlobalPreferences.ABC.plist",
                "macos.regional",
            ),
            (
                "/Library/Preferences/com.apple.HIToolbox.plist",
                "macos.regional",
            ),
            (
                "/Users/a/Library/Preferences/com.apple.menuextra.clock.plist",
                "macos.regional",
            ),
            (
                "/Library/Preferences/com.apple.SoftwareUpdate.plist",
                "macos.software_update",
            ),
            (
                "/Users/a/Library/Preferences/com.apple.SetupAssistant.plist",
                "macos.setup",
            ),
            (
                "/Users/a/Library/Preferences/ByHost/com.apple.loginwindow.ABC.plist",
                "macos.login_window",
            ),
            (
                "/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist",
                "macos.network_interfaces",
            ),
            (
                "/private/var/db/dslocal/nodes/Default/users/a.plist",
                "macos.accounts",
            ),
            (
                "/Users/a/Library/Application Support/Knowledge/knowledgeC.db",
                "macos.knowledgec",
            ),
        ] {
            assert_eq!(classify(path).map(Role::kinds), Some(&[kind][..]), "{path}");
        }
        // Not macOS's: a loginwindow of nothing, a history with another name, a history out of any session.
        assert!(classify("/Users/a/Documents/InstallHistory.plist").is_none());
        assert!(classify("/Users/a/Documents/x.history").is_none());
    }

    #[test]
    fn a_quarantine_database_gives_what_was_downloaded_from_where() {
        let db = database(
            "CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT PRIMARY KEY NOT NULL, LSQuarantineTimeStamp REAL,
                LSQuarantineAgentBundleIdentifier TEXT, LSQuarantineAgentName TEXT, LSQuarantineDataURLString TEXT,
                LSQuarantineSenderName TEXT, LSQuarantineSenderAddress TEXT, LSQuarantineTypeNumber INTEGER,
                LSQuarantineOriginTitle TEXT, LSQuarantineOriginURLString TEXT, LSQuarantineOriginAlias BLOB);
             INSERT INTO LSQuarantineEvent VALUES ('E1', 628000000.5, 'com.apple.Safari', 'Safari',
                'https://dl.example/x.dmg', NULL, NULL, 0, NULL, 'https://example/page', NULL),
                ('E2', 628000100, 'com.apple.mail', 'Mail', NULL, 'Jean', 'jean@example.org', 2, 'Facture', NULL, NULL);",
        );
        let r = rows(
            "/Users/a/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
            db,
        );
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].occurred.as_deref(), Some("2020-11-25 12:26:40"));
        assert_eq!(
            text(&r[0], "download_url"),
            Some("https://dl.example/x.dmg")
        );
        assert_eq!(text(&r[0], "origin_kind"), Some("web download"));
        assert_eq!(text(&r[1], "origin_kind"), Some("e-mail attachment"));
        assert_eq!(text(&r[1], "sender_address"), Some("jean@example.org"));
        assert_eq!(text(&r[1], "origin_title"), Some("Facture"));
    }

    #[test]
    fn a_quarantine_event_deleted_from_the_database_is_still_listed_and_marked() {
        let mut sql = String::from(
            "PRAGMA secure_delete=OFF;
             CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT PRIMARY KEY NOT NULL, LSQuarantineTimeStamp REAL,
                LSQuarantineAgentBundleIdentifier TEXT, LSQuarantineAgentName TEXT, LSQuarantineDataURLString TEXT,
                LSQuarantineSenderName TEXT, LSQuarantineSenderAddress TEXT, LSQuarantineTypeNumber INTEGER,
                LSQuarantineOriginTitle TEXT, LSQuarantineOriginURLString TEXT, LSQuarantineOriginAlias BLOB);",
        );
        for i in 1..=300 {
            sql.push_str(&format!(
                "INSERT INTO LSQuarantineEvent VALUES ('E{i}', {}.0, 'com.apple.Safari', 'Safari',
                    'https://dl.example/file-{i}.dmg', NULL, NULL, 0, NULL, NULL, NULL);",
                628_000_000 + i
            ));
        }
        // Apart from one another: each is a free block of its own, whose first
        // column -- here a text -- was overwritten with the block's link.
        sql.push_str("DELETE FROM LSQuarantineEvent WHERE rowid IN (4, 8, 12, 16, 20, 24);");
        let r = rows(
            "/Users/a/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
            database(&sql),
        );
        let live: Vec<_> = r.iter().filter(|a| text(a, "deleted").is_none()).collect();
        assert_eq!(live.len(), 294);
        let gone: Vec<_> = r
            .iter()
            .filter_map(|a| text(a, "download_url").filter(|_| text(a, "deleted").is_some()))
            .collect();
        assert!(gone.contains(&"https://dl.example/file-4.dmg"), "{gone:?}");
        assert!(live
            .iter()
            .all(|a| text(a, "download_url") != Some("https://dl.example/file-4.dmg")));
    }

    #[test]
    fn the_install_history_gives_each_installation_dated() {
        let p = plist(
            "<array><dict><key>date</key><date>2020-09-13T12:26:40Z</date><key>displayName</key><string>macOS 11.0.1</string>\
             <key>displayVersion</key><string>11.0.1</string><key>processName</key><string>softwareupdated</string></dict>\
             <dict><key>date</key><date>2020-10-01T09:00:00Z</date><key>displayName</key><string>Skype</string>\
             <key>packageIdentifiers</key><array><string>com.skype.pkg</string></array></dict></array>",
        );
        let r = rows("/Library/Receipts/InstallHistory.plist", p);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].occurred.as_deref(), Some("2020-09-13 12:26:40"));
        assert_eq!(text(&r[0], "process"), Some("softwareupdated"));
        assert_eq!(r[1].data["packages"], serde_json::json!(["com.skype.pkg"]));
    }

    #[test]
    fn the_shell_history_is_dated_when_the_shell_dated_it() {
        let zsh = ": 1600000000:0;ls -la\n: 1600000044:3;git commit -m \\\nfix\nplain\n";
        let r = rows("/Users/a/.zsh_history", zsh.as_bytes().to_vec());
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].occurred.as_deref(), Some("2020-09-13 12:26:40"));
        assert_eq!(text(&r[0], "command"), Some("ls -la"));
        // A command on two lines is one.
        assert_eq!(text(&r[1], "command"), Some("git commit -m \\\nfix"));
        assert_eq!(r[2].occurred, None);
        assert_eq!(text(&r[2], "shell"), Some("zsh"));
        let bash = "#1600000000\nsudo ls\nexit\n";
        let r = rows("/Users/a/.bash_history", bash.as_bytes().to_vec());
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].occurred.as_deref(), Some("2020-09-13 12:26:40"));
        assert_eq!(r[1].occurred, None);
        assert_eq!(text(&r[1], "shell"), Some("bash"));
    }

    #[test]
    fn the_wifi_networks_come_from_both_layouts() {
        let old = plist(
            "<dict><key>KnownNetworks</key><dict><key>wifi.ssid.A</key><dict><key>SSIDString</key><string>Livebox-0000</string>\
             <key>SecurityType</key><string>WPA2 Personal</string><key>LastConnected</key><date>2020-09-13T16:00:00Z</date>\
             <key>PersonalHotspot</key><false/></dict></dict><key>PreferredOrder</key><array><string>wifi.ssid.A</string></array></dict>",
        );
        let r = rows(
            "/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist",
            old,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(
            (text(&r[0], "ssid"), text(&r[0], "security")),
            (Some("Livebox-0000"), Some("WPA2 Personal"))
        );
        assert_eq!(r[0].occurred.as_deref(), Some("2020-09-13 16:00:00"));
        assert_eq!(r[0].data["order"], 1);
        let new = plist(
            "<dict><key>wifi.network.ssid.Cafe</key><dict><key>SSID</key><data>Q2Fm6Q==</data>\
             <key>AddedAt</key><date>2024-01-02T03:04:05Z</date><key>JoinedByUserAt</key><date>2024-01-03T00:00:00Z</date>\
             <key>SupportedSecurityTypes</key><string>WPA2 Personal</string><key>PersonalHotspot</key><true/></dict></dict>",
        );
        let r = rows(
            "/Library/Preferences/com.apple.wifi.known-networks.plist",
            new,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "ssid"), Some("Caf\u{fffd}"));
        assert_eq!(r[0].occurred.as_deref(), Some("2024-01-03 00:00:00"));
        assert_eq!(text(&r[0], "hotspot"), Some("yes"));
    }

    #[test]
    fn the_bluetooth_devices_the_machine_met_are_listed_with_those_paired() {
        let p = plist(
            "<dict><key>DeviceCache</key><dict><key>aa-bb-cc-dd-ee-ff</key><dict><key>Name</key><string>AirPods</string>\
             <key>LastInquiryUpdate</key><date>2020-09-13T10:00:00Z</date><key>InquiryRSSI</key><integer>-60</integer></dict>\
             <key>11-22-33-44-55-66</key><dict><key>Name</key><string>Souris</string></dict></dict>\
             <key>PairedDevices</key><array><string>aa-bb-cc-dd-ee-ff</string></array></dict>",
        );
        let mut r = rows("/Library/Preferences/com.apple.Bluetooth.plist", p);
        r.sort_by_key(|x| text(x, "address").map(String::from));
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[1], "address"), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(
            (text(&r[1], "name"), text(&r[1], "paired")),
            (Some("AirPods"), Some("yes"))
        );
        assert_eq!(text(&r[0], "paired"), Some("no"));
        assert_eq!(r[1].data["rssi"], -60);
        assert_eq!(r[1].occurred.as_deref(), Some("2020-09-13 10:00:00"));
    }

    #[test]
    fn time_machine_gives_its_backups_and_what_it_leaves_out() {
        let p = plist(
            "<dict><key>Destinations</key><array><dict><key>DestinationID</key><string>D1</string>\
             <key>BytesUsed</key><integer>100</integer><key>BytesAvailable</key><integer>900</integer>\
             <key>FilesystemTypeName</key><string>apfs</string><key>LastKnownEncryptionState</key><string>NotEncrypted</string>\
             <key>SnapshotDates</key><array><date>2020-10-01T08:00:00Z</date><date>2020-10-02T08:00:00Z</date></array></dict></array>\
             <key>LocalizedDiskImageVolumeName</key><string>Sauvegardes</string>\
             <key>SkipPaths</key><array><string>/Users/a/Secret</string></array></dict>",
        );
        let r = rows("/Library/Preferences/com.apple.TimeMachine.plist", p);
        let by = |e: &str| r.iter().filter(|x| text(x, "event") == Some(e)).count();
        assert_eq!((by("backup"), by("destination"), by("excluded")), (2, 1, 1));
        let backup = r
            .iter()
            .find(|x| text(x, "event") == Some("backup"))
            .unwrap();
        assert_eq!(backup.occurred.as_deref(), Some("2020-10-01 08:00:00"));
        assert_eq!(text(backup, "destination"), Some("Sauvegardes"));
        assert_eq!(backup.data["bytes_used"], 100);
    }

    #[test]
    fn the_login_window_says_who_logged_in_last_and_what_reopens() {
        let p = plist(
            "<dict><key>lastUserName</key><string>claire</string><key>OptimizerLastRunForSystem</key><integer>5</integer>\
             <key>lastLoginPanic</key><real>628000000.0</real><key>TALAppsToRelaunchAtLogin</key><array>\
             <dict><key>BundleID</key><string>com.apple.Safari</string><key>Path</key><string>/Applications/Safari.app</string>\
             <key>BackgroundState</key><integer>2</integer></dict></array></dict>",
        );
        let r = rows(
            "/Users/claire/Library/Preferences/ByHost/com.apple.loginwindow.ABC.plist",
            p,
        );
        let of = |s: &str| r.iter().find(|x| text(x, "setting") == Some(s)).unwrap();
        assert_eq!(text(of("lastUserName"), "value"), Some("claire"));
        assert_eq!(text(of("lastUserName"), "scope"), Some("user"));
        assert_eq!(
            text(of("relaunch_at_login"), "value"),
            Some("com.apple.Safari (/Applications/Safari.app), hidden")
        );
        assert_eq!(
            of("lastLoginPanic").occurred.as_deref(),
            Some("2020-11-25 12:26:40")
        );
        // The optimiser's numbers are noise.
        assert!(r
            .iter()
            .all(|x| text(x, "setting") != Some("OptimizerLastRunForSystem")));
    }

    #[test]
    fn language_region_time_zone_and_keyboard_are_listed_by_scope() {
        let g = plist(
            "<dict><key>AppleLanguages</key><array><string>fr-FR</string><string>en</string></array>\
             <key>AppleLocale</key><string>fr_FR</string><key>AppleMeasurementUnits</key><string>Centimeters</string>\
             <key>AppleTemperatureUnit</key><string>Celsius</string>\
             <key>com.apple.preferences.timezone.selected_city</key><dict><key>TimeZoneName</key><string>Europe/Paris</string>\
             <key>Latitude</key><real>48.85</real><key>Longitude</key><real>2.35</real></dict></dict>",
        );
        let r = rows("/Library/Preferences/.GlobalPreferences.plist", g);
        let of = |s: &str| r.iter().find(|x| text(x, "setting") == Some(s)).unwrap();
        assert_eq!(text(of("languages (in order)"), "value"), Some("fr-FR, en"));
        assert_eq!(text(of("locale"), "value"), Some("fr_FR"));
        assert_eq!(text(of("locale"), "scope"), Some("system"));
        assert_eq!(text(of("time zone"), "value"), Some("Europe/Paris"));
        assert_eq!(text(of("time zone"), "category"), Some("time zone"));
        assert_eq!(text(of("temperature unit"), "value"), Some("Celsius"));
        let k = plist(
            "<dict><key>AppleEnabledInputSources</key><array><dict><key>InputSourceKind</key><string>Keyboard Layout</string>\
             <key>KeyboardLayout ID</key><integer>0</integer><key>KeyboardLayout Name</key><string>French</string></dict></array>\
             <key>AppleCurrentKeyboardLayoutInputSourceID</key><string>com.apple.keylayout.French</string></dict>",
        );
        let r = rows("/Users/a/Library/Preferences/com.apple.HIToolbox.plist", k);
        let of = |s: &str| r.iter().find(|x| text(x, "setting") == Some(s)).unwrap();
        assert_eq!(text(of("enabled input sources"), "value"), Some("French"));
        assert_eq!(text(of("enabled input sources"), "scope"), Some("user"));
        assert_eq!(
            text(of("current keyboard layout"), "value"),
            Some("com.apple.keylayout.French")
        );
    }

    #[test]
    fn the_software_update_says_when_it_looked_and_what_it_offered() {
        let p = plist(
            "<dict><key>LastSuccessfulDate</key><date>2025-11-02T10:00:00Z</date>\
             <key>AutomaticDownload</key><true/>\
             <key>RecommendedUpdates</key><array><dict><key>Display Name</key><string>macOS Sequoia</string>\
             <key>Display Version</key><string>15.1</string><key>Product Key</key><string>072-1</string></dict></array>\
             <key>FirstOfferDateDictionary</key><dict><key>MSU_UPDATE_24A</key><date>2025-10-30T08:00:00Z</date></dict></dict>",
        );
        let r = rows("/Library/Preferences/com.apple.SoftwareUpdate.plist", p);
        let of = |s: &str| r.iter().find(|x| text(x, "setting") == Some(s)).unwrap();
        assert_eq!(
            of("LastSuccessfulDate").occurred.as_deref(),
            Some("2025-11-02 10:00:00")
        );
        assert_eq!(text(of("AutomaticDownload"), "value"), Some("yes"));
        assert_eq!(
            text(of("update offered"), "value"),
            Some("macOS Sequoia 15.1 [072-1]")
        );
        assert_eq!(
            of("update first offered").occurred.as_deref(),
            Some("2025-10-30 08:00:00")
        );
    }

    #[test]
    fn the_first_setup_gives_its_date_and_version() {
        let p = plist(
            "<dict><key>InitialAccountSetupDate</key><date>2026-01-02T03:04:05Z</date>\
             <key>InitialSetupProductVersion</key><string>26.0</string>\
             <key>DidSeeSiriSetup</key><true/><key>SomeList</key><array><string>x</string></array></dict>",
        );
        let r = rows(
            "/Users/a/Library/Preferences/com.apple.SetupAssistant.plist",
            p,
        );
        let of = |s: &str| r.iter().find(|x| text(x, "setting") == Some(s)).unwrap();
        assert_eq!(
            of("InitialAccountSetupDate").occurred.as_deref(),
            Some("2026-01-02 03:04:05")
        );
        assert_eq!(
            text(of("InitialSetupProductVersion"), "value"),
            Some("26.0")
        );
        assert_eq!(text(of("DidSeeSiriSetup"), "scope"), Some("user"));
        assert!(r.iter().all(|x| text(x, "setting") != Some("SomeList")));
    }

    #[test]
    fn utmpx_gives_the_boot_and_the_console_login() {
        let mut file = vec![0u8; 628];
        file[..10].copy_from_slice(b"utmpx-1.00");
        let record = |user: &[u8], line: &[u8], pid: i32, kind: i16, secs: i32| {
            let mut r = vec![0u8; 628];
            r[..user.len()].copy_from_slice(user);
            r[260..260 + line.len()].copy_from_slice(line);
            r[292..296].copy_from_slice(&pid.to_le_bytes());
            r[296..298].copy_from_slice(&kind.to_le_bytes());
            r[300..304].copy_from_slice(&secs.to_le_bytes());
            r
        };
        file.extend(record(b"", b"", 1, 2, 1_700_000_000));
        file.extend(record(b"admin", b"console", 463, 7, 1_700_000_100));
        file.extend(record(b"", b"", 0, 0, 0));
        let r = rows("/private/var/run/utmpx", file);
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[1], "user"), Some("admin"));
        assert_eq!(text(&r[1], "event"), Some("login"));
        assert_eq!(text(&r[1], "line"), Some("console"));
        assert_eq!(r[1].occurred.as_deref(), Some("2023-11-14 22:15:00"));
        assert_eq!(text(&r[0], "event"), Some("boot"));
    }

    #[test]
    fn a_deleted_users_home_names_the_deleted_account() {
        let r = rows("/Users/Deleted Users/claire.dmg", b"anything".to_vec());
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "name"), Some("claire"));
        assert_eq!(text(&r[0], "account_type"), Some("deleted"));
    }

    #[test]
    fn the_login_window_names_those_who_logged_in() {
        let p = plist(
            "<dict><key>RecentUsers</key><array><string>admin</string><string>gone</string></array>\
             <key>AccountInfo</key><dict><key>FirstLogins</key><dict><key>admin</key><integer>1</integer>\
             <key>gone</key><integer>1</integer></dict><key>OnConsole</key><dict/></dict></dict>",
        );
        let r = rows("/Library/Preferences/com.apple.loginwindow.plist", p);
        let values = |s: &str| {
            r.iter()
                .filter(|x| text(x, "setting") == Some(s))
                .filter_map(|x| text(x, "value"))
                .collect::<Vec<_>>()
        };
        assert_eq!(values("recent_user"), ["admin", "gone"]);
        assert_eq!(values("first_login"), ["admin", "gone"]);
    }

    #[test]
    fn the_network_interfaces_have_their_hardware_addresses() {
        let p = plist(
            "<dict><key>Interfaces</key><array><dict><key>BSD Name</key><string>en0</string><key>IOBuiltin</key><true/>\
             <key>IOMACAddress</key><data>AgAAAAAH</data><key>SCNetworkInterfaceType</key><string>Ethernet</string>\
             <key>SCNetworkInterfaceInfo</key><dict><key>UserDefinedName</key><string>Ethernet</string></dict></dict></array></dict>",
        );
        let r = rows(
            "/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist",
            p,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "mac_address"), Some("02:00:00:00:00:07"));
        assert_eq!(
            (text(&r[0], "interface"), text(&r[0], "built_in")),
            (Some("en0"), Some("yes"))
        );
    }

    #[test]
    fn a_local_account_gives_its_dates_and_never_its_hash() {
        let policy = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>creationTime</key><real>1600000000.5</real>\
                      <key>failedLoginCount</key><integer>2</integer><key>failedLoginTimestamp</key><real>1600000500</real>\
                      <key>passwordLastSetTime</key><real>1600000044</real></dict></plist>";
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(policy);
        let p = plist(&format!(
            "<dict><key>name</key><array><string>camille</string></array><key>realname</key><array><string>Camille</string></array>\
             <key>uid</key><array><string>501</string></array><key>home</key><array><string>/Users/camille</string></array>\
             <key>shell</key><array><string>/bin/zsh</string></array><key>hint</key><array><string>le chat</string></array>\
             <key>accountPolicyData</key><array><data>{b64}</data></array>\
             <key>authentication_authority</key><array><string>;ShadowHash;HASHLIST:&lt;SALTED&gt;</string><string>;SecureToken;</string></array>\
             <key>ShadowHashData</key><array><data>AAAA</data></array></dict>"
        ));
        let r = rows(
            "/private/var/db/dslocal/nodes/Default/users/camille.plist",
            p,
        );
        assert_eq!(r.len(), 1);
        let a = &r[0];
        assert_eq!(
            (
                text(a, "name"),
                text(a, "real_name"),
                text(a, "account_type")
            ),
            (Some("camille"), Some("Camille"), Some("user"))
        );
        assert_eq!(a.data["uid"], 501);
        assert_eq!(text(a, "hint"), Some("le chat"));
        assert_eq!(a.occurred.as_deref(), Some("2020-09-13 12:26:40"));
        assert_eq!(text(a, "password_set"), Some("2020-09-13 12:27:24"));
        assert_eq!(a.data["failed_logins"], 2);
        assert_eq!(text(a, "authentication"), Some("ShadowHash, SecureToken"));
        assert!(!a.data.values().any(|v| v.to_string().contains("AAAA")));
        // A system account is not a person.
        let sys = plist("<dict><key>name</key><array><string>_www</string></array><key>uid</key><array><string>70</string></array></dict>");
        let r = rows(
            "/private/var/db/dslocal/nodes/Default/users/_www.plist",
            sys,
        );
        assert_eq!(text(&r[0], "account_type"), Some("system"));
    }

    #[test]
    fn knowledgec_gives_each_event_with_its_metadata() {
        let db = database(
            "CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, ZSTRUCTUREDMETADATA INTEGER, ZSECONDSFROMGMT INTEGER,
                ZVALUEINTEGER INTEGER, ZCREATIONDATE TIMESTAMP, ZENDDATE TIMESTAMP, ZSTARTDATE TIMESTAMP,
                ZSTREAMNAME VARCHAR, ZVALUESTRING VARCHAR);
             CREATE TABLE ZSTRUCTUREDMETADATA (Z_PK INTEGER PRIMARY KEY,
                Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN VARCHAR, Z_DKDIGITALHEALTHMETADATAKEY__WEBPAGEURL VARCHAR,
                Z_DKSAFARIHISTORYMETADATAKEY__TITLE VARCHAR);
             INSERT INTO ZSTRUCTUREDMETADATA VALUES (4, 'www.apple.com', 'https://www.apple.com/fr/', 'Apple');
             INSERT INTO ZOBJECT VALUES (1, NULL, 3600, NULL, 628000100, 628000100, 628000000, '/app/usage', 'com.apple.finder'),
                (2, 4, 3600, NULL, 628000200, 628000200, 628000150, '/app/webUsage', 'com.apple.Safari'),
                (3, NULL, 3600, 1, 628000300, 628000300, 628000300, '/display/isBacklit', NULL);",
        );
        let r = rows(
            "/Users/a/Library/Application Support/Knowledge/knowledgeC.db",
            db,
        );
        assert_eq!(r.len(), 3);
        assert_eq!(text(&r[0], "stream"), Some("/app/usage"));
        assert_eq!(
            (text(&r[0], "value"), r[0].data["seconds"].as_i64()),
            (Some("com.apple.finder"), Some(100))
        );
        assert_eq!(r[0].occurred.as_deref(), Some("2020-11-25 12:26:40"));
        assert_eq!(text(&r[1], "url"), Some("https://www.apple.com/fr/"));
        assert_eq!(
            (text(&r[1], "domain"), text(&r[1], "title")),
            (Some("www.apple.com"), Some("Apple"))
        );
        assert_eq!(text(&r[2], "value"), Some("1"));
        assert_eq!(r[1].data["utc_offset"], 3600);
    }

    /// Unlocked twice: once after the screen came on, once after a hole of the record; the
    /// screen was lit once more without the phone being unlocked (that event is there twice).
    #[test]
    fn an_iphones_knowledgec_says_when_it_was_unlocked() {
        let db = database(
            "CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, ZSTRUCTUREDMETADATA INTEGER, ZSECONDSFROMGMT INTEGER,
                ZVALUEINTEGER INTEGER, ZCREATIONDATE TIMESTAMP, ZENDDATE TIMESTAMP, ZSTARTDATE TIMESTAMP,
                ZSTREAMNAME VARCHAR, ZVALUESTRING VARCHAR);
             INSERT INTO ZOBJECT VALUES
                (1, NULL, 7200, 0, 0, 628000160, 628000100, '/device/isLocked', NULL),
                (2, NULL, 7200, 1, 0, 628000100, 628000000, '/device/isLocked', NULL),
                (3, NULL, 7200, 1, 0, 628000160, 628000096, '/display/isBacklit', NULL),
                (4, NULL, 7200, 1, 0, 628000030, 628000020, '/display/isBacklit', NULL),
                (5, NULL, 7200, 1, 0, 628000030, 628000020, '/display/isBacklit', NULL),
                (6, NULL, 7200, 0, 0, 628009060, 628009000, '/device/isLocked', NULL);",
        );
        let r = rows(
            "/filesystem1/private/var/mobile/Library/CoreDuet/Knowledge/knowledgeC.db",
            db,
        );
        let events = r.iter().filter(|r| r.kind == "ios.knowledgec");
        assert_eq!(
            events
                .map(|r| text(r, "state").unwrap())
                .collect::<Vec<_>>(),
            [
                "unlocked",
                "locked",
                "screen lit",
                "screen lit",
                "screen lit",
                "unlocked"
            ]
        );
        let u: Vec<_> = r.iter().filter(|r| r.kind == "ios.unlocks").collect();
        assert_eq!(u.len(), 3);
        assert_eq!(text(u[0], "state"), Some("unlocked"));
        assert_eq!(u[0].occurred.as_deref(), Some("2020-11-25 12:28:20"));
        assert_eq!(text(u[0], "end"), Some("2020-11-25 12:29:20"));
        assert_eq!(u[0].data["seconds"], 60);
        assert_eq!(text(u[0], "screen_on"), Some("2020-11-25 12:28:16"));
        assert_eq!(text(u[0], "locked_since"), Some("2020-11-25 12:26:40"));
        assert_eq!(text(u[1], "state"), Some("unlocked"));
        assert_eq!(
            (text(u[1], "screen_on"), text(u[1], "locked_since")),
            (None, None)
        );
        assert_eq!(text(u[2], "state"), Some("screen lit, still locked"));
        assert_eq!(text(u[2], "start"), Some("2020-11-25 12:27:00"));
    }

    /// iOS 15 and before: the levels, and a charge cut where its charger said what it was; the
    /// last one goes on.
    #[test]
    fn an_iphones_knowledgec_gives_its_battery() {
        let db = database(
            "CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, ZSTRUCTUREDMETADATA INTEGER, ZSECONDSFROMGMT INTEGER,
                ZVALUEINTEGER INTEGER, ZCREATIONDATE TIMESTAMP, ZENDDATE TIMESTAMP, ZSTARTDATE TIMESTAMP,
                ZSTREAMNAME VARCHAR, ZVALUESTRING VARCHAR);
             CREATE TABLE ZSTRUCTUREDMETADATA (Z_PK INTEGER PRIMARY KEY,
                Z_DKDEVICEBATTERYPERCENTAGEMETADATAKEY__FULLYCHARGED INTEGER,
                Z_DKDEVICEISPLUGGEDINMETADATAKEY__ADAPTERISWIRELESS INTEGER,
                Z_DKDEVICEISPLUGGEDINMETADATAKEY__ADAPTERTYPE INTEGER);
             INSERT INTO ZSTRUCTUREDMETADATA VALUES (1, 1, NULL, NULL), (2, NULL, 0, -536854524), (3, NULL, 0, -536854519);
             INSERT INTO ZOBJECT VALUES
                (1, NULL, 7200, 14, 0, 628000100, 628000000, '/device/batteryPercentage', NULL),
                (2, NULL, 7200, 0, 0, 628000050, 628000000, '/device/isPluggedIn', NULL),
                (3, 2, 7200, 1, 0, 628000052, 628000050, '/device/isPluggedIn', NULL),
                (4, 3, 7200, 1, 0, 628000900, 628000052, '/device/isPluggedIn', NULL),
                (5, 1, 7200, 100, 0, 628001000, 628000800, '/device/batteryPercentage', NULL),
                (6, NULL, 7200, 1, 0, 64092211200, 628002000, '/device/isPluggedIn', NULL),
                (7, NULL, 7200, 900, 0, 628001000, 628000900, '/device/batteryPercentage', NULL);",
        );
        let r = rows(
            "/filesystem1/private/var/mobile/Library/CoreDuet/Knowledge/knowledgeC.db",
            db,
        );
        let of = |kind: &str, columns: &[&str]| -> Vec<Vec<String>> {
            r.iter()
                .filter(|r| r.kind == kind)
                .map(|r| {
                    let cell = |c: &&str| r.data.get(*c).map_or(String::new(), |v| v.to_string());
                    columns.iter().map(|c| cell(c).replace('"', "")).collect()
                })
                .collect()
        };
        assert_eq!(
            of(
                "ios.battery_levels",
                &["time", "battery_level", "fully_charged"]
            ),
            [
                ["2020-11-25 12:26:40", "14", ""],
                ["2020-11-25 12:40:00", "100", "yes"]
            ]
        );
        let columns = [
            "start",
            "end",
            "level_start",
            "level_end",
            "power_supply",
            "adapter_codes",
        ];
        assert_eq!(
            of("ios.charge_periods", &columns),
            [
                [
                    "2020-11-25 12:27:30",
                    "2020-11-25 12:41:40",
                    "14",
                    "100",
                    "USB-C charger",
                    "0xE0004004, 0xE0004009"
                ],
                [
                    "2020-11-25 13:00:00",
                    "",
                    "100",
                    "",
                    "unknown power supply",
                    ""
                ]
            ]
        );
    }

    /// `FORENSICS_KNOWLEDGEC=<a copy of an iPhone's knowledgeC.db>`: what is read of it.
    #[test]
    #[ignore = "needs a real iPhone's knowledgeC.db"]
    fn real_iphone_knowledgec() {
        let file = std::fs::read(std::env::var("FORENSICS_KNOWLEDGEC").unwrap()).unwrap();
        let r = rows(
            "/private/var/mobile/Library/CoreDuet/Knowledge/knowledgeC.db",
            file,
        );
        let of = |s: &str| r.iter().filter(|r| text(r, "state") == Some(s)).count();
        println!(
            "{} rows, {} unlocked, {} lit while locked",
            r.len(),
            of("unlocked"),
            of("screen lit, still locked")
        );
        for a in r.iter().filter(|r| r.kind == "ios.unlocks").take(4) {
            println!("{:?}", a.data);
        }
        assert!(of("unlocked") > 0);
    }

    #[test]
    fn damaged_files_never_panic() {
        let good =
            plist("<array><dict><key>date</key><date>2020-09-13T12:26:40Z</date></dict></array>");
        for path in [
            "/Library/Receipts/InstallHistory.plist",
            "/Library/Preferences/com.apple.TimeMachine.plist",
            "/Library/Preferences/com.apple.Bluetooth.plist",
            "/private/var/db/dslocal/nodes/Default/users/a.plist",
            "/Users/a/Library/Application Support/com.apple.spotlight/com.apple.spotlight.Shortcuts.v3",
            "/Users/a/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm",
            "/Users/a/Library/Preferences/com.apple.iPod.plist",
            "/Users/a/Library/Application Support/MobileSync/Backup/00112233/Info.plist",
            "/private/var/db/receipts/com.apple.pkg.InstallOS.plist",
            "/System/Library/CoreServices/SystemVersion.plist",
            "/Users/a/Library/Saved Application State/x.savedState/windows.plist",
            "/Users/a/Library/Preferences/org.videolan.vlc.plist",
        ] {
            let mut bad = good.clone();
            for i in (0..bad.len()).step_by(7) {
                bad[i] = 0xFF;
                let _ = rows(path, bad.clone());
            }
            assert!(rows(path, Vec::new()).is_empty());
        }
    }

    #[test]
    fn the_session_files_are_told_by_their_paths() {
        for (path, kind) in [
            ("/Users/a/Library/Preferences/com.apple.dock.plist", "macos.dock"),
            ("/Users/a/Library/Preferences/com.apple.finder.plist", "macos.finder"),
            (
                "/Users/a/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentDocuments.sfl3",
                "macos.recent_items",
            ),
            ("/Users/a/Library/Preferences/com.apple.recentitems.plist", "macos.recent_items"),
            ("/Applications/Safari.app/Contents/Info.plist", "macos.applications"),
            ("/Applications/Utilities/Terminal.app/Contents/Info.plist", "macos.applications"),
            ("/Users/a/Library/LaunchAgents/com.google.keystone.agent.plist", "macos.launch_items"),
            ("/Library/LaunchDaemons/x.plist", "macos.launch_items"),
        ] {
            assert_eq!(classify(path).map(Role::kinds), Some(&[kind][..]), "{path}");
        }
        // The bundles inside an application, a ByHost Finder file, an agent outside any agents' folder.
        for path in [
            "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app/Contents/Info.plist",
            "/Applications/Safari.app/Contents/Frameworks/X.framework/Resources/Info.plist",
            "/Users/a/Library/Preferences/ByHost/com.apple.finder.ABC.plist",
            "/Users/a/Documents/x.plist",
        ] {
            assert!(classify(path).is_none(), "{path}");
        }
    }

    #[test]
    fn the_dock_lists_what_is_kept_and_what_was_recent() {
        let p = plist(
            "<dict><key>persistent-apps</key><array><dict><key>tile-type</key><string>file-tile</string>\
             <key>tile-data</key><dict><key>file-label</key><string>My Tool</string>\
             <key>bundle-identifier</key><string>org.example.MyTool</string>\
             <key>file-mod-date</key><integer>3629145600</integer>\
             <key>file-data</key><dict><key>_CFURLString</key><string>file:///Applications/My%20Tool.app/</string></dict>\
             </dict></dict></array><key>recent-apps</key><array><dict><key>tile-type</key><string>file-tile</string>\
             <key>tile-data</key><dict><key>file-label</key><string>Terminal</string><key>file-mod-date</key>\
             <integer>3660710400</integer></dict></dict></array></dict>",
        );
        let r = rows("/Users/a/Library/Preferences/com.apple.dock.plist", p);
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "section"), Some("applications"));
        assert_eq!(text(&r[0], "target"), Some("/Applications/My Tool.app"));
        assert_eq!(text(&r[0], "file_modified"), Some("2019-01-01 00:00:00"));
        assert_eq!(text(&r[1], "section"), Some("recent"));
        // The system's own applications all carry the sealed volume's date: 2020-01-01 midnight in California.
        assert_eq!(text(&r[1], "file_modified"), Some("2020-01-01 08:00:00"));
    }

    /// A shared list as macOS archives it: a dictionary with `items`, each an
    /// object with a name and a bookmark.
    fn shared_list(bookmark: Vec<u8>) -> Vec<u8> {
        use plist::{Dictionary, Uid, Value};
        let uid = |n| Value::Uid(Uid::new(n));
        let dict = |pairs: Vec<(&str, Value)>| {
            Value::Dictionary(
                pairs
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect::<Dictionary>(),
            )
        };
        let objects = vec![
            Value::String("$null".into()),
            dict(vec![
                ("NS.keys", Value::Array(vec![uid(2)])),
                ("NS.objects", Value::Array(vec![uid(3)])),
            ]),
            Value::String("items".into()),
            dict(vec![("NS.objects", Value::Array(vec![uid(4)]))]),
            dict(vec![("Name", uid(5)), ("Bookmark", uid(6))]),
            Value::String("Movies".into()),
            dict(vec![("NS.data", Value::Data(bookmark))]),
        ];
        let doc = dict(vec![
            ("$archiver", Value::String("NSKeyedArchiver".into())),
            ("$top", dict(vec![("root", uid(1))])),
            ("$objects", Value::Array(objects)),
        ]);
        let mut out = Vec::new();
        doc.to_writer_binary(&mut out).unwrap();
        out
    }

    #[test]
    fn a_shared_list_gives_its_items_with_the_path_their_bookmark_holds() {
        let r = rows(
            "/Users/a/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentDocuments.sfl3",
            shared_list(crate::viewer::plist::tests::bookmark()),
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "list"), Some("RecentDocuments"));
        assert_eq!(text(&r[0], "name"), Some("Movies"));
        assert_eq!(text(&r[0], "target"), Some("/Users/claire/Movies"));
        assert_eq!(text(&r[0], "volume"), Some("Mac Claire 2"));
        assert_eq!(text(&r[0], "created"), Some("2020-01-01 08:00:00"));
        // One application's own list says whose it is.
        let r = rows(
            "/Users/a/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.ApplicationRecentDocuments/com.apple.preview.sfl2",
            shared_list(Vec::new()),
        );
        assert_eq!(text(&r[0], "list"), Some("ApplicationRecentDocuments"));
        assert_eq!(text(&r[0], "application"), Some("com.apple.preview"));
        let r = rows(
            "/Users/a/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.ApplicationRecentDocuments/com.parallels.winapp.6f7ef99e8f7e1d5898df8c18fce728c0.8fb7d9b42764418e88a7fa74229ecde7.sfl3",
            shared_list(Vec::new()),
        );
        assert_eq!(text(&r[0], "application"), Some("com.parallels.winapp"));
    }

    #[test]
    fn the_finder_keeps_folders_destinations_and_the_volumes_it_showed() {
        let p = plist(
            "<dict><key>RecentMoveAndCopyDestinations</key><array><string>file:///Volumes/CLE USB/</string>\
             <string>file:///Users/a/Documents/Dossier%20x/</string></array>\
             <key>GoToFieldHistory</key><array><string>~/Library</string></array>\
             <key>FXDesktopVolumePositions</key><dict><key>Mac OS 9_0x1.2b7428p+29</key><dict/>\
             <key>Disque_-0x1p+29</key><dict/></dict></dict>",
        );
        let r = rows("/Users/a/Library/Preferences/com.apple.finder.plist", p);
        let of = |c: &str| -> Vec<&NewArtifact> {
            r.iter()
                .filter(|a| text(a, "category") == Some(c))
                .collect()
        };
        assert_eq!(
            text(of("move_copy_destination")[1], "value"),
            Some("/Users/a/Documents/Dossier x/")
        );
        assert_eq!(text(of("go_to_folder")[0], "value"), Some("~/Library"));
        let volumes = of("volume");
        assert_eq!(text(volumes[0], "value"), Some("Mac OS 9"));
        // Seconds since 2001, written as a hexadecimal float.
        assert_eq!(text(volumes[0], "date"), Some("2020-11-25 12:26:40"));
        // Before 2001: a date a volume of the old days carries, not a creation here.
        assert_eq!(text(volumes[1], "value"), Some("Disque"));
    }

    #[test]
    fn an_application_and_a_launch_agent_are_described() {
        let p = plist(
            "<dict><key>CFBundleName</key><string>Safari</string><key>CFBundleIdentifier</key><string>com.apple.Safari</string>\
             <key>CFBundleShortVersionString</key><string>14.0</string><key>LSMinimumSystemVersion</key><string>11.0</string></dict>",
        );
        let r = rows("/Applications/Safari.app/Contents/Info.plist", p);
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "bundle"), Some("com.apple.Safari"));
        assert_eq!(text(&r[0], "path"), Some("/Applications/Safari.app"));
        let p = plist(
            "<dict><key>Label</key><string>com.google.keystone.agent</string><key>ProgramArguments</key><array>\
             <string>/Users/a/Library/Google/GoogleSoftwareUpdate.app/Contents/MacOS/GoogleSoftwareUpdateAgent</string>\
             <string>-runMode</string></array><key>RunAtLoad</key><true/></dict>",
        );
        let r = rows(
            "/Users/a/Library/LaunchAgents/com.google.keystone.agent.plist",
            p,
        );
        assert_eq!(text(&r[0], "scope"), Some("user agent"));
        assert_eq!(text(&r[0], "run_at_load"), Some("yes"));
        assert_eq!(r[0].data["arguments"].as_array().map(Vec::len), Some(2));
    }

    // --- file system artefacts ---

    fn be(n: u32) -> [u8; 4] {
        n.to_be_bytes()
    }

    /// One `.DS_Store` record: name, structure id, type, value.
    fn ds_record(name: &str, code: &[u8; 4], kind: &[u8; 4], value: &[u8]) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut out = be(units.len() as u32).to_vec();
        out.extend(units.iter().flat_map(|u| u.to_be_bytes()));
        out.extend(code);
        out.extend(kind);
        out.extend(value);
        out
    }

    fn ds_ustr(text: &str) -> Vec<u8> {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut out = be(units.len() as u32).to_vec();
        out.extend(units.iter().flat_map(|u| u.to_be_bytes()));
        out
    }

    /// A node: its rightmost child and its records, each with the child before it.
    type DsNode = (u32, Vec<(Option<u32>, Vec<u8>)>);

    /// A `.DS_Store` of the buddy allocator: root info (block 0), `DSDB` (1)
    /// and the nodes `(rightmost child, [(child before it, record)])`.
    fn ds_store(nodes: &[DsNode]) -> Vec<u8> {
        let mut d = vec![0u8; 0x1800 + nodes.len() * 0x400];
        d[..4].copy_from_slice(b"Bud1");
        d[4..8].copy_from_slice(&be(0x800));
        d[8..12].copy_from_slice(&be(0x800));
        d[12..16].copy_from_slice(&be(0x800));
        let blocks = 2 + nodes.len();
        let root = 0x800;
        d[root..root + 4].copy_from_slice(&be(blocks as u32));
        let addr = |off: u32, exp: u32| be(off | exp);
        d[root + 8..root + 12].copy_from_slice(&addr(0x800, 11));
        d[root + 12..root + 16].copy_from_slice(&addr(0x1000, 5));
        for k in 0..nodes.len() {
            d[root + 16 + k * 4..root + 20 + k * 4]
                .copy_from_slice(&addr(0x1400 + k as u32 * 0x400, 10));
        }
        // The table of contents, after the 256 padded entries.
        let toc = root + 8 + 256 * 4;
        d[toc..toc + 4].copy_from_slice(&be(1));
        d[toc + 4] = 4;
        d[toc + 5..toc + 9].copy_from_slice(b"DSDB");
        d[toc + 9..toc + 13].copy_from_slice(&be(1));
        // DSDB: root node is block 2.
        d[0x1000..0x1004].copy_from_slice(&be(2));
        for (k, (rightmost, records)) in nodes.iter().enumerate() {
            let at = 0x1400 + k * 0x400;
            d[at..at + 4].copy_from_slice(&be(*rightmost));
            d[at + 4..at + 8].copy_from_slice(&be(records.len() as u32));
            let mut p = at + 8;
            for (child, rec) in records {
                if let Some(c) = child {
                    d[p..p + 4].copy_from_slice(&be(*c));
                    p += 4;
                }
                d[p..p + rec.len()].copy_from_slice(rec);
                p += rec.len();
            }
        }
        [vec![0, 0, 0, 1], d].concat()
    }

    #[test]
    fn a_ds_store_gives_each_name_with_what_the_finder_kept_of_it() {
        let mut iloc = [100u32.to_be_bytes(), 200u32.to_be_bytes()].concat();
        iloc.extend([0u8; 8]);
        let blob = |b: &[u8]| [be(b.len() as u32).to_vec(), b.to_vec()].concat();
        // 2020-09-13 12:26:40 UTC in seconds since 1904, fixed point.
        let dutc = ((1_600_000_000u64 + 2_082_844_800) << 16).to_be_bytes();
        // A tree of two levels: the root holds one record and a child on each side.
        let leaf_left = vec![
            (None, ds_record("a.txt", b"Iloc", b"blob", &blob(&iloc))),
            (
                None,
                ds_record("a.txt", b"cmmt", b"ustr", &ds_ustr("à voir")),
            ),
            (None, ds_record("a.txt", b"modD", b"dutc", &dutc)),
        ];
        let leaf_right = vec![
            (
                None,
                ds_record("b.txt", b"ptbL", b"ustr", &ds_ustr("Users/x/Desktop")),
            ),
            (
                None,
                ds_record("b.txt", b"ptbN", b"ustr", &ds_ustr("orig.txt")),
            ),
            (
                None,
                ds_record("c", b"lg1S", b"comp", &1234u64.to_be_bytes()),
            ),
        ];
        let root = vec![(Some(3), ds_record("a.txt", b"vSrn", b"long", &be(1)))];
        let data = ds_store(&[(4, root), (0, leaf_left), (0, leaf_right)]);
        let r = rows("/Users/x/Documents/.DS_Store", data);
        let a = r.iter().find(|a| text(a, "name") == Some("a.txt")).unwrap();
        assert_eq!(text(a, "folder"), Some("/Users/x/Documents"));
        assert_eq!(text(a, "icon_position"), Some("100, 200"));
        assert_eq!(text(a, "comment"), Some("à voir"));
        assert_eq!(a.occurred.as_deref(), Some("2020-09-13 12:26:40"));
        let b = r.iter().find(|a| text(a, "name") == Some("b.txt")).unwrap();
        assert_eq!(
            (text(b, "original_folder"), text(b, "original_name")),
            (Some("Users/x/Desktop"), Some("orig.txt"))
        );
        let c = r.iter().find(|a| text(a, "name") == Some("c")).unwrap();
        assert_eq!(c.data["size"], serde_json::json!(1234));
        assert_eq!(r.len(), 3);
    }

    /// A `fseventsd` page file: pages of `2SLD`, gzip-compressed.
    fn fsevents_log(version: u8, records: &[(&str, u64, u32, u64)]) -> Vec<u8> {
        use std::io::Write;
        let mut page = Vec::new();
        for (path, id, flags, node) in records {
            page.extend(path.as_bytes());
            page.push(0);
            page.extend(id.to_le_bytes());
            page.extend(flags.to_le_bytes());
            if version >= 2 {
                page.extend(node.to_le_bytes());
            }
            if version >= 3 {
                page.extend([0u8; 4]);
            }
        }
        let mut raw = format!("{version}SLD").into_bytes();
        raw.extend(0u32.to_le_bytes());
        raw.extend((page.len() as u32 + 12).to_le_bytes());
        raw.extend(page);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&raw).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn the_fsevents_log_gives_paths_with_what_happened_to_them() {
        for version in [1u8, 2, 3] {
            let log = fsevents_log(
                version,
                &[
                    ("Users/x/Downloads/a.dmg", 0x5614, 0x80_0219, 77),
                    ("Users/x/Downloads/old", 0x5615, 0x100_0082, 78),
                ],
            );
            let r = rows("/.fseventsd/00000000000a1b2c", log);
            assert_eq!(r.len(), 2, "version {version}");
            // The path is the title only (the case puts `fs_path` back).
            assert_eq!(r[0].title.as_deref(), Some("/Users/x/Downloads/a.dmg"));
            assert!(!r[0].data.contains_key("fs_path"));
            assert_eq!(text(&r[0], "item"), Some("file"));
            assert_eq!(
                r[0].data["events"],
                serde_json::json!(["created", "renamed", "modified", "xattr modified"])
            );
            assert_eq!(r[0].data["event_id"], serde_json::json!(0x5614));
            assert_eq!(text(&r[1], "item"), Some("directory"));
            assert_eq!(
                r[1].data["events"],
                serde_json::json!(["removed", "directory created"])
            );
            assert_eq!(r[0].data.contains_key("node_id"), version > 1);
        }
        // The uuid file beside the logs is not one.
        assert!(classify("/.fseventsd/fseventsd-uuid").is_none());
    }

    #[test]
    fn damaged_file_system_logs_never_panic() {
        let log = fsevents_log(2, &[("a/b", 1, 0x800001, 2), ("a/c", 3, 0x800002, 4)]);
        let raw: Vec<u8> = {
            use std::io::Read;
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(log.as_slice())
                .read_to_end(&mut out)
                .unwrap();
            out
        };
        let store = ds_store(&[(
            0,
            vec![(None, ds_record("x", b"cmmt", b"ustr", &ds_ustr("y")))],
        )]);
        for (path, good) in [
            ("/.fseventsd/00000000000a1b2c", &log),
            ("/.fseventsd/00000000000a1b2c", &raw),
            ("/Users/x/.DS_Store", &store),
        ] {
            for cut in [0, 1, 11, 12, 13, good.len() / 2, good.len() - 1] {
                let _ = try_rows(path, good[..cut.min(good.len())].to_vec());
            }
            let mut bad = good.clone();
            for i in (4..bad.len()).step_by(5) {
                bad[i] = bad[i].wrapping_add(0x6b);
            }
            let _ = try_rows(path, bad);
        }
    }

    // --- PowerLog, network services, DHCP leases ---

    #[test]
    fn powerlog_gives_what_held_the_machine_awake_and_when_the_radio_changed() {
        let db = database(
            "CREATE TABLE PLProcessMonitorAgent_EventForward_ProcessID (ID INTEGER PRIMARY KEY, timestamp REAL, BundleID TEXT, CoalitionID INTEGER, PID INTEGER, ProcessName TEXT);
             INSERT INTO PLProcessMonitorAgent_EventForward_ProcessID VALUES (1, 1546301327.4, 'com.apple.Safari', 1, 457, 'Safari'), (2, 1546309999, NULL, 2, 457, 'Other');
             CREATE TABLE PLPowerAssertionAgent_EventForward_Assertion (ID INTEGER PRIMARY KEY, timestamp REAL, Action INTEGER, AssertName TEXT, AssertType INTEGER, pid INTEGER);
             INSERT INTO PLPowerAssertionAgent_EventForward_Assertion VALUES (1, 1546301400.5, 0, 'Operation running - sync', 5, 457), (2, -0.05, 0, 'garbage', 5, 457);
             CREATE TABLE PLWifiAgent_EventForward_PowerState (ID INTEGER PRIMARY KEY, timestamp REAL, PowerOn INTEGER);
             INSERT INTO PLWifiAgent_EventForward_PowerState VALUES (1, 1546301291.77, 1), (2, 1546332715.0, 0);
             CREATE TABLE PLLocaleAgent_EventForward_TimeZone (ID INTEGER PRIMARY KEY, timestamp REAL, CountryCode TEXT, SecondsFromGMT INTEGER, TimeZoneIsInDST INTEGER, TimeZoneName TEXT);
             INSERT INTO PLLocaleAgent_EventForward_TimeZone VALUES (1, 1547625221.4, 'Unavailable', 7200, 1, 'Europe/Paris');
             CREATE TABLE PLBatteryAgent_EventBackward_Battery (ID INTEGER PRIMARY KEY, timestamp REAL, Level REAL, IsCharging INTEGER, ExternalConnected INTEGER, CycleCount INTEGER);
             INSERT INTO PLBatteryAgent_EventBackward_Battery VALUES (1, 1546301295.0, 0.5, 1, 1, 685);",
        );
        let path = "/private/var/db/powerlog/Library/BatteryLife/CurrentPowerlog.PLSQL";
        let r = rows(path, db.clone());
        // The row with a stamp near zero is skipped; the others come in order.
        let by = |source: &str| {
            r.iter()
                .filter(|a| text(a, "source") == Some(source))
                .collect::<Vec<_>>()
        };
        let assertion = by("power assertion");
        assert_eq!(assertion.len(), 1);
        assert_eq!(
            assertion[0].occurred.as_deref(),
            Some("2019-01-01 00:10:00")
        );
        assert_eq!(text(assertion[0], "process"), Some("Safari"));
        assert_eq!(
            text(assertion[0], "event"),
            Some("Operation running - sync")
        );
        assert_eq!(text(by("Wi-Fi")[1], "event"), Some("Wi-Fi off"));
        assert_eq!(text(by("time zone")[0], "detail"), Some("UTC+02:00, DST"));
        assert_eq!(text(by("battery")[0], "event"), Some("battery 50 %"));
        assert_eq!(
            text(by("battery")[0], "detail"),
            Some("charging: yes, on AC: yes, cycles: 685")
        );
        assert!(r.windows(2).all(|w| w[0].occurred <= w[1].occurred));
        // The archives are gzip.
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&db).unwrap();
        let archived = rows(
            "/private/var/db/powerlog/Library/BatteryLife/Archives/powerlog_2019-01-01.PLSQL.gz",
            gz.finish().unwrap(),
        );
        assert_eq!(archived.len(), r.len());
    }

    #[test]
    fn the_network_services_and_the_machines_names_come_with_their_first_date() {
        let p = plist(
            "<dict>\
             <key>2020-9-1 7:05:03 : NetworkServices</key><dict><key>S1</key><dict><key>UserDefinedName</key><string>Wi-Fi</string>\
             <key>Interface</key><dict><key>DeviceName</key><string>en0</string><key>Hardware</key><string>AirPort</string></dict>\
             <key>IPv4</key><dict><key>ConfigMethod</key><string>Manual</string><key>Addresses</key><array><string>192.168.1.9</string></array>\
             <key>Router</key><string>192.168.1.1</string></dict>\
             <key>DNS</key><dict><key>ServerAddresses</key><array><string>9.9.9.9</string></array></dict>\
             <key>Proxies</key><dict><key>HTTPEnable</key><integer>1</integer><key>FTPPassive</key><integer>1</integer></dict></dict></dict>\
             <key>System</key><dict><key>System</key><dict><key>ComputerName</key><string>Mac de test</string></dict>\
             <key>Network</key><dict><key>HostNames</key><dict><key>LocalHostName</key><string>Mac-de-test</string></dict></dict></dict>\
             <key>Model</key><string>MacBookPro12,1</string></dict>",
        );
        let r = rows(
            "/Library/Preferences/SystemConfiguration/preferences.plist",
            p,
        );
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "name"), Some("Wi-Fi"));
        assert_eq!(text(&r[0], "ipv4_method"), Some("Manual"));
        assert_eq!(text(&r[0], "ip_addresses"), Some("192.168.1.9"));
        assert_eq!(text(&r[0], "router"), Some("192.168.1.1"));
        assert_eq!(r[0].data["dns_servers"], serde_json::json!(["9.9.9.9"]));
        assert_eq!(text(&r[0], "proxies"), Some("HTTP"));
        // The date of the dated copy, padded, in local time.
        assert_eq!(text(&r[0], "configured"), Some("2020-09-01 07:05:03"));
        assert_eq!(
            (
                text(&r[1], "name"),
                text(&r[1], "local_host_name"),
                text(&r[1], "model")
            ),
            (
                Some("Mac de test"),
                Some("Mac-de-test"),
                Some("MacBookPro12,1")
            )
        );
    }

    #[test]
    fn a_dhcp_lease_gives_the_network_the_address_and_when() {
        // A reply: the BOOTP header, the cookie, the DNS servers (6), the domain (15), the server (54).
        let mut packet = vec![0u8; 236];
        packet.extend([0x63, 0x82, 0x53, 0x63, 53, 1, 5]);
        packet.extend([6, 8, 9, 9, 9, 9, 1, 1, 1, 1]);
        packet.extend([15, 5]);
        packet.extend(b"home\0");
        packet.extend([54, 4, 192, 168, 1, 1, 255]);
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let p = plist(&format!(
            "<dict><key>IPAddress</key><string>192.168.1.23</string><key>LeaseLength</key><integer>86400</integer>\
             <key>LeaseStartDate</key><date>2020-09-13T12:26:40Z</date><key>RouterIPAddress</key><string>192.168.1.1</string>\
             <key>RouterHardwareAddress</key><data>{}</data><key>SSID</key><string>Livebox-0000</string>\
             <key>PacketData</key><data>{}</data></dict>",
            b64(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x07]),
            b64(&packet)
        ));
        let r = rows(
            "/private/var/db/dhcpclient/leases/en0-1,02:00:00:00:00:07",
            p,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].occurred.as_deref(), Some("2020-09-13 12:26:40"));
        assert_eq!(text(&r[0], "interface"), Some("en0"));
        assert_eq!(text(&r[0], "ssid"), Some("Livebox-0000"));
        assert_eq!(text(&r[0], "router_mac"), Some("02:00:00:00:00:07"));
        assert_eq!(
            r[0].data["dns_servers"],
            serde_json::json!(["9.9.9.9", "1.1.1.1"])
        );
        assert_eq!(text(&r[0], "domain"), Some("home"));
        assert_eq!(text(&r[0], "dhcp_server"), Some("192.168.1.1"));
        assert_eq!(r[0].data["lease_seconds"], serde_json::json!(86400));
    }

    #[test]
    fn damaged_session_files_never_panic() {
        for path in [
            "/Users/a/Library/Preferences/com.apple.dock.plist",
            "/Users/a/Library/Preferences/com.apple.finder.plist",
            "/Users/a/Library/x/com.apple.LSSharedFileList.RecentDocuments.sfl3",
            "/Applications/Safari.app/Contents/Info.plist",
            "/Library/LaunchDaemons/x.plist",
        ] {
            let good = shared_list(crate::viewer::plist::tests::bookmark());
            for cut in [0, 1, 7, good.len() / 3, good.len() - 1] {
                let _ = rows(path, good[..cut].to_vec());
            }
            let mut bad = good.clone();
            for i in (0..bad.len()).step_by(7) {
                bad[i] = bad[i].wrapping_add(0x5b);
            }
            let _ = rows(path, bad);
        }
    }

    #[test]
    fn the_communication_files_are_told_by_their_paths() {
        for (path, kind) in [
            ("/Users/a/Library/Messages/chat.db", "macos.messages"),
            (
                "/Users/a/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite",
                "macos.notes",
            ),
            (
                "/Users/a/Library/Application Support/AddressBook/AddressBook-v22.abcddb",
                "macos.contacts",
            ),
            (
                "/Users/a/Library/Application Support/AddressBook/Sources/ABC/AddressBook-v22.abcddb",
                "macos.contacts",
            ),
            ("/Users/a/Library/Calendars/Calendar Cache", "macos.calendar"),
            ("/Users/a/Library/Calendars/Calendar.sqlitedb", "macos.calendar"),
            (
                "/Users/a/Library/Application Support/CallHistoryDB/CallHistory.storedata",
                "macos.call_history",
            ),
            (
                "/Users/a/Library/Application Support/com.apple.spotlight/com.apple.spotlight.Shortcuts.v3",
                "macos.spotlight_shortcuts",
            ),
            (
                "/Users/a/Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm",
                "macos.login_items",
            ),
            ("/Users/a/Library/Keychains/login.keychain-db", "macos.keychain"),
            ("/Library/Keychains/System.keychain", "macos.keychain"),
            (
                "/Users/a/Library/Reminders/Container_v1/Stores/Data-local.sqlite",
                "macos.reminders",
            ),
            (
                "/Users/a/Library/Group Containers/group.com.apple.reminders/Container_v1/Stores/Data-ABC.sqlite",
                "macos.reminders",
            ),
            ("/Users/a/Library/Preferences/com.apple.iPod.plist", "macos.ios_devices"),
            (
                "/Users/a/Library/Application Support/com.apple.TCC/TCC.db",
                "macos.tcc",
            ),
            ("/Library/Application Support/com.apple.TCC/TCC.db", "macos.tcc"),
            (
                "/System/Library/CoreServices/SystemVersion.plist",
                "macos.os_version",
            ),
            ("/private/var/db/PreviousSystemVersion.plist", "macos.os_version"),
            ("/private/var/networkd/netusage.sqlite", "macos.network_usage"),
            ("/private/var/networkd/db/netusage.sqlite", "macos.network_usage"),
            (
                "/private/var/folders/21/x/C/com.apple.QuickLook.thumbnailcache/index.sqlite",
                "macos.quicklook",
            ),
            (
                "/Users/a/Library/Saved Application State/org.videolan.vlc.savedState/windows.plist",
                "macos.saved_state",
            ),
            ("/Users/a/Library/Preferences/org.videolan.vlc.plist", "macos.vlc"),

            (
                "/Users/a/Library/Application Support/MobileSync/Backup/00112233/Info.plist",
                "macos.ios_backups",
            ),
            (
                "/private/var/db/receipts/com.apple.pkg.Pages8.plist",
                "macos.package_receipts",
            ),
            (
                "/Users/a/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentDocuments.sfl",
                "macos.recent_items",
            ),
        ] {
            assert_eq!(classify(path).map(Role::kinds), Some(&[kind][..]), "{path}");
        }
        assert!(classify("/Users/a/Documents/chat.db").is_none());
        // A Photos library's database feeds three artefacts; any library name, an accent
        // written as two characters included.
        for path in [
            "/Users/a/Pictures/Photos Library.photoslibrary/database/Photos.sqlite",
            "/Users/a/Pictures/Photothe\u{301}que.photoslibrary/database/photos.db",
        ] {
            assert_eq!(
                classify(path).map(Role::kinds),
                Some(&["macos.photos", "macos.photos_albums", "macos.photos_people"][..]),
                "{path}"
            );
        }
        assert!(classify("/Users/a/Documents/photos.db").is_none());
        // A developer SDK carries a SystemVersion.plist that is not the machine's.
        assert!(classify(
            "/Library/Developer/CommandLineTools/SDKs/MacOSX12.3.sdk/System/Library/CoreServices/SystemVersion.plist"
        )
        .is_none());
    }

    #[test]
    fn messages_are_read_with_their_chat_their_files_and_the_text_only_the_blob_holds() {
        let body = b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString\x00\x84\x84\x08NSObject\x00\x85\x92\x84\x84\x84\x08NSString\x01\x94\x84\x01+\x0bSalut Marie\x86\x84";
        let mut hex = String::new();
        for b in body {
            hex.push_str(&format!("{b:02x}"));
        }
        let db = database(&format!(
            "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY AUTOINCREMENT UNIQUE, id TEXT NOT NULL, service TEXT);
             CREATE TABLE chat (ROWID INTEGER PRIMARY KEY AUTOINCREMENT UNIQUE, chat_identifier TEXT, display_name TEXT);
             CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY AUTOINCREMENT UNIQUE, filename TEXT, transfer_name TEXT);
             CREATE TABLE message (ROWID INTEGER PRIMARY KEY AUTOINCREMENT UNIQUE, guid TEXT, text TEXT, attributedBody BLOB,
                handle_id INTEGER, service TEXT, date INTEGER, date_read INTEGER, is_from_me INTEGER, item_type INTEGER,
                associated_message_type INTEGER, subject TEXT, error INTEGER);
             CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
             CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER);
             INSERT INTO handle VALUES (1, '+33612345678', 'iMessage');
             INSERT INTO chat VALUES (1, '+33612345678', NULL);
             INSERT INTO attachment VALUES (1, '~/Library/Messages/Attachments/ab/IMG_1.heic', 'IMG_1.heic');
             INSERT INTO message VALUES (1, 'G1', 'Bonjour', NULL, 1, 'iMessage', 628000000000000000, 628000060000000000, 0, 0, 0, NULL, 0);
             INSERT INTO message VALUES (2, 'G2', NULL, x'{hex}', 1, 'iMessage', 628000100, 0, 1, 0, 0, NULL, 0);
             INSERT INTO message VALUES (3, 'G3', 'Loved', NULL, 1, 'iMessage', 628000200000000000, 0, 0, 0, 2000, NULL, 0);
             INSERT INTO chat_message_join VALUES (1, 1), (1, 2), (1, 3);
             INSERT INTO message_attachment_join VALUES (1, 1);"
        ));
        let r = rows("/Users/a/Library/Messages/chat.db", db);
        assert_eq!(r.len(), 3);
        // Nanoseconds since 2001 (macOS 10.13+), then seconds (before).
        assert_eq!(r[0].occurred.as_deref(), Some("2020-11-25 12:26:40"));
        assert_eq!(text(&r[0], "text"), Some("Bonjour"));
        assert_eq!(text(&r[0], "direction"), Some("received"));
        assert_eq!(text(&r[0], "contact"), Some("+33612345678"));
        assert_eq!(text(&r[0], "read"), Some("2020-11-25 12:27:40"));
        assert_eq!(r[0].data["attachments"], serde_json::json!(["IMG_1.heic"]));
        assert_eq!(r[1].occurred.as_deref(), Some("2020-11-25 12:28:20"));
        assert_eq!(text(&r[1], "text"), Some("Salut Marie"));
        assert_eq!(text(&r[1], "direction"), Some("sent"));
        assert_eq!(text(&r[2], "kind"), Some("reaction"));
    }

    #[test]
    fn a_note_gives_its_text_and_a_locked_one_its_hint() {
        use std::io::Write;
        fn field(num: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![(num << 3) | 2];
            let mut n = body.len();
            while n >= 0x80 {
                out.push((n & 0x7f) as u8 | 0x80);
                n >>= 7;
            }
            out.push(n as u8);
            out.extend(body);
            out
        }
        // document (2) > note (3) > text (2), after a varint field of another kind.
        let proto = [
            vec![0x08, 0x01],
            field(2, &field(3, &field(2, "Liste\nlait \u{fffc}".as_bytes()))),
        ]
        .concat();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&proto).unwrap();
        let gz = gz.finish().unwrap();
        let hex: String = gz.iter().map(|b| format!("{b:02x}")).collect();
        let db = database(&format!(
            "CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER PRIMARY KEY, Z_NAME VARCHAR, Z_SUPER INTEGER, Z_MAX INTEGER);
             INSERT INTO Z_PRIMARYKEY VALUES (9, 'ICNote', 0, 0), (12, 'ICFolder', 0, 0);
             CREATE TABLE ZICCLOUDSYNCINGOBJECT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZISPASSWORDPROTECTED INTEGER,
                ZMARKEDFORDELETION INTEGER, ZFOLDER INTEGER, ZCREATIONDATE1 REAL, ZMODIFICATIONDATE1 REAL, ZTITLE1 TEXT,
                ZTITLE2 TEXT, ZSNIPPET TEXT, ZPASSWORDHINT TEXT, ZIDENTIFIER TEXT, ZISPINNED INTEGER);
             CREATE TABLE ZICNOTEDATA (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZNOTE INTEGER, ZDATA BLOB);
             INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (1, 12, 0, 0, NULL, NULL, NULL, NULL, 'Courses', NULL, NULL, NULL, 0);
             INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (2, 9, 0, 0, 1, 628000000, 628000500, 'Liste', NULL, 'Liste lait', NULL, 'N2', 1);
             INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (3, 9, 1, 1, 1, 628000000, 628000900, 'Secret', NULL, 'ne doit pas sortir', 'prénom du chien', 'N3', 0);
             INSERT INTO ZICNOTEDATA VALUES (1, 15, 1, 2, x'{hex}');
             INSERT INTO ZICNOTEDATA VALUES (2, 15, 1, 3, x'fbe90102');"
        ));
        let r = rows(
            "/Users/a/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite",
            db,
        );
        assert_eq!(r.len(), 2);
        // The most recently changed first.
        assert_eq!(text(&r[0], "title"), Some("Secret"));
        assert_eq!(text(&r[0], "locked"), Some("yes"));
        assert_eq!(text(&r[0], "password_hint"), Some("prénom du chien"));
        assert_eq!(text(&r[0], "deleted"), Some("yes"));
        // A locked note's snippet is not a reading of it.
        assert_eq!(text(&r[0], "snippet"), None);
        assert_eq!(text(&r[0], "text"), None);
        assert_eq!(text(&r[1], "text"), Some("Liste\nlait [attachment]"));
        assert_eq!(text(&r[1], "folder"), Some("Courses"));
        assert_eq!(text(&r[1], "pinned"), Some("yes"));
    }

    #[test]
    fn calls_are_told_by_their_direction_their_kind_and_whether_their_address_is_readable() {
        let db = database(
            "CREATE TABLE ZCALLRECORD (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZANSWERED INTEGER, ZCALLTYPE INTEGER,
                ZORIGINATED INTEGER, ZREAD INTEGER, ZDATE REAL, ZDURATION REAL, ZISO_COUNTRY_CODE TEXT, ZLOCATION TEXT,
                ZNAME TEXT, ZSERVICE_PROVIDER TEXT, ZUNIQUE_ID TEXT, ZADDRESS BLOB);
             INSERT INTO ZCALLRECORD VALUES (1, 2, 1, 1, 0, 1, 600000000, 71.4, 'fr', 'France', NULL, 'com.apple.Telephony', 'G1', x'2b3333363132333435363738');
             INSERT INTO ZCALLRECORD VALUES (2, 2, 0, 8, 1, 1, 600000100, 0, 'fr', NULL, 'Marie', 'com.apple.FaceTime', 'G2', x'a1b2c3d4e5f60718293a4b5c6d7e8f90');
             INSERT INTO ZCALLRECORD VALUES (3, 2, 0, 16, 0, 0, 600000200, 0, NULL, NULL, NULL, 'com.apple.FaceTime', 'G3', NULL);",
        );
        let r = rows(
            "/Users/a/Library/Application Support/CallHistoryDB/CallHistory.storedata",
            db,
        );
        assert_eq!(r.len(), 3);
        assert_eq!(text(&r[0], "direction"), Some("incoming"));
        assert_eq!(text(&r[0], "kind"), Some("phone"));
        assert_eq!(text(&r[0], "address"), Some("+33612345678"));
        assert_eq!(r[0].data["duration"], serde_json::json!(71));
        assert_eq!(r[0].occurred.as_deref(), Some("2020-01-06 10:40:00"));
        assert_eq!(text(&r[1], "direction"), Some("outgoing"));
        assert_eq!(text(&r[1], "kind"), Some("facetime_audio"));
        // A sealed address is said to be, never shown as bytes.
        assert_eq!(text(&r[1], "address"), None);
        assert_eq!(text(&r[1], "address_sealed"), Some("yes"));
        assert_eq!(r[1].title.as_deref(), Some("Marie"));
        assert_eq!(text(&r[2], "direction"), Some("missed"));
        assert_eq!(text(&r[2], "kind"), Some("facetime_video"));
        assert_eq!(text(&r[2], "unread"), Some("yes"));
    }

    #[test]
    fn what_was_typed_in_spotlight_is_kept_with_what_it_opened() {
        let body = plist(
            "<dict><key>term</key><dict><key>DISPLAY_NAME</key><string>Terminal</string>\
             <key>LAST_USED</key><date>2026-10-01T12:00:00Z</date>\
             <key>URL</key><string>/System/Applications/Utilities/Terminal.app</string></dict></dict>",
        );
        let r = rows(
            "/Users/a/Library/Application Support/com.apple.spotlight/com.apple.spotlight.Shortcuts.v3",
            body,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "typed"), Some("term"));
        assert_eq!(text(&r[0], "name"), Some("Terminal"));
        assert_eq!(text(&r[0], "last_used"), Some("2026-10-01 12:00:00"));
        assert_eq!(r[0].occurred.as_deref(), Some("2026-10-01 12:00:00"));
    }

    #[test]
    fn a_keychain_lists_its_items_and_gives_the_secrets_only_to_a_case_password() {
        let fixture = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/keychain/test.keychain-db"),
        )
        .unwrap();
        let read = |passwords: &[&str], bytes: Vec<u8>| {
            let passwords: Vec<String> = passwords.iter().map(|p| p.to_string()).collect();
            super::super::macos::keychain_for_test(&passwords, bytes)
        };
        let locked = read(&[], fixture.clone());
        assert_eq!(locked.len(), 3);
        assert_eq!(text(&locked[0], "service"), Some("Chrome Safe Storage"));
        assert_eq!(text(&locked[0], "created"), Some("2026-10-26 10:28:52"));
        assert_eq!(text(&locked[2], "kind"), Some("internet"));
        assert!(locked.iter().all(|r| text(r, "secret").is_none()));
        let open = read(&["no", "tr0ub4dor-test"], fixture.clone());
        assert_eq!(text(&open[1], "secret"), Some("brave-secret-key"));
        assert_eq!(text(&open[2], "secret"), Some("p@ss wörd"));
        // Damaged, it gives what it can and never panics.
        for cut in [0, 100, fixture.len() / 2, fixture.len() - 1] {
            let _ = read(&["tr0ub4dor-test"], fixture[..cut].to_vec());
        }
    }

    #[test]
    fn a_login_item_is_found_through_its_alias() {
        // The variable part of an alias record: the file's name, the volume's name,
        // the path under the volume and its mount point, as UTF-16 or bytes.
        let utf16 = |s: &str| {
            let mut b = (s.encode_utf16().count() as u16).to_be_bytes().to_vec();
            b.extend(s.encode_utf16().flat_map(|u| u.to_be_bytes()));
            b
        };
        let tag = |t: u16, mut body: Vec<u8>| {
            let mut b = t.to_be_bytes().to_vec();
            b.extend((body.len() as u16).to_be_bytes());
            if body.len() % 2 == 1 {
                body.push(0);
            }
            let len = (b.len() - 2) as u16;
            let _ = len;
            b.extend(body);
            b
        };
        let mut alias = b"alis".to_vec();
        alias.resize(0x76, 0);
        alias.extend(tag(0x0e, utf16("BitTorrent.app")));
        alias.extend(tag(0x0f, utf16("Macintosh HD")));
        alias.extend(tag(0x12, b"Applications/BitTorrent.app".to_vec()));
        alias.extend(tag(0x13, b"/".to_vec()));
        alias.extend([0xFF, 0xFF, 0, 0]);
        assert_eq!(
            super::super::macos::alias_for_test(&alias),
            Some((
                Some("/Applications/BitTorrent.app".to_string()),
                Some("BitTorrent.app".to_string()),
                Some("Macintosh HD".to_string())
            ))
        );
        assert_eq!(super::super::macos::alias_for_test(b"alis"), None);
        assert_eq!(super::super::macos::alias_for_test(&[0xFF; 300]), None);
    }

    #[test]
    fn reminders_come_with_their_list_their_account_and_their_alarms() {
        let db = database(
            "CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER PRIMARY KEY, Z_NAME VARCHAR);
             INSERT INTO Z_PRIMARYKEY VALUES (4, 'REMCDAccount'), (5, 'REMCDAlarm'), (22, 'REMCDList'), (24, 'REMCDReminder');
             CREATE TABLE ZREMCDOBJECT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZACCOUNT INTEGER, ZLIST INTEGER,
                ZREMINDER INTEGER, ZMARKEDFORDELETION INTEGER, ZALLDAY INTEGER, ZCOMPLETED INTEGER, ZFLAGGED INTEGER,
                ZPRIORITY INTEGER, ZDUEDATE REAL, ZCOMPLETIONDATE REAL, ZCREATIONDATE REAL, ZLASTMODIFIEDDATE REAL,
                ZNAME TEXT, ZNAME1 TEXT, ZTITLE1 TEXT, ZNOTES TEXT, ZTIMEZONE TEXT, ZDACALENDARITEMUNIQUEIDENTIFIER TEXT);
             INSERT INTO ZREMCDOBJECT (Z_PK, Z_ENT, ZNAME) VALUES (1, 4, 'Local');
             INSERT INTO ZREMCDOBJECT (Z_PK, Z_ENT, ZACCOUNT, ZNAME1) VALUES (2, 22, 1, 'Rappels');
             INSERT INTO ZREMCDOBJECT VALUES (3, 24, 1, 2, NULL, 0, 0, 1, 1, 5, 558450000, 558460000, 628000194, 628000204, NULL, NULL, 'RDV', 'apporter le carnet', 'Europe/Paris', 'G1');
             INSERT INTO ZREMCDOBJECT (Z_PK, Z_ENT, ZREMINDER) VALUES (4, 5, 3);
             INSERT INTO ZREMCDOBJECT (Z_PK, Z_ENT, ZREMINDER) VALUES (5, 5, 3);
             INSERT INTO ZREMCDOBJECT VALUES (6, 24, 1, 2, NULL, 1, 1, 0, 0, 0, NULL, NULL, 628000222, 628000222, NULL, NULL, 'Supprimé', NULL, NULL, 'G2');",
        );
        let r = rows(
            "/Users/a/Library/Reminders/Container_v1/Stores/Data-local.sqlite",
            db,
        );
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "title"), Some("RDV"));
        assert_eq!(text(&r[0], "list"), Some("Rappels"));
        assert_eq!(text(&r[0], "account"), Some("Local"));
        assert_eq!(text(&r[0], "due"), Some("2018-09-12 13:00:00"));
        assert_eq!(text(&r[0], "completed"), Some("yes"));
        assert_eq!(text(&r[0], "flagged"), Some("yes"));
        assert_eq!(r[0].data["alarms"], serde_json::json!(2));
        assert_eq!(r[0].data["priority"], serde_json::json!(5));
        assert_eq!(text(&r[1], "deleted"), Some("yes"));
        assert_eq!(text(&r[1], "all_day"), Some("yes"));
        // No due date: the creation stands for it in the timeline.
        assert_eq!(r[1].occurred.as_deref(), Some("2020-11-25 12:30:22"));
    }

    /// iOS 26 keeps the reminders and the lists in tables of their own
    /// (`ZREMCDREMINDER`, `ZREMCDBASELIST`), the accounts and alarms staying in
    /// `ZREMCDOBJECT` -- the layout of a real iPhone's store.
    #[test]
    fn reminders_of_a_store_split_in_tables_are_read_too() {
        let db = database(
            "CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER PRIMARY KEY, Z_NAME VARCHAR);
             INSERT INTO Z_PRIMARYKEY VALUES (3, 'REMCDList'), (14, 'REMCDAccount'), (15, 'REMCDAlarm'), (39, 'REMCDReminder');
             CREATE TABLE ZREMCDOBJECT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZREMINDER INTEGER, ZNAME TEXT);
             INSERT INTO ZREMCDOBJECT VALUES (1, 14, NULL, 'iCloud');
             INSERT INTO ZREMCDOBJECT VALUES (2, 15, 1, NULL);
             CREATE TABLE ZREMCDBASELIST (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZACCOUNT INTEGER, ZNAME TEXT);
             INSERT INTO ZREMCDBASELIST VALUES (1, 3, 1, 'Rappels');
             CREATE TABLE ZREMCDREMINDER (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZACCOUNT INTEGER, ZLIST INTEGER,
                ZMARKEDFORDELETION INTEGER, ZALLDAY INTEGER, ZCOMPLETED INTEGER, ZFLAGGED INTEGER, ZPRIORITY INTEGER,
                ZDUEDATE REAL, ZCREATIONDATE REAL, ZLASTMODIFIEDDATE REAL, ZTITLE TEXT, ZNOTES TEXT,
                ZDACALENDARITEMUNIQUEIDENTIFIER TEXT);
             INSERT INTO ZREMCDREMINDER VALUES (1, 39, 1, 1, 0, 0, 0, 0, 0, 747910800, 747900000.5, 747900000.5, 'Rappeler Claire', NULL, 'G1');
             INSERT INTO ZREMCDREMINDER VALUES (2, 39, 1, 1, 0, 0, 0, 0, 0, NULL, 662000000, 662000000, 'Batterie', 'a noter', 'G2');",
        );
        let r = rows(
            "/private/var/mobile/Containers/Shared/AppGroup/group.com.apple.reminders/Container_v1/Stores/Data-A.sqlite",
            db,
        );
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|a| a.kind == "ios.reminders"));
        assert_eq!(text(&r[0], "title"), Some("Rappeler Claire"));
        assert_eq!(text(&r[0], "list"), Some("Rappels"));
        assert_eq!(text(&r[0], "account"), Some("iCloud"));
        assert_eq!(text(&r[0], "due"), Some("2024-09-13 09:00:00"));
        assert_eq!(r[0].data["alarms"], serde_json::json!(1));
        assert_eq!(text(&r[1], "notes"), Some("a noter"));
        // No due date: the creation stands for it in the timeline.
        assert_eq!(r[1].occurred.as_deref(), Some("2021-12-24 00:53:20"));
    }

    /// `FORENSICS_IOS_REMINDERS=<Data-*.sqlite>`: a real iPhone's store, read.
    #[test]
    #[ignore]
    fn real_an_iphones_reminders_are_read() {
        let Ok(file) = std::env::var("FORENSICS_IOS_REMINDERS") else {
            return;
        };
        let bytes = std::fs::read(file).unwrap();
        let r = rows(
            "/private/var/mobile/Containers/Shared/AppGroup/group.com.apple.reminders/Container_v1/Stores/Data-A.sqlite",
            bytes,
        );
        for a in &r {
            println!("{} | {:?} | {:?}", a.kind, a.occurred, a.data);
        }
    }

    /// The places of an iPhone: Maps' searches, what the Personalization Portrait
    /// learned, the Weather application's cities.
    #[test]
    fn the_places_an_iphone_kept_are_read() {
        let base = "/private/var/mobile/Containers/Shared/AppGroup/";
        let maps = database(
            "CREATE TABLE ZHISTORYITEM (Z_PK INTEGER PRIMARY KEY, ZCREATETIME REAL, ZQUERY TEXT,
                ZLOCATIONDISPLAY TEXT, ZLATITUDE REAL, ZLONGITUDE REAL);
             INSERT INTO ZHISTORYITEM VALUES (1, 747900000.5, 'gare', 'Gare de Lyon', 48.8443, 2.3735);
             INSERT INTO ZHISTORYITEM VALUES (2, 747900400, NULL, NULL, 0, 0);",
        );
        let r = rows(
            &format!("{base}group.com.apple.Maps/Maps/MapsSync_0.0.1"),
            maps,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].kind, "ios.locations");
        assert_eq!(text(&r[0], "source"), Some("Apple Maps search history"));
        assert_eq!(text(&r[0], "name"), Some("Gare de Lyon"));
        assert_eq!(text(&r[0], "latitude"), Some("48.844300"));
        assert_eq!(text(&r[0], "detail"), Some("search: gare"));
        assert_eq!(text(&r[0], "time"), Some("2024-09-13 06:00:00"));

        let portrait = database(
            "CREATE TABLE sources (id INTEGER PRIMARY KEY, seconds_from_1970 INTEGER, bundle_id TEXT, group_id TEXT);
             CREATE TABLE loc_records (id INTEGER PRIMARY KEY, source_id INTEGER, cll_latitude_degrees REAL,
                cll_longitude_degrees REAL, clp_name TEXT, clp_thoroughfare TEXT, clp_subthoroughfare TEXT,
                clp_locality TEXT, clp_postalcode TEXT, clp_country TEXT, category INTEGER);
             INSERT INTO sources VALUES (1, 1700000000, 'com.apple.mobilesafari', NULL);
             INSERT INTO loc_records VALUES (1, 1, 48.85, 2.35, 'Tour Eiffel', 'Avenue Anatole France', '5',
                'Paris', '75007', 'France', 3);",
        );
        let r = rows(
            "/private/var/mobile/Library/PersonalizationPortrait/PPSQLDatabase.db",
            portrait,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "name"), Some("Tour Eiffel"));
        assert_eq!(
            text(&r[0], "address"),
            Some("5 Avenue Anatole France, 75007 Paris, France")
        );
        assert_eq!(text(&r[0], "bundle_id"), Some("com.apple.mobilesafari"));
        assert_eq!(text(&r[0], "time"), Some("2023-11-14 22:13:20"));

        let weather = plist(
            "<dict><key>LastUpdated</key><date>2024-01-02T03:04:05Z</date><key>Cities</key><array>\
             <dict><key>Name</key><string>Brest</string><key>Country</key><string>France</string>\
             <key>Lat</key><real>48.39</real><key>Lon</key><real>-4.48</real></dict></array>\
             <key>LocalWeather</key><dict><key>Name</key><string>Quimper</string>\
             <key>Lat</key><real>47.99</real><key>Lon</key><real>-4.1</real></dict></dict>",
        );
        let r = rows(
            &format!(
                "{base}group.com.apple.weather/Library/Preferences/group.com.apple.weather.plist"
            ),
            weather,
        );
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "name"), Some("Brest"));
        assert_eq!(text(&r[0], "longitude"), Some("-4.480000"));
        assert_eq!(text(&r[0], "time"), Some("2024-01-02 03:04:05"));
        assert_eq!(text(&r[1], "detail"), Some("local weather"));
    }

    /// The Health store of an iPhone: quantities, sleep and a workout, with the
    /// source of `healthdb.sqlite` beside it.
    #[test]
    fn the_health_of_an_iphone_is_read() {
        let secure = database(
            "CREATE TABLE samples (data_id INTEGER PRIMARY KEY, data_type INTEGER, start_date REAL, end_date REAL);
             CREATE TABLE quantity_samples (data_id INTEGER PRIMARY KEY, quantity REAL);
             CREATE TABLE category_samples (data_id INTEGER PRIMARY KEY, value INTEGER);
             CREATE TABLE objects (data_id INTEGER PRIMARY KEY, provenance INTEGER);
             CREATE TABLE data_provenances (ROWID INTEGER PRIMARY KEY, source_id INTEGER, device_id INTEGER,
                source_version TEXT, tz_name TEXT, origin_product_type TEXT);
             CREATE TABLE workouts (data_id INTEGER PRIMARY KEY, activity_type INTEGER, duration REAL,
                total_distance REAL, total_energy_burned REAL);
             INSERT INTO data_provenances VALUES (1, 1, 1, '17.1', 'Europe/Paris', 'iPhone10,4');
             INSERT INTO samples VALUES (1, 7, 747900000, 747900600);
             INSERT INTO quantity_samples VALUES (1, 112);
             INSERT INTO samples VALUES (2, 5, 747900700, 747900700);
             INSERT INTO quantity_samples VALUES (2, 1.2);
             INSERT INTO samples VALUES (3, 63, 747940000, 747950000);
             INSERT INTO category_samples VALUES (3, 4);
             INSERT INTO samples VALUES (4, 79, 747960000, 747963600);
             INSERT INTO workouts VALUES (4, 37, 3600, 8.5, 540.2);
             INSERT INTO samples VALUES (5, 999, 1, 2);
             INSERT INTO objects VALUES (1, 1), (2, 1), (3, 1), (4, 1);",
        );
        let side = database(
            "CREATE TABLE sources (ROWID INTEGER PRIMARY KEY, name TEXT);
             CREATE TABLE source_devices (ROWID INTEGER PRIMARY KEY, name TEXT, hardware TEXT);
             INSERT INTO sources VALUES (1, 'Camille iPhone');
             INSERT INTO source_devices VALUES (1, '__NONE__', 'iPhone10,4');",
        );
        let side: Arc<dyn crate::datasource::DataSource> =
            Arc::new(crate::datasource::memory::BytesSource::new(side));
        let input = Input {
            path: "/private/var/mobile/Library/Health/healthdb_secure.sqlite",
            source: Arc::new(crate::datasource::memory::BytesSource::new(secure)),
            sibling: &move |name| (name == "healthdb.sqlite").then(|| side.clone()),
        };
        let r = crate::artifacts::ios::read(crate::artifacts::ios::Kind::Health, &input).unwrap();
        let by = |t: &str| r.iter().find(|a| text(a, "type") == Some(t)).unwrap();
        assert_eq!(r.len(), 4);
        assert!(r.iter().all(|a| a.kind == "ios.health"));
        let steps = by("Steps");
        assert_eq!(text(steps, "value"), Some("112"));
        assert_eq!(text(steps, "start"), Some("2024-09-13 06:00:00"));
        assert_eq!(text(steps, "source"), Some("Camille iPhone"));
        assert_eq!(text(steps, "timezone"), Some("Europe/Paris"));
        assert_eq!(text(steps, "hardware"), Some("iPhone10,4"));
        // A heart rate is stored in hertz.
        assert_eq!(text(by("Heart rate"), "value"), Some("72"));
        assert_eq!(text(by("Heart rate"), "unit"), Some("bpm"));
        assert_eq!(text(by("Sleep"), "value"), Some("asleep (deep)"));
        let run = by("Workout");
        assert_eq!(text(run, "value"), Some("Running"));
        assert_eq!(text(run, "detail"), Some("60 min, 8.5 km, 540.2 kcal"));
        assert_eq!(text(run, "start"), Some("2024-09-13 22:40:00"));
    }

    /// Bluetooth devices, voice memos, a draft and a Wallet pass.
    #[test]
    fn the_small_stores_of_an_iphone_are_read() {
        let phone = "/private/var/mobile/";
        // Bluetooth: Low Energy (paired and other), and the classic devices' plist.
        let le = database(
            "CREATE TABLE PairedDevices (Uuid TEXT, Name TEXT, NameOrigin INTEGER, Address TEXT, ResolvedAddress TEXT,
                LastSeenTime REAL, LastConnectionTime REAL);
             CREATE TABLE OtherDevices (Name TEXT, Address TEXT, LastSeenTime REAL, Uuid TEXT);
             INSERT INTO PairedDevices VALUES ('U1', 'Casque', 1, 'AA:BB', 'CC:DD', 747900000, 747900400);
             INSERT INTO OtherDevices VALUES ('Enceinte', 'EE:FF', 1700000000, 'U2');",
        );
        let r = rows(
            "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.bluetooth/Library/Database/com.apple.MobileBluetooth.ledevices.paired.db",
            le,
        );
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|a| a.kind == "ios.bluetooth"));
        assert_eq!(text(&r[0], "name"), Some("Casque"));
        // Apple's seconds, and Unix seconds, told by their size.
        assert_eq!(text(&r[0], "bt_last_seen"), Some("2024-09-13 06:00:00"));
        assert_eq!(text(&r[1], "bt_last_seen"), Some("2023-11-14 22:13:20"));
        assert_eq!(text(&r[0], "kind"), Some("paired (Low Energy)"));
        let classic = plist(
            "<dict><key>00-11-22</key><dict><key>Name</key><string>Voiture</string>\
             <key>LastSeenTime</key><real>1700000000</real><key>DeviceIdProduct</key><integer>3</integer></dict></dict>",
        );
        let r = rows(
            "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.bluetooth/Library/Preferences/com.apple.MobileBluetooth.devices.plist",
            classic,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "address"), Some("00-11-22"));
        assert_eq!(text(&r[0], "name"), Some("Voiture"));

        // Voice memos.
        let memos = database(
            "CREATE TABLE ZCLOUDRECORDING (Z_PK INTEGER PRIMARY KEY, ZDATE REAL, ZDURATION REAL,
                ZCUSTOMLABELFORSORTING TEXT, ZPATH TEXT);
             INSERT INTO ZCLOUDRECORDING VALUES (1, 747900000, 3725.4, 'Rendez-vous', '/x/a.m4a');",
        );
        let r = rows(
            &format!("{phone}Containers/Shared/AppGroup/group.com.apple.VoiceMemos.shared/Recordings/CloudRecordings.db"),
            memos,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "duration"), Some("1:02:05"));
        assert_eq!(text(&r[0], "title"), Some("Rendez-vous"));
        assert_eq!(text(&r[0], "recording_path"), Some("/x/a.m4a"));

        // A draft: an archived attributed string inside the plist.
        let uid = |n: u64| plist::Value::Uid(plist::Uid::new(n));
        let dict = |v: Vec<(&str, plist::Value)>| {
            plist::Value::Dictionary(v.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
        };
        let archive = dict(vec![
            ("$archiver", plist::Value::String("NSKeyedArchiver".into())),
            ("$top", dict(vec![("root", uid(1))])),
            (
                "$objects",
                plist::Value::Array(vec![
                    plist::Value::String("$null".into()),
                    dict(vec![("NSString", uid(2))]),
                    plist::Value::String("Je suis en retard".into()),
                ]),
            ),
        ]);
        let mut inner = Vec::new();
        archive.to_writer_binary(&mut inner).unwrap();
        let mut outer = plist::Dictionary::new();
        outer.insert("text".into(), plist::Value::Data(inner));
        let mut bytes = Vec::new();
        plist::Value::Dictionary(outer)
            .to_writer_binary(&mut bytes)
            .unwrap();
        let r = rows(
            &format!("{phone}Library/SMS/Drafts/+33600000001/composition.plist"),
            bytes,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "chat"), Some("+33600000001"));
        assert_eq!(text(&r[0], "content"), Some("Je suis en retard"));

        // A Wallet pass.
        let pass = r#"{"description":"Carte fidélité","organizationName":"Stocard","serialNumber":"S1",
            "passTypeIdentifier":"pass.x","relevantDate":"2024-01-02T04:04:05+01:00",
            "barcodes":[{"message":"123456","format":"PKBarcodeFormatQR"}],
            "storeCard":{"primaryFields":[{"key":"p","label":"Points","value":42}],
                         "backFields":[{"key":"b","value":"merci"}]}}"#;
        let r = rows(
            &format!("{phone}Library/Passes/Cards/abc.pkpass/pass.json"),
            pass.as_bytes().to_vec(),
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "name"), Some("Carte fidélité"));
        assert_eq!(text(&r[0], "pass_style"), Some("storeCard"));
        assert_eq!(text(&r[0], "barcode"), Some("123456"));
        assert_eq!(text(&r[0], "relevant_date"), Some("2024-01-02 03:04:05"));
        assert_eq!(text(&r[0], "detail"), Some("Points: 42; b: merci"));
    }

    /// Podcasts, the Clock, Shortcuts and iCloud Drive.
    #[test]
    fn podcasts_clock_shortcuts_and_icloud_drive_are_read() {
        let phone = "/private/var/mobile/";
        let podcasts = database(
            "CREATE TABLE ZMTPODCAST (Z_PK INTEGER PRIMARY KEY, ZADDEDDATE REAL, ZLASTDATEPLAYED REAL, ZAUTHOR TEXT,
                ZTITLE TEXT, ZFEEDURL TEXT, ZITEMDESCRIPTION TEXT);
             CREATE TABLE ZMTEPISODE (Z_PK INTEGER PRIMARY KEY, ZIMPORTDATE REAL, ZLASTDATEPLAYED REAL, ZPLAYCOUNT INTEGER,
                ZAUTHOR TEXT, ZTITLE TEXT, ZITUNESSUBTITLE TEXT, ZASSETURL TEXT, ZWEBPAGEURL TEXT, ZDURATION REAL);
             INSERT INTO ZMTPODCAST VALUES (1, 747900000, NULL, 'Radio Exemple', 'Une émission', 'https://f.example/rss', 'Un podcast');
             INSERT INTO ZMTEPISODE VALUES (1, 747900400, 747900700, 2, 'Radio Exemple', 'Episode 1', 'sous-titre',
                'https://a.example/1.mp3', NULL, 1805.2);",
        );
        let r = rows(
            &format!("{phone}Containers/Shared/AppGroup/243LU875E5.groups.com.apple.podcasts/Documents/MTLibrary.sqlite"),
            podcasts,
        );
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "kind"), Some("show"));
        assert_eq!(text(&r[0], "title"), Some("Une émission"));
        assert_eq!(text(&r[1], "kind"), Some("episode"));
        assert_eq!(text(&r[1], "duration"), Some("0:30:05"));
        assert_eq!(text(&r[1], "last_played"), Some("2024-09-13 06:11:40"));
        assert_eq!(r[1].data["play_count"], serde_json::json!(2));

        let clock = plist(
            "<dict><key>MTAlarms</key><dict><key>MTAlarms</key><array><dict><key>$MTAlarm</key><dict>\
             <key>MTAlarmHour</key><integer>7</integer><key>MTAlarmMinute</key><integer>5</integer>\
             <key>MTAlarmTitle</key><string>Reveil</string><key>MTAlarmEnabled</key><true/>\
             <key>MTAlarmRepeatSchedule</key><integer>31</integer>\
             <key>MTAlarmFireDate</key><date>2024-01-02T06:05:00Z</date>\
             <key>MTAlarmSound</key><dict><key>$MTSound</key><dict><key>MTSoundToneID</key><string>Radar</string></dict></dict>\
             </dict></dict></array></dict>\
             <key>MTTimers</key><dict><key>MTTimers</key><array><dict><key>$MTTimer</key><dict>\
             <key>MTTimerTitle</key><string>Pates</string><key>MTTimerDuration</key><real>600</real>\
             <key>MTTimerState</key><integer>1</integer></dict></dict></array></dict></dict>",
        );
        let r = rows(
            &format!("{phone}Library/Preferences/com.apple.mobiletimerd.plist"),
            clock,
        );
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "alarm_time"), Some("07:05"));
        assert_eq!(
            text(&r[0], "repeat_days"),
            Some("Monday, Tuesday, Wednesday, Thursday, Friday")
        );
        assert_eq!(text(&r[0], "sound"), Some("Radar"));
        assert_eq!(text(&r[0], "next_fire"), Some("2024-01-02 06:05:00"));
        assert_eq!(text(&r[1], "kind"), Some("timer"));
        assert_eq!(text(&r[1], "detail"), Some("600 s, state 1"));

        let shortcuts = database(
            "CREATE TABLE ZSHORTCUT (Z_PK INTEGER PRIMARY KEY, ZCREATIONDATE REAL, ZMODIFICATIONDATE REAL,
                ZLASTRUNEVENTDATE REAL, ZNAME TEXT, ZACTIONCOUNT INTEGER, ZRUNEVENTSCOUNT INTEGER, ZWORKFLOWID TEXT);
             INSERT INTO ZSHORTCUT VALUES (1, 747900000, 747900400, 747900700, 'Maison', 4, 9, 'W1');",
        );
        let r = rows(
            &format!("{phone}Library/Shortcuts/Shortcuts.sqlite"),
            shortcuts,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "name"), Some("Maison"));
        assert_eq!(r[0].data["runs"], serde_json::json!(9));
        assert_eq!(text(&r[0], "last_run"), Some("2024-09-13 06:11:40"));

        let drive = database(
            "CREATE TABLE app_libraries (app_library_name TEXT);
             CREATE TABLE client_items (item_id BLOB, item_parent_id BLOB, item_filename TEXT, item_birthtime INTEGER,
                version_mtime INTEGER, item_lastusedtime INTEGER, app_library_rowid INTEGER, version_size INTEGER,
                item_trash_put_back_path TEXT);
             INSERT INTO app_libraries VALUES ('com.apple.CloudDocs');
             INSERT INTO client_items VALUES (x'01', NULL, 'Documents', 1700000000, 0, 0, 1, 0, NULL);
             INSERT INTO client_items VALUES (x'02', x'01', 'Contrats', 1700000000, 0, 0, 1, 0, NULL);
             INSERT INTO client_items VALUES (x'03', x'02', 'bail.pdf', 1700000000, 1700000100, 1700000200, 1, 2048, '/Documents/old');",
        );
        let r = rows(
            &format!("{phone}Library/Application Support/CloudDocs/session/db/client.db"),
            drive,
        );
        let pdf = r
            .iter()
            .find(|a| text(a, "name") == Some("bail.pdf"))
            .unwrap();
        assert_eq!(text(pdf, "folder"), Some("Documents/Contrats"));
        assert_eq!(text(pdf, "app"), Some("com.apple.CloudDocs"));
        assert_eq!(text(pdf, "modified_on"), Some("2023-11-14 22:15:00"));
        assert_eq!(pdf.data["size"], serde_json::json!(2048));
        assert_eq!(text(pdf, "deleted_from"), Some("/Documents/old"));
    }

    /// Uber's searched places, saved places and the positions its queue kept.
    #[test]
    fn what_uber_kept_of_the_places_is_read() {
        let docs =
            "/private/var/mobile/Containers/Data/Application/com.ubercab.UberClient/Documents/";
        let places = database(
            "CREATE TABLE place (_id INTEGER PRIMARY KEY, tag TEXT, title_segment TEXT, subtitle_segment TEXT,
                latitude REAL, longitude REAL, latitude_v2 REAL, longitude_v2 REAL, place_result TEXT,
                timestamp_ms INTEGER, uber_id TEXT);
             CREATE TABLE hits (_id INTEGER PRIMARY KEY, fk_place_row_id INTEGER, timestamp_ms INTEGER);
             INSERT INTO place VALUES (1, 'HOME', 'Gare du Nord', '18 rue de Dunkerque', 48.8809, 2.3553, NULL, NULL,
                '{\"location\":{\"addressLine1\":\"Gare du Nord\",\"fullAddress\":\"18 rue de Dunkerque, Paris\",
                  \"categories\":[\"train\",\"station\"]}}', 1700000000000, 'u1');
             INSERT INTO hits VALUES (1, 1, 1700000100000);",
        );
        let r = rows(&format!("{docs}database.db"), places);
        let searched = r
            .iter()
            .find(|a| text(a, "source") == Some("Uber: place searched"))
            .unwrap();
        assert_eq!(text(searched, "name"), Some("Gare du Nord"));
        assert_eq!(text(searched, "time"), Some("2023-11-14 22:15:00"));
        let saved = r
            .iter()
            .find(|a| text(a, "source") == Some("Uber: place saved"))
            .unwrap();
        assert_eq!(text(saved, "address"), Some("18 rue de Dunkerque, Paris"));
        assert_eq!(text(saved, "detail"), Some("train, station"));
        assert_eq!(text(saved, "latitude"), Some("48.880900"));

        let queue = database(
            "CREATE TABLE message (auto_row_id INTEGER PRIMARY KEY, message_type TEXT, content TEXT);
             INSERT INTO message VALUES (1, 'ping', '{\"jsonConformingObject\":{\"meta\":{\"time_ms\":1700000000000,
                \"location\":{\"gps_time_ms\":1700000005000,\"city\":\"Paris\",\"latitude\":48.85,
                \"longitude\":2.35,\"horizontal_accuracy\":10,\"speed\":1.5}}}}');
             INSERT INTO message VALUES (2, 'ping', '{\"jsonConformingObject\":{\"meta\":{}}}');",
        );
        // Another application's file of the same name is nothing, not a failure.
        for name in ["database.db", "ur_message.db"] {
            let other = try_rows(&format!("{docs}{name}"), b"SQLCipher or Realm".to_vec());
            assert_eq!(other.map(|r| r.len()), Ok(0), "{name}");
        }
        let r = rows(&format!("{docs}ur_message.db"), queue);
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "source"), Some("Uber: position of the phone"));
        assert_eq!(text(&r[0], "name"), Some("Paris"));
        assert_eq!(text(&r[0], "longitude"), Some("2.350000"));
        assert_eq!(text(&r[0], "time"), Some("2023-11-14 22:13:25"));
        assert_eq!(
            text(&r[0], "detail"),
            Some("accuracy 10 m, speed 1.5, message ping")
        );
    }

    #[test]
    fn the_time_meta_applications_were_open_is_read() {
        let db = database(
            "CREATE TABLE intervals (seq_num INTEGER PRIMARY KEY, start_walltime INTEGER, start_event INTEGER,
                end_walltime INTEGER, end_event INTEGER);
             INSERT INTO intervals VALUES (1, 1700000000, 1, 1700003725, 2);
             INSERT INTO intervals VALUES (2, 0, 1, 0, 2);",
        );
        let r = rows(
            "/private/var/mobile/Containers/Data/Application/com.burbn.instagram/Documents/time_in_app_50000000486.db",
            db,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].kind, "ios.app_usage");
        assert_eq!(text(&r[0], "app"), Some("com.burbn.instagram"));
        assert_eq!(text(&r[0], "account"), Some("50000000486"));
        assert_eq!(text(&r[0], "duration"), Some("1:02:05"));
        assert_eq!(text(&r[0], "start"), Some("2023-11-14 22:13:20"));
    }

    /// Every reader added from iLEAPP's formats, on truncated and corrupted
    /// copies of a store holding all their tables, of their property lists and
    /// of a Wallet pass: never a panic.
    #[test]
    fn damaged_ios_stores_never_panic() {
        let phone = "/private/var/mobile/";
        let app = "/private/var/mobile/Containers/Data/Application/X/Documents/";
        let every_table = database(
            "CREATE TABLE ZHISTORYITEM (Z_PK INTEGER PRIMARY KEY, ZCREATETIME REAL, ZQUERY TEXT, ZLOCATIONDISPLAY TEXT, ZLATITUDE REAL, ZLONGITUDE REAL);
             INSERT INTO ZHISTORYITEM VALUES (1, 747900000.5, 'gare', 'Gare de Lyon', 48.8443, 2.3735);
             CREATE TABLE sources (id INTEGER PRIMARY KEY, seconds_from_1970 INTEGER, bundle_id TEXT, name TEXT);
             CREATE TABLE loc_records (id INTEGER PRIMARY KEY, source_id INTEGER, cll_latitude_degrees REAL, cll_longitude_degrees REAL, clp_name TEXT);
             INSERT INTO sources VALUES (1, 1700000000, 'b', 'n');
             INSERT INTO loc_records VALUES (1, 1, 48.8, 2.3, 'x');
             CREATE TABLE samples (data_id INTEGER PRIMARY KEY, data_type INTEGER, start_date REAL, end_date REAL);
             CREATE TABLE quantity_samples (data_id INTEGER PRIMARY KEY, quantity REAL);
             CREATE TABLE category_samples (data_id INTEGER PRIMARY KEY, value INTEGER);
             CREATE TABLE objects (data_id INTEGER PRIMARY KEY, provenance INTEGER);
             CREATE TABLE data_provenances (ROWID INTEGER PRIMARY KEY, source_id INTEGER, device_id INTEGER, source_version TEXT, tz_name TEXT);
             CREATE TABLE workouts (data_id INTEGER PRIMARY KEY, activity_type INTEGER, duration REAL, total_distance REAL, total_energy_burned REAL);
             INSERT INTO samples VALUES (1, 7, 747900000, 747900600), (2, 63, 1, 2), (3, 79, 5, 6);
             INSERT INTO quantity_samples VALUES (1, 112);
             INSERT INTO category_samples VALUES (2, 4);
             INSERT INTO objects VALUES (1, 1), (3, 1);
             INSERT INTO data_provenances VALUES (1, 1, 1, '17', 'Europe/Paris');
             INSERT INTO workouts VALUES (3, 37, 60, 1, 2);
             CREATE TABLE PairedDevices (Uuid TEXT, Name TEXT, Address TEXT, LastSeenTime REAL);
             CREATE TABLE OtherDevices (Name TEXT, Address TEXT, LastSeenTime REAL, Uuid TEXT);
             INSERT INTO PairedDevices VALUES ('U', 'C', 'A', 1700000000);
             CREATE TABLE ZCLOUDRECORDING (Z_PK INTEGER PRIMARY KEY, ZDATE REAL, ZDURATION REAL, ZCUSTOMLABELFORSORTING TEXT, ZPATH TEXT);
             INSERT INTO ZCLOUDRECORDING VALUES (1, 747900000, 12, 't', 'p');
             CREATE TABLE ZMTPODCAST (Z_PK INTEGER PRIMARY KEY, ZADDEDDATE REAL, ZTITLE TEXT);
             CREATE TABLE ZMTEPISODE (Z_PK INTEGER PRIMARY KEY, ZIMPORTDATE REAL, ZTITLE TEXT, ZDURATION REAL);
             INSERT INTO ZMTPODCAST VALUES (1, 747900000, 'p');
             INSERT INTO ZMTEPISODE VALUES (1, 747900000, 'e', 1e300);
             CREATE TABLE ZSHORTCUT (Z_PK INTEGER PRIMARY KEY, ZCREATIONDATE REAL, ZNAME TEXT);
             INSERT INTO ZSHORTCUT VALUES (1, 747900000, 's');
             CREATE TABLE app_libraries (app_library_name TEXT);
             CREATE TABLE client_items (item_id BLOB, item_parent_id BLOB, item_filename TEXT, version_mtime INTEGER);
             INSERT INTO client_items VALUES (x'01', x'01', 'loop', 1700000000);
             CREATE TABLE place (_id INTEGER PRIMARY KEY, title_segment TEXT, latitude REAL, longitude REAL, place_result TEXT);
             CREATE TABLE hits (_id INTEGER PRIMARY KEY, fk_place_row_id INTEGER, timestamp_ms INTEGER);
             INSERT INTO place VALUES (1, 'g', 48.8, 2.3, '{\"location\":{\"categories\":[1,\"x\"]}}');
             INSERT INTO hits VALUES (1, 1, 1700000000000);
             CREATE TABLE message (auto_row_id INTEGER PRIMARY KEY, message_type TEXT, content TEXT);
             INSERT INTO message VALUES (1, 'p', '{\"jsonConformingObject\":{\"meta\":{\"location\":{\"latitude\":48.8,\"longitude\":2.3}}}}');
             CREATE TABLE intervals (seq_num INTEGER PRIMARY KEY, start_walltime INTEGER, end_walltime INTEGER);
             INSERT INTO intervals VALUES (1, 1700000000, 1600000000);",
        );
        let sqlite_paths = [
            format!("{phone}Containers/Shared/AppGroup/G/Maps/MapsSync_0.0.1"),
            format!("{phone}Library/PersonalizationPortrait/PPSQLDatabase.db"),
            format!("{phone}Library/Health/healthdb_secure.sqlite"),
            "/private/var/containers/Shared/SystemGroup/G/Library/Database/com.apple.MobileBluetooth.ledevices.paired.db".to_string(),
            format!("{phone}Containers/Shared/AppGroup/G/Recordings/CloudRecordings.db"),
            format!("{phone}Containers/Shared/AppGroup/G/Documents/MTLibrary.sqlite"),
            format!("{phone}Library/Shortcuts/Shortcuts.sqlite"),
            format!("{phone}Library/Application Support/CloudDocs/session/db/client.db"),
            format!("{app}database.db"),
            format!("{app}ur_message.db"),
            format!("{app}time_in_app_1.db"),
        ];
        let weather = plist(
            "<dict><key>Cities</key><array><dict><key>Name</key><string>B</string><key>Lat</key><real>48.3</real>\
             <key>Lon</key><real>-4.4</real></dict></array></dict>",
        );
        let clock = plist(
            "<dict><key>MTAlarms</key><dict><key>MTAlarms</key><array><dict><key>$MTAlarm</key><dict>\
             <key>MTAlarmHour</key><integer>7</integer><key>MTAlarmMinute</key><integer>5</integer>\
             <key>MTAlarmRepeatSchedule</key><integer>-1</integer></dict></dict></array></dict></dict>",
        );
        let classic = plist(
            "<dict><key>00-11</key><dict><key>Name</key><string>V</string>\
             <key>LastSeenTime</key><real>1e300</real></dict></dict>",
        );
        let pass =
            r#"{"description":"c","storeCard":{"primaryFields":[{"label":"P","value":{"a":1}}]},
            "relevantDate":"not a date","barcodes":[]}"#
                .as_bytes()
                .to_vec();
        let others: Vec<(String, Vec<u8>)> = vec![
            (
                format!("{phone}Containers/Shared/AppGroup/G/Library/Preferences/group.com.apple.weather.plist"),
                weather,
            ),
            (format!("{phone}Library/Preferences/com.apple.mobiletimerd.plist"), clock),
            (
                "/private/var/containers/Shared/SystemGroup/G/Library/Preferences/com.apple.MobileBluetooth.devices.plist".to_string(),
                classic,
            ),
            (format!("{phone}Library/Passes/Cards/a.pkpass/pass.json"), pass),
        ];
        let damaged = |good: &[u8]| -> Vec<Vec<u8>> {
            let mut out = vec![good.to_vec()];
            for cut in (0..good.len()).step_by(97) {
                let mut b = good[..cut].to_vec();
                if let Some(x) = b.get_mut(cut / 2) {
                    *x ^= 0xA5;
                }
                out.push(b);
                let mut whole = good.to_vec();
                whole[cut] = whole[cut].wrapping_add(0x41);
                out.push(whole);
            }
            out
        };
        for path in &sqlite_paths {
            assert!(classify(path).is_some(), "{path}");
            for bytes in damaged(&every_table) {
                let r = std::panic::catch_unwind(|| {
                    let _ = try_rows(path, bytes);
                });
                assert!(r.is_ok(), "{path}");
            }
        }
        for (path, good) in &others {
            assert!(classify(path).is_some(), "{path}");
            for bytes in damaged(good) {
                let r = std::panic::catch_unwind(|| {
                    let _ = try_rows(path, bytes);
                });
                assert!(r.is_ok(), "{path}");
            }
        }
        // A non-ASCII folder before the container does not shift the cut.
        let r = rows(
            "/İİ/Kelvin\u{212A}/private/var/mobile/Containers/Data/Application/com.burbn.instagram/Documents/time_in_app_1.db",
            every_table.clone(),
        );
        assert_eq!(text(&r[0], "app"), Some("com.burbn.instagram"));
        // The same files of a full extraction (containers named by a UUID).
        for path in [
            "/private/var/mobile/Containers/Data/Application/1F2E-AB/Documents/ur_message.db",
            "/private/var/mobile/Containers/Shared/AppGroup/77AA-CD/Maps/MapsSync_0.0.1",
            "/private/var/mobile/Containers/Shared/AppGroup/77AA-CD/Recordings/CloudRecordings.db",
            "/private/var/mobile/Containers/Shared/AppGroup/77AA-CD/Documents/MTLibrary.sqlite",
        ] {
            assert!(matches!(classify(path), Some(Role::Ios(_))), "{path}");
        }
    }

    #[test]
    fn the_devices_itunes_met_and_a_backup_of_one_are_described() {
        let devices = plist(
            "<dict><key>Devices</key><dict><key>0123456789ABCDEF</key><dict>\
             <key>Device Class</key><string>iPhone</string><key>Product Type</key><string>iPhone5,4</string>\
             <key>Serial Number</key><string>F2LABC</string><key>IMEI</key><string>35000000000001</string>\
             <key>Use Count</key><integer>12</integer><key>Firmware Version String</key><string>10.3.3</string>\
             <key>Connected</key><date>2020-09-13T12:26:40Z</date></dict></dict></dict>",
        );
        let r = rows("/Users/a/Library/Preferences/com.apple.iPod.plist", devices);
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "product_type"), Some("iPhone5,4"));
        assert_eq!(text(&r[0], "connected"), Some("2020-09-13 12:26:40"));
        assert_eq!(r[0].data["use_count"], serde_json::json!(12));
        assert_eq!(text(&r[0], "device_id"), Some("0123456789ABCDEF"));

        let info = plist(
            "<dict><key>Device Name</key><string>iPhone de Marie</string><key>Product Name</key><string>iPhone 8</string>\
             <key>Product Version</key><string>13.1.3</string><key>Unique Identifier</key><string>00112233</string>\
             <key>Last Backup Date</key><date>2020-09-13T12:36:40Z</date>\
             <key>Installed Applications</key><array><string>net.whatsapp.WhatsApp</string><string>com.spotify.client</string></array></dict>",
        );
        let manifest = plist(
            "<dict><key>IsEncrypted</key><true/><key>WasPasscodeSet</key><true/>\
             <key>Date</key><date>2020-09-13T12:26:40Z</date></dict>",
        );
        let status = plist("<dict><key>BackupState</key><string>new</string></dict>");
        let sibling = |name: &str| -> Option<Arc<dyn crate::datasource::DataSource>> {
            let bytes = match name {
                "Manifest.plist" => manifest.clone(),
                "Status.plist" => status.clone(),
                _ => return None,
            };
            Some(Arc::new(BytesSource::new(bytes)))
        };
        let path = "/Users/a/Library/Application Support/MobileSync/Backup/00112233/Info.plist";
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(info)),
            sibling: &sibling,
        };
        let role = classify(path).unwrap();
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        let r = super::super::read(role, &input, &wanted, &EventFilter::default()).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].kind, "macos.ios_backups");
        assert_eq!(text(&r[0], "product"), Some("iPhone 8"));
        assert_eq!(text(&r[0], "ios_version"), Some("13.1.3"));
        assert_eq!(text(&r[0], "encrypted"), Some("yes"));
        assert_eq!(text(&r[0], "manifest_date"), Some("2020-09-13 12:26:40"));
        assert_eq!(text(&r[0], "backup_state"), Some("new"));
        assert_eq!(text(&r[0], "folder"), Some("00112233"));
        assert_eq!(r[0].data["applications_count"], serde_json::json!(2));
        // An application's own Info.plist is still an application.
        assert_eq!(
            classify("/Applications/Safari.app/Contents/Info.plist").map(Role::kinds),
            Some(&["macos.applications"][..])
        );
    }

    #[test]
    fn a_package_receipt_says_what_was_installed_and_when() {
        let body = plist(
            "<dict><key>InstallDate</key><date>2020-09-13T12:26:40Z</date><key>InstallPrefixPath</key><string>Applications/</string>\
             <key>InstallProcessName</key><string>storedownloadd</string><key>PackageFileName</key><string>InstallOS.pkg</string>\
             <key>PackageIdentifier</key><string>com.apple.pkg.InstallOS</string><key>PackageVersion</key><string>12.0.49</string></dict>",
        );
        let r = rows(
            "/private/var/db/receipts/com.apple.pkg.InstallOS.plist",
            body,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].occurred.as_deref(), Some("2020-09-13 12:26:40"));
        assert_eq!(text(&r[0], "package"), Some("com.apple.pkg.InstallOS"));
        assert_eq!(text(&r[0], "process"), Some("storedownloadd"));
    }

    #[test]
    fn a_photos_library_of_the_old_layout_gives_photos_albums_and_people() {
        let db = database(
            "CREATE TABLE RKMaster (modelId INTEGER PRIMARY KEY, uuid TEXT, createDate REAL, isInTrash INTEGER, inTrashDate REAL,
                duration REAL, fileSize INTEGER, width INTEGER, height INTEGER, UTI TEXT, importGroupUuid TEXT, fileName TEXT,
                imagePath TEXT, imageDate REAL, originalFileName TEXT, originalFileSize INTEGER);
             CREATE TABLE RKVersion (modelId INTEGER PRIMARY KEY, uuid TEXT, masterUuid TEXT, name TEXT, isFavorite INTEGER,
                isInTrash INTEGER, isHidden INTEGER, imageDate REAL, lastModifiedDate REAL, imageTimeZoneName TEXT,
                hasAdjustments INTEGER, latitude REAL, longitude REAL, extendedDescription TEXT);
             CREATE TABLE RKImportGroup (modelId INTEGER PRIMARY KEY, uuid TEXT, importDate INTEGER);
             CREATE TABLE RKAlbum (modelId INTEGER PRIMARY KEY, uuid TEXT, name TEXT, createDate REAL, isInTrash INTEGER, isHidden INTEGER);
             CREATE TABLE RKAlbumVersion (modelId INTEGER PRIMARY KEY, versionId INTEGER, albumId INTEGER);
             CREATE TABLE RKKeyword (modelId INTEGER PRIMARY KEY, name TEXT);
             CREATE TABLE RKKeywordForVersion (modelId INTEGER PRIMARY KEY, versionId INTEGER, keywordId INTEGER);
             CREATE TABLE RKPlace (modelId INTEGER PRIMARY KEY, defaultName TEXT);
             CREATE TABLE RKPlaceForVersion (modelId INTEGER PRIMARY KEY, versionId INTEGER, placeId INTEGER);
             CREATE TABLE RKPerson (modelId INTEGER PRIMARY KEY, uuid TEXT, name TEXT, displayName TEXT, faceCount INTEGER, isVerified INTEGER);
             CREATE TABLE RKFace (modelId INTEGER PRIMARY KEY, isInTrash INTEGER, personId INTEGER, imageModelId INTEGER);
             CREATE TABLE RKFolder (modelId INTEGER PRIMARY KEY, uuid TEXT, name TEXT, createDate REAL, isHidden INTEGER, isInTrash INTEGER);
             INSERT INTO RKImportGroup VALUES (1, 'G1', 553000000);
             INSERT INTO RKMaster VALUES (1, 'M1', 553000100, 0, NULL, 0, 120000, 640, 800, 'public.jpeg', 'G1', 'IMG_1.JPG',
                '2016/03/30/20160330-030640/IMG_1.JPG', 481000000, 'IMG_0042.JPG', 120000);
             INSERT INTO RKMaster VALUES (2, 'M2', 553000200, 1, 553999999, 12.4, 5000000, 1920, 1080, 'com.apple.quicktime-movie', 'G1', 'MOV.MOV',
                '2016/03/30/x/MOV.MOV', 481000500, 'MOV_0001.MOV', 5000000);
             INSERT INTO RKVersion VALUES (10, 'V1', 'M1', 'Plage', 1, 0, 0, 481000000, 553000300, 'GMT+0200', 1, 48.4, -4.5, 'au bord de l eau');
             INSERT INTO RKVersion VALUES (11, 'V2', 'M2', NULL, 0, 0, 1, 481000500, 553000300, NULL, 0, -180, -180, NULL);
             INSERT INTO RKAlbum VALUES (1, 'AxBD', 'Vacances 2016', 553000000, 0, 0);
             INSERT INTO RKAlbum VALUES (2, 'videoSloMoAlbum', 'Ralentis', 553000000, 0, 0);
             INSERT INTO RKAlbum VALUES (3, 'Zzz', NULL, 553000000, 0, 0);
             INSERT INTO RKAlbumVersion VALUES (1, 10, 1), (2, 10, 2), (3, 11, 1);
             INSERT INTO RKKeyword VALUES (1, 'Famille');
             INSERT INTO RKKeywordForVersion VALUES (1, 10, 1);
             INSERT INTO RKPlace VALUES (1, 'Brest'), (2, 'France');
             INSERT INTO RKPlaceForVersion VALUES (1, 10, 1), (2, 10, 2);
             INSERT INTO RKPerson VALUES (1, 'P1', 'Ann Martin', NULL, 7, 1), (2, 'P2', '', '', 3, 0);
             INSERT INTO RKFace VALUES (1, 0, 1, 10), (2, 1, 1, 10), (3, 0, 2, 10);
             INSERT INTO RKFolder VALUES (1, 'F1', 'Voyages', 553000000, 0, 0);",
        );
        let r = rows(
            "/Users/a/Pictures/Photos Library.photoslibrary/database/photos.db",
            db,
        );
        let of =
            |kind: &str| -> Vec<&NewArtifact> { r.iter().filter(|a| a.kind == kind).collect() };
        let photos = of("macos.photos");
        assert_eq!(photos.len(), 2);
        let p = photos[0];
        assert_eq!(text(p, "file_name"), Some("IMG_0042.JPG"));
        assert_eq!(
            text(p, "path"),
            Some("Masters/2016/03/30/20160330-030640/IMG_1.JPG")
        );
        assert_eq!(text(p, "kind"), Some("photo"));
        assert_eq!(text(p, "taken"), Some("2016-03-30 03:06:40"));
        assert_eq!(p.occurred.as_deref(), Some("2016-03-30 03:06:40"));
        assert_eq!(text(p, "imported"), Some("2018-07-11 11:06:40"));
        assert_eq!(text(p, "latitude"), Some("48.400000"));
        assert_eq!(text(p, "favorite"), Some("yes"));
        assert_eq!(text(p, "edited"), Some("yes"));
        assert_eq!(text(p, "caption"), Some("au bord de l eau"));
        // The albums the user made (not Photos' own), the keyword, the places, the person
        // once (the face in the trash does not count).
        assert_eq!(p.data["albums"], serde_json::json!(["Vacances 2016"]));
        assert_eq!(p.data["keywords"], serde_json::json!(["Famille"]));
        assert_eq!(p.data["places"], serde_json::json!(["Brest", "France"]));
        assert_eq!(p.data["people"], serde_json::json!(["Ann Martin"]));
        let v = photos[1];
        assert_eq!(text(v, "kind"), Some("video"));
        assert_eq!(v.data["duration"], serde_json::json!(12));
        assert_eq!(text(v, "trashed"), Some("yes"));
        assert_eq!(text(v, "hidden"), Some("yes"));
        // "No location" is not a place.
        assert_eq!(text(v, "latitude"), None);
        let albums = of("macos.photos_albums");
        assert_eq!(
            albums
                .iter()
                .map(|a| text(a, "name").unwrap())
                .collect::<Vec<_>>(),
            ["Vacances 2016", "Voyages"]
        );
        assert_eq!(albums[0].data["photos"], serde_json::json!(2));
        assert_eq!(text(albums[1], "kind"), Some("folder"));
        // Only the people the user named.
        let people = of("macos.photos_people");
        assert_eq!(people.len(), 1);
        assert_eq!(text(people[0], "name"), Some("Ann Martin"));
        assert_eq!(people[0].data["faces"], serde_json::json!(7));
    }

    #[test]
    fn what_shot_a_photo_and_how_it_was_looked_at_are_read() {
        let db = database(
            "CREATE TABLE ZASSET (Z_PK INTEGER PRIMARY KEY, ZADDITIONALATTRIBUTES INTEGER, ZEXTENDEDATTRIBUTES INTEGER,
                ZKIND INTEGER, ZDATECREATED REAL, ZDIRECTORY TEXT, ZFILENAME TEXT, ZUUID TEXT, ZAVALANCHEUUID TEXT);
             CREATE TABLE ZADDITIONALASSETATTRIBUTES (Z_PK INTEGER PRIMARY KEY, ZORIGINALFILENAME TEXT,
                ZVIEWCOUNT INTEGER, ZPLAYCOUNT INTEGER, ZSHARECOUNT INTEGER, ZLASTVIEWEDDATE REAL);
             CREATE TABLE ZEXTENDEDATTRIBUTES (Z_PK INTEGER PRIMARY KEY, ZCAMERAMAKE TEXT, ZCAMERAMODEL TEXT,
                ZLENSMODEL TEXT, ZISO INTEGER, ZAPERTURE REAL, ZSHUTTERSPEED REAL, ZFOCALLENGTH REAL);
             INSERT INTO ZADDITIONALASSETATTRIBUTES VALUES (1, 'IMG_1.HEIC', 3, 0, 1, 747900000);
             INSERT INTO ZEXTENDEDATTRIBUTES VALUES (1, 'Apple', 'iPhone XR', 'iPhone XR back camera 4.25mm f/1.8', 64, 1.8, 0.008, 4.25);
             INSERT INTO ZASSET VALUES (1, 1, 1, 0, 747937000, 'A', 'x.HEIC', 'U1', 'AV1');",
        );
        let r = rows("/private/var/mobile/Media/PhotoData/Photos.sqlite", db);
        let p = r.iter().find(|a| a.kind == "ios.photos").unwrap();
        assert_eq!(text(p, "camera"), Some("Apple iPhone XR"));
        assert_eq!(text(p, "lens"), Some("iPhone XR back camera 4.25mm f/1.8"));
        assert_eq!(text(p, "exposure"), Some("ISO 64, f/1.8, 0.0080 s, 4.2 mm"));
        assert_eq!(text(p, "last_viewed"), Some("2024-09-13 06:00:00"));
        assert_eq!(p.data["view_count"], serde_json::json!(3));
        assert_eq!(p.data["share_count"], serde_json::json!(1));
        assert!(!p.data.contains_key("play_count"));
        assert_eq!(text(p, "burst"), Some("yes"));
    }

    #[test]
    fn a_photos_library_of_the_new_layout_finds_its_join_tables_by_their_columns() {
        // The entity numbers in the names (`Z_26ASSETS`, `Z_3ASSETS`) are this model's.
        let db = database(
            "CREATE TABLE ZASSET (Z_PK INTEGER PRIMARY KEY, ZADDITIONALATTRIBUTES INTEGER, ZKIND INTEGER, ZTRASHEDSTATE INTEGER,
                ZFAVORITE INTEGER, ZHIDDEN INTEGER, ZHASADJUSTMENTS INTEGER, ZWIDTH INTEGER, ZHEIGHT INTEGER, ZDATECREATED REAL,
                ZADDEDDATE REAL, ZMODIFICATIONDATE REAL, ZTRASHEDDATE REAL, ZDURATION REAL, ZLATITUDE REAL, ZLONGITUDE REAL,
                ZDIRECTORY TEXT, ZFILENAME TEXT, ZUUID TEXT);
             CREATE TABLE ZADDITIONALASSETATTRIBUTES (Z_PK INTEGER PRIMARY KEY, ZORIGINALFILESIZE INTEGER, ZIMPORTEDBY INTEGER,
                ZORIGINALFILENAME TEXT, ZTIMEZONENAME TEXT, ZTITLE TEXT, ZIMPORTEDBYBUNDLEIDENTIFIER TEXT, ZIMPORTEDBYDISPLAYNAME TEXT);
             CREATE TABLE ZGENERICALBUM (Z_PK INTEGER PRIMARY KEY, ZKIND INTEGER, ZTRASHEDSTATE INTEGER, ZCREATIONDATE REAL, ZTITLE TEXT, ZUUID TEXT);
             CREATE TABLE Z_26ASSETS (Z_26ALBUMS INTEGER, Z_3ASSETS INTEGER);
             CREATE TABLE ZKEYWORD (Z_PK INTEGER PRIMARY KEY, ZTITLE TEXT);
             CREATE TABLE Z_1KEYWORDS (Z_1ASSETATTRIBUTES INTEGER, Z_36KEYWORDS INTEGER);
             CREATE TABLE ZPERSON (Z_PK INTEGER PRIMARY KEY, ZDISPLAYNAME TEXT, ZFULLNAME TEXT, ZFACECOUNT INTEGER, ZVERIFIEDTYPE INTEGER, ZPERSONUUID TEXT);
             CREATE TABLE ZDETECTEDFACE (Z_PK INTEGER PRIMARY KEY, ZASSET INTEGER, ZPERSON INTEGER);
             INSERT INTO ZADDITIONALASSETATTRIBUTES VALUES (1, 127718, 5, 'Photo.jpg', 'Europe/London', 'Un titre', 'org.example.app', 'Exemple');
             INSERT INTO ZASSET VALUES (1, 1, 0, 0, 1, 0, 0, 264, 371, 554000000, 554000100, 554000200, NULL, 0, 51.5, -0.12,
                'B', 'B6289BC2.jpeg', 'U1');
             INSERT INTO ZGENERICALBUM VALUES (1, 2, 0, 554000000, 'Beber', 'A1');
             INSERT INTO ZGENERICALBUM VALUES (2, 3571, 0, 554000000, 'progress-sync', 'A2');
             INSERT INTO ZGENERICALBUM VALUES (3, 4000, 0, 554000000, 'Voyages', 'A3');
             INSERT INTO Z_26ASSETS VALUES (1, 1), (2, 1);
             INSERT INTO ZKEYWORD VALUES (1, 'Famille');
             INSERT INTO Z_1KEYWORDS VALUES (1, 1);
             INSERT INTO ZPERSON VALUES (1, 'Ann', 'Ann Martin', 4, 1, 'PU1');
             INSERT INTO ZDETECTEDFACE VALUES (1, 1, 1);",
        );
        let r = rows(
            "/Users/a/Pictures/Photos Library.photoslibrary/database/Photos.sqlite",
            db,
        );
        let of =
            |kind: &str| -> Vec<&NewArtifact> { r.iter().filter(|a| a.kind == kind).collect() };
        let photos = of("macos.photos");
        assert_eq!(photos.len(), 1);
        let p = photos[0];
        assert_eq!(text(p, "file_name"), Some("Photo.jpg"));
        assert_eq!(text(p, "path"), Some("originals/B/B6289BC2.jpeg"));
        assert_eq!(text(p, "latitude"), Some("51.500000"));
        assert_eq!(text(p, "time_zone"), Some("Europe/London"));
        assert_eq!(text(p, "title"), Some("Un titre"));
        // The application that saved it.
        assert_eq!(
            text(p, "imported_by_app"),
            Some("Exemple (org.example.app)")
        );
        assert_eq!(p.data["size"], serde_json::json!(127718));
        // Both albums hold the asset, the system's progress album is not listed as one.
        assert_eq!(
            p.data["albums"],
            serde_json::json!(["Beber", "progress-sync"])
        );
        assert_eq!(p.data["keywords"], serde_json::json!(["Famille"]));
        assert_eq!(p.data["people"], serde_json::json!(["Ann"]));
        let albums = of("macos.photos_albums");
        assert_eq!(
            albums
                .iter()
                .map(|a| text(a, "name").unwrap())
                .collect::<Vec<_>>(),
            ["Beber", "Voyages"]
        );
        assert_eq!(albums[0].data["photos"], serde_json::json!(1));
        assert_eq!(of("macos.photos_people").len(), 1);
        // A library with neither layout's tables gives nothing.
        let none = rows(
            "/Users/a/Pictures/Photos Library.photoslibrary/database/Photos.sqlite",
            database("CREATE TABLE t (a);"),
        );
        assert!(none.is_empty());
    }

    #[test]
    fn permissions_are_read_from_both_layouts_of_the_tcc_database() {
        let old = database(
            "CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, allowed INTEGER, prompt_count INTEGER,
                indirect_object_identifier TEXT, last_modified INTEGER);
             INSERT INTO access VALUES ('kTCCServiceCamera', 'us.zoom.xos', 0, 1, 1, 'UNUSED', 1600000000);
             INSERT INTO access VALUES ('kTCCServiceMicrophone', '/usr/bin/x', 1, 0, 2, NULL, 1600000100);",
        );
        let r = rows(
            "/Users/a/Library/Application Support/com.apple.TCC/TCC.db",
            old,
        );
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "service"), Some("Camera"));
        assert_eq!(text(&r[0], "allowed"), Some("allowed"));
        assert_eq!(text(&r[0], "client_type"), Some("bundle"));
        assert_eq!(text(&r[0], "modified"), Some("2020-09-13 12:26:40"));
        assert_eq!(text(&r[0], "scope"), Some("user"));
        assert_eq!(text(&r[0], "target"), None);
        assert_eq!(text(&r[1], "allowed"), Some("refused"));
        assert_eq!(text(&r[1], "client_type"), Some("path"));
        assert_eq!(r[1].data["prompt_count"], serde_json::json!(2));

        let new = database(
            "CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER, auth_reason INTEGER,
                auth_version INTEGER, indirect_object_identifier TEXT, last_modified INTEGER);
             INSERT INTO access VALUES ('kTCCServicePhotos', 'com.apple.mail', 0, 3, 2, 1, 'UNUSED', 1600000325);
             INSERT INTO access VALUES ('kTCCServiceAppleEvents', 'com.apple.Terminal', 0, 2, 3, 1, 'com.apple.finder', 1600000400);",
        );
        let r = rows("/Library/Application Support/com.apple.TCC/TCC.db", new);
        assert_eq!(text(&r[0], "allowed"), Some("limited"));
        assert_eq!(text(&r[0], "reason"), Some("the user consented"));
        assert_eq!(text(&r[0], "scope"), Some("system"));
        assert_eq!(text(&r[1], "target"), Some("com.apple.finder"));
        assert_eq!(text(&r[1], "reason"), Some("the user set it"));
    }

    #[test]
    fn the_system_versions_and_the_saved_windows_and_vlc_are_read() {
        let version = |name: &str, v: &str, build: &str| {
            plist(&format!(
                "<dict><key>ProductName</key><string>{name}</string><key>ProductUserVisibleVersion</key><string>{v}</string>\
                 <key>ProductBuildVersion</key><string>{build}</string></dict>"
            ))
        };
        let r = rows(
            "/System/Library/CoreServices/SystemVersion.plist",
            version("macOS", "12.7.6", "21H1320"),
        );
        assert_eq!(
            (text(&r[0], "state"), text(&r[0], "version")),
            (Some("current"), Some("12.7.6"))
        );
        let r = rows(
            "/private/var/db/PreviousSystemVersion.plist",
            version("Mac OS X", "10.12.6", "16G29"),
        );
        assert_eq!(
            (text(&r[0], "state"), text(&r[0], "build")),
            (Some("previous"), Some("16G29"))
        );

        // The menu bar is not a window; a window's title is kept.
        let windows = plist(
            "<array><dict><key>NSIsMainMenuBar</key><integer>1</integer></dict>\
             <dict><key>NSWindowID</key><integer>2</integer><key>NSTitle</key><string>Récents</string></dict>\
             <dict><key>NSWindowID</key><integer>3</integer></dict></array>",
        );
        let r = rows(
            "/Users/a/Library/Saved Application State/com.apple.finder.savedState/windows.plist",
            windows,
        );
        assert_eq!(text(&r[0], "application"), Some("com.apple.finder"));
        assert_eq!(r[0].data["windows"], serde_json::json!(2));
        assert_eq!(r[0].data["titles"], serde_json::json!(["Récents"]));

        let vlc = plist(
            "<dict><key>recentlyPlayedMediaList</key><array><string>file:///Users/a/Desktop/film%20un.avi</string>\
             <string>smb://nas/x.mkv</string></array>\
             <key>recentlyPlayedMedia</key><dict><key>file:///Users/a/Desktop/film%20un.avi</key><integer>7543</integer></dict></dict>",
        );
        let r = rows("/Users/a/Library/Preferences/org.videolan.vlc.plist", vlc);
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "target"), Some("/Users/a/Desktop/film un.avi"));
        assert_eq!(r[0].data["resume_at"], serde_json::json!(7543));
        assert_eq!(text(&r[1], "url"), Some("smb://nas/x.mkv"));
        assert_eq!(r[1].title.as_deref(), Some("x.mkv"));
    }

    #[test]
    fn network_use_and_quick_look_previews_are_summed_by_process_and_by_file() {
        let usage = database(
            "CREATE TABLE ZPROCESS (Z_PK INTEGER PRIMARY KEY, ZFIRSTTIMESTAMP REAL, ZTIMESTAMP REAL, ZBUNDLENAME TEXT, ZPROCNAME TEXT);
             CREATE TABLE ZLIVEUSAGE (Z_PK INTEGER PRIMARY KEY, ZHASPROCESS INTEGER, ZWIFIIN REAL, ZWIFIOUT REAL, ZWIREDIN REAL,
                ZWIREDOUT REAL, ZWWANIN REAL, ZWWANOUT REAL);
             INSERT INTO ZPROCESS VALUES (1, 481000000, 553000000, 'com.x.app', 'x');
             INSERT INTO ZLIVEUSAGE VALUES (1, 1, 1000, 10, 0, 0, 5, 0), (2, 1, 500, 5, 0, 0, 0, 0), (3, 99, 7, 7, 7, 7, 7, 7);",
        );
        let r = rows("/private/var/networkd/netusage.sqlite", usage);
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "process"), Some("x"));
        assert_eq!(r[0].data["wifi_in"], serde_json::json!(1500));
        assert_eq!(r[0].data["wifi_out"], serde_json::json!(15));
        assert_eq!(r[0].data["cellular_in"], serde_json::json!(5));
        assert!(!r[0].data.contains_key("wired_in"));
        assert_eq!(text(&r[0], "last_seen"), Some("2018-07-11 11:06:40"));

        let version = |date: f64, size: i64| -> String {
            format!("x'{}'", {
                let mut d = plist::Dictionary::new();
                d.insert("date".into(), plist::Value::Real(date));
                d.insert("size".into(), plist::Value::Integer(size.into()));
                d.insert(
                    "gen".into(),
                    plist::Value::String("com.apple.qlgenerator.image".into()),
                );
                let mut b = Vec::new();
                plist::Value::Dictionary(d)
                    .to_writer_binary(&mut b)
                    .unwrap();
                b.iter().map(|x| format!("{x:02x}")).collect::<String>()
            })
        };
        let cache = database(&format!(
            "CREATE TABLE files (folder TEXT, file_name TEXT, fs_id TEXT, version BLOB);
             CREATE TABLE thumbnails (file_id INTEGER, size INTEGER, hit_count INTEGER, last_hit_date INTEGER);
             INSERT INTO files VALUES ('/Users/a/Desktop', 'photo.png', 'id', {});
             INSERT INTO files VALUES ('/Users/a/Desktop', 'never.png', 'id2', NULL);
             INSERT INTO thumbnails VALUES (1, 256, 2, 553000000), (1, 64, 1, 553000500);",
            version(627647807.0, 142545)
        ));
        let r = rows(
            "/private/var/folders/21/x/C/com.apple.QuickLook.thumbnailcache/index.sqlite",
            cache,
        );
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "path"), Some("/Users/a/Desktop/photo.png"));
        assert_eq!(r[0].data["hits"], serde_json::json!(3));
        assert_eq!(r[0].data["thumbnails"], serde_json::json!(2));
        assert_eq!(text(&r[0], "last_hit"), Some("2018-07-11 11:15:00"));
        assert_eq!(r[0].data["size"], serde_json::json!(142545));
        assert_eq!(
            text(&r[0], "generator"),
            Some("com.apple.qlgenerator.image")
        );
        assert_eq!(r[0].occurred.as_deref(), Some("2018-07-11 11:15:00"));
        assert!(!r[1].data.contains_key("hits"));
    }

    #[test]
    fn an_application_path_keeps_its_letters_whatever_lower_case_does_to_them() {
        // The Kelvin sign is three bytes, its lower case `k` one: an offset found in
        // the lower-cased path would land elsewhere in the original.
        let path =
            "/Users/\u{212A}\u{212A}\u{2126}/Applications/\u{e9}\u{e9}.app/Contents/Info.plist";
        let info = plist("<dict><key>CFBundleName</key><string>Été</string></dict>");
        let r = rows(path, info);
        assert_eq!(r.len(), 1);
        assert_eq!(
            text(&r[0], "path"),
            Some("/Users/\u{212A}\u{212A}\u{2126}/Applications/\u{e9}\u{e9}.app")
        );
    }

    #[test]
    fn an_iphones_files_are_the_ios_catalogues_and_a_macs_are_not() {
        for (path, kind) in [
            (
                "/private/var/mobile/Library/AddressBook/AddressBook.sqlitedb",
                "ios.contacts",
            ),
            (
                "/private/var/mobile/Library/Calendar/Calendar.sqlitedb",
                "ios.calendar",
            ),
            ("/private/var/mobile/Library/TCC/TCC.db", "ios.tcc"),
            (
                "/private/var/mobile/Media/PhotoData/Photos.sqlite",
                "ios.photos",
            ),
            (
                "/private/var/mobile/Library/CallHistoryDB/CallHistory.storedata",
                "ios.call_history",
            ),
            (
                "/private/var/mobile/Containers/Shared/AppGroup/group.com.apple.notes/NoteStore.sqlite",
                "ios.notes",
            ),
            (
                "/private/var/preferences/com.apple.wifi.known-networks.plist",
                "ios.wifi_networks",
            ),
            (
                "/private/var/mobile/Library/Preferences/.GlobalPreferences.plist",
                "ios.regional",
            ),
            (
                "/private/var/mobile/Library/Accounts/Accounts3.sqlite",
                "ios.accounts",
            ),
            (
                "/private/var/mobile/Library/FrontBoard/applicationState.db",
                "ios.applications",
            ),
            ("/_Backup/Info.plist", "ios.installed_apps"),
            ("/_Backup/Manifest.plist", "ios.installed_apps"),
            (
                "/private/var/containers/Bundle/Application/AAAA-1/iTunesMetadata.plist",
                "ios.installed_apps",
            ),
            (
                "/private/var/containers/Bundle/Application/AAAA-1/Signal.app/Info.plist",
                "ios.installed_apps",
            ),
            (
                "/private/var/mobile/Containers/Data/Application/BBBB-2/.com.apple.mobile_container_manager.metadata.plist",
                "ios.installed_apps",
            ),
            (
                "/private/var/wireless/Library/Databases/DataUsage.sqlite",
                "ios.data_usage",
            ),
            (
                "/private/var/mobile/Library/CoreDuet/People/interactionC.db",
                "ios.interactions",
            ),
            (
                "/private/var/mobile/Containers/Data/Application/com.ubercab.UberClient/Documents/ur_message.db",
                "ios.locations",
            ),
            (
                "/private/var/mobile/Containers/Data/Application/com.burbn.instagram/Documents/time_in_app_5.db",
                "ios.app_usage",
            ),
            (
                "/private/var/mobile/Library/Health/healthdb_secure.sqlite",
                "ios.health",
            ),
            (
                "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.bluetooth/Library/Database/com.apple.MobileBluetooth.ledevices.other.db",
                "ios.bluetooth",
            ),
            (
                "/private/var/mobile/Containers/Shared/AppGroup/group.com.apple.VoiceMemos.shared/Recordings/CloudRecordings.db",
                "ios.voice_memos",
            ),
            (
                "/private/var/mobile/Library/SMS/Drafts/+33600000001/composition.plist",
                "ios.drafts",
            ),
            (
                "/private/var/mobile/Containers/Shared/AppGroup/243LU875E5.groups.com.apple.podcasts/Documents/MTLibrary.sqlite",
                "ios.podcasts",
            ),
            (
                "/private/var/mobile/Library/Preferences/com.apple.mobiletimerd.plist",
                "ios.alarms",
            ),
            (
                "/private/var/mobile/Library/Shortcuts/Shortcuts.sqlite",
                "ios.shortcuts",
            ),
            (
                "/private/var/mobile/Library/Application Support/CloudDocs/session/db/client.db",
                "ios.icloud_files",
            ),
            (
                "/private/var/mobile/Library/Passes/Cards/abc.pkpass/pass.json",
                "ios.wallet",
            ),
            (
                "/private/var/mobile/Library/PersonalizationPortrait/PPSQLDatabase.db",
                "ios.locations",
            ),
            (
                "/private/var/mobile/Containers/Shared/AppGroup/group.com.apple.Maps/Maps/MapsSync_0.0.1",
                "ios.locations",
            ),
            (
                "/private/var/mobile/Containers/Shared/AppGroup/group.com.apple.weather/Library/Preferences/group.com.apple.weather.plist",
                "ios.locations",
            ),
        ] {
            let role = classify(path).unwrap_or_else(|| panic!("{path}"));
            assert!(matches!(role, Role::Ios(_)), "{path}");
            assert_eq!(role.kinds()[0], kind, "{path}");
        }
        // The same framework's files on a Mac stay the macOS catalogue's.
        for (path, kind) in [
            (
                "/Users/a/Library/Application Support/CallHistoryDB/CallHistory.storedata",
                "macos.call_history",
            ),
            (
                "/Users/a/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite",
                "macos.notes",
            ),
        ] {
            let role = classify(path).unwrap();
            assert!(matches!(role, Role::Macos(_)), "{path}");
            assert_eq!(role.kinds()[0], kind, "{path}");
        }
        // Not an iPhone's: another folder of that name.
        assert!(classify("/Users/a/Documents/AddressBook.sqlitedb").is_none());
        // A Cellebrite extraction that mounted `/private/var` as a file system of its own
        // (`filesystem2/mobile/...`, iOS 16) is the phone's too; Proton Mail's store is told by its place.
        for (path, kind) in [
            (
                "/Ext/filesystem2/mobile/Library/CallHistoryDB/CallHistory.storedata",
                "ios.call_history",
            ),
            (
                "/Ext/filesystem2/mobile/Library/AddressBook/AddressBook.sqlitedb",
                "ios.contacts",
            ),
            (
                "/Ext/filesystem2/mobile/Containers/Shared/AppGroup/U/ProtonMail.sqlite",
                "ios.proton_mail",
            ),
        ] {
            let role = classify(path).unwrap();
            assert_eq!(role.kinds()[0], kind, "{path}");
        }
        assert!(
            classify("/Ext/filesystemx/mobile/Library/AddressBook/AddressBook.sqlitedb").is_none()
        );
        // Each platform's treatment asks for its own catalogue only.
        let ask = |ids: &[&str]| -> Vec<String> { ids.iter().map(|s| s.to_string()).collect() };
        assert!(crate::artifacts::expand_ios(&ask(&["ios_communication"]))
            .iter()
            .all(|k| k.starts_with("ios.")));
        assert!(crate::artifacts::expand(&ask(&["ios_communication", "ios.notes"])).is_empty());
        assert!(crate::artifacts::expand_macos(&ask(&["ios_photos"])).is_empty());
    }

    #[test]
    fn the_applications_installed_on_an_iphone_come_from_the_store_the_containers_and_the_bundle() {
        // A bundle's `Info.plist` is not a framework's, nor a deeper file's.
        for deeper in [
            "/private/var/containers/Bundle/Application/AAAA-1/Signal.app/Frameworks/X.framework/Info.plist",
            "/private/var/containers/Bundle/Application/AAAA-1/Info.plist",
        ] {
            assert!(classify(deeper).is_none(), "{deeper}");
        }
        let store = plist(
            "<dict><key>softwareVersionBundleId</key><string>org.example.chat</string>
             <key>itemName</key><string>Chat</string>
             <key>bundleShortVersionString</key><string>3.2.1</string>
             <key>bundleVersion</key><string>321</string>
             <key>artistName</key><string>Example Inc.</string>
             <key>genre</key><string>Social Networking</string>
             <key>itemId</key><integer>123456</integer>
             <key>releaseDate</key><string>2020-01-02T08:00:00Z</string>
             <key>com.apple.iTunesStore.downloadInfo</key><dict>
               <key>accountInfo</key><dict><key>AppleID</key><string>buyer@example.org</string></dict>
               <key>purchaseDate</key><string>2023-12-24T19:48:12Z</string></dict></dict>",
        );
        let r = rows(
            "/private/var/containers/Bundle/Application/AAAA-1/iTunesMetadata.plist",
            store,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].kind, "ios.installed_apps");
        assert_eq!(text(&r[0], "source"), Some("App Store"));
        assert_eq!(text(&r[0], "bundle_id"), Some("org.example.chat"));
        assert_eq!(text(&r[0], "app_version"), Some("3.2.1"));
        assert_eq!(text(&r[0], "apple_id"), Some("buyer@example.org"));
        assert_eq!(text(&r[0], "store_id"), Some("123456"));
        assert_eq!(text(&r[0], "purchase_date"), Some("2023-12-24 19:48:12"));
        assert_eq!(text(&r[0], "release_date"), Some("2020-01-02 08:00:00"));
        assert_eq!(r[0].occurred.as_deref(), Some("2023-12-24 19:48:12"));
        assert_eq!(text(&r[0], "container_kind"), Some("bundle"));
        assert_eq!(text(&r[0], "container_id"), Some("AAAA-1"));

        // A data container names its application.
        let meta =
            plist("<dict><key>MCMMetadataIdentifier</key><string>org.example.chat</string></dict>");
        let r = rows(
            "/private/var/mobile/Containers/Data/Application/BBBB-2/.com.apple.mobile_container_manager.metadata.plist",
            meta,
        );
        assert_eq!(text(&r[0], "source"), Some("Container"));
        assert_eq!(text(&r[0], "bundle_id"), Some("org.example.chat"));
        assert_eq!(text(&r[0], "container_kind"), Some("data"));
        assert_eq!(text(&r[0], "container_id"), Some("BBBB-2"));
        assert_eq!(
            text(&r[0], "container_path"),
            Some("/private/var/mobile/Containers/Data/Application/BBBB-2")
        );

        // The bundle's own `Info.plist`.
        let info = plist(
            "<dict><key>CFBundleIdentifier</key><string>org.example.chat</string>
             <key>CFBundleDisplayName</key><string>Chat</string>
             <key>CFBundleShortVersionString</key><string>3.2.1</string>
             <key>MinimumOSVersion</key><string>15.0</string></dict>",
        );
        let r = rows(
            "/private/var/containers/Bundle/Application/AAAA-1/Chat.app/Info.plist",
            info,
        );
        assert_eq!(text(&r[0], "source"), Some("Info.plist"));
        assert_eq!(text(&r[0], "min_os"), Some("15.0"));
        assert_eq!(text(&r[0], "name"), Some("Chat"));
    }

    #[test]
    fn the_applications_a_backup_lists_come_from_its_info_and_manifest_plists() {
        // The App Store's record, kept as a property list inside a data value of `Info.plist`.
        let mut store = plist::Dictionary::new();
        store.insert(
            "softwareVersionBundleId".into(),
            plist::Value::String("org.example.chat".into()),
        );
        store.insert("itemName".into(), plist::Value::String("Chat".into()));
        store.insert(
            "bundleShortVersionString".into(),
            plist::Value::String("3.2.1".into()),
        );
        store.insert("itemId".into(), plist::Value::Integer(123456.into()));
        let mut bytes = Vec::new();
        plist::Value::Dictionary(store)
            .to_writer_binary(&mut bytes)
            .unwrap();
        let mut app = plist::Dictionary::new();
        app.insert("iTunesMetadata".into(), plist::Value::Data(bytes));
        let mut apps = plist::Dictionary::new();
        apps.insert("org.example.chat".into(), plist::Value::Dictionary(app));
        let mut info = plist::Dictionary::new();
        info.insert(
            "Installed Applications".into(),
            plist::Value::Array(vec![
                plist::Value::String("org.example.chat".into()),
                plist::Value::String("org.example.other".into()),
            ]),
        );
        info.insert("Applications".into(), plist::Value::Dictionary(apps));
        let mut xml = Vec::new();
        plist::Value::Dictionary(info)
            .to_writer_xml(&mut xml)
            .unwrap();
        let r = rows("/_Backup/Info.plist", xml);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].kind, "ios.installed_apps");
        assert_eq!(text(&r[0], "bundle_id"), Some("org.example.chat"));
        assert_eq!(text(&r[0], "name"), Some("Chat"));
        assert_eq!(text(&r[0], "app_version"), Some("3.2.1"));
        assert_eq!(text(&r[0], "store_id"), Some("123456"));
        assert_eq!(text(&r[0], "source"), Some("Backup Info.plist"));
        // An application the list names and nothing describes.
        assert_eq!(text(&r[1], "bundle_id"), Some("org.example.other"));
        assert!(text(&r[1], "name").is_none());

        // `Manifest.plist`: the version and the bundle's folder of each.
        let manifest = plist(
            "<dict><key>Applications</key><dict><key>org.example.chat</key><dict>
             <key>CFBundleIdentifier</key><string>org.example.chat</string>
             <key>CFBundleShortVersionString</key><string>3.2.1</string>
             <key>CFBundleVersion</key><string>321</string>
             <key>Path</key><string>/var/containers/Bundle/Application/AAAA-1/Chat.app</string>
             </dict></dict></dict>",
        );
        let r = rows("/_Backup/Manifest.plist", manifest);
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "source"), Some("Backup Manifest.plist"));
        assert_eq!(text(&r[0], "build"), Some("321"));
        assert_eq!(
            text(&r[0], "container_path"),
            Some("/var/containers/Bundle/Application/AAAA-1/Chat.app")
        );
    }

    #[test]
    fn an_iphones_accounts_usage_and_interactions_are_read() {
        let accounts = database(
            "CREATE TABLE ZACCOUNTTYPE (Z_PK INTEGER PRIMARY KEY, ZACCOUNTTYPEDESCRIPTION TEXT);
             CREATE TABLE ZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZACCOUNTTYPE INTEGER, ZACTIVE INTEGER, ZDATE REAL, ZACCOUNTDESCRIPTION TEXT, ZIDENTIFIER TEXT, ZOWNINGBUNDLEID TEXT, ZUSERNAME TEXT);
             INSERT INTO ZACCOUNTTYPE VALUES (43, 'Gmail');
             INSERT INTO ZACCOUNT VALUES (6, 43, 1, 628000000.5, 'Gmail', 'ID-1', 'com.apple.mobilemail', 'a@example.org');",
        );
        let r = rows(
            "/private/var/mobile/Library/Accounts/Accounts3.sqlite",
            accounts,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].kind, "ios.accounts");
        assert_eq!(text(&r[0], "account_type"), Some("Gmail"));
        assert_eq!(text(&r[0], "username"), Some("a@example.org"));
        assert_eq!(r[0].occurred.as_deref(), Some("2020-11-25 12:26:40"));

        let usage = database(
            "CREATE TABLE ZPROCESS (Z_PK INTEGER PRIMARY KEY, ZFIRSTTIMESTAMP REAL, ZTIMESTAMP REAL, ZBUNDLENAME TEXT, ZPROCNAME TEXT);
             CREATE TABLE ZLIVEUSAGE (Z_PK INTEGER PRIMARY KEY, ZHASPROCESS INTEGER, ZWWANIN REAL, ZWWANOUT REAL);
             INSERT INTO ZPROCESS VALUES (1, 627000000.9, 628000000.5, 'com.example.app', 'UUID/com.example.app');
             INSERT INTO ZLIVEUSAGE VALUES (1, 1, 1000, 10);
             INSERT INTO ZLIVEUSAGE VALUES (2, 1, 500, 5);",
        );
        let r = rows(
            "/private/var/wireless/Library/Databases/DataUsage.sqlite",
            usage,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "bundle"), Some("com.example.app"));
        assert_eq!(r[0].data["cellular_in"], 1500);
        assert_eq!(r[0].data["cellular_out"], 15);

        let people = database(
            "CREATE TABLE ZCONTACTS (Z_PK INTEGER PRIMARY KEY, ZDISPLAYNAME TEXT, ZIDENTIFIER TEXT, ZINCOMINGSENDERCOUNT INTEGER, ZOUTGOINGRECIPIENTCOUNT INTEGER, ZFIRSTINCOMINGSENDERDATE REAL, ZLASTINCOMINGSENDERDATE REAL, ZLASTOUTGOINGRECIPIENTDATE REAL);
             CREATE TABLE ZINTERACTIONS (Z_PK INTEGER PRIMARY KEY, ZDIRECTION INTEGER, ZMECHANISM INTEGER, ZSENDER INTEGER, ZSTARTDATE REAL, ZBUNDLEID TEXT);
             CREATE TABLE Z_2INTERACTIONRECIPIENT (Z_2RECIPIENTS INTEGER, Z_3INTERACTIONRECIPIENT INTEGER);
             INSERT INTO ZCONTACTS VALUES (1, 'Jean', '+33600000000', 4, 2, 627500000, 628000000, 628100000);
             INSERT INTO ZINTERACTIONS VALUES (10, 1, 4, NULL, 628000000, 'com.apple.MobileSMS');
             INSERT INTO Z_2INTERACTIONRECIPIENT VALUES (1, 10);",
        );
        let r = rows(
            "/private/var/mobile/Library/CoreDuet/People/interactionC.db",
            people,
        );
        let interaction = r.iter().find(|x| x.kind == "ios.interactions").unwrap();
        assert_eq!(text(interaction, "recipients"), Some("Jean"));
        assert_eq!(text(interaction, "direction"), Some("outgoing"));
        let person = r
            .iter()
            .find(|x| x.kind == "ios.interaction_contacts")
            .unwrap();
        assert_eq!(text(person, "name"), Some("Jean"));
        assert_eq!(person.data["incoming"], 4);
        assert_eq!(person.occurred.as_deref(), Some("2020-11-26 16:13:20"));
    }

    /// The iPhone's own files, copied from a real extraction into `FORENSICS_IOS_DIR`
    /// (`.GlobalPreferences.plist`, `com.apple.preferences.datetime.plist`,
    /// `Accounts3.sqlite`, `applicationState.db`, `DataUsage.sqlite`, `interactionC.db`).
    #[test]
    #[ignore = "needs FORENSICS_IOS_DIR"]
    fn real_iphone_system_files() {
        let dir = std::env::var("FORENSICS_IOS_DIR").expect("FORENSICS_IOS_DIR");
        for (file, path) in [
            (
                ".GlobalPreferences.plist",
                "/private/var/mobile/Library/Preferences/.GlobalPreferences.plist",
            ),
            (
                "com.apple.preferences.datetime.plist",
                "/private/var/mobile/Library/Preferences/com.apple.preferences.datetime.plist",
            ),
            (
                "Accounts3.sqlite",
                "/private/var/mobile/Library/Accounts/Accounts3.sqlite",
            ),
            (
                "applicationState.db",
                "/private/var/mobile/Library/FrontBoard/applicationState.db",
            ),
            (
                "DataUsage.sqlite",
                "/private/var/wireless/Library/Databases/DataUsage.sqlite",
            ),
            (
                "interactionC.db",
                "/private/var/mobile/Library/CoreDuet/People/interactionC.db",
            ),
        ] {
            let bytes = std::fs::read(format!("{dir}/{file}")).unwrap();
            let r = rows(path, bytes);
            let mut kinds: std::collections::BTreeMap<&str, usize> = Default::default();
            for x in &r {
                *kinds.entry(x.kind.as_str()).or_default() += 1;
            }
            println!("REAL {file}: {kinds:?}");
            for x in r.iter().take(4) {
                println!("REAL   {} | {:?} | {:?}", x.kind, x.title, x.occurred);
            }
        }
    }

    /// Every file the settings and phone readers know passes the treatment's path
    /// pre-filter (the file table is narrowed by it before any file is identified).
    #[test]
    fn the_settings_and_phone_files_pass_the_path_prefilter() {
        let mut prefilter = crate::case::like::LikeSet::new(crate::artifacts::PATH_PREFILTERS);
        for path in [
            "/Library/Preferences/.GlobalPreferences.plist",
            "/Users/a/Library/Preferences/.GlobalPreferences.plist",
            "/Users/a/Library/Preferences/ByHost/.GlobalPreferences.ABC.plist",
            "/Library/Preferences/com.apple.HIToolbox.plist",
            "/Users/a/Library/Preferences/com.apple.menuextra.clock.plist",
            "/Library/Preferences/com.apple.SoftwareUpdate.plist",
            "/Users/a/Library/Preferences/com.apple.SetupAssistant.plist",
            "/private/var/run/utmpx",
            "/Users/Deleted Users/claire.dmg",
            "/private/var/mobile/Library/Preferences/.GlobalPreferences.plist",
            "/private/var/mobile/Library/Preferences/com.apple.preferences.datetime.plist",
            "/private/var/mobile/Library/Accounts/Accounts3.sqlite",
            "/private/var/mobile/Library/FrontBoard/applicationState.db",
            "/private/var/wireless/Library/Databases/DataUsage.sqlite",
            "/private/var/mobile/Library/CoreDuet/People/interactionC.db",
            "/private/var/db/biome/streams/restricted/Device.ScreenLocked/local/800000000000001",
            "/filesystem2/db/biome/streams/restricted/Device.BootSession/local/tombstone/7682",
            "/private/var/db/biome/streams/restricted/Device.Power.BatteryLevel/local/1",
            "/private/var/db/biome/streams/restricted/Device.Power.PluggedIn/local/tombstone/2",
            "/private/var/db/biome/streams/restricted/_DKEvent.Device.IsPluggedIn/local/1",
            "/private/var/mobile/Library/Biome/streams/restricted/_DKEvent.Device.BatteryPercentage/local/1",
            "/private/var/db/diagnostics/timesync/000000000000000a.timesync",
            "/_Backup/keychain-backup (decrypted).json",
            // An extraction's (Cellebrite), beside `filesystem<n>/`.
            "/extra/KeychainDump/backup_keychain_v2.plist",
        ] {
            assert!(classify(path).is_some(), "{path} is not identified");
            assert!(
                prefilter.is_match(&path.to_lowercase()),
                "{path} would never reach the readers"
            );
        }
    }

    #[test]
    fn a_phones_keychain_gives_its_passwords_its_keys_and_what_they_hold() {
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let held = b64(&plist(
            "<dict><key>token</key><string>abc</string><key>seed</key><data>AQID</data></dict>",
        ));
        let word = b64(&plist("<string>hunter3</string>"));
        let doc = r#"{"items":[
            {"table":"genp","class":6,"acct":"Livebox","svce":"AirPort","agrp":"apple","pdmn":"ck","sync":0,
             "cdat":"20211101080000.000000Z","mdat":"20250601080000.500000Z","v_Data":"hunter2"},
            {"table":"inet","class":7,"acct":"a@example.org","srvr":"imap.example.org","ptcl":"imap","port":993,
             "pdmn":"ak","sync":true,"mdat":"20240401120000.000000Z","v_Data":"(binary 20 bytes)"},
            {"table":"genp","acct":"closed","v_Data":null},
            {"table":"genp","acct":"held","gena":"beef","invi":0,"musr":"","v_Data":"(binary 90 bytes)","v_Data_b64":"HELD"},
            {"table":"genp","acct":"word","v_Data":"(binary 50 bytes)","v_Data_b64":"WORD"},
            {"table":"keys","kcls":1,"type":73,"bsiz":256,"tkid":"com.apple.setoken:aks","agrp":"apple","v_Data":"(binary 3 bytes)","v_Data_b64":"AQID"},
            {"table":"keys","kcls":2,"type":0,"bsiz":0,"labl":"a text key","UUID":"K-1","v_Data":"0123456789abcdef"},
            {"table":"genp","acct":"twin","v_Data":"one"},
            {"table":"genp","acct":"twin","v_Data":"two","UUID":"B-2"},
            {"table":"genp","acct":"twin","v_Data":"three"}],
            "closed":{"genp:10":4,"keys:9":1,"inet:6":2}}"#
            .replace("HELD", &held)
            .replace("WORD", &word);
        let r = rows(
            "/_Backup/keychain-backup (decrypted).json",
            doc.into_bytes(),
        );
        assert!(r.iter().all(|x| x.kind == "ios.keychain"));
        let wifi = r
            .iter()
            .find(|x| text(x, "service") == Some("AirPort"))
            .unwrap();
        assert_eq!(text(wifi, "secret"), Some("hunter2"));
        assert_eq!(text(wifi, "kind"), Some("Generic password"));
        assert_eq!(text(wifi, "protection"), Some("after first unlock"));
        assert_eq!(wifi.occurred.as_deref(), Some("2025-06-01 08:00:00"));
        let mail = r
            .iter()
            .find(|x| text(x, "server") == Some("imap.example.org"))
            .unwrap();
        assert_eq!(mail.data["port"], 993);
        assert_eq!(text(mail, "synchronized"), Some("yes"));
        // What a secret that is no text holds is said, and every attribute no column has.
        let of = |title: &str| {
            r.iter()
                .find(|x| x.title.as_deref() == Some(title))
                .unwrap()
        };
        assert_eq!(
            text(of("held"), "secret_data"),
            Some(r#"{"seed":"010203","token":"abc"}"#)
        );
        assert_eq!(text(of("held"), "attributes"), Some("gena: beef"));
        assert_eq!(text(of("word"), "secret"), Some("hunter3"));
        assert_eq!(text(of("word"), "secret_data"), None);
        // A key says what it is; its bytes are never taken for a password.
        let key = of("private key, EC, 256 bits, Secure Enclave");
        assert_eq!(text(key, "kind"), Some("Cryptographic key"));
        assert_eq!(text(key, "secret_data"), Some("010203"));
        let words = of("a text key");
        assert_eq!(text(words, "description"), Some("symmetric key"));
        assert_eq!(text(words, "secret"), None);
        assert_eq!(text(words, "secret_data"), Some("0123456789abcdef"));
        assert_eq!(words.origin_locator.as_deref(), Some("K-1"));
        // Items of the same name and date have each their own tags.
        let twins = r.iter().filter(|x| x.title.as_deref() == Some("twin"));
        let places: Vec<_> = twins.map(|x| x.origin_locator.as_deref()).collect();
        assert_eq!(places, [None, Some("B-2"), Some("item 9")]);
        // The closed items are counted, in one summary row: those the phone alone opens, and the others.
        assert_eq!(text(of("closed"), "secret_data"), Some("(not opened)"));
        assert_eq!(text(of("closed"), "secret"), None);
        assert_eq!(
            text(of("Summary"), "description"),
            Some("5 items bound to the phone (\"this device only\") stay closed, 3 items did not open")
        );
        assert_eq!(r.len(), 11);
        // Counts no keychain has.
        let doc = r#"{"items":[],"closed":{"genp:6":18446744073709551615,"inet:6":18446744073709551615}}"#;
        let r = rows("/_Backup/keychain-backup (decrypted).json", doc.into());
        assert_eq!(r.len(), 1);
    }

    /// A certificate of the keychain says who it is for and comes with the RSA key
    /// that pairs with it (the iPhone keeps PKCS#1): what joins the case's certificates.
    #[test]
    fn a_keychains_certificate_comes_with_its_private_key() {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/certificates");
        let cert = std::fs::read(format!("{dir}/cert.der")).unwrap();
        let key = std::fs::read(format!("{dir}/key_pkcs1.der")).unwrap();
        let doc = serde_json::json!({"items": [
            {"table": "cert", "class": 6, "labl": "Alice", "v_Data": "(binary 600 bytes)", "v_Data_b64": b64.encode(&cert)},
            {"table": "keys", "class": 6, "v_Data": "(binary 600 bytes)", "v_Data_b64": b64.encode(&key)},
        ], "closed": {}});
        let r = rows(
            "/_Backup/keychain-backup (decrypted).json",
            doc.to_string().into_bytes(),
        );
        let c = r
            .iter()
            .find(|x| text(x, "kind") == Some("Certificate"))
            .unwrap();
        assert_eq!(text(c, "subject"), Some("Alice Martin"));
        assert_eq!(
            text(c, "thumbprint"),
            Some("21242487527b88ed2f83d19a23fb61d56d964fff")
        );
        assert_eq!(text(c, "not_after"), Some("2036-12-18 14:00:03"));
        assert_eq!(text(c, "private_key"), Some("RSA 1024 bits"));
        assert_eq!(text(c, "secret"), None);
        assert_eq!(
            b64.decode(text(c, "certificate_der").unwrap()).unwrap(),
            cert
        );
        assert_eq!(
            b64.decode(text(c, "private_key_der").unwrap()).unwrap(),
            key
        );
    }

    #[test]
    fn an_iphones_language_keyboards_and_time_zone_are_listed() {
        let g = plist(
            "<dict><key>AppleLanguages</key><array><string>fr-FR</string></array>\
             <key>AppleKeyboards</key><array><string>fr_FR@sw=AZERTY-French;hw=Automatic</string><string>emoji@sw=Emoji</string></array></dict>",
        );
        let r = rows(
            "/private/var/mobile/Library/Preferences/.GlobalPreferences.plist",
            g,
        );
        assert!(r.iter().all(|x| x.kind == "ios.regional"));
        let of = |s: &str| r.iter().find(|x| text(x, "setting") == Some(s)).unwrap();
        assert_eq!(
            text(of("keyboards"), "value"),
            Some("fr_FR@sw=AZERTY-French;hw=Automatic, emoji@sw=Emoji")
        );
        let tz = plist("<dict><key>timezone</key><string>Paris, France</string></dict>");
        let r = rows(
            "/private/var/mobile/Library/Preferences/com.apple.preferences.datetime.plist",
            tz,
        );
        assert_eq!(text(&r[0], "value"), Some("Paris, France"));
    }

    #[test]
    fn an_iphones_contacts_and_events_are_read_from_their_own_tables() {
        let db = database(
            "CREATE TABLE ABPerson (ROWID INTEGER PRIMARY KEY, First TEXT, Middle TEXT, Last TEXT, Organization TEXT, Nickname TEXT, JobTitle TEXT, Department TEXT, Note TEXT, Birthday REAL, CreationDate REAL, ModificationDate REAL, guid TEXT);
             CREATE TABLE ABMultiValue (UID INTEGER PRIMARY KEY, record_id INTEGER, property INTEGER, label INTEGER, value TEXT);
             INSERT INTO ABPerson VALUES (1, 'Jean', NULL, 'Dupont', 'ACME', NULL, 'Chef', NULL, 'Lyon', NULL, 600000000, 628000000, 'G1');
             INSERT INTO ABPerson VALUES (2, NULL, NULL, NULL, 'Garage', NULL, NULL, NULL, NULL, NULL, NULL, NULL, 'G2');
             INSERT INTO ABMultiValue VALUES (1, 1, 3, 0, '06 12 34 56 78');
             INSERT INTO ABMultiValue VALUES (2, 1, 4, 0, 'jean@example.org');
             INSERT INTO ABMultiValue VALUES (3, 1, 5, 0, 'a page');",
        );
        let r = rows(
            "/private/var/mobile/Library/AddressBook/AddressBook.sqlitedb",
            db,
        );
        assert!(r.iter().all(|a| a.kind == "ios.contacts"));
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "name"), Some("Jean Dupont"));
        assert_eq!(text(&r[1], "name"), Some("Garage"));
        assert_eq!(r[0].data["phones"], serde_json::json!(["06 12 34 56 78"]));
        assert_eq!(r[0].data["emails"], serde_json::json!(["jean@example.org"]));
        assert_eq!(text(&r[0], "note"), Some("Lyon"));
        assert_eq!(r[0].occurred.as_deref(), Some("2020-11-25 12:26:40"));

        let db = database(
            "CREATE TABLE Calendar (ROWID INTEGER PRIMARY KEY, title TEXT);
             CREATE TABLE Location (ROWID INTEGER PRIMARY KEY, title TEXT, address TEXT, item_owner_id INTEGER);
             CREATE TABLE Participant (ROWID INTEGER PRIMARY KEY, owner_id INTEGER, email TEXT, phone_number TEXT);
             CREATE TABLE CalendarItem (ROWID INTEGER PRIMARY KEY, entity_type INTEGER, summary TEXT, description TEXT, start_date REAL, end_date REAL, start_tz TEXT, all_day INTEGER, calendar_id INTEGER, url TEXT, creation_date REAL, last_modified REAL, UUID TEXT);
             INSERT INTO Calendar VALUES (2, 'Travail');
             INSERT INTO CalendarItem VALUES (1, 2, 'Réunion', 'ordre du jour', 628000000, 628003600, 'Europe/Paris', 0, 2, NULL, 627000000, 627500000, 'E1');
             INSERT INTO CalendarItem VALUES (2, 3, 'un rappel', NULL, 1, 1, NULL, 0, 2, NULL, NULL, NULL, 'T1');
             INSERT INTO Location VALUES (1, 'Salle 3', NULL, 1);
             INSERT INTO Participant VALUES (1, 1, 'jean@example.org', NULL);",
        );
        let r = rows("/private/var/mobile/Library/Calendar/Calendar.sqlitedb", db);
        assert_eq!(r.len(), 1, "only the events");
        assert_eq!(text(&r[0], "title"), Some("Réunion"));
        assert_eq!(text(&r[0], "calendar"), Some("Travail"));
        assert_eq!(text(&r[0], "location"), Some("Salle 3"));
        assert_eq!(
            r[0].data["attendees"],
            serde_json::json!(["jean@example.org"])
        );
        assert_eq!(text(&r[0], "start"), Some("2020-11-25 12:26:40"));
    }

    #[test]
    fn contacts_and_events_are_gathered_with_what_hangs_on_them() {
        let db = database(
            "CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER PRIMARY KEY, Z_NAME VARCHAR);
             INSERT INTO Z_PRIMARYKEY VALUES (21, 'ABCDContact'), (23, 'ABCDInfo');
             CREATE TABLE ZABCDRECORD (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZFIRSTNAME TEXT, ZLASTNAME TEXT, ZMIDDLENAME TEXT,
                ZORGANIZATION TEXT, ZNICKNAME TEXT, ZJOBTITLE TEXT, ZDEPARTMENT TEXT, ZBIRTHDAY REAL, ZCREATIONDATE REAL,
                ZMODIFICATIONDATE REAL, ZUNIQUEID TEXT);
             CREATE TABLE ZABCDEMAILADDRESS (Z_PK INTEGER PRIMARY KEY, ZOWNER INTEGER, ZADDRESS TEXT, ZLABEL TEXT);
             CREATE TABLE ZABCDPHONENUMBER (Z_PK INTEGER PRIMARY KEY, ZOWNER INTEGER, ZFULLNUMBER TEXT, ZLABEL TEXT);
             CREATE TABLE ZABCDNOTE (Z_PK INTEGER PRIMARY KEY, ZCONTACT INTEGER, ZTEXT TEXT);
             INSERT INTO ZABCDRECORD VALUES (1, 21, 'Jean', 'Dupont', NULL, 'ACME', NULL, 'Chef', NULL, -978307200, 600000000, 628000000, 'U1');
             INSERT INTO ZABCDRECORD VALUES (2, 23, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
             INSERT INTO ZABCDRECORD VALUES (3, 21, 'Marie', NULL, NULL, NULL, NULL, NULL, NULL, -12522643200, NULL, NULL, 'U3');
             INSERT INTO ZABCDRECORD VALUES (4, 21, 'Paul', NULL, NULL, NULL, NULL, NULL, NULL, -800841600, NULL, NULL, 'U4');
             INSERT INTO ZABCDEMAILADDRESS VALUES (1, 1, 'jean@example.org', '_$!<Work>!$_');
             INSERT INTO ZABCDPHONENUMBER VALUES (1, 1, '+33 6 12 34 56 78', '_$!<Mobile>!$_');
             INSERT INTO ZABCDNOTE VALUES (1, 1, 'rencontré à Lyon');",
        );
        let r = rows(
            "/Users/a/Library/Application Support/AddressBook/AddressBook-v22.abcddb",
            db,
        );
        assert_eq!(r.len(), 3);
        // A birthday in 1604 is one without its year.
        assert_eq!(text(&r[1], "birthday"), Some("--03-05"));
        assert_eq!(text(&r[2], "birthday"), Some("1975-08-17"));
        assert_eq!(text(&r[0], "name"), Some("Jean Dupont"));
        assert_eq!(
            r[0].data["emails"],
            serde_json::json!(["Work: jean@example.org"])
        );
        assert_eq!(
            r[0].data["phones"],
            serde_json::json!(["Mobile: +33 6 12 34 56 78"])
        );
        assert_eq!(text(&r[0], "note"), Some("rencontré à Lyon"));
        assert_eq!(text(&r[0], "birthday"), Some("1970-01-01"));
        assert_eq!(r[0].occurred.as_deref(), Some("2020-11-25 12:26:40"));

        let db = database(
            "CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER PRIMARY KEY, Z_NAME VARCHAR);
             INSERT INTO Z_PRIMARYKEY VALUES (5, 'Event'), (6, 'Task'), (38, 'Calendar');
             CREATE TABLE ZNODE (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZTITLE TEXT);
             CREATE TABLE ZCALENDARITEM (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZCALENDAR INTEGER, ZSTARTDATE REAL, ZENDDATE REAL,
                ZISALLDAY INTEGER, ZTITLE TEXT, ZNOTES TEXT, ZORGANIZERCOMMONNAME TEXT, ZTIMEZONE TEXT, ZUNIVERSALIDENTIFIER TEXT);
             CREATE TABLE ZATTENDEE (Z_PK INTEGER PRIMARY KEY, ZEVENT INTEGER, ZCOMMONNAME TEXT, ZEMAIL TEXT);
             CREATE TABLE ZLOCATION (Z_PK INTEGER PRIMARY KEY, ZITEMFORLOCATION INTEGER, ZTITLE TEXT, ZADDRESS TEXT);
             INSERT INTO ZNODE VALUES (1, 38, 'Travail');
             INSERT INTO ZCALENDARITEM VALUES (1, 5, 1, 628000000, 628003600, 0, 'Réunion', 'ordre du jour', 'Marie', 'Europe/Paris', 'E1');
             INSERT INTO ZCALENDARITEM VALUES (2, 4, 1, 1, 1, 0, 'pas un évènement', NULL, NULL, NULL, 'X');
             INSERT INTO ZATTENDEE VALUES (1, 1, 'Jean', 'jean@example.org');
             INSERT INTO ZLOCATION VALUES (1, 1, 'Salle 3', NULL);",
        );
        let r = rows("/Users/a/Library/Calendars/Calendar Cache", db);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].occurred.as_deref(), Some("2020-11-25 12:26:40"));
        assert_eq!(text(&r[0], "calendar"), Some("Travail"));
        assert_eq!(text(&r[0], "location"), Some("Salle 3"));
        assert_eq!(
            r[0].data["attendees"],
            serde_json::json!(["Jean <jean@example.org>"])
        );
        assert_eq!(text(&r[0], "time_zone"), Some("Europe/Paris"));
    }

    #[test]
    fn damaged_communication_databases_never_panic() {
        let db = database(
            "CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER PRIMARY KEY, Z_NAME VARCHAR);
             INSERT INTO Z_PRIMARYKEY VALUES (9, 'ICNote'), (5, 'Event'), (21, 'ABCDContact');
             CREATE TABLE message (ROWID INTEGER PRIMARY KEY, text TEXT, attributedBody BLOB, date INTEGER);
             INSERT INTO message VALUES (1, 'a', x'4e53537472696e670100', 1);
             CREATE TABLE ZICCLOUDSYNCINGOBJECT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZTITLE1 TEXT);
             INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES (1, 9, 'x');
             CREATE TABLE ZICNOTEDATA (Z_PK INTEGER PRIMARY KEY, ZNOTE INTEGER, ZDATA BLOB);
             INSERT INTO ZICNOTEDATA VALUES (1, 1, x'1f8b0800000000000003');
             CREATE TABLE RKMaster (modelId INTEGER PRIMARY KEY, uuid TEXT, createDate REAL, duration REAL, width INTEGER, imageDate REAL);
             INSERT INTO RKMaster VALUES (1, 'M', 1e300, -1e300, -1, 1e300);
             CREATE TABLE ZREMCDOBJECT (Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, ZDUEDATE REAL, ZTITLE1 TEXT);
             INSERT INTO ZREMCDOBJECT VALUES (1, 9, 1e300, 'x');
             CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER, last_modified INTEGER);
             INSERT INTO access VALUES ('kTCCServiceX', 'c', 99, 9223372036854775807);
             CREATE TABLE ZPROCESS (Z_PK INTEGER PRIMARY KEY, ZFIRSTTIMESTAMP REAL, ZTIMESTAMP REAL, ZPROCNAME TEXT);
             INSERT INTO ZPROCESS VALUES (1, 1e300, -1e300, 'p');
             CREATE TABLE ZLIVEUSAGE (Z_PK INTEGER PRIMARY KEY, ZHASPROCESS INTEGER, ZWIFIIN REAL);
             INSERT INTO ZLIVEUSAGE VALUES (1, 1, 1e300), (2, 1, -1e300);
             CREATE TABLE files (folder TEXT, file_name TEXT, version BLOB);
             INSERT INTO files VALUES ('/', 'a', x'62706c697374');
             CREATE TABLE thumbnails (file_id INTEGER, hit_count INTEGER, last_hit_date INTEGER);
             INSERT INTO thumbnails VALUES (1, -5, 9223372036854775807);
             CREATE TABLE ZCALLRECORD (Z_PK INTEGER PRIMARY KEY, ZADDRESS BLOB, ZDATE REAL, ZDURATION REAL);
             INSERT INTO ZCALLRECORD VALUES (1, x'ffff', 1e300, -1e300);",
        );
        for path in [
            "/Users/a/Library/Application Support/CallHistoryDB/CallHistory.storedata",
            "/Users/a/Library/Reminders/Container_v1/Stores/Data-local.sqlite",
            "/Library/Application Support/com.apple.TCC/TCC.db",
            "/private/var/networkd/netusage.sqlite",
            "/private/var/folders/21/x/C/com.apple.QuickLook.thumbnailcache/index.sqlite",
            "/Users/a/Pictures/Photos Library.photoslibrary/database/Photos.sqlite",
            "/Users/a/Pictures/Photos Library.photoslibrary/database/photos.db",
            "/Users/a/Library/Messages/chat.db",
            "/Users/a/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite",
            "/Users/a/Library/Application Support/AddressBook/AddressBook-v22.abcddb",
            "/Users/a/Library/Calendars/Calendar Cache",
        ] {
            let _ = try_rows(path, db.clone());
            for cut in [0, 100, 4096, db.len() / 2, db.len() - 1] {
                let _ = try_rows(path, db[..cut.min(db.len())].to_vec());
            }
            let mut bad = db.clone();
            for i in (100..bad.len()).step_by(37) {
                bad[i] = bad[i].wrapping_add(0x4d);
            }
            let _ = try_rows(path, bad);
        }
    }
}

mod timestomp {
    use std::sync::Arc;

    use crate::artifacts::{classify, Role};

    #[test]
    fn the_mft_is_recognised_at_the_root_only() {
        assert_eq!(classify("/$MFT"), Some(Role::Mft));
        assert_eq!(classify("/$mft"), Some(Role::Mft));
        assert_eq!(classify("/dir/$MFT"), None);
        assert_eq!(classify("/$MFTMirr"), None);
    }

    /// `FORENSICS_TS_IMAGE=<disk image of a volume>`: lists the suspect records
    /// of its `$MFT`.
    #[test]
    #[ignore]
    fn real_suspect_records() {
        use crate::artifacts::{read_parts, EventFilter, Input};
        use crate::datasource::DataSource;
        let Ok(path) = std::env::var("FORENSICS_TS_IMAGE") else {
            return;
        };
        let offset: u64 = std::env::var("FORENSICS_TS_OFFSET")
            .ok()
            .and_then(|o| o.parse().ok())
            .unwrap_or(0);
        let path = std::path::Path::new(&path);
        let mut source: Arc<dyn DataSource> = match crate::datasource::vdisk::open(path).unwrap() {
            Some(disk) => Arc::new(disk),
            None => Arc::new(crate::datasource::ewf_image::EwfDataSource::open(path).unwrap()),
        };
        if offset > 0 {
            source = Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
                source.clone(),
                offset,
                source.len() - offset,
                "p".into(),
            ));
        }
        let fs = crate::filesystem::FileSystemRegistry::with_defaults()
            .mount(source)
            .unwrap()
            .expect("a filesystem");
        let mft: Arc<dyn DataSource> = Arc::from(fs.open_file("/$MFT").unwrap());
        let input = Input {
            path: "/$MFT",
            source: mft,
            sibling: &|_| None,
        };
        let wanted = ["timestomp"].into_iter().collect();
        let mut all = Vec::new();
        let rest = read_parts(
            Role::Mft,
            &input,
            &wanted,
            &EventFilter::default(),
            &mut |p| all.extend(p),
        )
        .unwrap();
        all.extend(rest);
        println!("{} suspect records", all.len());
        let mut by: std::collections::BTreeMap<String, usize> = Default::default();
        for r in &all {
            *by.entry(r.data["reasons"].as_str().unwrap().to_string())
                .or_default() += 1;
        }
        println!("by rules: {by:?}");
        for r in all.iter().take(40) {
            println!(
                "{:?} | {:?} | si {:?} fn {:?}",
                r.data.get("name"),
                r.data.get("reasons"),
                r.data.get("si_created"),
                r.data.get("fn_created")
            );
        }
    }
}

mod families {
    use crate::artifacts::{expand, expand_browsers, is_browser_kind, user_of};

    #[test]
    fn windows_and_the_browsers_are_two_treatments() {
        let ask = |ids: &[&str]| ids.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let windows = expand(&ask(&["browsers", "bam", "browsers.history"]));
        assert!(windows.contains(&"bam"));
        assert!(windows.iter().all(|k| !is_browser_kind(k)), "{windows:?}");
        let browsers = expand_browsers(&ask(&["browsers", "bam"]));
        assert!(browsers.len() >= 9, "{browsers:?}");
        assert!(browsers.iter().all(|k| is_browser_kind(k)));
        assert_eq!(
            expand_browsers(&ask(&["browsers.cookies"])),
            ["browsers.cookies"]
        );
        assert!(expand_browsers(&ask(&["bam"])).is_empty());
    }

    #[test]
    fn the_user_is_told_on_every_system() {
        assert_eq!(user_of("/Users/Lucas/AppData/x").as_deref(), Some("Lucas"));
        assert_eq!(user_of("/home/lucas/.mozilla/x").as_deref(), Some("lucas"));
        assert_eq!(user_of("/data/data/com.android.chrome/x"), None);
    }
}

mod safari {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    use plist::{Date, Dictionary, Value as Plist};

    use crate::artifacts::browsers::{identify, identify_data, Data, Engine};
    use crate::artifacts::{classify, read_parts, EventFilter, Input, Role};
    use crate::case::windows_artifacts::NewArtifact;
    use crate::datasource::memory::BytesSource;

    const FOLDER: &str = "/Users/claire/Library/Safari";

    fn try_rows(path: &str, bytes: Vec<u8>) -> Result<Vec<NewArtifact>, String> {
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &|_| None,
        };
        let role = classify(path).expect("a Safari file");
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        let mut all = Vec::new();
        let rest = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |p| {
            all.extend(p)
        })?;
        all.extend(rest);
        Ok(all)
    }

    fn rows(path: &str, bytes: Vec<u8>) -> Vec<NewArtifact> {
        try_rows(path, bytes).unwrap()
    }

    fn text<'a>(r: &'a NewArtifact, k: &str) -> Option<&'a str> {
        r.data.get(k).and_then(|v| v.as_str())
    }

    /// 2020-09-13 12:26:40 UTC, as a plist date and as seconds since 2001.
    const T: u64 = 1_600_000_000;
    fn date(unix: u64) -> Plist {
        Plist::Date(Date::from(UNIX_EPOCH + Duration::from_secs(unix)))
    }
    fn cocoa(unix: u64) -> f64 {
        unix as f64 - 978_307_200.0
    }

    fn binary(v: &Plist) -> Vec<u8> {
        let mut out = Vec::new();
        v.to_writer_binary(&mut out).unwrap();
        out
    }

    fn dict(pairs: Vec<(&str, Plist)>) -> Plist {
        let mut d = Dictionary::new();
        for (k, v) in pairs {
            d.insert(k.into(), v);
        }
        Plist::Dictionary(d)
    }

    #[test]
    fn safari_files_are_recognised_on_every_system() {
        for path in [
            "/Users/a/Library/Safari/History.db",
            "/private/var/mobile/Library/Safari/History.db",
            "/History.db",
        ] {
            assert_eq!(classify(path), Some(Role::BrowserSafari), "{path}");
            assert_eq!(identify(path, Engine::Safari).unwrap().0, "Safari");
        }
        assert_eq!(
            identify(
                "/Users/a/Library/Safari/Profiles/AB12-CD/History.db",
                Engine::Safari
            )
            .unwrap()
            .1,
            "AB12-CD"
        );
        for (name, what) in [
            ("Downloads.plist", Data::Downloads),
            ("Bookmarks.plist", Data::Bookmarks),
            ("LastSession.plist", Data::Sessions),
            ("RecentlyClosedTabs.plist", Data::Sessions),
        ] {
            let found = identify_data(&format!("{FOLDER}/{name}")).unwrap();
            assert_eq!((found.0, found.1), (what, Engine::Safari), "{name}");
        }
        let c = "/Users/a/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies";
        assert_eq!(identify_data(c).unwrap().2, "Safari");
        let mail =
            "/Users/a/Library/Containers/com.apple.mail/Data/Library/Cookies/Cookies.binarycookies";
        let found = identify_data(mail).unwrap();
        assert_eq!(
            (found.2.as_str(), found.3.as_str()),
            ("WebKit (applications)", "com.apple.mail")
        );
        // iOS: the application's container, named by bundle identifier or by a UUID;
        // the system's cookies by service; the browsers other than Safari by name.
        let ios = "/Volumes/private/var/mobile/Containers/Data/Application";
        for (path, browser, profile) in [
            (
                format!("{ios}/com.google.chrome.ios/Library/Cookies/Cookies.binarycookies"),
                "Chrome (iOS)",
                "Default",
            ),
            (
                format!("{ios}/com.opera.OperaTouch/Library/Cookies/Cookies.binarycookies"),
                "Opera Touch",
                "Default",
            ),
            (
                format!("{ios}/com.airbnb.app/Library/Cookies/Cookies.binarycookies"),
                "WebKit (applications)",
                "com.airbnb.app",
            ),
            (
                format!("{ios}/6A3F-77/Library/Cookies/Cookies.binarycookies"),
                "WebKit (applications)",
                "6a3f-77",
            ),
            (
                format!("{ios}/com.apple.mobilesafari/Library/Cookies/Cookies.binarycookies"),
                "Safari",
                "Default",
            ),
            (
                "/Volumes/private/var/mobile/Library/Cookies/com.apple.passd.binarycookies"
                    .to_string(),
                "WebKit (applications)",
                "com.apple.passd",
            ),
            (
                "/Volumes/private/var/mobile/Library/Cookies/Cookies.binarycookies".to_string(),
                "Safari",
                "Default",
            ),
        ] {
            let found = identify_data(&path).unwrap_or_else(|| panic!("{path}"));
            assert_eq!(
                (found.2.as_str(), found.3.as_str()),
                (browser, profile),
                "{path}"
            );
        }
        // Chrome for iOS has Chrome's layout, in its own container.
        let chrome = format!("{ios}/com.google.chrome.ios/Library/Application Support/Google/Chrome/Default/Login Data");
        assert_eq!(identify_data(&chrome).unwrap().2, "Chrome (iOS)");
        // iOS Safari: tabs and bookmarks are SQLite.
        let safari = "/Volumes/private/var/mobile/Library/Safari";
        for (name, what) in [
            ("BrowserState.db", Data::Sessions),
            ("SafariTabs.db", Data::Sessions),
            ("Bookmarks.db", Data::Bookmarks),
        ] {
            assert_eq!(
                identify_data(&format!("{safari}/{name}")).unwrap().0,
                what,
                "{name}"
            );
        }
    }

    #[test]
    fn the_history_gives_visits_redirects_searches_and_cleared_pages() {
        let sql = format!(
            "CREATE TABLE history_items (id INTEGER PRIMARY KEY AUTOINCREMENT,url TEXT NOT NULL UNIQUE,domain_expansion TEXT NULL,visit_count INTEGER NOT NULL,daily_visit_counts BLOB NOT NULL,weekly_visit_counts BLOB NULL,autocomplete_triggers BLOB NULL,should_recompute_derived_visit_counts INTEGER NOT NULL,visit_count_score INTEGER NOT NULL);
             CREATE TABLE history_visits (id INTEGER PRIMARY KEY AUTOINCREMENT,history_item INTEGER NOT NULL,visit_time REAL NOT NULL,title TEXT NULL,load_successful BOOLEAN NOT NULL DEFAULT 1,http_non_get BOOLEAN NOT NULL DEFAULT 0,synthesized BOOLEAN NOT NULL DEFAULT 0,redirect_source INTEGER NULL,redirect_destination INTEGER NULL,origin INTEGER NOT NULL DEFAULT 0,generation INTEGER NOT NULL DEFAULT 0,attributes INTEGER NOT NULL DEFAULT 0,score INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE history_tombstones (id INTEGER PRIMARY KEY AUTOINCREMENT,start_time REAL NOT NULL,end_time REAL NOT NULL,url TEXT,generation INTEGER NOT NULL DEFAULT 0);
             INSERT INTO history_items VALUES (1,'https://site.example/',NULL,1,X'',NULL,NULL,0,0);
             INSERT INTO history_items VALUES (2,'https://www.site.example/',NULL,2,X'',NULL,NULL,0,0);
             INSERT INTO history_items VALUES (3,'https://www.google.com/search?client=safari&q=darknet+tor',NULL,1,X'',NULL,NULL,0,0);
             INSERT INTO history_visits VALUES (1,1,{a},'',1,0,0,NULL,2,0,0,0,100);
             INSERT INTO history_visits VALUES (2,2,{a},'Site',1,1,0,1,NULL,1,0,0,100);
             INSERT INTO history_visits VALUES (3,3,{b},'darknet tor - Google',0,0,0,NULL,NULL,0,0,0,100);
             INSERT INTO history_tombstones VALUES (1,{a},{b},'https://cleared.example/page',0);",
            a = cocoa(T),
            b = cocoa(T + 60) + 0.25
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(&sql).unwrap();
        drop(conn);
        let r = rows(
            &format!("{FOLDER}/History.db"),
            std::fs::read(path).unwrap(),
        );
        let history: Vec<_> = r.iter().filter(|x| x.kind == "browsers.history").collect();
        assert_eq!(history.len(), 4, "3 visits and the cleared page");
        let first = &history[0];
        assert_eq!(text(first, "url"), Some("https://site.example/"));
        assert_eq!(text(first, "visit_time"), Some("2020-09-13 12:26:40"));
        assert_eq!(text(first, "web_browser"), Some("Safari"));
        let redirect = history
            .iter()
            .find(|x| text(x, "url") == Some("https://www.site.example/"))
            .unwrap();
        assert_eq!(
            text(redirect, "transition"),
            Some("redirect, form submission (POST)")
        );
        assert_eq!(text(redirect, "from_url"), Some("https://site.example/"));
        assert_eq!(text(redirect, "device"), Some("iCloud (another device)"));
        assert_eq!(redirect.data["visits"], 2);
        let failed = history
            .iter()
            .find(|x| text(x, "title") == Some("darknet tor - Google"))
            .unwrap();
        assert_eq!(text(failed, "transition"), Some("load failed"));
        assert_eq!(text(failed, "visit_time"), Some("2020-09-13 12:27:40"));
        let gone = history
            .iter()
            .find(|x| text(x, "deleted").is_some())
            .unwrap();
        assert_eq!(text(gone, "url"), Some("https://cleared.example/page"));
        assert_eq!(text(gone, "deleted"), Some("history cleared (tombstone)"));
        let searches: Vec<_> = r.iter().filter(|x| x.kind == "browsers.searches").collect();
        assert_eq!(searches.len(), 1);
        assert_eq!(text(searches[0], "term"), Some("darknet tor"));
        assert_eq!(text(searches[0], "engine"), Some("Google"));
    }

    #[test]
    fn downloads_bookmarks_and_sessions_come_from_the_property_lists() {
        let downloads = dict(vec![(
            "DownloadHistory",
            Plist::Array(vec![dict(vec![
                (
                    "DownloadEntryURL",
                    Plist::String("https://dl.example/tool.dmg".into()),
                ),
                (
                    "DownloadEntryPath",
                    Plist::String("/Users/claire/Downloads/tool.dmg".into()),
                ),
                ("DownloadEntryDateAddedKey", date(T)),
                ("DownloadEntryDateFinishedKey", date(T + 11)),
                (
                    "DownloadEntryProgressBytesSoFar",
                    Plist::Integer(1000.into()),
                ),
                (
                    "DownloadEntryProgressTotalToLoad",
                    Plist::Integer(1000.into()),
                ),
                ("DownloadEntryIdentifier", Plist::String("ID-1".into())),
            ])]),
        )]);
        let r = rows(&format!("{FOLDER}/Downloads.plist"), binary(&downloads));
        assert_eq!(r.len(), 1);
        assert_eq!(
            text(&r[0], "file"),
            Some("/Users/claire/Downloads/tool.dmg")
        );
        assert_eq!(text(&r[0], "url"), Some("https://dl.example/tool.dmg"));
        assert_eq!(text(&r[0], "start_time"), Some("2020-09-13 12:26:40"));
        assert_eq!(text(&r[0], "end_time"), Some("2020-09-13 12:26:51"));
        assert_eq!(text(&r[0], "state"), Some("complete"));
        assert_eq!(r[0].data["total_bytes"], 1000);

        let leaf = |title: &str, url: &str| {
            dict(vec![
                (
                    "WebBookmarkType",
                    Plist::String("WebBookmarkTypeLeaf".into()),
                ),
                ("URLString", Plist::String(url.into())),
                (
                    "URIDictionary",
                    dict(vec![("title", Plist::String(title.into()))]),
                ),
            ])
        };
        let list = |title: &str, kids: Vec<Plist>| {
            dict(vec![
                (
                    "WebBookmarkType",
                    Plist::String("WebBookmarkTypeList".into()),
                ),
                ("Title", Plist::String(title.into())),
                ("Children", Plist::Array(kids)),
            ])
        };
        let bookmarks = list(
            "",
            vec![
                dict(vec![(
                    "WebBookmarkType",
                    Plist::String("WebBookmarkTypeProxy".into()),
                )]),
                list(
                    "BookmarksBar",
                    vec![
                        leaf("Apple", "https://www.apple.com/fr/"),
                        list("Work", vec![leaf("Wiki", "https://wiki.example")]),
                    ],
                ),
                list(
                    "com.apple.ReadingList",
                    vec![leaf("Later", "https://later.example")],
                ),
            ],
        );
        let r = rows(&format!("{FOLDER}/Bookmarks.plist"), binary(&bookmarks));
        let by = |t: &str| r.iter().find(|x| text(x, "title") == Some(t)).unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(text(by("Apple"), "folder"), Some("Favorites Bar"));
        assert_eq!(text(by("Wiki"), "folder"), Some("Favorites Bar/Work"));
        assert_eq!(text(by("Later"), "folder"), Some("Reading List"));

        // A session tab: its back/forward list lives in `SessionState`, a plist of its own.
        let entry = |url: &str, title: &str| {
            dict(vec![
                ("SessionHistoryEntryURL", Plist::String(url.into())),
                ("SessionHistoryEntryTitle", Plist::String(title.into())),
            ])
        };
        let state = dict(vec![(
            "SessionHistory",
            dict(vec![
                ("SessionHistoryCurrentIndex", Plist::Integer(1.into())),
                (
                    "SessionHistoryEntries",
                    Plist::Array(vec![
                        entry("https://a.example/", "A"),
                        entry("https://b.example/", "B"),
                    ]),
                ),
            ]),
        )]);
        let mut blob = vec![0, 0, 0, 2];
        blob.extend(binary(&state));
        let tab = dict(vec![
            ("TabIndex", Plist::Integer(0.into())),
            ("TabURL", Plist::String("https://b.example/".into())),
            ("DateClosed", date(T + 5)),
            ("SessionState", Plist::Data(blob)),
        ]);
        let window = |tabs: Vec<Plist>| {
            dict(vec![
                ("TabStates", Plist::Array(tabs)),
                ("SelectedTabIndex", Plist::Integer(0.into())),
                ("IsPrivateWindow", Plist::Boolean(true)),
                ("DateClosed", date(T + 5)),
            ])
        };
        let last = dict(vec![(
            "SessionWindows",
            Plist::Array(vec![window(vec![tab.clone()])]),
        )]);
        let r = rows(&format!("{FOLDER}/LastSession.plist"), binary(&last));
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "url"), Some("https://a.example/"));
        assert_eq!(text(&r[0], "session_current"), None);
        assert_eq!(text(&r[1], "url"), Some("https://b.example/"));
        assert_eq!(text(&r[1], "session_current"), Some("yes"));
        assert_eq!(text(&r[1], "transition"), Some("private window"));
        assert_eq!(text(&r[1], "visit_time"), Some("2020-09-13 12:26:45"));
        assert_eq!(
            text(&r[1], "session_closed"),
            None,
            "the last session is not a closed tab"
        );

        // The closed ones are marked closed; an unreadable state falls back to the tab's page.
        let broken = dict(vec![
            ("TabURL", Plist::String("https://c.example/".into())),
            ("TabTitle", Plist::String("C".into())),
            ("DateClosed", date(T + 9)),
            ("SessionState", Plist::Data(vec![1, 2, 3])),
        ]);
        let closed = dict(vec![(
            "ClosedTabOrWindowPersistentStates",
            Plist::Array(vec![dict(vec![("PersistentState", window(vec![broken]))])]),
        )]);
        let r = rows(
            &format!("{FOLDER}/RecentlyClosedTabs.plist"),
            binary(&closed),
        );
        assert_eq!(r.len(), 1);
        assert_eq!(text(&r[0], "url"), Some("https://c.example/"));
        assert_eq!(
            text(&r[0], "session_closed"),
            Some("closed 2020-09-13 12:26:49")
        );
    }

    /// One `Cookies.binarycookies` page with these cookies: `(domain, name, path, value, flags)`.
    fn cookie_file(cookies: &[(&str, &str, &str, &str, u32)]) -> Vec<u8> {
        let mut records = Vec::new();
        for (domain, name, path, value, flags) in cookies {
            let strings = [domain, name, path, value];
            let mut offsets = [0u32; 4];
            let mut body = Vec::new();
            for (i, s) in strings.iter().enumerate() {
                offsets[i] = 56 + body.len() as u32;
                body.extend(s.as_bytes());
                body.push(0);
            }
            let mut c = Vec::new();
            c.extend(((56 + body.len()) as u32).to_le_bytes());
            c.extend(0u32.to_le_bytes());
            c.extend(flags.to_le_bytes());
            c.extend(0u32.to_le_bytes());
            for o in offsets {
                c.extend(o.to_le_bytes());
            }
            c.extend(0u32.to_le_bytes()); // comment
            c.extend(0u32.to_le_bytes()); // end of the header
            c.extend(cocoa(T + 86_400).to_le_bytes());
            c.extend(cocoa(T).to_le_bytes());
            c.extend(body);
            records.push(c);
        }
        let mut page = vec![0, 0, 1, 0];
        page.extend((records.len() as u32).to_le_bytes());
        let mut at = 8 + 4 * records.len() + 4;
        for r in &records {
            page.extend((at as u32).to_le_bytes());
            at += r.len();
        }
        page.extend(0u32.to_le_bytes());
        for r in &records {
            page.extend(r);
        }
        let mut file = b"cook".to_vec();
        file.extend(1u32.to_be_bytes());
        file.extend((page.len() as u32).to_be_bytes());
        file.extend(page);
        file.extend([0u8; 8]);
        file
    }

    #[test]
    fn cookies_are_read_with_their_value_which_safari_does_not_encrypt() {
        let file = cookie_file(&[
            (".example.org", "sid", "/", "abc123", 5),
            ("shop.example.org", "lang", "/fr", "fr", 0),
        ]);
        let c = "/Users/claire/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies";
        let r = rows(c, file.clone());
        assert_eq!(r.len(), 2);
        assert_eq!(text(&r[0], "host"), Some(".example.org"));
        assert_eq!(text(&r[0], "name"), Some("sid"));
        assert_eq!(text(&r[0], "value"), Some("abc123"));
        assert_eq!(text(&r[0], "secure"), Some("yes"));
        assert_eq!(text(&r[0], "http_only"), Some("yes"));
        assert_eq!(text(&r[0], "date_created"), Some("2020-09-13 12:26:40"));
        assert_eq!(text(&r[0], "date_expires"), Some("2020-09-14 12:26:40"));
        assert_eq!(text(&r[1], "path"), Some("/fr"));
        assert_eq!(text(&r[1], "secure"), Some("no"));
        assert!(!r[1].data.contains_key("protected"));
    }

    /// The bytes of a database `sql` builds.
    fn database(sql: &str) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        std::fs::read(path).unwrap()
    }

    #[test]
    fn ios_tabs_and_bookmarks_come_from_their_sqlite_files() {
        // A tab's `tab_sessions` blob: four bytes, then the back/forward list.
        let entry = |url: &str, title: &str| {
            dict(vec![
                ("SessionHistoryEntryURL", Plist::String(url.into())),
                ("SessionHistoryEntryTitle", Plist::String(title.into())),
            ])
        };
        let state = dict(vec![(
            "SessionHistory",
            dict(vec![
                ("SessionHistoryCurrentIndex", Plist::Integer(1.into())),
                (
                    "SessionHistoryEntries",
                    Plist::Array(vec![
                        entry("https://a.example/", "A"),
                        entry("https://b.example/", "B"),
                    ]),
                ),
            ]),
        )]);
        let mut blob = vec![0, 0, 0, 2];
        blob.extend(binary(&state));
        let hex: String = blob.iter().map(|b| format!("{b:02x}")).collect();
        let sql = format!(
            "CREATE TABLE tabs (id INTEGER PRIMARY KEY AUTOINCREMENT,uuid TEXT NOT NULL UNIQUE,title TEXT,url TEXT,user_visible_url TEXT,order_index INTEGER NOT NULL,last_viewed_time REAL DEFAULT NULL,private_browsing BOOL DEFAULT 0,browser_window_id INTEGER NOT NULL);
             CREATE TABLE tab_sessions (id INTEGER PRIMARY KEY AUTOINCREMENT,tab_uuid TEXT NOT NULL UNIQUE,session_data BLOB DEFAULT NULL,uncompressed_session_data_size INTEGER NOT NULL DEFAULT 0);
             INSERT INTO tabs VALUES (1,'T1','B','https://b.example/',NULL,0,{t},1,6);
             INSERT INTO tabs VALUES (2,'T2','Lone','https://lone.example/',NULL,1,NULL,0,6);
             INSERT INTO tab_sessions VALUES (1,'T1',X'{hex}',{n});",
            t = cocoa(T),
            n = blob.len()
        );
        let r = rows(
            "/Volumes/private/var/mobile/Library/Safari/BrowserState.db",
            database(&sql),
        );
        assert_eq!(
            r.len(),
            3,
            "two pages in the first tab's list, one for the tab with none"
        );
        assert_eq!(text(&r[0], "url"), Some("https://a.example/"));
        assert_eq!(text(&r[0], "session_current"), None);
        assert_eq!(text(&r[1], "url"), Some("https://b.example/"));
        assert_eq!(text(&r[1], "session_current"), Some("yes"));
        assert_eq!(text(&r[1], "transition"), Some("private tab"));
        assert_eq!(text(&r[1], "visit_time"), Some("2020-09-13 12:26:40"));
        assert_eq!(r[1].data["session_window"], 6);
        assert_eq!(r[1].data["session_tab"], 1);
        assert_eq!(text(&r[2], "url"), Some("https://lone.example/"));
        assert_eq!(text(&r[2], "transition"), None);

        // The tab groups: a tab in the Private folder, one recently closed.
        let sql = format!(
            "CREATE TABLE bookmarks (id INTEGER PRIMARY KEY AUTOINCREMENT,parent INTEGER,type INTEGER,title TEXT,url TEXT,order_index INTEGER NOT NULL,last_modified REAL,date_closed REAL,deleted INTEGER DEFAULT 0);
             INSERT INTO bookmarks VALUES (0,NULL,1,'Root',NULL,0,NULL,NULL,0);
             INSERT INTO bookmarks VALUES (4,0,1,'recentlyClosed',NULL,0,NULL,NULL,0);
             INSERT INTO bookmarks VALUES (6,0,1,'Private',NULL,0,NULL,NULL,0);
             INSERT INTO bookmarks VALUES (10,6,0,'Secret','https://secret.example/',0,{t},NULL,0);
             INSERT INTO bookmarks VALUES (11,4,0,'Gone','https://gone.example/',0,{t},{c},0);
             INSERT INTO bookmarks VALUES (12,6,0,'Start',NULL,1,NULL,NULL,0);",
            t = cocoa(T),
            c = cocoa(T + 60)
        );
        let r = rows(
            "/Volumes/private/var/mobile/Library/Safari/SafariTabs.db",
            database(&sql),
        );
        assert_eq!(r.len(), 2, "a tab without an address is the start page");
        let secret = r
            .iter()
            .find(|x| text(x, "url") == Some("https://secret.example/"))
            .unwrap();
        assert_eq!(text(secret, "transition"), Some("private tab"));
        assert_eq!(text(secret, "session_closed"), None);
        let gone = r
            .iter()
            .find(|x| text(x, "url") == Some("https://gone.example/"))
            .unwrap();
        assert_eq!(
            text(gone, "session_closed"),
            Some("closed 2020-09-13 12:27:40")
        );
        assert_eq!(text(gone, "transition"), None);

        let sql = "CREATE TABLE bookmarks (id INTEGER PRIMARY KEY AUTOINCREMENT,parent INTEGER,type INTEGER,title TEXT,url TEXT,order_index INTEGER NOT NULL,last_modified REAL,deleted INTEGER DEFAULT 0);
             INSERT INTO bookmarks VALUES (0,NULL,1,'Root',NULL,0,NULL,0);
             INSERT INTO bookmarks VALUES (1,0,1,'BookmarksBar',NULL,0,NULL,0);
             INSERT INTO bookmarks VALUES (2,0,1,'com.apple.ReadingList',NULL,1,NULL,0);
             INSERT INTO bookmarks VALUES (3,1,1,'Work',NULL,0,NULL,0);
             INSERT INTO bookmarks VALUES (4,1,0,'Apple','https://www.apple.com/fr/',0,NULL,0);
             INSERT INTO bookmarks VALUES (5,3,0,'Wiki','https://wiki.example',0,NULL,0);
             INSERT INTO bookmarks VALUES (6,2,0,'Later','https://later.example',0,NULL,0);
             INSERT INTO bookmarks VALUES (7,1,0,'Removed','https://removed.example',1,NULL,1);";
        let r = rows(
            "/Volumes/private/var/mobile/Library/Safari/Bookmarks.db",
            database(sql),
        );
        let by = |t: &str| r.iter().find(|x| text(x, "title") == Some(t)).unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(text(by("Apple"), "folder"), Some("Favorites Bar"));
        assert_eq!(text(by("Wiki"), "folder"), Some("Favorites Bar/Work"));
        assert_eq!(text(by("Later"), "folder"), Some("Reading List"));
    }

    /// `FORENSICS_COOKIE_DIR=<folder of .binarycookies files>`: the rows each gives.
    #[test]
    #[ignore]
    fn real_cookie_files() {
        let Ok(dir) = std::env::var("FORENSICS_COOKIE_DIR") else {
            return;
        };
        let mut total = 0;
        let mut files = 0;
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let r = rows(
                "/private/var/mobile/Library/Cookies/x.binarycookies",
                std::fs::read(e.path()).unwrap(),
            );
            total += r.len();
            files += 1;
        }
        println!("{files} files, {total} cookies");
    }

    #[test]
    fn damaged_safari_files_never_panic() {
        let cookies = cookie_file(&[(".example.org", "sid", "/", "abc123", 5)]);
        let plist = binary(&dict(vec![(
            "DownloadHistory",
            Plist::Array(vec![dict(vec![(
                "DownloadEntryURL",
                Plist::String("https://x/".into()),
            )])]),
        )]));
        let mut seed = 77u32;
        for (path, base) in [
            ("/Users/a/Library/Safari/Downloads.plist", plist.clone()),
            ("/Users/a/Library/Safari/LastSession.plist", plist.clone()),
            ("/Users/a/Library/Safari/Bookmarks.plist", plist),
            ("/Users/a/Library/Cookies/Cookies.binarycookies", cookies),
            (
                "/Users/a/Library/Safari/History.db",
                b"SQLite format 3\0\x10\x00 rubbish".to_vec(),
            ),
        ] {
            for _ in 0..300 {
                let mut b = base.clone();
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                b.truncate((seed as usize >> 8) % (b.len() + 1));
                if !b.is_empty() {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let at = (seed as usize >> 8) % b.len();
                    b[at] ^= (seed >> 3) as u8 | 1;
                }
                let _ = try_rows(path, b); // an error is fine, a panic is not
            }
        }
    }
}

mod opera_touch {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::browsers::{identify, Engine};
    use crate::artifacts::{classify, read_parts, EventFilter, Input, Role};
    use crate::case::windows_artifacts::NewArtifact;
    use crate::datasource::memory::BytesSource;

    const PATH: &str = "/Volumes/private/var/mobile/Containers/Data/Application/com.opera.OperaTouch/Library/Application Support/Opera_Touch.sqlite";

    fn try_rows(bytes: Vec<u8>) -> Result<Vec<NewArtifact>, String> {
        let input = Input {
            path: PATH,
            source: Arc::new(BytesSource::new(bytes)),
            sibling: &|_| None,
        };
        let role = classify(PATH).expect("Opera Touch's store");
        let wanted: HashSet<&str> = role.kinds().iter().copied().collect();
        let mut all = Vec::new();
        let rest = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |p| {
            all.extend(p)
        })?;
        all.extend(rest);
        Ok(all)
    }

    fn text<'a>(r: &'a NewArtifact, k: &str) -> Option<&'a str> {
        r.data.get(k).and_then(|v| v.as_str())
    }

    fn store() -> Vec<u8> {
        // 2020-11-25 12:26:40 UTC is 628_000_000 s after 2001-01-01.
        let sql = "CREATE TABLE ZDBURL ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZHIDDEN INTEGER, ZTYPEDCOUNT INTEGER, ZVISITCOUNT INTEGER, ZLASTVISIT INTEGER, ZSITE INTEGER, ZLASTVISITDATE TIMESTAMP, ZFAVICONURL VARCHAR, ZTITLE VARCHAR, ZURL VARCHAR );
            CREATE TABLE ZDBVISIT ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZTRANSITION INTEGER, ZUSERINITIATED INTEGER, ZVISITDURATION INTEGER, ZFROMVISIT INTEGER, ZIURLLASTVISIT INTEGER, ZIVISITFROMVISIT INTEGER, ZURL INTEGER, ZVISITDATE TIMESTAMP );
            CREATE TABLE ZDBTAB ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZCLOSED INTEGER, ZGROUP INTEGER, ZPAGE INTEGER, ZSCREENSHOT INTEGER, ZSTRIP INTEGER, ZLASTUSED TIMESTAMP, ZCURRENTURL VARCHAR, ZCURRENTTITLE VARCHAR );
            CREATE TABLE ZDBTABPAGE ( Z_PK INTEGER PRIMARY KEY, Z_ENT INTEGER, Z_OPT INTEGER, ZISINCOGNITO INTEGER, ZTAB INTEGER, ZHISTORY BLOB );
            INSERT INTO ZDBURL VALUES (1,1,1,0,0,2,NULL,NULL,NULL,NULL,'Start','https://start.example/');
            INSERT INTO ZDBURL VALUES (2,1,1,0,0,1,NULL,NULL,NULL,NULL,'darknet - Google','https://www.google.com/m?q=darknet+tor&client=ms-opera-touch-iphone');
            INSERT INTO ZDBVISIT VALUES (1,1,1,-1,1,5,NULL,NULL,NULL,1,628000000.5);
            INSERT INTO ZDBVISIT VALUES (2,1,1,0,1,0,1,NULL,NULL,2,628000060.0);
            INSERT INTO ZDBTAB VALUES (1,1,1,0,NULL,1,NULL,NULL,628000100.0,'https://start.example/','Start');
            INSERT INTO ZDBTAB VALUES (2,1,1,1,NULL,2,NULL,NULL,628000110.0,'https://secret.example/','Secret');
            INSERT INTO ZDBTAB VALUES (3,1,1,0,NULL,3,NULL,NULL,NULL,NULL,NULL);
            INSERT INTO ZDBTABPAGE VALUES (1,1,1,0,1,NULL);
            INSERT INTO ZDBTABPAGE VALUES (2,1,1,1,2,NULL);";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        std::fs::read(path).unwrap()
    }

    #[test]
    fn opera_touch_gives_visits_searches_and_tabs() {
        assert_eq!(classify(PATH), Some(Role::BrowserOperaTouch));
        assert_eq!(identify(PATH, Engine::OperaTouch).unwrap().0, "Opera Touch");
        let r = try_rows(store()).unwrap();
        let history: Vec<_> = r.iter().filter(|x| x.kind == "browsers.history").collect();
        assert_eq!(history.len(), 2);
        assert_eq!(text(history[0], "url"), Some("https://start.example/"));
        assert_eq!(text(history[0], "visit_time"), Some("2020-11-25 12:26:40"));
        assert_eq!(
            text(history[0], "transition"),
            Some("other, user initiated")
        );
        assert_eq!(history[0].data["visit_duration"], 5.0);
        assert_eq!(history[0].data["visits"], 2);
        assert_eq!(text(history[1], "from_url"), Some("https://start.example/"));
        assert_eq!(text(history[1], "transition"), Some("link, user initiated"));
        let searches: Vec<_> = r.iter().filter(|x| x.kind == "browsers.searches").collect();
        assert_eq!(searches.len(), 1);
        assert_eq!(text(searches[0], "term"), Some("darknet tor"));
        let tabs: Vec<_> = r.iter().filter(|x| x.kind == "browsers.sessions").collect();
        assert_eq!(tabs.len(), 2, "a tab with no page is not a row");
        let secret = tabs
            .iter()
            .find(|x| text(x, "url") == Some("https://secret.example/"))
            .unwrap();
        assert_eq!(text(secret, "transition"), Some("private tab"));
        assert_eq!(text(secret, "session_closed"), Some("closed"));
        assert_eq!(text(secret, "visit_time"), Some("2020-11-25 12:28:30"));
    }

    #[test]
    fn a_damaged_opera_touch_store_never_panics() {
        let base = store();
        let mut seed = 31u32;
        for _ in 0..300 {
            let mut b = base.clone();
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            b.truncate((seed as usize >> 8) % (b.len() + 1));
            if !b.is_empty() {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let at = (seed as usize >> 8) % b.len();
                b[at] ^= (seed >> 3) as u8 | 1;
            }
            let _ = try_rows(b);
        }
    }
}

/// `FORENSICS_USN_IMAGE=<image>` and `FORENSICS_USN_OFFSET=<partition offset>`: the
/// `$LogFile` of the volume read against its `$UsnJrnl` (same record and sequence):
/// how many of its created, renamed, deleted and modified rows the journal has, with
/// the same name, at the same time (3 s).
#[test]
#[ignore]
fn real_logfile_against_usn() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let (Ok(image), Ok(offset)) = (
        std::env::var("FORENSICS_USN_IMAGE"),
        std::env::var("FORENSICS_USN_OFFSET"),
    ) else {
        return;
    };
    let path = std::path::Path::new(&image);
    let mut source: Arc<dyn DataSource> = match crate::datasource::vdisk::open(path).unwrap() {
        Some(disk) => Arc::new(disk),
        None => Arc::new(EwfDataSource::open(path).unwrap()),
    };
    let offset: u64 = offset.parse().unwrap();
    if offset > 0 {
        source = Arc::new(PartitionViewSource::new(
            source.clone(),
            offset,
            source.len() - offset,
            "p".into(),
        ));
    }
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(source)
        .unwrap()
        .expect("a filesystem");
    let entry = fs
        .read_dir("/$Extend")
        .unwrap()
        .into_iter()
        .find(|e| e.name == "$UsnJrnl")
        .unwrap();
    let stream: Arc<dyn DataSource> = Arc::from(
        fs.open_entry(
            "/$Extend/$UsnJrnl/:$J",
            Some(&format!("{}:data:$J", entry.address)),
        )
        .unwrap(),
    );
    let mut usn = Vec::new();
    let input = Input {
        path: "/$Extend/$UsnJrnl/:$J",
        source: stream,
        sibling: &|_| None,
    };
    let rest = super::usn::read(&input, &mut |b| usn.extend(b)).unwrap();
    usn.extend(rest);
    let log: Arc<dyn DataSource> = Arc::from(fs.open_file("/$LogFile").unwrap());
    let input = Input {
        path: "/$LogFile",
        source: log,
        sibling: &|_| None,
    };
    let mut rows = Vec::new();
    let rest = super::logfile::read(&input, &mut |b| rows.extend(b)).unwrap();
    rows.extend(rest);
    let s = |r: &NewArtifact, k: &str| r.data.get(k).and_then(|v| v.as_str()).map(String::from);
    let n = |r: &NewArtifact, k: &str| r.data.get(k).and_then(|v| v.as_u64());
    let mut by: std::collections::HashMap<(u64, u64), Vec<&NewArtifact>> = Default::default();
    for u in &usn {
        if let (Some(r), Some(q)) = (n(u, "file_record"), n(u, "file_sequence")) {
            by.entry((r, q)).or_default().push(u);
        }
    }
    let parse = crate::dates::secs_of;
    for (op, reason) in [
        ("created", "file create"),
        ("renamed", "rename"),
        ("deleted", "file delete"),
        ("modified", "data"),
        ("name added", ""),
    ] {
        let (mut seen, mut known, mut same_name, mut timed, mut close) = (0, 0, 0, 0, 0);
        for r in rows
            .iter()
            .filter(|r| s(r, "operation").as_deref() == Some(op))
        {
            seen += 1;
            let (Some(rec), Some(seq)) = (n(r, "file_record"), n(r, "file_sequence")) else {
                continue;
            };
            let matching: Vec<_> = by
                .get(&(rec, seq))
                .into_iter()
                .flatten()
                .filter(|u| s(u, "reasons").is_some_and(|x| x.to_lowercase().contains(reason)))
                .collect();
            if matching.is_empty() {
                continue;
            }
            known += 1;
            if let Some(name) = s(r, "name") {
                same_name +=
                    usize::from(matching.iter().any(|u| s(u, "name") == Some(name.clone())));
            }
            if let Some(t) = r.occurred.as_deref().and_then(parse) {
                timed += 1;
                close += usize::from(
                    matching
                        .iter()
                        .filter_map(|u| u.occurred.as_deref().and_then(parse))
                        .any(|u| (u - t).abs() <= 3),
                );
            }
        }
        if op == "deleted" {
            // The deletions with no time: is the USN's inside the bracket?
            let (mut bracketed, mut inside) = (0, 0);
            let mut widths: Vec<i64> = Vec::new();
            for r in rows
                .iter()
                .filter(|r| s(r, "operation").as_deref() == Some(op) && r.occurred.is_none())
            {
                let (Some(rec), Some(seq)) = (n(r, "file_record"), n(r, "file_sequence")) else {
                    continue;
                };
                let (lo, hi) = (
                    s(r, "not_before").and_then(|t| parse(&t)),
                    s(r, "not_after").and_then(|t| parse(&t)),
                );
                if lo.is_none() && hi.is_none() {
                    continue;
                }
                let Some(u) = by
                    .get(&(rec, seq))
                    .into_iter()
                    .flatten()
                    .filter(|u| {
                        s(u, "reasons").is_some_and(|x| x.to_lowercase().contains("file delete"))
                    })
                    .filter_map(|u| u.occurred.as_deref().and_then(parse))
                    .next()
                else {
                    continue;
                };
                bracketed += 1;
                if let (Some(l), Some(h)) = (lo, hi) {
                    widths.push(h - l);
                }
                let slack = 3;
                let ok = lo.is_none_or(|l| u >= l - slack) && hi.is_none_or(|h| u <= h + slack);
                inside += usize::from(ok);
                if !ok && bracketed - inside < 8 {
                    println!(
                        "  outside: {:?} lsn {:?} bracket {lo:?}..{hi:?} usn {u}",
                        s(r, "name"),
                        n(r, "lsn")
                    );
                }
            }
            widths.sort_unstable();
            println!(
                "deleted without a time, bracketed {bracketed}, the USN's time inside {inside}, bracket median {:?} s",
                widths.get(widths.len() / 2)
            );
        }
        println!("{op}: rows {seen}, in USN {known}, same name {same_name}, with a time {timed}, within 3 s {close}");
    }
}

/// `FORENSICS_WINDOWS_E01` of a Windows 7: its `Report.wer` files are small
/// NTFS-compressed files (one cluster stored, fifteen sparse); read back they
/// are the UTF-16 text, not the LZNT1 bytes.
#[test]
#[ignore]
fn a_small_compressed_file_reads_decompressed() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let Ok(path) = std::env::var("FORENSICS_WINDOWS_E01") else {
        return;
    };
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let p = &parts[0];
    let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
        image.clone(),
        p.start,
        p.size,
        "p".into(),
    ));
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(view)
        .unwrap()
        .unwrap();
    let queue = "/ProgramData/Microsoft/Windows/WER/ReportQueue";
    let report = fs
        .read_dir(queue)
        .unwrap()
        .into_iter()
        .find(|e| e.is_dir)
        .unwrap();
    let src = fs
        .open_file(&format!("{queue}/{}/Report.wer", report.name))
        .unwrap();
    let bytes = src.read_range(0..src.len()).unwrap();
    let text = String::from_utf16_lossy(
        &bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    );
    assert!(
        text.starts_with("\u{feff}Version=1") || text.starts_with("Version=1"),
        "{text:.60}"
    );
    assert!(text.contains("EventType="));
}

/// `FORENSICS_EDB`: a real `Windows.edb` of Windows 7 (`SystemIndex_0A`).
#[test]
#[ignore]
fn a_windows_7_search_index_is_read() {
    let Ok(path) = std::env::var("FORENSICS_EDB") else {
        return;
    };
    let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
        std::fs::read(path).unwrap(),
    ));
    let db = crate::ese::Database::open(src).unwrap();
    assert!(crate::windows_search::is_ese_index(&db));
    let (mut n, mut with_path, mut with_cache) = (0, 0, 0);
    crate::windows_search::items_ese(&db, &mut |i| {
        n += 1;
        with_path += usize::from(i.path.is_some());
        with_cache += usize::from(!i.cache_id.is_empty());
        if n <= 5 {
            println!("ITEM {:?}", i);
        }
    })
    .unwrap();
    println!("{n} items, {with_path} with a path, {with_cache} with a thumbnail id");
    assert!(with_path > 0);
}

mod browser_app_bound {
    use std::sync::Arc;

    use crate::artifacts::browsers::{chromium_app_bound, AppBound};
    use crate::artifacts::Input;
    use crate::datasource::memory::BytesSource;
    use crate::datasource::DataSource;

    /// `FORENSICS_CHROME_APP_BOUND_DIR`: a folder with `SYSTEM`, `SECURITY`,
    /// `ud/Local State` (the package's `User Data`), and, for the owning
    /// user's own DPAPI (`FORENSICS_CHROME_APP_BOUND_PASSWORD`, else none
    /// tried beyond the empty one), `protect/<guid>` (their own `Protect`
    /// folder) and `sysprotect[_user]/<guid>` (the machine's, under
    /// `Windows/System32/Microsoft/Protect/S-1-5-18`). `FORENSICS_CHROME_
    /// APP_BOUND_SID`: the owning user's SID (their `Protect` folder's name).
    ///
    /// Prints how far the chain opens. On a Microsoft-account profile with no
    /// password in the case, this stops at the user's own DPAPI layer (every
    /// step up to there is checked against the real image): the elevated
    /// service's own, machine-wide layer opens on its own, offline.
    #[test]
    #[ignore]
    fn real_chrome_app_bound_chain() {
        let Ok(dir) = std::env::var("FORENSICS_CHROME_APP_BOUND_DIR") else {
            return;
        };
        let Ok(sid) = std::env::var("FORENSICS_CHROME_APP_BOUND_SID") else {
            return;
        };
        if let Ok(pw) = std::env::var("FORENSICS_CHROME_APP_BOUND_PASSWORD") {
            crate::crypto::document_passwords::set(vec![pw]);
        }
        let read = move |p: &str| std::fs::read(format!("{dir}/{p}")).ok();
        let sibling = move |path: &str| -> Option<Arc<dyn DataSource>> {
            let rel = if path.ends_with("/SYSTEM") {
                "SYSTEM".into()
            } else if path.ends_with("/SECURITY") {
                "SECURITY".into()
            } else if path.ends_with("/SOFTWARE") {
                "SOFTWARE".into()
            } else if path.ends_with("/Local State") {
                "ud/Local State".into()
            } else if let Some(g) = path.strip_prefix(&format!(
                "/Users/alice/AppData/Roaming/Microsoft/Protect/{sid}/"
            )) {
                format!("protect/{g}")
            } else if let Some(g) =
                path.strip_prefix("/Windows/System32/Microsoft/Protect/S-1-5-18/User/")
            {
                format!("sysprotect_user/{g}")
            } else if let Some(g) =
                path.strip_prefix("/Windows/System32/Microsoft/Protect/S-1-5-18/")
            {
                format!("sysprotect/{g}")
            } else {
                return None;
            };
            Some(Arc::new(BytesSource::new(read(&rel)?)))
        };
        let path = "/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Login Data";
        let input = Input {
            path,
            source: Arc::new(BytesSource::new(Vec::new())),
            sibling: &sibling,
        };
        match chromium_app_bound(&input) {
            AppBound::None => println!("None: no record (check the folder layout)"),
            AppBound::NoSystemLayer => {
                println!("NoSystemLayer: unexpected -- SYSTEM/SECURITY issue")
            }
            AppBound::NoUserKey => {
                println!(
                    "NoUserKey: the machine layer opened; the owning user's password is not known"
                )
            }
            AppBound::Record(r) => println!(
                "Record: level {} path {:?} flag {} -- the embedded key would still be needed",
                r.protection_level, r.path, r.flag
            ),
        }
    }
}

mod voicemail {
    use std::collections::HashSet;
    use std::sync::Arc;

    use crate::artifacts::{classify, read_parts, EventFilter, Input, NewArtifact};
    use crate::datasource::file_source::FileDataSource;
    use crate::datasource::memory::BytesSource;
    use crate::datasource::DataSource;

    fn read(path: &str, file: &std::path::Path, siblings: &[(&str, Vec<u8>)]) -> Vec<NewArtifact> {
        let role = classify(path).unwrap_or_else(|| panic!("{path}"));
        let kind = role.kinds()[0];
        let sibling = |name: &str| -> Option<Arc<dyn DataSource>> {
            siblings
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, b)| Arc::new(BytesSource::new(b.clone())) as Arc<dyn DataSource>)
        };
        let input = Input {
            path,
            source: Arc::new(FileDataSource::open(file).unwrap()),
            sibling: &sibling,
        };
        let wanted: HashSet<&str> = [kind].into();
        read_parts(role, &input, &wanted, &EventFilter::default(), &mut |_| {}).unwrap()
    }

    /// An `NSKeyedArchiver` plist (binary, as the phone writes it) whose root is a
    /// dictionary of the given string fields (`NS.keys` / `NS.objects`).
    fn archive(fields: &[(&str, &str)]) -> Vec<u8> {
        use plist::{Dictionary, Uid, Value};
        let n = fields.len();
        let uids = |from: usize| {
            Value::Array(
                (from..from + n)
                    .map(|i| Value::Uid(Uid::new(i as u64)))
                    .collect(),
            )
        };
        let mut root = Dictionary::new();
        root.insert("$class".into(), Value::Uid(Uid::new(2 + 2 * n as u64)));
        root.insert("NS.keys".into(), uids(2));
        root.insert("NS.objects".into(), uids(2 + n));
        let mut objects = vec![Value::String("$null".into()), Value::Dictionary(root)];
        objects.extend(fields.iter().map(|(k, _)| Value::String((*k).into())));
        objects.extend(fields.iter().map(|(_, v)| Value::String((*v).into())));
        let mut class = Dictionary::new();
        class.insert("$classname".into(), Value::String("NSDictionary".into()));
        objects.push(Value::Dictionary(class));
        let mut top = Dictionary::new();
        top.insert("root".into(), Value::Uid(Uid::new(1)));
        let mut doc = Dictionary::new();
        doc.insert("$archiver".into(), Value::String("NSKeyedArchiver".into()));
        doc.insert("$objects".into(), Value::Array(objects));
        doc.insert("$top".into(), Value::Dictionary(top));
        doc.insert("$version".into(), Value::Integer(100000.into()));
        let mut out = Vec::new();
        Value::Dictionary(doc).to_writer_binary(&mut out).unwrap();
        out
    }

    #[test]
    fn an_iphones_voicemail_has_its_recording_and_the_phones_own_transcript() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("voicemail.db");
        let con = rusqlite::Connection::open(&file).unwrap();
        con.execute_batch(
            "CREATE TABLE voicemail (ROWID INTEGER PRIMARY KEY AUTOINCREMENT, remote_uid INTEGER, date INTEGER, token TEXT,
               sender TEXT, callback_num TEXT, duration INTEGER, expiration INTEGER, trashed_date INTEGER, flags INTEGER,
               receiver TEXT, label TEXT, uuid TEXT);
             INSERT INTO voicemail VALUES (12, 3001, 1700000000, NULL, '+33600000001', '+33600000001', 13, 0, 0, 4099,
               '+33600000009', 'L', 'U-12');
             INSERT INTO voicemail VALUES (13, 3002, 1700000007, NULL, NULL, '+33100000000', 5, 0, 721700000, 10,
               '+33600000009', 'L', 'U-13');",
        )
        .unwrap();
        drop(con);
        let path = "/private/var/mobile/Library/Voicemail/voicemail.db";
        let transcript = archive(&[("transcriptionString", "C'est Hélène, rappelle-moi")]);
        let summary = archive(&[("detectedDominantLocale", "fr-FR")]);
        let rows = read(
            path,
            &file,
            &[("12.transcript", transcript), ("12.summary", summary)],
        );
        assert_eq!(rows.len(), 2);
        let first = rows.iter().find(|r| r.data["guid"] == "U-12").unwrap();
        assert_eq!(first.kind, "ios.voicemail");
        assert_eq!(first.occurred.as_deref(), Some("2023-11-14 22:13:20"));
        assert_eq!(first.data["sender"], "+33600000001");
        assert_eq!(first.data["line"], "+33600000009");
        assert_eq!(first.data["duration"], 13);
        assert_eq!(first.data["recording_path"], "12.amr");
        assert_eq!(first.data["transcript"], "C'est Hélène, rappelle-moi");
        assert_eq!(first.data["language"], "fr-FR");
        assert_eq!(first.data["flags"], "0x1003");
        assert!(!first.data.contains_key("deleted"));
        // No transcript beside it, no sender: the callback number names it; in the bin.
        let second = rows.iter().find(|r| r.data["guid"] == "U-13").unwrap();
        assert_eq!(second.title.as_deref(), Some("+33100000000"));
        assert!(!second.data.contains_key("transcript"));
        assert_eq!(second.data["deleted"], "2023-11-15 00:13:20");
    }

    #[test]
    fn a_macs_voicemail_store_lists_what_the_phone_left_there() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("FaceTimeMessageStore-local.sqlitedb");
        let con = rusqlite::Connection::open(&file).unwrap();
        con.execute_batch(
            "CREATE TABLE ZSTOREDMESSAGE (Z_PK INTEGER PRIMARY KEY, ZISREAD INTEGER, ZMAILBOXTYPE INTEGER,
               ZDATECREATED TIMESTAMP, ZDATEDELETED TIMESTAMP, ZDURATION FLOAT, ZFILETYPE VARCHAR, ZFROM VARCHAR,
               ZRECIPIENT VARCHAR, ZRECORDUUID BLOB);
             INSERT INTO ZSTOREDMESSAGE VALUES (1, 0, 2, 700000000, NULL, 5.0, 'amr', '+33600000002', '+33600000009', x'A1B2C3D4');
             INSERT INTO ZSTOREDMESSAGE VALUES (2, 1, 0, 690000000, 690100000, 35.0, 'amr', '+33600000003', '+33600000009', NULL);",
        )
        .unwrap();
        drop(con);
        let path = "/Users/a/Library/Group Containers/group.com.apple.FaceTime/com.apple.facetimemessagestored/Data Store/FaceTimeMessageStore-local.sqlitedb";
        let rows = read(path, &file, &[]);
        assert_eq!(rows.len(), 2);
        let unread = rows
            .iter()
            .find(|r| r.data["sender"] == "+33600000002")
            .unwrap();
        assert_eq!(unread.kind, "macos.voicemail");
        assert_eq!(unread.occurred.as_deref(), Some("2023-03-08 20:26:40"));
        assert_eq!(unread.data["unread"], "yes");
        assert_eq!(unread.data["voicemail_box"], "2");
        assert_eq!(unread.data["guid"], "A1B2C3D4");
        assert_eq!(unread.data["duration"], 5);
        let read_one = rows
            .iter()
            .find(|r| r.data["sender"] == "+33600000003")
            .unwrap();
        assert!(!read_one.data.contains_key("unread"));
        assert!(read_one.data.contains_key("deleted"));
    }

    /// `FORENSICS_VOICEMAIL_DIR=<a copy of an iPhone's Library/Voicemail folder>`: the
    /// rows of its `voicemail.db`, with the transcripts that are beside it.
    #[test]
    #[ignore]
    fn real_voicemail_rows() {
        let Ok(dir) = std::env::var("FORENSICS_VOICEMAIL_DIR") else {
            return;
        };
        let dir = std::path::Path::new(&dir);
        let siblings: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.ends_with(".transcript") || n.ends_with(".summary")
            })
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        let borrowed: Vec<(&str, Vec<u8>)> = siblings
            .iter()
            .map(|(n, b)| (n.as_str(), b.clone()))
            .collect();
        let rows = read(
            "/private/var/mobile/Library/Voicemail/voicemail.db",
            &dir.join("voicemail.db"),
            &borrowed,
        );
        let with_words = rows
            .iter()
            .filter(|r| r.data.contains_key("transcript"))
            .count();
        println!("{} voicemails, {with_words} with a transcript", rows.len());
        for r in rows
            .iter()
            .filter(|r| r.data.contains_key("transcript"))
            .take(3)
        {
            println!("  {:?} {:?}", r.occurred, r.data);
        }
    }
}

/// `FORENSICS_WEBCACHE=<WebCacheV01.dat>` + `FORENSICS_CONTAINER=<name>`: every
/// row of that kind of container, each column (bytes as hex and as UTF-16).
#[test]
#[ignore]
fn real_webcache_container_rows() {
    use crate::ese::{Database, Value};
    let (Ok(file), Ok(wanted)) = (
        std::env::var("FORENSICS_WEBCACHE"),
        std::env::var("FORENSICS_CONTAINER"),
    ) else {
        return;
    };
    let dir = std::path::Path::new(&file).parent().unwrap().to_path_buf();
    let sibling = move |name: &str| -> Option<Arc<dyn DataSource>> {
        std::fs::read(dir.join(name)).ok().map(|b| {
            Arc::new(crate::datasource::memory::BytesSource::new(b)) as Arc<dyn DataSource>
        })
    };
    let src: Arc<dyn DataSource> = Arc::new(crate::datasource::memory::BytesSource::new(
        std::fs::read(&file).unwrap(),
    ));
    let db = Database::open_with_logs(src, &sibling).unwrap();
    let mut names = std::collections::HashMap::new();
    if let Some(t) = db.table("Containers") {
        let (id, name) = (t.column("ContainerId"), t.column("Name"));
        let _ = db.scan(t, &mut |row| {
            let g = |i: Option<usize>| i.and_then(|i| row.get(i)).and_then(Option::as_ref);
            if let (Some(Value::Int(i)), Some(Value::Text(n))) = (g(id), g(name)) {
                names.insert(*i, n.clone());
            }
            true
        });
    }
    for t in db.tables() {
        // `Containers` itself, or the containers of that name.
        let n = t
            .name
            .strip_prefix("Container_")
            .and_then(|n| n.parse::<i64>().ok());
        let named = n.and_then(|n| names.get(&n)).map(String::as_str);
        if named != Some(wanted.as_str()) && t.name != wanted {
            continue;
        }
        let _ = db.scan(t, &mut |row| {
            println!("--- {}", t.name);
            for (c, v) in t.columns.iter().zip(row.iter()) {
                match v {
                    Some(Value::Bytes(b)) => {
                        let u: Vec<u16> = b
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        let hex: String =
                            b.iter().take(0x160).map(|x| format!("{x:02x}")).collect();
                        println!(
                            "{}: [{}] {hex}\n    utf16: {:?}",
                            c.name,
                            b.len(),
                            String::from_utf16_lossy(&u).replace('\0', "¤")
                        );
                    }
                    Some(v) => println!("{}: {v:?}", c.name),
                    None => {}
                }
            }
            true
        });
    }
}

/// An `iedownload` entry's `ResponseHeaders` as Edge Legacy writes them (the
/// header of real ones, invented strings): end, size and the strings, read
/// from the end -- a file without a publisher has one string less.
#[test]
fn edge_legacy_downloads_are_read_from_their_headers() {
    use crate::artifacts::browsers::ie_download;
    let blob = |strings: &[&str]| {
        let mut b = vec![0u8; 0x158];
        b[..4].copy_from_slice(&0x8cu32.to_le_bytes());
        // 2021-03-04 05:06:07 UTC; 123 456 bytes.
        let ft = (1_614_834_367u64 + 11_644_473_600) * 10_000_000;
        b[0x24..0x2c].copy_from_slice(&ft.to_le_bytes());
        b[0x48..0x50].copy_from_slice(&123_456u64.to_le_bytes());
        for s in strings {
            b.extend(s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        }
        b.extend([0; 6]);
        b
    };
    let signed = ie_download(&blob(&[
        "Exemple SA",
        "https://exemple.test/telecharger",
        r"C:\Users\a\AppData\Local\Packages\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\TempState\Downloads\outil.exe.abc123.partial",
        "https://cdn.exemple.test/outil.exe",
        r"C:\Users\a\Downloads\outil.exe",
    ]))
    .unwrap();
    assert_eq!(signed.end.as_deref(), Some("2021-03-04 05:06:07"));
    assert_eq!(signed.size, Some(123_456));
    assert_eq!(signed.publisher.as_deref(), Some("Exemple SA"));
    assert_eq!(
        signed.url.as_deref(),
        Some("https://cdn.exemple.test/outil.exe")
    );
    assert_eq!(
        signed.file.as_deref(),
        Some(r"C:\Users\a\Downloads\outil.exe")
    );
    let unsigned = ie_download(&blob(&[
        "https://exemple.test/",
        r"C:\t\archive.zip.x.partial",
        "https://exemple.test/archive.zip",
        r"Z:\archive.zip",
    ]))
    .unwrap();
    assert_eq!(unsigned.publisher, None);
    assert_eq!(unsigned.referrer.as_deref(), Some("https://exemple.test/"));
    assert_eq!(unsigned.file.as_deref(), Some(r"Z:\archive.zip"));
    // Cut short or empty: nothing, never a panic.
    assert_eq!(ie_download(&[0u8; 0x100]), None);
    assert_eq!(ie_download(&blob(&[])), None);
    let full = blob(&["x", "y"]);
    for n in 0..full.len() {
        let _ = ie_download(&full[..n]);
    }
}

/// A `.cookie` file of Internet Explorer / Edge Legacy: nine lines a cookie.
#[test]
fn edge_legacy_cookie_files_are_read() {
    use crate::artifacts::browsers::ie_cookie_file;
    let lo_hi = |unix: u64| {
        let ft = (unix + 11_644_473_600) * 10_000_000;
        (ft & 0xFFFF_FFFF, ft >> 32)
    };
    let (elo, ehi) = lo_hi(1_700_000_000);
    let (clo, chi) = lo_hi(1_600_000_000);
    let file = format!(
        "SESSION\nabc123\nexemple.test/\n8192\n{elo}\n{ehi}\n{clo}\n{chi}\n*\n\
         pref\nfr\nwww.exemple.test/compte/\n1025\n{elo}\n{ehi}\n{clo}\n{chi}\n*\ncut\nshort\n"
    );
    let c = ie_cookie_file(&file);
    assert_eq!(c.len(), 2);
    assert_eq!(c[0].name, "SESSION");
    assert_eq!(c[0].value, "abc123");
    assert_eq!(c[0].flags & 0x2000, 0x2000);
    assert_eq!(c[0].expires.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(c[0].created.as_deref(), Some("2020-09-13 12:26:40"));
    assert_eq!(c[1].location, "www.exemple.test/compte/");
}

/// `FORENSICS_WINDOWS_E01` + `FORENSICS_WEBCACHE_PATH` (the `WebCacheV01.dat`
/// of the volume): its downloads and cookies, printed with `--nocapture`.
#[test]
#[ignore]
fn real_webcache_downloads_and_cookies() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let (Ok(path), Ok(webcache)) = (
        std::env::var("FORENSICS_WINDOWS_E01"),
        std::env::var("FORENSICS_WEBCACHE_PATH"),
    ) else {
        return;
    };
    let image: Arc<dyn DataSource> =
        Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let registry = crate::filesystem::FileSystemRegistry::with_defaults();
    for p in parts {
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            p.start,
            p.size,
            "p".into(),
        ));
        let Ok(Some(fs)) = registry.mount(view) else {
            continue;
        };
        let Ok(src) = fs.open_file(&webcache) else {
            continue;
        };
        let dir = webcache.rsplit_once('/').unwrap().0.to_string();
        let sibling = |n: &str| -> Option<Arc<dyn DataSource>> {
            let p = if n.starts_with('/') {
                n.to_string()
            } else {
                format!("{dir}/{n}")
            };
            fs.open_file(&p).ok().map(Arc::from)
        };
        let input = Input {
            path: &webcache,
            source: Arc::from(src),
            sibling: &sibling,
        };
        let wanted: HashSet<&str> = ["browsers.downloads", "browsers.cookies"].into();
        let mut parts = Vec::new();
        let rest = crate::artifacts::browsers::webcache(&input, &wanted, &mut |r| parts.extend(r))
            .unwrap();
        for r in parts.into_iter().chain(rest) {
            println!(
                "{} {:?} {:?}\n    {:?}",
                r.kind, r.occurred, r.origin_locator, r.data
            );
        }
    }
}

/// `FORENSICS_WINDOWS_E01` + `FORENSICS_FILES` (paths of the volume,
/// `;`-separated) + `FORENSICS_KINDS` (`,`-separated): each file read as the
/// treatment would (its role, siblings by name or volume path), the rows
/// counted and the first ones printed with `--nocapture`. A BitLocker volume
/// whose protection is suspended (clear key) is opened too.
#[test]
#[ignore]
fn real_artifact_files() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    let (Ok(path), Ok(files), Ok(kinds)) = (
        std::env::var("FORENSICS_WINDOWS_E01"),
        std::env::var("FORENSICS_FILES"),
        std::env::var("FORENSICS_KINDS"),
    ) else {
        return;
    };
    let wanted: HashSet<&str> = kinds.split(',').collect();
    let image_path = std::path::Path::new(&path);
    let image: Arc<dyn DataSource> = match crate::datasource::vdisk::open(image_path).unwrap() {
        Some(disk) => Arc::new(disk),
        None if path.to_lowercase().ends_with(".dmg") => {
            Arc::new(crate::datasource::dmg_image::DmgDataSource::open(image_path).unwrap())
        }
        None => Arc::new(EwfDataSource::open(image_path).unwrap()),
    };
    let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(image.as_ref())
        .unwrap()
        .unwrap();
    let registry = crate::filesystem::FileSystemRegistry::with_defaults();
    for p in parts {
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            image.clone(),
            p.start,
            p.size,
            "p".into(),
        ));
        let Some(fs) = mount_probe(&registry, view) else {
            continue;
        };
        for file in files.split(';') {
            let src = match fs.open_file(file) {
                Ok(s) => s,
                Err(e) => {
                    println!("{file}: {e}");
                    continue;
                }
            };
            let Some(role) = classify(file) else {
                println!("{file}: no role");
                continue;
            };
            let dir = file.rsplit_once('/').map_or("", |(d, _)| d).to_string();
            let sibling = |n: &str| -> Option<Arc<dyn DataSource>> {
                let p = if n.starts_with('/') {
                    n.to_string()
                } else {
                    format!("{dir}/{n}")
                };
                fs.open_file(&p).ok().map(Arc::from)
            };
            let input = Input {
                path: file,
                source: Arc::from(src),
                sibling: &sibling,
            };
            let mut parts = Vec::new();
            let t = std::time::Instant::now();
            let events = EventFilter::default()
                .with_messages(Arc::new(crate::event_messages::MessageCache::default()));
            let rest =
                read_parts(role, &input, &wanted, &events, &mut |r| parts.extend(r)).unwrap();
            let rows: Vec<_> = parts.into_iter().chain(rest).collect();
            println!("{file}: {} rows in {:?}", rows.len(), t.elapsed());
            for r in rows.iter().take(6) {
                let short: std::collections::BTreeMap<_, String> = r
                    .data
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_string().chars().take(90).collect()))
                    .collect();
                println!(
                    "  {} {:?} {:?} {short:?}",
                    r.kind, r.occurred, r.origin_locator
                );
            }
        }
    }
}

/// `FORENSICS_FOLDER` (a folder of this machine: files copied out of an
/// extraction, the volume's tree kept) + `FORENSICS_KINDS` (`,`-separated): each
/// file the readers know read as the treatment would (paths from the folder,
/// siblings beside it), the rows counted by kind, the first of each printed.
#[test]
#[ignore]
fn real_artifacts_in_a_folder() {
    let (Ok(root), Ok(kinds)) = (
        std::env::var("FORENSICS_FOLDER"),
        std::env::var("FORENSICS_KINDS"),
    ) else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let wanted: HashSet<&str> = kinds.split(',').collect();
    let mut stack = vec![root.clone()];
    let mut by_kind: std::collections::BTreeMap<String, usize> = Default::default();
    let mut shown: HashSet<String> = HashSet::new();
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let rel = format!("/{}", p.strip_prefix(&root).unwrap().to_string_lossy());
            let Some(role) = classify(&rel) else { continue };
            if !role.kinds().iter().any(|k| wanted.contains(k)) {
                continue;
            }
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            let here = p.parent().unwrap().to_path_buf();
            let root2 = root.clone();
            let sibling = move |n: &str| -> Option<Arc<dyn DataSource>> {
                let path = if let Some(abs) = n.strip_prefix('/') {
                    root2.join(abs)
                } else {
                    here.join(n)
                };
                std::fs::read(path).ok().map(|b| {
                    Arc::new(crate::datasource::memory::BytesSource::new(b)) as Arc<dyn DataSource>
                })
            };
            let input = Input {
                path: &rel,
                source: Arc::new(crate::datasource::memory::BytesSource::new(bytes)),
                sibling: &sibling,
            };
            let mut rows = Vec::new();
            let rest = read_parts(role, &input, &wanted, &EventFilter::default(), &mut |r| {
                rows.extend(r)
            });
            match rest {
                Ok(r) => rows.extend(r),
                Err(e) => println!("{rel}: {e}"),
            }
            for r in rows {
                let browser = r
                    .data
                    .get("web_browser")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                *by_kind.entry(format!("{} {browser}", r.kind)).or_default() += 1;
                if shown.insert(r.kind.clone()) {
                    let short: std::collections::BTreeMap<_, String> = r
                        .data
                        .iter()
                        .map(|(k, v)| (k.clone(), v.to_string().chars().take(80).collect()))
                        .collect();
                    println!("{} from {rel}\n    {short:?}", r.kind);
                }
            }
        }
    }
    println!("{by_kind:?}");
}

/// A real quarantine entry (the antivirus test file, quarantined by
/// Defender in a test machine with its dates set before): told by its path,
/// one row for the file, and the quarantined file found in `ResourceData`.
#[test]
fn a_defender_quarantine_entry_names_the_file_and_finds_it() {
    let base = format!(
        "{}/testdata/defender/Quarantine",
        env!("CARGO_MANIFEST_DIR")
    );
    let path = "/ProgramData/Microsoft/Windows Defender/Quarantine/Entries/{80008A1B-0000-0000-9708-DD110FC42DFA}";
    assert_eq!(classify(path), Some(Role::DefenderQuarantine));
    assert_eq!(
        classify("/ProgramData/Microsoft/Windows Defender/Quarantine/ResourceData/F9/F9460C6D2F39281734F9637BE7DDA96EA9AACD56"),
        None
    );
    let open = |p: &str| -> Option<Arc<dyn DataSource>> {
        let rel = p.strip_prefix("/ProgramData/Microsoft/Windows Defender/Quarantine")?;
        let f = crate::datasource::file_source::FileDataSource::open(std::path::Path::new(
            &format!("{base}{rel}"),
        ))
        .ok()?;
        Some(Arc::new(f))
    };
    let input = Input {
        path,
        source: open(path).unwrap(),
        sibling: &open,
    };
    let wanted: HashSet<&str> = ["defender_quarantine"].into();
    let rows = read(
        Role::DefenderQuarantine,
        &input,
        &wanted,
        &EventFilter::default(),
    )
    .unwrap();
    assert_eq!(rows.len(), 1);
    let d = &rows[0].data;
    assert_eq!(d["threat_name"], "Virus:DOS/EICAR_Test_File");
    assert_eq!(d["original_path"], r"C:\Users\Public\qtest\dates_test.txt");
    assert_eq!(d["resource_type"], "file");
    assert_eq!(d["file_size"], 68);
    assert_eq!(d["file_created"], "2001-01-01 01:01:01");
    assert_eq!(d["file_modified"], "2002-02-02 02:02:02");
    assert_eq!(
        d["quarantined_file"],
        "/ProgramData/Microsoft/Windows Defender/Quarantine/ResourceData/F9/F9460C6D2F39281734F9637BE7DDA96EA9AACD56"
    );
    assert!(rows[0]
        .occurred
        .as_deref()
        .unwrap()
        .starts_with("2026-12-09 22:35:31"));
}

/// Defender's history of two detections in a test machine (the antivirus test
/// file): what `Get-MpThreatDetection` said of them there.
#[test]
fn defender_detections_read_as_defender_reports_them() {
    let base = format!(
        "{}/testdata/defender/DetectionHistory",
        env!("CARGO_MANIFEST_DIR")
    );
    let path = "/ProgramData/Microsoft/Windows Defender/Scans/History/Service/DetectionHistory/19/92192A8C-2673-4C89-94E3-DDEE101A3B28";
    assert_eq!(classify(path), Some(Role::DefenderDetection));
    let none = |_: &str| -> Option<Arc<dyn DataSource>> { None };
    let input = Input {
        path,
        source: Arc::new(
            crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&format!(
                "{base}/19/92192A8C-2673-4C89-94E3-DDEE101A3B28"
            )))
            .unwrap(),
        ),
        sibling: &none,
    };
    let wanted: HashSet<&str> = ["defender_detections"].into();
    let rows = read(
        Role::DefenderDetection,
        &input,
        &wanted,
        &EventFilter::default(),
    )
    .unwrap();
    assert_eq!(rows.len(), 1);
    let d = &rows[0].data;
    assert_eq!(d["threat_name"], "Virus:DOS/EICAR_Test_File");
    assert_eq!(d["threat_id"], 2_147_519_003u64);
    assert_eq!(d["threat_status"], "quarantined");
    assert_eq!(d["resource_type"], "file");
    assert_eq!(d["original_path"], r"C:\Users\Public\qtest\dates_test.txt");
    assert_eq!(d["user"], "AUTORITE NT\\Système");
    assert_eq!(
        d["process"],
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    );
    // 23:35:21 and 23:35:31 at the machine's local time (UTC+1).
    assert!(d["initial_detection"]
        .as_str()
        .unwrap()
        .starts_with("2026-12-09 22:35:21"));
    assert!(d["remediation_time"]
        .as_str()
        .unwrap()
        .starts_with("2026-12-09 22:35:31"));
    assert_eq!(d["detection_id"], "{92192A8C-2673-4C89-94E3-DDEE101A3B28}");
    assert_eq!(
        d["quarantine_entry"],
        "{80008A1B-0000-0000-9708-DD110FC42DFA}"
    );
    assert_eq!(d["sha1"], "3395856ce81f2b7382dee72602f798b642f14140");
    assert_eq!(d["file_size"], 68);
    // The other detection reads too.
    let other = format!("{base}/20/EA114DAD-A6CC-4543-8827-A7C189282FCE");
    let bytes = std::fs::read(&other).unwrap();
    let input = Input {
        path: "/ProgramData/Microsoft/Windows Defender/Scans/History/Service/DetectionHistory/20/EA114DAD-A6CC-4543-8827-A7C189282FCE",
        source: Arc::new(crate::datasource::memory::BytesSource::new(bytes.clone())),
        sibling: &none,
    };
    let rows = read(
        Role::DefenderDetection,
        &input,
        &wanted,
        &EventFilter::default(),
    )
    .unwrap();
    assert_eq!(
        rows[0].data["original_path"],
        r"C:\Users\Public\qtest\rapport_test.com"
    );
    // Damaged: never a panic.
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..1000 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        let mut m = bytes.clone();
        let at = rng as usize % m.len();
        m[at] ^= (rng >> 32) as u8 | 1;
        m.truncate(m.len() - (rng >> 40) as usize % 64);
        let input = Input {
            path: input.path,
            source: Arc::new(crate::datasource::memory::BytesSource::new(m)),
            sibling: &none,
        };
        let _ = read(
            Role::DefenderDetection,
            &input,
            &wanted,
            &EventFilter::default(),
        );
    }
}

/// `/etc/crypttab`: a line each; the key file of a line, when it is on the
/// volume, kept with its row (hex) for the case's secrets.
#[test]
fn crypttab_names_the_volumes_and_keeps_their_key_files() {
    let path = "/etc/crypttab";
    assert_eq!(classify(path), Some(Role::Linux(linux::Kind::Crypttab)));
    let text = "# <name> <device> <key file> <options>\n\
                home UUID=1234 /etc/keys/home.key luks,discard\n\
                swap /dev/sdb2 /dev/urandom swap\n\
                data UUID=5678 none luks\n";
    let open = |p: &str| -> Option<Arc<dyn DataSource>> {
        (p == "/etc/keys/home.key").then(|| {
            Arc::new(crate::datasource::memory::BytesSource::new(
                b"cle\x00\x01".to_vec(),
            )) as Arc<dyn DataSource>
        })
    };
    let input = Input {
        path,
        source: Arc::new(crate::datasource::memory::BytesSource::new(
            text.as_bytes().to_vec(),
        )),
        sibling: &open,
    };
    let wanted: HashSet<&str> = ["linux.crypttab"].into();
    let rows = read(
        Role::Linux(linux::Kind::Crypttab),
        &input,
        &wanted,
        &EventFilter::default(),
    )
    .unwrap();
    assert_eq!(rows.len(), 3);
    let d = &rows[0].data;
    assert_eq!(d["mapped_name"], "home");
    assert_eq!(d["crypt_device"], "UUID=1234");
    assert_eq!(d["keyfile"], "/etc/keys/home.key");
    assert_eq!(d["keyfile_content"], "636c650001");
    assert_eq!(d["crypt_options"], "luks,discard");
    // A device read at start-up, or a pass phrase asked: no content.
    assert!(!rows[1].data.contains_key("keyfile_content"));
    assert!(!rows[2].data.contains_key("keyfile"));
}

/// `FORENSICS_WINDOWS_E01` (+ `FORENSICS_INDEX_FILES`, 20 000 by default): the
/// files "Indexer le contenu" would read on the image's largest NTFS volume, their
/// text extracted as it does, once in the inventory's order (the directory walk)
/// and once by where their data lies in the image: the reads the image gets (how
/// many, how far they jump) and the time each order takes.
#[test]
#[ignore]
fn real_indexing_read_order() {
    use crate::datasource::{ewf_image::EwfDataSource, partition_view::PartitionViewSource};
    use std::sync::Mutex;
    let Ok(path) = std::env::var("FORENSICS_WINDOWS_E01") else {
        return;
    };
    let limit: usize = std::env::var("FORENSICS_INDEX_FILES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000);
    // The image's reads, recorded.
    struct Counting {
        inner: Arc<dyn DataSource>,
        reads: Mutex<Vec<(u64, usize)>>,
    }
    impl DataSource for Counting {
        fn len(&self) -> u64 {
            self.inner.len()
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads.lock().unwrap().push((offset, buf.len()));
            self.inner.read_at(offset, buf)
        }
        fn metadata(&self) -> &crate::datasource::SourceMetadata {
            self.inner.metadata()
        }
    }
    const NO_TEXT: &[&str] = &[
        "jpg", "jpeg", "png", "gif", "bmp", "ico", "tif", "tiff", "webp", "mp3", "wav", "mp4",
        "mkv", "avi", "mov", "exe", "dll", "sys", "zip", "rar", "7z", "gz", "cab", "iso", "img",
        "dmg", "vhd", "vhdx", "bin", "dat", "ttf", "otf", "woff", "woff2", "pf", "lnk", "evtx",
        "edb", "mui", "cat", "etl", "msi", "jar",
    ];
    let open_volume = || -> (Arc<Counting>, Box<dyn crate::filesystem::FileSystem>) {
        let image: Arc<dyn DataSource> =
            Arc::new(EwfDataSource::open(std::path::Path::new(&path)).unwrap());
        let counting = Arc::new(Counting {
            inner: image,
            reads: Mutex::new(Vec::new()),
        });
        let as_source: Arc<dyn DataSource> = counting.clone();
        let (_, parts) = crate::partition::PartitionSchemeRegistry::with_defaults()
            .identify(as_source.as_ref())
            .unwrap()
            .unwrap();
        let biggest = parts.iter().max_by_key(|p| p.size).unwrap();
        let view: Arc<dyn DataSource> = Arc::new(PartitionViewSource::new(
            as_source,
            biggest.start,
            biggest.size,
            "p".into(),
        ));
        let fs = crate::filesystem::FileSystemRegistry::with_defaults()
            .mount(view)
            .unwrap()
            .unwrap();
        counting.reads.lock().unwrap().clear();
        (counting, fs)
    };
    // The files, in the directory walk's order.
    let (_, fs) = open_volume();
    let mut files: Vec<(String, String, u64)> = Vec::new();
    let mut stack = vec!["/".to_string()];
    while let Some(d) = stack.pop() {
        if files.len() >= limit {
            break;
        }
        let mut entries = fs.read_dir(&d).unwrap_or_default();
        entries.retain(|e| e.name != "." && e.name != ".." && !e.deleted && !e.virtual_file);
        for e in entries.iter().rev().filter(|e| e.is_dir) {
            stack.push(format!("{}/{}", d.trim_end_matches('/'), e.name));
        }
        for e in entries.iter().filter(|e| !e.is_dir && e.logical_size > 0) {
            let ext = e
                .name
                .rsplit_once('.')
                .map(|(_, x)| x.to_ascii_lowercase())
                .unwrap_or_default();
            if !NO_TEXT.contains(&ext.as_str()) && e.logical_size <= 256 << 20 {
                files.push((
                    format!("{}/{}", d.trim_end_matches('/'), e.name),
                    e.address.clone(),
                    e.logical_size,
                ));
            }
        }
    }
    files.truncate(limit);
    // Where each file's data starts in the volume.
    let mut placed: Vec<(u64, usize)> = files
        .iter()
        .enumerate()
        .map(|(i, (p, a, _))| {
            let at = fs
                .open_entry(p, Some(a))
                .ok()
                .and_then(|s| s.extents())
                .and_then(|x| x.into_iter().find(|r| r.0 != crate::filesystem::RUN_HOLE))
                .map_or(0, |r| r.0);
            (at, i)
        })
        .collect();
    placed.sort();
    let by_place: Vec<usize> = placed.iter().map(|p| p.1).collect();
    drop(fs);
    let registry = crate::viewer::ViewerRegistry::with_defaults();
    let run = |label: &str, order: &[usize]| {
        let (counting, fs) = open_volume();
        let t = std::time::Instant::now();
        let mut texts = 0;
        // Bytes read for the files that gave text, and for those that gave none.
        let (mut with_text, mut without) = (0u64, 0u64);
        let read_so_far = || -> u64 {
            counting
                .reads
                .lock()
                .unwrap()
                .iter()
                .map(|r| r.1 as u64)
                .sum()
        };
        for &i in order {
            let (p, a, _) = &files[i];
            let Ok(src) = fs.open_entry(p, Some(a)) else {
                continue;
            };
            let src: Arc<dyn DataSource> = Arc::from(src);
            let before = read_so_far();
            let found = registry.indexable_text(&src, p, 4 << 20).is_some();
            let spent = read_so_far() - before;
            if found {
                texts += 1;
                with_text += spent;
            } else {
                without += spent;
            }
        }
        println!(
            "{label:14} read for files with text {:.0} MiB, for files without {:.0} MiB",
            with_text as f64 / (1 << 20) as f64,
            without as f64 / (1 << 20) as f64
        );
        let secs = t.elapsed().as_secs_f64();
        let reads = counting.reads.lock().unwrap();
        let (mut jumps, mut distance, mut bytes) = (0u64, 0u64, 0u64);
        let mut last_end = 0u64;
        for &(at, len) in reads.iter() {
            bytes += len as u64;
            let gap = at.abs_diff(last_end);
            if gap > 1 << 20 {
                jumps += 1;
                distance += gap;
            }
            last_end = at + len as u64;
        }
        // The chunks the E01 file is actually read for: the reads replayed
        // through an LRU of the default budget (256 MiB of 32 KiB chunks).
        const CHUNK: u64 = 32 * 1024;
        const SLOTS: usize = 8192;
        let mut lru: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
        let mut tick = 0u64;
        let (mut misses, mut far, mut last_chunk) = (0u64, 0u64, 0u64);
        for &(at, len) in reads.iter() {
            for c in at / CHUNK..=(at + len.max(1) as u64 - 1) / CHUNK {
                tick += 1;
                if lru.insert(c, tick).is_none() {
                    misses += 1;
                    if c.abs_diff(last_chunk) > 32 {
                        far += 1;
                    }
                    last_chunk = c;
                    if lru.len() > SLOTS {
                        let oldest = *lru.iter().min_by_key(|e| e.1).unwrap().0;
                        lru.remove(&oldest);
                    }
                }
            }
        }
        println!(
            "{label:14} {} files, {texts} with text, {secs:7.1} s ({:.1} files/s), image reads {}, {:.0} MiB; chunks read from the E01 {misses} ({:.1} a file), of which far from the previous {far} ({:.1} a file)",
            order.len(),
            order.len() as f64 / secs,
            reads.len(),
            bytes as f64 / (1 << 20) as f64,
            misses as f64 / order.len() as f64,
            far as f64 / order.len() as f64,
        );
        let _ = (jumps, distance);
    };
    // The files the head check now calls binary that the plain-text read found text
    // in (the files a document reader takes are not concerned).
    if std::env::var("FORENSICS_INDEX_LOST").is_ok() {
        let fs = open_volume().1;
        let mut lost = 0;
        for (p, a, size) in &files {
            let Ok(src) = fs.open_entry(p, Some(a)) else {
                continue;
            };
            let src: Arc<dyn DataSource> = Arc::from(src);
            let head = src
                .read_range(0..(64 * 1024).min(src.len()))
                .unwrap_or_default();
            if !crate::viewer::text::clearly_binary(src.as_ref(), &head) {
                continue;
            }
            let old = if src.len() > crate::viewer::text::PIECE {
                crate::viewer::text::plain_encoding(src.as_ref()).is_some()
            } else {
                matches!(
                    crate::viewer::ViewerProvider::render(
                        &crate::viewer::text::TextViewer,
                        &src,
                        p,
                        &Default::default()
                    ),
                    Ok(Some(crate::viewer::ViewerOutput {
                        content: Some(crate::viewer::ViewerContent::Text { .. }),
                        ..
                    }))
                )
            };
            if old {
                lost += 1;
                let sample: String = String::from_utf8_lossy(&head[..head.len().min(80)])
                    .chars()
                    .map(|c| if c.is_control() { '.' } else { c })
                    .collect();
                println!("lost: {p} ({size} bytes): {sample}");
            }
        }
        println!("lost {lost}");
    }
    let walk: Vec<usize> = (0..files.len()).collect();
    // By MFT record (`ntfs:<record>-<seq>`): the records read in sequence.
    let mut by_record: Vec<usize> = walk.clone();
    by_record.sort_by_key(|&i| {
        files[i]
            .1
            .strip_prefix("ntfs:")
            .and_then(|a| a.split('-').next())
            .and_then(|r| u64::from_str_radix(r, 16).ok())
            .unwrap_or(u64::MAX)
    });
    run("walk order", &walk);
    if std::env::var("FORENSICS_INDEX_ORDERS").is_ok() {
        run("by position", &by_place);
        run("by MFT record", &by_record);
    }
}
