//! Small stores of an iPhone's system that each say something of its owner:
//! the Bluetooth devices it met or paired with, the voice memos, the messages
//! typed and never sent (drafts), the Wallet's passes. Formats as iLEAPP
//! documents them (`bluetoothPairedLE`, `bluetoothOther`, `bluetoothPairedReg`,
//! `voiceRecordings`, `draftmessage`, `appleWalletPasses`); no code of it is used.

use super::*;

/// A time a Bluetooth store writes: Apple's seconds (2001) or Unix seconds,
/// told by their size (Unix seconds passed 1.2e9 in 2008, Apple's in 2039).
fn either_epoch(v: Option<f64>) -> Option<String> {
    let t = v.filter(|t| t.is_finite() && *t > 0.0)?;
    if t > 1_200_000_000.0 {
        unix_text(t as i64)
    } else {
        cocoa(t)
    }
}

fn device(kind: &str) -> NewArtifact {
    let mut a = row("ios.bluetooth");
    put(&mut a, "kind", Some(kind.to_string()));
    a
}

/// `com.apple.MobileBluetooth.ledevices.paired.db` (`PairedDevices`) and
/// `...ledevices.other.db` (`OtherDevices`): Bluetooth Low Energy devices the
/// phone paired with, and those it only met.
pub(crate) fn bluetooth_le(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let mut rows = Vec::new();
    for (table, kind) in [
        ("PairedDevices", "paired (Low Energy)"),
        ("OtherDevices", "seen (Low Energy)"),
    ] {
        for r in table_rows(&db, table, Some("rowid")) {
            let seen = either_epoch(real_of(&r, "lastseentime"));
            let mut a = device(kind);
            let name = text_of(&r, "name");
            a.occurred = seen.clone();
            a.title = name.clone().or_else(|| text_of(&r, "address"));
            put(&mut a, "name", name);
            put(&mut a, "bt_last_seen", seen);
            put(
                &mut a,
                "last_connection",
                either_epoch(real_of(&r, "lastconnectiontime")),
            );
            put(&mut a, "address", text_of(&r, "address"));
            put(&mut a, "resolved_address", text_of(&r, "resolvedaddress"));
            put(&mut a, "uuid", text_of(&r, "uuid"));
            rows.push(a);
        }
    }
    Ok(rows)
}

/// `com.apple.MobileBluetooth.devices.plist`: the classic devices paired, by
/// address, with the name the user gave and the last time they were seen.
pub(crate) fn bluetooth_classic(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(devices) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    for (address, d) in first(devices, MAX_ROWS, "devices") {
        let Some(d) = d.as_dictionary() else { continue };
        let name = show(d.get("Name")).or_else(|| show(d.get("DefaultName")));
        let seen = d
            .get("LastSeenTime")
            .and_then(|t| {
                t.as_real()
                    .or_else(|| t.as_signed_integer().map(|i| i as f64))
            })
            .and_then(|t| either_epoch(Some(t)));
        let mut a = device("paired");
        a.occurred = seen.clone();
        a.title = name.clone().or_else(|| Some(address.clone()));
        put(&mut a, "name", name);
        put(&mut a, "bt_last_seen", seen);
        put(&mut a, "address", Some(address.clone()));
        put(&mut a, "product_id", show(d.get("DeviceIdProduct")));
        rows.push(a);
    }
    Ok(rows)
}

/// `CloudRecordings.db` (`ZCLOUDRECORDING`) or the older `Recordings.db`
/// (`ZRECORDING`): the voice memos, with their date, length and title.
pub(crate) fn voice_memos(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let mut rows = Vec::new();
    for (table, label) in [
        ("ZCLOUDRECORDING", "zcustomlabelforsorting"),
        ("ZRECORDING", "zcustomlabel"),
    ] {
        for r in table_rows(&db, table, Some("z_pk")) {
            let time = real_of(&r, "zdate").and_then(cocoa);
            let title = text_of(&r, label).or_else(|| text_of(&r, "zcustomlabel"));
            let path = text_of(&r, "zpath");
            let seconds = real_of(&r, "zduration").filter(|d| d.is_finite() && *d >= 0.0);
            if time.is_none() && title.is_none() && path.is_none() {
                continue;
            }
            let mut a = row("ios.voice_memos");
            a.occurred = time.clone();
            a.title = title.clone().or_else(|| path.clone());
            put(&mut a, "time", time);
            put(
                &mut a,
                "duration",
                seconds.map(|s| {
                    let s = s.round() as u64;
                    format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
                }),
            );
            put(&mut a, "title", title);
            put(&mut a, "recording_path", path);
            rows.push(a);
        }
    }
    Ok(rows)
}

/// The words of a voicemail's `<ROWID>.transcript` (an `NSKeyedArchiver` plist whose
/// root holds `transcriptionString`) and the language its `<ROWID>.summary`
/// detected (`detectedDominantLocale`): what the phone's own transcription made of
/// the recording, which iOS 17 and later write beside it.
fn voicemail_words(input: &Input, id: i64) -> (Option<String>, Option<String>) {
    let read =
        |ext: &str| (input.sibling)(&format!("{id}.{ext}")).and_then(|s| plist_of(s.as_ref()));
    let words = read("transcript").and_then(|doc| {
        let ar = crate::keyed_archive::KeyedArchive::new(&doc)?;
        let root = ar.root()?;
        ar.string(ar.field(root, "transcriptionString"))
            .filter(|w| !w.is_empty())
    });
    let language = read("summary").and_then(|doc| {
        let ar = crate::keyed_archive::KeyedArchive::new(&doc)?;
        let root = ar.root()?;
        ar.string(ar.field(root, "detectedDominantLocale"))
    });
    (words, language)
}

/// `Library/Voicemail/voicemail.db` (`voicemail`) of an iPhone: one row a message
/// the carrier left (`sender`, `callback_num`, `receiver` the line it came in on,
/// `date` in Unix seconds, `trashed_date` in Apple's, `duration` in seconds). The recording
/// is `<ROWID>.amr` beside it, its transcript `<ROWID>.transcript`.
pub(crate) fn ios_voicemail(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let mut rows = Vec::new();
    for r in table_rows(&db, "voicemail", Some("rowid")) {
        let Some(id) = int_of(&r, "rowid") else {
            continue;
        };
        let time = int_of(&r, "date").filter(|t| *t > 0).and_then(unix_text);
        let sender = text_of(&r, "sender");
        let (words, language) = voicemail_words(input, id);
        let mut a = row("ios.voicemail");
        a.occurred = time.clone();
        a.title = sender
            .clone()
            .or_else(|| text_of(&r, "callback_num"))
            .or_else(|| time.clone());
        put(&mut a, "time", time);
        put(&mut a, "sender", sender);
        put(&mut a, "callback_number", text_of(&r, "callback_num"));
        put(&mut a, "line", text_of(&r, "receiver"));
        put_number(&mut a, "duration", int_of(&r, "duration"));
        put(
            &mut a,
            "deleted",
            // Apple's seconds (2001), unlike `date`, which is Unix's.
            real_of(&r, "trashed_date")
                .filter(|t| *t > 0.0)
                .and_then(cocoa),
        );
        put(
            &mut a,
            "flags",
            int_of(&r, "flags").map(|f| format!("{f:#x}")),
        );
        put(&mut a, "recording_path", Some(format!("{id}.amr")));
        put(&mut a, "transcript", words);
        put(&mut a, "language", language);
        put(&mut a, "guid", text_of(&r, "uuid"));
        rows.push(a);
    }
    Ok(rows)
}

/// `FaceTimeMessageStore-local.sqlitedb` (`ZSTOREDMESSAGE`, Core Data) of
/// `group.com.apple.FaceTime/com.apple.facetimemessagestored/`: the voicemail a Mac
/// shows (those of the iPhone it is paired with: `ZPROVIDER` is
/// `com.apple.coretelephony`), one message a row; the recordings are the `.amr`
/// files of `Data Store/Assets/`, named by a hash that is not the row's.
pub(crate) fn mac_voicemail(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let mut rows = Vec::new();
    for r in table_rows(&db, "ZSTOREDMESSAGE", Some("z_pk")) {
        let time = real_of(&r, "zdatecreated").and_then(cocoa);
        let sender = text_of(&r, "zfrom");
        let mut a = row("macos.voicemail");
        a.occurred = time.clone();
        a.title = sender.clone().or_else(|| time.clone());
        put(&mut a, "time", time);
        put(&mut a, "sender", sender);
        put(&mut a, "line", text_of(&r, "zrecipient"));
        put_number(
            &mut a,
            "duration",
            real_of(&r, "zduration").map(|d| d.round() as i64),
        );
        put(
            &mut a,
            "deleted",
            real_of(&r, "zdatedeleted")
                .filter(|d| *d > 0.0)
                .and_then(cocoa),
        );
        put(
            &mut a,
            "unread",
            (int_of(&r, "zisread") == Some(0)).then(|| "yes".into()),
        );
        // The application's own code of the box the message is in, as it gives it.
        put(
            &mut a,
            "voicemail_box",
            int_of(&r, "zmailboxtype").map(|b| b.to_string()),
        );
        put(&mut a, "format", text_of(&r, "zfiletype"));
        put(
            &mut a,
            "guid",
            match r.get("zrecorduuid") {
                Some(Value::Blob(b)) if !b.is_empty() => {
                    Some(b.iter().map(|x| format!("{x:02X}")).collect())
                }
                _ => None,
            },
        );
        rows.push(a);
    }
    Ok(rows)
}

/// `Library/SMS/Drafts/<conversation>/composition.plist`: a message typed and
/// not sent. `text` holds an archived attributed string whose `NSString` is
/// the words; the folder is the conversation's (`+33…`, `chat…`).
pub(crate) fn draft(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(blob) = doc
        .as_dictionary()
        .and_then(|d| d.get("text"))
        .and_then(Plist::as_data)
    else {
        return Ok(Vec::new());
    };
    let Ok(inner) = crate::util::plist_value(blob) else {
        return Ok(Vec::new());
    };
    let words = crate::keyed_archive::KeyedArchive::new(&inner).and_then(|ar| {
        let root = ar.root()?;
        ar.string(ar.field(root, "NSString"))
    });
    let Some(words) = words.filter(|w| !w.is_empty()) else {
        return Ok(Vec::new());
    };
    let norm = input.path.replace('\\', "/");
    let mut parts = norm.rsplit('/').skip(1);
    let chat = parts.next().map(str::to_string);
    let mut a = row("ios.drafts");
    a.title = chat.clone();
    put(&mut a, "chat", chat);
    put(&mut a, "content", Some(words));
    Ok(vec![a])
}

/// A pass's fields (`primary`, `secondary`, `auxiliary`, `header`, `back`) as
/// `label: value` lines.
fn pass_fields(pass: &serde_json::Value) -> Option<String> {
    let mut lines = Vec::new();
    let style = [
        "boardingPass",
        "coupon",
        "eventTicket",
        "generic",
        "storeCard",
    ]
    .iter()
    .find_map(|s| pass.get(s))?;
    for group in [
        "headerFields",
        "primaryFields",
        "secondaryFields",
        "auxiliaryFields",
        "backFields",
    ] {
        for f in style
            .get(group)
            .and_then(|g| g.as_array())
            .into_iter()
            .flatten()
        {
            let value = f.get("value").map(|v| match v.as_str() {
                Some(s) => s.to_string(),
                None => v.to_string(),
            });
            let label = f
                .get("label")
                .and_then(|l| l.as_str())
                .or_else(|| f.get("key").and_then(|k| k.as_str()));
            if let (Some(l), Some(v)) = (label, value) {
                lines.push(format!("{l}: {v}"));
            }
        }
    }
    (!lines.is_empty()).then(|| lines.join("; "))
}

/// `Library/Passes/Cards/<id>.pkpass/pass.json`: a card, ticket or coupon of
/// the Wallet (loyalty cards, boarding passes, event tickets).
pub(crate) fn wallet(input: &Input) -> Result<Vec<NewArtifact>, String> {
    if input.source.len() > MAX_PLIST {
        return Ok(Vec::new());
    }
    let bytes = input
        .source
        .read_range(0..input.source.len())
        .map_err(|e| e.to_string())?;
    let Ok(pass) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Ok(Vec::new());
    };
    let get = |k: &str| {
        pass.get(k)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let style = [
        "boardingPass",
        "coupon",
        "eventTicket",
        "generic",
        "storeCard",
    ]
    .iter()
    .find(|s| pass.get(**s).is_some())
    .map(|s| s.to_string());
    let barcode = pass
        .get("barcodes")
        .and_then(|b| b.as_array())
        .and_then(|b| b.first())
        .or_else(|| pass.get("barcode"))
        .and_then(|b| b.get("message"))
        .and_then(|m| m.as_str())
        .map(str::to_string);
    // A W3C date (`2024-01-02T03:04:05+01:00`), in UTC.
    let iso = |k: &str| get(k).and_then(|d| crate::dates::utc(&d));
    let name = get("description").or_else(|| get("logoText"));
    let org = get("organizationName");
    if name.is_none() && org.is_none() && style.is_none() {
        return Ok(Vec::new());
    }
    let mut a = row("ios.wallet");
    a.occurred = iso("relevantDate");
    a.title = name.clone().or_else(|| org.clone());
    put(&mut a, "name", name);
    put(&mut a, "organization", org);
    put(&mut a, "pass_style", style);
    put(&mut a, "serial", get("serialNumber"));
    put(&mut a, "identifier", get("passTypeIdentifier"));
    put(&mut a, "barcode", barcode);
    put(&mut a, "relevant_date", iso("relevantDate"));
    put(&mut a, "expires", iso("expirationDate"));
    put(&mut a, "detail", pass_fields(&pass));
    Ok(vec![a])
}

/// `ZMTPODCAST` (the shows followed) and `ZMTEPISODE` (the episodes, with
/// what was played) of `MTLibrary.sqlite`, the Podcasts application's store.
pub(crate) fn podcasts(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let mut rows = Vec::new();
    for r in table_rows(&db, "ZMTPODCAST", Some("z_pk")) {
        let title = text_of(&r, "ztitle");
        let added = real_of(&r, "zaddeddate").and_then(cocoa);
        let mut a = row("ios.podcasts");
        a.occurred = real_of(&r, "zlastdateplayed")
            .and_then(cocoa)
            .or_else(|| added.clone());
        a.title = title.clone();
        put(&mut a, "kind", Some("show".into()));
        put(&mut a, "added", added);
        put(
            &mut a,
            "last_played",
            real_of(&r, "zlastdateplayed").and_then(cocoa),
        );
        put(&mut a, "title", title);
        put(&mut a, "author", text_of(&r, "zauthor"));
        put(&mut a, "url", text_of(&r, "zfeedurl"));
        put(&mut a, "detail", text_of(&r, "zitemdescription"));
        rows.push(a);
    }
    for r in table_rows(&db, "ZMTEPISODE", Some("z_pk")) {
        let title = text_of(&r, "ztitle");
        let added = real_of(&r, "zimportdate").and_then(cocoa);
        let played = real_of(&r, "zlastdateplayed").and_then(cocoa);
        let mut a = row("ios.podcasts");
        a.occurred = played.clone().or_else(|| added.clone());
        a.title = title.clone();
        put(&mut a, "kind", Some("episode".into()));
        put(&mut a, "added", added);
        put(&mut a, "last_played", played);
        put(&mut a, "title", title);
        put(&mut a, "author", text_of(&r, "zauthor"));
        put(
            &mut a,
            "url",
            text_of(&r, "zasseturl").or_else(|| text_of(&r, "zwebpageurl")),
        );
        put(
            &mut a,
            "duration",
            real_of(&r, "zduration").filter(|d| *d > 0.0).map(|d| {
                let s = d.round() as u64;
                format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
            }),
        );
        put_number(&mut a, "play_count", int_of(&r, "zplaycount"));
        put(&mut a, "detail", text_of(&r, "zitunessubtitle"));
        rows.push(a);
    }
    Ok(rows)
}

/// The days of an alarm's repeat bit mask (Monday is 1, Sunday 64).
fn repeat_days(mask: i64) -> String {
    match mask {
        0 => "never".into(),
        127 => "every day".into(),
        m => [
            "Monday",
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
            "Sunday",
        ]
        .iter()
        .enumerate()
        .filter(|(i, _)| m & (1 << i) != 0)
        .map(|(_, d)| *d)
        .collect::<Vec<_>>()
        .join(", "),
    }
}

fn hhmm(h: Option<i64>, m: Option<i64>) -> Option<String> {
    Some(format!("{:02}:{:02}", h?, m?))
}

/// `com.apple.mobiletimerd.plist`: the Clock's alarms (and the sleep alarm) and
/// timers. Each is a dictionary under a `$MTAlarm` or `$MTTimer` key.
pub(crate) fn clock(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(d) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let int = |m: &plist::Dictionary, k: &str| m.get(k).and_then(Plist::as_signed_integer);
    let mut rows = Vec::new();
    let alarms = d.get("MTAlarms").and_then(Plist::as_dictionary);
    for (list, kind) in [("MTAlarms", "alarm"), ("MTSleepAlarms", "sleep alarm")] {
        let items = alarms.and_then(|a| a.get(list)).and_then(Plist::as_array);
        for item in first(items.into_iter().flatten(), MAX_ROWS, "alarms") {
            let Some(a) = item.as_dictionary().and_then(|i| i.get("$MTAlarm")) else {
                continue;
            };
            let Some(a) = a.as_dictionary() else { continue };
            let sound = a
                .get("MTAlarmSound")
                .and_then(Plist::as_dictionary)
                .and_then(|s| s.get("$MTSound"))
                .and_then(Plist::as_dictionary)
                .and_then(|s| {
                    show(s.get("MTSoundToneID")).or_else(|| {
                        show(s.get("MTSoundMediaItemID")).map(|m| format!("media item {m}"))
                    })
                });
            let at = hhmm(int(a, "MTAlarmHour"), int(a, "MTAlarmMinute"));
            let title = show(a.get("MTAlarmTitle"));
            let fire = plist_date(a.get("MTAlarmFireDate"));
            let mut r = row("ios.alarms");
            r.occurred = fire
                .clone()
                .or_else(|| plist_date(a.get("MTAlarmLastModifiedDate")));
            r.title = title.clone().or_else(|| at.clone());
            put(&mut r, "kind", Some(kind.into()));
            put(&mut r, "alarm_time", at);
            put(&mut r, "title", title);
            put(&mut r, "enabled", show(a.get("MTAlarmEnabled")));
            put(
                &mut r,
                "repeat_days",
                int(a, "MTAlarmRepeatSchedule").map(repeat_days),
            );
            put(&mut r, "sound", sound);
            put(&mut r, "next_fire", fire);
            put(
                &mut r,
                "detail",
                kind.starts_with("sleep")
                    .then(|| hhmm(int(a, "MTAlarmBedtimeHour"), int(a, "MTAlarmBedtimeMinute")))
                    .flatten()
                    .map(|b| format!("bedtime {b}")),
            );
            rows.push(r);
        }
    }
    let timers = d.get("MTTimers").and_then(Plist::as_dictionary);
    let timers = timers.and_then(|t| t.get("MTTimers")?.as_array());
    for item in first(timers.into_iter().flatten(), MAX_ROWS, "timers") {
        let Some(t) = item
            .as_dictionary()
            .and_then(|i| i.get("$MTTimer"))
            .and_then(Plist::as_dictionary)
        else {
            continue;
        };
        let seconds = t.get("MTTimerDuration").and_then(|v| {
            v.as_real()
                .or_else(|| v.as_signed_integer().map(|i| i as f64))
        });
        let fire = t
            .get("MTTimerFireTime")
            .and_then(Plist::as_dictionary)
            .and_then(|f| f.get("$MTTimerDate"))
            .and_then(Plist::as_dictionary)
            .and_then(|f| plist_date(f.get("MTTimerTimeDate")));
        let title = show(t.get("MTTimerTitle"));
        let mut r = row("ios.alarms");
        r.occurred = fire.clone();
        r.title = title.clone().or_else(|| Some("timer".into()));
        put(&mut r, "kind", Some("timer".into()));
        put(&mut r, "title", title);
        put(&mut r, "next_fire", fire);
        put(
            &mut r,
            "detail",
            seconds.map(|s| {
                format!(
                    "{} s, state {}",
                    s as i64,
                    show(t.get("MTTimerState")).unwrap_or_default()
                )
            }),
        );
        rows.push(r);
    }
    Ok(rows)
}

/// `Library/Shortcuts/Shortcuts.sqlite`: the Shortcuts of the phone
/// (`ZSHORTCUT`): name, how many actions, runs, and when they were made,
/// changed and last run. The actions themselves are not read.
pub(crate) fn shortcuts(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let mut rows = Vec::new();
    for r in table_rows(&db, "ZSHORTCUT", Some("z_pk")) {
        let name = text_of(&r, "zname");
        let created = real_of(&r, "zcreationdate").and_then(cocoa);
        let last_run = real_of(&r, "zlastruneventdate").and_then(cocoa);
        if name.is_none() && created.is_none() {
            continue;
        }
        let mut a = row("ios.shortcuts");
        a.occurred = last_run.clone().or_else(|| created.clone());
        a.title = name.clone();
        put(&mut a, "name", name);
        put(&mut a, "created_on", created);
        put(
            &mut a,
            "modified_on",
            real_of(&r, "zmodificationdate").and_then(cocoa),
        );
        put(&mut a, "last_run", last_run);
        put_number(&mut a, "actions", int_of(&r, "zactioncount"));
        put_number(&mut a, "runs", int_of(&r, "zruneventscount"));
        put(&mut a, "device", text_of(&r, "zlastsavedondevicename"));
        put(&mut a, "identifier", text_of(&r, "zworkflowid"));
        put(&mut a, "source", text_of(&r, "zgalleryidentifier"));
        rows.push(a);
    }
    Ok(rows)
}

/// `CloudDocs/session/db/client.db` (`client_items`, `app_libraries`): the
/// files and folders iCloud Drive knows on this phone -- including those only
/// in the cloud, and the deleted ones with the place they were deleted from.
/// Times are Unix seconds; an item's path follows the parent chain.
pub(crate) fn icloud_drive(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let libraries: std::collections::HashMap<i64, String> =
        table_rows(&db, "app_libraries", Some("rowid"))
            .iter()
            .filter_map(|r| Some((int_of(r, "rowid")?, text_of(r, "app_library_name")?)))
            .collect();
    let items = table_rows(&db, "client_items", Some("rowid"));
    let blob = |r: &BTreeMap<String, Value>, c: &str| match r.get(c) {
        Some(Value::Blob(b)) if !b.is_empty() => Some(b.clone()),
        _ => None,
    };
    let mut tree: std::collections::HashMap<Vec<u8>, (Option<Vec<u8>>, String)> =
        std::collections::HashMap::new();
    for r in &items {
        if let (Some(id), Some(name)) = (blob(r, "item_id"), text_of(r, "item_filename")) {
            tree.insert(id, (blob(r, "item_parent_id"), name));
        }
    }
    let path_of = |parent: Option<Vec<u8>>| {
        let mut parts = Vec::new();
        let mut at = parent;
        // A cycle or a very deep chain ends the walk.
        for _ in 0..64 {
            let Some((up, name)) = at.as_ref().and_then(|p| tree.get(p)) else {
                break;
            };
            parts.push(name.clone());
            at = up.clone();
        }
        parts.reverse();
        parts.join("/")
    };
    let secs = |r: &BTreeMap<String, Value>, c: &str| {
        int_of(r, c)
            .filter(|t| *t > 0)
            .and_then(crate::util::unix_seconds_text)
    };
    let mut rows = Vec::new();
    for r in &items {
        let Some(name) = text_of(r, "item_filename") else {
            continue;
        };
        let modified = secs(r, "version_mtime");
        let mut a = row("ios.icloud_files");
        a.occurred = modified.clone().or_else(|| secs(r, "item_birthtime"));
        a.title = Some(name.clone());
        put(&mut a, "created_on", secs(r, "item_birthtime"));
        put(&mut a, "modified_on", modified);
        put(&mut a, "last_opened", secs(r, "item_lastusedtime"));
        put(
            &mut a,
            "app",
            int_of(r, "app_library_rowid").and_then(|l| libraries.get(&l).cloned()),
        );
        put(&mut a, "folder", Some(path_of(blob(r, "item_parent_id"))));
        put(&mut a, "name", Some(name));
        put_number(&mut a, "size", int_of(r, "version_size"));
        put(
            &mut a,
            "deleted_from",
            text_of(r, "item_trash_put_back_path"),
        );
        rows.push(a);
    }
    Ok(rows)
}

/// `Documents/time_in_app_<account>.db` of Facebook, Instagram and the other
/// Meta applications: the intervals the application was in use (`intervals`:
/// start and end, Unix seconds). The application is the container's folder
/// (the bundle's id in a backup).
pub(crate) fn meta_time_in_app(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let norm = input.path.replace('\\', "/");
    // ASCII lower case keeps every byte where it is (`to_lowercase` may not:
    // `İ` grows, the Kelvin sign shrinks), so the offset is the original's.
    let lower = norm.to_ascii_lowercase();
    let app = lower.find("/application/").and_then(|i| {
        let rest = &norm[i + "/application/".len()..];
        rest.split('/').next().map(str::to_string)
    });
    let account = norm
        .rsplit('/')
        .next()
        .and_then(|n| n.strip_prefix("time_in_app_"))
        .and_then(|n| n.strip_suffix(".db"))
        .map(str::to_string);
    let secs = |r: &BTreeMap<String, Value>, c: &str| {
        int_of(r, c)
            .filter(|t| *t > 0)
            .and_then(crate::util::unix_seconds_text)
    };
    let mut rows = Vec::new();
    for r in table_rows(&db, "intervals", Some("seq_num")) {
        let (start, end) = (secs(&r, "start_walltime"), secs(&r, "end_walltime"));
        let length = match (int_of(&r, "start_walltime"), int_of(&r, "end_walltime")) {
            (Some(s), Some(e)) if e >= s && s > 0 => Some((e - s) as u64),
            _ => None,
        };
        if start.is_none() {
            continue;
        }
        let mut a = row("ios.app_usage");
        a.occurred = start.clone();
        a.title = app.clone();
        put(&mut a, "start", start);
        put(&mut a, "end", end);
        put(
            &mut a,
            "duration",
            length.map(|s| format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)),
        );
        put(&mut a, "app", app.clone());
        put(&mut a, "account", account.clone());
        rows.push(a);
    }
    Ok(rows)
}
