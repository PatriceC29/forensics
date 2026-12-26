//! What an iPhone's system keeps that has no macOS counterpart in this catalogue
//! (the `ios.*` rows `artifacts::ios` hands out): its accounts (`Accounts3.sqlite`),
//! the applications the home screen knows (`applicationState.db`), the data each
//! application used (`DataUsage.sqlite`) and the people the phone interacted with
//! (`interactionC.db`). All are Core Data stores or small SQLite files, read with
//! this application's own reader. Checked on a real iPhone.

use std::collections::HashMap;

use super::*;

fn when(seconds: Option<f64>) -> Option<String> {
    seconds.and_then(cocoa)
}

/// `Accounts3.sqlite`: the accounts of the phone (Apple ID, iCloud, mail accounts,
/// iTunes Store...), with the kind of each and when it was made.
pub(crate) fn accounts(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let kinds: HashMap<i64, String> = table_rows(&db, "ZACCOUNTTYPE", Some("z_pk"))
        .iter()
        .filter_map(|r| Some((int_of(r, "z_pk")?, text_of(r, "zaccounttypedescription")?)))
        .collect();
    let mut rows = Vec::new();
    for r in table_rows(&db, "ZACCOUNT", Some("z_pk")) {
        let created = when(real_of(&r, "zdate"));
        let username = text_of(&r, "zusername");
        let description = text_of(&r, "zaccountdescription");
        let kind = int_of(&r, "zaccounttype").and_then(|k| kinds.get(&k).cloned());
        let mut a = row("ios.accounts");
        a.occurred = created.clone();
        a.title = username
            .clone()
            .or_else(|| description.clone())
            .or_else(|| kind.clone());
        put(&mut a, "account_type", kind);
        put(&mut a, "description", description);
        put(&mut a, "username", username);
        put(&mut a, "identifier", text_of(&r, "zidentifier"));
        put(&mut a, "owning_app", text_of(&r, "zowningbundleid"));
        put(&mut a, "active", yes(int_of(&r, "zactive")));
        put(&mut a, "created", created);
        rows.push(a);
    }
    Ok(rows)
}

/// The sandbox and bundle paths of an application (`compatibilityInfo`, an archive).
fn app_paths(value: &[u8]) -> (Option<String>, Option<String>) {
    let Ok(doc) = crate::util::plist_value(value) else {
        return (None, None);
    };
    let Some(ar) = crate::keyed_archive::KeyedArchive::new(&doc) else {
        return (None, None);
    };
    let Some(root) = ar.root() else {
        return (None, None);
    };
    (
        ar.string(ar.field(root, "bundlePath")),
        ar.string(ar.field(root, "sandboxPath")),
    )
}

/// `FrontBoard/applicationState.db`: an application the home screen has a state
/// for: its bundle identifier, where its bundle and its data lie, and what the
/// system kept of it (scenes, snapshots, icon layouts). A removed application
/// can still be listed.
pub(crate) fn applications(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let apps = table_rows(&db, "application_identifier_tab", Some("id"));
    let keys: HashMap<i64, String> = table_rows(&db, "key_tab", Some("id"))
        .iter()
        .filter_map(|r| Some((int_of(r, "id")?, text_of(r, "key")?)))
        .collect();
    // What the system keeps of each application, by application.
    let mut kept: HashMap<i64, Vec<String>> = HashMap::new();
    let mut paths: HashMap<i64, (Option<String>, Option<String>)> = HashMap::new();
    for r in table_rows(&db, "kvs", Some("id")) {
        let (Some(app), Some(key)) = (
            int_of(&r, "application_identifier"),
            int_of(&r, "key").and_then(|k| keys.get(&k)),
        ) else {
            continue;
        };
        if key == "compatibilityInfo" {
            if let Some(Value::Blob(b)) = r.get("value") {
                paths.insert(app, app_paths(b));
            }
        } else if !key.starts_with("icon-config:") {
            kept.entry(app).or_default().push(key.clone());
        }
    }
    let mut rows = Vec::new();
    for r in apps {
        let (Some(id), Some(bundle)) = (int_of(&r, "id"), text_of(&r, "application_identifier"))
        else {
            continue;
        };
        let (bundle_path, sandbox) = paths.remove(&id).unwrap_or_default();
        let mut a = row("ios.applications");
        a.title = Some(bundle.clone());
        put(&mut a, "bundle_id", Some(bundle));
        put(&mut a, "bundle_path", bundle_path);
        put(&mut a, "sandbox_path", sandbox);
        let mut list = kept.remove(&id).unwrap_or_default();
        list.sort();
        put(&mut a, "state", (!list.is_empty()).then(|| list.join(", ")));
        rows.push(a);
    }
    Ok(rows)
}

/// Which sort of container a path of an iPhone's system is (`Containers/<Bundle|Data|Shared>/<class>/<uuid>`),
/// and the container's folder (its name is the container's own identifier).
fn container_of(path: &str) -> Option<(&'static str, String, String)> {
    let lower = path.to_lowercase().replace('\\', "/");
    let at = lower.find("/containers/")?;
    let rest = &lower[at + "/containers/".len()..];
    let kind = match rest.split('/').take(2).collect::<Vec<_>>().as_slice() {
        ["bundle", "application"] => "bundle",
        ["data", "application"] => "data",
        ["bundle", "pluginkitplugin"] => "extension bundle",
        ["data", "pluginkitplugin"] => "extension data",
        ["shared", "appgroup"] => "group",
        _ => return None,
    };
    let after = &path[at + "/containers/".len()..];
    let mut parts = after.split(['/', '\\']);
    parts.next()?;
    parts.next()?;
    let id = parts.next()?.to_string();
    let folder = &path[..at
        + "/containers/".len()
        + after
            .match_indices(['/', '\\'])
            .nth(2)
            .map_or(after.len(), |(i, _)| i)];
    Some((kind, id, folder.to_string()))
}

/// A date an App Store file gives (a property list date, or `2023-12-24T14:48:12Z`).
fn store_date(v: Option<&Plist>) -> Option<String> {
    match v? {
        Plist::String(s) => {
            let t = s.trim().trim_end_matches('Z').replace('T', " ");
            (t.len() >= 19 && t.as_bytes().get(4) == Some(&b'-')).then(|| t[..19].to_string())
        }
        other => plist_date(Some(other)),
    }
}

/// The fields an App Store `iTunesMetadata` dictionary gives (a bundle's `iTunesMetadata.plist`, or
/// the copy an iTunes backup's `Info.plist` keeps): name, version, store id, **who bought it and when**.
fn store_fields(a: &mut NewArtifact, d: &plist::Dictionary) {
    let text = |k: &str| show(d.get(k)).filter(|s| !s.trim().is_empty());
    let info = d
        .get("com.apple.iTunesStore.downloadInfo")
        .and_then(Plist::as_dictionary);
    let account = info
        .and_then(|i| i.get("accountInfo")?.as_dictionary())
        .and_then(|i| show(i.get("AppleID")))
        .or_else(|| text("appleId"));
    let purchased = info
        .and_then(|i| store_date(i.get("purchaseDate")))
        .or_else(|| store_date(d.get("purchaseDate")));
    let bundle = text("softwareVersionBundleId");
    let name = text("itemName").or_else(|| text("bundleDisplayName"));
    a.title = name.clone().or_else(|| bundle.clone());
    a.occurred = purchased.clone();
    put(a, "bundle_id", bundle);
    put(a, "name", name);
    put(a, "app_version", text("bundleShortVersionString"));
    put(a, "build", text("bundleVersion"));
    put(a, "vendor", text("artistName"));
    put(a, "genre", text("genre"));
    put(a, "store_id", text("itemId"));
    put(a, "apple_id", account);
    put(a, "purchase_date", purchased);
    put(a, "release_date", store_date(d.get("releaseDate")));
}

/// The applications a backup's `Info.plist` lists: `Installed Applications` (bundle identifiers) and, in
/// the backups iTunes makes, `Applications` (bundle identifier -> `iTunesMetadata`, a property list in
/// a data value: the App Store's own record).
fn backup_info_apps(d: &plist::Dictionary) -> Vec<NewArtifact> {
    let mut ids: Vec<String> = d
        .get("Installed Applications")
        .and_then(Plist::as_array)
        .map(|l| l.iter().filter_map(|i| show(Some(i))).collect())
        .unwrap_or_default();
    let apps = d.get("Applications").and_then(Plist::as_dictionary);
    if let Some(apps) = apps {
        for k in apps.keys() {
            if !ids.contains(k) {
                ids.push(k.clone());
            }
        }
    }
    ids.sort();
    ids.into_iter()
        .map(|id| {
            let mut a = row("ios.installed_apps");
            a.title = Some(id.clone());
            let record = apps
                .and_then(|apps| apps.get(&id)?.as_dictionary())
                .and_then(|app| match app.get("iTunesMetadata") {
                    Some(Plist::Data(b)) => crate::util::plist_value(b.as_slice()).ok(),
                    Some(Plist::Dictionary(m)) => Some(Plist::Dictionary(m.clone())),
                    _ => None,
                })
                .and_then(|p| p.into_dictionary());
            if let Some(m) = &record {
                store_fields(&mut a, m);
            }
            put(&mut a, "source", Some("Backup Info.plist".into()));
            put(&mut a, "bundle_id", Some(id));
            a
        })
        .collect()
}

/// The applications a backup's `Manifest.plist` lists (`Applications`: bundle identifier -> version,
/// the bundle's folder on the phone and its container class): in the clear even in an encrypted backup.
fn backup_manifest_apps(d: &plist::Dictionary) -> Vec<NewArtifact> {
    let Some(apps) = d.get("Applications").and_then(Plist::as_dictionary) else {
        return Vec::new();
    };
    let mut rows: Vec<NewArtifact> = apps
        .iter()
        .map(|(id, v)| {
            let app = v.as_dictionary();
            let text = |k: &str| {
                app.and_then(|a| show(a.get(k)))
                    .filter(|s| !s.trim().is_empty())
            };
            let mut a = row("ios.installed_apps");
            a.title = Some(id.clone());
            put(&mut a, "source", Some("Backup Manifest.plist".into()));
            put(
                &mut a,
                "bundle_id",
                text("CFBundleIdentifier").or_else(|| Some(id.clone())),
            );
            put(&mut a, "app_version", text("CFBundleShortVersionString"));
            put(&mut a, "build", text("CFBundleVersion"));
            put(&mut a, "container_path", text("Path"));
            put(&mut a, "container_kind", Some("bundle".into()));
            a
        })
        .collect();
    rows.sort_by(|x, y| x.title.cmp(&y.title));
    rows
}

/// What an iPhone's system says of the applications installed on it, from three files, each one row:
/// the App Store's `iTunesMetadata.plist` of a bundle (name, version, the store's id, **who bought it
/// and when**), the container manager's `.com.apple.mobile_container_manager.metadata.plist` of every
/// container (which application, or which group, **a container's unique folder name belongs to**) and the
/// bundle's own `Info.plist`. The rows say which file they come from.
pub(crate) fn installed_apps(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let doc = parse_plist(input).ok_or("not a property list")?;
    let d = doc.as_dictionary().ok_or("not a dictionary")?;
    let lower = input.path.to_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or("");
    let container = container_of(input.path);
    let mut a = row("ios.installed_apps");
    if let Some((kind, id, folder)) = &container {
        put(&mut a, "container_kind", Some((*kind).to_string()));
        put(&mut a, "container_id", Some(id.clone()));
        put(&mut a, "container_path", Some(folder.clone()));
    }
    let text = |k: &str| show(d.get(k)).filter(|s| !s.trim().is_empty());
    if name == "itunesmetadata.plist" {
        store_fields(&mut a, d);
        put(&mut a, "source", Some("App Store".into()));
    } else if name == ".com.apple.mobile_container_manager.metadata.plist" {
        let id = text("MCMMetadataIdentifier");
        a.title = id.clone();
        put(&mut a, "source", Some("Container".into()));
        put(&mut a, "bundle_id", id);
    } else if lower.ends_with("/_backup/info.plist") {
        return Ok(backup_info_apps(d));
    } else if lower.ends_with("/_backup/manifest.plist") {
        return Ok(backup_manifest_apps(d));
    } else {
        // The bundle's `Info.plist`.
        let bundle = text("CFBundleIdentifier");
        let shown = text("CFBundleDisplayName").or_else(|| text("CFBundleName"));
        a.title = shown.clone().or_else(|| bundle.clone());
        put(&mut a, "source", Some("Info.plist".into()));
        put(&mut a, "bundle_id", bundle);
        put(&mut a, "name", shown);
        put(&mut a, "app_version", text("CFBundleShortVersionString"));
        put(&mut a, "build", text("CFBundleVersion"));
        put(&mut a, "min_os", text("MinimumOSVersion"));
    }
    Ok(vec![a])
}

/// `Databases/DataUsage.sqlite`: each process that used the network, when it was
/// first and last seen, and the cellular data it moved (`ZLIVEUSAGE`: Wi-Fi is not
/// counted in this schema).
pub(crate) fn data_usage(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    // Cellular bytes by process.
    let mut moved: HashMap<i64, (f64, f64)> = HashMap::new();
    for r in table_rows(&db, "ZLIVEUSAGE", Some("z_pk")) {
        if let Some(p) = int_of(&r, "zhasprocess") {
            let e = moved.entry(p).or_default();
            e.0 += real_of(&r, "zwwanin").unwrap_or(0.0);
            e.1 += real_of(&r, "zwwanout").unwrap_or(0.0);
        }
    }
    let mut rows = Vec::new();
    for r in table_rows(&db, "ZPROCESS", Some("z_pk")) {
        let first = when(real_of(&r, "zfirsttimestamp"));
        let last = when(real_of(&r, "ztimestamp"));
        let bundle = text_of(&r, "zbundlename");
        let process = text_of(&r, "zprocname");
        let (wwan_in, wwan_out) = int_of(&r, "z_pk")
            .and_then(|p| moved.get(&p))
            .copied()
            .unwrap_or_default();
        let mut a = row("ios.data_usage");
        a.occurred = last.clone();
        a.title = bundle.clone().or_else(|| process.clone());
        put(&mut a, "bundle", bundle);
        put(&mut a, "process", process);
        put(&mut a, "first_seen", first);
        put(&mut a, "last_seen", last);
        put_number(&mut a, "cellular_in", Some(wwan_in as i64));
        put_number(&mut a, "cellular_out", Some(wwan_out as i64));
        rows.push(a);
    }
    Ok(rows)
}

/// `CoreDuet/People/interactionC.db`: the interactions the phone recorded (a
/// message, a call, a mail, a share) with the application, the direction, who sent
/// it and who received it, and the people with their counts and first and last dates.
pub(crate) fn interactions(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let contacts = table_rows(&db, "ZCONTACTS", Some("z_pk"));
    let name_of: HashMap<i64, String> = contacts
        .iter()
        .filter_map(|r| {
            Some((
                int_of(r, "z_pk")?,
                text_of(r, "zdisplayname").or_else(|| text_of(r, "zidentifier"))?,
            ))
        })
        .collect();
    // Recipients by interaction (the join table's two columns are named by entity).
    let mut recipients: HashMap<i64, Vec<String>> = HashMap::new();
    for r in table_rows(&db, "Z_2INTERACTIONRECIPIENT", None) {
        if let (Some(i), Some(c)) = (
            int_of(&r, "z_3interactionrecipient"),
            int_of(&r, "z_2recipients"),
        ) {
            if let Some(n) = name_of.get(&c) {
                recipients.entry(i).or_default().push(n.clone());
            }
        }
    }
    let mut rows = Vec::new();
    for r in table_rows(&db, "ZINTERACTIONS", Some("z_pk")) {
        let start = when(real_of(&r, "zstartdate"));
        let mut a = row("ios.interactions");
        a.occurred = start.clone();
        let bundle = text_of(&r, "zbundleid");
        a.title = bundle.clone();
        put(&mut a, "start", start);
        put(&mut a, "end", when(real_of(&r, "zenddate")));
        put(&mut a, "application", bundle);
        put(
            &mut a,
            "direction",
            int_of(&r, "zdirection").map(|d| if d == 1 { "outgoing" } else { "incoming" }.into()),
        );
        put_number(&mut a, "mechanism", int_of(&r, "zmechanism"));
        put(&mut a, "account", text_of(&r, "zaccount"));
        put(&mut a, "group", text_of(&r, "zgroupname"));
        put(
            &mut a,
            "sender",
            int_of(&r, "zsender").and_then(|s| name_of.get(&s).cloned()),
        );
        put(
            &mut a,
            "recipients",
            int_of(&r, "z_pk")
                .and_then(|i| recipients.get(&i))
                .map(|l| l.join(", ")),
        );
        put(&mut a, "content", text_of(&r, "zcontenturl"));
        rows.push(a);
    }
    Ok(rows)
}

/// The people of `interactionC.db`: how often, and when first and last.
pub(crate) fn interaction_contacts(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let db = open_db(input)?;
    let mut rows = Vec::new();
    for r in table_rows(&db, "ZCONTACTS", Some("z_pk")) {
        let last = [
            "zlastincomingsenderdate",
            "zlastincomingrecipientdate",
            "zlastoutgoingrecipientdate",
        ]
        .iter()
        .filter_map(|c| when(real_of(&r, c)))
        .max();
        let first = [
            "zfirstincomingsenderdate",
            "zfirstincomingrecipientdate",
            "zfirstoutgoingrecipientdate",
        ]
        .iter()
        .filter_map(|c| when(real_of(&r, c)))
        .min();
        let name = text_of(&r, "zdisplayname");
        let identifier = text_of(&r, "zidentifier");
        let mut a = row("ios.interaction_contacts");
        a.occurred = last.clone();
        a.title = name.clone().or_else(|| identifier.clone());
        put(&mut a, "name", name);
        put(&mut a, "identifier", identifier);
        put_number(&mut a, "incoming", int_of(&r, "zincomingsendercount"));
        put_number(&mut a, "outgoing", int_of(&r, "zoutgoingrecipientcount"));
        put(&mut a, "first_interaction", first);
        put(&mut a, "last_interaction", last);
        rows.push(a);
    }
    Ok(rows)
}

/// `20211121160636.092074Z` (a keychain item's time) as `YYYY-MM-DD HH:MM:SS`.
fn keychain_time(s: &str) -> Option<String> {
    let digits = s.get(..14)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!(
        "{}-{}-{} {}:{}:{}",
        &digits[..4],
        &digits[4..6],
        &digits[6..8],
        &digits[8..10],
        &digits[10..12],
        &digits[12..14]
    ))
}

/// Characters kept of a secret that is not text, and of an item's other attributes.
const MAX_HELD: usize = 512 << 10;

fn held(text: String) -> String {
    super::super::held(&text, MAX_HELD)
}

/// What a key of the keychain is: `private key, EC, 256 bits, Secure Enclave`
/// (`kSecAttrKeyClass`, `kSecAttrKeyType`, `kSecAttrTokenID`).
fn key_description(item: &serde_json::Value) -> String {
    let number = |k: &str| {
        let v = &item[k];
        v.as_i64().or_else(|| v.as_str()?.parse().ok())
    };
    let class = match number("kcls") {
        Some(0) => "public key",
        Some(1) => "private key",
        Some(2) => "symmetric key",
        _ => "key",
    };
    let algorithm = number("type").filter(|t| *t != 0).map(|t| match t {
        42 => "RSA".to_string(),
        73 | 0x8000_001E => "EC".to_string(),
        105 => "Ed25519".to_string(),
        106 => "X25519".to_string(),
        0x8000_0001 => "AES".to_string(),
        other => format!("type {other}"),
    });
    let bits = number("bsiz")
        .filter(|b| *b > 0)
        .map(|b| format!("{b} bits"));
    let token = item["tkid"].as_str().filter(|t| !t.is_empty()).map(|t| {
        match t.starts_with("com.apple.setoken") {
            // Its private part never left the phone's processor.
            true => "Secure Enclave".to_string(),
            false => t.to_string(),
        }
    });
    [Some(class.to_string()), algorithm, bits, token]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ")
}

/// The attributes of an item that no column has, a line each, under the name the keychain gives them
/// (`gena`, `atag`, `sdmn`, `UUID`...); what is empty or zero left out.
fn other_attributes(item: &serde_json::Value) -> Option<String> {
    use serde_json::Value as Json;
    const SHOWN: [&str; 17] = [
        "table",
        "class",
        "v_Data",
        "v_Data_b64",
        "acct",
        "labl",
        "svce",
        "srvr",
        "ptcl",
        "port",
        "path",
        "agrp",
        "desc",
        "icmt",
        "pdmn",
        "cdat",
        "mdat",
    ];
    let lines: Vec<String> = item
        .as_object()?
        .iter()
        .filter(|(k, _)| !SHOWN.contains(&k.as_str()))
        .filter_map(|(k, v)| match v {
            Json::String(s) if !s.is_empty() => Some(format!("{k}: {s}")),
            Json::Number(n) if n.as_i64() != Some(0) => Some(format!("{k}: {n}")),
            Json::Bool(true) => Some(format!("{k}: 1")),
            _ => None,
        })
        .collect();
    (!lines.is_empty()).then(|| held(lines.join("\n")))
}

/// The keychain of an encrypted backup, opened with its class keys and written out by
/// the volume (`/_Backup/keychain-backup (decrypted).json`, `filesystem::ios_backup`), or
/// an extraction's (Cellebrite's `extra/KeychainDump/backup_keychain_v2.plist`, GrayKey's
/// `<udid>_keychain.plist`):
/// generic passwords (`genp`), internet passwords (`inet`), certificates and cryptographic
/// keys, with the secret in the clear: `secret` when it is text, else what the bytes hold
/// in `secret_data` (a property list as JSON, or hexadecimal). A certificate says who it is
/// for, with its RSA private key when one of the keychain's keys pairs with it
/// (`certificate_der`, `private_key_der`, base64: what the treatment adds to the case's
/// certificates). The items that stay closed are counted: those of a backup bound to the phone (classes 9 to 11)
/// apart from those that did not open.
pub(crate) fn keychain(input: &Input) -> Result<Vec<NewArtifact>, String> {
    use serde_json::Value as Json;
    let len = input.source.len().min(256 << 20);
    let mut bytes = input.source.read_range(0..len).map_err(|e| e.to_string())?;
    // An extraction's keychain (Cellebrite's, left undecrypted by the tool; GrayKey's, decrypted): in
    // the same shape.
    let backup = bytes.first() == Some(&b'{');
    if !backup {
        bytes = crate::messenger::ios_keychain::extraction_json(&bytes)
            .ok_or("not a keychain this application reads")?;
    }
    let doc: Json = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let text = |item: &Json, k: &str| -> Option<String> {
        match item.get(k)? {
            Json::String(s) if !s.is_empty() => Some(s.clone()),
            Json::Number(n) => Some(n.to_string()),
            _ => None,
        }
    };
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let data = |item: &Json| -> Option<Vec<u8>> { b64.decode(item["v_Data_b64"].as_str()?).ok() };
    // The RSA private keys, to pair with their certificates by modulus.
    let items = || {
        first(
            doc["items"].as_array().into_iter().flatten(),
            MAX_ROWS,
            "items",
        )
    };
    let private_keys: Vec<(crate::crypto::x509::RsaPrivateKey, Vec<u8>)> = items()
        .filter(|i| i["table"] == "keys")
        .filter_map(|i| {
            let der = data(i)?;
            Some((crate::crypto::x509::rsa_private_key(&der)?, der))
        })
        .collect();
    let mut rows = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let (mut bound, mut closed) = (0u64, 0u64);
    for (n, item) in items().enumerate() {
        let table = item["table"].as_str().unwrap_or("");
        let kind = match table {
            "genp" => "Generic password",
            "inet" => "Internet password",
            "cert" => "Certificate",
            "keys" => "Cryptographic key",
            _ => continue,
        };
        let modified = text(item, "mdat").and_then(|d| keychain_time(&d));
        let account = text(item, "acct");
        let label = text(item, "labl");
        let mut a = row("ios.keychain");
        a.occurred = modified.clone();
        a.title = label
            .clone()
            .or_else(|| account.clone())
            .or_else(|| text(item, "svce"))
            .or_else(|| text(item, "srvr"))
            .or_else(|| text(item, "atag"));
        put(&mut a, "kind", Some(kind.into()));
        put(&mut a, "label", label);
        put(&mut a, "account", account);
        put(&mut a, "service", text(item, "svce"));
        put(&mut a, "server", text(item, "srvr"));
        put(&mut a, "protocol", text(item, "ptcl").filter(|p| p != "0"));
        put_number(&mut a, "port", item["port"].as_i64().filter(|p| *p > 0));
        put(&mut a, "path", text(item, "path"));
        put(&mut a, "access_group", text(item, "agrp"));
        let description =
            text(item, "desc").or_else(|| (table == "keys").then(|| key_description(item)));
        a.title = a.title.or_else(|| description.clone());
        put(&mut a, "description", description);
        put(&mut a, "comment", text(item, "icmt"));
        put(&mut a, "attributes", other_attributes(item));
        put(
            &mut a,
            "protection",
            text(item, "pdmn").map(|p| {
                match p.trim_end_matches('u') {
                    "ak" => "when unlocked",
                    "ck" => "after first unlock",
                    "dk" => "always",
                    other => other,
                }
                .to_string()
            }),
        );
        let sync = item["sync"].as_bool().map(i64::from);
        put(&mut a, "synchronized", yes(sync.or(item["sync"].as_i64())));
        put(
            &mut a,
            "created",
            text(item, "cdat").and_then(|d| keychain_time(&d)),
        );
        put(&mut a, "modified", modified);
        let certificate = (table == "cert")
            .then(|| data(item))
            .flatten()
            .and_then(|der| Some((crate::crypto::x509::certificate(&der)?, der)));
        if let Some((c, der)) = certificate {
            let key = c.rsa_modulus.as_ref().and_then(|m| {
                private_keys
                    .iter()
                    .find(|(k, _)| k.n == *m)
                    .map(|(_, der)| der)
            });
            a.title = a.title.or_else(|| Some(c.subject.clone()));
            put(&mut a, "subject", Some(c.subject));
            put(&mut a, "issuer", Some(c.issuer));
            put(&mut a, "serial", Some(c.serial));
            put(&mut a, "not_before", c.not_before);
            put(&mut a, "not_after", c.not_after);
            put(&mut a, "thumbprint", Some(c.thumbprint));
            put(
                &mut a,
                "private_key",
                Some(match key {
                    Some(_) => format!("RSA {} bits", c.rsa_modulus.map_or(0, |m| m.len() * 8)),
                    None => "(absent)".into(),
                }),
            );
            put(&mut a, "certificate_der", Some(b64.encode(&der)));
            put(&mut a, "private_key_der", key.map(|k| b64.encode(k)));
        } else {
            let mut secret = text(item, "v_Data");
            if table == "keys" {
                // Never a password, whatever its bytes read as.
                put(&mut a, "secret_data", secret.take().map(held));
                // A key's name and date are those of many others.
                a.origin_locator = text(item, "UUID")
                    .or_else(|| Some(format!("{} {}", text(item, "klbl")?, text(item, "kcls")?)));
            }
            if item.get("v_Data").is_some_and(Json::is_null) {
                closed += 1;
                put(&mut a, "secret_data", Some("(not opened)".into()));
            }
            if let Some(bytes) = data(item).filter(|b| !b.is_empty()) {
                use crate::viewer::plist::{inside, Inside};
                let inside = match inside(&bytes) {
                    // Only wrapped: a secret like any other.
                    Some(Inside::Text(s)) if table != "keys" => {
                        secret = Some(s);
                        None
                    }
                    Some(Inside::Text(s) | Inside::Tree(Json::String(s))) => Some(s),
                    Some(Inside::Tree(json)) => Some(json.to_string()),
                    None => Some(crate::crypto::x509::hex(&bytes)),
                };
                put(&mut a, "secret_data", inside.map(held));
            }
            put(&mut a, "secret", secret);
        }
        // Two items of the same name and date (147 of the 883 of a real iPhone): from the second on, a place of
        // its own, or a tag put on one would be on both. The first keeps the identity it always had.
        let mut places = text(item, "UUID").into_iter().chain([format!("item {n}")]);
        while !seen.insert((
            a.title.clone(),
            a.occurred.clone(),
            a.origin_locator.clone(),
        )) {
            let Some(place) = places.next() else { break };
            a.origin_locator = Some(place);
        }
        rows.push(a);
    }
    // What stayed out.
    for (of, n) in doc["closed"].as_object().into_iter().flatten() {
        let class = of.rsplit(':').next().and_then(|c| c.parse::<u8>().ok());
        // An extraction tool has the phone's own keys: there, no class says why.
        let count = match class {
            Some(9..=11) if backup => &mut bound,
            _ => &mut closed,
        };
        *count = count.saturating_add(n.as_u64().unwrap_or(0));
    }
    let said: Vec<String> = [
        (
            bound,
            "bound to the phone (\"this device only\") stay closed",
        ),
        (closed, "did not open"),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, what)| format!("{n} items {what}"))
    .collect();
    if said.is_empty() {
        return Ok(rows);
    }
    let mut a = row("ios.keychain");
    a.title = Some("Summary".into());
    put(&mut a, "kind", Some("Summary".into()));
    put(&mut a, "description", Some(said.join(", ")));
    rows.push(a);
    Ok(rows)
}
