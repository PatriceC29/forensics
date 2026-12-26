//! The iPhones, iPads and iPods that were plugged into the Mac, and what the Mac
//! kept of them: the devices' list of `com.apple.iPod.plist` and the backups of
//! `MobileSync/Backup/<UDID>/` (`Info.plist`, `Manifest.plist`, `Status.plist`).

use super::*;

/// A property list read from a file beside the one being read.
fn sibling_plist(input: &Input, name: &str) -> Option<Plist> {
    let source = (input.sibling)(name)?;
    plist_of(source.as_ref())
}

/// `com.apple.iPod.plist`: each device that was connected, by the identifier
/// iTunes gave it, with the last time it was.
pub(super) fn ios_devices(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    let devices = doc
        .as_dictionary()
        .and_then(|d| d.get("Devices"))
        .and_then(Plist::as_dictionary);
    let devices = devices.into_iter().flatten();
    let devices = devices.filter_map(|(k, v)| Some((k, v.as_dictionary()?)));
    for (id, dev) in first(devices, MAX_ROWS, "devices") {
        let mut a = row("macos.ios_devices");
        let connected = plist_date(dev.get("Connected"));
        a.occurred = connected.clone();
        let product = show(dev.get("Product Type"));
        a.title = product.clone().or_else(|| show(dev.get("Device Class")));
        put(&mut a, "connected", connected);
        put(&mut a, "device_class", show(dev.get("Device Class")));
        put(&mut a, "product_type", product);
        put(&mut a, "serial", show(dev.get("Serial Number")));
        put(&mut a, "imei", show(dev.get("IMEI")));
        put(&mut a, "meid", show(dev.get("MEID")));
        put(&mut a, "firmware", show(dev.get("Firmware Version String")));
        put(&mut a, "build", show(dev.get("Build Version")));
        put(&mut a, "region", show(dev.get("Region Info")));
        put_number(
            &mut a,
            "use_count",
            dev.get("Use Count").and_then(Plist::as_signed_integer),
        );
        put(&mut a, "device_id", Some(id.clone()));
        rows.push(a);
    }
    Ok(rows)
}

/// `Info.plist` of a backup folder (the folder is named after the device's UDID):
/// the device, when it was backed up, the applications installed on it; the
/// encryption and the dates come from `Manifest.plist` and `Status.plist`.
pub(super) fn ios_backup(input: &Input) -> Result<Vec<NewArtifact>, String> {
    let Some(doc) = parse_plist(input) else {
        return Ok(Vec::new());
    };
    let Some(info) = doc.as_dictionary() else {
        return Ok(Vec::new());
    };
    let manifest = sibling_plist(input, "Manifest.plist");
    let manifest = manifest.as_ref().and_then(Plist::as_dictionary);
    let status = sibling_plist(input, "Status.plist");
    let status = status.as_ref().and_then(Plist::as_dictionary);
    let yes_no = |v: Option<&Plist>| {
        v.and_then(Plist::as_boolean)
            .map(|b| if b { "yes" } else { "no" }.to_string())
    };
    let mut a = row("macos.ios_backups");
    let last = plist_date(info.get("Last Backup Date"));
    a.occurred = last.clone();
    a.title = show(info.get("Device Name")).or_else(|| show(info.get("Product Name")));
    put(&mut a, "backup_date", last);
    put(&mut a, "device_name", show(info.get("Device Name")));
    put(&mut a, "product", show(info.get("Product Name")));
    put(&mut a, "product_type", show(info.get("Product Type")));
    put(&mut a, "ios_version", show(info.get("Product Version")));
    put(&mut a, "build", show(info.get("Build Version")));
    put(&mut a, "serial", show(info.get("Serial Number")));
    put(&mut a, "imei", show(info.get("IMEI")));
    put(&mut a, "meid", show(info.get("MEID")));
    put(&mut a, "iccid", show(info.get("ICCID")));
    put(&mut a, "phone_number", show(info.get("Phone Number")));
    put(&mut a, "udid", show(info.get("Unique Identifier")));
    put(&mut a, "itunes_version", show(info.get("iTunes Version")));
    put(
        &mut a,
        "encrypted",
        manifest.and_then(|m| yes_no(m.get("IsEncrypted"))),
    );
    put(
        &mut a,
        "passcode_set",
        manifest.and_then(|m| yes_no(m.get("WasPasscodeSet"))),
    );
    put(
        &mut a,
        "manifest_date",
        manifest.and_then(|m| plist_date(m.get("Date"))),
    );
    put(
        &mut a,
        "status_date",
        status.and_then(|s| plist_date(s.get("Date"))),
    );
    put(
        &mut a,
        "backup_state",
        status.and_then(|s| show(s.get("BackupState"))),
    );
    let apps: Vec<String> = info
        .get("Installed Applications")
        .and_then(Plist::as_array)
        .map(|l| l.iter().filter_map(|i| show(Some(i))).collect())
        .unwrap_or_else(|| {
            info.get("Applications")
                .and_then(Plist::as_dictionary)
                .map(|d| d.keys().cloned().collect())
                .unwrap_or_default()
        });
    put_number(
        &mut a,
        "applications_count",
        Some(apps.len() as i64).filter(|n| *n > 0),
    );
    if !apps.is_empty() {
        a.data.insert("applications".into(), apps.into());
    }
    let folder = input
        .path
        .trim_end_matches(|c| c != '/' && c != '\\')
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .map(String::from);
    put(&mut a, "folder", folder);
    Ok(vec![a])
}
