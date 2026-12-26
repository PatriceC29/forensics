//! `Amcache.hve`: what the application compatibility service recorded about
//! programs, executables, shortcuts, devices and drivers -- with the SHA-1 of
//! each executable -- long after they are gone. Windows 10 1709 and later
//! keep `Root\Inventory*` keys; earlier Windows 10, 8 and 7 keep `Root\File`
//! (one key per volume, values named by number) and `Root\Programs`. A key's
//! last write is when the entry was last updated (for a file, in practice
//! its first execution). Value names: from a real Windows 11 hive;
//! the legacy numbers follow public descriptions and are not
//! verified on a real hive here.

use super::{put, Ctx};
use crate::case::windows_artifacts::NewArtifact;
use crate::filesystem::archive::filetime_utc;
use crate::registry::Key;

/// `11/14/2023 00:00:00` or `11-14-2023` -> `2023-11-14 00:00:00` (the
/// entry's own text is kept when it is not in that shape).
fn us_date(s: &str) -> String {
    let (date, time) = s.split_once(' ').unwrap_or((s, "00:00:00"));
    let parts: Vec<&str> = date.split(['/', '-']).collect();
    match parts[..] {
        [m, d, y] if y.len() == 4 && m.len() <= 2 && d.len() <= 2 => {
            format!("{y}-{:0>2}-{:0>2} {time}", m, d)
        }
        _ => s.to_string(),
    }
}

/// An identifier `0000` + 40 hexadecimal digits: the SHA-1 after the prefix.
fn sha1_of(id: &str) -> Option<String> {
    let h = id.strip_prefix("0000")?;
    (h.len() == 40 && h.chars().all(|c| c.is_ascii_hexdigit())).then(|| h.to_ascii_lowercase())
}

struct Entry<'a> {
    c: &'a Ctx<'a>,
    entry_type: &'static str,
    base: String,
}

impl Entry<'_> {
    fn row(&self, key: &Key) -> NewArtifact {
        let path = format!("{}\\{}", self.base, key.name);
        let mut row = self.c.row("amcache", &path, key);
        put(&mut row, "entry_type", Some(self.entry_type));
        put(&mut row, "key_written", key.last_written.clone());
        row
    }

    fn text(&self, k: &Key, n: &str) -> Option<String> {
        self.c.text(k, n)
    }
}

fn inventory(
    c: &Ctx,
    root: &Key,
    name: &str,
    entry_type: &'static str,
    rows: &mut Vec<NewArtifact>,
) {
    let Some(group) = c.hive.subkey(root, name) else {
        return;
    };
    let e = Entry {
        c,
        entry_type,
        base: format!("Root\\{name}"),
    };
    for k in c.hive.subkeys(&group) {
        let mut row = e.row(&k);
        match entry_type {
            "program" => {
                put(&mut row, "name", e.text(&k, "Name"));
                put(&mut row, "version", e.text(&k, "Version"));
                put(&mut row, "publisher", e.text(&k, "Publisher"));
                put(&mut row, "path", e.text(&k, "RootDirPath"));
                put(
                    &mut row,
                    "install_date",
                    e.text(&k, "InstallDate").map(|d| us_date(&d)),
                );
                put(&mut row, "program_id", e.text(&k, "ProgramId"));
                put(
                    &mut row,
                    "details",
                    e.text(&k, "Source")
                        .map(|s| match e.text(&k, "UninstallString") {
                            Some(u) => format!("source {s}; uninstall: {u}"),
                            None => format!("source {s}"),
                        }),
                );
            }
            "file" => {
                put(&mut row, "name", e.text(&k, "Name"));
                put(&mut row, "path", e.text(&k, "LowerCaseLongPath"));
                put(&mut row, "publisher", e.text(&k, "Publisher"));
                put(&mut row, "version", e.text(&k, "Version"));
                put(&mut row, "product_name", e.text(&k, "ProductName"));
                put(
                    &mut row,
                    "sha1",
                    e.text(&k, "FileId").and_then(|i| sha1_of(&i)),
                );
                put(&mut row, "size", c.number(&k, "Size"));
                put(
                    &mut row,
                    "link_date",
                    e.text(&k, "LinkDate").map(|d| us_date(&d)),
                );
                put(&mut row, "binary_type", e.text(&k, "BinaryType"));
                put(&mut row, "program_id", e.text(&k, "ProgramId"));
            }
            "shortcut" => {
                let lnk = e.text(&k, "ShortcutPath");
                put(
                    &mut row,
                    "name",
                    lnk.as_deref()
                        .and_then(|p| p.rsplit(['\\', '/']).next())
                        .map(|n| n.trim_end_matches(".lnk").to_string()),
                );
                put(&mut row, "path", e.text(&k, "ShortcutTargetPath"));
                put(&mut row, "details", lnk.map(|p| format!("shortcut {p}")));
                put(&mut row, "program_id", e.text(&k, "ShortcutProgramId"));
            }
            "device container" => {
                put(
                    &mut row,
                    "name",
                    e.text(&k, "FriendlyName")
                        .or_else(|| e.text(&k, "ModelName")),
                );
                put(&mut row, "publisher", e.text(&k, "Manufacturer"));
                put(
                    &mut row,
                    "details",
                    Some(format!(
                        "categories {}; connected {}; active {}",
                        e.text(&k, "Categories").unwrap_or_default(),
                        e.text(&k, "IsConnected").unwrap_or_default(),
                        e.text(&k, "IsActive").unwrap_or_default()
                    )),
                );
            }
            "device" => {
                put(
                    &mut row,
                    "name",
                    e.text(&k, "Model").or_else(|| e.text(&k, "Description")),
                );
                put(
                    &mut row,
                    "publisher",
                    e.text(&k, "Manufacturer")
                        .or_else(|| e.text(&k, "Provider")),
                );
                put(&mut row, "version", e.text(&k, "DriverVerVersion"));
                put(&mut row, "path", e.text(&k, "Inf"));
                put(
                    &mut row,
                    "install_date",
                    e.text(&k, "FirstInstallDate")
                        .or_else(|| e.text(&k, "InstallDate"))
                        .map(|d| us_date(&d)),
                );
                put(
                    &mut row,
                    "details",
                    Some(format!(
                        "class {}; service {}; hardware id {}",
                        e.text(&k, "Class").unwrap_or_default(),
                        e.text(&k, "Service").unwrap_or_default(),
                        e.text(&k, "HWID").unwrap_or_default()
                    )),
                );
            }
            "driver" => {
                put(&mut row, "name", e.text(&k, "DriverName"));
                put(&mut row, "publisher", e.text(&k, "DriverCompany"));
                put(&mut row, "version", e.text(&k, "DriverVersion"));
                put(&mut row, "product_name", e.text(&k, "Product"));
                put(
                    &mut row,
                    "sha1",
                    e.text(&k, "DriverId").and_then(|i| sha1_of(&i)),
                );
                put(
                    &mut row,
                    "details",
                    Some(format!(
                        "signed {}; in box {}; kernel mode {}",
                        e.text(&k, "DriverSigned").unwrap_or_default(),
                        e.text(&k, "DriverInBox").unwrap_or_default(),
                        e.text(&k, "DriverIsKernelMode").unwrap_or_default()
                    )),
                );
            }
            _ => {}
        }
        row.title = row
            .data
            .get("name")
            .or_else(|| row.data.get("path"))
            .and_then(|v| v.as_str())
            .map(String::from);
        rows.push(row);
    }
}

/// The pre-1709 `Root\File\{volume}\{file reference}`: values named by
/// number (path `15`, SHA-1 `101`, size `6`, product `0`, company `1`,
/// version `5`, description `c`, file times `11` and `12`, link time `f`).
fn legacy_files(c: &Ctx, root: &Key, rows: &mut Vec<NewArtifact>) {
    let Some(files) = c.hive.subkey(root, "File") else {
        return;
    };
    let e = Entry {
        c,
        entry_type: "file",
        base: "Root\\File".into(),
    };
    for volume in c.hive.subkeys(&files) {
        for k in c.hive.subkeys(&volume) {
            let Some(path) = e.text(&k, "15") else {
                continue;
            };
            let mut row = e.row(&k);
            row.origin_locator = Some(format!(
                "{}\\Root\\File\\{}\\{}",
                c.name, volume.name, k.name
            ));
            let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
            let modified = c
                .hive
                .value(&k, "11")
                .and_then(|v| v.as_u64())
                .and_then(filetime_utc);
            row.title = Some(name.clone());
            row.occurred = modified.clone().or(row.occurred);
            put(&mut row, "name", Some(name));
            put(&mut row, "path", Some(path));
            put(&mut row, "publisher", e.text(&k, "1"));
            put(&mut row, "version", e.text(&k, "5"));
            put(&mut row, "product_name", e.text(&k, "0"));
            put(
                &mut row,
                "sha1",
                e.text(&k, "101").and_then(|i| sha1_of(&i)),
            );
            put(&mut row, "size", c.number(&k, "6"));
            put(
                &mut row,
                "link_date",
                c.number(&k, "f").and_then(|t| crate::dates::text(t as i64)),
            );
            put(&mut row, "program_id", e.text(&k, "100"));
            put(
                &mut row,
                "details",
                modified.map(|m| format!("file modified {m}")),
            );
            rows.push(row);
        }
    }
}

/// The pre-1709 `Root\Programs\<ProgramId>`: name `0`, version `1`,
/// publisher `2`, install time `6` (Unix), source `7`, uninstall key `10`.
fn legacy_programs(c: &Ctx, root: &Key, rows: &mut Vec<NewArtifact>) {
    let Some(programs) = c.hive.subkey(root, "Programs") else {
        return;
    };
    let e = Entry {
        c,
        entry_type: "program",
        base: "Root\\Programs".into(),
    };
    for k in c.hive.subkeys(&programs) {
        let Some(name) = e.text(&k, "0") else {
            continue;
        };
        let mut row = e.row(&k);
        row.title = Some(name.clone());
        put(&mut row, "name", Some(name));
        put(&mut row, "version", e.text(&k, "1"));
        put(&mut row, "publisher", e.text(&k, "2"));
        put(
            &mut row,
            "install_date",
            c.number(&k, "6").and_then(|t| crate::dates::text(t as i64)),
        );
        put(&mut row, "program_id", Some(k.name.clone()));
        put(
            &mut row,
            "details",
            e.text(&k, "7").map(|s| format!("source {s}")),
        );
        rows.push(row);
    }
}

pub(super) fn entries(c: &Ctx) -> Vec<NewArtifact> {
    let Some(root) = c.hive.key("Root") else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for (name, kind) in [
        ("InventoryApplication", "program"),
        ("InventoryApplicationFile", "file"),
        ("InventoryApplicationShortcut", "shortcut"),
        ("InventoryDeviceContainer", "device container"),
        ("InventoryDevicePnp", "device"),
        ("InventoryDriverBinary", "driver"),
    ] {
        inventory(c, &root, name, kind, &mut rows);
    }
    legacy_files(c, &root, &mut rows);
    legacy_programs(c, &root, &mut rows);
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_hashes_are_normalised() {
        assert_eq!(us_date("11/14/2023 10:11:12"), "2023-11-14 10:11:12");
        assert_eq!(us_date("11-14-2023"), "2023-11-14 00:00:00");
        assert_eq!(us_date("not a date"), "not a date");
        let id = format!("0000{}", "AB".repeat(20));
        assert_eq!(sha1_of(&id).as_deref(), Some("ab".repeat(20).as_str()));
        assert_eq!(sha1_of("0000abc"), None);
        assert_eq!(sha1_of(&"a".repeat(44)), None);
    }
}
