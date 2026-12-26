//! Artefacts made of shell items (`artifacts::shellitem`): the files and
//! folders the common dialogs opened or saved (`OpenSavePidlMRU`), the
//! folder each application last used (`LastVisitedPidlMRU`) and the
//! shellbags -- the folders a user browsed (`BagMRU`), which Explorer keeps
//! after the folders are gone, on removable media and network shares too.

use super::{put, Ctx};
use crate::artifacts::shellitem::{parse_list, path_of, ShellItem};
use crate::case::windows_artifacts::NewArtifact;
use crate::registry::Key;

const COMDLG: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32";
/// Depth of the `BagMRU` tree walked (a crafted hive must not run away).
const MAX_BAG_DEPTH: usize = 64;
/// Bag items read at most per hive.
const MAX_BAGS: usize = 200_000;

/// The numbered values of an MRU key in the order `MRUListEx` gives
/// (`u32` entries ending with `0xFFFFFFFF`); values missing from the list
/// follow in numeric order.
fn mru_order(c: &Ctx, key: &Key) -> Vec<u32> {
    let mut order: Vec<u32> = c
        .hive
        .value(key, "MRUListEx")
        .map(|v| {
            v.data
                .chunks_exact(4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                .take_while(|&n| n != 0xFFFF_FFFF)
                .collect()
        })
        .unwrap_or_default();
    let mut rest: Vec<u32> = c
        .hive
        .values(key)
        .iter()
        .filter_map(|v| v.name.parse::<u32>().ok())
        .filter(|n| !order.contains(n))
        .collect();
    rest.sort_unstable();
    order.extend(rest);
    order
}

/// Where a UTF-16 string ends in `data` (past its NUL), or 0.
fn after_string(data: &[u8]) -> usize {
    data.chunks_exact(2)
        .position(|c| c == [0, 0])
        .map_or(0, |i| (i + 1) * 2)
}

fn utf16_prefix(data: &[u8]) -> String {
    let end = after_string(data).saturating_sub(2);
    String::from_utf16_lossy(
        &data[..end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    )
}

fn last(items: &[ShellItem]) -> Option<&ShellItem> {
    items.last()
}

/// Files opened or saved through the common dialogs, per extension.
pub(super) fn opened_saved(c: &Ctx) -> Vec<NewArtifact> {
    let base = format!("{COMDLG}\\OpenSavePidlMRU");
    let Some(root) = c.hive.key(&base) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for ext in c.hive.subkeys(&root) {
        let path = format!("{base}\\{}", ext.name);
        for (pos, n) in mru_order(c, &ext).into_iter().enumerate() {
            let Some(v) = c.hive.value(&ext, &n.to_string()) else {
                continue;
            };
            let items = parse_list(&v.data);
            let Some(file) = last(&items) else { continue };
            let full = path_of(&items);
            let full = if full.is_empty() {
                file.name.clone()
            } else {
                full
            };
            let mut row = c.row("mru.opened_saved", &path, &ext);
            if pos > 0 {
                row.occurred = None;
            }
            row.title = Some(full.clone());
            put(&mut row, "path", Some(full));
            put(&mut row, "name", Some(file.name.clone()));
            put(&mut row, "extension", Some(ext.name.clone()));
            put(&mut row, "position", Some(pos as u64 + 1));
            put(&mut row, "modified", file.modified.clone());
            rows.push(row);
        }
    }
    rows
}

/// The folder each application last used in an Open/Save dialog.
pub(super) fn folder_access(c: &Ctx) -> Vec<NewArtifact> {
    let path = format!("{COMDLG}\\LastVisitedPidlMRU");
    let Some(key) = c.hive.key(&path) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for (pos, n) in mru_order(c, &key).into_iter().enumerate() {
        let Some(v) = c.hive.value(&key, &n.to_string()) else {
            continue;
        };
        let app = utf16_prefix(&v.data);
        let items = parse_list(v.data.get(after_string(&v.data)..).unwrap_or(&[]));
        if items.is_empty() {
            continue;
        }
        // "This PC" or the desktop alone is an empty path: it keeps its name.
        let folder = match path_of(&items) {
            p if p.is_empty() => items.last().map(|i| i.name.clone()).unwrap_or_default(),
            p => p,
        };
        let mut row = c.row("mru.folder_access", &path, &key);
        if pos > 0 {
            row.occurred = None;
        }
        row.title = Some(folder.clone());
        put(&mut row, "application", Some(app));
        put(&mut row, "folder", Some(folder));
        put(&mut row, "position", Some(pos as u64 + 1));
        rows.push(row);
    }
    rows
}

/// Shellbags: every item of the `BagMRU` trees (numbered values hold the
/// item, the subkey of the same number the folder's own items).
pub(super) fn shellbags(c: &Ctx) -> Vec<NewArtifact> {
    let mut rows = Vec::new();
    for base in [
        "Software\\Microsoft\\Windows\\Shell\\BagMRU",
        "Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU",
        "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
        "Local Settings\\Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU",
    ] {
        if let Some(root) = c.hive.key(base) {
            walk_bags(c, &root, base, &[], 0, &mut rows);
        }
    }
    rows
}

fn walk_bags(
    c: &Ctx,
    node: &Key,
    key_path: &str,
    parents: &[ShellItem],
    depth: usize,
    rows: &mut Vec<NewArtifact>,
) {
    if depth >= MAX_BAG_DEPTH || rows.len() >= MAX_BAGS {
        return;
    }
    for (pos, n) in mru_order(c, node).into_iter().enumerate() {
        let Some(v) = c.hive.value(node, &n.to_string()) else {
            continue;
        };
        let items = parse_list(&v.data);
        let Some(item) = last(&items).cloned() else {
            continue;
        };
        let mut chain = parents.to_vec();
        chain.extend(items);
        let child = c.hive.subkey(node, &n.to_string());
        let child_path = format!("{key_path}\\{n}");
        let mut row = c.row("shellbags", &child_path, child.as_ref().unwrap_or(node));
        let full = path_of(&chain);
        let full = if full.is_empty() {
            item.name.clone()
        } else {
            full
        };
        row.title = Some(full.clone());
        put(&mut row, "path", Some(full));
        put(&mut row, "item_name", Some(item.name.clone()));
        put(&mut row, "item_type", Some(item.kind));
        put(&mut row, "created", item.created.clone());
        put(&mut row, "modified", item.modified.clone());
        put(&mut row, "accessed", item.accessed.clone());
        let written = row.occurred.clone();
        put(&mut row, "last_written", written);
        put(&mut row, "position", Some(pos as u64 + 1));
        put(
            &mut row,
            "bag_key",
            Some(format!("{}\\{child_path}", c.name)),
        );
        if let Some(ch) = &child {
            put(&mut row, "node_slot", c.number(ch, "NodeSlot"));
        }
        rows.push(row);
        if let Some(ch) = child {
            walk_bags(c, &ch, &child_path, &chain, depth + 1, rows);
        }
    }
}
