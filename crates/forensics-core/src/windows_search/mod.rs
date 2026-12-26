//! The Windows Search index: what the indexer knew about every file it
//! visited -- path, size, dates, owner, type -- kept after the file is gone.
//! Windows 11 22H2 and later store it as a SQLite database
//! (`ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db`);
//! earlier Windows kept the same properties in an ESE database
//! (`Windows.edb`, read through [`crate::ese`]: a table `SystemIndex_PropertyStore`
//! with a row per item and a column per property, named `<id>-System_ItemUrl`).
//!
//! The property store is one row per `(WorkId, ColumnId)`, each `ColumnId`
//! naming a Windows property (`System.ItemUrl`, `System.Size`...) through the
//! `_Metadata` table, so the ids are looked up by name in each database.
//!
//! What it is read for: the **thumbnail cache id** (`System.ThumbnailCacheId`,
//! eight bytes) is the key of Explorer's thumbnail cache entries
//! (`filesystem::embedded::thumbcache`): an entry's identifier is these bytes
//! in hexadecimal, so the index says which file a thumbnail was made from.

use crate::error::ForensicsError;
use crate::filesystem::archive::filetime_utc;
use crate::sqlite::{Database, Value};

const STORE: &str = "SystemIndex_1_PropertyStore";
const METADATA: &str = "SystemIndex_1_PropertyStore_Metadata";
/// The property store of `Windows.edb`.
const ESE_STORE: &str = "SystemIndex_PropertyStore";
/// Windows 7 and Vista keep the properties as plain columns (`System_ItemUrl`)
/// of one wide table instead.
const ESE_FLAT_STORE: &str = "SystemIndex_0A";

/// The properties read, by Windows name (`System.Search.GatherTime`; in the
/// ESE form a column is `<id>-System_Search_GatherTime`).
const PROPERTIES: &[&str] = &[
    "System.ThumbnailCacheId",
    "System.ItemUrl",
    "System.ItemPathDisplay",
    "System.ItemNameDisplay",
    "System.ItemTypeText",
    "System.KindText",
    "System.MIMEType",
    "System.Size",
    "System.DateModified",
    "System.DateCreated",
    "System.DateAccessed",
    "System.Search.GatherTime",
    "System.Photo.DateTaken",
    "System.FileAttributes",
    "System.FileOwner",
    "System.ComputerName",
    "System.Search.AutoSummary",
];

/// Characters of the indexer's summary kept.
const SUMMARY_LEN: usize = 500;

/// One indexed item (a file or a folder).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexedItem {
    /// The index's own number for the item (`WorkId`).
    pub work_id: Option<i64>,
    /// The thumbnail cache id: 16 lowercase hexadecimal characters, the
    /// identifier of the thumbnail cache entry; empty when it has none.
    pub cache_id: String,
    /// `System.ItemUrl` without its `file:` -- the real path, `C:/Users/...`.
    pub path: Option<String>,
    /// `System.ItemPathDisplay`: the path as Explorer showed it (in the
    /// system's language: `C:\Utilisateurs\...`).
    pub display_path: Option<String>,
    pub name: Option<String>,
    /// `System.ItemTypeText` ("Image JPEG") and `System.KindText` ("Image").
    pub item_type: Option<String>,
    pub kind: Option<String>,
    pub mime_type: Option<String>,
    pub size: Option<u64>,
    pub modified: Option<String>,
    pub created: Option<String>,
    pub accessed: Option<String>,
    /// When the indexer last visited the item.
    pub gathered: Option<String>,
    pub date_taken: Option<String>,
    pub attributes: Option<u32>,
    pub owner: Option<String>,
    pub computer: Option<String>,
    /// The start of the text the indexer made of the content.
    pub summary: Option<String>,
}

/// A property's value as the database stores it.
enum Raw<'a> {
    Text(&'a str),
    Bytes(&'a [u8]),
    Int(i64),
}

impl IndexedItem {
    fn set(&mut self, property: &str, v: Raw) {
        let text = || match v {
            Raw::Text(t) if !t.is_empty() => Some(t.to_string()),
            _ => None,
        };
        // Sizes and dates are eight little-endian bytes.
        let le64 = || match v {
            Raw::Bytes(b) => <[u8; 8]>::try_from(b).ok().map(u64::from_le_bytes),
            Raw::Int(i) => u64::try_from(i).ok(),
            Raw::Text(_) => None,
        };
        let date = || le64().and_then(filetime_utc);
        match property {
            "System.ThumbnailCacheId" => {
                if let Raw::Bytes(b) = v {
                    if b.len() == 8 {
                        self.cache_id = b.iter().map(|x| format!("{x:02x}")).collect();
                    }
                }
            }
            "System.ItemUrl" => {
                self.path = text().map(|u| u.strip_prefix("file:").unwrap_or(&u).to_string())
            }
            "System.ItemPathDisplay" => self.display_path = text(),
            "System.ItemNameDisplay" => self.name = text(),
            "System.ItemTypeText" => self.item_type = text(),
            "System.KindText" => self.kind = text(),
            "System.MIMEType" => self.mime_type = text(),
            "System.Size" => self.size = le64(),
            "System.DateModified" => self.modified = date(),
            "System.DateCreated" => self.created = date(),
            "System.DateAccessed" => self.accessed = date(),
            "System.Search.GatherTime" => self.gathered = date(),
            "System.Photo.DateTaken" => self.date_taken = date(),
            "System.FileAttributes" => {
                self.attributes = match v {
                    Raw::Int(i) => u32::try_from(i).ok(),
                    Raw::Bytes(b) => b
                        .get(..4)
                        .and_then(|b| <[u8; 4]>::try_from(b).ok())
                        .map(u32::from_le_bytes),
                    Raw::Text(_) => None,
                }
            }
            "System.FileOwner" => self.owner = text(),
            "System.ComputerName" => self.computer = text(),
            "System.Search.AutoSummary" => {
                self.summary = text().map(|t| t.chars().take(SUMMARY_LEN).collect())
            }
            _ => {}
        }
    }
}

/// Whether `db` is a Windows Search index.
pub fn is_index(db: &Database) -> bool {
    matches!(db.table(STORE), Ok(Some(_))) && matches!(db.table(METADATA), Ok(Some(_)))
}

/// Every indexed item, one call of `each` apiece.
pub fn items(db: &Database, each: &mut dyn FnMut(IndexedItem)) -> Result<(), ForensicsError> {
    let not_an_index = || ForensicsError::FileSystem("pas un index Windows Search".into());
    let meta = db.table(METADATA)?.ok_or_else(not_an_index)?;
    let store = db.table(STORE)?.ok_or_else(not_an_index)?;
    // The properties' column ids, by id: (Id, UniqueKey, Name, ...).
    let mut ids = std::collections::HashMap::<i64, &'static str>::new();
    db.scan(meta.root, &mut |rowid, v| {
        if let (Some(id), Some(name)) = (rowid, v.get(2).and_then(Value::as_text)) {
            if let Some(p) = PROPERTIES.iter().find(|p| **p == name) {
                ids.insert(id, p);
            }
        }
        true
    })?;
    // Rows come ordered by (WorkId, ColumnId): one item's rows are together.
    let mut current: Option<IndexedItem> = None;
    db.scan(store.root, &mut |_, v| {
        let (Some(work), Some(col), Some(value)) = (
            v.first().and_then(Value::as_int),
            v.get(1).and_then(Value::as_int),
            v.get(2),
        ) else {
            return true;
        };
        let Some(property) = ids.get(&col) else {
            return true;
        };
        if current.as_ref().is_none_or(|i| i.work_id != Some(work)) {
            if let Some(done) = current.take() {
                each(done);
            }
            current = Some(IndexedItem {
                work_id: Some(work),
                ..Default::default()
            });
        }
        let raw = match value {
            Value::Text(t) => Raw::Text(t),
            Value::Blob(b) => Raw::Bytes(b),
            Value::Int(i) => Raw::Int(*i),
            _ => return true,
        };
        if let Some(item) = current.as_mut() {
            item.set(property, raw);
        }
        true
    })?;
    if let Some(done) = current {
        each(done);
    }
    Ok(())
}

/// Every indexed item that has a thumbnail cache id.
pub fn thumbnail_items(db: &Database) -> Result<Vec<IndexedItem>, ForensicsError> {
    let mut out = Vec::new();
    items(db, &mut |i| {
        if !i.cache_id.is_empty() {
            out.push(i);
        }
    })?;
    Ok(out)
}

/// Whether `db` is the ESE form of the index.
pub fn is_ese_index(db: &crate::ese::Database) -> bool {
    db.table(ESE_STORE).is_some_and(|t| {
        t.columns
            .iter()
            .any(|c| c.name.ends_with("-System_ItemUrl"))
    }) || db
        .table(ESE_FLAT_STORE)
        .is_some_and(|t| t.column("System_ItemUrl").is_some())
}

/// [`items`] for `Windows.edb`: a row of the property store an item.
pub fn items_ese(
    db: &crate::ese::Database,
    each: &mut dyn FnMut(IndexedItem),
) -> Result<(), ForensicsError> {
    use crate::ese::Value as Ese;
    let flat = db.table(ESE_STORE).is_none();
    let store = db
        .table(ESE_STORE)
        .or_else(|| db.table(ESE_FLAT_STORE))
        .ok_or_else(|| ForensicsError::FileSystem("pas un index Windows Search".into()))?;
    let columns: Vec<(usize, &'static str)> = PROPERTIES
        .iter()
        .filter_map(|p| {
            let name = p.replace('.', "_");
            let at = if flat {
                store.column(&name)?
            } else {
                let suffix = format!("-{name}");
                store
                    .columns
                    .iter()
                    .position(|c| c.name.ends_with(&suffix))?
            };
            Some((at, *p))
        })
        .collect();
    let work = store.column(if flat { "DocID" } else { "WorkID" });
    db.scan(store, &mut |row| {
        let mut item = IndexedItem {
            work_id: work.and_then(|i| row.get(i)?.as_ref()?.as_int()),
            ..Default::default()
        };
        for (at, property) in &columns {
            match row.get(*at).and_then(Option::as_ref) {
                Some(Ese::Text(t)) => item.set(property, Raw::Text(t)),
                // Windows 7 writes its eight-byte values -- sizes, dates and the
                // thumbnail cache id (which then matches the cache's entry id
                // read the other way round: 670 of a real machine's entries) --
                // big-endian.
                Some(Ese::Bytes(b)) if flat && b.len() == 8 => {
                    let mut le = b.clone();
                    le.reverse();
                    item.set(property, Raw::Bytes(&le));
                }
                Some(Ese::Bytes(b)) => item.set(property, Raw::Bytes(b)),
                Some(Ese::Int(i)) => item.set(property, Raw::Int(*i)),
                _ => {}
            }
        }
        each(item);
        true
    })?;
    Ok(())
}

/// [`thumbnail_items`] for `Windows.edb`.
pub fn thumbnail_items_ese(db: &crate::ese::Database) -> Result<Vec<IndexedItem>, ForensicsError> {
    let mut out = Vec::new();
    items_ese(db, &mut |i| {
        if !i.cache_id.is_empty() {
            out.push(i);
        }
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests;
