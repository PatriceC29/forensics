//! Windows registry hives (`regf`): `SYSTEM`, `SOFTWARE`, `SAM`, `NTUSER.DAT`,
//! `UsrClass.dat`, `Amcache.hve`... read from the file's own structures, never
//! through the platform. Layout: Maxim Suhanov's *Windows registry file
//! format specification* (`docs/artefacts-windows.md`).
//!
//! A hive is a 4096-byte base block, then *hive bins* (4096-byte multiples)
//! of *cells*. A cell holds a key node (`nk`), a value (`vk`), a list of
//! subkeys (`li`/`lf`/`lh`/`ri`), a list of values, big data (`db`)... all
//! linked by offsets relative to the start of the bins. The bins are read
//! into memory once (a hive is tens of MB at most, capped), so a walk is
//! plain slicing.
//!
//! The file is evidence read as it is: every offset and count comes from
//! the hive and is checked, every walk is bounded (a corrupt or crafted hive
//! must end in an error or fewer keys, never a hang or a huge allocation).
//! A hive that was not cleanly written (`Hive::dirty`: two sequence numbers
//! differ) lacks its latest changes, which its **transaction logs**
//! (`.LOG1`/`.LOG2`) hold: [`Hive::open_with_logs`] applies them in memory
//! (`logs.rs`), the file itself is never touched.

mod deleted;
mod logs;

pub use deleted::{Deleted, DeletedKey, DeletedValue};
pub use logs::Recovery;

use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::archive::{filetime_utc, le16, le32, le64};

/// Hive bins read at most.
const MAX_HIVE: u64 = 512 << 20;
/// Base block size; hive bin offsets are relative to its end.
const BASE: usize = 4096;
/// A value's data read at most.
const MAX_VALUE: usize = 16 << 20;
/// Subkeys (or values) of one key read at most.
const MAX_CHILDREN: usize = 1_000_000;
/// Depth of a path walk or recursion.
pub const MAX_DEPTH: usize = 512;
/// A `db` big-data segment's size.
const BIG_SEGMENT: usize = 16_344;

fn err(m: impl AsRef<str>) -> ForensicsError {
    ForensicsError::FileSystem(format!("registre : {}", m.as_ref()))
}

pub struct Hive {
    /// The hive bins (the file past its base block).
    data: Vec<u8>,
    root: u32,
    /// The base block's last-written time (naive UTC).
    pub last_written: Option<String>,
    /// The hive's own recorded file name (often its original path).
    pub name: String,
    pub minor: u32,
    /// The two sequence numbers differ: the hive was being written (its
    /// transaction logs hold what the file lacks).
    pub dirty: bool,
    /// What applying the transaction logs gave (`None`: none given, or the
    /// hive was clean).
    pub recovery: Option<Recovery>,
    /// The primary sequence number (the first log entry to apply has it).
    sequence: u32,
}

/// A key node.
#[derive(Debug, Clone)]
pub struct Key {
    off: u32,
    /// The parent key node's offset (what places a deleted key).
    parent: u32,
    pub name: String,
    pub last_written: Option<String>,
    pub subkey_count: u32,
    pub value_count: u32,
}

/// A value, its data read.
#[derive(Debug, Clone)]
pub struct Value {
    pub name: String,
    /// `REG_*` number (1 = SZ, 3 = BINARY, 4 = DWORD, 7 = MULTI_SZ, 11 = QWORD...).
    pub kind: u32,
    pub data: Vec<u8>,
}

fn utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&u)
}

impl Value {
    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            0 => "REG_NONE",
            1 => "REG_SZ",
            2 => "REG_EXPAND_SZ",
            3 => "REG_BINARY",
            4 => "REG_DWORD",
            5 => "REG_DWORD_BIG_ENDIAN",
            6 => "REG_LINK",
            7 => "REG_MULTI_SZ",
            8 => "REG_RESOURCE_LIST",
            9 => "REG_FULL_RESOURCE_DESCRIPTOR",
            10 => "REG_RESOURCE_REQUIREMENTS_LIST",
            11 => "REG_QWORD",
            _ => "REG_?",
        }
    }

    /// A string value (SZ, EXPAND_SZ, LINK), up to its first NUL.
    pub fn as_string(&self) -> Option<String> {
        matches!(self.kind, 1 | 2 | 6).then(|| {
            let s = utf16(&self.data);
            s.split('\0').next().unwrap_or("").to_string()
        })
    }

    pub fn as_u32(&self) -> Option<u32> {
        match (self.kind, self.data.get(..4)) {
            (4, Some(b)) => Some(u32::from_le_bytes(b.try_into().ok()?)),
            (5, Some(b)) => Some(u32::from_be_bytes(b.try_into().ok()?)),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match (self.kind, self.data.get(..8)) {
            (11, Some(b)) => Some(u64::from_le_bytes(b.try_into().ok()?)),
            _ => self.as_u32().map(u64::from),
        }
    }

    /// A MULTI_SZ's strings.
    pub fn as_multi_string(&self) -> Option<Vec<String>> {
        (self.kind == 7).then(|| {
            utf16(&self.data)
                .split('\0')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
    }

    /// The value as text for a table: strings as they are, numbers in
    /// decimal, lists joined, anything else in hexadecimal (abridged).
    pub fn display(&self) -> String {
        if let Some(s) = self.as_string() {
            return s;
        }
        if let Some(l) = self.as_multi_string() {
            return l.join(" ; ");
        }
        if let Some(n) = self.as_u64().filter(|_| matches!(self.kind, 4 | 5 | 11)) {
            return n.to_string();
        }
        let head: String = self
            .data
            .iter()
            .take(32)
            .map(|b| format!("{b:02x}"))
            .collect();
        if self.data.len() > 32 {
            format!("{head}… ({} bytes)", self.data.len())
        } else {
            head
        }
    }
}

impl Hive {
    /// Reads the hive in `src`.
    pub fn open(src: &dyn DataSource) -> Result<Hive, ForensicsError> {
        let head = src
            .read_range(0..BASE as u64)
            .map_err(|e| err(e.to_string()))?;
        if head.get(..4) != Some(b"regf") {
            return Err(err("pas une ruche (signature `regf` absente)"));
        }
        let bins = le32(&head, 40).unwrap_or(0) as u64;
        let len = src.len().saturating_sub(BASE as u64);
        // The header's size, or what the file really holds when smaller
        // (a truncated copy).
        let size = if bins == 0 { len } else { bins.min(len) };
        if size > MAX_HIVE {
            return Err(err("ruche trop grande"));
        }
        let data = src
            .read_range(BASE as u64..BASE as u64 + size)
            .map_err(|e| err(e.to_string()))?;
        let name = utf16(head.get(48..112).unwrap_or(&[]))
            .split('\0')
            .next()
            .unwrap_or("")
            .to_string();
        Ok(Hive {
            data,
            root: le32(&head, 36).ok_or_else(|| err("en-tête court"))?,
            last_written: le64(&head, 12).and_then(filetime_utc),
            name,
            minor: le32(&head, 24).unwrap_or(0),
            dirty: le32(&head, 4) != le32(&head, 8),
            recovery: None,
            sequence: le32(&head, 4).unwrap_or(0),
        })
    }

    /// [`Hive::open`], then -- when the hive is dirty -- the transaction
    /// `logs` applied to it in memory. `recovery.applied == 0` says they
    /// held nothing that continued this file.
    pub fn open_with_logs(
        src: &dyn DataSource,
        logs: &[&dyn DataSource],
    ) -> Result<Hive, ForensicsError> {
        let mut hive = Hive::open(src)?;
        if hive.dirty && !logs.is_empty() {
            hive.recovery = Some(logs::recover(&mut hive.data, hive.sequence, logs));
        }
        Ok(hive)
    }

    /// The cell at `off` (past its size field): `None` when it is outside
    /// the bins, free (positive size) or runs past them.
    fn cell(&self, off: u32) -> Option<&[u8]> {
        self.cell_in(off, false)
    }

    /// [`Self::cell`], or with `free` the cell only when it is *free* --
    /// what a deleted key or value left. A deleted structure is read from
    /// free cells only: a cell allocated again holds someone else's data.
    fn cell_in(&self, off: u32, free: bool) -> Option<&[u8]> {
        let at = off as usize;
        let size = i32::from_le_bytes(self.data.get(at..at + 4)?.try_into().ok()?);
        if (size >= 0) != free || size == 0 {
            return None;
        }
        let len = size.unsigned_abs() as usize;
        self.data.get(at + 4..at.checked_add(len)?)
    }

    fn key_at(&self, off: u32) -> Option<Key> {
        self.key_at_in(off, false)
    }

    fn key_at_in(&self, off: u32, free: bool) -> Option<Key> {
        let c = self.cell_in(off, free)?;
        if c.get(..2) != Some(b"nk") {
            return None;
        }
        let flags = le16(c, 2)?;
        let name_len = le16(c, 72)? as usize;
        let raw = c.get(76..76 + name_len)?;
        let name = if flags & 0x20 != 0 {
            raw.iter().map(|&b| b as char).collect()
        } else {
            utf16(raw)
        };
        Some(Key {
            off,
            parent: le32(c, 16)?,
            name,
            last_written: le64(c, 4).and_then(filetime_utc),
            subkey_count: le32(c, 20)?,
            value_count: le32(c, 36)?,
        })
    }

    /// A key's class name (a string stored beside the key node; the boot key's
    /// pieces are the class names of four keys of SYSTEM's `Lsa`).
    pub fn class_name(&self, key: &Key) -> Option<String> {
        let c = self.cell(key.off)?;
        let (off, len) = (le32(c, 48)?, le16(c, 74)? as usize);
        if len == 0 || off == 0xFFFF_FFFF {
            return None;
        }
        Some(utf16(self.cell(off)?.get(..len)?))
    }

    pub fn root(&self) -> Option<Key> {
        self.key_at(self.root)
    }

    /// The offsets of the keys in a subkey list (`li`, `lf`, `lh`, `ri`).
    fn list_offsets(&self, off: u32, out: &mut Vec<u32>, depth: usize) {
        self.list_offsets_once(off, out, depth, &mut std::collections::HashSet::new());
    }

    /// [`Self::list_offsets`], each list read once: an `ri` that names itself
    /// (or one already read) is not walked again -- billions of visits
    /// otherwise, none of them adding a key.
    fn list_offsets_once(
        &self,
        off: u32,
        out: &mut Vec<u32>,
        depth: usize,
        seen: &mut std::collections::HashSet<u32>,
    ) {
        if depth > 4 || out.len() >= MAX_CHILDREN || !seen.insert(off) {
            return;
        }
        let Some(c) = self.cell(off) else { return };
        let (Some(sig), Some(count)) = (c.get(..2), le16(c, 2)) else {
            return;
        };
        let count = count as usize;
        match sig {
            b"li" | b"ri" => {
                for i in 0..count {
                    let Some(e) = le32(c, 4 + i * 4) else { break };
                    if sig == b"ri" {
                        self.list_offsets_once(e, out, depth + 1, seen);
                    } else {
                        out.push(e);
                    }
                }
            }
            b"lf" | b"lh" => {
                for i in 0..count {
                    let Some(e) = le32(c, 4 + i * 8) else { break };
                    out.push(e);
                }
            }
            _ => {}
        }
    }

    pub fn subkeys(&self, key: &Key) -> Vec<Key> {
        let Some(c) = self.cell(key.off) else {
            return Vec::new();
        };
        let (Some(count), Some(list)) = (le32(c, 20), le32(c, 28)) else {
            return Vec::new();
        };
        if count == 0 || list == 0xFFFF_FFFF {
            return Vec::new();
        }
        let mut offsets = Vec::new();
        self.list_offsets(list, &mut offsets, 0);
        offsets.truncate((count as usize).min(MAX_CHILDREN));
        offsets.into_iter().filter_map(|o| self.key_at(o)).collect()
    }

    /// A subkey by name (no case), `None` if absent.
    pub fn subkey(&self, key: &Key, name: &str) -> Option<Key> {
        self.subkeys(key)
            .into_iter()
            .find(|k| k.name.eq_ignore_ascii_case(name))
    }

    /// The key at `path` (`\`-separated, from the root, no case).
    pub fn key(&self, path: &str) -> Option<Key> {
        let mut key = self.root()?;
        for part in path.split(['\\', '/']).filter(|p| !p.is_empty()) {
            key = self.subkey(&key, part)?;
        }
        Some(key)
    }

    pub fn values(&self, key: &Key) -> Vec<Value> {
        let Some(c) = self.cell(key.off) else {
            return Vec::new();
        };
        let (Some(count), Some(list)) = (le32(c, 36), le32(c, 40)) else {
            return Vec::new();
        };
        if count == 0 || list == 0xFFFF_FFFF {
            return Vec::new();
        }
        let Some(l) = self.cell(list) else {
            return Vec::new();
        };
        (0..(count as usize).min(MAX_CHILDREN))
            .filter_map(|i| self.value_at(le32(l, i * 4)?))
            .collect()
    }

    /// A value by name (the default value is `""`), no case.
    pub fn value(&self, key: &Key, name: &str) -> Option<Value> {
        self.values(key)
            .into_iter()
            .find(|v| v.name.eq_ignore_ascii_case(name))
    }

    fn value_at(&self, off: u32) -> Option<Value> {
        self.value_at_in(off, false)?.ok()
    }

    /// The value at `off`: `Err` holds it with no data when its data could
    /// not be read (a deleted value whose data cell was taken again).
    fn value_at_in(&self, off: u32, free: bool) -> Option<Result<Value, Value>> {
        let c = self.cell_in(off, free)?;
        if c.get(..2) != Some(b"vk") {
            return None;
        }
        let name_len = le16(c, 2)? as usize;
        let raw_size = le32(c, 4)?;
        let data_off = le32(c, 8)?;
        let flags = le16(c, 16)?;
        let raw_name = c.get(20..20 + name_len)?;
        let name = if flags & 1 != 0 {
            raw_name.iter().map(|&b| b as char).collect()
        } else {
            utf16(raw_name)
        };
        let inline = raw_size & 0x8000_0000 != 0;
        let size = (raw_size & 0x7FFF_FFFF) as usize;
        let data = if size == 0 {
            Some(Vec::new())
        } else if inline {
            c.get(8..8 + size.min(4)).map(<[u8]>::to_vec)
        } else if size > MAX_VALUE {
            None
        } else {
            self.data_bytes(data_off, size, free)
        };
        let mut value = Value {
            name,
            kind: le32(c, 12)?,
            data: Vec::new(),
        };
        Some(match data {
            Some(d) => {
                value.data = d;
                Ok(value)
            }
            None => Err(value),
        })
    }

    /// `size` bytes of data at `off`: one cell, or a `db` big-data list.
    fn data_bytes(&self, off: u32, size: usize, free: bool) -> Option<Vec<u8>> {
        let c = self.cell_in(off, free)?;
        if c.get(..2) == Some(b"db") && self.minor >= 4 {
            let segments = le16(c, 2)? as usize;
            let list = self.cell_in(le32(c, 4)?, free)?;
            let mut out = Vec::with_capacity(size.min(MAX_VALUE));
            for i in 0..segments {
                let seg = self.cell_in(le32(list, i * 4)?, free)?;
                out.extend_from_slice(seg.get(..BIG_SEGMENT.min(seg.len()))?);
                if out.len() >= size {
                    break;
                }
            }
            out.truncate(size);
            (out.len() == size).then_some(out)
        } else {
            Some(c.get(..size)?.to_vec())
        }
    }
}

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;
