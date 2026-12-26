//! The WMI repository ("Common Information Model", `Windows\System32\wbem\
//! Repository\{INDEX.BTR, OBJECTS.DATA, MAPPING1..3.MAP}`): the store behind
//! every WMI class and instance, read here only to find three kinds of
//! records -- `__EventFilter`, `__FilterToConsumerBinding` and the handful of
//! `*EventConsumer` classes an event subscription is made of, the standard
//! way malware persists itself without a scheduled task or a registry run key
//! (Mimikatz, APT29, FIN7...).
//!
//! No part of this format is published by Microsoft as a file format (the
//! *object encoding* inside a record is [MS-WMIO], but the repository's own
//! pages, B-tree and mapping indirection are not). What is read here follows
//! the shape [`dissect.cim`](https://github.com/fox-it/dissect.cim) (Fox-IT,
//! AGPL-3.0) documents -- a format description taken as a reference, the Rust
//! below written fresh, checked against this project's own real repositories
//! -- which itself continues [`flare-wmi`](https://github.com/fireeye/flare-wmi)
//! (FireEye/Mandiant, Apache-2.0).
//!
//! What is read, in order: a **mapping** file (the newest of up to three,
//! `MAPPING1..3.MAP`) gives, for a *logical* page number, the *physical* one a
//! page is really at in `INDEX.BTR`/`OBJECTS.DATA` -- pages move as the
//! repository is rewritten, the mapping is the indirection that keeps a
//! reference stable; **`INDEX.BTR`** is a B-tree of hierarchical keys
//! (`NS_<hash>/CD_<hash>`, a class definition; `NS_<hash>/CI_<hash>/IL`, the
//! unordered list of a class's instances) whose leaves carry a *reference*
//! (`<hash>.<page>.<id>.<length>`) into **`OBJECTS.DATA`**, itself pages of a
//! small table of contents (record id, offset, size) over the page's own
//! bytes, a record spanning more than one page continuing into the next
//! page's raw bytes. A **class definition** record gives a property's name,
//! type and position; an **instance** record gives, in that position order,
//! each property's raw value or an offset to it (a string, an array) in the
//! record's own trailing data block. A class inherits properties from its
//! superclass, defined once in the special `__SystemClass` namespace shared
//! by every namespace (`__EventFilter` itself lives only there).
//!
//! A key is hashed with SHA-256 of the name, upper-cased, UTF-16LE (the
//! pre-Windows-8.1 format hashes with MD5 instead -- not read here: every WMI
//! Windows this project has handles writes SHA-256).
//!
//! Untrusted bytes: every offset, length and count is checked against what is
//! there before it is read; the B-tree descent and the superclass chain each
//! carry a depth cap; a malformed page, record or class definition gives
//! `None`/an empty result, never a panic.

use crate::util::Cursor;
use std::collections::HashMap;

use sha2::{Digest, Sha256};

use crate::filesystem::archive::filetime_utc;

/// A repository's three files read at most.
const MAX_INDEX: u64 = 256 << 20;
const MAX_OBJECTS: u64 = 1 << 30;
const MAX_MAPPING: u64 = 16 << 20;

const PAGE_SIZE: usize = 0x2000;
const MAPPING_PAGE_MASK: u32 = 0x3FFF_FFFF;
const MAPPING_UNAVAILABLE: u32 = 0xFFFF_FFFF;

/// How deep the B-tree is walked, and the superclass chain, at most: real
/// repositories need a handful of levels either way.
const MAX_DEPTH: usize = 64;
/// Bytes of one object at most (a class or an instance is some KiB; a script
/// of a consumer can be larger).
const MAX_OBJECT: usize = 16 << 20;
/// References a single `IL` (instance list) lookup returns at most.
const MAX_INSTANCES: usize = 100_000;

/// `name`, upper-cased UTF-16LE, SHA-256, upper-case hex: a key's hash.
fn hash_name(name: &str) -> String {
    let utf16: Vec<u8> = name
        .to_uppercase()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let digest = Sha256::digest(&utf16);
    digest.iter().map(|b| format!("{b:02X}")).collect()
}

/// A reference a matched index key ends with: `<hash>.<page>.<id>.<length>`.
struct Reference {
    page: u32,
    id: u32,
    length: u32,
}

fn parse_reference(key: &str) -> Option<Reference> {
    let last = key.rsplit('/').next()?;
    let mut parts = last.split('.');
    parts.next()?; // the hash itself
    let page = parts.next()?.parse().ok()?;
    let id = parts.next()?.parse().ok()?;
    let length = parts.next()?.parse().ok()?;
    (parts.next().is_none()).then_some(Reference { page, id, length })
}

// --- the mapping: logical page -> physical page ---------------------------

struct Mapping {
    /// Physical page number by logical page number; `None` where unmapped.
    entries: Vec<Option<u32>>,
    /// The index tree's root page (logical), the first entry's own
    /// `used_space` field in every repository seen.
    root_page: u32,
}

/// One mapping structure at `c`'s position: header (signature, version, two
/// ids, physical page count, entry count), then 24-byte entries, then a count of
/// free dwords and those dwords. Leaves `c` just after it.
fn parse_one_mapping(c: &mut Cursor) -> Option<(u32, Mapping)> {
    if c.u32()? != 0xABCD {
        return None;
    }
    let version = c.u32()?;
    c.skip(8)?; // first_id, second_id
    c.skip(4)?; // physical_page_count
    let count = c.u32()? as usize;
    // 24 bytes per entry; a corrupt count never drives an over-sized read.
    if count > c.b.len() / 24 {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    let mut root_page = None;
    for i in 0..count {
        let page_number = c.u32()?;
        c.skip(8)?; // page_crc, free_space
        let used_space = c.u32()?;
        c.skip(8)?; // first_id, second_id
        if i == 0 {
            root_page = Some(used_space);
        }
        let mapped =
            (page_number != MAPPING_UNAVAILABLE).then_some(page_number & MAPPING_PAGE_MASK);
        entries.push(mapped);
    }
    let free_dwords = c.u32()? as usize;
    c.skip(free_dwords.checked_mul(4)?)?;
    Some((
        version,
        Mapping {
            entries,
            root_page: root_page?,
        },
    ))
}

/// A mapping file: the **objects** mapping first, then (after a `0xDCBA`
/// footer) the **index** mapping, the same structure again -- the two files
/// they translate pages of are mapped independently.
fn parse_mapping(bytes: &[u8]) -> Option<(u32, MappingPair)> {
    let mut c = Cursor { b: bytes, at: 0 };
    let (version, objects) = parse_one_mapping(&mut c)?;
    if c.u32()? != 0xDCBA {
        return None;
    }
    let (_, index) = parse_one_mapping(&mut c)?;
    Some((version, MappingPair { objects, index }))
}

struct MappingPair {
    objects: Mapping,
    index: Mapping,
}

/// The newest (highest version) of up to three mapping files.
fn current_mapping(mappings: &[&[u8]]) -> Option<MappingPair> {
    mappings
        .iter()
        .filter_map(|m| parse_mapping(m))
        .max_by_key(|(v, _)| *v)
        .map(|(_, m)| m)
}

fn physical_page(mapping: &Mapping, logical: u32) -> Option<u32> {
    mapping.entries.get(logical as usize).copied().flatten()
}

// --- INDEX.BTR: a B-tree of hierarchical keys ------------------------------

/// One page of the B-tree, decoded: its full key strings and child pointers.
struct IndexPage {
    keys: Vec<String>,
    /// `record_count + 1` child logical page numbers (`0xFFFFFFFF`: none).
    children: Vec<u32>,
}

fn parse_index_page(page: &[u8]) -> Option<IndexPage> {
    let mut c = Cursor { b: page, at: 0 };
    c.skip(4)?; // signature
    c.skip(4)?; // logical_id
    c.skip(4)?; // padding
    c.skip(4)?; // the page's own root_page (used only when the mapping lacks one)
    let count = c.u32()? as usize;
    // Every per-record array below is `count`-or-`count+1` long: bound the
    // count itself first so none of them can ask for more than the page holds.
    if count > PAGE_SIZE / 4 {
        return None;
    }
    c.skip(count.checked_mul(4)?)?; // unk0[count]
    let mut children = Vec::with_capacity(count + 1);
    for _ in 0..=count {
        children.push(c.u32()?);
    }
    let mut key_indices = Vec::with_capacity(count);
    for _ in 0..count {
        key_indices.push(c.u16()?);
    }
    let def_table_size = c.u16()? as usize;
    let mut def_table = Vec::with_capacity(def_table_size);
    for _ in 0..def_table_size {
        def_table.push(c.u16()?);
    }
    let str_table_size = c.u16()? as usize;
    let mut str_table = Vec::with_capacity(str_table_size + 1);
    for _ in 0..=str_table_size {
        str_table.push(c.u16()?);
    }
    // Everything from here to the end of the page is the byte pool the two
    // tables above point into (an offset, not an index).
    let data = page.get(c.at..PAGE_SIZE)?;
    let string_part = |idx: usize| -> Option<&str> {
        let offset = usize::from(*str_table.get(idx)?);
        let end = data
            .get(offset..)?
            .iter()
            .position(|&b| b == 0)
            .map(|p| offset + p)
            .unwrap_or(data.len());
        std::str::from_utf8(data.get(offset..end)?).ok()
    };
    let composed = |def_idx: usize| -> Option<String> {
        let part_count = usize::from(*def_table.get(def_idx)?);
        if part_count > def_table_size {
            return None;
        }
        let mut out = String::new();
        for i in 0..part_count {
            let part_str_idx = usize::from(*def_table.get(def_idx + 1 + i)?);
            if i > 0 {
                out.push('/');
            }
            out.push_str(string_part(part_str_idx)?);
        }
        Some(out)
    };
    let keys = key_indices
        .iter()
        .map(|&i| composed(usize::from(i)).unwrap_or_default())
        .collect();
    Some(IndexPage { keys, children })
}

/// Every key of the B-tree that contains `needle` as a substring (the same
/// rule `dissect.cim` uses: a search key is a prefix of the keys it wants,
/// found as a plain substring match while walking down by ordering).
fn lookup_prefix(
    objects: &dyn Fn(u32) -> Option<Vec<u8>>,
    mapping: &Mapping,
    needle: &str,
    root: u32,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![(root, 0usize)];
    let mut visited = 0usize;
    while let Some((logical, depth)) = stack.pop() {
        visited += 1;
        if depth > MAX_DEPTH || visited > 1 << 20 {
            break;
        }
        let Some(physical) = physical_page(mapping, logical) else {
            continue;
        };
        let Some(page_bytes) = objects(physical) else {
            continue;
        };
        let Some(page) = parse_index_page(&page_bytes) else {
            continue;
        };
        let mut i = 0usize;
        while i < page.keys.len() {
            let key = &page.keys[i];
            if key.contains(needle) {
                out.push(key.clone());
                if out.len() > MAX_INSTANCES {
                    return out;
                }
                // The keys before this one, in its left child, may match too.
                if let Some(&c) = page.children.get(i) {
                    if c != 0xFFFF_FFFF && c != 0 {
                        stack.push((c, depth + 1));
                    }
                }
                if i + 1 == page.keys.len() {
                    if let Some(&c) = page.children.get(i + 1) {
                        if c != 0xFFFF_FFFF && c != 0 {
                            stack.push((c, depth + 1));
                        }
                    }
                }
                i += 1;
                continue;
            }
            if needle.as_bytes() < key.as_bytes() {
                if let Some(&c) = page.children.get(i) {
                    if c != 0xFFFF_FFFF && c != 0 {
                        stack.push((c, depth + 1));
                    }
                }
                break;
            }
            // needle > key: continue right, or descend the rightmost child.
            if i + 1 == page.keys.len() {
                if let Some(&c) = page.children.get(i + 1) {
                    if c != 0xFFFF_FFFF && c != 0 {
                        stack.push((c, depth + 1));
                    }
                }
            }
            i += 1;
        }
    }
    out
}

// --- OBJECTS.DATA: pages of a small table of contents ----------------------

/// `objects` page bytes for logical page `logical` (through the mapping).
fn objects_page(objects: &[u8], mapping: &Mapping, logical: u32) -> Option<Vec<u8>> {
    let physical = physical_page(mapping, logical)?;
    let at = (physical as u64).checked_mul(PAGE_SIZE as u64)?;
    objects
        .get(at as usize..(at as usize).checked_add(PAGE_SIZE)?)
        .map(<[u8]>::to_vec)
}

/// The bytes of a record at `page`/`id`, `length` bytes, continuing into
/// later logical pages' raw bytes (no further TOC lookup) if it spans more
/// than one page.
fn object_bytes(objects: &[u8], mapping: &Mapping, r: &Reference) -> Option<Vec<u8>> {
    let first = objects_page(objects, mapping, r.page)?;
    let mut c = Cursor { b: &first, at: 0 };
    let mut found = None;
    loop {
        let record_id = c.u32()?;
        let offset = c.u32()?;
        let size = c.u32()?;
        c.skip(4)?; // crc
        if record_id == 0 && offset == 0 && size == 0 {
            break;
        }
        if record_id == r.id {
            found = Some((offset as usize, size as usize));
            break;
        }
    }
    let (offset, size) = found?;
    let wanted = r.length as usize;
    if size < wanted || size > MAX_OBJECT {
        return None;
    }
    // The record's bytes run on through the logical pages that follow the one
    // that holds its table-of-contents entry (no further lookup of its own).
    let mut out = first
        .get(offset..)?
        .get(..size.min(PAGE_SIZE - offset.min(PAGE_SIZE)))?
        .to_vec();
    let mut page = r.page;
    while out.len() < wanted {
        page = page.checked_add(1)?;
        let next = objects_page(objects, mapping, page)?;
        let take = (wanted - out.len()).min(PAGE_SIZE);
        out.extend_from_slice(&next[..take]);
    }
    out.truncate(wanted);
    Some(out)
}

// --- a class definition: its properties, inherited included ---------------

/// A CIM property type ([MS-WMIO] `CIMTYPE_ENUMERATION`); only the ones a
/// `*EventConsumer`/`__EventFilter`/`__FilterToConsumerBinding` property uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CimType {
    Int16,
    Int32,
    Real32,
    Real64,
    String,
    Boolean,
    Int8,
    Uint8,
    Uint16,
    Uint32,
    Int64,
    Uint64,
    DateTime,
    Reference,
    Char16,
}

impl CimType {
    fn from_id(id: u8) -> Option<CimType> {
        Some(match id {
            0x02 => CimType::Int16,
            0x03 => CimType::Int32,
            0x04 => CimType::Real32,
            0x05 => CimType::Real64,
            0x08 => CimType::String,
            0x0B => CimType::Boolean,
            0x10 => CimType::Int8,
            0x11 => CimType::Uint8,
            0x12 => CimType::Uint16,
            0x13 => CimType::Uint32,
            0x14 => CimType::Int64,
            0x15 => CimType::Uint64,
            0x65 => CimType::DateTime,
            0x66 => CimType::Reference,
            0x67 => CimType::Char16,
            _ => return None,
        })
    }
    /// Bytes a scalar slot of this type occupies in an instance's own value
    /// table (an array is always a 4-byte offset instead).
    fn slot_size(self) -> usize {
        match self {
            CimType::Int8 | CimType::Uint8 => 1,
            CimType::Int16 | CimType::Uint16 | CimType::Boolean | CimType::Char16 => 2,
            CimType::Int32
            | CimType::Uint32
            | CimType::Real32
            | CimType::String
            | CimType::Reference
            | CimType::DateTime => 4,
            CimType::Int64 | CimType::Uint64 | CimType::Real64 => 8,
        }
    }
}

struct PropertyDef {
    name: String,
    index: u16,
    is_array: bool,
    ty: CimType,
}

/// A class definition record's byte layout (the parts this reader needs):
/// `super_class_name`, a timestamp, then (skipped) qualifiers, the property
/// list, (skipped) default values, then the data block names and property
/// definitions are read from.
struct ClassDefinition {
    super_class_name: String,
    properties: Vec<PropertyDef>,
}

fn get_string(data: &[u8], offset: u32) -> Option<String> {
    let offset = offset as usize;
    let flag = *data.get(offset)?;
    let rest = data.get(offset + 1..)?;
    match flag {
        0 => {
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            Some(String::from_utf8_lossy(&rest[..end]).into_owned())
        }
        1 => {
            let units: Vec<u16> = rest
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
        _ => None,
    }
}

fn parse_class_definition(bytes: &[u8]) -> Option<ClassDefinition> {
    let mut c = Cursor { b: bytes, at: 0 };
    let name_chars = c.u32()? as usize;
    let name_units: Vec<u16> = (0..name_chars).map(|_| c.u16()).collect::<Option<_>>()?;
    let super_class_name = String::from_utf16_lossy(&name_units)
        .trim_end_matches('\0')
        .to_string();
    c.skip(8)?; // timestamp (FILETIME)
    c.skip(4)?; // data_len
    c.skip(1)?; // unk0
    c.skip(4)?; // class_name_offset (unused: the caller already knows the name)
    let default_values_metadata_size = c.u32()? as usize;
    let name_record_size = c.u32()? as usize;
    c.skip(name_record_size.checked_sub(4)?)?; // the class name record

    // The qualifier list's length counts its own 4 bytes.
    let qualifiers_len = c.u32()? as usize;
    c.skip(qualifiers_len.checked_sub(4)?)?;

    let property_count = c.u32()? as usize;
    // A property reference is 8 bytes; a corrupt count is capped by what the
    // record can possibly hold.
    if property_count > bytes.len() / 8 {
        return None;
    }
    let mut refs = Vec::with_capacity(property_count);
    for _ in 0..property_count {
        refs.push((c.u32()?, c.u32()?));
    }
    c.skip(default_values_metadata_size)?;

    let data_size = (c.u32()? & 0x7FFF_FFFF) as usize;
    let data = c.bytes(data_size)?;

    let mut properties = Vec::with_capacity(property_count);
    for (name_offset, property_offset) in refs {
        let mut p = Cursor {
            b: data,
            at: property_offset as usize,
        };
        let type_id = p.u8()?;
        let array_state = p.u8()?;
        p.skip(2)?; // unk
        let index = p.u16()?;
        p.skip(4)?; // offset (not needed: an instance's own order gives position)
        p.skip(4)?; // level
        let Some(ty) = CimType::from_id(type_id) else {
            // An unreadable type (a real-number property, or one this reader
            // does not model): kept as a placeholder so every later property's
            // position in the instance's own value table stays correct.
            properties.push(PropertyDef {
                name: String::new(),
                index,
                is_array: array_state == 0x20,
                ty: CimType::Uint32,
            });
            continue;
        };
        // The top bit of a name offset marks a builtin property (`PRIMARY_KEY`,
        // `READ`...), none of which this artefact's classes surface by name --
        // kept here all the same (as an unnamed entry) so it still occupies its
        // slot: dropping it would shift every later property's position.
        let name = if name_offset & 0x8000_0000 != 0 {
            String::new()
        } else {
            get_string(data, name_offset).unwrap_or_default()
        };
        properties.push(PropertyDef {
            name,
            index,
            is_array: array_state == 0x20,
            ty,
        });
    }
    Some(ClassDefinition {
        super_class_name,
        properties,
    })
}

// --- a class instance: its properties' values ------------------------------

/// A property's value, decoded.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Text(String),
    Int(i64),
    Bool(bool),
    List(Vec<Value>),
    /// A fixed-size byte array this reader does not interpret further (a
    /// binary SID, most often, for `CreatorSID`).
    Bytes(Vec<u8>),
}

impl Value {
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
}

fn scalar_value(data: &[u8], slot: &[u8], ty: CimType) -> Option<Value> {
    match ty {
        CimType::String | CimType::Reference | CimType::DateTime => {
            let offset = u32::from_le_bytes(slot.try_into().ok()?);
            Some(Value::Text(get_string(data, offset)?))
        }
        CimType::Boolean => Some(Value::Bool(
            u16::from_le_bytes(slot.try_into().ok()?) == 0xFFFF,
        )),
        CimType::Int8 => Some(Value::Int(slot[0] as i8 as i64)),
        CimType::Uint8 => Some(Value::Int(slot[0] as i64)),
        CimType::Int16 => Some(Value::Int(i16::from_le_bytes(slot.try_into().ok()?) as i64)),
        CimType::Uint16 | CimType::Char16 => {
            Some(Value::Int(u16::from_le_bytes(slot.try_into().ok()?) as i64))
        }
        CimType::Int32 => Some(Value::Int(i32::from_le_bytes(slot.try_into().ok()?) as i64)),
        CimType::Uint32 => Some(Value::Int(u32::from_le_bytes(slot.try_into().ok()?) as i64)),
        CimType::Int64 => Some(Value::Int(i64::from_le_bytes(slot.try_into().ok()?))),
        CimType::Uint64 => Some(Value::Int(u64::from_le_bytes(slot.try_into().ok()?) as i64)),
        CimType::Real32 | CimType::Real64 => None, // not shown: no column uses one
    }
}

/// An array property: a 4-byte count at `offset` in `data`, then that many
/// items, each the type's own slot size (a string/reference item is itself a
/// 4-byte offset, like a scalar one).
fn array_value(data: &[u8], offset: u32, ty: CimType) -> Option<Value> {
    let mut c = Cursor {
        b: data,
        at: offset as usize,
    };
    let count = c.u32()? as usize;
    // An item is at least 1 byte; never more items than the data can hold.
    if count > data.len() {
        return None;
    }
    let size = ty.slot_size();
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let slot = c.bytes(size)?;
        out.push(scalar_value(data, slot, ty)?);
    }
    Some(Value::List(out))
}

/// `properties`, sorted by `index` (the order an instance's values are
/// stored in), with no gaps: `instance_toc` relies on this.
fn sorted_properties(mut properties: Vec<PropertyDef>) -> Vec<PropertyDef> {
    properties.sort_by_key(|p| p.index);
    properties
}

/// Decodes a class instance record into its properties' values, by name.
/// `properties` must be every property of the class, base classes included,
/// sorted by `index` ([`sorted_properties`]).
fn decode_instance(bytes: &[u8], properties: &[PropertyDef]) -> Option<HashMap<String, Value>> {
    let mut c = Cursor { b: bytes, at: 0 };
    c.skip(0x40 * 2)?; // name_hash (64 UTF-16 units)
    c.skip(8)?; // ts1
    c.skip(8)?; // ts2
    let data_size = c.u32()? as usize;
    c.skip(4)?; // class_name_offset
    c.skip(1)?; // unk0
                // `data_size` counts itself, `class_name_offset` and `unk0` (9 bytes).
    let body = c.bytes(data_size.checked_sub(9)?)?;

    let mut b = Cursor { b: body, at: 0 };
    let state_bytes = (2 * properties.len()).div_ceil(8);
    let states = b.bytes(state_bytes)?;
    let state_of = |i: usize| -> (bool, bool) {
        let byte = states.get(i / 4).copied().unwrap_or(0);
        let bits = (byte >> (2 * (i % 4))) & 0x3;
        // (use_default_value, is_initialized).
        (bits & 0b10 != 0, bits & 0b01 == 0)
    };
    let mut slots = Vec::with_capacity(properties.len());
    for p in properties {
        let size = if p.is_array { 4 } else { p.ty.slot_size() };
        slots.push(b.bytes(size)?);
    }
    // Qualifier references: skip by their own declared byte length.
    // (The same list shape as in a class definition: its length counts itself.)
    let qualifiers_len = b.u32()? as usize;
    b.skip(qualifiers_len.checked_sub(4)?)?;
    let dynprops_state = b.u8()?;
    if dynprops_state == 2 {
        b.skip(8)?;
    }
    let data_len = (b.u32()? & 0x7FFF_FFFF) as usize;
    let data = b.bytes(data_len)?;

    let mut out = HashMap::with_capacity(properties.len());
    for (i, p) in properties.iter().enumerate() {
        let (use_default, initialized) = state_of(i);
        if !initialized || use_default {
            // A property left at its class's default value: not read here
            // (the default isn't decoded), so it is simply absent.
            continue;
        }
        let value = if p.is_array {
            array_value(data, u32::from_le_bytes(slots[i].try_into().ok()?), p.ty)
        } else {
            scalar_value(data, slots[i], p.ty)
        };
        if let Some(v) = value {
            out.insert(p.name.clone(), v);
        }
    }
    Some(out)
}

// --- putting it together: a repository, and the instances of one class ----

pub struct Cim<'a> {
    index: &'a [u8],
    objects: &'a [u8],
    mapping: MappingPair,
}

impl<'a> Cim<'a> {
    /// `index`/`objects`/`mappings` are `INDEX.BTR`/`OBJECTS.DATA`/the up-to-3
    /// `MAPPING<n>.MAP` files' bytes.
    pub fn open(index: &'a [u8], objects: &'a [u8], mappings: &[&[u8]]) -> Option<Cim<'a>> {
        if index.len() as u64 > MAX_INDEX
            || objects.len() as u64 > MAX_OBJECTS
            || mappings.iter().any(|m| m.len() as u64 > MAX_MAPPING)
        {
            return None;
        }
        let mapping = current_mapping(mappings)?;
        Some(Cim {
            index,
            objects,
            mapping,
        })
    }

    fn index_lookup(&self, needle: &str) -> Vec<String> {
        let objects_page = |p: u32| -> Option<Vec<u8>> {
            let at = (p as u64).checked_mul(PAGE_SIZE as u64)?;
            self.index
                .get(at as usize..(at as usize).checked_add(PAGE_SIZE)?)
                .map(<[u8]>::to_vec)
        };
        lookup_prefix(
            &objects_page,
            &self.mapping.index,
            needle,
            self.mapping.index.root_page,
        )
    }

    fn object(&self, r: &Reference) -> Option<Vec<u8>> {
        object_bytes(self.objects, &self.mapping.objects, r)
    }

    /// The class definition of `class_name`, found directly in `namespace`
    /// (lower-cased, backslash-separated, e.g. `root\subscription`) or, failing
    /// that, in the special `__SystemClass` namespace every namespace shares.
    fn class_definition_in(&self, namespace: &str, class_name: &str) -> Option<ClassDefinition> {
        let class_hash = hash_name(class_name);
        for ns in [namespace, "__SystemClass"] {
            let needle = format!("NS_{}/CD_{}", hash_name(ns), class_hash);
            let found = self
                .index_lookup(&needle)
                .into_iter()
                .find_map(|k| parse_reference(&k));
            if let Some(r) = found {
                if let Some(bytes) = self.object(&r) {
                    if let Some(cd) = parse_class_definition(&bytes) {
                        return Some(cd);
                    }
                }
            }
        }
        None
    }

    /// Every property of `class_name`, this class's own and every one it
    /// inherits, sorted by storage order -- the layout an instance of this
    /// exact class was written with.
    fn resolve_properties(&self, namespace: &str, class_name: &str) -> Option<Vec<PropertyDef>> {
        let mut all = Vec::new();
        let mut current = class_name.to_string();
        for _ in 0..MAX_DEPTH {
            let cd = self.class_definition_in(namespace, &current)?;
            all.extend(cd.properties);
            if cd.super_class_name.is_empty() {
                return Some(sorted_properties(all));
            }
            current = cd.super_class_name;
        }
        None
    }

    /// Every instance of `class_name` in `namespace`, decoded by property name.
    pub fn instances(&self, namespace: &str, class_name: &str) -> Vec<HashMap<String, Value>> {
        let Some(properties) = self.resolve_properties(namespace, class_name) else {
            return Vec::new();
        };
        let needle = format!(
            "NS_{}/CI_{}/IL",
            hash_name(namespace),
            hash_name(class_name)
        );
        self.index_lookup(&needle)
            .iter()
            .filter_map(|k| parse_reference(k))
            .filter_map(|r| self.object(&r))
            .filter_map(|bytes| decode_instance(&bytes, &properties))
            .collect()
    }
}

/// A Windows FILETIME property's value, as the naive UTC string every reader
/// in this project uses (an instance stores it as the text of the decimal
/// 100ns tick count, per [MS-WMIO]'s `DATETIME` encoding of an absolute time).
pub fn filetime_text(value: &Value) -> Option<String> {
    filetime_utc(value.as_text()?.parse().ok()?)
}

#[cfg(test)]
mod tests;
