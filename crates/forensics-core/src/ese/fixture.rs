//! Builders of small ESE databases for tests (here and in the readers built
//! on [`super`]).

use super::*;

pub(crate) const PS: usize = 4096;

/// One page: header flags, the root-header tag, then the entries (key, data).
pub(crate) fn page(flags: u32, entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut p = vec![0u8; PS];
    p[36..40].copy_from_slice(&flags.to_le_bytes());
    p[34..36].copy_from_slice(&((entries.len() + 1) as u16).to_le_bytes());
    let mut at = 0usize;
    let mut tags = vec![(0usize, 16usize)];
    at += 16;
    for (key, data) in entries {
        let mut v = (key.len() as u16).to_le_bytes().to_vec();
        v.extend(key);
        v.extend(data);
        p[PAGE_HEADER + at..PAGE_HEADER + at + v.len()].copy_from_slice(&v);
        tags.push((at, v.len()));
        at += v.len();
    }
    for (i, (off, size)) in tags.iter().enumerate() {
        let o = PS - 4 * (i + 1);
        p[o..o + 2].copy_from_slice(&(*size as u16).to_le_bytes());
        p[o + 2..o + 4].copy_from_slice(&(*off as u16).to_le_bytes());
    }
    p
}

pub(crate) fn file(pages: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let last = pages.iter().map(|(n, _)| *n).max().unwrap() as usize;
    let mut f = vec![0u8; (last + 2) * PS];
    f[4..8].copy_from_slice(&SIGNATURE.to_le_bytes());
    f[0x34..0x38].copy_from_slice(&3u32.to_le_bytes());
    f[0xEC..0xF0].copy_from_slice(&(PS as u32).to_le_bytes());
    for (n, p) in pages {
        let at = (*n as usize + 1) * PS;
        f[at..at + PS].copy_from_slice(p);
    }
    f
}

/// A catalog record: fixed columns 1..9 (object, type, id, type-or-page,
/// space, flags, codepage, root flag, record offset), then the name.
pub(crate) fn catalog_row(
    obj: i32,
    ty: u16,
    id: i32,
    c4: i32,
    codepage: u32,
    offset: u16,
    name: &str,
) -> Vec<u8> {
    let mut r = vec![9, 128, 35, 0];
    r.extend(obj.to_le_bytes());
    r.extend(ty.to_le_bytes());
    r.extend(id.to_le_bytes());
    r.extend(c4.to_le_bytes());
    r.extend(0i32.to_le_bytes());
    r.extend(0u32.to_le_bytes());
    r.extend(codepage.to_le_bytes());
    r.push(0);
    r.extend(offset.to_le_bytes());
    r.extend([0, 0]); // the null bitmap
    r.extend((name.len() as u16).to_le_bytes());
    r.extend(name.as_bytes());
    r
}

/// A value of a fixture table's row.
pub(crate) enum Cell<'a> {
    Int(i32),
    Time(i64),
    Real(f64),
    Text(&'a str),
    Bytes(&'a [u8]),
}

/// A table of a fixture database: columns as (id, JET type, name), and rows
/// as (column id, value). Every column is stored as a tagged column (ids from
/// 256), which the reader treats like any other.
pub(crate) struct FixtureTable<'a> {
    pub name: &'a str,
    pub columns: &'a [(u32, u32, &'a str)],
    pub rows: Vec<Vec<(u32, Cell<'a>)>>,
}

/// A database holding `tables`: the catalog at page 4, each table in one leaf
/// page after it.
pub(crate) fn tagged_database(tables: &[FixtureTable]) -> Vec<u8> {
    let mut catalog: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut pages: Vec<(u32, Vec<u8>)> = Vec::new();
    let key = |n: usize| (0x8000_0000u32 + n as u32).to_be_bytes().to_vec();
    for (t, table) in tables.iter().enumerate() {
        let obj = 10 + t as i32;
        let fdp = 5 + t as u32;
        catalog.push((
            key(catalog.len()),
            catalog_row(obj, 1, obj, fdp as i32, 0, 0, table.name),
        ));
        for &(id, ctype, name) in table.columns {
            let cp = if ctype == 12 || ctype == 10 { 1200 } else { 0 };
            catalog.push((
                key(catalog.len()),
                catalog_row(obj, 2, id as i32, ctype as i32, cp, 0, name),
            ));
        }
        let rows: Vec<(Vec<u8>, Vec<u8>)> = table
            .rows
            .iter()
            .enumerate()
            .map(|(i, cells)| (key(i), tagged_record(cells)))
            .collect();
        pages.push((fdp, page(3, &rows)));
    }
    pages.push((4, page(3, &catalog)));
    file(&pages)
}

/// A record with no fixed or variable column, only tagged ones.
fn tagged_record(cells: &[(u32, Cell)]) -> Vec<u8> {
    let mut cells: Vec<&(u32, Cell)> = cells.iter().collect();
    cells.sort_by_key(|(id, _)| *id);
    let header = 4 * cells.len();
    let mut entries = Vec::new();
    let mut values = Vec::new();
    for (id, cell) in cells {
        let (flag, bytes): (u16, Vec<u8>) = match cell {
            Cell::Int(n) => (0, n.to_le_bytes().to_vec()),
            Cell::Time(t) => (0, t.to_le_bytes().to_vec()),
            Cell::Real(r) => (0, r.to_le_bytes().to_vec()),
            Cell::Bytes(b) => (1, [vec![1], b.to_vec()].concat()),
            Cell::Text(s) => (
                1,
                [
                    vec![1],
                    s.encode_utf16().flat_map(u16::to_le_bytes).collect(),
                ]
                .concat(),
            ),
        };
        entries.extend((*id as u16).to_le_bytes());
        entries.extend(((flag << 14) | (header + values.len()) as u16).to_le_bytes());
        values.extend(bytes);
    }
    let mut r = vec![0, 127, 4, 0];
    r.extend(entries);
    r.extend(values);
    r
}
