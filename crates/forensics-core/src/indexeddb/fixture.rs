//! A made-up IndexedDB for the tests of what reads one: values written the way
//! V8 writes them, records keyed the way Chromium keys them.

use std::collections::BTreeMap;

use super::{prefix, IndexedDb, NAME, RECORDS, STORE_META};

/// A JavaScript value to write.
pub(crate) enum J {
    S(&'static str),
    Str(String),
    I(i64),
    B(bool),
    D(f64),
    A(Vec<J>),
    O(Vec<(&'static str, J)>),
}

fn varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn text(out: &mut Vec<u8>, s: &str) {
    if s.is_ascii() {
        out.push(b'"');
        varint(out, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    } else {
        out.push(b'S');
        varint(out, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }
}

fn write(out: &mut Vec<u8>, v: &J) {
    match v {
        J::S(s) => text(out, s),
        J::Str(s) => text(out, s),
        J::I(n) => {
            out.push(b'I');
            varint(out, ((n << 1) ^ (n >> 63)) as u64);
        }
        J::B(b) => out.push(if *b { b'T' } else { b'F' }),
        J::D(d) => {
            out.push(b'N');
            out.extend_from_slice(&d.to_le_bytes());
        }
        J::A(items) => {
            out.push(b'A');
            varint(out, items.len() as u64);
            for i in items {
                write(out, i);
            }
            out.push(b'$');
            varint(out, 0);
            varint(out, items.len() as u64);
        }
        J::O(entries) => {
            out.push(b'o');
            for (k, v) in entries {
                text(out, k);
                write(out, v);
            }
            out.push(b'{');
            varint(out, entries.len() as u64);
        }
    }
}

/// A record's value: the record's version, Blink's wrapper, the V8 stream.
fn record(v: &J) -> Vec<u8> {
    let mut out = vec![1, 0xff, 0x15, 0xfe];
    out.extend([0; 12]);
    out.extend([0xff, 0x10]);
    write(&mut out, v);
    out
}

/// The database `database` holding `stores` (name, records).
pub(crate) fn database(database: &str, stores: Stores) -> IndexedDb {
    databases(vec![(database, stores)])
}

/// A store's name and its records.
pub(crate) type Stores<'a> = Vec<(&'a str, Vec<J>)>;

/// Several databases of one origin, each holding its stores.
pub(crate) fn databases(all: Vec<(&str, Stores)>) -> IndexedDb {
    fn utf16be(s: &str) -> Vec<u8> {
        let mut out = vec![s.encode_utf16().count() as u8];
        out.extend(s.encode_utf16().flat_map(u16::to_be_bytes));
        out
    }
    let mut records = BTreeMap::new();
    for (d, (database, stores)) in all.into_iter().enumerate() {
        let db = d as u8 + 2;
        let mut name = prefix(0, 0, 0);
        name.push(NAME);
        name.extend(utf16be("https_web.example_0@1"));
        name.extend(utf16be(database));
        records.insert(name, vec![db]);
        for (n, (store, rows)) in stores.into_iter().enumerate() {
            let id = n as u8 + 1;
            let mut meta = prefix(u64::from(db), 0, 0);
            meta.push(STORE_META);
            meta.extend([id, 0]);
            records.insert(
                meta,
                store.encode_utf16().flat_map(u16::to_be_bytes).collect(),
            );
            for (i, row) in rows.iter().enumerate() {
                let mut key = prefix(u64::from(db), u64::from(id), RECORDS);
                key.extend([0x03, i as u8]);
                records.insert(key, record(row));
            }
        }
    }
    IndexedDb::new(records)
}
