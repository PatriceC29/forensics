use super::*;
use crate::datasource::memory::BytesSource;

/// An entry of `data_1`: `key`, the state, the body's size and address.
fn entry(key: &str, state: u32, size: i32, addr: u32) -> Vec<u8> {
    let mut e = vec![0u8; ENTRY];
    e[0..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    e[20..24].copy_from_slice(&state.to_le_bytes());
    e[32..36].copy_from_slice(&(key.len() as u32).to_le_bytes());
    e[44..48].copy_from_slice(&size.to_le_bytes());
    e[60..64].copy_from_slice(&addr.to_le_bytes());
    e[KEY_AT..KEY_AT + key.len()].copy_from_slice(key.as_bytes());
    e
}

fn block_file(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut f = vec![0u8; HEADER as usize];
    f[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    f[4..8].copy_from_slice(&0x20000u32.to_le_bytes());
    f[12..16].copy_from_slice(&(ENTRY as u32).to_le_bytes());
    for e in entries {
        f.extend_from_slice(e);
    }
    f
}

#[test]
fn a_response_is_listed_with_the_file_its_body_is_in() {
    let file = block_file(&[
        entry(
            "https://api.asm.skype.com/v1/objects/0-weu-d9-aa/views/imgpsh_mobile_save_anim",
            0,
            223_583,
            0x8000_0011,
        ),
        // A small body is in the block files.
        entry("https://example.org/small", 0, 83, 0xa001_0067),
        // A response with no body.
        entry("https://example.org/empty", 0, 0, 0),
        // Doomed: deleted, its file still there.
        entry("https://example.org/gone.png", 2, 5000, 0x8000_0012),
        // No key, a key that is not text, a key too long for the entry.
        vec![0u8; ENTRY],
        {
            let mut e = entry("https://example.org/x", 0, 1, 0x8000_0013);
            e[KEY_AT + 3] = 0x01;
            e
        },
        {
            let mut e = entry("https://example.org/y", 0, 1, 0x8000_0014);
            e[32..36].copy_from_slice(&400u32.to_le_bytes());
            e
        },
    ]);
    let found = entries(&BytesSource::new(file));
    let keys: Vec<_> = found.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "https://api.asm.skype.com/v1/objects/0-weu-d9-aa/views/imgpsh_mobile_save_anim",
            "https://example.org/small",
            "https://example.org/empty",
            "https://example.org/gone.png",
        ]
    );
    assert_eq!(found[0].file_name().as_deref(), Some("f_000011"));
    assert_eq!(found[0].body_size, 223_583);
    assert_eq!(found[1].body, Body::Blocks(0xa001_0067));
    // Block file 1, block 0x67 of 256 bytes.
    assert_eq!(
        block_range(0xa001_0067, 83),
        Some((1, HEADER + 0x67 * 256..HEADER + 0x67 * 256 + 83))
    );
    assert_eq!(found[1].file_name(), None);
    assert_eq!(found[2].body, Body::None);
    assert_eq!((found[3].state, found[3].body), (2, Body::External(0x12)));
}

/// A key past the entry's 160 bytes goes on in the blocks that follow it
/// (WhatsApp's media addresses all do); a body bigger than its blocks, or an
/// address that is not of blocks, has no range.
#[test]
fn a_long_key_goes_on_in_the_blocks_after_the_entry() {
    let long = format!(
        "1/0/_dk_https://whatsapp.com https://whatsapp.com https://media.cdn.whatsapp.net/v/t62.7118-24/{}_n.enc?ccb=11-4",
        "1".repeat(200)
    );
    let mut first = vec![0u8; ENTRY * 2];
    first[..ENTRY].copy_from_slice(&entry("", 0, 5000, 0x8000_0020));
    first[32..36].copy_from_slice(&(long.len() as u32).to_le_bytes());
    first[KEY_AT..KEY_AT + long.len()].copy_from_slice(long.as_bytes());
    let file = block_file(&[first, entry("https://example.org/next", 0, 1, 0)]);
    let found = entries(&BytesSource::new(file));
    assert_eq!(found[0].key, long);
    assert_eq!(found[0].body, Body::External(0x20));
    assert_eq!(found.last().unwrap().key, "https://example.org/next");
    assert_eq!(block_range(0xa001_0067, 257), None);
    assert_eq!(block_range(0x8000_0011, 10), None);
    // Four blocks of 4 KiB in `data_3`.
    assert_eq!(
        block_range(0xc303_0458, 16_122).map(|(f, r)| (f, r.end - r.start)),
        Some((3, 16_122))
    );
}

#[test]
fn what_is_not_a_block_file_gives_nothing() {
    assert!(entries(&BytesSource::new(Vec::new())).is_empty());
    assert!(entries(&BytesSource::new(vec![0x41; 20_000])).is_empty());
    // The 1 KiB block file's header: entries of another size.
    let mut f = block_file(&[entry("https://example.org/a", 0, 1, 0)]);
    f[12..16].copy_from_slice(&1024u32.to_le_bytes());
    assert!(entries(&BytesSource::new(f)).is_empty());
}

#[test]
fn a_damaged_block_file_never_panics() {
    let good = block_file(
        &(0..40)
            .map(|i| {
                entry(
                    &format!("https://example.org/{i}"),
                    i % 3,
                    i as i32 * 1000,
                    0x8000_0000 + i,
                )
            })
            .collect::<Vec<_>>(),
    );
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..300 {
        let mut f = good.clone();
        for _ in 0..(round % 40) {
            let at = (next() % f.len() as u64) as usize;
            f[at] = next() as u8;
        }
        if round % 5 == 0 {
            f.truncate((next() % f.len() as u64) as usize);
        }
        let _ = entries(&BytesSource::new(f));
    }
}
