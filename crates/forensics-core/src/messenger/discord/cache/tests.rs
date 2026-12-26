use super::*;

/// An `EntryStore` of 256 bytes.
fn entry(state: i32, key: &[u8], sizes: [i32; 4], addrs: [u32; 4]) -> Vec<u8> {
    let mut e = vec![0u8; 256];
    e[20..24].copy_from_slice(&state.to_le_bytes());
    e[32..36].copy_from_slice(&(key.len() as i32).to_le_bytes());
    for (i, s) in sizes.iter().enumerate() {
        e[40 + i * 4..44 + i * 4].copy_from_slice(&s.to_le_bytes());
    }
    for (i, a) in addrs.iter().enumerate() {
        e[56 + i * 4..60 + i * 4].copy_from_slice(&a.to_le_bytes());
    }
    e[96..96 + key.len()].copy_from_slice(key);
    e
}

/// An address: initialized, kind (0 external, 3 = 1 KiB block), file, block.
fn addr(kind: u32, file: u32, block: u32) -> u32 {
    0x8000_0000 | (kind << 28) | (file << 16) | block
}

const HEADERS: &[u8] = b"HTTP/1.1 200 \0Content-Type: image/webp\0Content-Length: 5\0\0";

fn files(entries: &[Vec<u8>]) -> HashMap<u32, Vec<u8>> {
    let mut data1 = vec![0u8; HEADER];
    for e in entries {
        data1.extend(e);
    }
    // `data_2` holds 1 KiB blocks: the headers are in block 0.
    let mut data2 = vec![0u8; HEADER + 1024];
    data2[HEADER..HEADER + HEADERS.len()].copy_from_slice(HEADERS);
    HashMap::from([(1, data1), (2, data2)])
}

#[test]
fn an_attachments_entry_gives_its_channel_name_type_and_file() {
    let key = b"1/0/https://media.discordapp.net/attachments/123/456/IMG_1.png?ex=1&format=webp";
    let e = entry(
        0,
        key,
        [HEADERS.len() as i32, 5, 0, 0],
        [addr(3, 2, 0), 0x8000_0000 | 0x9b, 0, 0],
    );
    let found = attachments(&files(&[e]));
    assert_eq!(found.len(), 1);
    let c = &found[0];
    assert_eq!((c.channel.as_str(), c.attachment.as_str()), ("123", "456"));
    assert_eq!(c.name.as_deref(), Some("IMG_1.png"));
    assert_eq!(c.content_type.as_deref(), Some("image/webp"));
    assert_eq!(c.file, Some(0x9b));
    assert!(c.live);
}

#[test]
fn what_is_not_an_attachment_or_not_an_entry_is_left() {
    let avatar = entry(
        0,
        b"1/0/https://cdn.discordapp.com/avatars/1/2.png",
        [0, 5, 0, 0],
        [0, 0x8000_0001, 0, 0],
    );
    let evicted = entry(
        1,
        b"1/0/https://cdn.discordapp.com/attachments/1/2/a.png",
        [0, 5, 0, 0],
        [0, 0x8000_0001, 0, 0],
    );
    let bad_state = entry(
        9,
        b"1/0/https://cdn.discordapp.com/attachments/1/2/a.png",
        [0, 5, 0, 0],
        [0, 0x8000_0001, 0, 0],
    );
    let no_body = entry(
        0,
        b"1/0/https://cdn.discordapp.com/attachments/1/2/a.png",
        [0, 0, 0, 0],
        [0, 0, 0, 0],
    );
    let found = attachments(&files(&[avatar, evicted, bad_state, no_body]));
    // Only the evicted one is an attachment with a body (not live).
    assert_eq!(found.len(), 1);
    assert!(!found[0].live);
    // The body of a block file is not an external file.
    let inside = entry(
        0,
        b"1/0/https://cdn.discordapp.com/attachments/1/2/a.png",
        [0, 5, 0, 0],
        [0, addr(4, 3, 7), 0, 0],
    );
    assert_eq!(attachments(&files(&[inside]))[0].file, None);
}

#[test]
fn damaged_block_files_never_panic() {
    let key = b"1/0/https://media.discordapp.net/attachments/123/456/IMG_1.png?ex=1";
    let e = entry(
        0,
        key,
        [HEADERS.len() as i32, 5, 0, 0],
        [addr(3, 2, 0), 0x8000_0000 | 1, 0, 0],
    );
    let good = files(&[e.clone(), e]);
    for cut in (0..good[&1].len()).step_by(97) {
        for corrupt in [false, true] {
            let mut data1 = good[&1][..cut].to_vec();
            if corrupt {
                if let Some(b) = data1.get_mut(HEADER + 40 + cut % 200) {
                    *b = 0xFF;
                }
            }
            let mut map = good.clone();
            map.insert(1, data1);
            let r = std::panic::catch_unwind(|| attachments(&map));
            assert!(r.is_ok(), "cut at {cut}");
        }
    }
    // An address past the file, a huge size, a long key pointing nowhere.
    let wild = entry(
        0,
        &[b'x'; 160],
        [i32::MAX, i32::MAX, 0, 0],
        [0xFFFF_FFFF, 0xFFFF_FFFF, 0, 0],
    );
    let mut long = wild.clone();
    long[32..36].copy_from_slice(&4000i32.to_le_bytes());
    long[36..40].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let _ = attachments(&files(&[wild, long]));
}

/// A key past the entry's 160 bytes goes on in the blocks after it.
#[test]
fn a_long_key_goes_on_in_the_following_blocks() {
    let key = format!(
        "1/0/https://media.discordapp.net/attachments/123/456/{}.png?ex=1&hm={}",
        "n".repeat(30),
        "f".repeat(120)
    );
    assert!(key.len() > 160 && key.len() < 400);
    let mut e = entry(
        0,
        &key.as_bytes()[..160],
        [HEADERS.len() as i32, 5, 0, 0],
        [addr(3, 2, 0), 0x8000_0000 | 3, 0, 0],
    );
    e[32..36].copy_from_slice(&(key.len() as i32).to_le_bytes());
    // The rest of the key, in the next block.
    let mut next = vec![0u8; 256];
    next[..key.len() - 160].copy_from_slice(&key.as_bytes()[160..]);
    let found = attachments(&files(&[e, next]));
    assert_eq!(found[0].channel, "123");
    assert_eq!(found[0].file, Some(3));
}
