use super::*;

#[test]
fn a_key_is_hashed_from_the_upper_cased_utf16_name() {
    // Test vectors from the reference implementation's own hashing.
    assert_eq!(
        hash_name("subscription"),
        hash_name("SUBSCRIPTION"),
        "case never matters"
    );
    assert_eq!(
        hash_name("__EventFilter"),
        "47C79E62C2227EDD0FF29BF44D87F2FAF9FEDF60A18D9F82597602BD95E20BD3"
    );
    assert_eq!(hash_name("__EventFilter").len(), 64);
}

#[test]
fn a_reference_is_read_from_the_end_of_a_key() {
    let key = "NS_AA/CI_BB/IL_CC.313.3654328068.299";
    let r = parse_reference(key).unwrap();
    assert_eq!((r.page, r.id, r.length), (313, 3654328068, 299));
    // A key with no reference suffix, or a malformed one, is not one.
    assert!(parse_reference("NS_AA/CI_BB/IL").is_none());
    assert!(parse_reference("NS_AA/IL_CC.1.2").is_none());
    assert!(parse_reference("NS_AA/IL_CC.1.2.x").is_none());
    assert!(parse_reference("NS_AA/IL_CC.1.2.3.4").is_none());
}

fn one_mapping(version: u32, entries: &[(u32, u32)]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(0xABCDu32.to_le_bytes());
    b.extend(version.to_le_bytes());
    b.extend([0u8; 8]); // first_id, second_id
    b.extend((entries.len() as u32).to_le_bytes()); // physical_page_count
    b.extend((entries.len() as u32).to_le_bytes()); // mapping_entry_count
    for &(page, used) in entries {
        b.extend(page.to_le_bytes());
        b.extend([0u8; 8]); // crc, free_space
        b.extend(used.to_le_bytes());
        b.extend([0u8; 8]); // first_id, second_id
    }
    b.extend(0u32.to_le_bytes()); // free dwords
    b
}

/// A mapping file: the objects mapping, a footer, the index mapping, a footer.
fn mapping_file(version: u32, objects: &[(u32, u32)], index: &[(u32, u32)]) -> Vec<u8> {
    let mut b = one_mapping(version, objects);
    b.extend(0xDCBAu32.to_le_bytes());
    b.extend(one_mapping(version, index));
    b.extend(0xDCBAu32.to_le_bytes());
    b
}

#[test]
fn the_newest_mapping_is_the_current_one() {
    let old = mapping_file(10, &[(1, 5)], &[(1, 5)]);
    let new = mapping_file(
        20,
        &[(2, 0)],
        &[(7, 3), (0xFFFF_FFFF, 0), (9 | 0x4000_0000, 0)],
    );
    let m = current_mapping(&[&old, &new]).unwrap();
    // The index mapping is the second structure; its first entry's used space
    // is the tree's root page.
    assert_eq!(m.index.root_page, 3);
    assert_eq!(physical_page(&m.index, 0), Some(7));
    // Unmapped, and the two flag bits above the page number masked off.
    assert_eq!(physical_page(&m.index, 1), None);
    assert_eq!(physical_page(&m.index, 2), Some(9));
    assert_eq!(physical_page(&m.index, 99), None);
    // The objects mapping is the first.
    assert_eq!(physical_page(&m.objects, 0), Some(2));
}

#[test]
fn a_string_is_read_as_latin1_or_utf16_by_its_flag() {
    let mut data = vec![0u8];
    data.extend(b"abc\0");
    let utf16_at = data.len() as u32;
    data.push(1);
    data.extend("é!".encode_utf16().flat_map(u16::to_le_bytes));
    data.extend([0, 0]);
    assert_eq!(get_string(&data, 0).as_deref(), Some("abc"));
    assert_eq!(get_string(&data, utf16_at).as_deref(), Some("é!"));
    assert!(get_string(&data, 9999).is_none());
    data[0] = 7;
    assert!(get_string(&data, 0).is_none());
}

#[test]
fn damaged_input_never_panics() {
    let garbage: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0xFF; 100],
        vec![0u8; PAGE_SIZE],
        (0..PAGE_SIZE * 3).map(|i| (i * 31) as u8).collect(),
    ];
    for g in &garbage {
        let _ = parse_index_page(g);
        let _ = parse_class_definition(g);
        let _ = parse_mapping(g);
        let _ = decode_instance(g, &[]);
        let _ = Cim::open(g, g, &[g]);
    }
    // A page claiming an absurd record count.
    let mut page = vec![0u8; PAGE_SIZE];
    page[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse_index_page(&page).is_none());
    // A mapping claiming more entries than the file holds.
    let mut map = mapping_file(1, &[(1, 0)], &[(1, 0)]);
    map[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse_mapping(&map).is_none());
    // A record spanning an endless chain of pages is refused, not followed.
    let pair = current_mapping(&[&mapping_file(1, &[(0, 0)], &[(0, 0)])]).unwrap();
    let mapping = pair.objects;
    let objects = vec![0u8; PAGE_SIZE];
    let r = Reference {
        page: 0,
        id: 1,
        length: u32::MAX,
    };
    assert!(object_bytes(&objects, &mapping, &r).is_none());
}

/// `FORENSICS_CIM_DIR`: a folder with a real `INDEX.BTR`, `OBJECTS.DATA` and
/// `MAPPING1..3.MAP` (`wbem\Repository` of a Windows volume).
#[test]
#[ignore]
fn real_repository_subscriptions() {
    let Ok(dir) = std::env::var("FORENSICS_CIM_DIR") else {
        return;
    };
    let read = |name: &str| std::fs::read(format!("{dir}/{name}")).unwrap();
    let (index, objects) = (read("INDEX.BTR"), read("OBJECTS.DATA"));
    let maps = [
        read("MAPPING1.MAP"),
        read("MAPPING2.MAP"),
        read("MAPPING3.MAP"),
    ];
    let refs: Vec<&[u8]> = maps.iter().map(Vec::as_slice).collect();
    let cim = Cim::open(&index, &objects, &refs).unwrap();
    for class in [
        "__EventFilter",
        "__FilterToConsumerBinding",
        "CommandLineEventConsumer",
        "ActiveScriptEventConsumer",
        "NTEventLogEventConsumer",
        "SMTPEventConsumer",
        "LogFileEventConsumer",
    ] {
        let found = cim.instances("root\\subscription", class);
        eprintln!("{class}: {} instance(s)", found.len());
        for i in &found {
            let mut keys: Vec<_> = i.iter().collect();
            keys.sort_by_key(|(k, _)| k.to_string());
            eprintln!("   {keys:?}");
        }
    }
}

/// `FORENSICS_CIM_DIR`: the real repository with random bytes of each file
/// overwritten (and truncations) never panics nor runs away.
#[test]
#[ignore]
fn real_repository_survives_mutation() {
    let Ok(dir) = std::env::var("FORENSICS_CIM_DIR") else {
        return;
    };
    let names = [
        "INDEX.BTR",
        "OBJECTS.DATA",
        "MAPPING1.MAP",
        "MAPPING2.MAP",
        "MAPPING3.MAP",
    ];
    let files: Vec<Vec<u8>> = names
        .iter()
        .map(|n| std::fs::read(format!("{dir}/{n}")).unwrap())
        .collect();
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for round in 0..60 {
        let mut f = files.clone();
        let which = (next() % 5) as usize;
        for _ in 0..(1 + next() % 200) {
            let at = (next() as usize) % f[which].len();
            f[which][at] = next() as u8;
        }
        if round % 7 == 0 {
            let cut = (next() as usize) % f[which].len();
            f[which].truncate(cut);
        }
        let maps: Vec<&[u8]> = f[2..].iter().map(Vec::as_slice).collect();
        if let Some(cim) = Cim::open(&f[0], &f[1], &maps) {
            let _ = cim.instances("root\\subscription", "__EventFilter");
            let _ = cim.instances("root\\subscription", "__FilterToConsumerBinding");
        }
    }
}

#[test]
fn a_record_that_runs_into_the_next_page_is_read_whole() {
    // Page 0: a table of contents (record 7 at offset 0x100, 9 000 bytes: more
    // than the room left in the page), then the record's first bytes; page 1
    // carries on.
    let mut objects = vec![0u8; 2 * PAGE_SIZE];
    objects[0..4].copy_from_slice(&7u32.to_le_bytes());
    objects[4..8].copy_from_slice(&0x100u32.to_le_bytes());
    objects[8..12].copy_from_slice(&9000u32.to_le_bytes());
    for (i, b) in objects[0x100..].iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let mapping = Mapping {
        entries: vec![Some(0), Some(1)],
        root_page: 0,
    };
    let r = Reference {
        page: 0,
        id: 7,
        length: 9000,
    };
    let got = object_bytes(&objects, &mapping, &r).unwrap();
    assert_eq!(got.len(), 9000);
    assert_eq!(got[..], objects[0x100..0x100 + 9000]);
    // A length the table of contents does not cover is refused, not read past.
    let too_long = Reference { length: 9001, ..r };
    assert!(object_bytes(&objects, &mapping, &too_long).is_none());
}

#[test]
fn an_offset_past_a_pages_byte_pool_never_panics() {
    let mut page = vec![0u8; PAGE_SIZE];
    // Header, then tables whose string offset is 0xFFFF.
    page[..16].fill(0xFF);
    for cut in 0..200 {
        let _ = parse_index_page(&page[..PAGE_SIZE - cut]);
    }
}

/// An index page of one-part `keys` and `children` (logical pages).
fn index_page(keys: &[&str], children: &[u32]) -> Vec<u8> {
    let n = keys.len();
    let mut p = vec![0u8; 16];
    p.extend((n as u32).to_le_bytes());
    p.extend(vec![0u8; 4 * n]);
    for c in children {
        p.extend(c.to_le_bytes());
    }
    for i in 0..n {
        p.extend(((2 * i) as u16).to_le_bytes());
    }
    p.extend(((2 * n) as u16).to_le_bytes());
    for i in 0..n {
        p.extend(1u16.to_le_bytes());
        p.extend((i as u16).to_le_bytes());
    }
    p.extend((n as u16).to_le_bytes());
    let mut data = Vec::new();
    for k in keys {
        p.extend((data.len() as u16).to_le_bytes());
        data.extend(k.as_bytes());
        data.push(0);
    }
    p.extend((data.len() as u16).to_le_bytes());
    p.extend(data);
    p.resize(PAGE_SIZE, 0);
    p
}

/// A matching key's left child holds smaller keys that may match too:
/// they are found, not only the keys after it.
#[test]
fn the_keys_left_of_a_match_are_found() {
    let none = 0xFFFF_FFFF;
    let pages = [
        index_page(&["NS_1/CI_2/IL_m"], &[1, none]),
        index_page(&["NS_1/CI_2/IL_a"], &[none, none]),
    ];
    let mapping = Mapping {
        entries: vec![Some(0), Some(1)],
        root_page: 0,
    };
    let objects = |n: u32| pages.get(n as usize).cloned();
    let mut found = lookup_prefix(&objects, &mapping, "NS_1/CI_2/IL_", 0);
    found.sort();
    assert_eq!(found, ["NS_1/CI_2/IL_a", "NS_1/CI_2/IL_m"]);
}
