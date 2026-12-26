use super::*;
use crate::datasource::memory::BytesSource;

fn source(bytes: Vec<u8>) -> Arc<dyn DataSource> {
    Arc::new(BytesSource::new(bytes))
}

fn put(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

/// A 64-bit header of a dump of `kind` (1 complete, 6 kernel bitmap), built on
/// what a real one holds: `PAGE` in the free space, the fields at their offsets.
fn header64(kind: u32) -> Vec<u8> {
    let mut h = Vec::new();
    for _ in 0..0x2000 / 4 {
        h.extend_from_slice(b"PAGE");
    }
    put(&mut h, 0, b"PAGEDU64");
    put(&mut h, 8, &0xfu32.to_le_bytes());
    put(&mut h, 12, &22621u32.to_le_bytes());
    put(&mut h, 0x10, &0x123456000u64.to_le_bytes());
    put(&mut h, 0x20, &0xfffff80612345670u64.to_le_bytes());
    put(&mut h, 0x30, &0x8664u32.to_le_bytes());
    put(&mut h, 0x34, &6u32.to_le_bytes());
    put(&mut h, 0x38, &0x1au32.to_le_bytes());
    put(&mut h, 0x40, &0x61941u64.to_le_bytes());
    put(&mut h, 0xf98, &kind.to_le_bytes());
    // 0 = the file is not said to be short (set to the file's size by the tests that care).
    put(&mut h, 0xfa0, &0u64.to_le_bytes());
    put(&mut h, 0xfa8, &133_444_736_004_341_954u64.to_le_bytes());
    h
}

fn set_progress(h: &mut [u8], percent: u32) {
    let text = format!("Dumping physical memory to disk: {percent:>3}% ");
    put(h, 0x1048, text.as_bytes());
}

/// A page whose every byte is `n`.
fn page(n: u8) -> Vec<u8> {
    vec![n; 4096]
}

/// A kernel bitmap dump holding the frames in `frames`, a page each.
fn bitmap_dump(frames: &[u64], bits: u64) -> Vec<u8> {
    let mut h = header64(6);
    let bytes = bits.div_ceil(8) as usize;
    let first = 0x2000 + 0x38 + bytes.div_ceil(0x1000) * 0x1000;
    let mut bitmap = vec![0u8; bytes];
    for f in frames {
        bitmap[(f / 8) as usize] |= 1 << (f % 8);
    }
    let mut bm = vec![0u8; 0x38];
    put(&mut bm, 0, b"SDMPDUMP");
    put(&mut bm, 0x20, &(first as u64).to_le_bytes());
    put(&mut bm, 0x28, &(frames.len() as u64).to_le_bytes());
    put(&mut bm, 0x30, &bits.to_le_bytes());
    h.truncate(0x2000);
    h.extend_from_slice(&bm);
    h.extend_from_slice(&bitmap);
    h.resize(first, 0);
    for (i, _) in frames.iter().enumerate() {
        h.extend_from_slice(&page(i as u8 + 1));
    }
    h
}

fn read_all(m: &PhysicalMemory, at: u64, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    let mut got = 0;
    while got < len {
        let n = m.read_at(at + got as u64, &mut b[got..]).unwrap();
        if n == 0 {
            break;
        }
        got += n;
    }
    b.truncate(got);
    b
}

#[test]
fn a_kernel_bitmap_dump_gives_its_pages_at_their_physical_addresses() {
    // Frames 1, 2, 3 (one stretch), 9 and 12; 16 frames in the bitmap.
    let file = bitmap_dump(&[1, 2, 3, 9, 12], 16);
    let src = source(file);
    let image = open(&src).unwrap();
    assert_eq!(image.format, Format::WindowsCrash64);
    assert!(image.incomplete.is_none(), "{:?}", image.warnings);
    assert_eq!(image.runs.len(), 3);
    assert_eq!(image.runs[0].address, 0x1000);
    assert_eq!(image.runs[0].len, 3 * 4096);
    assert_eq!(image.top(), 13 * 4096);
    let fact = |k: &str| {
        image
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.text())
    };
    assert_eq!(fact("memoryBuild").as_deref(), Some("22621"));
    assert_eq!(fact("memoryArchitecture").as_deref(), Some("AMD64"));
    assert_eq!(fact("memoryBugcheck").as_deref(), Some("0x1a"));
    assert_eq!(
        fact("memoryDumpType").as_deref(),
        Some("kernel (bitmap) (6)")
    );
    assert_eq!(
        fact("memorySystemTime").as_deref(),
        Some("2023-11-14 22:13:20")
    );
    assert_eq!(fact("memoryPages").as_deref(), Some("5"));

    let memory = PhysicalMemory::new(Arc::clone(&src), image.runs.clone(), "m");
    assert_eq!(memory.len(), 13 * 4096);
    // Frame 0 is a hole, frame 1 the first page, frame 4 a hole, frame 9 the fourth.
    assert!(read_all(&memory, 0, 4096).iter().all(|b| *b == 0));
    assert!(read_all(&memory, 0x1000, 4096).iter().all(|b| *b == 1));
    assert!(read_all(&memory, 0x3000, 4096).iter().all(|b| *b == 3));
    assert!(read_all(&memory, 0x4000, 4096).iter().all(|b| *b == 0));
    assert!(read_all(&memory, 9 * 4096, 4096).iter().all(|b| *b == 4));
    assert!(read_all(&memory, 12 * 4096, 4096).iter().all(|b| *b == 5));
    // A read across a run, a hole and a run.
    let across = read_all(&memory, 0x3ff0, 0x20);
    assert!(across[..0x10].iter().all(|b| *b == 3) && across[0x10..].iter().all(|b| *b == 0));
    // Past the end: nothing.
    assert_eq!(memory.read_at(13 * 4096, &mut [0u8; 4]).unwrap(), 0);
}

#[test]
fn a_dump_whose_writing_stopped_says_so_and_offers_the_part_written() {
    // 100 frames present, the header saying the writing stopped at 40 %.
    let frames: Vec<u64> = (0..100).collect();
    let mut file = bitmap_dump(&frames, 128);
    set_progress(&mut file, 40);
    let src = source(file);
    let image = open(&src).unwrap();
    let inc = image.incomplete.as_ref().expect("incomplete");
    assert_eq!(inc.percent, Some(40));
    // 40 % of 100 pages: the first 40 frames are memory.
    assert_eq!(inc.written_until, Some(40 * 4096));
    assert!(
        image.warnings.iter().any(|w| w.contains("stopped at 40 %")),
        "{:?}",
        image.warnings
    );
    let written = image.written_runs().unwrap();
    assert_eq!(written.iter().map(|r| r.len).sum::<u64>(), 40 * 4096);
    // A complete one (100 %) is not flagged.
    let mut whole = bitmap_dump(&frames, 128);
    set_progress(&mut whole, 100);
    assert!(open(&source(whole)).unwrap().incomplete.is_none());
}

#[test]
fn a_dump_cut_short_keeps_the_pages_that_are_in_the_file() {
    let frames: Vec<u64> = (0..50).collect();
    let mut file = bitmap_dump(&frames, 64);
    // The copy stopped in the 31st page.
    let keep = file.len() - 19 * 4096 - 100;
    file.truncate(keep);
    let image = open(&source(file)).unwrap();
    let inc = image.incomplete.as_ref().unwrap();
    assert_eq!(inc.missing_pages, 20);
    assert_eq!(image.runs.iter().map(|r| r.len).sum::<u64>(), 30 * 4096);
}

#[test]
fn a_complete_dump_gives_the_runs_its_header_lists() {
    let mut h = header64(1);
    // Two runs: 2 pages at 0x1000 and 3 pages at 0x100000.
    put(&mut h, 0x88, &2u32.to_le_bytes());
    put(&mut h, 0x90, &5u64.to_le_bytes());
    put(&mut h, 0x98, &1u64.to_le_bytes());
    put(&mut h, 0xa0, &2u64.to_le_bytes());
    put(&mut h, 0xa8, &0x100u64.to_le_bytes());
    put(&mut h, 0xb0, &3u64.to_le_bytes());
    for n in 1..=5 {
        h.extend_from_slice(&page(n));
    }
    set_progress(&mut h, 100);
    let src = source(h);
    let image = open(&src).unwrap();
    assert!(image.incomplete.is_none(), "{:?}", image.warnings);
    assert_eq!(
        image.runs,
        [
            Run {
                address: 0x1000,
                len: 0x2000,
                offset: 0x2000
            },
            Run {
                address: 0x10_0000,
                len: 0x3000,
                offset: 0x4000
            },
        ]
    );
    let memory = PhysicalMemory::new(src, image.runs.clone(), "m");
    assert!(read_all(&memory, 0x10_0000, 4096).iter().all(|b| *b == 3));
    // A header listing absurd runs is not believed, and nothing panics.
    let mut bad = header64(1);
    put(&mut bad, 0x88, &0xffff_ffffu32.to_le_bytes());
    let image = open(&source(bad)).unwrap();
    assert!(image.runs.is_empty());
    assert!(!image.warnings.is_empty());
}

#[test]
fn a_lime_image_gives_its_segments() {
    let seg = |first: u64, data: &[u8]| {
        let mut s = vec![0u8; 32];
        put(&mut s, 0, b"EMiL");
        put(&mut s, 4, &1u32.to_le_bytes());
        put(&mut s, 8, &first.to_le_bytes());
        put(&mut s, 16, &(first + data.len() as u64 - 1).to_le_bytes());
        s.extend_from_slice(data);
        s
    };
    let mut file = seg(0x1000, &[7u8; 0x1000]);
    file.extend(seg(0x10_0000, &[8u8; 0x2000]));
    let src = source(file.clone());
    let image = open(&src).unwrap();
    assert_eq!(image.format, Format::Lime);
    assert!(image.incomplete.is_none());
    assert_eq!(image.runs.len(), 2);
    assert_eq!(image.top(), 0x10_2000);
    let memory = PhysicalMemory::new(src, image.runs.clone(), "m");
    assert!(read_all(&memory, 0x10_1000, 16).iter().all(|b| *b == 8));
    // Cut inside the second segment.
    file.truncate(file.len() - 0x800);
    let image = open(&source(file)).unwrap();
    assert!(image.incomplete.is_some());
    assert_eq!(image.runs[1].len, 0x1800);
    // A segment ending at the last address (its end is no address): not
    // taken, no panic computing the space's length.
    let mut last = vec![0u8; 32];
    put(&mut last, 0, b"EMiL");
    put(&mut last, 4, &1u32.to_le_bytes());
    put(&mut last, 8, &u64::MAX.to_le_bytes());
    put(&mut last, 16, &u64::MAX.to_le_bytes());
    last.push(1);
    let image = open(&source(last)).unwrap();
    assert!(image.runs.is_empty());
    let _ = image.top();
}

/// A minidump of `streams` (type, bytes), the memory behind a `Memory64List`.
fn minidump(streams: &[(u32, Vec<u8>)], memory: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let dir = 32usize;
    // The directory has one stream more than `streams`: the Memory64List.
    let mut body_at = dir + (streams.len() + 1) * 12;
    let mut out = vec![0u8; body_at];
    put(&mut out, 0, b"MDMP");
    put(&mut out, 4, &0xa793u32.to_le_bytes());
    put(&mut out, 8, &((streams.len() + 1) as u32).to_le_bytes());
    put(&mut out, 12, &(dir as u32).to_le_bytes());
    put(&mut out, 20, &1_700_000_000u32.to_le_bytes());
    let mut entries = Vec::new();
    for (kind, bytes) in streams {
        entries.push((*kind, body_at as u32, bytes.len() as u32));
        out.extend_from_slice(bytes);
        body_at += bytes.len();
    }
    // The Memory64List: count, base RVA, descriptors; the bytes after it.
    let mut list = Vec::new();
    list.extend_from_slice(&(memory.len() as u64).to_le_bytes());
    let list_len = 16 + memory.len() * 16;
    list.extend_from_slice(&((body_at + list_len) as u64).to_le_bytes());
    for (a, d) in memory {
        list.extend_from_slice(&a.to_le_bytes());
        list.extend_from_slice(&(d.len() as u64).to_le_bytes());
    }
    entries.push((9, body_at as u32, list.len() as u32));
    out.extend_from_slice(&list);
    for (_, d) in memory {
        out.extend_from_slice(d);
    }
    for (i, (kind, rva, size)) in entries.iter().enumerate() {
        put(&mut out, dir + i * 12, &kind.to_le_bytes());
        put(&mut out, dir + i * 12 + 4, &size.to_le_bytes());
        put(&mut out, dir + i * 12 + 8, &rva.to_le_bytes());
    }
    out
}

#[test]
fn a_minidump_gives_its_system_modules_exception_and_ranges() {
    // System: AMD64, 8 processors, workstation, 10.0.19045.
    let mut system = vec![0u8; 56];
    put(&mut system, 0, &9u16.to_le_bytes());
    system[6] = 8;
    system[7] = 1;
    put(&mut system, 8, &10u32.to_le_bytes());
    put(&mut system, 16, &19045u32.to_le_bytes());
    // Exception: thread 7, access violation at 0x7ff612345678.
    let mut exc = vec![0u8; 168];
    put(&mut exc, 0, &7u32.to_le_bytes());
    put(&mut exc, 8, &0xc000_0005u32.to_le_bytes());
    put(&mut exc, 24, &0x7ff6_1234_5678u64.to_le_bytes());
    // One module: its name is a MINIDUMP_STRING placed after the streams.
    let module = |name_rva: u32| {
        let mut m = vec![0u8; 4 + 108];
        put(&mut m, 0, &1u32.to_le_bytes());
        put(&mut m, 4, &0x7ff6_0000_0000u64.to_le_bytes());
        put(&mut m, 12, &0x5000u32.to_le_bytes());
        put(&mut m, 20, &1_600_000_000u32.to_le_bytes());
        put(&mut m, 24, &name_rva.to_le_bytes());
        put(&mut m, 28, &0xfeef_04bdu32.to_le_bytes());
        put(&mut m, 36, &((1u32 << 16) | 2).to_le_bytes());
        put(&mut m, 40, &((3u32 << 16) | 4).to_le_bytes());
        m
    };
    let name: Vec<u8> = "C:\\x\\a.exe"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut string = (name.len() as u32).to_le_bytes().to_vec();
    string.extend(name);
    // The string goes last: its RVA is known once the rest is laid out.
    let streams = |rva: u32| vec![(7u32, system.clone()), (6, exc.clone()), (4, module(rva))];
    let provisional = minidump(
        &streams(0),
        &[(0x1000, vec![5u8; 64]), (0x9000, vec![6u8; 32])],
    );
    let rva = provisional.len() as u32;
    let mut file = minidump(
        &streams(rva),
        &[(0x1000, vec![5u8; 64]), (0x9000, vec![6u8; 32])],
    );
    file.extend_from_slice(&string);
    let src = source(file.clone());
    let image = open(&src).unwrap();
    assert_eq!(image.format, Format::Minidump);
    assert!(image.incomplete.is_none(), "{:?}", image.warnings);
    let fact = |k: &str| {
        image
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.text())
    };
    assert_eq!(fact("minidumpArchitecture").as_deref(), Some("AMD64"));
    assert_eq!(fact("minidumpWindows").as_deref(), Some("10.0.19045"));
    assert_eq!(fact("minidumpExceptionCode").as_deref(), Some("0xc0000005"));
    assert_eq!(
        fact("minidumpExceptionAddress").as_deref(),
        Some("0x7ff612345678")
    );
    assert_eq!(fact("minidumpTime").as_deref(), Some("2023-11-14 22:13:20"));
    let dump = image.minidump.as_ref().unwrap();
    assert_eq!(dump.modules.len(), 1);
    assert_eq!(dump.modules[0].name, "C:\\x\\a.exe");
    assert_eq!(dump.modules[0].version.as_deref(), Some("1.2.3.4"));
    assert_eq!(dump.ranges.len(), 2);
    assert_eq!(dump.ranges[0].address, 0x1000);
    let r = dump.ranges[1];
    assert_eq!(read(&src, r.offset, r.len), vec![6u8; 32]);
    // Cut inside the second range: said, and the first range is kept.
    file.truncate(file.len() - string_len(&string) - 10);
    let image = open(&source(file)).unwrap();
    assert!(image.incomplete.is_some(), "{:?}", image.warnings);
    assert_eq!(image.minidump.as_ref().unwrap().ranges.len(), 2);
}

/// A `MINIDUMP_STRING`.
fn minidump_string(text: &str) -> Vec<u8> {
    let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut out = (units.len() as u32).to_le_bytes().to_vec();
    out.extend(units);
    out.extend([0, 0]);
    out
}

#[test]
fn a_minidump_gives_its_symbols_registers_handles_and_protections() {
    let mut system = vec![0u8; 56];
    put(&mut system, 0, &9u16.to_le_bytes());
    // What follows the streams: strings, a CodeView record, a context.
    let mut tail = Vec::new();
    let mut at = |bytes: Vec<u8>| {
        let rva = tail.len() as u32;
        tail.extend(bytes);
        rva
    };
    let module_name = at(minidump_string("C:\\x\\a.dll"));
    let mut cv = b"RSDS".to_vec();
    cv.extend(0x0123_4567u32.to_le_bytes());
    cv.extend(0x89abu16.to_le_bytes());
    cv.extend(0xcdefu16.to_le_bytes());
    cv.extend([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    cv.extend(7u32.to_le_bytes());
    cv.extend(b"a.pdb\0");
    let cv_len = cv.len() as u32;
    let cv_at = at(cv);
    let mut ctx = vec![0u8; 0x100];
    put(&mut ctx, 0xf8, &0x7ff6_0000_1234u64.to_le_bytes());
    put(&mut ctx, 0x98, &0x00d3_0000u64.to_le_bytes());
    let ctx_at = at(ctx);
    let gone = at(minidump_string("C:\\x\\gone.dll"));
    let kind = at(minidump_string("Mutant"));
    let object = at(minidump_string("\\BaseNamedObjects\\lock"));
    let build = |base: u32| {
        let mut module = vec![0u8; 4 + 108];
        put(&mut module, 0, &1u32.to_le_bytes());
        put(&mut module, 4, &0x7ff6_0000_0000u64.to_le_bytes());
        put(&mut module, 12, &0x5000u32.to_le_bytes());
        put(&mut module, 24, &(base + module_name).to_le_bytes());
        put(&mut module, 80, &cv_len.to_le_bytes());
        put(&mut module, 84, &(base + cv_at).to_le_bytes());
        let mut threads = vec![0u8; 4 + 48];
        put(&mut threads, 0, &1u32.to_le_bytes());
        put(&mut threads, 4, &77u32.to_le_bytes());
        put(&mut threads, 4 + 40, &0x100u32.to_le_bytes());
        put(&mut threads, 4 + 44, &(base + ctx_at).to_le_bytes());
        let mut unloaded = vec![0u8; 12 + 24];
        put(&mut unloaded, 0, &12u32.to_le_bytes());
        put(&mut unloaded, 4, &24u32.to_le_bytes());
        put(&mut unloaded, 8, &1u32.to_le_bytes());
        put(&mut unloaded, 12, &0x7ff6_1000_0000u64.to_le_bytes());
        put(&mut unloaded, 12 + 8, &0x2000u32.to_le_bytes());
        put(&mut unloaded, 12 + 20, &(base + gone).to_le_bytes());
        let mut handles = vec![0u8; 16 + 32];
        put(&mut handles, 0, &16u32.to_le_bytes());
        put(&mut handles, 4, &32u32.to_le_bytes());
        put(&mut handles, 8, &1u32.to_le_bytes());
        put(&mut handles, 16, &0x44u64.to_le_bytes());
        put(&mut handles, 16 + 8, &(base + kind).to_le_bytes());
        put(&mut handles, 16 + 12, &(base + object).to_le_bytes());
        put(&mut handles, 16 + 20, &0x1f0001u32.to_le_bytes());
        // Two regions: private rwx commit (what injected code looks like), an image.
        let mut regions = vec![0u8; 16 + 96];
        put(&mut regions, 0, &16u32.to_le_bytes());
        put(&mut regions, 4, &48u32.to_le_bytes());
        put(&mut regions, 8, &2u64.to_le_bytes());
        for (i, (base_address, state, protect, kind)) in [
            (0x2_0000u64, 0x1000u32, 0x40u32, 0x2_0000u32),
            (0x7ff6_0000_0000, 0x1000, 0x20, 0x100_0000),
        ]
        .into_iter()
        .enumerate()
        {
            let e = 16 + i * 48;
            put(&mut regions, e, &base_address.to_le_bytes());
            put(&mut regions, e + 24, &0x1000u64.to_le_bytes());
            put(&mut regions, e + 32, &state.to_le_bytes());
            put(&mut regions, e + 36, &protect.to_le_bytes());
            put(&mut regions, e + 40, &kind.to_le_bytes());
        }
        let mut times = vec![0u8; 12 + 64];
        put(&mut times, 0, &12u32.to_le_bytes());
        put(&mut times, 4, &64u32.to_le_bytes());
        put(&mut times, 8, &1u32.to_le_bytes());
        put(&mut times, 12, &77u32.to_le_bytes());
        // 2023-11-14 22:13:20 UTC as a FILETIME.
        put(
            &mut times,
            12 + 16,
            &((1_700_000_000u64 + 11_644_473_600) * 10_000_000).to_le_bytes(),
        );
        put(&mut times, 12 + 48, &0x7ff6_0000_4000u64.to_le_bytes());
        vec![
            (7u32, system.clone()),
            (4, module),
            (3, threads),
            (14, unloaded),
            (12, handles),
            (16, regions),
            (17, times),
            (10, b"seized on site\0".to_vec()),
        ]
    };
    let memory = [(0x1000u64, vec![5u8; 16])];
    let base = minidump(&build(0), &memory).len() as u32;
    let mut file = minidump(&build(base), &memory);
    file.extend_from_slice(&tail);
    // Damaged at every length and with a byte struck in each place: never a panic.
    for cut in (0..file.len()).step_by(7) {
        let _ = open(&source(file[..cut].to_vec()));
    }
    for at in (32..file.len().min(1500)).step_by(3) {
        let mut hurt = file.clone();
        hurt[at] = 0xff;
        let _ = open(&source(hurt));
    }
    let image = open(&source(file)).unwrap();
    let dump = image.minidump.as_ref().unwrap();
    let pdb = dump.modules[0].pdb.as_ref().expect("the CodeView record");
    assert_eq!(pdb.name, "a.pdb");
    assert_eq!(pdb.key(), "0123456789ABCDEF0123456789ABCDEF7");
    let t = &dump.threads[0];
    assert_eq!(t.instruction, Some(0x7ff6_0000_1234));
    assert_eq!(t.stack_pointer, Some(0xd3_0000));
    assert_eq!(t.created.as_deref(), Some("2023-11-14 22:13:20"));
    assert_eq!(t.start_address, Some(0x7ff6_0000_4000));
    assert_eq!(dump.unloaded[0].name, "C:\\x\\gone.dll");
    assert_eq!(dump.handles[0].kind, "Mutant");
    assert_eq!(dump.handles[0].name, "\\BaseNamedObjects\\lock");
    assert_eq!(dump.handles[0].access, 0x1f0001);
    let suspect: Vec<u64> = dump
        .regions
        .iter()
        .filter(|r| r.executable_private())
        .map(|r| r.base)
        .collect();
    assert_eq!(suspect, vec![0x2_0000]);
    assert_eq!(dump.regions[0].protect_name(), "rwx");
    assert_eq!(dump.comments, vec!["seized on site".to_string()]);
}

fn string_len(s: &[u8]) -> usize {
    s.len()
}

#[test]
fn what_is_not_a_memory_image_is_not_taken_for_one() {
    assert!(open(&source(b"just some text, no signature".to_vec())).is_none());
    assert!(open(&source(Vec::new())).is_none());
    assert!(sniff(b"MDMP\x93\xa7"));
    assert!(!sniff(b"MZ\x90\x00"));
}

/// Random truncation and corruption of every format: no panic, no abort.
#[test]
fn damaged_memory_images_never_panic() {
    let frames: Vec<u64> = (0..40).collect();
    let samples = [
        bitmap_dump(&frames, 64),
        {
            let mut h = header64(1);
            put(&mut h, 0x88, &1u32.to_le_bytes());
            put(&mut h, 0x98, &0u64.to_le_bytes());
            put(&mut h, 0xa0, &4u64.to_le_bytes());
            h.extend(std::iter::repeat_n(0xaa, 4 * 4096));
            h
        },
        minidump(&[(7, vec![0u8; 56])], &[(0x1000, vec![1u8; 100])]),
        {
            let mut s = vec![0u8; 32];
            put(&mut s, 0, b"EMiL");
            put(&mut s, 16, &0xfffu64.to_le_bytes());
            s.extend(std::iter::repeat_n(1, 0x1000));
            s
        },
    ];
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for sample in &samples {
        for round in 0..200 {
            let mut f = sample.clone();
            for _ in 0..(round % 12) {
                let at = (next() % f.len() as u64) as usize;
                f[at] = next() as u8;
            }
            if round % 3 == 0 {
                f.truncate((next() % f.len() as u64) as usize);
            }
            let src = source(f);
            if let Some(image) = open(&src) {
                let memory = PhysicalMemory::new(Arc::clone(&src), image.runs.clone(), "m");
                let mut b = [0u8; 256];
                let _ = memory.read_at(memory.len() / 2, &mut b);
                let _ = image.written_runs();
            }
        }
    }
}

/// A real dump (`FORENSICS_MEMORY_DUMP`): what it says, and its first physical
/// pages -- Windows' low stub at frame 1.
#[test]
#[ignore]
fn real_memory_dump() {
    let Ok(path) = std::env::var("FORENSICS_MEMORY_DUMP") else {
        return;
    };
    let src: Arc<dyn DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let t = std::time::Instant::now();
    let image = open(&src).expect("not a memory image");
    println!("{} in {:?}", image.format.name(), t.elapsed());
    for f in &image.facts {
        println!("  {:<28} {}", f.label, f.value.text());
    }
    for w in &image.warnings {
        println!("  ! {w}");
    }
    println!(
        "  runs {} top {:#x} captured {} incomplete {:?}",
        image.runs.len(),
        image.top(),
        image.captured(),
        image.incomplete
    );
    let memory = PhysicalMemory::new(Arc::clone(&src), image.runs.clone(), "m");
    let mut page = [0u8; 16];
    if memory.read_at(0x1000, &mut page).is_ok() {
        println!(
            "  frame 1: {}",
            page.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
    }
    // A sequential read of the whole address space, as a hash does.
    let t = std::time::Instant::now();
    let mut buf = vec![0u8; 1 << 20];
    let (mut at, mut sum) = (0u64, 0u64);
    while at < memory.len() {
        let n = memory.read_at(at, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        sum = buf[..n]
            .iter()
            .fold(sum, |a, b| a.wrapping_add(u64::from(*b)));
        at += n as u64;
    }
    println!("  read {} bytes in {:?} (sum {sum})", at, t.elapsed());
}

/// A real dump added as a source: a volume with the memory as a file.
#[test]
#[ignore]
fn real_memory_dump_as_a_volume() {
    let Ok(path) = std::env::var("FORENSICS_MEMORY_DUMP") else {
        return;
    };
    let src: Arc<dyn DataSource> = Arc::new(
        crate::datasource::file_source::FileDataSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(src)
        .unwrap()
        .expect("no volume");
    let info = fs.info().unwrap();
    println!(
        "{} total {} used {}",
        info.fs_type, info.total_bytes, info.used_bytes
    );
    for p in &info.properties {
        println!("  {} = {:?}", p.key, p.value);
    }
    for e in fs.read_dir("/").unwrap() {
        println!(
            "  /{} size {} stored {} attrs {:?} addr {}",
            e.name, e.logical_size, e.physical_size, e.attributes, e.address
        );
    }
    if let Ok(mem) = fs.open_file("/Physical memory.bin") {
        let mut b = [0u8; 16];
        mem.read_at(0x1000, &mut b).unwrap();
        println!(
            "  frame 1: {}",
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        );
    }
    if let Ok(written) = fs.open_file("/Physical memory (written part).bin") {
        println!("  written part length {:#x}", written.len());
    }
    if let Ok(ranges) = fs.read_dir("/Memory") {
        println!(
            "  {} memory files; the first: {:?}",
            ranges.len(),
            ranges
                .iter()
                .take(3)
                .map(|r| (&r.name, r.logical_size))
                .collect::<Vec<_>>()
        );
        if let Some(r) = ranges.first() {
            let s = fs
                .open_entry(&format!("/Memory/{}", r.name), Some(&r.address))
                .unwrap();
            println!(
                "  first range reads {} bytes",
                s.read_range(0..s.len()).unwrap().len()
            );
        }
    }
    let modules = fs.open_file("/Modules.txt");
    if let Ok(m) = modules {
        let t = m.read_range(0..m.len()).unwrap();
        println!(
            "{}",
            String::from_utf8_lossy(&t)
                .lines()
                .take(4)
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    for name in ["/Threads.txt", "/Memory regions.txt", "/Handles.txt"] {
        if let Ok(m) = fs.open_file(name) {
            let t = String::from_utf8_lossy(&m.read_range(0..m.len()).unwrap()).into_owned();
            let rows = t
                .lines()
                .enumerate()
                .filter(|(i, l)| *i < 4 || l.ends_with("\tyes"))
                .map(|(_, l)| l)
                .take(10)
                .collect::<Vec<_>>();
            println!("{name}\n{}", rows.join("\n"));
        }
    }
    let header = fs
        .open_file("/Dump header.txt")
        .or_else(|_| fs.open_file("/Dump information.txt"))
        .unwrap();
    let text = header.read_range(0..header.len()).unwrap();
    println!("{}", String::from_utf8_lossy(&text));
}

/// A dump added as a source is a volume; the same file found in a volume is a
/// container: the memory as a file, the header as text, the incomplete one flagged.
#[test]
fn a_dump_is_a_volume_with_its_memory_as_a_file() {
    use crate::filesystem::archive;
    let frames: Vec<u64> = (0..100).collect();
    let mut file = bitmap_dump(&frames, 128);
    set_progress(&mut file, 40);
    let src = source(file);
    // As a container, by its signature, whatever it is called.
    let fs = archive::open(Arc::clone(&src), Some("MEMORY.DMP"))
        .unwrap()
        .unwrap();
    let names: Vec<_> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(
        names,
        [
            "Physical memory.bin",
            "Physical memory (written part).bin",
            "Dump header.txt"
        ]
    );
    let all = fs.read_dir("/").unwrap();
    assert_eq!(all[0].logical_size, 100 * 4096);
    assert_eq!(all[0].attributes, [archive::memdump::INCOMPLETE]);
    assert_eq!(all[1].logical_size, 40 * 4096);
    // The memory reads by physical address.
    let mem = fs.open_file("/Physical memory.bin").unwrap();
    let mut b = [0u8; 4];
    mem.read_at(5 * 4096, &mut b).unwrap();
    assert_eq!(b, [6, 6, 6, 6]);
    // The header says it, in words.
    let h = fs.open_file("/Dump header.txt").unwrap();
    let text = String::from_utf8(h.read_range(0..h.len()).unwrap()).unwrap();
    assert!(
        text.contains("Bugcheck code: 0x1a") && text.contains("Incomplete dump"),
        "{text}"
    );
    // As a source: a volume whose properties say the same.
    let volume = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(Arc::clone(&src))
        .unwrap()
        .unwrap();
    let info = volume.info().unwrap();
    assert_eq!(info.fs_type, "Windows crash dump (64-bit)");
    let has = |k: &str| info.properties.iter().any(|p| p.key == k);
    assert!(has("memoryIncomplete") && has("memoryWrittenPercent") && has("memoryBuild"));
    // A whole dump has no "written part" and no flag.
    let mut whole = bitmap_dump(&frames, 128);
    set_progress(&mut whole, 100);
    let fs = archive::open(source(whole), None).unwrap().unwrap();
    let names: Vec<_> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["Physical memory.bin", "Dump header.txt"]);
    assert!(fs.read_dir("/").unwrap()[0].attributes.is_empty());
}

#[test]
fn a_minidump_lists_its_streams_and_a_file_per_memory_range() {
    use crate::filesystem::archive;
    let file = minidump(
        &[(7, vec![0u8; 56])],
        &[(0x1000, vec![5u8; 64]), (0x9000, vec![6u8; 32])],
    );
    let fs = archive::open(source(file), Some("a.exe.123.dmp"))
        .unwrap()
        .unwrap();
    let names: Vec<_> = fs
        .read_dir("/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(
        names,
        [
            "Dump information.txt",
            "Modules.txt",
            "Threads.txt",
            "Memory"
        ]
    );
    let ranges = fs.read_dir("/Memory").unwrap();
    assert_eq!(ranges.len(), 2);
    assert_eq!(ranges[1].name, "0x0000000000009000.bin");
    let s = fs
        .open_entry("/Memory/0x0000000000009000.bin", Some(&ranges[1].address))
        .unwrap();
    assert_eq!(s.read_range(0..s.len()).unwrap(), vec![6u8; 32]);
}

#[test]
fn a_raw_windows_image_is_told_by_its_processor_start_block() {
    let mut m = vec![0u8; 17 << 20];
    put(&mut m, 0x1000, &[0xe9, 0x4d, 0x06, 0x00]);
    put(&mut m, 0x1070, &0xffff_f807_2d9f_93e0u64.to_le_bytes());
    // CR3: page 2, whose only entry points at page 3.
    put(&mut m, 0x10a0, &0x2000u64.to_le_bytes());
    put(&mut m, 0x2000, &0x3003u64.to_le_bytes());
    let src = source(m.clone());
    let image = open(&src).expect("a raw image");
    assert_eq!(image.format, Format::RawWindows);
    assert_eq!(image.runs.len(), 1);
    assert_eq!(image.top(), 17 << 20);
    let fact = |k: &str| {
        image
            .facts
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.text())
    };
    assert_eq!(fact("memoryDirectoryBase").as_deref(), Some("0x2000"));
    assert_eq!(fact("memoryArchitecture").as_deref(), Some("AMD64"));
    // A root that is not one (an empty page), a file too small, a file with no stub.
    let mut empty = m.clone();
    put(&mut empty, 0x2000, &[0; 8]);
    assert!(open(&source(empty)).is_none());
    assert!(open(&source(m[..1 << 20].to_vec())).is_none());
    assert!(open(&source(vec![0u8; 17 << 20])).is_none());
}
