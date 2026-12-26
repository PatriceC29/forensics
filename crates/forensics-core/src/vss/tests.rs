use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;

/// A synthetic volume built entirely in memory, byte-poked at whatever
/// offsets a test needs -- the same "write bytes, read them back through a
/// real file-backed `DataSource`" approach `partition_view.rs`'s own tests
/// use, rather than a purely in-memory mock.
struct FakeVolume {
    bytes: Vec<u8>,
}

impl FakeVolume {
    fn new(min_len: usize) -> Self {
        Self {
            bytes: vec![0u8; min_len],
        }
    }

    fn ensure_len(&mut self, len: usize) {
        if self.bytes.len() < len {
            self.bytes.resize(len, 0);
        }
    }

    fn put(&mut self, offset: usize, data: &[u8]) {
        self.ensure_len(offset + data.len());
        self.bytes[offset..offset + data.len()].copy_from_slice(data);
    }

    fn put_u32(&mut self, offset: usize, value: u32) {
        self.put(offset, &value.to_le_bytes());
    }

    fn put_u64(&mut self, offset: usize, value: u64) {
        self.put(offset, &value.to_le_bytes());
    }

    /// Inverse of `read_guid`: `data1`/`data2`/`data3` little-endian,
    /// `data4`'s 8 bytes verbatim.
    fn put_guid(&mut self, offset: usize, guid_hex_no_dashes: &str) {
        let bytes = hex_decode(guid_hex_no_dashes);
        assert_eq!(bytes.len(), 16, "malformed test GUID");
        let mut g = [0u8; 16];
        g[0..4].copy_from_slice(&bytes[0..4]);
        g[0..4].reverse();
        g[4..6].copy_from_slice(&bytes[4..6]);
        g[4..6].reverse();
        g[6..8].copy_from_slice(&bytes[6..8]);
        g[6..8].reverse();
        g[8..16].copy_from_slice(&bytes[8..16]);
        self.put(offset, &g);
    }

    fn open(self) -> (tempfile::TempDir, Arc<dyn DataSource>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("volume.dd");
        std::fs::write(&path, &self.bytes).unwrap();
        let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(&path).unwrap());
        (dir, source)
    }
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Writes a minimal, valid volume header (record type 1) pointing its
/// catalog at `catalog_offset`.
fn write_volume_header(vol: &mut FakeVolume, catalog_offset: u64) {
    let base = VOLUME_HEADER_OFFSET as usize;
    vol.put_u32(base + RECORD_TYPE_OFF, VOLUME_HEADER_RECORD_TYPE);
    vol.put_u64(base + VOLUME_HEADER_CATALOG_OFFSET_OFF, catalog_offset);
    vol.ensure_len(base + VOLUME_HEADER_MIN_SIZE);
}

/// Writes one catalog block at `block_offset` (record type 2, no next
/// block) containing the given raw 128-byte entries. Padded out to the
/// format's real, fixed `BLOCK_SIZE` -- `read_catalog` always reads a whole
/// block at once, exactly like the real on-disk structure always occupies
/// one, so a short buffer here would be testing a shape the format never
/// actually has.
fn write_catalog_block(
    vol: &mut FakeVolume,
    block_offset: u64,
    entries: &[[u8; CATALOG_ENTRY_SIZE]],
) {
    let base = block_offset as usize;
    vol.put_u32(base + RECORD_TYPE_OFF, CATALOG_BLOCK_RECORD_TYPE);
    vol.put_u64(base + CATALOG_BLOCK_NEXT_OFFSET_OFF, 0);
    for (i, entry) in entries.iter().enumerate() {
        vol.put(
            base + CATALOG_BLOCK_HEADER_SIZE + i * CATALOG_ENTRY_SIZE,
            entry,
        );
    }
    vol.ensure_len(base + BLOCK_SIZE as usize);
}

fn store_entry(guid: &str, size_bytes: u64, filetime: u64) -> [u8; CATALOG_ENTRY_SIZE] {
    let mut e = [0u8; CATALOG_ENTRY_SIZE];
    e[CATALOG_ENTRY_TYPE_OFF..CATALOG_ENTRY_TYPE_OFF + 8]
        .copy_from_slice(&CATALOG_ENTRY_TYPE_STORE.to_le_bytes());
    e[CE2_VOLUME_SIZE_OFF..CE2_VOLUME_SIZE_OFF + 8].copy_from_slice(&size_bytes.to_le_bytes());
    e[CE2_CREATION_TIME_OFF..CE2_CREATION_TIME_OFF + 8].copy_from_slice(&filetime.to_le_bytes());
    let mut fake = FakeVolume { bytes: e.to_vec() };
    fake.put_guid(CE2_STORE_GUID_OFF, &guid.replace('-', ""));
    fake.bytes.try_into().unwrap()
}

fn store_reference_entry(guid: &str, block_list_offset: u64) -> [u8; CATALOG_ENTRY_SIZE] {
    let mut e = [0u8; CATALOG_ENTRY_SIZE];
    e[CATALOG_ENTRY_TYPE_OFF..CATALOG_ENTRY_TYPE_OFF + 8]
        .copy_from_slice(&CATALOG_ENTRY_TYPE_STORE_REFERENCE.to_le_bytes());
    e[CE3_BLOCK_LIST_OFFSET_OFF..CE3_BLOCK_LIST_OFFSET_OFF + 8]
        .copy_from_slice(&block_list_offset.to_le_bytes());
    let mut fake = FakeVolume { bytes: e.to_vec() };
    fake.put_guid(CE3_STORE_GUID_OFF, &guid.replace('-', ""));
    fake.bytes.try_into().unwrap()
}

const CATALOG_OFFSET: u64 = BLOCK_SIZE * 4;

#[test]
fn a_volume_with_no_vss_header_has_no_shadow_copies() {
    let vol = FakeVolume::new(VOLUME_HEADER_OFFSET as usize + VOLUME_HEADER_MIN_SIZE);
    let (_dir, source) = vol.open();
    let stores = read_catalog(source.as_ref(), 0).unwrap();
    assert!(stores.is_empty());
}

#[test]
fn a_vss_header_with_no_catalog_has_no_shadow_copies() {
    let mut vol = FakeVolume::new(0);
    write_volume_header(&mut vol, 0);
    let (_dir, source) = vol.open();
    let stores = read_catalog(source.as_ref(), 0).unwrap();
    assert!(stores.is_empty());
}

#[test]
fn a_single_store_is_enumerated_with_its_identity_and_size() {
    let mut vol = FakeVolume::new(0);
    write_volume_header(&mut vol, CATALOG_OFFSET);
    let guid = "3808876b-c176-4e48-b7ae-04046e6cc752";
    // 2026-01-01 00:00:00 UTC in Windows FILETIME (100ns since 1601-01-01).
    let filetime: u64 = 134_116_992_000_000_000;
    write_catalog_block(
        &mut vol,
        CATALOG_OFFSET,
        &[
            store_entry(guid, 128 * 1024 * 1024 * 1024, filetime),
            store_reference_entry(guid, CATALOG_OFFSET + BLOCK_SIZE * 2),
        ],
    );
    let (_dir, source) = vol.open();

    let stores = read_catalog(source.as_ref(), 0).unwrap();
    assert_eq!(stores.len(), 1);
    assert_eq!(stores[0].guid, guid);
    assert_eq!(stores[0].size_bytes, 128 * 1024 * 1024 * 1024);
    assert_eq!(stores[0].created_at.as_deref(), Some("2026-01-01 00:00:00"));
}

/// A store entry with no matching store-reference entry (or vice versa) is
/// a catalog this reader can't fully use -- silently dropped, not half
/// shown with unresolved offsets that would panic later during
/// reconstruction.
#[test]
fn a_store_entry_without_its_reference_counterpart_is_dropped() {
    let mut vol = FakeVolume::new(0);
    write_volume_header(&mut vol, CATALOG_OFFSET);
    let guid = "11111111-2222-3333-4444-555555555555";
    write_catalog_block(&mut vol, CATALOG_OFFSET, &[store_entry(guid, 1024, 0)]);
    let (_dir, source) = vol.open();

    let stores = read_catalog(source.as_ref(), 0).unwrap();
    assert!(stores.is_empty());
}

/// `partition_offset` is added to every VSS-spec offset -- a shadow copy on
/// the *second* partition of an image must resolve relative to where that
/// partition actually starts, not the start of the image.
#[test]
fn offsets_are_relative_to_the_given_partition_offset() {
    const PARTITION_OFFSET: u64 = 0x10_0000;
    let guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    // Build an ordinary, self-contained fake partition (offsets relative to
    // its own start 0, via the same helpers every other test uses)...
    let mut partition = FakeVolume::new(0);
    write_volume_header(&mut partition, CATALOG_OFFSET);
    write_catalog_block(
        &mut partition,
        CATALOG_OFFSET,
        &[store_entry(guid, 4096, 0), store_reference_entry(guid, 0)],
    );

    // ...then place those exact same bytes inside a larger image, starting
    // at PARTITION_OFFSET -- the only thing this test actually exercises is
    // whether `read_catalog` adds that base to every offset it follows.
    let mut image = FakeVolume::new(0);
    image.put(PARTITION_OFFSET as usize, &partition.bytes);
    let (_dir, source) = image.open();

    let stores = read_catalog(source.as_ref(), PARTITION_OFFSET).unwrap();
    assert_eq!(stores.len(), 1);
    assert_eq!(stores[0].guid, guid);
}

// --- resolve_block: the "Reading snapshot data" algorithm itself -------
//
// Tested directly against hand-built `ResolvedStore`/`BlockDescriptor`
// values rather than through fabricated on-disk bytes -- what matters here
// is the algorithm's own branching, not the byte layout `resolve_store`
// already has its own coverage for (via the end-to-end test below).

fn descriptor(
    original: u64,
    relative: u64,
    store_offset: u64,
    is_forwarder: bool,
) -> BlockDescriptor {
    BlockDescriptor {
        original_offset: original,
        relative_offset: relative,
        store_offset,
        is_forwarder,
        overlay_bitmap: None,
        overlay: None,
    }
}

#[test]
fn a_block_with_a_direct_non_forwarder_descriptor_reads_from_that_stores_own_data() {
    let mut store = ResolvedStore::default();
    store.blocks.insert(0, descriptor(0, 0, 0xAAAA, false));
    let stores = vec![store];

    assert_eq!(resolve_block(&stores, 0, 0), BlockSource::StoreData(0xAAAA));
}

/// The crux of the forwarder mechanism: the *relative* offset becomes the
/// lookup key in the *next* store, not the original offset repeated --
/// proven here with a relative offset that differs from the original one,
/// so a bug that (wrongly) re-queried the original offset would fail this.
#[test]
fn a_forwarder_descriptor_resolves_via_the_relative_offset_in_the_next_store() {
    let mut older = ResolvedStore::default();
    older
        .blocks
        .insert(0, descriptor(0, 999 * BLOCK_SIZE, 0, true));
    let mut newer = ResolvedStore::default();
    newer.blocks.insert(
        999 * BLOCK_SIZE,
        descriptor(999 * BLOCK_SIZE, 0, 0xBEEF, false),
    );
    let stores = vec![older, newer];

    assert_eq!(resolve_block(&stores, 0, 0), BlockSource::StoreData(0xBEEF));
}

/// A forwarder chain can span more than one hop -- store 0 forwards into
/// store 1's own coordinate space, which itself forwards again into store
/// 2's.
#[test]
fn a_forwarder_chain_can_span_more_than_one_store() {
    let mut s0 = ResolvedStore::default();
    s0.blocks.insert(0, descriptor(0, BLOCK_SIZE, 0, true));
    let mut s1 = ResolvedStore::default();
    s1.blocks
        .insert(BLOCK_SIZE, descriptor(BLOCK_SIZE, 2 * BLOCK_SIZE, 0, true));
    let mut s2 = ResolvedStore::default();
    s2.blocks.insert(
        2 * BLOCK_SIZE,
        descriptor(2 * BLOCK_SIZE, 0, 0xC0FFEE, false),
    );
    let stores = vec![s0, s1, s2];

    assert_eq!(
        resolve_block(&stores, 0, 0),
        BlockSource::StoreData(0xC0FFEE)
    );
}

/// No descriptor anywhere in the chain, but the current *and* previous
/// bitmaps both mark the block free -- genuinely never allocated at
/// snapshot time.
#[test]
fn an_undescribed_block_free_in_both_bitmaps_zero_fills() {
    let store = ResolvedStore {
        current_bitmap: vec![0b0000_0001],  // block 0 free
        previous_bitmap: vec![0b0000_0001], // block 0 free there too
        ..Default::default()
    };
    let stores = vec![store];

    assert_eq!(resolve_block(&stores, 0, 0), BlockSource::Zero);
}

/// No previous bitmap at all (this store's the very first shadow copy ever
/// made) -- the spec's "no previous bitmap" half of the `or` still permits
/// zero-fill on the current bitmap alone.
#[test]
fn zero_fill_is_still_allowed_with_no_previous_bitmap() {
    let store = ResolvedStore {
        current_bitmap: vec![0b0000_0001],
        previous_bitmap: Vec::new(),
        ..Default::default()
    };
    let stores = vec![store];

    assert_eq!(resolve_block(&stores, 0, 0), BlockSource::Zero);
}

/// Free in the current bitmap but *not* in the previous one -- the block
/// was allocated as of the previous shadow copy, so treating it as
/// "never touched" would be wrong; read the live volume instead.
#[test]
fn free_in_current_but_not_previous_bitmap_reads_live_volume_instead_of_zero_filling() {
    let store = ResolvedStore {
        current_bitmap: vec![0b0000_0001],
        previous_bitmap: vec![0b0000_0000], // not free there
        ..Default::default()
    };
    let stores = vec![store];

    assert_eq!(resolve_block(&stores, 0, 0), BlockSource::LiveVolume(0));
}

/// The reverse-block-list safety check: no direct descriptor for this
/// block, but *another* descriptor in the same store forwarded *away from*
/// it -- proof the block was touched by something, even though no
/// descriptor for it survived consolidation. Must win over zero-fill even
/// when the bitmaps alone would otherwise allow it.
#[test]
fn a_reverse_forwarder_entry_prevents_zero_filling_even_when_bitmaps_allow_it() {
    let mut store = ResolvedStore::default();
    // Some other block (offset 7*BLOCK_SIZE) forwards into block 5's own
    // coordinate space -- `resolve_store` would record this in `reverse`
    // keyed by the *relative* offset (5*BLOCK_SIZE), not under `blocks`.
    store.reverse.insert(
        5 * BLOCK_SIZE,
        descriptor(7 * BLOCK_SIZE, 5 * BLOCK_SIZE, 0, true),
    );
    store.current_bitmap = vec![0b0010_0000]; // bit 5 set -- "free"
    store.previous_bitmap = vec![0b0010_0000];
    let stores = vec![store];

    assert_eq!(
        resolve_block(&stores, 0, 5 * BLOCK_SIZE),
        BlockSource::LiveVolume(5 * BLOCK_SIZE)
    );
}

/// No descriptor in the target store, and no next store to fall through
/// to, and the bitmaps don't permit zero-fill -- the plain default: read
/// the live volume.
#[test]
fn an_undescribed_allocated_block_with_no_next_store_reads_live_volume() {
    let store = ResolvedStore {
        current_bitmap: vec![0b0000_0000], // not free
        ..Default::default()
    };
    let stores = vec![store];

    assert_eq!(
        resolve_block(&stores, 0, 3 * BLOCK_SIZE),
        BlockSource::LiveVolume(3 * BLOCK_SIZE)
    );
}

/// No descriptor in the *target* (older) store at all -- falls through to
/// the next (more recent) store, which does have one.
#[test]
fn an_undescribed_block_falls_through_to_the_next_stores_own_descriptor() {
    let older = ResolvedStore::default();
    let mut newer = ResolvedStore::default();
    newer.blocks.insert(0, descriptor(0, 0, 0xD00D, false));
    let stores = vec![older, newer];

    assert_eq!(resolve_block(&stores, 0, 0), BlockSource::StoreData(0xD00D));
}

// --- end to end: catalog parsing + store resolution + VssSnapshotSource --

const BLOCK_LIST_OFFSET: u64 = BLOCK_SIZE * 8;
const OLD_DATA_OFFSET: u64 = BLOCK_SIZE * 12;

/// Writes one store block-list block (header + descriptors, padded to
/// `BLOCK_SIZE` like every other block-sized structure) at `offset`.
fn write_block_list(vol: &mut FakeVolume, offset: u64, descriptors: &[(u64, u64, u64, u32)]) {
    let base = offset as usize;
    vol.put_u64(base + STORE_BLOCK_NEXT_OFFSET_OFF, 0);
    for (i, &(original, relative, store_offset, flags)) in descriptors.iter().enumerate() {
        let d = base + STORE_BLOCK_HEADER_SIZE + i * BLOCK_DESCRIPTOR_SIZE;
        vol.put_u64(d + BD_ORIGINAL_OFFSET_OFF, original);
        vol.put_u64(d + BD_RELATIVE_OFFSET_OFF, relative);
        vol.put_u64(d + BD_STORE_OFFSET_OFF, store_offset);
        vol.put_u32(d + BD_FLAGS_OFF, flags);
    }
    vol.ensure_len(base + BLOCK_SIZE as usize);
}

#[test]
fn a_snapshot_source_reconstructs_changed_and_unchanged_blocks() {
    let guid = "3808876b-c176-4e48-b7ae-04046e6cc752";
    let mut vol = FakeVolume::new(0);

    // The "live volume" itself -- block 0 (bytes 0..) and block 1 (bytes
    // BLOCK_SIZE..). Neither overlaps the VSS structures placed at 0x1e00
    // and beyond block 4.
    vol.put(0, b"LIVEBLK0");
    vol.put(BLOCK_SIZE as usize, b"LIVEBLK1");

    // Block 0's *preserved* content as of this shadow copy, stored away
    // from both the live volume and the VSS metadata.
    vol.put(OLD_DATA_OFFSET as usize, b"OLDDATA0");

    write_volume_header(&mut vol, CATALOG_OFFSET);
    write_catalog_block(
        &mut vol,
        CATALOG_OFFSET,
        &[
            store_entry(guid, 2 * BLOCK_SIZE, 0),
            store_reference_entry(guid, BLOCK_LIST_OFFSET),
        ],
    );
    // Block 0 changed since this snapshot (preserved at OLD_DATA_OFFSET);
    // block 1 has no descriptor at all -- untouched since, read live.
    write_block_list(&mut vol, BLOCK_LIST_OFFSET, &[(0, 0, OLD_DATA_OFFSET, 0)]);

    let (_dir, source) = vol.open();
    let snapshot = VssSnapshotSource::new(source, 0, guid, "test".to_string()).unwrap();

    assert_eq!(snapshot.len(), 2 * BLOCK_SIZE);

    let mut buf = [0u8; 8];
    snapshot.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"OLDDATA0");

    snapshot.read_at(BLOCK_SIZE, &mut buf).unwrap();
    assert_eq!(&buf, b"LIVEBLK1");
}

/// `partition_offset` must reach every read `VssSnapshotSource` performs,
/// not just the catalog walk -- both the "read preserved store data" and
/// "read the live volume" fallback paths.
#[test]
fn a_snapshot_source_honors_partition_offset_for_every_read() {
    const PARTITION_OFFSET: u64 = 0x20_0000;
    let guid = "cafecafe-cafe-cafe-cafe-cafecafecafe";

    let mut partition = FakeVolume::new(0);
    partition.put(0, b"LIVEBLK0");
    partition.put(OLD_DATA_OFFSET as usize, b"OLDDATA0");
    write_volume_header(&mut partition, CATALOG_OFFSET);
    write_catalog_block(
        &mut partition,
        CATALOG_OFFSET,
        &[
            store_entry(guid, BLOCK_SIZE, 0),
            store_reference_entry(guid, BLOCK_LIST_OFFSET),
        ],
    );
    write_block_list(
        &mut partition,
        BLOCK_LIST_OFFSET,
        &[(0, 0, OLD_DATA_OFFSET, 0)],
    );

    let mut image = FakeVolume::new(0);
    image.put(PARTITION_OFFSET as usize, &partition.bytes);
    let (_dir, source) = image.open();

    let snapshot =
        VssSnapshotSource::new(source, PARTITION_OFFSET, guid, "test".to_string()).unwrap();
    let mut buf = [0u8; 8];
    snapshot.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"OLDDATA0");
}

// --- real Windows volume, end to end ------------------------------------

/// Set `FORENSICS_VSS_TEST_IMAGE` to a raw MBR+NTFS image (VHD footer
/// stripped -- a "fixed" VHD is exactly the raw disk bytes plus one
/// trailing 512-byte footer, so `dd`-ing everything but the last 512 bytes
/// reproduces the same "raw MBR+NTFS image" shape every other real-volume
/// test in this crate already expects) built with two real Windows VSS
/// shadow copies and modified content between each, to run this.
///
/// Built once in the project's Windows VM (`project_windows_vm`, no admin
/// GUI needed -- `diskpart` for the VHD/NTFS volume, PowerShell's
/// `Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create`
/// for the shadow copies themselves, since this Windows 11 Home edition's
/// `vssadmin.exe` doesn't support `create shadow` at all -- confirmed live,
/// not assumed -- and `diskshadow.exe`/`wmic.exe` aren't present either):
/// `file.txt`="initial content version 1", `stays.txt` present; shadow 1;
/// `file.txt` overwritten to "modified content version 2 - longer text
/// now", `stays.txt` deleted, `added.txt` created; shadow 2; `file.txt`
/// overwritten again to "final live content version 3", `added.txt`
/// deleted, `live_only.txt` created. Three genuinely distinct,
/// independently verified (via each shadow copy's own
/// `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\` path, live in the VM,
/// before ever touching this reader) states of the same three files.
#[test]
#[ignore]
fn two_real_windows_shadow_copies_reconstruct_their_own_distinct_state() {
    let Ok(path) = std::env::var("FORENSICS_VSS_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_VSS_TEST_IMAGE to a raw MBR+NTFS image with real VSS shadow copies");
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.exists() {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    }

    let source: Arc<dyn DataSource> = Arc::new(FileDataSource::open(path).unwrap());
    let (_, entries) = crate::partition::PartitionSchemeRegistry::with_defaults()
        .identify(source.as_ref())
        .unwrap()
        .expect("a partition table");
    let p = entries
        .iter()
        .find(|e| e.detected_filesystem.as_deref() == Some("NTFS"))
        .expect("an NTFS partition");

    let stores = read_catalog(source.as_ref(), p.start).unwrap();
    assert_eq!(
        stores.len(),
        2,
        "expected exactly 2 shadow copies: {stores:?}"
    );
    // Oldest first (this module's own documented ordering) -- shadow 1 is
    // the first one created, shadow 2 the second.
    let file_content = |snap: &Arc<dyn DataSource>, name: &str| -> Option<String> {
        let fs = crate::filesystem::FileSystemRegistry::with_defaults()
            .mount(Arc::clone(snap))
            .ok()??;
        let file = fs.open_file(&format!("/{name}")).ok()?;
        let mut buf = vec![0u8; file.len() as usize];
        file.read_at(0, &mut buf).ok()?;
        Some(String::from_utf8_lossy(&buf).trim_end().to_string())
    };

    let snap1: Arc<dyn DataSource> = Arc::new(
        VssSnapshotSource::new(
            Arc::clone(&source),
            p.start,
            &stores[0].guid,
            "shadow 1".to_string(),
        )
        .unwrap(),
    );
    assert_eq!(
        file_content(&snap1, "file.txt").as_deref(),
        Some("initial content version 1")
    );
    assert!(file_content(&snap1, "stays.txt").is_some());
    assert!(file_content(&snap1, "added.txt").is_none());
    assert!(file_content(&snap1, "live_only.txt").is_none());

    let snap2: Arc<dyn DataSource> = Arc::new(
        VssSnapshotSource::new(
            Arc::clone(&source),
            p.start,
            &stores[1].guid,
            "shadow 2".to_string(),
        )
        .unwrap(),
    );
    assert_eq!(
        file_content(&snap2, "file.txt").as_deref(),
        Some("modified content version 2 - longer text now")
    );
    assert!(file_content(&snap2, "added.txt").is_some());
    assert!(file_content(&snap2, "stays.txt").is_none());
    assert!(file_content(&snap2, "live_only.txt").is_none());

    // The live volume itself -- reconstruction never mutates or shadows
    // this, so it must still read the current, third state.
    let live_view: Arc<dyn DataSource> =
        Arc::new(crate::datasource::partition_view::PartitionViewSource::new(
            Arc::clone(&source),
            p.start,
            p.size,
            "P1".to_string(),
        ));
    let live_fs = crate::filesystem::FileSystemRegistry::with_defaults()
        .mount(live_view)
        .unwrap()
        .unwrap();
    let live_file = live_fs.open_file("/file.txt").unwrap();
    let mut buf = vec![0u8; live_file.len() as usize];
    live_file.read_at(0, &mut buf).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&buf).trim_end(),
        "final live content version 3"
    );
}

#[test]
fn a_catalog_block_pointing_back_at_itself_is_an_error_not_a_hang() {
    let mut vol = FakeVolume::new(0);
    write_volume_header(&mut vol, CATALOG_OFFSET);
    write_catalog_block(&mut vol, CATALOG_OFFSET, &[]);
    vol.put_u64(
        (CATALOG_OFFSET + CATALOG_BLOCK_NEXT_OFFSET_OFF as u64) as usize,
        CATALOG_OFFSET,
    );
    let (_dir, source) = vol.open();
    assert!(read_catalog(source.as_ref(), 0).is_err());
}

#[test]
fn a_cyclic_bitmap_chain_is_an_error_not_unbounded_growth() {
    let mut vol = FakeVolume::new(0);
    let at = BLOCK_SIZE * 2;
    vol.put_u64((at as usize) + STORE_BLOCK_NEXT_OFFSET_OFF, at);
    vol.ensure_len((at + BLOCK_SIZE) as usize);
    let (_dir, source) = vol.open();
    assert!(read_bitmap_chain(source.as_ref(), 0, at).is_err());
}

/// An overlay over a base descriptor brings only the sectors its bitmap names
/// (libvshadow): the others are still the base's. A block the catalog places
/// past the end of the image is a read error, never zeros.
#[test]
fn an_overlay_brings_its_sectors_only_and_missing_data_is_an_error() {
    const OVERLAY_OFFSET: u64 = BLOCK_SIZE * 14;
    let guid = "0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b";
    let mut vol = FakeVolume::new(0);
    vol.put(0, b"LIVEBLK0");
    vol.put(OLD_DATA_OFFSET as usize, b"BASE-S0.");
    vol.put(OLD_DATA_OFFSET as usize + 512, b"BASE-S1.");
    vol.put(OVERLAY_OFFSET as usize + 512, b"OVERLAY1");
    vol.ensure_len((OVERLAY_OFFSET + BLOCK_SIZE) as usize);
    write_volume_header(&mut vol, CATALOG_OFFSET);
    write_catalog_block(
        &mut vol,
        CATALOG_OFFSET,
        &[
            store_entry(guid, 2 * BLOCK_SIZE, 0),
            store_reference_entry(guid, BLOCK_LIST_OFFSET),
        ],
    );
    write_block_list(
        &mut vol,
        BLOCK_LIST_OFFSET,
        &[
            (0, 0, OLD_DATA_OFFSET, 0),
            (0, 0, OVERLAY_OFFSET, BD_FLAG_OVERLAY),
            // Block 1 preserved far past the end of the image.
            (BLOCK_SIZE, BLOCK_SIZE, BLOCK_SIZE * 1000, 0),
        ],
    );
    // The overlay's bitmap: sector 1 only.
    let second = BLOCK_LIST_OFFSET as usize + STORE_BLOCK_HEADER_SIZE + BLOCK_DESCRIPTOR_SIZE;
    vol.put_u32(second + BD_ALLOCATION_BITMAP_OFF, 0b10);
    let (_dir, source) = vol.open();
    let snapshot = VssSnapshotSource::new(source, 0, guid, "test".to_string()).unwrap();
    let mut buf = [0u8; 8];
    snapshot.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"BASE-S0.");
    snapshot.read_at(512, &mut buf).unwrap();
    assert_eq!(&buf, b"OVERLAY1");
    // A read across the two sectors takes each from its own place.
    let both = snapshot.read_range(504..520).unwrap();
    assert_eq!(&both[8..], b"OVERLAY1");
    assert!(snapshot.read_at(BLOCK_SIZE, &mut buf).is_err());
}
