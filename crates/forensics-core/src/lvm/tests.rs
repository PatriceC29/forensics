use std::sync::Arc;

use super::*;
use crate::datasource::file_source::FileDataSource;
use crate::datasource::DataSource as _;

mod text_parser {
    use super::text::{parse, Value};

    #[test]
    fn parses_nested_blocks_scalars_lists_and_comments() {
        let input = r#"
            # a top-level comment
            myvg {
                id = "vg-uuid"          # trailing comment
                extent_size = 8
                physical_volumes {
                    pv0 {
                        id = "pv-uuid"
                        pe_start = 2048
                    }
                }
                stripes = ["pv0", 0]
            }
            contents = "Text Format Volume Group"
            version = 1
        "#;
        let doc = parse(input).unwrap();
        let (name, Value::Block(vg)) = &doc[0] else {
            panic!("expected the VG block first")
        };
        assert_eq!(name, "myvg");
        assert_eq!(
            vg.iter().find(|(k, _)| k == "id").unwrap().1,
            Value::Str("vg-uuid".to_string())
        );
        assert_eq!(
            vg.iter().find(|(k, _)| k == "extent_size").unwrap().1,
            Value::Int(8)
        );
        let Value::List(stripes) = &vg.iter().find(|(k, _)| k == "stripes").unwrap().1 else {
            panic!("expected a list")
        };
        assert_eq!(stripes, &vec![Value::Str("pv0".to_string()), Value::Int(0)]);
        assert_eq!(
            doc.iter().find(|(k, _)| k == "version").unwrap().1,
            Value::Int(1)
        );
    }

    #[test]
    fn rejects_unterminated_string_and_mismatched_braces() {
        assert!(parse(r#"vg { id = "unterminated }"#).is_err());
        assert!(parse("vg { id = 1").is_err());
        assert!(parse("vg = 1 }").is_err());
    }
}

fn w32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn w64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

const PV_UUID: &[u8; 32] = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Builds a synthetic single-PV image: label at sector 2, PV header right
/// after it, one data area descriptor (unused by this module's own code --
/// `pe_start` in the VG metadata is what's actually authoritative, matching
/// real LVM2 readers), one metadata area descriptor pointing at a metadata
/// area containing up to two raw-location candidates (so the "pick the
/// most recent checksum-valid one" logic has something real to choose
/// between).
struct LvmImage {
    bytes: Vec<u8>,
}

impl LvmImage {
    const MDA_OFFSET: u64 = 8192;
    const MDA_SIZE: u64 = 65536;

    fn new(size: usize) -> Self {
        let mut bytes = vec![0u8; size];

        // Label, sector 2. Byte 8 is the label's own self-referential
        // sector number, byte 32 (in the PV header below) its own size --
        // neither is read back by this module, so they're poked by literal
        // offset here rather than through a `mod.rs` constant that would
        // otherwise have no production reader.
        let label = 2 * SECTOR_SIZE as usize;
        bytes[label..label + 8].copy_from_slice(LABEL_MAGIC);
        w64(&mut bytes, label + 8, 2);
        w32(&mut bytes, label + LBL_DATA_OFFSET_OFF, LABEL_SIZE as u32);
        bytes[label + LBL_TYPE_OFF..label + LBL_TYPE_OFF + 8].copy_from_slice(LABEL_TYPE);

        // PV header, right after the label.
        let pvh = label + LABEL_SIZE;
        bytes[pvh + PVH_UUID_OFF..pvh + PVH_UUID_OFF + PVH_UUID_LEN].copy_from_slice(PV_UUID);
        w64(&mut bytes, pvh + 32, size as u64); // pv_size, not read back
                                                // One data area descriptor, then its zero terminator.
        let mut pos = pvh + PVH_DESCRIPTORS_OFF;
        w64(&mut bytes, pos, 4096);
        w64(&mut bytes, pos + 8, 0);
        pos += DESCRIPTOR_SIZE;
        // (terminator: already zero)
        pos += DESCRIPTOR_SIZE;
        // Metadata area descriptor.
        w64(&mut bytes, pos, Self::MDA_OFFSET);
        w64(&mut bytes, pos + 8, Self::MDA_SIZE);

        // Metadata area header.
        let mda = Self::MDA_OFFSET as usize;
        bytes[mda + MDA_SIGNATURE_OFF..mda + MDA_SIGNATURE_OFF + 16].copy_from_slice(MDA_SIGNATURE);
        w32(&mut bytes, mda + 20, 1); // version
        w64(&mut bytes, mda + 24, Self::MDA_OFFSET); // start, not read back
        w64(&mut bytes, mda + 32, Self::MDA_SIZE); // size, not read back

        LvmImage { bytes }
    }

    /// Writes one raw-location candidate (`slot` 0..4) with real text and a
    /// correct checksum, at metadata-area-relative `offset`.
    fn write_metadata_candidate(&mut self, slot: usize, offset: u64, text: &str) {
        let mda = Self::MDA_OFFSET as usize;
        let loc = mda + MDA_RAW_LOCATIONS_OFF + slot * RAW_LOCATION_SIZE;
        w64(&mut self.bytes, loc + RAW_LOCN_OFFSET_OFF, offset);
        w64(&mut self.bytes, loc + RAW_LOCN_SIZE_OFF, text.len() as u64);
        w32(
            &mut self.bytes,
            loc + RAW_LOCN_CHECKSUM_OFF,
            crc32_lvm(text.as_bytes()),
        );
        let text_abs = mda + offset as usize;
        self.bytes[text_abs..text_abs + text.len()].copy_from_slice(text.as_bytes());
    }

    fn source(&self) -> (tempfile::TempDir, Arc<dyn crate::datasource::DataSource>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lvm.img");
        std::fs::write(&path, &self.bytes).unwrap();
        (dir, Arc::new(FileDataSource::open(&path).unwrap()))
    }
}

fn sample_metadata(lv_name: &str, extent_count: i64) -> String {
    format!(
        r#"myvg {{
            id = "vgtestuuid0000000000000000000001"
            extent_size = 8
            physical_volumes {{
                pv0 {{
                    id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    pe_start = 2048
                    pe_count = 100
                }}
            }}
            logical_volumes {{
                {lv_name} {{
                    id = "lvuuidroot000000000000000000001"
                    segment_count = 1
                    segment1 {{
                        start_extent = 0
                        extent_count = {extent_count}
                        type = "linear"
                        stripe_count = 1
                        stripes = ["pv0", 0]
                    }}
                }}
            }}
        }}
        contents = "Text Format Volume Group"
        version = 1
        "#
    )
}

#[test]
fn reads_pv_identity_and_lists_its_logical_volume() {
    let mut img = LvmImage::new(2_000_000);
    img.write_metadata_candidate(0, 512, &sample_metadata("rootlv", 10));
    let (_dir, source) = img.source();
    let pv = read_pv(source.as_ref(), 0).unwrap();
    assert_eq!(pv.uuid, String::from_utf8_lossy(PV_UUID));
    assert_eq!(pv.vg_name, "myvg");
    let lvs = pv.logical_volumes();
    assert_eq!(lvs.len(), 1);
    assert_eq!(lvs[0].name, "rootlv");
    assert_eq!(lvs[0].size_bytes, 10 * 8 * 512);
}

/// Slot 0 is the committed metadata; slot 1, a transaction prepared and not
/// committed, is not the volume group as it stands -- whatever its offset.
#[test]
fn the_committed_slot_wins_over_a_precommitted_one() {
    let mut img = LvmImage::new(2_000_000);
    img.write_metadata_candidate(0, 512, &sample_metadata("committedlv", 5));
    img.write_metadata_candidate(1, 4096, &sample_metadata("preparedlv", 20));
    let (_dir, source) = img.source();
    let pv = read_pv(source.as_ref(), 0).unwrap();
    let lvs = pv.logical_volumes();
    assert_eq!(lvs[0].name, "committedlv");
    assert_eq!(lvs[0].size_bytes, 5 * 8 * 512);
}

#[test]
fn a_torn_or_corrupt_candidate_is_skipped_in_favor_of_a_valid_one() {
    let mut img = LvmImage::new(2_000_000);
    img.write_metadata_candidate(0, 512, &sample_metadata("goodlv", 7));
    // A second, higher-offset candidate whose checksum is deliberately
    // wrong (as if a write was interrupted mid-way) -- must be ignored
    // even though its offset would otherwise make it "more recent".
    let mda = LvmImage::MDA_OFFSET as usize;
    let loc = mda + MDA_RAW_LOCATIONS_OFF + RAW_LOCATION_SIZE;
    let text = sample_metadata("badlv", 99);
    // (build it manually so the checksum field is wrong on purpose)
    {
        let bytes = &mut img.bytes;
        w64(bytes, loc + RAW_LOCN_OFFSET_OFF, 4096);
        w64(bytes, loc + RAW_LOCN_SIZE_OFF, text.len() as u64);
        w32(bytes, loc + RAW_LOCN_CHECKSUM_OFF, 0xdead_beef);
        let text_abs = mda + 4096;
        bytes[text_abs..text_abs + text.len()].copy_from_slice(text.as_bytes());
    }
    let (_dir, source) = img.source();
    let pv = read_pv(source.as_ref(), 0).unwrap();
    assert_eq!(pv.logical_volumes()[0].name, "goodlv");
}

#[test]
fn opens_a_linear_logical_volume_and_reads_its_real_content() {
    let mut img = LvmImage::new(2_000_000);
    img.write_metadata_candidate(0, 512, &sample_metadata("rootlv", 10));
    // pe_start = 2048 sectors = 1,048,576 bytes; extent 0 of a 10-extent,
    // 8-sector (4096-byte) segment starts exactly there.
    let data_start = 2048 * 512;
    img.bytes[data_start..data_start + 8].copy_from_slice(b"LVDATA!!");
    let (_dir, source) = img.source();

    let pv = read_pv(source.as_ref(), 0).unwrap();
    let lv = &pv.logical_volumes()[0];
    let lv_source = LvSource::new(Arc::clone(&source), 0, &lv.uuid, "rootlv".to_string()).unwrap();
    assert_eq!(lv_source.len(), 10 * 8 * 512);
    let mut buf = vec![0u8; 8];
    lv_source.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"LVDATA!!");
}

#[test]
fn a_nonzero_pv_offset_is_honored_end_to_end() {
    // Same image, but embedded starting at a nonzero offset within a
    // larger buffer -- exercises the "partition-typed Linux LVM" case,
    // not just a bare whole-device PV.
    let pv_offset = 65536u64;
    let mut img = LvmImage::new(2_000_000);
    img.write_metadata_candidate(0, 512, &sample_metadata("rootlv", 10));
    let data_start = 2048 * 512;
    img.bytes[data_start..data_start + 8].copy_from_slice(b"OFFSETOK");

    let mut outer = vec![0u8; pv_offset as usize + img.bytes.len()];
    outer[pv_offset as usize..].copy_from_slice(&img.bytes);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("outer.img");
    std::fs::write(&path, &outer).unwrap();
    let source: Arc<dyn crate::datasource::DataSource> =
        Arc::new(FileDataSource::open(&path).unwrap());

    let pv = read_pv(source.as_ref(), pv_offset).unwrap();
    let lv = &pv.logical_volumes()[0];
    let lv_source = LvSource::new(
        Arc::clone(&source),
        pv_offset,
        &lv.uuid,
        "rootlv".to_string(),
    )
    .unwrap();
    let mut buf = vec![0u8; 8];
    lv_source.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf, b"OFFSETOK");
}

#[test]
fn rejects_a_source_with_no_lvm_label() {
    let bytes = vec![0u8; 4096];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plain.img");
    std::fs::write(&path, &bytes).unwrap();
    let source: Arc<dyn crate::datasource::DataSource> =
        Arc::new(FileDataSource::open(&path).unwrap());
    assert!(read_pv(source.as_ref(), 0).is_err());
}

#[test]
fn refuses_to_open_an_unsupported_segment_type_but_still_lists_it() {
    let text = r#"myvg {
        id = "vgtestuuid0000000000000000000001"
        extent_size = 8
        physical_volumes {
            pv0 {
                id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                pe_start = 2048
                pe_count = 100
            }
        }
        logical_volumes {
            mirrorlv {
                id = "lvuuidmirror00000000000000000001"
                segment_count = 1
                segment1 {
                    start_extent = 0
                    extent_count = 10
                    type = "mirror"
                    stripe_count = 1
                    stripes = ["pv0", 0]
                }
            }
        }
    }
    contents = "Text Format Volume Group"
    version = 1
    "#;
    let mut img = LvmImage::new(2_000_000);
    img.write_metadata_candidate(0, 512, text);
    let (_dir, source) = img.source();

    let pv = read_pv(source.as_ref(), 0).unwrap();
    let lv = &pv.logical_volumes()[0];
    assert_eq!(lv.name, "mirrorlv"); // still enumerated
    match LvSource::new(Arc::clone(&source), 0, &lv.uuid, "mirrorlv".to_string()) {
        Err(e) => assert!(format!("{e}").contains("mirror")),
        Ok(_) => panic!("a mirror segment must not silently open"),
    }
}

/// Real LVM2, verified against a genuine `pvcreate`/`vgcreate`/`lvcreate`
/// volume group rather than only the hand-built fixture above -- a real
/// volume's metadata text, and a real ext4 filesystem living inside the LV,
/// prove this module's output is actually usable end to end (`lvm::LvSource`
/// → `filesystem::ext::ExtParser::mount`), not just internally consistent.
///
/// Set `FORENSICS_LVM_TEST_IMAGE` to a raw disk image containing an LVM
/// physical volume directly (no partition table -- the common real-world
/// deployment, exercising this module's "whole image" integration point)
/// to run this. One was built and verified during development (2026-09-17)
/// in the project's Ubuntu VM (`project_linux_vm`): a 128 MiB loopback
/// file, `pvcreate`/`vgcreate testvg`/`lvcreate -L 64M -n rootlv testvg`,
/// `mkfs.ext4` on the LV, mounted and populated (`hello.txt`,
/// `documents/nested.txt`) -- not committed here (128 MiB, and reproducible
/// from the recipe above), same convention as `FORENSICS_EXT_TEST_IMAGE`.
#[test]
#[ignore]
fn a_real_lvm_volume_group_with_an_ext4_filesystem_inside_its_lv() {
    let Ok(path) = std::env::var("FORENSICS_LVM_TEST_IMAGE") else {
        eprintln!("skipping: set FORENSICS_LVM_TEST_IMAGE to a raw image containing an LVM PV");
        return;
    };
    let path = std::path::Path::new(&path);
    if !path.exists() {
        eprintln!("skipping: {} does not exist", path.display());
        return;
    }

    let source: Arc<dyn crate::datasource::DataSource> =
        Arc::new(FileDataSource::open(path).unwrap());

    let pv = read_pv(source.as_ref(), 0).unwrap();
    assert_eq!(pv.vg_name, "testvg");
    let lvs = pv.logical_volumes();
    assert_eq!(lvs.len(), 1);
    assert_eq!(lvs[0].name, "rootlv");

    let lv_source: Arc<dyn crate::datasource::DataSource> = Arc::new(
        LvSource::new(Arc::clone(&source), 0, &lvs[0].uuid, "rootlv".to_string()).unwrap(),
    );

    // Full stack: the reconstructed LV must itself mount as a real ext4
    // filesystem, with zero code of its own aware that its bytes came from
    // an LVM logical volume rather than a plain partition.
    use crate::filesystem::ext::ExtParser;
    use crate::filesystem::FileSystemParser;
    assert!(ExtParser.detect(lv_source.as_ref()));
    let fs = ExtParser.mount(Arc::clone(&lv_source)).unwrap();
    assert_eq!(fs.info().unwrap().fs_type, "ext4");

    let hello = fs.open_file("/hello.txt").unwrap();
    let mut buf = vec![0u8; hello.len() as usize];
    hello.read_at(0, &mut buf).unwrap();
    assert_eq!(buf, b"hello from a real LVM logical volume");

    let nested = fs.open_file("/documents/nested.txt").unwrap();
    let mut nbuf = vec![0u8; nested.len() as usize];
    nested.read_at(0, &mut nbuf).unwrap();
    assert_eq!(nbuf, b"nested content inside the LV");
}

#[test]
fn deeply_nested_metadata_text_is_an_error_not_a_stack_overflow() {
    let deep = "a {".repeat(100_000);
    assert!(super::text::parse(&deep).is_err());
    let ok = format!("{}x = 1{}", "a {\n".repeat(10), "}\n".repeat(10));
    assert!(super::text::parse(&ok).is_ok());
}
