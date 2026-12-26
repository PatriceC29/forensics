use std::collections::BTreeMap;

use super::*;
use crate::case::sources::{add_source, list_sources, NewSource};
use crate::case::Case;
use std::path::Path;

fn src(id: i64, parent: Option<i64>, kind: &str, path: Option<&str>) -> PersistedSource {
    PersistedSource {
        id,
        parent_id: parent,
        host_id: 1,
        display_name: format!("s{id}"),
        backend_kind: kind.to_string(),
        origin_path: path.map(String::from),
        device_id: None,
        volume_uuid: None,
        device_kind: None,
        is_snapshot: false,
        size_bytes: None,
        display_timezone: None,
        partition_offset: None,
        created_on: None,
        modified_on: None,
        accessed_on: None,
    }
}

fn device(id: &str, kind: DeviceKind, size: u64, uuid: Option<&str>) -> DeviceInfo {
    DeviceInfo {
        device_id: id.into(),
        display_name: id.into(),
        vendor: None,
        model: None,
        serial: None,
        bus_type: None,
        size_bytes: size,
        sector_size: 512,
        is_removable: true,
        kind,
        parent_device_id: None,
        is_os_reserved: false,
        is_snapshot: false,
        volume_uuid: uuid.map(String::from),
        filesystem_name: None,
        used_bytes: None,
        free_bytes: None,
    }
}

#[test]
fn only_the_topmost_missing_source_is_reported() {
    let sources = vec![
        src(1, None, "folder", Some("/gone")),
        src(2, Some(1), "local_file", Some("/gone/a.txt")),
        src(3, None, "e01_image", Some("/img.E01")),
        src(4, Some(3), "partition", None),
        src(5, None, "local_file", Some("/also-gone.bin")),
    ];
    let present = |s: &PersistedSource, _| s.id == 3;
    assert_eq!(find_missing(&sources, present), vec![1, 5]);
}

#[test]
fn a_device_is_found_by_volume_uuid_even_under_a_new_id() {
    let mut s = src(1, None, "physical_device", None);
    s.device_id = Some("disk3s1".into());
    s.volume_uuid = Some("U-1".into());
    let now = [device("disk5s1", DeviceKind::Logical, 10, Some("U-1"))];
    assert!(device_present(&s, &now));
    // Without a UUID, the same id must also be the same kind and size.
    let mut disk = src(2, None, "physical_device", None);
    disk.device_id = Some("disk3".into());
    disk.size_bytes = Some(100);
    disk.device_kind = Some("physical".into());
    assert!(!device_present(
        &disk,
        &[device("disk3", DeviceKind::Physical, 64, None)]
    ));
    assert!(device_present(
        &disk,
        &[device("disk3", DeviceKind::Physical, 100, None)]
    ));
}

#[test]
fn a_relocated_file_must_be_a_file_of_the_recorded_size() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("evidence.bin");
    std::fs::write(&f, [0u8; 10]).unwrap();
    let mut s = src(1, None, "local_file", None);
    s.size_bytes = Some(10);
    assert_eq!(check_file(&s, f.to_str().unwrap()), Ok(10));
    s.size_bytes = Some(11);
    assert_eq!(
        check_file(&s, f.to_str().unwrap()),
        Err(Incompatibility::SizeMismatch {
            expected: 11,
            found: 10
        })
    );
    assert_eq!(
        check_file(&s, dir.path().to_str().unwrap()),
        Err(Incompatibility::NotAFile)
    );
}

#[test]
fn an_image_must_keep_its_format_and_hold_its_partitions() {
    let image = src(1, None, "e01_image", Some("/x.E01"));
    let mut part = src(2, Some(1), "partition", None);
    part.partition_offset = Some(1024);
    part.size_bytes = Some(4096);
    assert_eq!(
        check_image(&image, &[&part], "raw_image", 1 << 20),
        Err(Incompatibility::FormatMismatch {
            expected: "e01_image".into(),
            found: "raw_image".into()
        })
    );
    assert_eq!(
        check_image(&image, &[&part], "e01_image", 2048),
        Err(Incompatibility::ImageTooSmall {
            needed: 5120,
            found: 2048
        })
    );
    assert_eq!(check_image(&image, &[&part], "e01_image", 1 << 20), Ok(()));
}

#[test]
fn a_folder_must_hold_something_recorded_inside_the_old_one() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), b"x").unwrap();
    let child = src(2, Some(1), "local_file", Some("/old/a.txt"));
    let other = src(3, Some(1), "local_file", Some("/old/zzz.txt"));
    let path = dir.path().to_str().unwrap();
    assert_eq!(check_folder(&[&child, &other], path), Ok(()));
    assert_eq!(
        check_folder(&[&other], path),
        Err(Incompatibility::UnrelatedFolder)
    );
    assert_eq!(
        check_folder(&[&child], dir.path().join("a.txt").to_str().unwrap()),
        Err(Incompatibility::NotAFolder)
    );
}

#[test]
fn a_device_must_be_the_same_kind_size_and_volume() {
    let mut s = src(1, None, "physical_device", None);
    s.device_kind = Some("logical".into());
    s.size_bytes = Some(100);
    s.volume_uuid = Some("U-1".into());
    let devices = [
        device("disk5", DeviceKind::Physical, 100, None),
        device("disk5s1", DeviceKind::Logical, 100, Some("U-2")),
        device("disk6s1", DeviceKind::Logical, 100, Some("U-1")),
    ];
    assert_eq!(
        check_device(&s, &devices, "nope").unwrap_err(),
        Incompatibility::DeviceNotFound
    );
    assert!(matches!(
        check_device(&s, &devices, "disk5").unwrap_err(),
        Incompatibility::DeviceKindMismatch { .. }
    ));
    assert_eq!(
        check_device(&s, &devices, "disk5s1").unwrap_err(),
        Incompatibility::VolumeMismatch
    );
    assert_eq!(
        check_device(&s, &devices, "disk6s1").unwrap().device_id,
        "disk6s1"
    );
}

#[test]
fn relocating_a_folder_rebases_its_contents_only() {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "TEST-RELOCATE", &BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = crate::case::hosts::create_host(conn, "PC").unwrap();
    let add = |kind, path: &str, parent| {
        add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "x",
                backend_kind: kind,
                origin_path: Some(path),
                parent_source_id: parent,
                ..Default::default()
            },
        )
        .unwrap()
    };
    let folder = add("folder", "/cases/a", None);
    let sub = add("folder", "/cases/a/sub", Some(folder));
    let file = add("local_file", "/cases/a/sub/f.txt", Some(sub));
    let sibling = add("local_file", "/cases/ab/g.txt", None);

    let mut changed = relocate_path(conn, folder, "/new/place").unwrap();
    changed.sort();
    assert_eq!(changed, vec![folder, sub, file]);
    let paths: BTreeMap<i64, String> = list_sources(conn)
        .unwrap()
        .into_iter()
        .map(|s| (s.id, s.origin_path.unwrap()))
        .collect();
    // Compared as paths: rebased with the system's separator.
    assert_eq!(Path::new(&paths[&sub]), Path::new("/new/place/sub"));
    assert_eq!(Path::new(&paths[&file]), Path::new("/new/place/sub/f.txt"));
    assert_eq!(paths[&sibling], "/cases/ab/g.txt");
    assert!(path_taken(conn, folder, "/cases/ab/g.txt").unwrap());
    assert!(!path_taken(conn, folder, "/new/place").unwrap());

    set_size_if_unknown(conn, file, 42).unwrap();
    set_size_if_unknown(conn, file, 7).unwrap();
    let size: i64 = conn
        .query_row("SELECT size_bytes FROM source WHERE id = ?1", [file], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(size, 42);
}

/// A folder moved over another folder already in the case collides through
/// its contents, not just its own root path.
#[test]
fn a_folder_relocated_over_another_sources_contents_collides() {
    let dir = tempfile::tempdir().unwrap();
    let case = Case::create(dir.path(), "TEST-RELOCATE-COLLIDE", &BTreeMap::new(), None).unwrap();
    let conn = case.connection();
    let host = crate::case::hosts::create_host(conn, "PC").unwrap();
    let add = |kind, path: &str, parent| {
        add_source(
            conn,
            &NewSource {
                host_id: host,
                display_name: "x",
                backend_kind: kind,
                origin_path: Some(path),
                parent_source_id: parent,
                ..Default::default()
            },
        )
        .unwrap()
    };
    let moved = add("folder", "/old/a", None);
    add("local_file", "/old/a/f.txt", Some(moved));
    // Another source already reads /elsewhere/f.txt on its own.
    add("local_file", "/elsewhere/f.txt", None);

    let plan = rebased_paths(conn, moved, "/elsewhere").unwrap();
    assert!(plan_collides(conn, &plan).unwrap());
    let plan = rebased_paths(conn, moved, "/fresh").unwrap();
    assert!(!plan_collides(conn, &plan).unwrap());
}
