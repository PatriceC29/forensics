//! 7z archives, through `sevenz-rust2` (pure Rust, Apache-2.0: LZMA,
//! LZMA2, PPMd, BZip2, Deflate, LZ4, Brotli, the BCJ/delta filters, AES).
//!
//! The crate decodes one *block* (a solid group of files) at a time and
//! hands each file to a callback; an item's content comes from a decoding
//! pass over its block shared by every read of that block
//! ([`super::sequential`]: the block's files read in order cost one pass),
//! streamed out through a bounded channel -- only the block holding the
//! item is decoded, never the whole archive, never the whole item in
//! memory. Encrypted items (an AES coder in their block) are listed and
//! refused; an archive whose *headers* are encrypted can't be listed at all
//! without its password.

use std::io;
use std::sync::Arc;

use super::sequential::{Cursor, Next, Sequential};
use super::{fs_err, ArchiveFs, Content, Item, SourceReader};
use crate::datasource::DataSource;
use crate::error::ForensicsError;
use crate::filesystem::{FileSystem, MetadataField, TimeBasis};

const MAGIC: [u8; 6] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];
const AES: &[u8] = &[0x06, 0xF1, 0x07, 0x01];
/// How far into a self-extracting `.exe` the signature is looked for.
const SFX_SEARCH: u64 = 4 * 1024 * 1024;
/// Methods left out of this build: Zstandard needs C bindings in this
/// crate (never C decoders on evidence); BCJ2 isn't implemented by it.
const UNSUPPORTED: &[&[u8]] = &[&[0x04, 0xF7, 0x11, 0x01], &[0x03, 0x03, 0x01, 0x1B]];

/// `source` as a 7z archive, or `None` when it isn't one.
pub fn open(source: Arc<dyn DataSource>) -> Result<Option<Box<dyn FileSystem>>, ForensicsError> {
    // A self-extracting `.exe`: the archive starts after its PE stub; read
    // it through a view starting at its own signature.
    let start = source.read_range(0..6).map_err(ForensicsError::Io)?;
    let source = if start == MAGIC {
        source
    } else if !start.starts_with(b"MZ") {
        // Not read further: 4 MiB of every other archive for nothing.
        return Ok(None);
    } else {
        let head = source
            .read_range(0..SFX_SEARCH.min(source.len()))
            .map_err(ForensicsError::Io)?;
        if head.get(0..2) != Some(b"MZ") {
            return Ok(None);
        }
        let Some(at) = head.windows(6).position(|w| w == MAGIC) else {
            return Ok(None);
        };
        let (at, len) = (at as u64, source.len());
        let name = source.metadata().display_name.clone();
        Arc::new(crate::filesystem::RunFileSource::new(
            source,
            vec![(at, len - at)],
            len - at,
            name,
            None,
            None,
            None,
        )) as Arc<dyn DataSource>
    };
    // Signature header only (next header size 0): an empty archive.
    let start = source.read_range(0..32).map_err(ForensicsError::Io)?;
    if start.len() == 32 && start[12..20] == [0; 8] {
        return Ok(Some(Box::new(ArchiveFs::new("7z", Vec::new()))));
    }
    refuse_header_bomb(source.as_ref(), &start)?;
    // Encrypted headers: listed with a password of the case, never guessed.
    let mut archive = None;
    for p in super::password_candidates() {
        let mut reader = SourceReader::whole(Arc::clone(&source));
        match sevenz_rust2::Archive::read(&mut reader, &sevenz_rust2::Password::new(&p)) {
            Ok(a) => {
                archive = Some(a);
                break;
            }
            Err(
                sevenz_rust2::Error::PasswordRequired | sevenz_rust2::Error::MaybeBadPassword(_),
            ) => {}
            // A wrong password can also surface as a damaged header.
            Err(_) if !p.is_empty() => {}
            Err(e) => return Err(fs_err(format!("7z: {e}"))),
        }
    }
    let archive = archive.ok_or_else(|| {
        fs_err("7z archive with encrypted headers: no password of the case opens it")
    })?;
    // Each data-carrying file's (block, position among that block's files).
    let positions = block_positions(&archive);
    let decoding = Arc::new(decoding_view(&archive, &positions));
    // One shared decoding pass per block (see `super::sequential`).
    let passes: Vec<Arc<Sequential>> = (0..archive.blocks.len())
        .map(|b| {
            let (source, archive) = (Arc::clone(&source), Arc::clone(&decoding));
            // An encrypted block's password, found once (its first read).
            let password: Arc<std::sync::OnceLock<Option<String>>> = Default::default();
            Arc::new(Sequential::new(move |cursor| {
                let (source, archive) = (Arc::clone(&source), Arc::clone(&archive));
                let password = Arc::clone(&password);
                std::thread::spawn(move || block_pass(source, &archive, b, cursor, &password));
            }))
        })
        .collect();
    let mut items = Vec::with_capacity(archive.files.len());
    for (i, f) in archive.files.iter().enumerate() {
        let block = positions[i].map(|(b, _)| b);
        let encrypted = block.is_some_and(|b| {
            archive.blocks[b]
                .coders
                .iter()
                .any(|c| c.encoder_method_id() == AES)
        });
        let mut attributes = Vec::new();
        let mut metadata = Vec::new();
        if f.has_windows_attributes {
            let a = f.windows_attributes;
            for (bit, name) in [
                (0x01, "read-only"),
                (0x02, "hidden"),
                (0x04, "system"),
                (0x20, "archive"),
            ] {
                if a & bit != 0 {
                    attributes.push(name);
                }
            }
            // p7zip stores a Unix mode in the high half, flagged by 0x8000.
            if a & 0x8000 != 0 {
                let mode = a >> 16;
                metadata.push(MetadataField::new(
                    "Permissions",
                    format!("{:04o}", mode & 0o7777),
                ));
                if mode & 0o170000 == 0o120000 {
                    attributes.push("symlink");
                }
            }
        }
        if f.has_crc {
            metadata.push(MetadataField::new(
                "CRC-32",
                format!("{:08x}", f.crc as u32),
            ));
        }
        if let Some(b) = block {
            let methods: Vec<String> = archive.blocks[b]
                .coders
                .iter()
                .map(|c| method_name(c.encoder_method_id()))
                .collect();
            metadata.push(MetadataField::new("Compression", methods.join(" + ")));
            if f.has_stream && f.size > 0 {
                attributes.push("compressed");
            }
        }
        if encrypted {
            attributes.push("encrypted");
        }
        // A method this build can't decode, said up front rather than at
        // the first read.
        let unsupported = block.and_then(|b| {
            archive.blocks[b]
                .coders
                .iter()
                .map(|c| c.encoder_method_id())
                .find(|id| UNSUPPORTED.contains(id))
                .map(method_name)
        });
        let content = match block {
            _ if f.is_directory => Content::Refused("a folder".into()),
            None => Content::Range(Arc::clone(&source), 0, 0), // empty file
            Some(_) if unsupported.is_some() => Content::Refused(format!(
                "7z compression {} is not supported",
                unsupported.unwrap_or_default()
            )),
            Some(b) => {
                let k = positions[i].map_or(0, |(_, k)| k);
                let (pass, size) = (Arc::clone(&passes[b]), f.size);
                let name = f.name.rsplit(['/', '\\']).next().unwrap_or("").to_string();
                Content::Lazy(Box::new(move || {
                    let pass = Arc::clone(&pass);
                    Ok(Box::new(super::StreamSource::new(
                        move || Ok(pass.reader(k)),
                        size,
                        name.clone(),
                    )))
                }))
            }
        };
        let time = |has: bool, t: sevenz_rust2::NtTime| {
            has.then(|| super::filetime_utc(u64::from(t))).flatten()
        };
        items.push(Item {
            path: f.name.clone(),
            is_dir: f.is_directory,
            size: f.size,
            stored_size: f.compressed_size,
            created: time(f.has_creation_date, f.creation_date),
            modified: time(f.has_last_modified_date, f.last_modified_date),
            accessed: time(f.has_access_date, f.access_date),
            time_basis: TimeBasis::Utc,
            attributes,
            metadata,
            content,
            raw: None,
        });
    }
    Ok(Some(Box::new(ArchiveFs::new("7z", items))))
}

/// `(block, position in it)` of every file that carries data. The crate's
/// `file_block_index` is right for those; it also assigns a block to a
/// data-less entry (a folder) sitting between them, which is ignored here.
fn block_positions(archive: &sevenz_rust2::Archive) -> Vec<Option<(usize, usize)>> {
    let mut next = vec![0usize; archive.blocks.len()];
    archive
        .files
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let b = archive
                .stream_map
                .file_block_index
                .get(i)
                .copied()
                .flatten()?;
            if !f.has_stream || b >= next.len() {
                return None;
            }
            next[b] += 1;
            Some((b, next[b] - 1))
        })
        .collect()
}

/// The archive as the crate's block decoder needs it: each block's
/// data-carrying files contiguous, in order. Its own mapping counts a
/// data-less entry sitting among them as one of the block's files, so the
/// block's last file was never reached (a folder between two files of a
/// solid block, as py7zr writes them -- 7-Zip puts empty entries last).
fn decoding_view(
    archive: &sevenz_rust2::Archive,
    positions: &[Option<(usize, usize)>],
) -> sevenz_rust2::Archive {
    let mut view = archive.clone();
    let mut per_block: Vec<Vec<usize>> = vec![Vec::new(); archive.blocks.len()];
    for (i, p) in positions.iter().enumerate() {
        if let Some((b, _)) = p {
            per_block[*b].push(i);
        }
    }
    view.files.clear();
    view.stream_map.file_block_index.clear();
    // A malformed archive may record fewer than one entry per block.
    view.stream_map
        .block_first_file_index
        .resize(archive.blocks.len(), 0);
    for (b, files) in per_block.iter().enumerate() {
        view.stream_map.block_first_file_index[b] = view.files.len();
        for &i in files {
            view.files.push(archive.files[i].clone());
            view.stream_map.file_block_index.push(Some(b));
        }
    }
    view
}

/// One decoding pass over `block` driving `cursor`: the block's `k`-th
/// data-carrying file is the cursor's entry `k`. `archive` is
/// [`decoding_view`]'s.
fn block_pass(
    source: Arc<dyn DataSource>,
    archive: &sevenz_rust2::Archive,
    block: usize,
    cursor: Arc<Cursor>,
    chosen: &std::sync::OnceLock<Option<String>>,
) {
    let encrypted = archive.blocks[block]
        .coders
        .iter()
        .any(|c| c.encoder_method_id() == AES);
    let password = if encrypted {
        let found = chosen.get_or_init(|| block_password(&source, archive, block));
        match found {
            Some(p) => sevenz_rust2::Password::new(p),
            None => {
                cursor.finish(Some(io::Error::other(
                    "encrypted 7z entry: no password of the case opens it",
                )));
                return;
            }
        }
    } else {
        sevenz_rust2::Password::empty()
    };
    let mut reader = SourceReader::whole(source);
    let decoder = sevenz_rust2::BlockDecoder::new(1, block, archive, &password, &mut reader);
    let mut at = 0usize;
    let result = decoder.for_each_entries(&mut |_, r| {
        let i = at;
        at += 1;
        match cursor.next_entry(i) {
            Next::Skip => {
                io::copy(r, &mut io::sink())?;
                Ok(true)
            }
            Next::Write(mut w) => {
                io::copy(r, &mut w)?;
                Ok(true)
            }
            Next::Stop => Ok(false),
        }
    });
    cursor.finish(result.err().map(|e| io::Error::other(e.to_string())));
}

/// The password of the case that opens an encrypted block: the first that
/// decodes the block's first file to its end, its checksum included (a wrong
/// key gives bytes that fail it, or no stream at all). Its size is compared
/// here: the crate looks at the checksum once the whole size is read, and one
/// wrong key in 256 gives an LZMA2 stream that ends at once, without an error.
fn block_password(
    source: &Arc<dyn DataSource>,
    archive: &sevenz_rust2::Archive,
    block: usize,
) -> Option<String> {
    super::password_candidates().into_iter().find(|p| {
        let mut reader = SourceReader::whole(Arc::clone(source));
        let password = sevenz_rust2::Password::new(p);
        let decoder = sevenz_rust2::BlockDecoder::new(1, block, archive, &password, &mut reader);
        let mut whole = false;
        let read = decoder.for_each_entries(&mut |entry, r| {
            whole = io::copy(r, &mut io::sink())? == entry.size;
            Ok(false)
        });
        read.is_ok() && whole
    })
}

fn method_name(id: &[u8]) -> String {
    match id {
        [0x00] => "Copy".into(),
        [0x21] => "LZMA2".into(),
        [0x03, 0x01, 0x01] => "LZMA".into(),
        [0x03, 0x03, 0x01, 0x03] => "BCJ".into(),
        [0x03, 0x03, 0x01, 0x1B] => "BCJ2".into(),
        [0x04, 0xF7, 0x11, 0x01] => "Zstandard".into(),
        [0x03, 0x04, 0x01] => "PPMd".into(),
        [0x04, 0x01, 0x08] => "Deflate".into(),
        [0x04, 0x02, 0x02] => "BZip2".into(),
        [0x03] => "Delta".into(),
        [0x06, 0xF1, 0x07, 0x01] => "AES-256".into(),
        other => other.iter().map(|b| format!("{b:02X}")).collect(),
    }
}

/// What an encoded (compressed) header may decode to at most: a real
/// archive's list of files is far smaller.
const MAX_DECODED_HEADER: u64 = 256 << 20;

/// `sevenz-rust2` decodes a compressed header whole, as large as it declares,
/// before anything is listed (and before an entry could be told a bomb): its
/// declared size is read here first and one past [`MAX_DECODED_HEADER`]
/// refused. Only the header's streams information is read (7z format,
/// `7zFormat.txt`); what does not parse is left to the library to refuse.
fn refuse_header_bomb(source: &dyn DataSource, start: &[u8]) -> Result<(), ForensicsError> {
    let le64 = |b: &[u8], at: usize| {
        b.get(at..at + 8)
            .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
    };
    let (Some(offset), Some(size)) = (le64(start, 12), le64(start, 20)) else {
        return Ok(());
    };
    if size == 0 || size > MAX_DECODED_HEADER {
        return Ok(());
    }
    let Some(at) = offset.checked_add(32) else {
        return Ok(());
    };
    let Ok(head) = source.read_range(at..at.saturating_add(size)) else {
        return Ok(());
    };
    match encoded_header_sizes(&head) {
        Some(sizes) if sizes.iter().any(|&s| s > MAX_DECODED_HEADER) => Err(fs_err(
            "7z: compressed header declaring more than 256 MiB once decoded (refused)",
        )),
        _ => Ok(()),
    }
}

/// The unpack sizes an encoded header (`kEncodedHeader`, then its streams
/// information) declares; `None` when it is not one, or does not parse.
fn encoded_header_sizes(b: &[u8]) -> Option<Vec<u64>> {
    let mut at = 0usize;
    let byte = |at: &mut usize| -> Option<u8> {
        let v = *b.get(*at)?;
        *at += 1;
        Some(v)
    };
    // A 7z number: the high bits of the first byte say how many bytes follow.
    let number = |at: &mut usize| -> Option<u64> {
        let first = byte(at)?;
        let mut mask = 0x80u8;
        let mut value = 0u64;
        for i in 0..8 {
            if first & mask == 0 {
                let high = u64::from(first & mask.wrapping_sub(1));
                return Some(value | (high << (8 * i)));
            }
            value |= u64::from(byte(at)?) << (8 * i);
            mask >>= 1;
        }
        Some(value)
    };
    if byte(&mut at)? != 0x17 {
        return None; // kEncodedHeader
    }
    let mut id = byte(&mut at)?;
    if id == 0x06 {
        // kPackInfo: position, count, then properties up to kEnd.
        number(&mut at)?;
        let streams = number(&mut at)?.min(1 << 16);
        loop {
            match byte(&mut at)? {
                0x00 => break,
                0x09 => {
                    for _ in 0..streams {
                        number(&mut at)?;
                    }
                }
                _ => return None,
            }
        }
        id = byte(&mut at)?;
    }
    if id != 0x07 || byte(&mut at)? != 0x0B {
        return None; // kUnpackInfo, kFolder
    }
    let folders = number(&mut at)?.min(1 << 10);
    if byte(&mut at)? != 0 {
        return None; // external
    }
    let mut outs_per_folder = Vec::new();
    for _ in 0..folders {
        let coders = number(&mut at)?.min(64);
        let (mut ins, mut outs) = (0u64, 0u64);
        for _ in 0..coders {
            let flags = byte(&mut at)?;
            at += usize::from(flags & 0x0F); // codec id
            let (i, o) = if flags & 0x10 != 0 {
                (number(&mut at)?, number(&mut at)?)
            } else {
                (1, 1)
            };
            ins = ins.saturating_add(i);
            outs = outs.saturating_add(o);
            if flags & 0x20 != 0 {
                let props = usize::try_from(number(&mut at)?).ok()?;
                at = at.checked_add(props)?;
            }
        }
        let binds = outs.checked_sub(1)?;
        for _ in 0..binds.min(64) {
            number(&mut at)?;
            number(&mut at)?;
        }
        let packed = ins.checked_sub(binds)?;
        if packed > 1 {
            for _ in 0..packed.min(64) {
                number(&mut at)?;
            }
        }
        outs_per_folder.push(outs.min(64));
    }
    if byte(&mut at)? != 0x0C {
        return None; // kCodersUnpackSize
    }
    let mut sizes = Vec::new();
    for outs in outs_per_folder {
        for _ in 0..outs {
            sizes.push(number(&mut at)?);
        }
    }
    Some(sizes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filesystem::archive::zip::tests::source;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/testdata/compressed/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    /// Whether `path` reads to its end (an encrypted entry is listed, and opened,
    /// but not read without its password).
    fn readable(fs: &dyn FileSystem, path: &str) -> bool {
        fs.open_file(path)
            .ok()
            .is_some_and(|s| s.read_range(0..s.len()).is_ok())
    }

    fn read_all(fs: &dyn FileSystem, path: &str) -> Vec<u8> {
        let s = fs.open_file(path).unwrap();
        s.read_range(0..s.len()).unwrap()
    }

    /// A solid archive made by 7-Zip itself: files from inside the solid
    /// block read back exactly, in any order, with random access.
    #[test]
    fn a_solid_archive_reads_any_file() {
        let fs = open(source(fixture("sample.7z"), "sample.7z"))
            .unwrap()
            .unwrap();
        let text: &[u8] = include_bytes!("../../../testdata/compressed/sample.txt");
        assert_eq!(read_all(fs.as_ref(), "/docs/sample.txt"), text);
        assert_eq!(read_all(fs.as_ref(), "/hello.txt"), b"hello 7z\n");
        let s = fs.open_file("/docs/sample.txt").unwrap();
        let mut tail = [0u8; 32];
        s.read_at(s.len() - 32, &mut tail).unwrap();
        assert_eq!(&tail, &text[text.len() - 32..]);
        let mut head = [0u8; 32];
        s.read_at(0, &mut head).unwrap();
        assert_eq!(&head, &text[..32]);
        let row = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "hello.txt")
            .unwrap();
        assert!(row.modified.is_some());
    }

    /// An archive encrypted with a password of the case opens; its headers too.
    #[test]
    fn encrypted_content_opens_with_a_password_of_the_case() {
        use sevenz_rust2::encoder_options::AesEncoderOptions;
        let _guard = crate::crypto::document_passwords::test_guard();
        let text = "Le texte chiffré de la preuve.\n".repeat(50);
        for headers in [false, true] {
            let mut w = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
            w.set_encrypt_header(headers);
            w.set_content_methods(vec![
                AesEncoderOptions::new(sevenz_rust2::Password::new("motdepasse")).into(),
                sevenz_rust2::encoder_options::Lzma2Options::from_level(5).into(),
            ]);
            w.push_archive_entry(
                sevenz_rust2::ArchiveEntry::new_file("secret.txt"),
                Some(text.as_bytes()),
            )
            .unwrap();
            let bytes = w.finish().unwrap().into_inner();
            // No password of the case: closed (the headers: not even listed).
            crate::crypto::document_passwords::set(Vec::new());
            match open(source(bytes.clone(), "s.7z")) {
                Ok(Some(fs)) => assert!(!headers && !readable(fs.as_ref(), "/secret.txt")),
                Err(e) => assert!(headers && e.to_string().contains("no password of the case")),
                Ok(None) => panic!("a 7z"),
            }
            // A wrong one and the right one: it opens.
            crate::crypto::document_passwords::set(vec!["autre".into(), "motdepasse".into()]);
            let fs = open(source(bytes, "s.7z")).unwrap().unwrap();
            assert_eq!(
                read_all(fs.as_ref(), "/secret.txt"),
                text.as_bytes(),
                "headers {headers}"
            );
        }
        crate::crypto::document_passwords::set(Vec::new());
    }

    /// Among a thousand wrong passwords, a few give a stream that ends at once: none
    /// of them is taken for the right one, at the end of the list.
    #[test]
    fn a_long_list_of_wrong_passwords_does_not_hide_the_right_one() {
        use sevenz_rust2::encoder_options::{AesEncoderOptions, Lzma2Options};
        let _guard = crate::crypto::document_passwords::test_guard();
        let mut w = sevenz_rust2::ArchiveWriter::new(std::io::Cursor::new(Vec::new())).unwrap();
        w.set_content_methods(vec![
            AesEncoderOptions {
                password: sevenz_rust2::Password::new("motdepasse"),
                iv: [7; 16],
                salt: [9; 16],
                num_cycles_power: 4,
            }
            .into(),
            Lzma2Options::from_level(1).into(),
        ]);
        let text = "Le texte chiffré de la preuve.\n".repeat(50);
        w.push_archive_entry(
            sevenz_rust2::ArchiveEntry::new_file("secret.txt"),
            Some(text.as_bytes()),
        )
        .unwrap();
        let bytes = w.finish().unwrap().into_inner();
        let wrong = (0..1000).map(|n| format!("faux{n}"));
        crate::crypto::document_passwords::set(wrong.chain(["motdepasse".into()]).collect());
        let fs = open(source(bytes, "s.7z")).unwrap().unwrap();
        assert_eq!(read_all(fs.as_ref(), "/secret.txt"), text.as_bytes());
        crate::crypto::document_passwords::set(Vec::new());
    }

    #[test]
    fn encrypted_content_is_listed_and_refused() {
        let _guard = crate::crypto::document_passwords::test_guard();
        crate::crypto::document_passwords::set(Vec::new());
        let fs = open(source(fixture("encrypted.7z"), "encrypted.7z"))
            .unwrap()
            .unwrap();
        let row = fs
            .read_dir("/")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "secret.txt")
            .unwrap();
        assert!(row.attributes.contains(&"encrypted"));
        assert!(!readable(fs.as_ref(), "/secret.txt"));
    }

    #[test]
    fn anything_else_is_not_a_7z_and_damage_never_panics() {
        assert!(open(source(b"not an archive at all".to_vec(), "x.7z"))
            .unwrap()
            .is_none());
        let data = fixture("sample.7z");
        for cut in [10usize, 40, data.len() / 2, data.len() - 5] {
            let _ = open(source(data[..cut].to_vec(), "x.7z"));
        }
    }
}

#[cfg(test)]
mod header_bomb_tests {
    /// A real encoded header (7-Zip's) parses to its true size; the same
    /// with a declared size of 16 GiB is a bomb.
    #[test]
    fn an_encoded_headers_declared_size_is_read() {
        let d = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/compressed/sample.7z"
        ))
        .unwrap();
        let off = u64::from_le_bytes(d[12..20].try_into().unwrap()) as usize;
        let size = u64::from_le_bytes(d[20..28].try_into().unwrap()) as usize;
        let head = &d[32 + off..32 + off + size];
        let sizes = super::encoded_header_sizes(head).expect("an encoded header");
        assert!(
            !sizes.is_empty() && sizes.iter().all(|&s| s > 0 && s < 1 << 20),
            "{sizes:?}"
        );
        // Hand-made: pack info (one stream of 10 bytes), one folder of one
        // LZMA coder (5 bytes of properties), whose output is 2^34 bytes --
        // a 7z number: 0xF8, then five bytes little endian.
        let bomb = [
            0x17, 0x06, 0x00, 0x01, 0x09, 0x0A, 0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x23, 0x03,
            0x01, 0x01, 0x05, 0x5D, 0x00, 0x00, 0x10, 0x00, 0x0C, 0xF8, 0x00, 0x00, 0x00, 0x00,
            0x04, 0x00,
        ];
        assert_eq!(super::encoded_header_sizes(&bomb), Some(vec![1 << 34]));
    }
}
