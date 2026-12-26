# rars 0.9.4, patched

A copy of the crate [`rars`](https://github.com/bitplane/rars) 0.9.4
(crates.io), MIT OR Apache-2.0 (`LICENSE-APACHE`) — see its `Cargo.toml`. It
replaces the published crate through `[patch.crates-io]` in the workspace's
`Cargo.toml`. Its tests and benchmarks (and their 6 MB of fixtures) are not
copied, except `tests/support`, which the unit tests compile against.

## Why

`rars` reads an archive either from memory or from a file path. Forensics
reads archives *inside* evidence (an E01, a volume): with only those two
choices, a RAR had to be loaded whole into memory (capped at 1 GiB) to be
decoded.

## The change (`forensics.patch`, against the published sources)

- `source.rs`: a third archive source, `ArchiveSource::Reader { open, len }`
  — a caller-supplied opener of fresh `Read + Seek` streams — handled
  everywhere the file source is (`open_seekable`).
- The seekable parsers (`rar13`/`rar15_40` `parse_seekable`, `rar50`
  `parse_file_backed` and their header readers, `io_util::read_exact_at`)
  take any `Read + Seek` instead of `std::fs::File`. Behaviour unchanged.
- Public API: `ArchiveReader::read_reader(open, len)` /
  `read_reader_with_options`, `ArchiveOpener`, `ArchiveRead`.
- Test `a_reader_backed_archive_extracts_exactly_like_a_path_backed_one`:
  every fixture archive extracts identically through both sources.

Verified (2026-10-02) by running the crate's own full test suite with the
patched sources and its fixtures: 1 149 tests pass, 190 fixture archives
identical through both sources; Forensics' libarchive corpus probe
unchanged (510 entries, 107 from RAR archives).

Meant to be proposed upstream; once released there, this copy and the
`[patch.crates-io]` entry go.
