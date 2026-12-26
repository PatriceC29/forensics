# plist 1.10.0, patched

A copy of the crate [`plist`](https://github.com/ebarnard/rust-plist) 1.10.0
(crates.io), MIT -- see `LICENCE`. It replaces the published crate through
`[patch.crates-io]` in the workspace's `Cargo.toml`. Its tests directory, `src/serde_tests.rs`,
dev-dependencies and the `Cargo.toml.orig` are not copied.

## Why

`Date` held a `std::time::SystemTime`, which on Windows cannot go back before
1601 (on macOS and Linux it can). A plist date earlier than that -- Apple's
"no date", `0001-01-01T00:00:00Z`, is common in iOS backups and macOS
preferences -- then:

- in an XML plist, panicked (`time`'s conversion to `SystemTime` subtracts
  past the limit: "overflow when subtracting duration from instant"), 16
  times during one case's indexing and searches, each losing the file;
- in a binary plist, made the whole plist unreadable, on Windows only.

`to_xml_format` also panicked (an `unwrap` on RFC 3339 formatting) for a date
beyond the year 9999, on every platform.

## The change

`src/date.rs` only: `Date` keeps whole seconds and nanoseconds since the plist
epoch (2001-01-01), as the binary format stores them; the public API is
unchanged. `From<Date> for SystemTime` gives the nearest instant the platform
holds when the date is outside it; `to_xml_format` writes the seconds when RFC
3339 cannot. A test of these cases is in the file. When the crate is updated
upstream, check whether `Date` still holds a `SystemTime`.
