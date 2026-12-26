# rav1d 1.1.0, patched

A copy of the crate [`rav1d`](https://github.com/memorysafety/rav1d) 1.1.0
(crates.io), BSD-2-Clause — see `COPYING`. It replaces the published crate
through `[patch.crates-io]` in the workspace's `Cargo.toml`. Its assembly
sources (`src/arm`, `src/x86`) are not copied: Forensics builds it without
the `asm` feature, as Rust only. `rust-toolchain.toml` (a nightly pin for
rav1d's own development) is not copied either.

## Why

Forensics decodes AV1 still pictures (AVIF) from untrusted evidence. rav1d
exposes dav1d's C API, whose functions are `extern "C"` — and Rust aborts
the whole process when a panic reaches an `extern "C"` boundary. On damaged
input rav1d does panic (an `unwrap` in `decode.rs`, found by
`viewer::images::tests::damaged_avif_never_takes_the_app_down` on its first
run): a damaged file would have closed the application.

## The change (`forensics.patch`, against the published sources)

Every `extern "C"` (functions, function-pointer types, the DSP fallbacks)
becomes `extern "C-unwind"`: a panic now unwinds to the caller, where
`viewer::images::av1::decode` catches it and reports the file as damaged.
`src/decode.rs` returns an error instead of `unwrap()`ing a missing sequence
header (`rav1d_submit_frame`), and its error path no longer `unwrap()`s a
frame header that a damaged stream lacks: the panic every damaged AVIF of the kind gave
(found by the review fuzzing of 2026-10-22, several hundred times) leaked a
whole decoder each time. `lib.rs` also allows warnings (a local path dependency's are shown on every
build otherwise). `Cargo.toml` takes the `paste!` macro from `pastey`, its maintained fork (`paste` is
abandoned, RUSTSEC-2024-0436). Nothing else changes; the decoder's state after a panic is not trusted
and is leaked, never reused.

Drop this copy if upstream exposes its Rust API (`rav1d_open`, ...) or
switches to `C-unwind` itself.
