# ttf-parser 0.25.1, patched

A copy of the crate [`ttf-parser`](https://github.com/harfbuzz/ttf-parser)
0.25.1 (crates.io), MIT OR Apache-2.0 -- see `LICENSE-MIT`,
`LICENSE-APACHE`. It replaces the published crate through
`[patch.crates-io]` in the workspace's `Cargo.toml`. Its tests, examples and
testing tools are not copied.

## Why

The CFF outline reader refuses a charstring that uses the `dotsection`
operator (`12 0`, `UnsupportedOperator`): the whole glyph is dropped. Type 1
fonts converted to CFF -- the `Type1C` programs of many PDFs -- keep that
operator in `i`, `j` and a few punctuation marks, so a page set in such a
font lost every dot-carrying letter (Dark Nights, in the Ivan case: "th s",
"wh ch"). `dotsection` is deprecated by the CFF specification and has no
effect on the outline.

## The change

`src/tables/cff/cff1.rs`: `dotsection` is accepted and ignored (one match
arm and its constant). Nothing else differs from 0.25.1. When the crate is
updated upstream, check whether the arm is still needed.
