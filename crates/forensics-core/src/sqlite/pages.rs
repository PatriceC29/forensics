//! A page of a database read where it is not: a frame of the write-ahead log, a page
//! of a rollback journal -- images of a page as it was at some time, which the
//! viewer shows beside the database (`viewer::sqlite_log`). The reader's own walk
//! follows a tree through the pages the file has now; these functions take a page's
//! bytes as they are given.
//!
//! The bytes are untrusted: counts and pointers are checked against the page, a
//! cell that does not read whole is counted and left out, and nothing is
//! sized by what a page announces.

use super::{be16, varint, Database, Value};

/// What a page is, by its first byte (after the file header on page 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageKind {
    TableLeaf,
    TableInterior,
    IndexLeaf,
    IndexInterior,
    /// Not a B-tree page: an overflow page, a free page, a pointer map, zeroes.
    Other,
}

/// The cells of a table leaf page.
#[derive(Debug, Default)]
pub struct LeafCells {
    /// `(rowid, values)`, in the page's cell order.
    pub rows: Vec<(i64, Vec<Value>)>,
    /// Cells not read: a payload that spills to overflow pages (which the image of
    /// one page does not hold), or a damaged cell.
    pub unread: usize,
}

impl Database {
    /// A reader with no file behind it, for pages that come from elsewhere: `page_size`
    /// and nothing reserved, UTF-8 text.
    pub fn detached(page_size: usize) -> Database {
        Database {
            src: std::sync::Arc::new(crate::datasource::memory::BytesSource::new(Vec::new())),
            wal: None,
            page_size,
            usable: page_size,
            pages: 0,
            encoding: super::Encoding::Utf8,
            raw_text: false,
            cache: Default::default(),
        }
    }

    /// The bytes of page `number` as the file (with its log) has it now.
    pub fn page_bytes(&self, number: u32) -> Vec<u8> {
        self.page(number).map(|p| p.to_vec()).unwrap_or_default()
    }

    pub fn page_size(&self) -> usize {
        self.page_size
    }

    /// The kind of page `page` is (`number` is its number: page 1 starts with the file header).
    pub fn page_kind(&self, page: &[u8], number: u32) -> PageKind {
        let base = if number == 1 { 100 } else { 0 };
        match page.get(base) {
            Some(0x0D) => PageKind::TableLeaf,
            Some(0x05) => PageKind::TableInterior,
            Some(0x0A) => PageKind::IndexLeaf,
            Some(0x02) => PageKind::IndexInterior,
            _ => PageKind::Other,
        }
    }

    /// The rows of the table leaf page `page` (number `number`); nothing when it is
    /// not one.
    pub fn leaf_cells(&self, page: &[u8], number: u32) -> LeafCells {
        let mut out = LeafCells::default();
        if self.page_kind(page, number) != PageKind::TableLeaf {
            return out;
        }
        let base = if number == 1 { 100 } else { 0 };
        let Some(cells) = be16(page, base + 3).map(usize::from) else {
            return out;
        };
        // A cell is at least four bytes, plus its pointer: never more than a page holds.
        let cells = cells.min(page.len() / 6);
        let max_local = self.usable.saturating_sub(35);
        for i in 0..cells {
            let read = (|| {
                let at = usize::from(be16(page, base + 8 + i * 2)?);
                let (size, a) = varint(page, at)?;
                let (rowid, b) = varint(page, at + a)?;
                let size = usize::try_from(size).ok().filter(|s| *s <= max_local)?;
                let payload = page.get(at + a + b..at + a + b + size)?;
                Some((rowid as i64, self.record(payload).ok()?))
            })();
            match read {
                Some(row) => out.rows.push(row),
                None => out.unread += 1,
            }
        }
        out
    }

    /// The cells of the table leaf page image `page` that are gone -- in its free blocks and its
    /// unallocated space --, for a table of `table`'s columns ([`carve`](super::carve): the
    /// bytes SQLite leaves behind a deleted row).
    pub fn carve_cells(
        &self,
        page: &[u8],
        number: u32,
        table: &super::Object,
    ) -> Vec<super::carve::Recovered> {
        let ncols = super::table_columns(&table.sql).len();
        if ncols == 0 || table.root == 0 {
            return Vec::new();
        }
        self.carve_image(
            page,
            number,
            ncols,
            super::carve::first_is_text(table),
            false,
        )
    }

    /// The numbers of the pages of the B-tree rooted at `root`, as the file has them now:
    /// the interior pages, then the leaves (an overflow page of a cell is not one).
    pub fn owned_pages(&self, root: u32) -> Vec<u32> {
        let (mut pages, leaves) = self.tree_pages(root);
        pages.extend(leaves);
        pages
    }
}

#[cfg(test)]
mod tests;
