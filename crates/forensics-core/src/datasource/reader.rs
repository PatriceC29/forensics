//! A [`DataSource`] read as a stream (`Read` + `BufRead`): what a streaming
//! decoder (OpenPGP, a decompressor) is handed to read a file of any size
//! without holding it in memory. Each reader has its own position; the source
//! is shared.

use std::io::{self, BufRead, Read};
use std::sync::Arc;

use super::DataSource;

/// Bytes fetched from the source at a time.
const CHUNK: usize = 256 * 1024;

pub struct SourceReader {
    src: Arc<dyn DataSource>,
    /// The source's offset of `buf[0]`.
    at: u64,
    buf: Vec<u8>,
    pos: usize,
}

impl SourceReader {
    pub fn new(src: Arc<dyn DataSource>) -> Self {
        Self {
            src,
            at: 0,
            buf: Vec::new(),
            pos: 0,
        }
    }
}

impl std::fmt::Debug for SourceReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SourceReader")
            .field("at", &(self.at + self.pos as u64))
            .finish()
    }
}

impl Read for SourceReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = {
            let avail = self.fill_buf()?;
            let n = avail.len().min(out.len());
            out[..n].copy_from_slice(&avail[..n]);
            n
        };
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for SourceReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.buf.len() {
            self.at += self.buf.len() as u64;
            self.pos = 0;
            let left = self.src.len().saturating_sub(self.at);
            let want = (left as usize).min(CHUNK);
            self.buf.resize(want, 0);
            let mut filled = 0;
            while filled < want {
                let n = self
                    .src
                    .read_at(self.at + filled as u64, &mut self.buf[filled..])?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            self.buf.truncate(filled);
        }
        Ok(&self.buf[self.pos..])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.buf.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::memory::BytesSource;

    #[test]
    fn a_source_reads_as_a_stream_across_chunks() {
        let data: Vec<u8> = (0..CHUNK * 2 + 77).map(|i| (i % 251) as u8).collect();
        let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(data.clone()));
        let mut r = SourceReader::new(src);
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        assert_eq!(got, data);
        let src: Arc<dyn DataSource> = Arc::new(BytesSource::new(Vec::new()));
        assert_eq!(SourceReader::new(src).fill_buf().unwrap().len(), 0);
    }
}
