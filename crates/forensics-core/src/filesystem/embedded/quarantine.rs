//! A file Microsoft Defender quarantined (`Quarantine\ResourceData\<xx>\<SHA-1>`,
//! `crypto::defender`): the file itself, decrypted, as the one element of its
//! `ResourceData` file -- viewed, hashed, exported like any file. RC4 has no
//! random access: the element is a stream from the header's end.

use std::io::{self, Read};
use std::sync::Arc;

use super::super::archive::{Content, Item, SourceReader, StreamSource};
use super::{element, field};
use crate::crypto::defender;
use crate::crypto::rc4::Rc4;
use crate::datasource::DataSource;

struct Decrypting {
    inner: SourceReader,
    rc4: Rc4,
}

impl Read for Decrypting {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.rc4.apply(&mut buf[..n]);
        Ok(n)
    }
}

pub(super) fn candidate(name: &str, head: &[u8]) -> bool {
    defender::is_resource_data(name, head)
}

pub(super) fn items(source: &Arc<dyn DataSource>, name: Option<&str>) -> Option<Vec<Item>> {
    let name = name?.rsplit(['/', '\\']).next()?.to_string();
    let first = source.read_range(0..16).ok()?;
    if !defender::is_resource_data(&name, &first) {
        return None;
    }
    let header = source
        .read_range(0..defender::header_len(&first)? as u64)
        .ok()?;
    let (at, len) = defender::content_span(&defender::decrypt(&header))?;
    let len = len.min(source.len().saturating_sub(at));
    let src = Arc::clone(source);
    let label = name.clone();
    let content = Content::Lazy(Box::new(move || {
        let src = Arc::clone(&src);
        let open = move || {
            let mut r = Decrypting {
                inner: SourceReader {
                    source: Arc::clone(&src),
                    pos: 0,
                    end: at + len,
                },
                rc4: defender::stream(),
            };
            // The header's key stream spent, unread.
            io::copy(&mut (&mut r).take(at), &mut io::sink())?;
            Ok(Box::new(r) as Box<dyn Read + Send>)
        };
        Ok(Box::new(StreamSource::new(open, len, label.clone())) as Box<dyn DataSource>)
    }));
    Some(vec![element(
        name,
        len,
        content,
        vec![field(
            "Embedded in",
            "Microsoft Defender quarantine (decrypted)",
        )],
    )])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datasource::file_source::FileDataSource;

    #[test]
    fn the_quarantined_file_is_the_element() {
        use sha1::Digest;
        let name = "F9460C6D2F39281734F9637BE7DDA96EA9AACD56";
        let path = format!(
            "{}/testdata/defender/Quarantine/ResourceData/F9/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let src: Arc<dyn DataSource> =
            Arc::new(FileDataSource::open(std::path::Path::new(&path)).unwrap());
        let head = src.read_range(0..16).unwrap();
        assert!(super::super::candidate(name, &head));
        let fs = super::super::open(src, Some(name)).unwrap().unwrap();
        let file = fs.open_file(&format!("/{name}")).unwrap();
        let bytes = file.read_range(0..file.len()).unwrap();
        assert_eq!(bytes.len(), 68);
        assert_eq!(
            format!("{:x}", sha1::Sha1::digest(&bytes)),
            "3395856ce81f2b7382dee72602f798b642f14140"
        );
        // Read again from the middle: the stream restarts right.
        assert_eq!(file.read_range(20..30).unwrap(), bytes[20..30]);
    }
}
