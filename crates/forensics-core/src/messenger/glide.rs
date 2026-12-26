//! The disk cache of Glide, the image library most Android applications load their pictures with:
//! `…/cache/image_manager_disk_cache/<key>.0`, a `DiskLruCache` whose **`<key>` is the SHA-256 of the
//! address loaded** (Glide's `DataCacheKey` over a URL with no signature is that address's UTF-8 bytes) --
//! so an address a store holds names its file exactly, and a file no address names stays unlinked.
//! Found by hashing the stores' addresses of MeWe and Burner and comparing with the cache's files; for an
//! address the application rewrites before loading it (MeWe: a host and a size), see its module.

use sha2::{Digest, Sha256};

/// The name of the cache file holding what `url` shows.
pub fn cache_name(url: &str) -> String {
    format!("{:x}.0", Sha256::digest(url.as_bytes()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_file_is_named_by_the_hash_of_the_address() {
        // SHA-256("abc")
        assert_eq!(
            super::cache_name("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.0"
        );
    }
}
