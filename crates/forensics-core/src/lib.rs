//! Forensics engine core: OS/UI-agnostic, plain `cargo test`-able.
//!
//! The central concept is [`datasource::DataSource`] — an abstract,
//! read-only, random-access byte-range interface that every backend (a
//! local file today; a physical device, forensic image, or decrypted
//! volume later) implements identically, so upstream consumers never need
//! to know where the bytes actually come from (cahier des charges §25).

pub(crate) mod abx;
pub mod access;
pub mod acquisition;
pub mod apfs;
pub mod archive;
pub mod artifacts;
pub mod blockfile_cache;
pub mod carving;
pub mod case;
pub mod cim;
pub mod crypto;
pub mod datasource;
pub mod dates;
pub mod dex;
pub mod error;
pub mod ese;
pub mod event_messages;
pub mod evt;
pub mod evtx;
pub mod export;
pub mod filesystem;
pub mod hash;
pub mod hashdb;
pub mod http_cache;
pub mod indexeddb;
pub mod inventory;
pub mod job;
pub(crate) mod keyed_archive;
pub mod leveldb;
pub mod log;
pub mod lvm;
pub mod mail;
pub mod media;
pub mod memory;
pub mod messenger;
pub mod metadata;
pub mod msgpack;
pub mod ocr;
pub mod partition;
pub mod pe;
pub mod perceptual;
pub(crate) mod protobuf;
pub mod registry;
pub mod scan_cache;
pub mod search;
pub mod simple_cache;
pub mod sqlite;
pub mod thumbnail;
pub mod typeid;
pub(crate) mod util;
pub mod viewer;
pub mod vss;
pub mod windows_search;

pub use error::ForensicsError;
