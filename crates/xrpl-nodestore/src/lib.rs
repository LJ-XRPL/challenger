//! Content-addressable XRPL `NodeStore` persistence compatible with `rippled`'s
//! 9-byte `NodeObject` header layout (`0..=4`), offering an in-memory backend,
//! a crash-safe append-only disk backend with bounded LRU read cache, and
//! closed-ledger snapshot save/load helpers.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod cache;
pub mod crc32;
pub mod error;
pub mod file;
pub mod ledger;
pub mod memory;
pub mod object;
pub mod store;

pub use cache::{CacheStats, LruCache};
pub use error::NodeStoreError;
pub use file::{CompactStats, FileNodeStore, FileNodeStoreConfig, VerifyStats};
pub use ledger::{
    load_ledger, load_ledger_by_seq, load_shamap, save_ledger, save_ledger_with_base, save_shamap,
    LedgerSnapshot,
};
pub use memory::MemoryNodeStore;
pub use object::{NodeObject, NodeObjectType, NODE_OBJECT_PREFIX_LEN};
pub use store::NodeStore;
