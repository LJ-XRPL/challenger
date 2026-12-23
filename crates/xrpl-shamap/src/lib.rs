#![doc = include_str!("../README.md")]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod diff;
pub mod error;
pub mod ledger_header;
pub mod map;
pub mod node;
pub mod node_id;
pub mod proof;
pub mod sparse;
pub mod sync;

pub use diff::{SHAMapDiffItem, SHAMapDiffKind, SHAMapSlotView};
pub use error::SHAMapError;
pub use ledger_header::{
    compute_ledger_header_hash, LedgerHeader, LCF_NO_CONSENSUS_TIME, LEDGER_HEADER_HASHED_LEN,
    LEDGER_HEADER_PREFIXED_LEN, LEDGER_HEADER_RAW_LEN,
};
pub use map::{SHAMap, SHAMapIter, SHAMapNodeInfo};
pub use node::{
    compute_inner_hash, compute_inner_hash_v2, compute_leaf_hash, wire_leaf_key, DecodedNode,
    SHAMapKind, SHAMapNodeType, FULL_INNER_WIRE_THRESHOLD, MIN_WIRE_ITEM_BYTES,
    WIRE_TYPE_ACCOUNT_STATE, WIRE_TYPE_COMPRESSED_INNER, WIRE_TYPE_INNER, WIRE_TYPE_TRANSACTION,
    WIRE_TYPE_TRANSACTION_WITH_META,
};
pub use node_id::{
    mask_id, select_branch, shared_prefix_len, try_select_branch, SHAMapNodeID, BRANCH_FACTOR,
    MAX_DEPTH,
};
pub use proof::{verify_proof, verify_proof_extract, SHAMapProof, SHAMapProofOutcome};
pub use sparse::SparseSHAMap;
pub use sync::shard::{
    DetachedBranch, DetachedRoot, DetachedSync, ExternalBase, LocalNodes, NodeEncoding, SealError,
    SealedBranch, ShardApply, ShardFrontier, SyncShard,
};
pub use sync::{FatBudget, SHAMapNodeCache};
