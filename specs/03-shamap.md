# Spec 03: `xrpl-shamap` (`crates/xrpl-shamap`)

## Objective
Implement `rippled`'s 16-way radix Merkle tree (`SHAMap`) used for both the Ledger State Tree (`AccountHash`) and the Ledger Transaction Tree (`TransactionHash`), producing bit-for-bit identical 256-bit Merkle root hashes to C++ `xrpld`.

## Reference C++ `rippled` Files
- `include/xrpl/shamap/SHAMap.h`
- `src/libxrpl/shamap/SHAMapInnerNode.cpp`
- `src/libxrpl/shamap/SHAMapLeafNode.cpp`
- `src/libxrpl/protocol/LedgerHeader.cpp`

## Requirements
1. **Node Types & Hash Rules**:
   - **Empty Tree / Empty Branch**: 32 zero bytes (`[0u8; 32]`).
   - **Account State Leaf (`SHAMapTreeNode::tnACCOUNT_STATE`)**:
     - If data is empty: `[0u8; 32]`.
     - Otherwise: `sha512_half(HashPrefix::LEAF_NODE ("MLN\0") || data || key_32_bytes)` (Note: key is appended at the end for `MLN\0`!).
   - **Transaction without Meta Leaf (`SHAMapTreeNode::tnTRANSACTION_NM`)**:
     - `sha512_half(HashPrefix::TRANSACTION_ID ("TXN\0") || data)` (Key is NOT appended; key IS this hash).
   - **Transaction with Meta Leaf (`SHAMapTreeNode::tnTRANSACTION_MD`)**:
     - `sha512_half(HashPrefix::TX_NODE ("SND\0") || data || key_32_bytes)`.
   - **Inner Node (`SHAMapInnerNode`)**:
     - 16 child branches (`0..16`), indexed by the nibble at depth `d` of the 32-byte key (`(key[d / 2] >> (4 * (1 - (d % 2)))) & 0x0F`).
     - If all 16 children are empty: `[0u8; 32]`.
     - Otherwise (`MIN\0` standard inner node hash):
       `sha512_half(HashPrefix::INNER_NODE ("MIN\0") || child_hash[0] || child_hash[1] || ... || child_hash[15])` (4 + 16 * 32 = 516 bytes hashed).
2. **Tree Operations**:
   - `insert(key: [u8; 32], data: Vec<u8>)`
   - `update(key: [u8; 32], data: Vec<u8>)`
   - `delete(key: [u8; 32]) -> bool`
   - `get(key: &[u8; 32]) -> Option<&[u8]>`
   - `root_hash() -> [u8; 32]`
   - Automatic leaf splitting when two keys collide at depth `d`, and automatic inner-node collapsing when deleting leaves reduces a subtree to 1 or 0 leaves.
3. **Tree Diffing & Merkle Proofs**:
   - `diff(&self, other: &SHAMap) -> Vec<SHAMapDiffItem>` (returns added, modified, deleted keys between two ledgers).
   - `get_proof_path(&self, key: &[u8; 32]) -> Option<Vec<Vec<u8>>>` and `verify_proof(...)` for state/tx sync over `mtGET_LEDGER` / `mtLEDGER_DATA`.
4. **Canonical Ledger Header Hash (`LWR\0`)**:
   - Provide `compute_ledger_header_hash(header: &LedgerHeader) -> [u8; 32]`:
     `sha512_half` of:
     - `HashPrefix::LEDGER_MASTER` (`LWR\0`, 4 bytes)
     - `ledger_seq` (`u32` BE, 4 bytes)
     - `drops` (`u64` BE, 8 bytes)
     - `parent_hash` (32 bytes)
     - `tx_hash` (32 bytes)
     - `account_hash` (32 bytes)
     - `parent_close_time` (`u32` BE, 4 bytes)
     - `close_time` (`u32` BE, 4 bytes)
     - `close_time_resolution` (`u8`, 1 byte)
     - `close_flags` (`u8`, 1 byte)
     (Total 122 bytes).
