//! 33-byte `SHAMapNodeID` tree coordinates and nibble indexing.

use core::fmt;

use xrpl_crypto::Hash256;

use crate::error::SHAMapError;

/// Maximum leaf depth in a 256-bit nibble radix tree (`256 / 4 = 64`).
pub const MAX_DEPTH: u8 = 64;

/// Number of branches per inner node (`16` = 4-bit nibble fan-out).
pub const BRANCH_FACTOR: usize = 16;

/// Identifies a position `(id, depth)` inside a 16-way SHAMap radix tree.
///
/// The first `depth` nibbles of `id` specify the path from the root (`depth == 0`)
/// to this node; all nibbles at positions `>= depth` are guaranteed to be zero.
/// Wire serialization is 33 bytes: `id[32] || depth[1]`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SHAMapNodeID {
    id: [u8; 32],
    depth: u8,
}

impl SHAMapNodeID {
    /// Returns the root node ID (`id = [0; 32], depth = 0`).
    #[must_use]
    pub const fn root() -> Self {
        Self {
            id: [0u8; 32],
            depth: 0,
        }
    }

    /// Constructs a `SHAMapNodeID` at `depth` (`0..=64`) by masking `key` to its
    /// top `depth` nibbles.
    pub fn new(depth: u8, key: [u8; 32]) -> Result<Self, SHAMapError> {
        if depth > MAX_DEPTH {
            return Err(SHAMapError::InvalidNodeId);
        }
        Ok(Self {
            id: mask_id(depth, key),
            depth,
        })
    }

    /// Returns `true` if this is the root node (`depth == 0`).
    #[must_use]
    pub const fn is_root(&self) -> bool {
        self.depth == 0
    }

    /// Returns the depth (`0..=64`) of this node.
    #[must_use]
    pub const fn depth(&self) -> u8 {
        self.depth
    }

    /// Returns the masked 32-byte node prefix.
    #[must_use]
    pub const fn node_id(&self) -> &[u8; 32] {
        &self.id
    }

    /// Returns the masked 32-byte node prefix as a `Hash256`.
    #[must_use]
    pub const fn as_hash256(&self) -> Hash256 {
        Hash256(self.id)
    }

    /// Returns the child `SHAMapNodeID` for `branch` (`0..=15`) at `depth + 1`.
    pub fn child(&self, branch: u8) -> Result<Self, SHAMapError> {
        if self.depth >= MAX_DEPTH {
            return Err(SHAMapError::DepthExceeded);
        }
        if branch >= BRANCH_FACTOR as u8 {
            return Err(SHAMapError::InvalidNodeId);
        }
        let mut child_id = self.id;
        let byte_idx = (self.depth / 2) as usize;
        if self.depth.is_multiple_of(2) {
            child_id[byte_idx] = (child_id[byte_idx] & 0x0F) | (branch << 4);
        } else {
            child_id[byte_idx] = (child_id[byte_idx] & 0xF0) | branch;
        }
        Ok(Self {
            id: child_id,
            depth: self.depth + 1,
        })
    }

    /// Returns `true` if `self` is a nibble prefix of `key`.
    #[must_use]
    pub fn is_prefix_of(&self, key: &[u8; 32]) -> bool {
        mask_id(self.depth, *key) == self.id
    }

    /// Serializes this node ID to its 33-byte wire representation (`id || depth`).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[..32].copy_from_slice(&self.id);
        out[32] = self.depth;
        out
    }

    /// Parses a 33-byte wire `SHAMapNodeID`, verifying `depth <= 64` and that all
    /// nibbles below `depth` are zero.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SHAMapError> {
        if bytes.len() != 33 {
            return Err(SHAMapError::InvalidNodeId);
        }
        let depth = bytes[32];
        if depth > MAX_DEPTH {
            return Err(SHAMapError::InvalidNodeId);
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(&bytes[..32]);
        if mask_id(depth, id) != id {
            return Err(SHAMapError::InvalidNodeId);
        }
        Ok(Self { id, depth })
    }
}

impl Default for SHAMapNodeID {
    fn default() -> Self {
        Self::root()
    }
}

impl fmt::Debug for SHAMapNodeID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SHAMapNodeID(depth={}, id={})",
            self.depth,
            hex::encode_upper(self.id)
        )
    }
}

impl fmt::Display for SHAMapNodeID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.depth, hex::encode_upper(self.id))
    }
}

/// Returns the 4-bit branch index (`0..=15`) of `key` at `depth` (`0..=63`).
///
/// # Panics
///
/// Panics if `depth >= MAX_DEPTH` (64).
#[must_use]
pub const fn select_branch(depth: u8, key: &[u8; 32]) -> u8 {
    assert!(depth < MAX_DEPTH, "SHAMap depth must be < 64");
    let byte = key[(depth / 2) as usize];
    let shift = 4 * (1 - (depth % 2));
    (byte >> shift) & 0x0F
}

/// Fallible version of [`select_branch`] returning `Err(SHAMapError::DepthExceeded)`
/// when `depth >= 64`.
pub const fn try_select_branch(depth: u8, key: &[u8; 32]) -> Result<u8, SHAMapError> {
    if depth >= MAX_DEPTH {
        return Err(SHAMapError::DepthExceeded);
    }
    Ok(select_branch(depth, key))
}

/// Returns the number of leading 4-bit nibbles shared by `a` and `b` (`0..=64`).
#[must_use]
pub fn shared_prefix_len(a: &[u8; 32], b: &[u8; 32]) -> usize {
    #[cfg(feature = "rattle-native")]
    {
        xrpl_ffi_rattle_bridge::shamap_shared_prefix_len(a, b)
    }
    #[cfg(not(feature = "rattle-native"))]
    {
        for (i, (&ba, &bb)) in a.iter().zip(b.iter()).enumerate() {
            if ba != bb {
                return if (ba >> 4) == (bb >> 4) {
                    i * 2 + 1
                } else {
                    i * 2
                };
            }
        }
        64
    }
}

/// Masks `key` so that only the top `depth` (`0..=64`) nibbles are retained and all
/// trailing nibbles are zeroed.
#[must_use]
pub fn mask_id(depth: u8, key: [u8; 32]) -> [u8; 32] {
    let clamped = depth.min(MAX_DEPTH);
    let mut out = [0u8; 32];
    let full_bytes = (clamped / 2) as usize;
    out[..full_bytes].copy_from_slice(&key[..full_bytes]);
    if clamped % 2 == 1 {
        out[full_bytes] = key[full_bytes] & 0xF0;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_node_id_root_and_children() {
        let root = SHAMapNodeID::root();
        assert!(root.is_root());
        assert_eq!(root.depth(), 0);
        assert_eq!(root.node_id(), &[0u8; 32]);

        let c1 = root.child(0xB).expect("branch 0xB");
        assert_eq!(c1.depth(), 1);
        assert_eq!(c1.node_id()[0], 0xB0);

        let c2 = c1.child(0x9).expect("branch 0x9");
        assert_eq!(c2.depth(), 2);
        assert_eq!(c2.node_id()[0], 0xB9);
        assert_eq!(c2.node_id()[1], 0x00);

        assert!(root.child(16).is_err());
    }

    #[test]
    fn test_node_id_wire_roundtrip_and_validation() {
        let key_bytes =
            hex::decode("b92891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8")
                .unwrap();
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_bytes);

        assert_eq!(select_branch(0, &key), 0xB);
        assert_eq!(select_branch(1, &key), 0x9);
        assert_eq!(select_branch(63, &key), 0x8);

        for depth in 0..=64u8 {
            let nid = SHAMapNodeID::new(depth, key).unwrap();
            assert!(nid.is_prefix_of(&key));
            let wire = nid.to_bytes();
            let decoded = SHAMapNodeID::from_bytes(&wire).unwrap();
            assert_eq!(decoded, nid);
        }

        // Reject wrong length
        assert_eq!(
            SHAMapNodeID::from_bytes(&[0u8; 32]),
            Err(SHAMapError::InvalidNodeId)
        );
        // Reject depth > 64
        let mut bad_depth = [0u8; 33];
        bad_depth[32] = 65;
        assert_eq!(
            SHAMapNodeID::from_bytes(&bad_depth),
            Err(SHAMapError::InvalidNodeId)
        );
        // Reject dirty suffix bits
        let mut dirty = [0u8; 33];
        dirty[0] = 0xAB;
        dirty[32] = 1; // lower nibble of byte 0 must be zero at depth 1
        assert_eq!(
            SHAMapNodeID::from_bytes(&dirty),
            Err(SHAMapError::InvalidNodeId)
        );
    }
}
