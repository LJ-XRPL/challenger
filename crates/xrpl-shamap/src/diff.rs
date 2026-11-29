//! Tree diffing between two [`SHAMap`] instances.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::error::SHAMapError;
use crate::map::SHAMap;
use crate::node::{BranchSlot, InnerNode, LeafNode};
use crate::node_id::BRANCH_FACTOR;

/// Classification of a key-level difference between two SHAMaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SHAMapDiffKind {
    /// Key exists only in the target (`other`) map.
    Added,
    /// Key exists in both maps with differing leaf data.
    Modified,
    /// Key exists only in the base (`self`) map.
    Deleted,
}

/// Single key difference produced by [`SHAMap::diff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SHAMapDiffItem {
    /// 32-byte SHAMap key.
    pub key: [u8; 32],
    /// Kind of change (`Added`, `Modified`, or `Deleted`).
    pub kind: SHAMapDiffKind,
    /// Leaf payload in `self` (present for `Modified` and `Deleted`).
    pub old_data: Option<Vec<u8>>,
    /// Leaf payload in `other` (present for `Added` and `Modified`).
    pub new_data: Option<Vec<u8>>,
}

impl SHAMap {
    /// Computes all key-level differences from `self` (old) to `other` (new),
    /// skipping shared `Arc` subtrees and equal-hash subtrees in `O(1)`.
    ///
    /// Returns differences sorted in ascending 256-bit key order.
    pub fn try_diff(&self, other: &SHAMap) -> Result<Vec<SHAMapDiffItem>, SHAMapError> {
        if self.kind != other.kind {
            return Err(SHAMapError::InvalidState(
                "cannot diff SHAMaps of different SHAMapKind",
            ));
        }
        if Arc::ptr_eq(&self.root, &other.root) || self.root_hash() == other.root_hash() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        diff_inners(&self.root, &other.root, &mut out)?;
        out.sort_by_key(|item| item.key);
        Ok(out)
    }

    /// Computes all key-level differences from `self` (old) to `other` (new).
    ///
    /// # Panics
    ///
    /// Panics if either map contains unloaded sync branches; use [`Self::try_diff`]
    /// when diffing potentially incomplete maps.
    #[must_use]
    pub fn diff(&self, other: &SHAMap) -> Vec<SHAMapDiffItem> {
        self.try_diff(other)
            .expect("SHAMap::diff requires complete maps without unloaded nodes")
    }
}

fn diff_inners(
    a: &InnerNode,
    b: &InnerNode,
    out: &mut Vec<SHAMapDiffItem>,
) -> Result<(), SHAMapError> {
    if a.hash() == b.hash() {
        return Ok(());
    }
    for branch in 0..BRANCH_FACTOR {
        match (&a.branches[branch], &b.branches[branch]) {
            (BranchSlot::Empty, BranchSlot::Empty) => {}
            (BranchSlot::Empty, slot_b @ (BranchSlot::Inner(_) | BranchSlot::Leaf(_))) => {
                collect_slot_leaves(slot_b, true, out)?;
            }
            (slot_a @ (BranchSlot::Inner(_) | BranchSlot::Leaf(_)), BranchSlot::Empty) => {
                collect_slot_leaves(slot_a, false, out)?;
            }
            (BranchSlot::Inner(ia), BranchSlot::Inner(ib)) => {
                if !Arc::ptr_eq(ia, ib) && ia.hash() != ib.hash() {
                    diff_inners(ia, ib, out)?;
                }
            }
            (BranchSlot::Leaf(la), BranchSlot::Leaf(lb)) => {
                if Arc::ptr_eq(la, lb) || la.hash == lb.hash {
                    continue;
                }
                if la.key == lb.key {
                    if la.data != lb.data {
                        out.push(SHAMapDiffItem {
                            key: la.key,
                            kind: SHAMapDiffKind::Modified,
                            old_data: Some(la.data.clone()),
                            new_data: Some(lb.data.clone()),
                        });
                    }
                } else {
                    out.push(SHAMapDiffItem {
                        key: la.key,
                        kind: SHAMapDiffKind::Deleted,
                        old_data: Some(la.data.clone()),
                        new_data: None,
                    });
                    out.push(SHAMapDiffItem {
                        key: lb.key,
                        kind: SHAMapDiffKind::Added,
                        old_data: None,
                        new_data: Some(lb.data.clone()),
                    });
                }
            }
            (BranchSlot::Inner(ia), BranchSlot::Leaf(lb)) => {
                if ia.hash() != lb.hash {
                    diff_inner_vs_leaf(ia, lb, true, out)?;
                }
            }
            (BranchSlot::Leaf(la), BranchSlot::Inner(ib)) => {
                if la.hash != ib.hash() {
                    diff_inner_vs_leaf(ib, la, false, out)?;
                }
            }
            (BranchSlot::Unloaded(ha), BranchSlot::Unloaded(hb)) if ha == hb => {}
            (BranchSlot::Unloaded(ha), slot_b) if **ha == slot_b.hash() => {}
            (slot_a, BranchSlot::Unloaded(hb)) if slot_a.hash() == **hb => {}
            (BranchSlot::Unloaded(h), _) | (_, BranchSlot::Unloaded(h)) => {
                return Err(SHAMapError::MissingNode { hash: **h });
            }
        }
    }
    Ok(())
}

fn diff_inner_vs_leaf(
    inner: &InnerNode,
    leaf: &LeafNode,
    leaf_is_new: bool,
    out: &mut Vec<SHAMapDiffItem>,
) -> Result<(), SHAMapError> {
    let mut leaves = Vec::new();
    collect_inner_leaves(inner, &mut leaves)?;
    let mut matched = false;
    for item in leaves {
        if item.key == leaf.key {
            matched = true;
            if item.data != leaf.data {
                let (old_data, new_data) = if leaf_is_new {
                    (Some(item.data.clone()), Some(leaf.data.clone()))
                } else {
                    (Some(leaf.data.clone()), Some(item.data.clone()))
                };
                out.push(SHAMapDiffItem {
                    key: leaf.key,
                    kind: SHAMapDiffKind::Modified,
                    old_data,
                    new_data,
                });
            }
        } else if leaf_is_new {
            out.push(SHAMapDiffItem {
                key: item.key,
                kind: SHAMapDiffKind::Deleted,
                old_data: Some(item.data.clone()),
                new_data: None,
            });
        } else {
            out.push(SHAMapDiffItem {
                key: item.key,
                kind: SHAMapDiffKind::Added,
                old_data: None,
                new_data: Some(item.data.clone()),
            });
        }
    }
    if !matched {
        if leaf_is_new {
            out.push(SHAMapDiffItem {
                key: leaf.key,
                kind: SHAMapDiffKind::Added,
                old_data: None,
                new_data: Some(leaf.data.clone()),
            });
        } else {
            out.push(SHAMapDiffItem {
                key: leaf.key,
                kind: SHAMapDiffKind::Deleted,
                old_data: Some(leaf.data.clone()),
                new_data: None,
            });
        }
    }
    Ok(())
}

fn collect_slot_leaves(
    slot: &BranchSlot,
    is_added: bool,
    out: &mut Vec<SHAMapDiffItem>,
) -> Result<(), SHAMapError> {
    match slot {
        BranchSlot::Empty => Ok(()),
        BranchSlot::Unloaded(h) => Err(SHAMapError::MissingNode { hash: **h }),
        BranchSlot::Leaf(leaf) => {
            if is_added {
                out.push(SHAMapDiffItem {
                    key: leaf.key,
                    kind: SHAMapDiffKind::Added,
                    old_data: None,
                    new_data: Some(leaf.data.clone()),
                });
            } else {
                out.push(SHAMapDiffItem {
                    key: leaf.key,
                    kind: SHAMapDiffKind::Deleted,
                    old_data: Some(leaf.data.clone()),
                    new_data: None,
                });
            }
            Ok(())
        }
        BranchSlot::Inner(inner) => {
            for child in &inner.branches {
                collect_slot_leaves(child, is_added, out)?;
            }
            Ok(())
        }
    }
}

fn collect_inner_leaves<'a>(
    inner: &'a InnerNode,
    out: &mut Vec<&'a LeafNode>,
) -> Result<(), SHAMapError> {
    for slot in &inner.branches {
        match slot {
            BranchSlot::Empty => {}
            BranchSlot::Unloaded(h) => return Err(SHAMapError::MissingNode { hash: **h }),
            BranchSlot::Leaf(leaf) => out.push(leaf),
            BranchSlot::Inner(sub) => collect_inner_leaves(sub, out)?,
        }
    }
    Ok(())
}
