//! Deep consistency check of a retained ledger version.

use rayon::prelude::*;
use xrpl_shamap::{compute_leaf_hash, SHAMapKind};

use crate::arena::{Slot, NIL};
use crate::error::FlatStateError;
use crate::store::FlatState;
use crate::util::{hex, mask_key, set_nibble};
use crate::Key;

/// Result of [`FlatState::verify_ledger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerifyReport {
    /// Leaves visited (each read back from the log and re-hashed).
    pub objects: u64,
    /// Inner nodes visited (each re-hashed from its children).
    pub inner_nodes: u64,
}

impl FlatState {
    /// Re-derives everything about retained ledger `seq` from first principles:
    /// every leaf is read back from the log, its key must sit under the leaf's
    /// tree position and its `MLN\0` hash must match; every inner hash is
    /// recomputed from its children; the shape must be canonical (no inner
    /// node below the root with fewer than two keys beneath it); the root and
    /// the object and node counts must match what the store reports.
    ///
    /// Reads every object of the ledger, so it is slow on large states.
    pub fn verify_ledger(&self, seq: u32) -> Result<VerifyReport, FlatStateError> {
        let v = self
            .version(seq)
            .ok_or_else(|| FlatStateError::invalid(format!("ledger {seq} is not retained")))?;
        if v.root == NIL {
            if v.root_hash != [0u8; 32] || v.objects != 0 || v.inner_nodes != 0 {
                return Err(FlatStateError::corrupt(
                    "empty ledger with non-empty summary",
                ));
            }
            return Ok(VerifyReport::default());
        }
        let report = self.verify_inner(v.root, 0, [0u8; 32])?;
        if self.arena.inner(v.root).hash() != v.root_hash {
            return Err(FlatStateError::corrupt(
                "version root hash differs from its root node",
            ));
        }
        if report.objects != v.objects || report.inner_nodes != v.inner_nodes {
            return Err(FlatStateError::corrupt(format!(
                "ledger {seq}: counted {} objects / {} inner nodes, store reports {} / {}",
                report.objects, report.inner_nodes, v.objects, v.inner_nodes
            )));
        }
        Ok(report)
    }

    /// [`FlatState::verify_ledger`] for every retained ledger.
    pub fn verify_all(&self) -> Result<(), FlatStateError> {
        for v in &self.versions {
            self.verify_ledger(v.seq)?;
        }
        Ok(())
    }

    fn verify_leaf(&self, leaf: u32, depth: usize, prefix: &Key) -> Result<(), FlatStateError> {
        let rec = self.log.read(self.arena.leaf_loc(leaf))?;
        if rec.is_tombstone() {
            return Err(FlatStateError::corrupt("leaf points at a tombstone"));
        }
        if mask_key(depth, &rec.key) != *prefix {
            return Err(FlatStateError::corrupt(format!(
                "leaf {} is filed under prefix {} (depth {depth})",
                hex(&rec.key),
                hex(prefix)
            )));
        }
        if compute_leaf_hash(SHAMapKind::State, &rec.key, rec.blob()) != self.arena.leaf_hash(leaf)
        {
            return Err(FlatStateError::corrupt(format!(
                "leaf hash mismatch for key {}",
                hex(&rec.key)
            )));
        }
        Ok(())
    }

    fn verify_inner(
        &self,
        node: u32,
        depth: usize,
        prefix: Key,
    ) -> Result<VerifyReport, FlatStateError> {
        let view = self.arena.inner(node);
        let slots = view.expand();
        if view.hash() != self.arena.compute_inner_hash(node) {
            return Err(FlatStateError::corrupt(format!(
                "inner hash mismatch at depth {depth} prefix {}",
                hex(&prefix)
            )));
        }
        let visit = |b: usize| -> Result<VerifyReport, FlatStateError> {
            let mut child_prefix = prefix;
            set_nibble(&mut child_prefix, depth, b);
            match slots[b] {
                Slot::Empty => Ok(VerifyReport::default()),
                Slot::Leaf(l) => {
                    self.verify_leaf(l, depth + 1, &child_prefix)?;
                    Ok(VerifyReport {
                        objects: 1,
                        inner_nodes: 0,
                    })
                }
                Slot::Inner(n) => self.verify_inner(n, depth + 1, child_prefix),
            }
        };
        let parts: Vec<VerifyReport> = if depth < 2 {
            (0..16usize)
                .into_par_iter()
                .map(visit)
                .collect::<Result<_, _>>()?
        } else {
            (0..16usize).map(visit).collect::<Result<_, _>>()?
        };
        let mut total = VerifyReport {
            objects: 0,
            inner_nodes: 1,
        };
        for p in parts {
            total.objects += p.objects;
            total.inner_nodes += p.inner_nodes;
        }
        if depth > 0 && total.objects < 2 {
            return Err(FlatStateError::corrupt(format!(
                "non-canonical shape: inner node at depth {depth} prefix {} holds {} key(s)",
                hex(&prefix),
                total.objects
            )));
        }
        Ok(total)
    }
}
