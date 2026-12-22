//! Compressed ledger ancestry trie (`rippled::LedgerTrie`) for preferred branch selection.

use std::collections::BTreeMap;
use std::mem;

use xrpl_crypto::Hash256;

/// Lightweight ledger ancestry representation used by [`LedgerTrie`].
///
/// Satisfies the unique-history invariant: `ancestor_at(0)` is always [`Hash256::ZERO`],
/// `ancestor_at(seq)` is `id`, and unknown intermediate ancestors return [`Hash256::ZERO`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerHistory {
    /// Ledger sequence number (`0` for genesis sentinel).
    pub seq: u32,
    /// Lowest contiguous ancestor sequence tracked in `ancestors`.
    pub min_seq: u32,
    /// Canonical hash of this ledger.
    pub id: Hash256,
    ancestors: BTreeMap<u32, Hash256>,
}

impl LedgerHistory {
    /// Creates the genesis sentinel (`seq = 0`, `id = ZERO`) prefixing all ledgers.
    #[must_use]
    pub fn genesis() -> Self {
        let mut ancestors = BTreeMap::new();
        ancestors.insert(0, Hash256::ZERO);
        Self {
            seq: 0,
            min_seq: 0,
            id: Hash256::ZERO,
            ancestors,
        }
    }

    /// Creates a [`LedgerHistory`] from an explicit sequence, hash, and known ancestor map.
    ///
    /// Automatically ensures `(0, Hash256::ZERO)` and `(seq, id)` are present and computes
    /// `min_seq` as the lowest contiguous ancestor sequence tracked in `ancestors`.
    #[must_use]
    pub fn new(seq: u32, id: Hash256, mut ancestors: BTreeMap<u32, Hash256>) -> Self {
        ancestors.entry(0).or_insert(Hash256::ZERO);
        ancestors.insert(seq, id);
        let mut min_seq = seq;
        while min_seq > 0 && ancestors.contains_key(&(min_seq - 1)) {
            min_seq -= 1;
        }
        Self {
            seq,
            min_seq,
            id,
            ancestors,
        }
    }

    /// Creates a [`LedgerHistory`] with an explicit `min_seq` bound.
    #[must_use]
    pub fn with_min_seq(
        seq: u32,
        min_seq: u32,
        id: Hash256,
        mut ancestors: BTreeMap<u32, Hash256>,
    ) -> Self {
        ancestors.entry(0).or_insert(Hash256::ZERO);
        ancestors.insert(seq, id);
        Self {
            seq,
            min_seq: min_seq.min(seq),
            id,
            ancestors,
        }
    }

    /// Returns the lowest contiguous ancestor sequence tracked by this history.
    #[must_use]
    pub const fn min_seq(&self) -> u32 {
        self.min_seq
    }

    /// Returns the ancestor hash at `seq`, or [`Hash256::ZERO`] if unknown.
    #[must_use]
    pub fn ancestor_at(&self, seq: u32) -> Hash256 {
        if seq == self.seq {
            return self.id;
        }
        self.ancestors.get(&seq).copied().unwrap_or(Hash256::ZERO)
    }

    /// Returns the earliest possible mismatching ancestor sequence between `self` and `other`
    /// (`rippled::RCLValidatedLedger::mismatch`), or `min(self.seq, other.seq) + 1` if one is
    /// a prefix of the other within the overlapping tracked `[min_seq, seq]` window.
    #[must_use]
    pub fn mismatch(&self, other: &Self) -> u32 {
        let lower = self.min_seq.max(other.min_seq);
        let upper = self.seq.min(other.seq);

        let mut curr = upper;
        while curr != 0 && self.ancestor_at(curr) != other.ancestor_at(curr) && curr >= lower {
            curr -= 1;
        }

        if curr < lower {
            1
        } else {
            curr.saturating_add(1)
        }
    }
}

/// Tip of a ledger ancestry span returned by [`LedgerTrie::get_preferred`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanTip {
    /// Sequence number of the tip ledger.
    pub seq: u32,
    /// Hash of the tip ledger.
    pub id: Hash256,
    ledger: LedgerHistory,
}

impl SpanTip {
    /// Returns the hash of the ancestor at sequence `seq <= self.seq`.
    #[must_use]
    pub fn ancestor(&self, seq: u32) -> Hash256 {
        self.ledger.ancestor_at(seq)
    }
}

/// Half-open ancestry span `[start, end)` over a [`LedgerHistory`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct Span {
    start: u32,
    end: u32,
    ledger: LedgerHistory,
}

impl Span {
    fn genesis() -> Self {
        Self {
            start: 0,
            end: 1,
            ledger: LedgerHistory::genesis(),
        }
    }

    fn from_ledger(ledger: LedgerHistory) -> Self {
        let end = ledger.seq.saturating_add(1);
        Self {
            start: 0,
            end,
            ledger,
        }
    }

    const fn start(&self) -> u32 {
        self.start
    }

    const fn end(&self) -> u32 {
        self.end
    }

    fn start_id(&self) -> Hash256 {
        self.ledger.ancestor_at(self.start)
    }

    fn clamp(&self, val: u32) -> u32 {
        val.max(self.start).min(self.end)
    }

    fn sub(&self, from: u32, to: u32) -> Option<Self> {
        let new_from = self.clamp(from);
        let new_to = self.clamp(to);
        if new_from < new_to {
            Some(Self {
                start: new_from,
                end: new_to,
                ledger: self.ledger.clone(),
            })
        } else {
            None
        }
    }

    fn from(&self, spot: u32) -> Option<Self> {
        self.sub(spot, self.end)
    }

    fn before(&self, spot: u32) -> Option<Self> {
        self.sub(self.start, spot)
    }

    fn diff(&self, other: &LedgerHistory) -> u32 {
        self.clamp(self.ledger.mismatch(other))
    }

    fn tip(&self) -> SpanTip {
        let tip_seq = self.end - 1;
        SpanTip {
            seq: tip_seq,
            id: self.ledger.ancestor_at(tip_seq),
            ledger: self.ledger.clone(),
        }
    }

    fn merge(a: &Self, b: &Self) -> Self {
        let start = a.start.min(b.start);
        if a.end < b.end {
            Self {
                start,
                end: b.end,
                ledger: b.ledger.clone(),
            }
        } else {
            Self {
                start,
                end: a.end,
                ledger: a.ledger.clone(),
            }
        }
    }
}

#[derive(Debug, Clone)]
struct TrieNode {
    span: Span,
    tip_support: u32,
    branch_support: u32,
    children: Vec<TrieNode>,
}

impl TrieNode {
    fn root() -> Self {
        Self {
            span: Span::genesis(),
            tip_support: 0,
            branch_support: 0,
            children: Vec::new(),
        }
    }

    fn find_by_ledger_id(&self, id: &Hash256) -> Option<&TrieNode> {
        if self.span.tip().id == *id {
            return Some(self);
        }
        for child in &self.children {
            if let Some(found) = child.find_by_ledger_id(id) {
                return Some(found);
            }
        }
        None
    }

    fn find_longest<'a>(&'a self, ledger: &LedgerHistory) -> (&'a TrieNode, u32) {
        let mut curr = self;
        let mut pos = curr.span.diff(ledger);
        loop {
            if pos != curr.span.end() {
                break;
            }
            let mut next_child = None;
            for child in &curr.children {
                let child_pos = child.span.diff(ledger);
                if child_pos > pos {
                    pos = child_pos;
                    next_child = Some(child);
                    break;
                }
            }
            match next_child {
                Some(c) => curr = c,
                None => break,
            }
        }
        (curr, pos)
    }

    fn insert(&mut self, ledger: &LedgerHistory, count: u32) {
        let diff_seq = self.span.diff(ledger);
        if diff_seq == self.span.end() {
            if let Some(idx) = self
                .children
                .iter()
                .position(|child| child.span.diff(ledger) > diff_seq)
            {
                self.children[idx].insert(ledger, count);
                self.branch_support += count;
                return;
            }
        }

        let prefix = self.span.before(diff_seq);
        let old_suffix = self.span.from(diff_seq);
        let new_suffix = Span::from_ledger(ledger.clone()).from(diff_seq);

        if let Some(old_suf) = old_suffix {
            let children = mem::take(&mut self.children);
            let moved = TrieNode {
                span: old_suf,
                tip_support: self.tip_support,
                branch_support: self.branch_support,
                children,
            };
            self.span = prefix.expect("prefix exists when old_suffix exists");
            self.tip_support = 0;
            self.children.push(moved);
        }

        if let Some(new_suf) = new_suffix {
            let child = TrieNode {
                span: new_suf,
                tip_support: count,
                branch_support: count,
                children: Vec::new(),
            };
            self.children.push(child);
            self.branch_support += count;
        } else {
            self.tip_support += count;
            self.branch_support += count;
        }
    }

    fn remove(&mut self, id: &Hash256, count: u32) -> Option<u32> {
        if self.span.tip().id == *id {
            if self.tip_support == 0 {
                return None;
            }
            let removed = count.min(self.tip_support);
            self.tip_support -= removed;
            self.branch_support -= removed;
            return Some(removed);
        }

        for idx in 0..self.children.len() {
            if let Some(removed) = self.children[idx].remove(id, count) {
                self.branch_support -= removed;
                if self.children[idx].tip_support == 0 {
                    if self.children[idx].children.is_empty() {
                        self.children.swap_remove(idx);
                    } else if self.children[idx].children.len() == 1 {
                        let mut grandchild = self.children[idx]
                            .children
                            .pop()
                            .expect("len == 1 checked above");
                        grandchild.span = Span::merge(&self.children[idx].span, &grandchild.span);
                        self.children[idx] = grandchild;
                    }
                }
                return Some(removed);
            }
        }

        None
    }
}

/// Compressed radix trie tracking UNL validation branch support (`rippled::LedgerTrie`).
#[derive(Debug, Clone)]
pub struct LedgerTrie {
    root: TrieNode,
    seq_support: BTreeMap<u32, u32>,
}

impl Default for LedgerTrie {
    fn default() -> Self {
        Self::new()
    }
}

impl LedgerTrie {
    /// Creates an empty [`LedgerTrie`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            root: TrieNode::root(),
            seq_support: BTreeMap::new(),
        }
    }

    /// Returns `true` if no ledgers have support in the trie.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.root.branch_support == 0
    }

    /// Inserts or increments validation support for `ledger` by `count`.
    pub fn insert(&mut self, ledger: &LedgerHistory, count: u32) {
        if count == 0 {
            return;
        }
        self.root.insert(ledger, count);
        *self.seq_support.entry(ledger.seq).or_insert(0) += count;
    }

    /// Decrements validation support for `ledger` by up to `count`, compressing
    /// empty/single-child internal spans. Returns `true` if support was removed.
    pub fn remove(&mut self, ledger: &LedgerHistory, count: u32) -> bool {
        if count == 0 {
            return false;
        }
        let Some(removed) = self.root.remove(&ledger.id, count) else {
            return false;
        };
        if let Some(entry) = self.seq_support.get_mut(&ledger.seq) {
            *entry = entry.saturating_sub(removed);
            if *entry == 0 {
                self.seq_support.remove(&ledger.seq);
            }
        }
        true
    }

    /// Returns the exact tip validation support for `ledger`.
    #[must_use]
    pub fn tip_support(&self, ledger: &LedgerHistory) -> u32 {
        self.root
            .find_by_ledger_id(&ledger.id)
            .map_or(0, |n| n.tip_support)
    }

    /// Returns total validation support for `ledger` and all of its descendants.
    #[must_use]
    pub fn branch_support(&self, ledger: &LedgerHistory) -> u32 {
        if let Some(node) = self.root.find_by_ledger_id(&ledger.id) {
            return node.branch_support;
        }
        let (loc, diff_seq) = self.root.find_longest(ledger);
        if diff_seq > ledger.seq && ledger.seq < loc.span.end() {
            loc.branch_support
        } else {
            0
        }
    }

    /// Returns the total branch support currently tracked in the trie.
    #[must_use]
    pub const fn total_support(&self) -> u32 {
        self.root.branch_support
    }

    /// Determines the preferred ledger tip given `largest_issued` (the highest
    /// sequence validated by the local node), matching `rippled::LedgerTrie::getPreferred`.
    #[must_use]
    pub fn get_preferred(&self, largest_issued: u32) -> Option<SpanTip> {
        if self.is_empty() {
            return None;
        }

        let mut curr = &self.root;
        let mut last_valid: Option<SpanTip> = None;
        let mut uncommitted: u32 = 0;
        let mut seq_iter = self.seq_support.iter().peekable();

        loop {
            let mut next_seq = curr.span.start().saturating_add(1);
            while let Some(&(&seq, &sup)) = seq_iter.peek() {
                if seq < next_seq.max(largest_issued) {
                    uncommitted = uncommitted.saturating_add(sup);
                    seq_iter.next();
                } else {
                    break;
                }
            }

            while next_seq < curr.span.end() && curr.branch_support > uncommitted {
                if let Some(&(&seq, &sup)) = seq_iter.peek() {
                    if seq < curr.span.end() {
                        next_seq = seq.saturating_add(1);
                        uncommitted = uncommitted.saturating_add(sup);
                        seq_iter.next();
                        continue;
                    }
                }
                next_seq = curr.span.end();
            }

            if next_seq < curr.span.end() {
                if let Some(before) = curr.span.before(next_seq) {
                    let tip = before.tip();
                    if tip.seq == 0 || !tip.id.is_zero() {
                        return Some(tip);
                    }
                    return last_valid;
                }
            }

            let (best, margin) = if curr.children.is_empty() {
                (None, 0u32)
            } else if curr.children.len() == 1 {
                let b = &curr.children[0];
                (Some(b), b.branch_support)
            } else {
                let mut sorted: Vec<&TrieNode> = curr.children.iter().collect();
                sorted.sort_by(|a, b| {
                    (b.branch_support, b.span.start_id())
                        .cmp(&(a.branch_support, a.span.start_id()))
                });
                let first = sorted[0];
                let second = sorted[1];
                let mut m = first.branch_support - second.branch_support;
                if first.span.start_id() > second.span.start_id() {
                    m = m.saturating_add(1);
                }
                (Some(first), m)
            };

            if let Some(best_child) = best {
                if margin > uncommitted || uncommitted == 0 {
                    let curr_tip = curr.span.tip();
                    if curr_tip.seq > 0 && !curr_tip.id.is_zero() {
                        last_valid = Some(curr_tip);
                    }
                    curr = best_child;
                    continue;
                }
            }
            break;
        }

        let tip = curr.span.tip();
        if tip.seq > 0 && tip.id.is_zero() {
            return last_valid;
        }
        Some(tip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain_history(ids: &[(u32, u8)]) -> LedgerHistory {
        let mut ancestors = BTreeMap::new();
        for &(seq, tag) in ids {
            ancestors.insert(seq, Hash256([tag; 32]));
        }
        let &(tip_seq, tip_tag) = ids.last().expect("non-empty chain");
        LedgerHistory::new(tip_seq, Hash256([tip_tag; 32]), ancestors)
    }

    #[test]
    fn trie_insert_remove_and_preferred_branch_selection() {
        let mut trie = LedgerTrie::new();
        assert!(trie.is_empty());
        assert!(trie.get_preferred(0).is_none());

        // Common A(1) -> B(2), then fork to C(3) vs D(3) -> E(4)
        let l_c = chain_history(&[(1, 0x0A), (2, 0x0B), (3, 0x0C)]);
        let l_d = chain_history(&[(1, 0x0A), (2, 0x0B), (3, 0x0D)]);
        let l_e = chain_history(&[(1, 0x0A), (2, 0x0B), (3, 0x0D), (4, 0x0E)]);
        let l_b = chain_history(&[(1, 0x0A), (2, 0x0B)]);

        trie.insert(&l_c, 3);
        trie.insert(&l_e, 4);
        assert_eq!(trie.tip_support(&l_c), 3);
        assert_eq!(trie.branch_support(&l_d), 4);
        assert_eq!(trie.branch_support(&l_b), 7);
        assert_eq!(trie.get_preferred(0).unwrap().id, l_e.id);

        // If 2 validators are uncommitted at seq 2 (< largest_issued 3), margin = 4 - 3 + 1 = 2 <= 2
        // so uncommitted can overturn D -> preferred stays at B!
        trie.insert(&l_b, 2);
        assert_eq!(trie.get_preferred(3).unwrap().id, l_b.id);

        // Removing B's uncommitted support restores E
        assert!(trie.remove(&l_b, 2));
        assert_eq!(trie.get_preferred(3).unwrap().id, l_e.id);
    }

    #[test]
    fn trie_tie_breaks_by_larger_start_id() {
        let mut trie = LedgerTrie::new();
        let low = chain_history(&[(1, 0x01), (2, 0x10)]);
        let high = chain_history(&[(1, 0x01), (2, 0x20)]);
        trie.insert(&low, 2);
        trie.insert(&high, 2);
        assert_eq!(trie.get_preferred(0).unwrap().id, high.id);
    }

    #[test]
    fn mismatch_and_branch_support_respect_256_ancestor_cap_past_seq_256() {
        let make_capped_history = |seq: u32, fork_tag: u8| -> LedgerHistory {
            let start = seq.saturating_sub(256);
            let mut ancestors = BTreeMap::new();
            for s in start..=seq {
                let mut h = [0u8; 32];
                h[0..4].copy_from_slice(&s.to_be_bytes());
                h[31] = fork_tag;
                ancestors.insert(s, Hash256(h));
            }
            let tip_id = ancestors[&seq];
            LedgerHistory::new(seq, tip_id, ancestors)
        };

        let h300 = make_capped_history(300, 0x01);
        let h301 = make_capped_history(301, 0x01);
        assert_eq!(h300.min_seq(), 44);
        assert_eq!(h301.min_seq(), 45);
        assert_eq!(h300.mismatch(&h301), 301);
        assert_eq!(h301.mismatch(&h300), 301);

        let h_fork = make_capped_history(301, 0x02);
        assert_eq!(h300.mismatch(&h_fork), 1);

        let mut trie = LedgerTrie::new();
        trie.insert(&h300, 1);
        trie.insert(&h301, 1);
        assert_eq!(trie.tip_support(&h300), 1);
        assert_eq!(trie.tip_support(&h301), 1);
        assert_eq!(trie.branch_support(&h300), 2);
        assert_eq!(trie.get_preferred(300).unwrap().id, h300.id);
    }

    #[test]
    fn get_preferred_never_returns_zero_hash_on_truncated_ancestry_span() {
        let mut trie = LedgerTrie::new();

        // L_105 with truncated ancestry (min_seq = 104), support 3.
        let mut anc_105 = BTreeMap::new();
        anc_105.insert(104, Hash256([0xA4; 32]));
        anc_105.insert(105, Hash256([0xA5; 32]));
        let l_105 = LedgerHistory::with_min_seq(105, 104, Hash256([0xA5; 32]), anc_105);

        // L_100 with full ancestry (min_seq = 1), support 2.
        let mut anc_100 = BTreeMap::new();
        for s in 1..=100u32 {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&s.to_be_bytes());
            h[31] = 0x10;
            anc_100.insert(s, Hash256(h));
        }
        let l_100 = LedgerHistory::new(100, anc_100[&100], anc_100);

        // L_102 with truncated ancestry (min_seq = 101), support 1.
        let mut anc_102 = BTreeMap::new();
        anc_102.insert(101, Hash256([0xB1; 32]));
        anc_102.insert(102, Hash256([0xB2; 32]));
        let l_102 = LedgerHistory::with_min_seq(102, 101, Hash256([0xB2; 32]), anc_102);

        trie.insert(&l_105, 3);
        trie.insert(&l_100, 2);
        trie.insert(&l_102, 1);

        if let Some(tip) = trie.get_preferred(0) {
            assert!(
                tip.seq == 0 || !tip.id.is_zero(),
                "get_preferred must never return a non-zero seq with Hash256::ZERO: {tip:?}"
            );
        }
    }
}
