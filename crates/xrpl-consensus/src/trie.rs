//! Compressed ledger ancestry trie (`rippled::LedgerTrie`) for preferred branch selection.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::mem;

use xrpl_crypto::Hash256;

#[inline]
fn hash_words_be(h: Hash256) -> [u64; 4] {
    let b = h.0;
    [
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
    ]
}

#[inline]
fn hash_eq(a: Hash256, b: Hash256) -> bool {
    let wa = hash_words_be(a);
    let wb = hash_words_be(b);
    wa[0] == wb[0] && wa[1] == wb[1] && wa[2] == wb[2] && wa[3] == wb[3]
}

#[inline]
fn hash_cmp(a: Hash256, b: Hash256) -> Ordering {
    let wa = hash_words_be(a);
    let wb = hash_words_be(b);
    wa[0]
        .cmp(&wb[0])
        .then_with(|| wa[1].cmp(&wb[1]))
        .then_with(|| wa[2].cmp(&wb[2]))
        .then_with(|| wa[3].cmp(&wb[3]))
}

#[inline]
fn hash_is_zero(h: Hash256) -> bool {
    let w = hash_words_be(h);
    (w[0] | w[1] | w[2] | w[3]) == 0
}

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
    ancestors: Vec<(u32, Hash256)>,
}

impl LedgerHistory {
    /// Creates the genesis sentinel (`seq = 0`, `id = ZERO`) prefixing all ledgers.
    #[must_use]
    pub fn genesis() -> Self {
        Self {
            seq: 0,
            min_seq: 0,
            id: Hash256::ZERO,
            ancestors: vec![(0, Hash256::ZERO)],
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
            ancestors: ancestors.into_iter().collect(),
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
            ancestors: ancestors.into_iter().collect(),
        }
    }

    /// Creates a [`LedgerHistory`] directly from pre-sorted `(seq, hash)` ancestor pairs
    /// with an explicit `min_seq` bound (must include `(0, Hash256::ZERO)` and `(seq, id)`).
    #[must_use]
    pub fn from_sorted_ancestors(
        seq: u32,
        min_seq: u32,
        id: Hash256,
        ancestors: Vec<(u32, Hash256)>,
    ) -> Self {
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
        let slice = self.ancestors.as_slice();
        #[cfg(kani)]
        {
            assert!(slice.len() <= 3);
            for i in 0..3 {
                if i >= slice.len() {
                    break;
                }
                let (s, h) = slice[i];
                if s == seq {
                    return h;
                }
            }
            Hash256::ZERO
        }
        #[cfg(not(kani))]
        match slice.binary_search_by_key(&seq, |&(s, _)| s) {
            Ok(idx) => slice[idx].1,
            Err(_) => Hash256::ZERO,
        }
    }

    /// Returns the earliest possible mismatching ancestor sequence between `self` and `other`
    /// (`rippled::RCLValidatedLedger::mismatch`), or `min(self.seq, other.seq) + 1` if one is
    /// a prefix of the other within the overlapping tracked `[min_seq, seq]` window.
    #[must_use]
    pub fn mismatch(&self, other: &Self) -> u32 {
        let lower = self.min_seq.max(other.min_seq);
        let upper = self.seq.min(other.seq);

        let mut curr = upper;
        while curr != 0
            && !hash_eq(self.ancestor_at(curr), other.ancestor_at(curr))
            && curr >= lower
        {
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
        let mut curr = self;
        let diff_seq = loop {
            let diff_seq = curr.span.diff(ledger);
            if diff_seq == curr.span.end() {
                if let Some(idx) = curr
                    .children
                    .iter()
                    .position(|child| child.span.diff(ledger) > diff_seq)
                {
                    curr.branch_support += count;
                    curr = &mut curr.children[idx];
                    continue;
                }
            }
            break diff_seq;
        };

        let prefix = curr.span.before(diff_seq);
        let old_suffix = curr.span.from(diff_seq);
        let new_suffix = Span::from_ledger(ledger.clone()).from(diff_seq);

        if let Some(old_suf) = old_suffix {
            let children = mem::take(&mut curr.children);
            let moved = TrieNode {
                span: old_suf,
                tip_support: curr.tip_support,
                branch_support: curr.branch_support,
                children,
            };
            curr.span = prefix.expect("prefix exists when old_suffix exists");
            curr.tip_support = 0;
            curr.children.push(moved);
        }

        if let Some(new_suf) = new_suffix {
            let child = TrieNode {
                span: new_suf,
                tip_support: count,
                branch_support: count,
                children: Vec::new(),
            };
            curr.children.push(child);
            curr.branch_support += count;
        } else {
            curr.tip_support += count;
            curr.branch_support += count;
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
    seq_support: Vec<(u32, u32)>,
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
            seq_support: Vec::new(),
        }
    }

    /// Constructs a canonical two-branch fork [`LedgerTrie`] directly for bounded
    /// formal verification and unit testing without dynamic `insert` splitting overhead.
    ///
    /// Equivalence with `LedgerTrie::insert` is asserted by unit tests in `trie::tests`.
    #[cfg(any(test, kani))]
    #[must_use]
    pub fn from_two_branch_fork(
        fork_seq: u32,
        branch_a: LedgerHistory,
        support_a: u32,
        branch_b: LedgerHistory,
        support_b: u32,
    ) -> Self {
        let total = support_a.saturating_add(support_b);
        let child_a = TrieNode {
            span: Span {
                start: fork_seq,
                end: branch_a.seq.saturating_add(1),
                ledger: branch_a.clone(),
            },
            tip_support: support_a,
            branch_support: support_a,
            children: Vec::new(),
        };
        let child_b = TrieNode {
            span: Span {
                start: fork_seq,
                end: branch_b.seq.saturating_add(1),
                ledger: branch_b.clone(),
            },
            tip_support: support_b,
            branch_support: support_b,
            children: Vec::new(),
        };
        let shared = TrieNode {
            span: Span {
                start: 1,
                end: fork_seq,
                ledger: branch_a.clone(),
            },
            tip_support: 0,
            branch_support: total,
            children: vec![child_a, child_b],
        };
        let root = TrieNode {
            span: Span::genesis(),
            tip_support: 0,
            branch_support: total,
            children: vec![shared],
        };
        let seq_support = if branch_a.seq == branch_b.seq {
            vec![(branch_a.seq, total)]
        } else if branch_a.seq < branch_b.seq {
            vec![(branch_a.seq, support_a), (branch_b.seq, support_b)]
        } else {
            vec![(branch_b.seq, support_b), (branch_a.seq, support_a)]
        };
        Self { root, seq_support }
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
        let mut insert_idx = self.seq_support.len();
        for (idx, &mut (s, ref mut sup)) in self.seq_support.iter_mut().enumerate() {
            if s == ledger.seq {
                *sup += count;
                return;
            }
            if s > ledger.seq {
                insert_idx = idx;
                break;
            }
        }
        self.seq_support.insert(insert_idx, (ledger.seq, count));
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
        if let Some(idx) = self.seq_support.iter().position(|&(s, _)| s == ledger.seq) {
            self.seq_support[idx].1 = self.seq_support[idx].1.saturating_sub(removed);
            if self.seq_support[idx].1 == 0 {
                self.seq_support.remove(idx);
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
        let (seq, id, ledger) = self.get_preferred_ref(largest_issued)?;
        Some(SpanTip {
            seq,
            id,
            ledger: ledger.clone(),
        })
    }

    fn get_preferred_ref(&self, largest_issued: u32) -> Option<(u32, Hash256, &LedgerHistory)> {
        if self.is_empty() {
            return None;
        }

        let mut curr = &self.root;
        let mut last_valid: Option<(u32, Hash256, &LedgerHistory)> = None;
        let mut uncommitted: u32 = 0;
        let mut seq_idx: usize = 0;

        loop {
            let mut next_seq = curr.span.start().saturating_add(1);
            while seq_idx < self.seq_support.len() {
                let (seq, sup) = self.seq_support[seq_idx];
                if seq < next_seq.max(largest_issued) {
                    uncommitted = uncommitted.saturating_add(sup);
                    seq_idx += 1;
                } else {
                    break;
                }
            }

            while next_seq < curr.span.end() && curr.branch_support > uncommitted {
                if seq_idx < self.seq_support.len() {
                    let (seq, sup) = self.seq_support[seq_idx];
                    if seq < curr.span.end() {
                        next_seq = seq.saturating_add(1);
                        uncommitted = uncommitted.saturating_add(sup);
                        seq_idx += 1;
                        continue;
                    }
                }
                next_seq = curr.span.end();
            }

            if next_seq < curr.span.end() {
                let clamped = curr.span.clamp(next_seq);
                if curr.span.start() < clamped {
                    let tip_seq = clamped - 1;
                    let tip_id = curr.span.ledger.ancestor_at(tip_seq);
                    if tip_seq == 0 || !hash_is_zero(tip_id) {
                        return Some((tip_seq, tip_id, &curr.span.ledger));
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
                let mut first: Option<(&TrieNode, Hash256)> = None;
                let mut second: Option<(&TrieNode, Hash256)> = None;
                for child in &curr.children {
                    let c_sup = child.branch_support;
                    let c_id = child.span.start_id();
                    match first {
                        None => first = Some((child, c_id)),
                        Some((f, f_id)) => {
                            let f_cmp = c_sup
                                .cmp(&f.branch_support)
                                .then_with(|| hash_cmp(c_id, f_id));
                            if f_cmp == Ordering::Greater {
                                second = first;
                                first = Some((child, c_id));
                            } else if second.is_none_or(|(s, s_id)| {
                                c_sup
                                    .cmp(&s.branch_support)
                                    .then_with(|| hash_cmp(c_id, s_id))
                                    == Ordering::Greater
                            }) {
                                second = Some((child, c_id));
                            }
                        }
                    }
                }
                let (first, first_id) = first.expect("children.len() >= 2");
                let (second, second_id) = second.expect("children.len() >= 2");
                let mut m = first.branch_support - second.branch_support;
                if hash_cmp(first_id, second_id) == Ordering::Greater {
                    m = m.saturating_add(1);
                }
                (Some(first), m)
            };

            if let Some(best_child) = best {
                if margin > uncommitted || uncommitted == 0 {
                    let curr_seq = curr.span.end() - 1;
                    let curr_id = curr.span.ledger.ancestor_at(curr_seq);
                    if curr_seq > 0 && !hash_is_zero(curr_id) {
                        last_valid = Some((curr_seq, curr_id, &curr.span.ledger));
                    }
                    curr = best_child;
                    continue;
                }
            }
            break;
        }

        let tip_seq = curr.span.end() - 1;
        let tip_id = curr.span.ledger.ancestor_at(tip_seq);
        if tip_seq > 0 && hash_is_zero(tip_id) {
            return last_valid;
        }
        Some((tip_seq, tip_id, &curr.span.ledger))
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
    fn from_two_branch_fork_matches_insert_and_fallback() {
        let h_a = Hash256([0xA0; 32]);
        let h_b3 = Hash256([0xB3; 32]);
        let h_b5 = Hash256([0xB5; 32]);
        let h_c3 = Hash256([0xA1; 32]);
        let h_c4 = Hash256([0xC4; 32]);

        let hist_b = LedgerHistory::from_sorted_ancestors(5, 2, h_b5, vec![(2, h_a), (3, h_b3)]);
        let hist_c = LedgerHistory::from_sorted_ancestors(4, 2, h_c4, vec![(2, h_a), (3, h_c3)]);

        for (s_b, s_c) in [(1, 1), (2, 1), (1, 2), (3, 3)] {
            let mut inserted = LedgerTrie::new();
            inserted.insert(&hist_b, s_b);
            inserted.insert(&hist_c, s_c);
            let direct =
                LedgerTrie::from_two_branch_fork(3, hist_b.clone(), s_b, hist_c.clone(), s_c);
            for li in 0..=6 {
                let p1 = inserted.get_preferred(li).expect("non-empty trie");
                let p2 = direct.get_preferred(li).expect("non-empty trie");
                assert_eq!((p1.seq, p1.id), (p2.seq, p2.id));
            }
        }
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
