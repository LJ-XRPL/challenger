//! Ledger views (`ReadView`, `OpenView`, `ApplyView`), `Sandbox`, and `PaymentSandbox`.
//!
//! Matches `rippled`'s `ReadView.h`, `OpenView.cpp`, `ApplyStateTable.cpp`,
//! and `PaymentSandbox.cpp`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;
use std::sync::{Arc, Mutex};

use xrpl_codec::{serialize, sf, Currency, LedgerEntryType, STAmount, STObject, K_MAX_NATIVE_N};
use xrpl_crypto::{AccountId, Hash256};
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};

use crate::amendments::Rules;
use crate::error::TxEngineError;
use crate::fees::FeeSettings;
use crate::flags::ApplyFlags;
use crate::keylet::Keylet;
use crate::metadata::{build_metadata, encode_tx_node_data, TransactionMetaData};
use crate::ter::TER;

/// Read-only view of an XRPL ledger (`rippled::ReadView`).
pub trait ReadView {
    /// Returns `true` if this view represents an open (mutable candidate) ledger.
    fn is_open(&self) -> bool;
    /// Returns the ledger sequence number.
    fn seq(&self) -> u32;
    /// Returns the parent ledger close time (Ripple epoch seconds).
    fn parent_close_time(&self) -> u32;
    /// Returns this ledger's close time (Ripple epoch seconds).
    fn close_time(&self) -> u32;
    /// Returns the parent ledger hash.
    fn parent_hash(&self) -> Hash256;
    /// Returns the active amendment [`Rules`] for this ledger.
    fn rules(&self) -> &Rules;
    /// Returns the active [`FeeSettings`] for this ledger.
    fn fees(&self) -> &FeeSettings;
    /// Reads and verifies the ledger entry identified by `keylet`.
    fn read(&self, keylet: &Keylet) -> Result<Option<STObject>, TxEngineError>;
    /// Zero-clone read of the ledger entry identified by `keylet`.
    ///
    /// Views backed by an `Arc<STObject>` cache (`OpenView`) return a shallow `Arc::clone`
    /// rather than deep-cloning the `STObject` tree.
    fn read_arc(&self, keylet: &Keylet) -> Result<Option<Arc<STObject>>, TxEngineError> {
        Ok(self.read(keylet)?.map(Arc::new))
    }
    /// Returns `true` if `keylet` exists and matches its expected `LedgerEntryType`.
    fn exists(&self, keylet: &Keylet) -> Result<bool, TxEngineError>;
    /// Returns the smallest state key strictly greater than `key` (and strictly less than `limit`, if `Some`).
    fn succ(&self, key: &Hash256, limit: Option<&Hash256>) -> Option<Hash256>;
    /// Returns `true` if `tx_id` is already present in this ledger's transaction map.
    fn tx_exists(&self, tx_id: &Hash256) -> bool;
    /// Returns the number of transactions currently in this ledger.
    fn tx_count(&self) -> u32;

    /// Hook called by balance readers to adjust MPT balances for deferred credits (`balanceHookMPT`).
    fn balance_hook_mpt(&self, _account: &AccountId, mpt_id: &[u8; 24], amount: i64) -> STAmount {
        let clamped = amount.max(0) as u64;
        STAmount::mpt(clamped, false, *mpt_id).unwrap_or_else(|_| STAmount::zero_xrp())
    }

    /// Collects nested MPT adjustments from inner-to-outer `PaymentSandbox` layers.
    fn collect_mpt_adjustments(&self, _mpt_id: &[u8; 24], _out: &mut Vec<MptIssuerEntry>) {}
}

/// Overlay mutation tracked inside an [`ApplyTable`].
#[derive(Debug, Clone)]
pub(crate) enum OverlayAction {
    /// Read from base view without modification.
    Cache(STObject),
    /// Newly created SLE (absent from base view).
    Insert(STObject),
    /// Modified SLE (`orig` = state in base view, `cur` = current state).
    Modify { orig: STObject, cur: STObject },
    /// Deleted SLE (`orig` = state in base view, `final_sle` = state at erasure time).
    Erase { orig: STObject, final_sle: STObject },
}

/// Per-IOU pair deferred-credit state (`DeferredCredits::ValueIOU` in `PaymentSandbox.h`).
#[derive(Debug, Clone)]
pub struct IouCreditEntry {
    /// Total debits sent by the low account (`low < high`).
    pub low_debits: STAmount,
    /// Total debits sent by the high account.
    pub high_debits: STAmount,
    /// Low account's balance prior to the first credit in this sandbox.
    pub low_orig_balance: STAmount,
}

/// Extracted IOU deferred-credit adjustment from one sandbox frame (`DeferredCredits::AdjustmentIOU`).
#[derive(Debug, Clone)]
pub struct IouAdjustment {
    /// Debits sent by the queried account.
    pub debits: STAmount,
    /// Credits received by the queried account.
    pub credits: STAmount,
    /// Balance of the queried account prior to the first credit in this frame.
    pub orig_balance: STAmount,
}

/// Per-holder MPT deferred-credit state (`DeferredCredits::HolderValueMPT` in `PaymentSandbox.h`).
#[derive(Debug, Clone, Copy, Default)]
pub struct MptHolderEntry {
    /// Debits sent by this holder.
    pub debit: u64,
    /// Holder's balance prior to the first credit/debit in this sandbox.
    pub orig_balance: u64,
}

/// Per-MPT issuance deferred-credit state (`DeferredCredits::IssuerValueMPT` in `PaymentSandbox.h`).
#[derive(Debug, Clone, Default)]
pub struct MptIssuerEntry {
    /// Per-holder debit and original-balance tracking.
    pub holders: BTreeMap<AccountId, MptHolderEntry>,
    /// Credits issued by the issuer to holders.
    pub credit: u64,
    /// Issuer's available balance (`MaximumAmount - OutstandingAmount`) prior to the first credit/debit.
    pub orig_balance: i64,
}

/// Deferred-credit & owner-count table for [`PaymentSandbox`] (`rippled::detail::DeferredCredits`).
#[derive(Debug, Clone, Default)]
pub struct DeferredCredits {
    iou: BTreeMap<(AccountId, AccountId, Currency), IouCreditEntry>,
    mpt: BTreeMap<[u8; 24], MptIssuerEntry>,
    owner_counts: BTreeMap<AccountId, u32>,
}

impl DeferredCredits {
    fn make_iou_key(
        a1: &AccountId,
        a2: &AccountId,
        currency: Currency,
    ) -> (AccountId, AccountId, Currency) {
        if a1 < a2 {
            (*a1, *a2, currency)
        } else {
            (*a2, *a1, currency)
        }
    }

    /// Records an IOU transfer from `sender` to `receiver` (`creditIOU`).
    pub fn credit_iou(
        &mut self,
        sender: &AccountId,
        receiver: &AccountId,
        amount: &STAmount,
        pre_credit_sender_balance: &STAmount,
    ) {
        let Some(currency) = amount.currency() else {
            return;
        };
        let key = Self::make_iou_key(sender, receiver, currency);
        if let Some(entry) = self.iou.get_mut(&key) {
            if sender < receiver {
                if let Ok(sum) = entry.low_debits.add(amount) {
                    entry.low_debits = sum;
                }
            } else if let Ok(sum) = entry.high_debits.add(amount) {
                entry.high_debits = sum;
            }
        } else {
            let zero = STAmount::zero_for_issue(amount.issue());
            let entry = if sender < receiver {
                IouCreditEntry {
                    low_debits: *amount,
                    high_debits: zero,
                    low_orig_balance: *pre_credit_sender_balance,
                }
            } else {
                IouCreditEntry {
                    low_debits: zero,
                    high_debits: *amount,
                    low_orig_balance: pre_credit_sender_balance.neg(),
                }
            };
            self.iou.insert(key, entry);
        }
    }

    /// Returns the IOU adjustment from `main`'s perspective relative to `other`.
    #[must_use]
    pub fn adjustments_iou(
        &self,
        main: &AccountId,
        other: &AccountId,
        currency: Currency,
    ) -> Option<IouAdjustment> {
        let key = Self::make_iou_key(main, other, currency);
        let entry = self.iou.get(&key)?;
        if main < other {
            Some(IouAdjustment {
                debits: entry.low_debits,
                credits: entry.high_debits,
                orig_balance: entry.low_orig_balance,
            })
        } else {
            Some(IouAdjustment {
                debits: entry.high_debits,
                credits: entry.low_debits,
                orig_balance: entry.low_orig_balance.neg(),
            })
        }
    }

    /// Records an MPT transfer from `sender` to `receiver` (`creditMPT`).
    pub fn credit_mpt(
        &mut self,
        sender: &AccountId,
        receiver: &AccountId,
        mpt_id: &[u8; 24],
        amt: u64,
        pre_credit_balance_holder: u64,
        pre_credit_balance_issuer: i64,
    ) {
        if sender == receiver {
            return;
        }
        let Ok(issuer) = AccountId::from_slice(&mpt_id[4..24]) else {
            return;
        };
        let is_sender_issuer = *sender == issuer;

        if let Some(v) = self.mpt.get_mut(mpt_id) {
            if is_sender_issuer {
                v.credit = v.credit.saturating_add(amt);
                v.holders.entry(*receiver).or_insert(MptHolderEntry {
                    debit: 0,
                    orig_balance: pre_credit_balance_holder,
                });
            } else {
                v.holders
                    .entry(*sender)
                    .and_modify(|h| h.debit = h.debit.saturating_add(amt))
                    .or_insert(MptHolderEntry {
                        debit: amt,
                        orig_balance: pre_credit_balance_holder,
                    });
            }
        } else {
            let mut v = MptIssuerEntry {
                holders: BTreeMap::new(),
                credit: 0,
                orig_balance: pre_credit_balance_issuer,
            };
            if is_sender_issuer {
                v.credit = amt;
                v.holders.insert(
                    *receiver,
                    MptHolderEntry {
                        debit: 0,
                        orig_balance: pre_credit_balance_holder,
                    },
                );
            } else {
                v.holders.insert(
                    *sender,
                    MptHolderEntry {
                        debit: amt,
                        orig_balance: pre_credit_balance_holder,
                    },
                );
            }
            self.mpt.insert(*mpt_id, v);
        }
    }

    /// Returns the MPT adjustment entry for `mpt_id`, if any (`adjustmentsMPT`).
    #[must_use]
    pub fn adjustments_mpt(&self, mpt_id: &[u8; 24]) -> Option<&MptIssuerEntry> {
        self.mpt.get(mpt_id)
    }

    /// Records `max(cur, next)` owner count for `account` (`DeferredCredits::ownerCount`).
    pub fn record_owner_count(&mut self, account: &AccountId, cur: u32, next: u32) {
        let v = cur.max(next);
        self.owner_counts
            .entry(*account)
            .and_modify(|existing| *existing = (*existing).max(v))
            .or_insert(v);
    }

    /// Returns the highest remembered owner count for `account`, if any.
    #[must_use]
    pub fn owner_count(&self, account: &AccountId) -> Option<u32> {
        self.owner_counts.get(account).copied()
    }

    /// Merges child deferred credits into `self` (`DeferredCredits::apply`).
    pub fn merge_from(&mut self, child: &Self) {
        for (k, from_val) in &child.iou {
            if let Some(to_val) = self.iou.get_mut(k) {
                if let Ok(sum) = to_val.low_debits.add(&from_val.low_debits) {
                    to_val.low_debits = sum;
                }
                if let Ok(sum) = to_val.high_debits.add(&from_val.high_debits) {
                    to_val.high_debits = sum;
                }
            } else {
                self.iou.insert(*k, from_val.clone());
            }
        }
        for (k, from_val) in &child.mpt {
            if let Some(to_val) = self.mpt.get_mut(k) {
                to_val.credit = to_val.credit.saturating_add(from_val.credit);
                for (holder, hv) in &from_val.holders {
                    to_val
                        .holders
                        .entry(*holder)
                        .and_modify(|existing| {
                            existing.debit = existing.debit.saturating_add(hv.debit)
                        })
                        .or_insert(*hv);
                }
            } else {
                self.mpt.insert(*k, from_val.clone());
            }
        }
        for (acct, &cnt) in &child.owner_counts {
            self.owner_counts
                .entry(*acct)
                .and_modify(|existing| *existing = (*existing).max(cnt))
                .or_insert(cnt);
        }
    }
}

/// Mutable transactional overlay over a ledger view (`rippled::ApplyView`).
pub trait ApplyView: ReadView {
    /// Returns the execution [`ApplyFlags`] for this sandbox.
    fn apply_flags(&self) -> ApplyFlags;
    /// Peeks (reads and caches) an SLE for inspection or subsequent mutation.
    fn peek(&mut self, keylet: &Keylet) -> Result<Option<STObject>, TxEngineError>;
    /// Inserts a newly created SLE at `key`.
    fn insert(&mut self, key: Hash256, sle: STObject) -> Result<(), TxEngineError>;
    /// Records a modification to an existing SLE at `key`.
    fn update(&mut self, key: Hash256, sle: STObject) -> Result<(), TxEngineError>;
    /// Records deletion of an SLE at `key`.
    fn erase(&mut self, key: Hash256, sle: STObject) -> Result<(), TxEngineError>;
    /// Records `drops` of XRP destroyed (e.g. transaction fee burn).
    fn destroy_xrp(&mut self, drops: u64);
    /// Returns total XRP drops destroyed in this sandbox.
    fn drops_destroyed(&self) -> u64;
    /// Sets the `sfDeliveredAmount` metadata override.
    fn set_delivered_amount(&mut self, amount: Option<STAmount>);
    /// Returns the `sfDeliveredAmount` override, if set.
    fn delivered_amount(&self) -> Option<STAmount>;
    /// Discards all buffered mutations and balance adjustments.
    fn discard(&mut self);
    /// Returns the count of non-cache entries touched in this sandbox.
    fn modified_count(&self) -> usize;

    /// Hook called by balance readers to adjust IOU balances for deferred credits.
    fn balance_hook_iou(
        &self,
        _account: &AccountId,
        _issuer: &AccountId,
        amount: &STAmount,
    ) -> STAmount {
        *amount
    }

    /// Hook called when an IOU transfer occurs inside this view.
    fn credit_hook_iou(
        &mut self,
        _from: &AccountId,
        _to: &AccountId,
        _amount: &STAmount,
        _pre_credit_sender_balance: &STAmount,
    ) {
    }

    /// Hook called when an MPT transfer occurs inside this view (`creditHookMPT`).
    fn credit_hook_mpt(
        &mut self,
        _from: &AccountId,
        _to: &AccountId,
        _mpt_id: &[u8; 24],
        _amt: u64,
        _pre_credit_balance_holder: u64,
        _pre_credit_balance_issuer: i64,
    ) {
    }

    /// Hook called by reserve checks to clamp downward owner count changes inside payments.
    fn owner_count_hook(&self, _account: &AccountId, count: u32) -> u32 {
        count
    }

    /// Hook called when an account's owner count changes inside this view.
    fn adjust_owner_count_hook(&mut self, _account: &AccountId, _cur: u32, _next: u32) {}

    /// Collects nested IOU adjustments from inner-to-outer `PaymentSandbox` layers.
    fn collect_iou_adjustments(
        &self,
        _account: &AccountId,
        _issuer: &AccountId,
        _currency: Currency,
        _out: &mut Vec<IouAdjustment>,
    ) {
    }

    /// Collects the maximum remembered owner count across nested `PaymentSandbox` layers.
    fn collect_owner_count_max(&self, _account: &AccountId, _max_count: &mut Option<u32>) {}

    /// Merges child [`DeferredCredits`] into this view (no-op on non-`PaymentSandbox`).
    fn merge_deferred_credits(&mut self, _credits: &DeferredCredits) {}
}

/// Result of applying a transaction via [`Sandbox`] or the `Transactor` pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyResult {
    /// Final transaction engine result code.
    pub ter: TER,
    /// `true` if the transaction was applied to the ledger (`tesSUCCESS` or non-fail-hard `tec*`).
    pub applied: bool,
    /// Built transaction metadata (present when ledger is closed or `ApplyFlags::DRY_RUN`).
    pub meta: Option<TransactionMetaData>,
    /// Canonical `TXN\0` transaction hash.
    pub tx_id: Hash256,
}

/// Read-only external backing store for an [`OpenView`] state tree (for example,
/// Bonneville `FlatState`), eliminating the need to hold a full in-RAM `SHAMap`.
pub trait StateBacking: Send + Sync + std::fmt::Debug {
    /// Reads the raw serialized SLE bytes stored at `key`, or `Ok(None)` if absent.
    fn get(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>, TxEngineError>;
    /// Returns the smallest state key strictly greater than `key` (and strictly less
    /// than `limit`, if `Some`).
    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Option<[u8; 32]>;
    /// Returns the 32-byte state tree root hash of this backing snapshot.
    fn root_hash(&self) -> [u8; 32];
}

/// Serialized SLE mutation (`Some(bytes)` = insert/update, `None` = erase).
pub type StateMutationEntry = (Hash256, Option<Vec<u8>>);

/// Optional lazy state loader for stateless execution (e.g. `SparseSHAMap` + P2P `LiAsNode` proofs).
pub trait LazyStateProvider: Send + Sync + std::fmt::Debug {
    /// Loads the verified raw SLE bytes for `key` from the parent ledger state (or `None` if absent).
    fn load(&self, key: &Hash256) -> Result<Option<Vec<u8>>, TxEngineError>;
    /// Finds the smallest parent-state key strictly greater than `key` (and `< limit` if `Some`).
    fn succ(&self, key: &Hash256, limit: Option<&Hash256>) -> Option<Hash256>;
}

static EMPTY_STATE_MAP: std::sync::OnceLock<SHAMap> = std::sync::OnceLock::new();

#[derive(Debug, Clone)]
enum StateStore {
    InMemory { map: SHAMap, deferred: bool },
    Backed(Arc<dyn StateBacking>),
    Lazy(Arc<dyn LazyStateProvider>),
}

/// Saved parent state pushed by [`OpenView::push_layer`] so nested atomic scopes
/// (e.g. `Batch` outer + per-inner-tx views, mirroring `rippled::OpenView(kBatchView, view)`)
/// execute in O(touched keys) with zero full-view cloning.
#[derive(Debug, Clone)]
struct ViewLayer {
    header_drops: u64,
    fees: FeeSettings,
    tx_count: u32,
    tx_ids: HashSet<[u8; 32]>,
    sle_cache: BTreeMap<Hash256, Option<Arc<STObject>>>,
    dirty_keys: BTreeSet<Hash256>,
    pending_txs: Vec<([u8; 32], Vec<u8>)>,
    spec_committed_txs: Option<Vec<SpeculativeCommittedTx>>,
    saved_in_memory_deferred: Option<bool>,
    write_log_len: usize,
}

/// Transaction committed into a speculative [`OpenView`] fork (outer tx plus any committed
/// `Batch` inner txs), captured in exact execution order for deferred Block-STM commit.
#[derive(Debug, Clone)]
pub struct SpeculativeCommittedTx {
    /// Transaction hash (`tx_id`).
    pub tx_id: Hash256,
    /// Canonical serialized transaction bytes.
    pub raw_tx: Vec<u8>,
    /// Built `TransactionMetaData` (present when `tx_map.kind() == TransactionWithMeta`).
    pub meta: Option<TransactionMetaData>,
}

/// Key interval `(start, end]` or `(start, end)` scanned by [`ReadView::succ`].
///
/// Used by Block-STM speculative execution to detect range conflicts (e.g. concurrent
/// orderbook directory insertions/deletions or NFToken page splits) without serializing
/// transactions operating on disjoint key ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuccRange {
    /// Exclusive lower bound passed to [`ReadView::succ`].
    pub start: Hash256,
    /// Upper bound: `Some(found)` (inclusive) when `succ` returned `Some(found)`, or
    /// `limit` (exclusive) when `succ` returned `None`.
    pub end: Option<Hash256>,
    /// Whether `end` is inclusive (`true` for `Some(found)`) or exclusive (`false` for `None`).
    pub end_inclusive: bool,
}

/// Lightweight read-set, `succ()` range, and `tx_exists()` log captured during a single
/// speculative transaction execution.
#[derive(Debug, Default)]
pub struct SpeculativeTracker {
    /// State keys observed via [`ReadView::read`] or [`ReadView::exists`].
    pub read_keys: Vec<Hash256>,
    /// Key ranges scanned via [`ReadView::succ`].
    pub succ_ranges: Vec<SuccRange>,
    /// Transaction IDs queried via [`ReadView::tx_exists`].
    pub tx_exists_queries: Vec<Hash256>,
}

impl SpeculativeTracker {
    /// Creates a pre-allocated tracker to avoid repeated reallocations on hot paths.
    #[must_use]
    pub fn with_capacity(reads: usize, succs: usize) -> Self {
        Self {
            read_keys: Vec::with_capacity(reads),
            succ_ranges: Vec::with_capacity(succs),
            tx_exists_queries: Vec::with_capacity(4),
        }
    }
}

/// Concrete `SHAMap`- or [`StateBacking`]-backed ledger view (`rippled::OpenView` / `Ledger`).
#[derive(Debug)]
pub struct OpenView {
    header: LedgerHeader,
    state: StateStore,
    tx_map: SHAMap,
    tx_ids: HashSet<[u8; 32]>,
    tx_count: u32,
    rules: Rules,
    fees: FeeSettings,
    open: bool,
    read_tracker: Option<Arc<Mutex<BTreeSet<Hash256>>>>,
    spec_tracker: Option<Arc<Mutex<SpeculativeTracker>>>,
    /// Optional read-only overlay snapshot of a parent `OpenView`'s `sle_cache`,
    /// used for shallow-cloned speculative fork views in Block-STM parallel execution.
    base_overlay: Option<Arc<BTreeMap<Hash256, Option<Arc<STObject>>>>>,
    /// Optional frozen read-only overlay of earlier Block-STM windows (2-level overlay so
    /// per-wave snapshots only clone the small active window delta instead of all ledger writes).
    frozen_overlay: Option<Arc<BTreeMap<Hash256, Option<Arc<STObject>>>>>,
    /// Move-based stack of read-only parent layers (outermost first, nearest parent last).
    parent_layers: Vec<ViewLayer>,
    /// Buffered `(tx_id, payload)` entries for `tx_map` added while layered; flushed to
    /// `tx_map` only when the outermost layer commits to the root view.
    pending_txs: Vec<([u8; 32], Vec<u8>)>,
    /// Captured `(tx_id, raw_tx, meta)` entries on a speculative Block-STM fork (`Some` only on
    /// `fork_speculative_layered`, `None` on normal views).
    spec_committed_txs: Option<Vec<SpeculativeCommittedTx>>,
    /// Per-ledger decoded SLE write cache (`Some(Arc<sle>)` = live, `None` = erased).
    /// Stored as a `BTreeMap` with `Arc<STObject>` values so `snapshot_overlay()` avoids
    /// deep `STObject` clones and `succ()` runs in `O(log N)` instead of scanning all entries.
    sle_cache: BTreeMap<Hash256, Option<Arc<STObject>>>,
    /// Per-ledger decoded SLE read-through cache (avoids repeated `SHAMap` decode during preclaim).
    read_cache: Mutex<HashMap<Hash256, Option<Arc<STObject>>>>,
    /// Keys in `sle_cache` not yet flushed/exported.
    dirty_keys: BTreeSet<Hash256>,
    /// Optional per-transaction write-key log for conflict tracking during sequential fallback.
    write_log: Option<Vec<Hash256>>,
}

impl Clone for OpenView {
    fn clone(&self) -> Self {
        Self {
            header: self.header.clone(),
            state: self.state.clone(),
            tx_map: self.tx_map.clone(),
            tx_ids: self.tx_ids.clone(),
            tx_count: self.tx_count,
            rules: self.rules.clone(),
            fees: self.fees,
            open: self.open,
            read_tracker: self.read_tracker.clone(),
            spec_tracker: self.spec_tracker.clone(),
            base_overlay: self.base_overlay.clone(),
            frozen_overlay: self.frozen_overlay.clone(),
            parent_layers: self.parent_layers.clone(),
            pending_txs: self.pending_txs.clone(),
            spec_committed_txs: self.spec_committed_txs.clone(),
            sle_cache: self.sle_cache.clone(),
            read_cache: Mutex::new(HashMap::new()),
            dirty_keys: self.dirty_keys.clone(),
            write_log: self.write_log.clone(),
        }
    }
}

impl OpenView {
    /// Creates an empty genesis ledger (sequence 1, 100B XRP, closed by default or open if `open`).
    #[must_use]
    pub fn genesis(rules: Rules, fees: FeeSettings, open: bool) -> Self {
        let mut header = LedgerHeader {
            ledger_seq: 1,
            drops: K_MAX_NATIVE_N,
            parent_hash: [0u8; 32],
            tx_hash: [0u8; 32],
            account_hash: [0u8; 32],
            parent_close_time: 0,
            close_time: 0,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: false,
        };
        header.update_hash();
        let tx_kind = if open {
            SHAMapKind::TransactionNoMeta
        } else {
            SHAMapKind::TransactionWithMeta
        };
        Self {
            header,
            state: StateStore::InMemory {
                map: SHAMap::new(SHAMapKind::State),
                deferred: false,
            },
            tx_map: SHAMap::new(tx_kind),
            tx_ids: HashSet::new(),
            tx_count: 0,
            rules,
            fees,
            open,
            read_tracker: None,
            spec_tracker: None,
            base_overlay: None,
            frozen_overlay: None,
            parent_layers: Vec::new(),
            pending_txs: Vec::new(),
            spec_committed_txs: None,
            sle_cache: BTreeMap::new(),
            read_cache: Mutex::new(HashMap::new()),
            dirty_keys: BTreeSet::new(),
            write_log: None,
        }
    }

    /// Creates a new open child ledger (`open = true`, `seq = parent.ledger_seq + 1`).
    #[must_use]
    pub fn new_open(
        parent_header: &LedgerHeader,
        parent_state_map: &SHAMap,
        rules: Rules,
        fees: FeeSettings,
    ) -> Self {
        Self::new_child(parent_header, parent_state_map, rules, fees, true)
    }

    /// Creates a new closing ledger (`open = false`, `TransactionWithMeta`) for deterministic
    /// consensus ledger execution (`TxMeta` + `SND\0` emitted, `drops` burned).
    #[must_use]
    pub fn new_closing(
        parent_header: &LedgerHeader,
        parent_state_map: &SHAMap,
        rules: Rules,
        fees: FeeSettings,
    ) -> Self {
        Self::new_child(parent_header, parent_state_map, rules, fees, false)
    }

    /// Creates a new open child ledger backed directly by an external [`StateBacking`]
    /// (such as Bonneville `FlatState`) without holding an in-RAM state `SHAMap`.
    #[must_use]
    pub fn new_open_backed(
        parent_header: &LedgerHeader,
        backing: Arc<dyn StateBacking>,
        rules: Rules,
        fees: FeeSettings,
    ) -> Self {
        Self::new_child_backed(parent_header, backing, rules, fees, true)
    }

    /// Creates a new closing ledger backed directly by an external [`StateBacking`]
    /// (such as Bonneville `FlatState`) without holding an in-RAM state `SHAMap`.
    #[must_use]
    pub fn new_closing_backed(
        parent_header: &LedgerHeader,
        backing: Arc<dyn StateBacking>,
        rules: Rules,
        fees: FeeSettings,
    ) -> Self {
        Self::new_child_backed(parent_header, backing, rules, fees, false)
    }

    fn new_child_backed(
        parent_header: &LedgerHeader,
        backing: Arc<dyn StateBacking>,
        rules: Rules,
        fees: FeeSettings,
        open: bool,
    ) -> Self {
        let header = LedgerHeader {
            ledger_seq: parent_header.ledger_seq.saturating_add(1),
            drops: parent_header.drops,
            parent_hash: parent_header.hash,
            tx_hash: [0u8; 32],
            account_hash: backing.root_hash(),
            parent_close_time: parent_header.close_time,
            close_time: parent_header
                .close_time
                .saturating_add(u32::from(parent_header.close_time_resolution)),
            close_time_resolution: parent_header.close_time_resolution,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: false,
        };
        let tx_kind = if open {
            SHAMapKind::TransactionNoMeta
        } else {
            SHAMapKind::TransactionWithMeta
        };
        Self {
            header,
            state: StateStore::Backed(backing),
            tx_map: SHAMap::new(tx_kind),
            tx_ids: HashSet::new(),
            tx_count: 0,
            rules,
            fees,
            open,
            read_tracker: None,
            spec_tracker: None,
            base_overlay: None,
            frozen_overlay: None,
            parent_layers: Vec::new(),
            pending_txs: Vec::new(),
            spec_committed_txs: None,
            sle_cache: BTreeMap::new(),
            read_cache: Mutex::new(HashMap::new()),
            dirty_keys: BTreeSet::new(),
            write_log: None,
        }
    }

    /// Wraps an external [`StateBacking`] and `tx_map` into an `OpenView`.
    #[must_use]
    pub fn from_backing(
        header: LedgerHeader,
        backing: Arc<dyn StateBacking>,
        tx_map: SHAMap,
        rules: Rules,
        fees: FeeSettings,
        open: bool,
    ) -> Self {
        let mut tx_ids = HashSet::new();
        let mut tx_count = 0u32;
        for (k, _) in tx_map.iter() {
            tx_ids.insert(*k);
            tx_count = tx_count.saturating_add(1);
        }
        Self {
            header,
            state: StateStore::Backed(backing),
            tx_map,
            tx_ids,
            tx_count,
            rules,
            fees,
            open,
            read_tracker: None,
            spec_tracker: None,
            base_overlay: None,
            frozen_overlay: None,
            parent_layers: Vec::new(),
            pending_txs: Vec::new(),
            spec_committed_txs: None,
            sle_cache: BTreeMap::new(),
            read_cache: Mutex::new(HashMap::new()),
            dirty_keys: BTreeSet::new(),
            write_log: None,
        }
    }

    fn new_child(
        parent_header: &LedgerHeader,
        parent_state_map: &SHAMap,
        rules: Rules,
        fees: FeeSettings,
        open: bool,
    ) -> Self {
        let state_map = parent_state_map.snapshot();
        let header = LedgerHeader {
            ledger_seq: parent_header.ledger_seq.saturating_add(1),
            drops: parent_header.drops,
            parent_hash: parent_header.hash,
            tx_hash: [0u8; 32],
            account_hash: state_map.root_hash(),
            parent_close_time: parent_header.close_time,
            close_time: parent_header
                .close_time
                .saturating_add(u32::from(parent_header.close_time_resolution)),
            close_time_resolution: parent_header.close_time_resolution,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: false,
        };
        let tx_kind = if open {
            SHAMapKind::TransactionNoMeta
        } else {
            SHAMapKind::TransactionWithMeta
        };
        Self {
            header,
            state: StateStore::InMemory {
                map: state_map,
                deferred: false,
            },
            tx_map: SHAMap::new(tx_kind),
            tx_ids: HashSet::new(),
            tx_count: 0,
            rules,
            fees,
            open,
            read_tracker: None,
            spec_tracker: None,
            base_overlay: None,
            frozen_overlay: None,
            parent_layers: Vec::new(),
            pending_txs: Vec::new(),
            spec_committed_txs: None,
            sle_cache: BTreeMap::new(),
            read_cache: Mutex::new(HashMap::new()),
            dirty_keys: BTreeSet::new(),
            write_log: None,
        }
    }

    /// Wraps existing state and transaction `SHAMap`s into an `OpenView`.
    #[must_use]
    pub fn from_maps(
        header: LedgerHeader,
        state_map: SHAMap,
        tx_map: SHAMap,
        rules: Rules,
        fees: FeeSettings,
        open: bool,
    ) -> Self {
        let mut tx_ids = HashSet::new();
        let mut tx_count = 0u32;
        for (k, _) in tx_map.iter() {
            tx_ids.insert(*k);
            tx_count = tx_count.saturating_add(1);
        }
        Self {
            header,
            state: StateStore::InMemory {
                map: state_map,
                deferred: false,
            },
            tx_map,
            tx_ids,
            tx_count,
            rules,
            fees,
            open,
            read_tracker: None,
            spec_tracker: None,
            base_overlay: None,
            frozen_overlay: None,
            parent_layers: Vec::new(),
            pending_txs: Vec::new(),
            spec_committed_txs: None,
            sle_cache: BTreeMap::new(),
            read_cache: Mutex::new(HashMap::new()),
            dirty_keys: BTreeSet::new(),
            write_log: None,
        }
    }

    /// Attaches a [`LazyStateProvider`] for 0-DB stateless execution (e.g. `SparseSHAMap` + P2P).
    /// Mutations stay buffered in `sle_cache` / `dirty_keys`.
    pub fn set_lazy_provider(&mut self, provider: Arc<dyn LazyStateProvider>) {
        self.state = StateStore::Lazy(provider);
        if let Ok(mut rc) = self.read_cache.lock() {
            rc.clear();
        }
    }

    /// Returns all serialized SLE mutations buffered in `dirty_keys` (`Some(bytes)` = upsert,
    /// `None` = erase), for applying into a [`xrpl_shamap::SparseSHAMap`].
    pub fn dirty_mutations(&self) -> Result<Vec<StateMutationEntry>, TxEngineError> {
        let mut out = Vec::with_capacity(self.dirty_keys.len());
        for key in &self.dirty_keys {
            let entry = self
                .sle_cache
                .get(key)
                .or_else(|| self.frozen_overlay.as_ref().and_then(|f| f.get(key)));
            match entry {
                Some(Some(sle)) => out.push((*key, Some(serialize(sle)?))),
                Some(None) => out.push((*key, None)),
                None => {}
            }
        }
        Ok(out)
    }

    /// Sets the `tx_count` (`TransactionIndex` counter for the next applied transaction).
    pub fn set_tx_count(&mut self, tx_count: u32) {
        self.tx_count = tx_count;
    }

    /// Installs an optional read-key tracker that records every [`Keylet`] key looked up via
    /// [`ReadView::read`] or [`ReadView::exists`] (used by shadow-replay lazy state slicing).
    pub fn set_read_tracker(&mut self, tracker: Option<Arc<Mutex<BTreeSet<Hash256>>>>) {
        self.read_tracker = tracker;
    }

    /// Returns a clone of the installed read-key tracker, if any.
    #[must_use]
    pub fn read_tracker(&self) -> Option<Arc<Mutex<BTreeSet<Hash256>>>> {
        self.read_tracker.clone()
    }

    /// Installs an optional speculative read-key and `succ()` range tracker.
    pub fn set_spec_tracker(&mut self, tracker: Option<Arc<Mutex<SpeculativeTracker>>>) {
        self.spec_tracker = tracker;
    }

    /// Enables or disables per-transaction write-key logging on this view.
    pub fn set_write_tracking(&mut self, enabled: bool) {
        self.write_log = if enabled { Some(Vec::new()) } else { None };
    }

    /// Drains and returns all state keys written since the last drain (when write tracking is enabled).
    pub fn drain_tracked_writes(&mut self) -> Vec<Hash256> {
        self.write_log
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// Captures a shallow-cloned immutable snapshot of this view's in-memory `sle_cache` overlay
    /// for sharing across a window of parallel speculative transactions.
    #[must_use]
    pub fn snapshot_overlay(&self) -> Arc<BTreeMap<Hash256, Option<Arc<STObject>>>> {
        Arc::new(self.sle_cache.clone())
    }

    /// Captures a 2-level `(frozen_overlay, active_overlay)` snapshot for Block-STM waves.
    ///
    /// When `self.sle_cache` exceeds `FREEZE_THRESHOLD` entries, it is merged into
    /// `self.frozen_overlay` once and cleared, so subsequent waves only shallow-clone the
    /// small active window delta (`< 512` entries) rather than the entire ledger's writes.
    #[allow(clippy::type_complexity)]
    pub fn snapshot_overlays(
        &mut self,
    ) -> (
        Option<Arc<BTreeMap<Hash256, Option<Arc<STObject>>>>>,
        Option<Arc<BTreeMap<Hash256, Option<Arc<STObject>>>>>,
    ) {
        const FREEZE_THRESHOLD: usize = 512;
        if self.parent_layers.is_empty() && self.sle_cache.len() >= FREEZE_THRESHOLD {
            let mut merged = match self.frozen_overlay.take() {
                Some(existing) => Arc::try_unwrap(existing).unwrap_or_else(|arc| (*arc).clone()),
                None => BTreeMap::new(),
            };
            merged.append(&mut self.sle_cache);
            self.frozen_overlay = Some(Arc::new(merged));
            return (self.frozen_overlay.clone(), None);
        }
        let active = (!self.sle_cache.is_empty()).then(|| Arc::new(self.sle_cache.clone()));
        (self.frozen_overlay.clone(), active)
    }

    /// Creates a lightweight read-only-base speculative fork of this view for Block-STM
    /// parallel execution. All reads fall through `base_overlay` to the underlying `StateStore`,
    /// while all mutations remain isolated in the fork's `sle_cache` / `dirty_keys`.
    #[must_use]
    pub fn fork_speculative(
        &self,
        base_overlay: Arc<BTreeMap<Hash256, Option<Arc<STObject>>>>,
        spec_tracker: Arc<Mutex<SpeculativeTracker>>,
    ) -> Self {
        self.fork_speculative_layered(
            self.frozen_overlay.clone(),
            Some(base_overlay),
            spec_tracker,
        )
    }

    /// Creates a lightweight 2-level read-only-base speculative fork of this view for Block-STM
    /// parallel execution using `(frozen_overlay, base_overlay)`.
    #[must_use]
    pub fn fork_speculative_layered(
        &self,
        frozen_overlay: Option<Arc<BTreeMap<Hash256, Option<Arc<STObject>>>>>,
        base_overlay: Option<Arc<BTreeMap<Hash256, Option<Arc<STObject>>>>>,
        spec_tracker: Arc<Mutex<SpeculativeTracker>>,
    ) -> Self {
        let state = match &self.state {
            StateStore::InMemory { map, .. } => StateStore::InMemory {
                map: map.clone(),
                deferred: true,
            },
            StateStore::Backed(b) => StateStore::Backed(Arc::clone(b)),
            StateStore::Lazy(p) => StateStore::Lazy(Arc::clone(p)),
        };
        Self {
            header: self.header.clone(),
            state,
            tx_map: SHAMap::new(self.tx_map.kind()),
            tx_ids: HashSet::new(),
            tx_count: 0,
            rules: self.rules.clone(),
            fees: self.fees,
            open: self.open,
            read_tracker: None,
            spec_tracker: Some(spec_tracker),
            base_overlay,
            frozen_overlay,
            parent_layers: Vec::new(),
            pending_txs: Vec::new(),
            spec_committed_txs: Some(Vec::new()),
            sle_cache: BTreeMap::new(),
            read_cache: Mutex::new(HashMap::new()),
            dirty_keys: BTreeSet::new(),
            write_log: None,
        }
    }

    /// Extracts all state mutations `(key, Some(Arc<sle>) | None)` written to a speculative fork,
    /// sorted ascending by key.
    pub fn take_speculative_delta(&mut self) -> Vec<(Hash256, Option<Arc<STObject>>)> {
        let dirty = std::mem::take(&mut self.dirty_keys);
        let mut out = Vec::with_capacity(dirty.len());
        for key in dirty {
            let val = self.sle_cache.remove(&key).or_else(|| {
                self.frozen_overlay
                    .as_ref()
                    .and_then(|f| f.get(&key).cloned())
            });
            if let Some(val) = val {
                out.push((key, val));
            }
        }
        out
    }

    /// Returns `true` if this view is a speculative Block-STM fork capturing deferred tx commits.
    #[inline]
    pub(crate) fn is_speculative(&self) -> bool {
        self.spec_committed_txs.is_some()
    }

    /// Extracts all transactions committed into a speculative fork (outer tx plus any committed
    /// `Batch` inner txs) in exact execution order.
    pub fn take_speculative_committed_txs(&mut self) -> Vec<SpeculativeCommittedTx> {
        self.spec_committed_txs
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// Commits a validated speculative transaction's state delta, burned drops, and `tx_id`
    /// reservation into `self` without serializing metadata or mutating `tx_map` yet.
    ///
    /// Returns the assigned `TransactionIndex` (`self.tx_count` before increment) so the caller
    /// can stamp `sfTransactionIndex`, encode `meta.to_bytes()` + `encode_tx_node_data` in
    /// parallel, and bulk-insert into `tx_map` via [`Self::raw_tx_insert_preencoded_batch`].
    ///
    /// Note: Like [`Self::commit_speculative_tx`], mutations are applied incrementally; on any
    /// returned `Err`, the caller must discard this working view rather than publishing it.
    pub fn commit_speculative_tx_deferred(
        &mut self,
        tx_id: Hash256,
        delta: Vec<(Hash256, Option<Arc<STObject>>)>,
        drops_burned: u64,
    ) -> Result<u32, TxEngineError> {
        self.commit_speculative_txs_deferred(&[tx_id], delta, drops_burned)
    }

    /// Commits one or more validated speculative transactions (e.g. an outer `Batch` plus its
    /// committed inner transactions) atomically into `self`, reserving contiguous
    /// `TransactionIndex` slots starting at the returned base index.
    pub fn commit_speculative_txs_deferred(
        &mut self,
        tx_ids: &[Hash256],
        delta: Vec<(Hash256, Option<Arc<STObject>>)>,
        drops_burned: u64,
    ) -> Result<u32, TxEngineError> {
        if tx_ids.is_empty() {
            return Err(TxEngineError::InvalidViewOperation(
                "speculative commit requires at least one transaction id",
            ));
        }
        let add_count = u32::try_from(tx_ids.len()).map_err(|_| {
            TxEngineError::InvalidViewOperation("speculative commit tx count overflow")
        })?;
        let new_tx_count =
            self.tx_count
                .checked_add(add_count)
                .ok_or(TxEngineError::InvalidViewOperation(
                    "ledger tx_count overflow",
                ))?;
        for (idx, tx_id) in tx_ids.iter().enumerate() {
            if self.tx_exists(tx_id) || tx_ids[..idx].contains(tx_id) {
                return Err(TxEngineError::InvalidViewOperation(
                    "duplicate transaction id in ledger",
                ));
            }
        }
        let first_tx_index = self.tx_count;
        for tx_id in tx_ids {
            self.tx_ids.insert(*tx_id.as_bytes());
        }
        self.tx_count = new_tx_count;
        let fees_key = Keylet::fees().key;
        let mut fees_touched = false;
        for (key, val) in delta {
            if key == fees_key {
                fees_touched = true;
            }
            match val {
                Some(sle) => self.raw_replace_arc(key, sle)?,
                None => {
                    let _ = self.raw_erase(&key)?;
                }
            }
        }
        if drops_burned > 0 {
            self.raw_destroy_xrp(drops_burned);
        }
        if fees_touched {
            self.sync_fees()?;
        }
        Ok(first_tx_index)
    }

    /// Bulk-inserts pre-encoded `(tx_id, payload)` entries into `self.tx_map` for transactions
    /// previously reserved via [`Self::commit_speculative_tx_deferred`].
    pub fn raw_tx_insert_preencoded_batch(
        &mut self,
        entries: Vec<([u8; 32], Vec<u8>)>,
    ) -> Result<(), TxEngineError> {
        if self.parent_layers.is_empty() {
            self.tx_map.insert_batch_parallel(entries)?;
        } else {
            self.pending_txs.extend(entries);
        }
        Ok(())
    }

    /// Commits a validated speculative transaction's precomputed metadata (patching
    /// `sfTransactionIndex` to `self.tx_count`), state delta, and burned drops into `self`.
    pub fn commit_speculative_tx(
        &mut self,
        tx_id: Hash256,
        tx_bytes: &[u8],
        mut meta: TransactionMetaData,
        delta: Vec<(Hash256, Option<Arc<STObject>>)>,
        drops_burned: u64,
    ) -> Result<(), TxEngineError> {
        meta.object.set_u32(sf::TRANSACTION_INDEX, self.tx_count)?;
        let meta_bytes = meta.to_bytes()?;
        self.raw_tx_insert(tx_id, tx_bytes, Some(&meta_bytes))?;
        let fees_key = Keylet::fees().key;
        let mut fees_touched = false;
        for (key, val) in delta {
            if key == fees_key {
                fees_touched = true;
            }
            match val {
                Some(sle) => self.raw_replace_arc(key, sle)?,
                None => {
                    let _ = self.raw_erase(&key)?;
                }
            }
        }
        if drops_burned > 0 {
            self.raw_destroy_xrp(drops_burned);
        }
        if fees_touched {
            self.sync_fees()?;
        }
        Ok(())
    }

    fn is_deferred(&self) -> bool {
        !matches!(
            self.state,
            StateStore::InMemory {
                deferred: false,
                ..
            }
        )
    }

    /// Enables or disables deferred `SHAMap` write-back flushing.
    ///
    /// When enabled, `raw_insert`, `raw_replace`, and `raw_erase` update the in-memory decoded
    /// `sle_cache` without re-serializing or mutating `state_map` on every transaction. All dirty
    /// SLEs are serialized once and written to `state_map` on [`Self::flush_state`] or [`Self::close`].
    ///
    /// Disabling deferred flush on an externally-backed or lazy view returns an error.
    pub fn set_deferred_flush(&mut self, deferred: bool) -> Result<(), TxEngineError> {
        match &mut self.state {
            StateStore::InMemory { .. } => {
                if !deferred && !self.dirty_keys.is_empty() {
                    self.flush_state()?;
                }
                if let StateStore::InMemory { deferred: cur, .. } = &mut self.state {
                    *cur = deferred;
                }
                Ok(())
            }
            StateStore::Backed(_) | StateStore::Lazy(_) => {
                if !deferred {
                    return Err(TxEngineError::InvalidViewOperation(
                        "cannot disable deferred flush on backed or lazy OpenView",
                    ));
                }
                Ok(())
            }
        }
    }

    fn base_get(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>, TxEngineError> {
        match &self.state {
            StateStore::InMemory { map, .. } => Ok(map.try_get(key)?.map(ToOwned::to_owned)),
            StateStore::Backed(backing) => backing.get(key),
            StateStore::Lazy(provider) => provider.load(&Hash256(*key)),
        }
    }

    fn base_succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Option<[u8; 32]> {
        match &self.state {
            StateStore::InMemory { map, .. } => map.succ(key, limit),
            StateStore::Backed(backing) => backing.succ(key, limit),
            StateStore::Lazy(provider) => {
                let lim = limit.map(|l| Hash256(*l));
                provider.succ(&Hash256(*key), lim.as_ref()).map(|h| h.0)
            }
        }
    }

    /// Returns `true` if this view is backed by an external [`StateBacking`].
    #[must_use]
    pub fn is_externally_backed(&self) -> bool {
        matches!(self.state, StateStore::Backed(_))
    }

    /// Drains and returns all buffered state mutations `(key, Some(Arc<sle>) | None)`
    /// accumulated in this view, sorted ascending by key, for caller-side (e.g. parallel)
    /// canonical serialization.
    #[allow(clippy::type_complexity)]
    pub fn take_dirty_entries(&mut self) -> Vec<([u8; 32], Option<Arc<STObject>>)> {
        let dirty = std::mem::take(&mut self.dirty_keys);
        let mut out = Vec::with_capacity(dirty.len());
        for key in dirty {
            let entry = self
                .sle_cache
                .get(&key)
                .or_else(|| self.frozen_overlay.as_ref().and_then(|f| f.get(&key)));
            if let Some(val) = entry {
                out.push((key.0, val.as_ref().map(Arc::clone)));
            }
        }
        out
    }

    /// Serializes and returns all buffered state mutations `(key, Some(blob) | None)`
    /// accumulated in this view, sorted ascending by key.
    #[allow(clippy::type_complexity)]
    pub fn take_dirty_changes(
        &mut self,
    ) -> Result<Vec<([u8; 32], Option<Vec<u8>>)>, TxEngineError> {
        let entries = self.take_dirty_entries();
        let mut out = Vec::with_capacity(entries.len());
        for (key, val) in entries {
            match val {
                Some(sle) => out.push((key, Some(serialize(&sle)?))),
                None => out.push((key, None)),
            }
        }
        Ok(out)
    }

    /// Flushes any deferred SLE mutations from `sle_cache` into `state_map`.
    /// Preserves any remaining dirty keys if an error occurs mid-flush (`PPV-03`).
    pub fn flush_state(&mut self) -> Result<(), TxEngineError> {
        if !matches!(self.state, StateStore::InMemory { .. }) || self.dirty_keys.is_empty() {
            return Ok(());
        }
        let mut remaining = std::mem::take(&mut self.dirty_keys);
        let StateStore::InMemory { map, .. } = &mut self.state else {
            unreachable!()
        };
        while let Some(key) = remaining.iter().next().copied() {
            let entry = self
                .sle_cache
                .get(&key)
                .or_else(|| self.frozen_overlay.as_ref().and_then(|f| f.get(&key)));
            let step: Result<(), TxEngineError> = match entry {
                Some(Some(sle)) => serialize(sle)
                    .map_err(TxEngineError::from)
                    .and_then(|bytes| {
                        map.upsert(*key.as_bytes(), bytes)
                            .map(|_| ())
                            .map_err(TxEngineError::from)
                    }),
                Some(None) => map
                    .try_delete(key.as_bytes())
                    .map(|_| ())
                    .map_err(TxEngineError::from),
                None => Ok(()),
            };
            if let Err(err) = step {
                self.dirty_keys = remaining;
                return Err(err);
            }
            remaining.remove(&key);
        }
        Ok(())
    }

    /// Inserts or replaces raw canonical SLE bytes directly in the state view.
    pub fn raw_insert_bytes(&mut self, key: Hash256, bytes: &[u8]) -> Result<(), TxEngineError> {
        if let Some(log) = &mut self.write_log {
            log.push(key);
        }
        if let Ok(mut rc) = self.read_cache.lock() {
            rc.remove(&key);
        }
        if let StateStore::InMemory {
            map,
            deferred: false,
        } = &mut self.state
        {
            self.dirty_keys.remove(&key);
            map.upsert(*key.as_bytes(), bytes.to_vec())?;
            if self
                .frozen_overlay
                .as_ref()
                .is_some_and(|f| f.contains_key(&key))
            {
                let sle = STObject::from_bytes(bytes)?;
                self.sle_cache.insert(key, Some(Arc::new(sle)));
            } else {
                self.sle_cache.remove(&key);
            }
            return Ok(());
        }
        let sle = STObject::from_bytes(bytes)?;
        self.sle_cache.insert(key, Some(Arc::new(sle)));
        self.dirty_keys.insert(key);
        Ok(())
    }

    /// Returns a reference to the header.
    #[must_use]
    pub const fn header(&self) -> &LedgerHeader {
        &self.header
    }

    /// Returns a mutable reference to the [`LedgerHeader`].
    pub fn header_mut(&mut self) -> &mut LedgerHeader {
        &mut self.header
    }

    /// Returns a reference to the state `SHAMap` (or an empty `SHAMap` for backed/lazy views).
    #[must_use]
    pub fn state_map(&self) -> &SHAMap {
        match &self.state {
            StateStore::InMemory { map, .. } => map,
            StateStore::Backed(_) | StateStore::Lazy(_) => {
                EMPTY_STATE_MAP.get_or_init(|| SHAMap::new(SHAMapKind::State))
            }
        }
    }

    /// Returns a reference to the transaction `SHAMap`.
    #[must_use]
    pub const fn tx_map(&self) -> &SHAMap {
        &self.tx_map
    }

    /// Updates active amendment [`Rules`].
    pub fn set_rules(&mut self, rules: Rules) {
        self.rules = rules;
    }

    /// Updates active [`FeeSettings`].
    pub fn set_fees(&mut self, fees: FeeSettings) {
        self.fees = fees;
    }

    /// Reloads the cached [`FeeSettings`] from `Keylet::fees()` if present in state.
    pub fn sync_fees(&mut self) -> Result<(), TxEngineError> {
        if let Some(sle) = self.read(&Keylet::fees())? {
            self.fees = FeeSettings::from_sle(&sle)?;
        }
        Ok(())
    }

    /// Inserts a new SLE directly into the state `SHAMap` (`rawInsert`).
    pub fn raw_insert(&mut self, key: Hash256, sle: &STObject) -> Result<(), TxEngineError> {
        let bytes = match &self.state {
            StateStore::InMemory {
                deferred: false, ..
            } => Some(serialize(sle)?),
            _ => None,
        };
        self.raw_insert_preencoded(key, sle.clone(), bytes)
    }

    fn raw_insert_preencoded(
        &mut self,
        key: Hash256,
        sle: STObject,
        bytes: Option<Vec<u8>>,
    ) -> Result<(), TxEngineError> {
        if let Some(log) = &mut self.write_log {
            log.push(key);
        }
        self.sle_cache.insert(key, Some(Arc::new(sle)));
        match &mut self.state {
            StateStore::InMemory {
                map,
                deferred: false,
            } => {
                map.insert(*key.as_bytes(), bytes.unwrap_or_default())?;
            }
            _ => {
                self.dirty_keys.insert(key);
            }
        }
        Ok(())
    }

    /// Inserts or replaces an SLE directly in the state `SHAMap` (`rawReplace`).
    pub fn raw_replace(&mut self, key: Hash256, sle: &STObject) -> Result<(), TxEngineError> {
        let bytes = match &self.state {
            StateStore::InMemory {
                deferred: false, ..
            } => Some(serialize(sle)?),
            _ => None,
        };
        self.raw_replace_preencoded(key, Arc::new(sle.clone()), bytes)
    }

    fn raw_replace_arc(&mut self, key: Hash256, sle: Arc<STObject>) -> Result<(), TxEngineError> {
        let bytes = match &self.state {
            StateStore::InMemory {
                deferred: false, ..
            } => Some(serialize(&sle)?),
            _ => None,
        };
        self.raw_replace_preencoded(key, sle, bytes)
    }

    fn raw_replace_preencoded(
        &mut self,
        key: Hash256,
        sle: Arc<STObject>,
        bytes: Option<Vec<u8>>,
    ) -> Result<(), TxEngineError> {
        if let Some(log) = &mut self.write_log {
            log.push(key);
        }
        self.sle_cache.insert(key, Some(sle));
        match &mut self.state {
            StateStore::InMemory {
                map,
                deferred: false,
            } => {
                map.upsert(*key.as_bytes(), bytes.unwrap_or_default())?;
            }
            _ => {
                self.dirty_keys.insert(key);
            }
        }
        Ok(())
    }

    /// Pushes a new empty transactional layer on top of `self` in O(1) with zero cloning
    /// (mirroring `rippled::OpenView(kBatchView, view)`).
    ///
    /// Mutations land exclusively in the top layer; reads and `succ()` fall through
    /// parent layers cleanly. Pair every `push_layer` with either [`Self::commit_layer`]
    /// or [`Self::discard_layer`].
    pub fn push_layer(&mut self) {
        let saved_in_memory_deferred = match &mut self.state {
            StateStore::InMemory { deferred, .. } if !*deferred => {
                *deferred = true;
                Some(false)
            }
            _ => None,
        };
        let layer = ViewLayer {
            header_drops: self.header.drops,
            fees: self.fees,
            tx_count: self.tx_count,
            tx_ids: std::mem::take(&mut self.tx_ids),
            sle_cache: std::mem::take(&mut self.sle_cache),
            dirty_keys: std::mem::take(&mut self.dirty_keys),
            pending_txs: std::mem::take(&mut self.pending_txs),
            spec_committed_txs: self.spec_committed_txs.as_mut().map(std::mem::take),
            saved_in_memory_deferred,
            write_log_len: self.write_log.as_ref().map_or(0, Vec::len),
        };
        self.parent_layers.push(layer);
    }

    /// Discards the top layer in O(1), restoring the untouched parent state.
    pub fn discard_layer(&mut self) {
        let Some(parent) = self.parent_layers.pop() else {
            return;
        };
        self.header.drops = parent.header_drops;
        self.fees = parent.fees;
        self.tx_count = parent.tx_count;
        self.tx_ids = parent.tx_ids;
        self.sle_cache = parent.sle_cache;
        self.dirty_keys = parent.dirty_keys;
        self.pending_txs = parent.pending_txs;
        self.spec_committed_txs = parent.spec_committed_txs;
        if let Some(log) = &mut self.write_log {
            log.truncate(parent.write_log_len);
        }
        if let Some(false) = parent.saved_in_memory_deferred {
            if let StateStore::InMemory { deferred, .. } = &mut self.state {
                *deferred = false;
            }
        }
    }

    /// Execute against an isolated delta. Probes must not accumulate decoded
    /// reads in the live ledger. Unwind nested Batch layers on early exit too.
    pub(crate) fn stage_transaction(
        &mut self,
        probe: bool,
        apply: impl FnOnce(&mut Self) -> Result<ApplyResult, TxEngineError>,
    ) -> Result<ApplyResult, TxEngineError> {
        struct Rollback<'a> {
            view: &'a mut OpenView,
            depth: usize,
            saved_reads: Option<Mutex<HashMap<Hash256, Option<Arc<STObject>>>>>,
        }
        impl Drop for Rollback<'_> {
            fn drop(&mut self) {
                while self.view.parent_layers.len() > self.depth {
                    self.view.discard_layer();
                }
                if let Some(cache) = self.saved_reads.take() {
                    self.view.read_cache = cache;
                }
            }
        }
        let depth = self.parent_layers.len();
        self.push_layer();
        let guard = Rollback {
            depth,
            saved_reads: probe.then(|| std::mem::take(&mut self.read_cache)),
            view: self,
        };
        let outcome = apply(guard.view)?;
        if !probe && outcome.applied {
            guard.view.commit_layer()?;
        }
        Ok(outcome)
    }

    // Both maps are copy-on-write. Keep the parent overlays untouched until
    // every transaction and (for eager views) every SLE has been written.
    fn persist_root_layer(&mut self, eager: bool) -> Result<(), TxEngineError> {
        let mut tx_map = self.tx_map.clone();
        for (tx_id, payload) in std::mem::take(&mut self.pending_txs) {
            tx_map.insert(tx_id, payload)?;
        }
        if eager {
            let original = self.state.clone();
            if let Err(error) = self.flush_state() {
                self.state = original;
                return Err(error);
            }
            if let StateStore::InMemory { deferred, .. } = &mut self.state {
                *deferred = false;
            }
        }
        self.tx_map = tx_map;
        Ok(())
    }

    /// Commits the top layer, discarding it on any persistence error.
    pub fn commit_layer(&mut self) -> Result<(), TxEngineError> {
        if let [root] = self.parent_layers.as_slice() {
            let eager = root.saved_in_memory_deferred == Some(false);
            if self.spec_committed_txs.is_none() || eager || !self.pending_txs.is_empty() {
                if let Err(error) = self.persist_root_layer(eager) {
                    self.discard_layer();
                    return Err(error);
                }
            }
        }
        let Some(parent) = self.parent_layers.pop() else {
            return Ok(());
        };
        let child_sle_cache = std::mem::replace(&mut self.sle_cache, parent.sle_cache);
        let child_dirty_keys = std::mem::replace(&mut self.dirty_keys, parent.dirty_keys);
        let child_tx_ids = std::mem::replace(&mut self.tx_ids, parent.tx_ids);
        let child_pending_txs = std::mem::replace(&mut self.pending_txs, parent.pending_txs);
        let child_spec_txs =
            std::mem::replace(&mut self.spec_committed_txs, parent.spec_committed_txs);

        for (k, v) in child_sle_cache {
            self.sle_cache.insert(k, v);
        }
        self.dirty_keys.extend(child_dirty_keys);
        self.tx_ids.extend(child_tx_ids);

        self.pending_txs.extend(child_pending_txs);
        if let (Some(parent_txs), Some(child_txs)) = (&mut self.spec_committed_txs, child_spec_txs)
        {
            parent_txs.extend(child_txs);
        }
        Ok(())
    }

    /// Looks up `key` across the active delta, `parent_layers` (nearest parent first),
    /// `base_overlay`, and `frozen_overlay`. Returns `Some(Some(&Arc<sle>))` for live,
    /// `Some(None)` for tombstone, or `None` when not present in any overlay layer.
    #[inline]
    fn lookup_overlay_arc(&self, key: &Hash256) -> Option<Option<&Arc<STObject>>> {
        if let Some(v) = self.sle_cache.get(key) {
            return Some(v.as_ref());
        }
        for layer in self.parent_layers.iter().rev() {
            if let Some(v) = layer.sle_cache.get(key) {
                return Some(v.as_ref());
            }
        }
        if let Some(v) = self.base_overlay.as_ref().and_then(|ov| ov.get(key)) {
            return Some(v.as_ref());
        }
        if let Some(v) = self.frozen_overlay.as_ref().and_then(|ov| ov.get(key)) {
            return Some(v.as_ref());
        }
        None
    }

    #[inline]
    fn lookup_overlay(&self, key: &Hash256) -> Option<Option<&STObject>> {
        self.lookup_overlay_arc(key).map(|v| v.map(Arc::as_ref))
    }

    /// Returns `true` if `keylet` exists in the base view or overlay without inserting into
    /// `read_cache`.
    ///
    /// Reads and verifies `keylet` from the overlay (active delta, parent layers, and
    /// speculative overlays) first, then falls through to the underlying state backing
    /// without inserting into `read_cache`. Prevents large read-only scans (e.g.
    /// `gateway_balances` / `account_currencies` on the open ledger) from growing
    /// `read_cache` unboundedly.
    pub fn read_uncached(&self, keylet: &Keylet) -> Result<Option<STObject>, TxEngineError> {
        if let Some(cached) = self.lookup_overlay_arc(&keylet.key) {
            let Some(sle) = cached else {
                return Ok(None);
            };
            if !keylet.check(sle) {
                return Ok(None);
            }
            return Ok(Some((**sle).clone()));
        }
        let Some(bytes) = self.base_get(keylet.key.as_bytes())? else {
            return Ok(None);
        };
        let sle = STObject::from_bytes(&bytes)?;
        if !keylet.check(&sle) {
            return Ok(None);
        }
        Ok(Some(sle))
    }

    /// Deletes an SLE directly from the state `SHAMap` (`rawErase`).
    pub fn raw_erase(&mut self, key: &Hash256) -> Result<bool, TxEngineError> {
        if let Some(log) = &mut self.write_log {
            log.push(*key);
        }
        if let StateStore::InMemory {
            map,
            deferred: false,
        } = &mut self.state
        {
            self.sle_cache.insert(*key, None);
            return Ok(map.try_delete(key.as_bytes())?);
        }
        let existed = match self.lookup_overlay(key) {
            Some(Some(_)) => true,
            Some(None) => false,
            None => self.base_get(key.as_bytes())?.is_some(),
        };
        self.sle_cache.insert(*key, None);
        self.dirty_keys.insert(*key);
        Ok(existed)
    }

    /// Inserts a transaction (and optional metadata) into the transaction `SHAMap`.
    pub fn raw_tx_insert(
        &mut self,
        tx_id: Hash256,
        tx_bytes: &[u8],
        meta_bytes: Option<&[u8]>,
    ) -> Result<(), TxEngineError> {
        if self.tx_exists(&tx_id) {
            return Err(TxEngineError::InvalidViewOperation(
                "duplicate transaction id in ledger",
            ));
        }
        let payload = match self.tx_map.kind() {
            SHAMapKind::TransactionWithMeta => {
                encode_tx_node_data(tx_bytes, meta_bytes.unwrap_or(&[]))?
            }
            SHAMapKind::TransactionNoMeta => tx_bytes.to_vec(),
            SHAMapKind::State => {
                return Err(TxEngineError::InvalidViewOperation(
                    "tx_map cannot have State kind",
                ));
            }
        };
        if self.parent_layers.is_empty() {
            self.tx_map.insert(*tx_id.as_bytes(), payload)?;
        } else {
            self.pending_txs.push((*tx_id.as_bytes(), payload));
        }
        self.tx_ids.insert(*tx_id.as_bytes());
        self.tx_count = self.tx_count.saturating_add(1);
        Ok(())
    }

    /// Records a committed transaction inside a speculative Block-STM fork without hashing or
    /// mutating `self.tx_map` (metadata encoding and `tx_map` insertion happen in parallel at
    /// ledger close commit time).
    ///
    /// Enforces the exact same `SHAMapKind` and `MAX_VL_LEN` preconditions as
    /// `raw_tx_insert` -> `encode_tx_node_data` before mutating `self`, so oversized
    /// transactions return `CodecError::VlLengthTooLarge` -> `tefTOO_BIG` per-tx instead of
    /// failing deferred encoding for the whole ledger close.
    pub(crate) fn raw_tx_insert_speculative(
        &mut self,
        tx_id: Hash256,
        tx_bytes: &[u8],
        meta: Option<TransactionMetaData>,
        meta_bytes_len: usize,
    ) -> Result<(), TxEngineError> {
        if self.tx_exists(&tx_id) {
            return Err(TxEngineError::InvalidViewOperation(
                "duplicate transaction id in ledger",
            ));
        }
        match self.tx_map.kind() {
            SHAMapKind::TransactionWithMeta => {
                if tx_bytes.len() > xrpl_codec::MAX_VL_LEN {
                    return Err(TxEngineError::Codec(
                        xrpl_codec::CodecError::VlLengthTooLarge(tx_bytes.len()),
                    ));
                }
                if meta_bytes_len > xrpl_codec::MAX_VL_LEN {
                    return Err(TxEngineError::Codec(
                        xrpl_codec::CodecError::VlLengthTooLarge(meta_bytes_len),
                    ));
                }
            }
            SHAMapKind::TransactionNoMeta => {}
            SHAMapKind::State => {
                return Err(TxEngineError::InvalidViewOperation(
                    "tx_map cannot have State kind",
                ));
            }
        }
        if let Some(txs) = &mut self.spec_committed_txs {
            txs.push(SpeculativeCommittedTx {
                tx_id,
                raw_tx: tx_bytes.to_vec(),
                meta,
            });
        }
        self.tx_ids.insert(*tx_id.as_bytes());
        self.tx_count = self.tx_count.saturating_add(1);
        Ok(())
    }

    /// Burns `drops` from `LedgerHeader.drops`.
    pub fn raw_destroy_xrp(&mut self, drops: u64) {
        self.header.drops = self.header.drops.saturating_sub(drops);
    }

    /// Finalizes the header using an externally computed `account_hash` (e.g. from
    /// Bonneville `FlatState::preview_root_at`) without touching `self.state_map`.
    pub fn close_with_account_hash(
        &mut self,
        close_time: u32,
        close_time_resolution: u8,
        close_flags: u8,
        account_hash: [u8; 32],
    ) -> LedgerHeader {
        self.header.close_time = close_time;
        self.header.close_time_resolution = close_time_resolution;
        self.header.close_flags = close_flags;
        self.header.account_hash = account_hash;
        self.header.tx_hash = self.tx_map.root_hash();
        self.header.accepted = true;
        self.header.update_hash();
        self.open = false;
        self.header.clone()
    }

    /// Finalizes `account_hash`, `tx_hash`, `close_time`, `close_flags`, and `hash`,
    /// marks the ledger closed (`open = false`, `accepted = true`), and returns a clone of the header.
    ///
    /// On [`StateStore::Backed`] views with buffered mutations, callers should compute the state
    /// root externally and call [`Self::close_with_account_hash`]; `close` preserves `backing.root_hash()`.
    ///
    /// # Panics
    /// Panics if flushing dirty in-memory state fails, rather than silently computing a stale
    /// `account_hash`. Use [`Self::try_close`] for fallible handling.
    pub fn close(
        &mut self,
        close_time: u32,
        close_time_resolution: u8,
        close_flags: u8,
    ) -> LedgerHeader {
        self.try_close(close_time, close_time_resolution, close_flags)
            .expect("LedgerView::close: flush_state failed; refusing to compute stale account_hash")
    }

    /// Fallible variant of [`Self::close`] that returns an error if flushing dirty state fails.
    pub fn try_close(
        &mut self,
        close_time: u32,
        close_time_resolution: u8,
        close_flags: u8,
    ) -> Result<LedgerHeader, TxEngineError> {
        self.flush_state()?;
        let account_hash = match &self.state {
            StateStore::InMemory { map, .. } => map.root_hash(),
            StateStore::Backed(backing) => backing.root_hash(),
            StateStore::Lazy(_) => self.header.account_hash,
        };
        Ok(self.close_with_account_hash(
            close_time,
            close_time_resolution,
            close_flags,
            account_hash,
        ))
    }
}

fn keylet_matches_raw_type(expected: LedgerEntryType, raw_type: u16) -> bool {
    let Some(actual) = LedgerEntryType::from_u16(raw_type) else {
        return false;
    };
    match expected {
        LedgerEntryType::Any => true,
        LedgerEntryType::Child => actual != LedgerEntryType::DirectoryNode,
        expected => actual == expected,
    }
}

impl ReadView for OpenView {
    fn is_open(&self) -> bool {
        self.open
    }

    fn seq(&self) -> u32 {
        self.header.ledger_seq
    }

    fn parent_close_time(&self) -> u32 {
        self.header.parent_close_time
    }

    fn close_time(&self) -> u32 {
        self.header.close_time
    }

    fn parent_hash(&self) -> Hash256 {
        Hash256(self.header.parent_hash)
    }

    fn rules(&self) -> &Rules {
        &self.rules
    }

    fn fees(&self) -> &FeeSettings {
        &self.fees
    }

    fn read_arc(&self, keylet: &Keylet) -> Result<Option<Arc<STObject>>, TxEngineError> {
        if let Some(tracker) = &self.read_tracker {
            if let Ok(mut guard) = tracker.lock() {
                guard.insert(keylet.key);
            }
        }
        if let Some(tracker) = &self.spec_tracker {
            if let Ok(mut guard) = tracker.lock() {
                guard.read_keys.push(keylet.key);
            }
        }
        if let Some(cached) = self.lookup_overlay_arc(&keylet.key) {
            let Some(sle) = cached else {
                return Ok(None);
            };
            if !keylet.check(sle) {
                return Ok(None);
            }
            return Ok(Some(Arc::clone(sle)));
        }
        if let Ok(rc) = self.read_cache.lock() {
            if let Some(cached) = rc.get(&keylet.key) {
                let Some(sle) = cached else {
                    return Ok(None);
                };
                if !keylet.check(sle) {
                    return Ok(None);
                }
                return Ok(Some(Arc::clone(sle)));
            }
        }
        let Some(bytes) = self.base_get(keylet.key.as_bytes())? else {
            if let Ok(mut rc) = self.read_cache.lock() {
                rc.insert(keylet.key, None);
            }
            return Ok(None);
        };
        let sle = Arc::new(STObject::from_bytes(&bytes)?);
        if let Ok(mut rc) = self.read_cache.lock() {
            rc.insert(keylet.key, Some(Arc::clone(&sle)));
        }
        if !keylet.check(&sle) {
            return Ok(None);
        }
        Ok(Some(sle))
    }

    fn read(&self, keylet: &Keylet) -> Result<Option<STObject>, TxEngineError> {
        Ok(self.read_arc(keylet)?.map(|a| (*a).clone()))
    }

    fn exists(&self, keylet: &Keylet) -> Result<bool, TxEngineError> {
        if let Some(tracker) = &self.read_tracker {
            if let Ok(mut guard) = tracker.lock() {
                guard.insert(keylet.key);
            }
        }
        if let Some(tracker) = &self.spec_tracker {
            if let Ok(mut guard) = tracker.lock() {
                guard.read_keys.push(keylet.key);
            }
        }
        if let Some(cached) = self.lookup_overlay(&keylet.key) {
            let Some(sle) = cached else {
                return Ok(false);
            };
            return Ok(keylet.check(sle));
        }
        if matches!(self.state, StateStore::Lazy(_)) {
            return Ok(self.read(keylet)?.is_some());
        }
        let Some(bytes) = self.base_get(keylet.key.as_bytes())? else {
            return Ok(false);
        };
        if keylet.entry_type == LedgerEntryType::Any {
            return Ok(true);
        }
        // Canonical SLEs serialize `sfLedgerEntryType` (type=1, field=1 => header 0x11) first.
        if bytes.len() >= 3 && bytes[0] == 0x11 {
            let raw_type = u16::from_be_bytes([bytes[1], bytes[2]]);
            return Ok(keylet_matches_raw_type(keylet.entry_type, raw_type));
        }
        Ok(self.read(keylet)?.is_some())
    }

    fn succ(&self, key: &Hash256, limit: Option<&Hash256>) -> Option<Hash256> {
        let result = if self.parent_layers.is_empty()
            && self.base_overlay.is_none()
            && self.frozen_overlay.is_none()
            && (!self.is_deferred() || self.sle_cache.is_empty())
        {
            self.base_succ(key.as_bytes(), limit.map(Hash256::as_bytes))
                .map(Hash256)
        } else {
            let eff_upper = |cur: Option<Hash256>| -> Option<Hash256> {
                match (limit, cur) {
                    (Some(l), Some(c)) => Some((*l).min(c)),
                    (Some(l), None) => Some(*l),
                    (None, Some(c)) => Some(c),
                    (None, None) => None,
                }
            };
            let range_upper = |upper: Option<Hash256>| -> Option<Bound<Hash256>> {
                match upper {
                    Some(u) if *key >= u => None,
                    Some(u) => Some(Bound::Excluded(u)),
                    None => Some(Bound::Unbounded),
                }
            };

            let mut overlay_cand: Option<Hash256> = range_upper(eff_upper(None)).and_then(|ub| {
                self.sle_cache
                    .range((Bound::Excluded(*key), ub))
                    .find_map(|(k, v)| v.is_some().then_some(*k))
            });

            for layer in self.parent_layers.iter().rev() {
                if let Some(ub) = range_upper(eff_upper(overlay_cand)) {
                    if let Some(c) =
                        layer
                            .sle_cache
                            .range((Bound::Excluded(*key), ub))
                            .find_map(|(k, v)| {
                                (v.is_some() && matches!(self.lookup_overlay(k), Some(Some(_))))
                                    .then_some(*k)
                            })
                    {
                        overlay_cand = Some(overlay_cand.map_or(c, |cur| cur.min(c)));
                    }
                }
            }

            if let Some(ov) = &self.base_overlay {
                if let Some(ub) = range_upper(eff_upper(overlay_cand)) {
                    if let Some(c) = ov.range((Bound::Excluded(*key), ub)).find_map(|(k, v)| {
                        (v.is_some() && matches!(self.lookup_overlay(k), Some(Some(_))))
                            .then_some(*k)
                    }) {
                        overlay_cand = Some(overlay_cand.map_or(c, |cur| cur.min(c)));
                    }
                }
            }

            if let Some(ov) = &self.frozen_overlay {
                if let Some(ub) = range_upper(eff_upper(overlay_cand)) {
                    if let Some(c) = ov.range((Bound::Excluded(*key), ub)).find_map(|(k, v)| {
                        (v.is_some() && matches!(self.lookup_overlay(k), Some(Some(_))))
                            .then_some(*k)
                    }) {
                        overlay_cand = Some(overlay_cand.map_or(c, |cur| cur.min(c)));
                    }
                }
            }

            let base_limit = eff_upper(overlay_cand);
            let mut base_cand = None;
            if base_limit.is_none_or(|u| *key < u) {
                let mut cursor = *key;
                while let Some(next) = self
                    .base_succ(
                        cursor.as_bytes(),
                        base_limit.as_ref().map(Hash256::as_bytes),
                    )
                    .map(Hash256)
                {
                    if matches!(self.lookup_overlay(&next), Some(None)) {
                        cursor = next;
                        continue;
                    }
                    base_cand = Some(next);
                    break;
                }
            }

            [overlay_cand, base_cand].into_iter().flatten().min()
        };

        if let Some(tracker) = &self.spec_tracker {
            if let Ok(mut guard) = tracker.lock() {
                guard.succ_ranges.push(match result {
                    Some(found) => SuccRange {
                        start: *key,
                        end: Some(found),
                        end_inclusive: true,
                    },
                    None => SuccRange {
                        start: *key,
                        end: limit.copied(),
                        end_inclusive: false,
                    },
                });
            }
        }

        result
    }

    fn tx_exists(&self, tx_id: &Hash256) -> bool {
        if let Some(tracker) = &self.spec_tracker {
            if let Ok(mut guard) = tracker.lock() {
                guard.tx_exists_queries.push(*tx_id);
            }
        }
        let raw = tx_id.as_bytes();
        self.tx_ids.contains(raw)
            || self
                .parent_layers
                .iter()
                .rev()
                .any(|layer| layer.tx_ids.contains(raw))
    }

    fn tx_count(&self) -> u32 {
        self.tx_count
    }
}

/// Shared overlay table used by [`Sandbox`] and [`PaymentSandbox`] (`rippled::ApplyStateTable`).
#[derive(Debug, Clone, Default)]
pub(crate) struct ApplyTable {
    pub(crate) entries: BTreeMap<Hash256, OverlayAction>,
    pub(crate) drops_destroyed: u64,
    pub(crate) delivered_amount: Option<STAmount>,
}

impl ApplyTable {
    fn peek(
        &mut self,
        base: &dyn ReadView,
        keylet: &Keylet,
    ) -> Result<Option<STObject>, TxEngineError> {
        if let Some(action) = self.entries.get(&keylet.key) {
            return match action {
                OverlayAction::Cache(sle)
                | OverlayAction::Insert(sle)
                | OverlayAction::Modify { cur: sle, .. } => {
                    if !keylet.check(sle) {
                        return Ok(None);
                    }
                    Ok(Some(sle.clone()))
                }
                OverlayAction::Erase { .. } => Ok(None),
            };
        }
        let Some(sle) = base.read(keylet)? else {
            return Ok(None);
        };
        self.entries
            .insert(keylet.key, OverlayAction::Cache(sle.clone()));
        Ok(Some(sle))
    }

    fn read(
        &self,
        base: &dyn ReadView,
        keylet: &Keylet,
    ) -> Result<Option<STObject>, TxEngineError> {
        if let Some(action) = self.entries.get(&keylet.key) {
            return match action {
                OverlayAction::Cache(sle)
                | OverlayAction::Insert(sle)
                | OverlayAction::Modify { cur: sle, .. } => {
                    if !keylet.check(sle) {
                        return Ok(None);
                    }
                    Ok(Some(sle.clone()))
                }
                OverlayAction::Erase { .. } => Ok(None),
            };
        }
        base.read(keylet)
    }

    fn exists(&self, base: &dyn ReadView, keylet: &Keylet) -> Result<bool, TxEngineError> {
        if let Some(action) = self.entries.get(&keylet.key) {
            return match action {
                OverlayAction::Cache(sle)
                | OverlayAction::Insert(sle)
                | OverlayAction::Modify { cur: sle, .. } => Ok(keylet.check(sle)),
                OverlayAction::Erase { .. } => Ok(false),
            };
        }
        base.exists(keylet)
    }

    fn insert(
        &mut self,
        base: &dyn ReadView,
        key: Hash256,
        sle: STObject,
    ) -> Result<(), TxEngineError> {
        match self.entries.remove(&key) {
            None => {
                if base.exists(&Keylet::unchecked(key))? {
                    return Err(TxEngineError::InvalidViewOperation(
                        "insert into existing base key",
                    ));
                }
                self.entries.insert(key, OverlayAction::Insert(sle));
            }
            Some(OverlayAction::Erase { orig, .. }) => {
                self.entries
                    .insert(key, OverlayAction::Modify { orig, cur: sle });
            }
            Some(OverlayAction::Cache(_)) => {
                return Err(TxEngineError::InvalidViewOperation(
                    "insert into existing cached key",
                ));
            }
            Some(OverlayAction::Insert(_)) | Some(OverlayAction::Modify { .. }) => {
                return Err(TxEngineError::InvalidViewOperation(
                    "insert into already inserted/modified key",
                ));
            }
        }
        Ok(())
    }

    fn update(
        &mut self,
        base: &dyn ReadView,
        key: Hash256,
        sle: STObject,
    ) -> Result<(), TxEngineError> {
        use std::collections::btree_map::Entry;
        match self.entries.entry(key) {
            Entry::Occupied(mut e) => match e.get_mut() {
                OverlayAction::Insert(cur) | OverlayAction::Modify { cur, .. } => {
                    *cur = sle;
                }
                OverlayAction::Cache(_) => {
                    let prev =
                        std::mem::replace(e.get_mut(), OverlayAction::Insert(STObject::new()));
                    let OverlayAction::Cache(orig) = prev else {
                        unreachable!()
                    };
                    *e.get_mut() = OverlayAction::Modify { orig, cur: sle };
                }
                OverlayAction::Erase { .. } => {
                    return Err(TxEngineError::InvalidViewOperation(
                        "cannot update erased key",
                    ));
                }
            },
            Entry::Vacant(e) => {
                let Some(orig) = base.read(&Keylet::unchecked(key))? else {
                    return Err(TxEngineError::InvalidViewOperation(
                        "cannot update non-existent key",
                    ));
                };
                e.insert(OverlayAction::Modify { orig, cur: sle });
            }
        }
        Ok(())
    }

    fn erase(
        &mut self,
        base: &dyn ReadView,
        key: Hash256,
        sle: STObject,
    ) -> Result<(), TxEngineError> {
        use std::collections::btree_map::Entry;
        match self.entries.entry(key) {
            Entry::Occupied(mut e) => match e.get() {
                OverlayAction::Cache(_) | OverlayAction::Modify { .. } => {
                    let prev =
                        std::mem::replace(e.get_mut(), OverlayAction::Insert(STObject::new()));
                    let orig = match prev {
                        OverlayAction::Cache(orig) | OverlayAction::Modify { orig, .. } => orig,
                        _ => unreachable!(),
                    };
                    *e.get_mut() = OverlayAction::Erase {
                        orig,
                        final_sle: sle,
                    };
                }
                OverlayAction::Insert(_) => {
                    // Insert followed by Erase cancels completely.
                    e.remove();
                }
                OverlayAction::Erase { .. } => {
                    return Err(TxEngineError::InvalidViewOperation(
                        "cannot erase already erased key",
                    ));
                }
            },
            Entry::Vacant(e) => {
                let Some(orig) = base.read(&Keylet::unchecked(key))? else {
                    return Err(TxEngineError::InvalidViewOperation(
                        "cannot erase non-existent key",
                    ));
                };
                e.insert(OverlayAction::Erase {
                    orig,
                    final_sle: sle,
                });
            }
        }
        Ok(())
    }

    fn succ(&self, base: &dyn ReadView, key: &Hash256, limit: Option<&Hash256>) -> Option<Hash256> {
        let mut base_cursor = *key;
        let base_next = loop {
            let Some(candidate) = base.succ(&base_cursor, limit) else {
                break None;
            };
            if matches!(
                self.entries.get(&candidate),
                Some(OverlayAction::Erase { .. })
            ) {
                base_cursor = candidate;
                continue;
            }
            break Some(candidate);
        };

        let overlay_next = self
            .entries
            .range((Bound::Excluded(*key), Bound::Unbounded))
            .find_map(|(k, act)| match act {
                OverlayAction::Insert(_) | OverlayAction::Modify { .. } => {
                    if let Some(lim) = limit {
                        if k >= lim {
                            return None;
                        }
                    }
                    Some(*k)
                }
                OverlayAction::Cache(_) | OverlayAction::Erase { .. } => None,
            });

        match (base_next, overlay_next) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn modified_count(&self) -> usize {
        self.entries
            .values()
            .filter(|act| !matches!(act, OverlayAction::Cache(_)))
            .count()
    }

    fn discard(&mut self) {
        self.entries.clear();
        self.drops_destroyed = 0;
        self.delivered_amount = None;
    }
}

/// Owned, borrow-free commit payload extracted from a [`Sandbox`].
pub struct SandboxCommit {
    flags: ApplyFlags,
    table: ApplyTable,
}

impl SandboxCommit {
    /// Commits buffered mutations into a parent [`ApplyView`].
    pub fn apply_to_parent(self, parent: &mut dyn ApplyView) -> Result<(), TxEngineError> {
        for (key, action) in self.table.entries {
            match action {
                OverlayAction::Cache(_) => {}
                OverlayAction::Insert(sle) => parent.insert(key, sle)?,
                OverlayAction::Modify { cur, .. } => parent.update(key, cur)?,
                OverlayAction::Erase { final_sle, .. } => parent.erase(key, final_sle)?,
            }
        }
        if self.table.drops_destroyed > 0 {
            parent.destroy_xrp(self.table.drops_destroyed);
        }
        if let Some(amt) = self.table.delivered_amount {
            parent.set_delivered_amount(Some(amt));
        }
        Ok(())
    }

    /// Builds `TransactionMetaData` (when `!open || DRY_RUN`), writes the `SND\0` transaction
    /// leaf, and flushes all mutations and burned XRP into `to` (unless `DRY_RUN`).
    pub fn apply_to_open_view(
        self,
        to: &mut OpenView,
        tx: &STObject,
        tx_id: Hash256,
        ter: TER,
        parent_batch_id: Option<Hash256>,
    ) -> Result<ApplyResult, TxEngineError> {
        self.apply_to_open_view_with_bytes(to, tx, tx_id, None, ter, parent_batch_id)
    }

    /// Like [`Self::apply_to_open_view`], reusing `precomputed_tx_bytes` when provided to avoid
    /// re-serializing `tx`.
    pub fn apply_to_open_view_with_bytes(
        mut self,
        to: &mut OpenView,
        tx: &STObject,
        tx_id: Hash256,
        precomputed_tx_bytes: Option<&[u8]>,
        ter: TER,
        parent_batch_id: Option<Hash256>,
    ) -> Result<ApplyResult, TxEngineError> {
        let is_dry_run = self.flags.contains(ApplyFlags::DRY_RUN);
        let owned_tx_bytes;
        let tx_bytes: &[u8] = match precomputed_tx_bytes {
            Some(b) => b,
            None => {
                owned_tx_bytes = serialize(tx)?;
                &owned_tx_bytes
            }
        };

        let (meta, new_mods) = if !to.is_open() || is_dry_run {
            let (m, mods) = build_metadata(
                to,
                &mut self.table.entries,
                tx_id,
                ter,
                self.table.delivered_amount,
                parent_batch_id,
            )?;
            (Some(m), mods)
        } else {
            (None, BTreeMap::new())
        };

        // Match `rippled::ApplyStateTable::apply` (`ApplyStateTable.cpp:261-275`):
        // serialize metadata and enforce the VL byte ceiling on BOTH closed ledgers and dry-runs.
        let meta_bytes = meta
            .as_ref()
            .map(TransactionMetaData::to_bytes)
            .transpose()?;
        if let Some(mb) = meta_bytes.as_ref() {
            let max_meta_bytes = if to
                .rules()
                .enabled(&crate::amendments::feature_ids::COMPACT_METADATA)
            {
                crate::metadata::K_OVERSIZE_META_DATA_BYTES
            } else {
                xrpl_codec::MAX_VL_LEN
            };
            if mb.len() > max_meta_bytes {
                return Err(TxEngineError::Codec(
                    xrpl_codec::CodecError::VlLengthTooLarge(mb.len()),
                ));
            }
        }

        if !is_dry_run {
            enum PreparedWrite {
                Insert(Hash256, STObject, Option<Vec<u8>>),
                Replace(Hash256, STObject, Option<Vec<u8>>),
                Erase(Hash256),
            }

            let fees_touched = self.table.entries.contains_key(&Keylet::fees().key);
            let encode_now = !to.is_deferred();
            let mut writes = Vec::with_capacity(new_mods.len() + self.table.entries.len());
            for (k, sle) in new_mods {
                let bytes = encode_now.then(|| serialize(&sle)).transpose()?;
                writes.push(PreparedWrite::Replace(k, sle, bytes));
            }
            for (key, action) in self.table.entries {
                match action {
                    OverlayAction::Cache(_) => {}
                    OverlayAction::Insert(sle) => {
                        let bytes = encode_now.then(|| serialize(&sle)).transpose()?;
                        writes.push(PreparedWrite::Insert(key, sle, bytes));
                    }
                    OverlayAction::Modify { cur, .. } => {
                        let bytes = encode_now.then(|| serialize(&cur)).transpose()?;
                        writes.push(PreparedWrite::Replace(key, cur, bytes));
                    }
                    OverlayAction::Erase { .. } => {
                        writes.push(PreparedWrite::Erase(key));
                    }
                }
            }

            if to.is_speculative() {
                let meta_len = meta_bytes.as_ref().map_or(0, Vec::len);
                to.raw_tx_insert_speculative(tx_id, tx_bytes, meta.clone(), meta_len)?;
            } else {
                to.raw_tx_insert(tx_id, tx_bytes, meta_bytes.as_deref())?;
            }
            for write in writes {
                match write {
                    PreparedWrite::Insert(k, sle, bytes) => {
                        to.raw_insert_preencoded(k, sle, bytes)?;
                    }
                    PreparedWrite::Replace(k, sle, bytes) => {
                        to.raw_replace_preencoded(k, Arc::new(sle), bytes)?;
                    }
                    PreparedWrite::Erase(k) => {
                        let _ = to.raw_erase(&k)?;
                    }
                }
            }
            if self.table.drops_destroyed > 0 {
                to.raw_destroy_xrp(self.table.drops_destroyed);
            }
            if fees_touched {
                to.sync_fees()?;
            }
        }

        Ok(ApplyResult {
            ter,
            applied: !is_dry_run,
            meta,
            tx_id,
        })
    }
}

/// Transactional execution sandbox over a [`ReadView`] (`rippled::ApplyViewImpl`).
pub struct Sandbox<'a> {
    base: &'a dyn ReadView,
    flags: ApplyFlags,
    table: ApplyTable,
}

impl<'a> Sandbox<'a> {
    /// Creates a new [`Sandbox`] over `base` with `flags`.
    #[must_use]
    pub fn new(base: &'a dyn ReadView, flags: ApplyFlags) -> Self {
        Self {
            base,
            flags,
            table: ApplyTable::default(),
        }
    }

    /// Pre-seeds an unmodified base SLE into the sandbox cache so subsequent `peek`/`read`
    /// calls on the same key avoid a redundant `base.read()` lookup and clone.
    pub(crate) fn seed_cached(&mut self, key: Hash256, sle: STObject) {
        self.table
            .entries
            .entry(key)
            .or_insert(OverlayAction::Cache(sle));
    }

    /// Consumes this sandbox and releases its borrow of `base`, returning an owned [`SandboxCommit`].
    #[must_use]
    pub fn into_commit(self) -> SandboxCommit {
        SandboxCommit {
            flags: self.flags,
            table: self.table,
        }
    }

    /// Visits every modified, inserted, or deleted entry in this sandbox (`visit_changes`).
    ///
    /// Callback arguments: `(key, is_delete, before_sle, after_sle)`.
    pub fn visit_changes<F>(&self, mut visitor: F)
    where
        F: FnMut(&Hash256, bool, Option<&STObject>, Option<&STObject>),
    {
        for (key, action) in &self.table.entries {
            match action {
                OverlayAction::Cache(_) => {}
                OverlayAction::Insert(after) => visitor(key, false, None, Some(after)),
                OverlayAction::Modify { orig, cur } => {
                    visitor(key, false, Some(orig), Some(cur));
                }
                OverlayAction::Erase { orig, final_sle } => {
                    visitor(key, true, Some(orig), Some(final_sle));
                }
            }
        }
    }

    /// Commits buffered mutations into a parent [`ApplyView`].
    pub fn apply_to_parent(self, parent: &mut dyn ApplyView) -> Result<(), TxEngineError> {
        self.into_commit().apply_to_parent(parent)
    }

    /// Builds `TransactionMetaData` (when `!open || DRY_RUN`), writes the `SND\0` transaction
    /// leaf, and flushes all mutations and burned XRP into `to` (unless `DRY_RUN`).
    pub fn apply_to_open_view(
        self,
        to: &mut OpenView,
        tx: &STObject,
        tx_id: Hash256,
        ter: TER,
        parent_batch_id: Option<Hash256>,
    ) -> Result<ApplyResult, TxEngineError> {
        self.into_commit()
            .apply_to_open_view(to, tx, tx_id, ter, parent_batch_id)
    }
}

impl ReadView for Sandbox<'_> {
    fn is_open(&self) -> bool {
        self.base.is_open()
    }
    fn seq(&self) -> u32 {
        self.base.seq()
    }
    fn parent_close_time(&self) -> u32 {
        self.base.parent_close_time()
    }
    fn close_time(&self) -> u32 {
        self.base.close_time()
    }
    fn parent_hash(&self) -> Hash256 {
        self.base.parent_hash()
    }
    fn rules(&self) -> &Rules {
        self.base.rules()
    }
    fn fees(&self) -> &FeeSettings {
        self.base.fees()
    }
    fn read(&self, keylet: &Keylet) -> Result<Option<STObject>, TxEngineError> {
        self.table.read(self.base, keylet)
    }
    fn exists(&self, keylet: &Keylet) -> Result<bool, TxEngineError> {
        self.table.exists(self.base, keylet)
    }
    fn succ(&self, key: &Hash256, limit: Option<&Hash256>) -> Option<Hash256> {
        self.table.succ(self.base, key, limit)
    }
    fn tx_exists(&self, tx_id: &Hash256) -> bool {
        self.base.tx_exists(tx_id)
    }
    fn tx_count(&self) -> u32 {
        self.base.tx_count()
    }
}

impl ApplyView for Sandbox<'_> {
    fn apply_flags(&self) -> ApplyFlags {
        self.flags
    }
    fn peek(&mut self, keylet: &Keylet) -> Result<Option<STObject>, TxEngineError> {
        self.table.peek(self.base, keylet)
    }
    fn insert(&mut self, key: Hash256, sle: STObject) -> Result<(), TxEngineError> {
        self.table.insert(self.base, key, sle)
    }
    fn update(&mut self, key: Hash256, sle: STObject) -> Result<(), TxEngineError> {
        self.table.update(self.base, key, sle)
    }
    fn erase(&mut self, key: Hash256, sle: STObject) -> Result<(), TxEngineError> {
        self.table.erase(self.base, key, sle)
    }
    fn destroy_xrp(&mut self, drops: u64) {
        self.table.drops_destroyed = self.table.drops_destroyed.saturating_add(drops);
    }
    fn drops_destroyed(&self) -> u64 {
        self.table.drops_destroyed
    }
    fn set_delivered_amount(&mut self, amount: Option<STAmount>) {
        self.table.delivered_amount = amount;
    }
    fn delivered_amount(&self) -> Option<STAmount> {
        self.table.delivered_amount
    }
    fn discard(&mut self) {
        self.table.discard();
    }
    fn modified_count(&self) -> usize {
        self.table.modified_count()
    }
}

enum PaymentBase<'a> {
    Read(&'a dyn ReadView),
    Apply(&'a dyn ApplyView),
}

impl PaymentBase<'_> {
    fn as_read(&self) -> &dyn ReadView {
        match self {
            Self::Read(r) => *r,
            Self::Apply(a) => *a,
        }
    }
}

/// Owned, borrow-free commit payload extracted from a [`PaymentSandbox`].
pub struct PaymentSandboxCommit {
    inner: SandboxCommit,
    credits: DeferredCredits,
}

impl PaymentSandboxCommit {
    /// Commits buffered mutations and deferred credits into `parent`.
    pub fn apply_to_parent(self, parent: &mut dyn ApplyView) -> Result<(), TxEngineError> {
        self.inner.apply_to_parent(parent)?;
        parent.merge_deferred_credits(&self.credits);
        Ok(())
    }

    /// Applies this `PaymentSandboxCommit` directly to an `OpenView`.
    pub fn apply_to_open_view(
        self,
        to: &mut OpenView,
        tx: &STObject,
        tx_id: Hash256,
        ter: TER,
        parent_batch_id: Option<Hash256>,
    ) -> Result<ApplyResult, TxEngineError> {
        self.inner
            .apply_to_open_view(to, tx, tx_id, ter, parent_batch_id)
    }
}

/// Payment execution sandbox that defers incoming credits until commit (`rippled::PaymentSandbox`).
pub struct PaymentSandbox<'a> {
    base: PaymentBase<'a>,
    flags: ApplyFlags,
    table: ApplyTable,
    credits: DeferredCredits,
}

impl<'a> PaymentSandbox<'a> {
    /// Creates a [`PaymentSandbox`] over a parent [`ApplyView`].
    #[must_use]
    pub fn new(base: &'a dyn ApplyView) -> Self {
        Self {
            flags: base.apply_flags(),
            base: PaymentBase::Apply(base),
            table: ApplyTable::default(),
            credits: DeferredCredits::default(),
        }
    }

    /// Creates a [`PaymentSandbox`] directly over a [`ReadView`].
    #[must_use]
    pub fn from_read_view(base: &'a dyn ReadView, flags: ApplyFlags) -> Self {
        Self {
            base: PaymentBase::Read(base),
            flags,
            table: ApplyTable::default(),
            credits: DeferredCredits::default(),
        }
    }

    /// Consumes this payment sandbox and releases its borrow of `base`.
    #[must_use]
    pub fn into_commit(self) -> PaymentSandboxCommit {
        PaymentSandboxCommit {
            inner: SandboxCommit {
                flags: self.flags,
                table: self.table,
            },
            credits: self.credits,
        }
    }

    /// Commits buffered mutations and deferred credits into `parent`.
    pub fn apply_to_parent(self, parent: &mut dyn ApplyView) -> Result<(), TxEngineError> {
        self.into_commit().apply_to_parent(parent)
    }

    /// Applies this `PaymentSandbox` directly to an `OpenView` (like `PaymentSandbox::apply(RawView&)`).
    pub fn apply_to_open_view(
        self,
        to: &mut OpenView,
        tx: &STObject,
        tx_id: Hash256,
        ter: TER,
        parent_batch_id: Option<Hash256>,
    ) -> Result<ApplyResult, TxEngineError> {
        self.into_commit()
            .apply_to_open_view(to, tx, tx_id, ter, parent_batch_id)
    }
}

impl ReadView for PaymentSandbox<'_> {
    fn is_open(&self) -> bool {
        self.base.as_read().is_open()
    }
    fn seq(&self) -> u32 {
        self.base.as_read().seq()
    }
    fn parent_close_time(&self) -> u32 {
        self.base.as_read().parent_close_time()
    }
    fn close_time(&self) -> u32 {
        self.base.as_read().close_time()
    }
    fn parent_hash(&self) -> Hash256 {
        self.base.as_read().parent_hash()
    }
    fn rules(&self) -> &Rules {
        self.base.as_read().rules()
    }
    fn fees(&self) -> &FeeSettings {
        self.base.as_read().fees()
    }
    fn read(&self, keylet: &Keylet) -> Result<Option<STObject>, TxEngineError> {
        self.table.read(self.base.as_read(), keylet)
    }
    fn exists(&self, keylet: &Keylet) -> Result<bool, TxEngineError> {
        self.table.exists(self.base.as_read(), keylet)
    }
    fn succ(&self, key: &Hash256, limit: Option<&Hash256>) -> Option<Hash256> {
        self.table.succ(self.base.as_read(), key, limit)
    }
    fn tx_exists(&self, tx_id: &Hash256) -> bool {
        self.base.as_read().tx_exists(tx_id)
    }
    fn tx_count(&self) -> u32 {
        self.base.as_read().tx_count()
    }

    fn collect_mpt_adjustments(&self, mpt_id: &[u8; 24], out: &mut Vec<MptIssuerEntry>) {
        if let Some(adj) = self.credits.adjustments_mpt(mpt_id) {
            out.push(adj.clone());
        }
        self.base.as_read().collect_mpt_adjustments(mpt_id, out);
    }

    fn balance_hook_mpt(&self, account: &AccountId, mpt_id: &[u8; 24], amount: i64) -> STAmount {
        let Ok(issuer) = AccountId::from_slice(&mpt_id[4..24]) else {
            let clamped = amount.max(0) as u64;
            return STAmount::mpt(clamped, false, *mpt_id).unwrap_or_else(|_| STAmount::zero_xrp());
        };
        let account_is_holder = *account != issuer;
        let mut adjustments = Vec::new();
        self.collect_mpt_adjustments(mpt_id, &mut adjustments);

        let mut delta: i64 = 0;
        let mut last_bal: i64 = amount;
        let mut min_bal: i64 = amount;

        for adj in adjustments {
            if account_is_holder {
                if let Some(hv) = adj.holders.get(account) {
                    delta = delta.saturating_add(i64::try_from(hv.debit).unwrap_or(i64::MAX));
                    last_bal = i64::try_from(hv.orig_balance).unwrap_or(i64::MAX);
                }
            } else {
                delta = delta.saturating_add(i64::try_from(adj.credit).unwrap_or(i64::MAX));
                last_bal = adj.orig_balance;
            }
            min_bal = min_bal.min(last_bal);
        }

        let adjusted = amount.min(last_bal.saturating_sub(delta)).min(min_bal);
        let clamped = adjusted.max(0) as u64;
        STAmount::mpt(clamped, false, *mpt_id).unwrap_or_else(|_| STAmount::zero_xrp())
    }
}

impl ApplyView for PaymentSandbox<'_> {
    fn apply_flags(&self) -> ApplyFlags {
        self.flags
    }
    fn peek(&mut self, keylet: &Keylet) -> Result<Option<STObject>, TxEngineError> {
        self.table.peek(self.base.as_read(), keylet)
    }
    fn insert(&mut self, key: Hash256, sle: STObject) -> Result<(), TxEngineError> {
        self.table.insert(self.base.as_read(), key, sle)
    }
    fn update(&mut self, key: Hash256, sle: STObject) -> Result<(), TxEngineError> {
        self.table.update(self.base.as_read(), key, sle)
    }
    fn erase(&mut self, key: Hash256, sle: STObject) -> Result<(), TxEngineError> {
        self.table.erase(self.base.as_read(), key, sle)
    }
    fn destroy_xrp(&mut self, drops: u64) {
        self.table.drops_destroyed = self.table.drops_destroyed.saturating_add(drops);
    }
    fn drops_destroyed(&self) -> u64 {
        self.table.drops_destroyed
    }
    fn set_delivered_amount(&mut self, amount: Option<STAmount>) {
        self.table.delivered_amount = amount;
    }
    fn delivered_amount(&self) -> Option<STAmount> {
        self.table.delivered_amount
    }
    fn discard(&mut self) {
        self.table.discard();
        self.credits = DeferredCredits::default();
    }
    fn modified_count(&self) -> usize {
        self.table.modified_count()
    }

    fn collect_iou_adjustments(
        &self,
        account: &AccountId,
        issuer: &AccountId,
        currency: Currency,
        out: &mut Vec<IouAdjustment>,
    ) {
        if let Some(adj) = self.credits.adjustments_iou(account, issuer, currency) {
            out.push(adj);
        }
        if let PaymentBase::Apply(parent) = self.base {
            parent.collect_iou_adjustments(account, issuer, currency, out);
        }
    }

    fn balance_hook_iou(
        &self,
        account: &AccountId,
        issuer: &AccountId,
        amount: &STAmount,
    ) -> STAmount {
        let Some(currency) = amount.currency() else {
            return *amount;
        };
        let mut adjustments = Vec::new();
        self.collect_iou_adjustments(account, issuer, currency, &mut adjustments);

        let mut delta = STAmount::zero_for_issue(amount.issue());
        let mut last_bal = *amount;
        let mut min_bal = *amount;

        for adj in adjustments {
            if let Ok(sum) = delta.add(&adj.debits) {
                delta = sum;
            }
            last_bal = adj.orig_balance;
            if last_bal < min_bal {
                min_bal = last_bal;
            }
        }

        let candidate = last_bal.sub(&delta).unwrap_or(last_bal);
        let mut adjusted = if *amount < candidate {
            *amount
        } else {
            candidate
        };
        if min_bal < adjusted {
            adjusted = min_bal;
        }

        // Preserve original issuer on result.
        match adjusted {
            STAmount::Iou {
                value, currency, ..
            } => STAmount::Iou {
                value,
                currency,
                issuer: *issuer,
            },
            STAmount::Xrp { .. } if issuer.is_zero() && adjusted.is_negative() => {
                STAmount::zero_xrp()
            }
            other => other,
        }
    }

    fn credit_hook_iou(
        &mut self,
        from: &AccountId,
        to: &AccountId,
        amount: &STAmount,
        pre_credit_sender_balance: &STAmount,
    ) {
        self.credits
            .credit_iou(from, to, amount, pre_credit_sender_balance);
    }

    fn credit_hook_mpt(
        &mut self,
        from: &AccountId,
        to: &AccountId,
        mpt_id: &[u8; 24],
        amt: u64,
        pre_credit_balance_holder: u64,
        pre_credit_balance_issuer: i64,
    ) {
        self.credits.credit_mpt(
            from,
            to,
            mpt_id,
            amt,
            pre_credit_balance_holder,
            pre_credit_balance_issuer,
        );
    }

    fn collect_owner_count_max(&self, account: &AccountId, max_count: &mut Option<u32>) {
        if let Some(cnt) = self.credits.owner_count(account) {
            *max_count = Some(max_count.map_or(cnt, |m| m.max(cnt)));
        }
        if let PaymentBase::Apply(parent) = self.base {
            parent.collect_owner_count_max(account, max_count);
        }
    }

    fn owner_count_hook(&self, account: &AccountId, count: u32) -> u32 {
        let mut max_count = Some(count);
        self.collect_owner_count_max(account, &mut max_count);
        max_count.unwrap_or(count)
    }

    fn adjust_owner_count_hook(&mut self, account: &AccountId, cur: u32, next: u32) {
        self.credits.record_owner_count(account, cur, next);
    }

    fn merge_deferred_credits(&mut self, credits: &DeferredCredits) {
        self.credits.merge_from(credits);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amendments::Rules;
    use crate::fees::FeeSettings;

    #[derive(Debug)]
    struct MockBacking {
        entries: BTreeMap<[u8; 32], Vec<u8>>,
        root: [u8; 32],
    }

    impl StateBacking for MockBacking {
        fn get(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>, TxEngineError> {
            Ok(self.entries.get(key).cloned())
        }

        fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Option<[u8; 32]> {
            let upper = match limit {
                Some(lim) => Bound::Excluded(*lim),
                None => Bound::Unbounded,
            };
            self.entries
                .range((Bound::Excluded(*key), upper))
                .next()
                .map(|(k, _)| *k)
        }

        fn root_hash(&self) -> [u8; 32] {
            self.root
        }
    }

    fn dummy_sle(seq: u32) -> STObject {
        let mut sle = STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        sle.set_u32(sf::SEQUENCE, seq).unwrap();
        sle
    }

    #[test]
    fn root_commit_failure_discards_transaction_and_state_together() {
        for fail_state in [false, true] {
            let mut view = OpenView::genesis(Rules::empty(), FeeSettings::default(), false);
            let key = Hash256([1; 32]);
            let id = Hash256([2; 32]);
            view.raw_insert(key, &dummy_sle(1)).unwrap();
            view.set_write_tracking(true);
            if fail_state {
                let StateStore::InMemory { map, .. } = &mut view.state else {
                    unreachable!()
                };
                map.set_immutable();
            } else {
                view.tx_map.set_immutable();
            }
            let roots = (view.state_map().root_hash(), view.tx_map().root_hash());
            let drops = view.header().drops;
            view.push_layer();
            view.raw_replace(key, &dummy_sle(2)).unwrap();
            view.raw_destroy_xrp(10);
            view.fees.base_drops = 99;
            view.raw_tx_insert(id, &[1], Some(&[2])).unwrap();
            assert!(view.commit_layer().is_err());
            assert!(view.parent_layers.is_empty());
            assert!(!view.is_deferred());
            assert_eq!(view.header().drops, drops);
            assert_eq!(view.fees, FeeSettings::default());
            assert_eq!(view.tx_count(), 0);
            assert!(!view.tx_exists(&id));
            assert_eq!(view.lookup_overlay(&key), Some(Some(&dummy_sle(1))));
            assert!(view.drain_tracked_writes().is_empty());
            assert_eq!(
                roots,
                (view.state_map().root_hash(), view.tx_map().root_hash())
            );
        }
    }

    #[test]
    fn backed_open_view_mutations_succ_and_close() {
        let k1 = Hash256([0x10; 32]);
        let k2 = Hash256([0x20; 32]);
        let k3 = Hash256([0x30; 32]);
        let root = [0xAB; 32];
        let mut entries = BTreeMap::new();
        entries.insert(k1.0, serialize(&dummy_sle(1)).unwrap());
        entries.insert(k3.0, serialize(&dummy_sle(3)).unwrap());

        let backing = Arc::new(MockBacking { entries, root });
        let parent = OpenView::genesis(Rules::empty(), FeeSettings::default(), false);
        let mut view = OpenView::new_closing_backed(
            parent.header(),
            backing,
            Rules::empty(),
            FeeSettings::default(),
        );

        assert!(view.set_deferred_flush(true).is_ok());
        assert!(matches!(
            view.set_deferred_flush(false),
            Err(TxEngineError::InvalidViewOperation(_))
        ));

        // raw_insert_bytes must populate sle_cache + dirty_keys on Backed views.
        let bytes2 = serialize(&dummy_sle(2)).unwrap();
        view.raw_insert_bytes(k2, &bytes2).unwrap();
        assert_eq!(
            view.read(&Keylet::unchecked(k2))
                .unwrap()
                .unwrap()
                .get_u32(&sf::SEQUENCE),
            Some(2)
        );
        assert_eq!(view.succ(&k1, None), Some(k2));

        // Erase k3, then drain dirty_keys via take_dirty_changes(): succ() must stay in sync.
        assert!(view.raw_erase(&k3).unwrap());
        let changes = view.take_dirty_changes().unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(view.succ(&k1, None), Some(k2));
        assert_eq!(view.succ(&k2, None), None);

        // Sandbox::insert must reject inserting an existing base key.
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        assert!(matches!(
            sb.insert(k1, dummy_sle(99)),
            Err(TxEngineError::InvalidViewOperation(_))
        ));

        // close() on a Backed view preserves backing.root_hash().
        let closed = view.close(100, 10, 0);
        assert_eq!(closed.account_hash, root);
    }

    #[test]
    fn balance_hook_mpt_clamps_u64_overflow() {
        let view = OpenView::genesis(Rules::empty(), FeeSettings::default(), false);
        let mut sb = PaymentSandbox::from_read_view(&view, ApplyFlags::NONE);

        let issuer = AccountId([0x11; 20]);
        let holder = AccountId([0x22; 20]);
        let mut mpt_id = [0u8; 24];
        mpt_id[4..24].copy_from_slice(issuer.as_bytes());

        // Holder debit exceeding i64::MAX must clamp to i64::MAX rather than wrapping negative.
        sb.credit_hook_mpt(&holder, &issuer, &mpt_id, u64::MAX, u64::MAX, 1_000);
        let holder_bal = sb.balance_hook_mpt(&holder, &mpt_id, 500);
        assert_eq!(holder_bal.mantissa(), 0);
        assert!(!holder_bal.is_negative());

        // Issuer credit exceeding i64::MAX must also clamp cleanly.
        let mut sb2 = PaymentSandbox::from_read_view(&view, ApplyFlags::NONE);
        sb2.credit_hook_mpt(&issuer, &holder, &mpt_id, u64::MAX, 0, 1_000);
        let issuer_bal = sb2.balance_hook_mpt(&issuer, &mpt_id, 1_000);
        assert_eq!(issuer_bal.mantissa(), 0);
        assert!(!issuer_bal.is_negative());
    }

    #[test]
    fn speculative_fork_succ_ranges_and_overlay_tombstones() {
        let mut parent = OpenView::genesis(Rules::empty(), FeeSettings::default(), false);
        parent.set_deferred_flush(true).unwrap();

        let dummy_sle = |seq: u32| {
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot as u16)
                .unwrap();
            sle.set_u32(sf::SEQUENCE, seq).unwrap();
            sle
        };

        let k1 = Hash256([0x10; 32]);
        let k2 = Hash256([0x20; 32]);
        let k3 = Hash256([0x30; 32]);
        let k4 = Hash256([0x40; 32]);
        let k5 = Hash256([0x50; 32]);

        parent.raw_insert(k1, &dummy_sle(1)).unwrap();
        parent.raw_insert(k3, &dummy_sle(3)).unwrap();
        parent.raw_insert(k5, &dummy_sle(5)).unwrap();

        let base_overlay = parent.snapshot_overlay();
        let tracker = Arc::new(Mutex::new(SpeculativeTracker::with_capacity(8, 8)));
        let mut fork = parent.fork_speculative(base_overlay, Arc::clone(&tracker));

        // Erase k3 in fork, insert k2 in fork; succ(k1, Some(k5)) should return k2,
        // succ(k2, Some(k5)) should skip tombstoned k3 and return None (< k5).
        fork.raw_erase(&k3).unwrap();
        fork.raw_insert(k2, &dummy_sle(2)).unwrap();

        assert_eq!(fork.succ(&k1, Some(&k5)), Some(k2));
        assert_eq!(fork.succ(&k2, Some(&k5)), None);
        assert_eq!(fork.succ(&k2, None), Some(k5));
        // Edge case: start >= limit must return None without panicking.
        assert_eq!(fork.succ(&k4, Some(&k4)), None);
        assert_eq!(fork.succ(&k5, Some(&k1)), None);

        let guard = tracker.lock().unwrap();
        assert_eq!(
            guard.succ_ranges,
            vec![
                SuccRange {
                    start: k1,
                    end: Some(k2),
                    end_inclusive: true,
                },
                SuccRange {
                    start: k2,
                    end: Some(k5),
                    end_inclusive: false,
                },
                SuccRange {
                    start: k2,
                    end: Some(k5),
                    end_inclusive: true,
                },
                SuccRange {
                    start: k4,
                    end: Some(k4),
                    end_inclusive: false,
                },
                SuccRange {
                    start: k5,
                    end: Some(k1),
                    end_inclusive: false,
                },
            ]
        );
    }

    #[test]
    fn open_view_read_uncached_respects_overlay_and_skips_read_cache() {
        let mut base_map = SHAMap::new(SHAMapKind::State);
        let acct_a = AccountId::from_bytes([0x11; 20]);
        let acct_b = AccountId::from_bytes([0x22; 20]);
        let acct_c = AccountId::from_bytes([0x33; 20]);
        let kl_a = Keylet::account(&acct_a);
        let kl_b = Keylet::account(&acct_b);
        let kl_c = Keylet::account(&acct_c);

        let make_acct = |acct: AccountId, seq: u32| {
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
                .unwrap();
            sle.set_account(sf::ACCOUNT, acct).unwrap();
            sle.set_u32(sf::SEQUENCE, seq).unwrap();
            sle
        };

        base_map
            .insert(
                *kl_a.key.as_bytes(),
                serialize(&make_acct(acct_a, 1)).unwrap(),
            )
            .unwrap();
        base_map
            .insert(
                *kl_b.key.as_bytes(),
                serialize(&make_acct(acct_b, 2)).unwrap(),
            )
            .unwrap();

        let header = LedgerHeader::default();
        let mut view =
            OpenView::new_open(&header, &base_map, Rules::default(), FeeSettings::default());

        // Reading base entry via read_uncached must not populate read_cache.
        let got_a = view.read_uncached(&kl_a).unwrap().expect("acct_a present");
        assert_eq!(got_a.get_u32(&sf::SEQUENCE), Some(1));
        assert!(view.read_uncached(&kl_c).unwrap().is_none());
        assert_eq!(view.read_cache.lock().unwrap().len(), 0);

        // Overlay insert, modify, and erase must be reflected immediately.
        view.raw_insert(kl_c.key, &make_acct(acct_c, 9)).unwrap();
        view.raw_replace(kl_a.key, &make_acct(acct_a, 42)).unwrap();
        view.raw_erase(&kl_b.key).unwrap();

        assert_eq!(
            view.read_uncached(&kl_a)
                .unwrap()
                .unwrap()
                .get_u32(&sf::SEQUENCE),
            Some(42)
        );
        assert!(view.read_uncached(&kl_b).unwrap().is_none());
        assert_eq!(
            view.read_uncached(&kl_c)
                .unwrap()
                .unwrap()
                .get_u32(&sf::SEQUENCE),
            Some(9)
        );
        assert_eq!(view.read_cache.lock().unwrap().len(), 0);

        // Type mismatch must be treated as absent (matching rippled ReadView::read).
        let wrong_type = Keylet::new(kl_a.key, LedgerEntryType::Offer);
        assert!(view.read_uncached(&wrong_type).unwrap().is_none());
        assert!(view.read(&wrong_type).unwrap().is_none());
        assert!(!view.exists(&wrong_type).unwrap());
        assert!(view.exists(&Keylet::child(kl_a.key)).unwrap());
    }
}
