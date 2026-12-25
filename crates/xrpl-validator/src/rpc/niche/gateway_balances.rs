//! `gateway_balances` RPC handler, parallel Bonneville scanner, and incremental delta cache.

use super::*;

pub(super) const LSF_LOW_FREEZE: u32 = 0x0040_0000;
pub(super) const LSF_HIGH_FREEZE: u32 = 0x0080_0000;

#[derive(Default)]
pub(super) struct GatewayBalancesAcc {
    obligations: BTreeMap<Currency, STAmount>,
    balances: BTreeMap<String, Vec<Value>>,
    assets: BTreeMap<String, Vec<Value>>,
    frozen_balances: BTreeMap<String, Vec<Value>>,
    locked: BTreeMap<Currency, STAmount>,
}

#[cfg(test)]
pub(super) struct GatewayLineContribution {
    pub(super) peer: AccountId,
    pub(super) currency: String,
    pub(super) acct_bal_val: f64,
    pub(super) frozen: bool,
}

#[derive(Clone, Copy, Debug)]
struct ExactGatewayLineContribution {
    peer: AccountId,
    currency: Currency,
    acct_bal: STAmount,
    frozen: bool,
}

#[cfg(test)]
impl ExactGatewayLineContribution {
    fn to_compat(self) -> GatewayLineContribution {
        GatewayLineContribution {
            peer: self.peer,
            currency: self.currency.to_string(),
            acct_bal_val: amount_to_f64(&self.acct_bal),
            frozen: self.frozen,
        }
    }
}

#[cfg(test)]
impl GatewayLineContribution {
    fn to_exact(&self) -> Option<ExactGatewayLineContribution> {
        let currency = self.currency.parse::<Currency>().ok()?;
        let val_str = format!("{}", self.acct_bal_val);
        let acct_bal = STAmount::parse_iou_str(&val_str, currency, AccountId::ZERO).ok()?;
        Some(ExactGatewayLineContribution {
            peer: self.peer,
            currency,
            acct_bal,
            frozen: self.frozen,
        })
    }
}

#[derive(Clone, Copy, Debug)]
enum CachedGatewayItem {
    Line(ExactGatewayLineContribution),
    Locked {
        currency: Currency,
        amount: STAmount,
    },
}

fn add_clamped_amount(map: &mut BTreeMap<Currency, STAmount>, currency: Currency, delta: STAmount) {
    use std::collections::btree_map::Entry;
    match map.entry(currency) {
        Entry::Vacant(v) => {
            v.insert(delta);
        }
        Entry::Occupied(mut o) => {
            let cur = *o.get();
            match cur.add(&delta) {
                Ok(sum) => *o.get_mut() = sum,
                Err(_) => match cur.issue() {
                    Issue::Xrp => {
                        if let Ok(clamped) = STAmount::xrp(xrpl_codec::K_MP_TOKEN - 1) {
                            *o.get_mut() = clamped;
                        }
                    }
                    Issue::Iou { issuer, .. } => {
                        if let Ok(clamped) = STAmount::iou_from_u64(
                            xrpl_codec::MAX_IOU_MANTISSA,
                            i32::from(xrpl_codec::MAX_IOU_EXP),
                            false,
                            currency,
                            issuer,
                        ) {
                            *o.get_mut() = clamped;
                        }
                    }
                    Issue::Mpt { .. } => {}
                },
            }
        }
    }
}

fn extract_exact_gateway_line_contribution(
    sle: &STObject,
    account: AccountId,
) -> Option<ExactGatewayLineContribution> {
    if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::RippleState as u16) {
        return None;
    }
    let (low_lim, high_lim, bal) = (
        sle.get_amount(&sf::LOW_LIMIT)?,
        sle.get_amount(&sf::HIGH_LIMIT)?,
        sle.get_amount(&sf::BALANCE)?,
    );
    let (
        Issue::Iou {
            issuer: low_acct, ..
        },
        Issue::Iou {
            issuer: high_acct, ..
        },
        Some(cur),
    ) = (low_lim.issue(), high_lim.issue(), bal.currency())
    else {
        return None;
    };
    let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let (peer, acct_bal, frozen) = if low_acct == account {
        (high_acct, bal, (flags & LSF_LOW_FREEZE) != 0)
    } else if high_acct == account {
        (low_acct, bal.neg(), (flags & LSF_HIGH_FREEZE) != 0)
    } else {
        return None;
    };
    if acct_bal.is_zero() {
        return None;
    }
    Some(ExactGatewayLineContribution {
        peer,
        currency: cur,
        acct_bal,
        frozen,
    })
}

#[cfg(test)]
pub(super) fn extract_gateway_line_contribution(
    sle: &STObject,
    account: AccountId,
) -> Option<GatewayLineContribution> {
    extract_exact_gateway_line_contribution(sle, account)
        .map(ExactGatewayLineContribution::to_compat)
}

fn apply_exact_gateway_contribution(
    c: ExactGatewayLineContribution,
    hotwallets: &HashSet<AccountId>,
    acc: &mut GatewayBalancesAcc,
) {
    if hotwallets.contains(&c.peer) {
        acc.balances
            .entry(c.peer.to_base58())
            .or_default()
            .push(json!({
                "currency": c.currency.to_string(),
                "value": c.acct_bal.neg().value_text(),
            }));
    } else if !c.acct_bal.is_negative() && !c.acct_bal.is_zero() {
        acc.assets
            .entry(c.peer.to_base58())
            .or_default()
            .push(json!({
                "currency": c.currency.to_string(),
                "value": c.acct_bal.value_text(),
            }));
    } else if c.frozen {
        acc.frozen_balances
            .entry(c.peer.to_base58())
            .or_default()
            .push(json!({
                "currency": c.currency.to_string(),
                "value": c.acct_bal.neg().value_text(),
            }));
    } else if c.acct_bal.is_negative() {
        add_clamped_amount(&mut acc.obligations, c.currency, c.acct_bal.neg());
    }
}

fn apply_gateway_item(
    item: CachedGatewayItem,
    hotwallets: &HashSet<AccountId>,
    acc: &mut GatewayBalancesAcc,
) {
    match item {
        CachedGatewayItem::Line(c) => apply_exact_gateway_contribution(c, hotwallets, acc),
        CachedGatewayItem::Locked { currency, amount } => {
            add_clamped_amount(&mut acc.locked, currency, amount);
        }
    }
}

#[cfg(test)]
pub(super) fn apply_gateway_contribution(
    c: GatewayLineContribution,
    hotwallets: &HashSet<AccountId>,
    acc: &mut GatewayBalancesAcc,
) {
    if let Some(exact) = c.to_exact() {
        apply_exact_gateway_contribution(exact, hotwallets, acc);
    }
}

fn parse_hotwallets(params: &Value) -> Result<HashSet<AccountId>, RpcError> {
    let mut hotwallets: HashSet<AccountId> = HashSet::new();
    if let Some(hw) = params.get("hotwallet") {
        if hw.is_null() {
            return Ok(hotwallets);
        }
        if let Some(s) = hw.as_str() {
            let a = AccountId::from_base58(s)
                .map_err(|_| RpcError::invalid_params("Malformed 'hotwallet' account."))?;
            hotwallets.insert(a);
        } else if let Some(arr) = hw.as_array() {
            if arr.len() > MAX_CACHED_HOTWALLETS {
                return Err(RpcError::invalid_params(format!(
                    "Field 'hotwallet' exceeds maximum of {MAX_CACHED_HOTWALLETS} entries."
                )));
            }
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| RpcError::invalid_params("Malformed 'hotwallet' entry."))?;
                let a = AccountId::from_base58(s)
                    .map_err(|_| RpcError::invalid_params("Malformed 'hotwallet' account."))?;
                hotwallets.insert(a);
            }
        } else {
            return Err(RpcError::invalid_params(
                "Field 'hotwallet' must be an account string or array of strings.",
            ));
        }
    }
    Ok(hotwallets)
}

fn extract_gateway_escrow_locked(sle: &STObject) -> Option<(Currency, STAmount)> {
    if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::Escrow as u16) {
        return None;
    }
    let amt = sle.get_amount(&sf::AMOUNT)?;
    let currency = match amt.issue() {
        Issue::Xrp => Currency::XRP,
        Issue::Iou { currency, .. } => currency,
        Issue::Mpt { .. } => return None,
    };
    if amt.is_zero() || amt.is_negative() {
        return None;
    }
    Some((currency, amt))
}

fn extract_gateway_snapshot_item(sle: &STObject, account: AccountId) -> Option<CachedGatewayItem> {
    if let Some((currency, amount)) = extract_gateway_escrow_locked(sle) {
        return Some(CachedGatewayItem::Locked { currency, amount });
    }
    extract_exact_gateway_line_contribution(sle, account).map(CachedGatewayItem::Line)
}

fn accumulate_gateway_ripple_state(
    sle: &STObject,
    account: AccountId,
    hotwallets: &HashSet<AccountId>,
    acc: &mut GatewayBalancesAcc,
) {
    if let Some(item) = extract_gateway_snapshot_item(sle, account) {
        apply_gateway_item(item, hotwallets, acc);
    }
}

pub(super) fn finish_gateway_balances(account: AccountId, acc: GatewayBalancesAcc) -> Value {
    let mut res = serde_json::Map::new();
    res.insert("account".to_owned(), Value::String(account.to_base58()));
    if !acc.obligations.is_empty() {
        let mut obs = serde_json::Map::new();
        for (k, v) in acc.obligations {
            obs.insert(k.to_string(), Value::String(v.value_text()));
        }
        res.insert("obligations".to_owned(), Value::Object(obs));
    }
    if !acc.balances.is_empty() {
        res.insert("balances".to_owned(), json!(acc.balances));
    }
    if !acc.assets.is_empty() {
        res.insert("assets".to_owned(), json!(acc.assets));
    }
    if !acc.frozen_balances.is_empty() {
        res.insert("frozen_balances".to_owned(), json!(acc.frozen_balances));
    }
    if !acc.locked.is_empty() {
        let mut lck = serde_json::Map::new();
        for (k, v) in acc.locked {
            lck.insert(k.to_string(), Value::String(v.value_text()));
        }
        res.insert("locked".to_owned(), Value::Object(lck));
    }
    Value::Object(res)
}

pub(crate) fn gateway_scan_pool() -> Result<&'static rayon::ThreadPool, RpcError> {
    static POOL: OnceLock<Result<rayon::ThreadPool, String>> = OnceLock::new();
    match POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(48)
            .thread_name(|i| format!("gw-bal-{i}"))
            .build()
            .map_err(|e| format!("failed to initialize gateway_balances thread pool: {e}"))
    }) {
        Ok(pool) => Ok(pool),
        Err(msg) => Err(RpcError::internal(msg.clone())),
    }
}

const MAX_CONCURRENT_GATEWAY_SCANS: usize = 8;
pub(super) const MAX_OPEN_VIEW_AGGREGATE_SCAN_ENTRIES: usize = 50_000;
const MAX_AGGREGATE_DIR_PAGES: usize = 262_144;
const GATEWAY_BALANCES_CACHE_CAP: usize = 16;
const ACCOUNT_CURRENCIES_CACHE_CAP: usize = 128;
const MAX_CACHED_CURRENCIES_BYTES: usize = 32_768;
const MAX_CACHED_HOTWALLETS: usize = 64;
const MAX_CACHED_GATEWAY_JSON_BYTES: usize = 262_144;
const MAX_GATEWAY_DELTA_RING: usize = 256;
const MAX_CHANGES_PER_DELTA: usize = 16_384;
const MAX_DELTA_RING_TOTAL_CHANGES: usize = 131_072;
const MAX_INCREMENTAL_GATEWAYS: usize = 8;
const MAX_INCREMENTAL_TOTAL_LINES: usize = 400_000;

type GatewayCacheKey = ([u8; 32], AccountId, Vec<AccountId>);
type GatewayCache = RwLock<VecDeque<(GatewayCacheKey, Arc<Value>)>>;
type AccountCurrenciesCacheKey = ([u8; 32], AccountId);
type AccountCurrenciesCache = RwLock<VecDeque<(AccountCurrenciesCacheKey, Arc<Value>)>>;
type DeltaChangeList = Arc<Vec<(Hash256, Option<ParsedDeltaEntry>)>>;

fn account_currencies_cache() -> &'static AccountCurrenciesCache {
    static CACHE: OnceLock<AccountCurrenciesCache> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(VecDeque::with_capacity(ACCOUNT_CURRENCIES_CACHE_CAP)))
}

#[derive(Clone, Copy, Debug)]
struct ParsedRippleLine {
    low_issuer: AccountId,
    high_issuer: AccountId,
    low_limit: STAmount,
    high_limit: STAmount,
    currency: Currency,
    balance: STAmount,
    flags: u32,
}

impl ParsedRippleLine {
    fn exact_contribution_for(&self, account: AccountId) -> Option<ExactGatewayLineContribution> {
        let (peer, acct_bal, frozen) = if self.low_issuer == account {
            (
                self.high_issuer,
                self.balance,
                (self.flags & LSF_LOW_FREEZE) != 0,
            )
        } else if self.high_issuer == account {
            (
                self.low_issuer,
                self.balance.neg(),
                (self.flags & LSF_HIGH_FREEZE) != 0,
            )
        } else {
            return None;
        };
        if acct_bal.is_zero() {
            return None;
        }
        Some(ExactGatewayLineContribution {
            peer,
            currency: self.currency,
            acct_bal,
            frozen,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct ParsedEscrowLock {
    account: AccountId,
    destination: AccountId,
    issuer: Option<AccountId>,
    currency: Currency,
    amount: STAmount,
}

#[derive(Clone, Copy, Debug)]
enum ParsedDeltaEntry {
    RippleLine(ParsedRippleLine),
    EscrowLock(ParsedEscrowLock),
}

struct GatewayLedgerDelta {
    parent_hash: [u8; 32],
    ledger_hash: [u8; 32],
    /// `Some(entry)` for created/modified RippleState or IOU Escrow entries; `None` for deleted state keys.
    changes: DeltaChangeList,
}

#[cfg(test)]
pub(super) struct IncrementalGatewayEntry {
    pub(super) account: AccountId,
    pub(super) ledger_hash: [u8; 32],
    pub(super) lines: BTreeMap<Hash256, GatewayLineContribution>,
}

struct CachedGatewayState {
    account: AccountId,
    ledger_seq: u32,
    ledger_hash: [u8; 32],
    /// Maps SLE key -> `owner_dir_rank`. Keeping the rank when a trustline's balance hits
    /// zero preserves its original `owner_dir` position if it becomes nonzero again.
    key_ranks: std::collections::HashMap<Hash256, u64>,
    /// Active (non-zero) items ordered by `owner_dir_rank` so folds iterate directly
    /// in exact `dir_for_each` order without per-request cloning or sorting.
    ranked_items: BTreeMap<u64, CachedGatewayItem>,
    next_rank: u64,
}

pub(super) struct IncrementalGatewayCache {
    entries: VecDeque<CachedGatewayState>,
    total_lines: usize,
}

impl IncrementalGatewayCache {
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_INCREMENTAL_GATEWAYS),
            total_lines: 0,
        }
    }

    #[cfg(test)]
    pub(super) fn upsert(&mut self, entry: IncrementalGatewayEntry) {
        let mut next_rank = 0u64;
        let mut key_ranks = std::collections::HashMap::with_capacity(entry.lines.len());
        let mut ranked_items = BTreeMap::new();
        for (k, c) in entry.lines {
            if let Some(ex) = c.to_exact() {
                let r = next_rank;
                next_rank += 1;
                key_ranks.insert(k, r);
                ranked_items.insert(r, CachedGatewayItem::Line(ex));
            }
        }
        self.upsert_exact(
            entry.account,
            0,
            entry.ledger_hash,
            key_ranks,
            ranked_items,
            next_rank,
        );
    }

    fn upsert_exact(
        &mut self,
        account: AccountId,
        ledger_seq: u32,
        ledger_hash: [u8; 32],
        key_ranks: std::collections::HashMap<Hash256, u64>,
        ranked_items: BTreeMap<u64, CachedGatewayItem>,
        next_rank: u64,
    ) {
        let item_count = key_ranks.len();
        if item_count > MAX_INCREMENTAL_TOTAL_LINES {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|e| e.account == account) {
            if ledger_seq < self.entries[pos].ledger_seq {
                return;
            }
            if let Some(old) = self.entries.remove(pos) {
                self.total_lines = self.total_lines.saturating_sub(old.key_ranks.len());
            }
        }
        while self.entries.len() >= MAX_INCREMENTAL_GATEWAYS
            || self.total_lines.saturating_add(item_count) > MAX_INCREMENTAL_TOTAL_LINES
        {
            let Some(evicted) = self.entries.pop_front() else {
                break;
            };
            self.total_lines = self.total_lines.saturating_sub(evicted.key_ranks.len());
        }
        self.total_lines += item_count;
        self.entries.push_back(CachedGatewayState {
            account,
            ledger_seq,
            ledger_hash,
            key_ranks,
            ranked_items,
            next_rank,
        });
    }
}

fn gateway_delta_ring() -> &'static RwLock<VecDeque<GatewayLedgerDelta>> {
    static RING: OnceLock<RwLock<VecDeque<GatewayLedgerDelta>>> = OnceLock::new();
    RING.get_or_init(|| RwLock::new(VecDeque::with_capacity(MAX_GATEWAY_DELTA_RING)))
}

pub(super) fn gateway_incremental_cache() -> &'static RwLock<IncrementalGatewayCache> {
    static INC: OnceLock<RwLock<IncrementalGatewayCache>> = OnceLock::new();
    INC.get_or_init(|| RwLock::new(IncrementalGatewayCache::new()))
}

fn gateway_balances_cache() -> &'static GatewayCache {
    static CACHE: OnceLock<GatewayCache> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(VecDeque::with_capacity(GATEWAY_BALANCES_CACHE_CAP)))
}

/// Zero-allocation canonical binary fast-scanner for `DirectoryNode` entries.
///
/// Extracts `(index_next, indexes_raw_bytes)` without allocating an `STObject`.
/// Returns `None` to signal the caller to fall back to full `xrpl_codec::deserialize`.
pub(crate) fn fast_parse_directory_node(raw: &[u8]) -> Option<(Option<u64>, &[u8])> {
    if raw.len() < 3 || raw[0] != 0x11 {
        return None;
    }
    if u16::from_be_bytes([raw[1], raw[2]]) != LedgerEntryType::DirectoryNode as u16 {
        return None;
    }
    let mut rest = &raw[3..];
    let mut prev_key: (u16, u16) = (1, 1); // LedgerEntryType (type=1, field=1)
    let mut index_next: Option<u64> = None;
    let mut indexes_raw: &[u8] = &[];

    while !rest.is_empty() {
        let (type_code, field_code) = xrpl_codec::decode_header(&mut rest).ok()?;
        let cur_key = (type_code, field_code);
        if cur_key <= prev_key {
            return None;
        }
        prev_key = cur_key;
        match type_code {
            1 => {
                if rest.len() < 2 {
                    return None;
                }
                rest = &rest[2..];
            }
            2 => {
                if rest.len() < 4 {
                    return None;
                }
                rest = &rest[4..];
            }
            3 => {
                if rest.len() < 8 {
                    return None;
                }
                if field_code == sf::INDEX_NEXT.field_code {
                    let v = u64::from_be_bytes([
                        rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
                    ]);
                    index_next = Some(v);
                }
                rest = &rest[8..];
            }
            4 => {
                if rest.len() < 16 {
                    return None;
                }
                rest = &rest[16..];
            }
            5 => {
                if rest.len() < 32 {
                    return None;
                }
                rest = &rest[32..];
            }
            7 | 8 => {
                let _vl = read_vl(&mut rest).ok()?;
            }
            16 => {
                if rest.is_empty() {
                    return None;
                }
                rest = &rest[1..];
            }
            17 => {
                if rest.len() < 20 {
                    return None;
                }
                rest = &rest[20..];
            }
            19 => {
                let vl = read_vl(&mut rest).ok()?;
                if field_code == sf::INDEXES.field_code {
                    if vl.len() % 32 != 0 {
                        return None;
                    }
                    indexes_raw = vl;
                }
            }
            _ => return None,
        }
    }
    Some((index_next, indexes_raw))
}

/// Strictly decodes a `RippleState` or IOU `Escrow` SLE via full `xrpl_codec::deserialize` for
/// delta recording, returning `Ok(None)` for unrelated entries and `Err` if a recognized
/// `RippleState` or `Escrow` blob is malformed or missing required fields (fails closed).
fn parse_delta_entry_strict(raw: &[u8]) -> Result<Option<ParsedDeltaEntry>, RpcError> {
    if raw.len() >= 3 && raw[0] == 0x11 {
        let ty = u16::from_be_bytes([raw[1], raw[2]]);
        if ty != LedgerEntryType::RippleState as u16 && ty != LedgerEntryType::Escrow as u16 {
            return Ok(None);
        }
    }
    let sle =
        deserialize(raw).map_err(|e| RpcError::internal(format!("state decode failed: {e}")))?;
    match sle.get_u16(&sf::LEDGER_ENTRY_TYPE) {
        Some(ty) if ty == LedgerEntryType::RippleState as u16 => {
            let (Some(low_lim), Some(high_lim), Some(bal)) = (
                sle.get_amount(&sf::LOW_LIMIT),
                sle.get_amount(&sf::HIGH_LIMIT),
                sle.get_amount(&sf::BALANCE),
            ) else {
                return Err(RpcError::internal(
                    "RippleState missing required amount fields",
                ));
            };
            let (
                Issue::Iou {
                    issuer: low_issuer, ..
                },
                Issue::Iou {
                    issuer: high_issuer,
                    ..
                },
                Some(cur),
            ) = (low_lim.issue(), high_lim.issue(), bal.currency())
            else {
                return Err(RpcError::internal("RippleState contains non-IOU amount"));
            };
            Ok(Some(ParsedDeltaEntry::RippleLine(ParsedRippleLine {
                low_issuer,
                high_issuer,
                low_limit: low_lim,
                high_limit: high_lim,
                currency: cur,
                balance: bal,
                flags: sle.get_u32(&sf::FLAGS).unwrap_or(0),
            })))
        }
        Some(ty) if ty == LedgerEntryType::Escrow as u16 => {
            let Some(amt) = sle.get_amount(&sf::AMOUNT) else {
                return Err(RpcError::internal("Escrow missing sfAmount"));
            };
            let (currency, issuer) = match amt.issue() {
                Issue::Xrp => (Currency::XRP, None),
                Issue::Iou { currency, issuer } => (currency, Some(issuer)),
                Issue::Mpt { .. } => return Ok(None),
            };
            if amt.is_zero() || amt.is_negative() {
                return Ok(None);
            }
            let (Some(account), Some(destination)) = (
                sle.get_account(&sf::ACCOUNT),
                sle.get_account(&sf::DESTINATION),
            ) else {
                return Err(RpcError::internal(
                    "Escrow missing sfAccount or sfDestination",
                ));
            };
            Ok(Some(ParsedDeltaEntry::EscrowLock(ParsedEscrowLock {
                account,
                destination,
                issuer,
                currency,
                amount: amt,
            })))
        }
        _ => Ok(None),
    }
}

/// Records a committed ledger's `RippleState`, IOU `Escrow`, & deletion delta into the ring buffer
/// using a non-blocking `try_write()` so consensus is never stalled. Fails closed (skips
/// recording) if the delta exceeds `MAX_CHANGES_PER_DELTA`, any entry fails strict decoding,
/// or the ring lock is contended.
pub(crate) fn record_gateway_ledger_delta(
    parent_hash: [u8; 32],
    ledger_hash: [u8; 32],
    changes: &[([u8; 32], Option<Vec<u8>>)],
) {
    if changes.len() > MAX_CHANGES_PER_DELTA {
        return;
    }
    let mut parsed_changes = Vec::new();
    for (key_bytes, val_opt) in changes {
        let key = Hash256::from_bytes(*key_bytes);
        match val_opt {
            None => parsed_changes.push((key, None)),
            Some(raw) => match parse_delta_entry_strict(raw) {
                Ok(Some(entry)) => parsed_changes.push((key, Some(entry))),
                Ok(None) => {}
                Err(_) => return,
            },
        }
    }
    #[cfg(test)]
    let ring_lock = gateway_delta_ring().write();
    #[cfg(not(test))]
    let ring_lock = gateway_delta_ring().try_write();
    if let Ok(mut ring) = ring_lock {
        if ring
            .iter()
            .any(|d| d.ledger_hash == ledger_hash && d.parent_hash == parent_hash)
        {
            return;
        }
        let mut total_changes: usize = ring.iter().map(|d| d.changes.len()).sum();
        while ring.len() >= MAX_GATEWAY_DELTA_RING
            || (total_changes.saturating_add(parsed_changes.len()) > MAX_DELTA_RING_TOTAL_CHANGES
                && !ring.is_empty())
        {
            if let Some(evicted) = ring.pop_front() {
                total_changes = total_changes.saturating_sub(evicted.changes.len());
            } else {
                break;
            }
        }
        ring.push_back(GatewayLedgerDelta {
            parent_hash,
            ledger_hash,
            changes: Arc::new(parsed_changes),
        });
    }
}

/// Attempts to answer `gateway_balances` for `account` at `target_hash` from the incremental
/// per-issuer cache, advancing it across any contiguous `Arc`-shared deltas in
/// `gateway_delta_ring()` while enforcing the aggregate `MAX_INCREMENTAL_TOTAL_LINES` cap.
pub(super) fn try_incremental_gateway_balances(
    account: AccountId,
    target_hash: [u8; 32],
    hotwallets: &HashSet<AccountId>,
) -> Option<Value> {
    let cached_hash = {
        let guard = gateway_incremental_cache().read().ok()?;
        guard
            .entries
            .iter()
            .find(|e| e.account == account)
            .map(|e| e.ledger_hash)?
    };

    let pending_deltas: Vec<DeltaChangeList> = if cached_hash == target_hash {
        Vec::new()
    } else {
        let ring = gateway_delta_ring().read().ok()?;
        let mut chain_rev: Vec<DeltaChangeList> = Vec::new();
        let mut cur = target_hash;
        let mut found = false;
        for _ in 0..MAX_GATEWAY_DELTA_RING {
            let Some(delta) = ring.iter().rev().find(|d| d.ledger_hash == cur) else {
                break;
            };
            chain_rev.push(Arc::clone(&delta.changes));
            if delta.parent_hash == cached_hash {
                found = true;
                break;
            }
            cur = delta.parent_hash;
        }
        if !found {
            return None;
        }
        chain_rev.reverse();
        chain_rev
    };

    let mut acc = GatewayBalancesAcc::default();
    if pending_deltas.is_empty() {
        let guard = gateway_incremental_cache().read().ok()?;
        let entry = guard.entries.iter().find(|e| e.account == account)?;
        if entry.ledger_hash != target_hash {
            return None;
        }
        for &item in entry.ranked_items.values() {
            apply_gateway_item(item, hotwallets, &mut acc);
        }
    } else {
        let mut guard = gateway_incremental_cache().write().ok()?;
        let pos = guard.entries.iter().position(|e| e.account == account)?;
        if guard.entries[pos].ledger_hash != cached_hash {
            return None;
        }
        let old_len = guard.entries[pos].key_ranks.len();
        let dir_order_invalidated = false;
        let new_len = {
            let entry = &mut guard.entries[pos];
            for delta_changes in &pending_deltas {
                for (key, delta_opt) in delta_changes.iter() {
                    match delta_opt {
                        None => {
                            if let Some(rank) = entry.key_ranks.remove(key) {
                                entry.ranked_items.remove(&rank);
                            }
                        }
                        Some(ParsedDeltaEntry::RippleLine(line)) => {
                            if line.low_issuer == account || line.high_issuer == account {
                                match line.exact_contribution_for(account) {
                                    Some(c) => {
                                        let rank = *entry.key_ranks.entry(*key).or_insert_with(
                                            || {
                                                let r = entry.next_rank;
                                                entry.next_rank = entry.next_rank.saturating_add(1);
                                                r
                                            },
                                        );
                                        entry
                                            .ranked_items
                                            .insert(rank, CachedGatewayItem::Line(c));
                                        if entry.key_ranks.len() > MAX_INCREMENTAL_TOTAL_LINES {
                                            break;
                                        }
                                    }
                                    None => {
                                        // Preserve original owner_dir rank when balance hits zero.
                                        if let Some(&rank) = entry.key_ranks.get(key) {
                                            entry.ranked_items.remove(&rank);
                                        }
                                    }
                                }
                            }
                        }
                        Some(ParsedDeltaEntry::EscrowLock(esc)) => {
                            if esc.issuer == Some(account)
                                || esc.account == account
                                || esc.destination == account
                            {
                                let rank = *entry.key_ranks.entry(*key).or_insert_with(|| {
                                    let r = entry.next_rank;
                                    entry.next_rank = entry.next_rank.saturating_add(1);
                                    r
                                });
                                entry.ranked_items.insert(
                                    rank,
                                    CachedGatewayItem::Locked {
                                        currency: esc.currency,
                                        amount: esc.amount,
                                    },
                                );
                                if entry.key_ranks.len() > MAX_INCREMENTAL_TOTAL_LINES {
                                    break;
                                }
                            }
                        }
                    }
                }
                if dir_order_invalidated || entry.key_ranks.len() > MAX_INCREMENTAL_TOTAL_LINES {
                    break;
                }
            }
            entry.ledger_hash = target_hash;
            entry.ledger_seq = entry
                .ledger_seq
                .saturating_add(pending_deltas.len() as u32);
            entry.key_ranks.len()
        };
        if dir_order_invalidated || new_len > MAX_INCREMENTAL_TOTAL_LINES {
            if let Some(evicted) = guard.entries.remove(pos) {
                guard.total_lines = guard.total_lines.saturating_sub(old_len);
                let _ = evicted;
            }
            return None;
        }
        guard.total_lines = guard.total_lines.saturating_sub(old_len) + new_len;
        if let Some(updated) = guard.entries.remove(pos) {
            guard.entries.push_back(updated);
        }
        while guard.total_lines > MAX_INCREMENTAL_TOTAL_LINES && guard.entries.len() > 1 {
            if let Some(evicted) = guard.entries.pop_front() {
                guard.total_lines = guard.total_lines.saturating_sub(evicted.key_ranks.len());
            } else {
                break;
            }
        }
        let entry = guard.entries.back()?;
        for &item in entry.ranked_items.values() {
            apply_gateway_item(item, hotwallets, &mut acc);
        }
    }

    Some(finish_gateway_balances(account, acc))
}

/// Decodes a canonical 48-byte XRPL IOU amount slice directly into exact `(STAmount, Currency, AccountId)`,
/// enforcing the same canonical mantissa/exponent/zero-encoding invariants as `STAmount::decode`
/// with zero heap allocation or decimal string parsing.
#[inline]
fn decode_iou_amount_48(buf: &[u8]) -> Option<(STAmount, Currency, AccountId)> {
    if buf.len() != 48 {
        return None;
    }
    let bits = u64::from_be_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    // Bit 63 must be 1 for IOU (0 is XRP/MPT).
    if (bits & (1u64 << 63)) == 0 {
        return None;
    }
    let mut cur_bytes = [0u8; 20];
    cur_bytes.copy_from_slice(&buf[8..28]);
    let cur = Currency(cur_bytes);
    if cur == Currency::XRP || cur.is_bad_currency() {
        return None;
    }
    let mut iss_bytes = [0u8; 20];
    iss_bytes.copy_from_slice(&buf[28..48]);
    let iss = AccountId(iss_bytes);

    let is_positive = (bits & (1u64 << 62)) != 0;
    let mantissa = bits & 0x003F_FFFF_FFFF_FFFF;
    let amt = if mantissa == 0 {
        // Canonical zero IOU has exact header 0x8000_0000_0000_0000.
        if bits != 0x8000_0000_0000_0000 {
            return None;
        }
        STAmount::zero_iou(cur, iss).ok()?
    } else {
        if !(1_000_000_000_000_000..10_000_000_000_000_000).contains(&mantissa) {
            return None;
        }
        let exp = (((bits >> 54) & 0xFF) as i32) - 97;
        if !(-96..=80).contains(&exp) {
            return None;
        }
        STAmount::iou_from_u64(mantissa, exp, !is_positive, cur, iss).ok()?
    };
    Some((amt, cur, iss))
}

/// Zero-allocation canonical binary fast-scanner for `RippleState` entries.
///
/// Returns `Some(Some(line))` for a valid `RippleState`, `Some(None)` when the entry is
/// definitely not a `RippleState`, or `None` to fall back to full `xrpl_codec::deserialize`.
fn fast_parse_ripple_line(raw: &[u8]) -> Option<Option<ParsedRippleLine>> {
    // Canonical XRPL SLEs start with LedgerEntryType: UInt16 (type=1, field=1) => 0x11, hi, lo.
    if raw.len() < 3 || raw[0] != 0x11 {
        return None;
    }
    if u16::from_be_bytes([raw[1], raw[2]]) != LedgerEntryType::RippleState as u16 {
        return Some(None);
    }
    let mut pos = 3usize;
    let mut flags: u32 = 0;
    let mut balance: Option<(STAmount, Currency)> = None;
    let mut low_limit: Option<(STAmount, AccountId)> = None;
    let mut high_limit: Option<(STAmount, AccountId)> = None;

    while pos < raw.len() {
        let b0 = raw[pos];
        pos += 1;
        let mut type_code = (b0 >> 4) as u16;
        let mut field_code = (b0 & 0x0F) as u16;
        if type_code == 0 {
            if pos >= raw.len() {
                return None;
            }
            type_code = u16::from(raw[pos]);
            pos += 1;
        }
        if field_code == 0 {
            if pos >= raw.len() {
                return None;
            }
            field_code = u16::from(raw[pos]);
            pos += 1;
        }
        // Canonical order: once we pass STType::Amount (6), we have seen all Amount fields.
        if type_code > 6 {
            break;
        }
        match type_code {
            1 => pos = pos.checked_add(2)?,
            2 => {
                let end = pos.checked_add(4)?;
                if end > raw.len() {
                    return None;
                }
                if field_code == sf::FLAGS.field_code {
                    flags =
                        u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
                }
                pos = end;
            }
            3 => pos = pos.checked_add(8)?,
            4 => pos = pos.checked_add(16)?,
            5 => pos = pos.checked_add(32)?,
            6 => {
                if pos >= raw.len() {
                    return None;
                }
                let first = raw[pos];
                let is_iou = (first & 0x80) != 0;
                if is_iou {
                    let end = pos.checked_add(48)?;
                    if end > raw.len() {
                        return None;
                    }
                    let slice = &raw[pos..end];
                    pos = end;
                    match field_code {
                        c if c == sf::BALANCE.field_code => {
                            let (val, cur, _) = decode_iou_amount_48(slice)?;
                            balance = Some((val, cur));
                        }
                        c if c == sf::LOW_LIMIT.field_code => {
                            let (lim, _, iss) = decode_iou_amount_48(slice)?;
                            low_limit = Some((lim, iss));
                        }
                        c if c == sf::HIGH_LIMIT.field_code => {
                            let (lim, _, iss) = decode_iou_amount_48(slice)?;
                            high_limit = Some((lim, iss));
                        }
                        _ => {}
                    }
                    if balance.is_some() && low_limit.is_some() && high_limit.is_some() {
                        break;
                    }
                } else {
                    // Non-IOU amount (XRP or MPT): fall back to full codec for exact decoding.
                    return None;
                }
            }
            _ => return None,
        }
        if pos > raw.len() {
            return None;
        }
    }

    let (balance, cur) = balance?;
    let (low_limit, low_issuer) = low_limit?;
    let (high_limit, high_issuer) = high_limit?;
    Some(Some(ParsedRippleLine {
        low_issuer,
        high_issuer,
        low_limit,
        high_limit,
        currency: cur,
        balance,
        flags,
    }))
}

/// Fast parallel `account_currencies` against an immutable Bonneville [`StateSnapshot`],
/// using the same 128-page speculative directory prefetch + zero-alloc `RippleState` scanner
/// as `gateway_balances_from_snapshot` (cuts mega-issuer latency from >12s to ~150ms),
/// backed by a per-ledger validated cache and bounded permit queue.
pub(super) fn account_currencies_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    account_currencies_from_snapshot_with_limits(
        header,
        snap,
        validated,
        params,
        MAX_AGGREGATE_SCAN_ENTRIES,
        MAX_AGGREGATE_DIR_PAGES,
    )
}

fn account_currencies_from_snapshot_with_limits(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
    max_scan_entries: usize,
    max_dir_pages: usize,
) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    if snap
        .get(&Keylet::account(&account).key.0)
        .map_err(|e| RpcError::internal(format!("account lookup failed: {e}")))?
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let cache_key: Option<AccountCurrenciesCacheKey> = if validated {
        Some((header.hash, account))
    } else {
        None
    };

    if let Some(ck) = cache_key {
        let hit = account_currencies_cache().read().ok().and_then(|guard| {
            guard
                .iter()
                .find(|(k, _)| *k == ck)
                .map(|(_, v)| Arc::clone(v))
        });
        if let Some(cached) = hit {
            return Ok((*cached).clone());
        }
    }

    let _permit = acquire_gateway_scan_permit()?;

    // Re-check in case a prior permit holder populated the cache while we waited.
    if let Some(ck) = cache_key {
        let hit = account_currencies_cache().read().ok().and_then(|guard| {
            guard
                .iter()
                .find(|(k, _)| *k == ck)
                .map(|(_, v)| Arc::clone(v))
        });
        if let Some(cached) = hit {
            return Ok((*cached).clone());
        }
    }

    let pool = gateway_scan_pool()?;

    const DIR_PREFETCH_BATCH: u64 = 128;
    let root_key = Keylet::owner_dir(&account).key;
    let mut page_idx = 0u64;
    let mut visited = HashSet::new();
    let mut keys: Vec<Hash256> = Vec::new();
    type PrefetchedDirMap = std::collections::HashMap<u64, Result<Option<Arc<[u8]>>, RpcError>>;
    let mut prefetched: PrefetchedDirMap = std::collections::HashMap::new();
    let mut completed = false;
    for _ in 0..max_dir_pages {
        if !visited.insert(page_idx) {
            completed = true;
            break;
        }
        let raw_dir = if let Some(hit) = prefetched.remove(&page_idx) {
            let Some(raw) = hit? else {
                completed = page_idx == 0;
                break;
            };
            raw
        } else {
            prefetched.clear();
            let mut batch: Vec<(u64, Hash256, u64)> =
                Vec::with_capacity(DIR_PREFETCH_BATCH as usize);
            for offset in 0..DIR_PREFETCH_BATCH {
                let Some(p) = page_idx.checked_add(offset) else {
                    break;
                };
                if visited.contains(&p) && p != page_idx {
                    continue;
                }
                let dk = if p == 0 {
                    root_key
                } else {
                    Keylet::page(root_key, p).key
                };
                if let Some(loc) = snap.find_loc(&dk.0) {
                    batch.push((p, dk, loc));
                } else if offset == 0 {
                    break;
                }
            }
            if batch.is_empty() {
                completed = page_idx == 0;
                break;
            }
            batch.sort_unstable_by_key(|&(_, _, loc)| loc);
            type PrefetchedPage = (u64, Result<Option<Arc<[u8]>>, RpcError>);
            let fetched: Vec<PrefetchedPage> = pool.install(|| {
                batch
                    .par_iter()
                    .map(|&(p, dk, loc)| {
                        let res = snap
                            .get_arc_by_loc(&dk.0, loc)
                            .map_err(|e| RpcError::internal(format!("directory read failed: {e}")));
                        (p, res)
                    })
                    .collect()
            });
            for (p, res) in fetched {
                prefetched.insert(p, res);
            }
            let Some(hit) = prefetched.remove(&page_idx) else {
                completed = page_idx == 0;
                break;
            };
            let Some(raw) = hit? else {
                completed = page_idx == 0;
                break;
            };
            raw
        };
        if let Some((next_opt, indexes_raw)) = fast_parse_directory_node(&raw_dir) {
            let total_in_page = indexes_raw.len() / 32;
            if keys.len().saturating_add(total_in_page) > max_scan_entries {
                return Err(RpcError::internal(
                    "account_currencies exceeded maximum owner directory entry limit.",
                ));
            }
            for &chunk in indexes_raw.as_chunks::<32>().0 {
                keys.push(Hash256::from_bytes(chunk));
            }
            match next_opt {
                Some(next) if next != 0 => page_idx = next,
                _ => {
                    completed = true;
                    break;
                }
            }
        } else {
            let dir = deserialize(&raw_dir)
                .map_err(|e| RpcError::internal(format!("directory decode failed: {e}")))?;
            if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
                if keys.len().saturating_add(indexes.len()) > max_scan_entries {
                    return Err(RpcError::internal(
                        "account_currencies exceeded maximum owner directory entry limit.",
                    ));
                }
                keys.extend_from_slice(indexes);
            }
            match dir.get_u64(&sf::INDEX_NEXT) {
                Some(next) if next != 0 => page_idx = next,
                _ => {
                    completed = true;
                    break;
                }
            }
        }
    }
    if !completed {
        return Err(RpcError::internal(
            "account_currencies exceeded maximum owner directory page limit.",
        ));
    }

    let mut located: Vec<(Hash256, u64)> = Vec::with_capacity(keys.len());
    for k in keys {
        if let Some(loc) = snap.find_loc(&k.0) {
            located.push((k, loc));
        }
    }
    located.sort_unstable_by_key(|&(_, loc)| loc);

    let (recv, send) = pool.install(|| {
        located
            .par_iter()
            .try_fold(
                || (BTreeSet::<Currency>::new(), BTreeSet::<Currency>::new()),
                |(mut r, mut s), &(k, loc)| -> Result<_, RpcError> {
                    let Some(raw) = snap
                        .get_arc_by_loc(&k.0, loc)
                        .map_err(|e| RpcError::internal(format!("entry read failed: {e}")))?
                    else {
                        return Ok((r, s));
                    };
                    let parsed = match fast_parse_ripple_line(&raw) {
                        Some(Some(line)) => Some((
                            line.currency,
                            line.balance,
                            line.low_limit,
                            line.high_limit,
                            line.low_issuer,
                            line.high_issuer,
                        )),
                        Some(None) => None,
                        None => {
                            let sle = deserialize(&raw).map_err(|e| {
                                RpcError::internal(format!("entry decode failed: {e}"))
                            })?;
                            if sle.get_u16(&sf::LEDGER_ENTRY_TYPE)
                                == Some(LedgerEntryType::RippleState as u16)
                            {
                                match (
                                    sle.get_amount(&sf::LOW_LIMIT),
                                    sle.get_amount(&sf::HIGH_LIMIT),
                                    sle.get_amount(&sf::BALANCE),
                                ) {
                                    (Some(low_lim), Some(high_lim), Some(bal)) => {
                                        match (low_lim.issue(), high_lim.issue(), bal.currency()) {
                                            (
                                                Issue::Iou {
                                                    issuer: low_acct, ..
                                                },
                                                Issue::Iou {
                                                    issuer: high_acct, ..
                                                },
                                                Some(cur),
                                            ) if cur != Currency::XRP => Some((
                                                cur, bal, low_lim, high_lim, low_acct, high_acct,
                                            )),
                                            _ => None,
                                        }
                                    }
                                    _ => None,
                                }
                            } else {
                                None
                            }
                        }
                    };
                    if let Some((cur, bal, low_lim, high_lim, low_acct, high_acct)) = parsed {
                        let (my_bal, my_lim, peer_lim) = if low_acct == account {
                            (bal, low_lim, high_lim)
                        } else if high_acct == account {
                            (bal.neg(), high_lim, low_lim)
                        } else {
                            return Ok((r, s));
                        };
                        if account::cmp_iou_magnitude(&my_bal, &my_lim) == std::cmp::Ordering::Less
                        {
                            r.insert(cur);
                        }
                        if account::cmp_iou_magnitude(&my_bal.neg(), &peer_lim)
                            == std::cmp::Ordering::Less
                        {
                            s.insert(cur);
                        }
                    }
                    Ok((r, s))
                },
            )
            .try_reduce(
                || (BTreeSet::<Currency>::new(), BTreeSet::<Currency>::new()),
                |(mut r1, mut s1), (r2, s2)| {
                    r1.extend(r2);
                    s1.extend(s2);
                    Ok((r1, s1))
                },
            )
    })?;

    let mut recv_strs: Vec<String> = recv.into_iter().map(|c| c.to_string()).collect();
    recv_strs.sort();
    let mut send_strs: Vec<String> = send.into_iter().map(|c| c.to_string()).collect();
    send_strs.sort();
    let approx_bytes: usize = recv_strs
        .iter()
        .chain(send_strs.iter())
        .map(|s| s.len() + 3)
        .sum::<usize>()
        + 64;
    let mut out = serde_json::Map::new();
    out.insert("receive_currencies".to_owned(), json!(recv_strs));
    out.insert("send_currencies".to_owned(), json!(send_strs));
    let result = Value::Object(out);

    if completed {
        if let Some(ck) = cache_key {
            if approx_bytes <= MAX_CACHED_CURRENCIES_BYTES {
                let arc_res = Arc::new(result.clone());
                if let Ok(mut guard) = account_currencies_cache().write() {
                    if !guard.iter().any(|(k, _)| *k == ck) {
                        if guard.len() >= ACCOUNT_CURRENCIES_CACHE_CAP {
                            guard.pop_front();
                        }
                        guard.push_back((ck, arc_res));
                    }
                }
            }
        }
    }

    Ok(result)
}

#[cfg(test)]
pub(super) fn fast_extract_gateway_line_contribution(
    raw: &[u8],
    account: AccountId,
) -> Option<Option<GatewayLineContribution>> {
    match fast_parse_ripple_line(raw)? {
        Some(line) => Some(
            line.exact_contribution_for(account)
                .map(ExactGatewayLineContribution::to_compat),
        ),
        None => Some(None),
    }
}

/// Fast-path snapshot item extractor for `gateway_balances_from_snapshot`:
/// - `RippleState` -> zero-allocation exact `STAmount` binary scanner.
/// - `Escrow` -> returns `None` to fall back to full `xrpl_codec::deserialize` (rare, exact).
/// - All other ledger entry types -> O(1) 3-byte skip returning `Some(None)`.
fn fast_extract_gateway_snapshot_item(
    raw: &[u8],
    account: AccountId,
) -> Option<Option<CachedGatewayItem>> {
    if raw.len() < 3 || raw[0] != 0x11 {
        return None;
    }
    let ty = u16::from_be_bytes([raw[1], raw[2]]);
    if ty == LedgerEntryType::RippleState as u16 {
        return fast_parse_ripple_line(raw).map(|opt| {
            opt.and_then(|line| line.exact_contribution_for(account))
                .map(CachedGatewayItem::Line)
        });
    }
    if ty == LedgerEntryType::Escrow as u16 {
        return None;
    }
    Some(None)
}

struct GatewayScanGate {
    in_flight: std::sync::atomic::AtomicUsize,
}

impl GatewayScanGate {
    const fn new() -> Self {
        Self {
            in_flight: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[allow(deprecated)] // MSRV 1.89: AtomicUsize::try_update requires Rust 1.95
    fn try_acquire(&'static self, max_concurrent: usize) -> Result<GatewayScanPermit, RpcError> {
        self.in_flight
            .fetch_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |cur| (cur < max_concurrent).then_some(cur + 1),
            )
            .map(|_| GatewayScanPermit(Some(self)))
            .map_err(|_| {
                RpcError::too_busy("gateway scan concurrency limit reached; retry shortly.")
            })
    }
}

pub(crate) struct GatewayScanPermit(Option<&'static GatewayScanGate>);

impl Drop for GatewayScanPermit {
    fn drop(&mut self) {
        if let Some(gate) = self.0 {
            gate.in_flight
                .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

thread_local! {
    static GATEWAY_PERMIT_HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn gateway_scan_gate() -> &'static GatewayScanGate {
    static GATE: GatewayScanGate = GatewayScanGate::new();
    &GATE
}

/// Non-blocking try-acquire for heavy aggregate/directory scans (`gateway_balances`,
/// `account_currencies`, `noripple_check`). Immediately returns `RpcError::too_busy`
/// when `MAX_CONCURRENT_GATEWAY_SCANS` are already in flight.
pub(crate) fn try_acquire_gateway_scan_permit() -> Result<GatewayScanPermit, RpcError> {
    gateway_scan_gate().try_acquire(MAX_CONCURRENT_GATEWAY_SCANS)
}

/// Runs `f` on the current thread while holding an optional pre-acquired
/// [`GatewayScanPermit`], preventing nested `acquire_gateway_scan_permit()` calls on
/// the same thread from double-acquiring a permit.
pub(crate) fn with_optional_gateway_scan_permit<R>(
    permit: Option<GatewayScanPermit>,
    f: impl FnOnce() -> R,
) -> R {
    let Some(_permit) = permit else {
        return f();
    };
    struct ResetHeld(bool);
    impl Drop for ResetHeld {
        fn drop(&mut self) {
            GATEWAY_PERMIT_HELD.with(|c| c.set(self.0));
        }
    }
    let prev = GATEWAY_PERMIT_HELD.with(|c| {
        let old = c.get();
        c.set(true);
        old
    });
    let _reset = ResetHeld(prev);
    f()
}

pub(super) fn acquire_gateway_scan_permit() -> Result<GatewayScanPermit, RpcError> {
    if GATEWAY_PERMIT_HELD.with(std::cell::Cell::get) {
        return Ok(GatewayScanPermit(None));
    }
    try_acquire_gateway_scan_permit()
}

/// Iterates an owner directory on an [`OpenView`] using [`OpenView::read_uncached`] so
/// large open-ledger scans never pollute or OOM `OpenView::read_cache`.
pub(super) fn dir_for_each_uncached<F>(
    view: &OpenView,
    root: &Keylet,
    mut f: F,
) -> Result<(), xrpl_tx_engine::TxEngineError>
where
    F: FnMut(&Hash256, &STObject) -> Result<bool, xrpl_tx_engine::TxEngineError>,
{
    let mut visited = HashSet::new();
    let mut page = 0u64;
    while visited.insert(page) {
        let page_keylet = Keylet::page(root.key, page);
        let Some(node) = view.read_uncached(&page_keylet)? else {
            break;
        };
        if let Some(indexes) = node.get_vector256(&sf::INDEXES) {
            for item_key in indexes {
                if let Some(sle) = view.read_uncached(&Keylet::child(*item_key))? {
                    if !f(item_key, &sle)? {
                        return Ok(());
                    }
                }
            }
        }
        let next_page = node.get_u64(&sf::INDEX_NEXT).unwrap_or(0);
        if next_page == 0 {
            break;
        }
        page = next_page;
    }
    Ok(())
}

/// High-throughput parallel `gateway_balances` directly over a lock-free Bonneville
/// [`StateSnapshot`]:
/// 1. Serves repeat validated-ledger queries in <1 ms from a 16-entry per-ledger cache.
/// 2. Sorts all owner-directory keys by physical Bonneville `Loc` (file offset) before
///    issuing parallel QD=32 `pread`s across an isolated thread pool.
/// 3. Extracts `RippleState` balances with a zero-allocation binary fast-scanner (falling
///    back to full codec on any non-standard layout) and accumulates in exact serial
///    directory order for bit-for-bit parity.
pub(super) fn gateway_balances_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    let hotwallets = parse_hotwallets(params)?;
    let mut sorted_hw: Vec<AccountId> = hotwallets.iter().copied().collect();
    sorted_hw.sort_unstable();
    let cache_key: Option<GatewayCacheKey> =
        if validated && sorted_hw.len() <= MAX_CACHED_HOTWALLETS {
            Some((header.hash, account, sorted_hw))
        } else {
            None
        };

    if snap
        .get(&Keylet::account(&account).key.0)
        .map_err(|e| RpcError::internal(format!("account lookup failed: {e}")))?
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }

    if let Some(ref ck) = cache_key {
        let hit = gateway_balances_cache().read().ok().and_then(|guard| {
            guard
                .iter()
                .find(|(k, _)| k == ck)
                .map(|(_, v)| Arc::clone(v))
        });
        if let Some(cached) = hit {
            return Ok((*cached).clone());
        }
    }

    let _permit = acquire_gateway_scan_permit()?;
    // Re-check in case a prior permit holder populated the cache while we waited.
    if let Some(ref ck) = cache_key {
        let hit = gateway_balances_cache().read().ok().and_then(|guard| {
            guard
                .iter()
                .find(|(k, _)| k == ck)
                .map(|(_, v)| Arc::clone(v))
        });
        if let Some(cached) = hit {
            return Ok((*cached).clone());
        }
    }

    if validated {
        if let Some(result) = try_incremental_gateway_balances(account, header.hash, &hotwallets) {
            if let Some(ck) = cache_key {
                let approx_bytes = serde_json::to_vec(&result).map_or(usize::MAX, |v| v.len());
                if approx_bytes <= MAX_CACHED_GATEWAY_JSON_BYTES {
                    let arc_res = Arc::new(result.clone());
                    if let Ok(mut guard) = gateway_balances_cache().write() {
                        if !guard.iter().any(|(k, _)| k == &ck) {
                            if guard.len() >= GATEWAY_BALANCES_CACHE_CAP {
                                guard.pop_front();
                            }
                            guard.push_back((ck, arc_res));
                        }
                    }
                }
            }
            return Ok(result);
        }
    }
    let pool = gateway_scan_pool()?;

    // Phase 1: Collect item keys across owner-directory pages using speculative 128-page
    // parallel Loc-sorted batch prefetching + zero-alloc DirectoryNode fast-scanner.
    // Strictly follows `INDEX_NEXT` so sparse/fragmented directories remain 100% exact.
    const DIR_PREFETCH_BATCH: u64 = 128;
    let root_key = Keylet::owner_dir(&account).key;
    let mut page_idx = 0u64;
    let mut visited = HashSet::new();
    let mut keys: Vec<Hash256> = Vec::new();
    type PrefetchedDirMap = std::collections::HashMap<u64, Result<Option<Arc<[u8]>>, RpcError>>;
    let mut prefetched: PrefetchedDirMap = std::collections::HashMap::new();
    let mut completed = false;
    for _ in 0..MAX_AGGREGATE_DIR_PAGES {
        if !visited.insert(page_idx) {
            completed = true;
            break;
        }
        let raw_dir = if let Some(hit) = prefetched.remove(&page_idx) {
            let Some(raw) = hit? else {
                completed = true;
                break;
            };
            raw
        } else {
            prefetched.clear();
            let mut batch: Vec<(u64, Hash256, u64)> =
                Vec::with_capacity(DIR_PREFETCH_BATCH as usize);
            for offset in 0..DIR_PREFETCH_BATCH {
                let Some(p) = page_idx.checked_add(offset) else {
                    break;
                };
                if visited.contains(&p) && p != page_idx {
                    continue;
                }
                let dk = if p == 0 {
                    root_key
                } else {
                    Keylet::page(root_key, p).key
                };
                if let Some(loc) = snap.find_loc(&dk.0) {
                    batch.push((p, dk, loc));
                } else if offset == 0 {
                    break;
                }
            }
            if batch.is_empty() {
                completed = true;
                break;
            }
            batch.sort_unstable_by_key(|&(_, _, loc)| loc);
            type PrefetchedPage = (u64, Result<Option<Arc<[u8]>>, RpcError>);
            let fetched: Vec<PrefetchedPage> = pool.install(|| {
                batch
                    .par_iter()
                    .map(|&(p, dk, loc)| {
                        let res = snap
                            .get_arc_by_loc(&dk.0, loc)
                            .map_err(|e| RpcError::internal(format!("directory read failed: {e}")));
                        (p, res)
                    })
                    .collect()
            });
            for (p, res) in fetched {
                prefetched.insert(p, res);
            }
            let Some(hit) = prefetched.remove(&page_idx) else {
                completed = true;
                break;
            };
            let Some(raw) = hit? else {
                completed = true;
                break;
            };
            raw
        };
        if let Some((next_opt, indexes_raw)) = fast_parse_directory_node(&raw_dir) {
            let count = indexes_raw.len() / 32;
            if keys.len().saturating_add(count) > MAX_AGGREGATE_SCAN_ENTRIES {
                return Err(RpcError::internal(
                    "gateway_balances exceeded maximum owner directory entry limit.",
                ));
            }
            for &chunk in indexes_raw.as_chunks::<32>().0 {
                keys.push(Hash256::from_bytes(chunk));
            }
            match next_opt {
                Some(next) if next != 0 => page_idx = next,
                _ => {
                    completed = true;
                    break;
                }
            }
        } else {
            let dir = deserialize(&raw_dir)
                .map_err(|e| RpcError::internal(format!("directory decode failed: {e}")))?;
            if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
                if keys.len().saturating_add(indexes.len()) > MAX_AGGREGATE_SCAN_ENTRIES {
                    return Err(RpcError::internal(
                        "gateway_balances exceeded maximum owner directory entry limit.",
                    ));
                }
                keys.extend_from_slice(indexes);
            }
            match dir.get_u64(&sf::INDEX_NEXT) {
                Some(next) if next != 0 => page_idx = next,
                _ => {
                    completed = true;
                    break;
                }
            }
        }
    }
    if !completed {
        return Err(RpcError::internal(
            "gateway_balances exceeded maximum owner directory page limit.",
        ));
    }

    // Phase 2: Pure-RAM Loc resolution + sort by physical disk offset (Loc) for
    // coalesced 256 KiB sequential NVMe reads across 48 threads with zero-copy scanning.
    let mut located: Vec<(usize, [u8; 32], u64)> = Vec::with_capacity(keys.len());
    for (orig_idx, key) in keys.into_iter().enumerate() {
        if let Some(loc) = snap.find_loc(&key.0) {
            located.push((orig_idx, key.0, loc));
        }
    }
    located.sort_unstable_by_key(|&(_, _, loc)| loc);

    type IndexedItem = (usize, Hash256, CachedGatewayItem);
    let chunk_results: Result<Vec<Vec<IndexedItem>>, RpcError> = pool.install(|| {
        located
            .par_chunks(256)
            .map(|chunk| {
                let mut local = Vec::new();
                let mut decode_err: Option<RpcError> = None;
                snap.visit_sorted_locs(chunk, |orig_idx, key_bytes, raw| {
                    if decode_err.is_some() {
                        return Ok(());
                    }
                    let item = match fast_extract_gateway_snapshot_item(raw, account) {
                        Some(opt) => opt,
                        None => match deserialize(raw) {
                            Ok(sle) => extract_gateway_snapshot_item(&sle, account),
                            Err(e) => {
                                decode_err =
                                    Some(RpcError::internal(format!("state decode failed: {e}")));
                                return Ok(());
                            }
                        },
                    };
                    if let Some(it) = item {
                        local.push((orig_idx, Hash256::from_bytes(key_bytes), it));
                    }
                    Ok(())
                })
                .map_err(|e| RpcError::internal(format!("state read failed: {e}")))?;
                if let Some(err) = decode_err {
                    return Err(err);
                }
                Ok(local)
            })
            .collect()
    });

    // Sort by original owner-directory traversal index so cold scans and incremental folds
    // accumulate STAmount sums in exact rippled/Clio `dir_for_each` order (zero ULP drift).
    let mut ordered: Vec<(usize, Hash256, CachedGatewayItem)> = Vec::new();
    for mut chunk in chunk_results? {
        ordered.append(&mut chunk);
    }
    ordered.sort_unstable_by_key(|(orig_idx, _, _)| *orig_idx);

    let mut total = GatewayBalancesAcc::default();
    let cache_enabled = validated && ordered.len() <= MAX_INCREMENTAL_TOTAL_LINES;
    let mut cached_key_ranks: Option<std::collections::HashMap<Hash256, u64>> =
        cache_enabled.then(|| std::collections::HashMap::with_capacity(ordered.len()));
    let mut cached_ranked_items: Option<BTreeMap<u64, CachedGatewayItem>> =
        cache_enabled.then(BTreeMap::new);
    let mut next_rank = 0u64;
    for (orig_idx, key, item) in ordered {
        let rank = orig_idx as u64;
        next_rank = next_rank.max(rank.saturating_add(1));
        if let (Some(ref mut kr), Some(ref mut ri)) = (&mut cached_key_ranks, &mut cached_ranked_items)
        {
            kr.insert(key, rank);
            ri.insert(rank, item);
        }
        apply_gateway_item(item, &hotwallets, &mut total);
    }
    if let (Some(key_ranks), Some(ranked_items)) = (cached_key_ranks, cached_ranked_items) {
        if let Ok(mut guard) = gateway_incremental_cache().write() {
            guard.upsert_exact(
                account,
                header.ledger_seq,
                header.hash,
                key_ranks,
                ranked_items,
                next_rank,
            );
        }
    }
    let result = finish_gateway_balances(account, total);

    if let Some(ck) = cache_key {
        let approx_bytes = serde_json::to_vec(&result).map_or(usize::MAX, |v| v.len());
        if approx_bytes <= MAX_CACHED_GATEWAY_JSON_BYTES {
            let arc_res = Arc::new(result.clone());
            if let Ok(mut guard) = gateway_balances_cache().write() {
                if !guard.iter().any(|(k, _)| k == &ck) {
                    if guard.len() >= GATEWAY_BALANCES_CACHE_CAP {
                        guard.pop_front();
                    }
                    guard.push_back((ck, arc_res));
                }
            }
        }
    }
    Ok(result)
}

pub(super) fn gateway_balances(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    gateway_balances_with_limit(view, params, MAX_OPEN_VIEW_AGGREGATE_SCAN_ENTRIES)
}

pub(super) fn gateway_balances_with_limit(
    view: &OpenView,
    params: &Value,
    max_scan_entries: usize,
) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    let hotwallets = parse_hotwallets(params)?;
    let _permit = acquire_gateway_scan_permit()?;
    if view
        .read_uncached(&Keylet::account(&account))
        .ok()
        .flatten()
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let mut acc = GatewayBalancesAcc::default();
    let mut scanned = 0usize;

    dir_for_each_uncached(view, &Keylet::owner_dir(&account), |_key, sle| {
        scanned += 1;
        if scanned > max_scan_entries {
            return Ok(false);
        }
        accumulate_gateway_ripple_state(sle, account, &hotwallets, &mut acc);
        Ok(true)
    })
    .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?;

    if scanned > max_scan_entries {
        return Err(RpcError::internal(
            "gateway_balances exceeded maximum owner directory entry limit.",
        ));
    }

    Ok(finish_gateway_balances(account, acc))
}

#[cfg(test)]
fn amount_to_f64(amt: &STAmount) -> f64 {
    let j = amount_to_json(amt);
    j.get("value")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::serialize;

    fn make_iou_escrow(
        sender: AccountId,
        dest: AccountId,
        currency: Currency,
        issuer: AccountId,
        val: &str,
    ) -> STObject {
        let mut esc = STObject::new();
        esc.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Escrow.as_u16())
            .unwrap();
        esc.set_account(sf::ACCOUNT, sender).unwrap();
        esc.set_account(sf::DESTINATION, dest).unwrap();
        esc.set_amount(
            sf::AMOUNT,
            STAmount::parse_iou_str(val, currency, issuer).unwrap(),
        )
        .unwrap();
        esc
    }

    #[test]
    fn exact_stamount_summation_eliminates_f64_rounding_drift_and_clamps_overflow() {
        let issuer = AccountId::from_bytes([0x71; 20]);
        let holder1 = AccountId::from_bytes([0x72; 20]);
        let holder2 = AccountId::from_bytes([0x73; 20]);
        let rlusd = Currency::from_hex("524C555344000000000000000000000000000000").unwrap();
        let usd = Currency::from_iso("USD").unwrap();

        // 0.1 + 0.2 in f64 is 0.30000000000000004; in exact STAmount it is "0.3".
        // Sum 300 lines of 0.1 RLUSD + 1 line of 123456789.0123456 RLUSD.
        let mut acc = GatewayBalancesAcc::default();
        let hw = HashSet::new();
        for i in 0..300u16 {
            let mut b = [0u8; 20];
            b[0] = (i & 0xFF) as u8;
            b[1] = (i >> 8) as u8;
            b[19] = 1;
            let peer = AccountId::from_bytes(b);
            let bal = STAmount::parse_iou_str("-0.1", rlusd, AccountId::ZERO).unwrap();
            apply_exact_gateway_contribution(
                ExactGatewayLineContribution {
                    peer,
                    currency: rlusd,
                    acct_bal: bal,
                    frozen: false,
                },
                &hw,
                &mut acc,
            );
        }
        let big = STAmount::parse_iou_str("-123456789.0123456", rlusd, AccountId::ZERO).unwrap();
        apply_exact_gateway_contribution(
            ExactGatewayLineContribution {
                peer: holder1,
                currency: rlusd,
                acct_bal: big,
                frozen: false,
            },
            &hw,
            &mut acc,
        );

        // Overflow clamping: MAX_IOU_MANTISSA e80 + MAX_IOU_MANTISSA e80 clamps to 9999999999999999e80.
        let max_neg = STAmount::iou_from_u64(
            xrpl_codec::MAX_IOU_MANTISSA,
            i32::from(xrpl_codec::MAX_IOU_EXP),
            true,
            usd,
            AccountId::ZERO,
        )
        .unwrap();
        for peer in [holder1, holder2] {
            apply_exact_gateway_contribution(
                ExactGatewayLineContribution {
                    peer,
                    currency: usd,
                    acct_bal: max_neg,
                    frozen: false,
                },
                &hw,
                &mut acc,
            );
        }

        let res = finish_gateway_balances(issuer, acc);
        assert_eq!(
            res["obligations"]["524C555344000000000000000000000000000000"],
            "123456819.0123456"
        );
        assert_eq!(res["obligations"]["USD"], "9999999999999999e80");
    }

    #[test]
    fn locked_iou_escrows_in_snapshot_scanner_and_incremental_cache() {
        let issuer = AccountId::from_bytes([0x81; 20]);
        let sender = AccountId::from_bytes([0x82; 20]);
        let dest = AccountId::from_bytes([0x83; 20]);
        let usd = Currency::from_iso("USD").unwrap();

        let esc1 = make_iou_escrow(sender, dest, usd, issuer, "12.345");
        let esc2 = make_iou_escrow(sender, dest, usd, issuer, "0.655");
        let raw1 = serialize(&esc1).unwrap();
        let raw2 = serialize(&esc2).unwrap();

        // Snapshot fast-path returns None for ltESCROW so the cold scanner falls back to full
        // deserialization and extracts CachedGatewayItem::Locked.
        assert!(fast_extract_gateway_snapshot_item(&raw1, issuer).is_none());
        let item1 = extract_gateway_snapshot_item(&esc1, issuer).unwrap();
        let item2 = extract_gateway_snapshot_item(&esc2, issuer).unwrap();
        let mut acc = GatewayBalancesAcc::default();
        let hw = HashSet::new();
        apply_gateway_item(item1, &hw, &mut acc);
        apply_gateway_item(item2, &hw, &mut acc);
        let res = finish_gateway_balances(issuer, acc);
        assert_eq!(res["locked"]["USD"], "13");

        // Incremental cache: seed at h0 with esc1, add esc2 at h1, delete both at h2.
        let h0 = [0x30; 32];
        let h1 = [0x31; 32];
        let h2 = [0x32; 32];
        let k1 = Hash256::from_bytes([0xE1; 32]);
        let k2 = Hash256::from_bytes([0xE2; 32]);
        let mut key_ranks = std::collections::HashMap::new();
        let mut ranked_items = BTreeMap::new();
        key_ranks.insert(k1, 0);
        ranked_items.insert(0, item1);
        gateway_incremental_cache().write().unwrap().upsert_exact(
            issuer,
            0,
            h0,
            key_ranks,
            ranked_items,
            1,
        );

        record_gateway_ledger_delta(h0, h1, &[(*k2.as_bytes(), Some(raw2))]);
        let res_h1 = try_incremental_gateway_balances(issuer, h1, &hw)
            .expect("incremental cache should include new IOU escrow");
        assert_eq!(res_h1["locked"]["USD"], "13");

        record_gateway_ledger_delta(h1, h2, &[(*k1.as_bytes(), None), (*k2.as_bytes(), None)]);
        let res_h2 = try_incremental_gateway_balances(issuer, h2, &hw)
            .expect("incremental cache should remove finished/cancelled escrows");
        assert!(res_h2.get("locked").is_none());
    }

    fn make_xrp_escrow(sender: AccountId, dest: AccountId, drops: u64) -> STObject {
        let mut esc = STObject::new();
        esc.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Escrow.as_u16())
            .unwrap();
        esc.set_account(sf::ACCOUNT, sender).unwrap();
        esc.set_account(sf::DESTINATION, dest).unwrap();
        esc.set_amount(sf::AMOUNT, STAmount::xrp(drops).unwrap())
            .unwrap();
        esc
    }

    #[test]
    fn locked_mixed_xrp_and_iou_escrows_in_snapshot_and_incremental_cache() {
        let gateway = AccountId::from_bytes([0x91; 20]);
        let dest = AccountId::from_bytes([0x92; 20]);
        let usd = Currency::from_iso("USD").unwrap();

        let xrp1 = make_xrp_escrow(gateway, dest, 1_500_000);
        let xrp2 = make_xrp_escrow(gateway, dest, 2_500_000);
        let iou1 = make_iou_escrow(gateway, dest, usd, gateway, "42.5");
        let raw_xrp1 = serialize(&xrp1).unwrap();
        let raw_xrp2 = serialize(&xrp2).unwrap();
        let raw_iou1 = serialize(&iou1).unwrap();

        // Snapshot/OpenView extraction path
        assert!(fast_extract_gateway_snapshot_item(&raw_xrp1, gateway).is_none());
        let item_xrp1 = extract_gateway_snapshot_item(&xrp1, gateway).unwrap();
        let item_xrp2 = extract_gateway_snapshot_item(&xrp2, gateway).unwrap();
        let item_iou1 = extract_gateway_snapshot_item(&iou1, gateway).unwrap();

        let mut acc = GatewayBalancesAcc::default();
        let hw = HashSet::new();
        for item in [item_xrp1, item_xrp2, item_iou1] {
            apply_gateway_item(item, &hw, &mut acc);
        }
        let res = finish_gateway_balances(gateway, acc);
        assert_eq!(res["locked"]["XRP"], "4000000");
        assert_eq!(res["locked"]["USD"], "42.5");

        // Incremental cache path: seed with xrp1, then add xrp2 + iou1 in delta
        let h0 = [0x40; 32];
        let h1 = [0x41; 32];
        let k_xrp1 = Hash256::from_bytes([0xF1; 32]);
        let k_xrp2 = Hash256::from_bytes([0xF2; 32]);
        let k_iou1 = Hash256::from_bytes([0xF3; 32]);
        let mut key_ranks = std::collections::HashMap::new();
        let mut ranked_items = BTreeMap::new();
        key_ranks.insert(k_xrp1, 0);
        ranked_items.insert(0, item_xrp1);
        gateway_incremental_cache().write().unwrap().upsert_exact(
            gateway,
            0,
            h0,
            key_ranks,
            ranked_items,
            1,
        );

        record_gateway_ledger_delta(
            h0,
            h1,
            &[
                (*k_xrp2.as_bytes(), Some(raw_xrp2)),
                (*k_iou1.as_bytes(), Some(raw_iou1)),
            ],
        );
        let res_h1 = try_incremental_gateway_balances(gateway, h1, &hw)
            .expect("incremental cache should include mixed XRP + IOU escrows");
        assert_eq!(res_h1["locked"]["XRP"], "4000000");
        assert_eq!(res_h1["locked"]["USD"], "42.5");
    }

    #[test]
    fn gateway_scan_gate_caps_concurrency_and_rejects_excess_with_too_busy() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static TEST_GATE: GatewayScanGate = GatewayScanGate::new();
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let busy = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..16 {
            let active = Arc::clone(&active);
            let max_seen = Arc::clone(&max_seen);
            let completed = Arc::clone(&completed);
            let busy = Arc::clone(&busy);
            handles.push(std::thread::spawn(move || match TEST_GATE.try_acquire(4) {
                Ok(_permit) => {
                    let cur = active.fetch_add(1, Ordering::AcqRel) + 1;
                    max_seen.fetch_max(cur, Ordering::AcqRel);
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    active.fetch_sub(1, Ordering::AcqRel);
                    completed.fetch_add(1, Ordering::AcqRel);
                }
                Err(err) => {
                    assert_eq!(err.error, "tooBusy");
                    busy.fetch_add(1, Ordering::AcqRel);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(
            completed.load(Ordering::Acquire) + busy.load(Ordering::Acquire),
            16
        );
        assert!(completed.load(Ordering::Acquire) >= 4);
        assert!(max_seen.load(Ordering::Acquire) <= 4);
    }

    #[test]
    fn gateway_scan_gate_rejects_immediately_when_saturated() {
        static TEST_GATE_FULL: GatewayScanGate = GatewayScanGate::new();
        let p1 = TEST_GATE_FULL.try_acquire(1).expect("first permit");
        let err = TEST_GATE_FULL
            .try_acquire(1)
            .err()
            .expect("saturated gate must fail immediately");
        assert_eq!(err.error, "tooBusy");
        assert!(err.message.contains("concurrency limit"));
        drop(p1);
        let _p2 = TEST_GATE_FULL
            .try_acquire(1)
            .expect("permit available after drop");
    }

    #[test]
    fn parse_hotwallets_rejects_arrays_exceeding_max() {
        let make_accounts = |n: usize| -> Vec<Value> {
            (0..n)
                .map(|i| {
                    let mut raw = [0u8; 20];
                    raw[0] = (i & 0xff) as u8;
                    raw[1] = ((i >> 8) & 0xff) as u8;
                    raw[19] = 1;
                    Value::String(AccountId::from_bytes(raw).to_base58())
                })
                .collect()
        };

        let ok_params = json!({ "hotwallet": make_accounts(MAX_CACHED_HOTWALLETS) });
        let parsed = parse_hotwallets(&ok_params).expect("exact cap should succeed");
        assert_eq!(parsed.len(), MAX_CACHED_HOTWALLETS);

        let too_many = json!({ "hotwallet": make_accounts(MAX_CACHED_HOTWALLETS + 1) });
        let err = parse_hotwallets(&too_many).expect_err("exceeding cap must fail");
        assert_eq!(err.error, "invalidParams");
    }

    #[test]
    fn gateway_balances_incremental_cache_respects_scan_gate_and_distinct_hotwallets() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl_gw_inc_gate_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = xrpl_bonneville::FlatStateConfig::new(&dir);
        cfg.sync = xrpl_bonneville::SyncMode::Never;
        let mut flat = xrpl_bonneville::FlatState::create(cfg).unwrap();

        let issuer = AccountId::from_bytes([0x55; 20]);
        let mut acct_sle = STObject::new();
        acct_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_sle.set_account(sf::ACCOUNT, issuer).unwrap();
        acct_sle
            .set_amount(sf::BALANCE, STAmount::xrp(10_000_000).unwrap())
            .unwrap();
        let raw_acct = serialize(&acct_sle).unwrap();

        let acct_key = Keylet::account(&issuer).key.0;
        let mut state_map = xrpl_shamap::SHAMap::new(xrpl_shamap::SHAMapKind::State);
        state_map.insert(acct_key, raw_acct.clone()).unwrap();
        state_map.set_immutable();
        let mut header = LedgerHeader {
            ledger_seq: 10,
            account_hash: state_map.root_hash(),
            ..LedgerHeader::default()
        };
        header.update_hash();
        let h0 = header.hash;

        flat.apply_ledger(10, &header.encode_raw(false), &[(acct_key, Some(raw_acct))])
            .unwrap();
        let snap = flat.snapshot().unwrap();

        // Seed incremental cache with a trustline for `issuer`.
        let usd = Currency::from_iso("USD").unwrap();
        let holder = AccountId::from_bytes([0x56; 20]);
        let line_key = Hash256::from_bytes([0x77; 32]);
        let mut key_ranks = std::collections::HashMap::new();
        let mut ranked_items = BTreeMap::new();
        key_ranks.insert(line_key, 0);
        ranked_items.insert(
            0,
            CachedGatewayItem::Line(ExactGatewayLineContribution {
                currency: usd,
                peer: holder,
                acct_bal: STAmount::iou_from_u64(100, 0, true, usd, AccountId::ZERO).unwrap(),
                frozen: false,
            }),
        );
        gateway_incremental_cache().write().unwrap().upsert_exact(
            issuer,
            header.ledger_seq,
            h0,
            key_ranks,
            ranked_items,
            1,
        );

        // Dispatch > MAX_CONCURRENT_GATEWAY_SCANS concurrent calls with distinct hotwallets
        // so none hit `gateway_balances_cache` and all go through `GatewayScanGate` +
        // `try_incremental_gateway_balances`.
        let issuer_b58 = issuer.to_base58();
        let mut threads = Vec::new();
        for i in 0..(MAX_CONCURRENT_GATEWAY_SCANS + 4) {
            let snap = Arc::clone(&snap);
            let header = header.clone();
            let issuer_b58 = issuer_b58.clone();
            threads.push(std::thread::spawn(move || {
                let mut hw_bytes = [0u8; 20];
                hw_bytes[0] = (i as u8).wrapping_add(1);
                hw_bytes[1] = 0xAA;
                let hw_b58 = AccountId::from_bytes(hw_bytes).to_base58();
                let params = json!({
                    "account": issuer_b58,
                    "hotwallet": [hw_b58]
                });
                gateway_balances_from_snapshot(&header, &snap, true, &params)
            }));
        }
        let mut ok_count = 0usize;
        for t in threads {
            match t.join().unwrap() {
                Ok(val) => {
                    assert_eq!(val["obligations"]["USD"], "100");
                    ok_count += 1;
                }
                Err(err) => assert_eq!(err.error, "tooBusy"),
            }
        }
        assert!(ok_count >= 1);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn gateway_scan_gate_try_acquire_fails_fast_with_too_busy_and_avoids_double_acquire() {
        static TEST_GATE: GatewayScanGate = GatewayScanGate::new();
        let p1 = TEST_GATE.try_acquire(2).expect("permit 1");
        let p2 = TEST_GATE.try_acquire(2).expect("permit 2");
        let t0 = std::time::Instant::now();
        let err = TEST_GATE
            .try_acquire(2)
            .err()
            .expect("saturated gate must fail immediately");
        assert_eq!(err.error, "tooBusy");
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(100),
            "try_acquire must not block"
        );
        // Holding a permit via `with_optional_gateway_scan_permit` lets nested
        // `acquire_gateway_scan_permit` succeed without consuming a second slot.
        with_optional_gateway_scan_permit(Some(p1), || {
            let nested = acquire_gateway_scan_permit().expect("nested acquire must reuse permit");
            assert!(nested.0.is_none());
        });
        // `p1` was dropped when `with_optional_gateway_scan_permit` returned, freeing 1 slot.
        let p3 = TEST_GATE
            .try_acquire(2)
            .expect("slot released after permit drop");
        drop(p2);
        drop(p3);
    }

    #[test]
    fn historical_gateway_balances_does_not_regress_incremental_cache() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl_gw_hist_no_regress_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = xrpl_bonneville::FlatStateConfig::new(&dir);
        cfg.sync = xrpl_bonneville::SyncMode::Never;
        let mut flat = xrpl_bonneville::FlatState::create(cfg).unwrap();

        let issuer = AccountId::from_bytes([0x66; 20]);
        let holder = AccountId::from_bytes([0x67; 20]);
        let usd = Currency::from_iso("USD").unwrap();

        let mut acct_sle = STObject::new();
        acct_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_sle.set_account(sf::ACCOUNT, issuer).unwrap();
        acct_sle
            .set_amount(sf::BALANCE, STAmount::xrp(10_000_000).unwrap())
            .unwrap();
        let raw_acct = serialize(&acct_sle).unwrap();
        let acct_key = Keylet::account(&issuer).key.0;

        let mut state_map = xrpl_shamap::SHAMap::new(xrpl_shamap::SHAMapKind::State);
        state_map.insert(acct_key, raw_acct.clone()).unwrap();
        state_map.set_immutable();
        let mut header_90 = LedgerHeader {
            ledger_seq: 90,
            account_hash: state_map.root_hash(),
            ..LedgerHeader::default()
        };
        header_90.update_hash();
        let h90 = header_90.hash;

        flat.apply_ledger(
            90,
            &header_90.encode_raw(false),
            &[(acct_key, Some(raw_acct))],
        )
        .unwrap();
        let snap_90 = flat.snapshot().unwrap();

        // Seed incremental cache at tip ledger_seq = 100 (h100) with 500 USD obligation.
        let h100 = [0xA0; 32];
        assert_ne!(h90, h100);
        let line_key = Hash256::from_bytes([0x88; 32]);
        let mut key_ranks = std::collections::HashMap::new();
        let mut ranked_items = BTreeMap::new();
        key_ranks.insert(line_key, 0);
        ranked_items.insert(
            0,
            CachedGatewayItem::Line(ExactGatewayLineContribution {
                currency: usd,
                peer: holder,
                acct_bal: STAmount::iou_from_u64(500, 0, true, usd, AccountId::ZERO).unwrap(),
                frozen: false,
            }),
        );
        gateway_incremental_cache().write().unwrap().upsert_exact(
            issuer,
            100,
            h100,
            key_ranks,
            ranked_items,
            1,
        );

        // Run a validated cold scan against the older historical snapshot at ledger_seq = 90.
        let hist_res = gateway_balances_from_snapshot(
            &header_90,
            &snap_90,
            true,
            &json!({ "account": issuer.to_base58() }),
        )
        .expect("historical gateway_balances should succeed");
        assert!(hist_res.get("obligations").is_none());

        // Incremental cache must stay anchored at ledger_seq 100 (h100), not regress to h90.
        {
            let guard = gateway_incremental_cache().read().unwrap();
            let entry = guard
                .entries
                .iter()
                .find(|e| e.account == issuer)
                .expect("issuer remains cached");
            assert_eq!(entry.ledger_seq, 100);
            assert_eq!(entry.ledger_hash, h100);
        }
        let tip_res = try_incremental_gateway_balances(issuer, h100, &HashSet::new())
            .expect("tip cache hit at h100 must remain warm");
        assert_eq!(tip_res["obligations"]["USD"], "500");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn account_currencies_from_snapshot_fails_closed_on_cap_overflow_and_accepts_exact_cap() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl_acct_curr_cap_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = xrpl_bonneville::FlatStateConfig::new(&dir);
        cfg.sync = xrpl_bonneville::SyncMode::Never;
        let mut flat = xrpl_bonneville::FlatState::create(cfg).unwrap();

        let acct = AccountId::from_bytes([0x71; 20]);
        let gw1 = AccountId::from_bytes([0x72; 20]);
        let gw2 = AccountId::from_bytes([0x73; 20]);
        let usd = Currency::from_iso("USD").unwrap();
        let eur = Currency::from_iso("EUR").unwrap();

        let mut acct_sle = STObject::new();
        acct_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_sle.set_account(sf::ACCOUNT, acct).unwrap();
        acct_sle
            .set_amount(sf::BALANCE, STAmount::xrp(10_000_000).unwrap())
            .unwrap();
        let raw_acct = serialize(&acct_sle).unwrap();
        let acct_key = Keylet::account(&acct).key.0;

        let make_line = |peer: AccountId, cur: Currency, key_tag: u8| {
            let (low, high) = if acct < peer { (acct, peer) } else { (peer, acct) };
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            let mut neutral = [0u8; 20];
            neutral[19] = 1;
            sle.set_amount(
                sf::BALANCE,
                STAmount::iou_from_u64(0, 0, false, cur, AccountId::from_bytes(neutral)).unwrap(),
            )
            .unwrap();
            sle.set_amount(
                sf::LOW_LIMIT,
                STAmount::iou_from_u64(100, 0, false, cur, low).unwrap(),
            )
            .unwrap();
            sle.set_amount(
                sf::HIGH_LIMIT,
                STAmount::iou_from_u64(100, 0, false, cur, high).unwrap(),
            )
            .unwrap();
            let key = Hash256::from_bytes([key_tag; 32]);
            (key, serialize(&sle).unwrap())
        };
        let (k1, raw1) = make_line(gw1, usd, 0x91);
        let (k2, raw2) = make_line(gw2, eur, 0x92);

        let mut dir_sle = STObject::new();
        dir_sle
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir_sle.set_vector256(sf::INDEXES, vec![k1, k2]).unwrap();
        let raw_dir = serialize(&dir_sle).unwrap();
        let dir_key = Keylet::owner_dir(&acct).key.0;

        let mut state_map = xrpl_shamap::SHAMap::new(xrpl_shamap::SHAMapKind::State);
        state_map.insert(acct_key, raw_acct.clone()).unwrap();
        state_map.insert(dir_key, raw_dir.clone()).unwrap();
        state_map.insert(k1.0, raw1.clone()).unwrap();
        state_map.insert(k2.0, raw2.clone()).unwrap();
        state_map.set_immutable();
        let mut header = LedgerHeader {
            ledger_seq: 12,
            account_hash: state_map.root_hash(),
            ..LedgerHeader::default()
        };
        header.update_hash();

        flat.apply_ledger(
            12,
            &header.encode_raw(false),
            &[
                (acct_key, Some(raw_acct)),
                (dir_key, Some(raw_dir)),
                (k1.0, Some(raw1)),
                (k2.0, Some(raw2)),
            ],
        )
        .unwrap();
        let snap = flat.snapshot().unwrap();
        let params = json!({ "account": acct.to_base58() });

        // Entry cap overflow (1 < 2 entries) must fail closed, not return truncated Ok.
        let err_entries =
            account_currencies_from_snapshot_with_limits(&header, &snap, false, &params, 1, 10)
                .expect_err("entry cap overflow must fail closed");
        assert_eq!(err_entries.error, "internal");

        // Page cap overflow (0 < 1 page) must fail closed.
        let err_pages =
            account_currencies_from_snapshot_with_limits(&header, &snap, false, &params, 10, 0)
                .expect_err("page cap overflow must fail closed");
        assert_eq!(err_pages.error, "internal");

        // Exact-cap final page (2 entries == cap, no INDEX_NEXT) must succeed with both currencies.
        let ok =
            account_currencies_from_snapshot_with_limits(&header, &snap, false, &params, 2, 1)
                .expect("exact-cap final page must succeed");
        assert_eq!(ok["receive_currencies"], json!(["EUR", "USD"]));
        assert_eq!(ok["send_currencies"], json!(["EUR", "USD"]));

        let _ = std::fs::remove_dir_all(dir);
    }
}
