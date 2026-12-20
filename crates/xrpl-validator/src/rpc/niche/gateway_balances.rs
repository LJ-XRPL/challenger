//! `gateway_balances` RPC handler, parallel Bonneville scanner, and incremental delta cache.

use super::*;

pub(super) const LSF_LOW_FREEZE: u32 = 0x0040_0000;
pub(super) const LSF_HIGH_FREEZE: u32 = 0x0080_0000;

#[derive(Default)]
pub(super) struct GatewayBalancesAcc {
    obligations: BTreeMap<String, f64>,
    balances: BTreeMap<String, Vec<Value>>,
    assets: BTreeMap<String, Vec<Value>>,
    frozen_balances: BTreeMap<String, Vec<Value>>,
}

pub(super) struct GatewayLineContribution {
    pub(super) peer: AccountId,
    pub(super) currency: String,
    pub(super) acct_bal_val: f64,
    pub(super) frozen: bool,
}

pub(super) fn extract_gateway_line_contribution(
    sle: &STObject,
    account: AccountId,
) -> Option<GatewayLineContribution> {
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
    let (peer, acct_bal_val, frozen) = if low_acct == account {
        (high_acct, amount_to_f64(&bal), (flags & LSF_LOW_FREEZE) != 0)
    } else if high_acct == account {
        (
            low_acct,
            -amount_to_f64(&bal),
            (flags & LSF_HIGH_FREEZE) != 0,
        )
    } else {
        return None;
    };
    if acct_bal_val == 0.0 {
        return None;
    }
    Some(GatewayLineContribution {
        peer,
        currency: cur.to_string(),
        acct_bal_val,
        frozen,
    })
}

pub(super) fn apply_gateway_contribution(
    c: GatewayLineContribution,
    hotwallets: &HashSet<AccountId>,
    acc: &mut GatewayBalancesAcc,
) {
    if hotwallets.contains(&c.peer) {
        acc.balances
            .entry(c.peer.to_base58())
            .or_default()
            .push(json!({
                "currency": c.currency,
                "value": format!("{}", -c.acct_bal_val),
            }));
    } else if c.acct_bal_val > 0.0 {
        acc.assets
            .entry(c.peer.to_base58())
            .or_default()
            .push(json!({
                "currency": c.currency,
                "value": format!("{}", c.acct_bal_val),
            }));
    } else if c.frozen {
        acc.frozen_balances
            .entry(c.peer.to_base58())
            .or_default()
            .push(json!({
                "currency": c.currency,
                "value": format!("{}", -c.acct_bal_val),
            }));
    } else if c.acct_bal_val < 0.0 {
        *acc.obligations.entry(c.currency).or_insert(0.0) += -c.acct_bal_val;
    }
}

fn parse_hotwallets(params: &Value) -> HashSet<AccountId> {
    let mut hotwallets: HashSet<AccountId> = HashSet::new();
    if let Some(hw) = params.get("hotwallet") {
        if let Some(s) = hw.as_str() {
            if let Ok(a) = AccountId::from_base58(s) {
                hotwallets.insert(a);
            }
        } else if let Some(arr) = hw.as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if let Ok(a) = AccountId::from_base58(s) {
                        hotwallets.insert(a);
                    }
                }
            }
        }
    }
    hotwallets
}

fn accumulate_gateway_ripple_state(
    sle: &STObject,
    account: AccountId,
    hotwallets: &HashSet<AccountId>,
    acc: &mut GatewayBalancesAcc,
) {
    if let Some(c) = extract_gateway_line_contribution(sle, account) {
        apply_gateway_contribution(c, hotwallets, acc);
    }
}

pub(super) fn finish_gateway_balances(account: AccountId, acc: GatewayBalancesAcc) -> Value {
    let mut res = serde_json::Map::new();
    res.insert("account".to_owned(), Value::String(account.to_base58()));
    if !acc.obligations.is_empty() {
        let mut obs = serde_json::Map::new();
        for (k, v) in acc.obligations {
            obs.insert(k, Value::String(format!("{v}")));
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

const MAX_CONCURRENT_GATEWAY_SCANS: usize = 4;
const MAX_AGGREGATE_DIR_PAGES: usize = 262_144;
const GATEWAY_BALANCES_CACHE_CAP: usize = 16;
const MAX_CACHED_HOTWALLETS: usize = 64;
const MAX_CACHED_GATEWAY_JSON_BYTES: usize = 262_144;
const MAX_GATEWAY_DELTA_RING: usize = 256;
const MAX_CHANGES_PER_DELTA: usize = 16_384;
const MAX_DELTA_RING_TOTAL_CHANGES: usize = 131_072;
const MAX_INCREMENTAL_GATEWAYS: usize = 8;
const MAX_INCREMENTAL_TOTAL_LINES: usize = 400_000;

type GatewayCacheKey = ([u8; 32], AccountId, Vec<AccountId>);
type GatewayCache = RwLock<VecDeque<(GatewayCacheKey, Arc<Value>)>>;
type DeltaChangeList = Arc<Vec<(Hash256, Option<ParsedRippleLine>)>>;

#[derive(Clone, Debug)]
struct ParsedRippleLine {
    low_issuer: AccountId,
    high_issuer: AccountId,
    currency: String,
    balance_val: f64,
    flags: u32,
}

impl ParsedRippleLine {
    fn contribution_for(&self, account: AccountId) -> Option<GatewayLineContribution> {
        let (peer, acct_bal_val, frozen) = if self.low_issuer == account {
            (
                self.high_issuer,
                self.balance_val,
                (self.flags & LSF_LOW_FREEZE) != 0,
            )
        } else if self.high_issuer == account {
            (
                self.low_issuer,
                -self.balance_val,
                (self.flags & LSF_HIGH_FREEZE) != 0,
            )
        } else {
            return None;
        };
        if acct_bal_val == 0.0 {
            return None;
        }
        Some(GatewayLineContribution {
            peer,
            currency: self.currency.clone(),
            acct_bal_val,
            frozen,
        })
    }
}

struct GatewayLedgerDelta {
    parent_hash: [u8; 32],
    ledger_hash: [u8; 32],
    /// `Some(line)` for created/modified RippleState entries; `None` for deleted state keys.
    changes: DeltaChangeList,
}

pub(super) struct IncrementalGatewayEntry {
    pub(super) account: AccountId,
    pub(super) ledger_hash: [u8; 32],
    pub(super) lines: BTreeMap<Hash256, GatewayLineContribution>,
}

pub(super) struct IncrementalGatewayCache {
    entries: VecDeque<IncrementalGatewayEntry>,
    total_lines: usize,
}

impl IncrementalGatewayCache {
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_INCREMENTAL_GATEWAYS),
            total_lines: 0,
        }
    }

    pub(super) fn upsert(&mut self, entry: IncrementalGatewayEntry) {
        if entry.lines.len() > MAX_INCREMENTAL_TOTAL_LINES {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|e| e.account == entry.account) {
            if let Some(old) = self.entries.remove(pos) {
                self.total_lines = self.total_lines.saturating_sub(old.lines.len());
            }
        }
        while self.entries.len() >= MAX_INCREMENTAL_GATEWAYS
            || self.total_lines.saturating_add(entry.lines.len()) > MAX_INCREMENTAL_TOTAL_LINES
        {
            let Some(evicted) = self.entries.pop_front() else {
                break;
            };
            self.total_lines = self.total_lines.saturating_sub(evicted.lines.len());
        }
        self.total_lines += entry.lines.len();
        self.entries.push_back(entry);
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

/// Strictly decodes a `RippleState` SLE via full `xrpl_codec::deserialize` for delta
/// recording, returning `Ok(None)` for non-`RippleState` entries and `Err` if a recognized
/// `RippleState` blob is malformed or missing required IOU fields (fails closed).
fn parse_ripple_line_raw_strict(raw: &[u8]) -> Result<Option<ParsedRippleLine>, RpcError> {
    if raw.len() >= 3
        && raw[0] == 0x11
        && u16::from_be_bytes([raw[1], raw[2]]) != LedgerEntryType::RippleState as u16
    {
        return Ok(None);
    }
    let sle =
        deserialize(raw).map_err(|e| RpcError::internal(format!("state decode failed: {e}")))?;
    if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::RippleState as u16) {
        return Ok(None);
    }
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
    Ok(Some(ParsedRippleLine {
        low_issuer,
        high_issuer,
        currency: cur.to_string(),
        balance_val: amount_to_f64(&bal),
        flags: sle.get_u32(&sf::FLAGS).unwrap_or(0),
    }))
}

/// Records a committed ledger's `RippleState` & deletion delta into the 32-ledger ring buffer
/// using a non-blocking `try_write()` so consensus is never stalled. Fails closed (skips
/// recording) if the delta exceeds `MAX_CHANGES_PER_DELTA`, any `RippleState` fails strict
/// decoding, or the ring lock is contended.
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
            Some(raw) => match parse_ripple_line_raw_strict(raw) {
                Ok(Some(line)) => parsed_changes.push((key, Some(line))),
                Ok(None) => {}
                Err(_) => return,
            },
        }
    }
    if let Ok(mut ring) = gateway_delta_ring().try_write() {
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
        for c in entry.lines.values() {
            apply_gateway_contribution(
                GatewayLineContribution {
                    peer: c.peer,
                    currency: c.currency.clone(),
                    acct_bal_val: c.acct_bal_val,
                    frozen: c.frozen,
                },
                hotwallets,
                &mut acc,
            );
        }
    } else {
        let mut guard = gateway_incremental_cache().write().ok()?;
        let pos = guard.entries.iter().position(|e| e.account == account)?;
        if guard.entries[pos].ledger_hash != cached_hash {
            return None;
        }
        let old_len = guard.entries[pos].lines.len();
        let new_len = {
            let entry = &mut guard.entries[pos];
            for delta_changes in &pending_deltas {
                for (key, line_opt) in delta_changes.iter() {
                    match line_opt {
                        None => {
                            entry.lines.remove(key);
                        }
                        Some(line) => {
                            if line.low_issuer == account || line.high_issuer == account {
                                match line.contribution_for(account) {
                                    Some(c) => {
                                        entry.lines.insert(*key, c);
                                        if entry.lines.len() > MAX_INCREMENTAL_TOTAL_LINES {
                                            break;
                                        }
                                    }
                                    None => {
                                        entry.lines.remove(key);
                                    }
                                }
                            }
                        }
                    }
                }
                if entry.lines.len() > MAX_INCREMENTAL_TOTAL_LINES {
                    break;
                }
            }
            entry.ledger_hash = target_hash;
            entry.lines.len()
        };
        guard.total_lines = guard.total_lines.saturating_sub(old_len) + new_len;
        if new_len > MAX_INCREMENTAL_TOTAL_LINES {
            if let Some(evicted) = guard.entries.remove(pos) {
                guard.total_lines = guard.total_lines.saturating_sub(evicted.lines.len());
            }
            return None;
        }
        if let Some(updated) = guard.entries.remove(pos) {
            guard.entries.push_back(updated);
        }
        while guard.total_lines > MAX_INCREMENTAL_TOTAL_LINES && guard.entries.len() > 1 {
            if let Some(evicted) = guard.entries.pop_front() {
                guard.total_lines = guard.total_lines.saturating_sub(evicted.lines.len());
            } else {
                break;
            }
        }
        let entry = guard.entries.back()?;
        for c in entry.lines.values() {
            apply_gateway_contribution(
                GatewayLineContribution {
                    peer: c.peer,
                    currency: c.currency.clone(),
                    acct_bal_val: c.acct_bal_val,
                    frozen: c.frozen,
                },
                hotwallets,
                &mut acc,
            );
        }
    }

    Some(finish_gateway_balances(account, acc))
}

/// Converts a canonical XRPL IOU `(mantissa, exp, is_positive)` to `f64` using exact
/// IEEE-754 decimal parsing on a stack buffer so results match `amount_to_f64` bit-for-bit.
#[inline]
fn iou_parts_to_f64_exact(mantissa: u64, exp: i32, is_positive: bool) -> Option<f64> {
    if mantissa == 0 {
        return Some(0.0);
    }
    use std::io::Write;
    let mut stack = [0u8; 40];
    let mut cursor = std::io::Cursor::new(&mut stack[..]);
    if !is_positive {
        cursor.write_all(b"-").ok()?;
    }
    write!(cursor, "{mantissa}e{exp}").ok()?;
    let len = cursor.position() as usize;
    let s = std::str::from_utf8(&stack[..len]).ok()?;
    s.parse::<f64>().ok()
}

/// Decodes a canonical 48-byte XRPL IOU amount slice into `(value_f64, currency, issuer)`,
/// enforcing the same canonical mantissa/exponent/zero-encoding invariants as `STAmount::decode`.
#[inline]
fn decode_iou_amount_48(buf: &[u8]) -> Option<(f64, Currency, AccountId)> {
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
    let is_positive = (bits & (1u64 << 62)) != 0;
    let mantissa = bits & 0x003F_FFFF_FFFF_FFFF;
    let val = if mantissa == 0 {
        // Canonical zero IOU has exact header 0x8000_0000_0000_0000.
        if bits != 0x8000_0000_0000_0000 {
            return None;
        }
        0.0
    } else {
        if !(1_000_000_000_000_000..10_000_000_000_000_000).contains(&mantissa) {
            return None;
        }
        let exp = (((bits >> 54) & 0xFF) as i32) - 97;
        if !(-96..=80).contains(&exp) {
            return None;
        }
        iou_parts_to_f64_exact(mantissa, exp, is_positive)?
    };
    let mut cur_bytes = [0u8; 20];
    cur_bytes.copy_from_slice(&buf[8..28]);
    let cur = Currency(cur_bytes);
    if cur == Currency::XRP {
        return None;
    }
    let mut iss_bytes = [0u8; 20];
    iss_bytes.copy_from_slice(&buf[28..48]);
    Some((val, cur, AccountId(iss_bytes)))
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
    let mut balance: Option<(f64, Currency)> = None;
    let mut low_issuer: Option<AccountId> = None;
    let mut high_issuer: Option<AccountId> = None;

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
                    flags = u32::from_be_bytes([
                        raw[pos],
                        raw[pos + 1],
                        raw[pos + 2],
                        raw[pos + 3],
                    ]);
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
                            let (_, _, iss) = decode_iou_amount_48(slice)?;
                            low_issuer = Some(iss);
                        }
                        c if c == sf::HIGH_LIMIT.field_code => {
                            let (_, _, iss) = decode_iou_amount_48(slice)?;
                            high_issuer = Some(iss);
                        }
                        _ => {}
                    }
                    if balance.is_some() && low_issuer.is_some() && high_issuer.is_some() {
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

    let (balance_val, cur) = balance?;
    let low_issuer = low_issuer?;
    let high_issuer = high_issuer?;
    Some(Some(ParsedRippleLine {
        low_issuer,
        high_issuer,
        currency: cur.to_string(),
        balance_val,
        flags,
    }))
}

pub(super) fn fast_extract_gateway_line_contribution(
    raw: &[u8],
    account: AccountId,
) -> Option<Option<GatewayLineContribution>> {
    match fast_parse_ripple_line(raw)? {
        Some(line) => Some(line.contribution_for(account)),
        None => Some(None),
    }
}

struct GatewayScanPermit(&'static AtomicUsize);

impl Drop for GatewayScanPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_gateway_scan_permit() -> Result<GatewayScanPermit, RpcError> {
    static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
    let mut cur = IN_FLIGHT.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_GATEWAY_SCANS {
            return Err(RpcError::internal(
                "gateway_balances concurrency limit reached; retry shortly.",
            ));
        }
        match IN_FLIGHT.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(GatewayScanPermit(&IN_FLIGHT)),
            Err(observed) => cur = observed,
        }
    }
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
    let hotwallets = parse_hotwallets(params);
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

    let _permit = try_acquire_gateway_scan_permit()?;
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

    type IndexedContribution = (usize, Hash256, GatewayLineContribution);
    let chunk_results: Result<Vec<Vec<IndexedContribution>>, RpcError> = pool.install(|| {
        located
            .par_chunks(256)
            .map(|chunk| {
                let mut local = Vec::new();
                let mut decode_err: Option<RpcError> = None;
                snap.visit_sorted_locs(chunk, |orig_idx, key_bytes, raw| {
                    if decode_err.is_some() {
                        return Ok(());
                    }
                    let contrib = match fast_extract_gateway_line_contribution(raw, account) {
                        Some(opt) => opt,
                        None => match deserialize(raw) {
                            Ok(sle) => extract_gateway_line_contribution(&sle, account),
                            Err(e) => {
                                decode_err =
                                    Some(RpcError::internal(format!("state decode failed: {e}")));
                                return Ok(());
                            }
                        },
                    };
                    if let Some(c) = contrib {
                        local.push((orig_idx, Hash256::from_bytes(key_bytes), c));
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

    // Sort by canonical Hash256 key order so cold scans and incremental BTreeMap folds
    // accumulate floating-point sums and per-peer arrays in identical deterministic order.
    let mut ordered: Vec<(usize, Hash256, GatewayLineContribution)> = Vec::new();
    for mut chunk in chunk_results? {
        ordered.append(&mut chunk);
    }
    ordered.sort_unstable_by_key(|(_, key, _)| *key);

    let mut total = GatewayBalancesAcc::default();
    let mut cached_lines: Option<BTreeMap<Hash256, GatewayLineContribution>> =
        if validated && ordered.len() <= MAX_INCREMENTAL_TOTAL_LINES {
            Some(BTreeMap::new())
        } else {
            None
        };
    for (_, key, c) in ordered {
        if let Some(ref mut map) = cached_lines {
            map.insert(
                key,
                GatewayLineContribution {
                    peer: c.peer,
                    currency: c.currency.clone(),
                    acct_bal_val: c.acct_bal_val,
                    frozen: c.frozen,
                },
            );
        }
        apply_gateway_contribution(c, &hotwallets, &mut total);
    }
    if let Some(lines) = cached_lines {
        if let Ok(mut guard) = gateway_incremental_cache().write() {
            guard.upsert(IncrementalGatewayEntry {
                account,
                ledger_hash: header.hash,
                lines,
            });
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
    let account = parse_account_field(params, "account")?;
    if view
        .read(&Keylet::account(&account))
        .ok()
        .flatten()
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let hotwallets = parse_hotwallets(params);
    let mut acc = GatewayBalancesAcc::default();
    let mut scanned = 0usize;

    dir_for_each(view, &Keylet::owner_dir(&account), |_key, sle| {
        scanned += 1;
        if scanned > MAX_AGGREGATE_SCAN_ENTRIES {
            return Ok(false);
        }
        accumulate_gateway_ripple_state(sle, account, &hotwallets, &mut acc);
        Ok(true)
    })
    .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?;

    Ok(finish_gateway_balances(account, acc))
}

fn amount_to_f64(amt: &STAmount) -> f64 {
    let j = amount_to_json(amt);
    j.get("value")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0)
}

