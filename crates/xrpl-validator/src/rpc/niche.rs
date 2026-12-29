//! Native lock-free XRPL read-only RPC handlers (`amm_info`, `account_channels`,
//! `account_currencies`, `account_offers`, `account_nfts`, `gateway_balances`,
//! `deposit_authorized`, `noripple_check`, `nft_buy_offers`, `nft_sell_offers`,
//! `vault_info`, `oracle_get`, `channel_verify`, `version`, `server_definitions`).
//!
//! All state-backed methods run directly against an immutable Bonneville [`StateSnapshot`]
//! (or resolved [`OpenView`]) with zero consensus event-loop hop.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::{Arc, OnceLock, RwLock};

use rayon::prelude::*;
use serde_json::{json, Value};
use xrpl_bonneville::StateSnapshot;
use xrpl_codec::{
    amount_to_json, deserialize, read_vl, sf, stobject_to_json, Currency, Issue, LedgerEntryType,
    STAmount, STObject, STType, TransactionType, ALL_FIELDS,
};
use xrpl_crypto::{sha512_half, AccountId, AccountPublicKey, Hash256, HashPrefix, PublicKey};
use xrpl_shamap::LedgerHeader;
use xrpl_tx_engine::flags::{
    LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_HIGH_NO_RIPPLE, LSF_LOW_NO_RIPPLE, LSF_SELL_NFTOKEN,
};
use xrpl_tx_engine::{FeeSettings, Keylet, OpenView, ReadView, Rules};

use crate::error::RpcError;
use crate::ledger_store::open_view_from_bonneville;

const MAX_SCAN_ENTRIES: usize = 400;
/// Full-account aggregate RPCs (`gateway_balances`, `account_currencies`) must scan
/// large issuer owner directories (e.g. Bitstamp has >100k trustlines) to match rippled.
const MAX_AGGREGATE_SCAN_ENTRIES: usize = 500_000;
/// Maximum concurrent multi-entry directory / NFTokenPage / batch-oracle scans.
pub(crate) const MAX_CONCURRENT_DIRECTORY_SCANS: usize = 16;

/// Read-only [`ReadView`] wrapper over [`OpenView`] that routes all reads through
/// [`OpenView::read_uncached`] so shared `"current"` snapshots never mutate `read_cache`.
pub(crate) struct UncachedReadView<'a>(pub(crate) &'a OpenView);

impl ReadView for UncachedReadView<'_> {
    fn is_open(&self) -> bool {
        self.0.is_open()
    }
    fn seq(&self) -> u32 {
        self.0.seq()
    }
    fn parent_close_time(&self) -> u32 {
        self.0.parent_close_time()
    }
    fn close_time(&self) -> u32 {
        self.0.close_time()
    }
    fn parent_hash(&self) -> Hash256 {
        self.0.parent_hash()
    }
    fn rules(&self) -> &Rules {
        self.0.rules()
    }
    fn fees(&self) -> &FeeSettings {
        self.0.fees()
    }
    fn read(&self, keylet: &Keylet) -> Result<Option<STObject>, xrpl_tx_engine::TxEngineError> {
        self.0.read_uncached(keylet)
    }
    fn read_arc(
        &self,
        keylet: &Keylet,
    ) -> Result<Option<Arc<STObject>>, xrpl_tx_engine::TxEngineError> {
        Ok(self.0.read_uncached(keylet)?.map(Arc::new))
    }
    fn exists(&self, keylet: &Keylet) -> Result<bool, xrpl_tx_engine::TxEngineError> {
        Ok(self.0.read_uncached(keylet)?.is_some())
    }
    fn succ(&self, key: &Hash256, limit: Option<&Hash256>) -> Option<Hash256> {
        self.0.succ(key, limit)
    }
    fn tx_exists(&self, tx_id: &Hash256) -> bool {
        self.0.tx_exists(tx_id)
    }
    fn tx_count(&self) -> u32 {
        self.0.tx_count()
    }
}

struct DirectoryScanGate {
    in_flight: std::sync::atomic::AtomicUsize,
}

impl DirectoryScanGate {
    const fn new() -> Self {
        Self {
            in_flight: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[allow(deprecated)] // MSRV 1.89: AtomicUsize::try_update requires Rust 1.95
    fn try_acquire(&'static self, max_concurrent: usize) -> Result<DirectoryScanPermit, RpcError> {
        self.in_flight
            .fetch_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |cur| (cur < max_concurrent).then_some(cur + 1),
            )
            .map(|_| DirectoryScanPermit(Some(self)))
            .map_err(|_| {
                RpcError::too_busy("directory scan concurrency limit reached; retry shortly.")
            })
    }
}

pub(crate) struct DirectoryScanPermit(Option<&'static DirectoryScanGate>);

impl Drop for DirectoryScanPermit {
    fn drop(&mut self) {
        if let Some(gate) = self.0 {
            gate.in_flight
                .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

thread_local! {
    static DIRECTORY_PERMIT_HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn directory_scan_gate() -> &'static DirectoryScanGate {
    static GATE: DirectoryScanGate = DirectoryScanGate::new();
    &GATE
}

/// Returns true if `method` performs multi-entry directory, NFTokenPage, or batch-oracle scans
/// and must be gated by [`DirectoryScanGate`].
pub(crate) fn is_directory_scan_method(method: &str) -> bool {
    matches!(
        method,
        "account_objects"
            | "account_lines"
            | "account_offers"
            | "account_channels"
            | "account_nfts"
            | "nft_buy_offers"
            | "nft_sell_offers"
            | "nft_info"
            | "get_aggregate_price"
    )
}

/// Non-blocking try-acquire for multi-entry directory / NFTokenPage / batch-oracle scans.
pub(crate) fn try_acquire_directory_scan_permit() -> Result<DirectoryScanPermit, RpcError> {
    directory_scan_gate().try_acquire(MAX_CONCURRENT_DIRECTORY_SCANS)
}

/// Runs `f` on the current thread while holding an optional pre-acquired
/// [`DirectoryScanPermit`], preventing nested `acquire_directory_scan_permit()` calls on
/// the same thread from double-acquiring a permit.
pub(crate) fn with_optional_directory_scan_permit<R>(
    permit: Option<DirectoryScanPermit>,
    f: impl FnOnce() -> R,
) -> R {
    let Some(_permit) = permit else {
        return f();
    };
    struct ResetHeld(bool);
    impl Drop for ResetHeld {
        fn drop(&mut self) {
            DIRECTORY_PERMIT_HELD.with(|c| c.set(self.0));
        }
    }
    let prev = DIRECTORY_PERMIT_HELD.with(|c| {
        let old = c.get();
        c.set(true);
        old
    });
    let _reset = ResetHeld(prev);
    f()
}

pub(crate) fn acquire_directory_scan_permit() -> Result<DirectoryScanPermit, RpcError> {
    if DIRECTORY_PERMIT_HELD.with(std::cell::Cell::get) {
        return Ok(DirectoryScanPermit(None));
    }
    try_acquire_directory_scan_permit()
}

/// Returns true if `method` is served by this module's lock-free state-snapshot dispatcher.
pub(crate) fn is_niche_state_method(method: &str) -> bool {
    matches!(
        method,
        "amm_info"
            | "account_channels"
            | "account_currencies"
            | "account_offers"
            | "account_nfts"
            | "gateway_balances"
            | "deposit_authorized"
            | "noripple_check"
            | "nft_buy_offers"
            | "nft_sell_offers"
            | "nft_info"
            | "vault_info"
            | "oracle_get"
            | "get_aggregate_price"
    )
}

/// Runs any state-backed niche RPC against an immutable Bonneville [`StateSnapshot`].
pub(crate) fn run_niche_from_snapshot(
    method: &str,
    header: &LedgerHeader,
    snap: Arc<StateSnapshot>,
    rules: Rules,
    fees: FeeSettings,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    if method == "gateway_balances" {
        let mut res = gateway_balances_from_snapshot(header, &snap, validated, params)?;
        attach_ledger_meta(&mut res, header, false, validated);
        return Ok(res);
    }
    if method == "account_currencies" {
        let mut res = account_currencies_from_snapshot(header, &snap, validated, params)?;
        attach_ledger_meta(&mut res, header, false, validated);
        return Ok(res);
    }
    let view = open_view_from_bonneville(header, snap, rules, fees);
    run_niche_on_view(method, &view, header, false, validated, params)
}

/// Runs any state-backed niche RPC against an [`OpenView`].
pub(crate) fn run_niche_on_view(
    method: &str,
    view: &OpenView,
    header: &LedgerHeader,
    is_open: bool,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let _dir_permit = if is_directory_scan_method(method) {
        Some(acquire_directory_scan_permit()?)
    } else {
        None
    };
    let mut res = match method {
        "amm_info" => amm_info(view, params)?,
        "account_channels" => account_channels(view, params)?,
        "account_currencies" => account_currencies(view, params)?,
        "account_offers" => account_offers(view, params)?,
        "account_nfts" => account_nfts(view, params)?,
        "gateway_balances" => gateway_balances(view, params)?,
        "deposit_authorized" => deposit_authorized(view, params)?,
        "noripple_check" => noripple_check(view, params)?,
        "nft_buy_offers" => nft_offers(view, params, true)?,
        "nft_sell_offers" => nft_offers(view, params, false)?,
        "nft_info" => nft_info(view, params)?,
        "vault_info" => vault_info(view, params)?,
        "oracle_get" => oracle_get(view, params)?,
        "get_aggregate_price" => get_aggregate_price(view, params)?,
        _ => return Err(RpcError::unknown_cmd(format!("Unknown method `{method}`."))),
    };
    attach_ledger_meta(&mut res, header, is_open, validated);
    Ok(res)
}

fn attach_ledger_meta(val: &mut Value, header: &LedgerHeader, is_open: bool, validated: bool) {
    if let Some(m) = val.as_object_mut() {
        m.insert("status".to_owned(), Value::String("success".to_owned()));
        if is_open {
            m.insert("ledger_current_index".to_owned(), json!(header.ledger_seq));
        } else {
            m.insert("ledger_index".to_owned(), json!(header.ledger_seq));
            m.insert(
                "ledger_hash".to_owned(),
                Value::String(hex::encode_upper(header.hash)),
            );
            m.insert("validated".to_owned(), Value::Bool(validated));
        }
    }
}

fn parse_account_field(params: &Value, field: &str) -> Result<AccountId, RpcError> {
    let s = params
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params(format!("Missing field '{field}'.")))?;
    AccountId::from_base58(s).map_err(|_| RpcError::act_malformed(format!("Malformed '{field}'.")))
}

fn parse_hash256_field(params: &Value, field: &str) -> Result<Hash256, RpcError> {
    let s = params
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params(format!("Missing field '{field}'.")))?;
    s.parse::<Hash256>()
        .map_err(|_| RpcError::invalid_params(format!("Malformed 64-hex '{field}'.")))
}

mod account;
mod amm;
mod definitions;
mod gateway_balances;
mod nft_oracle;

#[cfg(test)]
mod tests;

pub(crate) use definitions::{
    channel_authorize, channel_verify, random_rpc, server_definitions_rpc, version_rpc,
};
pub(crate) use gateway_balances::{
    fast_parse_directory_node, gateway_scan_pool, record_gateway_ledger_delta,
    try_acquire_gateway_scan_permit, with_optional_gateway_scan_permit,
};

use account::{
    account_channels, account_currencies, account_nfts, account_offers, deposit_authorized,
    noripple_check, peek_next_view_dir_entry,
};
use amm::amm_info;
use gateway_balances::{
    account_currencies_from_snapshot, acquire_gateway_scan_permit, gateway_balances,
    gateway_balances_from_snapshot, LSF_HIGH_FREEZE, LSF_LOW_FREEZE,
};
use nft_oracle::{get_aggregate_price, nft_info, nft_offers, oracle_get, vault_info};

#[cfg(test)]
use amm::{format_amm_auction_slot, format_amm_vote_slots, format_ripple_time_iso};
#[cfg(test)]
use gateway_balances::{
    apply_gateway_contribution, extract_gateway_line_contribution,
    fast_extract_gateway_line_contribution, finish_gateway_balances, gateway_incremental_cache,
    try_incremental_gateway_balances, GatewayBalancesAcc, GatewayLineContribution,
    IncrementalGatewayEntry,
};
