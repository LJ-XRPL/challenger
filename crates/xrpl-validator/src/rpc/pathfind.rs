//! Native `ripple_path_find` JSON-RPC / WebSocket handler.
//!
//! Discovers and prices XRPL payment paths (direct, CLOB orderbook, AMM, XRP auto-bridge,
//! trustline rippling, and 2-hop IOU bridge) directly against a throwaway [`OpenView`]
//! backed by a lock-free Bonneville [`StateSnapshot`] or [`LedgerSnapshot`].
//!
//! Each candidate path is priced using the exact consensus [`xrpl_tx_engine::tx::flow::flow`]
//! engine inside a throwaway [`PaymentSandbox`], guaranteeing that returned `source_amount`
//! and `paths_computed` match on-ledger execution.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use serde_json::{json, Value};
use xrpl_bonneville::StateSnapshot;
use xrpl_codec::{
    amount_from_json, amount_to_json, sf, Currency, Issue, LedgerEntryType, Path, PathSet,
    PathStep, STAmount,
};
use xrpl_crypto::{AccountId, Hash256};
use xrpl_nodestore::LedgerSnapshot;
use xrpl_shamap::LedgerHeader;
use xrpl_tx_engine::flags::LSF_DISALLOW_XRP;
use xrpl_tx_engine::tx::flow::{flow, OfferCrossing};
use xrpl_tx_engine::{
    account_funds, dir_for_each, ApplyFlags, FeeSettings, FreezeHandling, Keylet, OpenView,
    PaymentSandbox, Rules, Sandbox,
};

use crate::error::RpcError;
use crate::ledger_store::open_view_from_bonneville;

/// Maximum entries allowed in explicit `source_currencies` (matches `rippled` `kMaxSrcCur`).
const MAX_SOURCE_CURRENCIES: usize = 18;
/// Maximum auto-discovered source currencies (matches `rippled` `kMaxAutoSrcCur`).
const MAX_AUTO_SOURCE_CURRENCIES: usize = 88;
/// Maximum trustlines scanned per account in `LineCache` to bound CPU on large gateway accounts.
const MAX_LINES_PER_ACCOUNT: usize = 256;
/// Maximum total owner-directory entries inspected per account before stopping (prevents DoS on
/// non-trustline-heavy accounts while still allowing 16x headroom over `MAX_LINES_PER_ACCOUNT`).
const MAX_OWNER_DIR_SCAN: usize = 4096;
/// Maximum paths per source-currency alternative (matches `rippled` `kMaxPaths`).
const MAX_PATHS_PER_ALTERNATIVE: usize = 4;
/// Maximum intermediate IOU bridge candidates tested per source currency.
const MAX_MID_BRIDGES: usize = 6;
/// Maximum same-currency rippling counterparty candidates tested per source currency.
const MAX_RIPPLING_CANDIDATES: usize = 8;
/// Maximum total `flow()` pricing evaluations allowed in a single `ripple_path_find` request.
const MAX_FLOW_EVALUATIONS_PER_REQUEST: usize = 128;
/// Maximum concurrent `ripple_path_find` executions before returning `tooBusy`.
const MAX_CONCURRENT_PATHFINDS: usize = 16;

struct PathFindGate {
    in_flight: std::sync::atomic::AtomicUsize,
}

impl PathFindGate {
    const fn new() -> Self {
        Self {
            in_flight: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn try_acquire(&'static self, max_concurrent: usize) -> Result<PathFindPermit, RpcError> {
        use std::sync::atomic::Ordering;
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current >= max_concurrent {
                return Err(RpcError::too_busy(
                    "Pathfinding concurrency limit reached; try again shortly.",
                ));
            }
            match self.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(PathFindPermit(self)),
                Err(actual) => current = actual,
            }
        }
    }
}

pub(crate) struct PathFindPermit(&'static PathFindGate);

impl Drop for PathFindPermit {
    fn drop(&mut self) {
        self.0
            .in_flight
            .fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

pub(crate) fn acquire_pathfind_permit() -> Result<PathFindPermit, RpcError> {
    static GATE: PathFindGate = PathFindGate::new();
    GATE.try_acquire(MAX_CONCURRENT_PATHFINDS)
}

/// Cached summary of one trustline (`RippleState`) relative to a given account.
#[derive(Debug, Clone)]
struct CachedLine {
    currency: Currency,
    peer: AccountId,
    /// Positive if the account holds a positive balance of this IOU.
    positive_balance: bool,
}

/// Per-request trustline cache (mirrors `rippled`'s `RippleLineCache`).
struct LineCache {
    lines: HashMap<AccountId, Vec<CachedLine>>,
}

impl LineCache {
    fn new() -> Self {
        Self {
            lines: HashMap::new(),
        }
    }

    fn get_lines(&mut self, view: &OpenView, account: AccountId) -> &[CachedLine] {
        self.lines.entry(account).or_insert_with(|| {
            let mut out = Vec::new();
            let mut scanned = 0usize;
            let owner_dir = Keylet::owner_dir(&account);
            let uncached_view = crate::rpc::niche::UncachedReadView(view);
            if let Err(e) = dir_for_each(&uncached_view, &owner_dir, |_key, sle| {
                if out.len() >= MAX_LINES_PER_ACCOUNT || scanned >= MAX_OWNER_DIR_SCAN {
                    return Ok(false);
                }
                scanned += 1;
                if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::RippleState as u16)
                {
                    if let (Some(low_lim), Some(high_lim), Some(bal)) = (
                        sle.get_amount(&sf::LOW_LIMIT),
                        sle.get_amount(&sf::HIGH_LIMIT),
                        sle.get_amount(&sf::BALANCE),
                    ) {
                        if let (
                            Issue::Iou {
                                issuer: low_acct, ..
                            },
                            Issue::Iou {
                                issuer: high_acct, ..
                            },
                            Some(currency),
                        ) = (low_lim.issue(), high_lim.issue(), bal.currency())
                        {
                            if low_acct == account {
                                out.push(CachedLine {
                                    currency,
                                    peer: high_acct,
                                    positive_balance: !bal.is_zero() && !bal.is_negative(),
                                });
                            } else if high_acct == account {
                                out.push(CachedLine {
                                    currency,
                                    peer: low_acct,
                                    positive_balance: bal.is_negative(),
                                });
                            }
                        }
                    }
                }
                Ok(true)
            }) {
                tracing::warn!(
                    account = %account.to_base58(),
                    error = %e,
                    "pathfind LineCache owner directory scan failed"
                );
            }
            out
        })
    }
}

/// Runs `ripple_path_find` directly against an immutable Bonneville [`StateSnapshot`]
/// (zero consensus event-loop hop, zero lock contention).
#[allow(dead_code)]
pub(crate) fn ripple_path_find_from_snapshot(
    header: &LedgerHeader,
    snap: Arc<StateSnapshot>,
    rules: Rules,
    fees: FeeSettings,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let permit = acquire_pathfind_permit()?;
    ripple_path_find_from_snapshot_with_permit(
        header, snap, rules, fees, validated, params, &permit,
    )
}

/// Runs `ripple_path_find` against an immutable Bonneville [`StateSnapshot`] using a
/// pre-acquired [`PathFindPermit`].
pub(crate) fn ripple_path_find_from_snapshot_with_permit(
    header: &LedgerHeader,
    snap: Arc<StateSnapshot>,
    rules: Rules,
    fees: FeeSettings,
    validated: bool,
    params: &Value,
    permit: &PathFindPermit,
) -> Result<Value, RpcError> {
    let view = open_view_from_bonneville(header, snap, rules, fees);
    ripple_path_find_on_view_with_permit(&view, header, false, validated, params, permit)
}

/// Runs `ripple_path_find` against a resolved [`LedgerSnapshot`] (open, closed, or historical).
#[allow(dead_code)]
pub(crate) fn ripple_path_find_from_ledger_snapshot(
    snap: &LedgerSnapshot,
    is_open: bool,
    validated: bool,
    rules: Rules,
    fees: FeeSettings,
    params: &Value,
) -> Result<Value, RpcError> {
    let permit = acquire_pathfind_permit()?;
    ripple_path_find_from_ledger_snapshot_with_permit(
        snap, is_open, validated, rules, fees, params, &permit,
    )
}

/// Runs `ripple_path_find` against a resolved [`LedgerSnapshot`] using a pre-acquired
/// [`PathFindPermit`].
pub(crate) fn ripple_path_find_from_ledger_snapshot_with_permit(
    snap: &LedgerSnapshot,
    is_open: bool,
    validated: bool,
    rules: Rules,
    fees: FeeSettings,
    params: &Value,
    permit: &PathFindPermit,
) -> Result<Value, RpcError> {
    let view = OpenView::from_maps(
        snap.header.clone(),
        snap.state_map.clone(),
        snap.tx_map.clone(),
        rules,
        fees,
        true,
    );
    ripple_path_find_on_view_with_permit(&view, &snap.header, is_open, validated, params, permit)
}

/// Core `ripple_path_find` engine operating on a read-only [`OpenView`].
#[allow(dead_code)]
pub(crate) fn ripple_path_find_on_view(
    view: &OpenView,
    header: &LedgerHeader,
    is_open: bool,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let permit = acquire_pathfind_permit()?;
    ripple_path_find_on_view_with_permit(view, header, is_open, validated, params, &permit)
}

/// Core `ripple_path_find` engine operating on a read-only [`OpenView`] with a pre-acquired
/// [`PathFindPermit`].
pub(crate) fn ripple_path_find_on_view_with_permit(
    view: &OpenView,
    header: &LedgerHeader,
    is_open: bool,
    validated: bool,
    params: &Value,
    _permit: &PathFindPermit,
) -> Result<Value, RpcError> {
    let mut eval_budget = MAX_FLOW_EVALUATIONS_PER_REQUEST;
    ripple_path_find_on_view_with_budget(view, header, is_open, validated, params, &mut eval_budget)
}

fn ripple_path_find_on_view_with_budget(
    view: &OpenView,
    header: &LedgerHeader,
    is_open: bool,
    validated: bool,
    params: &Value,
    eval_budget: &mut usize,
) -> Result<Value, RpcError> {
    let src_str = params
        .get("source_account")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'source_account'."))?;
    let src = AccountId::from_base58(src_str)
        .map_err(|_| RpcError::act_malformed("Malformed 'source_account'."))?;

    let dst_str = params
        .get("destination_account")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'destination_account'."))?;
    let dst = AccountId::from_base58(dst_str)
        .map_err(|_| RpcError::act_malformed("Malformed 'destination_account'."))?;

    let dst_amt_val = params
        .get("destination_amount")
        .ok_or_else(|| RpcError::invalid_params("Missing field 'destination_amount'."))?;
    let (deliver, deliver_all) = parse_destination_amount(dst_amt_val)?;

    let explicit_send_max = match params.get("send_max") {
        Some(v) if !v.is_null() => {
            if !deliver_all {
                return Err(RpcError {
                    error: "dstAmtMalformed",
                    code: Some(51),
                    message: "Destination amount/currency/issuer is malformed.".to_owned(),
                });
            }
            Some(
                amount_from_json(v)
                    .map_err(|e| RpcError::invalid_params(format!("Invalid 'send_max': {e}")))?,
            )
        }
        _ => None,
    };

    let domain = match params.get("domain") {
        Some(Value::String(hex_str)) if !hex_str.is_empty() => {
            if hex_str.len() != 64 {
                return Err(RpcError::invalid_params(
                    "Field 'domain' must be a 64-character hex string.",
                ));
            }
            let bytes = hex::decode(hex_str)
                .map_err(|_| RpcError::invalid_params("Invalid hex in 'domain'."))?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            Some(Hash256::from_bytes(arr))
        }
        Some(v) if !v.is_null() => {
            return Err(RpcError::invalid_params("Field 'domain' must be a string."));
        }
        _ => None,
    };

    // Verify source account exists.
    if view
        .read_uncached(&Keylet::account(&src))
        .ok()
        .flatten()
        .is_none()
    {
        return Err(RpcError::src_act_not_found("Source account not found."));
    }

    let mut cache = LineCache::new();

    // Compute destination_currencies (XRP unless DisallowXRP + all trustline currencies).
    let dst_currencies = compute_destination_currencies(view, &mut cache, dst);

    // Determine source_currencies to evaluate.
    let src_issues = resolve_source_issues(view, &mut cache, src, params, explicit_send_max)?;

    // Gather destination trustline peers/currencies for bridge discovery.
    let dst_lines = cache.get_lines(view, dst).to_vec();
    let src_lines = cache.get_lines(view, src).to_vec();

    // Build small set of intermediate bridge issues from both accounts' trustlines.
    let mid_bridges = collect_bridge_issues(&src_lines, &dst_lines, deliver.issue());

    let mut alternatives: Vec<(STAmount, STAmount, Vec<Path>)> = Vec::new();

    for src_issue in src_issues {
        // Skip impossible self-send of identical asset unless different issuer.
        if src == dst && src_issue == deliver.issue() {
            continue;
        }
        let is_direct_xrp =
            matches!(src_issue, Issue::Xrp) && matches!(deliver.issue(), Issue::Xrp);
        if !is_direct_xrp && *eval_budget == 0 {
            continue;
        }

        // Compute sender's spendable budget for this source issue.
        let send_max = match explicit_send_max {
            Some(sm) => sm,
            None => {
                let sb_funds = Sandbox::new(view, ApplyFlags::DRY_RUN);
                let avail = account_funds(
                    &sb_funds,
                    &src,
                    &STAmount::zero_for_issue(src_issue),
                    FreezeHandling::ZeroIfFrozen,
                )
                .unwrap_or_else(|_| STAmount::zero_for_issue(src_issue));
                if avail.is_zero() || avail.is_negative() {
                    continue;
                }
                avail
            }
        };

        if let Some((best_in, best_out, best_paths)) = evaluate_source_issue(
            view,
            src,
            dst,
            src_issue,
            deliver,
            deliver_all,
            send_max,
            domain,
            &src_lines,
            &dst_lines,
            &mid_bridges,
            eval_budget,
        ) {
            alternatives.push((best_in, best_out, best_paths));
        }
    }

    // Sort alternatives deterministically (XRP first; maximize output for deliver-all,
    // or minimize input amount for fixed-delivery requests). Do not truncate across
    // source currencies (rippled returns up to one alternative per source currency).
    alternatives.sort_by(|a, b| {
        a.0.is_native()
            .cmp(&b.0.is_native())
            .reverse()
            .then_with(|| {
                if deliver_all {
                    b.1.partial_cmp(&a.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal))
                } else {
                    a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal)
                }
            })
    });

    let alts_json: Vec<Value> = alternatives
        .into_iter()
        .map(|(src_amt, dst_amt, paths)| {
            let paths_json: Vec<Value> = paths
                .iter()
                .map(|p| Value::Array(p.iter().map(path_step_to_json).collect()))
                .collect();
            let mut entry = serde_json::Map::new();
            entry.insert("paths_computed".to_owned(), Value::Array(paths_json));
            entry.insert("source_amount".to_owned(), amount_to_json(&src_amt));
            if deliver_all {
                entry.insert("destination_amount".to_owned(), amount_to_json(&dst_amt));
            }
            Value::Object(entry)
        })
        .collect();

    let mut res = serde_json::Map::new();
    res.insert("status".to_owned(), Value::String("success".to_owned()));
    res.insert("alternatives".to_owned(), Value::Array(alts_json));
    res.insert(
        "destination_account".to_owned(),
        Value::String(dst.to_base58()),
    );
    res.insert(
        "destination_currencies".to_owned(),
        Value::Array(dst_currencies.into_iter().map(Value::String).collect()),
    );
    res.insert("full_reply".to_owned(), Value::Bool(true));

    if is_open {
        res.insert("ledger_current_index".to_owned(), json!(header.ledger_seq));
    } else {
        res.insert("ledger_index".to_owned(), json!(header.ledger_seq));
        res.insert(
            "ledger_hash".to_owned(),
            Value::String(hex::encode_upper(header.hash)),
        );
        res.insert("validated".to_owned(), Value::Bool(validated));
    }

    Ok(Value::Object(res))
}

/// Evaluates candidate paths for a single `(src_issue -> deliver)` pair and returns
/// the best `(source_amount, destination_amount, paths_computed)` that satisfies `deliver`
/// (minimizing `source_amount`, or maximizing `destination_amount` when `deliver_all` is set).
#[allow(clippy::too_many_arguments)]
fn evaluate_source_issue(
    view: &OpenView,
    src: AccountId,
    dst: AccountId,
    src_issue: Issue,
    deliver: STAmount,
    deliver_all: bool,
    send_max: STAmount,
    domain: Option<Hash256>,
    src_lines: &[CachedLine],
    dst_lines: &[CachedLine],
    mid_bridges: &[Issue],
    eval_budget: &mut usize,
) -> Option<(STAmount, STAmount, Vec<Path>)> {
    let dst_issue = deliver.issue();
    let mut best: Option<(STAmount, STAmount, Vec<Path>)> = None;
    let mut partial_paths: Vec<Path> = Vec::new();

    // 0) Direct XRP -> XRP transfer (`flow()` is only for IOU/cross-currency strands).
    if matches!(src_issue, Issue::Xrp) && matches!(dst_issue, Issue::Xrp) {
        let disallow_xrp = view
            .read_uncached(&Keylet::account(&dst))
            .ok()
            .flatten()
            .and_then(|sle| sle.get_u32(&sf::FLAGS))
            .is_some_and(|f| (f & LSF_DISALLOW_XRP) != 0);
        if !disallow_xrp {
            let amt = if deliver_all { send_max } else { deliver };
            if !amt.is_zero() && !amt.is_negative() && send_max >= amt {
                return Some((amt, amt, Vec::new()));
            }
        }
        return None;
    }

    // 1) Default / direct / 1-book CLOB / direct AMM path (`paths_computed: []`).
    if let Some((in_amt, out_amt)) = price_candidate(
        view,
        src,
        dst,
        deliver,
        deliver_all,
        send_max,
        None,
        true,
        domain,
        eval_budget,
    ) {
        if deliver_all || out_amt >= deliver {
            update_best(&mut best, in_amt, out_amt, Vec::new(), deliver_all);
        }
    }

    // Build explicit candidate paths.
    let mut candidates: Vec<Path> = Vec::new();

    // 2) XRP auto-bridge (2-hop: src_issue -> XRP -> dst_issue) when neither side is XRP.
    if !matches!(src_issue, Issue::Xrp) && !matches!(dst_issue, Issue::Xrp) {
        candidates.push(vec![PathStep::currency_issuer(Currency::XRP, None)]);
    }

    // 3) Same-currency different-issuer rippling via shared trustline counterparty.
    if let (
        Issue::Iou {
            currency: sc,
            issuer: si,
        },
        Issue::Iou {
            currency: dc,
            issuer: di,
        },
    ) = (src_issue, dst_issue)
    {
        if sc == dc && si != di {
            let dst_peers: HashSet<AccountId> = dst_lines
                .iter()
                .filter(|l| l.currency == dc)
                .map(|l| l.peer)
                .collect();
            let mut rippling_added = 0usize;
            for sl in src_lines.iter().filter(|l| l.currency == sc) {
                if dst_peers.contains(&sl.peer) {
                    candidates.push(vec![PathStep::account(sl.peer)]);
                    rippling_added += 1;
                    if rippling_added >= MAX_RIPPLING_CANDIDATES {
                        break;
                    }
                }
            }
        }
    }

    // 4) Intermediate IOU 2-hop bridges (src_issue -> mid_issue -> dst_issue).
    for mid in mid_bridges {
        if *mid == src_issue || *mid == dst_issue {
            continue;
        }
        if let Issue::Iou { currency, issuer } = *mid {
            candidates.push(vec![PathStep::currency_issuer(currency, Some(issuer))]);
        }
    }

    // Deduplicate candidate paths while preserving order.
    let mut seen_paths: Vec<Path> = Vec::new();
    for path in candidates {
        if *eval_budget == 0 {
            break;
        }
        if seen_paths.contains(&path) {
            continue;
        }
        seen_paths.push(path.clone());

        let ps = PathSet(vec![path.clone()]);
        if let Some((in_amt, out_amt)) = price_candidate(
            view,
            src,
            dst,
            deliver,
            deliver_all,
            send_max,
            Some(&ps),
            false,
            domain,
            eval_budget,
        ) {
            if deliver_all {
                update_best(&mut best, in_amt, out_amt, vec![path.clone()], deliver_all);
                if !out_amt.is_zero()
                    && !out_amt.is_negative()
                    && partial_paths.len() < MAX_PATHS_PER_ALTERNATIVE
                {
                    partial_paths.push(path);
                }
            } else if out_amt >= deliver {
                update_best(&mut best, in_amt, out_amt, vec![path], deliver_all);
            } else if !out_amt.is_zero()
                && !out_amt.is_negative()
                && partial_paths.len() < MAX_PATHS_PER_ALTERNATIVE
            {
                partial_paths.push(path);
            }
        }
    }

    // 5) Test combined multi-strand PathSet (up to kMaxPaths = 4):
    //    - for fixed delivery, when no single path filled 100%;
    //    - for deliver_all, whenever positive-output candidate paths exist so independent
    //      routes combine liquidity and compete against single paths via `update_best`.
    if (deliver_all || best.is_none()) && !partial_paths.is_empty() && *eval_budget > 0 {
        let ps = PathSet(partial_paths.clone());
        if let Some((in_amt, out_amt)) = price_candidate(
            view,
            src,
            dst,
            deliver,
            deliver_all,
            send_max,
            Some(&ps),
            true,
            domain,
            eval_budget,
        ) {
            if deliver_all || out_amt >= deliver {
                update_best(&mut best, in_amt, out_amt, partial_paths, deliver_all);
            }
        }
    }

    best
}

/// Runs `xrpl_tx_engine::tx::flow::flow` inside a throwaway [`PaymentSandbox`].
#[allow(clippy::too_many_arguments)]
fn price_candidate(
    view: &OpenView,
    src: AccountId,
    dst: AccountId,
    deliver: STAmount,
    deliver_all: bool,
    send_max: STAmount,
    paths: Option<&PathSet>,
    default_paths: bool,
    domain: Option<Hash256>,
    eval_budget: &mut usize,
) -> Option<(STAmount, STAmount)> {
    if *eval_budget == 0 {
        return None;
    }
    *eval_budget -= 1;
    let base_sb = Sandbox::new(view, ApplyFlags::DRY_RUN);
    let mut sb = PaymentSandbox::new(&base_sb);
    let out = flow(
        &mut sb,
        deliver,
        src,
        dst,
        paths,
        default_paths,
        deliver_all,
        false,
        OfferCrossing::No,
        None,
        Some(send_max),
        domain,
    )
    .ok()?;
    if out.ter.is_tes_success()
        && !out.actual_in.is_zero()
        && !out.actual_in.is_negative()
        && !out.actual_out.is_zero()
        && !out.actual_out.is_negative()
    {
        Some((out.actual_in, out.actual_out))
    } else {
        None
    }
}

fn update_best(
    best: &mut Option<(STAmount, STAmount, Vec<Path>)>,
    in_amt: STAmount,
    out_amt: STAmount,
    paths: Vec<Path>,
    deliver_all: bool,
) {
    match best {
        None => *best = Some((in_amt, out_amt, paths)),
        Some((cur_in, cur_out, _)) => {
            let is_better = if deliver_all {
                out_amt > *cur_out || (out_amt == *cur_out && in_amt < *cur_in)
            } else {
                in_amt < *cur_in
            };
            if is_better {
                *best = Some((in_amt, out_amt, paths));
            }
        }
    }
}

/// Parses `destination_amount`, supporting XRPL's `-1` ("deliver maximum possible") convention.
fn parse_destination_amount(val: &Value) -> Result<(STAmount, bool), RpcError> {
    if let Some(s) = val.as_str() {
        if s == "-1" {
            return Ok((
                STAmount::xrp(100_000_000_000_000_000)
                    .map_err(|e| RpcError::invalid_params(e.to_string()))?,
                true,
            ));
        }
    }
    if let Some(obj) = val.as_object() {
        if obj.get("value").and_then(Value::as_str) == Some("-1") {
            let mut max_obj = obj.clone();
            max_obj.insert(
                "value".to_owned(),
                Value::String("9999999999999999e80".to_owned()),
            );
            let amt = amount_from_json(&Value::Object(max_obj)).map_err(|e| {
                RpcError::invalid_params(format!("Invalid 'destination_amount': {e}"))
            })?;
            return Ok((amt, true));
        }
    }
    let amt = amount_from_json(val)
        .map_err(|e| RpcError::invalid_params(format!("Invalid 'destination_amount': {e}")))?;
    if amt.is_zero() || amt.is_negative() {
        return Err(RpcError::invalid_params(
            "Field 'destination_amount' must be positive or '-1'.",
        ));
    }
    Ok((amt, false))
}

fn compute_destination_currencies(
    view: &OpenView,
    cache: &mut LineCache,
    dst: AccountId,
) -> Vec<String> {
    let mut set = BTreeSet::new();
    let disallow_xrp = view
        .read_uncached(&Keylet::account(&dst))
        .ok()
        .flatten()
        .and_then(|sle| sle.get_u32(&sf::FLAGS))
        .is_some_and(|f| (f & LSF_DISALLOW_XRP) != 0);
    if !disallow_xrp {
        set.insert("XRP".to_owned());
    }
    for line in cache.get_lines(view, dst) {
        set.insert(line.currency.to_string());
    }
    set.into_iter().collect()
}

fn resolve_source_issues(
    view: &OpenView,
    cache: &mut LineCache,
    src: AccountId,
    params: &Value,
    explicit_send_max: Option<STAmount>,
) -> Result<Vec<Issue>, RpcError> {
    if let Some(sm) = explicit_send_max {
        return Ok(vec![sm.issue()]);
    }

    if let Some(sc_val) = params.get("source_currencies") {
        let arr = sc_val.as_array().ok_or_else(|| {
            RpcError::invalid_params("Field 'source_currencies' must be an array.")
        })?;
        if arr.len() > MAX_SOURCE_CURRENCIES {
            return Err(RpcError::invalid_params(
                "Field 'source_currencies' cannot exceed 18 entries.",
            ));
        }
        let mut out = Vec::with_capacity(arr.len());
        let mut seen = HashSet::with_capacity(arr.len());
        for entry in arr {
            let cur_str = entry
                .get("currency")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    RpcError::invalid_params("Each source_currencies entry requires 'currency'.")
                })?;
            let currency = parse_currency_str(cur_str)?;
            if currency.is_xrp() {
                if seen.insert(Issue::Xrp) {
                    out.push(Issue::Xrp);
                }
            } else {
                let issuer = match entry.get("issuer").and_then(Value::as_str) {
                    Some(iss_str) => AccountId::from_base58(iss_str).map_err(|_| {
                        RpcError::invalid_params(format!("Invalid issuer: {iss_str}"))
                    })?,
                    None => src,
                };
                if let Ok(issue) = Issue::iou(currency, issuer) {
                    if seen.insert(issue) {
                        out.push(issue);
                    }
                }
            }
        }
        return Ok(out);
    }

    // Auto-discover sender's XRP + funded IOU trustlines.
    let mut out = vec![Issue::Xrp];
    let mut seen = HashSet::new();
    seen.insert(Issue::Xrp);
    for line in cache.get_lines(view, src) {
        if line.positive_balance {
            if let Ok(issue) = Issue::iou(line.currency, line.peer) {
                if seen.insert(issue) {
                    out.push(issue);
                    if out.len() >= MAX_AUTO_SOURCE_CURRENCIES {
                        break;
                    }
                }
            }
        }
    }
    Ok(out)
}

fn collect_bridge_issues(
    src_lines: &[CachedLine],
    dst_lines: &[CachedLine],
    dst_issue: Issue,
) -> Vec<Issue> {
    let mut bridges = Vec::new();
    let mut seen = HashSet::new();
    seen.insert(Issue::Xrp);
    seen.insert(dst_issue);
    for line in src_lines.iter().chain(dst_lines.iter()) {
        if let Ok(issue) = Issue::iou(line.currency, line.peer) {
            if seen.insert(issue) {
                bridges.push(issue);
                if bridges.len() >= MAX_MID_BRIDGES {
                    break;
                }
            }
        }
    }
    bridges
}

fn parse_currency_str(s: &str) -> Result<Currency, RpcError> {
    if s == "XRP" {
        return Ok(Currency::XRP);
    }
    if s.len() == 40 {
        Currency::from_hex(s)
            .map_err(|_| RpcError::invalid_params(format!("Invalid currency: {s}")))
    } else {
        Currency::from_iso(s)
            .map_err(|_| RpcError::invalid_params(format!("Invalid currency: {s}")))
    }
}

fn path_step_to_json(step: &PathStep) -> Value {
    let mut m = serde_json::Map::new();
    if let Some(acct) = step.account {
        m.insert("account".to_owned(), Value::String(acct.to_base58()));
    }
    if let Some(cur) = step.currency {
        m.insert("currency".to_owned(), Value::String(cur.to_string()));
    }
    if let Some(iss) = step.issuer {
        m.insert("issuer".to_owned(), Value::String(iss.to_base58()));
    }
    m.insert("type".to_owned(), json!(step.node_type()));
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{serialize, STObject, TransactionType};
    use xrpl_shamap::{SHAMap, SHAMapKind};
    use xrpl_tx_engine::{apply_transaction, create_account_root, ApplyFlags};

    fn usd() -> Currency {
        Currency::from_iso("USD").unwrap()
    }

    fn eur() -> Currency {
        Currency::from_iso("EUR").unwrap()
    }

    fn iou(cur: Currency, issuer: AccountId, val: &str) -> STAmount {
        amount_from_json(&json!({
            "currency": cur.to_string(),
            "issuer": issuer.to_base58(),
            "value": val,
        }))
        .unwrap()
    }

    fn setup_dex_view() -> (
        OpenView,
        LedgerHeader,
        AccountId,
        AccountId,
        AccountId,
        AccountId,
    ) {
        use xrpl_crypto::{KeyType, Seed};

        let make_acct = |b: u8| {
            let (pk, _) = Seed::from_bytes([b; 16])
                .derive_node_keypair(KeyType::Ed25519)
                .unwrap();
            let id = AccountId::from_public_key(pk.0.as_bytes());
            (id, pk.0.as_bytes().to_vec())
        };
        let (alice, alice_pk) = make_acct(0x11);
        let (bob, bob_pk) = make_acct(0x22);
        let (gw, gw_pk) = make_acct(0x33);
        let (mm, mm_pk) = make_acct(0x44);

        let mut state_map = SHAMap::new(SHAMapKind::State);
        for (acct, bal) in [
            (alice, 500_000_000u64),
            (bob, 100_000_000u64),
            (gw, 500_000_000u64),
            (mm, 500_000_000u64),
        ] {
            let sle = create_account_root(acct, bal, 1).unwrap();
            state_map
                .put(
                    *Keylet::account(&acct).key.as_bytes(),
                    serialize(&sle).unwrap(),
                )
                .unwrap();
        }
        let header = LedgerHeader {
            ledger_seq: 500,
            ..LedgerHeader::default()
        };
        let mut view = OpenView::from_maps(
            header.clone(),
            state_map,
            SHAMap::new(SHAMapKind::TransactionWithMeta),
            Rules::default(),
            FeeSettings::default(),
            true,
        );

        let mut apply_setup = |tx: STObject| {
            let r = apply_transaction(&mut view, tx, ApplyFlags::PREVERIFIED_SIG).unwrap();
            assert!(r.ter.is_tes_success(), "setup tx failed: {:?}", r.ter);
        };

        // Enable DefaultRipple on gateway so IOUs can ripple through gw.
        let mut gw_set = STObject::new();
        gw_set
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        gw_set.set_account(sf::ACCOUNT, gw).unwrap();
        gw_set.set_u32(sf::SEQUENCE, 1).unwrap();
        gw_set
            .set_amount(sf::FEE, STAmount::xrp(12).unwrap())
            .unwrap();
        gw_set.set_vl(sf::SIGNING_PUB_KEY, gw_pk.clone()).unwrap();
        gw_set.set_u32(sf::SET_FLAG, 8).unwrap(); // asfDefaultRipple
        apply_setup(gw_set);

        // Trustlines: alice->USD/gw, mm->USD/gw, mm->EUR/gw, bob->EUR/gw
        for (acct, pk, seq, cur) in [
            (alice, &alice_pk, 1, usd()),
            (mm, &mm_pk, 1, usd()),
            (mm, &mm_pk, 2, eur()),
            (bob, &bob_pk, 1, eur()),
        ] {
            let mut ts = STObject::new();
            ts.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
                .unwrap();
            ts.set_account(sf::ACCOUNT, acct).unwrap();
            ts.set_u32(sf::SEQUENCE, seq).unwrap();
            ts.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
            ts.set_vl(sf::SIGNING_PUB_KEY, pk.clone()).unwrap();
            ts.set_amount(sf::LIMIT_AMOUNT, iou(cur, gw, "10000"))
                .unwrap();
            apply_setup(ts);
        }

        // Fund alice with 100 USD and mm with 100 EUR.
        for (seq, dst, cur, val) in [(2, alice, usd(), "100"), (3, mm, eur(), "100")] {
            let mut pay = STObject::new();
            pay.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            pay.set_account(sf::ACCOUNT, gw).unwrap();
            pay.set_account(sf::DESTINATION, dst).unwrap();
            pay.set_u32(sf::SEQUENCE, seq).unwrap();
            pay.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
            pay.set_vl(sf::SIGNING_PUB_KEY, gw_pk.clone()).unwrap();
            pay.set_amount(sf::AMOUNT, iou(cur, gw, val)).unwrap();
            apply_setup(pay);
        }

        // Market maker posts 2 offers:
        // 1) Sells 50 XRP for 50 USD (USD -> XRP book)
        let mut o1 = STObject::new();
        o1.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
            .unwrap();
        o1.set_account(sf::ACCOUNT, mm).unwrap();
        o1.set_u32(sf::SEQUENCE, 3).unwrap();
        o1.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        o1.set_vl(sf::SIGNING_PUB_KEY, mm_pk.clone()).unwrap();
        o1.set_amount(sf::TAKER_GETS, STAmount::xrp(50_000_000).unwrap())
            .unwrap();
        o1.set_amount(sf::TAKER_PAYS, iou(usd(), gw, "50")).unwrap();
        apply_setup(o1);

        // 2) Sells 50 EUR for 50 XRP (XRP -> EUR book)
        let mut o2 = STObject::new();
        o2.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
            .unwrap();
        o2.set_account(sf::ACCOUNT, mm).unwrap();
        o2.set_u32(sf::SEQUENCE, 4).unwrap();
        o2.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        o2.set_vl(sf::SIGNING_PUB_KEY, mm_pk).unwrap();
        o2.set_amount(sf::TAKER_GETS, iou(eur(), gw, "50")).unwrap();
        o2.set_amount(sf::TAKER_PAYS, STAmount::xrp(50_000_000).unwrap())
            .unwrap();
        apply_setup(o2);

        (view, header, alice, bob, gw, mm)
    }

    #[test]
    fn pathfind_direct_xrp_payment() {
        let (view, header, alice, bob, _, _) = setup_dex_view();
        let params = json!({
            "source_account": alice.to_base58(),
            "destination_account": bob.to_base58(),
            "destination_amount": "1000000",
            "source_currencies": [{ "currency": "XRP" }]
        });
        let res = ripple_path_find_on_view(&view, &header, false, true, &params).unwrap();
        assert_eq!(res["status"], "success");
        assert_eq!(res["full_reply"], true);
        let alts = res["alternatives"].as_array().unwrap();
        assert_eq!(alts.len(), 1);
        assert_eq!(alts[0]["source_amount"], "1000000");
        assert_eq!(alts[0]["paths_computed"], json!([]));
    }

    #[test]
    fn pathfind_xrp_to_eur_via_orderbook() {
        let (view, header, alice, bob, gw, _) = setup_dex_view();
        let params = json!({
            "source_account": alice.to_base58(),
            "destination_account": bob.to_base58(),
            "destination_amount": {
                "currency": "EUR",
                "issuer": gw.to_base58(),
                "value": "10"
            },
            "source_currencies": [{ "currency": "XRP" }]
        });
        let res = ripple_path_find_on_view(&view, &header, false, true, &params).unwrap();
        let alts = res["alternatives"].as_array().unwrap();
        assert_eq!(alts.len(), 1);
        assert_eq!(alts[0]["source_amount"], "10000000");
    }

    #[test]
    fn pathfind_usd_to_eur_auto_bridged_through_xrp() {
        let (view, header, alice, bob, gw, _) = setup_dex_view();
        let params = json!({
            "source_account": alice.to_base58(),
            "destination_account": bob.to_base58(),
            "destination_amount": {
                "currency": "EUR",
                "issuer": gw.to_base58(),
                "value": "10"
            },
            "source_currencies": [{
                "currency": "USD",
                "issuer": gw.to_base58()
            }]
        });
        let res = ripple_path_find_on_view(&view, &header, false, true, &params).unwrap();
        let alts = res["alternatives"].as_array().unwrap();
        assert_eq!(alts.len(), 1, "expected USD->XRP->EUR bridged path: {res}");
        assert_eq!(alts[0]["source_amount"]["currency"], "USD");
        assert_eq!(alts[0]["source_amount"]["value"], "10");
        let paths = alts[0]["paths_computed"].as_array().unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0][0]["currency"], "XRP");
    }

    #[test]
    fn pathfind_missing_source_account_returns_src_act_not_found() {
        let (view, header, _, bob, _, _) = setup_dex_view();
        let missing = AccountId::from_bytes([0xFE; 20]);
        let params = json!({
            "source_account": missing.to_base58(),
            "destination_account": bob.to_base58(),
            "destination_amount": "1000000"
        });
        let err = ripple_path_find_on_view(&view, &header, false, true, &params).unwrap_err();
        assert_eq!(err.error, "srcActNotFound");
        assert_eq!(err.code, Some(67));
    }

    #[test]
    fn pathfind_rejects_send_max_unless_deliver_all() {
        let (view, header, alice, bob, _, _) = setup_dex_view();
        let params = json!({
            "source_account": alice.to_base58(),
            "destination_account": bob.to_base58(),
            "destination_amount": "1000000",
            "send_max": "2000000"
        });
        let err = ripple_path_find_on_view(&view, &header, false, true, &params).unwrap_err();
        assert_eq!(err.error, "dstAmtMalformed");
        assert_eq!(err.code, Some(51));
    }

    #[test]
    fn pathfind_deliver_all_emits_destination_amount_and_maximizes_output() {
        let (view, header, alice, bob, gw, _) = setup_dex_view();
        let params = json!({
            "source_account": alice.to_base58(),
            "destination_account": bob.to_base58(),
            "destination_amount": {
                "currency": "EUR",
                "issuer": gw.to_base58(),
                "value": "-1"
            },
            "send_max": "20000000"
        });
        let res = ripple_path_find_on_view(&view, &header, false, true, &params).unwrap();
        let alts = res["alternatives"].as_array().unwrap();
        assert_eq!(alts.len(), 1);
        assert_eq!(alts[0]["source_amount"], "20000000");
        assert_eq!(alts[0]["destination_amount"]["currency"], "EUR");
        assert_eq!(alts[0]["destination_amount"]["value"], "20");

        // Verify update_best maximizes out_amt when deliver_all = true.
        let mut best = None;
        update_best(
            &mut best,
            STAmount::xrp(10_000_000).unwrap(),
            iou(eur(), gw, "5"),
            Vec::new(),
            true,
        );
        update_best(
            &mut best,
            STAmount::xrp(20_000_000).unwrap(),
            iou(eur(), gw, "15"),
            vec![vec![PathStep::currency_issuer(Currency::XRP, None)]],
            true,
        );
        let (best_in, best_out, best_paths) = best.unwrap();
        assert_eq!(best_in, STAmount::xrp(20_000_000).unwrap());
        assert_eq!(best_out, iou(eur(), gw, "15"));
        assert_eq!(best_paths.len(), 1);
    }

    #[test]
    fn pathfind_does_not_truncate_alternatives_beyond_four_source_currencies() {
        use xrpl_crypto::{KeyType, Seed};

        let (mut view, header, alice, bob, gw, mm) = setup_dex_view();
        let make_pk = |b: u8| {
            Seed::from_bytes([b; 16])
                .derive_node_keypair(KeyType::Ed25519)
                .unwrap()
                .0
                 .0
                .as_bytes()
                .to_vec()
        };
        let alice_pk = make_pk(0x11);
        let gw_pk = make_pk(0x33);
        let mm_pk = make_pk(0x44);

        let mut apply_setup = |tx: STObject| {
            let r = apply_transaction(&mut view, tx, ApplyFlags::PREVERIFIED_SIG).unwrap();
            assert!(r.ter.is_tes_success(), "setup tx failed: {:?}", r.ter);
        };

        // Add 4 more currencies (GBP, JPY, CAD, AUD) so alice has 5 IOU currencies + XRP = 6 total.
        let mut alice_seq = 2u32;
        let mut mm_seq = 5u32;
        for (gw_seq, code) in (4u32..).zip(["GBP", "JPY", "CAD", "AUD"]) {
            let cur = Currency::from_iso(code).unwrap();
            for (acct, pk, seq) in [
                (alice, &alice_pk, &mut alice_seq),
                (mm, &mm_pk, &mut mm_seq),
            ] {
                let mut ts = STObject::new();
                ts.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
                    .unwrap();
                ts.set_account(sf::ACCOUNT, acct).unwrap();
                ts.set_u32(sf::SEQUENCE, *seq).unwrap();
                *seq += 1;
                ts.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
                ts.set_vl(sf::SIGNING_PUB_KEY, pk.clone()).unwrap();
                ts.set_amount(sf::LIMIT_AMOUNT, iou(cur, gw, "10000"))
                    .unwrap();
                apply_setup(ts);
            }
            let mut pay = STObject::new();
            pay.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            pay.set_account(sf::ACCOUNT, gw).unwrap();
            pay.set_account(sf::DESTINATION, alice).unwrap();
            pay.set_u32(sf::SEQUENCE, gw_seq).unwrap();
            pay.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
            pay.set_vl(sf::SIGNING_PUB_KEY, gw_pk.clone()).unwrap();
            pay.set_amount(sf::AMOUNT, iou(cur, gw, "100")).unwrap();
            apply_setup(pay);

            // Market maker buys `cur` for XRP so `cur -> XRP -> EUR` succeeds.
            let mut offer = STObject::new();
            offer
                .set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
                .unwrap();
            offer.set_account(sf::ACCOUNT, mm).unwrap();
            offer.set_u32(sf::SEQUENCE, mm_seq).unwrap();
            mm_seq += 1;
            offer
                .set_amount(sf::FEE, STAmount::xrp(12).unwrap())
                .unwrap();
            offer.set_vl(sf::SIGNING_PUB_KEY, mm_pk.clone()).unwrap();
            offer
                .set_amount(sf::TAKER_GETS, STAmount::xrp(50_000_000).unwrap())
                .unwrap();
            offer
                .set_amount(sf::TAKER_PAYS, iou(cur, gw, "50"))
                .unwrap();
            apply_setup(offer);
        }

        let params = json!({
            "source_account": alice.to_base58(),
            "destination_account": bob.to_base58(),
            "destination_amount": {
                "currency": "EUR",
                "issuer": gw.to_base58(),
                "value": "5"
            }
        });
        let res = ripple_path_find_on_view(&view, &header, false, true, &params).unwrap();
        let alts = res["alternatives"].as_array().unwrap();
        assert_eq!(
            alts.len(),
            6,
            "expected all 6 source currencies (XRP + 5 IOUs) without 4-alt truncation: {res}"
        );
    }

    #[test]
    fn pathfind_deliver_all_combines_multi_path_liquidity() {
        use xrpl_crypto::{KeyType, Seed};

        let (mut view, header, alice, bob, gw, mm) = setup_dex_view();
        let mm_pk = Seed::from_bytes([0x44; 16])
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap()
            .0
             .0
            .as_bytes()
            .to_vec();

        // Add a direct USD -> EUR offer selling 60 EUR for 60 USD.
        // Together with the existing USD -> XRP -> EUR bridge (50 EUR capacity) and mm's 100 EUR
        // balance, single paths deliver at most 60 EUR (direct) or 50 EUR (XRP bridge), while
        // the combined multi-path deliver-all delivers 60 + 40 = 100 EUR.
        let mut o3 = STObject::new();
        o3.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
            .unwrap();
        o3.set_account(sf::ACCOUNT, mm).unwrap();
        o3.set_u32(sf::SEQUENCE, 5).unwrap();
        o3.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        o3.set_vl(sf::SIGNING_PUB_KEY, mm_pk).unwrap();
        o3.set_amount(sf::TAKER_GETS, iou(eur(), gw, "60")).unwrap();
        o3.set_amount(sf::TAKER_PAYS, iou(usd(), gw, "60")).unwrap();
        let r = apply_transaction(&mut view, o3, ApplyFlags::PREVERIFIED_SIG).unwrap();
        assert!(r.ter.is_tes_success(), "offer setup failed: {:?}", r.ter);

        let params = json!({
            "source_account": alice.to_base58(),
            "destination_account": bob.to_base58(),
            "destination_amount": {
                "currency": "EUR",
                "issuer": gw.to_base58(),
                "value": "-1"
            },
            "send_max": {
                "currency": "USD",
                "issuer": gw.to_base58(),
                "value": "100"
            }
        });
        let res = ripple_path_find_on_view(&view, &header, false, true, &params).unwrap();
        let alts = res["alternatives"].as_array().unwrap();
        assert_eq!(alts.len(), 1, "expected 1 USD->EUR alternative: {res}");
        assert_eq!(alts[0]["source_amount"]["currency"], "USD");
        assert_eq!(alts[0]["source_amount"]["value"], "100");
        assert_eq!(alts[0]["destination_amount"]["currency"], "EUR");
        assert_eq!(alts[0]["destination_amount"]["value"], "100");
        let paths = alts[0]["paths_computed"].as_array().unwrap();
        assert!(
            !paths.is_empty(),
            "expected combined paths_computed including XRP bridge: {res}"
        );
    }

    #[test]
    fn pathfind_caps_flow_evaluations_deduplicates_source_currencies_and_gates_concurrency() {
        use xrpl_crypto::{KeyType, Seed};

        let (mut view, header, alice, bob, gw, _mm) = setup_dex_view();

        // 1) Duplicate explicit source_currencies must produce at most one alternative per issue.
        let dup_params = json!({
            "source_account": alice.to_base58(),
            "destination_account": bob.to_base58(),
            "destination_amount": {
                "currency": "EUR",
                "issuer": gw.to_base58(),
                "value": "5"
            },
            "source_currencies": [
                { "currency": "USD", "issuer": gw.to_base58() },
                { "currency": "USD", "issuer": gw.to_base58() },
                { "currency": "USD", "issuer": gw.to_base58() },
                { "currency": "XRP" },
                { "currency": "XRP" }
            ]
        });
        let dup_res = ripple_path_find_on_view(&view, &header, false, true, &dup_params).unwrap();
        let dup_alts = dup_res["alternatives"].as_array().unwrap();
        assert_eq!(
            dup_alts.len(),
            2,
            "duplicate explicit source_currencies must be deduplicated to 2 alternatives (XRP + USD): {dup_res}"
        );

        // 2) Construct 20 distinct USD issuers and shared trustlines on alice so auto-discovery
        //    has many source issues and many same-currency rippling candidates, and verify the
        //    per-request flow() evaluation budget is strictly respected.
        let alice_pk = Seed::from_bytes([0x11; 16])
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap()
            .0
             .0
            .as_bytes()
            .to_vec();
        let mut alice_seq = 2u32;
        let mut target_issuer = gw;
        for i in 0..20u8 {
            let (iss, iss_pk) = Seed::from_bytes([0x80 + i; 16])
                .derive_node_keypair(KeyType::Ed25519)
                .unwrap();
            let iss_id = AccountId::from_public_key(iss.0.as_bytes());
            if i == 0 {
                target_issuer = iss_id;
            }
            // Fund issuer account
            let mut fund = STObject::new();
            fund.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            fund.set_account(sf::ACCOUNT, alice).unwrap();
            fund.set_account(sf::DESTINATION, iss_id).unwrap();
            fund.set_u32(sf::SEQUENCE, alice_seq).unwrap();
            alice_seq += 1;
            fund.set_amount(sf::FEE, STAmount::xrp(12).unwrap())
                .unwrap();
            fund.set_vl(sf::SIGNING_PUB_KEY, alice_pk.clone()).unwrap();
            fund.set_amount(sf::AMOUNT, STAmount::xrp(20_000_000).unwrap())
                .unwrap();
            let _ = apply_transaction(&mut view, fund, ApplyFlags::PREVERIFIED_SIG).unwrap();

            // Trustline alice -> USD/iss_id
            let mut ts = STObject::new();
            ts.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
                .unwrap();
            ts.set_account(sf::ACCOUNT, alice).unwrap();
            ts.set_u32(sf::SEQUENCE, alice_seq).unwrap();
            alice_seq += 1;
            ts.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
            ts.set_vl(sf::SIGNING_PUB_KEY, alice_pk.clone()).unwrap();
            ts.set_amount(sf::LIMIT_AMOUNT, iou(usd(), iss_id, "1000"))
                .unwrap();
            let _ = apply_transaction(&mut view, ts, ApplyFlags::PREVERIFIED_SIG).unwrap();

            // Fund alice with 10 USD from iss_id so auto-discovery includes iss_id.
            let mut pay = STObject::new();
            pay.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            pay.set_account(sf::ACCOUNT, iss_id).unwrap();
            pay.set_account(sf::DESTINATION, alice).unwrap();
            pay.set_u32(sf::SEQUENCE, 1).unwrap();
            pay.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
            pay.set_vl(sf::SIGNING_PUB_KEY, iss.0.as_bytes().to_vec())
                .unwrap();
            pay.set_amount(sf::AMOUNT, iou(usd(), iss_id, "10"))
                .unwrap();
            let _ = apply_transaction(&mut view, pay, ApplyFlags::PREVERIFIED_SIG).unwrap();
            let _ = iss_pk;
        }

        let mut budget = MAX_FLOW_EVALUATIONS_PER_REQUEST;
        let heavy_params = json!({
            "source_account": alice.to_base58(),
            "destination_account": alice.to_base58(),
            "destination_amount": {
                "currency": "USD",
                "issuer": target_issuer.to_base58(),
                "value": "1"
            }
        });
        let heavy_res = ripple_path_find_on_view_with_budget(
            &view,
            &header,
            false,
            true,
            &heavy_params,
            &mut budget,
        )
        .unwrap();
        assert_eq!(heavy_res["status"], "success");
        let used = MAX_FLOW_EVALUATIONS_PER_REQUEST - budget;
        assert!(
            used > 0 && used <= MAX_FLOW_EVALUATIONS_PER_REQUEST,
            "expected bounded flow evaluations in (0, {MAX_FLOW_EVALUATIONS_PER_REQUEST}], got {used}"
        );

        // 3) PathFindGate enforces concurrency cap and returns tooBusy when saturated.
        static TEST_PF_GATE: PathFindGate = PathFindGate::new();
        let mut permits = Vec::new();
        for _ in 0..MAX_CONCURRENT_PATHFINDS {
            permits.push(TEST_PF_GATE.try_acquire(MAX_CONCURRENT_PATHFINDS).unwrap());
        }
        let err = TEST_PF_GATE
            .try_acquire(MAX_CONCURRENT_PATHFINDS)
            .err()
            .expect("saturated PathFindGate must reject");
        assert_eq!(err.error, "tooBusy");
        permits.pop();
        assert!(TEST_PF_GATE.try_acquire(MAX_CONCURRENT_PATHFINDS).is_ok());
    }

    #[test]
    fn ripple_path_find_evaluates_trailing_direct_xrp_when_eval_budget_exhausted() {
        let (view, header, alice, bob, gw, _mm) = setup_dex_view();
        let mut budget = 0usize;
        let params = json!({
            "source_account": alice.to_base58(),
            "destination_account": bob.to_base58(),
            "destination_amount": "1000000",
            "source_currencies": [
                { "currency": "USD", "issuer": gw.to_base58() },
                { "currency": "XRP" }
            ]
        });
        let res =
            ripple_path_find_on_view_with_budget(&view, &header, false, true, &params, &mut budget)
                .unwrap();
        let alts = res["alternatives"].as_array().unwrap();
        assert!(
            alts.iter().any(|a| a["source_amount"] == "1000000"),
            "trailing direct XRP alternative must still be evaluated when eval_budget == 0, got {alts:?}"
        );
    }

    #[test]
    fn ripple_path_find_rejects_oversized_domain_hex_before_decode() {
        let (view, header, alice, bob, _gw, _mm) = setup_dex_view();
        let big_hex = "CD".repeat(128 * 1024); // 256 KiB valid hex
        let params = json!({
            "source_account": alice.to_base58(),
            "destination_account": bob.to_base58(),
            "destination_amount": "1000000",
            "domain": big_hex,
        });
        let err = ripple_path_find_on_view(&view, &header, false, true, &params)
            .expect_err("oversized domain must be rejected");
        assert_eq!(err.error, "invalidParams");
    }
}
