//! On-loop JSON-RPC and [`NodeCommand`] handlers for [`NodeRuntime`].

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use xrpl_codec::{deserialize, sf, stobject_to_json, transaction_id};
#[cfg(test)]
use xrpl_crypto::AccountId;
use xrpl_crypto::Hash256;
use xrpl_nodestore::LedgerSnapshot;
use xrpl_overlay::messages::{TMTransaction, TransactionStatus};
use xrpl_tx_engine::{ApplyFlags, Keylet, OpenView, ReadView, TER};

use crate::error::{RpcError, ValidatorError};
use crate::handle::NodeCommand;
use crate::node::{tx_account_seq, NodeRuntime};

/// Bounds concurrent off-loop `ledger` RPC transaction/state expansions on the
/// `NodeCommand::Ledger` fallback path (`current`, unvalidated `closed`, historical
/// ledgers outside `tip.recent_validated`, or `full`/`accounts`). Mirrors
/// `MAX_CONCURRENT_LEDGER_TX_EXPANDS` in `handle.rs`.
const MAX_CONCURRENT_FALLBACK_LEDGER_EXPANDS: usize = 8;

fn fallback_ledger_expand_sem() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| {
        Arc::new(tokio::sync::Semaphore::new(
            MAX_CONCURRENT_FALLBACK_LEDGER_EXPANDS,
        ))
    })
}

fn try_acquire_fallback_ledger_expand_permit(
    sem: &Arc<tokio::sync::Semaphore>,
    params: &Value,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, RpcError> {
    let full = params.get("full").and_then(Value::as_bool).unwrap_or(false);
    let wants_expand = full
        || params
            .get("accounts")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || params
            .get("transactions")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || params
            .get("expand")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    if !wants_expand {
        return Ok(None);
    }
    Arc::clone(sem)
        .try_acquire_owned()
        .map(Some)
        .map_err(|_| RpcError::too_busy("Server is busy; too many concurrent ledger expansions."))
}

enum ResolvedStateTarget {
    /// Lazy off-loop Bonneville `StateSnapshot` handle (no consensus-loop disk I/O or mutex lock).
    Bonneville(crate::ledger_store::DeferredBonnevilleSnapshot),
    /// Lazily-cached immutable open ledger `OpenView` snapshot (shared across concurrent
    /// `"current"` reads in O(1) without per-request `OpenView::clone()` on the event loop).
    OpenView {
        view: Arc<OpenView>,
        header: xrpl_shamap::LedgerHeader,
    },
    /// Legacy in-memory `LedgerSnapshot` (only used when `!uses_bonneville_only_state()`).
    LegacySnapshot {
        snap: LedgerSnapshot,
        is_open: bool,
        validated: bool,
    },
}

/// Minimum interval between `OpenView::clone()` refreshes for the same open ledger sequence
/// when public `ledger_index="current"` requests arrive during high-TPS mutation bursts.
/// Ledger sequence changes still invalidate and refresh immediately.
pub(crate) const OPEN_VIEW_SNAPSHOT_THROTTLE: Duration = Duration::from_millis(75);

fn open_view_cache_key(view: &OpenView, mutation_epoch: u64) -> (u64, u32, usize, u64) {
    (
        mutation_epoch,
        view.header().ledger_seq,
        view.tx_count() as usize,
        view.fees().base_drops,
    )
}

const MAX_LEDGER_INLINE_TXS: usize = 4096;
const MAX_LEDGER_INLINE_ACCOUNTS: usize = 2048;
/// Maximum raw transaction size accepted on JSON-RPC `submit` (`1 MiB`).
const MAX_SUBMIT_TX_BYTES: usize = 1024 * 1024;
const MAX_SUBMIT_BATCH_TXS: usize = 256;

/// Off-loop decoded and cryptographically pre-verified `submit` payload handed to `NodeRuntime`.
pub(crate) struct PreverifiedSubmit {
    pub raw_tx: Vec<u8>,
    pub tx_blob_upper: String,
    pub tx_obj: xrpl_codec::STObject,
    pub tx_id: Hash256,
    pub tx_json: Value,
    pub fail_hard: bool,
    pub preverified_rules: Option<xrpl_tx_engine::Rules>,
}

/// Decodes `tx_blob`, builds `tx_json`, and (when `rules` is supplied) verifies stateless
/// cryptographic signatures off the `NodeRuntime` consensus event loop.
pub(crate) fn decode_and_preverify_submit(
    params: &Value,
    rules: Option<xrpl_tx_engine::Rules>,
) -> Result<PreverifiedSubmit, RpcError> {
    let api_version = crate::rpc::history::parse_api_version(params)?;
    let tx_blob_hex = params
        .get("tx_blob")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'tx_blob'."))?;
    if tx_blob_hex.is_empty() || !tx_blob_hex.len().is_multiple_of(2) {
        return Err(RpcError::invalid_params("Invalid tx_blob hex."));
    }
    if tx_blob_hex.len() > MAX_SUBMIT_TX_BYTES * 2 {
        return Err(RpcError::invalid_transaction(
            "Transaction blob exceeds maximum size.",
        ));
    }
    let raw_tx = hex::decode(tx_blob_hex)
        .map_err(|_| RpcError::invalid_params("Invalid hex in tx_blob."))?;
    let tx_obj = deserialize(&raw_tx)
        .map_err(|e| RpcError::invalid_transaction(format!("Invalid transaction: {e}")))?;
    let tx_id = transaction_id(&tx_obj)
        .map_err(|e| RpcError::invalid_transaction(format!("Invalid transaction ID: {e}")))?;
    let mut tx_json = stobject_to_json(&tx_obj)
        .map_err(|e| RpcError::invalid_transaction(format!("Invalid transaction JSON: {e}")))?;
    if let Some(m) = tx_json.as_object_mut() {
        m.insert("hash".to_owned(), Value::String(tx_id.to_string()));
    }
    if api_version >= 2 {
        crate::rpc::history::apply_v2_payment_deliver_max(&mut tx_json);
    }

    let fail_hard = params
        .get("fail_hard")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let apply_flags = if fail_hard {
        ApplyFlags::FAIL_HARD
    } else {
        ApplyFlags::NONE
    };
    let preverified_rules = rules.filter(|r| {
        xrpl_tx_engine::check_preflight_signatures(&tx_obj, apply_flags, r) == TER::TesSuccess
    });

    Ok(PreverifiedSubmit {
        tx_blob_upper: hex::encode_upper(&raw_tx),
        raw_tx,
        tx_obj,
        tx_id,
        tx_json,
        fail_hard,
        preverified_rules,
    })
}

/// Decodes and cryptographically pre-verifies a batch of `tx_blobs` in parallel via Rayon
/// off the `NodeRuntime` consensus event loop.
pub(crate) fn decode_and_preverify_submit_batch(
    params: &Value,
    rules: Option<xrpl_tx_engine::Rules>,
) -> Result<Vec<Result<PreverifiedSubmit, RpcError>>, RpcError> {
    use rayon::prelude::*;

    let _api_version = crate::rpc::history::parse_api_version(params)?;
    let blobs = params
        .get("tx_blobs")
        .and_then(Value::as_array)
        .ok_or_else(|| RpcError::invalid_params("Missing array field 'tx_blobs'."))?;
    if blobs.is_empty() {
        return Err(RpcError::invalid_params("'tx_blobs' must not be empty."));
    }
    if blobs.len() > MAX_SUBMIT_BATCH_TXS {
        return Err(RpcError::invalid_params(format!(
            "'tx_blobs' exceeds maximum batch size of {MAX_SUBMIT_BATCH_TXS}."
        )));
    }
    let fail_hard = params
        .get("fail_hard")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let apply_flags = if fail_hard {
        ApplyFlags::FAIL_HARD
    } else {
        ApplyFlags::NONE
    };
    Ok(crate::node::rpc_verify_pool().install(|| {
        blobs
            .par_iter()
            .map(|val| {
                let tx_blob_hex = val.as_str().ok_or_else(|| {
                    RpcError::invalid_params("Each entry in 'tx_blobs' must be a hex string.")
                })?;
                if tx_blob_hex.is_empty() || !tx_blob_hex.len().is_multiple_of(2) {
                    return Err(RpcError::invalid_params("Invalid tx_blob hex."));
                }
                if tx_blob_hex.len() > MAX_SUBMIT_TX_BYTES * 2 {
                    return Err(RpcError::invalid_transaction(
                        "Transaction blob exceeds maximum size.",
                    ));
                }
                let raw_tx = hex::decode(tx_blob_hex)
                    .map_err(|_| RpcError::invalid_params("Invalid hex in tx_blob."))?;
                let tx_obj = deserialize(&raw_tx).map_err(|e| {
                    RpcError::invalid_transaction(format!("Invalid transaction: {e}"))
                })?;
                let tx_id = transaction_id(&tx_obj).map_err(|e| {
                    RpcError::invalid_transaction(format!("Invalid transaction ID: {e}"))
                })?;
                let preverified_rules = if let Some(r) = rules.as_ref() {
                    let sig_ter =
                        xrpl_tx_engine::check_preflight_signatures(&tx_obj, apply_flags, r);
                    if sig_ter != TER::TesSuccess {
                        return Err(RpcError::invalid_transaction(format!(
                            "Signature verification failed: {}",
                            sig_ter.token()
                        )));
                    }
                    Some(r.clone())
                } else {
                    None
                };
                Ok(PreverifiedSubmit {
                    tx_blob_upper: String::new(),
                    raw_tx,
                    tx_obj,
                    tx_id,
                    tx_json: Value::Null,
                    fail_hard,
                    preverified_rules,
                })
            })
            .collect()
    }))
}

impl NodeRuntime {
    pub(crate) async fn handle_command(&mut self, cmd: NodeCommand) {
        match cmd {
            NodeCommand::ServerInfo(reply) => {
                let _ = reply.send(Ok(self.build_server_info(false).await));
            }
            NodeCommand::ServerState(reply) => {
                let _ = reply.send(Ok(self.build_server_state().await));
            }
            NodeCommand::ConsensusInfo(reply) => {
                let _ = reply.send(Ok(self.build_consensus_info()));
            }
            NodeCommand::Fee(reply) => {
                let _ = reply.send(Ok(self.build_fee_rpc()));
            }
            NodeCommand::Telemetry(reply) => {
                let snap = self.build_telemetry().await;
                let _ = reply.send(snap);
            }
            NodeCommand::Ledger { params, reply } => {
                self.dispatch_ledger_rpc(params, reply);
            }
            NodeCommand::LedgerCurrent(reply) => {
                let _ = reply.send(Ok(json!({
                    "status": "success",
                    "ledger_current_index": self.open_view.seq(),
                })));
            }
            NodeCommand::LedgerData { params, reply } => {
                let scan_permit = match crate::rpc::history::try_acquire_ledger_data_scan_permit() {
                    Ok(permit) => permit,
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        return;
                    }
                };
                match self.resolve_state_target(&params, "validated") {
                    Ok(ResolvedStateTarget::Bonneville(deferred)) => {
                        tokio::task::spawn_blocking(move || {
                            let _permit = scan_permit;
                            let res = match deferred.resolve() {
                                Some((header, snap, validated)) => {
                                    crate::rpc::history::ledger_data_from_snapshot_with_permit(
                                        &header, &snap, validated, &params,
                                    )
                                }
                                None => Err(RpcError::lgr_not_found("ledgerNotFound")),
                            };
                            let _ = reply.send(res);
                        });
                    }
                    Ok(ResolvedStateTarget::OpenView { .. }) => {
                        let _ = reply.send(Err(RpcError::lgr_not_found(
                            "ledger_data requires a closed ledger",
                        )));
                    }
                    Ok(ResolvedStateTarget::LegacySnapshot {
                        snap,
                        is_open,
                        validated: _,
                    }) => {
                        if is_open {
                            let _ = reply.send(Err(RpcError::lgr_not_found(
                                "ledger_data requires a closed ledger",
                            )));
                        } else {
                            tokio::task::spawn_blocking(move || {
                                let _permit = scan_permit;
                                let _ = reply.send(crate::rpc::history::ledger_data_with_permit(
                                    &snap, &params,
                                ));
                            });
                        }
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            NodeCommand::LedgerEntry { params, reply } => {
                self.dispatch_state_rpc(
                    params,
                    "validated",
                    reply,
                    crate::rpc::history::ledger_entry_from_snapshot,
                    crate::rpc::history::ledger_entry_from_view,
                    |snap, _, _, p| crate::rpc::history::ledger_entry(snap, p),
                );
            }
            NodeCommand::Tx { params, reply } => {
                let network_id = self.ledger_mgr.network_id().unwrap_or(0);
                let validated_in_range = match crate::rpc::history::tx_lookup_validated_hashes(
                    &self.ledger_mgr,
                    &params,
                ) {
                    Ok(v) => v,
                    Err(err) => {
                        let _ = reply.send(Err(err));
                        return;
                    }
                };
                let store = self.ledger_mgr.tx_store();
                let cache = std::sync::Arc::clone(&self.recent_tx_cache);
                if validated_in_range.is_empty() {
                    let _ = reply.send(crate::rpc::history::tx_lookup_from_store(
                        network_id,
                        store.as_ref(),
                        &[],
                        cache.as_ref(),
                        &params,
                    ));
                    return;
                }
                for (hash, hdr, tx_map) in self.ledger_mgr.pending_persist_validated_pairs() {
                    if validated_in_range.iter().any(|&(s, _)| s == hdr.ledger_seq) {
                        cache.insert_if_absent(hash, hdr, tx_map);
                    }
                }
                tokio::task::spawn_blocking(move || {
                    let _ = reply.send(crate::rpc::history::tx_lookup_from_store(
                        network_id,
                        store.as_ref(),
                        &validated_in_range,
                        cache.as_ref(),
                        &params,
                    ));
                });
            }
            NodeCommand::AccountTx { params, reply } => {
                let bounds = self.ledger_mgr.validated_seq_bounds();
                let (start, end) =
                    match crate::rpc::history::parse_account_tx_range(bounds, &params) {
                        Ok(range) => range,
                        Err(err) => {
                            let _ = reply.send(Err(err));
                            return;
                        }
                    };
                let network_id = self.ledger_mgr.network_id().unwrap_or(0);
                let store = self.ledger_mgr.tx_store();
                let cache = std::sync::Arc::clone(&self.recent_tx_cache);
                let validated_in_range = self.ledger_mgr.validated_hashes_in_range(start, end);
                for (hash, hdr, tx_map) in self.ledger_mgr.pending_persist_validated_pairs() {
                    if (start..=end).contains(&hdr.ledger_seq) {
                        cache.insert_if_absent(hash, hdr, tx_map);
                    }
                }
                tokio::task::spawn_blocking(move || {
                    let _ = reply.send(crate::rpc::history::account_tx_from_store_with_bounds(
                        network_id,
                        store.as_ref(),
                        cache.as_ref(),
                        bounds,
                        &validated_in_range,
                        &params,
                    ));
                });
            }
            NodeCommand::AccountInfo { params, reply } => {
                let include_queue = match crate::rpc::history::validate_account_info_queue(&params)
                {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        return;
                    }
                };
                let default_label = if include_queue {
                    "current"
                } else {
                    "validated"
                };
                self.dispatch_state_rpc(
                    params,
                    default_label,
                    reply,
                    crate::rpc::history::account_info_from_snapshot,
                    crate::rpc::history::account_info_from_view,
                    crate::rpc::history::account_info_from_legacy_snapshot,
                );
            }
            NodeCommand::AccountObjects { params, reply } => {
                let dir_permit = match crate::rpc::niche::try_acquire_directory_scan_permit() {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        return;
                    }
                };
                self.dispatch_state_rpc_with_dir_permit(
                    params,
                    "validated",
                    reply,
                    Some(dir_permit),
                    crate::rpc::history::account_objects_from_snapshot,
                    crate::rpc::history::account_objects_from_view,
                    |snap, _, _, p| crate::rpc::history::account_objects(snap, p),
                );
            }
            NodeCommand::AccountLines { params, reply } => {
                let dir_permit = match crate::rpc::niche::try_acquire_directory_scan_permit() {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        return;
                    }
                };
                self.dispatch_state_rpc_with_dir_permit(
                    params,
                    "validated",
                    reply,
                    Some(dir_permit),
                    crate::rpc::history::account_lines_from_snapshot,
                    crate::rpc::history::account_lines_from_view,
                    |snap, _, _, p| crate::rpc::history::account_lines(snap, p),
                );
            }
            NodeCommand::BookOffers { params, reply } => {
                self.dispatch_state_rpc(
                    params,
                    "validated",
                    reply,
                    crate::rpc::history::book_offers_from_snapshot,
                    crate::rpc::history::book_offers_from_view,
                    |snap, _, _, p| crate::rpc::history::book_offers(snap, p),
                );
            }
            NodeCommand::Simulate { params, reply } => {
                if let Err(e) = crate::rpc::simulate::validate_simulate_tx_blob_cap(&params) {
                    let _ = reply.send(Err(e));
                    return;
                }
                let sim_permit = match crate::rpc::simulate::acquire_simulate_permit() {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        return;
                    }
                };
                match self.resolve_state_target(&params, "validated") {
                    Ok(ResolvedStateTarget::Bonneville(deferred)) => {
                        let fallback_rules = self.ledger_mgr.rules();
                        let fees = self.ledger_mgr.fees();
                        let network_id = self.cfg.network_id;
                        tokio::task::spawn_blocking(move || {
                            let result = match deferred.resolve() {
                                Some((header, snap, validated)) => {
                                    let rules =
                                        crate::ledger_store::LedgerManager::rules_for_state_snapshot(
                                            &snap,
                                        )
                                        .unwrap_or(fallback_rules);
                                    crate::rpc::simulate::simulate_from_snapshot_with_permit(
                                        &header,
                                        snap,
                                        rules,
                                        fees,
                                        network_id,
                                        validated,
                                        &params,
                                        &sim_permit,
                                    )
                                }
                                None => Err(RpcError::lgr_not_found("ledgerNotFound")),
                            };
                            let _ = reply.send(result);
                        });
                    }
                    Ok(ResolvedStateTarget::OpenView { view, header }) => {
                        let network_id = self.cfg.network_id;
                        tokio::task::spawn_blocking(move || {
                            let mut sim_view = (*view).clone();
                            let result = crate::rpc::simulate::simulate_on_view_with_permit(
                                &mut sim_view,
                                &header,
                                true,
                                false,
                                network_id,
                                &params,
                                &sim_permit,
                            );
                            let _ = reply.send(result);
                        });
                    }
                    Ok(ResolvedStateTarget::LegacySnapshot {
                        snap,
                        is_open,
                        validated,
                    }) => {
                        let rules = self
                            .ledger_mgr
                            .rules_for_snapshot(&snap)
                            .unwrap_or_else(|_| self.ledger_mgr.rules());
                        let fees = self.ledger_mgr.fees();
                        let network_id = self.cfg.network_id;
                        tokio::task::spawn_blocking(move || {
                            let result =
                                crate::rpc::simulate::simulate_from_ledger_snapshot_with_permit(
                                    &snap,
                                    is_open,
                                    validated,
                                    rules,
                                    fees,
                                    network_id,
                                    &params,
                                    &sim_permit,
                                );
                            let _ = reply.send(result);
                        });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            NodeCommand::RipplePathFind { params, reply } => {
                let pf_permit = match crate::rpc::pathfind::acquire_pathfind_permit() {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        return;
                    }
                };
                match self.resolve_state_target(&params, "validated") {
                    Ok(ResolvedStateTarget::Bonneville(deferred)) => {
                        let fallback_rules = self.ledger_mgr.rules();
                        let fees = self.ledger_mgr.fees();
                        tokio::task::spawn_blocking(move || {
                            let result = match deferred.resolve() {
                                Some((header, snap, validated)) => {
                                    let rules =
                                        crate::ledger_store::LedgerManager::rules_for_state_snapshot(
                                            &snap,
                                        )
                                        .unwrap_or(fallback_rules);
                                    crate::rpc::pathfind::ripple_path_find_from_snapshot_with_permit(
                                        &header, snap, rules, fees, validated, &params, &pf_permit,
                                    )
                                }
                                None => Err(RpcError::lgr_not_found("ledgerNotFound")),
                            };
                            let _ = reply.send(result);
                        });
                    }
                    Ok(ResolvedStateTarget::OpenView { view, header }) => {
                        tokio::task::spawn_blocking(move || {
                            let result = crate::rpc::pathfind::ripple_path_find_on_view_with_permit(
                                &view, &header, true, false, &params, &pf_permit,
                            );
                            let _ = reply.send(result);
                        });
                    }
                    Ok(ResolvedStateTarget::LegacySnapshot {
                        snap,
                        is_open,
                        validated,
                    }) => {
                        let rules = self
                            .ledger_mgr
                            .rules_for_snapshot(&snap)
                            .unwrap_or_else(|_| self.ledger_mgr.rules());
                        let fees = self.ledger_mgr.fees();
                        tokio::task::spawn_blocking(move || {
                            let result =
                                crate::rpc::pathfind::ripple_path_find_from_ledger_snapshot_with_permit(
                                    &snap, is_open, validated, rules, fees, &params, &pf_permit,
                                );
                            let _ = reply.send(result);
                        });
                    }
                    Err(e) => {
                        drop(pf_permit);
                        let _ = reply.send(Err(e));
                    }
                }
            }
            NodeCommand::NicheRpc {
                method,
                params,
                reply,
            } => {
                let scan_permit = if matches!(
                    method.as_str(),
                    "gateway_balances" | "account_currencies" | "noripple_check"
                ) {
                    match crate::rpc::niche::try_acquire_gateway_scan_permit() {
                        Ok(p) => Some(p),
                        Err(e) => {
                            let _ = reply.send(Err(e));
                            return;
                        }
                    }
                } else {
                    None
                };
                let dir_permit = if crate::rpc::niche::is_directory_scan_method(method.as_str()) {
                    match crate::rpc::niche::try_acquire_directory_scan_permit() {
                        Ok(p) => Some(p),
                        Err(e) => {
                            drop(scan_permit);
                            let _ = reply.send(Err(e));
                            return;
                        }
                    }
                } else {
                    None
                };
                match self.resolve_state_target(&params, "validated") {
                    Ok(ResolvedStateTarget::Bonneville(deferred)) => {
                        let fallback_rules = self.ledger_mgr.rules();
                        let fees = self.ledger_mgr.fees();
                        tokio::task::spawn_blocking(move || {
                            let result = crate::rpc::niche::with_optional_gateway_scan_permit(
                                scan_permit,
                                || {
                                    crate::rpc::niche::with_optional_directory_scan_permit(
                                        dir_permit,
                                        || match deferred.resolve() {
                                            Some((header, snap, validated)) => {
                                                let rules =
                                                    crate::ledger_store::LedgerManager::rules_for_state_snapshot(
                                                        &snap,
                                                    )
                                                    .unwrap_or(fallback_rules);
                                                crate::rpc::niche::run_niche_from_snapshot(
                                                    &method, &header, snap, rules, fees, validated,
                                                    &params,
                                                )
                                            }
                                            None => Err(RpcError::lgr_not_found("ledgerNotFound")),
                                        },
                                    )
                                },
                            );
                            let _ = reply.send(result);
                        });
                    }
                    Ok(ResolvedStateTarget::OpenView { view, header }) => {
                        tokio::task::spawn_blocking(move || {
                            let result = crate::rpc::niche::with_optional_gateway_scan_permit(
                                scan_permit,
                                || {
                                    crate::rpc::niche::with_optional_directory_scan_permit(
                                        dir_permit,
                                        || {
                                            crate::rpc::niche::run_niche_on_view(
                                                &method, &view, &header, true, false, &params,
                                            )
                                        },
                                    )
                                },
                            );
                            let _ = reply.send(result);
                        });
                    }
                    Ok(ResolvedStateTarget::LegacySnapshot {
                        snap,
                        is_open,
                        validated,
                    }) => {
                        let rules = self
                            .ledger_mgr
                            .rules_for_snapshot(&snap)
                            .unwrap_or_else(|_| self.ledger_mgr.rules());
                        let fees = self.ledger_mgr.fees();
                        tokio::task::spawn_blocking(move || {
                            let result = crate::rpc::niche::with_optional_gateway_scan_permit(
                                scan_permit,
                                || {
                                    crate::rpc::niche::with_optional_directory_scan_permit(
                                        dir_permit,
                                        || {
                                            let view = OpenView::from_maps(
                                                snap.header.clone(),
                                                snap.state_map.clone(),
                                                snap.tx_map.clone(),
                                                rules,
                                                fees,
                                                true,
                                            );
                                            crate::rpc::niche::run_niche_on_view(
                                                &method,
                                                &view,
                                                &snap.header,
                                                is_open,
                                                validated,
                                                &params,
                                            )
                                        },
                                    )
                                },
                            );
                            let _ = reply.send(result);
                        });
                    }
                    Err(e) => {
                        drop(dir_permit);
                        drop(scan_permit);
                        let _ = reply.send(Err(e));
                    }
                }
            }
            NodeCommand::SubmitMultisigned { params, reply } => {
                let res = if self.bootstrap.is_some() {
                    Err(RpcError::lgr_not_found("Waiting for the bootstrap ledger"))
                } else {
                    match params.get("tx_json") {
                        Some(tx_val) if tx_val.is_object() => {
                            if let Err(e) = validate_submit_multisigned_tx_json(tx_val) {
                                Err(e)
                            } else {
                                match xrpl_codec::stobject_from_json(tx_val)
                                    .and_then(|o| xrpl_codec::serialize(&o))
                                {
                                    Ok(raw) => {
                                        let mut fwd = serde_json::Map::new();
                                        fwd.insert(
                                            "tx_blob".to_owned(),
                                            Value::String(hex::encode_upper(raw)),
                                        );
                                        if let Some(fh) = params.get("fail_hard") {
                                            fwd.insert("fail_hard".to_owned(), fh.clone());
                                        }
                                        self.handle_submit_rpc(&Value::Object(fwd)).await
                                    }
                                    Err(e) => Err(RpcError::invalid_transaction(format!(
                                        "Invalid tx_json: {e}"
                                    ))),
                                }
                            }
                        }
                        _ => Err(RpcError::invalid_params("Missing field 'tx_json'.")),
                    }
                };
                let _ = reply.send(res);
            }
            NodeCommand::Submit { params, reply } => {
                let res = if self.bootstrap.is_some() {
                    Err(RpcError::lgr_not_found("Waiting for the bootstrap ledger"))
                } else {
                    self.handle_submit_rpc(&params).await
                };
                let _ = reply.send(res);
            }
            NodeCommand::SubmitPreverified { submit, reply } => {
                let res = if self.bootstrap.is_some() {
                    Err(RpcError::lgr_not_found("Waiting for the bootstrap ledger"))
                } else {
                    self.handle_submit_preverified(*submit).await
                };
                let _ = reply.send(res);
            }
            NodeCommand::SubmitBatchPreverified { items, reply } => {
                if self.bootstrap.is_some() {
                    let _ = reply.send(Err(RpcError::lgr_not_found(
                        "Waiting for the bootstrap ledger",
                    )));
                } else {
                    let total = items.len();
                    let batch = crate::node::PendingSubmitBatch {
                        total,
                        remaining: std::collections::VecDeque::from(items),
                        results: Vec::with_capacity(total),
                        accepted_count: 0,
                        applied_count: 0,
                        reply,
                    };
                    self.step_submit_batch(batch).await;
                }
            }
            NodeCommand::Feature { params, reply } => {
                let _ = reply.send(self.handle_feature_rpc(&params));
            }
            NodeCommand::Manifest { params, reply } => {
                let _ = reply.send(self.handle_manifest_rpc(&params));
            }
            NodeCommand::ConnectPeer { addr, reply } => {
                let res = self
                    .overlay
                    .connect(addr)
                    .await
                    .map_err(ValidatorError::from);
                let _ = reply.send(res);
            }
        }
    }

    fn dispatch_state_rpc(
        &mut self,
        params: Value,
        default_label: &str,
        reply: tokio::sync::oneshot::Sender<Result<Value, RpcError>>,
        on_bonneville: fn(
            &xrpl_shamap::LedgerHeader,
            &xrpl_bonneville::StateSnapshot,
            bool,
            &Value,
        ) -> Result<Value, RpcError>,
        on_view: fn(&xrpl_tx_engine::OpenView, &Value) -> Result<Value, RpcError>,
        on_legacy: fn(
            &xrpl_nodestore::LedgerSnapshot,
            bool,
            bool,
            &Value,
        ) -> Result<Value, RpcError>,
    ) {
        self.dispatch_state_rpc_with_dir_permit(
            params,
            default_label,
            reply,
            None,
            on_bonneville,
            on_view,
            on_legacy,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_state_rpc_with_dir_permit(
        &mut self,
        params: Value,
        default_label: &str,
        reply: tokio::sync::oneshot::Sender<Result<Value, RpcError>>,
        dir_permit: Option<crate::rpc::niche::DirectoryScanPermit>,
        on_bonneville: fn(
            &xrpl_shamap::LedgerHeader,
            &xrpl_bonneville::StateSnapshot,
            bool,
            &Value,
        ) -> Result<Value, RpcError>,
        on_view: fn(&xrpl_tx_engine::OpenView, &Value) -> Result<Value, RpcError>,
        on_legacy: fn(
            &xrpl_nodestore::LedgerSnapshot,
            bool,
            bool,
            &Value,
        ) -> Result<Value, RpcError>,
    ) {
        match self.resolve_state_target(&params, default_label) {
            Ok(ResolvedStateTarget::Bonneville(deferred)) => {
                tokio::task::spawn_blocking(move || {
                    let res =
                        crate::rpc::niche::with_optional_directory_scan_permit(dir_permit, || {
                            match deferred.resolve() {
                                Some((header, snap, validated)) => {
                                    on_bonneville(&header, &snap, validated, &params)
                                }
                                None => Err(RpcError::lgr_not_found("ledgerNotFound")),
                            }
                        });
                    let _ = reply.send(res);
                });
            }
            Ok(ResolvedStateTarget::OpenView { view, .. }) => {
                tokio::task::spawn_blocking(move || {
                    let res =
                        crate::rpc::niche::with_optional_directory_scan_permit(dir_permit, || {
                            on_view(&view, &params)
                        });
                    let _ = reply.send(res);
                });
            }
            Ok(ResolvedStateTarget::LegacySnapshot {
                snap,
                is_open,
                validated,
            }) => {
                tokio::task::spawn_blocking(move || {
                    let res =
                        crate::rpc::niche::with_optional_directory_scan_permit(dir_permit, || {
                            on_legacy(&snap, is_open, validated, &params)
                        });
                    let _ = reply.send(res);
                });
            }
            Err(e) => {
                drop(dir_permit);
                let _ = reply.send(Err(e));
            }
        }
    }

    async fn build_server_info(&mut self, is_admin: bool) -> Value {
        let peers = self.overlay.peer_count().await;
        let (val_seq, val_hash) = self.ledger_mgr.validated();
        let fees = self.ledger_mgr.fees();
        let cinfo = self.engine.consensus_info();
        let server_state = self.server_state_str(peers, val_seq);

        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let time_iso = crate::rpc::history::unix_secs_to_iso(now_unix);
        let uptime_s = self.boot_instant.elapsed().as_secs();
        let state_dur_us = self.boot_instant.elapsed().as_micros().to_string();
        let published_ledger = if val_seq > 0 {
            json!(val_seq)
        } else {
            json!("none")
        };

        const LOAD_BASE: u64 = 256;
        let fm = self.tx_queue.metrics(&self.open_view);
        let ref_level = fm.reference_level.max(1);
        let load_factor_server = LOAD_BASE;
        let load_factor_fee_esc =
            u64::try_from(fm.open_ledger_level.saturating_mul(u128::from(LOAD_BASE)) / ref_level)
                .unwrap_or(u64::MAX);
        let load_factor = load_factor_server.max(load_factor_fee_esc);

        let mut info = json!({
            "build_version": format!("challenger-{}", env!("CARGO_PKG_VERSION")),
            "complete_ledgers": self.ledger_mgr.complete_ledgers(),
            "hostid": "xrpl-validator",
            "io_latency_ms": 0,
            "jq_trans_overflow": "0",
            "last_close": {
                "converge_time_s": (cinfo.prev_round_ms as f64) / 1000.0,
                "proposers": cinfo.prev_proposers,
            },
            "load_factor": (load_factor as f64) / (LOAD_BASE as f64),
            "load_factor_server": (load_factor_server as f64) / (LOAD_BASE as f64),
            "network_id": self.cfg.network_id.unwrap_or(0),
            "peer_disconnects": "0",
            "peer_disconnects_resources": "0",
            "peers": peers,
            "pubkey_node": self.cfg.node_public_key.to_base58(),
            "published_ledger": published_ledger,
            "server_state": server_state,
            "server_state_duration_us": state_dur_us,
            "time": time_iso,
            "uptime": uptime_s,
            "validation_quorum": self.engine.validation_tracker().quorum(),
        });

        if let Some(obj) = info.as_object_mut() {
            if is_admin {
                let pubkey_validator = self
                    .cfg
                    .validator_keys
                    .as_ref()
                    .map(|vk| vk.public_key.to_base58())
                    .or_else(|| {
                        if self.cfg.standalone {
                            Some(self.cfg.node_public_key.to_base58())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| "none".to_owned());
                obj.insert(
                    "pubkey_validator".to_owned(),
                    Value::String(pubkey_validator),
                );
            }
            if fm.open_ledger_level != fm.reference_level {
                obj.insert(
                    "load_factor_fee_escalation".to_owned(),
                    json!((fm.open_ledger_level as f64) / (ref_level as f64)),
                );
            }
            if fm.minimum_level != fm.reference_level {
                obj.insert(
                    "load_factor_fee_queue".to_owned(),
                    json!((fm.minimum_level as f64) / (ref_level as f64)),
                );
            }
            if val_seq > 0 {
                let close_time = self
                    .ledger_mgr
                    .get_header(&val_hash)
                    .map_or(0, |h| h.close_time);
                obj.insert(
                    "validated_ledger".to_owned(),
                    json!({
                        "age": self.now_s().saturating_sub(close_time),
                        "base_fee_xrp": (fees.base_drops as f64) / 1_000_000.0,
                        "hash": val_hash.to_string(),
                        "reserve_base_xrp": (fees.reserve_base_drops as f64) / 1_000_000.0,
                        "reserve_inc_xrp": (fees.reserve_increment_drops as f64) / 1_000_000.0,
                        "seq": val_seq,
                    }),
                );
            } else {
                let (lcl_seq, lcl_hash) = self.ledger_mgr.lcl();
                if lcl_seq > 0 {
                    let close_time = self
                        .ledger_mgr
                        .get_header(&lcl_hash)
                        .map_or(0, |h| h.close_time);
                    obj.insert(
                        "closed_ledger".to_owned(),
                        json!({
                            "age": self.now_s().saturating_sub(close_time),
                            "base_fee_xrp": (fees.base_drops as f64) / 1_000_000.0,
                            "hash": lcl_hash.to_string(),
                            "reserve_base_xrp": (fees.reserve_base_drops as f64) / 1_000_000.0,
                            "reserve_inc_xrp": (fees.reserve_increment_drops as f64) / 1_000_000.0,
                            "seq": lcl_seq,
                        }),
                    );
                }
            }
        }

        json!({
            "status": "success",
            "info": info,
        })
    }

    async fn build_server_state(&mut self) -> Value {
        let peers = self.overlay.peer_count().await;
        let (val_seq, val_hash) = self.ledger_mgr.validated();
        let fees = self.ledger_mgr.fees();
        let cinfo = self.engine.consensus_info();
        let server_state = self.server_state_str(peers, val_seq);
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let time_iso = crate::rpc::history::unix_secs_to_iso(now_unix);
        let uptime_s = self.boot_instant.elapsed().as_secs();
        let state_dur_us = self.boot_instant.elapsed().as_micros().to_string();
        let published_ledger = if val_seq > 0 {
            json!(val_seq)
        } else {
            json!("none")
        };

        const LOAD_BASE: u64 = 256;
        let fm = self.tx_queue.metrics(&self.open_view);
        let ref_level = fm.reference_level.max(1);
        let load_factor_server = LOAD_BASE;
        let load_factor_fee_esc =
            u64::try_from(fm.open_ledger_level.saturating_mul(u128::from(LOAD_BASE)) / ref_level)
                .unwrap_or(u64::MAX);
        let load_factor = load_factor_server
            .max(load_factor_fee_esc)
            .min(u64::from(u32::MAX));
        let clip_u32 = |v: u128| {
            u64::try_from(v)
                .unwrap_or(u64::from(u32::MAX))
                .min(u64::from(u32::MAX))
        };

        let mut state = json!({
            "build_version": format!("challenger-{}", env!("CARGO_PKG_VERSION")),
            "complete_ledgers": self.ledger_mgr.complete_ledgers(),
            "io_latency_ms": 0,
            "jq_trans_overflow": "0",
            "last_close": {
                "converge_time": cinfo.prev_round_ms,
                "proposers": cinfo.prev_proposers,
            },
            "load_base": LOAD_BASE,
            "load_factor": load_factor,
            "load_factor_fee_escalation": clip_u32(fm.open_ledger_level),
            "load_factor_fee_queue": clip_u32(fm.minimum_level),
            "load_factor_fee_reference": clip_u32(fm.reference_level),
            "load_factor_server": load_factor_server,
            "network_id": self.cfg.network_id.unwrap_or(0),
            "peer_disconnects": "0",
            "peer_disconnects_resources": "0",
            "peers": peers,
            "pubkey_node": self.cfg.node_public_key.to_base58(),
            "published_ledger": published_ledger,
            "server_state": server_state,
            "server_state_duration_us": state_dur_us,
            "time": time_iso,
            "uptime": uptime_s,
            "validation_quorum": self.engine.validation_tracker().quorum(),
        });

        if let Some(obj) = state.as_object_mut() {
            if val_seq > 0 {
                let close_time = self
                    .ledger_mgr
                    .get_header(&val_hash)
                    .map_or(0, |h| h.close_time);
                obj.insert(
                    "validated_ledger".to_owned(),
                    json!({
                        "base_fee": fees.base_drops,
                        "close_time": close_time,
                        "hash": val_hash.to_string(),
                        "reserve_base": fees.reserve_base_drops,
                        "reserve_inc": fees.reserve_increment_drops,
                        "seq": val_seq,
                    }),
                );
            } else {
                let (lcl_seq, lcl_hash) = self.ledger_mgr.lcl();
                if lcl_seq > 0 {
                    let close_time = self
                        .ledger_mgr
                        .get_header(&lcl_hash)
                        .map_or(0, |h| h.close_time);
                    obj.insert(
                        "closed_ledger".to_owned(),
                        json!({
                            "base_fee": fees.base_drops,
                            "close_time": close_time,
                            "hash": lcl_hash.to_string(),
                            "reserve_base": fees.reserve_base_drops,
                            "reserve_inc": fees.reserve_increment_drops,
                            "seq": lcl_seq,
                        }),
                    );
                }
            }
        }

        json!({
            "status": "success",
            "state": state,
        })
    }

    fn build_fee_rpc(&self) -> Value {
        let m = self.tx_queue.metrics(&self.open_view);
        json!({
            "status": "success",
            "current_ledger_size": m.current_ledger_size.to_string(),
            "current_queue_size": m.current_queue_size.to_string(),
            "expected_ledger_size": m.expected_ledger_size.to_string(),
            "max_queue_size": m.max_queue_size.to_string(),
            "ledger_current_index": self.open_view.seq(),
            "drops": {
                "base_fee": m.base_fee.to_string(),
                "median_fee": m.median_fee.to_string(),
                "minimum_fee": m.minimum_fee.to_string(),
                "open_ledger_fee": m.open_ledger_fee.to_string(),
            },
            "levels": {
                "median_level": m.median_level.to_string(),
                "minimum_level": m.minimum_level.to_string(),
                "open_ledger_level": m.open_ledger_level.to_string(),
                "reference_level": m.reference_level.to_string(),
            },
        })
    }

    pub(crate) fn build_consensus_info(&self) -> Value {
        let cinfo = self.engine.consensus_info();
        let (val_seq, _) = self.ledger_mgr.validated();
        json!({
            "status": "success",
            "info": {
                "phase": cinfo.phase.to_string(),
                "mode": cinfo.mode.to_string(),
                "proposing": cinfo.proposing,
                "proposers": cinfo.peer_proposals,
                "peer_proposals": cinfo.peer_proposals,
                "previous_proposers": cinfo.prev_proposers,
                "synched": cinfo.synched,
                "validating": cinfo.proposing && cinfo.synched,
                "ledger_seq": cinfo.ledger_seq,
                "prev_ledger_hash": cinfo.prev_ledger_hash.to_string(),
                "propose_seq": cinfo.propose_seq,
                "disputed_txs": cinfo.disputed_txs,
                "close_granularity": cinfo.close_resolution,
                "close_resolution": cinfo.close_resolution,
                "have_time_consensus": cinfo.have_time_consensus,
                "converge_percent": cinfo.converge_percent,
                "previous_mseconds": cinfo.prev_round_ms,
                "validated_ledger_seq": val_seq,
            }
        })
    }

    /// Resolves a closed/historical ledger directly to a lock-free Bonneville `StateSnapshot`
    /// so read-only RPCs (`ledger_entry`, `book_offers`, `account_info`, etc.) can execute
    /// off-loop without hydrating a full `SHAMap`.
    fn try_resolve_bonneville_snapshot(
        &self,
        params: &Value,
        default_label: &str,
    ) -> Option<crate::ledger_store::DeferredBonnevilleSnapshot> {
        let has_hash = params.get("ledger_hash").is_some();
        let has_index = params.get("ledger_index").is_some();
        if has_hash && has_index {
            return None;
        }
        let (hash, expected_seq, validated) = if let Some(hash_val) = params.get("ledger_hash") {
            let hash_str = hash_val.as_str()?;
            let hash: Hash256 = hash_str.parse().ok()?;
            (hash, None, self.ledger_mgr.is_known_validated_hash(&hash))
        } else {
            let resolve_seq = |seq: u32| {
                let hash = self.ledger_mgr.hash_for_seq(seq)?;
                Some((hash, Some(seq), self.ledger_mgr.is_seq_validated(seq)))
            };
            match params.get("ledger_index") {
                None | Some(Value::Null) => match default_label {
                    "validated" => {
                        let (seq, hash) = self.ledger_mgr.validated();
                        (hash, Some(seq), true)
                    }
                    "closed" => {
                        let (seq, hash) = self.ledger_mgr.lcl();
                        (hash, Some(seq), self.ledger_mgr.is_seq_validated(seq))
                    }
                    _ => return None,
                },
                Some(Value::Number(num)) => {
                    let seq = u32::try_from(num.as_u64()?).ok()?;
                    resolve_seq(seq)?
                }
                Some(Value::String(s)) => {
                    if let Ok(seq) = s.parse::<u32>() {
                        resolve_seq(seq)?
                    } else if s == "validated" {
                        let (seq, hash) = self.ledger_mgr.validated();
                        (hash, Some(seq), true)
                    } else if s == "closed" {
                        let (seq, hash) = self.ledger_mgr.lcl();
                        (hash, Some(seq), self.ledger_mgr.is_seq_validated(seq))
                    } else {
                        return None;
                    }
                }
                Some(_) => return None,
            }
        };
        self.ledger_mgr
            .deferred_state_snapshot_for_hash(hash, expected_seq, validated)
    }

    /// Resolves a state-backed RPC target without synchronous consensus-loop disk I/O or
    /// full-state `SHAMap` hydration on Bonneville-backed nodes:
    /// - `"current"` returns a shallow clone of `self.open_view` (preserving the live
    ///   Bonneville backing + dirty open-ledger overlay).
    /// - Closed/historical ledgers return a lock-free Bonneville `StateSnapshot` when
    ///   retained, or fail fast with `lgrNotFound` under `uses_bonneville_only_state()`.
    fn resolve_state_target(
        &mut self,
        params: &Value,
        default_label: &str,
    ) -> Result<ResolvedStateTarget, RpcError> {
        let has_hash = params.get("ledger_hash").is_some();
        let has_index = params.get("ledger_index").is_some();
        if has_hash && has_index {
            return Err(RpcError::invalid_params(
                "cannot specify both ledger_hash and ledger_index",
            ));
        }

        let is_current = if let Some(hash_val) = params.get("ledger_hash") {
            let hash_str = hash_val
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("ledger_hash must be a string"))?;
            let _: Hash256 = hash_str
                .parse()
                .map_err(|_| RpcError::invalid_params("malformed ledger_hash"))?;
            false
        } else {
            match params.get("ledger_index") {
                None | Some(Value::Null) => default_label == "current",
                Some(Value::String(s)) => {
                    if let Ok(seq) = s.parse::<u32>() {
                        if seq == 0 {
                            return Err(RpcError::lgr_idx_malformed("ledger_index 0 is invalid"));
                        }
                        false
                    } else {
                        match s.as_str() {
                            "current" => true,
                            "validated" | "closed" => false,
                            other => {
                                return Err(RpcError::lgr_idx_malformed(format!(
                                    "unknown ledger_index `{other}`"
                                )));
                            }
                        }
                    }
                }
                Some(Value::Number(num)) => {
                    let seq_u64 = num
                        .as_u64()
                        .ok_or_else(|| RpcError::lgr_idx_malformed("ledger_index must be >= 0"))?;
                    let seq = u32::try_from(seq_u64).map_err(|_| {
                        RpcError::lgr_idx_malformed("ledger_index out of u32 range")
                    })?;
                    if seq == 0 {
                        return Err(RpcError::lgr_idx_malformed("ledger_index 0 is invalid"));
                    }
                    false
                }
                Some(_) => return Err(RpcError::lgr_idx_malformed("invalid ledger_index type")),
            }
        };

        if is_current {
            return Ok(ResolvedStateTarget::OpenView {
                view: self.cached_open_view_snapshot(),
                header: self.open_view.header().clone(),
            });
        }

        if let Some(deferred) = self.try_resolve_bonneville_snapshot(params, default_label) {
            return Ok(ResolvedStateTarget::Bonneville(deferred));
        }

        if self.ledger_mgr.uses_bonneville_only_state() {
            return Err(RpcError::lgr_not_found("ledgerNotFound"));
        }

        let (snap, is_open, validated) = self.resolve_target_ledger(params, default_label)?;
        Ok(ResolvedStateTarget::LegacySnapshot {
            snap,
            is_open,
            validated,
        })
    }

    pub(crate) fn cached_open_view_snapshot(&mut self) -> Arc<OpenView> {
        self.cached_open_view_snapshot_at(Instant::now())
    }

    pub(crate) fn cached_open_view_snapshot_at(&mut self, now: Instant) -> Arc<OpenView> {
        let key = open_view_cache_key(&self.open_view, self.open_view_epoch);
        let current_seq = self.open_view.header().ledger_seq;
        if let Some(cached) = &self.open_view_snapshot_cache {
            if cached.key == key {
                return Arc::clone(&cached.view);
            }
            // Coalesce rapid per-tx `open_view_epoch` bumps within the same ledger sequence
            // so public `ledger_index="current"` bursts never trigger per-tx O(N)
            // `OpenView::clone()` on the consensus event loop.
            if cached.ledger_seq == current_seq
                && now.saturating_duration_since(cached.captured_at) < OPEN_VIEW_SNAPSHOT_THROTTLE
            {
                return Arc::clone(&cached.view);
            }
        }
        let snap = Arc::new(self.open_view.clone());
        self.open_view_snapshot_cache = Some(crate::node::CachedOpenViewSnapshot {
            key,
            ledger_seq: current_seq,
            captured_at: now,
            view: Arc::clone(&snap),
        });
        snap
    }

    fn resolve_target_ledger(
        &mut self,
        params: &Value,
        default_label: &str,
    ) -> Result<(LedgerSnapshot, bool, bool), RpcError> {
        let has_hash = params.get("ledger_hash").is_some();
        let has_index = params.get("ledger_index").is_some();
        if has_hash && has_index {
            return Err(RpcError::invalid_params(
                "cannot specify both ledger_hash and ledger_index",
            ));
        }

        if let Some(hash_val) = params.get("ledger_hash") {
            let hash_str = hash_val
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("ledger_hash must be a string"))?;
            let hash: Hash256 = hash_str
                .parse()
                .map_err(|_| RpcError::invalid_params("malformed ledger_hash"))?;
            let snap = self
                .ledger_mgr
                .get_snapshot(&hash)
                .map_err(|e| RpcError::lgr_not_found(e.to_string()))?
                .ok_or_else(|| RpcError::lgr_not_found("ledgerNotFound"))?;
            let validated = snap.header.validated;
            return Ok((snap, false, validated));
        }

        let idx_val = params.get("ledger_index");
        match idx_val {
            None => self.resolve_shortcut(default_label),
            Some(Value::String(s)) => {
                if let Ok(seq) = s.parse::<u32>() {
                    self.resolve_seq_snapshot(seq)
                } else {
                    self.resolve_shortcut(s)
                }
            }
            Some(Value::Number(num)) => {
                if let Some(seq_u64) = num.as_u64() {
                    let seq = u32::try_from(seq_u64).map_err(|_| {
                        RpcError::lgr_idx_malformed("ledger_index out of u32 range")
                    })?;
                    self.resolve_seq_snapshot(seq)
                } else {
                    Err(RpcError::lgr_idx_malformed("ledger_index must be >= 0"))
                }
            }
            Some(_) => Err(RpcError::lgr_idx_malformed("invalid ledger_index type")),
        }
    }

    fn resolve_shortcut(
        &mut self,
        shortcut: &str,
    ) -> Result<(LedgerSnapshot, bool, bool), RpcError> {
        match shortcut {
            "validated" => {
                let snap = self
                    .ledger_mgr
                    .validated_snapshot()
                    .map_err(|e| RpcError::lgr_not_found(e.to_string()))?;
                Ok((snap, false, true))
            }
            "closed" => {
                let snap = self
                    .ledger_mgr
                    .lcl_snapshot()
                    .map_err(|e| RpcError::lgr_not_found(e.to_string()))?;
                let validated = snap.header.validated;
                Ok((snap, false, validated))
            }
            "current" => {
                let snap = LedgerSnapshot {
                    header: self.open_view.header().clone(),
                    state_map: self.open_view.state_map().clone(),
                    tx_map: self.open_view.tx_map().clone(),
                };
                Ok((snap, true, false))
            }
            _ => Err(RpcError::lgr_idx_malformed(format!(
                "unknown ledger_index `{shortcut}`"
            ))),
        }
    }

    fn resolve_seq_snapshot(&mut self, seq: u32) -> Result<(LedgerSnapshot, bool, bool), RpcError> {
        if seq == 0 {
            return Err(RpcError::lgr_idx_malformed("ledger_index 0 is invalid"));
        }
        let snap = self
            .ledger_mgr
            .get_snapshot_by_seq(seq)
            .map_err(|e| RpcError::lgr_not_found(e.to_string()))?
            .ok_or_else(|| RpcError::lgr_not_found("ledgerNotFound"))?;
        let validated = snap.header.validated;
        Ok((snap, false, validated))
    }

    #[cfg(test)]
    fn resolve_target_ledger_header_and_tx(
        &self,
        params: &Value,
        default_label: &str,
    ) -> Result<(xrpl_shamap::LedgerHeader, xrpl_shamap::SHAMap, bool, bool), RpcError> {
        let has_hash = params.get("ledger_hash").is_some();
        let has_index = params.get("ledger_index").is_some();
        if has_hash && has_index {
            return Err(RpcError::invalid_params(
                "cannot specify both ledger_hash and ledger_index",
            ));
        }

        if let Some(hash_val) = params.get("ledger_hash") {
            let hash_str = hash_val
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("ledger_hash must be a string"))?;
            let hash: Hash256 = hash_str
                .parse()
                .map_err(|_| RpcError::invalid_params("malformed ledger_hash"))?;
            let (header, tx_map) = self
                .ledger_mgr
                .get_header_and_tx_map(&hash)
                .map_err(|e| RpcError::lgr_not_found(e.to_string()))?
                .ok_or_else(|| RpcError::lgr_not_found("ledgerNotFound"))?;
            let validated = header.validated;
            return Ok((header, tx_map, false, validated));
        }

        let resolve_shortcut_light = |shortcut: &str| match shortcut {
            "validated" => {
                let hash = self.ledger_mgr.validated().1;
                let (header, tx_map) = self
                    .ledger_mgr
                    .get_header_and_tx_map(&hash)
                    .map_err(|e| RpcError::lgr_not_found(e.to_string()))?
                    .ok_or_else(|| RpcError::lgr_not_found("ledgerNotFound"))?;
                Ok((header, tx_map, false, true))
            }
            "closed" => {
                let hash = self.ledger_mgr.lcl().1;
                let (header, tx_map) = self
                    .ledger_mgr
                    .get_header_and_tx_map(&hash)
                    .map_err(|e| RpcError::lgr_not_found(e.to_string()))?
                    .ok_or_else(|| RpcError::lgr_not_found("ledgerNotFound"))?;
                let validated = header.validated;
                Ok((header, tx_map, false, validated))
            }
            "current" => Ok((
                self.open_view.header().clone(),
                self.open_view.tx_map().clone(),
                true,
                false,
            )),
            _ => Err(RpcError::lgr_idx_malformed(format!(
                "unknown ledger_index `{shortcut}`"
            ))),
        };

        let resolve_seq_light = |seq: u32| {
            if seq == 0 {
                return Err(RpcError::lgr_idx_malformed("ledger_index 0 is invalid"));
            }
            let (header, tx_map) = self
                .ledger_mgr
                .get_header_and_tx_map_by_seq(seq)
                .map_err(|e| RpcError::lgr_not_found(e.to_string()))?
                .ok_or_else(|| RpcError::lgr_not_found("ledgerNotFound"))?;
            let validated = header.validated;
            Ok((header, tx_map, false, validated))
        };

        match params.get("ledger_index") {
            None => resolve_shortcut_light(default_label),
            Some(Value::String(s)) => {
                if let Ok(seq) = s.parse::<u32>() {
                    resolve_seq_light(seq)
                } else {
                    resolve_shortcut_light(s)
                }
            }
            Some(Value::Number(num)) => {
                if let Some(seq_u64) = num.as_u64() {
                    let seq = u32::try_from(seq_u64).map_err(|_| {
                        RpcError::lgr_idx_malformed("ledger_index out of u32 range")
                    })?;
                    resolve_seq_light(seq)
                } else {
                    Err(RpcError::lgr_idx_malformed("ledger_index must be >= 0"))
                }
            }
            Some(_) => Err(RpcError::lgr_idx_malformed("invalid ledger_index type")),
        }
    }

    fn dispatch_ledger_rpc(
        &mut self,
        params: Value,
        reply: tokio::sync::oneshot::Sender<Result<Value, RpcError>>,
    ) {
        self.dispatch_ledger_rpc_with_sem(params, reply, fallback_ledger_expand_sem());
    }

    fn dispatch_ledger_rpc_with_sem(
        &mut self,
        params: Value,
        reply: tokio::sync::oneshot::Sender<Result<Value, RpcError>>,
        expand_sem: &Arc<tokio::sync::Semaphore>,
    ) {
        let full = params.get("full").and_then(Value::as_bool).unwrap_or(false);
        let accounts = full
            || params
                .get("accounts")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        if accounts {
            let api_version = match crate::rpc::history::parse_api_version(&params) {
                Ok(v) => v,
                Err(e) => {
                    let _ = reply.send(Err(e));
                    return;
                }
            };
            let expand_permit = match try_acquire_fallback_ledger_expand_permit(expand_sem, &params)
            {
                Ok(p) => p,
                Err(e) => {
                    let _ = reply.send(Err(e));
                    return;
                }
            };
            let net_id = self.cfg.network_id.unwrap_or(0);
            let transactions = full
                || params
                    .get("transactions")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let expand = full
                || params
                    .get("expand")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let binary = params
                .get("binary")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match self.resolve_state_target(&params, "current") {
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
                Ok(ResolvedStateTarget::Bonneville(deferred)) => {
                    let cached_tx_map = if transactions {
                        self.ledger_mgr
                            .get_cached_header_and_tx_map(&deferred.hash())
                            .map(|(_, m)| m)
                    } else {
                        None
                    };
                    let store = self.ledger_mgr.tx_store();
                    tokio::task::spawn_blocking(move || {
                        let _permit = expand_permit;
                        let res = (|| -> Result<Value, RpcError> {
                            let (header, snap, validated) = deferred
                                .resolve()
                                .ok_or_else(|| RpcError::lgr_not_found("ledgerNotFound"))?;
                            let (leaves, has_more) = snap
                                .iter_leaves_after(None, MAX_LEDGER_INLINE_ACCOUNTS)
                                .map_err(|e| {
                                    RpcError::internal(format!("state read failed: {e}"))
                                })?;
                            if has_more {
                                return Err(RpcError::invalid_params(
                                    "ledger has too many state entries for inline accounts/full; use paginated ledger_data",
                                ));
                            }
                            let tx_map = if transactions {
                                if let Some(m) = cached_tx_map {
                                    Some(m)
                                } else {
                                    match crate::rpc::history::load_tx_map_if_available(
                                        store.as_ref(),
                                        &header.hash,
                                    )? {
                                        Some((_, m)) => Some(m),
                                        None if header.tx_hash == [0u8; 32] => None,
                                        None => {
                                            return Err(RpcError::lgr_not_found(
                                                "ledger transactions not found",
                                            ));
                                        }
                                    }
                                }
                            } else {
                                None
                            };
                            format_ledger_accounts_response(
                                &header,
                                tx_map.as_ref(),
                                &leaves,
                                false,
                                validated,
                                full,
                                transactions,
                                expand,
                                binary,
                                api_version,
                                net_id,
                            )
                        })();
                        let _ = reply.send(res);
                    });
                }
                Ok(ResolvedStateTarget::OpenView { view, header }) => {
                    tokio::task::spawn_blocking(move || {
                        let _permit = expand_permit;
                        let res = (|| -> Result<Value, RpcError> {
                            let (leaves, has_more) = crate::rpc::history::collect_open_view_leaves(
                                &view,
                                MAX_LEDGER_INLINE_ACCOUNTS,
                            )?;
                            if has_more {
                                return Err(RpcError::invalid_params(
                                    "ledger has too many state entries for inline accounts/full; use paginated ledger_data",
                                ));
                            }
                            format_ledger_accounts_response(
                                &header,
                                transactions.then(|| view.tx_map()),
                                &leaves,
                                true,
                                false,
                                full,
                                transactions,
                                expand,
                                binary,
                                api_version,
                                net_id,
                            )
                        })();
                        let _ = reply.send(res);
                    });
                }
                Ok(ResolvedStateTarget::LegacySnapshot {
                    snap,
                    is_open,
                    validated,
                }) => {
                    tokio::task::spawn_blocking(move || {
                        let _permit = expand_permit;
                        let res = (|| -> Result<Value, RpcError> {
                            let mut leaves = Vec::new();
                            for (k, v) in snap.state_map.iter() {
                                if leaves.len() >= MAX_LEDGER_INLINE_ACCOUNTS {
                                    return Err(RpcError::invalid_params(
                                        "ledger has too many state entries for inline accounts/full; use paginated ledger_data",
                                    ));
                                }
                                leaves.push((*k, v.to_vec()));
                            }
                            format_ledger_accounts_response(
                                &snap.header,
                                transactions.then_some(&snap.tx_map),
                                &leaves,
                                is_open,
                                validated,
                                full,
                                transactions,
                                expand,
                                binary,
                                api_version,
                                net_id,
                            )
                        })();
                        let _ = reply.send(res);
                    });
                }
            }
            return;
        }

        let has_hash = params.get("ledger_hash").is_some();
        let has_index = params.get("ledger_index").is_some();
        if has_hash && has_index {
            let _ = reply.send(Err(RpcError::invalid_params(
                "cannot specify both ledger_hash and ledger_index",
            )));
            return;
        }

        let target: Result<Option<(Hash256, bool)>, RpcError> = if let Some(hash_val) =
            params.get("ledger_hash")
        {
            match hash_val.as_str() {
                Some(hash_str) => match hash_str.parse::<Hash256>() {
                    Ok(hash) => Ok(Some((hash, self.ledger_mgr.is_known_validated_hash(&hash)))),
                    Err(_) => Err(RpcError::invalid_params("malformed ledger_hash")),
                },
                None => Err(RpcError::invalid_params("ledger_hash must be a string")),
            }
        } else {
            let resolve_seq = |seq: u32| -> Result<Option<(Hash256, bool)>, RpcError> {
                if seq == 0 {
                    return Err(RpcError::lgr_idx_malformed("ledger_index 0 is invalid"));
                }
                let hash = self
                    .ledger_mgr
                    .hash_for_seq(seq)
                    .ok_or_else(|| RpcError::lgr_not_found("ledgerNotFound"))?;
                Ok(Some((hash, self.ledger_mgr.is_seq_validated(seq))))
            };
            match params.get("ledger_index") {
                None => Ok(None), // default "current" (open ledger)
                Some(Value::String(s)) => {
                    if let Ok(seq) = s.parse::<u32>() {
                        resolve_seq(seq)
                    } else {
                        match s.as_str() {
                            "current" => Ok(None),
                            "validated" => Ok(Some((self.ledger_mgr.validated().1, true))),
                            "closed" => {
                                let (seq, hash) = self.ledger_mgr.lcl();
                                Ok(Some((hash, self.ledger_mgr.is_seq_validated(seq))))
                            }
                            other => Err(RpcError::lgr_idx_malformed(format!(
                                "unknown ledger_index `{other}`"
                            ))),
                        }
                    }
                }
                Some(Value::Number(num)) => {
                    if let Some(seq_u64) = num.as_u64() {
                        match u32::try_from(seq_u64) {
                            Ok(seq) => resolve_seq(seq),
                            Err(_) => {
                                Err(RpcError::lgr_idx_malformed("ledger_index out of u32 range"))
                            }
                        }
                    } else {
                        Err(RpcError::lgr_idx_malformed("ledger_index must be >= 0"))
                    }
                }
                Some(_) => Err(RpcError::lgr_idx_malformed("invalid ledger_index type")),
            }
        };

        let target = match target {
            Ok(t) => t,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };

        let expand_permit = match try_acquire_fallback_ledger_expand_permit(expand_sem, &params) {
            Ok(p) => p,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };

        match target {
            None => {
                // Reuse the throttled cached open view snapshot so `ledger_index="current"`
                // never clones `tx_map` per request on the consensus event loop.
                let view = self.cached_open_view_snapshot();
                let header = view.header().clone();
                let net_id = self.cfg.network_id.unwrap_or(0);
                tokio::task::spawn_blocking(move || {
                    let _permit = expand_permit;
                    let _ = reply.send(crate::rpc::history::format_open_ledger_with_txs(
                        &header,
                        view.tx_map(),
                        net_id,
                        &params,
                    ));
                });
            }
            Some((hash, validated)) => {
                let net_id = self.cfg.network_id.unwrap_or(0);
                if let Some((header, tx_map)) = self.ledger_mgr.get_cached_header_and_tx_map(&hash)
                {
                    tokio::task::spawn_blocking(move || {
                        let _permit = expand_permit;
                        let _ = reply.send(crate::rpc::history::format_ledger_with_txs(
                            &header, &tx_map, validated, net_id, &params,
                        ));
                    });
                } else {
                    let store = self.ledger_mgr.tx_store();
                    let cache = std::sync::Arc::clone(&self.recent_tx_cache);
                    tokio::task::spawn_blocking(move || {
                        let _permit = expand_permit;
                        let res = crate::rpc::history::ledger_with_txs_from_store(
                            store.as_ref(),
                            hash,
                            cache.as_ref(),
                            validated,
                            net_id,
                            &params,
                        )
                        .and_then(|opt| {
                            opt.ok_or_else(|| RpcError::lgr_not_found("ledgerNotFound"))
                        });
                        let _ = reply.send(res);
                    });
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn handle_ledger_rpc(&mut self, params: &Value) -> Result<Value, RpcError> {
        let api_version = crate::rpc::history::parse_api_version(params)?;
        let net_id = self.cfg.network_id.unwrap_or(0);
        let full = params.get("full").and_then(Value::as_bool).unwrap_or(false);
        let transactions = full
            || params
                .get("transactions")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let expand = full
            || params
                .get("expand")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let accounts = full
            || params
                .get("accounts")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let binary = params
            .get("binary")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let (header, tx_map, state_map, is_open, validated) = if accounts {
            let (snap, is_open, validated) = self.resolve_target_ledger(params, "current")?;
            (
                snap.header,
                snap.tx_map,
                Some(snap.state_map),
                is_open,
                validated,
            )
        } else {
            let (header, tx_map, is_open, validated) =
                self.resolve_target_ledger_header_and_tx(params, "current")?;
            (header, tx_map, None, is_open, validated)
        };

        let seq = header.ledger_seq;
        let hash_hex = hex::encode_upper(header.hash);

        let mut ledger_map = serde_json::Map::new();
        if binary {
            ledger_map.insert("closed".to_owned(), Value::Bool(!is_open));
            if !is_open {
                ledger_map.insert(
                    "ledger_data".to_owned(),
                    Value::String(hex::encode_upper(header.encode_raw(false))),
                );
            }
        } else {
            ledger_map.insert("closed".to_owned(), Value::Bool(!is_open));
            ledger_map.insert(
                "ledger_index".to_owned(),
                if api_version >= 2 {
                    json!(seq)
                } else {
                    Value::String(seq.to_string())
                },
            );
            ledger_map.insert(
                "parent_hash".to_owned(),
                Value::String(hex::encode_upper(header.parent_hash)),
            );
            // Match `rippled::LedgerToJson.cpp:82-94`: open ledgers without `full` omit
            // `account_hash`/`ledger_hash`/`close_time` until closed.
            if !is_open || full {
                ledger_map.insert(
                    "account_hash".to_owned(),
                    Value::String(hex::encode_upper(header.account_hash)),
                );
                ledger_map.insert("close_flags".to_owned(), json!(header.close_flags));
                ledger_map.insert("close_time".to_owned(), json!(header.close_time));
                ledger_map.insert(
                    "close_time_human".to_owned(),
                    Value::String(crate::rpc::history::ripple_epoch_to_human(
                        header.close_time,
                    )),
                );
                ledger_map.insert(
                    "close_time_iso".to_owned(),
                    Value::String(crate::rpc::history::ripple_epoch_to_iso(header.close_time)),
                );
                ledger_map.insert(
                    "close_time_resolution".to_owned(),
                    json!(header.close_time_resolution),
                );
                ledger_map.insert("ledger_hash".to_owned(), Value::String(hash_hex.clone()));
                ledger_map.insert(
                    "parent_close_time".to_owned(),
                    json!(header.parent_close_time),
                );
                ledger_map.insert(
                    "total_coins".to_owned(),
                    Value::String(header.drops.to_string()),
                );
                ledger_map.insert(
                    "transaction_hash".to_owned(),
                    Value::String(hex::encode_upper(header.tx_hash)),
                );
            }
        }

        const MAX_LEDGER_INLINE_TXS: usize = 4096;
        const MAX_LEDGER_INLINE_ACCOUNTS: usize = 2048;

        if transactions {
            let mut txs_json = Vec::new();
            for (key, payload) in tx_map.iter() {
                if txs_json.len() >= MAX_LEDGER_INLINE_TXS {
                    return Err(RpcError::invalid_params(
                        "ledger has too many transactions for inline expansion; query by tx hash or ledger_data",
                    ));
                }
                txs_json.push(crate::rpc::history::format_ledger_tx_entry_versioned(
                    key,
                    payload,
                    tx_map.kind(),
                    seq,
                    header.close_time,
                    validated,
                    expand,
                    binary,
                    api_version,
                    net_id,
                )?);
            }
            ledger_map.insert("transactions".to_owned(), Value::Array(txs_json));
        }

        if let Some(state_map) = state_map.as_ref().filter(|_| accounts) {
            let mut accts_json = Vec::new();
            for (key, payload) in state_map.iter() {
                if accts_json.len() >= MAX_LEDGER_INLINE_ACCOUNTS {
                    return Err(RpcError::invalid_params(
                        "ledger has too many state entries for inline accounts/full; use paginated ledger_data",
                    ));
                }
                let key_hex = hex::encode_upper(key);
                if !expand {
                    accts_json.push(Value::String(key_hex));
                } else if binary {
                    accts_json.push(json!({
                        "index": key_hex,
                        "data": hex::encode_upper(payload),
                    }));
                } else {
                    let sle =
                        deserialize(payload).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                    let mut sle_json =
                        stobject_to_json(&sle).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                    if let Some(m) = sle_json.as_object_mut() {
                        m.insert("index".to_owned(), Value::String(key_hex));
                    }
                    accts_json.push(sle_json);
                }
            }
            ledger_map.insert("accountState".to_owned(), Value::Array(accts_json));
        }

        let mut res = serde_json::Map::new();
        res.insert("status".to_owned(), Value::String("success".to_owned()));
        res.insert("validated".to_owned(), Value::Bool(validated));
        if is_open {
            res.insert("ledger_current_index".to_owned(), json!(seq));
        } else {
            res.insert("ledger_index".to_owned(), json!(seq));
            res.insert("ledger_hash".to_owned(), Value::String(hash_hex));
        }
        res.insert("ledger".to_owned(), Value::Object(ledger_map));
        Ok(Value::Object(res))
    }

    #[cfg(test)]
    pub(crate) fn handle_account_info_rpc(&mut self, params: &Value) -> Result<Value, RpcError> {
        let acct_str = params
            .get("account")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::act_malformed("Missing field 'account'."))?;
        if acct_str.is_empty() {
            return Err(RpcError::act_malformed("Malformed account."));
        }
        let account_id = AccountId::from_base58(acct_str)
            .map_err(|_| RpcError::act_malformed("Account malformed."))?;

        let include_signer_lists = match params.get("signer_lists") {
            None => false,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| RpcError::invalid_params("signer_lists must be boolean"))?,
        };
        let api_version = params
            .get("api_version")
            .and_then(Value::as_u64)
            .unwrap_or(1);

        let has_explicit_ledger = params.get("ledger_hash").is_some()
            || params.get("ledger_index").is_some_and(|v| !v.is_null());
        let is_explicit_current = params.get("ledger_hash").is_none()
            && params
                .get("ledger_index")
                .and_then(Value::as_str)
                .is_some_and(|s| s == "current");

        let include_queue = match params.get("queue") {
            None | Some(Value::Null) => false,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| RpcError::invalid_params("queue must be boolean"))?,
        };
        if include_queue && has_explicit_ledger && !is_explicit_current {
            return Err(RpcError::invalid_params(
                "Option 'queue' is only valid for the current ledger.",
            ));
        }
        let is_current = is_explicit_current || (include_queue && !has_explicit_ledger);

        let keylet = Keylet::account(&account_id);
        let (header, is_open, validated, sle, signer_list_sle) = if is_current {
            // Read directly from self.open_view so Bonneville-backed open ledgers resolve all accounts.
            let sle = self
                .open_view
                .read(&keylet)
                .map_err(|e| RpcError::act_not_found(e.to_string()))?
                .ok_or_else(|| RpcError::act_not_found("Account not found."))?;
            let sl_sle = if include_signer_lists {
                self.open_view
                    .read(&Keylet::signers(&account_id))
                    .map_err(|e| RpcError::internal(format!("signer list read failed: {e}")))?
            } else {
                None
            };
            (self.open_view.header().clone(), true, false, sle, sl_sle)
        } else {
            match self.resolve_state_target(params, "validated")? {
                ResolvedStateTarget::Bonneville(deferred) => {
                    let (header, snap, validated) = deferred
                        .resolve()
                        .ok_or_else(|| RpcError::lgr_not_found("ledgerNotFound"))?;
                    let sle = snap
                        .get(&keylet.key.0)
                        .map_err(|e| RpcError::act_not_found(e.to_string()))?
                        .map(|raw| {
                            deserialize(&raw).map_err(|e| RpcError::bad_syntax(e.to_string()))
                        })
                        .transpose()?
                        .ok_or_else(|| RpcError::act_not_found("Account not found."))?;
                    let sl_sle = if include_signer_lists {
                        snap.get(&Keylet::signers(&account_id).key.0)
                            .map_err(|e| {
                                RpcError::internal(format!("signer list read failed: {e}"))
                            })?
                            .map(|raw| {
                                deserialize(&raw).map_err(|e| RpcError::bad_syntax(e.to_string()))
                            })
                            .transpose()?
                    } else {
                        None
                    };
                    (header, false, validated, sle, sl_sle)
                }
                ResolvedStateTarget::OpenView { view, header } => {
                    let sle = view
                        .read(&keylet)
                        .map_err(|e| RpcError::act_not_found(e.to_string()))?
                        .ok_or_else(|| RpcError::act_not_found("Account not found."))?;
                    let sl_sle = if include_signer_lists {
                        view.read(&Keylet::signers(&account_id)).map_err(|e| {
                            RpcError::internal(format!("signer list read failed: {e}"))
                        })?
                    } else {
                        None
                    };
                    (header, true, false, sle, sl_sle)
                }
                ResolvedStateTarget::LegacySnapshot {
                    snap,
                    is_open,
                    validated,
                } => {
                    let rules = self
                        .ledger_mgr
                        .rules_for_snapshot(&snap)
                        .map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                    let view = OpenView::from_maps(
                        snap.header.clone(),
                        snap.state_map,
                        snap.tx_map,
                        rules,
                        self.ledger_mgr.fees(),
                        is_open,
                    );
                    let sle = view
                        .read(&keylet)
                        .map_err(|e| RpcError::act_not_found(e.to_string()))?
                        .ok_or_else(|| RpcError::act_not_found("Account not found."))?;
                    let sl_sle = if include_signer_lists {
                        view.read(&Keylet::signers(&account_id)).map_err(|e| {
                            RpcError::internal(format!("signer list read failed: {e}"))
                        })?
                    } else {
                        None
                    };
                    (snap.header, is_open, validated, sle, sl_sle)
                }
            }
        };

        let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
        let mut acct_data =
            stobject_to_json(&sle).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
        if let Some(m) = acct_data.as_object_mut() {
            m.insert("index".to_owned(), Value::String(keylet.key.to_string()));
        }

        let account_flags = crate::rpc::history::format_account_flags(flags);

        let mut top_signer_lists: Option<Vec<Value>> = None;
        if include_signer_lists {
            let sl_key = Keylet::signers(&account_id).key;
            let mut list = Vec::new();
            if let Some(sl_sle) = signer_list_sle {
                let mut sl_json =
                    stobject_to_json(&sl_sle).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                if let Some(m) = sl_json.as_object_mut() {
                    m.insert("index".to_owned(), Value::String(sl_key.to_string()));
                }
                list.push(sl_json);
            }
            if api_version >= 2 {
                top_signer_lists = Some(list);
            } else if let Some(m) = acct_data.as_object_mut() {
                m.insert("signer_lists".to_owned(), Value::Array(list));
            }
        }

        let mut res = serde_json::Map::new();
        res.insert("status".to_owned(), Value::String("success".to_owned()));
        res.insert("account_data".to_owned(), acct_data);
        res.insert("account_flags".to_owned(), account_flags);
        res.insert("validated".to_owned(), Value::Bool(validated));
        if is_open {
            res.insert("ledger_current_index".to_owned(), json!(header.ledger_seq));
        } else {
            res.insert("ledger_index".to_owned(), json!(header.ledger_seq));
            res.insert(
                "ledger_hash".to_owned(),
                Value::String(hex::encode_upper(header.hash)),
            );
        }
        if let Some(list) = top_signer_lists {
            res.insert("signer_lists".to_owned(), Value::Array(list));
        }
        if include_queue {
            res.insert("queue_data".to_owned(), json!({ "txn_count": 0 }));
        }

        Ok(Value::Object(res))
    }

    pub(crate) async fn handle_submit_rpc(&mut self, params: &Value) -> Result<Value, RpcError> {
        let preverified = decode_and_preverify_submit(params, None)?;
        self.handle_submit_preverified(preverified).await
    }

    pub(crate) async fn handle_submit_preverified(
        &mut self,
        submit: PreverifiedSubmit,
    ) -> Result<Value, RpcError> {
        let PreverifiedSubmit {
            raw_tx,
            tx_blob_upper,
            tx_obj,
            tx_id,
            tx_json,
            fail_hard,
            preverified_rules,
        } = submit;

        let (acct, seq_proxy) = tx_account_seq(&tx_obj);
        let admit_current_round = self.should_admit_into_current_open_round();
        let slot_blocked = self.engine.phase() != xrpl_consensus::ConsensusPhase::Open
            && self.has_deferred_slot(acct, seq_proxy);
        if !self.can_insert_deferred_tx(&tx_id, raw_tx.len())
            || slot_blocked
            || self.subsecond_paced_backlog_full(admit_current_round, raw_tx.len())
        {
            let (val_seq, _) = self.ledger_mgr.validated();
            let fee_metrics = self.tx_queue.metrics(&self.open_view);
            let acct_seq_avail = tx_obj
                .get_account(&sf::ACCOUNT)
                .and_then(|a| self.open_view.read(&Keylet::account(&a)).ok().flatten())
                .and_then(|sle| sle.get_u32(&sf::SEQUENCE))
                .unwrap_or(0);
            let ter = if slot_blocked {
                TER::TefPastSeq
            } else {
                TER::TelLocalError
            };
            return Ok(json!({
                "status": "success",
                "engine_result": ter.token(),
                "engine_result_code": ter.code(),
                "engine_result_message": ter.human(),
                "tx_json": tx_json,
                "tx_blob": tx_blob_upper,
                "accepted": false,
                "applied": false,
                "broadcast": false,
                "queued": false,
                "kept": false,
                "account_sequence_available": acct_seq_avail,
                "account_sequence_next": acct_seq_avail,
                "open_ledger_cost": fee_metrics.open_ledger_fee.to_string(),
                "validated_ledger_index": val_seq,
            }));
        }

        let mut apply_flags = if fail_hard {
            ApplyFlags::FAIL_HARD
        } else {
            ApplyFlags::NONE
        };
        if preverified_rules
            .as_ref()
            .is_some_and(|r| r == self.open_view.rules())
        {
            apply_flags |= ApplyFlags::PREVERIFIED_SIG;
        }

        let apply_res = self
            .admit_transaction(tx_id, &raw_tx, &tx_obj, apply_flags)
            .map_err(|e| RpcError::invalid_transaction(format!("Execution error: {e}")))?;

        let mut broadcast = false;
        let mut kept = apply_res.ter == TER::TerQueued;
        let enforce_fail_hard = fail_hard && !apply_res.ter.is_tes_success();
        if apply_res.applied
            && !enforce_fail_hard
            && self.can_insert_deferred_tx(&tx_id, raw_tx.len())
        {
            self.seen_txs.insert(tx_id);
            self.remove_held_tx(&tx_id);
            let (acct, seq_proxy) = tx_account_seq(&tx_obj);
            let admitted_now = admit_current_round
                && self.try_consume_open_round_local_rpc_budget(true, raw_tx.len());
            let needs_initial_broadcast = !admitted_now && self.is_subsecond();
            if self.insert_deferred_tx_with_pacing(
                tx_id,
                raw_tx.clone(),
                acct,
                seq_proxy,
                needs_initial_broadcast,
            ) {
                self.emit_proposed_tx_event(tx_id, &tx_obj, acct, apply_res.ter.token());
            }
            if admitted_now {
                let _ = self.engine.submit_open_tx(raw_tx.clone());
            }
            kept = true;
            if !needs_initial_broadcast {
                let sent = self
                    .overlay
                    .broadcast_transaction(TMTransaction {
                        raw_transaction: raw_tx.clone(),
                        status: TransactionStatus::TsNew,
                        receive_timestamp: Some(u64::from(self.now_s())),
                        deferred: Some(false),
                    })
                    .await;
                self.inc_tx("mtTRANSACTION", sent as u64);
                broadcast = sent > 0;
            }
        } else if !fail_hard && !kept && apply_res.ter.is_ter_retry() {
            self.insert_held_tx_if_absent(tx_id, raw_tx.clone(), 6);
            kept = self.held_txs.contains_key(&tx_id);
        }

        let accepted = apply_res.applied || broadcast || kept;
        let (val_seq, _) = self.ledger_mgr.validated();
        let fee_metrics = self.tx_queue.metrics(&self.open_view);
        let acct_seq_avail = tx_obj
            .get_account(&sf::ACCOUNT)
            .and_then(|acct| self.open_view.read(&Keylet::account(&acct)).ok().flatten())
            .and_then(|sle| sle.get_u32(&sf::SEQUENCE))
            .unwrap_or(0);
        let acct_seq_next = if apply_res.ter == TER::TerQueued {
            acct_seq_avail.saturating_add(1)
        } else {
            acct_seq_avail
        };
        Ok(json!({
            "status": "success",
            "engine_result": apply_res.ter.token(),
            "engine_result_code": apply_res.ter.code(),
            "engine_result_message": apply_res.ter.human(),
            "tx_json": tx_json,
            "tx_blob": tx_blob_upper,
            "accepted": accepted,
            "applied": apply_res.applied,
            "broadcast": broadcast,
            "queued": apply_res.ter == TER::TerQueued,
            "kept": kept,
            "account_sequence_available": acct_seq_avail,
            "account_sequence_next": acct_seq_next,
            "open_ledger_cost": fee_metrics.open_ledger_fee.to_string(),
            "validated_ledger_index": val_seq,
        }))
    }

    pub(crate) async fn step_submit_batch(&mut self, mut batch: crate::node::PendingSubmitBatch) {
        let now_s = u64::from(self.now_s());
        let take = batch.remaining.len().min(crate::node::TX_BATCH_SLICE_CAP);
        let mut to_broadcast: Vec<TMTransaction> = Vec::with_capacity(take);

        for _ in 0..take {
            let Some(item) = batch.remaining.pop_front() else {
                break;
            };
            let admit_current_round = self.should_admit_into_current_open_round();
            let submit = match item {
                Ok(s) => s,
                Err(e) => {
                    let mut entry = json!({
                        "error": e.error,
                        "error_message": e.message,
                        "accepted": false,
                        "applied": false,
                    });
                    if let Some(code) = e.code {
                        entry["error_code"] = json!(code);
                    }
                    batch.results.push(entry);
                    continue;
                }
            };
            let PreverifiedSubmit {
                raw_tx,
                tx_obj,
                tx_id,
                fail_hard,
                preverified_rules,
                ..
            } = submit;

            if xrpl_tx_engine::is_pseudo_tx(&tx_obj) {
                batch.results.push(json!({
                    "hash": tx_id.to_string(),
                    "error": "invalidTransaction",
                    "error_message": "Pseudo-transactions cannot be submitted via RPC.",
                    "accepted": false,
                    "applied": false,
                }));
                continue;
            }
            let (acct, seq_proxy) = tx_account_seq(&tx_obj);
            let slot_blocked = self.engine.phase() != xrpl_consensus::ConsensusPhase::Open
                && self.has_deferred_slot(acct, seq_proxy);
            if !self.can_insert_deferred_tx(&tx_id, raw_tx.len())
                || slot_blocked
                || self.subsecond_paced_backlog_full(admit_current_round, raw_tx.len())
            {
                let ter = if slot_blocked {
                    TER::TefPastSeq
                } else {
                    TER::TelLocalError
                };
                batch.results.push(json!({
                    "hash": tx_id.to_string(),
                    "engine_result": ter.token(),
                    "engine_result_code": ter.code(),
                    "accepted": false,
                    "applied": false,
                }));
                continue;
            }
            let mut apply_flags = if fail_hard {
                ApplyFlags::FAIL_HARD
            } else {
                ApplyFlags::NONE
            };
            if preverified_rules
                .as_ref()
                .is_some_and(|r| r == self.open_view.rules())
            {
                apply_flags |= ApplyFlags::PREVERIFIED_SIG;
            }
            let apply_res = match self.admit_transaction(tx_id, &raw_tx, &tx_obj, apply_flags) {
                Ok(r) => r,
                Err(e) => {
                    batch.results.push(json!({
                        "hash": tx_id.to_string(),
                        "error": "invalidTransaction",
                        "error_message": format!("Execution error: {e}"),
                        "accepted": false,
                        "applied": false,
                    }));
                    continue;
                }
            };
            let mut kept = apply_res.ter == TER::TerQueued;
            let enforce_fail_hard = fail_hard && !apply_res.ter.is_tes_success();
            if apply_res.applied
                && !enforce_fail_hard
                && self.can_insert_deferred_tx(&tx_id, raw_tx.len())
            {
                self.seen_txs.insert(tx_id);
                self.remove_held_tx(&tx_id);
                self.ledger_mgr.cache_tx_leaf(tx_id, &raw_tx);
                let (acct, seq_proxy) = tx_account_seq(&tx_obj);
                let admitted_now = admit_current_round
                    && self.try_consume_open_round_local_rpc_budget(true, raw_tx.len());
                let needs_initial_broadcast = !admitted_now && self.is_subsecond();
                if self.insert_deferred_tx_with_pacing(
                    tx_id,
                    raw_tx.clone(),
                    acct,
                    seq_proxy,
                    needs_initial_broadcast,
                ) {
                    self.emit_proposed_tx_event(tx_id, &tx_obj, acct, apply_res.ter.token());
                }
                if admitted_now {
                    let _ = self.engine.submit_open_tx(raw_tx.clone());
                }
                kept = true;
                if !needs_initial_broadcast {
                    to_broadcast.push(TMTransaction {
                        raw_transaction: raw_tx,
                        status: TransactionStatus::TsNew,
                        receive_timestamp: Some(now_s),
                        deferred: Some(false),
                    });
                }
            } else if !fail_hard && !kept && apply_res.ter.is_ter_retry() {
                self.insert_held_tx_if_absent(tx_id, raw_tx, 6);
                kept = self.held_txs.contains_key(&tx_id);
            }
            let accepted = apply_res.applied || kept;
            if accepted {
                batch.accepted_count += 1;
            }
            if apply_res.applied {
                batch.applied_count += 1;
            }
            batch.results.push(json!({
                "hash": tx_id.to_string(),
                "engine_result": apply_res.ter.token(),
                "engine_result_code": apply_res.ter.code(),
                "accepted": accepted,
                "applied": apply_res.applied,
            }));
        }

        if !to_broadcast.is_empty() {
            let sent = self.overlay.broadcast_transactions(to_broadcast).await;
            self.inc_tx("mtTRANSACTION", sent as u64);
        }

        if !batch.remaining.is_empty() {
            self.pending_submit_batches.push_back(batch);
            return;
        }

        let (val_seq, _) = self.ledger_mgr.validated();
        let _ = batch.reply.send(Ok(json!({
            "status": "success",
            "total": batch.total,
            "accepted": batch.accepted_count,
            "applied": batch.applied_count,
            "validated_ledger_index": val_seq,
            "results": batch.results,
        })));
    }

    fn handle_feature_rpc(&mut self, params: &Value) -> Result<Value, RpcError> {
        if let Some(vetoed_val) = params.get("vetoed") {
            if !vetoed_val.is_boolean() {
                return Err(RpcError::invalid_params("'vetoed' must be a boolean"));
            }
            if params.get("feature").is_none() {
                return Err(RpcError::invalid_params(
                    "'vetoed' requires 'feature' parameter",
                ));
            }
        }

        let Some(feat_val) = params.get("feature") else {
            let mut res = self.ledger_mgr.amendment_table().feature_json(true);
            if let Some(obj) = res.as_object_mut() {
                obj.insert("status".to_owned(), Value::String("success".to_owned()));
            }
            return Ok(res);
        };

        let feat_str = feat_val
            .as_str()
            .ok_or_else(|| RpcError::invalid_params("'feature' must be a string"))?;

        let state = self
            .ledger_mgr
            .amendment_table()
            .get_state(feat_str)
            .cloned()
            .ok_or_else(|| RpcError::bad_feature(format!("Feature '{feat_str}' unknown.")))?;

        if let Some(vetoed) = params.get("vetoed").and_then(Value::as_bool) {
            let tbl = self.ledger_mgr.amendment_table_mut();
            if vetoed {
                tbl.apply_veto(state.id, state.name.as_deref());
            } else {
                let _ = tbl.apply_unveto(&state.id);
            }
        }

        let updated = self
            .ledger_mgr
            .amendment_table()
            .get_state(feat_str)
            .cloned()
            .unwrap_or(state);

        let full_map = self.ledger_mgr.amendment_table().feature_json(true);
        let id_hex = updated.id.to_string();
        let entry = full_map
            .get("features")
            .and_then(|f| f.get(&id_hex))
            .cloned()
            .unwrap_or_else(|| {
                json!({
                    "name": updated.name,
                    "supported": updated.supported,
                    "enabled": updated.enabled,
                })
            });

        let mut res = serde_json::Map::new();
        res.insert("status".to_owned(), Value::String("success".to_owned()));
        res.insert(id_hex, entry);
        Ok(Value::Object(res))
    }

    fn handle_manifest_rpc(&self, params: &Value) -> Result<Value, RpcError> {
        let Some(pk_val) = params.get("public_key") else {
            return Err(RpcError::invalid_params("Missing field 'public_key'."));
        };
        let Some(pk_str) = pk_val.as_str() else {
            return Err(RpcError::invalid_params(
                "Invalid field 'public_key', not string.",
            ));
        };

        let pk = xrpl_crypto::NodePublicKey::from_base58(pk_str)
            .ok()
            .or_else(|| {
                if pk_str.len() == 66 {
                    hex::decode(pk_str)
                        .ok()
                        .and_then(|bytes| xrpl_crypto::NodePublicKey::from_slice(&bytes).ok())
                } else {
                    None
                }
            })
            .ok_or_else(|| RpcError::invalid_params("Invalid field 'public_key'."))?;

        // Prefer ValidatorList (which holds own manifest plus any newer UNL/peer rotations
        // or revocations). Only fall back to static `[validator_token]` if ValidatorList
        // has NO manifest at all for that token's master key (prevents resurrecting a
        // retired ephemeral key after rotation or revocation).
        let candidate_raw = self.validator_list.lookup_manifest_raw(&pk).or_else(|| {
            self.cfg
                .validator_keys
                .as_ref()
                .and_then(|id| id.manifest.as_deref())
                .filter(|raw| {
                    deserialize(raw).ok().is_some_and(|obj| {
                        let mk = obj
                            .get_vl(&sf::PUBLIC_KEY)
                            .and_then(|b| xrpl_crypto::NodePublicKey::from_slice(b).ok());
                        let ek = obj
                            .get_vl(&sf::SIGNING_PUB_KEY)
                            .and_then(|b| xrpl_crypto::NodePublicKey::from_slice(b).ok());
                        let matches_key = mk == Some(pk) || ek == Some(pk);
                        let superseded = mk
                            .is_some_and(|m| self.validator_list.lookup_manifest_raw(&m).is_some());
                        matches_key && !superseded
                    })
                })
        });

        if let Some(raw) = candidate_raw {
            if let Ok(obj) = deserialize(raw) {
                if let Some(mk) = obj
                    .get_vl(&sf::PUBLIC_KEY)
                    .and_then(|b| xrpl_crypto::NodePublicKey::from_slice(b).ok())
                {
                    let mut details = serde_json::Map::new();
                    details.insert("master_key".to_owned(), Value::String(mk.to_base58()));
                    if let Some(ek) = obj
                        .get_vl(&sf::SIGNING_PUB_KEY)
                        .and_then(|b| xrpl_crypto::NodePublicKey::from_slice(b).ok())
                    {
                        details.insert("ephemeral_key".to_owned(), Value::String(ek.to_base58()));
                    }
                    if let Some(seq) = obj.get_u32(&sf::SEQUENCE) {
                        details.insert("seq".to_owned(), json!(seq));
                        if seq == u32::MAX {
                            details.insert("revoked".to_owned(), json!(true));
                        }
                    }
                    if let Some(domain_bytes) = obj.get_vl(&sf::DOMAIN) {
                        if let Ok(domain) = std::str::from_utf8(domain_bytes) {
                            details.insert("domain".to_owned(), Value::String(domain.to_owned()));
                        }
                    }
                    return Ok(json!({
                        "requested": pk_str,
                        "details": Value::Object(details),
                        "manifest": xrpl_overlay::encode_base64(raw),
                        "status": "success",
                    }));
                }
            }
        }

        Ok(json!({
            "requested": pk_str,
            "status": "success",
        }))
    }
}

#[allow(clippy::too_many_arguments)]
fn format_ledger_accounts_response(
    header: &xrpl_shamap::LedgerHeader,
    tx_map: Option<&xrpl_shamap::SHAMap>,
    leaves: &[([u8; 32], Vec<u8>)],
    is_open: bool,
    validated: bool,
    full: bool,
    transactions: bool,
    expand: bool,
    binary: bool,
    api_version: u32,
    net_id: u32,
) -> Result<Value, RpcError> {
    let seq = header.ledger_seq;
    let hash_hex = hex::encode_upper(header.hash);

    let mut ledger_map = serde_json::Map::new();
    if binary {
        ledger_map.insert("closed".to_owned(), Value::Bool(!is_open));
        if !is_open {
            ledger_map.insert(
                "ledger_data".to_owned(),
                Value::String(hex::encode_upper(header.encode_raw(false))),
            );
        }
    } else {
        ledger_map.insert("closed".to_owned(), Value::Bool(!is_open));
        ledger_map.insert(
            "ledger_index".to_owned(),
            if api_version >= 2 {
                json!(seq)
            } else {
                Value::String(seq.to_string())
            },
        );
        ledger_map.insert(
            "parent_hash".to_owned(),
            Value::String(hex::encode_upper(header.parent_hash)),
        );
        if !is_open || full {
            ledger_map.insert(
                "account_hash".to_owned(),
                Value::String(hex::encode_upper(header.account_hash)),
            );
            ledger_map.insert("close_flags".to_owned(), json!(header.close_flags));
            ledger_map.insert("close_time".to_owned(), json!(header.close_time));
            ledger_map.insert(
                "close_time_human".to_owned(),
                Value::String(crate::rpc::history::ripple_epoch_to_human(
                    header.close_time,
                )),
            );
            ledger_map.insert(
                "close_time_iso".to_owned(),
                Value::String(crate::rpc::history::ripple_epoch_to_iso(header.close_time)),
            );
            ledger_map.insert(
                "close_time_resolution".to_owned(),
                json!(header.close_time_resolution),
            );
            ledger_map.insert("ledger_hash".to_owned(), Value::String(hash_hex.clone()));
            ledger_map.insert(
                "parent_close_time".to_owned(),
                json!(header.parent_close_time),
            );
            ledger_map.insert(
                "total_coins".to_owned(),
                Value::String(header.drops.to_string()),
            );
            ledger_map.insert(
                "transaction_hash".to_owned(),
                Value::String(hex::encode_upper(header.tx_hash)),
            );
        }
    }

    let mut approx_bytes: usize = 2048;
    if transactions {
        let mut txs_json = Vec::new();
        if let Some(tx_map) = tx_map {
            for (key, payload) in tx_map.iter() {
                if txs_json.len() >= MAX_LEDGER_INLINE_TXS {
                    return Err(RpcError::invalid_params(
                        "ledger has too many transactions for inline expansion; query by tx hash or ledger_data",
                    ));
                }
                let entry = crate::rpc::history::format_ledger_tx_entry_versioned(
                    key,
                    payload,
                    tx_map.kind(),
                    seq,
                    header.close_time,
                    validated,
                    expand,
                    binary,
                    api_version,
                    net_id,
                )?;
                approx_bytes = approx_bytes
                    .saturating_add(crate::rpc::history::tx::json_value_byte_len(&entry))
                    .saturating_add(1);
                if approx_bytes > crate::rpc::history::tx::MAX_LEDGER_EXPAND_RESPONSE_BYTES {
                    return Err(RpcError::invalid_params(
                        "ledger response exceeds maximum inline byte limit; query by tx hash or ledger_data",
                    ));
                }
                txs_json.push(entry);
            }
        } else if !is_open && header.tx_hash != [0u8; 32] {
            return Err(RpcError::lgr_not_found("ledger transactions not found"));
        }
        ledger_map.insert("transactions".to_owned(), Value::Array(txs_json));
    }

    let mut accts_json = Vec::with_capacity(leaves.len());
    for (key, payload) in leaves {
        let key_hex = hex::encode_upper(key);
        let entry = if !expand {
            Value::String(key_hex)
        } else if binary {
            json!({
                "index": key_hex,
                "data": hex::encode_upper(payload),
            })
        } else {
            let sle = deserialize(payload).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
            let mut sle_json =
                stobject_to_json(&sle).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
            if let Some(m) = sle_json.as_object_mut() {
                m.insert("index".to_owned(), Value::String(key_hex));
            }
            sle_json
        };
        approx_bytes = approx_bytes
            .saturating_add(crate::rpc::history::tx::json_value_byte_len(&entry))
            .saturating_add(1);
        if approx_bytes > crate::rpc::history::tx::MAX_LEDGER_EXPAND_RESPONSE_BYTES {
            return Err(RpcError::invalid_params(
                "ledger response exceeds maximum inline byte limit; query by tx hash or ledger_data",
            ));
        }
        accts_json.push(entry);
    }
    ledger_map.insert("accountState".to_owned(), Value::Array(accts_json));

    let mut res = serde_json::Map::new();
    res.insert("status".to_owned(), Value::String("success".to_owned()));
    res.insert("validated".to_owned(), Value::Bool(validated));
    if is_open {
        res.insert("ledger_current_index".to_owned(), json!(seq));
    } else {
        res.insert("ledger_index".to_owned(), json!(seq));
        res.insert("ledger_hash".to_owned(), Value::String(hash_hex));
    }
    res.insert("ledger".to_owned(), Value::Object(ledger_map));
    Ok(Value::Object(res))
}

/// Validates `tx_json` for `submit_multisigned` matching `rippled`:
/// requires `"SigningPubKey": ""` and a non-empty `"Signers"` array where every entry is
/// `{"Signer": {"Account": ..., "SigningPubKey": ..., "TxnSignature": ...}}` with non-empty strings.
pub(crate) fn validate_submit_multisigned_tx_json(tx_val: &Value) -> Result<(), RpcError> {
    if tx_val.get("SigningPubKey").and_then(Value::as_str) != Some("") {
        return Err(RpcError::invalid_params(
            "Field 'SigningPubKey' must be present and empty for multisigned transactions.",
        ));
    }
    let Some(signers) = tx_val
        .get("Signers")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty())
    else {
        return Err(RpcError::invalid_params(
            "Field 'Signers' must be a non-empty array.",
        ));
    };
    for entry in signers {
        let Some(signer) = entry.get("Signer").and_then(Value::as_object) else {
            return Err(RpcError::invalid_params(
                "Each entry in 'Signers' must be an object containing 'Signer'.",
            ));
        };
        for field in ["Account", "SigningPubKey", "TxnSignature"] {
            if !signer
                .get(field)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(RpcError::invalid_params(format!(
                    "Signer entry missing non-empty string field '{field}'."
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod submit_multisigned_tests {
    use super::*;

    #[test]
    fn validate_submit_multisigned_rejects_missing_signers_or_non_empty_pub_key() {
        let valid_signer = json!({
            "Signer": {
                "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "SigningPubKey": "03AABB",
                "TxnSignature": "30440220CCDD"
            }
        });

        // Missing SigningPubKey
        let err = validate_submit_multisigned_tx_json(&json!({
            "TransactionType": "Payment",
            "Signers": [valid_signer.clone()]
        }))
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // Missing Signers
        let err = validate_submit_multisigned_tx_json(&json!({
            "TransactionType": "Payment",
            "SigningPubKey": ""
        }))
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // Empty Signers array
        let err = validate_submit_multisigned_tx_json(&json!({
            "TransactionType": "Payment",
            "SigningPubKey": "",
            "Signers": []
        }))
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // Non-empty SigningPubKey
        let err = validate_submit_multisigned_tx_json(&json!({
            "TransactionType": "Payment",
            "SigningPubKey": "03AABB",
            "Signers": [valid_signer.clone()]
        }))
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // Malformed Signer entry (missing TxnSignature)
        let err = validate_submit_multisigned_tx_json(&json!({
            "TransactionType": "Payment",
            "SigningPubKey": "",
            "Signers": [{"Signer": {"Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "SigningPubKey": "03AABB"}}]
        }))
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // Valid multisigned tx_json
        assert!(validate_submit_multisigned_tx_json(&json!({
            "TransactionType": "Payment",
            "SigningPubKey": "",
            "Signers": [valid_signer]
        }))
        .is_ok());
    }

    #[test]
    fn format_ledger_accounts_rejects_missing_tx_map_for_nonzero_tx_hash() {
        let mut header = xrpl_shamap::LedgerHeader {
            ledger_seq: 42,
            tx_hash: [0xAB; 32],
            validated: true,
            ..Default::default()
        };
        let err = format_ledger_accounts_response(
            &header,
            None,
            &[],
            false,
            true,
            false,
            true,
            false,
            false,
            1,
            0,
        )
        .unwrap_err();
        assert_eq!(err.error, "lgrNotFound");

        // Empty ledger (all-zero tx_hash) is allowed to return an empty transactions array.
        header.tx_hash = [0u8; 32];
        let ok = format_ledger_accounts_response(
            &header,
            None,
            &[],
            false,
            true,
            false,
            true,
            false,
            false,
            1,
            0,
        )
        .unwrap();
        assert_eq!(ok["ledger"]["transactions"], json!([]));
    }

    #[test]
    fn open_view_snapshot_cache_reuses_arc_and_invalidates_on_mutation() {
        let mut view = OpenView::genesis(
            xrpl_tx_engine::Rules::default(),
            xrpl_tx_engine::FeeSettings::default(),
            true,
        );
        // Populate 2,000 synthetic tx entries into open_view.
        for i in 0u32..2_000 {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&i.to_be_bytes());
            view.raw_tx_insert(Hash256(key), &[0x11, 0x22, 0x33], None)
                .unwrap();
        }

        let mut epoch: u64 = 1;
        #[allow(clippy::type_complexity)]
        let mut cache: Option<((u64, u32, usize, u64), Arc<OpenView>)> = None;
        let local_clones = std::sync::atomic::AtomicUsize::new(0);
        let mut snapshot_for = |v: &OpenView, ep: u64| -> Arc<OpenView> {
            let key = open_view_cache_key(v, ep);
            if let Some((cached_key, cached_view)) = &cache {
                if *cached_key == key {
                    return Arc::clone(cached_view);
                }
            }
            local_clones.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let snap = Arc::new(v.clone());
            cache = Some((key, Arc::clone(&snap)));
            snap
        };

        let first = snapshot_for(&view, epoch);
        for _ in 0..31 {
            let next = snapshot_for(&view, epoch);
            assert!(
                Arc::ptr_eq(&first, &next),
                "concurrent current reads must share one cached Arc<OpenView>"
            );
        }
        assert_eq!(
            local_clones.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "OpenView must be cloned at most once for identical fingerprints"
        );
        assert_eq!(first.tx_count(), 2_000);

        // Mutating open_view and advancing mutation_epoch invalidates the cached Arc and
        // exposes the new state without computing tx_map().root_hash().
        view.raw_tx_insert(Hash256([0xFFu8; 32]), &[0x44, 0x55], None)
            .unwrap();
        epoch = epoch.wrapping_add(1);
        let updated = snapshot_for(&view, epoch);
        assert!(!Arc::ptr_eq(&first, &updated));
        assert_eq!(
            local_clones.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "mutated OpenView must miss the cache and clone once"
        );
        assert_eq!(updated.tx_count(), 2_001);
    }

    #[test]
    fn fallback_ledger_expand_sem_gates_tx_expansions_and_allows_header_only() {
        let sem = Arc::new(tokio::sync::Semaphore::new(
            MAX_CONCURRENT_FALLBACK_LEDGER_EXPANDS,
        ));
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_FALLBACK_LEDGER_EXPANDS {
            let permit = try_acquire_fallback_ledger_expand_permit(
                &sem,
                &json!({"ledger_index": "current", "transactions": true, "expand": true}),
            )
            .expect("available permit must succeed")
            .expect("transactions=true must acquire a permit");
            held.push(permit);
        }

        // Saturated semaphore must reject current/closed/historical tx expansions with tooBusy.
        for params in [
            json!({"ledger_index": "current", "transactions": true, "expand": true}),
            json!({"ledger_index": "closed", "transactions": true}),
            json!({"ledger_index": 1, "expand": true}),
            json!({"ledger_index": "current", "full": true}),
        ] {
            let err = try_acquire_fallback_ledger_expand_permit(&sem, &params)
                .expect_err("saturated fallback ledger expand sem must reject with tooBusy");
            assert_eq!(err.error, "tooBusy");
        }

        // Header-only requests must not consume or block on the expand semaphore.
        assert!(try_acquire_fallback_ledger_expand_permit(
            &sem,
            &json!({"ledger_index": "current"})
        )
        .expect("header-only ledger request must bypass expand sem")
        .is_none());

        // Dropping one permit immediately allows the next expansion.
        held.pop();
        assert!(try_acquire_fallback_ledger_expand_permit(
            &sem,
            &json!({"ledger_index": "current", "transactions": true, "expand": true})
        )
        .expect("released permit must allow expansion")
        .is_some());
    }

    #[tokio::test]
    async fn dispatch_ledger_rpc_fallback_enforces_expand_semaphore() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl_handlers_ledger_expand_sem_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = crate::config::ValidatorConfig::default_for_standalone();
        cfg.node_db.path = Some(dir.clone());
        cfg.resolved_node_db_path = dir.clone();
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.rpc_addr = None;

        let running = crate::ValidatorNode::start(cfg).await.unwrap();
        let handle = running.handle();

        // Saturate the fallback ledger expansion semaphore.
        let sem = fallback_ledger_expand_sem();
        let mut held = Vec::new();
        while let Ok(permit) = Arc::clone(sem).try_acquire_owned() {
            held.push(permit);
        }
        assert!(
            !held.is_empty(),
            "fallback_ledger_expand_sem must have permits available"
        );

        // 1. Current ledger with transactions=true & expand=true fails immediately with tooBusy.
        let err1 = handle
            .call_rpc(
                "ledger",
                json!({"ledger_index": "current", "transactions": true, "expand": true}),
            )
            .await
            .expect_err("saturated fallback sem must reject current ledger expansion");
        assert_eq!(err1.error, "tooBusy");

        // 2. Full ledger expansion on closed ledger (always falls back to dispatch_ledger_rpc)
        //    fails immediately with tooBusy.
        let err2 = handle
            .call_rpc("ledger", json!({"ledger_index": "closed", "full": true}))
            .await
            .expect_err("saturated fallback sem must reject full closed ledger expansion");
        assert_eq!(err2.error, "tooBusy");

        // 3. Header-only current ledger still succeeds even while expand sem is saturated.
        let ok3 = handle
            .call_rpc("ledger", json!({"ledger_index": "current"}))
            .await
            .expect("header-only current ledger must succeed while saturated");
        assert!(ok3.get("ledger").is_some());

        // 4. Releasing a permit allows current ledger expansion to succeed again.
        held.pop();
        let ok4 = handle
            .call_rpc(
                "ledger",
                json!({"ledger_index": "current", "transactions": true, "expand": true}),
            )
            .await
            .expect("current ledger expansion must succeed after permit release");
        assert!(ok4.get("ledger").is_some());

        drop(held);
        let _ = running.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
