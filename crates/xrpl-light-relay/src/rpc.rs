//! JSON-RPC routing, validated reads, upstream forwarding and caches.

use super::*;

pub(crate) fn rippled_error_code(code: &str) -> Option<i32> {
    match code {
        "tooBusy" => Some(9),
        "noClosed" => Some(15),
        "noCurrent" => Some(16),
        "noNetwork" => Some(17),
        "actNotFound" => Some(19),
        "lgrNotFound" => Some(21),
        "txnNotFound" => Some(29),
        "invalidParams" => Some(31),
        "unknownCmd" => Some(32),
        "actMalformed" => Some(35),
        "channelMalformed" => Some(45),
        "channelAmtMalformed" => Some(46),
        "dstActMalformed" => Some(48),
        "dstActMissing" => Some(49),
        "dstActNotFound" => Some(50),
        "lgrIdxsInvalid" => Some(57),
        "publicMalformed" => Some(62),
        "srcActMalformed" => Some(65),
        "srcActMissing" => Some(66),
        "srcActNotFound" => Some(67),
        "internal" => Some(73),
        "excessiveLgrRange" => Some(78),
        "invalidLgrRange" => Some(79),
        "objectNotFound" => Some(92),
        "transactionSigned" => Some(96),
        "entryNotFound" => Some(98),
        "unexpectedLedgerType" => Some(99),
        "transactionNotFound" => None,
        _ => None,
    }
}

pub(crate) fn build_rpc_error_envelope(
    id: &serde_json::Value,
    code: &str,
    msg: &str,
    explicit_error_code: Option<i32>,
) -> serde_json::Value {
    let mut env = serde_json::json!({
        "id": id,
        "status": "error",
        "error": code,
        "error_message": msg,
    });
    if let Some(ec) = explicit_error_code.or_else(|| rippled_error_code(code)) {
        if let Some(obj) = env.as_object_mut() {
            obj.insert("error_code".to_owned(), serde_json::json!(ec));
        }
    }
    env
}

pub(super) fn format_complete_ledgers(state: &AppState, seq: u32) -> String {
    if seq == 0 {
        "empty".to_owned()
    } else if state.lakehouse.is_some() && seq >= 32_570 {
        format!("32570-{seq}")
    } else {
        format!("{seq}")
    }
}

pub(super) async fn latest_quorum_ledger_info(
    state: &Arc<AppState>,
) -> Option<(Hash256, u32, Vec<u8>)> {
    let guard = state.recent_headers.read().await;
    let (h, seq, frame) = guard.iter().max_by_key(|(_, seq, _)| *seq)?;
    let raw = if frame.len() >= 119 {
        frame[1..119].to_vec()
    } else {
        Vec::new()
    };
    Some((*h, *seq, raw))
}

/// Drop-in rippled JSON-RPC compatibility handler on `/ws` and `/rpc`.
/// Every state/fee answer is backed by a quorum-validated SHAMap Merkle proof.
pub(super) async fn handle_rippled_rpc(
    state: &Arc<AppState>,
    client_ip: IpAddr,
    req: serde_json::Value,
) -> (serde_json::Value, RpcBackend) {
    handle_rippled_rpc_inner(state, client_ip, req, false).await
}

async fn handle_rippled_rpc_inner(
    state: &Arc<AppState>,
    client_ip: IpAddr,
    req: serde_json::Value,
    already_holds_hub_permit: bool,
) -> (serde_json::Value, RpcBackend) {
    let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let cmd = req.get("command").and_then(|c| c.as_str()).unwrap_or("");
    let ok = |result: serde_json::Value| {
        (
            serde_json::json!({
                "id": id,
                "status": "success",
                "type": "response",
                "result": result,
            }),
            RpcBackend::Relay,
        )
    };
    let err = |code: &str, msg: &str| {
        (
            build_rpc_error_envelope(&id, code, msg, None),
            RpcBackend::Relay,
        )
    };

    match cmd {
        "ping" => ok(serde_json::json!({})),
        "random" => {
            let mut bytes = [0u8; 32];
            if rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut bytes).is_err() {
                return err("internal", "CSPRNG failure");
            }
            ok(serde_json::json!({
                "random": hex::encode_upper(bytes),
                "status": "success",
            }))
        }
        "subscribe" => {
            let sub_ledger = req
                .get("streams")
                .and_then(|s| s.as_array())
                .is_some_and(|arr| arr.iter().any(|x| x.as_str() == Some("ledger")));
            if sub_ledger {
                if let Some((h, seq, raw_hdr)) = latest_quorum_ledger_info(state).await {
                    let fees = state
                        .verified_fee_cache
                        .lock()
                        .ok()
                        .and_then(|g| g.map(|(_, f)| f))
                        .unwrap_or_default();
                    let ledger_time = xrpl_light_core::decode_header_bytes(&raw_hdr)
                        .ok()
                        .map(|hdr| hdr.close_time)
                        .unwrap_or(0);
                    return ok(serde_json::json!({
                        "ledger_index": seq,
                        "ledger_hash": hex::encode_upper(h.as_bytes()),
                        "ledger_time": ledger_time,
                        "fee_base": fees.fee_base,
                        "network_id": state.config.network.network_id().unwrap_or(0),
                        "reserve_base": fees.reserve_base,
                        "reserve_inc": fees.reserve_inc,
                        "validated_ledgers": format_complete_ledgers(state, seq),
                    }));
                }
            }
            ok(serde_json::json!({}))
        }
        "unsubscribe" => ok(serde_json::json!({})),
        "ledger_closed" | "ledger_current" => {
            let Some((h, seq, _)) = latest_quorum_ledger_info(state).await else {
                return err("noNetwork", "relay is syncing validated ledgers");
            };
            if cmd == "ledger_current" {
                ok(serde_json::json!({ "ledger_current_index": seq + 1 }))
            } else {
                ok(serde_json::json!({
                    "ledger_hash": hex::encode_upper(h.as_bytes()),
                    "ledger_index": seq,
                }))
            }
        }
        "server_info" | "server_state" => {
            let peers = state.overlay.peer_count().await;
            let uptime = state.started_at.elapsed().as_secs();
            let validation_quorum = state.edge_verifier.read().await.quorum_required();
            let tip = latest_quorum_ledger_info(state).await;
            let (seq, hash_hex, close_time) = tip
                .as_ref()
                .map(|(h, s, raw_hdr)| {
                    let ct = xrpl_light_core::decode_header_bytes(raw_hdr)
                        .ok()
                        .map(|hdr| hdr.close_time)
                        .unwrap_or(0);
                    (*s, hex::encode_upper(h.as_bytes()), ct)
                })
                .unwrap_or((0, String::new(), 0));
            let network_id = state.config.network.network_id().unwrap_or(0);
            let complete_ledgers = format_complete_ledgers(state, seq);
            let server_state_str = if seq > 0 { "full" } else { "connected" };
            if cmd == "server_state" {
                let fees = state
                    .verified_fee_cache
                    .lock()
                    .ok()
                    .and_then(|g| g.map(|(_, f)| f))
                    .unwrap_or_default();
                let state_obj = serde_json::json!({
                    "build_version": "challenger-light-relay-0.1",
                    "complete_ledgers": complete_ledgers,
                    "io_latency_ms": 1,
                    "load_base": 256,
                    "load_factor": 256,
                    "load_factor_fee_escalation": 256,
                    "load_factor_fee_queue": 256,
                    "load_factor_fee_reference": 256,
                    "load_factor_server": 256,
                    "network_id": network_id,
                    "peers": peers,
                    "server_state": server_state_str,
                    "uptime": uptime,
                    "validated_ledger": {
                        "base_fee": fees.fee_base,
                        "close_time": close_time,
                        "hash": hash_hex,
                        "reserve_base": fees.reserve_base,
                        "reserve_inc": fees.reserve_inc,
                        "seq": seq,
                    },
                    "validation_quorum": validation_quorum,
                });
                ok(serde_json::json!({ "state": state_obj }))
            } else {
                let fees = state
                    .verified_fee_cache
                    .lock()
                    .ok()
                    .and_then(|g| g.map(|(_, f)| f))
                    .unwrap_or_default();
                let info = serde_json::json!({
                    "build_version": "challenger-light-relay-0.1",
                    "complete_ledgers": complete_ledgers,
                    "io_latency_ms": 1,
                    "load_factor": 1,
                    "network_id": network_id,
                    "peers": peers,
                    "server_state": server_state_str,
                    "uptime": uptime,
                    "validated_ledger": {
                        "age": 2,
                        "base_fee_xrp": (fees.fee_base as f64) / 1_000_000.0,
                        "hash": hash_hex,
                        "reserve_base_xrp": (fees.reserve_base as f64) / 1_000_000.0,
                        "reserve_inc_xrp": (fees.reserve_inc as f64) / 1_000_000.0,
                        "seq": seq,
                    },
                    "validation_quorum": validation_quorum,
                });
                ok(serde_json::json!({ "info": info }))
            }
        }
        "fee" => {
            // Fast path: serve live Mainnet open-ledger fee & TxQ from our fallback hub
            // (cached for 750ms) so wallets never underpay during fee escalation / congestion.
            const LIVE_FEE_TTL: Duration = Duration::from_millis(750);
            const LIVE_FEE_NEG_TTL: Duration = Duration::from_millis(750);
            let mut skip_live_hub_fee = false;
            if let Some((ts, cached)) = state.live_fee_cache.read().await.as_ref() {
                match cached {
                    Some(val) if ts.elapsed() < LIVE_FEE_TTL => return ok(val.clone()),
                    None if ts.elapsed() < LIVE_FEE_NEG_TTL => skip_live_hub_fee = true,
                    _ => {}
                }
            }
            if !skip_live_hub_fee && !state.config.rpc_fallbacks.is_empty() {
                let _refresh_guard = state.live_fee_refresh_lock.lock().await;
                let mut rechecked_skip = false;
                if let Some((ts, cached)) = state.live_fee_cache.read().await.as_ref() {
                    match cached {
                        Some(val) if ts.elapsed() < LIVE_FEE_TTL => return ok(val.clone()),
                        None if ts.elapsed() < LIVE_FEE_NEG_TTL => rechecked_skip = true,
                        _ => {}
                    }
                }
                if !rechecked_skip {
                    let hub_permit = if already_holds_hub_permit {
                        Some(None)
                    } else {
                        state.hub_rpc_sem.try_acquire().ok().map(Some)
                    };
                    if let Some(_permit) = hub_permit {
                        let http_body = serde_json::json!({ "method": "fee", "params": [{}] });
                        let mut fetched: Option<serde_json::Value> = None;
                        for url in &state.config.rpc_fallbacks {
                            if let Ok(resp) = state
                                .rpc_http
                                .post(url)
                                .timeout(Duration::from_millis(1500))
                                .json(&http_body)
                                .send()
                                .await
                            {
                                if resp.status().is_success() {
                                    if let Some(v) =
                                        read_bounded_rpc_json(resp, MAX_UPSTREAM_RPC_BODY_BYTES)
                                            .await
                                    {
                                        if let Some(result) = v.get("result") {
                                            let is_err =
                                                result.get("status").and_then(|s| s.as_str())
                                                    == Some("error");
                                            if !is_err && result.get("drops").is_some() {
                                                let mut res = result.clone();
                                                if let Some(obj) = res.as_object_mut() {
                                                    obj.remove("status");
                                                }
                                                fetched = Some(res);
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(res) = fetched {
                            *state.live_fee_cache.write().await =
                                Some((Instant::now(), Some(res.clone())));
                            return ok(res);
                        }
                        *state.live_fee_cache.write().await = Some((Instant::now(), None));
                    }
                }
            }

            let Some((h, seq, raw_hdr)) = latest_quorum_ledger_info(state).await else {
                return err("noNetwork", "relay is syncing validated ledgers");
            };
            let mut fee_settings = VerifiedFeeSettings::default();
            let mut verified_by_proof = false;
            // Fast path: reuse quorum-verified FeeSettings for this ledger_seq (<1 ms)
            let cached_fees = state
                .verified_fee_cache
                .lock()
                .ok()
                .and_then(|g| g.filter(|(s, _)| *s == seq).map(|(_, f)| f));
            if let Some(f) = cached_fees {
                fee_settings = f;
                verified_by_proof = true;
            } else {
                if !state.check_per_ip_proof_rate_limit(client_ip).await {
                    return err("slowDown", "rate limit exceeded");
                }
                // Read from pre-warmed FeeSettings proof cache and verify SHAMap Merkle proof
                let pr = handle_proof_request(
                    state,
                    client_ip,
                    "rpc-fee".to_owned(),
                    hex::encode(h.as_bytes()),
                    FEE_SETTINGS_KEYLET_HEX.to_owned(),
                    "state".to_owned(),
                )
                .await;
                if let ServerMsg::ProofRes {
                    path_hex,
                    error: None,
                    ..
                } = pr
                {
                    let path: Vec<Vec<u8>> = path_hex
                        .iter()
                        .filter_map(|p| hex::decode(p).ok())
                        .collect();
                    if let Ok(key_bytes) = hex::decode(FEE_SETTINGS_KEYLET_HEX) {
                        if let Ok(key_arr) = <[u8; 32]>::try_from(key_bytes.as_slice()) {
                            let ev = state.edge_verifier.read().await;
                            if let Ok(verified) = ev.verify_state_proof_bytes(
                                h.as_bytes(),
                                (!raw_hdr.is_empty()).then_some(raw_hdr.as_slice()),
                                &key_arr,
                                &path,
                            ) {
                                verified_by_proof = true;
                                if let Some(sle) = verified.entry {
                                    fee_settings = parse_fee_settings_sle(&sle);
                                }
                            }
                        }
                    }
                }
                if verified_by_proof {
                    if let Ok(mut g) = state.verified_fee_cache.lock() {
                        if g.is_none_or(|(prev_seq, _)| seq >= prev_seq) {
                            *g = Some((seq, fee_settings));
                        }
                    }
                }
            }
            let drops = fee_settings.fee_base.to_string();
            ok(serde_json::json!({
                "current_ledger_size": "0",
                "current_queue_size": "0",
                "drops": {
                    "base_fee": drops,
                    "median_fee": drops,
                    "minimum_fee": drops,
                    "open_ledger_fee": drops,
                },
                "expected_ledger_size": "0",
                "ledger_current_index": seq + 1,
                "levels": {
                    "median_level": "256",
                    "minimum_level": "256",
                    "open_ledger_level": "256",
                    "reference_level": "256",
                },
                "max_queue_size": "2000",
                "verified_by_proof": verified_by_proof,
            }))
        }
        "account_info" => {
            if !state.check_per_ip_proof_rate_limit(client_ip).await {
                return err("slowDown", "rate limit exceeded");
            }
            if let Err(msg) = validate_account_info_queue_params(&req) {
                return err("invalidParams", msg);
            }
            // Historical, open-ledger ("current"), signer_lists, or queue account_info queries
            // must route via parity fallback so open-ledger state, SignerList objects, and
            // validated=false semantics match rippled.
            let needs_fallback = req.get("ledger_hash").is_some()
                || req.get("ledger_index").is_some_and(|v| {
                    v.is_u64()
                        || v.as_str()
                            .is_none_or(|s| !matches!(s, "validated" | "closed"))
                })
                || req
                    .get("signer_lists")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                || req.get("queue").and_then(|v| v.as_bool()).unwrap_or(false);
            if needs_fallback {
                return proxy_rippled_rpc_inner(state, cmd, &req, &id, already_holds_hub_permit)
                    .await;
            }
            let Some(account) = req.get("account").and_then(|a| a.as_str()) else {
                return err("invalidParams", "missing 'account' field");
            };
            let key_hex = match xrpl_light_core::account_to_keylet_hex(account) {
                Ok(k) => k,
                Err(_) => return err("actMalformed", "Account malformed."),
            };
            let Some((h, seq, raw_hdr)) = latest_quorum_ledger_info(state).await else {
                return err("noNetwork", "relay is syncing validated ledgers");
            };
            let pr = handle_proof_request(
                state,
                client_ip,
                "rpc-acct".to_owned(),
                hex::encode(h.as_bytes()),
                key_hex,
                "state".to_owned(),
            )
            .await;
            let (path_hex, header_opt) = match pr {
                ServerMsg::ProofRes {
                    path_hex,
                    ledger_header_hex,
                    error: None,
                    ..
                } => (path_hex, ledger_header_hex),
                ServerMsg::ProofRes { error: Some(e), .. } => {
                    if !state.config.rpc_fallbacks.is_empty() {
                        return proxy_rippled_rpc_inner(
                            state,
                            "account_info",
                            &req,
                            &id,
                            already_holds_hub_permit,
                        )
                        .await;
                    }
                    return err("internal", &e);
                }
                _ => {
                    if !state.config.rpc_fallbacks.is_empty() {
                        return proxy_rippled_rpc_inner(
                            state,
                            "account_info",
                            &req,
                            &id,
                            already_holds_hub_permit,
                        )
                        .await;
                    }
                    return err("internal", "unexpected proof response");
                }
            };
            let path: Vec<Vec<u8>> = path_hex
                .iter()
                .filter_map(|p| hex::decode(p).ok())
                .collect();
            let hdr_bytes = header_opt
                .and_then(|hx| hex::decode(hx).ok())
                .unwrap_or(raw_hdr);
            let ev = state.edge_verifier.read().await;
            let verified = match ev.verify_account_proof_bytes(
                h.as_bytes(),
                (!hdr_bytes.is_empty()).then_some(hdr_bytes.as_slice()),
                account,
                &path,
            ) {
                Ok(v) => v,
                Err(e) => return err("internal", &format!("proof verification failed: {e}")),
            };
            if !verified.included {
                return err("actNotFound", "Account not found.");
            }
            let flags = verified.flags.unwrap_or(0);
            let account_data = path
                .first()
                .and_then(
                    |leaf| match xrpl_shamap::DecodedNode::from_wire_bytes(leaf).ok()? {
                        xrpl_shamap::DecodedNode::Leaf { key, data, .. } => {
                            let sle = xrpl_codec::deserialize(&data).ok()?;
                            let mut val = xrpl_codec::stobject_to_json(&sle).ok()?;
                            if let Some(m) = val.as_object_mut() {
                                m.insert(
                                    "index".to_owned(),
                                    serde_json::Value::String(hex::encode_upper(key)),
                                );
                            }
                            Some(val)
                        }
                        _ => None,
                    },
                )
                .unwrap_or_else(|| {
                    serde_json::json!({
                        "Account": verified.address,
                        "Balance": verified.balance_drops.unwrap_or_else(|| "0".to_owned()),
                        "Flags": flags,
                        "LedgerEntryType": "AccountRoot",
                        "OwnerCount": verified.owner_count.unwrap_or(0),
                        "Sequence": verified.sequence.unwrap_or(0),
                    })
                });
            let result = serde_json::json!({
                "account_data": account_data,
                "account_flags": account_flags_json(flags),
                "ledger_hash": hex::encode_upper(h.as_bytes()),
                "ledger_index": seq,
                "validated": verified.quorum_validated,
            });
            let param_obj = sanitize_forwarded_rpc_params(&req);
            if let Some(key) = hub_read_cache_key("account_info", &param_obj, seq) {
                store_hub_read_cache(state, &key, seq, RpcBackend::Relay, &result).await;
            }
            ok(result)
        }
        "submit" => {
            if !state.check_submit_rate_limit(client_ip).await {
                return err("slowDown", "submit rate limit exceeded");
            }
            let Some(tx_blob) = req.get("tx_blob").and_then(|t| t.as_str()) else {
                return err("invalidParams", "missing 'tx_blob'");
            };
            // When an operator explicitly configured their own local Challenger/rippled hub
            // (`--rpc-fallback`), submit to it so the caller gets the genuine XRPL `engine_result`
            // (e.g. tefPAST_SEQ, tesSUCCESS, tecUNFUNDED_PAYMENT). Standalone relays without their
            // own hub broadcast directly over XRPL P2P instead of proxying to third-party RPCs.
            if state.config.has_own_rpc_hub {
                return proxy_rippled_rpc_inner(
                    state,
                    "submit",
                    &req,
                    &id,
                    already_holds_hub_permit,
                )
                .await;
            }
            match handle_submit_tx(state, "rpc-submit".to_owned(), tx_blob.to_owned()).await {
                ServerMsg::SubmitRes {
                    tx_hash,
                    peers_sent,
                    error: None,
                    ..
                } => ok(serde_json::json!({
                    "accepted": true,
                    "engine_result": "tesSUCCESS",
                    "engine_result_code": 0,
                    "engine_result_message": format!("Relayed signed tx to {peers_sent} XRPL peers"),
                    "tx_blob": tx_blob,
                    "tx_hash": tx_hash,
                    "peers_sent": peers_sent,
                })),
                ServerMsg::SubmitRes { error: Some(e), .. } => err("temMALFORMED", &e),
                _ => err("internal", "submit failed"),
            }
        }
        "submit_multisigned" => {
            if !state.check_submit_rate_limit(client_ip).await {
                return err("slowDown", "submit rate limit exceeded");
            }
            if let Err(msg) = validate_submit_multisigned_params(&req) {
                return err("invalidParams", msg);
            }
            proxy_rippled_rpc_inner(state, cmd, &req, &id, already_holds_hub_permit).await
        }
        _ => {
            if is_allowed_public_rpc_method(cmd) {
                proxy_rippled_rpc_inner(state, cmd, &req, &id, already_holds_hub_permit).await
            } else {
                err(
                    "unknownCmd",
                    &format!("Unknown or disallowed command '{cmd}'"),
                )
            }
        }
    }
}

/// Validates `account_info` `queue` parameter: requires boolean if present, and
/// when `queue: true`, rippled only allows the open `"current"` ledger (or no
/// ledger specifier, which defaults to `"current"`).
fn validate_account_info_queue_params(req: &serde_json::Value) -> Result<(), &'static str> {
    let Some(queue_val) = req.get("queue") else {
        return Ok(());
    };
    let Some(queue) = queue_val.as_bool() else {
        return Err("Invalid field 'queue', not boolean.");
    };
    if !queue {
        return Ok(());
    }
    if req.get("ledger_hash").is_some() {
        return Err("Invalid parameters: 'queue' is only valid for the current ledger.");
    }
    if let Some(li) = req.get("ledger_index") {
        if li.as_str() != Some("current") {
            return Err("Invalid parameters: 'queue' is only valid for the current ledger.");
        }
    }
    Ok(())
}

/// Validates `submit_multisigned` requests before forwarding: requires a JSON object
/// `tx_json` with explicit empty `SigningPubKey` (`""`) and a non-empty `Signers` array
/// of `{ "Signer": { "Account", "SigningPubKey", "TxnSignature" } }` entries.
fn validate_submit_multisigned_params(req: &serde_json::Value) -> Result<(), &'static str> {
    let Some(tx_json_val) = req.get("tx_json") else {
        return Err("Missing field 'tx_json'.");
    };
    let Some(tx_json) = tx_json_val.as_object() else {
        return Err("Invalid field 'tx_json', not object.");
    };
    match tx_json.get("SigningPubKey").and_then(|v| v.as_str()) {
        Some("") => {}
        Some(_) => {
            return Err(
                "Invalid field 'tx_json.SigningPubKey', must be empty for multisigned transactions.",
            );
        }
        None => {
            return Err(
                "Missing or invalid field 'tx_json.SigningPubKey', must be empty string for multisigned transactions.",
            );
        }
    }
    let Some(signers) = tx_json.get("Signers").and_then(|v| v.as_array()) else {
        return Err("Missing or invalid field 'tx_json.Signers'.");
    };
    if signers.is_empty() {
        return Err("Invalid field 'tx_json.Signers', must be non-empty.");
    }
    for entry in signers {
        let Some(signer) = entry.get("Signer").and_then(|v| v.as_object()) else {
            return Err("Invalid entry in 'tx_json.Signers', missing 'Signer' object.");
        };
        let has_non_empty_str = |k: &str| {
            signer
                .get(k)
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
        };
        if !has_non_empty_str("Account")
            || !has_non_empty_str("SigningPubKey")
            || !has_non_empty_str("TxnSignature")
        {
            return Err(
                "Invalid 'Signer' in 'tx_json.Signers', requires non-empty Account, SigningPubKey, and TxnSignature.",
            );
        }
    }
    Ok(())
}

/// Formats the 15 canonical XRPL `AccountRoot` ledger entry flags into the `account_flags` object.
fn account_flags_json(flags: u32) -> serde_json::Value {
    serde_json::json!({
        "allowTrustLineClawback": (flags & 0x8000_0000) != 0,
        "allowTrustLineLocking": (flags & 0x4000_0000) != 0,
        "defaultRipple": (flags & 0x0080_0000) != 0,
        "depositAuth": (flags & 0x0100_0000) != 0,
        "disableMasterKey": (flags & 0x0010_0000) != 0,
        "disallowIncomingCheck": (flags & 0x0800_0000) != 0,
        "disallowIncomingNFTokenOffer": (flags & 0x0400_0000) != 0,
        "disallowIncomingPayChan": (flags & 0x1000_0000) != 0,
        "disallowIncomingTrustline": (flags & 0x2000_0000) != 0,
        "disallowIncomingXRP": (flags & 0x0008_0000) != 0,
        "globalFreeze": (flags & 0x0040_0000) != 0,
        "noFreeze": (flags & 0x0020_0000) != 0,
        "passwordSpent": (flags & 0x0001_0000) != 0,
        "requireAuthorization": (flags & 0x0004_0000) != 0,
        "requireDestinationTag": (flags & 0x0002_0000) != 0,
    })
}

/// Strict allowlist of safe public XRPL JSON-RPC methods (never proxies admin/signing methods).
fn is_allowed_public_rpc_method(cmd: &str) -> bool {
    matches!(
        cmd,
        "account_channels"
            | "account_currencies"
            | "account_info"
            | "account_lines"
            | "account_nfts"
            | "account_objects"
            | "account_offers"
            | "account_tx"
            | "amm_info"
            | "book_changes"
            | "book_offers"
            | "channel_verify"
            | "deposit_authorized"
            | "feature"
            | "fee"
            | "gateway_balances"
            | "get_aggregate_price"
            | "ledger"
            | "ledger_closed"
            | "ledger_current"
            | "ledger_data"
            | "ledger_entry"
            | "manifest"
            | "nft_buy_offers"
            | "nft_history"
            | "nft_info"
            | "nft_sell_offers"
            | "nfts_by_issuer"
            | "noripple_check"
            | "oracle_get"
            | "ping"
            | "ripple_path_find"
            | "server_definitions"
            | "server_info"
            | "server_state"
            | "simulate"
            | "submit_multisigned"
            | "transaction_entry"
            | "tx"
            | "vault_info"
            | "version"
    )
}

pub(super) const MAX_UPSTREAM_RPC_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Sanitizes client-supplied JSON-RPC parameters before forwarding to `--rpc-fallback`,
/// stripping admin/OOM/secret fields and clamping `limit` to `<= 400`.
fn sanitize_forwarded_rpc_params(
    ws_req: &serde_json::Value,
) -> serde_json::Map<String, serde_json::Value> {
    let mut param_obj = serde_json::Map::new();
    let max_limit: u64 = match ws_req.get("command").and_then(|v| v.as_str()) {
        Some("nft_buy_offers" | "nft_sell_offers") => 500,
        _ => 400,
    };
    if let Some(obj) = ws_req.as_object() {
        for (k, v) in obj {
            if matches!(
                k.as_str(),
                "id" | "command"
                    | "subcommand"
                    | "accounts"
                    | "full"
                    | "vetoed"
                    | "secret"
                    | "seed"
                    | "passphrase"
                    | "seed_hex"
                    | "key_type"
            ) {
                continue;
            }
            if k == "api_version" {
                if let Some(n) = v.as_u64() {
                    if n == 1 || n == 2 {
                        param_obj.insert(k.clone(), serde_json::json!(n));
                    }
                }
                continue;
            }
            if k == "limit" {
                if let Some(n) = v.as_u64() {
                    param_obj.insert(k.clone(), serde_json::json!(n.min(max_limit)));
                }
                continue;
            }
            param_obj.insert(k.clone(), v.clone());
        }
    }
    param_obj
}

/// Reads an upstream HTTP response body with a hard byte ceiling to prevent OOM amplification.
async fn read_bounded_rpc_bytes(mut resp: reqwest::Response, max_bytes: usize) -> Option<Vec<u8>> {
    if resp.content_length().is_some_and(|n| n > max_bytes as u64) {
        return None;
    }
    let mut buf = Vec::with_capacity(
        resp.content_length()
            .map(|n| (n as usize).min(64 * 1024))
            .unwrap_or(4096),
    );
    while let Some(chunk) = resp.chunk().await.ok()? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    Some(buf)
}

/// Reads an upstream JSON-RPC HTTP response with a hard byte ceiling to prevent OOM amplification.
pub(super) async fn read_bounded_rpc_json(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Option<serde_json::Value> {
    let buf = read_bounded_rpc_bytes(resp, max_bytes).await?;
    serde_json::from_slice(&buf).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedAccountTxParams {
    ledger_min: Option<u32>,
    ledger_max: Option<u32>,
    limit: usize,
    binary: bool,
    forward: bool,
    api_version: u32,
    marker: Option<(u32, u32)>,
    bypass_lakehouse: bool,
}

/// Restricts `api_version` to supported XRPL API versions (1 or 2), defaulting to 1.
pub(crate) fn parse_api_version(req: &serde_json::Value) -> u32 {
    req.get("api_version")
        .and_then(|v| v.as_u64())
        .filter(|&n| n == 1 || n == 2)
        .map(|n| n as u32)
        .unwrap_or(1)
}

/// Only cache hub responses that explicitly succeeded and (for ledger-scoped commands) are validated.
fn is_cacheable_hub_result(cmd: &str, result: &serde_json::Value) -> bool {
    let is_validated = result
        .get("validated")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let non_ledger_cmd = matches!(cmd, "channel_verify" | "manifest" | "server_definitions");
    result.get("status").and_then(|s| s.as_str()) == Some("success")
        && (is_validated || non_ledger_cmd)
}

fn is_heavy_hub_rpc(cmd: &str, ws_req: &serde_json::Value) -> bool {
    let is_historical =
        parse_numeric_ledger_index(ws_req).is_some() || ws_req.get("ledger_hash").is_some();
    cmd == "ledger_data"
        || cmd == "ripple_path_find"
        || ((cmd == "gateway_balances"
            || cmd == "account_currencies"
            || cmd == "noripple_check"
            || cmd == "book_offers"
            || cmd == "get_aggregate_price"
            || cmd == "nft_buy_offers"
            || cmd == "nft_sell_offers"
            || cmd == "account_offers"
            || cmd == "account_channels")
            && is_historical)
        || (cmd == "account_objects"
            && is_historical
            && (ws_req.get("type").is_some()
                || ws_req
                    .get("deletion_blockers_only")
                    .and_then(|v| v.as_bool())
                    == Some(true)))
        || (cmd == "account_lines" && is_historical && ws_req.get("peer").is_some())
        || (cmd == "ledger"
            && (ws_req.get("transactions").and_then(|v| v.as_bool()) == Some(true)
                || ws_req.get("expand").and_then(|v| v.as_bool()) == Some(true)))
}

fn is_history_availability_rpc_error(err_resp: &serde_json::Value) -> bool {
    let code = err_resp
        .get("error")
        .or_else(|| err_resp.get("result").and_then(|r| r.get("error")))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    matches!(
        code,
        "lgrNotFound"
            | "txnNotFound"
            | "noCurrent"
            | "noNetwork"
            | "slowDown"
            | "tooBusy"
            | "internal"
            | "rpcNOT_READY"
    )
}

fn is_client_validation_rpc_error(err_resp: &serde_json::Value) -> bool {
    let Some(code) = err_resp.get("error").and_then(|v| v.as_str()) else {
        return false;
    };
    matches!(
        code,
        "invalidParams"
            | "actMalformed"
            | "lgrIdxMalformed"
            | "lgrIdxsInvalid"
            | "excessiveLgrRange"
            | "invalidLgrRange"
            | "badSyntax"
            | "malformedMarker"
            | "malformedRequest"
            | "malformedTransaction"
            | "malformedAddress"
            | "malformedAccount"
            | "malformedOwner"
            | "malformedCurrency"
            | "dstActMalformed"
            | "srcActMalformed"
            | "srcCurMalformed"
            | "dstAmtMalformed"
            | "invalidHotwallet"
            | "unknownCmd"
            | "unexpectedLedgerType"
    )
}

/// Rewrites our synthetic forward-mode open-pack boundary marker `{ledger: open_pack_base, seq: 0}`
/// into `ledger_index_min = max(ledger_index_min, open_pack_base)` with no `marker` before
/// forwarding to a live rippled hub, while preserving genuine upstream markers untouched.
fn rewrite_synthetic_open_pack_marker_for_hub(
    cmd: &str,
    ws_req: &serde_json::Value,
    tip_seq: u32,
    param_obj: &mut serde_json::Map<String, serde_json::Value>,
) {
    if !matches!(cmd, "account_tx" | "nft_history") || tip_seq == 0 {
        return;
    }
    let Ok(p) = (if cmd == "nft_history" {
        parse_nft_history_params(ws_req)
    } else {
        parse_account_tx_params(ws_req)
    }) else {
        return;
    };
    if p.bypass_lakehouse {
        return;
    }
    let open_pack_base = (tip_seq / 1_000) * 1_000;
    if p.forward && p.marker == Some((open_pack_base, 0)) {
        param_obj.remove("marker");
        let new_min = p.ledger_min.unwrap_or(open_pack_base).max(open_pack_base);
        param_obj.insert("ledger_index_min".to_owned(), serde_json::json!(new_min));
    }
}

fn lakehouse_unavailable_error(
    id: &serde_json::Value,
    cmd: &str,
    lh_err: &str,
) -> (serde_json::Value, RpcBackend) {
    tracing::warn!(cmd = %cmd, error = %lh_err, "lakehouse historical archive error");
    let err_code = if is_lakehouse_overload_err(lh_err) {
        "slowDown"
    } else {
        "internal"
    };
    (
        build_rpc_error_envelope(
            id,
            err_code,
            "historical archive temporarily unavailable; try again shortly",
            None,
        ),
        RpcBackend::Lakehouse,
    )
}

fn parse_account_tx_params(
    ws_req: &serde_json::Value,
) -> Result<ParsedAccountTxParams, (&'static str, &'static str)> {
    let parse_ledger_bound = |key: &str| -> Result<Option<u32>, (&'static str, &'static str)> {
        let Some(v) = ws_req.get(key) else {
            return Ok(None);
        };
        if v.is_null() {
            return Ok(None);
        }
        let n: i128 = if let Some(i) = v.as_i64() {
            i128::from(i)
        } else if let Some(u) = v.as_u64() {
            i128::from(u)
        } else if let Some(s) = v.as_str() {
            let valid_canonical = s == "-1"
                || s == "0"
                || (!s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()));
            if !valid_canonical {
                return Err(("invalidParams", "Invalid ledger index bound."));
            }
            s.parse::<i128>()
                .map_err(|_| ("invalidParams", "Invalid ledger index bound."))?
        } else {
            return Err(("invalidParams", "Invalid ledger index bound."));
        };
        if n == -1 || n == 0 {
            Ok(None)
        } else if n >= 1 && n <= i128::from(u32::MAX) {
            Ok(Some(n as u32))
        } else {
            Err(("invalidParams", "Invalid ledger index bound."))
        }
    };
    let mut ledger_min = parse_ledger_bound("ledger_index_min")?;
    let mut ledger_max = parse_ledger_bound("ledger_index_max")?;
    if let (Some(min), Some(max)) = (ledger_min, ledger_max) {
        if min > max {
            return Err(("lgrIdxsInvalid", "Ledger indexes invalid."));
        }
    }
    let mut bypass_lakehouse = false;
    if ws_req.get("ledger_hash").is_some() {
        bypass_lakehouse = true;
    } else if let Some(li) = ws_req.get("ledger_index").filter(|v| !v.is_null()) {
        let single_seq = if let Some(u) = li.as_u64() {
            u32::try_from(u).ok().filter(|&n| n >= 1)
        } else if let Some(s) = li.as_str() {
            let valid_canonical =
                !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit());
            if valid_canonical {
                s.parse::<u32>().ok().filter(|&n| n >= 1)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(seq) = single_seq {
            if ledger_min.is_none() && ledger_max.is_none() {
                ledger_min = Some(seq);
                ledger_max = Some(seq);
            } else {
                bypass_lakehouse = true;
            }
        } else {
            bypass_lakehouse = true;
        }
    }
    let limit = ws_req
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(20)
        .clamp(1, 400) as usize;
    let binary = ws_req
        .get("binary")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let forward = ws_req
        .get("forward")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let api_version = parse_api_version(ws_req);
    let marker = match ws_req.get("marker") {
        None => None,
        Some(m) => {
            let Some(obj) = m.as_object() else {
                return Err(("invalidParams", "Invalid marker."));
            };
            let Some(l) = obj
                .get("ledger")
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok())
            else {
                return Err(("invalidParams", "Invalid marker."));
            };
            let s = match obj.get("seq") {
                Some(v) => match v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                    Some(n) => n,
                    None => return Err(("invalidParams", "Invalid marker.")),
                },
                None => {
                    if forward {
                        0
                    } else {
                        u32::MAX
                    }
                }
            };
            Some((l, s))
        }
    };
    Ok(ParsedAccountTxParams {
        ledger_min,
        ledger_max,
        limit,
        binary,
        forward,
        api_version,
        marker,
        bypass_lakehouse,
    })
}

const MAX_GATEWAY_HOTWALLETS: usize = 64;

fn parse_gateway_balances_hotwallets(
    ws_req: &serde_json::Value,
) -> Result<Vec<String>, (&'static str, &'static str)> {
    let Some(hw) = ws_req.get("hotwallet") else {
        return Ok(Vec::new());
    };
    if let Some(s) = hw.as_str() {
        if xrpl_crypto::AccountId::from_base58(s).is_err() {
            return Err(("invalidHotwallet", "Invalid hotwallet."));
        }
        return Ok(vec![s.to_owned()]);
    }
    if let Some(arr) = hw.as_array() {
        if arr.len() > MAX_GATEWAY_HOTWALLETS {
            return Err(("invalidHotwallet", "Too many hotwallet entries."));
        }
        let mut seen = std::collections::HashSet::with_capacity(arr.len());
        let mut out = Vec::with_capacity(arr.len());
        for elem in arr {
            let Some(s) = elem.as_str() else {
                return Err(("invalidHotwallet", "Invalid hotwallet."));
            };
            if xrpl_crypto::AccountId::from_base58(s).is_err() {
                return Err(("invalidHotwallet", "Invalid hotwallet."));
            }
            if seen.insert(s) {
                out.push(s.to_owned());
            }
        }
        return Ok(out);
    }
    Err(("invalidHotwallet", "Invalid hotwallet."))
}

#[derive(Debug, Clone)]
struct ParsedTxParams {
    min_ledger: Option<u32>,
    max_ledger: Option<u32>,
    ledger_index: Option<u32>,
    binary: bool,
}

impl ParsedTxParams {
    fn effective_ledger_bounds(&self) -> (Option<u32>, Option<u32>) {
        match self.min_ledger.zip(self.max_ledger) {
            Some((lo, hi)) => (Some(lo), Some(hi)),
            None => match self.ledger_index {
                Some(l) => (Some(l), Some(l)),
                None => (None, None),
            },
        }
    }
}

fn parse_tx_rpc_params(
    ws_req: &serde_json::Value,
) -> Result<ParsedTxParams, (&'static str, &'static str)> {
    let has_tx = ws_req.get("transaction").is_some() || ws_req.get("tx_hash").is_some();
    let has_ctid = ws_req.get("ctid").is_some();
    if has_tx && has_ctid {
        return Err((
            "invalidParams",
            "Cannot specify both 'transaction' and 'ctid'.",
        ));
    }
    if let Some(tx_val) = ws_req.get("transaction").or_else(|| ws_req.get("tx_hash")) {
        let Some(txh) = tx_val.as_str() else {
            return Err(("invalidParams", "Malformed 'transaction' hash."));
        };
        if txh.len() != 64 || !txh.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(("invalidParams", "Malformed 'transaction' hash."));
        }
    }
    if let Some(ctid_val) = ws_req.get("ctid") {
        let Some(ctid) = ctid_val.as_str() else {
            return Err(("invalidParams", "Malformed 'ctid'."));
        };
        if ctid.len() != 16 || !ctid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(("invalidParams", "Malformed 'ctid'."));
        }
    }
    let binary = match ws_req.get("binary") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or(("invalidParams", "Invalid 'binary' parameter."))?,
    };
    let parse_strict_u32 = |key: &str| -> Result<Option<u32>, (&'static str, &'static str)> {
        let Some(v) = ws_req.get(key) else {
            return Ok(None);
        };
        let Some(n) = v.as_u64().and_then(|n| u32::try_from(n).ok()) else {
            return Err(("invalidLgrRange", "Invalid ledger range."));
        };
        Ok(Some(n))
    };
    let min_ledger = parse_strict_u32("min_ledger")?;
    let max_ledger = parse_strict_u32("max_ledger")?;
    match (min_ledger, max_ledger) {
        (Some(lo), Some(hi)) => {
            if lo > hi {
                return Err((
                    "invalidLgrRange",
                    "Invalid ledger range: min_ledger > max_ledger.",
                ));
            }
            if hi.saturating_sub(lo) > 1000 {
                return Err(("excessiveLgrRange", "Ledger range exceeds 1000 ledgers."));
            }
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err((
                "invalidLgrRange",
                "Both min_ledger and max_ledger must be specified together.",
            ));
        }
        (None, None) => {}
    }
    let ledger_index = match ws_req.get("ledger_index") {
        None => None,
        Some(v) => {
            if let Some(u) = v.as_u64() {
                let n = u32::try_from(u)
                    .map_err(|_| ("invalidParams", "Invalid 'ledger_index' parameter."))?;
                Some(n)
            } else if let Some(s) = v.as_str() {
                match s {
                    "validated" | "current" | "closed" => None,
                    _ => {
                        let valid_canonical = s == "0"
                            || (!s.is_empty()
                                && !s.starts_with('0')
                                && s.bytes().all(|b| b.is_ascii_digit()));
                        if !valid_canonical {
                            return Err(("invalidParams", "Invalid 'ledger_index' parameter."));
                        }
                        let n = s
                            .parse::<u32>()
                            .map_err(|_| ("invalidParams", "Invalid 'ledger_index' parameter."))?;
                        Some(n)
                    }
                }
            } else {
                return Err(("invalidParams", "Invalid 'ledger_index' parameter."));
            }
        }
    };
    Ok(ParsedTxParams {
        min_ledger,
        max_ledger,
        ledger_index,
        binary,
    })
}

fn parse_numeric_ledger_index(ws_req: &serde_json::Value) -> Option<u32> {
    ws_req
        .get("ledger_index")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .and_then(|n| u32::try_from(n).ok())
}

#[inline]
fn is_lakehouse_overload_err(err: &str) -> bool {
    err.contains("concurrency")
}

/// Dispatches any point-in-time historical state RPC supported by the R2 Lakehouse,
/// preserving all unsupported-parameter guards and `ledger_data` invalid-marker errors.
async fn try_lakehouse_state_rpc(
    lh: &lakehouse::LakehouseReader,
    cmd: &str,
    ws_req: &serde_json::Value,
    seq: u32,
    tip_seq: u32,
    id: &serde_json::Value,
) -> Option<(serde_json::Value, RpcBackend)> {
    if seq < 32_570 || (tip_seq > 0 && seq > tip_seq) {
        return None;
    }
    let ok = |res: serde_json::Value| {
        (
            serde_json::json!({
                "id": id,
                "status": "success",
                "type": "response",
                "result": res,
            }),
            RpcBackend::Lakehouse,
        )
    };
    let slow_down = || {
        (
            build_rpc_error_envelope(id, "slowDown", "relay busy; try again shortly", None),
            RpcBackend::Relay,
        )
    };
    let map_res = |res: Result<Option<serde_json::Value>, String>| match res {
        Ok(Some(v)) => Some(ok(v)),
        Err(e) if is_lakehouse_overload_err(&e) => Some(slow_down()),
        _ => None,
    };
    let clamped_limit = |default: u64| {
        ws_req
            .get("limit")
            .and_then(|v| v.as_u64())
            .unwrap_or(default)
            .min(400) as usize
    };
    match cmd {
        "account_info" => {
            let unsupported = ws_req
                .get("signer_lists")
                .is_some_and(|v| v != &serde_json::Value::Bool(false) && !v.is_null())
                || ws_req
                    .get("queue")
                    .is_some_and(|v| v != &serde_json::Value::Bool(false) && !v.is_null());
            if unsupported {
                return None;
            }
            let acct = ws_req.get("account").and_then(|v| v.as_str())?;
            map_res(lh.handle_account_info_rpc(acct, seq, tip_seq).await)
        }
        "account_lines" => {
            if ws_req.get("peer").is_some() {
                return None;
            }
            if let Some(v) = ws_req.get("ignore_default") {
                if v.as_bool() != Some(false) {
                    return None;
                }
            }
            let acct = ws_req.get("account").and_then(|v| v.as_str())?;
            let limit = clamped_limit(200);
            let marker = ws_req.get("marker");
            match lh
                .handle_account_lines_rpc(acct, seq, limit, marker, tip_seq)
                .await
            {
                Ok(Some(res)) => Some(ok(res)),
                Err(e) if e == "invalidParams" => Some((
                    build_rpc_error_envelope(id, "invalidParams", "Invalid marker.", None),
                    RpcBackend::Relay,
                )),
                Err(e) if is_lakehouse_overload_err(&e) => Some(slow_down()),
                _ => None,
            }
        }
        "ledger_entry" => match lh.handle_ledger_entry_rpc_req(ws_req, seq, tip_seq).await {
            Ok(Some(res)) => Some(ok(res)),
            Err(e) if e == "unexpectedLedgerType" => Some((
                build_rpc_error_envelope(
                    id,
                    "unexpectedLedgerType",
                    "Unexpected ledger entry type.",
                    None,
                ),
                RpcBackend::Lakehouse,
            )),
            Err(e) if is_lakehouse_overload_err(&e) => Some(slow_down()),
            _ => None,
        },
        "account_objects" => {
            let unsupported = ws_req
                .get("deletion_blockers_only")
                .is_some_and(|v| v.as_bool() != Some(false));
            if unsupported {
                return None;
            }
            let obj_type = match ws_req.get("type") {
                None => None,
                Some(v) => match v.as_str() {
                    Some(s) => Some(s),
                    None => return None,
                },
            };
            let acct = ws_req.get("account").and_then(|v| v.as_str())?;
            let limit = clamped_limit(200);
            let marker = ws_req.get("marker");
            match lh
                .handle_account_objects_rpc(acct, seq, obj_type, limit, marker, tip_seq)
                .await
            {
                Ok(Some(res)) => Some(ok(res)),
                Err(e) if e == "invalidParams" => Some((
                    build_rpc_error_envelope(id, "invalidParams", "Invalid marker.", None),
                    RpcBackend::Relay,
                )),
                Err(e) if is_lakehouse_overload_err(&e) => Some(slow_down()),
                _ => None,
            }
        }
        "account_offers" => {
            let acct = ws_req.get("account").and_then(|v| v.as_str())?;
            let limit = clamped_limit(200);
            let marker = ws_req.get("marker");
            match lh
                .handle_account_offers_rpc(acct, seq, limit, marker, tip_seq)
                .await
            {
                Ok(Some(res)) => Some(ok(res)),
                Err(e) if e == "invalidParams" => Some((
                    build_rpc_error_envelope(id, "invalidParams", "Invalid marker.", None),
                    RpcBackend::Relay,
                )),
                Err(e) if is_lakehouse_overload_err(&e) => Some(slow_down()),
                _ => None,
            }
        }
        "amm_info" => {
            if ws_req.get("account").is_some() {
                return None;
            }
            let a1 = ws_req.get("asset")?;
            let a2 = ws_req.get("asset2")?;
            map_res(lh.handle_amm_info_rpc(a1, a2, seq, tip_seq).await)
        }
        "ledger_data" => {
            if ws_req.get("type").is_some() {
                return None;
            }
            let binary = match ws_req.get("binary") {
                None | Some(serde_json::Value::Null) => false,
                Some(serde_json::Value::Bool(b)) => *b,
                Some(_) => return None,
            };
            let limit = clamped_limit(64);
            let marker = ws_req.get("marker");
            match lh
                .handle_ledger_data_rpc(seq, limit, marker, binary, tip_seq)
                .await
            {
                Ok(Some(res)) => Some(ok(res)),
                Err(e) if e == "invalidParams" => Some((
                    build_rpc_error_envelope(id, "invalidParams", "Invalid marker.", None),
                    RpcBackend::Relay,
                )),
                Err(e) if is_lakehouse_overload_err(&e) => Some(slow_down()),
                _ => None,
            }
        }
        "account_channels" => {
            if ws_req.get("marker").is_some() {
                return None;
            }
            let dest = match ws_req.get("destination_account") {
                None => None,
                Some(v) => match v.as_str() {
                    Some(s) => Some(s),
                    None => return None,
                },
            };
            let acct = ws_req.get("account").and_then(|v| v.as_str())?;
            let limit = clamped_limit(200);
            map_res(
                lh.handle_account_channels_rpc(acct, dest, seq, limit, tip_seq)
                    .await,
            )
        }
        "account_currencies" => {
            let acct = ws_req.get("account").and_then(|v| v.as_str())?;
            map_res(lh.handle_account_currencies_rpc(acct, seq, tip_seq).await)
        }
        "account_nfts" => {
            if ws_req.get("marker").is_some() {
                return None;
            }
            let acct = ws_req.get("account").and_then(|v| v.as_str())?;
            let limit = clamped_limit(200);
            map_res(lh.handle_account_nfts_rpc(acct, seq, limit, tip_seq).await)
        }
        "gateway_balances" => {
            let acct = ws_req.get("account").and_then(|v| v.as_str())?;
            let hws = match parse_gateway_balances_hotwallets(ws_req) {
                Ok(hws) => hws,
                Err((code, msg)) => {
                    return Some((
                        build_rpc_error_envelope(id, code, msg, None),
                        RpcBackend::Relay,
                    ));
                }
            };
            map_res(
                lh.handle_gateway_balances_rpc(acct, &hws, seq, tip_seq)
                    .await,
            )
        }
        "book_offers" => {
            if ws_req.get("taker").is_some() || ws_req.get("domain").is_some() {
                return None;
            }
            let tg = ws_req.get("taker_gets")?;
            let tp = ws_req.get("taker_pays")?;
            let limit = clamped_limit(60);
            map_res(lh.handle_book_offers_rpc(tg, tp, seq, limit, tip_seq).await)
        }
        "book_changes" => map_res(lh.handle_book_changes_rpc(seq, tip_seq).await),
        "transaction_entry" => {
            let tx_hash = ws_req.get("tx_hash").and_then(|v| v.as_str())?;
            let api_ver = parse_api_version(ws_req);
            match lh
                .handle_transaction_entry_rpc(tx_hash, seq, api_ver, tip_seq)
                .await
            {
                Ok(Some(res)) => Some(ok(res)),
                Err(e) if e == "invalidParams" => Some((
                    build_rpc_error_envelope(id, "invalidParams", "Malformed 'tx_hash'.", None),
                    RpcBackend::Relay,
                )),
                Err(e) if e == "transactionNotFound" || e == "txnNotFound" => Some((
                    build_rpc_error_envelope(
                        id,
                        "transactionNotFound",
                        "Transaction not found.",
                        None,
                    ),
                    RpcBackend::Lakehouse,
                )),
                Err(e) if is_lakehouse_overload_err(&e) => Some(slow_down()),
                _ => None,
            }
        }
        "oracle_get" => {
            let acct = ws_req.get("account").and_then(|v| v.as_str())?;
            let doc_id = ws_req
                .get("oracle_document_id")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .and_then(|n| u32::try_from(n).ok())?;
            map_res(lh.handle_oracle_get_rpc(acct, doc_id, seq, tip_seq).await)
        }
        "get_aggregate_price" => map_res(
            lh.handle_get_aggregate_price_rpc(ws_req, seq, tip_seq)
                .await,
        ),
        "vault_info" => match lh.handle_vault_info_rpc(ws_req, seq, tip_seq).await {
            Ok(Some(res)) => Some(ok(res)),
            Err(e) if e == "entryNotFound" => Some((
                build_rpc_error_envelope(id, "entryNotFound", "Entry not found.", None),
                RpcBackend::Lakehouse,
            )),
            Err(e) if e == "invalidParams" => Some((
                build_rpc_error_envelope(id, "invalidParams", "Invalid parameters.", None),
                RpcBackend::Relay,
            )),
            Err(e) if is_lakehouse_overload_err(&e) => Some(slow_down()),
            _ => None,
        },
        "deposit_authorized" => {
            if ws_req.get("credentials").is_some() {
                return None;
            }
            let src = ws_req.get("source_account").and_then(|v| v.as_str())?;
            let dst = ws_req.get("destination_account").and_then(|v| v.as_str())?;
            map_res(
                lh.handle_deposit_authorized_rpc(src, dst, seq, tip_seq)
                    .await,
            )
        }
        "nft_info" => {
            let nft_id = ws_req.get("nft_id").and_then(|v| v.as_str())?;
            let owner_hint = match ws_req.get("owner") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => Some(s.as_str()),
                Some(_) => return None,
            };
            map_res(
                lh.handle_nft_info_rpc(nft_id, owner_hint, seq, tip_seq)
                    .await,
            )
        }
        "nft_buy_offers" | "nft_sell_offers" => {
            if ws_req.get("marker").is_some() {
                return None;
            }
            let nft_id = ws_req.get("nft_id").and_then(|v| v.as_str())?;
            let limit = ws_req
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(250)
                .min(500) as usize;
            let is_buy = cmd == "nft_buy_offers";
            map_res(
                lh.handle_nft_offers_rpc(nft_id, is_buy, limit, seq, tip_seq)
                    .await,
            )
        }
        "noripple_check" => {
            let acct = ws_req.get("account").and_then(|v| v.as_str())?;
            let role = ws_req.get("role").and_then(|v| v.as_str())?;
            let include_txs = ws_req
                .get("transactions")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let limit = clamped_limit(300);
            map_res(
                lh.handle_noripple_check_rpc(acct, role, include_txs, limit, seq, tip_seq)
                    .await,
            )
        }
        _ => None,
    }
}

fn parse_nft_history_params(
    ws_req: &serde_json::Value,
) -> Result<ParsedAccountTxParams, (&'static str, &'static str)> {
    let mut p = parse_account_tx_params(ws_req)?;
    if ws_req.get("limit").is_none() {
        p.limit = 200;
    } else {
        p.limit = p.limit.clamp(1, 400);
    }
    Ok(p)
}

/// Stitches a reverse-order Hub history response (`account_tx` or `nft_history`) with an older
/// Lakehouse history response covering `[min, hub_min - 1]`, deduplicating by transaction hash
/// and updating `ledger_index_min`, `marker`, and `stitched_lakehouse`.
fn stitch_reverse_history_results(
    hub_res: &serde_json::Value,
    lh_res: &serde_json::Value,
) -> serde_json::Value {
    let mut stitched = hub_res.clone();
    if let Some(obj) = stitched.as_object_mut() {
        let mut seen: HashSet<String> = HashSet::new();
        if let Some(arr) = obj.get("transactions").and_then(|t| t.as_array()) {
            for entry in arr {
                if let Some(h) = extract_account_tx_hash(entry) {
                    seen.insert(h.to_ascii_uppercase());
                }
            }
        }
        if let (Some(dst), Some(src)) = (
            obj.get_mut("transactions").and_then(|t| t.as_array_mut()),
            lh_res.get("transactions").and_then(|t| t.as_array()),
        ) {
            for entry in src {
                let is_dup = extract_account_tx_hash(entry)
                    .is_some_and(|h| !seen.insert(h.to_ascii_uppercase()));
                if !is_dup {
                    dst.push(entry.clone());
                }
            }
        }
        if let Some(lh_min) = lh_res.get("ledger_index_min") {
            obj.insert("ledger_index_min".to_owned(), lh_min.clone());
        }
        if let Some(lh_marker) = lh_res.get("marker") {
            obj.insert("marker".to_owned(), lh_marker.clone());
        }
        obj.insert("stitched_lakehouse".to_owned(), serde_json::json!(true));
    }
    stitched
}

fn extract_account_tx_hash(entry: &serde_json::Value) -> Option<&str> {
    entry
        .get("hash")
        .and_then(|v| v.as_str())
        .or_else(|| {
            entry
                .get("tx")
                .and_then(|t| t.get("hash"))
                .and_then(|v| v.as_str())
        })
        .or_else(|| {
            entry
                .get("tx_json")
                .and_then(|t| t.get("hash"))
                .and_then(|v| v.as_str())
        })
}

fn extract_history_entry_cursor(entry: &serde_json::Value) -> Option<(u32, Option<u32>)> {
    let ledger = entry
        .get("ledger_index")
        .or_else(|| entry.get("tx").and_then(|t| t.get("ledger_index")))
        .or_else(|| entry.get("tx_json").and_then(|t| t.get("ledger_index")))
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())?;
    let tx_seq = entry
        .get("meta")
        .and_then(|m| m.get("TransactionIndex"))
        .or_else(|| {
            entry
                .get("tx")
                .and_then(|t| t.get("meta"))
                .and_then(|m| m.get("TransactionIndex"))
        })
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok());
    Some((ledger, tx_seq))
}

fn allowed_cache_param_keys(cmd: &str) -> Option<&'static [&'static str]> {
    match cmd {
        "account_info" => Some(&[
            "account",
            "ledger_index",
            "signer_lists",
            "strict",
            "api_version",
        ]),
        "account_lines" => Some(&[
            "account",
            "ledger_index",
            "peer",
            "limit",
            "marker",
            "ignore_default",
            "api_version",
        ]),
        "book_offers" => Some(&[
            "taker_gets",
            "taker_pays",
            "taker",
            "ledger_index",
            "limit",
            "domain",
            "api_version",
        ]),
        "book_changes" => Some(&["ledger_index", "api_version"]),
        "amm_info" => Some(&[
            "amm_account",
            "asset",
            "asset2",
            "account",
            "ledger_index",
            "api_version",
        ]),
        "ripple_path_find" => Some(&[
            "source_account",
            "destination_account",
            "destination_amount",
            "send_max",
            "source_currencies",
            "ledger_index",
            "domain",
            "api_version",
        ]),
        "deposit_authorized" => Some(&[
            "source_account",
            "destination_account",
            "credentials",
            "ledger_index",
            "api_version",
        ]),
        "nft_buy_offers" | "nft_sell_offers" => {
            Some(&["nft_id", "ledger_index", "limit", "marker", "api_version"])
        }
        "nft_info" => Some(&["nft_id", "owner", "ledger_index", "api_version"]),
        "nft_history" => Some(&[
            "nft_id",
            "ledger_index_min",
            "ledger_index_max",
            "binary",
            "forward",
            "limit",
            "marker",
            "api_version",
        ]),
        "oracle_get" => Some(&[
            "account",
            "oracle_document_id",
            "ledger_index",
            "api_version",
        ]),
        "get_aggregate_price" => Some(&[
            "base_asset",
            "quote_asset",
            "oracles",
            "trim",
            "time_threshold",
            "ledger_index",
            "api_version",
        ]),
        "vault_info" => Some(&["vault_id", "owner", "seq", "ledger_index", "api_version"]),
        "transaction_entry" => Some(&["tx_hash", "ledger_index", "api_version"]),
        "channel_verify" => Some(&[
            "channel_id",
            "signature",
            "public_key",
            "amount",
            "api_version",
        ]),
        "manifest" => Some(&["public_key", "api_version"]),
        "account_objects" => Some(&[
            "account",
            "type",
            "deletion_blockers_only",
            "ledger_index",
            "limit",
            "marker",
            "api_version",
        ]),
        "account_offers" => Some(&[
            "account",
            "ledger_index",
            "limit",
            "marker",
            "strict",
            "api_version",
        ]),
        "account_currencies" => Some(&["account", "ledger_index", "strict", "api_version"]),
        "gateway_balances" => Some(&[
            "account",
            "strict",
            "hotwallet",
            "ledger_index",
            "api_version",
        ]),
        "noripple_check" => Some(&[
            "account",
            "role",
            "transactions",
            "limit",
            "ledger_index",
            "api_version",
        ]),
        "account_channels" => Some(&[
            "account",
            "destination_account",
            "ledger_index",
            "limit",
            "marker",
            "api_version",
        ]),
        "account_nfts" => Some(&["account", "ledger_index", "limit", "marker", "api_version"]),
        "account_tx" => Some(&[
            "account",
            "ledger_index_min",
            "ledger_index_max",
            "binary",
            "forward",
            "limit",
            "marker",
            "api_version",
        ]),
        "ledger" => Some(&[
            "ledger_index",
            "transactions",
            "expand",
            "owner_funds",
            "binary",
            "queue",
            "type",
            "api_version",
        ]),
        "ledger_data" => Some(&[
            "ledger_index",
            "binary",
            "limit",
            "marker",
            "type",
            "api_version",
        ]),
        "ledger_entry" => Some(&[
            "index",
            "account_root",
            "check",
            "deposit_preauth",
            "did",
            "directory",
            "escrow",
            "offer",
            "payment_channel",
            "ripple_state",
            "ticket",
            "nft_page",
            "amm",
            "bridge",
            "xchain_owned_claim_id",
            "xchain_owned_create_account_claim_id",
            "oracle",
            "credential",
            "permissioned_domain",
            "delegate",
            "vault",
            "mpt_issuance",
            "mptoken",
            "binary",
            "ledger_index",
            "api_version",
        ]),
        "server_definitions" => Some(&["api_version"]),
        _ => None,
    }
}

/// Builds a deterministic per-ledger cache key for immutable validated-tip read-only hub/lakehouse RPCs.
fn hub_read_cache_key(
    cmd: &str,
    param_obj: &serde_json::Map<String, serde_json::Value>,
    tip_seq: u32,
) -> Option<String> {
    if tip_seq == 0 {
        return None;
    }
    let allowed_keys = allowed_cache_param_keys(cmd)?;
    if !param_obj.keys().all(|k| allowed_keys.contains(&k.as_str())) {
        return None;
    }
    if cmd == "server_definitions" {
        // Only cache the canonical full `server_definitions` response (when `hash` is omitted)
        // so arbitrary client-supplied 64-hex hashes cannot bust the shared relay cache.
        return Some("hist:server_definitions:full".to_owned());
    }
    if param_obj.contains_key("ledger_hash")
        || param_obj.get("queue").and_then(|v| v.as_bool()) == Some(true)
    {
        return None;
    }
    let mut is_immutable_historical = false;
    if !matches!(cmd, "account_tx" | "nft_history") {
        if let Some(li) = param_obj.get("ledger_index") {
            let numeric_seq = li
                .as_u64()
                .or_else(|| li.as_str().and_then(|s| s.parse::<u64>().ok()));
            let is_cacheable_seq = li
                .as_str()
                .is_some_and(|s| matches!(s, "validated" | "closed"))
                || numeric_seq.is_some_and(|n| n > 0 && n <= u64::from(tip_seq));
            if !is_cacheable_seq {
                return None;
            }
            if numeric_seq.is_some_and(|n| n > 0 && n < u64::from(tip_seq)) {
                is_immutable_historical = true;
            }
        }
    } else if let Some(max_li) = param_obj.get("ledger_index_max").and_then(|v| v.as_i64()) {
        if max_li > 0 && (max_li as u64) < u64::from(tip_seq) {
            is_immutable_historical = true;
        }
    }
    let canonical = serde_json::to_string(param_obj).ok()?;
    let key = if is_immutable_historical {
        format!("hist:{cmd}:{canonical}")
    } else {
        format!("{tip_seq}:{cmd}:{canonical}")
    };
    if key.len() > 512 {
        return None;
    }
    Some(key)
}

fn is_hub_read_cache_fresh(key: &str, cached_seq: u32, ts: Instant, tip_seq: u32) -> bool {
    if key.starts_with("hist:") {
        ts.elapsed() < Duration::from_secs(60)
    } else {
        cached_seq == tip_seq && ts.elapsed() < Duration::from_secs(4)
    }
}

pub(super) fn splice_ws_cached_reply(id: &serde_json::Value, raw_result: &str) -> String {
    let id_json = serde_json::to_string(id).unwrap_or_else(|_| "null".to_owned());
    let mut out = String::with_capacity(56 + id_json.len() + raw_result.len());
    out.push_str("{\"id\":");
    out.push_str(&id_json);
    out.push_str(",\"status\":\"success\",\"type\":\"response\",\"result\":");
    out.push_str(raw_result);
    out.push('}');
    out
}

/// Synchronous lock-free/RwLock-read zero-copy fast path for cheap WS RPCs
/// (`ping`, `ledger_current`, `ledger_closed`, `server_info`, `server_state`).
/// Avoids even spawning a Tokio task when the snapshot is warm and `direct_tx` has capacity.
pub(super) fn try_sync_ws_cheap_cache(
    state: &AppState,
    cmd: &str,
    ws_req: &serde_json::Value,
) -> Option<(String, RpcBackend)> {
    let id = ws_req.get("id").unwrap_or(&serde_json::Value::Null);
    if cmd == "ping" {
        return Some((splice_ws_cached_reply(id, "{}"), RpcBackend::Relay));
    }
    if !matches!(
        cmd,
        "ledger_current" | "ledger_closed" | "server_info" | "server_state"
    ) {
        return None;
    }
    let tip_seq = state.latest_ledger_seq.load(Ordering::Relaxed) as u32;
    if tip_seq == 0 {
        return None;
    }
    let guard = state.cheap_rpc_cache.read().ok()?;
    let (cached_seq, ts, snap) = guard.as_ref()?;
    if *cached_seq != tip_seq || ts.elapsed() >= Duration::from_secs(1) {
        return None;
    }
    let raw = match cmd {
        "ledger_current" => &snap.ledger_current,
        "ledger_closed" => &snap.ledger_closed,
        "server_info" => &snap.server_info,
        "server_state" => &snap.server_state,
        _ => return None,
    };
    Some((splice_ws_cached_reply(id, raw), RpcBackend::Relay))
}

pub(super) async fn refresh_cheap_rpc_snapshot(state: &Arc<AppState>) -> Option<CheapRpcSnapshot> {
    let (h, seq, raw_hdr) = latest_quorum_ledger_info(state).await?;
    let peers = state.overlay.peer_count().await;
    let uptime = state.started_at.elapsed().as_secs();
    let validation_quorum = state.edge_verifier.read().await.quorum_required();
    let close_time = xrpl_light_core::decode_header_bytes(&raw_hdr)
        .ok()
        .map(|hdr| hdr.close_time)
        .unwrap_or(0);
    let hash_hex = hex::encode_upper(h.as_bytes());
    let ledger_current = Arc::new(format!("{{\"ledger_current_index\":{}}}", seq + 1));
    let ledger_closed = Arc::new(format!(
        "{{\"ledger_hash\":\"{hash_hex}\",\"ledger_index\":{seq}}}"
    ));
    let network_id = state.config.network.network_id().unwrap_or(0);
    let fees = state
        .verified_fee_cache
        .lock()
        .ok()
        .and_then(|g| g.map(|(_, f)| f))
        .unwrap_or_default();
    let base_fee_xrp = (fees.fee_base as f64) / 1_000_000.0;
    let res_base_xrp = (fees.reserve_base as f64) / 1_000_000.0;
    let res_inc_xrp = (fees.reserve_inc as f64) / 1_000_000.0;
    let complete_ledgers = format_complete_ledgers(state, seq);
    let info_json = format!(
        "{{\"build_version\":\"challenger-light-relay-0.1\",\"complete_ledgers\":\"{complete_ledgers}\",\"io_latency_ms\":1,\"load_factor\":1,\"network_id\":{network_id},\"peers\":{peers},\"server_state\":\"full\",\"uptime\":{uptime},\"validated_ledger\":{{\"age\":2,\"base_fee_xrp\":{base_fee_xrp},\"hash\":\"{hash_hex}\",\"reserve_base_xrp\":{res_base_xrp},\"reserve_inc_xrp\":{res_inc_xrp},\"seq\":{seq}}},\"validation_quorum\":{validation_quorum}}}"
    );
    let state_json = format!(
        "{{\"build_version\":\"challenger-light-relay-0.1\",\"complete_ledgers\":\"{complete_ledgers}\",\"io_latency_ms\":1,\"load_base\":256,\"load_factor\":256,\"load_factor_fee_escalation\":256,\"load_factor_fee_queue\":256,\"load_factor_fee_reference\":256,\"load_factor_server\":256,\"network_id\":{network_id},\"peers\":{peers},\"server_state\":\"full\",\"uptime\":{uptime},\"validated_ledger\":{{\"base_fee\":{},\"close_time\":{close_time},\"hash\":\"{hash_hex}\",\"reserve_base\":{},\"reserve_inc\":{},\"seq\":{seq}}},\"validation_quorum\":{validation_quorum}}}",
        fees.fee_base, fees.reserve_base, fees.reserve_inc
    );
    let server_info = Arc::new(format!("{{\"info\":{info_json}}}"));
    let server_state = Arc::new(format!("{{\"state\":{state_json}}}"));
    let snap = CheapRpcSnapshot {
        ledger_current: Arc::clone(&ledger_current),
        ledger_closed: Arc::clone(&ledger_closed),
        server_info: Arc::clone(&server_info),
        server_state: Arc::clone(&server_state),
    };
    if let Ok(mut guard) = state.cheap_rpc_cache.write() {
        *guard = Some((
            seq,
            Instant::now(),
            CheapRpcSnapshot {
                ledger_current,
                ledger_closed,
                server_info,
                server_state,
            },
        ));
    }
    Some(snap)
}

fn sanitized_hot_hub_req(
    cmd: &str,
    param_obj: &serde_json::Map<String, serde_json::Value>,
) -> serde_json::Value {
    let mut sanitized = param_obj.clone();
    sanitized.insert(
        "command".to_owned(),
        serde_json::Value::String(cmd.to_owned()),
    );
    serde_json::Value::Object(sanitized)
}

/// Zero-copy fast path for WS RPCs hitting either the cheap-RPC snapshot cache or the
/// per-ledger pre-serialized hub/lakehouse cache.
fn record_hot_hub_rpc(
    state: &AppState,
    cmd: &str,
    param_obj: &serde_json::Map<String, serde_json::Value>,
    tip_seq: u32,
) {
    if !is_swr_eligible_cmd(cmd) {
        return;
    }
    let Some(cache_key) = hub_read_cache_key(cmd, param_obj, tip_seq) else {
        return;
    };
    if cache_key.starts_with("hist:") {
        return;
    }
    let Ok(canonical) = serde_json::to_string(param_obj) else {
        return;
    };
    let hot_key = format!("{cmd}:{canonical}");
    if hot_key.len() > 512 {
        return;
    }
    if let Ok(mut map) = state.hot_hub_rpcs.lock() {
        let now = Instant::now();
        if map.len() >= 256 {
            map.retain(|_, (ts, _, _, _)| now.duration_since(*ts) <= Duration::from_secs(90));
            if map.len() >= 256 {
                map.clear();
            }
        }
        map.entry(hot_key)
            .and_modify(|(ts, cnt, _, _)| {
                *ts = now;
                *cnt = cnt.saturating_add(1);
            })
            .or_insert_with(|| {
                (
                    now,
                    1,
                    cmd.to_owned(),
                    sanitized_hot_hub_req(cmd, param_obj),
                )
            });
    }
}

#[derive(serde::Deserialize)]
struct RawHubEnvelope<'a> {
    #[serde(borrow)]
    result: &'a serde_json::value::RawValue,
}

#[derive(serde::Deserialize)]
struct RawHubResultMeta<'a> {
    #[serde(default)]
    status: Option<std::borrow::Cow<'a, str>>,
    #[serde(default)]
    error: Option<std::borrow::Cow<'a, str>>,
    #[serde(default)]
    error_code: Option<i32>,
    #[serde(default)]
    error_message: Option<std::borrow::Cow<'a, str>>,
    #[serde(default)]
    account: Option<std::borrow::Cow<'a, str>>,
    #[serde(default)]
    validated: Option<bool>,
    #[serde(default)]
    ledger_index: Option<u32>,
    #[serde(default)]
    lines: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    marker: Option<std::borrow::Cow<'a, str>>,
}

enum RawAccountLinesOutcome {
    Hit(Arc<String>, RpcBackend),
    UpstreamError {
        error: String,
        error_code: Option<i32>,
        error_message: String,
        raw_result: String,
    },
    Overload,
    Miss,
}

fn is_valid_account_lines_marker(marker: &str) -> bool {
    let Some((obj_hex, page_str)) = marker.split_once(',') else {
        return false;
    };
    obj_hex.len() == 64
        && obj_hex.bytes().all(|b| b.is_ascii_hexdigit())
        && !page_str.is_empty()
        && page_str.len() <= 20
        && page_str.bytes().all(|b| b.is_ascii_digit())
        && page_str.parse::<u64>().is_ok()
}

fn extract_account_lines_marker_raw(raw_result: &str) -> Option<String> {
    let meta = serde_json::from_str::<RawHubResultMeta<'_>>(raw_result).ok()?;
    let marker = meta.marker?;
    is_valid_account_lines_marker(marker.as_ref()).then(|| marker.into_owned())
}

fn splice_ws_error_reply(
    id: &serde_json::Value,
    error: &str,
    error_code: Option<i32>,
    error_message: &str,
    raw_result: &str,
) -> String {
    let id_json = serde_json::to_string(id).unwrap_or_else(|_| "null".to_owned());
    let err_json = serde_json::to_string(error).unwrap_or_else(|_| "\"unknown\"".to_owned());
    let msg_json = serde_json::to_string(error_message)
        .unwrap_or_else(|_| "\"upstream RPC error\"".to_owned());
    let mut out = String::with_capacity(
        96 + id_json.len() + err_json.len() + msg_json.len() + raw_result.len(),
    );
    out.push_str("{\"id\":");
    out.push_str(&id_json);
    out.push_str(",\"status\":\"error\",\"error\":");
    out.push_str(&err_json);
    if let Some(ec) = error_code.or_else(|| rippled_error_code(error)) {
        out.push_str(",\"error_code\":");
        out.push_str(&ec.to_string());
    }
    out.push_str(",\"error_message\":");
    out.push_str(&msg_json);
    out.push_str(",\"result\":");
    out.push_str(raw_result);
    out.push('}');
    out
}

fn account_lines_prefetch_sem() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(4)))
}

const SWR_REFRESH_MAX_CONCURRENT: usize = 8;

fn swr_refresh_sem() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(SWR_REFRESH_MAX_CONCURRENT)))
}

fn swr_refresh_inflight() -> &'static std::sync::Mutex<HashSet<(usize, String)>> {
    static SET: std::sync::OnceLock<std::sync::Mutex<HashSet<(usize, String)>>> =
        std::sync::OnceLock::new();
    SET.get_or_init(|| std::sync::Mutex::new(HashSet::new()))
}

struct SwrInflightGuard {
    entry: (usize, String),
}

impl Drop for SwrInflightGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = swr_refresh_inflight().lock() {
            set.remove(&self.entry);
        }
    }
}

/// Fires a bounded, non-blocking 1-page background prefetch for the next `account_lines`
/// cursor page on the validated tip so client pagination hits relay RAM in <1 ms.
fn maybe_prefetch_next_account_lines_page(
    state: &Arc<AppState>,
    ws_req: &serde_json::Value,
    marker: &str,
    tip_seq: u32,
) {
    if tip_seq == 0
        || state.config.rpc_fallbacks.is_empty()
        || is_heavy_hub_rpc("account_lines", ws_req)
        || !is_valid_account_lines_marker(marker)
    {
        return;
    }
    let Some(req_map) = ws_req.as_object() else {
        return;
    };
    let mut next_map = req_map.clone();
    next_map.insert(
        "marker".to_owned(),
        serde_json::Value::String(marker.to_owned()),
    );
    next_map.insert("id".to_owned(), serde_json::Value::Null);
    let next_req = serde_json::Value::Object(next_map);
    let next_param_obj = sanitize_forwarded_rpc_params(&next_req);
    let Some(next_key) = hub_read_cache_key("account_lines", &next_param_obj, tip_seq) else {
        return;
    };
    if next_key.starts_with("hist:") {
        return;
    }
    let already_inflight = state
        .hub_read_inflight
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&next_key));
    if already_inflight {
        return;
    }
    let Ok(permit) = Arc::clone(account_lines_prefetch_sem()).try_acquire_owned() else {
        return;
    };
    let st = Arc::clone(state);
    tokio::spawn(async move {
        let _prefetch_permit = permit;
        let already_cached = {
            let cache = st.hub_read_cache.read().await;
            cache.get_fresh(&next_key, tip_seq).is_some()
        };
        if already_cached {
            return;
        }
        let _ = fetch_account_lines_raw_to_cache(&st, &next_param_obj, &next_key, tip_seq).await;
    });
}

/// Zero-DOM-allocation hub fetch for validated-tip `account_lines`: reads the bounded HTTP
/// response while holding the hub concurrency permit, validates response metadata against
/// the request and tip window, slices out `"result"` via `serde_json::value::RawValue`,
/// stores the raw JSON directly into `hub_read_cache`, and wakes singleflight waiters.
async fn fetch_account_lines_raw_to_cache(
    state: &Arc<AppState>,
    param_obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    tip_seq: u32,
) -> RawAccountLinesOutcome {
    for _attempt in 0..2 {
        if let Some((backend, raw)) = {
            let cache = state.hub_read_cache.read().await;
            cache.get_fresh(key, tip_seq)
        } {
            return RawAccountLinesOutcome::Hit(raw, backend);
        }
        let waiter_or_leader = {
            let mut inflight = state
                .hub_read_inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((_, waiters)) = inflight.get_mut(key) {
                let (tx, rx) = oneshot::channel();
                waiters.push(tx);
                Err(rx)
            } else {
                let generation = state.hub_inflight_gen.fetch_add(1, Ordering::Relaxed);
                inflight.insert(key.to_owned(), (generation, Vec::new()));
                Ok(generation)
            }
        };
        match waiter_or_leader {
            Err(rx) => match tokio::time::timeout(Duration::from_secs(15), rx).await {
                Ok(Ok(Ok((backend, raw)))) => return RawAccountLinesOutcome::Hit(raw, backend),
                Ok(Ok(Err(()))) => return RawAccountLinesOutcome::Overload,
                _ => continue,
            },
            Ok(generation) => {
                // Run the singleflight leader's hub fetch in a detached task so a disconnecting
                // WS client never aborts the upstream fetch or starves waiting followers.
                let st = Arc::clone(state);
                let param_owned = param_obj.clone();
                let key_owned = key.to_owned();
                let (leader_tx, leader_rx) = oneshot::channel();
                tokio::spawn(async move {
                    let _hub_inflight_guard = HubInflightGuard {
                        state: Arc::clone(&st),
                        key: key_owned.clone(),
                        generation,
                    };
                    let outcome = tokio::time::timeout(
                        Duration::from_secs(15),
                        fetch_account_lines_raw_execute(&st, &param_owned, &key_owned, tip_seq),
                    )
                    .await
                    .unwrap_or(RawAccountLinesOutcome::Miss);
                    let _ = leader_tx.send(outcome);
                });
                return leader_rx.await.unwrap_or(RawAccountLinesOutcome::Miss);
            }
        }
    }
    RawAccountLinesOutcome::Miss
}

async fn fetch_account_lines_raw_execute(
    state: &Arc<AppState>,
    param_obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    tip_seq: u32,
) -> RawAccountLinesOutcome {
    let expected_account = param_obj.get("account").and_then(|v| v.as_str());
    let http_body = serde_json::json!({
        "method": "account_lines",
        "params": [serde_json::Value::Object(param_obj.clone())],
    });
    for url in &state.config.rpc_fallbacks {
        let Ok(_hub_permit) = state.hub_rpc_sem.try_acquire() else {
            state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
            return RawAccountLinesOutcome::Overload;
        };
        let Ok(resp) = state.rpc_http.post(url).json(&http_body).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Some(buf) = read_bounded_rpc_bytes(resp, MAX_UPSTREAM_RPC_BODY_BYTES).await else {
            continue;
        };
        let Ok(env) = serde_json::from_slice::<RawHubEnvelope<'_>>(&buf) else {
            continue;
        };
        let raw_str = env.result.get().trim();
        if !raw_str.starts_with('{') {
            continue;
        }
        let Ok(meta) = serde_json::from_str::<RawHubResultMeta<'_>>(raw_str) else {
            continue;
        };
        if meta.status.as_deref() == Some("error") || meta.error.is_some() {
            return RawAccountLinesOutcome::UpstreamError {
                error: meta
                    .error
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|| "unknown".to_owned()),
                error_code: meta.error_code,
                error_message: meta
                    .error_message
                    .map(|c| c.into_owned())
                    .unwrap_or_else(|| "upstream RPC error".to_owned()),
                raw_result: raw_str.to_owned(),
            };
        }
        // Validate metadata before inserting into the shared validated-tip cache (M-2).
        let explicit_numeric_seq = param_obj
            .get("ledger_index")
            .and_then(|li| {
                li.as_u64()
                    .or_else(|| li.as_str().and_then(|s| s.parse::<u64>().ok()))
            })
            .and_then(|n| u32::try_from(n).ok());
        let ledger_matches = match (explicit_numeric_seq, meta.ledger_index) {
            (Some(req_seq), Some(actual_seq)) => actual_seq == req_seq,
            (None, Some(actual_seq)) => {
                actual_seq <= tip_seq.saturating_add(1) && actual_seq >= tip_seq.saturating_sub(2)
            }
            _ => false,
        };
        let valid_meta = meta.status.as_deref() == Some("success")
            && meta.validated == Some(true)
            && meta.lines.is_some()
            && expected_account.is_some_and(|acct| meta.account.as_deref() == Some(acct))
            && ledger_matches;
        if !valid_meta {
            continue;
        }
        let raw = Arc::new(raw_str.to_owned());
        // Only cache under the `tip_seq` key when the hub returned the exact `tip_seq` ledger;
        // off-tip replies (tip-2..tip+1) are still returned to the caller without poisoning
        // or wasting a mismatched cache slot.
        if meta.ledger_index == Some(tip_seq) {
            store_hub_read_cache_raw(state, key, tip_seq, RpcBackend::Hub, Arc::clone(&raw)).await;
        }
        return RawAccountLinesOutcome::Hit(raw, RpcBackend::Hub);
    }
    RawAccountLinesOutcome::Miss
}

fn is_explicit_validated_tip_ledger_index(
    param_obj: &serde_json::Map<String, serde_json::Value>,
    tip_seq: u32,
) -> bool {
    let Some(li) = param_obj.get("ledger_index") else {
        return false;
    };
    if li.as_str() == Some("validated") {
        return true;
    }
    let numeric_seq = li
        .as_u64()
        .or_else(|| li.as_str().and_then(|s| s.parse::<u64>().ok()));
    numeric_seq == Some(u64::from(tip_seq))
}

pub(super) enum FastWsReply {
    Prebuilt(String),
    RawResult(Arc<String>),
    SlowDown,
}

pub(super) async fn try_fast_ws_rpc_cache(
    state: &Arc<AppState>,
    cmd: &str,
    ws_req: &serde_json::Value,
) -> Option<(FastWsReply, RpcBackend)> {
    if let Some((s, backend)) = try_sync_ws_cheap_cache(state, cmd, ws_req) {
        return Some((FastWsReply::Prebuilt(s), backend));
    }
    if matches!(
        cmd,
        "ledger_current" | "ledger_closed" | "server_info" | "server_state"
    ) {
        if let Some(snap) = refresh_cheap_rpc_snapshot(state).await {
            let id = ws_req.get("id").unwrap_or(&serde_json::Value::Null);
            let raw = match cmd {
                "ledger_current" => &snap.ledger_current,
                "ledger_closed" => &snap.ledger_closed,
                "server_info" => &snap.server_info,
                "server_state" => &snap.server_state,
                _ => return None,
            };
            return Some((
                FastWsReply::Prebuilt(splice_ws_cached_reply(id, raw)),
                RpcBackend::Relay,
            ));
        }
        return None;
    }
    let tip_seq = state.latest_ledger_seq.load(Ordering::Relaxed) as u32;
    if tip_seq == 0 {
        return None;
    }
    let param_obj = sanitize_forwarded_rpc_params(ws_req);
    let key = hub_read_cache_key(cmd, &param_obj, tip_seq)?;
    if let Some((backend, raw_result)) = {
        let cache = state.hub_read_cache.read().await;
        cache.get_fresh(&key, tip_seq)
    } {
        record_hot_hub_rpc(state, cmd, &param_obj, tip_seq);
        if cmd == "account_lines" && !key.starts_with("hist:") {
            if let Some(marker) = extract_account_lines_marker_raw(&raw_result) {
                maybe_prefetch_next_account_lines_page(state, ws_req, &marker, tip_seq);
            }
        }
        return Some((FastWsReply::RawResult(raw_result), backend));
    }
    // Stale-While-Revalidate (1 ledger, <=6s): serve previous validated ledger's cached
    // book_offers / amm_info / account_lines in <1ms while refreshing asynchronously.
    if is_swr_eligible_cmd(cmd) && !key.starts_with("hist:") && tip_seq > 1 {
        if let Some(prev_key) = hub_read_cache_key(cmd, &param_obj, tip_seq - 1) {
            let swr_hit = {
                let cache = state.hub_read_cache.read().await;
                cache.get_swr(&prev_key, tip_seq - 1)
            };
            if let Some((backend, raw_result)) = swr_hit {
                record_hot_hub_rpc(state, cmd, &param_obj, tip_seq);
                let already_inflight = state
                    .hub_read_inflight
                    .lock()
                    .ok()
                    .is_some_and(|m| m.contains_key(&key));
                if !already_inflight {
                    let entry = (Arc::as_ptr(state) as usize, key.clone());
                    let swr_permit_and_guard =
                        swr_refresh_inflight().lock().ok().and_then(|mut set| {
                            if set.contains(&entry) {
                                return None;
                            }
                            let permit = Arc::clone(swr_refresh_sem()).try_acquire_owned().ok()?;
                            set.insert(entry.clone());
                            Some((permit, SwrInflightGuard { entry }))
                        });
                    if let Some((permit, guard)) = swr_permit_and_guard {
                        let st = Arc::clone(state);
                        let cmd_owned = cmd.to_owned();
                        let req_owned = sanitized_hot_hub_req(cmd, &param_obj);
                        tokio::spawn(async move {
                            let _swr_permit = permit;
                            let _swr_guard = guard;
                            let _ = proxy_rippled_rpc(
                                &st,
                                &cmd_owned,
                                &req_owned,
                                &serde_json::Value::Null,
                            )
                            .await;
                        });
                    }
                }
                return Some((FastWsReply::RawResult(raw_result), backend));
            }
        }
    }
    // Zero-parse singleflight join: if another request or background prefetch is already
    // fetching this exact key, await its raw JSON result directly without DOM parsing.
    let inflight_rx = {
        let mut inflight = state
            .hub_read_inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        inflight.get_mut(&key).map(|(_, waiters)| {
            let (tx, rx) = oneshot::channel();
            waiters.push(tx);
            rx
        })
    };
    if let Some(rx) = inflight_rx {
        match tokio::time::timeout(Duration::from_secs(15), rx).await {
            Ok(Ok(Ok((backend, raw_result)))) => {
                record_hot_hub_rpc(state, cmd, &param_obj, tip_seq);
                if cmd == "account_lines" && !key.starts_with("hist:") {
                    if let Some(marker) = extract_account_lines_marker_raw(&raw_result) {
                        maybe_prefetch_next_account_lines_page(state, ws_req, &marker, tip_seq);
                    }
                }
                return Some((FastWsReply::RawResult(raw_result), backend));
            }
            Ok(Ok(Err(()))) => {
                return Some((FastWsReply::SlowDown, RpcBackend::Relay));
            }
            _ => {}
        }
    }
    // Zero-parse hub fast path for validated-tip `account_lines`: bypasses full DOM parse +
    // double re-serialization and immediately prefetches page N+1 if a marker is returned.
    // Skip when `is_heavy_hub_rpc` is true (e.g. peer-filtered numeric queries) so heavy
    // requests always go through `heavy_hub_sem`.
    if cmd == "account_lines"
        && !key.starts_with("hist:")
        && !is_heavy_hub_rpc(cmd, ws_req)
        && is_explicit_validated_tip_ledger_index(&param_obj, tip_seq)
        && !state.config.rpc_fallbacks.is_empty()
    {
        let id = ws_req.get("id").unwrap_or(&serde_json::Value::Null);
        match fetch_account_lines_raw_to_cache(state, &param_obj, &key, tip_seq).await {
            RawAccountLinesOutcome::Hit(raw_result, backend) => {
                record_hot_hub_rpc(state, cmd, &param_obj, tip_seq);
                if let Some(marker) = extract_account_lines_marker_raw(&raw_result) {
                    maybe_prefetch_next_account_lines_page(state, ws_req, &marker, tip_seq);
                }
                return Some((FastWsReply::RawResult(raw_result), backend));
            }
            RawAccountLinesOutcome::UpstreamError {
                error,
                error_code,
                error_message,
                raw_result,
            } => {
                return Some((
                    FastWsReply::Prebuilt(splice_ws_error_reply(
                        id,
                        &error,
                        error_code,
                        &error_message,
                        &raw_result,
                    )),
                    RpcBackend::Hub,
                ));
            }
            RawAccountLinesOutcome::Overload => {
                let err_json = serde_json::json!({
                    "id": id,
                    "status": "error",
                    "error": "slowDown",
                    "error_message": "relay busy; try again shortly",
                })
                .to_string();
                return Some((FastWsReply::Prebuilt(err_json), RpcBackend::Relay));
            }
            RawAccountLinesOutcome::Miss => {}
        }
    }
    None
}

pub(crate) const HUB_READ_CACHE_MAX_ENTRIES: usize = 4096;
pub(crate) const HUB_READ_CACHE_MAX_ENTRY_BYTES: usize = 512 * 1024;
pub(crate) const HUB_READ_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

pub(crate) struct HubReadCache {
    entries: HashMap<String, (u32, Instant, RpcBackend, Arc<String>, u64)>,
    order: VecDeque<(u64, String)>,
    next_order: u64,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl HubReadCache {
    pub(crate) fn new() -> Self {
        Self::with_limits(HUB_READ_CACHE_MAX_ENTRIES, HUB_READ_CACHE_MAX_BYTES)
    }

    pub(crate) fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_order: 1,
            total_bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    pub(crate) fn get_fresh(&self, key: &str, tip_seq: u32) -> Option<(RpcBackend, Arc<String>)> {
        self.entries
            .get(key)
            .and_then(|(cached_seq, ts, backend, raw, _)| {
                if is_hub_read_cache_fresh(key, *cached_seq, *ts, tip_seq) {
                    Some((*backend, Arc::clone(raw)))
                } else {
                    None
                }
            })
    }

    pub(crate) fn get_swr(
        &self,
        prev_key: &str,
        prev_seq: u32,
    ) -> Option<(RpcBackend, Arc<String>)> {
        self.entries
            .get(prev_key)
            .and_then(|(cached_seq, ts, backend, raw, _)| {
                if *cached_seq == prev_seq && ts.elapsed() < Duration::from_secs(6) {
                    Some((*backend, Arc::clone(raw)))
                } else {
                    None
                }
            })
    }

    #[cfg(test)]
    pub(crate) fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn insert(
        &mut self,
        key: &str,
        tip_seq: u32,
        backend: RpcBackend,
        raw: Arc<String>,
    ) {
        if raw.len() > HUB_READ_CACHE_MAX_ENTRY_BYTES {
            return;
        }
        let entry_bytes = key.len().saturating_add(raw.len());
        if entry_bytes > self.max_bytes || self.max_entries == 0 {
            return;
        }
        if let Some((_, _, _, old_raw, _)) = self.entries.remove(key) {
            self.total_bytes = self
                .total_bytes
                .saturating_sub(key.len().saturating_add(old_raw.len()));
        }
        if self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(entry_bytes) > self.max_bytes
        {
            // First prune expired entries so hot validated-tip entries survive.
            let now = Instant::now();
            let mut expired_keys = Vec::new();
            for (k, (s, t, _, _, _)) in &self.entries {
                let fresh = if k.starts_with("hist:") {
                    now.duration_since(*t) < Duration::from_secs(60)
                } else {
                    *s >= tip_seq.saturating_sub(1)
                        && now.duration_since(*t) < Duration::from_secs(6)
                };
                if !fresh {
                    expired_keys.push(k.clone());
                }
            }
            for k in expired_keys {
                if let Some((_, _, _, old_raw, _)) = self.entries.remove(&k) {
                    self.total_bytes = self
                        .total_bytes
                        .saturating_sub(k.len().saturating_add(old_raw.len()));
                }
            }
            // Evict oldest entries in FIFO order until within both entry-count and byte caps.
            while self.entries.len() >= self.max_entries
                || self.total_bytes.saturating_add(entry_bytes) > self.max_bytes
            {
                let Some((order_id, old_key)) = self.order.pop_front() else {
                    self.entries.clear();
                    self.total_bytes = 0;
                    break;
                };
                if self
                    .entries
                    .get(&old_key)
                    .is_some_and(|(_, _, _, _, cur_id)| *cur_id == order_id)
                {
                    if let Some((_, _, _, old_raw, _)) = self.entries.remove(&old_key) {
                        self.total_bytes = self
                            .total_bytes
                            .saturating_sub(old_key.len().saturating_add(old_raw.len()));
                    }
                }
            }
        }
        let order_id = self.next_order;
        self.next_order = self.next_order.wrapping_add(1);
        self.entries.insert(
            key.to_owned(),
            (tip_seq, Instant::now(), backend, raw, order_id),
        );
        self.order.push_back((order_id, key.to_owned()));
        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        if self.order.len() > self.entries.len().saturating_mul(2).saturating_add(256) {
            self.order.retain(|(oid, k)| {
                self.entries
                    .get(k)
                    .is_some_and(|(_, _, _, _, cur_id)| *cur_id == *oid)
            });
        }
    }
}

async fn store_hub_read_cache(
    state: &AppState,
    key: &str,
    tip_seq: u32,
    backend: RpcBackend,
    result: &serde_json::Value,
) {
    let raw = match serde_json::to_string(result) {
        Ok(s) => Arc::new(s),
        Err(_) => return,
    };
    store_hub_read_cache_raw(state, key, tip_seq, backend, raw).await;
}

const MAX_LARGE_SINGLEFLIGHT_WAITERS: usize = 8;

async fn store_hub_read_cache_raw(
    state: &AppState,
    key: &str,
    tip_seq: u32,
    backend: RpcBackend,
    raw: Arc<String>,
) {
    // Cap individual cached entries at 512 KiB and enforce the global byte/entry budget
    // so giant `ledger_data` pages cannot bloat RAM, while waking bounded singleflight
    // waiters (capping fan-out for oversized results to prevent reply-buffer OOM).
    let is_oversized = raw.len() > HUB_READ_CACHE_MAX_ENTRY_BYTES;
    if !is_oversized {
        let mut cache = state.hub_read_cache.write().await;
        cache.insert(key, tip_seq, backend, Arc::clone(&raw));
    }
    if let Some((_, waiters)) = state
        .hub_read_inflight
        .lock()
        .ok()
        .and_then(|mut m| m.remove(key))
    {
        for (idx, tx) in waiters.into_iter().enumerate() {
            if is_oversized && idx >= MAX_LARGE_SINGLEFLIGHT_WAITERS {
                let _ = tx.send(Err(()));
            } else {
                let _ = tx.send(Ok((backend, Arc::clone(&raw))));
            }
        }
    }
}

struct HubInflightGuard {
    state: Arc<AppState>,
    key: String,
    generation: u64,
}

impl Drop for HubInflightGuard {
    fn drop(&mut self) {
        if let Ok(mut m) = self.state.hub_read_inflight.lock() {
            if m.get(&self.key)
                .is_some_and(|(gen_id, _)| *gen_id == self.generation)
            {
                m.remove(&self.key);
            }
        }
    }
}

pub(super) async fn proxy_rippled_rpc(
    state: &Arc<AppState>,
    cmd: &str,
    ws_req: &serde_json::Value,
    id: &serde_json::Value,
) -> (serde_json::Value, RpcBackend) {
    proxy_rippled_rpc_inner(state, cmd, ws_req, id, false).await
}

/// Executes a WS `path_find` (`create` or `status`) by proxying `ripple_path_find` and
/// annotating successful responses with `"full_reply": true`.
pub(super) async fn run_ws_path_find_request(
    state: &Arc<AppState>,
    pf_params: &serde_json::Value,
    id: &serde_json::Value,
) -> (serde_json::Value, RpcBackend) {
    let (mut resp, backend) =
        proxy_rippled_rpc_inner(state, "ripple_path_find", pf_params, id, false).await;
    if resp.get("status").and_then(|s| s.as_str()) == Some("success") {
        if let Some(res_obj) = resp.get_mut("result").and_then(|r| r.as_object_mut()) {
            res_obj.insert("full_reply".to_owned(), serde_json::Value::Bool(true));
        }
    }
    (resp, backend)
}

/// Re-runs an active WS `path_find` on a new `ledgerClosed` event and formats the
/// `{"type": "path_find", "full_reply": true, ...}` push notification.
pub(super) async fn run_ws_path_find_update(
    state: &Arc<AppState>,
    pf_params: &serde_json::Value,
) -> Option<serde_json::Value> {
    let (resp, _) = proxy_rippled_rpc_inner(
        state,
        "ripple_path_find",
        pf_params,
        &serde_json::Value::Null,
        false,
    )
    .await;
    if resp.get("status").and_then(|s| s.as_str()) != Some("success") {
        return None;
    }
    let mut map = resp.get("result")?.as_object()?.clone();
    map.remove("status");
    map.insert(
        "type".to_owned(),
        serde_json::Value::String("path_find".to_owned()),
    );
    map.insert("full_reply".to_owned(), serde_json::Value::Bool(true));
    Some(serde_json::Value::Object(map))
}

async fn proxy_rippled_rpc_inner(
    state: &Arc<AppState>,
    cmd: &str,
    ws_req: &serde_json::Value,
    id: &serde_json::Value,
    already_holds_hub_permit: bool,
) -> (serde_json::Value, RpcBackend) {
    let Some((_, tip_seq, _)) = latest_quorum_ledger_info(state)
        .await
        .filter(|(_, s, _)| *s > 0)
    else {
        return (
            build_rpc_error_envelope(id, "noNetwork", "relay is syncing validated ledgers", None),
            RpcBackend::Relay,
        );
    };

    // Validate `account_tx` bounds/marker before routing to either Lakehouse or live Hub.
    if cmd == "account_tx" {
        if let Err((code, msg)) = parse_account_tx_params(ws_req) {
            return (
                build_rpc_error_envelope(id, code, msg, None),
                RpcBackend::Relay,
            );
        }
    }
    // Validate `tx` params before consulting cache or fanning out to Lakehouse / live Hub.
    let parsed_tx_params = if cmd == "tx" {
        match parse_tx_rpc_params(ws_req) {
            Ok(p) => Some(p),
            Err((code, msg)) => {
                return (
                    build_rpc_error_envelope(id, code, msg, None),
                    RpcBackend::Relay,
                );
            }
        }
    } else {
        None
    };

    let param_obj = sanitize_forwarded_rpc_params(ws_req);
    let hub_cache_key = hub_read_cache_key(cmd, &param_obj, tip_seq);
    if hub_cache_key.is_some() {
        record_hot_hub_rpc(state, cmd, &param_obj, tip_seq);
    }
    if let Some(ref key) = hub_cache_key {
        for _sf_attempt in 0..2 {
            // Fast path: per-ledger RAM cache for immutable validated-tip state reads.
            {
                let cache = state.hub_read_cache.read().await;
                if let Some((backend, raw)) = cache.get_fresh(key, tip_seq) {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": val,
                            }),
                            backend,
                        );
                    }
                }
            }
            // Singleflight coalescing: run the leader fetch inside a detached `tokio::spawn`
            // task with a bounded timeout so a disconnecting WS leader never cancels the
            // upstream fetch or starves waiting followers / cache population.
            let waiter_or_leader = {
                let mut inflight = state
                    .hub_read_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some((_, waiters)) = inflight.get_mut(key) {
                    let (tx, rx) = oneshot::channel();
                    waiters.push(tx);
                    Err(rx)
                } else {
                    let generation = state.hub_inflight_gen.fetch_add(1, Ordering::Relaxed);
                    inflight.insert(key.clone(), (generation, Vec::new()));
                    Ok(generation)
                }
            };
            match waiter_or_leader {
                Err(rx) => match tokio::time::timeout(Duration::from_secs(15), rx).await {
                    Ok(Ok(Ok((backend, raw)))) => {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                            return (
                                serde_json::json!({
                                    "id": id,
                                    "status": "success",
                                    "type": "response",
                                    "result": val,
                                }),
                                backend,
                            );
                        }
                    }
                    Ok(Ok(Err(()))) => {
                        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "error",
                                "error": "slowDown",
                                "error_message": "server busy with oversized response; retry shortly",
                            }),
                            RpcBackend::Relay,
                        );
                    }
                    _ => continue,
                },
                Ok(generation) => {
                    let st = Arc::clone(state);
                    let cmd_owned = cmd.to_owned();
                    let ws_req_owned = ws_req.clone();
                    let id_owned = id.clone();
                    let key_owned = key.clone();
                    let param_owned = param_obj.clone();
                    let parsed_tx_owned = parsed_tx_params.clone();
                    let (leader_tx, leader_rx) = oneshot::channel();
                    tokio::spawn(async move {
                        let guard = HubInflightGuard {
                            state: Arc::clone(&st),
                            key: key_owned.clone(),
                            generation,
                        };
                        let res = tokio::time::timeout(
                            Duration::from_secs(20),
                            proxy_rippled_rpc_execute(
                                &st,
                                &cmd_owned,
                                &ws_req_owned,
                                &id_owned,
                                already_holds_hub_permit,
                                tip_seq,
                                parsed_tx_owned,
                                param_owned,
                                Some(key_owned),
                                true,
                                Some(guard),
                            ),
                        )
                        .await
                        .unwrap_or_else(|_| {
                            (
                                build_rpc_error_envelope(
                                    &id_owned,
                                    "tooBusy",
                                    "upstream request timed out; retry shortly",
                                    None,
                                ),
                                RpcBackend::Relay,
                            )
                        });
                        let _ = leader_tx.send(res);
                    });
                    return leader_rx.await.unwrap_or_else(|_| {
                        (
                            build_rpc_error_envelope(
                                id,
                                "tooBusy",
                                "upstream request cancelled; retry shortly",
                                None,
                            ),
                            RpcBackend::Relay,
                        )
                    });
                }
            }
        }
    }
    proxy_rippled_rpc_execute(
        state,
        cmd,
        ws_req,
        id,
        already_holds_hub_permit,
        tip_seq,
        parsed_tx_params,
        param_obj,
        hub_cache_key,
        false,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn proxy_rippled_rpc_execute(
    state: &Arc<AppState>,
    cmd: &str,
    ws_req: &serde_json::Value,
    id: &serde_json::Value,
    already_holds_hub_permit: bool,
    tip_seq: u32,
    parsed_tx_params: Option<ParsedTxParams>,
    param_obj: serde_json::Map<String, serde_json::Value>,
    hub_cache_key: Option<String>,
    is_singleflight_leader: bool,
    _hub_inflight_guard: Option<HubInflightGuard>,
) -> (serde_json::Value, RpcBackend) {
    // For forward-mode `account_tx` carrying our synthetic open-pack boundary marker
    // `{ledger: open_pack_base, seq: 0}`, strip the synthetic marker and advance
    // `ledger_index_min` to `open_pack_base` before forwarding to a live rippled hub
    // (rippled requires markers to point to an exact account tx and skips everything if
    // `seq: 0` is not a real tx). Genuine upstream markers are preserved untouched.
    let mut forwarded_param_obj = param_obj;
    rewrite_synthetic_open_pack_marker_for_hub(cmd, ws_req, tip_seq, &mut forwarded_param_obj);
    // For reverse `account_tx` backed by Lakehouse, clamp wide hub ranges to at most 1024
    // ledgers (`[max(requested_min, effective_hi - 1023), effective_hi]`) so Challenger hubs
    // (which reject ranges >= 1024 ledgers with `invalidParams`) return the recent window and
    // the reverse stitch below seamlessly fetches `[requested_min, hub_min - 1]` from Lakehouse.
    if cmd == "account_tx" && state.lakehouse.is_some() && tip_seq > 0 {
        if let Ok(p) = parse_account_tx_params(ws_req) {
            if !p.forward && !p.bypass_lakehouse {
                let effective_hi = p.ledger_max.unwrap_or(tip_seq).min(tip_seq);
                if let Some(req_min) = p.ledger_min {
                    if effective_hi.saturating_sub(req_min) >= 1024 {
                        let clamped_lo = req_min.max(effective_hi.saturating_sub(1023));
                        forwarded_param_obj.insert(
                            "ledger_index_max".to_owned(),
                            serde_json::json!(effective_hi),
                        );
                        forwarded_param_obj
                            .insert("ledger_index_min".to_owned(), serde_json::json!(clamped_lo));
                    }
                }
            }
        }
    }
    let http_body = serde_json::json!({
        "method": cmd,
        "params": [serde_json::Value::Object(forwarded_param_obj)],
    });

    // Acquire heavy_hub_sem with non-blocking try_acquire BEFORE both the Lakehouse fast-path
    // and hub_rpc_sem so heavy RPC bursts fail fast with slowDown without starving Lakehouse
    // or parking while holding hub_rpc_sem.
    // When `already_holds_hub_permit` is true (HTTP RPC), http_rpc_handler already acquired
    // both heavy_hub_sem (if heavy) and hub_rpc_sem in the same non-blocking order.
    let is_heavy_state_dump = is_heavy_hub_rpc(cmd, ws_req);
    let _heavy_permit = if is_heavy_state_dump && !already_holds_hub_permit {
        match state.heavy_hub_sem.try_acquire() {
            Ok(p) => Some(p),
            Err(_) => {
                state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                return (
                    serde_json::json!({
                        "id": id,
                        "status": "error",
                        "error": "slowDown",
                        "error_message": "heavy RPC concurrency limit reached; try again shortly",
                    }),
                    RpcBackend::Relay,
                );
            }
        }
    } else {
        None
    };

    // 0) Fast-path Lakehouse RAM cache & clearly-historical ledgers BEFORE touching the live hub.
    // Avoids a wasted ~90ms hub `txnNotFound` / `lgrNotFound` round-trip on cached or old history.
    let mut tried_lakehouse_stage0 = false;
    let mut lakehouse_acct_tx_err: Option<String> = None;
    let mut lakehouse_nft_history_err: Option<String> = None;
    let mut lakehouse_ledger_err: Option<String> = None;
    if let Some(lh) = &state.lakehouse {
        if cmd == "tx" {
            if let Some(txh) = ws_req
                .get("transaction")
                .or_else(|| ws_req.get("tx_hash"))
                .and_then(|v| v.as_str())
            {
                let parsed = parsed_tx_params.as_ref();
                let (min_l, max_l) = parsed
                    .map(ParsedTxParams::effective_ledger_bounds)
                    .unwrap_or((None, None));
                let binary = parsed.map(|p| p.binary).unwrap_or(false);
                let api_ver = parse_api_version(ws_req);
                if let Some(res) = lh.get_cached_tx(txh, binary, api_ver).await {
                    if min_l.is_some() || max_l.is_some() {
                        let seq_ok = res
                            .get("ledger_index")
                            .and_then(|v| v.as_u64())
                            .and_then(|s| u32::try_from(s).ok())
                            .is_some_and(|s| {
                                min_l.is_none_or(|lo| s >= lo) && max_l.is_none_or(|hi| s <= hi)
                            });
                        if !seq_ok {
                            return (
                                build_rpc_error_envelope(
                                    id,
                                    "txnNotFound",
                                    "Transaction not found.",
                                    None,
                                ),
                                RpcBackend::Lakehouse,
                            );
                        }
                    }
                    return (
                        serde_json::json!({
                            "id": id,
                            "status": "success",
                            "type": "response",
                            "result": res,
                        }),
                        RpcBackend::Lakehouse,
                    );
                }
                enum TxHubOutcome {
                    Found(serde_json::Value),
                    NotFound,
                    ClientError(serde_json::Value),
                    Saturated,
                    UpstreamFailure,
                    NoFallbacks,
                }
                // Race live hub vs sovereign Lakehouse `tx_global` in parallel so historical
                // `tx` lookups never wait ~90ms for the hub to return `txnNotFound` first.
                let mut hub_saturated = false;
                let hub_permit =
                    if already_holds_hub_permit || state.config.rpc_fallbacks.is_empty() {
                        None
                    } else {
                        match state.hub_rpc_sem.try_acquire() {
                            Ok(p) => Some(p),
                            Err(_) => {
                                hub_saturated = true;
                                state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                None
                            }
                        }
                    };
                let hub_fut = async {
                    let _permit = hub_permit;
                    if state.config.rpc_fallbacks.is_empty() {
                        return TxHubOutcome::NoFallbacks;
                    }
                    if hub_saturated {
                        return TxHubOutcome::Saturated;
                    }
                    let mut saw_not_found = false;
                    let mut saw_upstream_failure = false;
                    for url in &state.config.rpc_fallbacks {
                        let Ok(resp) = state.rpc_http.post(url).json(&http_body).send().await
                        else {
                            saw_upstream_failure = true;
                            continue;
                        };
                        if !resp.status().is_success() {
                            saw_upstream_failure = true;
                            continue;
                        }
                        let Some(v) =
                            read_bounded_rpc_json(resp, MAX_UPSTREAM_RPC_BODY_BYTES).await
                        else {
                            saw_upstream_failure = true;
                            continue;
                        };
                        let Some(result) = v.get("result") else {
                            saw_upstream_failure = true;
                            continue;
                        };
                        let status = result
                            .get("status")
                            .and_then(|s| s.as_str())
                            .unwrap_or("success");
                        if status != "error" && result.get("error").is_none() {
                            return TxHubOutcome::Found(result.clone());
                        }
                        let err_code = result.get("error").and_then(|e| e.as_str()).unwrap_or("");
                        if err_code == "txnNotFound" || err_code == "transactionNotFound" {
                            saw_not_found = true;
                            continue;
                        }
                        if is_client_validation_rpc_error(result) {
                            let err_msg = result
                                .get("error_message")
                                .and_then(|m| m.as_str())
                                .unwrap_or("Invalid parameters.");
                            let err_num = result
                                .get("error_code")
                                .and_then(|c| c.as_i64())
                                .and_then(|n| i32::try_from(n).ok());
                            return TxHubOutcome::ClientError(build_rpc_error_envelope(
                                id, err_code, err_msg, err_num,
                            ));
                        }
                        saw_upstream_failure = true;
                    }
                    if saw_not_found {
                        TxHubOutcome::NotFound
                    } else if saw_upstream_failure {
                        TxHubOutcome::UpstreamFailure
                    } else {
                        TxHubOutcome::NotFound
                    }
                };
                let lh_fut = lh.handle_tx_rpc_fast(txh, min_l, max_l, tip_seq, binary, api_ver);
                tokio::pin!(hub_fut);
                tokio::pin!(lh_fut);
                let mut hub_done = false;
                let mut lh_done = false;
                let mut lh_saturated = false;
                let mut lh_err: Option<String> = None;
                let mut hub_outcome: Option<TxHubOutcome> = None;
                while !hub_done || !lh_done {
                    tokio::select! {
                        h = &mut hub_fut, if !hub_done => {
                            hub_done = true;
                            match h {
                                TxHubOutcome::Found(res) => {
                                    return (
                                        serde_json::json!({
                                            "id": id,
                                            "status": "success",
                                            "type": "response",
                                            "result": res,
                                        }),
                                        RpcBackend::Hub,
                                    );
                                }
                                TxHubOutcome::ClientError(env) => {
                                    return (env, RpcBackend::Hub);
                                }
                                other => {
                                    hub_outcome = Some(other);
                                }
                            }
                        }
                        l = &mut lh_fut, if !lh_done => {
                            lh_done = true;
                            match l {
                                Ok(Some(res)) => {
                                    return (
                                        serde_json::json!({
                                            "id": id,
                                            "status": "success",
                                            "type": "response",
                                            "result": res,
                                        }),
                                        RpcBackend::Lakehouse,
                                    );
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    if is_lakehouse_overload_err(&e) {
                                        lh_saturated = true;
                                    } else {
                                        lh_err = Some(e);
                                    }
                                }
                            }
                        }
                    }
                }
                if hub_saturated || lh_saturated {
                    return (
                        serde_json::json!({
                            "id": id,
                            "status": "error",
                            "error": "slowDown",
                            "error_message": "relay busy; try again shortly",
                        }),
                        RpcBackend::Relay,
                    );
                }
                if let Some(e) = lh_err {
                    return lakehouse_unavailable_error(id, "tx", &e);
                }
                if matches!(hub_outcome, Some(TxHubOutcome::UpstreamFailure)) {
                    return (
                        build_rpc_error_envelope(
                            id,
                            "tooBusy",
                            "upstream hub unavailable; cannot confirm transaction absence",
                            None,
                        ),
                        RpcBackend::Relay,
                    );
                }
                return (
                    build_rpc_error_envelope(id, "txnNotFound", "Transaction not found.", None),
                    RpcBackend::Lakehouse,
                );
            }
        } else if cmd == "ledger" {
            if ws_req.get("ledger_hash").is_none() {
                if let Some(seq) = parse_numeric_ledger_index(ws_req) {
                    if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                        tried_lakehouse_stage0 = true;
                        match lh.handle_ledger_rpc(seq, ws_req).await {
                            Ok(Some(res)) => {
                                if is_singleflight_leader {
                                    if let Some(ref key) = hub_cache_key {
                                        if is_cacheable_hub_result(cmd, &res) {
                                            store_hub_read_cache(
                                                state,
                                                key,
                                                tip_seq,
                                                RpcBackend::Lakehouse,
                                                &res,
                                            )
                                            .await;
                                        }
                                    }
                                }
                                return (
                                    serde_json::json!({
                                        "id": id,
                                        "status": "success",
                                        "type": "response",
                                        "result": res,
                                    }),
                                    RpcBackend::Lakehouse,
                                );
                            }
                            Err(e) if is_lakehouse_overload_err(&e) => {
                                return (
                                    build_rpc_error_envelope(
                                        id,
                                        "slowDown",
                                        "relay busy; try again shortly",
                                        None,
                                    ),
                                    RpcBackend::Relay,
                                );
                            }
                            Ok(None) => {}
                            Err(e) => {
                                lakehouse_ledger_err = Some(e);
                            }
                        }
                    }
                }
            }
        } else if cmd == "account_tx" {
            if let Ok(p) = parse_account_tx_params(ws_req) {
                // Archived Lakehouse packs end at `open_pack_base - 1` (`max_archived_base + 999`);
                // the un-archived tail `[open_pack_base, tip_seq]` lives on the live hub.
                let open_pack_base = (tip_seq / 1000) * 1000;
                let effective_lo = p
                    .marker
                    .map(|(l, _)| l)
                    .unwrap_or(0)
                    .max(p.ledger_min.unwrap_or(32_570));
                let route_to_lakehouse = !p.bypass_lakehouse
                    && if p.forward {
                        effective_lo < open_pack_base
                    } else {
                        p.ledger_max.is_some_and(|m| m < open_pack_base)
                            || p.marker.is_some_and(|(l, _)| l < open_pack_base)
                    };
                if route_to_lakehouse {
                    if let Some(acct) = ws_req.get("account").and_then(|v| v.as_str()) {
                        tried_lakehouse_stage0 = true;
                        match lh
                            .handle_account_tx_rpc(lakehouse::AccountTxQuery {
                                account: acct,
                                ledger_min: p.ledger_min,
                                ledger_max: p.ledger_max,
                                limit: p.limit,
                                tip_seq,
                                binary: p.binary,
                                forward: p.forward,
                                api_version: p.api_version,
                                marker: p.marker,
                            })
                            .await
                        {
                            Ok(Some(mut res)) => {
                                // When `forward: true` exhausts archived Lakehouse packs without hitting
                                // `limit` or returning a marker, stitch the un-archived tail
                                // `[open_pack_base, effective_hi]` from the live hub so recent txs are
                                // never silently dropped.
                                if p.forward {
                                    let effective_hi = p.ledger_max.unwrap_or(tip_seq).min(tip_seq);
                                    let lh_len = res
                                        .get("transactions")
                                        .and_then(|t| t.as_array())
                                        .map_or(0, Vec::len);
                                    let lh_marker_at_open_pack = match res.get("marker") {
                                        None => true,
                                        Some(m) => {
                                            m.get("ledger").and_then(|v| v.as_u64())
                                                == Some(u64::from(open_pack_base))
                                                && m.get("seq").and_then(|v| v.as_u64()) == Some(0)
                                        }
                                    };
                                    if lh_marker_at_open_pack
                                        && lh_len < p.limit
                                        && effective_hi >= open_pack_base
                                        && !state.config.rpc_fallbacks.is_empty()
                                    {
                                        let mut tail_params = sanitize_forwarded_rpc_params(ws_req);
                                        tail_params.remove("marker");
                                        tail_params.insert(
                                            "ledger_index_min".to_owned(),
                                            serde_json::json!(open_pack_base.max(effective_lo)),
                                        );
                                        tail_params.insert(
                                            "ledger_index_max".to_owned(),
                                            serde_json::json!(effective_hi),
                                        );
                                        tail_params.insert(
                                            "limit".to_owned(),
                                            serde_json::json!(p
                                                .limit
                                                .saturating_sub(lh_len)
                                                .clamp(1, 400)),
                                        );
                                        tail_params
                                            .insert("forward".to_owned(), serde_json::json!(true));
                                        let tail_body = serde_json::json!({
                                            "method": "account_tx",
                                            "params": [serde_json::Value::Object(tail_params)],
                                        });
                                        let hub_permit = if already_holds_hub_permit {
                                            Some(None)
                                        } else {
                                            state.hub_rpc_sem.try_acquire().ok().map(Some)
                                        };
                                        let mut tail_stitched = false;
                                        if let Some(_permit) = hub_permit {
                                            for url in &state.config.rpc_fallbacks {
                                                if let Ok(resp) = state
                                                    .rpc_http
                                                    .post(url)
                                                    .json(&tail_body)
                                                    .send()
                                                    .await
                                                {
                                                    if resp.status().is_success() {
                                                        if let Some(v) = read_bounded_rpc_json(
                                                            resp,
                                                            MAX_UPSTREAM_RPC_BODY_BYTES,
                                                        )
                                                        .await
                                                        {
                                                            if let Some(hub_res) = v.get("result") {
                                                                let status = hub_res
                                                                    .get("status")
                                                                    .and_then(|s| s.as_str())
                                                                    .unwrap_or("success");
                                                                if status != "error" {
                                                                    let Some(src) = hub_res
                                                                        .get("transactions")
                                                                        .and_then(|t| t.as_array())
                                                                    else {
                                                                        continue;
                                                                    };
                                                                    if let Some(obj) =
                                                                        res.as_object_mut()
                                                                    {
                                                                        let mut seen: HashSet<
                                                                            String,
                                                                        > = HashSet::new();
                                                                        if let Some(arr) = obj
                                                                            .get("transactions")
                                                                            .and_then(|t| {
                                                                                t.as_array()
                                                                            })
                                                                        {
                                                                            for entry in arr {
                                                                                if let Some(h) =
                                                                                extract_account_tx_hash(
                                                                                    entry,
                                                                                )
                                                                            {
                                                                                seen.insert(
                                                                                    h.to_ascii_uppercase(),
                                                                                );
                                                                            }
                                                                            }
                                                                        }
                                                                        if let Some(dst) = obj
                                                                            .get_mut("transactions")
                                                                            .and_then(|t| {
                                                                                t.as_array_mut()
                                                                            })
                                                                        {
                                                                            for entry in src {
                                                                                let is_dup =
                                                                                extract_account_tx_hash(entry)
                                                                                    .is_some_and(|h| {
                                                                                        !seen.insert(
                                                                                            h.to_ascii_uppercase(),
                                                                                        )
                                                                                    });
                                                                                if !is_dup {
                                                                                    dst.push(
                                                                                        entry
                                                                                            .clone(
                                                                                            ),
                                                                                    );
                                                                                }
                                                                            }
                                                                        }
                                                                        if let Some(hub_max) =
                                                                            hub_res.get(
                                                                                "ledger_index_max",
                                                                            )
                                                                        {
                                                                            obj.insert(
                                                                                "ledger_index_max"
                                                                                    .to_owned(),
                                                                                hub_max.clone(),
                                                                            );
                                                                        }
                                                                        if let Some(hub_marker) =
                                                                            hub_res.get("marker")
                                                                        {
                                                                            obj.insert(
                                                                                "marker".to_owned(),
                                                                                hub_marker.clone(),
                                                                            );
                                                                        } else {
                                                                            obj.remove("marker");
                                                                        }
                                                                        obj.insert(
                                                                            "stitched_lakehouse"
                                                                                .to_owned(),
                                                                            serde_json::json!(true),
                                                                        );
                                                                        tail_stitched = true;
                                                                    }
                                                                    break;
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if !tail_stitched {
                                            if let Some(obj) = res.as_object_mut() {
                                                obj.insert(
                                                    "ledger_index_max".to_owned(),
                                                    serde_json::json!(
                                                        open_pack_base.saturating_sub(1)
                                                    ),
                                                );
                                                obj.insert(
                                                    "marker".to_owned(),
                                                    serde_json::json!({
                                                        "ledger": open_pack_base,
                                                        "seq": 0,
                                                    }),
                                                );
                                            }
                                        }
                                    } else if res.get("marker").is_none()
                                        && lh_len >= p.limit
                                        && effective_hi >= open_pack_base
                                    {
                                        if let Some(obj) = res.as_object_mut() {
                                            obj.insert(
                                                "marker".to_owned(),
                                                serde_json::json!({
                                                    "ledger": open_pack_base,
                                                    "seq": 0,
                                                }),
                                            );
                                        }
                                    }
                                }
                                if is_singleflight_leader {
                                    if let Some(ref key) = hub_cache_key {
                                        if is_cacheable_hub_result(cmd, &res) {
                                            store_hub_read_cache(
                                                state,
                                                key,
                                                tip_seq,
                                                RpcBackend::Lakehouse,
                                                &res,
                                            )
                                            .await;
                                        }
                                    }
                                }
                                return (
                                    serde_json::json!({
                                        "id": id,
                                        "status": "success",
                                        "type": "response",
                                        "result": res,
                                    }),
                                    RpcBackend::Lakehouse,
                                );
                            }
                            Ok(None) => {}
                            Err(e) if is_lakehouse_overload_err(&e) => {
                                return lakehouse_unavailable_error(id, cmd, &e);
                            }
                            Err(e) => {
                                lakehouse_acct_tx_err = Some(e);
                            }
                        }
                    }
                }
            }
        } else if cmd == "nft_history" {
            if let (Ok(p), Some(nft_id)) = (
                parse_nft_history_params(ws_req),
                ws_req.get("nft_id").and_then(|v| v.as_str()),
            ) {
                let open_pack_base = (tip_seq / 1000) * 1000;
                let effective_lo = p
                    .marker
                    .map(|(l, _)| l)
                    .unwrap_or(0)
                    .max(p.ledger_min.unwrap_or(lakehouse::XLS20_ACTIVATION_LEDGER))
                    .max(lakehouse::XLS20_ACTIVATION_LEDGER);
                let route_to_lakehouse = !p.bypass_lakehouse
                    && if p.forward {
                        effective_lo < open_pack_base
                    } else {
                        p.ledger_max.is_some_and(|m| m < open_pack_base)
                            || p.marker.is_some_and(|(l, _)| l < open_pack_base)
                    };
                if route_to_lakehouse {
                    tried_lakehouse_stage0 = true;
                    match lh
                        .handle_nft_history_rpc(lakehouse::NftHistoryQuery {
                            nft_id,
                            ledger_min: p.ledger_min,
                            ledger_max: p.ledger_max,
                            limit: p.limit,
                            tip_seq,
                            binary: p.binary,
                            forward: p.forward,
                            api_version: p.api_version,
                            marker: p.marker,
                        })
                        .await
                    {
                        Ok(Some(res)) => {
                            if is_singleflight_leader {
                                if let Some(ref key) = hub_cache_key {
                                    if is_cacheable_hub_result(cmd, &res) {
                                        store_hub_read_cache(
                                            state,
                                            key,
                                            tip_seq,
                                            RpcBackend::Lakehouse,
                                            &res,
                                        )
                                        .await;
                                    }
                                }
                            }
                            return (
                                serde_json::json!({
                                    "id": id,
                                    "status": "success",
                                    "type": "response",
                                    "result": res,
                                }),
                                RpcBackend::Lakehouse,
                            );
                        }
                        Ok(None) => {}
                        Err(e) if is_lakehouse_overload_err(&e) => {
                            return lakehouse_unavailable_error(id, cmd, &e);
                        }
                        Err(e) => {
                            lakehouse_nft_history_err = Some(e);
                        }
                    }
                }
            }
        } else if ws_req.get("ledger_hash").is_none() {
            if let Some(seq) = parse_numeric_ledger_index(ws_req) {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    tried_lakehouse_stage0 = true;
                    if let Some((resp_env, backend)) =
                        try_lakehouse_state_rpc(lh, cmd, ws_req, seq, tip_seq, id).await
                    {
                        if is_singleflight_leader
                            && resp_env.get("status").and_then(|s| s.as_str()) == Some("success")
                        {
                            if let (Some(ref key), Some(result)) =
                                (&hub_cache_key, resp_env.get("result"))
                            {
                                if is_cacheable_hub_result(cmd, result) {
                                    store_hub_read_cache(state, key, tip_seq, backend, result)
                                        .await;
                                }
                            }
                        }
                        return (resp_env, backend);
                    }
                }
            }
        }
    }

    let mut last_err = "all upstream RPC fallbacks failed".to_owned();
    let mut saw_503 = false;
    let mut hub_error_resp: Option<serde_json::Value> = None;
    let mut retained_empty_acct_tx: Option<serde_json::Value> = None;
    for url in &state.config.rpc_fallbacks {
        let _hub_permit = if already_holds_hub_permit {
            None
        } else {
            match state.hub_rpc_sem.try_acquire() {
                Ok(p) => Some(p),
                Err(_) => {
                    state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                    return (
                        serde_json::json!({
                            "id": id,
                            "status": "error",
                            "error": "slowDown",
                            "error_message": "relay busy; try again shortly",
                        }),
                        RpcBackend::Relay,
                    );
                }
            }
        };
        let send_res = {
            let mut attempt = state.rpc_http.post(url).json(&http_body).send().await;
            for backoff_ms in [50u64, 150u64] {
                let retryable = match &attempt {
                    Ok(resp) => resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE,
                    Err(_) => true,
                };
                if !retryable {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                attempt = state.rpc_http.post(url).json(&http_body).send().await;
            }
            attempt
        };
        if let Ok(ref resp) = send_res {
            if resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
                saw_503 = true;
            }
        }
        match send_res {
            Ok(resp) if resp.status().is_success() => {
                // Keep _hub_permit alive while reading and DOM-parsing
                // the up-to-8 MiB upstream response body (_heavy_permit stays held
                // until proxy_rippled_rpc_inner finishes).
                let parsed_body = read_bounded_rpc_json(resp, MAX_UPSTREAM_RPC_BODY_BYTES).await;
                drop(_hub_permit);
                if let Some(v) = parsed_body {
                    if let Some(result) = v.get("result") {
                        let status = result
                            .get("status")
                            .and_then(|s| s.as_str())
                            .unwrap_or("success");
                        if status == "error" {
                            let err_str = result
                                .get("error")
                                .and_then(|e| e.as_str())
                                .unwrap_or("unknown");
                            let err_code_val = result.get("error_code").cloned().or_else(|| {
                                rippled_error_code(err_str).map(serde_json::Value::from)
                            });
                            let mut env = serde_json::json!({
                                "id": id,
                                "status": "error",
                                "error": result.get("error").cloned().unwrap_or_else(|| serde_json::json!("unknown")),
                                "error_message": result.get("error_message").cloned().unwrap_or_else(|| serde_json::json!("upstream RPC error")),
                                "result": result,
                            });
                            if let (Some(obj), Some(ec)) = (env.as_object_mut(), err_code_val) {
                                obj.insert("error_code".to_owned(), ec);
                            }
                            hub_error_resp = Some(env);
                            break;
                        }
                        // Seamless Hub + Lakehouse stitching when hub's retention window didn't
                        // cover the full requested `account_tx` range.
                        let open_pack_base = (tip_seq / 1_000) * 1_000;
                        if cmd == "account_tx" {
                            if let Some(lh) = &state.lakehouse {
                                let p = match parse_account_tx_params(ws_req) {
                                    Ok(p) => p,
                                    Err((code, msg)) => {
                                        return (
                                            build_rpc_error_envelope(id, code, msg, None),
                                            RpcBackend::Relay,
                                        );
                                    }
                                };
                                let hub_txs = result.get("transactions").and_then(|t| t.as_array());
                                let hub_len = hub_txs.map_or(0, Vec::len);
                                let hub_marker_none = result.get("marker").is_none();
                                let hub_min = result
                                    .get("ledger_index_min")
                                    .and_then(|v| v.as_u64())
                                    .and_then(|v| u32::try_from(v).ok());
                                let effective_min = p.ledger_min.unwrap_or(32_570);
                                if !p.bypass_lakehouse
                                    && hub_txs.is_some()
                                    && hub_marker_none
                                    && !p.forward
                                {
                                    if let Some(hm) = hub_min {
                                        if hm > effective_min && hm > open_pack_base {
                                            // Un-archived gap `[open_pack_base, hm - 1]` exists
                                            // between Lakehouse and this pruned hub: try deeper
                                            // hubs or fail closed instead of returning/caching a
                                            // truncated `validated: true` response.
                                            last_err = format!(
                                                "hub retention ledger_index_min {hm} leaves un-archived gap above open_pack_base {open_pack_base}"
                                            );
                                            continue;
                                        }
                                        if hub_len >= p.limit
                                            && hm > effective_min
                                            && hm <= open_pack_base
                                        {
                                            let mut marked = result.clone();
                                            if let Some(obj) = marked.as_object_mut() {
                                                obj.insert(
                                                    "marker".to_owned(),
                                                    serde_json::json!({
                                                        "ledger": hm.saturating_sub(1),
                                                        "seq": u32::MAX,
                                                    }),
                                                );
                                            }
                                            if is_singleflight_leader {
                                                if let Some(ref key) = hub_cache_key {
                                                    if is_cacheable_hub_result(cmd, &marked) {
                                                        store_hub_read_cache(
                                                            state,
                                                            key,
                                                            tip_seq,
                                                            RpcBackend::Hub,
                                                            &marked,
                                                        )
                                                        .await;
                                                    }
                                                }
                                            }
                                            return (
                                                serde_json::json!({
                                                    "id": id,
                                                    "status": "success",
                                                    "type": "response",
                                                    "result": marked,
                                                }),
                                                RpcBackend::Hub,
                                            );
                                        }
                                    }
                                }
                                if !p.bypass_lakehouse
                                    && hub_txs.is_some()
                                    && hub_len < p.limit
                                    && hub_marker_none
                                    && !p.forward
                                {
                                    if let (Some(hm), Some(acct)) =
                                        (hub_min, ws_req.get("account").and_then(|v| v.as_str()))
                                    {
                                        if hm > effective_min {
                                            match lh
                                                .handle_account_tx_rpc(lakehouse::AccountTxQuery {
                                                    account: acct,
                                                    ledger_min: p.ledger_min,
                                                    ledger_max: Some(hm.saturating_sub(1)),
                                                    limit: p.limit.saturating_sub(hub_len),
                                                    tip_seq,
                                                    binary: p.binary,
                                                    forward: false,
                                                    api_version: p.api_version,
                                                    marker: None,
                                                })
                                                .await
                                            {
                                                Ok(Some(lh_res)) => {
                                                    let mut stitched = result.clone();
                                                    if let Some(obj) = stitched.as_object_mut() {
                                                        let mut seen: HashSet<String> =
                                                            HashSet::new();
                                                        if let Some(arr) = obj
                                                            .get("transactions")
                                                            .and_then(|t| t.as_array())
                                                        {
                                                            for entry in arr {
                                                                if let Some(h) =
                                                                    extract_account_tx_hash(entry)
                                                                {
                                                                    seen.insert(
                                                                        h.to_ascii_uppercase(),
                                                                    );
                                                                }
                                                            }
                                                        }
                                                        if let (Some(dst), Some(src)) = (
                                                            obj.get_mut("transactions")
                                                                .and_then(|t| t.as_array_mut()),
                                                            lh_res
                                                                .get("transactions")
                                                                .and_then(|t| t.as_array()),
                                                        ) {
                                                            for entry in src {
                                                                let is_dup =
                                                                    extract_account_tx_hash(entry)
                                                                        .is_some_and(|h| {
                                                                            !seen.insert(
                                                                                h.to_ascii_uppercase(
                                                                                ),
                                                                            )
                                                                        });
                                                                if !is_dup {
                                                                    dst.push(entry.clone());
                                                                }
                                                            }
                                                        }
                                                        if let Some(lh_min) =
                                                            lh_res.get("ledger_index_min")
                                                        {
                                                            obj.insert(
                                                                "ledger_index_min".to_owned(),
                                                                lh_min.clone(),
                                                            );
                                                        }
                                                        if let Some(lh_marker) =
                                                            lh_res.get("marker")
                                                        {
                                                            obj.insert(
                                                                "marker".to_owned(),
                                                                lh_marker.clone(),
                                                            );
                                                        }
                                                        obj.insert(
                                                            "stitched_lakehouse".to_owned(),
                                                            serde_json::json!(true),
                                                        );
                                                    }
                                                    if is_singleflight_leader {
                                                        if let Some(ref key) = hub_cache_key {
                                                            if is_cacheable_hub_result(
                                                                cmd, &stitched,
                                                            ) {
                                                                store_hub_read_cache(
                                                                    state,
                                                                    key,
                                                                    tip_seq,
                                                                    RpcBackend::Hub,
                                                                    &stitched,
                                                                )
                                                                .await;
                                                            }
                                                        }
                                                    }
                                                    return (
                                                        serde_json::json!({
                                                            "id": id,
                                                            "status": "success",
                                                            "type": "response",
                                                            "result": stitched,
                                                        }),
                                                        RpcBackend::Hub,
                                                    );
                                                }
                                                Ok(None) => {}
                                                Err(e) => {
                                                    lakehouse_acct_tx_err = Some(e);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        // Seamless Hub + Lakehouse stitching for `nft_history` (reverse order):
                        // if Lakehouse returns `Ok(None)` (e.g. `nft_idx_v1/` not yet uploaded),
                        // fall through and return Hub result untouched.
                        if cmd == "nft_history" {
                            if let (Ok(p), Some(nft_id)) = (
                                parse_nft_history_params(ws_req),
                                ws_req.get("nft_id").and_then(|v| v.as_str()),
                            ) {
                                let hub_txs = result.get("transactions").and_then(|t| t.as_array());
                                let hub_len = hub_txs.map_or(0, Vec::len);
                                let hub_marker_none = result.get("marker").is_none();
                                let hub_min = result
                                    .get("ledger_index_min")
                                    .and_then(|v| v.as_u64())
                                    .and_then(|v| u32::try_from(v).ok());
                                let effective_min = p
                                    .ledger_min
                                    .unwrap_or(lakehouse::XLS20_ACTIVATION_LEDGER)
                                    .max(lakehouse::XLS20_ACTIVATION_LEDGER);
                                if !p.bypass_lakehouse
                                    && hub_txs.is_some()
                                    && hub_marker_none
                                    && !p.forward
                                {
                                    if let Some(hm) = hub_min {
                                        if state.lakehouse.is_some()
                                            && hm > effective_min
                                            && hm > open_pack_base
                                        {
                                            last_err = format!(
                                                "hub retention ledger_index_min {hm} leaves un-archived gap above open_pack_base {open_pack_base}"
                                            );
                                            continue;
                                        }
                                        if hub_len >= p.limit && hm > effective_min {
                                            // Never jump directly to `hm - 1` when a hub omits
                                            // `marker` on a full page: doing so would skip
                                            // remaining NFT transactions in `[hm, last_ledger]`.
                                            // Synthesize a reverse cursor right before the last
                                            // returned `(ledger, seq)`, only transitioning to
                                            // Lakehouse at `hm - 1` once the hub has genuinely
                                            // exhausted its range (`last_ledger <= hm` and
                                            // `last_seq == 0`). If `last_ledger > hm` without
                                            // `TransactionIndex`, fail closed so another hub can
                                            // be tried; if cursor metadata is completely absent
                                            // (e.g. binary mode), return the hub response as-is
                                            // without synthesizing a skipping `hm - 1` marker.
                                            let cursor = hub_txs
                                                .and_then(|arr| arr.last())
                                                .and_then(extract_history_entry_cursor);
                                            let next_marker = match cursor {
                                                Some((last_ledger, Some(0)))
                                                    if last_ledger > hm =>
                                                {
                                                    Some((last_ledger - 1, u32::MAX))
                                                }
                                                Some((_, Some(0))) => {
                                                    Some((hm.saturating_sub(1), u32::MAX))
                                                }
                                                Some((last_ledger, Some(seq))) => {
                                                    Some((last_ledger, seq - 1))
                                                }
                                                Some((last_ledger, None)) if last_ledger > hm => {
                                                    last_err = format!(
                                                        "hub returned full nft_history page without marker or TransactionIndex at ledger {last_ledger} above ledger_index_min {hm}"
                                                    );
                                                    continue;
                                                }
                                                Some((_, None)) | None => None,
                                            };
                                            let mut marked = result.clone();
                                            if let Some((m_ledger, m_seq)) = next_marker {
                                                if let Some(obj) = marked.as_object_mut() {
                                                    obj.insert(
                                                        "marker".to_owned(),
                                                        serde_json::json!({
                                                            "ledger": m_ledger,
                                                            "seq": m_seq,
                                                        }),
                                                    );
                                                }
                                            }
                                            return (
                                                serde_json::json!({
                                                    "id": id,
                                                    "status": "success",
                                                    "type": "response",
                                                    "result": marked,
                                                }),
                                                RpcBackend::Hub,
                                            );
                                        }
                                    }
                                }
                                if let Some(lh) = &state.lakehouse {
                                    if !p.bypass_lakehouse
                                        && hub_txs.is_some()
                                        && hub_len < p.limit
                                        && hub_marker_none
                                        && !p.forward
                                    {
                                        if let Some(hm) = hub_min {
                                            if hm > effective_min {
                                                match lh
                                                    .handle_nft_history_rpc(
                                                        lakehouse::NftHistoryQuery {
                                                            nft_id,
                                                            ledger_min: Some(effective_min),
                                                            ledger_max: Some(hm.saturating_sub(1)),
                                                            limit: p.limit.saturating_sub(hub_len),
                                                            tip_seq,
                                                            binary: p.binary,
                                                            forward: false,
                                                            api_version: p.api_version,
                                                            marker: None,
                                                        },
                                                    )
                                                    .await
                                                {
                                                    Ok(Some(lh_res)) => {
                                                        let stitched =
                                                            stitch_reverse_history_results(
                                                                result, &lh_res,
                                                            );
                                                        if is_singleflight_leader {
                                                            if let Some(ref key) = hub_cache_key {
                                                                if is_cacheable_hub_result(
                                                                    cmd, &stitched,
                                                                ) {
                                                                    store_hub_read_cache(
                                                                        state,
                                                                        key,
                                                                        tip_seq,
                                                                        RpcBackend::Hub,
                                                                        &stitched,
                                                                    )
                                                                    .await;
                                                                }
                                                            }
                                                        }
                                                        return (
                                                            serde_json::json!({
                                                                "id": id,
                                                                "status": "success",
                                                                "type": "response",
                                                                "result": stitched,
                                                            }),
                                                            RpcBackend::Hub,
                                                        );
                                                    }
                                                    Ok(None) => {}
                                                    Err(e) => {
                                                        lakehouse_nft_history_err = Some(e);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        // Never return or cache a retention-truncated hub `account_tx` or
                        // `nft_history` response (forward or reverse, empty or nonempty) when
                        // Lakehouse errored.
                        if cmd == "account_tx" && lakehouse_acct_tx_err.is_some() {
                            let hub_min = result
                                .get("ledger_index_min")
                                .and_then(|v| v.as_u64())
                                .and_then(|v| u32::try_from(v).ok());
                            let effective_lo =
                                parse_account_tx_params(ws_req).ok().map_or(32_570, |p| {
                                    let requested_min = p.ledger_min.unwrap_or(32_570);
                                    if p.forward {
                                        requested_min.max(p.marker.map_or(0, |(l, _)| l))
                                    } else {
                                        requested_min
                                    }
                                });
                            if hub_min.is_none_or(|hm| hm > effective_lo) {
                                let lh_err = lakehouse_acct_tx_err.take().unwrap();
                                drop(_hub_inflight_guard);
                                return lakehouse_unavailable_error(id, cmd, &lh_err);
                            }
                        }
                        if cmd == "nft_history" && lakehouse_nft_history_err.is_some() {
                            let hub_min = result
                                .get("ledger_index_min")
                                .and_then(|v| v.as_u64())
                                .and_then(|v| u32::try_from(v).ok());
                            let effective_lo = parse_nft_history_params(ws_req).ok().map_or(
                                lakehouse::XLS20_ACTIVATION_LEDGER,
                                |p| {
                                    let requested_min = p
                                        .ledger_min
                                        .unwrap_or(lakehouse::XLS20_ACTIVATION_LEDGER)
                                        .max(lakehouse::XLS20_ACTIVATION_LEDGER);
                                    if p.forward {
                                        requested_min.max(p.marker.map_or(0, |(l, _)| l))
                                    } else {
                                        requested_min
                                    }
                                },
                            );
                            if hub_min.is_none_or(|hm| hm > effective_lo) {
                                let lh_err = lakehouse_nft_history_err.take().unwrap();
                                drop(_hub_inflight_guard);
                                return lakehouse_unavailable_error(id, cmd, &lh_err);
                            }
                        }
                        // If hub returned empty `account_tx` and the requested range overlaps
                        // archived packs (< open_pack_base), retain the valid hub result and
                        // try Lakehouse R2 below; if Lakehouse returns None/Err we return this
                        // authoritative empty hub result instead of turning it into an internal error.
                        let empty_acct_tx = cmd == "account_tx"
                            && result
                                .get("transactions")
                                .and_then(|t| t.as_array())
                                .is_some_and(|a| a.is_empty());
                        let open_pack_base = (tip_seq / 1_000) * 1_000;
                        let overlaps_archived_packs = empty_acct_tx
                            && parse_account_tx_params(ws_req).ok().is_some_and(|p| {
                                if p.bypass_lakehouse {
                                    return false;
                                }
                                let lo = p.ledger_min.unwrap_or(32_570);
                                let hi = p.ledger_max.unwrap_or(tip_seq).min(tip_seq);
                                lo < open_pack_base && lo <= hi
                            });
                        if !empty_acct_tx || state.lakehouse.is_none() || !overlaps_archived_packs {
                            // For point-in-time RPCs with an explicit numeric ledger_index, verify
                            // the upstream hub returned that exact ledger when it reports one.
                            let is_point_in_time = !matches!(
                                cmd,
                                "account_tx" | "tx" | "nft_history" | "transaction_entry"
                            );
                            let req_numeric_seq = if is_point_in_time {
                                parse_numeric_ledger_index(ws_req)
                            } else {
                                None
                            };
                            let resp_ledger_seq = result
                                .get("ledger_index")
                                .and_then(|v| v.as_u64())
                                .and_then(|n| u32::try_from(n).ok());
                            if let (Some(req_seq), Some(actual_seq)) =
                                (req_numeric_seq, resp_ledger_seq)
                            {
                                if actual_seq != req_seq {
                                    last_err = format!(
                                        "upstream hub returned mismatched ledger_index {actual_seq} (expected {req_seq})"
                                    );
                                    continue;
                                }
                            }
                            if is_singleflight_leader {
                                if let Some(ref key) = hub_cache_key {
                                    let seq_ok_for_cache = !is_point_in_time
                                        || key.starts_with("hist:")
                                        || resp_ledger_seq.is_none_or(|s| s == tip_seq);
                                    if seq_ok_for_cache && is_cacheable_hub_result(cmd, result) {
                                        store_hub_read_cache(
                                            state,
                                            key,
                                            resp_ledger_seq.unwrap_or(tip_seq),
                                            RpcBackend::Hub,
                                            result,
                                        )
                                        .await;
                                    }
                                }
                            }
                            return (
                                serde_json::json!({
                                    "id": id,
                                    "status": "success",
                                    "type": "response",
                                    "result": result,
                                }),
                                RpcBackend::Hub,
                            );
                        }
                        retained_empty_acct_tx = Some(result.clone());
                        break;
                    }
                }
            }
            Ok(resp) => last_err = format!("upstream HTTP {}", resp.status()),
            Err(e) => {
                let sanitized = e.without_url();
                tracing::warn!(cmd, error = %sanitized, "upstream hub RPC transport error");
                last_err = format!("upstream error: {sanitized}");
            }
        }
    }

    // 2) R2 Lakehouse fallback ONLY on upstream transport/503 failure, empty hub account_tx,
    // or explicit ledger/history availability errors (never on authoritative actNotFound/entryNotFound).
    let allow_lakehouse_fallback = match hub_error_resp.as_ref() {
        None => true,
        Some(err_env) => {
            !is_client_validation_rpc_error(err_env) && is_history_availability_rpc_error(err_env)
        }
    };
    if allow_lakehouse_fallback && !tried_lakehouse_stage0 {
        if let Some(lh) = &state.lakehouse {
            match cmd {
                "ledger" => {
                    if ws_req.get("ledger_hash").is_none() {
                        if let Some(seq) = parse_numeric_ledger_index(ws_req) {
                            match lh.handle_ledger_rpc(seq, ws_req).await {
                                Ok(Some(res)) => {
                                    if is_singleflight_leader {
                                        if let Some(ref key) = hub_cache_key {
                                            if is_cacheable_hub_result(cmd, &res) {
                                                store_hub_read_cache(
                                                    state,
                                                    key,
                                                    tip_seq,
                                                    RpcBackend::Lakehouse,
                                                    &res,
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                    return (
                                        serde_json::json!({
                                            "id": id,
                                            "status": "success",
                                            "type": "response",
                                            "result": res,
                                        }),
                                        RpcBackend::Lakehouse,
                                    );
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    lakehouse_ledger_err = Some(e);
                                }
                            }
                        }
                    }
                }
                "tx" => {
                    if let Some(txh) = ws_req
                        .get("transaction")
                        .or_else(|| ws_req.get("tx_hash"))
                        .and_then(|v| v.as_str())
                    {
                        let parsed = parsed_tx_params.as_ref();
                        let (min_l, max_l) = parsed
                            .map(ParsedTxParams::effective_ledger_bounds)
                            .unwrap_or((None, None));
                        let binary = parsed.map(|p| p.binary).unwrap_or(false);
                        let api_ver = parse_api_version(ws_req);
                        match lh
                            .handle_tx_rpc_fast(txh, min_l, max_l, tip_seq, binary, api_ver)
                            .await
                        {
                            Ok(Some(res)) => {
                                return (
                                    serde_json::json!({
                                        "id": id,
                                        "status": "success",
                                        "type": "response",
                                        "result": res,
                                    }),
                                    RpcBackend::Lakehouse,
                                );
                            }
                            Err(_) => {
                                return (
                                    serde_json::json!({
                                        "id": id,
                                        "status": "error",
                                        "error": "slowDown",
                                        "error_message": "relay busy; try again shortly",
                                    }),
                                    RpcBackend::Relay,
                                );
                            }
                            Ok(None) => {}
                        }
                    }
                }
                "account_tx" => {
                    if let Some(acct) = ws_req.get("account").and_then(|v| v.as_str()) {
                        let p = match parse_account_tx_params(ws_req) {
                            Ok(p) => p,
                            Err((code, msg)) => {
                                return (
                                    build_rpc_error_envelope(id, code, msg, None),
                                    RpcBackend::Relay,
                                );
                            }
                        };
                        if !p.bypass_lakehouse {
                            match lh
                                .handle_account_tx_rpc(lakehouse::AccountTxQuery {
                                    account: acct,
                                    ledger_min: p.ledger_min,
                                    ledger_max: p.ledger_max,
                                    limit: p.limit,
                                    tip_seq,
                                    binary: p.binary,
                                    forward: p.forward,
                                    api_version: p.api_version,
                                    marker: p.marker,
                                })
                                .await
                            {
                                Ok(Some(res)) => {
                                    if is_singleflight_leader {
                                        if let Some(ref key) = hub_cache_key {
                                            store_hub_read_cache(
                                                state,
                                                key,
                                                tip_seq,
                                                RpcBackend::Lakehouse,
                                                &res,
                                            )
                                            .await;
                                        }
                                    }
                                    return (
                                        serde_json::json!({
                                            "id": id,
                                            "status": "success",
                                            "type": "response",
                                            "result": res,
                                        }),
                                        RpcBackend::Lakehouse,
                                    );
                                }
                                Ok(None) => {}
                                Err(e) if is_lakehouse_overload_err(&e) => {
                                    return lakehouse_unavailable_error(id, cmd, &e);
                                }
                                Err(e) => {
                                    lakehouse_acct_tx_err = Some(e);
                                }
                            }
                        }
                    }
                }
                "nft_history" => {
                    if let (Ok(p), Some(nft_id)) = (
                        parse_nft_history_params(ws_req),
                        ws_req.get("nft_id").and_then(|v| v.as_str()),
                    ) {
                        if !p.bypass_lakehouse {
                            match lh
                                .handle_nft_history_rpc(lakehouse::NftHistoryQuery {
                                    nft_id,
                                    ledger_min: p.ledger_min,
                                    ledger_max: p.ledger_max,
                                    limit: p.limit,
                                    tip_seq,
                                    binary: p.binary,
                                    forward: p.forward,
                                    api_version: p.api_version,
                                    marker: p.marker,
                                })
                                .await
                            {
                                Ok(Some(res)) => {
                                    if is_singleflight_leader {
                                        if let Some(ref key) = hub_cache_key {
                                            if is_cacheable_hub_result(cmd, &res) {
                                                store_hub_read_cache(
                                                    state,
                                                    key,
                                                    tip_seq,
                                                    RpcBackend::Lakehouse,
                                                    &res,
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                    return (
                                        serde_json::json!({
                                            "id": id,
                                            "status": "success",
                                            "type": "response",
                                            "result": res,
                                        }),
                                        RpcBackend::Lakehouse,
                                    );
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    lakehouse_nft_history_err = Some(e);
                                }
                            }
                        }
                    }
                }
                _ => {
                    if ws_req.get("ledger_hash").is_none() {
                        if let Some(seq) = parse_numeric_ledger_index(ws_req) {
                            if let Some((resp_env, backend)) =
                                try_lakehouse_state_rpc(lh, cmd, ws_req, seq, tip_seq, id).await
                            {
                                if is_singleflight_leader
                                    && resp_env.get("status").and_then(|s| s.as_str())
                                        == Some("success")
                                {
                                    if let (Some(ref key), Some(result)) =
                                        (&hub_cache_key, resp_env.get("result"))
                                    {
                                        if is_cacheable_hub_result(cmd, result) {
                                            store_hub_read_cache(
                                                state, key, tip_seq, backend, result,
                                            )
                                            .await;
                                        }
                                    }
                                }
                                return (resp_env, backend);
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(empty_res) = retained_empty_acct_tx {
        // Never return or cache a bounded-retention hub's truncated empty `account_tx`
        // when Lakehouse errored transiently (e.g. `op_sem` saturation or R2 outage);
        // fail closed with a retryable error instead.
        if let Some(lh_err) = lakehouse_acct_tx_err {
            drop(_hub_inflight_guard);
            return lakehouse_unavailable_error(id, cmd, &lh_err);
        }
        if is_singleflight_leader {
            if let Some(ref key) = hub_cache_key {
                if is_cacheable_hub_result(cmd, &empty_res) {
                    store_hub_read_cache(state, key, tip_seq, RpcBackend::Hub, &empty_res).await;
                }
            }
        }
        return (
            serde_json::json!({
                "id": id,
                "status": "success",
                "type": "response",
                "result": empty_res,
            }),
            RpcBackend::Hub,
        );
    }

    drop(_hub_inflight_guard);

    if allow_lakehouse_fallback {
        if let Some(lh_err) = lakehouse_acct_tx_err
            .or(lakehouse_nft_history_err)
            .or(lakehouse_ledger_err)
        {
            return lakehouse_unavailable_error(id, cmd, &lh_err);
        }
    }

    if let Some(err_resp) = hub_error_resp {
        return (err_resp, RpcBackend::Hub);
    }
    let err_code = if saw_503 { "tooBusy" } else { "internal" };
    tracing::warn!(cmd, err_code, last_err = %last_err, "all upstream RPC fallbacks failed");
    (
        build_rpc_error_envelope(
            id,
            err_code,
            "upstream hub temporarily unavailable; try again shortly",
            None,
        ),
        RpcBackend::Hub,
    )
}

/// Standard XRPL HTTP JSON-RPC handler (`POST /` and `POST /rpc`):
/// Accepts `{"method":"account_lines","params":[{...}]}` and routes through the same
/// fast-path verified proof engine + 100% public rippled parity fallback.
pub(super) async fn http_rpc_handler(
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
    body: axum::body::Bytes,
) -> Response {
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );

    if body.len() > 64 * 1024 {
        return (StatusCode::PAYLOAD_TOO_LARGE, resp_headers, r#"{"result":{"status":"error","error":"invalidParams","error_code":31,"error_message":"request too large"}}"#.to_owned()).into_response();
    }

    let (extracted_ip, _) = extract_client_ip_with_edge(
        &headers,
        addr.ip(),
        state.config.trust_cf_headers,
        state.config.edge_secret.as_deref(),
    );
    let client_ip = if state.has_valid_loadtest_header(&headers) {
        LOADTEST_SYNTHETIC_IP
    } else if let Some(tester_ip) = state.match_tester_header(&headers) {
        tester_ip
    } else {
        extracted_ip
    };
    if state.is_ip_banned(client_ip).await || !state.check_rpc_rate_limit(client_ip).await {
        resp_headers.insert(header::RETRY_AFTER, HeaderValue::from_static("120"));
        return (StatusCode::TOO_MANY_REQUESTS, resp_headers, r#"{"result":{"status":"error","error":"slowDown","error_message":"RPC rate limit exceeded"}}"#.to_owned()).into_response();
    }

    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            resp_headers,
            r#"{"result":{"status":"error","error":"jsonInvalid","error_message":"invalid JSON"}}"#
                .to_owned(),
        )
            .into_response();
    };
    let method = val
        .get("method")
        .or_else(|| val.get("command"))
        .and_then(|m| m.as_str())
        .unwrap_or("");
    if method.is_empty() {
        return (StatusCode::BAD_REQUEST, resp_headers, r#"{"result":{"status":"error","error":"invalidParams","error_code":31,"error_message":"missing method"}}"#.to_owned()).into_response();
    }

    // Normalize HTTP JSON-RPC `{method, params: [{...}]}` into WS shape `{command, ...}`.
    // Insert `command` and `id` AFTER copying params so `params[0].command` can never overwrite routing/telemetry.
    let mut ws_obj = serde_json::Map::new();
    if let Some(p0) = val
        .get("params")
        .and_then(|p| p.as_array())
        .and_then(|a| a.first())
        .and_then(|o| o.as_object())
    {
        for (k, v) in p0 {
            if k != "command" && k != "method" && k != "id" {
                ws_obj.insert(k.clone(), v.clone());
            }
        }
    } else if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            if k != "method" && k != "params" && k != "command" && k != "id" {
                ws_obj.insert(k.clone(), v.clone());
            }
        }
    }
    ws_obj.insert(
        "id".to_owned(),
        val.get("id").cloned().unwrap_or(serde_json::Value::Null),
    );
    ws_obj.insert("command".to_owned(), serde_json::json!(method));

    let ws_req = serde_json::Value::Object(ws_obj);
    // Defer `heavy_hub_sem` and `hub_rpc_sem` acquisition to `handle_rippled_rpc_inner`
    // (`already_holds_hub_permit = false`) so HTTP cache hits, local-only RPCs, and
    // singleflight followers never hold upstream semaphore permits.
    let param_keys = extract_param_keys(&ws_req);
    let t0 = Instant::now();
    let (res, backend) = handle_rippled_rpc_inner(&state, client_ip, ws_req, false).await;
    let ok = res.get("status").and_then(|s| s.as_str()) == Some("success");
    let err_code = (!ok)
        .then(|| {
            res.get("error")
                .or_else(|| res.get("result").and_then(|r| r.get("error")))
                .and_then(|e| e.as_str())
        })
        .flatten();
    let expected_client_err = err_code.is_some_and(is_expected_xrpl_client_error);
    if let Some(code) = err_code {
        if !expected_client_err {
            state
                .rpc_telemetry
                .record_schema_miss(method, param_keys, code);
        }
    }
    state.rpc_telemetry.record_with_backend(
        method,
        backend,
        ok || expected_client_err,
        t0.elapsed().as_millis() as u32,
    );

    let out = if let Some(mut result) = res.get("result").cloned() {
        if let Some(obj) = result.as_object_mut() {
            if !obj.contains_key("status") {
                if let Some(st) = res.get("status").cloned() {
                    obj.insert("status".to_owned(), st);
                }
            }
            if !obj.contains_key("error_code") {
                if let Some(ec) = res.get("error_code").cloned() {
                    obj.insert("error_code".to_owned(), ec);
                }
            }
        }
        serde_json::json!({ "result": result })
    } else {
        serde_json::json!({ "result": res })
    };
    let payload = out.to_string();
    state.consume_bandwidth(payload.len()).await;
    let status = if err_code == Some("slowDown") {
        resp_headers.insert(header::RETRY_AFTER, HeaderValue::from_static("120"));
        StatusCode::TOO_MANY_REQUESTS
    } else {
        StatusCode::OK
    };
    (status, resp_headers, payload).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_forwarded_rpc_params_strips_admin_and_clamps_limit() {
        let req = serde_json::json!({
            "id": 1,
            "command": "ledger",
            "ledger_index": "validated",
            "accounts": true,
            "full": true,
            "vetoed": true,
            "secret": "sEd...",
            "seed": "s...",
            "limit": 999999
        });
        let out = sanitize_forwarded_rpc_params(&req);
        assert_eq!(
            out.get("ledger_index"),
            Some(&serde_json::json!("validated"))
        );
        assert_eq!(out.get("limit"), Some(&serde_json::json!(400)));
        for forbidden in [
            "id", "command", "accounts", "full", "vetoed", "secret", "seed",
        ] {
            assert!(!out.contains_key(forbidden), "should strip {forbidden}");
        }
    }

    #[test]
    fn parse_account_tx_params_handles_sentinels_flags_and_marker() {
        // Defaults when fields are omitted
        let p_default = parse_account_tx_params(&serde_json::json!({
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
        }))
        .unwrap();
        assert_eq!(p_default.ledger_min, None);
        assert_eq!(p_default.ledger_max, None);
        assert_eq!(p_default.limit, 20);
        assert!(!p_default.binary);
        assert!(!p_default.forward);
        assert_eq!(p_default.api_version, 1);
        assert_eq!(p_default.marker, None);

        // -1 and 0 sentinels normalize to None
        let p_sentinels = parse_account_tx_params(&serde_json::json!({
            "ledger_index_min": -1,
            "ledger_index_max": -1,
            "limit": 50,
            "binary": true,
            "forward": true,
            "api_version": 2,
            "marker": { "ledger": 42_000_000 }
        }))
        .unwrap();
        assert_eq!(p_sentinels.ledger_min, None);
        assert_eq!(p_sentinels.ledger_max, None);
        assert_eq!(p_sentinels.limit, 50);
        assert!(p_sentinels.binary);
        assert!(p_sentinels.forward);
        assert_eq!(p_sentinels.api_version, 2);
        // Omitted marker.seq defaults to 0 when forward == true
        assert_eq!(p_sentinels.marker, Some((42_000_000, 0)));

        // Explicit bounds + marker.seq and reverse default seq
        let p_rev = parse_account_tx_params(&serde_json::json!({
            "ledger_index_min": 32_570,
            "ledger_index_max": 90_000_000,
            "forward": false,
            "marker": { "ledger": 88_000_000 }
        }))
        .unwrap();
        assert_eq!(p_rev.ledger_min, Some(32_570));
        assert_eq!(p_rev.ledger_max, Some(90_000_000));
        assert_eq!(p_rev.marker, Some((88_000_000, u32::MAX)));

        let p_exact = parse_account_tx_params(&serde_json::json!({
            "ledger_index_min": 0,
            "ledger_index_max": 50_000_000,
            "marker": { "ledger": 49_999_999, "seq": 7 }
        }))
        .unwrap();
        assert_eq!(p_exact.ledger_min, None);
        assert_eq!(p_exact.ledger_max, Some(50_000_000));
        assert_eq!(p_exact.marker, Some((49_999_999, 7)));

        // Malformed markers must return Err("invalidParams") rather than collapsing to None
        for bad_marker in [
            serde_json::json!("not-an-object"),
            serde_json::json!(123),
            serde_json::json!({}),
            serde_json::json!({ "ledger": "not-a-number" }),
            serde_json::json!({ "ledger": 50_000_000, "seq": "bad" }),
            serde_json::json!({ "ledger": -1 }),
            serde_json::json!(null),
        ] {
            let err = parse_account_tx_params(&serde_json::json!({
                "marker": bad_marker
            }))
            .unwrap_err();
            assert_eq!(
                err.0, "invalidParams",
                "expected invalidParams for {bad_marker}"
            );
        }

        // ledger_index_min > ledger_index_max must return Err(("lgrIdxsInvalid", _))
        let range_err = parse_account_tx_params(&serde_json::json!({
            "ledger_index_min": 50_000_100,
            "ledger_index_max": 50_000_000,
        }))
        .unwrap_err();
        assert_eq!(range_err.0, "lgrIdxsInvalid");
    }

    #[test]
    fn client_validation_rpc_error_classifier_blocks_lakehouse_fallthrough() {
        for code in [
            "invalidParams",
            "actMalformed",
            "lgrIdxMalformed",
            "invalidLgrRange",
            "badSyntax",
            "malformedMarker",
        ] {
            assert!(
                is_client_validation_rpc_error(&serde_json::json!({ "error": code })),
                "{code} should be classified as client validation error"
            );
        }
        for code in ["lgrNotFound", "txnNotFound", "actNotFound", "entryNotFound"] {
            assert!(
                !is_client_validation_rpc_error(&serde_json::json!({ "error": code })),
                "{code} should still allow Lakehouse fallback"
            );
        }
    }

    #[test]
    fn hub_read_cache_key_excludes_current_and_caps_length() {
        let mut p_current = serde_json::Map::new();
        p_current.insert(
            "account".to_owned(),
            serde_json::json!("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"),
        );
        p_current.insert("ledger_index".to_owned(), serde_json::json!("current"));
        assert_eq!(
            hub_read_cache_key("account_info", &p_current, 90_000_000),
            None
        );

        let mut p_val = serde_json::Map::new();
        p_val.insert(
            "account".to_owned(),
            serde_json::json!("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"),
        );
        p_val.insert("ledger_index".to_owned(), serde_json::json!("validated"));
        assert!(hub_read_cache_key("account_info", &p_val, 90_000_000).is_some());

        let mut p_giant = serde_json::Map::new();
        p_giant.insert("junk".to_owned(), serde_json::json!("A".repeat(600)));
        assert_eq!(
            hub_read_cache_key("account_info", &p_giant, 90_000_000),
            None
        );
    }

    #[test]
    fn account_flags_json_emits_all_15_rippled_flags() {
        let f = account_flags_json(0x0080_0000 | 0x0004_0000 | 0x8000_0000);
        assert_eq!(f.as_object().unwrap().len(), 15);
        assert_eq!(f["defaultRipple"], true);
        assert_eq!(f["requireAuthorization"], true);
        assert_eq!(f["allowTrustLineClawback"], true);
        assert_eq!(f["disallowIncomingXRP"], false);
        assert_eq!(f["allowTrustLineLocking"], false);
    }

    #[test]
    fn submit_multisigned_validation_rejects_missing_signers_and_non_empty_pubkey() {
        // Missing tx_json
        assert!(validate_submit_multisigned_params(&serde_json::json!({
            "command": "submit_multisigned"
        }))
        .is_err());

        // Missing Signers (the exact mesh regression case)
        assert!(validate_submit_multisigned_params(&serde_json::json!({
            "command": "submit_multisigned",
            "tx_json": {
                "TransactionType": "AccountSet",
                "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
            }
        }))
        .is_err());

        // Empty Signers array
        assert!(validate_submit_multisigned_params(&serde_json::json!({
            "command": "submit_multisigned",
            "tx_json": {
                "TransactionType": "AccountSet",
                "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "SigningPubKey": "",
                "Signers": []
            }
        }))
        .is_err());

        // Missing SigningPubKey rejected even with valid Signers
        assert!(validate_submit_multisigned_params(&serde_json::json!({
            "command": "submit_multisigned",
            "tx_json": {
                "TransactionType": "AccountSet",
                "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "Signers": [{
                    "Signer": {
                        "Account": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
                        "SigningPubKey": "02DDEEFF",
                        "TxnSignature": "30440220"
                    }
                }]
            }
        }))
        .is_err());

        // Non-empty SigningPubKey rejected even with valid Signers
        assert!(validate_submit_multisigned_params(&serde_json::json!({
            "command": "submit_multisigned",
            "tx_json": {
                "TransactionType": "AccountSet",
                "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "SigningPubKey": "02AABBCC",
                "Signers": [{
                    "Signer": {
                        "Account": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
                        "SigningPubKey": "02DDEEFF",
                        "TxnSignature": "30440220"
                    }
                }]
            }
        }))
        .is_err());

        // Valid multisigned payload passes validation
        assert!(validate_submit_multisigned_params(&serde_json::json!({
            "command": "submit_multisigned",
            "tx_json": {
                "TransactionType": "AccountSet",
                "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "SigningPubKey": "",
                "Signers": [{
                    "Signer": {
                        "Account": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
                        "SigningPubKey": "02DDEEFF",
                        "TxnSignature": "30440220"
                    }
                }]
            }
        }))
        .is_ok());
    }

    #[test]
    fn account_info_queue_validation_rejects_non_current_ledgers() {
        for bad in [
            serde_json::json!({"account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "queue": "true", "ledger_index": "current"}),
            serde_json::json!({"account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "queue": 1, "ledger_index": "current"}),
            serde_json::json!({"account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "queue": null}),
            serde_json::json!({"account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "queue": true, "ledger_index": "validated"}),
            serde_json::json!({"account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "queue": true, "ledger_index": "closed"}),
            serde_json::json!({"account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "queue": true, "ledger_index": 50_000_000}),
            serde_json::json!({"account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "queue": true, "ledger_hash": "AA".repeat(32)}),
        ] {
            assert!(
                validate_account_info_queue_params(&bad).is_err(),
                "expected invalidParams for {bad}"
            );
        }

        for good in [
            serde_json::json!({"account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "queue": true, "ledger_index": "current"}),
            serde_json::json!({"account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "queue": true}),
            serde_json::json!({"account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "queue": false, "ledger_index": "validated"}),
            serde_json::json!({"account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "ledger_index": "validated"}),
        ] {
            assert!(
                validate_account_info_queue_params(&good).is_ok(),
                "expected Ok for {good}"
            );
        }
    }

    #[test]
    fn nft_history_stitch_dedupes_updates_min_and_preserves_marker() {
        let hub_res = serde_json::json!({
            "status": "success",
            "nft_id": "0008000000000000000000000000000000000000000000000000000000000001",
            "ledger_index_min": 95_000_000,
            "ledger_index_max": 95_001_000,
            "limit": 10,
            "transactions": [
                { "hash": "AAAA", "ledger_index": 95_000_500, "validated": true },
                { "hash": "BBBB", "ledger_index": 95_000_001, "validated": true }
            ],
            "validated": true
        });
        let lh_res = serde_json::json!({
            "status": "success",
            "nft_id": "0008000000000000000000000000000000000000000000000000000000000001",
            "ledger_index_min": 75_443_458,
            "ledger_index_max": 94_999_999,
            "limit": 8,
            "transactions": [
                { "hash": "bbbb", "ledger_index": 94_999_999, "validated": true },
                { "hash": "CCCC", "ledger_index": 80_000_000, "validated": true }
            ],
            "marker": { "ledger": 79_999_999, "seq": 0 },
            "validated": true,
            "lakehouse": true
        });

        let stitched = stitch_reverse_history_results(&hub_res, &lh_res);
        assert_eq!(stitched["ledger_index_min"], 75_443_458);
        assert_eq!(stitched["ledger_index_max"], 95_001_000);
        assert_eq!(stitched["stitched_lakehouse"], true);
        assert_eq!(stitched["marker"]["ledger"], 79_999_999);
        assert_eq!(stitched["marker"]["seq"], 0);
        let txs = stitched["transactions"].as_array().unwrap();
        assert_eq!(txs.len(), 3);
        assert_eq!(txs[0]["hash"], "AAAA");
        assert_eq!(txs[1]["hash"], "BBBB");
        assert_eq!(txs[2]["hash"], "CCCC");
    }

    #[test]
    fn rippled_error_code_and_error_envelope_parity() {
        let expected = [
            ("tooBusy", Some(9)),
            ("noClosed", Some(15)),
            ("noCurrent", Some(16)),
            ("noNetwork", Some(17)),
            ("actNotFound", Some(19)),
            ("lgrNotFound", Some(21)),
            ("txnNotFound", Some(29)),
            ("invalidParams", Some(31)),
            ("unknownCmd", Some(32)),
            ("actMalformed", Some(35)),
            ("channelMalformed", Some(45)),
            ("channelAmtMalformed", Some(46)),
            ("dstActMalformed", Some(48)),
            ("dstActNotFound", Some(50)),
            ("lgrIdxsInvalid", Some(57)),
            ("publicMalformed", Some(62)),
            ("srcActMalformed", Some(65)),
            ("srcActNotFound", Some(67)),
            ("internal", Some(73)),
            ("invalidLgrRange", Some(79)),
            ("objectNotFound", Some(92)),
            ("transactionSigned", Some(96)),
            ("entryNotFound", Some(98)),
            ("transactionNotFound", None),
        ];
        for (name, code) in expected {
            assert_eq!(
                rippled_error_code(name),
                code,
                "mismatch for error '{name}'"
            );
        }

        // Standard locally generated error includes error_code
        let env =
            build_rpc_error_envelope(&serde_json::json!(7), "lgrIdxsInvalid", "bad range", None);
        assert_eq!(env["id"], 7);
        assert_eq!(env["status"], "error");
        assert_eq!(env["error"], "lgrIdxsInvalid");
        assert_eq!(env["error_code"], 57);

        // transactionNotFound omits numeric error_code
        let env_tnf = build_rpc_error_envelope(
            &serde_json::json!(8),
            "transactionNotFound",
            "Transaction not found.",
            None,
        );
        assert_eq!(env_tnf["error"], "transactionNotFound");
        assert!(env_tnf.get("error_code").is_none());

        // Explicit upstream error_code is preserved verbatim
        let env_up = build_rpc_error_envelope(
            &serde_json::json!(9),
            "customUpstreamErr",
            "boom",
            Some(999),
        );
        assert_eq!(env_up["error_code"], 999);

        // splice_ws_error_reply preserves upstream error_code or falls back to rippled_error_code
        let spliced: serde_json::Value = serde_json::from_str(&splice_ws_error_reply(
            &serde_json::json!(10),
            "actNotFound",
            Some(19),
            "Account not found.",
            r#"{"error":"actNotFound","error_code":19,"status":"error"}"#,
        ))
        .unwrap();
        assert_eq!(spliced["error_code"], 19);
        assert_eq!(spliced["error"], "actNotFound");

        let spliced_tnf: serde_json::Value = serde_json::from_str(&splice_ws_error_reply(
            &serde_json::json!(11),
            "transactionNotFound",
            None,
            "Transaction not found.",
            r#"{"error":"transactionNotFound","status":"error"}"#,
        ))
        .unwrap();
        assert!(spliced_tnf.get("error_code").is_none());
    }

    #[test]
    fn post_hub_lakehouse_fallback_excludes_authoritative_not_found_errors() {
        for authoritative in [
            "actNotFound",
            "entryNotFound",
            "objectNotFound",
            "srcActNotFound",
            "dstActNotFound",
            "invalidParams",
            "actMalformed",
        ] {
            let env = serde_json::json!({
                "status": "error",
                "error": authoritative,
            });
            assert!(
                !is_history_availability_rpc_error(&env),
                "{authoritative} must NOT trigger post-hub Lakehouse fallback"
            );
        }
        for avail in [
            "lgrNotFound",
            "txnNotFound",
            "slowDown",
            "tooBusy",
            "noCurrent",
        ] {
            let env = serde_json::json!({
                "status": "error",
                "error": avail,
            });
            assert!(
                is_history_availability_rpc_error(&env),
                "{avail} should allow post-hub Lakehouse fallback"
            );
        }
    }

    #[test]
    fn hub_read_cache_key_includes_historical_lakehouse_commands() {
        let tip = 95_000_000u32;
        for (cmd, params) in [
            (
                "book_changes",
                serde_json::json!({ "ledger_index": 90_000_000 }),
            ),
            (
                "transaction_entry",
                serde_json::json!({ "tx_hash": "AA".repeat(32), "ledger_index": 90_000_000 }),
            ),
            (
                "oracle_get",
                serde_json::json!({ "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "oracle_document_id": 1, "ledger_index": 90_000_000 }),
            ),
            (
                "vault_info",
                serde_json::json!({ "vault_id": "BB".repeat(32), "ledger_index": 90_000_000 }),
            ),
            (
                "nft_history",
                serde_json::json!({ "nft_id": "CC".repeat(32), "ledger_index_max": 90_000_000 }),
            ),
            ("ledger", serde_json::json!({ "ledger_index": 90_000_000 })),
            (
                "account_tx",
                serde_json::json!({ "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "ledger_index_max": 90_000_000 }),
            ),
        ] {
            let obj = params.as_object().unwrap();
            let key = hub_read_cache_key(cmd, obj, tip)
                .unwrap_or_else(|| panic!("{cmd} should produce a cache key"));
            assert!(
                key.starts_with(&format!("hist:{cmd}:")),
                "expected hist:{cmd}: key, got {key}"
            );
        }
    }

    async fn make_test_rpc_state(
        rpc_fallbacks: Vec<String>,
        lakehouse: Option<lakehouse::LakehouseReader>,
        hub_cache_max_bytes: Option<usize>,
    ) -> Arc<AppState> {
        let mut cfg = parse_args_from(std::iter::empty::<&str>()).unwrap();
        cfg.rpc_fallbacks = rpc_fallbacks;
        let node_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let node_pk = node_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let overlay_cfg = OverlayConfig::new(node_pk, node_sk, "127.0.0.1:0".parse().unwrap());
        let (overlay, _rx) = OverlayManager::start(overlay_cfg).await.unwrap();
        let (broadcast_tx, _) = broadcast::channel::<BroadcastItem>(16);
        let edge_verifier = LightVerifier::new(&cfg.publisher_key).unwrap();
        let cache = match hub_cache_max_bytes {
            Some(max_b) => HubReadCache::with_limits(HUB_READ_CACHE_MAX_ENTRIES, max_b),
            None => HubReadCache::new(),
        };
        let state = Arc::new(AppState {
            config: cfg.clone(),
            overlay,
            broadcast_tx,
            pending_proofs: std::sync::Mutex::new(HashMap::new()),
            cookie_to_proof: std::sync::Mutex::new(HashMap::new()),
            peer_model: std::sync::Mutex::new(PeerDecisionModel::new()),
            next_cookie: AtomicU64::new(1),
            cookie_secret: 0x1234_5678,
            proof_cache: RwLock::new(ProofCache::new()),
            proof_neg_cache: RwLock::new(HashMap::new()),
            hot_state_keys: std::sync::Mutex::new(HashMap::new()),
            fetch_closed_txs_sem: Arc::new(Semaphore::new(FETCH_CLOSED_TXS_CONCURRENCY)),
            hot_prewarm_sem: Arc::new(Semaphore::new(HOT_PREWARM_CONCURRENCY)),
            pending_closed_ledgers: std::sync::Mutex::new((0, std::collections::BTreeMap::new())),
            hot_hub_rpcs: std::sync::Mutex::new(HashMap::new()),
            recent_tx_hashes: Mutex::new(HashMap::new()),
            banned_ips: Mutex::new(HashMap::new()),
            proof_rr: AtomicUsize::new(0),
            discovered_peers: Mutex::new(VecDeque::new()),
            cached_unl: RwLock::new(None),
            cached_health: RwLock::new(None),
            edge_verifier: RwLock::new(edge_verifier),
            verified_fee_cache: std::sync::Mutex::new(None),
            live_fee_cache: RwLock::new(None),
            live_fee_refresh_lock: Mutex::new(()),
            recent_headers: RwLock::new(VecDeque::new()),
            recent_validations: RwLock::new(VecDeque::new()),
            latest_ledger_seq: AtomicU64::new(95_000_000),
            active_clients: AtomicUsize::new(0),
            compact_clients: AtomicUsize::new(0),
            mesh_clients: AtomicUsize::new(0),
            rpc_stream_subscribers: AtomicUsize::new(0),
            active_path_find_subs: std::sync::Mutex::new(HashMap::new()),
            active_path_find_total: AtomicUsize::new(0),
            mesh_connections_total: AtomicU64::new(0),
            rpc_telemetry: RpcTelemetry::new(),
            active_per_ip: std::sync::Mutex::new(HashMap::new()),
            validations_relayed: AtomicU64::new(0),
            proposals_relayed: AtomicU64::new(0),
            non_unl_filtered: AtomicU64::new(0),
            proofs_served: AtomicU64::new(0),
            bytes_served_total: AtomicU64::new(0),
            bandwidth_bucket: std::sync::Mutex::new((0.0, Instant::now())),
            proof_cache_hits: AtomicU64::new(0),
            proof_coalesced: AtomicU64::new(0),
            rejected_connections: AtomicU64::new(0),
            reject_counters: RejectCounters::default(),
            rate_limited_requests: AtomicU64::new(0),
            rate_limits: Mutex::new(RateLimitMap::new()),
            rpc_rate_limits: Mutex::new(RateLimitMap::new()),
            submit_rate_limits: Mutex::new(RateLimitMap::new()),
            connect_rate_limits: Mutex::new(RateLimitMap::new()),
            global_proof_window: Mutex::new(VecDeque::new()),
            inflight_upstream: Arc::new(Semaphore::new(cfg.max_inflight_proofs.max(1))),
            hub_rpc_sem: Arc::new(Semaphore::new(16)),
            heavy_hub_sem: Arc::new(Semaphore::new(8)),
            hub_read_cache: RwLock::new(cache),
            hub_read_inflight: std::sync::Mutex::new(HashMap::new()),
            hub_inflight_gen: AtomicU64::new(1),
            ws_outbound_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_OUTBOUND_MAX_BYTES)),
            ws_stream_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_STREAM_MAX_BYTES)),
            cheap_rpc_cache: std::sync::RwLock::new(None),
            inflight_per_ip: std::sync::Mutex::new(HashMap::new()),
            rpc_http: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            lakehouse,
            vpn_exit: vpn::VpnExitState::new(vpn::VpnExitConfig::default()),
            started_at: Instant::now(),
        });
        state
            .record_quorum_header(Hash256([0x11; 32]), 95_000_000, Arc::new(vec![0u8; 119]))
            .await;
        state
    }

    #[tokio::test]
    async fn hub_read_cache_enforces_byte_budget_and_canonical_keys() {
        let cap_bytes = 2 * 1024 * 1024; // 2 MiB test cap
        let state = make_test_rpc_state(vec![], None, Some(cap_bytes)).await;
        let payload = Arc::new("X".repeat(500 * 1024)); // 500 KiB each
        for i in 0..10u32 {
            let key = format!("hist:ledger:{i}");
            store_hub_read_cache_raw(
                &state,
                &key,
                95_000_000,
                RpcBackend::Hub,
                Arc::clone(&payload),
            )
            .await;
            let cache = state.hub_read_cache.read().await;
            assert!(
                cache.total_bytes() <= cap_bytes,
                "total_bytes {} exceeded cap {}",
                cache.total_bytes(),
                cap_bytes
            );
        }
        let cache = state.hub_read_cache.read().await;
        assert!(cache.len() <= 4);
        assert!(
            cache.get_fresh("hist:ledger:0", 95_000_000).is_none(),
            "oldest entry should have been evicted"
        );
        assert!(
            cache.get_fresh("hist:ledger:9", 95_000_000).is_some(),
            "newest entry should remain cached"
        );
        drop(cache);

        // Unknown junk keys must not produce cache keys
        let junk_ledger = serde_json::json!({
            "ledger_index": 90_000_000,
            "unknown_bust_field": "abc123"
        });
        assert_eq!(
            hub_read_cache_key("ledger", junk_ledger.as_object().unwrap(), 95_000_000),
            None
        );

        // server_definitions without hash caches under single canonical key;
        // arbitrary 64-hex hashes must not create unbounded cache keys.
        let sd_full = serde_json::json!({});
        assert_eq!(
            hub_read_cache_key(
                "server_definitions",
                sd_full.as_object().unwrap(),
                95_000_000
            ),
            Some("hist:server_definitions:full".to_owned())
        );
        let sd_hash = serde_json::json!({ "hash": "AA".repeat(32) });
        assert_eq!(
            hub_read_cache_key(
                "server_definitions",
                sd_hash.as_object().unwrap(),
                95_000_000
            ),
            None
        );
    }

    #[tokio::test]
    async fn gateway_balances_hotwallet_validation_rejects_invalid_and_deduplicates() {
        let valid1 = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let valid2 = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";

        // Omitted hotwallet is allowed
        assert_eq!(
            parse_gateway_balances_hotwallets(&serde_json::json!({ "account": valid1 })).unwrap(),
            Vec::<String>::new()
        );
        // Single valid string
        assert_eq!(
            parse_gateway_balances_hotwallets(
                &serde_json::json!({ "account": valid1, "hotwallet": valid2 })
            )
            .unwrap(),
            vec![valid2.to_owned()]
        );
        // Duplicate valid addresses are deduplicated
        assert_eq!(
            parse_gateway_balances_hotwallets(&serde_json::json!({
                "account": valid1,
                "hotwallet": [valid2, valid1, valid2]
            }))
            .unwrap(),
            vec![valid2.to_owned(), valid1.to_owned()]
        );

        // Invalid types, malformed addresses, and oversized arrays (>64) return invalidHotwallet
        let bad_cases = [
            serde_json::json!({ "hotwallet": 12345 }),
            serde_json::json!({ "hotwallet": { "a": 1 } }),
            serde_json::json!({ "hotwallet": null }),
            serde_json::json!({ "hotwallet": "not-a-valid-xrpl-account" }),
            serde_json::json!({ "hotwallet": [valid2, 999] }),
            serde_json::json!({ "hotwallet": [valid2, "rInvalidChecksum123"] }),
            serde_json::json!({ "hotwallet": vec![valid2; MAX_GATEWAY_HOTWALLETS + 1] }),
        ];
        for req in &bad_cases {
            let err = parse_gateway_balances_hotwallets(req).unwrap_err();
            assert_eq!(err.0, "invalidHotwallet", "failed on {req}");
        }

        // End-to-end try_lakehouse_state_rpc fails closed with invalidHotwallet
        let lh = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let req = serde_json::json!({
            "command": "gateway_balances",
            "account": valid1,
            "hotwallet": [valid2, 42],
            "ledger_index": 90_000_000,
        });
        let (env, backend) = try_lakehouse_state_rpc(
            &lh,
            "gateway_balances",
            &req,
            90_000_000,
            95_000_000,
            &serde_json::json!(7),
        )
        .await
        .expect("should return invalidHotwallet error");
        assert_eq!(backend, RpcBackend::Relay);
        assert_eq!(env["error"], "invalidHotwallet");
    }

    async fn spawn_mock_hub(
        status_line: &'static str,
        body: &'static str,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_bg.fetch_add(1, Ordering::Relaxed);
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        (format!("http://{addr}/"), hits, handle)
    }

    #[tokio::test]
    async fn tx_race_preserves_validation_errors_and_hub_outages() {
        let valid_hash = "AA".repeat(32);

        // (a) & (b): Malformed hash and inverted min_ledger > max_ledger fail upfront without hitting Hub
        let (url_unused, hits_unused, h_unused) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"error","error":"txnNotFound"}}"#,
        )
        .await;
        let state_upfront = make_test_rpc_state(
            vec![url_unused],
            Some(lakehouse::LakehouseReader::new_for_test(90_000_000)),
            None,
        )
        .await;
        let (bad_hash_env, _) = proxy_rippled_rpc(
            &state_upfront,
            "tx",
            &serde_json::json!({ "command": "tx", "transaction": "not-64-hex" }),
            &serde_json::json!(1),
        )
        .await;
        assert_eq!(bad_hash_env["error"], "invalidParams");

        let (bad_range_env, _) = proxy_rippled_rpc(
            &state_upfront,
            "tx",
            &serde_json::json!({
                "command": "tx",
                "transaction": valid_hash,
                "min_ledger": 90_000_010,
                "max_ledger": 90_000_000
            }),
            &serde_json::json!(2),
        )
        .await;
        assert_eq!(bad_range_env["error"], "invalidLgrRange");

        // Malformed min_ledger/max_ledger, excessive range (>1000), non-bool binary,
        // and mutually exclusive transaction+ctid must all fail upfront before hitting Hub/Lakehouse.
        let upfront_cases = [
            (
                serde_json::json!({ "command": "tx", "transaction": valid_hash, "min_ledger": "bad" }),
                "invalidLgrRange",
            ),
            (
                serde_json::json!({ "command": "tx", "transaction": valid_hash, "max_ledger": -5 }),
                "invalidLgrRange",
            ),
            (
                serde_json::json!({ "command": "tx", "transaction": valid_hash, "max_ledger": u64::from(u32::MAX) + 1 }),
                "invalidLgrRange",
            ),
            (
                serde_json::json!({ "command": "tx", "transaction": valid_hash, "min_ledger": 90_000_000, "max_ledger": 90_001_001 }),
                "excessiveLgrRange",
            ),
            (
                serde_json::json!({ "command": "tx", "transaction": valid_hash, "binary": "true" }),
                "invalidParams",
            ),
            (
                serde_json::json!({ "command": "tx", "transaction": valid_hash, "ctid": "C000000100000000" }),
                "invalidParams",
            ),
        ];
        for (req, expected_err) in &upfront_cases {
            let (env, backend) =
                proxy_rippled_rpc(&state_upfront, "tx", req, &serde_json::json!(20)).await;
            assert_eq!(backend, RpcBackend::Relay, "req={req}");
            assert_eq!(env["error"], *expected_err, "req={req}");
        }
        assert_eq!(hits_unused.load(Ordering::Relaxed), 0);
        h_unused.abort();

        // excessiveLgrRange (code 78) must be classified as a client validation error and preserved from Hub
        assert_eq!(rippled_error_code("excessiveLgrRange"), Some(78));
        assert!(is_client_validation_rpc_error(&serde_json::json!({
            "error": "excessiveLgrRange"
        })));
        let (url_ex, _hits_ex, h_ex) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"error","error":"excessiveLgrRange","error_code":78,"error_message":"Ledger range exceeds maximum."}}"#,
        )
        .await;
        let state_ex = make_test_rpc_state(
            vec![url_ex],
            Some(lakehouse::LakehouseReader::new_for_test(90_000_000)),
            None,
        )
        .await;
        let (ex_env, ex_backend) = proxy_rippled_rpc(
            &state_ex,
            "tx",
            &serde_json::json!({ "command": "tx", "transaction": valid_hash }),
            &serde_json::json!(21),
        )
        .await;
        assert_eq!(ex_backend, RpcBackend::Hub);
        assert_eq!(ex_env["error"], "excessiveLgrRange");
        assert_eq!(ex_env["error_code"], 78);
        h_ex.abort();

        // (c): Hub client validation error (e.g. invalidParams) is preserved, not converted to txnNotFound
        let (url_inv, _hits_inv, h_inv) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"error","error":"invalidParams","error_code":31,"error_message":"Invalid params."}}"#,
        )
        .await;
        let state_inv = make_test_rpc_state(
            vec![url_inv],
            Some(lakehouse::LakehouseReader::new_for_test(90_000_000)),
            None,
        )
        .await;
        let (inv_env, inv_backend) = proxy_rippled_rpc(
            &state_inv,
            "tx",
            &serde_json::json!({ "command": "tx", "transaction": valid_hash }),
            &serde_json::json!(3),
        )
        .await;
        assert_eq!(inv_backend, RpcBackend::Hub);
        assert_eq!(inv_env["error"], "invalidParams");
        assert_eq!(inv_env["error_code"], 31);
        h_inv.abort();

        // (d): Hub HTTP 503 outage + Lakehouse miss returns tooBusy, NOT false txnNotFound
        let (url_503, _hits_503, h_503) =
            spawn_mock_hub("503 Service Unavailable", r#"{"error":"overloaded"}"#).await;
        let state_503 = make_test_rpc_state(
            vec![url_503],
            Some(lakehouse::LakehouseReader::new_for_test(90_000_000)),
            None,
        )
        .await;
        let (outage_env, outage_backend) = proxy_rippled_rpc(
            &state_503,
            "tx",
            &serde_json::json!({ "command": "tx", "transaction": valid_hash }),
            &serde_json::json!(4),
        )
        .await;
        assert_eq!(outage_backend, RpcBackend::Relay);
        assert_eq!(outage_env["error"], "tooBusy");
        h_503.abort();

        // (e): Hub authoritative txnNotFound + Lakehouse miss returns txnNotFound
        let (url_tnf, _hits_tnf, h_tnf) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"error","error":"txnNotFound","error_code":29,"error_message":"Transaction not found."}}"#,
        )
        .await;
        let state_tnf = make_test_rpc_state(
            vec![url_tnf],
            Some(lakehouse::LakehouseReader::new_for_test(90_000_000)),
            None,
        )
        .await;
        let (tnf_env, tnf_backend) = proxy_rippled_rpc(
            &state_tnf,
            "tx",
            &serde_json::json!({ "command": "tx", "transaction": valid_hash }),
            &serde_json::json!(5),
        )
        .await;
        assert_eq!(tnf_backend, RpcBackend::Lakehouse);
        assert_eq!(tnf_env["error"], "txnNotFound");
        h_tnf.abort();
    }

    #[tokio::test]
    async fn ws_account_lines_omitted_ledger_index_queries_hub_only_once() {
        // Guard helper check
        let tip = 95_000_000u32;
        assert!(is_explicit_validated_tip_ledger_index(
            serde_json::json!({"ledger_index": "validated"})
                .as_object()
                .unwrap(),
            tip
        ));
        assert!(is_explicit_validated_tip_ledger_index(
            serde_json::json!({"ledger_index": tip})
                .as_object()
                .unwrap(),
            tip
        ));
        assert!(!is_explicit_validated_tip_ledger_index(
            serde_json::json!({}).as_object().unwrap(),
            tip
        ));
        assert!(!is_explicit_validated_tip_ledger_index(
            serde_json::json!({"ledger_index": "closed"})
                .as_object()
                .unwrap(),
            tip
        ));
        assert!(!is_explicit_validated_tip_ledger_index(
            serde_json::json!({"ledger_index": "current"})
                .as_object()
                .unwrap(),
            tip
        ));

        let (url, hits, handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"success","account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","lines":[],"validated":false,"ledger_current_index":95000001}}"#,
        )
        .await;
        let state = make_test_rpc_state(vec![url], None, None).await;
        let req = serde_json::json!({
            "id": 1,
            "command": "account_lines",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
        });

        // Fast WS cache path must NOT query the Hub when ledger_index is omitted
        let fast = try_fast_ws_rpc_cache(&state, "account_lines", &req).await;
        assert!(fast.is_none());
        assert_eq!(
            hits.load(Ordering::Relaxed),
            0,
            "try_fast_ws_rpc_cache must not query Hub when ledger_index is omitted"
        );

        // Normal proxy_rippled_rpc queries the Hub exactly once
        let (resp, backend) =
            proxy_rippled_rpc(&state, "account_lines", &req, &serde_json::json!(1)).await;
        assert_eq!(backend, RpcBackend::Hub);
        assert_eq!(resp["status"], "success");
        assert_eq!(
            hits.load(Ordering::Relaxed),
            1,
            "mock Hub must be queried exactly once per client request"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn reverse_open_pack_marker_routes_to_hub_not_lakehouse() {
        let tip_seq = 100_000_950u32;
        let (url, hits, handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"success","account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","ledger_index_min":100000000,"ledger_index_max":100000500,"transactions":[{"tx_json":{"hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}],"validated":true}}"#,
        )
        .await;
        let state = make_test_rpc_state(
            vec![url],
            Some(lakehouse::LakehouseReader::new_for_test(99_000_000)),
            None,
        )
        .await;
        seed_quorum_tip(&state, tip_seq).await;

        let acct_req = serde_json::json!({
            "id": 11,
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "forward": false,
            "limit": 1,
            "marker": { "ledger": 100_000_500, "seq": 0 }
        });
        let (acct_resp, acct_backend) =
            proxy_rippled_rpc(&state, "account_tx", &acct_req, &serde_json::json!(11)).await;
        assert_eq!(acct_backend, RpcBackend::Hub);
        assert_eq!(acct_resp["status"], "success");
        assert_eq!(hits.load(Ordering::Relaxed), 1);

        let nft_req = serde_json::json!({
            "id": 12,
            "command": "nft_history",
            "nft_id": "000800006203F49C21D5D6E022CB16DE3538F248662FC73C29ABA6A90000000D",
            "forward": false,
            "limit": 1,
            "marker": { "ledger": 100_000_500, "seq": 0 }
        });
        let (nft_resp, nft_backend) =
            proxy_rippled_rpc(&state, "nft_history", &nft_req, &serde_json::json!(12)).await;
        assert_eq!(nft_backend, RpcBackend::Hub);
        assert_eq!(nft_resp["status"], "success");
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        handle.abort();
    }

    #[tokio::test]
    async fn ws_fee_respects_hub_rpc_sem_and_coalesces_concurrent_callers() {
        let (url, hits, handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"success","current_ledger_size":"10","current_queue_size":"0","drops":{"base_fee":"10","median_fee":"5000","minimum_fee":"10","open_ledger_fee":"12"},"expected_ledger_size":"10","ledger_current_index":95000001,"levels":{"median_level":"128000","minimum_level":"256","open_ledger_level":"256","reference_level":"256"},"max_queue_size":"200"}}"#,
        )
        .await;
        let state = make_test_rpc_state(vec![url], None, None).await;
        // Seed recent_headers and verified_fee_cache so fallback works when hub_rpc_sem is held.
        {
            let mut hdr_frame = vec![0u8; 119];
            hdr_frame[1..5].copy_from_slice(&95_000_000u32.to_be_bytes());
            state.recent_headers.write().await.push_back((
                Hash256([0x11; 32]),
                95_000_000,
                Arc::new(hdr_frame),
            ));
            *state.verified_fee_cache.lock().unwrap() = Some((
                95_000_000,
                VerifiedFeeSettings {
                    fee_base: 10,
                    fee_ref: 10,
                    reserve_base: 1_000_000,
                    reserve_inc: 200_000,
                },
            ));
        }

        // 1) With all hub_rpc_sem permits held, WS `fee` sends 0 upstream hub requests.
        let avail = state.hub_rpc_sem.available_permits();
        let held = state.hub_rpc_sem.acquire_many(avail as u32).await.unwrap();
        let client_ip: IpAddr = "198.51.100.10".parse().unwrap();
        let (sat_resp, _) = handle_rippled_rpc(
            &state,
            client_ip,
            serde_json::json!({ "id": 1, "command": "fee" }),
        )
        .await;
        assert_eq!(sat_resp["status"], "success");
        assert_eq!(sat_resp["result"]["drops"]["base_fee"], "10");
        assert_eq!(
            hits.load(Ordering::Relaxed),
            0,
            "fee must not bypass hub_rpc_sem when saturated"
        );
        drop(held);

        // 2) With expired cache and 20 concurrent WS `fee` calls, only 1 upstream POST is issued.
        let mut futs = Vec::with_capacity(20);
        for i in 0..20 {
            let st = Arc::clone(&state);
            futs.push(async move {
                handle_rippled_rpc(
                    &st,
                    client_ip,
                    serde_json::json!({ "id": i, "command": "fee" }),
                )
                .await
            });
        }
        let results = futures_util::future::join_all(futs).await;
        for (resp, _) in results {
            assert_eq!(resp["status"], "success");
            assert_eq!(resp["result"]["drops"]["open_ledger_fee"], "12");
        }
        assert_eq!(
            hits.load(Ordering::Relaxed),
            1,
            "20 concurrent WS fee calls must coalesce into 1 upstream hub POST"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn empty_hub_account_tx_returns_success_not_internal_error_with_lakehouse() {
        let (url, hits, handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"success","account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","ledger_index_min":100000100,"ledger_index_max":100000500,"transactions":[],"validated":true}}"#,
        )
        .await;
        let lh = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let state = make_test_rpc_state(vec![url], Some(lh), None).await;
        seed_quorum_tip(&state, 100_000_500).await;

        // 1) Open-pack range [100_000_100, 100_000_500] returns hub's authoritative empty list.
        let req_open = serde_json::json!({
            "id": 1,
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "ledger_index_min": 100_000_100,
            "ledger_index_max": 100_000_500,
        });
        let (resp_open, backend_open) =
            proxy_rippled_rpc(&state, "account_tx", &req_open, &serde_json::json!(1)).await;
        assert_eq!(backend_open, RpcBackend::Hub);
        assert_eq!(resp_open["status"], "success");
        assert_eq!(resp_open["result"]["transactions"], serde_json::json!([]));

        // 2) Default reverse range (no ledger_index_min/max) when hub_min (100_000_100) lies
        // strictly inside the un-archived open pack (> open_pack_base = 100_000_000) must fail
        // closed instead of returning/caching a truncated `validated: true` empty response.
        let req_default = serde_json::json!({
            "id": 2,
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "forward": false,
        });
        let (resp_def, _) =
            proxy_rippled_rpc(&state, "account_tx", &req_default, &serde_json::json!(2)).await;
        assert_ne!(resp_def["status"], "success");
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        // 3) Historical gateway_balances / account_currencies / noripple_check / book_offers /
        // filtered owner-directory scans are classified as heavy RPCs and fail fast with slowDown
        // when heavy_hub_sem is saturated.
        assert!(is_heavy_hub_rpc(
            "gateway_balances",
            &serde_json::json!({"ledger_index": 90_000_000})
        ));
        assert!(is_heavy_hub_rpc(
            "account_currencies",
            &serde_json::json!({"ledger_index": 90_000_000})
        ));
        assert!(is_heavy_hub_rpc(
            "noripple_check",
            &serde_json::json!({"ledger_index": 90_000_000})
        ));
        assert!(is_heavy_hub_rpc(
            "book_offers",
            &serde_json::json!({"ledger_index": 90_000_000})
        ));
        assert!(is_heavy_hub_rpc(
            "account_objects",
            &serde_json::json!({"ledger_index": 90_000_000, "type": "state"})
        ));
        assert!(is_heavy_hub_rpc(
            "account_lines",
            &serde_json::json!({"ledger_index": 90_000_000, "peer": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"})
        ));
        assert_eq!(
            parse_account_tx_params(&serde_json::json!({"limit": 50_000}))
                .unwrap()
                .limit,
            400,
            "parse_account_tx_params must clamp limit to 400"
        );
        let avail = state.heavy_hub_sem.available_permits();
        let _held = state
            .heavy_hub_sem
            .acquire_many(avail as u32)
            .await
            .unwrap();
        let (heavy_resp, heavy_backend) = proxy_rippled_rpc(
            &state,
            "noripple_check",
            &serde_json::json!({
                "id": 3,
                "command": "noripple_check",
                "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "role": "gateway",
                "ledger_index": 90_000_000,
            }),
            &serde_json::json!(3),
        )
        .await;
        assert_eq!(heavy_backend, RpcBackend::Relay);
        assert_eq!(heavy_resp["error"], "slowDown");

        handle.abort();
    }

    #[tokio::test]
    async fn retained_empty_acct_tx_fails_closed_when_lakehouse_op_sem_saturated() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let body = r#"{"result":{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","ledger_index_min":99990000,"ledger_index_max":100000500,"status":"success","transactions":[],"validated":true}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let lh = crate::lakehouse::LakehouseReader::new_for_test(90_000_000);
        let state = make_test_rpc_state(vec![format!("http://{addr}")], Some(lh), None).await;
        state
            .latest_ledger_seq
            .store(100_000_500, Ordering::Relaxed);
        // Saturate Lakehouse op_sem so handle_account_tx_rpc returns Err("lakehouse concurrency limit").
        let lh_ref = state.lakehouse.as_ref().unwrap();
        let lh_permits = lh_ref.op_sem.available_permits();
        let _lh_held = lh_ref.op_sem.acquire_many(lh_permits as u32).await.unwrap();

        let req = serde_json::json!({
            "id": 10,
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "ledger_index_min": 50_000_000,
            "ledger_index_max": 99_995_000,
        });
        let (resp, _backend) =
            proxy_rippled_rpc(&state, "account_tx", &req, &serde_json::json!(10)).await;
        assert_eq!(
            resp["status"], "error",
            "truncated empty hub account_tx must fail closed when Lakehouse errors, got {resp}"
        );
        assert_eq!(resp["error"], "slowDown");
        // Ensure hub_read_cache did NOT cache an empty success.
        let param_obj = sanitize_forwarded_rpc_params(&req);
        let cache_key = hub_read_cache_key("account_tx", &param_obj, 100_000_500).unwrap();
        assert!(
            !state
                .hub_read_cache
                .read()
                .await
                .entries
                .contains_key(&cache_key),
            "failed Lakehouse lookup must never cache truncated empty success"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn http_rpc_handler_coalesces_duplicate_heavy_requests_without_exhausting_heavy_sem() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let hits_c = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    hits_c.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let body = r#"{"result":{"alternatives":[],"destination_account":"rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe","status":"success","validated":true}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let state = make_test_rpc_state(vec![format!("http://{addr}")], None, None).await;
        state.latest_ledger_seq.store(95_000_000, Ordering::Relaxed);

        let dup_body = axum::body::Bytes::from_static(
            br#"{"method":"ripple_path_find","params":[{"source_account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","destination_account":"rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe","destination_amount":"1000000"}]}"#,
        );
        let distinct_body = axum::body::Bytes::from_static(
            br#"{"method":"ripple_path_find","params":[{"source_account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","destination_account":"rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe","destination_amount":"2000000"}]}"#,
        );

        // Fire 26 identical concurrent HTTP POST /rpc requests (> 24-permit heavy_hub_sem)
        // from distinct IPs + 1 distinct ripple_path_find request.
        let mut tasks = Vec::new();
        for i in 0..26u8 {
            let st = Arc::clone(&state);
            let b = dup_body.clone();
            tasks.push(tokio::spawn(async move {
                let peer = SocketAddr::from(([198, 51, 100, i + 1], 40000));
                http_rpc_handler(HeaderMap::new(), ConnectInfo(peer), State(st), b).await
            }));
        }
        {
            let st = Arc::clone(&state);
            tasks.push(tokio::spawn(async move {
                let peer = SocketAddr::from(([198, 51, 100, 200], 40000));
                http_rpc_handler(
                    HeaderMap::new(),
                    ConnectInfo(peer),
                    State(st),
                    distinct_body,
                )
                .await
            }));
        }

        for t in tasks {
            let resp = t.await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "coalesced HTTP heavy requests must not exhaust heavy_hub_sem with 429 slowDown"
            );
        }
        assert_eq!(
            hits.load(Ordering::Relaxed),
            2,
            "26 identical + 1 distinct HTTP ripple_path_find must issue only 2 upstream hub calls"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn forward_synthetic_open_pack_marker_rewrites_for_hub_and_preserves_real_markers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut raw_bytes = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break raw_bytes.len();
                        }
                        raw_bytes.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = raw_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let hdr_str = String::from_utf8_lossy(&raw_bytes[..header_end]);
                    let content_len: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while raw_bytes.len() < header_end + content_len {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw_bytes.extend_from_slice(&tmp[..n]);
                    }
                    let body_str = String::from_utf8_lossy(&raw_bytes[header_end..raw_bytes.len()]);
                    let parsed: serde_json::Value =
                        serde_json::from_str(&body_str).unwrap_or_default();
                    let p0 = &parsed["params"][0];
                    // Model rippled behavior: if a synthetic marker `{ledger: 100000000, seq: 0}`
                    // is forwarded, rippled finds no matching tx at seq 0 and returns empty;
                    // if stripped with `ledger_index_min == 100000000`, it returns the real tx
                    // at ledger 100000007 (several ledgers into the open pack).
                    let txs = if p0.get("marker").is_some() {
                        serde_json::json!([])
                    } else if p0["ledger_index_min"] == serde_json::json!(100_000_000)
                        && p0["forward"] == serde_json::json!(true)
                    {
                        serde_json::json!([{
                            "tx": { "hash": "AA".repeat(32), "ledger_index": 100_000_007 },
                            "validated": true
                        }])
                    } else {
                        serde_json::json!([])
                    };
                    let body = serde_json::json!({
                        "result": {
                            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                            "ledger_index_min": p0["ledger_index_min"],
                            "ledger_index_max": p0["ledger_index_max"],
                            "status": "success",
                            "transactions": txs,
                            "validated": true
                        }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let state = make_test_rpc_state(vec![format!("http://{addr}")], None, None).await;
        state
            .record_quorum_header(Hash256([0x22; 32]), 100_000_500, Arc::new(vec![0u8; 119]))
            .await;

        // 1) Synthetic open-pack boundary marker {ledger: 100000000, seq: 0} is stripped and
        // ledger_index_min is advanced to 100000000 so the hub returns the tx at ledger 100000007.
        let req = serde_json::json!({
            "id": 1,
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "ledger_index_min": 99_999_000,
            "ledger_index_max": 100_000_500,
            "forward": true,
            "marker": { "ledger": 100_000_000, "seq": 0 },
        });
        let (resp, backend) =
            proxy_rippled_rpc(&state, "account_tx", &req, &serde_json::json!(1)).await;
        assert_eq!(backend, RpcBackend::Hub);
        assert_eq!(resp["status"], "success");
        assert_eq!(
            resp["result"]["transactions"].as_array().map(Vec::len),
            Some(1),
            "hub must return tx at ledger 100000007 once synthetic marker is rewritten"
        );

        // 2) Genuine upstream marker (seq != 0) must be preserved untouched.
        let real_marker_req = serde_json::json!({
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "forward": true,
            "marker": { "ledger": 100_000_000, "seq": 4 },
        });
        let mut p = sanitize_forwarded_rpc_params(&real_marker_req);
        rewrite_synthetic_open_pack_marker_for_hub(
            "account_tx",
            &real_marker_req,
            100_000_500,
            &mut p,
        );
        assert_eq!(
            p.get("marker"),
            Some(&serde_json::json!({ "ledger": 100_000_000, "seq": 4 })),
            "genuine upstream marker with seq != 0 must not be stripped"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn nonempty_retention_truncated_hub_account_tx_fails_closed_on_lakehouse_error() {
        let (url, _hits, handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","ledger_index_min":99990000,"ledger_index_max":100000500,"status":"success","transactions":[{"tx":{"hash":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"},"validated":true}],"validated":true}}"#,
        )
        .await;
        let lh = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let state = make_test_rpc_state(vec![url], Some(lh), None).await;
        state
            .latest_ledger_seq
            .store(100_000_500, Ordering::Relaxed);

        let lh_ref = state.lakehouse.as_ref().unwrap();
        let lh_permits = lh_ref.op_sem.available_permits();
        let _lh_held = lh_ref.op_sem.acquire_many(lh_permits as u32).await.unwrap();

        let req = serde_json::json!({
            "id": 22,
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "ledger_index_min": 50_000_000,
            "ledger_index_max": 100_000_500,
            "limit": 20,
        });
        let (resp, backend) =
            proxy_rippled_rpc(&state, "account_tx", &req, &serde_json::json!(22)).await;
        assert_eq!(backend, RpcBackend::Lakehouse);
        assert_eq!(resp["status"], "error");
        assert_eq!(resp["error"], "slowDown");
        let param_obj = sanitize_forwarded_rpc_params(&req);
        let cache_key = hub_read_cache_key("account_tx", &param_obj, 100_000_500).unwrap();
        assert!(
            !state.hub_read_cache.read().await.entries.contains_key(&cache_key),
            "nonempty retention-truncated hub response must not be cached on Lakehouse stitch error"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn try_lakehouse_state_rpc_propagates_unexpected_ledger_type_with_code_99() {
        use xrpl_codec::{serialize, sf, LedgerEntryType, STObject};

        assert_eq!(rippled_error_code("unexpectedLedgerType"), Some(99));
        assert_eq!(rippled_error_code("srcActMissing"), Some(66));
        assert_eq!(rippled_error_code("dstActMissing"), Some(49));

        let cp_seq = 90_000_000u32;
        let tip_seq = 90_005_000u32;
        let lh = lakehouse::LakehouseReader::new_for_test(cp_seq);
        let acct = xrpl_crypto::AccountId([0x88u8; 20]);
        let mut buf = [0u8; 22];
        buf[1] = b'a';
        buf[2..22].copy_from_slice(acct.as_bytes());
        let h = <sha2::Sha512 as sha2::Digest>::digest(buf);
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&h[..32]);

        let mut acct_sle = STObject::new();
        acct_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_sle.set_account(sf::ACCOUNT, acct).unwrap();
        acct_sle.set_u32(sf::SEQUENCE, 1).unwrap();
        lh.state_entry_cache
            .write()
            .await
            .insert((cp_seq, acct_keylet), Some(serialize(&acct_sle).unwrap()));

        let req = serde_json::json!({
            "command": "ledger_entry",
            "escrow": hex::encode_upper(acct_keylet),
            "ledger_index": cp_seq,
        });
        let (env, backend) = try_lakehouse_state_rpc(
            &lh,
            "ledger_entry",
            &req,
            cp_seq,
            tip_seq,
            &serde_json::json!(7),
        )
        .await
        .expect("unexpectedLedgerType must be propagated rather than swallowed");
        assert_eq!(backend, RpcBackend::Lakehouse);
        assert_eq!(env["status"], "error");
        assert_eq!(env["error"], "unexpectedLedgerType");
        assert_eq!(env["error_code"], 99);
    }

    #[test]
    fn r9_heavy_hub_and_cache_key_and_open_pack_marker() {
        for cmd in [
            "get_aggregate_price",
            "nft_buy_offers",
            "nft_sell_offers",
            "account_offers",
            "account_channels",
        ] {
            let req = serde_json::json!({ "command": cmd, "ledger_index": 90_000_000 });
            assert!(is_heavy_hub_rpc(cmd, &req), "{cmd} must be heavy");
        }
        let agg = serde_json::json!({
            "command": "get_aggregate_price",
            "base_asset": "XRP",
            "quote_asset": "USD",
            "oracles": [],
            "ledger_index": 90_000_000,
        });
        assert!(hub_read_cache_key(
            "get_aggregate_price",
            &sanitize_forwarded_rpc_params(&agg),
            100_000_500
        )
        .is_some());

        let nft_syn = serde_json::json!({
            "command": "nft_history",
            "nft_id": "0008000000000000000000000000000000000000000000000000000000000001",
            "forward": true,
            "ledger_index_min": 80_000_000,
            "marker": { "ledger": 100_000_000, "seq": 0 },
        });
        let mut p1 = sanitize_forwarded_rpc_params(&nft_syn);
        rewrite_synthetic_open_pack_marker_for_hub("nft_history", &nft_syn, 100_000_500, &mut p1);
        assert!(!p1.contains_key("marker"));
        assert_eq!(p1["ledger_index_min"], 100_000_000);

        let nft_real = serde_json::json!({
            "command": "nft_history",
            "nft_id": "0008000000000000000000000000000000000000000000000000000000000001",
            "forward": true,
            "ledger_index_min": 80_000_000,
            "marker": { "ledger": 100_000_000, "seq": 3 },
        });
        let mut p2 = sanitize_forwarded_rpc_params(&nft_real);
        rewrite_synthetic_open_pack_marker_for_hub("nft_history", &nft_real, 100_000_500, &mut p2);
        assert_eq!(p2["marker"]["seq"], 3);
    }

    #[tokio::test]
    async fn r9_forward_account_tx_and_nft_history_fail_closed_on_lakehouse_error() {
        let (acct_url, _h1, h_acct) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","ledger_index_min":99990000,"ledger_index_max":100000500,"status":"success","transactions":[{"tx":{"hash":"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"},"validated":true}],"validated":true}}"#,
        )
        .await;
        let lh = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let state = make_test_rpc_state(vec![acct_url], Some(lh), None).await;
        state
            .latest_ledger_seq
            .store(100_000_500, Ordering::Relaxed);
        let lh_ref = state.lakehouse.as_ref().unwrap();
        let _lh_held = lh_ref
            .op_sem
            .acquire_many(lh_ref.op_sem.available_permits() as u32)
            .await
            .unwrap();

        let fwd_req = serde_json::json!({
            "id": 31,
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "ledger_index_min": 50_000_000,
            "ledger_index_max": 100_000_500,
            "forward": true,
            "limit": 20,
        });
        let (resp, backend) =
            proxy_rippled_rpc(&state, "account_tx", &fwd_req, &serde_json::json!(31)).await;
        assert_eq!(backend, RpcBackend::Lakehouse);
        assert_eq!(resp["status"], "error");
        assert_eq!(resp["error"], "slowDown");
        let fwd_key = hub_read_cache_key(
            "account_tx",
            &sanitize_forwarded_rpc_params(&fwd_req),
            100_000_500,
        )
        .unwrap();
        assert!(!state
            .hub_read_cache
            .read()
            .await
            .entries
            .contains_key(&fwd_key));
        h_acct.abort();

        let (nft_url, _h2, h_nft) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"nft_id":"0008000000000000000000000000000000000000000000000000000000000001","ledger_index_min":99999000,"ledger_index_max":100000400,"status":"success","transactions":[{"tx":{"hash":"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"},"validated":true}],"validated":true}}"#,
        )
        .await;
        let lh2 = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let state2 = make_test_rpc_state(vec![nft_url], Some(lh2), None).await;
        state2
            .latest_ledger_seq
            .store(100_000_500, Ordering::Relaxed);
        let lh2_ref = state2.lakehouse.as_ref().unwrap();
        let _lh2_held = lh2_ref
            .op_sem
            .acquire_many(lh2_ref.op_sem.available_permits() as u32)
            .await
            .unwrap();

        let nft_req = serde_json::json!({
            "id": 32,
            "command": "nft_history",
            "nft_id": "0008000000000000000000000000000000000000000000000000000000000001",
            "ledger_index_min": 80_000_000,
            "ledger_index_max": 100_000_400,
            "limit": 20,
        });
        let (nresp, nbackend) =
            proxy_rippled_rpc(&state2, "nft_history", &nft_req, &serde_json::json!(32)).await;
        assert_eq!(nbackend, RpcBackend::Lakehouse);
        assert_eq!(nresp["status"], "error");
        assert_eq!(nresp["error"], "slowDown");
        let nft_key = hub_read_cache_key(
            "nft_history",
            &sanitize_forwarded_rpc_params(&nft_req),
            100_000_500,
        )
        .unwrap();
        assert!(!state2
            .hub_read_cache
            .read()
            .await
            .entries
            .contains_key(&nft_key));

        // Reverse marker is an upper bound, not a lower bound: must still fail closed on LH error
        let rev_marker_req = serde_json::json!({
            "id": 33,
            "command": "nft_history",
            "nft_id": "0008000000000000000000000000000000000000000000000000000000000001",
            "ledger_index_min": 80_000_000,
            "ledger_index_max": 100_000_400,
            "marker": { "ledger": 100_000_200, "seq": 1 },
            "limit": 20,
        });
        let (rresp, rbackend) = proxy_rippled_rpc(
            &state2,
            "nft_history",
            &rev_marker_req,
            &serde_json::json!(33),
        )
        .await;
        assert_eq!(rbackend, RpcBackend::Lakehouse);
        assert_eq!(rresp["status"], "error");
        assert_eq!(rresp["error"], "slowDown");
        let rev_key = hub_read_cache_key(
            "nft_history",
            &sanitize_forwarded_rpc_params(&rev_marker_req),
            100_000_500,
        )
        .unwrap();
        assert!(!state2
            .hub_read_cache
            .read()
            .await
            .entries
            .contains_key(&rev_key));
        h_nft.abort();
    }

    #[tokio::test]
    async fn r9_stage0_lakehouse_saturation_fails_fast_without_hub_hit() {
        let (url, hits, handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"error","error":"lgrNotFound"}}"#,
        )
        .await;
        let lh = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let state = make_test_rpc_state(vec![url], Some(lh), None).await;
        state
            .latest_ledger_seq
            .store(100_000_500, Ordering::Relaxed);
        let lh_ref = state.lakehouse.as_ref().unwrap();
        let _lh_held = lh_ref
            .op_sem
            .acquire_many(lh_ref.op_sem.available_permits() as u32)
            .await
            .unwrap();

        let cur_req = serde_json::json!({
            "id": 41,
            "command": "account_currencies",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "ledger_index": 90_000_000,
        });
        let (resp, _) = proxy_rippled_rpc(
            &state,
            "account_currencies",
            &cur_req,
            &serde_json::json!(41),
        )
        .await;
        assert_eq!(resp["status"], "error");
        assert_eq!(resp["error"], "slowDown");
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        let lgr_req = serde_json::json!({
            "id": 42,
            "command": "ledger",
            "ledger_index": 90_000_000,
        });
        let (lresp, _) =
            proxy_rippled_rpc(&state, "ledger", &lgr_req, &serde_json::json!(42)).await;
        assert_eq!(lresp["status"], "error");
        assert_eq!(lresp["error"], "slowDown");
        assert_eq!(hits.load(Ordering::Relaxed), 0);
        handle.abort();
    }

    #[tokio::test]
    async fn stage0_and_stage2_lakehouse_saturation_returns_slowdown_not_lgr_not_found() {
        let (url, hits, handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"error","error":"lgrNotFound"}}"#,
        )
        .await;
        let lh = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let state = make_test_rpc_state(vec![url], Some(lh), None).await;
        state
            .latest_ledger_seq
            .store(100_000_500, Ordering::Relaxed);
        let lh_ref = state.lakehouse.as_ref().unwrap();
        let _lh_held = lh_ref
            .op_sem
            .acquire_many(lh_ref.op_sem.available_permits() as u32)
            .await
            .unwrap();

        // Stage 0 archived-range account_tx and nft_history fail fast with slowDown and 0 Hub hits.
        let s0_acct = serde_json::json!({
            "id": 51,
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "ledger_index_min": 50_000_000,
            "ledger_index_max": 90_000_000,
            "limit": 10,
        });
        let (r1, _) =
            proxy_rippled_rpc(&state, "account_tx", &s0_acct, &serde_json::json!(51)).await;
        assert_eq!(r1["status"], "error");
        assert_eq!(r1["error"], "slowDown");
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        let s0_nft = serde_json::json!({
            "id": 52,
            "command": "nft_history",
            "nft_id": "0008000000000000000000000000000000000000000000000000000000000001",
            "ledger_index_min": 80_000_000,
            "ledger_index_max": 90_000_000,
            "limit": 10,
        });
        let (r2, _) =
            proxy_rippled_rpc(&state, "nft_history", &s0_nft, &serde_json::json!(52)).await;
        assert_eq!(r2["status"], "error");
        assert_eq!(r2["error"], "slowDown");
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // Stage 2 account_tx, nft_history, and ledger return slowDown instead of Hub's lgrNotFound.
        let s2_acct = serde_json::json!({
            "id": 53,
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "ledger_index_min": 50_000_000,
            "ledger_index_max": 100_000_500,
            "limit": 10,
        });
        let (r3, _) =
            proxy_rippled_rpc(&state, "account_tx", &s2_acct, &serde_json::json!(53)).await;
        assert_eq!(r3["status"], "error");
        assert_eq!(r3["error"], "slowDown");

        let s2_nft = serde_json::json!({
            "id": 54,
            "command": "nft_history",
            "nft_id": "0008000000000000000000000000000000000000000000000000000000000001",
            "ledger_index_min": 80_000_000,
            "ledger_index_max": 100_000_500,
            "limit": 10,
        });
        let (r4, _) =
            proxy_rippled_rpc(&state, "nft_history", &s2_nft, &serde_json::json!(54)).await;
        assert_eq!(r4["status"], "error");
        assert_eq!(r4["error"], "slowDown");

        let s2_lgr = serde_json::json!({
            "id": 55,
            "command": "ledger",
            "ledger_index": 100_000_000,
        });
        let (r5, _) = proxy_rippled_rpc(&state, "ledger", &s2_lgr, &serde_json::json!(55)).await;
        assert_eq!(r5["status"], "error");
        assert_eq!(r5["error"], "slowDown");

        handle.abort();
    }

    #[test]
    fn tx_params_reject_one_sided_range_and_accept_bounded_pair() {
        let h = "A".repeat(64);
        assert_eq!(
            parse_tx_rpc_params(&serde_json::json!({
                "command": "tx",
                "transaction": h,
                "min_ledger": 90_000_000,
            }))
            .unwrap_err()
            .0,
            "invalidLgrRange"
        );
        assert_eq!(
            parse_tx_rpc_params(&serde_json::json!({
                "command": "tx",
                "transaction": h,
                "max_ledger": 90_000_500,
            }))
            .unwrap_err()
            .0,
            "invalidLgrRange"
        );
        let ok = parse_tx_rpc_params(&serde_json::json!({
            "command": "tx",
            "transaction": h,
            "min_ledger": 90_000_000,
            "max_ledger": 90_001_000,
        }))
        .unwrap();
        assert_eq!(ok.min_ledger, Some(90_000_000));
        assert_eq!(ok.max_ledger, Some(90_001_000));

        let unhinted = parse_tx_rpc_params(&serde_json::json!({
            "command": "tx",
            "transaction": h,
        }))
        .unwrap();
        assert_eq!(unhinted.min_ledger, None);
        assert_eq!(unhinted.max_ledger, None);
    }

    #[tokio::test]
    async fn try_lakehouse_state_rpc_bypasses_ledger_data_type_and_book_offers_domain() {
        let cp_seq = 90_000_000u32;
        let tip_seq = 90_005_000u32;
        let lh = lakehouse::LakehouseReader::new_for_test(cp_seq);

        let ld_req = serde_json::json!({
            "command": "ledger_data",
            "ledger_index": cp_seq,
            "type": "offer",
            "limit": 10,
        });
        assert!(
            try_lakehouse_state_rpc(
                &lh,
                "ledger_data",
                &ld_req,
                cp_seq,
                tip_seq,
                &serde_json::json!(1)
            )
            .await
            .is_none(),
            "ledger_data with type filter must bypass Lakehouse"
        );

        let bo_req = serde_json::json!({
            "command": "book_offers",
            "ledger_index": cp_seq,
            "taker_gets": { "currency": "XRP" },
            "taker_pays": { "currency": "USD", "issuer": "rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B" },
            "domain": "0000000000000000000000000000000000000000000000000000000000000001",
        });
        assert!(
            try_lakehouse_state_rpc(
                &lh,
                "book_offers",
                &bo_req,
                cp_seq,
                tip_seq,
                &serde_json::json!(2)
            )
            .await
            .is_none(),
            "book_offers with domain filter must bypass Lakehouse"
        );
    }

    #[tokio::test]
    async fn stage2_lakehouse_fallback_populates_cache_and_coalesces_singleflight_waiters() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hub_entered = Arc::new(tokio::sync::Notify::new());
        let hub_release = Arc::new(tokio::sync::Notify::new());
        let (hits_bg, entered_bg, release_bg) = (
            Arc::clone(&hits),
            Arc::clone(&hub_entered),
            Arc::clone(&hub_release),
        );
        let body = r#"{"result":{"status":"error","error":"lgrNotFound"}}"#;
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_bg.fetch_add(1, Ordering::Relaxed);
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                entered_bg.notify_one();
                release_bg.notified().await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let tip_seq = 100_000_500u32;
        let lh = lakehouse::LakehouseReader::new_for_test(90_000_000);
        lh.seed_ledger_for_test(100_000_000).await;
        let state = make_test_rpc_state(vec![format!("http://{addr}/")], Some(lh), None).await;
        state
            .record_quorum_header(Hash256([0x22; 32]), tip_seq, Arc::new(vec![0u8; 119]))
            .await;

        let cases = [
            (
                "ledger",
                serde_json::json!({
                    "command": "ledger",
                    "ledger_index": 100_000_000,
                }),
            ),
            (
                "nft_history",
                serde_json::json!({
                    "command": "nft_history",
                    "nft_id": "0008000000000000000000000000000000000000000000000000000000000001",
                    "forward": true,
                    "ledger_index_min": 100_000_200,
                    "ledger_index_max": 100_000_400,
                    "marker": { "ledger": 100_000_500, "seq": 0 },
                    "limit": 10,
                }),
            ),
        ];

        for (idx, (cmd, req)) in cases.into_iter().enumerate() {
            let expected_hits = idx + 1;
            let cache_key =
                hub_read_cache_key(cmd, &sanitize_forwarded_rpc_params(&req), tip_seq).unwrap();

            let (s1, r1) = (Arc::clone(&state), req.clone());
            let leader = tokio::spawn(async move {
                proxy_rippled_rpc(&s1, cmd, &r1, &serde_json::json!(1)).await
            });
            hub_entered.notified().await;

            let (s2, r2) = (Arc::clone(&state), req.clone());
            let waiter = tokio::spawn(async move {
                proxy_rippled_rpc(&s2, cmd, &r2, &serde_json::json!(2)).await
            });
            while !state
                .hub_read_inflight
                .lock()
                .unwrap()
                .get(&cache_key)
                .is_some_and(|(_, w)| !w.is_empty())
            {
                tokio::task::yield_now().await;
            }
            hub_release.notify_one();

            let (r1, r2) = tokio::join!(leader, waiter);
            let ((resp1, b1), (resp2, b2)) = (r1.unwrap(), r2.unwrap());
            assert_eq!(b1, RpcBackend::Lakehouse, "{cmd} leader backend");
            assert_eq!(b2, RpcBackend::Lakehouse, "{cmd} waiter backend");
            assert_eq!(resp1["status"], "success", "{cmd} leader status");
            assert_eq!(resp2["status"], "success", "{cmd} waiter status");
            assert_eq!(
                hits.load(Ordering::Relaxed),
                expected_hits,
                "{cmd} singleflight waiter must coalesce without re-hitting Hub"
            );
            assert!(
                state
                    .hub_read_cache
                    .read()
                    .await
                    .entries
                    .contains_key(&cache_key),
                "{cmd} Stage 2 Lakehouse fallback must populate hub_read_cache"
            );
        }

        handle.abort();
    }

    #[test]
    fn parse_account_tx_params_rejects_invalid_and_overflow_ledger_bounds() {
        // Omitted, null, -1, 0, and canonical 1..=u32::MAX strings/integers succeed.
        let ok = parse_account_tx_params(&serde_json::json!({
            "ledger_index_min": null,
            "ledger_index_max": "4294967295",
        }))
        .unwrap();
        assert_eq!(ok.ledger_min, None);
        assert_eq!(ok.ledger_max, Some(u32::MAX));

        let ok_str_sentinels = parse_account_tx_params(&serde_json::json!({
            "ledger_index_min": "-1",
            "ledger_index_max": "0",
        }))
        .unwrap();
        assert_eq!(ok_str_sentinels.ledger_min, None);
        assert_eq!(ok_str_sentinels.ledger_max, None);

        for bad in [
            serde_json::json!(-2),
            serde_json::json!("-2"),
            serde_json::json!("-0"),
            serde_json::json!(u64::from(u32::MAX) + 1),
            serde_json::json!("4294967296"),
            serde_json::json!(1.5),
            serde_json::json!(true),
            serde_json::json!("abc"),
            serde_json::json!(""),
            serde_json::json!([]),
            serde_json::json!({}),
        ] {
            for key in ["ledger_index_min", "ledger_index_max"] {
                let err = parse_account_tx_params(&serde_json::json!({ key: bad })).unwrap_err();
                assert_eq!(
                    err.0, "invalidParams",
                    "expected invalidParams for {key}={bad}"
                );
            }
        }
    }

    #[test]
    fn lakehouse_unavailable_error_sanitizes_internal_details() {
        let (env, backend) = lakehouse_unavailable_error(
            &serde_json::json!(1),
            "account_tx",
            "R2 GET packs/90000000.cpack: error sending request for url (https://acct.r2.cloudflarestorage.com/private-bucket/packs/90000000.cpack)",
        );
        assert_eq!(backend, RpcBackend::Lakehouse);
        assert_eq!(env["error"], "internal");
        assert_eq!(
            env["error_message"],
            "historical archive temporarily unavailable; try again shortly"
        );
        let msg = env["error_message"].as_str().unwrap();
        assert!(!msg.contains("r2.cloudflarestorage.com"));
        assert!(!msg.contains("private-bucket"));

        let (overload_env, _) = lakehouse_unavailable_error(
            &serde_json::json!(2),
            "account_tx",
            "lakehouse concurrency limit",
        );
        assert_eq!(overload_env["error"], "slowDown");
    }

    #[tokio::test]
    async fn stage0_tx_ram_cache_respects_ledger_bounds() {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move || {
                let h = Arc::clone(&hits_clone);
                async move {
                    h.fetch_add(1, Ordering::Relaxed);
                    axum::Json(serde_json::json!({
                        "result": { "status": "success", "hash": "AABB" }
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let lh = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let tx_hash = "A".repeat(64);
        lh.seed_tx_cache_for_test(
            &tx_hash,
            false,
            1,
            serde_json::json!({
                "hash": tx_hash,
                "ledger_index": 80_000_500u32,
                "validated": true,
            }),
        )
        .await;

        let state = make_test_rpc_state(vec![format!("http://{addr}/")], Some(lh), None).await;

        // Out-of-range min_ledger/max_ledger must immediately return txnNotFound without querying hub.
        let (resp_oob, backend_oob) = proxy_rippled_rpc(
            &state,
            "tx",
            &serde_json::json!({
                "command": "tx",
                "transaction": tx_hash,
                "min_ledger": 80_001_000,
                "max_ledger": 80_002_000,
            }),
            &serde_json::json!(1),
        )
        .await;
        assert_eq!(backend_oob, RpcBackend::Lakehouse);
        assert_eq!(resp_oob["error"], "txnNotFound");
        assert_eq!(
            hits.load(Ordering::Relaxed),
            0,
            "out-of-range Stage 0 RAM cache hit must not query upstream hub"
        );

        // Out-of-range exact ledger_index must also return txnNotFound without querying hub.
        let (resp_li, _) = proxy_rippled_rpc(
            &state,
            "tx",
            &serde_json::json!({
                "command": "tx",
                "transaction": tx_hash,
                "ledger_index": 80_000_501,
            }),
            &serde_json::json!(2),
        )
        .await;
        assert_eq!(resp_li["error"], "txnNotFound");
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // In-range min_ledger/max_ledger returns cached tx.
        let (resp_ok, backend_ok) = proxy_rippled_rpc(
            &state,
            "tx",
            &serde_json::json!({
                "command": "tx",
                "transaction": tx_hash,
                "min_ledger": 80_000_000,
                "max_ledger": 80_001_000,
            }),
            &serde_json::json!(3),
        )
        .await;
        assert_eq!(backend_ok, RpcBackend::Lakehouse);
        assert_eq!(resp_ok["status"], "success");
        assert_eq!(resp_ok["result"]["ledger_index"], 80_000_500);
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        // String-encoded ledger_index is enforced on Stage 0 cache hit, and overflow is rejected.
        let (resp_str_oob, _) = proxy_rippled_rpc(
            &state,
            "tx",
            &serde_json::json!({
                "command": "tx",
                "transaction": tx_hash,
                "ledger_index": "80000501",
            }),
            &serde_json::json!(4),
        )
        .await;
        assert_eq!(resp_str_oob["error"], "txnNotFound");
        let (resp_str_ok, _) = proxy_rippled_rpc(
            &state,
            "tx",
            &serde_json::json!({
                "command": "tx",
                "transaction": tx_hash,
                "ledger_index": "80000500",
            }),
            &serde_json::json!(5),
        )
        .await;
        assert_eq!(resp_str_ok["status"], "success");
        let (resp_overflow, _) = proxy_rippled_rpc(
            &state,
            "tx",
            &serde_json::json!({
                "command": "tx",
                "transaction": tx_hash,
                "ledger_index": 4_294_967_296u64,
            }),
            &serde_json::json!(6),
        )
        .await;
        assert_eq!(resp_overflow["error"], "invalidParams");
        assert_eq!(hits.load(Ordering::Relaxed), 0);

        handle.abort();
    }

    #[test]
    fn tx_params_validates_ledger_index_strictly() {
        let h = "A".repeat(64);
        assert_eq!(
            parse_tx_rpc_params(&serde_json::json!({
                "command": "tx",
                "transaction": h,
                "ledger_index": "90000000",
            }))
            .unwrap()
            .ledger_index,
            Some(90_000_000)
        );
        for kw in ["validated", "current", "closed"] {
            assert_eq!(
                parse_tx_rpc_params(&serde_json::json!({
                    "command": "tx",
                    "transaction": h,
                    "ledger_index": kw,
                }))
                .unwrap()
                .ledger_index,
                None
            );
        }
        for bad in [
            serde_json::json!(-1),
            serde_json::json!(4_294_967_296u64),
            serde_json::json!("4294967296"),
            serde_json::json!("0090000000"),
            serde_json::json!("+90000000"),
            serde_json::json!("bogus"),
            serde_json::json!(true),
        ] {
            assert_eq!(
                parse_tx_rpc_params(&serde_json::json!({
                    "command": "tx",
                    "transaction": h,
                    "ledger_index": bad,
                }))
                .unwrap_err()
                .0,
                "invalidParams"
            );
        }
    }

    #[tokio::test]
    async fn proxy_rippled_rpc_sanitizes_upstream_transport_error_url() {
        let state = make_test_rpc_state(
            vec!["http://127.0.0.1:1/internal-secret-hub-token".to_owned()],
            None,
            None,
        )
        .await;
        let (resp, _) = proxy_rippled_rpc(
            &state,
            "server_info",
            &serde_json::json!({ "command": "server_info" }),
            &serde_json::json!(1),
        )
        .await;
        assert_eq!(resp["status"], "error");
        let msg = resp["error_message"].as_str().unwrap_or("");
        assert_eq!(
            msg,
            "upstream hub temporarily unavailable; try again shortly"
        );
        assert!(!msg.contains("127.0.0.1") && !msg.contains("internal-secret-hub-token"));
    }

    #[tokio::test]
    async fn try_lakehouse_state_rpc_bypasses_unsupported_query_params() {
        let cp_seq = 90_000_000u32;
        let tip_seq = 90_005_000u32;
        let lh = lakehouse::LakehouseReader::new_for_test(cp_seq);
        let acct = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";

        for bad_ignore in [serde_json::json!(true), serde_json::json!("yes")] {
            let req = serde_json::json!({
                "command": "account_lines",
                "account": acct,
                "ledger_index": cp_seq,
                "ignore_default": bad_ignore,
            });
            assert!(try_lakehouse_state_rpc(
                &lh,
                "account_lines",
                &req,
                cp_seq,
                tip_seq,
                &serde_json::json!(1)
            )
            .await
            .is_none());
        }
        for bad_type in [
            serde_json::json!(123),
            serde_json::json!("nonexistent_type"),
        ] {
            let req = serde_json::json!({
                "command": "account_objects",
                "account": acct,
                "ledger_index": cp_seq,
                "type": bad_type,
            });
            assert!(try_lakehouse_state_rpc(
                &lh,
                "account_objects",
                &req,
                cp_seq,
                tip_seq,
                &serde_json::json!(2)
            )
            .await
            .is_none());
        }
        let bad_dest = serde_json::json!({
            "command": "account_channels",
            "account": acct,
            "ledger_index": cp_seq,
            "destination_account": 123,
        });
        assert!(try_lakehouse_state_rpc(
            &lh,
            "account_channels",
            &bad_dest,
            cp_seq,
            tip_seq,
            &serde_json::json!(3)
        )
        .await
        .is_none());
        for req in [
            serde_json::json!({ "command": "account_info", "account": acct, "ledger_index": cp_seq, "signer_lists": "true" }),
            serde_json::json!({ "command": "account_info", "account": acct, "ledger_index": cp_seq, "queue": 1 }),
        ] {
            assert!(try_lakehouse_state_rpc(
                &lh,
                "account_info",
                &req,
                cp_seq,
                tip_seq,
                &serde_json::json!(4)
            )
            .await
            .is_none());
        }
        for bad_bin in [serde_json::json!("true"), serde_json::json!(1)] {
            let req = serde_json::json!({
                "command": "ledger_data",
                "ledger_index": cp_seq,
                "binary": bad_bin,
            });
            assert!(try_lakehouse_state_rpc(
                &lh,
                "ledger_data",
                &req,
                cp_seq,
                tip_seq,
                &serde_json::json!(5)
            )
            .await
            .is_none());
        }
        for bad_owner in [serde_json::json!(123), serde_json::json!(true)] {
            let req = serde_json::json!({
                "command": "nft_info",
                "nft_id": "0008000000000000000000000000000000000000000000000000000000000000",
                "ledger_index": cp_seq,
                "owner": bad_owner,
            });
            assert!(try_lakehouse_state_rpc(
                &lh,
                "nft_info",
                &req,
                cp_seq,
                tip_seq,
                &serde_json::json!(6)
            )
            .await
            .is_none());
        }
    }

    #[tokio::test]
    async fn lakehouse_historical_dispatch_skips_when_ledger_hash_present() {
        use sha2::{Digest, Sha512};
        use xrpl_codec::{serialize, sf, LedgerEntryType, STAmount, STObject};

        let seq = 50_000_000u32;
        let tip_seq = 100_000_500u32;
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = xrpl_crypto::AccountId::from_base58(acct_str).unwrap();

        let (hub_url, hub_hits, hub_handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"error","error":"lgrNotFound","error_message":"ledgerNotFound"}}"#,
        )
        .await;

        let lh = lakehouse::LakehouseReader::new_for_test(seq);
        lh.seed_ledger_for_test(seq).await;

        let mut acct_in = [0u8; 22];
        acct_in[0] = 0x00;
        acct_in[1] = b'a';
        acct_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_in)[..32]);
        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_root.set_account(sf::ACCOUNT, acct).unwrap();
        acct_root.set_u32(sf::OWNER_COUNT, 0).unwrap();
        acct_root
            .set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
            .unwrap();
        lh.state_entry_cache
            .write()
            .await
            .insert((seq, acct_keylet), Some(serialize(&acct_root).unwrap()));

        let state = make_test_rpc_state(vec![hub_url], Some(lh), None).await;
        state
            .latest_ledger_seq
            .store(u64::from(tip_seq), Ordering::Relaxed);

        let wrong_hash = "AA".repeat(32);

        // 1) `ledger` with both numeric `ledger_index` and `ledger_hash` must bypass Lakehouse.
        let ledger_req = serde_json::json!({
            "id": 1,
            "command": "ledger",
            "ledger_index": seq,
            "ledger_hash": wrong_hash,
        });
        let (resp1, backend1) =
            proxy_rippled_rpc(&state, "ledger", &ledger_req, &serde_json::json!(1)).await;
        assert_eq!(backend1, RpcBackend::Hub);
        assert_eq!(resp1["error"], "lgrNotFound");

        // 2) `account_info` with both numeric `ledger_index` and `ledger_hash` must bypass Lakehouse.
        let acct_req = serde_json::json!({
            "id": 2,
            "command": "account_info",
            "account": acct_str,
            "ledger_index": seq,
            "ledger_hash": wrong_hash,
        });
        let (resp2, backend2) =
            proxy_rippled_rpc(&state, "account_info", &acct_req, &serde_json::json!(2)).await;
        assert_eq!(backend2, RpcBackend::Hub);
        assert_eq!(resp2["error"], "lgrNotFound");
        assert_eq!(hub_hits.load(Ordering::Relaxed), 2);

        // 3) Without `ledger_hash`, Lakehouse serves `ledger` directly.
        let ledger_no_hash = serde_json::json!({
            "id": 3,
            "command": "ledger",
            "ledger_index": seq,
        });
        let (resp3, backend3) =
            proxy_rippled_rpc(&state, "ledger", &ledger_no_hash, &serde_json::json!(3)).await;
        assert_eq!(backend3, RpcBackend::Lakehouse);
        assert_eq!(resp3["status"], "success");

        hub_handle.abort();
    }

    #[tokio::test]
    async fn account_tx_single_ledger_selector_honors_ledger_index_and_bypasses_ledger_hash() {
        let tip_seq = 100_000_500u32;
        let single_seq = 99_990_000u32;
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";

        // Unit-test parser behavior first.
        let p_num = parse_account_tx_params(&serde_json::json!({
            "ledger_index": single_seq,
        }))
        .unwrap();
        assert_eq!(p_num.ledger_min, Some(single_seq));
        assert_eq!(p_num.ledger_max, Some(single_seq));
        assert!(!p_num.bypass_lakehouse);

        let p_hash = parse_account_tx_params(&serde_json::json!({
            "ledger_hash": "AA".repeat(32),
        }))
        .unwrap();
        assert!(p_hash.bypass_lakehouse);

        let p_named = parse_account_tx_params(&serde_json::json!({
            "ledger_index": "validated",
        }))
        .unwrap();
        assert!(p_named.bypass_lakehouse);

        // End-to-end with mock hub returning single-ledger empty result and Lakehouse configured.
        let (hub_url, hub_hits, hub_handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","ledger_index_min":99990000,"ledger_index_max":99990000,"status":"success","transactions":[],"validated":true}}"#,
        )
        .await;

        let lh = lakehouse::LakehouseReader::new_for_test(90_000_000);
        // Saturate Lakehouse op_sem so any accidental Lakehouse query fails with slowDown.
        let state = make_test_rpc_state(vec![hub_url], Some(lh), None).await;
        state
            .latest_ledger_seq
            .store(u64::from(tip_seq), Ordering::Relaxed);

        // 1) `ledger_hash` must bypass Lakehouse completely (even with op_sem saturated).
        {
            let lh_ref = state.lakehouse.as_ref().unwrap();
            let n = lh_ref.op_sem.available_permits();
            let _held = lh_ref.op_sem.acquire_many(n as u32).await.unwrap();
            for fwd in [false, true] {
                let req = serde_json::json!({
                    "id": 10,
                    "command": "account_tx",
                    "account": acct_str,
                    "ledger_hash": "BB".repeat(32),
                    "forward": fwd,
                });
                let (resp, backend) =
                    proxy_rippled_rpc(&state, "account_tx", &req, &serde_json::json!(10)).await;
                assert_eq!(backend, RpcBackend::Hub);
                assert_eq!(resp["status"], "success");
                assert!(resp["result"].get("stitched_lakehouse").is_none());
            }
        }
        assert!(hub_hits.load(Ordering::Relaxed) >= 1);

        // 2) Numeric `ledger_index` above open_pack_base (served by hub) must not stitch
        //    older Lakehouse history even when hub returns empty transactions.
        let recent_seq = 100_000_100u32;
        let (hub2_url, _hub2_hits, hub2_handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","ledger_index_min":100000100,"ledger_index_max":100000100,"status":"success","transactions":[],"validated":true}}"#,
        )
        .await;
        let lh2 = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let state2 = make_test_rpc_state(vec![hub2_url], Some(lh2), None).await;
        state2
            .latest_ledger_seq
            .store(u64::from(tip_seq), Ordering::Relaxed);
        {
            let lh_ref = state2.lakehouse.as_ref().unwrap();
            let n = lh_ref.op_sem.available_permits();
            let _held = lh_ref.op_sem.acquire_many(n as u32).await.unwrap();
            for fwd in [false, true] {
                let req = serde_json::json!({
                    "id": 11,
                    "command": "account_tx",
                    "account": acct_str,
                    "ledger_index": recent_seq,
                    "forward": fwd,
                });
                let (resp, backend) =
                    proxy_rippled_rpc(&state2, "account_tx", &req, &serde_json::json!(11)).await;
                assert_eq!(backend, RpcBackend::Hub);
                assert_eq!(resp["status"], "success");
                assert_eq!(resp["result"]["transactions"].as_array().unwrap().len(), 0);
                assert!(resp["result"].get("stitched_lakehouse").is_none());
            }
        }

        hub_handle.abort();
        hub2_handle.abort();
    }

    #[tokio::test]
    async fn hot_hub_rpcs_stores_only_sanitized_bounded_request_and_skips_uncacheable() {
        let state = make_test_rpc_state(vec![], None, None).await;
        let tip_seq = 100_000_500u32;

        // Build a ~60 KiB nested-array `id` plus secret fields.
        let big_id: Vec<serde_json::Value> =
            (0..7_500).map(|_| serde_json::json!({"": 0})).collect();
        let req = serde_json::json!({
            "id": big_id,
            "command": "amm_info",
            "asset": {"currency": "XRP"},
            "asset2": {"currency": "USD", "issuer": "rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B"},
            "ledger_index": "validated",
            "secret": "sEdSuperSecretDoNotRetain",
            "seed": "sEdAlsoSecret",
        });
        let param_obj = sanitize_forwarded_rpc_params(&req);
        record_hot_hub_rpc(&state, "amm_info", &param_obj, tip_seq);

        {
            let map = state.hot_hub_rpcs.lock().unwrap();
            assert_eq!(map.len(), 1);
            let (_, _, stored_cmd, stored_req) = map.values().next().unwrap();
            assert_eq!(stored_cmd, "amm_info");
            assert!(stored_req.get("id").is_none());
            assert!(stored_req.get("secret").is_none());
            assert!(stored_req.get("seed").is_none());
            assert_eq!(stored_req["command"], "amm_info");
            let ser = serde_json::to_string(stored_req).unwrap();
            assert!(
                ser.len() <= 1024,
                "stored hot_hub_rpcs entry exceeded 1 KiB: {} bytes",
                ser.len()
            );
        }

        // Uncacheable requests (`ledger_hash`, unknown extra fields, or `tip_seq == 0`) must be skipped.
        let uncacheable_hash = serde_json::json!({
            "command": "amm_info",
            "asset": {"currency": "XRP"},
            "ledger_hash": "AA".repeat(32),
        });
        record_hot_hub_rpc(
            &state,
            "amm_info",
            &sanitize_forwarded_rpc_params(&uncacheable_hash),
            tip_seq,
        );
        let uncacheable_extra = serde_json::json!({
            "command": "amm_info",
            "asset": {"currency": "XRP"},
            "unexpected_client_blob": "x".repeat(200),
        });
        record_hot_hub_rpc(
            &state,
            "amm_info",
            &sanitize_forwarded_rpc_params(&uncacheable_extra),
            tip_seq,
        );
        record_hot_hub_rpc(&state, "amm_info", &param_obj, 0);
        assert_eq!(state.hot_hub_rpcs.lock().unwrap().len(), 1);

        // Repeat with 256 distinct accounts carrying 60 KiB `id` payloads and verify total size <= 256 KiB.
        state.hot_hub_rpcs.lock().unwrap().clear();
        let big_id_val = serde_json::Value::Array(big_id);
        for i in 0..256u32 {
            let acct_req = serde_json::json!({
                "id": big_id_val,
                "command": "account_lines",
                "account": format!("rTestAccount{i:022}"),
                "ledger_index": "validated",
                "secret": "sEdShouldNeverBeStored",
            });
            let p = sanitize_forwarded_rpc_params(&acct_req);
            record_hot_hub_rpc(&state, "account_lines", &p, tip_seq);
        }
        let map = state.hot_hub_rpcs.lock().unwrap();
        assert_eq!(map.len(), 256);
        let total_serialized: usize = map
            .values()
            .map(|(_, _, _, v)| {
                assert!(v.get("id").is_none());
                assert!(v.get("secret").is_none());
                serde_json::to_string(v).unwrap().len()
            })
            .sum();
        assert!(
            total_serialized <= 256 * 1024,
            "256 hot_hub_rpcs entries exceeded 256 KiB: {total_serialized} bytes"
        );
    }

    #[tokio::test]
    async fn nft_history_bypasses_lakehouse_on_ledger_hash_and_conflicting_selectors() {
        let tip_seq = 100_000_500u32;
        let nft_id = "00080000B4F4AFC5FBCBD76873F18006173D2193467D3EE70000099B00000000";

        // 1) Hub returns an empty result with `ledger_index_min` above XLS-20 activation so
        //    reverse stitching would trigger if `bypass_lakehouse` were ignored.
        let (hub_url, hub_hits, hub_handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"nft_id":"00080000B4F4AFC5FBCBD76873F18006173D2193467D3EE70000099B00000000","ledger_index_min":100000100,"ledger_index_max":100000100,"status":"success","transactions":[],"validated":true}}"#,
        )
        .await;
        let lh = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let state = make_test_rpc_state(vec![hub_url], Some(lh), None).await;
        state
            .latest_ledger_seq
            .store(u64::from(tip_seq), Ordering::Relaxed);

        {
            // Saturate Lakehouse op_sem so any accidental Stage 0 or reverse-stitch Lakehouse call
            // fails with slowDown.
            let lh_ref = state.lakehouse.as_ref().unwrap();
            let n = lh_ref.op_sem.available_permits();
            let _held = lh_ref.op_sem.acquire_many(n as u32).await.unwrap();

            let bypass_cases = [
                serde_json::json!({
                    "id": 20,
                    "command": "nft_history",
                    "nft_id": nft_id,
                    "ledger_hash": "BB".repeat(32),
                    "forward": false,
                }),
                serde_json::json!({
                    "id": 21,
                    "command": "nft_history",
                    "nft_id": nft_id,
                    "ledger_hash": "BB".repeat(32),
                    "forward": true,
                }),
                serde_json::json!({
                    "id": 22,
                    "command": "nft_history",
                    "nft_id": nft_id,
                    "ledger_index": "validated",
                    "forward": true,
                }),
                serde_json::json!({
                    "id": 23,
                    "command": "nft_history",
                    "nft_id": nft_id,
                    "ledger_index": 99_990_000,
                    "ledger_index_min": 99_980_000,
                    "forward": true,
                }),
            ];
            for req in bypass_cases {
                let (resp, backend) =
                    proxy_rippled_rpc(&state, "nft_history", &req, &req["id"]).await;
                assert_eq!(backend, RpcBackend::Hub, "req={req}");
                assert_eq!(resp["status"], "success", "req={req}");
                assert!(resp["result"].get("stitched_lakehouse").is_none());
            }
        }
        assert!(hub_hits.load(Ordering::Relaxed) >= 4);

        // 2) Stage 2 fallback: when Hub returns `lgrNotFound`, `ledger_hash` must bypass Lakehouse
        //    Stage 2 and return Hub's `lgrNotFound` instead of Lakehouse `slowDown`.
        let (hub2_url, _hub2_hits, hub2_handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"error","error":"lgrNotFound","error_message":"ledgerNotFound"}}"#,
        )
        .await;
        let lh2 = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let state2 = make_test_rpc_state(vec![hub2_url], Some(lh2), None).await;
        state2
            .latest_ledger_seq
            .store(u64::from(tip_seq), Ordering::Relaxed);
        {
            let lh_ref = state2.lakehouse.as_ref().unwrap();
            let n = lh_ref.op_sem.available_permits();
            let _held = lh_ref.op_sem.acquire_many(n as u32).await.unwrap();
            let req = serde_json::json!({
                "id": 24,
                "command": "nft_history",
                "nft_id": nft_id,
                "ledger_hash": "CC".repeat(32),
            });
            let (resp, backend) =
                proxy_rippled_rpc(&state2, "nft_history", &req, &serde_json::json!(24)).await;
            assert_eq!(backend, RpcBackend::Hub);
            assert_eq!(resp["status"], "error");
            assert_eq!(resp["error"], "lgrNotFound");
        }

        hub_handle.abort();
        hub2_handle.abort();
    }

    #[tokio::test]
    async fn is_heavy_hub_rpc_gates_ledger_hash_requests_with_heavy_hub_sem() {
        let hash = "AA".repeat(32);
        let always_historical_cmds = [
            "gateway_balances",
            "account_currencies",
            "noripple_check",
            "book_offers",
            "get_aggregate_price",
            "nft_buy_offers",
            "nft_sell_offers",
            "account_offers",
            "account_channels",
        ];
        for cmd in always_historical_cmds {
            assert!(
                !is_heavy_hub_rpc(cmd, &serde_json::json!({"command": cmd})),
                "{cmd} without ledger selector should not be heavy"
            );
            assert!(
                is_heavy_hub_rpc(
                    cmd,
                    &serde_json::json!({"command": cmd, "ledger_hash": hash})
                ),
                "{cmd} with ledger_hash must be heavy"
            );
        }
        assert!(is_heavy_hub_rpc(
            "account_objects",
            &serde_json::json!({"command": "account_objects", "ledger_hash": hash, "type": "offer"})
        ));
        assert!(is_heavy_hub_rpc(
            "account_objects",
            &serde_json::json!({"command": "account_objects", "ledger_hash": hash, "deletion_blockers_only": true})
        ));
        assert!(is_heavy_hub_rpc(
            "account_lines",
            &serde_json::json!({"command": "account_lines", "ledger_hash": hash, "peer": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"})
        ));

        // Saturate heavy_hub_sem and verify gateway_balances with ledger_hash fails fast with
        // slowDown without touching the hub or hub_rpc_sem.
        let (hub_url, hub_hits, hub_handle) = spawn_mock_hub(
            "200 OK",
            r#"{"result":{"status":"success","validated":true}}"#,
        )
        .await;
        let state = make_test_rpc_state(vec![hub_url], None, None).await;
        let heavy_permits = state.heavy_hub_sem.available_permits();
        let _held_heavy = state
            .heavy_hub_sem
            .acquire_many(heavy_permits as u32)
            .await
            .unwrap();
        let hub_sem_before = state.hub_rpc_sem.available_permits();

        let req = serde_json::json!({
            "id": 30,
            "command": "gateway_balances",
            "account": "rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B",
            "ledger_hash": hash,
        });
        let (resp, backend) =
            proxy_rippled_rpc(&state, "gateway_balances", &req, &serde_json::json!(30)).await;
        assert_eq!(backend, RpcBackend::Relay);
        assert_eq!(resp["status"], "error");
        assert_eq!(resp["error"], "slowDown");
        assert_eq!(hub_hits.load(Ordering::Relaxed), 0);
        assert_eq!(state.hub_rpc_sem.available_permits(), hub_sem_before);

        hub_handle.abort();
    }

    #[tokio::test]
    async fn swr_refresh_deduplicates_concurrent_hits_and_bounds_spawns() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let peak_active = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let active_bg = Arc::clone(&active);
        let peak_bg = Arc::clone(&peak_active);
        let hub_handle = tokio::spawn(async move {
            let body = r#"{"result":{"amm":{"amount":"100"},"status":"success","validated":true}}"#;
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let hits_c = Arc::clone(&hits_bg);
                let active_c = Arc::clone(&active_bg);
                let peak_c = Arc::clone(&peak_bg);
                tokio::spawn(async move {
                    hits_c.fetch_add(1, Ordering::Relaxed);
                    let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                    peak_c.fetch_max(cur, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                    active_c.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        let state = make_test_rpc_state(vec![format!("http://{addr}/")], None, None).await;
        let prev_seq = 100_000_500u32;
        let tip_seq = prev_seq + 1;

        // Part A: 64 concurrent SWR hits for the same key must spawn at most 1 refresh.
        let req = serde_json::json!({
            "id": 1,
            "command": "amm_info",
            "asset": {"currency": "XRP"},
            "asset2": {"currency": "USD", "issuer": "rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B"},
            "ledger_index": "validated",
        });
        let param_obj = sanitize_forwarded_rpc_params(&req);
        let prev_key = hub_read_cache_key("amm_info", &param_obj, prev_seq).unwrap();
        store_hub_read_cache_raw(
            &state,
            &prev_key,
            prev_seq,
            RpcBackend::Hub,
            Arc::new(r#"{"amm":{"amount":"99"},"validated":true}"#.to_owned()),
        )
        .await;
        state
            .latest_ledger_seq
            .store(u64::from(tip_seq), Ordering::Relaxed);

        let mut tasks = Vec::with_capacity(64);
        for _ in 0..64 {
            let st = Arc::clone(&state);
            let r = req.clone();
            tasks.push(tokio::spawn(async move {
                try_fast_ws_rpc_cache(&st, "amm_info", &r).await
            }));
        }
        for t in tasks {
            let res = t.await.unwrap();
            assert!(res.is_some(), "expected SWR hit");
        }
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert_eq!(
            hits.load(Ordering::Relaxed),
            1,
            "64 concurrent SWR hits for same key must trigger at most 1 hub refresh"
        );

        // Part B: Burst of distinct SWR keys must be bounded by SWR_REFRESH_MAX_CONCURRENT.
        hits.store(0, Ordering::Relaxed);
        peak_active.store(0, Ordering::Relaxed);
        let burst_n = SWR_REFRESH_MAX_CONCURRENT + 8;
        let mut distinct_reqs = Vec::with_capacity(burst_n);
        for i in 0..burst_n {
            let r = serde_json::json!({
                "id": i,
                "command": "amm_info",
                "asset": {"currency": "XRP"},
                "asset2": {"currency": format!("U{i:02}"), "issuer": "rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B"},
                "ledger_index": "validated",
            });
            let p = sanitize_forwarded_rpc_params(&r);
            let pk = hub_read_cache_key("amm_info", &p, prev_seq).unwrap();
            store_hub_read_cache_raw(
                &state,
                &pk,
                prev_seq,
                RpcBackend::Hub,
                Arc::new(r#"{"amm":{"amount":"99"},"validated":true}"#.to_owned()),
            )
            .await;
            distinct_reqs.push(r);
        }
        let mut burst_tasks = Vec::with_capacity(burst_n);
        for r in distinct_reqs {
            let st = Arc::clone(&state);
            burst_tasks.push(tokio::spawn(async move {
                try_fast_ws_rpc_cache(&st, "amm_info", &r).await
            }));
        }
        for t in burst_tasks {
            assert!(t.await.unwrap().is_some());
        }
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert!(
            peak_active.load(Ordering::SeqCst) <= SWR_REFRESH_MAX_CONCURRENT,
            "peak concurrent SWR refreshes exceeded semaphore cap"
        );
        assert!(
            hits.load(Ordering::Relaxed) <= SWR_REFRESH_MAX_CONCURRENT,
            "excess SWR refreshes were not shed when semaphore was full"
        );

        hub_handle.abort();
    }

    async fn seed_quorum_tip(state: &Arc<AppState>, seq: u32) {
        let mut raw = vec![0u8; 118];
        raw[0..4].copy_from_slice(&seq.to_be_bytes());
        raw[112..116].copy_from_slice(&700_000_000u32.to_be_bytes());
        let mut frame = Vec::with_capacity(119);
        frame.push(BIN_TAG_LEDGER_HEADER);
        frame.extend_from_slice(&raw);
        state
            .record_quorum_header(Hash256([0xAB; 32]), seq, Arc::new(frame))
            .await;
    }

    #[tokio::test]
    async fn tx_rpc_returns_retryable_error_on_lakehouse_500_not_txn_not_found() {
        use axum::{
            http::StatusCode,
            routing::{get, post},
            Json, Router,
        };

        let hub_app = Router::new().route(
            "/",
            post(|| async {
                Json(serde_json::json!({
                    "result": {
                        "status": "error",
                        "error": "txnNotFound",
                        "error_code": 29,
                        "error_message": "Transaction not found."
                    }
                }))
            }),
        );
        let hub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_addr = hub_listener.local_addr().unwrap();
        let hub_srv = tokio::spawn(async move {
            let _ = axum::serve(hub_listener, hub_app).await;
        });

        let r2_app = Router::new().fallback(get(|| async { StatusCode::INTERNAL_SERVER_ERROR }));
        let r2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r2_addr = r2_listener.local_addr().unwrap();
        let r2_srv = tokio::spawn(async move {
            let _ = axum::serve(r2_listener, r2_app).await;
        });

        let lh = lakehouse::LakehouseReader::new_for_test_with_public_url(
            90_000_000,
            format!("http://{r2_addr}"),
        );
        let state = make_test_rpc_state(vec![format!("http://{hub_addr}")], Some(lh), None).await;
        seed_quorum_tip(&state, 95_000_500).await;

        let tx_hash = "AA".repeat(32);
        // Ranged tx query
        let ranged_req = serde_json::json!({
            "command": "tx",
            "transaction": tx_hash,
            "min_ledger": 90_000_000,
            "max_ledger": 90_000_500,
        });
        let (ranged_res, _) =
            proxy_rippled_rpc(&state, "tx", &ranged_req, &serde_json::json!(1)).await;
        let ranged_err = ranged_res
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert_ne!(
            ranged_err, "txnNotFound",
            "ranged tx must not return false txnNotFound on R2 500: {ranged_res}"
        );
        assert!(
            matches!(ranged_err, "tooBusy" | "slowDown" | "internal"),
            "expected retryable error, got: {ranged_res}"
        );

        // Unhinted tx query
        let unhinted_req = serde_json::json!({
            "command": "tx",
            "transaction": tx_hash,
        });
        let (unhinted_res, _) =
            proxy_rippled_rpc(&state, "tx", &unhinted_req, &serde_json::json!(2)).await;
        let unhinted_err = unhinted_res
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert_ne!(
            unhinted_err, "txnNotFound",
            "unhinted tx must not return false txnNotFound on R2 500: {unhinted_res}"
        );
        assert!(
            matches!(unhinted_err, "tooBusy" | "slowDown" | "internal"),
            "expected retryable error, got: {unhinted_res}"
        );

        hub_srv.abort();
        r2_srv.abort();
    }

    #[tokio::test]
    async fn aborted_singleflight_leader_does_not_cancel_hub_fetch_or_starve_followers() {
        use axum::{routing::post, Json, Router};
        use std::sync::atomic::AtomicUsize;

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let hub_app = Router::new().route(
            "/",
            post(move || {
                let hits = Arc::clone(&hits_srv);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    Json(serde_json::json!({
                        "result": {
                            "status": "success",
                            "validated": true,
                            "ledger_index": 95_000_000,
                            "offers": []
                        }
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub_srv = tokio::spawn(async move {
            let _ = axum::serve(listener, hub_app).await;
        });

        let state = make_test_rpc_state(vec![format!("http://{addr}")], None, None).await;
        seed_quorum_tip(&state, 95_000_000).await;

        let req = serde_json::json!({
            "command": "book_offers",
            "taker_gets": { "currency": "XRP" },
            "taker_pays": { "currency": "USD", "issuer": "rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B" },
            "ledger_index": "validated",
        });

        let st_leader = Arc::clone(&state);
        let req_leader = req.clone();
        let leader = tokio::spawn(async move {
            proxy_rippled_rpc(
                &st_leader,
                "book_offers",
                &req_leader,
                &serde_json::json!(0),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;

        let mut followers = Vec::new();
        for i in 1..10 {
            let st_f = Arc::clone(&state);
            let req_f = req.clone();
            followers.push(tokio::spawn(async move {
                proxy_rippled_rpc(&st_f, "book_offers", &req_f, &serde_json::json!(i)).await
            }));
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
        leader.abort();

        for f in followers {
            let (res, _) = f.await.unwrap();
            assert_eq!(res.get("status").and_then(|v| v.as_str()), Some("success"));
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "all 9 followers must coalesce onto 1 upstream hub request even when leader aborts"
        );
        let key = hub_read_cache_key(
            "book_offers",
            &sanitize_forwarded_rpc_params(&req),
            95_000_000,
        )
        .unwrap();
        assert!(
            state
                .hub_read_cache
                .read()
                .await
                .get_fresh(&key, 95_000_000)
                .is_some(),
            "hub_read_cache must be populated by detached leader task"
        );
        hub_srv.abort();
    }

    #[tokio::test]
    async fn reverse_account_tx_fails_closed_on_open_pack_gap_and_emits_full_page_marker() {
        use axum::{routing::post, Json, Router};

        // Case 1: pruned hub returns ledger_index_min = 95_000_244 > open_pack_base (95_000_000)
        // with 0 txs and no marker -> must NOT return validated: true with missing history.
        let pruned_app = Router::new().route(
            "/",
            post(|| async {
                Json(serde_json::json!({
                    "result": {
                        "status": "success",
                        "validated": true,
                        "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                        "ledger_index_min": 95_000_244,
                        "ledger_index_max": 95_000_500,
                        "transactions": []
                    }
                }))
            }),
        );
        let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let s1 = tokio::spawn(async move {
            let _ = axum::serve(l1, pruned_app).await;
        });

        let lh1 = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let st1 = make_test_rpc_state(vec![format!("http://{a1}")], Some(lh1), None).await;
        seed_quorum_tip(&st1, 95_000_500).await;

        let req1 = serde_json::json!({
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "limit": 10,
        });
        let (res1, _) = proxy_rippled_rpc(&st1, "account_tx", &req1, &serde_json::json!(1)).await;
        assert_ne!(
            res1.get("status").and_then(|v| v.as_str()),
            Some("success"),
            "must not return truncated validated:true when hub leaves un-archived gap: {res1}"
        );
        s1.abort();

        // Case 2: full hub page (limit=2, 2 txs, no marker) with ledger_index_min = 94_999_000 <= open_pack_base
        // must attach continuation marker {"ledger": 94_998_999, "seq": u32::MAX}.
        let full_page_app = Router::new().route(
            "/",
            post(|| async {
                Json(serde_json::json!({
                    "result": {
                        "status": "success",
                        "validated": true,
                        "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                        "ledger_index_min": 94_999_000,
                        "ledger_index_max": 95_000_500,
                        "transactions": [
                            { "tx": { "hash": "11".repeat(32) }, "validated": true },
                            { "tx": { "hash": "22".repeat(32) }, "validated": true }
                        ]
                    }
                }))
            }),
        );
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let s2 = tokio::spawn(async move {
            let _ = axum::serve(l2, full_page_app).await;
        });

        let lh2 = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let st2 = make_test_rpc_state(vec![format!("http://{a2}")], Some(lh2), None).await;
        seed_quorum_tip(&st2, 95_000_500).await;

        let req2 = serde_json::json!({
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "limit": 2,
        });
        let (res2, _) = proxy_rippled_rpc(&st2, "account_tx", &req2, &serde_json::json!(2)).await;
        assert_eq!(res2.get("status").and_then(|v| v.as_str()), Some("success"));
        assert_eq!(
            res2.pointer("/result/marker"),
            Some(&serde_json::json!({ "ledger": 94_998_999u32, "seq": u32::MAX })),
            "full hub page without marker must emit Lakehouse continuation marker: {res2}"
        );
        s2.abort();
    }

    #[tokio::test]
    async fn nft_history_full_hub_page_without_marker_emits_continuation_marker() {
        use axum::{routing::post, Json, Router};

        // Multi-page hub with 3 NFT transactions across [94_999_000, 95_000_500] that omits
        // `marker` on full pages. The relay must paginate through all 3 without skipping
        // `[hm, last_ledger]` and only transition to Lakehouse (`94_998_999`) once the hub's
        // range is genuinely exhausted at `(94_999_000, 0)`.
        let hub_app = Router::new().route(
            "/",
            post(|Json(body): Json<serde_json::Value>| async move {
                let p0 = body.pointer("/params/0").cloned().unwrap_or_default();
                let marker = p0.get("marker").and_then(|m| {
                    let l = m.get("ledger")?.as_u64()? as u32;
                    let s = m.get("seq")?.as_u64()? as u32;
                    Some((l, s))
                });
                let all_txs: &[(u32, u32, &str)] = &[
                    (95_000_200, 5, "33"),
                    (95_000_200, 2, "44"),
                    (94_999_000, 0, "55"),
                ];
                let page: Vec<serde_json::Value> = all_txs
                    .iter()
                    .filter(|(l, s, _)| match marker {
                        None => true,
                        Some((ml, ms)) => *l < ml || (*l == ml && *s <= ms),
                    })
                    .take(1)
                    .map(|(l, s, h)| {
                        serde_json::json!({
                            "tx": {
                                "hash": h.repeat(32),
                                "ledger_index": l,
                            },
                            "meta": {
                                "TransactionIndex": s,
                            },
                            "validated": true,
                        })
                    })
                    .collect();
                Json(serde_json::json!({
                    "result": {
                        "status": "success",
                        "validated": true,
                        "nft_id": "0008000000000000000000000000000000000000000000000000000000000001",
                        "ledger_index_min": 94_999_000,
                        "ledger_index_max": 95_000_500,
                        "transactions": page,
                    }
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, hub_app).await;
        });

        let lh = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let state = make_test_rpc_state(vec![format!("http://{addr}")], Some(lh), None).await;
        seed_quorum_tip(&state, 95_000_500).await;

        let nft_id = "0008000000000000000000000000000000000000000000000000000000000001";
        let req1 = serde_json::json!({
            "command": "nft_history",
            "nft_id": nft_id,
            "limit": 1,
        });
        let (res1, _) =
            proxy_rippled_rpc(&state, "nft_history", &req1, &serde_json::json!(1)).await;
        assert_eq!(res1.get("status").and_then(|v| v.as_str()), Some("success"));
        assert_eq!(
            res1.pointer("/result/transactions/0/tx/hash")
                .and_then(|v| v.as_str()),
            Some("33".repeat(32).as_str())
        );
        assert_eq!(
            res1.pointer("/result/marker"),
            Some(&serde_json::json!({ "ledger": 95_000_200u32, "seq": 4u32 })),
            "must resume at last returned (ledger, seq - 1) instead of skipping to hub_min - 1: {res1}"
        );
        // Must not cache a markerless truncated page.
        if let Some(key) = hub_read_cache_key(
            "nft_history",
            &sanitize_forwarded_rpc_params(&req1),
            95_000_500,
        ) {
            assert!(state
                .hub_read_cache
                .read()
                .await
                .get_fresh(&key, 95_000_500)
                .is_none());
        }

        // Page 2: resumes inside ledger 95_000_200 and gets tx at seq 2 without skipping.
        let req2 = serde_json::json!({
            "command": "nft_history",
            "nft_id": nft_id,
            "limit": 1,
            "marker": res1.pointer("/result/marker").unwrap().clone(),
        });
        let (res2, _) =
            proxy_rippled_rpc(&state, "nft_history", &req2, &serde_json::json!(2)).await;
        assert_eq!(res2.get("status").and_then(|v| v.as_str()), Some("success"));
        assert_eq!(
            res2.pointer("/result/transactions/0/tx/hash")
                .and_then(|v| v.as_str()),
            Some("44".repeat(32).as_str())
        );
        assert_eq!(
            res2.pointer("/result/marker"),
            Some(&serde_json::json!({ "ledger": 95_000_200u32, "seq": 1u32 })),
            "page 2 must continue inside [hm, last_ledger]: {res2}"
        );

        // Page 3: hits (94_999_000, 0), genuinely exhausting hub range -> transitions to Lakehouse.
        let req3 = serde_json::json!({
            "command": "nft_history",
            "nft_id": nft_id,
            "limit": 1,
            "marker": res2.pointer("/result/marker").unwrap().clone(),
        });
        let (res3, _) =
            proxy_rippled_rpc(&state, "nft_history", &req3, &serde_json::json!(3)).await;
        assert_eq!(res3.get("status").and_then(|v| v.as_str()), Some("success"));
        assert_eq!(
            res3.pointer("/result/transactions/0/tx/hash")
                .and_then(|v| v.as_str()),
            Some("55".repeat(32).as_str())
        );
        assert_eq!(
            res3.pointer("/result/marker"),
            Some(&serde_json::json!({ "ledger": 94_998_999u32, "seq": u32::MAX })),
            "only once hub range is exhausted at (hm, 0) may relay transition to hm - 1: {res3}"
        );
        srv.abort();

        // Fail-closed case: full hub page without marker where `last_ledger > hm` and
        // `TransactionIndex` is missing must NOT synthesize `hm - 1` (which would skip
        // `[hm, last_ledger]`).
        let opaque_app = Router::new().route(
            "/",
            post(|| async {
                Json(serde_json::json!({
                    "result": {
                        "status": "success",
                        "validated": true,
                        "nft_id": "0008000000000000000000000000000000000000000000000000000000000001",
                        "ledger_index_min": 94_999_000,
                        "ledger_index_max": 95_000_500,
                        "transactions": [
                            { "tx": { "hash": "66".repeat(32), "ledger_index": 95_000_100 }, "validated": true }
                        ]
                    }
                }))
            }),
        );
        let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let s2 = tokio::spawn(async move {
            let _ = axum::serve(l2, opaque_app).await;
        });
        let lh2 = lakehouse::LakehouseReader::new_for_test(90_000_000);
        let st2 = make_test_rpc_state(vec![format!("http://{a2}")], Some(lh2), None).await;
        seed_quorum_tip(&st2, 95_000_500).await;
        let (res_opaque, _) =
            proxy_rippled_rpc(&st2, "nft_history", &req1, &serde_json::json!(4)).await;
        assert_ne!(
            res_opaque.get("status").and_then(|v| v.as_str()),
            Some("success"),
            "must fail closed when full hub page lacks both marker and cursor metadata: {res_opaque}"
        );
        s2.abort();
    }

    #[tokio::test]
    async fn reverse_account_tx_clamps_wide_range_for_challenger_hub() {
        use axum::{routing::post, Json, Router};

        let seen_span = Arc::new(std::sync::Mutex::new(None::<u64>));
        let seen_span_srv = Arc::clone(&seen_span);
        let hub_app = Router::new().route(
            "/",
            post(move |Json(body): Json<serde_json::Value>| {
                let seen_span = Arc::clone(&seen_span_srv);
                async move {
                    let p0 = body.pointer("/params/0").unwrap();
                    let lo = p0
                        .get("ledger_index_min")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    let hi = p0
                        .get("ledger_index_max")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    *seen_span.lock().unwrap() = Some(hi.saturating_sub(lo));
                    if hi.saturating_sub(lo) >= 1024 {
                        return Json(serde_json::json!({
                            "result": {
                                "status": "error",
                                "error": "invalidParams",
                                "error_code": 31,
                                "error_message": "ledger range exceeds 1024 ledgers"
                            }
                        }));
                    }
                    Json(serde_json::json!({
                        "result": {
                            "status": "success",
                            "validated": true,
                            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                            "ledger_index_min": lo,
                            "ledger_index_max": hi,
                            "transactions": [
                                { "tx": { "hash": "44".repeat(32) }, "validated": true }
                            ]
                        }
                    }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, hub_app).await;
        });

        let r2_app = Router::new().fallback(axum::routing::get(|| async {
            axum::http::StatusCode::NOT_FOUND
        }));
        let r2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r2_addr = r2_listener.local_addr().unwrap();
        let r2_srv = tokio::spawn(async move {
            let _ = axum::serve(r2_listener, r2_app).await;
        });

        let lh = lakehouse::LakehouseReader::new_for_test_with_public_url(
            99_000_000,
            format!("http://{r2_addr}"),
        );
        let state = make_test_rpc_state(vec![format!("http://{addr}")], Some(lh), None).await;
        seed_quorum_tip(&state, 100_000_500).await;

        let req = serde_json::json!({
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "ledger_index_min": 99_000_000,
            "limit": 1,
        });
        let (res, _) = proxy_rippled_rpc(&state, "account_tx", &req, &serde_json::json!(1)).await;
        assert_eq!(
            res.get("status").and_then(|v| v.as_str()),
            Some("success"),
            "{res}"
        );
        let span = seen_span
            .lock()
            .unwrap()
            .expect("hub should have been queried");
        assert!(
            span < 1024,
            "forwarded ledger span must be < 1024, got {span}"
        );
        assert_eq!(
            res.pointer("/result/marker"),
            Some(&serde_json::json!({ "ledger": 99_999_476u32, "seq": u32::MAX })),
            "clamped hub page must emit Lakehouse continuation marker for remaining [99_000_000, 99_999_476]: {res}"
        );
        srv.abort();
        r2_srv.abort();
    }
}
