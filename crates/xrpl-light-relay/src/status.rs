//! Health, metrics and validator list HTTP endpoints.

use super::*;

pub(super) async fn health_handler(
    req_headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
) -> Response {
    let (client_ip, _) = extract_client_ip_with_edge(
        &req_headers,
        addr.ip(),
        state.config.trust_cf_headers,
        state.config.edge_secret.as_deref(),
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if state.is_ip_banned(client_ip).await {
        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("120"));
        return (
            StatusCode::TOO_MANY_REQUESTS,
            headers,
            r#"{"error":"temporarily banned due to abusive traffic"}"#,
        )
            .into_response();
    }
    if !state.check_rpc_rate_limit(client_ip).await {
        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("120"));
        return (
            StatusCode::TOO_MANY_REQUESTS,
            headers,
            r#"{"error":"rate limit exceeded"}"#,
        )
            .into_response();
    }

    if let Some(cached) = {
        let guard = state.cached_health.read().await;
        guard
            .as_ref()
            .filter(|(ts, _)| ts.elapsed() < Duration::from_secs(1))
            .map(|(_, body)| body.clone())
    } {
        state.consume_bandwidth(cached.len()).await;
        return (StatusCode::OK, headers, cached).into_response();
    }

    let peers = state.overlay.peers().await;
    let latest = state.latest_ledger_seq.load(Ordering::Relaxed);
    let discovered = state.discovered_peers.lock().await.len();
    let unique_ips = state.active_per_ip.lock().map(|m| m.len()).unwrap_or(0);
    let (unl_validators, quorum_required) = {
        let ev = state.edge_verifier.read().await;
        (ev.unl_count(), ev.quorum_required())
    };
    let active_bans = {
        let now = Instant::now();
        state
            .banned_ips
            .lock()
            .await
            .values()
            .filter(|&&until| until > now)
            .count()
    };
    let lakehouse_json = match &state.lakehouse {
        Some(lh) => {
            let s = lh.metrics_snapshot().await;
            let total_footer = s.footer_cache_hits + s.footer_cache_misses;
            let hit_ratio = if total_footer > 0 {
                (s.footer_cache_hits as f64) / (total_footer as f64)
            } else {
                0.0
            };
            serde_json::json!({
                "enabled": true,
                "r2_requests": s.r2_requests,
                "r2_errors": s.r2_errors,
                "r2_bytes_read": s.r2_bytes_read,
                "footer_cache_hits": s.footer_cache_hits,
                "footer_cache_misses": s.footer_cache_misses,
                "footer_cache_hit_ratio": hit_ratio,
                "footer_cache_entries": s.footer_cache_entries,
                "ledgers_decoded": s.ledgers_decoded,
                "tx_lookups": s.tx_lookups,
                "account_tx_lookups": s.account_tx_lookups,
            })
        }
        None => serde_json::json!({ "enabled": false }),
    };
    let body = serde_json::json!({
        "status": "ok",
        "network": state.config.network.as_str(),
        "peers": peers.len(),
        "peers_connected": peers.len(),
        "discovered_peers": discovered,
        "unl_validators": unl_validators,
        "quorum_required": quorum_required,
        "clients": state.active_clients.load(Ordering::Relaxed),
        "compact_clients": state.compact_clients.load(Ordering::Relaxed),
        "mesh_clients": state.mesh_clients.load(Ordering::Relaxed),
        "mesh_connections_total": state.mesh_connections_total.load(Ordering::Relaxed),
        "edge_auth_enabled": state.config.edge_secret.is_some(),
        "unique_client_ips": unique_ips,
        "max_clients": state.config.max_clients,
        "max_clients_per_ip": state.config.max_clients_per_ip,
        "validations_relayed": state.validations_relayed.load(Ordering::Relaxed),
        "proposals_relayed": state.proposals_relayed.load(Ordering::Relaxed),
        "non_unl_filtered": state.non_unl_filtered.load(Ordering::Relaxed),
        "relay_version": env!("CARGO_PKG_VERSION"),
        "proofs_served": state.proofs_served.load(Ordering::Relaxed),
        "bytes_served_total": state.bytes_served_total.load(Ordering::Relaxed),
        "max_bandwidth_mbps": state.config.max_bandwidth_mbps,
        "proof_cache_hits": state.proof_cache_hits.load(Ordering::Relaxed),
        "proof_coalesced": state.proof_coalesced.load(Ordering::Relaxed),
        "rejected_connections": state.rejected_connections.load(Ordering::Relaxed),
        "rejected_by_reason": {
            "origin_denied": state.reject_counters.origin_denied.load(Ordering::Relaxed),
            "ip_banned": state.reject_counters.ip_banned.load(Ordering::Relaxed),
            "connect_rate_limit": state.reject_counters.connect_rate_limit.load(Ordering::Relaxed),
            "per_ip_cap": state.reject_counters.per_ip_cap.load(Ordering::Relaxed),
            "global_cap": state.reject_counters.global_cap.load(Ordering::Relaxed),
        },
        "rate_limited_requests": state.rate_limited_requests.load(Ordering::Relaxed),
        "banned_ips": active_bans,
        "rpc_telemetry": state.rpc_telemetry.snapshot(),
        "lakehouse": lakehouse_json,
        "latest_ledger_seq": if latest > 0 { Some(latest) } else { None },
        "unl_cached": state.cached_unl.read().await.is_some(),
        "uptime_secs": state.started_at.elapsed().as_secs(),
    });
    let body_bytes = axum::body::Bytes::from(body.to_string());
    *state.cached_health.write().await = Some((Instant::now(), body_bytes.clone()));
    state.consume_bandwidth(body_bytes.len()).await;
    (StatusCode::OK, headers, body_bytes).into_response()
}

fn is_internal_metrics_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() || v4.is_link_local() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                let o = mapped.octets();
                return mapped.is_loopback()
                    || mapped.is_private()
                    || mapped.is_link_local()
                    || (o[0] == 100 && (o[1] & 0xc0) == 64);
            }
            let seg0 = v6.segments()[0];
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn read_process_rss_and_fds() -> (Option<u64>, Option<usize>) {
    let rss = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
        })
        .map(|pages| pages * 4096);
    let fds = std::fs::read_dir("/proc/self/fd").ok().map(|rd| rd.count());
    (rss, fds)
}

pub(super) fn is_metrics_access_allowed(headers: &HeaderMap, peer_ip: IpAddr) -> bool {
    // Require an internal/private/Tailscale/loopback peer IP with NO public forwarding headers.
    // Never accept X-Challenger-Edge-Key / X-Challenger-Edge for `/metrics` when forwarded
    // from the public internet (e.g. via Cloudflare Worker).
    let forwarded_public = headers.contains_key("cf-connecting-ip")
        || headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-challenger-client-ip")
        || headers.contains_key("true-client-ip")
        || headers.contains_key("forwarded");
    !forwarded_public && is_internal_metrics_ip(peer_ip)
}

pub(super) async fn metrics_handler(
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
) -> Response {
    use std::fmt::Write as _;

    if !is_metrics_access_allowed(&headers, addr.ip()) {
        return (StatusCode::FORBIDDEN, "metrics access denied").into_response();
    }

    let peers_connected = state.overlay.peers().await.len();
    let discovered = state.discovered_peers.lock().await.len();
    let latest = state.latest_ledger_seq.load(Ordering::Relaxed);
    let unique_ips = state.active_per_ip.lock().map(|m| m.len()).unwrap_or(0);
    let (unl_validators, quorum_required) = {
        let ev = state.edge_verifier.read().await;
        (ev.unl_count(), ev.quorum_required())
    };
    let active_bans = {
        let now = Instant::now();
        state
            .banned_ips
            .lock()
            .await
            .values()
            .filter(|&&until| until > now)
            .count()
    };

    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# HELP challenger_relay_uptime_seconds Relay process uptime in seconds"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_uptime_seconds gauge");
    let _ = writeln!(
        out,
        "challenger_relay_uptime_seconds {}",
        state.started_at.elapsed().as_secs()
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_latest_ledger_seq Latest quorum-validated ledger sequence"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_latest_ledger_seq gauge");
    let _ = writeln!(out, "challenger_relay_latest_ledger_seq {latest}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_peers_connected Active XRPL overlay peers"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_peers_connected gauge");
    let _ = writeln!(out, "challenger_relay_peers_connected {peers_connected}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_peers_discovered Discovered overlay peer candidates"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_peers_discovered gauge");
    let _ = writeln!(out, "challenger_relay_peers_discovered {discovered}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_unl_validators Active UNL validator count"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_unl_validators gauge");
    let _ = writeln!(out, "challenger_relay_unl_validators {unl_validators}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_quorum_required Required UNL validation quorum"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_quorum_required gauge");
    let _ = writeln!(out, "challenger_relay_quorum_required {quorum_required}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_clients_active Active WebSocket clients by mode"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_clients_active gauge");
    let _ = writeln!(
        out,
        "challenger_relay_clients_active{{type=\"total\"}} {}",
        state.active_clients.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "challenger_relay_clients_active{{type=\"compact\"}} {}",
        state.compact_clients.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "challenger_relay_clients_active{{type=\"mesh\"}} {}",
        state.mesh_clients.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_unique_client_ips Active unique client IPs"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_unique_client_ips gauge");
    let _ = writeln!(out, "challenger_relay_unique_client_ips {unique_ips}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_clients_max Configured maximum concurrent clients"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_clients_max gauge");
    let _ = writeln!(
        out,
        "challenger_relay_clients_max {}",
        state.config.max_clients
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_mesh_connections_total Total edge-routed mesh connections"
    );
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_mesh_connections_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_mesh_connections_total {}",
        state.mesh_connections_total.load(Ordering::Relaxed)
    );

    let _ = writeln!(out, "# HELP challenger_relay_rejected_connections_total Rejected WebSocket connections by reason");
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_rejected_connections_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_rejected_connections_total{{reason=\"origin_denied\"}} {}",
        state.reject_counters.origin_denied.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "challenger_relay_rejected_connections_total{{reason=\"ip_banned\"}} {}",
        state.reject_counters.ip_banned.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "challenger_relay_rejected_connections_total{{reason=\"connect_rate_limit\"}} {}",
        state
            .reject_counters
            .connect_rate_limit
            .load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "challenger_relay_rejected_connections_total{{reason=\"per_ip_cap\"}} {}",
        state.reject_counters.per_ip_cap.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "challenger_relay_rejected_connections_total{{reason=\"global_cap\"}} {}",
        state.reject_counters.global_cap.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_rate_limited_requests_total Total rate-limited requests"
    );
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_rate_limited_requests_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_rate_limited_requests_total {}",
        state.rate_limited_requests.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_banned_ips_active Currently banned IP count"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_banned_ips_active gauge");
    let _ = writeln!(out, "challenger_relay_banned_ips_active {active_bans}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_validations_relayed_total Total UNL validations relayed"
    );
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_validations_relayed_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_validations_relayed_total {}",
        state.validations_relayed.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_proposals_relayed_total Total consensus proposals relayed"
    );
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_proposals_relayed_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_proposals_relayed_total {}",
        state.proposals_relayed.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_non_unl_filtered_total Total non-UNL messages filtered"
    );
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_non_unl_filtered_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_non_unl_filtered_total {}",
        state.non_unl_filtered.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_proofs_served_total Total Merkle proofs served"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_proofs_served_total counter");
    let _ = writeln!(
        out,
        "challenger_relay_proofs_served_total {}",
        state.proofs_served.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# HELP challenger_relay_bytes_served_total Total HTTP and WebSocket response bytes served"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_bytes_served_total counter");
    let _ = writeln!(
        out,
        "challenger_relay_bytes_served_total {}",
        state.bytes_served_total.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_proof_cache_hits_total Total Merkle proof cache hits"
    );
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_proof_cache_hits_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_proof_cache_hits_total {}",
        state.proof_cache_hits.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_proof_coalesced_total Total coalesced Merkle proof requests"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_proof_coalesced_total counter");
    let _ = writeln!(
        out,
        "challenger_relay_proof_coalesced_total {}",
        state.proof_coalesced.load(Ordering::Relaxed)
    );

    state.rpc_telemetry.write_prometheus(&mut out);

    if let Some(lh) = &state.lakehouse {
        let s = lh.metrics_snapshot().await;
        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_r2_requests_total Total R2 GET/Range-GET requests"
        );
        let _ = writeln!(out, "# TYPE challenger_lakehouse_r2_requests_total counter");
        let _ = writeln!(
            out,
            "challenger_lakehouse_r2_requests_total {}",
            s.r2_requests
        );

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_r2_errors_total Total failed R2 requests"
        );
        let _ = writeln!(out, "# TYPE challenger_lakehouse_r2_errors_total counter");
        let _ = writeln!(out, "challenger_lakehouse_r2_errors_total {}", s.r2_errors);

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_r2_bytes_read_total Total bytes read from R2"
        );
        let _ = writeln!(
            out,
            "# TYPE challenger_lakehouse_r2_bytes_read_total counter"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_r2_bytes_read_total {}",
            s.r2_bytes_read
        );

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_footer_cache_hits_total CHALPACK footer cache hits"
        );
        let _ = writeln!(
            out,
            "# TYPE challenger_lakehouse_footer_cache_hits_total counter"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_footer_cache_hits_total {}",
            s.footer_cache_hits
        );

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_footer_cache_misses_total CHALPACK footer cache misses"
        );
        let _ = writeln!(
            out,
            "# TYPE challenger_lakehouse_footer_cache_misses_total counter"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_footer_cache_misses_total {}",
            s.footer_cache_misses
        );

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_footer_cache_entries Cached CHALPACK footers"
        );
        let _ = writeln!(
            out,
            "# TYPE challenger_lakehouse_footer_cache_entries gauge"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_footer_cache_entries {}",
            s.footer_cache_entries
        );

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_ledgers_decoded_total Historical ledgers decoded from R2"
        );
        let _ = writeln!(
            out,
            "# TYPE challenger_lakehouse_ledgers_decoded_total counter"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_ledgers_decoded_total {}",
            s.ledgers_decoded
        );

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_tx_lookups_total Historical tx index lookups"
        );
        let _ = writeln!(out, "# TYPE challenger_lakehouse_tx_lookups_total counter");
        let _ = writeln!(
            out,
            "challenger_lakehouse_tx_lookups_total {}",
            s.tx_lookups
        );

        let _ = writeln!(out, "# HELP challenger_lakehouse_account_tx_lookups_total Historical account_tx bitmap lookups");
        let _ = writeln!(
            out,
            "# TYPE challenger_lakehouse_account_tx_lookups_total counter"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_account_tx_lookups_total {}",
            s.account_tx_lookups
        );

        let _ = writeln!(out, "# HELP challenger_lakehouse_r2_duration_ms R2 GET/Range-GET latency histogram in milliseconds");
        let _ = writeln!(out, "# TYPE challenger_lakehouse_r2_duration_ms histogram");
        let mut cum = 0u64;
        for (i, &le) in lakehouse::R2_LATENCY_BUCKETS_MS.iter().enumerate() {
            cum += s.r2_latency_buckets[i];
            let _ = writeln!(
                out,
                "challenger_lakehouse_r2_duration_ms_bucket{{le=\"{le}\"}} {cum}"
            );
        }
        cum += s.r2_latency_buckets[lakehouse::R2_LATENCY_BUCKETS_MS.len()];
        let _ = writeln!(
            out,
            "challenger_lakehouse_r2_duration_ms_bucket{{le=\"+Inf\"}} {cum}"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_r2_duration_ms_sum {}",
            s.r2_latency_ms_sum
        );
        let _ = writeln!(out, "challenger_lakehouse_r2_duration_ms_count {cum}");
    }

    let (rss, fds) = tokio::task::spawn_blocking(read_process_rss_and_fds)
        .await
        .unwrap_or((None, None));
    if let Some(rss_bytes) = rss {
        let _ = writeln!(
            out,
            "# HELP challenger_process_resident_memory_bytes Process resident set size in bytes"
        );
        let _ = writeln!(out, "# TYPE challenger_process_resident_memory_bytes gauge");
        let _ = writeln!(out, "challenger_process_resident_memory_bytes {rss_bytes}");
    }
    if let Some(fd_count) = fds {
        let _ = writeln!(
            out,
            "# HELP challenger_process_open_fds Open file descriptors"
        );
        let _ = writeln!(out, "# TYPE challenger_process_open_fds gauge");
        let _ = writeln!(out, "challenger_process_open_fds {fd_count}");
    }

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    (StatusCode::OK, resp_headers, out).into_response()
}

pub(super) async fn unl_handler(
    req_headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
) -> Response {
    let (client_ip, _) = extract_client_ip_with_edge(
        &req_headers,
        addr.ip(),
        state.config.trust_cf_headers,
        state.config.edge_secret.as_deref(),
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if state.is_ip_banned(client_ip).await {
        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("120"));
        return (
            StatusCode::TOO_MANY_REQUESTS,
            headers,
            r#"{"error":"temporarily banned due to abusive traffic"}"#,
        )
            .into_response();
    }
    if !state.check_rpc_rate_limit(client_ip).await {
        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("120"));
        return (
            StatusCode::TOO_MANY_REQUESTS,
            headers,
            r#"{"error":"rate limit exceeded"}"#,
        )
            .into_response();
    }

    if let Some(body) = state.cached_unl.read().await.clone() {
        state.consume_bandwidth(body.len()).await;
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=60, s-maxage=120"),
        );
        return (StatusCode::OK, headers, body).into_response();
    }
    headers.insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (
        StatusCode::SERVICE_UNAVAILABLE,
        headers,
        serde_json::json!({ "error": "UNL not cached yet; retry shortly" }).to_string(),
    )
        .into_response()
}
