//! Optional mini-Jev System-1 decision plugin (`--features decider`).
//! Zero-sized no-op when the `decider` feature is disabled.

use std::net::SocketAddr;
use std::path::Path;
use xrpl_overlay::{PeerId, PeerInfo};

#[cfg(feature = "decider")]
use std::{
    collections::HashMap,
    net::IpAddr,
    path::PathBuf,
    time::{Duration, Instant},
};
#[cfg(feature = "decider")]
use tracing::{debug, info};
#[cfg(feature = "decider")]
use xrpl_decider::{CompactionFeatures, MiniJevDecider, PeerAction, PeerFeatures};
#[cfg(feature = "decider")]
use xrpl_overlay::{PeerDirection, TrackingState};

#[cfg(feature = "decider")]
const MIN_PEERS_FOR_EVICTION: usize = 8;
#[cfg(feature = "decider")]
const MIN_TENURE: Duration = Duration::from_secs(300);
#[cfg(feature = "decider")]
const EVICTION_COOLDOWN: Duration = Duration::from_secs(300);
#[cfg(feature = "decider")]
const MIN_EVICT_CONFIDENCE: f32 = 0.65;
#[cfg(feature = "decider")]
const MIN_KEEP_CONFIDENCE: f32 = 0.85;
#[cfg(feature = "decider")]
const MAX_PREFERRED_PEERS: usize = 8;

pub(crate) struct DeciderPlugin {
    #[cfg(feature = "decider")]
    model: MiniJevDecider,
    #[cfg(feature = "decider")]
    peer_stats: HashMap<PeerId, (Instant, u64)>,
    #[cfg(feature = "decider")]
    preferred_peers: Vec<SocketAddr>,
    #[cfg(feature = "decider")]
    persist_path: Option<PathBuf>,
    #[cfg(feature = "decider")]
    last_eviction: Option<Instant>,
}

impl DeciderPlugin {
    #[inline]
    pub(crate) fn new(_db_dir: Option<&Path>) -> Self {
        #[cfg(feature = "decider")]
        let (persist_path, preferred_peers) = match _db_dir {
            Some(dir) => {
                let path = dir.join("decider_peers.txt");
                let loaded = std::fs::read_to_string(&path)
                    .ok()
                    .map(|s| {
                        s.lines()
                            .filter_map(|l| l.trim().parse::<SocketAddr>().ok())
                            .take(MAX_PREFERRED_PEERS)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                if !loaded.is_empty() {
                    info!(
                        count = loaded.len(),
                        "decider loaded preferred peers from disk"
                    );
                }
                (Some(path), loaded)
            }
            None => (None, Vec::new()),
        };
        Self {
            #[cfg(feature = "decider")]
            model: MiniJevDecider::new(),
            #[cfg(feature = "decider")]
            peer_stats: HashMap::new(),
            #[cfg(feature = "decider")]
            preferred_peers,
            #[cfg(feature = "decider")]
            persist_path,
            #[cfg(feature = "decider")]
            last_eviction: None,
        }
    }

    #[inline]
    pub(crate) const fn is_enabled(&self) -> bool {
        cfg!(feature = "decider")
    }

    #[inline]
    pub(crate) fn record_first_seen(&mut self, _peer_id: PeerId) {
        #[cfg(feature = "decider")]
        {
            let entry = self
                .peer_stats
                .entry(_peer_id)
                .or_insert_with(|| (Instant::now(), 0));
            entry.1 = entry.1.saturating_add(1);
        }
    }

    #[inline]
    pub(crate) fn should_defer_compaction(
        &self,
        _in_establish: bool,
        _ledgers_until_flag: u32,
        _recent_stall_ms: u64,
        _pending_syncs: usize,
    ) -> bool {
        #[cfg(feature = "decider")]
        {
            let d = self.model.should_defer_compaction(&CompactionFeatures {
                in_establish: _in_establish,
                ledgers_until_flag: _ledgers_until_flag,
                recent_stall_ms: _recent_stall_ms,
                pending_syncs: _pending_syncs,
            });
            if d.value {
                debug!(
                    prob = d.prob,
                    confidence = d.confidence,
                    "decider deferred compaction"
                );
            }
            d.value
        }
        #[cfg(not(feature = "decider"))]
        false
    }

    /// Evaluates active peers: returns `(peer_to_evict, preferred_addrs_to_redial)`.
    pub(crate) fn maybe_evaluate_peers(
        &mut self,
        _peers: &[PeerInfo],
        _ips_fixed: &[SocketAddr],
    ) -> (Option<PeerId>, Vec<SocketAddr>) {
        #[cfg(feature = "decider")]
        {
            let now = Instant::now();
            self.peer_stats
                .retain(|id, _| _peers.iter().any(|p| p.id == *id));
            for p in _peers {
                self.peer_stats.entry(p.id).or_insert((now, 0));
            }
            let can_evict = _peers.len() > MIN_PEERS_FOR_EVICTION
                && !self
                    .last_eviction
                    .is_some_and(|t| now.duration_since(t) < EVICTION_COOLDOWN);
            let total_first_seen: u64 = self.peer_stats.values().map(|(_, c)| *c).sum();

            let mut best_evict: Option<(PeerId, f32, PeerAction)> = None;
            let mut good_candidates: Vec<(SocketAddr, f32, f32, u64)> = Vec::new();
            for p in _peers {
                let (connected_at, first_seen) = self.peer_stats[&p.id];
                let tenure = now.duration_since(connected_at);
                if tenure < MIN_TENURE {
                    continue;
                }
                let rtt_ms = p.latency.map_or(200.0, |d| d.as_secs_f32() * 1000.0);
                let features = PeerFeatures {
                    rtt_ms,
                    first_seen_rate: (first_seen as f32 / total_first_seen.max(1) as f32).min(1.0),
                    sync_useful_ratio: match p.tracking {
                        TrackingState::Converged => 0.85,
                        TrackingState::Unknown => 0.4,
                        TrackingState::Diverged => 0.0,
                    },
                    timeout_rate: if p.tracking == TrackingState::Diverged && rtt_ms > 2000.0 {
                        0.25
                    } else {
                        0.0
                    },
                    subnet_density: _peers
                        .iter()
                        .filter(|q| same_subnet(p.addr.ip(), q.addr.ip()))
                        .count() as f32,
                    fault_rate: 0.0,
                    tenure_secs: tenure.as_secs_f32(),
                    is_inbound: p.direction == PeerDirection::Inbound,
                };
                if p.tracking == TrackingState::Converged && rtt_ms < 250.0 && first_seen > 0 {
                    self.model.update_peer_outcome(&features, PeerAction::Keep);
                } else if p.tracking == TrackingState::Diverged
                    && rtt_ms > 1500.0
                    && first_seen == 0
                {
                    self.model.update_peer_outcome(&features, PeerAction::Evict);
                }
                let d = self.model.classify_peer(&features);
                if d.value == PeerAction::Keep
                    && d.confidence >= MIN_KEEP_CONFIDENCE
                    && p.direction == PeerDirection::Outbound
                    && first_seen > 0
                {
                    good_candidates.push((p.addr, d.confidence, rtt_ms, first_seen));
                }
                if !can_evict
                    || _ips_fixed
                        .iter()
                        .any(|f| f == &p.addr || f.ip() == p.addr.ip())
                {
                    continue;
                }
                if matches!(d.value, PeerAction::Evict | PeerAction::Ban)
                    && d.confidence >= MIN_EVICT_CONFIDENCE
                    && best_evict.is_none_or(|(_, c, _)| d.confidence > c)
                {
                    best_evict = Some((p.id, d.confidence, d.value));
                }
            }

            // Promote top high-confidence outbound peers and persist for warm restarts.
            good_candidates.sort_by(|a, b| b.1.total_cmp(&a.1));
            let mut changed = false;
            for (addr, confidence, rtt_ms, first_seen) in
                good_candidates.into_iter().take(MAX_PREFERRED_PEERS)
            {
                if !self.preferred_peers.contains(&addr) {
                    if self.preferred_peers.len() >= MAX_PREFERRED_PEERS {
                        self.preferred_peers.pop();
                    }
                    self.preferred_peers.insert(0, addr);
                    changed = true;
                    info!(
                        %addr,
                        rtt_ms = rtt_ms.round(),
                        first_seen,
                        confidence,
                        "decider promoted high-utility peer"
                    );
                }
            }
            if changed {
                if let Some(path) = self.persist_path.clone() {
                    let body = self
                        .preferred_peers
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("\n");
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn_blocking(move || {
                            if let Err(e) = std::fs::write(&path, body) {
                                tracing::warn!(
                                    path = %path.display(),
                                    error = %e,
                                    "failed to persist decider preferred peers"
                                );
                            }
                        });
                    } else if let Err(e) = std::fs::write(&path, body) {
                        tracing::warn!(
                            path = %path.display(),
                            error = %e,
                            "failed to persist decider preferred peers"
                        );
                    }
                }
            }

            // Redial up to 2 preferred peers if they dropped.
            let redial: Vec<SocketAddr> = self
                .preferred_peers
                .iter()
                .copied()
                .filter(|addr| {
                    !_peers
                        .iter()
                        .any(|p| p.addr == *addr || p.addr.ip() == addr.ip())
                })
                .take(2)
                .collect();

            let evict = best_evict.map(|(peer_id, confidence, action)| {
                self.last_eviction = Some(now);
                info!(
                    ?peer_id,
                    ?action,
                    confidence,
                    "decider evicting low-utility peer"
                );
                peer_id
            });
            (evict, redial)
        }
        #[cfg(not(feature = "decider"))]
        (None, Vec::new())
    }
}

#[cfg(feature = "decider")]
fn same_subnet(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets()[..3] == y.octets()[..3],
        (IpAddr::V6(x), IpAddr::V6(y)) => x.octets()[..6] == y.octets()[..6],
        _ => false,
    }
}
