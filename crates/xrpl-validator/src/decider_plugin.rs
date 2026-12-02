//! Optional mini-Jev System-1 decision plugin (`--features decider`).
//! Zero-sized no-op when the `decider` feature is disabled.

use std::net::SocketAddr;
use xrpl_overlay::{PeerId, PeerInfo};

#[cfg(feature = "decider")]
use std::{
    collections::HashMap,
    net::IpAddr,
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

pub(crate) struct DeciderPlugin {
    #[cfg(feature = "decider")]
    model: MiniJevDecider,
    #[cfg(feature = "decider")]
    peer_stats: HashMap<PeerId, (Instant, u64)>,
    #[cfg(feature = "decider")]
    last_eviction: Option<Instant>,
}

impl DeciderPlugin {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(feature = "decider")]
            model: MiniJevDecider::new(),
            #[cfg(feature = "decider")]
            peer_stats: HashMap::new(),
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

    pub(crate) fn maybe_evaluate_peers(
        &mut self,
        _peers: &[PeerInfo],
        _ips_fixed: &[SocketAddr],
    ) -> Option<PeerId> {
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

            let mut best: Option<(PeerId, f32, PeerAction)> = None;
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
                // Online System-1 feedback on clear observed outcomes.
                if p.tracking == TrackingState::Converged && rtt_ms < 250.0 && first_seen > 0 {
                    self.model.update_peer_outcome(&features, PeerAction::Keep);
                } else if p.tracking == TrackingState::Diverged
                    && rtt_ms > 1500.0
                    && first_seen == 0
                {
                    self.model.update_peer_outcome(&features, PeerAction::Evict);
                }
                if !can_evict
                    || _ips_fixed
                        .iter()
                        .any(|f| f == &p.addr || f.ip() == p.addr.ip())
                {
                    continue;
                }
                let d = self.model.classify_peer(&features);
                if matches!(d.value, PeerAction::Evict | PeerAction::Ban)
                    && d.confidence >= MIN_EVICT_CONFIDENCE
                    && best.is_none_or(|(_, c, _)| d.confidence > c)
                {
                    best = Some((p.id, d.confidence, d.value));
                }
            }
            if let Some((peer_id, confidence, action)) = best {
                self.last_eviction = Some(now);
                info!(
                    ?peer_id,
                    ?action,
                    confidence,
                    "decider evicting low-utility peer"
                );
                return Some(peer_id);
            }
            None
        }
        #[cfg(not(feature = "decider"))]
        None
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
