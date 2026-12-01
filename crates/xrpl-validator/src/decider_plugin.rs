//! Optional mini-Jev System-1 decision plugin (`--features decider`).
//! When the `decider` feature is disabled, [`DeciderPlugin`] is a zero-sized
//! no-op facade with zero runtime or memory overhead.

use std::net::SocketAddr;
use xrpl_overlay::{PeerId, PeerInfo};

#[cfg(not(feature = "decider"))]
pub(crate) struct DeciderPlugin;

#[cfg(not(feature = "decider"))]
impl DeciderPlugin {
    #[inline]
    pub(crate) fn new() -> Self {
        Self
    }

    #[inline]
    pub(crate) const fn is_enabled(&self) -> bool {
        false
    }

    #[inline]
    pub(crate) fn record_first_seen(&mut self, _peer_id: PeerId) {}

    #[inline]
    pub(crate) fn should_defer_compaction(
        &self,
        _in_establish: bool,
        _ledgers_until_flag: u32,
        _recent_stall_ms: u64,
        _pending_syncs: usize,
    ) -> bool {
        false
    }

    #[inline]
    pub(crate) fn maybe_evaluate_peers(
        &mut self,
        _peers: &[PeerInfo],
        _ips_fixed: &[SocketAddr],
    ) -> Option<PeerId> {
        None
    }
}

#[cfg(feature = "decider")]
mod enabled {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::net::IpAddr;
    use std::time::{Duration, Instant};
    use tracing::{debug, info};
    use xrpl_decider::{CompactionFeatures, MiniJevDecider, PeerAction, PeerFeatures};
    use xrpl_overlay::{PeerDirection, TrackingState};

    const MIN_PEERS_FOR_EVICTION: usize = 8;
    const MIN_TENURE: Duration = Duration::from_secs(300);
    const EVICTION_COOLDOWN: Duration = Duration::from_secs(300);
    const MIN_EVICT_CONFIDENCE: f32 = 0.65;

    pub(crate) struct DeciderPlugin {
        model: MiniJevDecider,
        peer_stats: HashMap<PeerId, (Instant, u64)>,
        last_eviction: Option<Instant>,
    }

    impl DeciderPlugin {
        pub(crate) fn new() -> Self {
            Self {
                model: MiniJevDecider::new(),
                peer_stats: HashMap::new(),
                last_eviction: None,
            }
        }

        #[inline]
        pub(crate) const fn is_enabled(&self) -> bool {
            true
        }

        pub(crate) fn record_first_seen(&mut self, peer_id: PeerId) {
            let entry = self
                .peer_stats
                .entry(peer_id)
                .or_insert_with(|| (Instant::now(), 0));
            entry.1 = entry.1.saturating_add(1);
        }

        pub(crate) fn should_defer_compaction(
            &self,
            in_establish: bool,
            ledgers_until_flag: u32,
            recent_stall_ms: u64,
            pending_syncs: usize,
        ) -> bool {
            let d = self.model.should_defer_compaction(&CompactionFeatures {
                in_establish,
                ledgers_until_flag,
                recent_stall_ms,
                pending_syncs,
            });
            if d.value {
                debug!(prob = d.prob, confidence = d.confidence, "decider deferred compaction");
            }
            d.value
        }

        pub(crate) fn maybe_evaluate_peers(
            &mut self,
            peers: &[PeerInfo],
            ips_fixed: &[SocketAddr],
        ) -> Option<PeerId> {
            let now = Instant::now();
            let active_ids: HashSet<PeerId> = peers.iter().map(|p| p.id).collect();
            self.peer_stats.retain(|id, _| active_ids.contains(id));
            for p in peers {
                self.peer_stats.entry(p.id).or_insert((now, 0));
            }
            if peers.len() <= MIN_PEERS_FOR_EVICTION
                || self
                    .last_eviction
                    .is_some_and(|t| now.duration_since(t) < EVICTION_COOLDOWN)
            {
                return None;
            }
            let total_first_seen: u64 = self.peer_stats.values().map(|(_, c)| *c).sum();
            let mut subnet_counts: HashMap<[u8; 6], u32> = HashMap::new();
            for p in peers {
                *subnet_counts.entry(subnet_key(p.addr.ip())).or_insert(0) += 1;
            }

            let mut best: Option<(PeerId, f32, PeerAction)> = None;
            for p in peers {
                if ips_fixed.iter().any(|f| f == &p.addr || f.ip() == p.addr.ip()) {
                    continue;
                }
                let (connected_at, first_seen) = self.peer_stats[&p.id];
                let tenure = now.duration_since(connected_at);
                if tenure < MIN_TENURE {
                    continue;
                }
                let rtt_ms = p.latency.map_or(200.0, |d| d.as_secs_f32() * 1000.0);
                let sync_useful_ratio = match p.tracking {
                    TrackingState::Converged => 0.85,
                    TrackingState::Unknown => 0.4,
                    TrackingState::Diverged => 0.0,
                };
                let features = PeerFeatures {
                    rtt_ms,
                    first_seen_rate: (first_seen as f32 / total_first_seen.max(1) as f32).min(1.0),
                    sync_useful_ratio,
                    timeout_rate: if p.tracking == TrackingState::Diverged && rtt_ms > 2000.0 {
                        0.25
                    } else {
                        0.0
                    },
                    subnet_density: subnet_counts[&subnet_key(p.addr.ip())] as f32,
                    fault_rate: 0.0,
                    tenure_secs: tenure.as_secs_f32(),
                    is_inbound: p.direction == PeerDirection::Inbound,
                };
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
                info!(?peer_id, ?action, confidence, "decider evicting low-utility peer");
                return Some(peer_id);
            }
            None
        }
    }

    fn subnet_key(ip: IpAddr) -> [u8; 6] {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                [4, o[0], o[1], o[2], 0, 0]
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                [o[0], o[1], o[2], o[3], o[4], o[5]]
            }
        }
    }
}

#[cfg(feature = "decider")]
pub(crate) use enabled::DeciderPlugin;
