//! Ground-level runtime telemetry snapshot structures and Prometheus `0.0.4` exporter.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;

use serde::Serialize;
use xrpl_overlay::framing::MessageType;
use xrpl_overlay::GossipStatsSnapshot;

/// Core overlay message type names pre-seeded in [`OverlayMessageCounters`].
pub const CORE_OVERLAY_MESSAGE_TYPES: [&str; 7] = [
    "mtPING",
    "mtSTATUS_CHANGE",
    "mtPROPOSE_LEDGER",
    "mtVALIDATION",
    "mtTRANSACTION",
    "mtGET_LEDGER",
    "mtLEDGER_DATA",
];

/// Maps a wire [`MessageType`] to its canonical `mt*` protocol name.
#[must_use]
pub fn message_type_wire_name(mt: MessageType) -> String {
    match mt {
        MessageType::MtHello => "mtHELLO".to_owned(),
        MessageType::MtManifests => "mtMANIFESTS".to_owned(),
        MessageType::MtPing => "mtPING".to_owned(),
        MessageType::MtCluster => "mtCLUSTER".to_owned(),
        MessageType::MtEndpoints => "mtENDPOINTS".to_owned(),
        MessageType::MtTransaction => "mtTRANSACTION".to_owned(),
        MessageType::MtGetLedger => "mtGET_LEDGER".to_owned(),
        MessageType::MtLedgerData => "mtLEDGER_DATA".to_owned(),
        MessageType::MtProposeLedger => "mtPROPOSE_LEDGER".to_owned(),
        MessageType::MtStatusChange => "mtSTATUS_CHANGE".to_owned(),
        MessageType::MtHaveSet => "mtHAVE_SET".to_owned(),
        MessageType::MtValidation => "mtVALIDATION".to_owned(),
        MessageType::MtGetObjects => "mtGET_OBJECTS".to_owned(),
        MessageType::MtSquelch => "mtSQUELCH".to_owned(),
        MessageType::MtValidatorListCollection => "mtVALIDATOR_LIST_COLLECTION".to_owned(),
        MessageType::MtProofPathReq => "mtPROOF_PATH_REQ".to_owned(),
        MessageType::MtProofPathResponse => "mtPROOF_PATH_RESPONSE".to_owned(),
        MessageType::MtReplayDeltaReq => "mtREPLAY_DELTA_REQ".to_owned(),
        MessageType::MtReplayDeltaResponse => "mtREPLAY_DELTA_RESPONSE".to_owned(),
        MessageType::MtHaveTransactions => "mtHAVE_TRANSACTIONS".to_owned(),
        MessageType::MtTransactions => "mtTRANSACTIONS".to_owned(),
        MessageType::MtHaveShortTxs => "mtHAVE_SHORT_TXS".to_owned(),
        MessageType::MtGetShortTxs => "mtGET_SHORT_TXS".to_owned(),
        MessageType::Unknown(code) => format!("mtUNKNOWN_{code}"),
    }
}

/// Complete ground-level telemetry snapshot returned by `GET /api/telemetry`.
///
/// Strictly read-only: never exposes private keys, seeds, or signing secrets.
#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySnapshot {
    /// Telemetry schema version (`1`).
    pub schema_version: u32,
    /// Node identity, addresses, and server state.
    pub node: NodeTelemetry,
    /// RCPA consensus state machine, avalanche voting, and UNL quorum.
    pub consensus: ConsensusTelemetry,
    /// LCL, validated ledger, 16-way SHAMap roots, drops conservation, and open ledger.
    pub ledger: LedgerTelemetry,
    /// P2P overlay, TLS peer table, message counters, and sync engine state.
    pub overlay: OverlayTelemetry,
    /// All 96+ amendments and 256-ledger flag countdown.
    pub amendments: AmendmentsTelemetry,
    /// NodeStore backend, object counts, LRU cache stats, and disk footprint.
    pub nodestore: NodeStoreTelemetry,
    /// Runtime performance, memory, event-loop stall, and catch-up health telemetry.
    pub runtime: RuntimeTelemetry,
}

/// Runtime performance, memory, event-loop stall, and catch-up health telemetry.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RuntimeTelemetry {
    /// Process resident set size (RSS) in bytes (`0` on non-Linux).
    pub rss_bytes: u64,
    /// Process virtual memory size (VSZ) in bytes (`0` on non-Linux).
    pub vsz_bytes: u64,
    /// Maximum single event-loop handler duration observed in milliseconds.
    pub event_loop_max_stall_ms: u64,
    /// Event-loop handler stalls exceeding 50ms, keyed by handler name (`tick`, `overlay`, `fetch`, `store`, `rpc`).
    pub event_loop_stalls: BTreeMap<String, u64>,
    /// Wall-clock milliseconds to acquire the most recent ledger (header to complete trees).
    pub last_ledger_acquire_ms: u64,
    /// Wall-clock milliseconds for the most recent off-loop ledger persistence (`NodeStore` + Bonneville).
    pub last_store_persist_ms: u64,
    /// Wall-clock milliseconds for the most recent consensus `close_ledger`.
    pub last_close_ledger_ms: u64,
    /// Number of times consensus switched into `WrongLedger` mode.
    pub wrong_ledger_switches_total: u64,
    /// Validated tip lag behind the highest peer-announced ledger (`max_peer_seq - validated_seq`).
    pub validated_tip_lag_ledgers: u32,
    /// Number of disjoint gaps in `complete_ledgers` (`ranges.len() - 1`, `0` when contiguous or empty).
    pub complete_ledgers_gaps: usize,
    /// Validated tip lag ahead of the durable tip (`validated_seq - durable_seq`).
    pub validated_durable_lag_ledgers: u32,
    /// Cumulative HTTP/RPC TCP connections accepted.
    pub http_connections_accepted_total: u64,
    /// Currently open HTTP/RPC TCP connections.
    pub http_connections_active: u64,
    /// Cumulative HTTP/RPC TCP connections rejected by global or per-IP caps.
    pub http_connections_rejected_total: u64,
    /// Cumulative HTTP requests served on reused keep-alive connections.
    pub http_keepalive_requests_total: u64,
    /// Cumulative JSON-RPC requests dispatched.
    pub rpc_requests_total: u64,
    /// Cumulative JSON-RPC requests rejected due to bounded queue/pool overload.
    pub rpc_requests_rejected_overload_total: u64,
    /// Currently in-flight RPC read requests.
    pub rpc_inflight_reads: u64,
    /// Currently in-flight RPC write/admin requests.
    pub rpc_inflight_writes: u64,
    /// Maximum observed RPC command queue wait latency in microseconds.
    pub rpc_queue_wait_us_max: u64,
    /// Cumulative non-consensus bulk overlay messages dropped under queue saturation.
    pub overlay_bulk_dropped_total: u64,
}

/// Returns cached `(rss_bytes, vsz_bytes)` refreshed asynchronously on a dedicated
/// background OS thread (Linux `/proc/self/statm`, macOS `ps`; `(0, 0)` on other
/// platforms) so async callers on the consensus event loop never block.
#[must_use]
pub fn read_process_memory_bytes() -> (u64, u64) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::OnceLock;
        use std::time::Duration;

        struct MemCache {
            rss: AtomicU64,
            vsz: AtomicU64,
        }

        static CACHE: OnceLock<&'static MemCache> = OnceLock::new();
        let cache = *CACHE.get_or_init(|| {
            let c: &'static MemCache = Box::leak(Box::new(MemCache {
                rss: AtomicU64::new(0),
                vsz: AtomicU64::new(0),
            }));
            let _ = std::thread::Builder::new()
                .name("mem-sampler".to_owned())
                .spawn(move || loop {
                    let (rss, vsz) = sample_process_memory_bytes_blocking();
                    c.rss.store(rss, Ordering::Relaxed);
                    c.vsz.store(vsz, Ordering::Relaxed);
                    std::thread::sleep(Duration::from_secs(2));
                });
            c
        });

        (
            cache.rss.load(Ordering::Relaxed),
            cache.vsz.load(Ordering::Relaxed),
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        (0, 0)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sample_process_memory_bytes_blocking() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
            return (0, 0);
        };
        let mut parts = statm.split_whitespace();
        let vsz_pages = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let rss_pages = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let page_size = 4096u64;
        (
            rss_pages.saturating_mul(page_size),
            vsz_pages.saturating_mul(page_size),
        )
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;

        let pid = std::process::id().to_string();
        Command::new("ps")
            .args(["-o", "rss=,vsz=", "-p", &pid])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| parse_ps_rss_vsz_kib(&s))
            .unwrap_or((0, 0))
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_ps_rss_vsz_kib(output: &str) -> Option<(u64, u64)> {
    let mut parts = output.split_whitespace();
    let rss_kib = parts.next()?.parse::<u64>().ok()?;
    let vsz_kib = parts.next()?.parse::<u64>().ok()?;
    Some((rss_kib.saturating_mul(1024), vsz_kib.saturating_mul(1024)))
}

/// Node identity and status metadata.
#[derive(Debug, Clone, Serialize)]
pub struct NodeTelemetry {
    /// Binary version (`xrpl-rs-<pkg>`).
    pub build_version: String,
    /// Current `rippled`-compatible server state (`validating`, `proposing`, `connected`, `full`).
    pub server_state: String,
    /// Node `n9...` Secp256k1 public key.
    pub pubkey_node: String,
    /// Validator `n9...` public key if proposing.
    pub pubkey_validator: Option<String>,
    /// 20-byte node ID (`RIPEMD160(SHA256(pubkey))`) in uppercase hex.
    pub node_id: String,
    /// Whether standalone mode is active.
    pub standalone: bool,
    /// Whether this node is actively proposing.
    pub proposing: bool,
    /// Configured network ID, if any.
    pub network_id: Option<u32>,
    /// Process uptime in seconds.
    pub uptime_s: u64,
    /// Current Ripple-epoch time in seconds.
    pub ripple_time_s: u32,
    /// Bound HTTP/RPC address.
    pub rpc_addr: Option<String>,
    /// Bound P2P overlay peer address.
    pub peer_addr: String,
    /// Active overlay transport mode (`plain`, `tls`, `auto`).
    pub transport_mode: String,
    /// Validated ledger range string (e.g. `"1-42"`).
    pub complete_ledgers: String,
    /// Effective UNL validation quorum.
    pub quorum: usize,
}

/// RCPA consensus state machine telemetry.
#[derive(Debug, Clone, Serialize)]
pub struct ConsensusTelemetry {
    /// Current phase (`Open`, `Establish`, `Processing`, `Accepted`).
    pub phase: String,
    /// Current mode (`Proposing`, `Observing`, `WrongLedger`, `SwitchedLedger`).
    pub mode: String,
    /// Current `Establish` consensus decision (`No`, `MovedOn`, `Expired`, `Yes`), if in round.
    pub consensus_state: Option<String>,
    /// True if proposing in this round.
    pub proposing: bool,
    /// True if mode is not `WrongLedger`.
    pub synched: bool,
    /// Working target ledger sequence (`prev_ledger.ledger_seq + 1`).
    pub ledger_seq: u32,
    /// Prior closed ledger hash (`LWR\0`).
    pub prev_ledger_hash: String,
    /// Current proposal sequence within round (`None` in `Open`).
    pub propose_seq: Option<u32>,
    /// Live wall-clock duration in milliseconds of the current `Open` or `Establish` phase.
    pub round_duration_ms: u64,
    /// Engine-tracked consensus timer elapsed milliseconds.
    pub round_elapsed_ms: u64,
    /// Previous consensus round duration in milliseconds.
    pub prev_round_ms: u64,
    /// Percentage of previous round time elapsed in `Establish`.
    pub converge_percent: i32,
    /// Active close-time resolution in seconds (`10..=120`).
    pub close_resolution_s: u8,
    /// Whether close-time consensus has been achieved.
    pub have_time_consensus: bool,
    /// Median close-time offset relative to peers in seconds.
    pub clock_offset_s: i64,
    /// Current close-time avalanche stage (`Init`, `Mid`, `Late`, `Stuck`).
    pub close_time_avalanche_state: String,
    /// Avalanche cutoff thresholds and consensus parameters.
    pub avalanche_thresholds: AvalancheThresholds,
    /// Number of active peer proposals in the current round.
    pub peer_proposals_count: usize,
    /// Number of proposers in the previous round.
    pub prev_proposers: usize,
    /// Active peer proposals.
    pub proposals: Vec<ProposalEntry>,
    /// Number of disputed transactions in the current round.
    pub disputed_txs_count: usize,
    /// Active disputed transactions and avalanche vote tallies.
    pub disputes: Vec<DisputeEntry>,
    /// Configured trusted UNL size.
    pub unl_size: usize,
    /// Required UNL validation quorum.
    pub unl_quorum: usize,
    /// Trusted full validations received for the current LCL.
    pub lcl_validations_count: usize,
    /// Total current validations tracked across peers.
    pub validations_received_count: usize,
    /// Online UNL validators lagging behind working seq.
    pub laggards_count: usize,
    /// Offline UNL validators with stale or missing validations.
    pub offline_count: usize,
    /// Trusted UNL validator roster and latest validation state.
    pub trusted_validators: Vec<TrustedValidatorEntry>,
    /// Current validations received from peers and self.
    pub validations_received: Vec<ValidationEntry>,
    /// Unacquired ledgers currently being validated by UNL peers.
    pub acquiring_ledgers: Vec<AcquiringLedgerEntry>,
    /// Live validation arrival race telemetry across recent ledger sequences.
    pub validation_race: ValidationRaceTelemetry,
}

/// RCPA avalanche progression thresholds (`50% -> 65% -> 75% -> 85%`).
#[derive(Debug, Clone, Serialize)]
pub struct AvalancheThresholds {
    /// Avalanche stage cutoffs in progression order.
    pub stages: Vec<AvalancheStageThreshold>,
    /// Init agreement threshold (`50%`).
    pub init_pct: usize,
    /// Mid agreement threshold (`65%`).
    pub mid_pct: usize,
    /// Late agreement threshold (`75%`).
    pub late_pct: usize,
    /// Stuck agreement threshold (`85%`).
    pub stuck_pct: usize,
    /// UNL consensus quorum percentage (`80%`).
    pub min_consensus_pct: usize,
    /// Close-time agreement percentage (`75%`).
    pub av_ct_consensus_pct: usize,
    /// Minimum establish rounds before advancing avalanche stage.
    pub av_min_rounds: usize,
    /// Unchanged rounds before a stuck dispute is considered stalled.
    pub av_stalled_rounds: usize,
}

/// Single avalanche stage threshold entry.
#[derive(Debug, Clone, Serialize)]
pub struct AvalancheStageThreshold {
    /// Stage name (`Init`, `Mid`, `Late`, `Stuck`).
    pub stage: String,
    /// Minimum elapsed round percentage to enter stage.
    pub time_pct: i32,
    /// Required peer agreement percentage.
    pub required_pct: usize,
}

/// Active peer proposal entry in the current consensus round.
#[derive(Debug, Clone, Serialize)]
pub struct ProposalEntry {
    /// 20-byte node ID hex.
    pub node_id: String,
    /// Validator `n9...` public key.
    pub public_key: String,
    /// Prior ledger hash (`LWR\0`).
    pub prev_ledger: String,
    /// Proposed transaction set SHAMap root hash (`SND\0`).
    pub position: String,
    /// Proposal sequence (`0` initial, `u32::MAX` bow-out).
    pub propose_seq: u32,
    /// Proposed close time in Ripple epoch seconds.
    pub close_time: u32,
    /// Ripple epoch timestamp when proposal was seen.
    pub time_seen: u32,
    /// Whether this proposal is a bow-out (`SEQ_LEAVE`).
    pub is_bow_out: bool,
}

/// Active disputed transaction entry in the current `Establish` round.
#[derive(Debug, Clone, Serialize)]
pub struct DisputeEntry {
    /// Transaction hash (`TXN\0`).
    pub tx_id: String,
    /// Local validator's current vote (`true` = include).
    pub our_vote: bool,
    /// Peer `YES` vote count.
    pub yays: usize,
    /// Peer `NO` vote count.
    pub nays: usize,
    /// Avalanche stage (`Init`, `Mid`, `Late`, `Stuck`).
    pub avalanche_state: String,
    /// Number of vote rounds held at current vote.
    pub current_vote_counter: usize,
}

/// Trusted UNL validator status entry.
#[derive(Debug, Clone, Serialize)]
pub struct TrustedValidatorEntry {
    /// 20-byte node ID hex.
    pub node_id: String,
    /// Validator `n9...` public key.
    pub public_key: String,
    /// Latest validated ledger sequence observed, if any.
    pub latest_seq: Option<u32>,
    /// Latest validated ledger hash observed, if any.
    pub latest_hash: Option<String>,
    /// Whether the latest validation was a full validation.
    pub is_full: Option<bool>,
    /// Ripple epoch time when the latest validation was seen.
    pub seen_time: Option<u32>,
    /// True if validation is within `validation_freshness_s`.
    pub online: bool,
}

/// Received `STValidation` telemetry entry.
#[derive(Debug, Clone, Serialize)]
pub struct ValidationEntry {
    /// 20-byte node ID hex.
    pub node_id: String,
    /// Signer `n9...` public key.
    pub signer_pub_key: String,
    /// Validated ledger sequence.
    pub ledger_seq: u32,
    /// Validated ledger hash.
    pub ledger_hash: String,
    /// Consensus `TxSet` hash if included.
    pub consensus_hash: Option<String>,
    /// Signing time (Ripple seconds).
    pub signing_time: u32,
    /// Seen time (Ripple seconds).
    pub seen_time: u32,
    /// Full vs partial validation flag.
    pub is_full: bool,
    /// Whether signer is in our trusted UNL.
    pub trusted: bool,
    /// Validation cookie (`sfCookie`).
    pub cookie: u64,
}

/// Unacquired ledger currently observed in UNL peer validations.
#[derive(Debug, Clone, Serialize)]
pub struct AcquiringLedgerEntry {
    /// Ledger sequence.
    pub ledger_seq: u32,
    /// Ledger hash (`LWR\0`).
    pub ledger_hash: String,
    /// Number of peers validating this ledger.
    pub peer_count: usize,
}

/// Maximum number of recent ledger sequences retained in [`ValidationRaceTracker`].
pub const VALIDATION_RACE_MAX_LEDGERS: usize = 20;
/// Maximum number of validator arrivals retained per ledger sequence.
pub const VALIDATION_RACE_MAX_ARRIVALS_PER_LEDGER: usize = 64;

/// Single validator's arrival timing within a ledger's validation race.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ValidationArrivalEntry {
    /// Validator `n9...` public key.
    pub pubkey: String,
    /// Milliseconds elapsed since the first validation for this ledger was observed.
    pub delta_ms: u64,
    /// True if this validation was emitted by our own local validator.
    pub is_self: bool,
    /// True if the signer is in our trusted UNL.
    pub is_unl: bool,
}

/// Arrival-order race breakdown for a single ledger sequence.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LedgerValidationRace {
    /// Ledger sequence number.
    pub ledger_seq: u32,
    /// Canonical `LWR\0` ledger hash from the first validation seen for this sequence.
    pub ledger_hash: String,
    /// Unix timestamp in milliseconds when the first validation for this ledger arrived.
    pub first_seen_ms: u64,
    /// Validator arrivals sorted by `delta_ms` ascending (capped at 64 per ledger).
    pub arrivals: Vec<ValidationArrivalEntry>,
    /// 1-indexed rank of our own validator in `arrivals`, if present.
    pub self_rank: Option<usize>,
    /// Elapsed milliseconds for our own validator relative to `first_seen_ms`, if present.
    pub self_delta_ms: Option<u64>,
}

/// Rolling summary statistics and latest ledger breakdown for validation arrival races.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct ValidationRaceTelemetry {
    /// Number of ledger sequences currently retained in the bounded ring buffer.
    pub tracked_ledgers: usize,
    /// 50th percentile (median) `self_delta_ms` across tracked ledgers where self participated.
    pub self_p50_delta_ms: Option<u64>,
    /// 90th percentile `self_delta_ms` across tracked ledgers where self participated.
    pub self_p90_delta_ms: Option<u64>,
    /// Percentage of self-participated ledgers where `self_rank <= 3` (`0.0..=100.0`).
    pub self_top3_pct: Option<f64>,
    /// Average 1-indexed `self_rank` across tracked ledgers where self participated.
    pub self_rank_avg: Option<f64>,
    /// Most recent (highest `ledger_seq`) ledger's arrival race, if any.
    pub latest: Option<LedgerValidationRace>,
}

#[derive(Debug, Clone)]
struct LedgerRaceRecord {
    ledger_seq: u32,
    ledger_hash: String,
    first_seen_ms: u64,
    arrivals: Vec<ValidationArrivalEntry>,
}

impl LedgerRaceRecord {
    fn self_stats(&self) -> (Option<usize>, Option<u64>) {
        self.arrivals
            .iter()
            .enumerate()
            .find(|(_, a)| a.is_self)
            .map_or((None, None), |(idx, a)| (Some(idx + 1), Some(a.delta_ms)))
    }

    fn to_telemetry(&self) -> LedgerValidationRace {
        let (self_rank, self_delta_ms) = self.self_stats();
        LedgerValidationRace {
            ledger_seq: self.ledger_seq,
            ledger_hash: self.ledger_hash.clone(),
            first_seen_ms: self.first_seen_ms,
            arrivals: self.arrivals.clone(),
            self_rank,
            self_delta_ms,
        }
    }
}

/// Strictly bounded ring buffer tracking per-ledger `TMValidation` arrival races.
#[derive(Debug, Clone)]
pub struct ValidationRaceTracker {
    ledgers: VecDeque<LedgerRaceRecord>,
    max_ledgers: usize,
    max_arrivals_per_ledger: usize,
}

impl Default for ValidationRaceTracker {
    fn default() -> Self {
        Self::new(
            VALIDATION_RACE_MAX_LEDGERS,
            VALIDATION_RACE_MAX_ARRIVALS_PER_LEDGER,
        )
    }
}

impl ValidationRaceTracker {
    /// Creates a new bounded tracker retaining at most `max_ledgers` sequences
    /// and `max_arrivals_per_ledger` unique validators per sequence.
    #[must_use]
    pub fn new(max_ledgers: usize, max_arrivals_per_ledger: usize) -> Self {
        Self {
            ledgers: VecDeque::with_capacity(max_ledgers),
            max_ledgers: max_ledgers.max(1),
            max_arrivals_per_ledger: max_arrivals_per_ledger.max(1),
        }
    }

    /// Records a single validator's arrival for `ledger_seq` at `arrival_ms` (Unix epoch ms).
    pub fn record_arrival(
        &mut self,
        ledger_seq: u32,
        ledger_hash: String,
        pubkey: String,
        arrival_ms: u64,
        is_self: bool,
        is_unl: bool,
    ) {
        let idx = if let Some(pos) = self.ledgers.iter().position(|r| r.ledger_seq == ledger_seq) {
            pos
        } else {
            if self.ledgers.len() >= self.max_ledgers {
                if let Some(oldest) = self.ledgers.front() {
                    if ledger_seq <= oldest.ledger_seq {
                        return;
                    }
                }
                self.ledgers.pop_front();
            }
            let insert_pos = self
                .ledgers
                .iter()
                .position(|r| r.ledger_seq > ledger_seq)
                .unwrap_or(self.ledgers.len());
            self.ledgers.insert(
                insert_pos,
                LedgerRaceRecord {
                    ledger_seq,
                    ledger_hash,
                    first_seen_ms: arrival_ms,
                    arrivals: Vec::new(),
                },
            );
            insert_pos
        };

        let record = &mut self.ledgers[idx];
        if record.arrivals.iter().any(|a| a.pubkey == pubkey) {
            return;
        }
        if record.arrivals.len() >= self.max_arrivals_per_ledger {
            return;
        }
        let delta_ms = arrival_ms.saturating_sub(record.first_seen_ms);
        record.arrivals.push(ValidationArrivalEntry {
            pubkey,
            delta_ms,
            is_self,
            is_unl,
        });
        record.arrivals.sort_by_key(|a| a.delta_ms);
    }

    /// Builds a [`ValidationRaceTelemetry`] snapshot with rolling summary stats and the latest ledger.
    #[must_use]
    pub fn snapshot(&self) -> ValidationRaceTelemetry {
        let tracked_ledgers = self.ledgers.len();
        let mut self_deltas = Vec::new();
        let mut self_ranks = Vec::new();

        for rec in &self.ledgers {
            if let (Some(rank), Some(delta)) = rec.self_stats() {
                self_ranks.push(rank);
                self_deltas.push(delta);
            }
        }

        self_deltas.sort_unstable();
        let self_p50_delta_ms = percentile_u64(&self_deltas, 50);
        let self_p90_delta_ms = percentile_u64(&self_deltas, 90);
        let (self_top3_pct, self_rank_avg) = if self_ranks.is_empty() {
            (None, None)
        } else {
            let count = self_ranks.len() as f64;
            let top3 = self_ranks.iter().filter(|&&r| r <= 3).count() as f64;
            let sum_rank: usize = self_ranks.iter().sum();
            (Some((top3 / count) * 100.0), Some(sum_rank as f64 / count))
        };

        ValidationRaceTelemetry {
            tracked_ledgers,
            self_p50_delta_ms,
            self_p90_delta_ms,
            self_top3_pct,
            self_rank_avg,
            latest: self.ledgers.back().map(LedgerRaceRecord::to_telemetry),
        }
    }
}

fn percentile_u64(sorted: &[u64], pct: usize) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (sorted.len() * pct).div_ceil(100).saturating_sub(1);
    sorted.get(rank.min(sorted.len() - 1)).copied()
}

/// Ledger, 16-way SHAMap root hashes, XRP conservation, and open-ledger telemetry.
#[derive(Debug, Clone, Serialize)]
pub struct LedgerTelemetry {
    /// Last closed ledger summary.
    pub lcl: LedgerSummary,
    /// Latest UNL-validated ledger summary.
    pub validated: LedgerSummary,
    /// Genesis XRP supply in drops (`100_000_000_000_000_000`).
    pub initial_drops: u64,
    /// Current LCL XRP supply in drops.
    pub total_drops: u64,
    /// Cumulative drops destroyed by transaction fees since genesis.
    pub total_burned_drops: u64,
    /// Drops destroyed in the most recent closed ledger.
    pub last_burned_drops: u64,
    /// XRP conservation invariant check (`drops <= initial_drops`).
    pub drops_conserved: bool,
    /// Open working ledger and transaction pool telemetry.
    pub open: OpenLedgerTelemetry,
    /// Recent closed ledger history (newest first).
    pub history: Vec<LedgerHistoryEntry>,
}

/// Header and 16-way SHAMap root summary for a closed or validated ledger.
#[derive(Debug, Clone, Serialize)]
pub struct LedgerSummary {
    /// Ledger sequence number.
    pub ledger_seq: u32,
    /// Canonical `LWR\0` ledger header hash.
    pub ledger_hash: String,
    /// Parent ledger hash.
    pub parent_hash: String,
    /// Account state 16-way SHAMap root hash (`MLN\0`).
    pub account_hash: String,
    /// Transaction 16-way SHAMap root hash (`SND\0`).
    pub tx_hash: String,
    /// Total XRP drops remaining in this ledger.
    pub total_drops: u64,
    /// Close time in Ripple epoch seconds.
    pub close_time: u32,
    /// Close time resolution in seconds.
    pub close_time_resolution: u8,
    /// Close flags (`0` or `LCF_NO_CONSENSUS_TIME`).
    pub close_flags: u8,
    /// Whether close time achieved consensus.
    pub close_agreed: bool,
    /// Accepted flag.
    pub accepted: bool,
    /// Validated flag.
    pub validated: bool,
    /// Number of state leaf objects in `state_map`.
    pub state_leaf_count: usize,
    /// Number of transaction leaf objects in `tx_map`.
    pub tx_leaf_count: usize,
}

/// Open ledger working state and tx queue counts.
#[derive(Debug, Clone, Serialize)]
pub struct OpenLedgerTelemetry {
    /// Current open ledger sequence (`lcl_seq + 1`).
    pub seq: u32,
    /// Transactions currently applied to `open_view`.
    pub candidate_tx_count: usize,
    /// Transactions queued in `ConsensusEngine.open_txs`.
    pub engine_open_tx_count: usize,
    /// Transactions staged in `deferred_txs`.
    pub deferred_tx_count: usize,
    /// Transactions held for retry in `held_txs`.
    pub held_tx_count: usize,
    /// Deduplicated transaction hashes in `seen_txs`.
    pub seen_tx_count: usize,
    /// Active fee and reserve schedule.
    pub fees: FeeTelemetry,
}

/// Active fee and reserve schedule in drops.
#[derive(Debug, Clone, Serialize)]
pub struct FeeTelemetry {
    /// Reference base transaction fee in drops.
    pub base_drops: u64,
    /// Base account reserve in drops.
    pub reserve_base_drops: u64,
    /// Owner object reserve increment in drops.
    pub reserve_increment_drops: u64,
}

/// Recent closed ledger history row.
#[derive(Debug, Clone, Serialize)]
pub struct LedgerHistoryEntry {
    /// Ledger sequence.
    pub ledger_seq: u32,
    /// Canonical `LWR\0` hash.
    pub ledger_hash: String,
    /// Parent ledger hash.
    pub parent_hash: String,
    /// State SHAMap root (`MLN\0`).
    pub account_hash: String,
    /// Transaction SHAMap root (`SND\0`).
    pub tx_hash: String,
    /// Total drops remaining.
    pub total_drops: u64,
    /// Drops burned in this ledger (`parent.drops - self.drops`).
    pub burned_drops: u64,
    /// Close time in Ripple epoch seconds.
    pub close_time: u32,
    /// Close resolution in seconds.
    pub close_time_resolution: u8,
    /// Close flags.
    pub close_flags: u8,
    /// Close-time agreement flag.
    pub close_agreed: bool,
    /// Whether this ledger is validated by UNL quorum.
    pub validated: bool,
    /// State tree leaf count.
    pub state_leaf_count: usize,
    /// Transaction tree leaf count.
    pub tx_leaf_count: usize,
}

/// P2P overlay, TLS peer table, message counters, and sync state.
#[derive(Debug, Clone, Serialize)]
pub struct OverlayTelemetry {
    /// Active transport mode (`plain`, `tls`, `auto`).
    pub transport_mode: String,
    /// Total connected active peers.
    pub peer_count: usize,
    /// Number of connected peers secured by TLS.
    pub tls_peer_count: usize,
    /// Connected peer rows.
    pub peers: Vec<PeerTelemetry>,
    /// Per-message-type RX and TX counters.
    pub message_counters: OverlayMessageCounters,
    /// Live duplicate-gossip waste and outbound transaction batching metrics.
    pub gossip_efficiency: GossipEfficiencyTelemetry,
    /// Sync engine pending acquisition counts.
    pub sync: SyncTelemetry,
}

/// Live duplicate-gossip waste and outbound transaction batching metrics.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct GossipEfficiencyTelemetry {
    /// Total unique inbound transactions admitted at the peer edge.
    pub tx_rx_unique_total: u64,
    /// Total duplicate inbound transactions dropped at the peer edge.
    pub tx_rx_duplicate_total: u64,
    /// Total raw transaction bytes for unique inbound transactions.
    pub tx_rx_unique_bytes: u64,
    /// Total raw transaction bytes for duplicate inbound transactions.
    pub tx_rx_duplicate_bytes: u64,
    /// Percentage of inbound transactions that were duplicates (`0.0..=100.0`).
    pub duplicate_ratio_pct: f64,
    /// Total outbound `TMTransactions` batch frames written to peers.
    pub tx_batch_frames_tx_total: u64,
    /// Total outbound coalesced multi-transaction writes flushed to peers.
    pub tx_coalesced_writes_total: u64,
    /// Live count of active peers that negotiated `txrr2=1`.
    pub txrr2_peers: usize,
    /// Total short transaction IDs announced via outbound `TMHaveShortTxs`.
    pub txrr2_short_ids_sent_total: u64,
    /// Total inbound `TMHaveShortTxs` short IDs suppressed (already known locally).
    pub txrr2_short_ids_suppressed_total: u64,
    /// Total unseen short transaction IDs requested via outbound `TMGetShortTxs`.
    pub txrr2_short_ids_pulled_total: u64,
    /// Estimated wire bytes saved by `txrr2=1` short-ID duplicate suppression.
    pub txrr2_estimated_bytes_saved: u64,
}

impl GossipEfficiencyTelemetry {
    /// Builds a telemetry snapshot from lock-free [`GossipStatsSnapshot`] counters.
    #[must_use]
    pub fn from_overlay_stats(stats: GossipStatsSnapshot) -> Self {
        let total = stats
            .tx_rx_unique_total
            .saturating_add(stats.tx_rx_duplicate_total);
        let duplicate_ratio_pct = if total == 0 {
            0.0
        } else {
            (stats.tx_rx_duplicate_total as f64 / total as f64) * 100.0
        };
        Self {
            tx_rx_unique_total: stats.tx_rx_unique_total,
            tx_rx_duplicate_total: stats.tx_rx_duplicate_total,
            tx_rx_unique_bytes: stats.tx_rx_unique_bytes,
            tx_rx_duplicate_bytes: stats.tx_rx_duplicate_bytes,
            duplicate_ratio_pct,
            tx_batch_frames_tx_total: stats.tx_batch_frames_tx_total,
            tx_coalesced_writes_total: stats.tx_coalesced_writes_total,
            txrr2_peers: stats.txrr2_peers,
            txrr2_short_ids_sent_total: stats.txrr2_short_ids_sent_total,
            txrr2_short_ids_suppressed_total: stats.txrr2_short_ids_suppressed_total,
            txrr2_short_ids_pulled_total: stats.txrr2_short_ids_pulled_total,
            txrr2_estimated_bytes_saved: stats.txrr2_estimated_bytes_saved,
        }
    }
}

/// Connected peer telemetry row.
#[derive(Debug, Clone, Serialize)]
pub struct PeerTelemetry {
    /// Local peer ID (`peer-1`).
    pub id: String,
    /// Remote socket address.
    pub addr: String,
    /// Connection direction (`inbound` or `outbound`).
    pub direction: String,
    /// Whether connection uses TLS.
    pub tls: bool,
    /// Negotiated TLS protocol version (`TLSv1.2` or `TLSv1.3`); `null` on plain TCP.
    pub tls_version: Option<String>,
    /// Session cookie binding method: `tls_finished_verified` (cookie derived from the TLS
    /// Finished messages, as `rippled` does) or `plain_tcp`.
    pub session_cookie_binding: String,
    /// Lifecycle state (`Connecting`, `Handshaking`, `Active`, `Disconnected`).
    pub state: String,
    /// Negotiated protocol version (`XRPL/2.2`, `XRPL/2.3`).
    pub protocol_version: String,
    /// Peer `n9...` Secp256k1 public key.
    pub public_key: String,
    /// Peer 20-byte node ID hex.
    pub node_id: String,
    /// Peer's most recently announced closed ledger hash.
    pub closed_ledger: Option<String>,
    /// Peer's most recently announced previous ledger hash.
    pub previous_ledger: Option<String>,
    /// Peer's most recently announced ledger sequence.
    pub ledger_seq: Option<u32>,
    /// Peer's latest `NodeStatus`.
    pub node_status: Option<String>,
    /// Ledger tracking state (`Unknown`, `Converged`, `Diverged`).
    pub tracking: String,
    /// Smoothed round-trip ping latency in milliseconds.
    pub latency_ms: Option<u64>,
}

/// Per-message-type RX and TX counters.
#[derive(Debug, Clone, Serialize)]
pub struct OverlayMessageCounters {
    /// Received message counts keyed by protocol type (e.g. `mtPING`, `mtPROPOSE_LEDGER`).
    pub rx: BTreeMap<String, u64>,
    /// Sent message counts keyed by protocol type.
    pub tx: BTreeMap<String, u64>,
    /// Sum of all received overlay messages.
    pub rx_total: u64,
    /// Sum of all sent validator-originated overlay messages.
    pub tx_total: u64,
}

/// Sync engine in-flight counts and off-loop pipeline health.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SyncTelemetry {
    /// Number of closed ledgers currently being acquired.
    pub pending_ledgers_count: usize,
    /// Number of consensus `TxSet`s currently being acquired.
    pub pending_tx_sets_count: usize,
    /// Pending ledgers waiting for their `LiBase` header.
    pub awaiting_base_count: usize,
    /// Pending ledgers holding metadata-only verified headers.
    pub header_only_count: usize,
    /// Completed ledgers awaiting off-loop storage persistence (`AwaitingStorage`).
    pub awaiting_storage_count: usize,
    /// Ledgers currently holding state and transaction trees (`Active` + `AwaitingStorage`).
    pub resident_trees_count: usize,
    /// Peer slots currently waiting on a wire reply (`Sent`).
    pub peer_slots_sent: usize,
    /// Peer slots currently applying in the off-loop coordinator (`Applying`).
    pub peer_slots_applying: usize,
    /// Peers currently deprioritized after a timeout or error reply.
    pub stalled_peers_count: usize,
    /// Commands queued for the off-loop coordinator.
    pub coordinator_queue_depth: usize,
    /// Cumulative peer slots expired on timeout.
    pub peer_slot_timeouts_total: u64,
    /// Cumulative stale `TMLedgerData` replies ignored without clearing a newer slot.
    pub stale_replies_ignored_total: u64,
    /// Cumulative stale `ReplyAcked` events ignored without clearing a newer slot.
    pub stale_acks_ignored_total: u64,
    /// Cumulative SHAMap nodes linked into trees by shard workers.
    pub nodes_applied_total: u64,
    /// Cumulative duplicate, orphaned, or unusable nodes in peer replies.
    pub nodes_unused_total: u64,
    /// Cumulative local NodeStore hits inside shard frontier lookups.
    pub local_hits_total: u64,
    /// Cumulative local NodeStore misses skipped by the per-shard negative cache.
    pub local_neg_cache_hits_total: u64,
}

/// Amendments matrix and 256-ledger flag countdown telemetry.
#[derive(Debug, Clone, Serialize)]
pub struct AmendmentsTelemetry {
    /// Flag-ledger 256 countdown status.
    pub flag_ledger: FlagLedgerCountdown,
    /// Aggregate amendment counts.
    pub summary: AmendmentsSummary,
    /// Full list of tracked amendments (including all 96 mainnet amendments).
    pub items: Vec<AmendmentItem>,
}

/// 256-ledger flag-ledger voting and activation countdown.
#[derive(Debug, Clone, Serialize)]
pub struct FlagLedgerCountdown {
    /// Current LCL sequence.
    pub current_lcl_seq: u32,
    /// Next flag ledger sequence (`seq % 256 == 0`).
    pub next_flag_seq: u32,
    /// Number of ledgers remaining until the next flag ledger (`0` when on a flag ledger).
    pub ledgers_until_flag: u32,
    /// True when `current_lcl_seq + 1` is a flag ledger (`(seq + 1) % 256 == 0`), so validations carry `sfAmendments`.
    pub is_voting_ledger: bool,
    /// True when `current_lcl_seq` itself is a flag ledger (`seq > 0 && seq % 256 == 0`).
    pub is_flag_ledger: bool,
    /// Progress within the 256-ledger window (`1..=256`).
    pub progress_in_period: u32,
}

impl FlagLedgerCountdown {
    /// Computes deterministic 256-ledger flag countdown state from `current_lcl_seq`.
    #[must_use]
    pub const fn from_lcl_seq(current_lcl_seq: u32) -> Self {
        let is_flag_ledger = current_lcl_seq > 0 && current_lcl_seq.is_multiple_of(256);
        let is_voting_ledger = current_lcl_seq.saturating_add(1).is_multiple_of(256);
        let rem = current_lcl_seq % 256;
        let ledgers_until_flag = if is_flag_ledger { 0 } else { 256 - rem };
        let next_flag_seq = if current_lcl_seq == 0 {
            256
        } else {
            ((current_lcl_seq / 256) + 1) * 256
        };
        let progress_in_period = if is_flag_ledger { 256 } else { rem };
        Self {
            current_lcl_seq,
            next_flag_seq,
            ledgers_until_flag,
            is_voting_ledger,
            is_flag_ledger,
            progress_in_period,
        }
    }
}

/// Summary counts across tracked amendments.
#[derive(Debug, Clone, Serialize)]
pub struct AmendmentsSummary {
    /// Total tracked amendments in table.
    pub total: usize,
    /// Total mainnet-96 amendments (`96`).
    pub mainnet_96_total: usize,
    /// Number of mainnet-96 amendments currently enabled.
    pub mainnet_96_enabled: usize,
    /// Total enabled amendments.
    pub enabled: usize,
    /// Total supported amendments.
    pub supported: usize,
    /// Total vetoed amendments.
    pub vetoed: usize,
    /// Total obsolete amendments.
    pub obsolete: usize,
    /// Total amendments currently holding UNL majority.
    pub majority: usize,
}

/// Single amendment status row.
#[derive(Debug, Clone, Serialize)]
pub struct AmendmentItem {
    /// 32-byte amendment ID hex.
    pub id: String,
    /// Canonical amendment name if known.
    pub name: Option<String>,
    /// True if part of the 96 mainnet feature list.
    pub in_mainnet_96: bool,
    /// Enabled on the current validated ledger.
    pub enabled: bool,
    /// Supported by this binary.
    pub supported: bool,
    /// Vetoed by local configuration/operator.
    pub vetoed: bool,
    /// Obsolete/retired.
    pub obsolete: bool,
    /// Ripple-epoch close time when majority started, if in majority.
    pub majority: Option<u32>,
    /// Vote count from last voting round.
    pub count: Option<u32>,
    /// Required quorum threshold from last voting round.
    pub threshold: Option<u32>,
    /// Total trusted validations in last voting round.
    pub validations: Option<u32>,
}

/// NodeStore persistence and cache telemetry.
#[derive(Debug, Clone, Serialize)]
pub struct NodeStoreTelemetry {
    /// Backend name (`Bonneville` or `MemoryNodeStore`).
    pub backend: String,
    /// Directory path on disk, if persistent.
    pub path: Option<String>,
    /// Number of indexed objects in the tx/header log.
    pub object_count: usize,
    /// LRU cache hits.
    pub cache_hits: u64,
    /// LRU cache misses.
    pub cache_misses: u64,
    /// Cache hit ratio (`0.0..=1.0`).
    pub cache_hit_ratio: f64,
    /// Current number of cached objects.
    pub cache_len: usize,
    /// Configured cache capacity.
    pub cache_capacity: usize,
    /// Size of `txs.log` in bytes.
    pub log_bytes: u64,
    /// Legacy index size in bytes (always `0` under Bonneville + `TxLedgerStore`).
    pub idx_bytes: u64,
    /// Number of in-memory ledger snapshots cached by `LedgerManager`.
    pub in_memory_snapshots: usize,
    /// Number of candidate `TxSet`s cached by `LedgerManager`.
    pub cached_tx_sets: usize,
    /// Cumulative full-ledger disk reloads (`load_ledger` calls).
    pub load_ledger_from_disk_total: u64,
    /// Latest ledger sequence committed to Bonneville `FlatState` (`0` if disabled/empty).
    pub bonneville_latest_seq: u32,
    /// Wall-clock milliseconds for the most recent Bonneville `apply_ledger`.
    pub bonneville_last_apply_ms: u64,
    /// Number of state entries changed in the most recent Bonneville `apply_ledger`.
    pub bonneville_last_diff_entries: usize,
    /// Wall-clock milliseconds for parallel tx decode, sig preverify, and prefetch in the last close.
    pub close_last_preverify_ms: u64,
    /// Wall-clock milliseconds for transaction execution passes in the last close.
    pub close_last_tx_exec_ms: u64,
    /// Wall-clock milliseconds for dirty SLE binary encoding in the last close.
    pub close_last_encode_ms: u64,
}

/// Escapes a Prometheus `0.0.4` label value (`\`, `"`, `\n`).
#[must_use]
pub fn escape_prom_label(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Renders [`TelemetrySnapshot`] in Prometheus text exposition format (`version=0.0.4`).
#[must_use]
pub fn render_prometheus_metrics(snap: &TelemetrySnapshot) -> String {
    let mut out = String::with_capacity(4096);

    write_metric_u64(
        &mut out,
        "xrpl_ledger_seq",
        "Last closed ledger sequence number.",
        "gauge",
        u64::from(snap.ledger.lcl.ledger_seq),
    );
    write_metric_u64(
        &mut out,
        "xrpl_validated_ledger_seq",
        "Latest UNL-validated ledger sequence number.",
        "gauge",
        u64::from(snap.ledger.validated.ledger_seq),
    );
    write_metric_u64(
        &mut out,
        "xrpl_total_drops",
        "Total XRP drops remaining in the last closed ledger.",
        "gauge",
        snap.ledger.total_drops,
    );
    write_metric_u64(
        &mut out,
        "xrpl_burned_drops_total",
        "Cumulative XRP drops burned by transaction fees since genesis.",
        "counter",
        snap.ledger.total_burned_drops,
    );
    write_metric_u64(
        &mut out,
        "xrpl_peer_count",
        "Number of active connected P2P overlay peers.",
        "gauge",
        snap.overlay.peer_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_tls_peer_count",
        "Number of active P2P overlay peers secured by TLS.",
        "gauge",
        snap.overlay.tls_peer_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_consensus_proposers",
        "Active peer proposers in the current consensus round.",
        "gauge",
        snap.consensus.peer_proposals_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_consensus_disputes",
        "Number of disputed transactions in the current consensus round.",
        "gauge",
        snap.consensus.disputed_txs_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_consensus_round_elapsed_ms",
        "Elapsed milliseconds in the current consensus round.",
        "gauge",
        snap.consensus.round_duration_ms,
    );
    write_metric_u64(
        &mut out,
        "xrpl_consensus_unl_size",
        "Configured trusted UNL validator count.",
        "gauge",
        snap.consensus.unl_size as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_consensus_unl_quorum",
        "Required UNL validation quorum.",
        "gauge",
        snap.consensus.unl_quorum as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_consensus_validations_received",
        "Current validations tracked from peers and self.",
        "gauge",
        snap.consensus.validations_received_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_consensus_laggards",
        "Online UNL validators lagging behind working ledger sequence.",
        "gauge",
        snap.consensus.laggards_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_amendments_enabled",
        "Total enabled amendments on the validated ledger.",
        "gauge",
        snap.amendments.summary.enabled as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_amendments_mainnet96_enabled",
        "Number of enabled mainnet-96 amendments.",
        "gauge",
        snap.amendments.summary.mainnet_96_enabled as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_flag_ledger_countdown",
        "Ledgers remaining until the next 256-ledger flag ledger.",
        "gauge",
        u64::from(snap.amendments.flag_ledger.ledgers_until_flag),
    );
    write_metric_u64(
        &mut out,
        "xrpl_nodestore_objects",
        "Total unique objects indexed in NodeStore.",
        "gauge",
        snap.nodestore.object_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_nodestore_cache_hits",
        "NodeStore LRU read cache hits.",
        "counter",
        snap.nodestore.cache_hits,
    );
    write_metric_u64(
        &mut out,
        "xrpl_nodestore_cache_misses",
        "NodeStore LRU read cache misses.",
        "counter",
        snap.nodestore.cache_misses,
    );
    write_metric_u64(
        &mut out,
        "xrpl_nodestore_log_bytes",
        "Tx/header log (txs.log) file size in bytes.",
        "gauge",
        snap.nodestore.log_bytes,
    );
    write_metric_u64(
        &mut out,
        "xrpl_nodestore_idx_bytes",
        "Legacy index file size in bytes (0 under Bonneville).",
        "gauge",
        snap.nodestore.idx_bytes,
    );
    write_metric_u64(
        &mut out,
        "xrpl_open_ledger_txs",
        "Candidate transactions currently applied to the open ledger.",
        "gauge",
        snap.ledger.open.candidate_tx_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_held_txs",
        "Transactions currently held for retry.",
        "gauge",
        snap.ledger.open.held_tx_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_uptime_seconds",
        "Validator process uptime in seconds.",
        "counter",
        snap.node.uptime_s,
    );
    write_metric_u64(
        &mut out,
        "xrpl_process_resident_memory_bytes",
        "Process resident set size (RSS) in bytes.",
        "gauge",
        snap.runtime.rss_bytes,
    );
    write_metric_u64(
        &mut out,
        "xrpl_process_virtual_memory_bytes",
        "Process virtual memory size (VSZ) in bytes.",
        "gauge",
        snap.runtime.vsz_bytes,
    );
    write_metric_u64(
        &mut out,
        "xrpl_event_loop_max_stall_ms",
        "Maximum single event-loop handler duration observed in milliseconds.",
        "gauge",
        snap.runtime.event_loop_max_stall_ms,
    );
    write_metric_u64(
        &mut out,
        "xrpl_last_ledger_acquire_ms",
        "Wall-clock milliseconds to acquire the most recent ledger.",
        "gauge",
        snap.runtime.last_ledger_acquire_ms,
    );
    write_metric_u64(
        &mut out,
        "xrpl_last_store_persist_ms",
        "Wall-clock milliseconds for the most recent off-loop ledger persistence.",
        "gauge",
        snap.runtime.last_store_persist_ms,
    );
    write_metric_u64(
        &mut out,
        "xrpl_last_close_ledger_ms",
        "Wall-clock milliseconds for the most recent consensus close_ledger.",
        "gauge",
        snap.runtime.last_close_ledger_ms,
    );
    write_metric_u64(
        &mut out,
        "xrpl_wrong_ledger_switches_total",
        "Cumulative transitions into WrongLedger mode.",
        "counter",
        snap.runtime.wrong_ledger_switches_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_validated_tip_lag_ledgers",
        "Validated tip lag behind the highest peer-announced ledger.",
        "gauge",
        u64::from(snap.runtime.validated_tip_lag_ledgers),
    );
    write_metric_u64(
        &mut out,
        "xrpl_complete_ledgers_gaps",
        "Number of disjoint gaps in complete_ledgers.",
        "gauge",
        snap.runtime.complete_ledgers_gaps as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_validated_durable_lag_ledgers",
        "Ledgers validated ahead of the durable persisted tip.",
        "gauge",
        u64::from(snap.runtime.validated_durable_lag_ledgers),
    );
    write_metric_u64(
        &mut out,
        "xrpl_http_connections_accepted_total",
        "Cumulative HTTP/RPC TCP connections accepted.",
        "counter",
        snap.runtime.http_connections_accepted_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_http_connections_active",
        "Currently active HTTP/RPC TCP connections.",
        "gauge",
        snap.runtime.http_connections_active,
    );
    write_metric_u64(
        &mut out,
        "xrpl_http_connections_rejected_total",
        "Cumulative HTTP/RPC TCP connections rejected by global or per-IP caps.",
        "counter",
        snap.runtime.http_connections_rejected_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_http_keepalive_requests_total",
        "Cumulative HTTP requests served on reused keep-alive connections.",
        "counter",
        snap.runtime.http_keepalive_requests_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_rpc_requests_total",
        "Cumulative JSON-RPC requests dispatched.",
        "counter",
        snap.runtime.rpc_requests_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_rpc_requests_rejected_overload_total",
        "Cumulative JSON-RPC requests shed due to overload.",
        "counter",
        snap.runtime.rpc_requests_rejected_overload_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_rpc_inflight_reads",
        "Currently in-flight RPC read requests.",
        "gauge",
        snap.runtime.rpc_inflight_reads,
    );
    write_metric_u64(
        &mut out,
        "xrpl_rpc_inflight_writes",
        "Currently in-flight RPC write/admin requests.",
        "gauge",
        snap.runtime.rpc_inflight_writes,
    );
    write_metric_u64(
        &mut out,
        "xrpl_rpc_queue_wait_us_max",
        "Maximum observed RPC command queue wait in microseconds.",
        "gauge",
        snap.runtime.rpc_queue_wait_us_max,
    );
    write_metric_u64(
        &mut out,
        "xrpl_overlay_bulk_dropped_total",
        "Cumulative bulk overlay messages dropped under queue saturation.",
        "counter",
        snap.runtime.overlay_bulk_dropped_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_nodestore_in_memory_snapshots",
        "Number of full ledger snapshots resident in LedgerManager cache.",
        "gauge",
        snap.nodestore.in_memory_snapshots as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_nodestore_load_ledger_from_disk_total",
        "Cumulative full-ledger disk reloads via load_ledger.",
        "counter",
        snap.nodestore.load_ledger_from_disk_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_bonneville_latest_seq",
        "Latest ledger sequence committed to Bonneville FlatState.",
        "gauge",
        u64::from(snap.nodestore.bonneville_latest_seq),
    );
    write_metric_u64(
        &mut out,
        "xrpl_bonneville_last_apply_ms",
        "Wall-clock milliseconds for the most recent Bonneville apply_ledger.",
        "gauge",
        snap.nodestore.bonneville_last_apply_ms,
    );
    write_metric_u64(
        &mut out,
        "xrpl_bonneville_last_diff_entries",
        "Number of state entries changed in the most recent Bonneville apply_ledger.",
        "gauge",
        snap.nodestore.bonneville_last_diff_entries as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_close_last_preverify_ms",
        "Wall-clock milliseconds for parallel tx decode, sig preverify, and prefetch in the last ledger close.",
        "gauge",
        snap.nodestore.close_last_preverify_ms,
    );
    write_metric_u64(
        &mut out,
        "xrpl_close_last_tx_exec_ms",
        "Wall-clock milliseconds for transaction execution passes in the last ledger close.",
        "gauge",
        snap.nodestore.close_last_tx_exec_ms,
    );
    write_metric_u64(
        &mut out,
        "xrpl_close_last_encode_ms",
        "Wall-clock milliseconds for dirty SLE binary encoding in the last ledger close.",
        "gauge",
        snap.nodestore.close_last_encode_ms,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_pending_ledgers",
        "Number of closed ledgers currently pending acquisition.",
        "gauge",
        snap.overlay.sync.pending_ledgers_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_awaiting_base",
        "Pending ledgers waiting for a LiBase header.",
        "gauge",
        snap.overlay.sync.awaiting_base_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_header_only",
        "Pending ledgers holding verified headers only.",
        "gauge",
        snap.overlay.sync.header_only_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_awaiting_storage",
        "Completed ledgers awaiting off-loop storage persistence.",
        "gauge",
        snap.overlay.sync.awaiting_storage_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_resident_trees",
        "Ledgers currently holding state and transaction trees in sync.",
        "gauge",
        snap.overlay.sync.resident_trees_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_peer_slots_sent",
        "Global peer slots currently waiting on a wire reply.",
        "gauge",
        snap.overlay.sync.peer_slots_sent as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_peer_slots_applying",
        "Global peer slots currently applying in the off-loop coordinator.",
        "gauge",
        snap.overlay.sync.peer_slots_applying as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_stalled_peers",
        "Peers currently deprioritized after timeout or error.",
        "gauge",
        snap.overlay.sync.stalled_peers_count as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_coordinator_queue_depth",
        "Commands queued for the off-loop fetch coordinator.",
        "gauge",
        snap.overlay.sync.coordinator_queue_depth as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_peer_slot_timeouts_total",
        "Cumulative peer slots expired on timeout.",
        "counter",
        snap.overlay.sync.peer_slot_timeouts_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_stale_replies_ignored_total",
        "Cumulative stale TMLedgerData replies ignored.",
        "counter",
        snap.overlay.sync.stale_replies_ignored_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_stale_acks_ignored_total",
        "Cumulative stale ReplyAcked events ignored.",
        "counter",
        snap.overlay.sync.stale_acks_ignored_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_nodes_applied_total",
        "Cumulative SHAMap nodes linked into trees by shard workers.",
        "counter",
        snap.overlay.sync.nodes_applied_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_nodes_unused_total",
        "Cumulative duplicate, orphaned, or unusable nodes in peer replies.",
        "counter",
        snap.overlay.sync.nodes_unused_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_local_hits_total",
        "Cumulative local NodeStore hits inside shard frontier lookups.",
        "counter",
        snap.overlay.sync.local_hits_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_sync_local_neg_cache_hits_total",
        "Cumulative local NodeStore misses skipped by per-shard negative cache.",
        "counter",
        snap.overlay.sync.local_neg_cache_hits_total,
    );

    write_metric_u64(
        &mut out,
        "xrpl_overlay_gossip_tx_rx_unique_total",
        "Total unique inbound transactions admitted at the peer edge.",
        "counter",
        snap.overlay.gossip_efficiency.tx_rx_unique_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_overlay_gossip_tx_rx_duplicate_total",
        "Total duplicate inbound transactions dropped at the peer edge.",
        "counter",
        snap.overlay.gossip_efficiency.tx_rx_duplicate_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_overlay_gossip_tx_rx_unique_bytes",
        "Total raw transaction bytes for unique inbound transactions.",
        "counter",
        snap.overlay.gossip_efficiency.tx_rx_unique_bytes,
    );
    write_metric_u64(
        &mut out,
        "xrpl_overlay_gossip_tx_rx_duplicate_bytes",
        "Total raw transaction bytes for duplicate inbound transactions.",
        "counter",
        snap.overlay.gossip_efficiency.tx_rx_duplicate_bytes,
    );
    write_metric_u64(
        &mut out,
        "xrpl_overlay_gossip_tx_batch_frames_tx_total",
        "Total outbound TMTransactions batch frames written to peers.",
        "counter",
        snap.overlay.gossip_efficiency.tx_batch_frames_tx_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_overlay_gossip_tx_coalesced_writes_total",
        "Total outbound coalesced multi-transaction writes flushed to peers.",
        "counter",
        snap.overlay.gossip_efficiency.tx_coalesced_writes_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_overlay_gossip_txrr2_peers",
        "Live count of active peers that negotiated txrr2=1.",
        "gauge",
        snap.overlay.gossip_efficiency.txrr2_peers as u64,
    );
    write_metric_u64(
        &mut out,
        "xrpl_overlay_gossip_txrr2_short_ids_sent_total",
        "Total short transaction IDs announced via outbound TMHaveShortTxs.",
        "counter",
        snap.overlay.gossip_efficiency.txrr2_short_ids_sent_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_overlay_gossip_txrr2_short_ids_suppressed_total",
        "Total inbound TMHaveShortTxs short IDs suppressed locally.",
        "counter",
        snap.overlay
            .gossip_efficiency
            .txrr2_short_ids_suppressed_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_overlay_gossip_txrr2_short_ids_pulled_total",
        "Total unseen short transaction IDs requested via outbound TMGetShortTxs.",
        "counter",
        snap.overlay.gossip_efficiency.txrr2_short_ids_pulled_total,
    );
    write_metric_u64(
        &mut out,
        "xrpl_overlay_gossip_txrr2_estimated_bytes_saved",
        "Estimated wire bytes saved by txrr2=1 short-ID duplicate suppression.",
        "counter",
        snap.overlay.gossip_efficiency.txrr2_estimated_bytes_saved,
    );

    if !snap.runtime.event_loop_stalls.is_empty() {
        let _ = writeln!(
            out,
            "# HELP xrpl_event_loop_stalls_total Event-loop handler stalls exceeding 50ms by handler."
        );
        let _ = writeln!(out, "# TYPE xrpl_event_loop_stalls_total counter");
        for (handler, count) in &snap.runtime.event_loop_stalls {
            let escaped = escape_prom_label(handler);
            let _ = writeln!(
                out,
                "xrpl_event_loop_stalls_total{{handler=\"{escaped}\"}} {count}"
            );
        }
    }

    let _ = writeln!(
        out,
        "# HELP xrpl_overlay_messages_total Overlay protocol messages by direction and wire message type."
    );
    let _ = writeln!(out, "# TYPE xrpl_overlay_messages_total counter");
    for (msg_type, count) in &snap.overlay.message_counters.rx {
        let escaped = escape_prom_label(msg_type);
        let _ = writeln!(
            out,
            "xrpl_overlay_messages_total{{direction=\"rx\",type=\"{escaped}\"}} {count}"
        );
    }
    for (msg_type, count) in &snap.overlay.message_counters.tx {
        let escaped = escape_prom_label(msg_type);
        let _ = writeln!(
            out,
            "xrpl_overlay_messages_total{{direction=\"tx\",type=\"{escaped}\"}} {count}"
        );
    }

    out
}

fn write_metric_u64(out: &mut String, name: &str, help: &str, mtype: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {mtype}");
    let _ = writeln!(out, "{name} {value}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_ledger_countdown_handles_boundaries() {
        let f1 = FlagLedgerCountdown::from_lcl_seq(1);
        assert_eq!(f1.next_flag_seq, 256);
        assert_eq!(f1.ledgers_until_flag, 255);
        assert!(!f1.is_voting_ledger);
        assert!(!f1.is_flag_ledger);
        assert_eq!(f1.progress_in_period, 1);

        let f255 = FlagLedgerCountdown::from_lcl_seq(255);
        assert_eq!(f255.next_flag_seq, 256);
        assert_eq!(f255.ledgers_until_flag, 1);
        assert!(f255.is_voting_ledger);
        assert!(!f255.is_flag_ledger);
        assert_eq!(f255.progress_in_period, 255);

        let f256 = FlagLedgerCountdown::from_lcl_seq(256);
        assert_eq!(f256.next_flag_seq, 512);
        assert_eq!(f256.ledgers_until_flag, 0);
        assert!(!f256.is_voting_ledger);
        assert!(f256.is_flag_ledger);
        assert_eq!(f256.progress_in_period, 256);
    }

    #[test]
    fn prometheus_label_escaping_and_metrics_format() {
        assert_eq!(
            escape_prom_label("mt\"test\\\nline"),
            "mt\\\"test\\\\\\nline"
        );
    }

    #[test]
    fn parse_ps_rss_vsz_kib_parses_standard_ps_output() {
        assert_eq!(
            parse_ps_rss_vsz_kib("  131072 4194304\n"),
            Some((131_072 * 1024, 4_194_304 * 1024))
        );
        assert_eq!(parse_ps_rss_vsz_kib(""), None);
        assert_eq!(parse_ps_rss_vsz_kib("invalid 123"), None);
    }

    #[test]
    fn gossip_efficiency_ratio_and_byte_accounting() {
        let empty = GossipEfficiencyTelemetry::from_overlay_stats(GossipStatsSnapshot::default());
        assert_eq!(empty.tx_rx_unique_total, 0);
        assert_eq!(empty.tx_rx_duplicate_total, 0);
        assert_eq!(empty.duplicate_ratio_pct, 0.0);

        let snap = GossipEfficiencyTelemetry::from_overlay_stats(GossipStatsSnapshot {
            tx_rx_unique_total: 25,
            tx_rx_duplicate_total: 75,
            tx_rx_unique_bytes: 5_000,
            tx_rx_duplicate_bytes: 15_000,
            tx_batch_frames_tx_total: 12,
            tx_coalesced_writes_total: 18,
            txrr2_peers: 6,
            txrr2_short_ids_sent_total: 120,
            txrr2_short_ids_suppressed_total: 90,
            txrr2_short_ids_pulled_total: 15,
            txrr2_estimated_bytes_saved: 90 * 412,
        });
        assert_eq!(snap.tx_rx_unique_total, 25);
        assert_eq!(snap.tx_rx_duplicate_total, 75);
        assert_eq!(snap.tx_rx_unique_bytes, 5_000);
        assert_eq!(snap.tx_rx_duplicate_bytes, 15_000);
        assert!((snap.duplicate_ratio_pct - 75.0).abs() < 1e-9);
        assert_eq!(snap.tx_batch_frames_tx_total, 12);
        assert_eq!(snap.tx_coalesced_writes_total, 18);
        assert_eq!(snap.txrr2_peers, 6);
        assert_eq!(snap.txrr2_short_ids_sent_total, 120);
        assert_eq!(snap.txrr2_short_ids_suppressed_total, 90);
        assert_eq!(snap.txrr2_short_ids_pulled_total, 15);
        assert_eq!(snap.txrr2_estimated_bytes_saved, 90 * 412);
    }

    #[test]
    fn validation_race_ring_buffer_eviction_and_per_ledger_bounds() {
        let mut tracker = ValidationRaceTracker::default();

        // Push 25 ledger sequences; only the latest 20 (seqs 6..=25) may be retained.
        for seq in 1..=25u32 {
            tracker.record_arrival(
                seq,
                format!("HASH_{seq}"),
                "n9peerA".to_owned(),
                1_000_000 + u64::from(seq) * 1_000,
                false,
                true,
            );
        }
        assert_eq!(tracker.ledgers.len(), VALIDATION_RACE_MAX_LEDGERS);
        assert_eq!(tracker.ledgers.front().unwrap().ledger_seq, 6);
        assert_eq!(tracker.ledgers.back().unwrap().ledger_seq, 25);

        // A stale ledger older than the oldest retained (seq 3 < 6) must be ignored.
        tracker.record_arrival(
            3,
            "HASH_3".to_owned(),
            "n9stale".to_owned(),
            999,
            false,
            true,
        );
        assert_eq!(tracker.ledgers.len(), VALIDATION_RACE_MAX_LEDGERS);
        assert_eq!(tracker.ledgers.front().unwrap().ledger_seq, 6);

        // Duplicate pubkey for the same ledger sequence must be ignored.
        tracker.record_arrival(
            25,
            "HASH_25".to_owned(),
            "n9peerA".to_owned(),
            1_025_500,
            false,
            true,
        );
        assert_eq!(tracker.ledgers.back().unwrap().arrivals.len(), 1);

        // Push 80 distinct validators for seq 25; must cap strictly at 64.
        for i in 0..80usize {
            tracker.record_arrival(
                25,
                "HASH_25".to_owned(),
                format!("n9val_{i:03}"),
                1_025_000 + i as u64,
                false,
                true,
            );
        }
        assert_eq!(
            tracker.ledgers.back().unwrap().arrivals.len(),
            VALIDATION_RACE_MAX_ARRIVALS_PER_LEDGER
        );
    }

    #[test]
    fn validation_race_rank_percentiles_and_summary() {
        let mut tracker = ValidationRaceTracker::default();

        // Observer-only ledger (no self arrival) -> self stats remain None.
        tracker.record_arrival(
            100,
            "H100".to_owned(),
            "n9peer1".to_owned(),
            10_000,
            false,
            true,
        );
        let obs = tracker.snapshot();
        assert_eq!(obs.tracked_ledgers, 1);
        assert_eq!(obs.self_p50_delta_ms, None);
        assert_eq!(obs.self_p90_delta_ms, None);
        assert_eq!(obs.self_top3_pct, None);
        assert_eq!(obs.self_rank_avg, None);
        let latest_obs = obs.latest.expect("latest should be present");
        assert_eq!(latest_obs.ledger_seq, 100);
        assert_eq!(latest_obs.self_rank, None);
        assert_eq!(latest_obs.self_delta_ms, None);

        // Add 4 ledgers where self participates with known ranks and deltas:
        // seq 101: self is 1st (delta 0ms)
        tracker.record_arrival(
            101,
            "H101".to_owned(),
            "n9self".to_owned(),
            20_000,
            true,
            true,
        );
        tracker.record_arrival(
            101,
            "H101".to_owned(),
            "n9p1".to_owned(),
            20_040,
            false,
            true,
        );

        // seq 102: self is 2nd (delta 15ms)
        tracker.record_arrival(
            102,
            "H102".to_owned(),
            "n9p1".to_owned(),
            30_000,
            false,
            true,
        );
        tracker.record_arrival(
            102,
            "H102".to_owned(),
            "n9self".to_owned(),
            30_015,
            true,
            true,
        );
        tracker.record_arrival(
            102,
            "H102".to_owned(),
            "n9p2".to_owned(),
            30_030,
            false,
            false,
        );

        // seq 103: self is 3rd (delta 50ms)
        tracker.record_arrival(
            103,
            "H103".to_owned(),
            "n9p1".to_owned(),
            40_000,
            false,
            true,
        );
        tracker.record_arrival(
            103,
            "H103".to_owned(),
            "n9p2".to_owned(),
            40_020,
            false,
            true,
        );
        tracker.record_arrival(
            103,
            "H103".to_owned(),
            "n9self".to_owned(),
            40_050,
            true,
            true,
        );

        // seq 104: self is 4th (delta 120ms)
        tracker.record_arrival(
            104,
            "H104".to_owned(),
            "n9p1".to_owned(),
            50_000,
            false,
            true,
        );
        tracker.record_arrival(
            104,
            "H104".to_owned(),
            "n9p2".to_owned(),
            50_030,
            false,
            true,
        );
        tracker.record_arrival(
            104,
            "H104".to_owned(),
            "n9p3".to_owned(),
            50_080,
            false,
            true,
        );
        tracker.record_arrival(
            104,
            "H104".to_owned(),
            "n9self".to_owned(),
            50_120,
            true,
            true,
        );

        let snap = tracker.snapshot();
        assert_eq!(snap.tracked_ledgers, 5);
        // Sorted self deltas: [0, 15, 50, 120] -> p50 = index 1 (15), p90 = index 3 (120)
        assert_eq!(snap.self_p50_delta_ms, Some(15));
        assert_eq!(snap.self_p90_delta_ms, Some(120));
        // Ranks: [1, 2, 3, 4] -> top3 = 3/4 = 75.0%, avg = 10/4 = 2.5
        assert!((snap.self_top3_pct.unwrap() - 75.0).abs() < 1e-9);
        assert!((snap.self_rank_avg.unwrap() - 2.5).abs() < 1e-9);

        let latest = snap.latest.expect("latest should be seq 104");
        assert_eq!(latest.ledger_seq, 104);
        assert_eq!(latest.ledger_hash, "H104");
        assert_eq!(latest.first_seen_ms, 50_000);
        assert_eq!(latest.self_rank, Some(4));
        assert_eq!(latest.self_delta_ms, Some(120));
        assert_eq!(latest.arrivals.len(), 4);
        assert_eq!(latest.arrivals[0].delta_ms, 0);
        assert_eq!(latest.arrivals[3].pubkey, "n9self");
        assert!(latest.arrivals[3].is_self);
    }
}
