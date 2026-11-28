//! `ValidatorNode` async Tokio coordinator wiring overlay, RCPA consensus,
//! transaction pool/relay, `LedgerManager`, `SyncEngine`, and RPC commands.

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use xrpl_codec::{deserialize, sf, stobject_to_json, transaction_id};
use xrpl_consensus::{
    ConsensusAction, ConsensusConfig, ConsensusEngine, ConsensusMode, ConsensusParms,
    ConsensusPhase, LedgerExecutor, PeerProposal, Proposal, SeqProxy, SignedValidation, TxSet,
};
use xrpl_crypto::{sha512_half, AccountId, Hash256, NodePublicKey};
use xrpl_nodestore::LedgerSnapshot;
use xrpl_overlay::handshake::RIPPLE_EPOCH_UNIX_OFFSET;
use xrpl_overlay::messages::{
    NodeEvent, NodeStatus, PeerMessage, TMProposeSet, TMStatusChange, TMTransaction, TMValidation,
    TransactionStatus,
};
use xrpl_overlay::{OverlayConfig, OverlayEvent, OverlayHandle, OverlayManager, PeerId};
use xrpl_shamap::{LedgerHeader, SHAMapKind};
use xrpl_tx_engine::flags::{
    LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_DISALLOW_XRP, LSF_GLOBAL_FREEZE,
    LSF_NO_FREEZE, LSF_PASSWORD_SPENT, LSF_REQUIRE_AUTH, LSF_REQUIRE_DEST_TAG,
};
use xrpl_tx_engine::{is_pseudo_tx, ApplyFlags, Keylet, OpenView, ReadView, TransactionEngine};

use crate::config::ValidatorConfig;
use crate::error::{RpcError, ValidatorError};
use crate::ledger_store::LedgerManager;
use crate::rpc::spawn_rpc_server;
use crate::sync::{CompletedSync, SyncEngine};

const CONSENSUS_TICK_MS: u64 = 250;
const STANDALONE_TX_BATCH_MS: u64 = 250;
const STANDALONE_IDLE_CLOSE_MS: u64 = 2_000;
const PEER_RECONNECT_INTERVAL_MS: u64 = 1_500;
const MAX_SEEN_CACHE: usize = 16_384;

/// Cloneable handle for querying and controlling a running [`ValidatorNode`].
#[derive(Debug, Clone)]
pub struct ValidatorHandle {
    cmd_tx: mpsc::Sender<NodeCommand>,
    shutdown_tx: watch::Sender<bool>,
    local_peer_addr: SocketAddr,
    rpc_addr: Option<SocketAddr>,
    node_public_key: NodePublicKey,
    validator_public_key: Option<NodePublicKey>,
}

impl ValidatorHandle {
    /// Returns the bound P2P overlay TCP socket address.
    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.local_peer_addr
    }

    /// Returns the bound HTTP JSON-RPC socket address, if enabled.
    #[must_use]
    pub const fn rpc_addr(&self) -> Option<SocketAddr> {
        self.rpc_addr
    }

    /// Returns the local node's `n9...` public key.
    #[must_use]
    pub const fn node_public_key(&self) -> NodePublicKey {
        self.node_public_key
    }

    /// Returns the configured validator public key, if validating.
    #[must_use]
    pub const fn validator_public_key(&self) -> Option<NodePublicKey> {
        self.validator_public_key
    }

    /// Executes a JSON-RPC method against the running node.
    pub async fn call_rpc(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let (tx, rx) = oneshot::channel();
        let cmd = match method {
            "server_info" => NodeCommand::ServerInfo(tx),
            "consensus_info" => NodeCommand::ConsensusInfo(tx),
            "ledger" => NodeCommand::Ledger { params, reply: tx },
            "account_info" => NodeCommand::AccountInfo { params, reply: tx },
            "submit" => NodeCommand::Submit { params, reply: tx },
            "feature" => NodeCommand::Feature { params, reply: tx },
            _ => {
                return Err(RpcError::unknown_cmd(format!("Unknown method `{method}`.")));
            }
        };
        self.cmd_tx
            .send(cmd)
            .await
            .map_err(|_| RpcError::bad_syntax("validator node has shut down"))?;
        rx.await
            .map_err(|_| RpcError::bad_syntax("validator node dropped RPC reply"))?
    }

    /// Dials an outbound peer address via the node's overlay manager.
    pub async fn connect_peer(&self, addr: SocketAddr) -> Result<PeerId, ValidatorError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(NodeCommand::ConnectPeer { addr, reply: tx })
            .await
            .map_err(|_| ValidatorError::Startup("node shut down".to_owned()))?;
        rx.await
            .map_err(|_| ValidatorError::Startup("node dropped reply".to_owned()))?
    }

    /// Signals graceful shutdown to the validator node and RPC server.
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Running validator instance owning background tasks until [`RunningValidator::shutdown`] is awaited.
#[derive(Debug)]
pub struct RunningValidator {
    handle: ValidatorHandle,
    node_task: JoinHandle<Result<(), ValidatorError>>,
    connector_task: Option<JoinHandle<()>>,
    rpc_task: Option<JoinHandle<()>>,
}

impl RunningValidator {
    /// Returns a cloneable [`ValidatorHandle`].
    #[must_use]
    pub fn handle(&self) -> ValidatorHandle {
        self.handle.clone()
    }

    /// Gracefully stops the RPC server, peer connector, overlay, and `NodeStore`.
    pub async fn shutdown(self) -> Result<(), ValidatorError> {
        self.handle.trigger_shutdown();
        if let Some(t) = self.rpc_task {
            let _ = t.await;
        }
        if let Some(t) = self.connector_task {
            let _ = t.await;
        }
        match self.node_task.await {
            Ok(res) => res,
            Err(e) => Err(ValidatorError::Startup(format!("node task panicked: {e}"))),
        }
    }
}

enum NodeCommand {
    ServerInfo(oneshot::Sender<Result<Value, RpcError>>),
    ConsensusInfo(oneshot::Sender<Result<Value, RpcError>>),
    Ledger {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    AccountInfo {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    Submit {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    Feature {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    ConnectPeer {
        addr: SocketAddr,
        reply: oneshot::Sender<Result<PeerId, ValidatorError>>,
    },
}

/// Async XRPL validator node coordinator (`ValidatorNode`).
pub struct ValidatorNode;

impl ValidatorNode {
    /// Initializes storage, overlay, consensus, and optional JSON-RPC server, and spawns the
    /// coordinator event loop.
    pub async fn start(cfg: ValidatorConfig) -> Result<RunningValidator, ValidatorError> {
        let mut ledger_mgr = LedgerManager::open_or_init(&cfg)?;
        let (lcl_seq, lcl_hash) = ledger_mgr.lcl();
        let lcl_snap = ledger_mgr.lcl_snapshot()?;

        // Plain-TCP Session-Signature alignment with e2e/harness/overlay.py:736.
        let mut overlay_cfg = OverlayConfig::new(
            cfg.node_public_key,
            cfg.node_private_key.clone(),
            cfg.peer_addr,
        );
        overlay_cfg.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        overlay_cfg.network_id = cfg.network_id;
        overlay_cfg.closed_ledger = Some(lcl_hash);
        overlay_cfg.previous_ledger = Some(Hash256(lcl_snap.header.parent_hash));
        overlay_cfg.closed_ledger_seq = Some(lcl_seq);

        let (overlay, overlay_rx) = OverlayManager::start(overlay_cfg).await?;
        let local_peer_addr = overlay.local_addr();

        let (proposing, validator_keys) = if let Some(vk) = &cfg.validator_keys {
            (true, Some((vk.public_key, vk.private_key.clone())))
        } else if cfg.standalone {
            (
                true,
                Some((cfg.node_public_key, cfg.node_private_key.clone())),
            )
        } else {
            (false, None)
        };

        let mut trusted_unl = cfg.validators.clone();
        if (cfg.standalone || cfg.quorum_override == Some(1)) && trusted_unl.is_empty() {
            if let Some((pk, _)) = &validator_keys {
                trusted_unl.push(*pk);
            }
        }

        let parms = ConsensusParms {
            ledger_idle_interval_ms: cfg.idle_interval_ms,
            enforce_resolution_idle_floor: cfg.enforce_resolution_idle_floor,
            ..ConsensusParms::default()
        };
        let consensus_cfg = ConsensusConfig {
            validator_keys: validator_keys.clone(),
            parms,
            trusted_unl: trusted_unl.clone(),
            proposing,
            require_trusted_proposals: !trusted_unl.is_empty(),
            validation_cookie: 1,
            quorum_override: cfg.quorum_override,
        };

        let boot_instant = Instant::now();
        let now_s = ripple_epoch_now_u32();
        let engine = ConsensusEngine::new(consensus_cfg, lcl_snap.header.clone(), now_s, 0);
        let open_view = ledger_mgr.new_open_view()?;

        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut handle = ValidatorHandle {
            cmd_tx,
            shutdown_tx: shutdown_tx.clone(),
            local_peer_addr,
            rpc_addr: None,
            node_public_key: cfg.node_public_key,
            validator_public_key: validator_keys.map(|(pk, _)| pk),
        };

        let rpc_task = if let Some(rpc_bind) = cfg.rpc_addr {
            let (bound_rpc, task) =
                spawn_rpc_server(rpc_bind, handle.clone(), shutdown_rx.clone()).await?;
            handle.rpc_addr = Some(bound_rpc);
            Some(task)
        } else {
            None
        };

        let connector_task =
            if !cfg.standalone && (!cfg.ips_fixed.is_empty() || !cfg.ips.is_empty()) {
                let mut targets = cfg.ips_fixed.clone();
                for addr in &cfg.ips {
                    if !targets.contains(addr) {
                        targets.push(*addr);
                    }
                }
                Some(tokio::spawn(run_peer_connector(
                    overlay.clone(),
                    targets,
                    local_peer_addr,
                    shutdown_rx.clone(),
                )))
            } else {
                None
            };

        let effective_quorum = cfg.effective_quorum();
        let state = NodeRuntime {
            cfg,
            proposing,
            effective_quorum,
            boot_instant,
            ledger_mgr,
            engine,
            open_view,
            sync: SyncEngine::new(),
            overlay,
            overlay_rx,
            cmd_rx,
            shutdown_rx,
            open_started: Instant::now(),
            deferred_txs: BTreeMap::new(),
            held_txs: BTreeMap::new(),
            seen_txs: HashSet::new(),
            seen_proposals: HashSet::new(),
            seen_validations: HashSet::new(),
            last_self_validation: None,
            amendment_votes_by_seq: BTreeMap::new(),
        };

        let node_task = tokio::spawn(state.run());
        info!(
            peer_addr = %local_peer_addr,
            rpc_addr = ?handle.rpc_addr,
            pubkey = %handle.node_public_key,
            "xrpl-validator started"
        );

        Ok(RunningValidator {
            handle,
            node_task,
            connector_task,
            rpc_task,
        })
    }
}

struct NodeRuntime {
    cfg: ValidatorConfig,
    proposing: bool,
    effective_quorum: usize,
    boot_instant: Instant,
    ledger_mgr: LedgerManager,
    engine: ConsensusEngine,
    open_view: OpenView,
    sync: SyncEngine,
    overlay: OverlayHandle,
    overlay_rx: mpsc::Receiver<OverlayEvent>,
    cmd_rx: mpsc::Receiver<NodeCommand>,
    shutdown_rx: watch::Receiver<bool>,
    open_started: Instant,
    deferred_txs: BTreeMap<Hash256, Vec<u8>>,
    held_txs: BTreeMap<Hash256, (Vec<u8>, u8)>,
    seen_txs: HashSet<Hash256>,
    seen_proposals: HashSet<Hash256>,
    seen_validations: HashSet<Hash256>,
    last_self_validation: Option<SignedValidation>,
    amendment_votes_by_seq: BTreeMap<u32, BTreeMap<[u8; 20], Vec<Hash256>>>,
}

impl NodeRuntime {
    fn record_amendment_vote(&mut self, ledger_seq: u32, node_id: [u8; 20], votes: Vec<Hash256>) {
        if !ledger_seq.saturating_add(1).is_multiple_of(256) {
            return;
        }
        self.amendment_votes_by_seq
            .entry(ledger_seq)
            .or_default()
            .insert(node_id, votes);
        while self.amendment_votes_by_seq.len() > 8 {
            self.amendment_votes_by_seq.pop_first();
        }
        self.refresh_flag_pseudo_txs();
    }

    fn build_flag_pseudo_txs_for(&mut self, prev_header: &LedgerHeader) -> Vec<Vec<u8>> {
        let target_seq = prev_header.ledger_seq.saturating_add(1);
        if !target_seq.is_multiple_of(256) {
            return Vec::new();
        }
        let votes: Vec<Vec<Hash256>> = self
            .amendment_votes_by_seq
            .get(&prev_header.ledger_seq)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        self.ledger_mgr
            .build_flag_amendment_pseudo_txs(prev_header, &votes)
            .unwrap_or_default()
    }

    fn refresh_flag_pseudo_txs(&mut self) {
        if self.engine.phase() != ConsensusPhase::Open {
            return;
        }
        let prev_header = self.engine.prev_ledger().clone();
        let txs = self.build_flag_pseudo_txs_for(&prev_header);
        self.engine.set_open_pseudo_txs(txs);
    }

    fn now_s(&self) -> u32 {
        ripple_epoch_now_u32()
    }

    fn now_mono_ms(&self) -> u64 {
        u64::try_from(self.boot_instant.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    async fn run(mut self) -> Result<(), ValidatorError> {
        let mut tick = tokio::time::interval(Duration::from_millis(CONSENSUS_TICK_MS));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            if *self.shutdown_rx.borrow() {
                break;
            }

            tokio::select! {
                biased;
                changed = self.shutdown_rx.changed() => {
                    if changed.is_err() || *self.shutdown_rx.borrow() {
                        break;
                    }
                }
                Some(cmd) = self.cmd_rx.recv() => {
                    self.handle_command(cmd).await;
                }
                Some(ev) = self.overlay_rx.recv() => {
                    self.handle_overlay_event(ev).await;
                }
                _ = tick.tick() => {
                    self.on_tick().await;
                }
            }
        }

        self.overlay.shutdown().await;
        self.ledger_mgr.sync_on_shutdown()?;
        Ok(())
    }

    async fn on_tick(&mut self) {
        let now_s = self.now_s();
        let now_ms = self.now_mono_ms();

        if self.cfg.standalone {
            let open_elapsed = self.open_started.elapsed();
            let has_txs = self.open_view.tx_count() > 0 || !self.deferred_txs.is_empty();
            let should_sim = match self.engine.phase() {
                ConsensusPhase::Open => {
                    (has_txs && open_elapsed >= Duration::from_millis(STANDALONE_TX_BATCH_MS))
                        || open_elapsed >= Duration::from_millis(STANDALONE_IDLE_CLOSE_MS)
                }
                ConsensusPhase::Establish => true,
                ConsensusPhase::Processing | ConsensusPhase::Accepted => false,
            };
            if should_sim {
                self.refresh_flag_pseudo_txs();
                let actions = self.engine.simulate(now_s, now_ms, Some(100));
                self.process_actions(actions).await;
            }
            return;
        }

        self.refresh_flag_pseudo_txs();
        let actions = self.engine.timer_entry(now_s, now_ms);
        self.process_actions(actions).await;
        self.sync.poll_retries(now_ms, &self.overlay).await;
    }

    async fn handle_overlay_event(&mut self, ev: OverlayEvent) {
        match ev {
            OverlayEvent::PeerConnected(info) => {
                self.sync
                    .on_peer_connected(info.id, info.protocol_version, info.ledger_seq);
                if let Ok(snap) = self.ledger_mgr.lcl_snapshot() {
                    let (first_seq, last_seq) = self.ledger_mgr.validated_seq_bounds();
                    let status = build_status_change(
                        self.proposing,
                        NodeEvent::NeAcceptedLedger,
                        &snap.header,
                        self.now_s(),
                        first_seq,
                        last_seq,
                    );
                    let _ = self
                        .overlay
                        .send_to(info.id, &PeerMessage::StatusChange(status))
                        .await;
                }
                if let Some(val) = &self.last_self_validation {
                    let tm_val = TMValidation {
                        validation: val.raw_bytes.clone(),
                        checked_signature: Some(true),
                        hops: Some(0),
                    };
                    let _ = self
                        .overlay
                        .send_to(info.id, &PeerMessage::Validation(tm_val))
                        .await;
                }
            }
            OverlayEvent::PeerDisconnected { peer_id, .. } => {
                self.sync.on_peer_disconnected(peer_id);
            }
            OverlayEvent::Message {
                peer_id, message, ..
            } => {
                self.handle_peer_message(peer_id, message).await;
            }
        }
    }

    async fn handle_peer_message(&mut self, peer_id: PeerId, msg: PeerMessage) {
        let now_s = self.now_s();
        let now_ms = self.now_mono_ms();

        match msg {
            PeerMessage::StatusChange(sc) => {
                if let Some(seq) = sc.ledger_seq {
                    self.sync.update_peer_seq(peer_id, seq);
                }
            }
            PeerMessage::Transaction(tx_msg) => {
                self.handle_inbound_transaction(Some(peer_id), tx_msg).await;
            }
            PeerMessage::Transactions(batch) => {
                for tx_msg in batch.transactions {
                    self.handle_inbound_transaction(Some(peer_id), tx_msg).await;
                }
            }
            PeerMessage::ProposeSet(tm_prop) => {
                let Ok(pk) = NodePublicKey::from_slice(&tm_prop.node_pub_key) else {
                    return;
                };
                let peer_prop = PeerProposal {
                    proposal: Proposal {
                        node_id: pk.node_id(),
                        prev_ledger: tm_prop.previous_ledger,
                        position: tm_prop.current_tx_hash,
                        propose_seq: tm_prop.propose_seq,
                        close_time: tm_prop.close_time,
                        time_seen: now_s,
                    },
                    public_key: pk,
                    signature: tm_prop.signature,
                };
                let sup_id = peer_prop.suppression_id();
                if !insert_bounded(&mut self.seen_proposals, sup_id) {
                    return;
                }
                match self.engine.peer_proposal(now_s, peer_prop) {
                    Ok(actions) => self.process_actions(actions).await,
                    Err(e) => debug!(?peer_id, error = %e, "ignoring invalid/untrusted proposal"),
                }
            }
            PeerMessage::Validation(tm_val) => {
                let key = tm_val.key();
                if !insert_bounded(&mut self.seen_validations, key) {
                    return;
                }
                let Ok(val) = SignedValidation::from_bytes(&tm_val.validation, now_s) else {
                    debug!(?peer_id, "ignoring malformed/invalid TMValidation");
                    return;
                };
                let is_trusted = self.engine.validation_tracker().is_trusted(&val.node_id);
                let val_seq = val.ledger_seq;
                let val_node_id = val.node_id;
                let val_is_full = val.is_full;
                let votes = val
                    .stobject
                    .get_vector256(&sf::AMENDMENTS)
                    .map(<[Hash256]>::to_vec)
                    .unwrap_or_default();
                match self.engine.peer_validation(now_s, val) {
                    Ok(actions) => {
                        if is_trusted && val_is_full {
                            self.record_amendment_vote(val_seq, val_node_id, votes);
                        }
                        let _ = self
                            .overlay
                            .broadcast_except(peer_id, &PeerMessage::Validation(tm_val))
                            .await;
                        self.process_actions(actions).await;
                    }
                    Err(e) => debug!(?peer_id, error = %e, "peer_validation rejected"),
                }
            }
            PeerMessage::GetLedger(req) => {
                let reply = self
                    .sync
                    .build_get_ledger_reply(peer_id, &req, &mut self.ledger_mgr);
                let _ = self.overlay.send_ledger_data(peer_id, reply).await;
            }
            PeerMessage::LedgerData(ldata) => {
                match self
                    .sync
                    .handle_ledger_data(&ldata, now_ms, &mut self.ledger_mgr, &self.overlay)
                    .await
                {
                    Ok(Some(CompletedSync::Ledger(hdr))) => {
                        let hdr_hash = hdr.hash256();
                        let actions = self.engine.on_ledger_acquired(now_s, now_ms, hdr);
                        self.process_actions(actions).await;
                        if self.engine.prev_ledger_id() == hdr_hash {
                            let promoted = self.sync_open_view_to_engine();
                            self.broadcast_promoted_txs(promoted).await;
                        }
                    }
                    Ok(Some(CompletedSync::TxSet(ts))) => {
                        let actions = self.engine.got_tx_set(now_s, ts);
                        self.process_actions(actions).await;
                    }
                    Ok(None) => {}
                    Err(e) => debug!(?peer_id, error = %e, "handle_ledger_data failed"),
                }
            }
            _ => {}
        }
    }

    async fn handle_inbound_transaction(
        &mut self,
        from_peer: Option<PeerId>,
        tx_msg: TMTransaction,
    ) {
        let tx_id = tx_msg.transaction_id();
        if self.seen_txs.contains(&tx_id) {
            return;
        }
        let Ok(tx_obj) = tx_msg.decode_stobject() else {
            return;
        };
        if is_pseudo_tx(&tx_obj) {
            return;
        }

        let mut engine = TransactionEngine::new();
        if let Some(nid) = self.cfg.network_id {
            engine = engine.with_network_id(nid);
        }

        let outcome = if self.engine.phase() == ConsensusPhase::Open {
            engine.apply(&mut self.open_view, &tx_obj, ApplyFlags::NONE)
        } else {
            let mut probe = self.open_view.clone();
            engine.apply(&mut probe, &tx_obj, ApplyFlags::NONE)
        };

        match outcome {
            Ok(r) if r.applied => {
                self.held_txs.remove(&tx_id);
            }
            Ok(r) if r.ter.is_ter_retry() => {
                if self.held_txs.len() < 1024 {
                    self.held_txs
                        .entry(tx_id)
                        .or_insert_with(|| (tx_msg.raw_transaction, 6));
                }
                return;
            }
            _ => return,
        }

        insert_bounded(&mut self.seen_txs, tx_id);
        self.deferred_txs
            .insert(tx_id, tx_msg.raw_transaction.clone());
        if self.engine.phase() == ConsensusPhase::Open {
            let _ = self.engine.submit_open_tx(tx_msg.raw_transaction.clone());
        }

        let relay = PeerMessage::Transaction(TMTransaction {
            raw_transaction: tx_msg.raw_transaction,
            status: TransactionStatus::TsCurrent,
            receive_timestamp: Some(u64::from(self.now_s())),
            deferred: Some(false),
        });
        if let Some(pid) = from_peer {
            self.overlay.broadcast_except(pid, &relay).await;
        } else {
            self.overlay.broadcast(&relay).await;
        }
    }

    async fn process_actions(&mut self, actions: Vec<ConsensusAction>) {
        let mut queue: Vec<ConsensusAction> = actions;
        let mut idx = 0;

        while idx < queue.len() {
            let action = queue[idx].clone();
            idx += 1;

            let now_s = self.now_s();
            let now_ms = self.now_mono_ms();

            match action {
                ConsensusAction::ShareTxSet(tx_set) => {
                    self.ledger_mgr.insert_tx_set(tx_set);
                }
                ConsensusAction::AcquireTxSet(hash) => {
                    if hash.is_zero() {
                        let sub = self.engine.got_tx_set(now_s, TxSet::new());
                        queue.extend(sub);
                    } else if let Some(cached) = self.ledger_mgr.get_tx_set_cached(&hash) {
                        let sub = self.engine.got_tx_set(now_s, cached);
                        queue.extend(sub);
                    } else {
                        self.sync
                            .start_acquire_tx_set(hash, now_ms, &self.overlay)
                            .await;
                    }
                }
                ConsensusAction::BroadcastProposal(pp) | ConsensusAction::RelayProposal(pp) => {
                    let sup_id = pp.suppression_id();
                    if !insert_bounded(&mut self.seen_proposals, sup_id) {
                        continue;
                    }
                    let tm_prop = TMProposeSet {
                        propose_seq: pp.proposal.propose_seq,
                        current_tx_hash: pp.proposal.position,
                        node_pub_key: pp.public_key.as_bytes().to_vec(),
                        close_time: pp.proposal.close_time,
                        signature: pp.signature,
                        previous_ledger: pp.proposal.prev_ledger,
                        checked_signature: Some(true),
                        added_transactions: Vec::new(),
                        removed_transactions: Vec::new(),
                        hops: Some(0),
                    };
                    self.overlay.broadcast_proposal(tm_prop).await;
                }
                ConsensusAction::ShareDisputedTx { tx_id, raw_tx } => {
                    insert_bounded(&mut self.seen_txs, tx_id);
                    let _ = self
                        .overlay
                        .broadcast_transaction(TMTransaction {
                            raw_transaction: raw_tx,
                            status: TransactionStatus::TsCurrent,
                            receive_timestamp: Some(u64::from(now_s)),
                            deferred: Some(false),
                        })
                        .await;
                }
                ConsensusAction::CloseLedger(req) => {
                    match self.ledger_mgr.close_ledger_with_outcome(&req) {
                        Ok(outcome) => {
                            let closed = outcome.header;
                            for tx_id in &outcome.applied_txs {
                                self.deferred_txs.remove(tx_id);
                                self.held_txs.remove(tx_id);
                            }
                            for tx_id in &outcome.failed_txs {
                                self.deferred_txs.remove(tx_id);
                                self.held_txs.remove(tx_id);
                            }
                            for tx_id in &outcome.retried_txs {
                                let removed_deferred = self.deferred_txs.remove(tx_id);
                                if !self.held_txs.contains_key(tx_id) && self.held_txs.len() < 1024
                                {
                                    if let Some(raw_tx) = removed_deferred
                                        .or_else(|| req.tx_set.get(tx_id).map(|s| s.to_vec()))
                                    {
                                        self.held_txs.insert(*tx_id, (raw_tx, 6));
                                    }
                                }
                            }
                            let closed_hash = closed.hash256();
                            let closed_seq = closed.ledger_seq;
                            let (first_seq, last_seq) = self.ledger_mgr.validated_seq_bounds();
                            self.overlay
                                .update_local_ledger(
                                    Some(closed_hash),
                                    Some(Hash256(closed.parent_hash)),
                                    Some(closed_seq),
                                )
                                .await;
                            let status = build_status_change(
                                self.proposing,
                                NodeEvent::NeAcceptedLedger,
                                &closed,
                                now_s,
                                first_seq,
                                last_seq.max(closed_seq),
                            );
                            self.overlay.broadcast_status(status).await;

                            match self.engine.on_ledger_closed_with_amendments(
                                now_s,
                                now_ms,
                                closed.clone(),
                                outcome.validation_amendments,
                            ) {
                                Ok(post) => {
                                    queue.extend(post);
                                    if self.engine.phase() == ConsensusPhase::Accepted {
                                        let pseudo_txs = self.build_flag_pseudo_txs_for(&closed);
                                        let next_actions = self.engine.start_round_with_pseudo_txs(
                                            now_s,
                                            now_ms,
                                            closed_hash,
                                            closed,
                                            &[],
                                            self.proposing,
                                            pseudo_txs,
                                        );
                                        queue.extend(next_actions);
                                        let promoted = self.sync_open_view_to_engine();
                                        self.broadcast_promoted_txs(promoted).await;
                                    }
                                }
                                Err(e) => warn!(error = %e, "on_ledger_closed error"),
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, "close_ledger failed");
                            if self.engine.phase() == ConsensusPhase::Processing {
                                if let Ok(lcl_snap) = self.ledger_mgr.lcl_snapshot() {
                                    let lcl_hash = lcl_snap.header.hash256();
                                    let pseudo_txs =
                                        self.build_flag_pseudo_txs_for(&lcl_snap.header);
                                    let next_actions = self.engine.start_round_with_pseudo_txs(
                                        now_s,
                                        now_ms,
                                        lcl_hash,
                                        lcl_snap.header,
                                        &[],
                                        self.proposing,
                                        pseudo_txs,
                                    );
                                    queue.extend(next_actions);
                                    let promoted = self.sync_open_view_to_engine();
                                    self.broadcast_promoted_txs(promoted).await;
                                }
                            }
                        }
                    }
                }
                ConsensusAction::BroadcastValidation(val) => {
                    if self.engine.validation_tracker().is_trusted(&val.node_id) && val.is_full {
                        let votes = val
                            .stobject
                            .get_vector256(&sf::AMENDMENTS)
                            .map(<[Hash256]>::to_vec)
                            .unwrap_or_default();
                        self.record_amendment_vote(val.ledger_seq, val.node_id, votes);
                    }
                    let tm_val = TMValidation {
                        validation: val.raw_bytes.clone(),
                        checked_signature: Some(true),
                        hops: Some(0),
                    };
                    insert_bounded(&mut self.seen_validations, tm_val.key());
                    self.last_self_validation = Some(val);
                    self.overlay.broadcast_validation(tm_val).await;
                }
                ConsensusAction::LedgerValidated {
                    ledger_hash,
                    ledger_seq,
                } => {
                    if let Err(e) = self.ledger_mgr.mark_validated(ledger_hash, ledger_seq) {
                        warn!(error = %e, %ledger_hash, ledger_seq, "mark_validated failed");
                        continue;
                    }
                    if let Ok(Some(snap)) = self.ledger_mgr.get_snapshot(&ledger_hash) {
                        self.sync
                            .backfill_missing_ancestors(
                                &snap.header,
                                now_ms,
                                &mut self.ledger_mgr,
                                &self.overlay,
                            )
                            .await;
                        if self.engine.phase() == ConsensusPhase::Accepted {
                            let pseudo_txs = self.build_flag_pseudo_txs_for(&snap.header);
                            let next_actions = self.engine.start_round_with_pseudo_txs(
                                now_s,
                                now_ms,
                                ledger_hash,
                                snap.header,
                                &[],
                                self.proposing,
                                pseudo_txs,
                            );
                            queue.extend(next_actions);
                            let promoted = self.sync_open_view_to_engine();
                            self.broadcast_promoted_txs(promoted).await;
                        }
                    }
                }
                ConsensusAction::AcquireLedger {
                    ledger_hash,
                    ledger_seq,
                } => {
                    if let Ok(Some(snap)) = self.ledger_mgr.get_snapshot(&ledger_hash) {
                        let sub = self.engine.on_ledger_acquired(now_s, now_ms, snap.header);
                        queue.extend(sub);
                    } else {
                        self.sync
                            .start_acquire_ledger(
                                ledger_hash,
                                ledger_seq,
                                now_ms,
                                &self.ledger_mgr,
                                &self.overlay,
                            )
                            .await;
                    }
                }
                ConsensusAction::ModeChanged { after, .. } => {
                    if after == ConsensusMode::SwitchedLedger {
                        let hdr = self.engine.prev_ledger().clone();
                        self.ledger_mgr.switch_lcl(hdr.hash256(), hdr.ledger_seq);
                        self.sync
                            .backfill_missing_ancestors(
                                &hdr,
                                now_ms,
                                &mut self.ledger_mgr,
                                &self.overlay,
                            )
                            .await;
                        let promoted = self.sync_open_view_to_engine();
                        self.broadcast_promoted_txs(promoted).await;
                    }
                }
            }
        }
    }

    async fn broadcast_promoted_txs(&self, promoted: Vec<(Hash256, Vec<u8>)>) {
        if promoted.is_empty() {
            return;
        }
        let now_s = self.now_s();
        for (_tx_id, raw_tx) in promoted {
            let _ = self
                .overlay
                .broadcast_transaction(TMTransaction {
                    raw_transaction: raw_tx,
                    status: TransactionStatus::TsCurrent,
                    receive_timestamp: Some(u64::from(now_s)),
                    deferred: Some(false),
                })
                .await;
        }
    }

    fn sync_open_view_to_engine(&mut self) -> Vec<(Hash256, Vec<u8>)> {
        let mut promoted = Vec::new();
        let prev = self.engine.prev_ledger().clone();
        let prev_hash = prev.hash256();
        self.ledger_mgr.switch_lcl(prev_hash, prev.ledger_seq);
        if let Ok(view) = self.ledger_mgr.new_open_view() {
            self.open_view = view;
            self.open_started = Instant::now();
        }
        self.refresh_flag_pseudo_txs();

        if !self.deferred_txs.is_empty() || !self.held_txs.is_empty() {
            let pending = std::mem::take(&mut self.deferred_txs);
            let held = std::mem::take(&mut self.held_txs);

            struct CandidateTx {
                sort_key: ([u8; 20], SeqProxy, bool, Hash256),
                tx_id: Hash256,
                raw_tx: Vec<u8>,
                tx_obj: xrpl_codec::STObject,
                held_ttl: Option<u8>,
            }

            let mut candidates: Vec<CandidateTx> = Vec::with_capacity(pending.len() + held.len());
            for (tx_id, raw_tx) in pending {
                if let Ok(tx_obj) = deserialize(&raw_tx) {
                    let sort_key = tx_order_key(&tx_obj, tx_id, false);
                    candidates.push(CandidateTx {
                        sort_key,
                        tx_id,
                        raw_tx,
                        tx_obj,
                        held_ttl: None,
                    });
                }
            }
            for (tx_id, (raw_tx, ttl)) in held {
                if let Ok(tx_obj) = deserialize(&raw_tx) {
                    let sort_key = tx_order_key(&tx_obj, tx_id, true);
                    candidates.push(CandidateTx {
                        sort_key,
                        tx_id,
                        raw_tx,
                        tx_obj,
                        held_ttl: Some(ttl),
                    });
                }
            }
            candidates.sort_by_key(|a| a.sort_key);

            let mut engine = TransactionEngine::new();
            if let Some(nid) = self.cfg.network_id {
                engine = engine.with_network_id(nid);
            }
            for cand in candidates {
                if let Ok(res) = engine.apply(&mut self.open_view, &cand.tx_obj, ApplyFlags::NONE) {
                    if res.applied {
                        insert_bounded(&mut self.seen_txs, cand.tx_id);
                        let _ = self.engine.submit_open_tx(cand.raw_tx.clone());
                        if cand.held_ttl.is_some() {
                            promoted.push((cand.tx_id, cand.raw_tx.clone()));
                        }
                        self.deferred_txs.insert(cand.tx_id, cand.raw_tx);
                    } else if res.ter.is_ter_retry() && self.held_txs.len() < 1024 {
                        match cand.held_ttl {
                            None => {
                                self.held_txs.insert(cand.tx_id, (cand.raw_tx, 6));
                            }
                            Some(ttl) if ttl > 1 => {
                                self.held_txs.insert(cand.tx_id, (cand.raw_tx, ttl - 1));
                            }
                            Some(_) => {}
                        }
                    }
                }
            }
        }
        promoted
    }

    async fn handle_command(&mut self, cmd: NodeCommand) {
        match cmd {
            NodeCommand::ServerInfo(reply) => {
                let _ = reply.send(Ok(self.build_server_info().await));
            }
            NodeCommand::ConsensusInfo(reply) => {
                let _ = reply.send(Ok(self.build_consensus_info()));
            }
            NodeCommand::Ledger { params, reply } => {
                let _ = reply.send(self.handle_ledger_rpc(&params));
            }
            NodeCommand::AccountInfo { params, reply } => {
                let _ = reply.send(self.handle_account_info_rpc(&params));
            }
            NodeCommand::Submit { params, reply } => {
                let res = self.handle_submit_rpc(&params).await;
                let _ = reply.send(res);
            }
            NodeCommand::Feature { params, reply } => {
                let _ = reply.send(self.handle_feature_rpc(&params));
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

    async fn build_server_info(&mut self) -> Value {
        let peers = self.overlay.peer_count().await;
        let (val_seq, val_hash) = self.ledger_mgr.validated();
        let val_snap = self.ledger_mgr.get_snapshot(&val_hash).ok().flatten();
        let close_time = val_snap.as_ref().map_or(0, |s| s.header.close_time);
        let fees = self.ledger_mgr.fees();
        let cinfo = self.engine.consensus_info();

        let server_state = if self.engine.mode() == ConsensusMode::WrongLedger {
            "connected"
        } else if self.proposing {
            if val_seq > 1 || self.cfg.standalone || peers > 0 {
                "validating"
            } else {
                "proposing"
            }
        } else {
            "full"
        };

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

        let mut info = json!({
            "build_version": format!("xrpl-rs-{}", env!("CARGO_PKG_VERSION")),
            "complete_ledgers": self.ledger_mgr.complete_ledgers(),
            "hostid": "xrpl-validator",
            "io_latency_ms": 0,
            "last_close": {
                "converge_time_s": (cinfo.prev_round_ms as f64) / 1000.0,
                "proposers": cinfo.peer_proposals,
            },
            "peers": peers,
            "pubkey_node": self.cfg.node_public_key.to_base58(),
            "pubkey_validator": pubkey_validator,
            "server_state": server_state,
            "uptime": self.boot_instant.elapsed().as_secs(),
            "validated_ledger": {
                "age": self.now_s().saturating_sub(close_time),
                "base_fee_xrp": (fees.base_drops as f64) / 1_000_000.0,
                "close_time": close_time,
                "hash": val_hash.to_string(),
                "reserve_base_xrp": (fees.reserve_base_drops as f64) / 1_000_000.0,
                "reserve_inc_xrp": (fees.reserve_increment_drops as f64) / 1_000_000.0,
                "seq": val_seq,
            },
            "validation_quorum": self.effective_quorum,
            "quorum": self.effective_quorum,
        });
        if let Some(nid) = self.cfg.network_id {
            if let Some(obj) = info.as_object_mut() {
                obj.insert("network_id".to_owned(), json!(nid));
            }
        }

        json!({
            "status": "success",
            "info": info,
        })
    }

    fn build_consensus_info(&self) -> Value {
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

    fn handle_ledger_rpc(&mut self, params: &Value) -> Result<Value, RpcError> {
        let (snap, is_open, validated) = self.resolve_target_ledger(params, "current")?;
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

        let seq = snap.header.ledger_seq;
        let hash_hex = hex::encode_upper(snap.header.hash);

        let mut ledger_map = serde_json::Map::new();
        ledger_map.insert(
            "account_hash".to_owned(),
            Value::String(hex::encode_upper(snap.header.account_hash)),
        );
        ledger_map.insert("close_flags".to_owned(), json!(snap.header.close_flags));
        ledger_map.insert("close_time".to_owned(), json!(snap.header.close_time));
        ledger_map.insert(
            "close_time_resolution".to_owned(),
            json!(snap.header.close_time_resolution),
        );
        ledger_map.insert("closed".to_owned(), Value::Bool(!is_open));
        ledger_map.insert("ledger_hash".to_owned(), Value::String(hash_hex.clone()));
        ledger_map.insert("ledger_index".to_owned(), json!(seq));
        ledger_map.insert(
            "parent_close_time".to_owned(),
            json!(snap.header.parent_close_time),
        );
        ledger_map.insert(
            "parent_hash".to_owned(),
            Value::String(hex::encode_upper(snap.header.parent_hash)),
        );
        ledger_map.insert(
            "total_coins".to_owned(),
            Value::String(snap.header.drops.to_string()),
        );
        ledger_map.insert(
            "transaction_hash".to_owned(),
            Value::String(hex::encode_upper(snap.header.tx_hash)),
        );

        if transactions {
            let mut txs_json = Vec::new();
            for (key, payload) in snap.tx_map.iter() {
                let tx_hash_hex = hex::encode_upper(key);
                if !expand {
                    txs_json.push(Value::String(tx_hash_hex));
                    continue;
                }
                let (tx_bytes, meta_bytes_opt) =
                    if snap.tx_map.kind() == SHAMapKind::TransactionWithMeta {
                        let mut slice = payload;
                        let txb = xrpl_codec::read_vl(&mut slice)
                            .map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                        let metab = xrpl_codec::read_vl(&mut slice)
                            .map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                        (txb, Some(metab))
                    } else {
                        (payload, None)
                    };

                if binary {
                    let mut item = serde_json::Map::new();
                    item.insert("hash".to_owned(), Value::String(tx_hash_hex));
                    item.insert("ledger_index".to_owned(), json!(seq));
                    item.insert("validated".to_owned(), Value::Bool(validated));
                    item.insert(
                        "tx_blob".to_owned(),
                        Value::String(hex::encode_upper(tx_bytes)),
                    );
                    if let Some(mb) = meta_bytes_opt {
                        item.insert("meta".to_owned(), Value::String(hex::encode_upper(mb)));
                    }
                    txs_json.push(Value::Object(item));
                } else {
                    let tx_obj =
                        deserialize(tx_bytes).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                    let mut tx_json = stobject_to_json(&tx_obj)
                        .map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                    if let Some(m) = tx_json.as_object_mut() {
                        m.insert("hash".to_owned(), Value::String(tx_hash_hex.clone()));
                    }
                    let mut item = serde_json::Map::new();
                    item.insert("hash".to_owned(), Value::String(tx_hash_hex));
                    item.insert("ledger_index".to_owned(), json!(seq));
                    item.insert("validated".to_owned(), Value::Bool(validated));
                    item.insert("tx_json".to_owned(), tx_json);
                    if let Some(mb) = meta_bytes_opt {
                        let meta_obj =
                            deserialize(mb).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                        let meta_json = stobject_to_json(&meta_obj)
                            .map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                        item.insert("meta".to_owned(), meta_json);
                    }
                    txs_json.push(Value::Object(item));
                }
            }
            ledger_map.insert("transactions".to_owned(), Value::Array(txs_json));
        }

        if accounts {
            let mut accts_json = Vec::new();
            for (key, payload) in snap.state_map.iter() {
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

    fn handle_account_info_rpc(&mut self, params: &Value) -> Result<Value, RpcError> {
        let acct_str = params
            .get("account")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::act_malformed("Missing field 'account'."))?;
        if acct_str.is_empty() {
            return Err(RpcError::act_malformed("Malformed account."));
        }
        let account_id = AccountId::from_base58(acct_str)
            .map_err(|_| RpcError::act_malformed("Account malformed."))?;

        let (snap, is_open, validated) = self.resolve_target_ledger(params, "validated")?;
        let rules = self
            .ledger_mgr
            .rules_for_snapshot(&snap)
            .map_err(|e| RpcError::bad_syntax(e.to_string()))?;
        let keylet = Keylet::account(&account_id);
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

        let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
        let mut acct_data =
            stobject_to_json(&sle).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
        if let Some(m) = acct_data.as_object_mut() {
            m.insert("index".to_owned(), Value::String(keylet.key.to_string()));
        }

        let account_flags = json!({
            "defaultRipple": (flags & LSF_DEFAULT_RIPPLE) != 0,
            "depositAuth": (flags & LSF_DEPOSIT_AUTH) != 0,
            "disableMasterKey": (flags & LSF_DISABLE_MASTER) != 0,
            "disallowIncomingXRP": (flags & LSF_DISALLOW_XRP) != 0,
            "globalFreeze": (flags & LSF_GLOBAL_FREEZE) != 0,
            "noFreeze": (flags & LSF_NO_FREEZE) != 0,
            "passwordSpent": (flags & LSF_PASSWORD_SPENT) != 0,
            "requireAuthorization": (flags & LSF_REQUIRE_AUTH) != 0,
            "requireDestinationTag": (flags & LSF_REQUIRE_DEST_TAG) != 0,
        });

        let mut res = serde_json::Map::new();
        res.insert("status".to_owned(), Value::String("success".to_owned()));
        res.insert("account_data".to_owned(), acct_data);
        res.insert("account_flags".to_owned(), account_flags);
        res.insert("validated".to_owned(), Value::Bool(validated));
        if is_open {
            res.insert(
                "ledger_current_index".to_owned(),
                json!(snap.header.ledger_seq),
            );
        } else {
            res.insert("ledger_index".to_owned(), json!(snap.header.ledger_seq));
            res.insert(
                "ledger_hash".to_owned(),
                Value::String(hex::encode_upper(snap.header.hash)),
            );
        }

        if params
            .get("signer_lists")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            let mut list = Vec::new();
            if let Ok(Some(sl_sle)) = view.read(&Keylet::signers(&account_id)) {
                if let Ok(sl_json) = stobject_to_json(&sl_sle) {
                    list.push(sl_json);
                }
            }
            res.insert("signer_lists".to_owned(), Value::Array(list));
        }

        Ok(Value::Object(res))
    }

    async fn handle_submit_rpc(&mut self, params: &Value) -> Result<Value, RpcError> {
        let tx_blob_hex = params
            .get("tx_blob")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("Missing field 'tx_blob'."))?;
        if tx_blob_hex.is_empty() || !tx_blob_hex.len().is_multiple_of(2) {
            return Err(RpcError::invalid_params("Invalid tx_blob hex."));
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

        let fail_hard = params
            .get("fail_hard")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let apply_flags = if fail_hard {
            ApplyFlags::FAIL_HARD
        } else {
            ApplyFlags::NONE
        };

        let mut engine = TransactionEngine::new();
        if let Some(nid) = self.cfg.network_id {
            engine = engine.with_network_id(nid);
        }

        let is_open_phase = self.engine.phase() == ConsensusPhase::Open;
        let apply_res = if is_open_phase {
            engine.apply(&mut self.open_view, &tx_obj, apply_flags)
        } else {
            let mut probe = self.open_view.clone();
            engine.apply(&mut probe, &tx_obj, apply_flags)
        }
        .map_err(|e| RpcError::invalid_transaction(format!("Execution error: {e}")))?;

        let mut broadcast = false;
        let mut kept = false;
        let enforce_fail_hard = fail_hard && !apply_res.ter.is_tes_success();
        if apply_res.applied && !enforce_fail_hard {
            insert_bounded(&mut self.seen_txs, tx_id);
            self.held_txs.remove(&tx_id);
            self.deferred_txs.insert(tx_id, raw_tx.clone());
            if is_open_phase {
                let _ = self.engine.submit_open_tx(raw_tx.clone());
            }
            kept = true;
            let sent = self
                .overlay
                .broadcast_transaction(TMTransaction {
                    raw_transaction: raw_tx.clone(),
                    status: TransactionStatus::TsNew,
                    receive_timestamp: Some(u64::from(self.now_s())),
                    deferred: Some(false),
                })
                .await;
            broadcast = sent > 0;
        } else if !fail_hard && apply_res.ter.is_ter_retry() {
            if self.held_txs.len() < 1024 {
                self.held_txs
                    .entry(tx_id)
                    .or_insert_with(|| (raw_tx.clone(), 6));
            }
            kept = self.held_txs.contains_key(&tx_id);
        }

        let accepted = apply_res.applied || broadcast || kept;
        let (val_seq, _) = self.ledger_mgr.validated();
        Ok(json!({
            "status": "success",
            "engine_result": apply_res.ter.token(),
            "engine_result_code": apply_res.ter.code(),
            "engine_result_message": apply_res.ter.human(),
            "tx_json": tx_json,
            "tx_blob": hex::encode_upper(&raw_tx),
            "accepted": accepted,
            "applied": apply_res.applied,
            "broadcast": broadcast,
            "queued": false,
            "kept": kept,
            "validated_ledger_index": val_seq,
        }))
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
}

async fn run_peer_connector(
    overlay: OverlayHandle,
    targets: Vec<SocketAddr>,
    local_addr: SocketAddr,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut first = true;
    let mut target_keys: BTreeMap<SocketAddr, NodePublicKey> = BTreeMap::new();
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let peers = overlay.peers().await;
        let connected_addrs: HashSet<SocketAddr> = peers.iter().map(|p| p.addr).collect();
        let connected_keys: HashSet<NodePublicKey> = peers.iter().map(|p| p.public_key).collect();
        for addr in &targets {
            if *shutdown_rx.borrow() {
                break;
            }
            if *addr == local_addr
                || connected_addrs.contains(addr)
                || target_keys
                    .get(addr)
                    .is_some_and(|pk| connected_keys.contains(pk))
            {
                continue;
            }
            match overlay.connect(*addr).await {
                Ok(pid) => {
                    if let Some(info) = overlay.peers().await.into_iter().find(|p| p.id == pid) {
                        target_keys.insert(*addr, info.public_key);
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    if let Some((_, key_str)) = msg.split_once("duplicate peer connection: ") {
                        if let Ok(pk) = NodePublicKey::from_base58(key_str.trim()) {
                            target_keys.insert(*addr, pk);
                        }
                    }
                }
            }
        }
        let delay = if first {
            first = false;
            Duration::from_millis(350)
        } else {
            Duration::from_millis(PEER_RECONNECT_INTERVAL_MS)
        };
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep(delay) => {}
        }
    }
}

fn build_status_change(
    proposing: bool,
    event: NodeEvent,
    header: &LedgerHeader,
    now_s: u32,
    first_seq: u32,
    last_seq: u32,
) -> TMStatusChange {
    TMStatusChange {
        new_status: Some(if proposing {
            NodeStatus::NsValidating
        } else {
            NodeStatus::NsMonitoring
        }),
        new_event: Some(event),
        ledger_seq: Some(header.ledger_seq),
        ledger_hash: Some(Hash256(header.hash)),
        ledger_hash_previous: Some(Hash256(header.parent_hash)),
        network_time: Some(u64::from(now_s)),
        first_seq: Some(first_seq),
        last_seq: Some(last_seq),
    }
}

fn ripple_epoch_now_u32() -> u32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().saturating_sub(RIPPLE_EPOCH_UNIX_OFFSET))
        .unwrap_or(0);
    u32::try_from(secs).unwrap_or(u32::MAX)
}

fn insert_bounded(set: &mut HashSet<Hash256>, key: Hash256) -> bool {
    if set.len() >= MAX_SEEN_CACHE {
        set.clear();
    }
    set.insert(key)
}

fn tx_order_key(
    tx_obj: &xrpl_codec::STObject,
    tx_id: Hash256,
    is_held: bool,
) -> ([u8; 20], SeqProxy, bool, Hash256) {
    let account = tx_obj.get_account(&sf::ACCOUNT).map_or([0u8; 20], |a| a.0);
    let seq = tx_obj.get_u32(&sf::SEQUENCE).unwrap_or(0);
    let seq_proxy = if seq == 0 {
        if let Some(ticket) = tx_obj.get_u32(&sf::TICKET_SEQUENCE) {
            SeqProxy::ticket(ticket)
        } else {
            SeqProxy::seq(0)
        }
    } else {
        SeqProxy::seq(seq)
    };
    (account, seq_proxy, is_held, tx_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{serialize, sign_transaction, STAmount, STObject, TransactionType};
    use xrpl_crypto::{KeyType, Seed};

    fn make_signed_payment(
        seed_phrase: &str,
        dst: AccountId,
        drops: u64,
        seq: u32,
    ) -> (Hash256, Vec<u8>) {
        let (pk, sk) = Seed::from_passphrase(seed_phrase)
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
        tx.set_account(sf::DESTINATION, dst).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        let mut signed = tx;
        sign_transaction(&mut signed, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let raw = serialize(&signed).unwrap();
        let id = transaction_id(&signed).unwrap();
        (id, raw)
    }

    async fn build_test_runtime(standalone: bool) -> NodeRuntime {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/node_unit_tmp")
            .join(format!(
                "{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.standalone = standalone;
        cfg.start_fresh = true;
        cfg.rpc_addr = None;
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir;
        let mut ledger_mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let lcl_snap = ledger_mgr.lcl_snapshot().unwrap();
        let mut overlay_cfg = OverlayConfig::new(
            cfg.node_public_key,
            cfg.node_private_key.clone(),
            cfg.peer_addr,
        );
        overlay_cfg.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        let (overlay, overlay_rx) = OverlayManager::start(overlay_cfg).await.unwrap();
        let consensus_cfg = ConsensusConfig {
            validator_keys: Some((cfg.node_public_key, cfg.node_private_key.clone())),
            parms: ConsensusParms::default(),
            trusted_unl: vec![cfg.node_public_key],
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 1,
            quorum_override: Some(1),
        };
        let engine = ConsensusEngine::new(
            consensus_cfg,
            lcl_snap.header.clone(),
            ripple_epoch_now_u32(),
            0,
        );
        let open_view = ledger_mgr.new_open_view().unwrap();
        let (_cmd_tx, cmd_rx) = mpsc::channel(16);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        NodeRuntime {
            cfg,
            proposing: true,
            effective_quorum: 1,
            boot_instant: Instant::now(),
            ledger_mgr,
            engine,
            open_view,
            sync: SyncEngine::new(),
            overlay,
            overlay_rx,
            cmd_rx,
            shutdown_rx,
            open_started: Instant::now(),
            deferred_txs: BTreeMap::new(),
            held_txs: BTreeMap::new(),
            seen_txs: HashSet::new(),
            seen_proposals: HashSet::new(),
            seen_validations: HashSet::new(),
            last_self_validation: None,
            amendment_votes_by_seq: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn sync_open_view_orders_by_account_sequence_and_submit_holds_pre_seq_in_establish() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let dst = Seed::from_passphrase("dst-node-unit")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        let (id1, raw1) = make_signed_payment("masterpassphrase", dst, 20_000_000, 1);
        let (id2, raw2) = make_signed_payment("masterpassphrase", dst, 15_000_000, 2);
        let (id3, raw3) = make_signed_payment("masterpassphrase", dst, 12_000_000, 3);

        // Even if raw3 is in held_txs and raw1/raw2 are inserted regardless of hash order,
        // sync_open_view_to_engine applies seq 1 -> seq 2 -> seq 3 deterministically.
        rt.deferred_txs.insert(id2, raw2);
        rt.deferred_txs.insert(id1, raw1);
        rt.held_txs.insert(id3, (raw3.clone(), 6));
        let promoted = rt.sync_open_view_to_engine();
        assert_eq!(promoted, vec![(id3, raw3)]);

        assert!(rt.deferred_txs.contains_key(&id1));
        assert!(rt.deferred_txs.contains_key(&id2));
        assert!(rt.deferred_txs.contains_key(&id3));
        assert!(rt.held_txs.is_empty());

        // Move engine to Establish (non-Open phase) and submit seq=5 (TerPreSeq) via RPC
        let now_s = rt.now_s();
        let _ = rt.engine.timer_entry(now_s + 25, 25_000);
        assert_eq!(rt.engine.phase(), ConsensusPhase::Establish);

        let (id5, raw5) = make_signed_payment("masterpassphrase", dst, 11_000_000, 5);
        let res_pre = rt
            .handle_submit_rpc(&json!({ "tx_blob": hex::encode_upper(&raw5) }))
            .await
            .unwrap();
        assert_eq!(res_pre["engine_result"], "terPRE_SEQ");
        assert_eq!(res_pre["kept"], Value::Bool(true));
        assert_eq!(res_pre["accepted"], Value::Bool(true));
        assert_eq!(res_pre["applied"], Value::Bool(false));
        assert!(rt.held_txs.contains_key(&id5));

        // fail_hard=true must NOT hold terPRE_SEQ
        let (id6, raw6) = make_signed_payment("masterpassphrase", dst, 11_000_000, 6);
        let res_hard = rt
            .handle_submit_rpc(&json!({ "tx_blob": hex::encode_upper(&raw6), "fail_hard": true }))
            .await
            .unwrap();
        assert_eq!(res_hard["engine_result"], "terPRE_SEQ");
        assert_eq!(res_hard["kept"], Value::Bool(false));
        assert_eq!(res_hard["accepted"], Value::Bool(false));
        assert!(!rt.held_txs.contains_key(&id6));

        // Verify consensus_info includes previous_proposers
        let cinfo = rt.build_consensus_info();
        assert!(cinfo["info"].get("previous_proposers").is_some());

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn close_ledger_action_retains_retried_txs_in_held_txs() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let dst = Seed::from_passphrase("dst-retried")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        let (id1, raw1) = make_signed_payment("masterpassphrase", dst, 20_000_000, 1);
        let (id_future, raw_future) = make_signed_payment("masterpassphrase", dst, 10_000_000, 50);

        rt.deferred_txs.insert(id1, raw1.clone());
        rt.deferred_txs.insert(id_future, raw_future.clone());
        rt.engine.submit_open_tx(raw1).unwrap();
        rt.engine.submit_open_tx(raw_future).unwrap();

        let now_s = rt.now_s();
        let actions = rt.engine.simulate(now_s, 1_000, Some(100));
        rt.process_actions(actions).await;

        // Applied tx1 removed from both; retried tx_future moved to held_txs (ttl decremented by sync_open_view_to_engine)
        assert!(!rt.deferred_txs.contains_key(&id1));
        assert!(!rt.deferred_txs.contains_key(&id_future));
        assert!(rt.held_txs.contains_key(&id_future));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn sync_open_view_returns_newly_promoted_held_txs_and_keeps_still_retried() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let dst = Seed::from_passphrase("dst-promoted-unit")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        let (id1, raw1) = make_signed_payment("masterpassphrase", dst, 20_000_000, 1);
        let (id2, raw2) = make_signed_payment("masterpassphrase", dst, 15_000_000, 2);
        let (id_future, raw_future) = make_signed_payment("masterpassphrase", dst, 10_000_000, 50);

        rt.deferred_txs.insert(id1, raw1);
        rt.held_txs.insert(id2, (raw2.clone(), 6));
        rt.held_txs.insert(id_future, (raw_future.clone(), 6));

        let promoted = rt.sync_open_view_to_engine();
        assert_eq!(promoted, vec![(id2, raw2)]);
        assert!(rt.deferred_txs.contains_key(&id1));
        assert!(rt.deferred_txs.contains_key(&id2));
        assert!(rt.seen_txs.contains(&id2));
        assert_eq!(rt.held_txs.get(&id_future), Some(&(raw_future, 5)));

        // fail_hard=true on tecNO_DST_INSUF_XRP returns applied=false, kept=false, accepted=false
        let unfunded_dst = Seed::from_passphrase("dst-unfunded-fail-hard")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let (_id_tec, raw_tec) = make_signed_payment("masterpassphrase", unfunded_dst, 1_000, 3);
        let res_tec = rt
            .handle_submit_rpc(
                &json!({ "tx_blob": hex::encode_upper(&raw_tec), "fail_hard": true }),
            )
            .await
            .unwrap();
        assert_eq!(res_tec["engine_result"], "tecNO_DST_INSUF_XRP");
        assert_eq!(res_tec["applied"], Value::Bool(false));
        assert_eq!(res_tec["kept"], Value::Bool(false));
        assert_eq!(res_tec["broadcast"], Value::Bool(false));
        assert_eq!(res_tec["accepted"], Value::Bool(false));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn amendment_votes_keyed_by_seq_ignore_stale_or_next_seq_overwrite() {
        use xrpl_codec::sign_validation;
        use xrpl_consensus::ValidationPayload;
        use xrpl_crypto::KeyType;
        use xrpl_tx_engine::feature_ids;

        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let peer_seed = Seed::from_passphrase("peer-amend-seq-test");
        let (peer_pk, peer_sk) = peer_seed.derive_node_keypair(KeyType::Secp256k1).unwrap();
        let peer_node_id = peer_pk.node_id();

        // Reconfigure consensus engine to trust peer_pk in UNL
        let lcl_hdr = rt.ledger_mgr.lcl_snapshot().unwrap().header;
        let consensus_cfg = ConsensusConfig {
            validator_keys: Some((rt.cfg.node_public_key, rt.cfg.node_private_key.clone())),
            parms: ConsensusParms::default(),
            trusted_unl: vec![rt.cfg.node_public_key, peer_pk],
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 1,
            quorum_override: Some(1),
        };
        rt.engine = ConsensusEngine::new(consensus_cfg, lcl_hdr, rt.now_s(), 0);

        let vote_id = feature_ids::FIX_DIRECTORY_LIMIT;
        let now_s = rt.now_s();
        let make_tm_val =
            |seq: u32, hash_byte: u8, signing_time: u32, amends: Option<Vec<Hash256>>| {
                let payload = ValidationPayload {
                    ledger_seq: seq,
                    ledger_hash: Hash256([hash_byte; 32]),
                    signing_time,
                    is_full: true,
                    consensus_hash: None,
                    close_time: Some(signing_time),
                    cookie: Some(1),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: amends,
                };
                let signed =
                    SignedValidation::build_and_sign(&payload, &peer_pk, &peer_sk).unwrap();
                let _ = sign_validation;
                TMValidation {
                    validation: signed.raw_bytes,
                    checked_signature: Some(true),
                    hops: Some(0),
                }
            };

        // 1. Peer validation at voting ledger 255 carries sfAmendments
        rt.handle_peer_message(
            PeerId(1),
            PeerMessage::Validation(make_tm_val(255, 0x55, now_s, Some(vec![vote_id]))),
        )
        .await;
        // 2. Peer validation at flag ledger 256 omits sfAmendments
        rt.handle_peer_message(
            PeerId(1),
            PeerMessage::Validation(make_tm_val(256, 0x56, now_s + 1, None)),
        )
        .await;
        // 3. Stale peer validation at ledger 254 arrives out of order without sfAmendments
        rt.handle_peer_message(
            PeerId(1),
            PeerMessage::Validation(make_tm_val(254, 0x54, now_s + 2, None)),
        )
        .await;

        assert_eq!(
            rt.amendment_votes_by_seq
                .get(&255)
                .and_then(|m| m.get(&peer_node_id)),
            Some(&vec![vote_id]),
            "255 voting ledger votes must not be overwritten by 256 or stale 254 validations"
        );
        assert!(!rt.amendment_votes_by_seq.contains_key(&256));
        assert!(!rt.amendment_votes_by_seq.contains_key(&254));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn account_info_uses_snapshot_rules_not_global_rules() {
        use xrpl_tx_engine::feature_ids;

        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        // Snapshot at genesis has NO amendments enabled in its Keylet::amendments() SLE
        let genesis_snap = rt.ledger_mgr.get_snapshot_by_seq(1).unwrap().unwrap();
        let genesis_rules = rt.ledger_mgr.rules_for_snapshot(&genesis_snap).unwrap();
        assert!(!genesis_rules.enabled(&feature_ids::FIX_DIRECTORY_LIMIT));

        // Mutate global amendment_table to enable FIX_DIRECTORY_LIMIT (simulating later epoch)
        rt.ledger_mgr
            .amendment_table_mut()
            .apply_config_amendments(&[(
                feature_ids::FIX_DIRECTORY_LIMIT,
                "fixDirectoryLimit".to_owned(),
            )]);
        assert!(rt
            .ledger_mgr
            .rules()
            .enabled(&feature_ids::FIX_DIRECTORY_LIMIT));
        // Snapshot's own rules remain unchanged (independent of global table)
        let snap_rules_after = rt.ledger_mgr.rules_for_snapshot(&genesis_snap).unwrap();
        assert!(!snap_rules_after.enabled(&feature_ids::FIX_DIRECTORY_LIMIT));

        // account_info RPC on historical ledger 1 still succeeds cleanly
        let genesis_addr = crate::ledger_store::genesis_account_id().to_base58();
        let res = rt
            .handle_account_info_rpc(&json!({ "account": genesis_addr, "ledger_index": 1 }))
            .unwrap();
        assert_eq!(res["status"], "success");
        assert_eq!(res["validated"], Value::Bool(true));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn external_enable_amendment_rpc_submit_and_inbound_tm_tx_are_rejected() {
        use xrpl_tx_engine::flags::TF_GOT_MAJORITY;
        use xrpl_tx_engine::{build_enable_amendment_pseudo_tx, feature_ids};

        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let pseudo =
            build_enable_amendment_pseudo_tx(feature_ids::AMM, 256, TF_GOT_MAJORITY).unwrap();
        let raw = serialize(&pseudo).unwrap();
        let tx_id = transaction_id(&pseudo).unwrap();

        // 1. RPC submit against open ledger must reject pseudo-tx with temINVALID.
        let rpc_res = rt
            .handle_submit_rpc(&json!({ "tx_blob": hex::encode_upper(&raw) }))
            .await
            .unwrap();
        assert_eq!(rpc_res["engine_result"], "temINVALID");
        assert_eq!(rpc_res["accepted"], Value::Bool(false));
        assert_eq!(rpc_res["applied"], Value::Bool(false));
        assert_eq!(rpc_res["broadcast"], Value::Bool(false));
        assert_eq!(rpc_res["kept"], Value::Bool(false));

        // 2. Inbound peer TMTransaction carrying pseudo-tx must be ignored cleanly.
        rt.handle_inbound_transaction(
            Some(PeerId(1)),
            TMTransaction {
                raw_transaction: raw,
                status: TransactionStatus::TsCurrent,
                receive_timestamp: Some(100),
                deferred: Some(false),
            },
        )
        .await;
        assert!(!rt.deferred_txs.contains_key(&tx_id));
        assert!(!rt.held_txs.contains_key(&tx_id));
        assert!(!rt.seen_txs.contains(&tx_id));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }
}
