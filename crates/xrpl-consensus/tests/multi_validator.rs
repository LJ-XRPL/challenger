//! Multi-validator RCPA integration tests for `xrpl-consensus`.

use std::collections::{HashMap, VecDeque};

use xrpl_codec::{serialize, sf, STObject, TransactionType};
use xrpl_consensus::{
    ConsensusAction, ConsensusConfig, ConsensusEngine, ConsensusError, ConsensusMode,
    ConsensusParms, ConsensusPhase, LedgerExecutor, SignedValidation, TxSet, ValStatus,
    ValidationPayload, SEQ_LEAVE,
};
use xrpl_crypto::{AccountId, Hash256, KeyType, NodePrivateKey, NodePublicKey, Seed};
use xrpl_shamap::{LedgerHeader, LCF_NO_CONSENSUS_TIME};

struct SimNode {
    id: usize,
    pk: NodePublicKey,
    sk: NodePrivateKey,
    engine: ConsensusEngine,
    closed_headers: Vec<LedgerHeader>,
    validated_events: Vec<(u32, Hash256)>,
    mode_changes: Vec<(ConsensusMode, ConsensusMode)>,
    acquired_requests: Vec<(Hash256, Option<u32>)>,
    bow_outs_emitted: usize,
}

struct DeterministicExecutor {
    known_ledgers: HashMap<Hash256, LedgerHeader>,
}

impl DeterministicExecutor {
    fn new(genesis: LedgerHeader) -> Self {
        let mut known_ledgers = HashMap::new();
        known_ledgers.insert(genesis.hash256(), genesis);
        Self { known_ledgers }
    }
}

impl LedgerExecutor for DeterministicExecutor {
    fn close_ledger(
        &mut self,
        req: &xrpl_consensus::CloseLedgerRequest,
    ) -> Result<LedgerHeader, ConsensusError> {
        // Compute a deterministic account_hash derived from parent + ordered_txs so
        // identical agreed tx sets always produce identical LedgerHeader hashes.
        let mut state_acc = req.parent_header.account_hash;
        for tx in &req.ordered_txs {
            for (b, t) in state_acc.iter_mut().zip(tx.tx_id.0.iter()) {
                *b ^= *t;
            }
        }
        let mut h = LedgerHeader {
            ledger_seq: req.parent_header.ledger_seq + 1,
            drops: req.parent_header.drops,
            parent_hash: req.parent_header.hash,
            tx_hash: req.tx_set.id().0,
            account_hash: state_acc,
            parent_close_time: req.parent_header.close_time,
            close_time: req.close_time,
            close_time_resolution: req.close_time_resolution,
            close_flags: if req.close_time_agreed {
                0
            } else {
                LCF_NO_CONSENSUS_TIME
            },
            hash: [0u8; 32],
            validated: false,
            accepted: true,
        };
        h.update_hash();
        self.known_ledgers.insert(h.hash256(), h.clone());
        Ok(h)
    }
}

fn make_key(label: &str) -> (NodePublicKey, NodePrivateKey) {
    let seed = Seed::from_passphrase(label);
    seed.derive_node_keypair(KeyType::Secp256k1)
        .expect("derive keypair")
}

fn make_genesis(close_time: u32, resolution: u8) -> LedgerHeader {
    let mut h = LedgerHeader {
        ledger_seq: 1,
        drops: 100_000_000_000_000_000,
        parent_hash: [0u8; 32],
        tx_hash: [0u8; 32],
        account_hash: [0u8; 32],
        parent_close_time: 0,
        close_time,
        close_time_resolution: resolution,
        close_flags: 0,
        hash: [0u8; 32],
        validated: true,
        accepted: true,
    };
    h.update_hash();
    h
}

fn make_tx(acct: u8, seq: u32) -> Vec<u8> {
    let mut obj = STObject::new();
    obj.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
        .unwrap();
    obj.set_account(sf::ACCOUNT, AccountId([acct; 20])).unwrap();
    obj.set_u32(sf::SEQUENCE, seq).unwrap();
    serialize(&obj).unwrap()
}

fn build_cluster(
    count: usize,
    genesis: &LedgerHeader,
    now_s: u32,
    mono_ms: u64,
    parms: ConsensusParms,
) -> Vec<SimNode> {
    let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..count)
        .map(|i| make_key(&format!("validator-{i}")))
        .collect();
    let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();

    keys.into_iter()
        .enumerate()
        .map(|(id, (pk, sk))| {
            let cfg = ConsensusConfig {
                validator_keys: Some((pk, sk.clone())),
                parms: parms.clone(),
                trusted_unl: unl.clone(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: (id as u64) + 100,
                quorum_override: None,
            };
            SimNode {
                id,
                pk,
                sk,
                engine: ConsensusEngine::new(cfg, genesis.clone(), now_s, mono_ms),
                closed_headers: Vec::new(),
                validated_events: Vec::new(),
                mode_changes: Vec::new(),
                acquired_requests: Vec::new(),
                bow_outs_emitted: 0,
            }
        })
        .collect()
}

enum Envelope {
    Proposal {
        from: usize,
        prop: xrpl_consensus::PeerProposal,
    },
    Validation {
        from: usize,
        val: SignedValidation,
    },
}

/// Runs all nodes through timer ticks & message exchanges until all nodes reach `Accepted`
/// (and `Validated` quorum) for the current round, returning the agreed `LedgerHeader`.
fn run_round_to_validation(
    nodes: &mut [SimNode],
    exec: &mut DeterministicExecutor,
    tx_pool: &mut HashMap<Hash256, TxSet>,
    clock_s: &mut u32,
    mono_ms: &mut u64,
    node_clock_skews_s: &[i32],
    max_ticks: usize,
) {
    let mut queue: VecDeque<Envelope> = VecDeque::new();

    for _tick in 0..max_ticks {
        for i in 0..nodes.len() {
            let skew = node_clock_skews_s.get(i).copied().unwrap_or(0);
            let node_s = (*clock_s as i64 + i64::from(skew)).max(1) as u32;
            let raw_actions = nodes[i].engine.timer_entry(node_s, *mono_ms);
            let actions = nodes[i]
                .engine
                .drive_with_executor(raw_actions, node_s, *mono_ms, exec)
                .expect("drive_with_executor");
            process_actions(
                i, actions, nodes, exec, tx_pool, &mut queue, node_s, *mono_ms,
            );
        }

        // Drain network queue
        let mut safety = 0;
        while let Some(env) = queue.pop_front() {
            safety += 1;
            assert!(safety < 10_000, "runaway message loop");
            match env {
                Envelope::Proposal { from, prop } => {
                    for (j, node) in nodes.iter_mut().enumerate() {
                        if j == from {
                            continue;
                        }
                        let skew = node_clock_skews_s.get(j).copied().unwrap_or(0);
                        let node_s = (*clock_s as i64 + i64::from(skew)).max(1) as u32;
                        let actions = node
                            .engine
                            .peer_proposal(node_s, prop.clone())
                            .expect("peer_proposal");
                        process_actions_single(
                            j, actions, node, exec, tx_pool, &mut queue, from, node_s, *mono_ms,
                        );
                    }
                }
                Envelope::Validation { from, val } => {
                    for (j, node) in nodes.iter_mut().enumerate() {
                        if j == from {
                            continue;
                        }
                        let skew = node_clock_skews_s.get(j).copied().unwrap_or(0);
                        let node_s = (*clock_s as i64 + i64::from(skew)).max(1) as u32;
                        let actions = node
                            .engine
                            .peer_validation(node_s, val.clone())
                            .expect("peer_validation");
                        process_actions_single(
                            j, actions, node, exec, tx_pool, &mut queue, from, node_s, *mono_ms,
                        );
                    }
                }
            }
        }

        if nodes
            .iter()
            .all(|n| n.engine.phase() == ConsensusPhase::Accepted && !n.validated_events.is_empty())
        {
            return;
        }

        *clock_s += 1;
        *mono_ms += 1_000;
    }

    panic!(
        "round did not converge within {max_ticks} ticks; phases: {:?}",
        nodes
            .iter()
            .map(|n| (
                n.id,
                n.engine.phase(),
                n.engine.mode(),
                n.validated_events.len()
            ))
            .collect::<Vec<_>>()
    );
}

#[allow(clippy::too_many_arguments)]
fn process_actions(
    node_idx: usize,
    actions: Vec<ConsensusAction>,
    nodes: &mut [SimNode],
    exec: &mut DeterministicExecutor,
    tx_pool: &mut HashMap<Hash256, TxSet>,
    queue: &mut VecDeque<Envelope>,
    now_s: u32,
    mono_ms: u64,
) {
    process_actions_single(
        node_idx,
        actions,
        &mut nodes[node_idx],
        exec,
        tx_pool,
        queue,
        node_idx,
        now_s,
        mono_ms,
    );
}

#[allow(clippy::too_many_arguments)]
fn process_actions_single(
    node_idx: usize,
    actions: Vec<ConsensusAction>,
    node: &mut SimNode,
    exec: &mut DeterministicExecutor,
    tx_pool: &mut HashMap<Hash256, TxSet>,
    queue: &mut VecDeque<Envelope>,
    _sender: usize,
    now_s: u32,
    mono_ms: u64,
) {
    for action in actions {
        match action {
            ConsensusAction::ShareTxSet(set) => {
                tx_pool.insert(set.id(), set);
            }
            ConsensusAction::AcquireTxSet(hash) => {
                if let Some(set) = tx_pool.get(&hash).cloned() {
                    let follow = node.engine.got_tx_set(now_s, set);
                    process_actions_single(
                        node_idx, follow, node, exec, tx_pool, queue, node_idx, now_s, mono_ms,
                    );
                }
            }
            ConsensusAction::BroadcastProposal(prop) => {
                if prop.proposal.propose_seq == SEQ_LEAVE {
                    node.bow_outs_emitted += 1;
                }
                queue.push_back(Envelope::Proposal {
                    from: node_idx,
                    prop,
                });
            }
            ConsensusAction::RelayProposal(_) => {}
            ConsensusAction::ShareDisputedTx { .. } => {}
            ConsensusAction::CloseLedger(req) => {
                let hash = exec
                    .known_ledgers
                    .values()
                    .find(|h| {
                        h.parent_hash == req.parent_header.hash && h.tx_hash == req.tx_set.id().0
                    })
                    .cloned();
                if let Some(h) = hash {
                    node.closed_headers.push(h);
                }
            }
            ConsensusAction::BroadcastValidation(val) => {
                queue.push_back(Envelope::Validation {
                    from: node_idx,
                    val,
                });
            }
            ConsensusAction::RelayValidation(_) | ConsensusAction::SwitchedLedger(_) => {}
            ConsensusAction::LedgerValidated {
                ledger_hash,
                ledger_seq,
            } => {
                node.validated_events.push((ledger_seq, ledger_hash));
            }
            ConsensusAction::AcquireLedger {
                ledger_hash,
                ledger_seq,
            } => {
                node.acquired_requests.push((ledger_hash, ledger_seq));
                if let Some(h) = exec.known_ledgers.get(&ledger_hash).cloned() {
                    let follow = node.engine.on_ledger_acquired(now_s, mono_ms, h);
                    process_actions_single(
                        node_idx, follow, node, exec, tx_pool, queue, node_idx, now_s, mono_ms,
                    );
                }
            }
            ConsensusAction::ModeChanged { before, after } => {
                node.mode_changes.push((before, after));
            }
        }
    }
}

#[test]
fn five_validator_happy_path_three_consecutive_ledgers_and_quorum() {
    let genesis = make_genesis(1_000, 10);
    let mut clock_s = 1_002u32;
    let mut mono_ms = 10_000u64;
    let mut nodes = build_cluster(5, &genesis, clock_s, mono_ms, ConsensusParms::default());
    let mut exec = DeterministicExecutor::new(genesis);
    let mut tx_pool = HashMap::new();

    for round_idx in 0..3u32 {
        // Clear per-round validated tracker events on SimNode wrapper (engine tracks validated_seq)
        for n in &mut nodes {
            n.validated_events.clear();
        }
        // Submit the same two transactions to all 5 validators
        let tx_a = make_tx(1 + round_idx as u8, round_idx + 1);
        let tx_b = make_tx(10 + round_idx as u8, round_idx + 1);
        for n in &mut nodes {
            n.engine.submit_open_tx(tx_a.clone()).unwrap();
            n.engine.submit_open_tx(tx_b.clone()).unwrap();
        }

        run_round_to_validation(
            &mut nodes,
            &mut exec,
            &mut tx_pool,
            &mut clock_s,
            &mut mono_ms,
            &[0, 0, 0, 0, 0],
            60,
        );

        let expected_seq = round_idx + 2;
        let expected_hash = nodes[0].closed_headers.last().unwrap().hash256();
        for n in &nodes {
            let last = n.closed_headers.last().unwrap();
            assert_eq!(last.ledger_seq, expected_seq);
            assert_eq!(last.hash256(), expected_hash);
            assert!(last.close_agree());
            assert_eq!(
                n.engine.validated_ledger(),
                Some((expected_seq, expected_hash))
            );
            assert!(n.engine.validation_tracker().is_quorum_met(&expected_hash));
        }

        // Advance all nodes into the next round
        clock_s += 1;
        mono_ms += 1_000;
        for n in &mut nodes {
            let lcl = n.closed_headers.last().unwrap().clone();
            n.engine
                .start_round(clock_s, mono_ms, lcl.hash256(), lcl, &[], true);
        }
    }
}

#[test]
fn disputed_tx_avalanche_three_vs_two_and_four_vs_one_converge() {
    let genesis = make_genesis(2_000, 10);
    let mut clock_s = 2_005u32;
    let mut mono_ms = 20_000u64;
    let mut nodes = build_cluster(5, &genesis, clock_s, mono_ms, ConsensusParms::default());
    let mut exec = DeterministicExecutor::new(genesis);
    let mut tx_pool = HashMap::new();

    let tx_common = make_tx(1, 1);
    let tx_split_3v2 = make_tx(2, 1); // Nodes 0,1,2 have it; 3,4 do not
    let tx_minority_1v4 = make_tx(3, 1); // Only Node 4 has it (minority < 50% -> dropped)

    for (idx, n) in nodes.iter_mut().enumerate() {
        n.engine.submit_open_tx(tx_common.clone()).unwrap();
        if idx < 3 {
            n.engine.submit_open_tx(tx_split_3v2.clone()).unwrap();
        }
        if idx == 4 {
            n.engine.submit_open_tx(tx_minority_1v4.clone()).unwrap();
        }
    }

    run_round_to_validation(
        &mut nodes,
        &mut exec,
        &mut tx_pool,
        &mut clock_s,
        &mut mono_ms,
        &[0, 0, 0, 0, 0],
        60,
    );

    let agreed_hash = nodes[0].closed_headers.last().unwrap().hash256();
    let agreed_tx_hash = nodes[0].closed_headers.last().unwrap().tx_hash;
    for n in &nodes {
        let h = n.closed_headers.last().unwrap();
        assert_eq!(h.hash256(), agreed_hash);
        assert_eq!(h.tx_hash, agreed_tx_hash);
    }

    // Verify tx_common and tx_split_3v2 survived while tx_minority_1v4 was excluded
    let mut expected_set = TxSet::new();
    expected_set.insert_raw(tx_common).unwrap();
    expected_set.insert_raw(tx_split_3v2).unwrap();
    assert_eq!(agreed_tx_hash, expected_set.id().0);
}

#[test]
fn close_time_disagreement_sets_no_consensus_flag_and_steps_resolution() {
    let genesis = make_genesis(5_000, 10);
    let mut clock_s = 5_020u32;
    let mut mono_ms = 50_000u64;
    // 6 validators split 2 / 2 / 2 across 0s, +10s, +20s clock skew -> no 75% bin!
    let mut nodes = build_cluster(6, &genesis, clock_s, mono_ms, ConsensusParms::default());
    let mut exec = DeterministicExecutor::new(genesis.clone());
    let mut tx_pool = HashMap::new();

    for n in &mut nodes {
        n.engine.submit_open_tx(make_tx(7, 1)).unwrap();
    }

    run_round_to_validation(
        &mut nodes,
        &mut exec,
        &mut tx_pool,
        &mut clock_s,
        &mut mono_ms,
        &[0, 0, 10, 10, 20, 20],
        80,
    );

    let agreed = nodes[0].closed_headers.last().unwrap().clone();
    assert!(!agreed.close_agree());
    assert_eq!(
        agreed.close_flags & LCF_NO_CONSENSUS_TIME,
        LCF_NO_CONSENSUS_TIME
    );
    assert_eq!(agreed.close_time, genesis.close_time + 1);
    for n in &nodes {
        assert_eq!(n.closed_headers.last().unwrap().hash256(), agreed.hash256());
    }

    // Starting the next round steps close_resolution coarser (10s -> 20s)
    clock_s += 1;
    mono_ms += 1_000;
    nodes[0]
        .engine
        .start_round(clock_s, mono_ms, agreed.hash256(), agreed, &[], true);
    assert_eq!(nodes[0].engine.consensus_info().close_resolution, 20);
}

#[test]
fn minority_wrong_ledger_recovery_bows_out_acquires_and_converges() {
    let genesis = make_genesis(10_000, 10);
    let mut exec = DeterministicExecutor::new(genesis.clone());

    // Create two diverging ledgers at seq 2:
    // L_main (majority 4/5 UNL) and L_fork (minority node 4)
    let mut l_main = LedgerHeader {
        ledger_seq: 2,
        drops: genesis.drops,
        parent_hash: genesis.hash,
        tx_hash: [0x11; 32],
        account_hash: [0x22; 32],
        parent_close_time: genesis.close_time,
        close_time: 10_010,
        close_time_resolution: 10,
        close_flags: 0,
        hash: [0u8; 32],
        validated: false,
        accepted: true,
    };
    l_main.update_hash();
    exec.known_ledgers.insert(l_main.hash256(), l_main.clone());

    let mut l_fork = LedgerHeader {
        ledger_seq: 2,
        drops: genesis.drops,
        parent_hash: genesis.hash,
        tx_hash: [0x99; 32],
        account_hash: [0x88; 32],
        parent_close_time: genesis.close_time,
        close_time: 10_010,
        close_time_resolution: 10,
        close_flags: 0,
        hash: [0u8; 32],
        validated: false,
        accepted: true,
    };
    l_fork.update_hash();
    exec.known_ledgers.insert(l_fork.hash256(), l_fork.clone());

    let mut clock_s = 10_020u32;
    let mut mono_ms = 100_000u64;

    let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..5)
        .map(|i| make_key(&format!("fork-node-{i}")))
        .collect();
    let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();

    let mut nodes: Vec<SimNode> = keys
        .into_iter()
        .enumerate()
        .map(|(id, (pk, sk))| {
            let start_lcl = if id < 4 {
                l_main.clone()
            } else {
                l_fork.clone()
            };
            let cfg = ConsensusConfig {
                validator_keys: Some((pk, sk.clone())),
                parms: ConsensusParms::default(),
                trusted_unl: unl.clone(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: id as u64 + 1,
                quorum_override: None,
            };
            let mut engine =
                ConsensusEngine::new(cfg, genesis.clone(), clock_s - 10, mono_ms - 5_000);
            engine.start_round(clock_s, mono_ms, start_lcl.hash256(), start_lcl, &[], true);
            SimNode {
                id,
                pk,
                sk,
                engine,
                closed_headers: Vec::new(),
                validated_events: Vec::new(),
                mode_changes: Vec::new(),
                acquired_requests: Vec::new(),
                bow_outs_emitted: 0,
            }
        })
        .collect();

    // Advance Node 4 into Establish on L_fork (so it has emitted an initial proposal on the wrong fork)
    nodes[4].engine.submit_open_tx(make_tx(55, 1)).unwrap();
    clock_s += 8;
    mono_ms += 8_000;
    let init_actions = nodes[4].engine.timer_entry(clock_s, mono_ms);
    assert_eq!(nodes[4].engine.phase(), ConsensusPhase::Establish);
    assert!(init_actions.iter().any(
        |a| matches!(a, ConsensusAction::BroadcastProposal(pp) if pp.proposal.propose_seq == 0)
    ));

    // Nodes 0..4 sign and send their validations for L_main (80% UNL) to Node 4 (on L_fork),
    // BEFORE Node 4 has L_main in its local ledger store.
    for i in 0..4 {
        let v = SignedValidation::build_and_sign(
            &ValidationPayload {
                ledger_seq: 2,
                ledger_hash: l_main.hash256(),
                signing_time: clock_s,
                is_full: true,
                consensus_hash: Some(Hash256(l_main.tx_hash)),
                close_time: Some(l_main.close_time),
                cookie: Some(i as u64 + 1),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: None,
            },
            &nodes[i].pk,
            &nodes[i].sk,
        )
        .unwrap();

        let actions = nodes[4].engine.peer_validation(clock_s, v).unwrap();
        // Node 4 does not have L_main yet, so it requests AcquireLedger(l_main)
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsensusAction::AcquireLedger { ledger_hash, ledger_seq: Some(2) }
            if *ledger_hash == l_main.hash256()
        )));
    }

    // On next timer_entry, Node 4 detects >= 80% UNL divergence -> bows out (SEQ_LEAVE),
    // enters WrongLedger, and emits AcquireLedger(l_main)
    clock_s += 1;
    mono_ms += 1_000;
    let tick_actions = nodes[4].engine.timer_entry(clock_s, mono_ms);
    assert!(tick_actions.iter().any(|a| matches!(
        a,
        ConsensusAction::BroadcastProposal(pp) if pp.proposal.propose_seq == SEQ_LEAVE
    )));
    assert_eq!(nodes[4].engine.mode(), ConsensusMode::WrongLedger);
    assert_eq!(nodes[4].engine.prev_ledger_id(), l_main.hash256());

    // Deliver acquired L_main to Node 4 -> transitions WrongLedger -> SwitchedLedger & Open,
    // and marks L_main LedgerValidated
    let acq_actions = nodes[4]
        .engine
        .on_ledger_acquired(clock_s, mono_ms, l_main.clone());
    assert_eq!(nodes[4].engine.mode(), ConsensusMode::SwitchedLedger);
    assert_eq!(nodes[4].engine.phase(), ConsensusPhase::Open);
    assert_eq!(
        nodes[4].engine.validated_ledger(),
        Some((2, l_main.hash256()))
    );
    assert!(acq_actions.iter().any(|a| matches!(
        a,
        ConsensusAction::LedgerValidated { ledger_seq: 2, ledger_hash }
        if *ledger_hash == l_main.hash256()
    )));

    // Now all 5 nodes run ledger 3 together and converge to identical seq=3 ledger!
    let mut tx_pool = HashMap::new();
    let tx = make_tx(42, 1);
    for n in &mut nodes {
        n.engine.submit_open_tx(tx.clone()).unwrap();
    }
    run_round_to_validation(
        &mut nodes,
        &mut exec,
        &mut tx_pool,
        &mut clock_s,
        &mut mono_ms,
        &[0, 0, 0, 0, 0],
        60,
    );

    let seq3_hash = nodes[0].closed_headers.last().unwrap().hash256();
    for n in &nodes {
        let h = n.closed_headers.last().unwrap();
        assert_eq!(h.ledger_seq, 3);
        assert_eq!(h.parent_hash, l_main.hash);
        assert_eq!(h.hash256(), seq3_hash);
    }
}

#[test]
fn byzantine_conflicting_and_stale_validations_rejected_in_tracker() {
    let genesis = make_genesis(1_000, 10);
    let mut nodes = build_cluster(5, &genesis, 1_005, 1_000, ConsensusParms::default());
    let now = 1_010u32;

    let v_good = SignedValidation::build_and_sign(
        &ValidationPayload {
            ledger_seq: 2,
            ledger_hash: Hash256([0x10; 32]),
            signing_time: now,
            is_full: true,
            consensus_hash: None,
            close_time: Some(1_010),
            cookie: Some(1),
            validated_hash: None,
            load_fee: None,
            server_version: None,
            base_fee_drops: None,
            reserve_base_drops: None,
            reserve_increment_drops: None,
            amendments: None,
        },
        &nodes[0].pk,
        &nodes[0].sk,
    )
    .unwrap();

    // Conflicting validation from node 0 for same seq 2 but different hash
    let v_equivocate = SignedValidation::build_and_sign(
        &ValidationPayload {
            ledger_seq: 2,
            ledger_hash: Hash256([0x20; 32]),
            signing_time: now,
            is_full: true,
            consensus_hash: None,
            close_time: Some(1_010),
            cookie: Some(1),
            validated_hash: None,
            load_fee: None,
            server_version: None,
            base_fee_drops: None,
            reserve_base_drops: None,
            reserve_increment_drops: None,
            amendments: None,
        },
        &nodes[0].pk,
        &nodes[0].sk,
    )
    .unwrap();

    let tracker = nodes[1].engine.validation_tracker_mut();
    assert_eq!(tracker.add(now, v_good), ValStatus::Current);
    assert_eq!(tracker.add(now, v_equivocate), ValStatus::Conflicting);
    assert_eq!(tracker.trusted_full_count(&Hash256([0x10; 32])), 1);
    assert_eq!(tracker.trusted_full_count(&Hash256([0x20; 32])), 0);
}

#[test]
fn slow_peer_drops_minority_tx_via_avalanche_and_matches_majority() {
    let genesis = make_genesis(3_000, 10);
    let mut clock_s = 3_005u32;
    let mut mono_ms = 30_000u64;
    let mut nodes = build_cluster(5, &genesis, clock_s, mono_ms, ConsensusParms::default());
    let mut exec = DeterministicExecutor::new(genesis);
    let mut tx_pool = HashMap::new();

    let tx_shared = make_tx(10, 1);
    let tx_slow_only = make_tx(99, 1);

    // 4 fast validators only have tx_shared; slow validator (node 4) also has tx_slow_only
    for (idx, n) in nodes.iter_mut().enumerate() {
        n.engine.submit_open_tx(tx_shared.clone()).unwrap();
        if idx == 4 {
            n.engine.submit_open_tx(tx_slow_only.clone()).unwrap();
        }
    }

    // Advance fast validators (0..4) into Establish first
    clock_s += 10;
    mono_ms += 10_000;
    let mut pending_props = Vec::new();
    for n in nodes.iter_mut().take(4) {
        for act in n.engine.timer_entry(clock_s, mono_ms) {
            match act {
                ConsensusAction::ShareTxSet(s) => {
                    tx_pool.insert(s.id(), s);
                }
                ConsensusAction::BroadcastProposal(p) => {
                    pending_props.push((n.id, p));
                }
                _ => {}
            }
        }
        assert_eq!(n.engine.phase(), ConsensusPhase::Establish);
    }

    // Deliver fast proposals to slow validator (node 4), triggering its close + disputes
    for (from, prop) in &pending_props {
        let acts = nodes[4]
            .engine
            .peer_proposal(clock_s, prop.clone())
            .unwrap();
        for a in acts {
            if let ConsensusAction::AcquireTxSet(h) = a {
                if let Some(s) = tx_pool.get(&h).cloned() {
                    let _ = nodes[4].engine.got_tx_set(clock_s, s);
                }
            }
        }
        let _ = from;
    }

    // Now run full round; slow validator must drop tx_slow_only via avalanche and match fast majority
    run_round_to_validation(
        &mut nodes,
        &mut exec,
        &mut tx_pool,
        &mut clock_s,
        &mut mono_ms,
        &[0, 0, 0, 0, 0],
        60,
    );

    let mut expected = TxSet::new();
    expected.insert_raw(tx_shared).unwrap();
    let expected_hash = nodes[0].closed_headers.last().unwrap().hash256();
    for n in &nodes {
        let h = n.closed_headers.last().unwrap();
        assert_eq!(h.tx_hash, expected.id().0);
        assert_eq!(h.hash256(), expected_hash);
    }
}

#[test]
fn async_acquire_ledger_s_plus_1_does_not_falsely_bow_out_establish_node() {
    let genesis = make_genesis(4_000, 10);
    let mut clock_s = 4_005u32;
    let mut mono_ms = 40_000u64;
    let mut nodes = build_cluster(5, &genesis, clock_s, mono_ms, ConsensusParms::default());
    let mut exec = DeterministicExecutor::new(genesis);
    let mut tx_pool = HashMap::new();

    // Round 1: all 5 nodes converge on L_2 (seq = 2)
    let tx1 = make_tx(1, 1);
    for n in &mut nodes {
        n.engine.submit_open_tx(tx1.clone()).unwrap();
    }
    run_round_to_validation(
        &mut nodes,
        &mut exec,
        &mut tx_pool,
        &mut clock_s,
        &mut mono_ms,
        &[0, 0, 0, 0, 0],
        60,
    );
    let l_s = nodes[0].closed_headers.last().unwrap().clone();
    assert_eq!(l_s.ledger_seq, 2);

    // Start round for S+1 (seq = 3, prev_ledger = L_2) on all 5 nodes
    clock_s += 1;
    mono_ms += 1_000;
    let tx2 = make_tx(2, 1);
    for n in &mut nodes {
        n.validated_events.clear();
        n.engine
            .start_round(clock_s, mono_ms, l_s.hash256(), l_s.clone(), &[], true);
        n.engine.submit_open_tx(tx2.clone()).unwrap();
    }

    // Drive fast peers 0..4 (excluding node 4) to close and validate L_{S+1}
    let mut peer_vals_s_plus_1: Vec<SignedValidation> = Vec::new();
    let mut fast_props_s_plus_1 = Vec::new();
    for _tick in 0..30 {
        let mut queue: VecDeque<Envelope> = VecDeque::new();
        for (i, node) in nodes.iter_mut().enumerate().take(4) {
            let raw = node.engine.timer_entry(clock_s, mono_ms);
            let acts = node
                .engine
                .drive_with_executor(raw, clock_s, mono_ms, &mut exec)
                .expect("drive_with_executor");
            for a in acts {
                match a {
                    ConsensusAction::ShareTxSet(s) => {
                        tx_pool.insert(s.id(), s);
                    }
                    ConsensusAction::BroadcastProposal(p) => {
                        fast_props_s_plus_1.push(p.clone());
                        queue.push_back(Envelope::Proposal { from: i, prop: p });
                    }
                    ConsensusAction::BroadcastValidation(v) => {
                        peer_vals_s_plus_1.push(v.clone());
                        queue.push_back(Envelope::Validation { from: i, val: v });
                    }
                    ConsensusAction::CloseLedger(req) => {
                        if let Some(h) = exec.known_ledgers.values().find(|h| {
                            h.parent_hash == req.parent_header.hash
                                && h.tx_hash == req.tx_set.id().0
                        }) {
                            node.closed_headers.push(h.clone());
                        }
                    }
                    _ => {}
                }
            }
        }
        while let Some(env) = queue.pop_front() {
            match env {
                Envelope::Proposal { from, prop } => {
                    for (j, node) in nodes.iter_mut().take(4).enumerate() {
                        if j == from {
                            continue;
                        }
                        let acts = node.engine.peer_proposal(clock_s, prop.clone()).unwrap();
                        for a in acts {
                            if let ConsensusAction::AcquireTxSet(h) = a {
                                if let Some(s) = tx_pool.get(&h).cloned() {
                                    let _ = node.engine.got_tx_set(clock_s, s);
                                }
                            }
                        }
                    }
                }
                Envelope::Validation { from, val } => {
                    for (j, node) in nodes.iter_mut().take(4).enumerate() {
                        if j == from {
                            continue;
                        }
                        let _ = node.engine.peer_validation(clock_s, val.clone()).unwrap();
                    }
                }
            }
        }
        if nodes[0..4]
            .iter()
            .all(|n| n.engine.phase() == ConsensusPhase::Accepted)
        {
            break;
        }
        clock_s += 1;
        mono_ms += 1_000;
    }
    assert_eq!(peer_vals_s_plus_1.len(), 4);
    let l_s_plus_1 = nodes[0].closed_headers.last().unwrap().clone();
    assert_eq!(l_s_plus_1.ledger_seq, 3);
    assert_eq!(l_s_plus_1.parent_hash, l_s.hash);

    // Put slower Node 4 into Establish on L_S (e.g., via timer_entry)
    clock_s += 1;
    mono_ms += 1_000;
    let _ = nodes[4].engine.timer_entry(clock_s, mono_ms);
    assert_eq!(nodes[4].engine.phase(), ConsensusPhase::Establish);
    assert_eq!(nodes[4].engine.mode(), ConsensusMode::Proposing);

    // Deliver all 4 fast validations for L_{S+1} to Node 4 WITHOUT synchronously resolving AcquireLedger
    for v in &peer_vals_s_plus_1 {
        let acts = nodes[4].engine.peer_validation(clock_s, v.clone()).unwrap();
        assert!(acts.iter().any(|a| matches!(
            a,
            ConsensusAction::AcquireLedger { ledger_seq: Some(3), ledger_hash }
            if *ledger_hash == l_s_plus_1.hash256()
        )));
        // Intentionally do NOT call on_ledger_acquired yet!
    }

    // Tick Node 4 in Establish while L_{S+1} is still unacquired in flight
    for _ in 0..2 {
        clock_s += 1;
        mono_ms += 1_000;
        let acts = nodes[4].engine.timer_entry(clock_s, mono_ms);
        assert_ne!(
            nodes[4].engine.mode(),
            ConsensusMode::WrongLedger,
            "slower node must not enter WrongLedger for unacquired S+1"
        );
        assert!(
            !acts.iter().any(|a| matches!(
                a,
                ConsensusAction::BroadcastProposal(pp) if pp.proposal.propose_seq == SEQ_LEAVE
            )),
            "slower node must not emit SEQ_LEAVE bow-out for unacquired S+1"
        );
        assert_eq!(nodes[4].engine.prev_ledger_id(), l_s.hash256());
    }

    // Now async AcquireLedger delivers L_{S+1} (a direct child of L_S):
    // Node 4 STILL must not switch away from L_S, and completes the round normally!
    let _ = nodes[4]
        .engine
        .on_ledger_acquired(clock_s, mono_ms, l_s_plus_1.clone());
    for _ in 0..20 {
        clock_s += 1;
        mono_ms += 1_000;
        let raw = nodes[4].engine.timer_entry(clock_s, mono_ms);
        assert_ne!(nodes[4].engine.mode(), ConsensusMode::WrongLedger);
        assert!(
            !raw.iter().any(|a| matches!(
                a,
                ConsensusAction::BroadcastProposal(pp) if pp.proposal.propose_seq == SEQ_LEAVE
            )),
            "slower node must not bow out after acquiring direct child L_{{S+1}}"
        );
        let _ = nodes[4]
            .engine
            .drive_with_executor(raw, clock_s, mono_ms, &mut exec)
            .unwrap();
        if nodes[4].engine.phase() == ConsensusPhase::Accepted {
            break;
        }
    }
    assert_eq!(nodes[4].engine.phase(), ConsensusPhase::Accepted);
    assert_eq!(nodes[4].engine.prev_ledger_id(), l_s.hash256());
}
