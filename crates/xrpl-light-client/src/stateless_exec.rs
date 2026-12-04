//! Zero-DB stateless ledger execution engine for `challenger-light --stateless-verify`.
//!
//! Executes a closed ledger's transaction set through the full [`xrpl_tx_engine`] starting
//! solely from the 32-byte `parent_header.account_hash` and on-demand verified `LiAsNode`
//! Merkle witnesses ingested into [`xrpl_shamap::SparseSHAMap`].
//!
//! Produces the exact canonical `account_hash`, `transaction_hash` (`TransactionWithMeta`),
//! `drops`, and `LWR\0` `ledger_hash` without storing a full ledger database on disk.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use xrpl_codec::{sf, LedgerEntryType, STObject};
use xrpl_crypto::Hash256;
use xrpl_shamap::{DecodedNode, LedgerHeader, SHAMap, SHAMapKind, SHAMapNodeID, SparseSHAMap};
use xrpl_tx_engine::{
    is_flag_ledger, update_negative_unl, ApplyFlags, FeeSettings, Keylet, LazyStateProvider,
    OpenView, ReadView, Rules, TransactionEngine, TxEngineError,
};

/// Pluggable witness fetcher used by [`SparseStateProvider`] to pull `LiAsNode` proofs
/// and single subtree nodes on demand (either from live XRPL P2P peers or an in-memory map).
pub trait WitnessFetcher: Send + Sync + std::fmt::Debug {
    /// Fetches a leaf-to-root wire proof path for `key` anchored to the parent `account_hash`.
    fn fetch_proof(&self, key: &[u8; 32]) -> Result<Vec<Vec<u8>>, String>;

    /// Fetches a single decoded node at `node_id` (for lazy `succ` traversal or delete-collapse).
    fn fetch_node(&self, node_id: SHAMapNodeID) -> Result<DecodedNode, String>;
}

/// Maximum on-demand witness fetches permitted per stateless ledger execution.
const MAX_WITNESS_FETCHES: u64 = 4096;

/// [`LazyStateProvider`] backed by [`SparseSHAMap`] + a [`WitnessFetcher`].
#[derive(Debug)]
pub struct SparseStateProvider<F: WitnessFetcher> {
    sparse: Mutex<SparseSHAMap>,
    fetcher: F,
    witness_fetches: AtomicU64,
    sticky_error: Mutex<Option<String>>,
}

impl<F: WitnessFetcher> SparseStateProvider<F> {
    /// Creates a new [`SparseStateProvider`] anchored to `parent_account_hash`.
    #[must_use]
    pub fn new(parent_account_hash: [u8; 32], fetcher: F) -> Self {
        Self {
            sparse: Mutex::new(SparseSHAMap::new(SHAMapKind::State, parent_account_hash)),
            fetcher,
            witness_fetches: AtomicU64::new(0),
            sticky_error: Mutex::new(None),
        }
    }

    /// Returns total on-demand witness fetches performed so far.
    #[must_use]
    pub fn witness_fetches(&self) -> u64 {
        self.witness_fetches.load(Ordering::Relaxed)
    }

    fn record_witness_fetch(&self) -> Result<(), String> {
        let prev = self.witness_fetches.fetch_add(1, Ordering::Relaxed);
        if prev >= MAX_WITNESS_FETCHES {
            let msg = format!("stateless witness fetch budget exceeded ({MAX_WITNESS_FETCHES})");
            self.set_sticky_error(msg.clone());
            return Err(msg);
        }
        Ok(())
    }

    fn set_sticky_error(&self, msg: String) {
        let mut slot = self
            .sticky_error
            .lock()
            .expect("sticky_error lock poisoned");
        if slot.is_none() {
            *slot = Some(msg);
        }
    }

    /// Returns the first sticky witness error recorded during lazy traversal, if any.
    #[must_use]
    pub fn sticky_error(&self) -> Option<String> {
        self.sticky_error
            .lock()
            .expect("sticky_error lock poisoned")
            .clone()
    }

    /// Applies all post-execution SLE mutations (`Some(bytes)` = upsert, `None` = erase)
    /// into the underlying [`SparseSHAMap`] (fetching sibling witnesses if a delete requires
    /// inner-node collapse disambiguation) and returns the exact post-state `account_hash`.
    pub fn apply_mutations_and_root(
        &self,
        mutations: &[(Hash256, Option<Vec<u8>>)],
    ) -> Result<[u8; 32], String> {
        // Phase 1: fetch and ingest all missing pre-state proofs while root_hash() still equals
        // parent_header.account_hash.
        for (key, _) in mutations {
            let need_proof = {
                let guard = self.sparse.lock().expect("sparse lock poisoned");
                guard.get(key.as_bytes()).is_err()
            };
            if need_proof {
                self.record_witness_fetch()?;
                let path = self.fetcher.fetch_proof(key.as_bytes())?;
                let mut guard = self.sparse.lock().expect("sparse lock poisoned");
                guard
                    .ingest_verified_proof(key.as_bytes(), &path)
                    .map_err(|e| format!("proof ingest failed for {key}: {e}"))?;
            }
        }

        // Phase 2: apply all upserts and deletes now that pre-state paths are expanded.
        for (key, val_opt) in mutations {
            match val_opt {
                Some(bytes) => {
                    let mut guard = self.sparse.lock().expect("sparse lock poisoned");
                    guard
                        .upsert(*key.as_bytes(), bytes.clone())
                        .map_err(|e| format!("sparse upsert failed for {key}: {e}"))?;
                }
                None => {
                    let mut removed = false;
                    for _ in 0..64 {
                        let res = {
                            let mut guard = self.sparse.lock().expect("sparse lock poisoned");
                            guard
                                .remove_or_need_sibling(key.as_bytes())
                                .map_err(|e| format!("sparse remove failed for {key}: {e}"))?
                        };
                        match res {
                            Ok(_) => {
                                removed = true;
                                break;
                            }
                            Err(sib_id) => {
                                self.record_witness_fetch()?;
                                let decoded = self.fetcher.fetch_node(sib_id)?;
                                let mut guard = self.sparse.lock().expect("sparse lock poisoned");
                                guard
                                    .ingest_decoded_node_at(sib_id, decoded)
                                    .map_err(|e| format!("sibling witness ingest failed: {e}"))?;
                            }
                        }
                    }
                    if !removed {
                        return Err(format!(
                            "sparse remove exceeded 64 sibling witness iterations for {key}"
                        ));
                    }
                }
            }
        }
        let guard = self.sparse.lock().expect("sparse lock poisoned");
        Ok(guard.root_hash())
    }
}

impl<F: WitnessFetcher> LazyStateProvider for SparseStateProvider<F> {
    fn load(&self, key: &Hash256) -> Result<Option<Vec<u8>>, TxEngineError> {
        {
            let guard = self.sparse.lock().expect("sparse lock poisoned");
            if let Ok(opt) = guard.get(key.as_bytes()) {
                return Ok(opt.map(<[u8]>::to_vec));
            }
        }
        self.record_witness_fetch().map_err(|_| {
            TxEngineError::InvalidViewOperation("stateless witness fetch budget exceeded")
        })?;
        let path = self.fetcher.fetch_proof(key.as_bytes()).map_err(|e| {
            self.set_sticky_error(format!("witness proof fetch failed for {key}: {e}"));
            TxEngineError::InvalidViewOperation("stateless witness proof fetch failed")
        })?;
        let mut guard = self.sparse.lock().expect("sparse lock poisoned");
        guard
            .ingest_verified_proof(key.as_bytes(), &path)
            .map_err(|e| {
                self.set_sticky_error(format!("witness proof verification failed for {key}: {e}"));
                TxEngineError::InvalidViewOperation("stateless witness proof verification failed")
            })
    }

    fn succ(&self, key: &Hash256, limit: Option<&Hash256>) -> Option<Hash256> {
        for _ in 0..130 {
            let step = {
                let guard = self.sparse.lock().expect("sparse lock poisoned");
                guard.succ(key.as_bytes(), limit.map(Hash256::as_bytes))
            };
            match step {
                Ok(found) => return found.map(Hash256),
                Err(missing_id) => {
                    if self.record_witness_fetch().is_err() {
                        return None;
                    }
                    let decoded = match self.fetcher.fetch_node(missing_id) {
                        Ok(d) => d,
                        Err(e) => {
                            self.set_sticky_error(format!("succ witness fetch failed: {e}"));
                            return None;
                        }
                    };
                    let mut guard = self.sparse.lock().expect("sparse lock poisoned");
                    if let Err(e) = guard.ingest_decoded_node_at(missing_id, decoded) {
                        self.set_sticky_error(format!("succ witness verify failed: {e}"));
                        return None;
                    }
                }
            }
        }
        self.set_sticky_error("succ witness traversal exceeded 130 iterations".to_owned());
        None
    }
}

/// Summary of a stateless ledger execution run.
#[derive(Debug, Clone)]
pub struct StatelessExecReport {
    /// Independently computed closed [`LedgerHeader`] (`account_hash`, `tx_hash`, `drops`, `hash`).
    pub computed_header: LedgerHeader,
    /// Number of transactions applied (`applied == true`).
    pub tx_applied: usize,
    /// Number of transactions rejected (`applied == false`).
    pub tx_failed: usize,
    /// Number of on-demand `LiAsNode` witness fetches performed.
    pub witness_fetches: u64,
    /// End-to-end execution duration in milliseconds.
    pub elapsed_ms: u64,
}

/// Executes `txs` (in canonical ledger application order) on top of `parent_header` using
/// zero disk state — only `parent_header.account_hash` and on-demand Merkle witnesses from
/// `fetcher` — and returns the independently computed `LedgerHeader` (`LWR\0`).
pub fn execute_stateless_ledger<F: WitnessFetcher + 'static>(
    parent_header: &LedgerHeader,
    close_time: u32,
    close_time_resolution: u8,
    close_flags: u8,
    network_id: Option<u32>,
    txs: &[Vec<u8>],
    fetcher: F,
) -> Result<StatelessExecReport, String> {
    let started = Instant::now();
    let provider = Arc::new(SparseStateProvider::new(
        parent_header.account_hash,
        fetcher,
    ));

    // Read active Amendments & FeeSettings lazily from parent state.
    let rules = match provider
        .load(&Keylet::amendments().key)
        .map_err(|e| format!("failed to load Amendments SLE: {e}"))?
    {
        Some(bytes) => {
            let sle =
                STObject::from_bytes(&bytes).map_err(|e| format!("invalid Amendments SLE: {e}"))?;
            let ids = sle
                .get_vector256(&sf::AMENDMENTS)
                .map(<[Hash256]>::to_vec)
                .unwrap_or_default();
            Rules::from_ids(ids)
        }
        None => Rules::empty(),
    };

    let fees = match provider
        .load(&Keylet::fees().key)
        .map_err(|e| format!("failed to load FeeSettings SLE: {e}"))?
    {
        Some(bytes) => {
            let sle = STObject::from_bytes(&bytes)
                .map_err(|e| format!("invalid FeeSettings SLE: {e}"))?;
            FeeSettings::from_sle(&sle).map_err(|e| format!("invalid FeeSettings: {e}"))?
        }
        None => FeeSettings::default(),
    };

    let empty_base = SHAMap::new(SHAMapKind::State);
    let mut view = OpenView::new_closing(parent_header, &empty_base, rules, fees);
    view.set_lazy_provider(Arc::clone(&provider) as Arc<dyn LazyStateProvider>);

    update_skip_list(&mut view, parent_header)?;

    if is_flag_ledger(view.seq()) {
        update_negative_unl(&mut view)
            .map_err(|e| format!("flag ledger negative UNL update failed: {e}"))?;
    }
    if let Some(err) = provider.sticky_error() {
        return Err(err);
    }

    let mut engine = TransactionEngine::new();
    if let Some(nid) = network_id {
        engine = engine.with_network_id(nid);
    }

    let mut tx_applied = 0usize;
    let mut tx_failed = 0usize;
    for raw_tx in txs {
        let tx_obj = STObject::from_bytes(raw_tx)
            .map_err(|e| format!("failed to decode transaction STObject: {e}"))?;
        let res = engine
            .apply(&mut view, &tx_obj, ApplyFlags::NONE)
            .map_err(|e| format!("tx execution error: {e}"))?;
        if res.applied {
            tx_applied += 1;
        } else {
            tx_failed += 1;
        }
        if let Some(err) = provider.sticky_error() {
            return Err(err);
        }
    }

    if let Some(err) = provider.sticky_error() {
        return Err(err);
    }

    let mutations = view
        .dirty_mutations()
        .map_err(|e| format!("failed to collect dirty SLE mutations: {e}"))?;
    let post_account_hash = provider.apply_mutations_and_root(&mutations)?;
    let post_tx_hash = view.tx_map().root_hash();

    let mut computed_header = LedgerHeader {
        ledger_seq: parent_header.ledger_seq.saturating_add(1),
        drops: view.header().drops,
        parent_hash: parent_header.hash,
        tx_hash: post_tx_hash,
        account_hash: post_account_hash,
        parent_close_time: parent_header.close_time,
        close_time,
        close_time_resolution,
        close_flags,
        hash: [0u8; 32],
        validated: false,
        accepted: true,
    };
    computed_header.update_hash();

    Ok(StatelessExecReport {
        computed_header,
        tx_applied,
        tx_failed,
        witness_fetches: provider.witness_fetches(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Extracts `(transaction_index, raw_tx_bytes)` from a `TransactionWithMeta` SHAMap leaf
/// payload (`VL(tx) || VL(meta)`), reading `sf::TRANSACTION_INDEX` from the metadata suffix.
pub fn extract_tx_and_index_from_tx_meta_leaf(payload: &[u8]) -> Option<(u32, Vec<u8>)> {
    let (tx_len, prefix_len) = decode_vl_len(payload)?;
    let tx_end = prefix_len.checked_add(tx_len)?;
    if tx_end > payload.len() {
        return None;
    }
    let raw_tx = payload[prefix_len..tx_end].to_vec();
    let rest = &payload[tx_end..];
    let tx_index = if let Some((meta_len, meta_prefix)) = decode_vl_len(rest) {
        let meta_end = meta_prefix.checked_add(meta_len).unwrap_or(rest.len());
        if meta_end <= rest.len() {
            STObject::from_bytes(&rest[meta_prefix..meta_end])
                .ok()
                .and_then(|m| m.get_u32(&sf::TRANSACTION_INDEX))
                .unwrap_or(u32::MAX)
        } else {
            u32::MAX
        }
    } else {
        u32::MAX
    };
    Some((tx_index, raw_tx))
}

fn decode_vl_len(bytes: &[u8]) -> Option<(usize, usize)> {
    let b0 = *bytes.first()? as usize;
    if b0 <= 192 {
        Some((b0, 1))
    } else if b0 <= 240 {
        let b1 = *bytes.get(1)? as usize;
        Some((193 + ((b0 - 193) * 256) + b1, 2))
    } else if b0 <= 254 {
        let b1 = *bytes.get(1)? as usize;
        let b2 = *bytes.get(2)? as usize;
        Some((12481 + ((b0 - 241) * 65536) + (b1 * 256) + b2, 3))
    } else {
        None
    }
}

fn update_skip_list(view: &mut OpenView, parent_header: &LedgerHeader) -> Result<(), String> {
    if view.seq() <= 1 || parent_header.hash == [0u8; 32] {
        return Ok(());
    }
    let prev_index = parent_header.ledger_seq;
    let prev_hash = Hash256(parent_header.hash);

    if (prev_index & 0xFF) == 0 {
        let keylet = Keylet::skip(prev_index);
        let mut sle = match view
            .read(&keylet)
            .map_err(|e| format!("skip list read failed: {e}"))?
        {
            Some(existing) => existing,
            None => build_skip_sle(Vec::new(), prev_index)?,
        };
        let mut hashes: Vec<Hash256> = sle
            .get_vector256(&sf::HASHES)
            .map(<[Hash256]>::to_vec)
            .unwrap_or_default();
        hashes.push(prev_hash);
        sle.set_vector256(sf::HASHES, hashes)
            .map_err(|e| e.to_string())?;
        sle.set_u32(sf::LAST_LEDGER_SEQUENCE, prev_index)
            .map_err(|e| e.to_string())?;
        view.raw_replace(keylet.key, &sle)
            .map_err(|e| e.to_string())?;
    }

    let short_keylet = Keylet::skip_list();
    let mut sle = match view
        .read(&short_keylet)
        .map_err(|e| format!("short skip list read failed: {e}"))?
    {
        Some(existing) => existing,
        None => build_skip_sle(Vec::new(), prev_index)?,
    };
    let mut hashes: Vec<Hash256> = sle
        .get_vector256(&sf::HASHES)
        .map(<[Hash256]>::to_vec)
        .unwrap_or_default();
    if hashes.len() >= 256 {
        let drain_count = hashes.len() - 255;
        hashes.drain(0..drain_count);
    }
    hashes.push(prev_hash);
    sle.set_vector256(sf::HASHES, hashes)
        .map_err(|e| e.to_string())?;
    sle.set_u32(sf::LAST_LEDGER_SEQUENCE, prev_index)
        .map_err(|e| e.to_string())?;
    view.raw_replace(short_keylet.key, &sle)
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn build_skip_sle(hashes: Vec<Hash256>, prev_index: u32) -> Result<STObject, String> {
    let mut sle = STObject::new();
    sle.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        LedgerEntryType::LedgerHashes.as_u16(),
    )
    .map_err(|e| e.to_string())?;
    sle.set_u32(sf::FLAGS, 0).map_err(|e| e.to_string())?;
    sle.set_vector256(sf::HASHES, hashes)
        .map_err(|e| e.to_string())?;
    sle.set_u32(sf::LAST_LEDGER_SEQUENCE, prev_index)
        .map_err(|e| e.to_string())?;
    Ok(sle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use xrpl_codec::{serialize, sign_transaction, STAmount, TransactionType};
    use xrpl_crypto::{AccountPrivateKey, AccountPublicKey, KeyType, Seed};

    #[derive(Debug)]
    struct InMemoryPeerFetcher {
        full: SHAMap,
        nodes: HashMap<SHAMapNodeID, Vec<u8>>,
    }

    impl InMemoryPeerFetcher {
        fn from_shamap(full: &SHAMap) -> Self {
            let mut nodes = HashMap::new();
            full.visit_nodes(|info| {
                nodes.insert(info.id, info.prefixed_bytes);
                true
            })
            .unwrap();
            Self {
                full: full.clone(),
                nodes,
            }
        }
    }

    impl WitnessFetcher for InMemoryPeerFetcher {
        fn fetch_proof(&self, key: &[u8; 32]) -> Result<Vec<Vec<u8>>, String> {
            self.full
                .prove(key)
                .map(|p| p.path)
                .map_err(|e| e.to_string())
        }

        fn fetch_node(&self, node_id: SHAMapNodeID) -> Result<DecodedNode, String> {
            let prefixed = self
                .nodes
                .get(&node_id)
                .ok_or_else(|| format!("node {node_id:?} not found"))?;
            DecodedNode::from_prefixed_bytes(prefixed).map_err(|e| e.to_string())
        }
    }

    fn make_account_root(account: xrpl_crypto::AccountId, drops: u64, seq: u32) -> STObject {
        let mut sle = STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        sle.set_account(sf::ACCOUNT, account).unwrap();
        sle.set_amount(sf::BALANCE, STAmount::xrp(drops).unwrap())
            .unwrap();
        sle.set_u32(sf::FLAGS, 0).unwrap();
        sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
        sle.set_h256(sf::PREVIOUS_TXN_ID, Hash256::ZERO).unwrap();
        sle.set_u32(sf::PREVIOUS_TXN_LGR_SEQ, 0).unwrap();
        sle.set_u32(sf::SEQUENCE, seq).unwrap();
        sle
    }

    fn sign_payment(
        sk: &AccountPrivateKey,
        pk: &AccountPublicKey,
        dest: xrpl_crypto::AccountId,
        drops: u64,
        seq: u32,
        fee: u64,
    ) -> Vec<u8> {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
        tx.set_account(sf::DESTINATION, dest).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(fee).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        serialize(&tx).unwrap()
    }

    #[test]
    fn stateless_ledger_execution_matches_full_open_view_bit_for_bit() {
        let (alice_pk, alice_sk) = Seed::from_passphrase("alice-stateless")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let (bob_pk, _) = Seed::from_passphrase("bob-stateless")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let (carol_pk, _) = Seed::from_passphrase("carol-stateless")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();

        // 1. Build a parent ledger with 25 accounts (only 3 touched by our txs).
        let mut parent = OpenView::genesis(Rules::empty(), FeeSettings::default(), false);
        parent
            .raw_insert(
                Keylet::account(&alice_pk.account_id()).key,
                &make_account_root(alice_pk.account_id(), 100_000_000, 1),
            )
            .unwrap();
        parent
            .raw_insert(
                Keylet::account(&bob_pk.account_id()).key,
                &make_account_root(bob_pk.account_id(), 50_000_000, 1),
            )
            .unwrap();
        for i in 0u32..23 {
            let (dummy_pk, _) = Seed::from_passphrase(&format!("bystander-{i}"))
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap();
            parent
                .raw_insert(
                    Keylet::account(&dummy_pk.account_id()).key,
                    &make_account_root(dummy_pk.account_id(), 25_000_000, 1),
                )
                .unwrap();
        }
        let parent_header = parent.close(820_000_000, 10, 0);
        let parent_state_map = parent.state_map().clone();

        // 2. Create two real signed payments: Alice -> Bob (existing) and Alice -> Carol (creates new AccountRoot).
        let tx1 = sign_payment(&alice_sk, &alice_pk, bob_pk.account_id(), 15_000_000, 1, 12);
        let tx2 = sign_payment(
            &alice_sk,
            &alice_pk,
            carol_pk.account_id(),
            20_000_000,
            2,
            12,
        );
        let txs = vec![tx1, tx2];

        // 3. Execute on FULL OpenView to get the ground-truth closed LedgerHeader.
        let mut full_child = OpenView::new_closing(
            &parent_header,
            &parent_state_map,
            Rules::empty(),
            FeeSettings::default(),
        );
        update_skip_list(&mut full_child, &parent_header).unwrap();
        let engine = TransactionEngine::new().with_network_id(0);
        for raw in &txs {
            let obj = STObject::from_bytes(raw).unwrap();
            let res = engine.apply(&mut full_child, &obj, ApplyFlags::NONE).unwrap();
            assert!(res.applied);
        }
        let expected_header = full_child.close(820_000_010, 10, 0);

        // 4. Execute STATELESSLY from ZERO DB (only 32-byte parent_header.account_hash + lazy LiAsNode proofs).
        let fetcher = InMemoryPeerFetcher::from_shamap(&parent_state_map);
        let report = execute_stateless_ledger(
            &parent_header,
            820_000_010,
            10,
            0,
            Some(0),
            &txs,
            fetcher,
        )
        .expect("stateless execution should succeed");

        assert_eq!(report.tx_applied, 2);
        assert_eq!(report.tx_failed, 0);
        assert!(report.witness_fetches > 0);
        assert_eq!(report.computed_header.drops, expected_header.drops);
        assert_eq!(report.computed_header.tx_hash, expected_header.tx_hash);
        assert_eq!(
            report.computed_header.account_hash,
            expected_header.account_hash
        );
        assert_eq!(report.computed_header.hash, expected_header.hash);
    }

    #[test]
    fn stateless_flag_ledger_updates_negative_unl_and_enforces_network_id() {
        let (alice_pk, alice_sk) = Seed::from_passphrase("alice-flag")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let (bob_pk, _) = Seed::from_passphrase("bob-flag")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut parent = OpenView::genesis(Rules::empty(), FeeSettings::default(), false);
        parent
            .raw_insert(
                Keylet::account(&alice_pk.account_id()).key,
                &make_account_root(alice_pk.account_id(), 100_000_000, 1),
            )
            .unwrap();
        // Insert a NegativeUNL SLE with pending ValidatorToDisable before flag ledger 256.
        let mut nunl = STObject::new();
        nunl.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NegativeUnl.as_u16())
            .unwrap();
        nunl.set_u32(sf::FLAGS, 0).unwrap();
        nunl.set_vl(sf::VALIDATOR_TO_DISABLE, vec![0xED; 33])
            .unwrap();
        parent.raw_insert(Keylet::negative_unl().key, &nunl).unwrap();

        let mut parent_header = parent.close(820_000_255, 10, 0);
        parent_header.ledger_seq = 255; // child seq will be 256 (flag ledger)
        parent_header.update_hash();
        let parent_state_map = parent.state_map().clone();

        // Build a transaction carrying sf::NETWORK_ID (invalid on Mainnet network_id = 0).
        let mut bad_nid_tx = STObject::new();
        bad_nid_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        bad_nid_tx
            .set_account(sf::ACCOUNT, alice_pk.account_id())
            .unwrap();
        bad_nid_tx
            .set_account(sf::DESTINATION, bob_pk.account_id())
            .unwrap();
        bad_nid_tx
            .set_amount(sf::AMOUNT, STAmount::xrp(5_000_000).unwrap())
            .unwrap();
        bad_nid_tx
            .set_amount(sf::FEE, STAmount::xrp(12).unwrap())
            .unwrap();
        bad_nid_tx.set_u32(sf::SEQUENCE, 1).unwrap();
        bad_nid_tx.set_u32(sf::NETWORK_ID, 21337).unwrap();
        sign_transaction(
            &mut bad_nid_tx,
            alice_pk.as_public_key(),
            alice_sk.as_secret_key(),
        )
        .unwrap();
        let bad_raw = serialize(&bad_nid_tx).unwrap();

        let mut full_child = OpenView::new_closing(
            &parent_header,
            &parent_state_map,
            Rules::empty(),
            FeeSettings::default(),
        );
        update_skip_list(&mut full_child, &parent_header).unwrap();
        assert!(is_flag_ledger(full_child.seq()));
        update_negative_unl(&mut full_child).unwrap();
        let expected_header = full_child.close(820_000_260, 10, 0);

        let fetcher = InMemoryPeerFetcher::from_shamap(&parent_state_map);
        let report = execute_stateless_ledger(
            &parent_header,
            820_000_260,
            10,
            0,
            Some(0),
            &[bad_raw],
            fetcher,
        )
        .expect("flag ledger stateless execution should succeed");

        assert_eq!(report.tx_applied, 0);
        assert_eq!(report.tx_failed, 1);
        assert_eq!(
            report.computed_header.account_hash,
            expected_header.account_hash
        );
        assert_eq!(report.computed_header.hash, expected_header.hash);
    }
}
