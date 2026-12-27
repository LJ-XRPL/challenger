use super::*;
use xrpl_codec::{serialize, write_vl, STArray, TransactionType};
use xrpl_nodestore::{save_ledger_header_and_tx_map, MemoryNodeStore};
use xrpl_shamap::compute_ledger_header_hash;

#[test]
fn nft_history_orders_borrowed_entries_on_cold_and_cached_reads() {
    let store = MemoryNodeStore::new();
    let cache = RecentTxCache::default();
    let id = Hash256([0x42; 32]);
    let mut map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    for index in 0..2 {
        let (key, payload) = make_tx_with_meta(AccountId([1; 20]), index, index + 1);
        let mut cursor = payload.as_slice();
        let mut tx = deserialize(read_vl(&mut cursor).unwrap()).unwrap();
        tx.set_h256(sf::NFTOKEN_ID, id).unwrap();
        let mut data = Vec::new();
        write_vl(&serialize(&tx).unwrap(), &mut data).unwrap();
        data.extend_from_slice(cursor);
        map.put(key, data).unwrap();
    }
    let mut header = LedgerHeader {
        ledger_seq: 10,
        tx_hash: map.root_hash(),
        validated: true,
        ..Default::default()
    };
    header.hash = compute_ledger_header_hash(&header);
    let hash = Hash256(header.hash);
    save_ledger_header_and_tx_map(&store, &header, &map).unwrap();
    let read = |forward, binary| {
        nft_history_from_store(
            &store,
            &cache,
            &[(10, hash)],
            &json!({
                "nft_id": id.to_string(), "api_version": 2, "limit": 1,
                "forward": forward, "binary": binary
            }),
        )
        .unwrap()["transactions"]
            .clone()
    };
    let newest = read(false, false);
    assert_eq!(newest.as_array().unwrap().len(), 1);
    assert_eq!(newest[0]["meta"]["TransactionIndex"], 1);
    cache.insert(hash, header, map);
    assert_eq!(read(false, false), newest);
    let oldest = read(true, true);
    let blob = hex::decode(oldest[0]["meta_blob"].as_str().unwrap()).unwrap();
    assert_eq!(
        deserialize(&blob).unwrap().get_u32(&sf::TRANSACTION_INDEX),
        Some(0)
    );
}

#[test]
fn nft_history_rejects_zero_hash_false_positives_and_untouched_page_neighbors() {
    let store = MemoryNodeStore::new();
    let cache = RecentTxCache::default();
    let zero_id = Hash256([0u8; 32]);
    let minted_id = Hash256([0x11; 32]);
    let neighbor_id = Hash256([0x22; 32]);
    let offer_nft_id = Hash256([0x33; 32]);

    let mut map = SHAMap::new(SHAMapKind::TransactionWithMeta);

    // Tx 0: unrelated AccountSet whose metadata has a 32-byte zero PreviousTxnID.
    {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, AccountId([1; 20])).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        let mut node = STObject::new();
        node.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        node.set_h256(sf::PREVIOUS_TXN_ID, zero_id).unwrap();
        let mut meta = STObject::new();
        meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
        meta.set_array(sf::AFFECTED_NODES, STArray(vec![(sf::MODIFIED_NODE, node)]))
            .unwrap();
        let mut data = Vec::new();
        write_vl(&serialize(&tx).unwrap(), &mut data).unwrap();
        write_vl(&serialize(&meta).unwrap(), &mut data).unwrap();
        map.put([0xA0; 32], data).unwrap();
    }

    // Tx 1: Modified NFTokenPage where `minted_id` is added alongside untouched `neighbor_id`.
    {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::NFTokenMint as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, AccountId([2; 20])).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        let mut tok_neighbor = STObject::new();
        tok_neighbor.set_h256(sf::NFTOKEN_ID, neighbor_id).unwrap();
        let mut tok_minted = STObject::new();
        tok_minted.set_h256(sf::NFTOKEN_ID, minted_id).unwrap();
        let mut prev_fields = STObject::new();
        prev_fields
            .set_array(
                sf::NFTOKENS,
                STArray(vec![(sf::NFTOKEN, tok_neighbor.clone())]),
            )
            .unwrap();
        let mut final_fields = STObject::new();
        final_fields
            .set_array(
                sf::NFTOKENS,
                STArray(vec![(sf::NFTOKEN, tok_neighbor), (sf::NFTOKEN, tok_minted)]),
            )
            .unwrap();
        let mut node = STObject::new();
        node.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage.as_u16())
            .unwrap();
        node.set_object(sf::PREVIOUS_FIELDS, prev_fields).unwrap();
        node.set_object(sf::FINAL_FIELDS, final_fields).unwrap();
        let mut meta = STObject::new();
        meta.set_u32(sf::TRANSACTION_INDEX, 1).unwrap();
        meta.set_array(sf::AFFECTED_NODES, STArray(vec![(sf::MODIFIED_NODE, node)]))
            .unwrap();
        let mut data = Vec::new();
        write_vl(&serialize(&tx).unwrap(), &mut data).unwrap();
        write_vl(&serialize(&meta).unwrap(), &mut data).unwrap();
        map.put([0xA1; 32], data).unwrap();
    }

    // Tx 2: Deleted NFTokenOffer referencing `offer_nft_id` only in metadata.
    {
        let mut tx = STObject::new();
        tx.set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::NFTokenCancelOffer as u16,
        )
        .unwrap();
        tx.set_account(sf::ACCOUNT, AccountId([3; 20])).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        let mut final_fields = STObject::new();
        final_fields.set_h256(sf::NFTOKEN_ID, offer_nft_id).unwrap();
        let mut node = STObject::new();
        node.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::NFTokenOffer.as_u16(),
        )
        .unwrap();
        node.set_object(sf::FINAL_FIELDS, final_fields).unwrap();
        let mut meta = STObject::new();
        meta.set_u32(sf::TRANSACTION_INDEX, 2).unwrap();
        meta.set_array(sf::AFFECTED_NODES, STArray(vec![(sf::DELETED_NODE, node)]))
            .unwrap();
        let mut data = Vec::new();
        write_vl(&serialize(&tx).unwrap(), &mut data).unwrap();
        write_vl(&serialize(&meta).unwrap(), &mut data).unwrap();
        map.put([0xA2; 32], data).unwrap();
    }

    let mut header = LedgerHeader {
        ledger_seq: 20,
        tx_hash: map.root_hash(),
        validated: true,
        ..Default::default()
    };
    header.hash = compute_ledger_header_hash(&header);
    let hash = Hash256(header.hash);
    save_ledger_header_and_tx_map(&store, &header, &map).unwrap();

    let query = |id: Hash256| {
        nft_history_from_store(
            &store,
            &cache,
            &[(20, hash)],
            &json!({ "nft_id": id.to_string(), "limit": 10 }),
        )
        .unwrap()["transactions"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(
        query(zero_id),
        0,
        "zero hash must not match unrelated AccountSet"
    );
    assert_eq!(
        query(neighbor_id),
        0,
        "untouched neighbor on same NFTokenPage must not match"
    );
    assert_eq!(
        query(minted_id),
        1,
        "newly minted NFT on ModifiedNode page must match"
    );
    assert_eq!(
        query(offer_nft_id),
        1,
        "deleted NFTokenOffer must match its NFTokenID"
    );

    // Tx 3 (ledger 21): NFTokenPage split relocating `relocated_id` to a new page of the same owner.
    let relocated_id = Hash256([0x44; 32]);
    let mut split_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    {
        let owner = [0x99u8; 20];
        let mut page_a_idx = [0u8; 32];
        page_a_idx[..20].copy_from_slice(&owner);
        page_a_idx[31] = 1;
        let mut page_b_idx = [0u8; 32];
        page_b_idx[..20].copy_from_slice(&owner);
        page_b_idx[31] = 2;

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::NFTokenMint as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, AccountId(owner)).unwrap();
        tx.set_u32(sf::SEQUENCE, 2).unwrap();

        let mut tok = STObject::new();
        tok.set_h256(sf::NFTOKEN_ID, relocated_id).unwrap();
        tok.set_vl(sf::URI, b"ipfs://unchanged".to_vec()).unwrap();

        // Page A loses `relocated_id`
        let mut prev_a = STObject::new();
        prev_a
            .set_array(sf::NFTOKENS, STArray(vec![(sf::NFTOKEN, tok.clone())]))
            .unwrap();
        let mut fin_a = STObject::new();
        fin_a.set_array(sf::NFTOKENS, STArray::new()).unwrap();
        let mut node_a = STObject::new();
        node_a
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage.as_u16())
            .unwrap();
        node_a
            .set_h256(sf::LEDGER_INDEX, Hash256(page_a_idx))
            .unwrap();
        node_a.set_object(sf::PREVIOUS_FIELDS, prev_a).unwrap();
        node_a.set_object(sf::FINAL_FIELDS, fin_a).unwrap();

        // Page B (same owner) receives `relocated_id` with identical URI
        let mut new_b = STObject::new();
        new_b
            .set_array(sf::NFTOKENS, STArray(vec![(sf::NFTOKEN, tok)]))
            .unwrap();
        let mut node_b = STObject::new();
        node_b
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage.as_u16())
            .unwrap();
        node_b
            .set_h256(sf::LEDGER_INDEX, Hash256(page_b_idx))
            .unwrap();
        node_b.set_object(sf::NEW_FIELDS, new_b).unwrap();

        let mut meta = STObject::new();
        meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
        meta.set_array(
            sf::AFFECTED_NODES,
            STArray(vec![
                (sf::MODIFIED_NODE, node_a),
                (sf::CREATED_NODE, node_b),
            ]),
        )
        .unwrap();
        let mut data = Vec::new();
        write_vl(&serialize(&tx).unwrap(), &mut data).unwrap();
        write_vl(&serialize(&meta).unwrap(), &mut data).unwrap();
        split_map.put([0xB0; 32], data).unwrap();
    }
    let mut split_header = LedgerHeader {
        ledger_seq: 21,
        tx_hash: split_map.root_hash(),
        validated: true,
        ..Default::default()
    };
    split_header.hash = compute_ledger_header_hash(&split_header);
    let split_hash = Hash256(split_header.hash);
    save_ledger_header_and_tx_map(&store, &split_header, &split_map).unwrap();
    let split_hits = nft_history_from_store(
        &store,
        &cache,
        &[(21, split_hash)],
        &json!({ "nft_id": relocated_id.to_string(), "limit": 10 }),
    )
    .unwrap()["transactions"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(
        split_hits, 0,
        "page split relocating an unchanged NFT within the same owner must not match"
    );
}

#[test]
fn book_changes_computes_ohlc_and_volume_for_xrp_iou_offers() {
    let store = MemoryNodeStore::new();
    let cache = RecentTxCache::default();
    let usd = xrpl_codec::Currency::from_iso("USD").unwrap();
    let issuer = AccountId([0x55; 20]);

    let make_offer_tx =
        |tx_index: u32, prev_xrp: u64, fin_xrp: u64, prev_usd: u64, fin_usd: u64| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, AccountId([1; 20])).unwrap();
            tx.set_u32(sf::SEQUENCE, tx_index + 1).unwrap();

            let mut prev = STObject::new();
            prev.set_amount(sf::TAKER_GETS, STAmount::xrp(prev_xrp).unwrap())
                .unwrap();
            prev.set_amount(
                sf::TAKER_PAYS,
                STAmount::iou_from_u64(prev_usd * 1_000_000_000_000_000, -15, false, usd, issuer)
                    .unwrap(),
            )
            .unwrap();

            let mut fin = STObject::new();
            fin.set_amount(sf::TAKER_GETS, STAmount::xrp(fin_xrp).unwrap())
                .unwrap();
            fin.set_amount(
                sf::TAKER_PAYS,
                STAmount::iou_from_u64(fin_usd * 1_000_000_000_000_000, -15, false, usd, issuer)
                    .unwrap(),
            )
            .unwrap();

            let mut node = STObject::new();
            node.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
                .unwrap();
            node.set_object(sf::PREVIOUS_FIELDS, prev).unwrap();
            node.set_object(sf::FINAL_FIELDS, fin).unwrap();

            let mut meta = STObject::new();
            meta.set_u32(sf::TRANSACTION_INDEX, tx_index).unwrap();
            meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
            meta.set_array(sf::AFFECTED_NODES, STArray(vec![(sf::MODIFIED_NODE, node)]))
                .unwrap();

            let mut data = Vec::new();
            write_vl(&serialize(&tx).unwrap(), &mut data).unwrap();
            write_vl(&serialize(&meta).unwrap(), &mut data).unwrap();
            data
        };

    let mut map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    // Tx 0: 2_000_000 drops sold for 4 USD -> rate = 2e-6 USD/drop
    map.put([0x10; 32], make_offer_tx(0, 5_000_000, 3_000_000, 10, 6))
        .unwrap();
    // Tx 1: 1_000_000 drops sold for 3 USD -> rate = 3e-6 USD/drop
    map.put([0x11; 32], make_offer_tx(1, 3_000_000, 2_000_000, 6, 3))
        .unwrap();

    let mut header = LedgerHeader {
        ledger_seq: 50,
        close_time: 800_000_000,
        tx_hash: map.root_hash(),
        validated: true,
        ..Default::default()
    };
    header.hash = compute_ledger_header_hash(&header);
    let hash = Hash256(header.hash);
    save_ledger_header_and_tx_map(&store, &header, &map).unwrap();

    let res = book_changes_from_store(&store, &cache, hash, true)
        .unwrap()
        .unwrap();
    assert!(res.get("type").is_none());
    assert_eq!(res["ledger_index"], 50);
    let changes = res["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["currency_a"], "XRP_drops");
    assert_eq!(
        changes[0]["currency_b"],
        format!("{}/USD", issuer.to_base58())
    );
    assert_eq!(changes[0]["volume_a"], "3000000");
    assert_eq!(changes[0]["volume_b"], "7");
    // Rate is currency_a / currency_b (drops per USD) using exact rippled STAmount::div rounding.
    assert_eq!(changes[0]["open"], "500000");
    assert_eq!(changes[0]["high"], "500000");
    assert_eq!(changes[0]["low"], "333333.3333333334");
    assert_eq!(changes[0]["close"], "333333.3333333334");
}

fn make_tx_with_meta(account: AccountId, tx_index: u32, seq: u32) -> ([u8; 32], Vec<u8>) {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
        .unwrap();
    tx.set_account(sf::ACCOUNT, account).unwrap();
    tx.set_u32(sf::SEQUENCE, seq).unwrap();
    tx.set_amount(
        sf::FEE,
        STAmount::Xrp {
            drops: 10,
            negative: false,
        },
    )
    .unwrap();
    let tx_bytes = serialize(&tx).unwrap();

    let mut fields = STObject::new();
    fields.set_account(sf::ACCOUNT, account).unwrap();
    let mut node = STObject::new();
    node.set_object(sf::FINAL_FIELDS, fields).unwrap();
    let mut meta = STObject::new();
    meta.set_u32(sf::TRANSACTION_INDEX, tx_index).unwrap();
    meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
    meta.set_array(sf::AFFECTED_NODES, STArray(vec![(sf::MODIFIED_NODE, node)]))
        .unwrap();
    let meta_bytes = serialize(&meta).unwrap();

    let mut payload = Vec::new();
    write_vl(&tx_bytes, &mut payload).unwrap();
    write_vl(&meta_bytes, &mut payload).unwrap();
    let mut key = [0u8; 32];
    key[0] = tx_index as u8;
    key[31] = seq as u8;
    (key, payload)
}

#[test]
fn format_ledger_tx_entry_schemas() {
    let acct = AccountId([0x11; 20]);
    let (key, payload) = make_tx_with_meta(acct, 0, 1);

    let hash_only = format_ledger_tx_entry(
        &key,
        &payload,
        SHAMapKind::TransactionWithMeta,
        42,
        500,
        true,
        false,
        false,
    )
    .unwrap();
    assert_eq!(hash_only, Value::String(hex::encode_upper(key)));

    let expanded = format_ledger_tx_entry(
        &key,
        &payload,
        SHAMapKind::TransactionWithMeta,
        42,
        500,
        true,
        true,
        false,
    )
    .unwrap();
    assert_eq!(expanded["TransactionType"], "AccountSet");
    assert_eq!(expanded["ledger_index"], 42);
    assert_eq!(expanded["validated"], true);
    assert!(expanded["metaData"].is_object());

    let binary = format_ledger_tx_entry(
        &key,
        &payload,
        SHAMapKind::TransactionWithMeta,
        42,
        500,
        true,
        true,
        true,
    )
    .unwrap();
    assert!(binary["tx_blob"].is_string());
    assert!(binary["meta"].is_string());
    assert_eq!(binary["ledger_index"], 42);
}

#[test]
fn account_tx_mpt_issuer_and_incomplete_index() {
    let issuer = AccountId([0x5a; 20]);
    let mut id = [1; 24];
    id[4..].copy_from_slice(issuer.as_bytes());
    for (kind, fields_key, field) in [
        (sf::CREATED_NODE, sf::NEW_FIELDS, sf::TAKER_GETS),
        (sf::MODIFIED_NODE, sf::FINAL_FIELDS, sf::TAKER_PAYS),
    ] {
        let mut fields = STObject::new();
        fields
            .set_amount(field, STAmount::mpt(1, false, id).unwrap())
            .unwrap();
        let mut node = STObject::new();
        node.set_object(fields_key, fields).unwrap();
        let mut meta = STObject::new();
        meta.set_array(sf::AFFECTED_NODES, STArray(vec![(kind, node)]))
            .unwrap();
        assert_eq!(affected_accounts(&meta).collect::<Vec<_>>(), vec![issuer]);
    }

    let store = MemoryNodeStore::new();
    let cache = RecentTxCache::default();
    let hash = Hash256([4; 32]);
    let mut map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    map.put([2; 32], vec![1, 0, 3]).unwrap();
    cache.insert(hash, LedgerHeader::default(), map);
    let params = json!({"account": issuer.to_base58()});
    assert!(account_tx_from_store(0, &store, &cache, &[(10, hash)], &params).is_err());
    assert_eq!(cache.ledger_may_touch_account(&hash, &issuer), None);
}

#[test]
fn account_tx_from_store_roundtrip_and_pagination() {
    let store = MemoryNodeStore::new();
    let cache = RecentTxCache::default();
    let acct = AccountId([0x22; 20]);

    let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    let (k0, p0) = make_tx_with_meta(acct, 0, 1);
    let (k1, p1) = make_tx_with_meta(acct, 1, 2);
    tx_map.put(k0, p0).unwrap();
    tx_map.put(k1, p1).unwrap();
    let tx_hash = tx_map.root_hash();

    let mut header = LedgerHeader {
        ledger_seq: 10,
        drops: 100_000_000_000,
        parent_hash: [0u8; 32],
        tx_hash,
        account_hash: [0u8; 32],
        parent_close_time: 100,
        close_time: 104,
        close_time_resolution: 10,
        close_flags: 0,
        hash: [0u8; 32],
        accepted: true,
        validated: true,
    };
    header.hash = compute_ledger_header_hash(&header);
    save_ledger_header_and_tx_map(&store, &header, &tx_map).unwrap();

    let recent = vec![(10u32, Hash256(header.hash))];
    let p1_res = account_tx_from_store(
        0,
        &store,
        &cache,
        &recent,
        &json!({"account": acct.to_base58(), "limit": 1, "forward": true}),
    )
    .unwrap();
    assert_eq!(p1_res["transactions"].as_array().unwrap().len(), 1);
    assert_eq!(p1_res["transactions"][0]["tx"]["Sequence"], 1);
    assert_eq!(p1_res["marker"], json!({"ledger": 10, "seq": 1}));

    let first = &p1_res["transactions"][0];
    assert_eq!(first["tx"]["inLedger"], 10);
    assert_eq!(first["tx"]["hash"], hex::encode_upper(k0));
    assert!(first.get("hash").is_none());
    assert_eq!(
        cache.ledger_may_touch_account(&Hash256(header.hash), &acct),
        Some(true)
    );
    for binary in [true, false] {
        let params = json!({
            "account": acct.to_base58(), "api_version": 2, "binary": binary, "limit": 1
        });
        let page = account_tx_from_store(99, &store, &cache, &recent, &params).unwrap();
        assert_eq!(page["marker"], json!({"ledger": 10, "seq": 0}));
        let entry = &page["transactions"][0];
        assert_eq!(entry["ledger_index"], 10);
        assert!(entry.get("tx").is_none());
        if binary {
            assert!(entry["meta_blob"].is_string());
            assert!(entry["tx_blob"].is_string());
            assert!(entry.get("meta").is_none());
            assert!(entry.get("hash").is_none());
        } else {
            assert_eq!(entry["tx_json"]["Sequence"], 2);
            assert_eq!(entry["tx_json"]["date"], 104);
            assert_eq!(entry["tx_json"]["ctid"], "C000000A00010063");
            assert_eq!(entry["hash"], hex::encode_upper(k1));
            assert_eq!(entry["ledger_hash"], hex::encode_upper(header.hash));
            assert_eq!(entry["close_time_iso"], "2000-01-01T00:01:44Z");
        }
    }

    let p2_res = account_tx_from_store(
        0,
        &store,
        &cache,
        &recent,
        &json!({
            "account": acct.to_base58(),
            "limit": 5,
            "forward": true,
            "marker": p1_res["marker"],
        }),
    )
    .unwrap();
    assert_eq!(p2_res["transactions"].as_array().unwrap().len(), 1);
    assert_eq!(p2_res["transactions"][0]["tx"]["Sequence"], 2);
    assert!(p2_res.get("marker").is_none());
}

#[test]
fn sign_rpc_produces_verifiable_tx_blob_and_ripple_path_find_quotes_direct_xrp() {
    // 1. Test `sign_rpc` with both secp256k1 and ed25519 keys
    for key_type in ["secp256k1", "ed25519"] {
        let res = sign_rpc(
            &json!({
                "secret": "masterpassphrase",
                "key_type": key_type,
                "tx_json": {
                    "TransactionType": "Payment",
                    "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
                    "Amount": "1000000",
                    "Sequence": 1
                }
            }),
            None,
            None,
        )
        .unwrap();
        assert_eq!(res["status"], "success");
        let blob_hex = res["tx_blob"].as_str().unwrap();
        let raw = hex::decode(blob_hex).unwrap();
        let decoded = deserialize(&raw).unwrap();
        assert!(xrpl_codec::verify_transaction_signature(&decoded).unwrap());
        assert_eq!(
            res["tx_json"]["hash"].as_str().unwrap(),
            xrpl_codec::transaction_id(&decoded).unwrap().to_string()
        );
    }

    // 2. Test `ripple_path_find` over a LedgerSnapshot with a funded AccountRoot
    let src = AccountId([0x11; 20]);
    let dst = AccountId([0x22; 20]);
    let mut root_sle = STObject::new();
    root_sle
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
        .unwrap();
    root_sle.set_account(sf::ACCOUNT, src).unwrap();
    root_sle
        .set_amount(sf::BALANCE, STAmount::xrp(50_000_000).unwrap())
        .unwrap();
    root_sle.set_u32(sf::SEQUENCE, 1).unwrap();
    let mut state_map = SHAMap::new(SHAMapKind::State);
    state_map
        .put(
            Keylet::account(&src).key.0,
            xrpl_codec::serialize(&root_sle).unwrap(),
        )
        .unwrap();
    let snap = LedgerSnapshot {
        header: LedgerHeader {
            ledger_seq: 42,
            account_hash: state_map.root_hash(),
            validated: true,
            ..Default::default()
        },
        state_map,
        tx_map: SHAMap::new(SHAMapKind::TransactionWithMeta),
    };
    let pf = crate::rpc::pathfind::ripple_path_find_from_ledger_snapshot(
        &snap,
        false,
        true,
        xrpl_tx_engine::Rules::default(),
        xrpl_tx_engine::FeeSettings::default(),
        &json!({
            "source_account": src.to_base58(),
            "destination_account": dst.to_base58(),
            "destination_amount": "10000000"
        }),
    )
    .unwrap();
    assert_eq!(pf["status"], "success");
    assert_eq!(pf["validated"], true);
    let alts = pf["alternatives"].as_array().unwrap();
    assert_eq!(alts.len(), 1);
    assert_eq!(alts[0]["source_amount"], "10000000");
    assert_eq!(alts[0]["paths_computed"], json!([]));
}

#[test]
fn delivered_amount_follows_rippled_insert_delivered_amount_rules() {
    let src = AccountId([0x33; 20]);
    let dst = AccountId([0x44; 20]);
    let header = LedgerHeader {
        ledger_seq: 77,
        close_time: 500,
        validated: true,
        ..Default::default()
    };

    let encode_pair = |tx: &STObject, meta: &STObject| -> Vec<u8> {
        let tx_b = serialize(tx).unwrap();
        let meta_b = serialize(meta).unwrap();
        let mut buf = Vec::new();
        write_vl(&tx_b, &mut buf).unwrap();
        write_vl(&meta_b, &mut buf).unwrap();
        buf
    };

    let mut base_payment = STObject::new();
    base_payment
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    base_payment.set_account(sf::ACCOUNT, src).unwrap();
    base_payment.set_account(sf::DESTINATION, dst).unwrap();
    base_payment.set_u32(sf::SEQUENCE, 1).unwrap();
    base_payment
        .set_amount(sf::FEE, STAmount::xrp(12).unwrap())
        .unwrap();
    base_payment
        .set_amount(sf::AMOUNT, STAmount::xrp(50_000_000).unwrap())
        .unwrap();

    // 1. Full Payment + tesSUCCESS (0) -> delivered_amount == Amount
    let mut meta_ok = STObject::new();
    meta_ok.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
    meta_ok.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
    meta_ok
        .set_array(sf::AFFECTED_NODES, STArray(vec![]))
        .unwrap();
    let p_full = encode_pair(&base_payment, &meta_ok);
    let out_full = format_tx_entry(&header, &Hash256([1u8; 32]), &p_full, false).unwrap();
    assert!(out_full.get("delivered_amount").is_none());
    assert_eq!(out_full["meta"]["delivered_amount"], "50000000");

    let lgr_full = format_ledger_tx_entry(
        &[1u8; 32],
        &p_full,
        SHAMapKind::TransactionWithMeta,
        77,
        500,
        true,
        true,
        false,
    )
    .unwrap();
    assert!(lgr_full.get("delivered_amount").is_none());
    assert_eq!(lgr_full["metaData"]["delivered_amount"], "50000000");

    // 2. Partial Payment WITH DeliveredAmount -> delivered_amount == DeliveredAmount (not Amount!)
    let mut partial_tx = base_payment.clone();
    partial_tx.set_u32(sf::FLAGS, 0x0002_0000).unwrap();
    let mut meta_partial = meta_ok.clone();
    meta_partial
        .set_amount(sf::DELIVERED_AMOUNT, STAmount::xrp(12_345).unwrap())
        .unwrap();
    let p_partial = encode_pair(&partial_tx, &meta_partial);
    let out_partial = format_tx_entry(&header, &Hash256([2u8; 32]), &p_partial, false).unwrap();
    assert!(out_partial.get("delivered_amount").is_none());
    assert_eq!(out_partial["meta"]["delivered_amount"], "12345");

    // 3. Partial Payment WITHOUT DeliveredAmount pre-cutoff -> "unavailable"
    let p_unavail = encode_pair(&partial_tx, &meta_ok);
    let out_unavail = format_tx_entry(&header, &Hash256([3u8; 32]), &p_unavail, false).unwrap();
    assert!(out_unavail.get("delivered_amount").is_none());
    assert_eq!(out_unavail["meta"]["delivered_amount"], "unavailable");

    // 3b. Partial Payment WITHOUT DeliveredAmount at ledger_seq >= 4_594_095 -> tx.Amount
    let post_seq_header = LedgerHeader {
        ledger_seq: 4_594_095,
        close_time: 500,
        validated: true,
        ..Default::default()
    };
    let out_post_seq =
        format_tx_entry(&post_seq_header, &Hash256([4u8; 32]), &p_unavail, false).unwrap();
    assert!(out_post_seq.get("delivered_amount").is_none());
    assert_eq!(out_post_seq["meta"]["delivered_amount"], "50000000");

    // 3c. Partial Payment WITHOUT DeliveredAmount at close_time > 446_000_000 -> tx.Amount
    let post_time_header = LedgerHeader {
        ledger_seq: 100,
        close_time: 446_000_001,
        validated: true,
        ..Default::default()
    };
    let out_post_time =
        format_tx_entry(&post_time_header, &Hash256([5u8; 32]), &p_unavail, false).unwrap();
    assert!(out_post_time.get("delivered_amount").is_none());
    assert_eq!(out_post_time["meta"]["delivered_amount"], "50000000");

    // 3d. AccountDelete without DeliveredAmount -> "unavailable"
    let mut acct_del = STObject::new();
    acct_del
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountDelete as u16)
        .unwrap();
    acct_del.set_account(sf::ACCOUNT, src).unwrap();
    acct_del.set_account(sf::DESTINATION, dst).unwrap();
    acct_del.set_u32(sf::SEQUENCE, 1).unwrap();
    acct_del
        .set_amount(sf::FEE, STAmount::xrp(2_000_000).unwrap())
        .unwrap();
    let p_del = encode_pair(&acct_del, &meta_ok);
    let out_del = format_tx_entry(&post_seq_header, &Hash256([6u8; 32]), &p_del, false).unwrap();
    assert!(out_del.get("delivered_amount").is_none());
    assert_eq!(out_del["meta"]["delivered_amount"], "unavailable");

    // 4. Failed Payment (tecPATH_PARTIAL = 101 != 0) -> delivered_amount MUST be absent!
    let mut meta_tec = meta_ok.clone();
    meta_tec.set_u8(sf::TRANSACTION_RESULT, 101).unwrap();
    let p_tec = encode_pair(&base_payment, &meta_tec);
    let out_tec = format_tx_entry(&header, &Hash256([4u8; 32]), &p_tec, false).unwrap();
    assert!(out_tec.get("delivered_amount").is_none());
    assert!(out_tec["meta"].get("delivered_amount").is_none());
}

#[test]
fn sign_rpc_enforces_strict_seed_s_ed_fee_cap_and_network_id() {
    let tx_template = json!({
        "TransactionType": "Payment",
        "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
        "Amount": "1000000",
        "Sequence": 1
    });

    // 1. `seed` parameter MUST reject non-base58 strings (never fall back to brainwallet)
    let err = sign_rpc(
        &json!({ "seed": "not-a-valid-base58-seed", "tx_json": tx_template }),
        None,
        None,
    )
    .unwrap_err();
    assert!(err.message.contains("badSeed"), "unexpected err: {err:?}");

    // 2. `secret` starting with 's' MUST reject typoed seed (never fall back to brainwallet)
    let valid_seed = xrpl_crypto::Seed::from_bytes([0x42; 16]).to_base58();
    assert!(valid_seed.starts_with('s'));
    let mut typo_seed = valid_seed.clone();
    typo_seed.pop();
    typo_seed.push('r');
    let err_typo = sign_rpc(
        &json!({ "secret": *typo_seed, "tx_json": tx_template }),
        None,
        None,
    )
    .unwrap_err();
    assert!(err_typo.message.contains("badSeed"));

    // 3. Encode an Ed25519 `sEd...` seed ([0x01, 0xE1, 0x4B] + 16-byte entropy + 4-byte checksum)
    let entropy = [0x77u8; 16];
    let mut raw = Vec::from(ED25519_SEED_PREFIX);
    raw.extend_from_slice(&entropy);
    let chk = xrpl_crypto::sha256(&xrpl_crypto::sha256(&raw));
    raw.extend_from_slice(&chk[..4]);
    let alpha = xrpl_crypto::XRPL_ALPHABET;
    let mut digits = [0u8; 40];
    let mut dlen = 0usize;
    for &b in &raw {
        let mut carry = u32::from(b);
        let mut i = 0usize;
        while i < dlen || carry != 0 {
            let idx = digits.len() - 1 - i;
            carry += 256 * u32::from(digits[idx]);
            digits[idx] = (carry % 58) as u8;
            carry /= 58;
            i += 1;
        }
        dlen = i;
    }
    let s_ed: String = digits[digits.len() - dlen..]
        .iter()
        .map(|&d| alpha[usize::from(d)] as char)
        .collect();
    assert!(s_ed.starts_with("sEd"), "encoded={s_ed}");

    // Rejects explicit secp256k1 on sEd...
    let err_kt = sign_rpc(
        &json!({ "seed": s_ed, "key_type": "secp256k1", "tx_json": tx_template }),
        None,
        None,
    )
    .unwrap_err();
    assert!(err_kt.message.contains("Ed25519"));

    // Defaults to Ed25519 when key_type omitted on sEd... and matches exact entropy derivation
    let ok_sed = sign_rpc(
        &json!({ "seed": s_ed, "tx_json": tx_template }),
        None,
        Some(21337),
    )
    .unwrap();
    let expected_acct = xrpl_crypto::Seed::from_bytes(entropy)
        .derive_account_keypair(xrpl_crypto::KeyType::Ed25519)
        .unwrap()
        .0
        .account_id()
        .to_base58();
    assert_eq!(ok_sed["tx_json"]["Account"], expected_acct);
    assert_eq!(ok_sed["tx_json"]["NetworkID"], 21337);

    // 4. Rejects Fee > 1_000_000 drops unless max_fee_drops overrides
    let mut high_fee_tx = tx_template;
    high_fee_tx["Fee"] = json!("2000000");
    let err_fee = sign_rpc(
        &json!({ "seed": *valid_seed, "tx_json": high_fee_tx }),
        None,
        None,
    )
    .unwrap_err();
    assert!(err_fee.message.contains("exceeds safety cap"));

    let ok_override = sign_rpc(
        &json!({ "seed": *valid_seed, "max_fee_drops": 2_500_000, "tx_json": high_fee_tx }),
        None,
        Some(0),
    )
    .unwrap();
    assert_eq!(ok_override["status"], "success");
    assert!(ok_override["tx_json"].get("NetworkID").is_none());

    // 5. DeliverMax alias normalization & conflict rejection
    let deliver_max_only = json!({
        "TransactionType": "Payment",
        "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
        "DeliverMax": "123456",
        "Sequence": 1,
        "Fee": "12",
    });
    let ok_dm = sign_rpc(
        &json!({ "seed": *valid_seed, "tx_json": deliver_max_only }),
        None,
        None,
    )
    .unwrap();
    assert_eq!(ok_dm["tx_json"]["Amount"], "123456");
    assert!(ok_dm["tx_json"].get("DeliverMax").is_none());

    let conflicting_dm = json!({
        "TransactionType": "Payment",
        "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
        "Amount": "123456",
        "DeliverMax": "654321",
        "Sequence": 1,
        "Fee": "12",
    });
    let err_dm = sign_rpc(
        &json!({ "seed": *valid_seed, "tx_json": conflicting_dm }),
        None,
        None,
    )
    .unwrap_err();
    assert!(err_dm.message.contains("DeliverMax"));
}

#[test]
fn rpc_api_v2_envelopes_ctid_iso_and_deliver_max() {
    assert_eq!(ripple_epoch_to_iso(0), "2000-01-01T00:00:00Z");
    assert_eq!(ripple_epoch_to_iso(86_400), "2000-01-02T00:00:00Z");
    assert_eq!(
        format_ctid(0x03B9_ACA0, 0x0007, 0x0000).as_deref(),
        Some("C3B9ACA000070000")
    );
    assert_eq!(parse_api_version(&json!({})).unwrap(), 1);
    assert_eq!(parse_api_version(&json!({"api_version": 2})).unwrap(), 2);
    assert!(parse_api_version(&json!({"api_version": 3})).is_err());

    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
        .unwrap();
    tx.set_account(sf::ACCOUNT, AccountId([0x11; 20])).unwrap();
    tx.set_account(sf::DESTINATION, AccountId([0x22; 20]))
        .unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(500_000).unwrap())
        .unwrap();
    tx.set_u32(sf::SEQUENCE, 1).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();

    let mut meta = STObject::new();
    meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
    meta.set_u32(sf::TRANSACTION_INDEX, 7).unwrap();
    meta.set_array(sf::AFFECTED_NODES, STArray::new()).unwrap();

    let mut payload = Vec::new();
    xrpl_codec::write_vl(&serialize(&tx).unwrap(), &mut payload).unwrap();
    xrpl_codec::write_vl(&serialize(&meta).unwrap(), &mut payload).unwrap();

    let header = LedgerHeader {
        ledger_seq: 100_000_000,
        close_time: 86_400,
        hash: [0xAA; 32],
        ..LedgerHeader::default()
    };

    // API v2 JSON `tx` response
    let v2_json =
        format_tx_entry_versioned(&header, &Hash256([0x55; 32]), &payload, false, 2, 0).unwrap();
    assert_eq!(v2_json["status"], "success");
    assert_eq!(v2_json["close_time_iso"], "2000-01-02T00:00:00Z");
    assert_eq!(v2_json["ledger_hash"], hex::encode_upper([0xAA; 32]));
    assert!(v2_json["ctid"].as_str().unwrap().starts_with('C'));
    assert_eq!(v2_json["tx_json"]["DeliverMax"], "500000");
    assert!(v2_json["tx_json"].get("Amount").is_none());
    assert!(v2_json["tx_json"].get("delivered_amount").is_none());
    assert_eq!(v2_json["meta"]["delivered_amount"], "500000");

    // API v2 binary `tx` response
    let v2_bin =
        format_tx_entry_versioned(&header, &Hash256([0x55; 32]), &payload, true, 2, 0).unwrap();
    assert!(v2_bin.get("tx_blob").is_some());
    assert!(v2_bin.get("meta_blob").is_some());
    assert!(v2_bin.get("tx").is_none());
    assert_eq!(v2_bin["close_time_iso"], "2000-01-02T00:00:00Z");

    // API v2 `ledger(expand: true)` entry
    let lgr_v2 = format_ledger_tx_entry_versioned(
        &[0x55; 32],
        &payload,
        SHAMapKind::TransactionWithMeta,
        100_000_000,
        86_400,
        true,
        true,
        false,
        2,
        0,
    )
    .unwrap();
    assert_eq!(lgr_v2["tx_json"]["DeliverMax"], "500000");
    assert_eq!(lgr_v2["meta"]["delivered_amount"], "500000");
    assert!(lgr_v2.get("metaData").is_none());
}

#[test]
fn account_lines_objects_pagination_and_account_info_signer_lists() {
    let acct = AccountId([0x11; 20]);
    let mut state_map = SHAMap::new(SHAMapKind::State);

    let mut acct_sle = STObject::new();
    acct_sle
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
        .unwrap();
    acct_sle.set_account(sf::ACCOUNT, acct).unwrap();
    acct_sle
        .set_amount(sf::BALANCE, STAmount::xrp(10_000_000).unwrap())
        .unwrap();
    acct_sle
        .set_u32(
            sf::FLAGS,
            LSF_DEFAULT_RIPPLE | LSF_ALLOW_TRUST_LINE_CLAWBACK | LSF_DISALLOW_INCOMING_CHECK,
        )
        .unwrap();
    acct_sle.set_u32(sf::SEQUENCE, 1).unwrap();
    acct_sle.set_u32(sf::OWNER_COUNT, 7).unwrap();
    state_map
        .put(
            *Keylet::account(&acct).key.as_bytes(),
            serialize(&acct_sle).unwrap(),
        )
        .unwrap();

    let mut sl_sle = STObject::new();
    sl_sle
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::SignerList.as_u16())
        .unwrap();
    sl_sle.set_u32(sf::SIGNER_QUORUM, 2).unwrap();
    sl_sle.set_u32(sf::SIGNER_LIST_ID, 0).unwrap();
    state_map
        .put(
            *Keylet::signers(&acct).key.as_bytes(),
            serialize(&sl_sle).unwrap(),
        )
        .unwrap();

    // Create 7 RippleState trustlines split across 2 owner-directory pages (4 + 3).
    let usd = Currency::from_iso("USD").unwrap();
    let mut page0_keys = Vec::new();
    let mut page1_keys = Vec::new();
    for i in 0u8..7 {
        let peer = AccountId([0x20 + i; 20]);
        let line_key = Hash256([0xA0 + i; 32]);
        let mut rs = STObject::new();
        rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs.set_amount(
            sf::LOW_LIMIT,
            STAmount::iou_from_u64(1000, 0, false, usd, acct).unwrap(),
        )
        .unwrap();
        rs.set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(usd, peer).unwrap())
            .unwrap();
        rs.set_amount(
            sf::BALANCE,
            STAmount::iou_from_u64(u64::from(i + 1), 0, false, usd, acct).unwrap(),
        )
        .unwrap();
        state_map
            .put(*line_key.as_bytes(), serialize(&rs).unwrap())
            .unwrap();
        if i < 4 {
            page0_keys.push(line_key);
        } else {
            page1_keys.push(line_key);
        }
    }

    let root_dir_key = Keylet::owner_dir(&acct).key;
    let page1_dir_key = Keylet::page(root_dir_key, 1).key;

    let mut dir0 = STObject::new();
    dir0.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        LedgerEntryType::DirectoryNode.as_u16(),
    )
    .unwrap();
    dir0.set_account(sf::OWNER, acct).unwrap();
    dir0.set_h256(sf::ROOT_INDEX, root_dir_key).unwrap();
    dir0.set_u64(sf::INDEX_NEXT, 1).unwrap();
    dir0.set_vector256(sf::INDEXES, page0_keys).unwrap();
    state_map
        .put(*root_dir_key.as_bytes(), serialize(&dir0).unwrap())
        .unwrap();

    let mut dir1 = STObject::new();
    dir1.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        LedgerEntryType::DirectoryNode.as_u16(),
    )
    .unwrap();
    dir1.set_account(sf::OWNER, acct).unwrap();
    dir1.set_h256(sf::ROOT_INDEX, root_dir_key).unwrap();
    dir1.set_u64(sf::INDEX_PREVIOUS, 0).unwrap();
    dir1.set_vector256(sf::INDEXES, page1_keys).unwrap();
    state_map
        .put(*page1_dir_key.as_bytes(), serialize(&dir1).unwrap())
        .unwrap();

    let snap = LedgerSnapshot {
        header: LedgerHeader {
            ledger_seq: 42,
            validated: true,
            ..LedgerHeader::default()
        },
        state_map,
        tx_map: SHAMap::new(SHAMapKind::TransactionWithMeta),
    };

    // 1. account_lines pagination (limit 3 across 7 lines -> 3 + 3 + 1)
    let mut collected_peers = Vec::new();
    let mut marker: Option<Value> = None;
    let mut pages = 0usize;
    loop {
        let mut req = json!({ "account": acct.to_base58(), "limit": 3 });
        if let Some(m) = marker.take() {
            req["marker"] = m;
        }
        let res = account_lines(&snap, &req).unwrap();
        assert_eq!(res["limit"], 3);
        let lines = res["lines"].as_array().unwrap();
        for l in lines {
            collected_peers.push(l["account"].as_str().unwrap().to_owned());
        }
        pages += 1;
        if let Some(m) = res.get("marker") {
            marker = Some(m.clone());
        } else {
            break;
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(collected_peers.len(), 7);
    assert_eq!(
        collected_peers.iter().collect::<HashSet<_>>().len(),
        7,
        "no duplicate lines across pages"
    );

    // 2. account_objects exact limit (limit 5 -> 5 + 2)
    let obj_p1 =
        account_objects(&snap, &json!({ "account": acct.to_base58(), "limit": 5 })).unwrap();
    assert_eq!(obj_p1["limit"], 5);
    assert_eq!(obj_p1["account_objects"].as_array().unwrap().len(), 5);
    let obj_marker = obj_p1["marker"].as_str().unwrap().to_owned();
    let obj_p2 = account_objects(
        &snap,
        &json!({ "account": acct.to_base58(), "limit": 5, "marker": obj_marker }),
    )
    .unwrap();
    assert_eq!(obj_p2["account_objects"].as_array().unwrap().len(), 2);
    assert!(obj_p2.get("marker").is_none());

    // Malformed marker is rejected
    assert!(account_lines(
        &snap,
        &json!({ "account": acct.to_base58(), "marker": "bad" })
    )
    .is_err());
    assert!(account_objects(
        &snap,
        &json!({ "account": acct.to_base58(), "marker": "bad" })
    )
    .is_err());

    // 3. account_info flags (all 15) + signer_lists in API v1 and v2
    let info_v1 = unwrap_no_miss(account_info_read(
        &snap,
        &json!({ "account": acct.to_base58(), "signer_lists": true }),
    ))
    .unwrap();
    assert_eq!(info_v1["account_flags"].as_object().unwrap().len(), 15);
    assert_eq!(info_v1["account_flags"]["defaultRipple"], true);
    assert_eq!(info_v1["account_flags"]["allowTrustLineClawback"], true);
    assert_eq!(info_v1["account_flags"]["disallowIncomingCheck"], true);
    assert_eq!(info_v1["account_flags"]["noFreeze"], false);
    assert_eq!(
        info_v1["account_data"]["signer_lists"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(info_v1.get("signer_lists").is_none());

    let info_v2 = unwrap_no_miss(account_info_read(
        &snap,
        &json!({ "account": acct.to_base58(), "signer_lists": true, "api_version": 2 }),
    ))
    .unwrap();
    assert_eq!(info_v2["signer_lists"].as_array().unwrap().len(), 1);
    assert!(info_v2["account_data"].get("signer_lists").is_none());
}

#[test]
fn fast_format_ripple_state_matches_full_codec() {
    let low = AccountId([0x11; 20]);
    let high = AccountId([0x22; 20]);
    let other = AccountId([0x33; 20]);
    let usd = Currency::from_iso("USD").unwrap();

    let mut rs = STObject::new();
    rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
        .unwrap();
    rs.set_u32(
        sf::FLAGS,
        0x0010_0000 | 0x0080_0000, // low no_ripple + high freeze
    )
    .unwrap();
    rs.set_u32(sf::LOW_QUALITY_IN, 100).unwrap();
    rs.set_u32(sf::LOW_QUALITY_OUT, 200).unwrap();
    rs.set_u32(sf::HIGH_QUALITY_IN, 300).unwrap();
    rs.set_u32(sf::HIGH_QUALITY_OUT, 400).unwrap();
    rs.set_amount(
        sf::LOW_LIMIT,
        STAmount::iou_from_u64(5000, 0, false, usd, low).unwrap(),
    )
    .unwrap();
    rs.set_amount(
        sf::HIGH_LIMIT,
        STAmount::iou_from_u64(2500, 0, false, usd, high).unwrap(),
    )
    .unwrap();
    let mut acct_one = [0u8; 20];
    acct_one[19] = 1;
    rs.set_amount(
        sf::BALANCE,
        STAmount::iou_from_u64(12345, -2, false, usd, AccountId(acct_one)).unwrap(),
    )
    .unwrap();

    let raw = serialize(&rs).unwrap();
    let decoded = deserialize(&raw).unwrap();

    let low_line = format_ripple_state(&decoded, low, None).unwrap();
    let high_line = format_ripple_state(&decoded, high, None).unwrap();
    assert_eq!(low_line["balance"], "123.45");
    assert_eq!(low_line["limit"], "5000");
    assert_eq!(low_line["limit_peer"], "2500");
    assert_eq!(high_line["balance"], "-123.45");
    assert_eq!(high_line["limit"], "2500");
    assert_eq!(high_line["limit_peer"], "5000");

    assert_eq!(
        fast_format_ripple_state(&raw, low, None),
        Some(Some(low_line))
    );
    assert_eq!(
        fast_format_ripple_state(&raw, high, None),
        Some(Some(high_line))
    );
    assert_eq!(
        fast_format_ripple_state(&raw, low, Some(high)),
        Some(format_ripple_state(&decoded, low, Some(high)))
    );
    assert_eq!(fast_format_ripple_state(&raw, low, Some(other)), Some(None));

    // Zero balance must format as "0" (never "-0" or "0/USD/...") from both perspectives.
    let mut rs_zero = rs.clone();
    rs_zero
        .set_amount(
            sf::BALANCE,
            STAmount::iou_from_u64(0, 0, false, usd, AccountId(acct_one)).unwrap(),
        )
        .unwrap();
    let raw_zero = serialize(&rs_zero).unwrap();
    let decoded_zero = deserialize(&raw_zero).unwrap();
    let zero_low = format_ripple_state(&decoded_zero, low, None).unwrap();
    let zero_high = format_ripple_state(&decoded_zero, high, None).unwrap();
    assert_eq!(zero_low["balance"], "0");
    assert_eq!(zero_high["balance"], "0");
    assert_eq!(
        fast_format_ripple_state(&raw_zero, low, None),
        Some(Some(zero_low))
    );
    assert_eq!(
        fast_format_ripple_state(&raw_zero, high, None),
        Some(Some(zero_high))
    );

    // Negative stored balance flips sign cleanly for the high account.
    let mut rs_neg = rs.clone();
    rs_neg
        .set_amount(
            sf::BALANCE,
            STAmount::iou_from_u64(12345, -2, true, usd, AccountId(acct_one)).unwrap(),
        )
        .unwrap();
    let raw_neg = serialize(&rs_neg).unwrap();
    let decoded_neg = deserialize(&raw_neg).unwrap();
    let neg_low = format_ripple_state(&decoded_neg, low, None).unwrap();
    let neg_high = format_ripple_state(&decoded_neg, high, None).unwrap();
    assert_eq!(neg_low["balance"], "-123.45");
    assert_eq!(neg_high["balance"], "123.45");
    assert_eq!(
        fast_format_ripple_state(&raw_neg, low, None),
        Some(Some(neg_low))
    );
    assert_eq!(
        fast_format_ripple_state(&raw_neg, high, None),
        Some(Some(neg_high))
    );

    // Extreme scientific-notation exponents and zero limits must format numerically.
    let mut rs_sci = rs.clone();
    rs_sci
        .set_amount(
            sf::LOW_LIMIT,
            STAmount::iou_from_u64(0, 0, false, usd, low).unwrap(),
        )
        .unwrap();
    rs_sci
        .set_amount(
            sf::BALANCE,
            STAmount::iou_from_u64(1_000_000_000_000_000, -96, false, usd, AccountId(acct_one))
                .unwrap(),
        )
        .unwrap();
    let raw_sci = serialize(&rs_sci).unwrap();
    let decoded_sci = deserialize(&raw_sci).unwrap();
    let sci_low = format_ripple_state(&decoded_sci, low, None).unwrap();
    let sci_high = format_ripple_state(&decoded_sci, high, None).unwrap();
    assert_eq!(sci_low["limit"], "0");
    assert_eq!(sci_low["balance"], "1000000000000000e-96");
    assert_eq!(sci_high["balance"], "-1000000000000000e-96");
    assert_eq!(
        fast_format_ripple_state(&raw_sci, low, None),
        Some(Some(sci_low))
    );
    assert_eq!(
        fast_format_ripple_state(&raw_sci, high, None),
        Some(Some(sci_high))
    );

    // Non-RippleState entry must return Some(None) without fallback.
    let mut acct_root = STObject::new();
    acct_root
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
        .unwrap();
    let raw_acct = serialize(&acct_root).unwrap();
    assert_eq!(fast_format_ripple_state(&raw_acct, low, None), Some(None));

    // Malformed / truncated / trailing garbage must return None (triggering full codec).
    let mut truncated = raw.clone();
    truncated.pop();
    assert_eq!(fast_format_ripple_state(&truncated, low, None), None);

    let mut trailing = raw.clone();
    trailing.extend_from_slice(&[0x71, 0x05, 0xAA]); // truncated VL field
    assert_eq!(fast_format_ripple_state(&trailing, low, None), None);

    // Duplicate / out-of-order field must return None (triggering full codec rejection).
    let mut dup = raw.clone();
    dup.extend_from_slice(&[0x22, 0x00, 0x00, 0x00, 0x00]); // duplicate FLAGS (type 2, field 2)
    assert_eq!(fast_format_ripple_state(&dup, low, None), None);
}

#[test]
fn rippled_parity_fixes_transaction_entry_ledger_tx_account_tx_and_account_info_queue() {
    // 1. close_time_human formatting
    assert_eq!(
        ripple_epoch_to_human(0),
        "2000-Jan-01 00:00:00.000000000 UTC"
    );
    assert_eq!(
        ripple_epoch_to_human(851_147_890),
        "2026-Dec-21 05:58:10.000000000 UTC"
    );

    // 2. Build a validated ledger with one Payment tx
    let src = AccountId([0x11; 20]);
    let dst = AccountId([0x22; 20]);
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
        .unwrap();
    tx.set_account(sf::ACCOUNT, src).unwrap();
    tx.set_account(sf::DESTINATION, dst).unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(500_000).unwrap())
        .unwrap();
    tx.set_u32(sf::SEQUENCE, 1).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();

    let mut meta = STObject::new();
    meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
    meta.set_u32(sf::TRANSACTION_INDEX, 3).unwrap();
    meta.set_array(sf::AFFECTED_NODES, STArray::new()).unwrap();

    let mut payload = Vec::new();
    write_vl(&serialize(&tx).unwrap(), &mut payload).unwrap();
    write_vl(&serialize(&meta).unwrap(), &mut payload).unwrap();

    let tx_hash = Hash256([0x55; 32]);
    let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    tx_map.put(*tx_hash.as_bytes(), payload.clone()).unwrap();

    let header = LedgerHeader {
        ledger_seq: 120,
        close_time: 851_147_890,
        hash: [0xAB; 32],
        accepted: true,
        validated: true,
        ..LedgerHeader::default()
    };
    let ledger_hash = Hash256(header.hash);

    // 3. ledger header includes close_time_human
    let tip_hdr = try_ledger_header_from_tip(&header, true, &json!({}))
        .unwrap()
        .unwrap();
    assert_eq!(
        tip_hdr["ledger"]["close_time_human"],
        "2026-Dec-21 05:58:10.000000000 UTC"
    );

    // 4. ledger(transactions: true, expand: true, binary: true) includes ctid
    let expected_ctid = format_ctid(120, 3, 0).unwrap();
    let lgr_bin_v1 = format_ledger_tx_entry_versioned(
        tx_hash.as_bytes(),
        &payload,
        SHAMapKind::TransactionWithMeta,
        120,
        851_147_890,
        true,
        true,
        true,
        1,
        0,
    )
    .unwrap();
    assert_eq!(lgr_bin_v1["ctid"], expected_ctid);
    assert!(lgr_bin_v1.get("tx_blob").is_some());
    assert!(lgr_bin_v1.get("meta").is_some());

    let lgr_bin_v2 = format_ledger_tx_entry_versioned(
        tx_hash.as_bytes(),
        &payload,
        SHAMapKind::TransactionWithMeta,
        120,
        851_147_890,
        true,
        true,
        true,
        2,
        0,
    )
    .unwrap();
    assert_eq!(lgr_bin_v2["ctid"], expected_ctid);
    assert!(lgr_bin_v2.get("meta_blob").is_some());

    // 5. tx v1 binary: true includes inLedger alongside ledger_index
    let tx_v1_bin = format_tx_entry(&header, &tx_hash, &payload, true).unwrap();
    assert_eq!(tx_v1_bin["inLedger"], 120);
    assert_eq!(tx_v1_bin["ledger_index"], 120);

    // 6. transaction_entry_from_store + parse_transaction_entry_tx_hash
    assert_eq!(
        parse_transaction_entry_tx_hash(&json!({ "tx_hash": tx_hash.to_string() })).unwrap(),
        tx_hash
    );
    assert_eq!(
        parse_transaction_entry_tx_hash(&json!({ "tx_hash": "short" }))
            .unwrap_err()
            .error,
        "invalidParams"
    );
    assert_eq!(
        parse_transaction_entry_tx_hash(&json!({}))
            .unwrap_err()
            .error,
        "invalidParams"
    );

    let store = xrpl_nodestore::MemoryNodeStore::default();
    let cache = RecentTxCache::default();
    cache.insert(ledger_hash, header.clone(), tx_map);

    let te = transaction_entry_from_store(&store, &cache, ledger_hash, tx_hash, true, &json!({}))
        .unwrap();
    assert_eq!(te["status"], "success");
    assert_eq!(te["ledger_index"], 120);
    assert_eq!(te["ledger_hash"], hex::encode_upper(header.hash));
    assert_eq!(te["validated"], true);
    assert_eq!(te["tx_json"]["TransactionType"], "Payment");
    assert_eq!(te["tx_json"]["hash"], tx_hash.to_string());
    assert!(te["tx_json"].get("delivered_amount").is_none());
    assert_eq!(te["metadata"]["delivered_amount"], "500000");

    // API v2 transaction_entry emits meta, hash, close_time_iso, and DeliverMax
    let te_v2 = transaction_entry_from_store(
        &store,
        &cache,
        ledger_hash,
        tx_hash,
        true,
        &json!({ "api_version": 2 }),
    )
    .unwrap();
    assert_eq!(te_v2["status"], "success");
    assert_eq!(te_v2["hash"], tx_hash.to_string());
    assert_eq!(te_v2["close_time_iso"], "2026-12-21T05:58:10Z");
    assert_eq!(te_v2["tx_json"]["DeliverMax"], "500000");
    assert!(te_v2["tx_json"].get("Amount").is_none());
    assert_eq!(te_v2["meta"]["delivered_amount"], "500000");
    assert!(te_v2.get("metadata").is_none());

    let missing_tx = transaction_entry_from_store(
        &store,
        &cache,
        ledger_hash,
        Hash256([0x99; 32]),
        true,
        &json!({}),
    )
    .unwrap_err();
    assert_eq!(missing_tx.error, "transactionNotFound");
    assert_eq!(missing_tx.code, None);

    let missing_lgr = transaction_entry_from_store(
        &store,
        &cache,
        Hash256([0xEE; 32]),
        tx_hash,
        true,
        &json!({}),
    )
    .unwrap_err();
    assert_eq!(missing_lgr.error, "lgrNotFound");

    // 7. account_tx with ledger_index_min > ledger_index_max returns lgrIdxsInvalid (57) in v1
    //    and invalidLgrRange (79) in v2.
    let bad_range_v1 = account_tx_from_store(
        0,
        &store,
        &cache,
        &[(120, ledger_hash)],
        &json!({
            "account": src.to_base58(),
            "ledger_index_min": 200,
            "ledger_index_max": 100
        }),
    )
    .unwrap_err();
    assert_eq!(bad_range_v1.error, "lgrIdxsInvalid");
    assert_eq!(bad_range_v1.code, Some(57));

    let bad_range_v2 = account_tx_from_store(
        0,
        &store,
        &cache,
        &[(120, ledger_hash)],
        &json!({
            "account": src.to_base58(),
            "ledger_index_min": 200,
            "ledger_index_max": 100,
            "api_version": 2
        }),
    )
    .unwrap_err();
    assert_eq!(bad_range_v2.error, "invalidLgrRange");
    assert_eq!(bad_range_v2.code, Some(79));

    // 8. account_info with queue: true rejects explicit non-current ledger, allows omitted ledger
    let mut state_map = SHAMap::new(SHAMapKind::State);
    let mut acct_sle = STObject::new();
    acct_sle
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
        .unwrap();
    acct_sle.set_account(sf::ACCOUNT, src).unwrap();
    acct_sle
        .set_amount(sf::BALANCE, STAmount::xrp(10_000_000).unwrap())
        .unwrap();
    acct_sle.set_u32(sf::SEQUENCE, 1).unwrap();
    state_map
        .put(
            *Keylet::account(&src).key.as_bytes(),
            serialize(&acct_sle).unwrap(),
        )
        .unwrap();
    let snap = xrpl_nodestore::LedgerSnapshot {
        header,
        state_map,
        tx_map: SHAMap::new(SHAMapKind::TransactionWithMeta),
    };
    let q_err = unwrap_no_miss(account_info_read(
        &snap,
        &json!({ "account": src.to_base58(), "queue": true, "ledger_index": "validated" }),
    ))
    .unwrap_err();
    assert_eq!(q_err.error, "invalidParams");

    let q_ok = unwrap_no_miss(account_info_read(
        &snap,
        &json!({ "account": src.to_base58(), "queue": true }),
    ))
    .unwrap();
    assert_eq!(q_ok["queue_data"]["txn_count"], 0);
}

#[test]
fn transaction_entry_unvalidated_does_not_poison_recent_tx_cache() {
    let store = MemoryNodeStore::new();
    let cache = RecentTxCache::default();
    let acct = AccountId([0x44; 20]);
    let (tx_key, payload) = make_tx_with_meta(acct, 0, 1);
    let tx_hash = Hash256(tx_key);

    // Persist an unvalidated/forked closed ledger containing tx_hash.
    let mut unval_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    unval_map.put(tx_key, payload.clone()).unwrap();
    let mut unval_header = LedgerHeader {
        ledger_seq: 201,
        tx_hash: unval_map.root_hash(),
        validated: false,
        ..Default::default()
    };
    unval_header.hash = compute_ledger_header_hash(&unval_header);
    let unval_hash = Hash256(unval_header.hash);
    save_ledger_header_and_tx_map(&store, &unval_header, &unval_map).unwrap();

    // Querying transaction_entry with validated = false (even with a dummy tx_hash)
    // must NOT insert the unvalidated ledger into RecentTxCache.
    let dummy_tx = Hash256([0xAA; 32]);
    let err = transaction_entry_from_store(&store, &cache, unval_hash, dummy_tx, false, &json!({}))
        .unwrap_err();
    assert_eq!(err.error, "transactionNotFound");
    assert!(
        try_tx_lookup_cached(0, &cache, &json!({ "transaction": tx_hash.to_string() })).is_none(),
        "unvalidated transaction_entry miss must not populate RecentTxCache tx_index"
    );

    // Querying the actual tx with validated = false succeeds with validated: false
    // and still must NOT populate RecentTxCache.
    let ok = transaction_entry_from_store(&store, &cache, unval_hash, tx_hash, false, &json!({}))
        .unwrap();
    assert_eq!(ok["validated"], false);
    assert_eq!(ok["ledger_index"], 201);
    assert!(
        try_tx_lookup_cached(0, &cache, &json!({ "transaction": tx_hash.to_string() })).is_none(),
        "unvalidated transaction_entry hit must not populate RecentTxCache tx_index"
    );

    // Same for ledger_with_txs_from_store with validated = false.
    let lgr = ledger_with_txs_from_store(
        &store,
        unval_hash,
        &cache,
        false,
        0,
        &json!({ "transactions": true }),
    )
    .unwrap()
    .expect("unvalidated ledger present");
    assert_eq!(lgr["validated"], false);
    assert!(
        try_tx_lookup_cached(0, &cache, &json!({ "transaction": tx_hash.to_string() })).is_none(),
        "unvalidated ledger_with_txs_from_store must not populate RecentTxCache tx_index"
    );

    // Now cache the canonical validated ledger containing tx_hash at ledger_seq 200,
    // then query the unvalidated forked ledger at 201 and ensure the validated entry is preserved.
    let mut val_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    val_map.put(tx_key, payload).unwrap();
    let mut val_header = LedgerHeader {
        ledger_seq: 200,
        tx_hash: val_map.root_hash(),
        validated: true,
        ..Default::default()
    };
    val_header.hash = compute_ledger_header_hash(&val_header);
    let val_hash = Hash256(val_header.hash);
    cache.insert(val_hash, val_header, val_map);

    let _ = transaction_entry_from_store(&store, &cache, unval_hash, tx_hash, false, &json!({}))
        .unwrap();
    let cached_tx = try_tx_lookup_cached(0, &cache, &json!({ "transaction": tx_hash.to_string() }))
        .expect("validated tx remains cached")
        .unwrap();
    assert_eq!(cached_tx["validated"], true);
    assert_eq!(cached_tx["ledger_index"], 200);
}

#[test]
fn account_tx_non_matching_marker_respects_limit_and_resumes_cleanly() {
    let store = MemoryNodeStore::new();
    let cache = RecentTxCache::default();
    let acct = AccountId([0x55; 20]);

    // Persist ledgers 10..=12, each with a matching tx for `acct` (ledger 12 has two txs at index 2 and 5).
    let mut recent = Vec::new();
    for (seq, indices) in [(10u32, vec![1u32]), (11, vec![3]), (12, vec![2, 5])] {
        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        for (i, tx_idx) in indices.into_iter().enumerate() {
            let (k, payload) = make_tx_with_meta(acct, tx_idx, seq * 10 + i as u32);
            tx_map.put(k, payload).unwrap();
        }
        let mut header = LedgerHeader {
            ledger_seq: seq,
            tx_hash: tx_map.root_hash(),
            validated: true,
            ..Default::default()
        };
        header.hash = compute_ledger_header_hash(&header);
        save_ledger_header_and_tx_map(&store, &header, &tx_map).unwrap();
        recent.push((seq, Hash256(header.hash)));
    }

    // 1. Reverse scan (forward: false, limit: 1) with non-matching high marker seq=999999 in ledger 12:
    //    must immediately return ledger 12's highest-index tx (index 5) and set marker (12, 2),
    //    never truncating to empty or scanning past limit.
    let rev_high = account_tx_from_store(
        0,
        &store,
        &cache,
        &recent,
        &json!({
            "account": acct.to_base58(),
            "ledger_index_min": 10,
            "ledger_index_max": 12,
            "forward": false,
            "limit": 1,
            "marker": { "ledger": 12, "seq": 999999 }
        }),
    )
    .unwrap();
    let txs = rev_high["transactions"].as_array().unwrap();
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0]["tx"]["inLedger"], 12);
    assert_eq!(txs[0]["meta"]["TransactionIndex"], 5);
    assert_eq!(rev_high["marker"], json!({ "ledger": 12, "seq": 2 }));

    // 2. Reverse scan with marker seq=0 in ledger 12 (all txs in ledger 12 have index > 0):
    //    must skip ledger 12's txs and resume cleanly at ledger 11 (index 3), respecting limit: 1.
    let rev_low = account_tx_from_store(
        0,
        &store,
        &cache,
        &recent,
        &json!({
            "account": acct.to_base58(),
            "ledger_index_min": 10,
            "ledger_index_max": 12,
            "forward": false,
            "limit": 1,
            "marker": { "ledger": 12, "seq": 0 }
        }),
    )
    .unwrap();
    let txs = rev_low["transactions"].as_array().unwrap();
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0]["tx"]["inLedger"], 11);
    assert_eq!(txs[0]["meta"]["TransactionIndex"], 3);
    assert_eq!(rev_low["marker"], json!({ "ledger": 10, "seq": 1 }));

    // 3. Forward scan (forward: true, limit: 1) with marker seq=999999 in ledger 10:
    //    must skip ledger 10's tx (index 1 < 999999) and resume cleanly at ledger 11 (index 3).
    let fwd_high = account_tx_from_store(
        0,
        &store,
        &cache,
        &recent,
        &json!({
            "account": acct.to_base58(),
            "ledger_index_min": 10,
            "ledger_index_max": 12,
            "forward": true,
            "limit": 1,
            "marker": { "ledger": 10, "seq": 999999 }
        }),
    )
    .unwrap();
    let txs = fwd_high["transactions"].as_array().unwrap();
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0]["tx"]["inLedger"], 11);
    assert_eq!(txs[0]["meta"]["TransactionIndex"], 3);
    assert_eq!(fwd_high["marker"], json!({ "ledger": 12, "seq": 2 }));
}

#[test]
fn tx_and_nft_history_cache_1024_ledger_indexes_without_repeated_disk_scans() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xrpl_nodestore::{NodeObject, NodeStoreError};

    struct CountingStore {
        inner: MemoryNodeStore,
        fetches: AtomicUsize,
    }

    impl NodeStore for CountingStore {
        fn store(&self, object: NodeObject) -> Result<(), NodeStoreError> {
            self.inner.store(object)
        }

        fn store_batch(&self, objects: &[NodeObject]) -> Result<(), NodeStoreError> {
            self.inner.store_batch(objects)
        }

        fn fetch(&self, hash: &[u8; 32]) -> Result<Option<NodeObject>, NodeStoreError> {
            self.fetches.fetch_add(1, Ordering::Relaxed);
            self.inner.fetch(hash)
        }
    }

    let store = CountingStore {
        inner: MemoryNodeStore::new(),
        fetches: AtomicUsize::new(0),
    };
    let cache = RecentTxCache::default();
    let acct = AccountId([0x77; 20]);
    let real_nft_id = Hash256([0x33; 32]);
    let mut recent = Vec::new();
    let mut oldest_tx_hash = Hash256::ZERO;

    // Populate 160 validated ledgers (exceeding RECENT_TX_CACHE_CAP = 128).
    for seq in 1..=160u32 {
        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        if seq == 5 {
            // Insert an NFTokenBurn referencing real_nft_id in ledger 5 (outside 128-ledger SHAMap cache).
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::NFTokenBurn as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, acct).unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
            tx.set_h256(sf::NFTOKEN_ID, real_nft_id).unwrap();
            let tx_id = xrpl_codec::transaction_id(&tx).unwrap();
            let mut meta = STObject::new();
            meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
            meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
            let mut payload = Vec::new();
            write_vl(&serialize(&tx).unwrap(), &mut payload).unwrap();
            write_vl(&serialize(&meta).unwrap(), &mut payload).unwrap();
            tx_map.put(tx_id.0, payload).unwrap();
        } else {
            let (tx_key, payload) = make_tx_with_meta(acct, 0, seq);
            if seq == 1 {
                oldest_tx_hash = Hash256(tx_key);
            }
            tx_map.put(tx_key, payload).unwrap();
        }
        let mut header = LedgerHeader {
            ledger_seq: seq,
            tx_hash: tx_map.root_hash(),
            validated: true,
            ..Default::default()
        };
        header.hash = compute_ledger_header_hash(&header);
        save_ledger_header_and_tx_map(&store, &header, &tx_map).unwrap();
        recent.push((seq, Hash256(header.hash)));
    }

    // Cold `tx` miss populates the 1,024-ledger tx index across all 160 ledgers.
    let miss_tx = Hash256([0xEE; 32]).to_string();
    let err = tx_lookup_from_store(
        0,
        &store,
        &recent,
        &cache,
        &json!({ "transaction": miss_tx }),
    )
    .unwrap_err();
    assert_eq!(err.error, "txnNotFound");
    assert!(store.fetches.load(Ordering::Relaxed) > 0);

    // Subsequent `tx` misses (both full-window and min_ledger..=max_ledger) must do ZERO disk fetches.
    store.fetches.store(0, Ordering::Relaxed);
    let miss_tx2 = Hash256([0xEF; 32]).to_string();
    let err2 = tx_lookup_from_store(
        0,
        &store,
        &recent,
        &cache,
        &json!({ "transaction": miss_tx2 }),
    )
    .unwrap_err();
    assert_eq!(err2.error, "txnNotFound");
    assert_eq!(
        store.fetches.load(Ordering::Relaxed),
        0,
        "indexed tx miss must perform 0 disk fetches"
    );

    let ranged_miss = tx_lookup_from_store(
        0,
        &store,
        &recent,
        &cache,
        &json!({ "transaction": miss_tx2, "min_ledger": 1, "max_ledger": 160 }),
    )
    .unwrap();
    assert_eq!(ranged_miss["error"], "txnNotFound");
    assert_eq!(ranged_miss["searched_all"], true);
    assert_eq!(
        store.fetches.load(Ordering::Relaxed),
        0,
        "indexed ranged tx miss must perform 0 disk fetches"
    );

    // Hit in ledger 1 (evicted from 128-ledger SHAMap cache, present in 1,024-ledger tx_index)
    // must load only that single ledger (a few nodes, not 160 ledgers).
    let found = tx_lookup_from_store(
        0,
        &store,
        &recent,
        &cache,
        &json!({ "transaction": oldest_tx_hash.to_string() }),
    )
    .unwrap();
    assert_eq!(found["ledger_index"], 1);
    assert!(
        store.fetches.load(Ordering::Relaxed) <= 10,
        "indexed tx hit in oldest ledger must load only 1 ledger, got {} fetches",
        store.fetches.load(Ordering::Relaxed)
    );

    // Cold `nft_history` miss populates the 1,024-ledger NFT inverted index.
    let miss_nft = Hash256([0xDD; 32]).to_string();
    let zero_nft = Hash256::ZERO.to_string();
    let r1 =
        nft_history_from_store(&store, &cache, &recent, &json!({ "nft_id": miss_nft })).unwrap();
    assert_eq!(r1["transactions"].as_array().unwrap().len(), 0);

    // Subsequent `nft_history` misses (including all-zero nft_id) must do ZERO disk fetches.
    store.fetches.store(0, Ordering::Relaxed);
    let r2 =
        nft_history_from_store(&store, &cache, &recent, &json!({ "nft_id": miss_nft })).unwrap();
    assert_eq!(r2["transactions"].as_array().unwrap().len(), 0);
    let r_zero =
        nft_history_from_store(&store, &cache, &recent, &json!({ "nft_id": zero_nft })).unwrap();
    assert_eq!(r_zero["transactions"].as_array().unwrap().len(), 0);
    assert_eq!(
        store.fetches.load(Ordering::Relaxed),
        0,
        "indexed nft_history misses (including all-zero nft_id) must perform 0 disk fetches"
    );

    // Real NFT in ledger 5 must be found with only 1 ledger load.
    let r_hit = nft_history_from_store(
        &store,
        &cache,
        &recent,
        &json!({ "nft_id": real_nft_id.to_string() }),
    )
    .unwrap();
    let nft_txs = r_hit["transactions"].as_array().unwrap();
    assert_eq!(nft_txs.len(), 1);
    assert_eq!(nft_txs[0]["tx"]["ledger_index"], 5);
    assert!(
        store.fetches.load(Ordering::Relaxed) <= 10,
        "indexed nft_history hit must load only matching ledger"
    );
}

#[test]
fn tx_lookup_from_store_unranged_handles_concurrent_tx_index_population() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use xrpl_nodestore::{
        save_ledger_header_and_tx_map, MemoryNodeStore, NodeStore, NodeStoreError,
    };
    use xrpl_shamap::{compute_ledger_header_hash, LedgerHeader, SHAMap, SHAMapKind};

    let inner = MemoryNodeStore::new();
    let cache = Arc::new(RecentTxCache::default());

    // Ledger 1 contains target transaction T.
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, 0).unwrap();
    tx.set_account(sf::ACCOUNT, AccountId::from_bytes([0x21; 20]))
        .unwrap();
    tx.set_account(sf::DESTINATION, AccountId::from_bytes([0x22; 20]))
        .unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(1000).unwrap())
        .unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
    tx.set_u32(sf::SEQUENCE, 1).unwrap();
    let mut meta = STObject::new();
    meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
    meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
    let tx_raw = serialize(&tx).unwrap();
    let meta_raw = serialize(&meta).unwrap();
    let mut leaf = Vec::new();
    write_vl(&tx_raw, &mut leaf).unwrap();
    write_vl(&meta_raw, &mut leaf).unwrap();
    let tx_hash = Hash256([0x44; 32]);

    let mut tx_map1 = SHAMap::new(SHAMapKind::TransactionWithMeta);
    tx_map1.insert(tx_hash.0, leaf).unwrap();
    tx_map1.set_immutable();
    let mut h1 = LedgerHeader {
        ledger_seq: 1,
        tx_hash: tx_map1.root_hash(),
        close_time: 100,
        accepted: true,
        validated: true,
        ..Default::default()
    };
    h1.hash = compute_ledger_header_hash(&h1);
    let l1_hash = Hash256(h1.hash);
    save_ledger_header_and_tx_map(&inner, &h1, &tx_map1).unwrap();

    // Ledger 2 is newer and empty.
    let mut tx_map2 = SHAMap::new(SHAMapKind::TransactionWithMeta);
    tx_map2.set_immutable();
    let mut h2 = LedgerHeader {
        ledger_seq: 2,
        parent_hash: h1.hash,
        tx_hash: tx_map2.root_hash(),
        close_time: 104,
        accepted: true,
        validated: true,
        ..Default::default()
    };
    h2.hash = compute_ledger_header_hash(&h2);
    let l2_hash = Hash256(h2.hash);
    save_ledger_header_and_tx_map(&inner, &h2, &tx_map2).unwrap();

    // Wrapper store that simulates a concurrent worker indexing L1 right when L2 is read,
    // AFTER tx_lookup_from_store's pre-loop `get_ledger_hash_for_tx` check returned None.
    struct RaceStore {
        inner: MemoryNodeStore,
        cache: Arc<RecentTxCache>,
        l1_hash: Hash256,
        tx_hash: Hash256,
        injected: AtomicBool,
    }
    impl NodeStore for RaceStore {
        fn store(&self, obj: xrpl_nodestore::NodeObject) -> Result<(), NodeStoreError> {
            self.inner.store(obj)
        }
        fn fetch(
            &self,
            hash: &[u8; 32],
        ) -> Result<Option<xrpl_nodestore::NodeObject>, NodeStoreError> {
            if !self.injected.swap(true, Ordering::AcqRel) {
                self.cache
                    .insert_tx_index(self.l1_hash, vec![self.tx_hash.0]);
            }
            self.inner.fetch(hash)
        }
        fn store_batch(&self, objs: &[xrpl_nodestore::NodeObject]) -> Result<(), NodeStoreError> {
            self.inner.store_batch(objs)
        }
    }

    let store = RaceStore {
        inner,
        cache: Arc::clone(&cache),
        l1_hash,
        tx_hash,
        injected: AtomicBool::new(false),
    };
    let recent = vec![(1, l1_hash), (2, l2_hash)];
    let res = tx_lookup_from_store(
        0,
        &store,
        &recent,
        &cache,
        &json!({ "transaction": tx_hash.to_string() }),
    )
    .expect("concurrently indexed ledger must not be skipped with txnNotFound");
    assert_eq!(res["status"], "success");
    assert_eq!(res["ledger_index"], 1);
    assert_eq!(res["hash"], tx_hash.to_string());
}

#[test]
fn tx_lookup_from_store_ctid_rejects_wrong_network() {
    use xrpl_nodestore::{save_ledger_header_and_tx_map, MemoryNodeStore};
    use xrpl_shamap::{compute_ledger_header_hash, LedgerHeader, SHAMap, SHAMapKind};

    let store = MemoryNodeStore::new();
    let cache = RecentTxCache::default();

    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, 0).unwrap();
    tx.set_account(sf::ACCOUNT, AccountId::from_bytes([0x31; 20]))
        .unwrap();
    tx.set_account(sf::DESTINATION, AccountId::from_bytes([0x32; 20]))
        .unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(500).unwrap())
        .unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
    tx.set_u32(sf::SEQUENCE, 1).unwrap();
    let mut meta = STObject::new();
    meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
    meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
    let tx_raw = serialize(&tx).unwrap();
    let meta_raw = serialize(&meta).unwrap();
    let mut leaf = Vec::new();
    write_vl(&tx_raw, &mut leaf).unwrap();
    write_vl(&meta_raw, &mut leaf).unwrap();

    let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    tx_map.insert([0x55; 32], leaf).unwrap();
    tx_map.set_immutable();
    let mut header = LedgerHeader {
        ledger_seq: 10,
        tx_hash: tx_map.root_hash(),
        close_time: 100,
        accepted: true,
        validated: true,
        ..Default::default()
    };
    header.hash = compute_ledger_header_hash(&header);
    let lgr_hash = Hash256(header.hash);
    save_ledger_header_and_tx_map(&store, &header, &tx_map).unwrap();

    let recent = vec![(10, lgr_hash)];
    // CTID format: 0xC << 60 | ledger_seq << 32 | tx_index << 16 | network_id
    let wrong_ctid = format!("{:016X}", (0xCu64 << 60) | (10u64 << 32) | 1u64);
    let err = tx_lookup_from_store(0, &store, &recent, &cache, &json!({ "ctid": wrong_ctid }))
        .expect_err("foreign network_id CTID must fail with wrongNetwork");
    assert_eq!(err.error, "wrongNetwork");
    assert_eq!(err.code, Some(4));

    let right_ctid = format!("{:016X}", (0xCu64 << 60) | (10u64 << 32));
    let ok = tx_lookup_from_store(0, &store, &recent, &cache, &json!({ "ctid": right_ctid }))
        .expect("matching network_id CTID must succeed");
    assert_eq!(ok["status"], "success");
    assert_eq!(ok["ledger_index"], 10);
    assert_eq!(ok["ctid"], right_ctid);
}

#[test]
fn account_tx_from_store_enforces_tx_store_scan_gate() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xrpl_nodestore::{
        save_ledger_header_and_tx_map, MemoryNodeStore, NodeStore, NodeStoreError,
    };
    use xrpl_shamap::{compute_ledger_header_hash, LedgerHeader, SHAMap, SHAMapKind};

    struct CountingStore {
        inner: MemoryNodeStore,
        fetches: AtomicUsize,
    }
    impl NodeStore for CountingStore {
        fn store(&self, obj: xrpl_nodestore::NodeObject) -> Result<(), NodeStoreError> {
            self.inner.store(obj)
        }
        fn fetch(
            &self,
            hash: &[u8; 32],
        ) -> Result<Option<xrpl_nodestore::NodeObject>, NodeStoreError> {
            self.fetches.fetch_add(1, Ordering::Relaxed);
            self.inner.fetch(hash)
        }
        fn store_batch(&self, objs: &[xrpl_nodestore::NodeObject]) -> Result<(), NodeStoreError> {
            self.inner.store_batch(objs)
        }
    }

    let store = CountingStore {
        inner: MemoryNodeStore::new(),
        fetches: AtomicUsize::new(0),
    };
    let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    tx_map.set_immutable();
    let mut header = LedgerHeader {
        ledger_seq: 10,
        tx_hash: tx_map.root_hash(),
        close_time: 100,
        accepted: true,
        validated: true,
        ..Default::default()
    };
    header.hash = compute_ledger_header_hash(&header);
    let lgr_hash = Hash256(header.hash);
    save_ledger_header_and_tx_map(&store, &header, &tx_map).unwrap();

    let account = AccountId::from_bytes([0x61; 20]).to_base58();
    let params = json!({
        "account": account,
        "ledger_index_min": 10,
        "ledger_index_max": 10
    });
    let recent = vec![(10, lgr_hash)];

    // Saturate an isolated local TxStoreScanGate (does not touch the process-global gate).
    let gate = super::tx::TxStoreScanGate::new();
    let mut permits = Vec::new();
    for _ in 0..super::tx::MAX_CONCURRENT_UNINDEXED_TX_SCANS {
        permits.push(
            gate.try_acquire(super::tx::MAX_CONCURRENT_UNINDEXED_TX_SCANS)
                .unwrap(),
        );
    }

    // Uncached/unindexed account_tx must fail fast with tooBusy and 0 disk reads.
    let cold_cache = RecentTxCache::default();
    let err = super::tx::account_tx_from_store_with_bounds_and_gate(
        0,
        &store,
        &cold_cache,
        (10, 10),
        &recent,
        &params,
        &gate,
    )
    .expect_err("saturated TxStoreScanGate must reject unindexed account_tx");
    assert_eq!(err.error, "tooBusy");
    assert_eq!(store.fetches.load(Ordering::Relaxed), 0);

    // Indexed/cached account_tx must still succeed while permits are exhausted.
    let warm_cache = RecentTxCache::default();
    warm_cache.insert_account_index(lgr_hash, vec![]);
    let ok = super::tx::account_tx_from_store_with_bounds_and_gate(
        0,
        &store,
        &warm_cache,
        (10, 10),
        &recent,
        &params,
        &gate,
    )
    .expect("indexed account_tx must bypass TxStoreScanGate");
    assert_eq!(ok["status"], "success");

    // Releasing permits allows the unindexed scan to proceed.
    drop(permits);
    let ok_after = super::tx::account_tx_from_store_with_bounds_and_gate(
        0,
        &store,
        &cold_cache,
        (10, 10),
        &recent,
        &params,
        &gate,
    )
    .expect("unindexed account_tx must succeed once permits are free");
    assert_eq!(ok_after["status"], "success");
}

#[test]
fn book_changes_ledger_and_transaction_entry_respect_scan_gate_and_do_not_thrash_cache() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xrpl_nodestore::{
        save_ledger_header_and_tx_map, MemoryNodeStore, NodeObject, NodeStore, NodeStoreError,
    };
    use xrpl_shamap::{compute_ledger_header_hash, LedgerHeader, SHAMap, SHAMapKind};

    struct CountingStore {
        inner: MemoryNodeStore,
        fetches: AtomicUsize,
    }
    impl NodeStore for CountingStore {
        fn store(&self, obj: NodeObject) -> Result<(), NodeStoreError> {
            self.inner.store(obj)
        }
        fn fetch(&self, hash: &[u8; 32]) -> Result<Option<NodeObject>, NodeStoreError> {
            self.fetches.fetch_add(1, Ordering::Relaxed);
            self.inner.fetch(hash)
        }
        fn store_batch(&self, objs: &[NodeObject]) -> Result<(), NodeStoreError> {
            self.inner.store_batch(objs)
        }
    }

    let store = CountingStore {
        inner: MemoryNodeStore::new(),
        fetches: AtomicUsize::new(0),
    };
    let make_ledger = |seq: u32| -> (Hash256, LedgerHeader, SHAMap, Hash256) {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, 0).unwrap();
        tx.set_account(sf::ACCOUNT, AccountId::from_bytes([0x51; 20]))
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        let tx_bytes = serialize(&tx).unwrap();
        let tx_hash = xrpl_codec::transaction_id(&tx).unwrap();
        let mut meta = STObject::new();
        meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
        let meta_bytes = serialize(&meta).unwrap();
        let mut payload = Vec::new();
        write_vl(&tx_bytes, &mut payload).unwrap();
        write_vl(&meta_bytes, &mut payload).unwrap();
        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        tx_map.put(tx_hash.0, payload).unwrap();
        let mut hdr = LedgerHeader {
            ledger_seq: seq,
            tx_hash: tx_map.root_hash(),
            ..LedgerHeader::default()
        };
        hdr.hash = compute_ledger_header_hash(&hdr);
        save_ledger_header_and_tx_map(&store.inner, &hdr, &tx_map).unwrap();
        (Hash256(hdr.hash), hdr, tx_map, tx_hash)
    };

    let (old_hash, _, _, old_tx_hash) = make_ledger(10);

    // 1. Saturating TxStoreScanGate rejects uncached book_changes, ledger, and transaction_entry.
    let gate = super::tx::TxStoreScanGate::new();
    let permits: Vec<_> = (0..super::tx::MAX_CONCURRENT_UNINDEXED_TX_SCANS)
        .map(|_| {
            gate.try_acquire(super::tx::MAX_CONCURRENT_UNINDEXED_TX_SCANS)
                .unwrap()
        })
        .collect();
    let cold_cache = RecentTxCache::default();

    let e1 =
        super::tx::book_changes_from_store_with_gate(&store, &cold_cache, old_hash, true, &gate)
            .expect_err("saturated gate must reject uncached book_changes");
    let e2 = super::tx::ledger_with_txs_from_store_with_gate(
        &store,
        old_hash,
        &cold_cache,
        true,
        0,
        &json!({ "transactions": true }),
        &gate,
    )
    .expect_err("saturated gate must reject uncached ledger");
    let e3 = super::tx::transaction_entry_from_store_with_gate(
        &store,
        &cold_cache,
        old_hash,
        old_tx_hash,
        true,
        &json!({}),
        &gate,
    )
    .expect_err("saturated gate must reject uncached transaction_entry");
    assert_eq!(e1.error, "tooBusy");
    assert_eq!(e2.error, "tooBusy");
    assert_eq!(e3.error, "tooBusy");
    assert_eq!(store.fetches.load(Ordering::Relaxed), 0);
    drop(permits);

    // 2. Historical lookups >128 ledgers behind tip must not evict hot tip entries from RecentTxCache.
    let hot_cache = RecentTxCache::default();
    let mut oldest_hot_hash = Hash256([0u8; 32]);
    for seq in 150u32..278u32 {
        let (h, hdr, map, _) = make_ledger(seq);
        if seq == 150 {
            oldest_hot_hash = h;
        }
        hot_cache.insert_if_absent(h, hdr, map);
    }

    let _ = ledger_with_txs_from_store(
        &store,
        old_hash,
        &hot_cache,
        true,
        0,
        &json!({ "transactions": true }),
    )
    .unwrap()
    .unwrap();
    let _ =
        transaction_entry_from_store(&store, &hot_cache, old_hash, old_tx_hash, true, &json!({}))
            .unwrap();
    let _ = book_changes_from_store(&store, &hot_cache, old_hash, true)
        .unwrap()
        .unwrap();

    assert!(
        try_ledger_with_txs_cached(&hot_cache, &oldest_hot_hash, true, 0, &json!({})).is_some(),
        "historical lookups >128 ledgers behind tip must not evict hot tip entries"
    );
    assert!(
        try_ledger_with_txs_cached(&hot_cache, &old_hash, true, 0, &json!({})).is_none(),
        "historical ledger >128 ledgers behind tip must not be inserted into RecentTxCache"
    );
}

#[test]
fn tx_lookup_hash_to_ctid_roundtrip_on_non_mainnet_cold_and_warm() {
    use xrpl_nodestore::{save_ledger_header_and_tx_map, MemoryNodeStore};
    use xrpl_shamap::{compute_ledger_header_hash, LedgerHeader, SHAMap, SHAMapKind};

    let store = MemoryNodeStore::new();
    let cache = RecentTxCache::default();

    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, 0).unwrap();
    tx.set_account(sf::ACCOUNT, AccountId::from_bytes([0x41; 20]))
        .unwrap();
    tx.set_account(sf::DESTINATION, AccountId::from_bytes([0x42; 20]))
        .unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(750).unwrap())
        .unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
    tx.set_u32(sf::SEQUENCE, 1).unwrap();
    let mut meta = STObject::new();
    meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
    meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
    let tx_raw = serialize(&tx).unwrap();
    let meta_raw = serialize(&meta).unwrap();
    let mut leaf = Vec::new();
    write_vl(&tx_raw, &mut leaf).unwrap();
    write_vl(&meta_raw, &mut leaf).unwrap();
    let tx_hash = Hash256([0x77; 32]);

    let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    tx_map.insert(tx_hash.0, leaf).unwrap();
    tx_map.set_immutable();
    let mut header = LedgerHeader {
        ledger_seq: 10,
        tx_hash: tx_map.root_hash(),
        close_time: 100,
        accepted: true,
        validated: true,
        ..Default::default()
    };
    header.hash = compute_ledger_header_hash(&header);
    let lgr_hash = Hash256(header.hash);
    save_ledger_header_and_tx_map(&store, &header, &tx_map).unwrap();

    let recent = vec![(10, lgr_hash)];
    let expected_ctid = format!("{:016X}", (0xCu64 << 60) | (10u64 << 32) | 1u64);

    // 1. Cold hash lookup on network_id = 1 emits CTID with network_id = 1.
    let cold = tx_lookup_from_store(
        1,
        &store,
        &recent,
        &cache,
        &json!({ "transaction": tx_hash.to_string() }),
    )
    .expect("cold hash lookup on network_id=1 must succeed");
    assert_eq!(cold["ctid"], expected_ctid);

    // 2. Warm cached hash lookup on network_id = 1 emits the exact same CTID.
    let warm = try_tx_lookup_cached(1, &cache, &json!({ "transaction": tx_hash.to_string() }))
        .expect("cache must be warm after cold lookup")
        .expect("warm hash lookup on network_id=1 must succeed");
    assert_eq!(warm["ctid"], expected_ctid);

    // 3. Round-trip CTID lookup on the same network_id = 1 node succeeds.
    let by_ctid = tx_lookup_from_store(
        1,
        &store,
        &recent,
        &cache,
        &json!({ "ctid": expected_ctid }),
    )
    .expect("CTID emitted by hash lookup must round-trip on the same network");
    assert_eq!(by_ctid["status"], "success");
    assert_eq!(by_ctid["hash"], tx_hash.to_string());
    assert_eq!(by_ctid["ctid"], expected_ctid);

    // 4. Same CTID is rejected with wrongNetwork on Mainnet (network_id = 0).
    let wrong = tx_lookup_from_store(
        0,
        &store,
        &recent,
        &cache,
        &json!({ "ctid": expected_ctid }),
    )
    .expect_err("network_id=1 CTID must be rejected on network_id=0");
    assert_eq!(wrong.error, "wrongNetwork");
    assert_eq!(wrong.code, Some(4));
}

#[test]
fn ctid_lookup_enforces_scan_gate_and_does_not_evict_hot_tip_cache() {
    use xrpl_nodestore::{save_ledger_header_and_tx_map, MemoryNodeStore};
    use xrpl_shamap::{compute_ledger_header_hash, LedgerHeader, SHAMap, SHAMapKind};

    let store = MemoryNodeStore::new();
    let make_ledger = |seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, 0).unwrap();
        tx.set_account(sf::ACCOUNT, AccountId::from_bytes([0x51; 20]))
            .unwrap();
        tx.set_account(sf::DESTINATION, AccountId::from_bytes([0x52; 20]))
            .unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(100).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        let mut meta = STObject::new();
        meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
        let mut leaf = Vec::new();
        write_vl(&serialize(&tx).unwrap(), &mut leaf).unwrap();
        write_vl(&serialize(&meta).unwrap(), &mut leaf).unwrap();
        let mut raw = [0u8; 32];
        raw[..4].copy_from_slice(&seq.to_be_bytes());
        let tx_hash = Hash256(raw);
        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        tx_map.insert(tx_hash.0, leaf).unwrap();
        tx_map.set_immutable();
        let mut hdr = LedgerHeader {
            ledger_seq: seq,
            tx_hash: tx_map.root_hash(),
            close_time: seq,
            accepted: true,
            validated: true,
            ..Default::default()
        };
        hdr.hash = compute_ledger_header_hash(&hdr);
        save_ledger_header_and_tx_map(&store, &hdr, &tx_map).unwrap();
        (Hash256(hdr.hash), hdr, tx_map, tx_hash)
    };

    let tip = 300u32;
    let old_seq = tip - 200;
    let (old_hash, _, _, old_tx_hash) = make_ledger(old_seq);
    let ctid_old = format!("{:016X}", (0xCu64 << 60) | (u64::from(old_seq) << 32));

    // 1. Saturated TxStoreScanGate rejects uncached TxQuery::Ctid with tooBusy.
    let gate = super::tx::TxStoreScanGate::new();
    let permits: Vec<_> = (0..super::tx::MAX_CONCURRENT_UNINDEXED_TX_SCANS)
        .map(|_| {
            gate.try_acquire(super::tx::MAX_CONCURRENT_UNINDEXED_TX_SCANS)
                .unwrap()
        })
        .collect();
    let cold_cache = RecentTxCache::default();
    let err = super::tx::tx_lookup_from_store_with_gate(
        0,
        &store,
        &[(old_seq, old_hash)],
        &cold_cache,
        &json!({ "ctid": ctid_old }),
        &gate,
    )
    .expect_err("saturated gate must reject uncached CTID lookup");
    assert_eq!(err.error, "tooBusy");
    drop(permits);

    // 2. CTID lookup for seq = tip - 200 succeeds without evicting hot tip cache entries.
    let hot_cache = RecentTxCache::default();
    let mut oldest_hot_hash = Hash256([0u8; 32]);
    for seq in (tip - 127)..=tip {
        let (h, hdr, map, _) = make_ledger(seq);
        if seq == tip - 127 {
            oldest_hot_hash = h;
        }
        hot_cache.insert_if_absent(h, hdr, map);
    }

    let found = tx_lookup_from_store(
        0,
        &store,
        &[(old_seq, old_hash)],
        &hot_cache,
        &json!({ "ctid": ctid_old }),
    )
    .expect("historical CTID lookup must succeed via temporary CachedTxLedger");
    assert_eq!(found["hash"], old_tx_hash.to_string());
    assert!(
        try_ledger_with_txs_cached(&hot_cache, &oldest_hot_hash, true, 0, &json!({})).is_some(),
        "CTID lookup at tip-200 must not evict hot tip cache entries"
    );
    assert!(
        try_ledger_with_txs_cached(&hot_cache, &old_hash, true, 0, &json!({})).is_none(),
        "CTID lookup at tip-200 must not insert historical ledger into RecentTxCache"
    );
}

#[test]
fn account_tx_historical_range_does_not_evict_hot_tip_cache() {
    use xrpl_nodestore::{save_ledger_header_and_tx_map, MemoryNodeStore};
    use xrpl_shamap::{compute_ledger_header_hash, LedgerHeader, SHAMap, SHAMapKind};

    let store = MemoryNodeStore::new();
    let acct = AccountId::from_bytes([0x61; 20]);
    let make_ledger = |seq: u32| {
        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        let (key, payload) = make_tx_with_meta(acct, 0, seq);
        tx_map.put(key, payload).unwrap();
        tx_map.set_immutable();
        let mut hdr = LedgerHeader {
            ledger_seq: seq,
            tx_hash: tx_map.root_hash(),
            close_time: seq,
            accepted: true,
            validated: true,
            ..Default::default()
        };
        hdr.hash = compute_ledger_header_hash(&hdr);
        save_ledger_header_and_tx_map(&store, &hdr, &tx_map).unwrap();
        (Hash256(hdr.hash), hdr, tx_map)
    };

    let mut validated_in_range = Vec::new();
    let mut hist_227_hash = Hash256([0u8; 32]);
    for seq in 100u32..=227u32 {
        let (h, _, _) = make_ledger(seq);
        if seq == 227 {
            hist_227_hash = h;
        }
        validated_in_range.push((seq, h));
    }

    let hot_cache = RecentTxCache::default();
    let mut oldest_hot_hash = Hash256([0u8; 32]);
    let mut tip_hash = Hash256([0u8; 32]);
    for seq in 373u32..=500u32 {
        let (h, hdr, map) = make_ledger(seq);
        if seq == 373 {
            oldest_hot_hash = h;
        }
        if seq == 500 {
            tip_hash = h;
        }
        hot_cache.insert_if_absent(h, hdr, map);
    }

    let gate = super::tx::TxStoreScanGate::new();
    let resp = super::tx::account_tx_from_store_with_bounds_and_gate(
        0,
        &store,
        &hot_cache,
        (100, 500),
        &validated_in_range,
        &json!({
            "account": acct.to_base58(),
            "ledger_index_min": 100,
            "ledger_index_max": 227,
            "limit": 5,
        }),
        &gate,
    )
    .expect("historical account_tx must succeed");
    assert_eq!(resp["transactions"].as_array().unwrap().len(), 5);

    assert!(
        try_ledger_with_txs_cached(&hot_cache, &oldest_hot_hash, true, 0, &json!({})).is_some(),
        "account_tx over 100..=227 must not evict oldest hot tip entry (373)"
    );
    assert!(
        try_ledger_with_txs_cached(&hot_cache, &tip_hash, true, 0, &json!({})).is_some(),
        "account_tx over 100..=227 must not evict tip entry (500)"
    );
    assert!(
        try_ledger_with_txs_cached(&hot_cache, &hist_227_hash, true, 0, &json!({})).is_none(),
        "historical ledger 227 must not be inserted into RecentTxCache when tip is 500"
    );
}

#[test]
fn recent_tx_cache_scan_gates_are_isolated_per_instance() {
    use xrpl_nodestore::{save_ledger_header_and_tx_map, MemoryNodeStore};
    use xrpl_shamap::{compute_ledger_header_hash, LedgerHeader, SHAMap, SHAMapKind};

    let store = MemoryNodeStore::new();
    let acct = AccountId::from_bytes([0x71; 20]);
    let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    let (key, payload) = make_tx_with_meta(acct, 0, 1);
    tx_map.put(key, payload).unwrap();
    tx_map.set_immutable();
    let mut hdr = LedgerHeader {
        ledger_seq: 10,
        tx_hash: tx_map.root_hash(),
        close_time: 100,
        accepted: true,
        validated: true,
        ..Default::default()
    };
    hdr.hash = compute_ledger_header_hash(&hdr);
    let lgr_hash = Hash256(hdr.hash);
    save_ledger_header_and_tx_map(&store, &hdr, &tx_map).unwrap();

    let cache_a = RecentTxCache::new();
    let cache_b = RecentTxCache::new();
    let _permits_a: Vec<_> = (0..super::tx::MAX_CONCURRENT_UNINDEXED_TX_SCANS)
        .map(|_| {
            cache_a
                .scan_gate()
                .try_acquire(super::tx::MAX_CONCURRENT_UNINDEXED_TX_SCANS)
                .unwrap()
        })
        .collect();

    let params = json!({ "transaction": hex::encode_upper(key) });
    let err_a = tx_lookup_from_store(0, &store, &[(10, lgr_hash)], &cache_a, &params)
        .expect_err("saturated cache_a scan gate must reject uncached tx lookup");
    assert_eq!(err_a.error, "tooBusy");

    let ok_b = tx_lookup_from_store(0, &store, &[(10, lgr_hash)], &cache_b, &params)
        .expect("independent cache_b must not be starved by saturated cache_a");
    assert_eq!(ok_b["hash"], hex::encode_upper(key));
}

#[test]
fn tx_lookup_tx_index_hit_on_evicted_ledger_respects_scan_gate() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xrpl_nodestore::{
        save_ledger_header_and_tx_map, MemoryNodeStore, NodeStore, NodeStoreError,
    };
    use xrpl_shamap::{compute_ledger_header_hash, LedgerHeader, SHAMap, SHAMapKind};

    struct CountingStore {
        inner: MemoryNodeStore,
        fetches: AtomicUsize,
    }
    impl NodeStore for CountingStore {
        fn store(&self, obj: xrpl_nodestore::NodeObject) -> Result<(), NodeStoreError> {
            self.inner.store(obj)
        }
        fn fetch(
            &self,
            hash: &[u8; 32],
        ) -> Result<Option<xrpl_nodestore::NodeObject>, NodeStoreError> {
            self.fetches.fetch_add(1, Ordering::Relaxed);
            self.inner.fetch(hash)
        }
        fn store_batch(&self, objs: &[xrpl_nodestore::NodeObject]) -> Result<(), NodeStoreError> {
            self.inner.store_batch(objs)
        }
    }

    let store = CountingStore {
        inner: MemoryNodeStore::new(),
        fetches: AtomicUsize::new(0),
    };
    let acct = AccountId::from_bytes([0x72; 20]);
    let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
    let (key, payload) = make_tx_with_meta(acct, 0, 1);
    tx_map.put(key, payload).unwrap();
    tx_map.set_immutable();
    let mut hdr = LedgerHeader {
        ledger_seq: 42,
        tx_hash: tx_map.root_hash(),
        close_time: 420,
        accepted: true,
        validated: true,
        ..Default::default()
    };
    hdr.hash = compute_ledger_header_hash(&hdr);
    let lgr_hash = Hash256(hdr.hash);
    save_ledger_header_and_tx_map(&store, &hdr, &tx_map).unwrap();

    // Populate tx_index without keeping the ledger's SHAMap in RecentTxCache (simulating SHAMap eviction).
    let cache = RecentTxCache::new();
    cache.insert_tx_index(lgr_hash, vec![key]);
    let permits: Vec<_> = (0..super::tx::MAX_CONCURRENT_UNINDEXED_TX_SCANS)
        .map(|_| {
            cache
                .scan_gate()
                .try_acquire(super::tx::MAX_CONCURRENT_UNINDEXED_TX_SCANS)
                .unwrap()
        })
        .collect();

    // Both plain tx lookup (O(1) tx_index hit) and ranged tx lookup must fail fast with tooBusy and 0 store fetches.
    let err_plain = tx_lookup_from_store(
        0,
        &store,
        &[(42, lgr_hash)],
        &cache,
        &json!({ "transaction": hex::encode_upper(key) }),
    )
    .expect_err("saturated scan gate must reject tx_index hit on evicted ledger");
    assert_eq!(err_plain.error, "tooBusy");
    assert_eq!(store.fetches.load(Ordering::Relaxed), 0);

    let err_ranged = tx_lookup_from_store(
        0,
        &store,
        &[(42, lgr_hash)],
        &cache,
        &json!({
            "transaction": hex::encode_upper(key),
            "min_ledger": 42,
            "max_ledger": 42,
        }),
    )
    .expect_err("saturated scan gate must reject ranged tx_index hit on evicted ledger");
    assert_eq!(err_ranged.error, "tooBusy");
    assert_eq!(store.fetches.load(Ordering::Relaxed), 0);

    // Releasing permits allows the lookup to succeed.
    drop(permits);
    let ok = tx_lookup_from_store(
        0,
        &store,
        &[(42, lgr_hash)],
        &cache,
        &json!({ "transaction": hex::encode_upper(key) }),
    )
    .expect("tx_index hit must succeed once scan gate permits are released");
    assert_eq!(ok["hash"], hex::encode_upper(key));
    assert!(store.fetches.load(Ordering::Relaxed) > 0);
}

#[test]
fn state_only_snapshot_ctid_sets_searched_all_false_and_nft_history_returns_lgr_not_found() {
    use xrpl_nodestore::{MemoryNodeStore, NodeObject, NodeObjectType, NodeStore};
    use xrpl_shamap::{compute_ledger_header_hash, LedgerHeader, SHAMap, SHAMapKind};

    let mut hdr = LedgerHeader {
        ledger_seq: 42,
        tx_hash: [0xAB; 32],
        close_time: 420,
        accepted: true,
        validated: true,
        ..Default::default()
    };
    hdr.hash = compute_ledger_header_hash(&hdr);
    let lgr_hash = Hash256(hdr.hash);

    // 1. Store-backed path: header is persisted, but tx_map nodes are absent (state-only snapshot).
    let store = MemoryNodeStore::new();
    let mut raw_hdr = Vec::with_capacity(122);
    raw_hdr.extend_from_slice(b"LWR\0");
    raw_hdr.extend_from_slice(&hdr.encode_raw(false));
    store
        .store(NodeObject::new(
            NodeObjectType::HotLedger,
            hdr.hash,
            raw_hdr,
        ))
        .unwrap();
    let cache = RecentTxCache::new();
    let ctid = format!("{:016X}", (0xCu64 << 60) | (42u64 << 32));
    let ctid_params = json!({
        "ctid": ctid,
        "min_ledger": 42,
        "max_ledger": 42,
    });

    let store_res =
        tx_lookup_from_store(0, &store, &[(42, lgr_hash)], &cache, &ctid_params).unwrap();
    assert_eq!(store_res["error"], "txnNotFound");
    assert_eq!(store_res["searched_all"], false);

    // 2. LedgerManager path: state-only snapshot imported & marked validated.
    let dir = std::env::temp_dir().join(format!(
        "challenger_ctid_state_only_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut cfg = crate::config::ValidatorConfig::default_for_standalone();
    cfg.resolved_node_db_path = dir.clone();
    cfg.start_fresh = true;
    let mut mgr = crate::ledger_store::LedgerManager::open_or_init(&cfg).unwrap();
    mgr.import_state_snapshot(hdr, SHAMap::new(SHAMapKind::State))
        .unwrap();
    mgr.mark_validated(lgr_hash, 42).unwrap();

    let mgr_res = super::tx::tx_lookup(&mut mgr, &ctid_params).unwrap();
    assert_eq!(mgr_res["error"], "txnNotFound");
    assert_eq!(mgr_res["searched_all"], false);

    // 3. nft_history_from_store must return lgrNotFound when a ledger's tx_map is unavailable.
    let nft_err = nft_history_from_store(
        &store,
        &cache,
        &[(42, lgr_hash)],
        &json!({
            "nft_id": hex::encode_upper([0x11u8; 32]),
            "ledger_index_min": 42,
            "ledger_index_max": 42,
        }),
    )
    .expect_err("nft_history must fail with lgrNotFound for state-only ledger");
    assert_eq!(nft_err.error, "lgrNotFound");

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn ledger_header_only_succeeds_on_state_only_snapshot_without_tx_map() {
    let mut hdr = LedgerHeader {
        ledger_seq: 42,
        drops: 100_000_000_000_000_000,
        parent_hash: [0x11; 32],
        tx_hash: [0xAB; 32],
        account_hash: [0x22; 32],
        parent_close_time: 100,
        close_time: 110,
        close_time_resolution: 10,
        close_flags: 0,
        hash: [0u8; 32],
        accepted: true,
        validated: true,
    };
    hdr.hash = compute_ledger_header_hash(&hdr);
    let lgr_hash = Hash256(hdr.hash);

    let store = MemoryNodeStore::new();
    store
        .store(xrpl_nodestore::NodeObject::from_ledger_header(&hdr))
        .unwrap();
    let cache = RecentTxCache::new();

    // Header-only query succeeds even when tx_map nodes are absent and scan gate is saturated.
    let gate = super::tx::TxStoreScanGate::new();
    let _permits: Vec<_> = (0..super::tx::MAX_CONCURRENT_UNINDEXED_TX_SCANS)
        .map(|_| {
            gate.try_acquire(super::tx::MAX_CONCURRENT_UNINDEXED_TX_SCANS)
                .unwrap()
        })
        .collect();
    let resp = super::tx::ledger_with_txs_from_store_with_gate(
        &store,
        lgr_hash,
        &cache,
        true,
        0,
        &json!({}),
        &gate,
    )
    .unwrap()
    .expect("header-only ledger query must succeed on state-only snapshot");
    assert_eq!(resp["ledger_hash"], hex::encode_upper(hdr.hash));
    assert_eq!(resp["validated"], true);

    // Also via public ledger_with_txs_from_store wrapper.
    let resp2 = ledger_with_txs_from_store(&store, lgr_hash, &cache, true, 0, &json!({}))
        .unwrap()
        .expect("header-only ledger_with_txs_from_store must succeed");
    assert_eq!(resp2["ledger_hash"], hex::encode_upper(hdr.hash));
    assert_eq!(resp2["validated"], true);

    // Requesting transactions on a state-only snapshot still returns Ok(None).
    assert!(ledger_with_txs_from_store(
        &store,
        lgr_hash,
        &cache,
        true,
        0,
        &json!({ "transactions": true }),
    )
    .unwrap()
    .is_none());
}

#[test]
fn oversized_hex_params_rejected_before_decode_in_history_rpcs() {
    let big_hex = "AB".repeat(128 * 1024); // 256 KiB valid hex
    let acct = AccountId::from_bytes([0x11; 20]).to_base58();
    let issuer = AccountId::from_bytes([0x22; 20]).to_base58();

    let err_mpt = super::parse_mpt_id_str(&json!(big_hex), "mpt_issuance")
        .expect_err("oversized mpt_id must be rejected");
    assert_eq!(err_mpt.error, "invalidParams");

    let snap = LedgerSnapshot {
        header: LedgerHeader {
            ledger_seq: 1,
            validated: true,
            ..Default::default()
        },
        state_map: SHAMap::new(SHAMapKind::State),
        tx_map: SHAMap::new(SHAMapKind::TransactionWithMeta),
    };
    let err_cred = super::ledger_entry(
        &snap,
        &json!({
            "credential": {
                "subject": acct,
                "issuer": issuer,
                "credential_type": big_hex,
            }
        }),
    )
    .expect_err("oversized credential.credential_type must be rejected");
    assert_eq!(err_cred.error, "invalidParams");

    let err_dp = super::ledger_entry(
        &snap,
        &json!({
            "deposit_preauth": {
                "owner": acct,
                "authorized_credentials": [{
                    "issuer": issuer,
                    "credential_type": big_hex,
                }]
            }
        }),
    )
    .expect_err("oversized deposit_preauth.credential_type must be rejected");
    assert_eq!(err_dp.error, "invalidParams");

    let store = MemoryNodeStore::new();
    let cache = RecentTxCache::new();
    let err_nft = nft_history_from_store(&store, &cache, &[], &json!({ "nft_id": big_hex }))
        .expect_err("oversized nft_id must be rejected");
    assert_eq!(err_nft.error, "invalidParams");
}
