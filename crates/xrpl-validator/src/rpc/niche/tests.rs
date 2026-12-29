use super::*;
use xrpl_codec::serialize;
use xrpl_crypto::{KeyType, Seed};
use xrpl_shamap::{SHAMap, SHAMapKind};
use xrpl_tx_engine::create_account_root;

#[test]
fn channel_verify_valid_and_invalid() {
    let (pk, sk) = Seed::from_bytes([0x55; 16])
        .derive_node_keypair(KeyType::Ed25519)
        .unwrap();
    let ch_id = Hash256::from_bytes([0xAB; 32]);
    let amt: u64 = 123_456;
    let amt_be = amt.to_be_bytes();
    let sig = sk
        .sign_prefixed(
            KeyType::Ed25519,
            HashPrefix::PaymentChannelClaim,
            &[ch_id.as_bytes().as_slice(), amt_be.as_slice()],
        )
        .unwrap();

    let ok = channel_verify(&json!({
        "channel_id": ch_id.to_string(),
        "amount": amt.to_string(),
        "public_key": hex::encode_upper(pk.0.as_bytes()),
        "signature": hex::encode_upper(&sig),
    }))
    .unwrap();
    assert_eq!(ok["signature_verified"], true);

    let bad = channel_verify(&json!({
        "channel_id": ch_id.to_string(),
        "amount": "999999",
        "public_key": hex::encode_upper(pk.0.as_bytes()),
        "signature": hex::encode_upper(&sig),
    }))
    .unwrap();
    assert_eq!(bad["signature_verified"], false);
}

#[test]
fn deposit_authorized_and_noripple_check_work() {
    let alice = AccountId::from_bytes([0x11; 20]);
    let bob = AccountId::from_bytes([0x22; 20]);
    let mut state_map = SHAMap::new(SHAMapKind::State);
    for acct in [alice, bob] {
        let sle = create_account_root(acct, 100_000_000, 1).unwrap();
        state_map
            .put(
                *Keylet::account(&acct).key.as_bytes(),
                serialize(&sle).unwrap(),
            )
            .unwrap();
    }
    let header = LedgerHeader {
        ledger_seq: 42,
        ..LedgerHeader::default()
    };
    let view = OpenView::from_maps(
        header.clone(),
        state_map,
        SHAMap::new(SHAMapKind::TransactionWithMeta),
        Rules::default(),
        FeeSettings::default(),
        true,
    );

    let dep = run_niche_on_view(
        "deposit_authorized",
        &view,
        &header,
        false,
        true,
        &json!({
            "source_account": alice.to_base58(),
            "destination_account": bob.to_base58(),
        }),
    )
    .unwrap();
    assert_eq!(dep["deposit_authorized"], true);

    let nr = run_niche_on_view(
        "noripple_check",
        &view,
        &header,
        false,
        true,
        &json!({
            "account": alice.to_base58(),
            "role": "gateway",
        }),
    )
    .unwrap();
    assert!(!nr["problems"].as_array().unwrap().is_empty());
    assert!(nr.get("limit").is_none());

    let nr_txs = run_niche_on_view(
        "noripple_check",
        &view,
        &header,
        false,
        true,
        &json!({
            "account": alice.to_base58(),
            "role": "gateway",
            "transactions": true,
            "limit": 25,
        }),
    )
    .unwrap();
    assert_eq!(nr_txs["limit"], 25);
    assert!(!nr_txs["transactions"].as_array().unwrap().is_empty());

    let ch = run_niche_on_view(
        "account_channels",
        &view,
        &header,
        false,
        true,
        &json!({
            "account": alice.to_base58(),
            "limit": 50,
        }),
    )
    .unwrap();
    assert_eq!(ch["limit"], 50);
    assert_eq!(ch["channels"], json!([]));
}

#[test]
fn amm_info_auction_slot_and_vote_slots_match_rippled() {
    assert_eq!(
        format_ripple_time_iso(825_786_300),
        "2026-03-02T17:05:00+0000"
    );
    assert_eq!(
        format_ripple_time_iso(850_469_862),
        "2026-12-13T09:37:42+0000"
    );

    let raw_active = json!({
        "Account": "rwr8aKSd942vZJv8csg1sKdYs33Zco42CD",
        "DiscountedFee": 9,
        "Expiration": 850_469_862u64,
        "Price": {"currency": "03B20F", "issuer": "rM7cHV", "value": "4669.08"},
        "AuthAccounts": [{"AuthAccount": {"Account": "rNy92d5CrBQ1eC5HUokq1LDfcuLPvTfh4X"}}]
    });
    // 13,938s elapsed -> interval 3
    let active = format_amm_auction_slot(&raw_active, 850_469_862 - 72_462);
    assert_eq!(active["account"], "rwr8aKSd942vZJv8csg1sKdYs33Zco42CD");
    assert_eq!(active["discounted_fee"], 9);
    assert_eq!(active["time_interval"], 3);
    assert_eq!(active["expiration"], "2026-12-13T09:37:42+0000");
    assert_eq!(
        active["auth_accounts"][0]["account"],
        "rNy92d5CrBQ1eC5HUokq1LDfcuLPvTfh4X"
    );

    // Expired -> time_interval 20
    let expired = format_amm_auction_slot(&raw_active, 850_469_862 + 10);
    assert_eq!(expired["time_interval"], 20);

    let raw_votes = json!([
        {"VoteEntry": {"Account": "rTest", "TradingFee": 100, "VoteWeight": 16162}}
    ]);
    let votes = format_amm_vote_slots(&raw_votes);
    assert_eq!(votes[0]["account"], "rTest");
    assert_eq!(votes[0]["trading_fee"], 100);
    assert_eq!(votes[0]["vote_weight"], 16162);
}

#[test]
fn get_aggregate_price_computes_entire_trimmed_and_median() {
    let mut state_map = SHAMap::new(SHAMapKind::State);
    let usd = Currency::from_iso("USD").unwrap();
    let make_oracle = |acct: AccountId, doc_id: u32, raw_price: u64, scale: u8, ts: u32| {
        let mut pd = xrpl_codec::STObject::new();
        pd.set_currency(sf::BASE_ASSET, Currency::XRP).unwrap();
        pd.set_currency(sf::QUOTE_ASSET, usd).unwrap();
        pd.set_u64(sf::ASSET_PRICE, raw_price).unwrap();
        pd.set_u8(sf::SCALE, scale).unwrap();
        let mut sle = xrpl_codec::STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Oracle as u16)
            .unwrap();
        sle.set_account(sf::OWNER, acct).unwrap();
        sle.set_u32(sf::LAST_UPDATE_TIME, ts).unwrap();
        sle.set_array(
            sf::PRICE_DATA_SERIES,
            xrpl_codec::STArray(vec![(sf::PRICE_DATA, pd)]),
        )
        .unwrap();
        (Keylet::oracle(&acct, doc_id), serialize(&sle).unwrap())
    };

    let a1 = AccountId::from_bytes([0x01; 20]);
    let a2 = AccountId::from_bytes([0x02; 20]);
    let a3 = AccountId::from_bytes([0x03; 20]);
    let a4 = AccountId::from_bytes([0x04; 20]);
    for (acct, price, ts) in [
        (a1, 100u64, 800_000_000u32),  // 1.00
        (a2, 200u64, 800_000_010u32),  // 2.00
        (a3, 300u64, 800_000_020u32),  // 3.00
        (a4, 1000u64, 800_000_030u32), // 10.00 (outlier)
    ] {
        let (k, bytes) = make_oracle(acct, 1, price, 2, ts);
        state_map.put(*k.key.as_bytes(), bytes).unwrap();
    }

    let header = LedgerHeader {
        ledger_seq: 100,
        ..LedgerHeader::default()
    };
    let view = OpenView::from_maps(
        header.clone(),
        state_map,
        SHAMap::new(SHAMapKind::TransactionWithMeta),
        Rules::default(),
        FeeSettings::default(),
        true,
    );

    let res = run_niche_on_view(
        "get_aggregate_price",
        &view,
        &header,
        false,
        true,
        &json!({
            "base_asset": "XRP",
            "quote_asset": "USD",
            "trim": 25,
            "oracles": [
                {"account": a1.to_base58(), "oracle_document_id": 1},
                {"account": a2.to_base58(), "oracle_document_id": 1},
                {"account": a3.to_base58(), "oracle_document_id": 1},
                {"account": a4.to_base58(), "oracle_document_id": 1},
            ]
        }),
    )
    .unwrap();
    assert_eq!(res["entire_set"]["size"], 4);
    assert_eq!(res["entire_set"]["mean"], "4");
    assert_eq!(res["trimmed_set"]["size"], 2);
    assert_eq!(res["trimmed_set"]["mean"], "2.5");
    assert_eq!(res["median"], "2.5");
    assert_eq!(res["time"], 800_000_030);

    let missing = run_niche_on_view(
        "get_aggregate_price",
        &view,
        &header,
        false,
        true,
        &json!({
            "base_asset": "XRP",
            "quote_asset": "EUR",
            "oracles": [{"account": a1.to_base58(), "oracle_document_id": 1}]
        }),
    )
    .unwrap_err();
    assert_eq!(missing.error, "objectNotFound");
}

#[test]
fn get_aggregate_price_formats_exact_decimals_without_float_tail() {
    assert_eq!(
        nft_oracle::format_scaled_u64(4_543_115_308_277, 8),
        "45431.15308277"
    );
    assert_eq!(nft_oracle::format_scaled_u64(500, 2), "5");
    assert_eq!(nft_oracle::format_scaled_u64(5, 4), "0.0005");
    assert_eq!(nft_oracle::format_scaled_u64(0, 8), "0");
    assert_eq!(nft_oracle::format_agg_number(0.1 + 0.2), "0.3");
    assert_eq!(
        nft_oracle::format_agg_number(4_543_115_308_277.0 / 1e8),
        "45431.15308277"
    );
    // Exact integer precision & order-independent sorting beyond f64's 2^53 mantissa.
    let p_a = nft_oracle::OraclePrice {
        raw: 9_007_199_254_740_992,
        scale: 0,
        value: 9_007_199_254_740_992.0,
    };
    let p_b = nft_oracle::OraclePrice {
        raw: 9_007_199_254_740_993,
        scale: 0,
        value: 9_007_199_254_740_993.0,
    };
    let p_c = nft_oracle::OraclePrice {
        raw: 9_007_199_254_740_994,
        scale: 0,
        value: 9_007_199_254_740_994.0,
    };
    let mut perm1 = [p_c, p_a, p_b];
    let mut perm2 = [p_b, p_c, p_a];
    perm1.sort_by(nft_oracle::OraclePrice::cmp_exact);
    perm2.sort_by(nft_oracle::OraclePrice::cmp_exact);
    assert_eq!(nft_oracle::compute_median_str(&perm1), "9007199254740993");
    assert_eq!(nft_oracle::compute_median_str(&perm2), "9007199254740993");
    let big_pair = [
        nft_oracle::OraclePrice {
            raw: 1_000_000_000_000_001,
            scale: 0,
            value: 1_000_000_000_000_001.0,
        },
        nft_oracle::OraclePrice {
            raw: 1_000_000_000_000_001,
            scale: 0,
            value: 1_000_000_000_000_001.0,
        },
    ];
    assert_eq!(
        nft_oracle::compute_median_str(&big_pair),
        "1000000000000001"
    );
    // Exact mean & median for large integer + tiny scaled price (no q * 10^15 overflow).
    let mixed = [
        nft_oracle::OraclePrice {
            raw: 1,
            scale: 8,
            value: 1e-8,
        },
        p_b,
    ];
    let mixed_stats = nft_oracle::compute_price_stats(&mixed);
    assert_eq!(mixed_stats["mean"], "4503599627370496.500000005");
    assert_eq!(
        nft_oracle::compute_median_str(&mixed),
        "4503599627370496.500000005"
    );
    // Exact centered differences preserve non-zero SD above 2^53.
    let close_pair = [p_a, p_b];
    let close_stats = nft_oracle::compute_price_stats(&close_pair);
    assert_eq!(close_stats["mean"], "9007199254740992.5");
    assert_eq!(close_stats["standard_deviation"], "0.707106781186548");
    // Scale-20 protocol max fits in u128 via checked_pow + checked_mul.
    let scale20 = [
        nft_oracle::OraclePrice {
            raw: 1,
            scale: 20,
            value: 1e-20,
        },
        p_b,
    ];
    let s20_stats = nft_oracle::compute_price_stats(&scale20);
    assert_eq!(s20_stats["mean"], "4503599627370496.500000000000000000005");
    assert_eq!(
        nft_oracle::compute_median_str(&scale20),
        "4503599627370496.500000000000000000005"
    );
}

#[test]
fn nft_info_resolves_owned_nft_and_returns_object_not_found_when_missing() {
    let issuer = AccountId::from_bytes([0x22; 20]);
    let serial = 7u32;
    let taxon = 42u32;
    let scrambled = taxon ^ (384_160_001u32.wrapping_mul(serial).wrapping_add(2459));
    let mut id_bytes = [0u8; 32];
    id_bytes[0..2].copy_from_slice(&8u16.to_be_bytes()); // tfTransferable
    id_bytes[2..4].copy_from_slice(&500u16.to_be_bytes());
    id_bytes[4..24].copy_from_slice(issuer.as_bytes());
    id_bytes[24..28].copy_from_slice(&scrambled.to_be_bytes());
    id_bytes[28..32].copy_from_slice(&serial.to_be_bytes());
    let nft_id = Hash256::from_bytes(id_bytes);

    let mut tok = xrpl_codec::STObject::new();
    tok.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    tok.set_vl(sf::URI, b"ipfs://test".to_vec()).unwrap();
    let mut page = xrpl_codec::STObject::new();
    page.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage as u16)
        .unwrap();
    page.set_array(sf::NFTOKENS, xrpl_codec::STArray(vec![(sf::NFTOKEN, tok)]))
        .unwrap();

    let mut state_map = SHAMap::new(SHAMapKind::State);
    state_map
        .put(
            *Keylet::nftoken_page_max(&issuer).key.as_bytes(),
            serialize(&page).unwrap(),
        )
        .unwrap();
    let header = LedgerHeader {
        ledger_seq: 101,
        ..LedgerHeader::default()
    };
    let view = OpenView::from_maps(
        header.clone(),
        state_map,
        SHAMap::new(SHAMapKind::TransactionWithMeta),
        Rules::default(),
        FeeSettings::default(),
        true,
    );

    let info = run_niche_on_view(
        "nft_info",
        &view,
        &header,
        false,
        true,
        &json!({"nft_id": nft_id.to_string()}),
    )
    .unwrap();
    assert_eq!(info["nft_id"], nft_id.to_string());
    assert_eq!(info["owner"], issuer.to_base58());
    assert_eq!(info["issuer"], issuer.to_base58());
    assert_eq!(info["flags"], 8);
    assert_eq!(info["transfer_fee"], 500);
    assert_eq!(info["nft_taxon"], 42);
    assert_eq!(info["nft_serial"], 7);
    assert_eq!(info["is_burned"], false);
    assert_eq!(info["uri"], hex::encode_upper(b"ipfs://test"));

    let missing = run_niche_on_view(
        "nft_info",
        &view,
        &header,
        false,
        true,
        &json!({"nft_id": Hash256::from_bytes([0x99; 32]).to_string()}),
    )
    .unwrap_err();
    assert_eq!(missing.error, "objectNotFound");
}

#[test]
fn server_definitions_includes_fields_hash_and_deduplicates_matching_hash() {
    let full = server_definitions_rpc(&json!({}));
    assert_eq!(full["status"], "success");
    let hash = full["hash"].as_str().unwrap();
    assert_eq!(hash.len(), 64);
    assert!(full["FIELDS"].as_array().unwrap().len() >= 300);
    assert!(full["TRANSACTION_TYPES"].as_object().unwrap().len() >= 50);
    assert_eq!(full["TRANSACTION_RESULTS"]["tesSUCCESS"], 0);
    assert_eq!(full["ACCOUNT_SET_FLAGS"]["asfDefaultRipple"], 8);
    assert_eq!(
        full["LEDGER_ENTRY_FLAGS"]["AccountRoot"]["lsfDefaultRipple"],
        0x0080_0000
    );
    assert!(full["LEDGER_ENTRY_FORMATS"]["common"]
        .as_array()
        .unwrap()
        .contains(&json!({"name": "LedgerEntryType", "optionality": "REQUIRED"})));
    assert!(full["LEDGER_ENTRY_FORMATS"]["AccountRoot"]
        .as_array()
        .unwrap()
        .contains(&json!({"name": "Balance", "optionality": "REQUIRED"})));
    assert_eq!(
        full["TRANSACTION_FLAGS"]["Payment"]["tfPartialPayment"],
        0x0002_0000
    );
    assert!(full["TRANSACTION_FORMATS"]["common"]
        .as_array()
        .unwrap()
        .contains(&json!({"name": "TransactionType", "optionality": "REQUIRED"})));
    assert!(full["TRANSACTION_FORMATS"]["Payment"]
        .as_array()
        .unwrap()
        .contains(&json!({"name": "Destination", "optionality": "REQUIRED"})));

    let unchanged = server_definitions_rpc(&json!({ "hash": hash }));
    assert_eq!(unchanged["status"], "success");
    assert_eq!(unchanged["hash"], hash);
    assert!(unchanged.get("FIELDS").is_none());
}

#[test]
fn account_offers_bounds_scan_and_pages_with_marker() {
    let acct = AccountId::from_bytes([0x33; 20]);
    let mut state_map = SHAMap::new(SHAMapKind::State);

    let mut acct_sle = xrpl_codec::STObject::new();
    acct_sle
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
        .unwrap();
    acct_sle.set_account(sf::ACCOUNT, acct).unwrap();
    acct_sle
        .set_amount(sf::BALANCE, STAmount::xrp(10_000_000).unwrap())
        .unwrap();
    acct_sle.set_u32(sf::SEQUENCE, 1).unwrap();
    state_map
        .put(
            *Keylet::account(&acct).key.as_bytes(),
            serialize(&acct_sle).unwrap(),
        )
        .unwrap();

    // Populate 8 directory pages (240 dummy keys) followed by 1 real Offer on page 8.
    let root_dir = Keylet::owner_dir(&acct).key;
    for pg in 0u64..8 {
        let mut keys = Vec::with_capacity(30);
        for j in 0u32..30 {
            let mut b = [0u8; 32];
            b[0..8].copy_from_slice(&pg.to_be_bytes());
            b[8..12].copy_from_slice(&j.to_be_bytes());
            keys.push(Hash256::from_bytes(b));
        }
        let mut dir = xrpl_codec::STObject::new();
        dir.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
        dir.set_account(sf::OWNER, acct).unwrap();
        dir.set_u64(sf::INDEX_NEXT, pg + 1).unwrap();
        dir.set_vector256(sf::INDEXES, keys).unwrap();
        let dir_key = if pg == 0 {
            root_dir
        } else {
            Keylet::page(root_dir, pg).key
        };
        state_map
            .put(*dir_key.as_bytes(), serialize(&dir).unwrap())
            .unwrap();
    }

    let offer_kl = Keylet::offer(&acct, 42);
    let mut offer = xrpl_codec::STObject::new();
    offer
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
        .unwrap();
    offer.set_account(sf::ACCOUNT, acct).unwrap();
    offer.set_u32(sf::SEQUENCE, 42).unwrap();
    offer
        .set_amount(sf::TAKER_GETS, STAmount::xrp(1_000_000).unwrap())
        .unwrap();
    offer
        .set_amount(sf::TAKER_PAYS, STAmount::xrp(2_000_000).unwrap())
        .unwrap();
    state_map
        .put(*offer_kl.key.as_bytes(), serialize(&offer).unwrap())
        .unwrap();

    let mut dir8 = xrpl_codec::STObject::new();
    dir8.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        LedgerEntryType::DirectoryNode.as_u16(),
    )
    .unwrap();
    dir8.set_account(sf::OWNER, acct).unwrap();
    dir8.set_vector256(sf::INDEXES, vec![offer_kl.key]).unwrap();
    state_map
        .put(
            *Keylet::page(root_dir, 8).key.as_bytes(),
            serialize(&dir8).unwrap(),
        )
        .unwrap();

    let header = LedgerHeader {
        ledger_seq: 102,
        ..LedgerHeader::default()
    };
    let view = OpenView::from_maps(
        header.clone(),
        state_map,
        SHAMap::new(SHAMapKind::TransactionWithMeta),
        Rules::default(),
        FeeSettings::default(),
        true,
    );

    // First call stops after max_scan=200 entries and returns a marker (fast, no full scan).
    let p1 = run_niche_on_view(
        "account_offers",
        &view,
        &header,
        false,
        true,
        &json!({ "account": acct.to_base58(), "limit": 10 }),
    )
    .unwrap();
    assert_eq!(p1["offers"].as_array().unwrap().len(), 0);
    assert_eq!(p1["limit"], 10);
    let marker = p1["marker"].as_str().unwrap().to_owned();

    // Second call resumes from marker and finds the offer on page 8 with no remaining marker.
    let p2 = run_niche_on_view(
        "account_offers",
        &view,
        &header,
        false,
        true,
        &json!({ "account": acct.to_base58(), "limit": 10, "marker": marker }),
    )
    .unwrap();
    assert_eq!(p2["offers"].as_array().unwrap().len(), 1);
    assert_eq!(p2["offers"][0]["seq"], 42);
    assert!(p2.get("marker").is_none());
}

#[test]
fn fast_ripple_state_scanner_matches_full_codec_exactly() {
    let issuer = AccountId::from_bytes([0x11; 20]);
    let holder = AccountId::from_bytes([0x22; 20]);
    let usd = Currency::from_iso("USD").unwrap();

    for (mantissa, exp, neg) in [
        (123_456u64, -3i32, false),
        (500_000u64, -2i32, true),
        (1_000_000_000_000_000u64, -10i32, false),
        (1_000_000_000_000_001u64, -1i32, false),
        (1_000_000_000_000_001u64, -1i32, true),
    ] {
        let mut rs = STObject::new();
        rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs.set_u32(sf::FLAGS, 0x0010_0000).unwrap();
        rs.set_u64(sf::LOW_NODE, 7).unwrap();
        rs.set_h256(sf::PREVIOUS_TXN_ID, Hash256::from_bytes([0xAA; 32]))
            .unwrap();
        rs.set_amount(
            sf::BALANCE,
            STAmount::iou_from_u64(mantissa, exp, neg, usd, issuer).unwrap(),
        )
        .unwrap();
        rs.set_amount(
            sf::LOW_LIMIT,
            STAmount::iou_from_u64(1000, 0, false, usd, issuer).unwrap(),
        )
        .unwrap();
        rs.set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(usd, holder).unwrap())
            .unwrap();

        let raw = serialize(&rs).unwrap();
        let fast = fast_extract_gateway_line_contribution(&raw, issuer)
            .expect("fast scanner should handle standard RippleState")
            .expect("non-zero balance should produce contribution");
        let slow = extract_gateway_line_contribution(&rs, issuer)
            .expect("slow extractor should produce contribution");
        assert_eq!(fast.peer, slow.peer);
        assert_eq!(fast.currency, slow.currency);
        assert_eq!(fast.acct_bal_val.to_bits(), slow.acct_bal_val.to_bits());
    }

    // Non-RippleState (Offer) is skipped cleanly by fast scanner with Some(None).
    let mut offer = STObject::new();
    offer
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
        .unwrap();
    offer.set_account(sf::ACCOUNT, issuer).unwrap();
    let raw_offer = serialize(&offer).unwrap();
    assert!(fast_extract_gateway_line_contribution(&raw_offer, issuer)
        .expect("Offer should return Some(None)")
        .is_none());
}

#[test]
fn fast_directory_node_scanner_and_incremental_gateway_cache_work() {
    let issuer = AccountId::from_bytes([0x44; 20]);
    let holder1 = AccountId::from_bytes([0x55; 20]);
    let holder2 = AccountId::from_bytes([0x66; 20]);
    let usd = Currency::from_iso("USD").unwrap();

    // 1. Verify fast_parse_directory_node matches full codec.
    let k1 = Hash256::from_bytes([0xA1; 32]);
    let k2 = Hash256::from_bytes([0xA2; 32]);
    let mut dir = STObject::new();
    dir.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        LedgerEntryType::DirectoryNode.as_u16(),
    )
    .unwrap();
    dir.set_u64(sf::INDEX_NEXT, 9).unwrap();
    dir.set_h256(sf::ROOT_INDEX, Hash256::from_bytes([0x01; 32]))
        .unwrap();
    dir.set_account(sf::OWNER, issuer).unwrap();
    dir.set_vector256(sf::INDEXES, vec![k1, k2]).unwrap();
    let raw_dir = serialize(&dir).unwrap();
    let (next_opt, indexes_raw) =
        fast_parse_directory_node(&raw_dir).expect("fast directory scanner should succeed");
    assert_eq!(next_opt, Some(9));
    assert_eq!(indexes_raw.len(), 64);
    assert_eq!(&indexes_raw[0..32], k1.as_bytes());
    assert_eq!(&indexes_raw[32..64], k2.as_bytes());

    // 2. Seed incremental cache at h0 with k1 (issuer owes holder1 100 USD).
    let h0 = [0x10; 32];
    let h1 = [0x11; 32];
    let h_gap = [0x99; 32];
    let mut initial = BTreeMap::new();
    initial.insert(
        k1,
        GatewayLineContribution {
            peer: holder1,
            currency: "USD".to_owned(),
            acct_bal_val: -100.0,
            frozen: false,
        },
    );
    gateway_incremental_cache()
        .write()
        .unwrap()
        .upsert(IncrementalGatewayEntry {
            account: issuer,
            ledger_hash: h0,
            lines: initial,
        });

    // Build ledger delta h0 -> h1: delete k1, create k2 (issuer owes holder2 250 USD).
    let mut rs2 = STObject::new();
    rs2.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
        .unwrap();
    rs2.set_amount(
        sf::BALANCE,
        STAmount::iou_from_u64(250, 0, true, usd, issuer).unwrap(),
    )
    .unwrap();
    rs2.set_amount(
        sf::LOW_LIMIT,
        STAmount::iou_from_u64(1000, 0, false, usd, issuer).unwrap(),
    )
    .unwrap();
    rs2.set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(usd, holder2).unwrap())
        .unwrap();
    record_gateway_ledger_delta(
        h0,
        h1,
        &[
            (*k1.as_bytes(), None),
            (*k2.as_bytes(), Some(serialize(&rs2).unwrap())),
        ],
    );

    let hw = HashSet::new();
    let res = try_incremental_gateway_balances(issuer, h1, &hw)
        .expect("incremental cache should advance h0 -> h1");
    assert_eq!(res["obligations"]["USD"], "250");

    // With holder2 as hotwallet, obligations disappears and moves to balances without rescan.
    let mut hw2 = HashSet::new();
    hw2.insert(holder2);
    let res_hw = try_incremental_gateway_balances(issuer, h1, &hw2)
        .expect("hotwallet query should reuse same cached entry");
    assert!(res_hw.get("obligations").is_none());
    assert_eq!(res_hw["balances"][holder2.to_base58()][0]["value"], "250");

    // Discontinuous ledger hash returns None (forces full rescan).
    assert!(try_incremental_gateway_balances(issuer, h_gap, &hw).is_none());
}

#[test]
fn gateway_balances_separates_issuer_frozen_balances() {
    let issuer = AccountId([0x21; 20]);
    let holder_frozen_low = AccountId([0x22; 20]);
    let holder_frozen_high = AccountId([0x10; 20]);
    let holder_peer_froze = AccountId([0x23; 20]);
    let btc = Currency::from_iso("BTC").unwrap();

    // 1. Issuer is low account, issuer sets lsfLowFreeze -> goes to frozen_balances.
    let mut rs_low = STObject::new();
    rs_low
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
        .unwrap();
    rs_low.set_u32(sf::FLAGS, LSF_LOW_FREEZE).unwrap();
    rs_low
        .set_amount(
            sf::BALANCE,
            STAmount::iou_from_u64(125, -1, true, btc, issuer).unwrap(),
        )
        .unwrap();
    rs_low
        .set_amount(sf::LOW_LIMIT, STAmount::zero_iou(btc, issuer).unwrap())
        .unwrap();
    rs_low
        .set_amount(
            sf::HIGH_LIMIT,
            STAmount::iou_from_u64(100, 0, false, btc, holder_frozen_low).unwrap(),
        )
        .unwrap();
    let raw_low = serialize(&rs_low).unwrap();
    let fast_low = fast_extract_gateway_line_contribution(&raw_low, issuer)
        .unwrap()
        .unwrap();
    let slow_low = extract_gateway_line_contribution(&rs_low, issuer).unwrap();
    assert!(fast_low.frozen && slow_low.frozen);
    assert_eq!(fast_low.acct_bal_val, slow_low.acct_bal_val);

    // 2. Issuer is high account, issuer sets lsfHighFreeze -> goes to frozen_balances.
    let mut rs_high = STObject::new();
    rs_high
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
        .unwrap();
    rs_high.set_u32(sf::FLAGS, LSF_HIGH_FREEZE).unwrap();
    rs_high
        .set_amount(
            sf::BALANCE,
            STAmount::iou_from_u64(50, -1, false, btc, issuer).unwrap(),
        )
        .unwrap();
    rs_high
        .set_amount(
            sf::LOW_LIMIT,
            STAmount::iou_from_u64(100, 0, false, btc, holder_frozen_high).unwrap(),
        )
        .unwrap();
    rs_high
        .set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(btc, issuer).unwrap())
        .unwrap();
    let raw_high = serialize(&rs_high).unwrap();
    let fast_high = fast_extract_gateway_line_contribution(&raw_high, issuer)
        .unwrap()
        .unwrap();
    assert!(fast_high.frozen);

    // 3. Issuer is low account, counterparty sets lsfHighFreeze -> stays in obligations.
    let mut rs_peer = STObject::new();
    rs_peer
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
        .unwrap();
    rs_peer.set_u32(sf::FLAGS, LSF_HIGH_FREEZE).unwrap();
    rs_peer
        .set_amount(
            sf::BALANCE,
            STAmount::iou_from_u64(300, 0, true, btc, issuer).unwrap(),
        )
        .unwrap();
    rs_peer
        .set_amount(sf::LOW_LIMIT, STAmount::zero_iou(btc, issuer).unwrap())
        .unwrap();
    rs_peer
        .set_amount(
            sf::HIGH_LIMIT,
            STAmount::iou_from_u64(1000, 0, false, btc, holder_peer_froze).unwrap(),
        )
        .unwrap();
    let raw_peer = serialize(&rs_peer).unwrap();
    let fast_peer = fast_extract_gateway_line_contribution(&raw_peer, issuer)
        .unwrap()
        .unwrap();
    assert!(!fast_peer.frozen);

    let mut acc = GatewayBalancesAcc::default();
    let empty_hw = HashSet::new();
    apply_gateway_contribution(fast_low, &empty_hw, &mut acc);
    apply_gateway_contribution(fast_high, &empty_hw, &mut acc);
    apply_gateway_contribution(fast_peer, &empty_hw, &mut acc);
    let res = finish_gateway_balances(issuer, acc);
    assert_eq!(res["obligations"]["BTC"], "300");
    assert_eq!(
        res["frozen_balances"][holder_frozen_low.to_base58()][0]["value"],
        "12.5"
    );
    assert_eq!(
        res["frozen_balances"][holder_frozen_high.to_base58()][0]["value"],
        "5"
    );

    // 4. Hotwallet takes precedence over frozen_balances (matches rippled GatewayBalances.cpp).
    let mut hw = HashSet::new();
    hw.insert(holder_frozen_low);
    let mut acc_hw = GatewayBalancesAcc::default();
    apply_gateway_contribution(slow_low, &hw, &mut acc_hw);
    let res_hw = finish_gateway_balances(issuer, acc_hw);
    assert!(res_hw.get("frozen_balances").is_none());
    assert_eq!(
        res_hw["balances"][holder_frozen_low.to_base58()][0]["value"],
        "12.5"
    );
}

#[test]
fn random_rpc_returns_64_char_uppercase_hex() {
    let r1 = random_rpc().unwrap();
    let r2 = random_rpc().unwrap();
    assert_eq!(r1["status"], "success");
    let s1 = r1["random"].as_str().unwrap();
    let s2 = r2["random"].as_str().unwrap();
    assert_eq!(s1.len(), 64);
    assert!(s1
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b)));
    assert_ne!(s1, s2);
}

#[test]
fn vault_info_missing_returns_entry_not_found_98() {
    let state_map = SHAMap::new(SHAMapKind::State);
    let header = LedgerHeader {
        ledger_seq: 10,
        ..LedgerHeader::default()
    };
    let view = OpenView::from_maps(
        header.clone(),
        state_map,
        SHAMap::new(SHAMapKind::TransactionWithMeta),
        Rules::default(),
        FeeSettings::default(),
        true,
    );
    let err = run_niche_on_view(
        "vault_info",
        &view,
        &header,
        false,
        true,
        &json!({ "vault_id": Hash256::from_bytes([0x01; 32]).to_string() }),
    )
    .unwrap_err();
    assert_eq!(err.error, "entryNotFound");
    assert_eq!(err.code, Some(98));
}

#[test]
fn vault_info_rejects_non_vault_ledger_entry_by_raw_vault_id() {
    let acct = AccountId::from_bytes([0x42; 20]);
    let sle = create_account_root(acct, 100_000_000, 1).unwrap();
    let acct_keylet = Keylet::account(&acct);

    let mut state_map = SHAMap::new(SHAMapKind::State);
    state_map
        .put(*acct_keylet.key.as_bytes(), serialize(&sle).unwrap())
        .unwrap();
    let header = LedgerHeader {
        ledger_seq: 11,
        ..LedgerHeader::default()
    };
    let view = OpenView::from_maps(
        header.clone(),
        state_map,
        SHAMap::new(SHAMapKind::TransactionWithMeta),
        Rules::default(),
        FeeSettings::default(),
        true,
    );

    let err = run_niche_on_view(
        "vault_info",
        &view,
        &header,
        false,
        true,
        &json!({ "vault_id": acct_keylet.key.to_string() }),
    )
    .unwrap_err();
    assert_eq!(err.error, "entryNotFound");
    assert_eq!(err.code, Some(98));
}

#[test]
fn open_view_gateway_balances_and_account_currencies_fail_closed_on_scan_limit() {
    let gw = AccountId::from_bytes([0x51; 20]);
    let peer1 = AccountId::from_bytes([0x52; 20]);
    let peer2 = AccountId::from_bytes([0x53; 20]);
    let usd = Currency::from_iso("USD").unwrap();

    let mut state_map = SHAMap::new(SHAMapKind::State);
    for acct in [gw, peer1, peer2] {
        let sle = create_account_root(acct, 100_000_000, 1).unwrap();
        state_map
            .put(
                *Keylet::account(&acct).key.as_bytes(),
                serialize(&sle).unwrap(),
            )
            .unwrap();
    }

    let mut line_keys = Vec::new();
    for peer in [peer1, peer2] {
        let kl = Keylet::ripple_state(&gw, &peer, &usd);
        let (low, high) = if gw.0 < peer.0 {
            (gw, peer)
        } else {
            (peer, gw)
        };
        let mut rs = STObject::new();
        rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs.set_amount(
            sf::BALANCE,
            STAmount::parse_iou_str(if low == gw { "-10" } else { "10" }, usd, gw).unwrap(),
        )
        .unwrap();
        rs.set_amount(
            sf::LOW_LIMIT,
            STAmount::parse_iou_str("1000", usd, low).unwrap(),
        )
        .unwrap();
        rs.set_amount(
            sf::HIGH_LIMIT,
            STAmount::parse_iou_str("1000", usd, high).unwrap(),
        )
        .unwrap();
        state_map
            .put(*kl.key.as_bytes(), serialize(&rs).unwrap())
            .unwrap();
        line_keys.push(kl.key);
    }

    let mut dir = STObject::new();
    dir.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        LedgerEntryType::DirectoryNode.as_u16(),
    )
    .unwrap();
    dir.set_account(sf::OWNER, gw).unwrap();
    dir.set_vector256(sf::INDEXES, line_keys).unwrap();
    state_map
        .put(
            *Keylet::owner_dir(&gw).key.as_bytes(),
            serialize(&dir).unwrap(),
        )
        .unwrap();

    let header = LedgerHeader {
        ledger_seq: 12,
        ..LedgerHeader::default()
    };
    let view = OpenView::from_maps(
        header,
        state_map,
        SHAMap::new(SHAMapKind::TransactionWithMeta),
        Rules::default(),
        FeeSettings::default(),
        true,
    );
    let params = json!({ "account": gw.to_base58() });

    // Within limit (2 entries) succeeds.
    let gb_ok = super::gateway_balances::gateway_balances_with_limit(&view, &params, 2).unwrap();
    assert_eq!(gb_ok["obligations"]["USD"], "20");
    let ac_ok = super::account::account_currencies_with_limit(&view, &params, 2).unwrap();
    assert_eq!(ac_ok["receive_currencies"], json!(["USD"]));

    // Exceeding limit (1 entry) fails closed with an error instead of silently truncating.
    let gb_err =
        super::gateway_balances::gateway_balances_with_limit(&view, &params, 1).unwrap_err();
    assert_eq!(gb_err.error, "internal");
    let ac_err = super::account::account_currencies_with_limit(&view, &params, 1).unwrap_err();
    assert_eq!(ac_err.error, "internal");
}

#[test]
fn channel_verify_invalid_hex_signature_returns_false_and_non_hex_errors() {
    let (pk, _) = Seed::from_bytes([0x77; 16])
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let ch_id = Hash256::from_bytes([0xAB; 32]);
    let pk_hex = hex::encode_upper(pk.0.as_bytes());

    // Valid hex signature of wrong length ("00") -> Ok(signature_verified: false)
    let short_sig = channel_verify(&json!({
        "channel_id": ch_id.to_string(),
        "amount": "1000",
        "public_key": pk_hex,
        "signature": "00",
    }))
    .unwrap();
    assert_eq!(short_sig["status"], "success");
    assert_eq!(short_sig["signature_verified"], false);

    // Empty signature ("") -> invalidParams (code 31)
    let empty_sig = channel_verify(&json!({
        "channel_id": ch_id.to_string(),
        "amount": "1000",
        "public_key": pk_hex,
        "signature": "",
    }))
    .unwrap_err();
    assert_eq!(empty_sig.error, "invalidParams");
    assert_eq!(empty_sig.code, Some(31));

    // Malformed hex public_key (wrong length) -> publicMalformed (code 62)
    let bad_hex_pk = channel_verify(&json!({
        "channel_id": ch_id.to_string(),
        "amount": "1000",
        "public_key": "0200",
        "signature": "00",
    }))
    .unwrap_err();
    assert_eq!(bad_hex_pk.error, "publicMalformed");
    assert_eq!(bad_hex_pk.code, Some(62));

    // Malformed base58 public_key -> publicMalformed (code 62)
    let bad_b58_pk = channel_verify(&json!({
        "channel_id": ch_id.to_string(),
        "amount": "1000",
        "public_key": "not-a-valid-key",
        "signature": "00",
    }))
    .unwrap_err();
    assert_eq!(bad_b58_pk.error, "publicMalformed");
    assert_eq!(bad_b58_pk.code, Some(62));

    // Valid 33-byte prefix hex public key that is not on curve -> Ok(signature_verified: false)
    let synthetic_pk = format!("02{}", "00".repeat(32));
    let synth = channel_verify(&json!({
        "channel_id": ch_id.to_string(),
        "amount": "1000",
        "public_key": synthetic_pk,
        "signature": "00",
    }))
    .unwrap();
    assert_eq!(synth["status"], "success");
    assert_eq!(synth["signature_verified"], false);

    // Non-hex signature -> invalidParams
    let non_hex = channel_verify(&json!({
        "channel_id": ch_id.to_string(),
        "amount": "1000",
        "public_key": pk_hex,
        "signature": "ZZZZ",
    }))
    .unwrap_err();
    assert_eq!(non_hex.error, "invalidParams");
}

#[test]
fn account_channels_paginates_with_marker() {
    let alice = AccountId::from_bytes([0x41; 20]);
    let bob = AccountId::from_bytes([0x42; 20]);
    let (pk, _) = Seed::from_bytes([0x12; 16])
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let mut state_map = SHAMap::new(SHAMapKind::State);

    let acct_sle = create_account_root(alice, 100_000_000, 1).unwrap();
    state_map
        .put(
            *Keylet::account(&alice).key.as_bytes(),
            serialize(&acct_sle).unwrap(),
        )
        .unwrap();

    // Put 2 non-channel entries followed by 4 PayChannels in Alice's owner directory.
    let mut dir_keys = Vec::new();
    for i in 0u8..2 {
        let mut ticket = STObject::new();
        ticket
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Ticket.as_u16())
            .unwrap();
        ticket.set_account(sf::ACCOUNT, alice).unwrap();
        let key = Hash256::from_bytes([0xA0 + i; 32]);
        state_map
            .put(*key.as_bytes(), serialize(&ticket).unwrap())
            .unwrap();
        dir_keys.push(key);
    }
    let mut expected_ids = Vec::new();
    for i in 0u8..4 {
        let mut ch = STObject::new();
        ch.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::PayChannel.as_u16())
            .unwrap();
        ch.set_account(sf::ACCOUNT, alice).unwrap();
        ch.set_account(sf::DESTINATION, bob).unwrap();
        ch.set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        ch.set_amount(sf::BALANCE, STAmount::xrp(0).unwrap())
            .unwrap();
        ch.set_vl(sf::PUBLIC_KEY, pk.0.as_bytes().to_vec()).unwrap();
        ch.set_u32(sf::SETTLE_DELAY, 3600).unwrap();
        let key = Hash256::from_bytes([0xB0 + i; 32]);
        state_map
            .put(*key.as_bytes(), serialize(&ch).unwrap())
            .unwrap();
        dir_keys.push(key);
        expected_ids.push(key.to_string());
    }

    let root_dir = Keylet::owner_dir(&alice).key;
    // Split across 2 directory pages: page 0 holds [ticket0, ticket1, ch0, ch1] with IndexNext=1,
    // page 1 holds [ch2, ch3] so pagination crosses a page boundary.
    let mut dir_p0 = STObject::new();
    dir_p0
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
    dir_p0.set_h256(sf::ROOT_INDEX, root_dir).unwrap();
    dir_p0
        .set_vector256(sf::INDEXES, dir_keys[..4].to_vec())
        .unwrap();
    dir_p0.set_u64(sf::INDEX_NEXT, 1).unwrap();
    state_map
        .put(*root_dir.as_bytes(), serialize(&dir_p0).unwrap())
        .unwrap();

    let page1_kl = Keylet::page(root_dir, 1).key;
    let mut dir_p1 = STObject::new();
    dir_p1
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
    dir_p1.set_h256(sf::ROOT_INDEX, root_dir).unwrap();
    dir_p1
        .set_vector256(sf::INDEXES, dir_keys[4..].to_vec())
        .unwrap();
    state_map
        .put(*page1_kl.as_bytes(), serialize(&dir_p1).unwrap())
        .unwrap();

    let header = LedgerHeader {
        ledger_seq: 55,
        ..LedgerHeader::default()
    };
    let view = OpenView::from_maps(
        header.clone(),
        state_map,
        SHAMap::new(SHAMapKind::TransactionWithMeta),
        Rules::default(),
        FeeSettings::default(),
        true,
    );

    // Page 1: limit = 2 -> returns first 2 channels + marker
    let p1 = run_niche_on_view(
        "account_channels",
        &view,
        &header,
        false,
        true,
        &json!({ "account": alice.to_base58(), "limit": 2 }),
    )
    .unwrap();
    assert_eq!(p1["limit"], 2);
    let c1 = p1["channels"].as_array().unwrap();
    assert_eq!(c1.len(), 2);
    let marker = p1["marker"].as_str().expect("page 1 must emit marker");

    // Page 2: with marker, limit = 2 -> returns remaining 2 channels, no marker
    let p2 = run_niche_on_view(
        "account_channels",
        &view,
        &header,
        false,
        true,
        &json!({ "account": alice.to_base58(), "limit": 2, "marker": marker }),
    )
    .unwrap();
    let c2 = p2["channels"].as_array().unwrap();
    assert_eq!(c2.len(), 2);
    assert!(p2.get("marker").is_none());

    let collected: Vec<String> = c1
        .iter()
        .chain(c2.iter())
        .map(|c| c["channel_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(collected, expected_ids);
    assert!(
        marker.ends_with(",1"),
        "marker should point to page 1: {marker}"
    );

    // Invalid marker is rejected with invalidParams
    let bad_marker = run_niche_on_view(
        "account_channels",
        &view,
        &header,
        false,
        true,
        &json!({
            "account": alice.to_base58(),
            "limit": 2,
            "marker": format!("{},0", Hash256::from_bytes([0xFF; 32])),
        }),
    )
    .unwrap_err();
    assert_eq!(bad_marker.error, "invalidParams");
}

#[test]
fn noripple_check_bounds_directory_scan_on_large_gateway_account() {
    let gateway = AccountId::from_bytes([0x41; 20]);
    let mut state = SHAMap::new(SHAMapKind::State);

    // Gateway account with DefaultRipple enabled (no account-level problem).
    let mut acct = STObject::new();
    acct.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
        .unwrap();
    acct.set_account(sf::ACCOUNT, gateway).unwrap();
    acct.set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
        .unwrap();
    acct.set_u32(sf::SEQUENCE, 1).unwrap();
    acct.set_u32(sf::FLAGS, LSF_DEFAULT_RIPPLE).unwrap();
    state
        .put(Keylet::account(&gateway).key.0, serialize(&acct).unwrap())
        .unwrap();

    // Populate 2,000 RippleState trustlines across directory pages (32 per page).
    // The first 1,999 are properly configured (no_ripple=false for gateway); the
    // 2,000th (far past MAX_SCAN_ENTRIES=400) has no_ripple=true so we can prove
    // noripple_check stops at MAX_SCAN_ENTRIES instead of traversing all 2,000.
    let total_lines = 2_000usize;
    let usd = Currency::from_iso("USD").unwrap();
    let mut line_keys = Vec::with_capacity(total_lines);
    for i in 0..total_lines {
        let mut peer_bytes = [0x90u8; 20];
        peer_bytes[16..20].copy_from_slice(&(i as u32 + 1).to_be_bytes());
        let peer = AccountId::from_bytes(peer_bytes);
        let kl = Keylet::ripple_state(&gateway, &peer, &usd);
        let (low_acct, high_acct, gw_is_low) = if gateway.as_bytes() < peer.as_bytes() {
            (gateway, peer, true)
        } else {
            (peer, gateway, false)
        };
        let mut rs = STObject::new();
        rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs.set_amount(
            sf::LOW_LIMIT,
            STAmount::iou(1_000, 0, usd, low_acct).unwrap(),
        )
        .unwrap();
        rs.set_amount(
            sf::HIGH_LIMIT,
            STAmount::iou(1_000, 0, usd, high_acct).unwrap(),
        )
        .unwrap();
        rs.set_amount(sf::BALANCE, STAmount::iou(0, 0, usd, gateway).unwrap())
            .unwrap();
        let flags = if i == total_lines - 1 {
            if gw_is_low {
                LSF_LOW_NO_RIPPLE
            } else {
                LSF_HIGH_NO_RIPPLE
            }
        } else {
            0u32
        };
        rs.set_u32(sf::FLAGS, flags).unwrap();
        state.put(kl.key.0, serialize(&rs).unwrap()).unwrap();
        line_keys.push(kl.key);
    }

    let root_key = Keylet::owner_dir(&gateway).key;
    let chunks: Vec<&[Hash256]> = line_keys.chunks(32).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let page_idx = idx as u64;
        let page_kl = if page_idx == 0 {
            Keylet::unchecked(root_key)
        } else {
            Keylet::page(root_key, page_idx)
        };
        let mut dir = STObject::new();
        dir.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
        dir.set_h256(sf::ROOT_INDEX, root_key).unwrap();
        dir.set_vector256(sf::INDEXES, chunk.to_vec()).unwrap();
        if idx + 1 < chunks.len() {
            dir.set_u64(sf::INDEX_NEXT, page_idx + 1).unwrap();
        }
        if idx > 0 {
            dir.set_u64(sf::INDEX_PREVIOUS, page_idx - 1).unwrap();
        }
        state.put(page_kl.key.0, serialize(&dir).unwrap()).unwrap();
    }

    let header = LedgerHeader {
        ledger_seq: 60,
        ..LedgerHeader::default()
    };
    let view = OpenView::from_maps(
        header.clone(),
        state,
        SHAMap::new(SHAMapKind::TransactionWithMeta),
        Rules::default(),
        FeeSettings::default(),
        true,
    );

    // 1. Large gateway account exceeding MAX_SCAN_ENTRIES with < limit problems must fail
    // closed with an explicit error rather than silently returning incomplete `problems: []`.
    let err = run_niche_on_view(
        "noripple_check",
        &view,
        &header,
        false,
        true,
        &json!({ "account": gateway.to_base58(), "role": "gateway" }),
    )
    .expect_err("noripple_check must fail closed when scan limit is exceeded");
    assert_eq!(err.error, "internal");
    assert!(
        err.message.contains("scan limit"),
        "expected scan limit error, got: {}",
        err.message
    );

    // 2. When `limit` problems are found within the scan cap (role=user sees no_ripple=false
    // as a problem on every trustline), noripple_check succeeds with `limit` problems.
    let ok = run_niche_on_view(
        "noripple_check",
        &view,
        &header,
        false,
        true,
        &json!({ "account": gateway.to_base58(), "role": "user", "limit": 10 }),
    )
    .unwrap();
    assert_eq!(ok["problems"].as_array().unwrap().len(), 10);
}

#[test]
fn nft_offers_validates_sell_flag_marker_and_seeks_directly_to_offer_node() {
    let nft_id = Hash256::from_bytes([0x55; 32]);
    let alice = AccountId::from_bytes([0x11; 20]);
    let mut state = SHAMap::new(SHAMapKind::State);

    let make_offer = |seed: u8, is_sell: bool, offer_node: u64| -> (Hash256, Vec<u8>) {
        let key = Hash256::from_bytes([seed; 32]);
        let mut sle = STObject::new();
        sle.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::NFTokenOffer.as_u16(),
        )
        .unwrap();
        sle.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
        sle.set_account(sf::OWNER, alice).unwrap();
        sle.set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        sle.set_u32(sf::FLAGS, if is_sell { LSF_SELL_NFTOKEN } else { 0 })
            .unwrap();
        sle.set_u64(sf::NFTOKEN_OFFER_NODE, offer_node).unwrap();
        (key, serialize(&sle).unwrap())
    };

    // Buy offers across page 0 and page 1.
    let (buy_p0, buy_p0_bytes) = make_offer(0xA0, false, 0);
    let (buy_p1_a, buy_p1_a_bytes) = make_offer(0xA1, false, 1);
    let (buy_p1_b, buy_p1_b_bytes) = make_offer(0xA2, false, 1);
    // Sell offer on page 0 of the sell directory.
    let (sell_p0, sell_p0_bytes) = make_offer(0xB0, true, 0);

    for (k, b) in [
        (buy_p0, buy_p0_bytes),
        (buy_p1_a, buy_p1_a_bytes),
        (buy_p1_b, buy_p1_b_bytes),
        (sell_p0, sell_p0_bytes),
    ] {
        state.put(k.0, b).unwrap();
    }

    // Buy directory: page 0 -> page 1.
    let buy_root = Keylet::nft_buys(&nft_id).key;
    let mut buy_dir0 = STObject::new();
    buy_dir0
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
    buy_dir0.set_h256(sf::ROOT_INDEX, buy_root).unwrap();
    buy_dir0.set_vector256(sf::INDEXES, vec![buy_p0]).unwrap();
    buy_dir0.set_u64(sf::INDEX_NEXT, 1).unwrap();
    state
        .put(buy_root.0, serialize(&buy_dir0).unwrap())
        .unwrap();

    let mut buy_dir1 = STObject::new();
    buy_dir1
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
    buy_dir1.set_h256(sf::ROOT_INDEX, buy_root).unwrap();
    buy_dir1
        .set_vector256(sf::INDEXES, vec![buy_p1_a, buy_p1_b])
        .unwrap();
    buy_dir1.set_u64(sf::INDEX_PREVIOUS, 0).unwrap();
    state
        .put(
            Keylet::page(buy_root, 1).key.0,
            serialize(&buy_dir1).unwrap(),
        )
        .unwrap();

    // Sell directory: page 0.
    let sell_root = Keylet::nft_sells(&nft_id).key;
    let mut sell_dir0 = STObject::new();
    sell_dir0
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
    sell_dir0.set_h256(sf::ROOT_INDEX, sell_root).unwrap();
    sell_dir0.set_vector256(sf::INDEXES, vec![sell_p0]).unwrap();
    state
        .put(sell_root.0, serialize(&sell_dir0).unwrap())
        .unwrap();

    let header = LedgerHeader {
        ledger_seq: 61,
        ..LedgerHeader::default()
    };
    let view = OpenView::from_maps(
        header.clone(),
        state,
        SHAMap::new(SHAMapKind::TransactionWithMeta),
        Rules::default(),
        FeeSettings::default(),
        true,
    );

    // 1. Passing a sell offer as marker to nft_buy_offers must fail with invalidParams.
    let err_buy = run_niche_on_view(
        "nft_buy_offers",
        &view,
        &header,
        false,
        true,
        &json!({
            "nft_id": nft_id.to_string(),
            "marker": sell_p0.to_string(),
        }),
    )
    .unwrap_err();
    assert_eq!(err_buy.error, "invalidParams");

    // 2. Passing a buy offer as marker to nft_sell_offers must fail with invalidParams.
    let err_sell = run_niche_on_view(
        "nft_sell_offers",
        &view,
        &header,
        false,
        true,
        &json!({
            "nft_id": nft_id.to_string(),
            "marker": buy_p0.to_string(),
        }),
    )
    .unwrap_err();
    assert_eq!(err_sell.error, "invalidParams");

    // 3. Resuming from a page-1 marker seeks directly to NFTokenOfferNode=1 and returns only page-1 offers.
    let resumed = run_niche_on_view(
        "nft_buy_offers",
        &view,
        &header,
        false,
        true,
        &json!({
            "nft_id": nft_id.to_string(),
            "marker": buy_p1_a.to_string(),
        }),
    )
    .unwrap();
    let ids: Vec<&str> = resumed["offers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["nft_offer_index"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![buy_p1_a.to_string(), buy_p1_b.to_string()]);
}

#[test]
fn directory_scan_gate_rejects_all_nine_public_scan_rpcs_with_too_busy() {
    use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};

    let acct = AccountId([0x41u8; 20]);
    let acct_b58 = acct.to_base58();
    let header = LedgerHeader {
        ledger_seq: 100,
        ..LedgerHeader::default()
    };
    let view = OpenView::from_maps(
        header.clone(),
        SHAMap::new(SHAMapKind::State),
        SHAMap::new(SHAMapKind::TransactionWithMeta),
        Rules::default(),
        FeeSettings::default(),
        true,
    );

    // Saturate the global DirectoryScanGate.
    let mut permits = Vec::new();
    while let Ok(p) = super::try_acquire_directory_scan_permit() {
        permits.push(p);
    }
    assert_eq!(permits.len(), super::MAX_CONCURRENT_DIRECTORY_SCANS);

    // 1-2: history.rs current-ledger view scans (account_objects, account_lines)
    let err_objs =
        crate::rpc::history::account_objects_from_view(&view, &json!({ "account": &acct_b58 }))
            .expect_err("account_objects_from_view must reject with tooBusy");
    assert_eq!(err_objs.error, "tooBusy");

    let err_lines =
        crate::rpc::history::account_lines_from_view(&view, &json!({ "account": &acct_b58 }))
            .expect_err("account_lines_from_view must reject with tooBusy");
    assert_eq!(err_lines.error, "tooBusy");

    // 3-9: niche directory, NFTokenPage, and batch-oracle scans
    let niche_cases: [(&str, serde_json::Value); 7] = [
        ("account_offers", json!({ "account": &acct_b58 })),
        ("account_channels", json!({ "account": &acct_b58 })),
        ("account_nfts", json!({ "account": &acct_b58 })),
        ("nft_buy_offers", json!({ "nft_id": "0".repeat(64) })),
        ("nft_sell_offers", json!({ "nft_id": "0".repeat(64) })),
        ("nft_info", json!({ "nft_id": "0".repeat(64) })),
        (
            "get_aggregate_price",
            json!({
                "base_asset": "XRP",
                "quote_asset": "USD",
                "oracles": [{ "account": &acct_b58, "oracle_document_id": 1 }],
            }),
        ),
    ];
    for (method, params) in &niche_cases {
        let err = run_niche_on_view(method, &view, &header, true, false, params).expect_err(
            &format!("{method} must reject with tooBusy when gate saturated"),
        );
        assert_eq!(err.error, "tooBusy", "unexpected error for {method}");
    }

    // Releasing one permit lets calls proceed past the gate.
    permits.pop();
    let err_after =
        crate::rpc::history::account_lines_from_view(&view, &json!({ "account": &acct_b58 }))
            .unwrap_err();
    assert_eq!(
        err_after.error, "actNotFound",
        "releasing a permit must allow account_lines_from_view past DirectoryScanGate"
    );
    drop(permits);
}

#[test]
fn shared_open_view_current_reads_use_read_uncached_for_distinct_oracle_and_state_lookups() {
    use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};

    let header = LedgerHeader {
        ledger_seq: 101,
        ..LedgerHeader::default()
    };
    let view = Arc::new(OpenView::from_maps(
        header.clone(),
        SHAMap::new(SHAMapKind::State),
        SHAMap::new(SHAMapKind::TransactionWithMeta),
        Rules::default(),
        FeeSettings::default(),
        true,
    ));

    // Exercise UncachedReadView, ledger_entry_from_view, account_objects_from_view, and
    // get_aggregate_price (200 distinct oracle keys) against a shared Arc<OpenView>.
    let uncached = super::UncachedReadView(&view);
    for i in 0u8..50 {
        assert!(uncached
            .read(&Keylet::unchecked(Hash256([i; 32])))
            .unwrap()
            .is_none());
    }
    let oracles: Vec<serde_json::Value> = (0u32..200)
        .map(|doc_id| {
            let mut raw = [0u8; 20];
            raw[..4].copy_from_slice(&doc_id.to_be_bytes());
            json!({
                "account": AccountId(raw).to_base58(),
                "oracle_document_id": doc_id,
            })
        })
        .collect();
    let agg_err = run_niche_on_view(
        "get_aggregate_price",
        &view,
        &header,
        true,
        false,
        &json!({
            "base_asset": "XRP",
            "quote_asset": "USD",
            "oracles": oracles,
        }),
    )
    .unwrap_err();
    assert_eq!(agg_err.error, "objectNotFound");

    let acct_b58 = AccountId([0x77u8; 20]).to_base58();
    let le_err =
        crate::rpc::history::ledger_entry_from_view(&view, &json!({ "account_root": &acct_b58 }))
            .unwrap_err();
    assert_eq!(le_err.error, "entryNotFound");

    let ao_err =
        crate::rpc::history::account_objects_from_view(&view, &json!({ "account": &acct_b58 }))
            .unwrap_err();
    assert_eq!(ao_err.error, "actNotFound");
}
