//! Comprehensive differential, edge-case, and invariant tests for M7 Group B
//! (7 specialized XRPL transactors): `NFTokenMint`, `NFTokenBurn`,
//! `NFTokenCreateOffer`, `NFTokenCancelOffer`, `NFTokenAcceptOffer`,
//! `NFTokenModify`, and `Clawback`, plus `NFTokenPage` helpers.

use xrpl_codec::{
    sf, sign_transaction, Currency, Hash192, LedgerEntryType, STAmount, STObject, TransactionType,
    K_MAX_MP_TOKEN_AMOUNT,
};
use xrpl_crypto::{AccountId, Hash256, KeyType, PublicKey, SecretKey, Seed};
use xrpl_tx_engine::flags::{
    ApplyFlags, ASF_ALLOW_TRUST_LINE_CLAWBACK, ASF_AUTHORIZED_NFTOKEN_MINTER,
    ASF_DISALLOW_INCOMING_NFTOKEN_OFFER, ASF_GLOBAL_FREEZE, ASF_NO_FREEZE, ASF_REQUIRE_AUTH,
    LSF_HIGH_DEEP_FREEZE, LSF_MPT_AUTHORIZED, LSF_MPT_CAN_CLAWBACK, LSF_MPT_LOCKED,
    LSF_NFTOKEN_BUY_OFFERS, LSF_NFTOKEN_SELL_OFFERS, TF_BURNABLE, TF_FULLY_CANONICAL_SIG,
    TF_MUTABLE, TF_ONLY_XRP, TF_SELL_NFTOKEN, TF_SET_DEEP_FREEZE, TF_SET_FREEZE, TF_SET_F_AUTH,
    TF_TRANSFERABLE, TF_TRUST_LINE,
};
use xrpl_tx_engine::tx::nftoken::{
    ciphered_taxon, compare_tokens, create_nftoken_id, find_token, insert_token, locate_page,
    nft_get_flags, nft_get_issuer, nft_get_sequence, nft_get_taxon, nft_get_transfer_fee,
    remove_token, K_FLAG_BURNABLE, K_FLAG_MUTABLE, K_FLAG_ONLY_XRP, K_FLAG_TRANSFERABLE,
};
use xrpl_tx_engine::{
    account_holds, apply_transaction, create_account_root, feature_ids, read_account, ApplyResult,
    FeeSettings, FreezeHandling, Keylet, OpenView, ReadView, Rules, Sandbox, SpendableHandling,
    QUALITY_ONE, TER,
};

const XRP: u64 = 1_000_000;
const BASE_FEE: u64 = 10;

fn keypair(byte: u8, key_type: KeyType) -> (PublicKey, SecretKey, AccountId) {
    let seed = Seed::from_bytes([byte; 16]);
    let (apk, ask) = seed.derive_account_keypair(key_type).unwrap();
    let acct = apk.account_id();
    (apk.0, ask.as_secret_key().clone(), acct)
}

fn usd() -> Currency {
    Currency::from_iso("USD").unwrap()
}

fn iou(val: i128, exp: i32, cur: Currency, iss: AccountId) -> STAmount {
    STAmount::iou(val, exp, cur, iss).unwrap()
}

fn setup_ledger(accounts: &[(AccountId, u64, u32)], rules: Rules) -> OpenView {
    let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
    let mut total_drops = 0u64;
    for &(acct, bal, seq) in accounts {
        let sle = create_account_root(acct, bal, seq).unwrap();
        view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        total_drops += bal;
    }
    view.header_mut().drops = total_drops;
    view.header_mut().ledger_seq = 10;
    view.header_mut().parent_close_time = 1000;
    view.header_mut().close_time = 1010;
    view
}

fn base_tx(tt: TransactionType, acct: AccountId, seq: u32, fee: u64) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    tx.set_account(sf::ACCOUNT, acct).unwrap();
    tx.set_u32(sf::SEQUENCE, seq).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(fee).unwrap()).unwrap();
    tx
}

fn sign_tx(mut tx: STObject, pk: &PublicKey, sk: &SecretKey) -> STObject {
    sign_transaction(&mut tx, pk, sk).unwrap();
    tx
}

fn apply_signed(view: &mut OpenView, tx: STObject, pk: &PublicKey, sk: &SecretKey) -> ApplyResult {
    apply_transaction(view, sign_tx(tx, pk, sk), ApplyFlags::NONE).unwrap()
}

fn xrp_drops(view: &OpenView, acct: &AccountId) -> u64 {
    match read_account(view, acct)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
    {
        STAmount::Xrp { drops, .. } => drops,
        _ => panic!("expected XRP"),
    }
}

fn owner_count(view: &OpenView, acct: &AccountId) -> u32 {
    read_account(view, acct)
        .unwrap()
        .unwrap()
        .get_u32(&sf::OWNER_COUNT)
        .unwrap_or(0)
}

fn acct_seq(view: &OpenView, acct: &AccountId) -> u32 {
    read_account(view, acct)
        .unwrap()
        .unwrap()
        .get_u32(&sf::SEQUENCE)
        .unwrap()
}

fn set_account_flag(
    view: &mut OpenView,
    acct: AccountId,
    pk: &PublicKey,
    sk: &SecretKey,
    asf: u32,
) {
    let seq = acct_seq(view, &acct);
    let mut tx = base_tx(TransactionType::AccountSet, acct, seq, BASE_FEE);
    tx.set_u32(sf::SET_FLAG, asf).unwrap();
    assert_eq!(apply_signed(view, tx, pk, sk).ter, TER::TesSuccess);
}

fn set_trustline(
    view: &mut OpenView,
    acct: AccountId,
    pk: &PublicKey,
    sk: &SecretKey,
    limit: STAmount,
    flags: u32,
) {
    let seq = acct_seq(view, &acct);
    let mut tx = base_tx(TransactionType::TrustSet, acct, seq, BASE_FEE);
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | flags)
        .unwrap();
    tx.set_amount(sf::LIMIT_AMOUNT, limit).unwrap();
    assert_eq!(apply_signed(view, tx, pk, sk).ter, TER::TesSuccess);
}

fn pay(
    view: &mut OpenView,
    src: AccountId,
    pk: &PublicKey,
    sk: &SecretKey,
    dst: AccountId,
    amount: STAmount,
) {
    let seq = acct_seq(view, &src);
    let mut tx = base_tx(TransactionType::Payment, src, seq, BASE_FEE);
    tx.set_account(sf::DESTINATION, dst).unwrap();
    tx.set_amount(sf::AMOUNT, amount).unwrap();
    assert_eq!(apply_signed(view, tx, pk, sk).ter, TER::TesSuccess);
}

fn collect_all_nft_pages(view: &dyn ReadView, owner: &AccountId) -> Vec<(Hash256, STObject)> {
    let mut pages = Vec::new();
    let min = Keylet::nftoken_page_min(owner).key;
    let max = Keylet::nftoken_page_max(owner).key;
    let mut cursor = min;
    let mut limit_bytes = max.0;
    for b in limit_bytes.iter_mut().rev() {
        let (next, ov) = b.overflowing_add(1);
        *b = next;
        if !ov {
            break;
        }
    }
    let limit = Hash256(limit_bytes);
    while let Some(k) = view.succ(&cursor, Some(&limit)) {
        if let Some(sle) = view
            .read(&Keylet::new(k, LedgerEntryType::NFTokenPage))
            .unwrap()
        {
            pages.push((k, sle));
        }
        cursor = k;
    }
    pages
}

// ============================================================================
// 1. NFTokenID & NFTokenPage Splitting / Merging / Retention
// ============================================================================

#[test]
fn nftoken_id_lcg_cipher_and_page_splitting_merging_32_plus() {
    let (apk, ask, alice) = keypair(1, KeyType::Ed25519);
    let rules = Rules::mainnet_defaults();
    let mut view = setup_ledger(&[(alice, 1000 * XRP, 1)], rules.clone());

    // 1. NFTokenID layout and LCG taxon cipher roundtrip.
    let taxon = 0x1234_5678u32;
    let token_seq = 42u32;
    let expected_cipher = taxon ^ (384_160_001u32.wrapping_mul(42).wrapping_add(2459));
    assert_eq!(ciphered_taxon(42, taxon), expected_cipher);

    let id = create_nftoken_id(
        K_FLAG_BURNABLE | K_FLAG_TRANSFERABLE,
        1250,
        &alice,
        taxon,
        token_seq,
    );
    assert_eq!(nft_get_flags(&id), K_FLAG_BURNABLE | K_FLAG_TRANSFERABLE);
    assert_eq!(nft_get_transfer_fee(&id), 1250);
    assert_eq!(nft_get_issuer(&id), alice);
    assert_eq!(nft_get_taxon(&id), taxon);
    assert_eq!(nft_get_sequence(&id), token_seq);

    // compare_tokens orders by low 96 bits first, then full 256 bits.
    let mut a_bytes = [0u8; 32];
    a_bytes[0] = 0xFF;
    a_bytes[31] = 0x01;
    let mut b_bytes = [0u8; 32];
    b_bytes[0] = 0x00;
    b_bytes[31] = 0x02;
    assert_eq!(
        compare_tokens(&Hash256(a_bytes), &Hash256(b_bytes)),
        core::cmp::Ordering::Less
    );

    // 2. Mint 70 NFTokens with the same taxon -> triggers page splits across >= 3 pages.
    let mut minted_ids = Vec::new();
    for i in 0..70u32 {
        let seq = acct_seq(&view, &alice);
        let mut tx = base_tx(TransactionType::NFTokenMint, alice, seq, BASE_FEE);
        tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_BURNABLE)
            .unwrap();
        tx.set_u32(sf::NFTOKEN_TAXON, 777).unwrap();
        let res = apply_signed(&mut view, tx, &apk, &ask);
        assert_eq!(res.ter, TER::TesSuccess);
        let expected_id = create_nftoken_id(K_FLAG_BURNABLE, 0, &alice, 777, i + 1);
        assert!(find_token(&view, &alice, &expected_id).unwrap().is_some());
        minted_ids.push(expected_id);
    }

    let pages = collect_all_nft_pages(&view, &alice);
    assert!(pages.len() >= 3, "70 tokens must span >= 3 pages");
    assert_eq!(owner_count(&view, &alice), pages.len() as u32);
    // Final page must have 0xFF..FF low 96 bits.
    assert_eq!(
        pages.last().unwrap().0,
        Keylet::nftoken_page_max(&alice).key
    );
    // Verify doubly-linked chain & sorted invariants.
    for (idx, (k, sle)) in pages.iter().enumerate() {
        let arr = sle.get_array(&sf::NFTOKENS).unwrap();
        assert!(!arr.is_empty() && arr.len() <= 32);
        if idx == 0 {
            assert!(!sle.contains(&sf::PREVIOUS_PAGE_MIN));
        } else {
            assert_eq!(sle.get_h256(&sf::PREVIOUS_PAGE_MIN), Some(pages[idx - 1].0));
        }
        if idx + 1 == pages.len() {
            assert!(!sle.contains(&sf::NEXT_PAGE_MIN));
        } else {
            assert_eq!(sle.get_h256(&sf::NEXT_PAGE_MIN), Some(pages[idx + 1].0));
        }
        let _ = k;
    }

    // 3. Burn all tokens on the final page + merge pages + verify nftokenPageMax retention.
    let last_page_tokens: Vec<Hash256> = pages
        .last()
        .unwrap()
        .1
        .get_array(&sf::NFTOKENS)
        .unwrap()
        .iter()
        .map(|(_, o)| o.get_h256(&sf::NFTOKEN_ID).unwrap())
        .collect();
    for tid in last_page_tokens {
        let seq = acct_seq(&view, &alice);
        let mut tx = base_tx(TransactionType::NFTokenBurn, alice, seq, BASE_FEE);
        tx.set_h256(sf::NFTOKEN_ID, tid).unwrap();
        assert_eq!(apply_signed(&mut view, tx, &apk, &ask).ter, TER::TesSuccess);
    }

    let pages_after_last_burn = collect_all_nft_pages(&view, &alice);
    assert_eq!(
        pages_after_last_burn.last().unwrap().0,
        Keylet::nftoken_page_max(&alice).key,
        "fixNFTokenPageLinks retains nftokenPageMax by moving prev into final page"
    );
    assert_eq!(
        owner_count(&view, &alice),
        pages_after_last_burn.len() as u32
    );

    // Burn all remaining tokens -> final page disappears cleanly, ownerCount == 0.
    for tid in minted_ids {
        if find_token(&view, &alice, &tid).unwrap().is_some() {
            let seq = acct_seq(&view, &alice);
            let mut tx = base_tx(TransactionType::NFTokenBurn, alice, seq, BASE_FEE);
            tx.set_h256(sf::NFTOKEN_ID, tid).unwrap();
            assert_eq!(apply_signed(&mut view, tx, &apk, &ask).ter, TER::TesSuccess);
        }
    }
    assert!(collect_all_nft_pages(&view, &alice).is_empty());
    assert_eq!(owner_count(&view, &alice), 0);

    // 4. Test 32 identical low-96-bit tokens: 33rd identical fails with TecNoSuitableNftokenPage,
    //    while a token with different low 96 bits splits lopsidedly (32 + 1)!
    let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
    let fixed_low_96 = [0x11u8; 12];
    for i in 0..32u8 {
        let mut raw = [0u8; 32];
        raw[0] = i;
        raw[20..32].copy_from_slice(&fixed_low_96);
        let mut tok = STObject::new();
        tok.set_h256(sf::NFTOKEN_ID, Hash256(raw)).unwrap();
        assert_eq!(insert_token(&mut sb, &alice, tok).unwrap(), TER::TesSuccess);
    }
    let mut raw33 = [0u8; 32];
    raw33[0] = 32;
    raw33[20..32].copy_from_slice(&fixed_low_96);
    let mut tok33 = STObject::new();
    tok33.set_h256(sf::NFTOKEN_ID, Hash256(raw33)).unwrap();
    assert_eq!(
        insert_token(&mut sb, &alice, tok33).unwrap(),
        TER::TecNoSuitableNftokenPage
    );

    // Higher low-96-bit token splits 32 into np and 1 into cp!
    let mut higher_low = [0x22u8; 12];
    higher_low[0] = 0x22;
    let mut raw_hi = [0u8; 32];
    raw_hi[20..32].copy_from_slice(&higher_low);
    let mut tok_hi = STObject::new();
    tok_hi.set_h256(sf::NFTOKEN_ID, Hash256(raw_hi)).unwrap();
    assert_eq!(
        insert_token(&mut sb, &alice, tok_hi).unwrap(),
        TER::TesSuccess
    );
    assert!(locate_page(&sb, &alice, &Hash256(raw_hi))
        .unwrap()
        .is_some());
    assert_eq!(
        remove_token(&mut sb, &alice, &Hash256(raw_hi)).unwrap(),
        TER::TesSuccess
    );
}

// ============================================================================
// 2. NFTokenMint (25) & NFTokenModify (61)
// ============================================================================

#[test]
fn nftoken_mint_flags_minter_sequence_inline_offer_and_modify() {
    let (apk, ask, alice) = keypair(10, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(11, KeyType::Secp256k1);
    let (_, _, missing) = keypair(12, KeyType::Ed25519);

    // Without DynamicNFT, tfMutable -> TemInvalidFlag and NFTokenModify -> TemDisabled.
    let mut rules_no_dyn = Rules::mainnet_defaults();
    rules_no_dyn.disable(&feature_ids::DYNAMIC_NFT);
    rules_no_dyn.enable(feature_ids::FIX_REMOVE_NF_TOKEN_AUTO_TRUST_LINE);
    let mut view_no_dyn = setup_ledger(&[(alice, 100 * XRP, 1)], rules_no_dyn);

    let mut tx_mut = base_tx(TransactionType::NFTokenMint, alice, 1, BASE_FEE);
    tx_mut
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_MUTABLE)
        .unwrap();
    tx_mut.set_u32(sf::NFTOKEN_TAXON, 1).unwrap();
    assert_eq!(
        apply_signed(&mut view_no_dyn, tx_mut, &apk, &ask).ter,
        TER::TemInvalidFlag
    );

    let mut tx_tl = base_tx(TransactionType::NFTokenMint, alice, 1, BASE_FEE);
    tx_tl
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_TRUST_LINE)
        .unwrap();
    tx_tl.set_u32(sf::NFTOKEN_TAXON, 1).unwrap();
    assert_eq!(
        apply_signed(&mut view_no_dyn, tx_tl, &apk, &ask).ter,
        TER::TemInvalidFlag
    );

    let mut tx_mod_dis = base_tx(TransactionType::NFTokenModify, alice, 1, BASE_FEE);
    tx_mod_dis
        .set_h256(sf::NFTOKEN_ID, Hash256([1u8; 32]))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view_no_dyn, tx_mod_dis, &apk, &ask).ter,
        TER::TemDisabled
    );

    // Full rules (DynamicNFT + NFTokenMintOffer + fixRemoveNFTokenAutoTrustLine).
    let mut rules = Rules::mainnet_defaults();
    rules.enable(feature_ids::DYNAMIC_NFT);
    rules.enable(feature_ids::NF_TOKEN_MINT_OFFER);
    rules.enable(feature_ids::FIX_REMOVE_NF_TOKEN_AUTO_TRUST_LINE);
    let mut view = setup_ledger(&[(alice, 100 * XRP, 5), (bob, 100 * XRP, 1)], rules);

    // Preflight checks: TransferFee > 50000, TransferFee > 0 without tfTransferable,
    // Issuer == Account, empty URI, >256 URI, Destination without Amount.
    let mut bad_fee = base_tx(TransactionType::NFTokenMint, alice, 5, BASE_FEE);
    bad_fee.set_u32(sf::NFTOKEN_TAXON, 0).unwrap();
    bad_fee.set_u16(sf::TRANSFER_FEE, 50_001).unwrap();
    bad_fee
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_TRANSFERABLE)
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, bad_fee, &apk, &ask).ter,
        TER::TemBadNftokenTransferFee
    );

    let mut fee_no_xfer = base_tx(TransactionType::NFTokenMint, alice, 5, BASE_FEE);
    fee_no_xfer.set_u32(sf::NFTOKEN_TAXON, 0).unwrap();
    fee_no_xfer.set_u16(sf::TRANSFER_FEE, 100).unwrap();
    assert_eq!(
        apply_signed(&mut view, fee_no_xfer, &apk, &ask).ter,
        TER::TemMalformed
    );

    let mut self_iss = base_tx(TransactionType::NFTokenMint, alice, 5, BASE_FEE);
    self_iss.set_u32(sf::NFTOKEN_TAXON, 0).unwrap();
    self_iss.set_account(sf::ISSUER, alice).unwrap();
    assert_eq!(
        apply_signed(&mut view, self_iss, &apk, &ask).ter,
        TER::TemMalformed
    );

    let mut empty_uri = base_tx(TransactionType::NFTokenMint, alice, 5, BASE_FEE);
    empty_uri.set_u32(sf::NFTOKEN_TAXON, 0).unwrap();
    empty_uri.set_vl(sf::URI, vec![]).unwrap();
    assert_eq!(
        apply_signed(&mut view, empty_uri, &apk, &ask).ter,
        TER::TemMalformed
    );

    let mut long_uri = base_tx(TransactionType::NFTokenMint, alice, 5, BASE_FEE);
    long_uri.set_u32(sf::NFTOKEN_TAXON, 0).unwrap();
    long_uri.set_vl(sf::URI, vec![b'a'; 257]).unwrap();
    assert_eq!(
        apply_signed(&mut view, long_uri, &apk, &ask).ter,
        TER::TemMalformed
    );

    let mut dest_no_amt = base_tx(TransactionType::NFTokenMint, alice, 5, BASE_FEE);
    dest_no_amt.set_u32(sf::NFTOKEN_TAXON, 0).unwrap();
    dest_no_amt.set_account(sf::DESTINATION, bob).unwrap();
    assert_eq!(
        apply_signed(&mut view, dest_no_amt, &apk, &ask).ter,
        TER::TemMalformed
    );

    // Authorized NFTokenMinter flow: bob tries to mint for missing -> TecNoIssuer;
    // bob tries to mint for alice before authorization -> TecNoPermission.
    let mut tx_miss = base_tx(TransactionType::NFTokenMint, bob, 1, BASE_FEE);
    tx_miss.set_u32(sf::NFTOKEN_TAXON, 0).unwrap();
    tx_miss.set_account(sf::ISSUER, missing).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_miss, &bpk, &bsk).ter,
        TER::TecNoIssuer
    );

    let mut tx_unauth = base_tx(TransactionType::NFTokenMint, bob, 2, BASE_FEE);
    tx_unauth.set_u32(sf::NFTOKEN_TAXON, 0).unwrap();
    tx_unauth.set_account(sf::ISSUER, alice).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_unauth, &bpk, &bsk).ter,
        TER::TecNoPermission
    );

    // Alice authorizes Bob as NFTokenMinter.
    let mut set_minter = base_tx(TransactionType::AccountSet, alice, 5, BASE_FEE);
    set_minter
        .set_u32(sf::SET_FLAG, ASF_AUTHORIZED_NFTOKEN_MINTER)
        .unwrap();
    set_minter.set_account(sf::NFTOKEN_MINTER, bob).unwrap();
    assert_eq!(
        apply_signed(&mut view, set_minter, &apk, &ask).ter,
        TER::TesSuccess
    );
    // Alice's Sequence is now 6.

    // Bob mints mutable NFT for Alice with URI + inline sell offer to Bob? No, destination = missing? Let's mint with inline sell offer of 5 XRP.
    let mut tx_mint = base_tx(TransactionType::NFTokenMint, bob, 3, BASE_FEE);
    tx_mint
        .set_u32(
            sf::FLAGS,
            TF_FULLY_CANONICAL_SIG | TF_MUTABLE | TF_TRANSFERABLE | TF_BURNABLE,
        )
        .unwrap();
    tx_mint.set_u32(sf::NFTOKEN_TAXON, 99).unwrap();
    tx_mint.set_u16(sf::TRANSFER_FEE, 500).unwrap();
    tx_mint.set_account(sf::ISSUER, alice).unwrap();
    tx_mint
        .set_vl(sf::URI, b"https://example.com/1".to_vec())
        .unwrap();
    tx_mint
        .set_amount(sf::AMOUNT, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    let res = apply_signed(&mut view, tx_mint, &bpk, &bsk);
    assert_eq!(res.ter, TER::TesSuccess);

    // Check Alice's FirstNFTokenSequence == 6 (issuer seq untouched by minter) and MintedNFTokens == 1.
    let alice_sle = read_account(&view, &alice).unwrap().unwrap();
    assert_eq!(alice_sle.get_u32(&sf::FIRST_NFTOKEN_SEQUENCE), Some(6));
    assert_eq!(alice_sle.get_u32(&sf::MINTED_NFTOKENS), Some(1));
    assert_eq!(owner_count(&view, &bob), 2); // 1 page + 1 inline offer

    let nft_id = create_nftoken_id(
        K_FLAG_MUTABLE | K_FLAG_TRANSFERABLE | K_FLAG_BURNABLE,
        500,
        &alice,
        99,
        6,
    );
    let tok = find_token(&view, &bob, &nft_id).unwrap().unwrap();
    assert_eq!(
        tok.get_vl(&sf::URI),
        Some(b"https://example.com/1".as_slice())
    );

    let offer_k = Keylet::nftoken_offer(&bob, 3);
    assert!(view.exists(&offer_k).unwrap());

    // NFTokenModify: Bob (authorized minter) updates URI, then Alice (issuer) clears URI!
    let mut mod_self = base_tx(TransactionType::NFTokenModify, bob, 4, BASE_FEE);
    mod_self.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    mod_self.set_account(sf::OWNER, bob).unwrap();
    assert_eq!(
        apply_signed(&mut view, mod_self, &bpk, &bsk).ter,
        TER::TemMalformed
    );

    let mut mod_set = base_tx(TransactionType::NFTokenModify, bob, 4, BASE_FEE);
    mod_set.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    mod_set
        .set_vl(sf::URI, b"https://example.com/v2".to_vec())
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, mod_set, &bpk, &bsk).ter,
        TER::TesSuccess
    );
    let tok_v2 = find_token(&view, &bob, &nft_id).unwrap().unwrap();
    assert_eq!(
        tok_v2.get_vl(&sf::URI),
        Some(b"https://example.com/v2".as_slice())
    );

    let mut mod_clear = base_tx(TransactionType::NFTokenModify, alice, 6, BASE_FEE);
    mod_clear.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    mod_clear.set_account(sf::OWNER, bob).unwrap();
    assert_eq!(
        apply_signed(&mut view, mod_clear, &apk, &ask).ter,
        TER::TesSuccess
    );
    let tok_cleared = find_token(&view, &bob, &nft_id).unwrap().unwrap();
    assert!(!tok_cleared.contains(&sf::URI));

    // Minting non-mutable NFT by Alice directly via Sequence -> FirstNFTokenSequence already 6, tokenSeq = 7;
    // trying NFTokenModify on non-mutable fails with TecNoPermission.
    let mut tx_immut = base_tx(TransactionType::NFTokenMint, alice, 7, BASE_FEE);
    tx_immut.set_u32(sf::NFTOKEN_TAXON, 1).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_immut, &apk, &ask).ter,
        TER::TesSuccess
    );
    let immut_id = create_nftoken_id(0, 0, &alice, 1, 7);
    let mut tx_mod_immut = base_tx(TransactionType::NFTokenModify, alice, 8, BASE_FEE);
    tx_mod_immut.set_h256(sf::NFTOKEN_ID, immut_id).unwrap();
    tx_mod_immut.set_vl(sf::URI, b"nope".to_vec()).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_mod_immut, &apk, &ask).ter,
        TER::TecNoPermission
    );

    // Reserve failure on NFTokenMint when account has base reserve only (cannot afford 1st page).
    let (cpk, csk, carol) = keypair(13, KeyType::Ed25519);
    let mut view_res = setup_ledger(
        &[(
            carol,
            FeeSettings::default().reserve_base_drops + BASE_FEE,
            1,
        )],
        Rules::mainnet_defaults(),
    );
    let mut tx_res = base_tx(TransactionType::NFTokenMint, carol, 1, BASE_FEE);
    tx_res.set_u32(sf::NFTOKEN_TAXON, 0).unwrap();
    assert_eq!(
        apply_signed(&mut view_res, tx_res, &cpk, &csk).ter,
        TER::TecInsufficientReserve
    );
}

// ============================================================================
// 3. NFTokenBurn Offer Cleanup (500 cap, sell prioritized over buy)
// ============================================================================

#[test]
fn nftoken_burn_deletes_sell_offers_first_up_to_500_and_permissions() {
    let (apk, ask, alice) = keypair(20, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(21, KeyType::Secp256k1);
    let (cpk, csk, carol) = keypair(22, KeyType::Ed25519);
    let mut view = setup_ledger(
        &[
            (alice, 2000 * XRP, 1),
            (bob, 2000 * XRP, 1),
            (carol, 2000 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
    );

    // Alice mints burnable + transferable NFT and sells it to Bob? No, Alice keeps it,
    // Bob creates 2 buy offers, Alice creates 2 sell offers, Carol tries to burn -> TecNoPermission.
    let mut mint = base_tx(TransactionType::NFTokenMint, alice, 1, BASE_FEE);
    mint.set_u32(
        sf::FLAGS,
        TF_FULLY_CANONICAL_SIG | TF_BURNABLE | TF_TRANSFERABLE,
    )
    .unwrap();
    mint.set_u32(sf::NFTOKEN_TAXON, 5).unwrap();
    assert_eq!(
        apply_signed(&mut view, mint, &apk, &ask).ter,
        TER::TesSuccess
    );
    let nft_id = create_nftoken_id(K_FLAG_BURNABLE | K_FLAG_TRANSFERABLE, 0, &alice, 5, 1);

    // Alice creates 2 sell offers, Bob creates 2 buy offers.
    let mut s1 = base_tx(TransactionType::NFTokenCreateOffer, alice, 2, BASE_FEE);
    s1.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    s1.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    s1.set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    assert_eq!(apply_signed(&mut view, s1, &apk, &ask).ter, TER::TesSuccess);

    let mut b1 = base_tx(TransactionType::NFTokenCreateOffer, bob, 1, BASE_FEE);
    b1.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    b1.set_account(sf::OWNER, alice).unwrap();
    b1.set_amount(sf::AMOUNT, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    assert_eq!(apply_signed(&mut view, b1, &bpk, &bsk).ter, TER::TesSuccess);

    // Carol cannot burn Alice's NFT even though tfBurnable is set.
    let mut bad_burn = base_tx(TransactionType::NFTokenBurn, carol, 1, BASE_FEE);
    bad_burn.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    bad_burn.set_account(sf::OWNER, alice).unwrap();
    assert_eq!(
        apply_signed(&mut view, bad_burn, &cpk, &csk).ter,
        TER::TecNoPermission
    );

    // Burn deletes both offers and updates BurnedNFTokens = 1.
    let mut burn = base_tx(TransactionType::NFTokenBurn, alice, 3, BASE_FEE);
    burn.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    assert_eq!(
        apply_signed(&mut view, burn, &apk, &ask).ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&Keylet::nftoken_offer(&alice, 2)).unwrap());
    assert!(!view.exists(&Keylet::nftoken_offer(&bob, 1)).unwrap());
    assert_eq!(owner_count(&view, &alice), 0);
    assert_eq!(owner_count(&view, &bob), 0);
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::BURNED_NFTOKENS),
        Some(1)
    );

    // Test >500 cap: mint new token, insert 300 sell + 250 buy offers, burn -> 300 sells + 200 buys deleted, 50 buys left!
    let mut mint2 = base_tx(TransactionType::NFTokenMint, alice, 4, BASE_FEE);
    mint2
        .set_u32(
            sf::FLAGS,
            TF_FULLY_CANONICAL_SIG | TF_BURNABLE | TF_TRANSFERABLE,
        )
        .unwrap();
    mint2.set_u32(sf::NFTOKEN_TAXON, 6).unwrap();
    assert_eq!(
        apply_signed(&mut view, mint2, &apk, &ask).ter,
        TER::TesSuccess
    );
    let nft2 = create_nftoken_id(K_FLAG_BURNABLE | K_FLAG_TRANSFERABLE, 0, &alice, 6, 2);

    // Create 300 sell offers and 250 buy offers.
    for i in 0..300u32 {
        let seq = acct_seq(&view, &alice);
        let mut s = base_tx(TransactionType::NFTokenCreateOffer, alice, seq, BASE_FEE);
        s.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
            .unwrap();
        s.set_h256(sf::NFTOKEN_ID, nft2).unwrap();
        s.set_amount(sf::AMOUNT, STAmount::xrp(u64::from(i + 1)).unwrap())
            .unwrap();
        assert_eq!(apply_signed(&mut view, s, &apk, &ask).ter, TER::TesSuccess);
    }
    for i in 0..250u32 {
        let seq = acct_seq(&view, &bob);
        let mut b = base_tx(TransactionType::NFTokenCreateOffer, bob, seq, BASE_FEE);
        b.set_h256(sf::NFTOKEN_ID, nft2).unwrap();
        b.set_account(sf::OWNER, alice).unwrap();
        b.set_amount(sf::AMOUNT, STAmount::xrp(u64::from(i + 1)).unwrap())
            .unwrap();
        assert_eq!(apply_signed(&mut view, b, &bpk, &bsk).ter, TER::TesSuccess);
    }
    assert_eq!(owner_count(&view, &alice), 301);
    assert_eq!(owner_count(&view, &bob), 250);

    let burn2_seq = acct_seq(&view, &alice);
    let mut burn2 = base_tx(TransactionType::NFTokenBurn, alice, burn2_seq, BASE_FEE);
    burn2.set_h256(sf::NFTOKEN_ID, nft2).unwrap();
    assert_eq!(
        apply_signed(&mut view, burn2, &apk, &ask).ter,
        TER::TesSuccess
    );

    // All 300 sell offers + 1 page deleted -> Alice ownerCount == 0!
    assert_eq!(owner_count(&view, &alice), 0);
    // 200 of 250 buy offers deleted -> Bob ownerCount == 50!
    assert_eq!(owner_count(&view, &bob), 50);
}

// ============================================================================
// 4. NFTokenCreateOffer, NFTokenCancelOffer & NFTokenAcceptOffer
// ============================================================================

#[test]
fn nftoken_create_cancel_and_accept_direct_brokered_royalty_and_expired_cleanup() {
    let (apk, ask, alice) = keypair(30, KeyType::Ed25519); // issuer / initial owner
    let (bpk, bsk, bob) = keypair(31, KeyType::Secp256k1); // buyer
    let (cpk, csk, carol) = keypair(32, KeyType::Ed25519); // broker / 3rd party
    let (gpk, gsk, gw) = keypair(33, KeyType::Secp256k1); // IOU issuer

    let rules = Rules::mainnet_defaults();
    let mut view = setup_ledger(
        &[
            (alice, 500 * XRP, 1),
            (bob, 500 * XRP, 1),
            (carol, 500 * XRP, 1),
            (gw, 500 * XRP, 1),
        ],
        rules,
    );

    // Alice mints transferable NFT with 10% (10_000) TransferFee.
    let mut mint = base_tx(TransactionType::NFTokenMint, alice, 1, BASE_FEE);
    mint.set_u32(
        sf::FLAGS,
        TF_FULLY_CANONICAL_SIG | TF_TRANSFERABLE | TF_ONLY_XRP,
    )
    .unwrap();
    mint.set_u32(sf::NFTOKEN_TAXON, 1).unwrap();
    mint.set_u16(sf::TRANSFER_FEE, 10_000).unwrap(); // 10%
    assert_eq!(
        apply_signed(&mut view, mint, &apk, &ask).ter,
        TER::TesSuccess
    );
    let nft_only_xrp =
        create_nftoken_id(K_FLAG_TRANSFERABLE | K_FLAG_ONLY_XRP, 10_000, &alice, 1, 1);

    // IOU offer on tfOnlyXRP token -> TemBadAmount.
    let mut bad_iou_offer = base_tx(TransactionType::NFTokenCreateOffer, alice, 2, BASE_FEE);
    bad_iou_offer
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    bad_iou_offer
        .set_h256(sf::NFTOKEN_ID, nft_only_xrp)
        .unwrap();
    bad_iou_offer
        .set_amount(sf::AMOUNT, iou(10, 0, usd(), gw))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, bad_iou_offer, &apk, &ask).ter,
        TER::TemBadAmount
    );

    // Mint a second NFT without tfOnlyXRP and with 10% TransferFee (10_000) for brokered IOU & XRP tests.
    let mut mint2 = base_tx(TransactionType::NFTokenMint, alice, 2, BASE_FEE);
    mint2
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_TRANSFERABLE)
        .unwrap();
    mint2.set_u32(sf::NFTOKEN_TAXON, 2).unwrap();
    mint2.set_u16(sf::TRANSFER_FEE, 10_000).unwrap();
    assert_eq!(
        apply_signed(&mut view, mint2, &apk, &ask).ter,
        TER::TesSuccess
    );
    let nft2 = create_nftoken_id(K_FLAG_TRANSFERABLE, 10_000, &alice, 2, 2);

    // Alice sells nft2 to Bob for 0 XRP (free transfer via sell offer).
    let mut sell0 = base_tx(TransactionType::NFTokenCreateOffer, alice, 3, BASE_FEE);
    sell0
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    sell0.set_h256(sf::NFTOKEN_ID, nft2).unwrap();
    sell0.set_amount(sf::AMOUNT, STAmount::zero_xrp()).unwrap();
    assert_eq!(
        apply_signed(&mut view, sell0, &apk, &ask).ter,
        TER::TesSuccess
    );
    let sell0_id = Keylet::nftoken_offer(&alice, 3).key;

    // Verify nftSells directory flags and sfNFTokenID.
    let sells_root = view
        .read(&Keylet::nft_sells(&nft2))
        .unwrap()
        .expect("nftSells root");
    assert_eq!(sells_root.flags(), LSF_NFTOKEN_SELL_OFFERS);
    assert_eq!(sells_root.get_h256(&sf::NFTOKEN_ID), Some(nft2));

    // Bob accepts free sell offer.
    let mut acc0 = base_tx(TransactionType::NFTokenAcceptOffer, bob, 1, BASE_FEE);
    acc0.set_h256(sf::NFTOKEN_SELL_OFFER, sell0_id).unwrap();
    assert_eq!(
        apply_signed(&mut view, acc0, &bpk, &bsk).ter,
        TER::TesSuccess
    );
    assert!(find_token(&view, &alice, &nft2).unwrap().is_none());
    assert!(find_token(&view, &bob, &nft2).unwrap().is_some());
    assert!(!view.exists(&Keylet::nftoken_offer(&alice, 3)).unwrap());

    // Brokered mode: Bob (seller) creates sell offer for 80 XRP; Carol? No, Carol will be broker,
    // wait: let's have Bob create sell offer for 80 XRP, Alice? No, issuer shouldn't be buyer if we want royalty!
    // Let's create Dave as buyer!
    let (dpk, dsk, dave) = keypair(34, KeyType::Secp256k1);
    pay(
        &mut view,
        carol,
        &cpk,
        &csk,
        dave,
        STAmount::xrp(300 * XRP).unwrap(),
    );

    let mut sell_b = base_tx(TransactionType::NFTokenCreateOffer, bob, 2, BASE_FEE);
    sell_b
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    sell_b.set_h256(sf::NFTOKEN_ID, nft2).unwrap();
    sell_b
        .set_amount(sf::AMOUNT, STAmount::xrp(80 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, sell_b, &bpk, &bsk).ter,
        TER::TesSuccess
    );
    let sell_b_id = Keylet::nftoken_offer(&bob, 2).key;

    let dave_buy_seq = acct_seq(&view, &dave);
    let mut buy_d = base_tx(
        TransactionType::NFTokenCreateOffer,
        dave,
        dave_buy_seq,
        BASE_FEE,
    );
    buy_d.set_h256(sf::NFTOKEN_ID, nft2).unwrap();
    buy_d.set_account(sf::OWNER, bob).unwrap();
    buy_d
        .set_amount(sf::AMOUNT, STAmount::xrp(110 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, buy_d, &dpk, &dsk).ter,
        TER::TesSuccess
    );
    let buy_d_id = Keylet::nftoken_offer(&dave, dave_buy_seq).key;

    // Verify nftBuys directory flags.
    let buys_root = view.read(&Keylet::nft_buys(&nft2)).unwrap().unwrap();
    assert_eq!(buys_root.flags(), LSF_NFTOKEN_BUY_OFFERS);

    let alice_before = xrp_drops(&view, &alice);
    let bob_before = xrp_drops(&view, &bob);
    let carol_before = xrp_drops(&view, &carol);
    let dave_before = xrp_drops(&view, &dave);

    // Carol brokers: buy = 110 XRP, broker_fee = 10 XRP -> remaining = 100 XRP
    // -> issuer (Alice) gets 10% of 100 = 10 XRP -> seller (Bob) gets 90 XRP!
    let mut broker_tx = base_tx(TransactionType::NFTokenAcceptOffer, carol, 2, BASE_FEE);
    broker_tx.set_h256(sf::NFTOKEN_BUY_OFFER, buy_d_id).unwrap();
    broker_tx
        .set_h256(sf::NFTOKEN_SELL_OFFER, sell_b_id)
        .unwrap();
    broker_tx
        .set_amount(sf::NFTOKEN_BROKER_FEE, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, broker_tx, &cpk, &csk).ter,
        TER::TesSuccess
    );

    assert_eq!(xrp_drops(&view, &dave), dave_before - 110 * XRP);
    assert_eq!(xrp_drops(&view, &carol), carol_before + 10 * XRP - BASE_FEE);
    assert_eq!(xrp_drops(&view, &alice), alice_before + 10 * XRP);
    assert_eq!(xrp_drops(&view, &bob), bob_before + 90 * XRP);
    assert!(find_token(&view, &dave, &nft2).unwrap().is_some());
    assert!(find_token(&view, &bob, &nft2).unwrap().is_none());

    // Expired offer test:
    // 1. Dave creates sell offer expiring at 1000 (= parent_close_time) -> TecExpired immediately.
    let d_seq1 = acct_seq(&view, &dave);
    let mut exp_create = base_tx(TransactionType::NFTokenCreateOffer, dave, d_seq1, BASE_FEE);
    exp_create
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    exp_create.set_h256(sf::NFTOKEN_ID, nft2).unwrap();
    exp_create
        .set_amount(sf::AMOUNT, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    exp_create.set_u32(sf::EXPIRATION, 1000).unwrap();
    assert_eq!(
        apply_signed(&mut view, exp_create, &dpk, &dsk).ter,
        TER::TecExpired
    );

    // 2. Dave creates sell offer expiring at 1050 (future), then parent_close_time advances to 1050.
    let d_seq2 = acct_seq(&view, &dave);
    let mut future_sell = base_tx(TransactionType::NFTokenCreateOffer, dave, d_seq2, BASE_FEE);
    future_sell
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    future_sell.set_h256(sf::NFTOKEN_ID, nft2).unwrap();
    future_sell
        .set_amount(sf::AMOUNT, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    future_sell.set_u32(sf::EXPIRATION, 1050).unwrap();
    assert_eq!(
        apply_signed(&mut view, future_sell, &dpk, &dsk).ter,
        TER::TesSuccess
    );
    let exp_offer_id = Keylet::nftoken_offer(&dave, d_seq2).key;

    // Non-expired: Carol (3rd party) cannot cancel -> TecNoPermission.
    let c_seq = acct_seq(&view, &carol);
    let mut cancel_early = base_tx(TransactionType::NFTokenCancelOffer, carol, c_seq, BASE_FEE);
    cancel_early
        .set_vector256(sf::NFTOKEN_OFFERS, vec![exp_offer_id])
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, cancel_early, &cpk, &csk).ter,
        TER::TecNoPermission
    );

    // Advance parent_close_time to 1050 -> offer is expired!
    view.header_mut().parent_close_time = 1050;
    // NFTokenAcceptOffer under fixCleanup3_1_3 deletes expired offer and commits TecExpired!
    let b_seq = acct_seq(&view, &bob);
    let mut accept_exp = base_tx(TransactionType::NFTokenAcceptOffer, bob, b_seq, BASE_FEE);
    accept_exp
        .set_h256(sf::NFTOKEN_SELL_OFFER, exp_offer_id)
        .unwrap();
    let res_exp = apply_signed(&mut view, accept_exp, &bpk, &bsk);
    assert_eq!(res_exp.ter, TER::TecExpired);
    assert!(res_exp.applied);
    assert!(!view
        .exists(&Keylet::new(exp_offer_id, LedgerEntryType::NFTokenOffer))
        .unwrap());

    // Idempotent NFTokenCancelOffer on missing offer ID succeeds; expired offer can be canceled by anyone.
    let c_seq2 = acct_seq(&view, &carol);
    let mut cancel_missing = base_tx(TransactionType::NFTokenCancelOffer, carol, c_seq2, BASE_FEE);
    cancel_missing
        .set_vector256(sf::NFTOKEN_OFFERS, vec![exp_offer_id])
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, cancel_missing, &cpk, &csk).ter,
        TER::TesSuccess
    );

    // Verify expired offer cancel by 3rd party works too.
    view.header_mut().parent_close_time = 1000;
    let d_seq3 = acct_seq(&view, &dave);
    let mut future_sell2 = base_tx(TransactionType::NFTokenCreateOffer, dave, d_seq3, BASE_FEE);
    future_sell2
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    future_sell2.set_h256(sf::NFTOKEN_ID, nft2).unwrap();
    future_sell2
        .set_amount(sf::AMOUNT, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    future_sell2.set_u32(sf::EXPIRATION, 1050).unwrap();
    assert_eq!(
        apply_signed(&mut view, future_sell2, &dpk, &dsk).ter,
        TER::TesSuccess
    );
    let exp_offer_id2 = Keylet::nftoken_offer(&dave, d_seq3).key;
    view.header_mut().parent_close_time = 1050;
    let c_seq3 = acct_seq(&view, &carol);
    let mut cancel_exp = base_tx(TransactionType::NFTokenCancelOffer, carol, c_seq3, BASE_FEE);
    cancel_exp
        .set_vector256(sf::NFTOKEN_OFFERS, vec![exp_offer_id2])
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, cancel_exp, &cpk, &csk).ter,
        TER::TesSuccess
    );
    assert!(!view
        .exists(&Keylet::new(exp_offer_id2, LedgerEntryType::NFTokenOffer))
        .unwrap());

    // Verify DisallowIncomingNFTokenOffer and IOU RequireAuth/DeepFreeze checks.
    set_account_flag(
        &mut view,
        dave,
        &dpk,
        &dsk,
        ASF_DISALLOW_INCOMING_NFTOKEN_OFFER,
    );
    let b_seq2 = acct_seq(&view, &bob);
    let mut buy_disallowed = base_tx(TransactionType::NFTokenCreateOffer, bob, b_seq2, BASE_FEE);
    buy_disallowed.set_h256(sf::NFTOKEN_ID, nft2).unwrap();
    buy_disallowed.set_account(sf::OWNER, dave).unwrap();
    buy_disallowed
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, buy_disallowed, &bpk, &bsk).ter,
        TER::TecNoPermission
    );

    // IOU offer check: non-transferable NFT cannot be offered by non-issuer/non-minter.
    let mut mint_no_xfer = base_tx(TransactionType::NFTokenMint, alice, 4, BASE_FEE);
    mint_no_xfer.set_u32(sf::NFTOKEN_TAXON, 3).unwrap();
    assert_eq!(
        apply_signed(&mut view, mint_no_xfer, &apk, &ask).ter,
        TER::TesSuccess
    );
    let nft_no_xfer = create_nftoken_id(0, 0, &alice, 3, 3);
    // Sell to bob via alice's sell offer, then bob cannot resell!
    let mut s_nx = base_tx(TransactionType::NFTokenCreateOffer, alice, 5, BASE_FEE);
    s_nx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    s_nx.set_h256(sf::NFTOKEN_ID, nft_no_xfer).unwrap();
    s_nx.set_amount(sf::AMOUNT, STAmount::zero_xrp()).unwrap();
    assert_eq!(
        apply_signed(&mut view, s_nx, &apk, &ask).ter,
        TER::TesSuccess
    );
    let b_seq3 = acct_seq(&view, &bob);
    let mut acc_nx = base_tx(TransactionType::NFTokenAcceptOffer, bob, b_seq3, BASE_FEE);
    acc_nx
        .set_h256(sf::NFTOKEN_SELL_OFFER, Keylet::nftoken_offer(&alice, 5).key)
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, acc_nx, &bpk, &bsk).ter,
        TER::TesSuccess
    );

    let b_seq4 = acct_seq(&view, &bob);
    let mut bob_resell = base_tx(TransactionType::NFTokenCreateOffer, bob, b_seq4, BASE_FEE);
    bob_resell
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    bob_resell.set_h256(sf::NFTOKEN_ID, nft_no_xfer).unwrap();
    bob_resell
        .set_amount(sf::AMOUNT, STAmount::xrp(XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, bob_resell, &bpk, &bsk).ter,
        TER::TefNftokenIsNotTransferable
    );
    let _ = (gpk, gsk);
}

#[test]
fn nftoken_iou_trustline_auth_deep_freeze_and_buyer_post_payment_reserve() {
    let (apk, ask, alice) = keypair(40, KeyType::Ed25519); // NFT issuer & seller
    let (bpk, bsk, bob) = keypair(41, KeyType::Secp256k1); // buyer
    let (gpk, gsk, gw) = keypair(42, KeyType::Ed25519); // IOU issuer

    let rules = Rules::mainnet_defaults();
    let mut view = setup_ledger(
        &[
            (alice, 500 * XRP, 1),
            (bob, 500 * XRP, 1),
            (gw, 500 * XRP, 1),
        ],
        rules,
    );

    // Setup RequireAuth on gw.
    set_account_flag(&mut view, gw, &gpk, &gsk, ASF_REQUIRE_AUTH);
    set_trustline(&mut view, alice, &apk, &ask, iou(1000, 0, usd(), gw), 0);
    set_trustline(&mut view, bob, &bpk, &bsk, iou(1000, 0, usd(), gw), 0);
    // Authorize bob only (not alice yet), fund bob with 100 USD.
    set_trustline(
        &mut view,
        gw,
        &gpk,
        &gsk,
        iou(0, 0, usd(), bob),
        TF_SET_F_AUTH,
    );
    pay(&mut view, gw, &gpk, &gsk, bob, iou(100, 0, usd(), gw));

    let mut mint = base_tx(TransactionType::NFTokenMint, alice, 2, BASE_FEE);
    mint.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_TRANSFERABLE)
        .unwrap();
    mint.set_u32(sf::NFTOKEN_TAXON, 1).unwrap();
    assert_eq!(
        apply_signed(&mut view, mint, &apk, &ask).ter,
        TER::TesSuccess
    );
    let nft_id = create_nftoken_id(K_FLAG_TRANSFERABLE, 0, &alice, 1, 2);

    // Alice's trustline is unauthorized -> NFTokenCreateOffer fails with TecNoAuth under fixEnforceNFTokenTrustlineV2.
    let mut sell_unauth = base_tx(TransactionType::NFTokenCreateOffer, alice, 3, BASE_FEE);
    sell_unauth
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    sell_unauth.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    sell_unauth
        .set_amount(sf::AMOUNT, iou(50, 0, usd(), gw))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, sell_unauth, &apk, &ask).ter,
        TER::TecNoAuth
    );

    // Authorize alice too -> sell offer succeeds!
    set_trustline(
        &mut view,
        gw,
        &gpk,
        &gsk,
        iou(0, 0, usd(), alice),
        TF_SET_F_AUTH,
    );
    let mut sell_ok = base_tx(TransactionType::NFTokenCreateOffer, alice, 4, BASE_FEE);
    sell_ok
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    sell_ok.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    sell_ok
        .set_amount(sf::AMOUNT, iou(50, 0, usd(), gw))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, sell_ok, &apk, &ask).ter,
        TER::TesSuccess
    );
    let sell_id = Keylet::nftoken_offer(&alice, 4).key;

    // Deep-freeze alice's line -> accept fails with TecFrozen.
    set_trustline(
        &mut view,
        gw,
        &gpk,
        &gsk,
        iou(0, 0, usd(), alice),
        TF_SET_FREEZE | TF_SET_DEEP_FREEZE,
    );
    let mut acc_df = base_tx(TransactionType::NFTokenAcceptOffer, bob, 2, BASE_FEE);
    acc_df.set_h256(sf::NFTOKEN_SELL_OFFER, sell_id).unwrap();
    let res_df = apply_signed(&mut view, acc_df, &bpk, &bsk);
    assert_eq!(res_df.ter, TER::TecFrozen);
    assert_ne!(LSF_HIGH_DEEP_FREEZE, 0);

    // Buyer post-payment reserve check: buyer has reserve_base + 10 XRP + BASE_FEE, accepts 10 XRP sell offer,
    // leaving only reserve_base (< reserve_base + reserve_increment needed for new NFTokenPage) -> TecInsufficientReserve!
    let (cpk, csk, carol) = keypair(43, KeyType::Ed25519);
    let fee_cfg = FeeSettings::default();
    let mut view2 = setup_ledger(
        &[
            (alice, 100 * XRP, 1),
            (carol, fee_cfg.reserve_base_drops + 10 * XRP + BASE_FEE, 1),
        ],
        Rules::mainnet_defaults(),
    );
    let mut m = base_tx(TransactionType::NFTokenMint, alice, 1, BASE_FEE);
    m.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_TRANSFERABLE)
        .unwrap();
    m.set_u32(sf::NFTOKEN_TAXON, 0).unwrap();
    assert_eq!(apply_signed(&mut view2, m, &apk, &ask).ter, TER::TesSuccess);
    let nid = create_nftoken_id(K_FLAG_TRANSFERABLE, 0, &alice, 0, 1);

    let mut s = base_tx(TransactionType::NFTokenCreateOffer, alice, 2, BASE_FEE);
    s.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    s.set_h256(sf::NFTOKEN_ID, nid).unwrap();
    s.set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    assert_eq!(apply_signed(&mut view2, s, &apk, &ask).ter, TER::TesSuccess);

    let mut acc_poor = base_tx(TransactionType::NFTokenAcceptOffer, carol, 1, BASE_FEE);
    acc_poor
        .set_h256(sf::NFTOKEN_SELL_OFFER, Keylet::nftoken_offer(&alice, 2).key)
        .unwrap();
    assert_eq!(
        apply_signed(&mut view2, acc_poor, &cpk, &csk).ter,
        TER::TecInsufficientReserve
    );
}

// ============================================================================
// 5. Clawback (30) — IOU & MPT
// ============================================================================

#[test]
fn clawback_iou_permissions_partial_full_frozen_and_pseudo_checks() {
    let (gpk, gsk, gw) = keypair(50, KeyType::Secp256k1);
    let (apk, ask, alice) = keypair(51, KeyType::Ed25519);
    let (_, _, missing) = keypair(52, KeyType::Ed25519);
    let (_, _, amm_acct) = keypair(53, KeyType::Secp256k1);

    let mut view = setup_ledger(
        &[
            (gw, 500 * XRP, 1),
            (alice, 500 * XRP, 1),
            (amm_acct, 500 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
    );

    // Mark amm_acct with sfAMMID.
    let mut amm_sle = read_account(&view, &amm_acct).unwrap().unwrap();
    amm_sle.set_h256(sf::AMMID, Hash256([0xAA; 32])).unwrap();
    view.raw_replace(Keylet::account(&amm_acct).key, &amm_sle)
        .unwrap();

    // Preflight errors: Holder present with IOU, Account == Amount.issuer, XRP amount, <= 0 amount.
    let mut with_holder = base_tx(TransactionType::Clawback, gw, 1, BASE_FEE);
    with_holder
        .set_amount(sf::AMOUNT, iou(10, 0, usd(), alice))
        .unwrap();
    with_holder.set_account(sf::HOLDER, alice).unwrap();
    assert_eq!(
        apply_signed(&mut view, with_holder, &gpk, &gsk).ter,
        TER::TemMalformed
    );

    let mut self_claw = base_tx(TransactionType::Clawback, gw, 1, BASE_FEE);
    self_claw
        .set_amount(sf::AMOUNT, iou(10, 0, usd(), gw))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, self_claw, &gpk, &gsk).ter,
        TER::TemBadAmount
    );

    let mut xrp_claw = base_tx(TransactionType::Clawback, gw, 1, BASE_FEE);
    xrp_claw
        .set_amount(sf::AMOUNT, STAmount::xrp(10).unwrap())
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, xrp_claw, &gpk, &gsk).ter,
        TER::TemBadAmount
    );

    let mut zero_claw = base_tx(TransactionType::Clawback, gw, 1, BASE_FEE);
    zero_claw
        .set_amount(sf::AMOUNT, iou(0, 0, usd(), alice))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, zero_claw, &gpk, &gsk).ter,
        TER::TemBadAmount
    );

    // Preclaim without AllowTrustLineClawback -> TecNoPermission.
    let mut no_perm = base_tx(TransactionType::Clawback, gw, 1, BASE_FEE);
    no_perm
        .set_amount(sf::AMOUNT, iou(10, 0, usd(), alice))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, no_perm, &gpk, &gsk).ter,
        TER::TecNoPermission
    );

    // Nonexistent holder -> TerNoAccount; AMM holder -> TecAmmAccount.
    let mut no_holder = base_tx(TransactionType::Clawback, gw, 2, BASE_FEE);
    no_holder
        .set_amount(sf::AMOUNT, iou(10, 0, usd(), missing))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, no_holder, &gpk, &gsk).ter,
        TER::TerNoAccount
    );

    let mut amm_claw = base_tx(TransactionType::Clawback, gw, 2, BASE_FEE);
    amm_claw
        .set_amount(sf::AMOUNT, iou(10, 0, usd(), amm_acct))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, amm_claw, &gpk, &gsk).ter,
        TER::TecAmmAccount
    );

    // Enable ASF_ALLOW_TRUST_LINE_CLAWBACK on gw (ownerDir must be empty).
    set_account_flag(&mut view, gw, &gpk, &gsk, ASF_ALLOW_TRUST_LINE_CLAWBACK);
    // Cannot set ASF_NO_FREEZE after ASF_ALLOW_TRUST_LINE_CLAWBACK.
    let no_freeze_seq = acct_seq(&view, &gw);
    let mut nf_tx = base_tx(TransactionType::AccountSet, gw, no_freeze_seq, BASE_FEE);
    nf_tx.set_u32(sf::SET_FLAG, ASF_NO_FREEZE).unwrap();
    assert_eq!(
        apply_signed(&mut view, nf_tx, &gpk, &gsk).ter,
        TER::TecNoPermission
    );

    // No trustline -> TecNoLine.
    let c_seq = acct_seq(&view, &gw);
    let mut no_line = base_tx(TransactionType::Clawback, gw, c_seq, BASE_FEE);
    no_line
        .set_amount(sf::AMOUNT, iou(10, 0, usd(), alice))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, no_line, &gpk, &gsk).ter,
        TER::TecNoLine
    );

    // Create trustline with 0 balance -> TecInsufficientFunds.
    set_trustline(&mut view, alice, &apk, &ask, iou(1000, 0, usd(), gw), 0);
    let c_seq2 = acct_seq(&view, &gw);
    let mut empty_bal = base_tx(TransactionType::Clawback, gw, c_seq2, BASE_FEE);
    empty_bal
        .set_amount(sf::AMOUNT, iou(10, 0, usd(), alice))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, empty_bal, &gpk, &gsk).ter,
        TER::TecInsufficientFunds
    );

    // Fund alice with 100 USD and freeze globally -> Clawback still works on frozen lines!
    pay(&mut view, gw, &gpk, &gsk, alice, iou(100, 0, usd(), gw));
    set_account_flag(&mut view, gw, &gpk, &gsk, ASF_GLOBAL_FREEZE);

    // Partial clawback of 40 USD -> leaves 60 USD.
    let c_seq3 = acct_seq(&view, &gw);
    let mut claw40 = base_tx(TransactionType::Clawback, gw, c_seq3, BASE_FEE);
    claw40
        .set_amount(sf::AMOUNT, iou(40, 0, usd(), alice))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, claw40, &gpk, &gsk).ter,
        TER::TesSuccess
    );

    // Over-clawback of 500 USD -> claws back remaining 60 USD (clamped to spendable)!
    let c_seq4 = acct_seq(&view, &gw);
    let mut claw500 = base_tx(TransactionType::Clawback, gw, c_seq4, BASE_FEE);
    claw500
        .set_amount(sf::AMOUNT, iou(500, 0, usd(), alice))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, claw500, &gpk, &gsk).ter,
        TER::TesSuccess
    );
    let rs = view
        .read(&Keylet::ripple_state(&alice, &gw, &usd()))
        .unwrap()
        .unwrap();
    assert!(rs.get_amount(&sf::BALANCE).unwrap().is_zero());

    // Suppress unused helper warning if any.
    let _ = QUALITY_ONE;
}

#[test]
fn clawback_mpt_permissions_locked_partial_and_outstanding_invariant() {
    let (gpk, gsk, gw) = keypair(60, KeyType::Secp256k1);
    let (_, _, alice) = keypair(61, KeyType::Ed25519);

    let mut rules_no_mpt = Rules::mainnet_defaults();
    rules_no_mpt.disable(&feature_ids::MP_TOKENS_V1);
    let mut view_no_mpt = setup_ledger(&[(gw, 500 * XRP, 1), (alice, 500 * XRP, 1)], rules_no_mpt);

    let mpt_id = Keylet::make_mpt_id(10, &gw);
    let mut tx_dis = base_tx(TransactionType::Clawback, gw, 1, BASE_FEE);
    tx_dis
        .set_amount(sf::AMOUNT, STAmount::mpt(50, false, mpt_id).unwrap())
        .unwrap();
    tx_dis.set_account(sf::HOLDER, alice).unwrap();
    assert_eq!(
        apply_signed(&mut view_no_mpt, tx_dis, &gpk, &gsk).ter,
        TER::TemDisabled
    );

    let mut rules = Rules::mainnet_defaults();
    rules.enable(feature_ids::MP_TOKENS_V1);
    let mut view = setup_ledger(&[(gw, 500 * XRP, 1), (alice, 500 * XRP, 1)], rules);

    // Missing Holder -> TemMalformed; Holder == Account -> TemMalformed; > kMaxMpTokenAmount checked.
    let mut no_holder = base_tx(TransactionType::Clawback, gw, 1, BASE_FEE);
    no_holder
        .set_amount(sf::AMOUNT, STAmount::mpt(50, false, mpt_id).unwrap())
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, no_holder, &gpk, &gsk).ter,
        TER::TemMalformed
    );

    let mut self_holder = base_tx(TransactionType::Clawback, gw, 1, BASE_FEE);
    self_holder
        .set_amount(sf::AMOUNT, STAmount::mpt(50, false, mpt_id).unwrap())
        .unwrap();
    self_holder.set_account(sf::HOLDER, gw).unwrap();
    assert_eq!(
        apply_signed(&mut view, self_holder, &gpk, &gsk).ter,
        TER::TemMalformed
    );

    // Missing MPTokenIssuance -> TecObjectNotFound.
    let mut miss_iss = base_tx(TransactionType::Clawback, gw, 1, BASE_FEE);
    miss_iss
        .set_amount(sf::AMOUNT, STAmount::mpt(50, false, mpt_id).unwrap())
        .unwrap();
    miss_iss.set_account(sf::HOLDER, alice).unwrap();
    assert_eq!(
        apply_signed(&mut view, miss_iss, &gpk, &gsk).ter,
        TER::TecObjectNotFound
    );

    // Insert MPTokenIssuance WITHOUT lsfMPTCanClawback -> TecNoPermission.
    let iss_k = Keylet::mptoken_issuance(&mpt_id);
    let mut iss_sle = STObject::new();
    iss_sle
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::MPTokenIssuance.as_u16(),
        )
        .unwrap();
    iss_sle.set_account(sf::ISSUER, gw).unwrap();
    iss_sle.set_u32(sf::SEQUENCE, 10).unwrap();
    iss_sle.set_u32(sf::FLAGS, 0).unwrap();
    iss_sle
        .set_u64(sf::MAXIMUM_AMOUNT, K_MAX_MP_TOKEN_AMOUNT)
        .unwrap();
    iss_sle.set_u64(sf::OUTSTANDING_AMOUNT, 200).unwrap();
    view.raw_insert(iss_k.key, &iss_sle).unwrap();

    let mut no_flag = base_tx(TransactionType::Clawback, gw, 2, BASE_FEE);
    no_flag
        .set_amount(sf::AMOUNT, STAmount::mpt(50, false, mpt_id).unwrap())
        .unwrap();
    no_flag.set_account(sf::HOLDER, alice).unwrap();
    assert_eq!(
        apply_signed(&mut view, no_flag, &gpk, &gsk).ter,
        TER::TecNoPermission
    );

    // Enable LSF_MPT_CAN_CLAWBACK; missing holder MPToken -> TecObjectNotFound.
    iss_sle.set_u32(sf::FLAGS, LSF_MPT_CAN_CLAWBACK).unwrap();
    view.raw_replace(iss_k.key, &iss_sle).unwrap();

    let mut no_tok = base_tx(TransactionType::Clawback, gw, 3, BASE_FEE);
    no_tok
        .set_amount(sf::AMOUNT, STAmount::mpt(50, false, mpt_id).unwrap())
        .unwrap();
    no_tok.set_account(sf::HOLDER, alice).unwrap();
    assert_eq!(
        apply_signed(&mut view, no_tok, &gpk, &gsk).ter,
        TER::TecObjectNotFound
    );

    // Insert locked Alice MPToken with 200 units (works even when locked!).
    let tok_k = Keylet::mptoken(&iss_k.key, &alice);
    let mut tok_sle = STObject::new();
    tok_sle
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
        .unwrap();
    tok_sle.set_account(sf::ACCOUNT, alice).unwrap();
    tok_sle
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    tok_sle.set_u64(sf::MPT_AMOUNT, 200).unwrap();
    tok_sle
        .set_u32(sf::FLAGS, LSF_MPT_LOCKED | LSF_MPT_AUTHORIZED)
        .unwrap();
    view.raw_insert(tok_k.key, &tok_sle).unwrap();

    // Clawback 75 -> holder has 125, OutstandingAmount == 125.
    let mut claw75 = base_tx(TransactionType::Clawback, gw, 4, BASE_FEE);
    claw75
        .set_amount(sf::AMOUNT, STAmount::mpt(75, false, mpt_id).unwrap())
        .unwrap();
    claw75.set_account(sf::HOLDER, alice).unwrap();
    assert_eq!(
        apply_signed(&mut view, claw75, &gpk, &gsk).ter,
        TER::TesSuccess
    );
    assert_eq!(
        view.read(&tok_k).unwrap().unwrap().get_u64(&sf::MPT_AMOUNT),
        Some(125)
    );
    assert_eq!(
        view.read(&iss_k)
            .unwrap()
            .unwrap()
            .get_u64(&sf::OUTSTANDING_AMOUNT),
        Some(125)
    );

    // Clawback 1000 (> 125) -> clamped to 125 -> holder has 0, OutstandingAmount == 0.
    let mut claw1000 = base_tx(TransactionType::Clawback, gw, 5, BASE_FEE);
    claw1000
        .set_amount(sf::AMOUNT, STAmount::mpt(1000, false, mpt_id).unwrap())
        .unwrap();
    claw1000.set_account(sf::HOLDER, alice).unwrap();
    assert_eq!(
        apply_signed(&mut view, claw1000, &gpk, &gsk).ter,
        TER::TesSuccess
    );
    assert_eq!(
        view.read(&tok_k).unwrap().unwrap().get_u64(&sf::MPT_AMOUNT),
        Some(0)
    );
    assert_eq!(
        view.read(&iss_k)
            .unwrap()
            .unwrap()
            .get_u64(&sf::OUTSTANDING_AMOUNT),
        Some(0)
    );

    // Zero balance now -> TecInsufficientFunds.
    let mut claw_empty = base_tx(TransactionType::Clawback, gw, 6, BASE_FEE);
    claw_empty
        .set_amount(sf::AMOUNT, STAmount::mpt(1, false, mpt_id).unwrap())
        .unwrap();
    claw_empty.set_account(sf::HOLDER, alice).unwrap();
    assert_eq!(
        apply_signed(&mut view, claw_empty, &gpk, &gsk).ter,
        TER::TecInsufficientFunds
    );
}

// ============================================================================
// 6. Ticket Mint, Max Sequence, Issuer Burn & Error Matrices
// ============================================================================

#[test]
fn nftoken_ticket_mint_max_seq_burn_by_issuer_and_error_matrix() {
    let (apk, ask, alice) = keypair(70, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(71, KeyType::Secp256k1);
    let (cpk, csk, carol) = keypair(72, KeyType::Ed25519);

    let mut view = setup_ledger(
        &[
            (alice, 500 * XRP, 1),
            (bob, 500 * XRP, 1),
            (carol, 500 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
    );

    // 1. Alice creates a Ticket (seq 1 -> ticket_seq = 2, Alice Sequence becomes 3).
    let mut tc = base_tx(TransactionType::TicketCreate, alice, 1, BASE_FEE);
    tc.set_u32(sf::TICKET_COUNT, 1).unwrap();
    assert_eq!(apply_signed(&mut view, tc, &apk, &ask).ter, TER::TesSuccess);
    assert_eq!(acct_seq(&view, &alice), 3);

    // Alice mints her first NFToken using TicketSequence = 2 (Sequence = 0).
    // FirstNFTokenSequence MUST equal 3 (since Sequence was NOT pre-incremented)!
    let mut tm = base_tx(TransactionType::NFTokenMint, alice, 0, BASE_FEE);
    tm.set_u32(sf::TICKET_SEQUENCE, 2).unwrap();
    tm.set_u32(
        sf::FLAGS,
        TF_FULLY_CANONICAL_SIG | TF_BURNABLE | TF_TRANSFERABLE,
    )
    .unwrap();
    tm.set_u32(sf::NFTOKEN_TAXON, 11).unwrap();
    assert_eq!(apply_signed(&mut view, tm, &apk, &ask).ter, TER::TesSuccess);

    let alice_sle = read_account(&view, &alice).unwrap().unwrap();
    assert_eq!(alice_sle.get_u32(&sf::FIRST_NFTOKEN_SEQUENCE), Some(3));
    assert_eq!(alice_sle.get_u32(&sf::MINTED_NFTOKENS), Some(1));
    let nft_id = create_nftoken_id(K_FLAG_BURNABLE | K_FLAG_TRANSFERABLE, 0, &alice, 11, 3);
    assert!(find_token(&view, &alice, &nft_id).unwrap().is_some());

    // Sell to Bob, then Alice (issuer) burns Bob's burnable token!
    let mut sell = base_tx(TransactionType::NFTokenCreateOffer, alice, 3, BASE_FEE);
    sell.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    sell.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    sell.set_amount(sf::AMOUNT, STAmount::zero_xrp()).unwrap();
    assert_eq!(
        apply_signed(&mut view, sell, &apk, &ask).ter,
        TER::TesSuccess
    );
    let sell_k = Keylet::nftoken_offer(&alice, 3).key;

    let mut acc = base_tx(TransactionType::NFTokenAcceptOffer, bob, 1, BASE_FEE);
    acc.set_h256(sf::NFTOKEN_SELL_OFFER, sell_k).unwrap();
    assert_eq!(
        apply_signed(&mut view, acc, &bpk, &bsk).ter,
        TER::TesSuccess
    );
    assert!(find_token(&view, &bob, &nft_id).unwrap().is_some());

    // Carol cannot burn -> TecNoPermission; Alice (issuer) CAN burn Bob's burnable token!
    let mut carol_burn = base_tx(TransactionType::NFTokenBurn, carol, 1, BASE_FEE);
    carol_burn.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    carol_burn.set_account(sf::OWNER, bob).unwrap();
    assert_eq!(
        apply_signed(&mut view, carol_burn, &cpk, &csk).ter,
        TER::TecNoPermission
    );

    let mut iss_burn = base_tx(TransactionType::NFTokenBurn, alice, 4, BASE_FEE);
    iss_burn.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    iss_burn.set_account(sf::OWNER, bob).unwrap();
    assert_eq!(
        apply_signed(&mut view, iss_burn, &apk, &ask).ter,
        TER::TesSuccess
    );
    assert!(find_token(&view, &bob, &nft_id).unwrap().is_none());

    // 2. Test TecMaxSequenceReached when MintedNFTokens wraps u32::MAX.
    let mut max_sle = read_account(&view, &alice).unwrap().unwrap();
    max_sle.set_u32(sf::MINTED_NFTOKENS, u32::MAX).unwrap();
    view.raw_replace(Keylet::account(&alice).key, &max_sle)
        .unwrap();
    let mut mint_ov = base_tx(TransactionType::NFTokenMint, alice, 5, BASE_FEE);
    mint_ov.set_u32(sf::NFTOKEN_TAXON, 0).unwrap();
    assert_eq!(
        apply_signed(&mut view, mint_ov, &apk, &ask).ter,
        TER::TecMaxSequenceReached
    );
}

#[test]
fn nftoken_iou_transfer_rate_plus_royalty_and_offer_error_matrix() {
    let (apk, ask, alice) = keypair(80, KeyType::Ed25519); // NFT issuer & seller
    let (bpk, bsk, bob) = keypair(81, KeyType::Secp256k1); // buyer
    let (cpk, csk, carol) = keypair(82, KeyType::Ed25519); // 2nd seller
    let (gpk, gsk, gw) = keypair(83, KeyType::Secp256k1); // IOU issuer with TransferRate

    let mut view = setup_ledger(
        &[
            (alice, 500 * XRP, 1),
            (bob, 500 * XRP, 1),
            (carol, 500 * XRP, 1),
            (gw, 500 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
    );

    // Set 1% gateway TransferRate on gw (1_010_000_000).
    let mut tr_tx = base_tx(TransactionType::AccountSet, gw, 1, BASE_FEE);
    tr_tx.set_u32(sf::TRANSFER_RATE, 1_010_000_000).unwrap();
    assert_eq!(
        apply_signed(&mut view, tr_tx, &gpk, &gsk).ter,
        TER::TesSuccess
    );

    // Setup trustlines for bob and carol first (NOT alice yet, to test TecNoLine on royalty!).
    set_trustline(&mut view, bob, &bpk, &bsk, iou(10_000, 0, usd(), gw), 0);
    set_trustline(&mut view, carol, &cpk, &csk, iou(10_000, 0, usd(), gw), 0);
    pay(&mut view, gw, &gpk, &gsk, bob, iou(1000, 0, usd(), gw));

    // Alice mints transferable NFT with 10% TransferFee (10_000) and transfers free to Carol.
    let mut mint = base_tx(TransactionType::NFTokenMint, alice, 1, BASE_FEE);
    mint.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_TRANSFERABLE)
        .unwrap();
    mint.set_u32(sf::NFTOKEN_TAXON, 1).unwrap();
    mint.set_u16(sf::TRANSFER_FEE, 10_000).unwrap();
    assert_eq!(
        apply_signed(&mut view, mint, &apk, &ask).ter,
        TER::TesSuccess
    );
    let nft_id = create_nftoken_id(K_FLAG_TRANSFERABLE, 10_000, &alice, 1, 1);

    let mut s_free = base_tx(TransactionType::NFTokenCreateOffer, alice, 2, BASE_FEE);
    s_free
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    s_free.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    s_free.set_amount(sf::AMOUNT, STAmount::zero_xrp()).unwrap();
    assert_eq!(
        apply_signed(&mut view, s_free, &apk, &ask).ter,
        TER::TesSuccess
    );
    let mut acc_free = base_tx(TransactionType::NFTokenAcceptOffer, carol, 2, BASE_FEE);
    acc_free
        .set_h256(sf::NFTOKEN_SELL_OFFER, Keylet::nftoken_offer(&alice, 2).key)
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, acc_free, &cpk, &csk).ter,
        TER::TesSuccess
    );

    // Carol tries to create a 100 USD sell offer, but Alice (NFT issuer) has no USD trustline -> TecNoLine!
    let mut carol_sell_fail = base_tx(TransactionType::NFTokenCreateOffer, carol, 3, BASE_FEE);
    carol_sell_fail
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    carol_sell_fail.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    carol_sell_fail
        .set_amount(sf::AMOUNT, iou(100, 0, usd(), gw))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, carol_sell_fail, &cpk, &csk).ter,
        TER::TecNoLine
    );

    // Alice opens USD trustline -> Carol's 100 USD sell offer succeeds!
    set_trustline(&mut view, alice, &apk, &ask, iou(10_000, 0, usd(), gw), 0);
    let mut carol_sell = base_tx(TransactionType::NFTokenCreateOffer, carol, 4, BASE_FEE);
    carol_sell
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL_NFTOKEN)
        .unwrap();
    carol_sell.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
    carol_sell
        .set_amount(sf::AMOUNT, iou(100, 0, usd(), gw))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, carol_sell, &cpk, &csk).ter,
        TER::TesSuccess
    );
    let sell_id = Keylet::nftoken_offer(&carol, 4).key;

    // Bob accepts Carol's 100 USD sell offer:
    // - Royalty = 10% of 100 = 10 USD to Alice; with 1% gw transfer rate, Bob pays 10.1 USD.
    // - Remainder = 90 USD to Carol; with 1% gw transfer rate, Bob pays 90.9 USD.
    // - Total deducted from Bob = 101 USD!
    let mut bob_acc = base_tx(TransactionType::NFTokenAcceptOffer, bob, 2, BASE_FEE);
    bob_acc.set_h256(sf::NFTOKEN_SELL_OFFER, sell_id).unwrap();
    assert_eq!(
        apply_signed(&mut view, bob_acc, &bpk, &bsk).ter,
        TER::TesSuccess
    );

    let sb = Sandbox::new(&view, ApplyFlags::NONE);
    assert_eq!(
        account_holds(
            &sb,
            &alice,
            &usd(),
            &gw,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance
        )
        .unwrap(),
        iou(10, 0, usd(), gw)
    );
    assert_eq!(
        account_holds(
            &sb,
            &carol,
            &usd(),
            &gw,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance
        )
        .unwrap(),
        iou(90, 0, usd(), gw)
    );
    assert_eq!(
        account_holds(
            &sb,
            &bob,
            &usd(),
            &gw,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance
        )
        .unwrap(),
        iou(899, 0, usd(), gw)
    );

    // Offer cancel & accept error matrices:
    let mut cancel_empty = base_tx(TransactionType::NFTokenCancelOffer, bob, 3, BASE_FEE);
    cancel_empty
        .set_vector256(sf::NFTOKEN_OFFERS, vec![])
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, cancel_empty, &bpk, &bsk).ter,
        TER::TemMalformed
    );

    let dup_id = Hash256([0x33; 32]);
    let mut cancel_dup = base_tx(TransactionType::NFTokenCancelOffer, bob, 3, BASE_FEE);
    cancel_dup
        .set_vector256(sf::NFTOKEN_OFFERS, vec![dup_id, dup_id])
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, cancel_dup, &bpk, &bsk).ter,
        TER::TemMalformed
    );

    let mut cancel_zero = base_tx(TransactionType::NFTokenCancelOffer, bob, 3, BASE_FEE);
    cancel_zero
        .set_vector256(sf::NFTOKEN_OFFERS, vec![Hash256::ZERO])
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, cancel_zero, &bpk, &bsk).ter,
        TER::TemMalformed
    );

    // AcceptOffer: neither offer -> TemMalformed; BrokerFee in direct mode -> TemMalformed.
    let acc_none = base_tx(TransactionType::NFTokenAcceptOffer, bob, 3, BASE_FEE);
    assert_eq!(
        apply_signed(&mut view, acc_none, &bpk, &bsk).ter,
        TER::TemMalformed
    );
    let mut acc_bad_bf = base_tx(TransactionType::NFTokenAcceptOffer, bob, 3, BASE_FEE);
    acc_bad_bf.set_h256(sf::NFTOKEN_SELL_OFFER, dup_id).unwrap();
    acc_bad_bf
        .set_amount(sf::NFTOKEN_BROKER_FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, acc_bad_bf, &bpk, &bsk).ter,
        TER::TemMalformed
    );
}
