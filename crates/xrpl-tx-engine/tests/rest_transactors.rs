//! Remaining rippled transactors outside the vault, lending and sponsor families:
//! `LedgerStateFix` (53), ported from `rippled`'s `FixNFTokenPageLinks_test.cpp` and the
//! `BookExchangeRate` cases in `PermissionedDEX_test.cpp`; `TransactionProposalCancel` (94),
//! ported from `TransactionProposalCancel_test.cpp`; and `TransactionProposalCreate` (95).

use xrpl_codec::{
    sf, sign_transaction, Currency, LedgerEntryType, STAmount, STArray, STObject, TransactionType,
};
use xrpl_crypto::{AccountId, Hash256, KeyType, PublicKey, SecretKey, Seed};
use xrpl_tx_engine::flags::{ApplyFlags, TF_FULLY_CANONICAL_SIG};
use xrpl_tx_engine::{
    apply_transaction, create_account_root, feature_ids, read_account, ApplyResult, FeeSettings,
    Keylet, OpenView, ReadView, Rules, TER,
};

const XRP: u64 = 1_000_000;
/// `FeeSettings::default().reserve_increment_drops`: LedgerStateFix's base fee.
const FIX_FEE: u64 = 2_000_000;
/// `tfPassive`, which is outside `tfUniversalMask`.
const TF_PASSIVE: u32 = 0x0001_0000;

struct Acct {
    pk: PublicKey,
    sk: SecretKey,
    id: AccountId,
}

fn acct(seed_byte: u8) -> Acct {
    let seed = Seed::from_bytes([seed_byte; 16]);
    let (apk, ask) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
    Acct {
        id: apk.account_id(),
        pk: apk.0,
        sk: ask.as_secret_key().clone(),
    }
}

fn rules_with(on: &[Hash256], off: &[Hash256]) -> Rules {
    let mut r = Rules::mainnet_defaults();
    for id in on {
        r.enable(*id);
    }
    for id in off {
        r.disable(id);
    }
    r
}

fn fix_rules() -> Rules {
    rules_with(
        &[
            feature_ids::FIX_NF_TOKEN_PAGE_LINKS,
            feature_ids::FIX_CLEANUP3_2_0,
        ],
        &[],
    )
}

fn ledger(rules: Rules, open: bool, accounts: &[(AccountId, u64)]) -> OpenView {
    let mut view = OpenView::genesis(rules, FeeSettings::default(), open);
    let mut total = 0u64;
    for &(id, bal) in accounts {
        let sle = create_account_root(id, bal, 1).unwrap();
        view.raw_insert(Keylet::account(&id).key, &sle).unwrap();
        total += bal;
    }
    view.header_mut().drops = total;
    view.header_mut().ledger_seq = 2;
    view.header_mut().parent_close_time = 1000;
    view
}

fn base_tx(tt: TransactionType, a: &Acct, seq: u32, fee: u64) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    tx.set_account(sf::ACCOUNT, a.id).unwrap();
    tx.set_u32(sf::SEQUENCE, seq).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(fee).unwrap()).unwrap();
    tx
}

fn run(view: &mut OpenView, mut tx: STObject, signer: &Acct) -> ApplyResult {
    sign_transaction(&mut tx, &signer.pk, &signer.sk).unwrap();
    apply_transaction(view, tx, ApplyFlags::NONE).unwrap()
}

fn seq_of(view: &dyn ReadView, id: &AccountId) -> u32 {
    read_account(view, id)
        .unwrap()
        .unwrap()
        .get_u32(&sf::SEQUENCE)
        .unwrap()
}

fn drops_of(view: &dyn ReadView, id: &AccountId) -> u64 {
    match read_account(view, id)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
    {
        STAmount::Xrp { drops, .. } => drops,
        _ => panic!("expected XRP balance"),
    }
}

// --------------------------------------------------------------------------
// LedgerStateFix (53)
// --------------------------------------------------------------------------

/// `ledger_state_fix::nftPageLinks(acct, owner)`.
fn nft_page_links(a: &Acct, seq: u32, owner: &AccountId, fee: u64) -> STObject {
    let mut tx = base_tx(TransactionType::LedgerStateFix, a, seq, fee);
    tx.set_u16(sf::LEDGER_FIX_TYPE, 1).unwrap();
    tx.set_account(sf::OWNER, *owner).unwrap();
    tx
}

/// `ledger_state_fix::bookExchangeRate(acct, bookDir)`.
fn book_exchange_rate(a: &Acct, seq: u32, dir: Hash256, fee: u64) -> STObject {
    let mut tx = base_tx(TransactionType::LedgerStateFix, a, seq, fee);
    tx.set_u16(sf::LEDGER_FIX_TYPE, 2).unwrap();
    tx.set_h256(sf::BOOK_DIRECTORY, dir).unwrap();
    tx
}

fn page_key(owner: &AccountId, low: [u8; 12]) -> Hash256 {
    let mut k = [0u8; 32];
    k[..20].copy_from_slice(owner.as_bytes());
    k[20..].copy_from_slice(&low);
    Hash256(k)
}

fn low(b: u8) -> [u8; 12] {
    let mut l = [0u8; 12];
    l[11] = b;
    l
}

/// A token ID whose low 96 bits end in `b` (the page-placement bits).
fn token_id(b: u8) -> Hash256 {
    let mut id = [0x11u8; 32];
    id[20..31].fill(0);
    id[31] = b;
    Hash256(id)
}

fn nft_page(tokens: &[u8], prev: Option<Hash256>, next: Option<Hash256>) -> STObject {
    let mut arr = STArray::new();
    for &t in tokens {
        let mut nft = STObject::new();
        nft.set_h256(sf::NFTOKEN_ID, token_id(t)).unwrap();
        arr.push(sf::NFTOKEN, nft).unwrap();
    }
    let mut page = STObject::new();
    page.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage.as_u16())
        .unwrap();
    page.set_u32(sf::FLAGS, 0).unwrap();
    page.set_array(sf::NFTOKENS, arr).unwrap();
    if let Some(p) = prev {
        page.set_h256(sf::PREVIOUS_PAGE_MIN, p).unwrap();
    }
    if let Some(n) = next {
        page.set_h256(sf::NEXT_PAGE_MIN, n).unwrap();
    }
    page
}

fn read_page(view: &dyn ReadView, key: Hash256) -> Option<STObject> {
    view.read(&Keylet::new(key, LedgerEntryType::NFTokenPage))
        .unwrap()
}

fn set_owner_count(view: &mut OpenView, id: &AccountId, n: u32) {
    let mut sle = read_account(view, id).unwrap().unwrap();
    sle.set_u32(sf::OWNER_COUNT, n).unwrap();
    view.raw_replace(Keylet::account(id).key, &sle).unwrap();
}

#[test]
fn ledger_state_fix_preflight_preclaim_errors() {
    let alice = acct(0x51);
    let carol = acct(0x52);

    // Disabled without fixNFTokenPageLinks.
    {
        let mut view = ledger(
            rules_with(&[], &[feature_ids::FIX_NF_TOKEN_PAGE_LINKS]),
            false,
            &[(alice.id, 1000 * XRP)],
        );
        let r = run(
            &mut view,
            nft_page_links(&alice, 1, &alice.id, FIX_FEE),
            &alice,
        );
        assert_eq!(r.ter, TER::TemDisabled);
    }

    // Open ledger: the base fee is one owner reserve, so a 10-drop fee is too low.
    {
        let mut view = ledger(fix_rules(), true, &[(alice.id, 1000 * XRP)]);
        let r = run(&mut view, nft_page_links(&alice, 1, &alice.id, 10), &alice);
        assert_eq!(r.ter, TER::TelInsufFeeP);
        let r = run(
            &mut view,
            nft_page_links(&alice, 1, &alice.id, FIX_FEE),
            &alice,
        );
        // Alice owns no NFToken pages: nothing to fix, fee claimed.
        assert_eq!(r.ter, TER::TecFailedProcessing);
    }

    let mut view = ledger(fix_rules(), false, &[(alice.id, 1000 * XRP)]);

    // Invalid flags.
    let mut tx = nft_page_links(&alice, 1, &alice.id, FIX_FEE);
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_PASSIVE)
        .unwrap();
    assert_eq!(run(&mut view, tx, &alice).ter, TER::TemInvalidFlag);

    // NfTokenPageLink requires sfOwner.
    let mut tx = nft_page_links(&alice, 1, &alice.id, FIX_FEE);
    tx.remove(&sf::OWNER);
    assert_eq!(run(&mut view, tx, &alice).ter, TER::TemInvalid);

    // ...and rejects the BookExchangeRate field.
    let mut tx = nft_page_links(&alice, 1, &alice.id, FIX_FEE);
    tx.set_h256(sf::BOOK_DIRECTORY, Hash256([1u8; 32])).unwrap();
    assert_eq!(run(&mut view, tx, &alice).ter, TER::TemInvalid);

    // Invalid LedgerFixType codes.
    for bad in [0u16, 3, 200] {
        let mut tx = nft_page_links(&alice, 1, &alice.id, FIX_FEE);
        tx.set_u16(sf::LEDGER_FIX_TYPE, bad).unwrap();
        assert_eq!(
            run(&mut view, tx, &alice).ter,
            TER::TefInvalidLedgerFixType,
            "fix type {bad}"
        );
    }

    // BookExchangeRate requires sfBookDirectory and rejects sfOwner.
    let mut tx = book_exchange_rate(&alice, 1, Hash256([1u8; 32]), FIX_FEE);
    tx.remove(&sf::BOOK_DIRECTORY);
    assert_eq!(run(&mut view, tx, &alice).ter, TER::TemInvalid);
    let mut tx = book_exchange_rate(&alice, 1, Hash256([1u8; 32]), FIX_FEE);
    tx.set_account(sf::OWNER, alice.id).unwrap();
    assert_eq!(run(&mut view, tx, &alice).ter, TER::TemInvalid);

    // Nothing above consumed a sequence or a fee.
    assert_eq!(seq_of(&view, &alice.id), 1);
    assert_eq!(drops_of(&view, &alice.id), 1000 * XRP);

    // Preclaim: the owner account must exist. The fee (one owner reserve) is claimed.
    let r = run(
        &mut view,
        nft_page_links(&alice, 1, &carol.id, FIX_FEE),
        &alice,
    );
    assert_eq!(r.ter, TER::TecObjectNotFound);
    assert_eq!(seq_of(&view, &alice.id), 2);
    assert_eq!(drops_of(&view, &alice.id), 1000 * XRP - FIX_FEE);

    // BookExchangeRate is gated on fixCleanup3_2_0 inside preflight.
    let mut view = ledger(
        rules_with(
            &[feature_ids::FIX_NF_TOKEN_PAGE_LINKS],
            &[feature_ids::FIX_CLEANUP3_2_0],
        ),
        false,
        &[(alice.id, 1000 * XRP)],
    );
    let r = run(
        &mut view,
        book_exchange_rate(&alice, 1, Hash256([1u8; 32]), FIX_FEE),
        &alice,
    );
    assert_eq!(r.ter, TER::TemDisabled);
    // The NFToken page fix still works on that ledger.
    let r = run(
        &mut view,
        nft_page_links(&alice, 1, &alice.id, FIX_FEE),
        &alice,
    );
    assert_eq!(r.ter, TER::TecFailedProcessing);
}

#[test]
fn ledger_state_fix_repairs_nftoken_page_links() {
    let alice = acct(0x53);
    let bob = acct(0x54);
    let mut view = ledger(
        fix_rules(),
        false,
        &[(alice.id, 1000 * XRP), (bob.id, 1000 * XRP)],
    );

    // Bob: a single final page with no links. Nothing to fix.
    let bob_last = page_key(&bob.id, [0xFF; 12]);
    view.raw_insert(bob_last, &nft_page(&[0x05], None, None))
        .unwrap();
    set_owner_count(&mut view, &bob.id, 1);
    let r = run(
        &mut view,
        nft_page_links(&alice, 1, &bob.id, FIX_FEE),
        &alice,
    );
    assert_eq!(r.ter, TER::TecFailedProcessing);

    // Bob's single final page picks up a stray PreviousPageMin: it is removed.
    let prev_stray = page_key(&bob.id, low(0x01));
    view.raw_replace(bob_last, &nft_page(&[0x05], Some(prev_stray), None))
        .unwrap();
    let r = run(
        &mut view,
        nft_page_links(&alice, 2, &bob.id, FIX_FEE),
        &alice,
    );
    assert_eq!(r.ter, TER::TesSuccess);
    let page = read_page(&view, bob_last).unwrap();
    assert!(!page.contains(&sf::PREVIOUS_PAGE_MIN));
    assert!(!page.contains(&sf::NEXT_PAGE_MIN));

    // Alice: three pages with broken links. P1 has a stray previous link and no next link,
    // P2 has no links, the final page points back at P1 instead of P2.
    let p1 = page_key(&alice.id, low(0x10));
    let p2 = page_key(&alice.id, low(0x20));
    let p3 = page_key(&alice.id, [0xFF; 12]);
    let stray = page_key(&alice.id, low(0x01));
    view.raw_insert(p1, &nft_page(&[0x05, 0x06], Some(stray), None))
        .unwrap();
    view.raw_insert(p2, &nft_page(&[0x15], None, None)).unwrap();
    view.raw_insert(p3, &nft_page(&[0x25], Some(p1), None))
        .unwrap();
    set_owner_count(&mut view, &alice.id, 3);

    let r = run(
        &mut view,
        nft_page_links(&alice, 3, &alice.id, FIX_FEE),
        &alice,
    );
    assert_eq!(r.ter, TER::TesSuccess);
    let (s1, s2, s3) = (
        read_page(&view, p1).unwrap(),
        read_page(&view, p2).unwrap(),
        read_page(&view, p3).unwrap(),
    );
    assert_eq!(s1.get_h256(&sf::PREVIOUS_PAGE_MIN), None);
    assert_eq!(s1.get_h256(&sf::NEXT_PAGE_MIN), Some(p2));
    assert_eq!(s2.get_h256(&sf::PREVIOUS_PAGE_MIN), Some(p1));
    assert_eq!(s2.get_h256(&sf::NEXT_PAGE_MIN), Some(p3));
    assert_eq!(s3.get_h256(&sf::PREVIOUS_PAGE_MIN), Some(p2));
    assert_eq!(s3.get_h256(&sf::NEXT_PAGE_MIN), None);
    assert_eq!(drops_of(&view, &alice.id), 1000 * XRP - 3 * FIX_FEE);

    // Running it again finds nothing to fix.
    let r = run(
        &mut view,
        nft_page_links(&alice, 4, &alice.id, FIX_FEE),
        &alice,
    );
    assert_eq!(r.ter, TER::TecFailedProcessing);
}

#[test]
fn ledger_state_fix_moves_misplaced_last_nftoken_page() {
    let alice = acct(0x55);
    let carol = acct(0x56);
    let mut view = ledger(
        fix_rules(),
        false,
        &[(alice.id, 1000 * XRP), (carol.id, 1000 * XRP)],
    );

    // Two pages and no page at the final key (the pre-fixNFTokenPageLinks burn bug).
    let p1 = page_key(&alice.id, low(0x10));
    let p2 = page_key(&alice.id, low(0x20));
    let last = page_key(&alice.id, [0xFF; 12]);
    view.raw_insert(p1, &nft_page(&[0x05], None, Some(p2)))
        .unwrap();
    view.raw_insert(p2, &nft_page(&[0x15, 0x16], Some(p1), None))
        .unwrap();
    set_owner_count(&mut view, &alice.id, 2);

    // Anyone may submit the fix for alice.
    let r = run(
        &mut view,
        nft_page_links(&carol, 1, &alice.id, FIX_FEE),
        &carol,
    );
    assert_eq!(r.ter, TER::TesSuccess);

    assert!(read_page(&view, p2).is_none(), "misplaced last page erased");
    let moved = read_page(&view, last).expect("contents moved to the final page key");
    assert_eq!(moved.get_h256(&sf::PREVIOUS_PAGE_MIN), Some(p1));
    assert!(!moved.contains(&sf::NEXT_PAGE_MIN));
    let ids: Vec<Hash256> = moved
        .get_array(&sf::NFTOKENS)
        .unwrap()
        .iter()
        .map(|(_, t)| t.get_h256(&sf::NFTOKEN_ID).unwrap())
        .collect();
    assert_eq!(ids, vec![token_id(0x15), token_id(0x16)]);
    assert_eq!(
        read_page(&view, p1).unwrap().get_h256(&sf::NEXT_PAGE_MIN),
        Some(last)
    );
    // The owner count does not change: one page added, one removed.
    assert_eq!(
        read_account(&view, &alice.id)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(2)
    );

    // A single misplaced page (not at the final key) also moves.
    let lone = page_key(&carol.id, low(0x30));
    let carol_last = page_key(&carol.id, [0xFF; 12]);
    view.raw_insert(lone, &nft_page(&[0x25], None, None))
        .unwrap();
    set_owner_count(&mut view, &carol.id, 1);
    let r = run(
        &mut view,
        nft_page_links(&carol, 2, &carol.id, FIX_FEE),
        &carol,
    );
    assert_eq!(r.ter, TER::TesSuccess);
    assert!(read_page(&view, lone).is_none());
    let moved = read_page(&view, carol_last).unwrap();
    assert!(!moved.contains(&sf::PREVIOUS_PAGE_MIN));
    assert!(!moved.contains(&sf::NEXT_PAGE_MIN));
}

#[test]
fn ledger_state_fix_book_exchange_rate() {
    let gw = acct(0x57);
    let carol = acct(0x58);
    let mut view = ledger(
        fix_rules(),
        false,
        &[(gw.id, 1000 * XRP), (carol.id, 1000 * XRP)],
    );

    // The issuer offers its own USD for XRP, which creates a book directory.
    let usd = Currency::from_iso("USD").unwrap();
    let mut offer = base_tx(TransactionType::OfferCreate, &gw, 1, 10);
    offer
        .set_amount(sf::TAKER_PAYS, STAmount::xrp(100 * XRP).unwrap())
        .unwrap();
    offer
        .set_amount(sf::TAKER_GETS, STAmount::iou(40, 0, usd, gw.id).unwrap())
        .unwrap();
    assert_eq!(run(&mut view, offer, &gw).ter, TER::TesSuccess);
    let offer_sle = view
        .read(&Keylet::offer(&gw.id, 1))
        .unwrap()
        .expect("offer");
    let dir_key = offer_sle.get_h256(&sf::BOOK_DIRECTORY).unwrap();
    let dir_keylet = Keylet::new(dir_key, LedgerEntryType::DirectoryNode);
    let quality = Keylet::get_quality(&dir_key);
    assert_eq!(
        view.read(&dir_keylet)
            .unwrap()
            .unwrap()
            .get_u64(&sf::EXCHANGE_RATE),
        Some(quality)
    );

    // Preclaim: the directory must exist.
    let r = run(
        &mut view,
        book_exchange_rate(&carol, 1, Hash256([1u8; 32]), FIX_FEE),
        &carol,
    );
    assert_eq!(r.ter, TER::TecObjectNotFound);

    // A key that holds an AccountRoot is not a directory either.
    let r = run(
        &mut view,
        book_exchange_rate(&carol, 2, Keylet::account(&gw.id).key, FIX_FEE),
        &carol,
    );
    assert_eq!(r.ter, TER::TecObjectNotFound);

    // An owner directory has no ExchangeRate.
    let r = run(
        &mut view,
        book_exchange_rate(&carol, 3, Keylet::owner_dir(&gw.id).key, FIX_FEE),
        &carol,
    );
    assert_eq!(r.ter, TER::TecNoPermission);

    // A correct ExchangeRate leaves nothing to repair.
    let r = run(
        &mut view,
        book_exchange_rate(&carol, 4, dir_key, FIX_FEE),
        &carol,
    );
    assert_eq!(r.ter, TER::TecNoPermission);

    // Corrupt the ExchangeRate the way the pre-fixCleanup3_2_0 hybrid-offer crossing did.
    let mut dir = view.read(&dir_keylet).unwrap().unwrap();
    dir.set_u64(sf::EXCHANGE_RATE, quality + 1).unwrap();
    view.raw_replace(dir_key, &dir).unwrap();

    let r = run(
        &mut view,
        book_exchange_rate(&carol, 5, dir_key, FIX_FEE),
        &carol,
    );
    assert_eq!(r.ter, TER::TesSuccess);
    assert_eq!(
        view.read(&dir_keylet)
            .unwrap()
            .unwrap()
            .get_u64(&sf::EXCHANGE_RATE),
        Some(quality)
    );
    assert_eq!(drops_of(&view, &carol.id), 1000 * XRP - 5 * FIX_FEE);

    // Submitting again fails: nothing to fix.
    let r = run(
        &mut view,
        book_exchange_rate(&carol, 6, dir_key, FIX_FEE),
        &carol,
    );
    assert_eq!(r.ter, TER::TecNoPermission);
}

// --------------------------------------------------------------------------
// TransactionProposalCancel (94)
// --------------------------------------------------------------------------

/// `featureCosign` plus `Sponsor` (for the sponsored-reserve release case).
fn cosign_rules() -> Rules {
    rules_with(&[feature_ids::COSIGN, feature_ids::SPONSOR], &[])
}

/// `proposal::cancel(account, proposalID)`.
fn cancel_tx(a: &Acct, seq: u32, id: Hash256) -> STObject {
    let mut tx = base_tx(TransactionType::TransactionProposalCancel, a, seq, 10);
    tx.set_h256(sf::PROPOSAL_ID, id).unwrap();
    tx
}

/// Creates one Ticket for `target` with a real `TicketCreate`, returning its sequence.
fn create_ticket(view: &mut OpenView, target: &Acct) -> u32 {
    let seq = seq_of(&*view, &target.id);
    let mut tx = base_tx(TransactionType::TicketCreate, target, seq, 10);
    tx.set_u32(sf::TICKET_COUNT, 1).unwrap();
    assert_eq!(run(view, tx, target).ter, TER::TesSuccess);
    seq + 1
}

/// `proposal::unsignedPayload(env, pay(target, dest, XRP(1)), ticketSeq)`.
fn unsigned_payment(target: &AccountId, dest: &AccountId, ticket: u32) -> STObject {
    let mut p = STObject::new();
    p.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
        .unwrap();
    p.set_u32(sf::FLAGS, 0).unwrap();
    p.set_account(sf::ACCOUNT, *target).unwrap();
    p.set_u32(sf::SEQUENCE, 0).unwrap();
    p.set_u32(sf::TICKET_SEQUENCE, ticket).unwrap();
    p.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
    p.set_vl(sf::SIGNING_PUB_KEY, Vec::new()).unwrap();
    p.set_account(sf::DESTINATION, *dest).unwrap();
    p.set_amount(sf::AMOUNT, STAmount::xrp(XRP).unwrap())
        .unwrap();
    p
}

fn u32_field(view: &dyn ReadView, id: &AccountId, f: &xrpl_codec::SField) -> u32 {
    read_account(view, id)
        .unwrap()
        .unwrap()
        .get_u32(f)
        .unwrap_or(0)
}

fn bump(view: &mut OpenView, id: &AccountId, f: xrpl_codec::SField, by: u32) {
    let mut sle = read_account(view, id).unwrap().unwrap();
    let cur = sle.get_u32(&f).unwrap_or(0);
    sle.set_u32(f, cur + by).unwrap();
    view.raw_replace(Keylet::account(id).key, &sle).unwrap();
}

/// Seeds the state rippled's `TransactionProposalCreate::doApply` leaves behind: the entry keyed
/// `txProposal(target, ticket)`, its slot in the Owner's directory, and the Owner's reserve
/// increments (moved onto `sponsor` when the Create was reserve-sponsored).
fn seed_proposal(
    view: &mut OpenView,
    owner: &AccountId,
    proposed: STObject,
    expiration: u32,
    sponsor: Option<&AccountId>,
) -> Hash256 {
    let target = proposed.get_account(&sf::ACCOUNT).unwrap();
    let ticket = proposed.get_u32(&sf::TICKET_SEQUENCE).unwrap();
    let key = Keylet::tx_proposal(&target, ticket).key;
    let count = if proposed.get_u16(&sf::TRANSACTION_TYPE) == Some(TransactionType::Batch.as_u16())
    {
        10
    } else {
        5
    };

    let dir_keylet = Keylet::owner_dir(owner);
    let existing = view.read(&dir_keylet).unwrap();
    let mut dir = existing.clone().unwrap_or_else(|| {
        let mut d = STObject::new();
        d.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
        d.set_u32(sf::FLAGS, 0).unwrap();
        d.set_account(sf::OWNER, *owner).unwrap();
        d.set_h256(sf::ROOT_INDEX, dir_keylet.key).unwrap();
        d
    });
    let mut indexes = dir
        .get_vector256(&sf::INDEXES)
        .map(<[Hash256]>::to_vec)
        .unwrap_or_default();
    indexes.push(key);
    indexes.sort();
    dir.set_vector256(sf::INDEXES, indexes).unwrap();
    if existing.is_some() {
        view.raw_replace(dir_keylet.key, &dir).unwrap();
    } else {
        view.raw_insert(dir_keylet.key, &dir).unwrap();
    }

    let mut sle = STObject::new();
    sle.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        LedgerEntryType::TransactionProposal.as_u16(),
    )
    .unwrap();
    sle.set_u32(sf::FLAGS, 0).unwrap();
    sle.set_account(sf::OWNER, *owner).unwrap();
    sle.set_object(sf::PROPOSED_TRANSACTION, proposed).unwrap();
    sle.set_u32(sf::EXPIRATION, expiration).unwrap();
    sle.set_u64(sf::OWNER_NODE, 0).unwrap();
    if let Some(sp) = sponsor {
        sle.set_account(sf::SPONSOR, *sp).unwrap();
    }
    view.raw_insert(key, &sle).unwrap();

    bump(view, owner, sf::OWNER_COUNT, count);
    if let Some(sp) = sponsor {
        bump(view, owner, sf::SPONSORED_OWNER_COUNT, count);
        bump(view, sp, sf::SPONSORING_OWNER_COUNT, count);
    }
    key
}

fn proposal_exists(view: &dyn ReadView, key: Hash256) -> bool {
    view.read(&Keylet::new(key, LedgerEntryType::TransactionProposal))
        .unwrap()
        .is_some()
}

#[test]
fn transaction_proposal_cancel_preflight_preclaim() {
    let alice = acct(0x61);
    let target = acct(0x62);
    let bob = acct(0x63);

    // Disabled without featureCosign.
    {
        let mut view = ledger(
            rules_with(&[], &[feature_ids::COSIGN]),
            false,
            &[(alice.id, 10_000 * XRP)],
        );
        let r = run(&mut view, cancel_tx(&alice, 1, Hash256([1u8; 32])), &alice);
        assert_eq!(r.ter, TER::TemDisabled);
    }

    let mut view = ledger(
        cosign_rules(),
        false,
        &[
            (alice.id, 10_000 * XRP),
            (target.id, 10_000 * XRP),
            (bob.id, 10_000 * XRP),
        ],
    );

    // Malformed: zero ProposalID, missing ProposalID, a non-universal flag.
    let r = run(&mut view, cancel_tx(&alice, 1, Hash256::ZERO), &alice);
    assert_eq!(r.ter, TER::TemMalformed);
    let mut tx = cancel_tx(&alice, 1, Hash256([1u8; 32]));
    tx.remove(&sf::PROPOSAL_ID);
    assert_eq!(run(&mut view, tx, &alice).ter, TER::TemMalformed);
    let mut tx = cancel_tx(&alice, 1, Hash256([1u8; 32]));
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_PASSIVE)
        .unwrap();
    assert_eq!(run(&mut view, tx, &alice).ter, TER::TemInvalidFlag);
    assert_eq!(seq_of(&view, &alice.id), 1);

    // No such entry: fee claimed.
    let r = run(&mut view, cancel_tx(&alice, 1, Hash256([1u8; 32])), &alice);
    assert_eq!(r.ter, TER::TecNoEntry);
    assert_eq!(drops_of(&view, &alice.id), 10_000 * XRP - 10);

    // The ID of a live entry of another type (the target's Ticket) names no proposal.
    let ticket = create_ticket(&mut view, &target);
    let ticket_key = Keylet::ticket(&target.id, ticket).key;
    let r = run(&mut view, cancel_tx(&alice, 2, ticket_key), &alice);
    assert_eq!(r.ter, TER::TecNoEntry);

    // A live proposal: a third party may not cancel it.
    let id = seed_proposal(
        &mut view,
        &alice.id,
        unsigned_payment(&target.id, &bob.id, ticket),
        1000 + 1000,
        None,
    );
    assert_eq!(u32_field(&view, &alice.id, &sf::OWNER_COUNT), 5);
    let r = run(&mut view, cancel_tx(&bob, 1, id), &bob);
    assert_eq!(r.ter, TER::TecNoPermission);
    assert!(proposal_exists(&view, id));
    assert_eq!(u32_field(&view, &alice.id, &sf::OWNER_COUNT), 5);

    // The Owner cancels: entry, directory slot and the five reserve increments go. The
    // Ticket the proposal was keyed to stays.
    let r = run(&mut view, cancel_tx(&alice, 3, id), &alice);
    assert_eq!(r.ter, TER::TesSuccess);
    assert!(!proposal_exists(&view, id));
    assert_eq!(u32_field(&view, &alice.id, &sf::OWNER_COUNT), 0);
    let dir = view
        .read(&Keylet::owner_dir(&alice.id))
        .unwrap()
        .expect("owner directory root is kept");
    assert!(dir.get_vector256(&sf::INDEXES).unwrap_or(&[]).is_empty());
    assert!(view
        .read(&Keylet::ticket(&target.id, ticket))
        .unwrap()
        .is_some());
    assert_eq!(u32_field(&view, &target.id, &sf::OWNER_COUNT), 1);

    // A second cancel finds nothing.
    let r = run(&mut view, cancel_tx(&alice, 4, id), &alice);
    assert_eq!(r.ter, TER::TecNoEntry);
}

#[test]
fn transaction_proposal_cancel_target_and_delegate() {
    let alice = acct(0x64);
    let target = acct(0x65);
    let bob = acct(0x66);
    let carol = acct(0x67);
    let mut view = ledger(
        cosign_rules(),
        false,
        &[
            (alice.id, 10_000 * XRP),
            (target.id, 10_000 * XRP),
            (bob.id, 10_000 * XRP),
            (carol.id, 10_000 * XRP),
        ],
    );

    // The target (the proposed transaction's Account) may refuse a live proposal.
    let t1 = create_ticket(&mut view, &target);
    let id = seed_proposal(
        &mut view,
        &alice.id,
        unsigned_payment(&target.id, &bob.id, t1),
        5000,
        None,
    );
    let tseq = seq_of(&view, &target.id);
    let r = run(&mut view, cancel_tx(&target, tseq, id), &target);
    assert_eq!(r.ter, TER::TesSuccess);
    assert!(!proposal_exists(&view, id));
    assert_eq!(u32_field(&view, &alice.id, &sf::OWNER_COUNT), 0);
    assert_eq!(u32_field(&view, &target.id, &sf::OWNER_COUNT), 1);

    // So may the Delegate named in the stored payload, whether or not that delegation exists.
    let t2 = create_ticket(&mut view, &target);
    let mut payload = unsigned_payment(&target.id, &bob.id, t2);
    payload.set_account(sf::DELEGATE, carol.id).unwrap();
    let id = seed_proposal(&mut view, &alice.id, payload, 5000, None);
    let r = run(&mut view, cancel_tx(&bob, 1, id), &bob);
    assert_eq!(r.ter, TER::TecNoPermission);
    let r = run(&mut view, cancel_tx(&carol, 1, id), &carol);
    assert_eq!(r.ter, TER::TesSuccess);
    assert!(!proposal_exists(&view, id));
    assert_eq!(u32_field(&view, &alice.id, &sf::OWNER_COUNT), 0);

    // A proposed Batch holds ten increments and Cancel releases all of them.
    let t3 = create_ticket(&mut view, &target);
    let mut batch = unsigned_payment(&target.id, &bob.id, t3);
    batch
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch.as_u16())
        .unwrap();
    batch.remove(&sf::DESTINATION);
    batch.remove(&sf::AMOUNT);
    let id = seed_proposal(&mut view, &alice.id, batch, 5000, None);
    assert_eq!(u32_field(&view, &alice.id, &sf::OWNER_COUNT), 10);
    let r = run(&mut view, cancel_tx(&alice, 1, id), &alice);
    assert_eq!(r.ter, TER::TesSuccess);
    assert_eq!(u32_field(&view, &alice.id, &sf::OWNER_COUNT), 0);
}

#[test]
fn transaction_proposal_cancel_terminal_and_sponsored() {
    let alice = acct(0x68);
    let target = acct(0x69);
    let bob = acct(0x6A);
    let backer = acct(0x6B);
    let mut view = ledger(
        cosign_rules(),
        false,
        &[
            (alice.id, 10_000 * XRP),
            (target.id, 10_000 * XRP),
            (bob.id, 10_000 * XRP),
            (backer.id, 10_000 * XRP),
        ],
    );
    let parent_close = view.parent_close_time();

    // Expiration boundary: live while the parent close time is before it, terminal (anyone
    // may cancel) once the parent close time reaches it.
    let t1 = create_ticket(&mut view, &target);
    let expiry = parent_close + 20;
    let id = seed_proposal(
        &mut view,
        &alice.id,
        unsigned_payment(&target.id, &bob.id, t1),
        expiry,
        None,
    );
    view.header_mut().parent_close_time = expiry - 1;
    let r = run(&mut view, cancel_tx(&bob, 1, id), &bob);
    assert_eq!(r.ter, TER::TecNoPermission);
    view.header_mut().parent_close_time = expiry;
    let r = run(&mut view, cancel_tx(&bob, 2, id), &bob);
    assert_eq!(r.ter, TER::TesSuccess);
    assert!(!proposal_exists(&view, id));
    assert_eq!(u32_field(&view, &alice.id, &sf::OWNER_COUNT), 0);
    view.header_mut().parent_close_time = parent_close;

    // LastLedgerSequence: live at view.seq() == LLS, terminal once view.seq() > LLS.
    let t2 = create_ticket(&mut view, &target);
    let lls = view.seq();
    let mut payload = unsigned_payment(&target.id, &bob.id, t2);
    payload.set_u32(sf::LAST_LEDGER_SEQUENCE, lls).unwrap();
    let id = seed_proposal(&mut view, &alice.id, payload, parent_close + 5000, None);
    let r = run(&mut view, cancel_tx(&bob, 3, id), &bob);
    assert_eq!(r.ter, TER::TecNoPermission);
    view.header_mut().ledger_seq = lls + 1;
    let r = run(&mut view, cancel_tx(&bob, 4, id), &bob);
    assert_eq!(r.ter, TER::TesSuccess);
    assert!(!proposal_exists(&view, id));

    // A reserve-sponsored proposal unwinds from both ends on Cancel.
    let t3 = create_ticket(&mut view, &target);
    let id = seed_proposal(
        &mut view,
        &alice.id,
        unsigned_payment(&target.id, &bob.id, t3),
        parent_close + 5000,
        Some(&backer.id),
    );
    assert_eq!(u32_field(&view, &backer.id, &sf::SPONSORING_OWNER_COUNT), 5);
    let r = run(&mut view, cancel_tx(&alice, 1, id), &alice);
    assert_eq!(r.ter, TER::TesSuccess);
    assert!(!proposal_exists(&view, id));
    assert_eq!(u32_field(&view, &alice.id, &sf::OWNER_COUNT), 0);
    assert_eq!(u32_field(&view, &alice.id, &sf::SPONSORED_OWNER_COUNT), 0);
    assert_eq!(u32_field(&view, &backer.id, &sf::SPONSORING_OWNER_COUNT), 0);
    assert_eq!(u32_field(&view, &backer.id, &sf::OWNER_COUNT), 0);
}

// --------------------------------------------------------------------------
// TransactionProposalCreate (95)
// --------------------------------------------------------------------------

#[test]
fn transaction_proposal_create_requires_cosign() {
    let owner = acct(0x6C);
    let recipient = acct(0x6D);
    let mut view = ledger(
        rules_with(&[], &[]),
        false,
        &[(owner.id, 10_000 * XRP), (recipient.id, 10_000 * XRP)],
    );
    let ticket = create_ticket(&mut view, &owner);
    let mut tx = base_tx(TransactionType::TransactionProposalCreate, &owner, 3, 10);
    tx.set_object(
        sf::PROPOSED_TRANSACTION,
        unsigned_payment(&owner.id, &recipient.id, ticket),
    )
    .unwrap();
    tx.set_u32(sf::EXPIRATION, view.parent_close_time() + 1000)
        .unwrap();
    assert_eq!(run(&mut view, tx, &owner).ter, TER::TemDisabled);
}

#[test]
fn transaction_proposal_create_rejects_missing_proposed_transaction() {
    let owner = acct(0x6C);
    let mut view = ledger(cosign_rules(), false, &[(owner.id, 10_000 * XRP)]);
    let mut tx = base_tx(TransactionType::TransactionProposalCreate, &owner, 1, 10);
    tx.set_u32(sf::EXPIRATION, view.parent_close_time() + 1000)
        .unwrap();
    assert_eq!(run(&mut view, tx, &owner).ter, TER::TemMalformed);
}

#[test]
fn transaction_proposal_create_rejects_zero_expiration() {
    let owner = acct(0x6C);
    let target = acct(0x6D);
    let mut view = ledger(
        cosign_rules(),
        false,
        &[(owner.id, 10_000 * XRP), (target.id, 10_000 * XRP)],
    );
    let ticket = create_ticket(&mut view, &target);
    let mut tx = base_tx(TransactionType::TransactionProposalCreate, &owner, 1, 10);
    tx.set_object(
        sf::PROPOSED_TRANSACTION,
        unsigned_payment(&target.id, &owner.id, ticket),
    )
    .unwrap();
    tx.set_u32(sf::EXPIRATION, 0).unwrap();
    assert_eq!(run(&mut view, tx, &owner).ter, TER::TemBadExpiration);
}

#[test]
fn transaction_proposal_create_rejects_unwired_proposed_type() {
    let owner = acct(0x6C);
    let target = acct(0x6D);
    let mut view = ledger(
        cosign_rules(),
        false,
        &[(owner.id, 10_000 * XRP), (target.id, 10_000 * XRP)],
    );
    let ticket = create_ticket(&mut view, &target);
    let mut proposed = unsigned_payment(&target.id, &owner.id, ticket);
    proposed
        .set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::XChainCreateBridge.as_u16(),
        )
        .unwrap();
    let mut tx = base_tx(TransactionType::TransactionProposalCreate, &owner, 1, 10);
    tx.set_object(sf::PROPOSED_TRANSACTION, proposed).unwrap();
    tx.set_u32(sf::EXPIRATION, view.parent_close_time() + 1000)
        .unwrap();
    assert_eq!(run(&mut view, tx, &owner).ter, TER::TemMalformed);
}

#[test]
fn transaction_proposal_create_rejects_duplicate_ticket() {
    let owner = acct(0x6C);
    let target = acct(0x6D);
    let mut view = ledger(
        cosign_rules(),
        false,
        &[(owner.id, 10_000 * XRP), (target.id, 10_000 * XRP)],
    );
    let ticket = create_ticket(&mut view, &target);
    let expires = view.parent_close_time() + 1000;
    let proposed = unsigned_payment(&target.id, &owner.id, ticket);
    let mut tx = base_tx(TransactionType::TransactionProposalCreate, &target, 3, 10);
    tx.set_object(sf::PROPOSED_TRANSACTION, proposed.clone())
        .unwrap();
    tx.set_u32(sf::EXPIRATION, expires).unwrap();
    assert_eq!(run(&mut view, tx, &target).ter, TER::TesSuccess);

    let mut tx = base_tx(TransactionType::TransactionProposalCreate, &target, 4, 10);
    tx.set_object(sf::PROPOSED_TRANSACTION, proposed).unwrap();
    tx.set_u32(sf::EXPIRATION, expires + 10).unwrap();
    assert_eq!(run(&mut view, tx, &target).ter, TER::TecDuplicate);
}

#[test]
fn transaction_proposal_create_reserves_ten_for_batch() {
    let target = acct(0x6C);
    let recipient = acct(0x6D);
    let rules = rules_with(&[feature_ids::COSIGN, feature_ids::BATCH_V1_1], &[]);
    let mut view = ledger(
        rules,
        false,
        &[(target.id, 10_000 * XRP), (recipient.id, 10_000 * XRP)],
    );
    let ticket = create_ticket(&mut view, &target);
    let owner_count = u32_field(&view, &target.id, &sf::OWNER_COUNT);
    let mut raw = STArray::new();
    for seq in [4, 5] {
        let mut payment = base_tx(TransactionType::Payment, &target, seq, 0);
        payment
            .set_u32(sf::FLAGS, xrpl_tx_engine::flags::TF_INNER_BATCH_TXN)
            .unwrap();
        payment.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        payment.set_account(sf::DESTINATION, recipient.id).unwrap();
        payment
            .set_amount(sf::AMOUNT, STAmount::xrp(XRP).unwrap())
            .unwrap();
        raw.push(sf::RAW_TRANSACTION, payment).unwrap();
    }
    let mut batch = base_tx(TransactionType::Batch, &target, 0, 100);
    batch
        .set_u32(sf::FLAGS, xrpl_tx_engine::flags::TF_ALL_OR_NOTHING)
        .unwrap();
    batch.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
    batch.set_u32(sf::TICKET_SEQUENCE, ticket).unwrap();
    batch.set_array(sf::RAW_TRANSACTIONS, raw).unwrap();

    let mut tx = base_tx(TransactionType::TransactionProposalCreate, &target, 3, 10);
    tx.set_object(sf::PROPOSED_TRANSACTION, batch).unwrap();
    tx.set_u32(sf::EXPIRATION, view.parent_close_time() + 1000)
        .unwrap();
    assert_eq!(run(&mut view, tx, &target).ter, TER::TesSuccess);
    assert_eq!(
        u32_field(&view, &target.id, &sf::OWNER_COUNT),
        owner_count + 10
    );

    let cancel = cancel_tx(&target, 4, Keylet::tx_proposal(&target.id, ticket).key);
    assert_eq!(run(&mut view, cancel, &target).ter, TER::TesSuccess);
    assert_eq!(u32_field(&view, &target.id, &sf::OWNER_COUNT), owner_count);
}

#[test]
fn transaction_proposal_create_stores_the_proposal() {
    let alice = acct(0x6C);
    let target = acct(0x6D);
    let mut view = ledger(
        cosign_rules(),
        false,
        &[(alice.id, 10_000 * XRP), (target.id, 10_000 * XRP)],
    );
    let mut signer = STObject::new();
    signer.set_account(sf::ACCOUNT, alice.id).unwrap();
    signer.set_u16(sf::SIGNER_WEIGHT, 1).unwrap();
    let mut entries = STArray::new();
    entries.push(sf::SIGNER_ENTRY, signer).unwrap();
    let mut setup = base_tx(TransactionType::SignerListSet, &target, 1, 10);
    setup.set_u32(sf::SIGNER_QUORUM, 1).unwrap();
    setup.set_array(sf::SIGNER_ENTRIES, entries).unwrap();
    assert_eq!(run(&mut view, setup, &target).ter, TER::TesSuccess);

    let ticket = create_ticket(&mut view, &target);
    let expires = view.parent_close_time() + 1000;
    let proposed = unsigned_payment(&target.id, &alice.id, ticket);
    let mut tx = base_tx(TransactionType::TransactionProposalCreate, &alice, 1, 10);
    tx.set_object(sf::PROPOSED_TRANSACTION, proposed.clone())
        .unwrap();
    tx.set_u32(sf::EXPIRATION, expires).unwrap();
    let r = run(&mut view, tx, &alice);
    assert_eq!(r.ter, TER::TesSuccess);

    let keylet = Keylet::tx_proposal(&target.id, ticket);
    let sle = view.read(&keylet).unwrap().unwrap();
    assert_eq!(sle.get_account(&sf::OWNER), Some(alice.id));
    assert_eq!(sle.get_object(&sf::PROPOSED_TRANSACTION), Some(&proposed));
    assert_eq!(sle.get_u32(&sf::EXPIRATION), Some(expires));
    assert_eq!(sle.get_u32(&sf::FLAGS), Some(0));
    assert_eq!(sle.get_u64(&sf::OWNER_NODE), Some(0));
    assert!(!sle.contains(&sf::SEQUENCE));
    let dir = view.read(&Keylet::owner_dir(&alice.id)).unwrap().unwrap();
    assert_eq!(dir.get_vector256(&sf::INDEXES), Some(&[keylet.key][..]));
    assert_eq!(u32_field(&view, &alice.id, &sf::OWNER_COUNT), 5);

    let cancel = cancel_tx(&alice, 2, keylet.key);
    assert_eq!(run(&mut view, cancel, &alice).ter, TER::TesSuccess);
    assert!(!proposal_exists(&view, keylet.key));
    assert_eq!(u32_field(&view, &alice.id, &sf::OWNER_COUNT), 0);
}
