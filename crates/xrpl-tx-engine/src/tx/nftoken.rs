//! NFToken transactors (`NFTokenMint`, `NFTokenBurn`, `NFTokenCreateOffer`,
//! `NFTokenCancelOffer`, `NFTokenAcceptOffer`, `NFTokenModify`) and `NFTokenPage`
//! directory helpers.
//!
//! Matches `rippled`'s `NFTokenHelpers.cpp`, `nft.h`, `NFTokenMint.cpp`,
//! `NFTokenBurn.cpp`, `NFTokenCreateOffer.cpp`, `NFTokenCancelOffer.cpp`,
//! `NFTokenAcceptOffer.cpp`, and `NFTokenModify.cpp`.

use core::cmp::Ordering;
use std::collections::BTreeSet;

use xrpl_codec::{sf, Issue, LedgerEntryType, STAmount, STArray, STObject};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::feature_ids;
use crate::directory::{adjust_owner_count, dir_add, owner_dir_add};
use crate::error::TxEngineError;
use crate::flags::{
    LSF_DISALLOW_INCOMING_NFTOKEN_OFFER, LSF_HIGH_AUTH, LSF_HIGH_DEEP_FREEZE, LSF_LOW_AUTH,
    LSF_LOW_DEEP_FREEZE, LSF_NFTOKEN_BUY_OFFERS, LSF_NFTOKEN_SELL_OFFERS, LSF_REQUIRE_AUTH,
    LSF_SELL_NFTOKEN, TF_NFTOKEN_CREATE_OFFER_MASK, TF_NFTOKEN_MINT_MASK,
    TF_NFTOKEN_MINT_MASK_WITHOUT_MUTABLE, TF_NFTOKEN_MINT_OLD_MASK,
    TF_NFTOKEN_MINT_OLD_MASK_WITH_MUTABLE, TF_SELL_NFTOKEN, TF_TRANSFERABLE,
};
use crate::helpers::{
    account_holds, account_reserve_apply, has_expired, is_frozen, nftoken_offer_delete,
    rate_to_amount, read_account, ripple_credit, transfer_fee_as_rate, transfer_rate, xrp_liquid,
    xrp_liquid_apply, FreezeHandling, SpendableHandling, QUALITY_ONE,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::view::{ApplyView, PaymentSandbox, ReadView};

/// Maximum NFToken transfer fee (`50_000` = 50.000% in 1/10 bps, `kMaxTransferFee`).
pub const K_MAX_TRANSFER_FEE: u16 = 50_000;
/// Maximum NFToken `sfURI` byte length (`256`, `kMaxTokenUriLength`).
pub const K_MAX_TOKEN_URI_LENGTH: usize = 256;
/// Maximum tokens per `NFTokenPage` (`32`, `kDirMaxTokensPerPage`).
pub const K_DIR_MAX_TOKENS_PER_PAGE: usize = 32;
/// Maximum offers deleted during `NFTokenBurn` (`500`, `kMaxDeletableTokenOfferEntries`).
pub const K_MAX_DELETABLE_TOKEN_OFFER_ENTRIES: usize = 500;
/// Maximum offer IDs accepted by `NFTokenCancelOffer` (`500`, `kMaxTokenOfferCancelCount`).
pub const K_MAX_TOKEN_OFFER_CANCEL_COUNT: usize = 500;

/// NFToken ID flag: burnable by issuer or authorized minter (`nft::kFlagBurnable`).
pub const K_FLAG_BURNABLE: u16 = 0x0001;
/// NFToken ID flag: offers must be denominated in XRP (`nft::kFlagOnlyXrp`).
pub const K_FLAG_ONLY_XRP: u16 = 0x0002;
/// NFToken ID flag: legacy auto-create trustline on transfer (`nft::kFlagCreateTrustLines`).
pub const K_FLAG_CREATE_TRUST_LINES: u16 = 0x0004;
/// NFToken ID flag: transferable between third parties (`nft::kFlagTransferable`).
pub const K_FLAG_TRANSFERABLE: u16 = 0x0008;
/// NFToken ID flag: URI mutable via `NFTokenModify` (`nft::kFlagMutable`).
pub const K_FLAG_MUTABLE: u16 = 0x0010;

// ============================================================================
// NFTokenID Bit-Packing & LCG Taxon Cipher (nft.h / NFTokenMint.cpp)
// ============================================================================

/// Extracts the lower 16-bit NFToken flags from a 32-bit transaction `Flags`.
#[must_use]
pub const fn extract_nftoken_flags_from_tx_flags(tx_flags: u32) -> u16 {
    (tx_flags & 0x0000_FFFF) as u16
}

/// Extracts the 16-bit NFToken flags from bytes `0..2` of an `NFTokenID`.
#[must_use]
pub const fn nft_get_flags(id: &Hash256) -> u16 {
    u16::from_be_bytes([id.0[0], id.0[1]])
}

/// Extracts the 16-bit transfer fee from bytes `2..4` of an `NFTokenID`.
#[must_use]
pub const fn nft_get_transfer_fee(id: &Hash256) -> u16 {
    u16::from_be_bytes([id.0[2], id.0[3]])
}

/// Extracts the 20-byte issuer `AccountId` from bytes `4..24` of an `NFTokenID`.
#[must_use]
pub fn nft_get_issuer(id: &Hash256) -> AccountId {
    let mut bytes = [0u8; 20];
    bytes.copy_from_slice(&id.0[4..24]);
    AccountId(bytes)
}

/// Extracts the 32-bit token sequence from bytes `28..32` of an `NFTokenID`.
#[must_use]
pub const fn nft_get_sequence(id: &Hash256) -> u32 {
    u32::from_be_bytes([id.0[28], id.0[29], id.0[30], id.0[31]])
}

/// Scrambles/unscrambles `taxon` using `rippled`'s LCG (`(384160001 * tokenSeq + 2459) mod 2^32`).
#[must_use]
pub const fn ciphered_taxon(token_seq: u32, taxon: u32) -> u32 {
    taxon ^ (384_160_001u32.wrapping_mul(token_seq).wrapping_add(2459))
}

/// Extracts and deciphers the 32-bit taxon from bytes `24..28` of an `NFTokenID`.
#[must_use]
pub const fn nft_get_taxon(id: &Hash256) -> u32 {
    let raw = u32::from_be_bytes([id.0[24], id.0[25], id.0[26], id.0[27]]);
    ciphered_taxon(nft_get_sequence(id), raw)
}

/// Builds a canonical 256-bit `NFTokenID` (`flags || fee || issuer || cipheredTaxon || tokenSeq`).
#[must_use]
pub fn create_nftoken_id(
    flags: u16,
    fee: u16,
    issuer: &AccountId,
    taxon: u32,
    token_seq: u32,
) -> Hash256 {
    let mut buf = [0u8; 32];
    buf[0..2].copy_from_slice(&flags.to_be_bytes());
    buf[2..4].copy_from_slice(&fee.to_be_bytes());
    buf[4..24].copy_from_slice(issuer.as_bytes());
    buf[24..28].copy_from_slice(&ciphered_taxon(token_seq, taxon).to_be_bytes());
    buf[28..32].copy_from_slice(&token_seq.to_be_bytes());
    Hash256(buf)
}

// ============================================================================
// NFTokenPage Helpers (NFTokenHelpers.cpp)
// ============================================================================

/// Canonical `NFTokenPage` sort comparator (`nft::compareTokens`): compares the lower 96 bits
/// first, then tie-breaks by the full 256-bit unsigned integer.
#[must_use]
pub fn compare_tokens(a: &Hash256, b: &Hash256) -> Ordering {
    a.0[20..32].cmp(&b.0[20..32]).then_with(|| a.0.cmp(&b.0))
}

#[inline]
fn low_96_bytes(id: &Hash256) -> [u8; 12] {
    let mut b = [0u8; 12];
    b.copy_from_slice(&id.0[20..32]);
    b
}

#[inline]
fn is_final_page_key(key: &Hash256) -> bool {
    key.0[20..32] == [0xFFu8; 12]
}

fn u256_next(h: &Hash256) -> Option<Hash256> {
    let mut bytes = h.0;
    for b in bytes.iter_mut().rev() {
        let (next, overflow) = b.overflowing_add(1);
        *b = next;
        if !overflow {
            return Some(Hash256(bytes));
        }
    }
    None
}

/// Computes the `NFTokenPage` key that would hold `id` under `owner` (`nft::locatePage`).
#[must_use]
pub fn locate_page_key(view: &dyn ReadView, owner: &AccountId, id: &Hash256) -> Hash256 {
    let first = Keylet::nftoken_page(&Keylet::nftoken_page_min(owner), id);
    let last = Keylet::nftoken_page_max(owner);
    view.succ(&first.key, u256_next(&last.key).as_ref())
        .unwrap_or(last.key)
}

/// Reads the `NFTokenPage` that would hold `id` under `owner`.
pub fn locate_page(
    view: &dyn ReadView,
    owner: &AccountId,
    id: &Hash256,
) -> Result<Option<(Hash256, STObject)>, TxEngineError> {
    let key = locate_page_key(view, owner, id);
    let Some(sle) = view.read(&Keylet::new(key, LedgerEntryType::NFTokenPage))? else {
        return Ok(None);
    };
    Ok(Some((key, sle)))
}

fn locate_page_apply(
    view: &mut dyn ApplyView,
    owner: &AccountId,
    id: &Hash256,
) -> Result<Option<(Hash256, STObject)>, TxEngineError> {
    let key = locate_page_key(view, owner, id);
    let Some(sle) = view.peek(&Keylet::new(key, LedgerEntryType::NFTokenPage))? else {
        return Ok(None);
    };
    Ok(Some((key, sle)))
}

/// Finds `nftoken_id` inside `owner`'s `NFTokenPage` directory (`nft::findToken`).
pub fn find_token(
    view: &dyn ReadView,
    owner: &AccountId,
    nftoken_id: &Hash256,
) -> Result<Option<STObject>, TxEngineError> {
    let Some((_key, page)) = locate_page(view, owner, nftoken_id)? else {
        return Ok(None);
    };
    let Some(arr) = page.get_array(&sf::NFTOKENS) else {
        return Ok(None);
    };
    for (_w, t) in arr.iter() {
        if t.get_h256(&sf::NFTOKEN_ID) == Some(*nftoken_id) {
            return Ok(Some(t.clone()));
        }
    }
    Ok(None)
}

fn find_token_and_page(
    view: &mut dyn ApplyView,
    owner: &AccountId,
    nftoken_id: &Hash256,
) -> Result<Option<(STObject, Hash256, STObject)>, TxEngineError> {
    let Some((page_key, page)) = locate_page_apply(view, owner, nftoken_id)? else {
        return Ok(None);
    };
    let Some(arr) = page.get_array(&sf::NFTOKENS) else {
        return Ok(None);
    };
    for (_w, t) in arr.iter() {
        if t.get_h256(&sf::NFTOKEN_ID) == Some(*nftoken_id) {
            return Ok(Some((t.clone(), page_key, page)));
        }
    }
    Ok(None)
}

/// Updates or clears `sfURI` on `nftoken_id` inside `owner`'s `NFTokenPage` (`nft::changeTokenURI`).
pub fn change_token_uri(
    view: &mut dyn ApplyView,
    owner: &AccountId,
    nftoken_id: &Hash256,
    uri: Option<&[u8]>,
) -> Result<TER, TxEngineError> {
    let Some((page_key, mut page)) = locate_page_apply(view, owner, nftoken_id)? else {
        return Ok(TER::TecInternal);
    };
    let Some(arr) = page.get_array_mut(&sf::NFTOKENS) else {
        return Ok(TER::TecInternal);
    };
    let Some((_w, nft_obj)) = arr
        .iter_mut()
        .find(|(_w, obj)| obj.get_h256(&sf::NFTOKEN_ID) == Some(*nftoken_id))
    else {
        return Ok(TER::TecInternal);
    };

    if let Some(bytes) = uri {
        nft_obj.set_vl(sf::URI, bytes.to_vec())?;
    } else if nft_obj.contains(&sf::URI) {
        nft_obj.remove(&sf::URI);
    }

    view.update(page_key, page)?;
    Ok(TER::TesSuccess)
}

fn get_page_for_token(
    view: &mut dyn ApplyView,
    owner: &AccountId,
    id: &Hash256,
) -> Result<Option<(Hash256, STObject)>, TxEngineError> {
    let base = Keylet::nftoken_page_min(owner);
    let first = Keylet::nftoken_page(&base, id);
    let last = Keylet::nftoken_page_max(owner);

    let target_key = view
        .succ(&first.key, u256_next(&last.key).as_ref())
        .unwrap_or(last.key);
    let cp_opt = view.peek(&Keylet::new(target_key, LedgerEntryType::NFTokenPage))?;

    let Some(mut cp) = cp_opt else {
        let mut page = STObject::new();
        page.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage.as_u16())?;
        page.set_u32(sf::FLAGS, 0)?;
        page.set_array(sf::NFTOKENS, STArray::new())?;
        view.insert(last.key, page.clone())?;
        let _ = adjust_owner_count(view, owner, 1)?;
        return Ok(Some((last.key, page)));
    };

    let mut narr = cp
        .get_array(&sf::NFTOKENS)
        .map(|a| a.0.clone())
        .unwrap_or_default();

    if narr.len() != K_DIR_MAX_TOKENS_PER_PAGE {
        return Ok(Some((target_key, cp)));
    }

    let Some(mid_id) = narr[(K_DIR_MAX_TOKENS_PER_PAGE / 2) - 1]
        .1
        .get_h256(&sf::NFTOKEN_ID)
    else {
        return Ok(None);
    };
    let cmp = low_96_bytes(&mid_id);

    let mut split_idx = K_DIR_MAX_TOKENS_PER_PAGE;
    for (i, (_w, obj)) in narr.iter().enumerate().skip(K_DIR_MAX_TOKENS_PER_PAGE / 2) {
        let Some(tid) = obj.get_h256(&sf::NFTOKEN_ID) else {
            return Ok(None);
        };
        if low_96_bytes(&tid) != cmp {
            split_idx = i;
            break;
        }
    }

    if split_idx == K_DIR_MAX_TOKENS_PER_PAGE {
        for (i, (_w, obj)) in narr.iter().enumerate() {
            let Some(tid) = obj.get_h256(&sf::NFTOKEN_ID) else {
                return Ok(None);
            };
            if low_96_bytes(&tid) == cmp {
                split_idx = i;
                break;
            }
        }
    }

    if split_idx == K_DIR_MAX_TOKENS_PER_PAGE {
        return Ok(None);
    }

    if split_idx == 0 {
        let relation = low_96_bytes(id).cmp(&cmp);
        if relation == Ordering::Equal {
            return Ok(None);
        }
        if relation == Ordering::Greater {
            split_idx = narr.len();
        }
    }

    let carr = narr.split_off(split_idx);

    let token_id_for_new_page = if narr.len() == K_DIR_MAX_TOKENS_PER_PAGE {
        let Some(last_id) = narr[K_DIR_MAX_TOKENS_PER_PAGE - 1]
            .1
            .get_h256(&sf::NFTOKEN_ID)
        else {
            return Ok(None);
        };
        u256_next(&last_id).unwrap_or(last_id)
    } else {
        let Some(first_id) = carr.first().and_then(|(_, o)| o.get_h256(&sf::NFTOKEN_ID)) else {
            return Ok(None);
        };
        first_id
    };

    let np_keylet = Keylet::nftoken_page(&base, &token_id_for_new_page);
    let mut np = STObject::new();
    np.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage.as_u16())?;
    np.set_u32(sf::FLAGS, 0)?;
    np.set_array(sf::NFTOKENS, STArray(narr))?;
    np.set_h256(sf::NEXT_PAGE_MIN, target_key)?;

    if let Some(ppm) = cp.get_h256(&sf::PREVIOUS_PAGE_MIN) {
        np.set_h256(sf::PREVIOUS_PAGE_MIN, ppm)?;
        if let Some(mut p3) = view.peek(&Keylet::new(ppm, LedgerEntryType::NFTokenPage))? {
            p3.set_h256(sf::NEXT_PAGE_MIN, np_keylet.key)?;
            view.update(ppm, p3)?;
        }
    }

    cp.set_array(sf::NFTOKENS, STArray(carr))?;
    cp.set_h256(sf::PREVIOUS_PAGE_MIN, np_keylet.key)?;

    if first.key < np_keylet.key {
        view.insert(np_keylet.key, np.clone())?;
        view.update(target_key, cp)?;
        let _ = adjust_owner_count(view, owner, 1)?;
        Ok(Some((np_keylet.key, np)))
    } else {
        view.insert(np_keylet.key, np)?;
        view.update(target_key, cp.clone())?;
        let _ = adjust_owner_count(view, owner, 1)?;
        Ok(Some((target_key, cp)))
    }
}

/// Inserts `nft` into `owner`'s `NFTokenPage` directory, splitting pages at 32 tokens
/// (`nft::insertToken`).
pub fn insert_token(
    view: &mut dyn ApplyView,
    owner: &AccountId,
    nft: STObject,
) -> Result<TER, TxEngineError> {
    let nft_id = nft
        .get_h256(&sf::NFTOKEN_ID)
        .ok_or(TxEngineError::MissingField("NFTokenID"))?;

    let Some((page_key, mut page)) = get_page_for_token(view, owner, &nft_id)? else {
        return Ok(TER::TecNoSuitableNftokenPage);
    };

    let mut arr = page
        .get_array(&sf::NFTOKENS)
        .cloned()
        .unwrap_or_else(STArray::new);
    arr.push(sf::NFTOKEN, nft)?;
    arr.0.sort_by(|(_, a), (_, b)| {
        let ha = a.get_h256(&sf::NFTOKEN_ID).unwrap_or(Hash256::ZERO);
        let hb = b.get_h256(&sf::NFTOKEN_ID).unwrap_or(Hash256::ZERO);
        compare_tokens(&ha, &hb)
    });
    page.set_array(sf::NFTOKENS, arr)?;
    view.update(page_key, page)?;
    Ok(TER::TesSuccess)
}

/// Peeks an `NFTokenPage`, treating a key that holds another entry type as absent, the way
/// `rippled`'s `ApplyView::peek` returns `nullptr` when the keylet check fails.
fn peek_nft_page(
    view: &mut dyn ApplyView,
    key: Hash256,
) -> Result<Option<STObject>, TxEngineError> {
    match view.peek(&Keylet::new(key, LedgerEntryType::NFTokenPage)) {
        Err(TxEngineError::LedgerEntryTypeMismatch { .. }) => Ok(None),
        other => other,
    }
}

/// Rebuilds the `NextPageMin` / `PreviousPageMin` links of `owner`'s `NFTokenPage` directory
/// and moves a misplaced last page to the final page key
/// (`NFTokenHelpers.cpp::nft::repairNFTokenDirectoryLinks`).
///
/// Returns `true` if any page was changed.
pub fn repair_nftoken_directory_links(
    view: &mut dyn ApplyView,
    owner: &AccountId,
) -> Result<bool, TxEngineError> {
    let mut did_repair = false;

    let last = Keylet::nftoken_page_max(owner);
    let limit = u256_next(&last.key);

    let mut page_key = view
        .succ(&Keylet::nftoken_page_min(owner).key, limit.as_ref())
        .unwrap_or(last.key);
    let Some(mut page) = peek_nft_page(view, page_key)? else {
        return Ok(did_repair);
    };

    if page_key == last.key {
        // There's only one page in this entire directory. There should be no links on it.
        let next_present = page.contains(&sf::NEXT_PAGE_MIN);
        let prev_present = page.contains(&sf::PREVIOUS_PAGE_MIN);
        if next_present || prev_present {
            did_repair = true;
            page.remove(&sf::PREVIOUS_PAGE_MIN);
            page.remove(&sf::NEXT_PAGE_MIN);
            view.update(page_key, page)?;
        }
        return Ok(did_repair);
    }

    // First page is not the same as last page. The first page should not have a previous link.
    if page.contains(&sf::PREVIOUS_PAGE_MIN) {
        did_repair = true;
        page.remove(&sf::PREVIOUS_PAGE_MIN);
        view.update(page_key, page.clone())?;
    }

    let mut final_page: Option<STObject> = None;
    loop {
        let after_page = u256_next(&page_key).ok_or_else(|| {
            TxEngineError::CorruptLedgerState("NFTokenPage key overflow".to_string())
        })?;
        let next_key = view.succ(&after_page, limit.as_ref()).unwrap_or(last.key);
        let Some(mut next_page) = peek_nft_page(view, next_key)? else {
            break;
        };

        if page.get_h256(&sf::NEXT_PAGE_MIN) != Some(next_key) {
            did_repair = true;
            page.set_h256(sf::NEXT_PAGE_MIN, next_key)?;
            view.update(page_key, page.clone())?;
        }

        if next_page.get_h256(&sf::PREVIOUS_PAGE_MIN) != Some(page_key) {
            did_repair = true;
            next_page.set_h256(sf::PREVIOUS_PAGE_MIN, page_key)?;
            view.update(next_key, next_page.clone())?;
        }

        if next_key == last.key {
            final_page = Some(next_page);
            break;
        }

        page = next_page;
        page_key = next_key;
    }

    let Some(mut final_page) = final_page else {
        // `page` is the owner's last page but it does not sit at the final page key. Move its
        // contents into a page at the final key. The owner count does not change: one page is
        // added and the misplaced one is removed.
        did_repair = true;
        let mut moved = STObject::new();
        moved.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage.as_u16())?;
        moved.set_u32(sf::FLAGS, 0)?;
        moved.set_array(
            sf::NFTOKENS,
            page.get_array(&sf::NFTOKENS)
                .cloned()
                .unwrap_or_else(STArray::new),
        )?;

        if let Some(prev_link) = page.get_h256(&sf::PREVIOUS_PAGE_MIN) {
            moved.set_h256(sf::PREVIOUS_PAGE_MIN, prev_link)?;

            // Also fix up the NextPageMin link in the new previous page.
            let Some(mut new_prev) = peek_nft_page(view, prev_link)? else {
                return Err(TxEngineError::CorruptLedgerState(format!(
                    "NFTokenPage directory for {owner:?} cannot be repaired. Unexpected link problem."
                )));
            };
            new_prev.set_h256(sf::NEXT_PAGE_MIN, last.key)?;
            view.update(prev_link, new_prev)?;
        }
        view.erase(page_key, page)?;
        view.insert(last.key, moved)?;
        return Ok(did_repair);
    };

    if final_page.contains(&sf::NEXT_PAGE_MIN) {
        did_repair = true;
        final_page.remove(&sf::NEXT_PAGE_MIN);
        view.update(last.key, final_page)?;
    }
    Ok(did_repair)
}

fn merge_pages(
    view: &mut dyn ApplyView,
    p1_key: Hash256,
    p1_sle: STObject,
    p2_key: Hash256,
    p2_sle: &mut STObject,
) -> Result<bool, TxEngineError> {
    if p1_key >= p2_key {
        return Err(TxEngineError::CorruptLedgerState(
            "mergePages: pages passed in out of order".to_string(),
        ));
    }
    if p1_sle.get_h256(&sf::NEXT_PAGE_MIN) != Some(p2_key) {
        return Err(TxEngineError::CorruptLedgerState(
            "mergePages: next link broken".to_string(),
        ));
    }
    if p2_sle.get_h256(&sf::PREVIOUS_PAGE_MIN) != Some(p1_key) {
        return Err(TxEngineError::CorruptLedgerState(
            "mergePages: previous link broken".to_string(),
        ));
    }

    let p1_arr = p1_sle
        .get_array(&sf::NFTOKENS)
        .map(|a| a.0.clone())
        .unwrap_or_default();
    let p2_arr = p2_sle
        .get_array(&sf::NFTOKENS)
        .map(|a| a.0.clone())
        .unwrap_or_default();

    if p1_arr.len() + p2_arr.len() > K_DIR_MAX_TOKENS_PER_PAGE {
        return Ok(false);
    }

    let mut merged = Vec::with_capacity(p1_arr.len() + p2_arr.len());
    merged.extend(p1_arr);
    merged.extend(p2_arr);
    merged.sort_by(|(_, a), (_, b)| {
        let ha = a.get_h256(&sf::NFTOKEN_ID).unwrap_or(Hash256::ZERO);
        let hb = b.get_h256(&sf::NFTOKEN_ID).unwrap_or(Hash256::ZERO);
        compare_tokens(&ha, &hb)
    });
    p2_sle.set_array(sf::NFTOKENS, STArray(merged))?;
    p2_sle.remove(&sf::PREVIOUS_PAGE_MIN);

    if let Some(ppm) = p1_sle.get_h256(&sf::PREVIOUS_PAGE_MIN) {
        let Some(mut p0) = view.peek(&Keylet::new(ppm, LedgerEntryType::NFTokenPage))? else {
            return Err(TxEngineError::CorruptLedgerState(
                "mergePages: p0 cannot be located".to_string(),
            ));
        };
        p0.set_h256(sf::NEXT_PAGE_MIN, p2_key)?;
        view.update(ppm, p0)?;
        p2_sle.set_h256(sf::PREVIOUS_PAGE_MIN, ppm)?;
    }

    view.update(p2_key, p2_sle.clone())?;
    view.erase(p1_key, p1_sle)?;
    Ok(true)
}

fn load_linked_page(
    view: &mut dyn ApplyView,
    page: &STObject,
    field: &xrpl_codec::SField,
) -> Result<Option<(Hash256, STObject)>, TxEngineError> {
    let Some(id) = page.get_h256(field) else {
        return Ok(None);
    };
    let Some(linked) = view.peek(&Keylet::new(id, LedgerEntryType::NFTokenPage))? else {
        return Err(TxEngineError::CorruptLedgerState(format!(
            "NFTokenPage has broken {} pointing to {}",
            field.name, id
        )));
    };
    Ok(Some((id, linked)))
}

/// Removes `nftoken_id` from `owner`'s `NFTokenPage` directory (`nft::removeToken`).
pub fn remove_token(
    view: &mut dyn ApplyView,
    owner: &AccountId,
    nftoken_id: &Hash256,
) -> Result<TER, TxEngineError> {
    let Some((page_key, page_sle)) = locate_page_apply(view, owner, nftoken_id)? else {
        return Ok(TER::TecNoEntry);
    };
    remove_token_from_page(view, owner, nftoken_id, page_key, page_sle)
}

fn remove_token_from_page(
    view: &mut dyn ApplyView,
    owner: &AccountId,
    nftoken_id: &Hash256,
    curr_key: Hash256,
    mut curr_sle: STObject,
) -> Result<TER, TxEngineError> {
    let mut arr = curr_sle
        .get_array(&sf::NFTOKENS)
        .map(|a| a.0.clone())
        .unwrap_or_default();
    let Some(pos) = arr
        .iter()
        .position(|(_w, obj)| obj.get_h256(&sf::NFTOKEN_ID) == Some(*nftoken_id))
    else {
        return Ok(TER::TecNoEntry);
    };
    arr.remove(pos);

    let prev = load_linked_page(view, &curr_sle, &sf::PREVIOUS_PAGE_MIN)?;
    let next = load_linked_page(view, &curr_sle, &sf::NEXT_PAGE_MIN)?;

    if !arr.is_empty() {
        curr_sle.set_array(sf::NFTOKENS, STArray(arr))?;
        let mut cnt: i32 = 0;
        if prev.is_some() || next.is_some() {
            view.update(curr_key, curr_sle.clone())?;
            if let Some((prev_key, prev_sle)) = prev {
                if merge_pages(view, prev_key, prev_sle, curr_key, &mut curr_sle)? {
                    cnt += 1;
                }
            }
            if let Some((next_key, mut next_sle)) = next {
                if merge_pages(view, curr_key, curr_sle, next_key, &mut next_sle)? {
                    cnt += 1;
                }
            }
        } else {
            view.update(curr_key, curr_sle)?;
        }
        if cnt != 0 {
            let _ = adjust_owner_count(view, owner, -cnt)?;
        }
        return Ok(TER::TesSuccess);
    }

    let mut updated_prev: Option<Hash256> = None;
    let mut updated_next: Option<Hash256> = None;

    if let Some((prev_key, mut prev_sle)) = prev {
        if view.rules().enabled(&feature_ids::FIX_NF_TOKEN_PAGE_LINKS)
            && is_final_page_key(&curr_key)
        {
            let prev_tokens = prev_sle
                .get_array(&sf::NFTOKENS)
                .cloned()
                .unwrap_or_else(STArray::new);
            curr_sle.set_array(sf::NFTOKENS, prev_tokens)?;

            if let Some(prev_link) = prev_sle.get_h256(&sf::PREVIOUS_PAGE_MIN) {
                curr_sle.set_h256(sf::PREVIOUS_PAGE_MIN, prev_link)?;
                if let Some((new_prev_key, mut new_prev_sle)) =
                    load_linked_page(view, &curr_sle, &sf::PREVIOUS_PAGE_MIN)?
                {
                    new_prev_sle.set_h256(sf::NEXT_PAGE_MIN, curr_key)?;
                    view.update(new_prev_key, new_prev_sle)?;
                }
            } else {
                curr_sle.remove(&sf::PREVIOUS_PAGE_MIN);
            }

            let _ = adjust_owner_count(view, owner, -1)?;
            view.update(curr_key, curr_sle)?;
            view.erase(prev_key, prev_sle)?;
            return Ok(TER::TesSuccess);
        }

        if let Some((next_key, _)) = &next {
            prev_sle.set_h256(sf::NEXT_PAGE_MIN, *next_key)?;
        } else {
            prev_sle.remove(&sf::NEXT_PAGE_MIN);
        }
        view.update(prev_key, prev_sle)?;
        updated_prev = Some(prev_key);
    }

    if let Some((next_key, mut next_sle)) = next {
        if let Some(prev_key) = updated_prev {
            next_sle.set_h256(sf::PREVIOUS_PAGE_MIN, prev_key)?;
        } else {
            next_sle.remove(&sf::PREVIOUS_PAGE_MIN);
        }
        view.update(next_key, next_sle)?;
        updated_next = Some(next_key);
    }

    view.erase(curr_key, curr_sle)?;

    let mut cnt: i32 = 1;
    if let (Some(p_key), Some(n_key)) = (updated_prev, updated_next) {
        if let (Some(p_sle), Some(mut n_sle)) = (
            view.peek(&Keylet::new(p_key, LedgerEntryType::NFTokenPage))?,
            view.peek(&Keylet::new(n_key, LedgerEntryType::NFTokenPage))?,
        ) {
            if merge_pages(view, p_key, p_sle, n_key, &mut n_sle)? {
                cnt += 1;
            }
        }
    }
    let _ = adjust_owner_count(view, owner, -cnt)?;
    Ok(TER::TesSuccess)
}

fn remove_token_offers_with_limit(
    view: &mut dyn ApplyView,
    directory: &Keylet,
    max_deletable: usize,
) -> Result<usize, TxEngineError> {
    if max_deletable == 0 {
        return Ok(0);
    }

    let mut page_index: Option<u64> = Some(0);
    let mut deleted_count: usize = 0;

    while let Some(idx) = page_index {
        let Some(page) = view.peek(&Keylet::page(directory.key, idx))? else {
            break;
        };
        page_index = page.get_u64(&sf::INDEX_NEXT).filter(|&n| n != 0);
        let offer_indexes = page
            .get_vector256(&sf::INDEXES)
            .map(|v| v.to_vec())
            .unwrap_or_default();

        for &offer_id in offer_indexes.iter().rev() {
            if let Some(offer) = view.peek(&Keylet::new(offer_id, LedgerEntryType::NFTokenOffer))? {
                let ter = nftoken_offer_delete(view, offer_id, offer)?;
                if !ter.is_tes_success() {
                    return Err(TxEngineError::CorruptLedgerState(format!(
                        "Offer {offer_id} cannot be deleted ({ter})"
                    )));
                }
                deleted_count += 1;
            }
            if deleted_count == max_deletable {
                return Ok(deleted_count);
            }
        }
    }

    Ok(deleted_count)
}

// ============================================================================
// Shared NFToken Offer / Balance / Trustline Helpers
// ============================================================================

fn tx_seq_proxy_value(tx: &STObject) -> u32 {
    tx.get_u32(&sf::TICKET_SEQUENCE)
        .unwrap_or_else(|| tx.get_u32(&sf::SEQUENCE).unwrap_or(0))
}

fn nft_account_funds_read(
    view: &dyn ReadView,
    account: &AccountId,
    default_amt: &STAmount,
    freeze_handling: FreezeHandling,
) -> Result<STAmount, TxEngineError> {
    match default_amt.issue() {
        Issue::Xrp => Ok(STAmount::xrp(xrp_liquid(view, account, 0)?)?),
        Issue::Iou { currency, issuer } => {
            if &issuer == account {
                return Ok(*default_amt);
            }
            let psb = PaymentSandbox::from_read_view(view, crate::flags::ApplyFlags::NONE);
            account_holds(
                &psb,
                account,
                &currency,
                &issuer,
                freeze_handling,
                SpendableHandling::OnlyBalance,
            )
        }
        Issue::Mpt { .. } => Ok(STAmount::zero_for_issue(default_amt.issue())),
    }
}

fn nft_account_funds_apply(
    view: &dyn ApplyView,
    account: &AccountId,
    default_amt: &STAmount,
    freeze_handling: FreezeHandling,
) -> Result<STAmount, TxEngineError> {
    match default_amt.issue() {
        Issue::Xrp => Ok(STAmount::xrp(xrp_liquid_apply(view, account, 0)?)?),
        Issue::Iou { currency, issuer } => {
            if &issuer == account {
                return Ok(*default_amt);
            }
            account_holds(
                view,
                account,
                &currency,
                &issuer,
                freeze_handling,
                SpendableHandling::OnlyBalance,
            )
        }
        Issue::Mpt { .. } => Ok(STAmount::zero_for_issue(default_amt.issue())),
    }
}

fn check_trustline_authorized(
    view: &dyn ReadView,
    id: &AccountId,
    issue: &Issue,
) -> Result<TER, TxEngineError> {
    if !view
        .rules()
        .enabled(&feature_ids::FIX_ENFORCE_NF_TOKEN_TRUSTLINE_V2)
    {
        return Ok(TER::TesSuccess);
    }
    let Issue::Iou { currency, issuer } = issue else {
        return Ok(TER::TesSuccess);
    };
    let Some(issuer_sle) = read_account(view, issuer)? else {
        return Ok(TER::TecNoIssuer);
    };
    if issuer == id {
        return Ok(TER::TesSuccess);
    }
    if issuer_sle.is_flag(LSF_REQUIRE_AUTH) {
        let Some(line) = view.read(&Keylet::ripple_state(id, issuer, currency))? else {
            return Ok(TER::TecNoLine);
        };
        let auth_flag = if id > issuer {
            LSF_LOW_AUTH
        } else {
            LSF_HIGH_AUTH
        };
        if !line.is_flag(auth_flag) {
            return Ok(TER::TecNoAuth);
        }
    }
    Ok(TER::TesSuccess)
}

fn check_trustline_deep_frozen(
    view: &dyn ReadView,
    id: &AccountId,
    issue: &Issue,
) -> Result<TER, TxEngineError> {
    if !view.rules().enabled(&feature_ids::DEEP_FREEZE) {
        return Ok(TER::TesSuccess);
    }
    let Issue::Iou { currency, issuer } = issue else {
        return Ok(TER::TesSuccess);
    };
    if read_account(view, issuer)?.is_none() {
        return Ok(TER::TecNoIssuer);
    }
    if issuer == id {
        return Ok(TER::TesSuccess);
    }
    if let Some(line) = view.read(&Keylet::ripple_state(id, issuer, currency))? {
        if line.is_flag(LSF_LOW_DEEP_FREEZE) || line.is_flag(LSF_HIGH_DEEP_FREEZE) {
            return Ok(TER::TecFrozen);
        }
    }
    Ok(TER::TesSuccess)
}

fn multiply_by_rate(amount: &STAmount, rate: u32) -> Result<STAmount, TxEngineError> {
    if rate == 0 || rate == QUALITY_ONE || amount.is_zero() {
        return Ok(*amount);
    }
    let rate_amt = rate_to_amount(rate)?;
    Ok(amount.mul(&rate_amt, Some(amount.issue()))?)
}

fn account_send_nft(
    view: &mut dyn ApplyView,
    sender: &AccountId,
    receiver: &AccountId,
    amount: &STAmount,
) -> Result<TER, TxEngineError> {
    if amount.is_negative() {
        return Ok(TER::TecInternal);
    }
    if amount.is_zero() || sender == receiver {
        return Ok(TER::TesSuccess);
    }
    match *amount {
        STAmount::Xrp {
            drops,
            negative: false,
        } => {
            let sender_keylet = Keylet::account(sender);
            let receiver_keylet = Keylet::account(receiver);
            let Some(mut sle_s) = view.peek(&sender_keylet)? else {
                return Ok(TER::TefInternal);
            };
            let Some(mut sle_r) = view.peek(&receiver_keylet)? else {
                return Ok(TER::TefInternal);
            };
            let snd_bal = sle_s
                .get_amount(&sf::BALANCE)
                .ok_or(TxEngineError::MissingField("Balance"))?;
            let snd_drops = match snd_bal {
                STAmount::Xrp {
                    drops: d,
                    negative: false,
                } => d,
                _ => return Ok(TER::TecInternal),
            };
            if snd_drops < drops {
                return Ok(if view.is_open() {
                    TER::TelFailedProcessing
                } else {
                    TER::TecFailedProcessing
                });
            }
            view.credit_hook_iou(sender, &AccountId::ZERO, amount, &snd_bal);
            sle_s.set_amount(sf::BALANCE, STAmount::xrp(snd_drops - drops)?)?;
            view.update(sender_keylet.key, sle_s)?;

            let rcv_bal = sle_r
                .get_amount(&sf::BALANCE)
                .ok_or(TxEngineError::MissingField("Balance"))?;
            let rcv_drops = match rcv_bal {
                STAmount::Xrp {
                    drops: d,
                    negative: false,
                } => d,
                _ => return Ok(TER::TecInternal),
            };
            sle_r.set_amount(sf::BALANCE, STAmount::xrp(rcv_drops + drops)?)?;
            view.credit_hook_iou(&AccountId::ZERO, receiver, amount, &rcv_bal.neg());
            view.update(receiver_keylet.key, sle_r)?;
            Ok(TER::TesSuccess)
        }
        STAmount::Iou { issuer, .. } => {
            if *sender == issuer || *receiver == issuer || issuer == AccountId::NO_ACCOUNT {
                ripple_credit(view, sender, receiver, amount)
            } else {
                let rate = transfer_rate(view, &issuer)?;
                let actual = multiply_by_rate(amount, rate)?;
                let ter = ripple_credit(view, &issuer, receiver, amount)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
                ripple_credit(view, sender, &issuer, &actual)
            }
        }
        STAmount::Mpt { .. } | STAmount::Xrp { negative: true, .. } => Ok(TER::TecInternal),
    }
}

#[allow(clippy::too_many_arguments)]
fn token_offer_create_preflight(
    acct_id: &AccountId,
    amount: &STAmount,
    dest: Option<AccountId>,
    expiration: Option<u32>,
    nft_flags: u16,
    rules: &crate::amendments::Rules,
    owner: Option<AccountId>,
    tx_flags: u32,
) -> TER {
    if amount.is_negative() || matches!(amount, STAmount::Mpt { .. }) {
        return TER::TemBadAmount;
    }

    if rules.enabled(&feature_ids::FIX_CLEANUP3_4_0)
        && amount.currency().is_some_and(|c| c.is_bad_currency())
    {
        return TER::TemBadCurrency;
    }

    if !amount.is_native() {
        if (nft_flags & K_FLAG_ONLY_XRP) != 0 {
            return TER::TemBadAmount;
        }
        if amount.is_zero() {
            return TER::TemBadAmount;
        }
    }

    let is_sell_offer = (tx_flags & TF_SELL_NFTOKEN) != 0;
    if !is_sell_offer && amount.is_zero() {
        return TER::TemBadAmount;
    }

    if expiration == Some(0) {
        return TER::TemBadExpiration;
    }

    if owner.is_some() == is_sell_offer {
        return TER::TemMalformed;
    }

    if owner == Some(*acct_id) || dest == Some(*acct_id) {
        return TER::TemMalformed;
    }

    TER::TesSuccess
}

#[allow(clippy::too_many_arguments)]
fn token_offer_create_preclaim(
    view: &dyn ReadView,
    acct_id: &AccountId,
    nft_issuer: &AccountId,
    amount: &STAmount,
    dest: Option<AccountId>,
    nft_flags: u16,
    xfer_fee: u16,
    owner: Option<AccountId>,
    tx_flags: u32,
) -> Result<TER, TxEngineError> {
    if (nft_flags & K_FLAG_CREATE_TRUST_LINES) == 0 && !amount.is_native() && xfer_fee != 0 {
        if !view.exists(&Keylet::account(nft_issuer))? {
            return Ok(TER::TecNoIssuer);
        }
        if let Issue::Iou {
            currency,
            issuer: amt_issuer,
        } = amount.issue()
        {
            if view.rules().enabled(&feature_ids::NF_TOKEN_MINT_OFFER) {
                if *nft_issuer != amt_issuer
                    && !view.exists(&Keylet::ripple_state(nft_issuer, &amt_issuer, &currency))?
                {
                    return Ok(TER::TecNoLine);
                }
            } else if !view.exists(&Keylet::ripple_state(nft_issuer, &amt_issuer, &currency))? {
                return Ok(TER::TecNoLine);
            }

            if is_frozen(view, nft_issuer, &currency, &amt_issuer)? {
                return Ok(TER::TecFrozen);
            }
        }
    }

    if nft_issuer != acct_id && (nft_flags & K_FLAG_TRANSFERABLE) == 0 {
        let root = read_account(view, nft_issuer)?;
        let minter = root.and_then(|s| s.get_account(&sf::NFTOKEN_MINTER));
        if minter != Some(*acct_id) {
            return Ok(TER::TefNftokenIsNotTransferable);
        }
    }

    if let Issue::Iou {
        currency,
        issuer: amt_issuer,
    } = amount.issue()
    {
        let acct_is_iou_issuer =
            view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0) && *acct_id == amt_issuer;
        if !acct_is_iou_issuer && is_frozen(view, acct_id, &currency, &amt_issuer)? {
            return Ok(TER::TecFrozen);
        }
    }

    if (tx_flags & TF_SELL_NFTOKEN) == 0 {
        let funds = nft_account_funds_read(view, acct_id, amount, FreezeHandling::ZeroIfFrozen)?;
        if funds.signum() <= 0 {
            return Ok(TER::TecUnfundedOffer);
        }
    }

    if let Some(d) = dest {
        let Some(sle_dst) = read_account(view, &d)? else {
            return Ok(TER::TecNoDst);
        };
        if sle_dst.is_flag(LSF_DISALLOW_INCOMING_NFTOKEN_OFFER) {
            return Ok(TER::TecNoPermission);
        }
    }

    if let Some(o) = owner {
        let Some(sle_owner) = read_account(view, &o)? else {
            return Ok(TER::TecNoTarget);
        };
        if sle_owner.is_flag(LSF_DISALLOW_INCOMING_NFTOKEN_OFFER) {
            return Ok(TER::TecNoPermission);
        }
    }

    if view
        .rules()
        .enabled(&feature_ids::FIX_ENFORCE_NF_TOKEN_TRUSTLINE_V2)
        && !amount.is_native()
    {
        let res = check_trustline_authorized(view, acct_id, &amount.issue())?;
        if !res.is_tes_success() {
            return Ok(res);
        }
    }

    Ok(TER::TesSuccess)
}

#[allow(clippy::too_many_arguments)]
fn token_offer_create_apply(
    view: &mut dyn ApplyView,
    acct_id: &AccountId,
    amount: STAmount,
    dest: Option<AccountId>,
    expiration: Option<u32>,
    seq_proxy: u32,
    nftoken_id: Hash256,
    prior_balance: u64,
    tx_flags: u32,
) -> Result<TER, TxEngineError> {
    let Some(acct_sle) = view.read(&Keylet::account(acct_id))? else {
        return Ok(TER::TecInternal);
    };
    if prior_balance < account_reserve_apply(view, &acct_sle, 1) {
        return Ok(TER::TecInsufficientReserve);
    }

    let offer_id = Keylet::nftoken_offer(acct_id, seq_proxy);
    let Some(owner_node) = owner_dir_add(view, acct_id, offer_id.key)? else {
        return Ok(TER::TecDirFull);
    };

    let is_sell_offer = (tx_flags & TF_SELL_NFTOKEN) != 0;
    let token_dir = if is_sell_offer {
        Keylet::nft_sells(&nftoken_id)
    } else {
        Keylet::nft_buys(&nftoken_id)
    };
    let Some(offer_node) = dir_add(view, false, &token_dir, offer_id.key, |sle| {
        sle.set_u32(
            sf::FLAGS,
            if is_sell_offer {
                LSF_NFTOKEN_SELL_OFFERS
            } else {
                LSF_NFTOKEN_BUY_OFFERS
            },
        )?;
        sle.set_h256(sf::NFTOKEN_ID, nftoken_id)?;
        Ok(())
    })?
    else {
        return Ok(TER::TecDirFull);
    };

    let mut sle = STObject::new();
    sle.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        LedgerEntryType::NFTokenOffer.as_u16(),
    )?;
    sle.set_u32(sf::FLAGS, if is_sell_offer { LSF_SELL_NFTOKEN } else { 0 })?;
    sle.set_account(sf::OWNER, *acct_id)?;
    sle.set_h256(sf::NFTOKEN_ID, nftoken_id)?;
    sle.set_amount(sf::AMOUNT, amount)?;
    sle.set_u64(sf::OWNER_NODE, owner_node)?;
    sle.set_u64(sf::NFTOKEN_OFFER_NODE, offer_node)?;
    if let Some(exp) = expiration {
        sle.set_u32(sf::EXPIRATION, exp)?;
    }
    if let Some(d) = dest {
        sle.set_account(sf::DESTINATION, d)?;
    }

    view.insert(offer_id.key, sle)?;
    let _ = adjust_owner_count(view, acct_id, 1)?;
    Ok(TER::TesSuccess)
}

// ============================================================================
// 1. NFTokenMint (25)
// ============================================================================

/// `NFTokenMint` (`ttNFTOKEN_MINT = 25`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct NFTokenMint;

impl NFTokenMint {
    fn has_offer_fields(tx: &STObject) -> bool {
        tx.contains(&sf::AMOUNT) || tx.contains(&sf::DESTINATION) || tx.contains(&sf::EXPIRATION)
    }
}

impl Transactor for NFTokenMint {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::NF_TOKEN_MINT_OFFER) && Self::has_offer_fields(ctx.tx) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx
            .rules
            .enabled(&feature_ids::FIX_REMOVE_NF_TOKEN_AUTO_TRUST_LINE)
        {
            if ctx.rules.enabled(&feature_ids::DYNAMIC_NFT) {
                TF_NFTOKEN_MINT_MASK
            } else {
                TF_NFTOKEN_MINT_MASK_WITHOUT_MUTABLE
            }
        } else if ctx.rules.enabled(&feature_ids::DYNAMIC_NFT) {
            TF_NFTOKEN_MINT_OLD_MASK_WITH_MUTABLE
        } else {
            TF_NFTOKEN_MINT_OLD_MASK
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;

        if let Some(f) = tx.get_u16(&sf::TRANSFER_FEE) {
            if f > K_MAX_TRANSFER_FEE {
                return TER::TemBadNftokenTransferFee;
            }
            if f > 0 && !tx.is_flag(TF_TRANSFERABLE) {
                return TER::TemMalformed;
            }
        }

        if tx.contains(&sf::ISSUER) && tx.get_account(&sf::ISSUER) == tx.get_account(&sf::ACCOUNT) {
            return TER::TemMalformed;
        }

        if let Some(uri) = tx.get_vl(&sf::URI) {
            if uri.is_empty() || uri.len() > K_MAX_TOKEN_URI_LENGTH {
                return TER::TemMalformed;
            }
        }

        if Self::has_offer_fields(tx) {
            let Some(amount) = tx.get_amount(&sf::AMOUNT) else {
                return TER::TemMalformed;
            };
            let Some(acct) = tx.get_account(&sf::ACCOUNT) else {
                return TER::TemBadSrcAccount;
            };
            let ter = token_offer_create_preflight(
                &acct,
                &amount,
                tx.get_account(&sf::DESTINATION),
                tx.get_u32(&sf::EXPIRATION),
                extract_nftoken_flags_from_tx_flags(tx.flags()),
                ctx.rules,
                None,
                TF_SELL_NFTOKEN,
            );
            if !ter.is_tes_success() {
                return ter;
            }
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };

        if let Some(issuer) = ctx.tx.get_account(&sf::ISSUER) {
            let Ok(Some(sle)) = read_account(ctx.view, &issuer) else {
                return TER::TecNOIssuerOrNoAccount();
            };
            if sle.get_account(&sf::NFTOKEN_MINTER) != Some(acct) {
                return TER::TecNoPermission;
            }
        }

        if let Some(amount) = ctx.tx.get_amount(&sf::AMOUNT) {
            if has_expired(ctx.view, ctx.tx.get_u32(&sf::EXPIRATION)) {
                return TER::TecExpired;
            }
            let nft_issuer = ctx.tx.get_account(&sf::ISSUER).unwrap_or(acct);
            match token_offer_create_preclaim(
                ctx.view,
                &acct,
                &nft_issuer,
                &amount,
                ctx.tx.get_account(&sf::DESTINATION),
                extract_nftoken_flags_from_tx_flags(ctx.tx.flags()),
                ctx.tx.get_u16(&sf::TRANSFER_FEE).unwrap_or(0),
                None,
                TF_SELL_NFTOKEN,
            ) {
                Ok(ter) => return ter,
                Err(_) => return TER::TefInternal,
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let issuer = ctx.tx.get_account(&sf::ISSUER).unwrap_or(acct);
        let issuer_keylet = Keylet::account(&issuer);

        let token_seq = {
            let Some(mut root) = ctx.view.peek(&issuer_keylet)? else {
                return Ok(TER::TecNoIssuer);
            };
            if !root.contains(&sf::FIRST_NFTOKEN_SEQUENCE) {
                let acct_seq = root.get_u32(&sf::SEQUENCE).unwrap_or(0);
                let first_seq =
                    if ctx.tx.contains(&sf::ISSUER) || ctx.tx.contains(&sf::TICKET_SEQUENCE) {
                        acct_seq
                    } else {
                        acct_seq.wrapping_sub(1)
                    };
                root.set_u32(sf::FIRST_NFTOKEN_SEQUENCE, first_seq)?;
            }

            let minted_nft_cnt = root.get_u32(&sf::MINTED_NFTOKENS).unwrap_or(0);
            let next_minted = minted_nft_cnt.wrapping_add(1);
            root.set_u32(sf::MINTED_NFTOKENS, next_minted)?;
            if next_minted == 0 {
                return Ok(TER::TecMaxSequenceReached);
            }

            let offset = root.get_u32(&sf::FIRST_NFTOKEN_SEQUENCE).unwrap_or(0);
            let token_seq = offset.wrapping_add(minted_nft_cnt);
            if token_seq.wrapping_add(1) == 0 || token_seq < offset {
                return Ok(TER::TecMaxSequenceReached);
            }

            ctx.view.update(issuer_keylet.key, root)?;
            token_seq
        };

        let owner_count_before = ctx
            .view
            .read(&Keylet::account(&acct))?
            .ok_or(TxEngineError::MissingField("AccountRoot"))?
            .get_u32(&sf::OWNER_COUNT)
            .unwrap_or(0);

        let nftoken_id = create_nftoken_id(
            extract_nftoken_flags_from_tx_flags(ctx.tx.flags()),
            ctx.tx.get_u16(&sf::TRANSFER_FEE).unwrap_or(0),
            &issuer,
            ctx.tx.get_u32(&sf::NFTOKEN_TAXON).unwrap_or(0),
            token_seq,
        );

        let mut new_token = STObject::new();
        new_token.set_h256(sf::NFTOKEN_ID, nftoken_id)?;
        if let Some(uri) = ctx.tx.get_vl(&sf::URI) {
            new_token.set_vl(sf::URI, uri.to_vec())?;
        }

        let insert_ter = insert_token(ctx.view, &acct, new_token)?;
        if !insert_ter.is_tes_success() {
            return Ok(insert_ter);
        }

        if let Some(amount) = ctx.tx.get_amount(&sf::AMOUNT) {
            let offer_ter = token_offer_create_apply(
                ctx.view,
                &acct,
                amount,
                ctx.tx.get_account(&sf::DESTINATION),
                ctx.tx.get_u32(&sf::EXPIRATION),
                tx_seq_proxy_value(ctx.tx),
                nftoken_id,
                ctx.pre_fee_balance,
                TF_SELL_NFTOKEN,
            )?;
            if !offer_ter.is_tes_success() {
                return Ok(offer_ter);
            }
        }

        let Some(sle_account) = ctx.view.read(&Keylet::account(&acct))? else {
            return Ok(TER::TefInternal);
        };
        let owner_count_after = sle_account.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
        if owner_count_after > owner_count_before
            && ctx.pre_fee_balance < account_reserve_apply(ctx.view, &sle_account, 0)
        {
            return Ok(TER::TecInsufficientReserve);
        }

        Ok(TER::TesSuccess)
    }
}

trait TerNftExt {
    #[allow(non_snake_case)]
    fn TecNOIssuerOrNoAccount() -> Self;
}

impl TerNftExt for TER {
    fn TecNOIssuerOrNoAccount() -> Self {
        Self::TecNoIssuer
    }
}

// ============================================================================
// 2. NFTokenBurn (26)
// ============================================================================

/// `NFTokenBurn` (`ttNFTOKEN_BURN = 26`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct NFTokenBurn;

impl Transactor for NFTokenBurn {
    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let owner = ctx.tx.get_account(&sf::OWNER).unwrap_or(account);
        let Some(nftoken_id) = ctx.tx.get_h256(&sf::NFTOKEN_ID) else {
            return TER::TemMalformed;
        };

        match find_token(ctx.view, &owner, &nftoken_id) {
            Ok(Some(_)) => {}
            Ok(None) => return TER::TecNoEntry,
            Err(_) => return TER::TefInternal,
        }

        if owner != account {
            if (nft_get_flags(&nftoken_id) & K_FLAG_BURNABLE) == 0 {
                return TER::TecNoPermission;
            }
            let issuer = nft_get_issuer(&nftoken_id);
            if issuer != account {
                match read_account(ctx.view, &issuer) {
                    Ok(Some(sle)) => {
                        if sle.get_account(&sf::NFTOKEN_MINTER) != Some(account) {
                            return TER::TecNoPermission;
                        }
                    }
                    Ok(None) => {}
                    Err(_) => return TER::TefInternal,
                }
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let owner = ctx.tx.get_account(&sf::OWNER).unwrap_or(account);
        let nftoken_id = ctx
            .tx
            .get_h256(&sf::NFTOKEN_ID)
            .ok_or(TxEngineError::MissingField("NFTokenID"))?;

        let rem_ter = remove_token(ctx.view, &owner, &nftoken_id)?;
        if !rem_ter.is_tes_success() {
            return Ok(rem_ter);
        }

        let issuer = nft_get_issuer(&nftoken_id);
        let issuer_keylet = Keylet::account(&issuer);
        if let Some(mut sle_issuer) = ctx.view.peek(&issuer_keylet)? {
            let burned = sle_issuer.get_u32(&sf::BURNED_NFTOKENS).unwrap_or(0);
            sle_issuer.set_u32(sf::BURNED_NFTOKENS, burned.saturating_add(1))?;
            ctx.view.update(issuer_keylet.key, sle_issuer)?;
        }

        let deleted_sells = remove_token_offers_with_limit(
            ctx.view,
            &Keylet::nft_sells(&nftoken_id),
            K_MAX_DELETABLE_TOKEN_OFFER_ENTRIES,
        )?;
        if K_MAX_DELETABLE_TOKEN_OFFER_ENTRIES > deleted_sells {
            let _ = remove_token_offers_with_limit(
                ctx.view,
                &Keylet::nft_buys(&nftoken_id),
                K_MAX_DELETABLE_TOKEN_OFFER_ENTRIES - deleted_sells,
            )?;
        }

        Ok(TER::TesSuccess)
    }
}

// ============================================================================
// 3. NFTokenCreateOffer (27)
// ============================================================================

/// `NFTokenCreateOffer` (`ttNFTOKEN_CREATE_OFFER = 27`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct NFTokenCreateOffer;

impl Transactor for NFTokenCreateOffer {
    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_NFTOKEN_CREATE_OFFER_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(nftoken_id) = ctx.tx.get_h256(&sf::NFTOKEN_ID) else {
            return TER::TemMalformed;
        };
        let Some(amount) = ctx.tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };

        token_offer_create_preflight(
            &acct,
            &amount,
            ctx.tx.get_account(&sf::DESTINATION),
            ctx.tx.get_u32(&sf::EXPIRATION),
            nft_get_flags(&nftoken_id),
            ctx.rules,
            ctx.tx.get_account(&sf::OWNER),
            ctx.tx.flags(),
        )
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        if has_expired(ctx.view, ctx.tx.get_u32(&sf::EXPIRATION)) {
            return TER::TecExpired;
        }
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(nftoken_id) = ctx.tx.get_h256(&sf::NFTOKEN_ID) else {
            return TER::TemMalformed;
        };
        let Some(amount) = ctx.tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };

        let is_sell = ctx.tx.is_flag(TF_SELL_NFTOKEN);
        let token_owner = if is_sell {
            acct
        } else {
            let Some(o) = ctx.tx.get_account(&sf::OWNER) else {
                return TER::TemMalformed;
            };
            o
        };

        match find_token(ctx.view, &token_owner, &nftoken_id) {
            Ok(Some(_)) => {}
            Ok(None) => return TER::TecNoEntry,
            Err(_) => return TER::TefInternal,
        }

        match token_offer_create_preclaim(
            ctx.view,
            &acct,
            &nft_get_issuer(&nftoken_id),
            &amount,
            ctx.tx.get_account(&sf::DESTINATION),
            nft_get_flags(&nftoken_id),
            nft_get_transfer_fee(&nftoken_id),
            ctx.tx.get_account(&sf::OWNER),
            ctx.tx.flags(),
        ) {
            Ok(ter) => ter,
            Err(_) => TER::TefInternal,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let amount = ctx
            .tx
            .get_amount(&sf::AMOUNT)
            .ok_or(TxEngineError::MissingField("Amount"))?;
        let nftoken_id = ctx
            .tx
            .get_h256(&sf::NFTOKEN_ID)
            .ok_or(TxEngineError::MissingField("NFTokenID"))?;

        token_offer_create_apply(
            ctx.view,
            &acct,
            amount,
            ctx.tx.get_account(&sf::DESTINATION),
            ctx.tx.get_u32(&sf::EXPIRATION),
            tx_seq_proxy_value(ctx.tx),
            nftoken_id,
            ctx.pre_fee_balance,
            ctx.tx.flags(),
        )
    }
}

// ============================================================================
// 4. NFTokenCancelOffer (28)
// ============================================================================

/// `NFTokenCancelOffer` (`ttNFTOKEN_CANCEL_OFFER = 28`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct NFTokenCancelOffer;

impl Transactor for NFTokenCancelOffer {
    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(offer_ids) = ctx.tx.get_vector256(&sf::NFTOKEN_OFFERS) else {
            return TER::TemMalformed;
        };
        if offer_ids.is_empty() || offer_ids.len() > K_MAX_TOKEN_OFFER_CANCEL_COUNT {
            return TER::TemMalformed;
        }
        if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_2_0)
            && offer_ids.iter().any(|id| id.is_zero())
        {
            return TER::TemMalformed;
        }
        let mut seen = BTreeSet::new();
        for &id in offer_ids {
            if !seen.insert(id) {
                return TER::TemMalformed;
            }
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(ids) = ctx.tx.get_vector256(&sf::NFTOKEN_OFFERS) else {
            return TER::TemMalformed;
        };

        for &id in ids {
            let offer = match ctx.view.read(&Keylet::child(id)) {
                Ok(Some(sle)) => sle,
                Ok(None) => continue,
                Err(TxEngineError::LedgerEntryTypeMismatch { .. }) => {
                    return TER::TecNoPermission;
                }
                Err(_) => return TER::TefInternal,
            };

            if offer.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::NFTokenOffer.as_u16())
            {
                return TER::TecNoPermission;
            }
            if has_expired(ctx.view, offer.get_u32(&sf::EXPIRATION)) {
                continue;
            }
            if offer.get_account(&sf::OWNER) == Some(account) {
                continue;
            }
            if offer.get_account(&sf::DESTINATION) == Some(account) {
                continue;
            }
            return TER::TecNoPermission;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let ids = ctx
            .tx
            .get_vector256(&sf::NFTOKEN_OFFERS)
            .ok_or(TxEngineError::MissingField("NFTokenOffers"))?
            .to_vec();

        for id in ids {
            if let Some(offer) = ctx
                .view
                .peek(&Keylet::new(id, LedgerEntryType::NFTokenOffer))?
            {
                let ter = nftoken_offer_delete(ctx.view, id, offer)?;
                if !ter.is_tes_success() {
                    return Ok(TER::TefBadLedger);
                }
            }
        }

        Ok(TER::TesSuccess)
    }
}

// ============================================================================
// 5. NFTokenAcceptOffer (29)
// ============================================================================

/// `NFTokenAcceptOffer` (`ttNFTOKEN_ACCEPT_OFFER = 29`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct NFTokenAcceptOffer;

impl NFTokenAcceptOffer {
    fn pay(
        view: &mut dyn ApplyView,
        from: &AccountId,
        to: &AccountId,
        amount: &STAmount,
    ) -> Result<TER, TxEngineError> {
        if amount.is_negative() {
            return Ok(TER::TecInternal);
        }
        let result = account_send_nft(view, from, to, amount)?;
        if !result.is_tes_success() {
            return Ok(result);
        }
        if nft_account_funds_apply(view, from, amount, FreezeHandling::ZeroIfFrozen)?.is_negative()
        {
            return Ok(TER::TecInsufficientFunds);
        }
        if nft_account_funds_apply(view, to, amount, FreezeHandling::ZeroIfFrozen)?.is_negative() {
            return Ok(TER::TecInsufficientFunds);
        }
        Ok(TER::TesSuccess)
    }

    fn transfer_nftoken(
        view: &mut dyn ApplyView,
        buyer: &AccountId,
        seller: &AccountId,
        nftoken_id: &Hash256,
    ) -> Result<TER, TxEngineError> {
        let Some((token, page_key, page_sle)) = find_token_and_page(view, seller, nftoken_id)?
        else {
            return Ok(TER::TecInternal);
        };

        let rem_ter = remove_token_from_page(view, seller, nftoken_id, page_key, page_sle)?;
        if !rem_ter.is_tes_success() {
            return Ok(rem_ter);
        }

        let Some(sle_buyer_before) = view.read(&Keylet::account(buyer))? else {
            return Ok(TER::TecInternal);
        };
        let buyer_owner_count_before = sle_buyer_before.get_u32(&sf::OWNER_COUNT).unwrap_or(0);

        let insert_ter = insert_token(view, buyer, token)?;

        let Some(sle_buyer_after) = view.read(&Keylet::account(buyer))? else {
            return Ok(TER::TecInternal);
        };
        let buyer_owner_count_after = sle_buyer_after.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
        if buyer_owner_count_after > buyer_owner_count_before {
            let buyer_balance = match sle_buyer_after.get_amount(&sf::BALANCE) {
                Some(STAmount::Xrp { drops, negative }) if !negative => drops,
                _ => 0,
            };
            if buyer_balance < account_reserve_apply(view, &sle_buyer_after, 0) {
                return Ok(TER::TecInsufficientReserve);
            }
        }

        Ok(insert_ter)
    }

    fn accept_offer_fields(
        view: &mut dyn ApplyView,
        acct: &AccountId,
        is_sell: bool,
        owner: AccountId,
        nftoken_id: Hash256,
        mut amount: STAmount,
    ) -> Result<TER, TxEngineError> {
        let (seller, buyer) = if is_sell {
            (owner, *acct)
        } else {
            (*acct, owner)
        };

        if !amount.is_zero() {
            let fee = nft_get_transfer_fee(&nftoken_id);
            if fee != 0 {
                let rate = u32::try_from(transfer_fee_as_rate(fee)).unwrap_or(u32::MAX);
                let cut = multiply_by_rate(&amount, rate)?;
                let issuer = nft_get_issuer(&nftoken_id);
                if !cut.is_zero() && seller != issuer && buyer != issuer {
                    let r = Self::pay(view, &buyer, &issuer, &cut)?;
                    if !r.is_tes_success() {
                        return Ok(r);
                    }
                    amount = amount.sub(&cut)?;
                }
            }
            let r = Self::pay(view, &buyer, &seller, &amount)?;
            if !r.is_tes_success() {
                return Ok(r);
            }
        }

        Self::transfer_nftoken(view, &buyer, &seller, &nftoken_id)
    }
}

impl Transactor for NFTokenAcceptOffer {
    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let bo = ctx.tx.get_h256(&sf::NFTOKEN_BUY_OFFER);
        let so = ctx.tx.get_h256(&sf::NFTOKEN_SELL_OFFER);

        if bo.is_none() && so.is_none() {
            return TER::TemMalformed;
        }

        if let Some(bf) = ctx.tx.get_amount(&sf::NFTOKEN_BROKER_FEE) {
            if bo.is_none() || so.is_none() {
                return TER::TemMalformed;
            }
            if matches!(bf, STAmount::Mpt { .. }) {
                return TER::TemBadAmount;
            }
            if bf.is_zero() || bf.is_negative() {
                return TER::TemMalformed;
            }
            if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_4_0)
                && bf.currency().is_some_and(|c| c.is_bad_currency())
            {
                return TER::TemBadCurrency;
            }
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };

        let check_offer = |id_opt: Option<Hash256>| -> Result<Option<STObject>, TER> {
            let Some(id) = id_opt else {
                return Ok(None);
            };
            if id.is_zero() {
                return Err(TER::TecObjectNotFound);
            }
            let offer_sle = match ctx
                .view
                .read(&Keylet::new(id, LedgerEntryType::NFTokenOffer))
            {
                Ok(Some(sle)) => sle,
                Ok(None) | Err(TxEngineError::LedgerEntryTypeMismatch { .. }) => {
                    return Err(TER::TecObjectNotFound);
                }
                Err(_) => return Err(TER::TefInternal),
            };
            if has_expired(ctx.view, offer_sle.get_u32(&sf::EXPIRATION))
                && !ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3)
            {
                return Err(TER::TecExpired);
            }
            if offer_sle
                .get_amount(&sf::AMOUNT)
                .is_none_or(|a| a.is_negative())
            {
                return Err(TER::TemBadOffer);
            }
            Ok(Some(offer_sle))
        };

        let bo = match check_offer(ctx.tx.get_h256(&sf::NFTOKEN_BUY_OFFER)) {
            Ok(v) => v,
            Err(ter) => return ter,
        };
        let so = match check_offer(ctx.tx.get_h256(&sf::NFTOKEN_SELL_OFFER)) {
            Ok(v) => v,
            Err(ter) => return ter,
        };

        if let (Some(ref bo_sle), Some(ref so_sle)) = (&bo, &so) {
            let bo_nft = bo_sle.get_h256(&sf::NFTOKEN_ID);
            let so_nft = so_sle.get_h256(&sf::NFTOKEN_ID);
            if bo_nft != so_nft {
                return TER::TecNftokenBuySellMismatch;
            }
            let (Some(bo_amt), Some(so_amt)) = (
                bo_sle.get_amount(&sf::AMOUNT),
                so_sle.get_amount(&sf::AMOUNT),
            ) else {
                return TER::TemBadOffer;
            };
            if bo_amt.issue() != so_amt.issue() {
                return TER::TecNftokenBuySellMismatch;
            }
            if bo_sle.get_account(&sf::OWNER) == so_sle.get_account(&sf::OWNER) {
                return TER::TecCantAcceptOwnNftokenOffer;
            }
            if so_amt > bo_amt {
                return TER::TecInsufficientPayment;
            }
            if let Some(dest) = bo_sle.get_account(&sf::DESTINATION) {
                if dest != acct {
                    return TER::TecNoPermission;
                }
            }
            if let Some(dest) = so_sle.get_account(&sf::DESTINATION) {
                if dest != acct {
                    return TER::TecNoPermission;
                }
            }
            if let Some(broker_fee) = ctx.tx.get_amount(&sf::NFTOKEN_BROKER_FEE) {
                if broker_fee.issue() != bo_amt.issue() {
                    return TER::TecNftokenBuySellMismatch;
                }
                if broker_fee >= bo_amt {
                    return TER::TecInsufficientPayment;
                }
                let Ok(remaining) = bo_amt.sub(&broker_fee) else {
                    return TER::TefInternal;
                };
                if so_amt > remaining {
                    return TER::TecInsufficientPayment;
                }
                if !broker_fee.is_native()
                    && ctx
                        .view
                        .rules()
                        .enabled(&feature_ids::FIX_ENFORCE_NF_TOKEN_TRUSTLINE_V2)
                {
                    match check_trustline_authorized(ctx.view, &acct, &broker_fee.issue()) {
                        Ok(ter) if !ter.is_tes_success() => return ter,
                        Err(_) => return TER::TefInternal,
                        Ok(_) => {}
                    }
                    match check_trustline_deep_frozen(ctx.view, &acct, &broker_fee.issue()) {
                        Ok(ter) if !ter.is_tes_success() => return ter,
                        Err(_) => return TER::TefInternal,
                        Ok(_) => {}
                    }
                }
            }
        }

        if let Some(ref bo_sle) = bo {
            if bo_sle.is_flag(LSF_SELL_NFTOKEN) {
                return TER::TecNftokenOfferTypeMismatch;
            }
            let Some(bo_owner) = bo_sle.get_account(&sf::OWNER) else {
                return TER::TecInternal;
            };
            if bo_owner == acct {
                return TER::TecCantAcceptOwnNftokenOffer;
            }
            let Some(bo_nft) = bo_sle.get_h256(&sf::NFTOKEN_ID) else {
                return TER::TecInternal;
            };
            if so.is_none() {
                match find_token(ctx.view, &acct, &bo_nft) {
                    Ok(Some(_)) => {}
                    Ok(None) => return TER::TecNoPermission,
                    Err(_) => return TER::TefInternal,
                }
                if let Some(dest) = bo_sle.get_account(&sf::DESTINATION) {
                    if dest != acct {
                        return TER::TecNoPermission;
                    }
                }
            }
            let Some(needed) = bo_sle.get_amount(&sf::AMOUNT) else {
                return TER::TecInternal;
            };
            let Ok(funds) =
                nft_account_funds_read(ctx.view, &bo_owner, &needed, FreezeHandling::ZeroIfFrozen)
            else {
                return TER::TefInternal;
            };
            if funds < needed {
                return TER::TecInsufficientFunds;
            }

            if ctx
                .view
                .rules()
                .enabled(&feature_ids::FIX_ENFORCE_NF_TOKEN_TRUSTLINE_V2)
                && !needed.is_native()
            {
                match check_trustline_authorized(ctx.view, &bo_owner, &needed.issue()) {
                    Ok(ter) if !ter.is_tes_success() => return ter,
                    Err(_) => return TER::TefInternal,
                    Ok(_) => {}
                }
                if so.is_none() {
                    match check_trustline_authorized(ctx.view, &acct, &needed.issue()) {
                        Ok(ter) if !ter.is_tes_success() => return ter,
                        Err(_) => return TER::TefInternal,
                        Ok(_) => {}
                    }
                    match check_trustline_deep_frozen(ctx.view, &acct, &needed.issue()) {
                        Ok(ter) if !ter.is_tes_success() => return ter,
                        Err(_) => return TER::TefInternal,
                        Ok(_) => {}
                    }
                }
            }
        }

        if let Some(ref so_sle) = so {
            if !so_sle.is_flag(LSF_SELL_NFTOKEN) {
                return TER::TecNftokenOfferTypeMismatch;
            }
            let Some(so_owner) = so_sle.get_account(&sf::OWNER) else {
                return TER::TecInternal;
            };
            if so_owner == acct {
                return TER::TecCantAcceptOwnNftokenOffer;
            }
            let Some(so_nft) = so_sle.get_h256(&sf::NFTOKEN_ID) else {
                return TER::TecInternal;
            };
            match find_token(ctx.view, &so_owner, &so_nft) {
                Ok(Some(_)) => {}
                Ok(None) => return TER::TecNoPermission,
                Err(_) => return TER::TefInternal,
            }
            let Some(needed) = so_sle.get_amount(&sf::AMOUNT) else {
                return TER::TecInternal;
            };
            if bo.is_none() {
                if let Some(dest) = so_sle.get_account(&sf::DESTINATION) {
                    if dest != acct {
                        return TER::TecNoPermission;
                    }
                }
                let Ok(funds) =
                    nft_account_funds_read(ctx.view, &acct, &needed, FreezeHandling::ZeroIfFrozen)
                else {
                    return TER::TefInternal;
                };
                if funds < needed {
                    return TER::TecInsufficientFunds;
                }
            }
            if !needed.is_native() {
                if ctx
                    .view
                    .rules()
                    .enabled(&feature_ids::FIX_ENFORCE_NF_TOKEN_TRUSTLINE_V2)
                {
                    match check_trustline_authorized(ctx.view, &so_owner, &needed.issue()) {
                        Ok(ter) if !ter.is_tes_success() => return ter,
                        Err(_) => return TER::TefInternal,
                        Ok(_) => {}
                    }
                    if bo.is_none() {
                        match check_trustline_authorized(ctx.view, &acct, &needed.issue()) {
                            Ok(ter) if !ter.is_tes_success() => return ter,
                            Err(_) => return TER::TefInternal,
                            Ok(_) => {}
                        }
                    }
                }
                match check_trustline_deep_frozen(ctx.view, &so_owner, &needed.issue()) {
                    Ok(ter) if !ter.is_tes_success() => return ter,
                    Err(_) => return TER::TefInternal,
                    Ok(_) => {}
                }
            }
        }

        let Some(offer) = bo.as_ref().or(so.as_ref()) else {
            return TER::TecInternal;
        };
        let Some(token_id) = offer.get_h256(&sf::NFTOKEN_ID) else {
            return TER::TecInternal;
        };
        let Some(amount) = offer.get_amount(&sf::AMOUNT) else {
            return TER::TecInternal;
        };
        let nft_minter = nft_get_issuer(&token_id);

        if nft_get_transfer_fee(&token_id) != 0 && !amount.is_native() {
            if let Issue::Iou {
                currency,
                issuer: amt_issuer,
            } = amount.issue()
            {
                if ctx
                    .view
                    .rules()
                    .enabled(&feature_ids::FIX_ENFORCE_NF_TOKEN_TRUSTLINE)
                    && (nft_get_flags(&token_id) & K_FLAG_CREATE_TRUST_LINES) == 0
                    && nft_minter != amt_issuer
                    && !ctx
                        .view
                        .exists(&Keylet::ripple_state(&nft_minter, &amt_issuer, &currency))
                        .unwrap_or(false)
                {
                    return TER::TecNoLine;
                }
            }
            if ctx
                .view
                .rules()
                .enabled(&feature_ids::FIX_ENFORCE_NF_TOKEN_TRUSTLINE_V2)
            {
                match check_trustline_authorized(ctx.view, &nft_minter, &amount.issue()) {
                    Ok(ter) if !ter.is_tes_success() => return ter,
                    Err(_) => return TER::TefInternal,
                    Ok(_) => {}
                }
                match check_trustline_deep_frozen(ctx.view, &nft_minter, &amount.issue()) {
                    Ok(ter) if !ter.is_tes_success() => return ter,
                    Err(_) => return TER::TefInternal,
                    Ok(_) => {}
                }
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;

        let bo_id = ctx.tx.get_h256(&sf::NFTOKEN_BUY_OFFER);
        let so_id = ctx.tx.get_h256(&sf::NFTOKEN_SELL_OFFER);

        let mut bo = match bo_id {
            Some(id) => ctx
                .view
                .peek(&Keylet::new(id, LedgerEntryType::NFTokenOffer))?
                .map(|sle| (id, sle)),
            None => None,
        };
        let mut so = match so_id {
            Some(id) => ctx
                .view
                .peek(&Keylet::new(id, LedgerEntryType::NFTokenOffer))?
                .map(|sle| (id, sle)),
            None => None,
        };

        if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3) {
            let mut found_expired = false;
            if bo
                .as_ref()
                .is_some_and(|(_, sle)| has_expired(ctx.view, sle.get_u32(&sf::EXPIRATION)))
            {
                if let Some((id, sle)) = bo.take() {
                    if !nftoken_offer_delete(ctx.view, id, sle)?.is_tes_success() {
                        return Ok(TER::TecInternal);
                    }
                    found_expired = true;
                }
            }
            if so
                .as_ref()
                .is_some_and(|(_, sle)| has_expired(ctx.view, sle.get_u32(&sf::EXPIRATION)))
            {
                if let Some((id, sle)) = so.take() {
                    if !nftoken_offer_delete(ctx.view, id, sle)?.is_tes_success() {
                        return Ok(TER::TecInternal);
                    }
                    found_expired = true;
                }
            }
            if found_expired {
                return Ok(TER::TecExpired);
            }
        }

        let extract_offer = |sle: &STObject| -> Result<_, TxEngineError> {
            Ok((
                sle.is_flag(LSF_SELL_NFTOKEN),
                sle.get_account(&sf::OWNER)
                    .ok_or(TxEngineError::MissingField("Owner"))?,
                sle.get_h256(&sf::NFTOKEN_ID)
                    .ok_or(TxEngineError::MissingField("NFTokenID"))?,
                sle.get_amount(&sf::AMOUNT)
                    .ok_or(TxEngineError::MissingField("Amount"))?,
            ))
        };
        let bo_fields = match &bo {
            Some((_, sle)) => Some(extract_offer(sle)?),
            None => None,
        };
        let so_fields = match &so {
            Some((_, sle)) => Some(extract_offer(sle)?),
            None => None,
        };

        if let Some((id, sle)) = bo.take() {
            if !nftoken_offer_delete(ctx.view, id, sle)?.is_tes_success() {
                return Ok(TER::TecInternal);
            }
        }
        if let Some((id, sle)) = so.take() {
            if !nftoken_offer_delete(ctx.view, id, sle)?.is_tes_success() {
                return Ok(TER::TecInternal);
            }
        }

        if let (Some((_, buyer, _, mut amount)), Some((_, seller, nftoken_id, _))) =
            (bo_fields, so_fields)
        {
            if let Some(cut) = ctx.tx.get_amount(&sf::NFTOKEN_BROKER_FEE) {
                if !cut.is_zero() {
                    let r = Self::pay(ctx.view, &buyer, &acct, &cut)?;
                    if !r.is_tes_success() {
                        return Ok(r);
                    }
                    amount = amount.sub(&cut)?;
                }
            }

            let fee = nft_get_transfer_fee(&nftoken_id);
            if !amount.is_zero() && fee != 0 {
                let rate = u32::try_from(transfer_fee_as_rate(fee)).unwrap_or(u32::MAX);
                let cut = multiply_by_rate(&amount, rate)?;
                let issuer = nft_get_issuer(&nftoken_id);
                if seller != issuer && buyer != issuer {
                    let r = Self::pay(ctx.view, &buyer, &issuer, &cut)?;
                    if !r.is_tes_success() {
                        return Ok(r);
                    }
                    amount = amount.sub(&cut)?;
                }
            }

            if !amount.is_zero() && !amount.is_negative() {
                let r = Self::pay(ctx.view, &buyer, &seller, &amount)?;
                if !r.is_tes_success() {
                    return Ok(r);
                }
            }

            return Self::transfer_nftoken(ctx.view, &buyer, &seller, &nftoken_id);
        }

        if let Some((is_sell, owner, nftoken_id, amount)) = bo_fields.or(so_fields) {
            return Self::accept_offer_fields(ctx.view, &acct, is_sell, owner, nftoken_id, amount);
        }

        Ok(TER::TecInternal)
    }
}

// ============================================================================
// 6. NFTokenModify (61, featureDynamicNFT)
// ============================================================================

/// `NFTokenModify` (`ttNFTOKEN_MODIFY = 61`) transactor (`featureDynamicNFT`).
#[derive(Debug, Clone, Copy, Default)]
pub struct NFTokenModify;

impl Transactor for NFTokenModify {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::DYNAMIC_NFT) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.contains(&sf::OWNER)
            && ctx.tx.get_account(&sf::OWNER) == ctx.tx.get_account(&sf::ACCOUNT)
        {
            return TER::TemMalformed;
        }
        if let Some(uri) = ctx.tx.get_vl(&sf::URI) {
            if uri.is_empty() || uri.len() > K_MAX_TOKEN_URI_LENGTH {
                return TER::TemMalformed;
            }
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let owner = ctx.tx.get_account(&sf::OWNER).unwrap_or(account);
        let Some(nftoken_id) = ctx.tx.get_h256(&sf::NFTOKEN_ID) else {
            return TER::TemMalformed;
        };

        match find_token(ctx.view, &owner, &nftoken_id) {
            Ok(Some(_)) => {}
            Ok(None) => return TER::TecNoEntry,
            Err(_) => return TER::TefInternal,
        }

        if (nft_get_flags(&nftoken_id) & K_FLAG_MUTABLE) == 0 {
            return TER::TecNoPermission;
        }

        let issuer = nft_get_issuer(&nftoken_id);
        if issuer != account {
            match read_account(ctx.view, &issuer) {
                Ok(Some(sle)) => {
                    if sle.get_account(&sf::NFTOKEN_MINTER) != Some(account) {
                        return TER::TecNoPermission;
                    }
                }
                Ok(None) => return TER::TecInternal,
                Err(_) => return TER::TefInternal,
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let owner = ctx.tx.get_account(&sf::OWNER).unwrap_or(account);
        let nftoken_id = ctx
            .tx
            .get_h256(&sf::NFTOKEN_ID)
            .ok_or(TxEngineError::MissingField("NFTokenID"))?;
        let uri = ctx.tx.get_vl(&sf::URI);

        change_token_uri(ctx.view, &owner, &nftoken_id, uri)
    }
}
