//! XRPL `OwnerDir` and `BookDir` multi-page directory helpers and `adjust_owner_count`.
//!
//! Matches `rippled`'s `ApplyView.cpp:27-416`, `DirectoryHelpers.cpp:18-184`,
//! and `AccountRootHelpers.cpp:54-92`.

use xrpl_codec::{sf, Currency, Hash160, Hash192, Issue, LedgerEntryType, STObject};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::keylet::Keylet;
use crate::view::{ApplyView, ReadView};

/// Maximum entries per `DirectoryNode` page (`Protocol.h::kDirNodeMaxEntries = 32`).
pub const K_DIR_NODE_MAX_ENTRIES: usize = 32;

/// Legacy maximum pages per directory prior to `fixDirectoryLimit` (`262_144`).
pub const K_DIR_NODE_MAX_PAGES: u64 = 262_144;

const ROOT_PAGE: u64 = 0;

/// Inserts `key` into the multi-page directory rooted at `dir`, creating pages as needed.
///
/// - `preserve_order == true`: appends to the tail page (`dirAppend` for orderbook offers).
/// - `preserve_order == false`: inserts in sorted order on the tail page when
///   `SortedDirectories` is active (`dirInsert` for owner directories).
///
/// Returns `Ok(Some(page))` on success, or `Ok(None)` if the directory is full (`tecDIR_FULL`).
pub fn dir_add<F>(
    view: &mut dyn ApplyView,
    preserve_order: bool,
    dir: &Keylet,
    key: Hash256,
    describe: F,
) -> Result<Option<u64>, TxEngineError>
where
    F: FnOnce(&mut STObject) -> Result<(), TxEngineError>,
{
    let root_keylet = Keylet::page(dir.key, ROOT_PAGE);
    let Some(mut root) = view.peek(&root_keylet)? else {
        let mut root = STObject::new();
        root.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )?;
        root.set_u32(sf::FLAGS, 0)?;
        root.set_h256(sf::ROOT_INDEX, dir.key)?;
        root.set_vector256(sf::INDEXES, vec![key])?;
        describe(&mut root)?;
        view.insert(root_keylet.key, root)?;
        return Ok(Some(ROOT_PAGE));
    };

    let prev_page = root.get_u64(&sf::INDEX_PREVIOUS).unwrap_or(ROOT_PAGE);
    let node_keylet = Keylet::page(dir.key, prev_page);
    let mut node = if prev_page == ROOT_PAGE {
        root.clone()
    } else {
        view.peek(&node_keylet)?.ok_or_else(|| {
            TxEngineError::CorruptLedgerState(format!(
                "missing directory tail page {prev_page} for {}",
                dir.key
            ))
        })?
    };

    let mut indexes = node
        .get_vector256(&sf::INDEXES)
        .map(|s| s.to_vec())
        .unwrap_or_default();

    if indexes.len() < K_DIR_NODE_MAX_ENTRIES {
        if preserve_order || !view.rules().enabled(&feature_ids::SORTED_DIRECTORIES) {
            if indexes.contains(&key) {
                return Err(TxEngineError::DuplicateDirectoryEntry(key));
            }
            indexes.push(key);
        } else {
            indexes.sort();
            match indexes.binary_search(&key) {
                Ok(_) => return Err(TxEngineError::DuplicateDirectoryEntry(key)),
                Err(pos) => indexes.insert(pos, key),
            }
        }
        node.set_vector256(sf::INDEXES, indexes)?;
        view.update(node_keylet.key, node)?;
        return Ok(Some(prev_page));
    }

    // Tail page is full: allocate `prev_page + 1`.
    let Some(new_page) = prev_page.checked_add(1) else {
        return Ok(None);
    };
    if !view.rules().enabled(&feature_ids::FIX_DIRECTORY_LIMIT) && new_page >= K_DIR_NODE_MAX_PAGES
    {
        return Ok(None);
    }

    if prev_page == ROOT_PAGE {
        root.set_u64(sf::INDEX_NEXT, new_page)?;
        root.set_u64(sf::INDEX_PREVIOUS, new_page)?;
        view.update(root_keylet.key, root)?;
    } else {
        node.set_u64(sf::INDEX_NEXT, new_page)?;
        view.update(node_keylet.key, node)?;
        root.set_u64(sf::INDEX_PREVIOUS, new_page)?;
        view.update(root_keylet.key, root)?;
    }

    let new_keylet = Keylet::page(dir.key, new_page);
    let mut new_sle = STObject::new();
    new_sle.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        LedgerEntryType::DirectoryNode.as_u16(),
    )?;
    new_sle.set_u32(sf::FLAGS, 0)?;
    new_sle.set_h256(sf::ROOT_INDEX, dir.key)?;
    new_sle.set_vector256(sf::INDEXES, vec![key])?;
    if prev_page != ROOT_PAGE {
        new_sle.set_u64(sf::INDEX_PREVIOUS, prev_page)?;
    }
    describe(&mut new_sle)?;
    view.insert(new_keylet.key, new_sle)?;

    Ok(Some(new_page))
}

/// Inserts `key` into `owner`'s owner directory (`preserve_order = false`, sets `sfOwner`).
pub fn owner_dir_add(
    view: &mut dyn ApplyView,
    owner: &AccountId,
    key: Hash256,
) -> Result<Option<u64>, TxEngineError> {
    let dir = Keylet::owner_dir(owner);
    dir_add(view, false, &dir, key, |sle| {
        sle.set_account(sf::OWNER, *owner)?;
        Ok(())
    })
}

/// Appends an offer `key` into a book directory (`preserve_order = true`, sets book fields).
pub fn book_dir_add(
    view: &mut dyn ApplyView,
    book_dir: &Keylet,
    key: Hash256,
    taker_pays: &Issue,
    taker_gets: &Issue,
    exchange_rate: u64,
    domain: Option<Hash256>,
) -> Result<Option<u64>, TxEngineError> {
    dir_add(view, true, book_dir, key, |sle| {
        sle.set_u64(sf::EXCHANGE_RATE, exchange_rate)?;
        match taker_pays {
            Issue::Xrp => {
                sle.set_h160(sf::TAKER_PAYS_CURRENCY, Hash160(Currency::XRP.0))?;
                sle.set_h160(sf::TAKER_PAYS_ISSUER, Hash160(AccountId::ZERO.0))?;
            }
            Issue::Iou { currency, issuer } => {
                sle.set_h160(sf::TAKER_PAYS_CURRENCY, Hash160(currency.0))?;
                sle.set_h160(sf::TAKER_PAYS_ISSUER, Hash160(issuer.0))?;
            }
            Issue::Mpt { mpt_id } => {
                sle.set_h192(sf::TAKER_PAYS_MPT, Hash192(*mpt_id))?;
            }
        }
        match taker_gets {
            Issue::Xrp => {
                sle.set_h160(sf::TAKER_GETS_CURRENCY, Hash160(Currency::XRP.0))?;
                sle.set_h160(sf::TAKER_GETS_ISSUER, Hash160(AccountId::ZERO.0))?;
            }
            Issue::Iou { currency, issuer } => {
                sle.set_h160(sf::TAKER_GETS_CURRENCY, Hash160(currency.0))?;
                sle.set_h160(sf::TAKER_GETS_ISSUER, Hash160(issuer.0))?;
            }
            Issue::Mpt { mpt_id } => {
                sle.set_h192(sf::TAKER_GETS_MPT, Hash192(*mpt_id))?;
            }
        }
        if let Some(d) = domain {
            sle.set_h256(sf::DOMAIN_ID, d)?;
        }
        Ok(())
    })
}

/// Removes `key` from `page` of `dir`, unlinking empty pages and cleaning empty tail chains
/// matching `ApplyView::dirRemove` (`ApplyView.cpp:256-393`).
pub fn dir_remove(
    view: &mut dyn ApplyView,
    dir: &Keylet,
    page: u64,
    key: &Hash256,
    keep_root: bool,
) -> Result<bool, TxEngineError> {
    let node_keylet = Keylet::page(dir.key, page);
    let Some(mut node) = view.peek(&node_keylet)? else {
        return Ok(false);
    };

    let mut entries = node
        .get_vector256(&sf::INDEXES)
        .map(|s| s.to_vec())
        .unwrap_or_default();
    let Some(pos) = entries.iter().position(|k| k == key) else {
        return Ok(false);
    };

    entries.remove(pos);
    node.set_vector256(sf::INDEXES, entries.clone())?;
    view.update(node_keylet.key, node.clone())?;

    if !entries.is_empty() {
        return Ok(true);
    }

    let mut prev_page = node.get_u64(&sf::INDEX_PREVIOUS).unwrap_or(ROOT_PAGE);
    let mut next_page = node.get_u64(&sf::INDEX_NEXT).unwrap_or(ROOT_PAGE);

    if page == ROOT_PAGE {
        if next_page == page && prev_page != page {
            return Err(TxEngineError::CorruptLedgerState(
                "Directory chain: fwd link broken".to_string(),
            ));
        }
        if prev_page == page && next_page != page {
            return Err(TxEngineError::CorruptLedgerState(
                "Directory chain: rev link broken".to_string(),
            ));
        }

        // Clean legacy empty last page if encountered.
        if next_page == prev_page && next_page != page {
            let last_keylet = Keylet::page(dir.key, next_page);
            let last = view.peek(&last_keylet)?.ok_or_else(|| {
                TxEngineError::CorruptLedgerState("Directory chain: fwd link broken.".to_string())
            })?;
            let last_empty = last
                .get_vector256(&sf::INDEXES)
                .map(|s| s.is_empty())
                .unwrap_or(true);
            if last_empty {
                node.set_u64(sf::INDEX_NEXT, page)?;
                node.set_u64(sf::INDEX_PREVIOUS, page)?;
                view.update(node_keylet.key, node.clone())?;
                view.erase(last_keylet.key, last)?;
                next_page = page;
                prev_page = page;
            }
        }

        if keep_root {
            return Ok(true);
        }

        if next_page == page && prev_page == page {
            view.erase(node_keylet.key, node)?;
        }
        return Ok(true);
    }

    if next_page == page {
        return Err(TxEngineError::CorruptLedgerState(
            "Directory chain: fwd link broken".to_string(),
        ));
    }
    if prev_page == page {
        return Err(TxEngineError::CorruptLedgerState(
            "Directory chain: rev link broken".to_string(),
        ));
    }

    let prev_keylet = Keylet::page(dir.key, prev_page);
    let next_keylet = Keylet::page(dir.key, next_page);

    if prev_page == next_page {
        let mut anchor = view.peek(&prev_keylet)?.ok_or_else(|| {
            TxEngineError::CorruptLedgerState("Directory chain: fwd/rev link broken.".to_string())
        })?;
        anchor.set_u64(sf::INDEX_NEXT, next_page)?;
        anchor.set_u64(sf::INDEX_PREVIOUS, prev_page)?;
        view.update(prev_keylet.key, anchor.clone())?;
        view.erase(node_keylet.key, node)?;

        if !keep_root && next_page == ROOT_PAGE && prev_page == ROOT_PAGE {
            let anchor_empty = anchor
                .get_vector256(&sf::INDEXES)
                .map(|s| s.is_empty())
                .unwrap_or(true);
            if anchor_empty {
                view.erase(prev_keylet.key, anchor)?;
            }
        }
        return Ok(true);
    }

    let mut prev = view.peek(&prev_keylet)?.ok_or_else(|| {
        TxEngineError::CorruptLedgerState("Directory chain: fwd link broken.".to_string())
    })?;
    prev.set_u64(sf::INDEX_NEXT, next_page)?;
    view.update(prev_keylet.key, prev.clone())?;

    let mut next = view.peek(&next_keylet)?.ok_or_else(|| {
        TxEngineError::CorruptLedgerState("Directory chain: rev link broken.".to_string())
    })?;
    next.set_u64(sf::INDEX_PREVIOUS, prev_page)?;
    view.update(next_keylet.key, next.clone())?;

    view.erase(node_keylet.key, node)?;

    let next_is_last = next.get_u64(&sf::INDEX_NEXT).unwrap_or(ROOT_PAGE) == ROOT_PAGE;
    let next_is_empty = next
        .get_vector256(&sf::INDEXES)
        .map(|s| s.is_empty())
        .unwrap_or(true);

    if next_page != ROOT_PAGE && next_is_last && next_is_empty {
        view.erase(next_keylet.key, next)?;

        prev.set_u64(sf::INDEX_NEXT, ROOT_PAGE)?;
        view.update(prev_keylet.key, prev.clone())?;

        if prev_page == ROOT_PAGE {
            prev.set_u64(sf::INDEX_PREVIOUS, ROOT_PAGE)?;
            view.update(prev_keylet.key, prev.clone())?;
        } else {
            let root_keylet = Keylet::page(dir.key, ROOT_PAGE);
            let mut root = view.peek(&root_keylet)?.ok_or_else(|| {
                TxEngineError::CorruptLedgerState("Directory chain: root link broken.".to_string())
            })?;
            root.set_u64(sf::INDEX_PREVIOUS, prev_page)?;
            view.update(root_keylet.key, root)?;
        }

        next_page = ROOT_PAGE;
    }

    if !keep_root && next_page == ROOT_PAGE && prev_page == ROOT_PAGE {
        let prev_empty = prev
            .get_vector256(&sf::INDEXES)
            .map(|s| s.is_empty())
            .unwrap_or(true);
        if prev_empty {
            view.erase(prev_keylet.key, prev)?;
        }
    }

    Ok(true)
}

/// Removes `key` from `owner`'s owner directory.
pub fn owner_dir_remove(
    view: &mut dyn ApplyView,
    owner: &AccountId,
    page: u64,
    key: &Hash256,
    keep_root: bool,
) -> Result<bool, TxEngineError> {
    dir_remove(view, &Keylet::owner_dir(owner), page, key, keep_root)
}

/// Returns `true` if the directory at `dir` is absent or empty (`dirIsEmpty`).
pub fn dir_is_empty(view: &dyn ReadView, dir: &Keylet) -> Result<bool, TxEngineError> {
    let root_keylet = Keylet::page(dir.key, ROOT_PAGE);
    let Some(root) = view.read(&root_keylet)? else {
        return Ok(true);
    };
    let empty_indexes = root
        .get_vector256(&sf::INDEXES)
        .map(|s| s.is_empty())
        .unwrap_or(true);
    let next_zero = root.get_u64(&sf::INDEX_NEXT).unwrap_or(0) == 0;
    Ok(empty_indexes && next_zero)
}

/// Iterates over every item key and resolved SLE across all pages of `root`, stopping if `f`
/// returns `Ok(false)`.
pub fn dir_for_each<F>(view: &dyn ReadView, root: &Keylet, mut f: F) -> Result<(), TxEngineError>
where
    F: FnMut(&Hash256, &STObject) -> Result<bool, TxEngineError>,
{
    let mut visited = std::collections::HashSet::new();
    let mut page = ROOT_PAGE;
    while visited.insert(page) {
        let page_keylet = Keylet::page(root.key, page);
        let Some(node) = view.read(&page_keylet)? else {
            break;
        };
        if let Some(indexes) = node.get_vector256(&sf::INDEXES) {
            for item_key in indexes {
                if let Some(sle) = view.read(&Keylet::child(*item_key))? {
                    if !f(item_key, &sle)? {
                        return Ok(());
                    }
                }
            }
        }
        let next_page = node.get_u64(&sf::INDEX_NEXT).unwrap_or(ROOT_PAGE);
        if next_page == ROOT_PAGE {
            break;
        }
        page = next_page;
    }
    Ok(())
}

/// Iterates over all entry keys (without fetching each child SLE) across all pages of `root`.
pub fn dir_for_each_key<F>(
    view: &dyn ReadView,
    root: &Keylet,
    mut f: F,
) -> Result<(), TxEngineError>
where
    F: FnMut(&Hash256) -> Result<bool, TxEngineError>,
{
    let mut visited = std::collections::HashSet::new();
    let mut page = ROOT_PAGE;
    while visited.insert(page) {
        let page_keylet = Keylet::page(root.key, page);
        let Some(node) = view.read(&page_keylet)? else {
            break;
        };
        if let Some(indexes) = node.get_vector256(&sf::INDEXES) {
            for item_key in indexes {
                if !f(item_key)? {
                    return Ok(());
                }
            }
        }
        let next_page = node.get_u64(&sf::INDEX_NEXT).unwrap_or(ROOT_PAGE);
        if next_page == ROOT_PAGE {
            break;
        }
        page = next_page;
    }
    Ok(())
}

/// Adjusts `account`'s `sfOwnerCount` by `delta` (`confineOwnerCount`), clamping at `0`
/// on underflow and `u32::MAX` on overflow, and notifies `adjust_owner_count_hook`.
pub fn adjust_owner_count(
    view: &mut dyn ApplyView,
    account: &AccountId,
    delta: i32,
) -> Result<u32, TxEngineError> {
    let keylet = Keylet::account(account);
    let mut sle = view
        .peek(&keylet)?
        .ok_or(TxEngineError::MissingField("AccountRoot"))?;
    let cur = sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
    let next = if delta >= 0 {
        cur.saturating_add(delta as u32)
    } else {
        cur.saturating_sub(delta.unsigned_abs())
    };
    let effective_count = |sle: &STObject| {
        if view.rules().enabled(&feature_ids::SPONSOR) {
            crate::tx::sponsor::effective_owner_count(sle)
        } else {
            sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0)
        }
    };
    let before = effective_count(&sle);
    sle.set_u32(sf::OWNER_COUNT, next)?;
    let after = effective_count(&sle);
    view.update(keylet.key, sle)?;
    view.adjust_owner_count_hook(account, before, after);
    Ok(next)
}
