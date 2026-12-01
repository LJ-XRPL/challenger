//! PriceOracle transactors (`OracleSet` = 51, `OracleDelete` = 52), matching
//! `rippled`'s `OracleSet.cpp`, `OracleDelete.cpp`, and `OracleHelpers.h`.

use std::collections::{BTreeMap, BTreeSet};

use xrpl_codec::{sf, Currency, LedgerEntryType, STAmount, STArray, STObject};

use crate::amendments::feature_ids;
use crate::directory::{adjust_owner_count, owner_dir_add};
use crate::error::TxEngineError;
use crate::flags::TF_UNIVERSAL_MASK;
use crate::helpers::{
    account_reserve_read, calculate_oracle_reserve, oracle_delete_sle, read_account,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::view::{ApplyView, ReadView};

/// Maximum price pairs per oracle (`Protocol.h::kMaxOracleDataSeries`).
pub const K_MAX_ORACLE_DATA_SERIES: usize = 10;
/// Maximum byte length of `sfProvider` (`Protocol.h::kMaxOracleProvider`).
pub const K_MAX_ORACLE_PROVIDER: usize = 256;
/// Maximum byte length of `sfURI` (`Protocol.h::kMaxOracleUri`).
pub const K_MAX_ORACLE_URI: usize = 256;
/// Maximum byte length of `sfAssetClass` (`Protocol.h::kMaxOracleSymbolClass`).
pub const K_MAX_ORACLE_SYMBOL_CLASS: usize = 16;
/// Maximum allowed delta between `LastUpdateTime` and `parentCloseTime` in seconds (`Protocol.h::kMaxLastUpdateTimeDelta`).
pub const K_MAX_LAST_UPDATE_TIME_DELTA: u64 = 300;
/// Maximum `sfScale` value (`Protocol.h::kMaxPriceScale`).
pub const K_MAX_PRICE_SCALE: u8 = 20;
/// Offset in seconds between Unix epoch and Ripple epoch (2000-01-01T00:00:00Z).
pub const K_EPOCH_OFFSET_SECS: u64 = 946_684_800;

#[inline]
fn token_pair_key(entry: &STObject) -> Option<(Currency, Currency)> {
    Some((
        entry.get_currency(&sf::BASE_ASSET)?,
        entry.get_currency(&sf::QUOTE_ASSET)?,
    ))
}

#[inline]
fn reserve_count_for_len(len: usize) -> i32 {
    if len > 5 {
        2
    } else {
        1
    }
}

fn populate_price_data(entry: &STObject) -> Result<STObject, TxEngineError> {
    let base = entry
        .get_currency(&sf::BASE_ASSET)
        .ok_or(TxEngineError::MissingField("BaseAsset"))?;
    let quote = entry
        .get_currency(&sf::QUOTE_ASSET)
        .ok_or(TxEngineError::MissingField("QuoteAsset"))?;
    let price = entry
        .get_u64(&sf::ASSET_PRICE)
        .ok_or(TxEngineError::MissingField("AssetPrice"))?;
    let mut price_data = STObject::new();
    price_data.set_currency(sf::BASE_ASSET, base)?;
    price_data.set_currency(sf::QUOTE_ASSET, quote)?;
    price_data.set_u64(sf::ASSET_PRICE, price)?;
    if let Some(scale) = entry.get_u8(&sf::SCALE) {
        price_data.set_u8(sf::SCALE, scale)?;
    }
    Ok(price_data)
}

/// `OracleSet` (`ttORACLE_SET = 51`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct OracleSet;

impl Transactor for OracleSet {
    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::FIX_INVALID_TX_FLAGS) {
            TF_UNIVERSAL_MASK
        } else {
            0
        }
    }

    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::PRICE_ORACLE) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_u32(&sf::ORACLE_DOCUMENT_ID).is_none()
            || ctx.tx.get_u32(&sf::LAST_UPDATE_TIME).is_none()
        {
            return TER::TemMalformed;
        }

        let Some(data_series) = ctx.tx.get_array(&sf::PRICE_DATA_SERIES) else {
            return TER::TemMalformed;
        };
        if data_series.is_empty() {
            return TER::TemArrayEmpty;
        }
        if data_series.len() > K_MAX_ORACLE_DATA_SERIES {
            return TER::TemArrayTooLarge;
        }

        for (wrapper, entry) in data_series.iter() {
            if *wrapper != sf::PRICE_DATA || token_pair_key(entry).is_none() {
                return TER::TemMalformed;
            }
        }

        let invalid_vl = |field, max_len| {
            ctx.tx.contains(field)
                && ctx
                    .tx
                    .get_vl(field)
                    .is_none_or(|v| v.is_empty() || v.len() > max_len)
        };

        if invalid_vl(&sf::PROVIDER, K_MAX_ORACLE_PROVIDER)
            || invalid_vl(&sf::URI, K_MAX_ORACLE_URI)
            || invalid_vl(&sf::ASSET_CLASS, K_MAX_ORACLE_SYMBOL_CLASS)
        {
            return TER::TemMalformed;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Ok(Some(sle_setter)) = read_account(ctx.view, &acct) else {
            return TER::TerNoAccount;
        };

        let raw_close = ctx.view.close_time();
        let close_time = u64::from(if raw_close != 0 {
            raw_close
        } else {
            ctx.view.parent_close_time()
        });
        let Some(last_update_raw) = ctx.tx.get_u32(&sf::LAST_UPDATE_TIME) else {
            return TER::TemMalformed;
        };
        let last_update_time = u64::from(last_update_raw);
        if last_update_time < K_EPOCH_OFFSET_SECS {
            return TER::TecInvalidUpdateTime;
        }
        let last_update_epoch = last_update_time - K_EPOCH_OFFSET_SECS;
        if close_time < K_MAX_LAST_UPDATE_TIME_DELTA {
            return TER::TecInternal;
        }
        if last_update_epoch < (close_time - K_MAX_LAST_UPDATE_TIME_DELTA)
            || last_update_epoch > (close_time + K_MAX_LAST_UPDATE_TIME_DELTA)
        {
            return TER::TecInvalidUpdateTime;
        }

        let Some(doc_id) = ctx.tx.get_u32(&sf::ORACLE_DOCUMENT_ID) else {
            return TER::TemMalformed;
        };
        let Ok(sle) = ctx.view.read(&Keylet::oracle(&acct, doc_id)) else {
            return TER::TefInternal;
        };

        let Some(data_series) = ctx.tx.get_array(&sf::PRICE_DATA_SERIES) else {
            return TER::TemMalformed;
        };

        let mut pairs: BTreeSet<(Currency, Currency)> = BTreeSet::new();
        let mut pairs_del: BTreeSet<(Currency, Currency)> = BTreeSet::new();

        for (_wrapper, entry) in data_series.iter() {
            let Some((base, quote)) = token_pair_key(entry) else {
                return TER::TemMalformed;
            };
            if base == quote {
                return TER::TemMalformed;
            }
            let key = (base, quote);
            if pairs.contains(&key) || pairs_del.contains(&key) {
                return TER::TemMalformed;
            }
            if entry
                .get_u8(&sf::SCALE)
                .is_some_and(|s| s > K_MAX_PRICE_SCALE)
            {
                return TER::TemMalformed;
            }
            if entry.contains(&sf::ASSET_PRICE) {
                pairs.insert(key);
            } else if sle.is_some() {
                pairs_del.insert(key);
            } else {
                return TER::TemMalformed;
            }
        }

        let adjust_reserve: i32 = if let Some(ref existing) = sle {
            let prev_update = existing.get_u32(&sf::LAST_UPDATE_TIME).unwrap_or(0);
            if last_update_raw <= prev_update {
                return TER::TecInvalidUpdateTime;
            }

            if let Some(prov) = ctx.tx.get_vl(&sf::PROVIDER) {
                if existing.get_vl(&sf::PROVIDER) != Some(prov) {
                    return TER::TemMalformed;
                }
            }
            if let Some(ac) = ctx.tx.get_vl(&sf::ASSET_CLASS) {
                if existing.get_vl(&sf::ASSET_CLASS) != Some(ac) {
                    return TER::TemMalformed;
                }
            }

            if let Some(existing_series) = existing.get_array(&sf::PRICE_DATA_SERIES) {
                for (_w, entry) in existing_series.iter() {
                    let Some(key) = token_pair_key(entry) else {
                        return TER::TefBadLedger;
                    };
                    if !pairs.contains(&key) && !pairs_del.remove(&key) {
                        pairs.insert(key);
                    }
                }
            }

            if !pairs_del.is_empty() {
                return TER::TecTokenPairNotFound;
            }

            let old_count = calculate_oracle_reserve(existing) as i32;
            let new_count = reserve_count_for_len(pairs.len());
            new_count - old_count
        } else {
            if !ctx.tx.contains(&sf::PROVIDER) || !ctx.tx.contains(&sf::ASSET_CLASS) {
                return TER::TemMalformed;
            }
            reserve_count_for_len(pairs.len())
        };

        if pairs.is_empty() {
            return TER::TecArrayEmpty;
        }
        if pairs.len() > K_MAX_ORACLE_DATA_SERIES {
            return TER::TecArrayTooLarge;
        }

        let balance = match sle_setter.get_amount(&sf::BALANCE) {
            Some(STAmount::Xrp {
                drops,
                negative: false,
            }) => drops,
            _ => 0,
        };
        let reserve = account_reserve_read(ctx.view, &sle_setter, adjust_reserve);
        if balance < reserve {
            return TER::TecInsufficientReserve;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let doc_id = ctx
            .tx
            .get_u32(&sf::ORACLE_DOCUMENT_ID)
            .ok_or(TxEngineError::MissingField("OracleDocumentID"))?;
        let last_update_time = ctx
            .tx
            .get_u32(&sf::LAST_UPDATE_TIME)
            .ok_or(TxEngineError::MissingField("LastUpdateTime"))?;
        let tx_series = ctx
            .tx
            .get_array(&sf::PRICE_DATA_SERIES)
            .ok_or(TxEngineError::MissingField("PriceDataSeries"))?;

        let oracle_k = Keylet::oracle(&acct, doc_id);

        if let Some(mut sle) = ctx.view.peek(&oracle_k)? {
            // Update existing oracle: omitted pairs keep only (BaseAsset, QuoteAsset);
            // AssetPrice and Scale are cleared unless updated in this transaction.
            let mut pairs: BTreeMap<(Currency, Currency), STObject> = BTreeMap::new();
            if let Some(existing_series) = sle.get_array(&sf::PRICE_DATA_SERIES) {
                for (_w, entry) in existing_series.iter() {
                    let base = entry
                        .get_currency(&sf::BASE_ASSET)
                        .ok_or(TxEngineError::MissingField("BaseAsset"))?;
                    let quote = entry
                        .get_currency(&sf::QUOTE_ASSET)
                        .ok_or(TxEngineError::MissingField("QuoteAsset"))?;
                    let mut stripped = STObject::new();
                    stripped.set_currency(sf::BASE_ASSET, base)?;
                    stripped.set_currency(sf::QUOTE_ASSET, quote)?;
                    pairs.insert((base, quote), stripped);
                }
            }
            let old_count = reserve_count_for_len(pairs.len());

            for (_w, entry) in tx_series.iter() {
                let key = token_pair_key(entry).ok_or(TxEngineError::MissingField("BaseAsset"))?;
                if !entry.contains(&sf::ASSET_PRICE) {
                    pairs.remove(&key);
                } else {
                    pairs.insert(key, populate_price_data(entry)?);
                }
            }

            let mut updated_series = STArray::new();
            for obj in pairs.values() {
                updated_series.push(sf::PRICE_DATA, obj.clone())?;
            }
            sle.set_array(sf::PRICE_DATA_SERIES, updated_series)?;
            if let Some(uri) = ctx.tx.get_vl(&sf::URI) {
                sle.set_vl(sf::URI, uri.to_vec())?;
            }
            sle.set_u32(sf::LAST_UPDATE_TIME, last_update_time)?;
            if !sle.contains(&sf::ORACLE_DOCUMENT_ID)
                && ctx
                    .view
                    .rules()
                    .enabled(&feature_ids::FIX_INCLUDE_KEYLET_FIELDS)
            {
                sle.set_u32(sf::ORACLE_DOCUMENT_ID, doc_id)?;
            }

            let new_count = reserve_count_for_len(pairs.len());
            let adjust = new_count - old_count;
            if adjust != 0 {
                let _ = adjust_owner_count(ctx.view, &acct, adjust)?;
            }

            ctx.view.update(oracle_k.key, sle)?;
            return Ok(TER::TesSuccess);
        }

        // Create new oracle SLE.
        let provider = ctx
            .tx
            .get_vl(&sf::PROVIDER)
            .ok_or(TxEngineError::MissingField("Provider"))?;
        let asset_class = ctx
            .tx
            .get_vl(&sf::ASSET_CLASS)
            .ok_or(TxEngineError::MissingField("AssetClass"))?;

        let mut sle = STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Oracle.as_u16())?;
        sle.set_u32(sf::FLAGS, 0)?;
        sle.set_account(sf::OWNER, acct)?;
        if ctx
            .view
            .rules()
            .enabled(&feature_ids::FIX_INCLUDE_KEYLET_FIELDS)
        {
            sle.set_u32(sf::ORACLE_DOCUMENT_ID, doc_id)?;
        }
        sle.set_vl(sf::PROVIDER, provider.to_vec())?;
        if let Some(uri) = ctx.tx.get_vl(&sf::URI) {
            sle.set_vl(sf::URI, uri.to_vec())?;
        }

        let mut series = STArray::new();
        if !ctx
            .view
            .rules()
            .enabled(&feature_ids::FIX_PRICE_ORACLE_ORDER)
        {
            for (_w, entry) in tx_series.iter() {
                series.push(sf::PRICE_DATA, populate_price_data(entry)?)?;
            }
        } else {
            let mut sorted: BTreeMap<(Currency, Currency), STObject> = BTreeMap::new();
            for (_w, entry) in tx_series.iter() {
                let key = token_pair_key(entry).ok_or(TxEngineError::MissingField("BaseAsset"))?;
                sorted.insert(key, populate_price_data(entry)?);
            }
            for obj in sorted.into_values() {
                series.push(sf::PRICE_DATA, obj)?;
            }
        }

        sle.set_array(sf::PRICE_DATA_SERIES, series)?;
        sle.set_vl(sf::ASSET_CLASS, asset_class.to_vec())?;
        sle.set_u32(sf::LAST_UPDATE_TIME, last_update_time)?;

        let Some(page) = owner_dir_add(ctx.view, &acct, oracle_k.key)? else {
            return Ok(TER::TecDirFull);
        };
        sle.set_u64(sf::OWNER_NODE, page)?;

        let count = calculate_oracle_reserve(&sle) as i32;
        let _ = adjust_owner_count(ctx.view, &acct, count)?;
        ctx.view.insert(oracle_k.key, sle)?;

        Ok(TER::TesSuccess)
    }
}

/// `OracleDelete` (`ttORACLE_DELETE = 52`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct OracleDelete;

impl Transactor for OracleDelete {
    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::FIX_INVALID_TX_FLAGS) {
            TF_UNIVERSAL_MASK
        } else {
            0
        }
    }

    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::PRICE_ORACLE) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_u32(&sf::ORACLE_DOCUMENT_ID).is_none() {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Ok(true) = ctx.view.exists(&Keylet::account(&acct)) else {
            return TER::TerNoAccount;
        };
        let Some(doc_id) = ctx.tx.get_u32(&sf::ORACLE_DOCUMENT_ID) else {
            return TER::TemMalformed;
        };
        let Ok(Some(sle)) = ctx.view.read(&Keylet::oracle(&acct, doc_id)) else {
            return TER::TecNoEntry;
        };
        if sle.get_account(&sf::OWNER) != Some(acct) {
            return TER::TecInternal;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let doc_id = ctx
            .tx
            .get_u32(&sf::ORACLE_DOCUMENT_ID)
            .ok_or(TxEngineError::MissingField("OracleDocumentID"))?;
        let oracle_k = Keylet::oracle(&acct, doc_id);
        let Some(sle) = ctx.view.peek(&oracle_k)? else {
            return Ok(TER::TecInternal);
        };
        oracle_delete_sle(ctx.view, oracle_k.key, sle, &acct)
    }
}
