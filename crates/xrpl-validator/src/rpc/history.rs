//! Bounded history RPCs over complete local snapshots and lock-free read views.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Deref;
use std::sync::{Arc, RwLock};

use rayon::prelude::*;
use serde_json::{json, Value};
use xrpl_bonneville::StateSnapshot;
use xrpl_codec::{
    decode_header, decode_vl_len, deserialize, read_vl, sf, stobject_to_json, Currency, Issue,
    LedgerEntryType, STAmount, STObject, STValue,
};
use xrpl_crypto::{AccountId, Hash256};
use xrpl_nodestore::{load_ledger_header_and_tx_map, LedgerSnapshot, NodeStore};
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};
use xrpl_tx_engine::flags::{
    LSF_ALLOW_TRUST_LINE_CLAWBACK, LSF_ALLOW_TRUST_LINE_LOCKING, LSF_DEFAULT_RIPPLE,
    LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_DISALLOW_INCOMING_CHECK,
    LSF_DISALLOW_INCOMING_NFTOKEN_OFFER, LSF_DISALLOW_INCOMING_PAY_CHAN,
    LSF_DISALLOW_INCOMING_TRUSTLINE, LSF_DISALLOW_XRP, LSF_GLOBAL_FREEZE, LSF_NO_FREEZE,
    LSF_PASSWORD_SPENT, LSF_REQUIRE_AUTH, LSF_REQUIRE_DEST_TAG,
};
use xrpl_tx_engine::Keylet;

use crate::{LedgerManager, RpcError};

const MAX_BOOK_DIRS: usize = 256;

fn syntax(e: impl std::fmt::Display) -> RpcError {
    RpcError::bad_syntax(e.to_string())
}

/// Loads `(header, tx_map)` from `store`, treating missing `tx_map` nodes (e.g., on a
/// state-only `CHSNAP01` snapshot ledger with non-zero `tx_hash`) as unavailable (`Ok(None)`).
pub(crate) fn load_tx_map_if_available(
    store: &dyn NodeStore,
    ledger_hash: &[u8; 32],
) -> Result<Option<(LedgerHeader, SHAMap)>, RpcError> {
    match load_ledger_header_and_tx_map(store, ledger_hash) {
        Ok(v) => Ok(v),
        Err(xrpl_nodestore::NodeStoreError::MissingNode { .. }) => Ok(None),
        Err(e) => Err(syntax(e)),
    }
}

// ---------------------------------------------------------------------------
// Unified state read abstraction across LedgerSnapshot & Bonneville snapshots
// ---------------------------------------------------------------------------

enum ReadErr {
    CacheMiss,
    Rpc(RpcError),
}

impl From<RpcError> for ReadErr {
    fn from(e: RpcError) -> Self {
        Self::Rpc(e)
    }
}

fn unwrap_no_miss<T>(res: Result<T, ReadErr>) -> Result<T, RpcError> {
    match res {
        Ok(v) => Ok(v),
        Err(ReadErr::Rpc(e)) => Err(e),
        Err(ReadErr::CacheMiss) => Err(RpcError::bad_syntax("unexpected state cache miss")),
    }
}

fn into_cached<T>(res: Result<T, ReadErr>) -> Option<Result<T, RpcError>> {
    match res {
        Ok(v) => Some(Ok(v)),
        Err(ReadErr::Rpc(e)) => Some(Err(e)),
        Err(ReadErr::CacheMiss) => None,
    }
}

enum RawBytes<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
    Shared(Arc<[u8]>),
}

impl Deref for RawBytes<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Borrowed(b) => b,
            Self::Owned(v) => v,
            Self::Shared(a) => a,
        }
    }
}

impl AsRef<[u8]> for RawBytes<'_> {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

type LeafPage<'a> = (Vec<([u8; 32], RawBytes<'a>)>, bool);

trait StateRead {
    fn header(&self) -> &LedgerHeader;
    fn validated(&self) -> bool;
    fn is_open(&self) -> bool {
        false
    }
    fn get_raw(&self, key: &[u8; 32]) -> Result<Option<RawBytes<'_>>, ReadErr>;
    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Result<Option<[u8; 32]>, ReadErr>;
    fn iter_leaves_after(
        &self,
        after: Option<&[u8; 32]>,
        limit: usize,
    ) -> Result<LeafPage<'_>, ReadErr>;

    fn get_sle(&self, key: &[u8; 32]) -> Result<Option<STObject>, ReadErr> {
        self.get_raw(key)?
            .map(|raw| deserialize(&raw).map_err(|e| ReadErr::Rpc(syntax(e))))
            .transpose()
    }
}

impl StateRead for LedgerSnapshot {
    fn header(&self) -> &LedgerHeader {
        &self.header
    }

    fn validated(&self) -> bool {
        self.header.validated
    }

    fn get_raw(&self, key: &[u8; 32]) -> Result<Option<RawBytes<'_>>, ReadErr> {
        Ok(self.state_map.get(key).map(RawBytes::Borrowed))
    }

    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Result<Option<[u8; 32]>, ReadErr> {
        Ok(self.state_map.succ(key, limit))
    }

    fn iter_leaves_after(
        &self,
        after: Option<&[u8; 32]>,
        limit: usize,
    ) -> Result<(Vec<([u8; 32], RawBytes<'_>)>, bool), ReadErr> {
        let mut iter = self
            .state_map
            .iter()
            .skip_while(|(k, _)| after.is_some_and(|m| *k <= m));
        let items: Vec<([u8; 32], RawBytes<'_>)> = iter
            .by_ref()
            .take(limit)
            .map(|(k, v)| (*k, RawBytes::Borrowed(v)))
            .collect();
        let has_more = iter.next().is_some();
        Ok((items, has_more))
    }
}

struct OpenViewStateRead<'a>(&'a xrpl_tx_engine::OpenView);

impl StateRead for OpenViewStateRead<'_> {
    fn header(&self) -> &LedgerHeader {
        self.0.header()
    }

    fn validated(&self) -> bool {
        false
    }

    fn is_open(&self) -> bool {
        true
    }

    fn get_raw(&self, key: &[u8; 32]) -> Result<Option<RawBytes<'_>>, ReadErr> {
        use xrpl_tx_engine::ReadView;
        match self.0.read(&Keylet::unchecked(Hash256(*key))) {
            Ok(Some(sle)) => {
                let bytes = xrpl_codec::serialize(&sle).map_err(|e| ReadErr::Rpc(syntax(e)))?;
                Ok(Some(RawBytes::Owned(bytes)))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(ReadErr::Rpc(syntax(e))),
        }
    }

    fn get_sle(&self, key: &[u8; 32]) -> Result<Option<STObject>, ReadErr> {
        use xrpl_tx_engine::ReadView;
        self.0
            .read(&Keylet::unchecked(Hash256(*key)))
            .map_err(|e| ReadErr::Rpc(syntax(e)))
    }

    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Result<Option<[u8; 32]>, ReadErr> {
        use xrpl_tx_engine::ReadView;
        let last = limit.copied().map(Hash256);
        Ok(self.0.succ(&Hash256(*key), last.as_ref()).map(|h| h.0))
    }

    fn iter_leaves_after(
        &self,
        after: Option<&[u8; 32]>,
        limit: usize,
    ) -> Result<(Vec<([u8; 32], RawBytes<'_>)>, bool), ReadErr> {
        use xrpl_tx_engine::ReadView;
        let mut items = Vec::with_capacity(limit.min(2048));
        let mut cursor = after.copied();
        loop {
            let next_key = match cursor {
                None => {
                    if let Some(sle) = self
                        .0
                        .read(&Keylet::unchecked(Hash256::ZERO))
                        .map_err(|e| ReadErr::Rpc(syntax(e)))?
                    {
                        let bytes =
                            xrpl_codec::serialize(&sle).map_err(|e| ReadErr::Rpc(syntax(e)))?;
                        if items.len() == limit {
                            return Ok((items, true));
                        }
                        items.push(([0u8; 32], RawBytes::Owned(bytes)));
                    }
                    self.0.succ(&Hash256::ZERO, None).map(|h| h.0)
                }
                Some(k) => self.0.succ(&Hash256(k), None).map(|h| h.0),
            };
            let Some(k) = next_key else {
                return Ok((items, false));
            };
            if items.len() == limit {
                return Ok((items, true));
            }
            if let Some(sle) = self
                .0
                .read(&Keylet::unchecked(Hash256(k)))
                .map_err(|e| ReadErr::Rpc(syntax(e)))?
            {
                let bytes = xrpl_codec::serialize(&sle).map_err(|e| ReadErr::Rpc(syntax(e)))?;
                items.push((k, RawBytes::Owned(bytes)));
            }
            cursor = Some(k);
        }
    }
}

struct SnapshotView<'a>(&'a LedgerHeader, &'a StateSnapshot, bool);

impl StateRead for SnapshotView<'_> {
    fn header(&self) -> &LedgerHeader {
        self.0
    }

    fn validated(&self) -> bool {
        self.2
    }

    fn get_raw(&self, key: &[u8; 32]) -> Result<Option<RawBytes<'_>>, ReadErr> {
        self.1
            .get(key)
            .map(|o| o.map(RawBytes::Owned))
            .map_err(|e| ReadErr::Rpc(syntax(e)))
    }

    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Result<Option<[u8; 32]>, ReadErr> {
        self.1.succ(key, limit).map_err(|e| ReadErr::Rpc(syntax(e)))
    }

    fn iter_leaves_after(
        &self,
        after: Option<&[u8; 32]>,
        limit: usize,
    ) -> Result<(Vec<([u8; 32], RawBytes<'_>)>, bool), ReadErr> {
        let (items, has_more) = self
            .1
            .iter_leaves_after(after, limit)
            .map_err(|e| ReadErr::Rpc(syntax(e)))?;
        Ok((
            items
                .into_iter()
                .map(|(k, v)| (k, RawBytes::Owned(v)))
                .collect(),
            has_more,
        ))
    }
}

struct CachedSnapshotView<'a>(&'a LedgerHeader, &'a StateSnapshot, bool);

impl StateRead for CachedSnapshotView<'_> {
    fn header(&self) -> &LedgerHeader {
        self.0
    }

    fn validated(&self) -> bool {
        self.2
    }

    fn get_raw(&self, key: &[u8; 32]) -> Result<Option<RawBytes<'_>>, ReadErr> {
        match self.1.get_cached(key) {
            None => Err(ReadErr::CacheMiss),
            Some(Ok(opt)) => Ok(opt.map(RawBytes::Shared)),
            Some(Err(e)) => Err(ReadErr::Rpc(syntax(e))),
        }
    }

    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Result<Option<[u8; 32]>, ReadErr> {
        match self.1.succ_cached(key, limit) {
            None => Err(ReadErr::CacheMiss),
            Some(Ok(k)) => Ok(k),
            Some(Err(e)) => Err(ReadErr::Rpc(syntax(e))),
        }
    }

    fn iter_leaves_after(
        &self,
        after: Option<&[u8; 32]>,
        limit: usize,
    ) -> Result<(Vec<([u8; 32], RawBytes<'_>)>, bool), ReadErr> {
        match self.1.iter_leaves_after_cached(after, limit) {
            None => Err(ReadErr::CacheMiss),
            Some(Ok((items, has_more))) => Ok((
                items
                    .into_iter()
                    .map(|(k, v)| (k, RawBytes::Shared(v)))
                    .collect(),
                has_more,
            )),
            Some(Err(e)) => Err(ReadErr::Rpc(syntax(e))),
        }
    }
}

// ---------------------------------------------------------------------------
// Shared parameter parsers
// ---------------------------------------------------------------------------

fn limit(params: &Value, max: u64) -> Result<usize, RpcError> {
    match params.get("limit") {
        None => Ok(max as usize),
        Some(value) => value
            .as_u64()
            .filter(|&n| n != 0)
            .map(|n| n.min(max) as usize)
            .ok_or_else(|| RpcError::invalid_params("limit must be a positive integer")),
    }
}

fn flag(params: &Value, name: &str) -> Result<bool, RpcError> {
    match params.get(name) {
        None => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| RpcError::invalid_params(format!("{name} must be boolean"))),
    }
}

fn parse_account(val: Option<&Value>, field: &str) -> Result<AccountId, RpcError> {
    let s = val
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::act_malformed(format!("Missing `{field}`")))?;
    AccountId::from_base58(s).map_err(|_| RpcError::act_malformed(format!("Malformed `{field}`")))
}

fn parse_account_info_key(params: &Value) -> Result<Keylet, RpcError> {
    let acct_str = params
        .get("account")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::act_malformed("Missing field 'account'."))?;
    if acct_str.is_empty() {
        return Err(RpcError::act_malformed("Malformed account."));
    }
    let account_id = AccountId::from_base58(acct_str)
        .map_err(|_| RpcError::act_malformed("Account malformed."))?;
    Ok(Keylet::account(&account_id))
}

fn parse_currency(s: &str) -> Result<Currency, RpcError> {
    if s.eq_ignore_ascii_case("XRP") {
        return Ok(Currency::XRP);
    }
    if s.len() == 3 && s.is_ascii() {
        let mut bytes = [0u8; 20];
        bytes[12..15].copy_from_slice(s.as_bytes());
        return Ok(Currency(bytes));
    }
    if s.len() == 40 {
        let decoded =
            hex::decode(s).map_err(|_| RpcError::invalid_params("invalid 160-bit hex currency"))?;
        let mut bytes = [0u8; 20];
        bytes.copy_from_slice(&decoded);
        return Ok(Currency(bytes));
    }
    Err(RpcError::invalid_params(format!(
        "invalid currency code `{s}`"
    )))
}

fn parse_issue(val: &Value, field: &str) -> Result<Issue, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params(format!("`{field}` must be an object")))?;
    let cur_str = obj
        .get("currency")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params(format!("`{field}.currency` is required")))?;
    let currency = parse_currency(cur_str)?;
    if currency == Currency::XRP {
        return Ok(Issue::Xrp);
    }
    let issuer = parse_account(obj.get("issuer"), &format!("{field}.issuer"))?;
    Ok(Issue::Iou { currency, issuer })
}

fn parse_type_filter(params: &Value) -> Result<Option<LedgerEntryType>, RpcError> {
    match params.get("type") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("`type` must be a string"))?;
            entry_type_filter(s).map(Some)
        }
    }
}

fn parse_domain(params: &Value) -> Result<Option<Hash256>, RpcError> {
    match params.get("domain") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("domain must be a 256-bit hex hash"))?;
            s.parse::<Hash256>()
                .map(Some)
                .map_err(|_| RpcError::invalid_params("domain must be a 256-bit hex hash"))
        }
    }
}

fn ledger_data_type_filter(type_str: &str) -> Result<LedgerEntryType, RpcError> {
    match type_str {
        "account" | "account_root" => Ok(LedgerEntryType::AccountRoot),
        "amendments" => Ok(LedgerEntryType::Amendments),
        "amm" => Ok(LedgerEntryType::Amm),
        "bridge" => Ok(LedgerEntryType::Bridge),
        "check" => Ok(LedgerEntryType::Check),
        "credential" => Ok(LedgerEntryType::Credential),
        "delegate" => Ok(LedgerEntryType::Delegate),
        "deposit_preauth" => Ok(LedgerEntryType::DepositPreauth),
        "did" => Ok(LedgerEntryType::DID),
        "directory" => Ok(LedgerEntryType::DirectoryNode),
        "escrow" => Ok(LedgerEntryType::Escrow),
        "fee" | "fee_settings" => Ok(LedgerEntryType::FeeSettings),
        "hashes" | "ledger_hashes" => Ok(LedgerEntryType::LedgerHashes),
        "mpt_issuance" => Ok(LedgerEntryType::MPTokenIssuance),
        "mptoken" => Ok(LedgerEntryType::MPToken),
        "negative_unl" => Ok(LedgerEntryType::NegativeUnl),
        "nft_offer" => Ok(LedgerEntryType::NFTokenOffer),
        "nft_page" => Ok(LedgerEntryType::NFTokenPage),
        "offer" => Ok(LedgerEntryType::Offer),
        "oracle" => Ok(LedgerEntryType::Oracle),
        "payment_channel" => Ok(LedgerEntryType::PayChannel),
        "permissioned_domain" => Ok(LedgerEntryType::PermissionedDomain),
        "ripple_state" | "state" => Ok(LedgerEntryType::RippleState),
        "signer_list" => Ok(LedgerEntryType::SignerList),
        "ticket" => Ok(LedgerEntryType::Ticket),
        "vault" => Ok(LedgerEntryType::Vault),
        "xchain_owned_claim_id" => Ok(LedgerEntryType::XChainOwnedClaimId),
        "xchain_owned_create_account_claim_id" => {
            Ok(LedgerEntryType::XChainOwnedCreateAccountClaimId)
        }
        other => Err(RpcError::invalid_params(format!(
            "unsupported ledger_data type filter `{other}`"
        ))),
    }
}

fn parse_ledger_data_params(
    params: &Value,
) -> Result<(bool, usize, Option<Hash256>, Option<LedgerEntryType>), RpcError> {
    let type_filter = match params.get("type") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("`type` must be a string"))?;
            Some(ledger_data_type_filter(s)?)
        }
    };
    let binary = flag(params, "binary")?;
    let lim = limit(params, if binary { 2048 } else { 256 })?;
    let marker = params
        .get("marker")
        .map(|v| {
            v.as_str()
                .and_then(|s| s.parse::<Hash256>().ok())
                .ok_or_else(|| RpcError::invalid_params("marker must be a 256-bit hex key"))
        })
        .transpose()?;
    Ok((binary, lim, marker, type_filter))
}

type BookOffersQuery = (Keylet, Keylet, Issue, Issue, Option<AccountId>, usize);

fn parse_book_offers_params(params: &Value) -> Result<BookOffersQuery, RpcError> {
    let taker_gets = parse_issue(
        params
            .get("taker_gets")
            .ok_or_else(|| RpcError::invalid_params("`taker_gets` is required"))?,
        "taker_gets",
    )?;
    let taker_pays = parse_issue(
        params
            .get("taker_pays")
            .ok_or_else(|| RpcError::invalid_params("`taker_pays` is required"))?,
        "taker_pays",
    )?;
    if taker_gets == taker_pays {
        return Err(RpcError::bad_market("No such market."));
    }
    let taker = params
        .get("taker")
        .filter(|v| !v.is_null())
        .map(|v| parse_account(Some(v), "taker"))
        .transpose()?;
    let domain = parse_domain(params)?;
    let lim = match params.get("limit") {
        None => 60usize,
        Some(_) => limit(params, 400)?,
    };
    let book_base = Keylet::book(&taker_pays, &taker_gets, domain);
    let book_end = Keylet::next(&book_base);
    Ok((book_base, book_end, taker_gets, taker_pays, taker, lim))
}

enum TxQuery {
    Hash(Hash256),
    Ctid {
        ledger_seq: u32,
        tx_index: u16,
        network_id: u16,
    },
}

struct TxLookupParams {
    query: TxQuery,
    binary: bool,
    ledger_range: Option<(u32, u32)>,
}

fn decode_ctid(s: &str) -> Option<(u32, u16, u16)> {
    if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let val = u64::from_str_radix(s, 16).ok()?;
    if (val >> 60) != 0xC {
        return None;
    }
    let ledger_seq = ((val >> 32) & 0x0FFF_FFFF) as u32;
    let tx_index = ((val >> 16) & 0xFFFF) as u16;
    let network_id = (val & 0xFFFF) as u16;
    Some((ledger_seq, tx_index, network_id))
}

fn parse_tx_lookup_params(params: &Value) -> Result<TxLookupParams, RpcError> {
    let has_tx = params.get("transaction").is_some_and(|v| !v.is_null());
    let has_ctid = params.get("ctid").is_some_and(|v| !v.is_null());
    if has_tx && has_ctid {
        return Err(RpcError::invalid_params(
            "Cannot specify both `transaction` and `ctid`.",
        ));
    }
    let query = if has_tx {
        let tx_hex = params
            .get("transaction")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("Malformed `transaction` hash"))?;
        let tx_hash = tx_hex
            .parse::<Hash256>()
            .map_err(|_| RpcError::invalid_params("Malformed `transaction` hash"))?;
        TxQuery::Hash(tx_hash)
    } else if has_ctid {
        let ctid_hex = params
            .get("ctid")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("Malformed `ctid`"))?;
        let (ledger_seq, tx_index, network_id) =
            decode_ctid(ctid_hex).ok_or_else(|| RpcError::invalid_params("Malformed `ctid`"))?;
        TxQuery::Ctid {
            ledger_seq,
            tx_index,
            network_id,
        }
    } else {
        return Err(RpcError::invalid_params(
            "Missing `transaction` hash or `ctid`",
        ));
    };
    let binary = flag(params, "binary")?;
    let ledger_range = match (
        params.get("min_ledger").filter(|v| !v.is_null()),
        params.get("max_ledger").filter(|v| !v.is_null()),
    ) {
        (Some(min_v), Some(max_v)) => {
            let min_l = min_v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| RpcError {
                    error: "invalidLgrRange",
                    code: Some(79),
                    message: "Invalid ledger range.".to_owned(),
                })?;
            let max_l = max_v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| RpcError {
                    error: "invalidLgrRange",
                    code: Some(79),
                    message: "Invalid ledger range.".to_owned(),
                })?;
            if max_l < min_l {
                return Err(RpcError {
                    error: "invalidLgrRange",
                    code: Some(79),
                    message: "Invalid ledger range.".to_owned(),
                });
            }
            if max_l - min_l > 1000 {
                return Err(RpcError {
                    error: "excessiveLgrRange",
                    code: Some(78),
                    message: "Excessive ledger range.".to_owned(),
                });
            }
            Some((min_l, max_l))
        }
        _ => None,
    };
    Ok(TxLookupParams {
        query,
        binary,
        ledger_range,
    })
}

fn parse_hash256_str(val: &Value, name: &str) -> Result<Hash256, RpcError> {
    val.as_str()
        .and_then(|s| s.parse::<Hash256>().ok())
        .ok_or_else(|| RpcError::invalid_params(format!("{name} must be a 256-bit hex hash")))
}

fn parse_mpt_id_str(val: &Value, name: &str) -> Result<[u8; 24], RpcError> {
    let s = val
        .as_str()
        .filter(|s| s.len() == 48)
        .ok_or_else(|| RpcError::invalid_params(format!("{name} must be a 192-bit hex string")))?;
    let bytes = hex::decode(s)
        .map_err(|_| RpcError::invalid_params(format!("{name} must be a 192-bit hex string")))?;
    let arr: [u8; 24] = bytes
        .try_into()
        .map_err(|_| RpcError::invalid_params(format!("{name} must be a 192-bit hex string")))?;
    Ok(arr)
}

fn parse_fixed_shortcut(val: &Value, name: &str, keylet: Keylet) -> Result<Hash256, RpcError> {
    if let Some(b) = val.as_bool() {
        if b {
            return Ok(keylet.key);
        }
        return Err(RpcError::invalid_params(format!("{name} must be true")));
    }
    parse_hash256_str(val, name)
}

fn parse_ripple_state_shortcut(rs: &Value, name: &str) -> Result<Hash256, RpcError> {
    if rs.is_string() {
        return parse_hash256_str(rs, name);
    }
    let accts = rs
        .get("accounts")
        .and_then(Value::as_array)
        .filter(|a| a.len() == 2)
        .ok_or_else(|| {
            RpcError::invalid_params(format!("{name}.accounts must be a 2-element array"))
        })?;
    let a = parse_account(accts.first(), &format!("{name}.accounts[0]"))?;
    let b = parse_account(accts.get(1), &format!("{name}.accounts[1]"))?;
    if a == b {
        return Err(RpcError::invalid_params("Cannot have a trustline to self."));
    }
    let cur_str = rs
        .get("currency")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params(format!("{name}.currency is required")))?;
    let cur = parse_currency(cur_str)?;
    Ok(Keylet::ripple_state(&a, &b, &cur).key)
}

fn parse_hash_or_acct_seq(
    val: &Value,
    name: &str,
    acct_field: &str,
    seq_field: &str,
    keylet: fn(&AccountId, u32) -> Keylet,
) -> Result<Hash256, RpcError> {
    if let Some(s) = val.as_str() {
        return s
            .parse::<Hash256>()
            .map_err(|_| RpcError::invalid_params(format!("{name} must be a 256-bit hex hash")));
    }
    let acct = parse_account(val.get(acct_field), &format!("{name}.{acct_field}"))?;
    let seq = val
        .get(seq_field)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| RpcError::invalid_params(format!("{name}.{seq_field} must be a u32")))?;
    Ok(keylet(&acct, seq).key)
}

const LEDGER_ENTRY_SHORTCUTS: &[&str] = &[
    "index",
    "account_root",
    "account",
    "offer",
    "ripple_state",
    "state",
    "ticket",
    "escrow",
    "amm",
    "check",
    "payment_channel",
    "deposit_preauth",
    "directory",
    "nft_page",
    "nft_offer",
    "did",
    "oracle",
    "credential",
    "mpt_issuance",
    "mptoken",
    "amendments",
    "fee_settings",
    "ledger_hashes",
    "negative_unl",
    "signer_list",
];

fn resolve_ledger_entry_key(
    params: &Value,
) -> Result<(Hash256, Option<LedgerEntryType>), RpcError> {
    let present_count = LEDGER_ENTRY_SHORTCUTS
        .iter()
        .filter(|&&field| params.get(field).is_some())
        .count();
    if present_count > 1 {
        return Err(RpcError::invalid_params("Too many fields provided."));
    }
    if present_count == 0 {
        return Err(RpcError::invalid_params("No ledger_entry params provided."));
    }

    if let Some(idx) = params.get("index") {
        return Ok((parse_hash256_str(idx, "index")?, None));
    }
    if let Some(acct_val) = params.get("account_root") {
        let acct = parse_account(Some(acct_val), "account_root")?;
        return Ok((
            Keylet::account(&acct).key,
            Some(LedgerEntryType::AccountRoot),
        ));
    }
    if let Some(acct_val) = params.get("account") {
        let acct = parse_account(Some(acct_val), "account")?;
        return Ok((
            Keylet::account(&acct).key,
            Some(LedgerEntryType::AccountRoot),
        ));
    }
    if let Some(offer) = params.get("offer") {
        return Ok((
            parse_hash_or_acct_seq(offer, "offer", "account", "seq", Keylet::offer)?,
            Some(LedgerEntryType::Offer),
        ));
    }
    if let Some(rs) = params.get("ripple_state") {
        return Ok((
            parse_ripple_state_shortcut(rs, "ripple_state")?,
            Some(LedgerEntryType::RippleState),
        ));
    }
    if let Some(rs) = params.get("state") {
        return Ok((
            parse_ripple_state_shortcut(rs, "state")?,
            Some(LedgerEntryType::RippleState),
        ));
    }
    if let Some(ticket) = params.get("ticket") {
        return Ok((
            parse_hash_or_acct_seq(ticket, "ticket", "account", "ticket_seq", Keylet::ticket)?,
            Some(LedgerEntryType::Ticket),
        ));
    }
    if let Some(escrow) = params.get("escrow") {
        return Ok((
            parse_hash_or_acct_seq(escrow, "escrow", "owner", "seq", Keylet::escrow)?,
            Some(LedgerEntryType::Escrow),
        ));
    }
    if let Some(amm) = params.get("amm") {
        if amm.is_string() {
            return Ok((parse_hash256_str(amm, "amm")?, Some(LedgerEntryType::Amm)));
        }
        let asset = parse_issue(
            amm.get("asset")
                .ok_or_else(|| RpcError::invalid_params("amm.asset is required"))?,
            "amm.asset",
        )?;
        let asset2 = parse_issue(
            amm.get("asset2")
                .ok_or_else(|| RpcError::invalid_params("amm.asset2 is required"))?,
            "amm.asset2",
        )?;
        return Ok((Keylet::amm(&asset, &asset2).key, Some(LedgerEntryType::Amm)));
    }
    if let Some(check) = params.get("check") {
        return Ok((
            parse_hash_or_acct_seq(check, "check", "account", "seq", Keylet::check_entry)?,
            Some(LedgerEntryType::Check),
        ));
    }
    if let Some(pc) = params.get("payment_channel") {
        if pc.is_string() {
            return Ok((
                parse_hash256_str(pc, "payment_channel")?,
                Some(LedgerEntryType::PayChannel),
            ));
        }
        let acct = parse_account(pc.get("account"), "payment_channel.account")?;
        let dst = parse_account(pc.get("destination"), "payment_channel.destination")?;
        let seq = pc
            .get("seq")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| RpcError::invalid_params("payment_channel.seq must be a u32"))?;
        return Ok((
            Keylet::paychan(&acct, &dst, seq).key,
            Some(LedgerEntryType::PayChannel),
        ));
    }
    if let Some(dp) = params.get("deposit_preauth") {
        if dp.is_string() {
            return Ok((
                parse_hash256_str(dp, "deposit_preauth")?,
                Some(LedgerEntryType::DepositPreauth),
            ));
        }
        let has_auth = dp.get("authorized").is_some();
        let has_creds = dp.get("authorized_credentials").is_some();
        if has_auth == has_creds {
            return Err(RpcError::invalid_params(
                "deposit_preauth requires exactly one of `authorized` or `authorized_credentials`",
            ));
        }
        let owner = parse_account(dp.get("owner"), "deposit_preauth.owner")?;
        if has_auth {
            let authorized = parse_account(dp.get("authorized"), "deposit_preauth.authorized")?;
            return Ok((
                Keylet::deposit_preauth(&owner, &authorized).key,
                Some(LedgerEntryType::DepositPreauth),
            ));
        }
        let arr = dp
            .get("authorized_credentials")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty() && a.len() <= 8)
            .ok_or_else(|| {
                RpcError::invalid_params(
                    "deposit_preauth.authorized_credentials must be a non-empty array (max 8)",
                )
            })?;
        let mut pairs: Vec<(AccountId, Vec<u8>)> = Vec::with_capacity(arr.len());
        for item in arr {
            let issuer = parse_account(item.get("issuer"), "authorized_credentials.issuer")?;
            let ct_hex = item
                .get("credential_type")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    RpcError::invalid_params("authorized_credentials.credential_type is required")
                })?;
            if ct_hex.len() < 2 || ct_hex.len() > 128 {
                return Err(RpcError::invalid_params(
                    "authorized_credentials.credential_type length out of range",
                ));
            }
            if ct_hex.len() % 2 != 0 {
                return Err(RpcError::invalid_params(
                    "authorized_credentials.credential_type must be hex",
                ));
            }
            let ct_bytes = hex::decode(ct_hex).map_err(|_| {
                RpcError::invalid_params("authorized_credentials.credential_type must be hex")
            })?;
            pairs.push((issuer, ct_bytes));
        }
        pairs.sort();
        pairs.dedup();
        let hashes: Vec<Hash256> = pairs
            .iter()
            .map(|(iss, ct)| {
                Hash256(xrpl_crypto::sha512_half_chunks(&[
                    iss.as_bytes(),
                    ct.as_slice(),
                ]))
            })
            .collect();
        return Ok((
            Keylet::deposit_preauth_creds(&owner, &hashes).key,
            Some(LedgerEntryType::DepositPreauth),
        ));
    }
    if let Some(dir) = params.get("directory") {
        if dir.is_string() {
            return Ok((
                parse_hash256_str(dir, "directory")?,
                Some(LedgerEntryType::DirectoryNode),
            ));
        }
        let has_owner = dir.get("owner").is_some();
        let has_root = dir.get("dir_root").is_some();
        if has_owner == has_root {
            return Err(RpcError::invalid_params(
                "directory requires exactly one of `owner` or `dir_root`",
            ));
        }
        let sub_index = match dir.get("sub_index") {
            None => 0u64,
            Some(v) => v
                .as_u64()
                .ok_or_else(|| RpcError::invalid_params("directory.sub_index must be a u64"))?,
        };
        let root_key = if let Some(root_v) = dir.get("dir_root") {
            parse_hash256_str(root_v, "directory.dir_root")?
        } else {
            let owner = parse_account(dir.get("owner"), "directory.owner")?;
            Keylet::owner_dir(&owner).key
        };
        return Ok((
            Keylet::page(root_key, sub_index).key,
            Some(LedgerEntryType::DirectoryNode),
        ));
    }
    if let Some(nft_page) = params.get("nft_page") {
        return Ok((
            parse_hash256_str(nft_page, "nft_page")?,
            Some(LedgerEntryType::NFTokenPage),
        ));
    }
    if let Some(nft_offer) = params.get("nft_offer") {
        return Ok((
            parse_hash_or_acct_seq(
                nft_offer,
                "nft_offer",
                "owner",
                "seq",
                Keylet::nftoken_offer,
            )?,
            Some(LedgerEntryType::NFTokenOffer),
        ));
    }
    if let Some(did) = params.get("did") {
        let acct = parse_account(Some(did), "did")?;
        return Ok((Keylet::did(&acct).key, Some(LedgerEntryType::DID)));
    }
    if let Some(oracle) = params.get("oracle") {
        return Ok((
            parse_hash_or_acct_seq(
                oracle,
                "oracle",
                "account",
                "oracle_document_id",
                Keylet::oracle,
            )?,
            Some(LedgerEntryType::Oracle),
        ));
    }
    if let Some(cred) = params.get("credential") {
        if cred.is_string() {
            return Ok((
                parse_hash256_str(cred, "credential")?,
                Some(LedgerEntryType::Credential),
            ));
        }
        let subject = parse_account(cred.get("subject"), "credential.subject")?;
        let issuer = parse_account(cred.get("issuer"), "credential.issuer")?;
        let ct_hex = cred
            .get("credential_type")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("credential.credential_type is required"))?;
        if ct_hex.len() < 2 || ct_hex.len() > 128 {
            return Err(RpcError::invalid_params(
                "credential.credential_type length out of range",
            ));
        }
        if ct_hex.len() % 2 != 0 {
            return Err(RpcError::invalid_params(
                "credential.credential_type must be hex",
            ));
        }
        let ct_bytes = hex::decode(ct_hex)
            .map_err(|_| RpcError::invalid_params("credential.credential_type must be hex"))?;
        return Ok((
            Keylet::credential(&subject, &issuer, &ct_bytes).key,
            Some(LedgerEntryType::Credential),
        ));
    }
    if let Some(mpt_iss) = params.get("mpt_issuance") {
        let mpt_id = parse_mpt_id_str(mpt_iss, "mpt_issuance")?;
        return Ok((
            Keylet::mptoken_issuance(&mpt_id).key,
            Some(LedgerEntryType::MPTokenIssuance),
        ));
    }
    if let Some(mpt) = params.get("mptoken") {
        if mpt.is_string() {
            return Ok((
                parse_hash256_str(mpt, "mptoken")?,
                Some(LedgerEntryType::MPToken),
            ));
        }
        let mpt_id = parse_mpt_id_str(
            mpt.get("mpt_issuance_id")
                .ok_or_else(|| RpcError::invalid_params("mptoken.mpt_issuance_id is required"))?,
            "mptoken.mpt_issuance_id",
        )?;
        let acct = parse_account(mpt.get("account"), "mptoken.account")?;
        let issuance_key = Keylet::mptoken_issuance(&mpt_id).key;
        return Ok((
            Keylet::mptoken(&issuance_key, &acct).key,
            Some(LedgerEntryType::MPToken),
        ));
    }
    if let Some(v) = params.get("amendments") {
        return Ok((
            parse_fixed_shortcut(v, "amendments", Keylet::amendments())?,
            Some(LedgerEntryType::Amendments),
        ));
    }
    if let Some(v) = params.get("fee_settings") {
        return Ok((
            parse_fixed_shortcut(v, "fee_settings", Keylet::fees())?,
            Some(LedgerEntryType::FeeSettings),
        ));
    }
    if let Some(v) = params.get("ledger_hashes") {
        let key = if let Some(n) = v.as_u64() {
            let seq = u32::try_from(n)
                .map_err(|_| RpcError::invalid_params("ledger_hashes must be a u32"))?;
            Keylet::skip(seq).key
        } else {
            parse_fixed_shortcut(v, "ledger_hashes", Keylet::skip_list())?
        };
        return Ok((key, Some(LedgerEntryType::LedgerHashes)));
    }
    if let Some(v) = params.get("negative_unl") {
        return Ok((
            parse_fixed_shortcut(v, "negative_unl", Keylet::negative_unl())?,
            Some(LedgerEntryType::NegativeUnl),
        ));
    }
    if let Some(sl) = params.get("signer_list") {
        if sl.is_string() {
            return Ok((
                parse_hash256_str(sl, "signer_list")?,
                Some(LedgerEntryType::SignerList),
            ));
        }
        let acct = parse_account(sl.get("account"), "signer_list.account")?;
        return Ok((
            Keylet::signers(&acct).key,
            Some(LedgerEntryType::SignerList),
        ));
    }

    Err(RpcError::invalid_params("No ledger_entry params provided."))
}

fn entry_type_filter(type_str: &str) -> Result<LedgerEntryType, RpcError> {
    match type_str {
        "check" => Ok(LedgerEntryType::Check),
        "deposit_preauth" => Ok(LedgerEntryType::DepositPreauth),
        "escrow" => Ok(LedgerEntryType::Escrow),
        "nft_offer" => Ok(LedgerEntryType::NFTokenOffer),
        "nft_page" => Ok(LedgerEntryType::NFTokenPage),
        "offer" => Ok(LedgerEntryType::Offer),
        "payment_channel" => Ok(LedgerEntryType::PayChannel),
        "signer_list" => Ok(LedgerEntryType::SignerList),
        "state" => Ok(LedgerEntryType::RippleState),
        "ticket" => Ok(LedgerEntryType::Ticket),
        "amm" => Ok(LedgerEntryType::Amm),
        "did" => Ok(LedgerEntryType::DID),
        "oracle" => Ok(LedgerEntryType::Oracle),
        "credential" => Ok(LedgerEntryType::Credential),
        "mptoken" => Ok(LedgerEntryType::MPToken),
        "mpt_issuance" => Ok(LedgerEntryType::MPTokenIssuance),
        "bridge" => Ok(LedgerEntryType::Bridge),
        "permissioned_domain" => Ok(LedgerEntryType::PermissionedDomain),
        "delegate" => Ok(LedgerEntryType::Delegate),
        "vault" => Ok(LedgerEntryType::Vault),
        other => Err(RpcError::invalid_params(format!(
            "unsupported account_objects type filter `{other}`"
        ))),
    }
}

fn format_currency(c: &Currency) -> String {
    if *c == Currency::XRP {
        return "XRP".to_owned();
    }
    let b = &c.0;
    let is_std = b[0..12].iter().all(|&x| x == 0)
        && b[15..20].iter().all(|&x| x == 0)
        && b[12..15].iter().all(|&x| x.is_ascii_graphic());
    if is_std {
        String::from_utf8_lossy(&b[12..15]).into_owned()
    } else {
        hex::encode_upper(b)
    }
}

pub(crate) fn format_account_flags(flags: u32) -> Value {
    json!({
        "allowTrustLineClawback": (flags & LSF_ALLOW_TRUST_LINE_CLAWBACK) != 0,
        "allowTrustLineLocking": (flags & LSF_ALLOW_TRUST_LINE_LOCKING) != 0,
        "defaultRipple": (flags & LSF_DEFAULT_RIPPLE) != 0,
        "depositAuth": (flags & LSF_DEPOSIT_AUTH) != 0,
        "disableMasterKey": (flags & LSF_DISABLE_MASTER) != 0,
        "disallowIncomingCheck": (flags & LSF_DISALLOW_INCOMING_CHECK) != 0,
        "disallowIncomingNFTokenOffer": (flags & LSF_DISALLOW_INCOMING_NFTOKEN_OFFER) != 0,
        "disallowIncomingPayChan": (flags & LSF_DISALLOW_INCOMING_PAY_CHAN) != 0,
        "disallowIncomingTrustline": (flags & LSF_DISALLOW_INCOMING_TRUSTLINE) != 0,
        "disallowIncomingXRP": (flags & LSF_DISALLOW_XRP) != 0,
        "globalFreeze": (flags & LSF_GLOBAL_FREEZE) != 0,
        "noFreeze": (flags & LSF_NO_FREEZE) != 0,
        "passwordSpent": (flags & LSF_PASSWORD_SPENT) != 0,
        "requireAuthorization": (flags & LSF_REQUIRE_AUTH) != 0,
        "requireDestinationTag": (flags & LSF_REQUIRE_DEST_TAG) != 0,
    })
}

fn format_account_info(sle: &STObject, key: &Hash256) -> Result<(Value, Value), RpcError> {
    let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let mut acct_data = stobject_to_json(sle).map_err(syntax)?;
    if let Some(m) = acct_data.as_object_mut() {
        m.insert("index".to_owned(), Value::String(key.to_string()));
    }
    let account_flags = format_account_flags(flags);
    Ok((acct_data, account_flags))
}

fn format_trustline_balance(amt: Option<STAmount>, is_low: bool) -> String {
    match amt {
        Some(a) if is_low => a.value_text(),
        Some(a) => a.neg().value_text(),
        None => "0".to_owned(),
    }
}

fn format_ripple_state(
    sle: &STObject,
    account: AccountId,
    peer_filter: Option<AccountId>,
) -> Option<Value> {
    if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::RippleState.as_u16()) {
        return None;
    }
    let STAmount::Iou {
        issuer: low_acct,
        currency,
        ..
    } = sle.get_amount(&sf::LOW_LIMIT)?
    else {
        return None;
    };
    let STAmount::Iou {
        issuer: high_acct, ..
    } = sle.get_amount(&sf::HIGH_LIMIT)?
    else {
        return None;
    };
    let is_low = low_acct == account;
    let peer = if is_low { high_acct } else { low_acct };
    if peer_filter.is_some_and(|p| p != peer) {
        return None;
    }
    let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let balance_str = format_trustline_balance(sle.get_amount(&sf::BALANCE), is_low);
    let (limit_field, peer_limit_field, qin_field, qout_field) = if is_low {
        (
            &sf::LOW_LIMIT,
            &sf::HIGH_LIMIT,
            &sf::LOW_QUALITY_IN,
            &sf::LOW_QUALITY_OUT,
        )
    } else {
        (
            &sf::HIGH_LIMIT,
            &sf::LOW_LIMIT,
            &sf::HIGH_QUALITY_IN,
            &sf::HIGH_QUALITY_OUT,
        )
    };
    let limit_str = sle
        .get_amount(limit_field)
        .map_or_else(|| "0".to_owned(), |a| a.value_text());
    let limit_peer_str = sle
        .get_amount(peer_limit_field)
        .map_or_else(|| "0".to_owned(), |a| a.value_text());
    let authorized = (flags & if is_low { 0x0004_0000 } else { 0x0008_0000 }) != 0;
    let peer_authorized = (flags & if is_low { 0x0008_0000 } else { 0x0004_0000 }) != 0;
    let no_ripple = (flags & if is_low { 0x0010_0000 } else { 0x0020_0000 }) != 0;
    let no_ripple_peer = (flags & if is_low { 0x0020_0000 } else { 0x0010_0000 }) != 0;
    let freeze = (flags & if is_low { 0x0040_0000 } else { 0x0080_0000 }) != 0;
    let freeze_peer = (flags & if is_low { 0x0080_0000 } else { 0x0040_0000 }) != 0;
    let deep_freeze = (flags & if is_low { 0x0200_0000 } else { 0x0400_0000 }) != 0;
    let deep_freeze_peer = (flags & if is_low { 0x0400_0000 } else { 0x0200_0000 }) != 0;
    let mut entry = json!({
        "account": peer.to_base58(),
        "balance": balance_str,
        "currency": format_currency(&currency),
        "limit": limit_str,
        "limit_peer": limit_peer_str,
        "quality_in": sle.get_u32(qin_field).unwrap_or(0),
        "quality_out": sle.get_u32(qout_field).unwrap_or(0),
    });
    if authorized {
        entry["authorized"] = json!(true);
    }
    if peer_authorized {
        entry["peer_authorized"] = json!(true);
    }
    if no_ripple {
        entry["no_ripple"] = json!(true);
    }
    if no_ripple_peer {
        entry["no_ripple_peer"] = json!(true);
    }
    if freeze {
        entry["freeze"] = json!(true);
    }
    if freeze_peer {
        entry["freeze_peer"] = json!(true);
    }
    if deep_freeze {
        entry["deep_freeze"] = json!(true);
    }
    if deep_freeze_peer {
        entry["deep_freeze_peer"] = json!(true);
    }
    Some(entry)
}

/// Zero-allocation binary fast-scanner for `RippleState` entries in `account_lines`.
///
/// Returns:
/// - `Some(Some(val))` when a matching `RippleState` was decoded and formatted.
/// - `Some(None)` when the entry is definitely not a matching `RippleState` (different type or
///   filtered out by `peer_filter`).
/// - `None` when the binary layout is non-standard and the caller should fall back to full
///   `xrpl_codec::deserialize` + `format_ripple_state`.
fn fast_format_ripple_state(
    raw: &[u8],
    account: AccountId,
    peer_filter: Option<AccountId>,
) -> Option<Option<Value>> {
    if raw.len() < 3 || raw[0] != 0x11 {
        return None;
    }
    if u16::from_be_bytes([raw[1], raw[2]]) != LedgerEntryType::RippleState as u16 {
        return Some(None);
    }
    let mut rest = &raw[3..];
    let mut prev_key: (u16, u16) = (1, 1); // LedgerEntryType (type=1, field=1)
    let mut flags = 0u32;
    let mut low_qin = 0u32;
    let mut low_qout = 0u32;
    let mut high_qin = 0u32;
    let mut high_qout = 0u32;
    let mut balance: Option<STAmount> = None;
    let mut low_limit: Option<STAmount> = None;
    let mut high_limit: Option<STAmount> = None;

    while !rest.is_empty() {
        let (type_code, field_code) = decode_header(&mut rest).ok()?;
        let cur_key = (type_code, field_code);
        // Enforce strict canonical ascending order (rejects duplicates and out-of-order fields).
        if cur_key <= prev_key {
            return None;
        }
        prev_key = cur_key;
        match type_code {
            1 => {
                if rest.len() < 2 {
                    return None;
                }
                rest = &rest[2..];
            }
            2 => {
                if rest.len() < 4 {
                    return None;
                }
                let v = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                rest = &rest[4..];
                match field_code {
                    c if c == sf::FLAGS.field_code => flags = v,
                    c if c == sf::LOW_QUALITY_IN.field_code => low_qin = v,
                    c if c == sf::LOW_QUALITY_OUT.field_code => low_qout = v,
                    c if c == sf::HIGH_QUALITY_IN.field_code => high_qin = v,
                    c if c == sf::HIGH_QUALITY_OUT.field_code => high_qout = v,
                    _ => {}
                }
            }
            3 => {
                if rest.len() < 8 {
                    return None;
                }
                rest = &rest[8..];
            }
            4 => {
                if rest.len() < 16 {
                    return None;
                }
                rest = &rest[16..];
            }
            5 => {
                if rest.len() < 32 {
                    return None;
                }
                rest = &rest[32..];
            }
            6 => {
                if rest.is_empty() || (rest[0] & 0x80) == 0 || rest.len() < 48 {
                    // Non-IOU amount or truncated: fall back to full codec.
                    return None;
                }
                let mut slice = &rest[..48];
                rest = &rest[48..];
                match field_code {
                    c if c == sf::BALANCE.field_code => {
                        balance = Some(STAmount::decode(&mut slice).ok()?);
                    }
                    c if c == sf::LOW_LIMIT.field_code => {
                        low_limit = Some(STAmount::decode(&mut slice).ok()?);
                    }
                    c if c == sf::HIGH_LIMIT.field_code => {
                        high_limit = Some(STAmount::decode(&mut slice).ok()?);
                    }
                    _ => {}
                }
            }
            7 | 8 => {
                let vl_len = decode_vl_len(&mut rest).ok()?;
                if rest.len() < vl_len {
                    return None;
                }
                rest = &rest[vl_len..];
            }
            _ => return None,
        }
    }

    let low_lim = low_limit?;
    let high_lim = high_limit?;
    let STAmount::Iou {
        issuer: low_acct,
        currency,
        ..
    } = low_lim
    else {
        return Some(None);
    };
    let STAmount::Iou {
        issuer: high_acct, ..
    } = high_lim
    else {
        return Some(None);
    };
    let is_low = low_acct == account;
    let peer = if is_low { high_acct } else { low_acct };
    if peer_filter.is_some_and(|p| p != peer) {
        return Some(None);
    }
    let balance_str = format_trustline_balance(balance, is_low);
    let (limit_str, limit_peer_str, qin, qout) = if is_low {
        (
            low_lim.value_text(),
            high_lim.value_text(),
            low_qin,
            low_qout,
        )
    } else {
        (
            high_lim.value_text(),
            low_lim.value_text(),
            high_qin,
            high_qout,
        )
    };
    let authorized = (flags & if is_low { 0x0004_0000 } else { 0x0008_0000 }) != 0;
    let peer_authorized = (flags & if is_low { 0x0008_0000 } else { 0x0004_0000 }) != 0;
    let no_ripple = (flags & if is_low { 0x0010_0000 } else { 0x0020_0000 }) != 0;
    let no_ripple_peer = (flags & if is_low { 0x0020_0000 } else { 0x0010_0000 }) != 0;
    let freeze = (flags & if is_low { 0x0040_0000 } else { 0x0080_0000 }) != 0;
    let freeze_peer = (flags & if is_low { 0x0080_0000 } else { 0x0040_0000 }) != 0;
    let deep_freeze = (flags & if is_low { 0x0200_0000 } else { 0x0400_0000 }) != 0;
    let deep_freeze_peer = (flags & if is_low { 0x0400_0000 } else { 0x0200_0000 }) != 0;
    let mut entry = json!({
        "account": peer.to_base58(),
        "balance": balance_str,
        "currency": format_currency(&currency),
        "limit": limit_str,
        "limit_peer": limit_peer_str,
        "quality_in": qin,
        "quality_out": qout,
    });
    if authorized {
        entry["authorized"] = json!(true);
    }
    if peer_authorized {
        entry["peer_authorized"] = json!(true);
    }
    if no_ripple {
        entry["no_ripple"] = json!(true);
    }
    if no_ripple_peer {
        entry["no_ripple_peer"] = json!(true);
    }
    if freeze {
        entry["freeze"] = json!(true);
    }
    if freeze_peer {
        entry["freeze_peer"] = json!(true);
    }
    if deep_freeze {
        entry["deep_freeze"] = json!(true);
    }
    if deep_freeze_peer {
        entry["deep_freeze_peer"] = json!(true);
    }
    Some(Some(entry))
}

// ---------------------------------------------------------------------------
// Generic StateRead RPC implementations
// ---------------------------------------------------------------------------

struct DirPageCursor {
    dir_key: Hash256,
    page_idx: u64,
    obj_key: Hash256,
}

fn parse_dir_page_marker(params: &Value) -> Result<Option<(Hash256, u64)>, RpcError> {
    let Some(val) = params.get("marker") else {
        return Ok(None);
    };
    let s = val
        .as_str()
        .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?;
    let (key_str, page_str) = s
        .split_once(',')
        .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?;
    if key_str.len() != 64 {
        return Err(RpcError::invalid_params("Invalid marker."));
    }
    let obj_key = key_str
        .parse::<Hash256>()
        .map_err(|_| RpcError::invalid_params("Invalid marker."))?;
    let page_idx = page_str
        .parse::<u64>()
        .map_err(|_| RpcError::invalid_params("Invalid marker."))?;
    Ok(Some((obj_key, page_idx)))
}

fn parse_dir_node_marker(params: &Value) -> Result<Option<(Hash256, Hash256)>, RpcError> {
    let Some(val) = params.get("marker") else {
        return Ok(None);
    };
    let s = val
        .as_str()
        .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?;
    let (dir_str, obj_str) = s
        .split_once(',')
        .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?;
    if dir_str.len() != 64 || obj_str.len() != 64 {
        return Err(RpcError::invalid_params("Invalid marker."));
    }
    let dir_key = dir_str
        .parse::<Hash256>()
        .map_err(|_| RpcError::invalid_params("Invalid marker."))?;
    let obj_key = obj_str
        .parse::<Hash256>()
        .map_err(|_| RpcError::invalid_params("Invalid marker."))?;
    Ok(Some((dir_key, obj_key)))
}

fn peek_next_dir_entry<S: StateRead>(
    state: &S,
    root_key: Hash256,
    start_page: u64,
    visited: &mut HashSet<Hash256>,
) -> Result<Option<DirPageCursor>, ReadErr> {
    let mut page_idx = start_page;
    for _ in 0..32 {
        let dir_key = if page_idx == 0 {
            root_key
        } else {
            Keylet::page(root_key, page_idx).key
        };
        if !visited.insert(dir_key) {
            return Ok(None);
        }
        let Some(dir) = state.get_sle(&dir_key.0)? else {
            return Ok(None);
        };
        if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16()) {
            return Ok(None);
        }
        if let Some(first) = dir.get_vector256(&sf::INDEXES).and_then(|v| v.first()) {
            return Ok(Some(DirPageCursor {
                dir_key,
                page_idx,
                obj_key: *first,
            }));
        }
        match dir.get_u64(&sf::INDEX_NEXT) {
            Some(next) if next != 0 => page_idx = next,
            _ => return Ok(None),
        }
    }
    Ok(None)
}

struct DirWalkStart {
    dir_key: Hash256,
    page_idx: u64,
    resume_obj: Option<Hash256>,
    validate_owner: bool,
}

fn walk_owner_directory_paged<S: StateRead, T, F>(
    state: &S,
    account: AccountId,
    start: DirWalkStart,
    max_matches: usize,
    max_scan: usize,
    mut f: F,
) -> Result<(Vec<T>, Option<DirPageCursor>), ReadErr>
where
    F: FnMut(Hash256, STObject) -> Result<Option<T>, ReadErr>,
{
    let root_key = Keylet::owner_dir(&account).key;
    let mut cur_dir_key = start.dir_key;
    let mut cur_page_idx = start.page_idx;
    let mut resume_obj = start.resume_obj;
    let validate_owner = start.validate_owner;
    let mut visited = HashSet::new();
    let mut out = Vec::with_capacity(max_matches.min(400));
    let mut scanned = 0usize;
    let mut first_page = true;

    for _ in 0..256 {
        if !visited.insert(cur_dir_key) {
            break;
        }
        let Some(dir) = state.get_sle(&cur_dir_key.0)? else {
            if first_page && resume_obj.is_some() {
                return Err(RpcError::invalid_params("Invalid marker.").into());
            }
            break;
        };
        if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16()) {
            if first_page && (validate_owner || resume_obj.is_some()) {
                return Err(RpcError::invalid_params("Invalid marker.").into());
            }
            break;
        }
        if first_page && validate_owner {
            let owns_dir = dir.get_account(&sf::OWNER) == Some(account)
                || cur_dir_key == root_key
                || dir.get_h256(&sf::ROOT_INDEX) == Some(root_key);
            if !owns_dir {
                return Err(RpcError::invalid_params("Invalid marker.").into());
            }
        }
        first_page = false;

        if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
            let start_idx = match resume_obj.take() {
                Some(target) => indexes
                    .iter()
                    .position(|k| *k == target)
                    .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?,
                None => 0,
            };
            for &key in &indexes[start_idx..] {
                if out.len() >= max_matches || scanned >= max_scan {
                    return Ok((
                        out,
                        Some(DirPageCursor {
                            dir_key: cur_dir_key,
                            page_idx: cur_page_idx,
                            obj_key: key,
                        }),
                    ));
                }
                scanned += 1;
                if let Some(sle) = state.get_sle(&key.0)? {
                    if let Some(item) = f(key, sle)? {
                        out.push(item);
                    }
                }
            }
        } else {
            resume_obj = None;
        }

        match dir.get_u64(&sf::INDEX_NEXT) {
            Some(next) if next != 0 => {
                if out.len() >= max_matches || scanned >= max_scan {
                    let next_cursor = peek_next_dir_entry(state, root_key, next, &mut visited)?;
                    return Ok((out, next_cursor));
                }
                cur_page_idx = next;
                cur_dir_key = Keylet::page(root_key, next).key;
            }
            _ => return Ok((out, None)),
        }
    }
    Ok((out, None))
}

pub(crate) fn validate_account_info_queue(params: &Value) -> Result<bool, RpcError> {
    let include_queue = match params.get("queue") {
        None | Some(Value::Null) => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| RpcError::invalid_params("queue must be boolean"))?,
    };
    if !include_queue {
        return Ok(false);
    }
    let explicit_non_current = params.get("ledger_hash").is_some()
        || params
            .get("ledger_index")
            .is_some_and(|v| !v.is_null() && v.as_str() != Some("current"));
    if explicit_non_current {
        return Err(RpcError::invalid_params(
            "Option 'queue' is only valid for the current ledger.",
        ));
    }
    Ok(true)
}

fn account_info_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let include_queue = validate_account_info_queue(params)?;
    let account = parse_account(params.get("account"), "account")?;
    let keylet = Keylet::account(&account);
    let sle = state
        .get_sle(&keylet.key.0)?
        .ok_or_else(|| RpcError::act_not_found("Account not found."))?;
    let (mut acct_data, account_flags) = format_account_info(&sle, &keylet.key)?;
    let include_signer_lists = flag(params, "signer_lists")?;
    let api_version = params
        .get("api_version")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let mut top_signer_lists: Option<Vec<Value>> = None;
    if include_signer_lists {
        let sl_key = Keylet::signers(&account).key;
        let mut list = Vec::new();
        if let Some(sl_sle) = state.get_sle(&sl_key.0)? {
            let mut sl_json = stobject_to_json(&sl_sle).map_err(syntax)?;
            if let Some(m) = sl_json.as_object_mut() {
                m.insert("index".to_owned(), Value::String(sl_key.to_string()));
            }
            list.push(sl_json);
        }
        if api_version >= 2 {
            top_signer_lists = Some(list);
        } else if let Some(m) = acct_data.as_object_mut() {
            m.insert("signer_lists".to_owned(), Value::Array(list));
        }
    }
    let header = state.header();
    let mut res = json!({
        "status": "success",
        "account_data": acct_data,
        "account_flags": account_flags,
        "validated": state.validated(),
    });
    if state.is_open() {
        res["ledger_current_index"] = json!(header.ledger_seq);
    } else {
        res["ledger_index"] = json!(header.ledger_seq);
        res["ledger_hash"] = Value::String(hex::encode_upper(header.hash));
    }
    if let Some(list) = top_signer_lists {
        res["signer_lists"] = Value::Array(list);
    }
    if include_queue {
        res["queue_data"] = json!({ "txn_count": 0 });
    }
    Ok(res)
}

fn sle_raw_entry_type(raw: &[u8]) -> Result<Option<u16>, RpcError> {
    if raw.len() >= 3 && raw[0] == 0x11 {
        return Ok(Some(u16::from_be_bytes([raw[1], raw[2]])));
    }
    let sle = deserialize(raw).map_err(syntax)?;
    Ok(sle.get_u16(&sf::LEDGER_ENTRY_TYPE))
}

/// Maximum concurrent `ledger_data` cold state-leaf scans across both fast-path and
/// `NodeCommand::LedgerData` RPC handlers (bounds random-marker disk pread amplification).
pub(crate) const MAX_CONCURRENT_LEDGER_DATA_SCANS: usize = 8;

/// Soft response payload budget per `ledger_data` page (`8 MiB`) to bound per-request
/// JSON allocation when large SLEs are returned. Always emits at least one matching entry
/// so pagination makes forward progress.
const MAX_LEDGER_DATA_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

struct LedgerDataScanGate {
    in_flight: std::sync::atomic::AtomicUsize,
}

impl LedgerDataScanGate {
    const fn new() -> Self {
        Self {
            in_flight: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn try_acquire(&self, max_concurrent: usize) -> Result<LedgerDataScanPermit<'_>, RpcError> {
        use std::sync::atomic::Ordering;
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current >= max_concurrent {
                return Err(RpcError::too_busy(
                    "ledger_data scan concurrency limit reached; try again shortly.",
                ));
            }
            match self.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(LedgerDataScanPermit(self)),
                Err(actual) => current = actual,
            }
        }
    }
}

/// RAII concurrency permit for `ledger_data` cold state scans.
pub(crate) struct LedgerDataScanPermit<'a>(&'a LedgerDataScanGate);

impl Drop for LedgerDataScanPermit<'_> {
    fn drop(&mut self) {
        self.0
            .in_flight
            .fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

fn ledger_data_scan_gate() -> &'static LedgerDataScanGate {
    static GATE: LedgerDataScanGate = LedgerDataScanGate::new();
    &GATE
}

/// Acquires a non-blocking `ledger_data` scan permit or returns `tooBusy` (HTTP 503).
pub(crate) fn try_acquire_ledger_data_scan_permit(
) -> Result<LedgerDataScanPermit<'static>, RpcError> {
    ledger_data_scan_gate().try_acquire(MAX_CONCURRENT_LEDGER_DATA_SCANS)
}

fn ledger_data_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let (binary, lim, marker, type_filter) = parse_ledger_data_params(params)?;
    let (items, has_more) = state.iter_leaves_after(marker.as_ref().map(|m| &m.0), lim)?;
    let mut result_state = Vec::with_capacity(items.len());
    let mut last = None;
    let mut approx_bytes: usize = 0;
    let mut truncated = false;
    for (key, raw) in items {
        let index = hex::encode_upper(key);
        if let Some(expected_type) = type_filter {
            if sle_raw_entry_type(&raw)? != Some(expected_type.as_u16()) {
                last = Some(index);
                continue;
            }
        }
        let entry_bytes = if binary {
            raw.len().saturating_mul(2).saturating_add(128)
        } else {
            raw.len().saturating_mul(4).saturating_add(256)
        };
        if !result_state.is_empty()
            && approx_bytes.saturating_add(entry_bytes) > MAX_LEDGER_DATA_RESPONSE_BYTES
        {
            truncated = true;
            break;
        }
        let entry = if binary {
            json!({"index": index, "data": hex::encode_upper(&raw)})
        } else {
            let sle = deserialize(&raw).map_err(syntax)?;
            let mut entry = stobject_to_json(&sle).map_err(syntax)?;
            entry["index"] = json!(index);
            entry
        };
        approx_bytes = approx_bytes.saturating_add(entry_bytes);
        last = Some(index);
        result_state.push(entry);
    }
    let header = state.header();
    let mut result = json!({
        "status": "success",
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": state.validated(),
        "state": result_state,
    });
    if marker.is_none() {
        result["ledger"] = if binary {
            json!({
                "closed": true,
                "ledger_data": hex::encode_upper(header.encode_raw(false)),
            })
        } else {
            json!({
                "ledger_hash": header.hash256().to_string(),
                "ledger_index": header.ledger_seq,
                "account_hash": hex::encode_upper(header.account_hash),
                "parent_hash": hex::encode_upper(header.parent_hash),
                "transaction_hash": hex::encode_upper(header.tx_hash),
                "close_time": header.close_time,
                "closed": true,
            })
        };
    }
    if (has_more || truncated) && last.is_some() {
        result["marker"] = json!(last);
    }
    Ok(result)
}

fn ledger_entry_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let (key, expected_type) = resolve_ledger_entry_key(params)?;
    let binary = flag(params, "binary")?;
    let raw = state
        .get_raw(&key.0)?
        .ok_or_else(|| RpcError::entry_not_found("Entry not found."))?;
    if let Some(expected) = expected_type {
        if sle_raw_entry_type(&raw)? != Some(expected.as_u16()) {
            return Err(RpcError {
                error: "unexpectedLedgerType",
                code: Some(99),
                message: "Unexpected ledger type.".to_owned(),
            }
            .into());
        }
    }
    let index_hex = hex::encode_upper(key.as_bytes());
    let mut result = json!({
        "status": "success",
        "index": index_hex,
    });
    insert_ledger_id_fields(&mut result, state);
    if binary {
        result["node_binary"] = json!(hex::encode_upper(&raw));
    } else {
        let sle = deserialize(&raw).map_err(syntax)?;
        let mut node = stobject_to_json(&sle).map_err(syntax)?;
        node["index"] = json!(index_hex);
        result["node"] = node;
    }
    Ok(result)
}

fn is_deletion_blocker_type(lt: u16) -> bool {
    matches!(
        lt,
        x if x == LedgerEntryType::Check.as_u16()
            || x == LedgerEntryType::Escrow.as_u16()
            || x == LedgerEntryType::NFTokenPage.as_u16()
            || x == LedgerEntryType::PayChannel.as_u16()
            || x == LedgerEntryType::RippleState.as_u16()
            || x == LedgerEntryType::MPTokenIssuance.as_u16()
            || x == LedgerEntryType::MPToken.as_u16()
            || x == LedgerEntryType::PermissionedDomain.as_u16()
            || x == LedgerEntryType::Vault.as_u16()
    )
}

fn account_objects_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let account = parse_account(params.get("account"), "account")?;
    if state.get_raw(&Keylet::account(&account).key.0)?.is_none() {
        return Err(RpcError::act_not_found("Account not found.").into());
    }
    let filter = parse_type_filter(params)?;
    let deletion_blockers_only = flag(params, "deletion_blockers_only")?;
    let lim = match params.get("limit") {
        None => 200usize,
        Some(_) => limit(params, 400)?.clamp(1, 400),
    };
    let root_key = Keylet::owner_dir(&account).key;
    let parsed_marker = parse_dir_node_marker(params)?;
    let nft_resume_key: Option<Hash256> = match parsed_marker {
        Some((dir_key, obj_key)) if dir_key == Hash256::ZERO => Some(obj_key),
        _ => None,
    };

    let min_key = Keylet::nftoken_page_min(&account).key;
    let max_key = Keylet::nftoken_page_max(&account).key;
    if let Some(rk) = nft_resume_key {
        if rk < min_key || rk > max_key {
            return Err(RpcError::invalid_params("Invalid marker.").into());
        }
    }

    // NFTokenPages live outside OwnerDirectory in [nftoken_page_min, nftoken_page_max].
    let mut objects = Vec::new();
    let mut nft_next_marker: Option<(Hash256, Hash256)> = None;
    let wants_nft_pages = (parsed_marker.is_none() || nft_resume_key.is_some())
        && (filter.is_none() || filter == Some(LedgerEntryType::NFTokenPage));
    if wants_nft_pages {
        let mut cur = nft_resume_key.unwrap_or(min_key);
        let mut first = true;
        let mut pages_seen = 0usize;
        loop {
            let next = if first {
                first = false;
                if state.get_raw(&cur.0)?.is_some() {
                    Some(cur.0)
                } else {
                    state.succ(&cur.0, None)?
                }
            } else {
                state.succ(&cur.0, None)?
            };
            let Some(k_bytes) = next else { break };
            let k = Hash256::from_bytes(k_bytes);
            if k > max_key {
                break;
            }
            if objects.len() >= lim || pages_seen >= 64 {
                nft_next_marker = Some((Hash256::ZERO, k));
                break;
            }
            cur = k;
            pages_seen += 1;
            if let Some(sle) = state.get_sle(&k_bytes)? {
                if sle.get_u16(&sf::LEDGER_ENTRY_TYPE)
                    == Some(LedgerEntryType::NFTokenPage.as_u16())
                {
                    let mut obj = stobject_to_json(&sle).map_err(syntax)?;
                    obj["index"] = json!(hex::encode_upper(k.as_bytes()));
                    objects.push(obj);
                }
            }
        }
    }

    let (start_dir_key, resume_obj, validate_owner) = match parsed_marker {
        Some((dir_key, obj_key)) if dir_key != Hash256::ZERO => (dir_key, Some(obj_key), true),
        _ => (root_key, None, false),
    };
    let remaining = lim.saturating_sub(objects.len());
    let next_cursor: Option<(Hash256, Hash256)> = if nft_next_marker.is_some() {
        nft_next_marker
    } else if remaining == 0 && filter != Some(LedgerEntryType::NFTokenPage) {
        // Limit filled by NFTokenPages; traverse past any empty root pages to find the first OwnerDirectory entry.
        peek_next_dir_entry(state, root_key, 0, &mut HashSet::new())?
            .map(|c| (c.dir_key, c.obj_key))
    } else if remaining > 0 && filter != Some(LedgerEntryType::NFTokenPage) {
        let max_scan = remaining.clamp(200, 400);
        let (dir_objs, cursor) = walk_owner_directory_paged(
            state,
            account,
            DirWalkStart {
                dir_key: start_dir_key,
                page_idx: 0,
                resume_obj,
                validate_owner,
            },
            remaining,
            max_scan,
            |key, sle| {
                let lt = sle.get_u16(&sf::LEDGER_ENTRY_TYPE).unwrap_or(0);
                if let Some(expected_type) = filter {
                    if lt != expected_type.as_u16() {
                        return Ok(None);
                    }
                }
                if deletion_blockers_only && !is_deletion_blocker_type(lt) {
                    return Ok(None);
                }
                let mut obj = stobject_to_json(&sle).map_err(syntax)?;
                obj["index"] = json!(hex::encode_upper(key.as_bytes()));
                Ok(Some(obj))
            },
        )?;
        objects.extend(dir_objs);
        cursor.map(|c| (c.dir_key, c.obj_key))
    } else {
        None
    };
    let mut res = json!({
        "status": "success",
        "account": account.to_base58(),
        "account_objects": objects,
        "limit": lim,
    });
    insert_ledger_id_fields(&mut res, state);
    if let Some((dir_key, obj_key)) = next_cursor {
        res["marker"] = json!(format!(
            "{},{}",
            hex::encode_upper(dir_key.as_bytes()),
            hex::encode_upper(obj_key.as_bytes()),
        ));
    }
    Ok(res)
}

fn account_lines_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let account = parse_account(params.get("account"), "account")?;
    if state.get_raw(&Keylet::account(&account).key.0)?.is_none() {
        return Err(RpcError::act_not_found("Account not found.").into());
    }
    let peer_filter = params
        .get("peer")
        .map(|v| parse_account(Some(v), "peer"))
        .transpose()?;
    let lim = match params.get("limit") {
        None => 200usize,
        Some(_) => limit(params, 400)?.clamp(1, 400),
    };
    let root_key = Keylet::owner_dir(&account).key;
    let (start_dir_key, start_page_idx, resume_obj) = match parse_dir_page_marker(params)? {
        Some((obj_key, page_idx)) => {
            let dir_key = if page_idx == 0 {
                root_key
            } else {
                Keylet::page(root_key, page_idx).key
            };
            (dir_key, page_idx, Some(obj_key))
        }
        None => (root_key, 0, None),
    };
    let max_scan = lim.clamp(200, 400);
    let (lines, next_cursor) = walk_owner_directory_paged(
        state,
        account,
        DirWalkStart {
            dir_key: start_dir_key,
            page_idx: start_page_idx,
            resume_obj,
            validate_owner: false,
        },
        lim,
        max_scan,
        |_key, sle| Ok(format_ripple_state(&sle, account, peer_filter)),
    )?;
    let mut res = json!({
        "status": "success",
        "account": account.to_base58(),
        "lines": lines,
        "limit": lim,
    });
    insert_ledger_id_fields(&mut res, state);
    if let Some(cursor) = next_cursor {
        res["marker"] = json!(format!(
            "{},{}",
            hex::encode_upper(cursor.obj_key.as_bytes()),
            cursor.page_idx,
        ));
    }
    Ok(res)
}

fn book_owner_funds<S: StateRead>(
    state: &S,
    owner: AccountId,
    issue: &Issue,
) -> Result<STAmount, ReadErr> {
    match issue {
        Issue::Xrp => {
            let Some(acct) = state.get_sle(&Keylet::account(&owner).key.0)? else {
                return Ok(STAmount::zero_xrp());
            };
            let bal_drops = match acct.get_amount(&sf::BALANCE) {
                Some(STAmount::Xrp {
                    drops,
                    negative: false,
                }) => drops,
                _ => 0,
            };
            let owner_count = u64::from(acct.get_u32(&sf::OWNER_COUNT).unwrap_or(0));
            // Standard mainnet/default reserve (1 XRP base + 0.2 XRP per owner object)
            // unless overridden by FeeSettings SLE.
            let (base_res, inc_res) = if let Some(fee_sle) = state.get_sle(&Keylet::fees().key.0)? {
                let b = fee_sle
                    .get_amount(&sf::RESERVE_BASE_DROPS)
                    .and_then(|a| match a {
                        STAmount::Xrp {
                            drops,
                            negative: false,
                        } => Some(drops),
                        _ => None,
                    })
                    .or_else(|| fee_sle.get_u32(&sf::RESERVE_BASE).map(u64::from))
                    .unwrap_or(1_000_000);
                let i = fee_sle
                    .get_amount(&sf::RESERVE_INCREMENT_DROPS)
                    .and_then(|a| match a {
                        STAmount::Xrp {
                            drops,
                            negative: false,
                        } => Some(drops),
                        _ => None,
                    })
                    .or_else(|| fee_sle.get_u32(&sf::RESERVE_INCREMENT).map(u64::from))
                    .unwrap_or(200_000);
                (b, i)
            } else {
                (1_000_000u64, 200_000u64)
            };
            let reserve = base_res.saturating_add(owner_count.saturating_mul(inc_res));
            let avail = bal_drops.saturating_sub(reserve);
            Ok(STAmount::xrp(avail).unwrap_or_else(|_| STAmount::zero_xrp()))
        }
        Issue::Iou { currency, issuer } => {
            if owner == *issuer {
                return Ok(STAmount::iou_from_u64(
                    9_999_999_999_999_999,
                    80,
                    false,
                    *currency,
                    *issuer,
                )
                .unwrap_or_else(|_| STAmount::zero_for_issue(*issue)));
            }
            if let Some(iss_sle) = state.get_sle(&Keylet::account(issuer).key.0)? {
                if (iss_sle.get_u32(&sf::FLAGS).unwrap_or(0) & 0x0040_0000) != 0 {
                    return Ok(STAmount::zero_for_issue(*issue));
                }
            }
            let Some(line) =
                state.get_sle(&Keylet::ripple_state(&owner, issuer, currency).key.0)?
            else {
                return Ok(STAmount::zero_for_issue(*issue));
            };
            let flags = line.get_u32(&sf::FLAGS).unwrap_or(0);
            let Some(low_lim) = line.get_amount(&sf::LOW_LIMIT) else {
                return Ok(STAmount::zero_for_issue(*issue));
            };
            let Issue::Iou {
                issuer: low_acct, ..
            } = low_lim.issue()
            else {
                return Ok(STAmount::zero_for_issue(*issue));
            };
            let owner_is_low = low_acct == owner;
            // Frozen by issuer or owner -> zero funds.
            if (flags & (0x0040_0000 | 0x0080_0000)) != 0 {
                return Ok(STAmount::zero_for_issue(*issue));
            }
            let Some(bal) = line.get_amount(&sf::BALANCE) else {
                return Ok(STAmount::zero_for_issue(*issue));
            };
            let signed = if owner_is_low { bal } else { bal.neg() };
            if signed.is_negative() || signed.is_zero() {
                Ok(STAmount::zero_for_issue(*issue))
            } else {
                Ok(match signed {
                    STAmount::Iou {
                        value, currency: c, ..
                    } => STAmount::Iou {
                        value,
                        currency: c,
                        issuer: *issuer,
                    },
                    other => other,
                })
            }
        }
        Issue::Mpt { .. } => Ok(STAmount::zero_for_issue(*issue)),
    }
}

fn book_offers_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let (book_base, book_end, taker_gets_issue, taker_pays_issue, taker, lim) =
        parse_book_offers_params(params)?;
    let transfer_rate: u32 = match &taker_gets_issue {
        Issue::Iou { issuer, .. } => state
            .get_sle(&Keylet::account(issuer).key.0)?
            .and_then(|s| s.get_u32(&sf::TRANSFER_RATE))
            .filter(|&r| r >= 1_000_000_000)
            .unwrap_or(1_000_000_000),
        _ => 1_000_000_000,
    };
    let pays_globally_frozen = match &taker_pays_issue {
        Issue::Iou { issuer, .. } => state
            .get_sle(&Keylet::account(issuer).key.0)?
            .is_some_and(|s| (s.get_u32(&sf::FLAGS).unwrap_or(0) & 0x0040_0000) != 0),
        _ => false,
    };

    let mut offers = Vec::new();
    let mut owner_balances: HashMap<AccountId, STAmount> = HashMap::new();
    let mut next_key = if state.get_raw(&book_base.key.0)?.is_some() {
        Some(book_base.key.0)
    } else {
        state.succ(&book_base.key.0, Some(&book_end.key.0))?
    };
    let mut dirs_scanned = 0usize;
    while let Some(root_dir_key) = next_key {
        if root_dir_key >= book_end.key.0 || offers.len() >= lim || dirs_scanned >= MAX_BOOK_DIRS {
            break;
        }
        dirs_scanned += 1;

        // Follow INDEX_NEXT overflow pages within this quality tier so offers 33+ are never dropped.
        let mut cur_dir_key = root_dir_key;
        let mut visited_pages: HashSet<u64> = HashSet::new();
        visited_pages.insert(0);
        for _ in 0..64 {
            if offers.len() >= lim {
                break;
            }
            let Some(dir) = state.get_sle(&cur_dir_key)? else {
                break;
            };
            if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16())
            {
                break;
            }
            if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
                for offer_key in indexes {
                    if offers.len() >= lim {
                        break;
                    }
                    if let Some(offer) = state.get_sle(&offer_key.0)? {
                        let mut obj = stobject_to_json(&offer).map_err(syntax)?;
                        obj["index"] = json!(hex::encode_upper(offer_key.as_bytes()));
                        let tg_opt = offer.get_amount(&sf::TAKER_GETS);
                        let tp_opt = offer.get_amount(&sf::TAKER_PAYS);
                        if let (Some(tp), Some(tg)) = (tp_opt.as_ref(), tg_opt.as_ref()) {
                            if !tg.is_zero() {
                                let no_issue = Issue::Iou {
                                    currency: Currency::NO_CURRENCY,
                                    issuer: AccountId::ZERO,
                                };
                                if let Ok(q) = tp.div(tg, Some(no_issue)) {
                                    obj["quality"] = json!(q.value_text());
                                }
                            }
                            if let Some(owner) = offer.get_account(&sf::ACCOUNT) {
                                let owner_is_gets_issuer = matches!(
                                    taker_gets_issue,
                                    Issue::Iou { issuer, .. } if owner == issuer
                                );
                                let first_for_owner = !owner_balances.contains_key(&owner);
                                let avail = if pays_globally_frozen {
                                    owner_balances
                                        .entry(owner)
                                        .or_insert_with(|| STAmount::zero_for_issue(tg.issue()));
                                    STAmount::zero_for_issue(tg.issue())
                                } else if owner_is_gets_issuer {
                                    // Issuer can self-issue TakerGets directly (rippled emits TakerGets as owner_funds).
                                    owner_balances.entry(owner).or_insert(*tg);
                                    *tg
                                } else if let Some(b) = owner_balances.get(&owner) {
                                    *b
                                } else {
                                    let f = book_owner_funds(state, owner, &taker_gets_issue)?;
                                    owner_balances.insert(owner, f);
                                    f
                                };
                                if first_for_owner {
                                    obj["owner_funds"] = json!(avail.value_text());
                                }
                                let is_issuer_exempt = matches!(
                                    taker_gets_issue,
                                    Issue::Iou { issuer, .. } if owner == issuer || taker == Some(issuer)
                                );
                                let needed_from_owner = if transfer_rate > 1_000_000_000
                                    && !is_issuer_exempt
                                    && !tg.is_native()
                                {
                                    let rate_amt = STAmount::iou_from_u64(
                                        u64::from(transfer_rate),
                                        -9,
                                        false,
                                        Currency::NO_CURRENCY,
                                        AccountId::ZERO,
                                    )
                                    .ok();
                                    rate_amt
                                        .and_then(|r| tg.mul(&r, Some(tg.issue())).ok())
                                        .unwrap_or(*tg)
                                } else {
                                    *tg
                                };
                                let fully_funded = avail
                                    .partial_cmp(&needed_from_owner)
                                    .is_some_and(|o| o != std::cmp::Ordering::Less);
                                if fully_funded {
                                    let rem = avail
                                        .sub(&needed_from_owner)
                                        .unwrap_or_else(|_| STAmount::zero_for_issue(tg.issue()));
                                    owner_balances.insert(owner, rem);
                                } else {
                                    let funded_gets = if avail.is_zero() || avail.is_negative() {
                                        STAmount::zero_for_issue(tg.issue())
                                    } else if transfer_rate > 1_000_000_000
                                        && !is_issuer_exempt
                                        && !tg.is_native()
                                    {
                                        let rate_amt = STAmount::iou_from_u64(
                                            u64::from(transfer_rate),
                                            -9,
                                            false,
                                            Currency::NO_CURRENCY,
                                            AccountId::ZERO,
                                        )
                                        .ok();
                                        rate_amt
                                            .and_then(|r| avail.div(&r, Some(tg.issue())).ok())
                                            .unwrap_or(avail)
                                    } else {
                                        avail
                                    };
                                    let funded_pays = if funded_gets.is_zero() || tg.is_zero() {
                                        STAmount::zero_for_issue(tp.issue())
                                    } else {
                                        let no_issue = Issue::Iou {
                                            currency: Currency::NO_CURRENCY,
                                            issuer: AccountId::ZERO,
                                        };
                                        // Since 0 < funded_gets < tg, ratio = funded_gets / tg is in (0, 1)
                                        // and tp * ratio <= tp, preventing both XRP drop and IOU exponent overflow.
                                        funded_gets
                                            .div(tg, Some(no_issue))
                                            .and_then(|ratio| tp.mul(&ratio, Some(tp.issue())))
                                            .unwrap_or_else(|_| {
                                                STAmount::zero_for_issue(tp.issue())
                                            })
                                    };
                                    obj["taker_gets_funded"] =
                                        xrpl_codec::amount_to_json(&funded_gets);
                                    obj["taker_pays_funded"] =
                                        xrpl_codec::amount_to_json(&funded_pays);
                                    owner_balances
                                        .insert(owner, STAmount::zero_for_issue(tg.issue()));
                                }
                            }
                        }
                        offers.push(obj);
                    }
                }
            }
            match dir.get_u64(&sf::INDEX_NEXT) {
                Some(next_pg) if next_pg != 0 && visited_pages.insert(next_pg) => {
                    cur_dir_key = Keylet::page(Hash256::from_bytes(root_dir_key), next_pg)
                        .key
                        .0;
                }
                _ => break,
            }
        }
        if offers.len() >= lim {
            break;
        }
        next_key = state.succ(&root_dir_key, Some(&book_end.key.0))?;
    }
    let mut res = json!({
        "status": "success",
        "offers": offers,
    });
    insert_ledger_id_fields(&mut res, state);
    Ok(res)
}

fn insert_ledger_id_fields<S: StateRead>(res: &mut Value, state: &S) {
    let header = state.header();
    if let Some(obj) = res.as_object_mut() {
        if state.is_open() {
            obj.insert("ledger_current_index".to_owned(), json!(header.ledger_seq));
        } else {
            obj.insert(
                "ledger_hash".to_owned(),
                Value::String(header.hash256().to_string()),
            );
            obj.insert("ledger_index".to_owned(), json!(header.ledger_seq));
        }
        obj.insert("validated".to_owned(), Value::Bool(state.validated()));
    }
}

// ---------------------------------------------------------------------------
// Public entry points (LedgerSnapshot, StateSnapshot, and pure-RAM cached)
// ---------------------------------------------------------------------------

#[cfg(test)]
fn ledger_data_with_gate(
    snapshot: &LedgerSnapshot,
    params: &Value,
    gate: &LedgerDataScanGate,
    max_concurrent: usize,
) -> Result<Value, RpcError> {
    let _permit = gate.try_acquire(max_concurrent)?;
    ledger_data_with_permit(snapshot, params)
}

#[cfg(test)]
pub(crate) fn ledger_data(snapshot: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    ledger_data_with_gate(
        snapshot,
        params,
        ledger_data_scan_gate(),
        MAX_CONCURRENT_LEDGER_DATA_SCANS,
    )
}

pub(crate) fn ledger_data_with_permit(
    snapshot: &LedgerSnapshot,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(ledger_data_read(snapshot, params))
}

/// Implements `ledger_entry` against a resolved ledger snapshot.
pub(crate) fn ledger_entry(snapshot: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    unwrap_no_miss(ledger_entry_read(snapshot, params))
}

/// Implements `account_objects` by walking the account's `OwnerDir` pages.
pub(crate) fn account_objects(
    snapshot: &LedgerSnapshot,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(account_objects_read(snapshot, params))
}

/// Implements `account_lines` by walking the account's `OwnerDir` for `RippleState` trustlines.
pub(crate) fn account_lines(snapshot: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    unwrap_no_miss(account_lines_read(snapshot, params))
}

/// Implements `book_offers` by scanning `BookDirectory` pages in quality order.
pub(crate) fn book_offers(snapshot: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    unwrap_no_miss(book_offers_read(snapshot, params))
}

/// Implements `ledger_entry` directly against a cloned open-ledger [`OpenView`].
pub(crate) fn ledger_entry_from_view(
    view: &xrpl_tx_engine::OpenView,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(ledger_entry_read(&OpenViewStateRead(view), params))
}

/// Implements `account_objects` directly against a cloned open-ledger [`OpenView`].
pub(crate) fn account_objects_from_view(
    view: &xrpl_tx_engine::OpenView,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(account_objects_read(&OpenViewStateRead(view), params))
}

/// Implements `account_lines` directly against a cloned open-ledger [`OpenView`].
pub(crate) fn account_lines_from_view(
    view: &xrpl_tx_engine::OpenView,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(account_lines_read(&OpenViewStateRead(view), params))
}

/// Implements `book_offers` directly against a cloned open-ledger [`OpenView`].
pub(crate) fn book_offers_from_view(
    view: &xrpl_tx_engine::OpenView,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(book_offers_read(&OpenViewStateRead(view), params))
}

/// Collects up to `limit` state leaves from an [`OpenView`] without hydrating a `SHAMap`.
/// Returns `(entries, has_more)`.
#[allow(clippy::type_complexity)]
pub(crate) fn collect_open_view_leaves(
    view: &xrpl_tx_engine::OpenView,
    limit: usize,
) -> Result<(Vec<([u8; 32], Vec<u8>)>, bool), RpcError> {
    let reader = OpenViewStateRead(view);
    let (items, has_more) = unwrap_no_miss(reader.iter_leaves_after(None, limit))?;
    Ok((
        items.into_iter().map(|(k, v)| (k, v.to_vec())).collect(),
        has_more,
    ))
}

/// Implements `account_info` directly against a cloned open-ledger [`OpenView`].
pub(crate) fn account_info_from_view(
    view: &xrpl_tx_engine::OpenView,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(account_info_read(&OpenViewStateRead(view), params))
}

struct LegacySnapshotView<'a>(&'a LedgerSnapshot, bool, bool);

impl StateRead for LegacySnapshotView<'_> {
    fn header(&self) -> &LedgerHeader {
        &self.0.header
    }

    fn validated(&self) -> bool {
        self.2
    }

    fn is_open(&self) -> bool {
        self.1
    }

    fn get_raw(&self, key: &[u8; 32]) -> Result<Option<RawBytes<'_>>, ReadErr> {
        self.0.get_raw(key)
    }

    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Result<Option<[u8; 32]>, ReadErr> {
        self.0.succ(key, limit)
    }

    fn iter_leaves_after(
        &self,
        after: Option<&[u8; 32]>,
        limit: usize,
    ) -> Result<LeafPage<'_>, ReadErr> {
        self.0.iter_leaves_after(after, limit)
    }
}

/// Implements `account_info` directly against a legacy [`LedgerSnapshot`] off the event loop.
pub(crate) fn account_info_from_legacy_snapshot(
    snap: &LedgerSnapshot,
    is_open: bool,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(account_info_read(
        &LegacySnapshotView(snap, is_open, validated),
        params,
    ))
}

/// Lock-free `account_info` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn account_info_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(account_info_read(
        &SnapshotView(header, snap, validated),
        params,
    ))
}

/// Lock-free `ledger_data` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn ledger_data_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let _permit = try_acquire_ledger_data_scan_permit()?;
    ledger_data_from_snapshot_with_permit(header, snap, validated, params)
}

pub(crate) fn ledger_data_from_snapshot_with_permit(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(ledger_data_read(
        &SnapshotView(header, snap, validated),
        params,
    ))
}

/// Lock-free `ledger_entry` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn ledger_entry_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(ledger_entry_read(
        &SnapshotView(header, snap, validated),
        params,
    ))
}

/// Lock-free `account_objects` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn account_objects_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(account_objects_read(
        &SnapshotView(header, snap, validated),
        params,
    ))
}

/// Lock-free `account_lines` served directly from an immutable Bonneville [`StateSnapshot`]
/// with speculative parallel `DirectoryNode` prefetching, `Loc`-sorted coalesced 256 KiB
/// sequential `pread` windows, and zero-alloc `RippleState` binary scanning.
pub(crate) fn account_lines_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    account_lines_from_snapshot_with_permit(
        header,
        snap,
        validated,
        params,
        crate::rpc::niche::try_acquire_gateway_scan_permit,
    )
}

fn account_lines_from_snapshot_with_permit<P, F>(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
    try_acquire_permit: F,
) -> Result<Value, RpcError>
where
    F: FnOnce() -> Result<P, RpcError>,
{
    let account = parse_account(params.get("account"), "account")?;
    let acct_key = Keylet::account(&account).key.0;
    let Some(acct_loc) = snap.find_loc(&acct_key) else {
        return Err(RpcError::act_not_found("Account not found."));
    };
    if snap
        .get_arc_by_loc(&acct_key, acct_loc)
        .map_err(syntax)?
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }
    let peer_filter = params
        .get("peer")
        .map(|v| parse_account(Some(v), "peer"))
        .transpose()?;
    let lim = match params.get("limit") {
        None => 200usize,
        Some(_) => limit(params, 400)?.clamp(1, 400),
    };
    // For small limits, use the serial path so we stop immediately on the first `lim` matches
    // without over-reading 200 candidates.
    if lim < 32 {
        return unwrap_no_miss(account_lines_read(
            &SnapshotView(header, snap, validated),
            params,
        ));
    }
    let root_key = Keylet::owner_dir(&account).key;
    let (mut cur_page_idx, mut resume_obj) = match parse_dir_page_marker(params)? {
        Some((obj_key, page_idx)) => (page_idx, Some(obj_key)),
        None => (0u64, None),
    };
    let max_scan = lim.clamp(200, 400);
    let _scan_permit = try_acquire_permit()?;
    let pool = crate::rpc::niche::gateway_scan_pool()?;

    // Phase 1: Collect up to `max_scan` candidate keys from owner-directory pages using
    // speculative 16-page parallel Loc-sorted prefetch + zero-alloc DirectoryNode scanning.
    // Strictly follows `INDEX_NEXT` so sparse/fragmented directories remain 100% exact.
    const DIR_PREFETCH_BATCH: u64 = 16;
    let mut visited = HashSet::new();
    let mut candidates: Vec<(usize, Hash256, u64)> = Vec::with_capacity(max_scan);
    let mut overflow_cursor: Option<(Hash256, u64)> = None;
    let mut first_page = true;
    type PrefetchedDirMap = HashMap<u64, Result<Option<Arc<[u8]>>, RpcError>>;
    let mut prefetched: PrefetchedDirMap = HashMap::new();

    for _ in 0..256 {
        let dir_key = if cur_page_idx == 0 {
            root_key
        } else {
            Keylet::page(root_key, cur_page_idx).key
        };
        if !visited.insert(dir_key) {
            break;
        }
        let raw_dir = if let Some(hit) = prefetched.remove(&cur_page_idx) {
            match hit? {
                Some(raw) => raw,
                None => {
                    if first_page && resume_obj.is_some() {
                        return Err(RpcError::invalid_params("Invalid marker."));
                    }
                    break;
                }
            }
        } else {
            prefetched.clear();
            // Validate an explicit marker's first page before issuing speculative parallel reads
            // so forged/nonexistent markers cannot amplify disk I/O (L-1).
            let batch_limit = if first_page && resume_obj.is_some() {
                1u64
            } else {
                DIR_PREFETCH_BATCH
            };
            let mut batch: Vec<(u64, Hash256, u64)> = Vec::with_capacity(batch_limit as usize);
            for offset in 0..batch_limit {
                let Some(p) = cur_page_idx.checked_add(offset) else {
                    break;
                };
                let dk = if p == 0 {
                    root_key
                } else {
                    Keylet::page(root_key, p).key
                };
                if offset > 0 && visited.contains(&dk) {
                    continue;
                }
                if let Some(loc) = snap.find_loc(&dk.0) {
                    batch.push((p, dk, loc));
                } else if offset == 0 {
                    break;
                }
            }
            if batch.is_empty() {
                if first_page && resume_obj.is_some() {
                    return Err(RpcError::invalid_params("Invalid marker."));
                }
                break;
            }
            batch.sort_unstable_by_key(|&(_, _, loc)| loc);
            type PrefetchedPage = (u64, Result<Option<Arc<[u8]>>, RpcError>);
            let fetched: Vec<PrefetchedPage> = pool.install(|| {
                batch
                    .par_iter()
                    .map(|&(p, dk, loc)| (p, snap.get_arc_by_loc(&dk.0, loc).map_err(syntax)))
                    .collect()
            });
            for (p, res) in fetched {
                prefetched.insert(p, res);
            }
            match prefetched.remove(&cur_page_idx) {
                Some(Ok(Some(raw))) => raw,
                Some(Ok(None)) | None => {
                    if first_page && resume_obj.is_some() {
                        return Err(RpcError::invalid_params("Invalid marker."));
                    }
                    break;
                }
                Some(Err(e)) => return Err(e),
            }
        };

        let next_page: Option<u64>;
        if let Some((next_opt, indexes_raw)) =
            crate::rpc::niche::fast_parse_directory_node(&raw_dir)
        {
            first_page = false;
            let chunks = indexes_raw.as_chunks::<32>().0;
            let start_idx = match resume_obj.take() {
                Some(target) => chunks
                    .iter()
                    .position(|k| *k == target.0)
                    .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?,
                None => 0,
            };
            let mut hit_cap = false;
            for &key_bytes in &chunks[start_idx..] {
                let key = Hash256::from_bytes(key_bytes);
                if candidates.len() >= max_scan {
                    overflow_cursor = Some((key, cur_page_idx));
                    hit_cap = true;
                    break;
                }
                let idx = candidates.len();
                candidates.push((idx, key, cur_page_idx));
            }
            if hit_cap {
                break;
            }
            next_page = next_opt;
        } else {
            let dir = deserialize(&raw_dir).map_err(syntax)?;
            if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16())
            {
                if first_page && resume_obj.is_some() {
                    return Err(RpcError::invalid_params("Invalid marker."));
                }
                break;
            }
            first_page = false;

            if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
                let start_idx = match resume_obj.take() {
                    Some(target) => indexes
                        .iter()
                        .position(|k| *k == target)
                        .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?,
                    None => 0,
                };
                let mut hit_cap = false;
                for &key in &indexes[start_idx..] {
                    if candidates.len() >= max_scan {
                        overflow_cursor = Some((key, cur_page_idx));
                        hit_cap = true;
                        break;
                    }
                    let idx = candidates.len();
                    candidates.push((idx, key, cur_page_idx));
                }
                if hit_cap {
                    break;
                }
            } else if resume_obj.is_some() {
                return Err(RpcError::invalid_params("Invalid marker."));
            }
            next_page = dir.get_u64(&sf::INDEX_NEXT);
        }

        match next_page {
            Some(next) if next != 0 => {
                if candidates.len() >= max_scan {
                    let mut peeked_from_prefetch = false;
                    let next_dir_key = Keylet::page(root_key, next).key;
                    if !visited.contains(&next_dir_key) {
                        if let Some(Ok(Some(next_raw))) = prefetched.remove(&next) {
                            if let Some((_, next_indexes)) =
                                crate::rpc::niche::fast_parse_directory_node(&next_raw)
                            {
                                if let Some(&first_bytes) = next_indexes.as_chunks::<32>().0.first()
                                {
                                    overflow_cursor =
                                        Some((Hash256::from_bytes(first_bytes), next));
                                    peeked_from_prefetch = true;
                                }
                            }
                        }
                    }
                    if !peeked_from_prefetch {
                        let view = SnapshotView(header, snap, validated);
                        if let Some(cur) = unwrap_no_miss(peek_next_dir_entry(
                            &view,
                            root_key,
                            next,
                            &mut visited,
                        ))? {
                            overflow_cursor = Some((cur.obj_key, cur.page_idx));
                        }
                    }
                    break;
                }
                cur_page_idx = next;
            }
            _ => break,
        }
    }

    // Phase 2: Resolve Locs in RAM, sort by physical disk offset, and issue coalesced
    // 256 KiB sequential `pread` windows in parallel with zero-alloc RippleState parsing.
    let mut located: Vec<(usize, [u8; 32], u64)> = Vec::with_capacity(candidates.len());
    for &(orig_idx, key, _) in &candidates {
        if let Some(loc) = snap.find_loc(&key.0) {
            located.push((orig_idx, key.0, loc));
        }
    }
    located.sort_unstable_by_key(|&(_, _, loc)| loc);

    let chunk_results: Result<Vec<Vec<(usize, Value)>>, RpcError> = pool.install(|| {
        located
            .par_chunks(8)
            .map(|chunk| {
                let mut local = Vec::with_capacity(chunk.len());
                let mut decode_err: Option<RpcError> = None;
                snap.visit_sorted_locs(chunk, |orig_idx, _key_bytes, raw| {
                    if decode_err.is_some() {
                        return Ok(());
                    }
                    let formatted = match fast_format_ripple_state(raw, account, peer_filter) {
                        Some(opt) => opt,
                        None => match deserialize(raw) {
                            Ok(sle) => format_ripple_state(&sle, account, peer_filter),
                            Err(e) => {
                                decode_err = Some(syntax(e));
                                return Ok(());
                            }
                        },
                    };
                    if let Some(val) = formatted {
                        local.push((orig_idx, val));
                    }
                    Ok(())
                })
                .map_err(syntax)?;
                if let Some(err) = decode_err {
                    return Err(err);
                }
                Ok(local)
            })
            .collect()
    });
    let mut formatted_by_idx: Vec<Option<Value>> = vec![None; candidates.len()];
    for chunk in chunk_results? {
        for (orig_idx, val) in chunk {
            formatted_by_idx[orig_idx] = Some(val);
        }
    }

    let mut lines = Vec::with_capacity(lim.min(candidates.len()));
    let mut next_marker: Option<(Hash256, u64)> = None;
    for (idx, opt_val) in formatted_by_idx.into_iter().enumerate() {
        if lines.len() >= lim {
            let (_, key, pg) = candidates[idx];
            next_marker = Some((key, pg));
            break;
        }
        if let Some(entry) = opt_val {
            lines.push(entry);
        }
    }
    if next_marker.is_none() {
        next_marker = overflow_cursor;
    }

    let mut res = json!({
        "status": "success",
        "account": account.to_base58(),
        "lines": lines,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "limit": lim,
        "validated": validated,
    });
    if let Some((obj_key, pg)) = next_marker {
        res["marker"] = json!(format!("{},{}", hex::encode_upper(obj_key.as_bytes()), pg));
    }
    Ok(res)
}

/// Lock-free `book_offers` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn book_offers_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(book_offers_read(
        &SnapshotView(header, snap, validated),
        params,
    ))
}

/// Pure-RAM cache-only `account_info`. Returns `None` on a cold-disk cache miss.
pub(crate) fn try_account_info_cached(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    into_cached(account_info_read(
        &CachedSnapshotView(header, snap, validated),
        params,
    ))
}

/// Pure-RAM cache-only `ledger_entry`. Returns `None` on a cold-disk cache miss.
pub(crate) fn try_ledger_entry_cached(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    into_cached(ledger_entry_read(
        &CachedSnapshotView(header, snap, validated),
        params,
    ))
}

// ---------------------------------------------------------------------------
// Zero-DOM pure-RAM fast paths + AccountJsonCache
// ---------------------------------------------------------------------------

const JSON_CACHE_SHARDS: usize = 64;
const JSON_CACHE_SHARD_CAP: usize = 256;

struct JsonCacheShard {
    map: HashMap<u64, Arc<str>>,
    ring: Vec<u64>,
    cursor: usize,
}

impl JsonCacheShard {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            ring: Vec::new(),
            cursor: 0,
        }
    }

    fn insert(&mut self, loc: u64, val: Arc<str>) {
        if self.map.contains_key(&loc) {
            return;
        }
        if self.ring.len() < JSON_CACHE_SHARD_CAP {
            self.ring.push(loc);
            self.map.insert(loc, val);
        } else {
            let victim = self.ring[self.cursor];
            self.map.remove(&victim);
            self.ring[self.cursor] = loc;
            self.cursor = (self.cursor + 1) % JSON_CACHE_SHARD_CAP;
            self.map.insert(loc, val);
        }
    }
}

/// 64-shard cache of pre-serialized `"account_data":{...},"account_flags":{...}` JSON
/// fragments keyed by immutable Bonneville record `Loc(u64)`.
pub(crate) struct AccountJsonCache {
    shards: [RwLock<JsonCacheShard>; JSON_CACHE_SHARDS],
}

impl std::fmt::Debug for AccountJsonCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountJsonCache").finish_non_exhaustive()
    }
}

impl Default for AccountJsonCache {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| RwLock::new(JsonCacheShard::new())),
        }
    }
}

impl AccountJsonCache {
    #[inline]
    fn shard_idx(loc: u64) -> usize {
        (loc.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58) as usize
    }

    #[inline]
    pub(crate) fn get(&self, loc: u64) -> Option<Arc<str>> {
        self.shards[Self::shard_idx(loc)]
            .read()
            .ok()?
            .map
            .get(&loc)
            .cloned()
    }

    pub(crate) fn put(&self, loc: u64, val: Arc<str>) {
        if let Ok(mut shard) = self.shards[Self::shard_idx(loc)].write() {
            shard.insert(loc, val);
        }
    }
}

/// Zero-DOM `account_info` writing the full `{"result":{...}}` JSON envelope directly into `out`.
/// Returns `None` on a Bonneville `RecordCache` miss so the caller falls back to `spawn_blocking`.
pub(crate) fn try_account_info_raw_cached(
    header_meta_json: &str,
    snap: &StateSnapshot,
    json_cache: &AccountJsonCache,
    params: &Value,
    out: &mut Vec<u8>,
) -> Option<Result<(), RpcError>> {
    // Fall back to full account_info_read when signer_lists is present.
    if params.get("signer_lists").is_some() {
        return None;
    }
    match validate_account_info_queue(params) {
        Ok(true) => return None,
        Err(e) => return Some(Err(e)),
        Ok(false) => {}
    }
    let keylet = match parse_account_info_key(params) {
        Ok(k) => k,
        Err(e) => return Some(Err(e)),
    };
    let (loc, raw) = match snap.get_cached_with_loc(&keylet.key.0)? {
        Ok(Some(pair)) => pair,
        Ok(None) => return Some(Err(RpcError::act_not_found("Account not found."))),
        Err(e) => return Some(Err(syntax(e))),
    };

    let fragment = if let Some(cached) = json_cache.get(loc) {
        cached
    } else {
        let sle = match deserialize(&raw) {
            Ok(s) => s,
            Err(e) => return Some(Err(syntax(e))),
        };
        let (acct_data, account_flags) = match format_account_info(&sle, &keylet.key) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let acct_json = match serde_json::to_string(&acct_data) {
            Ok(s) => s,
            Err(e) => return Some(Err(syntax(e))),
        };
        let flags_json = match serde_json::to_string(&account_flags) {
            Ok(s) => s,
            Err(e) => return Some(Err(syntax(e))),
        };
        let combined: Arc<str> = Arc::from(format!(
            "\"account_data\":{acct_json},\"account_flags\":{flags_json}"
        ));
        json_cache.put(loc, Arc::clone(&combined));
        combined
    };

    out.clear();
    out.extend_from_slice(b"{\"result\":{");
    out.extend_from_slice(fragment.as_bytes());
    out.extend_from_slice(header_meta_json.as_bytes());
    out.extend_from_slice(b"}}");
    Some(Ok(()))
}

mod sign;
pub(crate) mod tx;

#[cfg(test)]
mod tests;

pub(crate) use sign::decode_xrpl_base58_seed;
#[cfg(test)]
#[allow(unused_imports)]
use sign::{ripple_path_find, ripple_path_find_from_snapshot, ED25519_SEED_PREFIX};
pub(crate) use sign::{sign_for_rpc, sign_rpc, wallet_propose_rpc};
#[cfg(test)]
#[allow(unused_imports)]
use tx::{
    account_tx, affected_accounts, format_ctid, format_ledger_tx_entry, format_tx_entry,
    format_tx_entry_versioned,
};
pub(crate) use tx::{
    account_tx_from_store, account_tx_from_store_with_bounds, apply_v2_payment_deliver_max,
    book_changes_from_store, format_ledger_tx_entry_versioned, format_ledger_with_txs,
    format_open_ledger_with_txs, ledger_with_txs_from_store, nft_history_from_store,
    parse_account_tx_range, parse_api_version, parse_transaction_entry_tx_hash,
    ripple_epoch_to_human, ripple_epoch_to_iso, transaction_entry_from_store,
    try_ledger_header_from_tip, try_ledger_with_txs_cached, try_tx_lookup_cached,
    tx_lookup_from_store, tx_lookup_validated_hashes, unix_secs_to_iso, RecentTxCache,
};

#[cfg(test)]
mod parity_tests {
    use super::*;
    use xrpl_codec::{serialize, STArray, TransactionType};

    #[test]
    fn ctid_decode_and_mutual_exclusion_and_ledger_range() {
        let ctid = format_ctid(12345, 7, 42).unwrap();
        assert_eq!(decode_ctid(&ctid), Some((12345, 7, 42)));
        assert_eq!(decode_ctid("B000000100000000"), None);
        assert_eq!(decode_ctid("C000"), None);

        let err = parse_tx_lookup_params(&json!({
            "transaction": Hash256::ZERO.to_string(),
            "ctid": ctid,
        }))
        .err()
        .unwrap();
        assert_eq!(err.error, "invalidParams");

        let err = parse_tx_lookup_params(&json!({
            "transaction": Hash256::ZERO.to_string(),
            "min_ledger": 100,
            "max_ledger": 50,
        }))
        .err()
        .unwrap();
        assert_eq!(err.error, "invalidLgrRange");

        let err = parse_tx_lookup_params(&json!({
            "transaction": Hash256::ZERO.to_string(),
            "min_ledger": 1,
            "max_ledger": 2000,
        }))
        .err()
        .unwrap();
        assert_eq!(err.error, "excessiveLgrRange");
    }

    #[test]
    fn ledger_entry_shortcuts_mutual_exclusion_and_type_check() {
        let acct = AccountId([7u8; 20]);
        let acct2 = AccountId([8u8; 20]);
        let addr = acct.to_base58();
        let addr2 = acct2.to_base58();

        // Mutual exclusion
        let err = resolve_ledger_entry_key(&json!({
            "account": addr,
            "amendments": true,
        }))
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // All shortcuts resolve to expected Keylet & LedgerEntryType
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "account": addr })).unwrap(),
            (
                Keylet::account(&acct).key,
                Some(LedgerEntryType::AccountRoot)
            )
        );
        assert_eq!(
            resolve_ledger_entry_key(
                &json!({ "state": { "accounts": [addr, addr2], "currency": "USD" } })
            )
            .unwrap(),
            (
                Keylet::ripple_state(&acct, &acct2, &parse_currency("USD").unwrap()).key,
                Some(LedgerEntryType::RippleState)
            )
        );
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "check": { "account": addr, "seq": 5 } })).unwrap(),
            (
                Keylet::check_entry(&acct, 5).key,
                Some(LedgerEntryType::Check)
            )
        );
        assert_eq!(
            resolve_ledger_entry_key(
                &json!({ "payment_channel": { "account": addr, "destination": addr2, "seq": 9 } })
            )
            .unwrap(),
            (
                Keylet::paychan(&acct, &acct2, 9).key,
                Some(LedgerEntryType::PayChannel)
            )
        );
        assert_eq!(
            resolve_ledger_entry_key(
                &json!({ "deposit_preauth": { "owner": addr, "authorized": addr2 } })
            )
            .unwrap(),
            (
                Keylet::deposit_preauth(&acct, &acct2).key,
                Some(LedgerEntryType::DepositPreauth)
            )
        );
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "directory": { "owner": addr, "sub_index": 2 } }))
                .unwrap(),
            (
                Keylet::page(Keylet::owner_dir(&acct).key, 2).key,
                Some(LedgerEntryType::DirectoryNode)
            )
        );
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "nft_offer": { "owner": addr, "seq": 3 } })).unwrap(),
            (
                Keylet::nftoken_offer(&acct, 3).key,
                Some(LedgerEntryType::NFTokenOffer)
            )
        );
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "did": addr })).unwrap(),
            (Keylet::did(&acct).key, Some(LedgerEntryType::DID))
        );
        assert_eq!(
            resolve_ledger_entry_key(
                &json!({ "oracle": { "account": addr, "oracle_document_id": 11 } })
            )
            .unwrap(),
            (Keylet::oracle(&acct, 11).key, Some(LedgerEntryType::Oracle))
        );
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "credential": { "subject": addr, "issuer": addr2, "credential_type": "4B5943" } })).unwrap(),
            (Keylet::credential(&acct, &acct2, b"KYC").key, Some(LedgerEntryType::Credential))
        );
        let mpt_id = Keylet::make_mpt_id(42, &acct);
        let mpt_hex = hex::encode_upper(mpt_id);
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "mpt_issuance": mpt_hex })).unwrap(),
            (
                Keylet::mptoken_issuance(&mpt_id).key,
                Some(LedgerEntryType::MPTokenIssuance)
            )
        );
        assert_eq!(
            resolve_ledger_entry_key(
                &json!({ "mptoken": { "mpt_issuance_id": mpt_hex, "account": addr2 } })
            )
            .unwrap(),
            (
                Keylet::mptoken(&Keylet::mptoken_issuance(&mpt_id).key, &acct2).key,
                Some(LedgerEntryType::MPToken)
            )
        );
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "amendments": true })).unwrap(),
            (Keylet::amendments().key, Some(LedgerEntryType::Amendments))
        );
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "fee_settings": true })).unwrap(),
            (Keylet::fees().key, Some(LedgerEntryType::FeeSettings))
        );
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "ledger_hashes": true })).unwrap(),
            (Keylet::skip_list().key, Some(LedgerEntryType::LedgerHashes))
        );
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "ledger_hashes": 65536 })).unwrap(),
            (Keylet::skip(65536).key, Some(LedgerEntryType::LedgerHashes))
        );
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "negative_unl": true })).unwrap(),
            (
                Keylet::negative_unl().key,
                Some(LedgerEntryType::NegativeUnl)
            )
        );
        assert_eq!(
            resolve_ledger_entry_key(&json!({ "signer_list": { "account": addr } })).unwrap(),
            (
                Keylet::signers(&acct).key,
                Some(LedgerEntryType::SignerList)
            )
        );

        // unexpectedLedgerType check when fetched SLE mismatches requested shortcut
        let mut acct_sle = STObject::new();
        acct_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_sle.set_account(sf::ACCOUNT, acct).unwrap();
        let raw = serialize(&acct_sle).unwrap();
        let mut state_map = SHAMap::new(SHAMapKind::State);
        state_map.put(Keylet::account(&acct).key.0, raw).unwrap();
        let snap = LedgerSnapshot {
            header: LedgerHeader::default(),
            state_map,
            tx_map: SHAMap::new(SHAMapKind::TransactionWithMeta),
        };
        let err = ledger_entry(
            &snap,
            &json!({ "offer": Keylet::account(&acct).key.to_string() }),
        )
        .unwrap_err();
        assert_eq!(err.error, "unexpectedLedgerType");
        assert_eq!(err.code, Some(99));
    }

    #[test]
    fn ledger_data_limits_type_filter_and_binary_header() {
        let acct = AccountId([1u8; 20]);
        let mut acct_sle = STObject::new();
        acct_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_sle.set_account(sf::ACCOUNT, acct).unwrap();

        let mut fee_sle = STObject::new();
        fee_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::FeeSettings.as_u16())
            .unwrap();

        let mut state_map = SHAMap::new(SHAMapKind::State);
        state_map
            .put(Keylet::account(&acct).key.0, serialize(&acct_sle).unwrap())
            .unwrap();
        state_map
            .put(Keylet::fees().key.0, serialize(&fee_sle).unwrap())
            .unwrap();
        let snap = LedgerSnapshot {
            header: LedgerHeader {
                ledger_seq: 10,
                validated: true,
                ..LedgerHeader::default()
            },
            state_map,
            tx_map: SHAMap::new(SHAMapKind::TransactionWithMeta),
        };

        // Limit clamps: 2048 binary, 256 JSON
        assert_eq!(
            parse_ledger_data_params(&json!({"binary": true, "limit": 5000}))
                .unwrap()
                .1,
            2048
        );
        assert_eq!(
            parse_ledger_data_params(&json!({"binary": false, "limit": 5000}))
                .unwrap()
                .1,
            256
        );

        // Type filter + binary header
        let res = ledger_data(&snap, &json!({"binary": true, "type": "fee_settings"})).unwrap();
        assert_eq!(res["ledger"]["closed"], json!(true));
        assert_eq!(
            res["ledger"]["ledger_data"].as_str().unwrap().len(),
            118 * 2
        );
        assert_eq!(res["state"].as_array().unwrap().len(), 1);
        assert_eq!(res["state"][0]["index"], Keylet::fees().key.to_string());
    }

    #[test]
    fn synthetic_meta_fields_nft_offer_and_mpt() {
        // 1. NFTokenMint -> nftoken_id
        let nft_id = Hash256([0xAB; 32]);
        let mut nft_inner = STObject::new();
        nft_inner.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
        let mut nfts = STArray::new();
        nfts.push(sf::NFTOKEN, nft_inner).unwrap();
        let mut nf = STObject::new();
        nf.set_array(sf::NFTOKENS, nfts).unwrap();
        let mut created = STObject::new();
        created
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage.as_u16())
            .unwrap();
        created.set_object(sf::NEW_FIELDS, nf).unwrap();
        let mut affected = STArray::new();
        affected.push(sf::CREATED_NODE, created).unwrap();
        let mut meta = STObject::new();
        meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        meta.set_array(sf::AFFECTED_NODES, affected).unwrap();

        let mut tx_obj = STObject::new();
        tx_obj
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::NFTokenMint.as_u16())
            .unwrap();
        let mut tx_json = stobject_to_json(&tx_obj).unwrap();
        let mut meta_json = stobject_to_json(&meta).unwrap();
        tx::inject_delivered_amount(&tx_obj, &meta, &mut tx_json, &mut meta_json, 100, 100);
        assert_eq!(meta_json["nftoken_id"], nft_id.to_string());

        // 2. NFTokenCreateOffer -> offer_id
        let offer_id = Hash256([0xCD; 32]);
        let mut created_offer = STObject::new();
        created_offer
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::NFTokenOffer.as_u16(),
            )
            .unwrap();
        created_offer.set_h256(sf::LEDGER_INDEX, offer_id).unwrap();
        let mut aff2 = STArray::new();
        aff2.push(sf::CREATED_NODE, created_offer).unwrap();
        let mut meta2 = STObject::new();
        meta2.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        meta2.set_array(sf::AFFECTED_NODES, aff2).unwrap();
        let mut tx2 = STObject::new();
        tx2.set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::NFTokenCreateOffer.as_u16(),
        )
        .unwrap();
        let mut tx2_json = stobject_to_json(&tx2).unwrap();
        let mut meta2_json = stobject_to_json(&meta2).unwrap();
        tx::inject_delivered_amount(&tx2, &meta2, &mut tx2_json, &mut meta2_json, 100, 100);
        assert_eq!(meta2_json["offer_id"], offer_id.to_string());

        // 3. MPTokenIssuanceCreate -> mpt_issuance_id
        let issuer = AccountId([0x33; 20]);
        let mut mpt_nf = STObject::new();
        mpt_nf.set_u32(sf::SEQUENCE, 77).unwrap();
        mpt_nf.set_account(sf::ISSUER, issuer).unwrap();
        let mut created_mpt = STObject::new();
        created_mpt
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::MPTokenIssuance.as_u16(),
            )
            .unwrap();
        created_mpt.set_object(sf::NEW_FIELDS, mpt_nf).unwrap();
        let mut aff3 = STArray::new();
        aff3.push(sf::CREATED_NODE, created_mpt).unwrap();
        let mut meta3 = STObject::new();
        meta3.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        meta3.set_array(sf::AFFECTED_NODES, aff3).unwrap();
        let mut tx3 = STObject::new();
        tx3.set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::MPTokenIssuanceCreate.as_u16(),
        )
        .unwrap();
        let mut tx3_json = stobject_to_json(&tx3).unwrap();
        let mut meta3_json = stobject_to_json(&meta3).unwrap();
        tx::inject_delivered_amount(&tx3, &meta3, &mut tx3_json, &mut meta3_json, 100, 100);
        assert_eq!(
            meta3_json["mpt_issuance_id"],
            hex::encode_upper(Keylet::make_mpt_id(77, &issuer))
        );
    }

    #[test]
    fn account_objects_rejects_out_of_range_nftoken_page_marker() {
        let acct = AccountId([0x22; 20]);
        let other = AccountId([0x11; 20]);

        let mk_acct = |a: AccountId| {
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
                .unwrap();
            sle.set_account(sf::ACCOUNT, a).unwrap();
            serialize(&sle).unwrap()
        };
        let mk_nft_page = || {
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage.as_u16())
                .unwrap();
            sle.set_array(sf::NFTOKENS, STArray::new()).unwrap();
            serialize(&sle).unwrap()
        };

        let own_page = Keylet::nftoken_page_max(&acct).key;
        let foreign_page = Keylet::nftoken_page_max(&other).key;

        let mut state_map = SHAMap::new(SHAMapKind::State);
        state_map
            .put(Keylet::account(&acct).key.0, mk_acct(acct))
            .unwrap();
        state_map
            .put(Keylet::account(&other).key.0, mk_acct(other))
            .unwrap();
        state_map.put(own_page.0, mk_nft_page()).unwrap();
        state_map.put(foreign_page.0, mk_nft_page()).unwrap();

        let snap = LedgerSnapshot {
            header: LedgerHeader {
                ledger_seq: 100,
                validated: true,
                ..LedgerHeader::default()
            },
            state_map,
            tx_map: SHAMap::new(SHAMapKind::TransactionWithMeta),
        };

        // Forged marker pointing at another account's NFTokenPage must be rejected.
        let forged_marker = format!(
            "{},{}",
            hex::encode_upper(Hash256::ZERO.as_bytes()),
            hex::encode_upper(foreign_page.as_bytes()),
        );
        let err = account_objects(
            &snap,
            &json!({
                "account": acct.to_base58(),
                "marker": forged_marker,
            }),
        )
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // Above max_key must also be rejected.
        let above_marker = format!(
            "{},{}",
            hex::encode_upper(Hash256::ZERO.as_bytes()),
            hex::encode_upper([0xFFu8; 32]),
        );
        let err_above = account_objects(
            &snap,
            &json!({
                "account": acct.to_base58(),
                "marker": above_marker,
            }),
        )
        .unwrap_err();
        assert_eq!(err_above.error, "invalidParams");

        // In-range marker for the account's own NFTokenPage succeeds.
        let valid_marker = format!(
            "{},{}",
            hex::encode_upper(Hash256::ZERO.as_bytes()),
            hex::encode_upper(own_page.as_bytes()),
        );
        let res = account_objects(
            &snap,
            &json!({
                "account": acct.to_base58(),
                "marker": valid_marker,
            }),
        )
        .unwrap();
        let objs = res["account_objects"].as_array().unwrap();
        assert_eq!(objs.len(), 1);
        assert_eq!(objs[0]["index"], hex::encode_upper(own_page.as_bytes()));
    }

    #[test]
    fn ledger_data_scan_gate_rejects_when_saturated() {
        let snap = LedgerSnapshot {
            header: LedgerHeader {
                ledger_seq: 10,
                validated: true,
                ..LedgerHeader::default()
            },
            state_map: SHAMap::new(SHAMapKind::State),
            tx_map: SHAMap::new(SHAMapKind::TransactionWithMeta),
        };
        let gate = LedgerDataScanGate::new();
        let mut permits = Vec::new();
        while let Ok(p) = gate.try_acquire(MAX_CONCURRENT_LEDGER_DATA_SCANS) {
            permits.push(p);
        }
        assert_eq!(permits.len(), MAX_CONCURRENT_LEDGER_DATA_SCANS);
        let err = ledger_data_with_gate(
            &snap,
            &json!({"binary": true, "limit": 2048}),
            &gate,
            MAX_CONCURRENT_LEDGER_DATA_SCANS,
        )
        .unwrap_err();
        assert_eq!(err.error, "tooBusy");
        assert_eq!(err.code, Some(9));

        drop(permits);
        let ok = ledger_data_with_gate(
            &snap,
            &json!({"binary": true, "limit": 10}),
            &gate,
            MAX_CONCURRENT_LEDGER_DATA_SCANS,
        )
        .unwrap();
        assert_eq!(ok["status"], "success");
    }

    #[test]
    fn account_lines_from_snapshot_acquires_gateway_scan_gate() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl-acct-lines-gate-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = crate::config::ValidatorConfig::default_for_standalone();
        cfg.database_path = dir.clone();
        cfg.resolved_node_db_path = dir.join("nudb");
        let mgr = crate::ledger_store::LedgerManager::open_or_init(&cfg).unwrap();
        let (header, snap) = mgr.validated_state_snapshot().expect("bonneville snapshot");

        // Use a local gate so saturating permits cannot cause spurious `tooBusy`
        // failures in parallel tests sharing the process-wide gateway scan gate.
        let local_gate = LedgerDataScanGate::new();
        let permit = local_gate.try_acquire(1).unwrap();

        let err = account_lines_from_snapshot_with_permit(
            &header,
            &snap,
            true,
            &json!({
                "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "limit": 200,
            }),
            || local_gate.try_acquire(1),
        )
        .unwrap_err();
        assert_eq!(err.error, "tooBusy");
        assert_eq!(err.code, Some(9));

        drop(permit);
        let ok = account_lines_from_snapshot_with_permit(
            &header,
            &snap,
            true,
            &json!({
                "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "limit": 200,
            }),
            || local_gate.try_acquire(1),
        )
        .unwrap();
        assert_eq!(ok["status"], "success");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
