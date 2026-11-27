//! Field ID header codec and complete `rippled` `SField` registry.
//!
//! Includes all 343 wire `SField` definitions from `rippled`'s `sfields.macro`,
//! canonical 1/2/3-byte field ID header encoding/decoding, canonical sort keys
//! (`(type_code << 16) | field_code`), `is_signing` flags (all 7 `kNotSigning` fields),
//! and `base10_json` flags (all 5 `kSmdBaseTen` UInt64 fields).

use core::cmp::Ordering;
use core::hash::{Hash, Hasher};

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use crate::error::CodecError;
use crate::types::STType;

/// Wire marker terminating nested `STI_OBJECT` values and `STArray` elements (`(14, 1)`).
pub const OBJECT_END_MARKER: u8 = 0xE1;

/// Wire marker terminating `STI_ARRAY` containers (`(15, 1)`).
pub const ARRAY_END_MARKER: u8 = 0xF1;

/// Descriptor for a canonical XRPL serialized field (`SField`).
#[derive(Debug, Clone, Copy)]
pub struct SField {
    /// Serialized type identifier (`STI_*`).
    pub st_type: STType,
    /// Field identifier code within `st_type` (`1..=255` on the wire).
    pub field_code: u16,
    /// Canonical JSON / `rippled` field name.
    pub name: &'static str,
    /// Whether this field is included in signing serialization (`true` unless `kNotSigning`).
    pub is_signing: bool,
    /// Whether this `UInt64` field renders as base-10 decimal in JSON (`kSmdBaseTen`).
    pub base10_json: bool,
}

impl SField {
    /// Returns the canonical `rippled` sort key `(type_code << 16) | field_code`.
    #[must_use]
    pub const fn sort_key(&self) -> u32 {
        ((self.st_type as u32) << 16) | (self.field_code as u32)
    }

    /// Returns `true` if this field is serialized on the wire (`field_code < 256`).
    #[must_use]
    pub const fn is_serialized(&self) -> bool {
        self.field_code > 0 && self.field_code < 256
    }

    /// Returns `true` if this field should be included when serializing with `with_signing_fields`.
    #[must_use]
    pub const fn should_include(&self, with_signing_fields: bool) -> bool {
        self.is_serialized() && (with_signing_fields || self.is_signing)
    }

    /// Encodes this field's 1, 2, or 3-byte field ID header into `out`.
    pub fn encode_header(&self, out: &mut Vec<u8>) -> Result<(), CodecError> {
        let type_code = self.st_type as u16;
        if type_code == 0 || type_code > 255 || self.field_code == 0 || self.field_code > 255 {
            return Err(CodecError::NonSerializedField(self.name));
        }
        encode_raw_header(type_code as u8, self.field_code as u8, out)
    }

    /// Looks up a wire `SField` by `(type_code, field_code)` in O(log n) time.
    #[must_use]
    pub fn from_id(type_code: u16, field_code: u16) -> Option<&'static SField> {
        let target = (u32::from(type_code) << 16) | u32::from(field_code);
        ALL_FIELDS
            .binary_search_by_key(&target, SField::sort_key)
            .ok()
            .map(|idx| &ALL_FIELDS[idx])
    }

    /// Looks up a wire `SField` by canonical JSON field name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<&'static SField> {
        ALL_FIELDS.iter().find(|f| f.name == name)
    }
}

impl PartialEq for SField {
    fn eq(&self, other: &Self) -> bool {
        self.sort_key() == other.sort_key()
    }
}

impl Eq for SField {}

impl Hash for SField {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.sort_key().hash(state);
    }
}

impl Ord for SField {
    fn cmp(&self, other: &Self) -> Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for SField {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Serialize for SField {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name)
    }
}

impl<'de> Deserialize<'de> for SField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        SField::from_name(&name)
            .copied()
            .ok_or_else(|| de::Error::custom(format!("unknown SField: {name}")))
    }
}

/// Encodes a raw `(type_code, field_code)` pair (`1..=255` each) into canonical 1/2/3-byte wire form.
pub fn encode_raw_header(
    type_code: u8,
    field_code: u8,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    if type_code == 0 || field_code == 0 {
        return Err(CodecError::InvalidFieldHeader {
            type_code,
            field_code,
        });
    }
    match (type_code < 16, field_code < 16) {
        (true, true) => out.push((type_code << 4) | field_code),
        (false, true) => {
            out.push(field_code);
            out.push(type_code);
        }
        (true, false) => {
            out.push(type_code << 4);
            out.push(field_code);
        }
        (false, false) => {
            out.push(0x00);
            out.push(type_code);
            out.push(field_code);
        }
    }
    Ok(())
}

/// Decodes a canonical 1/2/3-byte field ID header from `input`.
///
/// Rejects truncated headers, `(0, 0)`, and non-canonical `< 16` values in uncommon slots
/// (matching `rippled`'s `SerialIter::getFieldID`).
pub fn decode_header(input: &mut &[u8]) -> Result<(u16, u16), CodecError> {
    let b0 = *input.first().ok_or(CodecError::UnexpectedEof)?;
    *input = &input[1..];

    let mut type_code = b0 >> 4;
    let mut field_code = b0 & 0x0F;

    if type_code == 0 {
        let next = *input.first().ok_or(CodecError::UnexpectedEof)?;
        *input = &input[1..];
        if next < 16 {
            return Err(CodecError::InvalidFieldHeader {
                type_code: next,
                field_code,
            });
        }
        type_code = next;
    }

    if field_code == 0 {
        let next = *input.first().ok_or(CodecError::UnexpectedEof)?;
        *input = &input[1..];
        if next < 16 {
            return Err(CodecError::InvalidFieldHeader {
                type_code,
                field_code: next,
            });
        }
        field_code = next;
    }

    Ok((u16::from(type_code), u16::from(field_code)))
}

macro_rules! define_sfields {
    (
        $(
            ($const_name:ident, $st_type:ident, $code:literal, $name:literal, $signing:literal, $base10:literal)
        ),* $(,)?
    ) => {
        /// Canonical `SField` constants for all wire fields in `rippled`'s `sfields.macro`.
        pub mod sf {
            use super::SField;
            use crate::types::STType;

            $(
                #[doc = concat!("`", $name, "` (`", stringify!($st_type), "`, field code `", stringify!($code), "`).")]
                pub const $const_name: SField = SField {
                    st_type: STType::$st_type,
                    field_code: $code,
                    name: $name,
                    is_signing: $signing,
                    base10_json: $base10,
                };
            )*
        }

        /// Complete table of all 343 wire `SField`s sorted strictly ascending by `SField::sort_key()`.
        pub static ALL_FIELDS: &[SField] = &[
            $(
                sf::$const_name,
            )*
        ];
    };
}

// Sorted strictly ascending by ((STType as u32) << 16) | field_code.
define_sfields! {
    // STI_UINT16 = 1
    (LEDGER_ENTRY_TYPE, UInt16, 1, "LedgerEntryType", true, false),
    (TRANSACTION_TYPE, UInt16, 2, "TransactionType", true, false),
    (SIGNER_WEIGHT, UInt16, 3, "SignerWeight", true, false),
    (TRANSFER_FEE, UInt16, 4, "TransferFee", true, false),
    (TRADING_FEE, UInt16, 5, "TradingFee", true, false),
    (DISCOUNTED_FEE, UInt16, 6, "DiscountedFee", true, false),
    (VERSION, UInt16, 16, "Version", true, false),
    (LEDGER_FIX_TYPE, UInt16, 21, "LedgerFixType", true, false),
    (MANAGEMENT_FEE_RATE, UInt16, 22, "ManagementFeeRate", true, false),

    // STI_UINT32 = 2
    (NETWORK_ID, UInt32, 1, "NetworkID", true, false),
    (FLAGS, UInt32, 2, "Flags", true, false),
    (SOURCE_TAG, UInt32, 3, "SourceTag", true, false),
    (SEQUENCE, UInt32, 4, "Sequence", true, false),
    (PREVIOUS_TXN_LGR_SEQ, UInt32, 5, "PreviousTxnLgrSeq", true, false),
    (LEDGER_SEQUENCE, UInt32, 6, "LedgerSequence", true, false),
    (CLOSE_TIME, UInt32, 7, "CloseTime", true, false),
    (PARENT_CLOSE_TIME, UInt32, 8, "ParentCloseTime", true, false),
    (SIGNING_TIME, UInt32, 9, "SigningTime", true, false),
    (EXPIRATION, UInt32, 10, "Expiration", true, false),
    (TRANSFER_RATE, UInt32, 11, "TransferRate", true, false),
    (WALLET_SIZE, UInt32, 12, "WalletSize", true, false),
    (OWNER_COUNT, UInt32, 13, "OwnerCount", true, false),
    (DESTINATION_TAG, UInt32, 14, "DestinationTag", true, false),
    (LAST_UPDATE_TIME, UInt32, 15, "LastUpdateTime", true, false),
    (HIGH_QUALITY_IN, UInt32, 16, "HighQualityIn", true, false),
    (HIGH_QUALITY_OUT, UInt32, 17, "HighQualityOut", true, false),
    (LOW_QUALITY_IN, UInt32, 18, "LowQualityIn", true, false),
    (LOW_QUALITY_OUT, UInt32, 19, "LowQualityOut", true, false),
    (QUALITY_IN, UInt32, 20, "QualityIn", true, false),
    (QUALITY_OUT, UInt32, 21, "QualityOut", true, false),
    (STAMP_ESCROW, UInt32, 22, "StampEscrow", true, false),
    (BOND_AMOUNT, UInt32, 23, "BondAmount", true, false),
    (LOAD_FEE, UInt32, 24, "LoadFee", true, false),
    (OFFER_SEQUENCE, UInt32, 25, "OfferSequence", true, false),
    (FIRST_LEDGER_SEQUENCE, UInt32, 26, "FirstLedgerSequence", true, false),
    (LAST_LEDGER_SEQUENCE, UInt32, 27, "LastLedgerSequence", true, false),
    (TRANSACTION_INDEX, UInt32, 28, "TransactionIndex", true, false),
    (OPERATION_LIMIT, UInt32, 29, "OperationLimit", true, false),
    (REFERENCE_FEE_UNITS, UInt32, 30, "ReferenceFeeUnits", true, false),
    (RESERVE_BASE, UInt32, 31, "ReserveBase", true, false),
    (RESERVE_INCREMENT, UInt32, 32, "ReserveIncrement", true, false),
    (SET_FLAG, UInt32, 33, "SetFlag", true, false),
    (CLEAR_FLAG, UInt32, 34, "ClearFlag", true, false),
    (SIGNER_QUORUM, UInt32, 35, "SignerQuorum", true, false),
    (CANCEL_AFTER, UInt32, 36, "CancelAfter", true, false),
    (FINISH_AFTER, UInt32, 37, "FinishAfter", true, false),
    (SIGNER_LIST_ID, UInt32, 38, "SignerListID", true, false),
    (SETTLE_DELAY, UInt32, 39, "SettleDelay", true, false),
    (TICKET_COUNT, UInt32, 40, "TicketCount", true, false),
    (TICKET_SEQUENCE, UInt32, 41, "TicketSequence", true, false),
    (NFTOKEN_TAXON, UInt32, 42, "NFTokenTaxon", true, false),
    (MINTED_NFTOKENS, UInt32, 43, "MintedNFTokens", true, false),
    (BURNED_NFTOKENS, UInt32, 44, "BurnedNFTokens", true, false),
    (VOTE_WEIGHT, UInt32, 48, "VoteWeight", true, false),
    (FIRST_NFTOKEN_SEQUENCE, UInt32, 50, "FirstNFTokenSequence", true, false),
    (ORACLE_DOCUMENT_ID, UInt32, 51, "OracleDocumentID", true, false),
    (PERMISSION_VALUE, UInt32, 52, "PermissionValue", true, false),
    (IMMUTABLE_FLAGS, UInt32, 53, "ImmutableFlags", true, false),
    (START_DATE, UInt32, 54, "StartDate", true, false),
    (PAYMENT_INTERVAL, UInt32, 55, "PaymentInterval", true, false),
    (GRACE_PERIOD, UInt32, 56, "GracePeriod", true, false),
    (PREVIOUS_PAYMENT_DUE_DATE, UInt32, 57, "PreviousPaymentDueDate", true, false),
    (NEXT_PAYMENT_DUE_DATE, UInt32, 58, "NextPaymentDueDate", true, false),
    (PAYMENT_REMAINING, UInt32, 59, "PaymentRemaining", true, false),
    (PAYMENT_TOTAL, UInt32, 60, "PaymentTotal", true, false),
    (LOAN_SEQUENCE, UInt32, 61, "LoanSequence", true, false),
    (COVER_RATE_MINIMUM, UInt32, 62, "CoverRateMinimum", true, false),
    (COVER_RATE_LIQUIDATION, UInt32, 63, "CoverRateLiquidation", true, false),
    (OVERPAYMENT_FEE, UInt32, 64, "OverpaymentFee", true, false),
    (INTEREST_RATE, UInt32, 65, "InterestRate", true, false),
    (LATE_INTEREST_RATE, UInt32, 66, "LateInterestRate", true, false),
    (CLOSE_INTEREST_RATE, UInt32, 67, "CloseInterestRate", true, false),
    (OVERPAYMENT_INTEREST_RATE, UInt32, 68, "OverpaymentInterestRate", true, false),
    (CONFIDENTIAL_BALANCE_VERSION, UInt32, 69, "ConfidentialBalanceVersion", true, false),
    (SPONSORED_OWNER_COUNT, UInt32, 70, "SponsoredOwnerCount", true, false),
    (SPONSORING_OWNER_COUNT, UInt32, 71, "SponsoringOwnerCount", true, false),
    (SPONSORING_ACCOUNT_COUNT, UInt32, 72, "SponsoringAccountCount", true, false),
    (REMAINING_OWNER_COUNT, UInt32, 73, "RemainingOwnerCount", true, false),
    (SPONSOR_FLAGS, UInt32, 74, "SponsorFlags", true, false),
    (SUBSCRIPTION_DATE, UInt32, 75, "SubscriptionDate", true, false),
    (REDEMPTION_DATE, UInt32, 76, "RedemptionDate", true, false),
    (ISSUER_KEY_EPOCH, UInt32, 77, "IssuerKeyEpoch", true, false),
    (AUDITOR_KEY_EPOCH, UInt32, 78, "AuditorKeyEpoch", true, false),
    (ISSUER_KEY_MIRROR_EPOCH, UInt32, 79, "IssuerKeyMirrorEpoch", true, false),
    (AUDITOR_KEY_MIRROR_EPOCH, UInt32, 80, "AuditorKeyMirrorEpoch", true, false),
    (GAS_LIMIT, UInt32, 81, "GasLimit", true, false),
    (BYTECODE_SIZE_LIMIT, UInt32, 82, "BytecodeSizeLimit", true, false),
    (GAS_PRICE, UInt32, 83, "GasPrice", true, false),
    (GAS, UInt32, 84, "Gas", true, false),
    (GAS_USED, UInt32, 85, "GasUsed", true, false),

    // STI_UINT64 = 3
    (INDEX_NEXT, UInt64, 1, "IndexNext", true, false),
    (INDEX_PREVIOUS, UInt64, 2, "IndexPrevious", true, false),
    (BOOK_NODE, UInt64, 3, "BookNode", true, false),
    (OWNER_NODE, UInt64, 4, "OwnerNode", true, false),
    (BASE_FEE, UInt64, 5, "BaseFee", true, false),
    (EXCHANGE_RATE, UInt64, 6, "ExchangeRate", true, false),
    (LOW_NODE, UInt64, 7, "LowNode", true, false),
    (HIGH_NODE, UInt64, 8, "HighNode", true, false),
    (DESTINATION_NODE, UInt64, 9, "DestinationNode", true, false),
    (COOKIE, UInt64, 10, "Cookie", true, false),
    (SERVER_VERSION, UInt64, 11, "ServerVersion", true, false),
    (NFTOKEN_OFFER_NODE, UInt64, 12, "NFTokenOfferNode", true, false),
    (EMIT_BURDEN, UInt64, 13, "EmitBurden", true, false),
    (REFERENCE_COUNT, UInt64, 19, "ReferenceCount", true, false),
    (ASSET_PRICE, UInt64, 23, "AssetPrice", true, false),
    (MAXIMUM_AMOUNT, UInt64, 24, "MaximumAmount", true, true),
    (OUTSTANDING_AMOUNT, UInt64, 25, "OutstandingAmount", true, true),
    (MPT_AMOUNT, UInt64, 26, "MPTAmount", true, true),
    (ISSUER_NODE, UInt64, 27, "IssuerNode", true, false),
    (SUBJECT_NODE, UInt64, 28, "SubjectNode", true, false),
    (LOCKED_AMOUNT, UInt64, 29, "LockedAmount", true, true),
    (VAULT_NODE, UInt64, 30, "VaultNode", true, false),
    (LOAN_BROKER_NODE, UInt64, 31, "LoanBrokerNode", true, false),
    (CONFIDENTIAL_OUTSTANDING_AMOUNT, UInt64, 32, "ConfidentialOutstandingAmount", true, true),
    (SPONSEE_NODE, UInt64, 33, "SponseeNode", true, false),

    // STI_UINT128 = 4
    (EMAIL_HASH, Hash128, 1, "EmailHash", true, false),

    // STI_UINT256 = 5
    (LEDGER_HASH, Hash256, 1, "LedgerHash", true, false),
    (PARENT_HASH, Hash256, 2, "ParentHash", true, false),
    (TRANSACTION_HASH, Hash256, 3, "TransactionHash", true, false),
    (ACCOUNT_HASH, Hash256, 4, "AccountHash", true, false),
    (PREVIOUS_TXN_ID, Hash256, 5, "PreviousTxnID", true, false),
    (LEDGER_INDEX, Hash256, 6, "LedgerIndex", true, false),
    (WALLET_LOCATOR, Hash256, 7, "WalletLocator", true, false),
    (ROOT_INDEX, Hash256, 8, "RootIndex", true, false),
    (ACCOUNT_TXN_ID, Hash256, 9, "AccountTxnID", true, false),
    (NFTOKEN_ID, Hash256, 10, "NFTokenID", true, false),
    (EMIT_PARENT_TXN_ID, Hash256, 11, "EmitParentTxnID", true, false),
    (EMIT_NONCE, Hash256, 12, "EmitNonce", true, false),
    (EMIT_HOOK_HASH, Hash256, 13, "EmitHookHash", true, false),
    (AMMID, Hash256, 14, "AMMID", true, false),
    (BOOK_DIRECTORY, Hash256, 16, "BookDirectory", true, false),
    (INVOICE_ID, Hash256, 17, "InvoiceID", true, false),
    (NICKNAME, Hash256, 18, "Nickname", true, false),
    (AMENDMENT, Hash256, 19, "Amendment", true, false),
    (DIGEST, Hash256, 21, "Digest", true, false),
    (CHANNEL, Hash256, 22, "Channel", true, false),
    (CONSENSUS_HASH, Hash256, 23, "ConsensusHash", true, false),
    (CHECK_ID, Hash256, 24, "CheckID", true, false),
    (VALIDATED_HASH, Hash256, 25, "ValidatedHash", true, false),
    (PREVIOUS_PAGE_MIN, Hash256, 26, "PreviousPageMin", true, false),
    (NEXT_PAGE_MIN, Hash256, 27, "NextPageMin", true, false),
    (NFTOKEN_BUY_OFFER, Hash256, 28, "NFTokenBuyOffer", true, false),
    (NFTOKEN_SELL_OFFER, Hash256, 29, "NFTokenSellOffer", true, false),
    (DOMAIN_ID, Hash256, 34, "DomainID", true, false),
    (VAULT_ID, Hash256, 35, "VaultID", true, false),
    (PARENT_BATCH_ID, Hash256, 36, "ParentBatchID", true, false),
    (LOAN_BROKER_ID, Hash256, 37, "LoanBrokerID", true, false),
    (LOAN_ID, Hash256, 38, "LoanID", true, false),
    (REFERENCE_HOLDING, Hash256, 39, "ReferenceHolding", true, false),
    (BLINDING_FACTOR, Hash256, 40, "BlindingFactor", true, false),
    (OBJECT_ID, Hash256, 41, "ObjectID", true, false),
    (PROPOSAL_ID, Hash256, 42, "ProposalID", true, false),

    // STI_AMOUNT = 6
    (AMOUNT, Amount, 1, "Amount", true, false),
    (BALANCE, Amount, 2, "Balance", true, false),
    (LIMIT_AMOUNT, Amount, 3, "LimitAmount", true, false),
    (TAKER_PAYS, Amount, 4, "TakerPays", true, false),
    (TAKER_GETS, Amount, 5, "TakerGets", true, false),
    (LOW_LIMIT, Amount, 6, "LowLimit", true, false),
    (HIGH_LIMIT, Amount, 7, "HighLimit", true, false),
    (FEE, Amount, 8, "Fee", true, false),
    (SEND_MAX, Amount, 9, "SendMax", true, false),
    (DELIVER_MIN, Amount, 10, "DeliverMin", true, false),
    (AMOUNT2, Amount, 11, "Amount2", true, false),
    (BID_MIN, Amount, 12, "BidMin", true, false),
    (BID_MAX, Amount, 13, "BidMax", true, false),
    (MINIMUM_OFFER, Amount, 16, "MinimumOffer", true, false),
    (RIPPLE_ESCROW, Amount, 17, "RippleEscrow", true, false),
    (DELIVERED_AMOUNT, Amount, 18, "DeliveredAmount", true, false),
    (NFTOKEN_BROKER_FEE, Amount, 19, "NFTokenBrokerFee", true, false),
    (BASE_FEE_DROPS, Amount, 22, "BaseFeeDrops", true, false),
    (RESERVE_BASE_DROPS, Amount, 23, "ReserveBaseDrops", true, false),
    (RESERVE_INCREMENT_DROPS, Amount, 24, "ReserveIncrementDrops", true, false),
    (LP_TOKEN_OUT, Amount, 25, "LPTokenOut", true, false),
    (LP_TOKEN_IN, Amount, 26, "LPTokenIn", true, false),
    (E_PRICE, Amount, 27, "EPrice", true, false),
    (PRICE, Amount, 28, "Price", true, false),
    (LP_TOKEN_BALANCE, Amount, 31, "LPTokenBalance", true, false),
    (FEE_AMOUNT, Amount, 32, "FeeAmount", true, false),
    (MAX_FEE, Amount, 33, "MaxFee", true, false),
    (FEE_AMOUNT_DELTA, Amount, 34, "FeeAmountDelta", true, false),

    // STI_VL = 7
    (PUBLIC_KEY, Vl, 1, "PublicKey", true, false),
    (MESSAGE_KEY, Vl, 2, "MessageKey", true, false),
    (SIGNING_PUB_KEY, Vl, 3, "SigningPubKey", true, false),
    (TXN_SIGNATURE, Vl, 4, "TxnSignature", false, false),
    (URI, Vl, 5, "URI", true, false),
    (SIGNATURE, Vl, 6, "Signature", false, false),
    (DOMAIN, Vl, 7, "Domain", true, false),
    (FUND_CODE, Vl, 8, "FundCode", true, false),
    (REMOVE_CODE, Vl, 9, "RemoveCode", true, false),
    (EXPIRE_CODE, Vl, 10, "ExpireCode", true, false),
    (CREATE_CODE, Vl, 11, "CreateCode", true, false),
    (MEMO_TYPE, Vl, 12, "MemoType", true, false),
    (MEMO_DATA, Vl, 13, "MemoData", true, false),
    (MEMO_FORMAT, Vl, 14, "MemoFormat", true, false),
    (FULFILLMENT, Vl, 16, "Fulfillment", true, false),
    (CONDITION, Vl, 17, "Condition", true, false),
    (MASTER_SIGNATURE, Vl, 18, "MasterSignature", false, false),
    (UNL_MODIFY_VALIDATOR, Vl, 19, "UNLModifyValidator", true, false),
    (VALIDATOR_TO_DISABLE, Vl, 20, "ValidatorToDisable", true, false),
    (VALIDATOR_TO_RE_ENABLE, Vl, 21, "ValidatorToReEnable", true, false),
    (DID_DOCUMENT, Vl, 26, "DIDDocument", true, false),
    (DATA, Vl, 27, "Data", true, false),
    (ASSET_CLASS, Vl, 28, "AssetClass", true, false),
    (PROVIDER, Vl, 29, "Provider", true, false),
    (MPTOKEN_METADATA, Vl, 30, "MPTokenMetadata", true, false),
    (CREDENTIAL_TYPE, Vl, 31, "CredentialType", true, false),
    (CONFIDENTIAL_BALANCE_INBOX, Vl, 32, "ConfidentialBalanceInbox", true, false),
    (CONFIDENTIAL_BALANCE_SPENDING, Vl, 33, "ConfidentialBalanceSpending", true, false),
    (ISSUER_ENCRYPTED_BALANCE, Vl, 34, "IssuerEncryptedBalance", true, false),
    (ISSUER_ENCRYPTION_KEY, Vl, 35, "IssuerEncryptionKey", true, false),
    (HOLDER_ENCRYPTION_KEY, Vl, 36, "HolderEncryptionKey", true, false),
    (ZK_PROOF, Vl, 37, "ZKProof", true, false),
    (HOLDER_ENCRYPTED_AMOUNT, Vl, 38, "HolderEncryptedAmount", true, false),
    (ISSUER_ENCRYPTED_AMOUNT, Vl, 39, "IssuerEncryptedAmount", true, false),
    (SENDER_ENCRYPTED_AMOUNT, Vl, 40, "SenderEncryptedAmount", true, false),
    (DESTINATION_ENCRYPTED_AMOUNT, Vl, 41, "DestinationEncryptedAmount", true, false),
    (AUDITOR_ENCRYPTED_BALANCE, Vl, 42, "AuditorEncryptedBalance", true, false),
    (AUDITOR_ENCRYPTED_AMOUNT, Vl, 43, "AuditorEncryptedAmount", true, false),
    (AUDITOR_ENCRYPTION_KEY, Vl, 44, "AuditorEncryptionKey", true, false),
    (AMOUNT_COMMITMENT, Vl, 45, "AmountCommitment", true, false),
    (BALANCE_COMMITMENT, Vl, 46, "BalanceCommitment", true, false),
    (BYTECODE, Vl, 47, "Bytecode", true, false),
    (RECOVERY_KEY, Vl, 48, "RecoveryKey", true, false),
    (INITIAL_ISSUER_ENCRYPTION_KEY, Vl, 49, "InitialIssuerEncryptionKey", true, false),
    (ISSUER_MIRROR_ENCRYPTION_KEY, Vl, 50, "IssuerMirrorEncryptionKey", true, false),

    // STI_ACCOUNT = 8
    (ACCOUNT, Account, 1, "Account", true, false),
    (OWNER, Account, 2, "Owner", true, false),
    (DESTINATION, Account, 3, "Destination", true, false),
    (ISSUER, Account, 4, "Issuer", true, false),
    (AUTHORIZE, Account, 5, "Authorize", true, false),
    (UNAUTHORIZE, Account, 6, "Unauthorize", true, false),
    (REGULAR_KEY, Account, 8, "RegularKey", true, false),
    (NFTOKEN_MINTER, Account, 9, "NFTokenMinter", true, false),
    (EMIT_CALLBACK, Account, 10, "EmitCallback", true, false),
    (HOLDER, Account, 11, "Holder", true, false),
    (DELEGATE, Account, 12, "Delegate", true, false),
    (SUBJECT, Account, 24, "Subject", true, false),
    (BORROWER, Account, 25, "Borrower", true, false),
    (COUNTERPARTY, Account, 26, "Counterparty", true, false),
    (SPONSOR, Account, 27, "Sponsor", true, false),
    (HIGH_SPONSOR, Account, 28, "HighSponsor", true, false),
    (LOW_SPONSOR, Account, 29, "LowSponsor", true, false),
    (COUNTERPARTY_SPONSOR, Account, 30, "CounterpartySponsor", true, false),
    (SPONSEE, Account, 31, "Sponsee", true, false),
    (SIGNING_FOR, Account, 32, "SigningFor", true, false),

    // STI_NUMBER = 9
    (NUMBER, Number, 1, "Number", true, false),
    (ASSETS_AVAILABLE, Number, 2, "AssetsAvailable", true, false),
    (ASSETS_MAXIMUM, Number, 3, "AssetsMaximum", true, false),
    (ASSETS_TOTAL, Number, 4, "AssetsTotal", true, false),
    (LOSS_UNREALIZED, Number, 5, "LossUnrealized", true, false),
    (DEBT_TOTAL, Number, 6, "DebtTotal", true, false),
    (DEBT_MAXIMUM, Number, 7, "DebtMaximum", true, false),
    (COVER_AVAILABLE, Number, 8, "CoverAvailable", true, false),
    (LOAN_ORIGINATION_FEE, Number, 9, "LoanOriginationFee", true, false),
    (LOAN_SERVICE_FEE, Number, 10, "LoanServiceFee", true, false),
    (LATE_PAYMENT_FEE, Number, 11, "LatePaymentFee", true, false),
    (CLOSE_PAYMENT_FEE, Number, 12, "ClosePaymentFee", true, false),
    (PRINCIPAL_OUTSTANDING, Number, 13, "PrincipalOutstanding", true, false),
    (PRINCIPAL_REQUESTED, Number, 14, "PrincipalRequested", true, false),
    (TOTAL_VALUE_OUTSTANDING, Number, 15, "TotalValueOutstanding", true, false),
    (PERIODIC_PAYMENT, Number, 16, "PeriodicPayment", true, false),
    (MANAGEMENT_FEE_OUTSTANDING, Number, 17, "ManagementFeeOutstanding", true, false),
    (YIELD_UNREALIZED, Number, 18, "YieldUnrealized", true, false),
    (ASSETS_DEPLOYED, Number, 19, "AssetsDeployed", true, false),

    // STI_INT32 = 10
    (LOAN_SCALE, Int32, 1, "LoanScale", true, false),
    (REMAINING_OWNER_COUNT_DELTA, Int32, 2, "RemainingOwnerCountDelta", true, false),
    (VM_RETURN_CODE, Int32, 3, "VMReturnCode", true, false),

    // STI_OBJECT = 14
    (TRANSACTION_META_DATA, Object, 2, "TransactionMetaData", true, false),
    (CREATED_NODE, Object, 3, "CreatedNode", true, false),
    (DELETED_NODE, Object, 4, "DeletedNode", true, false),
    (MODIFIED_NODE, Object, 5, "ModifiedNode", true, false),
    (PREVIOUS_FIELDS, Object, 6, "PreviousFields", true, false),
    (FINAL_FIELDS, Object, 7, "FinalFields", true, false),
    (NEW_FIELDS, Object, 8, "NewFields", true, false),
    (TEMPLATE_ENTRY, Object, 9, "TemplateEntry", true, false),
    (MEMO, Object, 10, "Memo", true, false),
    (SIGNER_ENTRY, Object, 11, "SignerEntry", true, false),
    (NFTOKEN, Object, 12, "NFToken", true, false),
    (EMIT_DETAILS, Object, 13, "EmitDetails", true, false),
    (PERMISSION, Object, 15, "Permission", true, false),
    (SIGNER, Object, 16, "Signer", true, false),
    (MAJORITY, Object, 18, "Majority", true, false),
    (DISABLED_VALIDATOR, Object, 19, "DisabledValidator", true, false),
    (VOTE_ENTRY, Object, 25, "VoteEntry", true, false),
    (AUCTION_SLOT, Object, 26, "AuctionSlot", true, false),
    (AUTH_ACCOUNT, Object, 27, "AuthAccount", true, false),
    (PRICE_DATA, Object, 32, "PriceData", true, false),
    (CREDENTIAL, Object, 33, "Credential", true, false),
    (RAW_TRANSACTION, Object, 34, "RawTransaction", true, false),
    (BATCH_SIGNER, Object, 35, "BatchSigner", true, false),
    (BOOK, Object, 36, "Book", true, false),
    (COUNTERPARTY_SIGNATURE, Object, 37, "CounterpartySignature", false, false),
    (SPONSOR_SIGNATURE, Object, 38, "SponsorSignature", false, false),
    (PROPOSED_TRANSACTION, Object, 39, "ProposedTransaction", true, false),

    // STI_ARRAY = 15
    (SIGNERS, Array, 3, "Signers", false, false),
    (SIGNER_ENTRIES, Array, 4, "SignerEntries", true, false),
    (TEMPLATE, Array, 5, "Template", true, false),
    (NECESSARY, Array, 6, "Necessary", true, false),
    (SUFFICIENT, Array, 7, "Sufficient", true, false),
    (AFFECTED_NODES, Array, 8, "AffectedNodes", true, false),
    (MEMOS, Array, 9, "Memos", true, false),
    (NFTOKENS, Array, 10, "NFTokens", true, false),
    (VOTE_SLOTS, Array, 12, "VoteSlots", true, false),
    (ADDITIONAL_BOOKS, Array, 13, "AdditionalBooks", true, false),
    (MAJORITIES, Array, 16, "Majorities", true, false),
    (DISABLED_VALIDATORS, Array, 17, "DisabledValidators", true, false),
    (PRICE_DATA_SERIES, Array, 24, "PriceDataSeries", true, false),
    (AUTH_ACCOUNTS, Array, 25, "AuthAccounts", true, false),
    (AUTHORIZE_CREDENTIALS, Array, 26, "AuthorizeCredentials", true, false),
    (UNAUTHORIZE_CREDENTIALS, Array, 27, "UnauthorizeCredentials", true, false),
    (ACCEPTED_CREDENTIALS, Array, 28, "AcceptedCredentials", true, false),
    (PERMISSIONS, Array, 29, "Permissions", true, false),
    (RAW_TRANSACTIONS, Array, 30, "RawTransactions", true, false),
    (BATCH_SIGNERS, Array, 31, "BatchSigners", false, false),

    // STI_UINT8 = 16
    (CLOSE_RESOLUTION, UInt8, 1, "CloseResolution", true, false),
    (METHOD, UInt8, 2, "Method", true, false),
    (TRANSACTION_RESULT, UInt8, 3, "TransactionResult", true, false),
    (SCALE, UInt8, 4, "Scale", true, false),
    (ASSET_SCALE, UInt8, 5, "AssetScale", true, false),
    (LE_VERSION, UInt8, 6, "LEVersion", true, false),
    (TICK_SIZE, UInt8, 16, "TickSize", true, false),
    (UNL_MODIFY_DISABLING, UInt8, 17, "UNLModifyDisabling", true, false),
    (WITHDRAWAL_POLICY, UInt8, 20, "WithdrawalPolicy", true, false),
    (CONTRACT_RESULT, UInt8, 21, "ContractResult", true, false),
    (VAULT_KIND, UInt8, 22, "VaultKind", true, false),

    // STI_UINT160 = 17
    (TAKER_PAYS_CURRENCY, Hash160, 1, "TakerPaysCurrency", true, false),
    (TAKER_PAYS_ISSUER, Hash160, 2, "TakerPaysIssuer", true, false),
    (TAKER_GETS_CURRENCY, Hash160, 3, "TakerGetsCurrency", true, false),
    (TAKER_GETS_ISSUER, Hash160, 4, "TakerGetsIssuer", true, false),

    // STI_PATHSET = 18
    (PATHS, PathSet, 1, "Paths", true, false),

    // STI_VECTOR256 = 19
    (INDEXES, Vector256, 1, "Indexes", true, false),
    (HASHES, Vector256, 2, "Hashes", true, false),
    (AMENDMENTS, Vector256, 3, "Amendments", true, false),
    (NFTOKEN_OFFERS, Vector256, 4, "NFTokenOffers", true, false),
    (CREDENTIAL_IDS, Vector256, 5, "CredentialIDs", true, false),

    // STI_UINT192 = 21
    (MPTOKEN_ISSUANCE_ID, UInt192, 1, "MPTokenIssuanceID", true, false),
    (SHARE_MPT_ID, UInt192, 2, "ShareMPTID", true, false),
    (TAKER_PAYS_MPT, UInt192, 3, "TakerPaysMPT", true, false),
    (TAKER_GETS_MPT, UInt192, 4, "TakerGetsMPT", true, false),

    // STI_ISSUE = 24
    (ASSET, Issue, 3, "Asset", true, false),
    (ASSET2, Issue, 4, "Asset2", true, false),

    // STI_CURRENCY = 26
    (BASE_ASSET, Currency, 1, "BaseAsset", true, false),
    (QUOTE_ASSET, Currency, 2, "QuoteAsset", true, false),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_strictly_sorted_and_complete() {
        assert_eq!(ALL_FIELDS.len(), 343);
        for w in ALL_FIELDS.windows(2) {
            assert!(
                w[0].sort_key() < w[1].sort_key(),
                "non-increasing sort key between {} and {}",
                w[0].name,
                w[1].name
            );
        }

        let non_signing: Vec<&str> = ALL_FIELDS
            .iter()
            .filter(|f| !f.is_signing)
            .map(|f| f.name)
            .collect();
        assert_eq!(
            non_signing,
            vec![
                "TxnSignature",
                "Signature",
                "MasterSignature",
                "CounterpartySignature",
                "SponsorSignature",
                "Signers",
                "BatchSigners",
            ]
        );

        let base10: Vec<&str> = ALL_FIELDS
            .iter()
            .filter(|f| f.base10_json)
            .map(|f| f.name)
            .collect();
        assert_eq!(
            base10,
            vec![
                "MaximumAmount",
                "OutstandingAmount",
                "MPTAmount",
                "LockedAmount",
                "ConfidentialOutstandingAmount",
            ]
        );
    }

    #[test]
    fn header_encoding_and_canonical_decoding() {
        let cases = [
            (sf::TRANSACTION_TYPE, vec![0x12]),
            (sf::FLAGS, vec![0x22]),
            (sf::ACCOUNT, vec![0x81]),
            (sf::CLOSE_RESOLUTION, vec![0x01, 0x10]),
            (sf::TICK_SIZE, vec![0x00, 0x10, 0x10]),
            (sf::MASTER_SIGNATURE, vec![0x70, 0x12]),
            (sf::BASE_ASSET, vec![0x01, 0x1A]),
        ];

        for (field, expected) in cases {
            let mut out = Vec::new();
            field.encode_header(&mut out).unwrap();
            assert_eq!(out, expected, "header mismatch for {}", field.name);

            let mut slice = out.as_slice();
            let (t, f) = decode_header(&mut slice).unwrap();
            assert!(slice.is_empty());
            assert_eq!(SField::from_id(t, f).unwrap(), &field);
        }

        // Reject (0, 0) and uncommon < 16
        assert!(decode_header(&mut [0x00, 0x00, 0x01].as_slice()).is_err());
        assert!(decode_header(&mut [0x00, 0x05, 0x01].as_slice()).is_err());
        assert!(decode_header(&mut [0x10, 0x05].as_slice()).is_err());
        assert!(decode_header(&mut [0x00, 0x10].as_slice()).is_err());
    }
}
