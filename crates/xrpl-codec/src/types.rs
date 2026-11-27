//! Core XRPL serialized type identifiers, ledger entry types, transaction types, and fixed bitstrings.

use core::fmt;
use core::str::FromStr;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use crate::error::CodecError;

/// Canonical XRPL `SerializedTypeID` wire type codes (`SField.h`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum STType {
    /// 16-bit unsigned big-endian integer (`STI_UINT16 = 1`).
    UInt16 = 1,
    /// 32-bit unsigned big-endian integer (`STI_UINT32 = 2`).
    UInt32 = 2,
    /// 64-bit unsigned big-endian integer (`STI_UINT64 = 3`).
    UInt64 = 3,
    /// 128-bit (16-byte) hash / bitstring (`STI_UINT128` / `STI_HASH128 = 4`).
    Hash128 = 4,
    /// 256-bit (32-byte) hash / bitstring (`STI_UINT256` / `STI_HASH256 = 5`).
    Hash256 = 5,
    /// Currency amount (`STI_AMOUNT = 6`): 8B XRP, 48B IOU, or 33B MPT.
    Amount = 6,
    /// Variable-length byte blob (`STI_VL = 7`).
    Vl = 7,
    /// VL-prefixed 20-byte AccountID (`STI_ACCOUNT = 8`).
    Account = 8,
    /// Arbitrary-precision decimal `Number` (`STI_NUMBER = 9`): 8B i64 BE mantissa + 4B i32 BE exponent.
    Number = 9,
    /// 32-bit signed big-endian integer (`STI_INT32 = 10`).
    Int32 = 10,
    /// Nested `STObject` container (`STI_OBJECT = 14`), terminated by `0xE1`.
    Object = 14,
    /// Ordered array of named `STObject`s (`STI_ARRAY = 15`), terminated by `0xF1`.
    Array = 15,
    /// 8-bit unsigned integer (`STI_UINT8 = 16`).
    UInt8 = 16,
    /// 160-bit (20-byte) hash / bitstring (`STI_UINT160` / `STI_HASH160 = 17`).
    Hash160 = 17,
    /// Payment path set (`STI_PATHSET = 18`).
    PathSet = 18,
    /// VL-prefixed vector of 32-byte hashes (`STI_VECTOR256 = 19`).
    Vector256 = 19,
    /// 192-bit (24-byte) bitstring (`STI_UINT192 = 21`, e.g. `MPTID`).
    UInt192 = 21,
    /// Ledger issue (`STI_ISSUE = 24`): 20B XRP, 40B IOU, or 44B MPT.
    Issue = 24,
    /// 20-byte currency code (`STI_CURRENCY = 26`).
    Currency = 26,
}

impl STType {
    /// Converts a wire type code into an `STType`, returning `None` for unknown or non-wire codes.
    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::UInt16),
            2 => Some(Self::UInt32),
            3 => Some(Self::UInt64),
            4 => Some(Self::Hash128),
            5 => Some(Self::Hash256),
            6 => Some(Self::Amount),
            7 => Some(Self::Vl),
            8 => Some(Self::Account),
            9 => Some(Self::Number),
            10 => Some(Self::Int32),
            14 => Some(Self::Object),
            15 => Some(Self::Array),
            16 => Some(Self::UInt8),
            17 => Some(Self::Hash160),
            18 => Some(Self::PathSet),
            19 => Some(Self::Vector256),
            21 => Some(Self::UInt192),
            24 => Some(Self::Issue),
            26 => Some(Self::Currency),
            _ => None,
        }
    }

    /// Returns the numeric wire type code.
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Returns `true` if this type uses a VL length prefix on the wire (`Vl`, `Account`, `Vector256`).
    #[must_use]
    pub const fn is_vl_encoded(self) -> bool {
        matches!(self, Self::Vl | Self::Account | Self::Vector256)
    }
}

/// XRPL `LedgerEntryType` (`UInt16`) values (`LedgerFormats.h` & `ledger_entries.macro`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LedgerEntryType {
    /// Wildcard/any ledger entry (`ltANY = 0x0000`).
    Any = 0x0000,
    /// NFToken offer (`ltNFTOKEN_OFFER = 0x0037`).
    NFTokenOffer = 0x0037,
    /// Check (`ltCHECK = 0x0043`).
    Check = 0x0043,
    /// Decentralized Identifier (`ltDID = 0x0049`).
    DID = 0x0049,
    /// Negative UNL (`ltNEGATIVE_UNL = 0x004E`).
    NegativeUnl = 0x004E,
    /// NFToken page (`ltNFTOKEN_PAGE = 0x0050`).
    NFTokenPage = 0x0050,
    /// Signer list (`ltSIGNER_LIST = 0x0053`).
    SignerList = 0x0053,
    /// Ticket (`ltTICKET = 0x0054`).
    Ticket = 0x0054,
    /// Account root (`ltACCOUNT_ROOT = 0x0061`).
    AccountRoot = 0x0061,
    /// Deprecated contract (`ltCONTRACT = 0x0063`).
    Contract = 0x0063,
    /// Directory node (`ltDIR_NODE = 0x0064`).
    DirectoryNode = 0x0064,
    /// Amendments (`ltAMENDMENTS = 0x0066`).
    Amendments = 0x0066,
    /// Deprecated generator map (`ltGENERATOR_MAP = 0x0067`).
    GeneratorMap = 0x0067,
    /// Ledger hashes skip list (`ltLEDGER_HASHES = 0x0068`).
    LedgerHashes = 0x0068,
    /// Deprecated XChain bridge (`ltBRIDGE = 0x0069`).
    Bridge = 0x0069,
    /// Deprecated nickname (`ltNICKNAME = 0x006E`).
    Nickname = 0x006E,
    /// DEX Offer (`ltOFFER = 0x006F`).
    Offer = 0x006F,
    /// Deposit preauthorization (`ltDEPOSIT_PREAUTH = 0x0070`).
    DepositPreauth = 0x0070,
    /// Deprecated XChain owned claim ID (`ltXCHAIN_OWNED_CLAIM_ID = 0x0071`).
    XChainOwnedClaimId = 0x0071,
    /// Trust line / RippleState (`ltRIPPLE_STATE = 0x0072`).
    RippleState = 0x0072,
    /// Fee settings (`ltFEE_SETTINGS = 0x0073`).
    FeeSettings = 0x0073,
    /// Deprecated XChain owned create account claim ID (`ltXCHAIN_OWNED_CREATE_ACCOUNT_CLAIM_ID = 0x0074`).
    XChainOwnedCreateAccountClaimId = 0x0074,
    /// Escrow (`ltESCROW = 0x0075`).
    Escrow = 0x0075,
    /// Payment channel (`ltPAYCHAN = 0x0078`).
    PayChannel = 0x0078,
    /// Automated Market Maker (`ltAMM = 0x0079`).
    Amm = 0x0079,
    /// MPToken issuance (`ltMPTOKEN_ISSUANCE = 0x007E`).
    MPTokenIssuance = 0x007E,
    /// MPToken balance (`ltMPTOKEN = 0x007F`).
    MPToken = 0x007F,
    /// Price Oracle (`ltORACLE = 0x0080`).
    Oracle = 0x0080,
    /// Credential (`ltCREDENTIAL = 0x0081`).
    Credential = 0x0081,
    /// Permissioned domain (`ltPERMISSIONED_DOMAIN = 0x0082`).
    PermissionedDomain = 0x0082,
    /// Delegate (`ltDELEGATE = 0x0083`).
    Delegate = 0x0083,
    /// Single-asset vault (`ltVAULT = 0x0084`).
    Vault = 0x0084,
    /// Loan broker (`ltLOAN_BROKER = 0x0088`).
    LoanBroker = 0x0088,
    /// Loan (`ltLOAN = 0x0089`).
    Loan = 0x0089,
    /// Sponsorship (`ltSPONSORSHIP = 0x0090`).
    Sponsorship = 0x0090,
    /// Transaction proposal (`ltTRANSACTION_PROPOSAL = 0x0091`).
    TransactionProposal = 0x0091,
    /// Internal child marker (`ltCHILD = 0x1CD2`).
    Child = 0x1CD2,
}

impl LedgerEntryType {
    /// Converts a raw `u16` ledger entry type code to `LedgerEntryType`.
    #[must_use]
    pub const fn from_u16(code: u16) -> Option<Self> {
        match code {
            0x0000 => Some(Self::Any),
            0x0037 => Some(Self::NFTokenOffer),
            0x0043 => Some(Self::Check),
            0x0049 => Some(Self::DID),
            0x004E => Some(Self::NegativeUnl),
            0x0050 => Some(Self::NFTokenPage),
            0x0053 => Some(Self::SignerList),
            0x0054 => Some(Self::Ticket),
            0x0061 => Some(Self::AccountRoot),
            0x0063 => Some(Self::Contract),
            0x0064 => Some(Self::DirectoryNode),
            0x0066 => Some(Self::Amendments),
            0x0067 => Some(Self::GeneratorMap),
            0x0068 => Some(Self::LedgerHashes),
            0x0069 => Some(Self::Bridge),
            0x006E => Some(Self::Nickname),
            0x006F => Some(Self::Offer),
            0x0070 => Some(Self::DepositPreauth),
            0x0071 => Some(Self::XChainOwnedClaimId),
            0x0072 => Some(Self::RippleState),
            0x0073 => Some(Self::FeeSettings),
            0x0074 => Some(Self::XChainOwnedCreateAccountClaimId),
            0x0075 => Some(Self::Escrow),
            0x0078 => Some(Self::PayChannel),
            0x0079 => Some(Self::Amm),
            0x007E => Some(Self::MPTokenIssuance),
            0x007F => Some(Self::MPToken),
            0x0080 => Some(Self::Oracle),
            0x0081 => Some(Self::Credential),
            0x0082 => Some(Self::PermissionedDomain),
            0x0083 => Some(Self::Delegate),
            0x0084 => Some(Self::Vault),
            0x0088 => Some(Self::LoanBroker),
            0x0089 => Some(Self::Loan),
            0x0090 => Some(Self::Sponsorship),
            0x0091 => Some(Self::TransactionProposal),
            0x1CD2 => Some(Self::Child),
            _ => None,
        }
    }

    /// Returns the canonical `rippled` JSON name for this ledger entry type.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Any => "Any",
            Self::NFTokenOffer => "NFTokenOffer",
            Self::Check => "Check",
            Self::DID => "DID",
            Self::NegativeUnl => "NegativeUNL",
            Self::NFTokenPage => "NFTokenPage",
            Self::SignerList => "SignerList",
            Self::Ticket => "Ticket",
            Self::AccountRoot => "AccountRoot",
            Self::Contract => "Contract",
            Self::DirectoryNode => "DirectoryNode",
            Self::Amendments => "Amendments",
            Self::GeneratorMap => "GeneratorMap",
            Self::LedgerHashes => "LedgerHashes",
            Self::Bridge => "Bridge",
            Self::Nickname => "Nickname",
            Self::Offer => "Offer",
            Self::DepositPreauth => "DepositPreauth",
            Self::XChainOwnedClaimId => "XChainOwnedClaimID",
            Self::RippleState => "RippleState",
            Self::FeeSettings => "FeeSettings",
            Self::XChainOwnedCreateAccountClaimId => "XChainOwnedCreateAccountClaimID",
            Self::Escrow => "Escrow",
            Self::PayChannel => "PayChannel",
            Self::Amm => "AMM",
            Self::MPTokenIssuance => "MPTokenIssuance",
            Self::MPToken => "MPToken",
            Self::Oracle => "Oracle",
            Self::Credential => "Credential",
            Self::PermissionedDomain => "PermissionedDomain",
            Self::Delegate => "Delegate",
            Self::Vault => "Vault",
            Self::LoanBroker => "LoanBroker",
            Self::Loan => "Loan",
            Self::Sponsorship => "Sponsorship",
            Self::TransactionProposal => "TransactionProposal",
            Self::Child => "Child",
        }
    }

    /// Looks up a `LedgerEntryType` by its canonical JSON name (case-sensitive, matching `rippled`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Any" => Some(Self::Any),
            "NFTokenOffer" => Some(Self::NFTokenOffer),
            "Check" => Some(Self::Check),
            "DID" => Some(Self::DID),
            "NegativeUNL" => Some(Self::NegativeUnl),
            "NFTokenPage" => Some(Self::NFTokenPage),
            "SignerList" => Some(Self::SignerList),
            "Ticket" => Some(Self::Ticket),
            "AccountRoot" => Some(Self::AccountRoot),
            "Contract" => Some(Self::Contract),
            "DirectoryNode" => Some(Self::DirectoryNode),
            "Amendments" => Some(Self::Amendments),
            "GeneratorMap" => Some(Self::GeneratorMap),
            "LedgerHashes" => Some(Self::LedgerHashes),
            "Bridge" => Some(Self::Bridge),
            "Nickname" => Some(Self::Nickname),
            "Offer" => Some(Self::Offer),
            "DepositPreauth" => Some(Self::DepositPreauth),
            "XChainOwnedClaimID" => Some(Self::XChainOwnedClaimId),
            "RippleState" => Some(Self::RippleState),
            "FeeSettings" => Some(Self::FeeSettings),
            "XChainOwnedCreateAccountClaimID" => Some(Self::XChainOwnedCreateAccountClaimId),
            "Escrow" => Some(Self::Escrow),
            "PayChannel" => Some(Self::PayChannel),
            "AMM" => Some(Self::Amm),
            "MPTokenIssuance" => Some(Self::MPTokenIssuance),
            "MPToken" => Some(Self::MPToken),
            "Oracle" => Some(Self::Oracle),
            "Credential" => Some(Self::Credential),
            "PermissionedDomain" => Some(Self::PermissionedDomain),
            "Delegate" => Some(Self::Delegate),
            "Vault" => Some(Self::Vault),
            "LoanBroker" => Some(Self::LoanBroker),
            "Loan" => Some(Self::Loan),
            "Sponsorship" => Some(Self::Sponsorship),
            "TransactionProposal" => Some(Self::TransactionProposal),
            "Child" => Some(Self::Child),
            _ => None,
        }
    }

    /// Returns the `u16` wire code.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

impl From<LedgerEntryType> for u16 {
    fn from(value: LedgerEntryType) -> Self {
        value as u16
    }
}

impl TryFrom<u16> for LedgerEntryType {
    type Error = CodecError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::from_u16(value)
            .ok_or_else(|| CodecError::InvalidJson(format!("unknown LedgerEntryType {value}")))
    }
}

impl fmt::Display for LedgerEntryType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// XRPL `TransactionType` (`UInt16`) values (`TxFormats.h` & `transactions.macro`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransactionType {
    /// `Payment` (0).
    Payment = 0,
    /// `EscrowCreate` (1).
    EscrowCreate = 1,
    /// `EscrowFinish` (2).
    EscrowFinish = 2,
    /// `AccountSet` (3).
    AccountSet = 3,
    /// `EscrowCancel` (4).
    EscrowCancel = 4,
    /// `SetRegularKey` (5).
    SetRegularKey = 5,
    /// Deprecated `NicknameSet` (6).
    NicknameSet = 6,
    /// `OfferCreate` (7).
    OfferCreate = 7,
    /// `OfferCancel` (8).
    OfferCancel = 8,
    /// Deprecated `Contract` (9).
    Contract = 9,
    /// `TicketCreate` (10).
    TicketCreate = 10,
    /// Deprecated `SpinalTap` (11).
    SpinalTap = 11,
    /// `SignerListSet` (12).
    SignerListSet = 12,
    /// `PaymentChannelCreate` (13).
    PaymentChannelCreate = 13,
    /// `PaymentChannelFund` (14).
    PaymentChannelFund = 14,
    /// `PaymentChannelClaim` (15).
    PaymentChannelClaim = 15,
    /// `CheckCreate` (16).
    CheckCreate = 16,
    /// `CheckCash` (17).
    CheckCash = 17,
    /// `CheckCancel` (18).
    CheckCancel = 18,
    /// `DepositPreauth` (19).
    DepositPreauth = 19,
    /// `TrustSet` (20).
    TrustSet = 20,
    /// `AccountDelete` (21).
    AccountDelete = 21,
    /// Deprecated/reserved `HookSet` (22).
    HookSet = 22,
    /// `NFTokenMint` (25).
    NFTokenMint = 25,
    /// `NFTokenBurn` (26).
    NFTokenBurn = 26,
    /// `NFTokenCreateOffer` (27).
    NFTokenCreateOffer = 27,
    /// `NFTokenCancelOffer` (28).
    NFTokenCancelOffer = 28,
    /// `NFTokenAcceptOffer` (29).
    NFTokenAcceptOffer = 29,
    /// `Clawback` (30).
    Clawback = 30,
    /// `AMMClawback` (31).
    AMMClawback = 31,
    /// `AMMCreate` (35).
    AMMCreate = 35,
    /// `AMMDeposit` (36).
    AMMDeposit = 36,
    /// `AMMWithdraw` (37).
    AMMWithdraw = 37,
    /// `AMMVote` (38).
    AMMVote = 38,
    /// `AMMBid` (39).
    AMMBid = 39,
    /// `AMMDelete` (40).
    AMMDelete = 40,
    /// Deprecated `XChainCreateClaimID` (41).
    XChainCreateClaimID = 41,
    /// Deprecated `XChainCommit` (42).
    XChainCommit = 42,
    /// Deprecated `XChainClaim` (43).
    XChainClaim = 43,
    /// Deprecated `XChainAccountCreateCommit` (44).
    XChainAccountCreateCommit = 44,
    /// Deprecated `XChainAddClaimAttestation` (45).
    XChainAddClaimAttestation = 45,
    /// Deprecated `XChainAddAccountCreateAttestation` (46).
    XChainAddAccountCreateAttestation = 46,
    /// Deprecated `XChainModifyBridge` (47).
    XChainModifyBridge = 47,
    /// Deprecated `XChainCreateBridge` (48).
    XChainCreateBridge = 48,
    /// `DIDSet` (49).
    DIDSet = 49,
    /// `DIDDelete` (50).
    DIDDelete = 50,
    /// `OracleSet` (51).
    OracleSet = 51,
    /// `OracleDelete` (52).
    OracleDelete = 52,
    /// `LedgerStateFix` (53).
    LedgerStateFix = 53,
    /// `MPTokenIssuanceCreate` (54).
    MPTokenIssuanceCreate = 54,
    /// `MPTokenIssuanceDestroy` (55).
    MPTokenIssuanceDestroy = 55,
    /// `MPTokenIssuanceSet` (56).
    MPTokenIssuanceSet = 56,
    /// `MPTokenAuthorize` (57).
    MPTokenAuthorize = 57,
    /// `CredentialCreate` (58).
    CredentialCreate = 58,
    /// `CredentialAccept` (59).
    CredentialAccept = 59,
    /// `CredentialDelete` (60).
    CredentialDelete = 60,
    /// `NFTokenModify` (61).
    NFTokenModify = 61,
    /// `PermissionedDomainSet` (62).
    PermissionedDomainSet = 62,
    /// `PermissionedDomainDelete` (63).
    PermissionedDomainDelete = 63,
    /// `DelegateSet` (64).
    DelegateSet = 64,
    /// `VaultCreate` (65).
    VaultCreate = 65,
    /// `VaultSet` (66).
    VaultSet = 66,
    /// `VaultDelete` (67).
    VaultDelete = 67,
    /// `VaultDeposit` (68).
    VaultDeposit = 68,
    /// `VaultWithdraw` (69).
    VaultWithdraw = 69,
    /// `VaultClawback` (70).
    VaultClawback = 70,
    /// `Batch` (71).
    Batch = 71,
    /// `LoanBrokerSet` (74).
    LoanBrokerSet = 74,
    /// `LoanBrokerDelete` (75).
    LoanBrokerDelete = 75,
    /// `LoanBrokerCoverDeposit` (76).
    LoanBrokerCoverDeposit = 76,
    /// `LoanBrokerCoverWithdraw` (77).
    LoanBrokerCoverWithdraw = 77,
    /// `LoanBrokerCoverClawback` (78).
    LoanBrokerCoverClawback = 78,
    /// `LoanSet` (80).
    LoanSet = 80,
    /// `LoanDelete` (81).
    LoanDelete = 81,
    /// `LoanManage` (82).
    LoanManage = 82,
    /// `LoanPay` (84).
    LoanPay = 84,
    /// `ConfidentialMPTConvert` (85).
    ConfidentialMPTConvert = 85,
    /// `ConfidentialMPTMergeInbox` (86).
    ConfidentialMPTMergeInbox = 86,
    /// `ConfidentialMPTConvertBack` (87).
    ConfidentialMPTConvertBack = 87,
    /// `ConfidentialMPTSend` (88).
    ConfidentialMPTSend = 88,
    /// `ConfidentialMPTClawback` (89).
    ConfidentialMPTClawback = 89,
    /// `SponsorshipTransfer` (90).
    SponsorshipTransfer = 90,
    /// `SponsorshipSet` (91).
    SponsorshipSet = 91,
    /// `ConfidentialMPTMirrorUpdate` (92).
    ConfidentialMPTMirrorUpdate = 92,
    /// `ConfidentialMPTHolderKeyUpdate` (93).
    ConfidentialMPTHolderKeyUpdate = 93,
    /// `TransactionProposalCancel` (94).
    TransactionProposalCancel = 94,
    /// `TransactionProposalCreate` (95).
    TransactionProposalCreate = 95,
    /// `EnableAmendment` (100).
    EnableAmendment = 100,
    /// `SetFee` (101).
    SetFee = 101,
    /// `UNLModify` (102).
    UNLModify = 102,
}

impl TransactionType {
    /// Converts a raw `u16` transaction type code to `TransactionType`.
    #[must_use]
    pub const fn from_u16(code: u16) -> Option<Self> {
        match code {
            0 => Some(Self::Payment),
            1 => Some(Self::EscrowCreate),
            2 => Some(Self::EscrowFinish),
            3 => Some(Self::AccountSet),
            4 => Some(Self::EscrowCancel),
            5 => Some(Self::SetRegularKey),
            6 => Some(Self::NicknameSet),
            7 => Some(Self::OfferCreate),
            8 => Some(Self::OfferCancel),
            9 => Some(Self::Contract),
            10 => Some(Self::TicketCreate),
            11 => Some(Self::SpinalTap),
            12 => Some(Self::SignerListSet),
            13 => Some(Self::PaymentChannelCreate),
            14 => Some(Self::PaymentChannelFund),
            15 => Some(Self::PaymentChannelClaim),
            16 => Some(Self::CheckCreate),
            17 => Some(Self::CheckCash),
            18 => Some(Self::CheckCancel),
            19 => Some(Self::DepositPreauth),
            20 => Some(Self::TrustSet),
            21 => Some(Self::AccountDelete),
            22 => Some(Self::HookSet),
            25 => Some(Self::NFTokenMint),
            26 => Some(Self::NFTokenBurn),
            27 => Some(Self::NFTokenCreateOffer),
            28 => Some(Self::NFTokenCancelOffer),
            29 => Some(Self::NFTokenAcceptOffer),
            30 => Some(Self::Clawback),
            31 => Some(Self::AMMClawback),
            35 => Some(Self::AMMCreate),
            36 => Some(Self::AMMDeposit),
            37 => Some(Self::AMMWithdraw),
            38 => Some(Self::AMMVote),
            39 => Some(Self::AMMBid),
            40 => Some(Self::AMMDelete),
            41 => Some(Self::XChainCreateClaimID),
            42 => Some(Self::XChainCommit),
            43 => Some(Self::XChainClaim),
            44 => Some(Self::XChainAccountCreateCommit),
            45 => Some(Self::XChainAddClaimAttestation),
            46 => Some(Self::XChainAddAccountCreateAttestation),
            47 => Some(Self::XChainModifyBridge),
            48 => Some(Self::XChainCreateBridge),
            49 => Some(Self::DIDSet),
            50 => Some(Self::DIDDelete),
            51 => Some(Self::OracleSet),
            52 => Some(Self::OracleDelete),
            53 => Some(Self::LedgerStateFix),
            54 => Some(Self::MPTokenIssuanceCreate),
            55 => Some(Self::MPTokenIssuanceDestroy),
            56 => Some(Self::MPTokenIssuanceSet),
            57 => Some(Self::MPTokenAuthorize),
            58 => Some(Self::CredentialCreate),
            59 => Some(Self::CredentialAccept),
            60 => Some(Self::CredentialDelete),
            61 => Some(Self::NFTokenModify),
            62 => Some(Self::PermissionedDomainSet),
            63 => Some(Self::PermissionedDomainDelete),
            64 => Some(Self::DelegateSet),
            65 => Some(Self::VaultCreate),
            66 => Some(Self::VaultSet),
            67 => Some(Self::VaultDelete),
            68 => Some(Self::VaultDeposit),
            69 => Some(Self::VaultWithdraw),
            70 => Some(Self::VaultClawback),
            71 => Some(Self::Batch),
            74 => Some(Self::LoanBrokerSet),
            75 => Some(Self::LoanBrokerDelete),
            76 => Some(Self::LoanBrokerCoverDeposit),
            77 => Some(Self::LoanBrokerCoverWithdraw),
            78 => Some(Self::LoanBrokerCoverClawback),
            80 => Some(Self::LoanSet),
            81 => Some(Self::LoanDelete),
            82 => Some(Self::LoanManage),
            84 => Some(Self::LoanPay),
            85 => Some(Self::ConfidentialMPTConvert),
            86 => Some(Self::ConfidentialMPTMergeInbox),
            87 => Some(Self::ConfidentialMPTConvertBack),
            88 => Some(Self::ConfidentialMPTSend),
            89 => Some(Self::ConfidentialMPTClawback),
            90 => Some(Self::SponsorshipTransfer),
            91 => Some(Self::SponsorshipSet),
            92 => Some(Self::ConfidentialMPTMirrorUpdate),
            93 => Some(Self::ConfidentialMPTHolderKeyUpdate),
            94 => Some(Self::TransactionProposalCancel),
            95 => Some(Self::TransactionProposalCreate),
            100 => Some(Self::EnableAmendment),
            101 => Some(Self::SetFee),
            102 => Some(Self::UNLModify),
            _ => None,
        }
    }

    /// Returns the canonical `rippled` JSON name for this transaction type.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Payment => "Payment",
            Self::EscrowCreate => "EscrowCreate",
            Self::EscrowFinish => "EscrowFinish",
            Self::AccountSet => "AccountSet",
            Self::EscrowCancel => "EscrowCancel",
            Self::SetRegularKey => "SetRegularKey",
            Self::NicknameSet => "NicknameSet",
            Self::OfferCreate => "OfferCreate",
            Self::OfferCancel => "OfferCancel",
            Self::Contract => "Contract",
            Self::TicketCreate => "TicketCreate",
            Self::SpinalTap => "SpinalTap",
            Self::SignerListSet => "SignerListSet",
            Self::PaymentChannelCreate => "PaymentChannelCreate",
            Self::PaymentChannelFund => "PaymentChannelFund",
            Self::PaymentChannelClaim => "PaymentChannelClaim",
            Self::CheckCreate => "CheckCreate",
            Self::CheckCash => "CheckCash",
            Self::CheckCancel => "CheckCancel",
            Self::DepositPreauth => "DepositPreauth",
            Self::TrustSet => "TrustSet",
            Self::AccountDelete => "AccountDelete",
            Self::HookSet => "HookSet",
            Self::NFTokenMint => "NFTokenMint",
            Self::NFTokenBurn => "NFTokenBurn",
            Self::NFTokenCreateOffer => "NFTokenCreateOffer",
            Self::NFTokenCancelOffer => "NFTokenCancelOffer",
            Self::NFTokenAcceptOffer => "NFTokenAcceptOffer",
            Self::Clawback => "Clawback",
            Self::AMMClawback => "AMMClawback",
            Self::AMMCreate => "AMMCreate",
            Self::AMMDeposit => "AMMDeposit",
            Self::AMMWithdraw => "AMMWithdraw",
            Self::AMMVote => "AMMVote",
            Self::AMMBid => "AMMBid",
            Self::AMMDelete => "AMMDelete",
            Self::XChainCreateClaimID => "XChainCreateClaimID",
            Self::XChainCommit => "XChainCommit",
            Self::XChainClaim => "XChainClaim",
            Self::XChainAccountCreateCommit => "XChainAccountCreateCommit",
            Self::XChainAddClaimAttestation => "XChainAddClaimAttestation",
            Self::XChainAddAccountCreateAttestation => "XChainAddAccountCreateAttestation",
            Self::XChainModifyBridge => "XChainModifyBridge",
            Self::XChainCreateBridge => "XChainCreateBridge",
            Self::DIDSet => "DIDSet",
            Self::DIDDelete => "DIDDelete",
            Self::OracleSet => "OracleSet",
            Self::OracleDelete => "OracleDelete",
            Self::LedgerStateFix => "LedgerStateFix",
            Self::MPTokenIssuanceCreate => "MPTokenIssuanceCreate",
            Self::MPTokenIssuanceDestroy => "MPTokenIssuanceDestroy",
            Self::MPTokenIssuanceSet => "MPTokenIssuanceSet",
            Self::MPTokenAuthorize => "MPTokenAuthorize",
            Self::CredentialCreate => "CredentialCreate",
            Self::CredentialAccept => "CredentialAccept",
            Self::CredentialDelete => "CredentialDelete",
            Self::NFTokenModify => "NFTokenModify",
            Self::PermissionedDomainSet => "PermissionedDomainSet",
            Self::PermissionedDomainDelete => "PermissionedDomainDelete",
            Self::DelegateSet => "DelegateSet",
            Self::VaultCreate => "VaultCreate",
            Self::VaultSet => "VaultSet",
            Self::VaultDelete => "VaultDelete",
            Self::VaultDeposit => "VaultDeposit",
            Self::VaultWithdraw => "VaultWithdraw",
            Self::VaultClawback => "VaultClawback",
            Self::Batch => "Batch",
            Self::LoanBrokerSet => "LoanBrokerSet",
            Self::LoanBrokerDelete => "LoanBrokerDelete",
            Self::LoanBrokerCoverDeposit => "LoanBrokerCoverDeposit",
            Self::LoanBrokerCoverWithdraw => "LoanBrokerCoverWithdraw",
            Self::LoanBrokerCoverClawback => "LoanBrokerCoverClawback",
            Self::LoanSet => "LoanSet",
            Self::LoanDelete => "LoanDelete",
            Self::LoanManage => "LoanManage",
            Self::LoanPay => "LoanPay",
            Self::ConfidentialMPTConvert => "ConfidentialMPTConvert",
            Self::ConfidentialMPTMergeInbox => "ConfidentialMPTMergeInbox",
            Self::ConfidentialMPTConvertBack => "ConfidentialMPTConvertBack",
            Self::ConfidentialMPTSend => "ConfidentialMPTSend",
            Self::ConfidentialMPTClawback => "ConfidentialMPTClawback",
            Self::SponsorshipTransfer => "SponsorshipTransfer",
            Self::SponsorshipSet => "SponsorshipSet",
            Self::ConfidentialMPTMirrorUpdate => "ConfidentialMPTMirrorUpdate",
            Self::ConfidentialMPTHolderKeyUpdate => "ConfidentialMPTHolderKeyUpdate",
            Self::TransactionProposalCancel => "TransactionProposalCancel",
            Self::TransactionProposalCreate => "TransactionProposalCreate",
            Self::EnableAmendment => "EnableAmendment",
            Self::SetFee => "SetFee",
            Self::UNLModify => "UNLModify",
        }
    }

    /// Looks up a `TransactionType` by its canonical JSON name (case-sensitive, matching `rippled`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Payment" => Some(Self::Payment),
            "EscrowCreate" => Some(Self::EscrowCreate),
            "EscrowFinish" => Some(Self::EscrowFinish),
            "AccountSet" => Some(Self::AccountSet),
            "EscrowCancel" => Some(Self::EscrowCancel),
            "SetRegularKey" => Some(Self::SetRegularKey),
            "NicknameSet" => Some(Self::NicknameSet),
            "OfferCreate" => Some(Self::OfferCreate),
            "OfferCancel" => Some(Self::OfferCancel),
            "Contract" => Some(Self::Contract),
            "TicketCreate" => Some(Self::TicketCreate),
            "SpinalTap" => Some(Self::SpinalTap),
            "SignerListSet" => Some(Self::SignerListSet),
            "PaymentChannelCreate" => Some(Self::PaymentChannelCreate),
            "PaymentChannelFund" => Some(Self::PaymentChannelFund),
            "PaymentChannelClaim" => Some(Self::PaymentChannelClaim),
            "CheckCreate" => Some(Self::CheckCreate),
            "CheckCash" => Some(Self::CheckCash),
            "CheckCancel" => Some(Self::CheckCancel),
            "DepositPreauth" => Some(Self::DepositPreauth),
            "TrustSet" => Some(Self::TrustSet),
            "AccountDelete" => Some(Self::AccountDelete),
            "HookSet" => Some(Self::HookSet),
            "NFTokenMint" => Some(Self::NFTokenMint),
            "NFTokenBurn" => Some(Self::NFTokenBurn),
            "NFTokenCreateOffer" => Some(Self::NFTokenCreateOffer),
            "NFTokenCancelOffer" => Some(Self::NFTokenCancelOffer),
            "NFTokenAcceptOffer" => Some(Self::NFTokenAcceptOffer),
            "Clawback" => Some(Self::Clawback),
            "AMMClawback" => Some(Self::AMMClawback),
            "AMMCreate" => Some(Self::AMMCreate),
            "AMMDeposit" => Some(Self::AMMDeposit),
            "AMMWithdraw" => Some(Self::AMMWithdraw),
            "AMMVote" => Some(Self::AMMVote),
            "AMMBid" => Some(Self::AMMBid),
            "AMMDelete" => Some(Self::AMMDelete),
            "XChainCreateClaimID" => Some(Self::XChainCreateClaimID),
            "XChainCommit" => Some(Self::XChainCommit),
            "XChainClaim" => Some(Self::XChainClaim),
            "XChainAccountCreateCommit" => Some(Self::XChainAccountCreateCommit),
            "XChainAddClaimAttestation" => Some(Self::XChainAddClaimAttestation),
            "XChainAddAccountCreateAttestation" => Some(Self::XChainAddAccountCreateAttestation),
            "XChainModifyBridge" => Some(Self::XChainModifyBridge),
            "XChainCreateBridge" => Some(Self::XChainCreateBridge),
            "DIDSet" => Some(Self::DIDSet),
            "DIDDelete" => Some(Self::DIDDelete),
            "OracleSet" => Some(Self::OracleSet),
            "OracleDelete" => Some(Self::OracleDelete),
            "LedgerStateFix" => Some(Self::LedgerStateFix),
            "MPTokenIssuanceCreate" => Some(Self::MPTokenIssuanceCreate),
            "MPTokenIssuanceDestroy" => Some(Self::MPTokenIssuanceDestroy),
            "MPTokenIssuanceSet" => Some(Self::MPTokenIssuanceSet),
            "MPTokenAuthorize" => Some(Self::MPTokenAuthorize),
            "CredentialCreate" => Some(Self::CredentialCreate),
            "CredentialAccept" => Some(Self::CredentialAccept),
            "CredentialDelete" => Some(Self::CredentialDelete),
            "NFTokenModify" => Some(Self::NFTokenModify),
            "PermissionedDomainSet" => Some(Self::PermissionedDomainSet),
            "PermissionedDomainDelete" => Some(Self::PermissionedDomainDelete),
            "DelegateSet" => Some(Self::DelegateSet),
            "VaultCreate" => Some(Self::VaultCreate),
            "VaultSet" => Some(Self::VaultSet),
            "VaultDelete" => Some(Self::VaultDelete),
            "VaultDeposit" => Some(Self::VaultDeposit),
            "VaultWithdraw" => Some(Self::VaultWithdraw),
            "VaultClawback" => Some(Self::VaultClawback),
            "Batch" => Some(Self::Batch),
            "LoanBrokerSet" => Some(Self::LoanBrokerSet),
            "LoanBrokerDelete" => Some(Self::LoanBrokerDelete),
            "LoanBrokerCoverDeposit" => Some(Self::LoanBrokerCoverDeposit),
            "LoanBrokerCoverWithdraw" => Some(Self::LoanBrokerCoverWithdraw),
            "LoanBrokerCoverClawback" => Some(Self::LoanBrokerCoverClawback),
            "LoanSet" => Some(Self::LoanSet),
            "LoanDelete" => Some(Self::LoanDelete),
            "LoanManage" => Some(Self::LoanManage),
            "LoanPay" => Some(Self::LoanPay),
            "ConfidentialMPTConvert" => Some(Self::ConfidentialMPTConvert),
            "ConfidentialMPTMergeInbox" => Some(Self::ConfidentialMPTMergeInbox),
            "ConfidentialMPTConvertBack" => Some(Self::ConfidentialMPTConvertBack),
            "ConfidentialMPTSend" => Some(Self::ConfidentialMPTSend),
            "ConfidentialMPTClawback" => Some(Self::ConfidentialMPTClawback),
            "SponsorshipTransfer" => Some(Self::SponsorshipTransfer),
            "SponsorshipSet" => Some(Self::SponsorshipSet),
            "ConfidentialMPTMirrorUpdate" => Some(Self::ConfidentialMPTMirrorUpdate),
            "ConfidentialMPTHolderKeyUpdate" => Some(Self::ConfidentialMPTHolderKeyUpdate),
            "TransactionProposalCancel" => Some(Self::TransactionProposalCancel),
            "TransactionProposalCreate" => Some(Self::TransactionProposalCreate),
            "EnableAmendment" => Some(Self::EnableAmendment),
            "SetFee" => Some(Self::SetFee),
            "UNLModify" => Some(Self::UNLModify),
            _ => None,
        }
    }

    /// Returns the `u16` wire code.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

impl From<TransactionType> for u16 {
    fn from(value: TransactionType) -> Self {
        value as u16
    }
}

impl TryFrom<u16> for TransactionType {
    type Error = CodecError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::from_u16(value)
            .ok_or_else(|| CodecError::InvalidJson(format!("unknown TransactionType {value}")))
    }
}

impl fmt::Display for TransactionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

macro_rules! define_fixed_hash {
    ($name:ident, $len:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// All-zero value.
            pub const ZERO: Self = Self([0u8; $len]);

            /// Constructs from a fixed byte array.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// Parses from an exact-length byte slice.
            pub fn from_slice(slice: &[u8]) -> Result<Self, CodecError> {
                if slice.len() != $len {
                    return Err(CodecError::InvalidValueLength {
                        field: stringify!($name),
                        expected: $len,
                        actual: slice.len(),
                    });
                }
                let mut bytes = [0u8; $len];
                bytes.copy_from_slice(slice);
                Ok(Self(bytes))
            }

            /// Returns the underlying byte slice.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Returns `true` if all bytes are zero.
            #[must_use]
            pub fn is_zero(&self) -> bool {
                self.0 == [0u8; $len]
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::ZERO
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&hex::encode_upper(self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self)
            }
        }

        impl FromStr for $name {
            type Err = CodecError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                if s.len() != $len * 2 {
                    return Err(CodecError::InvalidValueLength {
                        field: stringify!($name),
                        expected: $len * 2,
                        actual: s.len(),
                    });
                }
                let mut out = [0u8; $len];
                hex::decode_to_slice(s, &mut out)
                    .map_err(|e| CodecError::InvalidJson(e.to_string()))?;
                Ok(Self(out))
            }
        }

        impl From<[u8; $len]> for $name {
            fn from(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }
        }

        impl From<$name> for [u8; $len] {
            fn from(v: $name) -> Self {
                v.0
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                if serializer.is_human_readable() {
                    serializer.serialize_str(&self.to_string())
                } else {
                    self.0.serialize(serializer)
                }
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                if deserializer.is_human_readable() {
                    let s = String::deserialize(deserializer)?;
                    s.parse().map_err(de::Error::custom)
                } else {
                    let bytes = <[u8; $len]>::deserialize(deserializer)?;
                    Ok(Self(bytes))
                }
            }
        }
    };
}

define_fixed_hash!(
    Hash128,
    16,
    "A 128-bit (16-byte) XRPL hash / bitstring (`UInt128`)."
);
define_fixed_hash!(
    Hash160,
    20,
    "A 160-bit (20-byte) XRPL hash / bitstring (`UInt160`)."
);
define_fixed_hash!(
    Hash192,
    24,
    "A 192-bit (24-byte) XRPL bitstring (`UInt192`, e.g. `MPTID`)."
);

/// Wire representation of `STI_NUMBER` (`STNumber` in `rippled`): 8B signed BE mantissa + 4B signed BE exponent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct STNumber {
    /// Signed 64-bit mantissa.
    pub mantissa: i64,
    /// Signed 32-bit base-10 exponent.
    pub exponent: i32,
}

impl STNumber {
    /// Creates a new `STNumber`.
    #[must_use]
    pub const fn new(mantissa: i64, exponent: i32) -> Self {
        Self { mantissa, exponent }
    }
}

/// Converts a `u8` metadata `TransactionResult` (`tesSUCCESS` / `tec*`) into its canonical `rippled` token string.
#[must_use]
pub const fn ter_code_to_name(code: u8) -> Option<&'static str> {
    match code {
        0 => Some("tesSUCCESS"),
        100 => Some("tecCLAIM"),
        101 => Some("tecPATH_PARTIAL"),
        102 => Some("tecUNFUNDED_ADD"),
        103 => Some("tecUNFUNDED_OFFER"),
        104 => Some("tecUNFUNDED_PAYMENT"),
        105 => Some("tecFAILED_PROCESSING"),
        121 => Some("tecDIR_FULL"),
        122 => Some("tecINSUF_RESERVE_LINE"),
        123 => Some("tecINSUF_RESERVE_OFFER"),
        124 => Some("tecNO_DST"),
        125 => Some("tecNO_DST_INSUF_XRP"),
        126 => Some("tecNO_LINE_INSUF_RESERVE"),
        127 => Some("tecNO_LINE_REDUNDANT"),
        128 => Some("tecPATH_DRY"),
        129 => Some("tecUNFUNDED"),
        130 => Some("tecNO_ALTERNATIVE_KEY"),
        131 => Some("tecNO_REGULAR_KEY"),
        132 => Some("tecOWNERS"),
        133 => Some("tecNO_ISSUER"),
        134 => Some("tecNO_AUTH"),
        135 => Some("tecNO_LINE"),
        136 => Some("tecINSUFF_FEE"),
        137 => Some("tecFROZEN"),
        138 => Some("tecNO_TARGET"),
        139 => Some("tecNO_PERMISSION"),
        140 => Some("tecNO_ENTRY"),
        141 => Some("tecINSUFFICIENT_RESERVE"),
        142 => Some("tecNEED_MASTER_KEY"),
        143 => Some("tecDST_TAG_NEEDED"),
        144 => Some("tecINTERNAL"),
        145 => Some("tecOVERSIZE"),
        146 => Some("tecCRYPTOCONDITION_ERROR"),
        147 => Some("tecINVARIANT_FAILED"),
        148 => Some("tecEXPIRED"),
        149 => Some("tecDUPLICATE"),
        150 => Some("tecKILLED"),
        151 => Some("tecHAS_OBLIGATIONS"),
        152 => Some("tecTOO_SOON"),
        154 => Some("tecMAX_SEQUENCE_REACHED"),
        155 => Some("tecNO_SUITABLE_NFTOKEN_PAGE"),
        156 => Some("tecNFTOKEN_BUY_SELL_MISMATCH"),
        157 => Some("tecNFTOKEN_OFFER_TYPE_MISMATCH"),
        158 => Some("tecCANT_ACCEPT_OWN_NFTOKEN_OFFER"),
        159 => Some("tecINSUFFICIENT_FUNDS"),
        160 => Some("tecOBJECT_NOT_FOUND"),
        161 => Some("tecINSUFFICIENT_PAYMENT"),
        162 => Some("tecUNFUNDED_AMM"),
        163 => Some("tecAMM_BALANCE"),
        164 => Some("tecAMM_FAILED"),
        165 => Some("tecAMM_INVALID_TOKENS"),
        166 => Some("tecAMM_EMPTY"),
        167 => Some("tecAMM_NOT_EMPTY"),
        168 => Some("tecAMM_ACCOUNT"),
        169 => Some("tecINCOMPLETE"),
        170 => Some("tecXCHAIN_BAD_TRANSFER_ISSUE"),
        171 => Some("tecXCHAIN_NO_CLAIM_ID"),
        172 => Some("tecXCHAIN_BAD_CLAIM_ID"),
        173 => Some("tecXCHAIN_CLAIM_NO_QUORUM"),
        174 => Some("tecXCHAIN_PROOF_UNKNOWN_KEY"),
        175 => Some("tecXCHAIN_CREATE_ACCOUNT_NONXRP_ISSUE"),
        176 => Some("tecXCHAIN_WRONG_CHAIN"),
        177 => Some("tecXCHAIN_REWARD_MISMATCH"),
        178 => Some("tecXCHAIN_NO_SIGNERS_LIST"),
        179 => Some("tecXCHAIN_SENDING_ACCOUNT_MISMATCH"),
        180 => Some("tecXCHAIN_INSUFF_CREATE_AMOUNT"),
        181 => Some("tecXCHAIN_ACCOUNT_CREATE_PAST"),
        182 => Some("tecXCHAIN_ACCOUNT_CREATE_TOO_MANY"),
        183 => Some("tecXCHAIN_PAYMENT_FAILED"),
        184 => Some("tecXCHAIN_SELF_COMMIT"),
        185 => Some("tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR"),
        186 => Some("tecXCHAIN_CREATE_ACCOUNT_DISABLED"),
        187 => Some("tecEMPTY_DID"),
        188 => Some("tecINVALID_UPDATE_TIME"),
        189 => Some("tecTOKEN_PAIR_NOT_FOUND"),
        190 => Some("tecARRAY_EMPTY"),
        191 => Some("tecARRAY_TOO_LARGE"),
        192 => Some("tecLOCKED"),
        193 => Some("tecBAD_CREDENTIALS"),
        194 => Some("tecWRONG_ASSET"),
        195 => Some("tecLIMIT_EXCEEDED"),
        196 => Some("tecPSEUDO_ACCOUNT"),
        197 => Some("tecPRECISION_LOSS"),
        198 => Some("tecNO_DELEGATE_PERMISSION"),
        199 => Some("tecBAD_PROOF"),
        200 => Some("tecNO_SPONSOR_PERMISSION"),
        201 => Some("tecOUT_OF_GAS"),
        202 => Some("tecBYTECODE_REJECTED"),
        _ => None,
    }
}

/// Converts a canonical `rippled` metadata `TransactionResult` token string (`"tesSUCCESS"` / `"tec*"`) into its `u8` code.
#[must_use]
pub fn ter_name_to_code(name: &str) -> Option<u8> {
    match name {
        "tesSUCCESS" => Some(0),
        "tecCLAIM" => Some(100),
        "tecPATH_PARTIAL" => Some(101),
        "tecUNFUNDED_ADD" => Some(102),
        "tecUNFUNDED_OFFER" => Some(103),
        "tecUNFUNDED_PAYMENT" => Some(104),
        "tecFAILED_PROCESSING" => Some(105),
        "tecDIR_FULL" => Some(121),
        "tecINSUF_RESERVE_LINE" => Some(122),
        "tecINSUF_RESERVE_OFFER" => Some(123),
        "tecNO_DST" => Some(124),
        "tecNO_DST_INSUF_XRP" => Some(125),
        "tecNO_LINE_INSUF_RESERVE" => Some(126),
        "tecNO_LINE_REDUNDANT" => Some(127),
        "tecPATH_DRY" => Some(128),
        "tecUNFUNDED" => Some(129),
        "tecNO_ALTERNATIVE_KEY" => Some(130),
        "tecNO_REGULAR_KEY" => Some(131),
        "tecOWNERS" => Some(132),
        "tecNO_ISSUER" => Some(133),
        "tecNO_AUTH" => Some(134),
        "tecNO_LINE" => Some(135),
        "tecINSUFF_FEE" => Some(136),
        "tecFROZEN" => Some(137),
        "tecNO_TARGET" => Some(138),
        "tecNO_PERMISSION" => Some(139),
        "tecNO_ENTRY" => Some(140),
        "tecINSUFFICIENT_RESERVE" => Some(141),
        "tecNEED_MASTER_KEY" => Some(142),
        "tecDST_TAG_NEEDED" => Some(143),
        "tecINTERNAL" => Some(144),
        "tecOVERSIZE" => Some(145),
        "tecCRYPTOCONDITION_ERROR" => Some(146),
        "tecINVARIANT_FAILED" => Some(147),
        "tecEXPIRED" => Some(148),
        "tecDUPLICATE" => Some(149),
        "tecKILLED" => Some(150),
        "tecHAS_OBLIGATIONS" => Some(151),
        "tecTOO_SOON" => Some(152),
        "tecMAX_SEQUENCE_REACHED" => Some(154),
        "tecNO_SUITABLE_NFTOKEN_PAGE" => Some(155),
        "tecNFTOKEN_BUY_SELL_MISMATCH" => Some(156),
        "tecNFTOKEN_OFFER_TYPE_MISMATCH" => Some(157),
        "tecCANT_ACCEPT_OWN_NFTOKEN_OFFER" => Some(158),
        "tecINSUFFICIENT_FUNDS" => Some(159),
        "tecOBJECT_NOT_FOUND" => Some(160),
        "tecINSUFFICIENT_PAYMENT" => Some(161),
        "tecUNFUNDED_AMM" => Some(162),
        "tecAMM_BALANCE" => Some(163),
        "tecAMM_FAILED" => Some(164),
        "tecAMM_INVALID_TOKENS" => Some(165),
        "tecAMM_EMPTY" => Some(166),
        "tecAMM_NOT_EMPTY" => Some(167),
        "tecAMM_ACCOUNT" => Some(168),
        "tecINCOMPLETE" => Some(169),
        "tecXCHAIN_BAD_TRANSFER_ISSUE" => Some(170),
        "tecXCHAIN_NO_CLAIM_ID" => Some(171),
        "tecXCHAIN_BAD_CLAIM_ID" => Some(172),
        "tecXCHAIN_CLAIM_NO_QUORUM" => Some(173),
        "tecXCHAIN_PROOF_UNKNOWN_KEY" => Some(174),
        "tecXCHAIN_CREATE_ACCOUNT_NONXRP_ISSUE" => Some(175),
        "tecXCHAIN_WRONG_CHAIN" => Some(176),
        "tecXCHAIN_REWARD_MISMATCH" => Some(177),
        "tecXCHAIN_NO_SIGNERS_LIST" => Some(178),
        "tecXCHAIN_SENDING_ACCOUNT_MISMATCH" => Some(179),
        "tecXCHAIN_INSUFF_CREATE_AMOUNT" => Some(180),
        "tecXCHAIN_ACCOUNT_CREATE_PAST" => Some(181),
        "tecXCHAIN_ACCOUNT_CREATE_TOO_MANY" => Some(182),
        "tecXCHAIN_PAYMENT_FAILED" => Some(183),
        "tecXCHAIN_SELF_COMMIT" => Some(184),
        "tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR" => Some(185),
        "tecXCHAIN_CREATE_ACCOUNT_DISABLED" => Some(186),
        "tecEMPTY_DID" => Some(187),
        "tecINVALID_UPDATE_TIME" => Some(188),
        "tecTOKEN_PAIR_NOT_FOUND" => Some(189),
        "tecARRAY_EMPTY" => Some(190),
        "tecARRAY_TOO_LARGE" => Some(191),
        "tecLOCKED" => Some(192),
        "tecBAD_CREDENTIALS" => Some(193),
        "tecWRONG_ASSET" => Some(194),
        "tecLIMIT_EXCEEDED" => Some(195),
        "tecPSEUDO_ACCOUNT" => Some(196),
        "tecPRECISION_LOSS" => Some(197),
        "tecNO_DELEGATE_PERMISSION" => Some(198),
        "tecBAD_PROOF" => Some(199),
        "tecNO_SPONSOR_PERMISSION" => Some(200),
        "tecOUT_OF_GAS" => Some(201),
        "tecBYTECODE_REJECTED" => Some(202),
        _ => None,
    }
}
