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

macro_rules! enum_variant_name {
    ($variant:ident) => {
        stringify!($variant)
    };
    ($variant:ident, $custom:literal) => {
        $custom
    };
}

macro_rules! define_u16_enum {
    (
        $(#[$enum_meta:meta])*
        pub enum $enum_name:ident {
            $(
                $(#[$var_meta:meta])*
                $variant:ident = $code:literal $(=> $custom_name:literal)?,
            )*
        }
    ) => {
        $(#[$enum_meta])*
        #[repr(u16)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $enum_name {
            $(
                $(#[$var_meta])*
                $variant = $code,
            )*
        }

        impl $enum_name {
            /// Converts a raw `u16` wire code to this enum variant.
            #[must_use]
            pub const fn from_u16(code: u16) -> Option<Self> {
                match code {
                    $($code => Some(Self::$variant),)*
                    _ => None,
                }
            }

            /// Returns the canonical `rippled` JSON name for this variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => enum_variant_name!($variant $(, $custom_name)?),)*
                }
            }

            /// Looks up a variant by its canonical JSON name (case-sensitive, matching `rippled`).
            #[must_use]
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $(enum_variant_name!($variant $(, $custom_name)?) => Some(Self::$variant),)*
                    _ => None,
                }
            }

            /// Returns the `u16` wire code.
            #[must_use]
            pub const fn as_u16(self) -> u16 {
                self as u16
            }
        }

        impl From<$enum_name> for u16 {
            fn from(value: $enum_name) -> Self {
                value as u16
            }
        }

        impl TryFrom<u16> for $enum_name {
            type Error = CodecError;

            fn try_from(value: u16) -> Result<Self, Self::Error> {
                Self::from_u16(value).ok_or_else(|| {
                    CodecError::InvalidJson(format!("unknown {} {value}", stringify!($enum_name)))
                })
            }
        }

        impl fmt::Display for $enum_name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.name())
            }
        }
    };
}

define_u16_enum! {
    /// XRPL `LedgerEntryType` (`UInt16`) values (`LedgerFormats.h` & `ledger_entries.macro`).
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
        NegativeUnl = 0x004E => "NegativeUNL",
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
        XChainOwnedClaimId = 0x0071 => "XChainOwnedClaimID",
        /// Trust line / RippleState (`ltRIPPLE_STATE = 0x0072`).
        RippleState = 0x0072,
        /// Fee settings (`ltFEE_SETTINGS = 0x0073`).
        FeeSettings = 0x0073,
        /// Deprecated XChain owned create account claim ID (`ltXCHAIN_OWNED_CREATE_ACCOUNT_CLAIM_ID = 0x0074`).
        XChainOwnedCreateAccountClaimId = 0x0074 => "XChainOwnedCreateAccountClaimID",
        /// Escrow (`ltESCROW = 0x0075`).
        Escrow = 0x0075,
        /// Payment channel (`ltPAYCHAN = 0x0078`).
        PayChannel = 0x0078,
        /// Automated Market Maker (`ltAMM = 0x0079`).
        Amm = 0x0079 => "AMM",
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
}

define_u16_enum! {
    /// XRPL `TransactionType` (`UInt16`) values (`TxFormats.h` & `transactions.macro`).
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

macro_rules! define_ter_table {
    ($($code:literal => $name:literal,)*) => {
        /// Converts a `u8` metadata `TransactionResult` (`tesSUCCESS` / `tec*`) into its canonical `rippled` token string.
        #[must_use]
        pub const fn ter_code_to_name(code: u8) -> Option<&'static str> {
            match code {
                $($code => Some($name),)*
                _ => None,
            }
        }

        /// Converts a canonical `rippled` metadata `TransactionResult` token string (`"tesSUCCESS"` / `"tec*"`) into its `u8` code.
        #[must_use]
        pub fn ter_name_to_code(name: &str) -> Option<u8> {
            match name {
                $($name => Some($code),)*
                _ => None,
            }
        }
    };
}

define_ter_table! {
    0 => "tesSUCCESS",
    100 => "tecCLAIM",
    101 => "tecPATH_PARTIAL",
    102 => "tecUNFUNDED_ADD",
    103 => "tecUNFUNDED_OFFER",
    104 => "tecUNFUNDED_PAYMENT",
    105 => "tecFAILED_PROCESSING",
    121 => "tecDIR_FULL",
    122 => "tecINSUF_RESERVE_LINE",
    123 => "tecINSUF_RESERVE_OFFER",
    124 => "tecNO_DST",
    125 => "tecNO_DST_INSUF_XRP",
    126 => "tecNO_LINE_INSUF_RESERVE",
    127 => "tecNO_LINE_REDUNDANT",
    128 => "tecPATH_DRY",
    129 => "tecUNFUNDED",
    130 => "tecNO_ALTERNATIVE_KEY",
    131 => "tecNO_REGULAR_KEY",
    132 => "tecOWNERS",
    133 => "tecNO_ISSUER",
    134 => "tecNO_AUTH",
    135 => "tecNO_LINE",
    136 => "tecINSUFF_FEE",
    137 => "tecFROZEN",
    138 => "tecNO_TARGET",
    139 => "tecNO_PERMISSION",
    140 => "tecNO_ENTRY",
    141 => "tecINSUFFICIENT_RESERVE",
    142 => "tecNEED_MASTER_KEY",
    143 => "tecDST_TAG_NEEDED",
    144 => "tecINTERNAL",
    145 => "tecOVERSIZE",
    146 => "tecCRYPTOCONDITION_ERROR",
    147 => "tecINVARIANT_FAILED",
    148 => "tecEXPIRED",
    149 => "tecDUPLICATE",
    150 => "tecKILLED",
    151 => "tecHAS_OBLIGATIONS",
    152 => "tecTOO_SOON",
    154 => "tecMAX_SEQUENCE_REACHED",
    155 => "tecNO_SUITABLE_NFTOKEN_PAGE",
    156 => "tecNFTOKEN_BUY_SELL_MISMATCH",
    157 => "tecNFTOKEN_OFFER_TYPE_MISMATCH",
    158 => "tecCANT_ACCEPT_OWN_NFTOKEN_OFFER",
    159 => "tecINSUFFICIENT_FUNDS",
    160 => "tecOBJECT_NOT_FOUND",
    161 => "tecINSUFFICIENT_PAYMENT",
    162 => "tecUNFUNDED_AMM",
    163 => "tecAMM_BALANCE",
    164 => "tecAMM_FAILED",
    165 => "tecAMM_INVALID_TOKENS",
    166 => "tecAMM_EMPTY",
    167 => "tecAMM_NOT_EMPTY",
    168 => "tecAMM_ACCOUNT",
    169 => "tecINCOMPLETE",
    170 => "tecXCHAIN_BAD_TRANSFER_ISSUE",
    171 => "tecXCHAIN_NO_CLAIM_ID",
    172 => "tecXCHAIN_BAD_CLAIM_ID",
    173 => "tecXCHAIN_CLAIM_NO_QUORUM",
    174 => "tecXCHAIN_PROOF_UNKNOWN_KEY",
    175 => "tecXCHAIN_CREATE_ACCOUNT_NONXRP_ISSUE",
    176 => "tecXCHAIN_WRONG_CHAIN",
    177 => "tecXCHAIN_REWARD_MISMATCH",
    178 => "tecXCHAIN_NO_SIGNERS_LIST",
    179 => "tecXCHAIN_SENDING_ACCOUNT_MISMATCH",
    180 => "tecXCHAIN_INSUFF_CREATE_AMOUNT",
    181 => "tecXCHAIN_ACCOUNT_CREATE_PAST",
    182 => "tecXCHAIN_ACCOUNT_CREATE_TOO_MANY",
    183 => "tecXCHAIN_PAYMENT_FAILED",
    184 => "tecXCHAIN_SELF_COMMIT",
    185 => "tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR",
    186 => "tecXCHAIN_CREATE_ACCOUNT_DISABLED",
    187 => "tecEMPTY_DID",
    188 => "tecINVALID_UPDATE_TIME",
    189 => "tecTOKEN_PAIR_NOT_FOUND",
    190 => "tecARRAY_EMPTY",
    191 => "tecARRAY_TOO_LARGE",
    192 => "tecLOCKED",
    193 => "tecBAD_CREDENTIALS",
    194 => "tecWRONG_ASSET",
    195 => "tecLIMIT_EXCEEDED",
    196 => "tecPSEUDO_ACCOUNT",
    197 => "tecPRECISION_LOSS",
    198 => "tecNO_DELEGATE_PERMISSION",
    199 => "tecBAD_PROOF",
    200 => "tecNO_SPONSOR_PERMISSION",
    201 => "tecOUT_OF_GAS",
    202 => "tecBYTECODE_REJECTED",
}
