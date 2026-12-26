//! XRPL Amendments (`CARD-09` 96-amendment matrix), `Rules`, `AmendmentTable`,
//! `Amendments` SLE helpers, and config parsers.
//!
//! Matches `rippled`'s `Feature.h`, `features.macro`, `Rules.cpp`, `AmendmentTable.cpp`,
//! `fixtures/mainnet-features.txt`, and `fixtures/xrpld.cfg`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use xrpl_codec::{sf, LedgerEntryType, STArray, STObject};
use xrpl_crypto::{sha512_half, Hash256};

use crate::error::TxEngineError;
use crate::flags::{TF_GOT_MAJORITY, TF_LOST_MAJORITY};
use crate::view::ReadView;

/// Default majority hold duration required before enabling an amendment (2 weeks = 1,209,600 s).
pub const DEFAULT_AMENDMENT_MAJORITY_TIME: u32 = 1_209_600;

/// Default vote behavior for a known amendment (`rippled::VoteBehavior`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VoteBehavior {
    /// Supported, defaults to down-voting (must be explicitly up-voted or accepted).
    DefaultNo,
    /// Supported, defaults to up-voting unless explicitly vetoed.
    DefaultYes,
    /// Obsolete amendment kept supported in case it is enabled on ledger.
    Obsolete,
    /// Retired amendment (active for >= 2 years; pre-amendment code retired).
    Retired,
}

/// Static descriptor for a known XRPL amendment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmendmentInfo {
    /// Canonical amendment name (ASCII).
    pub name: &'static str,
    /// Canonical amendment ID: `sha512_half(name.as_bytes())`.
    pub id: Hash256,
    /// Whether this binary supports the amendment.
    pub supported: bool,
    /// Default validator vote behavior from `features.macro`.
    pub default_vote: VoteBehavior,
}

/// Canonical `Hash256` amendment IDs (`sha512_half(name_ascii_bytes)`).
pub mod feature_ids {
    use xrpl_crypto::Hash256;

    /// Amendment `AMM` (`8CC0774A3BF66D1D22E76BBDA8E8A232E6B6313834301B3B23E8601196AE6455`).
    pub const AMM: Hash256 = Hash256([
        0x8C, 0xC0, 0x77, 0x4A, 0x3B, 0xF6, 0x6D, 0x1D, 0x22, 0xE7, 0x6B, 0xBD, 0xA8, 0xE8, 0xA2,
        0x32, 0xE6, 0xB6, 0x31, 0x38, 0x34, 0x30, 0x1B, 0x3B, 0x23, 0xE8, 0x60, 0x11, 0x96, 0xAE,
        0x64, 0x55,
    ]);
    /// Amendment `Quantum` (`8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B`).
    pub const QUANTUM: Hash256 = Hash256([
        0x8B, 0xDE, 0x7A, 0x46, 0xA9, 0x4C, 0x20, 0x8C, 0x96, 0x8B, 0x69, 0x46, 0x59, 0xD9, 0x9F,
        0x89, 0xD5, 0x55, 0x2A, 0x1F, 0x89, 0xF1, 0x87, 0x9B, 0x73, 0x15, 0xAF, 0x2A, 0xDB, 0x3F,
        0x39, 0x0B,
    ]);
    /// Amendment `AMMClawback` (`726F944886BCDF7433203787E93DD9AA87FAB74DFE3AF4785BA03BEFC97ADA1F`).
    pub const AMM_CLAWBACK: Hash256 = Hash256([
        0x72, 0x6F, 0x94, 0x48, 0x86, 0xBC, 0xDF, 0x74, 0x33, 0x20, 0x37, 0x87, 0xE9, 0x3D, 0xD9,
        0xAA, 0x87, 0xFA, 0xB7, 0x4D, 0xFE, 0x3A, 0xF4, 0x78, 0x5B, 0xA0, 0x3B, 0xEF, 0xC9, 0x7A,
        0xDA, 0x1F,
    ]);
    /// Amendment `BatchV1_1` (`9F287AED3CDB50A7BD1ACEC24296A30C9B5230CCD136219317AC790E3B884377`).
    pub const BATCH_V1_1: Hash256 = Hash256([
        0x9F, 0x28, 0x7A, 0xED, 0x3C, 0xDB, 0x50, 0xA7, 0xBD, 0x1A, 0xCE, 0xC2, 0x42, 0x96, 0xA3,
        0x0C, 0x9B, 0x52, 0x30, 0xCC, 0xD1, 0x36, 0x21, 0x93, 0x17, 0xAC, 0x79, 0x0E, 0x3B, 0x88,
        0x43, 0x77,
    ]);
    /// Amendment `CheckCashMakesTrustLine` (`98DECF327BF79997AEC178323AD51A830E457BFC6D454DAF3E46E5EC42DC619F`).
    pub const CHECK_CASH_MAKES_TRUST_LINE: Hash256 = Hash256([
        0x98, 0xDE, 0xCF, 0x32, 0x7B, 0xF7, 0x99, 0x97, 0xAE, 0xC1, 0x78, 0x32, 0x3A, 0xD5, 0x1A,
        0x83, 0x0E, 0x45, 0x7B, 0xFC, 0x6D, 0x45, 0x4D, 0xAF, 0x3E, 0x46, 0xE5, 0xEC, 0x42, 0xDC,
        0x61, 0x9F,
    ]);
    /// Amendment `Checks` (`157D2D480E006395B76F948E3E07A45A05FE10230D88A7993C71F97AE4B1F2D1`).
    pub const CHECKS: Hash256 = Hash256([
        0x15, 0x7D, 0x2D, 0x48, 0x0E, 0x00, 0x63, 0x95, 0xB7, 0x6F, 0x94, 0x8E, 0x3E, 0x07, 0xA4,
        0x5A, 0x05, 0xFE, 0x10, 0x23, 0x0D, 0x88, 0xA7, 0x99, 0x3C, 0x71, 0xF9, 0x7A, 0xE4, 0xB1,
        0xF2, 0xD1,
    ]);
    /// Amendment `Clawback` (`56B241D7A43D40354D02A9DC4C8DF5C7A1F930D92A9035C4E12291B3CA3E1C2B`).
    pub const CLAWBACK: Hash256 = Hash256([
        0x56, 0xB2, 0x41, 0xD7, 0xA4, 0x3D, 0x40, 0x35, 0x4D, 0x02, 0xA9, 0xDC, 0x4C, 0x8D, 0xF5,
        0xC7, 0xA1, 0xF9, 0x30, 0xD9, 0x2A, 0x90, 0x35, 0xC4, 0xE1, 0x22, 0x91, 0xB3, 0xCA, 0x3E,
        0x1C, 0x2B,
    ]);
    /// Amendment `ConfidentialMPTKeyRotation` (`21443807BD06F33664D679289C81B3649E4B97BEB3F0314C39D0C1781B2BE775`).
    pub const CONFIDENTIAL_MPT_KEY_ROTATION: Hash256 = Hash256([
        0x21, 0x44, 0x38, 0x07, 0xBD, 0x06, 0xF3, 0x36, 0x64, 0xD6, 0x79, 0x28, 0x9C, 0x81, 0xB3,
        0x64, 0x9E, 0x4B, 0x97, 0xBE, 0xB3, 0xF0, 0x31, 0x4C, 0x39, 0xD0, 0xC1, 0x78, 0x1B, 0x2B,
        0xE7, 0x75,
    ]);
    /// Amendment `ConfidentialTransfer` (`2110E4A19966E2EF517C0A8C56A5F35099D7665B0BB89D7B126B30D50B86AAD5`).
    pub const CONFIDENTIAL_TRANSFER: Hash256 = Hash256([
        0x21, 0x10, 0xE4, 0xA1, 0x99, 0x66, 0xE2, 0xEF, 0x51, 0x7C, 0x0A, 0x8C, 0x56, 0xA5, 0xF3,
        0x50, 0x99, 0xD7, 0x66, 0x5B, 0x0B, 0xB8, 0x9D, 0x7B, 0x12, 0x6B, 0x30, 0xD5, 0x0B, 0x86,
        0xAA, 0xD5,
    ]);
    /// Amendment `Cosign` (`B37D84617C705B74B7291E9D03CF1F1195DD3A71E746494C4272D86E43F26A37`).
    pub const COSIGN: Hash256 = Hash256([
        0xB3, 0x7D, 0x84, 0x61, 0x7C, 0x70, 0x5B, 0x74, 0xB7, 0x29, 0x1E, 0x9D, 0x03, 0xCF, 0x1F,
        0x11, 0x95, 0xDD, 0x3A, 0x71, 0xE7, 0x46, 0x49, 0x4C, 0x42, 0x72, 0xD8, 0x6E, 0x43, 0xF2,
        0x6A, 0x37,
    ]);
    /// Amendment `Credentials` (`1CB67D082CF7D9102412D34258CEDB400E659352D3B207348889297A6D90F5EF`).
    pub const CREDENTIALS: Hash256 = Hash256([
        0x1C, 0xB6, 0x7D, 0x08, 0x2C, 0xF7, 0xD9, 0x10, 0x24, 0x12, 0xD3, 0x42, 0x58, 0xCE, 0xDB,
        0x40, 0x0E, 0x65, 0x93, 0x52, 0xD3, 0xB2, 0x07, 0x34, 0x88, 0x89, 0x29, 0x7A, 0x6D, 0x90,
        0xF5, 0xEF,
    ]);
    /// Amendment `CryptoConditions` (`1562511F573A19AE9BD103B5D6B9E01B3B46805AEC5D3C4805C902B514399146`).
    pub const CRYPTO_CONDITIONS: Hash256 = Hash256([
        0x15, 0x62, 0x51, 0x1F, 0x57, 0x3A, 0x19, 0xAE, 0x9B, 0xD1, 0x03, 0xB5, 0xD6, 0xB9, 0xE0,
        0x1B, 0x3B, 0x46, 0x80, 0x5A, 0xEC, 0x5D, 0x3C, 0x48, 0x05, 0xC9, 0x02, 0xB5, 0x14, 0x39,
        0x91, 0x46,
    ]);
    /// Amendment `CryptoConditionsSuite` (`86E83A7D2ECE3AD5FA87AB2195AE015C950469ABF0B72EAACED318F74886AE90`).
    pub const CRYPTO_CONDITIONS_SUITE: Hash256 = Hash256([
        0x86, 0xE8, 0x3A, 0x7D, 0x2E, 0xCE, 0x3A, 0xD5, 0xFA, 0x87, 0xAB, 0x21, 0x95, 0xAE, 0x01,
        0x5C, 0x95, 0x04, 0x69, 0xAB, 0xF0, 0xB7, 0x2E, 0xAA, 0xCE, 0xD3, 0x18, 0xF7, 0x48, 0x86,
        0xAE, 0x90,
    ]);
    /// Amendment `DID` (`DB432C3A09D9D5DFC7859F39AE5FF767ABC59AED0A9FB441E83B814D8946C109`).
    pub const DID: Hash256 = Hash256([
        0xDB, 0x43, 0x2C, 0x3A, 0x09, 0xD9, 0xD5, 0xDF, 0xC7, 0x85, 0x9F, 0x39, 0xAE, 0x5F, 0xF7,
        0x67, 0xAB, 0xC5, 0x9A, 0xED, 0x0A, 0x9F, 0xB4, 0x41, 0xE8, 0x3B, 0x81, 0x4D, 0x89, 0x46,
        0xC1, 0x09,
    ]);
    /// Amendment `DeepFreeze` (`DAF3A6EB04FA5DC51E8E4F23E9B7022B693EFA636F23F22664746C77B5786B23`).
    pub const DEEP_FREEZE: Hash256 = Hash256([
        0xDA, 0xF3, 0xA6, 0xEB, 0x04, 0xFA, 0x5D, 0xC5, 0x1E, 0x8E, 0x4F, 0x23, 0xE9, 0xB7, 0x02,
        0x2B, 0x69, 0x3E, 0xFA, 0x63, 0x6F, 0x23, 0xF2, 0x26, 0x64, 0x74, 0x6C, 0x77, 0xB5, 0x78,
        0x6B, 0x23,
    ]);
    /// Amendment `DeletableAccounts` (`30CD365592B8EE40489BA01AE2F7555CAC9C983145871DC82A42A31CF5BAE7D9`).
    pub const DELETABLE_ACCOUNTS: Hash256 = Hash256([
        0x30, 0xCD, 0x36, 0x55, 0x92, 0xB8, 0xEE, 0x40, 0x48, 0x9B, 0xA0, 0x1A, 0xE2, 0xF7, 0x55,
        0x5C, 0xAC, 0x9C, 0x98, 0x31, 0x45, 0x87, 0x1D, 0xC8, 0x2A, 0x42, 0xA3, 0x1C, 0xF5, 0xBA,
        0xE7, 0xD9,
    ]);
    /// Amendment `DepositAuth` (`F64E1EABBE79D55B3BB82020516CEC2C582A98A6BFE20FBE9BB6A0D233418064`).
    pub const DEPOSIT_AUTH: Hash256 = Hash256([
        0xF6, 0x4E, 0x1E, 0xAB, 0xBE, 0x79, 0xD5, 0x5B, 0x3B, 0xB8, 0x20, 0x20, 0x51, 0x6C, 0xEC,
        0x2C, 0x58, 0x2A, 0x98, 0xA6, 0xBF, 0xE2, 0x0F, 0xBE, 0x9B, 0xB6, 0xA0, 0xD2, 0x33, 0x41,
        0x80, 0x64,
    ]);
    /// Amendment `DepositPreauth` (`3CBC5C4E630A1B82380295CDA84B32B49DD066602E74E39B85EF64137FA65194`).
    pub const DEPOSIT_PREAUTH: Hash256 = Hash256([
        0x3C, 0xBC, 0x5C, 0x4E, 0x63, 0x0A, 0x1B, 0x82, 0x38, 0x02, 0x95, 0xCD, 0xA8, 0x4B, 0x32,
        0xB4, 0x9D, 0xD0, 0x66, 0x60, 0x2E, 0x74, 0xE3, 0x9B, 0x85, 0xEF, 0x64, 0x13, 0x7F, 0xA6,
        0x51, 0x94,
    ]);
    /// Amendment `DisallowIncoming` (`47C3002ABA31628447E8E9A8B315FAA935CE30183F9A9B86845E469CA2CDC3DF`).
    pub const DISALLOW_INCOMING: Hash256 = Hash256([
        0x47, 0xC3, 0x00, 0x2A, 0xBA, 0x31, 0x62, 0x84, 0x47, 0xE8, 0xE9, 0xA8, 0xB3, 0x15, 0xFA,
        0xA9, 0x35, 0xCE, 0x30, 0x18, 0x3F, 0x9A, 0x9B, 0x86, 0x84, 0x5E, 0x46, 0x9C, 0xA2, 0xCD,
        0xC3, 0xDF,
    ]);
    /// Amendment `DynamicMPT` (`58E92F338758479C06084E1B6BA366BAD8F75E5329A7F0EEAFFFDA51E5106B7F`).
    pub const DYNAMIC_MPT: Hash256 = Hash256([
        0x58, 0xE9, 0x2F, 0x33, 0x87, 0x58, 0x47, 0x9C, 0x06, 0x08, 0x4E, 0x1B, 0x6B, 0xA3, 0x66,
        0xBA, 0xD8, 0xF7, 0x5E, 0x53, 0x29, 0xA7, 0xF0, 0xEE, 0xAF, 0xFF, 0xDA, 0x51, 0xE5, 0x10,
        0x6B, 0x7F,
    ]);
    /// Amendment `DynamicNFT` (`C1CE18F2A268E6A849C27B3DE485006771B4C01B2FCEC4F18356FE92ECD6BB74`).
    pub const DYNAMIC_NFT: Hash256 = Hash256([
        0xC1, 0xCE, 0x18, 0xF2, 0xA2, 0x68, 0xE6, 0xA8, 0x49, 0xC2, 0x7B, 0x3D, 0xE4, 0x85, 0x00,
        0x67, 0x71, 0xB4, 0xC0, 0x1B, 0x2F, 0xCE, 0xC4, 0xF1, 0x83, 0x56, 0xFE, 0x92, 0xEC, 0xD6,
        0xBB, 0x74,
    ]);
    /// Amendment `CompactMetadata` (`93F4F4EBEA2297FC8BA30042ADE1E1E70E6B56B558E3CA42FAE016183ECAA619`).
    pub const COMPACT_METADATA: Hash256 = Hash256([
        0x93, 0xF4, 0xF4, 0xEB, 0xEA, 0x22, 0x97, 0xFC, 0x8B, 0xA3, 0x00, 0x42, 0xAD, 0xE1, 0xE1,
        0xE7, 0x0E, 0x6B, 0x56, 0xB5, 0x58, 0xE3, 0xCA, 0x42, 0xFA, 0xE0, 0x16, 0x18, 0x3E, 0xCA,
        0xA6, 0x19,
    ]);
    /// Amendment `EnforceInvariants` (`DC9CA96AEA1DCF83E527D1AFC916EFAF5D27388ECA4060A88817C1238CAEE0BF`).
    pub const ENFORCE_INVARIANTS: Hash256 = Hash256([
        0xDC, 0x9C, 0xA9, 0x6A, 0xEA, 0x1D, 0xCF, 0x83, 0xE5, 0x27, 0xD1, 0xAF, 0xC9, 0x16, 0xEF,
        0xAF, 0x5D, 0x27, 0x38, 0x8E, 0xCA, 0x40, 0x60, 0xA8, 0x88, 0x17, 0xC1, 0x23, 0x8C, 0xAE,
        0xE0, 0xBF,
    ]);
    /// Amendment `Escrow` (`07D43DCE529B15A10827E5E04943B496762F9A88E3268269D69C44BE49E21104`).
    pub const ESCROW: Hash256 = Hash256([
        0x07, 0xD4, 0x3D, 0xCE, 0x52, 0x9B, 0x15, 0xA1, 0x08, 0x27, 0xE5, 0xE0, 0x49, 0x43, 0xB4,
        0x96, 0x76, 0x2F, 0x9A, 0x88, 0xE3, 0x26, 0x82, 0x69, 0xD6, 0x9C, 0x44, 0xBE, 0x49, 0xE2,
        0x11, 0x04,
    ]);
    /// Amendment `ExpandedSignerList` (`B2A4DB846F0891BF2C76AB2F2ACC8F5B4EC64437135C6E56F3F859DE5FFD5856`).
    pub const EXPANDED_SIGNER_LIST: Hash256 = Hash256([
        0xB2, 0xA4, 0xDB, 0x84, 0x6F, 0x08, 0x91, 0xBF, 0x2C, 0x76, 0xAB, 0x2F, 0x2A, 0xCC, 0x8F,
        0x5B, 0x4E, 0xC6, 0x44, 0x37, 0x13, 0x5C, 0x6E, 0x56, 0xF3, 0xF8, 0x59, 0xDE, 0x5F, 0xFD,
        0x58, 0x56,
    ]);
    /// Amendment `FeeEscalation` (`42426C4D4F1009EE67080A9B7965B44656D7714D104A72F9B4369F97ABF044EE`).
    pub const FEE_ESCALATION: Hash256 = Hash256([
        0x42, 0x42, 0x6C, 0x4D, 0x4F, 0x10, 0x09, 0xEE, 0x67, 0x08, 0x0A, 0x9B, 0x79, 0x65, 0xB4,
        0x46, 0x56, 0xD7, 0x71, 0x4D, 0x10, 0x4A, 0x72, 0xF9, 0xB4, 0x36, 0x9F, 0x97, 0xAB, 0xF0,
        0x44, 0xEE,
    ]);
    /// Amendment `Flow` (`740352F2412A9909880C23A559FCECEDA3BE2126FED62FC7660D628A06927F11`).
    pub const FLOW: Hash256 = Hash256([
        0x74, 0x03, 0x52, 0xF2, 0x41, 0x2A, 0x99, 0x09, 0x88, 0x0C, 0x23, 0xA5, 0x59, 0xFC, 0xEC,
        0xED, 0xA3, 0xBE, 0x21, 0x26, 0xFE, 0xD6, 0x2F, 0xC7, 0x66, 0x0D, 0x62, 0x8A, 0x06, 0x92,
        0x7F, 0x11,
    ]);
    /// Amendment `FlowCross` (`3012E8230864E95A58C60FD61430D7E1B4D3353195F2981DC12B0C7C0950FFAC`).
    pub const FLOW_CROSS: Hash256 = Hash256([
        0x30, 0x12, 0xE8, 0x23, 0x08, 0x64, 0xE9, 0x5A, 0x58, 0xC6, 0x0F, 0xD6, 0x14, 0x30, 0xD7,
        0xE1, 0xB4, 0xD3, 0x35, 0x31, 0x95, 0xF2, 0x98, 0x1D, 0xC1, 0x2B, 0x0C, 0x7C, 0x09, 0x50,
        0xFF, 0xAC,
    ]);
    /// Amendment `FlowSortStrands` (`AF8DF7465C338AE64B1E937D6C8DA138C0D63AD5134A68792BBBE1F63356C422`).
    pub const FLOW_SORT_STRANDS: Hash256 = Hash256([
        0xAF, 0x8D, 0xF7, 0x46, 0x5C, 0x33, 0x8A, 0xE6, 0x4B, 0x1E, 0x93, 0x7D, 0x6C, 0x8D, 0xA1,
        0x38, 0xC0, 0xD6, 0x3A, 0xD5, 0x13, 0x4A, 0x68, 0x79, 0x2B, 0xBB, 0xE1, 0xF6, 0x33, 0x56,
        0xC4, 0x22,
    ]);
    /// Amendment `HardenedValidations` (`1F4AFA8FA1BC8827AD4C0F682C03A8B671DCDF6B5C4DE36D44243A684103EF88`).
    pub const HARDENED_VALIDATIONS: Hash256 = Hash256([
        0x1F, 0x4A, 0xFA, 0x8F, 0xA1, 0xBC, 0x88, 0x27, 0xAD, 0x4C, 0x0F, 0x68, 0x2C, 0x03, 0xA8,
        0xB6, 0x71, 0xDC, 0xDF, 0x6B, 0x5C, 0x4D, 0xE3, 0x6D, 0x44, 0x24, 0x3A, 0x68, 0x41, 0x03,
        0xEF, 0x88,
    ]);
    /// Amendment `ImmediateOfferKilled` (`75A7E01C505DD5A179DFE3E000A9B6F1EDDEB55A12F95579A23E15B15DC8BE5A`).
    pub const IMMEDIATE_OFFER_KILLED: Hash256 = Hash256([
        0x75, 0xA7, 0xE0, 0x1C, 0x50, 0x5D, 0xD5, 0xA1, 0x79, 0xDF, 0xE3, 0xE0, 0x00, 0xA9, 0xB6,
        0xF1, 0xED, 0xDE, 0xB5, 0x5A, 0x12, 0xF9, 0x55, 0x79, 0xA2, 0x3E, 0x15, 0xB1, 0x5D, 0xC8,
        0xBE, 0x5A,
    ]);
    /// Amendment `LendingProtocol` (`565B90CA1AB2B9D42208ED10884188C64F9E19083DECB9634AAF06EB03299509`).
    pub const LENDING_PROTOCOL: Hash256 = Hash256([
        0x56, 0x5B, 0x90, 0xCA, 0x1A, 0xB2, 0xB9, 0xD4, 0x22, 0x08, 0xED, 0x10, 0x88, 0x41, 0x88,
        0xC6, 0x4F, 0x9E, 0x19, 0x08, 0x3D, 0xEC, 0xB9, 0x63, 0x4A, 0xAF, 0x06, 0xEB, 0x03, 0x29,
        0x95, 0x09,
    ]);
    /// Amendment `LendingProtocolV1_1` (`A360E2BFD775A5B0DCE1C36C16DF31B72735A57584FD163655D2F9564F8E7AC8`).
    pub const LENDING_PROTOCOL_V1_1: Hash256 = Hash256([
        0xA3, 0x60, 0xE2, 0xBF, 0xD7, 0x75, 0xA5, 0xB0, 0xDC, 0xE1, 0xC3, 0x6C, 0x16, 0xDF, 0x31,
        0xB7, 0x27, 0x35, 0xA5, 0x75, 0x84, 0xFD, 0x16, 0x36, 0x55, 0xD2, 0xF9, 0x56, 0x4F, 0x8E,
        0x7A, 0xC8,
    ]);
    /// Amendment `LendingProtocolV1_2` (`5AE2B8F0B54FFB81E7B27BD7005C8401D9555E4F399369CA22D041F22815C824`).
    pub const LENDING_PROTOCOL_V1_2: Hash256 = Hash256([
        0x5A, 0xE2, 0xB8, 0xF0, 0xB5, 0x4F, 0xFB, 0x81, 0xE7, 0xB2, 0x7B, 0xD7, 0x00, 0x5C, 0x84,
        0x01, 0xD9, 0x55, 0x5E, 0x4F, 0x39, 0x93, 0x69, 0xCA, 0x22, 0xD0, 0x41, 0xF2, 0x28, 0x15,
        0xC8, 0x24,
    ]);
    /// Amendment `MPTokensV1` (`950AE2EA4654E47F04AA8739C0B214E242097E802FD372D24047A89AB1F5EC38`).
    pub const MP_TOKENS_V1: Hash256 = Hash256([
        0x95, 0x0A, 0xE2, 0xEA, 0x46, 0x54, 0xE4, 0x7F, 0x04, 0xAA, 0x87, 0x39, 0xC0, 0xB2, 0x14,
        0xE2, 0x42, 0x09, 0x7E, 0x80, 0x2F, 0xD3, 0x72, 0xD2, 0x40, 0x47, 0xA8, 0x9A, 0xB1, 0xF5,
        0xEC, 0x38,
    ]);
    /// Amendment `MPTokensV2` (`BE2D87DF21B690ED1497B593FDC013CC04276302380B1BD50A033DCF8DEFB2EB`).
    pub const MP_TOKENS_V2: Hash256 = Hash256([
        0xBE, 0x2D, 0x87, 0xDF, 0x21, 0xB6, 0x90, 0xED, 0x14, 0x97, 0xB5, 0x93, 0xFD, 0xC0, 0x13,
        0xCC, 0x04, 0x27, 0x63, 0x02, 0x38, 0x0B, 0x1B, 0xD5, 0x0A, 0x03, 0x3D, 0xCF, 0x8D, 0xEF,
        0xB2, 0xEB,
    ]);
    /// Amendment `MultiSign` (`4C97EBA926031A7CF7D7B36FDE3ED66DDA5421192D63DE53FFB46E43B9DC8373`).
    pub const MULTI_SIGN: Hash256 = Hash256([
        0x4C, 0x97, 0xEB, 0xA9, 0x26, 0x03, 0x1A, 0x7C, 0xF7, 0xD7, 0xB3, 0x6F, 0xDE, 0x3E, 0xD6,
        0x6D, 0xDA, 0x54, 0x21, 0x19, 0x2D, 0x63, 0xDE, 0x53, 0xFF, 0xB4, 0x6E, 0x43, 0xB9, 0xDC,
        0x83, 0x73,
    ]);
    /// Amendment `MultiSignReserve` (`586480873651E106F1D6339B0C4A8945BA705A777F3F4524626FF1FC07EFE41D`).
    pub const MULTI_SIGN_RESERVE: Hash256 = Hash256([
        0x58, 0x64, 0x80, 0x87, 0x36, 0x51, 0xE1, 0x06, 0xF1, 0xD6, 0x33, 0x9B, 0x0C, 0x4A, 0x89,
        0x45, 0xBA, 0x70, 0x5A, 0x77, 0x7F, 0x3F, 0x45, 0x24, 0x62, 0x6F, 0xF1, 0xFC, 0x07, 0xEF,
        0xE4, 0x1D,
    ]);
    /// Amendment `NFTokenMintOffer` (`EE3CF852F0506782D05E65D49E5DCC3D16D50898CD1B646BAE274863401CC3CE`).
    pub const NF_TOKEN_MINT_OFFER: Hash256 = Hash256([
        0xEE, 0x3C, 0xF8, 0x52, 0xF0, 0x50, 0x67, 0x82, 0xD0, 0x5E, 0x65, 0xD4, 0x9E, 0x5D, 0xCC,
        0x3D, 0x16, 0xD5, 0x08, 0x98, 0xCD, 0x1B, 0x64, 0x6B, 0xAE, 0x27, 0x48, 0x63, 0x40, 0x1C,
        0xC3, 0xCE,
    ]);
    /// Amendment `NegativeUNL` (`B4E4F5D2D6FB84DF7399960A732309C9FD530EAE5941838160042833625A6076`).
    pub const NEGATIVE_UNL: Hash256 = Hash256([
        0xB4, 0xE4, 0xF5, 0xD2, 0xD6, 0xFB, 0x84, 0xDF, 0x73, 0x99, 0x96, 0x0A, 0x73, 0x23, 0x09,
        0xC9, 0xFD, 0x53, 0x0E, 0xAE, 0x59, 0x41, 0x83, 0x81, 0x60, 0x04, 0x28, 0x33, 0x62, 0x5A,
        0x60, 0x76,
    ]);
    /// Amendment `NonFungibleTokensV1_1` (`32A122F1352A4C7B3A6D790362CC34749C5E57FCE896377BFDC6CCD14F6CD627`).
    pub const NON_FUNGIBLE_TOKENS_V1_1: Hash256 = Hash256([
        0x32, 0xA1, 0x22, 0xF1, 0x35, 0x2A, 0x4C, 0x7B, 0x3A, 0x6D, 0x79, 0x03, 0x62, 0xCC, 0x34,
        0x74, 0x9C, 0x5E, 0x57, 0xFC, 0xE8, 0x96, 0x37, 0x7B, 0xFD, 0xC6, 0xCC, 0xD1, 0x4F, 0x6C,
        0xD6, 0x27,
    ]);
    /// Amendment `PayChan` (`08DE7D96082187F6E6578530258C77FAABABE4C20474BDB82F04B021F1A68647`).
    pub const PAY_CHAN: Hash256 = Hash256([
        0x08, 0xDE, 0x7D, 0x96, 0x08, 0x21, 0x87, 0xF6, 0xE6, 0x57, 0x85, 0x30, 0x25, 0x8C, 0x77,
        0xFA, 0xAB, 0xAB, 0xE4, 0xC2, 0x04, 0x74, 0xBD, 0xB8, 0x2F, 0x04, 0xB0, 0x21, 0xF1, 0xA6,
        0x86, 0x47,
    ]);
    /// Amendment `PermissionDelegationV1_1` (`0F48FF561C709540328F31F1C97FD512ACC8B4E42138A161CB0E21ECA292540B`).
    pub const PERMISSION_DELEGATION_V1_1: Hash256 = Hash256([
        0x0F, 0x48, 0xFF, 0x56, 0x1C, 0x70, 0x95, 0x40, 0x32, 0x8F, 0x31, 0xF1, 0xC9, 0x7F, 0xD5,
        0x12, 0xAC, 0xC8, 0xB4, 0xE4, 0x21, 0x38, 0xA1, 0x61, 0xCB, 0x0E, 0x21, 0xEC, 0xA2, 0x92,
        0x54, 0x0B,
    ]);
    /// Amendment `PermissionedDEX` (`677E401A423E3708363A36BA8B3A7D019D21AC5ABD00387BDBEA6BDE4C91247E`).
    pub const PERMISSIONED_DEX: Hash256 = Hash256([
        0x67, 0x7E, 0x40, 0x1A, 0x42, 0x3E, 0x37, 0x08, 0x36, 0x3A, 0x36, 0xBA, 0x8B, 0x3A, 0x7D,
        0x01, 0x9D, 0x21, 0xAC, 0x5A, 0xBD, 0x00, 0x38, 0x7B, 0xDB, 0xEA, 0x6B, 0xDE, 0x4C, 0x91,
        0x24, 0x7E,
    ]);
    /// Amendment `PermissionedDomains` (`A730EB18A9D4BB52502C898589558B4CCEB4BE10044500EE5581137A2E80E849`).
    pub const PERMISSIONED_DOMAINS: Hash256 = Hash256([
        0xA7, 0x30, 0xEB, 0x18, 0xA9, 0xD4, 0xBB, 0x52, 0x50, 0x2C, 0x89, 0x85, 0x89, 0x55, 0x8B,
        0x4C, 0xCE, 0xB4, 0xBE, 0x10, 0x04, 0x45, 0x00, 0xEE, 0x55, 0x81, 0x13, 0x7A, 0x2E, 0x80,
        0xE8, 0x49,
    ]);
    /// Amendment `PriceOracle` (`96FD2F293A519AE1DB6F8BED23E4AD9119342DA7CB6BAFD00953D16C54205D8B`).
    pub const PRICE_ORACLE: Hash256 = Hash256([
        0x96, 0xFD, 0x2F, 0x29, 0x3A, 0x51, 0x9A, 0xE1, 0xDB, 0x6F, 0x8B, 0xED, 0x23, 0xE4, 0xAD,
        0x91, 0x19, 0x34, 0x2D, 0xA7, 0xCB, 0x6B, 0xAF, 0xD0, 0x09, 0x53, 0xD1, 0x6C, 0x54, 0x20,
        0x5D, 0x8B,
    ]);
    /// Amendment `RequireFullyCanonicalSig` (`00C1FC4A53E60AB02C864641002B3172F38677E29C26C5406685179B37E1EDAC`).
    pub const REQUIRE_FULLY_CANONICAL_SIG: Hash256 = Hash256([
        0x00, 0xC1, 0xFC, 0x4A, 0x53, 0xE6, 0x0A, 0xB0, 0x2C, 0x86, 0x46, 0x41, 0x00, 0x2B, 0x31,
        0x72, 0xF3, 0x86, 0x77, 0xE2, 0x9C, 0x26, 0xC5, 0x40, 0x66, 0x85, 0x17, 0x9B, 0x37, 0xE1,
        0xED, 0xAC,
    ]);
    /// Amendment `SingleAssetVault` (`81BD2619B6B3C8625AC5D0BC01DE17F06C3F0AB95C7C87C93715B87A4FD240D8`).
    pub const SINGLE_ASSET_VAULT: Hash256 = Hash256([
        0x81, 0xBD, 0x26, 0x19, 0xB6, 0xB3, 0xC8, 0x62, 0x5A, 0xC5, 0xD0, 0xBC, 0x01, 0xDE, 0x17,
        0xF0, 0x6C, 0x3F, 0x0A, 0xB9, 0x5C, 0x7C, 0x87, 0xC9, 0x37, 0x15, 0xB8, 0x7A, 0x4F, 0xD2,
        0x40, 0xD8,
    ]);
    /// Amendment `SmartEscrow` (`78ECD9CE17B0BF5B83BB3B275921FB5F5E0F672E9D24BD2E848B7C6277AE296E`).
    pub const SMART_ESCROW: Hash256 = Hash256([
        0x78, 0xEC, 0xD9, 0xCE, 0x17, 0xB0, 0xBF, 0x5B, 0x83, 0xBB, 0x3B, 0x27, 0x59, 0x21, 0xFB,
        0x5F, 0x5E, 0x0F, 0x67, 0x2E, 0x9D, 0x24, 0xBD, 0x2E, 0x84, 0x8B, 0x7C, 0x62, 0x77, 0xAE,
        0x29, 0x6E,
    ]);
    /// Amendment `SortedDirectories` (`CC5ABAE4F3EC92E94A59B1908C2BE82D2228B6485C00AFF8F22DF930D89C194E`).
    pub const SORTED_DIRECTORIES: Hash256 = Hash256([
        0xCC, 0x5A, 0xBA, 0xE4, 0xF3, 0xEC, 0x92, 0xE9, 0x4A, 0x59, 0xB1, 0x90, 0x8C, 0x2B, 0xE8,
        0x2D, 0x22, 0x28, 0xB6, 0x48, 0x5C, 0x00, 0xAF, 0xF8, 0xF2, 0x2D, 0xF9, 0x30, 0xD8, 0x9C,
        0x19, 0x4E,
    ]);
    /// Amendment `Sponsor` (`BE1F90581635DBCEBFC4678C4B54FEDDC1A17B50FD02CFE765A4132A342126AC`).
    pub const SPONSOR: Hash256 = Hash256([
        0xBE, 0x1F, 0x90, 0x58, 0x16, 0x35, 0xDB, 0xCE, 0xBF, 0xC4, 0x67, 0x8C, 0x4B, 0x54, 0xFE,
        0xDD, 0xC1, 0xA1, 0x7B, 0x50, 0xFD, 0x02, 0xCF, 0xE7, 0x65, 0xA4, 0x13, 0x2A, 0x34, 0x21,
        0x26, 0xAC,
    ]);
    /// Amendment `TickSize` (`532651B4FD58DF8922A49BA101AB3E996E5BFBF95A913B3E392504863E63B164`).
    pub const TICK_SIZE: Hash256 = Hash256([
        0x53, 0x26, 0x51, 0xB4, 0xFD, 0x58, 0xDF, 0x89, 0x22, 0xA4, 0x9B, 0xA1, 0x01, 0xAB, 0x3E,
        0x99, 0x6E, 0x5B, 0xFB, 0xF9, 0x5A, 0x91, 0x3B, 0x3E, 0x39, 0x25, 0x04, 0x86, 0x3E, 0x63,
        0xB1, 0x64,
    ]);
    /// Amendment `TicketBatch` (`955DF3FA5891195A9DAEFA1DDC6BB244B545DDE1BAA84CBB25D5F12A8DA68A0C`).
    pub const TICKET_BATCH: Hash256 = Hash256([
        0x95, 0x5D, 0xF3, 0xFA, 0x58, 0x91, 0x19, 0x5A, 0x9D, 0xAE, 0xFA, 0x1D, 0xDC, 0x6B, 0xB2,
        0x44, 0xB5, 0x45, 0xDD, 0xE1, 0xBA, 0xA8, 0x4C, 0xBB, 0x25, 0xD5, 0xF1, 0x2A, 0x8D, 0xA6,
        0x8A, 0x0C,
    ]);
    /// Amendment `TokenEscrow` (`138B968F25822EFBF54C00F97031221C47B1EAB8321D93C7C2AEAF85F04EC5DF`).
    pub const TOKEN_ESCROW: Hash256 = Hash256([
        0x13, 0x8B, 0x96, 0x8F, 0x25, 0x82, 0x2E, 0xFB, 0xF5, 0x4C, 0x00, 0xF9, 0x70, 0x31, 0x22,
        0x1C, 0x47, 0xB1, 0xEA, 0xB8, 0x32, 0x1D, 0x93, 0xC7, 0xC2, 0xAE, 0xAF, 0x85, 0xF0, 0x4E,
        0xC5, 0xDF,
    ]);
    /// Amendment `TrustSetAuth` (`6781F8368C4771B83E8B821D88F580202BCB4228075297B19E4FDC5233F1EFDC`).
    pub const TRUST_SET_AUTH: Hash256 = Hash256([
        0x67, 0x81, 0xF8, 0x36, 0x8C, 0x47, 0x71, 0xB8, 0x3E, 0x8B, 0x82, 0x1D, 0x88, 0xF5, 0x80,
        0x20, 0x2B, 0xCB, 0x42, 0x28, 0x07, 0x52, 0x97, 0xB1, 0x9E, 0x4F, 0xDC, 0x52, 0x33, 0xF1,
        0xEF, 0xDC,
    ]);
    /// Amendment `XChainBridge` (`C98D98EE9616ACD36E81FDEB8D41D349BF5F1B41DD64A0ABC1FE9AA5EA267E9C`).
    pub const X_CHAIN_BRIDGE: Hash256 = Hash256([
        0xC9, 0x8D, 0x98, 0xEE, 0x96, 0x16, 0xAC, 0xD3, 0x6E, 0x81, 0xFD, 0xEB, 0x8D, 0x41, 0xD3,
        0x49, 0xBF, 0x5F, 0x1B, 0x41, 0xDD, 0x64, 0xA0, 0xAB, 0xC1, 0xFE, 0x9A, 0xA5, 0xEA, 0x26,
        0x7E, 0x9C,
    ]);
    /// Amendment `XRPFees` (`93E516234E35E08CA689FA33A6D38E103881F8DCB53023F728C307AA89D515A7`).
    pub const XRP_FEES: Hash256 = Hash256([
        0x93, 0xE5, 0x16, 0x23, 0x4E, 0x35, 0xE0, 0x8C, 0xA6, 0x89, 0xFA, 0x33, 0xA6, 0xD3, 0x8E,
        0x10, 0x38, 0x81, 0xF8, 0xDC, 0xB5, 0x30, 0x23, 0xF7, 0x28, 0xC3, 0x07, 0xAA, 0x89, 0xD5,
        0x15, 0xA7,
    ]);
    /// Amendment `fix1201` (`B4D44CC3111ADD964E846FC57760C8B50FFCD5A82C86A72756F6B058DDDF96AD`).
    pub const FIX1201: Hash256 = Hash256([
        0xB4, 0xD4, 0x4C, 0xC3, 0x11, 0x1A, 0xDD, 0x96, 0x4E, 0x84, 0x6F, 0xC5, 0x77, 0x60, 0xC8,
        0xB5, 0x0F, 0xFC, 0xD5, 0xA8, 0x2C, 0x86, 0xA7, 0x27, 0x56, 0xF6, 0xB0, 0x58, 0xDD, 0xDF,
        0x96, 0xAD,
    ]);
    /// Amendment `fix1368` (`E2E6F2866106419B88C50045ACE96368558C345566AC8F2BDF5A5B5587F0E6FA`).
    pub const FIX1368: Hash256 = Hash256([
        0xE2, 0xE6, 0xF2, 0x86, 0x61, 0x06, 0x41, 0x9B, 0x88, 0xC5, 0x00, 0x45, 0xAC, 0xE9, 0x63,
        0x68, 0x55, 0x8C, 0x34, 0x55, 0x66, 0xAC, 0x8F, 0x2B, 0xDF, 0x5A, 0x5B, 0x55, 0x87, 0xF0,
        0xE6, 0xFA,
    ]);
    /// Amendment `fix1373` (`42EEA5E28A97824821D4EF97081FE36A54E9593C6E4F20CBAE098C69D2E072DC`).
    pub const FIX1373: Hash256 = Hash256([
        0x42, 0xEE, 0xA5, 0xE2, 0x8A, 0x97, 0x82, 0x48, 0x21, 0xD4, 0xEF, 0x97, 0x08, 0x1F, 0xE3,
        0x6A, 0x54, 0xE9, 0x59, 0x3C, 0x6E, 0x4F, 0x20, 0xCB, 0xAE, 0x09, 0x8C, 0x69, 0xD2, 0xE0,
        0x72, 0xDC,
    ]);
    /// Amendment `fix1512` (`6C92211186613F9647A89DFFBAB8F94C99D4C7E956D495270789128569177DA1`).
    pub const FIX1512: Hash256 = Hash256([
        0x6C, 0x92, 0x21, 0x11, 0x86, 0x61, 0x3F, 0x96, 0x47, 0xA8, 0x9D, 0xFF, 0xBA, 0xB8, 0xF9,
        0x4C, 0x99, 0xD4, 0xC7, 0xE9, 0x56, 0xD4, 0x95, 0x27, 0x07, 0x89, 0x12, 0x85, 0x69, 0x17,
        0x7D, 0xA1,
    ]);
    /// Amendment `fix1513` (`67A34F2CF55BFC0F93AACD5B281413176FEE195269FA6D95219A2DF738671172`).
    pub const FIX1513: Hash256 = Hash256([
        0x67, 0xA3, 0x4F, 0x2C, 0xF5, 0x5B, 0xFC, 0x0F, 0x93, 0xAA, 0xCD, 0x5B, 0x28, 0x14, 0x13,
        0x17, 0x6F, 0xEE, 0x19, 0x52, 0x69, 0xFA, 0x6D, 0x95, 0x21, 0x9A, 0x2D, 0xF7, 0x38, 0x67,
        0x11, 0x72,
    ]);
    /// Amendment `fix1515` (`5D08145F0A4983F23AFFFF514E83FAD355C5ABFBB6CAB76FB5BC8519FF5F33BE`).
    pub const FIX1515: Hash256 = Hash256([
        0x5D, 0x08, 0x14, 0x5F, 0x0A, 0x49, 0x83, 0xF2, 0x3A, 0xFF, 0xFF, 0x51, 0x4E, 0x83, 0xFA,
        0xD3, 0x55, 0xC5, 0xAB, 0xFB, 0xB6, 0xCA, 0xB7, 0x6F, 0xB5, 0xBC, 0x85, 0x19, 0xFF, 0x5F,
        0x33, 0xBE,
    ]);
    /// Amendment `fix1523` (`B9E739B8296B4A1BB29BE990B17D66E21B62A300A909F25AC55C22D6C72E1F9D`).
    pub const FIX1523: Hash256 = Hash256([
        0xB9, 0xE7, 0x39, 0xB8, 0x29, 0x6B, 0x4A, 0x1B, 0xB2, 0x9B, 0xE9, 0x90, 0xB1, 0x7D, 0x66,
        0xE2, 0x1B, 0x62, 0xA3, 0x00, 0xA9, 0x09, 0xF2, 0x5A, 0xC5, 0x5C, 0x22, 0xD6, 0xC7, 0x2E,
        0x1F, 0x9D,
    ]);
    /// Amendment `fix1528` (`1D3463A5891F9E589C5AE839FFAC4A917CE96197098A1EF22304E1BC5B98A454`).
    pub const FIX1528: Hash256 = Hash256([
        0x1D, 0x34, 0x63, 0xA5, 0x89, 0x1F, 0x9E, 0x58, 0x9C, 0x5A, 0xE8, 0x39, 0xFF, 0xAC, 0x4A,
        0x91, 0x7C, 0xE9, 0x61, 0x97, 0x09, 0x8A, 0x1E, 0xF2, 0x23, 0x04, 0xE1, 0xBC, 0x5B, 0x98,
        0xA4, 0x54,
    ]);
    /// Amendment `fix1543` (`CA7C02118BA27599528543DFE77BA6838D1B0F43B447D4D7F53523CE6A0E9AC2`).
    pub const FIX1543: Hash256 = Hash256([
        0xCA, 0x7C, 0x02, 0x11, 0x8B, 0xA2, 0x75, 0x99, 0x52, 0x85, 0x43, 0xDF, 0xE7, 0x7B, 0xA6,
        0x83, 0x8D, 0x1B, 0x0F, 0x43, 0xB4, 0x47, 0xD4, 0xD7, 0xF5, 0x35, 0x23, 0xCE, 0x6A, 0x0E,
        0x9A, 0xC2,
    ]);
    /// Amendment `fix1571` (`7117E2EC2DBF119CA55181D69819F1999ECEE1A0225A7FD2B9ED47940968479C`).
    pub const FIX1571: Hash256 = Hash256([
        0x71, 0x17, 0xE2, 0xEC, 0x2D, 0xBF, 0x11, 0x9C, 0xA5, 0x51, 0x81, 0xD6, 0x98, 0x19, 0xF1,
        0x99, 0x9E, 0xCE, 0xE1, 0xA0, 0x22, 0x5A, 0x7F, 0xD2, 0xB9, 0xED, 0x47, 0x94, 0x09, 0x68,
        0x47, 0x9C,
    ]);
    /// Amendment `fix1578` (`FBD513F1B893AC765B78F250E6FFA6A11B573209D1842ADC787C850696741288`).
    pub const FIX1578: Hash256 = Hash256([
        0xFB, 0xD5, 0x13, 0xF1, 0xB8, 0x93, 0xAC, 0x76, 0x5B, 0x78, 0xF2, 0x50, 0xE6, 0xFF, 0xA6,
        0xA1, 0x1B, 0x57, 0x32, 0x09, 0xD1, 0x84, 0x2A, 0xDC, 0x78, 0x7C, 0x85, 0x06, 0x96, 0x74,
        0x12, 0x88,
    ]);
    /// Amendment `fix1623` (`58BE9B5968C4DA7C59BA900961828B113E5490699B21877DEF9A31E9D0FE5D5F`).
    pub const FIX1623: Hash256 = Hash256([
        0x58, 0xBE, 0x9B, 0x59, 0x68, 0xC4, 0xDA, 0x7C, 0x59, 0xBA, 0x90, 0x09, 0x61, 0x82, 0x8B,
        0x11, 0x3E, 0x54, 0x90, 0x69, 0x9B, 0x21, 0x87, 0x7D, 0xEF, 0x9A, 0x31, 0xE9, 0xD0, 0xFE,
        0x5D, 0x5F,
    ]);
    /// Amendment `fix1781` (`25BA44241B3BD880770BFA4DA21C7180576831855368CBEC6A3154FDE4A7676E`).
    pub const FIX1781: Hash256 = Hash256([
        0x25, 0xBA, 0x44, 0x24, 0x1B, 0x3B, 0xD8, 0x80, 0x77, 0x0B, 0xFA, 0x4D, 0xA2, 0x1C, 0x71,
        0x80, 0x57, 0x68, 0x31, 0x85, 0x53, 0x68, 0xCB, 0xEC, 0x6A, 0x31, 0x54, 0xFD, 0xE4, 0xA7,
        0x67, 0x6E,
    ]);
    /// Amendment `fixAMMClawbackRounding` (`5E9586DB3D765B4C5794658FB6BB385071E9838DF4016027E6E26820C8526724`).
    pub const FIX_AMM_CLAWBACK_ROUNDING: Hash256 = Hash256([
        0x5E, 0x95, 0x86, 0xDB, 0x3D, 0x76, 0x5B, 0x4C, 0x57, 0x94, 0x65, 0x8F, 0xB6, 0xBB, 0x38,
        0x50, 0x71, 0xE9, 0x83, 0x8D, 0xF4, 0x01, 0x60, 0x27, 0xE6, 0xE2, 0x68, 0x20, 0xC8, 0x52,
        0x67, 0x24,
    ]);
    /// Amendment `fixAMMOverflowOffer` (`12523DF04B553A0B1AD74F42DDB741DE8DC06A03FC089A0EF197E2A87F1D8107`).
    pub const FIX_AMM_OVERFLOW_OFFER: Hash256 = Hash256([
        0x12, 0x52, 0x3D, 0xF0, 0x4B, 0x55, 0x3A, 0x0B, 0x1A, 0xD7, 0x4F, 0x42, 0xDD, 0xB7, 0x41,
        0xDE, 0x8D, 0xC0, 0x6A, 0x03, 0xFC, 0x08, 0x9A, 0x0E, 0xF1, 0x97, 0xE2, 0xA8, 0x7F, 0x1D,
        0x81, 0x07,
    ]);
    /// Amendment `fixAMMv1_1` (`35291ADD2D79EB6991343BDA0912269C817D0F094B02226C1C14AD2858962ED4`).
    pub const FIX_AM_MV1_1: Hash256 = Hash256([
        0x35, 0x29, 0x1A, 0xDD, 0x2D, 0x79, 0xEB, 0x69, 0x91, 0x34, 0x3B, 0xDA, 0x09, 0x12, 0x26,
        0x9C, 0x81, 0x7D, 0x0F, 0x09, 0x4B, 0x02, 0x22, 0x6C, 0x1C, 0x14, 0xAD, 0x28, 0x58, 0x96,
        0x2E, 0xD4,
    ]);
    /// Amendment `fixAMMv1_2` (`1E7ED950F2F13C4F8E2A54103B74D57D5D298FFDBD005936164EE9E6484C438C`).
    pub const FIX_AM_MV1_2: Hash256 = Hash256([
        0x1E, 0x7E, 0xD9, 0x50, 0xF2, 0xF1, 0x3C, 0x4F, 0x8E, 0x2A, 0x54, 0x10, 0x3B, 0x74, 0xD5,
        0x7D, 0x5D, 0x29, 0x8F, 0xFD, 0xBD, 0x00, 0x59, 0x36, 0x16, 0x4E, 0xE9, 0xE6, 0x48, 0x4C,
        0x43, 0x8C,
    ]);
    /// Amendment `fixAMMv1_3` (`7CA70A7674A26FA517412858659EBC7EDEEF7D2D608824464E6FDEFD06854E14`).
    pub const FIX_AM_MV1_3: Hash256 = Hash256([
        0x7C, 0xA7, 0x0A, 0x76, 0x74, 0xA2, 0x6F, 0xA5, 0x17, 0x41, 0x28, 0x58, 0x65, 0x9E, 0xBC,
        0x7E, 0xDE, 0xEF, 0x7D, 0x2D, 0x60, 0x88, 0x24, 0x46, 0x4E, 0x6F, 0xDE, 0xFD, 0x06, 0x85,
        0x4E, 0x14,
    ]);
    /// Amendment `fixAmendmentMajorityCalc` (`4F46DF03559967AC60F2EB272FEFE3928A7594A45FF774B87A7E540DB0F8F068`).
    pub const FIX_AMENDMENT_MAJORITY_CALC: Hash256 = Hash256([
        0x4F, 0x46, 0xDF, 0x03, 0x55, 0x99, 0x67, 0xAC, 0x60, 0xF2, 0xEB, 0x27, 0x2F, 0xEF, 0xE3,
        0x92, 0x8A, 0x75, 0x94, 0xA4, 0x5F, 0xF7, 0x74, 0xB8, 0x7A, 0x7E, 0x54, 0x0D, 0xB0, 0xF8,
        0xF0, 0x68,
    ]);
    /// Amendment `fixBatchV1_2` (`14A2B45E48A4A124D1BBA657AC7B0DC3D5EA8C256C89E8F0D8142D32960A7944`).
    pub const FIX_BATCH_V1_2: Hash256 = Hash256([
        0x14, 0xA2, 0xB4, 0x5E, 0x48, 0xA4, 0xA1, 0x24, 0xD1, 0xBB, 0xA6, 0x57, 0xAC, 0x7B, 0x0D,
        0xC3, 0xD5, 0xEA, 0x8C, 0x25, 0x6C, 0x89, 0xE8, 0xF0, 0xD8, 0x14, 0x2D, 0x32, 0x96, 0x0A,
        0x79, 0x44,
    ]);
    /// Amendment `fixCheckThreading` (`8F81B066ED20DAECA20DF57187767685EEF3980B228E0667A650BAF24426D3B4`).
    pub const FIX_CHECK_THREADING: Hash256 = Hash256([
        0x8F, 0x81, 0xB0, 0x66, 0xED, 0x20, 0xDA, 0xEC, 0xA2, 0x0D, 0xF5, 0x71, 0x87, 0x76, 0x76,
        0x85, 0xEE, 0xF3, 0x98, 0x0B, 0x22, 0x8E, 0x06, 0x67, 0xA6, 0x50, 0xBA, 0xF2, 0x44, 0x26,
        0xD3, 0xB4,
    ]);
    /// Amendment `fixCleanup3_1_3` (`303ACB16CF8DBD3B5C34F131A9D19A7DE01AE05F480A8A682B869D1B4AAC8CFC`).
    pub const FIX_CLEANUP3_1_3: Hash256 = Hash256([
        0x30, 0x3A, 0xCB, 0x16, 0xCF, 0x8D, 0xBD, 0x3B, 0x5C, 0x34, 0xF1, 0x31, 0xA9, 0xD1, 0x9A,
        0x7D, 0xE0, 0x1A, 0xE0, 0x5F, 0x48, 0x0A, 0x8A, 0x68, 0x2B, 0x86, 0x9D, 0x1B, 0x4A, 0xAC,
        0x8C, 0xFC,
    ]);
    /// Amendment `fixCleanup3_2_0` (`21B8D2F76F68E11E9C077A43BBBC394136E9987E99DDB73966DD68419467E431`).
    pub const FIX_CLEANUP3_2_0: Hash256 = Hash256([
        0x21, 0xB8, 0xD2, 0xF7, 0x6F, 0x68, 0xE1, 0x1E, 0x9C, 0x07, 0x7A, 0x43, 0xBB, 0xBC, 0x39,
        0x41, 0x36, 0xE9, 0x98, 0x7E, 0x99, 0xDD, 0xB7, 0x39, 0x66, 0xDD, 0x68, 0x41, 0x94, 0x67,
        0xE4, 0x31,
    ]);
    /// Amendment `fixCleanup3_3_0` (`3298D47E1F3A8A24FECAA30F699B8FE1DD234E072834BA099AD8180FFCE0FEC4`).
    pub const FIX_CLEANUP3_3_0: Hash256 = Hash256([
        0x32, 0x98, 0xD4, 0x7E, 0x1F, 0x3A, 0x8A, 0x24, 0xFE, 0xCA, 0xA3, 0x0F, 0x69, 0x9B, 0x8F,
        0xE1, 0xDD, 0x23, 0x4E, 0x07, 0x28, 0x34, 0xBA, 0x09, 0x9A, 0xD8, 0x18, 0x0F, 0xFC, 0xE0,
        0xFE, 0xC4,
    ]);
    /// Amendment `fixCleanup3_4_0` (`98433DD001A5737F773D74F8CA2A25A065089C73B2E611C760BAF369E4FECA76`).
    pub const FIX_CLEANUP3_4_0: Hash256 = Hash256([
        0x98, 0x43, 0x3D, 0xD0, 0x01, 0xA5, 0x73, 0x7F, 0x77, 0x3D, 0x74, 0xF8, 0xCA, 0x2A, 0x25,
        0xA0, 0x65, 0x08, 0x9C, 0x73, 0xB2, 0xE6, 0x11, 0xC7, 0x60, 0xBA, 0xF3, 0x69, 0xE4, 0xFE,
        0xCA, 0x76,
    ]);
    /// Amendment `fixCleanup3_5_0` (`7300E10109D19BF1E87ACE63D3A79CD4ED6B9851C37D93ED94DE9BD41CF56835`).
    pub const FIX_CLEANUP3_5_0: Hash256 = Hash256([
        0x73, 0x00, 0xE1, 0x01, 0x09, 0xD1, 0x9B, 0xF1, 0xE8, 0x7A, 0xCE, 0x63, 0xD3, 0xA7, 0x9C,
        0xD4, 0xED, 0x6B, 0x98, 0x51, 0xC3, 0x7D, 0x93, 0xED, 0x94, 0xDE, 0x9B, 0xD4, 0x1C, 0xF5,
        0x68, 0x35,
    ]);
    /// Amendment `fixCleanup3_6_0` (`1A5755ACB11982B7D636A9EFCC67A678F8897BC04BEB90D0E6ABD7779148439F`).
    pub const FIX_CLEANUP3_6_0: Hash256 = Hash256([
        0x1A, 0x57, 0x55, 0xAC, 0xB1, 0x19, 0x82, 0xB7, 0xD6, 0x36, 0xA9, 0xEF, 0xCC, 0x67, 0xA6,
        0x78, 0xF8, 0x89, 0x7B, 0xC0, 0x4B, 0xEB, 0x90, 0xD0, 0xE6, 0xAB, 0xD7, 0x77, 0x91, 0x48,
        0x43, 0x9F,
    ]);
    /// Amendment `fixDirectoryLimit` (`41765F664A8D67FF03DDB1C1A893DE6273690BA340A6C2B07C8D29D0DD013D3A`).
    pub const FIX_DIRECTORY_LIMIT: Hash256 = Hash256([
        0x41, 0x76, 0x5F, 0x66, 0x4A, 0x8D, 0x67, 0xFF, 0x03, 0xDD, 0xB1, 0xC1, 0xA8, 0x93, 0xDE,
        0x62, 0x73, 0x69, 0x0B, 0xA3, 0x40, 0xA6, 0xC2, 0xB0, 0x7C, 0x8D, 0x29, 0xD0, 0xDD, 0x01,
        0x3D, 0x3A,
    ]);
    /// Amendment `fixDisallowIncomingV1` (`15D61F0C6DB6A2F86BCF96F1E2444FEC54E705923339EC175BD3E517C8B3FF91`).
    pub const FIX_DISALLOW_INCOMING_V1: Hash256 = Hash256([
        0x15, 0xD6, 0x1F, 0x0C, 0x6D, 0xB6, 0xA2, 0xF8, 0x6B, 0xCF, 0x96, 0xF1, 0xE2, 0x44, 0x4F,
        0xEC, 0x54, 0xE7, 0x05, 0x92, 0x33, 0x39, 0xEC, 0x17, 0x5B, 0xD3, 0xE5, 0x17, 0xC8, 0xB3,
        0xFF, 0x91,
    ]);
    /// Amendment `fixEmptyDID` (`755C971C29971C9F20C6F080F2ED96F87884E40AD19554A5EBECDCEC8A1F77FE`).
    pub const FIX_EMPTY_DID: Hash256 = Hash256([
        0x75, 0x5C, 0x97, 0x1C, 0x29, 0x97, 0x1C, 0x9F, 0x20, 0xC6, 0xF0, 0x80, 0xF2, 0xED, 0x96,
        0xF8, 0x78, 0x84, 0xE4, 0x0A, 0xD1, 0x95, 0x54, 0xA5, 0xEB, 0xEC, 0xDC, 0xEC, 0x8A, 0x1F,
        0x77, 0xFE,
    ]);
    /// Amendment `fixEnforceNFTokenTrustline` (`763C37B352BE8C7A04E810F8E462644C45AFEAD624BF3894A08E5C917CF9FF39`).
    pub const FIX_ENFORCE_NF_TOKEN_TRUSTLINE: Hash256 = Hash256([
        0x76, 0x3C, 0x37, 0xB3, 0x52, 0xBE, 0x8C, 0x7A, 0x04, 0xE8, 0x10, 0xF8, 0xE4, 0x62, 0x64,
        0x4C, 0x45, 0xAF, 0xEA, 0xD6, 0x24, 0xBF, 0x38, 0x94, 0xA0, 0x8E, 0x5C, 0x91, 0x7C, 0xF9,
        0xFF, 0x39,
    ]);
    /// Amendment `fixEnforceNFTokenTrustlineV2` (`B32752F7DCC41FB86534118FC4EEC8F56E7BD0A7DB60FD73F93F257233C08E3A`).
    pub const FIX_ENFORCE_NF_TOKEN_TRUSTLINE_V2: Hash256 = Hash256([
        0xB3, 0x27, 0x52, 0xF7, 0xDC, 0xC4, 0x1F, 0xB8, 0x65, 0x34, 0x11, 0x8F, 0xC4, 0xEE, 0xC8,
        0xF5, 0x6E, 0x7B, 0xD0, 0xA7, 0xDB, 0x60, 0xFD, 0x73, 0xF9, 0x3F, 0x25, 0x72, 0x33, 0xC0,
        0x8E, 0x3A,
    ]);
    /// Amendment `fixFillOrKill` (`3318EA0CF0755AF15DAC19F2B5C5BCBFF4B78BDD57609ACCAABE2C41309B051A`).
    pub const FIX_FILL_OR_KILL: Hash256 = Hash256([
        0x33, 0x18, 0xEA, 0x0C, 0xF0, 0x75, 0x5A, 0xF1, 0x5D, 0xAC, 0x19, 0xF2, 0xB5, 0xC5, 0xBC,
        0xBF, 0xF4, 0xB7, 0x8B, 0xDD, 0x57, 0x60, 0x9A, 0xCC, 0xAA, 0xBE, 0x2C, 0x41, 0x30, 0x9B,
        0x05, 0x1A,
    ]);
    /// Amendment `fixFrozenLPTokenTransfer` (`83FD6594FF83C1D105BD2B41D7E242D86ECB4A8220BD9AF4DA35CB0F69E39B2A`).
    pub const FIX_FROZEN_LP_TOKEN_TRANSFER: Hash256 = Hash256([
        0x83, 0xFD, 0x65, 0x94, 0xFF, 0x83, 0xC1, 0xD1, 0x05, 0xBD, 0x2B, 0x41, 0xD7, 0xE2, 0x42,
        0xD8, 0x6E, 0xCB, 0x4A, 0x82, 0x20, 0xBD, 0x9A, 0xF4, 0xDA, 0x35, 0xCB, 0x0F, 0x69, 0xE3,
        0x9B, 0x2A,
    ]);
    /// Amendment `fixIncludeKeyletFields` (`6143A27B71F7DAF9330ECA7C5EC3D54C8083A4FDEF7016737EEC06AB61E82EE0`).
    pub const FIX_INCLUDE_KEYLET_FIELDS: Hash256 = Hash256([
        0x61, 0x43, 0xA2, 0x7B, 0x71, 0xF7, 0xDA, 0xF9, 0x33, 0x0E, 0xCA, 0x7C, 0x5E, 0xC3, 0xD5,
        0x4C, 0x80, 0x83, 0xA4, 0xFD, 0xEF, 0x70, 0x16, 0x73, 0x7E, 0xEC, 0x06, 0xAB, 0x61, 0xE8,
        0x2E, 0xE0,
    ]);
    /// Amendment `fixInnerObjTemplate` (`C393B3AEEBF575E475F0C60D5E4241B2070CC4D0EB6C4846B1A07508FAEFC485`).
    pub const FIX_INNER_OBJ_TEMPLATE: Hash256 = Hash256([
        0xC3, 0x93, 0xB3, 0xAE, 0xEB, 0xF5, 0x75, 0xE4, 0x75, 0xF0, 0xC6, 0x0D, 0x5E, 0x42, 0x41,
        0xB2, 0x07, 0x0C, 0xC4, 0xD0, 0xEB, 0x6C, 0x48, 0x46, 0xB1, 0xA0, 0x75, 0x08, 0xFA, 0xEF,
        0xC4, 0x85,
    ]);
    /// Amendment `fixInnerObjTemplate2` (`9196110C23EA879B4229E51C286180C7D02166DA712559F634372F5264D0EC59`).
    pub const FIX_INNER_OBJ_TEMPLATE2: Hash256 = Hash256([
        0x91, 0x96, 0x11, 0x0C, 0x23, 0xEA, 0x87, 0x9B, 0x42, 0x29, 0xE5, 0x1C, 0x28, 0x61, 0x80,
        0xC7, 0xD0, 0x21, 0x66, 0xDA, 0x71, 0x25, 0x59, 0xF6, 0x34, 0x37, 0x2F, 0x52, 0x64, 0xD0,
        0xEC, 0x59,
    ]);
    /// Amendment `fixInvalidTxFlags` (`8EC4304A06AF03BE953EA6EDA494864F6F3F30AA002BABA35869FBB8C6AE5D52`).
    pub const FIX_INVALID_TX_FLAGS: Hash256 = Hash256([
        0x8E, 0xC4, 0x30, 0x4A, 0x06, 0xAF, 0x03, 0xBE, 0x95, 0x3E, 0xA6, 0xED, 0xA4, 0x94, 0x86,
        0x4F, 0x6F, 0x3F, 0x30, 0xAA, 0x00, 0x2B, 0xAB, 0xA3, 0x58, 0x69, 0xFB, 0xB8, 0xC6, 0xAE,
        0x5D, 0x52,
    ]);
    /// Amendment `fixMPTDeliveredAmount` (`AB8D932A5F338903FE5BCBD80B611FFED70839ABA3170E9CE01D947C0EDEDCF2`).
    pub const FIX_MPT_DELIVERED_AMOUNT: Hash256 = Hash256([
        0xAB, 0x8D, 0x93, 0x2A, 0x5F, 0x33, 0x89, 0x03, 0xFE, 0x5B, 0xCB, 0xD8, 0x0B, 0x61, 0x1F,
        0xFE, 0xD7, 0x08, 0x39, 0xAB, 0xA3, 0x17, 0x0E, 0x9C, 0xE0, 0x1D, 0x94, 0x7C, 0x0E, 0xDE,
        0xDC, 0xF2,
    ]);
    /// Amendment `fixMasterKeyAsRegularKey` (`C4483A1896170C66C098DEA5B0E024309C60DC960DE5F01CD7AF986AA3D9AD37`).
    pub const FIX_MASTER_KEY_AS_REGULAR_KEY: Hash256 = Hash256([
        0xC4, 0x48, 0x3A, 0x18, 0x96, 0x17, 0x0C, 0x66, 0xC0, 0x98, 0xDE, 0xA5, 0xB0, 0xE0, 0x24,
        0x30, 0x9C, 0x60, 0xDC, 0x96, 0x0D, 0xE5, 0xF0, 0x1C, 0xD7, 0xAF, 0x98, 0x6A, 0xA3, 0xD9,
        0xAD, 0x37,
    ]);
    /// Amendment `fixNFTokenPageLinks` (`C7981B764EC4439123A86CC7CCBA436E9B3FF73B3F10A0AE51882E404522FC41`).
    pub const FIX_NF_TOKEN_PAGE_LINKS: Hash256 = Hash256([
        0xC7, 0x98, 0x1B, 0x76, 0x4E, 0xC4, 0x43, 0x91, 0x23, 0xA8, 0x6C, 0xC7, 0xCC, 0xBA, 0x43,
        0x6E, 0x9B, 0x3F, 0xF7, 0x3B, 0x3F, 0x10, 0xA0, 0xAE, 0x51, 0x88, 0x2E, 0x40, 0x45, 0x22,
        0xFC, 0x41,
    ]);
    /// Amendment `fixNFTokenRemint` (`AE35ABDEFBDE520372B31C957020B34A7A4A9DC3115A69803A44016477C84D6E`).
    pub const FIX_NF_TOKEN_REMINT: Hash256 = Hash256([
        0xAE, 0x35, 0xAB, 0xDE, 0xFB, 0xDE, 0x52, 0x03, 0x72, 0xB3, 0x1C, 0x95, 0x70, 0x20, 0xB3,
        0x4A, 0x7A, 0x4A, 0x9D, 0xC3, 0x11, 0x5A, 0x69, 0x80, 0x3A, 0x44, 0x01, 0x64, 0x77, 0xC8,
        0x4D, 0x6E,
    ]);
    /// Amendment `fixNFTokenReserve` (`03BDC0099C4E14163ADA272C1B6F6FABB448CC3E51F522F978041E4B57D9158C`).
    pub const FIX_NF_TOKEN_RESERVE: Hash256 = Hash256([
        0x03, 0xBD, 0xC0, 0x09, 0x9C, 0x4E, 0x14, 0x16, 0x3A, 0xDA, 0x27, 0x2C, 0x1B, 0x6F, 0x6F,
        0xAB, 0xB4, 0x48, 0xCC, 0x3E, 0x51, 0xF5, 0x22, 0xF9, 0x78, 0x04, 0x1E, 0x4B, 0x57, 0xD9,
        0x15, 0x8C,
    ]);
    /// Amendment `fixNonFungibleTokensV1_2` (`73761231F7F3D94EC3D8C63D91BDD0D89045C6F71B917D1925C01253515A6669`).
    pub const FIX_NON_FUNGIBLE_TOKENS_V1_2: Hash256 = Hash256([
        0x73, 0x76, 0x12, 0x31, 0xF7, 0xF3, 0xD9, 0x4E, 0xC3, 0xD8, 0xC6, 0x3D, 0x91, 0xBD, 0xD0,
        0xD8, 0x90, 0x45, 0xC6, 0xF7, 0x1B, 0x91, 0x7D, 0x19, 0x25, 0xC0, 0x12, 0x53, 0x51, 0x5A,
        0x66, 0x69,
    ]);
    /// Amendment `fixPayChanCancelAfter` (`D3456A862DC07E382827981CA02E21946E641877F19B8889031CC57FDCAC83E2`).
    pub const FIX_PAY_CHAN_CANCEL_AFTER: Hash256 = Hash256([
        0xD3, 0x45, 0x6A, 0x86, 0x2D, 0xC0, 0x7E, 0x38, 0x28, 0x27, 0x98, 0x1C, 0xA0, 0x2E, 0x21,
        0x94, 0x6E, 0x64, 0x18, 0x77, 0xF1, 0x9B, 0x88, 0x89, 0x03, 0x1C, 0xC5, 0x7F, 0xDC, 0xAC,
        0x83, 0xE2,
    ]);
    /// Amendment `fixPayChanRecipientOwnerDir` (`621A0B264970359869E3C0363A899909AAB7A887C8B73519E4ECF952D33258A8`).
    pub const FIX_PAY_CHAN_RECIPIENT_OWNER_DIR: Hash256 = Hash256([
        0x62, 0x1A, 0x0B, 0x26, 0x49, 0x70, 0x35, 0x98, 0x69, 0xE3, 0xC0, 0x36, 0x3A, 0x89, 0x99,
        0x09, 0xAA, 0xB7, 0xA8, 0x87, 0xC8, 0xB7, 0x35, 0x19, 0xE4, 0xEC, 0xF9, 0x52, 0xD3, 0x32,
        0x58, 0xA8,
    ]);
    /// Amendment `fixPreviousTxnID` (`7BB62DC13EC72B775091E9C71BF8CF97E122647693B50C5E87A80DFD6FCFAC50`).
    pub const FIX_PREVIOUS_TXN_ID: Hash256 = Hash256([
        0x7B, 0xB6, 0x2D, 0xC1, 0x3E, 0xC7, 0x2B, 0x77, 0x50, 0x91, 0xE9, 0xC7, 0x1B, 0xF8, 0xCF,
        0x97, 0xE1, 0x22, 0x64, 0x76, 0x93, 0xB5, 0x0C, 0x5E, 0x87, 0xA8, 0x0D, 0xFD, 0x6F, 0xCF,
        0xAC, 0x50,
    ]);
    /// Amendment `fixPriceOracleOrder` (`FF2D1E13CF6D22427111B967BD504917F63A900CECD320D6FD3AC9FA90344631`).
    pub const FIX_PRICE_ORACLE_ORDER: Hash256 = Hash256([
        0xFF, 0x2D, 0x1E, 0x13, 0xCF, 0x6D, 0x22, 0x42, 0x71, 0x11, 0xB9, 0x67, 0xBD, 0x50, 0x49,
        0x17, 0xF6, 0x3A, 0x90, 0x0C, 0xEC, 0xD3, 0x20, 0xD6, 0xFD, 0x3A, 0xC9, 0xFA, 0x90, 0x34,
        0x46, 0x31,
    ]);
    /// Amendment `fixQualityUpperBound` (`89308AF3B8B10B7192C4E613E1D2E4D9BA64B2EE2D5232402AE82A6A7220D953`).
    pub const FIX_QUALITY_UPPER_BOUND: Hash256 = Hash256([
        0x89, 0x30, 0x8A, 0xF3, 0xB8, 0xB1, 0x0B, 0x71, 0x92, 0xC4, 0xE6, 0x13, 0xE1, 0xD2, 0xE4,
        0xD9, 0xBA, 0x64, 0xB2, 0xEE, 0x2D, 0x52, 0x32, 0x40, 0x2A, 0xE8, 0x2A, 0x6A, 0x72, 0x20,
        0xD9, 0x53,
    ]);
    /// Amendment `fixReducedOffersV1` (`27CD95EE8E1E5A537FF2F89B6CEB7C622E78E9374EBD7DCBEDFAE21CD6F16E0A`).
    pub const FIX_REDUCED_OFFERS_V1: Hash256 = Hash256([
        0x27, 0xCD, 0x95, 0xEE, 0x8E, 0x1E, 0x5A, 0x53, 0x7F, 0xF2, 0xF8, 0x9B, 0x6C, 0xEB, 0x7C,
        0x62, 0x2E, 0x78, 0xE9, 0x37, 0x4E, 0xBD, 0x7D, 0xCB, 0xED, 0xFA, 0xE2, 0x1C, 0xD6, 0xF1,
        0x6E, 0x0A,
    ]);
    /// Amendment `fixReducedOffersV2` (`31E0DA76FB8FB527CADCDF0E61CB9C94120966328EFA9DCA202135BAF319C0BA`).
    pub const FIX_REDUCED_OFFERS_V2: Hash256 = Hash256([
        0x31, 0xE0, 0xDA, 0x76, 0xFB, 0x8F, 0xB5, 0x27, 0xCA, 0xDC, 0xDF, 0x0E, 0x61, 0xCB, 0x9C,
        0x94, 0x12, 0x09, 0x66, 0x32, 0x8E, 0xFA, 0x9D, 0xCA, 0x20, 0x21, 0x35, 0xBA, 0xF3, 0x19,
        0xC0, 0xBA,
    ]);
    /// Amendment `fixRemoveNFTokenAutoTrustLine` (`DF8B4536989BDACE3F934F29423848B9F1D76D09BE6A1FCFE7E7F06AA26ABEAD`).
    pub const FIX_REMOVE_NF_TOKEN_AUTO_TRUST_LINE: Hash256 = Hash256([
        0xDF, 0x8B, 0x45, 0x36, 0x98, 0x9B, 0xDA, 0xCE, 0x3F, 0x93, 0x4F, 0x29, 0x42, 0x38, 0x48,
        0xB9, 0xF1, 0xD7, 0x6D, 0x09, 0xBE, 0x6A, 0x1F, 0xCF, 0xE7, 0xE7, 0xF0, 0x6A, 0xA2, 0x6A,
        0xBE, 0xAD,
    ]);
    /// Amendment `fixRmSmallIncreasedQOffers` (`B6B3EEDC0267AB50491FDC450A398AF30DBCD977CECED8BEF2499CAB5DAC19E2`).
    pub const FIX_RM_SMALL_INCREASED_Q_OFFERS: Hash256 = Hash256([
        0xB6, 0xB3, 0xEE, 0xDC, 0x02, 0x67, 0xAB, 0x50, 0x49, 0x1F, 0xDC, 0x45, 0x0A, 0x39, 0x8A,
        0xF3, 0x0D, 0xBC, 0xD9, 0x77, 0xCE, 0xCE, 0xD8, 0xBE, 0xF2, 0x49, 0x9C, 0xAB, 0x5D, 0xAC,
        0x19, 0xE2,
    ]);
    /// Amendment `fixSTAmountCanonicalize` (`452F5906C46D46F407883344BFDD90E672B672C5E9943DB4891E3A34FEEEB9DB`).
    pub const FIX_ST_AMOUNT_CANONICALIZE: Hash256 = Hash256([
        0x45, 0x2F, 0x59, 0x06, 0xC4, 0x6D, 0x46, 0xF4, 0x07, 0x88, 0x33, 0x44, 0xBF, 0xDD, 0x90,
        0xE6, 0x72, 0xB6, 0x72, 0xC5, 0xE9, 0x94, 0x3D, 0xB4, 0x89, 0x1E, 0x3A, 0x34, 0xFE, 0xEE,
        0xB9, 0xDB,
    ]);
    /// Amendment `fixTakerDryOfferRemoval` (`2CD5286D8D687E98B41102BDD797198E81EA41DF7BD104E6561FEB104EFF2561`).
    pub const FIX_TAKER_DRY_OFFER_REMOVAL: Hash256 = Hash256([
        0x2C, 0xD5, 0x28, 0x6D, 0x8D, 0x68, 0x7E, 0x98, 0xB4, 0x11, 0x02, 0xBD, 0xD7, 0x97, 0x19,
        0x8E, 0x81, 0xEA, 0x41, 0xDF, 0x7B, 0xD1, 0x04, 0xE6, 0x56, 0x1F, 0xEB, 0x10, 0x4E, 0xFF,
        0x25, 0x61,
    ]);
    /// Amendment `fixTokenEscrowV1` (`32B8614321F7E070419115ABEAB1742EA20F3E3AF34432B5E2F474F8083260DC`).
    pub const FIX_TOKEN_ESCROW_V1: Hash256 = Hash256([
        0x32, 0xB8, 0x61, 0x43, 0x21, 0xF7, 0xE0, 0x70, 0x41, 0x91, 0x15, 0xAB, 0xEA, 0xB1, 0x74,
        0x2E, 0xA2, 0x0F, 0x3E, 0x3A, 0xF3, 0x44, 0x32, 0xB5, 0xE2, 0xF4, 0x74, 0xF8, 0x08, 0x32,
        0x60, 0xDC,
    ]);
    /// Amendment `fixTrustLinesToSelf` (`F1ED6B4A411D8B872E65B9DCB4C8B100375B0DD3D62D07192E011D6D7F339013`).
    pub const FIX_TRUST_LINES_TO_SELF: Hash256 = Hash256([
        0xF1, 0xED, 0x6B, 0x4A, 0x41, 0x1D, 0x8B, 0x87, 0x2E, 0x65, 0xB9, 0xDC, 0xB4, 0xC8, 0xB1,
        0x00, 0x37, 0x5B, 0x0D, 0xD3, 0xD6, 0x2D, 0x07, 0x19, 0x2E, 0x01, 0x1D, 0x6D, 0x7F, 0x33,
        0x90, 0x13,
    ]);
    /// Amendment `fixUniversalNumber` (`2E2FB9CF8A44EB80F4694D38AADAE9B8B7ADAFD2F092E10068E61C98C4F092B0`).
    pub const FIX_UNIVERSAL_NUMBER: Hash256 = Hash256([
        0x2E, 0x2F, 0xB9, 0xCF, 0x8A, 0x44, 0xEB, 0x80, 0xF4, 0x69, 0x4D, 0x38, 0xAA, 0xDA, 0xE9,
        0xB8, 0xB7, 0xAD, 0xAF, 0xD2, 0xF0, 0x92, 0xE1, 0x00, 0x68, 0xE6, 0x1C, 0x98, 0xC4, 0xF0,
        0x92, 0xB0,
    ]);
    /// Amendment `fixXChainRewardRounding` (`2BF037D90E1B676B17592A8AF55E88DB465398B4B597AE46EECEE1399AB05699`).
    pub const FIX_X_CHAIN_REWARD_ROUNDING: Hash256 = Hash256([
        0x2B, 0xF0, 0x37, 0xD9, 0x0E, 0x1B, 0x67, 0x6B, 0x17, 0x59, 0x2A, 0x8A, 0xF5, 0x5E, 0x88,
        0xDB, 0x46, 0x53, 0x98, 0xB4, 0xB5, 0x97, 0xAE, 0x46, 0xEE, 0xCE, 0xE1, 0x39, 0x9A, 0xB0,
        0x56, 0x99,
    ]);
}

/// All 96 mainnet amendments matching `fixtures/mainnet-features.txt`
/// and `fixtures/xrpld.cfg` `[amendments]`.
pub const AMENDMENTS_96: [AmendmentInfo; 96] = [
    AmendmentInfo {
        name: "AMM",
        id: feature_ids::AMM,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "AMMClawback",
        id: feature_ids::AMM_CLAWBACK,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "BatchV1_1",
        id: feature_ids::BATCH_V1_1,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "CheckCashMakesTrustLine",
        id: feature_ids::CHECK_CASH_MAKES_TRUST_LINE,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "Checks",
        id: feature_ids::CHECKS,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "Clawback",
        id: feature_ids::CLAWBACK,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "Credentials",
        id: feature_ids::CREDENTIALS,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "CryptoConditions",
        id: feature_ids::CRYPTO_CONDITIONS,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "DID",
        id: feature_ids::DID,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "DeepFreeze",
        id: feature_ids::DEEP_FREEZE,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "DeletableAccounts",
        id: feature_ids::DELETABLE_ACCOUNTS,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "DepositAuth",
        id: feature_ids::DEPOSIT_AUTH,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "DepositPreauth",
        id: feature_ids::DEPOSIT_PREAUTH,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "DisallowIncoming",
        id: feature_ids::DISALLOW_INCOMING,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "DynamicNFT",
        id: feature_ids::DYNAMIC_NFT,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "EnforceInvariants",
        id: feature_ids::ENFORCE_INVARIANTS,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "Escrow",
        id: feature_ids::ESCROW,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "ExpandedSignerList",
        id: feature_ids::EXPANDED_SIGNER_LIST,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "FeeEscalation",
        id: feature_ids::FEE_ESCALATION,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "Flow",
        id: feature_ids::FLOW,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "FlowCross",
        id: feature_ids::FLOW_CROSS,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "FlowSortStrands",
        id: feature_ids::FLOW_SORT_STRANDS,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "HardenedValidations",
        id: feature_ids::HARDENED_VALIDATIONS,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "ImmediateOfferKilled",
        id: feature_ids::IMMEDIATE_OFFER_KILLED,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "MPTokensV1",
        id: feature_ids::MP_TOKENS_V1,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "MultiSign",
        id: feature_ids::MULTI_SIGN,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "MultiSignReserve",
        id: feature_ids::MULTI_SIGN_RESERVE,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "NFTokenMintOffer",
        id: feature_ids::NF_TOKEN_MINT_OFFER,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "NegativeUNL",
        id: feature_ids::NEGATIVE_UNL,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "NonFungibleTokensV1_1",
        id: feature_ids::NON_FUNGIBLE_TOKENS_V1_1,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "PayChan",
        id: feature_ids::PAY_CHAN,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "PermissionDelegationV1_1",
        id: feature_ids::PERMISSION_DELEGATION_V1_1,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "PermissionedDEX",
        id: feature_ids::PERMISSIONED_DEX,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "PermissionedDomains",
        id: feature_ids::PERMISSIONED_DOMAINS,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "PriceOracle",
        id: feature_ids::PRICE_ORACLE,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "RequireFullyCanonicalSig",
        id: feature_ids::REQUIRE_FULLY_CANONICAL_SIG,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "SortedDirectories",
        id: feature_ids::SORTED_DIRECTORIES,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "TickSize",
        id: feature_ids::TICK_SIZE,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "TicketBatch",
        id: feature_ids::TICKET_BATCH,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "TokenEscrow",
        id: feature_ids::TOKEN_ESCROW,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "TrustSetAuth",
        id: feature_ids::TRUST_SET_AUTH,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "XRPFees",
        id: feature_ids::XRP_FEES,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1201",
        id: feature_ids::FIX1201,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1368",
        id: feature_ids::FIX1368,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1373",
        id: feature_ids::FIX1373,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1512",
        id: feature_ids::FIX1512,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1513",
        id: feature_ids::FIX1513,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1515",
        id: feature_ids::FIX1515,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1523",
        id: feature_ids::FIX1523,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1528",
        id: feature_ids::FIX1528,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1543",
        id: feature_ids::FIX1543,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1571",
        id: feature_ids::FIX1571,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1578",
        id: feature_ids::FIX1578,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1623",
        id: feature_ids::FIX1623,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fix1781",
        id: feature_ids::FIX1781,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixAMMClawbackRounding",
        id: feature_ids::FIX_AMM_CLAWBACK_ROUNDING,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixAMMOverflowOffer",
        id: feature_ids::FIX_AMM_OVERFLOW_OFFER,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixAMMv1_1",
        id: feature_ids::FIX_AM_MV1_1,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixAMMv1_2",
        id: feature_ids::FIX_AM_MV1_2,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixAMMv1_3",
        id: feature_ids::FIX_AM_MV1_3,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixAmendmentMajorityCalc",
        id: feature_ids::FIX_AMENDMENT_MAJORITY_CALC,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixCheckThreading",
        id: feature_ids::FIX_CHECK_THREADING,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixCleanup3_1_3",
        id: feature_ids::FIX_CLEANUP3_1_3,
        supported: true,
        default_vote: VoteBehavior::DefaultYes,
    },
    AmendmentInfo {
        name: "fixCleanup3_2_0",
        id: feature_ids::FIX_CLEANUP3_2_0,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixCleanup3_3_0",
        id: feature_ids::FIX_CLEANUP3_3_0,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixDirectoryLimit",
        id: feature_ids::FIX_DIRECTORY_LIMIT,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixDisallowIncomingV1",
        id: feature_ids::FIX_DISALLOW_INCOMING_V1,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixEmptyDID",
        id: feature_ids::FIX_EMPTY_DID,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixEnforceNFTokenTrustline",
        id: feature_ids::FIX_ENFORCE_NF_TOKEN_TRUSTLINE,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixEnforceNFTokenTrustlineV2",
        id: feature_ids::FIX_ENFORCE_NF_TOKEN_TRUSTLINE_V2,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixFillOrKill",
        id: feature_ids::FIX_FILL_OR_KILL,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixFrozenLPTokenTransfer",
        id: feature_ids::FIX_FROZEN_LP_TOKEN_TRANSFER,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixIncludeKeyletFields",
        id: feature_ids::FIX_INCLUDE_KEYLET_FIELDS,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixInnerObjTemplate",
        id: feature_ids::FIX_INNER_OBJ_TEMPLATE,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixInnerObjTemplate2",
        id: feature_ids::FIX_INNER_OBJ_TEMPLATE2,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixInvalidTxFlags",
        id: feature_ids::FIX_INVALID_TX_FLAGS,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixMPTDeliveredAmount",
        id: feature_ids::FIX_MPT_DELIVERED_AMOUNT,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixMasterKeyAsRegularKey",
        id: feature_ids::FIX_MASTER_KEY_AS_REGULAR_KEY,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixNFTokenPageLinks",
        id: feature_ids::FIX_NF_TOKEN_PAGE_LINKS,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixNFTokenRemint",
        id: feature_ids::FIX_NF_TOKEN_REMINT,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixNFTokenReserve",
        id: feature_ids::FIX_NF_TOKEN_RESERVE,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixNonFungibleTokensV1_2",
        id: feature_ids::FIX_NON_FUNGIBLE_TOKENS_V1_2,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixPayChanCancelAfter",
        id: feature_ids::FIX_PAY_CHAN_CANCEL_AFTER,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixPayChanRecipientOwnerDir",
        id: feature_ids::FIX_PAY_CHAN_RECIPIENT_OWNER_DIR,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixPreviousTxnID",
        id: feature_ids::FIX_PREVIOUS_TXN_ID,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixPriceOracleOrder",
        id: feature_ids::FIX_PRICE_ORACLE_ORDER,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixQualityUpperBound",
        id: feature_ids::FIX_QUALITY_UPPER_BOUND,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixReducedOffersV1",
        id: feature_ids::FIX_REDUCED_OFFERS_V1,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixReducedOffersV2",
        id: feature_ids::FIX_REDUCED_OFFERS_V2,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixRemoveNFTokenAutoTrustLine",
        id: feature_ids::FIX_REMOVE_NF_TOKEN_AUTO_TRUST_LINE,
        supported: true,
        default_vote: VoteBehavior::DefaultYes,
    },
    AmendmentInfo {
        name: "fixRmSmallIncreasedQOffers",
        id: feature_ids::FIX_RM_SMALL_INCREASED_Q_OFFERS,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixSTAmountCanonicalize",
        id: feature_ids::FIX_ST_AMOUNT_CANONICALIZE,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixTakerDryOfferRemoval",
        id: feature_ids::FIX_TAKER_DRY_OFFER_REMOVAL,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixTokenEscrowV1",
        id: feature_ids::FIX_TOKEN_ESCROW_V1,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixTrustLinesToSelf",
        id: feature_ids::FIX_TRUST_LINES_TO_SELF,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "fixUniversalNumber",
        id: feature_ids::FIX_UNIVERSAL_NUMBER,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
];

/// Additional amendments present in `rippled`'s `features.macro` outside the 96 mainnet set.
pub const EXTRA_KNOWN_AMENDMENTS: [AmendmentInfo; 19] = [
    AmendmentInfo {
        name: "ConfidentialMPTKeyRotation",
        id: feature_ids::CONFIDENTIAL_MPT_KEY_ROTATION,
        supported: false,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "ConfidentialTransfer",
        id: feature_ids::CONFIDENTIAL_TRANSFER,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "Cosign",
        id: feature_ids::COSIGN,
        supported: false,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "CryptoConditionsSuite",
        id: feature_ids::CRYPTO_CONDITIONS_SUITE,
        supported: true,
        default_vote: VoteBehavior::Retired,
    },
    AmendmentInfo {
        name: "DynamicMPT",
        id: feature_ids::DYNAMIC_MPT,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "LendingProtocol",
        id: feature_ids::LENDING_PROTOCOL,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "LendingProtocolV1_1",
        id: feature_ids::LENDING_PROTOCOL_V1_1,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "LendingProtocolV1_2",
        id: feature_ids::LENDING_PROTOCOL_V1_2,
        supported: false,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "MPTokensV2",
        id: feature_ids::MP_TOKENS_V2,
        supported: false,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "SingleAssetVault",
        id: feature_ids::SINGLE_ASSET_VAULT,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "SmartEscrow",
        id: feature_ids::SMART_ESCROW,
        supported: false,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "Sponsor",
        id: feature_ids::SPONSOR,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "XChainBridge",
        id: feature_ids::X_CHAIN_BRIDGE,
        supported: true,
        default_vote: VoteBehavior::Obsolete,
    },
    AmendmentInfo {
        name: "fixBatchV1_2",
        id: feature_ids::FIX_BATCH_V1_2,
        supported: true,
        default_vote: VoteBehavior::DefaultYes,
    },
    AmendmentInfo {
        name: "fixCleanup3_4_0",
        id: feature_ids::FIX_CLEANUP3_4_0,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixCleanup3_5_0",
        id: feature_ids::FIX_CLEANUP3_5_0,
        supported: true,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixCleanup3_6_0",
        id: feature_ids::FIX_CLEANUP3_6_0,
        supported: false,
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "Quantum",
        id: feature_ids::QUANTUM,
        supported: cfg!(feature = "pq"),
        default_vote: VoteBehavior::DefaultNo,
    },
    AmendmentInfo {
        name: "fixXChainRewardRounding",
        id: feature_ids::FIX_X_CHAIN_REWARD_ROUNDING,
        supported: true,
        default_vote: VoteBehavior::Obsolete,
    },
];

/// Computes the canonical XRPL amendment ID `sha512_half(name_ascii_bytes)`.
#[must_use]
pub fn amendment_id(name: &str) -> Hash256 {
    Hash256(sha512_half(name.as_bytes()))
}

/// Static lookup registry over known XRPL amendments.
pub struct AmendmentRegistry;

impl AmendmentRegistry {
    /// Looks up a known amendment by canonical ASCII name across mainnet + extra features.
    #[must_use]
    pub fn by_name(name: &str) -> Option<&'static AmendmentInfo> {
        AMENDMENTS_96
            .iter()
            .chain(EXTRA_KNOWN_AMENDMENTS.iter())
            .find(|info| info.name == name)
    }

    /// Looks up a known amendment by its 32-byte `Hash256` ID across mainnet + extra features.
    #[must_use]
    pub fn by_id(id: &Hash256) -> Option<&'static AmendmentInfo> {
        AMENDMENTS_96
            .iter()
            .chain(EXTRA_KNOWN_AMENDMENTS.iter())
            .find(|info| &info.id == id)
    }

    /// Returns `true` if `id` is one of the 96 mainnet amendments.
    #[must_use]
    pub fn is_mainnet_amendment(id: &Hash256) -> bool {
        AMENDMENTS_96.iter().any(|info| &info.id == id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct RulesInner {
    presets: BTreeSet<Hash256>,
    ledger_amendments: BTreeSet<Hash256>,
}

/// Active amendment set for a ledger view (`rippled::Rules`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rules {
    inner: Arc<RulesInner>,
}

impl Serialize for Rules {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Rules {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        RulesInner::deserialize(deserializer).map(|inner| Self {
            inner: Arc::new(inner),
        })
    }
}

impl Rules {
    /// Creates an empty `Rules` with no enabled amendments.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Returns a deterministic 64-bit fingerprint over all enabled amendments in this rule set.
    ///
    /// Used to key pre-verified signature caches so any amendment transition automatically
    /// invalidates cached verification entries.
    #[must_use]
    pub fn fingerprint(&self) -> u64 {
        fn mix(h: &mut u64, id: &Hash256) {
            for &chunk in id.0.as_chunks::<8>().0 {
                let w = u64::from_le_bytes(chunk);
                *h ^= w;
                *h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for id in &self.inner.presets {
            mix(&mut h, id);
        }
        h ^= 0xff51_afd7_ed55_8ccd;
        for id in &self.inner.ledger_amendments {
            mix(&mut h, id);
        }
        h
    }

    /// Creates `Rules` with all 96 mainnet amendments enabled (matching `xrpld.cfg`).
    #[must_use]
    pub fn mainnet_defaults() -> Self {
        Self::from_ids(AMENDMENTS_96.iter().map(|a| a.id))
    }

    /// Creates `Rules` from an iterator of preset amendment IDs.
    #[must_use]
    pub fn from_ids<I>(ids: I) -> Self
    where
        I: IntoIterator<Item = Hash256>,
    {
        Self {
            inner: Arc::new(RulesInner {
                presets: ids.into_iter().collect(),
                ledger_amendments: BTreeSet::new(),
            }),
        }
    }

    /// Builds `Rules` from a `Keylet::amendments()` SLE and optional presets.
    #[must_use]
    pub fn from_amendments_sle(sle: &STObject, presets: BTreeSet<Hash256>) -> Self {
        let ledger_amendments = read_enabled_amendments(sle).into_iter().collect();
        Self {
            inner: Arc::new(RulesInner {
                presets,
                ledger_amendments,
            }),
        }
    }

    /// Builds `Rules` from a `ReadView` by reading `Keylet::amendments()`.
    pub fn from_view(
        view: &dyn ReadView,
        presets: BTreeSet<Hash256>,
    ) -> Result<Self, TxEngineError> {
        if let Some(sle) = view.read(&crate::keylet::Keylet::amendments())? {
            Ok(Self::from_amendments_sle(&sle, presets))
        } else {
            Ok(Self {
                inner: Arc::new(RulesInner {
                    presets,
                    ledger_amendments: BTreeSet::new(),
                }),
            })
        }
    }

    /// Returns `true` if `id` is enabled in either presets or ledger amendments.
    #[must_use]
    pub fn enabled(&self, id: &Hash256) -> bool {
        self.inner.presets.contains(id) || self.inner.ledger_amendments.contains(id)
    }

    /// Adds an amendment to the preset enabled set.
    pub fn enable(&mut self, id: Hash256) {
        Arc::make_mut(&mut self.inner).presets.insert(id);
    }

    /// Removes an amendment from both preset and ledger sets.
    pub fn disable(&mut self, id: &Hash256) {
        let inner = Arc::make_mut(&mut self.inner);
        inner.presets.remove(id);
        inner.ledger_amendments.remove(id);
    }

    /// Replaces the ledger-enabled amendment set from an `Amendments` SLE.
    pub fn set_ledger_amendments(&mut self, ids: impl IntoIterator<Item = Hash256>) {
        Arc::make_mut(&mut self.inner).ledger_amendments = ids.into_iter().collect();
    }

    /// Returns all currently enabled amendment IDs (deduplicated).
    #[must_use]
    pub fn all_enabled(&self) -> BTreeSet<Hash256> {
        self.inner
            .presets
            .union(&self.inner.ledger_amendments)
            .copied()
            .collect()
    }
}

/// Returns all `XRPL_RETIRE` (`VoteBehavior::Retired`) amendment IDs.
///
/// In `rippled`, retired amendments are permanently active in code and are omitted from
/// new networks' genesis `Amendments` SLE (e.g. Devnet/Testnet). Live ledgers must treat
/// them as enabled even when absent from `sfAmendments`.
pub fn retired_amendment_ids() -> impl Iterator<Item = Hash256> {
    AMENDMENTS_96
        .iter()
        .chain(EXTRA_KNOWN_AMENDMENTS.iter())
        .filter(|info| info.default_vote == VoteBehavior::Retired)
        .map(|info| info.id)
}

/// Reads `sfAmendments` (`Vector256`) from an `Amendments` SLE (`Keylet::amendments()`).
#[must_use]
pub fn read_enabled_amendments(sle: &STObject) -> Vec<Hash256> {
    sle.get_vector256(&sf::AMENDMENTS)
        .map(|s| s.to_vec())
        .unwrap_or_default()
}

/// Reads `(amendment_id, close_time)` pairs from `sfMajorities` on an `Amendments` SLE.
#[must_use]
pub fn read_majorities(sle: &STObject) -> Vec<(Hash256, u32)> {
    let Some(arr) = sle.get_array(&sf::MAJORITIES) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for (_, entry) in arr.iter() {
        if let (Some(id), Some(ct)) = (
            entry.get_h256(&sf::AMENDMENT),
            entry.get_u32(&sf::CLOSE_TIME),
        ) {
            out.push((id, ct));
        }
    }
    out
}

/// Builds a canonical `Amendments` (`ltAMENDMENTS`) SLE from enabled IDs and majorities.
pub fn build_amendments_sle(
    enabled: &[Hash256],
    majorities: &[(Hash256, u32)],
) -> Result<STObject, TxEngineError> {
    let mut sle = STObject::new();
    sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Amendments.as_u16())?;
    sle.set_u32(sf::FLAGS, 0)?;
    if !enabled.is_empty() {
        sle.set_vector256(sf::AMENDMENTS, enabled.to_vec())?;
    }
    if !majorities.is_empty() {
        let mut arr = STArray::new();
        for &(id, ct) in majorities {
            let mut m = STObject::new();
            m.set_h256(sf::AMENDMENT, id)?;
            m.set_u32(sf::CLOSE_TIME, ct)?;
            arr.push(sf::MAJORITY, m)?;
        }
        sle.set_array(sf::MAJORITIES, arr)?;
    }
    Ok(sle)
}

/// Parses `[amendments]` lines (`"<64-hex-id> <name>"`) matching `AmendmentTable.cpp:50-86`.
///
/// Blank lines and `#` comments are skipped. Non-empty lines must contain exactly
/// two whitespace-separated tokens: a 64-character hexadecimal ID and a non-empty name.
pub fn parse_amendments_cfg(lines: &[&str]) -> Result<Vec<(Hash256, String)>, TxEngineError> {
    let mut out = Vec::new();
    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hex_id) = parts.next() else {
            continue;
        };
        let Some(name) = parts.next() else {
            return Err(TxEngineError::AmendmentConfig(format!(
                "line {}: missing amendment name",
                idx + 1
            )));
        };
        if parts.next().is_some() {
            return Err(TxEngineError::AmendmentConfig(format!(
                "line {}: unexpected extra token",
                idx + 1
            )));
        }
        if hex_id.len() != 64 {
            return Err(TxEngineError::AmendmentConfig(format!(
                "line {}: expected 64 hex chars, got {}",
                idx + 1,
                hex_id.len()
            )));
        }
        let id: Hash256 = hex_id.parse().map_err(|_| {
            TxEngineError::AmendmentConfig(format!("line {}: invalid hex amendment ID", idx + 1))
        })?;
        out.push((id, name.to_string()));
    }
    Ok(out)
}

/// Parses newline-separated amendment names (e.g. `mainnet-features.txt`) into `(name, id)` pairs.
#[must_use]
pub fn load_mainnet_features_str(contents: &str) -> Vec<(String, Hash256)> {
    contents
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|name| (name.to_string(), amendment_id(name)))
        .collect()
}

/// Vote stance tracked inside [`AmendmentTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AmendmentVote {
    /// Validator votes in favor.
    Up,
    /// Validator votes against (vetoed).
    Down,
    /// Amendment is obsolete / retired.
    Obsolete,
}

/// Live state of an amendment tracked by [`AmendmentTable`] for `feature` RPC reporting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmendmentEntryState {
    /// 32-byte amendment ID.
    pub id: Hash256,
    /// Human-readable name, if known.
    pub name: Option<String>,
    /// Whether the amendment is enabled on the current validated ledger.
    pub enabled: bool,
    /// Whether this binary supports the amendment.
    pub supported: bool,
    /// Whether the node vetoes this amendment (`false` if upvoted or obsolete).
    pub vetoed: bool,
    /// Whether the amendment is obsolete/retired.
    pub obsolete: bool,
    /// Ripple-epoch close time when majority was reached, if currently in majority.
    pub majority: Option<u32>,
    /// Number of trusted validators voting in favor during the last flag-ledger round.
    pub count: Option<u32>,
    /// Quorum threshold required in the last voting round.
    pub threshold: Option<u32>,
    /// Total trusted validations considered in the last voting round.
    pub validations: Option<u32>,
}

/// Voting action emitted by [`AmendmentTable::do_voting`] (`EnableAmendment` pseudo-tx).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmendmentVoteAction {
    /// Amendment ID.
    pub amendment: Hash256,
    /// Flags (`TF_GOT_MAJORITY`, `TF_LOST_MAJORITY`, or `0` to enable).
    pub flags: u32,
}

/// Tracks supported, enabled, vetoed, and majority state across XRPL amendments.
#[derive(Debug, Clone)]
pub struct AmendmentTable {
    entries: BTreeMap<Hash256, AmendmentEntryState>,
    majority_time_required: u32,
}

impl Default for AmendmentTable {
    fn default() -> Self {
        Self::new()
    }
}

impl AmendmentTable {
    /// Creates an [`AmendmentTable`] populated with all 96 mainnet + known `features.macro` entries,
    /// using `features.macro` defaults (none marked enabled until synced or configured).
    #[must_use]
    pub fn new() -> Self {
        let mut entries = BTreeMap::new();
        for info in AMENDMENTS_96.iter().chain(EXTRA_KNOWN_AMENDMENTS.iter()) {
            let (vetoed, obsolete) = match info.default_vote {
                VoteBehavior::DefaultNo => (true, false),
                VoteBehavior::DefaultYes => (false, false),
                VoteBehavior::Obsolete | VoteBehavior::Retired => (false, true),
            };
            entries.insert(
                info.id,
                AmendmentEntryState {
                    id: info.id,
                    name: Some(info.name.to_string()),
                    enabled: false,
                    supported: info.supported,
                    vetoed,
                    obsolete,
                    majority: None,
                    count: None,
                    threshold: None,
                    validations: None,
                },
            );
        }
        Self {
            entries,
            majority_time_required: DEFAULT_AMENDMENT_MAJORITY_TIME,
        }
    }

    /// Creates an [`AmendmentTable`] with all 96 mainnet amendments enabled (matching `xrpld.cfg`).
    #[must_use]
    pub fn with_mainnet_defaults() -> Self {
        let mut table = Self::new();
        for info in AMENDMENTS_96.iter() {
            if let Some(entry) = table.entries.get_mut(&info.id) {
                entry.enabled = true;
                entry.vetoed = false;
            }
        }
        table
    }

    /// Sets the majority hold duration in seconds (default 2 weeks).
    pub fn set_majority_time_required(&mut self, seconds: u32) {
        self.majority_time_required = seconds;
    }

    /// Registers or enables amendments parsed from `[amendments]` config pairs.
    pub fn apply_config_amendments(&mut self, pairs: &[(Hash256, String)]) {
        for (id, name) in pairs {
            self.entries
                .entry(*id)
                .and_modify(|e| {
                    e.enabled = true;
                    e.vetoed = false;
                    if e.name.is_none() {
                        e.name = Some(name.clone());
                    }
                })
                .or_insert_with(|| AmendmentEntryState {
                    id: *id,
                    name: Some(name.clone()),
                    enabled: true,
                    supported: false,
                    vetoed: false,
                    obsolete: false,
                    majority: None,
                    count: None,
                    threshold: None,
                    validations: None,
                });
        }
    }

    /// Vetoes `id` (adding it as unsupported if unknown), matching `AmendmentTable::veto`.
    ///
    /// Obsolete/retired amendments cannot be flipped to vetoed (`AmendmentTable.cpp:712`).
    pub fn apply_veto(&mut self, id: Hash256, name: Option<&str>) {
        self.entries
            .entry(id)
            .and_modify(|e| {
                if !e.obsolete {
                    e.vetoed = true;
                }
            })
            .or_insert_with(|| AmendmentEntryState {
                id,
                name: name.map(ToOwned::to_owned),
                enabled: false,
                supported: false,
                vetoed: true,
                obsolete: false,
                majority: None,
                count: None,
                threshold: None,
                validations: None,
            });
    }

    /// Clears a veto on `id`. Returns `false` if already unvetoed or unknown.
    pub fn apply_unveto(&mut self, id: &Hash256) -> bool {
        if let Some(e) = self.entries.get_mut(id) {
            if e.vetoed {
                e.vetoed = false;
                return true;
            }
        }
        false
    }

    /// Upvotes `id` (sets `vetoed = false`, adding it if unknown).
    ///
    /// Obsolete/retired amendments cannot have their vote changed (`AmendmentTable.cpp:646`).
    pub fn apply_upvote(&mut self, id: Hash256, name: Option<&str>) {
        self.entries
            .entry(id)
            .and_modify(|e| {
                if !e.obsolete {
                    e.vetoed = false;
                }
                if e.name.is_none() {
                    e.name = name.map(ToOwned::to_owned);
                }
            })
            .or_insert_with(|| AmendmentEntryState {
                id,
                name: name.map(ToOwned::to_owned),
                enabled: false,
                supported: false,
                vetoed: false,
                obsolete: false,
                majority: None,
                count: None,
                threshold: None,
                validations: None,
            });
    }

    /// Synchronizes enabled and majority state from a ledger's `Keylet::amendments()` SLE.
    pub fn sync_from_sle(&mut self, sle: &STObject) {
        let enabled: BTreeSet<Hash256> = read_enabled_amendments(sle).into_iter().collect();
        let majorities: BTreeMap<Hash256, u32> = read_majorities(sle).into_iter().collect();

        for (id, entry) in &mut self.entries {
            entry.enabled = enabled.contains(id);
            entry.majority = majorities.get(id).copied();
        }
        for id in enabled {
            self.entries.entry(id).or_insert_with(|| {
                let known = AmendmentRegistry::by_id(&id);
                let (vetoed, obsolete) = match known.map(|a| a.default_vote) {
                    Some(VoteBehavior::DefaultYes) => (false, false),
                    Some(VoteBehavior::Obsolete | VoteBehavior::Retired) => (false, true),
                    Some(VoteBehavior::DefaultNo) | None => (true, false),
                };
                AmendmentEntryState {
                    id,
                    name: known.map(|a| a.name.to_string()),
                    enabled: true,
                    supported: known.is_some_and(|a| a.supported),
                    vetoed,
                    obsolete,
                    majority: majorities.get(&id).copied(),
                    count: None,
                    threshold: None,
                    validations: None,
                }
            });
        }
        for (id, ct) in majorities {
            self.entries
                .entry(id)
                .and_modify(|e| e.majority = Some(ct))
                .or_insert_with(|| {
                    let known = AmendmentRegistry::by_id(&id);
                    let (vetoed, obsolete) = match known.map(|a| a.default_vote) {
                        Some(VoteBehavior::DefaultYes) => (false, false),
                        Some(VoteBehavior::Obsolete | VoteBehavior::Retired) => (false, true),
                        Some(VoteBehavior::DefaultNo) | None => (true, false),
                    };
                    AmendmentEntryState {
                        id,
                        name: known.map(|a| a.name.to_string()),
                        enabled: false,
                        supported: known.is_some_and(|a| a.supported),
                        vetoed,
                        obsolete,
                        majority: Some(ct),
                        count: None,
                        threshold: None,
                        validations: None,
                    }
                });
        }
    }

    /// Synchronizes from a `ReadView`.
    pub fn sync_from_ledger(&mut self, view: &dyn ReadView) -> Result<(), TxEngineError> {
        if let Some(sle) = view.read(&crate::keylet::Keylet::amendments())? {
            self.sync_from_sle(&sle);
        }
        Ok(())
    }

    /// Returns `true` if any ledger-enabled amendment is unsupported by this binary.
    #[must_use]
    pub fn is_amendment_blocked(&self, ledger_enabled: &[Hash256]) -> bool {
        ledger_enabled
            .iter()
            .any(|id| !self.entries.get(id).is_some_and(|e| e.supported))
    }

    /// Returns sorted amendment IDs this node desires to vote into validation messages
    /// (`supported && !vetoed && !obsolete && !enabled`).
    #[must_use]
    pub fn do_validation(&self, ledger_enabled: &BTreeSet<Hash256>) -> Vec<Hash256> {
        self.entries
            .values()
            .filter(|e| e.supported && !e.vetoed && !e.obsolete && !ledger_enabled.contains(&e.id))
            .map(|e| e.id)
            .collect()
    }

    /// Computes flag-ledger amendment voting actions matching `AmendmentTable::doVoting`.
    ///
    /// `validations` is a slice of per-trusted-validator amendment vote lists.
    #[must_use]
    pub fn do_voting(
        &mut self,
        close_time: u32,
        ledger_enabled: &BTreeSet<Hash256>,
        majorities: &BTreeMap<Hash256, u32>,
        validations: &[Vec<Hash256>],
    ) -> Vec<AmendmentVoteAction> {
        let trusted_count = validations.len() as u32;
        let threshold = ((u64::from(trusted_count) * 80) / 100).max(1) as u32;
        let mut vote_counts: BTreeMap<Hash256, u32> = BTreeMap::new();
        for val_votes in validations {
            let dedup: BTreeSet<Hash256> = val_votes.iter().copied().collect();
            for id in dedup {
                *vote_counts.entry(id).or_insert(0) += 1;
            }
        }

        let mut actions = Vec::new();
        let all_ids: BTreeSet<Hash256> = self
            .entries
            .keys()
            .copied()
            .chain(vote_counts.keys().copied())
            .chain(majorities.keys().copied())
            .collect();

        for id in all_ids {
            if ledger_enabled.contains(&id) {
                continue;
            }
            let count = vote_counts.get(&id).copied().unwrap_or(0);
            let passes = if trusted_count == 1 {
                count >= threshold
            } else {
                count > threshold
            };
            let maj_time = majorities.get(&id).copied();
            let supported_up = self
                .entries
                .get(&id)
                .is_some_and(|e| e.supported && !e.vetoed && !e.obsolete);

            if let Some(entry) = self.entries.get_mut(&id) {
                entry.count = Some(count);
                entry.threshold = Some(threshold);
                entry.validations = Some(trusted_count);
            }

            match (maj_time, passes) {
                (None, true) if supported_up => {
                    actions.push(AmendmentVoteAction {
                        amendment: id,
                        flags: TF_GOT_MAJORITY,
                    });
                }
                (Some(_), false) => {
                    actions.push(AmendmentVoteAction {
                        amendment: id,
                        flags: TF_LOST_MAJORITY,
                    });
                }
                (Some(mt), true)
                    if supported_up
                        && u64::from(mt).saturating_add(u64::from(self.majority_time_required))
                            <= u64::from(close_time) =>
                {
                    actions.push(AmendmentVoteAction {
                        amendment: id,
                        flags: 0,
                    });
                }
                _ => {}
            }
        }
        actions
    }

    /// Computes deterministic UNL-level flag-ledger voting actions from trusted validations
    /// independent of local node veto/support flags so all validators derive identical
    /// `Keylet::amendments()` state without mutating `self`.
    #[must_use]
    pub fn do_unl_voting(
        &self,
        close_time: u32,
        ledger_enabled: &BTreeSet<Hash256>,
        majorities: &BTreeMap<Hash256, u32>,
        validations: &[Vec<Hash256>],
    ) -> Vec<AmendmentVoteAction> {
        let trusted_count = validations.len() as u32;
        let threshold = ((u64::from(trusted_count) * 80) / 100).max(1) as u32;
        let mut vote_counts: BTreeMap<Hash256, u32> = BTreeMap::new();
        for val_votes in validations {
            let dedup: BTreeSet<Hash256> = val_votes.iter().copied().collect();
            for id in dedup {
                *vote_counts.entry(id).or_insert(0) += 1;
            }
        }

        let mut actions = Vec::new();
        let all_ids: BTreeSet<Hash256> = vote_counts
            .keys()
            .copied()
            .chain(majorities.keys().copied())
            .collect();

        for id in all_ids {
            if ledger_enabled.contains(&id) {
                continue;
            }
            let count = vote_counts.get(&id).copied().unwrap_or(0);
            let passes = if trusted_count == 1 {
                count >= threshold
            } else {
                count > threshold
            };
            let maj_time = majorities.get(&id).copied();

            match (maj_time, passes) {
                (None, true) => {
                    actions.push(AmendmentVoteAction {
                        amendment: id,
                        flags: TF_GOT_MAJORITY,
                    });
                }
                (Some(_), false) => {
                    actions.push(AmendmentVoteAction {
                        amendment: id,
                        flags: TF_LOST_MAJORITY,
                    });
                }
                (Some(mt), true)
                    if u64::from(mt).saturating_add(u64::from(self.majority_time_required))
                        <= u64::from(close_time) =>
                {
                    actions.push(AmendmentVoteAction {
                        amendment: id,
                        flags: 0,
                    });
                }
                _ => {}
            }
        }
        actions
    }

    /// Builds active [`Rules`] from all currently enabled entries.
    #[must_use]
    pub fn rules(&self) -> Rules {
        Rules::from_ids(self.entries.values().filter(|e| e.enabled).map(|e| e.id))
    }

    /// Returns all tracked amendment states.
    #[must_use]
    pub fn all_states(&self) -> Vec<&AmendmentEntryState> {
        self.entries.values().collect()
    }

    /// Looks up an amendment state by name or 64-char hex ID.
    #[must_use]
    pub fn get_state(&self, name_or_hex: &str) -> Option<&AmendmentEntryState> {
        if let Ok(id) = name_or_hex.parse::<Hash256>() {
            if let Some(e) = self.entries.get(&id) {
                return Some(e);
            }
        }
        self.entries
            .values()
            .find(|e| e.name.as_deref() == Some(name_or_hex))
    }

    /// Renders `feature` RPC JSON (`{ "features": { "<HEX>": { ... } } }`), matching `AmendmentTable.cpp:963-1036`.
    #[must_use]
    pub fn feature_json(&self, is_admin: bool) -> serde_json::Value {
        let mut features = serde_json::Map::new();
        for entry in self.entries.values() {
            let mut obj = serde_json::Map::new();
            if let Some(name) = &entry.name {
                obj.insert("name".to_string(), serde_json::Value::String(name.clone()));
            }
            obj.insert(
                "supported".to_string(),
                serde_json::Value::Bool(entry.supported),
            );
            obj.insert(
                "enabled".to_string(),
                serde_json::Value::Bool(entry.enabled),
            );
            if is_admin && !entry.enabled {
                if entry.obsolete {
                    obj.insert(
                        "vetoed".to_string(),
                        serde_json::Value::String("Obsolete".to_string()),
                    );
                } else {
                    obj.insert("vetoed".to_string(), serde_json::Value::Bool(entry.vetoed));
                }
            }
            if let Some(mt) = entry.majority {
                obj.insert("majority".to_string(), serde_json::json!(mt));
            }
            if !entry.enabled && is_admin {
                if let Some(c) = entry.count {
                    obj.insert("count".to_string(), serde_json::json!(c));
                }
                if let Some(v) = entry.validations {
                    obj.insert("validations".to_string(), serde_json::json!(v));
                }
                if let Some(t) = entry.threshold.filter(|&t| t != 0) {
                    obj.insert("threshold".to_string(), serde_json::json!(t));
                }
            }
            features.insert(entry.id.to_string(), serde_json::Value::Object(obj));
        }
        serde_json::json!({ "features": features })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_96_mainnet_amendments_match_sha512_half() {
        assert_eq!(AMENDMENTS_96.len(), 96);
        let mut names = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for info in AMENDMENTS_96.iter() {
            assert!(names.insert(info.name), "duplicate name {}", info.name);
            assert!(ids.insert(info.id), "duplicate id {}", info.id);
            assert_eq!(
                amendment_id(info.name),
                info.id,
                "sha512_half mismatch for {}",
                info.name
            );
        }
        for info in EXTRA_KNOWN_AMENDMENTS.iter() {
            assert!(names.insert(info.name), "duplicate name {}", info.name);
            assert!(ids.insert(info.id), "duplicate id {}", info.id);
            assert_eq!(
                amendment_id(info.name),
                info.id,
                "sha512_half mismatch for {}",
                info.name
            );
        }
    }

    #[test]
    fn parse_cfg_and_table_voting() {
        let valid = [
            "# comment",
            "",
            "8CC0774A3BF66D1D22E76BBDA8E8A232E6B6313834301B3B23E8601196AE6455 AMM",
        ];
        let parsed = parse_amendments_cfg(&valid).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, feature_ids::AMM);
        assert_eq!(parsed[0].1, "AMM");

        // Bad config lines matching AmendmentTable_test::testBadConfig
        assert!(parse_amendments_cfg(&[
            "8CC0774A3BF66D1D22E76BBDA8E8A232E6B6313834301B3B23E8601196AE6455"
        ])
        .is_err());
        assert!(parse_amendments_cfg(&[
            "8CC0774A3BF66D1D22E76BBDA8E8A232E6B6313834301B3B23E8601196AE6455 AMM extra"
        ])
        .is_err());
        assert!(parse_amendments_cfg(&["8CC077 AMM"]).is_err());
        assert!(parse_amendments_cfg(&[
            "QCC0774A3BF66D1D22E76BBDA8E8A232E6B6313834301B3B23E8601196AE6455 AMM"
        ])
        .is_err());

        let mut table = AmendmentTable::new();
        table.apply_upvote(feature_ids::FIX_DIRECTORY_LIMIT, Some("fixDirectoryLimit"));
        let enabled = BTreeSet::new();
        let desired = table.do_validation(&enabled);
        assert!(desired.contains(&feature_ids::FIX_DIRECTORY_LIMIT));

        // 5 validators: threshold = (5*80)/100 = 4, passes iff count > 4 => 5/5
        let vals_4_of_5 = vec![
            vec![feature_ids::FIX_DIRECTORY_LIMIT],
            vec![feature_ids::FIX_DIRECTORY_LIMIT],
            vec![feature_ids::FIX_DIRECTORY_LIMIT],
            vec![feature_ids::FIX_DIRECTORY_LIMIT],
            vec![],
        ];
        let actions = table.do_voting(1000, &enabled, &BTreeMap::new(), &vals_4_of_5);
        assert!(actions.is_empty());

        let vals_5_of_5 = vec![vec![feature_ids::FIX_DIRECTORY_LIMIT]; 5];
        let actions = table.do_voting(1000, &enabled, &BTreeMap::new(), &vals_5_of_5);
        assert_eq!(
            actions,
            vec![AmendmentVoteAction {
                amendment: feature_ids::FIX_DIRECTORY_LIMIT,
                flags: TF_GOT_MAJORITY
            }]
        );

        let mut majs = BTreeMap::new();
        majs.insert(feature_ids::FIX_DIRECTORY_LIMIT, 1000);
        let actions2 = table.do_voting(
            1000 + DEFAULT_AMENDMENT_MAJORITY_TIME,
            &enabled,
            &majs,
            &vals_5_of_5,
        );
        assert_eq!(
            actions2,
            vec![AmendmentVoteAction {
                amendment: feature_ids::FIX_DIRECTORY_LIMIT,
                flags: 0
            }]
        );

        let json = table.feature_json(true);
        assert!(
            json["features"][feature_ids::FIX_DIRECTORY_LIMIT.to_string()]["supported"]
                .as_bool()
                .unwrap()
        );
    }

    #[test]
    fn unimplemented_fix_cleanup_3_6_0_is_marked_unsupported() {
        let f360 = AmendmentRegistry::by_name("fixCleanup3_6_0").expect("fixCleanup3_6_0 entry");
        assert!(!f360.supported);
        assert_eq!(f360.default_vote, VoteBehavior::DefaultNo);

        let f340 = AmendmentRegistry::by_name("fixCleanup3_4_0").expect("fixCleanup3_4_0 entry");
        assert!(f340.supported);
        let f350 = AmendmentRegistry::by_name("fixCleanup3_5_0").expect("fixCleanup3_5_0 entry");
        assert!(f350.supported);

        let amm11 = AmendmentRegistry::by_name("fixAMMv1_1").expect("fixAMMv1_1 entry");
        assert_eq!(amm11.default_vote, VoteBehavior::Retired);
    }
}
