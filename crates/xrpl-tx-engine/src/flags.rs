//! Canonical XRPL transaction flags (`tf*`), `AccountSet` flags (`asf*`),
//! ledger entry flags (`lsf*`), and transaction execution `ApplyFlags`.
//!
//! Matches `rippled`'s `TxFlags.h` and `LedgerFormats.h`.

use core::ops::{BitAnd, BitOr, BitOrAssign};

/// Transaction execution mode flags (`rippled::ApplyFlags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ApplyFlags(pub u32);

impl ApplyFlags {
    /// No special apply flags (`tapNONE`).
    pub const NONE: Self = Self(0x00);
    /// Retry pass: `tec*` preclaim results defer to `terRETRY` (`tapRETRY`).
    pub const RETRY: Self = Self(0x01);
    /// Fail hard: do not claim fee on `tec*` (`tapFAIL_HARD`).
    pub const FAIL_HARD: Self = Self(0x02);
    /// Administrative / unlimited load fee privilege (`tapUNLIMITED`).
    pub const UNLIMITED: Self = Self(0x04);
    /// Dry run: evaluate and build metadata without mutating the open view.
    pub const DRY_RUN: Self = Self(0x08);
    /// Inner batch transaction (`tapBATCH`).
    pub const BATCH: Self = Self(0x10);

    /// Returns `true` if all bits in `other` are set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for ApplyFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for ApplyFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for ApplyFlags {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

// ============================================================================
// Universal & Per-Transaction Flags (TxFlags.h)
// ============================================================================

/// Require fully canonical ECDSA signatures (`tfFullyCanonicalSig`).
pub const TF_FULLY_CANONICAL_SIG: u32 = 0x8000_0000;
/// Transaction is an inner batch transaction (`tfInnerBatchTxn`).
pub const TF_INNER_BATCH_TXN: u32 = 0x4000_0000;
/// Mask of all universal transaction flags (`tfUniversal`).
pub const TF_UNIVERSAL: u32 = TF_FULLY_CANONICAL_SIG | TF_INNER_BATCH_TXN;
/// Disallowed-bit mask for transactions accepting only universal flags (`tfUniversalMask`).
pub const TF_UNIVERSAL_MASK: u32 = !TF_UNIVERSAL;

// ---- AccountSet tx flags ----

/// Require destination tag on incoming payments (`tfRequireDestTag`).
pub const TF_REQUIRE_DEST_TAG: u32 = 0x0001_0000;
/// Do not require destination tag (`tfOptionalDestTag`).
pub const TF_OPTIONAL_DEST_TAG: u32 = 0x0002_0000;
/// Require authorization for holders of issued IOUs (`tfRequireAuth`).
pub const TF_REQUIRE_AUTH: u32 = 0x0004_0000;
/// Do not require authorization (`tfOptionalAuth`).
pub const TF_OPTIONAL_AUTH: u32 = 0x0008_0000;
/// Disallow incoming XRP (`tfDisallowXRP`).
pub const TF_DISALLOW_XRP: u32 = 0x0010_0000;
/// Allow incoming XRP (`tfAllowXRP`).
pub const TF_ALLOW_XRP: u32 = 0x0020_0000;
/// Disallowed-bit mask for `AccountSet` (`tfAccountSetMask`).
pub const TF_ACCOUNT_SET_MASK: u32 = !(TF_UNIVERSAL
    | TF_REQUIRE_DEST_TAG
    | TF_OPTIONAL_DEST_TAG
    | TF_REQUIRE_AUTH
    | TF_OPTIONAL_AUTH
    | TF_DISALLOW_XRP
    | TF_ALLOW_XRP);

// ---- AccountSet SetFlag / ClearFlag values (asf*) ----

/// Require destination tag (`asfRequireDest`).
pub const ASF_REQUIRE_DEST: u32 = 1;
/// Require authorization to hold IOUs (`asfRequireAuth`).
pub const ASF_REQUIRE_AUTH: u32 = 2;
/// Disallow incoming XRP (`asfDisallowXRP`).
pub const ASF_DISALLOW_XRP: u32 = 3;
/// Disable master keypair (`asfDisableMaster`).
pub const ASF_DISABLE_MASTER: u32 = 4;
/// Track `AccountTxnID` (`asfAccountTxnID`).
pub const ASF_ACCOUNT_TXN_ID: u32 = 5;
/// Permanently disallow freezing trustlines (`asfNoFreeze`).
pub const ASF_NO_FREEZE: u32 = 6;
/// Freeze all issued assets (`asfGlobalFreeze`).
pub const ASF_GLOBAL_FREEZE: u32 = 7;
/// Enable rippling by default on new trustlines (`asfDefaultRipple`).
pub const ASF_DEFAULT_RIPPLE: u32 = 8;
/// Enable deposit authorization (`asfDepositAuth`).
pub const ASF_DEPOSIT_AUTH: u32 = 9;
/// Authorize an NFToken minter account (`asfAuthorizedNFTokenMinter`).
pub const ASF_AUTHORIZED_NFTOKEN_MINTER: u32 = 10;
/// Disallow incoming NFToken offers (`asfDisallowIncomingNFTokenOffer`).
pub const ASF_DISALLOW_INCOMING_NFTOKEN_OFFER: u32 = 12;
/// Disallow incoming checks (`asfDisallowIncomingCheck`).
pub const ASF_DISALLOW_INCOMING_CHECK: u32 = 13;
/// Disallow incoming payment channels (`asfDisallowIncomingPayChan`).
pub const ASF_DISALLOW_INCOMING_PAY_CHAN: u32 = 14;
/// Disallow incoming trustlines (`asfDisallowIncomingTrustline`).
pub const ASF_DISALLOW_INCOMING_TRUSTLINE: u32 = 15;
/// Allow clawback on issued trustlines (`asfAllowTrustLineClawback`).
pub const ASF_ALLOW_TRUST_LINE_CLAWBACK: u32 = 16;
/// Allow locking on trustlines (`asfAllowTrustLineLocking`).
pub const ASF_ALLOW_TRUST_LINE_LOCKING: u32 = 17;

// ---- Payment tx flags ----

/// Do not search direct path if paths are specified (`tfNoRippleDirect`).
pub const TF_NO_RIPPLE_DIRECT: u32 = 0x0001_0000;
/// Allow delivering less than `Amount` (`tfPartialPayment`).
pub const TF_PARTIAL_PAYMENT: u32 = 0x0002_0000;
/// Enforce exchange rate quality floor (`tfLimitQuality`).
pub const TF_LIMIT_QUALITY: u32 = 0x0004_0000;
/// Sponsor created destination account (`tfSponsorCreatedAccount`).
pub const TF_SPONSOR_CREATED_ACCOUNT: u32 = 0x0008_0000;
/// Disallowed-bit mask for `Payment` (`tfPaymentMask`).
pub const TF_PAYMENT_MASK: u32 = !(TF_UNIVERSAL
    | TF_NO_RIPPLE_DIRECT
    | TF_PARTIAL_PAYMENT
    | TF_LIMIT_QUALITY
    | TF_SPONSOR_CREATED_ACCOUNT);
/// Disallowed-bit mask for MPT v1 `Payment` before `featureMPTokensV2`.
pub const TF_MPT_V1_PAYMENT_MASK: u32 = !(TF_UNIVERSAL | TF_PARTIAL_PAYMENT);

// ---- OfferCreate tx flags ----

/// Do not consume matching offers of equal quality (`tfPassive`).
pub const TF_PASSIVE: u32 = 0x0001_0000;
/// Fill as much as possible immediately and cancel remainder (`tfImmediateOrCancel`).
pub const TF_IMMEDIATE_OR_CANCEL: u32 = 0x0002_0000;
/// Fill completely or cancel entire offer (`tfFillOrKill`).
pub const TF_FILL_OR_KILL: u32 = 0x0004_0000;
/// Sell all `TakerGets` (`tfSell`).
pub const TF_SELL: u32 = 0x0008_0000;
/// Hybrid offer spanning open and permissioned DEX (`tfHybrid`).
pub const TF_HYBRID: u32 = 0x0010_0000;
/// Disallowed-bit mask for `OfferCreate` (`tfOfferCreateMask`).
pub const TF_OFFER_CREATE_MASK: u32 =
    !(TF_UNIVERSAL | TF_PASSIVE | TF_IMMEDIATE_OR_CANCEL | TF_FILL_OR_KILL | TF_SELL | TF_HYBRID);

// ---- TrustSet tx flags ----

/// Authorize counterparty to hold this account's issued asset (`tfSetfAuth`).
pub const TF_SET_F_AUTH: u32 = 0x0001_0000;
/// Set NoRipple flag on this side of the trustline (`tfSetNoRipple`).
pub const TF_SET_NO_RIPPLE: u32 = 0x0002_0000;
/// Clear NoRipple flag on this side of the trustline (`tfClearNoRipple`).
pub const TF_CLEAR_NO_RIPPLE: u32 = 0x0004_0000;
/// Freeze this trustline (`tfSetFreeze`).
pub const TF_SET_FREEZE: u32 = 0x0010_0000;
/// Unfreeze this trustline (`tfClearFreeze`).
pub const TF_CLEAR_FREEZE: u32 = 0x0020_0000;
/// Deep-freeze this trustline (`tfSetDeepFreeze`).
pub const TF_SET_DEEP_FREEZE: u32 = 0x0040_0000;
/// Clear deep-freeze on this trustline (`tfClearDeepFreeze`).
pub const TF_CLEAR_DEEP_FREEZE: u32 = 0x0080_0000;
/// Disallowed-bit mask for `TrustSet` (`tfTrustSetMask`).
pub const TF_TRUST_SET_MASK: u32 = !(TF_UNIVERSAL
    | TF_SET_F_AUTH
    | TF_SET_NO_RIPPLE
    | TF_CLEAR_NO_RIPPLE
    | TF_SET_FREEZE
    | TF_CLEAR_FREEZE
    | TF_SET_DEEP_FREEZE
    | TF_CLEAR_DEEP_FREEZE);

// ---- EnableAmendment pseudo-tx flags ----

/// Amendment attained validator majority (`tfGotMajority`).
pub const TF_GOT_MAJORITY: u32 = 0x0001_0000;
/// Amendment lost validator majority (`tfLostMajority`).
pub const TF_LOST_MAJORITY: u32 = 0x0002_0000;

// ============================================================================
// Ledger Entry Flags (LedgerFormats.h)
// ============================================================================

/// Ledger entry flags for `AccountRoot` (`ltACCOUNT_ROOT`).
pub mod lsf_account_root {
    /// Free key-reset transaction used (`lsfPasswordSpent`).
    pub const LSF_PASSWORD_SPENT: u32 = 0x0001_0000;
    /// Destination tag required (`lsfRequireDestTag`).
    pub const LSF_REQUIRE_DEST_TAG: u32 = 0x0002_0000;
    /// Authorization required to hold issued assets (`lsfRequireAuth`).
    pub const LSF_REQUIRE_AUTH: u32 = 0x0004_0000;
    /// Incoming XRP payments disallowed (`lsfDisallowXRP`).
    pub const LSF_DISALLOW_XRP: u32 = 0x0008_0000;
    /// Master key disabled (`lsfDisableMaster`).
    pub const LSF_DISABLE_MASTER: u32 = 0x0010_0000;
    /// Account permanently gave up ability to freeze (`lsfNoFreeze`).
    pub const LSF_NO_FREEZE: u32 = 0x0020_0000;
    /// All issued assets globally frozen (`lsfGlobalFreeze`).
    pub const LSF_GLOBAL_FREEZE: u32 = 0x0040_0000;
    /// Rippling enabled by default on trustlines (`lsfDefaultRipple`).
    pub const LSF_DEFAULT_RIPPLE: u32 = 0x0080_0000;
    /// Deposit authorization enabled (`lsfDepositAuth`).
    pub const LSF_DEPOSIT_AUTH: u32 = 0x0100_0000;
    /// Incoming NFToken offers disallowed (`lsfDisallowIncomingNFTokenOffer`).
    pub const LSF_DISALLOW_INCOMING_NFTOKEN_OFFER: u32 = 0x0400_0000;
    /// Incoming checks disallowed (`lsfDisallowIncomingCheck`).
    pub const LSF_DISALLOW_INCOMING_CHECK: u32 = 0x0800_0000;
    /// Incoming payment channels disallowed (`lsfDisallowIncomingPayChan`).
    pub const LSF_DISALLOW_INCOMING_PAY_CHAN: u32 = 0x1000_0000;
    /// Incoming trustlines disallowed (`lsfDisallowIncomingTrustline`).
    pub const LSF_DISALLOW_INCOMING_TRUSTLINE: u32 = 0x2000_0000;
    /// Trustline locking enabled (`lsfAllowTrustLineLocking`).
    pub const LSF_ALLOW_TRUST_LINE_LOCKING: u32 = 0x4000_0000;
    /// Trustline clawback enabled (`lsfAllowTrustLineClawback`).
    pub const LSF_ALLOW_TRUST_LINE_CLAWBACK: u32 = 0x8000_0000;
}

/// Ledger entry flags for `Offer` (`ltOFFER`).
pub mod lsf_offer {
    /// Passive offer (`lsfPassive`).
    pub const LSF_PASSIVE: u32 = 0x0001_0000;
    /// Sell offer (`lsfSell`).
    pub const LSF_SELL: u32 = 0x0002_0000;
    /// Hybrid offer (`lsfHybrid`).
    pub const LSF_HYBRID: u32 = 0x0004_0000;
}

/// Ledger entry flags for `RippleState` (`ltRIPPLE_STATE`).
pub mod lsf_ripple_state {
    /// Low account pays reserve for this trustline (`lsfLowReserve`).
    pub const LSF_LOW_RESERVE: u32 = 0x0001_0000;
    /// High account pays reserve for this trustline (`lsfHighReserve`).
    pub const LSF_HIGH_RESERVE: u32 = 0x0002_0000;
    /// Low account authorized high account (`lsfLowAuth`).
    pub const LSF_LOW_AUTH: u32 = 0x0004_0000;
    /// High account authorized low account (`lsfHighAuth`).
    pub const LSF_HIGH_AUTH: u32 = 0x0008_0000;
    /// Low account disabled rippling (`lsfLowNoRipple`).
    pub const LSF_LOW_NO_RIPPLE: u32 = 0x0010_0000;
    /// High account disabled rippling (`lsfHighNoRipple`).
    pub const LSF_HIGH_NO_RIPPLE: u32 = 0x0020_0000;
    /// Low account froze trustline (`lsfLowFreeze`).
    pub const LSF_LOW_FREEZE: u32 = 0x0040_0000;
    /// High account froze trustline (`lsfHighFreeze`).
    pub const LSF_HIGH_FREEZE: u32 = 0x0080_0000;
    /// Trustline belongs to an AMM (`lsfAMMNode`).
    pub const LSF_AMM_NODE: u32 = 0x0100_0000;
    /// Low account deep-froze trustline (`lsfLowDeepFreeze`).
    pub const LSF_LOW_DEEP_FREEZE: u32 = 0x0200_0000;
    /// High account deep-froze trustline (`lsfHighDeepFreeze`).
    pub const LSF_HIGH_DEEP_FREEZE: u32 = 0x0400_0000;
}

/// Ledger entry flags for `SignerList` (`ltSIGNER_LIST`).
pub mod lsf_signer_list {
    /// Signer list consumes 1 owner count instead of N+2 (`lsfOneOwnerCount`).
    pub const LSF_ONE_OWNER_COUNT: u32 = 0x0001_0000;
}

/// Ledger entry flags for `DirectoryNode` (`ltDIR_NODE`).
pub mod lsf_dir_node {
    /// NFToken buy offers directory (`lsfNFTokenBuyOffers`).
    pub const LSF_NFTOKEN_BUY_OFFERS: u32 = 0x0000_0001;
    /// NFToken sell offers directory (`lsfNFTokenSellOffers`).
    pub const LSF_NFTOKEN_SELL_OFFERS: u32 = 0x0000_0002;
}

/// Ledger entry flags for `Credential` (`ltCREDENTIAL`).
pub mod lsf_credential {
    /// Credential accepted by subject (`lsfAccepted`).
    pub const LSF_ACCEPTED: u32 = 0x0001_0000;
}

pub use lsf_account_root::*;
pub use lsf_credential::*;
pub use lsf_dir_node::*;
pub use lsf_offer::*;
pub use lsf_ripple_state::*;
pub use lsf_signer_list::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_flag_masks_match_rippled() {
        assert_eq!(TF_UNIVERSAL, 0xC000_0000);
        assert_eq!(TF_UNIVERSAL_MASK, 0x3FFF_FFFF);
        assert_eq!(TF_PAYMENT_MASK, 0x3FF0_FFFF);
        assert_eq!(TF_MPT_V1_PAYMENT_MASK, 0x3FFD_FFFF);
        assert_eq!(TF_ACCOUNT_SET_MASK, 0x3FC0_FFFF);
        assert_eq!(TF_OFFER_CREATE_MASK, 0x3FE0_FFFF);
        assert_eq!(TF_TRUST_SET_MASK, 0x3F08_FFFF);

        assert_eq!(TF_PAYMENT_MASK & TF_UNIVERSAL, 0);
        assert_eq!(TF_PAYMENT_MASK & TF_PARTIAL_PAYMENT, 0);
        assert_ne!(TF_ACCOUNT_SET_MASK & TF_SET_DEEP_FREEZE, 0);
        assert_ne!(TF_TRUST_SET_MASK & 0x0008_0000, 0);
    }

    #[test]
    fn ledger_flags_and_apply_flags() {
        let mut f = ApplyFlags::RETRY;
        f |= ApplyFlags::UNLIMITED;
        assert!(f.contains(ApplyFlags::RETRY));
        assert!(f.contains(ApplyFlags::UNLIMITED));
        assert!(!f.contains(ApplyFlags::FAIL_HARD));
        assert_eq!(LSF_LOW_DEEP_FREEZE, 0x0200_0000);
        assert_eq!(LSF_HIGH_DEEP_FREEZE, 0x0400_0000);
        assert_eq!(LSF_ALLOW_TRUST_LINE_CLAWBACK, 0x8000_0000);
    }
}
