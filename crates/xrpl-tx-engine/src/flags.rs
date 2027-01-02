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
    /// Preflight a stored transaction proposal before collecting signatures (`TapProposal`).
    pub(crate) const PROPOSAL: Self = Self(0x2000);
    /// Caller has already verified `check_preflight_signatures` for this transaction
    /// (e.g., in a parallel batch pre-verification pass before serial ledger close).
    pub const PREVERIFIED_SIG: Self = Self(0x4000);
    /// Caller has already verified `check_preflight_batch_signatures` (`sfBatchSigners`
    /// cryptographic signatures) for this `Batch` transaction in parallel pre-verification.
    /// Kept distinct from [`Self::PREVERIFIED_SIG`] so callers that only pre-verify outer
    /// signatures never skip `BatchSigners` verification.
    pub const PREVERIFIED_BATCH_SIG: Self = Self(0x8000);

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
/// Disallowed-bit mask for delegated `TrustSet` granular permissions (`tfTrustSetPermissionMask`).
pub const TF_TRUST_SET_PERMISSION_MASK: u32 =
    !(TF_UNIVERSAL | TF_SET_F_AUTH | TF_SET_FREEZE | TF_CLEAR_FREEZE);

// ---- PaymentChannelClaim tx flags ----

/// Extend payment channel expiration by `SettleDelay` (`tfRenew`).
pub const TF_RENEW: u32 = 0x0001_0000;
/// Close payment channel (`tfClose`).
pub const TF_CLOSE: u32 = 0x0002_0000;
/// Disallowed-bit mask for `PaymentChannelClaim` (`tfPaymentChannelClaimMask`).
pub const TF_PAYMENT_CHANNEL_CLAIM_MASK: u32 = !(TF_UNIVERSAL | TF_RENEW | TF_CLOSE);

// ---- NFTokenMint & NFTokenCreateOffer tx flags ----

/// NFToken can be burned by issuer/authorized minter (`tfBurnable`).
pub const TF_BURNABLE: u32 = 0x0000_0001;
/// NFToken can only be bought/sold for XRP (`tfOnlyXRP`).
pub const TF_ONLY_XRP: u32 = 0x0000_0002;
/// Deprecated auto-trustline flag on `NFTokenMint` (`tfTrustLine`).
pub const TF_TRUST_LINE: u32 = 0x0000_0004;
/// NFToken can be transferred to third parties (`tfTransferable`).
pub const TF_TRANSFERABLE: u32 = 0x0000_0008;
/// NFToken URI can be modified via `NFTokenModify` (`tfMutable`).
pub const TF_MUTABLE: u32 = 0x0000_0010;
/// Disallowed-bit mask for `NFTokenMint` with `fixRemoveNFTokenAutoTrustLine` + `featureDynamicNFT`.
pub const TF_NFTOKEN_MINT_MASK: u32 =
    !(TF_UNIVERSAL | TF_BURNABLE | TF_ONLY_XRP | TF_TRANSFERABLE | TF_MUTABLE);
/// Disallowed-bit mask for `NFTokenMint` without `featureDynamicNFT` (`tfNFTokenMintMaskWithoutMutable`).
pub const TF_NFTOKEN_MINT_MASK_WITHOUT_MUTABLE: u32 =
    !(TF_UNIVERSAL | TF_BURNABLE | TF_ONLY_XRP | TF_TRANSFERABLE);
/// Legacy disallowed-bit mask for `NFTokenMint` before `fixRemoveNFTokenAutoTrustLine` (`tfNFTokenMintOldMask`).
pub const TF_NFTOKEN_MINT_OLD_MASK: u32 = !(!TF_NFTOKEN_MINT_MASK_WITHOUT_MUTABLE | TF_TRUST_LINE);
/// Legacy disallowed-bit mask for `NFTokenMint` with `featureDynamicNFT` before `fixRemoveNFTokenAutoTrustLine`.
pub const TF_NFTOKEN_MINT_OLD_MASK_WITH_MUTABLE: u32 = !(!TF_NFTOKEN_MINT_OLD_MASK | TF_MUTABLE);

/// Create a sell offer in `NFTokenCreateOffer` (`tfSellNFToken`).
pub const TF_SELL_NFTOKEN: u32 = 0x0000_0001;
/// Disallowed-bit mask for `NFTokenCreateOffer` (`tfNFTokenCreateOfferMask`).
pub const TF_NFTOKEN_CREATE_OFFER_MASK: u32 = !(TF_UNIVERSAL | TF_SELL_NFTOKEN);

// ---- MPTokenIssuanceCreate / Set / Authorize tx flags ----

/// Allow issuer to lock MPT balances (`tfMPTCanLock`).
pub const TF_MPT_CAN_LOCK: u32 = 0x0000_0002;
/// Require explicit issuer authorization to hold MPT (`tfMPTRequireAuth`).
pub const TF_MPT_REQUIRE_AUTH: u32 = 0x0000_0004;
/// Allow MPT to be held in escrow (`tfMPTCanEscrow`).
pub const TF_MPT_CAN_ESCROW: u32 = 0x0000_0008;
/// Allow MPT to be traded on the DEX (`tfMPTCanTrade`).
pub const TF_MPT_CAN_TRADE: u32 = 0x0000_0010;
/// Allow MPT transfers between non-issuer holders (`tfMPTCanTransfer`).
pub const TF_MPT_CAN_TRANSFER: u32 = 0x0000_0020;
/// Allow issuer to claw back MPT balances (`tfMPTCanClawback`).
pub const TF_MPT_CAN_CLAWBACK: u32 = 0x0000_0040;
/// Allow MPT to hold confidential balances (`tfMPTCanHoldConfidentialBalance`).
pub const TF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE: u32 = 0x0000_0080;
/// Disallowed-bit mask for `MPTokenIssuanceCreate` (`tfMPTokenIssuanceCreateMask`).
pub const TF_MPTOKEN_ISSUANCE_CREATE_MASK: u32 = !(TF_UNIVERSAL
    | TF_MPT_CAN_LOCK
    | TF_MPT_REQUIRE_AUTH
    | TF_MPT_CAN_ESCROW
    | TF_MPT_CAN_TRADE
    | TF_MPT_CAN_TRANSFER
    | TF_MPT_CAN_CLAWBACK
    | TF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE);

/// Lock MPT issuance or holder balance (`tfMPTLock`).
pub const TF_MPT_LOCK: u32 = 0x0000_0001;
/// Unlock MPT issuance or holder balance (`tfMPTUnlock`).
pub const TF_MPT_UNLOCK: u32 = 0x0000_0002;
/// Enable `CanLock` under `DynamicMPT` (`tfMPTSetCanLock`).
pub const TF_MPT_SET_CAN_LOCK: u32 = 0x0000_0004;
/// Enable `RequireAuth` under `DynamicMPT` (`tfMPTSetRequireAuth`).
pub const TF_MPT_SET_REQUIRE_AUTH: u32 = 0x0000_0008;
/// Enable `CanEscrow` under `DynamicMPT` (`tfMPTSetCanEscrow`).
pub const TF_MPT_SET_CAN_ESCROW: u32 = 0x0000_0010;
/// Enable `CanTrade` under `DynamicMPT` (`tfMPTSetCanTrade`).
pub const TF_MPT_SET_CAN_TRADE: u32 = 0x0000_0020;
/// Enable `CanTransfer` under `DynamicMPT` (`tfMPTSetCanTransfer`).
pub const TF_MPT_SET_CAN_TRANSFER: u32 = 0x0000_0040;
/// Enable `CanClawback` under `DynamicMPT` (`tfMPTSetCanClawback`).
pub const TF_MPT_SET_CAN_CLAWBACK: u32 = 0x0000_0080;
/// Enable `CanHoldConfidentialBalance` under `DynamicMPT` (`tfMPTSetCanHoldConfidentialBalance`).
pub const TF_MPT_SET_CAN_HOLD_CONFIDENTIAL_BALANCE: u32 = 0x0000_0100;
/// Bitmask of capability-enabling flags on `MPTokenIssuanceSet` (`tfMPTokenIssuanceSetEnableFlagMask`).
pub const TF_MPTOKEN_ISSUANCE_SET_ENABLE_FLAG_MASK: u32 = TF_MPT_SET_CAN_LOCK
    | TF_MPT_SET_REQUIRE_AUTH
    | TF_MPT_SET_CAN_ESCROW
    | TF_MPT_SET_CAN_TRADE
    | TF_MPT_SET_CAN_TRANSFER
    | TF_MPT_SET_CAN_CLAWBACK
    | TF_MPT_SET_CAN_HOLD_CONFIDENTIAL_BALANCE;
/// Disallowed-bit mask for `MPTokenIssuanceSet` (`tfMPTokenIssuanceSetMask`).
pub const TF_MPTOKEN_ISSUANCE_SET_MASK: u32 =
    !(TF_UNIVERSAL | TF_MPT_LOCK | TF_MPT_UNLOCK | TF_MPTOKEN_ISSUANCE_SET_ENABLE_FLAG_MASK);

/// Unauthorize / delete `MPToken` (`tfMPTUnauthorize`).
pub const TF_MPT_UNAUTHORIZE: u32 = 0x0000_0001;
/// Disallowed-bit mask for `MPTokenAuthorize` (`tfMPTokenAuthorizeMask`).
pub const TF_MPTOKEN_AUTHORIZE_MASK: u32 = !(TF_UNIVERSAL | TF_MPT_UNAUTHORIZE);

/// Rotate the holder's ElGamal key (`tfHolderKeyRotation`, `ConfidentialMPTHolderKeyUpdate`).
pub const TF_HOLDER_KEY_ROTATION: u32 = 0x0001_0000;
/// Record a pending recovery key (`tfHolderKeyRecovery`, `ConfidentialMPTHolderKeyUpdate`).
pub const TF_HOLDER_KEY_RECOVERY: u32 = 0x0002_0000;
/// Cancel a pending recovery (`tfCancelRecovery`, `ConfidentialMPTHolderKeyUpdate`).
pub const TF_CANCEL_RECOVERY: u32 = 0x0004_0000;
/// Disallowed-bit mask for `ConfidentialMPTHolderKeyUpdate` (`tfConfidentialMPTHolderKeyUpdateMask`).
pub const TF_CONFIDENTIAL_MPT_HOLDER_KEY_UPDATE_MASK: u32 =
    !(TF_UNIVERSAL | TF_HOLDER_KEY_ROTATION | TF_HOLDER_KEY_RECOVERY | TF_CANCEL_RECOVERY);

// ---- AMM tx flags ----

/// Deposit/withdraw exact `LPToken` amount (`tfLPToken`).
pub const TF_LP_TOKEN: u32 = 0x0001_0000;
/// Withdraw all LP tokens from both assets (`tfWithdrawAll`).
pub const TF_WITHDRAW_ALL: u32 = 0x0002_0000;
/// Withdraw all LP tokens into one asset (`tfOneAssetWithdrawAll`).
pub const TF_ONE_ASSET_WITHDRAW_ALL: u32 = 0x0004_0000;
/// Single-asset deposit/withdraw (`tfSingleAsset`).
pub const TF_SINGLE_ASSET: u32 = 0x0008_0000;
/// Two-asset deposit/withdraw (`tfTwoAsset`).
pub const TF_TWO_ASSET: u32 = 0x0010_0000;
/// Single-asset deposit/withdraw targeting specific LP token amount (`tfOneAssetLPToken`).
pub const TF_ONE_ASSET_LP_TOKEN: u32 = 0x0020_0000;
/// Single-asset deposit/withdraw constrained by effective price (`tfLimitLPToken`).
pub const TF_LIMIT_LP_TOKEN: u32 = 0x0040_0000;
/// Deposit two assets into an empty AMM pool (`tfTwoAssetIfEmpty`).
pub const TF_TWO_ASSET_IF_EMPTY: u32 = 0x0080_0000;
/// Union of `AMMDeposit` mode flags (`tfDepositSubTx`).
pub const TF_DEPOSIT_SUB_TX: u32 = TF_LP_TOKEN
    | TF_SINGLE_ASSET
    | TF_TWO_ASSET
    | TF_ONE_ASSET_LP_TOKEN
    | TF_LIMIT_LP_TOKEN
    | TF_TWO_ASSET_IF_EMPTY;
/// Disallowed-bit mask for `AMMDeposit` (`tfAMMDepositMask`).
pub const TF_AMM_DEPOSIT_MASK: u32 = !(TF_UNIVERSAL | TF_DEPOSIT_SUB_TX);
/// Union of `AMMWithdraw` mode flags (`tfWithdrawSubTx`).
pub const TF_WITHDRAW_SUB_TX: u32 = TF_LP_TOKEN
    | TF_WITHDRAW_ALL
    | TF_ONE_ASSET_WITHDRAW_ALL
    | TF_SINGLE_ASSET
    | TF_TWO_ASSET
    | TF_ONE_ASSET_LP_TOKEN
    | TF_LIMIT_LP_TOKEN;
/// Disallowed-bit mask for `AMMWithdraw` (`tfAMMWithdrawMask`).
pub const TF_AMM_WITHDRAW_MASK: u32 = !(TF_UNIVERSAL | TF_WITHDRAW_SUB_TX);

/// Claw back both pool assets in `AMMClawback` (`tfClawTwoAssets`).
pub const TF_CLAW_TWO_ASSETS: u32 = 0x0000_0001;
/// Disallowed-bit mask for `AMMClawback` (`tfAMMClawbackMask`).
pub const TF_AMM_CLAWBACK_MASK: u32 = !(TF_UNIVERSAL | TF_CLAW_TWO_ASSETS);

// ---- Batch tx flags ----

/// Abort entire batch if any inner transaction fails (`tfAllOrNothing`).
pub const TF_ALL_OR_NOTHING: u32 = 0x0001_0000;
/// Stop batch after first inner transaction succeeds (`tfOnlyOne`).
pub const TF_ONLY_ONE: u32 = 0x0002_0000;
/// Stop batch on first inner transaction failure (`tfUntilFailure`).
pub const TF_UNTIL_FAILURE: u32 = 0x0004_0000;
/// Execute all inner transactions independently (`tfIndependent`).
pub const TF_INDEPENDENT: u32 = 0x0008_0000;
/// Union of `Batch` mode flags.
pub const TF_BATCH_SUB_TX: u32 =
    TF_ALL_OR_NOTHING | TF_ONLY_ONE | TF_UNTIL_FAILURE | TF_INDEPENDENT;
/// Disallowed-bit mask for outer `Batch` (`tfBatchMask`; explicitly rejects `tfInnerBatchTxn`).
pub const TF_BATCH_MASK: u32 = !(TF_UNIVERSAL | TF_BATCH_SUB_TX) | TF_INNER_BATCH_TXN;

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

/// Ledger entry flags for `NFTokenOffer` (`ltNFTOKEN_OFFER`).
pub mod lsf_nftoken_offer {
    /// Offer is a sell offer (`lsfSellNFToken`).
    pub const LSF_SELL_NFTOKEN: u32 = 0x0000_0001;
}

/// Ledger entry flags for `MPTokenIssuance` (`ltMPTOKEN_ISSUANCE`).
pub mod lsf_mptoken_issuance {
    /// Issuance is globally locked (`lsfMPTLocked`).
    pub const LSF_MPT_LOCKED: u32 = 0x0000_0001;
    /// Issuance allows locking (`lsfMPTCanLock`).
    pub const LSF_MPT_CAN_LOCK: u32 = 0x0000_0002;
    /// Issuance requires holder authorization (`lsfMPTRequireAuth`).
    pub const LSF_MPT_REQUIRE_AUTH: u32 = 0x0000_0004;
    /// Issuance allows escrow (`lsfMPTCanEscrow`).
    pub const LSF_MPT_CAN_ESCROW: u32 = 0x0000_0008;
    /// Issuance allows DEX trading (`lsfMPTCanTrade`).
    pub const LSF_MPT_CAN_TRADE: u32 = 0x0000_0010;
    /// Issuance allows third-party transfers (`lsfMPTCanTransfer`).
    pub const LSF_MPT_CAN_TRANSFER: u32 = 0x0000_0020;
    /// Issuance allows clawback (`lsfMPTCanClawback`).
    pub const LSF_MPT_CAN_CLAWBACK: u32 = 0x0000_0040;
    /// Issuance allows confidential balances (`lsfMPTCanHoldConfidentialBalance`).
    pub const LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE: u32 = 0x0000_0080;
}

/// Ledger entry flags for `MPToken` (`ltMPTOKEN`).
pub mod lsf_mptoken {
    /// Holder balance is individually locked (`lsfMPTLocked`).
    pub const LSF_MPT_LOCKED: u32 = 0x0000_0001;
    /// Holder is authorized by issuer (`lsfMPTAuthorized`).
    pub const LSF_MPT_AUTHORIZED: u32 = 0x0000_0002;
    /// MPToken belongs to an AMM pseudo-account (`lsfMPTAMM`).
    pub const LSF_MPT_AMM: u32 = 0x0000_0004;
}

pub use lsf_account_root::*;
pub use lsf_credential::*;
pub use lsf_dir_node::*;
pub use lsf_mptoken::{LSF_MPT_AMM, LSF_MPT_AUTHORIZED};
pub use lsf_mptoken_issuance::*;
pub use lsf_nftoken_offer::*;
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
        assert_eq!(TF_PAYMENT_CHANNEL_CLAIM_MASK, 0x3FFC_FFFF);
        assert_eq!(TF_NFTOKEN_MINT_MASK, 0x3FFF_FFE4);
        assert_eq!(TF_NFTOKEN_MINT_MASK_WITHOUT_MUTABLE, 0x3FFF_FFF4);
        assert_eq!(TF_NFTOKEN_MINT_OLD_MASK, 0x3FFF_FFF0);
        assert_eq!(TF_NFTOKEN_MINT_OLD_MASK_WITH_MUTABLE, 0x3FFF_FFE0);
        assert_eq!(TF_NFTOKEN_CREATE_OFFER_MASK, 0x3FFF_FFFE);
        assert_eq!(TF_BATCH_MASK & TF_INNER_BATCH_TXN, TF_INNER_BATCH_TXN);
        assert_eq!(TF_BATCH_MASK & TF_ALL_OR_NOTHING, 0);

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
