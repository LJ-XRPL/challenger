#![doc = include_str!("../README.md")]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod amendments;
pub mod directory;
pub mod error;
pub mod fees;
pub mod flags;
pub mod helpers;
pub mod invariants;
pub mod keylet;
pub mod metadata;
pub mod ter;
pub mod transactor;
pub mod tx;
pub(crate) mod tx_formats;
pub mod view;

pub use amendments::{
    amendment_id, build_amendments_sle, feature_ids, load_mainnet_features_str,
    parse_amendments_cfg, read_enabled_amendments, read_majorities, AmendmentEntryState,
    AmendmentInfo, AmendmentRegistry, AmendmentTable, AmendmentVote, AmendmentVoteAction, Rules,
    VoteBehavior, AMENDMENTS_96, DEFAULT_AMENDMENT_MAJORITY_TIME, EXTRA_KNOWN_AMENDMENTS,
};
pub use directory::{
    adjust_owner_count, book_dir_add, dir_add, dir_for_each, dir_for_each_key, dir_is_empty,
    dir_remove, owner_dir_add, owner_dir_remove, K_DIR_NODE_MAX_ENTRIES, K_DIR_NODE_MAX_PAGES,
};
pub use error::TxEngineError;
pub use fees::{
    xrp_liquid as xrp_liquid_from_reserve, FeeSettings, LoadFeeTrack, DEFAULT_BASE_FEE_DROPS,
    DEFAULT_REFERENCE_FEE_UNITS, DEFAULT_RESERVE_BASE_DROPS, DEFAULT_RESERVE_INCREMENT_DROPS,
    LFT_FEE_MAX, LFT_NORMAL_FEE, LOAD_BASE,
};
pub use flags::ApplyFlags;
pub use helpers::{
    account_funds, account_holds, account_holds_mpt, account_reserve_apply, account_reserve_read,
    after_time, calculate_oracle_reserve, can_mpt_trade, can_mpt_transfer,
    check_destination_and_tag, cleanup_expired_credentials, create_account_root,
    credentials_check_fields, credentials_valid, credit_balance, credit_limit, delegate_delete_sle,
    delete_amm_trust_line, delete_credential_sle, deposit_preauth_delete, did_delete_sle,
    direct_send_no_fee, divide_rate, empty_dir_delete, has_expired, is_deep_frozen, is_frozen,
    is_global_frozen, is_individual_frozen, is_master_disabled, is_mpt_authorized, is_mpt_frozen,
    is_mpt_global_frozen, is_mpt_individual_frozen, is_pseudo_account, mpt_send, mpt_transfer_rate,
    multiply_rate, nftoken_offer_delete, offer_delete, oracle_delete_sle, parse_signer_entries,
    peek_account, rate_to_amount, read_account, ripple_credit, saturating_add_u32,
    signer_list_delete, ticket_delete, transfer_fee_as_rate, transfer_rate, trust_create,
    trust_delete, verify_deposit_preauth, xrp_liquid, xrp_liquid_apply, FreezeHandling,
    SignerEntry, SpendableHandling, TrustCreateParams, K_EXPIRED_OFFER_REMOVE_LIMIT,
    K_MAX_CREDENTIALS_ARRAY_SIZE, K_MAX_MULTI_SIGNERS, K_OVERSIZE_META_DATA_CAP,
    K_UNFUNDED_OFFER_REMOVE_LIMIT, QUALITY_ONE,
};
pub use invariants::{enforce_invariants, InvariantCheck, InvariantScope, TxInvariantCheck};
pub use keylet::Keylet;
pub use metadata::{
    encode_tx_node_data, field_smd, is_stvalue_default, is_threaded_type, smd, TransactionMetaData,
};
pub use ter::TER;
pub use transactor::{
    apply_with_transactor, apply_with_transactor_with_batch, check_fee, check_granular_sandbox,
    check_permission, check_preflight_batch_signatures, check_preflight_signatures,
    check_prior_tx_and_last_ledger, check_seq_proxy, check_sign, default_base_fee, get_initiator,
    has_granular_permissions, is_delegable_tx, is_master_key_used, permission_for_tx,
    run_preflight, ApplyContext, PreclaimContext, PreflightContext, Transactor,
};
pub use tx::{
    apply_batch_transactions, apply_inner_batch_tx, apply_transaction,
    build_enable_amendment_pseudo_tx, calculate_base_fee_tx, is_flag_ledger, is_pseudo_tx,
    preflight_tx, transactor_for, update_negative_unl, AMMBid, AMMClawback, AMMCreate, AMMDelete,
    AMMDeposit, AMMVote, AMMWithdraw, AccountDelete, AccountSet, Batch, Change, CheckCancel,
    CheckCash, CheckCreate, Clawback, ConfidentialMPTHolderKeyUpdate, ConfidentialMPTMergeInbox,
    ConfidentialMPTMirrorUpdate, CredentialAccept, CredentialCreate, CredentialDelete, DIDDelete,
    DIDSet, DelegateSet, DepositPreauth, EscrowCancel, EscrowCreate, EscrowFinish, LoanBrokerSet,
    MPTokenAuthorize, MPTokenIssuanceCreate, MPTokenIssuanceDestroy, MPTokenIssuanceSet,
    NFTokenAcceptOffer, NFTokenBurn, NFTokenCancelOffer, NFTokenCreateOffer, NFTokenMint,
    NFTokenModify, OfferCancel, OfferCreate, OracleDelete, OracleSet, Payment, PaymentChannelClaim,
    PaymentChannelCreate, PaymentChannelFund, PermissionedDomainDelete, PermissionedDomainSet,
    SetFee, SetRegularKey, SignerListSet, SponsorshipSet, TicketCreate, TransactionEngine,
    TrustSet, UNLModify, VaultCreate, VaultDelete, VaultSet,
};
pub use view::{
    ApplyResult, ApplyView, DeferredCredits, IouAdjustment, IouCreditEntry, LazyStateProvider,
    OpenView, PaymentSandbox, PaymentSandboxCommit, ReadView, Sandbox, SandboxCommit,
    SpeculativeCommittedTx, SpeculativeTracker, StateBacking, SuccRange,
};
