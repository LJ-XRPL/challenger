//! XRPL deterministic transaction execution engine (`OpenView` / `ApplyView`),
//! canonical `Keylet` derivation, `TER` codes, `CARD-09` 96-amendment matrix,
//! directory/ledger helpers, invariant enforcement, and 4-stage `Transactor` pipeline.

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
    account_funds, account_holds, account_reserve_apply, account_reserve_read,
    check_destination_and_tag, create_account_root, credit_balance, credit_limit,
    delete_credential_sle, divide_rate, is_deep_frozen, is_frozen, is_global_frozen,
    is_individual_frozen, is_master_disabled, is_pseudo_account, multiply_rate, offer_delete,
    parse_signer_entries, peek_account, rate_to_amount, read_account, ripple_credit, ticket_delete,
    transfer_rate, trust_create, trust_delete, xrp_liquid, xrp_liquid_apply, FreezeHandling,
    SignerEntry, SpendableHandling, TrustCreateParams, K_MAX_MULTI_SIGNERS,
    K_OVERSIZE_META_DATA_CAP, K_UNFUNDED_OFFER_REMOVE_LIMIT, QUALITY_ONE,
};
pub use invariants::{enforce_invariants, InvariantCheck, InvariantScope, TxInvariantCheck};
pub use keylet::Keylet;
pub use metadata::{
    encode_tx_node_data, field_smd, is_stvalue_default, is_threaded_type, smd, TransactionMetaData,
};
pub use ter::TER;
pub use transactor::{
    apply_with_transactor, check_fee, check_prior_tx_and_last_ledger, check_seq_proxy, check_sign,
    default_base_fee, is_master_key_used, run_preflight, ApplyContext, PreclaimContext,
    PreflightContext, Transactor,
};
pub use tx::{
    apply_transaction, build_enable_amendment_pseudo_tx, is_pseudo_tx, AccountSet, Change,
    EscrowCancel, EscrowCreate, EscrowFinish, OfferCancel, OfferCreate, Payment, SetRegularKey,
    SignerListSet, TicketCreate, TransactionEngine, TrustSet,
};
pub use view::{
    ApplyResult, ApplyView, DeferredCredits, IouAdjustment, IouCreditEntry, OpenView,
    PaymentSandbox, PaymentSandboxCommit, ReadView, Sandbox, SandboxCommit,
};
