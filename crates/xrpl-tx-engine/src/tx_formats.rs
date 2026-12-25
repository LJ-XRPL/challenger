//! XRPL transaction field format templates (`rippled::TxFormats`).
//!
//! Enforces that every top-level field present on a transaction belongs to either
//! the common transaction envelope or the specific `TransactionType`'s allowed field set.

use xrpl_codec::{sf, SField, STObject, TransactionType};

use crate::ter::TER;

/// Returns `true` if `f` is one of `rippled`'s common transaction envelope fields.
#[must_use]
pub(crate) fn is_common_tx_field(f: &SField) -> bool {
    *f == sf::TRANSACTION_TYPE
        || *f == sf::FLAGS
        || *f == sf::SOURCE_TAG
        || *f == sf::ACCOUNT
        || *f == sf::SEQUENCE
        || *f == sf::PREVIOUS_TXN_ID
        || *f == sf::LAST_LEDGER_SEQUENCE
        || *f == sf::ACCOUNT_TXN_ID
        || *f == sf::FEE
        || *f == sf::OPERATION_LIMIT
        || *f == sf::MEMOS
        || *f == sf::SIGNING_PUB_KEY
        || *f == sf::TICKET_SEQUENCE
        || *f == sf::TXN_SIGNATURE
        || *f == sf::SIGNERS
        || *f == sf::NETWORK_ID
        || *f == sf::DELEGATE
        || *f == sf::SPONSOR
        || *f == sf::SPONSOR_FLAGS
        || *f == sf::SPONSOR_SIGNATURE
}

/// Returns the tx-specific allowed fields for `tt`, or `None` for unwired/deprecated types.
fn allowed_tx_fields(tt: TransactionType) -> Option<&'static [SField]> {
    use TransactionType as TT;
    let fields: &'static [SField] = match tt {
        TT::Payment => &[
            sf::DESTINATION,
            sf::AMOUNT,
            sf::SEND_MAX,
            sf::PATHS,
            sf::INVOICE_ID,
            sf::DESTINATION_TAG,
            sf::DELIVER_MIN,
            sf::CREDENTIAL_IDS,
            sf::DOMAIN_ID,
        ],
        TT::EscrowCreate => &[
            sf::DESTINATION,
            sf::AMOUNT,
            sf::CONDITION,
            sf::CANCEL_AFTER,
            sf::FINISH_AFTER,
            sf::DESTINATION_TAG,
            sf::DATA,
            sf::BYTECODE,
            sf::GAS,
        ],
        TT::EscrowFinish => &[
            sf::OWNER,
            sf::OFFER_SEQUENCE,
            sf::FULFILLMENT,
            sf::CONDITION,
            sf::CREDENTIAL_IDS,
            sf::DATA,
            sf::GAS,
        ],
        TT::AccountSet => &[
            sf::EMAIL_HASH,
            sf::WALLET_LOCATOR,
            sf::WALLET_SIZE,
            sf::MESSAGE_KEY,
            sf::DOMAIN,
            sf::TRANSFER_RATE,
            sf::SET_FLAG,
            sf::CLEAR_FLAG,
            sf::TICK_SIZE,
            sf::NFTOKEN_MINTER,
        ],
        TT::EscrowCancel => &[sf::OWNER, sf::OFFER_SEQUENCE],
        TT::SetRegularKey => &[sf::REGULAR_KEY],
        TT::OfferCreate => &[
            sf::TAKER_PAYS,
            sf::TAKER_GETS,
            sf::EXPIRATION,
            sf::OFFER_SEQUENCE,
            sf::DOMAIN_ID,
        ],
        TT::OfferCancel => &[sf::OFFER_SEQUENCE],
        TT::TicketCreate => &[sf::TICKET_COUNT],
        TT::SignerListSet => &[sf::SIGNER_QUORUM, sf::SIGNER_ENTRIES],
        TT::PaymentChannelCreate => &[
            sf::DESTINATION,
            sf::AMOUNT,
            sf::SETTLE_DELAY,
            sf::PUBLIC_KEY,
            sf::CANCEL_AFTER,
            sf::DESTINATION_TAG,
        ],
        TT::PaymentChannelFund => &[sf::CHANNEL, sf::AMOUNT, sf::EXPIRATION],
        TT::PaymentChannelClaim => &[
            sf::CHANNEL,
            sf::AMOUNT,
            sf::BALANCE,
            sf::SIGNATURE,
            sf::PUBLIC_KEY,
            sf::CREDENTIAL_IDS,
        ],
        TT::CheckCreate => &[
            sf::DESTINATION,
            sf::SEND_MAX,
            sf::EXPIRATION,
            sf::DESTINATION_TAG,
            sf::INVOICE_ID,
        ],
        TT::CheckCash => &[sf::CHECK_ID, sf::AMOUNT, sf::DELIVER_MIN],
        TT::CheckCancel => &[sf::CHECK_ID],
        TT::DepositPreauth => &[
            sf::AUTHORIZE,
            sf::UNAUTHORIZE,
            sf::AUTHORIZE_CREDENTIALS,
            sf::UNAUTHORIZE_CREDENTIALS,
        ],
        TT::TrustSet => &[sf::LIMIT_AMOUNT, sf::QUALITY_IN, sf::QUALITY_OUT],
        TT::AccountDelete => &[sf::DESTINATION, sf::DESTINATION_TAG, sf::CREDENTIAL_IDS],
        TT::NFTokenMint => &[
            sf::NFTOKEN_TAXON,
            sf::ISSUER,
            sf::TRANSFER_FEE,
            sf::URI,
            sf::AMOUNT,
            sf::EXPIRATION,
            sf::DESTINATION,
        ],
        TT::NFTokenBurn => &[sf::NFTOKEN_ID, sf::OWNER],
        TT::NFTokenCreateOffer => &[
            sf::OWNER,
            sf::NFTOKEN_ID,
            sf::AMOUNT,
            sf::EXPIRATION,
            sf::DESTINATION,
        ],
        TT::NFTokenCancelOffer => &[sf::NFTOKEN_OFFERS],
        TT::NFTokenAcceptOffer => &[
            sf::NFTOKEN_BUY_OFFER,
            sf::NFTOKEN_SELL_OFFER,
            sf::NFTOKEN_BROKER_FEE,
        ],
        TT::Clawback => &[sf::AMOUNT, sf::HOLDER],
        TT::AMMClawback => &[sf::HOLDER, sf::ASSET, sf::ASSET2, sf::AMOUNT],
        TT::AMMCreate => &[sf::AMOUNT, sf::AMOUNT2, sf::TRADING_FEE],
        TT::AMMDeposit => &[
            sf::ASSET,
            sf::ASSET2,
            sf::AMOUNT,
            sf::AMOUNT2,
            sf::E_PRICE,
            sf::LP_TOKEN_OUT,
            sf::TRADING_FEE,
        ],
        TT::AMMWithdraw => &[
            sf::ASSET,
            sf::ASSET2,
            sf::AMOUNT,
            sf::AMOUNT2,
            sf::E_PRICE,
            sf::LP_TOKEN_IN,
        ],
        TT::AMMVote => &[sf::ASSET, sf::ASSET2, sf::TRADING_FEE],
        TT::AMMBid => &[
            sf::ASSET,
            sf::ASSET2,
            sf::BID_MIN,
            sf::BID_MAX,
            sf::AUTH_ACCOUNTS,
        ],
        TT::AMMDelete => &[sf::ASSET, sf::ASSET2],
        TT::DIDSet => &[sf::DID_DOCUMENT, sf::URI, sf::DATA],
        TT::DIDDelete => &[],
        TT::OracleSet => &[
            sf::ORACLE_DOCUMENT_ID,
            sf::PROVIDER,
            sf::URI,
            sf::LAST_UPDATE_TIME,
            sf::ASSET_CLASS,
            sf::PRICE_DATA_SERIES,
        ],
        TT::OracleDelete => &[sf::ORACLE_DOCUMENT_ID],
        TT::LedgerStateFix => &[sf::LEDGER_FIX_TYPE, sf::OWNER, sf::BOOK_DIRECTORY],
        TT::MPTokenIssuanceCreate => &[
            sf::ASSET_SCALE,
            sf::TRANSFER_FEE,
            sf::MAXIMUM_AMOUNT,
            sf::MPTOKEN_METADATA,
            sf::DOMAIN_ID,
            sf::IMMUTABLE_FLAGS,
            sf::ISSUER_ENCRYPTION_KEY,
            sf::AUDITOR_ENCRYPTION_KEY,
            sf::REFERENCE_HOLDING,
        ],
        TT::MPTokenIssuanceDestroy => &[sf::MPTOKEN_ISSUANCE_ID],
        TT::MPTokenIssuanceSet => &[
            sf::MPTOKEN_ISSUANCE_ID,
            sf::HOLDER,
            sf::TRANSFER_FEE,
            sf::MPTOKEN_METADATA,
            sf::DOMAIN_ID,
            sf::IMMUTABLE_FLAGS,
            sf::ISSUER_ENCRYPTION_KEY,
            sf::AUDITOR_ENCRYPTION_KEY,
        ],
        TT::MPTokenAuthorize => &[
            sf::MPTOKEN_ISSUANCE_ID,
            sf::HOLDER,
            sf::HOLDER_ENCRYPTION_KEY,
        ],
        TT::CredentialCreate => &[
            sf::SUBJECT,
            sf::CREDENTIAL_TYPE,
            sf::EXPIRATION,
            sf::URI,
        ],
        TT::CredentialAccept => &[sf::ISSUER, sf::CREDENTIAL_TYPE],
        TT::CredentialDelete => &[sf::CREDENTIAL_TYPE, sf::ISSUER, sf::SUBJECT],
        TT::NFTokenModify => &[sf::NFTOKEN_ID, sf::OWNER, sf::URI],
        TT::PermissionedDomainSet => &[sf::DOMAIN_ID, sf::ACCEPTED_CREDENTIALS],
        TT::PermissionedDomainDelete => &[sf::DOMAIN_ID],
        TT::DelegateSet => &[sf::AUTHORIZE, sf::PERMISSIONS],
        TT::VaultCreate => &[
            sf::ASSET,
            sf::ASSETS_MAXIMUM,
            sf::MPTOKEN_METADATA,
            sf::DATA,
            sf::WITHDRAWAL_POLICY,
            sf::DOMAIN_ID,
            sf::SCALE,
            sf::VAULT_KIND,
            sf::SUBSCRIPTION_DATE,
            sf::REDEMPTION_DATE,
            sf::MEMO_DATA,
        ],
        TT::VaultSet => &[
            sf::VAULT_ID,
            sf::ASSETS_MAXIMUM,
            sf::DOMAIN_ID,
            sf::DATA,
            sf::SUBSCRIPTION_DATE,
            sf::REDEMPTION_DATE,
        ],
        TT::VaultDelete => &[sf::VAULT_ID, sf::MEMO_DATA],
        TT::VaultDeposit => &[sf::VAULT_ID, sf::AMOUNT],
        TT::VaultWithdraw => &[
            sf::VAULT_ID,
            sf::AMOUNT,
            sf::DESTINATION,
            sf::DESTINATION_TAG,
            sf::CREDENTIAL_IDS,
        ],
        TT::VaultClawback => &[sf::VAULT_ID, sf::HOLDER, sf::AMOUNT],
        TT::Batch => &[sf::RAW_TRANSACTIONS, sf::BATCH_SIGNERS],
        TT::LoanBrokerSet => &[
            sf::VAULT_ID,
            sf::LOAN_BROKER_ID,
            sf::DATA,
            sf::MANAGEMENT_FEE_RATE,
            sf::DEBT_MAXIMUM,
            sf::COVER_RATE_MINIMUM,
            sf::COVER_RATE_LIQUIDATION,
            sf::DOMAIN_ID,
        ],
        TT::LoanBrokerDelete => &[sf::LOAN_BROKER_ID],
        TT::LoanBrokerCoverDeposit => &[sf::LOAN_BROKER_ID, sf::AMOUNT],
        TT::LoanBrokerCoverWithdraw => &[
            sf::LOAN_BROKER_ID,
            sf::AMOUNT,
            sf::DESTINATION,
            sf::DESTINATION_TAG,
            sf::CREDENTIAL_IDS,
        ],
        TT::LoanBrokerCoverClawback => &[sf::LOAN_BROKER_ID, sf::AMOUNT],
        TT::LoanSet => &[
            sf::LOAN_BROKER_ID,
            sf::DATA,
            sf::COUNTERPARTY,
            sf::COUNTERPARTY_SIGNATURE,
            sf::LOAN_ORIGINATION_FEE,
            sf::LOAN_SERVICE_FEE,
            sf::LATE_PAYMENT_FEE,
            sf::CLOSE_PAYMENT_FEE,
            sf::OVERPAYMENT_FEE,
            sf::INTEREST_RATE,
            sf::LATE_INTEREST_RATE,
            sf::CLOSE_INTEREST_RATE,
            sf::OVERPAYMENT_INTEREST_RATE,
            sf::PRINCIPAL_REQUESTED,
            sf::PAYMENT_TOTAL,
            sf::PAYMENT_INTERVAL,
            sf::GRACE_PERIOD,
        ],
        TT::LoanDelete => &[sf::LOAN_ID],
        TT::LoanManage => &[sf::LOAN_ID],
        TT::LoanPay => &[sf::LOAN_ID, sf::AMOUNT],
        TT::ConfidentialMPTConvert => &[
            sf::MPTOKEN_ISSUANCE_ID,
            sf::MPT_AMOUNT,
            sf::HOLDER_ENCRYPTION_KEY,
            sf::HOLDER_ENCRYPTED_AMOUNT,
            sf::ISSUER_ENCRYPTED_AMOUNT,
            sf::AUDITOR_ENCRYPTED_AMOUNT,
            sf::BLINDING_FACTOR,
            sf::ZK_PROOF,
        ],
        TT::ConfidentialMPTMergeInbox => &[sf::MPTOKEN_ISSUANCE_ID],
        TT::ConfidentialMPTConvertBack => &[
            sf::MPTOKEN_ISSUANCE_ID,
            sf::MPT_AMOUNT,
            sf::BALANCE_COMMITMENT,
            sf::HOLDER_ENCRYPTED_AMOUNT,
            sf::ISSUER_ENCRYPTED_AMOUNT,
            sf::AUDITOR_ENCRYPTED_AMOUNT,
            sf::BLINDING_FACTOR,
            sf::ZK_PROOF,
        ],
        TT::ConfidentialMPTSend => &[
            sf::MPTOKEN_ISSUANCE_ID,
            sf::DESTINATION,
            sf::DESTINATION_TAG,
            sf::CREDENTIAL_IDS,
            sf::AMOUNT_COMMITMENT,
            sf::BALANCE_COMMITMENT,
            sf::SENDER_ENCRYPTED_AMOUNT,
            sf::DESTINATION_ENCRYPTED_AMOUNT,
            sf::ISSUER_ENCRYPTED_AMOUNT,
            sf::AUDITOR_ENCRYPTED_AMOUNT,
            sf::ZK_PROOF,
        ],
        TT::ConfidentialMPTClawback => &[
            sf::MPTOKEN_ISSUANCE_ID,
            sf::HOLDER,
            sf::MPT_AMOUNT,
            sf::ZK_PROOF,
        ],
        TT::SponsorshipTransfer => &[sf::OBJECT_ID, sf::SPONSEE],
        TT::SponsorshipSet => &[
            sf::SPONSEE,
            sf::COUNTERPARTY_SPONSOR,
            sf::FEE_AMOUNT_DELTA,
            sf::MAX_FEE,
            sf::REMAINING_OWNER_COUNT_DELTA,
        ],
        TT::ConfidentialMPTMirrorUpdate => &[
            sf::MPTOKEN_ISSUANCE_ID,
            sf::HOLDER,
            sf::ISSUER_ENCRYPTED_AMOUNT,
            sf::AUDITOR_ENCRYPTED_AMOUNT,
            sf::ZK_PROOF,
        ],
        TT::ConfidentialMPTHolderKeyUpdate => &[
            sf::MPTOKEN_ISSUANCE_ID,
            sf::HOLDER_ENCRYPTION_KEY,
            sf::CONFIDENTIAL_BALANCE_INBOX,
            sf::CONFIDENTIAL_BALANCE_SPENDING,
            sf::RECOVERY_KEY,
            sf::ZK_PROOF,
        ],
        TT::TransactionProposalCancel => &[sf::PROPOSAL_ID],
        TT::TransactionProposalCreate => &[sf::PROPOSED_TRANSACTION, sf::EXPIRATION],
        TT::EnableAmendment => &[sf::LEDGER_SEQUENCE, sf::AMENDMENT],
        TT::SetFee => &[
            sf::LEDGER_SEQUENCE,
            sf::BASE_FEE,
            sf::REFERENCE_FEE_UNITS,
            sf::RESERVE_BASE,
            sf::RESERVE_INCREMENT,
            sf::BASE_FEE_DROPS,
            sf::RESERVE_BASE_DROPS,
            sf::RESERVE_INCREMENT_DROPS,
            sf::GAS_PRICE,
            sf::GAS_LIMIT,
            sf::BYTECODE_SIZE_LIMIT,
        ],
        TT::UNLModify => &[
            sf::LEDGER_SEQUENCE,
            sf::UNL_MODIFY_DISABLING,
            sf::UNL_MODIFY_VALIDATOR,
        ],
        _ => return None,
    };
    Some(fields)
}

/// Validates that every top-level field on `tx` is permitted by its `TransactionType` template.
#[must_use]
pub(crate) fn check_tx_format(tx: &STObject) -> TER {
    let Some(tt) = tx
        .get_u16(&sf::TRANSACTION_TYPE)
        .and_then(TransactionType::from_u16)
    else {
        return TER::TesSuccess;
    };
    let Some(allowed) = allowed_tx_fields(tt) else {
        return TER::TesSuccess;
    };
    for (field, _) in tx.iter() {
        if !is_common_tx_field(field) && !allowed.contains(field) {
            return TER::TemMalformed;
        }
    }
    TER::TesSuccess
}
