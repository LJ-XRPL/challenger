//! Complete XRPL Transaction Engine Result (`TER`) codes.
//!
//! Matches `/home/luke/Archive/rippled-src/rippled/include/xrpl/protocol/TER.h`,
//! `TER.cpp`, and `xrpl_codec::ter_code_to_name` (205 canonical codes across
//! `tel*`, `tem*`, `tef*`, `ter*`, `tes*`, and `tec*`).

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

macro_rules! define_ter_enum {
    ($(($variant:ident, $code:expr, $token:expr, $human:expr)),* $(,)?) => {
        /// Canonical XRPL transaction result code (`TER`).
        #[repr(i32)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum TER {
            $(
                #[doc = concat!("`", $token, "` (", stringify!($code), "): ", $human)]
                $variant = $code,
            )*
        }

        impl TER {
            /// All 205 canonical `TER` variants in definition order.
            pub const ALL: &'static [Self] = &[
                $(Self::$variant,)*
            ];

            /// Converts a raw `i32` code to a `TER` variant, if valid.
            #[must_use]
            pub const fn from_i32(code: i32) -> Option<Self> {
                match code {
                    $($code => Some(Self::$variant),)*
                    _ => None,
                }
            }

            /// Returns the canonical `rippled` token string (e.g. `"tesSUCCESS"`, `"tecCLAIM"`).
            #[must_use]
            pub const fn token(self) -> &'static str {
                match self {
                    $(Self::$variant => $token,)*
                }
            }

            /// Parses a canonical `rippled` token string (e.g. `"tesSUCCESS"`).
            #[must_use]
            pub fn from_token(token: &str) -> Option<Self> {
                match token {
                    $($token => Some(Self::$variant),)*
                    _ => None,
                }
            }

            /// Returns the canonical `rippled` human-readable description string.
            #[must_use]
            pub const fn human(self) -> &'static str {
                match self {
                    $(Self::$variant => $human,)*
                }
            }
        }
    };
}

define_ter_enum! {
    // ---- TELcodes (-399..=-383, 17 codes) ----
    (TelLocalError, -399, "telLOCAL_ERROR", "Local failure."),
    (TelBadDomain, -398, "telBAD_DOMAIN", "Domain too long."),
    (TelBadPathCount, -397, "telBAD_PATH_COUNT", "Malformed: Too many paths."),
    (TelBadPublicKey, -396, "telBAD_PUBLIC_KEY", "Public key is not valid."),
    (TelFailedProcessing, -395, "telFAILED_PROCESSING", "Failed to correctly process transaction."),
    (TelInsufFeeP, -394, "telINSUF_FEE_P", "Fee insufficient."),
    (TelNoDstPartial, -393, "telNO_DST_PARTIAL", "Partial payment to create account not allowed."),
    (TelCanNotQueue, -392, "telCAN_NOT_QUEUE", "Can not queue at this time."),
    (TelCanNotQueueBalance, -391, "telCAN_NOT_QUEUE_BALANCE", "Can not queue at this time: insufficient balance to pay all queued fees."),
    (TelCanNotQueueBlocks, -390, "telCAN_NOT_QUEUE_BLOCKS", "Can not queue at this time: would block later queued transaction(s)."),
    (TelCanNotQueueBlocked, -389, "telCAN_NOT_QUEUE_BLOCKED", "Can not queue at this time: blocking transaction in queue."),
    (TelCanNotQueueFee, -388, "telCAN_NOT_QUEUE_FEE", "Can not queue at this time: fee insufficient to replace queued transaction."),
    (TelCanNotQueueFull, -387, "telCAN_NOT_QUEUE_FULL", "Can not queue at this time: queue is full."),
    (TelWrongNetwork, -386, "telWRONG_NETWORK", "Transaction specifies a Network ID that differs from that of the local node."),
    (TelRequiresNetworkId, -385, "telREQUIRES_NETWORK_ID", "Transactions submitted to this node/network must include a correct NetworkID field."),
    (TelNetworkIdMakesTxNonCanonical, -384, "telNETWORK_ID_MAKES_TX_NON_CANONICAL", "Transactions submitted to this node/network must NOT include a NetworkID field."),
    (TelEnvRpcFailed, -383, "telENV_RPC_FAILED", "Unit test RPC failure."),

    // ---- TEMcodes (-299..=-247, 53 codes) ----
    (TemMalformed, -299, "temMALFORMED", "Malformed transaction."),
    (TemBadAmount, -298, "temBAD_AMOUNT", "Malformed: Bad amount."),
    (TemBadCurrency, -297, "temBAD_CURRENCY", "Malformed: Bad currency."),
    (TemBadExpiration, -296, "temBAD_EXPIRATION", "Malformed: Bad expiration."),
    (TemBadFee, -295, "temBAD_FEE", "Invalid fee, negative or not XRP."),
    (TemBadIssuer, -294, "temBAD_ISSUER", "Malformed: Bad issuer."),
    (TemBadLimit, -293, "temBAD_LIMIT", "Limits must be non-negative."),
    (TemBadOffer, -292, "temBAD_OFFER", "Malformed: Bad offer."),
    (TemBadPath, -291, "temBAD_PATH", "Malformed: Bad path."),
    (TemBadPathLoop, -290, "temBAD_PATH_LOOP", "Malformed: Loop in path."),
    (TemBadRegKey, -289, "temBAD_REGKEY", "Malformed: Regular key cannot be same as master key."),
    (TemBadSendXrpLimit, -288, "temBAD_SEND_XRP_LIMIT", "Malformed: Limit quality is not allowed for XRP to XRP."),
    (TemBadSendXrpMax, -287, "temBAD_SEND_XRP_MAX", "Malformed: Send max is not allowed for XRP to XRP."),
    (TemBadSendXrpNoDirect, -286, "temBAD_SEND_XRP_NO_DIRECT", "Malformed: No Ripple direct is not allowed for XRP to XRP."),
    (TemBadSendXrpPartial, -285, "temBAD_SEND_XRP_PARTIAL", "Malformed: Partial payment is not allowed for XRP to XRP."),
    (TemBadSendXrpPaths, -284, "temBAD_SEND_XRP_PATHS", "Malformed: Paths are not allowed for XRP to XRP."),
    (TemBadSequence, -283, "temBAD_SEQUENCE", "Malformed: Sequence is not in the past."),
    (TemBadSignature, -282, "temBAD_SIGNATURE", "Malformed: Bad signature."),
    (TemBadSrcAccount, -281, "temBAD_SRC_ACCOUNT", "Malformed: Bad source account."),
    (TemBadTransferRate, -280, "temBAD_TRANSFER_RATE", "Malformed: Transfer rate must be >= 1.0 and <= 2.0"),
    (TemDstIsSrc, -279, "temDST_IS_SRC", "Destination may not be source."),
    (TemDstNeeded, -278, "temDST_NEEDED", "Destination not specified."),
    (TemInvalid, -277, "temINVALID", "The transaction is ill-formed."),
    (TemInvalidFlag, -276, "temINVALID_FLAG", "The transaction has an invalid flag."),
    (TemRedundant, -275, "temREDUNDANT", "The transaction is redundant."),
    (TemRippleEmpty, -274, "temRIPPLE_EMPTY", "PathSet with no paths."),
    (TemDisabled, -273, "temDISABLED", "The transaction requires logic that is currently disabled."),
    (TemBadSigner, -272, "temBAD_SIGNER", "Malformed: No signer may duplicate account or other signers."),
    (TemBadQuorum, -271, "temBAD_QUORUM", "Malformed: Quorum is unreachable."),
    (TemBadWeight, -270, "temBAD_WEIGHT", "Malformed: Weight must be a positive value."),
    (TemBadTickSize, -269, "temBAD_TICK_SIZE", "Malformed: Tick size out of range."),
    (TemInvalidAccountId, -268, "temINVALID_ACCOUNT_ID", "Malformed: A field contains an invalid account ID."),
    (TemCannotPreauthSelf, -267, "temCANNOT_PREAUTH_SELF", "Malformed: An account may not preauthorize itself."),
    (TemInvalidCount, -266, "temINVALID_COUNT", "Malformed: Count field outside valid range."),
    (TemUncertain, -265, "temUNCERTAIN", "In process of determining result. Never returned."),
    (TemUnknown, -264, "temUNKNOWN", "The transaction requires logic that is not implemented yet."),
    (TemSeqAndTicket, -263, "temSEQ_AND_TICKET", "Transaction contains a TicketSequence and a non-zero Sequence."),
    (TemBadNftokenTransferFee, -262, "temBAD_NFTOKEN_TRANSFER_FEE", "Malformed: The NFToken transfer fee must be between 1 and 5000, inclusive."),
    (TemBadAmmTokens, -261, "temBAD_AMM_TOKENS", "Malformed: Invalid LPTokens."),
    (TemXchainEqualDoorAccounts, -260, "temXCHAIN_EQUAL_DOOR_ACCOUNTS", "Malformed: Bridge must have unique door accounts."),
    (TemXchainBadProof, -259, "temXCHAIN_BAD_PROOF", "Malformed: Bad cross-chain claim proof."),
    (TemXchainBridgeBadIssues, -258, "temXCHAIN_BRIDGE_BAD_ISSUES", "Malformed: Bad bridge issues."),
    (TemXchainBridgeNondoorOwner, -257, "temXCHAIN_BRIDGE_NONDOOR_OWNER", "Malformed: Bridge owner must be one of the door accounts."),
    (TemXchainBridgeBadMinAccountCreateAmount, -256, "temXCHAIN_BRIDGE_BAD_MIN_ACCOUNT_CREATE_AMOUNT", "Malformed: Bad min account create amount."),
    (TemXchainBridgeBadRewardAmount, -255, "temXCHAIN_BRIDGE_BAD_REWARD_AMOUNT", "Malformed: Bad reward amount."),
    (TemEmptyDid, -254, "temEMPTY_DID", "Malformed: No DID data provided."),
    (TemArrayEmpty, -253, "temARRAY_EMPTY", "Malformed: Array is empty."),
    (TemArrayTooLarge, -252, "temARRAY_TOO_LARGE", "Malformed: Array is too large."),
    (TemBadTransferFee, -251, "temBAD_TRANSFER_FEE", "Malformed: Transfer fee is outside valid range."),
    (TemInvalidInnerBatch, -250, "temINVALID_INNER_BATCH", "Malformed: Invalid inner batch transaction."),
    (TemBadMpt, -249, "temBAD_MPT", "Malformed: Bad MPT."),
    (TemBadCiphertext, -248, "temBAD_CIPHERTEXT", "Malformed: Invalid ciphertext."),
    (TemInvalidBytecode, -247, "temINVALID_BYTECODE", "Malformed: Provided byte code is invalid."),

    // ---- TEFcodes (-199..=-172, 28 codes) ----
    (TefFailure, -199, "tefFAILURE", "Failed to apply."),
    (TefAlready, -198, "tefALREADY", "The exact transaction was already in this ledger."),
    (TefBadAddAuth, -197, "tefBAD_ADD_AUTH", "Not authorized to add account."),
    (TefBadAuth, -196, "tefBAD_AUTH", "Transaction's public key is not authorized."),
    (TefBadLedger, -195, "tefBAD_LEDGER", "Ledger in unexpected state."),
    (TefCreated, -194, "tefCREATED", "Can't add an already created account."),
    (TefException, -193, "tefEXCEPTION", "Unexpected program state."),
    (TefInternal, -192, "tefINTERNAL", "Internal error."),
    (TefNoAuthRequired, -191, "tefNO_AUTH_REQUIRED", "Auth is not required."),
    (TefPastSeq, -190, "tefPAST_SEQ", "This sequence number has already passed."),
    (TefWrongPrior, -189, "tefWRONG_PRIOR", "This previous transaction does not match."),
    (TefMasterDisabled, -188, "tefMASTER_DISABLED", "Master key is disabled."),
    (TefMaxLedger, -187, "tefMAX_LEDGER", "Ledger sequence too high."),
    (TefBadSignature, -186, "tefBAD_SIGNATURE", "A signature is provided for a non-signer."),
    (TefBadQuorum, -185, "tefBAD_QUORUM", "Signatures provided do not meet the quorum."),
    (TefNotMultiSigning, -184, "tefNOT_MULTI_SIGNING", "Account has no appropriate list of multi-signers."),
    (TefBadAuthMaster, -183, "tefBAD_AUTH_MASTER", "Auth for unclaimed account needs correct master key."),
    (TefInvariantFailed, -182, "tefINVARIANT_FAILED", "Fee claim violated invariants for the transaction."),
    (TefTooBig, -181, "tefTOO_BIG", "Transaction affects too many items."),
    (TefNoTicket, -180, "tefNO_TICKET", "Ticket is not in ledger."),
    (TefNftokenIsNotTransferable, -179, "tefNFTOKEN_IS_NOT_TRANSFERABLE", "The specified NFToken is not transferable."),
    (TefInvalidLedgerFixType, -178, "tefINVALID_LEDGER_FIX_TYPE", "The LedgerFixType field has an invalid value."),
    (TefNoDstPartial, -177, "tefNO_DST_PARTIAL", "Partial payment to create account not allowed."),
    (TefBadPathCount, -176, "tefBAD_PATH_COUNT", "Malformed: Too many paths."),
    (TefNoBytecode, -175, "tefNO_BYTECODE", "There is no WASM code to run, but a WASM-specific field was included."),
    (TefBytecodeNotIncluded, -174, "tefBYTECODE_NOT_INCLUDED", "WASM code requires a field that was not included."),
    (TefTempDisabled, -173, "tefTEMP_DISABLED", "The transaction requires logic that is currently temporarily disabled."),
    (TefExceedsLimit, -172, "tefEXCEEDS_LIMIT", "The transaction exceeds a limit set by fee voting."),

    // ---- TERcodes (-99..=-82, 18 codes) ----
    (TerRetry, -99, "terRETRY", "Retry transaction."),
    (TerFundsSpent, -98, "terFUNDS_SPENT", "DEPRECATED."),
    (TerInsufFeeB, -97, "terINSUF_FEE_B", "Account balance can't pay fee."),
    (TerNoAccount, -96, "terNO_ACCOUNT", "The source account does not exist."),
    (TerNoAuth, -95, "terNO_AUTH", "Not authorized to hold IOUs."),
    (TerNoLine, -94, "terNO_LINE", "No such line."),
    (TerOwners, -93, "terOWNERS", "Non-zero owner count."),
    (TerPreSeq, -92, "terPRE_SEQ", "Missing/inapplicable prior transaction."),
    (TerLast, -91, "terLAST", "DEPRECATED."),
    (TerNoRipple, -90, "terNO_RIPPLE", "Path does not permit rippling."),
    (TerQueued, -89, "terQUEUED", "Held until escalated fee drops."),
    (TerPreTicket, -88, "terPRE_TICKET", "Ticket is not yet in ledger."),
    (TerNoAmm, -87, "terNO_AMM", "AMM doesn't exist for the asset pair."),
    (TerAddressCollision, -86, "terADDRESS_COLLISION", "Failed to allocate an unique account address."),
    (TerNoDelegatePermission, -85, "terNO_DELEGATE_PERMISSION", "Delegated account lacks permission to perform this transaction."),
    (TerLocked, -84, "terLOCKED", "Fund is locked."),
    (TerNoPermission, -83, "terNO_PERMISSION", "No permission to perform requested operation."),
    (TerTicketReserved, -82, "terTICKET_RESERVED", "Ticket is reserved."),

    // ---- TEScodes (0, 1 code) ----
    (TesSuccess, 0, "tesSUCCESS", "The transaction was applied. Only final in a validated ledger."),

    // ---- TECcodes (100..=105, 121..=202, 88 codes) ----
    (TecClaim, 100, "tecCLAIM", "Fee claimed. Sequence used. No action."),
    (TecPathPartial, 101, "tecPATH_PARTIAL", "Path could not send full amount."),
    (TecUnfundedAdd, 102, "tecUNFUNDED_ADD", "DEPRECATED."),
    (TecUnfundedOffer, 103, "tecUNFUNDED_OFFER", "Insufficient balance to fund created offer."),
    (TecUnfundedPayment, 104, "tecUNFUNDED_PAYMENT", "Insufficient XRP balance to send."),
    (TecFailedProcessing, 105, "tecFAILED_PROCESSING", "Failed to correctly process transaction."),
    (TecDirFull, 121, "tecDIR_FULL", "Can not add entry to full directory."),
    (TecInsufReserveLine, 122, "tecINSUF_RESERVE_LINE", "Insufficient reserve to add trust line."),
    (TecInsufReserveOffer, 123, "tecINSUF_RESERVE_OFFER", "Insufficient reserve to create offer."),
    (TecNoDst, 124, "tecNO_DST", "Destination does not exist. Send XRP to create it."),
    (TecNoDstInsufXrp, 125, "tecNO_DST_INSUF_XRP", "Destination does not exist. Too little XRP sent to create it."),
    (TecNoLineInsufReserve, 126, "tecNO_LINE_INSUF_RESERVE", "No such line. Too little reserve to create it."),
    (TecNoLineRedundant, 127, "tecNO_LINE_REDUNDANT", "Can't set non-existent line to default."),
    (TecPathDry, 128, "tecPATH_DRY", "Path could not send partial amount."),
    (TecUnfunded, 129, "tecUNFUNDED", "Not enough XRP to satisfy the reserve requirement."),
    (TecNoAlternativeKey, 130, "tecNO_ALTERNATIVE_KEY", "The operation would remove the ability to sign transactions with the account."),
    (TecNoRegularKey, 131, "tecNO_REGULAR_KEY", "Regular key is not set."),
    (TecOwners, 132, "tecOWNERS", "Non-zero owner count."),
    (TecNoIssuer, 133, "tecNO_ISSUER", "Issuer account does not exist."),
    (TecNoAuth, 134, "tecNO_AUTH", "Not authorized to hold asset."),
    (TecNoLine, 135, "tecNO_LINE", "No such line."),
    (TecInsuffFee, 136, "tecINSUFF_FEE", "Insufficient balance to pay fee."),
    (TecFrozen, 137, "tecFROZEN", "Asset is frozen."),
    (TecNoTarget, 138, "tecNO_TARGET", "Target account does not exist."),
    (TecNoPermission, 139, "tecNO_PERMISSION", "No permission to perform requested operation."),
    (TecNoEntry, 140, "tecNO_ENTRY", "No matching entry found."),
    (TecInsufficientReserve, 141, "tecINSUFFICIENT_RESERVE", "Insufficient reserve to complete requested operation."),
    (TecNeedMasterKey, 142, "tecNEED_MASTER_KEY", "The operation requires the use of the Master Key."),
    (TecDstTagNeeded, 143, "tecDST_TAG_NEEDED", "A destination tag is required."),
    (TecInternal, 144, "tecINTERNAL", "An internal error has occurred during processing."),
    (TecOversize, 145, "tecOVERSIZE", "Object exceeded serialization limits."),
    (TecCryptoconditionError, 146, "tecCRYPTOCONDITION_ERROR", "Malformed, invalid, or mismatched conditional or fulfillment."),
    (TecInvariantFailed, 147, "tecINVARIANT_FAILED", "One or more invariants for the transaction were not satisfied."),
    (TecExpired, 148, "tecEXPIRED", "Expiration time is passed."),
    (TecDuplicate, 149, "tecDUPLICATE", "Ledger object already exists."),
    (TecKilled, 150, "tecKILLED", "No funds transferred and no offer created."),
    (TecHasObligations, 151, "tecHAS_OBLIGATIONS", "The account cannot be deleted since it has obligations."),
    (TecTooSoon, 152, "tecTOO_SOON", "It is too early to attempt the requested operation. Please wait."),
    (TecHookRejected, 153, "tecHOOK_REJECTED", "Hook rejected."),
    (TecMaxSequenceReached, 154, "tecMAX_SEQUENCE_REACHED", "The maximum sequence number was reached."),
    (TecNoSuitableNftokenPage, 155, "tecNO_SUITABLE_NFTOKEN_PAGE", "A suitable NFToken page could not be located."),
    (TecNftokenBuySellMismatch, 156, "tecNFTOKEN_BUY_SELL_MISMATCH", "The 'Buy' and 'Sell' NFToken offers are mismatched."),
    (TecNftokenOfferTypeMismatch, 157, "tecNFTOKEN_OFFER_TYPE_MISMATCH", "The type of NFToken offer is incorrect."),
    (TecCantAcceptOwnNftokenOffer, 158, "tecCANT_ACCEPT_OWN_NFTOKEN_OFFER", "An NFToken offer cannot be claimed by its owner."),
    (TecInsufficientFunds, 159, "tecINSUFFICIENT_FUNDS", "Not enough funds available to complete requested transaction."),
    (TecObjectNotFound, 160, "tecOBJECT_NOT_FOUND", "A requested object could not be located."),
    (TecInsufficientPayment, 161, "tecINSUFFICIENT_PAYMENT", "The payment is not sufficient."),
    (TecUnfundedAmm, 162, "tecUNFUNDED_AMM", "Insufficient balance to fund AMM."),
    (TecAmmBalance, 163, "tecAMM_BALANCE", "AMM has invalid balance."),
    (TecAmmFailed, 164, "tecAMM_FAILED", "AMM transaction failed."),
    (TecAmmInvalidTokens, 165, "tecAMM_INVALID_TOKENS", "AMM invalid LP tokens."),
    (TecAmmEmpty, 166, "tecAMM_EMPTY", "AMM is in empty state."),
    (TecAmmNotEmpty, 167, "tecAMM_NOT_EMPTY", "AMM is not in empty state."),
    (TecAmmAccount, 168, "tecAMM_ACCOUNT", "This operation is not allowed on an AMM Account."),
    (TecIncomplete, 169, "tecINCOMPLETE", "Some work was completed, but more submissions required to finish."),
    (TecXchainBadTransferIssue, 170, "tecXCHAIN_BAD_TRANSFER_ISSUE", "Bad xchain transfer issue."),
    (TecXchainNoClaimId, 171, "tecXCHAIN_NO_CLAIM_ID", "No such xchain claim id."),
    (TecXchainBadClaimId, 172, "tecXCHAIN_BAD_CLAIM_ID", "Bad xchain claim id."),
    (TecXchainClaimNoQuorum, 173, "tecXCHAIN_CLAIM_NO_QUORUM", "Quorum was not reached on the xchain claim."),
    (TecXchainProofUnknownKey, 174, "tecXCHAIN_PROOF_UNKNOWN_KEY", "Unknown key for the xchain proof."),
    (TecXchainCreateAccountNonxrpIssue, 175, "tecXCHAIN_CREATE_ACCOUNT_NONXRP_ISSUE", "Only XRP may be used for xchain create account."),
    (TecXchainWrongChain, 176, "tecXCHAIN_WRONG_CHAIN", "XChain Transaction was submitted to the wrong chain."),
    (TecXchainRewardMismatch, 177, "tecXCHAIN_REWARD_MISMATCH", "The reward amount must match the reward specified in the xchain bridge."),
    (TecXchainNoSignersList, 178, "tecXCHAIN_NO_SIGNERS_LIST", "The account did not have a signers list."),
    (TecXchainSendingAccountMismatch, 179, "tecXCHAIN_SENDING_ACCOUNT_MISMATCH", "The sending account did not match the expected sending account."),
    (TecXchainInsuffCreateAmount, 180, "tecXCHAIN_INSUFF_CREATE_AMOUNT", "Insufficient amount to create an account."),
    (TecXchainAccountCreatePast, 181, "tecXCHAIN_ACCOUNT_CREATE_PAST", "The account create count has already passed."),
    (TecXchainAccountCreateTooMany, 182, "tecXCHAIN_ACCOUNT_CREATE_TOO_MANY", "There are too many pending account create transactions to submit a new one."),
    (TecXchainPaymentFailed, 183, "tecXCHAIN_PAYMENT_FAILED", "Failed to transfer funds in a xchain transaction."),
    (TecXchainSelfCommit, 184, "tecXCHAIN_SELF_COMMIT", "Account cannot commit funds to itself."),
    (TecXchainBadPublicKeyAccountPair, 185, "tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR", "Bad public key account pair in an xchain transaction."),
    (TecXchainCreateAccountDisabled, 186, "tecXCHAIN_CREATE_ACCOUNT_DISABLED", "This bridge does not support account creation."),
    (TecEmptyDid, 187, "tecEMPTY_DID", "The DID object did not have a URI or DIDDocument field."),
    (TecInvalidUpdateTime, 188, "tecINVALID_UPDATE_TIME", "The Oracle object has invalid LastUpdateTime field."),
    (TecTokenPairNotFound, 189, "tecTOKEN_PAIR_NOT_FOUND", "Token pair is not found in Oracle object."),
    (TecArrayEmpty, 190, "tecARRAY_EMPTY", "Array is empty."),
    (TecArrayTooLarge, 191, "tecARRAY_TOO_LARGE", "Array is too large."),
    (TecLocked, 192, "tecLOCKED", "Fund is locked."),
    (TecBadCredentials, 193, "tecBAD_CREDENTIALS", "Bad credentials."),
    (TecWrongAsset, 194, "tecWRONG_ASSET", "Wrong asset given."),
    (TecLimitExceeded, 195, "tecLIMIT_EXCEEDED", "Limit exceeded."),
    (TecPseudoAccount, 196, "tecPSEUDO_ACCOUNT", "This operation is not allowed against a pseudo-account."),
    (TecPrecisionLoss, 197, "tecPRECISION_LOSS", "The amounts used by the transaction cannot interact."),
    (TecNoDelegatePermission, 198, "tecNO_DELEGATE_PERMISSION", "Delegated account lacks permission to perform this transaction."),
    (TecBadProof, 199, "tecBAD_PROOF", "Proof cannot be verified"),
    (TecNoSponsorPermission, 200, "tecNO_SPONSOR_PERMISSION", "Sponsor has not authorized this transaction."),
    (TecOutOfGas, 201, "tecOUT_OF_GAS", "The WASM code ran out of gas during execution."),
    (TecBytecodeRejected, 202, "tecBYTECODE_REJECTED", "The custom WASM code that was run rejected your transaction."),
}

impl TER {
    /// Returns the numeric `i32` code for this `TER`.
    #[must_use]
    pub const fn code(self) -> i32 {
        self as i32
    }

    /// Returns `true` if this is a local error (`tel*`, `-399..=-300`).
    #[must_use]
    pub const fn is_tel_local(self) -> bool {
        let c = self.code();
        c >= -399 && c < -299
    }

    /// Returns `true` if this is a malformed transaction error (`tem*`, `-299..=-200`).
    #[must_use]
    pub const fn is_tem_malformed(self) -> bool {
        let c = self.code();
        c >= -299 && c < -199
    }

    /// Returns `true` if this is a permanent failure (`tef*`, `-199..=-100`).
    #[must_use]
    pub const fn is_tef_failure(self) -> bool {
        let c = self.code();
        c >= -199 && c < -99
    }

    /// Returns `true` if this is a retryable error (`ter*`, `-99..=-1`).
    #[must_use]
    pub const fn is_ter_retry(self) -> bool {
        let c = self.code();
        c >= -99 && c < 0
    }

    /// Returns `true` if this is `tesSUCCESS` (`0`).
    #[must_use]
    pub const fn is_tes_success(self) -> bool {
        self.code() == 0
    }

    /// Returns `true` if this is a fee-claimed failure (`tec*`, `>= 100`).
    #[must_use]
    pub const fn is_tec_claim(self) -> bool {
        self.code() >= 100
    }

    /// Returns `true` if this result can be included in a validated ledger (`tesSUCCESS` or `tec*`).
    #[must_use]
    pub const fn is_applied(self) -> bool {
        self.is_tes_success() || self.is_tec_claim()
    }

    /// Returns the `u8` `sfTransactionResult` value for ledger metadata (`0` or `100..=255`).
    #[must_use]
    pub const fn as_meta_u8(self) -> Option<u8> {
        let c = self.code();
        if c == 0 || (c >= 100 && c <= 255) {
            Some(c as u8)
        } else {
            None
        }
    }
}

impl fmt::Display for TER {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.token())
    }
}

impl FromStr for TER {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_token(s).ok_or(())
    }
}

impl From<TER> for i32 {
    fn from(value: TER) -> Self {
        value.code()
    }
}

impl TryFrom<i32> for TER {
    type Error = i32;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        Self::from_i32(value).ok_or(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn ter_count_uniqueness_and_roundtrips() {
        assert_eq!(TER::ALL.len(), 205);
        let mut codes = BTreeSet::new();
        let mut tokens = BTreeSet::new();
        for &ter in TER::ALL {
            assert!(codes.insert(ter.code()), "duplicate code {}", ter.code());
            assert!(
                tokens.insert(ter.token()),
                "duplicate token {}",
                ter.token()
            );
            assert_eq!(TER::from_i32(ter.code()), Some(ter));
            assert_eq!(TER::from_token(ter.token()), Some(ter));
            assert_eq!(ter.to_string().parse::<TER>(), Ok(ter));
            let cats = [
                ter.is_tel_local(),
                ter.is_tem_malformed(),
                ter.is_tef_failure(),
                ter.is_ter_retry(),
                ter.is_tes_success(),
                ter.is_tec_claim(),
            ];
            assert_eq!(
                cats.into_iter().filter(|&b| b).count(),
                1,
                "ter {:?} category count != 1",
                ter
            );
            assert_eq!(ter.is_applied(), ter.is_tes_success() || ter.is_tec_claim());
            assert_eq!(ter.as_meta_u8().is_some(), ter.is_applied());
        }
    }

    #[test]
    fn ter_parity_with_xrpl_codec() {
        for &ter in TER::ALL {
            if let Some(meta) = ter.as_meta_u8() {
                if ter == TER::TecHookRejected {
                    // `tecHOOK_REJECTED` (153) is [[maybe_unused]] in TER.h and omitted in TER.cpp/xrpl-codec.
                    assert_eq!(xrpl_codec::ter_code_to_name(meta), None);
                } else {
                    assert_eq!(
                        xrpl_codec::ter_code_to_name(meta),
                        Some(ter.token()),
                        "mismatch for code {meta}"
                    );
                    assert_eq!(xrpl_codec::ter_name_to_code(ter.token()), Some(meta));
                }
            }
        }
        for code in 0u8..=255u8 {
            if let Some(name) = xrpl_codec::ter_code_to_name(code) {
                let ter = TER::from_token(name).expect("codec TER missing from engine TER");
                assert_eq!(ter.as_meta_u8(), Some(code));
            }
        }
    }
}
