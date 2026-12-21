//! Error types and canonical `rippled` JSON-RPC error envelopes for `xrpl-validator`.

use serde_json::{json, Value};
use thiserror::Error;

/// Top-level error type for `xrpl-validator` startup, config, storage, and node execution.
#[derive(Debug, Error)]
pub enum ValidatorError {
    /// Invalid CLI flag or `xrpld.cfg` configuration error.
    #[error("configuration error: {0}")]
    Config(String),

    /// Node startup or lifecycle state error.
    #[error("startup error: {0}")]
    Startup(String),

    /// NodeStore database missing, empty, or corrupt.
    #[error("database error: {0}")]
    Database(String),

    /// Filesystem or network I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Cryptographic error.
    #[error("crypto error: {0}")]
    Crypto(#[from] xrpl_crypto::CryptoError),

    /// Binary codec error.
    #[error("codec error: {0}")]
    Codec(#[from] xrpl_codec::CodecError),

    /// SHAMap tree error.
    #[error("shamap error: {0}")]
    SHAMap(#[from] xrpl_shamap::SHAMapError),

    /// NodeStore persistence error.
    #[error("nodestore error: {0}")]
    NodeStore(#[from] xrpl_nodestore::NodeStoreError),

    /// P2P overlay error.
    #[error("overlay error: {0}")]
    Overlay(#[from] xrpl_overlay::OverlayError),

    /// Consensus engine error.
    #[error("consensus error: {0}")]
    Consensus(#[from] xrpl_consensus::ConsensusError),

    /// Transaction engine error.
    #[error("tx-engine error: {0}")]
    TxEngine(#[from] xrpl_tx_engine::TxEngineError),

    /// JSON parse/serialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Hex decode error.
    #[error("hex error: {0}")]
    Hex(#[from] hex::FromHexError),
}

/// Canonical `rippled` JSON-RPC error payload (`ErrorCodes.h`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    /// Error token string (e.g. `"actNotFound"`, `"lgrNotFound"`).
    pub error: &'static str,
    /// Numeric `rippled` error code (`None` only for unnumbered errors like `invalidTransaction`).
    pub code: Option<i32>,
    /// Human-readable error message.
    pub message: String,
}

impl RpcError {
    /// `rpcBAD_SYNTAX` (`1`).
    #[must_use]
    pub fn bad_syntax(message: impl Into<String>) -> Self {
        Self {
            error: "badSyntax",
            code: Some(1),
            message: message.into(),
        }
    }

    /// `rpcNO_PERMISSION` (`6`).
    #[must_use]
    pub fn no_permission(message: impl Into<String>) -> Self {
        Self {
            error: "noPermission",
            code: Some(6),
            message: message.into(),
        }
    }

    /// `rpcTOO_BUSY` (`9`).
    #[must_use]
    pub fn too_busy(message: impl Into<String>) -> Self {
        Self {
            error: "tooBusy",
            code: Some(9),
            message: message.into(),
        }
    }

    /// `rpcACT_NOT_FOUND` (`19`).
    #[must_use]
    pub fn act_not_found(message: impl Into<String>) -> Self {
        Self {
            error: "actNotFound",
            code: Some(19),
            message: message.into(),
        }
    }

    /// `rpcSRC_ACT_NOT_FOUND` (`67`).
    #[must_use]
    pub fn src_act_not_found(message: impl Into<String>) -> Self {
        Self {
            error: "srcActNotFound",
            code: Some(67),
            message: message.into(),
        }
    }

    /// `rpcBAD_MARKET` (`42`).
    #[must_use]
    pub fn bad_market(message: impl Into<String>) -> Self {
        Self {
            error: "badMarket",
            code: Some(42),
            message: message.into(),
        }
    }

    /// `rpcLGR_NOT_FOUND` (`21`).
    #[must_use]
    pub fn lgr_not_found(message: impl Into<String>) -> Self {
        Self {
            error: "lgrNotFound",
            code: Some(21),
            message: message.into(),
        }
    }

    /// `rpcENTRY_NOT_FOUND` (`98`).
    #[must_use]
    pub fn entry_not_found(message: impl Into<String>) -> Self {
        Self {
            error: "entryNotFound",
            code: Some(98),
            message: message.into(),
        }
    }

    /// `rpcTXN_NOT_FOUND` (`29`).
    #[must_use]
    pub fn txn_not_found(message: impl Into<String>) -> Self {
        Self {
            error: "txnNotFound",
            code: Some(29),
            message: message.into(),
        }
    }

    /// Unnumbered `"transactionNotFound"` error returned by `transaction_entry`.
    #[must_use]
    pub fn transaction_not_found(message: impl Into<String>) -> Self {
        Self {
            error: "transactionNotFound",
            code: None,
            message: message.into(),
        }
    }

    /// `rpcOBJECT_NOT_FOUND` (`92`).
    #[must_use]
    pub fn object_not_found(message: impl Into<String>) -> Self {
        Self {
            error: "objectNotFound",
            code: Some(92),
            message: message.into(),
        }
    }

    /// `rpcINVALID_PARAMS` (`31`).
    #[must_use]
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            error: "invalidParams",
            code: Some(31),
            message: message.into(),
        }
    }

    /// `rpcUNKNOWN_COMMAND` (`32`).
    #[must_use]
    pub fn unknown_cmd(message: impl Into<String>) -> Self {
        Self {
            error: "unknownCmd",
            code: Some(32),
            message: message.into(),
        }
    }

    /// `rpcACT_MALFORMED` (`35`).
    #[must_use]
    pub fn act_malformed(message: impl Into<String>) -> Self {
        Self {
            error: "actMalformed",
            code: Some(35),
            message: message.into(),
        }
    }

    /// `rpcBAD_FEATURE` (`40`).
    #[must_use]
    pub fn bad_feature(message: impl Into<String>) -> Self {
        Self {
            error: "badFeature",
            code: Some(40),
            message: message.into(),
        }
    }

    /// `rpcCOMMAND_MISSING` (`47`).
    #[must_use]
    pub fn command_missing(message: impl Into<String>) -> Self {
        Self {
            error: "commandMissing",
            code: Some(47),
            message: message.into(),
        }
    }

    /// `rpcLGR_IDXS_INVALID` (`57`).
    #[must_use]
    pub fn lgr_idxs_invalid(message: impl Into<String>) -> Self {
        Self {
            error: "lgrIdxsInvalid",
            code: Some(57),
            message: message.into(),
        }
    }

    /// `rpcINVALID_LGR_RANGE` (`79`, API v2 `account_tx` invalid ledger range).
    #[must_use]
    pub fn invalid_lgr_range(message: impl Into<String>) -> Self {
        Self {
            error: "invalidLgrRange",
            code: Some(79),
            message: message.into(),
        }
    }

    /// `rpcLGR_IDXS_INVALID` / `lgrIdxMalformed` (`58`).
    #[must_use]
    pub fn lgr_idx_malformed(message: impl Into<String>) -> Self {
        Self {
            error: "lgrIdxMalformed",
            code: Some(58),
            message: message.into(),
        }
    }

    /// `rpcPUBLIC_MALFORMED` (`62`).
    #[must_use]
    pub fn public_malformed(message: impl Into<String>) -> Self {
        Self {
            error: "publicMalformed",
            code: Some(62),
            message: message.into(),
        }
    }

    /// `rpcTXN_SIGNED` (`96` — XLS-69 `simulate` rejects signed transactions).
    #[must_use]
    pub fn transaction_signed(message: impl Into<String>) -> Self {
        Self {
            error: "transactionSigned",
            code: Some(96),
            message: message.into(),
        }
    }

    /// Malformed/unparseable `tx_blob` in `submit` (`"invalidTransaction"`).
    #[must_use]
    pub fn invalid_transaction(message: impl Into<String>) -> Self {
        Self {
            error: "invalidTransaction",
            code: None,
            message: message.into(),
        }
    }

    /// `rpcINTERNAL` (`73`).
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            error: "internal",
            code: Some(73),
            message: message.into(),
        }
    }

    /// Formats this error into `{"result": {"status": "error", ...}}`.
    #[must_use]
    pub fn into_envelope(self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("status".to_owned(), Value::String("error".to_owned()));
        obj.insert("error".to_owned(), Value::String(self.error.to_owned()));
        if let Some(code) = self.code {
            obj.insert("error_code".to_owned(), json!(code));
        }
        obj.insert("error_message".to_owned(), Value::String(self.message));
        json!({ "result": Value::Object(obj) })
    }
}
