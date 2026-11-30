//! XRPL `STPathSet` (`STI_PATHSET = 18`) representation and wire codec.

use serde::{Deserialize, Serialize};
use xrpl_crypto::AccountId;

use crate::amount::Currency;
use crate::error::CodecError;

/// Pathset terminator byte (`0x00`).
pub const TYPE_NONE: u8 = 0x00;

/// Path boundary separator byte (`0xFF`).
pub const TYPE_BOUNDARY: u8 = 0xFF;

/// Step includes a 20-byte `AccountId` (`0x01`).
pub const TYPE_ACCOUNT: u8 = 0x01;

/// Step includes a 20-byte `Currency` (`0x10`).
pub const TYPE_CURRENCY: u8 = 0x10;

/// Step includes a 20-byte `Issuer` `AccountId` (`0x20`).
pub const TYPE_ISSUER: u8 = 0x20;

/// Step includes a 24-byte `MPTID` (`0x40`).
pub const TYPE_MPT: u8 = 0x40;

/// Bitmask of all valid path step type bits (`0x71`).
pub const TYPE_ALL: u8 = TYPE_ACCOUNT | TYPE_CURRENCY | TYPE_ISSUER | TYPE_MPT;

/// A single hop in an XRPL payment path (`STPathElement`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PathStep {
    /// Optional intermediate account (`0x01`).
    pub account: Option<AccountId>,
    /// Optional currency (`0x10`, mutually exclusive with `mpt_id`).
    pub currency: Option<Currency>,
    /// Optional issuer account (`0x20`).
    pub issuer: Option<AccountId>,
    /// Optional 24-byte MPToken issuance ID (`0x40`, mutually exclusive with `currency`).
    pub mpt_id: Option<[u8; 24]>,
}

impl PathStep {
    /// Constructs a path step targeting an account.
    #[must_use]
    pub const fn account(account: AccountId) -> Self {
        Self {
            account: Some(account),
            currency: None,
            issuer: None,
            mpt_id: None,
        }
    }

    /// Constructs a path step targeting an IOU currency/issuer orderbook hop.
    #[must_use]
    pub const fn currency_issuer(currency: Currency, issuer: Option<AccountId>) -> Self {
        Self {
            account: None,
            currency: Some(currency),
            issuer,
            mpt_id: None,
        }
    }

    /// Computes the wire `type` bitmask (`0x01 | 0x10 | 0x20 | 0x40`).
    #[must_use]
    pub const fn node_type(&self) -> u8 {
        let mut t = 0u8;
        if self.account.is_some() {
            t |= TYPE_ACCOUNT;
        }
        if self.currency.is_some() {
            t |= TYPE_CURRENCY;
        }
        if self.issuer.is_some() {
            t |= TYPE_ISSUER;
        }
        if self.mpt_id.is_some() {
            t |= TYPE_MPT;
        }
        t
    }
}

/// A sequence of `PathStep`s forming one payment path.
pub type Path = Vec<PathStep>;

/// An ordered set of XRPL payment paths (`STPathSet`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PathSet(pub Vec<Path>);

impl PathSet {
    /// Creates an empty `PathSet`.
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Returns `true` if there are no paths.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Encodes this `PathSet` to canonical XRPL wire bytes.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), CodecError> {
        let mut first = true;
        for path in &self.0 {
            if path.is_empty() {
                return Err(CodecError::InvalidPathSet("empty path"));
            }
            if !first {
                out.push(TYPE_BOUNDARY);
            }
            for step in path {
                if step.currency.is_some() && step.mpt_id.is_some() {
                    return Err(CodecError::InvalidPathSet(
                        "step cannot specify both currency and mpt_id",
                    ));
                }
                let node_type = step.node_type();
                if node_type == 0 {
                    return Err(CodecError::InvalidPathSet("empty path step"));
                }
                out.push(node_type);
                if let Some(acc) = step.account {
                    out.extend_from_slice(acc.as_bytes());
                }
                if let Some(mpt) = step.mpt_id {
                    out.extend_from_slice(&mpt);
                }
                if let Some(curr) = step.currency {
                    out.extend_from_slice(curr.as_bytes());
                }
                if let Some(iss) = step.issuer {
                    out.extend_from_slice(iss.as_bytes());
                }
            }
            first = false;
        }
        out.push(TYPE_NONE);
        Ok(())
    }

    /// Decodes a `PathSet` from canonical XRPL wire bytes.
    pub fn decode(input: &mut &[u8]) -> Result<Self, CodecError> {
        let mut paths = Vec::new();
        let mut current: Path = Vec::new();

        loop {
            let i_type = *input.first().ok_or(CodecError::UnexpectedEof)?;
            *input = &input[1..];

            if i_type == TYPE_NONE {
                if !current.is_empty() {
                    paths.push(core::mem::take(&mut current));
                } else if !paths.is_empty() {
                    return Err(CodecError::InvalidPathSet("empty path"));
                }
                return Ok(Self(paths));
            } else if i_type == TYPE_BOUNDARY {
                if current.is_empty() {
                    return Err(CodecError::InvalidPathSet("empty path"));
                }
                paths.push(core::mem::take(&mut current));
            } else if (i_type & !TYPE_ALL) != 0 {
                return Err(CodecError::InvalidPathSet("unknown path element type bits"));
            } else {
                let has_account = (i_type & TYPE_ACCOUNT) != 0;
                let has_currency = (i_type & TYPE_CURRENCY) != 0;
                let has_issuer = (i_type & TYPE_ISSUER) != 0;
                let has_mpt = (i_type & TYPE_MPT) != 0;

                if has_currency && has_mpt {
                    return Err(CodecError::InvalidPathSet(
                        "bad path element: MPT and Currency",
                    ));
                }

                let account = if has_account {
                    if input.len() < 20 {
                        return Err(CodecError::UnexpectedEof);
                    }
                    let (bytes, rest) = input.split_at(20);
                    *input = rest;
                    Some(AccountId::from_slice(bytes)?)
                } else {
                    None
                };

                let mpt_id = if has_mpt {
                    if input.len() < 24 {
                        return Err(CodecError::UnexpectedEof);
                    }
                    let (bytes, rest) = input.split_at(24);
                    *input = rest;
                    let mut id = [0u8; 24];
                    id.copy_from_slice(bytes);
                    Some(id)
                } else {
                    None
                };

                let currency = if has_currency {
                    if input.len() < 20 {
                        return Err(CodecError::UnexpectedEof);
                    }
                    let (bytes, rest) = input.split_at(20);
                    *input = rest;
                    Some(Currency::from_slice(bytes)?)
                } else {
                    None
                };

                let issuer = if has_issuer {
                    if input.len() < 20 {
                        return Err(CodecError::UnexpectedEof);
                    }
                    let (bytes, rest) = input.split_at(20);
                    *input = rest;
                    Some(AccountId::from_slice(bytes)?)
                } else {
                    None
                };

                current.push(PathStep {
                    account,
                    currency,
                    issuer,
                    mpt_id,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pathset_roundtrip_and_invalid_cases() {
        let acc = AccountId::from_bytes([0x11; 20]);
        let curr = Currency::from_iso("USD").unwrap();
        let iss = AccountId::from_bytes([0x22; 20]);
        let ps = PathSet(vec![
            vec![PathStep::account(acc)],
            vec![PathStep::currency_issuer(curr, Some(iss))],
        ]);

        let mut buf = Vec::new();
        ps.encode(&mut buf).unwrap();
        let mut slice = buf.as_slice();
        let decoded = PathSet::decode(&mut slice).unwrap();
        assert!(slice.is_empty());
        assert_eq!(decoded, ps);

        // Empty PathSet (`0x00`) roundtrips cleanly (matching `rippled`).
        let mut empty_buf = Vec::new();
        PathSet::new().encode(&mut empty_buf).unwrap();
        assert_eq!(empty_buf, [0x00u8]);
        let mut empty_slice = empty_buf.as_slice();
        assert_eq!(PathSet::decode(&mut empty_slice).unwrap(), PathSet::new());
        assert!(empty_slice.is_empty());

        // Reject empty path at boundary (`0xFF`) or trailing boundary (`... 0xFF 0x00`)
        assert!(PathSet::decode(&mut [0xFFu8].as_slice()).is_err());
        let mut trailing_boundary = Vec::new();
        PathSet(vec![vec![PathStep::account(acc)]])
            .encode(&mut trailing_boundary)
            .unwrap();
        trailing_boundary.pop(); // remove TYPE_NONE
        trailing_boundary.extend_from_slice(&[TYPE_BOUNDARY, TYPE_NONE]);
        assert!(PathSet::decode(&mut trailing_boundary.as_slice()).is_err());

        // Reject Currency | MPT (`0x50`)
        assert!(PathSet::decode(&mut [0x50u8; 64].as_slice()).is_err());

        // Reject unknown bits (`0x02`)
        assert!(PathSet::decode(&mut [0x02u8; 32].as_slice()).is_err());
    }
}
