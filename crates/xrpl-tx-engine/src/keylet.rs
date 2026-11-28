//! Canonical XRPL `Keylet` derivation matching `rippled`'s `Indexes.cpp` and `Keylet.cpp`.

use xrpl_codec::{sf, Currency, Issue, LedgerEntryType, STObject};
use xrpl_crypto::{sha512_half_chunks, AccountId, Hash256};

/// Typed ledger entry locator pairing a 32-byte SHAMap key with an expected `LedgerEntryType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Keylet {
    /// 32-byte SHAMap key (`sfLedgerIndex`).
    pub key: Hash256,
    /// Expected `LedgerEntryType` (`Any` matches all; `Child` matches all except `DirectoryNode`).
    pub entry_type: LedgerEntryType,
}

#[inline]
fn index_hash(tag: u8, chunks: &[&[u8]]) -> Hash256 {
    let prefix = [0x00u8, tag];
    let mut all = Vec::with_capacity(1 + chunks.len());
    all.push(&prefix[..]);
    all.extend_from_slice(chunks);
    Hash256(sha512_half_chunks(&all))
}

#[inline]
fn issue_account_and_currency(issue: &Issue) -> Option<(&AccountId, &Currency)> {
    match issue {
        Issue::Xrp => Some((&AccountId::ZERO, &Currency::XRP)),
        Issue::Iou { currency, issuer } => Some((issuer, currency)),
        Issue::Mpt { .. } => None,
    }
}

impl Keylet {
    /// Constructs a `Keylet` with an explicit key and expected `LedgerEntryType`.
    #[must_use]
    pub const fn new(key: Hash256, entry_type: LedgerEntryType) -> Self {
        Self { key, entry_type }
    }

    /// Verifies whether `sle`'s `sfLedgerEntryType` matches this keylet (`Keylet::check`).
    #[must_use]
    pub fn check(&self, sle: &STObject) -> bool {
        let Some(raw_type) = sle.get_u16(&sf::LEDGER_ENTRY_TYPE) else {
            return false;
        };
        let Some(actual) = LedgerEntryType::from_u16(raw_type) else {
            return false;
        };
        match self.entry_type {
            LedgerEntryType::Any => true,
            LedgerEntryType::Child => actual != LedgerEntryType::DirectoryNode,
            expected => actual == expected,
        }
    }

    /// Wildcard keylet matching any ledger entry type (`ltANY`).
    #[must_use]
    pub const fn unchecked(key: Hash256) -> Self {
        Self {
            key,
            entry_type: LedgerEntryType::Any,
        }
    }

    /// Child keylet matching any non-directory ledger entry (`ltCHILD`).
    #[must_use]
    pub const fn child(key: Hash256) -> Self {
        Self {
            key,
            entry_type: LedgerEntryType::Child,
        }
    }

    /// `AccountRoot` keylet (`'a' || account_id`).
    #[must_use]
    pub fn account(id: &AccountId) -> Self {
        Self {
            key: index_hash(b'a', &[id.as_bytes()]),
            entry_type: LedgerEntryType::AccountRoot,
        }
    }

    /// Owner `DirectoryNode` root keylet (`'O' || account_id`).
    #[must_use]
    pub fn owner_dir(id: &AccountId) -> Self {
        Self {
            key: index_hash(b'O', &[id.as_bytes()]),
            entry_type: LedgerEntryType::DirectoryNode,
        }
    }

    /// `DirectoryNode` page keylet: returns `root_key` directly when `index == 0`,
    /// otherwise `sha512_half([0, 'd'] || root_key || index_be_u64)`.
    #[must_use]
    pub fn page(root_key: Hash256, index: u64) -> Self {
        if index == 0 {
            Self {
                key: root_key,
                entry_type: LedgerEntryType::DirectoryNode,
            }
        } else {
            Self {
                key: index_hash(b'd', &[root_key.as_bytes(), &index.to_be_bytes()]),
                entry_type: LedgerEntryType::DirectoryNode,
            }
        }
    }

    /// `RippleState` trustline keylet (`'r' || low_acc || high_acc || currency`),
    /// canonically ordered with `min(a, b)` first.
    #[must_use]
    pub fn ripple_state(a: &AccountId, b: &AccountId, currency: &Currency) -> Self {
        let (low, high) = if a < b { (a, b) } else { (b, a) };
        Self {
            key: index_hash(
                b'r',
                &[low.as_bytes(), high.as_bytes(), currency.as_bytes()],
            ),
            entry_type: LedgerEntryType::RippleState,
        }
    }

    /// `Offer` keylet (`'o' || account_id || seq_be_u32`).
    #[must_use]
    pub fn offer(id: &AccountId, seq: u32) -> Self {
        Self {
            key: index_hash(b'o', &[id.as_bytes(), &seq.to_be_bytes()]),
            entry_type: LedgerEntryType::Offer,
        }
    }

    /// `Offer` keylet from an already-computed ledger index.
    #[must_use]
    pub const fn offer_by_key(key: Hash256) -> Self {
        Self {
            key,
            entry_type: LedgerEntryType::Offer,
        }
    }

    /// Orderbook base `DirectoryNode` keylet with trailing 8 bytes zeroed (`quality == 0`).
    #[must_use]
    pub fn book(taker_pays: &Issue, taker_gets: &Issue, domain: Option<Hash256>) -> Self {
        const TAG_ISSUE_TO_MPT: [u8; 1] = [0x01];
        const TAG_MPT_TO_ISSUE: [u8; 1] = [0x02];
        const TAG_MPT_TO_MPT: [u8; 1] = [0x03];

        let hashed = match (
            issue_account_and_currency(taker_pays),
            issue_account_and_currency(taker_gets),
        ) {
            (Some((pays_iss, pays_cur)), Some((gets_iss, gets_cur))) => {
                if let Some(d) = &domain {
                    index_hash(
                        b'B',
                        &[
                            pays_cur.as_bytes(),
                            gets_cur.as_bytes(),
                            pays_iss.as_bytes(),
                            gets_iss.as_bytes(),
                            d.as_bytes(),
                        ],
                    )
                } else {
                    index_hash(
                        b'B',
                        &[
                            pays_cur.as_bytes(),
                            gets_cur.as_bytes(),
                            pays_iss.as_bytes(),
                            gets_iss.as_bytes(),
                        ],
                    )
                }
            }
            (Some((pays_iss, pays_cur)), None) => {
                let Issue::Mpt { mpt_id: gets_mpt } = taker_gets else {
                    unreachable!()
                };
                if let Some(d) = &domain {
                    index_hash(
                        b'B',
                        &[
                            &TAG_ISSUE_TO_MPT,
                            pays_cur.as_bytes(),
                            gets_mpt,
                            pays_iss.as_bytes(),
                            d.as_bytes(),
                        ],
                    )
                } else {
                    index_hash(
                        b'B',
                        &[
                            &TAG_ISSUE_TO_MPT,
                            pays_cur.as_bytes(),
                            gets_mpt,
                            pays_iss.as_bytes(),
                        ],
                    )
                }
            }
            (None, Some((gets_iss, gets_cur))) => {
                let Issue::Mpt { mpt_id: pays_mpt } = taker_pays else {
                    unreachable!()
                };
                if let Some(d) = &domain {
                    index_hash(
                        b'B',
                        &[
                            &TAG_MPT_TO_ISSUE,
                            pays_mpt,
                            gets_cur.as_bytes(),
                            gets_iss.as_bytes(),
                            d.as_bytes(),
                        ],
                    )
                } else {
                    index_hash(
                        b'B',
                        &[
                            &TAG_MPT_TO_ISSUE,
                            pays_mpt,
                            gets_cur.as_bytes(),
                            gets_iss.as_bytes(),
                        ],
                    )
                }
            }
            (None, None) => {
                let (Issue::Mpt { mpt_id: pays_mpt }, Issue::Mpt { mpt_id: gets_mpt }) =
                    (taker_pays, taker_gets)
                else {
                    unreachable!()
                };
                if let Some(d) = &domain {
                    index_hash(b'B', &[&TAG_MPT_TO_MPT, pays_mpt, gets_mpt, d.as_bytes()])
                } else {
                    index_hash(b'B', &[&TAG_MPT_TO_MPT, pays_mpt, gets_mpt])
                }
            }
        };

        Self::quality(
            &Self {
                key: hashed,
                entry_type: LedgerEntryType::DirectoryNode,
            },
            0,
        )
    }

    /// Overwrites the trailing 8 bytes of `base.key` with big-endian `rate` (`quality`).
    #[must_use]
    pub fn quality(base: &Self, rate: u64) -> Self {
        let mut bytes = base.key.0;
        bytes[24..32].copy_from_slice(&rate.to_be_bytes());
        Self {
            key: Hash256(bytes),
            entry_type: LedgerEntryType::DirectoryNode,
        }
    }

    /// Extracts the big-endian `u64` exchange rate quality from the trailing 8 bytes of `key`.
    #[must_use]
    pub fn get_quality(key: &Hash256) -> u64 {
        u64::from_be_bytes(key.0[24..32].try_into().expect("8-byte slice"))
    }

    /// Computes `getQualityNext(dir.key)` (`dir.key + (1 << 64)` in 256-bit big-endian arithmetic).
    #[must_use]
    pub fn next(dir: &Self) -> Self {
        let mut bytes = dir.key.0;
        // Add 1 to byte 23 (the lowest byte of the upper 192 bits) and propagate carry left.
        let mut i = 24usize;
        while i > 0 {
            i -= 1;
            let (next, overflow) = bytes[i].overflowing_add(1);
            bytes[i] = next;
            if !overflow {
                break;
            }
        }
        Self {
            key: Hash256(bytes),
            entry_type: dir.entry_type,
        }
    }

    /// `Escrow` keylet (`'u' || src || seq_be_u32`).
    #[must_use]
    pub fn escrow(src: &AccountId, seq: u32) -> Self {
        Self {
            key: index_hash(b'u', &[src.as_bytes(), &seq.to_be_bytes()]),
            entry_type: LedgerEntryType::Escrow,
        }
    }

    /// `PayChannel` keylet (`'x' || src || dst || seq_be_u32`).
    #[must_use]
    pub fn paychan(src: &AccountId, dst: &AccountId, seq: u32) -> Self {
        Self {
            key: index_hash(b'x', &[src.as_bytes(), dst.as_bytes(), &seq.to_be_bytes()]),
            entry_type: LedgerEntryType::PayChannel,
        }
    }

    /// `Check` keylet (`'C' || account_id || seq_be_u32`).
    #[must_use]
    pub fn check_entry(id: &AccountId, seq: u32) -> Self {
        Self {
            key: index_hash(b'C', &[id.as_bytes(), &seq.to_be_bytes()]),
            entry_type: LedgerEntryType::Check,
        }
    }

    /// `Ticket` keylet (`'T' || account_id || ticket_seq_be_u32`).
    #[must_use]
    pub fn ticket(id: &AccountId, ticket_seq: u32) -> Self {
        Self {
            key: index_hash(b'T', &[id.as_bytes(), &ticket_seq.to_be_bytes()]),
            entry_type: LedgerEntryType::Ticket,
        }
    }

    /// `SignerList` keylet (`'S' || account_id || 0u32_be`).
    #[must_use]
    pub fn signers(id: &AccountId) -> Self {
        Self {
            key: index_hash(b'S', &[id.as_bytes(), &0u32.to_be_bytes()]),
            entry_type: LedgerEntryType::SignerList,
        }
    }

    /// Singleton `Amendments` keylet (`'f'`).
    #[must_use]
    pub fn amendments() -> Self {
        Self {
            key: index_hash(b'f', &[]),
            entry_type: LedgerEntryType::Amendments,
        }
    }

    /// Singleton `FeeSettings` keylet (`'e'`).
    #[must_use]
    pub fn fees() -> Self {
        Self {
            key: index_hash(b'e', &[]),
            entry_type: LedgerEntryType::FeeSettings,
        }
    }

    /// Short `LedgerHashes` skip list keylet (`'s'`).
    #[must_use]
    pub fn skip_list() -> Self {
        Self {
            key: index_hash(b's', &[]),
            entry_type: LedgerEntryType::LedgerHashes,
        }
    }

    /// Long `LedgerHashes` flag-ledger skip list keylet (`'s' || (ledger_seq >> 16)_be_u32`).
    #[must_use]
    pub fn skip(ledger_seq: u32) -> Self {
        Self {
            key: index_hash(b's', &[&(ledger_seq >> 16).to_be_bytes()]),
            entry_type: LedgerEntryType::LedgerHashes,
        }
    }

    /// Singleton `NegativeUnl` keylet (`'N'`).
    #[must_use]
    pub fn negative_unl() -> Self {
        Self {
            key: index_hash(b'N', &[]),
            entry_type: LedgerEntryType::NegativeUnl,
        }
    }

    /// `DepositPreauth` account-based keylet (`'p' || owner || preauth`).
    #[must_use]
    pub fn deposit_preauth(owner: &AccountId, preauth: &AccountId) -> Self {
        Self {
            key: index_hash(b'p', &[owner.as_bytes(), preauth.as_bytes()]),
            entry_type: LedgerEntryType::DepositPreauth,
        }
    }

    /// `DepositPreauth` credential-based keylet (`'P' || owner || cred_hashes... || n_be_u64`),
    /// matching `rippled`'s `hash_append(Hasher&, std::vector<UInt256> const&)`.
    #[must_use]
    pub fn deposit_preauth_creds(owner: &AccountId, cred_hashes: &[Hash256]) -> Self {
        let count_be = (cred_hashes.len() as u64).to_be_bytes();
        let mut chunks: Vec<&[u8]> = Vec::with_capacity(2 + cred_hashes.len());
        chunks.push(owner.as_bytes());
        for h in cred_hashes {
            chunks.push(h.as_bytes());
        }
        chunks.push(&count_be);
        Self {
            key: index_hash(b'P', &chunks),
            entry_type: LedgerEntryType::DepositPreauth,
        }
    }

    /// Minimum `NFTokenPage` keylet for `owner` (`owner_20B || [0x00; 12]`).
    #[must_use]
    pub fn nftoken_page_min(owner: &AccountId) -> Self {
        let mut bytes = [0u8; 32];
        bytes[..20].copy_from_slice(owner.as_bytes());
        Self {
            key: Hash256(bytes),
            entry_type: LedgerEntryType::NFTokenPage,
        }
    }

    /// Maximum `NFTokenPage` keylet for `owner` (`owner_20B || [0xFF; 12]`).
    #[must_use]
    pub fn nftoken_page_max(owner: &AccountId) -> Self {
        let mut bytes = [0xFFu8; 32];
        bytes[..20].copy_from_slice(owner.as_bytes());
        Self {
            key: Hash256(bytes),
            entry_type: LedgerEntryType::NFTokenPage,
        }
    }

    /// Combines the upper 160 owner bits of `base` with the lower 96 token bits (`kPageMask`).
    #[must_use]
    pub fn nftoken_page(base: &Self, token_id: &Hash256) -> Self {
        let mut bytes = base.key.0;
        bytes[20..32].copy_from_slice(&token_id.0[20..32]);
        Self {
            key: Hash256(bytes),
            entry_type: LedgerEntryType::NFTokenPage,
        }
    }

    /// `NFTokenOffer` keylet (`'q' || owner || seq_be_u32`).
    #[must_use]
    pub fn nftoken_offer(owner: &AccountId, seq: u32) -> Self {
        Self {
            key: index_hash(b'q', &[owner.as_bytes(), &seq.to_be_bytes()]),
            entry_type: LedgerEntryType::NFTokenOffer,
        }
    }

    /// `NFToken` buy offers directory keylet (`'h' || nft_id`).
    #[must_use]
    pub fn nft_buys(nft_id: &Hash256) -> Self {
        Self {
            key: index_hash(b'h', &[nft_id.as_bytes()]),
            entry_type: LedgerEntryType::DirectoryNode,
        }
    }

    /// `NFToken` sell offers directory keylet (`'i' || nft_id`).
    #[must_use]
    pub fn nft_sells(nft_id: &Hash256) -> Self {
        Self {
            key: index_hash(b'i', &[nft_id.as_bytes()]),
            entry_type: LedgerEntryType::DirectoryNode,
        }
    }

    /// `Amm` keylet (`'A' || min(asset1, asset2) || max(asset1, asset2)`), ordering assets
    /// using `rippled`'s `Asset::operator<=>` (`MPTIssue < Issue`; `Issue` ordered by `(currency, account)`),
    /// while hashing `(account, currency)` for `Issue` and `mptID` for `MPTIssue`.
    #[must_use]
    pub fn amm(asset1: &Issue, asset2: &Issue) -> Self {
        let (a1, a2) =
            if crate::tx::amm_math::asset_cmp(asset1, asset2) != std::cmp::Ordering::Greater {
                (asset1, asset2)
            } else {
                (asset2, asset1)
            };
        let key = match (
            issue_account_and_currency(a1),
            issue_account_and_currency(a2),
        ) {
            (Some((acc1, cur1)), Some((acc2, cur2))) => index_hash(
                b'A',
                &[
                    acc1.as_bytes(),
                    cur1.as_bytes(),
                    acc2.as_bytes(),
                    cur2.as_bytes(),
                ],
            ),
            (Some((acc1, cur1)), None) => {
                let Issue::Mpt { mpt_id } = a2 else {
                    unreachable!()
                };
                index_hash(b'A', &[acc1.as_bytes(), cur1.as_bytes(), mpt_id])
            }
            (None, Some((acc2, cur2))) => {
                let Issue::Mpt { mpt_id } = a1 else {
                    unreachable!()
                };
                index_hash(b'A', &[mpt_id, acc2.as_bytes(), cur2.as_bytes()])
            }
            (None, None) => {
                let (Issue::Mpt { mpt_id: m1 }, Issue::Mpt { mpt_id: m2 }) = (a1, a2) else {
                    unreachable!()
                };
                index_hash(b'A', &[m1, m2])
            }
        };
        Self {
            key,
            entry_type: LedgerEntryType::Amm,
        }
    }

    /// `DID` keylet (`'I' || account_id`).
    #[must_use]
    pub fn did(id: &AccountId) -> Self {
        Self {
            key: index_hash(b'I', &[id.as_bytes()]),
            entry_type: LedgerEntryType::DID,
        }
    }

    /// `Oracle` keylet (`'R' || account_id || doc_id_be_u32`).
    #[must_use]
    pub fn oracle(id: &AccountId, doc_id: u32) -> Self {
        Self {
            key: index_hash(b'R', &[id.as_bytes(), &doc_id.to_be_bytes()]),
            entry_type: LedgerEntryType::Oracle,
        }
    }

    /// `Credential` keylet (`'D' || subject || issuer || cred_type`).
    #[must_use]
    pub fn credential(subject: &AccountId, issuer: &AccountId, cred_type: &[u8]) -> Self {
        Self {
            key: index_hash(b'D', &[subject.as_bytes(), issuer.as_bytes(), cred_type]),
            entry_type: LedgerEntryType::Credential,
        }
    }

    /// Constructs a 24-byte `MPTID` (`seq_be_u32 || issuer_20B`).
    #[must_use]
    pub fn make_mpt_id(seq: u32, issuer: &AccountId) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[..4].copy_from_slice(&seq.to_be_bytes());
        out[4..24].copy_from_slice(issuer.as_bytes());
        out
    }

    /// `MPTokenIssuance` keylet (`'~' || mpt_id_24B`).
    #[must_use]
    pub fn mptoken_issuance(mpt_id: &[u8; 24]) -> Self {
        Self {
            key: index_hash(b'~', &[mpt_id]),
            entry_type: LedgerEntryType::MPTokenIssuance,
        }
    }

    /// `MPToken` keylet (`'t' || issuance_key || holder`).
    #[must_use]
    pub fn mptoken(issuance_key: &Hash256, holder: &AccountId) -> Self {
        Self {
            key: index_hash(b't', &[issuance_key.as_bytes(), holder.as_bytes()]),
            entry_type: LedgerEntryType::MPToken,
        }
    }

    /// `PermissionedDomain` keylet (`'m' || account_id || seq_be_u32`).
    #[must_use]
    pub fn permissioned_domain(id: &AccountId, seq: u32) -> Self {
        Self {
            key: index_hash(b'm', &[id.as_bytes(), &seq.to_be_bytes()]),
            entry_type: LedgerEntryType::PermissionedDomain,
        }
    }

    /// `Delegate` keylet (`'E' || account_id || authorized`).
    #[must_use]
    pub fn delegate(account: &AccountId, authorized: &AccountId) -> Self {
        Self {
            key: index_hash(b'E', &[account.as_bytes(), authorized.as_bytes()]),
            entry_type: LedgerEntryType::Delegate,
        }
    }

    /// `Vault` keylet (`'V' || owner || seq_be_u32`).
    #[must_use]
    pub fn vault(owner: &AccountId, seq: u32) -> Self {
        Self {
            key: index_hash(b'V', &[owner.as_bytes(), &seq.to_be_bytes()]),
            entry_type: LedgerEntryType::Vault,
        }
    }

    /// `LoanBroker` keylet (`'l' || owner || seq_be_u32`).
    #[must_use]
    pub fn loan_broker(owner: &AccountId, seq: u32) -> Self {
        Self {
            key: index_hash(b'l', &[owner.as_bytes(), &seq.to_be_bytes()]),
            entry_type: LedgerEntryType::LoanBroker,
        }
    }

    /// `Loan` keylet (`'L' || broker_id || loan_seq_be_u32`).
    #[must_use]
    pub fn loan(broker_id: &Hash256, loan_seq: u32) -> Self {
        Self {
            key: index_hash(b'L', &[broker_id.as_bytes(), &loan_seq.to_be_bytes()]),
            entry_type: LedgerEntryType::Loan,
        }
    }

    /// `Sponsorship` keylet (`'>' || sponsor || sponsee`).
    #[must_use]
    pub fn sponsorship(sponsor: &AccountId, sponsee: &AccountId) -> Self {
        Self {
            key: index_hash(b'>', &[sponsor.as_bytes(), sponsee.as_bytes()]),
            entry_type: LedgerEntryType::Sponsorship,
        }
    }

    /// `TransactionProposal` keylet (`'y' || target || ticket_seq_be_u32`).
    #[must_use]
    pub fn tx_proposal(target: &AccountId, ticket_seq: u32) -> Self {
        Self {
            key: index_hash(b'y', &[target.as_bytes(), &ticket_seq.to_be_bytes()]),
            entry_type: LedgerEntryType::TransactionProposal,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn genesis_account() -> AccountId {
        AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap()
    }

    #[test]
    fn genesis_keylet_vectors_match_rippled() {
        let g = genesis_account();
        assert_eq!(
            hex::encode_upper(g.as_bytes()),
            "B5F762798A53D543A014CAF8B297CFF8F2F937E8"
        );
        assert_eq!(
            Keylet::amendments().key.to_string(),
            "7DB0788C020F02780A673DC74757F23823FA3014C1866E72CC4CD8B226CD6EF4"
        );
        assert_eq!(
            Keylet::fees().key.to_string(),
            "4BC50C9B0D8515D3EAAE1E74B29A95804346C491EE1A95BF25E4AAB854A6A651"
        );
        assert_eq!(
            Keylet::skip_list().key.to_string(),
            "B4979A36CDC7F3D3D5C31A4EAE2AC7D7209DDA877588B9AFC66799692AB0D66B"
        );
        assert_eq!(
            Keylet::skip(65536).key.to_string(),
            "80FF75BFB4F671EBB41858C316EAF264462435E67D571AEC8C4E26FEB053C13B"
        );
        assert_eq!(
            Keylet::negative_unl().key.to_string(),
            "2E8A59AA9D3B5B186B0B9E0F62E6C02587CA74A4D778938E957B6357D364B244"
        );
        assert_eq!(
            Keylet::account(&g).key.to_string(),
            "2B6AC232AA4C4BE41BF49D2459FA4A0347E1B543A4C92FCEE0821C0201E2E9A8"
        );
        let dir0 = Keylet::owner_dir(&g);
        assert_eq!(
            dir0.key.to_string(),
            "D8120FC732737A2CF2E9968FDF3797A43B457F2A81AA06D2653171A1EA635204"
        );
        assert_eq!(Keylet::page(dir0.key, 0), dir0);
        assert_eq!(
            Keylet::page(dir0.key, 1).key.to_string(),
            "B001E91B2C4405A56F0BD0F6770A0B3230832C472667DFE9754933CA7F49A4F7"
        );
        assert_eq!(
            Keylet::signers(&g).key.to_string(),
            "778365D5180F5DF3016817D1F318527AD7410D83F8636CF48C43E8AF72AB49BF"
        );
        assert_eq!(
            Keylet::offer(&g, 1).key.to_string(),
            "4A2D047691A7AE22AA3FF2B46344A31BF01EF24E642D97CE2E6B3ACC20362164"
        );
        assert_eq!(
            Keylet::escrow(&g, 1).key.to_string(),
            "BB86354D83FCF380224E9BBF88125E80CEA16460D2B1E140132A822D3EB17B27"
        );
        assert_eq!(
            Keylet::check_entry(&g, 1).key.to_string(),
            "A24B4790CDF469F8335C9128A0D729B1C0C16DF2482486C12DEE74BC72752960"
        );
        assert_eq!(
            Keylet::ticket(&g, 1).key.to_string(),
            "7F58A0AE17775BA3404D55D406DD1C2E91EADD7AF3F03A26877BCE764CCB75E3"
        );
    }

    #[test]
    fn book_quality_next_and_ripple_state_symmetry() {
        let a = genesis_account();
        let b = AccountId([0x11; 20]);
        let usd = Currency::from_iso("USD").unwrap();
        assert_eq!(
            Keylet::ripple_state(&a, &b, &usd),
            Keylet::ripple_state(&b, &a, &usd)
        );

        let book = Keylet::book(&Issue::Xrp, &Issue::iou(usd, a).unwrap(), None);
        assert_eq!(&book.key.0[24..32], &[0u8; 8]);
        assert_eq!(Keylet::get_quality(&book.key), 0);

        let q = Keylet::quality(&book, 0x0102_0304_0506_0708);
        assert_eq!(Keylet::get_quality(&q.key), 0x0102_0304_0506_0708);
        assert_eq!(q.key.0[0..24], book.key.0[0..24]);

        let mut base = [0u8; 32];
        base[23] = 0xFF;
        base[24..32].copy_from_slice(&0x1234_5678_9ABC_DEF0u64.to_be_bytes());
        let next = Keylet::next(&Keylet::new(Hash256(base), LedgerEntryType::DirectoryNode));
        assert_eq!(next.key.0[22], 1);
        assert_eq!(next.key.0[23], 0);
        assert_eq!(&next.key.0[24..32], &base[24..32]);
    }

    #[test]
    fn keylet_check_types() {
        let mut acct = STObject::new();
        acct.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        let mut dir = STObject::new();
        dir.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();

        let g = genesis_account();
        assert!(Keylet::account(&g).check(&acct));
        assert!(!Keylet::account(&g).check(&dir));
        assert!(Keylet::unchecked(Hash256::ZERO).check(&acct));
        assert!(Keylet::unchecked(Hash256::ZERO).check(&dir));
        assert!(Keylet::child(Hash256::ZERO).check(&acct));
        assert!(!Keylet::child(Hash256::ZERO).check(&dir));
    }

    #[test]
    fn deposit_preauth_creds_appends_len_u64_be_and_amm_orders_mpt_before_issue() {
        let owner = genesis_account();
        let c1 = Hash256([0x11; 32]);
        let c2 = Hash256([0x22; 32]);
        let k = Keylet::deposit_preauth_creds(&owner, &[c1, c2]);
        let expected = Hash256(sha512_half_chunks(&[
            &0x0050u16.to_be_bytes(),
            owner.as_bytes(),
            c1.as_bytes(),
            c2.as_bytes(),
            &2u64.to_be_bytes(),
        ]));
        assert_eq!(k.key, expected);

        let mpt_id = [0x44u8; 24];
        let mpt_iss = Issue::Mpt { mpt_id };
        let usd = Issue::iou(Currency::from_iso("USD").unwrap(), owner).unwrap();
        let a_xrp_mpt = Keylet::amm(&Issue::Xrp, &mpt_iss);
        let a_mpt_xrp = Keylet::amm(&mpt_iss, &Issue::Xrp);
        assert_eq!(a_xrp_mpt, a_mpt_xrp);
        // MPT < XRP in Asset::operator<=>, so mpt_id hashes first, then XRP zero account/currency.
        let expected_amm_xrp_mpt = index_hash(
            b'A',
            &[
                &mpt_id,
                AccountId::ZERO.as_bytes(),
                Currency::XRP.as_bytes(),
            ],
        );
        assert_eq!(a_xrp_mpt.key, expected_amm_xrp_mpt);

        let a_usd_mpt = Keylet::amm(&usd, &mpt_iss);
        let a_mpt_usd = Keylet::amm(&mpt_iss, &usd);
        assert_eq!(a_usd_mpt, a_mpt_usd);
        let expected_amm_usd_mpt = index_hash(
            b'A',
            &[
                &mpt_id,
                owner.as_bytes(),
                Currency::from_iso("USD").unwrap().as_bytes(),
            ],
        );
        assert_eq!(a_usd_mpt.key, expected_amm_usd_mpt);
    }
}
