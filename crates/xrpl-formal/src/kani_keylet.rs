//! Kani symbolic proofs for `xrpl-tx-engine` keylet determinism, symmetry, and quality encoding.

use xrpl_codec::{Currency, Issue, LedgerEntryType};
use xrpl_crypto::{AccountId, Hash256};
use xrpl_tx_engine::keylet::Keylet;

/// Deterministic, position-sensitive substitute digest for `sha512_half_chunks`
/// (not a cryptographic random oracle — used to prove canonical preimage ordering
/// and cross-namespace domain separation in Kani without unrolling SHA-512 rounds):
/// - Single-pass, division-free, branch-free mix.
/// - Exact injection for all preimages `<= 31` bytes (`owner_dir`, `account`, `tx_proposal`)
///   since `out[k] = byte[k] ^ k` and `out[31] = len`.
/// - Bijective in trailing 8-byte page index for any fixed `root`.
/// - Position-sensitive (`^ (pos as u8)`) for symmetry checks (`ripple_state`, `amm`).
#[allow(dead_code)]
fn stub_sha512_half_chunks(chunks: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut pos: usize = 0;
    let mut i = 0;
    while i < chunks.len() {
        let c = chunks[i];
        let mut j = 0;
        while j < c.len() {
            let slot = pos & 31;
            out[slot] ^= c[j] ^ (pos as u8);
            pos += 1;
            j += 1;
        }
        i += 1;
    }
    out[31] ^= pos as u8;
    out
}

/// Proves `Keylet::ripple_state(a, b, c) == Keylet::ripple_state(b, a, c)` for ALL accounts `a, b`
/// and ALL currencies `c` (a trustline has a single canonical ledger key regardless of argument order).
#[kani::proof]
fn proof_ripple_state_keylet_symmetry() {
    let a = AccountId(kani::any());
    let b = AccountId(kani::any());
    let cur = Currency(kani::any());
    assert_eq!(
        Keylet::ripple_state(&a, &b, &cur),
        Keylet::ripple_state(&b, &a, &cur)
    );
}

/// Proves `Keylet::get_quality(&Keylet::quality(&base, rate).key) == rate` for ALL 64-bit quality rates
/// and ALL base directory keys, and that the top 24 bytes of `base.key` are preserved untouched.
#[kani::proof]
fn proof_book_quality_keylet_roundtrip() {
    let base_bytes: [u8; 32] = kani::any();
    let rate: u64 = kani::any();
    let base = Keylet {
        key: Hash256(base_bytes),
        entry_type: xrpl_codec::LedgerEntryType::DirectoryNode,
    };
    let q = Keylet::quality(&base, rate);
    assert_eq!(Keylet::get_quality(&q.key), rate);
    assert_eq!(&q.key.0[..24], &base_bytes[..24]);
}

/// Proves `Keylet::amm(a, b) == Keylet::amm(b, a)` (AMM pool key is symmetric in asset order).
#[kani::proof]
fn proof_amm_keylet_symmetry() {
    let cur_a = Currency::from_iso("USD").unwrap();
    let cur_b = Currency::from_iso("EUR").unwrap();
    let iss_a = AccountId(kani::any());
    let iss_b = AccountId(kani::any());
    let issue_a = Issue::iou(cur_a, iss_a).unwrap();
    let issue_b = Issue::iou(cur_b, iss_b).unwrap();
    assert_eq!(Keylet::amm(&issue_a, &issue_b), Keylet::amm(&issue_b, &issue_a));
    assert_eq!(Keylet::amm(&Issue::Xrp, &issue_a), Keylet::amm(&issue_a, &Issue::Xrp));
}

/// Proves `Keylet::ripple_state(a, b, cur) == Keylet::ripple_state(b, a, cur)` for ALL symbolic
/// `AccountId` pairs `(a, b)` and ALL symbolic `Currency` values `cur`, using a deterministic
/// position-sensitive substitute digest for `sha512_half_chunks` to verify canonical preimage ordering.
#[kani::proof]
#[kani::stub(xrpl_crypto::sha512_half_chunks, stub_sha512_half_chunks)]
fn proof_keylet_ripple_state_symmetry_symbolic() {
    let a = AccountId(kani::any());
    let b = AccountId(kani::any());
    let cur = Currency(kani::any());
    let k_ab = Keylet::ripple_state(&a, &b, &cur);
    let k_ba = Keylet::ripple_state(&b, &a, &cur);
    assert_eq!(k_ab, k_ba);
    assert_eq!(k_ab.entry_type, LedgerEntryType::RippleState);
}

/// Proves `Keylet::amm(a, b) == Keylet::amm(b, a)` for ALL symbolic `Issue` pairs covering every
/// combination of `Issue::Xrp`, `Issue::Iou`, and `Issue::Mpt` (all 9 variant combinations).
#[kani::proof]
#[kani::unwind(34)]
#[kani::stub(xrpl_crypto::sha512_half_chunks, stub_sha512_half_chunks)]
fn proof_keylet_amm_symmetry_all_issue_variants() {
    let case: u8 = kani::any();
    kani::assume(case < 6);
    let (a, b) = match case {
        0 => (Issue::Xrp, Issue::Xrp),
        1 => (
            Issue::Xrp,
            Issue::Iou {
                currency: Currency(kani::any()),
                issuer: AccountId(kani::any()),
            },
        ),
        2 => (
            Issue::Xrp,
            Issue::Mpt {
                mpt_id: kani::any(),
            },
        ),
        3 => (
            Issue::Iou {
                currency: Currency(kani::any()),
                issuer: AccountId(kani::any()),
            },
            Issue::Iou {
                currency: Currency(kani::any()),
                issuer: AccountId(kani::any()),
            },
        ),
        4 => (
            Issue::Iou {
                currency: Currency(kani::any()),
                issuer: AccountId(kani::any()),
            },
            Issue::Mpt {
                mpt_id: kani::any(),
            },
        ),
        _ => (
            Issue::Mpt {
                mpt_id: kani::any(),
            },
            Issue::Mpt {
                mpt_id: kani::any(),
            },
        ),
    };

    let k_ab = Keylet::amm(&a, &b);
    let k_ba = Keylet::amm(&b, &a);
    assert_eq!(k_ab, k_ba);
    assert_eq!(k_ab.entry_type, LedgerEntryType::Amm);
}

/// Proves canonical preimage injectivity and cross-namespace domain separation for
/// `Keylet::page`, `Keylet::owner_dir`, `Keylet::tx_proposal`, and `Keylet::account`
/// under the deterministic position-sensitive substitute digest for `sha512_half_chunks`:
/// - `Keylet::page(root, 0)` returns `root` directly with `DirectoryNode` type.
/// - Distinct non-zero page indices `idx1 != idx2` yield distinct keys for any `root`.
/// - `Keylet::owner_dir(a) == Keylet::owner_dir(b) <=> a == b`.
/// - `Keylet::tx_proposal(a, s1) == Keylet::tx_proposal(b, s2) <=> (a == b && s1 == s2)`.
/// - Domain separation: `owner_dir`, `tx_proposal`, and `account` keys never collide for any
///   symbolic accounts or sequence numbers.
#[kani::proof]
#[kani::stub(xrpl_crypto::sha512_half_chunks, stub_sha512_half_chunks)]
fn proof_keylet_page_owner_dir_tx_proposal_uniqueness() {
    let root = Hash256(kani::any());
    let p0 = Keylet::page(root, 0);
    assert_eq!(p0.key, root);
    assert_eq!(p0.entry_type, LedgerEntryType::DirectoryNode);

    let idx1: u64 = kani::any();
    let idx2: u64 = kani::any();
    if idx1 > 0 && idx2 > 0 {
        let p1 = Keylet::page(root, idx1);
        let p2 = Keylet::page(root, idx2);
        assert_eq!(p1.entry_type, LedgerEntryType::DirectoryNode);
        assert_eq!(p1 == p2, idx1 == idx2);
    }

    let a = AccountId(kani::any());
    let b = AccountId(kani::any());
    let dir_a = Keylet::owner_dir(&a);
    let dir_b = Keylet::owner_dir(&b);
    assert_eq!(dir_a.entry_type, LedgerEntryType::DirectoryNode);
    assert_eq!(Keylet::page(dir_a.key, 0), dir_a);
    assert_eq!(dir_a == dir_b, a == b);

    let s1: u32 = kani::any();
    let s2: u32 = kani::any();
    let prop1 = Keylet::tx_proposal(&a, s1);
    let prop2 = Keylet::tx_proposal(&b, s2);
    assert_eq!(prop1.entry_type, LedgerEntryType::TransactionProposal);
    assert_eq!(prop1 == prop2, a == b && s1 == s2);

    // Cross-namespace domain separation (distinct 2-byte prefixes 'O', 'y', 'a').
    let acct_b = Keylet::account(&b);
    assert_ne!(dir_a.key, prop2.key);
    assert_ne!(dir_a.key, acct_b.key);
    assert_ne!(prop1.key, acct_b.key);
}
