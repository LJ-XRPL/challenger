# xrpl-crypto

`xrpl-crypto` is the hashing, Base58Check, and key layer. It computes SHA-512Half, the 4-byte `HashPrefix` tags, classic account IDs, and secp256k1 plus Ed25519 key derivation, signing, and canonical verification. It does not serialize transactions or talk to the network.

It is layer 0. Every other crate in the workspace depends on it, directly or through `xrpl-codec` / `xrpl-shamap`. It has no in-workspace dependencies (`crates/xrpl-crypto/Cargo.toml`).

## Modules

| File | Responsibility |
| --- | --- |
| `src/hash.rs` | `sha512_half`, `Hash256`, `HashPrefix` |
| `src/base58.rs` | XRPL alphabet, `TokenType`, encode and decode |
| `src/account.rs` | 20-byte `AccountId` and `r...` addresses |
| `src/keys.rs` | Seeds, public and secret keys, DER and Ed25519 signatures |
| `src/elgamal.rs`, `src/elgamal/` | Confidential MPT ElGamal arithmetic and proof verification, locally verified against mpt-crypto 1.0.2 vectors |
| `src/error.rs` | `CryptoError` |
| `src/lib.rs` | Re-exports the public surface |

## Public API

Hashing returns the first 32 bytes of SHA-512. A prefix is prepended as four big-endian bytes before the payload chunks.

```rust,ignore
use xrpl_crypto::{sha512_half_prefixed, AccountId, Hash256, HashPrefix, KeyType, Seed};

let digest = Hash256::sha512_half_prefixed(HashPrefix::TransactionId, &[b"hello"]);
assert_eq!(
    digest.as_bytes(),
    &sha512_half_prefixed(HashPrefix::TransactionId, &[b"hello"])
);

let seed = Seed::from_passphrase("masterpassphrase");
let (pk, sk) = seed.derive_account_keypair(KeyType::Secp256k1)?;
assert_eq!(
    pk.account_id().to_base58(),
    "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
);

let sig = sk.sign_prefixed(KeyType::Secp256k1, HashPrefix::TxSign, &[b"payload"])?;
assert!(pk.verify_prefixed(HashPrefix::TxSign, &[b"payload"], sig.as_bytes()));

let addr = AccountId::from_base58("rrrrrrrrrrrrrrrrrrrrrhoLvTp")?;
assert!(addr.is_zero());
```

`Seed::from_passphrase` is `sha512_half(passphrase)[..16]`, then Base58Check with `TokenType::FamilySeed` (`0x21`). `derive_account_keypair` is ordinal 0. `derive_account_keypair_at` applies the secp256k1 generator tweak; Ed25519 rejects `ordinal != 0`. `derive_node_keypair` uses the root secret (`sha512_half(seed)` for Ed25519, `deriveDeterministicRootKey` for secp256k1) and does not apply the account tweak, so the node key and the account key from the same seed differ.

`SecretKey::sign_digest` is RFC 6979 ECDSA, normalized to low-S, DER-encoded. `sign_prefixed` hashes first for secp256k1 and signs the raw concatenation for Ed25519. `PublicKey::verify_digest` returns `false` for an Ed25519 key rather than panicking.

`AccountId::ZERO` encodes as `rrrrrrrrrrrrrrrrrrrrrhoLvTp`. `AccountId::NO_ACCOUNT` encodes as `rrrrrrrrrrrrrrrrrrrrBZbvji`.

## XRPL rules encoded here

SHA-512Half and the prefix table live in `src/hash.rs`. Display of `Hash256` is uppercase hex; `FromStr` accepts either case.

| `HashPrefix` | `as_u32` | ASCII |
| --- | --- | --- |
| `TransactionId` | `0x54584E00` | `TXN\0` |
| `TxNode` | `0x534E4400` | `SND\0` |
| `LeafNode` | `0x4D4C4E00` | `MLN\0` |
| `InnerNode` | `0x4D494E00` | `MIN\0` |
| `InnerNodeV2` | `0x494E5200` | `INR\0` |
| `LedgerMaster` | `0x4C575200` | `LWR\0` |
| `TxSign` | `0x53545800` | `STX\0` |
| `TxMultiSign` | `0x534D5400` | `SMT\0` |
| `Validation` | `0x56414C00` | `VAL\0` |
| `Proposal` | `0x50525000` | `PRP\0` |
| `Manifest` | `0x4D414E00` | `MAN\0` |
| `PaymentChannelClaim` | `0x434C4D00` | `CLM\0` |

Base58 alphabet (`XRPL_ALPHABET`): `rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz`. Digit 0 is `r`. Checksum is the first 4 bytes of `SHA256(SHA256(version || payload))`.

| `TokenType` | Prefix | Payload | Typical text |
| --- | --- | --- | --- |
| `AccountId` | `0x00` | 20 | `r...` |
| `NodePublic` | `0x1C` | 33 | `n9...` / `nH...` |
| `NodePrivate` | `0x20` | 32 | `p...` |
| `FamilySeed` | `0x21` | 16 | `s...` |
| `AccountSecret` | `0x22` | 32 | `p...` |
| `AccountPublic` | `0x23` | 33 | `a...` |

Public keys are 33 bytes: `0xED || 32` for Ed25519, or compressed SEC1 `0x02` / `0x03` for secp256k1. secp256k1 signatures must be strict minimal DER with `0 < r < n` and `0 < s < n`. `ecdsa_canonicality` returns `FullyCanonical` when `s <= n/2` and `Canonical` for high-S. Verification helpers that take `must_be_fully_canonical: true` reject high-S. Ed25519 signatures must be 64 bytes with little-endian `S < L` (`ed25519_canonical` in `src/keys.rs`); `vk.verify` is used (rather than `verify_strict`) for `xrpld` parity.

Account and node IDs are the same 20-byte `RIPEMD160(SHA256(pubkey))`. The wrappers differ only in the Base58 version byte.

`Seed` and `SecretKey` are zeroized on drop. Their `Debug` output is redacted.

## Tests

`tests/rippled_vectors.rs` is the integration suite. It checks prefix bytes, amendment-name SHA-512Half vectors, passphrase seeds (including `masterpassphrase` to `snoPBrXtMeMyMHUVTgbuqAfg1SUTb`), the genesis secp256k1 account and the distinct node keypair, Ed25519 derivation, low-S rejection against known DER vectors, Ed25519 `S >= L` rejection, Base58 error paths, and random sign/verify round-trips.

## Limits

- Payload length for Base58Check is 1 to 64 bytes. Encoded text longer than 128 characters is rejected. `sEd...` seeds (version `0x01`) are not `FamilySeed` and `Seed::from_base58` rejects them.
- Ed25519 account derivation supports ordinal 0 only.
- `verify_digest` is secp256k1-only. Calling it on an Ed25519 key returns `false`.
- This crate does not build transaction signing bytes. Callers in `xrpl-codec` pass `HashPrefix::TxSign` or `TxMultiSign` plus the serialized signing fields.
- Manifest and payment-channel prefixes are defined. This crate does not assemble those messages.
