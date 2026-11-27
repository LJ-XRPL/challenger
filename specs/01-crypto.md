# Spec 01: `xrpl-crypto` (`crates/xrpl-crypto`)

## Objective
Provide bit-for-bit `rippled`-compatible cryptographic primitives: SHA-512Half, `HashPrefix` 4-byte tags, XRPL Base58Check encoding/decoding, `AccountId` (20-byte RIPEMD160(SHA256(pubkey))), and secp256k1 + Ed25519 keypairs (`Seed`, `NodePublicKey`, `NodePrivateKey`, `AccountPublicKey`) with canonical signature generation and verification.

## Reference C++ `rippled` Files
- `include/xrpl/protocol/HashPrefix.h`
- `include/xrpl/protocol/tokens.h` & `src/libxrpl/protocol/tokens.cpp`
- `src/libxrpl/protocol/SecretKey.cpp` & `PublicKey.cpp`
- `include/xrpl/protocol/digest.h`

## Requirements
1. **SHA-512Half (`sha512_half`)**:
   - Compute full SHA-512 (64 bytes) and return the first 32 bytes (`UInt256` / `[u8; 32]`).
   - Support prefixed hashing: `sha512_half_prefixed(prefix: HashPrefix, chunks: &[&[u8]]) -> [u8; 32]`.
2. **Canonical `HashPrefix` (4-byte Big-Endian ASCII constants)**:
   - `TRANSACTION_ID` (`TXN\0` = `0x54584E00`)
   - `TX_NODE` (`SND\0` = `0x534E4400`)
   - `LEAF_NODE` (`MLN\0` = `0x4D4C4E00`)
   - `INNER_NODE` (`MIN\0` = `0x4D494E00`)
   - `INNER_NODE_V2` (`INR\0` = `0x494E5200`)
   - `LEDGER_MASTER` (`LWR\0` = `0x4C575200`)
   - `TX_SIGN` (`STX\0` = `0x53545800`)
   - `TX_MULTI_SIGN` (`SMT\0` = `0x534D5400`)
   - `VALIDATION` (`VAL\0` = `0x56414C00`)
   - `PROPOSAL` (`PRP\0` = `0x50525000`)
   - `MANIFEST` (`MAN\0` = `0x4D414E00`)
3. **XRPL Base58Check**:
   - Alphabet: `rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz`
   - Checksum: first 4 bytes of `SHA256(SHA256(version_prefix || payload))`.
   - Version prefixes:
     - `AccountID` (`0x00`, 20 bytes -> starts with `r`)
     - `NodePublic` (`0x1C`, 33 bytes -> starts with `n9` / `nH`)
     - `NodePrivate` (`0x20`, 32 bytes -> starts with `p`)
     - `AccountPublic` (`0x23`, 33 bytes -> starts with `a`)
     - `FamilySeed` (`0x21`, 16 bytes -> starts with `s`)
4. **Key Derivation & Signatures**:
   - **Ed25519**: 33-byte public key prefixed with `0xED` (`[0xED, ..32 bytes..]`). Signs the raw message (`prefix || serialized_bytes`) directly with Ed25519 (note: `rippled` passes the raw prefixed bytes to Ed25519, whereas secp256k1 signs `sha512_half(prefix || serialized_bytes)`!).
   - **secp256k1**: 33-byte compressed SEC1 public key (`0x02` or `0x03`). Signs the 32-byte `sha512_half` digest using deterministic RFC 6979 low-S canonical DER ECDSA signature (`RequireFullyCanonicalSig`).
   - **AccountId**: `RIPEMD160(SHA256(33_byte_public_key))`.
5. **Verification**:
   - Must include unit tests verifying known XRPL genesis account (`rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh` from master seed `snoPBrXtMeMyMHUVTgbuqAfg1SUTb`), node public keys, Ed25519 and secp256k1 signing/verification, and `HashPrefix` values.
