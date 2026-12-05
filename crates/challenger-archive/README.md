# Challenger Lakehouse (`challenger-archive`)

**Immutable Rust + Cloudflare R2 full-history XRPL archive engine** — compressing 12+ years of XRPL Mainnet history (`108.7M+` ledgers, `5.34B+` transactions) from ~40 TB (`rippled` NuDB) down to **~1.2–1.4 TB** on zero-egress object storage, served globally by stateless edge readers with zero local disk.

## Architecture (`CHALPACK v3`)

- **Binary XRPL Ledgers (`ledgers_v3/{base:09}.cpack`):** 1,000 sequential ledgers per immutable pack. Each ledger (`118 B` canonical header + binary `(tx_blob, meta_blob)` pairs) is compressed independently with **zstd-6 + a 112 KB trained XRPL dictionary** (`dicts/xrpl-v1.zdict`, `~2.94×` over raw binary / `~8.5×` over JSON) and indexed by a fixed **12 KB byte-offset footer** for single-hop HTTP Range reads.
- **RoaringBitmap Account Index (`acct_idx_v3/{base:09}.roar.zst`):** Exact 20-byte `AccountId` extraction via `xrpl-codec` binary `STObject` traversal into compressed `RoaringBitmap` postings.
- **12-Byte Transaction Fingerprint Index (`tx_idx_v3/{base:09}.txfp.zst`):** Sorted `(8B SHA-512-Half tx prefix, 4B ledger_seq)` entries (~64 GB total for 5.34B txs).
- **Zero-Trust Verification:** Independent `SHA512Half("LWR\0" || header_118B)` `parent_hash` chain verification on every sequential ledger, plus full SHA-256 verification on catalog, directory, segment, and section boundaries when bootstrapping from `xrpla` bundles.

## Quick Usage

```bash
# Train 112 KB XRPL zstd dictionary from live mainnet ledgers and upload to R2
challenger-archive --train-dict ./xrpl-v1.zdict

# Stream & verify full history from xrpla bundles into your own R2 bucket (newest-first)
challenger-archive --from-xrpla --from 32571 --to 108750000 \
  --dict ./xrpl-v1.zdict --zstd-level 6 --pack-size 1000 --workers 10

# Verify a random-access ledger read directly from R2
challenger-archive --pack-size 1000 --binary --dict ./xrpl-v1.zdict --verify-read 108749000
```
