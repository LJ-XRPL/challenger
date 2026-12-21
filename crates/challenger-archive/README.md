# Challenger Lakehouse (`challenger-archive`)

**Immutable Rust + Cloudflare R2 full-history XRPL archive & state engine** — serving 13+ years of XRPL Mainnet history (Genesis `#32,570` Jan 2013 → live tip `#108.8M+`, `5.34B+` transactions) from **~2.08 TB** on zero-egress object storage (`~$31/mo`), with **100% Clio historical RPC parity (`29/29`)** and no 15–30 TB database cluster.

- **Public Archive & Integration Guide:** [https://archive.lukejudges.com](https://archive.lukejudges.com)
- **Live Public RPC / WebSocket:** `https://mesh.lukejudges.com/rpc` · `wss://mesh.lukejudges.com`
- **Reference Rust Reader:** [`crates/xrpl-light-relay/src/lakehouse.rs`](../xrpl-light-relay/src/lakehouse.rs)

---

## 4-Layer Lakehouse v3 Architecture

| Layer | R2 Path Pattern | Footprint | Purpose & Access Pattern |
|---|---|---:|---|
| **`CHALPACK v3`** | `ledgers_v3/{base:09}.cpack` | ~1.92 TB | 1,000 sequential ledgers per pack (`118 B` canonical header + binary `(tx, meta)` pairs), compressed with `zstd -6` + 112 KB `dicts/xrpl-v1.zdict` and indexed by a fixed **12,020 B footer** for 2-hop HTTP Range reads. |
| **`CHALSTATE v1`** | `state_v3/{seq:09}.cstate` | ~65 GB | **109** full XRPL state snapshots (Genesis `#32,570`, `#500k`, `#1M` → `#108M`). 4,096-entry sorted `zstd -6` blocks + 44 B block index + 36 B `CHALSTAT` trailer. Reconstructs `DirectoryNode.Indexes` (`sMD_Never` in XRPL tx metadata) from SLE `OwnerNode`/`LowNode`/`HighNode` fields. |
| **`CHALBLOOM v1`** | `state_v3/{win:09}.bloom.zst` | ~40 MB | **109** per-1M-ledger 2 MiB (`2^24`-bit, `k=5` SHA-256) account Bloom filters. Answers *"was this wallet touched between checkpoint `C` and ledger `L`?"* in **1 µs**, skipping `acct_idx_v3` delta scans for ~99% of wallets. |
| **`CHALTXG1`** | `tx_global/{b0:02x}.idx` | ~64 GB | **256-shard** global transaction prefix index covering all 5.34B+ txs. 16,404 B 4,096-sub-bucket header (**4 MB total RAM** across all 256 shards) + sorted 12 B `[8B prefix, 4B seq]` → **1 single ~60 KB Range-GET** for any unhinted 2013–2026 `tx` hash, zero external hint RPCs. |
| **Pack Indexes** | `acct_idx_v3/{base:09}.roar.zst`<br>`tx_idx_v3/{base:09}.txfp.zst` | ~12 GB<br>~52 GB | Per-pack `CHALROAR` (`RoaringBitmap` 20 B `AccountId` postings) and `CHALTXFP` (12 B tx fingerprints) for bounded `account_tx` and recent tail scans. |
| **Live Manifests** | `manifest_v3.json`<br>`state_v3/manifest.json` | < 4 KB | Live sealed pack / validated ledger pointer (updated every 1,000 ledgers by active-active Bonneville `--tail` archivers) and available `CHALSTATE v1` checkpoints. |

### Optional 65 GB Local NVMe Hot-Tier (`LAKEHOUSE_LOCAL_DIR`)
Because the entire 13-year `state_v3/` archive (`109` `.cstate` checkpoints + `109` `.bloom.zst` filters) is only **65 GB** (vs. ~15 TB for Clio ScyllaDB), mirroring `state_v3/` onto a local NVMe volume (`LAKEHOUSE_LOCAL_DIR`) turns every **100% cold** historical state lookup into a **2–7 ms local `pread()`** (`~71 ms` end-to-end public HTTPS) while keeping all other layers on R2.

---

## Verified Live Benchmarks (vs. Ripple Clio & XRPLCluster)

Measured head-to-head over persistent HTTPS keep-alive across 2013 Genesis `#32,570` → 2026 `#108M+`:

- **Warm historical median (14 archival RPCs):** **`29.0 ms`** (300+ PoP Cloudflare edge cache) vs. XRPLCluster **`38.7 ms`**, Ripple S1 Clio **`182.8 ms`** (**6.3× faster**), Ripple S2 Clio **`187.1 ms`** (**6.5× faster**).
- **100% Cold historical state (`cache=MISS`):** **`71.6 ms`** public HTTPS (with 65 GB local NVMe hot-tier) / `265.1 ms` pure R2 vs. Ripple S2 Clio **`198.2 ms`**.
- **20-way concurrent archival burst (`p50 / p95`):** **`566 / 667 ms`** vs. Ripple S2 Clio **`1,086 / 1,125 ms`** (**1.9× faster**).
- **Clio Feature Parity Matrix:** **`29 / 29 (100.0%)`** across `ledger` (`transactions`, `expand`, `binary`), `ledger_entry` (raw `index` + typed shortcuts), `ledger_data`, unhinted `tx` (`CHALTXG1`), `account_info` (checkpoint + Bloom between-checkpoint), `account_lines`, `account_objects`, `account_offers`, `account_tx`, `account_currencies`, `account_channels`, `account_nfts`, `gateway_balances`, `book_offers`, and `amm_info`.

---

## CLI Usage

Set R2/S3 credentials (`R2_ENDPOINT`, `R2_BUCKET`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`) or pass `--local-dir <DIR>` for local staging.

```bash
# 1. Zero-trust mirror from https://archive.lukejudges.com (verifies LWR\0 + parent_hash locally)
challenger-archive --from-archive https://archive.lukejudges.com \
  --from 32570 --to 108800000 --pack-size 1000 --workers 10

# 2. Stream & verify directly from xrpla bundles into R2
challenger-archive --from-xrpla --from 32570 --to 108800000 \
  --dict ./xrpl-v1.zdict --zstd-level 6 --pack-size 1000 --workers 10

# 3. Continuous live tip tailer from your own Rust Bonneville hub -> R2 (seals every 1,000 ledgers)
challenger-archive --tail \
  --rpc http://127.0.0.1:5092 \
  --dict ./xrpl-v1.zdict \
  --state-dir /var/lib/challenger-archive/tail

# 4. Build 1M-ledger CHALSTATE v1 checkpoints (auto-resumes from state_v3/manifest.json)
challenger-archive --build-checkpoints \
  --dict ./xrpl-v1.zdict --from 32570 --to 108000000 --checkpoint-interval 1000000 --zstd-level 6

# 5. Reconstruct DirectoryNode.Indexes on existing CHALSTATE v1 checkpoints (zero ledger replay)
challenger-archive --repair-dir-indexes --from 32570 --to 108000000 --zstd-level 6

# 6. Build per-1M-ledger CHALBLOOM v1 account Bloom filters
challenger-archive --build-blooms --from 0 --to 108000000 --checkpoint-interval 1000000 --zstd-level 6

# 7. Build 256-shard CHALTXG1 global tx prefix index (requires ~70 GB scratch in --state-dir)
challenger-archive --build-tx-global --from 32000 --to 108820000 --state-dir ./txg-work

# 8. Train 112 KB XRPL zstd dictionary & verify random-access ledger reads
challenger-archive --train-dict ./xrpl-v1.zdict
challenger-archive --pack-size 1000 --binary --dict ./xrpl-v1.zdict --verify-read 32570

# 9. Stream cryptographically verified flat transaction rows as NDJSON/JSONL -> DuckDB/Parquet
challenger-archive export-jsonl --start 108000000 --end 108000999 --verify --out ./txs.jsonl
python3 crates/challenger-archive/scripts/lakehouse_to_parquet.py \
  --start 108000000 --end 108000999 --out ./txs.parquet
```

## Zero-Trust Cryptographic Verification

Every ingested ledger is verified independently before packing:
1. Canonical 118-byte binary header is reconstructed/checked against `SHA512Half("LWR\0" || header_118B) == ledger_hash`.
2. Sequential `parent_hash` continuity is enforced across every ledger in every pack.
3. When bootstrapping from `xrpla`, catalog, directory, segment, and section SHA-256 digests are verified end-to-end.
