//! The benchmark workloads W1..W6 and the workload-input preparation.
//! Every function returns a JSON object of measured values.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use xrpl_shamap::DecodedNode;

use crate::data::{logical_change_bytes, Change, Dataset};
use crate::engine::{Engine, NodeFormat};
use crate::metrics::{self, Latencies, Phase, ProcIo};
use crate::util::{hex_upper, Hash, Key, Rng};

// ------------------------------------------------------------------ inputs

pub const F_UNIFORM: &str = "keys-uniform.bin";
pub const F_HOT: &str = "keys-hot.bin";
pub const F_SUCC: &str = "succ.bin";
pub const F_NODEIDS: &str = "nodeids.bin";
pub const F_RECENT: &str = "recent.bin";

pub fn read_keys(path: &Path, max: usize) -> Result<Vec<Key>, String> {
    let b = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(b.as_chunks::<32>().0.iter().take(max).copied().collect())
}

/// (key, optional limit)
pub fn read_succ(path: &Path, max: usize) -> Result<Vec<(Key, Option<Key>)>, String> {
    let b = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(b.as_chunks::<65>()
        .0
        .iter()
        .take(max)
        .map(|c| {
            let k: Key = c[..32].try_into().expect("32");
            let l: Key = c[33..].try_into().expect("32");
            (k, (c[32] == 1).then_some(l))
        })
        .collect())
}

/// (depth, path)
pub fn read_node_ids(path: &Path, max: usize) -> Result<Vec<(u8, Key)>, String> {
    let b = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(b.as_chunks::<33>()
        .0
        .iter()
        .take(max)
        .map(|c| (c[0], c[1..].try_into().expect("32")))
        .collect())
}

/// Builds the workload inputs from the dataset, deterministically:
/// * `keys-uniform.bin`: reservoir sample of the keys that exist after the
///   replayed range (base-ledger keys not deleted by the diffs).
/// * `keys-hot.bin`: keys drawn from the replayed diffs, weighted by how many
///   ledgers changed them (only keys that still exist at the end).
/// * `succ.bin`: half uniformly random 256-bit positions without a limit,
///   half directory-style (an existing key with its low 64 bits zeroed, limit
///   = same prefix with the low 64 bits all ones), like `BookTip`.
/// * `nodeids.bin`: (depth 1..=6, existing key) pairs.
/// * `recent.bin`: (depth 1..=6, key changed in the last 100 ledgers) pairs;
///   the nodes on those paths were all created within the last 100 ledgers.
pub fn prepare(
    ds: &Dataset,
    out: &Path,
    ledgers: u32,
    reads: usize,
    seed: u64,
) -> Result<Value, String> {
    let e = |x: std::io::Error| x.to_string();
    fs::create_dir_all(out).map_err(e)?;
    let seqs = ds.available_diffs(ledgers);
    let latest = seqs.last().copied().unwrap_or(ds.base_seq);
    // Final value state of every key the diffs touch, and change counts.
    let mut last_state: BTreeMap<Key, (bool, u32, u32)> = BTreeMap::new(); // exists, changes, last seq
    for &seq in &seqs {
        for (k, v) in ds.read_diff(seq).map_err(e)? {
            let ent = last_state.entry(k).or_insert((false, 0, 0));
            ent.0 = v.is_some();
            ent.1 += 1;
            ent.2 = seq;
        }
    }
    let deleted: HashSet<Key> = last_state
        .iter()
        .filter(|(_, v)| !v.0)
        .map(|(k, _)| *k)
        .collect();

    // Uniform reservoir sample over the surviving base-ledger keys.
    let mut rng = Rng::new(seed);
    let mut sample: Vec<Key> = Vec::with_capacity(reads);
    let mut seen = 0u64;
    let mut total = 0u64;
    let mut r = ds.state_reader().map_err(e)?;
    while let Some((k, _)) = r.next_record().map_err(e)? {
        total += 1;
        if deleted.contains(&k) {
            continue;
        }
        seen += 1;
        if sample.len() < reads {
            sample.push(k);
        } else {
            let j = rng.below(seen);
            if (j as usize) < reads {
                sample[j as usize] = k;
            }
        }
    }
    if sample.is_empty() {
        return Err("dataset has no keys".to_owned());
    }
    rng.shuffle(&mut sample);
    let mut uniform = Vec::with_capacity(reads * 32);
    for i in 0..reads {
        uniform.extend_from_slice(&sample[i % sample.len()]);
    }
    fs::write(out.join(F_UNIFORM), &uniform).map_err(e)?;

    // Hot keys: one entry per (key, ledger that changed it), surviving keys only.
    let mut occurrences: Vec<Key> = Vec::new();
    for (k, (exists, changes, _)) in &last_state {
        if *exists {
            for _ in 0..*changes {
                occurrences.push(*k);
            }
        }
    }
    let hot_distinct = last_state.values().filter(|v| v.0).count();
    let mut hot = Vec::with_capacity(reads * 32);
    if occurrences.is_empty() {
        hot.extend_from_slice(&uniform);
    } else {
        for _ in 0..reads {
            hot.extend_from_slice(&occurrences[rng.below(occurrences.len() as u64) as usize]);
        }
    }
    fs::write(out.join(F_HOT), &hot).map_err(e)?;

    // Successor queries.
    let n_succ = 100_000usize;
    let mut succ = Vec::with_capacity(n_succ * 65);
    for i in 0..n_succ {
        if i % 2 == 0 {
            succ.extend_from_slice(&rng.key());
            succ.push(0);
            succ.extend_from_slice(&[0u8; 32]);
        } else {
            let mut k = sample[rng.below(sample.len() as u64) as usize];
            k[24..].fill(0);
            let mut l = k;
            l[24..].fill(0xFF);
            succ.extend_from_slice(&k);
            succ.push(1);
            succ.extend_from_slice(&l);
        }
    }
    fs::write(out.join(F_SUCC), &succ).map_err(e)?;

    // Node IDs for peer serving.
    let n_ids = 20_000usize;
    let mut ids = Vec::with_capacity(n_ids * 33);
    for _ in 0..n_ids {
        ids.push(1 + rng.below(6) as u8);
        ids.extend_from_slice(&sample[rng.below(sample.len() as u64) as usize]);
    }
    fs::write(out.join(F_NODEIDS), &ids).map_err(e)?;

    // Paths of keys changed in the last 100 ledgers (and still existing).
    let cutoff = latest.saturating_sub(100);
    let recent_keys: Vec<Key> = last_state
        .iter()
        .filter(|(_, v)| v.0 && v.2 > cutoff)
        .map(|(k, _)| *k)
        .collect();
    let mut recent = Vec::new();
    if !recent_keys.is_empty() {
        for _ in 0..(n_ids * 2) {
            recent.push(1 + rng.below(6) as u8);
            recent.extend_from_slice(&recent_keys[rng.below(recent_keys.len() as u64) as usize]);
        }
    }
    fs::write(out.join(F_RECENT), &recent).map_err(e)?;

    let v = json!({
        "base_seq": ds.base_seq,
        "latest_seq": latest,
        "ledgers": seqs.len(),
        "state_objects": total,
        "surviving_base_keys": seen,
        "keys_touched_by_diffs": last_state.len(),
        "keys_deleted_by_diffs": deleted.len(),
        "hot_distinct_keys": hot_distinct,
        "hot_occurrences": occurrences.len(),
        "recent_keys_last_100_ledgers": recent_keys.len(),
        "uniform_reads": reads,
        "succ_queries": n_succ,
        "node_id_requests": n_ids,
        "seed": seed,
    });
    fs::write(
        out.join("prep.json"),
        serde_json::to_vec_pretty(&v).expect("json"),
    )
    .map_err(e)?;
    Ok(v)
}

// ---------------------------------------------------------------- W1 load

pub fn bulk_load(
    engine: &mut Box<dyn Engine>,
    ds: &Dataset,
    limit: u64,
    verify: bool,
) -> Result<Value, String> {
    let header = ds.header_raw(ds.base_seq).ok_or("no base header")?.to_vec();
    let expected = ds.account_hash(ds.base_seq).ok_or("no base header")?;
    let reader = ds.state_reader().map_err(|e| e.to_string())?;
    let iter: Box<dyn Iterator<Item = (Key, Vec<u8>)> + Send> = if limit > 0 {
        Box::new(reader.take(limit as usize))
    } else {
        Box::new(reader)
    };
    let phase = Phase::start();
    let (root, counters) = engine.bulk_load(ds.base_seq, &header, iter)?;
    let load = phase.json();
    let t = Instant::now();
    engine.sync()?;
    let sync_secs = t.elapsed().as_secs_f64();
    let after_sync = phase.io();
    let t = Instant::now();
    engine.settle()?;
    let settle_secs = t.elapsed().as_secs_f64();
    let total = phase.json();
    let objects = counters["objects"].as_u64().unwrap_or(0);
    let wall = load["wall_secs"].as_f64().unwrap_or(0.0);
    let ok = root == expected;
    Ok(json!({
        "workload": "W1_bulk_load",
        "seq": ds.base_seq,
        "objects": objects,
        "object_bytes": counters["object_bytes"],
        "load_wall_secs": wall,
        "objects_per_sec": if wall > 0.0 { objects as f64 / wall } else { 0.0 },
        "final_sync_secs": sync_secs,
        "settle_secs": settle_secs,
        "load": load,
        "device_write_bytes_after_sync": after_sync.write_bytes,
        "total_including_sync_and_settle": total,
        "root": hex_upper(&root),
        "expected_account_hash": hex_upper(&expected),
        "root_matches_account_hash": ok,
        "verification": if !verify { "skipped (--no-verify)" } else if ok { "ok" } else { "FAILED" },
        "counters": counters,
    }))
}

// -------------------------------------------------------------- W2 replay

pub struct ReplayOpts {
    pub ledgers: u32,
    pub verify: bool,
    /// Smoke tests on a state prefix: drop deletes of keys that are absent.
    pub lenient: bool,
}

pub fn replay(
    engine: &mut Box<dyn Engine>,
    ds: &Dataset,
    db_dir: &Path,
    o: &ReplayOpts,
) -> Result<Value, String> {
    let start_seq = engine.latest_seq();
    let seqs: Vec<u32> = ds
        .available_diffs(u32::MAX)
        .into_iter()
        .filter(|s| *s > start_seq)
        .take(o.ledgers as usize)
        .collect();
    if seqs.first().is_some_and(|s| *s != start_seq + 1) {
        return Err(format!(
            "store is at ledger {start_seq}, next diff is {}",
            seqs[0]
        ));
    }
    // Read every diff up front so file reads are not inside the timed loop.
    let mut diffs: Vec<(u32, Vec<u8>, Vec<Change>, Hash)> = Vec::with_capacity(seqs.len());
    for &seq in &seqs {
        let hdr = ds.header_raw(seq).ok_or("missing header")?.to_vec();
        let want = ds.account_hash(seq).ok_or("missing header")?;
        diffs.push((
            seq,
            hdr,
            ds.read_diff(seq).map_err(|e| e.to_string())?,
            want,
        ));
    }
    let (disk0, _) = metrics::dir_bytes(db_dir);
    let mut lat = Latencies::with_capacity(diffs.len());
    let mut per_ledger_dev: Vec<u64> = Vec::with_capacity(diffs.len());
    let mut logical = 0u64;
    let mut changed = 0u64;
    let mut verified = 0u32;
    let mut mismatch: Option<Value> = None;
    let mut dropped_deletes = 0u64;
    let mut apply_secs = 0.0f64;
    let phase = Phase::start();
    let mut io_prev = ProcIo::now();
    for (seq, hdr, changes, want) in &mut diffs {
        if o.lenient {
            let before = changes.len();
            let mut keep = Vec::with_capacity(before);
            for (k, v) in changes.drain(..) {
                if v.is_some() || engine.get(&k)?.is_some() {
                    keep.push((k, v));
                }
            }
            dropped_deletes += (before - keep.len()) as u64;
            *changes = keep;
            io_prev = ProcIo::now();
        }
        logical += logical_change_bytes(changes);
        changed += changes.len() as u64;
        let t = Instant::now();
        let root = engine.apply_ledger(*seq, hdr, changes)?;
        let d = t.elapsed();
        apply_secs += d.as_secs_f64();
        lat.push(d);
        let io_now = ProcIo::now();
        per_ledger_dev.push(io_now.write_bytes - io_prev.write_bytes);
        io_prev = io_now;
        if o.verify {
            if root != *want {
                mismatch = Some(json!({
                    "seq": *seq,
                    "got": hex_upper(&root),
                    "expected_account_hash": hex_upper(want),
                }));
                break;
            }
            verified += 1;
        }
    }
    let applied = lat.ns.len() as u64;
    let loop_m = phase.json();
    let loop_io = phase.io();
    let t = Instant::now();
    engine.sync()?;
    let sync_secs = t.elapsed().as_secs_f64();
    let sync_io = phase.io();
    let t = Instant::now();
    engine.settle()?;
    let settle_secs = t.elapsed().as_secs_f64();
    let settle_io = phase.io();
    // Flat engine: if the replayed range did not end on a checkpoint, write
    // one now and report its cost separately (restart depends on it).
    let t = Instant::now();
    let wrote_checkpoint = engine.checkpoint()?;
    let checkpoint_secs = t.elapsed().as_secs_f64();
    let checkpoint_io = phase.io();
    let (disk1, _) = metrics::dir_bytes(db_dir);
    per_ledger_dev.sort_unstable();
    let pct = |p: f64| -> u64 {
        if per_ledger_dev.is_empty() {
            0
        } else {
            per_ledger_dev[((per_ledger_dev.len() as f64 - 1.0) * p).round() as usize]
        }
    };
    let amp = |dev: u64| -> f64 {
        if logical > 0 {
            dev as f64 / logical as f64
        } else {
            0.0
        }
    };
    let n = applied.max(1) as f64;
    let mut latency = lat.summary();
    latency["note"] = json!("microseconds per ledger (apply_ledger call, one batch)");
    Ok(json!({
        "workload": "W2_replay",
        "first_seq": seqs.first(),
        "last_seq_applied": engine.latest_seq(),
        "ledgers_requested": o.ledgers,
        "ledgers_available": seqs.len(),
        "ledgers_applied": applied,
        "ledgers_verified": verified,
        "verification": if !o.verify { "skipped (--no-verify)".to_owned() }
            else if mismatch.is_some() { "FAILED".to_owned() }
            else { format!("ok: {verified} of {applied} roots equal account_hash") },
        "first_mismatch": mismatch,
        "dropped_deletes_of_absent_keys": dropped_deletes,
        "objects_changed": changed,
        "logical_changed_bytes": logical,
        "apply_total_secs": apply_secs,
        "ledgers_per_sec": if apply_secs > 0.0 { applied as f64 / apply_secs } else { 0.0 },
        "per_ledger_latency": latency,
        "loop": loop_m,
        "final_sync_secs": sync_secs,
        "settle_secs": settle_secs,
        "device_write_bytes_loop": loop_io.write_bytes,
        "device_write_bytes_incl_final_sync": sync_io.write_bytes,
        "device_write_bytes_incl_settle": settle_io.write_bytes,
        "explicit_checkpoint_after_replay": {
            "written": wrote_checkpoint,
            "secs": checkpoint_secs,
            "device_write_bytes": checkpoint_io.write_bytes - settle_io.write_bytes,
        },
        "device_write_bytes_per_ledger_mean_loop": loop_io.write_bytes as f64 / n,
        "device_write_bytes_per_ledger_mean_incl_final_sync": sync_io.write_bytes as f64 / n,
        "device_write_bytes_per_ledger_mean_incl_settle": settle_io.write_bytes as f64 / n,
        "device_write_bytes_per_ledger_p50": pct(0.5),
        "device_write_bytes_per_ledger_p99": pct(0.99),
        "device_write_bytes_per_ledger_max": pct(1.0),
        "write_amplification_loop": amp(loop_io.write_bytes),
        "write_amplification_incl_final_sync": amp(sync_io.write_bytes),
        "write_amplification_incl_settle": amp(settle_io.write_bytes),
        "disk_bytes_before": disk0,
        "disk_bytes_after": disk1,
        "disk_growth_bytes": disk1 as i64 - disk0 as i64,
        "disk_growth_bytes_per_ledger": (disk1 as f64 - disk0 as f64) / n,
    }))
}

// ---------------------------------------------------------- timed op loops

/// Runs `op(i)` for i in 0..n on `threads` threads (disjoint contiguous
/// slices), recording a latency per op. Stops early after `max_secs` (0 = no
/// limit). Returns the pass summary.
fn timed_pass<F>(n: usize, threads: usize, max_secs: f64, op: F) -> Result<Value, String>
where
    F: Fn(usize) -> Result<(bool, u64), String> + Sync,
{
    let threads = threads.max(1);
    let stop = AtomicBool::new(false);
    let found = AtomicU64::new(0);
    let checksum = AtomicU64::new(0);
    let failed: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let deadline = (max_secs > 0.0).then(|| Instant::now() + Duration::from_secs_f64(max_secs));
    let phase = Phase::start();
    let per = n.div_ceil(threads);
    let mut all = Latencies::with_capacity(n);
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for t in 0..threads {
            let (lo, hi) = ((t * per).min(n), ((t + 1) * per).min(n));
            let (op, stop, found, checksum, failed) = (&op, &stop, &found, &checksum, &failed);
            handles.push(scope.spawn(move || {
                let mut lat = Latencies::with_capacity(hi - lo);
                let (mut f, mut c) = (0u64, 0u64);
                for i in lo..hi {
                    if i % 64 == 0 {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        if deadline.is_some_and(|d| Instant::now() >= d) {
                            stop.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                    let t0 = Instant::now();
                    let r = op(i);
                    lat.push(t0.elapsed());
                    match r {
                        Ok((hit, sum)) => {
                            f += hit as u64;
                            c = c.wrapping_add(sum);
                        }
                        Err(e) => {
                            *failed.lock().expect("lock") = Some(e);
                            stop.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }
                found.fetch_add(f, Ordering::Relaxed);
                checksum.fetch_add(c, Ordering::Relaxed);
                lat
            }));
        }
        for h in handles {
            all.merge(h.join().expect("worker panicked"));
        }
    });
    if let Some(e) = failed.into_inner().expect("lock") {
        return Err(e);
    }
    let mut m = phase.json();
    let done = all.ns.len();
    let wall = m["wall_secs"].as_f64().unwrap_or(0.0);
    m["requested"] = json!(n);
    m["completed"] = json!(done);
    m["stopped_by_time_limit"] = json!(done < n);
    m["threads"] = json!(threads);
    m["found"] = json!(found.load(Ordering::Relaxed));
    m["result_checksum"] = json!(format!("{:016X}", checksum.load(Ordering::Relaxed)));
    m["ops_per_sec"] = json!(if wall > 0.0 { done as f64 / wall } else { 0.0 });
    m["latency"] = all.summary();
    Ok(m)
}

/// Cheap order-independent fingerprint of a result, so engines can be
/// compared without hashing inside the timed loop.
#[inline]
fn fingerprint(b: &[u8]) -> u64 {
    let mut x = b.len() as u64;
    if b.len() >= 8 {
        x = x
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(u64::from_le_bytes(b[..8].try_into().expect("8")))
            .rotate_left(17)
            .wrapping_add(u64::from_le_bytes(b[b.len() - 8..].try_into().expect("8")));
    }
    x
}

// ----------------------------------------------------------- W3 point reads

pub fn point_reads(
    engine: &dyn Engine,
    keys: &[Key],
    threads: usize,
    passes: u32,
    max_secs: f64,
) -> Result<Value, String> {
    let mut out = Vec::new();
    for pass in 0..passes {
        let mut m = timed_pass(keys.len(), threads, max_secs, |i| {
            let v = engine.get(&keys[i])?;
            Ok(match v {
                Some(b) => (true, fingerprint(&b)),
                None => (false, 0),
            })
        })?;
        m["pass"] = json!(pass + 1);
        m["engine_stats_after"] = engine.stats();
        m["rss_bytes_after"] = json!(metrics::rss_bytes());
        out.push(m);
    }
    Ok(json!({ "workload": "W3_point_reads", "threads": threads, "passes": out }))
}

// ---------------------------------------------------------- W4 successors

pub fn succ_scans(
    engine: &dyn Engine,
    queries: &[(Key, Option<Key>)],
    threads: usize,
    passes: u32,
    max_secs: f64,
) -> Result<Value, String> {
    let mut out = Vec::new();
    for pass in 0..passes {
        let mut m = timed_pass(queries.len(), threads, max_secs, |i| {
            let (k, l) = &queries[i];
            Ok(match engine.succ(k, l.as_ref())? {
                Some(s) => (true, fingerprint(&s)),
                None => (false, 0),
            })
        })?;
        m["pass"] = json!(pass + 1);
        out.push(m);
    }
    Ok(json!({ "workload": "W4_succ", "threads": threads, "passes": out }))
}

// -------------------------------------------------------- W5 peer serving

/// Hash of a node as served, whatever format the engine answers in.
pub fn served_node_hash(bytes: &[u8], format: NodeFormat) -> Result<Hash, String> {
    match format {
        NodeFormat::Wire => DecodedNode::from_wire_bytes(bytes),
        NodeFormat::Prefixed => DecodedNode::from_prefixed_bytes(bytes),
    }
    .map(|d| d.hash())
    .map_err(|e| e.to_string())
}

/// Resolves (depth, key) paths at the latest ledger into node hashes.
pub fn resolve_recent_hashes(
    engine: &dyn Engine,
    ids: &[(u8, Key)],
    want: usize,
) -> Result<Vec<Hash>, String> {
    let seq = engine.latest_seq();
    let mut out = Vec::with_capacity(want);
    for (depth, key) in ids {
        if out.len() >= want {
            break;
        }
        if let Some(w) = engine.node_by_id(seq, *depth, key)? {
            out.push(served_node_hash(&w, NodeFormat::Wire)?);
        }
    }
    Ok(out)
}

pub fn peer_serving(
    engine: &dyn Engine,
    ids: &[(u8, Key)],
    recent: &[(u8, Key)],
    back: u32,
    max_secs: f64,
) -> Result<Value, String> {
    let latest = engine.latest_seq();
    let old = latest.saturating_sub(back);
    let hashes = resolve_recent_hashes(engine, recent, ids.len())?;
    let by_id = |seq: u32| -> Result<Value, String> {
        let mut m = timed_pass(ids.len(), 1, max_secs, |i| {
            let (d, k) = &ids[i];
            Ok(match engine.node_by_id(seq, *d, k)? {
                Some(b) => (true, fingerprint(&b)),
                None => (false, 0),
            })
        })?;
        m["seq"] = json!(seq);
        Ok(m)
    };
    let at_latest = by_id(latest)?;
    let at_old = if engine.root_at(old).is_some() && old != latest {
        by_id(old)?
    } else {
        json!({ "skipped": format!("ledger {old} is not retained") })
    };
    let format = engine.node_by_hash_format();
    let by_hash = timed_pass(hashes.len(), 1, max_secs, |i| {
        Ok(match engine.node_by_hash(&hashes[i])? {
            Some(b) => (true, b.len() as u64),
            None => (false, 0),
        })
    })?;
    // Untimed correctness pass: every by-hash answer must hash to the request.
    let mut wrong = 0u64;
    let mut missing = 0u64;
    for h in &hashes {
        match engine.node_by_hash(h)? {
            Some(b) => {
                if served_node_hash(&b, format)? != *h {
                    wrong += 1;
                }
            }
            None => missing += 1,
        }
    }
    Ok(json!({
        "workload": "W5_peer_serving",
        "latest_seq": latest,
        "older_seq": old,
        "node_by_id_latest": at_latest,
        "node_by_id_older": at_old,
        "by_hash_requests": hashes.len(),
        "by_hash": by_hash,
        "by_hash_format": format!("{format:?}"),
        "by_hash_missing": missing,
        "by_hash_wrong_content": wrong,
    }))
}

// ----------------------------------------------------- result digests

fn digest_hex(h: Sha512) -> String {
    hex_upper(&h.finalize()[..16])
}

/// Untimed: SHA-512 digests over the answers of each workload, to check that
/// all engines return byte-identical results.
pub fn result_digests(
    engine: &dyn Engine,
    uniform: &[Key],
    hot: &[Key],
    succ: &[(Key, Option<Key>)],
    ids: &[(u8, Key)],
    recent: &[(u8, Key)],
    back: u32,
) -> Result<Value, String> {
    let get_digest = |keys: &[Key]| -> Result<(String, u64), String> {
        let mut h = Sha512::new();
        let mut found = 0u64;
        for k in keys {
            match engine.get(k)? {
                Some(v) => {
                    found += 1;
                    h.update((v.len() as u32).to_le_bytes());
                    h.update(&v);
                }
                None => h.update([0xFFu8; 4]),
            }
        }
        Ok((digest_hex(h), found))
    };
    let (du, fu) = get_digest(uniform)?;
    let (dh, fh) = get_digest(hot)?;
    let mut hs = Sha512::new();
    let mut fs_ = 0u64;
    for (k, l) in succ {
        match engine.succ(k, l.as_ref())? {
            Some(s) => {
                fs_ += 1;
                hs.update(s);
            }
            None => hs.update([0u8; 1]),
        }
    }
    let latest = engine.latest_seq();
    let id_digest = |seq: u32| -> Result<(String, u64), String> {
        let mut h = Sha512::new();
        let mut found = 0u64;
        for (d, k) in ids {
            match engine.node_by_id(seq, *d, k)? {
                Some(w) => {
                    found += 1;
                    h.update((w.len() as u32).to_le_bytes());
                    h.update(&w);
                }
                None => h.update([0xFFu8; 4]),
            }
        }
        Ok((digest_hex(h), found))
    };
    let (dl, fl) = id_digest(latest)?;
    let old = latest.saturating_sub(back);
    let older = if engine.root_at(old).is_some() {
        let (d, f) = id_digest(old)?;
        json!({ "seq": old, "digest": d, "found": f })
    } else {
        json!({ "seq": old, "skipped": "not retained" })
    };
    let hashes = resolve_recent_hashes(engine, recent, ids.len())?;
    let mut hh = Sha512::new();
    let mut fb = 0u64;
    let format = engine.node_by_hash_format();
    for h in &hashes {
        match engine.node_by_hash(h)? {
            Some(b) => {
                fb += 1;
                hh.update(served_node_hash(&b, format)?);
            }
            None => hh.update([0u8; 1]),
        }
    }
    let mut hreq = Sha512::new();
    for h in &hashes {
        hreq.update(h);
    }
    Ok(json!({
        "workload": "result_digests",
        "latest_seq": latest,
        "root": hex_upper(&engine.root()),
        "get_uniform": { "n": uniform.len(), "found": fu, "digest": du },
        "get_hot": { "n": hot.len(), "found": fh, "digest": dh },
        "succ": { "n": succ.len(), "found": fs_, "digest": digest_hex(hs) },
        "node_by_id_latest": { "n": ids.len(), "found": fl, "digest": dl },
        "node_by_id_older": older,
        "by_hash": { "n": hashes.len(), "found": fb, "requested_digest": digest_hex(hreq), "answered_digest": digest_hex(hh) },
    }))
}
