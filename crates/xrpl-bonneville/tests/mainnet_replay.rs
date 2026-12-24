//! Replay of real XRP Ledger mainnet state.
//!
//! Runs only when `XRPL_BENCH_DATA` points at a dataset directory that holds a
//! `READY` marker; otherwise it prints a skip message and passes. Layout:
//!
//! ```text
//! state.bin     all state objects of the base ledger, ascending by key:
//!               [key 32][len u32 LE][blob]
//! headers.tsv   seq <TAB> raw 118-byte ledger header in hex (one line per ledger)
//! diffs/<seq>.bin   objects changed by ledger <seq>, same record format, len 0 = deleted
//! ```
//!
//! The test bulk-loads `state.bin`, checks the root against the base header's
//! `account_hash`, then applies every available diff in order and checks every
//! root against that ledger's `account_hash`.
//!
//! ```text
//! XRPL_BENCH_DATA=/path/to/dataset cargo test -p xrpl-bonneville --release \
//!     --test mainnet_replay -- --nocapture
//! ```
//!
//! Optional: `XRPL_BENCH_STORE` (where to put the store; default: temp dir),
//! `XRPL_BENCH_MAX_LEDGERS`, `XRPL_BENCH_KEEP=1` (do not delete the store),
//! `XRPL_BENCH_DEEP=1` (re-read and re-hash every object at the end),
//! `XRPL_BENCH_RESULT` (also append the report lines to this file).

mod common;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use common::*;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use xrpl_bonneville::{FlatState, FlatStateConfig, FlatStateError, Hash, Key, NodeId, SyncMode};
use xrpl_shamap::{DecodedNode, LedgerHeader, SHAMap, SHAMapKind};

/// Streaming reader of `[key 32][len u32 LE][blob]` records.
struct Records<R: Read> {
    r: R,
    path: PathBuf,
    pub count: u64,
    pub bytes: u64,
}

impl Records<BufReader<File>> {
    fn open(path: &Path) -> Self {
        let file = File::open(path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
        Self {
            r: BufReader::with_capacity(8 << 20, file),
            path: path.to_path_buf(),
            count: 0,
            bytes: 0,
        }
    }
}

impl<R: Read> Iterator for Records<R> {
    type Item = (Key, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        let mut head = [0u8; 36];
        // A clean end of file is only allowed on a record boundary.
        let mut got = 0;
        while got < head.len() {
            match self.r.read(&mut head[got..]) {
                Ok(0) if got == 0 => return None,
                Ok(0) => panic!("{}: truncated record header", self.path.display()),
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => panic!("{}: {e}", self.path.display()),
            }
        }
        let key: Key = head[..32].try_into().unwrap();
        let len = u32::from_le_bytes(head[32..36].try_into().unwrap()) as usize;
        let mut blob = vec![0u8; len];
        self.r
            .read_exact(&mut blob)
            .unwrap_or_else(|e| panic!("{}: truncated record body: {e}", self.path.display()));
        self.count += 1;
        self.bytes += len as u64;
        Some((key, blob))
    }
}

fn read_headers(path: &Path) -> BTreeMap<u32, Vec<u8>> {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut out = BTreeMap::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (seq, hex_raw) = line.split_once('\t').expect("seq<TAB>hex");
        let seq: u32 = seq.trim().parse().expect("ledger sequence");
        let raw = hex::decode(hex_raw.trim()).expect("hex header");
        let parsed = LedgerHeader::decode_raw(&raw, false).expect("118-byte raw ledger header");
        assert_eq!(parsed.ledger_seq, seq, "header sequence in headers.tsv");
        out.insert(seq, raw);
    }
    out
}

fn account_hash(raw: &[u8]) -> Hash {
    LedgerHeader::decode_raw(raw, false).unwrap().account_hash
}

struct Report {
    lines: Vec<String>,
}

impl Report {
    fn line(&mut self, s: String) {
        eprintln!("[mainnet_replay] {s}");
        self.lines.push(s);
    }
}

fn stats_line(fs: &FlatState) -> String {
    let s = fs.stats();
    let d = fs.detail();
    format!(
        "objects={} inner_nodes={} tree_ram_bytes={} index_ram_bytes={} disk_bytes={} live_bytes={} \
         retained_ledgers={} segments={} log_bytes={} journal_bytes={} checkpoint_bytes={} \
         arena_leaf_entries={} arena_inner_nodes={} hash_index_entries={}",
        s.objects,
        s.inner_nodes,
        s.tree_ram_bytes,
        s.index_ram_bytes,
        s.disk_bytes,
        s.live_bytes,
        s.retained_ledgers,
        d.segments,
        d.log_bytes,
        d.journal_bytes,
        d.checkpoint_bytes,
        d.arena_leaf_entries,
        d.arena_inner_nodes,
        d.hash_index_entries
    )
}

fn hex32(h: &Hash) -> String {
    hex::encode_upper(h)
}

/// Walks from the root towards `key` through `node_by_id`, checking each wire
/// node against the hash its parent holds. Returns the depth of the leaf.
fn check_path_by_id(fs: &FlatState, seq: u32, root: Hash, key: &Key, blob: &[u8]) -> u8 {
    let mut want = root;
    for depth in 0..=64u8 {
        let id = NodeId::new(depth, key);
        let wire = fs.node_by_id(seq, &id).unwrap().expect("node on the path");
        match DecodedNode::from_wire_bytes_strict(&wire).expect("strict wire decode") {
            DecodedNode::Inner { child_hashes, hash } => {
                assert_eq!(hash, want);
                let nibble = if depth % 2 == 0 {
                    key[usize::from(depth / 2)] >> 4
                } else {
                    key[usize::from(depth / 2)] & 0x0F
                };
                want = child_hashes[usize::from(nibble)];
                assert_ne!(want, [0u8; 32]);
            }
            DecodedNode::InnerV2 { .. } => {
                panic!("unexpected v2 INR\\0 inner node in v1 wire path");
            }
            DecodedNode::Leaf {
                key: k, data, hash, ..
            } => {
                assert_eq!(hash, want);
                assert_eq!(&k, key);
                assert_eq!(data, blob);
                return depth;
            }
        }
    }
    panic!("no leaf found on the path");
}

/// Runs the whole check against `dataset`, storing into `store_dir`.
/// Returns the number of replayed ledgers that were verified.
fn run_replay(
    dataset: &Path,
    store_dir: &Path,
    max_ledgers: usize,
    deep: bool,
    report: &mut Report,
) -> usize {
    let headers = read_headers(&dataset.join("headers.tsv"));
    let base_seq = *headers.keys().next().expect("headers.tsv is empty");
    let base_header = &headers[&base_seq];
    let expected_base = account_hash(base_header);
    report.line(format!(
        "dataset={} base_seq={base_seq} headers={}",
        dataset.display(),
        headers.len()
    ));

    let mut cfg = FlatStateConfig::new(store_dir);
    cfg.sync = SyncMode::Never;
    let mut fs = FlatState::create(cfg.clone()).expect("create store");

    // ---- bulk load ---------------------------------------------------------
    let mut records = Records::open(&dataset.join("state.bin"));
    let t = Instant::now();
    let root = match fs.bulk_load(base_seq, base_header, &mut records) {
        Ok(root) => root,
        Err(FlatStateError::RootMismatch {
            expected, actual, ..
        }) => panic!(
            "BASE LEDGER ROOT MISMATCH at {base_seq}: header account_hash {} computed {}",
            hex32(&expected),
            hex32(&actual)
        ),
        Err(e) => panic!("bulk_load failed: {e}"),
    };
    let secs = t.elapsed().as_secs_f64();
    assert_eq!(root, expected_base, "bulk_load root vs header account_hash");
    assert_eq!(fs.root_hash(), expected_base);
    assert_eq!(fs.latest_seq(), base_seq);
    assert_eq!(fs.stats().objects, records.count);
    report.line(format!(
        "bulk_load: objects={} blob_bytes={} seconds={secs:.2} objects_per_sec={:.0} root={} == account_hash: OK",
        records.count,
        records.bytes,
        records.count as f64 / secs,
        hex32(&root)
    ));
    report.line(format!("after bulk_load: {}", stats_line(&fs)));

    // ---- replay ------------------------------------------------------------
    let mut verified = 0usize;
    let mut changes_total = 0u64;
    let mut apply_secs = 0f64;
    let mut slowest = (0u32, 0f64);
    let mut last_changes: Vec<(Key, Option<Vec<u8>>)> = Vec::new();
    let hold_snapshot = std::env::var("XRPL_BENCH_HOLD_SNAPSHOT")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut held_snap = if hold_snapshot { fs.snapshot() } else { None };
    let mut seq = base_seq + 1;
    let replay_start = Instant::now();
    while verified < max_ledgers {
        let diff_path = dataset.join("diffs").join(format!("{seq}.bin"));
        let (Some(header), true) = (headers.get(&seq), diff_path.exists()) else {
            break;
        };
        let changes: Vec<(Key, Option<Vec<u8>>)> = Records::open(&diff_path)
            .map(|(k, v)| (k, if v.is_empty() { None } else { Some(v) }))
            .collect();
        let expected = account_hash(header);
        let t = Instant::now();
        let root = match fs.apply_ledger(seq, header, &changes) {
            Ok(root) => root,
            Err(FlatStateError::RootMismatch {
                expected, actual, ..
            }) => panic!(
                "FIRST MISMATCH at ledger {seq} after {verified} verified ledgers: \
                 header account_hash {} computed {}",
                hex32(&expected),
                hex32(&actual)
            ),
            Err(e) => panic!("apply_ledger({seq}) failed after {verified} verified ledgers: {e}"),
        };
        if hold_snapshot {
            held_snap = fs.snapshot();
        }
        let dt = t.elapsed().as_secs_f64();
        assert_eq!(root, expected, "ledger {seq} root vs header account_hash");
        apply_secs += dt;
        if dt > slowest.1 {
            slowest = (seq, dt);
        }
        changes_total += changes.len() as u64;
        verified += 1;
        last_changes = changes;
        seq += 1;
    }
    drop(held_snap);
    let last_seq = seq - 1;
    report.line(format!(
        "replay: ledgers_verified={verified} first={} last={last_seq} changes={changes_total} \
         apply_seconds={apply_secs:.3} mean_ms_per_ledger={:.3} slowest_ledger={} slowest_ms={:.1} \
         wall_seconds_incl_reading_diffs={:.2}",
        base_seq + 1,
        if verified > 0 {
            apply_secs * 1000.0 / verified as f64
        } else {
            0.0
        },
        slowest.0,
        slowest.1 * 1000.0,
        replay_start.elapsed().as_secs_f64()
    ));
    report.line(format!("after replay: {}", stats_line(&fs)));

    // ---- reads against the last diff ----------------------------------------
    let tip_root = fs.root_hash();
    let mut rng = StdRng::seed_from_u64(1);
    let mut checked_paths = 0;
    for (key, value) in &last_changes {
        assert_eq!(&fs.get(key).unwrap(), value, "get() after the last ledger");
        if let Some(blob) = value {
            if checked_paths < 200 {
                check_path_by_id(&fs, last_seq, tip_root, key, blob);
                checked_paths += 1;
            }
            // The previous ledger is retained and readable too.
            if verified > 0 {
                assert!(fs.root_at(last_seq - 1).is_some());
                let _ = fs.get_at(last_seq - 1, key).unwrap();
            }
            // The successor of the key just below is the key itself.
            let mut below = *key;
            for b in below.iter_mut().rev() {
                let (v, borrow) = b.overflowing_sub(1);
                *b = v;
                if !borrow {
                    break;
                }
            }
            assert_eq!(fs.succ(&below, None), Some(*key));
        }
    }
    for _ in 0..1000 {
        let probe = random_key(&mut rng);
        if let Some(next) = fs.succ(&probe, None) {
            assert!(next > probe);
            assert!(fs.get(&next).unwrap().is_some());
            assert_eq!(fs.succ(&probe, Some(&next)), None);
        }
    }
    let root_wire = fs
        .node_by_id(last_seq, &NodeId::root())
        .unwrap()
        .expect("root node");
    assert_eq!(
        DecodedNode::from_wire_bytes(&root_wire).unwrap().hash(),
        tip_root
    );
    assert_eq!(
        fs.node_by_hash(&tip_root).unwrap().as_deref(),
        Some(root_wire.as_slice()),
        "root served by hash"
    );
    report.line(format!(
        "reads: {} keys of the last ledger read back, {checked_paths} root-to-leaf paths checked by node id, 1000 random succ() probes: OK",
        last_changes.len()
    ));

    // ---- restart -------------------------------------------------------------
    let retained = fs.stats().retained_ledgers;
    drop(fs);
    let t = Instant::now();
    let fs = FlatState::open(cfg).expect("reopen");
    let open_secs = t.elapsed().as_secs_f64();
    assert_eq!(fs.latest_seq(), last_seq);
    assert_eq!(fs.root_hash(), tip_root);
    let rr = fs.recovery_report().clone();
    assert!(!rr.rebuilt_from_log);
    assert_eq!(rr.discarded_ledgers, 0);
    assert_eq!(fs.stats().retained_ledgers, retained);
    for (key, value) in last_changes.iter().take(500) {
        assert_eq!(&fs.get(key).unwrap(), value);
    }
    report.line(format!(
        "restart: open_seconds={open_secs:.2} checkpoint_seq={:?} replayed_ledgers={} root OK, retained_ledgers={}",
        rr.checkpoint_seq,
        rr.replayed_ledgers,
        fs.stats().retained_ledgers
    ));

    if deep {
        let t = Instant::now();
        let v = fs.verify_ledger(last_seq).expect("deep verification");
        report.line(format!(
            "deep verify of ledger {last_seq}: objects={} inner_nodes={} seconds={:.1}: OK",
            v.objects,
            v.inner_nodes,
            t.elapsed().as_secs_f64()
        ));
    }
    verified
}

#[test]
fn mainnet_replay() {
    let Some(dataset) = std::env::var_os("XRPL_BENCH_DATA").map(PathBuf::from) else {
        eprintln!("[mainnet_replay] SKIPPED: XRPL_BENCH_DATA is not set");
        return;
    };
    if !dataset.join("READY").exists() {
        eprintln!(
            "[mainnet_replay] SKIPPED: {} has no READY marker (dataset incomplete)",
            dataset.display()
        );
        return;
    }
    let max_ledgers = std::env::var("XRPL_BENCH_MAX_LEDGERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(usize::MAX);
    let deep = std::env::var_os("XRPL_BENCH_DEEP").is_some();
    let keep = std::env::var_os("XRPL_BENCH_KEEP").is_some();
    let tmp;
    let store_dir = match std::env::var_os("XRPL_BENCH_STORE") {
        Some(dir) => PathBuf::from(dir),
        None => {
            tmp = TempDir::new("mainnet");
            tmp.join("store")
        }
    };
    let mut report = Report { lines: Vec::new() };
    let verified = run_replay(&dataset, &store_dir, max_ledgers, deep, &mut report);
    report.line(format!(
        "RESULT: PASS, {verified} replayed ledgers verified against account_hash"
    ));
    if let Some(path) = std::env::var_os("XRPL_BENCH_RESULT") {
        let mut f = File::create(path).expect("result file");
        for l in &report.lines {
            writeln!(f, "{l}").unwrap();
        }
    }
    if !keep && std::env::var_os("XRPL_BENCH_STORE").is_some() {
        let _ = std::fs::remove_dir_all(&store_dir);
    }
}

/// The same code path on a small synthetic dataset written in the documented
/// format, so the replay logic itself is exercised on every test run.
#[test]
fn synthetic_dataset_replay() {
    let mut rng = StdRng::seed_from_u64(0x5E7);
    let tmp = TempDir::new("synthetic");
    let dataset = tmp.join("dataset");
    std::fs::create_dir_all(dataset.join("diffs")).unwrap();
    let write_records = |path: &Path, items: &mut dyn Iterator<Item = (Key, Vec<u8>)>| {
        let mut f = std::io::BufWriter::new(File::create(path).unwrap());
        for (k, v) in items {
            f.write_all(&k).unwrap();
            f.write_all(&(v.len() as u32).to_le_bytes()).unwrap();
            f.write_all(&v).unwrap();
        }
    };
    let base_seq = 5_000_000u32;
    let mut model = Model::new();
    for _ in 0..20_000 {
        model.insert(random_key(&mut rng), random_blob(&mut rng));
    }
    write_records(
        &dataset.join("state.bin"),
        &mut model.iter().map(|(k, v)| (*k, v.clone())),
    );
    let mut headers = format!(
        "{base_seq}\t{}\n",
        hex::encode(header(base_seq, shamap_root(&model)))
    );
    let ledgers = 40u32;
    for seq in base_seq + 1..=base_seq + ledgers {
        let (ins, upd, del) = (
            rng.gen_range(0..60),
            rng.gen_range(0..200),
            rng.gen_range(0..60),
        );
        let mut changes = random_changes(&mut rng, &model, ins, upd, del);
        // A real diff only lists objects that existed or exist; drop no-op deletes.
        changes.retain(|(k, v)| v.is_some() || model.contains_key(k));
        apply_to_model(&mut model, &changes);
        write_records(
            &dataset.join("diffs").join(format!("{seq}.bin")),
            &mut changes.into_iter().map(|(k, v)| (k, v.unwrap_or_default())),
        );
        headers.push_str(&format!(
            "{seq}\t{}\n",
            hex::encode_upper(header(seq, shamap_root(&model)))
        ));
    }
    std::fs::write(dataset.join("headers.tsv"), headers).unwrap();

    let mut report = Report { lines: Vec::new() };
    let verified = run_replay(&dataset, &tmp.join("store"), usize::MAX, true, &mut report);
    assert_eq!(verified, ledgers as usize);

    // A corrupted diff must be reported as a mismatch at exactly that ledger.
    let bad = dataset.join("diffs").join(format!("{}.bin", base_seq + 7));
    let mut records: Vec<(Key, Vec<u8>)> = Records::open(&bad).collect();
    let victim = records
        .iter_mut()
        .find(|(_, v)| !v.is_empty())
        .expect("a ledger with at least one written object");
    victim.1[0] ^= 1;
    write_records(&bad, &mut records.into_iter());
    let store2 = tmp.join("store2");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut report = Report { lines: Vec::new() };
        run_replay(&dataset, &store2, usize::MAX, false, &mut report)
    }));
    let msg = *result
        .expect_err("a wrong diff must not verify")
        .downcast::<String>()
        .expect("panic message");
    assert!(
        msg.contains(&format!("FIRST MISMATCH at ledger {}", base_seq + 7))
            && msg.contains("after 6 verified"),
        "{msg}"
    );
}

/// Differential check on real objects that needs no complete dataset.
///
/// Loads the first `XRPL_BENCH_PREFIX_MAX_OBJECTS` (default 1,000,000) records
/// of the files named in `XRPL_BENCH_PREFIX_FILES` (separated like `PATH`, in
/// key order, same record format as `state.bin`) into both the flat store and
/// an in-RAM `xrpl_shamap::SHAMap`, and compares the roots. With
/// `XRPL_BENCH_PREFIX_DIFFS` (a directory of `<seq>.bin` diff files) it then
/// applies those diffs, at most `XRPL_BENCH_MAX_LEDGERS` of them, to both and
/// compares the root after every ledger.
///
/// A prefix of the state cannot reproduce any ledger's `account_hash`. This
/// compares two implementations on real keys and real object sizes; it checks
/// nothing against mainnet.
#[test]
fn real_prefix_differential() {
    let Some(files) = std::env::var_os("XRPL_BENCH_PREFIX_FILES") else {
        eprintln!(
            "[mainnet_replay] XRPL_BENCH_PREFIX_FILES is not set: skipping the prefix differential check"
        );
        return;
    };
    let files: Vec<PathBuf> = std::env::split_paths(&files).collect();
    let env_num = |name: &str, default: usize| -> usize {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let max_objects = env_num("XRPL_BENCH_PREFIX_MAX_OBJECTS", 1_000_000);
    let max_ledgers = env_num("XRPL_BENCH_MAX_LEDGERS", usize::MAX);

    let tmp = TempDir::new("prefix");
    let mut cfg = FlatStateConfig::new(tmp.join("store"));
    cfg.sync = SyncMode::Never;
    let mut fs = FlatState::create(cfg).unwrap();
    let mut reference = SHAMap::new(SHAMapKind::State);
    let mut sample: Vec<Key> = Vec::new();

    let t = Instant::now();
    let root = {
        let (reference, sample) = (&mut reference, &mut sample);
        let mut n = 0u64;
        let records = files
            .iter()
            .flat_map(|path| Records::open(path))
            .take(max_objects)
            .inspect(move |(k, v)| {
                reference.insert(*k, v.clone()).expect("reference insert");
                if n.is_multiple_of(101) {
                    sample.push(*k);
                }
                n += 1;
            });
        fs.bulk_load(1, &[], records).unwrap()
    };
    let objects = fs.stats().objects;
    assert_eq!(objects as usize, reference.len());
    assert_eq!(
        hex32(&root),
        hex32(&reference.root_hash()),
        "bulk-load root differs from xrpl_shamap on {objects} real objects"
    );
    eprintln!(
        "[mainnet_replay] prefix differential: {objects} real objects loaded into both in {:.1} s, roots equal ({}); {}",
        t.elapsed().as_secs_f64(),
        hex32(&root),
        stats_line(&fs)
    );

    let mut ledgers = 0usize;
    let mut changed = 0usize;
    if let Some(dir) = std::env::var_os("XRPL_BENCH_PREFIX_DIFFS") {
        let dir = PathBuf::from(dir);
        let mut seqs: Vec<u32> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .filter_map(|e| {
                let name = e.unwrap().file_name().to_string_lossy().into_owned();
                name.strip_suffix(".bin")?.parse().ok()
            })
            .collect();
        seqs.sort_unstable();
        let mut seq = 1u32;
        for s in seqs.into_iter().take(max_ledgers) {
            let changes: Vec<(Key, Option<Vec<u8>>)> = Records::open(&dir.join(format!("{s}.bin")))
                .map(|(k, v)| (k, (!v.is_empty()).then_some(v)))
                .collect();
            for (k, v) in &changes {
                match v {
                    Some(v) => {
                        reference.put(*k, v.clone()).expect("reference put");
                    }
                    None => {
                        reference.delete(k);
                    }
                }
                if changed.is_multiple_of(7) {
                    sample.push(*k);
                }
                changed += 1;
            }
            seq += 1;
            let root = fs.apply_ledger(seq, &[], &changes).unwrap();
            assert_eq!(
                hex32(&root),
                hex32(&reference.root_hash()),
                "root differs from xrpl_shamap after applying diff {s}"
            );
            ledgers += 1;
        }
    }
    assert_eq!(fs.stats().objects as usize, reference.len());
    for k in &sample {
        assert_eq!(fs.get(k).unwrap().as_deref(), reference.get(k));
    }
    let report = fs.verify_ledger(fs.latest_seq()).unwrap();
    assert_eq!(report.objects as usize, reference.len());
    eprintln!(
        "[mainnet_replay] prefix differential: {ledgers} real diffs ({changed} changes) applied to both, \
         root equal after every one; {} sampled reads equal; deep verify of {} objects ok; {}",
        sample.len(),
        report.objects,
        stats_line(&fs)
    );
}
