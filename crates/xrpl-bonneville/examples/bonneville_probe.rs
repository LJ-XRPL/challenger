//! Scale probe for `xrpl-bonneville`: bulk-loads sorted record files and times
//! the main operations. A development tool, not a benchmark harness.
//!
//! ```text
//! cargo run -p xrpl-bonneville --release --example bonneville_probe -- <store_dir> <records.bin>...
//! ```
//!
//! Each input file holds `[key 32][len u32 LE][blob]` records; the files, taken
//! in the order given, must be strictly ascending by key. The store directory
//! must not exist yet. Environment: `PROBE_LEDGERS`, `PROBE_CHANGES`,
//! `PROBE_INDEX=full|off`, `PROBE_COMPACT=1`, `PROBE_KEEP=1`.
//! Roots are not checked against anything here (use the
//! `mainnet_replay` test for that); the numbers are only as good as the
//! machine they were taken on.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::PathBuf;
use std::time::Instant;

use xrpl_bonneville::{FlatState, FlatStateConfig, HashIndexMode, Key, NodeId, SyncMode};

/// Minimal xorshift generator so the probe needs no extra dependencies.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn key(&mut self) -> Key {
        let mut k = [0u8; 32];
        for chunk in k.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        k
    }
    fn blob(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// Streams records out of several files, remembering every `sample_every`-th key.
struct Records {
    files: std::vec::IntoIter<PathBuf>,
    current: Option<BufReader<File>>,
    sample_every: u64,
    count: u64,
    bytes: u64,
    sample: Vec<(Key, u32)>,
}

impl Iterator for Records {
    type Item = (Key, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.current.is_none() {
                let path = self.files.next()?;
                let file = File::open(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                self.current = Some(BufReader::with_capacity(4 << 20, file));
            }
            let r = self.current.as_mut().expect("open file");
            let mut head = [0u8; 36];
            match r.read_exact(&mut head) {
                Ok(()) => {
                    let key: Key = head[..32].try_into().expect("32 bytes");
                    let len = u32::from_le_bytes(head[32..36].try_into().expect("4 bytes"));
                    let mut blob = vec![0u8; len as usize];
                    r.read_exact(&mut blob).expect("record body");
                    if self.count.is_multiple_of(self.sample_every) {
                        self.sample.push((key, len));
                    }
                    self.count += 1;
                    self.bytes += u64::from(len);
                    return Some((key, blob));
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => self.current = None,
                Err(e) => panic!("read error: {e}"),
            }
        }
    }
}

fn rss_mb() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            / 1024
    };
    (field("VmRSS:"), field("VmHWM:"))
}

fn report(what: &str, fs: &FlatState) {
    let s = fs.stats();
    let d = fs.detail();
    let (rss, hwm) = rss_mb();
    println!(
        "{what}: objects={} inner_nodes={} tree_ram_mb={:.1} index_ram_mb={:.1} disk_mb={:.1} live_mb={:.1} \
         retained={} segments={} leaf_entries={} arena_inner={} rss_mb={rss} peak_rss_mb={hwm}",
        s.objects,
        s.inner_nodes,
        s.tree_ram_bytes as f64 / 1e6,
        s.index_ram_bytes as f64 / 1e6,
        s.disk_bytes as f64 / 1e6,
        s.live_bytes as f64 / 1e6,
        s.retained_ledgers,
        d.segments,
        d.arena_leaf_entries,
        d.arena_inner_nodes,
    );
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let Some(store_dir) = args.next().map(PathBuf::from) else {
        eprintln!("usage: bonneville_probe <store_dir> <records.bin>...");
        std::process::exit(2);
    };
    let files: Vec<PathBuf> = args.map(PathBuf::from).collect();
    if files.is_empty() {
        eprintln!("usage: bonneville_probe <store_dir> <records.bin>...");
        std::process::exit(2);
    }
    let ledgers: u32 = std::env::var("PROBE_LEDGERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let changes_per_ledger: usize = std::env::var("PROBE_CHANGES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1100);

    let mut cfg = FlatStateConfig::new(&store_dir);
    cfg.sync = SyncMode::Never;
    cfg.checkpoint_every = 0;
    cfg.hash_index = match std::env::var("PROBE_INDEX").as_deref() {
        Ok("full") => HashIndexMode::Full,
        Ok("off") => HashIndexMode::Off,
        _ => HashIndexMode::Recent,
    };
    let mut fs = FlatState::create(cfg.clone()).expect("create store");

    // ---- bulk load ---------------------------------------------------------
    let mut records = Records {
        files: files.into_iter(),
        current: None,
        sample_every: 97,
        count: 0,
        bytes: 0,
        sample: Vec::new(),
    };
    let t = Instant::now();
    let root = fs.bulk_load(1, &[], &mut records).expect("bulk_load");
    let secs = t.elapsed().as_secs_f64();
    println!(
        "bulk_load: {} objects, {:.1} MB of blobs in {secs:.2} s = {:.0} objects/s (includes the checkpoint), root {}",
        records.count,
        records.bytes as f64 / 1e6,
        records.count as f64 / secs,
        root.iter().map(|b| format!("{b:02X}")).collect::<String>()
    );
    report("after bulk_load", &fs);
    let mut sample = std::mem::take(&mut records.sample);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);

    // ---- point reads -------------------------------------------------------
    let reads = 200_000.min(sample.len() * 4);
    let t = Instant::now();
    let mut bytes = 0usize;
    for _ in 0..reads {
        let (key, _) = sample[rng.below(sample.len())];
        bytes += fs.get(&key).expect("get").expect("present").len();
    }
    let secs = t.elapsed().as_secs_f64();
    println!(
        "get x1 thread: {reads} reads in {secs:.3} s = {:.0}/s ({:.2} us each, {bytes} bytes)",
        reads as f64 / secs,
        secs * 1e6 / reads as f64
    );
    let t = Instant::now();
    std::thread::scope(|scope| {
        for th in 0..8u64 {
            let fs = &fs;
            let sample = &sample;
            scope.spawn(move || {
                let mut rng = Rng(0xABCD_EF01 + th);
                for _ in 0..reads / 8 {
                    let (key, _) = sample[rng.below(sample.len())];
                    assert!(fs.get(&key).expect("get").is_some());
                }
            });
        }
    });
    let secs = t.elapsed().as_secs_f64();
    println!(
        "get x8 threads: {} reads in {secs:.3} s = {:.0}/s",
        reads / 8 * 8,
        (reads / 8 * 8) as f64 / secs
    );
    let t = Instant::now();
    for _ in 0..reads {
        let (key, _) = sample[rng.below(sample.len())];
        assert!(fs.get(&key).expect("get").is_some());
    }
    let secs = t.elapsed().as_secs_f64();
    println!(
        "get x1 thread, again: {reads} reads in {secs:.3} s = {:.0}/s ({:.2} us each)",
        reads as f64 / secs,
        secs * 1e6 / reads as f64
    );
    let t = Instant::now();
    let mut misses = 0;
    for _ in 0..reads {
        if fs.get(&rng.key()).expect("get").is_none() {
            misses += 1;
        }
    }
    println!(
        "get of random absent keys: {misses} misses in {:.3} s",
        t.elapsed().as_secs_f64()
    );

    // ---- successor ---------------------------------------------------------
    let t = Instant::now();
    let n = 100_000;
    let mut found = 0;
    for _ in 0..n {
        if fs.succ(&rng.key(), None).is_some() {
            found += 1;
        }
    }
    let secs = t.elapsed().as_secs_f64();
    println!(
        "succ: {n} queries ({found} found) in {secs:.3} s = {:.0}/s",
        n as f64 / secs
    );

    // ---- nodes by id -------------------------------------------------------
    let t = Instant::now();
    let n = 50_000;
    let mut served = 0;
    for _ in 0..n {
        let (key, _) = sample[rng.below(sample.len())];
        let depth = rng.below(7) as u8;
        if fs
            .node_by_id(1, &NodeId::new(depth, &key))
            .expect("node_by_id")
            .is_some()
        {
            served += 1;
        }
    }
    let secs = t.elapsed().as_secs_f64();
    println!(
        "node_by_id: {n} requests ({served} served) in {secs:.3} s = {:.0}/s",
        n as f64 / secs
    );

    // ---- ledgers -----------------------------------------------------------
    let mut times = Vec::with_capacity(ledgers as usize);
    for seq in 2..2 + ledgers {
        let mut changes: Vec<(Key, Option<Vec<u8>>)> = Vec::with_capacity(changes_per_ledger);
        let mut seen = std::collections::HashSet::new();
        while changes.len() < changes_per_ledger {
            match rng.below(10) {
                0 => {
                    let k = rng.key();
                    let len = 60 + rng.below(300);
                    if seen.insert(k) {
                        changes.push((k, Some(rng.blob(len))));
                        sample.push((k, len as u32));
                    }
                }
                1 => {
                    let i = rng.below(sample.len());
                    let (k, _) = sample.swap_remove(i);
                    if seen.insert(k) {
                        changes.push((k, None));
                    }
                }
                _ => {
                    let (k, len) = sample[rng.below(sample.len())];
                    if seen.insert(k) {
                        changes.push((k, Some(rng.blob(len.max(12) as usize))));
                    }
                }
            }
        }
        let t = Instant::now();
        fs.apply_ledger(seq, &[], &changes).expect("apply_ledger");
        times.push(t.elapsed().as_secs_f64() * 1e3);
    }
    if !times.is_empty() {
        let mut sorted = times.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let pct = |p: f64| sorted[((sorted.len() - 1) as f64 * p) as usize];
        println!(
            "apply_ledger: {} ledgers x {changes_per_ledger} changes: mean {:.2} ms, p50 {:.2}, p99 {:.2}, max {:.2}",
            times.len(),
            times.iter().sum::<f64>() / times.len() as f64,
            pct(0.5),
            pct(0.99),
            pct(1.0)
        );
    }
    report("after ledgers", &fs);

    // ---- checkpoint and restart ------------------------------------------------
    let tip = fs.root_hash();
    let t = Instant::now();
    fs.checkpoint().expect("checkpoint");
    println!("checkpoint: {:.2} s", t.elapsed().as_secs_f64());
    let t = Instant::now();
    fs.sync().expect("sync");
    println!("final sync: {:.2} s", t.elapsed().as_secs_f64());
    drop(fs);
    let t = Instant::now();
    let fs = FlatState::open(cfg).expect("open");
    println!(
        "open: {:.2} s, replayed {} ledgers, root matches: {}",
        t.elapsed().as_secs_f64(),
        fs.recovery_report().replayed_ledgers,
        fs.root_hash() == tip
    );
    report("after reopen", &fs);
    if std::env::var_os("PROBE_COMPACT").is_some() {
        let mut fs = fs;
        let t = Instant::now();
        let stats = fs.compact().expect("compact");
        println!("compact: {:.2} s, {stats:?}", t.elapsed().as_secs_f64());
        report("after compact", &fs);
    }
    if std::env::var_os("PROBE_KEEP").is_none() {
        let _ = std::fs::remove_dir_all(&store_dir);
    }
}
