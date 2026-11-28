//! Crash safety: simulated torn writes (truncation at arbitrary byte offsets,
//! trailing garbage, lost or damaged checkpoint, interrupted bulk load).
//!
//! The invariant under test: after any of these, `open` either returns a store
//! positioned at a fully committed ledger whose root and contents are exactly
//! what was committed, or returns an error. It never serves a wrong root.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use common::*;
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};
use xrpl_bonneville::{CompactOptions, FlatState, FlatStateConfig, FlatStateError, Hash, Key};

const BASE_SEQ: u32 = 10;
const LAST_SEQ: u32 = 34;
const RETENTION: u32 = 6;

/// Everything recorded about one committed ledger while building the pristine store.
struct Committed {
    root: Hash,
    model: Model,
    changes: Vec<(Key, Option<Vec<u8>>)>,
    /// Log append position right after the ledger: its records end here.
    log_end: (u32, u64),
    /// Journal length right after the ledger (valid until the next journal rewrite).
    journal_len: u64,
}

struct Pristine {
    dir: PathBuf,
    ledgers: BTreeMap<u32, Committed>,
    /// Ledger of the newest checkpoint.
    checkpoint_seq: u32,
}

fn cfg(dir: &Path) -> FlatStateConfig {
    let mut cfg = test_cfg(dir);
    cfg.segment_bytes = 16 << 10;
    cfg.retention = RETENTION;
    cfg.checkpoint_every = 7;
    cfg
}

fn build(tmp: &TempDir, seed: u64) -> Pristine {
    let mut rng = StdRng::seed_from_u64(seed);
    let dir = tmp.join("pristine");
    let mut fs = FlatState::create(cfg(&dir)).unwrap();
    let mut model = Model::new();
    for _ in 0..300 {
        model.insert(random_key(&mut rng), random_blob(&mut rng));
    }
    let mut ledgers = BTreeMap::new();
    let root = shamap_root(&model);
    fs.bulk_load(
        BASE_SEQ,
        &header(BASE_SEQ, root),
        model.iter().map(|(k, v)| (*k, v.clone())),
    )
    .unwrap();
    ledgers.insert(
        BASE_SEQ,
        Committed {
            root,
            model: model.clone(),
            changes: Vec::new(),
            log_end: fs.log_position(),
            journal_len: fs.detail().journal_bytes,
        },
    );
    for seq in BASE_SEQ + 1..=LAST_SEQ {
        let (ins, upd, del) = (
            rng.gen_range(5..40),
            rng.gen_range(5..40),
            rng.gen_range(1..25),
        );
        let changes = random_changes(&mut rng, &model, ins, upd, del);
        let root = apply_checked(&mut fs, &mut model, seq, &changes);
        ledgers.insert(
            seq,
            Committed {
                root,
                model: model.clone(),
                changes,
                log_end: fs.log_position(),
                journal_len: fs.detail().journal_bytes,
            },
        );
    }
    let checkpoint_seq = fs.detail().checkpoint_seq.unwrap();
    assert!(checkpoint_seq > BASE_SEQ && checkpoint_seq < LAST_SEQ);
    assert!(
        fs.detail().segments >= 4,
        "the log must span several segments"
    );
    drop(fs);
    Pristine {
        dir,
        ledgers,
        checkpoint_seq,
    }
}

fn copy_store(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), dst.join(entry.file_name())).unwrap();
    }
}

fn truncate(path: &Path, len: u64) {
    let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    f.set_len(len).unwrap();
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).unwrap().len()
}

fn segment_file(dir: &Path, id: u32) -> PathBuf {
    dir.join(format!("objects-{id:06}.log"))
}

/// The store came back at `seq`: it must hold exactly what was committed there,
/// keep working when the following ledgers are applied again, and reopen cleanly.
fn assert_recovered(p: &Pristine, dir: &Path, mut fs: FlatState, what: &str) -> u32 {
    let seq = fs.latest_seq();
    let c = p
        .ledgers
        .get(&seq)
        .unwrap_or_else(|| panic!("{what}: came back at unknown ledger {seq}"));
    assert_eq!(fs.root_hash(), c.root, "{what}: root at ledger {seq}");
    assert_eq!(fs.root_at(seq), Some(c.root));
    let report = fs
        .verify_ledger(seq)
        .unwrap_or_else(|e| panic!("{what}: deep verify failed: {e}"));
    assert_eq!(report.objects, c.model.len() as u64);
    for (k, v) in &c.model {
        assert_eq!(
            fs.get(k).unwrap().as_deref(),
            Some(v.as_slice()),
            "{what}: value at ledger {seq}"
        );
    }
    // Every retained older ledger must be right as well.
    for (s, old) in p.ledgers.range(..seq) {
        if let Some(root) = fs.root_at(*s) {
            assert_eq!(root, old.root, "{what}: historical root {s}");
            fs.verify_ledger(*s).unwrap();
            for (k, v) in old.model.iter().take(25) {
                assert_eq!(fs.get_at(*s, k).unwrap().as_deref(), Some(v.as_slice()));
            }
        }
    }
    // Re-apply up to three of the ledgers that followed, then restart again.
    let mut tip = seq;
    for (s, next) in p.ledgers.range(seq + 1..).take(3) {
        let root = fs
            .apply_ledger(*s, &header(*s, next.root), &next.changes)
            .unwrap_or_else(|e| panic!("{what}: re-applying ledger {s} failed: {e}"));
        assert_eq!(root, next.root);
        tip = *s;
    }
    drop(fs);
    let fs = FlatState::open(cfg(dir)).unwrap_or_else(|e| panic!("{what}: second open: {e}"));
    assert_eq!(fs.latest_seq(), tip, "{what}: second open");
    assert_eq!(fs.root_hash(), p.ledgers[&tip].root);
    fs.verify_ledger(tip).unwrap();
    seq
}

/// Newest ledger whose log records all end at or before `cut` in segment `seg`
/// (ledgers in other segments are unaffected).
fn log_oracle(p: &Pristine, seg: u32, cut: u64) -> Option<u32> {
    let first_torn = p
        .ledgers
        .iter()
        .find(|(_, c)| c.log_end.0 == seg && c.log_end.1 > cut)
        .map(|(s, _)| *s);
    match first_torn {
        None => Some(LAST_SEQ),
        Some(s) if s <= BASE_SEQ => None,
        Some(s) => Some(s - 1),
    }
}

#[test]
fn truncating_the_active_log_segment() {
    let tmp = TempDir::new("crash-log");
    let p = build(&tmp, 0xC4A5);
    let last = &p.ledgers[&LAST_SEQ];
    let (active, end) = last.log_end;
    let pristine_file = segment_file(&p.dir, active);
    assert_eq!(file_len(&pristine_file), end);
    let mut rng = StdRng::seed_from_u64(1);
    let mut cuts: Vec<u64> = (0..70).map(|_| rng.gen_range(0..=end)).collect();
    // Record boundaries of the ledgers in this segment, and the bytes around them.
    for c in p.ledgers.values().filter(|c| c.log_end.0 == active) {
        cuts.extend([
            c.log_end.1,
            c.log_end.1.saturating_sub(1),
            c.log_end.1.saturating_sub(4),
        ]);
        cuts.push((c.log_end.1 + 1).min(end));
    }
    cuts.extend([0, 1, 31, 32, 33, end]);
    let mut came_back_at = BTreeMap::new();
    for (i, cut) in cuts.into_iter().enumerate() {
        let dir = tmp.join(&format!("log-{i}"));
        copy_store(&p.dir, &dir);
        truncate(&segment_file(&dir, active), cut);
        let what = format!("log segment {active} cut at {cut}/{end}");
        let expect = log_oracle(&p, active, cut).expect("the active segment holds no base records");
        match FlatState::open(cfg(&dir)) {
            Ok(fs) => {
                // Contents are checked in full; the ledger it lands on is the newest
                // one whose records all survived the cut.
                let seq = assert_recovered(&p, &dir, fs, &what);
                assert_eq!(seq, expect, "{what}");
                came_back_at.insert(cut, seq);
            }
            Err(e) => {
                // Only acceptable when the cut reaches below the newest checkpoint.
                assert!(
                    expect < p.checkpoint_seq,
                    "{what}: open failed ({e}) although ledger {expect} is intact"
                );
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
    // Sanity: the sweep really exercised several different outcomes.
    let outcomes: std::collections::BTreeSet<u32> = came_back_at.values().copied().collect();
    assert!(outcomes.len() >= 2, "{outcomes:?}");
    assert_eq!(came_back_at[&end], LAST_SEQ);
}

#[test]
fn truncating_any_log_segment() {
    let tmp = TempDir::new("crash-seg");
    let p = build(&tmp, 0xBEEF);
    let mut rng = StdRng::seed_from_u64(2);
    let mut ids: Vec<u32> = std::fs::read_dir(&p.dir)
        .unwrap()
        .filter_map(|e| {
            let name = e.unwrap().file_name().into_string().unwrap();
            name.strip_prefix("objects-")?
                .strip_suffix(".log")?
                .parse()
                .ok()
        })
        .collect();
    ids.sort_unstable();
    let (mut ok, mut failed) = (0, 0);
    for (i, &id) in ids.iter().enumerate() {
        let len = file_len(&segment_file(&p.dir, id));
        for j in 0..6 {
            let cut = if j == 0 {
                len - 1
            } else {
                rng.gen_range(0..len)
            };
            let dir = tmp.join(&format!("seg-{i}-{j}"));
            copy_store(&p.dir, &dir);
            truncate(&segment_file(&dir, id), cut);
            let what = format!("segment {id} cut at {cut}/{len}");
            let expect = log_oracle(&p, id, cut);
            // Base-ledger records are the tail of every ledger's state: cutting into
            // a segment that holds them (and no later ledger end) loses base data.
            let holds_base = p.ledgers[&BASE_SEQ].log_end.0 >= id;
            match FlatState::open(cfg(&dir)) {
                Ok(fs) => {
                    // `assert_recovered` checks the full contents against what was
                    // committed at the ledger the store claims to be at.
                    let seq = assert_recovered(&p, &dir, fs, &what);
                    if !holds_base && expect.is_some_and(|s| s >= p.checkpoint_seq) {
                        assert_eq!(Some(seq), expect, "{what}");
                    } else {
                        // Below the checkpoint the journal no longer describes every
                        // ledger. Coming back is only possible if nothing that is still
                        // needed was lost (the cut hit dead records only), or at the
                        // ledger just before the first torn one.
                        assert!(seq == LAST_SEQ || Some(seq) == expect, "{what}: at {seq}");
                    }
                    ok += 1;
                }
                Err(e) => {
                    // Losing data below the newest checkpoint may be unrecoverable; losing
                    // only ledgers after it never is.
                    let recoverable = !holds_base && expect.is_some_and(|s| s >= p.checkpoint_seq);
                    assert!(
                        !recoverable,
                        "{what}: open failed ({e}) but {expect:?} is intact"
                    );
                    failed += 1;
                }
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }
    assert!(ok > 0 && failed > 0, "ok {ok} failed {failed}");
}

#[test]
fn truncating_the_journal() {
    let tmp = TempDir::new("crash-journal");
    let p = build(&tmp, 0x10C5);
    let journal = p.dir.join("journal.log");
    let len = file_len(&journal);
    assert_eq!(len, p.ledgers[&LAST_SEQ].journal_len);
    // Journal lengths recorded after the newest checkpoint are still valid offsets
    // (the checkpoint rewrote the journal, later ledgers only appended).
    let after_checkpoint: Vec<(u32, u64)> = p
        .ledgers
        .range(p.checkpoint_seq..)
        .map(|(s, c)| (*s, c.journal_len))
        .collect();
    let oracle = |cut: u64| -> u32 {
        after_checkpoint
            .iter()
            .rev()
            .find(|(_, l)| *l <= cut)
            .map(|(s, _)| *s)
            // The journal lost the checkpoint's own entry: the checkpoint still has that ledger.
            .unwrap_or(p.checkpoint_seq)
    };
    let mut rng = StdRng::seed_from_u64(3);
    let mut cuts: Vec<u64> = (0..70).map(|_| rng.gen_range(0..=len)).collect();
    for (_, l) in &after_checkpoint {
        cuts.extend([*l, l - 1, l + 1, l.saturating_sub(13)]);
    }
    cuts.extend([0, 1, 15, 16, 17, len]);
    let mut outcomes = std::collections::BTreeSet::new();
    for (i, cut) in cuts.into_iter().enumerate() {
        let cut = cut.min(len);
        let dir = tmp.join(&format!("jnl-{i}"));
        copy_store(&p.dir, &dir);
        truncate(&dir.join("journal.log"), cut);
        let what = format!("journal cut at {cut}/{len}");
        let fs = FlatState::open(cfg(&dir)).unwrap_or_else(|e| panic!("{what}: {e}"));
        let seq = assert_recovered(&p, &dir, fs, &what);
        assert_eq!(seq, oracle(cut), "{what}");
        outcomes.insert(seq);
        std::fs::remove_dir_all(&dir).unwrap();
    }
    assert!(outcomes.len() >= 3, "{outcomes:?}");
    assert!(outcomes.contains(&LAST_SEQ) && outcomes.contains(&p.checkpoint_seq));
}

#[test]
fn truncating_log_and_journal_together_and_trailing_garbage() {
    let tmp = TempDir::new("crash-both");
    let p = build(&tmp, 0xB07A);
    let (active, end) = p.ledgers[&LAST_SEQ].log_end;
    let jlen = file_len(&p.dir.join("journal.log"));
    let mut rng = StdRng::seed_from_u64(4);
    for i in 0..60 {
        let dir = tmp.join(&format!("both-{i}"));
        copy_store(&p.dir, &dir);
        let log_cut = rng.gen_range(0..=end);
        let journal_cut = rng.gen_range(0..=jlen);
        truncate(&segment_file(&dir, active), log_cut);
        truncate(&dir.join("journal.log"), journal_cut);
        let what = format!("log cut {log_cut}/{end}, journal cut {journal_cut}/{jlen}");
        let log_limit = log_oracle(&p, active, log_cut).unwrap();
        match FlatState::open(cfg(&dir)) {
            Ok(fs) => {
                let seq = assert_recovered(&p, &dir, fs, &what);
                assert!(seq <= log_limit, "{what}: came back at {seq}");
            }
            Err(e) => assert!(log_limit < p.checkpoint_seq, "{what}: {e}"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
    // A torn write can also leave junk after the last good byte.
    for i in 0..20 {
        let dir = tmp.join(&format!("junk-{i}"));
        copy_store(&p.dir, &dir);
        let mut junk = vec![0u8; rng.gen_range(1..600)];
        if i % 3 != 0 {
            rng.fill_bytes(&mut junk);
        }
        for path in [segment_file(&dir, active), dir.join("journal.log")] {
            if rng.gen_bool(0.7) {
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
                f.write_all(&junk).unwrap();
            }
        }
        let fs = FlatState::open(cfg(&dir)).unwrap();
        assert_eq!(assert_recovered(&p, &dir, fs, "trailing junk"), LAST_SEQ);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn lost_or_damaged_checkpoint_rebuilds_from_the_log() {
    let tmp = TempDir::new("crash-ckpt");
    let p = build(&tmp, 0xCCCC);
    let ckpt_len = file_len(&p.dir.join("checkpoint.bin"));
    let mut rng = StdRng::seed_from_u64(5);
    for i in 0..24 {
        let dir = tmp.join(&format!("ckpt-{i}"));
        copy_store(&p.dir, &dir);
        let path = dir.join("checkpoint.bin");
        let mut torn_at = None;
        let what = match i % 4 {
            0 => {
                std::fs::remove_file(&path).unwrap();
                "checkpoint removed".to_string()
            }
            1 => {
                let cut = rng.gen_range(0..ckpt_len);
                truncate(&path, cut);
                format!("checkpoint cut at {cut}/{ckpt_len}")
            }
            2 => {
                let mut bytes = std::fs::read(&path).unwrap();
                let at = rng.gen_range(0..bytes.len());
                bytes[at] ^= 1 << rng.gen_range(0..8);
                std::fs::write(&path, bytes).unwrap();
                format!("checkpoint bit flip at {at}")
            }
            _ => {
                // Checkpoint lost and the log tail torn at the same time.
                std::fs::remove_file(&path).unwrap();
                let (active, end) = p.ledgers[&LAST_SEQ].log_end;
                let cut = rng.gen_range(32..end);
                truncate(&segment_file(&dir, active), cut);
                torn_at = Some((active, cut));
                format!("checkpoint removed, log segment {active} cut at {cut}/{end}")
            }
        };
        let fs = FlatState::open(cfg(&dir)).unwrap_or_else(|e| panic!("{what}: {e}"));
        let report = fs.recovery_report().clone();
        assert!(report.rebuilt_from_log, "{what}");
        let seq = fs.latest_seq();
        // Older ledgers come back through the journal's undo pointers.
        let retained = fs.stats().retained_ledgers;
        assert_eq!(retained, report.restored_ledgers + 1, "{what}");
        assert!(retained >= 2, "{what}: history restored ({report:?})");
        match torn_at {
            None => {
                assert_eq!(seq, LAST_SEQ, "{what}");
                assert_eq!(retained, RETENTION, "{what}");
            }
            Some((active, cut)) => {
                assert_eq!(Some(seq), log_oracle(&p, active, cut), "{what}");
            }
        }
        assert_recovered(&p, &dir, fs, &what);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn corruption_under_a_checkpoint_is_reported_on_read_not_served() {
    let tmp = TempDir::new("crash-flip");
    let p = build(&tmp, 0xF11B);
    let dir = tmp.join("flipped");
    copy_store(&p.dir, &dir);
    // Flip one byte in the middle of the first segment (base ledger data).
    let path = segment_file(&dir, 1);
    let mut bytes = std::fs::read(&path).unwrap();
    let at = bytes.len() / 2;
    bytes[at] ^= 0x80;
    std::fs::write(&path, bytes).unwrap();
    // Opening may already trip over the damaged record (journal replay reads the
    // records it supersedes); that is a loud failure and fine.
    let Ok(fs) = FlatState::open(cfg(&dir)) else {
        return;
    };
    // Otherwise the damaged record is never returned as data.
    let model = &p.ledgers[&LAST_SEQ].model;
    let mut errors = 0;
    for (k, v) in model {
        match fs.get(k) {
            Ok(got) => assert_eq!(got.as_deref(), Some(v.as_slice())),
            Err(_) => errors += 1,
        }
    }
    // The flipped record may already be superseded; if it is still live it must error.
    assert!(errors <= 1);
    if errors == 1 {
        assert!(fs.verify_ledger(LAST_SEQ).is_err());
    }
}

/// An iterator that panics part-way through, to interrupt a bulk load.
struct Exploding<I> {
    inner: I,
    left: usize,
}

impl<I: Iterator> Iterator for Exploding<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<I::Item> {
        if self.left == 0 {
            panic!("simulated crash during bulk load");
        }
        self.left -= 1;
        self.inner.next()
    }
}

#[test]
fn interrupted_bulk_load_leaves_an_empty_store() {
    let mut rng = StdRng::seed_from_u64(6);
    let tmp = TempDir::new("crash-bulk");
    let dir = tmp.join("live");
    let mut model = Model::new();
    for _ in 0..40_000 {
        model.insert(random_key(&mut rng), random_blob(&mut rng));
    }
    let root = shamap_root(&model);
    let cfg = |dir: &Path| {
        let mut c = cfg(dir);
        c.segment_bytes = 1 << 20;
        c
    };
    {
        let mut fs = FlatState::create(cfg(&dir)).unwrap();
        let items: Vec<(Key, Vec<u8>)> = model.iter().map(|(k, v)| (*k, v.clone())).collect();
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = fs.bulk_load(
                7,
                &header(7, root),
                // Past the first hashing batch, so records really hit the log.
                Exploding {
                    inner: items.into_iter(),
                    left: 36_000,
                },
            );
        }));
        assert!(crashed.is_err());
        // The process "dies" here: nothing gets to clean up.
        std::mem::forget(fs);
    }
    // The leaked instance still holds the directory lock (a real crash would
    // release it), so recovery runs on a copy of what is on disk at this point.
    let live = dir;
    let dir = tmp.join("crashed");
    copy_store(&live, &dir);
    assert!(
        std::fs::read_dir(&dir).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("objects-")),
        "the interrupted load left segment files behind"
    );
    assert!(
        file_len(&segment_file(&dir, 1)) > 1 << 19,
        "records were written before the crash"
    );
    let mut fs = FlatState::open(cfg(&dir)).unwrap();
    assert_eq!(fs.latest_seq(), 0);
    assert_eq!(fs.root_hash(), [0u8; 32]);
    assert_eq!(fs.stats().objects, 0);
    assert_eq!(fs.detail().segments, 0);
    // The store is usable: the load can simply be run again.
    assert_eq!(
        fs.bulk_load(
            7,
            &header(7, root),
            model.iter().map(|(k, v)| (*k, v.clone()))
        )
        .unwrap(),
        root
    );
    drop(fs);
    let fs = FlatState::open(cfg(&dir)).unwrap();
    assert_eq!(fs.root_hash(), root);
    assert_matches_model(&fs, &model, &mut rng);
}

#[test]
fn clean_restart_replays_only_what_follows_the_checkpoint() {
    let tmp = TempDir::new("crash-clean");
    let p = build(&tmp, 0x5AFE);
    let fs = FlatState::open(cfg(&p.dir)).unwrap();
    let report = fs.recovery_report().clone();
    assert_eq!(report.checkpoint_seq, Some(p.checkpoint_seq));
    assert_eq!(report.replayed_ledgers, LAST_SEQ - p.checkpoint_seq);
    assert_eq!(report.discarded_ledgers, 0);
    assert!(!report.rebuilt_from_log);
    assert_eq!(fs.stats().retained_ledgers, RETENTION);
    assert_recovered(&p, &p.dir, fs, "clean restart");
}

/// Opens `dir` and requires it to be at the newest snapshot, with every
/// retained ledger answering exactly like its snapshot.
fn open_at_tip(dir: &Path, snaps: &BTreeMap<u32, (Hash, Model)>, what: &str) -> FlatState {
    let fs = FlatState::open(cfg(dir)).unwrap_or_else(|e| panic!("{what}: open failed: {e}"));
    let (tip_seq, (tip_root, tip_model)) = snaps.iter().next_back().unwrap();
    let report = fs.recovery_report().clone();
    assert_eq!(fs.latest_seq(), *tip_seq, "{what}: {report:?}");
    assert_eq!(fs.root_hash(), *tip_root, "{what}");
    assert_eq!(report.discarded_ledgers, 0, "{what}: {report:?}");
    assert_eq!(fs.stats().objects, tip_model.len() as u64, "{what}");
    fs.verify_all().unwrap_or_else(|e| panic!("{what}: {e}"));
    for (seq, (root, model)) in snaps {
        let Some(r) = fs.root_at(*seq) else { continue };
        assert_eq!(r, *root, "{what}: ledger {seq}");
        for (k, v) in model {
            assert_eq!(
                fs.get_at(*seq, k).unwrap().as_deref(),
                Some(v.as_slice()),
                "{what}: ledger {seq}"
            );
        }
    }
    fs
}

/// A compaction interrupted at each of its commit points. Compaction writes
/// the new segments, then the checkpoint, then the journal, then deletes the
/// old segments; the three states between those steps are reconstructed here
/// from a copy taken before the compaction and one taken after it. Each state
/// must come back at the tip, and must still do so when its checkpoint is
/// lost afterwards (the log-rebuild path), because nothing was torn.
#[test]
fn crash_in_the_middle_of_a_compaction() {
    let mut rng = StdRng::seed_from_u64(0xC0A5);
    let tmp = TempDir::new("midcompact");
    let before = tmp.join("before");
    let mut fs = FlatState::create(cfg(&before)).unwrap();
    let mut model = Model::new();
    let mut snaps: BTreeMap<u32, (Hash, Model)> = BTreeMap::new();
    let hot: Vec<Key> = (0..150).map(|_| random_key(&mut rng)).collect();
    for seq in 1..=30u32 {
        let mut changes: Vec<(Key, Option<Vec<u8>>)> = Vec::new();
        for k in &hot {
            if !rng.gen_bool(0.6) {
                continue;
            }
            // Churn: hot keys are rewritten, deleted and re-created, so old
            // segments fill with dead records and tombstones.
            let v = if rng.gen_bool(0.2) && model.contains_key(k) {
                None
            } else {
                Some(random_blob(&mut rng))
            };
            changes.push((*k, v));
        }
        changes.push((random_key(&mut rng), Some(random_blob(&mut rng))));
        let root = apply_checked(&mut fs, &mut model, seq, &changes);
        snaps.insert(seq, (root, model.clone()));
    }
    while snaps.len() > RETENTION as usize {
        let first = *snaps.keys().next().unwrap();
        snaps.remove(&first);
    }
    drop(fs);

    // The same store, compacted.
    let after = tmp.join("after");
    copy_store(&before, &after);
    let mut fs = FlatState::open(cfg(&after)).unwrap();
    let stats = fs.compact().unwrap();
    assert!(
        stats.segments_compacted > 1 && stats.records_moved > 0,
        "{stats:?}"
    );
    drop(fs);

    let names = |dir: &Path| -> std::collections::BTreeSet<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("objects-"))
            .collect()
    };
    let (old_segs, new_segs) = (names(&before), names(&after));
    let removed: Vec<&String> = old_segs.difference(&new_segs).collect();
    let created: Vec<&String> = new_segs.difference(&old_segs).collect();
    assert!(!removed.is_empty() && !created.is_empty());
    let copy = |from: &Path, to: &Path, name: &str| {
        std::fs::copy(from.join(name), to.join(name)).unwrap();
    };

    // 1: new segments written, old checkpoint and old journal still in place.
    let p1 = tmp.join("p1");
    copy_store(&before, &p1);
    for name in &created {
        copy(&after, &p1, name);
    }
    // 2: new checkpoint in place, journal not rewritten yet, nothing deleted yet.
    let p2 = tmp.join("p2");
    copy_store(&after, &p2);
    copy(&before, &p2, "journal.log");
    for name in &removed {
        copy(&before, &p2, name);
    }
    // 3: checkpoint and journal are new, only some of the old segments are gone.
    let p3 = tmp.join("p3");
    copy_store(&after, &p3);
    for name in removed.iter().step_by(2) {
        copy(&before, &p3, name);
    }

    for (label, state, strict_rebuild) in [("p1", &p1, true), ("p2", &p2, true), ("p3", &p3, false)]
    {
        // (a) Straight restart, then keep working.
        let a = tmp.join(&format!("{label}-a"));
        copy_store(state, &a);
        let mut fs = open_at_tip(&a, &snaps, &format!("{label}: restart"));
        let mut m = model.clone();
        let changes = random_changes(&mut rng, &m, 30, 30, 20);
        apply_checked(&mut fs, &mut m, 31, &changes);
        fs.verify_all().unwrap();
        drop(fs);
        // Whatever the crash left behind is cleaned up: what remains is the layout
        // the surviving checkpoint describes (the old one in state 1, the new one
        // otherwise), plus at most one segment for the ledger just applied.
        let expected = if label == "p1" { &old_segs } else { &new_segs };
        let left = names(&a);
        assert!(expected.is_subset(&left), "{label}: {left:?}");
        assert!(left.difference(expected).count() <= 1, "{label}: {left:?}");

        // (b) Restart, then lose the checkpoint: the log rebuild must not treat
        // the compacted ledgers as a torn tail.
        let b = tmp.join(&format!("{label}-b"));
        copy_store(state, &b);
        drop(open_at_tip(
            &b,
            &snaps,
            &format!("{label}: restart before losing the checkpoint"),
        ));
        std::fs::remove_file(b.join("checkpoint.bin")).unwrap();
        let fs = open_at_tip(&b, &snaps, &format!("{label}: rebuild after a restart"));
        assert!(fs.recovery_report().rebuilt_from_log);
        drop(fs);

        // (c) The checkpoint is lost before any restart.
        let c = tmp.join(&format!("{label}-c"));
        copy_store(state, &c);
        std::fs::remove_file(c.join("checkpoint.bin")).unwrap();
        if strict_rebuild {
            let fs = open_at_tip(&c, &snaps, &format!("{label}: rebuild without a restart"));
            assert!(fs.recovery_report().rebuilt_from_log);
        } else {
            // Half-deleted old segments and no checkpoint: stale records can
            // outlive the tombstones that killed them. Failing is acceptable
            // here; coming back anywhere but at the tip, or with other
            // contents, is not.
            match FlatState::open(cfg(&c)) {
                Ok(fs) => {
                    drop(fs);
                    // The first open succeeded and wrote a checkpoint.
                    drop(open_at_tip(
                        &c,
                        &snaps,
                        &format!("{label}: rebuild without a restart"),
                    ));
                }
                Err(e) => eprintln!("[crash] {label}: rebuild without a restart refused: {e}"),
            }
        }
    }
}

/// A compaction that meets an unreadable record in one of its source segments
/// stops with an error. Whatever it had already moved by then must agree with
/// what is on disk: ledgers applied afterwards, and a restart, still work.
#[test]
fn compaction_over_a_damaged_segment_fails_cleanly() {
    let mut rng = StdRng::seed_from_u64(0xDA4A);
    let tmp = TempDir::new("badcompact");
    let dir = tmp.join("live");
    let mut c = cfg(&dir);
    c.checkpoint_every = 0;
    let mut fs = FlatState::create(c.clone()).unwrap();
    let mut model = Model::new();
    let hot: Vec<Key> = (0..120).map(|_| random_key(&mut rng)).collect();
    let mut cold: Vec<Key> = Vec::new();
    // Written by ledger 8, rewritten by ledger 9: dead once ledger 8 expires.
    let doomed: Vec<Key> = (0..30).map(|_| random_key(&mut rng)).collect();
    let mut doomed_at = (0u32, 0u64);
    for seq in 1..=20u32 {
        let mut changes: Vec<(Key, Option<Vec<u8>>)> = Vec::new();
        if seq == 8 || seq == 9 {
            changes.extend(doomed.iter().map(|k| (*k, Some(random_blob(&mut rng)))));
        } else {
            for k in &hot {
                if rng.gen_bool(0.6) {
                    changes.push((*k, Some(random_blob(&mut rng))));
                }
            }
            // A few keys per ledger that are never touched again: live records
            // that stay behind in old segments.
            for _ in 0..4 {
                let k = random_key(&mut rng);
                cold.push(k);
                changes.push((k, Some(random_blob(&mut rng))));
            }
        }
        let before = fs.log_position();
        apply_checked(&mut fs, &mut model, seq, &changes);
        let after = fs.log_position();
        if seq == 8 {
            // Where ledger 8's first record starts.
            doomed_at = if after.0 == before.0 {
                before
            } else {
                (after.0, 32)
            };
        }
    }
    assert!(
        doomed_at.0 > 1,
        "the damage must not be in the first source segment"
    );

    // Flip one byte inside the blob of ledger 8's first record (a dead record).
    {
        use std::os::unix::fs::FileExt;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(segment_file(&dir, doomed_at.0))
            .unwrap();
        let mut b = [0u8; 1];
        f.read_exact_at(&mut b, doomed_at.1 + 50).unwrap();
        b[0] ^= 0x40;
        f.write_all_at(&b, doomed_at.1 + 50).unwrap();
    }
    // Nothing live is affected.
    assert!(!fs.is_retained(8));
    fs.verify_all().unwrap();

    let err = fs
        .compact_with(CompactOptions {
            force_all: true,
            ..CompactOptions::default()
        })
        .unwrap_err();
    assert!(matches!(err, FlatStateError::Corrupt(_)), "{err}");
    // The store keeps working, including for keys whose records were moved
    // before the compaction stopped.
    fs.verify_all().unwrap();
    let mut rng2 = StdRng::seed_from_u64(1);
    assert_matches_model(&fs, &model, &mut rng2);
    let mut roots = Vec::new();
    for seq in 21..=24u32 {
        let mut changes: Vec<(Key, Option<Vec<u8>>)> = Vec::new();
        if seq == 21 {
            // Rewrite or delete every cold key: their previous versions are
            // exactly the records the interrupted compaction may have moved.
            for (i, k) in cold.iter().enumerate() {
                changes.push((*k, (i % 3 != 0).then(|| random_blob(&mut rng))));
            }
        }
        for k in &hot {
            if rng.gen_bool(0.5) {
                changes.push((*k, Some(random_blob(&mut rng))));
            }
        }
        roots.push((seq, apply_checked(&mut fs, &mut model, seq, &changes)));
    }
    fs.verify_all().unwrap();
    drop(fs);

    let fs = FlatState::open(c.clone())
        .unwrap_or_else(|e| panic!("restart after a failed compaction: {e}"));
    assert_eq!(fs.latest_seq(), 24, "{:?}", fs.recovery_report());
    assert_eq!(fs.recovery_report().discarded_ledgers, 0);
    assert_eq!(fs.retained_range(), Some((19, 24)));
    assert_eq!(fs.root_hash(), roots.last().unwrap().1);
    for (seq, root) in &roots {
        assert_eq!(fs.root_at(*seq), Some(*root));
    }
    fs.verify_all().unwrap();
    assert_matches_model(&fs, &model, &mut rng2);
}
