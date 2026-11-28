//! Soak test: a long random interleaving of ledgers, compactions, checkpoints,
//! clean restarts, restarts without a checkpoint, simulated torn tails and
//! retention changes, checked after every step against a reference model.
//!
//! `SOAK_ROUNDS` (default 120) and `SOAK_SEED` (default 1) control the run:
//!
//! ```text
//! SOAK_ROUNDS=5000 SOAK_SEED=42 cargo test -p xrpl-bonneville --release --test soak -- --nocapture
//! ```

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use common::*;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use xrpl_bonneville::{CompactOptions, FlatState, FlatStateConfig, Hash, HashIndexMode, SyncMode};

struct Snap {
    root: Hash,
    model: Model,
    /// Log append position right after the ledger.
    log_end: (u32, u64),
}

struct Soak {
    dir: PathBuf,
    cfg: FlatStateConfig,
    fs: Option<FlatState>,
    model: Model,
    snaps: BTreeMap<u32, Snap>,
    rng: StdRng,
    log: Vec<String>,
}

fn segment_file(dir: &Path, id: u32) -> PathBuf {
    dir.join(format!("objects-{id:06}.log"))
}

impl Soak {
    fn fs(&self) -> &FlatState {
        self.fs.as_ref().expect("store open")
    }

    fn note(&mut self, what: String) {
        if std::env::var_os("SOAK_VERBOSE").is_some() {
            eprintln!("[soak] {what}");
        }
        self.log.push(what);
        if self.log.len() > 40 {
            self.log.remove(0);
        }
    }

    fn fail(&self, msg: String) -> ! {
        panic!("{msg}\nlast operations:\n  {}", self.log.join("\n  "));
    }

    fn reopen(&mut self) {
        self.fs = None;
        match FlatState::open(self.cfg.clone()) {
            Ok(fs) => self.fs = Some(fs),
            Err(e) => self.fail(format!("open failed: {e}")),
        }
    }

    /// After a restart the store may legitimately be at an earlier ledger (torn
    /// tail). Whatever it is at must be a ledger we committed; forget the rest.
    fn resync(&mut self) {
        let seq = self.fs().latest_seq();
        if seq == 0 {
            // Even the first ledger was torn: an empty store is the committed state.
            self.snaps.clear();
            self.model.clear();
            return;
        }
        let Some(snap) = self.snaps.get(&seq) else {
            self.fail(format!("store came back at unknown ledger {seq}"));
        };
        self.model = snap.model.clone();
        self.snaps.retain(|s, _| *s <= seq);
    }

    fn check(&mut self, deep: bool) {
        let fs = self.fs.as_ref().expect("store open");
        let latest = fs.latest_seq();
        let expect_root = self.snaps.get(&latest).map_or([0u8; 32], |s| s.root);
        if fs.root_hash() != expect_root {
            self.fail(format!("root mismatch at ledger {latest}"));
        }
        if fs.stats().objects != self.model.len() as u64 {
            self.fail(format!(
                "object count {} vs model {}",
                fs.stats().objects,
                self.model.len()
            ));
        }
        let retained = fs.stats().retained_ledgers;
        if retained > self.cfg.retention.max(1) || (latest != 0 && retained == 0) {
            self.fail(format!("{retained} ledgers retained"));
        }
        let mut seen = 0;
        for (seq, snap) in &self.snaps {
            let Some(root) = fs.root_at(*seq) else {
                continue;
            };
            seen += 1;
            if root != snap.root {
                self.fail(format!("historical root mismatch at ledger {seq}"));
            }
            for (k, v) in snap.model.iter().take(8) {
                if fs.get_at(*seq, k).unwrap().as_deref() != Some(v.as_slice()) {
                    self.fail(format!("get_at({seq}) returned a wrong value"));
                }
            }
            if deep {
                if let Err(e) = fs.verify_ledger(*seq) {
                    self.fail(format!("verify_ledger({seq}): {e}"));
                }
            }
        }
        if seen != retained {
            self.fail(format!(
                "{retained} ledgers retained but only {seen} of them are known"
            ));
        }
        if deep {
            let mut rng = StdRng::seed_from_u64(u64::from(latest));
            assert_matches_model(fs, &self.model, &mut rng);
        } else {
            for (k, v) in self.model.iter().take(16) {
                if fs.get(k).unwrap().as_deref() != Some(v.as_slice()) {
                    self.fail("get returned a wrong value".into());
                }
            }
        }
    }

    fn apply(&mut self) {
        let seq = self.fs().latest_seq() + self.rng.gen_range(1..=2);
        let changes = match self.rng.gen_range(0..12) {
            0 => Vec::new(),
            1 => {
                let n = self.rng.gen_range(200..600);
                random_changes(&mut self.rng, &self.model, n, 50, 50)
            }
            2 => {
                // Mass deletion.
                let n = self.model.len() / 2;
                random_changes(&mut self.rng, &self.model, 0, 0, n)
            }
            _ => {
                let (i, u, d) = (
                    self.rng.gen_range(0..60),
                    self.rng.gen_range(0..80),
                    self.rng.gen_range(0..50),
                );
                random_changes(&mut self.rng, &self.model, i, u, d)
            }
        };
        self.note(format!("apply ledger {seq} with {} changes", changes.len()));
        let fs = self.fs.as_mut().expect("store open");
        let root = apply_checked(fs, &mut self.model, seq, &changes);
        let log_end = fs.log_position();
        self.snaps.insert(
            seq,
            Snap {
                root,
                model: self.model.clone(),
                log_end,
            },
        );
        // Keep only what could still be retained, plus slack for rollbacks.
        while self.snaps.len() > 40 {
            let first = *self.snaps.keys().next().unwrap();
            self.snaps.remove(&first);
        }
    }

    /// Cuts bytes off the end of the journal and/or the newest log segment, the
    /// way a crash before `fsync` would, without reaching below the checkpoint.
    fn torn_tail(&mut self) {
        let checkpoint_seq = self.fs().detail().checkpoint_seq;
        let (active, end) = self.fs().log_position();
        self.fs = None;
        let journal = self.dir.join("journal.log");
        let jlen = std::fs::metadata(&journal).unwrap().len();
        // Kept so the run can continue if the damage is (legitimately) fatal.
        let journal_backup = std::fs::read(&journal).unwrap();
        let mut log_backup = None;
        let mut cut_made = false;
        if self.rng.gen_bool(0.6) {
            cut_made = true;
            let cut = jlen - self.rng.gen_range(0..=jlen.min(4000));
            std::fs::OpenOptions::new()
                .write(true)
                .open(&journal)
                .unwrap()
                .set_len(cut)
                .unwrap();
            self.note(format!("crash: journal cut to {cut}/{jlen}"));
        }
        if active != 0 && self.rng.gen_bool(0.6) {
            // Never cut below what the newest checkpoint already depends on.
            let floor = match checkpoint_seq {
                None => 0,
                Some(c) => match self.snaps.get(&c) {
                    // The checkpoint was taken with this segment as its tail.
                    Some(s) if s.log_end.0 == active => s.log_end.1,
                    // The active segment was created after the checkpoint.
                    Some(_) => 0,
                    // Too old to reason about: leave the log alone.
                    None => end,
                },
            };
            if floor < end {
                let cut = self.rng.gen_range(floor..=end);
                let path = segment_file(&self.dir, active);
                if path.exists() {
                    log_backup = Some((path.clone(), std::fs::read(&path).unwrap()));
                    cut_made = true;
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(&path)
                        .unwrap()
                        .set_len(cut)
                        .unwrap();
                    self.note(format!("crash: log segment {active} cut to {cut}/{end}"));
                }
            }
        }
        match FlatState::open(self.cfg.clone()) {
            Ok(fs) => self.fs = Some(fs),
            Err(e) => {
                // Without any checkpoint, losing the start of the journal or the
                // oldest ledger's records leaves nothing to come back to. Failing
                // loudly is the right answer; anything else is a bug.
                if checkpoint_seq.is_some() || !cut_made {
                    self.fail(format!("open after torn tail failed: {e}"));
                }
                self.note(format!(
                    "unrecoverable without a checkpoint ({e}); files restored"
                ));
                std::fs::write(&journal, &journal_backup).unwrap();
                if let Some((path, bytes)) = &log_backup {
                    std::fs::write(path, bytes).unwrap();
                }
                self.reopen();
            }
        }
        let r = self.fs().recovery_report().clone();
        self.note(format!("recovered at {}: {r:?}", self.fs().latest_seq()));
        self.resync();
    }
}

#[test]
fn soak_random_operations() {
    let rounds: usize = std::env::var("SOAK_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(120);
    let seed: u64 = std::env::var("SOAK_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let tmp = TempDir::new("soak");
    let dir = tmp.join("live");
    let mut rng = StdRng::seed_from_u64(seed);
    let mut cfg = test_cfg(dir.clone());
    cfg.retention = rng.gen_range(1..=7);
    cfg.segment_bytes = [8 << 10, 32 << 10, 256 << 10][rng.gen_range(0..3)];
    cfg.checkpoint_every = [0, 3, 10][rng.gen_range(0..3)];
    cfg.hash_index = [
        HashIndexMode::Off,
        HashIndexMode::Recent,
        HashIndexMode::Full,
    ][rng.gen_range(0..3)];
    // Half of the seeds run the durable (`fsync`) commit paths.
    cfg.sync = [
        SyncMode::Never,
        SyncMode::Never,
        SyncMode::PerLedger,
        SyncMode::EveryN(3),
    ][rng.gen_range(0..4)];
    let fs = FlatState::create(cfg.clone()).unwrap();
    let mut s = Soak {
        dir,
        cfg,
        fs: Some(fs),
        model: Model::new(),
        snaps: BTreeMap::new(),
        rng,
        log: Vec::new(),
    };
    s.note(format!("config {:?}", s.cfg));
    // Start from a bulk load half of the time.
    if s.rng.gen_bool(0.5) {
        for _ in 0..s.rng.gen_range(1..800) {
            let (k, v) = (random_key(&mut s.rng), random_blob(&mut s.rng));
            s.model.insert(k, v);
        }
        let root = shamap_root(&s.model);
        let model = s.model.clone();
        let fs = s.fs.as_mut().unwrap();
        fs.bulk_load(
            1,
            &header(1, root),
            model.iter().map(|(k, v)| (*k, v.clone())),
        )
        .unwrap();
        let log_end = fs.log_position();
        s.snaps.insert(
            1,
            Snap {
                root,
                model,
                log_end,
            },
        );
        s.note("bulk load at ledger 1".into());
    }
    for round in 0..rounds {
        match s.rng.gen_range(0..100) {
            0..=61 => s.apply(),
            62..=69 => {
                let st = s.fs.as_mut().unwrap().compact().unwrap();
                s.note(format!("compact: {st:?}"));
            }
            70..=73 => {
                let st =
                    s.fs.as_mut()
                        .unwrap()
                        .compact_with(CompactOptions {
                            force_all: true,
                            ..CompactOptions::default()
                        })
                        .unwrap();
                s.note(format!("full compact: {st:?}"));
            }
            74..=79 => {
                s.fs.as_mut().unwrap().checkpoint().unwrap();
                s.note("checkpoint".into());
            }
            80..=86 => {
                s.note("clean restart".into());
                let before = s.fs().latest_seq();
                s.reopen();
                assert_eq!(s.fs().latest_seq(), before, "a clean restart loses nothing");
            }
            87..=90 => {
                s.note("restart without checkpoint".into());
                let before = s.fs().latest_seq();
                s.fs = None;
                let _ = std::fs::remove_file(s.dir.join("checkpoint.bin"));
                s.reopen();
                assert_eq!(s.fs().latest_seq(), before, "a log rebuild loses nothing");
            }
            91..=96 => s.torn_tail(),
            _ => {
                s.cfg.retention = s.rng.gen_range(1..=7);
                s.note(format!("restart with retention {}", s.cfg.retention));
                s.reopen();
            }
        }
        let deep = round % 7 == 0 || round + 1 == rounds;
        s.check(deep);
    }
    s.fs().verify_all().unwrap();
}
