//! storebench: flat state store vs rippled's SHAMap node-store layout on real
//! NuDB and RocksDB. See README.md for the full command sequence.

mod backend;
mod cache;
mod data;
mod engine;
#[cfg(feature = "flat")]
mod flat;
mod metrics;
mod rtree;
mod util;
mod workloads;

use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{json, Value};

use backend::RocksProfile;
use data::{Dataset, SynthSpec};
use engine::{open_engine, Engine, EngineKind, EngineOpts};
use util::{hex_upper, Args};

const USAGE: &str = "\
storebench <command> [options]

  synth    --out DIR [--objects N] [--ledgers L] [--changes C] [--seed S]
  mkprefix --raw DIR --out DIR [--files N]        (smoke data from the raw download)
  prep     --data DIR --work DIR [--ledgers N] [--reads N] [--seed S]
  load     --engine E --db DIR --data DIR [--limit N] [--no-verify] [--force]
  replay   --engine E --db DIR --data DIR [--ledgers N] [--no-verify]
  read     --engine E --db DIR --keys FILE [--count N] [--threads T] [--passes P]
           [--drop-caches] [--max-secs S] [--label L]
  succ     --engine E --db DIR --work DIR [--passes P] [--drop-caches]
  peer     --engine E --db DIR --work DIR [--back 100]
  restart  --engine E --db DIR --work DIR --data DIR [--drop-caches]
  digests  --engine E --db DIR --work DIR [--sample N] [--back 100]
  env      [--db DIR]

engine options (all commands that take --engine flat|nudb|rocksdb):
  --cache-mb M        baselines: tree-node cache byte budget
  --cache-items N     baselines: tree-node cache item limit (rippled TreeCacheSize)
  --rocks-profile P   default | classic
  --nudb-burst-mb M   default 32 (rippled BurstSize at node_size large)
  --sync-per-ledger   fsync every ledger batch (default: no fsync per ledger)
  --flat-retention N  --flat-hash-index off|recent|full  --flat-checkpoint-every N
  --out FILE          write the JSON result there (always printed to stdout)
";

fn engine_opts(a: &Args) -> Result<EngineOpts, String> {
    Ok(EngineOpts {
        kind: EngineKind::parse(a.req("engine")?)?,
        db: PathBuf::from(a.req("db")?),
        cache_bytes: a.num::<u64>("cache-mb", 0)? * 1024 * 1024,
        cache_items: a.num::<u64>("cache-items", 0)?,
        rocks_profile: RocksProfile::parse(a.opt("rocks-profile").unwrap_or("default"))?,
        nudb_burst_mb: a.num("nudb-burst-mb", 32)?,
        nudb_block_size: a.num("nudb-block-size", 4096)?,
        sync_per_ledger: a.flag("sync-per-ledger"),
        flat_retention: a.num("flat-retention", 256)?,
        flat_hash_index: a.opt("flat-hash-index").unwrap_or("recent").to_owned(),
        flat_checkpoint_every: a.num("flat-checkpoint-every", 1000)?,
        no_verify: a.flag("no-verify"),
    })
}

/// Wraps a workload result with everything needed to interpret it.
fn envelope(
    cmd: &str,
    argv: &[String],
    opts: Option<&EngineOpts>,
    result: Value,
    engine: Option<&dyn Engine>,
) -> Value {
    let db = opts.map(|o| o.db.as_path());
    let mut v = json!({
        "command": cmd,
        "argv": argv,
        "unix_time": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        "engine_opts": opts.map(EngineOpts::json),
        "result": result,
        "peak_rss_bytes": metrics::peak_rss_bytes(),
        "rss_bytes": metrics::rss_bytes(),
        "environment": metrics::environment(db),
    });
    if let Some(e) = engine {
        v["engine"] = json!(e.kind().label());
        v["engine_stats"] = e.stats();
        v["engine_index_ram_bytes"] = json!(e.index_ram_bytes());
        v["latest_seq"] = json!(e.latest_seq());
        v["root"] = json!(hex_upper(&e.root()));
    }
    if let Some(d) = db {
        v["disk"] = metrics::dir_json(d);
    }
    v
}

fn emit(a: &Args, v: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    if let Some(out) = a.opt("out") {
        if let Some(parent) = Path::new(out).parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(out, &text).map_err(|e| format!("{out}: {e}"))?;
        eprintln!("wrote {out}");
    }
    println!("{text}");
    Ok(())
}

fn maybe_drop_caches(a: &Args, db: &Path) -> Result<Value, String> {
    if !a.flag("drop-caches") {
        return Ok(json!({
            "dropped": false,
            "db_bytes_in_page_cache": metrics::dir_resident_bytes(db),
        }));
    }
    let v = metrics::drop_caches(db);
    if v["dropped"] != json!(true) {
        return Err(
            "drop_caches failed (needs passwordless `sudo tee /proc/sys/vm/drop_caches`)"
                .to_owned(),
        );
    }
    Ok(v)
}

fn run(start: Instant, argv: &[String]) -> Result<i32, String> {
    let Some(cmd) = argv.first().map(String::as_str) else {
        eprint!("{USAGE}");
        return Ok(1);
    };
    let a = Args::parse(&argv[1..])?;
    match cmd {
        "synth" => {
            let out = PathBuf::from(a.req("out")?);
            let spec = SynthSpec {
                objects: a.num("objects", 200_000)?,
                ledgers: a.num("ledgers", 50)?,
                changes_per_ledger: a.num("changes", 1_000)?,
                seed: a.num("seed", 1)?,
                base_seq: a.num("base-seq", 1_000_000)?,
            };
            data::generate_synthetic(&out, &spec)?;
            println!("synthetic dataset written to {}", out.display());
            Ok(0)
        }
        "mkprefix" => {
            let (records, ledgers) = data::assemble_prefix(
                Path::new(a.req("raw")?),
                Path::new(a.req("out")?),
                a.num("files", 100_000)?,
            )?;
            println!("prefix dataset: {records} objects, {ledgers} ledger diffs (NOT verifiable against account_hash)");
            Ok(0)
        }
        "prep" => {
            let ds = Dataset::open(Path::new(a.req("data")?))?;
            let (links, broken) = ds.verify_header_chain();
            let mut v = workloads::prepare(
                &ds,
                Path::new(a.req("work")?),
                a.num("ledgers", 1000)?,
                a.num("reads", 1_000_000)?,
                a.num("seed", 20261128)?,
            )?;
            v["header_chain_links_verified"] = json!(links);
            v["header_chain_first_break"] = json!(broken);
            emit(&a, &envelope(cmd, argv, None, v, None))?;
            Ok(0)
        }
        "env" => {
            let db = a.opt("db").map(PathBuf::from);
            emit(&a, &metrics::environment(db.as_deref()))?;
            Ok(0)
        }
        "load" => {
            let opts = engine_opts(&a)?;
            let ds = Dataset::open(Path::new(a.req("data")?))?;
            if opts.db.exists() {
                if !a.flag("force") {
                    return Err(format!(
                        "{} exists (use --force to replace it)",
                        opts.db.display()
                    ));
                }
                engine::wipe_db(&opts.db)?;
            }
            engine::mark_db(&opts.db)?;
            let verify = !a.flag("no-verify");
            let mut e = open_engine(&opts, true)?;
            let mut r = workloads::bulk_load(&mut e, &ds, a.num("limit", 0)?, verify)?;
            let ok = r["root_matches_account_hash"].as_bool().unwrap_or(false);
            let v0 = envelope(cmd, argv, Some(&opts), json!(null), Some(e.as_ref()));
            let t = Instant::now();
            e.close()?;
            r["close_secs"] = json!(t.elapsed().as_secs_f64());
            let mut v = v0;
            v["result"] = r;
            v["peak_rss_bytes"] = json!(metrics::peak_rss_bytes());
            v["disk"] = metrics::dir_json(&opts.db);
            v["process_io_total"] = metrics::ProcIo::now().json();
            emit(&a, &v)?;
            Ok(if verify && !ok { 2 } else { 0 })
        }
        "replay" => {
            let opts = engine_opts(&a)?;
            let ds = Dataset::open(Path::new(a.req("data")?))?;
            let verify = !a.flag("no-verify");
            let mut e = open_engine(&opts, false)?;
            let o = workloads::ReplayOpts {
                ledgers: a.num("ledgers", 1000)?,
                verify,
                lenient: a.flag("no-verify"),
            };
            let mut r = workloads::replay(&mut e, &ds, &opts.db, &o)?;
            let failed = r["verification"].as_str() == Some("FAILED");
            let mut v = envelope(cmd, argv, Some(&opts), json!(null), Some(e.as_ref()));
            let t = Instant::now();
            e.close()?;
            r["close_secs"] = json!(t.elapsed().as_secs_f64());
            v["result"] = r;
            v["peak_rss_bytes"] = json!(metrics::peak_rss_bytes());
            v["disk"] = metrics::dir_json(&opts.db);
            v["process_io_total"] = metrics::ProcIo::now().json();
            emit(&a, &v)?;
            Ok(if failed { 2 } else { 0 })
        }
        "read" => {
            let opts = engine_opts(&a)?;
            let keys = workloads::read_keys(Path::new(a.req("keys")?), a.num("count", 1_000_000)?)?;
            let dropped = maybe_drop_caches(&a, &opts.db)?;
            let t = Instant::now();
            let e = open_engine(&opts, false)?;
            let open_secs = t.elapsed().as_secs_f64();
            let mut r = workloads::point_reads(
                e.as_ref(),
                &keys,
                a.num("threads", 1)?,
                a.num("passes", 2)?,
                a.num("max-secs", 0.0)?,
            )?;
            r["label"] = json!(a.opt("label").unwrap_or(""));
            r["caches_dropped_before"] = dropped;
            r["open_secs"] = json!(open_secs);
            emit(&a, &envelope(cmd, argv, Some(&opts), r, Some(e.as_ref())))?;
            e.close()?;
            Ok(0)
        }
        "succ" => {
            let opts = engine_opts(&a)?;
            let work = PathBuf::from(a.req("work")?);
            let q = workloads::read_succ(&work.join(workloads::F_SUCC), a.num("count", 100_000)?)?;
            let dropped = maybe_drop_caches(&a, &opts.db)?;
            let e = open_engine(&opts, false)?;
            let mut r = workloads::succ_scans(
                e.as_ref(),
                &q,
                a.num("threads", 1)?,
                a.num("passes", 2)?,
                a.num("max-secs", 0.0)?,
            )?;
            r["caches_dropped_before"] = dropped;
            emit(&a, &envelope(cmd, argv, Some(&opts), r, Some(e.as_ref())))?;
            e.close()?;
            Ok(0)
        }
        "peer" => {
            let opts = engine_opts(&a)?;
            let work = PathBuf::from(a.req("work")?);
            let n = a.num("count", 20_000)?;
            let ids = workloads::read_node_ids(&work.join(workloads::F_NODEIDS), n)?;
            let recent = workloads::read_node_ids(&work.join(workloads::F_RECENT), usize::MAX)?;
            let dropped = maybe_drop_caches(&a, &opts.db)?;
            let e = open_engine(&opts, false)?;
            let mut r = workloads::peer_serving(
                e.as_ref(),
                &ids,
                &recent,
                a.num("back", 100)?,
                a.num("max-secs", 0.0)?,
            )?;
            r["caches_dropped_before"] = dropped;
            emit(&a, &envelope(cmd, argv, Some(&opts), r, Some(e.as_ref())))?;
            e.close()?;
            Ok(0)
        }
        "restart" => {
            let opts = engine_opts(&a)?;
            let work = PathBuf::from(a.req("work")?);
            let ds = Dataset::open(Path::new(a.req("data")?))?;
            let keys = workloads::read_keys(&work.join(workloads::F_UNIFORM), 16)?;
            let dropped = maybe_drop_caches(&a, &opts.db)?;
            // The clock starts here: everything a restarted server must do
            // before it can answer its first read.
            let t0 = Instant::now();
            let io0 = metrics::ProcIo::now();
            let e = open_engine(&opts, false)?;
            let open_secs = t0.elapsed().as_secs_f64();
            let root = e.verify_latest()?;
            let verified_secs = t0.elapsed().as_secs_f64();
            let first = e.get(&keys[0])?;
            let first_read_secs = t0.elapsed().as_secs_f64();
            let io = metrics::ProcIo::now().since(&io0);
            let seq = e.latest_seq();
            let want = ds.account_hash(seq);
            let ok = want == Some(root) && e.root() == root;
            let r = json!({
                "workload": "W6_restart",
                "caches_dropped_before": dropped,
                "latest_seq": seq,
                "open_secs": open_secs,
                "root_verified_secs": verified_secs,
                "first_read_secs": first_read_secs,
                "first_read_found": first.is_some(),
                "root": hex_upper(&root),
                "expected_account_hash": want.map(|h| hex_upper(&h)),
                "root_matches_account_hash": ok,
                "process_start_to_clock_start_secs": t0.duration_since(start).as_secs_f64(),
                "io": io.json(),
            });
            emit(&a, &envelope(cmd, argv, Some(&opts), r, Some(e.as_ref())))?;
            e.close()?;
            Ok(if ok || a.flag("no-verify") { 0 } else { 2 })
        }
        "digests" => {
            let opts = engine_opts(&a)?;
            let work = PathBuf::from(a.req("work")?);
            let n = a.num("sample", 50_000)?;
            let uniform = workloads::read_keys(&work.join(workloads::F_UNIFORM), n)?;
            let hot = workloads::read_keys(&work.join(workloads::F_HOT), n)?;
            let succ = workloads::read_succ(&work.join(workloads::F_SUCC), usize::MAX)?;
            let ids = workloads::read_node_ids(&work.join(workloads::F_NODEIDS), usize::MAX)?;
            let recent = workloads::read_node_ids(&work.join(workloads::F_RECENT), usize::MAX)?;
            let e = open_engine(&opts, false)?;
            let r = workloads::result_digests(
                e.as_ref(),
                &uniform,
                &hot,
                &succ,
                &ids,
                &recent,
                a.num("back", 100)?,
            )?;
            emit(&a, &envelope(cmd, argv, Some(&opts), r, Some(e.as_ref())))?;
            e.close()?;
            Ok(0)
        }
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(0)
        }
        other => Err(format!("unknown command `{other}`\n{USAGE}")),
    }
}

fn main() {
    let start = Instant::now();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(start, &argv) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("storebench: error: {e}");
            std::process::exit(1);
        }
    }
}
