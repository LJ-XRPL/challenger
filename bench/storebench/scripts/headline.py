#!/usr/bin/env python3
"""Prints the headline numbers of a run, copied verbatim from results.json.

    scripts/headline.py <run-dir>

No rounding, no unit conversion: each line is `path = value` exactly as stored,
so a summary can quote them without transcription errors.
"""
import json
import os
import sys

run = sys.argv[1].rstrip("/")
with open(os.path.join(run, "results.json")) as f:
    res = json.load(f)
steps = res["steps"]


def get(v, path):
    for k in path.split("."):
        if isinstance(v, dict) and k in v:
            v = v[k]
        elif isinstance(v, list) and k.isdigit() and int(k) < len(v):
            v = v[int(k)]
        else:
            return None
    return v


def show(step, path):
    v = get(steps.get(step), path)
    if v is not None:
        print(f"{step}:{path} = {v}")


print(f"run_dir = {res['run_dir']}")
print(f"baseline_cache_mb = {res['baseline_cache_mb']}")
print(f"failed_steps = {res['failed_steps']}")
for k in ("base_seq", "latest_seq", "ledgers", "state_objects", "header_chain_links_verified", "header_chain_first_break"):
    print(f"prep:{k} = {get(res, 'prep.' + k)}")

for e in ("flat", "nudb", "rocksdb"):
    show(f"{e}/load", "result.objects")
    show(f"{e}/load", "result.load_wall_secs")
    show(f"{e}/load", "result.objects_per_sec")
    show(f"{e}/load", "result.final_sync_secs")
    show(f"{e}/load", "result.settle_secs")
    show(f"{e}/load", "result.verification")
    show(f"{e}/load", "result.root")
    show(f"{e}/load", "result.total_including_sync_and_settle.device_write_bytes")
    show(f"{e}/load", "disk.disk_bytes")
    show(f"{e}/load", "peak_rss_bytes")
    for c in ("main", "default", "1thread"):
        s = f"{e}/replay-{c}"
        if s not in steps:
            continue
        for p in ("result.ledgers_applied", "result.ledgers_verified", "result.verification", "result.first_mismatch",
                  "result.apply_total_secs", "result.ledgers_per_sec", "result.per_ledger_latency.p50_us",
                  "result.per_ledger_latency.p99_us", "result.per_ledger_latency.max_us",
                  "result.logical_changed_bytes", "result.device_write_bytes_loop",
                  "result.device_write_bytes_incl_final_sync", "result.device_write_bytes_incl_settle",
                  "result.device_write_bytes_per_ledger_max",
                  "result.write_amplification_incl_final_sync", "result.write_amplification_incl_settle",
                  "result.disk_growth_bytes", "result.explicit_checkpoint_after_replay",
                  "engine_index_ram_bytes", "engine_stats.flat_stats.tree_ram_bytes",
                  "engine_stats.flat_stats.index_ram_bytes", "engine_stats.cache_accounted_bytes",
                  "peak_rss_bytes", "disk.disk_bytes", "root"):
            show(s, p)
        for name in ("read-uniform-1t", "read-uniform-8t", "read-hot-1t", "read-hot-8t", "succ", "read-uniform-8t-memcap"):
            s = f"{e}/{name}-{c}"
            for i in (0, 1, 2, 3):
                for p in ("completed", "ops_per_sec", "latency.p50_us", "latency.p99_us", "device_read_bytes"):
                    show(s, f"result.passes.{i}.{p}")
        s = f"{e}/peer-{c}"
        for k in ("node_by_id_latest", "node_by_id_older", "by_hash"):
            for p in ("ops_per_sec", "latency.p50_us", "latency.p99_us", "found", "completed"):
                show(s, f"result.{k}.{p}")
        show(s, "result.by_hash_missing")
        show(s, "result.by_hash_wrong_content")
        for kind in ("cold", "warm"):
            s = f"{e}/restart-{kind}-{c}"
            for p in ("open_secs", "root_verified_secs", "first_read_secs", "root_matches_account_hash"):
                show(s, f"result.{p}")
        s = f"{e}/digests-{c}"
        for k in ("get_uniform.digest", "get_hot.digest", "succ.digest", "node_by_id_latest.digest",
                  "node_by_id_older.digest", "by_hash.answered_digest"):
            show(s, f"result.{k}")
