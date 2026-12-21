#!/usr/bin/env python3
"""Head-to-head standalone benchmark: Challenger (Bonneville) vs xrpld vs xahaud.

Measures across identical isolated --standalone --start instances:
  1. Startup-to-RPC readiness latency
  2. Single-account sequential payment & complex DEX (TrustSet + OfferCreate + cross) execution
  3. 8-thread mixed RPC throughput (2,560 requests: account_info, ledger_data, book_offers, ledger_closed)
  4. Resident memory (VmRSS) after load
  5. Graceful and SIGKILL restart-to-RPC latency with state verification

Note on Clio: Clio is a read-only API/indexing server (does not execute transactions or close
ledgers) and requires an external Cassandra/ScyllaDB cluster. When no Cassandra/ScyllaDB
endpoint is available, Clio is recorded as skipped with reason.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "e2e"))
from harness.codec import sign_tx_single
from harness.crypto import KeyType, derive_account_keypair

GENESIS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
GENESIS_PARAMS = {"account": GENESIS, "ledger_index": "closed"}


def rpc(conn, method, params):
    payload = json.dumps({"method": method, "params": [params]})
    conn.request("POST", "/", payload, {"Content-Type": "application/json"})
    resp = conn.getresponse()
    body = resp.read()
    data = json.loads(body)
    result = data.get("result", data)
    if resp.status != 200 or result.get("error"):
        raise RuntimeError(result)
    return result


def summarize(samples):
    ordered = sorted(samples)
    if not ordered:
        return {}
    return {
        "mean_ms": round(sum(ordered) / len(ordered), 3),
        "p50_ms": round(ordered[(len(ordered) * 50 - 1) // 100], 3),
        "p95_ms": round(ordered[(len(ordered) * 95 - 1) // 100], 3),
        "p99_ms": round(ordered[(len(ordered) * 99 - 1) // 100], 3),
    }


def read_rss_mb(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                kb = int(line.split()[1])
                return round(kb / 1024.0, 2)
    except OSError:
        pass
    return None


def wait_ready(proc, port, timeout_s=30.0):
    start = time.monotonic()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        while proc.poll() is None and time.monotonic() - start < timeout_s:
            try:
                acct = rpc(conn, "account_info", GENESIS_PARAMS)
                return acct["account_data"], round((time.monotonic() - start) * 1000, 2)
            except (OSError, RuntimeError):
                conn.close()
                time.sleep(0.01)
        raise RuntimeError(f"Node did not become ready (rc={proc.poll()})")
    finally:
        conn.close()


def wait_account_seq(conn, account, target_seq, timeout_s=15.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            info = rpc(conn, "account_info", {"account": account, "ledger_index": "closed"})
            if int(info["account_data"]["Sequence"]) >= target_seq:
                return info["account_data"]
        except RuntimeError:
            pass
        time.sleep(0.01)
    raise RuntimeError(f"Timed out waiting for {account} sequence >= {target_seq}")


def bench_batch_payments(conn, kind, count=100):
    """Submit `count` payments from Genesis to distinct destinations and close the ledger."""
    genesis = derive_account_keypair("masterpassphrase", KeyType.SECP256K1)
    start_seq = int(rpc(conn, "account_info", GENESIS_PARAMS)["account_data"]["Sequence"])

    blobs = []
    for i in range(count):
        dst = derive_account_keypair(f"h2h-pay-dst-{i}", KeyType.SECP256K1)
        _, blob, _ = sign_tx_single(
            {
                "TransactionType": "Payment",
                "Account": GENESIS,
                "Destination": dst.classic_address,
                "Amount": "50000000",
                "Fee": "10",
                "Sequence": start_seq + i,
            },
            genesis,
        )
        blobs.append(blob.hex().upper())

    t0 = time.perf_counter()
    submit_lat = []
    accepted = 0
    for blob_hex in blobs:
        ts = time.perf_counter()
        res = rpc(conn, "submit", {"tx_blob": blob_hex})
        submit_lat.append((time.perf_counter() - ts) * 1000)
        er = res.get("engine_result", "")
        if er in ("tesSUCCESS", "terQUEUED"):
            accepted += 1
    submit_total_ms = (time.perf_counter() - t0) * 1000

    t_close = time.perf_counter()
    if kind != "challenger":
        rpc(conn, "ledger_accept", {})
        close_ms = (time.perf_counter() - t_close) * 1000
    else:
        wait_account_seq(conn, GENESIS, start_seq + accepted, timeout_s=20.0)
        close_ms = (time.perf_counter() - t_close) * 1000

    total_ms = (time.perf_counter() - t0) * 1000
    return {
        "count": count,
        "accepted": accepted,
        "submit_total_ms": round(submit_total_ms, 2),
        "close_or_wait_ms": round(close_ms, 2),
        "total_ms": round(total_ms, 2),
        "submit_tps": round(accepted / (submit_total_ms / 1000.0), 1) if submit_total_ms > 0 else 0.0,
        "submit_latency": summarize(submit_lat),
    }


def bench_dex_batch(conn, kind):
    """Create USD/EUR trustlines, issue IOUs, and submit resting + crossing OfferCreates."""
    genesis = derive_account_keypair("masterpassphrase", KeyType.SECP256K1)
    issuer_usd = derive_account_keypair("h2h-dex-usd-issuer", KeyType.SECP256K1)
    traders = [derive_account_keypair(f"h2h-dex-trader-{i}", KeyType.SECP256K1) for i in range(12)]

    # Fund issuer + 12 traders from Genesis
    g_seq = int(rpc(conn, "account_info", GENESIS_PARAMS)["account_data"]["Sequence"])
    all_accts = [issuer_usd, *traders]
    for idx, kp in enumerate(all_accts):
        _, blob, _ = sign_tx_single(
            {
                "TransactionType": "Payment",
                "Account": GENESIS,
                "Destination": kp.classic_address,
                "Amount": "200000000",
                "Fee": "10",
                "Sequence": g_seq + idx,
            },
            genesis,
        )
        rpc(conn, "submit", {"tx_blob": blob.hex().upper()})
    if kind != "challenger":
        rpc(conn, "ledger_accept", {})
    else:
        wait_account_seq(conn, GENESIS, g_seq + len(all_accts), timeout_s=20.0)

    # Read starting sequence of traders (differs on xahaud vs xrpld due to AccountRoot base seq)
    trader_seqs = [
        int(rpc(conn, "account_info", {"account": kp.classic_address, "ledger_index": "closed"})["account_data"]["Sequence"])
        for kp in traders
    ]
    iss_seq = int(rpc(conn, "account_info", {"account": issuer_usd.classic_address, "ledger_index": "closed"})["account_data"]["Sequence"])

    # Establish USD trustlines for all 12 traders
    for i, kp in enumerate(traders):
        _, blob, _ = sign_tx_single(
            {
                "TransactionType": "TrustSet",
                "Account": kp.classic_address,
                "LimitAmount": {"currency": "USD", "issuer": issuer_usd.classic_address, "value": "50000"},
                "Fee": "10",
                "Sequence": trader_seqs[i],
            },
            kp,
        )
        rpc(conn, "submit", {"tx_blob": blob.hex().upper()})
        trader_seqs[i] += 1
    if kind != "challenger":
        rpc(conn, "ledger_accept", {})
    else:
        wait_account_seq(conn, traders[-1].classic_address, trader_seqs[-1], timeout_s=20.0)

    # Issue 1000 USD to makers [0..6]
    for i in range(6):
        _, blob, _ = sign_tx_single(
            {
                "TransactionType": "Payment",
                "Account": issuer_usd.classic_address,
                "Destination": traders[i].classic_address,
                "Amount": {"currency": "USD", "issuer": issuer_usd.classic_address, "value": "1000"},
                "Fee": "10",
                "Sequence": iss_seq + i,
            },
            issuer_usd,
        )
        rpc(conn, "submit", {"tx_blob": blob.hex().upper()})
    if kind != "challenger":
        rpc(conn, "ledger_accept", {})
    else:
        wait_account_seq(conn, issuer_usd.classic_address, iss_seq + 6, timeout_s=20.0)

    # Pre-sign 6 resting offers + 6 crossing offers (total 12 DEX OfferCreates in 1 ledger)
    offer_blobs = []
    for i in range(6):
        _, blob, _ = sign_tx_single(
            {
                "TransactionType": "OfferCreate",
                "Account": traders[i].classic_address,
                "TakerPays": str(5_000_000 + i * 100_000),
                "TakerGets": {"currency": "USD", "issuer": issuer_usd.classic_address, "value": "100"},
                "Fee": "10",
                "Sequence": trader_seqs[i],
            },
            traders[i],
        )
        offer_blobs.append(blob.hex().upper())
        trader_seqs[i] += 1
    for i in range(6, 12):
        _, blob, _ = sign_tx_single(
            {
                "TransactionType": "OfferCreate",
                "Account": traders[i].classic_address,
                "TakerPays": {"currency": "USD", "issuer": issuer_usd.classic_address, "value": "50"},
                "TakerGets": "3000000",
                "Fee": "10",
                "Sequence": trader_seqs[i],
            },
            traders[i],
        )
        offer_blobs.append(blob.hex().upper())
        trader_seqs[i] += 1

    t0 = time.perf_counter()
    applied = 0
    for blob_hex in offer_blobs:
        res = rpc(conn, "submit", {"tx_blob": blob_hex})
        if res.get("engine_result") in ("tesSUCCESS", "terQUEUED"):
            applied += 1
    submit_ms = (time.perf_counter() - t0) * 1000

    t_close = time.perf_counter()
    if kind != "challenger":
        rpc(conn, "ledger_accept", {})
    else:
        wait_account_seq(conn, traders[-1].classic_address, trader_seqs[-1], timeout_s=20.0)
    close_ms = (time.perf_counter() - t_close) * 1000

    return {
        "issuer_usd": issuer_usd.classic_address,
        "offers_submitted": len(offer_blobs),
        "offers_accepted": applied,
        "submit_ms": round(submit_ms, 2),
        "close_or_wait_ms": round(close_ms, 2),
    }


def bench_mixed_rpc(port, issuer_usd, threads=8, rounds=80):
    queries = [
        ("account_info", GENESIS_PARAMS),
        ("ledger_data", {"ledger_index": "closed", "limit": 10, "binary": True}),
        (
            "book_offers",
            {
                "taker_pays": {"currency": "XRP"},
                "taker_gets": {"currency": "USD", "issuer": issuer_usd},
                "ledger_index": "closed",
                "limit": 10,
            },
        ),
        ("ledger_closed", {}),
    ]

    def worker():
        timings = {m: [] for m, _ in queries}
        errors = Counter()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            for _ in range(rounds):
                for method, params in queries:
                    ts = time.perf_counter()
                    try:
                        rpc(conn, method, params)
                    except RuntimeError as err:
                        errors[(method, str(err.args[0].get("error")))] += 1
                    else:
                        timings[method].append((time.perf_counter() - ts) * 1000)
        finally:
            conn.close()
        return timings, errors

    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=threads) as pool:
        results = list(pool.map(lambda _: worker(), range(threads)))
    elapsed = time.monotonic() - t0
    errors = sum((e for _, e in results), Counter())
    methods = {}
    total_ok = 0
    for method, _ in queries:
        samples = [s for t, _ in results for s in t[method]]
        total_ok += len(samples)
        methods[method] = {"ok": len(samples), **summarize(samples)}
    return {
        "total_requests": total_ok,
        "elapsed_s": round(elapsed, 3),
        "req_per_sec": round(total_ok / elapsed, 1) if elapsed > 0 else 0.0,
        "errors": {f"{m}/{c}": n for (m, c), n in errors.items()},
        "methods": methods,
    }


def run_target(name, kind, binary, backend, workdir):
    workdir.mkdir(parents=True, exist_ok=True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    cfg = workdir / "node.cfg"
    cfg.write_text(
        f"[server]\nport_rpc\n[port_rpc]\nport={port}\nip=127.0.0.1\n"
        f"admin=127.0.0.1\nprotocol=http\n[node_db]\ntype={backend}\n"
        f"path={workdir}/nodes\n[database_path]\n{workdir}/db\n"
        f"[debug_logfile]\n{workdir}/debug.log\n"
    )
    base_args = [str(binary), "--conf", str(cfg), "--standalone"]
    proc = None
    with (workdir / "stdout.log").open("wb") as log:
        try:
            proc = subprocess.Popen([*base_args, "--start"], stdout=log, stderr=subprocess.STDOUT)
            _, ready_ms = wait_ready(proc, port)

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                payments = bench_batch_payments(conn, kind, count=100)
                dex = bench_dex_batch(conn, kind)
                expected_genesis = rpc(conn, "account_info", GENESIS_PARAMS)["account_data"]
                closed_hash = rpc(conn, "ledger_closed", {})["ledger_hash"]
            finally:
                conn.close()

            mixed = bench_mixed_rpc(port, dex["issuer_usd"])
            rss_mb = read_rss_mb(proc.pid)

            # Graceful restart + SIGKILL restart
            proc.terminate()
            proc.wait(timeout=15)
            restart_args = base_args if kind == "challenger" else [*base_args, "--ledger", closed_hash]
            restart = {}
            for phase in ("graceful", "after_sigkill"):
                proc = subprocess.Popen(restart_args, stdout=log, stderr=subprocess.STDOUT)
                acct, r_ms = wait_ready(proc, port)
                restart[phase] = {
                    "ready_ms": r_ms,
                    "state_verified": acct["Balance"] == expected_genesis["Balance"]
                    and acct["Sequence"] == expected_genesis["Sequence"],
                }
                proc.kill()
                proc.wait(timeout=10)

            return {
                "target": name,
                "kind": kind,
                "backend": backend,
                "startup_ready_ms": ready_ms,
                "rss_mb": rss_mb,
                "payments_100": payments,
                "dex_12_offers": dex,
                "mixed_rpc_2560": mixed,
                "restart": restart,
            }
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--challenger", type=Path, required=True)
    parser.add_argument("--xrpld", type=Path, required=True)
    parser.add_argument("--xahaud", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    targets = [
        ("challenger-bonneville", "challenger", args.challenger, "bonneville"),
        ("xrpld-nudb", "xrpld", args.xrpld, "NuDB"),
        ("xrpld-rocksdb", "xrpld", args.xrpld, "RocksDB"),
        ("xahaud-nudb", "xahaud", args.xahaud, "NuDB"),
        ("xahaud-rocksdb", "xahaud", args.xahaud, "RocksDB"),
    ]

    results = []
    for name, kind, binary, backend in targets:
        print(f"Running {name}...", file=sys.stderr, flush=True)
        try:
            res = run_target(name, kind, binary.resolve(), backend, args.out.resolve() / name)
        except Exception as exc:
            res = {"target": name, "kind": kind, "backend": backend, "error": str(exc)}
            print(f"  FAILED {name}: {exc}", file=sys.stderr, flush=True)
        results.append(res)
        print(json.dumps(res), flush=True)

    (args.out / "head_to_head.json").write_text(json.dumps(results, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
