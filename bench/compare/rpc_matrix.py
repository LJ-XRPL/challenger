#!/usr/bin/env python3
"""Head-to-head XRPL JSON-RPC scaling benchmark: Challenger vs xrpld vs xahaud vs Clio.

Uses multiple worker processes (avoiding Python GIL contention) with persistent HTTP/1.1
keep-alive connections across a matched mixed-RPC workload:
  - account_info
  - ledger_data (1 binary page)
  - book_offers (XRP/USD)
  - ledger_closed

Example:
  python3 bench/compare/rpc_matrix.py \
    --target challenger=http://127.0.0.1:5005 \
    --target xrpld=http://127.0.0.1:5006 \
    --target xahaud=http://127.0.0.1:5007 \
    --target clio=http://127.0.0.1:5008 \
    --json bench/compare/results.json
"""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor
import http.client
import json
import math
import os
import sys
import time
from urllib.parse import urlparse


GENESIS_ACCOUNT = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
USD_ISSUER = "rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B"  # Bitstamp (for mainnet profile)


def build_payloads(profile: str, account: str, workload: str = "core", native_currency: str = "XRP") -> list[tuple[str, bytes]]:
    ledger_idx = "validated" if profile == "mainnet" else "closed"
    issuer = USD_ISSUER if profile == "mainnet" else account
    core_queries = [
        ("account_info", {"method": "account_info", "params": [{"account": account, "ledger_index": ledger_idx}]}),
        ("ledger_data", {"method": "ledger_data", "params": [{"ledger_index": ledger_idx, "limit": 1, "binary": True}]}),
        (
            "book_offers",
            {
                "method": "book_offers",
                "params": [
                    {
                        "taker_pays": {"currency": native_currency},
                        "taker_gets": {"currency": "USD", "issuer": issuer},
                        "ledger_index": ledger_idx,
                        "limit": 10,
                    }
                ],
            },
        ),
        ("ledger_closed", {"method": "ledger_closed", "params": [{}]}),
    ]
    if workload == "core":
        queries = core_queries
    else:
        # 12-method varied XRPL RPC mix: account state, owner-dir scans, DEX, history, ledger, fee/status
        queries = core_queries + [
            ("account_lines", {"method": "account_lines", "params": [{"account": account, "ledger_index": ledger_idx, "limit": 20}]}),
            ("account_objects", {"method": "account_objects", "params": [{"account": account, "ledger_index": ledger_idx, "limit": 20}]}),
            ("account_offers", {"method": "account_offers", "params": [{"account": account, "ledger_index": ledger_idx, "limit": 20}]}),
            ("account_currencies", {"method": "account_currencies", "params": [{"account": account, "ledger_index": ledger_idx}]}),
            ("account_tx", {"method": "account_tx", "params": [{"account": account, "limit": 10}]}),
            ("gateway_balances", {"method": "gateway_balances", "params": [{"account": account, "ledger_index": ledger_idx}]}),
            ("ledger", {"method": "ledger", "params": [{"ledger_index": ledger_idx, "transactions": True}]}),
            ("fee", {"method": "fee", "params": [{}]}),
        ]
    return [(name, json.dumps(q, separators=(",", ":")).encode("utf-8")) for name, q in queries]


def _worker_run(args: tuple[str, int, str, bool, list[tuple[str, bytes]], int, float]) -> tuple[list[float], dict[str, list[float]], int]:
    host, port, path, use_tls, payloads, count, timeout = args
    headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
    latencies_ms: list[float] = []
    per_method: dict[str, list[float]] = {name: [] for name, _ in payloads}
    errors = 0
    conn = None

    def connect():
        if use_tls:
            return http.client.HTTPSConnection(host, port, timeout=timeout)
        return http.client.HTTPConnection(host, port, timeout=timeout)

    try:
        conn = connect()
        n_payloads = len(payloads)
        for i in range(count):
            mname, body = payloads[i % n_payloads]
            t0 = time.perf_counter()
            try:
                conn.request("POST", path, body=body, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                dt_ms = (time.perf_counter() - t0) * 1000.0
                if resp.status != 200:
                    errors += 1
                    continue
                parsed = json.loads(raw)
                res = parsed.get("result") if isinstance(parsed, dict) else None
                if not isinstance(res, dict) or res.get("error") or res.get("status") != "success":
                    errors += 1
                else:
                    latencies_ms.append(dt_ms)
                    per_method[mname].append(dt_ms)
            except Exception:
                errors += 1
                try:
                    conn.close()
                except Exception:
                    pass
                conn = connect()
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return latencies_ms, per_method, errors


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(math.ceil((pct / 100.0) * len(sorted_vals))) - 1))
    return sorted_vals[idx]


def sanitize_url(url: str) -> str:
    """Strip any embedded credentials and query params before logging or writing JSON."""
    u = urlparse(url)
    host = u.hostname or "127.0.0.1"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{u.port}" if u.port else ""
    path = u.path or "/"
    return f"{u.scheme}://{host}{port}{path}"


def validate_url(url: str) -> None:
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError(f"invalid HTTP(S) URL: {url!r}")
    _ = u.port  # raises ValueError on malformed port


def probe_server(url: str, timeout: float) -> dict:
    u = urlparse(url)
    use_tls = u.scheme == "https"
    host = u.hostname or "127.0.0.1"
    port = u.port or (443 if use_tls else 80)
    path = u.path or "/"
    conn = (
        http.client.HTTPSConnection(host, port, timeout=timeout)
        if use_tls
        else http.client.HTTPConnection(host, port, timeout=timeout)
    )
    try:
        body = b'{"method":"server_info","params":[{}]}'
        conn.request("POST", path, body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        data = json.loads(resp.read())
        info = data.get("result", {}).get("info", {})
        return {
            "build_version": info.get("build_version", "unknown"),
            "server_state": info.get("server_state", "unknown"),
            "validated_seq": (info.get("validated_ledger") or {}).get("seq"),
        }
    except Exception as exc:
        return {"error": str(exc)}
    finally:
        conn.close()


def run_level(
    url: str,
    payloads: list[tuple[str, bytes]],
    clients: int,
    total_requests: int,
    timeout: float,
) -> dict:
    u = urlparse(url)
    use_tls = u.scheme == "https"
    host = u.hostname or "127.0.0.1"
    port = u.port or (443 if use_tls else 80)
    path = u.path or "/"

    base = total_requests // clients
    rem = total_requests % clients
    counts = [base + (1 if i < rem else 0) for i in range(clients)]

    # Cap process pool at 8 worker processes per target level to stay well-behaved while avoiding GIL.
    max_procs = min(clients, max(1, min(os.cpu_count() or 4, 8)))

    t0 = time.perf_counter()
    all_lats: list[float] = []
    all_pm: dict[str, list[float]] = {name: [] for name, _ in payloads}
    total_errors = 0

    def merge_pm(pm: dict[str, list[float]]) -> None:
        for k, v in pm.items():
            all_pm[k].extend(v)

    if clients == 1:
        lats, pm, errs = _worker_run((host, port, path, use_tls, payloads, counts[0], timeout))
        all_lats.extend(lats)
        merge_pm(pm)
        total_errors += errs
    else:
        if clients <= max_procs:
            tasks = [(host, port, path, use_tls, payloads, c, timeout) for c in counts]
            with ProcessPoolExecutor(max_workers=clients) as pool:
                for lats, pm, errs in pool.map(_worker_run, tasks):
                    all_lats.extend(lats)
                    merge_pm(pm)
                    total_errors += errs
        else:
            groups: list[list[int]] = [[] for _ in range(max_procs)]
            for idx, c in enumerate(counts):
                groups[idx % max_procs].append(c)

            with ProcessPoolExecutor(max_workers=max_procs) as pool:
                futs = [
                    pool.submit(_run_group_in_proc, host, port, path, use_tls, payloads, g, timeout)
                    for g in groups
                    if g
                ]
                for f in futs:
                    lats, pm, errs = f.result()
                    all_lats.extend(lats)
                    merge_pm(pm)
                    total_errors += errs

    elapsed = time.perf_counter() - t0
    all_lats.sort()
    ok = len(all_lats)
    per_method_summary = {}
    for k, v in all_pm.items():
        v.sort()
        per_method_summary[k] = {
            "ok": len(v),
            "p50_ms": round(percentile(v, 50.0), 3),
            "p99_ms": round(percentile(v, 99.0), 3),
        }
    return {
        "clients": clients,
        "requests": total_requests,
        "ok": ok,
        "errors": total_errors,
        "elapsed_s": round(elapsed, 4),
        "req_per_sec": round(ok / elapsed, 1) if elapsed > 0 else 0.0,
        "p50_ms": round(percentile(all_lats, 50.0), 3),
        "p95_ms": round(percentile(all_lats, 95.0), 3),
        "p99_ms": round(percentile(all_lats, 99.0), 3),
        "per_method": per_method_summary,
    }


def _run_group_in_proc(
    host: str,
    port: int,
    path: str,
    use_tls: bool,
    payloads: list[tuple[str, bytes]],
    batch_counts: list[int],
    timeout: float,
) -> tuple[list[float], dict[str, list[float]], int]:
    from concurrent.futures import ThreadPoolExecutor

    blats: list[float] = []
    bpm: dict[str, list[float]] = {name: [] for name, _ in payloads}
    berrs = 0
    with ThreadPoolExecutor(max_workers=len(batch_counts)) as tpool:
        futs = [
            tpool.submit(_worker_run, (host, port, path, use_tls, payloads, c, timeout))
            for c in batch_counts
        ]
        for f in futs:
            l, pm, e = f.result()
            blats.extend(l)
            for k, v in pm.items():
                bpm[k].extend(v)
            berrs += e
    return blats, bpm, berrs


def main() -> int:
    parser = argparse.ArgumentParser(description="Head-to-head XRPL RPC scaling benchmark")
    parser.add_argument(
        "--target",
        action="append",
        required=True,
        help="Target in name=url format (repeatable, e.g. challenger=http://127.0.0.1:5005)",
    )
    parser.add_argument(
        "--concurrency",
        default="1,8,32,64",
        help="Comma-separated client concurrency levels (default: 1,8,32,64)",
    )
    parser.add_argument(
        "--requests",
        type=int,
        default=None,
        help="Override total requests per concurrency level (default scales: 1000/6400/12800/12800)",
    )
    parser.add_argument(
        "--profile",
        choices=["standalone", "mainnet"],
        default="standalone",
        help="Query profile: standalone (closed ledger) or mainnet (validated ledger + Bitstamp USD)",
    )
    parser.add_argument(
        "--workload",
        choices=["core", "varied"],
        default="core",
        help="RPC mix: core (4 methods) or varied (12 methods across account/DEX/history/ledger/fee)",
    )
    parser.add_argument("--account", default=GENESIS_ACCOUNT, help="Account address for account_info")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request HTTP timeout in seconds")
    parser.add_argument("--json", dest="json_out", help="Optional path to write JSON results")
    args = parser.parse_args()

    targets: list[tuple[str, str]] = []
    for raw in args.target:
        if "=" not in raw:
            print(f"invalid --target {raw!r}; expected name=url", file=sys.stderr)
            return 2
        name, url = raw.split("=", 1)
        name, url = name.strip(), url.strip()
        try:
            validate_url(url)
        except ValueError as exc:
            print(f"invalid URL for target {name!r}: {exc}", file=sys.stderr)
            return 2
        targets.append((name, url))

    try:
        levels = [int(x.strip()) for x in args.concurrency.split(",") if x.strip()]
    except ValueError:
        print(f"invalid --concurrency {args.concurrency!r}; expected positive integers", file=sys.stderr)
        return 2
    if not levels or any(c < 1 for c in levels):
        print("invalid --concurrency: all values must be >= 1", file=sys.stderr)
        return 2
    if args.requests is not None and args.requests < 1:
        print("invalid --requests: must be >= 1", file=sys.stderr)
        return 2
    sample_payloads = build_payloads(args.profile, args.account, args.workload)

    default_req_map = {1: 1200, 8: 6000, 32: 12000, 64: 12000} if args.workload == "varied" else {1: 1000, 8: 6400, 32: 12800, 64: 12800}
    report: dict = {
        "profile": args.profile,
        "workload": args.workload,
        "methods": [m for m, _ in sample_payloads],
        "account": args.account,
        "targets": {},
    }

    for name, url in targets:
        native_ccy = "XAH" if "xahau" in name.lower() else "XRP"
        payloads = build_payloads(args.profile, args.account, args.workload, native_currency=native_ccy)
        safe_url = sanitize_url(url)
        meta = probe_server(url, args.timeout)
        print(f"\n=== Target: {name} ({safe_url}) -> {meta} ===")
        rows = []
        for c in levels:
            total_reqs = args.requests if args.requests is not None else default_req_map.get(c, max(1000, c * 200))
            res = run_level(url, payloads, c, total_reqs, args.timeout)
            rows.append(res)
            print(
                f"  {c:>2} clients ({total_reqs:>5} reqs): "
                f"{res['req_per_sec']:>9.1f} req/s | "
                f"p50={res['p50_ms']:.2f}ms p95={res['p95_ms']:.2f}ms p99={res['p99_ms']:.2f}ms | "
                f"err={res['errors']}"
            )
        report["targets"][name] = {"url": safe_url, "server_info": meta, "levels": rows}

    # Print ready-to-paste Markdown table
    print("\n### Markdown Comparison Table\n")
    header = "| Concurrency | " + " | ".join(name for name, _ in targets) + " |"
    sep = "|---|" + "|".join("---:" for _ in targets) + "|"
    print(header)
    print(sep)
    for idx, c in enumerate(levels):
        cells = []
        for name, _ in targets:
            r = report["targets"][name]["levels"][idx]
            cells.append(f"{r['req_per_sec']:,.0f} req/s ({r['p50_ms']:.2f} ms / {r['p99_ms']:.2f} ms p99)")
        print(f"| {c} clients | " + " | ".join(cells) + " |")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"\nWrote JSON report to {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
