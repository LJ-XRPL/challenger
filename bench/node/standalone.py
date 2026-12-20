"""Measure mixed RPC or recovery on isolated release nodes."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import socket
import subprocess
import time

from rpc_smoke import ACCOUNT, rpc, run_payments, summarize

PARAMS = {"account": ACCOUNT, "ledger_index": "closed"}
QUERIES = [
    ("account_info", PARAMS),
    ("ledger_data", {"ledger_index": "closed", "limit": 1, "binary": True}),
    ("book_offers", {"taker_pays": {"currency": "XRP"},
                     "taker_gets": {"currency": "USD", "issuer": ACCOUNT},
                     "ledger_index": "closed", "limit": 10}),
    ("ledger_closed", {}),
]


def wait_ready(process, port, params):
    start = time.monotonic()
    with_connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        while process.poll() is None and time.monotonic() - start < 15:
            try:
                account = rpc(with_connection, "account_info", params)
                return account["account_data"], (time.monotonic() - start) * 1000
            except OSError:
                with_connection.close()
                time.sleep(0.01)
        raise RuntimeError(f"Node did not become ready, return code {process.poll()}")
    finally:
        with_connection.close()


def mixed_rpc(port):
    def worker():
        timings = {method: [] for method, _ in QUERIES}
        errors = Counter()
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            for _ in range(80):
                for method, params in QUERIES:
                    start = time.perf_counter()
                    try:
                        rpc(connection, method, params)
                    except RuntimeError as error:
                        errors[(method, str(error.args[0].get("error")))] += 1
                    else:
                        timings[method].append((time.perf_counter() - start) * 1000)
        finally:
            connection.close()
        return timings, errors

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: worker(), range(8)))
    seconds = time.monotonic() - start
    errors = sum((counts for _, counts in results), Counter())
    measurements = {}
    for method, _ in QUERIES:
        samples = [sample for timings, _ in results for sample in timings[method]]
        measurements[method] = {"successful": len(samples)}
        if samples:
            measurements[method].update(summarize(samples))
    return {"seconds": seconds, "methods": measurements,
            "errors": {f"{method}/{code}": count for (method, code), count in errors.items()}}


def run(binary, backend, directory, mode):
    directory.mkdir(parents=True)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    config = directory / "node.cfg"
    config.write_text(
        f"[server]\nport_rpc\n[port_rpc]\nport={port}\nip=127.0.0.1\n"
        f"admin=127.0.0.1\nprotocol=http\n[node_db]\ntype={backend}\n"
        f"path={directory}/nodes\n[database_path]\n{directory}/db\n"
        f"[debug_logfile]\n{directory}/debug.log\n"
    )
    args = [binary, "--conf", config, "--standalone"]
    process = None
    with (directory / "stdout.log").open("wb") as log:
        try:
            process = subprocess.Popen([*args, "--start"], stdout=log, stderr=subprocess.STDOUT)
            wait_ready(process, port, PARAMS)
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                run_payments(connection, backend, PARAMS)
                expected = rpc(connection, "account_info", PARAMS)["account_data"]
                ledger_hash = rpc(connection, "ledger_closed", {})["ledger_hash"]
            finally:
                connection.close()
            if mode == "mixed":
                return mixed_rpc(port)
            process.terminate()
            process.wait(timeout=15)
            restart_args = args if backend == "bonneville" else [*args, "--ledger", ledger_hash]
            measurements = {}
            for phase in ("graceful", "after_sigkill"):
                process = subprocess.Popen(restart_args, stdout=log, stderr=subprocess.STDOUT)
                account, ready_ms = wait_ready(process, port, PARAMS)
                if account != expected:
                    raise RuntimeError(f"{backend} reopened with different account state")
                measurements[phase] = {"ready_ms": ready_ms, "account_state_verified": True}
                process.kill()
                process.wait(timeout=10)
            return measurements
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("mixed", "restart"))
    parser.add_argument("--challenger", type=Path, required=True)
    parser.add_argument("--xrpld", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    failed = False
    for backend in ("bonneville", "NuDB", "RocksDB"):
        binary = args.challenger if backend == "bonneville" else args.xrpld
        try:
            result = run(binary.resolve(), backend, args.out.resolve() / backend, args.mode)
        except Exception as error:
            failed = True
            result = {"failure": str(error)}
        print(json.dumps({"backend": backend, **result}), flush=True)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
