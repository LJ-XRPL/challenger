"""Measure a shared standalone RPC workload through the release node binaries."""

import argparse
import http.client
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "e2e"))
from harness.codec import sign_tx_single
from harness.crypto import KeyType, derive_account_keypair

ACCOUNT = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"


def rpc(connection, method, params):
    request = json.dumps({"method": method, "params": [params]})
    connection.request("POST", "/", request, {"Content-Type": "application/json"})
    response = connection.getresponse()
    result = json.loads(response.read())["result"]
    if response.status != 200 or result.get("error"):
        raise RuntimeError(result)
    return result


def summarize(samples):
    ordered = sorted(samples)
    return {f"p{percentile}_ms": ordered[(len(ordered) * percentile - 1) // 100]
            for percentile in (50, 95, 99)}


def run_payments(connection, backend, params):
    sender = derive_account_keypair("masterpassphrase", KeyType.SECP256K1)
    recipient = derive_account_keypair("nodebench destination", KeyType.SECP256K1)
    destination = {"account": recipient.classic_address, "ledger_index": "closed"}
    samples = []
    for index in range(5):
        sequence = rpc(connection, "account_info", params)["account_data"]["Sequence"]
        _, blob, _ = sign_tx_single({
            "TransactionType": "Payment", "Account": ACCOUNT,
            "Destination": recipient.classic_address, "Amount": "100000000",
            "Fee": "10", "Sequence": int(sequence),
        }, sender)
        start = time.monotonic()
        submitted = rpc(connection, "submit", {"tx_blob": blob.hex().upper()})
        if submitted.get("engine_result") != "tesSUCCESS":
            raise RuntimeError(submitted)
        submitted_ms = (time.monotonic() - start) * 1000
        if backend != "bonneville":
            rpc(connection, "ledger_accept", {})
        missing_ledger_polls = 0
        while time.monotonic() - start < 10:
            try:
                result = rpc(connection, "account_info", destination)
            except RuntimeError as error:
                name = error.args[0].get("error")
                if name == "lgrNotFound":
                    missing_ledger_polls += 1
                elif name != "actNotFound":
                    raise
            else:
                if int(result["account_data"]["Balance"]) == (index + 1) * 100000000:
                    samples.append({"submit_ms": submitted_ms,
                                    "missing_ledger_polls": missing_ledger_polls,
                                    "closed_state_ms": (time.monotonic() - start) * 1000})
                    break
            time.sleep(0.02)
        else:
            raise RuntimeError(f"{backend} did not close payment {index + 1}")
    return samples


def run(binary, backend, directory, requests):
    directory.mkdir()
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
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    params = {"account": ACCOUNT, "ledger_index": "closed"}
    with (directory / "stdout.log").open("wb") as log:
        start = time.monotonic()
        process = subprocess.Popen(
            [binary, "--conf", config, "--standalone", "--start"],
            stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            while True:
                try:
                    first = rpc(connection, "account_info", params)
                    break
                except OSError:
                    connection.close()
                    if process.poll() is not None or time.monotonic() - start > 20:
                        raise RuntimeError(f"Startup failed. See {directory / 'stdout.log'}")
                    time.sleep(0.01)
            assert first["account_data"]["Account"] == ACCOUNT
            ready = (time.monotonic() - start) * 1000
            for _ in range(40):
                rpc(connection, "account_info", params)
            samples = []
            for _ in range(requests):
                before = time.perf_counter()
                result = rpc(connection, "account_info", params)
                samples.append((time.perf_counter() - before) * 1000)
                assert result["account_data"] == first["account_data"]
            payments = run_payments(connection, backend, params)
            status = dict(line.split(":", 1) for line in
                          Path(f"/proc/{process.pid}/status").read_text().splitlines())
            return {"backend": backend, "ready_ms": ready,
                    "peak_rss_kib": int(status["VmHWM"].split()[0]),
                    "requests": requests, "payments": payments, **summarize(samples)}
        finally:
            connection.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--challenger", type=Path, required=True)
    parser.add_argument("--xrpld", type=Path, required=True)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--requests", type=int, default=500)
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    if min(args.requests, args.rounds) < 1:
        parser.error("requests and rounds must be positive")
    root = args.out.resolve() if args.out else Path(tempfile.mkdtemp(prefix="xrpl-nodebench-"))
    if args.out:
        root.mkdir(parents=True)
    print(f"Run directory {root}", flush=True)
    backends = [("bonneville", args.challenger.resolve()),
                ("NuDB", args.xrpld.resolve()), ("RocksDB", args.xrpld.resolve())]
    with (root / "results.jsonl").open("w") as results:
        for turn in range(args.rounds):
            for offset in range(len(backends)):
                backend, binary = backends[(turn + offset) % len(backends)]
                result = run(binary, backend, root / f"{turn + 1}-{backend}", args.requests)
                result["round"] = turn + 1
                line = json.dumps(result)
                print(line, flush=True)
                print(line, file=results, flush=True)


if __name__ == "__main__":
    main()
