# Operating `xrpl-validator`

This guide is for running a **local** single node or a **local** cluster of the `xrpl-validator` binary in this repository.

Verified against unit tests, `rippled`-derived vectors, multi-validator clusters, live XRPL Devnet, and live XRPL Mainnet peering & differential execution (`xrpl-pitwall`). No external security audit has been performed yet; see [STATUS.md](STATUS.md) before using production validator keys.

The HTTP port serves JSON-RPC and WebSocket (`/` and `/ws`) and does not authenticate clients. See [Security](#security). To follow the public test network, see [ALPHANET.md](ALPHANET.md).

Configuration keys and CLI flags are specified in [CONFIGURATION.md](CONFIGURATION.md). HTTP routes and JSON-RPC methods are specified in [API.md](API.md).

## What you get

`xrpl-validator` is one process:

- a P2P overlay listener (plain TCP, TLS 1.2/1.3, or inbound auto-detect)
- an optional HTTP/1.1 listener that serves JSON-RPC, a telemetry dashboard, and Prometheus text
- a Bonneville state store (`[node_db] type=bonneville`) at the `[node_db]` path, which `init` sets to `db/nudb` (`objects-*.log`, `txs-*.log`, `journal.log`, `checkpoint.bin`, plus `validated.dat`)

There is no daemon mode. The process stays in the foreground until `SIGINT` or `SIGTERM`, then flushes the store.

## Prerequisites

| Requirement | Needed for | Notes |
|---|---|---|
| Stable Rust toolchain, `cargo` on `PATH` | Building | Workspace edition is 2021. `Cargo.toml` sets `rust-version = "1.89"`. |
| A C toolchain / linker that `cargo` can use | Building | Whatever your Rust install already uses. |
| `bash` | `scripts/one-click-validator.sh` | The script uses `set -euo pipefail`. |
| `python3` | End-to-end suite only | Not required to build or run a node. The suite is `e2e/run_e2e.py`. Its README also expects a host `cryptography` module. |
| `curl` | Optional | The one-click script uses it to probe `/api/telemetry`. If `curl` is missing it tries `python3`, then bash `/dev/tcp`. |

`scripts/start-validator.sh` is a one-line wrapper: it execs `scripts/one-click-validator.sh` with the same arguments.

## Build

From the repository root:

```bash
cargo build -p xrpl-validator
```

Debug binary: `target/debug/xrpl-validator`.

Release binary:

```bash
cargo build -p xrpl-validator --release
```

That writes `target/release/xrpl-validator`.

Check the binary before using a hand-written config:

```bash
./target/debug/xrpl-validator --version
./target/debug/xrpl-validator --help
./target/debug/xrpl-validator init --help
```

`--version` prints `xrpl-validator` plus the crate version (`CARGO_PKG_VERSION`; the workspace package version in `Cargo.toml` is `0.1.0`).

## Dashboard host

URLs in this guide are written as `http://<host>:<rpc_port>/dashboard`.

`<host>` is chosen when a tool prints a URL:

1. `XRPL_DASHBOARD_HOST`, if set.
2. Otherwise the machine's Tailscale DNS name, if the `tailscale` CLI can report one.
3. Otherwise `127.0.0.1`.

The HTTP server itself does not use that name. It binds the address in the config (see [Security](#security)). Probes inside `scripts/one-click-validator.sh` always use `http://127.0.0.1:<port>/api/telemetry`.

## Fastest path

From the repository root:

```bash
scripts/one-click-validator.sh
```

That builds the debug binary, initializes `target/validator-run/` if `xrpld.cfg` is missing, starts one node, and waits until you press Ctrl-C.

Equivalent entry point: `scripts/start-validator.sh`.

### What the script does

1. Finds `cargo` on `PATH` and runs `cargo build --manifest-path <repo>/Cargo.toml -p xrpl-validator` (plus `--release` if asked). `--no-build` skips this.
2. Initializes with `xrpl-validator init` only when the expected `xrpld.cfg` is missing, or when `-f` / `--force` is set.
3. Starts the binary in the background. Stdout and stderr go to `<node_dir>/stdout.log`.
4. For up to 10 seconds (40 tries, 0.25 s apart) it expects the process to stay alive and `GET /api/telemetry` on `127.0.0.1` to succeed. A dead process is fatal (the last 30 lines of `stdout.log` are printed). A slow HTTP port is a warning, not a failure.
5. Prints dashboard, telemetry, and metrics URLs, then `wait`s. Ctrl-C, `SIGINT`, or `SIGTERM` sends `SIGTERM` to the child processes and waits for them.

Initialization is skipped on a later run if the config already exists. Ports, peer TLS mode, and keys then come from that existing file, not from the flags you pass this time. See [Re-running the script](#re-running-the-script).

### Script options

| Option | Default | Effect |
|---|---|---|
| `-h`, `--help` | | Print usage and exit 0. |
| `-d`, `--dir <PATH>` or `--dir=<PATH>` | `<repo>/target/validator-run` | Data directory. Relative paths are relative to the shell's cwd, not the repo. |
| `--cluster [N]` or `--cluster=<N>` | `1`. Bare `--cluster` means `5`. | Number of nodes. Must be an integer `>= 1`. |
| `--rpc-port <PORT>` or `--rpc-port=<PORT>` | `5005` | Base HTTP port passed to `init`. Node `i` uses `PORT+i`. Used for the readiness probe and the printed URL. |
| `--peer-port <PORT>` or `--peer-port=<PORT>` | `51235` | Base overlay port passed to `init`. Node `i` uses `PORT+i`. |
| `--peer-tls <MODE>` or `--peer-tls=<MODE>` | `tls` | Passed to `init`. `plain`, `tls`, or `auto`. The script requires a value; a bare `--peer-tls` is an error. The binary rejects unknown modes. |
| `-a`, `--standalone` | off | Passed to `init` and to the run command only when the cluster size is 1. Ignored for `--cluster` greater than 1. |
| `--release` | debug | Build and run `target/release/xrpl-validator`. |
| `--no-build` | build | Skip `cargo build`. The binary must already exist at `target/debug/xrpl-validator` or `target/release/xrpl-validator`. |
| `-f`, `--force` | off | Re-run `init --force` (new keys, overwrite `xrpld.cfg`) and start with `--start` (wipe ledger files and write a fresh genesis). |

The script does not pass `--rpc-ip` or `--peer-ip`. `init` defaults apply: RPC and overlay both bind `127.0.0.1`.

### Single node

```bash
scripts/one-click-validator.sh
```

One process. Files live directly in the data directory (not under `node0/`).

Default listen ports: HTTP `0.0.0.0:5005`, overlay `127.0.0.1:51235`, peer transport `tls`.

The node has a validator seed, lists itself in `[validators]`, and has no `[ips_fixed]` entries, so it does not dial anyone. The UNL length is 1, so the computed quorum is 1. Pass `-a` / `--standalone` if you also want the runtime standalone flag (quorum forced to 1, and no outbound connector even if you later add peers to the file).

### Local cluster

```bash
scripts/one-click-validator.sh --cluster 5
```

Bare `--cluster` is the same as `--cluster 5`.

`init` writes `node0` … `node{N-1}` under the data directory. Node `i` listens on RPC `5005+i` and overlay `51235+i` (unless you changed the bases). Each config lists every node's public key in `[validators]` and every other node's overlay address in `[ips_fixed]`. Connect addresses use `127.0.0.1` because the peer bind IP is loopback.

This is a single-machine mesh. It is not a multi-host installer. Quorum is not overridden by the script. With the default formula, 5 UNL keys require quorum 4 (`max(ceil(0.8*5), ceil(0.6*5))`).

Example:

```bash
scripts/one-click-validator.sh --cluster 3 --rpc-port 6005 --peer-port 6100 --peer-tls tls
```

Dashboards: `http://<host>:6005/dashboard`, `:6006`, `:6007`.

### Standalone

```bash
scripts/one-click-validator.sh --standalone
```

Same layout as a single node, plus `--standalone` on both `init` and the run command. `--standalone` only changes a comment in the generated file (`standalone=true`). The runtime flag has to be passed again when you start the process. The script does that for a one-node run.

`--standalone` with `--cluster` greater than 1 is ignored.

### Re-running the script

A second run without `--force` does not call `init` if `xrpld.cfg` (or `node0/xrpld.cfg`) is already there. It also omits `--start` once `db/nudb/nodes.log` exists, so ledger state is kept.

Flags that only affect `init` (`--rpc-port`, `--peer-port`, `--peer-tls`, `--cluster`) do **not** rewrite an existing config. The script still probes and prints `http://<host>:<rpc-port you passed>/...`. If that port is not the port in the existing file, the probe warns and the printed URL is wrong. Either reuse the original flags, pass `--force` (this destroys keys and ledger state), or start the binary yourself with `--conf`.

## Doing it by hand

### Initialize

```bash
./target/debug/xrpl-validator init --dir ./xrpl-validator-data
```

Defaults if you omit flags: directory `./xrpl-validator-data` (relative to cwd), RPC port `5005`, peer port `51235`, RPC IP `127.0.0.1`, peer IP `127.0.0.1`, peer TLS `tls`, cluster size `1`, not standalone, no overwrite.

`init` (or the alias `--init`) writes keys, an `xrpld.cfg`, and an empty `db/nudb/` directory. It does not start the node and does not write a genesis ledger. Genesis is created on the first run with `--start`.

Every `init` flag:

| Flag | Default | Meaning |
|---|---|---|
| `-d`, `--dir <path>` or `--dir=<path>` | `./xrpl-validator-data` | Output directory. Cluster size 1 writes `xrpld.cfg` here. Size `>= 2` writes `node0` … `node{N-1}` underneath. |
| `--rpc-port <port>` or `--rpc-port=<port>` | `5005` | Base HTTP port. Node `i` gets `base+i`. Port `0` is rejected. |
| `--peer-port <port>` or `--peer-port=<port>` | `51235` | Base overlay port. Node `i` gets `base+i`. |
| `--rpc-ip <ip>` or `--rpc-ip=<ip>` | `127.0.0.1` | HTTP bind address written into `[port_rpc_admin_local]`. |
| `--peer-ip <ip>` or `--peer-ip=<ip>` | `127.0.0.1` | Overlay bind address. If this is `0.0.0.0`, `[ips_fixed]` still uses `127.0.0.1` as the connect address. |
| `--peer-tls [MODE]` or `--peer-tls=<MODE>` | `tls` | `plain`, `tls`, or `auto`. Bare `--peer-tls` means `tls`. Boolean aliases accepted by the parser are listed in [CONFIGURATION.md](CONFIGURATION.md). |
| `--cluster [N]` or `--cluster=<N>` | `1`. Bare `--cluster` means `5`. | Must be `>= 1`. The last port in each range must fit in a `u16`, and the RPC range must not overlap the peer range. |
| `-a`, `--standalone` | off | Recorded only as a comment in `xrpld.cfg`. Pass `--standalone` again at run time. |
| `-f`, `--force` | off | Overwrite an existing `xrpld.cfg`. Generates a **new** seed and public key. Does not delete `db/nudb` by itself. |
| `-h`, `--help` | | Print init help and exit 0. Does not write files. |

Aliases for the subcommand: `xrpl-validator --init`, `xrpl-validator --init <DIR>`, `xrpl-validator --init=<DIR>`. A positional directory is only taken when the token does not start with `-`.

On success the process prints the node count, the directory, `peer_tls`, each node's public key, config path, and dashboard URL, then a launch line for the first node.

Refusing to overwrite looks like:

```text
xrpl-validator init error: configuration error: config already exists at `<path>/xrpld.cfg`; pass --force to overwrite
```

### Run

```bash
./target/debug/xrpl-validator --conf ./xrpl-validator-data/xrpld.cfg --start
```

`--conf` and `--config` are the same. `--conf=<path>` is accepted.

`--start` deletes `nodes.log`, `nodes.idx`, and `validated.dat` in the resolved node-db directory and writes genesis ledger 1. Omit `--start` on later runs so the existing store is loaded.

Without `--conf`, the process uses an in-memory default: RPC `127.0.0.1:5005`, overlay `127.0.0.1:51235`, transport `plain`, database `./db/nudb` relative to cwd, and a **new random key that is not saved**. You still need `--start` the first time, or startup fails looking for `nodes.log`. Prefer `init` plus `--conf` so the seed survives a restart.

A config file does not turn standalone on. Pass `--standalone` on the run command if you want that mode.

The process prints the dashboard URL on stderr when an RPC address is configured, then blocks. Stop it with Ctrl-C or `SIGTERM`.

Run-mode flags are listed in [CONFIGURATION.md](CONFIGURATION.md). Three of them are accepted and then ignored: `--load`, `--net`, and `--fg`. Loading a database is the absence of `--start`, not `--load`. The process is always in the foreground; `--fg` does not change that.

## Disk layout

### Single node (`init --dir ./xrpl-validator-data`)

```text
xrpl-validator-data/
  xrpld.cfg          # includes [validation_seed] in plaintext
  debug.log          # created on run, if the process can open [debug_logfile]
  stdout.log         # only if you used the one-click script
  db/
    nudb/
      nodes.log      # created by --start, not by init
      nodes.idx
      validated.dat  # 40-byte tip: magic XVAL, sequence, hash
```

`init` creates `db/nudb/` empty. Ledger files appear only after a successful `--start` (or after a later close, once a store already exists).

### Cluster (`--cluster N` with `N >= 2`)

```text
<dir>/
  node0/
    xrpld.cfg
    debug.log
    stdout.log       # one-click script only
    db/nudb/...
  node1/
    ...
  node{N-1}/
```

There is no top-level `xrpld.cfg` in cluster mode.

### What `init` puts in `xrpld.cfg`

A generated file contains:

- `[server]` listing `port_rpc_admin_local` and `port_peer`
- `[port_rpc_admin_local]` with `protocol = http`, `admin = 127.0.0.1` (or `::1`), and the RPC bind you asked for
- `[port_peer]` with `protocol = peer` and `tls = <mode>`
- `[peer_tls]` set to the same mode
- `[node_db]` `type=bonneville`, `path=db/nudb`, `online_delete=512`, `advisory_delete=0`
- `[database_path]` `db`
- `[debug_logfile]` `debug.log` (relative to the config file's directory)
- `[ssl_verify]` `0`
- `[validation_seed]` a Base58 seed (starts with `s`)
- `[validators]` this node's key, or every cluster key
- `[ips_fixed]` other nodes, only when the cluster size is greater than 1
- `[amendments]` all 96 compiled-in mainnet amendments, one `<64 hex> <name>` line each

`[ssl_verify]`, `online_delete`, and `advisory_delete` are parsed and not applied. See [CONFIGURATION.md](CONFIGURATION.md).

The name list those amendments come from is also in `fixtures/mainnet-features.txt` (names only, one per line). `fixtures/xrpld.cfg` is a sample file used by tests. It points at absolute paths such as `/var/lib/xrpld/db` and declares a WebSocket port. Do not start a local node from that fixture unless you have edited the paths.

Relative paths in a config file are resolved against the directory that contains the file, not against cwd.

## Stopping and restarting

Stop a foreground process with Ctrl-C (`SIGINT`) or `SIGTERM`. The one-click script does the same to its children. On the way out the node shuts the overlay down and calls `sync_on_shutdown` (store flush plus validated-tip write).

`SIGKILL` skips that flush. Prefer `SIGINT` / `SIGTERM`.

Restart a single node, keeping state:

```bash
./target/debug/xrpl-validator --conf ./xrpl-validator-data/xrpld.cfg
```

Do not pass `--start` unless you intend to delete the ledger files and build a new genesis under the same keys.

Restart a cluster the same way, once per `node{i}/xrpld.cfg`, or run the one-click script again **without** `--force` and with the same `--dir`, `--cluster`, and ports.

`--force` on `init` replaces the seed. Old ledger files will not match the new key. The one-click script pairs `--force` with `--start`, which wipes `nodes.log`, `nodes.idx`, and `validated.dat`. A hand-run `init --force` does not wipe those files; pass `--start` on the next run or the old store is loaded under the new identity.

Keys live only in `xrpld.cfg`. Losing that file loses the seed. The public key is printed at init time; the secret is not printed again.

## Dashboard

Open `http://<host>:<rpc_port>/dashboard`. `GET /` is the same HTML page. The page polls `GET /api/telemetry` (default every 2 s). Buttons select 1 s, 2 s, 5 s, or Pause. Refresh fetches once. A Light/Dark toggle is local to the page. The search box filters amendments, peers, hashes, and disputes already on the page. Nothing on the page is loaded from another origin.

The side nav jumps to the sections below and shows a short count (validated sequence, consensus phase, drop-conservation OK/ERR, peer count, enabled mainnet-96 count, nodestore object count).

| Section | What it shows |
|---|---|
| Overview | Server state, transport mode, uptime. Four counters: validated ledger sequence and `complete_ledgers`; consensus phase, mode, and round duration; TLS peer count and total peer count, plus overlay rx/tx totals; enabled mainnet-96 amendments and the next flag-ledger sequence. Below that, an operator band in the shape of a Firedancer tile view: ledger positions (validated, last closed, open, acquiring, sync), an overlay message waterfall with per-poll rates, a short message-rate bar, and the open-ledger path (seen, queued, deferred, held, applied) next to UNL online/offline counts. Every number is from `GET /api/telemetry`. |
| RCPA Consensus | Synced vs `WrongLedger`. Round fields: phase, optional consensus decision, target sequence, previous ledger hash, propose sequence, round duration, converge percent, close resolution, time-consensus flag, clock offset, UNL validations vs quorum, laggards, offline. Avalanche stages at 50%, 65%, 75%, 85% agreement. Tables of peer proposals (key, sequence or `LEAVE`, close time, tx-set position), disputed transactions (id, local YES/NO, yays, nays, stage), and the trusted UNL (key, online/stale, latest sequence and hash, full vs partial, seen time). |
| Ledger & SHAMap | Last-closed and validated sequence and hashes, parent hash, account-state root (`MLN\0`) and tx-set root (`SND\0`) with leaf counts, close time and resolution. XRP conservation: genesis drops `100000000000000000`, current drops, burned drops, open-ledger sequence, open/deferred/held/seen counts, fee schedule. A table of recent closed ledgers (up to 20, newest first) with burned drops. |
| Overlay & TLS | Connected peers: id, `n…` key, remote address, inbound/outbound, TLS and session-cookie binding, protocol (`XRPL/2.2` or `XRPL/2.3`), tracking, ledger sequence, smoothed RTT. Per-type overlay rx/tx counters. A badge with pending ledger and tx-set sync counts. |
| 96 Amendments | Flag-ledger countdown (next sequence where `seq % 256 == 0`, ledgers remaining, progress in the 256-ledger window). Filter chips: All, Enabled, Majority, Vetoed, Pending. Table of amendment name, id, status, whether it is in the 96-set, votes/threshold, majority time. |
| NodeStore | Backend name (`FileNodeStore` on a normal run), path, indexed object count, LRU hits/misses/ratio/size/capacity, `nodes.log` and `nodes.idx` sizes, in-memory snapshot count, cached tx-set count. Link to `/metrics`. |
| JSON-RPC Inspector | A form that `POST`s to `/` on this same origin. Presets: `server_info`, `consensus_info`, `ledger`, `account_info` (genesis account), `feature`, `submit`. This is not authenticated. |

`GET /api/telemetry` and `GET /metrics` are linked from the side nav. Their schemas are in [API.md](API.md).

## A first JSON-RPC call

The HTTP port is plain HTTP, one request per connection, `POST` with a JSON object. There is no `sign` method. The process will not build a transaction for you.

Genesis ledger 1 is created by `--start`. It has one account, derived from the passphrase `masterpassphrase`:

| Field | Value |
|---|---|
| Address | `rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh` |
| Balance | `100000000000000000` drops |
| Sequence | `1` |
| Default base fee | `10` drops, unless `[voting]` changed it |
| Default base reserve | `10000000` drops (10 XRP) |

Read it (default RPC port):

```bash
curl -sS -X POST "http://127.0.0.1:5005/" \
  -H 'Content-Type: application/json' \
  --data '{"method":"server_info","params":[{}]}'
```

```bash
curl -sS -X POST "http://127.0.0.1:5005/" \
  -H 'Content-Type: application/json' \
  --data '{"method":"account_info","params":[{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","ledger_index":"validated"}]}'
```

Submit takes a signed binary blob, hex-encoded, in `tx_blob`. The field name `command` is not accepted; the field must be `method`. A successful submit returns HTTP 200 and `result.status` of `success` plus `engine_result`. That means the blob parsed and the engine returned a code. It does not by itself mean the transaction is in a validated ledger yet. Poll `account_info` or `ledger` with `"ledger_index":"validated"`.

```bash
curl -sS -X POST "http://127.0.0.1:5005/" \
  -H 'Content-Type: application/json' \
  --data '{"method":"submit","params":[{"tx_blob":"<even-length hex of a signed transaction>"}]}'
```

Build that blob with an external signer. For a first payment from genesis, the sequence in the transaction must be `1`, and the fee must cover the configured base fee. The secret for the genesis account is the passphrase above. The validator seed in `xrpld.cfg` is a different key: it signs validations, not account transactions.

Field-level request and response shapes are in [API.md](API.md).

## Peer transport

Set at init with `--peer-tls`, in the config with `[peer_tls]` or `[port_peer]` `tls` / `ssl` / `protocol`, or at run time with `--peer-tls` (the CLI value wins over the file).

| Mode | When to use it |
|---|---|
| `plain` | Local tests that speak raw TCP and `Upgrade: XRPL/2.2` (or `2.3`) with no TLS handshake. This is the default if you start with no config file. The one-click script and `init` default to `tls`, not `plain`. |
| `tls` | Listener requires TLS 1.2 or newer. Plaintext peers are rejected. This is the generated-config default. |
| `auto` | Inbound connections may be either a TLS ClientHello or plain HTTP. Outbound connections require TLS 1.2 or newer. Use this only if some peers cannot do TLS and some can. |

TLS here is encryption of the overlay byte stream, not a private CA. The process generates an ephemeral self-signed RSA-2048 certificate and accepts any peer certificate (`verify_none`). `[ssl_verify]` does not change that. Peer identity is the node public key checked during the HTTP upgrade, not the certificate. On a TLS connection the session cookie is derived from both TLS Finished messages. On a plain connection this binary uses a fixed cookie, `SHA-512Half` of the bytes `XRPL-PLAIN-TCP`, so a plain peer must do the same.

Supported upgrade versions, in preference order, are `XRPL/2.3` then `XRPL/2.2`.

The overlay port from `init` binds `127.0.0.1` unless you set `--peer-ip`. A cluster on one machine is fine. A peer on another machine cannot connect until you bind a reachable address and put that address in the other node's `[ips]` or `[ips_fixed]`.

Outbound dials are not started in `--standalone` mode. Otherwise the process dials `[ips_fixed]` and `[ips]`, skips its own address, and retries about every 1.5 s (first delay 350 ms). Those intervals are compile-time constants, not config keys.

## Logging

| Control | Effect |
|---|---|
| (default) | Tracing level `info`, if `RUST_LOG` is unset. |
| `-q`, `--quiet` | Level `warn`. |
| `-v`, `--verbose` | Level `debug`. Wins over `--quiet` if both are set. |
| `--silent` | Level `off`. Wins over `--quiet` and `--verbose`. |
| `RUST_LOG` | If set and it parses as a tracing `EnvFilter`, it replaces the flag level. If unset or unparsable, the flags are used. |
| `[debug_logfile]` | If the path opens, tracing is appended there with ANSI color off. Parent directories are created. If the open fails, tracing falls back to stderr and the failure is not printed. |
| stderr | Startup errors, the dashboard URL, and tracing when no log file is open. `--silent` does not suppress `eprintln!`. |

The one-click script redirects the binary's stdout and stderr to `<node_dir>/stdout.log`. Tracing still goes to `debug.log` when that file opens. Look at both.

## Troubleshooting

| Symptom | What it usually means |
|---|---|
| `startup failed: I/O error: ... Address already in use` | Something is already bound to the RPC or overlay port. The error comes from `TcpListener::bind`. Stop the other process or pick another `--rpc-port` / `--peer-port` and re-init (or edit the file before the first start). |
| `startup failed: database error: no existing ledger database at ...; pass --start` | `--start` was not passed and `nodes.log` is missing or empty. First launch needs `--start`. Later launches must not use it if you want to keep state. |
| `configuration error: config already exists` | `init` without `--force`. |
| `configuration error: failed to read config file` | Wrong `--conf` path. |
| `unrecognized CLI flag` | Exit code 1. `--help` lists the accepted run flags. `init --help` lists init flags. |
| One-click: `validator exited early` | The child died during the 10 s probe. The script prints the last 30 lines of `stdout.log`. Typical causes: port in use, bad config, missing `--start` on a wiped db. |
| One-click: `telemetry endpoint on port N still starting` | Process is alive but `127.0.0.1:N` did not answer in 10 s. If you changed `--rpc-port` on a re-run without `--force`, `N` may not be the port in `xrpld.cfg`. Also fails if the config binds an address that is not reachable as `127.0.0.1`. |
| Dashboard URL prints, browser does not connect | Printed `<host>` is not the bind address. A generated config binds `127.0.0.1` by default (use `--rpc-ip` if you intend to bind another interface). A no-config run binds `127.0.0.1` only. |
| No dashboard line at all | No `[port_rpc_admin_local]` (and no other HTTP port) in the file, so `rpc_addr` is unset and the HTTP server is not started. |
| Logs look empty in the terminal | You used the one-click script (output is in `stdout.log`) or `[debug_logfile]` opened and tracing went there. |
| `RUST_LOG` seems to ignore `-q` / `-v` / `--silent` | A parseable `RUST_LOG` replaces those flags. |
| Cluster nodes stay at 0 peers | Peer bind is `127.0.0.1` and something is blocking loopback, or you started with `--standalone`, or the configs were not generated as one cluster (each file must list the others in `[ips_fixed]`). |
| Second start has a different public key | `init --force` or a run without `--conf` (random key, not persisted). |
| `feature` veto disappeared after restart | The RPC veto is in memory only. Persist it with `[veto_amendments]` in the file. |

Exit code is `0` after a clean shutdown, and `1` on parse, config, startup, or shutdown errors.

## Security

Read this before binding a generated config on a reachable network.

**The HTTP port has no password.** `submit`, `submit_batch`, `submit_multisigned`, `sign`, `sign_for`, `wallet_propose`, `channel_authorize`, `feature`, `consensus_info`, and `ledger` with `full` or `accounts` are refused unless the client address is on the port's `admin` allowlist. So are `GET /api/telemetry`, `GET /api/events`, and `GET /metrics`. An empty list denies them. `GET /` and `GET /dashboard` are not gated. The page's RPC inspector will submit whatever blob you paste, and that call still has to come from an allowlisted address.

HTTP and WebSocket sections that request TLS (`https`, `wss`, `wss2`, `ssl`, `tls`, or `tls = tls/auto`) are skipped with a startup warning, and no listener is bound. There is no TLS terminator in this process; terminate TLS at a reverse proxy.

**Generated configs bind RPC to `127.0.0.1`.** That is the `init` default (`--rpc-ip`). Pass `--rpc-ip 0.0.0.0` only if you mean to. A run with no config file also binds `127.0.0.1:5005`.

**Seeds are plaintext in `xrpld.cfg`.** `[validation_seed]` is the validator signing seed. `[validator_token]`, if you write one yourself, contains `validation_secret_key` as hex inside base64. `init` does not chmod the file. Telemetry and `server_info` do not include the seed; anyone who can read the file or the directory has it. Restrict the directory yourself (`chmod 600` on the cfg is a reasonable start) and do not copy it into logs or tickets.

**Peer TLS does not authenticate certificates.** Mode `tls` requires TLS 1.2 or newer, but the certificate is ephemeral and self-signed, and peers are not checked against a CA or a hostname. `[ssl_verify]` is ignored. Do not treat overlay TLS as a trust boundary. The overlay bind default (`127.0.0.1`) is the actual isolation for a local cluster.

Practical minimum for a machine that is not only yours:

- Leave the RPC bind at `127.0.0.1` unless you mean to expose it. `init` already does that. Firewall the port if you set `--rpc-ip` to anything else.
- Leave `--peer-ip` at `127.0.0.1` unless you have a reason to expose the overlay.
- Do not put the data directory on a shared filesystem.

Binding to a Tailscale (or other) private address is a reasonable way to reach the dashboard without publishing it on a public interface. Set that address with `--rpc-ip` or in the config. `XRPL_DASHBOARD_HOST` only changes the URL that tools print; it does not change the bind.

## End-to-end suite

Not required to run a node. From the repo root, after a debug build:

```bash
python3 e2e/run_e2e.py --tier selftest -v
python3 e2e/run_e2e.py --tier 1 --bin target/debug/xrpl-validator -v
```

Environment variables for that runner (`XRPL_VALIDATOR_BIN`, `XRPL_E2E_KEEP_TMP`, `XRPL_E2E_VERBOSE`, `XRPL_E2E_DRY_RUN`) are documented in `e2e/README.md`. They are not read by `xrpl-validator`.


---

## Operator Tooling Suite (`challenger <subcommand>`)

Challenger ships an integrated 3-tier operator CLI under `crates/xrpl-validator/src/ops/` plus a drop-in observability pack in `deploy/grafana/`:

| Subcommand | Purpose | Example |
|---|---|---|
| `challenger doctor` | Pre-flight & live host audit (CPU, RAM, `ulimit -n`, NTP sync, TCP BBR, disk, hub P2P, live RPC) | `challenger doctor --rpc http://127.0.0.1:5005` |
| `challenger keys` | Offline master keygen, ephemeral `[validator_token]` rotation, `MNF\0` inspection, `xrp-ledger.toml` domain attestation, `0xFFFFFFFF` revocation | `challenger keys create --out val.json` / `challenger keys token --keyfile val.json` |
| `challenger watch` | Standalone webhook alerting watchdog (Slack/Discord/generic JSON) for RPC outages, ledger stalls, low peers, and state drops | `challenger watch --rpc http://127.0.0.1:5005 --webhook <URL>` |
| `challenger shadow` | Side-by-side live parity monitor comparing Challenger's `ledger_hash`, `account_hash`, and `transaction_hash` against `rippled` | `challenger shadow --challenger-rpc http://127.0.0.1:5005 --rippled-rpc https://xrplcluster.com` |
| `challenger amendments` | Live amendment table with flag-ledger countdown plus one-command `veto` / `unveto` | `challenger amendments --rpc http://127.0.0.1:5005` |
| `challenger snapshot` | Cryptographically verified Bonneville state snapshots (`CHSNAP01`, recomputing full 16-way SHAMap `account_hash` and `LWR\0`) | `challenger snapshot export --db <DIR> --out tip.chsnap` / `verify` / `import` |
| `challenger init --topology shielded-validator` | Generates a production 3-node shielded-validator bundle (`hub-1`, `hub-2`, private validator, `docker-compose.yml`, `ufw-hardening.sh`) | `challenger init --topology shielded-validator --dir ./prod` |
| `challenger upgrade` | Release version check (`--check`) and ledger-boundary-aware restart + rejoin verifier (`--wait-boundary --restart-cmd ...`) | `challenger upgrade --check` |

See [deploy/grafana/README.md](../deploy/grafana/README.md) for the drop-in Grafana dashboard (`challenger-dashboard.json`) and Prometheus Alertmanager rules (`prometheus-alerts.yml`).

---

## Opt-In Fleet Telemetry (`--telemetry`)

Challenger includes a strictly **opt-in** anonymous performance beacon (`off` by default) to help measure real-world close times, Bonneville RSS/disk, sync lag, and event-loop stalls across hardware and OSes:

```bash
# Via one-click script (auto-installs Rust if needed):
./scripts/one-click-validator.sh --testnet --telemetry --telemetry-name "my-node"

# Or directly on the binary:
challenger --conf xrpld.cfg --load --net --telemetry --telemetry-name "my-node"
# Custom collector URL:
challenger --conf xrpld.cfg --load --net --telemetry-url https://your-collector/api/fleet/beacon
```

- **Live timing sheet:** `https://challenger.lukejudges.com/fleet` (JSON: `/api/fleet/summary`)
- **Zero PII / Zero Consensus Impact:** Reads the lock-free `CachedTelemetry` watch channel every 60s with a 3s timeout and drops silently on network error. Sends only whitelisted perf metrics (`version`, `git_sha`, `features`, `os/arch`, `cpu_cores`, `network_id`, `server_state`, `peers`, `validated_seq`, `validated_tip_lag`, `durable_lag`, `complete_ledgers_gaps`, `rss_mb`, `disk_mb`, `close_ms`, `apply_ms`, `persist_ms`, `max_stall_ms`, `top_stall_handler`, `wrong_ledger_total`, `overlay_dropped`, RPC counters) keyed by an ephemeral random per-boot `session_id`. Never transmits keys, peer IPs, account addresses, or RPC queries, and the collector stores zero IP addresses.
