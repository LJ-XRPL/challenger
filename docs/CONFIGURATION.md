# Configuration reference

What `xrpl-validator` actually reads. Unknown flags are a hard error. Unknown config sections are stored by the INI parser and then ignored. Unknown keys inside a recognized section are ignored where the tables below say so.

Operator steps are in [OPERATING.md](OPERATING.md). HTTP and JSON-RPC are in [API.md](API.md). A ready-to-edit annotated config template (modeled on `rippled-example.cfg`) is at [`challenger-example.cfg`](../challenger-example.cfg).

### `[transaction_queue]`

Matches `rippled.cfg`'s `[transaction_queue]` stanza for local open-ledger fee escalation and queue sizing. Fee escalation is a local admission policy and does not alter consensus rules or validated ledger hashes.

| Key | Default | Meaning |
|---|---|---|
| `minimum_txn_in_ledger` | `32` | Minimum open-ledger transactions before fee escalation activates in networked mode. |
| `minimum_txn_in_ledger_standalone` | `1000` | Minimum open-ledger transactions in `--standalone` mode. |
| `target_txn_in_ledger` | `0` | Optional upper cap on the adaptive open-ledger target (`0` = uncapped). |
| `minimum_escalation_multiplier` | `500` | Minimum escalation multiplier in multiples of `reference_level=256` (`500` => `128,000`). |
| `maximum_txn_per_account` | `10` | Maximum queued transactions held per account. |
| `ledgers_in_queue` | `20` | Number of expected ledgers worth of transactions retained in the queue (floor `1024`). |

Configuration reference for Challenger (`xrpld.cfg` INI format, Devnet, Testnet, Mainnet, and local clusters). See [STATUS.md](STATUS.md) for verification scope.

## How a run is configured

1. If `--conf` / `--config` is set, the file is read as `xrpld.cfg`-style INI. Relative paths inside it are resolved against the directory that contains the file.
2. If no config file is given, an in-memory default is used (RPC `127.0.0.1:5005`, overlay `127.0.0.1:51235`, transport `plain`, database `./db` and `./db/nudb` relative to the process cwd, random secp256k1 key, that key as the only UNL entry). The random key is not written anywhere.
3. CLI flags then override the file: `--standalone`, `--start`, `--quorum`, `--peer-tls`. They do not override ports, keys, or paths. Those live only in the file (or in the in-memory default).

INI rules:

- `[section]` headers. Empty or nested brackets are an error.
- A line before the first section is an error.
- Blank lines and lines whose first non-space character is `#` are skipped. A trailing `#` comment on a value line is **not** stripped.
- A repeated section appends its lines to the first occurrence.
- `\r\n` and `\r` line endings are accepted.
- Keys are `key = value` with optional spaces, except sections that are a single raw line (`[database_path]`, `[debug_logfile]`, `[ssl_verify]`, `[validation_seed]`, `[ledger_history]`, `[network_id]`, `[peer_tls]`).

Boolean values, where a boolean is required: `1` `true` `yes` `on`, or `0` `false` `no` `off`, compared case-insensitively.

## Run-mode CLI

`xrpl-validator [OPTIONS]`

`--help` / `-h` prints the usage text and exits 0 before the config file is read. `--version` prints `xrpl-validator <version>` and exits 0. Any other parse error exits 1 and prints `xrpl-validator error: configuration error: ...`.

| Flag | Meaning | Applied? |
|---|---|---|
| `--conf <path>`, `--conf=<path>`, `--config <path>`, `--config=<path>` | Path to `xrpld.cfg`. Empty path is an error. | Yes. |
| `-a`, `--standalone` | Single-node standalone mode. Forces quorum to 1. Does not dial `[ips]` / `[ips_fixed]`. If the UNL is empty, the node key is inserted. If no validator key was configured, the node key is used as the validator key. | Yes. Overrides the file. A config file cannot turn this on by itself. |
| `--start` | Delete ledger files in the node-db directory and write genesis ledger 1. | Yes. |
| `--quorum <N>`, `--quorum=<N>` | UNL quorum override. Integer `>= 1`. `0` and non-integers are errors. | Yes. Overrides the computed quorum. |
| `--load` | Help text says "Load persisted ledger database". | **Parsed, then ignored.** Omit `--start` to load an existing store. |
| `--net` | Help text says "Run in networked mode". | **Parsed, then ignored.** |
| `-q`, `--quiet` | Tracing level `warn`, unless `RUST_LOG` is set and valid. | Yes, logging only. |
| `-v`, `--verbose` | Tracing level `debug`. Wins over `--quiet`. | Yes, logging only. |
| `--silent` | Tracing level `off`. Wins over `--quiet` and `--verbose`. Does not hide stderr `eprintln!` lines (dashboard URL, fatal errors). | Yes, logging only. |
| `--fg` | Help text says "Run in foreground". | **Parsed, then ignored.** The process is always in the foreground until `SIGINT` or `SIGTERM`. |
| `--peer-tls` | Set overlay transport to `tls`. | Yes. Overrides the file. |
| `--peer-tls=<MODE>` | `plain`, `tls`, or `auto` (aliases below). | Yes. Overrides the file. |
| `-h`, `--help` | Usage text. | Exits before startup. |
| `--version` | Crate version. | Exits before startup. |
| `init ...`, `--init`, `--init=<DIR>` | Switch to init mode. Not a run flag. | See below. |

There is no CLI flag for ports, bind IPs, keys, database path, or log path. Put those in the file, or let `init` write them.

## Init CLI

`xrpl-validator init [OPTIONS]`

Also: `xrpl-validator --init [DIR] [OPTIONS]`, `xrpl-validator --init=<DIR> [OPTIONS]`.

`init --help` exits 0 and writes nothing. Init errors print `xrpl-validator init error: configuration error: ...` and exit 1.

| Flag | Default | Meaning |
|---|---|---|
| `-d`, `--dir <path>`, `--dir=<path>` | `./xrpl-validator-data` | Output directory, relative to cwd if not absolute. |
| `--rpc-port <port>`, `--rpc-port=<port>` | `5005` | Base HTTP port. Must be `1..=65535`. Node `i` uses `base+i`. |
| `--peer-port <port>`, `--peer-port=<port>` | `51235` | Base overlay port. Same range rules. |
| `--rpc-ip <ip>`, `--rpc-ip=<ip>` | `127.0.0.1` | Written as `ip` under `[port_rpc_admin_local]`. |
| `--peer-ip <ip>`, `--peer-ip=<ip>` | `127.0.0.1` | Written as `ip` under `[port_peer]`. |
| `--peer-tls [MODE]`, `--peer-tls=<MODE>` | `tls` | Bare flag means `tls`. |
| `--cluster [N]`, `--cluster=<N>` | `1`. Bare `--cluster` means `5`. | Integer `>= 1`. |
| `-a`, `--standalone` | off | Comment in the generated file only. Not a runtime setting. |
| `-f`, `--force` | off | Overwrite existing `xrpld.cfg`. New seed. Does not delete `db/nudb` files. |
| `-h`, `--help` | | Init usage text. |

Cluster constraints enforced by `init`:

- `cluster - 1` must fit in a `u16`, and `base_port + (cluster-1)` must not overflow.
- The inclusive RPC port range and the inclusive peer port range must not overlap.
- Without `--force`, an existing `xrpld.cfg` in any node directory is an error.
- Size `1` writes files in `--dir`. Size `>= 2` writes `--dir/node0` … `node{N-1}`.
- `[validators]` lists every generated public key on every node.
- `[ips_fixed]` lists the other nodes. Connect IP is `--peer-ip`, except that an unspecified peer IP (`0.0.0.0`) is rewritten to `127.0.0.1` for connect addresses only.

## Environment variables

### Binary

| Variable | When it is read | Effect |
|---|---|---|
| `RUST_LOG` | At startup, by the tracing `EnvFilter`. | If it parses, it replaces `--quiet` / `--verbose` / `--silent`. If it is unset or does not parse, those flags choose `warn` / `debug` / `off`, or `info` when none of them are set. |
| `XRPL_DASHBOARD_HOST` | When a tool or the binary prints a dashboard URL. | Host in `http://<host>:<rpc_port>/dashboard`. If unset, the tools try the `tailscale` CLI for this machine's Tailscale DNS name, then fall back to `127.0.0.1`. Does not change the HTTP bind address. |

No other environment variable is read by `xrpl-validator`. The crate version in `--version` is compiled in (`CARGO_PKG_VERSION`), not taken from the environment at run time.

### Scripts

`scripts/one-click-validator.sh` and `scripts/start-validator.sh` (a wrapper that execs the former) look up `cargo` on `PATH`. They also use `XRPL_DASHBOARD_HOST` the same way as the binary when they print URLs. Readiness probes always use `127.0.0.1`, not that host.

The e2e runner (`e2e/run_e2e.py`) reads `XRPL_VALIDATOR_BIN`, `XRPL_E2E_KEEP_TMP`, `XRPL_E2E_VERBOSE`, and `XRPL_E2E_DRY_RUN`. Those are not read by the binary or by `scripts/`.

## `xrpld.cfg` sections

Sections the parser looks up by name. Anything else is ignored after a successful parse.

### `[server]`

List of port-section names, one per line. Each name must exist as its own section. This is how rippled-style configs declare listeners. `[port_*]` sections that are **not** listed here are still parsed, so a bad port value still fails startup.

### `[port_*]` (any section whose name starts with `port_`)

| Key | Required | Default | Meaning |
|---|---|---|---|
| `port` | yes | | TCP port, integer `1..=65535`. `0` is an error. |
| `ip` | no | `127.0.0.1` | Bind address. Must parse as an IP address, not a hostname. |
| `protocol` | no | empty | Comma-separated tokens. Recognized: `http`, `https`, `peer`, `peer_tls`, `tls`, `ssl`, `ws`, `ws2`, `wss`, `wss2`. Comparison is case-insensitive. |
| `admin` | no | empty | Comma-separated IP/CIDR allowlist enforced on HTTP RPC and dedicated WebSocket ports (gates admin methods including `sign`, `sign_for`, `wallet_propose`, `consensus_info`, `feature`, and `/metrics`). |
| `tls` | no | | On a peer port: `plain`, `tls`, `auto`, or a boolean alias. |
| `ssl` | no | | On a peer port: boolean. `1` / `true` / `yes` / `on` means TLS; the false spellings mean plain. |

Any other key in a port section is ignored.

Role assignment, first match wins for that section, and a later section overwrites an earlier one of the same role:

1. Peer, if `protocol` contains `peer` or `peer_tls`, or the section is named `port_peer` and has neither HTTP nor WebSocket tokens (`http`, `https`, `ws`, `ws2`, `wss`, `wss2`). `peer_tls`, or `peer` together with `tls`, sets transport to `tls` unless `tls` / `ssl` already set a mode.
2. Else HTTP, if `protocol` contains `http` or `https`, or the name contains `rpc` and has no WebSocket tokens (`ws`, `ws2`, `wss`, `wss2`). Plaintext `http` binds `rpc_addr` with `rpc_admin` (serving JSON-RPC, WebSocket upgrades on `/` and `/ws`, dashboard, and `/metrics`). Sections requesting TLS (`https`, `wss`, `wss2`, `ssl`, `tls`, or `tls = tls` / `tls = auto`) are skipped with a startup warning rather than bound in plaintext.
3. Else WebSocket, if `protocol` contains `ws`, `ws2`, `wss`, or `wss2` (or the name contains `ws`). Plaintext `ws`/`ws2` ports bind a dedicated listener on `ws_addr` with an independent `ws_admin` allowlist when distinct from `rpc_addr` (running the same RPC/WS server stack with `ws_admin` enforcement). Sections requesting TLS (`wss`, `wss2`, `ssl`, `tls`, or `tls = tls` / `tls = auto`) are skipped with a startup warning rather than bound in plaintext.

If no peer port is selected, the overlay binds `127.0.0.1:0` (kernel-chosen port). If no HTTP port is selected, the HTTP server is not started.

Generated configs use the names `port_rpc_admin_local` and `port_peer`.

### `[peer_tls]`

Exactly one line: a transport mode. Applied after port sections, so it overrides `tls` / `ssl` / `protocol` on the peer port. The run flag `--peer-tls` overrides this section.

Accepted spellings (also accepted by `--peer-tls=` and by a port `tls` value):

| Mode | Spellings |
|---|---|
| plain | `plain`, `0`, `false`, `no`, `off` |
| tls | `tls`, `1`, `true`, `yes`, `on`, `required` |
| auto | `auto`, `autodetect`, `auto_detect`, `opportunistic` |

`tls` requires TLS 1.2 or newer in both directions. `auto` accepts either a TLS ClientHello (`0x16 0x03`) or plain HTTP inbound; outbound dials always use TLS. For TLS peers, the HTTP Upgrade authenticates the node key against the TLS Finished messages, not a certificate authority.

Default when the section is absent and no port key selected TLS: `plain`. `init` writes `tls`.

### `[node_db]`

| Key | Default | Meaning |
|---|---|---|
| `type` | `NuDB` | Stored as a string. The runtime always opens `FileNodeStore`. `RocksDB` is not implemented. The value is not read again after parse. |
| `path` | `<database_path>/nudb` | Directory for `nodes.log` and `nodes.idx`. Empty string is an error. Relative paths resolve against the config file's directory. |
| `online_delete` | unset | Parsed as `u32`. **Not applied.** |
| `advisory_delete` | `false` | Parsed as a boolean. **Not applied.** |
| `fast_load` | `false` | Parsed as a boolean. **Not applied.** |

Other keys are ignored. `init` writes `online_delete=512` and `advisory_delete=0`.

### `[database_path]`

Exactly one line: a directory. Default: `<config dir>/db`. Used as the parent of the node-db path when `[node_db] path` is omitted. Not otherwise consulted at runtime (the store path is `resolved_node_db_path`).

### `[debug_logfile]`

Exactly one line: a file path. If it can be opened, tracing is appended there. If the section is absent, tracing goes to stderr. See [OPERATING.md](OPERATING.md#logging).

### `[ssl_verify]`

Exactly one line: a boolean. Default `false`. **Parsed and stored. Not applied.** Peer certificate checks stay `verify_none` regardless of this value. `init` writes `0`.

### `[validation_seed]`

Exactly one line. Mutually exclusive with `[validator_token]`.

- If the line starts with `s`, it must be a Base58Check seed.
- Otherwise the whole line is a passphrase (`Seed::from_passphrase`).

The seed derives a secp256k1 node keypair. That keypair is both the overlay identity and the validator signing key. Empty is an error. `init` writes a random Base58 seed.

If neither this section nor `[validator_token]` is present, a random key is generated for this process only and is not saved. In that case the node proposes only when `--standalone` is also set (the standalone path uses the random node key as the validator key).

### `[validator_token]`

One or more lines, trimmed and concatenated, then base64-decoded. The JSON object must contain:

| Field | Required | Meaning |
|---|---|---|
| `validation_secret_key` | yes | 32-byte secp256k1 secret, hex. |
| `manifest` | yes | Base64. Must be non-empty. If it deserializes as an STObject and contains `SigningPubKey`, that key must match the secret. |

Mutually exclusive with `[validation_seed]`. The secret is used as the validator and overlay key. The decoded manifest bytes are not read again after that check.

### `[validators]`

One public key per line, Base58 (`n…`). Text after the first whitespace token on a line is ignored, so a trailing comment token is not part of the key, but the line is not a `#` comment unless it starts with `#`. Invalid keys are errors.

This list is the trusted UNL. Quorum, when `--quorum` is not set:

- `--standalone`: `1`
- empty list: `1` (and standalone or `--quorum 1` will insert the local validator key if the list is empty)
- otherwise `max(ceil(0.8 * N), ceil(0.6 * N))` with a floor of 1, where `N` is the UNL length. The integer form is `max((N*80+99)/100, (N*60+99)/100)`.

Examples: `N=1` → 1, `N=5` → 4.

`init` writes every cluster key into every node's file, including the local key.

### `[ips]` and `[ips_fixed]`

Outbound peer addresses, one per line. Both lists are dialed, unless `--standalone` is set (then neither is dialed). Duplicates across the two lists are dialed once. An address equal to the local overlay address is skipped.

Accepted forms:

- `IP:port` (`127.0.0.1:51236`)
- `host port` (two whitespace-separated fields)
- `host:port` (hostname is resolved with the system resolver; the first result is kept)

Port `0` is an error. A hostname that does not resolve is an error at startup, not later.

`init` writes `[ips_fixed]` only, and only for clusters of 2 or more, as `ip port` (two fields).

### `[amendments]`

Lines of `<64 hex chars> <name>`. Empty lines and `#` lines are skipped. A hex id without a name, a name with extra tokens, a short hex string, or non-hex is an error.

Each pair is enabled on the genesis ledger when you pass `--start`. Names are the amendment names, not free text you can invent if you also care about the id: the id is what is stored. `init` writes all 96 compiled-in mainnet amendments. The name list is the same set as `fixtures/mainnet-features.txt`.

Omitting the section means no amendments are enabled by config. The binary still knows the built-in amendment table; they are just not enabled until voting or config says so.

### `[veto_amendments]`

Same line format as `[amendments]`. Applied as vetoes after amendments are enabled. A veto from this file survives restart. A veto sent through the `feature` RPC does not.

### `[ledger_history]`

Exactly one line: `full`, `none` (case-insensitive), or a `u32` count. Default if omitted: `256` (`Count(256)`).

**Parsed and stored. Not applied.** In-memory snapshots are capped at 128. Telemetry history returns at most 20 closed ledgers. Neither cap reads this setting.

### `[network_id]`

Exactly one line.

| Value | Stored id |
|---|---|
| `main`, `mainnet` | `0` |
| `testnet` | `1` |
| `devnet` | `2` |
| a `u32` | that value |

Case-insensitive for the names. Anything else is an error. Omitted means no network id. When set, it is copied onto the overlay and the transaction engine, and `server_info` includes `network_id`. `init` does not write this section. Setting `mainnet` does not make this process a mainnet validator.

### `[voting]`

Fee schedule written into genesis and used as `FeeSettings`. Unknown keys are ignored. Non-integer values are errors.

| Key | Maps to | Default if omitted |
|---|---|---|
| `reference_fee` | base transaction fee, drops | `10` |
| `account_reserve` | base account reserve, drops | `10000000` (10 XRP) |
| `owner_reserve` | per-owner-object reserve increment, drops | `2000000` (2 XRP) |

`reference_fee_units` stays `10`. There is no config key for it.

### `[rpc_startup]`

One JSON value per line. Invalid JSON is a startup error. **Parsed and stored. Never executed.**

## Parsed and ignored, summary

| Item | What happens |
|---|---|
| `--load`, `--net`, `--fg` | Accepted, never read after parse. |
| `admin` on a port | Enforced as an IP/CIDR allowlist on HTTP RPC and dedicated WebSocket listeners. |
| `protocol = https` / TLS on HTTP or WS ports | Skipped with a warning rather than bound in plaintext. |
| WebSocket ports (`ws`, `ws2`, names containing `ws`) | Plaintext `ws`/`ws2` ports bind a dedicated listener on `ws_addr` with `ws_admin` enforcement. TLS (`wss`/`wss2`/`ssl`/`tls=tls`) is skipped with a warning. |
| `[node_db] type` other than the label | Ignored. Always `FileNodeStore`. |
| `online_delete`, `advisory_delete`, `fast_load` | Parsed, not applied. |
| `[ssl_verify]` | Parsed, not applied. |
| `[ledger_history]` | Parsed, not applied. |
| `[rpc_startup]` | Parsed, not executed. |
| Validator-token `manifest` after the signature-key check | Not used. |
| Unknown sections | Ignored. |
| Unknown keys in port, `node_db`, and `voting` sections | Ignored. |
| `idle` interval | Not a config key. Compile-time default is 3000 ms, and the resolution idle floor is off. Consensus tick is 250 ms. |

## Minimal config

Enough to start a local single node that keeps its key. Paths are relative to this file. Replace the passphrase before you care about the key; a line that does not start with `s` is a passphrase, and it is the validator secret.

```ini
[server]
port_rpc_admin_local
port_peer

[port_rpc_admin_local]
port = 5005
ip = 127.0.0.1
protocol = http

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[node_db]
type = NuDB
path = db/nudb

[database_path]
db

[debug_logfile]
debug.log

[validation_seed]
local-validator-passphrase

[validators]
# Filled in after the first start if you omit this section and pass --standalone.
# With a seed and no --standalone, put this node's n... public key here
# or the UNL is empty and quorum falls back to 1 only when the list is empty.
```

First launch:

```bash
./target/debug/xrpl-validator --conf /path/to/xrpld.cfg --standalone --start
```

The public key is not printed by a normal run. `init` prints it. If you would rather not hand-write the UNL, use `init` and then `--conf` the generated file.

Omit `[validators]` and pass `--standalone`: the node key is inserted into the UNL at startup, and quorum is 1.

## Generated single-node shape

`xrpl-validator init --dir ./xrpl-validator-data` writes the sections in [OPERATING.md](OPERATING.md#what-init-puts-in-xrpldcfg). Structurally:

```ini
# Generated by xrpl-validator init (standalone=false)
[server]
port_rpc_admin_local
port_peer

[port_rpc_admin_local]
port = 5005
ip = 127.0.0.1
admin = 127.0.0.1
protocol = http

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer
tls = tls

[peer_tls]
tls

[node_db]
type=bonneville
path=db/nudb
online_delete=512
advisory_delete=0

[database_path]
db

[debug_logfile]
debug.log

[ssl_verify]
0

[validation_seed]
s.................................

[validators]
n.................................

[amendments]
# 96 lines: <64 hex> <name>
```

`admin` is enforced on the HTTP RPC and dedicated WebSocket listeners (empty means no admin access). `advisory_delete` and `[ssl_verify]` are parsed and not enforced. `ip = 0.0.0.0` on the RPC port is the important one: see [OPERATING.md](OPERATING.md#security).

A cluster node adds `[ips_fixed]` lines of the form `127.0.0.1 51236` and lists every cluster public key under `[validators]`. RPC and peer ports increase by the node index.
