# HTTP and JSON-RPC reference

What the `xrpl-validator` HTTP listener actually serves. The listener is started only when a config (or the no-file default) has an HTTP port. See [CONFIGURATION.md](CONFIGURATION.md) for how that port is chosen, and [OPERATING.md](OPERATING.md) for how to start a node.

Scope: Challenger JSON-RPC (18 methods), RFC 6455 WebSocket RPC (`/ws`), telemetry SSE (`/api/events`), and Prometheus metrics (`/metrics`). See [STATUS.md](STATUS.md) for current Devnet/Mainnet verification scope.

There is no authentication on any route. See [OPERATING.md](OPERATING.md#security).

## Transport

Plain HTTP/1.1 over TCP. One request per connection (`Connection: close`). No HTTP/2, no `Transfer-Encoding: chunked`, no TLS on this port. `protocol = https` in the config does not change that.

The request line is split on whitespace. The path used for routing is the request-target with the query string removed. Query parameters are ignored. `GET /api/telemetry?verbose=1` is the same as `GET /api/telemetry`.

`Content-Length` is the only body delimiter. If it is missing, the body is empty. A body larger than the limit is rejected before it is read to completion.

| Limit | Value |
|---|---|
| Header block | 64 KiB (`65536` bytes). Reaching that size without `\r\n\r\n` returns 431. |
| Body | 8 MiB (`8388608` bytes). Larger `Content-Length` returns 413. |

Every response includes `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. HTML responses also include:

```text
Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self';
```

The dashboard HTML does not load remote scripts, styles, or images.

### Status codes

| Code | When |
|---|---|
| 200 | `GET /`, `GET /dashboard`, `GET /api/telemetry`, `GET /metrics`. Also every `POST` that carried a readable body, including JSON-RPC failures (`unknownCmd`, `actNotFound`, and so on). Application errors are in the JSON body, not in the HTTP status. |
| 400 | Empty request, unexpected EOF, headers that are not UTF-8, missing method token, `Content-Length` that is not an integer, truncated body, or a socket read error while parsing. Body is a plain string, `Content-Type: application/json`. |
| 404 | `GET` of any other path. Body: `{"error":"not_found","path":"<path>"}`. |
| 405 | Any method other than `GET` or `POST` (for example `PUT`, `DELETE`, `HEAD`). Body is a JSON-RPC error envelope: `badSyntax` / code 1, message `Only HTTP GET and POST are supported.` |
| 413 | `Content-Length` greater than 8 MiB. Body text: `body too large`. |
| 431 | Header block reaches 64 KiB before the header terminator. Body text: `headers too large`. |
| 503 | `GET /api/telemetry` or `GET /metrics` while the node cannot answer (shut down, or the reply was dropped). Telemetry body is a JSON-RPC error envelope. Metrics body is the error message as `text/plain`. |

`POST` does not look at the path. `POST /`, `POST /dashboard`, and `POST /anything` all run JSON-RPC.

`Content-Type` on the request is not checked.

### JSON-RPC envelope

`POST` body must be one JSON object.

| Request field | Required | Meaning |
|---|---|---|
| `method` | yes | Command name. A string. `command` is not accepted. An object with only `command` returns `commandMissing`. |
| `params` | no | Omitted or JSON `null`: empty object. A JSON object: used as the parameter object. An array of exactly one object: that object is used. An empty array: empty object. Anything else: `invalidParams`. |
| `id` and any other field | no | Ignored. Not echoed. |

Success:

```json
{"result": {"status": "success"}}
```

The `result` object also carries the method's fields, documented below. `status` is inside `result`, not beside it.

Error:

```json
{
  "result": {
    "status": "error",
    "error": "unknownCmd",
    "error_code": 32,
    "error_message": "Unknown method `tx`."
  }
}
```

`invalidTransaction` has no `error_code` field.

| `error` | `error_code` | When |
|---|---|---|
| `badSyntax` | 1 | Invalid JSON, body is not an object, `method` is not a string, non-GET/POST, node shut down while handling the call, or a ledger/account object failed to decode. |
| `noPermission` | 6 | Defined, never returned. Admin lists are not checked. |
| `actNotFound` | 19 | `account_info`: account is well-formed and not in the selected ledger. |
| `lgrNotFound` | 21 | `ledger_hash` or ledger sequence is not in memory, or the ledger store returns an error while resolving it. |
| `invalidParams` | 31 | Bad `params` shape, missing or bad `tx_blob`, bad `feature` / `vetoed`, both `ledger_hash` and `ledger_index`. |
| `unknownCmd` | 32 | `method` is not one of the six commands below. |
| `actMalformed` | 35 | `account_info` missing `account`, empty `account`, or account string that is not Base58. |
| `badFeature` | 40 | `feature` name or id is not in the amendment table. |
| `commandMissing` | 47 | No `method` field, or `method` is `""`. |
| `lgrIdxMalformed` | 58 | `ledger_index` type is wrong, value is negative, out of `u32` range, `0`, or not a known shortcut. |
| `invalidTransaction` | (omitted) | `tx_blob` decoded as hex but is not a transaction, or the engine returned an execution error. |

Implemented methods, and only these, are: `server_info`, `consensus_info`, `ledger`, `account_info`, `submit`, `feature`.

Boolean parameters must be JSON `true` or `false`. The string `"true"` and the number `1` are treated as false.

Hashes in responses are uppercase hex.

## `server_info`

No parameters. Extra fields in `params` are ignored.

```bash
curl -sS -X POST "http://127.0.0.1:5005/" \
  -H 'Content-Type: application/json' \
  --data '{"method":"server_info","params":[{}]}'
```

```json
{
  "result": {
    "status": "success",
    "info": {
      "build_version": "xrpl-rs-<crate version>",
      "complete_ledgers": "1-1",
      "hostid": "xrpl-validator",
      "io_latency_ms": 0,
      "last_close": {
        "converge_time_s": 0.0,
        "proposers": 0
      },
      "peers": 0,
      "pubkey_node": "n...",
      "pubkey_validator": "n...",
      "server_state": "validating",
      "uptime": 0,
      "validated_ledger": {
        "age": 0,
        "base_fee_xrp": 0.00001,
        "close_time": 0,
        "hash": "<64 uppercase hex>",
        "reserve_base_xrp": 10.0,
        "reserve_inc_xrp": 2.0,
        "seq": 1
      },
      "validation_quorum": 1,
      "quorum": 1
    }
  }
}
```

| Field | Meaning |
|---|---|
| `build_version` | `xrpl-rs-` plus `CARGO_PKG_VERSION`. |
| `complete_ledgers` | Validated ledger range string, for example `1-1`. |
| `hostid` | Always the string `xrpl-validator`. Not a hostname. |
| `io_latency_ms` | Always `0`. Not measured. |
| `last_close.converge_time_s` | Previous consensus round duration in seconds (`prev_round_ms / 1000`). |
| `last_close.proposers` | Peer proposal count from the consensus engine (`peer_proposals`), not a historical proposer count. |
| `peers` | Connected overlay peers. |
| `pubkey_node` | Overlay node public key, Base58. |
| `pubkey_validator` | Validator public key, or the node key in standalone mode, or the string `none` if this process is not proposing. |
| `server_state` | `connected` if the consensus mode is `WrongLedger`. Otherwise `validating` if proposing and (validated sequence `> 1`, or standalone, or at least one peer). Otherwise `proposing` if proposing. Otherwise `full`. |
| `uptime` | Whole seconds since process start. |
| `validated_ledger.age` | Current Ripple epoch seconds minus the validated ledger close time, saturating at 0. |
| `validated_ledger.base_fee_xrp` | `base_drops / 1000000`. Default base fee is 10 drops, so `0.00001`. |
| `validated_ledger.reserve_base_xrp` | `reserve_base_drops / 1000000`. Default `10.0`. |
| `validated_ledger.reserve_inc_xrp` | `reserve_increment_drops / 1000000`. Default `2.0`. |
| `validated_ledger.seq` | Validated ledger sequence. Genesis is `1`. |
| `validated_ledger.hash` | Validated ledger hash. |
| `validated_ledger.close_time` | Ripple epoch seconds. Genesis close time is `0`. |
| `validation_quorum`, `quorum` | Both set to the effective quorum. See [CONFIGURATION.md](CONFIGURATION.md). |
| `network_id` | Present only when `[network_id]` is set. |

## `consensus_info`

No parameters. Extra fields are ignored.

```bash
curl -sS -X POST "http://127.0.0.1:5005/" \
  -H 'Content-Type: application/json' \
  --data '{"method":"consensus_info","params":[{}]}'
```

```json
{
  "result": {
    "status": "success",
    "info": {
      "phase": "Open",
      "mode": "Proposing",
      "proposing": true,
      "proposers": 0,
      "peer_proposals": 0,
      "previous_proposers": 0,
      "synched": true,
      "validating": true,
      "ledger_seq": 2,
      "prev_ledger_hash": "<64 uppercase hex>",
      "propose_seq": null,
      "disputed_txs": 0,
      "close_granularity": 10,
      "close_resolution": 10,
      "have_time_consensus": false,
      "converge_percent": 0,
      "previous_mseconds": 0,
      "validated_ledger_seq": 1
    }
  }
}
```

| Field | Meaning |
|---|---|
| `phase` | `Open`, `Establish`, `Processing`, or `Accepted`. |
| `mode` | `Proposing`, `Observing`, `WrongLedger`, or `SwitchedLedger`. |
| `proposing` | Engine proposing flag. |
| `proposers`, `peer_proposals` | Same value: peer proposals in the current round. |
| `previous_proposers` | Proposers in the previous round. |
| `synched` | False when mode is `WrongLedger`. |
| `validating` | `proposing && synched`. |
| `ledger_seq` | Working target sequence (`previous ledger + 1`). |
| `prev_ledger_hash` | Prior closed ledger hash. |
| `propose_seq` | Proposal sequence in the round, or JSON `null` in `Open`. |
| `disputed_txs` | Count of disputed transactions. The dispute rows themselves are on `GET /api/telemetry`, not here. |
| `close_granularity`, `close_resolution` | Both set to the close-time resolution in seconds. |
| `have_time_consensus` | Whether close time has agreement. |
| `converge_percent` | Percent of the previous round elapsed during `Establish`. |
| `previous_mseconds` | Previous round duration in milliseconds. |
| `validated_ledger_seq` | Validated sequence. |

## `ledger`

Default ledger is `current` (the open ledger) when `ledger_index` and `ledger_hash` are both omitted.

| Parameter | Type | Default | Meaning |
|---|---|---|---|
| `ledger_hash` | string | | 64 hex chars. Mutually exclusive with `ledger_index`. |
| `ledger_index` | string or number | `current` | A sequence (`1`, `"1"`), or `validated`, `closed`, `current`. `0` is an error. |
| `transactions` | bool | false | Include transactions. |
| `expand` | bool | false | With `transactions` or `accounts`, expand objects instead of returning hashes only. |
| `accounts` | bool | false | Include account-state entries (key `accountState`). |
| `binary` | bool | false | With `expand`, return hex blobs instead of JSON objects. |
| `full` | bool | false | Sets `transactions`, `expand`, and `accounts` all true. |

```bash
curl -sS -X POST "http://127.0.0.1:5005/" \
  -H 'Content-Type: application/json' \
  --data '{"method":"ledger","params":[{"ledger_index":"validated","transactions":true}]}'
```

Closed ledger, transactions off:

```json
{
  "result": {
    "status": "success",
    "validated": true,
    "ledger_index": 1,
    "ledger_hash": "<64 uppercase hex>",
    "ledger": {
      "account_hash": "<64 uppercase hex>",
      "close_flags": 0,
      "close_time": 0,
      "close_time_resolution": 10,
      "closed": true,
      "ledger_hash": "<64 uppercase hex>",
      "ledger_index": 1,
      "parent_close_time": 0,
      "parent_hash": "<64 uppercase hex>",
      "total_coins": "100000000000000000",
      "transaction_hash": "<64 uppercase hex>"
    }
  }
}
```

Open ledger (`ledger_index` = `current`): top-level `ledger_index` and `ledger_hash` are omitted. `ledger_current_index` is set instead. `ledger.closed` is false. `validated` is false.

When `transactions` is true and `expand` is false, `ledger.transactions` is an array of uppercase tx-hash strings. When `expand` is true and `binary` is false, each element is:

```json
{
  "hash": "<64 uppercase hex>",
  "ledger_index": 1,
  "validated": true,
  "tx_json": {},
  "meta": {}
}
```

`meta` is present only when the tree stores transaction-with-metadata. When `binary` is true, `tx_json` is replaced by `tx_blob` (uppercase hex) and `meta` is uppercase hex if present.

When `accounts` is true, `ledger.accountState` is an array of state-key hashes, or expanded JSON (with `index`), or `{"index","data"}` hex objects if `binary` is true.

`total_coins` is a string, not a number.

## `account_info`

| Parameter | Type | Default | Meaning |
|---|---|---|---|
| `account` | string | required | Classic address, Base58. |
| `ledger_hash` | string | | Same rules as `ledger`. |
| `ledger_index` | string or number | `validated` | Same shortcuts as `ledger`. Default is `validated`, not `current`. |
| `signer_lists` | bool | false | If true, add `signer_lists` (an array of zero or one signer-list object). |

```bash
curl -sS -X POST "http://127.0.0.1:5005/" \
  -H 'Content-Type: application/json' \
  --data '{"method":"account_info","params":[{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh","ledger_index":"validated"}]}'
```

Genesis account immediately after `--start`:

```json
{
  "result": {
    "status": "success",
    "account_data": {
      "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
      "Balance": "100000000000000000",
      "Flags": 0,
      "LedgerEntryType": "AccountRoot",
      "OwnerCount": 0,
      "Sequence": 1,
      "index": "<64 uppercase hex>"
    },
    "account_flags": {
      "defaultRipple": false,
      "depositAuth": false,
      "disableMasterKey": false,
      "disallowIncomingXRP": false,
      "globalFreeze": false,
      "noFreeze": false,
      "passwordSpent": false,
      "requireAuthorization": false,
      "requireDestinationTag": false
    },
    "validated": true,
    "ledger_index": 1,
    "ledger_hash": "<64 uppercase hex>"
  }
}
```

`account_data` is the account-root object plus `index` (the keylet). Field names follow the binary codec. `Balance` is a string of drops. On an open ledger the top-level sequence field is `ledger_current_index` instead of `ledger_index` / `ledger_hash`.

`account_flags` is derived only from the flag bits this server checks: defaultRipple, depositAuth, disableMasterKey, disallowIncomingXRP, globalFreeze, noFreeze, passwordSpent, requireAuthorization, requireDestinationTag. Other flag bits are not projected.

The genesis address is the account derived from the passphrase `masterpassphrase`. It is not the validator seed in `xrpld.cfg`.

## `submit`

The server does not sign. There is no `sign`, `submit_multisigned`, or secret field.

| Parameter | Type | Default | Meaning |
|---|---|---|---|
| `tx_blob` | string | required | Even-length hex of a signed transaction. Empty or odd length is `invalidParams`. |
| `fail_hard` | bool | false | If true, a non-`tes` result is not kept or broadcast. |

`tx_json` is not an input.

```bash
curl -sS -X POST "http://127.0.0.1:5005/" \
  -H 'Content-Type: application/json' \
  --data '{"method":"submit","params":[{"tx_blob":"<even-length hex>","fail_hard":false}]}'
```

```json
{
  "result": {
    "status": "success",
    "engine_result": "tesSUCCESS",
    "engine_result_code": 0,
    "engine_result_message": "The transaction was applied. Only final in a validated ledger.",
    "tx_json": {
      "hash": "<64 uppercase hex>"
    },
    "tx_blob": "<uppercase hex of the same bytes>",
    "accepted": true,
    "applied": true,
    "broadcast": false,
    "queued": false,
    "kept": true,
    "validated_ledger_index": 1
  }
}
```

`status` here is the RPC status. The transaction result is `engine_result` (`ter.token()`), `engine_result_code` (`ter.code()`), and `engine_result_message` (`ter.human()`). A `tec` / `tef` / `ter` code can still come back with `result.status` = `success`.

| Field | Meaning |
|---|---|
| `applied` | The engine applied the transaction. During `Open`, that is against the live open view. Outside `Open`, it is against a throwaway copy; the live open view is not modified by that call. |
| `broadcast` | True if at least one overlay peer was sent the transaction. A single node with no peers stays false. |
| `kept` | True if the transaction was recorded locally (applied and not rejected by `fail_hard`, or held for retry). |
| `accepted` | `applied` or `broadcast` or `kept`. |
| `queued` | Always `false`. |
| `validated_ledger_index` | Current validated sequence. Not the ledger that contains this transaction. |

Retryable engine results (`ter` retry) are held when `fail_hard` is false, up to 1024 held transactions, with a hold count of 6. A blob that is not a transaction returns `invalidTransaction` and HTTP 200.

## `feature`

| Parameter | Type | Meaning |
|---|---|---|
| (none) | | Return every amendment the table knows, under `features`. |
| `feature` | string | One amendment, by name or by id. Unknown value is `badFeature` (40). A non-string is `invalidParams`. |
| `vetoed` | bool | Requires `feature`. `true` vetoes, `false` clears a veto, in memory only. Not written to `xrpld.cfg`. Lost on restart. A non-boolean is `invalidParams`. |

The list view always uses the admin-shaped feature object (veto and vote fields included when the amendment is not enabled). That is not an access check.

```bash
curl -sS -X POST "http://127.0.0.1:5005/" \
  -H 'Content-Type: application/json' \
  --data '{"method":"feature","params":[{}]}'
```

```json
{
  "result": {
    "status": "success",
    "features": {
      "<64 uppercase hex>": {
        "name": "Escrow",
        "supported": true,
        "enabled": false,
        "vetoed": false
      }
    }
  }
}
```

`name` is omitted when the table has no name. `majority` is included only when a majority time is set. `vetoed`, `count`, `validations`, and `threshold` are included only for amendments that are not enabled, because the call always requests the admin-shaped object. `vetoed` is a boolean, or the string `Obsolete` for an obsolete amendment that is not enabled. An enabled amendment object is just `name` (if known), `supported`, `enabled`, and `majority` if set.

A single-feature call does not wrap the object in `features`. It puts the object on the result under the amendment id:

```json
{
  "result": {
    "status": "success",
    "<64 uppercase hex>": {
      "name": "Escrow",
      "supported": true,
      "enabled": true
    }
  }
}
```

## Methods that are not implemented

The dispatch is a closed list of eight methods: the six above, plus `ledger_data` and `account_tx`. `ledger_data` reads a closed ledger (`src/history_rpc.rs`) and refuses an open one. `account_tx` reads a range of at most 256 ledgers from the local store. Anything else returns HTTP 200 and `unknownCmd` (32). Confirmed absent:

| Expected rippled method | Result |
|---|---|
| `tx` | `unknownCmd` |
| `account_lines` | `unknownCmd` |
| `account_objects` | `unknownCmd` |
| `account_channels` | `unknownCmd` |
| `account_currencies` | `unknownCmd` |
| `account_offers` | `unknownCmd` |
| `book_offers` | `unknownCmd` |
| `subscribe` | `unknownCmd` |
| `unsubscribe` | `unknownCmd` |
| `fee` | `unknownCmd` |
| `server_state` | `unknownCmd` |
| `ping` | `unknownCmd` |
| `ledger_closed` | `unknownCmd` |
| `ledger_entry` | `unknownCmd` |
| `sign` | `unknownCmd` |
| `submit_multisigned` | `unknownCmd` |
| `tx_history` | `unknownCmd` |
| `path_find`, `ripple_path_find` | `unknownCmd` |
| `noripple_check` | `unknownCmd` |
| `gateway_balances` | `unknownCmd` |
| `manifest` | `unknownCmd` |
| `peers` | `unknownCmd` |

There is no WebSocket server. A `[port_ws_admin_local]` section is parsed into an address and never bound. `subscribe` has nowhere to attach. Use `GET /api/telemetry` on a timer, or the dashboard, which already polls that route.

`server_state` as an RPC method is absent. `server_info` returns a `server_state` field. Peer and ledger detail that rippled puts on `server_state` is on `GET /api/telemetry` instead.

## `GET /` and `GET /dashboard`

Both return the same HTML document, `Content-Type: text/html; charset=utf-8`, status 200, with the CSP above. The page is self-contained. It polls `GET /api/telemetry` and can `POST /` from the inspector form. Panels are described in [OPERATING.md](OPERATING.md#dashboard).

## `GET /api/telemetry`

`Content-Type: application/json; charset=utf-8`. Body is a `TelemetrySnapshot`. It does not include seeds, private keys, or `validation_seed`. `schema_version` is `1`.

Absent optional values are JSON `null`. Empty lists are `[]`. Maps are JSON objects with string keys.

### Top level

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | number | Always `1`. |
| `node` | object | Identity and bind addresses. |
| `consensus` | object | RCPA phase, proposals, disputes, UNL. |
| `ledger` | object | Last closed, validated, drops, open ledger, history. |
| `overlay` | object | Peers, message counters, sync counts. |
| `amendments` | object | Flag-ledger countdown and amendment rows. |
| `nodestore` | object | Store and cache stats. |

### `node`

| Field | Type | Meaning |
|---|---|---|
| `build_version` | string | `xrpl-rs-<crate version>`. |
| `server_state` | string | Same rules as `server_info`. |
| `pubkey_node` | string | Node public key, Base58, starts with `n`. |
| `pubkey_validator` | string or null | Validator public key, or null if this process is not a validator and not standalone. |
| `node_id` | string | Uppercase hex of `RIPEMD160(SHA256(pubkey))`, 40 hex chars. |
| `standalone` | bool | Run flag `--standalone`. |
| `proposing` | bool | Whether the node is configured to propose. |
| `network_id` | number or null | `[network_id]`, or null. |
| `uptime_s` | number | Seconds since process start. |
| `ripple_time_s` | number | Current Ripple epoch seconds. |
| `rpc_addr` | string or null | Configured HTTP bind, `ip:port`. Not a rewritten public hostname. |
| `peer_addr` | string | Overlay bound local address. |
| `transport_mode` | string | `plain`, `tls`, or `auto`. |
| `complete_ledgers` | string | Validated range, for example `1-12`. |
| `quorum` | number | Effective UNL quorum. |

### `consensus`

| Field | Type | Meaning |
|---|---|---|
| `phase` | string | `Open`, `Establish`, `Processing`, `Accepted`. |
| `mode` | string | `Proposing`, `Observing`, `WrongLedger`, `SwitchedLedger`. |
| `consensus_state` | string or null | `No`, `MovedOn`, `Expired`, or `Yes` during a round; null when not in a round. |
| `proposing` | bool | Proposing in this round. |
| `synched` | bool | False when mode is `WrongLedger`. |
| `ledger_seq` | number | Working target sequence. |
| `prev_ledger_hash` | string | Prior closed ledger hash, uppercase hex. |
| `propose_seq` | number or null | Proposal sequence. Null in `Open`. |
| `round_duration_ms` | number | Wall-clock milliseconds in the current `Open` or `Establish` phase. |
| `round_elapsed_ms` | number | Engine consensus timer, milliseconds. |
| `prev_round_ms` | number | Previous round duration, milliseconds. |
| `converge_percent` | number | Percent of the previous round spent in `Establish`. |
| `close_resolution_s` | number | Close resolution in seconds, range 10..=120. |
| `have_time_consensus` | bool | Close time agreed. |
| `clock_offset_s` | number | Median close-time offset vs peers, seconds. |
| `close_time_avalanche_state` | string | `Init`, `Mid`, `Late`, or `Stuck`. |
| `avalanche_thresholds` | object | See below. |
| `peer_proposals_count` | number | Active peer proposals. |
| `prev_proposers` | number | Proposers in the previous round. |
| `proposals` | array | `ProposalEntry`. |
| `disputed_txs_count` | number | Disputed transactions. |
| `disputes` | array | `DisputeEntry`. |
| `unl_size` | number | Trusted UNL size. |
| `unl_quorum` | number | Required validations. |
| `lcl_validations_count` | number | Trusted full validations for the current LCL. |
| `validations_received_count` | number | Validations tracked from peers and self. |
| `laggards_count` | number | Online UNL validators behind the working sequence. |
| `offline_count` | number | UNL validators with a stale or missing validation. |
| `trusted_validators` | array | `TrustedValidatorEntry`. |
| `validations_received` | array | `ValidationEntry`. |
| `acquiring_ledgers` | array | `AcquiringLedgerEntry`. |

`avalanche_thresholds`:

| Field | Type | Meaning |
|---|---|---|
| `stages` | array | `{stage, time_pct, required_pct}` for `Init`, `Mid`, `Late`, `Stuck`. |
| `init_pct` | number | 50. |
| `mid_pct` | number | 65. |
| `late_pct` | number | 75. |
| `stuck_pct` | number | 85. |
| `min_consensus_pct` | number | 80. |
| `av_ct_consensus_pct` | number | 75. Close-time agreement percent. |
| `av_min_rounds` | number | Minimum establish rounds before the avalanche stage advances. |
| `av_stalled_rounds` | number | Unchanged rounds before a stuck dispute is treated as stalled. |

`proposals[]`:

| Field | Type | Meaning |
|---|---|---|
| `node_id` | string | 40 hex chars. |
| `public_key` | string | Validator public key. |
| `prev_ledger` | string | Prior ledger hash. |
| `position` | string | Proposed tx-set hash (`SND\0`). |
| `propose_seq` | number | `0` initial. `4294967295` (`u32::MAX`) is a bow-out. |
| `close_time` | number | Proposed close time, Ripple seconds. |
| `time_seen` | number | When the proposal was seen, Ripple seconds. |
| `is_bow_out` | bool | `propose_seq` is the leave sequence. |

`disputes[]`:

| Field | Type | Meaning |
|---|---|---|
| `tx_id` | string | Transaction hash. |
| `our_vote` | bool | Local vote, true means include. |
| `yays` | number | Peer yes votes. |
| `nays` | number | Peer no votes. |
| `avalanche_state` | string | `Init`, `Mid`, `Late`, `Stuck`. |
| `current_vote_counter` | number | Rounds held at the current vote. |

`trusted_validators[]`:

| Field | Type | Meaning |
|---|---|---|
| `node_id` | string | 40 hex chars. |
| `public_key` | string | Base58. |
| `latest_seq` | number or null | Latest validated sequence observed. |
| `latest_hash` | string or null | Latest validated hash. |
| `is_full` | bool or null | Latest validation was full. |
| `seen_time` | number or null | Ripple seconds. |
| `online` | bool | Validation is inside the freshness window. |

`validations_received[]`:

| Field | Type | Meaning |
|---|---|---|
| `node_id` | string | 40 hex chars. |
| `signer_pub_key` | string | Signer public key. |
| `ledger_seq` | number | Validated sequence. |
| `ledger_hash` | string | Validated hash. |
| `consensus_hash` | string or null | Tx-set hash, if the validation carried one. |
| `signing_time` | number | Ripple seconds. |
| `seen_time` | number | Ripple seconds. |
| `is_full` | bool | Full vs partial. |
| `trusted` | bool | Signer is on our UNL. |
| `cookie` | number | `sfCookie`. |

`acquiring_ledgers[]`:

| Field | Type | Meaning |
|---|---|---|
| `ledger_seq` | number | Sequence. |
| `ledger_hash` | string | Hash. |
| `peer_count` | number | UNL peers validating this ledger while we do not have it. |

### `ledger`

| Field | Type | Meaning |
|---|---|---|
| `lcl` | object | Last closed ledger. `LedgerSummary`. |
| `validated` | object | Latest UNL-validated ledger. `LedgerSummary`. |
| `initial_drops` | number | `100000000000000000`. Genesis supply. |
| `total_drops` | number | Drops in the last closed ledger. |
| `total_burned_drops` | number | `initial_drops - total_drops`, saturating. |
| `last_burned_drops` | number | Drops destroyed in the most recent close. |
| `drops_conserved` | bool | True when LCL and validated drops are both `<= initial_drops`. |
| `open` | object | Open ledger and fee schedule. |
| `history` | array | Up to 20 closed ledgers, newest first. |

`lcl` and `validated` (`LedgerSummary`):

| Field | Type | Meaning |
|---|---|---|
| `ledger_seq` | number | Sequence. |
| `ledger_hash` | string | `LWR\0` hash, uppercase hex. |
| `parent_hash` | string | Parent hash. |
| `account_hash` | string | State SHAMap root (`MLN\0`). |
| `tx_hash` | string | Transaction SHAMap root (`SND\0`). |
| `total_drops` | number | Drops in this ledger. |
| `close_time` | number | Ripple seconds. |
| `close_time_resolution` | number | Seconds. |
| `close_flags` | number | `0`, or the no-consensus-time flag. |
| `close_agreed` | bool | Close time achieved consensus. |
| `accepted` | bool | Accepted flag. |
| `validated` | bool | Validated flag on this header. |
| `state_leaf_count` | number | State-tree leaves. |
| `tx_leaf_count` | number | Transaction-tree leaves. |

`open`:

| Field | Type | Meaning |
|---|---|---|
| `seq` | number | `lcl sequence + 1`. |
| `candidate_tx_count` | number | Transactions applied to the open view. |
| `engine_open_tx_count` | number | Transactions queued in the consensus engine. |
| `deferred_tx_count` | number | Transactions in `deferred_txs`. |
| `held_tx_count` | number | Transactions held for retry. |
| `seen_tx_count` | number | Deduplicated hashes in `seen_txs`. |
| `fees` | object | `base_drops`, `reserve_base_drops`, `reserve_increment_drops`. Defaults 10, 10000000, 2000000. |

`history[]` adds `burned_drops` (parent drops minus this ledger's drops) to the summary fields above, and does not include a separate `accepted` flag. Fields: `ledger_seq`, `ledger_hash`, `parent_hash`, `account_hash`, `tx_hash`, `total_drops`, `burned_drops`, `close_time`, `close_time_resolution`, `close_flags`, `close_agreed`, `validated`, `state_leaf_count`, `tx_leaf_count`.

### `overlay`

| Field | Type | Meaning |
|---|---|---|
| `transport_mode` | string | `plain`, `tls`, or `auto`. |
| `peer_count` | number | Active peers. |
| `tls_peer_count` | number | Peers connected using TLS. |
| `peers` | array | `PeerTelemetry`. |
| `message_counters` | object | `rx` and `tx` objects (type name → count), plus `rx_total` and `tx_total`. |
| `sync` | object | `pending_ledgers_count`, `pending_tx_sets_count`. |

Seven types are pre-seeded at 0 in both `rx` and `tx`: `mtPING`, `mtSTATUS_CHANGE`, `mtPROPOSE_LEDGER`, `mtVALIDATION`, `mtTRANSACTION`, `mtGET_LEDGER`, `mtLEDGER_DATA`. Other types appear when counted. Names are the wire names (`mtHELLO`, `mtMANIFESTS`, `mtCLUSTER`, `mtENDPOINTS`, `mtHAVE_SET`, `mtGET_OBJECTS`, `mtSQUELCH`, `mtVALIDATOR_LIST_COLLECTION`, `mtPROOF_PATH_REQ`, `mtPROOF_PATH_RESPONSE`, `mtREPLAY_DELTA_REQ`, `mtREPLAY_DELTA_RESPONSE`, `mtHAVE_TRANSACTIONS`, `mtTRANSACTIONS`, or `mtUNKNOWN_<code>`).

`peers[]`:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Local id, `peer-1` style. |
| `addr` | string | Remote socket address. |
| `direction` | string | `inbound` or `outbound`. |
| `tls` | bool | Whether the connection uses TLS. |
| `tls_version` | string or null | Negotiated TLS version on a TLS connection. |
| `session_cookie_binding` | string | `tls_finished_verified` or `plain_tcp`. |
| `state` | string | `Connecting`, `Handshaking`, `Active`, or `Disconnected`. |
| `protocol_version` | string | `XRPL/2.2` or `XRPL/2.3`. |
| `public_key` | string | Peer node public key. |
| `node_id` | string | 40 hex chars. |
| `closed_ledger` | string or null | Peer's announced closed-ledger hash. |
| `previous_ledger` | string or null | Peer's announced previous hash. |
| `ledger_seq` | number or null | Peer's announced sequence. |
| `node_status` | string or null | Peer's latest `NodeStatus`. |
| `tracking` | string | `Unknown`, `Converged`, or `Diverged`. |
| `latency_ms` | number or null | Smoothed ping RTT. |

### `amendments`

| Field | Type | Meaning |
|---|---|---|
| `flag_ledger` | object | 256-ledger countdown. |
| `summary` | object | Counts. |
| `items` | array | One row per tracked amendment, including the 96 mainnet amendments. |

`flag_ledger`, computed from the current LCL sequence:

| Field | Type | Meaning |
|---|---|---|
| `current_lcl_seq` | number | LCL sequence. |
| `next_flag_seq` | number | Next multiple of 256. Sequence 0 reports 256. |
| `ledgers_until_flag` | number | Ledgers remaining. `0` when the LCL itself is a flag ledger. |
| `is_voting_ledger` | bool | `(current + 1)` is a multiple of 256. Validations on that ledger carry amendments. |
| `is_flag_ledger` | bool | `current > 0` and `current` is a multiple of 256. |
| `progress_in_period` | number | `1..=256`. 256 on a flag ledger, otherwise `seq % 256`. |

At genesis (LCL 1): `next_flag_seq` 256, `ledgers_until_flag` 255, `progress_in_period` 1, both flag booleans false.

`summary`:

| Field | Type | Meaning |
|---|---|---|
| `total` | number | Rows in `items`. |
| `mainnet_96_total` | number | 96. |
| `mainnet_96_enabled` | number | How many of those 96 are enabled. |
| `enabled` | number | Enabled amendments. |
| `supported` | number | Supported by this binary. |
| `vetoed` | number | Vetoed. |
| `obsolete` | number | Obsolete. |
| `majority` | number | Currently holding UNL majority. |

`items[]`:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | 64 hex chars. |
| `name` | string or null | Canonical name, if known. |
| `in_mainnet_96` | bool | On the 96-name list. |
| `enabled` | bool | Enabled on the validated ledger. |
| `supported` | bool | This binary supports it. |
| `vetoed` | bool | Vetoed locally. |
| `obsolete` | bool | Retired. |
| `majority` | number or null | Ripple-epoch close time when majority started. |
| `count` | number or null | Votes in the last voting round. |
| `threshold` | number or null | Threshold in that round. |
| `validations` | number or null | Trusted validations in that round. |

### `nodestore`

| Field | Type | Meaning |
|---|---|---|
| `backend` | string | `FileNodeStore` for a normal process. `MemoryNodeStore` only for in-memory test setups. |
| `path` | string or null | Directory of the file store. Null for memory. |
| `object_count` | number | Indexed objects. |
| `cache_hits` | number | LRU hits. |
| `cache_misses` | number | LRU misses. |
| `cache_hit_ratio` | number | `hits / (hits + misses)`, or `0.0` if no lookups. Range 0.0..=1.0. |
| `cache_len` | number | Objects currently cached. |
| `cache_capacity` | number | Configured capacity. File store default is 16384. |
| `log_bytes` | number | `nodes.log` size. |
| `idx_bytes` | number | `nodes.idx` size. |
| `in_memory_snapshots` | number | Ledger snapshots held in memory (cap 128). |
| `cached_tx_sets` | number | Candidate tx-sets cached. |

## `GET /metrics`

`Content-Type: text/plain; version=0.0.4; charset=utf-8`. Prometheus text exposition 0.0.4. One sample per metric except `xrpl_overlay_messages_total`, which is labeled.

The HELP text below is the string the process emits.

| Name | Type | Sample | Meaning (HELP text) |
|---|---|---|---|
| `xrpl_ledger_seq` | gauge | LCL sequence | Last closed ledger sequence number. |
| `xrpl_validated_ledger_seq` | gauge | validated sequence | Latest UNL-validated ledger sequence number. |
| `xrpl_total_drops` | gauge | `ledger.total_drops` | Total XRP drops remaining in the last closed ledger. |
| `xrpl_burned_drops_total` | counter | `ledger.total_burned_drops` | Cumulative XRP drops burned by transaction fees since genesis. |
| `xrpl_peer_count` | gauge | peer count | Number of active connected P2P overlay peers. |
| `xrpl_tls_peer_count` | gauge | TLS peer count | Number of active P2P overlay peers secured by TLS. |
| `xrpl_consensus_proposers` | gauge | `peer_proposals_count` | Active peer proposers in the current consensus round. |
| `xrpl_consensus_disputes` | gauge | `disputed_txs_count` | Number of disputed transactions in the current consensus round. |
| `xrpl_consensus_round_elapsed_ms` | gauge | `round_duration_ms` | HELP text says "Elapsed milliseconds in the current consensus round." The number written is `consensus.round_duration_ms` (wall clock in the current Open or Establish phase), not `round_elapsed_ms`. |
| `xrpl_consensus_unl_size` | gauge | UNL size | Configured trusted UNL validator count. |
| `xrpl_consensus_unl_quorum` | gauge | quorum | Required UNL validation quorum. |
| `xrpl_consensus_validations_received` | gauge | validation count | Current validations tracked from peers and self. |
| `xrpl_consensus_laggards` | gauge | laggard count | Online UNL validators lagging behind working ledger sequence. |
| `xrpl_amendments_enabled` | gauge | enabled count | Total enabled amendments on the validated ledger. |
| `xrpl_amendments_mainnet96_enabled` | gauge | enabled 96-set count | Number of enabled mainnet-96 amendments. |
| `xrpl_flag_ledger_countdown` | gauge | `ledgers_until_flag` | Ledgers remaining until the next 256-ledger flag ledger. |
| `xrpl_nodestore_objects` | gauge | object count | Total unique objects indexed in NodeStore. |
| `xrpl_nodestore_cache_hits` | counter | hits | NodeStore LRU read cache hits. |
| `xrpl_nodestore_cache_misses` | counter | misses | NodeStore LRU read cache misses. |
| `xrpl_nodestore_log_bytes` | gauge | bytes | NodeStore nodes.log file size in bytes. |
| `xrpl_nodestore_idx_bytes` | gauge | bytes | NodeStore nodes.idx file size in bytes. |
| `xrpl_open_ledger_txs` | gauge | `candidate_tx_count` | Candidate transactions currently applied to the open ledger. |
| `xrpl_held_txs` | gauge | `held_tx_count` | Transactions currently held for retry. |
| `xrpl_uptime_seconds` | counter | `uptime_s` | Validator process uptime in seconds. |
| `xrpl_overlay_messages_total` | counter | labeled | Overlay protocol messages by direction and wire message type. |

`xrpl_overlay_messages_total` labels:

```text
xrpl_overlay_messages_total{direction="rx",type="mtPING"} 0
xrpl_overlay_messages_total{direction="tx",type="mtPING"} 0
```

`direction` is `rx` or `tx`. `type` is the wire name. Label values escape `\`, `"`, and newlines. The seven pre-seeded types are always present at 0 or more. Further types are added when a message of that type is counted.

```bash
curl -sS "http://127.0.0.1:5005/metrics"
```

A scrape of `/metrics` and a `GET /api/telemetry` share one snapshot. They cannot disagree with each other for a single response, but two requests a moment apart can.
