# xrpl-overlay

Peer-to-peer overlay for an XRPL node: 6-byte big-endian framing, a hand-written protobuf wire codec, an HTTP/1.1 `Upgrade: XRPL/2.2` / `XRPL/2.3` handshake authenticated with `Public-Key` and `Session-Signature`, an async peer manager, and an optional TLS 1.2/1.3 transport.

It sits on layer 3 of the workspace. `Cargo.toml` depends only on `xrpl-crypto`, `xrpl-codec`, and `xrpl-shamap` (plus Tokio, vendored OpenSSL, and tokio-openssl). It does not depend on `xrpl-nodestore`, `xrpl-consensus`, `xrpl-tx-engine`, or `xrpl-validator`. The validator crate is the layer-4 binary that drives `OverlayManager` and consumes `OverlayEvent`.

Outbound TLS peering was verified live against `rippled` on testnet and devnet on 2026-11-28. Inbound TLS is locally verified only. See [the live results and their scope](../../docs/STATUS.md#a-peer-tls-and-session-cookie--outbound-to-rippled-verified-live-inbound-from-rippled-untested). See [Known limits](#known-limits).

## Module map

| File | Responsibility |
| --- | --- |
| `src/lib.rs` | Crate root and re-exports. |
| `src/framing.rs` | 6-byte (and 10-byte compressed) frame headers, `MessageType`, `encode_frame`, `try_decode_header`, `try_decode_frame`. |
| `src/wire.rs` | Hand-written protobuf wire codec (`ProtoReader`, `ProtoWriter`, `WireType`). No `protoc` or `prost`. |
| `src/messages.rs` | Typed overlay messages (`TMPing`, `TMProposeSet`, `TMValidation`, `TMGetLedger`, `TMLedgerData`, and the rest) and the `PeerMessage` enum. |
| `src/handshake.rs` | HTTP/1.1 Upgrade handshake, Base64, protocol-version negotiation, session-cookie signing, and the Finished-message cookie used on TLS connections. |
| `src/tls.rs` | `TransportMode`, OpenSSL context, ephemeral self-signed certificate, `PeerStream`, and Finished-message extraction. |
| `src/peer.rs` | `PeerId`, `PeerState`, `TrackingState`, `PeerInfo`, `OverlayEvent`, and the per-connection read/write loop. |
| `src/manager.rs` | `OverlayConfig`, `OverlayManager`, `OverlayHandle`: accept loop, dial, broadcast, ledger-hash advertisement. |
| `src/error.rs` | `OverlayError`. |

## Public API

Start a listener, dial a peer, and broadcast. The local node key must be secp256k1 (`n9...`). `OverlayManager::start` returns a cloneable handle and an event channel.

```rust,ignore
use std::net::SocketAddr;

use xrpl_crypto::{KeyType, Seed};
use xrpl_overlay::{OverlayConfig, OverlayManager, PeerMessage, TransportMode};

let (public_key, private_key) = Seed::from_passphrase("node-seed")
    .derive_node_keypair(KeyType::Secp256k1)?;
let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
let mut config = OverlayConfig::new(public_key, private_key, listen);
config.network_id = Some(21337);
config.transport_mode = TransportMode::Plain; // or Tls / Auto
let (handle, mut events) = OverlayManager::start(config).await?;

let peer_id = handle.connect("127.0.0.1:51235".parse().unwrap()).await?;
let queued = handle.broadcast(&PeerMessage::Ping(ping)).await;
handle.shutdown().await;
```

`OverlayHandle` also exposes `connect_with_mode`, `disconnect`, `send_to`, `broadcast_except`, `broadcast_proposal`, `broadcast_validation`, `broadcast_transaction`, `broadcast_status`, `request_ledger`, `send_ledger_data`, `update_local_ledger`, `peers`, and `peer_count`.

Lower-level handshake entry points, used by the manager and by tests, are `perform_outbound_handshake` and `perform_inbound_handshake`. They take a `HandshakeConfig` and the two socket addresses used for the plaintext cookie.

## Protocol rules

### Framing

An uncompressed frame is 6 bytes plus the payload (`HEADER_LEN = 6`):

- bytes 0..4: big-endian payload length in the low 26 bits; the top 6 bits of byte 0 must be zero
- bytes 4..6: big-endian `MessageType`
- then `payload_len` bytes

`encode_frame` writes only uncompressed frames. A compressed header is 10 bytes: byte 0 must be `0x90` in the top nibble (LZ4) with bits 2..3 clear, the low 26 bits are the compressed length, bytes 4..6 are the message type, and bytes 6..10 are the uncompressed length. `try_decode_header` accepts that header. `try_decode_frame` then returns `OverlayError::UnsupportedCompression` and does not inflate the payload.

Limits enforced from the header: `MAX_MESSAGE_SIZE` is 64 MiB, `MAX_UNCOMPRESSED_PAYLOAD_LEN` is `0x03FF_FFFF`, and an `mtPING` frame (header plus payload, or uncompressed length plus the 10-byte header) must be at most `MAX_PING_MESSAGE_SIZE` (1024).

`MessageType` codes implemented: 1 hello, 2 manifests, 3 ping, 5 cluster, 15 endpoints, 30 transaction, 31 get_ledger, 32 ledger_data, 33 propose, 34 status, 35 have_set, 41 validation, 42 get_objects, 55 squelch, 56 validator_list_collection, 57 proof_path_request, 58 proof_path_response, 59 replay_delta_request, 60 replay_delta_response, 63 have_transactions, 64 transactions. Any other code is `MessageType::Unknown` and is delivered as an unknown `PeerMessage` rather than a hard error.

### Protobuf codec

`src/wire.rs` encodes and decodes proto2 varint, fixed32, fixed64, and length-delimited fields. Each message type in `src/messages.rs` implements `ProtoMessage` (`encode_proto` / `decode_proto`). `TMProposeSet::signing_bytes` is the 76-byte `PRP\0` proposal image; `TMValidation` carries a serialized `STValidation` (`VAL\0`) and can verify it. `TMLedgerData` can build and decode a base ledger header and SHAMap nodes for both protocol 2.2 and 2.3 node-id layouts (`from_shamap_node` / `resolve_node_id`). Reply lists are capped at `SOFT_MAX_REPLY_NODES` (8192) and `HARD_MAX_REPLY_NODES` (12288). `TMGetLedger::query_depth` is limited to `MAX_QUERY_DEPTH` (3).

### HTTP Upgrade handshake

The client sends `GET / HTTP/1.1` with `Upgrade` listing supported versions (default `XRPL/2.3, XRPL/2.2`), `Connection: Upgrade`, `Connect-As: Peer`, `Crawl: private`, `Network-Time` (Ripple epoch seconds, offset `946_684_800`), `Public-Key` (base58 node key), `Session-Signature` (Base64 signature over the 32-byte shared cookie), and `Instance-Cookie`. Optional headers: `Network-ID`, `Closed-Ledger`, `Previous-Ledger` (64-char hex on the way out; hex or Base64 on the way in). The server answers `HTTP/1.1 101 Switching Protocols` and selects exactly one version: the highest version present in both lists (`negotiate_protocol_version`). A missing mutual version, a non-`Peer` `Connect-As`, a `Connection` header without `Upgrade`, a `Public-Key` equal to the local key (`SelfConnection`), or a bad `Session-Signature` fails the handshake. Inbound failures write `HTTP/1.1 400` before returning `Err`. Header blocks are capped at `DEFAULT_MAX_HEADER_BYTES` (16 KiB). `Network-Time` skew is rejected above `DEFAULT_MAX_CLOCK_SKEW_SECS` (20) when the peer sends the header. If both sides set `network_id`, the values must match.

`Session-Signature` is `NodePrivateKey::sign_digest` over the 32-byte cookie, Base64-encoded. Verification accepts Base64, and also hex when the header is at least 128 hex digits. Secp256k1 uses `verify_digest`; Ed25519 uses `verify`. The local key used to sign must be secp256k1; `OverlayManager::start` rejects anything else.

When the peer table is full (`max_peers`, default 21, counting connected peers plus pending inbound), a new inbound connection is answered with `HTTP/1.1 503 Service Unavailable` and a JSON body `{"peer-ips":[...]}` (`write_service_unavailable`), not with `101`.

### Session cookie

Two derivations exist. Only one is used on a live TLS socket.

Plaintext TCP, when `HandshakeConfig::shared_cookie` is `None`: `derive_tcp_session_cookie` sorts the two socket addresses (address family byte, address bytes, big-endian port) and returns `sha512Half("XRPL/TCP-SESSION" || first || second)`. Both sides compute the same value, so two xrpl-rs nodes on plain TCP can authenticate each other. This is not rippled's cookie.

On TLS, `accept_tls` and `connect_tls` read the local and peer Finished messages from the negotiated OpenSSL session. `make_shared_value_from_tls_finished` follows `rippled`: reject messages shorter than 12 bytes, XOR their SHA-512 digests, reject an all-zero XOR, then take `sha512Half` of the result. This cookie replaces any configured static cookie before the HTTP Upgrade. The peer must sign it with the key identified by its `Public-Key` header.

### Peer manager and transport

`TransportMode` parses `plain` / `tls` / `auto` (and a few aliases). Default is `Plain`.

- `Plain`: raw TCP, then the HTTP Upgrade. Cookie is the TCP endpoint hash unless `shared_cookie` is set.
- `Tls`: mandatory TLS before the HTTP Upgrade (minimum TLS 1.2). Plaintext and older TLS are rejected.
- `Auto`: inbound peeks 1–2 bytes and treats `0x16 0x03` as a TLS ClientHello, otherwise as plain HTTP. Outbound always uses TLS. Both directions use the Finished-message cookie on TLS connections.

OpenSSL generates an ephemeral self-signed RSA-2048 certificate once per process. As in `rippled`, `SSL_VERIFY_NONE` disables certificate-chain verification, not peer authentication: the HTTP Upgrade verifies the signature over this TLS session’s cookie.

After the handshake the peer is `PeerState::Active`. The session loop frames messages, answers `PtPing` with `PtPong`, and disconnects if a pong does not arrive within `ping_timeout` (default 60s). Pings are sent every `ping_interval` (default 60s). `TrackingState` is `Converged` when the peer's ledger sequence is within 24 of the local sequence, and `Diverged` when the difference is greater than 128. `OverlayEvent` is `PeerConnected`, `PeerDisconnected`, or `Message`.

## Tests

| File | What it covers |
| --- | --- |
| `tests/wire_vectors.rs` | Frame bounds for every `MessageType`; hand-computed protobuf bytes; round-trip of every typed message; proposal, validation, and transaction signature round-trips; SHAMap ledger sync on protocol 2.2 and 2.3; handshake accept and reject cases; `TMLedgerNode` oneof last-value-wins. |
| `tests/overlay_tcp.rs` | Plain TCP handshake, self-connect and duplicate rejection, three-node broadcast and status tracking, ping/pong RTT, full SHAMap sync, max-peers `503`, shutdown with a full event channel, simultaneous bidirectional dial, inbound stampede, ping timeout. |
| `tests/tls_overlay.rs` | TLS 1.3 two- and three-node handshake, broadcast, ping, and sync; `Tls` rejects plaintext and TLS 1.0/1.1 and accepts TLS 1.2/1.3; a wrong cookie, bad server signature, or relayed Upgrade is rejected; `Auto` accepts TLS and plain together and rejects a static cookie on a TLS session; max-peers `503` and shutdown cancellation. |
| `src/framing.rs`, `src/handshake.rs`, `src/wire.rs` | Unit tests for header masks, Base64, the Finished-message cookie function, and the TCP cookie. |

## Known limits

- The live probes cover outbound peering, not inbound from `rippled`, mainnet, peer discovery, or consensus with public validators. Both public peers negotiated TLS 1.3; TLS 1.2 is locally verified only.
- Plaintext cookies are derived from the socket-address pair, which rippled does not do.
- Compressed (LZ4) frames are recognized and then rejected (`UnsupportedCompression`). This crate never emits them.
- Certificates are ephemeral and not authenticated. A peer is authenticated only by the node key and the session cookie both sides happened to derive.
- Default `max_peers` is 21. Handshake timeout default is 15 seconds.
