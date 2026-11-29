# xrpl-light-core

Pure-Rust, zero-trust XRP Ledger light-client verifier. Zero OpenSSL, zero Tokio, zero disk I/O.

Shared by:
- [`xrpl-light-wasm`](../xrpl-light-wasm) — 290 KB WebAssembly verifier for mobile browsers
- [`xrpl-light-client`](../xrpl-light-client) — `challenger-light` trustless local JSON-RPC proxy (`127.0.0.1:5005`)
- [`xrpl-light-ffi`](../xrpl-light-ffi) — UniFFI bindings for native iOS (Swift) and Android (Kotlin) apps
