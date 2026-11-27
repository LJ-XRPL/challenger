# Spec 05: `xrpl-overlay` (`crates/xrpl-overlay`)

## Objective
Implement the XRPL peer-to-peer overlay protocol: HTTP Upgrade handshake with `Session-Signature`, 6-byte big-endian message framing, Protobuf-compatible wire encoding/decoding for core peer messages, and an async Tokio peer manager.

## Reference C++ `rippled` Files
- `src/xrpld/overlay/detail/ProtocolMessage.h`
- `src/xrpld/overlay/detail/PeerImp.cpp`
- `src/xrpld/proto/ripple.proto`

## Requirements
1. **6-Byte Packet Framing (`ProtocolMessage`)**:
   - Every wire message after HTTP upgrade starts with a 6-byte header:
     - Bytes `0..4` (32-bit BE): top 6 bits = compression/header flags (`0` for uncompressed), lower 26 bits = payload length in bytes.
     - Bytes `4..6` (16-bit BE): `MessageType`:
       - `mtMANIFESTS = 2`
       - `mtPING = 3`
       - `mtCLUSTER = 5`
       - `mtENDPOINTS = 15`
       - `mtTRANSACTION = 30`
       - `mtGET_LEDGER = 31`
       - `mtLEDGER_DATA = 32`
       - `mtPROPOSE_LEDGER = 33`
       - `mtSTATUS_CHANGE = 34`
       - `mtHAVE_SET = 35`
       - `mtVALIDATION = 41`
       - `mtGET_OBJECTS = 42`
       - `mtHELLO = 1` (legacy/handshake)
2. **Protobuf Wire Encoding (Zero external `protoc` dependency)**:
   - Implement clean, deterministic Protobuf wire varint / length-delimited encoders & decoders directly in Rust for the core `ripple.proto` messages so builds succeed even without external `protoc` binaries:
     - `TMPing` (`type: enum { ptPING=0, ptPONG=1 }`, `seq: optional uint32`, `pingTime: optional uint64`, `netTime: optional uint64`)
     - `TMStatusChange` (`newStatus`, `newEvent`, `ledgerSeq`, `ledgerHash`, `ledgerHashPrevious`, `networkTime`, `firstSeq`, `lastSeq`)
     - `TMProposeSet` (`proposeSeq`, `currentTxHash`, `nodePubKey`, `closeTime`, `signature`, `previousledger`, `addedTransactions`, `removedTransactions`)
     - `TMValidation` (`validation` serialized `STValidation` bytes, `checkTransaction`, `hops`)
     - `TMTransaction` (`rawTransaction`, `status`, `receiveTimestamp`, `deferred`)
     - `TMGetLedger` (`itype`, `ltype`, `ledgerHash`, `ledgerSeq`, `nodeIDs`, `requestCookie`, `queryType`, `queryDepth`)
     - `TMLedgerData` (`ledgerHash`, `ledgerSeq`, `type`, `nodes`, `requestCookie`, `error`)
3. **HTTP Upgrade Handshake**:
   - Format and parse XRPL peer HTTP/1.1 Upgrade requests and `101 Switching Protocols` responses with headers:
     - `Upgrade: XRPL/2.2`
     - `Connection: Upgrade`
     - `Connect-As: Peer`
     - `Public-Key: <Base58 NodePublic>`
     - `Session-Signature: <base64/hex signature of shared cookie>`
     - `Closed-Ledger: <base64/hex 32-byte hash>`
     - `Previous-Ledger: <base64/hex 32-byte hash>`
4. **Async Tokio Peer & Overlay Manager**:
   - TCP listener & outbound connector that performs the XRPL handshake, exchanges framed `PeerMessage` packets over Tokio TCP streams, broadcasts proposals/validations/transactions to connected peers, and requests missing ledgers via `TMGetLedger` / `TMLedgerData`.
