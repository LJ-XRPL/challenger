# Confidential MPT reference vectors

The hex files are raw proof bytes produced and accepted by the official XRPLF
[mpt-crypto 1.0.2 native release](https://github.com/XRPLF/mpt-crypto/releases/tag/1.0.2)
(commit `376691c5fca7898bd1161b0ac6646109d069ceb9`). Tests decode the files
locally; they do not require the native library. The native verifier also
rejected fixtures with a changed sigma response or inner-product response.

All use issuance `00000001DF8C200AA60B4A5831E5BDF9612BED7C75A861D1`, holder/sender
`37F54033B764CC193BE7779B733472DB948BC3C1`, sequence 1, and spending version 0.
The spending ciphertext encrypts 100 with holder key scalar `0x11` repeated 32
bytes and randomness `0x22` repeated 32 bytes. The spending commitment uses
blinding `0x44` repeated 32 bytes.

- `convert-back-proof.hex`: withdraw 25, 128-byte linkage proof + 688-byte range proof.
- `send-proof-3.hex`, `send-proof-4.hex`: send 25 to account `0x03` repeated 20
  bytes. Issuer, destination and auditor test key scalars are 1, 2 and 3; the
  shared transfer randomness and amount-commitment blinding are `0x33`
  repeated 32 bytes. Both have a 192-byte sigma proof and a 754-byte range proof.
