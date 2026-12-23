#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use xrpl_overlay::framing::try_decode_frame;
use xrpl_overlay::handshake::siphash_2_4;
use xrpl_overlay::messages::{
    ProtoMessage, TMGetShortTxs, TMHaveShortTxs, TMTransaction, TMValidation,
};
use xrpl_overlay::wire::ProtoReader;

fuzz_target!(|data: &[u8]| {
    // 1. Raw untrusted P2P frame decoding (handles both uncompressed 6-byte and compressed 10-byte headers)
    let mut buf = BytesMut::from(data);
    while !buf.is_empty() {
        let before = buf.len();
        match try_decode_frame(&mut buf) {
            Ok(Some(_)) => {
                assert!(
                    buf.len() < before,
                    "try_decode_frame returned Ok(Some) without consuming bytes"
                );
            }
            Ok(None) | Err(_) => break,
        }
    }

    // Also synthesize valid uncompressed and compressed frame headers around `data`
    // so the decompressor and frame-dispatch paths get deep coverage immediately.
    if data.len() >= 2 && data.len() <= 65_536 {
        let msg_type = u16::from_be_bytes([data[0], data[1]]);
        let payload = &data[2..];
        let payload_len = payload.len() as u32;

        // Uncompressed frame: 4-byte length (top 6 bits = 0) + 2-byte msg_type + payload
        let mut uncompressed = BytesMut::with_capacity(6 + payload.len());
        uncompressed.extend_from_slice(&payload_len.to_be_bytes());
        uncompressed.extend_from_slice(&msg_type.to_be_bytes());
        uncompressed.extend_from_slice(payload);
        let _ = try_decode_frame(&mut uncompressed);

        // Compressed frame: 4-byte (0xFC00_0000 | compressed_len) + 2-byte msg_type + 4-byte uncompressed_len + payload
        if payload.len() >= 4 {
            let comp_payload = &payload[4..];
            let header_len = 0xFC00_0000u32 | (comp_payload.len() as u32);
            let mut compressed = BytesMut::with_capacity(10 + comp_payload.len());
            compressed.extend_from_slice(&header_len.to_be_bytes());
            compressed.extend_from_slice(&msg_type.to_be_bytes());
            compressed.extend_from_slice(&payload[..4]); // fuzzed uncompressed length
            compressed.extend_from_slice(comp_payload);
            let _ = try_decode_frame(&mut compressed);
        }
    }

    // 2. ProtoReader generic wire-format walk with strict forward-progress assertion
    let mut reader = ProtoReader::new(data);
    while let Ok(Some((_field_num, wire_type))) = reader.read_tag() {
        let after_tag = reader.remaining();
        match reader.skip_field(wire_type) {
            Ok(()) => {
                assert!(
                    reader.remaining() <= after_tag,
                    "ProtoReader::skip_field moved backwards"
                );
            }
            Err(_) => break,
        }
    }

    // 3. Typed protobuf message decoders
    let _ = TMHaveShortTxs::decode_proto(data);
    let _ = TMGetShortTxs::decode_proto(data);
    let _ = TMTransaction::decode_proto(data);
    if let Ok(val) = TMValidation::decode_proto(data) {
        let _ = val.decode_strict_stobject();
    }

    // 4. SipHash-2-4 determinism and crash-freedom
    if data.len() >= 16 {
        let key: [u8; 16] = data[..16].try_into().unwrap();
        let msg = &data[16..];
        let h1 = siphash_2_4(&key, msg);
        let h2 = siphash_2_4(&key, msg);
        assert_eq!(h1, h2, "siphash_2_4 must be deterministic");
    }
});
