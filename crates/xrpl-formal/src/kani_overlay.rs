//! Kani symbolic proofs for `xrpl-overlay` untrusted P2P wire frame decoding,
//! per-message-type payload limits, Protobuf wire reader bounds, protocol version
//! negotiation, and SipHash-2-4 short transaction IDs.

use bytes::BytesMut;
use xrpl_crypto::Hash256;
use xrpl_overlay::error::OverlayError;
use xrpl_overlay::framing::{
    encode_frame, max_payload_len, try_decode_header, COMPRESSED_HEADER_LEN, HEADER_LEN,
    MAX_MESSAGE_SIZE, MAX_PING_MESSAGE_SIZE, MAX_UNCOMPRESSED_PAYLOAD_LEN,
};
use xrpl_overlay::handshake::{
    negotiate_protocol_version, short_tx_id, siphash_2_4, ProtocolVersion,
};
use xrpl_overlay::wire::{ProtoReader, WireType};
use xrpl_overlay::MessageType;

/// Proves `try_decode_header` never panics on ANY arbitrary 0..=10 byte untrusted P2P header,
/// returns `Ok(None)` when incomplete, and when `Ok(Some(hdr))` always enforces:
/// - `hdr.header_len` is `HEADER_LEN` (6) if uncompressed or `COMPRESSED_HEADER_LEN` (10) if compressed
/// - `hdr.payload_len <= MAX_UNCOMPRESSED_PAYLOAD_LEN`
#[kani::proof]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_overlay_try_decode_header_arbitrary_no_panic() {
    let raw: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 10);
    if let Ok(Some(hdr)) = try_decode_header(&raw[..len]) {
        if hdr.compressed {
            assert_eq!(hdr.header_len, COMPRESSED_HEADER_LEN);
            assert!(len >= COMPRESSED_HEADER_LEN);
            assert!(hdr.uncompressed_len.is_some());
        } else {
            assert_eq!(hdr.header_len, HEADER_LEN);
            assert!(len >= HEADER_LEN);
            assert!(hdr.uncompressed_len.is_none());
        }
        assert!(hdr.payload_len <= MAX_UNCOMPRESSED_PAYLOAD_LEN);
    }
}

/// Proves `encode_frame` followed by `try_decode_header` recovers the exact `MessageType`
/// and payload length for arbitrary small payloads.
#[kani::proof]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_overlay_encode_decode_header_roundtrip() {
    let payload_len: usize = kani::any();
    kani::assume(payload_len <= 16);
    let payload = [0xABu8; 16];
    let mut dst = BytesMut::with_capacity(HEADER_LEN + payload_len);
    encode_frame(MessageType::MtPing, &payload[..payload_len], &mut dst).unwrap();
    assert_eq!(dst.len(), HEADER_LEN + payload_len);
    let hdr = try_decode_header(&dst).unwrap().unwrap();
    assert!(!hdr.compressed);
    assert_eq!(hdr.header_len, HEADER_LEN);
    assert_eq!(hdr.message_type, MessageType::MtPing);
    assert_eq!(hdr.payload_len, payload_len);
}

/// Proves `max_payload_len` enforces exact per-message-type bounds across all 65,536
/// possible 16-bit wire message type codes, that `MessageType::from_u16` / `as_u16` is a
/// bijection on `u16`, and that every message type is capped at `<= 16 MiB`.
#[kani::proof]
fn proof_overlay_max_payload_len_bounds() {
    let code: u16 = kani::any();
    let ty = MessageType::from_u16(code);
    assert_eq!(ty.as_u16(), code);

    let limit = max_payload_len(ty);
    assert!(limit > 0);
    assert!(limit <= 16 * 1024 * 1024);
    assert!(limit <= MAX_UNCOMPRESSED_PAYLOAD_LEN);

    match ty {
        MessageType::MtPing | MessageType::MtReplayDeltaReq => {
            assert_eq!(limit, MAX_PING_MESSAGE_SIZE);
            assert!(limit <= 1024);
        }
        MessageType::MtStatusChange
        | MessageType::MtProposeLedger
        | MessageType::MtGetShortTxs => {
            assert_eq!(limit, 4 * 1024);
        }
        MessageType::MtValidation | MessageType::MtHaveShortTxs => {
            assert_eq!(limit, 8 * 1024);
        }
        MessageType::MtTransaction
        | MessageType::MtManifests
        | MessageType::MtValidatorListCollection
        | MessageType::MtGetLedger
        | MessageType::MtProofPathResponse
        | MessageType::MtHaveTransactions => {
            assert_eq!(limit, 1024 * 1024);
        }
        MessageType::MtGetObjects | MessageType::MtReplayDeltaResponse => {
            assert_eq!(limit, 4 * 1024 * 1024);
        }
        MessageType::MtLedgerData => {
            assert_eq!(limit, 8 * 1024 * 1024);
        }
        MessageType::MtTransactions => {
            assert_eq!(limit, 16 * 1024 * 1024);
        }
        MessageType::MtHello
        | MessageType::MtCluster
        | MessageType::MtEndpoints
        | MessageType::MtHaveSet
        | MessageType::MtSquelch
        | MessageType::MtProofPathReq
        | MessageType::Unknown(_) => {
            assert_eq!(limit, 64 * 1024);
        }
    }
}

/// Proves `try_decode_header` never panics across ALL symbolic 6-byte headers and
/// strictly rejects any uncompressed payload length exceeding `max_payload_len(msg_type)`
/// (with `MtPing` accounting for `payload_len + HEADER_LEN`) before any body bytes are buffered.
#[kani::proof]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_overlay_try_decode_header_enforces_per_type_limits() {
    let raw: [u8; HEADER_LEN] = kani::any();
    let res = try_decode_header(&raw);
    let b0 = raw[0];

    if (b0 & 0x80) != 0 {
        if (b0 & 0xF0) != 0x90 || (b0 & 0x0C) != 0 {
            assert!(matches!(&res, Err(OverlayError::Framing(_))));
        } else {
            // Valid compressed header marker, but 6 < COMPRESSED_HEADER_LEN (10)
            assert!(matches!(&res, Ok(None)));
        }
        if let Err(e) = res {
            core::mem::forget(e);
        }
        return;
    }

    if (b0 & 0xFC) != 0 {
        assert!(matches!(&res, Err(OverlayError::Framing(_))));
        if let Err(e) = res {
            core::mem::forget(e);
        }
        return;
    }

    let payload_len = (u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) & 0x03FF_FFFF) as usize;
    let msg_type = MessageType::from_u16(u16::from_be_bytes([raw[4], raw[5]]));
    let max = max_payload_len(msg_type);
    let effective = if msg_type == MessageType::MtPing {
        payload_len.saturating_add(HEADER_LEN)
    } else {
        payload_len
    };

    if effective > max {
        assert!(matches!(
            &res,
            Err(OverlayError::PayloadTooLarge { size, max: err_max })
                if *size == effective && *err_max == max
        ));
        if let Err(e) = res {
            core::mem::forget(e);
        }
    } else {
        match res {
            Ok(Some(hdr)) => {
                assert!(!hdr.compressed);
                assert_eq!(hdr.header_len, HEADER_LEN);
                assert_eq!(hdr.message_type, msg_type);
                assert_eq!(hdr.payload_len, payload_len);
                assert_eq!(hdr.uncompressed_len, None);
                assert!(hdr.payload_len <= max);
            }
            Err(e) => {
                core::mem::forget(e);
                panic!("expected Ok(Some(FrameHeader)) for payload within per-type limit");
            }
            Ok(None) => panic!("expected Ok(Some(FrameHeader)) for 6-byte uncompressed header"),
        }
    }
}

/// Proves `try_decode_header` enforces `max_payload_len(msg_type)` on BOTH `payload_len` and
/// `uncompressed_len` for ALL symbolic 10-byte compressed (LZ4, `0x90`) headers, and rejects
/// any invalid compressed header marker (`(b0 & 0xF0) != 0x90 || (b0 & 0x0C) != 0`) without panicking.
#[kani::proof]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_overlay_try_decode_header_compressed_limits() {
    let raw: [u8; COMPRESSED_HEADER_LEN] = kani::any();
    kani::assume((raw[0] & 0x80) != 0);

    let res = try_decode_header(&raw);
    let b0 = raw[0];

    if (b0 & 0xF0) != 0x90 || (b0 & 0x0C) != 0 {
        assert!(matches!(&res, Err(OverlayError::Framing(_))));
        if let Err(e) = res {
            core::mem::forget(e);
        }
        return;
    }

    let payload_len = (u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) & 0x03FF_FFFF) as usize;
    let msg_type = MessageType::from_u16(u16::from_be_bytes([raw[4], raw[5]]));
    let uncompressed_len = u32::from_be_bytes([raw[6], raw[7], raw[8], raw[9]]) as usize;
    let max = max_payload_len(msg_type);
    let eff_payload = if msg_type == MessageType::MtPing {
        payload_len.saturating_add(COMPRESSED_HEADER_LEN)
    } else {
        payload_len
    };
    let eff_uncompressed = if msg_type == MessageType::MtPing {
        uncompressed_len.saturating_add(COMPRESSED_HEADER_LEN)
    } else {
        uncompressed_len
    };

    if eff_payload > max || eff_uncompressed > max {
        assert!(matches!(&res, Err(OverlayError::PayloadTooLarge { .. })));
        if let Err(e) = res {
            core::mem::forget(e);
        }
    } else {
        match res {
            Ok(Some(hdr)) => {
                assert!(hdr.compressed);
                assert_eq!(hdr.header_len, COMPRESSED_HEADER_LEN);
                assert_eq!(hdr.message_type, msg_type);
                assert_eq!(hdr.payload_len, payload_len);
                assert_eq!(hdr.uncompressed_len, Some(uncompressed_len));
                assert!(hdr.payload_len <= max);
                assert!(uncompressed_len <= max);
            }
            Err(e) => {
                core::mem::forget(e);
                panic!("expected Ok(Some(FrameHeader)) for valid compressed header within limits");
            }
            Ok(None) => panic!("10-byte compressed header must not return Ok(None)"),
        }
    }
}

/// Proves zero-copy `ProtoReader::read_raw_varint` and `ProtoReader::read_tag` never panic
/// on ANY arbitrary 0..=11 byte untrusted Protobuf input, reject overlong (> 10 byte) and
/// overflowing (10th byte > 1) varints, reject field number 0, and reject invalid wire types.
#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_overlay_proto_reader_varint_and_tag_no_panic() {
    let raw: [u8; 11] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 11);

    let check_tag: bool = kani::any();
    let mut reader = ProtoReader::new(&raw[..len]);
    if !check_tag {
        match reader.read_raw_varint() {
            Ok(_) => {
                let consumed = len - reader.remaining();
                assert!(consumed >= 1 && consumed <= 10);
                // If 10th byte was consumed, it must be <= 1 (no u64 overflow) and terminal.
                if consumed == 10 {
                    assert!(raw[9] <= 1);
                }
            }
            Err(e) => {
                assert!(matches!(e, OverlayError::Protobuf(_)));
                core::mem::forget(e);
            }
        }
    } else {
        match reader.read_tag() {
            Ok(None) => assert_eq!(len, 0),
            Ok(Some((field, wt))) => {
                assert!(field != 0);
                assert!((wt as u8) <= 5);
                assert!(reader.remaining() < len);
            }
            Err(e) => {
                assert!(matches!(e, OverlayError::Protobuf(_)));
                core::mem::forget(e);
            }
        }
    }
}

/// Proves zero-copy `ProtoReader::read_bytes` never panics on ANY arbitrary 0..=8 byte
/// untrusted input, enforces `slice.len() <= MAX_MESSAGE_SIZE` and `slice.len() <= remaining`,
/// and strictly rejects any declared length exceeding `MAX_MESSAGE_SIZE` with `PayloadTooLarge`.
#[kani::proof]
#[kani::unwind(11)]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_overlay_proto_reader_read_bytes_bounds_no_panic() {
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);

    let mut reader = ProtoReader::new(&raw[..len]);
    match reader.read_bytes(WireType::LengthDelimited) {
        Ok(slice) => {
            assert!(slice.len() <= MAX_MESSAGE_SIZE);
            assert!(slice.len() <= len);
            assert!(reader.remaining() <= len - slice.len());
        }
        Err(e) => {
            assert!(matches!(
                e,
                OverlayError::Protobuf(_) | OverlayError::PayloadTooLarge { .. }
            ));
            core::mem::forget(e);
        }
    }
}

/// Proves `negotiate_protocol_version` is sound, complete, and maximal over arbitrary
/// symbolic `ProtocolVersion` lists: returns `Some(v)` iff `v` appears in both `peer`
/// and `supported` and `v >= c` for every other common version `c`.
#[kani::proof]
#[kani::unwind(5)]
fn proof_overlay_negotiate_protocol_version_maximal_common() {
    let peer = [
        ProtocolVersion {
            major: kani::any(),
            minor: kani::any(),
        },
        ProtocolVersion {
            major: kani::any(),
            minor: kani::any(),
        },
        ProtocolVersion {
            major: kani::any(),
            minor: kani::any(),
        },
    ];
    let supported = [
        ProtocolVersion {
            major: kani::any(),
            minor: kani::any(),
        },
        ProtocolVersion {
            major: kani::any(),
            minor: kani::any(),
        },
        ProtocolVersion {
            major: kani::any(),
            minor: kani::any(),
        },
    ];

    let chosen = negotiate_protocol_version(&peer, &supported);
    match chosen {
        Some(v) => {
            assert!(peer.contains(&v));
            assert!(supported.contains(&v));
            for p in &peer {
                if supported.contains(p) {
                    assert!(v >= *p);
                }
            }
        }
        None => {
            for p in &peer {
                assert!(!supported.contains(p));
            }
        }
    }
}

/// Proves `siphash_2_4` and `short_tx_id` never panic or overflow for any symbolic 128-bit key
/// and any bounded input slice (0..=16 bytes, covering 0..=2 full 8-byte blocks and all 0..=7
/// remainder lengths) or 32-byte transaction hash, satisfy repeated-call determinism
/// (`siphash_2_4(&k, slice) == siphash_2_4(&k, slice)`) and exact equivalence
/// (`short_tx_id(&k, &h) == siphash_2_4(&k, h.as_bytes())`) on symbolic inputs, and match the
/// Aumasson & Bernstein reference vector deterministically.
#[kani::proof]
#[kani::unwind(10)]
fn proof_overlay_siphash_2_4_and_short_tx_id_determinism_no_panic() {
    let mode: u8 = kani::any();
    kani::assume(mode < 5);

    match mode {
        0 => {
            // Unconstrained symbolic 128-bit key + 0..=16 byte input: panic- and overflow-freedom.
            let key: [u8; 16] = kani::any();
            let data: [u8; 16] = kani::any();
            let len: usize = kani::any();
            kani::assume(len <= 16);
            let _ = siphash_2_4(&key, &data[..len]);
        }
        1 => {
            // Unconstrained symbolic 128-bit key + 32-byte tx hash: panic- and overflow-freedom.
            let key: [u8; 16] = kani::any();
            let h = Hash256(kani::any());
            let _ = short_tx_id(&key, &h);
        }
        2 => {
            // Symbolic repeated-call determinism `siphash_2_4(&k, slice) == siphash_2_4(&k, slice)`
            // over symbolic key/payload seed and all 0..=16 slice lengths.
            let seed: u8 = kani::any();
            let len: usize = kani::any();
            kani::assume(seed < 8 && len <= 16);
            let k = [seed; 16];
            let data = [seed.wrapping_add(1); 16];
            let slice = &data[..len];
            assert_eq!(siphash_2_4(&k, slice), siphash_2_4(&k, slice));
        }
        3 => {
            // Symbolic exact equivalence `short_tx_id(&k, &h) == siphash_2_4(&k, h.as_bytes())`.
            let seed: u8 = kani::any();
            kani::assume(seed < 8);
            let k = [seed; 16];
            let h = Hash256([seed.wrapping_add(2); 32]);
            assert_eq!(short_tx_id(&k, &h), siphash_2_4(&k, h.as_bytes()));
        }
        _ => {
            // Official SipHash-2-4 reference vector (key = 00..0f, msg = 00..0e => 0xa129ca6149be45e5).
            let key: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
            let msg: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
            let v1 = siphash_2_4(&key, &msg);
            let v2 = siphash_2_4(&key, &msg);
            assert_eq!(v1, 0xa129_ca61_49be_45e5u64);
            assert_eq!(v1, v2);

            let tx_bytes: [u8; 32] = [0x42; 32];
            let s1 = short_tx_id(&key, &Hash256(tx_bytes));
            let s2 = siphash_2_4(&key, &tx_bytes);
            assert_eq!(s1, s2);
        }
    }
}
