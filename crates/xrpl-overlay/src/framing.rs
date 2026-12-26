//! 6-byte big-endian XRPL overlay packet framing and `MessageType` registry.
//!
//! Reference: `rippled` `src/xrpld/overlay/detail/ProtocolMessage.h` and `specs/05-overlay.md`.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use crate::error::OverlayError;

/// Uncompressed XRPL overlay frame header length in bytes.
pub const HEADER_LEN: usize = 6;

/// Compressed (LZ4) XRPL overlay frame header length in bytes.
pub const COMPRESSED_HEADER_LEN: usize = 10;

/// Maximum XRPL overlay message payload size (`64 MiB` = `67_108_864` bytes).
pub const MAX_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// Maximum 26-bit payload length encodable in a 6-byte uncompressed header (`67_108_863` bytes).
pub const MAX_UNCOMPRESSED_PAYLOAD_LEN: usize = 0x03FF_FFFF;

/// Maximum total `mtPING` frame size (`uncompressed_len + header_len <= 1_024` bytes).
pub const MAX_PING_MESSAGE_SIZE: usize = 1_024;

/// Returns the maximum permitted payload size in bytes for `msg_type`.
///
/// For [`MessageType::MtPing`], the `1 KiB` limit applies to header + payload (matching `rippled`).
#[must_use]
pub const fn max_payload_len(msg_type: MessageType) -> usize {
    match msg_type {
        MessageType::MtPing | MessageType::MtReplayDeltaReq => MAX_PING_MESSAGE_SIZE,
        MessageType::MtGetShortTxs | MessageType::MtStatusChange | MessageType::MtProposeLedger => {
            4 * 1024
        }
        MessageType::MtHaveShortTxs | MessageType::MtValidation => 8 * 1024,
        MessageType::MtTransactions => 16 * 1024 * 1024,
        MessageType::MtLedgerData => 8 * 1024 * 1024,
        MessageType::MtGetObjects | MessageType::MtReplayDeltaResponse => 4 * 1024 * 1024,
        MessageType::MtManifests
        | MessageType::MtValidatorListCollection
        | MessageType::MtTransaction
        | MessageType::MtGetLedger
        | MessageType::MtProofPathResponse
        | MessageType::MtHaveTransactions => 1024 * 1024,
        MessageType::MtHello
        | MessageType::MtCluster
        | MessageType::MtEndpoints
        | MessageType::MtHaveSet
        | MessageType::MtSquelch
        | MessageType::MtProofPathReq
        | MessageType::Unknown(_) => 64 * 1024,
    }
}

fn check_payload_len(
    msg_type: MessageType,
    payload_len: usize,
    header_len: usize,
) -> Result<(), OverlayError> {
    let max = max_payload_len(msg_type);
    let effective = if msg_type == MessageType::MtPing {
        payload_len.saturating_add(header_len)
    } else {
        payload_len
    };
    if effective > max {
        return Err(OverlayError::PayloadTooLarge {
            size: effective,
            max,
        });
    }
    Ok(())
}

/// XRPL overlay protocol message type identifiers (`xrpl.proto` + legacy `MtHello`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MessageType {
    /// Legacy/handshake message (`mtHELLO = 1`, reserved in modern `xrpl.proto`).
    MtHello,
    /// Validator manifests (`mtMANIFESTS = 2`).
    MtManifests,
    /// Keepalive ping/pong (`mtPING = 3`).
    MtPing,
    /// Cluster status (`mtCLUSTER = 5`).
    MtCluster,
    /// Known peer endpoints (`mtENDPOINTS = 15`).
    MtEndpoints,
    /// Single transaction relay (`mtTRANSACTION = 30`).
    MtTransaction,
    /// Ledger/SHAMap node request (`mtGET_LEDGER = 31`).
    MtGetLedger,
    /// Ledger/SHAMap node response (`mtLEDGER_DATA = 32`).
    MtLedgerData,
    /// Consensus proposal (`mtPROPOSE_LEDGER = 33`).
    MtProposeLedger,
    /// Peer status update (`mtSTATUS_CHANGE = 34`).
    MtStatusChange,
    /// Transaction set availability (`mtHAVE_SET = 35`).
    MtHaveSet,
    /// Consensus ledger validation (`mtVALIDATION = 41`).
    MtValidation,
    /// Object request/reply by hash (`mtGET_OBJECTS = 42`).
    MtGetObjects,
    /// Validator relay squelch (`mtSQUELCH = 55`).
    MtSquelch,
    /// Validator list collection (`mtVALIDATOR_LIST_COLLECTION = 56`).
    MtValidatorListCollection,
    /// Merkle proof path request (`mtPROOF_PATH_REQ = 57`).
    MtProofPathReq,
    /// Merkle proof path response (`mtPROOF_PATH_RESPONSE = 58`).
    MtProofPathResponse,
    /// Ledger replay delta request (`mtREPLAY_DELTA_REQ = 59`).
    MtReplayDeltaReq,
    /// Ledger replay delta response (`mtREPLAY_DELTA_RESPONSE = 60`).
    MtReplayDeltaResponse,
    /// Transaction hash availability (`mtHAVE_TRANSACTIONS = 63`).
    MtHaveTransactions,
    /// Batched transaction relay (`mtTRANSACTIONS = 64`).
    MtTransactions,
    /// Compact salted short-ID transaction availability (`mtHAVE_SHORT_TXS = 65`).
    MtHaveShortTxs,
    /// Compact salted short-ID transaction pull request (`mtGET_SHORT_TXS = 66`).
    MtGetShortTxs,
    /// Unrecognized wire message type (skipped/delivered cleanly for forward compatibility).
    Unknown(u16),
}

impl MessageType {
    /// Converts a raw 16-bit wire message type code into [`MessageType`].
    #[must_use]
    pub const fn from_u16(code: u16) -> Self {
        match code {
            1 => Self::MtHello,
            2 => Self::MtManifests,
            3 => Self::MtPing,
            5 => Self::MtCluster,
            15 => Self::MtEndpoints,
            30 => Self::MtTransaction,
            31 => Self::MtGetLedger,
            32 => Self::MtLedgerData,
            33 => Self::MtProposeLedger,
            34 => Self::MtStatusChange,
            35 => Self::MtHaveSet,
            41 => Self::MtValidation,
            42 => Self::MtGetObjects,
            55 => Self::MtSquelch,
            56 => Self::MtValidatorListCollection,
            57 => Self::MtProofPathReq,
            58 => Self::MtProofPathResponse,
            59 => Self::MtReplayDeltaReq,
            60 => Self::MtReplayDeltaResponse,
            63 => Self::MtHaveTransactions,
            64 => Self::MtTransactions,
            65 => Self::MtHaveShortTxs,
            66 => Self::MtGetShortTxs,
            other => Self::Unknown(other),
        }
    }

    /// Converts this [`MessageType`] to its 16-bit big-endian wire identifier.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::MtHello => 1,
            Self::MtManifests => 2,
            Self::MtPing => 3,
            Self::MtCluster => 5,
            Self::MtEndpoints => 15,
            Self::MtTransaction => 30,
            Self::MtGetLedger => 31,
            Self::MtLedgerData => 32,
            Self::MtProposeLedger => 33,
            Self::MtStatusChange => 34,
            Self::MtHaveSet => 35,
            Self::MtValidation => 41,
            Self::MtGetObjects => 42,
            Self::MtSquelch => 55,
            Self::MtValidatorListCollection => 56,
            Self::MtProofPathReq => 57,
            Self::MtProofPathResponse => 58,
            Self::MtReplayDeltaReq => 59,
            Self::MtReplayDeltaResponse => 60,
            Self::MtHaveTransactions => 63,
            Self::MtTransactions => 64,
            Self::MtHaveShortTxs => 65,
            Self::MtGetShortTxs => 66,
            Self::Unknown(code) => code,
        }
    }

    /// Returns the human-readable `rippled` protocol message name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MtHello => "hello",
            Self::MtManifests => "manifests",
            Self::MtPing => "ping",
            Self::MtCluster => "cluster",
            Self::MtEndpoints => "endpoints",
            Self::MtTransaction => "tx",
            Self::MtGetLedger => "get_ledger",
            Self::MtLedgerData => "ledger_data",
            Self::MtProposeLedger => "propose",
            Self::MtStatusChange => "status",
            Self::MtHaveSet => "have_set",
            Self::MtValidation => "validation",
            Self::MtGetObjects => "get_objects",
            Self::MtSquelch => "squelch",
            Self::MtValidatorListCollection => "validator_list_collection",
            Self::MtProofPathReq => "proof_path_request",
            Self::MtProofPathResponse => "proof_path_response",
            Self::MtReplayDeltaReq => "replay_delta_request",
            Self::MtReplayDeltaResponse => "replay_delta_response",
            Self::MtHaveTransactions => "have_transactions",
            Self::MtTransactions => "transactions",
            Self::MtHaveShortTxs => "have_short_txs",
            Self::MtGetShortTxs => "get_short_txs",
            Self::Unknown(_) => "unknown",
        }
    }
}

impl From<u16> for MessageType {
    fn from(value: u16) -> Self {
        Self::from_u16(value)
    }
}

impl From<MessageType> for u16 {
    fn from(value: MessageType) -> Self {
        value.as_u16()
    }
}

/// Decoded XRPL overlay frame header (6-byte uncompressed or 10-byte compressed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Whether the compressed bit (`0x80`) is set on byte 0.
    pub compressed: bool,
    /// Wire payload size in bytes (excluding the 6- or 10-byte header).
    pub payload_len: usize,
    /// Declared uncompressed payload size for 10-byte compressed frames.
    pub uncompressed_len: Option<usize>,
    /// Protocol message type.
    pub message_type: MessageType,
    /// Header length in bytes (`6` or `10`).
    pub header_len: usize,
}

/// Inspects `buf` and parses a frame header if enough bytes are buffered.
///
/// Enforces compression bitmasks, `MAX_MESSAGE_SIZE`, and `MAX_PING_MESSAGE_SIZE`
/// from the header alone before buffering the full payload.
///
/// Returns `Ok(None)` when more bytes are needed. Does not advance `buf`.
pub fn try_decode_header(buf: &[u8]) -> Result<Option<FrameHeader>, OverlayError> {
    if buf.is_empty() {
        return Ok(None);
    }

    let b0 = buf[0];
    if (b0 & 0x80) != 0 {
        // Compressed 10-byte header: top 4 bits must be 0x90 (LZ4) and bits 2..3 (0x0C) must be 0.
        if (b0 & 0xF0) != 0x90 || (b0 & 0x0C) != 0 {
            return Err(OverlayError::Framing(format!(
                "invalid compressed header byte 0x{b0:02x}"
            )));
        }
        if buf.len() < COMPRESSED_HEADER_LEN {
            return Ok(None);
        }

        let payload_len =
            (u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) & 0x03FF_FFFF) as usize;
        let message_type = MessageType::from_u16(u16::from_be_bytes([buf[4], buf[5]]));
        let uncompressed_len = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]) as usize;

        check_payload_len(message_type, payload_len, COMPRESSED_HEADER_LEN)?;
        check_payload_len(message_type, uncompressed_len, COMPRESSED_HEADER_LEN)?;

        return Ok(Some(FrameHeader {
            compressed: true,
            payload_len,
            uncompressed_len: Some(uncompressed_len),
            message_type,
            header_len: COMPRESSED_HEADER_LEN,
        }));
    }

    // Uncompressed 6-byte header: top 6 bits of byte 0 must be 0.
    if (b0 & 0xFC) != 0 {
        return Err(OverlayError::Framing(format!(
            "invalid uncompressed header marker byte 0x{b0:02x}"
        )));
    }
    if buf.len() < HEADER_LEN {
        return Ok(None);
    }

    let payload_len = (u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) & 0x03FF_FFFF) as usize;
    let message_type = MessageType::from_u16(u16::from_be_bytes([buf[4], buf[5]]));

    check_payload_len(message_type, payload_len, HEADER_LEN)?;

    Ok(Some(FrameHeader {
        compressed: false,
        payload_len,
        uncompressed_len: None,
        message_type,
        header_len: HEADER_LEN,
    }))
}

/// Encodes an uncompressed 6-byte XRPL overlay frame (`header || payload`) into `dst`.
pub fn encode_frame(
    message_type: MessageType,
    payload: &[u8],
    dst: &mut BytesMut,
) -> Result<(), OverlayError> {
    if payload.len() > MAX_UNCOMPRESSED_PAYLOAD_LEN {
        return Err(OverlayError::PayloadTooLarge {
            size: payload.len(),
            max: MAX_UNCOMPRESSED_PAYLOAD_LEN,
        });
    }
    check_payload_len(message_type, payload.len(), HEADER_LEN)?;

    let len_u32 = payload.len() as u32;
    dst.reserve(HEADER_LEN + payload.len());
    dst.put_u32(len_u32); // top 6 bits are 0 for len <= 0x03FF_FFFF
    dst.put_u16(message_type.as_u16());
    dst.extend_from_slice(payload);
    Ok(())
}

/// Decodes one complete uncompressed frame from `src`, advancing `src` past the frame.
///
/// Returns `Ok(None)` without consuming bytes if the frame is incomplete.
/// Rejects compressed frames cleanly with [`OverlayError::UnsupportedCompression`].
pub fn try_decode_frame(src: &mut BytesMut) -> Result<Option<(MessageType, Bytes)>, OverlayError> {
    let Some(header) = try_decode_header(src)? else {
        return Ok(None);
    };

    if header.compressed {
        return Err(OverlayError::UnsupportedCompression);
    }

    let total_len =
        header
            .header_len
            .checked_add(header.payload_len)
            .ok_or(OverlayError::PayloadTooLarge {
                size: usize::MAX,
                max: MAX_MESSAGE_SIZE,
            })?;

    if src.len() < total_len {
        return Ok(None);
    }

    src.advance(header.header_len);
    let payload = src.split_to(header.payload_len).freeze();
    Ok(Some((header.message_type, payload)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_header_and_payload() {
        let mut buf = BytesMut::new();
        let payload = b"\x08\x00\x10\x2a";
        encode_frame(MessageType::MtPing, payload, &mut buf).unwrap();

        assert_eq!(buf.len(), 6 + payload.len());
        assert_eq!(&buf[0..4], &[0, 0, 0, 4]);
        assert_eq!(&buf[4..6], &[0, 3]);

        let decoded = try_decode_frame(&mut buf).unwrap().unwrap();
        assert_eq!(decoded.0, MessageType::MtPing);
        assert_eq!(decoded.1.as_ref(), payload);
        assert!(buf.is_empty());
    }

    #[test]
    fn partial_and_coalesced_frames() {
        let mut encoded = BytesMut::new();
        encode_frame(MessageType::MtPing, b"\x08\x00", &mut encoded).unwrap();
        encode_frame(MessageType::MtValidation, b"\x0a\x03abc", &mut encoded).unwrap();

        let mut stream = BytesMut::new();
        let mut out = Vec::new();
        for &byte in &encoded[..] {
            stream.put_u8(byte);
            if let Some(frame) = try_decode_frame(&mut stream).unwrap() {
                out.push(frame);
            }
        }
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, MessageType::MtPing);
        assert_eq!(out[0].1.as_ref(), b"\x08\x00");
        assert_eq!(out[1].0, MessageType::MtValidation);
        assert_eq!(out[1].1.as_ref(), b"\x0a\x03abc");
        assert!(stream.is_empty());
    }

    #[test]
    fn ping_limit_enforced_from_header_alone() {
        // 1019 payload + 6 header = 1025 > 1024
        let mut header = BytesMut::from(&[0, 0, 0x03, 0xFB, 0, 3][..]);
        let err = try_decode_frame(&mut header).unwrap_err();
        assert!(matches!(
            err,
            OverlayError::PayloadTooLarge {
                size: 1025,
                max: 1024
            }
        ));

        // 1018 payload + 6 header = 1024 <= 1024 -> waits for body
        let mut ok_header = BytesMut::from(&[0, 0, 0x03, 0xFA, 0, 3][..]);
        assert!(try_decode_frame(&mut ok_header).unwrap().is_none());
    }

    #[test]
    fn compressed_and_invalid_marker_headers() {
        // Valid 10-byte LZ4 header -> header parses, frame decoding returns UnsupportedCompression
        let mut lz4 = BytesMut::from(&[0x90, 0, 0, 10, 0, 30, 0, 0, 0, 20][..]);
        let hdr = try_decode_header(&lz4).unwrap().unwrap();
        assert!(hdr.compressed);
        assert_eq!(hdr.payload_len, 10);
        assert_eq!(hdr.uncompressed_len, Some(20));
        assert_eq!(hdr.message_type, MessageType::MtTransaction);
        assert!(matches!(
            try_decode_frame(&mut lz4).unwrap_err(),
            OverlayError::UnsupportedCompression
        ));

        // Invalid compressed algo 0xA0 or reserved bit 0x94
        assert!(matches!(
            try_decode_header(&[0xA0, 0, 0, 1, 0, 3]).unwrap_err(),
            OverlayError::Framing(_)
        ));
        assert!(matches!(
            try_decode_header(&[0x94, 0, 0, 1, 0, 3]).unwrap_err(),
            OverlayError::Framing(_)
        ));

        // Invalid uncompressed marker bits 0x04..=0x7F
        for marker in [0x04u8, 0x08, 0x40, 0x7F] {
            assert!(matches!(
                try_decode_header(&[marker, 0, 0, 1, 0, 3]).unwrap_err(),
                OverlayError::Framing(_)
            ));
        }
    }

    #[test]
    fn unknown_message_type_roundtrips() {
        let mut buf = BytesMut::new();
        encode_frame(MessageType::Unknown(999), b"future", &mut buf).unwrap();
        let (ty, body) = try_decode_frame(&mut buf).unwrap().unwrap();
        assert_eq!(ty, MessageType::Unknown(999));
        assert_eq!(ty.as_u16(), 999);
        assert_eq!(body.as_ref(), b"future");
    }

    #[test]
    fn per_message_type_payload_limits_enforced() {
        assert_eq!(max_payload_len(MessageType::MtPing), 1_024);
        assert_eq!(max_payload_len(MessageType::MtReplayDeltaReq), 1_024);
        assert_eq!(max_payload_len(MessageType::MtHaveShortTxs), 8 * 1024);
        assert_eq!(max_payload_len(MessageType::MtGetShortTxs), 4 * 1024);
        assert_eq!(max_payload_len(MessageType::MtStatusChange), 4 * 1024);
        assert_eq!(max_payload_len(MessageType::MtProposeLedger), 4 * 1024);
        assert_eq!(max_payload_len(MessageType::MtValidation), 8 * 1024);
        assert_eq!(max_payload_len(MessageType::MtTransaction), 1024 * 1024);
        assert_eq!(
            max_payload_len(MessageType::MtTransactions),
            16 * 1024 * 1024
        );
        assert_eq!(max_payload_len(MessageType::MtLedgerData), 8 * 1024 * 1024);
        assert_eq!(max_payload_len(MessageType::MtGetObjects), 4 * 1024 * 1024);
        assert_eq!(
            max_payload_len(MessageType::MtReplayDeltaResponse),
            4 * 1024 * 1024
        );
        assert_eq!(max_payload_len(MessageType::Unknown(999)), 64 * 1024);

        // Header claiming 8 KiB + 1 for MtValidation rejected before buffering body
        let over_8k = (8 * 1024u32 + 1).to_be_bytes();
        let mut hdr = [0u8; 6];
        hdr[0..4].copy_from_slice(&over_8k);
        hdr[4..6].copy_from_slice(&MessageType::MtValidation.as_u16().to_be_bytes());
        assert!(matches!(
            try_decode_header(&hdr).unwrap_err(),
            OverlayError::PayloadTooLarge {
                size: 8_193,
                max: 8_192
            }
        ));

        // Same size is accepted for MtTransaction (1 MiB cap) and MtLedgerData (8 MiB cap)
        hdr[4..6].copy_from_slice(&MessageType::MtTransaction.as_u16().to_be_bytes());
        assert!(try_decode_header(&hdr).unwrap().is_some());

        // Headers claiming > 4 MiB for MtGetObjects / MtReplayDeltaResponse and > 8 MiB for
        // MtLedgerData are rejected from the 6-byte header alone before buffering.
        let over_4m = (4 * 1024 * 1024u32 + 1).to_be_bytes();
        for ty in [
            MessageType::MtGetObjects,
            MessageType::MtReplayDeltaResponse,
        ] {
            hdr[0..4].copy_from_slice(&over_4m);
            hdr[4..6].copy_from_slice(&ty.as_u16().to_be_bytes());
            assert!(matches!(
                try_decode_header(&hdr).unwrap_err(),
                OverlayError::PayloadTooLarge {
                    size: 4_194_305,
                    max: 4_194_304
                }
            ));
        }

        let over_8m = (8 * 1024 * 1024u32 + 1).to_be_bytes();
        hdr[0..4].copy_from_slice(&over_8m);
        hdr[4..6].copy_from_slice(&MessageType::MtLedgerData.as_u16().to_be_bytes());
        assert!(matches!(
            try_decode_header(&hdr).unwrap_err(),
            OverlayError::PayloadTooLarge {
                size: 8_388_609,
                max: 8_388_608
            }
        ));

        // encode_frame also enforces per-type cap
        let mut dst = BytesMut::new();
        let big = vec![0u8; 4 * 1024 + 1];
        assert!(matches!(
            encode_frame(MessageType::MtStatusChange, &big, &mut dst).unwrap_err(),
            OverlayError::PayloadTooLarge {
                size: 4_097,
                max: 4_096
            }
        ));
        assert!(matches!(
            encode_frame(MessageType::MtProposeLedger, &big, &mut dst).unwrap_err(),
            OverlayError::PayloadTooLarge {
                size: 4_097,
                max: 4_096
            }
        ));
    }
}
