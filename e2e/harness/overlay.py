"""Pure-Python XRPL overlay protocol: 6-byte BE framing, Protobuf wire codec, XRPL/2.2 handshake, and peer client/mock.

Zero external dependencies beyond stdlib + ``harness.crypto``.
"""

from __future__ import annotations

import base64
import queue
import secrets
import select
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Callable, Iterator, Literal

from .crypto import (
    KeyType,
    Keypair,
    decode_node_public,
    derive_node_keypair,
    ed25519_sign,
    ed25519_verify,
    secp256k1_sign_digest,
    secp256k1_verify_digest,
    sha512_half,
)


class MessageType(IntEnum):
    HELLO = 1
    MANIFESTS = 2
    PING = 3
    CLUSTER = 5
    ENDPOINTS = 15
    TRANSACTION = 30
    GET_LEDGER = 31
    LEDGER_DATA = 32
    PROPOSE_LEDGER = 33
    STATUS_CHANGE = 34
    HAVE_SET = 35
    VALIDATION = 41
    GET_OBJECTS = 42
    SQUELCH = 55
    PROOF_PATH_REQ = 57
    PROOF_PATH_RESP = 58
    HAVE_TXS = 63
    TRANSACTIONS = 64


MAX_MESSAGE_SIZE = 64 * 1024 * 1024  # 64 MiB; 26-bit payload length <= 0x03FFFFFF


class ProtocolError(RuntimeError):
    """Raised on malformed overlay framing, HTTP Upgrade, or Protobuf payloads."""


# ---------------------------------------------------------------------------
# 6-Byte Big-Endian Framing
# ---------------------------------------------------------------------------

def encode_frame(msg_type: MessageType | int, payload: bytes) -> bytes:
    """Encode 6-byte BE overlay frame header + payload."""
    plen = len(payload)
    mtype = int(msg_type)
    if not (0 <= plen <= 0x03FFFFFF):
        raise ProtocolError(f"Payload length {plen} exceeds 26-bit overlay limit")
    if not (0 <= mtype <= 0xFFFF):
        raise ProtocolError(f"MessageType {mtype} out of 16-bit range")
    return struct.pack(">IH", plen, mtype) + payload


def encode_raw_frame(word32: int, msg_type: int, payload: bytes = b"") -> bytes:
    """Encode an unvalidated 6-byte BE overlay frame header + payload for negative tests."""
    return struct.pack(">IH", word32 & 0xFFFFFFFF, msg_type & 0xFFFF) + payload


def decode_frame_header(header6: bytes) -> tuple[int, int]:
    """Decode 6-byte BE frame header -> (payload_len, msg_type)."""
    if len(header6) != 6:
        raise ProtocolError(f"Expected 6-byte frame header, got {len(header6)}")
    if (header6[0] & 0xFC) != 0:
        raise ProtocolError(f"Unsupported or invalid header flags: 0x{header6[0]:02X}")
    word32, msg_type = struct.unpack(">IH", header6)
    return (word32 & 0x03FFFFFF, msg_type)


def _recv_exact(sock: socket.socket, n: int, timeout: float | None = None) -> bytes:
    if n == 0:
        return b""
    old_timeout = sock.gettimeout()
    if timeout is not None:
        sock.settimeout(timeout)
    chunks: list[bytes] = []
    remaining = n
    try:
        while remaining > 0:
            chunk = sock.recv(remaining)
            if not chunk:
                raise EOFError(f"Socket closed with {remaining} of {n} bytes remaining")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        if timeout is not None:
            sock.settimeout(old_timeout)


def recv_frame(sock: socket.socket, timeout: float = 5.0) -> tuple[int, bytes]:
    """Read one 6-byte framed message directly from a socket -> (msg_type, payload)."""
    hdr = _recv_exact(sock, 6, timeout=timeout)
    plen, mtype = decode_frame_header(hdr)
    if plen > MAX_MESSAGE_SIZE:
        raise ProtocolError(f"Frame payload {plen} exceeds MAX_MESSAGE_SIZE")
    payload = _recv_exact(sock, plen, timeout=timeout)
    return (mtype, payload)


# ---------------------------------------------------------------------------
# Pure-Python Protobuf Wire Codec
# ---------------------------------------------------------------------------

WIRE_VARINT = 0
WIRE_FIXED64 = 1
WIRE_LEN = 2
WIRE_FIXED32 = 5


def encode_varint(v: int) -> bytes:
    """Encode non-negative integer as unsigned LEB128 varint."""
    if v < 0:
        raise ValueError(f"Varint cannot be negative: {v}")
    out = bytearray()
    while True:
        byte = v & 0x7F
        v >>= 7
        if v:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def decode_varint(buf: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode LEB128 varint at offset -> (value, new_offset)."""
    result = 0
    shift = 0
    pos = offset
    while True:
        if pos >= len(buf):
            raise ProtocolError("Truncated Protobuf varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
        if shift >= 70:
            raise ProtocolError("Protobuf varint exceeds 64 bits")


def encode_tag(field_num: int, wire_type: int) -> bytes:
    return encode_varint((field_num << 3) | wire_type)


def encode_bytes_field(field_num: int, data: bytes) -> bytes:
    return encode_tag(field_num, WIRE_LEN) + encode_varint(len(data)) + data


def encode_uint_field(field_num: int, val: int) -> bytes:
    return encode_tag(field_num, WIRE_VARINT) + encode_varint(val)


def encode_bool_field(field_num: int, val: bool) -> bytes:
    return encode_tag(field_num, WIRE_VARINT) + (b"\x01" if val else b"\x00")


def iter_pb_fields(buf: bytes) -> Iterator[tuple[int, int, int | bytes]]:
    """Iterate (field_num, wire_type, value) across a Protobuf buffer."""
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = decode_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise ProtocolError("Invalid Protobuf field number 0")
        if wire_type == WIRE_VARINT:
            val, pos = decode_varint(buf, pos)
            yield (field_num, wire_type, val)
        elif wire_type == WIRE_FIXED64:
            if pos + 8 > n:
                raise ProtocolError("Truncated Protobuf fixed64")
            val = int.from_bytes(buf[pos : pos + 8], "little")
            pos += 8
            yield (field_num, wire_type, val)
        elif wire_type == WIRE_LEN:
            length, pos = decode_varint(buf, pos)
            if pos + length > n:
                raise ProtocolError("Truncated Protobuf length-delimited field")
            data = buf[pos : pos + length]
            pos += length
            yield (field_num, wire_type, data)
        elif wire_type == WIRE_FIXED32:
            if pos + 4 > n:
                raise ProtocolError("Truncated Protobuf fixed32")
            val = int.from_bytes(buf[pos : pos + 4], "little")
            pos += 4
            yield (field_num, wire_type, val)
        else:
            raise ProtocolError(f"Unsupported Protobuf wire type {wire_type}")


# ---------------------------------------------------------------------------
# Core xrpl.proto Messages
# ---------------------------------------------------------------------------

class PingType(IntEnum):
    PING = 0
    PONG = 1


@dataclass
class TMPing:
    type: int = PingType.PING
    seq: int | None = None
    ping_time: int | None = None
    net_time: int | None = None

    MSG_TYPE = MessageType.PING

    def to_proto(self) -> bytes:
        out = bytearray(encode_uint_field(1, int(self.type)))
        if self.seq is not None:
            out.extend(encode_uint_field(2, self.seq))
        if self.ping_time is not None:
            out.extend(encode_uint_field(3, self.ping_time))
        if self.net_time is not None:
            out.extend(encode_uint_field(4, self.net_time))
        return bytes(out)

    @classmethod
    def from_proto(cls, data: bytes) -> TMPing:
        ptype = 0
        seq: int | None = None
        ping_time: int | None = None
        net_time: int | None = None
        for fnum, wtype, val in iter_pb_fields(data):
            if fnum == 1 and wtype == WIRE_VARINT:
                ptype = int(val)
            elif fnum == 2 and wtype == WIRE_VARINT:
                seq = int(val)
            elif fnum == 3 and wtype == WIRE_VARINT:
                ping_time = int(val)
            elif fnum == 4 and wtype == WIRE_VARINT:
                net_time = int(val)
        return cls(type=ptype, seq=seq, ping_time=ping_time, net_time=net_time)


class NodeStatus(IntEnum):
    CONNECTING = 1
    CONNECTED = 2
    MONITORING = 3
    VALIDATING = 4
    SHUTTING = 5


class NodeEvent(IntEnum):
    CLOSING_LEDGER = 1
    ACCEPTED_LEDGER = 2
    SWITCHED_LEDGER = 3
    LOST_SYNC = 4


@dataclass
class TMStatusChange:
    new_status: int | None = None
    new_event: int | None = None
    ledger_seq: int | None = None
    ledger_hash: bytes | None = None
    ledger_hash_previous: bytes | None = None
    network_time: int | None = None
    first_seq: int | None = None
    last_seq: int | None = None

    MSG_TYPE = MessageType.STATUS_CHANGE

    def to_proto(self) -> bytes:
        out = bytearray()
        if self.new_status is not None:
            out.extend(encode_uint_field(1, int(self.new_status)))
        if self.new_event is not None:
            out.extend(encode_uint_field(2, int(self.new_event)))
        if self.ledger_seq is not None:
            out.extend(encode_uint_field(3, self.ledger_seq))
        if self.ledger_hash is not None:
            out.extend(encode_bytes_field(4, self.ledger_hash))
        if self.ledger_hash_previous is not None:
            out.extend(encode_bytes_field(5, self.ledger_hash_previous))
        if self.network_time is not None:
            out.extend(encode_uint_field(6, self.network_time))
        if self.first_seq is not None:
            out.extend(encode_uint_field(7, self.first_seq))
        if self.last_seq is not None:
            out.extend(encode_uint_field(8, self.last_seq))
        return bytes(out)

    @classmethod
    def from_proto(cls, data: bytes) -> TMStatusChange:
        obj = cls()
        for fnum, wtype, val in iter_pb_fields(data):
            if fnum == 1 and wtype == WIRE_VARINT:
                obj.new_status = int(val)
            elif fnum == 2 and wtype == WIRE_VARINT:
                obj.new_event = int(val)
            elif fnum == 3 and wtype == WIRE_VARINT:
                obj.ledger_seq = int(val)
            elif fnum == 4 and wtype == WIRE_LEN:
                obj.ledger_hash = bytes(val)  # type: ignore[arg-type]
            elif fnum == 5 and wtype == WIRE_LEN:
                obj.ledger_hash_previous = bytes(val)  # type: ignore[arg-type]
            elif fnum == 6 and wtype == WIRE_VARINT:
                obj.network_time = int(val)
            elif fnum == 7 and wtype == WIRE_VARINT:
                obj.first_seq = int(val)
            elif fnum == 8 and wtype == WIRE_VARINT:
                obj.last_seq = int(val)
        return obj


@dataclass
class TMProposeSet:
    propose_seq: int
    current_tx_hash: bytes
    node_pub_key: bytes
    close_time: int
    signature: bytes
    previous_ledger: bytes
    added_transactions: list[bytes] = field(default_factory=list)
    removed_transactions: list[bytes] = field(default_factory=list)

    MSG_TYPE = MessageType.PROPOSE_LEDGER

    def to_proto(self) -> bytes:
        out = bytearray()
        out.extend(encode_uint_field(1, self.propose_seq))
        out.extend(encode_bytes_field(2, self.current_tx_hash))
        out.extend(encode_bytes_field(3, self.node_pub_key))
        out.extend(encode_uint_field(4, self.close_time))
        out.extend(encode_bytes_field(5, self.signature))
        out.extend(encode_bytes_field(6, self.previous_ledger))
        for tx_h in self.added_transactions:
            out.extend(encode_bytes_field(10, tx_h))
        for tx_h in self.removed_transactions:
            out.extend(encode_bytes_field(11, tx_h))
        return bytes(out)

    @classmethod
    def from_proto(cls, data: bytes) -> TMProposeSet:
        propose_seq = 0
        current_tx_hash = b""
        node_pub_key = b""
        close_time = 0
        signature = b""
        previous_ledger = b""
        added: list[bytes] = []
        removed: list[bytes] = []
        for fnum, wtype, val in iter_pb_fields(data):
            if fnum == 1 and wtype == WIRE_VARINT:
                propose_seq = int(val)
            elif fnum == 2 and wtype == WIRE_LEN:
                current_tx_hash = bytes(val)  # type: ignore[arg-type]
            elif fnum == 3 and wtype == WIRE_LEN:
                node_pub_key = bytes(val)  # type: ignore[arg-type]
            elif fnum == 4 and wtype == WIRE_VARINT:
                close_time = int(val)
            elif fnum == 5 and wtype == WIRE_LEN:
                signature = bytes(val)  # type: ignore[arg-type]
            elif fnum == 6 and wtype == WIRE_LEN:
                previous_ledger = bytes(val)  # type: ignore[arg-type]
            elif fnum == 10 and wtype == WIRE_LEN:
                added.append(bytes(val))  # type: ignore[arg-type]
            elif fnum == 11 and wtype == WIRE_LEN:
                removed.append(bytes(val))  # type: ignore[arg-type]
        return cls(
            propose_seq=propose_seq,
            current_tx_hash=current_tx_hash,
            node_pub_key=node_pub_key,
            close_time=close_time,
            signature=signature,
            previous_ledger=previous_ledger,
            added_transactions=added,
            removed_transactions=removed,
        )


@dataclass
class TMValidation:
    validation: bytes
    checked_signature: bool | None = None
    hops: int | None = None

    MSG_TYPE = MessageType.VALIDATION

    def to_proto(self) -> bytes:
        out = bytearray(encode_bytes_field(1, self.validation))
        if self.checked_signature is not None:
            out.extend(encode_bool_field(2, self.checked_signature))
        if self.hops is not None:
            out.extend(encode_uint_field(3, self.hops))
        return bytes(out)

    @classmethod
    def from_proto(cls, data: bytes) -> TMValidation:
        validation = b""
        checked: bool | None = None
        hops: int | None = None
        for fnum, wtype, val in iter_pb_fields(data):
            if fnum == 1 and wtype == WIRE_LEN:
                validation = bytes(val)  # type: ignore[arg-type]
            elif fnum == 2 and wtype == WIRE_VARINT:
                checked = bool(val)
            elif fnum == 3 and wtype == WIRE_VARINT:
                hops = int(val)
        return cls(validation=validation, checked_signature=checked, hops=hops)


class TransactionStatus(IntEnum):
    NEW = 1
    CURRENT = 2
    COMMITTED = 3
    REJECT_CONFLICT = 4
    REJECT_INVALID = 5
    REJECT_FUNDS = 6
    HELD_SEQ = 7
    HELD_LEDGER = 8


@dataclass
class TMTransaction:
    raw_transaction: bytes
    status: int = TransactionStatus.NEW
    receive_timestamp: int | None = None
    deferred: bool | None = None

    MSG_TYPE = MessageType.TRANSACTION

    def to_proto(self) -> bytes:
        out = bytearray()
        out.extend(encode_bytes_field(1, self.raw_transaction))
        out.extend(encode_uint_field(2, int(self.status)))
        if self.receive_timestamp is not None:
            out.extend(encode_uint_field(3, self.receive_timestamp))
        if self.deferred is not None:
            out.extend(encode_bool_field(4, self.deferred))
        return bytes(out)

    @classmethod
    def from_proto(cls, data: bytes) -> TMTransaction:
        raw_tx = b""
        status = int(TransactionStatus.NEW)
        recv_ts: int | None = None
        deferred: bool | None = None
        for fnum, wtype, val in iter_pb_fields(data):
            if fnum == 1 and wtype == WIRE_LEN:
                raw_tx = bytes(val)  # type: ignore[arg-type]
            elif fnum == 2 and wtype == WIRE_VARINT:
                status = int(val)
            elif fnum == 3 and wtype == WIRE_VARINT:
                recv_ts = int(val)
            elif fnum == 4 and wtype == WIRE_VARINT:
                deferred = bool(val)
        return cls(
            raw_transaction=raw_tx,
            status=status,
            receive_timestamp=recv_ts,
            deferred=deferred,
        )


class LedgerInfoType(IntEnum):
    BASE = 0
    TX_NODE = 1
    AS_NODE = 2
    TS_CANDIDATE = 3


class LedgerType(IntEnum):
    ACCEPTED = 0
    CURRENT = 1
    CLOSED = 2


@dataclass
class TMGetLedger:
    itype: int
    ltype: int | None = None
    ledger_hash: bytes | None = None
    ledger_seq: int | None = None
    node_ids: list[bytes] = field(default_factory=list)
    request_cookie: int | None = None
    query_type: int | None = None
    query_depth: int | None = None

    MSG_TYPE = MessageType.GET_LEDGER

    def to_proto(self) -> bytes:
        out = bytearray(encode_uint_field(1, int(self.itype)))
        if self.ltype is not None:
            out.extend(encode_uint_field(2, int(self.ltype)))
        if self.ledger_hash is not None:
            out.extend(encode_bytes_field(3, self.ledger_hash))
        if self.ledger_seq is not None:
            out.extend(encode_uint_field(4, self.ledger_seq))
        for nid in self.node_ids:
            out.extend(encode_bytes_field(5, nid))
        if self.request_cookie is not None:
            out.extend(encode_uint_field(6, self.request_cookie))
        if self.query_type is not None:
            out.extend(encode_uint_field(7, self.query_type))
        if self.query_depth is not None:
            out.extend(encode_uint_field(8, self.query_depth))
        return bytes(out)

    @classmethod
    def from_proto(cls, data: bytes) -> TMGetLedger:
        itype = 0
        ltype: int | None = None
        lhash: bytes | None = None
        lseq: int | None = None
        node_ids: list[bytes] = []
        cookie: int | None = None
        qtype: int | None = None
        qdepth: int | None = None
        for fnum, wtype, val in iter_pb_fields(data):
            if fnum == 1 and wtype == WIRE_VARINT:
                itype = int(val)
            elif fnum == 2 and wtype == WIRE_VARINT:
                ltype = int(val)
            elif fnum == 3 and wtype == WIRE_LEN:
                lhash = bytes(val)  # type: ignore[arg-type]
            elif fnum == 4 and wtype == WIRE_VARINT:
                lseq = int(val)
            elif fnum == 5 and wtype == WIRE_LEN:
                node_ids.append(bytes(val))  # type: ignore[arg-type]
            elif fnum == 6 and wtype == WIRE_VARINT:
                cookie = int(val)
            elif fnum == 7 and wtype == WIRE_VARINT:
                qtype = int(val)
            elif fnum == 8 and wtype == WIRE_VARINT:
                qdepth = int(val)
        return cls(
            itype=itype,
            ltype=ltype,
            ledger_hash=lhash,
            ledger_seq=lseq,
            node_ids=node_ids,
            request_cookie=cookie,
            query_type=qtype,
            query_depth=qdepth,
        )


@dataclass
class TMLedgerNode:
    nodedata: bytes
    nodeid: bytes | None = None
    id: bytes | None = None
    depth: int | None = None

    def to_proto(self) -> bytes:
        out = bytearray(encode_bytes_field(1, self.nodedata))
        if self.nodeid is not None:
            out.extend(encode_bytes_field(2, self.nodeid))
        if self.id is not None:
            out.extend(encode_bytes_field(3, self.id))
        if self.depth is not None:
            out.extend(encode_uint_field(4, self.depth))
        return bytes(out)

    @classmethod
    def from_proto(cls, data: bytes) -> TMLedgerNode:
        nodedata = b""
        nodeid: bytes | None = None
        nid: bytes | None = None
        depth: int | None = None
        for fnum, wtype, val in iter_pb_fields(data):
            if fnum == 1 and wtype == WIRE_LEN:
                nodedata = bytes(val)  # type: ignore[arg-type]
            elif fnum == 2 and wtype == WIRE_LEN:
                nodeid = bytes(val)  # type: ignore[arg-type]
            elif fnum == 3 and wtype == WIRE_LEN:
                nid = bytes(val)  # type: ignore[arg-type]
            elif fnum == 4 and wtype == WIRE_VARINT:
                depth = int(val)
        return cls(nodedata=nodedata, nodeid=nodeid, id=nid, depth=depth)


class TMReplyError(IntEnum):
    NO_LEDGER = 1
    NO_NODE = 2
    BAD_REQUEST = 3


@dataclass
class TMLedgerData:
    ledger_hash: bytes
    ledger_seq: int
    type: int
    nodes: list[TMLedgerNode] = field(default_factory=list)
    request_cookie: int | None = None
    error: int | None = None

    MSG_TYPE = MessageType.LEDGER_DATA

    def to_proto(self) -> bytes:
        out = bytearray()
        out.extend(encode_bytes_field(1, self.ledger_hash))
        out.extend(encode_uint_field(2, self.ledger_seq))
        out.extend(encode_uint_field(3, int(self.type)))
        for node in self.nodes:
            out.extend(encode_bytes_field(4, node.to_proto()))
        if self.request_cookie is not None:
            out.extend(encode_uint_field(5, self.request_cookie))
        if self.error is not None:
            out.extend(encode_uint_field(6, int(self.error)))
        return bytes(out)

    @classmethod
    def from_proto(cls, data: bytes) -> TMLedgerData:
        lhash = b""
        lseq = 0
        ltype = 0
        nodes: list[TMLedgerNode] = []
        cookie: int | None = None
        error: int | None = None
        for fnum, wtype, val in iter_pb_fields(data):
            if fnum == 1 and wtype == WIRE_LEN:
                lhash = bytes(val)  # type: ignore[arg-type]
            elif fnum == 2 and wtype == WIRE_VARINT:
                lseq = int(val)
            elif fnum == 3 and wtype == WIRE_VARINT:
                ltype = int(val)
            elif fnum == 4 and wtype == WIRE_LEN:
                nodes.append(TMLedgerNode.from_proto(bytes(val)))  # type: ignore[arg-type]
            elif fnum == 5 and wtype == WIRE_VARINT:
                cookie = int(val)
            elif fnum == 6 and wtype == WIRE_VARINT:
                error = int(val)
        return cls(
            ledger_hash=lhash,
            ledger_seq=lseq,
            type=ltype,
            nodes=nodes,
            request_cookie=cookie,
            error=error,
        )


class TxSetStatus(IntEnum):
    HAVE = 1
    CAN_GET = 2
    NEED = 3


@dataclass
class TMHaveTransactionSet:
    status: int
    hash: bytes

    MSG_TYPE = MessageType.HAVE_SET

    def to_proto(self) -> bytes:
        return encode_uint_field(1, int(self.status)) + encode_bytes_field(2, self.hash)

    @classmethod
    def from_proto(cls, data: bytes) -> TMHaveTransactionSet:
        status = 0
        h = b""
        for fnum, wtype, val in iter_pb_fields(data):
            if fnum == 1 and wtype == WIRE_VARINT:
                status = int(val)
            elif fnum == 2 and wtype == WIRE_LEN:
                h = bytes(val)  # type: ignore[arg-type]
        return cls(status=status, hash=h)


_MESSAGE_CLASSES: dict[int, Any] = {
    MessageType.PING: TMPing,
    MessageType.STATUS_CHANGE: TMStatusChange,
    MessageType.PROPOSE_LEDGER: TMProposeSet,
    MessageType.VALIDATION: TMValidation,
    MessageType.TRANSACTION: TMTransaction,
    MessageType.GET_LEDGER: TMGetLedger,
    MessageType.LEDGER_DATA: TMLedgerData,
    MessageType.HAVE_SET: TMHaveTransactionSet,
}


def message_type_for(msg: Any) -> MessageType:
    """Return MessageType enum for a typed Protobuf message instance."""
    mtype = getattr(msg, "MSG_TYPE", None)
    if mtype is None:
        raise TypeError(f"Unsupported overlay message object: {type(msg).__name__}")
    return MessageType(mtype)


def encode_message(msg: Any) -> bytes:
    """Serialize a typed Protobuf message dataclass to wire bytes."""
    return msg.to_proto()


def encode_framed_message(msg: Any) -> bytes:
    """Serialize and 6-byte frame a typed Protobuf message dataclass."""
    return encode_frame(message_type_for(msg), msg.to_proto())


def decode_message(msg_type: int, payload: bytes) -> Any:
    """Decode payload bytes into a typed Protobuf message dataclass (or raw bytes if unmapped)."""
    cls = _MESSAGE_CLASSES.get(int(msg_type))
    if cls is None:
        return payload
    return cls.from_proto(payload)


# ---------------------------------------------------------------------------
# HTTP/1.1 Upgrade: XRPL/2.2 Handshake
# ---------------------------------------------------------------------------

def default_plain_cookie() -> bytes:
    """Default 32-byte shared cookie for plain-TCP XRPL/2.2 handshakes."""
    return sha512_half(b"XRPL-PLAIN-TCP")


@dataclass
class HandshakeConfig:
    protocol_version: str = "XRPL/2.2"
    user_agent: str = "xrpl-e2e/1.0"
    crawl: str = "private"
    network_id: int | None = None
    shared_cookie: bytes | None = None
    session_sig_encoding: Literal["base64", "hex"] = "base64"
    ledger_hash_encoding: Literal["hex", "base64"] = "hex"
    include_network_time: bool = True
    extra_headers: dict[str, str] = field(default_factory=dict)
    session_signature_override: str | None = None

    def resolved_cookie(self) -> bytes:
        return self.shared_cookie if self.shared_cookie is not None else default_plain_cookie()


def _encode_cookie_sig(node_kp: Keypair, cookie: bytes, encoding: Literal["base64", "hex"]) -> str:
    if len(cookie) != 32:
        raise ValueError(f"Handshake cookie must be 32 bytes, got {len(cookie)}")
    if node_kp.key_type == KeyType.SECP256K1:
        sig = secp256k1_sign_digest(node_kp.secret_key, cookie)
    else:
        sig = ed25519_sign(node_kp.secret_key, cookie)
    if encoding == "hex":
        return sig.hex().upper()
    return base64.b64encode(sig).decode("ascii")


def _encode_ledger_hdr(h32: bytes, encoding: Literal["hex", "base64"]) -> str:
    if len(h32) != 32:
        raise ValueError(f"Ledger hash must be 32 bytes, got {len(h32)}")
    if encoding == "base64":
        return base64.b64encode(h32).decode("ascii")
    return h32.hex().upper()


def _decode_sig_header(val: str) -> bytes:
    s = val.strip()
    if s and len(s) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in s):
        return bytes.fromhex(s)
    return base64.b64decode(s, validate=True)


def format_upgrade_request(
    node_kp: Keypair,
    closed_ledger: bytes = b"\x00" * 32,
    prev_ledger: bytes = b"\x00" * 32,
    cfg: HandshakeConfig | None = None,
) -> bytes:
    """Format HTTP/1.1 Upgrade: XRPL/2.2 client handshake request."""
    c = cfg or HandshakeConfig()
    sig_str = (
        c.session_signature_override
        if c.session_signature_override is not None
        else _encode_cookie_sig(node_kp, c.resolved_cookie(), c.session_sig_encoding)
    )
    lines = [
        "GET / HTTP/1.1",
        f"User-Agent: {c.user_agent}",
        f"Upgrade: {c.protocol_version}",
        "Connection: Upgrade",
        "Connect-As: Peer",
        f"Crawl: {c.crawl}",
        f"Public-Key: {node_kp.node_public_b58}",
        f"Session-Signature: {sig_str}",
        f"Closed-Ledger: {_encode_ledger_hdr(closed_ledger, c.ledger_hash_encoding)}",
        f"Previous-Ledger: {_encode_ledger_hdr(prev_ledger, c.ledger_hash_encoding)}",
    ]
    if c.network_id is not None:
        lines.append(f"Network-ID: {c.network_id}")
    if c.include_network_time:
        ripple_time = max(0, int(time.time()) - 946684800)
        lines.append(f"Network-Time: {ripple_time}")
    for k, v in c.extra_headers.items():
        lines.append(f"{k}: {v}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def format_upgrade_response(
    node_kp: Keypair,
    closed_ledger: bytes = b"\x00" * 32,
    prev_ledger: bytes = b"\x00" * 32,
    cfg: HandshakeConfig | None = None,
) -> bytes:
    """Format HTTP/1.1 101 Switching Protocols XRPL/2.2 handshake response."""
    c = cfg or HandshakeConfig()
    sig_str = _encode_cookie_sig(node_kp, c.resolved_cookie(), c.session_sig_encoding)
    lines = [
        "HTTP/1.1 101 Switching Protocols",
        "Connection: Upgrade",
        f"Upgrade: {c.protocol_version}",
        "Connect-As: Peer",
        f"Server: {c.user_agent}",
        f"Crawl: {c.crawl}",
        f"Public-Key: {node_kp.node_public_b58}",
        f"Session-Signature: {sig_str}",
        f"Closed-Ledger: {_encode_ledger_hdr(closed_ledger, c.ledger_hash_encoding)}",
        f"Previous-Ledger: {_encode_ledger_hdr(prev_ledger, c.ledger_hash_encoding)}",
    ]
    for k, v in c.extra_headers.items():
        lines.append(f"{k}: {v}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def parse_http_headers(
    sock: socket.socket, timeout: float = 5.0
) -> tuple[str, dict[str, str], bytes]:
    """Read HTTP header block ending in \\r\\n\\r\\n -> (start_line, lower_headers, trailing_bytes)."""
    old_timeout = sock.gettimeout()
    sock.settimeout(timeout)
    buf = bytearray()
    try:
        while True:
            idx = buf.find(b"\r\n\r\n")
            if idx != -1:
                header_raw = bytes(buf[:idx]).decode("iso-8859-1")
                trailing = bytes(buf[idx + 4 :])
                lines = header_raw.split("\r\n")
                start_line = lines[0]
                headers: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" not in line:
                        continue
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
                return start_line, headers, trailing
            chunk = sock.recv(4096)
            if not chunk:
                raise ProtocolError("Socket closed before HTTP handshake headers completed")
            buf.extend(chunk)
            if len(buf) > 65536:
                raise ProtocolError("HTTP handshake headers exceeded 64 KiB")
    finally:
        sock.settimeout(old_timeout)


def verify_handshake_headers(
    headers: dict[str, str],
    expected_cookie: bytes | None = None,
    our_pubkey: bytes | None = None,
) -> bytes:
    """Validate XRPL/2.x Upgrade headers and optional Session-Signature -> peer 33B pubkey."""
    upgrade = headers.get("upgrade", "")
    if "XRPL/2." not in upgrade:
        raise ProtocolError(f"Unexpected Upgrade header: {upgrade!r}")
    pub_b58 = headers.get("public-key", "")
    if not pub_b58:
        raise ProtocolError("Missing Public-Key header in handshake")
    try:
        peer_pub = decode_node_public(pub_b58)
    except ValueError as exc:
        raise ProtocolError(f"Invalid Public-Key header {pub_b58!r}: {exc}") from exc
    if our_pubkey is not None and peer_pub == our_pubkey:
        raise ProtocolError("Self connection detected in overlay handshake")

    if expected_cookie is not None:
        sig_hdr = headers.get("session-signature", "")
        if not sig_hdr:
            raise ProtocolError("Missing Session-Signature header in handshake")
        try:
            sig = _decode_sig_header(sig_hdr)
        except Exception as exc:
            raise ProtocolError(f"Malformed Session-Signature encoding: {exc}") from exc
        if peer_pub[0] == 0xED:
            ok = ed25519_verify(peer_pub, expected_cookie, sig)
        else:
            ok = secp256k1_verify_digest(
                peer_pub, expected_cookie, sig, require_fully_canonical=False
            )
        if not ok:
            raise ProtocolError("Session-Signature verification failed")
    return peer_pub


# ---------------------------------------------------------------------------
# OverlayPeerClient & MockOverlayPeer
# ---------------------------------------------------------------------------

class OverlayPeerClient:
    """TCP client for connecting to an xrpl-validator (or MockOverlayPeer) over XRPL/2.2."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        node_kp: Keypair | None = None,
        handshake_cfg: HandshakeConfig | None = None,
        timeout: float = 5.0,
        closed_ledger: bytes = b"\x00" * 32,
        prev_ledger: bytes = b"\x00" * 32,
        verify_peer_cookie: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.node_kp = node_kp or derive_node_keypair(secrets.token_bytes(16), KeyType.SECP256K1)
        self.handshake_cfg = handshake_cfg or HandshakeConfig()
        self.timeout = timeout
        self.closed_ledger = closed_ledger
        self.prev_ledger = prev_ledger
        self.verify_peer_cookie = verify_peer_cookie
        self.sock: socket.socket | None = None
        self._rx_buf = bytearray()
        self.peer_pubkey: bytes | None = None
        self.peer_headers: dict[str, str] = {}
        self.response_status: str = ""

    def connect(self) -> bytes:
        """Connect TCP socket, perform XRPL/2.2 Upgrade handshake, return peer 33B pubkey."""
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            req = format_upgrade_request(
                self.node_kp,
                self.closed_ledger,
                self.prev_ledger,
                self.handshake_cfg,
            )
            sock.sendall(req)
            status_line, headers, trailing = parse_http_headers(sock, timeout=self.timeout)
            if " 101 " not in f" {status_line} ":
                raise ProtocolError(f"Expected HTTP 101 Switching Protocols, got {status_line!r}")
            cookie = self.handshake_cfg.resolved_cookie() if self.verify_peer_cookie else None
            peer_pub = verify_handshake_headers(
                headers,
                expected_cookie=cookie,
                our_pubkey=self.node_kp.public_key,
            )
            self.sock = sock
            self.response_status = status_line
            self.peer_headers = headers
            self.peer_pubkey = peer_pub
            self._rx_buf = bytearray(trailing)
            return peer_pub
        except Exception:
            sock.close()
            raise

    def _read_exact(self, n: int, timeout: float) -> bytes:
        if self.sock is None:
            raise RuntimeError("OverlayPeerClient is not connected")
        deadline = time.monotonic() + timeout
        while len(self._rx_buf) < n:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"Timed out waiting for {n} bytes from peer")
            self.sock.settimeout(rem)
            chunk = self.sock.recv(max(4096, n - len(self._rx_buf)))
            if not chunk:
                raise EOFError("Peer closed overlay connection")
            self._rx_buf.extend(chunk)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    def send_raw_frame(self, msg_type: MessageType | int, payload: bytes) -> None:
        if self.sock is None:
            raise RuntimeError("OverlayPeerClient is not connected")
        self.sock.sendall(encode_frame(msg_type, payload))

    def send_raw_bytes(self, data: bytes) -> None:
        if self.sock is None:
            raise RuntimeError("OverlayPeerClient is not connected")
        self.sock.sendall(data)

    def send_message(self, msg: Any) -> None:
        self.send_raw_frame(message_type_for(msg), encode_message(msg))

    def recv_raw_frame(self, timeout: float | None = None) -> tuple[int, bytes]:
        t = self.timeout if timeout is None else timeout
        hdr = self._read_exact(6, t)
        plen, mtype = decode_frame_header(hdr)
        if plen > MAX_MESSAGE_SIZE:
            raise ProtocolError(f"Peer frame exceeds MAX_MESSAGE_SIZE: {plen}")
        payload = self._read_exact(plen, t)
        return (mtype, payload)

    def recv_message(self, timeout: float | None = None) -> tuple[int, Any]:
        mtype, payload = self.recv_raw_frame(timeout=timeout)
        return (mtype, decode_message(mtype, payload))

    def wait_for(
        self,
        predicate: Callable[[int, Any], bool],
        *,
        timeout: float = 10.0,
        auto_pong: bool = True,
    ) -> tuple[int, Any]:
        """Receive messages until predicate(msg_type, decoded_msg) is True."""
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Timed out in OverlayPeerClient.wait_for()")
            mtype, msg = self.recv_message(timeout=rem)
            if auto_pong and mtype == MessageType.PING and isinstance(msg, TMPing) and msg.type == PingType.PING:
                self.send_message(TMPing(type=PingType.PONG, seq=msg.seq))
            if predicate(mtype, msg):
                return (mtype, msg)

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def __enter__(self) -> OverlayPeerClient:
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


class MockOverlayPeer:
    """Local loopback XRPL/2.2 peer server for selftests and validator peer simulation."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        node_kp: Keypair | None = None,
        handshake_cfg: HandshakeConfig | None = None,
        auto_pong: bool = True,
        verify_client_cookie: bool = False,
        closed_ledger: bytes = b"\x00" * 32,
        prev_ledger: bytes = b"\x00" * 32,
        on_message: Callable[[bytes, int, Any, socket.socket], None] | None = None,
    ) -> None:
        self.host = host
        self.node_kp = node_kp or derive_node_keypair(secrets.token_bytes(16), KeyType.SECP256K1)
        self.handshake_cfg = handshake_cfg or HandshakeConfig()
        self.auto_pong = auto_pong
        self.verify_client_cookie = verify_client_cookie
        self.closed_ledger = closed_ledger
        self.prev_ledger = prev_ledger
        self.on_message = on_message

        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind((host, port))
        self._srv.listen(16)
        self._srv.settimeout(0.2)
        self.port: int = self._srv.getsockname()[1]

        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._clients: list[socket.socket] = []
        self._ready_clients: list[socket.socket] = []
        self._write_locks: dict[socket.socket, threading.RLock] = {}
        self._threads: list[threading.Thread] = []
        self.received_messages: list[tuple[bytes, int, Any]] = []
        self._msg_queue: queue.Queue[tuple[bytes, int, Any]] = queue.Queue()

        self._accept_thread = threading.Thread(
            target=self._accept_loop, name=f"MockOverlayPeer-{self.port}", daemon=True
        )
        self._accept_thread.start()

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                conn, _ = self._srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            t = threading.Thread(
                target=self._handle_client, args=(conn,), daemon=True
            )
            with self._lock:
                self._clients.append(conn)
                self._write_locks[conn] = threading.RLock()
                self._threads.append(t)
            t.start()

    def _get_write_lock(self, conn: socket.socket) -> threading.RLock | None:
        with self._lock:
            return self._write_locks.get(conn)

    def _send_bytes(self, conn: socket.socket, data: bytes) -> None:
        lock = self._get_write_lock(conn)
        if lock is None:
            conn.sendall(data)
            return
        with lock:
            conn.sendall(data)

    def _recv_chunk(self, conn: socket.socket) -> bytes:
        while not self._stop_event.is_set():
            try:
                readable, _, _ = select.select([conn], [], [], 0.2)
            except (OSError, ValueError):
                return b""
            if not readable:
                continue
            try:
                return conn.recv(4096)
            except TimeoutError:
                continue
            except OSError:
                return b""
        return b""

    def _handle_client(self, conn: socket.socket) -> None:
        rx_buf = bytearray()
        try:
            start_line, headers, trailing = parse_http_headers(conn, timeout=5.0)
            if "GET " not in start_line:
                return
            cookie = self.handshake_cfg.resolved_cookie() if self.verify_client_cookie else None
            peer_pub = verify_handshake_headers(
                headers,
                expected_cookie=cookie,
                our_pubkey=self.node_kp.public_key,
            )
            resp = format_upgrade_response(
                self.node_kp,
                self.closed_ledger,
                self.prev_ledger,
                self.handshake_cfg,
            )
            rx_buf.extend(trailing)
            conn.settimeout(10.0)
            write_lock = self._get_write_lock(conn)
            if write_lock is not None:
                with write_lock:
                    with self._lock:
                        if conn in self._write_locks:
                            self._ready_clients.append(conn)
                    conn.sendall(resp)
            else:
                with self._lock:
                    if conn in self._write_locks:
                        self._ready_clients.append(conn)
                conn.sendall(resp)

            while not self._stop_event.is_set():
                while len(rx_buf) < 6:
                    chunk = self._recv_chunk(conn)
                    if not chunk:
                        return
                    rx_buf.extend(chunk)
                plen, mtype = decode_frame_header(bytes(rx_buf[:6]))
                if plen > MAX_MESSAGE_SIZE:
                    return
                while len(rx_buf) < 6 + plen:
                    chunk = self._recv_chunk(conn)
                    if not chunk:
                        return
                    rx_buf.extend(chunk)
                payload = bytes(rx_buf[6 : 6 + plen])
                del rx_buf[: 6 + plen]

                decoded = decode_message(mtype, payload)
                entry = (peer_pub, mtype, decoded)
                with self._lock:
                    self.received_messages.append(entry)
                self._msg_queue.put(entry)

                if (
                    self.auto_pong
                    and mtype == MessageType.PING
                    and isinstance(decoded, TMPing)
                    and decoded.type == PingType.PING
                ):
                    pong = TMPing(type=PingType.PONG, seq=decoded.seq)
                    self._send_bytes(conn, encode_framed_message(pong))
                if self.on_message is not None:
                    lock = self._get_write_lock(conn)
                    if lock is not None:
                        with lock:
                            self.on_message(peer_pub, mtype, decoded, conn)
                    else:
                        self.on_message(peer_pub, mtype, decoded, conn)
        except Exception:
            pass
        finally:
            with self._lock:
                if conn in self._ready_clients:
                    self._ready_clients.remove(conn)
                if conn in self._clients:
                    self._clients.remove(conn)
                self._write_locks.pop(conn, None)
            try:
                conn.close()
            except OSError:
                pass

    def broadcast(self, msg: Any) -> None:
        """Send a framed Protobuf message to all connected peers."""
        frame = encode_framed_message(msg)
        with self._lock:
            clients = list(self._ready_clients)
        for sock in clients:
            try:
                self._send_bytes(sock, frame)
            except OSError:
                pass

    def wait_for_message(
        self,
        predicate: Callable[[bytes, int, Any], bool],
        *,
        timeout: float = 5.0,
    ) -> tuple[bytes, int, Any]:
        deadline = time.monotonic() + timeout
        # Check already received messages first
        with self._lock:
            for item in self.received_messages:
                if predicate(*item):
                    return item
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Timed out waiting for message on MockOverlayPeer")
            try:
                item = self._msg_queue.get(timeout=min(0.2, rem))
            except queue.Empty:
                continue
            if predicate(*item):
                return item

    def stop(self) -> None:
        self._stop_event.set()
        try:
            self._srv.close()
        except OSError:
            pass
        with self._lock:
            clients = list(self._clients)
            threads = list(self._threads)
        for sock in clients:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        self._accept_thread.join(timeout=2.0)
        for t in threads:
            t.join(timeout=2.0)

    close = stop

    def __enter__(self) -> MockOverlayPeer:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
