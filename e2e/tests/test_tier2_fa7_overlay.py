"""Tier 2 FA-7: P2P Overlay Transport (XRPL/2.2, 6B Framing, Protobuf) Negative/Boundary Cases (5 tests)."""

from __future__ import annotations

import socket

from harness.crypto import encode_seed, generate_seed
from harness.overlay import (
    HandshakeConfig,
    LedgerInfoType,
    LedgerType,
    MessageType,
    OverlayPeerClient,
    PingType,
    ProtocolError,
    TMGetLedger,
    TMLedgerData,
    TMPing,
    TMReplyError,
    encode_raw_frame,
)
from tests._base import E2ELiveTestCase, e2e_test

TIER = 2
FEATURE_AREA = "FA-7"


@e2e_test(tier=2, area="FA-7")
class TestTier2FA7Overlay(E2ELiveTestCase):
    def test_invalid_http_upgrade_headers_rejected(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=False, quorum=1)
            rpc = node.start()

            bad_requests = [
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: XRPL/1.0\r\nConnection: Upgrade\r\n\r\n",
                b"GARBAGE\r\n\r\n",
            ]
            for raw_req in bad_requests:
                with socket.create_connection(("127.0.0.1", node.config.peer_port), timeout=5.0) as sock:
                    sock.sendall(raw_req)
                    sock.settimeout(2.0)
                    try:
                        resp = sock.recv(4096)
                    except (TimeoutError, ConnectionResetError, OSError):
                        resp = b""
                    self.assertNotIn(b"101 Switching Protocols", resp)

            self.assertEqual(int(rpc.server_info()["info"].get("peers", 0)), 0)
            with OverlayPeerClient("127.0.0.1", node.config.peer_port) as peer:
                peer.send_message(TMPing(type=PingType.PING, seq=1))
                _, pong = peer.wait_for(
                    lambda mt, m: mt == MessageType.PING
                    and isinstance(m, TMPing)
                    and m.type == PingType.PONG
                    and m.seq == 1,
                    timeout=10.0,
                    auto_pong=False,
                )
                self.assertEqual(pong.seq, 1)

    def test_bad_session_signature_rejected(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=False, quorum=1)
            rpc = node.start()

            bad_cfgs = [
                HandshakeConfig(shared_cookie=b"\xAA" * 32),
                HandshakeConfig(session_signature_override="!!!corrupt_sig!!!"),
            ]
            for cfg in bad_cfgs:
                cli = OverlayPeerClient("127.0.0.1", node.config.peer_port, handshake_cfg=cfg)
                with self.assertRaises((ProtocolError, EOFError, OSError)):
                    cli.connect()
                cli.close()

            self.assertEqual(int(rpc.server_info()["info"].get("peers", 0)), 0)
            with OverlayPeerClient("127.0.0.1", node.config.peer_port) as valid_peer:
                valid_peer.send_message(TMPing(type=PingType.PING, seq=3))
                _, pong = valid_peer.wait_for(
                    lambda mt, m: mt == MessageType.PING
                    and isinstance(m, TMPing)
                    and m.type == PingType.PONG
                    and m.seq == 3,
                    timeout=10.0,
                    auto_pong=False,
                )
                self.assertEqual(pong.seq, 3)

    def test_self_connection_rejected(self) -> None:
        seed_b58 = encode_seed(generate_seed())
        with self.make_cluster() as cm:
            node = cm.create_node(
                "node0",
                standalone=False,
                quorum=1,
                validation_seed=seed_b58,
            )
            rpc = node.start()
            self.assertIsNotNone(node.keypair)

            self_cli = OverlayPeerClient(
                "127.0.0.1",
                node.config.peer_port,
                node_kp=node.keypair,
            )
            with self.assertRaises((ProtocolError, EOFError, OSError)):
                self_cli.connect()
            self_cli.close()

            self.assertEqual(int(rpc.server_info()["info"].get("peers", 0)), 0)
            self.assertEqual(rpc.server_info()["status"], "success")

    def test_corrupt_6b_frame_header_and_malformed_protobuf_varint_noncrash(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=False, quorum=1)
            rpc = node.start()

            # (A) Non-zero top flag bits (0x40...) and oversized 64MiB-1 declared length
            for bad_frame in (
                encode_raw_frame(0x40000010, int(MessageType.PING), b"\x00" * 16),
                encode_raw_frame(0x03FFFFFF, int(MessageType.PING), b"abcd"),
            ):
                with OverlayPeerClient("127.0.0.1", node.config.peer_port) as peer:
                    try:
                        peer.send_raw_bytes(bad_frame)
                    except OSError:
                        pass

            # (B) Malformed Protobuf varint / truncated length-delimited field
            for mtype, bad_payload in (
                (MessageType.PING, b"\x80\x80\x80"),
                (MessageType.TRANSACTION, b"\x0A\x64\x01\x02"),
            ):
                with OverlayPeerClient("127.0.0.1", node.config.peer_port) as peer:
                    try:
                        peer.send_raw_frame(mtype, bad_payload)
                    except OSError:
                        pass

            self.assertIsNotNone(node.proc)
            self.assertIsNone(node.proc.poll(), "Validator crashed on corrupt overlay frame")
            self.assertEqual(rpc.server_info()["status"], "success")

            with OverlayPeerClient("127.0.0.1", node.config.peer_port) as healthy:
                healthy.send_message(TMPing(type=PingType.PING, seq=7))
                _, pong = healthy.wait_for(
                    lambda mt, m: mt == MessageType.PING
                    and isinstance(m, TMPing)
                    and m.type == PingType.PONG
                    and m.seq == 7,
                    timeout=10.0,
                    auto_pong=False,
                )
                self.assertEqual(pong.seq, 7)

    def test_tmget_ledger_nonexistent_returns_re_no_ledger_gracefully(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=False, quorum=1)
            rpc = node.start()

            with OverlayPeerClient("127.0.0.1", node.config.peer_port) as peer:
                peer.send_message(
                    TMGetLedger(
                        itype=LedgerInfoType.BASE,
                        ltype=LedgerType.CLOSED,
                        ledger_hash=bytes.fromhex("DEADBEEF" * 8),
                        request_cookie=999,
                    )
                )
                try:
                    _, msg = peer.wait_for(
                        lambda mt, m: mt == MessageType.LEDGER_DATA
                        and isinstance(m, TMLedgerData)
                        and m.request_cookie == 999,
                        timeout=3.0,
                    )
                except TimeoutError:
                    # rippled PeerImp::processLedgerRequest silently ignores missing ledger;
                    # do not reuse the timed-out socket; verify via a fresh peer connection.
                    pass
                else:
                    self.assertIsInstance(msg, TMLedgerData)
                    self.assertEqual(msg.request_cookie, 999)
                    self.assertEqual(msg.error, int(TMReplyError.NO_LEDGER))
                    self.assertEqual(len(msg.nodes), 0)

            self.assertIsNotNone(node.proc)
            self.assertIsNone(node.proc.poll())
            self.assertEqual(rpc.server_info()["status"], "success")

            with OverlayPeerClient("127.0.0.1", node.config.peer_port) as fresh:
                fresh.send_message(TMPing(type=PingType.PING, seq=11))
                _, pong = fresh.wait_for(
                    lambda mt, m: mt == MessageType.PING
                    and isinstance(m, TMPing)
                    and m.type == PingType.PONG
                    and m.seq == 11,
                    timeout=10.0,
                    auto_pong=False,
                )
                self.assertEqual(pong.seq, 11)
