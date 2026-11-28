"""Tier 1 FA-7: P2P Overlay Transport (XRPL/2.2, 6B Framing, Protobuf) (5 tests)."""

from __future__ import annotations

import time

from harness.codec import sign_tx_single
from harness.crypto import encode_node_public
from harness.overlay import (
    LedgerInfoType,
    LedgerType,
    MessageType,
    OverlayPeerClient,
    PingType,
    TMGetLedger,
    TMLedgerData,
    TMPing,
    TMProposeSet,
    TMStatusChange,
    TMTransaction,
    TMValidation,
    TransactionStatus,
)
from harness.rpc import wait_until
from tests._base import (
    E2ELiveTestCase,
    GENESIS_KEYPAIR,
    account_seq,
    current_validated_seq,
    e2e_test,
    fund_account,
    make_account,
)

TIER = 1
FEATURE_AREA = "FA-7"


@e2e_test(tier=1, area="FA-7")
class TestTier1FA7Overlay(E2ELiveTestCase):
    def test_http_upgrade_xrpl22_handshake_with_node(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=False, quorum=1)
            rpc = node.start()
            expected_pub = rpc.server_info()["info"]["pubkey_node"]

            with OverlayPeerClient("127.0.0.1", node.config.peer_port) as peer:
                self.assertIn("101", peer.response_status)
                self.assertIn("XRPL/2.2", peer.peer_headers.get("upgrade", ""))
                self.assertEqual(encode_node_public(peer.peer_pubkey), expected_pub)
                self.assertTrue(bool(peer.peer_headers.get("session-signature")))
                peers_count = wait_until(
                    lambda: (
                        c if (c := int(rpc.server_info()["info"].get("peers", 0))) >= 1 else None
                    ),
                    timeout=5.0,
                    interval=0.1,
                    description="server_info peers >= 1",
                )
                self.assertGreaterEqual(peers_count, 1)

    def test_tmping_pong_roundtrip_over_6b_framing(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=False, quorum=1)
            node.start()
            with OverlayPeerClient("127.0.0.1", node.config.peer_port) as peer:
                peer.send_message(TMPing(type=PingType.PING, seq=42))
                _, msg = peer.wait_for(
                    lambda mt, m: mt == MessageType.PING
                    and isinstance(m, TMPing)
                    and m.type == PingType.PONG
                    and m.seq == 42,
                    timeout=10.0,
                    auto_pong=False,
                )
                self.assertEqual(msg.type, PingType.PONG)
                self.assertEqual(msg.seq, 42)

    def test_tmtransaction_injection_applies_to_ledger(self) -> None:
        dst = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=False, quorum=1)
            rpc = node.start()
            start_seq = current_validated_seq(rpc)
            tx = {
                "TransactionType": "Payment",
                "Account": GENESIS_KEYPAIR.classic_address,
                "Destination": dst.classic_address,
                "Amount": "25000000",
                "Fee": "10",
                "Sequence": account_seq(rpc, GENESIS_KEYPAIR.classic_address),
            }
            _, blob, tid = sign_tx_single(tx, GENESIS_KEYPAIR)

            with OverlayPeerClient("127.0.0.1", node.config.peer_port) as peer:
                peer.send_message(
                    TMTransaction(raw_transaction=blob, status=TransactionStatus.NEW)
                )
                rpc.wait_for_tx(tid.hex().upper(), start_ledger=start_seq, timeout=30.0)
                self.assertEqual(
                    str(rpc.account_info(dst.classic_address)["account_data"]["Balance"]),
                    "25000000",
                )

    def test_capture_tmpropose_tmvalidation_and_tmstatus(self) -> None:
        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=2, quorum=2)
            rpcs = cm.start_all()

            seen_types: set[int] = set()
            captured: dict[int, object] = {}
            with OverlayPeerClient("127.0.0.1", nodes[0].config.peer_port) as peer:
                fund_account(rpcs[0], make_account().classic_address, drops=25_000_000)
                deadline = time.monotonic() + 25.0
                required = {
                    int(MessageType.STATUS_CHANGE),
                    int(MessageType.PROPOSE_LEDGER),
                    int(MessageType.VALIDATION),
                }
                while not required.issubset(seen_types) and time.monotonic() < deadline:
                    rem = max(0.05, deadline - time.monotonic())
                    try:
                        mtype, msg = peer.recv_message(timeout=min(2.0, rem))
                    except TimeoutError:
                        continue
                    if (
                        mtype == MessageType.PING
                        and isinstance(msg, TMPing)
                        and msg.type == PingType.PING
                    ):
                        peer.send_message(TMPing(type=PingType.PONG, seq=msg.seq))
                    if mtype in required:
                        seen_types.add(mtype)
                        captured[mtype] = msg

                self.assertTrue(
                    required.issubset(seen_types),
                    f"Missing overlay messages; saw={seen_types}",
                )
                self.assertIsInstance(captured[int(MessageType.STATUS_CHANGE)], TMStatusChange)
                self.assertIsInstance(captured[int(MessageType.PROPOSE_LEDGER)], TMProposeSet)
                self.assertIsInstance(captured[int(MessageType.VALIDATION)], TMValidation)

    def test_tmget_ledger_returns_tmledger_data(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=False, quorum=1)
            rpc = node.start()
            fund_account(rpc, make_account().classic_address, drops=25_000_000)
            lres = rpc.wait_for_ledger(2)
            lgr = lres["ledger"]
            lhash_hex = str(lgr.get("ledger_hash") or lres.get("ledger_hash"))

            with OverlayPeerClient("127.0.0.1", node.config.peer_port) as peer:
                peer.send_message(
                    TMGetLedger(
                        itype=LedgerInfoType.BASE,
                        ltype=LedgerType.CLOSED,
                        ledger_hash=bytes.fromhex(lhash_hex),
                        request_cookie=77,
                    )
                )
                _, msg = peer.wait_for(
                    lambda mt, m: mt == MessageType.LEDGER_DATA
                    and isinstance(m, TMLedgerData)
                    and m.request_cookie == 77,
                    timeout=10.0,
                )
                self.assertIsInstance(msg, TMLedgerData)
                self.assertEqual(msg.ledger_hash.hex().upper(), lhash_hex.upper())
                self.assertGreater(len(msg.nodes), 0)
