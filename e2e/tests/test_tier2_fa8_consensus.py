"""Tier 2 FA-8: RCPA Consensus, DisputedTx Avalanche, UNL Quorum & Fork/Catchup Negative/Boundary Cases (5 tests)."""

from __future__ import annotations

import select
import time
from typing import Any

from harness.codec import (
    VF_FULL_VALIDATION,
    VF_FULLY_CANONICAL_SIG,
    decode_validation,
    encode_proposal,
    encode_validation,
    sign_tx_single,
)
from harness.crypto import KeyType, derive_node_keypair, encode_seed, generate_seed
from harness.overlay import MessageType, OverlayPeerClient, PingType, TMPing, TMProposeSet, TMValidation
from harness.rpc import RpcError, RpcTransportError, wait_for_cluster_convergence, wait_until
from tests._base import (
    E2ELiveTestCase,
    GENESIS_ADDRESS,
    GENESIS_KEYPAIR,
    account_seq,
    current_validated_seq,
    e2e_test,
    fund_account,
    make_account,
)

TIER = 2
FEATURE_AREA = "FA-8"


def _make_tm_propose(
    propose_seq: int,
    close_time: int,
    prev_ledger: bytes,
    position_hash: bytes,
    kp,
    *,
    added_transactions: list[bytes] | None = None,
) -> TMProposeSet:
    pdict = encode_proposal(propose_seq, close_time, prev_ledger, position_hash, kp)
    return TMProposeSet(
        propose_seq=propose_seq,
        current_tx_hash=position_hash,
        node_pub_key=kp.public_key,
        close_time=close_time,
        signature=bytes.fromhex(pdict["signature"]),
        previous_ledger=prev_ledger,
        added_transactions=list(added_transactions or []),
    )


def _drain_peer_pings(peer: OverlayPeerClient) -> None:
    if peer.sock is None:
        return
    while True:
        if len(peer._rx_buf) > 0:
            readable = [peer.sock]
        else:
            readable, _, _ = select.select([peer.sock], [], [], 0.0)
        if not readable:
            break
        try:
            mt, msg = peer.recv_message(timeout=1.0)
        except (TimeoutError, EOFError, OSError):
            break
        if mt == MessageType.PING and isinstance(msg, TMPing) and msg.type == PingType.PING:
            try:
                peer.send_message(TMPing(type=PingType.PONG, seq=msg.seq))
            except OSError:
                break


def _drive_mock_round(
    peers: list[OverlayPeerClient],
    mocks: list[Any],
    *,
    node0_pubkey: bytes | None,
    target_prev_ledger: bytes,
    target_min_val_seq: int,
    propose_close_time: int | None,
    timeout: float = 30.0,
) -> dict[str, object] | None:
    """Wait for node0's TMProposeSet for target_prev_ledger, reply monotonically, drain all peers."""
    deadline = time.monotonic() + timeout
    sent_seq: dict[int, int] = {}
    seen_prop_keys: set[tuple[int, bytes, bytes, int]] = set()
    mock_pubkeys = {m.public_key for m in mocks}
    mock_pubkeys_hex = {m.public_key.hex().upper() for m in mocks}
    val_obj: dict[str, object] | None = None

    try:
        while time.monotonic() < deadline and val_obj is None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            ready_peers = [p for p in peers if p.sock is not None and len(p._rx_buf) > 0]
            if not ready_peers:
                socks = [p.sock for p in peers if p.sock is not None]
                if not socks:
                    break
                readable, _, _ = select.select(socks, [], [], min(0.25, rem))
                if not readable:
                    continue
                ready_set = set(readable)
                ready_peers = [p for p in peers if p.sock in ready_set]

            for p in ready_peers:
                rem_read = max(0.5, deadline - time.monotonic())
                mt, msg = p.recv_message(timeout=rem_read)
                if mt == MessageType.PING and isinstance(msg, TMPing) and msg.type == PingType.PING:
                    p.send_message(TMPing(type=PingType.PONG, seq=msg.seq))
                elif mt == MessageType.PROPOSE_LEDGER and isinstance(msg, TMProposeSet):
                    if msg.previous_ledger != target_prev_ledger:
                        continue
                    if msg.node_pub_key in mock_pubkeys:
                        continue
                    if node0_pubkey is not None and msg.node_pub_key != node0_pubkey:
                        continue
                    prop_key = (
                        msg.propose_seq,
                        msg.previous_ledger,
                        msg.current_tx_hash,
                        msg.close_time,
                    )
                    if prop_key in seen_prop_keys:
                        continue
                    seen_prop_keys.add(prop_key)
                    ct = msg.close_time if propose_close_time is None else propose_close_time
                    for idx, peer_cli in enumerate(peers):
                        next_seq = 0 if idx not in sent_seq else sent_seq[idx] + 1
                        sent_seq[idx] = next_seq
                        peer_cli.send_message(
                            _make_tm_propose(
                                next_seq,
                                ct,
                                msg.previous_ledger,
                                msg.current_tx_hash,
                                mocks[idx],
                            )
                        )
                elif mt == MessageType.VALIDATION and isinstance(msg, TMValidation):
                    vobj = decode_validation(msg.validation)
                    signer_hex = str(vobj.get("SigningPubKey", "")).upper()
                    if signer_hex in mock_pubkeys_hex:
                        continue
                    if int(vobj.get("LedgerSequence", 0)) >= target_min_val_seq:
                        val_obj = vobj
                        break
    except TimeoutError:
        pass

    return val_obj


@e2e_test(tier=2, area="FA-8")
class TestTier2FA8Consensus(E2ELiveTestCase):
    def test_sub_80pct_unl_quorum_stalls_validation_until_quorum_met(self) -> None:
        dst = make_account()
        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=5, quorum=4)
            # Boot only 3/5 (60% < 80% quorum)
            rpcs_3 = [n.start() for n in nodes[:3]]

            _, blob, _ = sign_tx_single(
                {
                    "TransactionType": "Payment",
                    "Account": GENESIS_ADDRESS,
                    "Destination": dst.classic_address,
                    "Amount": "10000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpcs_3[0], GENESIS_ADDRESS),
                },
                GENESIS_KEYPAIR,
            )
            rpcs_3[0].submit(blob, raise_on_error=False)
            time.sleep(6.0)
            for rpc in rpcs_3:
                self.assertEqual(current_validated_seq(rpc), 1)

            # Bring 4th validator online (4/5 = 80% quorum) -> validation unblocks
            rpc_4 = nodes[3].start()
            converged = wait_for_cluster_convergence(rpcs_3 + [rpc_4], 2, timeout=35.0)
            self.assertEqual(len(converged), 4)

    def test_invalid_tmvalidation_and_tmproposeset_signatures_ignored(self) -> None:
        rogue_kp = derive_node_keypair(encode_seed(generate_seed()), KeyType.SECP256K1)
        bogus_hash = b"\xAA" * 32
        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=3, quorum=3)
            rpcs = cm.start_all()
            start_seq = current_validated_seq(rpcs[0])

            # Craft valid validation signed by nodes[1], then corrupt Signature 1 byte
            bad_val = bytearray(
                encode_validation(
                    {
                        "LedgerHash": bogus_hash.hex().upper(),
                        "LedgerSequence": 999,
                        "SigningTime": 100,
                        "Flags": VF_FULL_VALIDATION | VF_FULLY_CANONICAL_SIG,
                    },
                    nodes[1].keypair,
                )
            )
            bad_val[-1] ^= 0x01

            bad_prop = _make_tm_propose(0, 100, b"\x11" * 32, bogus_hash, nodes[1].keypair)
            bad_prop.signature = bad_prop.signature[:-1] + bytes([bad_prop.signature[-1] ^ 0x01])
            untrusted_prop = _make_tm_propose(0, 100, b"\x11" * 32, bogus_hash, rogue_kp)

            with OverlayPeerClient("127.0.0.1", nodes[0].config.peer_port) as peer:
                peer.send_message(TMValidation(validation=bytes(bad_val)))
                peer.send_message(bad_prop)
                peer.send_message(untrusted_prop)

            converged = wait_for_cluster_convergence(rpcs, start_seq + 1, timeout=30.0)
            self.assertEqual(len(converged), 3)
            self.assertEqual(
                rpcs[0].ledger(ledger_index=999, raise_on_error=False).get("status"),
                "error",
            )

    def test_close_time_le_parent_clamped_monotonically_to_plus_one(self) -> None:
        mocks = [
            derive_node_keypair(encode_seed(generate_seed()), KeyType.SECP256K1)
            for _ in range(4)
        ]
        with self.make_cluster() as cm:
            # 5-validator UNL (1 real node + 4 simulated peers, quorum=4 -> 80%)
            nodes = cm.create_cluster(
                num_nodes=1,
                quorum=4,
                extra_validators=[m.node_public_b58 for m in mocks],
            )
            node0 = nodes[0]
            rpc0 = node0.start()

            peers = [
                OverlayPeerClient("127.0.0.1", node0.config.peer_port, node_kp=m, timeout=25.0)
                for m in mocks
            ]
            for p in peers:
                p.connect()
            try:
                node0_pubkey = node0.keypair.public_key if node0.keypair is not None else None
                ripple_now = max(10, int(time.time()) - 946684800)

                # Step 1: advance from ledger 1 -> ledger 2 by waiting for node0's TMProposeSet
                # for l1_hash before sending propose_seq=0, then echoing monotonically.
                l1_res = rpc0.ledger(ledger_index=1)
                l1 = l1_res["ledger"]
                l1_hash = bytes.fromhex(str(l1.get("ledger_hash") or l1_res["ledger_hash"]))

                val2_obj = _drive_mock_round(
                    peers,
                    mocks,
                    node0_pubkey=node0_pubkey,
                    target_prev_ledger=l1_hash,
                    target_min_val_seq=2,
                    propose_close_time=None,
                    timeout=30.0,
                )

                self.assertIsNotNone(val2_obj, "Did not receive node0 validation for ledger 2")
                assert val2_obj is not None
                for idx, p in enumerate(peers):
                    vblob = encode_validation(
                        {
                            "LedgerHash": val2_obj["LedgerHash"],
                            "LedgerSequence": int(val2_obj["LedgerSequence"]),
                            "SigningTime": int(val2_obj.get("SigningTime", ripple_now)),
                            "Flags": VF_FULL_VALIDATION | VF_FULLY_CANONICAL_SIG,
                        },
                        mocks[idx],
                    )
                    p.send_message(TMValidation(validation=vblob))

                l2_seq = int(val2_obj["LedgerSequence"])
                l2_res = rpc0.wait_for_ledger(l2_seq, timeout=30.0)
                l2 = l2_res["ledger"]
                parent_ct = int(l2["close_time"])
                l2_hash = bytes.fromhex(str(l2.get("ledger_hash") or l2_res["ledger_hash"]))

                # Step 2: 80% of UNL (mocks[0..3]) propose stale_ct <= parent_ct for l2_hash
                # only after node0 emits its TMProposeSet for l2_hash (propose_seq=0, then 1, 2, ...).
                stale_ct = max(0, parent_ct - 30)
                target_seq = l2_seq + 1
                val3_obj = _drive_mock_round(
                    peers,
                    mocks,
                    node0_pubkey=node0_pubkey,
                    target_prev_ledger=l2_hash,
                    target_min_val_seq=target_seq,
                    propose_close_time=stale_ct,
                    timeout=30.0,
                )

                self.assertIsNotNone(val3_obj, "Did not receive node0 validation for ledger 3")
                assert val3_obj is not None
                for idx, p in enumerate(peers):
                    vblob = encode_validation(
                        {
                            "LedgerHash": val3_obj["LedgerHash"],
                            "LedgerSequence": int(val3_obj["LedgerSequence"]),
                            "SigningTime": int(val3_obj.get("SigningTime", ripple_now)),
                            "Flags": VF_FULL_VALIDATION | VF_FULLY_CANONICAL_SIG,
                        },
                        mocks[idx],
                    )
                    p.send_message(TMValidation(validation=vblob))

                l3 = rpc0.wait_for_ledger(target_seq, timeout=30.0)["ledger"]
                self.assertGreaterEqual(int(l3["close_time"]), parent_ct + 1)
            finally:
                for p in peers:
                    p.close()

    def test_minority_rogue_proposal_rejected_when_80pct_agrees(self) -> None:
        mock4 = derive_node_keypair(encode_seed(generate_seed()), KeyType.SECP256K1)
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            # 4 real nodes (80%) + 1 simulated UNL peer (20%), quorum=4
            nodes = cm.create_cluster(
                num_nodes=4,
                quorum=4,
                extra_validators=[mock4.node_public_b58],
            )
            rpcs = cm.start_all()

            fund_account(rpcs[0], alice.classic_address, drops=100_000_000)
            fund_account(rpcs[0], bob.classic_address, drops=20_000_000)
            base_seq = current_validated_seq(rpcs[0])
            base_lgr = wait_for_cluster_convergence(rpcs, base_seq, timeout=30.0)[0]
            prev_hash = bytes.fromhex(
                str(base_lgr.get("ledger_hash") or base_lgr["ledger"]["ledger_hash"])
            )

            _, pay_blob, pay_txid = sign_tx_single(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "15000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpcs[0], alice.classic_address),
                },
                alice,
            )

            with OverlayPeerClient("127.0.0.1", nodes[0].config.peer_port, node_kp=mock4) as rogue:
                rpcs[0].submit_and_assert(pay_blob, expected_result="tesSUCCESS")
                rogue.send_message(
                    _make_tm_propose(
                        0,
                        int(base_lgr["ledger"].get("close_time", 0)) + 10,
                        prev_hash,
                        b"\xCC" * 32,
                        mock4,
                        added_transactions=[b"\xDD" * 32],
                    )
                )
                tx_deadline = time.monotonic() + 30.0
                found_tx = None
                last_exc: TimeoutError | None = None
                while time.monotonic() < tx_deadline:
                    _drain_peer_pings(rogue)
                    try:
                        found_tx = rpcs[0].wait_for_tx(
                            pay_txid.hex().upper(),
                            start_ledger=base_seq,
                            timeout=0.5,
                            interval=0.25,
                        )
                        break
                    except TimeoutError as exc:
                        last_exc = exc
                if found_tx is None:
                    raise last_exc or AssertionError("Timed out waiting for payment tx validation")

            target_seq = current_validated_seq(rpcs[0])
            converged = wait_for_cluster_convergence(rpcs, target_seq, timeout=30.0)
            lhashes = {
                str(r.get("ledger_hash") or r["ledger"]["ledger_hash"]).upper()
                for r in converged.values()
            }
            thashes = {str(r["ledger"]["transaction_hash"]).upper() for r in converged.values()}
            self.assertEqual(len(lhashes), 1)
            self.assertEqual(len(thashes), 1)
            self.assertEqual(
                str(rpcs[0].account_info(bob.classic_address)["account_data"]["Balance"]),
                "35000000",
            )

    def test_consensus_info_consistency_during_open_idle_and_stall(self) -> None:
        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=3, quorum=3)
            rpcs = cm.start_all()

            wait_for_cluster_convergence(rpcs, 2, timeout=30.0)
            cinfo = rpcs[0].consensus_info()["info"]
            self.assertIn(
                str(cinfo["phase"]).lower(),
                {"open", "establish", "processing", "accepted"},
            )
            self.assertIsInstance(cinfo["proposing"], bool)
            if int(cinfo.get("proposers", 0)) < 2:
                self.assertGreaterEqual(int(cinfo.get("previous_proposers", 0)), 2)
            wait_until(
                lambda: (
                    c
                    if int((c := rpcs[0].consensus_info()["info"]).get("proposers", 0)) >= 2
                    else None
                ),
                timeout=20.0,
                interval=0.1,
                description="proposers >= 2 in Establish",
                ignore_exceptions=(RpcTransportError, RpcError),
            )

            # Stop 1/3 node -> 2/3 < quorum=3 -> validation stalls
            nodes[2].stop()
            stall_seq = current_validated_seq(rpcs[0])
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                ci = rpcs[0].consensus_info()["info"]
                self.assertIn(
                    str(ci["phase"]).lower(),
                    {"open", "establish", "processing", "accepted"},
                )
                self.assertEqual(rpcs[0].server_info()["status"], "success")
                self.assertEqual(current_validated_seq(rpcs[0]), stall_seq)
                time.sleep(0.5)

            # Restart nodes[2] -> quorum restored and cluster advances
            nodes[2].restart(start_fresh=False)
            wait_until(
                lambda: (
                    c
                    if int((c := rpcs[0].consensus_info()["info"]).get("proposers", 0)) >= 2
                    else None
                ),
                timeout=20.0,
                description="proposers >= 2 after restart",
            )
            converged = wait_for_cluster_convergence(rpcs, stall_seq + 1, timeout=35.0)
            self.assertEqual(len(converged), 3)
