"""Tier 1 FA-8: RCPA Consensus, DisputedTx Avalanche, UNL Quorum & Fork/Catchup (5 tests)."""

from __future__ import annotations

import time
from collections import defaultdict

from harness.codec import decode_validation, sign_tx_single, verify_validation
from harness.overlay import MessageType, OverlayPeerClient, PingType, TMPing, TMValidation
from harness.rpc import RpcError, RpcTransportError, wait_for_cluster_convergence, wait_until
from tests._base import (
    E2ELiveTestCase,
    account_seq,
    current_validated_seq,
    e2e_test,
    fund_account,
    make_account,
)

TIER = 1
FEATURE_AREA = "FA-8"


@e2e_test(tier=1, area="FA-8")
class TestTier1FA8Consensus(E2ELiveTestCase):
    def test_consensus_info_telemetry_and_chain_progression(self) -> None:
        with self.make_cluster() as cm:
            cm.create_cluster(num_nodes=3, quorum=3)
            rpcs = cm.start_all()

            for rpc in rpcs:
                cinfo = rpc.consensus_info()["info"]
                self.assertIn(
                    str(cinfo["phase"]).lower(),
                    {"open", "establish", "processing", "accepted"},
                )
                self.assertIsInstance(cinfo["proposing"], bool)

            for rpc in rpcs:
                wait_until(
                    lambda r=rpc: (
                        c
                        if int((c := r.consensus_info()["info"]).get("proposers", 0)) >= 2
                        else None
                    ),
                    timeout=20.0,
                    interval=0.1,
                    description="proposers >= 2 in consensus_info",
                    ignore_exceptions=(RpcTransportError, RpcError),
                )

            start_seq = current_validated_seq(rpcs[0])
            for target_seq in range(start_seq + 1, start_seq + 4):
                wait_for_cluster_convergence(rpcs, target_seq, timeout=30.0)

    def test_close_time_rounding_and_strict_monotonicity(self) -> None:
        with self.make_cluster() as cm:
            cm.create_cluster(num_nodes=3, quorum=3)
            rpcs = cm.start_all()

            wait_for_cluster_convergence(rpcs, 4, timeout=35.0)
            for seq in (2, 3, 4):
                lgr = rpcs[0].ledger(ledger_index=seq)["ledger"]
                parent_ct = int(lgr["parent_close_time"])
                close_ct = int(lgr["close_time"])
                res = int(lgr["close_time_resolution"])
                self.assertGreater(close_ct, parent_ct)
                self.assertGreaterEqual(res, 10)
                if close_ct != parent_ct + 1:
                    self.assertEqual(close_ct % res, 0)

    def test_unl_80pct_quorum_validation_signatures(self) -> None:
        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=5, quorum=4)
            rpcs = cm.start_all()
            unl_pubs = {n.keypair.public_key for n in nodes}

            by_ledger_hash: dict[str, set[bytes]] = defaultdict(set)
            with OverlayPeerClient("127.0.0.1", nodes[0].config.peer_port) as peer:
                deadline = time.monotonic() + 30.0
                quorum_hash: str | None = None
                while time.monotonic() < deadline and quorum_hash is None:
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
                    elif mtype == MessageType.VALIDATION and isinstance(msg, TMValidation):
                        self.assertTrue(
                            verify_validation(msg.validation, require_fully_canonical=True)
                        )
                        vobj = decode_validation(msg.validation)
                        pk = bytes.fromhex(vobj["SigningPubKey"])
                        lhash = str(vobj["LedgerHash"]).upper()
                        if pk in unl_pubs:
                            by_ledger_hash[lhash].add(pk)
                            if len(by_ledger_hash[lhash]) >= 4:
                                quorum_hash = lhash

                self.assertIsNotNone(quorum_hash, "Did not observe >= 4/5 UNL validations")
                target_seq = max(2, current_validated_seq(rpcs[0]))
                converged = wait_for_cluster_convergence(rpcs, target_seq, timeout=30.0)
                self.assertEqual(len(converged), 5)

    def test_disputed_tx_avalanche_converges_cleanly(self) -> None:
        alice = make_account()
        bob1 = make_account()
        bob2 = make_account()
        with self.make_cluster() as cm:
            cm.create_cluster(num_nodes=5, quorum=4)
            rpcs = cm.start_all()

            fund_account(rpcs[0], alice.classic_address, drops=100_000_000)
            base_seq = current_validated_seq(rpcs[0])
            wait_for_cluster_convergence(rpcs, base_seq, timeout=30.0)

            seq_a = account_seq(rpcs[0], alice.classic_address)
            tx1 = {
                "TransactionType": "Payment",
                "Account": alice.classic_address,
                "Destination": bob1.classic_address,
                "Amount": "20000000",
                "Fee": "10",
                "Sequence": seq_a,
            }
            tx2 = {
                "TransactionType": "Payment",
                "Account": alice.classic_address,
                "Destination": bob2.classic_address,
                "Amount": "20000000",
                "Fee": "10",
                "Sequence": seq_a,
            }
            _, blob1, _ = sign_tx_single(tx1, alice)
            _, blob2, _ = sign_tx_single(tx2, alice)

            rpcs[0].submit(blob1, raise_on_error=False)
            rpcs[3].submit(blob2, raise_on_error=False)

            converged = wait_for_cluster_convergence(rpcs, base_seq + 2, timeout=35.0)
            lhashes = {
                str(r.get("ledger_hash") or r["ledger"]["ledger_hash"]).upper()
                for r in converged.values()
            }
            thashes = {str(r["ledger"]["transaction_hash"]).upper() for r in converged.values()}
            self.assertEqual(len(lhashes), 1)
            self.assertEqual(len(thashes), 1)

            b1_exists = (
                rpcs[0].account_info(bob1.classic_address, raise_on_error=False).get("status")
                == "success"
            )
            b2_exists = (
                rpcs[0].account_info(bob2.classic_address, raise_on_error=False).get("status")
                == "success"
            )
            self.assertNotEqual(b1_exists, b2_exists, "Exactly one conflicting tx must win")

    def test_lagging_node_catchup_syncs_and_rejoins_unl(self) -> None:
        dst = make_account()
        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=5, quorum=4)
            online_rpcs = [n.start() for n in nodes[:4]]

            fund_account(online_rpcs[0], dst.classic_address, drops=35_000_000)
            wait_for_cluster_convergence(online_rpcs, 5, timeout=35.0)

            late_rpc = nodes[4].start()
            all_rpcs = online_rpcs + [late_rpc]
            converged = wait_for_cluster_convergence(all_rpcs, 5, timeout=40.0)
            self.assertEqual(len(converged), 5)

            late_bal = late_rpc.account_info(dst.classic_address)["account_data"]["Balance"]
            self.assertEqual(str(late_bal), "35000000")
