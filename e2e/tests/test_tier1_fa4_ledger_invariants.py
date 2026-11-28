"""Tier 1 FA-4: Ledger Merkle State (SHAMap, LWR\\0) & Invariants (5 tests)."""

from __future__ import annotations

from harness.codec import sign_tx_single
from harness.crypto import compute_ledger_header_hash, ledger_header_from_rpc
from harness.rpc import wait_for_cluster_convergence
from tests._base import (
    E2ELiveTestCase,
    GENESIS_KEYPAIR,
    account_seq,
    current_validated_seq,
    e2e_test,
    fund_account,
    make_account,
    submit_tx,
)

TIER = 1
FEATURE_AREA = "FA-4"


@e2e_test(tier=1, area="FA-4")
class TestTier1FA4LedgerInvariants(E2ELiveTestCase):
    def test_ledger_header_lwr_hash_matches_rpc(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, make_account().classic_address, drops=25_000_000)
            lres = rpc.wait_for_ledger(2)
            lgr = lres["ledger"]
            hdr = ledger_header_from_rpc(lgr)
            computed = compute_ledger_header_hash(hdr).hex().upper()
            reported = str(lgr.get("ledger_hash") or lres.get("ledger_hash")).upper()
            self.assertEqual(computed, reported)

    def test_multi_node_identical_account_and_tx_hashes(self) -> None:
        with self.make_cluster() as cm:
            cm.create_cluster(num_nodes=3)
            rpcs = cm.start_all()
            for i in range(5):
                dst = make_account()
                node_rpc = rpcs[i % 3]
                fund_account(node_rpc, dst.classic_address, drops=25_000_000)
                wait_for_cluster_convergence(
                    rpcs, current_validated_seq(node_rpc), timeout=30.0
                )
            target_seq = max(3, current_validated_seq(rpcs[0]))
            converged = wait_for_cluster_convergence(rpcs, target_seq, timeout=30.0)
            acct_hashes = {
                str(res["ledger"]["account_hash"]).upper() for res in converged.values()
            }
            tx_hashes = {
                str(res["ledger"]["transaction_hash"]).upper() for res in converged.values()
            }
            self.assertEqual(len(acct_hashes), 1)
            self.assertEqual(len(tx_hashes), 1)

    def test_xrp_conservation_invariant_drops_burned_equals_fees(self) -> None:
        accounts = [make_account() for _ in range(3)]
        dst = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            for a in accounts:
                fund_account(rpc, a.classic_address, drops=50_000_000)
            fund_account(rpc, dst.classic_address, drops=20_000_000)

            lres_a = rpc.ledger(ledger_index="validated")
            seq_a = int(lres_a["ledger"]["ledger_index"])
            total_coins_a = int(lres_a["ledger"]["total_coins"])

            fees = [10, 12, 15]
            txids: list[str] = []
            for acct, fee in zip(accounts, fees):
                tx = {
                    "TransactionType": "Payment",
                    "Account": acct.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "1000000",
                    "Fee": str(fee),
                    "Sequence": account_seq(rpc, acct.classic_address),
                }
                _, blob, tid = sign_tx_single(tx, acct)
                rpc.submit_and_assert(blob, expected_result="tesSUCCESS")
                txids.append(tid.hex().upper())

            max_seq = seq_a
            for tid_hex in txids:
                vtx = rpc.wait_for_tx(tid_hex, start_ledger=seq_a + 1)
                max_seq = max(max_seq, int(vtx["ledger_index"]))

            lres_b = rpc.ledger(ledger_index=max_seq)
            total_coins_b = int(lres_b["ledger"]["total_coins"])
            self.assertEqual(total_coins_a - total_coins_b, sum(fees))

    def test_shamap_radix_split_many_accounts_created(self) -> None:
        accounts = [make_account() for _ in range(20)]
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            total_fees = 0
            for idx, acct in enumerate(accounts):
                seq = account_seq(rpc, GENESIS_KEYPAIR.classic_address)
                fee = 10
                submit_tx(
                    rpc,
                    {
                        "TransactionType": "Payment",
                        "Account": GENESIS_KEYPAIR.classic_address,
                        "Destination": acct.classic_address,
                        "Amount": "20000000",
                        "Fee": str(fee),
                        "Sequence": seq,
                    },
                    GENESIS_KEYPAIR,
                )
                total_fees += fee

            for acct in accounts:
                bal = rpc.account_info(acct.classic_address)["account_data"]["Balance"]
                self.assertEqual(str(bal), "20000000")

            lres = rpc.ledger(ledger_index="validated")
            lgr = lres["ledger"]
            self.assertEqual(
                int(lgr["total_coins"]),
                100_000_000_000_000_000 - total_fees,
            )
            self.assertEqual(
                compute_ledger_header_hash(ledger_header_from_rpc(lgr)).hex().upper(),
                str(lgr.get("ledger_hash") or lres.get("ledger_hash")).upper(),
            )

    def test_shamap_node_deletion_collapses_cleanly(self) -> None:
        gw = make_account()
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, gw.classic_address, drops=100_000_000)
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            fund_account(rpc, bob.classic_address, drops=100_000_000)

            offer_seq = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": alice.classic_address,
                    "TakerPays": {"value": "10", "currency": "USD", "issuer": gw.classic_address},
                    "TakerGets": "10000000",
                    "Fee": "10",
                    "Sequence": offer_seq,
                },
                alice,
            )
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 1
            )

            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCancel",
                    "Account": alice.classic_address,
                    "OfferSequence": offer_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 0
            )

            ticket_base = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "TicketCreate",
                    "Account": alice.classic_address,
                    "TicketCount": 1,
                    "Fee": "10",
                    "Sequence": ticket_base,
                },
                alice,
            )
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 1
            )
            # TicketCreate at ticket_base consumes ticket_base and creates ticket ticket_base + 1
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": ticket_base + 1,
                },
                alice,
            )
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 0
            )
            lres = rpc.ledger(ledger_index="validated")
            lgr = lres["ledger"]
            self.assertEqual(
                compute_ledger_header_hash(ledger_header_from_rpc(lgr)).hex().upper(),
                str(lgr.get("ledger_hash") or lres.get("ledger_hash")).upper(),
            )
