"""Tier 1 FA-5: Core Account, Payment, RegularKey, MultiSign & Ticket Transactors (6 tests)."""

from __future__ import annotations

from harness.codec import ASF_REQUIRE_DEST, LSF_REQUIRE_DEST_TAG
from tests._base import (
    E2ELiveTestCase,
    GENESIS_ADDRESS,
    GENESIS_KEYPAIR,
    account_seq,
    e2e_test,
    fund_account,
    make_account,
    submit_multisig_tx,
    submit_tx,
)

TIER = 1
FEATURE_AREA = "FA-5"


@e2e_test(tier=1, area="FA-5")
class TestTier1FA5CoreTx(E2ELiveTestCase):
    def test_payment_xrp_creates_account_and_transfers_drops(self) -> None:
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            gen_before = rpc.account_info(GENESIS_ADDRESS)["account_data"]
            bal_before = int(gen_before["Balance"])
            seq_before = int(gen_before["Sequence"])

            vtx, _ = submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": GENESIS_ADDRESS,
                    "Destination": bob.classic_address,
                    "Amount": "50000000",
                    "Fee": "10",
                    "Sequence": seq_before,
                },
                GENESIS_KEYPAIR,
            )

            bob_data = rpc.account_info(bob.classic_address)["account_data"]
            self.assertEqual(str(bob_data["Balance"]), "50000000")
            self.assertGreaterEqual(int(bob_data["Sequence"]), 2)
            self.assertEqual(int(bob_data["Sequence"]), int(vtx["ledger_index"]))

            gen_after = rpc.account_info(GENESIS_ADDRESS)["account_data"]
            self.assertEqual(int(gen_after["Balance"]), bal_before - 50_000_010)
            self.assertEqual(int(gen_after["Sequence"]), seq_before + 1)

    def test_account_set_flags_domain_and_transfer_rate(self) -> None:
        alice = make_account()
        domain_hex = b"example.com".hex().upper()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            submit_tx(
                rpc,
                {
                    "TransactionType": "AccountSet",
                    "Account": alice.classic_address,
                    "SetFlag": ASF_REQUIRE_DEST,
                    "Domain": domain_hex,
                    "TransferRate": 1_005_000_000,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )

            data = rpc.account_info(alice.classic_address)["account_data"]
            self.assertTrue(int(data["Flags"]) & LSF_REQUIRE_DEST_TAG)
            self.assertEqual(str(data["Domain"]).upper(), domain_hex)
            self.assertEqual(int(data["TransferRate"]), 1_005_000_000)

    def test_set_regular_key_auth_and_rotation(self) -> None:
        alice = make_account()
        r1 = make_account()
        r2 = make_account()
        dst = make_account()

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            submit_tx(
                rpc,
                {
                    "TransactionType": "SetRegularKey",
                    "Account": alice.classic_address,
                    "RegularKey": r1.classic_address,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "20000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                r1,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "SetRegularKey",
                    "Account": alice.classic_address,
                    "RegularKey": r2.classic_address,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "5000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                r2,
            )

            data = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(data["RegularKey"], r2.classic_address)
            self.assertEqual(
                str(rpc.account_info(dst.classic_address)["account_data"]["Balance"]),
                "25000000",
            )

    def test_signer_list_set_creates_quorum_and_owner_count(self) -> None:
        alice = make_account()
        s1 = make_account()
        s2 = make_account()
        s3 = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            submit_tx(
                rpc,
                {
                    "TransactionType": "SignerListSet",
                    "Account": alice.classic_address,
                    "SignerQuorum": 3,
                    "SignerEntries": [
                        {"SignerEntry": {"Account": s1.classic_address, "SignerWeight": 2}},
                        {"SignerEntry": {"Account": s2.classic_address, "SignerWeight": 1}},
                        {"SignerEntry": {"Account": s3.classic_address, "SignerWeight": 2}},
                    ],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            data = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(int(data["OwnerCount"]), 1)

    def test_multisign_payment_with_smt_quorum_succeeds(self) -> None:
        alice = make_account()
        s1 = make_account()
        s2 = make_account()
        s3 = make_account()
        dst = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            submit_tx(
                rpc,
                {
                    "TransactionType": "SignerListSet",
                    "Account": alice.classic_address,
                    "SignerQuorum": 3,
                    "SignerEntries": [
                        {"SignerEntry": {"Account": s1.classic_address, "SignerWeight": 2}},
                        {"SignerEntry": {"Account": s2.classic_address, "SignerWeight": 1}},
                        {"SignerEntry": {"Account": s3.classic_address, "SignerWeight": 2}},
                    ],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            submit_multisig_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "25000000",
                    "Fee": "30",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                [(s1.classic_address, s1), (s3.classic_address, s3)],
            )
            self.assertEqual(
                str(rpc.account_info(dst.classic_address)["account_data"]["Balance"]),
                "25000000",
            )

    def test_ticket_create_and_out_of_order_execution(self) -> None:
        alice = make_account()
        dst = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            seq_start = account_seq(rpc, alice.classic_address)

            submit_tx(
                rpc,
                {
                    "TransactionType": "TicketCreate",
                    "Account": alice.classic_address,
                    "TicketCount": 3,
                    "Fee": "10",
                    "Sequence": seq_start,
                },
                alice,
            )
            data = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(int(data["Sequence"]), seq_start + 3 + 1)
            self.assertEqual(int(data["OwnerCount"]), 3)

            # TicketCreate at seq_start consumes seq_start and creates tickets seq_start + 1 .. seq_start + 3
            # Execute ticket seq_start + 2 then seq_start + 1 out of order
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "20000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": seq_start + 2,
                },
                alice,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "5000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": seq_start + 1,
                },
                alice,
            )
            data_after = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(int(data_after["OwnerCount"]), 1)
            self.assertEqual(
                str(rpc.account_info(dst.classic_address)["account_data"]["Balance"]),
                "25000000",
            )
