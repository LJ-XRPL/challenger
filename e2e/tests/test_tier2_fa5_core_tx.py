"""Tier 2 FA-5: Core Account, Payment, RegularKey, MultiSign & Ticket Transactors Negative/Boundary Cases (6 tests)."""

from __future__ import annotations

from harness.codec import (
    ASF_DISABLE_MASTER,
    ASF_REQUIRE_DEST,
    TF_OPTIONAL_DEST_TAG,
    TF_REQUIRE_DEST_TAG,
)
from tests._base import (
    E2ELiveTestCase,
    account_seq,
    e2e_test,
    fund_account,
    make_account,
    submit_multisig_tx,
    submit_tx,
)

TIER = 2
FEATURE_AREA = "FA-5"


@e2e_test(tier=2, area="FA-5")
class TestTier2FA5CoreTx(E2ELiveTestCase):
    def test_payment_exceeding_spendable_balance_tec_unfunded_payment(self) -> None:
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            # Balance 30_000_000 drops; ReserveBase = 10_000_000 -> spendable = 20_000_000
            fund_account(rpc, alice.classic_address, drops=30_000_000)
            fund_account(rpc, bob.classic_address, drops=20_000_000)

            seq_before = account_seq(rpc, alice.classic_address)
            for over_amt in ("20000001", "50000000"):
                submit_tx(
                    rpc,
                    {
                        "TransactionType": "Payment",
                        "Account": alice.classic_address,
                        "Destination": bob.classic_address,
                        "Amount": over_amt,
                        "Fee": "10",
                        "Sequence": account_seq(rpc, alice.classic_address),
                    },
                    alice,
                    expected_result="tecUNFUNDED_PAYMENT",
                    wait_validated=True,
                )

            alice_after = rpc.account_info(alice.classic_address)["account_data"]
            bob_after = rpc.account_info(bob.classic_address)["account_data"]
            self.assertEqual(int(alice_after["Balance"]), 30_000_000 - 20)
            self.assertEqual(int(alice_after["Sequence"]), seq_before + 2)
            self.assertEqual(str(bob_after["Balance"]), "20000000")

    def test_self_payment_without_paths_tem_redundant(self) -> None:
        alice = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            before = rpc.account_info(alice.classic_address)["account_data"]

            res, _ = submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": alice.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": int(before["Sequence"]),
                },
                alice,
                expected_result="temREDUNDANT",
                wait_validated=False,
            )
            self.assertEqual(res.get("engine_result_code"), -275)
            self.assertIs(res.get("accepted"), False)
            self.assertFalse(bool(res.get("applied", False)))
            after = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(str(after["Balance"]), str(before["Balance"]))
            self.assertEqual(int(after["Sequence"]), int(before["Sequence"]))

    def test_set_regular_key_clearing_and_unauthorized_key_rejection(self) -> None:
        alice = make_account()
        rk1 = make_account()
        rk2 = make_account()
        eve = make_account()
        dst = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            # Set RegularKey = rk1, then clear RegularKey by omitting RegularKey field
            submit_tx(
                rpc,
                {
                    "TransactionType": "SetRegularKey",
                    "Account": alice.classic_address,
                    "RegularKey": rk1.classic_address,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "SetRegularKey",
                    "Account": alice.classic_address,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            self.assertNotIn("RegularKey", rpc.account_info(alice.classic_address)["account_data"])

            # Cleared rk1 must fail tefBAD_AUTH (-196)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "10000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                rk1,
                expected_result="tefBAD_AUTH",
                wait_validated=False,
            )

            # Set RegularKey = rk2 and disable master key
            submit_tx(
                rpc,
                {
                    "TransactionType": "SetRegularKey",
                    "Account": alice.classic_address,
                    "RegularKey": rk2.classic_address,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "AccountSet",
                    "Account": alice.classic_address,
                    "SetFlag": ASF_DISABLE_MASTER,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )

            # Disabled master key -> tefMASTER_DISABLED (-188)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "10000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="tefMASTER_DISABLED",
                wait_validated=False,
            )
            # Unrelated key -> tefBAD_AUTH (-196)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "10000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                eve,
                expected_result="tefBAD_AUTH",
                wait_validated=False,
            )
            # Clearing last remaining RegularKey while master disabled & no SignerList -> tecNO_ALTERNATIVE_KEY (130)
            submit_tx(
                rpc,
                {
                    "TransactionType": "SetRegularKey",
                    "Account": alice.classic_address,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                rk2,
                expected_result="tecNO_ALTERNATIVE_KEY",
                wait_validated=True,
            )
            self.assertEqual(
                rpc.account_info(alice.classic_address)["account_data"].get("RegularKey"),
                rk2.classic_address,
            )

    def test_signer_list_set_quorum_exceeds_weight_and_delete_list(self) -> None:
        alice = make_account()
        s1 = make_account()
        s2 = make_account()
        dst = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            # (A) Quorum > sum(weights) -> temBAD_QUORUM (-271)
            submit_tx(
                rpc,
                {
                    "TransactionType": "SignerListSet",
                    "Account": alice.classic_address,
                    "SignerQuorum": 6,
                    "SignerEntries": [
                        {"SignerEntry": {"Account": s1.classic_address, "SignerWeight": 2}},
                        {"SignerEntry": {"Account": s2.classic_address, "SignerWeight": 3}},
                    ],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="temBAD_QUORUM",
                wait_validated=False,
            )

            # (B) SignerQuorum == 0 with SignerEntries present -> temMALFORMED (-299)
            submit_tx(
                rpc,
                {
                    "TransactionType": "SignerListSet",
                    "Account": alice.classic_address,
                    "SignerQuorum": 0,
                    "SignerEntries": [
                        {"SignerEntry": {"Account": s1.classic_address, "SignerWeight": 1}},
                    ],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="temMALFORMED",
                wait_validated=False,
            )
            self.assertEqual(int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 0)

            # (C) Create valid SignerList (OwnerCount == 1), delete with SignerQuorum=0 (OwnerCount == 0),
            # then verify multisig Payment fails with tefNOT_MULTI_SIGNING (-184)
            submit_tx(
                rpc,
                {
                    "TransactionType": "SignerListSet",
                    "Account": alice.classic_address,
                    "SignerQuorum": 3,
                    "SignerEntries": [
                        {"SignerEntry": {"Account": s1.classic_address, "SignerWeight": 2}},
                        {"SignerEntry": {"Account": s2.classic_address, "SignerWeight": 2}},
                    ],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 1)

            submit_tx(
                rpc,
                {
                    "TransactionType": "SignerListSet",
                    "Account": alice.classic_address,
                    "SignerQuorum": 0,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 0)

            submit_multisig_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "10000000",
                    "Fee": "30",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                [(s1.classic_address, s1), (s2.classic_address, s2)],
                expected_result="tefNOT_MULTI_SIGNING",
                wait_validated=False,
            )

    def test_ticket_create_boundaries_reserve_and_reused_ticket(self) -> None:
        alice = make_account()
        dst = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            # 25_000_000 drops: ReserveBase=10M, ReserveIncrement=2M -> max 7 objects
            fund_account(rpc, alice.classic_address, drops=25_000_000)
            seq_start = account_seq(rpc, alice.classic_address)

            # (A) Out-of-range TicketCount (0 and 251) -> temINVALID_COUNT (-266)
            for bad_cnt in (0, 251):
                submit_tx(
                    rpc,
                    {
                        "TransactionType": "TicketCreate",
                        "Account": alice.classic_address,
                        "TicketCount": bad_cnt,
                        "Fee": "10",
                        "Sequence": seq_start,
                    },
                    alice,
                    expected_result="temINVALID_COUNT",
                    wait_validated=False,
                )

            # (B) TicketCount=8 requires 10M + 8*2M = 26M > 25M -> tecINSUFFICIENT_RESERVE (141)
            submit_tx(
                rpc,
                {
                    "TransactionType": "TicketCreate",
                    "Account": alice.classic_address,
                    "TicketCount": 8,
                    "Fee": "10",
                    "Sequence": seq_start,
                },
                alice,
                expected_result="tecINSUFFICIENT_RESERVE",
                wait_validated=True,
            )
            self.assertEqual(int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 0)

            # (C) Create 1 ticket at seq_s -> ticket is seq_s + 1, acct.Sequence = seq_s + 2
            seq_s = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "TicketCreate",
                    "Account": alice.classic_address,
                    "TicketCount": 1,
                    "Fee": "10",
                    "Sequence": seq_s,
                },
                alice,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(account_seq(rpc, alice.classic_address), seq_s + 2)
            ticket_seq = seq_s + 1

            # Consume ticket_seq once -> tesSUCCESS
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "10000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": ticket_seq,
                },
                alice,
                expected_result="tesSUCCESS",
            )
            # Reuse consumed ticket -> tefNO_TICKET (-180)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": ticket_seq,
                },
                alice,
                expected_result="tefNO_TICKET",
                wait_validated=False,
            )
            # Future uncreated ticket -> terPRE_TICKET (-88)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": seq_s + 99,
                },
                alice,
                expected_result="terPRE_TICKET",
                wait_validated=False,
            )

    def test_account_set_conflicting_invalid_flags_and_transfer_rate(self) -> None:
        alice = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            before = rpc.account_info(alice.classic_address)["account_data"]
            seq = int(before["Sequence"])

            invalid_flag_txs = [
                {
                    "TransactionType": "AccountSet",
                    "Account": alice.classic_address,
                    "SetFlag": ASF_REQUIRE_DEST,
                    "ClearFlag": ASF_REQUIRE_DEST,
                    "Fee": "10",
                    "Sequence": seq,
                },
                {
                    "TransactionType": "AccountSet",
                    "Account": alice.classic_address,
                    "Flags": TF_REQUIRE_DEST_TAG | TF_OPTIONAL_DEST_TAG,
                    "Fee": "10",
                    "Sequence": seq,
                },
                {
                    "TransactionType": "AccountSet",
                    "Account": alice.classic_address,
                    "Flags": 0x00000001,
                    "Fee": "10",
                    "Sequence": seq,
                },
            ]
            for tx in invalid_flag_txs:
                submit_tx(rpc, tx, alice, expected_result="temINVALID_FLAG", wait_validated=False)

            for bad_rate in (999_999_999, 2_000_000_001):
                submit_tx(
                    rpc,
                    {
                        "TransactionType": "AccountSet",
                        "Account": alice.classic_address,
                        "TransferRate": bad_rate,
                        "Fee": "10",
                        "Sequence": seq,
                    },
                    alice,
                    expected_result="temBAD_TRANSFER_RATE",
                    wait_validated=False,
                )

            after = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(int(after["Sequence"]), seq)
            self.assertEqual(int(after["Flags"]), int(before["Flags"]))
