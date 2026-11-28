"""Tier 1 FA-6: Trustlines, DEX Orderbook (OfferCreate/Cancel) & Escrow (6 tests)."""

from __future__ import annotations

from harness.codec import ASF_DEFAULT_RIPPLE
from tests._base import (
    E2ELiveTestCase,
    ESCROW_CB1,
    account_seq,
    e2e_test,
    fund_account,
    make_account,
    submit_tx,
    wait_for_close_time,
)

TIER = 1
FEATURE_AREA = "FA-6"


@e2e_test(tier=1, area="FA-6")
class TestTier1FA6DexEscrow(E2ELiveTestCase):
    def test_trust_set_creates_ripple_state_and_owner_count(self) -> None:
        gw = make_account()
        u1 = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, gw.classic_address, drops=100_000_000)
            fund_account(rpc, u1.classic_address, drops=100_000_000)

            submit_tx(
                rpc,
                {
                    "TransactionType": "TrustSet",
                    "Account": u1.classic_address,
                    "LimitAmount": {
                        "currency": "USD",
                        "issuer": gw.classic_address,
                        "value": "1000",
                    },
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u1.classic_address),
                },
                u1,
            )
            u1_data = rpc.account_info(u1.classic_address)["account_data"]
            self.assertEqual(int(u1_data["OwnerCount"]), 1)

    def test_iou_payment_between_users_via_gateway(self) -> None:
        gw = make_account()
        u1 = make_account()
        u2 = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            for acct in (gw, u1, u2):
                fund_account(rpc, acct.classic_address, drops=100_000_000)

            submit_tx(
                rpc,
                {
                    "TransactionType": "AccountSet",
                    "Account": gw.classic_address,
                    "SetFlag": ASF_DEFAULT_RIPPLE,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, gw.classic_address),
                },
                gw,
            )
            for user in (u1, u2):
                submit_tx(
                    rpc,
                    {
                        "TransactionType": "TrustSet",
                        "Account": user.classic_address,
                        "LimitAmount": {
                            "currency": "USD",
                            "issuer": gw.classic_address,
                            "value": "1000",
                        },
                        "Fee": "10",
                        "Sequence": account_seq(rpc, user.classic_address),
                    },
                    user,
                )

            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": gw.classic_address,
                    "Destination": u1.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "100"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, gw.classic_address),
                },
                gw,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": u1.classic_address,
                    "Destination": u2.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "40"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u1.classic_address),
                },
                u1,
            )
            # U1 now has 60 USD, U2 has 40 USD: verify U2 can send 40 USD back to U1
            # and U1 then holds the full 100 USD again.
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": u2.classic_address,
                    "Destination": u1.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "40"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u2.classic_address),
                },
                u2,
                expected_result="tesSUCCESS",
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": u1.classic_address,
                    "Destination": u2.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "100"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u1.classic_address),
                },
                u1,
                expected_result="tesSUCCESS",
            )

    def test_offer_create_dex_crossing_xrp_for_iou(self) -> None:
        gw = make_account()
        u1 = make_account()
        u2 = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            for acct in (gw, u1, u2):
                fund_account(rpc, acct.classic_address, drops=200_000_000)

            submit_tx(
                rpc,
                {
                    "TransactionType": "AccountSet",
                    "Account": gw.classic_address,
                    "SetFlag": ASF_DEFAULT_RIPPLE,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, gw.classic_address),
                },
                gw,
            )
            for user in (u1, u2):
                submit_tx(
                    rpc,
                    {
                        "TransactionType": "TrustSet",
                        "Account": user.classic_address,
                        "LimitAmount": {
                            "currency": "USD",
                            "issuer": gw.classic_address,
                            "value": "1000",
                        },
                        "Fee": "10",
                        "Sequence": account_seq(rpc, user.classic_address),
                    },
                    user,
                )
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": gw.classic_address,
                    "Destination": u1.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "100"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, gw.classic_address),
                },
                gw,
            )

            u1_xrp_before = int(rpc.account_info(u1.classic_address)["account_data"]["Balance"])
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": u1.classic_address,
                    "TakerPays": "50000000",
                    "TakerGets": {"currency": "USD", "issuer": gw.classic_address, "value": "100"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u1.classic_address),
                },
                u1,
            )
            u2_owners_before = int(
                rpc.account_info(u2.classic_address)["account_data"]["OwnerCount"]
            )
            u2_xrp_before = int(rpc.account_info(u2.classic_address)["account_data"]["Balance"])
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": u2.classic_address,
                    "TakerPays": {"currency": "USD", "issuer": gw.classic_address, "value": "50"},
                    "TakerGets": "25000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u2.classic_address),
                },
                u2,
            )

            u1_xrp_after = int(rpc.account_info(u1.classic_address)["account_data"]["Balance"])
            u2_xrp_after = int(rpc.account_info(u2.classic_address)["account_data"]["Balance"])
            u2_owners_after = int(
                rpc.account_info(u2.classic_address)["account_data"]["OwnerCount"]
            )
            self.assertEqual(u1_xrp_after, u1_xrp_before - 10 + 25_000_000)
            self.assertEqual(u2_xrp_after, u2_xrp_before - 10 - 25_000_000)
            self.assertEqual(u2_owners_after, u2_owners_before)
            # U1 still holds 1 trustline + 1 partially-filled offer (OwnerCount == 2)
            self.assertEqual(
                int(rpc.account_info(u1.classic_address)["account_data"]["OwnerCount"]), 2
            )

    def test_offer_cancel_removes_offer_and_frees_reserve(self) -> None:
        gw = make_account()
        u1 = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, gw.classic_address, drops=100_000_000)
            fund_account(rpc, u1.classic_address, drops=100_000_000)

            offer_seq = account_seq(rpc, u1.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": u1.classic_address,
                    "TakerPays": {"currency": "USD", "issuer": gw.classic_address, "value": "10"},
                    "TakerGets": "10000000",
                    "Fee": "10",
                    "Sequence": offer_seq,
                },
                u1,
            )
            self.assertEqual(
                int(rpc.account_info(u1.classic_address)["account_data"]["OwnerCount"]), 1
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCancel",
                    "Account": u1.classic_address,
                    "OfferSequence": offer_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u1.classic_address),
                },
                u1,
            )
            self.assertEqual(
                int(rpc.account_info(u1.classic_address)["account_data"]["OwnerCount"]), 0
            )

    def test_escrow_create_and_finish_after_releases_xrp(self) -> None:
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            fund_account(rpc, bob.classic_address, drops=20_000_000)

            cur_close = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))
            finish_after = cur_close + 2
            escrow_seq = account_seq(rpc, alice.classic_address)
            alice_bal_before = int(
                rpc.account_info(alice.classic_address)["account_data"]["Balance"]
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "20000000",
                    "FinishAfter": finish_after,
                    "Fee": "10",
                    "Sequence": escrow_seq,
                },
                alice,
            )
            alice_mid = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(int(alice_mid["Balance"]), alice_bal_before - 20_000_010)
            self.assertEqual(int(alice_mid["OwnerCount"]), 1)

            wait_for_close_time(rpc, finish_after, strict=True)

            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowFinish",
                    "Account": bob.classic_address,
                    "Owner": alice.classic_address,
                    "OfferSequence": escrow_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, bob.classic_address),
                },
                bob,
            )
            self.assertEqual(
                int(rpc.account_info(bob.classic_address)["account_data"]["Balance"]),
                20_000_000 + 20_000_000 - 10,
            )
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 0
            )

    def test_escrow_create_and_cancel_after_refunds_sender(self) -> None:
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            fund_account(rpc, bob.classic_address, drops=20_000_000)

            cur_close = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))
            cancel_after = cur_close + 2
            escrow_seq = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "15000000",
                    "Condition": ESCROW_CB1,
                    "CancelAfter": cancel_after,
                    "Fee": "10",
                    "Sequence": escrow_seq,
                },
                alice,
            )
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 1
            )

            wait_for_close_time(rpc, cancel_after, strict=True)

            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCancel",
                    "Account": alice.classic_address,
                    "Owner": alice.classic_address,
                    "OfferSequence": escrow_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["Balance"]),
                100_000_000 - 20,
            )
            self.assertEqual(
                int(rpc.account_info(bob.classic_address)["account_data"]["Balance"]),
                20_000_000,
            )
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 0
            )
