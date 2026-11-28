"""Tier 2 FA-6: Trustlines, DEX Orderbook (OfferCreate/Cancel) & Escrow Negative/Boundary Cases (6 tests)."""

from __future__ import annotations

from harness.codec import (
    ASF_DEFAULT_RIPPLE,
    ASF_GLOBAL_FREEZE,
    TF_CLEAR_FREEZE,
    TF_FILL_OR_KILL,
    TF_IMMEDIATE_OR_CANCEL,
    TF_SET_FREEZE,
)
from tests._base import (
    ESCROW_CB1,
    ESCROW_FB1,
    ESCROW_FB2,
    E2ELiveTestCase,
    account_seq,
    e2e_test,
    fund_account,
    make_account,
    submit_tx,
)

TIER = 2
FEATURE_AREA = "FA-6"


@e2e_test(tier=2, area="FA-6")
class TestTier2FA6DexEscrow(E2ELiveTestCase):
    def test_trust_set_negative_limit_self_trustline_and_missing_issuer(self) -> None:
        alice = make_account()
        gw = make_account()
        ghost = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            fund_account(rpc, gw.classic_address, drops=100_000_000)

            seq = account_seq(rpc, alice.classic_address)
            # (A) Negative LimitAmount -> temBAD_LIMIT (-293)
            submit_tx(
                rpc,
                {
                    "TransactionType": "TrustSet",
                    "Account": alice.classic_address,
                    "LimitAmount": {"currency": "USD", "issuer": gw.classic_address, "value": "-100"},
                    "Fee": "10",
                    "Sequence": seq,
                },
                alice,
                expected_result="temBAD_LIMIT",
                wait_validated=False,
            )

            # (B) Self-trustline -> temDST_IS_SRC (-279)
            submit_tx(
                rpc,
                {
                    "TransactionType": "TrustSet",
                    "Account": alice.classic_address,
                    "LimitAmount": {"currency": "USD", "issuer": alice.classic_address, "value": "1000"},
                    "Fee": "10",
                    "Sequence": seq,
                },
                alice,
                expected_result="temDST_IS_SRC",
                wait_validated=False,
            )

            # (C) Non-existent issuer -> tecNO_DST (124)
            submit_tx(
                rpc,
                {
                    "TransactionType": "TrustSet",
                    "Account": alice.classic_address,
                    "LimitAmount": {"currency": "USD", "issuer": ghost.classic_address, "value": "100"},
                    "Fee": "10",
                    "Sequence": seq,
                },
                alice,
                expected_result="tecNO_DST",
                wait_validated=True,
            )
            self.assertEqual(int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 0)

    def test_frozen_trustline_and_global_freeze_payment_rejected(self) -> None:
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
                        "LimitAmount": {"currency": "USD", "issuer": gw.classic_address, "value": "1000"},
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

            # (A) Individual freeze on u1's line blocks u1 -> u2 IOU payment (tecPATH_DRY)
            submit_tx(
                rpc,
                {
                    "TransactionType": "TrustSet",
                    "Account": gw.classic_address,
                    "LimitAmount": {"currency": "USD", "issuer": u1.classic_address, "value": "0"},
                    "Flags": TF_SET_FREEZE,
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
                expected_result="tecPATH_DRY",
                wait_validated=True,
            )

            # (B) Clear individual freeze, enable ASF_GLOBAL_FREEZE -> u1 -> u2 still tecPATH_DRY
            submit_tx(
                rpc,
                {
                    "TransactionType": "TrustSet",
                    "Account": gw.classic_address,
                    "LimitAmount": {"currency": "USD", "issuer": u1.classic_address, "value": "0"},
                    "Flags": TF_CLEAR_FREEZE,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, gw.classic_address),
                },
                gw,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "AccountSet",
                    "Account": gw.classic_address,
                    "SetFlag": ASF_GLOBAL_FREEZE,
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
                expected_result="tecPATH_DRY",
                wait_validated=True,
            )

            # (C) Clear ASF_GLOBAL_FREEZE -> u1 -> u2 succeeds
            submit_tx(
                rpc,
                {
                    "TransactionType": "AccountSet",
                    "Account": gw.classic_address,
                    "ClearFlag": ASF_GLOBAL_FREEZE,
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
                expected_result="tesSUCCESS",
            )

    def test_offer_create_bad_amounts_flags_and_fill_or_kill_unmet(self) -> None:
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
                        "LimitAmount": {"currency": "USD", "issuer": gw.classic_address, "value": "1000"},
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
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "50"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, gw.classic_address),
                },
                gw,
            )

            u2_seq = account_seq(rpc, u2.classic_address)
            # (A) Zero and negative OfferCreate amounts -> temBAD_OFFER (-292)
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": u2.classic_address,
                    "TakerPays": "0",
                    "TakerGets": {"currency": "USD", "issuer": gw.classic_address, "value": "10"},
                    "Fee": "10",
                    "Sequence": u2_seq,
                },
                u2,
                expected_result="temBAD_OFFER",
                wait_validated=False,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": u2.classic_address,
                    "TakerPays": "10000000",
                    "TakerGets": {"currency": "USD", "issuer": gw.classic_address, "value": "-5"},
                    "Fee": "10",
                    "Sequence": u2_seq,
                },
                u2,
                expected_result="temBAD_OFFER",
                wait_validated=False,
            )

            # (B) Conflicting TF_IMMEDIATE_OR_CANCEL | TF_FILL_OR_KILL -> temINVALID_FLAG (-276)
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": u2.classic_address,
                    "TakerPays": {"currency": "USD", "issuer": gw.classic_address, "value": "10"},
                    "TakerGets": "10000000",
                    "Flags": TF_IMMEDIATE_OR_CANCEL | TF_FILL_OR_KILL,
                    "Fee": "10",
                    "Sequence": u2_seq,
                },
                u2,
                expected_result="temINVALID_FLAG",
                wait_validated=False,
            )

            # (C) Resting offer has only 50 USD; unmet TF_FILL_OR_KILL for 100 USD -> tecKILLED (150)
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": u1.classic_address,
                    "TakerPays": "50000000",
                    "TakerGets": {"currency": "USD", "issuer": gw.classic_address, "value": "50"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u1.classic_address),
                },
                u1,
            )
            u1_owners_before = int(rpc.account_info(u1.classic_address)["account_data"]["OwnerCount"])
            u2_bal_before = int(rpc.account_info(u2.classic_address)["account_data"]["Balance"])
            u2_owners_before = int(rpc.account_info(u2.classic_address)["account_data"]["OwnerCount"])

            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": u2.classic_address,
                    "TakerPays": {"currency": "USD", "issuer": gw.classic_address, "value": "100"},
                    "TakerGets": "100000000",
                    "Flags": TF_FILL_OR_KILL,
                    "Fee": "10",
                    "Sequence": u2_seq,
                },
                u2,
                expected_result="tecKILLED",
                wait_validated=True,
            )
            self.assertEqual(int(rpc.account_info(u2.classic_address)["account_data"]["OwnerCount"]), u2_owners_before)
            self.assertEqual(int(rpc.account_info(u2.classic_address)["account_data"]["Balance"]), u2_bal_before - 10)
            self.assertEqual(int(rpc.account_info(u1.classic_address)["account_data"]["OwnerCount"]), u1_owners_before)

    def test_offer_cancel_nonexistent_future_and_foreign_offer(self) -> None:
        gw = make_account()
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            for acct in (gw, alice, bob):
                fund_account(rpc, acct.classic_address, drops=100_000_000)

            # Bob creates offer at Sequence = 1
            bob_offer_seq = account_seq(rpc, bob.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": bob.classic_address,
                    "TakerPays": {"currency": "USD", "issuer": gw.classic_address, "value": "10"},
                    "TakerGets": "10000000",
                    "Fee": "10",
                    "Sequence": bob_offer_seq,
                },
                bob,
            )
            self.assertEqual(int(rpc.account_info(bob.classic_address)["account_data"]["OwnerCount"]), 1)

            # Advance alice strictly past bob_offer_seq with no-op AccountSet(s) so alice has no offer at bob_offer_seq
            while account_seq(rpc, alice.classic_address) <= bob_offer_seq:
                submit_tx(
                    rpc,
                    {
                        "TransactionType": "AccountSet",
                        "Account": alice.classic_address,
                        "Fee": "10",
                        "Sequence": account_seq(rpc, alice.classic_address),
                    },
                    alice,
                )
            alice_offer_seq = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": alice.classic_address,
                    "TakerPays": {"currency": "USD", "issuer": gw.classic_address, "value": "10"},
                    "TakerGets": "10000000",
                    "Fee": "10",
                    "Sequence": alice_offer_seq,
                },
                alice,
            )
            self.assertEqual(int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 1)

            # (A) OfferSequence == 0 or >= alice.Sequence -> temBAD_SEQUENCE (-283)
            cur_seq = account_seq(rpc, alice.classic_address)
            for bad_seq in (0, cur_seq):
                submit_tx(
                    rpc,
                    {
                        "TransactionType": "OfferCancel",
                        "Account": alice.classic_address,
                        "OfferSequence": bad_seq,
                        "Fee": "10",
                        "Sequence": cur_seq,
                    },
                    alice,
                    expected_result="temBAD_SEQUENCE",
                    wait_validated=False,
                )

            # (B) Cancelling bob_offer_seq from alice cannot touch Bob's offer
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCancel",
                    "Account": alice.classic_address,
                    "OfferSequence": bob_offer_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(int(rpc.account_info(bob.classic_address)["account_data"]["OwnerCount"]), 1)
            self.assertEqual(int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 1)

            # (C) Cancelling own offer twice is idempotent tesSUCCESS
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCancel",
                    "Account": alice.classic_address,
                    "OfferSequence": alice_offer_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 0)
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCancel",
                    "Account": alice.classic_address,
                    "OfferSequence": alice_offer_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 0)

    def test_escrow_create_invalid_times_and_finish_early_or_wrong_fulfillment(self) -> None:
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            fund_account(rpc, bob.classic_address, drops=20_000_000)

            cur_close = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))
            seq = account_seq(rpc, alice.classic_address)

            # (A) Neither FinishAfter/CancelAfter/Condition -> temBAD_EXPIRATION (-296)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "10000000",
                    "Fee": "10",
                    "Sequence": seq,
                },
                alice,
                expected_result="temBAD_EXPIRATION",
                wait_validated=False,
            )
            # CancelAfter <= FinishAfter -> temBAD_EXPIRATION (-296)
            for ca in (cur_close + 20, cur_close + 10):
                submit_tx(
                    rpc,
                    {
                        "TransactionType": "EscrowCreate",
                        "Account": alice.classic_address,
                        "Destination": bob.classic_address,
                        "Amount": "10000000",
                        "FinishAfter": cur_close + 20,
                        "CancelAfter": ca,
                        "Fee": "10",
                        "Sequence": seq,
                    },
                    alice,
                    expected_result="temBAD_EXPIRATION",
                    wait_validated=False,
                )

            # (B) CancelAfter without FinishAfter or Condition -> temMALFORMED (-299)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "10000000",
                    "CancelAfter": cur_close + 120,
                    "Fee": "10",
                    "Sequence": seq,
                },
                alice,
                expected_result="temMALFORMED",
                wait_validated=False,
            )

            # (C) Create time-locked escrow far in future, immediate EscrowFinish -> tecNO_PERMISSION (139)
            escrow_time_seq = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "10000000",
                    "FinishAfter": cur_close + 120,
                    "CancelAfter": cur_close + 240,
                    "Fee": "10",
                    "Sequence": escrow_time_seq,
                },
                alice,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowFinish",
                    "Account": bob.classic_address,
                    "Owner": alice.classic_address,
                    "OfferSequence": escrow_time_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, bob.classic_address),
                },
                bob,
                expected_result="tecNO_PERMISSION",
                wait_validated=True,
            )
            self.assertEqual(int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 1)

            # (D) Conditioned escrow: wrong Fulfillment -> tecCRYPTOCONDITION_ERROR (146); valid -> tesSUCCESS
            escrow_cond_seq = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "15000000",
                    "Condition": ESCROW_CB1,
                    "CancelAfter": cur_close + 240,
                    "Fee": "10",
                    "Sequence": escrow_cond_seq,
                },
                alice,
            )
            # Supply Fee >= 500 drops per EscrowFinish::calculateBaseFee(10 * (33 + len//16))
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowFinish",
                    "Account": bob.classic_address,
                    "Owner": alice.classic_address,
                    "OfferSequence": escrow_cond_seq,
                    "Condition": ESCROW_CB1,
                    "Fulfillment": ESCROW_FB2,
                    "Fee": "500",
                    "Sequence": account_seq(rpc, bob.classic_address),
                },
                bob,
                expected_result="tecCRYPTOCONDITION_ERROR",
                wait_validated=True,
            )
            bob_bal_before = int(rpc.account_info(bob.classic_address)["account_data"]["Balance"])
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowFinish",
                    "Account": bob.classic_address,
                    "Owner": alice.classic_address,
                    "OfferSequence": escrow_cond_seq,
                    "Condition": ESCROW_CB1,
                    "Fulfillment": ESCROW_FB1,
                    "Fee": "500",
                    "Sequence": account_seq(rpc, bob.classic_address),
                },
                bob,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(
                int(rpc.account_info(bob.classic_address)["account_data"]["Balance"]),
                bob_bal_before + 15_000_000 - 500,
            )
            self.assertEqual(int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 1)

    def test_escrow_cancel_before_cancel_after_and_missing_cancel_after(self) -> None:
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            fund_account(rpc, bob.classic_address, drops=20_000_000)

            cur_close = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))

            # (A) Cancel before CancelAfter -> tecNO_PERMISSION (139)
            esc_a_seq = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "10000000",
                    "FinishAfter": cur_close + 60,
                    "CancelAfter": cur_close + 120,
                    "Fee": "10",
                    "Sequence": esc_a_seq,
                },
                alice,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCancel",
                    "Account": alice.classic_address,
                    "Owner": alice.classic_address,
                    "OfferSequence": esc_a_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="tecNO_PERMISSION",
                wait_validated=True,
            )

            # (B) Escrow without CancelAfter -> EscrowCancel returns tecNO_PERMISSION (139)
            esc_b_seq = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "10000000",
                    "FinishAfter": cur_close + 60,
                    "Fee": "10",
                    "Sequence": esc_b_seq,
                },
                alice,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCancel",
                    "Account": alice.classic_address,
                    "Owner": alice.classic_address,
                    "OfferSequence": esc_b_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="tecNO_PERMISSION",
                wait_validated=True,
            )
            self.assertEqual(int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 2)

            # (C) Non-existent escrow -> tecNO_TARGET (138)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCancel",
                    "Account": alice.classic_address,
                    "Owner": alice.classic_address,
                    "OfferSequence": 1,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="tecNO_TARGET",
                wait_validated=True,
            )
