"""Tier 1 FA-3: Canonical Binary Codec, STAmount & RPC State Queries (5 tests)."""

from __future__ import annotations

from harness.codec import ASF_DEFAULT_RIPPLE, decode_amount, encode_amount
from harness.crypto import Keylet, decode_account_id
from tests._base import (
    E2ELiveTestCase,
    account_seq,
    e2e_test,
    fund_account,
    make_account,
    submit_tx,
)

TIER = 1
FEATURE_AREA = "FA-3"


@e2e_test(tier=1, area="FA-3")
class TestTier1FA3CodecQueries(E2ELiveTestCase):
    def test_extended_sfield_headers_and_starray_memos_roundtrip(self) -> None:
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            lgr_seq = int(rpc.ledger(ledger_index="validated")["ledger"]["ledger_index"])

            memo_type = b"text/plain".hex().upper()
            memo_data = b"xrpl-rs-e2e-memo".hex().upper()
            memo_fmt = b"utf-8".hex().upper()
            tx = {
                "TransactionType": "Payment",
                "Account": alice.classic_address,
                "Destination": bob.classic_address,
                "Amount": "20000000",
                "Fee": "10",
                "Sequence": account_seq(rpc, alice.classic_address),
                "DestinationTag": 424242,
                "LastLedgerSequence": lgr_seq + 20,
                "Memos": [
                    {
                        "Memo": {
                            "MemoType": memo_type,
                            "MemoData": memo_data,
                            "MemoFormat": memo_fmt,
                        }
                    }
                ],
            }
            vtx, _ = submit_tx(rpc, tx, alice, expected_result="tesSUCCESS")
            tx_body = vtx.get("tx") or vtx.get("tx_json") or vtx
            self.assertEqual(int(tx_body["DestinationTag"]), 424242)
            self.assertEqual(int(tx_body["LastLedgerSequence"]), lgr_seq + 20)
            memos = tx_body["Memos"]
            self.assertEqual(len(memos), 1)
            self.assertEqual(memos[0]["Memo"]["MemoType"].upper(), memo_type)
            self.assertEqual(memos[0]["Memo"]["MemoData"].upper(), memo_data)
            self.assertEqual(memos[0]["Memo"]["MemoFormat"].upper(), memo_fmt)

    def test_vl_prefix_1byte_and_2byte_boundary_domain(self) -> None:
        alice = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            dom192 = (b"a" * 192).hex().upper()
            submit_tx(
                rpc,
                {
                    "TransactionType": "AccountSet",
                    "Account": alice.classic_address,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                    "Domain": dom192,
                },
                alice,
            )
            self.assertEqual(
                rpc.account_info(alice.classic_address)["account_data"]["Domain"].upper(),
                dom192,
            )

            dom193 = (b"b" * 193).hex().upper()
            submit_tx(
                rpc,
                {
                    "TransactionType": "AccountSet",
                    "Account": alice.classic_address,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                    "Domain": dom193,
                },
                alice,
            )
            self.assertEqual(
                rpc.account_info(alice.classic_address)["account_data"]["Domain"].upper(),
                dom193,
            )

    def test_stamount_xrp_zero_and_precision_drops(self) -> None:
        self.assertEqual(encode_amount(0).hex().upper(), "4000000000000000")
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=200_000_000)
            fund_account(rpc, bob.classic_address, drops=20_000_000)

            # 1 drop + 123456789 drops precision
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "1",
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
                    "Destination": bob.classic_address,
                    "Amount": "123456789",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            bob_bal = int(rpc.account_info(bob.classic_address)["account_data"]["Balance"])
            alice_bal = int(rpc.account_info(alice.classic_address)["account_data"]["Balance"])
            self.assertEqual(bob_bal, 20_000_000 + 1 + 123_456_789)
            self.assertEqual(alice_bal, 200_000_000 - 1 - 123_456_789 - 20)

    def test_stamount_iou_canonical_mantissa_exponent(self) -> None:
        gw = make_account()
        u1 = make_account()
        iou_limit = {"value": "1000.5", "currency": "USD", "issuer": gw.classic_address}
        raw_limit = encode_amount(iou_limit)
        decoded_limit, _ = decode_amount(raw_limit)
        self.assertEqual(decoded_limit["value"], "1000.5")

        iou_amt = {
            "value": "0.0001234567890123",
            "currency": "USD",
            "issuer": gw.classic_address,
        }
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, gw.classic_address, drops=100_000_000)
            fund_account(rpc, u1.classic_address, drops=100_000_000)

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
            submit_tx(
                rpc,
                {
                    "TransactionType": "TrustSet",
                    "Account": u1.classic_address,
                    "LimitAmount": iou_limit,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u1.classic_address),
                },
                u1,
            )
            vtx, _ = submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": gw.classic_address,
                    "Destination": u1.classic_address,
                    "Amount": iou_amt,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, gw.classic_address),
                },
                gw,
            )
            tx_body = vtx.get("tx") or vtx.get("tx_json") or vtx
            self.assertEqual(tx_body["Amount"]["value"], "0.0001234567890123")
            self.assertEqual(tx_body["Amount"]["currency"], "USD")

    def test_keylet_account_index_matches_account_info(self) -> None:
        acct = make_account()
        expected_index = Keylet.account(decode_account_id(acct.classic_address)).hex().upper()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, acct.classic_address, drops=50_000_000)
            acct_data = rpc.account_info(acct.classic_address)["account_data"]
            self.assertEqual(acct_data["Account"], acct.classic_address)
            self.assertEqual(acct_data["LedgerEntryType"], "AccountRoot")
            if "index" in acct_data:
                self.assertEqual(str(acct_data["index"]).upper(), expected_index)
