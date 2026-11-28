"""Tier 2 FA-4: Ledger Merkle State (SHAMap, LWR\\0) & Invariants Negative/Boundary Cases (5 tests)."""

from __future__ import annotations

from harness.codec import MAX_XRP_DROPS, RawFieldBytes, encode_raw_iou_amount, sign_tx_single
from harness.crypto import compute_ledger_header_hash, decode_account_id, ledger_header_from_rpc
from tests._base import (
    E2ELiveTestCase,
    account_seq,
    assert_rpc_error,
    assert_tx_rejected,
    current_validated_seq,
    e2e_test,
    fund_account,
    make_account,
    submit_tx,
)

TIER = 2
FEATURE_AREA = "FA-4"


@e2e_test(tier=2, area="FA-4")
class TestTier2FA4LedgerInvariants(E2ELiveTestCase):
    def test_tec_no_dst_insuf_xrp_fee_burn_rollback_and_drops_conservation(self) -> None:
        alice = make_account()
        ghost = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=50_000_000)

            seq_a = current_validated_seq(rpc)
            lgr_a = rpc.ledger(ledger_index=seq_a)["ledger"]
            coins_a = int(lgr_a["total_coins"])
            alice_before = rpc.account_info(alice.classic_address, ledger_index=seq_a)["account_data"]

            vtx, _ = submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": ghost.classic_address,
                    "Amount": "9999999",  # < 10_000_000 ReserveBase
                    "Fee": "15",
                    "Sequence": int(alice_before["Sequence"]),
                },
                alice,
                expected_result="tecNO_DST_INSUF_XRP",
                wait_validated=True,
            )
            lgr_b_seq = int(vtx["ledger_index"])
            lres_b = rpc.ledger(ledger_index=lgr_b_seq)
            lgr_b = lres_b["ledger"]
            coins_b = int(lgr_b["total_coins"])

            self.assertEqual(coins_a - coins_b, 15)
            assert_rpc_error(
                self,
                rpc.account_info(ghost.classic_address, raise_on_error=False),
                {"actNotFound"},
                {19},
            )
            alice_after = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(int(alice_after["Balance"]), int(alice_before["Balance"]) - 15)
            self.assertEqual(int(alice_after["Sequence"]), int(alice_before["Sequence"]) + 1)

            hdr = ledger_header_from_rpc(lgr_b)
            expected_hash = compute_ledger_header_hash(hdr).hex().upper()
            reported_hash = str(lgr_b.get("ledger_hash") or lres_b.get("ledger_hash") or "").upper()
            self.assertEqual(reported_hash, expected_hash)

    def test_reserve_floor_tec_insuf_reserve_offer_and_line(self) -> None:
        gw = make_account()
        bob = make_account()
        carol = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, gw.classic_address, drops=100_000_000)
            # 11.5 XRP < 12 XRP required for 1st owned object (Offer)
            fund_account(rpc, bob.classic_address, drops=11_500_000)
            # 15.0 XRP: enough for 2 free-tier trustlines (OwnerCount < 2 bypass in TrustSet),
            # but < 16 XRP required for 3rd owned object (OwnerCount >= 2)
            fund_account(rpc, carol.classic_address, drops=15_000_000)

            # (A) OfferCreate has no <2 shortcut -> tecINSUF_RESERVE_OFFER (123)
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": bob.classic_address,
                    "TakerPays": {"currency": "USD", "issuer": gw.classic_address, "value": "10"},
                    "TakerGets": "1000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, bob.classic_address),
                },
                bob,
                expected_result="tecINSUF_RESERVE_OFFER",
                wait_validated=True,
            )
            bob_data = rpc.account_info(bob.classic_address)["account_data"]
            self.assertEqual(int(bob_data["OwnerCount"]), 0)
            self.assertEqual(int(bob_data["Balance"]), 11_499_990)

            # (B) Bring carol to OwnerCount == 2 via 2 free-tier trustlines, then 3rd fails reserve
            for cur in ("USD", "EUR"):
                submit_tx(
                    rpc,
                    {
                        "TransactionType": "TrustSet",
                        "Account": carol.classic_address,
                        "LimitAmount": {"currency": cur, "issuer": gw.classic_address, "value": "100"},
                        "Fee": "10",
                        "Sequence": account_seq(rpc, carol.classic_address),
                    },
                    carol,
                    expected_result="tesSUCCESS",
                )
            self.assertEqual(int(rpc.account_info(carol.classic_address)["account_data"]["OwnerCount"]), 2)

            submit_tx(
                rpc,
                {
                    "TransactionType": "TrustSet",
                    "Account": carol.classic_address,
                    "LimitAmount": {"currency": "GBP", "issuer": gw.classic_address, "value": "100"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, carol.classic_address),
                },
                carol,
                expected_result="tecNO_LINE_INSUF_RESERVE",
                wait_validated=True,
            )
            self.assertEqual(int(rpc.account_info(carol.classic_address)["account_data"]["OwnerCount"]), 2)

            # (C) Gateway opens AUD line to carol first; carol then modifying reserve on existing line
            # with OwnerCount >= 2 and < 16 XRP returns tecINSUF_RESERVE_LINE (122)
            submit_tx(
                rpc,
                {
                    "TransactionType": "TrustSet",
                    "Account": gw.classic_address,
                    "LimitAmount": {"currency": "AUD", "issuer": carol.classic_address, "value": "100"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, gw.classic_address),
                },
                gw,
                expected_result="tesSUCCESS",
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "TrustSet",
                    "Account": carol.classic_address,
                    "LimitAmount": {"currency": "AUD", "issuer": gw.classic_address, "value": "50"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, carol.classic_address),
                },
                carol,
                expected_result="tecINSUF_RESERVE_LINE",
                wait_validated=True,
            )
            self.assertEqual(int(rpc.account_info(carol.classic_address)["account_data"]["OwnerCount"]), 2)

    def test_zero_and_negative_xrp_transfer_tem_bad_amount(self) -> None:
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=50_000_000)

            before = rpc.account_info(alice.classic_address)["account_data"]
            seq = int(before["Sequence"])
            bad_amounts: list[object] = [
                "0",
                RawFieldBytes((100).to_bytes(8, "big")),  # negative 100 drops (sign bit 0x40 clear)
                RawFieldBytes(((1 << 62) | (MAX_XRP_DROPS + 1)).to_bytes(8, "big")),  # > 10^17 drops
            ]
            for amt in bad_amounts:
                _, blob, _ = sign_tx_single(
                    {
                        "TransactionType": "Payment",
                        "Account": alice.classic_address,
                        "Destination": bob.classic_address,
                        "Amount": amt,
                        "Fee": "10",
                        "Sequence": seq,
                    },
                    alice,
                )
                res = rpc.submit(blob, raise_on_error=False)
                assert_tx_rejected(
                    self,
                    res,
                    engine_results={"temBAD_AMOUNT", "temMALFORMED", "temINVALID"},
                    rpc_errors={"invalidTransaction"},
                )

            after = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(str(after["Balance"]), str(before["Balance"]))
            self.assertEqual(int(after["Sequence"]), seq)

    def test_stale_future_sequence_and_expired_last_ledger_sequence(self) -> None:
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            fund_account(rpc, bob.classic_address, drops=20_000_000)

            seq0 = account_seq(rpc, alice.classic_address)
            seq1 = seq0 + 1

            # Advance alice.Sequence from seq0 to seq1
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": seq0,
                },
                alice,
            )
            self.assertEqual(account_seq(rpc, alice.classic_address), seq1)
            bob_bal_before = str(rpc.account_info(bob.classic_address)["account_data"]["Balance"])

            # (A) Stale sequence (seq0 < seq1) -> tefPAST_SEQ (-190)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": seq0,
                },
                alice,
                expected_result="tefPAST_SEQ",
                wait_validated=False,
            )

            # (B) Future sequence (seq1 + 8 > seq1) -> terPRE_SEQ (-92)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": seq1 + 8,
                },
                alice,
                expected_result="terPRE_SEQ",
                wait_validated=False,
            )

            # (C) Expired LastLedgerSequence -> tefMAX_LEDGER (-187)
            cur_seq = current_validated_seq(rpc)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": seq1,
                    "LastLedgerSequence": max(1, cur_seq - 1),
                },
                alice,
                expected_result="tefMAX_LEDGER",
                wait_validated=False,
            )

            self.assertEqual(account_seq(rpc, alice.classic_address), seq1)
            self.assertEqual(
                str(rpc.account_info(bob.classic_address)["account_data"]["Balance"]),
                bob_bal_before,
            )

    def test_account_root_non_deletion_and_no_xrp_trustline_invariants(self) -> None:
        gw = make_account()
        dave = make_account()
        ghost = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, gw.classic_address, drops=50_000_000)
            fund_account(rpc, dave.classic_address, drops=10_000_020)

            gw20 = decode_account_id(gw.classic_address)
            dave_seq = account_seq(rpc, dave.classic_address)
            val64 = (1 << 63) | (1 << 62) | (97 << 54) | (10**15)

            # (A) Disallow zero-currency or "XRP"-currency trustlines
            for bad_cur20 in (b"\x00" * 20, b"\x00" * 12 + b"XRP" + b"\x00" * 5):
                raw_limit = encode_raw_iou_amount(val64, bad_cur20, gw20)
                _, blob, _ = sign_tx_single(
                    {
                        "TransactionType": "TrustSet",
                        "Account": dave.classic_address,
                        "LimitAmount": RawFieldBytes(raw_limit),
                        "Fee": "10",
                        "Sequence": dave_seq,
                    },
                    dave,
                )
                res = rpc.submit(blob, raise_on_error=False)
                assert_tx_rejected(
                    self,
                    res,
                    engine_results={"temBAD_LIMIT", "temBAD_CURRENCY", "temBAD_AMOUNT", "temMALFORMED"},
                    rpc_errors={"invalidTransaction"},
                )

            self.assertEqual(int(rpc.account_info(dave.classic_address)["account_data"]["OwnerCount"]), 0)

            # (B) Spend entire 10_000_020 balance as Fee on a tecNO_DST_INSUF_XRP tx -> AccountRoot must remain at Balance=="0"
            coins_before = int(
                rpc.ledger(ledger_index="validated")["ledger"]["total_coins"]
            )
            vtx, _ = submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": dave.classic_address,
                    "Destination": ghost.classic_address,
                    "Amount": "1",
                    "Fee": "10000020",
                    "Sequence": dave_seq,
                },
                dave,
                expected_result="tecNO_DST_INSUF_XRP",
                wait_validated=True,
            )
            dave_after = rpc.account_info(dave.classic_address)["account_data"]
            self.assertEqual(str(dave_after["Balance"]), "0")
            self.assertEqual(int(dave_after["Sequence"]), dave_seq + 1)
            coins_after = int(
                rpc.ledger(ledger_index=vtx["ledger_index"])["ledger"]["total_coins"]
            )
            self.assertEqual(coins_before - coins_after, 10_000_020)
