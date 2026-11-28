"""Tier 2 FA-3: Canonical Binary Codec, STAmount & RPC Queries Negative/Boundary Cases (5 tests)."""

from __future__ import annotations

import http.client
import json
import urllib.parse

from harness.codec import (
    RawFieldBytes,
    encode_raw_iou_amount,
    sign_tx_single,
)
from harness.crypto import (
    KeyType,
    corrupt_base58check,
    decode_account_id,
    derive_node_keypair,
)
from tests._base import (
    E2ELiveTestCase,
    GENESIS_ADDRESS,
    account_seq,
    assert_rpc_error,
    assert_tx_rejected,
    e2e_test,
    fund_account,
    make_account,
)

TIER = 2
FEATURE_AREA = "FA-3"


@e2e_test(tier=2, area="FA-3")
class TestTier2FA3CodecQueries(E2ELiveTestCase):
    def test_malformed_vl_length_and_truncated_tx_blob(self) -> None:
        alice = make_account()
        bob = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            seq = account_seq(rpc, alice.classic_address)
            _, valid_blob, _ = sign_tx_single(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "10000000",
                    "Fee": "10",
                    "Sequence": seq,
                },
                alice,
            )

            # (A) Truncated tx_blob
            res_trunc = rpc.submit(valid_blob[:-6], raise_on_error=False)
            assert_tx_rejected(
                self,
                res_trunc,
                engine_results={"temMALFORMED", "temINVALID"},
                rpc_errors={"invalidTransaction", "invalidParams"},
            )

            # (B) Malformed Domain VL prefixes (0xFF reserved VL prefix; 0xF0FF claims 12480 bytes with 5 present)
            for bad_vl in (b"\xFF\x00\x00\x01", b"\xF0\xFFABCDE"):
                _, bad_vl_blob, _ = sign_tx_single(
                    {
                        "TransactionType": "AccountSet",
                        "Account": alice.classic_address,
                        "Domain": RawFieldBytes(bad_vl),
                        "Fee": "10",
                        "Sequence": seq,
                    },
                    alice,
                )
                res_vl = rpc.submit(bad_vl_blob, raise_on_error=False)
                assert_tx_rejected(
                    self,
                    res_vl,
                    engine_results={"temMALFORMED", "temINVALID"},
                    rpc_errors={"invalidTransaction", "invalidParams"},
                )

            # (C) Empty and non-hex tx_blob strings
            for bad_hex in ("", "ZZZZ"):
                res_hex = rpc.submit(bad_hex, raise_on_error=False)
                assert_rpc_error(self, res_hex, {"invalidParams", "invalidTransaction"})

            # Node remains healthy
            self.assertEqual(rpc.server_info()["status"], "success")
            self.assertEqual(account_seq(rpc, alice.classic_address), seq)

    def test_xrp_as_iou_currency_and_noncanonical_stamount(self) -> None:
        alice = make_account()
        gw = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            fund_account(rpc, gw.classic_address, drops=50_000_000)

            seq = account_seq(rpc, alice.classic_address)
            gw20 = decode_account_id(gw.classic_address)
            usd20 = b"\x00" * 12 + b"USD" + b"\x00" * 5
            xrp20 = b"\x00" * 12 + b"XRP" + b"\x00" * 5

            malformed_amounts = [
                # (A) "XRP" as 20-byte IOU currency
                encode_raw_iou_amount((1 << 63) | (1 << 62) | (97 << 54) | (10**15), xrp20, gw20),
                # (B) Non-canonical IOU mantissa 1 (< 10^15)
                encode_raw_iou_amount((1 << 63) | (1 << 62) | (97 << 54) | 1, usd20, gw20),
                # (C) Non-canonical zero IOU (pos bit set with zero mantissa: 0xC000...)
                encode_raw_iou_amount(0xC000000000000000, usd20, gw20),
                # (D) Negative zero XRP (0x0000000000000000)
                b"\x00" * 8,
            ]
            for raw_amt in malformed_amounts:
                _, blob, _ = sign_tx_single(
                    {
                        "TransactionType": "Payment",
                        "Account": alice.classic_address,
                        "Destination": gw.classic_address,
                        "Amount": RawFieldBytes(raw_amt),
                        "Fee": "10",
                        "Sequence": seq,
                    },
                    alice,
                )
                res = rpc.submit(blob, raise_on_error=False)
                assert_tx_rejected(
                    self,
                    res,
                    engine_results={"temBAD_CURRENCY", "temBAD_AMOUNT", "temMALFORMED", "temINVALID"},
                    rpc_errors={"invalidTransaction", "invalidParams"},
                )

            self.assertEqual(account_seq(rpc, alice.classic_address), seq)

    def test_unknown_rpc_method_and_missing_params(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()

            res_unk = rpc.call("nonexistent_cmd_xyz", {}, raise_on_error=False)
            assert_rpc_error(self, res_unk, {"unknownCmd"}, {32})

            res_acct_empty = rpc.call("account_info", {}, raise_on_error=False)
            assert_rpc_error(self, res_acct_empty, {"invalidParams", "actMalformed"}, {31, 35})

            res_sub_empty = rpc.call("submit", {}, raise_on_error=False)
            assert_rpc_error(self, res_sub_empty, {"invalidParams", "invalidTransaction"})

            # Raw HTTP POST omitting "method"
            parsed = urllib.parse.urlparse(rpc.url)
            conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5.0)
            try:
                conn.request(
                    "POST",
                    "/",
                    body=json.dumps({"params": [{}]}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                raw_body = resp.read().decode("utf-8", errors="replace")
            finally:
                conn.close()
            if resp.status == 200:
                envelope = json.loads(raw_body)
                assert_rpc_error(
                    self,
                    envelope.get("result", envelope),
                    {"commandMissing", "invalidParams", "badSyntax"},
                    {1, 31, 47},
                )
            else:
                self.assertGreaterEqual(resp.status, 400)
                self.assertLess(resp.status, 500)

            self.assertEqual(rpc.server_info()["status"], "success")

    def test_account_info_nonexistent_and_malformed_account(self) -> None:
        unfunded = make_account()
        node_pub = derive_node_keypair("node-pub-not-acct", KeyType.SECP256K1).node_public_b58
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()

            res_missing = rpc.account_info(unfunded.classic_address, raise_on_error=False)
            assert_rpc_error(self, res_missing, {"actNotFound"}, {19})

            for bad_acct in (
                corrupt_base58check(GENESIS_ADDRESS),
                "r0BADCHAR0000000000000000",
                "",
                node_pub,
            ):
                res_bad = rpc.account_info(bad_acct, raise_on_error=False)
                assert_rpc_error(self, res_bad, {"actMalformed"}, {35})

    def test_ledger_rpc_nonexistent_and_malformed_index(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()

            res_future = rpc.ledger(ledger_index=99999999, raise_on_error=False)
            assert_rpc_error(self, res_future, {"lgrNotFound"}, {21})

            res_hash = rpc.ledger(ledger_hash="DEADBEEF" * 8, raise_on_error=False)
            assert_rpc_error(self, res_hash, {"lgrNotFound"}, {21})

            for bad_idx in ("bad_shortcut", -1):
                res_bad = rpc.ledger(ledger_index=bad_idx, raise_on_error=False)
                assert_rpc_error(self, res_bad, {"lgrIdxMalformed", "invalidParams"}, {31, 58})
