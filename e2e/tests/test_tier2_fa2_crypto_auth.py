"""Tier 2 FA-2: Identity, Base58Check, Keys & Signatures Negative/Boundary Cases (5 tests)."""

from __future__ import annotations

from harness.codec import (
    deserialize_stobject,
    serialize_tx,
    sign_tx_multisign,
    sign_tx_single,
    sign_tx_single_high_s,
)
from harness.crypto import (
    KeyType,
    corrupt_base58check,
    decode_account_id,
    decode_der_sig,
)
from tests._base import (
    E2ELiveTestCase,
    account_seq,
    assert_rpc_error,
    assert_tx_rejected,
    e2e_test,
    fund_account,
    make_account,
    submit_tx,
)

TIER = 2
FEATURE_AREA = "FA-2"


@e2e_test(tier=2, area="FA-2")
class TestTier2FA2CryptoAuth(E2ELiveTestCase):
    def test_high_s_non_canonical_secp256k1_signature_rejected(self) -> None:
        alice = make_account(KeyType.SECP256K1)
        bob = make_account(KeyType.SECP256K1)
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            alice_before = rpc.account_info(alice.classic_address)["account_data"]
            tx = {
                "TransactionType": "Payment",
                "Account": alice.classic_address,
                "Destination": bob.classic_address,
                "Amount": "20000000",
                "Fee": "10",
                "Sequence": int(alice_before["Sequence"]),
            }
            signed, blob, _ = sign_tx_single_high_s(tx, alice, add_canonical_flag=True)
            with self.assertRaises(ValueError):
                decode_der_sig(bytes.fromhex(signed["TxnSignature"]), require_fully_canonical=True)

            res = rpc.submit(blob, raise_on_error=False)
            assert_tx_rejected(
                self,
                res,
                engine_results={"temBAD_SIGNATURE", "temINVALID", "tefBAD_AUTH"},
                rpc_errors={"invalidTransaction"},
            )
            assert_rpc_error(
                self,
                rpc.account_info(bob.classic_address, raise_on_error=False),
                {"actNotFound"},
                {19},
            )
            alice_after = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(str(alice_after["Balance"]), str(alice_before["Balance"]))
            self.assertEqual(int(alice_after["Sequence"]), int(alice_before["Sequence"]))

    def test_wrong_signing_pubkey_for_account_rejected(self) -> None:
        alice = make_account(KeyType.SECP256K1)
        eve = make_account(KeyType.SECP256K1)
        bob = make_account(KeyType.SECP256K1)
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            alice_before = rpc.account_info(alice.classic_address)["account_data"]
            tx = {
                "TransactionType": "Payment",
                "Account": alice.classic_address,
                "Destination": bob.classic_address,
                "Amount": "10000000",
                "Fee": "10",
                "Sequence": int(alice_before["Sequence"]),
            }
            # Valid signature by Eve over Alice's tx -> unauthorized key for Alice
            _, blob, _ = sign_tx_single(tx, eve)
            res = rpc.submit(blob, raise_on_error=False)
            assert_tx_rejected(
                self,
                res,
                engine_results={"tefBAD_AUTH", "tefBAD_AUTH_MASTER"},
                rpc_errors=(),
            )
            if res.get("status") == "success":
                self.assertIn(res.get("engine_result_code"), {-196, -183})

            assert_rpc_error(
                self,
                rpc.account_info(bob.classic_address, raise_on_error=False),
                {"actNotFound"},
                {19},
            )
            alice_after = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(str(alice_after["Balance"]), str(alice_before["Balance"]))
            self.assertEqual(int(alice_after["Sequence"]), int(alice_before["Sequence"]))

    def test_corrupted_base58check_checksum_and_invalid_char(self) -> None:
        alice = make_account(KeyType.SECP256K1)
        bad_chk = corrupt_base58check(alice.classic_address)
        bad_chr = "r0INVALID000000000000000000"
        with self.assertRaises(ValueError):
            decode_account_id(bad_chk)
        with self.assertRaises(ValueError):
            decode_account_id(bad_chr)

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()

            res_chk = rpc.account_info(bad_chk, raise_on_error=False)
            assert_rpc_error(self, res_chk, {"actMalformed"}, {35})

            res_chr = rpc.account_info(bad_chr, raise_on_error=False)
            assert_rpc_error(self, res_chr, {"actMalformed"}, {35})

    def test_invalid_ed25519_signature_rejected(self) -> None:
        ed_alice = make_account(KeyType.ED25519)
        bob = make_account(KeyType.SECP256K1)
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, ed_alice.classic_address, drops=100_000_000)

            before = rpc.account_info(ed_alice.classic_address)["account_data"]
            tx = {
                "TransactionType": "Payment",
                "Account": ed_alice.classic_address,
                "Destination": bob.classic_address,
                "Amount": "15000000",
                "Fee": "10",
                "Sequence": int(before["Sequence"]),
            }
            signed, _, _ = sign_tx_single(tx, ed_alice)
            sig_bytes = bytearray(bytes.fromhex(signed["TxnSignature"]))
            sig_bytes[-1] ^= 0x01
            signed["TxnSignature"] = bytes(sig_bytes).hex().upper()
            tampered_blob = serialize_tx(signed)

            res = rpc.submit(tampered_blob, raise_on_error=False)
            assert_tx_rejected(
                self,
                res,
                engine_results={"temBAD_SIGNATURE", "temINVALID", "tefBAD_AUTH"},
                rpc_errors={"invalidTransaction"},
            )
            assert_rpc_error(
                self,
                rpc.account_info(bob.classic_address, raise_on_error=False),
                {"actNotFound"},
                {19},
            )
            after = rpc.account_info(ed_alice.classic_address)["account_data"]
            self.assertEqual(str(after["Balance"]), str(before["Balance"]))
            self.assertEqual(int(after["Sequence"]), int(before["Sequence"]))

    def test_multisign_quorum_unmet_duplicate_and_non_signer(self) -> None:
        alice = make_account()
        s1 = make_account()
        s2 = make_account()
        s3 = make_account()
        non_signer = make_account()
        dst = make_account()

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            # Invalid SignerListSet: SignerWeight == 0 -> temBAD_WEIGHT (-270)
            _, zero_w_blob, _ = sign_tx_single(
                {
                    "TransactionType": "SignerListSet",
                    "Account": alice.classic_address,
                    "SignerQuorum": 1,
                    "SignerEntries": [
                        {"SignerEntry": {"Account": s1.classic_address, "SignerWeight": 0}},
                    ],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            res_zero_w = rpc.submit(zero_w_blob, raise_on_error=False)
            assert_tx_rejected(self, res_zero_w, engine_results={"temBAD_WEIGHT"})

            # Invalid SignerListSet: self-signer -> temBAD_SIGNER (-272)
            _, self_s_blob, _ = sign_tx_single(
                {
                    "TransactionType": "SignerListSet",
                    "Account": alice.classic_address,
                    "SignerQuorum": 1,
                    "SignerEntries": [
                        {"SignerEntry": {"Account": alice.classic_address, "SignerWeight": 1}},
                    ],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            res_self_s = rpc.submit(self_s_blob, raise_on_error=False)
            assert_tx_rejected(self, res_self_s, engine_results={"temBAD_SIGNER"})

            # Valid SignerListSet quorum=3: s1(2), s2(1), s3(2)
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

            seq_now = account_seq(rpc, alice.classic_address)
            base_pay = {
                "TransactionType": "Payment",
                "Account": alice.classic_address,
                "Destination": dst.classic_address,
                "Amount": "10000000",
                "Fee": "30",
                "Sequence": seq_now,
            }

            # (A) Quorum unmet: only s1 (weight 2 < 3) -> tefBAD_QUORUM (-185)
            _, unmet_blob, _ = sign_tx_multisign(base_pay, [(s1.classic_address, s1)])
            res_unmet = rpc.submit(unmet_blob, raise_on_error=False)
            assert_tx_rejected(self, res_unmet, engine_results={"tefBAD_QUORUM"})

            # (B) Non-signer included: s1 + non_signer -> tefBAD_SIGNATURE (-186) / tefBAD_AUTH (-196)
            _, nonsig_blob, _ = sign_tx_multisign(
                base_pay,
                [(s1.classic_address, s1), (non_signer.classic_address, non_signer)],
            )
            res_nonsig = rpc.submit(nonsig_blob, raise_on_error=False)
            assert_tx_rejected(
                self,
                res_nonsig,
                engine_results={"tefBAD_SIGNATURE", "tefBAD_AUTH"},
            )

            # (C) Duplicate signer [s1, s1] -> invalidTransaction or temBAD_SIGNER / temINVALID
            _, dup_blob, _ = sign_tx_multisign(
                base_pay,
                [(s1.classic_address, s1), (s1.classic_address, s1)],
                allow_duplicates=True,
            )
            self.assertEqual(len(deserialize_stobject(dup_blob)["Signers"]), 2)
            res_dup = rpc.submit(dup_blob, raise_on_error=False)
            assert_tx_rejected(
                self,
                res_dup,
                engine_results={"temBAD_SIGNER", "temINVALID", "temBAD_SIGNATURE"},
                rpc_errors={"invalidTransaction"},
            )

            assert_rpc_error(
                self,
                rpc.account_info(dst.classic_address, raise_on_error=False),
                {"actNotFound"},
                {19},
            )
            self.assertEqual(account_seq(rpc, alice.classic_address), seq_now)
