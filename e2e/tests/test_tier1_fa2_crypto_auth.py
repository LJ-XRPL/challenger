"""Tier 1 FA-2: Identity, Base58Check, Keys & Signatures (5 tests)."""

from __future__ import annotations

from harness.codec import (
    decode_validation,
    serialize_for_signing,
    sign_tx_single,
    tx_hash,
    verify_validation,
)
from harness.crypto import (
    HashPrefix,
    KeyType,
    decode_der_sig,
    encode_node_public,
    sha512_half,
)
from harness.overlay import MessageType, OverlayPeerClient, TMValidation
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
FEATURE_AREA = "FA-2"
SECP256K1_HALF_N = (
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 // 2
)


@e2e_test(tier=1, area="FA-2")
class TestTier1FA2CryptoAuth(E2ELiveTestCase):
    def test_secp256k1_rfc6979_low_s_payment_accepted(self) -> None:
        alice = make_account(KeyType.SECP256K1)
        bob = make_account(KeyType.SECP256K1)
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            tx = {
                "TransactionType": "Payment",
                "Account": alice.classic_address,
                "Destination": bob.classic_address,
                "Amount": "20000000",
                "Fee": "10",
                "Sequence": account_seq(rpc, alice.classic_address),
            }
            signed, blob, tid = sign_tx_single(tx, alice, add_canonical_flag=True)
            _, s_val = decode_der_sig(
                bytes.fromhex(signed["TxnSignature"]), require_fully_canonical=True
            )
            self.assertLessEqual(s_val, SECP256K1_HALF_N)
            expected_txid = sha512_half(bytes(HashPrefix.TRANSACTION_ID) + blob).hex().upper()
            self.assertEqual(tid.hex().upper(), expected_txid)

            start_seq = current_validated_seq(rpc)
            rpc.submit_and_assert(blob, expected_result="tesSUCCESS")
            vtx = rpc.wait_for_tx(expected_txid, start_ledger=start_seq)
            self.assertEqual(str(vtx.get("hash", "")).upper(), expected_txid)
            self.assertEqual(
                str(rpc.account_info(bob.classic_address)["account_data"]["Balance"]),
                "20000000",
            )

    def test_ed25519_0xed_keypair_payment_accepted(self) -> None:
        ed_alice = make_account(KeyType.ED25519)
        dst = make_account(KeyType.SECP256K1)
        self.assertEqual(ed_alice.public_key[0], 0xED)
        self.assertEqual(len(ed_alice.public_key), 33)

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, ed_alice.classic_address, drops=100_000_000)

            tx = {
                "TransactionType": "Payment",
                "Account": ed_alice.classic_address,
                "Destination": dst.classic_address,
                "Amount": "30000000",
                "Fee": "10",
                "Sequence": account_seq(rpc, ed_alice.classic_address),
            }
            submit_tx(rpc, tx, ed_alice, expected_result="tesSUCCESS")
            self.assertEqual(
                str(rpc.account_info(dst.classic_address)["account_data"]["Balance"]),
                "30000000",
            )

    def test_tx_hash_matches_txn_prefix_on_ledger_query(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            seq = account_seq(rpc, GENESIS_KEYPAIR.classic_address)
            tx = {
                "TransactionType": "AccountSet",
                "Account": GENESIS_KEYPAIR.classic_address,
                "Fee": "10",
                "Sequence": seq,
                "Memos": [
                    {
                        "Memo": {
                            "MemoType": b"e2e/type".hex().upper(),
                            "MemoData": b"hash-check".hex().upper(),
                        }
                    }
                ],
            }
            _, blob, tid = sign_tx_single(tx, GENESIS_KEYPAIR)
            expected_txid = sha512_half(bytes(HashPrefix.TRANSACTION_ID) + blob).hex().upper()
            self.assertEqual(tid.hex().upper(), expected_txid)

            start_seq = current_validated_seq(rpc)
            rpc.submit_and_assert(blob, expected_result="tesSUCCESS")
            vtx = rpc.wait_for_tx(expected_txid, start_ledger=start_seq)
            lres = rpc.ledger(
                ledger_index=vtx["ledger_index"], transactions=True, expand=True
            )
            txs = lres["ledger"]["transactions"]
            hashes = {
                str(
                    item.get("hash")
                    or (item.get("tx") or {}).get("hash")
                    or ""
                ).upper()
                for item in txs
            }
            self.assertIn(expected_txid, hashes)

    def test_validator_node_pubkey_base58_and_validation_sig(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=False, quorum=1)
            rpc = node.start()
            info = rpc.server_info()["info"]
            expected_pub_b58 = info.get("pubkey_validator") or info.get("pubkey_node")

            with OverlayPeerClient("127.0.0.1", node.config.peer_port) as peer:
                # Trigger a transaction so a ledger close emits TMValidation
                fund_account(rpc, make_account().classic_address, drops=25_000_000)
                _, msg = peer.wait_for(
                    lambda mt, _m: mt == MessageType.VALIDATION, timeout=20.0
                )
                self.assertIsInstance(msg, TMValidation)
                val_obj = decode_validation(msg.validation)
                pk_bytes = bytes.fromhex(val_obj["SigningPubKey"])
                self.assertEqual(encode_node_public(pk_bytes), expected_pub_b58)
                self.assertTrue(
                    verify_validation(msg.validation, require_fully_canonical=True)
                )
                self.assertGreater(len(serialize_for_signing(val_obj)), 0)

    def test_regular_key_secp_authorizes_ed25519_account(self) -> None:
        ed_acct = make_account(KeyType.ED25519)
        reg_key = make_account(KeyType.SECP256K1)
        dst = make_account(KeyType.SECP256K1)

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, ed_acct.classic_address, drops=100_000_000)

            set_rk_tx = {
                "TransactionType": "SetRegularKey",
                "Account": ed_acct.classic_address,
                "RegularKey": reg_key.classic_address,
                "Fee": "10",
                "Sequence": account_seq(rpc, ed_acct.classic_address),
            }
            submit_tx(rpc, set_rk_tx, ed_acct, expected_result="tesSUCCESS")

            pay_tx = {
                "TransactionType": "Payment",
                "Account": ed_acct.classic_address,
                "Destination": dst.classic_address,
                "Amount": "15000000",
                "Fee": "10",
                "Sequence": account_seq(rpc, ed_acct.classic_address),
            }
            submit_tx(rpc, pay_tx, reg_key, expected_result="tesSUCCESS")
            self.assertEqual(
                str(rpc.account_info(dst.classic_address)["account_data"]["Balance"]),
                "15000000",
            )
