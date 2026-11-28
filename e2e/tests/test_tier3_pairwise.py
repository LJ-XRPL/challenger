"""Tier 3 Pairwise Combinatorial Tests: 24 tests covering all 28/28 FA-i x FA-j pairs."""

from __future__ import annotations

import time
from typing import Any

from harness.cluster import load_mainnet_amendments
from harness.codec import (
    ASF_DEFAULT_RIPPLE,
    ASF_DISABLE_MASTER,
    ASF_REQUIRE_DEST,
    TF_NO_RIPPLE_DIRECT,
    decode_validation,
    sign_tx_multisign,
    sign_tx_single,
    tx_hash,
    verify_validation,
)
from harness.crypto import (
    KeyType,
    Keylet,
    LedgerHeader,
    amendment_id,
    decode_account_id,
    derive_node_keypair,
    encode_node_public,
    encode_seed,
    generate_seed,
)
from harness.overlay import (
    LedgerInfoType,
    LedgerType,
    MessageType,
    OverlayPeerClient,
    TMGetLedger,
    TMLedgerData,
    TMProposeSet,
    TMStatusChange,
    TMTransaction,
    TMValidation,
    TransactionStatus,
)
from harness.rpc import wait_for_cluster_convergence, wait_until
from tests._base import (
    ESCROW_CB1,
    ESCROW_FB1,
    ESCROW_FB2,
    E2ELiveTestCase,
    GENESIS_ADDRESS,
    account_seq,
    assert_ledger_lwr_hash,
    assert_rpc_error,
    current_validated_seq,
    e2e_test,
    fund_account,
    make_account,
    submit_multisig_tx,
    submit_tx,
    wait_for_close_time,
)

TIER = 3


def _tx_body(vtx: dict[str, Any]) -> dict[str, Any]:
    return vtx.get("tx") or vtx.get("tx_json") or vtx


def _tx_meta_result(vtx: dict[str, Any]) -> str | None:
    meta = vtx.get("meta") or vtx.get("metaData") or {}
    res = meta.get("TransactionResult")
    return str(res) if res is not None else None


@e2e_test(tier=3)
class TestTier3Pairwise(E2ELiveTestCase):
    @e2e_test(tier=3, areas=("FA-1", "FA-2", "FA-7"))
    def test_fa1_fa2_fa7_validation_seed_cfg_ed25519_handshake_tx_and_val_sig(self) -> None:
        seed_b58 = encode_seed(generate_seed())
        expected_kp = derive_node_keypair(seed_b58, KeyType.SECP256K1)
        self.assertTrue(expected_kp.node_public_b58.startswith("n9"))
        peer_kp = derive_node_keypair(encode_seed(generate_seed()), KeyType.ED25519)
        self.assertEqual(peer_kp.public_key[0], 0xED)
        self.assertTrue(peer_kp.node_public_b58.startswith("nH"))
        ed_acct = make_account(KeyType.ED25519)
        dst_acct = make_account(KeyType.SECP256K1)
        self.assertEqual(ed_acct.public_key[0], 0xED)
        self.assertEqual(len(ed_acct.public_key), 33)

        with self.make_cluster() as cm:
            node = cm.create_node(
                "node0",
                standalone=False,
                quorum=1,
                key_type=KeyType.SECP256K1,
                validation_seed=seed_b58,
            )
            cfg_text = node.config.render_cfg()
            self.assertIn(seed_b58, cfg_text)
            self.assertIn(expected_kp.node_public_b58, cfg_text)

            rpc = node.start()
            info = rpc.server_info()["info"]
            reported_val = str(info.get("pubkey_validator") or info.get("pubkey_node"))
            self.assertEqual(reported_val, expected_kp.node_public_b58)
            self.assertTrue(reported_val.startswith("n9"))

            expected_pk_hex = expected_kp.public_key.hex().upper()
            with OverlayPeerClient("127.0.0.1", node.config.peer_port, node_kp=peer_kp) as peer:
                self.assertIn("101", peer.response_status)
                self.assertIn("XRPL/2.2", peer.peer_headers.get("upgrade", ""))
                self.assertEqual(encode_node_public(peer.peer_pubkey), info["pubkey_node"])

                fund_account(rpc, ed_acct.classic_address, drops=50_000_000)
                vtx, _ = submit_tx(
                    rpc,
                    {
                        "TransactionType": "Payment",
                        "Account": ed_acct.classic_address,
                        "Destination": dst_acct.classic_address,
                        "Amount": "10000000",
                        "Fee": "10",
                        "Sequence": account_seq(rpc, ed_acct.classic_address),
                    },
                    ed_acct,
                )
                tx_body = _tx_body(vtx)
                spk_bytes = bytes.fromhex(str(tx_body["SigningPubKey"]))
                self.assertEqual(len(spk_bytes), 33)
                self.assertEqual(spk_bytes[0], 0xED)
                self.assertEqual(len(bytes.fromhex(str(tx_body["TxnSignature"]))), 64)

                captured: dict[str, Any] = {}

                def _match_val(mt: int, msg: Any) -> bool:
                    if mt != MessageType.VALIDATION or not isinstance(msg, TMValidation):
                        return False
                    vobj = decode_validation(msg.validation)
                    if str(vobj.get("SigningPubKey", "")).upper() != expected_pk_hex:
                        return False
                    captured["raw"] = msg.validation
                    captured["vobj"] = vobj
                    return True

                peer.wait_for(_match_val, timeout=30.0)
                self.assertTrue(
                    verify_validation(captured["raw"], require_fully_canonical=True)
                )

    @e2e_test(tier=3, areas=("FA-1", "FA-3"))
    def test_fa1_fa3_amendment_cfg_feature_rpc_and_ledger_sle_parity(self) -> None:
        expected = load_mainnet_amendments()
        self.assertEqual(len(expected), 96)
        by_name_expected = {name: hex_id for hex_id, name in expected}

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True, load_amendments=True)
            rpc = node.start()

            features = rpc.list_features()
            self.assertGreaterEqual(len(features), 96)
            for hex_id, name in expected:
                self.assertEqual(hex_id, amendment_id(name).hex().upper())
                self.assertIn(hex_id, features, f"Missing {name} ({hex_id})")
                entry = features[hex_id]
                self.assertTrue(entry.get("supported"), f"{name} unsupported: {entry}")
                self.assertTrue(entry.get("enabled"), f"{name} disabled: {entry}")

            for feat_name in ("Escrow", "Checks", "TicketBatch"):
                fid = by_name_expected[feat_name]
                res_by_name = rpc.feature(feature=feat_name)
                res_by_id = rpc.feature(feature=fid)
                self.assertEqual(res_by_name["status"], "success")
                self.assertEqual(res_by_id["status"], "success")
                ent_name = res_by_name.get(fid) or (res_by_name.get("features") or {}).get(fid)
                ent_id = res_by_id.get(fid) or (res_by_id.get("features") or {}).get(fid)
                if ent_name is not None and ent_id is not None:
                    self.assertEqual(ent_name.get("enabled"), ent_id.get("enabled"))
                    self.assertEqual(ent_name.get("supported"), ent_id.get("supported"))

            lres = rpc.ledger(ledger_index=1, full=True)
            assert_ledger_lwr_hash(self, lres)
            lgr = lres["ledger"]
            acct_state = lgr.get("accountState")
            if isinstance(acct_state, list):
                for sle in acct_state:
                    if isinstance(sle, dict) and sle.get("LedgerEntryType") == "Amendments":
                        amends = {str(a).upper() for a in sle.get("Amendments", [])}
                        for fid, _ in expected:
                            self.assertIn(fid, amends)

    @e2e_test(tier=3, areas=("FA-1", "FA-4"))
    def test_fa1_fa4_restart_preserves_lwr_hashes_and_drops_conservation(self) -> None:
        alice = make_account()
        bob = make_account()
        ghost = make_account()

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True, start_fresh=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=50_000_000, fee=10)
            fund_account(rpc, bob.classic_address, drops=20_000_000, fee=10)

            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="tesSUCCESS",
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": ghost.classic_address,
                    "Amount": "5000000",
                    "Fee": "15",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="tecNO_DST_INSUF_XRP",
                wait_validated=True,
            )

            seq_pre = current_validated_seq(rpc)
            lres_pre = rpc.ledger(ledger_index=seq_pre)
            lgr_pre = lres_pre["ledger"]
            hash_pre = assert_ledger_lwr_hash(self, lres_pre)
            self.assertEqual(
                int(lgr_pre["total_coins"]),
                100_000_000_000_000_000 - (10 + 10 + 10 + 15),
            )

            rpc_after = node.restart(start_fresh=False)
            lres_post = rpc_after.ledger(ledger_index=seq_pre)
            lgr_post = lres_post["ledger"]
            hash_post = assert_ledger_lwr_hash(self, lres_post)

            self.assertEqual(hash_post, hash_pre)
            self.assertEqual(
                str(lgr_post["account_hash"]).upper(),
                str(lgr_pre["account_hash"]).upper(),
            )
            self.assertEqual(
                str(lgr_post["transaction_hash"]).upper(),
                str(lgr_pre["transaction_hash"]).upper(),
            )
            self.assertEqual(str(lgr_post["total_coins"]), str(lgr_pre["total_coins"]))

    @e2e_test(tier=3, areas=("FA-1", "FA-5"))
    def test_fa1_fa5_restart_preserves_regularkey_signerlist_and_tickets(self) -> None:
        alice = make_account()
        rk = make_account(KeyType.ED25519)
        s1 = make_account()
        s2 = make_account(KeyType.ED25519)
        dst = make_account()

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True, start_fresh=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            fund_account(rpc, dst.classic_address, drops=20_000_000)

            submit_tx(
                rpc,
                {
                    "TransactionType": "SetRegularKey",
                    "Account": alice.classic_address,
                    "RegularKey": rk.classic_address,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "SignerListSet",
                    "Account": alice.classic_address,
                    "SignerQuorum": 2,
                    "SignerEntries": [
                        {"SignerEntry": {"Account": s1.classic_address, "SignerWeight": 2}},
                        {"SignerEntry": {"Account": s2.classic_address, "SignerWeight": 1}},
                    ],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            t_base = account_seq(rpc, alice.classic_address)
            t1, t2 = t_base + 1, t_base + 2
            submit_tx(
                rpc,
                {
                    "TransactionType": "TicketCreate",
                    "Account": alice.classic_address,
                    "TicketCount": 2,
                    "Fee": "10",
                    "Sequence": t_base,
                },
                alice,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t1,
                },
                alice,
            )
            pre_data = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(pre_data.get("RegularKey"), rk.classic_address)
            self.assertEqual(int(pre_data["OwnerCount"]), 2)

            rpc_after = node.restart(start_fresh=False)
            post_data = rpc_after.account_info(alice.classic_address)["account_data"]
            self.assertEqual(post_data.get("RegularKey"), rk.classic_address)
            self.assertEqual(int(post_data["OwnerCount"]), 2)

            # Consumed ticket t1 must stay unusable after restart
            submit_tx(
                rpc_after,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t1,
                },
                alice,
                expected_result="tefNO_TICKET",
                wait_validated=False,
            )

            # RegularKey + remaining TicketSequence t2 succeeds
            submit_tx(
                rpc_after,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "2000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t2,
                },
                rk,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(
                int(rpc_after.account_info(alice.classic_address)["account_data"]["OwnerCount"]),
                1,
            )

            # MultiSign via SignerList s1 succeeds
            submit_multisig_tx(
                rpc_after,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "3000000",
                    "Fee": "20",
                    "Sequence": account_seq(rpc_after, alice.classic_address),
                },
                [(s1.classic_address, s1)],
                expected_result="tesSUCCESS",
            )
            self.assertEqual(
                str(rpc_after.account_info(dst.classic_address)["account_data"]["Balance"]),
                "26000000",
            )

    @e2e_test(tier=3, areas=("FA-1", "FA-6"))
    def test_fa1_fa6_restart_preserves_trustlines_open_offers_and_escrow(self) -> None:
        gw = make_account()
        u1 = make_account()
        u2 = make_account()

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True, start_fresh=True)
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
                    "TransactionType": "OfferCreate",
                    "Account": u1.classic_address,
                    "TakerPays": "50000000",
                    "TakerGets": {"currency": "USD", "issuer": gw.classic_address, "value": "50"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u1.classic_address),
                },
                u1,
            )
            cur_close = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))
            esc_seq = account_seq(rpc, u1.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": u1.classic_address,
                    "Destination": u2.classic_address,
                    "Amount": "10000000",
                    "Condition": ESCROW_CB1,
                    "CancelAfter": cur_close + 300,
                    "Fee": "10",
                    "Sequence": esc_seq,
                },
                u1,
            )
            self.assertEqual(
                int(rpc.account_info(u1.classic_address)["account_data"]["OwnerCount"]), 3
            )

            rpc_after = node.restart(start_fresh=False)
            self.assertEqual(
                int(rpc_after.account_info(u1.classic_address)["account_data"]["OwnerCount"]), 3
            )
            u1_bal_pre = int(rpc_after.account_info(u1.classic_address)["account_data"]["Balance"])

            submit_tx(
                rpc_after,
                {
                    "TransactionType": "OfferCreate",
                    "Account": u2.classic_address,
                    "TakerPays": {"currency": "USD", "issuer": gw.classic_address, "value": "50"},
                    "TakerGets": "50000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc_after, u2.classic_address),
                },
                u2,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(
                int(rpc_after.account_info(u1.classic_address)["account_data"]["OwnerCount"]), 2
            )
            self.assertEqual(
                int(rpc_after.account_info(u1.classic_address)["account_data"]["Balance"]),
                u1_bal_pre + 50_000_000,
            )

            u2_bal_pre_esc = int(
                rpc_after.account_info(u2.classic_address)["account_data"]["Balance"]
            )
            submit_tx(
                rpc_after,
                {
                    "TransactionType": "EscrowFinish",
                    "Account": u2.classic_address,
                    "Owner": u1.classic_address,
                    "OfferSequence": esc_seq,
                    "Condition": ESCROW_CB1,
                    "Fulfillment": ESCROW_FB1,
                    "Fee": "500",
                    "Sequence": account_seq(rpc_after, u2.classic_address),
                },
                u2,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(
                int(rpc_after.account_info(u1.classic_address)["account_data"]["OwnerCount"]), 1
            )
            self.assertEqual(
                int(rpc_after.account_info(u2.classic_address)["account_data"]["Balance"]),
                u2_bal_pre_esc + 10_000_000 - 500,
            )

    @e2e_test(tier=3, areas=("FA-1", "FA-8"))
    def test_fa1_fa8_restart_rejoins_unl_consensus_and_persists_lcl(self) -> None:
        alice = make_account()
        bob = make_account()

        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=4, quorum=3)
            rpcs = cm.start_all()

            fund_account(rpcs[0], alice.classic_address, drops=100_000_000)
            seq_init = max(3, current_validated_seq(rpcs[0]))
            wait_for_cluster_convergence(rpcs, seq_init, timeout=30.0)

            nodes[3].stop()

            fund_account(rpcs[1], bob.classic_address, drops=25_000_000)
            seq_mid = max(seq_init + 2, current_validated_seq(rpcs[1]))
            wait_for_cluster_convergence(rpcs[:3], seq_mid, timeout=30.0)

            rpc3_after = nodes[3].restart(start_fresh=False)
            complete = str(rpc3_after.server_info()["info"].get("complete_ledgers", ""))
            self.assertTrue(
                "1-" in complete or str(seq_init) in complete,
                f"Expected persisted ledgers in complete_ledgers={complete!r}",
            )

            target_seq = max(seq_mid + 1, current_validated_seq(rpcs[0]) + 1)
            all_rpcs = [rpcs[0], rpcs[1], rpcs[2], rpc3_after]
            converged = wait_for_cluster_convergence(all_rpcs, target_seq, timeout=40.0)
            hashes = {
                str(r.get("ledger_hash") or r["ledger"]["ledger_hash"]).upper()
                for r in converged.values()
            }
            self.assertEqual(len(hashes), 1)
            self.assertEqual(
                str(rpc3_after.account_info(bob.classic_address)["account_data"]["Balance"]),
                "25000000",
            )

    @e2e_test(tier=3, areas=("FA-2", "FA-3"))
    def test_fa2_fa3_ed25519_vs_secp256k1_signing_txid_and_keylet_queries(self) -> None:
        ed_acct = make_account(KeyType.ED25519)
        secp_acct = make_account(KeyType.SECP256K1)
        self.assertEqual(ed_acct.public_key[0], 0xED)
        self.assertIn(secp_acct.public_key[0], (0x02, 0x03))

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, ed_acct.classic_address, drops=100_000_000)
            fund_account(rpc, secp_acct.classic_address, drops=100_000_000)

            memo_long = (b"X" * 200).hex().upper()
            tx1 = {
                "TransactionType": "Payment",
                "Account": ed_acct.classic_address,
                "Destination": secp_acct.classic_address,
                "Amount": "5000000",
                "DestinationTag": 101,
                "Memos": [{"Memo": {"MemoData": memo_long}}],
                "Fee": "10",
                "Sequence": account_seq(rpc, ed_acct.classic_address),
            }
            _, blob1, tid1 = sign_tx_single(tx1, ed_acct)
            self.assertEqual(tx_hash(blob1), tid1)
            rpc.submit_and_assert(blob1, expected_result="tesSUCCESS")
            vtx1 = rpc.wait_for_tx(tid1.hex().upper())

            tx2 = {
                "TransactionType": "Payment",
                "Account": secp_acct.classic_address,
                "Destination": ed_acct.classic_address,
                "Amount": "3000000",
                "DestinationTag": 202,
                "Memos": [{"Memo": {"MemoType": b"ed-vs-secp".hex().upper()}}],
                "Fee": "10",
                "Sequence": account_seq(rpc, secp_acct.classic_address),
            }
            _, blob2, tid2 = sign_tx_single(tx2, secp_acct)
            self.assertEqual(tx_hash(blob2), tid2)
            rpc.submit_and_assert(blob2, expected_result="tesSUCCESS")
            vtx2 = rpc.wait_for_tx(tid2.hex().upper())

            b1 = _tx_body(vtx1)
            b2 = _tx_body(vtx2)
            self.assertEqual(int(b1["DestinationTag"]), 101)
            self.assertEqual(b1["Memos"][0]["Memo"]["MemoData"].upper(), memo_long)
            self.assertEqual(int(b2["DestinationTag"]), 202)
            self.assertEqual(
                b2["Memos"][0]["Memo"]["MemoType"].upper(), b"ed-vs-secp".hex().upper()
            )

            for acct in (ed_acct, secp_acct):
                ad = rpc.account_info(acct.classic_address)["account_data"]
                if "index" in ad:
                    expected_idx = Keylet.account(decode_account_id(acct.classic_address)).hex().upper()
                    self.assertEqual(str(ad["index"]).upper(), expected_idx)

    @e2e_test(tier=3, areas=("FA-2", "FA-4"))
    def test_fa2_fa4_multisig_smt_tx_hash_and_fee_conservation(self) -> None:
        alice = make_account()
        s1 = make_account(KeyType.ED25519)
        s2 = make_account(KeyType.SECP256K1)
        s3 = make_account(KeyType.ED25519)
        bob = make_account()
        ghost = make_account()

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

            seq_before = account_seq(rpc, alice.classic_address)
            coins_before = int(rpc.ledger(ledger_index="validated")["ledger"]["total_coins"])

            tx_ok = {
                "TransactionType": "Payment",
                "Account": alice.classic_address,
                "Destination": bob.classic_address,
                "Amount": "15000000",
                "Fee": "30",
                "Sequence": seq_before,
            }
            _, blob_ok, tid_ok = sign_tx_multisign(
                tx_ok, [(s1.classic_address, s1), (s2.classic_address, s2)]
            )
            rpc.submit_and_assert(blob_ok, expected_result="tesSUCCESS")
            vtx_ok = rpc.wait_for_tx(tid_ok.hex().upper())
            self.assertEqual(str(_tx_body(vtx_ok).get("SigningPubKey", "")), "")

            tx_tec = {
                "TransactionType": "Payment",
                "Account": alice.classic_address,
                "Destination": ghost.classic_address,
                "Amount": "5000000",
                "Fee": "30",
                "Sequence": seq_before + 1,
            }
            _, blob_tec, tid_tec = sign_tx_multisign(
                tx_tec, [(s1.classic_address, s1), (s2.classic_address, s2)]
            )
            rpc.submit_and_assert(blob_tec, expected_result="tecNO_DST_INSUF_XRP")
            vtx_tec = rpc.wait_for_tx(tid_tec.hex().upper())
            self.assertEqual(str(_tx_body(vtx_tec).get("SigningPubKey", "")), "")

            end_seq = max(int(vtx_ok["ledger_index"]), int(vtx_tec["ledger_index"]))
            lres_end = rpc.ledger(ledger_index=end_seq)
            assert_ledger_lwr_hash(self, lres_end)
            coins_after = int(lres_end["ledger"]["total_coins"])
            self.assertEqual(coins_before - coins_after, 60)
            self.assertEqual(account_seq(rpc, alice.classic_address), seq_before + 2)
            assert_rpc_error(
                self,
                rpc.account_info(ghost.classic_address, raise_on_error=False),
                {"actNotFound"},
                {19},
            )

    @e2e_test(tier=3, areas=("FA-2", "FA-5"))
    def test_fa2_fa5_multisig_regularkey_disable_master_auth_matrix(self) -> None:
        alice = make_account()
        rk = make_account(KeyType.ED25519)
        s1 = make_account(KeyType.SECP256K1)
        dst = make_account()

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            fund_account(rpc, dst.classic_address, drops=20_000_000)

            submit_tx(
                rpc,
                {
                    "TransactionType": "SetRegularKey",
                    "Account": alice.classic_address,
                    "RegularKey": rk.classic_address,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "SignerListSet",
                    "Account": alice.classic_address,
                    "SignerQuorum": 2,
                    "SignerEntries": [
                        {"SignerEntry": {"Account": s1.classic_address, "SignerWeight": 2}},
                    ],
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

            # Disabled master key -> tefMASTER_DISABLED
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected_result="tefMASTER_DISABLED",
                wait_validated=False,
            )
            # RegularKey succeeds
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                rk,
                expected_result="tesSUCCESS",
            )
            # MultiSign succeeds
            submit_multisig_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "2000000",
                    "Fee": "20",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                [(s1.classic_address, s1)],
                expected_result="tesSUCCESS",
            )
            # MultiSign clears RegularKey -> tesSUCCESS because SignerList remains active
            submit_multisig_tx(
                rpc,
                {
                    "TransactionType": "SetRegularKey",
                    "Account": alice.classic_address,
                    "Fee": "20",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                [(s1.classic_address, s1)],
                expected_result="tesSUCCESS",
            )
            self.assertNotIn("RegularKey", rpc.account_info(alice.classic_address)["account_data"])

            # Cleared RegularKey -> tefBAD_AUTH
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                rk,
                expected_result="tefBAD_AUTH",
                wait_validated=False,
            )
            # MultiSign still succeeds
            submit_multisig_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "3000000",
                    "Fee": "20",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                [(s1.classic_address, s1)],
                expected_result="tesSUCCESS",
            )
            self.assertEqual(
                str(rpc.account_info(dst.classic_address)["account_data"]["Balance"]),
                "26000000",
            )

    @e2e_test(tier=3, areas=("FA-2", "FA-6"))
    def test_fa2_fa6_ed25519_and_multisig_authorize_trustset_offer_escrow(self) -> None:
        gw = make_account()
        ed_trader = make_account(KeyType.ED25519)
        ms_maker = make_account(KeyType.SECP256K1)
        s1 = make_account(KeyType.ED25519)
        s2 = make_account(KeyType.SECP256K1)

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            for acct in (gw, ed_trader, ms_maker):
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
            submit_tx(
                rpc,
                {
                    "TransactionType": "SignerListSet",
                    "Account": ms_maker.classic_address,
                    "SignerQuorum": 2,
                    "SignerEntries": [
                        {"SignerEntry": {"Account": s1.classic_address, "SignerWeight": 1}},
                        {"SignerEntry": {"Account": s2.classic_address, "SignerWeight": 1}},
                    ],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, ms_maker.classic_address),
                },
                ms_maker,
            )

            # Ed25519 TrustSet + OfferCreate
            submit_tx(
                rpc,
                {
                    "TransactionType": "TrustSet",
                    "Account": ed_trader.classic_address,
                    "LimitAmount": {"currency": "USD", "issuer": gw.classic_address, "value": "500"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, ed_trader.classic_address),
                },
                ed_trader,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": ed_trader.classic_address,
                    "TakerPays": {"currency": "USD", "issuer": gw.classic_address, "value": "10"},
                    "TakerGets": "10000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, ed_trader.classic_address),
                },
                ed_trader,
            )
            self.assertEqual(
                int(rpc.account_info(ed_trader.classic_address)["account_data"]["OwnerCount"]), 2
            )

            # MultiSig TrustSet + EscrowCreate
            submit_multisig_tx(
                rpc,
                {
                    "TransactionType": "TrustSet",
                    "Account": ms_maker.classic_address,
                    "LimitAmount": {"currency": "USD", "issuer": gw.classic_address, "value": "500"},
                    "Fee": "30",
                    "Sequence": account_seq(rpc, ms_maker.classic_address),
                },
                [(s1.classic_address, s1), (s2.classic_address, s2)],
            )
            esc_seq = account_seq(rpc, ms_maker.classic_address)
            cur_close = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))
            ripple_now = int(time.time()) - 946_684_800
            finish_after = max(cur_close + 2, ((ripple_now + 5) // 10 + 1) * 10)
            submit_multisig_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": ms_maker.classic_address,
                    "Destination": ed_trader.classic_address,
                    "Amount": "15000000",
                    "FinishAfter": finish_after,
                    "Fee": "30",
                    "Sequence": esc_seq,
                },
                [(s1.classic_address, s1), (s2.classic_address, s2)],
            )
            self.assertEqual(
                int(rpc.account_info(ms_maker.classic_address)["account_data"]["OwnerCount"]), 3
            )

            wait_for_close_time(rpc, finish_after, strict=True, timeout=45.0)
            ed_bal_pre = int(rpc.account_info(ed_trader.classic_address)["account_data"]["Balance"])
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowFinish",
                    "Account": ed_trader.classic_address,
                    "Owner": ms_maker.classic_address,
                    "OfferSequence": esc_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, ed_trader.classic_address),
                },
                ed_trader,
            )
            self.assertEqual(
                int(rpc.account_info(ed_trader.classic_address)["account_data"]["Balance"]),
                ed_bal_pre + 15_000_000 - 10,
            )
            self.assertEqual(
                int(rpc.account_info(ms_maker.classic_address)["account_data"]["OwnerCount"]), 2
            )

    @e2e_test(tier=3, areas=("FA-2", "FA-8"))
    def test_fa2_fa8_ed25519_tx_and_unl_validators_consensus_and_val_sigs(self) -> None:
        alice = make_account(KeyType.ED25519)
        bob = make_account(KeyType.ED25519)
        self.assertEqual(alice.public_key[0], 0xED)
        self.assertEqual(bob.public_key[0], 0xED)
        peer_kp = derive_node_keypair(encode_seed(generate_seed()), KeyType.ED25519)
        self.assertEqual(peer_kp.public_key[0], 0xED)

        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=3, quorum=3, key_type=KeyType.SECP256K1)
            rpcs = cm.start_all()
            expected_pks = {n.keypair.public_key.hex().upper(): n.keypair for n in nodes}
            seen_vals: dict[str, bytes] = {}

            with OverlayPeerClient("127.0.0.1", nodes[0].config.peer_port, node_kp=peer_kp) as peer:
                fund_account(rpcs[0], alice.classic_address, drops=50_000_000)
                vtx, tid_hex = submit_tx(
                    rpcs[0],
                    {
                        "TransactionType": "Payment",
                        "Account": alice.classic_address,
                        "Destination": bob.classic_address,
                        "Amount": "15000000",
                        "Fee": "10",
                        "Sequence": account_seq(rpcs[0], alice.classic_address),
                    },
                    alice,
                )

                def _collect_all(mt: int, msg: Any) -> bool:
                    if mt == MessageType.VALIDATION and isinstance(msg, TMValidation):
                        vobj = decode_validation(msg.validation)
                        pk_hex = str(vobj.get("SigningPubKey", "")).upper()
                        if pk_hex in expected_pks:
                            seen_vals[pk_hex] = msg.validation
                    return len(seen_vals) >= 3

                peer.wait_for(_collect_all, timeout=30.0)

            self.assertEqual(len(seen_vals), 3)
            for raw_val in seen_vals.values():
                self.assertTrue(verify_validation(raw_val, require_fully_canonical=True))

            tx_lgr_seq = int(vtx["ledger_index"])
            target_seq = max(2, tx_lgr_seq, current_validated_seq(rpcs[0]))
            converged = wait_for_cluster_convergence(rpcs, target_seq, timeout=30.0)
            self.assertEqual(len(converged), 3)

            lres2 = rpcs[2].ledger(ledger_index=tx_lgr_seq, transactions=True, expand=True)
            matched = [
                t
                for t in (lres2["ledger"].get("transactions") or [])
                if isinstance(t, dict)
                and str(t.get("hash") or _tx_body(t).get("hash") or "").upper() == tid_hex
            ]
            self.assertEqual(len(matched), 1)
            body = _tx_body(matched[0])
            spk_hex = str(body["SigningPubKey"]).upper()
            self.assertTrue(spk_hex.startswith("ED"))
            spk_bytes = bytes.fromhex(spk_hex)
            self.assertEqual(len(spk_bytes), 33)
            self.assertEqual(spk_bytes[0], 0xED)
            self.assertEqual(len(bytes.fromhex(str(body["TxnSignature"]))), 64)
            self.assertEqual(
                str(rpcs[2].account_info(bob.classic_address)["account_data"]["Balance"]),
                "15000000",
            )

    @e2e_test(tier=3, areas=("FA-3", "FA-4"))
    def test_fa3_fa4_iou_stamount_precision_metadata_and_lwr_invariance(self) -> None:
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
                            "value": "10000000",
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
                    "Amount": {
                        "currency": "USD",
                        "issuer": gw.classic_address,
                        "value": "1234567.123456789",
                    },
                    "Fee": "10",
                    "Sequence": account_seq(rpc, gw.classic_address),
                },
                gw,
            )

            coins_before = int(rpc.ledger(ledger_index="validated")["ledger"]["total_coins"])
            vtx, _ = submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": u1.classic_address,
                    "Destination": u2.classic_address,
                    "Amount": {
                        "currency": "USD",
                        "issuer": gw.classic_address,
                        "value": "0.00000001",
                    },
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u1.classic_address),
                },
                u1,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(_tx_meta_result(vtx), "tesSUCCESS")
            meta = vtx.get("meta") or vtx.get("metaData") or {}
            self.assertGreater(len(meta.get("AffectedNodes", [])), 0)
            self.assertEqual(_tx_body(vtx)["Amount"]["value"], "0.00000001")

            lres_after = rpc.ledger(ledger_index=vtx["ledger_index"])
            assert_ledger_lwr_hash(self, lres_after)
            self.assertEqual(coins_before - int(lres_after["ledger"]["total_coins"]), 10)

    @e2e_test(tier=3, areas=("FA-3", "FA-5"))
    def test_fa3_fa5_accountset_require_dest_tag_codec_payment_and_escrow(self) -> None:
        alice = make_account()
        bob = make_account()

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            fund_account(rpc, bob.classic_address, drops=20_000_000)

            submit_tx(
                rpc,
                {
                    "TransactionType": "AccountSet",
                    "Account": bob.classic_address,
                    "SetFlag": ASF_REQUIRE_DEST,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, bob.classic_address),
                },
                bob,
            )

            # Payment without DestinationTag -> tecDST_TAG_NEEDED
            seq_a = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": seq_a,
                },
                alice,
                expected_result="tecDST_TAG_NEEDED",
                wait_validated=True,
            )
            self.assertEqual(account_seq(rpc, alice.classic_address), seq_a + 1)

            # EscrowCreate without DestinationTag -> tecDST_TAG_NEEDED
            cur_close = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "5000000",
                    "FinishAfter": cur_close + 60,
                    "Fee": "10",
                    "Sequence": seq_a + 1,
                },
                alice,
                expected_result="tecDST_TAG_NEEDED",
                wait_validated=True,
            )
            self.assertEqual(account_seq(rpc, alice.classic_address), seq_a + 2)

            memo_hex = b"dest-tag-check".hex().upper()
            vtx_pay, _ = submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "2000000",
                    "DestinationTag": 777,
                    "Memos": [{"Memo": {"MemoData": memo_hex}}],
                    "Fee": "10",
                    "Sequence": seq_a + 2,
                },
                alice,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(int(_tx_body(vtx_pay)["DestinationTag"]), 777)
            self.assertEqual(
                _tx_body(vtx_pay)["Memos"][0]["Memo"]["MemoData"].upper(), memo_hex
            )

            cur_close2 = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))
            vtx_esc, _ = submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "5000000",
                    "DestinationTag": 888,
                    "FinishAfter": cur_close2 + 60,
                    "Fee": "10",
                    "Sequence": seq_a + 3,
                },
                alice,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(int(_tx_body(vtx_esc)["DestinationTag"]), 888)

    @e2e_test(tier=3, areas=("FA-3", "FA-6"))
    def test_fa3_fa6_iou_stamount_precision_in_offer_create_crossing(self) -> None:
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

            u1_bal_pre = int(rpc.account_info(u1.classic_address)["account_data"]["Balance"])
            s1 = account_seq(rpc, u1.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": u1.classic_address,
                    "TakerPays": "30000000",
                    "TakerGets": {"currency": "USD", "issuer": gw.classic_address, "value": "15"},
                    "Fee": "10",
                    "Sequence": s1,
                },
                u1,
            )
            u2_bal_pre = int(rpc.account_info(u2.classic_address)["account_data"]["Balance"])
            s2 = account_seq(rpc, u2.classic_address)
            vtx_cross, _ = submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": u2.classic_address,
                    "TakerPays": {
                        "currency": "USD",
                        "issuer": gw.classic_address,
                        "value": "10.125",
                    },
                    "TakerGets": "20250000",
                    "Fee": "10",
                    "Sequence": s2,
                },
                u2,
                expected_result="tesSUCCESS",
            )

            self.assertEqual(
                int(rpc.account_info(u1.classic_address)["account_data"]["Balance"]),
                u1_bal_pre - 10 + 20_250_000,
            )
            self.assertEqual(
                int(rpc.account_info(u2.classic_address)["account_data"]["Balance"]),
                u2_bal_pre - 10 - 20_250_000,
            )
            self.assertEqual(
                int(rpc.account_info(u1.classic_address)["account_data"]["OwnerCount"]), 2
            )
            self.assertEqual(
                int(rpc.account_info(u2.classic_address)["account_data"]["OwnerCount"]), 1
            )
            self.assertEqual(_tx_body(vtx_cross)["TakerPays"]["value"], "10.125")

            k1 = Keylet.offer(decode_account_id(u1.classic_address), s1)
            k2 = Keylet.offer(decode_account_id(u2.classic_address), s2)
            self.assertEqual(len(k1), 32)
            self.assertEqual(len(k2), 32)
            self.assertNotEqual(k1, k2)

    @e2e_test(tier=3, areas=("FA-3", "FA-7"))
    def test_fa3_fa7_tmtransaction_canonical_blob_vs_rpc_and_tmledgerdata(self) -> None:
        alice = make_account()
        dom193 = (b"z" * 193).hex().upper()
        memo_hex = b"overlay-vl-193".hex().upper()

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=False, quorum=1)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            start_seq = current_validated_seq(rpc)

            tx = {
                "TransactionType": "AccountSet",
                "Account": alice.classic_address,
                "Domain": dom193,
                "TransferRate": 1_002_000_000,
                "Memos": [{"Memo": {"MemoData": memo_hex}}],
                "Fee": "10",
                "Sequence": account_seq(rpc, alice.classic_address),
            }
            _, blob, tid = sign_tx_single(tx, alice)

            with OverlayPeerClient("127.0.0.1", node.config.peer_port) as peer:
                peer.send_message(
                    TMTransaction(raw_transaction=blob, status=TransactionStatus.NEW)
                )
                vtx = rpc.wait_for_tx(tid.hex().upper(), start_ledger=start_seq, timeout=30.0)
                self.assertEqual(_tx_body(vtx)["Domain"].upper(), dom193)

                ad = rpc.account_info(alice.classic_address)["account_data"]
                self.assertEqual(str(ad["Domain"]).upper(), dom193)
                self.assertEqual(int(ad["TransferRate"]), 1_002_000_000)

                lres = rpc.ledger(ledger_index="validated")
                lgr = lres["ledger"]
                lhash_hex = str(lgr.get("ledger_hash") or lres["ledger_hash"]).upper()
                lseq = int(lgr.get("ledger_index") or lres["ledger_index"])

                peer.send_message(
                    TMGetLedger(
                        itype=LedgerInfoType.BASE,
                        ltype=LedgerType.CLOSED,
                        ledger_hash=bytes.fromhex(lhash_hex),
                        request_cookie=307,
                    )
                )
                _, ldata = peer.wait_for(
                    lambda mt, m: mt == MessageType.LEDGER_DATA
                    and isinstance(m, TMLedgerData)
                    and m.request_cookie == 307,
                    timeout=10.0,
                )
                self.assertEqual(ldata.ledger_hash.hex().upper(), lhash_hex)
                if ldata.ledger_seq:
                    self.assertEqual(ldata.ledger_seq, lseq)

    @e2e_test(tier=3, areas=("FA-3", "FA-8"))
    def test_fa3_fa8_consensus_info_and_expanded_ledger_rpc_across_closes(self) -> None:
        alice = make_account()
        bob = make_account()
        memo_hex = b"consensus-expanded-memo".hex().upper()

        with self.make_cluster() as cm:
            cm.create_cluster(num_nodes=3, quorum=3)
            rpcs = cm.start_all()

            fund_account(rpcs[0], alice.classic_address, drops=100_000_000)
            fund_account(rpcs[0], bob.classic_address, drops=20_000_000)

            vtx, tid_hex = submit_tx(
                rpcs[0],
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "5000000",
                    "DestinationTag": 909,
                    "Memos": [{"Memo": {"MemoData": memo_hex}}],
                    "Fee": "10",
                    "Sequence": account_seq(rpcs[0], alice.classic_address),
                },
                alice,
                expected_result="tesSUCCESS",
            )
            cinfo = rpcs[0].consensus_info()["info"]
            self.assertIn(
                str(cinfo["phase"]).lower(), {"open", "establish", "processing", "accepted"}
            )
            self.assertIsInstance(cinfo["proposing"], bool)

            tx_seq = int(vtx["ledger_index"])
            wait_for_cluster_convergence(rpcs, tx_seq, timeout=30.0)

            expanded_lgrs = [
                rpc.ledger(ledger_index=tx_seq, transactions=True, expand=True) for rpc in rpcs
            ]
            lhashes = {assert_ledger_lwr_hash(self, r) for r in expanded_lgrs}
            ahashes = {str(r["ledger"]["account_hash"]).upper() for r in expanded_lgrs}
            thashes = {str(r["ledger"]["transaction_hash"]).upper() for r in expanded_lgrs}
            self.assertEqual(len(lhashes), 1)
            self.assertEqual(len(ahashes), 1)
            self.assertEqual(len(thashes), 1)

            for r in expanded_lgrs:
                txs = r["ledger"].get("transactions") or []
                matched = [
                    t
                    for t in txs
                    if isinstance(t, dict)
                    and str(t.get("hash") or _tx_body(t).get("hash") or "").upper() == tid_hex
                ]
                self.assertEqual(len(matched), 1)
                body = _tx_body(matched[0])
                self.assertEqual(int(body["DestinationTag"]), 909)
                self.assertEqual(body["Memos"][0]["Memo"]["MemoData"].upper(), memo_hex)

    @e2e_test(tier=3, areas=("FA-4", "FA-5"))
    def test_fa4_fa5_tec_rollback_consumes_ticket_and_preserves_drops_invariant(self) -> None:
        alice = make_account()
        ghost = make_account()

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, alice.classic_address, drops=100_000_000)

            t_base = account_seq(rpc, alice.classic_address)
            t1 = t_base + 1
            submit_tx(
                rpc,
                {
                    "TransactionType": "TicketCreate",
                    "Account": alice.classic_address,
                    "TicketCount": 2,
                    "Fee": "10",
                    "Sequence": t_base,
                },
                alice,
            )
            seq_after_ticket = account_seq(rpc, alice.classic_address)
            self.assertEqual(seq_after_ticket, t_base + 3)
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 2
            )

            coins_before = int(rpc.ledger(ledger_index="validated")["ledger"]["total_coins"])
            vtx, _ = submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": ghost.classic_address,
                    "Amount": "5000000",  # < 10 XRP ReserveBase -> tecNO_DST_INSUF_XRP
                    "Fee": "25",
                    "Sequence": 0,
                    "TicketSequence": t1,
                },
                alice,
                expected_result="tecNO_DST_INSUF_XRP",
                wait_validated=True,
            )

            lres_after = rpc.ledger(ledger_index=vtx["ledger_index"])
            assert_ledger_lwr_hash(self, lres_after)
            self.assertEqual(coins_before - int(lres_after["ledger"]["total_coins"]), 25)
            assert_rpc_error(
                self,
                rpc.account_info(ghost.classic_address, raise_on_error=False),
                {"actNotFound"},
                {19},
            )
            alice_after = rpc.account_info(alice.classic_address)["account_data"]
            self.assertEqual(int(alice_after["Sequence"]), seq_after_ticket)
            self.assertEqual(int(alice_after["OwnerCount"]), 1)

            # Ticket t1 was consumed by tec* rollback, so reuse fails tefNO_TICKET
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": ghost.classic_address,
                    "Amount": "20000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t1,
                },
                alice,
                expected_result="tefNO_TICKET",
                wait_validated=False,
            )

    @e2e_test(tier=3, areas=("FA-4", "FA-6"))
    def test_fa4_fa6_offer_escrow_reserve_and_500drop_fee_drops_conservation(self) -> None:
        gw = make_account()
        alice = make_account()
        bob = make_account()

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            fund_account(rpc, gw.classic_address, drops=50_000_000)
            fund_account(rpc, alice.classic_address, drops=100_000_000)
            fund_account(rpc, bob.classic_address, drops=50_000_000)

            coins_start = int(rpc.ledger(ledger_index="validated")["ledger"]["total_coins"])
            cur_close = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))

            offer_seq = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": alice.classic_address,
                    "TakerPays": {"currency": "USD", "issuer": gw.classic_address, "value": "10"},
                    "TakerGets": "10000000",
                    "Fee": "10",
                    "Sequence": offer_seq,
                },
                alice,
            )
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 1
            )

            esc_seq = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "15000000",
                    "Condition": ESCROW_CB1,
                    "CancelAfter": cur_close + 300,
                    "Fee": "10",
                    "Sequence": esc_seq,
                },
                alice,
            )
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 2
            )

            # Wrong fulfillment burns 500 drops via tecCRYPTOCONDITION_ERROR
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowFinish",
                    "Account": bob.classic_address,
                    "Owner": alice.classic_address,
                    "OfferSequence": esc_seq,
                    "Condition": ESCROW_CB1,
                    "Fulfillment": ESCROW_FB2,
                    "Fee": "500",
                    "Sequence": account_seq(rpc, bob.classic_address),
                },
                bob,
                expected_result="tecCRYPTOCONDITION_ERROR",
                wait_validated=True,
            )
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 2
            )

            # Valid fulfillment burns 500 drops and releases 15 XRP
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowFinish",
                    "Account": bob.classic_address,
                    "Owner": alice.classic_address,
                    "OfferSequence": esc_seq,
                    "Condition": ESCROW_CB1,
                    "Fulfillment": ESCROW_FB1,
                    "Fee": "500",
                    "Sequence": account_seq(rpc, bob.classic_address),
                },
                bob,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(
                int(rpc.account_info(alice.classic_address)["account_data"]["OwnerCount"]), 1
            )
            self.assertEqual(
                int(rpc.account_info(bob.classic_address)["account_data"]["Balance"]),
                50_000_000 + 15_000_000 - 1000,
            )

            # OfferCancel drops OwnerCount to 0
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

            lres_end = rpc.ledger(ledger_index="validated")
            assert_ledger_lwr_hash(self, lres_end)
            coins_end = int(lres_end["ledger"]["total_coins"])
            self.assertEqual(coins_start - coins_end, 10 + 10 + 500 + 500 + 10)

    @e2e_test(tier=3, areas=("FA-4", "FA-7"))
    def test_fa4_fa7_tmget_ledger_base_and_tx_state_nodes_match_lwr_roots(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=False, quorum=1)
            rpc = node.start()
            fund_account(rpc, make_account().classic_address, drops=25_000_000)

            lres = rpc.wait_for_ledger(2)
            lhash_hex = assert_ledger_lwr_hash(self, lres)
            lhash = bytes.fromhex(lhash_hex)

            with OverlayPeerClient("127.0.0.1", node.config.peer_port) as peer:
                peer.send_message(
                    TMGetLedger(
                        itype=LedgerInfoType.BASE,
                        ltype=LedgerType.CLOSED,
                        ledger_hash=lhash,
                        request_cookie=407,
                    )
                )
                _, ldata = peer.wait_for(
                    lambda mt, m: mt == MessageType.LEDGER_DATA
                    and isinstance(m, TMLedgerData)
                    and m.request_cookie == 407,
                    timeout=10.0,
                )
                self.assertEqual(ldata.ledger_hash, lhash)
                self.assertGreater(len(ldata.nodes), 0)
                if len(ldata.nodes[0].nodedata) == 118:
                    hdr = LedgerHeader.deserialize_body(ldata.nodes[0].nodedata)
                    self.assertEqual(hdr.compute_hash(), lhash)

                for cookie, itype in (
                    (408, LedgerInfoType.AS_NODE),
                    (409, LedgerInfoType.TX_NODE),
                ):
                    peer.send_message(
                        TMGetLedger(
                            itype=itype,
                            ltype=LedgerType.CLOSED,
                            ledger_hash=lhash,
                            node_ids=[b"\x00" * 33],
                            request_cookie=cookie,
                        )
                    )
                    _, resp = peer.wait_for(
                        lambda mt, m, ck=cookie: mt == MessageType.LEDGER_DATA
                        and isinstance(m, TMLedgerData)
                        and m.request_cookie == ck,
                        timeout=10.0,
                    )
                    self.assertEqual(resp.ledger_hash, lhash)

            self.assertEqual(rpc.server_info()["status"], "success")

    @e2e_test(tier=3, areas=("FA-4", "FA-8"))
    def test_fa4_fa8_multi_node_bit_exact_merkle_roots_with_mixed_tes_and_tec(self) -> None:
        alice = make_account()
        bob = make_account()
        carol = make_account()
        ghost = make_account()

        with self.make_cluster() as cm:
            cm.create_cluster(num_nodes=3, quorum=3)
            rpcs = cm.start_all()

            fund_account(rpcs[0], alice.classic_address, drops=100_000_000)
            wait_for_cluster_convergence(rpcs, current_validated_seq(rpcs[0]), timeout=30.0)
            fund_account(rpcs[1], bob.classic_address, drops=20_000_000)
            wait_for_cluster_convergence(rpcs, current_validated_seq(rpcs[1]), timeout=30.0)
            fund_account(rpcs[2], carol.classic_address, drops=100_000_000)
            wait_for_cluster_convergence(rpcs, current_validated_seq(rpcs[2]), timeout=30.0)

            base_seq = max(current_validated_seq(r) for r in rpcs)
            conv_before = wait_for_cluster_convergence(rpcs, base_seq, timeout=30.0)
            coins_before = int(conv_before[0]["ledger"]["total_coins"])

            _, b_pay, tid_pay = sign_tx_single(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "10000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpcs[0], alice.classic_address),
                },
                alice,
            )
            _, b_tec, tid_tec = sign_tx_single(
                {
                    "TransactionType": "Payment",
                    "Account": carol.classic_address,
                    "Destination": ghost.classic_address,
                    "Amount": "5000000",
                    "Fee": "15",
                    "Sequence": account_seq(rpcs[2], carol.classic_address),
                },
                carol,
            )
            _, b_aset, tid_aset = sign_tx_single(
                {
                    "TransactionType": "AccountSet",
                    "Account": bob.classic_address,
                    "Domain": b"consensus.xrpl".hex().upper(),
                    "Fee": "12",
                    "Sequence": account_seq(rpcs[1], bob.classic_address),
                },
                bob,
            )

            rpcs[0].submit_and_assert(b_pay, expected_result="tesSUCCESS")
            rpcs[1].submit_and_assert(b_tec, expected_result="tecNO_DST_INSUF_XRP")
            rpcs[2].submit_and_assert(b_aset, expected_result="tesSUCCESS")

            v1 = rpcs[0].wait_for_tx(tid_pay.hex().upper(), start_ledger=base_seq, timeout=30.0)
            v2 = rpcs[0].wait_for_tx(tid_tec.hex().upper(), start_ledger=base_seq, timeout=30.0)
            v3 = rpcs[0].wait_for_tx(tid_aset.hex().upper(), start_ledger=base_seq, timeout=30.0)
            end_seq = max(int(v1["ledger_index"]), int(v2["ledger_index"]), int(v3["ledger_index"]))

            converged = wait_for_cluster_convergence(rpcs, end_seq, timeout=30.0)
            lhashes = {assert_ledger_lwr_hash(self, r) for r in converged.values()}
            ahashes = {str(r["ledger"]["account_hash"]).upper() for r in converged.values()}
            thashes = {str(r["ledger"]["transaction_hash"]).upper() for r in converged.values()}
            self.assertEqual(len(lhashes), 1)
            self.assertEqual(len(ahashes), 1)
            self.assertEqual(len(thashes), 1)

            coins_after = int(converged[0]["ledger"]["total_coins"])
            self.assertEqual(coins_before - coins_after, 37)

    @e2e_test(tier=3, areas=("FA-5", "FA-6"))
    def test_fa5_fa6_transfer_rate_sendmax_and_ticket_created_offer_escrow(self) -> None:
        gw = make_account()
        u1 = make_account()
        u2 = make_account()

        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            for acct in (gw, u1, u2):
                fund_account(rpc, acct.classic_address, drops=100_000_000)

            # 1% transfer fee (1_010_000_000)
            submit_tx(
                rpc,
                {
                    "TransactionType": "AccountSet",
                    "Account": gw.classic_address,
                    "SetFlag": ASF_DEFAULT_RIPPLE,
                    "TransferRate": 1_010_000_000,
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
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "200"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, gw.classic_address),
                },
                gw,
            )

            # Without SendMax -> tecPATH_PARTIAL (100 < 101 required)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": u1.classic_address,
                    "Destination": u2.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "100"},
                    "Flags": TF_NO_RIPPLE_DIRECT,
                    "Paths": [[{"account": gw.classic_address}]],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u1.classic_address),
                },
                u1,
                expected_result="tecPATH_PARTIAL",
                wait_validated=True,
            )

            # With SendMax=101 USD -> tesSUCCESS (u1 pays 101, u2 receives 100)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": u1.classic_address,
                    "Destination": u2.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "100"},
                    "SendMax": {"currency": "USD", "issuer": gw.classic_address, "value": "101"},
                    "Flags": TF_NO_RIPPLE_DIRECT,
                    "Paths": [[{"account": gw.classic_address}]],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u1.classic_address),
                },
                u1,
                expected_result="tesSUCCESS",
            )
            # Verify u2 holds exact 100 USD via direct redemption (0% fee to issuer)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": u2.classic_address,
                    "Destination": gw.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "100"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u2.classic_address),
                },
                u2,
                expected_result="tesSUCCESS",
            )

            # Ticket-created OfferCreate/OfferCancel + EscrowCreate/EscrowFinish
            t_base = account_seq(rpc, u1.classic_address)
            t1, t2 = t_base + 1, t_base + 2
            submit_tx(
                rpc,
                {
                    "TransactionType": "TicketCreate",
                    "Account": u1.classic_address,
                    "TicketCount": 2,
                    "Fee": "10",
                    "Sequence": t_base,
                },
                u1,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": u1.classic_address,
                    "TakerPays": "10000000",
                    "TakerGets": {"currency": "USD", "issuer": gw.classic_address, "value": "10"},
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t1,
                },
                u1,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCancel",
                    "Account": u1.classic_address,
                    "OfferSequence": t1,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u1.classic_address),
                },
                u1,
            )

            cur_close = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))
            ripple_now = int(time.time()) - 946_684_800
            finish_after = max(cur_close + 2, ((ripple_now + 5) // 10 + 1) * 10)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": u1.classic_address,
                    "Destination": u2.classic_address,
                    "Amount": "10000000",
                    "FinishAfter": finish_after,
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t2,
                },
                u1,
            )
            wait_for_close_time(rpc, finish_after, strict=True, timeout=45.0)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowFinish",
                    "Account": u2.classic_address,
                    "Owner": u1.classic_address,
                    "OfferSequence": t2,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, u2.classic_address),
                },
                u2,
                expected_result="tesSUCCESS",
            )
            self.assertEqual(
                int(rpc.account_info(u1.classic_address)["account_data"]["OwnerCount"]), 1
            )

    @e2e_test(tier=3, areas=("FA-5", "FA-7"))
    def test_fa5_fa7_overlay_tmtransaction_multisig_and_tickets(self) -> None:
        alice = make_account()
        s1 = make_account(KeyType.ED25519)
        dst = make_account()

        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=2, quorum=2)
            rpcs = cm.start_all()

            fund_account(rpcs[0], alice.classic_address, drops=100_000_000)
            fund_account(rpcs[0], dst.classic_address, drops=20_000_000)

            submit_tx(
                rpcs[0],
                {
                    "TransactionType": "SignerListSet",
                    "Account": alice.classic_address,
                    "SignerQuorum": 2,
                    "SignerEntries": [
                        {"SignerEntry": {"Account": s1.classic_address, "SignerWeight": 2}},
                    ],
                    "Fee": "10",
                    "Sequence": account_seq(rpcs[0], alice.classic_address),
                },
                alice,
            )
            t_base = account_seq(rpcs[0], alice.classic_address)
            t1, t2 = t_base + 1, t_base + 2
            submit_tx(
                rpcs[0],
                {
                    "TransactionType": "TicketCreate",
                    "Account": alice.classic_address,
                    "TicketCount": 2,
                    "Fee": "10",
                    "Sequence": t_base,
                },
                alice,
            )
            start_seq = current_validated_seq(rpcs[1])

            _, blob_ms, tid_ms = sign_tx_multisign(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "15000000",
                    "Fee": "20",
                    "Sequence": 0,
                    "TicketSequence": t2,
                },
                [(s1.classic_address, s1)],
            )
            _, blob_ss, tid_ss = sign_tx_single(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "5000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t1,
                },
                alice,
            )

            with OverlayPeerClient("127.0.0.1", nodes[0].config.peer_port) as peer:
                peer.send_message(
                    TMTransaction(raw_transaction=blob_ms, status=TransactionStatus.NEW)
                )
                peer.send_message(
                    TMTransaction(raw_transaction=blob_ss, status=TransactionStatus.NEW)
                )
                rpcs[1].wait_for_tx(tid_ms.hex().upper(), start_ledger=start_seq, timeout=30.0)
                rpcs[1].wait_for_tx(tid_ss.hex().upper(), start_ledger=start_seq, timeout=30.0)

            self.assertEqual(
                int(rpcs[1].account_info(alice.classic_address)["account_data"]["OwnerCount"]), 1
            )
            self.assertEqual(
                str(rpcs[1].account_info(dst.classic_address)["account_data"]["Balance"]),
                "40000000",
            )

    @e2e_test(tier=3, areas=("FA-5", "FA-8"))
    def test_fa5_fa8_consensus_ticket_out_of_order_and_seq_coexistence(self) -> None:
        alice = make_account()
        dst = make_account()

        with self.make_cluster() as cm:
            cm.create_cluster(num_nodes=3, quorum=3)
            rpcs = cm.start_all()

            fund_account(rpcs[0], alice.classic_address, drops=100_000_000)
            fund_account(rpcs[0], dst.classic_address, drops=20_000_000)

            t_base = account_seq(rpcs[0], alice.classic_address)
            t1, t3 = t_base + 1, t_base + 3
            next_seq = t_base + 4
            submit_tx(
                rpcs[0],
                {
                    "TransactionType": "TicketCreate",
                    "Account": alice.classic_address,
                    "TicketCount": 3,
                    "Fee": "10",
                    "Sequence": t_base,
                },
                alice,
            )
            base_seq = current_validated_seq(rpcs[0])
            wait_for_cluster_convergence(rpcs, base_seq, timeout=30.0)

            _, b_t3, tid_t3 = sign_tx_single(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "3000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t3,
                },
                alice,
            )
            _, b_t1, tid_t1 = sign_tx_single(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t1,
                },
                alice,
            )
            _, b_seq, tid_seq = sign_tx_single(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": dst.classic_address,
                    "Amount": "2000000",
                    "Fee": "10",
                    "Sequence": next_seq,
                },
                alice,
            )

            rpcs[0].submit_and_assert(b_t3, expected_result="tesSUCCESS")
            rpcs[1].submit_and_assert(b_t1, expected_result="tesSUCCESS")
            rpcs[2].submit_and_assert(b_seq, expected_result="tesSUCCESS")

            v1 = rpcs[0].wait_for_tx(tid_t3.hex().upper(), start_ledger=base_seq, timeout=30.0)
            v2 = rpcs[0].wait_for_tx(tid_t1.hex().upper(), start_ledger=base_seq, timeout=30.0)
            v3 = rpcs[0].wait_for_tx(tid_seq.hex().upper(), start_ledger=base_seq, timeout=30.0)
            end_seq = max(int(v1["ledger_index"]), int(v2["ledger_index"]), int(v3["ledger_index"]))

            converged = wait_for_cluster_convergence(rpcs, end_seq, timeout=30.0)
            lhashes = {assert_ledger_lwr_hash(self, r) for r in converged.values()}
            thashes = {str(r["ledger"]["transaction_hash"]).upper() for r in converged.values()}
            self.assertEqual(len(lhashes), 1)
            self.assertEqual(len(thashes), 1)

            alice_data = rpcs[0].account_info(alice.classic_address)["account_data"]
            self.assertEqual(int(alice_data["Sequence"]), next_seq + 1)
            self.assertEqual(int(alice_data["OwnerCount"]), 1)
            self.assertEqual(
                str(rpcs[0].account_info(dst.classic_address)["account_data"]["Balance"]),
                "26000000",
            )

    @e2e_test(tier=3, areas=("FA-6", "FA-7", "FA-8"))
    def test_fa6_fa7_fa8_overlay_offer_escrow_and_consensus_expiration_close_time(self) -> None:
        gw = make_account()
        alice = make_account()
        carol = make_account()
        bob = make_account()

        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=3, quorum=3)
            rpcs = cm.start_all()

            for acct in (gw, alice, carol, bob):
                fund_account(rpcs[0], acct.classic_address, drops=100_000_000)

            base_seq = current_validated_seq(rpcs[0])
            wait_for_cluster_convergence(rpcs, base_seq, timeout=30.0)
            ct0 = int(rpcs[0].ledger(ledger_index="validated")["ledger"].get("close_time", 0))

            _, blob_exp_offer, tid_exp_offer = sign_tx_single(
                {
                    "TransactionType": "OfferCreate",
                    "Account": alice.classic_address,
                    "TakerPays": {"currency": "USD", "issuer": gw.classic_address, "value": "10"},
                    "TakerGets": "10000000",
                    "Expiration": max(1, ct0 - 5),
                    "Fee": "10",
                    "Sequence": account_seq(rpcs[0], alice.classic_address),
                },
                alice,
            )
            esc_seq = account_seq(rpcs[0], carol.classic_address)
            ct0 = int(rpcs[0].ledger(ledger_index="validated")["ledger"].get("close_time", 0))
            ripple_now = int(time.time()) - 946_684_800
            finish_after = max(ct0 + 2, ((ripple_now + 5) // 10 + 1) * 10)
            _, blob_esc, tid_esc = sign_tx_single(
                {
                    "TransactionType": "EscrowCreate",
                    "Account": carol.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "12000000",
                    "FinishAfter": finish_after,
                    "Fee": "10",
                    "Sequence": esc_seq,
                },
                carol,
            )

            seen_types: set[int] = set()
            required = {
                int(MessageType.PROPOSE_LEDGER),
                int(MessageType.VALIDATION),
                int(MessageType.STATUS_CHANGE),
            }
            with OverlayPeerClient("127.0.0.1", nodes[0].config.peer_port) as peer:
                peer.send_message(
                    TMTransaction(raw_transaction=blob_exp_offer, status=TransactionStatus.NEW)
                )
                peer.send_message(
                    TMTransaction(raw_transaction=blob_esc, status=TransactionStatus.NEW)
                )

                def _saw_overlay(mt: int, msg: Any) -> bool:
                    if mt in required:
                        if mt == MessageType.PROPOSE_LEDGER:
                            self.assertIsInstance(msg, TMProposeSet)
                        elif mt == MessageType.VALIDATION:
                            self.assertIsInstance(msg, TMValidation)
                        elif mt == MessageType.STATUS_CHANGE:
                            self.assertIsInstance(msg, TMStatusChange)
                        seen_types.add(mt)
                    return required.issubset(seen_types)

                peer.wait_for(_saw_overlay, timeout=30.0)

            vtx_exp = rpcs[0].wait_for_tx(
                tid_exp_offer.hex().upper(), start_ledger=base_seq, timeout=30.0
            )
            self.assertEqual(_tx_meta_result(vtx_exp), "tecEXPIRED")
            self.assertEqual(
                int(rpcs[0].account_info(alice.classic_address)["account_data"]["OwnerCount"]), 0
            )

            vtx_esc = rpcs[0].wait_for_tx(tid_esc.hex().upper(), start_ledger=base_seq, timeout=30.0)
            wait_for_close_time(rpcs[0], finish_after, strict=True, timeout=60.0)
            rpcs[1].wait_for_ledger(int(vtx_esc["ledger_index"]), timeout=30.0)
            wait_for_close_time(rpcs[1], finish_after, strict=True, timeout=60.0)

            bob_bal_pre = int(rpcs[1].account_info(bob.classic_address)["account_data"]["Balance"])
            _, blob_fin, tid_fin = sign_tx_single(
                {
                    "TransactionType": "EscrowFinish",
                    "Account": bob.classic_address,
                    "Owner": carol.classic_address,
                    "OfferSequence": esc_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpcs[1], bob.classic_address),
                },
                bob,
            )
            fin_start = current_validated_seq(rpcs[1])
            with OverlayPeerClient("127.0.0.1", nodes[1].config.peer_port) as peer1:
                peer1.send_message(
                    TMTransaction(raw_transaction=blob_fin, status=TransactionStatus.NEW)
                )
            vtx_fin = rpcs[1].wait_for_tx(
                tid_fin.hex().upper(), start_ledger=fin_start, timeout=30.0
            )
            end_seq = int(vtx_fin["ledger_index"])
            converged = wait_for_cluster_convergence(rpcs, end_seq, timeout=30.0)
            lhashes = {assert_ledger_lwr_hash(self, r) for r in converged.values()}
            self.assertEqual(len(lhashes), 1)
            self.assertEqual(
                int(rpcs[0].account_info(bob.classic_address)["account_data"]["Balance"]),
                bob_bal_pre + 12_000_000 - 10,
            )
            self.assertEqual(
                int(rpcs[0].account_info(carol.classic_address)["account_data"]["OwnerCount"]), 0
            )
