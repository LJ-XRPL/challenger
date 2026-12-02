"""Tier 4 Real-World Multi-Validator Application Scenarios (6 scenarios)."""

from __future__ import annotations

import select
import time
from collections import defaultdict
from typing import Any

from harness.cluster import load_mainnet_amendments
from harness.codec import (
    ASF_DEFAULT_RIPPLE,
    ASF_DISABLE_MASTER,
    TF_NO_RIPPLE_DIRECT,
    VF_FULL_VALIDATION,
    VF_FULLY_CANONICAL_SIG,
    decode_validation,
    encode_validation,
    sign_tx_multisign,
    sign_tx_single,
    verify_validation,
)
from harness.crypto import (
    KeyType,
    amendment_id,
    derive_node_keypair,
    encode_seed,
    generate_seed,
)
from harness.overlay import (
    LedgerInfoType,
    LedgerType,
    MessageType,
    NodeEvent,
    NodeStatus,
    OverlayPeerClient,
    PingType,
    TMGetLedger,
    TMLedgerData,
    TMPing,
    TMProposeSet,
    TMStatusChange,
    TMValidation,
)
from harness.rpc import RpcError, RpcTransportError, wait_for_cluster_convergence, wait_until
from tests._base import (
    ESCROW_CB1,
    ESCROW_FB1,
    E2ELiveTestCase,
    GENESIS_ADDRESS,
    GENESIS_KEYPAIR,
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

TIER = 4


@e2e_test(tier=4)
class TestTier4Scenarios(E2ELiveTestCase):
    @e2e_test(tier=4, areas=("FA-1", "FA-2", "FA-4", "FA-5", "FA-8"))
    def test_scenario_1_five_validator_unl_progression(self) -> None:
        secp_a = make_account(KeyType.SECP256K1)
        ed_a = make_account(KeyType.ED25519)
        secp_b = make_account(KeyType.SECP256K1)
        ed_b = make_account(KeyType.ED25519)
        rk_ed = make_account(KeyType.ED25519)
        self.assertEqual(ed_a.public_key[0], 0xED)
        self.assertEqual(ed_b.public_key[0], 0xED)

        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=5, quorum=4, full_mesh=True)
            rpcs = cm.start_all()
            unl_pubs = {n.keypair.public_key for n in nodes}

            for idx, acct in enumerate((secp_a, ed_a, secp_b, ed_b)):
                target_rpc = rpcs[idx % 5]
                fund_account(target_rpc, acct.classic_address, drops=100_000_000)
                wait_for_cluster_convergence(
                    rpcs, current_validated_seq(target_rpc), timeout=30.0
                )

            by_lhash: dict[str, set[bytes]] = defaultdict(set)
            quorum_val_hash: list[str] = []

            with OverlayPeerClient("127.0.0.1", nodes[0].config.peer_port) as peer:
                # 1) AccountSet on secp_a
                vtx_as, _ = submit_tx(
                    rpcs[0],
                    {
                        "TransactionType": "AccountSet",
                        "Account": secp_a.classic_address,
                        "SetFlag": ASF_DEFAULT_RIPPLE,
                        "Domain": b"unl-progression.xrpl".hex().upper(),
                        "Fee": "10",
                        "Sequence": account_seq(rpcs[0], secp_a.classic_address),
                    },
                    secp_a,
                )

                # 2) SetRegularKey + regular-key Payment on ed_a
                vtx_rk, _ = submit_tx(
                    rpcs[1],
                    {
                        "TransactionType": "SetRegularKey",
                        "Account": ed_a.classic_address,
                        "RegularKey": rk_ed.classic_address,
                        "Fee": "10",
                        "Sequence": account_seq(rpcs[1], ed_a.classic_address),
                    },
                    ed_a,
                )
                rpcs[2].wait_for_ledger(int(vtx_rk["ledger_index"]), timeout=30.0)
                submit_tx(
                    rpcs[2],
                    {
                        "TransactionType": "Payment",
                        "Account": ed_a.classic_address,
                        "Destination": secp_b.classic_address,
                        "Amount": "5000000",
                        "Fee": "10",
                        "Sequence": account_seq(rpcs[2], ed_a.classic_address),
                    },
                    rk_ed,
                )

                # 3) TrustSet + OfferCreate + OfferCancel on ed_b
                rpcs[3].wait_for_ledger(int(vtx_as["ledger_index"]), timeout=30.0)
                vtx_trust, _ = submit_tx(
                    rpcs[3],
                    {
                        "TransactionType": "TrustSet",
                        "Account": ed_b.classic_address,
                        "LimitAmount": {
                            "currency": "USD",
                            "issuer": secp_a.classic_address,
                            "value": "500",
                        },
                        "Fee": "10",
                        "Sequence": account_seq(rpcs[3], ed_b.classic_address),
                    },
                    ed_b,
                )
                rpcs[4].wait_for_ledger(int(vtx_trust["ledger_index"]), timeout=30.0)
                offer_seq = account_seq(rpcs[4], ed_b.classic_address)
                vtx_offer, _ = submit_tx(
                    rpcs[4],
                    {
                        "TransactionType": "OfferCreate",
                        "Account": ed_b.classic_address,
                        "TakerPays": {
                            "currency": "USD",
                            "issuer": secp_a.classic_address,
                            "value": "10",
                        },
                        "TakerGets": "10000000",
                        "Fee": "10",
                        "Sequence": offer_seq,
                    },
                    ed_b,
                )
                rpcs[0].wait_for_ledger(int(vtx_offer["ledger_index"]), timeout=30.0)
                vtx_cancel, _ = submit_tx(
                    rpcs[0],
                    {
                        "TransactionType": "OfferCancel",
                        "Account": ed_b.classic_address,
                        "OfferSequence": offer_seq,
                        "Fee": "10",
                        "Sequence": account_seq(rpcs[0], ed_b.classic_address),
                    },
                    ed_b,
                )

                # 4) TicketCreate(2) + out-of-order execution on secp_b
                t_base = account_seq(rpcs[1], secp_b.classic_address)
                t1, t2 = t_base + 1, t_base + 2
                vtx_tkt, _ = submit_tx(
                    rpcs[1],
                    {
                        "TransactionType": "TicketCreate",
                        "Account": secp_b.classic_address,
                        "TicketCount": 2,
                        "Fee": "10",
                        "Sequence": t_base,
                    },
                    secp_b,
                )
                rpcs[2].wait_for_ledger(int(vtx_tkt["ledger_index"]), timeout=30.0)
                vtx_t2, _ = submit_tx(
                    rpcs[2],
                    {
                        "TransactionType": "Payment",
                        "Account": secp_b.classic_address,
                        "Destination": secp_a.classic_address,
                        "Amount": "1000000",
                        "Fee": "10",
                        "Sequence": 0,
                        "TicketSequence": t2,
                    },
                    secp_b,
                )
                rpcs[3].wait_for_ledger(int(vtx_t2["ledger_index"]), timeout=30.0)
                vtx_t1, _ = submit_tx(
                    rpcs[3],
                    {
                        "TransactionType": "Payment",
                        "Account": secp_b.classic_address,
                        "Destination": secp_a.classic_address,
                        "Amount": "1000000",
                        "Fee": "10",
                        "Sequence": 0,
                        "TicketSequence": t1,
                    },
                    secp_b,
                )

                wait_for_cluster_convergence(
                    rpcs,
                    max(int(vtx_cancel["ledger_index"]), int(vtx_t1["ledger_index"])),
                    timeout=30.0,
                )

                # 5) Multi-tx close across distinct validators until >= 13 validated ledgers (12+ closes)
                while current_validated_seq(rpcs[0]) < 13:
                    loop_seq0 = current_validated_seq(rpcs[0])
                    _, b1, tid1 = sign_tx_single(
                        {
                            "TransactionType": "Payment",
                            "Account": secp_a.classic_address,
                            "Destination": ed_a.classic_address,
                            "Amount": "100000",
                            "Fee": "10",
                            "Sequence": account_seq(rpcs[0], secp_a.classic_address),
                        },
                        secp_a,
                    )
                    _, b2, tid2 = sign_tx_single(
                        {
                            "TransactionType": "Payment",
                            "Account": ed_b.classic_address,
                            "Destination": secp_b.classic_address,
                            "Amount": "100000",
                            "Fee": "10",
                            "Sequence": account_seq(rpcs[4], ed_b.classic_address),
                        },
                        ed_b,
                    )
                    rpcs[0].submit_and_assert(b1, expected_result="tesSUCCESS")
                    rpcs[4].submit_and_assert(b2, expected_result="tesSUCCESS")
                    vtx1 = rpcs[0].wait_for_tx(
                        tid1.hex().upper(), start_ledger=loop_seq0, timeout=30.0
                    )
                    vtx2 = rpcs[0].wait_for_tx(
                        tid2.hex().upper(), start_ledger=loop_seq0, timeout=30.0
                    )
                    rpcs[4].wait_for_ledger(
                        max(int(vtx1["ledger_index"]), int(vtx2["ledger_index"])),
                        timeout=30.0,
                    )

                # Trigger one more close while listening for >= 4/5 VAL\0 validations on wire
                _, b_tail, _ = sign_tx_single(
                    {
                        "TransactionType": "Payment",
                        "Account": secp_a.classic_address,
                        "Destination": secp_b.classic_address,
                        "Amount": "100000",
                        "Fee": "10",
                        "Sequence": account_seq(rpcs[0], secp_a.classic_address),
                    },
                    secp_a,
                )
                rpcs[0].submit_and_assert(b_tail, expected_result="tesSUCCESS")

                def _collect_quorum_val(mt: int, msg: Any) -> bool:
                    if mt != MessageType.VALIDATION or not isinstance(msg, TMValidation):
                        return False
                    self.assertTrue(
                        verify_validation(msg.validation, require_fully_canonical=True)
                    )
                    vobj = decode_validation(msg.validation)
                    pk = bytes.fromhex(str(vobj["SigningPubKey"]))
                    lh = str(vobj["LedgerHash"]).upper()
                    if pk in unl_pubs:
                        by_lhash[lh].add(pk)
                        if len(by_lhash[lh]) >= 4:
                            quorum_val_hash.append(lh)
                            return True
                    return False

                peer.wait_for(_collect_quorum_val, timeout=30.0)

            self.assertGreaterEqual(len(quorum_val_hash), 1)
            target_seq = max(13, current_validated_seq(rpcs[0]))
            wait_for_cluster_convergence(rpcs, target_seq, timeout=40.0)

            for seq in range(2, target_seq + 1):
                lres_list = [rpc.ledger(ledger_index=seq) for rpc in rpcs]
                lhashes = {assert_ledger_lwr_hash(self, r) for r in lres_list}
                ahashes = {str(r["ledger"]["account_hash"]).upper() for r in lres_list}
                thashes = {str(r["ledger"]["transaction_hash"]).upper() for r in lres_list}
                coins = {str(r["ledger"]["total_coins"]) for r in lres_list}
                self.assertEqual(len(lhashes), 1, f"Ledger hash mismatch at seq={seq}")
                self.assertEqual(len(ahashes), 1, f"Account hash mismatch at seq={seq}")
                self.assertEqual(len(thashes), 1, f"Tx hash mismatch at seq={seq}")
                self.assertEqual(len(coins), 1, f"total_coins mismatch at seq={seq}")
                lgr0 = lres_list[0]["ledger"]
                self.assertGreater(int(lgr0["close_time"]), int(lgr0["parent_close_time"]))

    @e2e_test(tier=4, areas=("FA-3", "FA-4", "FA-5", "FA-6"))
    def test_scenario_2_decentralized_economy_lifecycle(self) -> None:
        gw = make_account()
        alice = make_account()
        bob = make_account()
        carol = make_account()
        mm = make_account()

        with self.make_cluster() as cm:
            cm.create_cluster(num_nodes=3, quorum=3)
            rpcs = cm.start_all()
            rpc = rpcs[0]

            for acct in (gw, alice, bob, carol, mm):
                fund_account(rpc, acct.classic_address, drops=200_000_000)

            start_seq = current_validated_seq(rpc)
            coins_start = int(rpc.ledger(ledger_index=start_seq)["ledger"]["total_coins"])
            total_fees = 0

            def _submit_tracked(
                tx: dict[str, Any], kp: Any, expected: str = "tesSUCCESS"
            ) -> dict[str, Any]:
                nonlocal total_fees
                total_fees += int(tx["Fee"])
                vtx, _ = submit_tx(
                    rpc, tx, kp, expected_result=expected, wait_validated=True
                )
                return vtx

            # Gateway enables DefaultRipple and 1% TransferRate (1_010_000_000)
            _submit_tracked(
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

            for user in (alice, bob, carol, mm):
                _submit_tracked(
                    {
                        "TransactionType": "TrustSet",
                        "Account": user.classic_address,
                        "LimitAmount": {
                            "currency": "USD",
                            "issuer": gw.classic_address,
                            "value": "10000",
                        },
                        "Fee": "10",
                        "Sequence": account_seq(rpc, user.classic_address),
                    },
                    user,
                )
                self.assertEqual(
                    int(rpc.account_info(user.classic_address)["account_data"]["OwnerCount"]), 1
                )

            # Issue 500 USD to alice and 500 USD to mm (0% issuance fee)
            for dest in (alice, mm):
                _submit_tracked(
                    {
                        "TransactionType": "Payment",
                        "Account": gw.classic_address,
                        "Destination": dest.classic_address,
                        "Amount": {
                            "currency": "USD",
                            "issuer": gw.classic_address,
                            "value": "500",
                        },
                        "Fee": "10",
                        "Sequence": account_seq(rpc, gw.classic_address),
                    },
                    gw,
                )

            # Alice -> Bob 100 USD with SendMax=101 USD and explicit STPathSet through gw
            _submit_tracked(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "100"},
                    "SendMax": {"currency": "USD", "issuer": gw.classic_address, "value": "101"},
                    "Flags": TF_NO_RIPPLE_DIRECT,
                    "Paths": [[{"account": gw.classic_address}]],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )

            # Bob redeems exact 100 USD to gw (0% redemption fee)
            _submit_tracked(
                {
                    "TransactionType": "Payment",
                    "Account": bob.classic_address,
                    "Destination": gw.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "100"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, bob.classic_address),
                },
                bob,
            )

            # Prove Alice has exactly 399 USD left and 1% fee applies to user->user sends:
            # (a) Alice -> Carol 399 USD with SendMax=399 -> tecPATH_PARTIAL (needs 402.99)
            _submit_tracked(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": carol.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "399"},
                    "SendMax": {"currency": "USD", "issuer": gw.classic_address, "value": "399"},
                    "Flags": TF_NO_RIPPLE_DIRECT,
                    "Paths": [[{"account": gw.classic_address}]],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected="tecPATH_PARTIAL",
            )
            # (b) Alice redeeming 399.01 USD to gw fails tecPATH_PARTIAL, while 399 USD succeeds
            _submit_tracked(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": gw.classic_address,
                    "Amount": {
                        "currency": "USD",
                        "issuer": gw.classic_address,
                        "value": "399.01",
                    },
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
                expected="tecPATH_PARTIAL",
            )
            _submit_tracked(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": gw.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "399"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )

            # DEX crossing: mm posts 100 USD for 50 XRP, carol crosses 50 USD for 25 XRP
            mm_xrp_pre = int(rpc.account_info(mm.classic_address)["account_data"]["Balance"])
            mm_offer_seq = account_seq(rpc, mm.classic_address)
            _submit_tracked(
                {
                    "TransactionType": "OfferCreate",
                    "Account": mm.classic_address,
                    "TakerPays": "50000000",
                    "TakerGets": {
                        "currency": "USD",
                        "issuer": gw.classic_address,
                        "value": "100",
                    },
                    "Fee": "10",
                    "Sequence": mm_offer_seq,
                },
                mm,
            )

            carol_xrp_pre = int(rpc.account_info(carol.classic_address)["account_data"]["Balance"])
            _submit_tracked(
                {
                    "TransactionType": "OfferCreate",
                    "Account": carol.classic_address,
                    "TakerPays": {
                        "currency": "USD",
                        "issuer": gw.classic_address,
                        "value": "50",
                    },
                    "TakerGets": "25000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, carol.classic_address),
                },
                carol,
            )

            self.assertEqual(
                int(rpc.account_info(mm.classic_address)["account_data"]["Balance"]),
                mm_xrp_pre + 25_000_000 - 10,
            )
            self.assertEqual(
                int(rpc.account_info(carol.classic_address)["account_data"]["Balance"]),
                carol_xrp_pre - 25_000_000 - 10,
            )
            self.assertEqual(
                int(rpc.account_info(mm.classic_address)["account_data"]["OwnerCount"]), 2
            )
            self.assertEqual(
                int(rpc.account_info(carol.classic_address)["account_data"]["OwnerCount"]), 1
            )

            # mm cancels remaining half of offer -> OwnerCount returns to 1
            _submit_tracked(
                {
                    "TransactionType": "OfferCancel",
                    "Account": mm.classic_address,
                    "OfferSequence": mm_offer_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, mm.classic_address),
                },
                mm,
            )
            self.assertEqual(
                int(rpc.account_info(mm.classic_address)["account_data"]["OwnerCount"]), 1
            )

            end_seq = current_validated_seq(rpc)
            converged = wait_for_cluster_convergence(rpcs, end_seq, timeout=30.0)
            lhashes = {assert_ledger_lwr_hash(self, r) for r in converged.values()}
            self.assertEqual(len(lhashes), 1)
            coins_end = int(converged[0]["ledger"]["total_coins"])
            self.assertEqual(coins_start - coins_end, total_fees)

    @e2e_test(tier=4, areas=("FA-2", "FA-3", "FA-5", "FA-6"))
    def test_scenario_3_delegation_multisig_tickets_escrow(self) -> None:
        treasury = make_account()
        beneficiary = make_account()
        reg_key = make_account(KeyType.ED25519)
        s1 = make_account(KeyType.ED25519)
        s2 = make_account(KeyType.SECP256K1)
        s3 = make_account(KeyType.ED25519)

        with self.make_cluster() as cm:
            cm.create_cluster(num_nodes=3, quorum=3)
            rpcs = cm.start_all()
            rpc = rpcs[0]

            fund_account(rpc, treasury.classic_address, drops=200_000_000)
            fund_account(rpc, beneficiary.classic_address, drops=50_000_000)

            coins_start = int(rpc.ledger(ledger_index="validated")["ledger"]["total_coins"])
            total_fees = 0

            # 1) SetRegularKey = reg_key, pay with reg_key, disable master
            submit_tx(
                rpc,
                {
                    "TransactionType": "SetRegularKey",
                    "Account": treasury.classic_address,
                    "RegularKey": reg_key.classic_address,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, treasury.classic_address),
                },
                treasury,
            )
            total_fees += 10

            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": treasury.classic_address,
                    "Destination": beneficiary.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, treasury.classic_address),
                },
                reg_key,
            )
            total_fees += 10

            submit_tx(
                rpc,
                {
                    "TransactionType": "AccountSet",
                    "Account": treasury.classic_address,
                    "SetFlag": ASF_DISABLE_MASTER,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, treasury.classic_address),
                },
                treasury,
            )
            total_fees += 10

            # Master key disabled -> tefMASTER_DISABLED (does not burn fee)
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": treasury.classic_address,
                    "Destination": beneficiary.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": account_seq(rpc, treasury.classic_address),
                },
                treasury,
                expected_result="tefMASTER_DISABLED",
                wait_validated=False,
            )

            # 2) SignerListSet (quorum=4: s1=2, s2=2, s3=1) signed by reg_key
            submit_tx(
                rpc,
                {
                    "TransactionType": "SignerListSet",
                    "Account": treasury.classic_address,
                    "SignerQuorum": 4,
                    "SignerEntries": [
                        {"SignerEntry": {"Account": s1.classic_address, "SignerWeight": 2}},
                        {"SignerEntry": {"Account": s2.classic_address, "SignerWeight": 2}},
                        {"SignerEntry": {"Account": s3.classic_address, "SignerWeight": 1}},
                    ],
                    "Fee": "10",
                    "Sequence": account_seq(rpc, treasury.classic_address),
                },
                reg_key,
            )
            total_fees += 10
            self.assertEqual(
                int(rpc.account_info(treasury.classic_address)["account_data"]["OwnerCount"]), 1
            )

            # 3) Multi-sign (s1, s2) executes TicketCreate(3)
            t_base = account_seq(rpc, treasury.classic_address)
            t1, t2, t3 = t_base + 1, t_base + 2, t_base + 3
            submit_multisig_tx(
                rpc,
                {
                    "TransactionType": "TicketCreate",
                    "Account": treasury.classic_address,
                    "TicketCount": 3,
                    "Fee": "30",
                    "Sequence": t_base,
                },
                [(s1.classic_address, s1), (s2.classic_address, s2)],
            )
            total_fees += 30
            self.assertEqual(account_seq(rpc, treasury.classic_address), t_base + 4)
            self.assertEqual(
                int(rpc.account_info(treasury.classic_address)["account_data"]["OwnerCount"]), 4
            )

            # Insufficient quorum (s1 + s3 = 3 < 4) -> tefBAD_QUORUM
            submit_multisig_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": treasury.classic_address,
                    "Destination": beneficiary.classic_address,
                    "Amount": "1000000",
                    "Fee": "30",
                    "Sequence": 0,
                    "TicketSequence": t3,
                },
                [(s1.classic_address, s1), (s3.classic_address, s3)],
                expected_result="tefBAD_QUORUM",
                wait_validated=False,
            )

            # 4) Out-of-order tickets create Escrow A (t3, multisig) and Escrow B (t1, reg_key)
            cur_a = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))
            ripple_now_a = int(time.time()) - 946_684_800
            finish_after_a = max(cur_a + 2, ((ripple_now_a + 5) // 10 + 1) * 10)
            vtx_esc_a, _ = submit_multisig_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": treasury.classic_address,
                    "Destination": beneficiary.classic_address,
                    "Amount": "20000000",
                    "FinishAfter": finish_after_a,
                    "CancelAfter": finish_after_a + 120,
                    "Condition": ESCROW_CB1,
                    "Fee": "30",
                    "Sequence": 0,
                    "TicketSequence": t3,
                },
                [(s1.classic_address, s1), (s2.classic_address, s2)],
            )
            meta_a = vtx_esc_a.get("meta") or vtx_esc_a.get("metaData") or {}
            self.assertEqual(meta_a["TransactionResult"], "tesSUCCESS")
            total_fees += 30

            cur_b = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))
            ripple_now_b = int(time.time()) - 946_684_800
            finish_after_b = max(cur_b + 2, ((ripple_now_b + 5) // 10 + 1) * 10)
            cancel_after_b = finish_after_b + 1
            vtx_esc_b, _ = submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": treasury.classic_address,
                    "Destination": beneficiary.classic_address,
                    "Amount": "15000000",
                    "FinishAfter": finish_after_b,
                    "CancelAfter": cancel_after_b,
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t1,
                },
                reg_key,
            )
            meta_b = vtx_esc_b.get("meta") or vtx_esc_b.get("metaData") or {}
            self.assertEqual(meta_b["TransactionResult"], "tesSUCCESS")
            total_fees += 10

            # Reusing t1 -> tefNO_TICKET
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": treasury.classic_address,
                    "Destination": beneficiary.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t1,
                },
                reg_key,
                expected_result="tefNO_TICKET",
                wait_validated=False,
            )

            # 5) Strict > close_time wait for Escrow A finish
            wait_for_close_time(rpc, finish_after_a, strict=True, timeout=45.0)
            ben_bal_pre = int(rpc.account_info(beneficiary.classic_address)["account_data"]["Balance"])
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowFinish",
                    "Account": beneficiary.classic_address,
                    "Owner": treasury.classic_address,
                    "OfferSequence": t3,
                    "Condition": ESCROW_CB1,
                    "Fulfillment": ESCROW_FB1,
                    "Fee": "500",
                    "Sequence": account_seq(rpc, beneficiary.classic_address),
                },
                beneficiary,
            )
            total_fees += 500
            self.assertEqual(
                int(rpc.account_info(beneficiary.classic_address)["account_data"]["Balance"]),
                ben_bal_pre + 20_000_000 - 500,
            )

            # 6) Strict > close_time wait for Escrow B cancel
            wait_for_close_time(rpc, cancel_after_b, strict=True, timeout=45.0)
            tr_bal_pre = int(rpc.account_info(treasury.classic_address)["account_data"]["Balance"])
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCancel",
                    "Account": treasury.classic_address,
                    "Owner": treasury.classic_address,
                    "OfferSequence": t1,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, treasury.classic_address),
                },
                reg_key,
            )
            total_fees += 10
            self.assertEqual(
                int(rpc.account_info(treasury.classic_address)["account_data"]["Balance"]),
                tr_bal_pre + 15_000_000 - 10,
            )

            # 7) Consume remaining ticket t2
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": treasury.classic_address,
                    "Destination": beneficiary.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t2,
                },
                reg_key,
            )
            total_fees += 10

            self.assertEqual(
                int(rpc.account_info(treasury.classic_address)["account_data"]["OwnerCount"]), 1
            )
            end_seq = current_validated_seq(rpc)
            converged = wait_for_cluster_convergence(rpcs, end_seq, timeout=30.0)
            coins_end = int(converged[0]["ledger"]["total_coins"])
            self.assertEqual(coins_start - coins_end, total_fees)

    @e2e_test(tier=4, areas=("FA-4", "FA-7", "FA-8"))
    def test_scenario_4_partition_lagging_catchup_and_fork_recovery(self) -> None:
        # Part A: 5-node UNL with nodes[4] isolated via full_mesh=False, then healed
        alice = make_account()
        bob = make_account()
        eve = make_account()

        with self.make_cluster() as cm_a:
            nodes = cm_a.create_cluster(num_nodes=5, quorum=4, full_mesh=False)
            for i in range(4):
                nodes[i].config.ips_fixed = [
                    nodes[j].config.peer_addr for j in range(4) if j != i
                ]
            nodes[4].config.ips_fixed = []
            rpcs = cm_a.start_all()

            fund_account(rpcs[0], alice.classic_address, drops=100_000_000)
            wait_for_cluster_convergence(
                rpcs[:4], current_validated_seq(rpcs[0]), timeout=30.0
            )
            fund_account(rpcs[1], bob.classic_address, drops=30_000_000)
            wait_for_cluster_convergence(
                rpcs[:4], current_validated_seq(rpcs[1]), timeout=30.0
            )
            while current_validated_seq(rpcs[0]) < 7:
                submit_tx(
                    rpcs[0],
                    {
                        "TransactionType": "Payment",
                        "Account": alice.classic_address,
                        "Destination": bob.classic_address,
                        "Amount": "1000000",
                        "Fee": "10",
                        "Sequence": account_seq(rpcs[0], alice.classic_address),
                    },
                    alice,
                )

            maj_seq = current_validated_seq(rpcs[0])
            self.assertGreaterEqual(maj_seq, 7)
            conv_maj = wait_for_cluster_convergence(rpcs[:4], maj_seq, timeout=35.0)
            maj_hash_hex = assert_ledger_lwr_hash(self, conv_maj[0])

            # Inject conflicting tx_fork on isolated minority node[4] (cannot reach quorum 4)
            _, fork_blob, _ = sign_tx_single(
                {
                    "TransactionType": "Payment",
                    "Account": GENESIS_ADDRESS,
                    "Destination": eve.classic_address,
                    "Amount": "25000000",
                    "Fee": "10",
                    "Sequence": 1,
                },
                GENESIS_KEYPAIR,
            )
            rpcs[4].submit(fork_blob, raise_on_error=False)
            self.assertEqual(current_validated_seq(rpcs[4]), 1)

            # Verify TMGetLedger(BASE) / TMLedgerData against majority node[0]
            with OverlayPeerClient("127.0.0.1", nodes[0].config.peer_port) as peer:
                peer.send_message(
                    TMGetLedger(
                        itype=LedgerInfoType.BASE,
                        ltype=LedgerType.CLOSED,
                        ledger_hash=bytes.fromhex(maj_hash_hex),
                        request_cookie=404,
                    )
                )
                _, ldata = peer.wait_for(
                    lambda mt, m: mt == MessageType.LEDGER_DATA
                    and isinstance(m, TMLedgerData)
                    and m.request_cookie == 404,
                    timeout=10.0,
                )
                self.assertEqual(ldata.ledger_hash.hex().upper(), maj_hash_hex)

            # Heal partition and restart isolated node with start_fresh=False
            nodes[4].config.ips_fixed = [n.config.peer_addr for n in nodes[:4]]
            rpc4_healed = nodes[4].restart(start_fresh=False)

            all_rpcs = rpcs[:4] + [rpc4_healed]
            target_seq = max(maj_seq + 1, current_validated_seq(rpcs[0]) + 1)
            wait_for_cluster_convergence(all_rpcs, target_seq, timeout=45.0)
            wait_until(
                lambda: all(
                    rpc4_healed.ledger(ledger_index=seq).get("validated") is True
                    for seq in range(2, maj_seq + 1)
                ),
                timeout=20.0,
                interval=0.2,
                description=f"backfill of ledgers 2..{maj_seq} on healed node",
                ignore_exceptions=(RpcTransportError, RpcError),
            )

            for seq in range(2, maj_seq + 1):
                lgrs = [r.ledger(ledger_index=seq) for r in all_rpcs]
                lhashes = {assert_ledger_lwr_hash(self, l) for l in lgrs}
                ahashes = {str(l["ledger"]["account_hash"]).upper() for l in lgrs}
                thashes = {str(l["ledger"]["transaction_hash"]).upper() for l in lgrs}
                self.assertEqual(len(lhashes), 1)
                self.assertEqual(len(ahashes), 1)
                self.assertEqual(len(thashes), 1)

            self.assertEqual(
                str(rpc4_healed.account_info(bob.classic_address)["account_data"]["Balance"]),
                str(rpcs[0].account_info(bob.classic_address)["account_data"]["Balance"]),
            )
            assert_rpc_error(
                self,
                rpc4_healed.account_info(eve.classic_address, raise_on_error=False),
                {"actNotFound"},
                {19},
            )

        # Part B: 4/5 simulated UNL peers trigger WrongLedger -> TMGetLedger(alt_hash) on nodeA
        mocks = [
            derive_node_keypair(encode_seed(generate_seed()), KeyType.SECP256K1)
            for _ in range(4)
        ]
        alt_hash = b"\x5A" * 32
        alt_hash_hex = alt_hash.hex().upper()

        with self.make_cluster() as cm_b:
            nodes_b = cm_b.create_cluster(
                num_nodes=1,
                quorum=4,
                extra_validators=[m.node_public_b58 for m in mocks],
            )
            node_a = nodes_b[0]
            rpc_a = node_a.start()
            l1_hash_hex = str(rpc_a.ledger(ledger_index=1)["ledger"]["ledger_hash"])
            l1_hash = bytes.fromhex(l1_hash_hex)

            peers = [
                OverlayPeerClient("127.0.0.1", node_a.config.peer_port, node_kp=m, timeout=20.0)
                for m in mocks
            ]
            for p in peers:
                p.connect()
            try:
                ripple_now = max(100, int(time.time()) - 946684800)
                for idx, p in enumerate(peers):
                    vblob = encode_validation(
                        {
                            "LedgerHash": alt_hash_hex,
                            "LedgerSequence": 3,
                            "SigningTime": ripple_now,
                            "Flags": VF_FULL_VALIDATION | VF_FULLY_CANONICAL_SIG,
                        },
                        mocks[idx],
                    )
                    p.send_message(
                        TMStatusChange(
                            new_status=NodeStatus.VALIDATING,
                            new_event=NodeEvent.ACCEPTED_LEDGER,
                            ledger_seq=3,
                            ledger_hash=alt_hash,
                            ledger_hash_previous=l1_hash,
                            first_seq=1,
                            last_seq=3,
                        )
                    )
                    p.send_message(TMValidation(validation=vblob))

                deadline = time.monotonic() + 15.0
                get_lgr: TMGetLedger | None = None
                while time.monotonic() < deadline and get_lgr is None:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    ready_peers = [p for p in peers if p.sock is not None and len(p._rx_buf) > 0]
                    if not ready_peers:
                        socks = [p.sock for p in peers if p.sock is not None]
                        if not socks:
                            break
                        readable, _, _ = select.select(socks, [], [], min(0.25, rem))
                        if not readable:
                            continue
                        ready_set = set(readable)
                        ready_peers = [p for p in peers if p.sock in ready_set]

                    for p in ready_peers:
                        rem_read = max(0.05, deadline - time.monotonic())
                        mt, msg = p.recv_message(timeout=rem_read)
                        if (
                            mt == MessageType.PING
                            and isinstance(msg, TMPing)
                            and msg.type == PingType.PING
                        ):
                            p.send_message(TMPing(type=PingType.PONG, seq=msg.seq))
                        elif (
                            mt == MessageType.GET_LEDGER
                            and isinstance(msg, TMGetLedger)
                            and msg.ledger_hash == alt_hash
                        ):
                            get_lgr = msg
                            break

                if get_lgr is None:
                    raise TimeoutError(
                        f"Timed out waiting for TMGetLedger({alt_hash_hex}) across {len(peers)} peers"
                    )
                self.assertEqual(get_lgr.ledger_hash, alt_hash)
            finally:
                for p in peers:
                    p.close()

    @e2e_test(tier=4, areas=("FA-1", "FA-3", "FA-4", "FA-5"))
    def test_scenario_5_crash_restart_persistence_and_96_amendments(self) -> None:
        gw = make_account()
        alice = make_account()
        bob = make_account()
        dom_hex = b"persist.xrpl.test".hex().upper()
        expected_amends = load_mainnet_amendments()
        self.assertEqual(len(expected_amends), 96)

        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=3, quorum=3, load_amendments=True)
            rpcs = cm.start_all()
            rpc = rpcs[0]

            for acct in (gw, alice, bob):
                fund_account(rpc, acct.classic_address, drops=150_000_000)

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
                    "Account": alice.classic_address,
                    "LimitAmount": {
                        "currency": "USD",
                        "issuer": gw.classic_address,
                        "value": "1000",
                    },
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "Payment",
                    "Account": gw.classic_address,
                    "Destination": alice.classic_address,
                    "Amount": {"currency": "USD", "issuer": gw.classic_address, "value": "50"},
                    "Fee": "10",
                    "Sequence": account_seq(rpc, gw.classic_address),
                },
                gw,
            )
            submit_tx(
                rpc,
                {
                    "TransactionType": "AccountSet",
                    "Account": alice.classic_address,
                    "Domain": dom_hex,
                    "TransferRate": 1_005_000_000,
                    "Fee": "10",
                    "Sequence": account_seq(rpc, alice.classic_address),
                },
                alice,
            )
            offer_seq = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "OfferCreate",
                    "Account": alice.classic_address,
                    "TakerPays": "20000000",
                    "TakerGets": {"currency": "USD", "issuer": gw.classic_address, "value": "10"},
                    "Fee": "10",
                    "Sequence": offer_seq,
                },
                alice,
            )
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
            cur_close = int(rpc.ledger(ledger_index="validated")["ledger"].get("close_time", 0))
            ripple_now = int(time.time()) - 946_684_800
            finish_after = max(cur_close + 15, ((ripple_now + 5) // 10 + 2) * 10)
            esc_seq = account_seq(rpc, alice.classic_address)
            submit_tx(
                rpc,
                {
                    "TransactionType": "EscrowCreate",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "15000000",
                    "FinishAfter": finish_after,
                    "CancelAfter": finish_after + 300,
                    "Fee": "10",
                    "Sequence": esc_seq,
                },
                alice,
            )

            seq_before = current_validated_seq(rpc)
            wait_for_cluster_convergence(rpcs, seq_before, timeout=30.0)

            snapshots: dict[int, dict[str, str]] = {}
            for seq in range(1, seq_before + 1):
                lres = rpc.ledger(ledger_index=seq)
                lgr = lres["ledger"]
                snapshots[seq] = {
                    "ledger_hash": assert_ledger_lwr_hash(self, lres),
                    "account_hash": str(lgr["account_hash"]).upper(),
                    "transaction_hash": str(lgr["transaction_hash"]).upper(),
                    "total_coins": str(lgr["total_coins"]),
                }
            alice_pre = rpc.account_info(alice.classic_address)["account_data"]
            bob_pre = rpc.account_info(bob.classic_address)["account_data"]

            # Simultaneous SIGTERM across all 3 nodes
            cm.stop_all()

            rpcs_after = [n.restart(start_fresh=False) for n in nodes]
            rpc_a = rpcs_after[0]

            for r in rpcs_after:
                complete = str(r.server_info()["info"].get("complete_ledgers", ""))
                self.assertTrue(
                    "1-" in complete or str(seq_before) in complete,
                    f"Missing persisted ledgers 1..{seq_before} in {complete!r}",
                )
                for seq, snap in snapshots.items():
                    lres = r.ledger(ledger_index=seq)
                    lgr = lres["ledger"]
                    self.assertEqual(assert_ledger_lwr_hash(self, lres), snap["ledger_hash"])
                    self.assertEqual(str(lgr["account_hash"]).upper(), snap["account_hash"])
                    self.assertEqual(
                        str(lgr["transaction_hash"]).upper(), snap["transaction_hash"]
                    )
                    self.assertEqual(str(lgr["total_coins"]), snap["total_coins"])

            alice_post = rpc_a.account_info(alice.classic_address)["account_data"]
            self.assertEqual(str(alice_post["Domain"]).upper(), dom_hex)
            self.assertEqual(int(alice_post["TransferRate"]), 1_005_000_000)
            self.assertEqual(int(alice_post["OwnerCount"]), int(alice_pre["OwnerCount"]))
            self.assertEqual(str(alice_post["Balance"]), str(alice_pre["Balance"]))
            self.assertEqual(int(alice_post["Sequence"]), int(alice_pre["Sequence"]))

            # Post-restart mutations on reloaded state
            submit_tx(
                rpc_a,
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob.classic_address,
                    "Amount": "2000000",
                    "Fee": "10",
                    "Sequence": 0,
                    "TicketSequence": t1,
                },
                alice,
            )
            submit_tx(
                rpc_a,
                {
                    "TransactionType": "OfferCancel",
                    "Account": alice.classic_address,
                    "OfferSequence": offer_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc_a, alice.classic_address),
                },
                alice,
            )
            wait_for_close_time(rpc_a, finish_after, strict=True, timeout=45.0)
            submit_tx(
                rpc_a,
                {
                    "TransactionType": "EscrowFinish",
                    "Account": bob.classic_address,
                    "Owner": alice.classic_address,
                    "OfferSequence": esc_seq,
                    "Fee": "10",
                    "Sequence": account_seq(rpc_a, bob.classic_address),
                },
                bob,
            )
            self.assertEqual(
                int(rpc_a.account_info(bob.classic_address)["account_data"]["Balance"]),
                int(bob_pre["Balance"]) + 2_000_000 + 15_000_000 - 10,
            )

            # Audit all 96 mainnet amendments post-restart
            features = rpc_a.list_features()
            self.assertGreaterEqual(len(features), 96)
            for hex_id, name in expected_amends:
                self.assertEqual(hex_id, amendment_id(name).hex().upper())
                self.assertIn(hex_id, features)
                self.assertTrue(features[hex_id].get("supported"))
                self.assertTrue(features[hex_id].get("enabled"))
            for sample in ("Escrow", "TicketBatch", "MultiSignReserve"):
                sid = amendment_id(sample).hex().upper()
                self.assertEqual(rpc_a.feature(feature=sample)["status"], "success")
                self.assertEqual(rpc_a.feature(feature=sid)["status"], "success")

    @e2e_test(tier=4, areas=("FA-2", "FA-5", "FA-7", "FA-8"))
    def test_scenario_6_disputed_tx_avalanche_and_contentious_close(self) -> None:
        alice = make_account()
        carol = make_account()
        bob1 = make_account()
        bob2 = make_account()
        dave = make_account()

        with self.make_cluster() as cm:
            nodes = cm.create_cluster(num_nodes=5, quorum=4, full_mesh=True)
            rpcs = cm.start_all()
            unl_pubs = {n.keypair.public_key for n in nodes}

            fund_account(rpcs[0], alice.classic_address, drops=50_000_000)
            fund_account(rpcs[0], carol.classic_address, drops=30_000_000)
            base_seq = current_validated_seq(rpcs[0])
            wait_for_cluster_convergence(rpcs, base_seq, timeout=30.0)

            # (1) Conflicting same-Sequence transactions injected across UNL partitions
            seq_a = account_seq(rpcs[0], alice.classic_address)
            _, blob_a, _ = sign_tx_single(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob1.classic_address,
                    "Amount": "25000000",
                    "Fee": "10",
                    "Sequence": seq_a,
                },
                alice,
            )
            _, blob_b, _ = sign_tx_single(
                {
                    "TransactionType": "Payment",
                    "Account": alice.classic_address,
                    "Destination": bob2.classic_address,
                    "Amount": "25000000",
                    "Fee": "15",
                    "Sequence": seq_a,
                },
                alice,
            )

            seen_propose = False
            by_lhash: dict[str, set[bytes]] = defaultdict(set)
            quorum_reached: list[str] = []

            with OverlayPeerClient("127.0.0.1", nodes[0].config.peer_port) as peer:
                rpcs[0].submit(blob_a, raise_on_error=False)
                rpcs[1].submit(blob_a, raise_on_error=False)
                rpcs[3].submit(blob_b, raise_on_error=False)
                rpcs[4].submit(blob_b, raise_on_error=False)

                cinfo = rpcs[0].consensus_info()["info"]
                self.assertIn(
                    str(cinfo["phase"]).lower(),
                    {"open", "establish", "processing", "accepted"},
                )

                def _watch_avalanche(mt: int, msg: Any) -> bool:
                    nonlocal seen_propose
                    if mt == MessageType.PROPOSE_LEDGER and isinstance(msg, TMProposeSet):
                        seen_propose = True
                    elif mt == MessageType.VALIDATION and isinstance(msg, TMValidation):
                        self.assertTrue(
                            verify_validation(msg.validation, require_fully_canonical=True)
                        )
                        vobj = decode_validation(msg.validation)
                        pk = bytes.fromhex(str(vobj["SigningPubKey"]))
                        lh = str(vobj["LedgerHash"]).upper()
                        if pk in unl_pubs:
                            by_lhash[lh].add(pk)
                            if len(by_lhash[lh]) >= 4:
                                quorum_reached.append(lh)
                    return seen_propose and len(quorum_reached) >= 1

                peer.wait_for(_watch_avalanche, timeout=35.0)

            wait_until(
                lambda: account_seq(rpcs[0], alice.classic_address) > seq_a,
                timeout=35.0,
                description="alice conflicting tx sequence advance on rpcs[0]",
                ignore_exceptions=(RpcTransportError, RpcError),
            )
            win_seq = max(base_seq + 1, current_validated_seq(rpcs[0]))
            conv1 = wait_for_cluster_convergence(rpcs, win_seq, timeout=35.0)
            self.assertEqual(len({assert_ledger_lwr_hash(self, r) for r in conv1.values()}), 1)
            self.assertEqual(
                len({str(r["ledger"]["transaction_hash"]).upper() for r in conv1.values()}), 1
            )

            b1_ok = (
                rpcs[0].account_info(bob1.classic_address, raise_on_error=False).get("status")
                == "success"
            )
            b2_ok = (
                rpcs[0].account_info(bob2.classic_address, raise_on_error=False).get("status")
                == "success"
            )
            self.assertNotEqual(b1_ok, b2_ok, "Exactly one conflicting tx must win")
            loser_blob = blob_b if b1_ok else blob_a
            loser_res = rpcs[0].submit(loser_blob, raise_on_error=False)
            self.assertEqual(loser_res.get("engine_result"), "tefPAST_SEQ")
            self.assertIs(loser_res.get("accepted"), False)

            # (2) Contentious tesSUCCESS + tecUNFUNDED_PAYMENT + tefMAX_LEDGER & drop conservation
            coins_pre = int(
                rpcs[0].ledger(ledger_index=current_validated_seq(rpcs[0]))["ledger"][
                    "total_coins"
                ]
            )
            seq_c = account_seq(rpcs[0], carol.classic_address)
            vtx_c1, _ = submit_tx(
                rpcs[0],
                {
                    "TransactionType": "Payment",
                    "Account": carol.classic_address,
                    "Destination": dave.classic_address,
                    "Amount": "15000000",
                    "Fee": "10",
                    "Sequence": seq_c,
                },
                carol,
                expected_result="tesSUCCESS",
            )
            rpcs[2].wait_for_ledger(int(vtx_c1["ledger_index"]), timeout=30.0)
            # Spendable now 30M - 15M - 10 - 10M reserve = 4_999_990 < 10_000_000 -> tecUNFUNDED_PAYMENT
            vtx_c2, _ = submit_tx(
                rpcs[2],
                {
                    "TransactionType": "Payment",
                    "Account": carol.classic_address,
                    "Destination": alice.classic_address,
                    "Amount": "10000000",
                    "Fee": "10",
                    "Sequence": seq_c + 1,
                },
                carol,
                expected_result="tecUNFUNDED_PAYMENT",
                wait_validated=True,
            )
            rpcs[0].wait_for_ledger(int(vtx_c2["ledger_index"]), timeout=30.0)
            # Expired LastLedgerSequence -> tefMAX_LEDGER (no fee burned, seq stays seq_c + 2)
            cur_vseq = current_validated_seq(rpcs[0])
            res_max, _ = submit_tx(
                rpcs[0],
                {
                    "TransactionType": "Payment",
                    "Account": carol.classic_address,
                    "Destination": dave.classic_address,
                    "Amount": "1000000",
                    "Fee": "10",
                    "Sequence": seq_c + 2,
                    "LastLedgerSequence": max(1, cur_vseq - 1),
                },
                carol,
                expected_result="tefMAX_LEDGER",
                wait_validated=False,
            )
            self.assertIs(res_max.get("accepted"), False)

            end_seq = max(int(vtx_c2["ledger_index"]), current_validated_seq(rpcs[0]))
            conv2 = wait_for_cluster_convergence(rpcs, end_seq, timeout=35.0)
            self.assertEqual(len({assert_ledger_lwr_hash(self, r) for r in conv2.values()}), 1)
            self.assertEqual(
                str(rpcs[4].account_info(carol.classic_address)["account_data"]["Balance"]),
                "14999980",
            )
            self.assertEqual(
                int(rpcs[4].account_info(carol.classic_address)["account_data"]["Sequence"]),
                seq_c + 2,
            )
            self.assertEqual(
                str(rpcs[4].account_info(dave.classic_address)["account_data"]["Balance"]),
                "15000000",
            )
            coins_post = int(conv2[0]["ledger"]["total_coins"])
            self.assertEqual(coins_pre - coins_post, 20)
