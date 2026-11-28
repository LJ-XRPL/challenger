"""Tier 1 FA-1: Node Boot, xrpld.cfg, Persistence & 96 Amendments (5 tests)."""

from __future__ import annotations

from harness.cluster import load_mainnet_amendments
from harness.crypto import (
    KeyType,
    decode_node_public,
    derive_node_keypair,
    encode_seed,
    generate_seed,
)
from tests._base import (
    E2ELiveTestCase,
    GENESIS_ADDRESS,
    e2e_test,
    fund_account,
    make_account,
)

TIER = 1
FEATURE_AREA = "FA-1"


@e2e_test(tier=1, area="FA-1")
class TestTier1FA1BootCfg(E2ELiveTestCase):
    def test_boot_standalone_server_info_ready(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True)
            rpc = node.start()
            res = rpc.server_info()
            self.assertEqual(res["status"], "success")
            info = res["info"]
            pubkey_node = str(info["pubkey_node"])
            self.assertTrue(
                pubkey_node.startswith(("n9", "nH")),
                f"Unexpected pubkey_node prefix: {pubkey_node}",
            )
            raw_pub = decode_node_public(pubkey_node)
            self.assertEqual(len(raw_pub), 33)
            self.assertTrue(bool(info.get("build_version")))
            self.assertIn(
                info.get("server_state"),
                {"proposing", "validating", "full", "connected"},
            )

    def test_cfg_parses_all_96_amendments_feature_rpc(self) -> None:
        expected = load_mainnet_amendments()
        self.assertEqual(len(expected), 96)
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True, load_amendments=True)
            rpc = node.start()
            features = rpc.list_features()
            for hex_id, name in expected:
                self.assertIn(
                    hex_id,
                    features,
                    f"Missing amendment {name} ({hex_id}) in feature RPC",
                )
                entry = features[hex_id]
                self.assertTrue(entry.get("supported"), f"{name} not supported: {entry}")
                self.assertTrue(entry.get("enabled"), f"{name} not enabled: {entry}")

            escrow_id = next(hid for hid, nm in expected if nm == "Escrow")
            by_name = rpc.feature(feature="Escrow")
            by_id = rpc.feature(feature=escrow_id)
            self.assertEqual(by_name["status"], "success")
            self.assertEqual(by_id["status"], "success")

    def test_genesis_ledger_1_initial_state(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True, start_fresh=True)
            rpc = node.start()
            lres = rpc.ledger(ledger_index=1)
            lgr = lres["ledger"]
            self.assertEqual(int(lgr.get("ledger_index", lres.get("ledger_index"))), 1)
            self.assertEqual(str(lgr["total_coins"]), "100000000000000000")

            aires = rpc.account_info(GENESIS_ADDRESS, ledger_index=1)
            acct = aires["account_data"]
            self.assertEqual(acct["Account"], GENESIS_ADDRESS)
            self.assertEqual(str(acct["Balance"]), "100000000000000000")
            self.assertEqual(int(acct["Sequence"]), 1)

    def test_validation_seed_derives_matching_validator_pubkey(self) -> None:
        seed_b58 = encode_seed(generate_seed())
        expected_kp = derive_node_keypair(seed_b58, KeyType.SECP256K1)
        with self.make_cluster() as cm:
            node = cm.create_node(
                "node0",
                standalone=True,
                validation_seed=seed_b58,
            )
            rpc = node.start()
            info = rpc.server_info()["info"]
            reported_pub = info.get("pubkey_validator") or info.get("pubkey_node")
            self.assertEqual(reported_pub, expected_kp.node_public_b58)

    def test_restart_persists_closed_ledgers_and_account_state(self) -> None:
        dst = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True, start_fresh=True)
            rpc = node.start()
            fund_account(rpc, dst.classic_address, drops=25_000_000)
            lgr_before = rpc.wait_for_ledger(2)
            seq_before = int(
                lgr_before.get("ledger_index")
                or lgr_before["ledger"]["ledger_index"]
            )
            self.assertGreaterEqual(seq_before, 2)

            rpc_after = node.restart(start_fresh=False)
            info_after = rpc_after.server_info()["info"]
            complete = str(info_after.get("complete_ledgers", ""))
            self.assertTrue(
                "1-" in complete or str(seq_before) in complete,
                f"Expected persisted ledgers 1..{seq_before} in complete_ledgers={complete!r}",
            )
            acct_after = rpc_after.account_info(dst.classic_address)["account_data"]
            self.assertEqual(str(acct_after["Balance"]), "25000000")
