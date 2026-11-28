"""Tier 2 FA-1: Node Boot, xrpld.cfg, Persistence & 96 Amendments Negative/Boundary Cases (5 tests)."""

from __future__ import annotations

import shutil
import subprocess

from harness.cluster import ValidatorStartError
from harness.crypto import encode_seed, generate_seed
from tests._base import (
    E2ELiveTestCase,
    assert_rpc_error,
    e2e_test,
    fund_account,
    make_account,
)

TIER = 2
FEATURE_AREA = "FA-1"


@e2e_test(tier=2, area="FA-1")
class TestTier2FA1BootCfg(E2ELiveTestCase):
    def test_missing_or_malformed_conf_exits_nonzero(self) -> None:
        with self.make_cluster() as cm:
            bin_path = cm.require_binary()
            missing_cfg = cm.base_dir / "does_not_exist" / "xrpld.cfg"
            proc_missing = subprocess.run(
                [str(bin_path), "--conf", str(missing_cfg), "--standalone"],
                cwd=str(cm.base_dir),
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertGreater(
                proc_missing.returncode,
                0,
                f"Expected clean positive non-zero exit for missing --conf, got rc={proc_missing.returncode}",
            )
            self.assertTrue(
                bool((proc_missing.stderr + proc_missing.stdout).strip()),
                "Expected diagnostic error output for missing --conf",
            )

            bad_cfg_text = "\n".join(
                [
                    "[server]",
                    "port_peer",
                    "",
                    "[port_peer]",
                    "port = not_a_valid_port",
                    "ip = 127.0.0.1",
                    "protocol = peer",
                    "",
                ]
            )
            bad_node = cm.create_node("bad_cfg_node", standalone=True, raw_cfg_override=bad_cfg_text)
            bad_cfg_path = bad_node.config.write_cfg()
            proc_bad = subprocess.run(
                [str(bin_path), "--conf", str(bad_cfg_path), "--standalone", "--start"],
                cwd=str(bad_node.config.work_dir),
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertGreater(
                proc_bad.returncode,
                0,
                f"Expected clean non-zero exit for malformed xrpld.cfg, got rc={proc_bad.returncode}",
            )
            self.assertTrue(
                bool((proc_bad.stderr + proc_bad.stdout).strip()),
                "Expected diagnostic error output for malformed xrpld.cfg",
            )

    def test_mutually_exclusive_validation_seed_and_validator_token(self) -> None:
        seed_b58 = encode_seed(generate_seed())
        with self.make_cluster() as cm:
            bin_path = cm.require_binary()
            probe = cm.create_node("probe_node", standalone=True, validation_seed=seed_b58)
            base_cfg = probe.config.render_cfg()
            mutually_exclusive_cfg = (
                base_cfg
                + "\n[validator_token]\n"
                + "eyJ2YWxpZGF0aW9uX3NlY3JldF9rZXkiOiAiMDAwMCIsICJtYW5pZmVzdCI6ICJBQUFBIn0=\n"
            )
            bad_node = cm.create_node(
                "conflict_node",
                standalone=True,
                raw_cfg_override=mutually_exclusive_cfg,
            )
            cfg_path = bad_node.config.write_cfg()
            proc = subprocess.run(
                [str(bin_path), "--conf", str(cfg_path), "--standalone", "--start"],
                cwd=str(bad_node.config.work_dir),
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertGreater(
                proc.returncode,
                0,
                f"Expected clean non-zero exit when both validation_seed and validator_token are set, rc={proc.returncode}",
            )
            self.assertFalse(probe.rpc.is_alive(timeout=0.5))

    def test_malformed_amendments_cfg_rejected(self) -> None:
        with self.make_cluster() as cm:
            bin_path = cm.require_binary()
            # Subcase A: invalid hex / malformed [amendments] line -> must fail startup cleanly
            bad_hex_node = cm.create_node("bad_amend_hex", standalone=True, load_amendments=False)
            cfg_a = bad_hex_node.config.render_cfg() + "\n[amendments]\nZZZZ_NOT_64_HEX Escrow\n"
            bad_hex_node.config.raw_cfg_override = cfg_a
            cfg_a_path = bad_hex_node.config.write_cfg()
            proc_a = subprocess.run(
                [str(bin_path), "--conf", str(cfg_a_path), "--standalone", "--start"],
                cwd=str(bad_hex_node.config.work_dir),
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertGreater(
                proc_a.returncode,
                0,
                f"Expected non-zero exit on malformed [amendments] hex, got rc={proc_a.returncode}",
            )

            # Subcase B: syntactically valid 64-hex unknown amendment -> either rejected at boot or marked unsupported
            unknown_id = "0" * 63 + "1"
            unk_node = cm.create_node("unk_amend", standalone=True, load_amendments=False)
            cfg_b = unk_node.config.render_cfg() + f"\n[amendments]\n{unknown_id} UnknownAmendmentXYZ\n"
            unk_node.config.raw_cfg_override = cfg_b
            try:
                rpc = unk_node.start(timeout=10.0)
            except ValidatorStartError:
                self.assertIsNotNone(unk_node.proc)
                self.assertGreater(int(unk_node.proc.returncode or 0), 0)
            else:
                res = rpc.feature(feature="UnknownAmendmentXYZ", raise_on_error=False)
                if res.get("status") == "error":
                    assert_rpc_error(self, res, {"badFeature"}, {40})
                else:
                    entry = res.get(unknown_id) or next(
                        (v for v in res.values() if isinstance(v, dict)), {}
                    )
                    self.assertFalse(bool(entry.get("supported", False)))

    def test_corrupt_or_empty_db_restart_behavior(self) -> None:
        dst = make_account()
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True, start_fresh=True)
            rpc = node.start()
            fund_account(rpc, dst.classic_address, drops=25_000_000)
            rpc.wait_for_ledger(2)
            node.stop()

            # Subcase A: corrupt existing database files and attempt non-fresh restart
            corrupted_any = False
            for p in node.config.db_path.rglob("*"):
                if p.is_file():
                    p.write_bytes(b"\xFF\x00CORRUPT" * 64)
                    corrupted_any = True
            if not corrupted_any:
                (node.config.db_path / "corrupt.dat").write_bytes(b"\xFF\x00CORRUPT" * 64)

            node.config.start_fresh = False
            try:
                rpc_corrupt = node.start(wait_ready=True, timeout=10.0)
                self.assertEqual(rpc_corrupt.server_info()["status"], "success")
            except ValidatorStartError:
                self.assertIsNotNone(node.proc)
                self.assertGreater(int(node.proc.returncode or 0), 0)
            finally:
                node.stop()

            # Subcase B: empty DB directory without --start, then clean recovery with --start
            shutil.rmtree(node.config.db_path, ignore_errors=True)
            node.config.db_path.mkdir(parents=True, exist_ok=True)
            node.config.node_db_path.mkdir(parents=True, exist_ok=True)
            node.config.start_fresh = False
            try:
                rpc_empty = node.start(wait_ready=True, timeout=10.0)
                self.assertEqual(rpc_empty.server_info()["status"], "success")
            except ValidatorStartError:
                self.assertIsNotNone(node.proc)
                self.assertGreater(int(node.proc.returncode or 0), 0)
            finally:
                node.stop()

            rpc_fresh = node.restart(start_fresh=True, timeout=15.0)
            self.assertEqual(rpc_fresh.server_info()["status"], "success")

    def test_feature_rpc_unknown_and_invalid_params(self) -> None:
        with self.make_cluster() as cm:
            node = cm.create_node("node0", standalone=True, load_amendments=True)
            rpc = node.start()

            res_name = rpc.feature(feature="NoSuchAmendment_XYZ", raise_on_error=False)
            assert_rpc_error(self, res_name, {"badFeature"}, {40})

            res_hex = rpc.feature(feature="F" * 64, raise_on_error=False)
            assert_rpc_error(self, res_hex, {"badFeature"}, {40})

            res_bad_type = rpc.call("feature", {"feature": 12345}, raise_on_error=False)
            assert_rpc_error(self, res_bad_type, {"invalidParams"}, {31})
