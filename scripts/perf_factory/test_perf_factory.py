#!/usr/bin/env python3
"""Unit & integration tests for Challenger Dual-Mode Performance Factory."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import run_perf_factory as pf


def make_synthetic_mode(
    mode_id: str,
    *,
    is_subsecond: bool,
    ns_per_op: float,
    p99_us: float,
    state_digest: str,
    instructions_per_op: float | None = 50_000.0,
    phase_ns: float | None = None,
) -> dict:
    p_ns = phase_ns if phase_ns is not None else ns_per_op
    return {
        "mode_id": mode_id,
        "is_subsecond": is_subsecond,
        "runs": 5,
        "config_summary": {"is_subsecond": is_subsecond},
        "total_ops": 1000,
        "tx_ops": 500,
        "elapsed_ms": round(ns_per_op / 1_000.0, 3),
        "ns_per_op": ns_per_op,
        "ns_per_op_min": ns_per_op,
        "ns_per_op_max": ns_per_op,
        "ns_per_op_cv_pct": 0.5,
        "ns_per_tx": ns_per_op * 2.0,
        "ops_per_sec": round(1e9 / ns_per_op, 3),
        "tx_per_sec": round(5e8 / ns_per_op, 3),
        "p50_us": p99_us * 0.5,
        "p99_us": p99_us,
        "max_us": p99_us,
        "alloc_bytes": 1_000_000,
        "alloc_count": 10_000,
        "alloc_bytes_per_tx": 2_000.0,
        "state_digest": state_digest,
        "expected_state_digest": state_digest,
        "parity_ok": True,
        "counters": {"task_clock_ms": 50.0, "page_faults": 120.0, "max_rss_kb": 42_000.0},
        "derived_counters": {
            "instructions_per_op": instructions_per_op,
            "instructions_per_tx": (
                instructions_per_op * 2.0 if instructions_per_op is not None else None
            ),
            "cycles_per_op": 25_000.0 if instructions_per_op is not None else None,
            "ipc": 2.0 if instructions_per_op is not None else None,
            "branch_miss_pct": 0.45 if instructions_per_op is not None else None,
        },
        "phases": {
            "tx_engine_payment_dex_amm" if not is_subsecond else "high_tps_exec_shamap_commit": {
                "ops": 1000,
                "batches": 10,
                "elapsed_ms": round(p_ns / 1_000.0, 3),
                "ns_per_op": p_ns,
                "ops_per_sec": round(1e9 / p_ns, 3),
                "p50_us": p99_us * 0.5,
                "p99_us": p99_us,
                "max_us": p99_us,
                "alloc_bytes": 1_000_000,
                "alloc_count": 10_000,
                "alloc_bytes_per_op": 1_000.0,
                "digest": "a" * 64,
            }
        },
        "baseline_comparison": None,
    }


class TestPerfStatParsing(unittest.TestCase):
    def test_parses_standard_and_hybrid_perf_csv_and_skips_unsupported(self) -> None:
        sample = "\n".join(
            [
                "# started on Thu Jan  1 15:00:00 2027",
                "123456789,,cpu_core/instructions/u,1000000,100.00,2.05,insn per cycle",
                "11111111,,cpu_atom/instructions/u,1000000,100.00,,",
                "65432100,,cycles:u,1000000,100.00,,",
                "25000000,,branches,1000000,100.00,,",
                "125000,,branch-misses,1000000,100.00,0.50,of all branches",
                "84.25,msec,task-clock,84250000,100.00,1.000,CPUs utilized",
                "412,,page-faults,84250000,100.00,,",
                "<not supported>,,LLC-load-misses,0,100.00,,",
                "<not counted>,,cache-misses,0,0.00,,",
            ]
        )
        parsed = pf.parse_perf_stat_csv(sample)
        self.assertAlmostEqual(parsed["instructions"], 123456789.0 + 11111111.0)
        self.assertAlmostEqual(parsed["cycles"], 65432100.0)
        self.assertAlmostEqual(parsed["branches"], 25000000.0)
        self.assertAlmostEqual(parsed["branch_misses"], 125000.0)
        self.assertAlmostEqual(parsed["task_clock_ms"], 84.25)
        self.assertAlmostEqual(parsed["page_faults"], 412.0)
        self.assertNotIn("LLC_load_misses", parsed)
        self.assertNotIn("cache_misses", parsed)


class TestFoldedStackAnalysis(unittest.TestCase):
    def test_detects_missing_kernel_frames_and_missing_frame_pointers(self) -> None:
        script_out = """
perf-factory 1234 100.001: 1000000 cycles:
    7f1234 [unknown] (/usr/lib/libc.so.6)

perf-factory 1234 100.002: 1000000 cycles:
    55aa01 sha512_half+0x14 (/tmp/perf-factory-bench)
    7f1234 [unknown] (/tmp/perf-factory-bench)
"""
        folded = pf.collapse_perf_script_stacks(script_out)
        self.assertEqual(sum(folded.values()), 2)
        analysis = pf.analyze_folded_stacks(
            folded, perf_event_paranoid=4, kptr_restrict=1
        )
        codes = {w["code"] for w in analysis["warnings"]}
        self.assertIn("MISSING_KERNEL_FRAMES", codes)
        self.assertIn("MISSING_FRAME_POINTERS", codes)

    def test_clean_stacks_with_kernel_and_deep_frames_emit_no_warnings(self) -> None:
        script_out = """
perf-factory 1234 100.001: 1000000 cycles:
    ffffffff81001234 do_syscall_64+0x5 ([kernel.kallsyms])
    55aa04 sha512_half+0x10 (/tmp/perf-factory-bench)
    55aa03 shamap_update+0x20 (/tmp/perf-factory-bench)
    55aa02 run_mainnet_workload+0x30 (/tmp/perf-factory-bench)
    55aa01 main+0x40 (/tmp/perf-factory-bench)
"""
        folded = pf.collapse_perf_script_stacks(script_out)
        self.assertEqual(
            folded,
            {
                "perf-factory;main;run_mainnet_workload;shamap_update;sha512_half;do_syscall_64_[k]": 1
            },
        )
        analysis = pf.analyze_folded_stacks(
            folded, perf_event_paranoid=1, kptr_restrict=0
        )
        self.assertEqual(analysis["warnings"], [])
        self.assertEqual(analysis["kernel_frame_samples"], 1)


class TestRegressionAndParityDetection(unittest.TestCase):
    def _history_entry(
        self,
        mn_ns: float = 10_000.0,
        mn_p99: float = 5_000.0,
        mn_ins: float = 50_000.0,
        al_ns: float = 70_000.0,
        al_p99: float = 8_000.0,
        al_ins: float = 90_000.0,
        ok: bool = True,
    ) -> dict:
        return {
            "ok": ok,
            "scale": 1,
            "modes": {
                "mainnet_rippled_modern": make_synthetic_mode(
                    "mainnet_rippled_modern",
                    is_subsecond=False,
                    ns_per_op=mn_ns,
                    p99_us=mn_p99,
                    state_digest="11" * 32,
                    instructions_per_op=mn_ins,
                ),
                "alphanet_350ms": make_synthetic_mode(
                    "alphanet_350ms",
                    is_subsecond=True,
                    ns_per_op=al_ns,
                    p99_us=al_p99,
                    state_digest="22" * 32,
                    instructions_per_op=al_ins,
                ),
            },
        }

    def test_clean_run_within_thresholds_passes(self) -> None:
        history = [self._history_entry() for _ in range(5)]
        current = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=10_400.0,  # +4.0% <= 5.0%
                p99_us=5_200.0,  # +4.0% <= 5.0%
                state_digest="11" * 32,
                instructions_per_op=50_900.0,  # +1.8% <= 2.0%
            ),
            "alphanet_350ms": make_synthetic_mode(
                "alphanet_350ms",
                is_subsecond=True,
                ns_per_op=72_000.0,  # +2.86% <= 5.0%
                p99_us=8_200.0,  # +2.5% <= 5.0%
                state_digest="22" * 32,
                instructions_per_op=91_500.0,  # +1.67% <= 2.0%
            ),
        }
        regs, parity = pf.compare_against_history(
            current,
            history,
            scale=1,
            window=20,
            instructions_threshold_pct=2.0,
            latency_threshold_pct=5.0,
        )
        self.assertEqual(regs, [])
        self.assertEqual(parity, [])

    def test_flags_instructions_and_latency_regressions_in_either_mode(self) -> None:
        history = [self._history_entry() for _ in range(5)]
        # Also insert an `ok=False` noisy entry that MUST be ignored for baseline
        history.append(self._history_entry(mn_ns=999_999.0, al_ns=999_999.0, ok=False))

        current = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=10_100.0,
                p99_us=5_050.0,
                state_digest="11" * 32,
                instructions_per_op=51_250.0,  # +2.5% > 2.0% -> REGRESSION
            ),
            "alphanet_350ms": make_synthetic_mode(
                "alphanet_350ms",
                is_subsecond=True,
                ns_per_op=75_000.0,  # +7.14% > 5.0% -> REGRESSION
                p99_us=8_600.0,  # +7.5% > 5.0% -> REGRESSION
                state_digest="22" * 32,
                instructions_per_op=90_000.0,
            ),
        }
        regs, parity = pf.compare_against_history(
            current,
            history,
            scale=1,
            window=20,
            instructions_threshold_pct=2.0,
            latency_threshold_pct=5.0,
        )
        self.assertEqual(parity, [])
        reg_keys = {(r["mode_id"], r["metric"]) for r in regs}
        self.assertIn(("mainnet_rippled_modern", "instructions_per_op"), reg_keys)
        self.assertIn(("alphanet_350ms", "ns_per_op"), reg_keys)
        self.assertIn(("alphanet_350ms", "p99_us"), reg_keys)

    def test_flags_critical_parity_divergence_on_digest_change(self) -> None:
        history = [self._history_entry() for _ in range(3)]
        current = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=10_000.0,
                p99_us=5_000.0,
                state_digest="ff" * 32,  # diverged!
            ),
            "alphanet_350ms": make_synthetic_mode(
                "alphanet_350ms",
                is_subsecond=True,
                ns_per_op=70_000.0,
                p99_us=8_000.0,
                state_digest="22" * 32,
            ),
        }
        _, parity = pf.compare_against_history(
            current,
            history,
            scale=1,
            window=20,
            instructions_threshold_pct=2.0,
            latency_threshold_pct=5.0,
        )
        self.assertEqual(len(parity), 1)
        self.assertEqual(parity[0]["code"], "CRITICAL_PARITY_DIVERGENCE")
        self.assertEqual(parity[0]["mode_id"], "mainnet_rippled_modern")


class TestSpeedrunnerAndTelegramSafety(unittest.TestCase):
    def test_speedrunner_ranks_highest_elapsed_phase_first(self) -> None:
        modes = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=40_000.0,
                p99_us=5_000.0,
                state_digest="11" * 32,
            ),
            "alphanet_350ms": make_synthetic_mode(
                "alphanet_350ms",
                is_subsecond=True,
                ns_per_op=75_000.0,
                p99_us=8_000.0,
                state_digest="22" * 32,
            ),
        }
        table = pf.build_speedrunner_table(modes)
        self.assertEqual(len(table), 2)
        self.assertEqual(table[0]["rank"], 1)
        self.assertEqual(table[0]["mode_id"], "alphanet_350ms")
        self.assertEqual(table[1]["rank"], 2)
        self.assertEqual(table[1]["mode_id"], "mainnet_rippled_modern")

    def test_telegram_env_loader_never_leaks_secret_in_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            secret_tok = "123456:SUPER_SECRET_BOT_TOKEN_XYZ"
            env_path.write_text(
                f'TELEGRAM_BOT_TOKEN="{secret_tok}"\n'
                "TELEGRAM_HOME_CHANNEL=-100999888777\n",
                encoding="utf-8",
            )
            tok, chat_id, diag = pf.load_telegram_credentials(env_path)
            self.assertEqual(tok, secret_tok)
            self.assertEqual(chat_id, "-100999888777")
            self.assertTrue(diag["bot_token_present"])
            self.assertTrue(diag["chat_id_present"])
            self.assertEqual(diag["chat_id_source"], "TELEGRAM_HOME_CHANNEL")
            self.assertNotIn(secret_tok, json.dumps(diag))


class TestEndToEndPerfFactoryCLI(unittest.TestCase):
    def test_end_to_end_pass_regression_and_parity_flip(self) -> None:
        if not pf.DEFAULT_BENCH_BIN.exists():
            self.skipTest("perf-factory-bench release binary not yet built")

        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            fake_env = out / "fake.env"
            fake_env.write_text(
                "TELEGRAM_BOT_TOKEN=dummy_token_for_dry_run\n"
                "TELEGRAM_CHAT_ID=999999\n",
                encoding="utf-8",
            )

            # 1. Clean baseline run (2 runs for fast test)
            rc1 = pf.main(
                [
                    "--runs",
                    "2",
                    "--warmup",
                    "1",
                    "--output-dir",
                    str(out),
                    "--env-file",
                    str(fake_env),
                    "--telegram-dry-run",
                ]
            )
            self.assertEqual(rc1, pf.EXIT_OK)
            rep1 = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertTrue(rep1["ok"])
            self.assertEqual(rep1["status"], "PASS")
            self.assertTrue(rep1["isolation"]["zero_mode_leakage"])
            self.assertIn("mainnet_rippled_modern", rep1["modes"])
            self.assertIn("alphanet_350ms", rep1["modes"])
            self.assertNotIn("dummy_token_for_dry_run", json.dumps(rep1))
            self.assertTrue((out / "latest_report.md").exists())
            self.assertIn(
                "Brendan Gregg Speedrunner Ranked Optimization Table",
                (out / "latest_report.md").read_text(encoding="utf-8"),
            )

            # 2. Fault-injected latency regression against rolling history -> EXIT_REGRESSION (2)
            rc2 = pf.main(
                [
                    "--runs",
                    "2",
                    "--warmup",
                    "0",
                    "--output-dir",
                    str(out),
                    "--inject-regression-us",
                    "2000",
                    "--no-history-append",
                ]
            )
            self.assertEqual(rc2, pf.EXIT_REGRESSION)
            rep2 = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertFalse(rep2["ok"])
            self.assertEqual(rep2["status"], "REGRESSION")
            self.assertGreaterEqual(len(rep2["regressions"]), 1)

            # 3. Fault-injected parity digest flip -> EXIT_CRITICAL (3)
            rc3 = pf.main(
                [
                    "--runs",
                    "1",
                    "--warmup",
                    "0",
                    "--output-dir",
                    str(out),
                    "--inject-parity-flip",
                    "--no-history-append",
                ]
            )
            self.assertEqual(rc3, pf.EXIT_CRITICAL)
            rep3 = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertFalse(rep3["ok"])
            self.assertEqual(rep3["status"], "CRITICAL_PARITY_DIVERGENCE")
            self.assertGreaterEqual(len(rep3["parity_divergences"]), 1)


if __name__ == "__main__":
    unittest.main()
