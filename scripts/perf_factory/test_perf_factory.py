#!/usr/bin/env python3
"""Unit & integration tests for Challenger Dual-Mode Performance Factory."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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
    expected_state_digest: str | None = None,
    alloc_bytes_per_tx: float = 2_000.0,
    instructions_per_op: float | None = 50_000.0,
    phase_ns: float | None = None,
) -> dict:
    p_ns = phase_ns if phase_ns is not None else ns_per_op
    exp = expected_state_digest if expected_state_digest is not None else state_digest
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
        "alloc_bytes": int(alloc_bytes_per_tx * 500),
        "alloc_count": 10_000,
        "alloc_bytes_per_tx": alloc_bytes_per_tx,
        "state_digest": state_digest,
        "expected_state_digest": exp,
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
            (
                "tx_engine_payment_dex_amm"
                if not is_subsecond
                else "high_tps_exec_shamap_commit"
            ): {
                "ops": 1000,
                "batches": 10,
                "elapsed_ms": round(p_ns / 1_000.0, 3),
                "ns_per_op": p_ns,
                "ops_per_sec": round(1e9 / p_ns, 3),
                "p50_us": p99_us * 0.5,
                "p99_us": p99_us,
                "max_us": p99_us,
                "alloc_bytes": int(alloc_bytes_per_tx * 500),
                "alloc_count": 10_000,
                "alloc_bytes_per_op": alloc_bytes_per_tx / 2.0,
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


class TestRegressionCohortAndNoiseGates(unittest.TestCase):
    def _history_entry(
        self,
        mn_ns: float = 10_000.0,
        mn_p99: float = 5_000.0,
        mn_ins: float = 50_000.0,
        mn_alloc: float = 2_000.0,
        al_ns: float = 70_000.0,
        al_p99: float = 8_000.0,
        al_ins: float = 90_000.0,
        al_alloc: float = 3_000.0,
        ok: bool = True,
        rayon_threads: int = 8,
        mn_pin: str = "11" * 32,
        al_pin: str = "22" * 32,
    ) -> dict:
        return {
            "ok": ok,
            "scale": 1,
            "rayon_threads": rayon_threads,
            "modes": {
                "mainnet_rippled_modern": make_synthetic_mode(
                    "mainnet_rippled_modern",
                    is_subsecond=False,
                    ns_per_op=mn_ns,
                    p99_us=mn_p99,
                    state_digest=mn_pin,
                    expected_state_digest=mn_pin,
                    alloc_bytes_per_tx=mn_alloc,
                    instructions_per_op=mn_ins,
                ),
                "alphanet_350ms": make_synthetic_mode(
                    "alphanet_350ms",
                    is_subsecond=True,
                    ns_per_op=al_ns,
                    p99_us=al_p99,
                    state_digest=al_pin,
                    expected_state_digest=al_pin,
                    alloc_bytes_per_tx=al_alloc,
                    instructions_per_op=al_ins,
                ),
            },
        }

    def test_clean_run_within_thresholds_passes_and_tolerates_malformed_rows(self) -> None:
        history = [
            {"ok": True, "scale": 1, "modes": {"mainnet_rippled_modern": {"broken": True}}},
            self._history_entry(),
            self._history_entry(),
            self._history_entry(),
        ]
        current = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=10_400.0,  # +4.0% <= 5.0%
                p99_us=5_200.0,
                state_digest="11" * 32,
                alloc_bytes_per_tx=2_030.0,  # +1.5% <= 2.0%
                instructions_per_op=50_900.0,  # +1.8% <= 2.0%
            ),
            "alphanet_350ms": make_synthetic_mode(
                "alphanet_350ms",
                is_subsecond=True,
                ns_per_op=72_000.0,
                p99_us=8_200.0,
                state_digest="22" * 32,
                alloc_bytes_per_tx=3_050.0,
                instructions_per_op=91_500.0,
            ),
        }
        regs, parity = pf.compare_against_history(
            current,
            history,
            scale=1,
            rayon_threads=8,
            window=20,
            hw_pmc_available=True,
            instructions_threshold_pct=2.0,
            alloc_threshold_pct=2.0,
            latency_threshold_pct=5.0,
        )
        self.assertEqual(regs, [])
        self.assertEqual(parity, [])

    def test_flags_instructions_alloc_and_latency_regressions_in_either_mode(self) -> None:
        history = [self._history_entry() for _ in range(5)]
        # Unhealthy row must be ignored for baseline
        history.append(self._history_entry(mn_ns=999_999.0, al_ns=999_999.0, ok=False))
        # Different thread count cohort must be ignored for baseline
        history.append(self._history_entry(mn_ns=500_000.0, rayon_threads=2))

        current = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=10_100.0,
                p99_us=5_050.0,
                state_digest="11" * 32,
                alloc_bytes_per_tx=2_060.0,  # +3.0% > 2.0% -> REGRESSION
                instructions_per_op=51_250.0,  # +2.5% > 2.0% -> REGRESSION
            ),
            "alphanet_350ms": make_synthetic_mode(
                "alphanet_350ms",
                is_subsecond=True,
                ns_per_op=75_000.0,  # +7.14% > 5.0% -> REGRESSION
                p99_us=8_600.0,  # +7.5% > 5.0% -> REGRESSION
                state_digest="22" * 32,
                alloc_bytes_per_tx=3_000.0,
                instructions_per_op=90_000.0,
            ),
        }
        regs, parity = pf.compare_against_history(
            current,
            history,
            scale=1,
            rayon_threads=8,
            window=20,
            hw_pmc_available=True,
            instructions_threshold_pct=2.0,
            alloc_threshold_pct=2.0,
            latency_threshold_pct=5.0,
        )
        self.assertEqual(parity, [])
        reg_keys = {(r["mode_id"], r["metric"]) for r in regs}
        self.assertIn(("mainnet_rippled_modern", "alloc_bytes_per_tx"), reg_keys)
        self.assertIn(("mainnet_rippled_modern", "instructions_per_op"), reg_keys)
        self.assertIn(("alphanet_350ms", "ns_per_op"), reg_keys)
        self.assertIn(("alphanet_350ms", "p99_us"), reg_keys)

    def test_vm_fallback_avoids_p99_blip_false_alarm_but_catches_alloc_and_real_slowdown(
        self,
    ) -> None:
        history = [self._history_entry() for _ in range(4)]
        # Isolated +18% p99 scheduling blip while median ns/op is flat -> NO false alarm in VM mode
        blip = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=10_100.0,  # +1.0%
                p99_us=5_900.0,  # +18.0% (< 25% hard cap, median flat)
                state_digest="11" * 32,
                alloc_bytes_per_tx=2_000.0,
                instructions_per_op=None,
            ),
        }
        regs, _ = pf.compare_against_history(
            blip,
            history,
            scale=1,
            rayon_threads=8,
            window=20,
            hw_pmc_available=False,
            instructions_threshold_pct=2.0,
            alloc_threshold_pct=2.0,
            latency_threshold_pct=5.0,
            vm_latency_threshold_pct=15.0,
        )
        self.assertEqual(regs, [])

        # Real +20% median ns/op + +3% alloc regression -> caught even without PMCs
        slow = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=12_000.0,  # +20% > 15%
                p99_us=5_900.0,  # +18% with ns_delta > 5% -> confirmed!
                state_digest="11" * 32,
                alloc_bytes_per_tx=2_060.0,  # +3.0% > 2.0%
                instructions_per_op=None,
            ),
        }
        regs2, _ = pf.compare_against_history(
            slow,
            history,
            scale=1,
            rayon_threads=8,
            window=20,
            hw_pmc_available=False,
            instructions_threshold_pct=2.0,
            alloc_threshold_pct=2.0,
            latency_threshold_pct=5.0,
            vm_latency_threshold_pct=15.0,
        )
        reg_metrics = {r["metric"] for r in regs2}
        self.assertEqual(reg_metrics, {"alloc_bytes_per_tx", "ns_per_op", "p99_us"})

    def test_cohort_key_isolates_intentional_pinned_digest_upgrade(self) -> None:
        history = [self._history_entry(mn_pin="11" * 32) for _ in range(3)]
        upgraded = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=10_000.0,
                p99_us=5_000.0,
                state_digest="cc" * 32,
                expected_state_digest="cc" * 32,
            )
        }
        regs, parity = pf.compare_against_history(
            upgraded,
            history,
            scale=1,
            rayon_threads=8,
            window=20,
            hw_pmc_available=True,
            instructions_threshold_pct=2.0,
            alloc_threshold_pct=2.0,
            latency_threshold_pct=5.0,
        )
        self.assertEqual(regs, [])
        self.assertEqual(parity, [])
        self.assertEqual(
            upgraded["mainnet_rippled_modern"]["baseline_comparison"]["status"],
            "NO_BASELINE",
        )

    def test_flags_critical_parity_divergence_on_unpinned_digest_drift(self) -> None:
        history = [self._history_entry(mn_pin="11" * 32) for _ in range(3)]
        drifted = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=10_000.0,
                p99_us=5_000.0,
                state_digest="ff" * 32,
                expected_state_digest="11" * 32,
            )
        }
        _, parity = pf.compare_against_history(
            drifted,
            history,
            scale=1,
            rayon_threads=8,
            window=20,
            hw_pmc_available=True,
            instructions_threshold_pct=2.0,
            alloc_threshold_pct=2.0,
            latency_threshold_pct=5.0,
        )
        self.assertEqual(len(parity), 1)
        self.assertEqual(parity[0]["code"], "CRITICAL_PARITY_DIVERGENCE")


class TestTelegramSecurityAndFailurePersistence(unittest.TestCase):
    def test_telegram_validates_token_and_scrubs_all_exceptions(self) -> None:
        valid_tok = "123456789:ABCDEF_ghijklmnop_0123456789"
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            env_path.write_text(
                f'TELEGRAM_BOT_TOKEN="{valid_tok}"\n'
                "TELEGRAM_HOME_CHANNEL=-100999888777\n",
                encoding="utf-8",
            )
            tok, chat_id, diag = pf.load_telegram_credentials(env_path)
            self.assertEqual(tok, valid_tok)
            self.assertEqual(chat_id, "-100999888777")
            self.assertTrue(diag["bot_token_format_valid"])
            self.assertNotIn(valid_tok, json.dumps(diag))

            # Bad token format rejected cleanly
            bad_env = Path(tmpdir) / ".bad.env"
            bad_env.write_text(
                "TELEGRAM_BOT_TOKEN=not a valid url token\n"
                "TELEGRAM_CHAT_ID=12345\n",
                encoding="utf-8",
            )
            bad_tok, _, bad_diag = pf.load_telegram_credentials(bad_env)
            self.assertIsNone(bad_tok)
            self.assertFalse(bad_diag["bot_token_format_valid"])

            # Scrubbing removes tokens from arbitrary exception strings
            raw_err = f"InvalidURL: https://api.telegram.org/bot{valid_tok}/sendMessage"
            scrubbed = pf.scrub_secrets(raw_err, valid_tok)
            self.assertNotIn(valid_tok, scrubbed)
            self.assertIn("<REDACTED>", scrubbed)

    def test_benchmark_crash_still_writes_critical_report_and_overwrites_stale_pass(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            (out / "latest_report.json").write_text(
                json.dumps({"ok": True, "status": "PASS"}), encoding="utf-8"
            )
            missing_bin = out / "nonexistent-custom-bin"
            rc = pf.main(
                [
                    "--bench-bin",
                    str(missing_bin),
                    "--runs",
                    "1",
                    "--output-dir",
                    str(out),
                ]
            )
            self.assertEqual(rc, pf.EXIT_CRITICAL)
            rep = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertFalse(rep["ok"])
            self.assertEqual(rep["status"], "CRITICAL_BENCH_FAILURE")
            self.assertIn("error", rep)
            self.assertTrue((out / "latest_report.md").exists())

    def test_fail_closed_when_dual_mode_isolation_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            fake_payload_both = {
                "schema_version": 2,
                "rayon_threads": 4,
                "modes": {
                    "mainnet_rippled_modern": make_synthetic_mode(
                        "mainnet_rippled_modern",
                        is_subsecond=False,
                        ns_per_op=10_000.0,
                        p99_us=5_000.0,
                        state_digest="11" * 32,
                    ),
                    "alphanet_350ms": make_synthetic_mode(
                        "alphanet_350ms",
                        is_subsecond=True,
                        ns_per_op=60_000.0,
                        p99_us=7_000.0,
                        state_digest="22" * 32,
                    ),
                },
                "isolation": None,  # Missing isolation in `--mode both` MUST fail closed!
            }
            fake_bin = out / "fake-bench"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")

            with (
                mock.patch.object(
                    pf,
                    "ensure_bench_binary",
                    return_value=(
                        fake_bin,
                        {"build_git_sha": "abc", "build_git_dirty": False, "rebuilt": False},
                    ),
                ),
                mock.patch.object(
                    pf,
                    "run_bench_invocation",
                    return_value=(fake_payload_both, {"task_clock_ms": 10.0}),
                ),
            ):
                rc = pf.main(["--runs", "1", "--output-dir", str(out)])
            self.assertEqual(rc, pf.EXIT_CRITICAL)
            rep = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["status"], "CRITICAL_MODE_LEAKAGE")


class TestEndToEndPerfFactoryCLI(unittest.TestCase):
    def test_end_to_end_pass_regression_and_parity_flip(self) -> None:
        if not pf.DEFAULT_BENCH_BIN.exists():
            self.skipTest("perf-factory-bench release binary not yet built")

        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            fake_env = out / "fake.env"
            fake_tok = "123456789:ABCDEF_dummy_token_for_dry_run_12345"
            fake_env.write_text(
                f"TELEGRAM_BOT_TOKEN={fake_tok}\n"
                "TELEGRAM_CHAT_ID=999999\n",
                encoding="utf-8",
            )

            # 1. Clean baseline run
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
            self.assertTrue(rep1["isolation"]["codec_worker_threads_restored"])
            self.assertIn("build_git_sha", rep1["binary_provenance"])
            self.assertIn("mainnet_rippled_modern", rep1["modes"])
            self.assertIn("alphanet_350ms", rep1["modes"])
            self.assertNotIn(fake_tok, json.dumps(rep1))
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
                    "2500",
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
