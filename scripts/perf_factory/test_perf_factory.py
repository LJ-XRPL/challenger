#!/usr/bin/env python3
"""Unit & integration tests for Challenger Dual-Mode Performance Factory."""

from __future__ import annotations

import json
import subprocess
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
    expected_state_digest: str | None = "USE_STATE",
    alloc_bytes_per_tx: float = 2_000.0,
    alloc_count_per_tx: float = 20.0,
    instructions_per_op: float | None = 50_000.0,
    phase_ns: float | None = None,
) -> dict:
    p_ns = phase_ns if phase_ns is not None else ns_per_op
    exp = state_digest if expected_state_digest == "USE_STATE" else expected_state_digest
    parity = (exp == state_digest) if exp is not None else None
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
        "alloc_count": int(alloc_count_per_tx * 500),
        "alloc_bytes_per_tx": alloc_bytes_per_tx,
        "alloc_count_per_tx": alloc_count_per_tx,
        "state_digest": state_digest,
        "expected_state_digest": exp,
        "parity_ok": parity,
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
                "alloc_count": int(alloc_count_per_tx * 500),
                "alloc_bytes_per_op": alloc_bytes_per_tx / 2.0,
                "digest": "a" * 64,
            }
        },
        "baseline_comparison": None,
    }


class TestPerfStatAndStackParsing(unittest.TestCase):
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

    def test_detects_missing_kernel_frames_and_missing_frame_pointers(self) -> None:
        script_out = """
perf-factory 1234 100.001: 1000000 cycles:
    7f1234 [unknown] (/usr/lib/libc.so.6)

perf-factory 1234 100.002: 1000000 cycles:
    55aa01 sha512_half+0x14 (/tmp/perf-factory-bench)
    7f1234 [unknown] (/tmp/perf-factory-bench)
"""
        folded = pf.collapse_perf_script_stacks(script_out)
        analysis = pf.analyze_folded_stacks(
            folded, perf_event_paranoid=4, kptr_restrict=1
        )
        codes = {w["code"] for w in analysis["warnings"]}
        self.assertIn("MISSING_KERNEL_FRAMES", codes)
        self.assertIn("MISSING_FRAME_POINTERS", codes)

    def test_clean_stacks_emit_no_warnings(self) -> None:
        script_out = """
perf-factory 1234 100.001: 1000000 cycles:
    ffffffff81001234 do_syscall_64+0x5 ([kernel.kallsyms])
    55aa04 sha512_half+0x10 (/tmp/perf-factory-bench)
    55aa03 shamap_update+0x20 (/tmp/perf-factory-bench)
    55aa02 run_mainnet_workload+0x30 (/tmp/perf-factory-bench)
    55aa01 main+0x40 (/tmp/perf-factory-bench)
"""
        folded = pf.collapse_perf_script_stacks(script_out)
        analysis = pf.analyze_folded_stacks(
            folded, perf_event_paranoid=1, kptr_restrict=0
        )
        self.assertEqual(analysis["warnings"], [])


class TestCohortDeterministicAndVMAdvisoryGates(unittest.TestCase):
    def _history_entry(
        self,
        mn_ns: float = 10_000.0,
        mn_p99: float = 5_000.0,
        mn_ins: float = 50_000.0,
        mn_alloc: float = 2_000.0,
        mn_alloc_cnt: float = 20.0,
        al_ns: float = 70_000.0,
        al_p99: float = 8_000.0,
        al_ins: float = 90_000.0,
        al_alloc: float = 3_000.0,
        al_alloc_cnt: float = 30.0,
        ok: bool = True,
        git_dirty: bool = False,
        rayon_threads: int = 8,
        mn_pin: str | None = "11" * 32,
        al_pin: str | None = "22" * 32,
    ) -> dict:
        return {
            "ok": ok,
            "git_dirty": git_dirty,
            "scale": 1,
            "rayon_threads": rayon_threads,
            "modes": {
                "mainnet_rippled_modern": make_synthetic_mode(
                    "mainnet_rippled_modern",
                    is_subsecond=False,
                    ns_per_op=mn_ns,
                    p99_us=mn_p99,
                    state_digest=mn_pin or ("aa" * 32),
                    expected_state_digest=mn_pin,
                    alloc_bytes_per_tx=mn_alloc,
                    alloc_count_per_tx=mn_alloc_cnt,
                    instructions_per_op=mn_ins,
                ),
                "alphanet_350ms": make_synthetic_mode(
                    "alphanet_350ms",
                    is_subsecond=True,
                    ns_per_op=al_ns,
                    p99_us=al_p99,
                    state_digest=al_pin or ("bb" * 32),
                    expected_state_digest=al_pin,
                    alloc_bytes_per_tx=al_alloc,
                    alloc_count_per_tx=al_alloc_cnt,
                    instructions_per_op=al_ins,
                ),
            },
        }

    def test_deterministic_alloc_and_pmc_instruction_gates_ignore_dirty_and_malformed_history(
        self,
    ) -> None:
        history = [
            {"ok": True, "scale": 1, "rayon_threads": 8, "modes": {"mainnet_rippled_modern": {}}},
            self._history_entry(mn_alloc=999_999.0, git_dirty=True),
            self._history_entry(mn_alloc=999_999.0, rayon_threads=2),
            self._history_entry(),
            self._history_entry(),
            self._history_entry(),
        ]
        current = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=10_100.0,
                p99_us=5_050.0,
                state_digest="11" * 32,
                alloc_bytes_per_tx=2_060.0,  # +3.0% > 2.0% -> hard regression
                alloc_count_per_tx=20.6,  # +3.0% > 2.0% -> hard regression
                instructions_per_op=51_750.0,  # +3.5% > 3.0% -> hard regression
            ),
            "alphanet_350ms": make_synthetic_mode(
                "alphanet_350ms",
                is_subsecond=True,
                ns_per_op=70_500.0,
                p99_us=8_100.0,
                state_digest="22" * 32,
                alloc_bytes_per_tx=3_000.0,
                alloc_count_per_tx=30.0,
                instructions_per_op=90_000.0,
            ),
        }
        hard_regs, lat_cands, parity = pf.compare_against_history(
            current,
            history,
            scale=1,
            rayon_threads=8,
            window=20,
            hw_pmc_available=True,
            instructions_threshold_pct=3.0,
            alloc_threshold_pct=2.0,
            latency_threshold_pct=5.0,
        )
        self.assertEqual(parity, [])
        self.assertEqual(lat_cands, [])
        metrics = {r["metric"] for r in hard_regs}
        self.assertEqual(
            metrics,
            {"alloc_bytes_per_tx", "alloc_count_per_tx", "instructions_per_op"},
        )

    def test_mad_threshold_capped_at_25pct_and_vm_fallback_emits_advisory_not_exit2(
        self,
    ) -> None:
        # Very noisy history (MAD = 20% -> 3*MAD = 60%, MUST be capped at 25%!)
        history = [
            self._history_entry(mn_ns=8_000.0),
            self._history_entry(mn_ns=10_000.0),
            self._history_entry(mn_ns=12_000.0),
            self._history_entry(mn_ns=10_000.0),
            self._history_entry(mn_ns=12_000.0),
        ]
        slow_vm = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=13_000.0,  # +30% > 25% cap, < 50% severe cap
                p99_us=5_100.0,
                state_digest="11" * 32,
                alloc_bytes_per_tx=2_000.0,
                alloc_count_per_tx=20.0,
                instructions_per_op=None,
            )
        }
        hard_regs, lat_cands, _ = pf.compare_against_history(
            slow_vm,
            history,
            scale=1,
            rayon_threads=8,
            window=20,
            hw_pmc_available=False,
            instructions_threshold_pct=3.0,
            alloc_threshold_pct=2.0,
            latency_threshold_pct=5.0,
        )
        self.assertEqual(hard_regs, [])
        bc = slow_vm["mainnet_rippled_modern"]["baseline_comparison"]
        self.assertLessEqual(bc["effective_thresholds"]["ns_per_op_pct"], 25.0)
        self.assertEqual(len(lat_cands), 1)

        # After confirming rerun still at +30% (alloc unchanged) -> VM_LATENCY_ADVISORY, not exit-2!
        regs, advs = pf.classify_confirmed_latency(
            mode_id="mainnet_rippled_modern",
            initial_candidates=lat_cands,
            confirm_candidates=lat_cands,
            hw_pmc_available=False,
            strict_wall_clock=False,
        )
        self.assertEqual(regs, [])
        self.assertEqual(len(advs), 1)
        self.assertEqual(advs[0]["code"], "VM_LATENCY_ADVISORY")

        # Severe >=50% across both runs -> promoted to hard REGRESSION_DETECTED!
        severe = [dict(lat_cands[0], delta_pct=55.0)]
        regs2, advs2 = pf.classify_confirmed_latency(
            mode_id="mainnet_rippled_modern",
            initial_candidates=severe,
            confirm_candidates=severe,
            hw_pmc_available=False,
            strict_wall_clock=False,
        )
        self.assertEqual(len(regs2), 1)
        self.assertEqual(advs2, [])


class TestHardeningProvenanceAndFormatting(unittest.TestCase):
    def test_dirty_tree_forces_rebuild_with_locked_flag(self) -> None:
        dirty_git = pf.GitState(
            full_sha="a" * 40, short_sha="aaaaaaa", dirty=True
        )
        with (
            mock.patch.object(
                pf,
                "resolve_cargo_bin",
                return_value=("/usr/bin/cargo", {"PATH": "/usr/bin"}),
            ),
            mock.patch.object(
                pf,
                "run_process_with_rusage",
                return_value=(0, "", "", {"task_clock_ms": 10.0}),
            ) as mock_run,
            mock.patch.object(
                pf,
                "probe_binary_provenance",
                return_value={
                    "build_git_sha": "a" * 40,
                    "build_git_dirty": True,
                    "schema_version": 2,
                },
            ),
            mock.patch.object(Path, "exists", return_value=True),
        ):
            _, prov = pf.ensure_bench_binary(
                pf.DEFAULT_BENCH_BIN,
                force_build=False,
                git_state=dirty_git,
            )
        self.assertTrue(prov["rebuilt"])
        called_cmd = mock_run.call_args[0][0]
        self.assertIn("--locked", called_cmd)
        self.assertIn("--release", called_cmd)

    def test_git_timeout_persists_critical_failure_report_and_overwrites_stale_pass(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            (out / "latest_report.json").write_text(
                json.dumps({"ok": True, "status": "PASS"}), encoding="utf-8"
            )
            with mock.patch.object(
                pf,
                "collect_git_state",
                side_effect=subprocess.TimeoutExpired(cmd=["git"], timeout=10),
            ):
                rc = pf.main(["--runs", "1", "--output-dir", str(out)])
            self.assertEqual(rc, pf.EXIT_CRITICAL)
            rep = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertFalse(rep["ok"])
            self.assertEqual(rep["status"], "CRITICAL_BENCH_FAILURE")
            self.assertEqual(rep["error_summary"]["stage"], "git_provenance")
            self.assertTrue((out / "latest_report.md").exists())

    def test_telegram_cap_under_3800_and_never_leaks_raw_cargo_stderr_or_secrets(
        self,
    ) -> None:
        raw_cargo_dump = (
            "cargo build failed\n"
            "Authorization: Bearer super_secret_bearer_token_123456\n"
            "https://user:topsecret@example.com/repo\n"
            + ("error[E0425]: verbose rustc diagnostic line\n" * 400)
        )
        report = {
            "status": "CRITICAL_BENCH_FAILURE",
            "ok": False,
            "git_sha": "deadbee",
            "git_dirty": True,
            "runs": 5,
            "scale": 1,
            "host": {"hostname": "hermes"},
            "error": pf.scrub_secrets(raw_cargo_dump),
            "error_summary": {
                "stage": "cargo_build_and_provenance",
                "exit_code": 3,
                "headline": pf.make_sanitized_headline(raw_cargo_dump),
            },
            "modes": {},
            "warnings": [],
            "speedrunner_table": [],
        }
        msg = pf.format_telegram_alert(report)
        self.assertLessEqual(len(msg), 3800)
        self.assertNotIn("verbose rustc diagnostic", msg)
        self.assertNotIn("super_secret_bearer_token_123456", msg)
        self.assertNotIn("topsecret", msg)
        self.assertIn("[DIRTY]", msg)

    def test_partial_isolation_dict_renders_markdown_without_keyerror(self) -> None:
        report = {
            "status": "CRITICAL_MODE_LEAKAGE",
            "ok": False,
            "as_of": "2027-01-01T00:00:00Z",
            "git_sha": "deadbee",
            "git_dirty": False,
            "runs": 1,
            "scale": 1,
            "host": {"hostname": "hermes"},
            "isolation": {"checked": False},  # partial dict!
            "modes": {},
            "warnings": [],
            "regressions": [],
            "parity_divergences": [],
            "speedrunner_table": [],
        }
        md = pf.render_markdown_report(report)
        self.assertIn("Checked:** `False`", md)
        self.assertIn("Zero Mode Leakage:** `False`", md)

    def test_scale_2_unpinned_reports_unpinned_exploratory_never_pass(self) -> None:
        fake_git = pf.GitState(full_sha="b" * 40, short_sha="bbbbbbb", dirty=False)
        unpinned_payload = {
            "schema_version": 2,
            "build_git_sha": "b" * 40,
            "build_git_dirty": False,
            "rayon_threads": 4,
            "modes": {
                "mainnet_rippled_modern": make_synthetic_mode(
                    "mainnet_rippled_modern",
                    is_subsecond=False,
                    ns_per_op=10_000.0,
                    p99_us=5_000.0,
                    state_digest="aa" * 32,
                    expected_state_digest=None,
                ),
            },
            "isolation": None,
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            fake_bin = out / "fake-bench"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            with (
                mock.patch.object(pf, "collect_git_state", return_value=fake_git),
                mock.patch.object(
                    pf,
                    "ensure_bench_binary",
                    return_value=(
                        fake_bin,
                        {"build_git_sha": "b" * 40, "build_git_dirty": False, "rebuilt": False},
                    ),
                ),
                mock.patch.object(
                    pf,
                    "run_bench_invocation",
                    return_value=(unpinned_payload, {"task_clock_ms": 10.0}),
                ),
            ):
                rc = pf.main(
                    ["--mode", "mainnet", "--scale", "2", "--runs", "1", "--output-dir", str(out)]
                )
            self.assertEqual(rc, pf.EXIT_UNPINNED)
            rep = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["status"], "UNPINNED_EXPLORATORY")
            self.assertFalse(rep["ok"])
            self.assertFalse((out / "history.jsonl").exists())


class TestEndToEndPerfFactoryCLI(unittest.TestCase):
    def test_end_to_end_pass_regression_and_parity_flip(self) -> None:
        if not pf.DEFAULT_BENCH_BIN.exists():
            self.skipTest("perf-factory-bench release binary not yet built")

        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            fake_env = out / "fake.env"
            fake_tok = "123456789:ABCDEF_dummy_token_for_dry_run_12345"
            fake_env.write_text(
                f"TELEGRAM_BOT_TOKEN={fake_tok}\n" "TELEGRAM_CHAT_ID=999999\n",
                encoding="utf-8",
            )

            # 1. Clean baseline run (allow dirty history only if working tree is dirty during dev)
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
                    "--record-dirty-history",
                ]
            )
            self.assertEqual(rc1, pf.EXIT_OK)
            rep1 = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertTrue(rep1["ok"])
            self.assertEqual(rep1["status"], "PASS")
            self.assertTrue(rep1["isolation"]["zero_mode_leakage"])
            self.assertNotIn(fake_tok, json.dumps(rep1))

            # Normalize history row git_dirty=False so fault-injection test exercises rolling cohort
            hist_path = out / "history.jsonl"
            if hist_path.exists():
                rows = [
                    json.loads(ln)
                    for ln in hist_path.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                for row in rows:
                    row["git_dirty"] = False
                hist_path.write_text(
                    "\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8"
                )

            # 2. Fault-injected severe (>50%) latency regression -> confirmed by rerun -> EXIT_REGRESSION (2)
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
            self.assertEqual(rep2["status"], "REGRESSION_DETECTED")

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
            self.assertEqual(rep3["status"], "CRITICAL_PARITY_DIVERGENCE")


if __name__ == "__main__":
    unittest.main()
