#!/usr/bin/env python3
"""Unit & integration tests for Challenger Dual-Mode Performance Factory."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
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


class TestPerfStatAndStreamingStacks(unittest.TestCase):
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
            ]
        )
        parsed = pf.parse_perf_stat_csv(sample)
        self.assertAlmostEqual(parsed["instructions"], 123456789.0 + 11111111.0)
        self.assertAlmostEqual(parsed["cycles"], 65432100.0)
        self.assertAlmostEqual(parsed["branch_misses"], 125000.0)

    def test_large_perf_script_stream_over_128kib_preserves_100pct_samples(self) -> None:
        # Generate > 160 KiB of synthetic `perf script` output (well above 64 KiB diagnostic cap)
        sample_block = (
            "perf-factory 1234 100.001: 1000000 cycles:\n"
            "    ffffffff81001234 do_syscall_64+0x5 ([kernel.kallsyms])\n"
            "    55aa04 sha512_half+0x10 (/tmp/perf-factory-bench)\n"
            "    55aa03 shamap_update+0x20 (/tmp/perf-factory-bench)\n"
            "    55aa02 run_mainnet_workload+0x30 (/tmp/perf-factory-bench)\n"
            "    55aa01 main+0x40 (/tmp/perf-factory-bench)\n\n"
        )
        n_samples = 600
        big_text = sample_block * n_samples
        self.assertGreater(len(big_text.encode("utf-8")), 128 * 1024)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            src_file = tmp / "big_script.txt"
            src_file.write_text(big_text, encoding="utf-8")
            dst_file = tmp / "streamed.txt"

            rc, err, truncated = pf.run_streaming_to_file(
                ["/bin/cat", str(src_file)],
                dst_file,
                timeout=10,
                max_bytes=64 * 1024 * 1024,
            )
            self.assertEqual(rc, 0)
            self.assertEqual(err, "")
            self.assertFalse(truncated)
            with dst_file.open("r", encoding="utf-8") as fh:
                folded = pf.collapse_perf_script_stream(fh)
            self.assertEqual(sum(folded.values()), n_samples)

            # Also verify > max_bytes sets truncated=True
            dst_trunc = tmp / "trunc.txt"
            _, _, was_trunc = pf.run_streaming_to_file(
                ["/bin/cat", str(src_file)],
                dst_trunc,
                timeout=10,
                max_bytes=32 * 1024,
            )
            self.assertTrue(was_trunc)


class TestStrictCohortsAndAdvisories(unittest.TestCase):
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
        git_dirty: bool | None = False,
        scale: int = 1,
        rayon_threads: int = 8,
        mn_pin: str | None = "11" * 32,
        al_pin: str | None = "22" * 32,
        mn_digest: str | None = None,
    ) -> dict:
        row: dict = {
            "ok": ok,
            "scale": scale,
            "rayon_threads": rayon_threads,
            "modes": {
                "mainnet_rippled_modern": make_synthetic_mode(
                    "mainnet_rippled_modern",
                    is_subsecond=False,
                    ns_per_op=mn_ns,
                    p99_us=mn_p99,
                    state_digest=mn_digest if mn_digest is not None else (mn_pin or ("aa" * 32)),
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
        if git_dirty is not None:
            row["git_dirty"] = git_dirty
        return row

    def test_incomplete_rows_missing_git_dirty_or_hex64_digest_rejected_under_allow_unpinned(
        self,
    ) -> None:
        # Row 1: missing git_dirty; Row 2: invalid non-64-hex state_digest
        bad_history = [
            self._history_entry(scale=2, mn_pin=None, git_dirty=None),
            self._history_entry(scale=2, mn_pin=None, git_dirty=False, mn_digest="short_bad"),
        ]
        current = {
            "mainnet_rippled_modern": make_synthetic_mode(
                "mainnet_rippled_modern",
                is_subsecond=False,
                ns_per_op=10_000.0,
                p99_us=5_000.0,
                state_digest="aa" * 32,
                expected_state_digest=None,
            )
        }
        _, _, parity = pf.compare_against_history(
            current,
            bad_history,
            scale=2,
            rayon_threads=8,
            window=20,
            hw_pmc_available=False,
            instructions_threshold_pct=3.0,
            alloc_threshold_pct=2.0,
            latency_threshold_pct=5.0,
        )
        self.assertEqual(parity, [])
        bc = current["mainnet_rippled_modern"]["baseline_comparison"]
        self.assertEqual(bc["baseline_samples"], 0)
        self.assertEqual(bc["status"], "NO_BASELINE")

        # Now add a clean row with git_dirty=False and valid 64-hex digest -> matched!
        good_history = bad_history + [
            self._history_entry(scale=2, mn_pin=None, git_dirty=False, mn_digest="aa" * 32)
        ]
        pf.compare_against_history(
            current,
            good_history,
            scale=2,
            rayon_threads=8,
            window=20,
            hw_pmc_available=False,
            instructions_threshold_pct=3.0,
            alloc_threshold_pct=2.0,
            latency_threshold_pct=5.0,
        )
        bc2 = current["mainnet_rippled_modern"]["baseline_comparison"]
        self.assertEqual(bc2["baseline_samples"], 1)
        self.assertTrue(bc2["digest_matches_history"])

    def test_vm_advisory_wording_reflects_alloc_regression_status(self) -> None:
        cand = [
            {
                "code": "REGRESSION_DETECTED",
                "mode_id": "mainnet_rippled_modern",
                "metric": "ns_per_op",
                "delta_pct": 28.0,
                "threshold_pct": 15.0,
            }
        ]
        _, adv_clean = pf.classify_confirmed_latency(
            mode_id="mainnet_rippled_modern",
            initial_candidates=cand,
            confirm_candidates=cand,
            hw_pmc_available=False,
            strict_wall_clock=False,
            mode_has_alloc_regression=False,
        )
        self.assertIn("within budget", adv_clean[0]["detail"])

        _, adv_alloc = pf.classify_confirmed_latency(
            mode_id="mainnet_rippled_modern",
            initial_candidates=cand,
            confirm_candidates=cand,
            hw_pmc_available=False,
            strict_wall_clock=False,
            mode_has_alloc_regression=True,
        )
        self.assertNotIn("within budget", adv_alloc[0]["detail"])
        self.assertIn("allocation regression also detected", adv_alloc[0]["detail"])


class TestHardeningSignalsSecretsAndHistoryProtection(unittest.TestCase):
    def test_sigterm_during_initial_provenance_probe_never_triggers_rebuild_and_exits_3(
        self,
    ) -> None:
        fake_git = pf.GitState(full_sha="c" * 40, short_sha="ccccccc", dirty=False)
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            target_dir = out / "target"
            bin_path = target_dir / "release" / "perf-factory-bench"
            bin_path.parent.mkdir(parents=True, exist_ok=True)
            bin_path.write_text("#!/bin/sh\n", encoding="utf-8")

            with (
                mock.patch.object(pf, "collect_git_state", return_value=fake_git),
                mock.patch.object(
                    pf,
                    "probe_binary_provenance",
                    side_effect=pf.BenchTerminatedError("received SIGTERM"),
                ),
                mock.patch.object(pf, "resolve_cargo_bin") as mock_cargo,
            ):
                rc = pf.main(
                    [
                        "--cargo-target-dir",
                        str(target_dir),
                        "--runs",
                        "1",
                        "--output-dir",
                        str(out),
                    ]
                )
            # SIGTERM must propagate cleanly without starting a cargo rebuild!
            mock_cargo.assert_not_called()
            self.assertEqual(rc, pf.EXIT_CRITICAL)
            rep = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["status"], "CRITICAL_BENCH_FAILURE")
            self.assertEqual(rep["error_summary"]["error_category"], "BenchTerminatedError")

    def test_collect_host_info_exception_persists_critical_bench_failure(self) -> None:
        fake_git = pf.GitState(full_sha="d" * 40, short_sha="ddddddd", dirty=False)
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            with (
                mock.patch.object(pf, "collect_git_state", return_value=fake_git),
                mock.patch.object(
                    pf, "collect_host_info", side_effect=OSError("procfs unavailable")
                ),
            ):
                rc = pf.main(["--runs", "1", "--output-dir", str(out)])
            self.assertEqual(rc, pf.EXIT_CRITICAL)
            rep = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["status"], "CRITICAL_BENCH_FAILURE")
            self.assertEqual(rep["error_summary"]["stage"], "host_probe")
            self.assertEqual(rep["error_summary"]["error_category"], "OSError")
            self.assertTrue((out / "latest_report.md").exists())

    def test_telegram_failure_alert_contains_zero_child_process_or_exception_text(
        self,
    ) -> None:
        child_leak = "SENSITIVE_CHILD_STDERR_LINE_XYZ_98765"
        report = {
            "status": "CRITICAL_BENCH_FAILURE",
            "ok": False,
            "git_sha": "e3515fa",
            "git_dirty": False,
            "runs": 5,
            "scale": 1,
            "host": {"hostname": "hermes"},
            "error": f"SubprocessFailedError: {child_leak}",
            "error_summary": {
                "stage": "cargo_build",
                "error_category": "SubprocessFailedError",
                "return_code": 101,
                "report_path": "/tmp/out/latest_report.json",
            },
            "modes": {},
            "warnings": [],
            "speedrunner_table": [],
        }
        msg = pf.format_telegram_alert(report)
        self.assertLessEqual(len(msg), 3800)
        self.assertNotIn(child_leak, msg)
        self.assertIn("stage=cargo_build", msg)
        self.assertIn("category=SubprocessFailedError", msg)
        self.assertIn("rc=101", msg)
        self.assertIn("/tmp/out/latest_report.json", msg)

        # Expanded linear-time scrub_secrets: ReDoS-safe (<30ms total across adversarial 65KB
        # URI & identifier inputs), lowercase/quoted/hyphenated [:|=] assignments, JSON secret
        # fields, arbitrary URI schemes (including redis://:pass@host), and GitHub PATs
        t0 = time.monotonic()
        adv_uri = ("a" * 65_000) + " https://user:pw@example.com"
        adv_tok = ("TOKEN_ " * 8_000) + "MY_TOKEN=top_secret_val"
        synthetic_gh_classic = "_".join(
            ["ghp", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"]
        )
        synthetic_gh_pat = "_".join(
            ["github", "pat", "11ABCDEFGH", "0123456789abcdefghij"]
        )
        dirty_str = (
            'client_secret="foo bar baz" '
            "password: s1 token: s2 api-key=s3 x-api-key: s4 "
            "redis://:s5@cache.internal:6379/0 "
            '{"access_token": "tok999", "bot_token": "bot888"} '
            "postgres://admin:pgpass123@db.internal:5432/app "
            "ssh://deploy@host.example.com/repo "
            f"{synthetic_gh_classic} "
            f"{synthetic_gh_pat}"
        )
        scrubbed_uri = pf.scrub_secrets(adv_uri)
        scrubbed_tok = pf.scrub_secrets(adv_tok)
        scrubbed = pf.scrub_secrets(dirty_str)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        self.assertLess(
            elapsed_ms, 30.0, f"scrub_secrets took {elapsed_ms:.1f}ms (ReDoS risk!)"
        )
        self.assertNotIn("user:pw@", scrubbed_uri)
        self.assertIn("[REDACTED]", scrubbed_tok)
        self.assertNotIn("top_secret_val", scrubbed_tok)
        for leaked in (
            "foo bar baz",
            "s1",
            "s2",
            "s3",
            "s4",
            "s5",
            "tok999",
            "bot888",
            "pgpass123",
            "deploy@",
            synthetic_gh_classic,
            synthetic_gh_pat,
        ):
            self.assertNotIn(leaked, scrubbed)

        # probe_perf_capabilities scrubs secrets in fallback_reason for both JSON & Markdown
        with (
            mock.patch.object(pf.shutil, "which", return_value="/usr/bin/perf"),
            mock.patch.object(
                pf,
                "run_process_with_rusage",
                return_value=(1, "", "perf failed API_KEY=super_secret_key_99", {}),
            ),
        ):
            caps = pf.probe_perf_capabilities()
        self.assertIsNotNone(caps.fallback_reason)
        self.assertNotIn("super_secret_key_99", caps.fallback_reason or "")
        md = pf.render_markdown_report(
            {
                "status": "PASS",
                "ok": True,
                "as_of": "2027-01-01T00:00:00Z",
                "git_sha": "afcd04d",
                "runs": 1,
                "scale": 1,
                "host": {"hostname": "hermes"},
                "pmc_status": pf.dataclasses.asdict(caps),
                "modes": {
                    "mainnet_rippled_modern": make_synthetic_mode(
                        "mainnet_rippled_modern",
                        is_subsecond=False,
                        ns_per_op=10_000.0,
                        p99_us=5_000.0,
                        state_digest="11" * 32,
                    )
                },
                "warnings": [],
                "regressions": [],
                "parity_divergences": [],
                "speedrunner_table": [],
            }
        )
        self.assertNotIn("super_secret_key_99", md)

    def test_sigterm_remains_ignored_during_failure_report_persistence(self) -> None:
        fake_git = pf.GitState(full_sha="d" * 40, short_sha="ddddddd", dirty=False)
        observed_handlers: list[object] = []
        orig_persist = pf.persist_reports_and_history

        def spy_persist(*args: object, **kwargs: object) -> tuple[Path, Path]:
            observed_handlers.append(signal.getsignal(signal.SIGTERM))
            return orig_persist(*args, **kwargs)  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            with (
                mock.patch.object(pf, "collect_git_state", return_value=fake_git),
                mock.patch.object(
                    pf, "collect_host_info", side_effect=OSError("boom")
                ),
                mock.patch.object(
                    pf, "persist_reports_and_history", side_effect=spy_persist
                ),
            ):
                rc = pf.main(["--runs", "1", "--output-dir", str(out)])
            self.assertEqual(rc, pf.EXIT_CRITICAL)
            self.assertEqual(observed_handlers, [signal.SIG_IGN])

    def test_sync_origin_main_cleans_dirty_tree_preserves_exact_deadline_and_fails_closed_if_child_crashes(
        self,
    ) -> None:
        calls: list[list[str]] = []

        def fake_git(cmd: list[str], **_kwargs: object) -> tuple[int, str, str, dict]:
            calls.append(cmd)
            if "rev-parse" in cmd:
                sha = ("1" * 40) if sum("rev-parse" in c for c in calls) == 1 else ("2" * 40)
                return (0, sha + "\n", "", {})
            if "status" in cmd and sum("status" in c for c in calls) == 1:
                return (0, " M dirty.txt\n", "", {})
            return (0, "", "", {})

        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            report_path = out / "latest_report.json"

            # 1. Happy path: child writes fresh report matching post_sha; verify exact remaining
            #    wall budget (< 30s) is passed without inflation to 30s!
            observed_timeouts: list[float | None] = []

            class FakeChildOkProc:
                returncode = 0

                def wait(self, timeout: float | None = None) -> int:
                    observed_timeouts.append(timeout)
                    report_path.write_text(
                        json.dumps(
                            {
                                "ok": True,
                                "status": "PASS",
                                "git_sha": "2222222",
                                "git_full_sha": "2" * 40,
                            }
                        ),
                        encoding="utf-8",
                    )
                    return 0

                def terminate(self) -> None:
                    pass

                def kill(self) -> None:
                    pass

            # 1000.0 (deadline init -> 1035.0), 8 git calls inside sync_origin_main at 1005.0,
            # then 1018.0 when computing rem_wall (= 17s < 30s, never inflated to 30s!)
            mono_seq = iter([1000.0] + [1005.0] * 8 + [1018.0, 1018.0])
            with (
                mock.patch.object(pf.time, "monotonic", side_effect=lambda: next(mono_seq, 1018.0)),
                mock.patch.object(pf, "run_process_with_rusage", side_effect=fake_git),
                mock.patch.object(
                    pf.subprocess, "Popen", return_value=FakeChildOkProc()
                ) as mock_reexec,
                mock.patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("PERF_FACTORY_REEXECED", None)
                rc = pf.main(
                    [
                        "--sync-origin-main",
                        "--max-wall-seconds",
                        "35",
                        "--runs",
                        "1",
                        "--output-dir",
                        str(out),
                    ]
                )
            self.assertEqual(rc, 0)
            reexec_cmd = mock_reexec.call_args[0][0]
            self.assertNotIn("--sync-origin-main", reexec_cmd)
            wall_idx = reexec_cmd.index("--max-wall-seconds")
            passed_wall = int(reexec_cmd[wall_idx + 1])
            self.assertLess(passed_wall, 30)
            self.assertGreaterEqual(passed_wall, 5)
            self.assertEqual(observed_timeouts, [passed_wall])
            self.assertEqual(
                mock_reexec.call_args[1]["env"].get("PERF_FACTORY_REEXECED"), "1"
            )

            # 2. Fail-closed path: child crashes (exit 1) without writing report -> parent persists
            #    CRITICAL_BENCH_FAILURE and exits 3!
            calls.clear()
            report_path.unlink(missing_ok=True)

            class FakeChildCrashProc:
                returncode = 1

                def wait(self, timeout: float | None = None) -> int:
                    return 1

                def terminate(self) -> None:
                    pass

                def kill(self) -> None:
                    pass

            with (
                mock.patch.object(pf, "run_process_with_rusage", side_effect=fake_git),
                mock.patch.object(
                    pf.subprocess,
                    "Popen",
                    return_value=FakeChildCrashProc(),
                ),
                mock.patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("PERF_FACTORY_REEXECED", None)
                rc_crash = pf.main(
                    [
                        "--sync-origin-main",
                        "--runs",
                        "1",
                        "--output-dir",
                        str(out),
                    ]
                )
            self.assertEqual(rc_crash, pf.EXIT_CRITICAL)
            rep_crash = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(rep_crash["status"], "CRITICAL_BENCH_FAILURE")
            self.assertEqual(rep_crash["error_summary"]["return_code"], 1)

    def test_test_suite_contains_no_literal_github_token_patterns(self) -> None:
        src = Path(__file__).read_text(encoding="utf-8")
        match = pf.GITHUB_TOKEN_RE.search(src)
        self.assertIsNone(
            match,
            f"Test file must not contain literal GitHub token patterns (matched {match.group(0)[:8] if match else ''})",
        )

    def test_reexec_timeout_and_sigterm_forward_graceful_shutdown(self) -> None:
        pre_sha = "1" * 40
        post_sha = "2" * 40

        # 1. Hung re-exec child: times out at rem_wall, receives SIGTERM before SIGKILL,
        #    and parent persists CRITICAL_BENCH_FAILURE (exit 3).
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            events: list[tuple[str, object]] = []
            killed = False

            class HungFakeProc:
                returncode: int | None = None

                def wait(self, timeout: float | None = None) -> int:
                    events.append(("wait", timeout))
                    if not killed:
                        raise subprocess.TimeoutExpired(cmd=["python3"], timeout=timeout or 0)
                    self.returncode = -signal.SIGKILL
                    return self.returncode

                def terminate(self) -> None:
                    events.append(("terminate", None))

                def kill(self) -> None:
                    nonlocal killed
                    killed = True
                    events.append(("kill", None))

            # deadline = 1000.0 + 35 = 1035.0; rem_wall = floor(1035.0 - 1018.0) = 17
            mono_seq = iter([1000.0, 1018.0, 1018.0])
            with (
                mock.patch.object(
                    pf.time, "monotonic", side_effect=lambda: next(mono_seq, 1018.0)
                ),
                mock.patch.object(
                    pf, "sync_origin_main", return_value=(pre_sha, False, post_sha)
                ),
                mock.patch.object(
                    pf.subprocess, "Popen", return_value=HungFakeProc()
                ) as mock_popen,
                mock.patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("PERF_FACTORY_REEXECED", None)
                rc = pf.main(
                    [
                        "--sync-origin-main",
                        "--max-wall-seconds",
                        "35",
                        "--runs",
                        "1",
                        "--output-dir",
                        str(out),
                    ]
                )

            mock_popen.assert_called_once()
            self.assertEqual(rc, pf.EXIT_CRITICAL)
            self.assertEqual(events[0], ("wait", 17))
            event_names = [name for name, _ in events]
            self.assertIn("terminate", event_names)
            self.assertIn("kill", event_names)
            self.assertLess(event_names.index("terminate"), event_names.index("kill"))
            rep = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["status"], "CRITICAL_BENCH_FAILURE")
            self.assertEqual(rep["error_summary"]["error_category"], "TimeoutError")
            self.assertEqual(rep["error_summary"]["stage"], "deadline")

        # 2. SIGTERM delivered during re-exec: forwards SIGTERM via terminate() rather
        #    than immediately calling kill(); persists CRITICAL_BENCH_FAILURE when child
        #    did not write a fresh report.
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            events2: list[tuple[str, object]] = []
            wait_calls = 0

            class SigtermGracefulProc:
                returncode: int | None = None

                def wait(self, timeout: float | None = None) -> int:
                    nonlocal wait_calls
                    wait_calls += 1
                    events2.append(("wait", timeout))
                    if wait_calls == 1:
                        raise pf.BenchTerminatedError("received SIGTERM during stage 'git_sync'")
                    self.returncode = pf.EXIT_CRITICAL
                    return self.returncode

                def terminate(self) -> None:
                    events2.append(("terminate", None))

                def kill(self) -> None:
                    events2.append(("kill", None))

            with (
                mock.patch.object(
                    pf, "sync_origin_main", return_value=(pre_sha, False, post_sha)
                ),
                mock.patch.object(
                    pf.subprocess, "Popen", return_value=SigtermGracefulProc()
                ) as mock_popen2,
                mock.patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("PERF_FACTORY_REEXECED", None)
                rc2 = pf.main(
                    [
                        "--sync-origin-main",
                        "--max-wall-seconds",
                        "60",
                        "--runs",
                        "1",
                        "--output-dir",
                        str(out),
                    ]
                )

            mock_popen2.assert_called_once()
            self.assertEqual(rc2, pf.EXIT_CRITICAL)
            event_names2 = [name for name, _ in events2]
            self.assertEqual(event_names2, ["wait", "terminate", "wait"])
            self.assertNotIn("kill", event_names2)
            rep2 = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep2["status"], "CRITICAL_BENCH_FAILURE")
            self.assertEqual(rep2["error_summary"]["error_category"], "BenchTerminatedError")

        # 3. SIGTERM delivered during re-exec when child cleanly persists its own
        #    CRITICAL_BENCH_FAILURE report: parent forwards SIGTERM, does not SIGKILL,
        #    and does not overwrite child's report or duplicate alerts.
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            report_path = out / "latest_report.json"
            events3: list[tuple[str, object]] = []
            wait_calls3 = 0

            class SigtermChildPersistsProc:
                returncode: int | None = None

                def wait(self, timeout: float | None = None) -> int:
                    nonlocal wait_calls3
                    wait_calls3 += 1
                    events3.append(("wait", timeout))
                    if wait_calls3 == 1:
                        raise pf.BenchTerminatedError("received SIGTERM during stage 'git_sync'")
                    report_path.write_text(
                        json.dumps(
                            {
                                "status": "CRITICAL_BENCH_FAILURE",
                                "ok": False,
                                "origin": "child_graceful_shutdown",
                            }
                        ),
                        encoding="utf-8",
                    )
                    self.returncode = pf.EXIT_CRITICAL
                    return self.returncode

                def terminate(self) -> None:
                    events3.append(("terminate", None))

                def kill(self) -> None:
                    events3.append(("kill", None))

            with (
                mock.patch.object(
                    pf, "sync_origin_main", return_value=(pre_sha, False, post_sha)
                ),
                mock.patch.object(
                    pf.subprocess, "Popen", return_value=SigtermChildPersistsProc()
                ),
                mock.patch.object(pf, "persist_reports_and_history") as mock_persist,
                mock.patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("PERF_FACTORY_REEXECED", None)
                rc3 = pf.main(
                    [
                        "--sync-origin-main",
                        "--max-wall-seconds",
                        "60",
                        "--runs",
                        "1",
                        "--output-dir",
                        str(out),
                    ]
                )

            self.assertEqual(rc3, pf.EXIT_CRITICAL)
            self.assertEqual([name for name, _ in events3], ["wait", "terminate", "wait"])
            mock_persist.assert_not_called()
            rep3 = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(rep3["origin"], "child_graceful_shutdown")

    def test_reexec_freshness_detects_atomic_replace_with_same_mtime_ns(self) -> None:
        pre_sha = "1" * 40
        post_sha = "2" * 40
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            report_path = out / "latest_report.json"
            report_path.write_text(
                json.dumps({"ok": True, "status": "PASS", "git_full_sha": pre_sha}),
                encoding="utf-8",
            )
            orig_st = report_path.stat()

            class SameMtimeNewInodeProc:
                returncode: int | None = None

                def wait(self, timeout: float | None = None) -> int:
                    tmp_rep = out / "latest_report.json.tmp"
                    tmp_rep.write_text(
                        json.dumps(
                            {
                                "ok": True,
                                "status": "PASS",
                                "git_sha": post_sha[:7],
                                "git_full_sha": post_sha,
                            }
                        ),
                        encoding="utf-8",
                    )
                    os.utime(tmp_rep, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
                    os.replace(tmp_rep, report_path)
                    self.returncode = 0
                    return 0

                def terminate(self) -> None:
                    pass

                def kill(self) -> None:
                    pass

            with (
                mock.patch.object(
                    pf, "sync_origin_main", return_value=(pre_sha, False, post_sha)
                ),
                mock.patch.object(
                    pf.subprocess, "Popen", return_value=SameMtimeNewInodeProc()
                ) as mock_popen,
                mock.patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("PERF_FACTORY_REEXECED", None)
                rc = pf.main(
                    [
                        "--sync-origin-main",
                        "--max-wall-seconds",
                        "60",
                        "--runs",
                        "1",
                        "--output-dir",
                        str(out),
                    ]
                )

            mock_popen.assert_called_once()
            self.assertEqual(rc, pf.EXIT_OK)

    @staticmethod
    def _is_pid_dead(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        stat_path = Path(f"/proc/{pid}/stat")
        try:
            stat_text = stat_path.read_text(encoding="utf-8")
            rparen = stat_text.rfind(")")
            if rparen != -1:
                fields = stat_text[rparen + 2 :].split()
                if fields and fields[0] == "Z":
                    return True
        except OSError:
            return True
        return False

    def _wait_for_pid_file(self, pid_file: Path, timeout: float = 5.0) -> int:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if pid_file.exists():
                raw = pid_file.read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    return int(raw)
            time.sleep(0.02)
        self.fail(f"Timed out waiting for PID file {pid_file}")

    def _wait_for_pid_dead(self, pid: int, timeout: float = 3.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._is_pid_dead(pid):
                return True
            time.sleep(0.02)
        return self._is_pid_dead(pid)

    def test_handle_sigterm_immediately_disarms_sigterm_to_sig_ign(self) -> None:
        fake_git = pf.GitState(full_sha="f" * 40, short_sha="fffffff", dirty=False)
        observed_handler_on_raise: list[object] = []

        def trigger_sigterm_and_inspect(*_args: object, **_kwargs: object) -> dict:
            try:
                os.kill(os.getpid(), signal.SIGTERM)
            except pf.BenchTerminatedError:
                observed_handler_on_raise.append(signal.getsignal(signal.SIGTERM))
                raise
            raise AssertionError("SIGTERM did not raise BenchTerminatedError")

        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            with (
                mock.patch.object(pf, "collect_git_state", return_value=fake_git),
                mock.patch.object(
                    pf, "collect_host_info", side_effect=trigger_sigterm_and_inspect
                ),
            ):
                rc = pf.main(["--runs", "1", "--output-dir", str(out)])

            self.assertEqual(rc, pf.EXIT_CRITICAL)
            self.assertEqual(
                observed_handler_on_raise,
                [signal.SIG_IGN],
                "_handle_sigterm must disarm SIGTERM to SIG_IGN before raising",
            )
            rep = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["status"], "CRITICAL_BENCH_FAILURE")
            self.assertEqual(
                rep["error_summary"]["error_category"], "BenchTerminatedError"
            )

    def test_reexec_spawns_new_session_and_sigkill_fallback_kills_process_group(
        self,
    ) -> None:
        pre_sha = "1" * 40
        post_sha = "2" * 40
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            report_path = out / "latest_report.json"

            class FakeOkProc:
                returncode = 0

                def wait(self, timeout: float | None = None) -> int:
                    report_path.write_text(
                        json.dumps(
                            {
                                "ok": True,
                                "status": "PASS",
                                "git_sha": post_sha[:7],
                                "git_full_sha": post_sha,
                            }
                        ),
                        encoding="utf-8",
                    )
                    return 0

                def terminate(self) -> None:
                    pass

                def kill(self) -> None:
                    pass

            with (
                mock.patch.object(
                    pf, "sync_origin_main", return_value=(pre_sha, False, post_sha)
                ),
                mock.patch.object(
                    pf.subprocess, "Popen", return_value=FakeOkProc()
                ) as mock_popen,
                mock.patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("PERF_FACTORY_REEXECED", None)
                rc = pf.main(
                    [
                        "--sync-origin-main",
                        "--max-wall-seconds",
                        "60",
                        "--runs",
                        "1",
                        "--output-dir",
                        str(out),
                    ]
                )
            self.assertEqual(rc, pf.EXIT_OK)
            self.assertTrue(
                mock_popen.call_args[1].get("start_new_session"),
                "re-exec child must be spawned with start_new_session=True",
            )

            # Verify _terminate_reexec_child falls back to kill_process_group on SIGKILL
            gc_pid_file = out / "gc.pid"
            stubborn_script = (
                "import pathlib, signal, subprocess, sys, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                f"pathlib.Path({str(gc_pid_file)!r}).write_text(str(gc.pid), encoding='utf-8')\n"
                "time.sleep(60)\n"
            )
            proc = subprocess.Popen(
                [sys.executable, "-c", stubborn_script],
                start_new_session=True,
            )
            gc_pid: int | None = None
            try:
                gc_pid = self._wait_for_pid_file(gc_pid_file)
                self.assertFalse(self._is_pid_dead(gc_pid))
                pf._terminate_reexec_child(proc, grace_seconds=0.1)
                self.assertTrue(
                    self._wait_for_pid_dead(gc_pid),
                    "SIGKILL fallback in _terminate_reexec_child must kill child process group",
                )
            finally:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                if gc_pid is not None:
                    try:
                        os.kill(gc_pid, signal.SIGKILL)
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=2)
                except subprocess.SubprocessError:
                    pass

    def test_double_sigterm_during_unwinding_terminates_grandchild_and_persists_report(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            gc_pid_file = out / "grandchild.pid"
            grandchild_script = (
                "import pathlib, time, os\n"
                f"pathlib.Path({str(gc_pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
                "time.sleep(60)\n"
            )
            child_script = (
                "import os, signal, sys\n"
                "from unittest import mock\n"
                f"sys.path.insert(0, {str(SCRIPT_DIR)!r})\n"
                "import run_perf_factory as pf\n"
                "orig_kill_pg = pf.kill_process_group\n"
                "injected = {'done': False}\n"
                "def spy_kill_pg(proc):\n"
                "    if not injected['done']:\n"
                "        injected['done'] = True\n"
                "        os.kill(os.getpid(), signal.SIGTERM)\n"
                "    return orig_kill_pg(proc)\n"
                "def run_grandchild_in_stage(*_args, **_kwargs):\n"
                f"    pf.run_process_with_rusage([sys.executable, '-c', {grandchild_script!r}], timeout=60)\n"
                "    return {}\n"
                "fake_git = pf.GitState(full_sha='a' * 40, short_sha='aaaaaaa', dirty=False)\n"
                "with (\n"
                "    mock.patch.object(pf, 'collect_git_state', return_value=fake_git),\n"
                "    mock.patch.object(pf, 'collect_host_info', side_effect=run_grandchild_in_stage),\n"
                "    mock.patch.object(pf, 'kill_process_group', side_effect=spy_kill_pg),\n"
                "):\n"
                f"    sys.exit(pf.main(['--runs', '1', '--output-dir', {str(out)!r}]))\n"
            )
            child = subprocess.Popen(
                [sys.executable, "-c", child_script],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            gc_pid: int | None = None
            try:
                gc_pid = self._wait_for_pid_file(gc_pid_file)
                self.assertFalse(self._is_pid_dead(gc_pid))
                # Send two consecutive SIGTERM signals (and spy_kill_pg injects another
                # SIGTERM right as run_process_with_rusage unwinds into kill_process_group).
                child.send_signal(signal.SIGTERM)
                child.send_signal(signal.SIGTERM)
                stdout, stderr = child.communicate(timeout=10)
                self.assertEqual(
                    child.returncode,
                    pf.EXIT_CRITICAL,
                    f"expected EXIT_CRITICAL, got {child.returncode}; stdout={stdout!r} stderr={stderr!r}",
                )
                self.assertTrue(
                    self._wait_for_pid_dead(gc_pid),
                    f"start_new_session grandchild pid={gc_pid} was orphaned on double SIGTERM",
                )
                report_path = out / "latest_report.json"
                self.assertTrue(report_path.exists(), "latest_report.json was not persisted")
                rep = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(rep["status"], "CRITICAL_BENCH_FAILURE")
                self.assertEqual(
                    rep["error_summary"]["error_category"], "BenchTerminatedError"
                )
            finally:
                if child.poll() is None:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except OSError:
                        pass
                    try:
                        child.wait(timeout=2)
                    except subprocess.SubprocessError:
                        pass
                if child.stdout is not None:
                    child.stdout.close()
                if child.stderr is not None:
                    child.stderr.close()
                if gc_pid is not None:
                    try:
                        os.killpg(gc_pid, signal.SIGKILL)
                    except OSError:
                        try:
                            os.kill(gc_pid, signal.SIGKILL)
                        except OSError:
                            pass

    def test_unreadable_env_file_does_not_crash_credential_loader(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            env_dir = Path(tmpdir) / "not_a_file"
            env_dir.mkdir()
            # Reading a directory raises IsADirectoryError (subclass of OSError)
            tok, chat_id, diag = pf.load_telegram_credentials(env_dir)
            self.assertIsNone(tok)
            self.assertIsNone(chat_id)
            self.assertIsNotNone(diag["env_read_error"])

    def test_fault_injection_and_vm_advisory_never_append_to_history(self) -> None:
        fake_git = pf.GitState(full_sha="e" * 40, short_sha="eeeeeee", dirty=False)
        fake_caps = pf.PerfCapabilities(
            perf_path=None,
            perf_runnable=False,
            hw_pmc_available=False,
            sw_pmc_available=False,
            perf_event_paranoid=4,
            kptr_restrict=1,
            fallback_reason="no perf",
        )
        base_mode = make_synthetic_mode(
            "mainnet_rippled_modern",
            is_subsecond=False,
            ns_per_op=10_000.0,
            p99_us=5_000.0,
            state_digest="11" * 32,
            instructions_per_op=None,
        )
        slow_mode = make_synthetic_mode(
            "mainnet_rippled_modern",
            is_subsecond=False,
            ns_per_op=13_000.0,  # +30% -> VM_LATENCY_ADVISORY (< 50% severe cap)
            p99_us=5_100.0,
            state_digest="11" * 32,
            instructions_per_op=None,
        )
        slow_payload = {
            "schema_version": 2,
            "build_git_sha": "e" * 40,
            "build_git_dirty": False,
            "rayon_threads": 4,
            "modes": {"mainnet_rippled_modern": slow_mode},
            "isolation": None,
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            hist = out / "history.jsonl"
            seed_row = {
                "as_of": "2027-01-01T00:00:00Z",
                "git_sha": "eeeeeee",
                "git_dirty": False,
                "ok": True,
                "status": "PASS",
                "scale": 1,
                "runs": 1,
                "rayon_threads": 4,
                "modes": {"mainnet_rippled_modern": base_mode},
            }
            hist.write_text(json.dumps(seed_row) + "\n", encoding="utf-8")
            fake_bin = out / "fake-bench"
            fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")

            with (
                mock.patch.object(pf, "collect_git_state", return_value=fake_git),
                mock.patch.object(pf, "probe_perf_capabilities", return_value=fake_caps),
                mock.patch.object(
                    pf,
                    "ensure_bench_binary",
                    return_value=(
                        fake_bin,
                        {"build_git_sha": "e" * 40, "build_git_dirty": False, "rebuilt": False},
                    ),
                ),
                mock.patch.object(
                    pf,
                    "run_bench_invocation",
                    return_value=(slow_payload, {"task_clock_ms": 10.0}),
                ),
            ):
                # 1. VM_LATENCY_ADVISORY run must NOT append to history.jsonl
                rc_adv = pf.main(
                    ["--mode", "mainnet", "--runs", "1", "--warmup", "0", "--output-dir", str(out)]
                )
                self.assertEqual(rc_adv, pf.EXIT_OK)
                rep = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
                self.assertIn("VM_LATENCY_ADVISORY", {w["code"] for w in rep["warnings"]})
                self.assertEqual(len(hist.read_text(encoding="utf-8").splitlines()), 1)

                # 2. --inject-regression-us run must NEVER append to history.jsonl even without --no-history-append
                pf.main(
                    [
                        "--mode",
                        "mainnet",
                        "--runs",
                        "1",
                        "--warmup",
                        "0",
                        "--inject-regression-us",
                        "100",
                        "--output-dir",
                        str(out),
                    ]
                )
                self.assertEqual(len(hist.read_text(encoding="utf-8").splitlines()), 1)


class TestEndToEndPerfFactoryCLI(unittest.TestCase):
    def test_end_to_end_pass_regression_and_parity_flip(self) -> None:
        if not pf.DEFAULT_BENCH_BIN.exists():
            self.skipTest("perf-factory-bench release binary not yet built")

        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir)
            fake_env = out / "fake.env"
            fake_tok = "123456789:ABCDEF_dummy_token_for_dry_run_12345"
            fake_env.write_text(
                f"TELEGRAM_BOT_TOKEN={fake_tok}\nTELEGRAM_CHAT_ID=999999\n",
                encoding="utf-8",
            )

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
                ]
            )
            self.assertEqual(rc2, pf.EXIT_REGRESSION)
            rep2 = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep2["status"], "REGRESSION_DETECTED")
            # Fault-injected run must NOT have appended to history.jsonl!
            self.assertEqual(len(hist_path.read_text(encoding="utf-8").splitlines()), 1)

            rc3 = pf.main(
                [
                    "--runs",
                    "1",
                    "--warmup",
                    "0",
                    "--output-dir",
                    str(out),
                    "--inject-parity-flip",
                ]
            )
            self.assertEqual(rc3, pf.EXIT_CRITICAL)
            rep3 = json.loads((out / "latest_report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep3["status"], "CRITICAL_PARITY_DIVERGENCE")
            self.assertEqual(len(hist_path.read_text(encoding="utf-8").splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
