#!/usr/bin/env python3
"""Challenger Dual-Mode Performance Factory Orchestrator.

Runs deterministic median-of-N benchmarks across BOTH operating modes of
Challenger's unified binary:
  1. Mode A (`mainnet_rippled_modern`): traditional XRPL Mainnet parity
  2. Mode B (`alphanet_350ms`): sub-second 350ms high-TPS Alphanet mode
plus cross-mode sandwich isolation verification (`mainnet -> alphanet -> mainnet`)
proving zero unintended mode leakage.

Captures hardware/software `perf stat` counters (`instructions`, `cycles`,
`branches`, `branch-misses`, `task-clock`, `page-faults`) with graceful
kernel `wait4()` `rusage` fallback when PMCs are unavailable, optional
`--profile-stacks` folded stack capture (`MISSING_KERNEL_FRAMES` /
`MISSING_FRAME_POINTERS` checks), rolling `history.jsonl` regression &
parity-divergence detection, AI-native JSON (`latest_report.json`), Brendan
Gregg Speedrunner Ranked Table (`latest_report.md`), and safe Telegram alerts.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import platform
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCH_MANIFEST = REPO_ROOT / "bench" / "suite" / "Cargo.toml"
DEFAULT_BENCH_BIN = (
    REPO_ROOT / "bench" / "suite" / "target" / "release" / "perf-factory-bench"
)
DEFAULT_OUTPUT_DIR = Path.home() / ".local" / "share" / "challenger-perf-factory"
DEFAULT_ENV_FILE = Path.home() / ".hermes" / ".env"

PERF_STAT_EVENTS = (
    "instructions",
    "cycles",
    "branches",
    "branch-misses",
    "task-clock",
    "page-faults",
)

# Canonical Speedrunner optimization hints keyed by phase name.
PHASE_OPTIMIZATION_HINTS: dict[str, str] = {
    "tx_engine_payment_dex_amm": (
        "Reduce OpenView/STObject heap allocations per tx & optimize CLOB/AMM hot path"
    ),
    "high_tps_exec_shamap_commit": (
        "Optimize deferred-flush SHAMap diffing & Bonneville flat-state batch commit"
    ),
    "subsecond_350ms_consensus_rounds": (
        "Amortize Ed25519 proposal/validation verification & reduce per-round allocations"
    ),
    "consensus_rcpa_rippled_modern": (
        "Streamline UNL proposal verification & avalanche DisputedTx vote updates"
    ),
    "preverify_2ms_microbatch_cutover": (
        "Batch Ed25519 preverify & minimize wire frame / TxSet raw-buffer copies"
    ),
    "shamap_cow_merkle": (
        "Lower COW inner-node clone overhead & accelerate SHA-512Half Merkle hashing"
    ),
    "codec_roundtrip": (
        "Avoid intermediate Vec allocations in canonical binary serialize/deserialize"
    ),
}

EXIT_OK = 0
EXIT_REGRESSION = 2
EXIT_CRITICAL = 3


@dataclasses.dataclass(frozen=True)
class PerfCapabilities:
    perf_path: str | None
    perf_runnable: bool
    hw_pmc_available: bool
    sw_pmc_available: bool
    perf_event_paranoid: int | None
    kptr_restrict: int | None
    fallback_reason: str | None


def read_sysctl_int(path: str) -> int | None:
    try:
        return int(Path(path).read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def normalize_perf_event_name(raw_name: str) -> str:
    """Normalize Linux perf event names (including hybrid PMU names like cpu_core/instructions/)."""
    name = raw_name.strip()
    if not name:
        return ""
    # Strip hybrid PMU prefix/suffix e.g. `cpu_core/instructions/u` -> `instructions`
    if "/" in name:
        parts = [p for p in name.split("/") if p]
        if len(parts) >= 2:
            name = parts[1]
    # Strip modifier suffixes like `:u`, `:k`, `:uk`
    if ":" in name:
        name = name.split(":", 1)[0]
    mapping = {
        "instructions": "instructions",
        "cycles": "cycles",
        "cpu-cycles": "cycles",
        "branches": "branches",
        "branch-instructions": "branches",
        "branch-misses": "branch_misses",
        "task-clock": "task_clock_ms",
        "page-faults": "page_faults",
        "faults": "page_faults",
    }
    return mapping.get(name, name.replace("-", "_"))


def parse_perf_stat_csv(stderr_text: str) -> dict[str, float]:
    """Parse `perf stat -x,` CSV lines into normalized numeric counter totals."""
    counters: dict[str, float] = {}
    for raw_line in stderr_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        fields = [f.strip() for f in line.split(",")]
        if len(fields) < 3:
            continue
        val_str, unit, event_raw = fields[0], fields[1], fields[2]
        if not val_str or val_str.startswith("<"):
            # e.g. `<not supported>`, `<not counted>`
            continue
        try:
            val = float(val_str.replace(",", ""))
        except ValueError:
            continue
        key = normalize_perf_event_name(event_raw)
        if not key:
            continue
        # perf reports task-clock in msec when unit == 'msec' (default)
        if key == "task_clock_ms" and unit == "sec":
            val *= 1000.0
        counters[key] = counters.get(key, 0.0) + val
    return counters


def probe_perf_capabilities() -> PerfCapabilities:
    """Detect whether `perf stat` hardware/software PMCs are usable on this host."""
    perf_path = shutil.which("perf")
    paranoid = read_sysctl_int("/proc/sys/kernel/perf_event_paranoid")
    kptr = read_sysctl_int("/proc/sys/kernel/kptr_restrict")

    if not perf_path:
        return PerfCapabilities(
            perf_path=None,
            perf_runnable=False,
            hw_pmc_available=False,
            sw_pmc_available=False,
            perf_event_paranoid=paranoid,
            kptr_restrict=kptr,
            fallback_reason="perf binary not found in PATH",
        )

    probe_cmd = [
        perf_path,
        "stat",
        "-x,",
        "-e",
        ",".join(PERF_STAT_EVENTS),
        "--",
        "/bin/true",
    ]
    try:
        res = subprocess.run(
            probe_cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return PerfCapabilities(
            perf_path=perf_path,
            perf_runnable=False,
            hw_pmc_available=False,
            sw_pmc_available=False,
            perf_event_paranoid=paranoid,
            kptr_restrict=kptr,
            fallback_reason=f"perf probe failed: {exc}",
        )

    parsed = parse_perf_stat_csv(res.stderr)
    hw_ok = (
        res.returncode == 0
        and "instructions" in parsed
        and "cycles" in parsed
    )
    sw_ok = res.returncode == 0 and (
        "task_clock_ms" in parsed or "page_faults" in parsed
    )

    if hw_ok:
        return PerfCapabilities(
            perf_path=perf_path,
            perf_runnable=True,
            hw_pmc_available=True,
            sw_pmc_available=sw_ok,
            perf_event_paranoid=paranoid,
            kptr_restrict=kptr,
            fallback_reason=None,
        )

    first_err = ""
    for line in res.stderr.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("<"):
            first_err = stripped
            break
    reasons = []
    if res.returncode != 0:
        reasons.append(first_err or f"perf exited with status {res.returncode}")
    else:
        reasons.append("hardware PMC events returned <not supported>/<not counted>")
    if paranoid is not None and paranoid > 1:
        reasons.append(f"perf_event_paranoid={paranoid}")

    return PerfCapabilities(
        perf_path=perf_path,
        perf_runnable=(res.returncode == 0),
        hw_pmc_available=False,
        sw_pmc_available=sw_ok,
        perf_event_paranoid=paranoid,
        kptr_restrict=kptr,
        fallback_reason="; ".join(reasons),
    )


def run_process_with_rusage(
    cmd: list[str], *, timeout: int = 300
) -> tuple[int, str, str, dict[str, float]]:
    """Run a subprocess with timeout enforcement and collect child `wait4()` `rusage`."""
    timed_out = threading.Event()
    with (
        tempfile.TemporaryFile(mode="w+b") as out_f,
        tempfile.TemporaryFile(mode="w+b") as err_f,
    ):
        proc = subprocess.Popen(cmd, stdout=out_f, stderr=err_f)

        def _kill_on_timeout() -> None:
            timed_out.set()
            try:
                proc.kill()
            except OSError:
                pass

        timer = threading.Timer(timeout, _kill_on_timeout)
        timer.daemon = True
        timer.start()
        try:
            _, status, rusage = os.wait4(proc.pid, 0)
        except BaseException:
            timer.cancel()
            proc.kill()
            proc.wait()
            raise
        finally:
            timer.cancel()
        if os.WIFEXITED(status):
            rc = os.WEXITSTATUS(status)
        elif os.WIFSIGNALED(status):
            rc = -os.WTERMSIG(status)
        else:
            rc = 1
        # Mark Popen completed to avoid ResourceWarning on GC
        proc.returncode = rc
        if timed_out.is_set():
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)
        out_f.seek(0)
        err_f.seek(0)
        stdout = out_f.read().decode("utf-8", errors="replace")
        stderr = err_f.read().decode("utf-8", errors="replace")

    rusage_metrics = {
        "task_clock_ms": round((rusage.ru_utime + rusage.ru_stime) * 1000.0, 3),
        "user_time_ms": round(rusage.ru_utime * 1000.0, 3),
        "sys_time_ms": round(rusage.ru_stime * 1000.0, 3),
        "page_faults": float(rusage.ru_minflt + rusage.ru_majflt),
        "minor_page_faults": float(rusage.ru_minflt),
        "major_page_faults": float(rusage.ru_majflt),
        "context_switches": float(rusage.ru_nvcsw + rusage.ru_nivcsw),
        "max_rss_kb": float(rusage.ru_maxrss),
    }
    return rc, stdout, stderr, rusage_metrics


def run_bench_invocation(
    bench_bin: Path,
    mode: str,
    scale: int,
    threads: int | None,
    perf_caps: PerfCapabilities,
    *,
    inject_regression_us: int = 0,
    inject_parity_flip: bool = False,
) -> tuple[dict[str, Any], dict[str, float]]:
    """Run one `perf-factory-bench` invocation with `perf stat` or `rusage` fallback."""
    with tempfile.NamedTemporaryFile(
        prefix=f"pf_{mode}_", suffix=".json", delete=False
    ) as tmp:
        json_path = Path(tmp.name)

    try:
        base_cmd = [
            str(bench_bin),
            "--mode",
            mode,
            "--scale",
            str(scale),
            "--json",
            str(json_path),
            "--quiet",
        ]
        if threads is not None:
            base_cmd.extend(["--threads", str(threads)])
        if inject_regression_us > 0:
            base_cmd.extend(["--inject-regression-us", str(inject_regression_us)])
        if inject_parity_flip:
            base_cmd.append("--inject-parity-flip")

        use_perf = (
            perf_caps.perf_path is not None
            and (perf_caps.hw_pmc_available or perf_caps.sw_pmc_available)
        )
        if use_perf:
            assert perf_caps.perf_path is not None
            cmd = [
                perf_caps.perf_path,
                "stat",
                "-x,",
                "-e",
                ",".join(PERF_STAT_EVENTS),
                "--",
                *base_cmd,
            ]
        else:
            cmd = base_cmd

        rc, stdout, stderr, rusage_metrics = run_process_with_rusage(cmd)
        if rc != 0:
            raise RuntimeError(
                f"perf-factory-bench failed (mode={mode}, rc={rc}): "
                f"{stderr.strip() or stdout.strip()}"
            )

        payload = json.loads(json_path.read_text(encoding="utf-8"))
        counters = dict(rusage_metrics)
        if use_perf:
            perf_parsed = parse_perf_stat_csv(stderr)
            counters.update(perf_parsed)
        return payload, counters
    finally:
        try:
            json_path.unlink(missing_ok=True)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Folded Stack Capture & Diagnostic Analysis (`--profile-stacks`)
# ---------------------------------------------------------------------------

PERF_SCRIPT_FRAME_RE = re.compile(
    r"^\s+[0-9a-fA-F]+\s+(.+?)\s+\(([^)]*)\)\s*$"
)


def collapse_perf_script_stacks(script_text: str) -> dict[str, int]:
    """Collapse `perf script` text into Brendan Gregg folded stacks (`a;b;c -> count`)."""
    folded: dict[str, int] = {}
    current_comm: str | None = None
    current_frames: list[str] = []

    def flush() -> None:
        nonlocal current_comm, current_frames
        if current_comm is None:
            return
        frames_root_to_leaf = list(reversed(current_frames))
        stack_key = ";".join([current_comm, *frames_root_to_leaf])
        folded[stack_key] = folded.get(stack_key, 0) + 1
        current_comm = None
        current_frames = []

    for raw_line in script_text.splitlines():
        if not raw_line.strip():
            flush()
            continue
        if not raw_line[0].isspace():
            flush()
            tokens = raw_line.strip().split()
            current_comm = tokens[0] if tokens else "unknown"
            current_frames = []
            continue
        m = PERF_SCRIPT_FRAME_RE.match(raw_line)
        if m:
            sym = m.group(1).strip()
            dso = m.group(2).strip()
            # Drop `+0x...` offset for cleaner aggregation
            if "+0x" in sym:
                sym = sym.split("+0x", 1)[0]
            if dso == "[kernel.kallsyms]" or "vmlinux" in dso:
                sym = f"{sym}_[k]"
            current_frames.append(sym)
        else:
            parts = raw_line.strip().split()
            if len(parts) >= 2:
                current_frames.append(parts[1])

    flush()
    return folded


def analyze_folded_stacks(
    folded: dict[str, int],
    *,
    perf_event_paranoid: int | None,
    kptr_restrict: int | None,
) -> dict[str, Any]:
    """Inspect folded stacks for `MISSING_KERNEL_FRAMES` and `MISSING_FRAME_POINTERS`."""
    total_samples = sum(folded.values())
    warnings: list[dict[str, str]] = []

    if total_samples == 0:
        if kptr_restrict is not None and kptr_restrict > 0:
            warnings.append(
                {
                    "code": "MISSING_KERNEL_FRAMES",
                    "detail": f"kptr_restrict={kptr_restrict} hides kernel symbols",
                }
            )
        return {
            "total_samples": 0,
            "unique_stacks": 0,
            "avg_depth": 0.0,
            "shallow_ratio": 0.0,
            "unknown_frame_ratio": 0.0,
            "kernel_frame_samples": 0,
            "warnings": warnings,
            "top_stacks": [],
        }

    weighted_depth = 0
    shallow_samples = 0
    unknown_samples = 0
    kernel_samples = 0

    for stack, count in folded.items():
        frames = stack.split(";")
        # Exclude process comm at index 0 when measuring call depth
        call_frames = frames[1:]
        depth = len(call_frames)
        weighted_depth += depth * count
        if depth <= 2:
            shallow_samples += count
        if any(
            f == "[unknown]" or f.startswith("0x") or f == "unknown"
            for f in call_frames
        ):
            unknown_samples += count
        if any(f.endswith("_[k]") or "[kernel" in f for f in call_frames):
            kernel_samples += count

    avg_depth = round(weighted_depth / total_samples, 2)
    shallow_ratio = round(shallow_samples / total_samples, 4)
    unknown_ratio = round(unknown_samples / total_samples, 4)

    if kernel_samples == 0 or (kptr_restrict is not None and kptr_restrict > 0) or (
        perf_event_paranoid is not None and perf_event_paranoid > 1
    ):
        reasons = []
        if kernel_samples == 0:
            reasons.append("0 kernel frames observed in folded stacks")
        if kptr_restrict is not None and kptr_restrict > 0:
            reasons.append(f"kptr_restrict={kptr_restrict}")
        if perf_event_paranoid is not None and perf_event_paranoid > 1:
            reasons.append(f"perf_event_paranoid={perf_event_paranoid}")
        warnings.append(
            {
                "code": "MISSING_KERNEL_FRAMES",
                "detail": "; ".join(reasons),
            }
        )

    if shallow_ratio >= 0.30 or unknown_ratio >= 0.25:
        warnings.append(
            {
                "code": "MISSING_FRAME_POINTERS",
                "detail": (
                    f"shallow_ratio={shallow_ratio:.2%}, "
                    f"unknown_frame_ratio={unknown_ratio:.2%} "
                    "(rebuild with RUSTFLAGS='-C force-frame-pointers=yes')"
                ),
            }
        )

    top_stacks = [
        {"stack": s, "samples": c, "pct": round((c / total_samples) * 100.0, 2)}
        for s, c in sorted(folded.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    ]

    return {
        "total_samples": total_samples,
        "unique_stacks": len(folded),
        "avg_depth": avg_depth,
        "shallow_ratio": shallow_ratio,
        "unknown_frame_ratio": unknown_ratio,
        "kernel_frame_samples": kernel_samples,
        "warnings": warnings,
        "top_stacks": top_stacks,
    }


def capture_folded_stacks(
    bench_bin: Path,
    mode: str,
    scale: int,
    threads: int | None,
    output_dir: Path,
    perf_caps: PerfCapabilities,
) -> dict[str, Any]:
    """Capture 999 Hz folded stacks with `perf record` when permitted, else degrade cleanly."""
    if not perf_caps.perf_runnable or not perf_caps.perf_path:
        warns = [
            {
                "code": "STACK_PROFILE_UNAVAILABLE",
                "detail": perf_caps.fallback_reason or "perf unavailable on this host",
            }
        ]
        if (
            (perf_caps.kptr_restrict is not None and perf_caps.kptr_restrict > 0)
            or (
                perf_caps.perf_event_paranoid is not None
                and perf_caps.perf_event_paranoid > 1
            )
        ):
            warns.append(
                {
                    "code": "MISSING_KERNEL_FRAMES",
                    "detail": (
                        f"kptr_restrict={perf_caps.kptr_restrict}, "
                        f"perf_event_paranoid={perf_caps.perf_event_paranoid}"
                    ),
                }
            )
        return {
            "captured": False,
            "folded_path": None,
            "warnings": warns,
        }

    perf_data = output_dir / f"perf_{mode}.data"
    folded_path = output_dir / f"stacks_{mode}.folded"
    with tempfile.NamedTemporaryFile(
        prefix=f"pf_stack_{mode}_", suffix=".json", delete=False
    ) as tmp:
        json_tmp = Path(tmp.name)

    try:
        bench_cmd = [
            str(bench_bin),
            "--mode",
            mode,
            "--scale",
            str(scale),
            "--json",
            str(json_tmp),
            "--quiet",
        ]
        if threads is not None:
            bench_cmd.extend(["--threads", str(threads)])

        rec_cmd = [
            perf_caps.perf_path,
            "record",
            "-F",
            "999",
            "-g",
            "--call-graph",
            "fp",
            "-o",
            str(perf_data),
            "--",
            *bench_cmd,
        ]
        rec = subprocess.run(
            rec_cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180,
            check=False,
        )
        if rec.returncode != 0:
            return {
                "captured": False,
                "folded_path": None,
                "warnings": [
                    {
                        "code": "STACK_PROFILE_UNAVAILABLE",
                        "detail": rec.stderr.strip() or f"perf record rc={rec.returncode}",
                    }
                ],
            }

        scr = subprocess.run(
            [perf_caps.perf_path, "script", "-i", str(perf_data)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180,
            check=False,
        )
        if scr.returncode != 0:
            return {
                "captured": False,
                "folded_path": None,
                "warnings": [
                    {
                        "code": "STACK_PROFILE_UNAVAILABLE",
                        "detail": scr.stderr.strip() or f"perf script rc={scr.returncode}",
                    }
                ],
            }

        folded = collapse_perf_script_stacks(scr.stdout)
        folded_lines = [
            f"{stack} {count}"
            for stack, count in sorted(folded.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        folded_path.write_text("\n".join(folded_lines) + ("\n" if folded_lines else ""), encoding="utf-8")
        analysis = analyze_folded_stacks(
            folded,
            perf_event_paranoid=perf_caps.perf_event_paranoid,
            kptr_restrict=perf_caps.kptr_restrict,
        )
        analysis["captured"] = True
        analysis["folded_path"] = str(folded_path)
        return analysis
    finally:
        json_tmp.unlink(missing_ok=True)
        perf_data.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Aggregation, Rolling History Comparison & Speedrunner Table
# ---------------------------------------------------------------------------


def median_round(values: list[float], digits: int = 3) -> float:
    return round(float(statistics.median(values)), digits)


def pct_delta(current: float, baseline: float) -> float | None:
    if baseline <= 0.0:
        return None
    return round(((current - baseline) / baseline) * 100.0, 3)


def aggregate_mode_runs(
    mode_id: str,
    run_reports: list[dict[str, Any]],
    run_counters: list[dict[str, float]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Aggregate N runs of one mode using median statistics and verify digest invariance."""
    if not run_reports:
        raise ValueError(f"no runs collected for mode {mode_id}")

    digests = [r["state_digest"] for r in run_reports]
    unique_digests = sorted(set(digests))
    parity_issues: list[dict[str, Any]] = []

    if len(unique_digests) > 1:
        parity_issues.append(
            {
                "code": "CRITICAL_PARITY_DIVERGENCE",
                "mode_id": mode_id,
                "reason": "non_deterministic_state_digest_across_runs",
                "observed_digests": unique_digests,
            }
        )

    first = run_reports[0]
    if not all(r.get("parity_ok", True) for r in run_reports):
        parity_issues.append(
            {
                "code": "CRITICAL_PARITY_DIVERGENCE",
                "mode_id": mode_id,
                "reason": "pinned_state_digest_mismatch",
                "expected_digest": first.get("expected_state_digest"),
                "observed_digest": first["state_digest"],
            }
        )

    total_ops = int(first["total_ops"])
    tx_ops = int(first["tx_ops"])
    ns_per_op_samples = [float(r["ns_per_op"]) for r in run_reports]
    mean_ns = statistics.mean(ns_per_op_samples)
    stdev_ns = statistics.stdev(ns_per_op_samples) if len(ns_per_op_samples) > 1 else 0.0
    cv_pct = round((stdev_ns / mean_ns) * 100.0, 2) if mean_ns > 0 else 0.0

    # Aggregate sub-phases
    phase_names = sorted(first["phases"].keys())
    agg_phases: dict[str, Any] = {}
    for pname in phase_names:
        p_runs = [r["phases"][pname] for r in run_reports]
        p_digests = sorted(set(p["digest"] for p in p_runs))
        if len(p_digests) > 1:
            parity_issues.append(
                {
                    "code": "CRITICAL_PARITY_DIVERGENCE",
                    "mode_id": mode_id,
                    "phase": pname,
                    "reason": "non_deterministic_phase_digest_across_runs",
                    "observed_digests": p_digests,
                }
            )
        p_ops = int(p_runs[0]["ops"])
        p_alloc = int(round(statistics.median([float(p["alloc_bytes"]) for p in p_runs])))
        agg_phases[pname] = {
            "ops": p_ops,
            "batches": int(p_runs[0]["batches"]),
            "elapsed_ms": median_round([float(p["elapsed_ms"]) for p in p_runs]),
            "ns_per_op": median_round([float(p["ns_per_op"]) for p in p_runs]),
            "ops_per_sec": median_round([float(p["ops_per_sec"]) for p in p_runs]),
            "p50_us": median_round([float(p["p50_us"]) for p in p_runs]),
            "p99_us": median_round([float(p["p99_us"]) for p in p_runs]),
            "max_us": median_round([float(p["max_us"]) for p in p_runs]),
            "alloc_bytes": p_alloc,
            "alloc_count": int(round(statistics.median([float(p["alloc_count"]) for p in p_runs]))),
            "alloc_bytes_per_op": round(p_alloc / p_ops, 3) if p_ops > 0 else 0.0,
            "digest": p_runs[0]["digest"],
        }

    # Aggregate hardware & software counters
    all_counter_keys = sorted({k for c in run_counters for k in c.keys()})
    agg_counters: dict[str, float] = {}
    for k in all_counter_keys:
        vals = [c[k] for c in run_counters if k in c]
        if vals:
            agg_counters[k] = median_round(vals)

    derived: dict[str, float | None] = {
        "instructions_per_op": None,
        "instructions_per_tx": None,
        "cycles_per_op": None,
        "ipc": None,
        "branch_miss_pct": None,
    }
    if "instructions" in agg_counters and total_ops > 0:
        derived["instructions_per_op"] = round(agg_counters["instructions"] / total_ops, 3)
        if tx_ops > 0:
            derived["instructions_per_tx"] = round(agg_counters["instructions"] / tx_ops, 3)
    if "cycles" in agg_counters and total_ops > 0:
        derived["cycles_per_op"] = round(agg_counters["cycles"] / total_ops, 3)
        if "instructions" in agg_counters and agg_counters["cycles"] > 0:
            derived["ipc"] = round(agg_counters["instructions"] / agg_counters["cycles"], 4)
    if (
        "branches" in agg_counters
        and "branch_misses" in agg_counters
        and agg_counters["branches"] > 0
    ):
        derived["branch_miss_pct"] = round(
            (agg_counters["branch_misses"] / agg_counters["branches"]) * 100.0, 4
        )

    agg_mode = {
        "mode_id": mode_id,
        "is_subsecond": bool(first["is_subsecond"]),
        "runs": len(run_reports),
        "config_summary": first["config_summary"],
        "total_ops": total_ops,
        "tx_ops": tx_ops,
        "elapsed_ms": median_round([float(r["elapsed_ms"]) for r in run_reports]),
        "ns_per_op": median_round(ns_per_op_samples),
        "ns_per_op_min": round(min(ns_per_op_samples), 3),
        "ns_per_op_max": round(max(ns_per_op_samples), 3),
        "ns_per_op_cv_pct": cv_pct,
        "ns_per_tx": median_round([float(r["ns_per_tx"]) for r in run_reports]),
        "ops_per_sec": median_round([float(r["ops_per_sec"]) for r in run_reports]),
        "tx_per_sec": median_round([float(r["tx_per_sec"]) for r in run_reports]),
        "p50_us": median_round([float(r["p50_us"]) for r in run_reports]),
        "p99_us": median_round([float(r["p99_us"]) for r in run_reports]),
        "max_us": median_round([float(r["max_us"]) for r in run_reports]),
        "alloc_bytes": int(round(statistics.median([float(r["alloc_bytes"]) for r in run_reports]))),
        "alloc_count": int(round(statistics.median([float(r["alloc_count"]) for r in run_reports]))),
        "alloc_bytes_per_tx": median_round([float(r["alloc_bytes_per_tx"]) for r in run_reports]),
        "state_digest": first["state_digest"],
        "expected_state_digest": first.get("expected_state_digest"),
        "parity_ok": len(parity_issues) == 0,
        "counters": agg_counters,
        "derived_counters": derived,
        "phases": agg_phases,
        "baseline_comparison": None,
    }
    return agg_mode, parity_issues


def load_history(history_path: Path) -> list[dict[str, Any]]:
    if not history_path.exists():
        return []
    entries: list[dict[str, Any]] = []
    for line in history_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                entries.append(obj)
        except json.JSONDecodeError:
            continue
    return entries


def compare_against_history(
    modes: dict[str, dict[str, Any]],
    history: list[dict[str, Any]],
    *,
    scale: int,
    window: int,
    instructions_threshold_pct: float,
    latency_threshold_pct: float,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Compare each mode's medians & state_digest against clean rolling history."""
    regressions: list[dict[str, Any]] = []
    parity_divergences: list[dict[str, Any]] = []

    for mode_id, current in modes.items():
        clean_entries = [
            h
            for h in history
            if h.get("ok") is True
            and h.get("scale") == scale
            and isinstance(h.get("modes"), dict)
            and mode_id in h["modes"]
        ][-window:]

        if not clean_entries:
            current["baseline_comparison"] = {
                "baseline_samples": 0,
                "status": "NO_BASELINE",
            }
            continue

        base_modes = [h["modes"][mode_id] for h in clean_entries]
        last_clean_digest = base_modes[-1].get("state_digest")
        digest_matches_history = (
            last_clean_digest is None or current["state_digest"] == last_clean_digest
        )
        if not digest_matches_history:
            current["parity_ok"] = False
            parity_divergences.append(
                {
                    "code": "CRITICAL_PARITY_DIVERGENCE",
                    "mode_id": mode_id,
                    "reason": "state_digest_changed_vs_history",
                    "baseline_digest": last_clean_digest,
                    "observed_digest": current["state_digest"],
                }
            )

        base_ns_op = median_round([float(b["ns_per_op"]) for b in base_modes])
        base_p99 = median_round([float(b["p99_us"]) for b in base_modes])
        base_ops_sec = median_round([float(b["ops_per_sec"]) for b in base_modes])
        base_alloc_tx = median_round([float(b["alloc_bytes_per_tx"]) for b in base_modes])

        base_ins_vals = [
            float(b["derived_counters"]["instructions_per_op"])
            for b in base_modes
            if isinstance(b.get("derived_counters"), dict)
            and b["derived_counters"].get("instructions_per_op") is not None
        ]
        base_ins_op = median_round(base_ins_vals) if base_ins_vals else None
        curr_ins_op = current["derived_counters"].get("instructions_per_op")

        ns_delta = pct_delta(current["ns_per_op"], base_ns_op)
        p99_delta = pct_delta(current["p99_us"], base_p99)
        ins_delta = (
            pct_delta(curr_ins_op, base_ins_op)
            if curr_ins_op is not None and base_ins_op is not None
            else None
        )
        alloc_delta = pct_delta(current["alloc_bytes_per_tx"], base_alloc_tx)

        mode_regs: list[dict[str, Any]] = []
        if ins_delta is not None and ins_delta > instructions_threshold_pct:
            mode_regs.append(
                {
                    "code": "REGRESSION",
                    "mode_id": mode_id,
                    "metric": "instructions_per_op",
                    "current": curr_ins_op,
                    "baseline": base_ins_op,
                    "delta_pct": ins_delta,
                    "threshold_pct": instructions_threshold_pct,
                }
            )
        if ns_delta is not None and ns_delta > latency_threshold_pct:
            mode_regs.append(
                {
                    "code": "REGRESSION",
                    "mode_id": mode_id,
                    "metric": "ns_per_op",
                    "current": current["ns_per_op"],
                    "baseline": base_ns_op,
                    "delta_pct": ns_delta,
                    "threshold_pct": latency_threshold_pct,
                }
            )
        if p99_delta is not None and p99_delta > latency_threshold_pct:
            mode_regs.append(
                {
                    "code": "REGRESSION",
                    "mode_id": mode_id,
                    "metric": "p99_us",
                    "current": current["p99_us"],
                    "baseline": base_p99,
                    "delta_pct": p99_delta,
                    "threshold_pct": latency_threshold_pct,
                }
            )

        # Phase-level deltas for surgical root-cause attribution
        phase_deltas: dict[str, dict[str, float | None]] = {}
        for pname, pdata in current["phases"].items():
            bp_runs = [
                b["phases"][pname]
                for b in base_modes
                if isinstance(b.get("phases"), dict) and pname in b["phases"]
            ]
            if not bp_runs:
                continue
            bp_ns = median_round([float(p["ns_per_op"]) for p in bp_runs])
            bp_p99 = median_round([float(p["p99_us"]) for p in bp_runs])
            phase_deltas[pname] = {
                "baseline_ns_per_op": bp_ns,
                "delta_ns_per_op_pct": pct_delta(pdata["ns_per_op"], bp_ns),
                "baseline_p99_us": bp_p99,
                "delta_p99_us_pct": pct_delta(pdata["p99_us"], bp_p99),
            }

        regressions.extend(mode_regs)
        current["baseline_comparison"] = {
            "baseline_samples": len(clean_entries),
            "baseline_ns_per_op": base_ns_op,
            "delta_ns_per_op_pct": ns_delta,
            "baseline_ops_per_sec": base_ops_sec,
            "baseline_p99_us": base_p99,
            "delta_p99_us_pct": p99_delta,
            "baseline_instructions_per_op": base_ins_op,
            "delta_instructions_per_op_pct": ins_delta,
            "baseline_alloc_bytes_per_tx": base_alloc_tx,
            "delta_alloc_bytes_per_tx_pct": alloc_delta,
            "digest_matches_history": digest_matches_history,
            "phase_deltas": phase_deltas,
            "status": (
                "CRITICAL_PARITY_DIVERGENCE"
                if not digest_matches_history
                else ("REGRESSION" if mode_regs else "PASS")
            ),
        }

    return regressions, parity_divergences


def build_speedrunner_table(modes: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Build Brendan Gregg Speedrunner Ranked Optimization Table across all phases."""
    rows: list[dict[str, Any]] = []
    total_wall_ms = sum(
        float(p["elapsed_ms"])
        for m in modes.values()
        for p in m["phases"].values()
    )

    for mode_id, mdata in modes.items():
        mode_wall_ms = sum(float(p["elapsed_ms"]) for p in mdata["phases"].values())
        phase_deltas = (
            (mdata.get("baseline_comparison") or {}).get("phase_deltas") or {}
        )
        for pname, pdata in mdata["phases"].items():
            elapsed_ms = float(pdata["elapsed_ms"])
            delta_ns = (phase_deltas.get(pname) or {}).get("delta_ns_per_op_pct")
            rows.append(
                {
                    "mode_id": mode_id,
                    "phase": pname,
                    "elapsed_ms": elapsed_ms,
                    "mode_share_pct": (
                        round((elapsed_ms / mode_wall_ms) * 100.0, 2)
                        if mode_wall_ms > 0
                        else 0.0
                    ),
                    "global_share_pct": (
                        round((elapsed_ms / total_wall_ms) * 100.0, 2)
                        if total_wall_ms > 0
                        else 0.0
                    ),
                    "ops": int(pdata["ops"]),
                    "ns_per_op": float(pdata["ns_per_op"]),
                    "ops_per_sec": float(pdata["ops_per_sec"]),
                    "p50_us": float(pdata["p50_us"]),
                    "p99_us": float(pdata["p99_us"]),
                    "alloc_bytes": int(pdata["alloc_bytes"]),
                    "alloc_bytes_per_op": float(pdata["alloc_bytes_per_op"]),
                    "delta_ns_per_op_pct": delta_ns,
                    "optimization_lever": PHASE_OPTIMIZATION_HINTS.get(
                        pname, "Profile CPU cycles, cache misses, and heap allocations"
                    ),
                }
            )

    rows.sort(key=lambda r: (-r["elapsed_ms"], r["mode_id"], r["phase"]))
    for idx, row in enumerate(rows, start=1):
        row["rank"] = idx
    return rows


# ---------------------------------------------------------------------------
# Markdown Digest & Safe Telegram Alerts
# ---------------------------------------------------------------------------


def fmt_delta(val: float | None) -> str:
    if val is None:
        return "n/a"
    sign = "+" if val >= 0 else ""
    return f"{sign}{val:.2f}%"


def render_markdown_report(report: dict[str, Any]) -> str:
    lines: list[str] = []
    status = report["status"]
    lines.append("# Challenger Dual-Mode Performance Factory Report")
    lines.append("")
    lines.append(
        f"- **Verdict:** `{status}` (`ok={report['ok']}`)"
    )
    lines.append(
        f"- **Timestamp (UTC):** `{report['as_of']}` | **Git SHA:** `{report['git_sha']}`"
    )
    host = report["host"]
    lines.append(
        f"- **Host:** `{host['hostname']}` (`{host['cpu_model']}`, {host['cpu_count']} CPUs, kernel `{host['kernel']}`)"
    )
    lines.append(
        f"- **Sampling:** median-of-{report['runs']} (scale={report['scale']})"
    )
    lines.append("")

    # Dual-Mode Summary Table
    lines.append("## Dual-Mode Benchmark Summary")
    lines.append("")
    lines.append(
        "| Mode | Sub-1s | ns/op | ops/s | tx/s | p50 (us) | p99 (us) | alloc B/tx | Δ ns/op | Δ p99 | State Digest |"
    )
    lines.append(
        "| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |"
    )
    for mode_id, m in report["modes"].items():
        bc = m.get("baseline_comparison") or {}
        lines.append(
            f"| `{mode_id}` | `{m['is_subsecond']}` | "
            f"{m['ns_per_op']:,.1f} | {m['ops_per_sec']:,.1f} | {m['tx_per_sec']:,.1f} | "
            f"{m['p50_us']:,.1f} | {m['p99_us']:,.1f} | {m['alloc_bytes_per_tx']:,.1f} | "
            f"{fmt_delta(bc.get('delta_ns_per_op_pct'))} | {fmt_delta(bc.get('delta_p99_us_pct'))} | "
            f"`{m['state_digest'][:16]}...` |"
        )
    lines.append("")

    # Cross-Mode Isolation Section
    iso = report.get("isolation")
    if iso:
        lines.append("## Cross-Mode Isolation Gate (`mainnet -> alphanet -> mainnet`)")
        lines.append("")
        lines.append(
            f"- **Zero Mode Leakage:** `{iso['zero_mode_leakage']}` "
            f"(mainnet defaults untouched=`{iso['mainnet_config_untouched']}`, "
            f"alphanet tuning isolated=`{iso['alphanet_subsecond_isolated']}`, "
            f"codec mantissa scale restored=`{iso['codec_mantissa_scale_restored']}`)"
        )
        for chk in iso.get("checks", []):
            lines.append(f"  - `{chk}`")
        lines.append("")

    # Brendan Gregg Speedrunner Ranked Optimization Table
    lines.append("## Brendan Gregg Speedrunner Ranked Optimization Table")
    lines.append("")
    lines.append(
        "Ordered by wall-clock share (highest Amdahl's Law payoff first):"
    )
    lines.append("")
    lines.append(
        "| Rank | Mode | Phase | Global % | Mode % | Elapsed (ms) | ns/op | ops/s | p99 (us) | Alloc B/op | Δ ns/op | Optimization Lever |"
    )
    lines.append(
        "| :---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |"
    )
    for row in report["speedrunner_table"]:
        lines.append(
            f"| #{row['rank']} | `{row['mode_id']}` | `{row['phase']}` | "
            f"{row['global_share_pct']:.1f}% | {row['mode_share_pct']:.1f}% | "
            f"{row['elapsed_ms']:.2f} | {row['ns_per_op']:,.1f} | {row['ops_per_sec']:,.1f} | "
            f"{row['p99_us']:,.1f} | {row['alloc_bytes_per_op']:,.1f} | "
            f"{fmt_delta(row['delta_ns_per_op_pct'])} | {row['optimization_lever']} |"
        )
    lines.append("")

    # Hardware/Software Counters
    lines.append("## Hardware & Kernel Counter Telemetry")
    lines.append("")
    pmc = report["pmc_status"]
    lines.append(
        f"- **Hardware PMCs:** `{pmc['hw_pmc_available']}` | "
        f"**Software PMCs:** `{pmc['sw_pmc_available']}` | "
        f"`perf_event_paranoid={pmc['perf_event_paranoid']}` | "
        f"`kptr_restrict={pmc['kptr_restrict']}`"
    )
    if pmc.get("fallback_reason"):
        lines.append(f"- **Counter Mode:** `wait4() rusage fallback` ({pmc['fallback_reason']})")
    lines.append("")
    lines.append(
        "| Mode | instructions/op | cycles/op | IPC | branch-miss % | task-clock (ms) | page-faults | max RSS (KB) |"
    )
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for mode_id, m in report["modes"].items():
        c = m["counters"]
        d = m["derived_counters"]
        ins_s = f"{d['instructions_per_op']:,.1f}" if d["instructions_per_op"] is not None else "n/a"
        cyc_s = f"{d['cycles_per_op']:,.1f}" if d["cycles_per_op"] is not None else "n/a"
        ipc_s = f"{d['ipc']:.3f}" if d["ipc"] is not None else "n/a"
        bm_s = f"{d['branch_miss_pct']:.3f}%" if d["branch_miss_pct"] is not None else "n/a"
        tc_s = f"{c['task_clock_ms']:,.2f}" if "task_clock_ms" in c else "n/a"
        pf_s = f"{int(c['page_faults']):,}" if "page_faults" in c else "n/a"
        rss_s = f"{int(c['max_rss_kb']):,}" if "max_rss_kb" in c else "n/a"
        lines.append(
            f"| `{mode_id}` | {ins_s} | {cyc_s} | {ipc_s} | {bm_s} | {tc_s} | {pf_s} | {rss_s} |"
        )
    lines.append("")

    # Findings & Warnings
    if report["parity_divergences"]:
        lines.append("## CRITICAL Parity Divergences")
        lines.append("")
        for p in report["parity_divergences"]:
            lines.append(f"- **`{p['code']}`** (`{p['mode_id']}`): {p['reason']}")
        lines.append("")

    if report["regressions"]:
        lines.append("## Performance Regressions")
        lines.append("")
        for r in report["regressions"]:
            lines.append(
                f"- **`{r['code']}`** (`{r['mode_id']}.{r['metric']}`): "
                f"{r['current']} vs baseline {r['baseline']} "
                f"(`+{r['delta_pct']:.2f}%` > `+{r['threshold_pct']:.1f}%`)"
            )
        lines.append("")

    if report["warnings"]:
        lines.append("## Mechanism & Profiler Warnings")
        lines.append("")
        for w in report["warnings"]:
            lines.append(f"- **`{w['code']}`**: {w['detail']}")
        lines.append("")

    return "\n".join(lines)


def load_telegram_credentials(
    env_file: Path, chat_id_override: str | None = None
) -> tuple[str | None, str | None, dict[str, Any]]:
    """Read Telegram bot credentials from env file without ever exposing secret values."""
    env_values: dict[str, str] = {}
    exists = env_file.exists()
    if exists:
        for raw_line in env_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k:
                env_values[k] = v

    token = env_values.get("TELEGRAM_BOT_TOKEN") or os.environ.get("TELEGRAM_BOT_TOKEN") or None
    chat_id: str | None = None
    chat_id_source = "none"
    if chat_id_override:
        chat_id = chat_id_override
        chat_id_source = "cli_arg"
    elif env_values.get("TELEGRAM_CHAT_ID"):
        chat_id = env_values["TELEGRAM_CHAT_ID"]
        chat_id_source = "TELEGRAM_CHAT_ID"
    elif env_values.get("TELEGRAM_HOME_CHANNEL"):
        chat_id = env_values["TELEGRAM_HOME_CHANNEL"]
        chat_id_source = "TELEGRAM_HOME_CHANNEL"
    elif env_values.get("TELEGRAM_ALLOWED_USERS"):
        first_user = env_values["TELEGRAM_ALLOWED_USERS"].split(",")[0].strip()
        if first_user:
            chat_id = first_user
            chat_id_source = "TELEGRAM_ALLOWED_USERS"

    diagnostics = {
        "env_file_path": str(env_file),
        "env_file_exists": exists,
        "bot_token_present": bool(token),
        "chat_id_present": bool(chat_id),
        "chat_id_source": chat_id_source,
    }
    return token, chat_id, diagnostics


def format_telegram_alert(report: dict[str, Any]) -> str:
    """Format a compact, secret-free Telegram status/regression alert."""
    status = report["status"]
    header_icon = {
        "PASS": "[OK]",
        "REGRESSION": "[REGRESSION]",
        "CRITICAL_PARITY_DIVERGENCE": "[CRITICAL PARITY]",
        "CRITICAL_MODE_LEAKAGE": "[CRITICAL LEAKAGE]",
    }.get(status, f"[{status}]")

    lines = [
        f"{header_icon} Challenger Perf Factory ({report['git_sha']})",
        f"Host: {report['host']['hostname']} | runs={report['runs']} scale={report['scale']}",
    ]

    for mode_id, m in report["modes"].items():
        bc = m.get("baseline_comparison") or {}
        delta_ns = fmt_delta(bc.get("delta_ns_per_op_pct"))
        delta_p99 = fmt_delta(bc.get("delta_p99_us_pct"))
        lines.append(
            f"- {mode_id}: {m['ns_per_op']:,.1f} ns/op ({m['ops_per_sec']:,.0f} ops/s, "
            f"{m['tx_per_sec']:,.0f} tx/s, p99 {m['p99_us']:,.0f}us) "
            f"[Δns={delta_ns}, Δp99={delta_p99}] digest={m['state_digest'][:12]}"
        )

    iso = report.get("isolation")
    if iso:
        lines.append(f"Isolation: zero_mode_leakage={iso['zero_mode_leakage']}")

    if report["parity_divergences"]:
        for p in report["parity_divergences"]:
            lines.append(f"! {p['code']} ({p['mode_id']}): {p['reason']}")

    if report["regressions"]:
        for r in report["regressions"]:
            lines.append(
                f"! REGRESSION {r['mode_id']}.{r['metric']}: "
                f"+{r['delta_pct']:.2f}% (limit +{r['threshold_pct']:.1f}%)"
            )

    top_rows = report.get("speedrunner_table", [])[:3]
    if top_rows:
        hot = ", ".join(
            f"#{r['rank']} {r['mode_id'].split('_')[0]}.{r['phase']} ({r['global_share_pct']:.0f}%)"
            for r in top_rows
        )
        lines.append(f"Top hotspots: {hot}")

    if report["warnings"]:
        codes = ", ".join(sorted({w["code"] for w in report["warnings"]}))
        lines.append(f"Warnings: {codes}")

    return "\n".join(lines)


def send_telegram_message(token: str, chat_id: str, text: str) -> None:
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps(
        {"chat_id": chat_id, "text": text, "disable_web_page_preview": True}
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status != 200:
                raise RuntimeError(f"Telegram API returned HTTP {resp.status}")
    except urllib.error.URLError as exc:
        # Never leak bot token in error text
        safe_reason = str(exc.reason).replace(token, "<REDACTED>")
        raise RuntimeError(f"Telegram delivery failed: {safe_reason}") from None


# ---------------------------------------------------------------------------
# Host & Build Helpers
# ---------------------------------------------------------------------------


def collect_host_info(perf_caps: PerfCapabilities) -> dict[str, Any]:
    cpu_model = platform.processor() or "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {
        "hostname": socket.gethostname(),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "cpu_model": cpu_model,
        "cpu_count": os.cpu_count() or 1,
        "perf_event_paranoid": perf_caps.perf_event_paranoid,
        "kptr_restrict": perf_caps.kptr_restrict,
    }


def collect_git_sha() -> str:
    try:
        res = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except OSError:
        pass
    return "unknown"


def ensure_bench_binary(bench_bin: Path, force_build: bool) -> Path:
    if bench_bin.exists() and not force_build:
        return bench_bin
    if bench_bin != DEFAULT_BENCH_BIN and not force_build:
        raise FileNotFoundError(f"benchmark binary not found: {bench_bin}")
    cmd = [
        "cargo",
        "build",
        "--release",
        "--manifest-path",
        str(BENCH_MANIFEST),
        "--bin",
        "perf-factory-bench",
    ]
    res = subprocess.run(cmd, check=False)
    if res.returncode != 0 or not DEFAULT_BENCH_BIN.exists():
        raise RuntimeError("failed to compile perf-factory-bench release binary")
    return DEFAULT_BENCH_BIN


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=str(path.parent),
        prefix=f".{path.name}.",
        delete=False,
    ) as tmp:
        tmp.write(content)
        tmp_path = Path(tmp.name)
    os.replace(tmp_path, path)


# ---------------------------------------------------------------------------
# Main Orchestration
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Challenger Dual-Mode Performance Factory (Mainnet + Alphanet 350ms)"
    )
    parser.add_argument(
        "--mode",
        choices=("both", "mainnet", "alphanet"),
        default="both",
        help="Operating mode(s) to benchmark (default: both)",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=5,
        help="Number of measured runs per mode for median-of-N (default: 5)",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=1,
        help="Number of warmup runs before measurement (default: 1)",
    )
    parser.add_argument(
        "--scale",
        type=int,
        default=1,
        help="Deterministic workload scale factor (default: 1)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=None,
        help="Optional Rayon thread count override",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directory for latest_report.json, latest_report.md, and history.jsonl",
    )
    parser.add_argument(
        "--bench-bin",
        type=Path,
        default=DEFAULT_BENCH_BIN,
        help="Path to compiled perf-factory-bench binary",
    )
    parser.add_argument(
        "--build",
        action="store_true",
        help="Force cargo --release rebuild before benchmarking",
    )
    parser.add_argument(
        "--history-window",
        type=int,
        default=20,
        help="Rolling clean baseline window size in history.jsonl (default: 20)",
    )
    parser.add_argument(
        "--instructions-threshold-pct",
        type=float,
        default=2.0,
        help="Regression threshold for instructions/op increase %% (default: 2.0)",
    )
    parser.add_argument(
        "--latency-threshold-pct",
        type=float,
        default=5.0,
        help="Regression threshold for ns/op and p99 increase %% (default: 5.0)",
    )
    parser.add_argument(
        "--profile-stacks",
        action="store_true",
        help="Capture 999Hz folded stacks via perf record + check kernel/FP frames",
    )
    parser.add_argument(
        "--telegram",
        action="store_true",
        help="Send formatted Telegram summary using ~/.hermes/.env credentials",
    )
    parser.add_argument(
        "--telegram-dry-run",
        action="store_true",
        help="Format Telegram alert and verify ~/.hermes/.env without sending",
    )
    parser.add_argument(
        "--alert-on-regression-only",
        action="store_true",
        help="Send Telegram alert only if a regression, parity divergence, or leakage occurs",
    )
    parser.add_argument(
        "--telegram-chat-id",
        type=str,
        default=None,
        help="Optional Telegram chat ID override",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=DEFAULT_ENV_FILE,
        help="Path to env file for Telegram credentials (default: ~/.hermes/.env)",
    )
    parser.add_argument(
        "--no-history-append",
        action="store_true",
        help="Do not append this run to history.jsonl",
    )
    parser.add_argument(
        "--inject-regression-us",
        type=int,
        default=0,
        help="Fault injection: sleep N microseconds per batch inside benchmark",
    )
    parser.add_argument(
        "--inject-parity-flip",
        action="store_true",
        help="Fault injection: flip 1 bit in state_digest to test parity gate",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.runs < 1:
        raise ValueError("--runs must be >= 1")
    if args.scale < 1:
        raise ValueError("--scale must be >= 1")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    bench_bin = ensure_bench_binary(args.bench_bin, args.build)
    perf_caps = probe_perf_capabilities()

    warnings: list[dict[str, str]] = []
    if not perf_caps.hw_pmc_available:
        warnings.append(
            {
                "code": "PERF_PMC_FALLBACK",
                "detail": (
                    f"{perf_caps.fallback_reason or 'hardware PMCs unavailable'}; "
                    "using kernel wait4() rusage + wall-clock/alloc telemetry"
                ),
            }
        )

    isolation_report: dict[str, Any] | None = None
    sandwich_mainnet_digest: str | None = None

    # Warmup (and for `both`, also runs the in-process sandwich cross-mode isolation check)
    warmup_count = max(args.warmup, 1 if args.mode == "both" else 0)
    for w_idx in range(warmup_count):
        payload, _ = run_bench_invocation(
            bench_bin,
            args.mode,
            args.scale,
            args.threads,
            perf_caps,
            inject_regression_us=args.inject_regression_us,
            inject_parity_flip=args.inject_parity_flip,
        )
        if args.mode == "both" and w_idx == warmup_count - 1:
            isolation_report = payload.get("isolation")
            if "mainnet_rippled_modern" in payload.get("modes", {}):
                sandwich_mainnet_digest = payload["modes"]["mainnet_rippled_modern"][
                    "state_digest"
                ]

    target_modes = (
        ["mainnet", "alphanet"] if args.mode == "both" else [args.mode]
    )
    mode_key_map = {
        "mainnet": "mainnet_rippled_modern",
        "alphanet": "alphanet_350ms",
    }

    aggregated_modes: dict[str, dict[str, Any]] = {}
    parity_divergences: list[dict[str, Any]] = []
    stack_profiles: dict[str, Any] = {}

    for cli_mode in target_modes:
        mode_id = mode_key_map[cli_mode]
        run_reports: list[dict[str, Any]] = []
        run_counters: list[dict[str, float]] = []
        for _ in range(args.runs):
            payload, counters = run_bench_invocation(
                bench_bin,
                cli_mode,
                args.scale,
                args.threads,
                perf_caps,
                inject_regression_us=args.inject_regression_us,
                inject_parity_flip=args.inject_parity_flip,
            )
            run_reports.append(payload["modes"][mode_id])
            run_counters.append(counters)

        agg_mode, mode_parity = aggregate_mode_runs(mode_id, run_reports, run_counters)
        aggregated_modes[mode_id] = agg_mode
        parity_divergences.extend(mode_parity)

        if args.profile_stacks:
            sp = capture_folded_stacks(
                bench_bin,
                cli_mode,
                args.scale,
                args.threads,
                args.output_dir,
                perf_caps,
            )
            stack_profiles[mode_id] = sp
            for w in sp.get("warnings", []):
                warnings.append(
                    {"code": w["code"], "detail": f"{mode_id}: {w['detail']}"}
                )

    # Verify standalone Mainnet digest also equals in-process sandwich Mainnet digest
    if (
        sandwich_mainnet_digest is not None
        and "mainnet_rippled_modern" in aggregated_modes
        and aggregated_modes["mainnet_rippled_modern"]["state_digest"]
        != sandwich_mainnet_digest
    ):
        parity_divergences.append(
            {
                "code": "CRITICAL_PARITY_DIVERGENCE",
                "mode_id": "mainnet_rippled_modern",
                "reason": "standalone_vs_sandwich_digest_mismatch",
                "expected_digest": sandwich_mainnet_digest,
                "observed_digest": aggregated_modes["mainnet_rippled_modern"][
                    "state_digest"
                ],
            }
        )

    # Compare against rolling history.jsonl
    history_path = args.output_dir / "history.jsonl"
    history = load_history(history_path)
    regressions, hist_parity = compare_against_history(
        aggregated_modes,
        history,
        scale=args.scale,
        window=args.history_window,
        instructions_threshold_pct=args.instructions_threshold_pct,
        latency_threshold_pct=args.latency_threshold_pct,
    )
    parity_divergences.extend(hist_parity)

    mode_leakage = bool(
        isolation_report is not None
        and isolation_report.get("checked")
        and not isolation_report.get("zero_mode_leakage")
    )

    if parity_divergences:
        status = "CRITICAL_PARITY_DIVERGENCE"
        exit_code = EXIT_CRITICAL
    elif mode_leakage:
        status = "CRITICAL_MODE_LEAKAGE"
        exit_code = EXIT_CRITICAL
    elif regressions:
        status = "REGRESSION"
        exit_code = EXIT_REGRESSION
    else:
        status = "PASS"
        exit_code = EXIT_OK

    speedrunner_table = build_speedrunner_table(aggregated_modes)

    report: dict[str, Any] = {
        "schema_version": 1,
        "ok": status == "PASS",
        "status": status,
        "as_of": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_sha": collect_git_sha(),
        "runs": args.runs,
        "scale": args.scale,
        "host": collect_host_info(perf_caps),
        "pmc_status": dataclasses.asdict(perf_caps),
        "thresholds": {
            "instructions_per_op_pct": args.instructions_threshold_pct,
            "latency_ns_and_p99_pct": args.latency_threshold_pct,
            "history_window": args.history_window,
        },
        "modes": aggregated_modes,
        "isolation": isolation_report,
        "stack_profiles": stack_profiles if stack_profiles else None,
        "regressions": regressions,
        "parity_divergences": parity_divergences,
        "warnings": warnings,
        "speedrunner_table": speedrunner_table,
    }

    telegram_text = format_telegram_alert(report)
    token, chat_id, tg_diag = load_telegram_credentials(
        args.env_file, args.telegram_chat_id
    )
    telegram_meta: dict[str, Any] = {
        "mode": "none",
        "sent": False,
        "credentials": tg_diag,
    }

    if args.telegram_dry_run:
        telegram_meta["mode"] = "dry_run"
        telegram_meta["preview"] = telegram_text
    elif args.telegram or (args.alert_on_regression_only and not report["ok"]):
        telegram_meta["mode"] = "live"
        if not token or not chat_id:
            warnings.append(
                {
                    "code": "TELEGRAM_CREDENTIALS_MISSING",
                    "detail": (
                        f"bot_token_present={tg_diag['bot_token_present']}, "
                        f"chat_id_present={tg_diag['chat_id_present']}"
                    ),
                }
            )
        else:
            send_telegram_message(token, chat_id, telegram_text)
            telegram_meta["sent"] = True

    report["telegram"] = telegram_meta

    # Write AI-native JSON and Markdown reports atomically
    json_out = args.output_dir / "latest_report.json"
    md_out = args.output_dir / "latest_report.md"
    atomic_write_text(json_out, json.dumps(report, indent=2) + "\n")
    atomic_write_text(md_out, render_markdown_report(report) + "\n")

    # Append compact record to rolling history.jsonl
    if not args.no_history_append:
        history_record = {
            "as_of": report["as_of"],
            "git_sha": report["git_sha"],
            "ok": report["ok"],
            "status": report["status"],
            "scale": report["scale"],
            "runs": report["runs"],
            "modes": {
                mid: {
                    "ns_per_op": m["ns_per_op"],
                    "ops_per_sec": m["ops_per_sec"],
                    "ns_per_tx": m["ns_per_tx"],
                    "tx_per_sec": m["tx_per_sec"],
                    "p50_us": m["p50_us"],
                    "p99_us": m["p99_us"],
                    "alloc_bytes_per_tx": m["alloc_bytes_per_tx"],
                    "state_digest": m["state_digest"],
                    "derived_counters": m["derived_counters"],
                    "phases": {
                        pn: {
                            "ns_per_op": pd["ns_per_op"],
                            "p99_us": pd["p99_us"],
                            "elapsed_ms": pd["elapsed_ms"],
                        }
                        for pn, pd in m["phases"].items()
                    },
                }
                for mid, m in aggregated_modes.items()
            },
            "zero_mode_leakage": (
                isolation_report.get("zero_mode_leakage")
                if isolation_report
                else None
            ),
        }
        with history_path.open("a", encoding="utf-8") as hf:
            hf.write(json.dumps(history_record, separators=(",", ":")) + "\n")

    # Concise stdout summary
    print(f"Challenger Performance Factory: {status} (runs={args.runs}, scale={args.scale})")
    for mode_id, m in aggregated_modes.items():
        print(
            f"  {mode_id}: {m['ns_per_op']:,.1f} ns/op | "
            f"{m['ops_per_sec']:,.1f} ops/s | {m['tx_per_sec']:,.1f} tx/s | "
            f"p99={m['p99_us']:,.1f} us | digest={m['state_digest'][:16]}"
        )
    if isolation_report:
        print(
            f"  isolation: zero_mode_leakage={isolation_report['zero_mode_leakage']}"
        )
    print(f"  reports: {json_out} | {md_out}")
    if args.telegram_dry_run:
        print("\n--- Telegram Dry-Run Preview ---")
        print(telegram_text)
        print(
            f"--- Credentials Check: env_exists={tg_diag['env_file_exists']} "
            f"token={tg_diag['bot_token_present']} chat_id={tg_diag['chat_id_present']} "
            f"(source={tg_diag['chat_id_source']}) ---"
        )

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
