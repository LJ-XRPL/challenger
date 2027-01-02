#!/usr/bin/env python3
"""Challenger Dual-Mode Performance Factory Orchestrator.

Runs deterministic median-of-N benchmarks across BOTH operating modes of
Challenger's unified binary:
  1. Mode A (`mainnet_rippled_modern`): traditional XRPL Mainnet parity
  2. Mode B (`alphanet_350ms`): sub-second 350ms high-TPS Alphanet mode
plus fail-closed cross-mode sandwich isolation (`mainnet -> alphanet -> mainnet`)
proving zero unintended mode leakage.

Hardening & Gating Features:
- Optional destructive `--sync-origin-main` (dedicated automated clones ONLY:
  runs `git fetch --prune origin main`, `git checkout -f -B main origin/main`,
  `git reset --hard origin/main`, `git clean -fd`, and re-execs the updated
  runner when `HEAD` changes or the tree was dirty) plus explicit
  `--cargo-target-dir` resolution.
- Fail-closed git & binary provenance verification (`--version-json` + every
  measured JSON envelope vs `git rev-parse HEAD` & `git status --porcelain`),
  forced `--locked` rebuilds on dirty trees, and strict clean baseline cohorts
  (`git_dirty is False` + 64-hex `state_digest`).
- Hardware/software `perf stat` counters with graceful kernel `wait4()` `rusage`
  fallback, 64 MiB streaming `perf script` folded-stack capture, process-group
  timeout termination, bounded 64 KiB diagnostic capture, monotonic deadline
  with 20s persistence reserve, and `SIGTERM` crash-safe report persistence.
- Deterministic hard gates (`parity_ok`, `zero_mode_leakage`, `alloc_bytes_per_tx`
  `>2.0%`, `alloc_count_per_tx` `>2.0%`, PMC `instructions/op` `>3.0%`) plus
  confirming-rerun noise-aware latency gating (`min(25%, max(15%, 3*MAD))` ->
  `VM_LATENCY_ADVISORY` on shared VMs without PMCs).
- AI-native JSON (`latest_report.json`), Brendan Gregg Speedrunner Ranked Table
  (`latest_report.md`), and controlled, secret-scrubbed `<3800`-char Telegram
  alerts (zero raw exception/subprocess text) sent ONLY AFTER atomic persistence.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import json
import math
import os
import platform
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCH_MANIFEST = REPO_ROOT / "bench" / "suite" / "Cargo.toml"
DEFAULT_CARGO_TARGET_DIR = REPO_ROOT / "bench" / "suite" / "target"
DEFAULT_BENCH_BIN = DEFAULT_CARGO_TARGET_DIR / "release" / "perf-factory-bench"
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

MAX_CAPTURE_BYTES = 64 * 1024
MAX_PERF_SCRIPT_BYTES = 64 * 1024 * 1024
MAX_HISTORY_TAIL_LINES = 2_000
MAX_TELEGRAM_CHARS = 3_800
MAX_SCALE = 16
MAX_RUNS = 50
MAX_MAD_THRESHOLD_CAP_PCT = 25.0
VM_SEVERE_LATENCY_THRESHOLD_PCT = 50.0
DEADLINE_RESERVE_SECS = 20
REEXEC_SHUTDOWN_GRACE_SECS = 10

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
TELEGRAM_TOKEN_RE = re.compile(r"^\d+:[A-Za-z0-9_-]{20,}$")
TELEGRAM_URL_SECRET_RE = re.compile(r"(api\.telegram\.org/bot)[^\s/]+")
TELEGRAM_RAW_TOKEN_RE = re.compile(r"\b\d{6,}:[A-Za-z0-9_-]{20,}\b")
GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
AUTH_HEADER_SECRET_RE = re.compile(
    r"(?i)(Authorization\s*:\s*)(?:Bearer\s+|Basic\s+|Token\s+)?\S+"
)
BEARER_SECRET_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
# Linear O(N) identifier-assignment and JSON-field regexes (zero catastrophic backtracking)
SECRET_KEY_KEYWORDS = (
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "client_key",
    "auth",
)
IDENT_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_-]{0,127})(\s*[:=]\s*)(\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;'\"{}[\]]+)"
)
JSON_FIELD_RE = re.compile(
    r'"([A-Za-z0-9_.-]{1,128})"(\s*:\s*)"[^"\r\n]*"'
)
URI_CRED_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]{0,31}://)[^\s/:@]*(?::[^\s/@]*)?@"
)
MAX_SCRUB_CHARS = 65_536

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
        "Batch Ed25519 preverify & minimize TMTransactions protobuf / TxSet copies"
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
EXIT_UNPINNED = 4


class BenchTerminatedError(RuntimeError):
    """Raised on SIGTERM so main() persists a CRITICAL_BENCH_FAILURE report cleanly."""


class SubprocessFailedError(RuntimeError):
    """Structured subprocess failure carrying integer return_code without leaking to Telegram."""

    def __init__(self, message: str, *, return_code: int | None = None) -> None:
        super().__init__(message)
        self.return_code = return_code


@dataclasses.dataclass(frozen=True)
class PerfCapabilities:
    perf_path: str | None
    perf_runnable: bool
    hw_pmc_available: bool
    sw_pmc_available: bool
    perf_event_paranoid: int | None
    kptr_restrict: int | None
    fallback_reason: str | None


@dataclasses.dataclass(frozen=True)
class GitState:
    full_sha: str
    short_sha: str
    dirty: bool


def read_sysctl_int(path: str) -> int | None:
    try:
        return int(Path(path).read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def kill_process_group(proc: subprocess.Popen[Any]) -> None:
    """Terminate an isolated child session/process group cleanly."""
    pid = getattr(proc, "pid", None)
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
        try:
            os.killpg(pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _report_stat_sig(path: Path) -> tuple[int, int, int] | None:
    """Return (st_mtime_ns, st_ino, st_dev) for report freshness checks, or None if missing."""
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_ino, st.st_dev)


def _read_fresh_reexec_report(
    report_path: Path,
    pre_reexec_sig: tuple[int, int, int] | None,
) -> tuple[bool, dict[str, Any] | None]:
    """Read re-exec child's report iff its (st_mtime_ns, st_ino, st_dev) changed."""
    post_sig = _report_stat_sig(report_path)
    if post_sig is None or post_sig == pre_reexec_sig:
        return False, None
    try:
        parsed = json.loads(report_path.read_text(encoding="utf-8"))
        if isinstance(parsed, dict):
            return True, parsed
    except (OSError, json.JSONDecodeError):
        pass
    return True, None


def _terminate_reexec_child(
    proc: subprocess.Popen[Any],
    *,
    grace_seconds: float = REEXEC_SHUTDOWN_GRACE_SECS,
) -> int | None:
    """Forward SIGTERM to a re-exec child and wait briefly before SIGKILL fallback."""
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        return int(proc.wait(timeout=grace_seconds))
    except subprocess.TimeoutExpired:
        kill_process_group(proc)
        try:
            return int(proc.wait(timeout=5))
        except (subprocess.TimeoutExpired, OSError):
            return None
    except OSError:
        return proc.returncode


def read_bounded_stream(fh: Any, max_bytes: int = MAX_CAPTURE_BYTES) -> str:
    """Read a temp file stream into memory bounded to `max_bytes` (head + tail)."""
    fh.seek(0, os.SEEK_END)
    total = fh.tell()
    fh.seek(0)
    if total <= max_bytes:
        return fh.read().decode("utf-8", errors="replace")
    half = max_bytes // 2
    head = fh.read(half)
    fh.seek(total - half)
    tail = fh.read(half)
    omitted = total - (2 * half)
    return (
        head.decode("utf-8", errors="replace")
        + f"\n...[truncated {omitted} bytes]...\n"
        + tail.decode("utf-8", errors="replace")
    )


def remaining_budget_sec(
    deadline: float | None,
    stage: str,
    cap: int,
    *,
    reserve_secs: int = DEADLINE_RESERVE_SECS,
) -> int:
    """Compute remaining subprocess budget while reserving time for persistence + Telegram."""
    if deadline is None:
        return max(1, cap)
    rem = deadline - time.monotonic() - reserve_secs
    if rem <= 1.0:
        raise TimeoutError(
            f"overall --max-wall-seconds deadline exceeded at stage '{stage}' "
            f"(reserving {reserve_secs}s for persistence/alerting)"
        )
    return max(1, min(cap, int(rem)))


def normalize_perf_event_name(raw_name: str) -> str:
    """Normalize Linux perf event names (including hybrid PMU names like cpu_core/instructions/)."""
    name = raw_name.strip()
    if not name:
        return ""
    if "/" in name:
        parts = [p for p in name.split("/") if p]
        if len(parts) >= 2:
            name = parts[1]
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
            continue
        try:
            val = float(val_str.replace(",", ""))
        except ValueError:
            continue
        key = normalize_perf_event_name(event_raw)
        if not key:
            continue
        if key == "task_clock_ms" and unit == "sec":
            val *= 1000.0
        counters[key] = counters.get(key, 0.0) + val
    return counters


def run_process_with_rusage(
    cmd: list[str],
    *,
    timeout: int = 300,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str, dict[str, float]]:
    """Run a subprocess in its own process group with bounded output & `wait4()` `rusage`."""
    timed_out = threading.Event()
    with (
        tempfile.TemporaryFile(mode="w+b") as out_f,
        tempfile.TemporaryFile(mode="w+b") as err_f,
    ):
        proc = subprocess.Popen(
            cmd,
            stdout=out_f,
            stderr=err_f,
            env=env,
            start_new_session=True,
        )

        def _kill_on_timeout() -> None:
            timed_out.set()
            kill_process_group(proc)

        timer = threading.Timer(timeout, _kill_on_timeout)
        timer.daemon = True
        timer.start()
        try:
            _, status, rusage = os.wait4(proc.pid, 0)
        except BaseException:
            timer.cancel()
            kill_process_group(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.SubprocessError:
                pass
            raise
        finally:
            timer.cancel()

        if os.WIFEXITED(status):
            rc = os.WEXITSTATUS(status)
        elif os.WIFSIGNALED(status):
            rc = -os.WTERMSIG(status)
        else:
            rc = 1
        proc.returncode = rc
        if timed_out.is_set():
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)
        stdout = read_bounded_stream(out_f)
        stderr = read_bounded_stream(err_f)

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


def run_streaming_to_file(
    cmd: list[str],
    out_path: Path,
    *,
    timeout: int = 120,
    max_bytes: int = MAX_PERF_SCRIPT_BYTES,
) -> tuple[int, str, bool]:
    """Stream subprocess stdout directly to `out_path` capped at `max_bytes` (64 MiB default)."""
    timed_out = threading.Event()
    truncated = False
    written = 0

    with tempfile.TemporaryFile(mode="w+b") as err_f:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=err_f,
            start_new_session=True,
        )

        def _kill_on_timeout() -> None:
            timed_out.set()
            kill_process_group(proc)

        timer = threading.Timer(timeout, _kill_on_timeout)
        timer.daemon = True
        timer.start()
        try:
            assert proc.stdout is not None
            with out_path.open("wb") as out_f:
                while True:
                    chunk = proc.stdout.read(65_536)
                    if not chunk:
                        break
                    if written + len(chunk) > max_bytes:
                        remaining = max_bytes - written
                        if remaining > 0:
                            out_f.write(chunk[:remaining])
                            written += remaining
                        truncated = True
                        kill_process_group(proc)
                        break
                    out_f.write(chunk)
                    written += len(chunk)
            proc.stdout.close()
            rc = proc.wait()
        except BaseException:
            timer.cancel()
            kill_process_group(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.SubprocessError:
                pass
            raise
        finally:
            timer.cancel()

        if timed_out.is_set():
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)
        stderr = read_bounded_stream(err_f)
    return rc, stderr, truncated


def probe_perf_capabilities(*, timeout: int = 10) -> PerfCapabilities:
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
        rc, _, stderr, _ = run_process_with_rusage(probe_cmd, timeout=timeout)
    except (BenchTerminatedError, TimeoutError, KeyboardInterrupt):
        raise
    except (OSError, subprocess.SubprocessError) as exc:
        return PerfCapabilities(
            perf_path=perf_path,
            perf_runnable=False,
            hw_pmc_available=False,
            sw_pmc_available=False,
            perf_event_paranoid=paranoid,
            kptr_restrict=kptr,
            fallback_reason=scrub_secrets(f"perf probe failed: {exc}"),
        )

    parsed = parse_perf_stat_csv(stderr)
    hw_ok = rc == 0 and "instructions" in parsed and "cycles" in parsed
    sw_ok = rc == 0 and ("task_clock_ms" in parsed or "page_faults" in parsed)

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
    for line in stderr.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("<"):
            first_err = stripped
            break
    reasons = []
    if rc != 0:
        reasons.append(first_err or f"perf exited with status {rc}")
    else:
        reasons.append("hardware PMC events returned <not supported>/<not counted>")
    if paranoid is not None and paranoid > 1:
        reasons.append(f"perf_event_paranoid={paranoid}")

    return PerfCapabilities(
        perf_path=perf_path,
        perf_runnable=(rc == 0),
        hw_pmc_available=False,
        sw_pmc_available=sw_ok,
        perf_event_paranoid=paranoid,
        kptr_restrict=kptr,
        fallback_reason=scrub_secrets("; ".join(reasons)),
    )


def run_bench_invocation(
    bench_bin: Path,
    mode: str,
    scale: int,
    threads: int | None,
    perf_caps: PerfCapabilities,
    *,
    expected_git_state: GitState | None = None,
    timeout: int = 300,
    inject_regression_us: int = 0,
    inject_parity_flip: bool = False,
) -> tuple[dict[str, Any], dict[str, float]]:
    """Run one `perf-factory-bench` invocation and verify embedded envelope provenance."""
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

        use_perf = perf_caps.perf_path is not None and (
            perf_caps.hw_pmc_available or perf_caps.sw_pmc_available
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

        rc, stdout, stderr, rusage_metrics = run_process_with_rusage(cmd, timeout=timeout)
        if rc != 0:
            raise SubprocessFailedError(
                f"perf-factory-bench failed (mode={mode}, rc={rc}): "
                f"{stderr.strip() or stdout.strip()}",
                return_code=rc,
            )

        payload = json.loads(json_path.read_text(encoding="utf-8"))
        if expected_git_state is not None:
            env_sha = payload.get("build_git_sha")
            env_dirty = payload.get("build_git_dirty")
            if (
                env_sha != expected_git_state.full_sha
                or env_dirty is not expected_git_state.dirty
            ):
                raise RuntimeError(
                    f"measured envelope provenance mismatch (mode={mode}): "
                    f"envelope=({env_sha}, dirty={env_dirty}) != "
                    f"repo=({expected_git_state.full_sha}, dirty={expected_git_state.dirty})"
                )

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
# Git Sync, Fail-Closed Provenance & Explicit `--target-dir` `--locked` Builds
# ---------------------------------------------------------------------------


def sync_origin_main(
    repo_root: Path = REPO_ROOT, *, deadline: float | None = None
) -> tuple[str | None, bool, str]:
    """Destructively hard-sync a dedicated automated clone to `origin/main`.

    Runs `git fetch --prune origin main`, `git checkout -f -B main origin/main`,
    `git reset --hard origin/main`, and `git clean -fd`.
    Returns `(pre_sha, pre_dirty, post_sha)`.
    """
    pre_sha: str | None = None
    pre_dirty = False
    rc_pre, out_pre, _, _ = run_process_with_rusage(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        timeout=remaining_budget_sec(deadline, "git_sync", 10),
    )
    if rc_pre == 0 and out_pre.strip():
        pre_sha = out_pre.strip()

    rc_pre_stat, out_pre_stat, _, _ = run_process_with_rusage(
        ["git", "-C", str(repo_root), "status", "--porcelain"],
        timeout=remaining_budget_sec(deadline, "git_sync", 10),
    )
    if rc_pre_stat == 0 and out_pre_stat.strip():
        pre_dirty = True

    for label, git_args, cap in (
        ("fetch", ["fetch", "--prune", "origin", "main"], 90),
        ("checkout", ["checkout", "-f", "-B", "main", "origin/main"], 60),
        ("reset", ["reset", "--hard", "origin/main"], 60),
        ("clean", ["clean", "-fd"], 60),
    ):
        rc, out, err, _ = run_process_with_rusage(
            ["git", "-C", str(repo_root), *git_args],
            timeout=remaining_budget_sec(deadline, "git_sync", cap),
        )
        if rc != 0:
            raise SubprocessFailedError(
                f"git {label} failed during --sync-origin-main (rc={rc}): "
                f"{err.strip() or out.strip()}",
                return_code=rc,
            )

    rc_stat, out_stat, err_stat, _ = run_process_with_rusage(
        ["git", "-C", str(repo_root), "status", "--porcelain"],
        timeout=remaining_budget_sec(deadline, "git_sync", 15),
    )
    if rc_stat != 0:
        raise SubprocessFailedError(
            f"git status --porcelain failed after --sync-origin-main (rc={rc_stat}): "
            f"{err_stat.strip()}",
            return_code=rc_stat,
        )
    if out_stat.strip():
        raise RuntimeError(
            f"working tree remained dirty after --sync-origin-main: {out_stat.strip()}"
        )

    rc_post, out_post, err_post, _ = run_process_with_rusage(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        timeout=remaining_budget_sec(deadline, "git_sync", 10),
    )
    post_sha = out_post.strip()
    if rc_post != 0 or not post_sha or post_sha.lower() == "unknown":
        raise SubprocessFailedError(
            f"git rev-parse HEAD failed after --sync-origin-main (rc={rc_post}): "
            f"{err_post.strip()}",
            return_code=rc_post,
        )
    return pre_sha, pre_dirty, post_sha


def _strip_sync_and_wall_args(raw_argv: list[str]) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(raw_argv):
        tok = raw_argv[i]
        if tok == "--sync-origin-main":
            i += 1
            continue
        if tok == "--max-wall-seconds":
            i += 2
            continue
        if tok.startswith("--max-wall-seconds="):
            i += 1
            continue
        out.append(tok)
        i += 1
    return out


def collect_git_state(
    repo_root: Path = REPO_ROOT,
    *,
    timeout: int = 10,
    deadline: float | None = None,
) -> GitState:
    """Resolve git HEAD SHA and dirty flag with per-call deadline recalculation; FAIL CLOSED."""
    t_sha = (
        remaining_budget_sec(deadline, "git_probe", timeout)
        if deadline is not None
        else timeout
    )
    rc_sha, out_sha, err_sha, _ = run_process_with_rusage(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"], timeout=t_sha
    )
    full_sha = out_sha.strip()
    if rc_sha != 0 or not full_sha or full_sha.lower() == "unknown":
        raise SubprocessFailedError(
            f"failed to resolve git HEAD SHA (rc={rc_sha}): {err_sha.strip() or 'empty output'}",
            return_code=rc_sha,
        )

    t_stat = (
        remaining_budget_sec(deadline, "git_probe", timeout)
        if deadline is not None
        else timeout
    )
    rc_stat, out_stat, err_stat, _ = run_process_with_rusage(
        ["git", "-C", str(repo_root), "status", "--porcelain"], timeout=t_stat
    )
    if rc_stat != 0:
        raise SubprocessFailedError(
            f"failed to inspect git working tree status (rc={rc_stat}): {err_stat.strip()}",
            return_code=rc_stat,
        )

    dirty = bool(out_stat.strip())
    return GitState(full_sha=full_sha, short_sha=full_sha[:7], dirty=dirty)


def resolve_cargo_bin() -> tuple[str, dict[str, str]]:
    """Locate `cargo` in PATH or `~/.cargo/bin/cargo` and return build env."""
    env = dict(os.environ)
    cargo_path = shutil.which("cargo")
    if not cargo_path:
        fallback = Path.home() / ".cargo" / "bin" / "cargo"
        if fallback.exists() and os.access(fallback, os.X_OK):
            cargo_path = str(fallback)
    if not cargo_path:
        raise FileNotFoundError(
            "cargo executable not found in PATH or ~/.cargo/bin/cargo"
        )
    cargo_dir = str(Path(cargo_path).resolve().parent)
    cur_path = env.get("PATH", "")
    path_parts = [p for p in cur_path.split(os.pathsep) if p]
    if cargo_dir not in path_parts:
        env["PATH"] = f"{cargo_dir}{os.pathsep}{cur_path}" if cur_path else cargo_dir
    return cargo_path, env


def probe_binary_provenance(bench_bin: Path, *, timeout: int = 10) -> dict[str, Any]:
    """Query `perf-factory-bench --version-json` for embedded git provenance."""
    rc, stdout, stderr, _ = run_process_with_rusage(
        [str(bench_bin), "--version-json"], timeout=timeout
    )
    if rc != 0:
        raise SubprocessFailedError(
            f"{bench_bin} --version-json failed (rc={rc}): {stderr.strip() or stdout.strip()}",
            return_code=rc,
        )
    try:
        data = json.loads(stdout.strip())
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"invalid JSON from {bench_bin} --version-json: {exc}"
        ) from exc
    if not isinstance(data, dict) or "build_git_sha" not in data:
        raise RuntimeError(f"missing build_git_sha in {bench_bin} --version-json output")
    return {
        "build_git_sha": str(data["build_git_sha"]),
        "build_git_dirty": bool(data.get("build_git_dirty", False)),
        "schema_version": int(data.get("schema_version", 0)),
    }


def ensure_bench_binary(
    bench_bin: Path | None,
    *,
    cargo_target_dir: Path,
    force_build: bool,
    git_state: GitState,
    build_timeout: int = 300,
    deadline: float | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Ensure `perf-factory-bench` exists, matches checkout provenance, and rebuilds cleanly."""
    managed_bin = cargo_target_dir / "release" / "perf-factory-bench"
    target_bin = bench_bin if bench_bin is not None else managed_bin
    is_managed = target_bin.resolve() == managed_bin.resolve()
    provenance: dict[str, Any] | None = None

    needs_rebuild = force_build or not target_bin.exists() or git_state.dirty

    if target_bin.exists() and not needs_rebuild:
        try:
            provenance = probe_binary_provenance(
                target_bin,
                timeout=remaining_budget_sec(deadline, "provenance_check", 10),
            )
        except (BenchTerminatedError, TimeoutError, KeyboardInterrupt, subprocess.TimeoutExpired):
            raise
        except Exception:
            if is_managed:
                needs_rebuild = True
            else:
                raise
        else:
            if (
                provenance["build_git_sha"] != git_state.full_sha
                or provenance["build_git_dirty"] is not git_state.dirty
            ):
                if is_managed:
                    needs_rebuild = True
                else:
                    raise RuntimeError(
                        f"binary provenance mismatch for custom --bench-bin {target_bin}: "
                        f"binary=({provenance['build_git_sha']}, dirty={provenance['build_git_dirty']}) "
                        f"!= repo=({git_state.full_sha}, dirty={git_state.dirty})"
                    )

    rebuilt = False
    if needs_rebuild:
        if not is_managed and not force_build:
            raise RuntimeError(
                f"cannot reuse custom --bench-bin {target_bin} "
                f"(missing={not target_bin.exists()}, repo_dirty={git_state.dirty})"
            )
        cargo_target_dir.mkdir(parents=True, exist_ok=True)
        cargo_path, build_env = resolve_cargo_bin()
        build_env["PERF_FACTORY_FORCE_REBUILD"] = str(time.time_ns())
        cmd = [
            cargo_path,
            "build",
            "--release",
            "--locked",
            "--target-dir",
            str(cargo_target_dir),
            "--manifest-path",
            str(BENCH_MANIFEST),
            "--bin",
            "perf-factory-bench",
        ]
        step_timeout = remaining_budget_sec(deadline, "cargo_build", build_timeout)
        rc, stdout, stderr, _ = run_process_with_rusage(
            cmd, timeout=step_timeout, env=build_env
        )
        if rc != 0 or not managed_bin.exists():
            raise SubprocessFailedError(
                f"cargo build --release --locked failed (rc={rc}): "
                f"{stderr.strip() or stdout.strip()}",
                return_code=rc,
            )
        target_bin = managed_bin
        rebuilt = True
        provenance = probe_binary_provenance(
            target_bin,
            timeout=remaining_budget_sec(deadline, "provenance_check", 10),
        )

    assert provenance is not None
    if (
        provenance["build_git_sha"] != git_state.full_sha
        or provenance["build_git_dirty"] is not git_state.dirty
    ):
        raise RuntimeError(
            f"fail-closed provenance mismatch after rebuild: "
            f"binary=({provenance['build_git_sha']}, dirty={provenance['build_git_dirty']}) "
            f"!= repo=({git_state.full_sha}, dirty={git_state.dirty})"
        )

    provenance["rebuilt"] = rebuilt
    provenance["binary_path"] = str(target_bin)
    provenance["cargo_target_dir"] = str(cargo_target_dir)
    return target_bin, provenance


# ---------------------------------------------------------------------------
# Streaming Folded Stack Capture & Diagnostic Analysis (`--profile-stacks`)
# ---------------------------------------------------------------------------

PERF_SCRIPT_FRAME_RE = re.compile(r"^\s+[0-9a-fA-F]+\s+(.+?)\s+\(([^)]*)\)\s*$")


def collapse_perf_script_stream(lines: Iterable[str]) -> dict[str, int]:
    """Stream-collapse `perf script` lines into Brendan Gregg folded stacks (`a;b;c -> count`)."""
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

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            flush()
            continue
        if not line[0].isspace():
            flush()
            tokens = line.strip().split()
            current_comm = tokens[0] if tokens else "unknown"
            current_frames = []
            continue
        m = PERF_SCRIPT_FRAME_RE.match(line)
        if m:
            sym = m.group(1).strip()
            dso = m.group(2).strip()
            if "+0x" in sym:
                sym = sym.split("+0x", 1)[0]
            if dso == "[kernel.kallsyms]" or "vmlinux" in dso:
                sym = f"{sym}_[k]"
            current_frames.append(sym)
        else:
            parts = line.strip().split()
            if len(parts) >= 2:
                current_frames.append(parts[1])

    flush()
    return folded


def collapse_perf_script_stacks(script_text: str) -> dict[str, int]:
    """Collapse in-memory `perf script` text into Brendan Gregg folded stacks."""
    return collapse_perf_script_stream(script_text.splitlines())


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

    if (
        kernel_samples == 0
        or (kptr_restrict is not None and kptr_restrict > 0)
        or (perf_event_paranoid is not None and perf_event_paranoid > 1)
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
    *,
    deadline: float | None = None,
    max_script_bytes: int = MAX_PERF_SCRIPT_BYTES,
) -> dict[str, Any]:
    """Capture 999 Hz folded stacks via 64 MiB streaming temp file (never 64 KiB capped)."""
    if not perf_caps.perf_runnable or not perf_caps.perf_path:
        warns = [
            {
                "code": "STACK_PROFILE_UNAVAILABLE",
                "detail": scrub_secrets(
                    perf_caps.fallback_reason or "perf unavailable on this host"
                ),
            }
        ]
        if (perf_caps.kptr_restrict is not None and perf_caps.kptr_restrict > 0) or (
            perf_caps.perf_event_paranoid is not None
            and perf_caps.perf_event_paranoid > 1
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
            "truncated": False,
            "folded_path": None,
            "warnings": warns,
        }

    folded_path = output_dir / f"stacks_{mode}.folded"
    with tempfile.TemporaryDirectory(prefix=f"pf_stacks_{mode}_") as tmp_str:
        tmp_dir = Path(tmp_str)
        perf_data = tmp_dir / "perf.data"
        json_tmp = tmp_dir / "bench.json"
        script_tmp = tmp_dir / "perf_script.txt"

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
        rc, _, stderr, _ = run_process_with_rusage(
            rec_cmd,
            timeout=remaining_budget_sec(deadline, "bench_exec", 120),
        )
        if rc != 0:
            return {
                "captured": False,
                "truncated": False,
                "folded_path": None,
                "warnings": [
                    {
                        "code": "STACK_PROFILE_UNAVAILABLE",
                        "detail": scrub_secrets(stderr.strip() or f"perf record rc={rc}"),
                    }
                ],
            }

        scr_rc, scr_err, truncated = run_streaming_to_file(
            [perf_caps.perf_path, "script", "-i", str(perf_data)],
            script_tmp,
            timeout=remaining_budget_sec(deadline, "bench_exec", 120),
            max_bytes=max_script_bytes,
        )
        if truncated:
            return {
                "captured": False,
                "truncated": True,
                "folded_path": None,
                "warnings": [
                    {
                        "code": "STACK_PROFILE_TRUNCATED",
                        "detail": (
                            f"perf script output exceeded {max_script_bytes // (1024 * 1024)} MiB "
                            "streaming limit; stack profile discarded"
                        ),
                    }
                ],
            }
        if scr_rc != 0:
            return {
                "captured": False,
                "truncated": False,
                "folded_path": None,
                "warnings": [
                    {
                        "code": "STACK_PROFILE_UNAVAILABLE",
                        "detail": scrub_secrets(scr_err.strip() or f"perf script rc={scr_rc}"),
                    }
                ],
            }

        with script_tmp.open("r", encoding="utf-8", errors="replace") as sfh:
            folded = collapse_perf_script_stream(sfh)

        folded_lines = [
            f"{stack} {count}"
            for stack, count in sorted(folded.items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        atomic_write_text(
            folded_path,
            "\n".join(folded_lines) + ("\n" if folded_lines else ""),
        )
        analysis = analyze_folded_stacks(
            folded,
            perf_event_paranoid=perf_caps.perf_event_paranoid,
            kptr_restrict=perf_caps.kptr_restrict,
        )
        analysis["captured"] = True
        analysis["truncated"] = False
        analysis["folded_path"] = str(folded_path)
        return analysis


# ---------------------------------------------------------------------------
# Aggregation, Strict Clean Cohorts & Speedrunner Table
# ---------------------------------------------------------------------------


def median_round(values: list[float], digits: int = 3) -> float:
    return round(float(statistics.median(values)), digits)


def mad_pct(values: list[float]) -> float:
    """Robust Median Absolute Deviation expressed as % of the median."""
    if len(values) < 3:
        return 0.0
    med = float(statistics.median(values))
    if med <= 0.0:
        return 0.0
    abs_devs = [abs(v - med) for v in values]
    mad = float(statistics.median(abs_devs))
    return round((mad / med) * 100.0, 3)


def pct_delta(current: float, baseline: float) -> float | None:
    if baseline <= 0.0:
        return None
    return round(((current - baseline) / baseline) * 100.0, 3)


def aggregate_mode_runs(
    mode_id: str,
    run_reports: list[dict[str, Any]],
    run_counters: list[dict[str, float]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Aggregate N runs of one mode using median statistics and tri-state parity."""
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
    expected_digest = first.get("expected_state_digest")
    parity_states = [r.get("parity_ok") for r in run_reports]

    if expected_digest is not None:
        if not all(p is True for p in parity_states):
            parity_issues.append(
                {
                    "code": "CRITICAL_PARITY_DIVERGENCE",
                    "mode_id": mode_id,
                    "reason": "pinned_state_digest_mismatch",
                    "expected_digest": expected_digest,
                    "observed_digest": first["state_digest"],
                }
            )
        agg_parity_ok: bool | None = len(parity_issues) == 0
    else:
        if any(p is False for p in parity_states):
            parity_issues.append(
                {
                    "code": "CRITICAL_PARITY_DIVERGENCE",
                    "mode_id": mode_id,
                    "reason": "explicit_parity_failure",
                    "observed_digest": first["state_digest"],
                }
            )
            agg_parity_ok = False
        else:
            agg_parity_ok = None if len(parity_issues) == 0 else False

    total_ops = int(first["total_ops"])
    tx_ops = int(first["tx_ops"])
    ns_per_op_samples = [float(r["ns_per_op"]) for r in run_reports]
    mean_ns = statistics.mean(ns_per_op_samples)
    stdev_ns = statistics.stdev(ns_per_op_samples) if len(ns_per_op_samples) > 1 else 0.0
    cv_pct = round((stdev_ns / mean_ns) * 100.0, 2) if mean_ns > 0 else 0.0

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
            agg_parity_ok = False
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
            "alloc_count": int(
                round(statistics.median([float(p["alloc_count"]) for p in p_runs]))
            ),
            "alloc_bytes_per_op": round(p_alloc / p_ops, 3) if p_ops > 0 else 0.0,
            "digest": p_runs[0]["digest"],
        }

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

    alloc_count_med = int(
        round(statistics.median([float(r["alloc_count"]) for r in run_reports]))
    )
    alloc_count_per_tx_vals = [
        float(r["alloc_count_per_tx"])
        if "alloc_count_per_tx" in r
        else (float(r["alloc_count"]) / tx_ops if tx_ops > 0 else 0.0)
        for r in run_reports
    ]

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
        "alloc_bytes": int(
            round(statistics.median([float(r["alloc_bytes"]) for r in run_reports]))
        ),
        "alloc_count": alloc_count_med,
        "alloc_bytes_per_tx": median_round(
            [float(r["alloc_bytes_per_tx"]) for r in run_reports]
        ),
        "alloc_count_per_tx": median_round(alloc_count_per_tx_vals),
        "state_digest": first["state_digest"],
        "expected_state_digest": expected_digest,
        "parity_ok": agg_parity_ok,
        "counters": agg_counters,
        "derived_counters": derived,
        "phases": agg_phases,
        "baseline_comparison": None,
    }
    return agg_mode, parity_issues


def load_history(
    history_path: Path, *, max_lines: int = MAX_HISTORY_TAIL_LINES
) -> list[dict[str, Any]]:
    """Stream-tail the last `max_lines` of `history.jsonl` safely into memory."""
    if not history_path.exists():
        return []
    tail_lines: collections.deque[str] = collections.deque(maxlen=max_lines)
    try:
        with history_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    tail_lines.append(stripped)
    except OSError:
        return []

    entries: list[dict[str, Any]] = []
    for line in tail_lines:
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                entries.append(obj)
        except json.JSONDecodeError:
            continue
    return entries


def is_valid_hex64_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.fullmatch(value))


def _is_valid_baseline_mode_entry(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    required = ("ns_per_op", "p99_us", "ops_per_sec", "alloc_bytes_per_tx")
    for k in required:
        val = entry.get(k)
        if not isinstance(val, (int, float)) or isinstance(val, bool):
            return False
    if not is_valid_hex64_digest(entry.get("state_digest")):
        return False
    return True


def compare_against_history(
    modes: dict[str, dict[str, Any]],
    history: list[dict[str, Any]],
    *,
    scale: int,
    rayon_threads: int,
    window: int,
    hw_pmc_available: bool,
    instructions_threshold_pct: float,
    alloc_threshold_pct: float,
    latency_threshold_pct: float,
    vm_latency_threshold_pct: float = 15.0,
    vm_p99_hard_threshold_pct: float = 25.0,
    strict_wall_clock: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Compare each mode against strict clean cohort-keyed rolling history."""
    if window < 1:
        raise ValueError("history window must be >= 1")

    hard_regressions: list[dict[str, Any]] = []
    latency_candidates: list[dict[str, Any]] = []
    parity_divergences: list[dict[str, Any]] = []

    for mode_id, current in modes.items():
        curr_pin = current.get("expected_state_digest")

        # Strictly require: ok is True, git_dirty is explicitly False (never missing/True),
        # matching scale & rayon_threads, matching expected_state_digest, and valid 64-hex state_digest.
        clean_entries: list[dict[str, Any]] = []
        for h in history:
            if h.get("ok") is not True or h.get("git_dirty") is not False:
                continue
            if h.get("scale") != scale or h.get("rayon_threads") != rayon_threads:
                continue
            h_modes = h.get("modes")
            if not isinstance(h_modes, dict) or mode_id not in h_modes:
                continue
            m_entry = h_modes[mode_id]
            if not _is_valid_baseline_mode_entry(m_entry):
                continue
            if m_entry.get("expected_state_digest") != curr_pin:
                continue
            clean_entries.append(h)

        clean_entries = clean_entries[-window:]

        if not clean_entries:
            current["baseline_comparison"] = {
                "baseline_samples": 0,
                "cohort_key": {
                    "mode_id": mode_id,
                    "scale": scale,
                    "rayon_threads": rayon_threads,
                    "expected_state_digest": curr_pin,
                },
                "digest_matches_history": None,
                "status": "NO_BASELINE",
            }
            continue

        base_modes = [h["modes"][mode_id] for h in clean_entries]
        last_clean_digest = base_modes[-1]["state_digest"]
        digest_matches_history = current["state_digest"] == last_clean_digest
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

        base_ns_vals = [float(b["ns_per_op"]) for b in base_modes]
        base_p99_vals = [float(b["p99_us"]) for b in base_modes]
        base_ns_op = median_round(base_ns_vals)
        base_p99 = median_round(base_p99_vals)
        base_ops_sec = median_round([float(b["ops_per_sec"]) for b in base_modes])
        base_alloc_tx = median_round([float(b["alloc_bytes_per_tx"]) for b in base_modes])

        base_alloc_cnt_vals = [
            float(b["alloc_count_per_tx"])
            for b in base_modes
            if isinstance(b.get("alloc_count_per_tx"), (int, float))
            and not isinstance(b.get("alloc_count_per_tx"), bool)
        ]
        base_alloc_cnt_tx = (
            median_round(base_alloc_cnt_vals) if base_alloc_cnt_vals else None
        )
        base_ns_mad_pct = mad_pct(base_ns_vals)
        base_p99_mad_pct = mad_pct(base_p99_vals)

        base_ins_vals = [
            float(b["derived_counters"]["instructions_per_op"])
            for b in base_modes
            if isinstance(b.get("derived_counters"), dict)
            and isinstance(
                b["derived_counters"].get("instructions_per_op"), (int, float)
            )
            and not isinstance(b["derived_counters"].get("instructions_per_op"), bool)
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
        alloc_cnt_delta = (
            pct_delta(current["alloc_count_per_tx"], base_alloc_cnt_tx)
            if base_alloc_cnt_tx is not None
            else None
        )

        if hw_pmc_available:
            noise_mode = "hardware_pmc"
            eff_ns_thresh = round(
                min(
                    MAX_MAD_THRESHOLD_CAP_PCT,
                    max(latency_threshold_pct, 3.0 * base_ns_mad_pct),
                ),
                3,
            )
            eff_p99_thresh = round(
                min(
                    MAX_MAD_THRESHOLD_CAP_PCT,
                    max(latency_threshold_pct, 3.0 * base_p99_mad_pct),
                ),
                3,
            )
        else:
            noise_mode = (
                "vm_strict_wall_clock" if strict_wall_clock else "vm_fallback_advisory"
            )
            eff_ns_thresh = round(
                min(
                    MAX_MAD_THRESHOLD_CAP_PCT,
                    max(vm_latency_threshold_pct, 3.0 * base_ns_mad_pct),
                ),
                3,
            )
            eff_p99_thresh = round(
                min(
                    MAX_MAD_THRESHOLD_CAP_PCT,
                    max(vm_latency_threshold_pct, 3.0 * base_p99_mad_pct),
                ),
                3,
            )

        mode_hard_regs: list[dict[str, Any]] = []
        mode_lat_cands: list[dict[str, Any]] = []

        if alloc_delta is not None and alloc_delta > alloc_threshold_pct:
            mode_hard_regs.append(
                {
                    "code": "REGRESSION_DETECTED",
                    "mode_id": mode_id,
                    "metric": "alloc_bytes_per_tx",
                    "current": current["alloc_bytes_per_tx"],
                    "baseline": base_alloc_tx,
                    "delta_pct": alloc_delta,
                    "threshold_pct": alloc_threshold_pct,
                }
            )
        if alloc_cnt_delta is not None and alloc_cnt_delta > alloc_threshold_pct:
            mode_hard_regs.append(
                {
                    "code": "REGRESSION_DETECTED",
                    "mode_id": mode_id,
                    "metric": "alloc_count_per_tx",
                    "current": current["alloc_count_per_tx"],
                    "baseline": base_alloc_cnt_tx,
                    "delta_pct": alloc_cnt_delta,
                    "threshold_pct": alloc_threshold_pct,
                }
            )
        if ins_delta is not None and ins_delta > instructions_threshold_pct:
            mode_hard_regs.append(
                {
                    "code": "REGRESSION_DETECTED",
                    "mode_id": mode_id,
                    "metric": "instructions_per_op",
                    "current": curr_ins_op,
                    "baseline": base_ins_op,
                    "delta_pct": ins_delta,
                    "threshold_pct": instructions_threshold_pct,
                }
            )
        if ns_delta is not None and ns_delta > eff_ns_thresh:
            mode_lat_cands.append(
                {
                    "code": "REGRESSION_DETECTED",
                    "mode_id": mode_id,
                    "metric": "ns_per_op",
                    "current": current["ns_per_op"],
                    "baseline": base_ns_op,
                    "delta_pct": ns_delta,
                    "threshold_pct": eff_ns_thresh,
                }
            )
        if p99_delta is not None and p99_delta > eff_p99_thresh:
            p99_confirmed = (
                hw_pmc_available
                or strict_wall_clock
                or (ns_delta is not None and ns_delta > latency_threshold_pct)
                or p99_delta > vm_p99_hard_threshold_pct
            )
            if p99_confirmed:
                mode_lat_cands.append(
                    {
                        "code": "REGRESSION_DETECTED",
                        "mode_id": mode_id,
                        "metric": "p99_us",
                        "current": current["p99_us"],
                        "baseline": base_p99,
                        "delta_pct": p99_delta,
                        "threshold_pct": eff_p99_thresh,
                    }
                )

        phase_deltas: dict[str, dict[str, float | None]] = {}
        for pname, pdata in current["phases"].items():
            bp_runs = [
                b["phases"][pname]
                for b in base_modes
                if isinstance(b.get("phases"), dict)
                and isinstance(b["phases"].get(pname), dict)
                and isinstance(b["phases"][pname].get("ns_per_op"), (int, float))
                and isinstance(b["phases"][pname].get("p99_us"), (int, float))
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

        hard_regressions.extend(mode_hard_regs)
        latency_candidates.extend(mode_lat_cands)
        current["baseline_comparison"] = {
            "baseline_samples": len(clean_entries),
            "cohort_key": {
                "mode_id": mode_id,
                "scale": scale,
                "rayon_threads": rayon_threads,
                "expected_state_digest": curr_pin,
            },
            "noise_mode": noise_mode,
            "effective_thresholds": {
                "alloc_bytes_per_tx_pct": alloc_threshold_pct,
                "alloc_count_per_tx_pct": alloc_threshold_pct,
                "instructions_per_op_pct": instructions_threshold_pct,
                "ns_per_op_pct": eff_ns_thresh,
                "p99_us_pct": eff_p99_thresh,
                "baseline_ns_mad_pct": base_ns_mad_pct,
                "baseline_p99_mad_pct": base_p99_mad_pct,
                "mad_cap_pct": MAX_MAD_THRESHOLD_CAP_PCT,
            },
            "baseline_ns_per_op": base_ns_op,
            "delta_ns_per_op_pct": ns_delta,
            "baseline_ops_per_sec": base_ops_sec,
            "baseline_p99_us": base_p99,
            "delta_p99_us_pct": p99_delta,
            "baseline_instructions_per_op": base_ins_op,
            "delta_instructions_per_op_pct": ins_delta,
            "baseline_alloc_bytes_per_tx": base_alloc_tx,
            "delta_alloc_bytes_per_tx_pct": alloc_delta,
            "baseline_alloc_count_per_tx": base_alloc_cnt_tx,
            "delta_alloc_count_per_tx_pct": alloc_cnt_delta,
            "digest_matches_history": digest_matches_history,
            "phase_deltas": phase_deltas,
            "confirming_rerun": None,
            "status": (
                "CRITICAL_PARITY_DIVERGENCE"
                if not digest_matches_history
                else ("REGRESSION_DETECTED" if mode_hard_regs else "PASS")
            ),
        }

    return hard_regressions, latency_candidates, parity_divergences


def classify_confirmed_latency(
    *,
    mode_id: str,
    initial_candidates: list[dict[str, Any]],
    confirm_candidates: list[dict[str, Any]],
    hw_pmc_available: bool,
    strict_wall_clock: bool,
    mode_has_alloc_regression: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Classify latency breaches after confirming re-run into regressions vs advisories."""
    initial_by_metric = {c["metric"]: c for c in initial_candidates}
    confirm_by_metric = {c["metric"]: c for c in confirm_candidates}
    persisted_metrics = sorted(set(initial_by_metric) & set(confirm_by_metric))
    if not persisted_metrics:
        return [], []

    regressions: list[dict[str, Any]] = []
    advisories: list[dict[str, str]] = []

    alloc_note = (
        "allocation regression also detected on this mode"
        if mode_has_alloc_regression
        else "deterministic alloc_bytes/tx within budget"
    )

    for metric in persisted_metrics:
        c1 = initial_by_metric[metric]
        c2 = confirm_by_metric[metric]
        severe_both = (
            float(c1["delta_pct"]) >= VM_SEVERE_LATENCY_THRESHOLD_PCT
            and float(c2["delta_pct"]) >= VM_SEVERE_LATENCY_THRESHOLD_PCT
        )
        if hw_pmc_available or strict_wall_clock or severe_both:
            reg = dict(c2)
            reg["confirmed_by_rerun"] = True
            reg["initial_delta_pct"] = c1["delta_pct"]
            regressions.append(reg)
        else:
            advisories.append(
                {
                    "code": "VM_LATENCY_ADVISORY",
                    "detail": (
                        f"{mode_id}.{metric}: +{c1['delta_pct']:.2f}% then "
                        f"+{c2['delta_pct']:.2f}% (threshold +{c2['threshold_pct']:.1f}%, "
                        f"{alloc_note}; advisory without hardware PMCs)"
                    ),
                }
            )
    return regressions, advisories


def build_speedrunner_table(modes: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Build Brendan Gregg Speedrunner Ranked Optimization Table across all phases."""
    rows: list[dict[str, Any]] = []
    total_wall_ms = sum(
        float(p["elapsed_ms"]) for m in modes.values() for p in m["phases"].values()
    )

    for mode_id, mdata in modes.items():
        mode_wall_ms = sum(float(p["elapsed_ms"]) for p in mdata["phases"].values())
        phase_deltas = (mdata.get("baseline_comparison") or {}).get("phase_deltas") or {}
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
# Expanded Secret Redaction, Markdown Digest & Controlled Telegram Alerts
# ---------------------------------------------------------------------------


def fmt_delta(val: float | None) -> str:
    if val is None:
        return "n/a"
    sign = "+" if val >= 0 else ""
    return f"{sign}{val:.2f}%"


def _is_secret_key_name(key: str) -> bool:
    key_norm = key.lower().replace("-", "_")
    return any(k in key_norm for k in SECRET_KEY_KEYWORDS)


def _redact_ident_assign(match: re.Match[str]) -> str:
    if _is_secret_key_name(match.group(1)):
        return f"{match.group(1)}{match.group(2)}[REDACTED]"
    return match.group(0)


def _redact_json_field(match: re.Match[str]) -> str:
    if _is_secret_key_name(match.group(1)):
        return f'"{match.group(1)}"{match.group(2)}"[REDACTED]"'
    return match.group(0)


def scrub_secrets(text: str, token: str | None = None) -> str:
    """Linear-time O(N) secret scrubber (ReDoS-safe, bounded to 64 KiB)."""
    out = text[:MAX_SCRUB_CHARS]
    if token:
        out = out.replace(token, "[REDACTED]")
    out = TELEGRAM_URL_SECRET_RE.sub(r"\1[REDACTED]", out)
    out = TELEGRAM_RAW_TOKEN_RE.sub("[REDACTED_TOKEN]", out)
    out = GITHUB_TOKEN_RE.sub("[REDACTED_TOKEN]", out)
    out = URI_CRED_RE.sub(r"\1[REDACTED]@", out)
    out = JSON_FIELD_RE.sub(_redact_json_field, out)
    out = AUTH_HEADER_SECRET_RE.sub(r"\1[REDACTED]", out)
    out = BEARER_SECRET_RE.sub(r"\1[REDACTED]", out)
    out = IDENT_ASSIGN_RE.sub(_redact_ident_assign, out)
    return out


def render_markdown_report(report: dict[str, Any]) -> str:
    lines: list[str] = []
    status = report.get("status", "UNKNOWN")
    lines.append("# Challenger Dual-Mode Performance Factory Report")
    lines.append("")
    lines.append(f"- **Verdict:** `{status}` (`ok={report.get('ok')}`)")
    dirty_str = " (DIRTY)" if report.get("git_dirty") else ""
    lines.append(
        f"- **Timestamp (UTC):** `{report.get('as_of')}` | "
        f"**Git SHA:** `{report.get('git_sha')}`{dirty_str}"
    )
    prov = report.get("binary_provenance")
    if isinstance(prov, dict):
        sha = str(prov.get("build_git_sha", "unknown"))
        lines.append(
            f"- **Binary Provenance:** `{sha[:12]}` "
            f"(dirty=`{prov.get('build_git_dirty')}`, rebuilt=`{prov.get('rebuilt', False)}`)"
        )
    host = report.get("host") or {}
    lines.append(
        f"- **Host:** `{host.get('hostname', 'unknown')}` "
        f"(`{host.get('cpu_model', 'unknown')}`, {host.get('cpu_count', '?')} CPUs, "
        f"kernel `{host.get('kernel', 'unknown')}`)"
    )
    lines.append(
        f"- **Sampling:** median-of-{report.get('runs')} "
        f"(scale={report.get('scale')}, threads={report.get('rayon_threads', 'auto')})"
    )
    lines.append("")

    if report.get("error"):
        err_sum = report.get("error_summary") or {}
        lines.append("## CRITICAL Benchmark Failure")
        lines.append("")
        lines.append(
            f"- **Stage:** `{err_sum.get('stage', 'unknown')}` | "
            f"**Category:** `{err_sum.get('error_category', 'Error')}` | "
            f"**Return Code:** `{err_sum.get('return_code')}`"
        )
        lines.append("")

    if report.get("modes"):
        lines.append("## Dual-Mode Benchmark Summary")
        lines.append("")
        lines.append(
            "| Mode | Sub-1s | ns/op | ops/s | tx/s | p50 (us) | p99 (us) | alloc B/tx | Δ ns/op | Δ p99 | Δ alloc | State Digest |"
        )
        lines.append(
            "| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |"
        )
        for mode_id, m in report["modes"].items():
            bc = m.get("baseline_comparison") or {}
            lines.append(
                f"| `{mode_id}` | `{m['is_subsecond']}` | "
                f"{m['ns_per_op']:,.1f} | {m['ops_per_sec']:,.1f} | {m['tx_per_sec']:,.1f} | "
                f"{m['p50_us']:,.1f} | {m['p99_us']:,.1f} | {m['alloc_bytes_per_tx']:,.1f} | "
                f"{fmt_delta(bc.get('delta_ns_per_op_pct'))} | {fmt_delta(bc.get('delta_p99_us_pct'))} | "
                f"{fmt_delta(bc.get('delta_alloc_bytes_per_tx_pct'))} | "
                f"`{m['state_digest'][:16]}...` |"
            )
        lines.append("")

    iso = report.get("isolation")
    if isinstance(iso, dict):
        lines.append("## Cross-Mode Isolation Gate (`mainnet -> alphanet -> mainnet`)")
        lines.append("")
        lines.append(
            f"- **Checked:** `{iso.get('checked', False)}` | "
            f"**Zero Mode Leakage:** `{iso.get('zero_mode_leakage', False)}` "
            f"(mainnet defaults untouched=`{iso.get('mainnet_config_untouched')}`, "
            f"alphanet tuning isolated=`{iso.get('alphanet_subsecond_isolated')}`, "
            f"codec main/workers restored=`{iso.get('codec_mantissa_scale_restored')}`/"
            f"`{iso.get('codec_worker_threads_restored')}`)"
        )
        for chk in iso.get("checks") or []:
            lines.append(f"  - `{chk}`")
        lines.append("")

    if report.get("speedrunner_table"):
        lines.append("## Brendan Gregg Speedrunner Ranked Optimization Table")
        lines.append("")
        lines.append("Ordered by wall-clock share (highest Amdahl's Law payoff first):")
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

    if report.get("modes"):
        lines.append("## Hardware & Kernel Counter Telemetry")
        lines.append("")
        pmc = report.get("pmc_status") or {}
        lines.append(
            f"- **Hardware PMCs:** `{pmc.get('hw_pmc_available')}` | "
            f"**Software PMCs:** `{pmc.get('sw_pmc_available')}` | "
            f"`perf_event_paranoid={pmc.get('perf_event_paranoid')}` | "
            f"`kptr_restrict={pmc.get('kptr_restrict')}`"
        )
        if pmc.get("fallback_reason"):
            lines.append(
                f"- **Counter Mode:** `wait4() rusage fallback` ({pmc['fallback_reason']})"
            )
        lines.append("")
        lines.append(
            "| Mode | instructions/op | cycles/op | IPC | branch-miss % | task-clock (ms) | page-faults | max RSS (KB) |"
        )
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for mode_id, m in report["modes"].items():
            c = m.get("counters") or {}
            d = m.get("derived_counters") or {}
            ins_s = (
                f"{d['instructions_per_op']:,.1f}"
                if d.get("instructions_per_op") is not None
                else "n/a"
            )
            cyc_s = (
                f"{d['cycles_per_op']:,.1f}"
                if d.get("cycles_per_op") is not None
                else "n/a"
            )
            ipc_s = f"{d['ipc']:.3f}" if d.get("ipc") is not None else "n/a"
            bm_s = (
                f"{d['branch_miss_pct']:.3f}%"
                if d.get("branch_miss_pct") is not None
                else "n/a"
            )
            tc_s = f"{c['task_clock_ms']:,.2f}" if "task_clock_ms" in c else "n/a"
            pf_s = f"{int(c['page_faults']):,}" if "page_faults" in c else "n/a"
            rss_s = f"{int(c['max_rss_kb']):,}" if "max_rss_kb" in c else "n/a"
            lines.append(
                f"| `{mode_id}` | {ins_s} | {cyc_s} | {ipc_s} | {bm_s} | {tc_s} | {pf_s} | {rss_s} |"
            )
        lines.append("")

    if report.get("parity_divergences"):
        lines.append("## CRITICAL Parity Divergences")
        lines.append("")
        for p in report["parity_divergences"]:
            lines.append(f"- **`{p['code']}`** (`{p['mode_id']}`): {p['reason']}")
        lines.append("")

    if report.get("regressions"):
        lines.append("## Performance Regressions")
        lines.append("")
        for r in report["regressions"]:
            lines.append(
                f"- **`{r['code']}`** (`{r['mode_id']}.{r['metric']}`): "
                f"{r['current']} vs baseline {r['baseline']} "
                f"(`+{r['delta_pct']:.2f}%` > `+{r['threshold_pct']:.1f}%`)"
            )
        lines.append("")

    if report.get("warnings"):
        lines.append("## Mechanism & Profiler Warnings")
        lines.append("")
        for w in report["warnings"]:
            lines.append(f"- **`{w['code']}`**: {scrub_secrets(str(w['detail']))}")
        lines.append("")

    return "\n".join(lines)


def load_telegram_credentials(
    env_file: Path, chat_id_override: str | None = None
) -> tuple[str | None, str | None, dict[str, Any]]:
    """Read & validate Telegram credentials from env file without exposing secrets."""
    env_values: dict[str, str] = {}
    exists = False
    read_error: str | None = None
    try:
        exists = env_file.exists()
        if exists:
            for raw_line in env_file.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k:
                    env_values[k] = v
    except OSError as exc:
        read_error = type(exc).__name__

    raw_token = (
        env_values.get("TELEGRAM_BOT_TOKEN")
        or os.environ.get("TELEGRAM_BOT_TOKEN")
        or None
    )
    token_valid = bool(raw_token and TELEGRAM_TOKEN_RE.match(raw_token))
    token = raw_token if token_valid else None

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

    diagnostics = {
        "env_file_path": str(env_file),
        "env_file_exists": exists,
        "env_read_error": read_error,
        "bot_token_present": bool(raw_token),
        "bot_token_format_valid": token_valid,
        "chat_id_present": bool(chat_id),
        "chat_id_source": chat_id_source,
    }
    return token, chat_id, diagnostics


def format_telegram_alert(report: dict[str, Any]) -> str:
    """Format a controlled, secret-scrubbed Telegram alert strictly <= 3800 chars.

    NEVER includes raw exception messages or child-process stdout/stderr text.
    """
    status = report.get("status", "UNKNOWN")
    header_icon = {
        "PASS": "[OK]",
        "REGRESSION_DETECTED": "[REGRESSION]",
        "UNPINNED_EXPLORATORY": "[UNPINNED]",
        "CRITICAL_PARITY_DIVERGENCE": "[CRITICAL PARITY]",
        "CRITICAL_MODE_LEAKAGE": "[CRITICAL LEAKAGE]",
        "CRITICAL_BENCH_FAILURE": "[CRITICAL BENCH FAILURE]",
    }.get(status, f"[{status}]")

    dirty_tag = " [DIRTY]" if report.get("git_dirty") else ""
    host = report.get("host") or {}
    lines = [
        f"{header_icon} Challenger Perf Factory ({report.get('git_sha', 'unknown')}{dirty_tag})",
        f"Host: {host.get('hostname', 'unknown')} | runs={report.get('runs')} scale={report.get('scale')}",
    ]

    # Strictly controlled failure summary ONLY (stage + category + integer return_code + report path)
    err_sum = report.get("error_summary")
    if isinstance(err_sum, dict):
        stage = str(err_sum.get("stage", "unknown"))
        category = str(err_sum.get("error_category", "Error"))
        rc_val = err_sum.get("return_code")
        rc_part = f" rc={rc_val}" if isinstance(rc_val, int) else ""
        rpath = err_sum.get("report_path")
        path_part = f" | diagnostics: {rpath}" if rpath else ""
        lines.append(f"! Failure stage={stage} category={category}{rc_part}{path_part}")

    for mode_id, m in (report.get("modes") or {}).items():
        bc = m.get("baseline_comparison") or {}
        delta_ns = fmt_delta(bc.get("delta_ns_per_op_pct"))
        delta_p99 = fmt_delta(bc.get("delta_p99_us_pct"))
        delta_alloc = fmt_delta(bc.get("delta_alloc_bytes_per_tx_pct"))
        lines.append(
            f"- {mode_id}: {m['ns_per_op']:,.1f} ns/op ({m['ops_per_sec']:,.0f} ops/s, "
            f"{m['tx_per_sec']:,.0f} tx/s, p99 {m['p99_us']:,.0f}us) "
            f"[Δns={delta_ns}, Δp99={delta_p99}, Δalloc={delta_alloc}] "
            f"digest={m['state_digest'][:12]}"
        )

    iso = report.get("isolation")
    if isinstance(iso, dict):
        lines.append(f"Isolation: zero_mode_leakage={iso.get('zero_mode_leakage')}")

    for p in (report.get("parity_divergences") or [])[:4]:
        lines.append(f"! {p['code']} ({p['mode_id']}): {p['reason']}")

    for r in (report.get("regressions") or [])[:6]:
        lines.append(
            f"! REGRESSION {r['mode_id']}.{r['metric']}: "
            f"+{r['delta_pct']:.2f}% (limit +{r['threshold_pct']:.1f}%)"
        )

    top_rows = (report.get("speedrunner_table") or [])[:3]
    if top_rows:
        hot = ", ".join(
            f"#{r['rank']} {r['mode_id'].split('_')[0]}.{r['phase']} ({r['global_share_pct']:.0f}%)"
            for r in top_rows
        )
        lines.append(f"Top hotspots: {hot}")

    if report.get("warnings"):
        codes = ", ".join(sorted({str(w["code"]) for w in report["warnings"]}))
        lines.append(f"Warnings: {codes}")

    msg = scrub_secrets("\n".join(lines))
    if len(msg) > MAX_TELEGRAM_CHARS:
        suffix = "\n...[truncated]"
        msg = msg[: MAX_TELEGRAM_CHARS - len(suffix)] + suffix
    return msg


def send_telegram_message(token: str, chat_id: str, text: str) -> None:
    if not TELEGRAM_TOKEN_RE.match(token):
        raise ValueError("invalid Telegram bot token format")
    bounded_text = text[:MAX_TELEGRAM_CHARS]
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps(
        {"chat_id": chat_id, "text": bounded_text, "disable_web_page_preview": True}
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
    except Exception as exc:
        safe_msg = scrub_secrets(f"{type(exc).__name__}: {exc}", token)
        raise RuntimeError(f"Telegram delivery failed: {safe_msg}") from None


# ---------------------------------------------------------------------------
# Host & Atomic Persistence Helpers
# ---------------------------------------------------------------------------


def collect_host_info(perf_caps: PerfCapabilities | None) -> dict[str, Any]:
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
        "perf_event_paranoid": perf_caps.perf_event_paranoid if perf_caps else None,
        "kptr_restrict": perf_caps.kptr_restrict if perf_caps else None,
    }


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


def persist_reports_and_history(
    output_dir: Path,
    report: dict[str, Any],
    *,
    append_history: bool,
    seed_history_ok_override: bool = False,
) -> tuple[Path, Path]:
    """Atomically persist JSON + Markdown reports and conditionally append clean history."""
    json_out = output_dir / "latest_report.json"
    md_out = output_dir / "latest_report.md"
    atomic_write_text(json_out, json.dumps(report, indent=2) + "\n")
    atomic_write_text(md_out, render_markdown_report(report) + "\n")

    if append_history:
        history_path = output_dir / "history.jsonl"
        history_record = {
            "as_of": report["as_of"],
            "git_sha": report["git_sha"],
            "git_dirty": bool(report.get("git_dirty", False)),
            "ok": True if seed_history_ok_override else bool(report["ok"]),
            "status": report["status"],
            "scale": report["scale"],
            "runs": report["runs"],
            "rayon_threads": report.get("rayon_threads"),
            "modes": {
                mid: {
                    "ns_per_op": m["ns_per_op"],
                    "ops_per_sec": m["ops_per_sec"],
                    "ns_per_tx": m["ns_per_tx"],
                    "tx_per_sec": m["tx_per_sec"],
                    "p50_us": m["p50_us"],
                    "p99_us": m["p99_us"],
                    "alloc_bytes_per_tx": m["alloc_bytes_per_tx"],
                    "alloc_count_per_tx": m.get("alloc_count_per_tx"),
                    "state_digest": m["state_digest"],
                    "expected_state_digest": m.get("expected_state_digest"),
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
                for mid, m in (report.get("modes") or {}).items()
            },
            "zero_mode_leakage": (
                report["isolation"].get("zero_mode_leakage")
                if isinstance(report.get("isolation"), dict)
                else None
            ),
        }
        with history_path.open("a", encoding="utf-8") as hf:
            hf.write(json.dumps(history_record, separators=(",", ":")) + "\n")

    return json_out, md_out


def deliver_telegram_post_persist(
    args: argparse.Namespace,
    report: dict[str, Any],
    json_out: Path,
) -> tuple[str | None, dict[str, Any]]:
    """Handle Telegram dry-run or live delivery AFTER reports are safely persisted."""
    has_vm_advisory = any(
        w.get("code") == "VM_LATENCY_ADVISORY" for w in (report.get("warnings") or [])
    )
    wants_dry_run = bool(args.telegram_dry_run)
    wants_live = bool(args.telegram) or (
        bool(args.alert_on_regression_only)
        and (
            report.get("status") not in ("PASS", "UNPINNED_EXPLORATORY")
            or has_vm_advisory
        )
    )

    if not wants_dry_run and not wants_live:
        return None, {"mode": "none", "sent": False}

    telegram_text = format_telegram_alert(report)
    token, chat_id, tg_diag = load_telegram_credentials(
        args.env_file, args.telegram_chat_id
    )
    telegram_meta: dict[str, Any] = {
        "mode": "dry_run" if wants_dry_run else "live",
        "sent": False,
        "credentials": tg_diag,
    }

    if wants_dry_run:
        telegram_meta["preview"] = telegram_text
    elif wants_live:
        if not token or not chat_id:
            err_msg = (
                f"bot_token_present={tg_diag['bot_token_present']}, "
                f"bot_token_format_valid={tg_diag['bot_token_format_valid']}, "
                f"chat_id_present={tg_diag['chat_id_present']}"
            )
            telegram_meta["telegram_error"] = err_msg
            report["warnings"].append(
                {"code": "TELEGRAM_CREDENTIALS_MISSING", "detail": err_msg}
            )
        else:
            try:
                send_telegram_message(token, chat_id, telegram_text)
                telegram_meta["sent"] = True
            except Exception as exc:
                safe_err = scrub_secrets(str(exc), token)
                telegram_meta["telegram_error"] = safe_err
                report["warnings"].append(
                    {"code": "TELEGRAM_DELIVERY_FAILED", "detail": safe_err}
                )

    report["telegram"] = telegram_meta
    atomic_write_text(json_out, json.dumps(report, indent=2) + "\n")
    return telegram_text, telegram_meta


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
        help=f"Number of measured runs per mode for median-of-N (1..={MAX_RUNS}, default: 5)",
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
        help=f"Deterministic workload scale factor (1..={MAX_SCALE}, default: 1)",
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
        "--cargo-target-dir",
        type=Path,
        default=DEFAULT_CARGO_TARGET_DIR,
        help="Explicit Cargo target directory passed to --target-dir and binary lookup",
    )
    parser.add_argument(
        "--bench-bin",
        type=Path,
        default=None,
        help="Optional custom path to compiled perf-factory-bench binary",
    )
    parser.add_argument(
        "--sync-origin-main",
        action="store_true",
        help=(
            "DESTRUCTIVE (dedicated automated clones ONLY): runs "
            "`git fetch --prune origin main`, `git checkout -f -B main origin/main`, "
            "`git reset --hard origin/main`, and `git clean -fd`, then re-execs "
            "the updated runner when HEAD changes or the tree was dirty"
        ),
    )
    parser.add_argument(
        "--build",
        action="store_true",
        help="Force cargo --release --locked rebuild before benchmarking",
    )
    parser.add_argument(
        "--build-timeout",
        type=int,
        default=300,
        help="Timeout in seconds for cargo --release --locked builds (default: 300)",
    )
    parser.add_argument(
        "--max-wall-seconds",
        type=int,
        default=480,
        help="Overall monotonic wall-clock deadline in seconds (default: 480)",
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
        default=3.0,
        help="Regression threshold for PMC instructions/op increase %% (default: 3.0)",
    )
    parser.add_argument(
        "--alloc-threshold-pct",
        type=float,
        default=2.0,
        help="Deterministic regression threshold for alloc_bytes/count per tx %% (default: 2.0)",
    )
    parser.add_argument(
        "--latency-threshold-pct",
        type=float,
        default=5.0,
        help="Hardware-PMC latency threshold for ns/op and p99 increase %% (default: 5.0)",
    )
    parser.add_argument(
        "--vm-latency-threshold-pct",
        type=float,
        default=15.0,
        help="VM fallback noise-aware threshold for ns/op and p99 increase %% (default: 15.0)",
    )
    parser.add_argument(
        "--strict-wall-clock",
        action="store_true",
        help="Promote confirmed VM fallback wall-clock slowdowns to exit-2 REGRESSION_DETECTED",
    )
    parser.add_argument(
        "--allow-unpinned",
        action="store_true",
        help="Allow unpinned scales (e.g. scale!=1) to PASS when matching a clean 64-hex historical digest",
    )
    parser.add_argument(
        "--seed-unpinned-baseline",
        action="store_true",
        help="Explicitly seed an initial clean history row for an unpinned scale (e.g. scale!=1)",
    )
    parser.add_argument(
        "--record-dirty-history",
        action="store_true",
        help="Explicitly allow recording git_dirty=True runs to history.jsonl (excluded from clean baselines)",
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
        help="Send Telegram alert on regressions, advisories, parity divergence, or failures",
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


def _measure_single_mode(
    *,
    bench_bin: Path,
    cli_mode: str,
    mode_id: str,
    runs: int,
    scale: int,
    threads: int | None,
    perf_caps: PerfCapabilities,
    git_state: GitState,
    deadline: float,
    inject_regression_us: int,
    inject_parity_flip: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]], int | None]:
    run_reports: list[dict[str, Any]] = []
    run_counters: list[dict[str, float]] = []
    observed_threads: int | None = None
    for _ in range(runs):
        step_timeout = remaining_budget_sec(deadline, "bench_exec", 180)
        payload, counters = run_bench_invocation(
            bench_bin,
            cli_mode,
            scale,
            threads,
            perf_caps,
            expected_git_state=git_state,
            timeout=step_timeout,
            inject_regression_us=inject_regression_us,
            inject_parity_flip=inject_parity_flip,
        )
        if isinstance(payload.get("rayon_threads"), int):
            observed_threads = int(payload["rayon_threads"])
        run_reports.append(payload["modes"][mode_id])
        run_counters.append(counters)

    agg_mode, mode_parity = aggregate_mode_runs(mode_id, run_reports, run_counters)
    return agg_mode, mode_parity, observed_threads


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    as_of = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    reexeced = os.environ.get("PERF_FACTORY_REEXECED") == "1"
    deadline = time.monotonic() + int(args.max_wall_seconds)
    current_stage = "cli_validation"

    prev_sigterm = None
    sigterm_installed = False

    def _handle_sigterm(_signum: int, _frame: Any) -> None:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise BenchTerminatedError(f"received SIGTERM during stage '{current_stage}'")

    if threading.current_thread() is threading.main_thread():
        prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
        sigterm_installed = True

    perf_caps: PerfCapabilities | None = None
    git_state: GitState | None = None
    # Minimal fallback initialized BEFORE try: so early host_probe failures still persist cleanly
    host_info: dict[str, Any] = {
        "hostname": "unknown",
        "kernel": "unknown",
        "arch": "unknown",
        "cpu_model": "unknown",
        "cpu_count": 1,
        "perf_event_paranoid": None,
        "kptr_restrict": None,
    }
    binary_provenance: dict[str, Any] | None = None
    warnings: list[dict[str, str]] = []
    aggregated_modes: dict[str, dict[str, Any]] = {}
    isolation_report: dict[str, Any] | None = None
    regressions: list[dict[str, Any]] = []
    parity_divergences: list[dict[str, Any]] = []
    stack_profiles: dict[str, Any] = {}
    observed_rayon_threads: int = args.threads or 1
    fault_injected = bool(args.inject_regression_us > 0 or args.inject_parity_flip)
    should_append_history = (not args.no_history_append) and (not fault_injected)
    seed_history_ok = False

    try:
        try:
            current_stage = "cli_validation"
            if not (1 <= args.runs <= MAX_RUNS):
                raise ValueError(f"--runs must be in 1..={MAX_RUNS}, got {args.runs}")
            if not (1 <= args.scale <= MAX_SCALE):
                raise ValueError(f"--scale must be in 1..={MAX_SCALE}, got {args.scale}")
            if args.warmup < 0 or args.warmup > 10:
                raise ValueError(f"--warmup must be in 0..=10, got {args.warmup}")
            if args.history_window < 1:
                raise ValueError("--history-window must be >= 1")
            if args.build_timeout < 10:
                raise ValueError("--build-timeout must be >= 10")
            min_wall = 5 if reexeced else 30
            if args.max_wall_seconds < min_wall:
                raise ValueError(f"--max-wall-seconds must be >= {min_wall}")
            if args.threads is not None and args.threads < 1:
                raise ValueError("--threads must be >= 1")

            args.output_dir.mkdir(parents=True, exist_ok=True)

            if args.sync_origin_main:
                current_stage = "git_sync"
                pre_sha, pre_dirty, post_sha = sync_origin_main(
                    REPO_ROOT, deadline=deadline
                )
                if (post_sha != pre_sha or pre_dirty) and not reexeced:
                    rem_wall = math.floor(deadline - time.monotonic())
                    if rem_wall < 5:
                        raise TimeoutError(
                            "Insufficient remaining wall-clock budget after --sync-origin-main"
                        )
                    raw_argv = list(argv) if argv is not None else list(sys.argv[1:])
                    reexec_argv = _strip_sync_and_wall_args(raw_argv) + [
                        "--max-wall-seconds",
                        str(rem_wall),
                    ]
                    updated_runner = (
                        REPO_ROOT / "scripts" / "perf_factory" / "run_perf_factory.py"
                    )
                    reexec_env = dict(os.environ)
                    reexec_env["PERF_FACTORY_REEXECED"] = "1"
                    report_path = args.output_dir / "latest_report.json"
                    pre_reexec_sig = _report_stat_sig(report_path)
                    reexec_timeout = max(1, rem_wall)
                    proc = subprocess.Popen(
                        [sys.executable, str(updated_runner), *reexec_argv],
                        env=reexec_env,
                        start_new_session=True,
                    )
                    try:
                        child_rc = int(proc.wait(timeout=reexec_timeout))
                    except subprocess.TimeoutExpired:
                        if sigterm_installed:
                            signal.signal(signal.SIGTERM, signal.SIG_IGN)
                        grace_rc = _terminate_reexec_child(proc)
                        fresh_report, child_rep = _read_fresh_reexec_report(
                            report_path, pre_reexec_sig
                        )
                        if (
                            grace_rc == EXIT_CRITICAL
                            and fresh_report
                            and child_rep is not None
                            and str(child_rep.get("status", "")).startswith("CRITICAL_")
                        ):
                            return EXIT_CRITICAL
                        raise TimeoutError(
                            f"Re-executed runner exceeded --max-wall-seconds deadline ({reexec_timeout}s)"
                        )
                    except BaseException as exc:
                        if sigterm_installed:
                            signal.signal(signal.SIGTERM, signal.SIG_IGN)
                        grace_rc = _terminate_reexec_child(proc)
                        if isinstance(exc, BenchTerminatedError):
                            fresh_report, child_rep = _read_fresh_reexec_report(
                                report_path, pre_reexec_sig
                            )
                            if (
                                grace_rc == EXIT_CRITICAL
                                and fresh_report
                                and child_rep is not None
                                and str(child_rep.get("status", "")).startswith("CRITICAL_")
                            ):
                                return EXIT_CRITICAL
                        raise

                    fresh_report, child_rep = _read_fresh_reexec_report(
                        report_path, pre_reexec_sig
                    )

                    if child_rc in (EXIT_OK, EXIT_REGRESSION, EXIT_UNPINNED):
                        if (
                            fresh_report
                            and child_rep is not None
                            and (
                                child_rep.get("git_full_sha") == post_sha
                                or child_rep.get("git_sha") == post_sha[:7]
                            )
                        ):
                            return child_rc
                        raise SubprocessFailedError(
                            f"Re-executed runner exited {child_rc} without persisting matching report",
                            return_code=child_rc,
                        )

                    if (
                        child_rc == EXIT_CRITICAL
                        and fresh_report
                        and child_rep is not None
                        and str(child_rep.get("status", "")).startswith("CRITICAL_")
                    ):
                        return child_rc

                    raise SubprocessFailedError(
                        f"Re-executed runner exited {child_rc} without persisting report",
                        return_code=child_rc,
                    )

            current_stage = "git_probe"
            git_state = collect_git_state(
                REPO_ROOT,
                timeout=10,
                deadline=deadline,
            )
            if git_state.dirty:
                warnings.append(
                    {
                        "code": "DIRTY_WORKING_TREE",
                        "detail": (
                            "git working tree is dirty; forced fresh rebuild and excluded run "
                            "from clean history baselines"
                        ),
                    }
                )

            current_stage = "pmc_probe"
            perf_caps = probe_perf_capabilities(
                timeout=remaining_budget_sec(deadline, "pmc_probe", 10)
            )

            current_stage = "host_probe"
            host_info = collect_host_info(perf_caps)
            observed_rayon_threads = args.threads or int(host_info.get("cpu_count") or 1)

            if not perf_caps.hw_pmc_available:
                warnings.append(
                    {
                        "code": "PERF_PMC_FALLBACK",
                        "detail": scrub_secrets(
                            f"{perf_caps.fallback_reason or 'hardware PMCs unavailable'}; "
                            "using kernel wait4() rusage + deterministic alloc_bytes/count telemetry"
                        ),
                    }
                )

            current_stage = "cargo_build"
            bench_bin, binary_provenance = ensure_bench_binary(
                args.bench_bin,
                cargo_target_dir=args.cargo_target_dir,
                force_build=args.build,
                git_state=git_state,
                build_timeout=args.build_timeout,
                deadline=deadline,
            )

            sandwich_mainnet_digest: str | None = None
            sandwich_alphanet_digest: str | None = None

            current_stage = "bench_exec"
            warmup_count = max(args.warmup, 1 if args.mode == "both" else 0)
            for w_idx in range(warmup_count):
                payload, _ = run_bench_invocation(
                    bench_bin,
                    args.mode,
                    args.scale,
                    args.threads,
                    perf_caps,
                    expected_git_state=git_state,
                    timeout=remaining_budget_sec(deadline, "bench_exec", 180),
                    inject_regression_us=args.inject_regression_us,
                    inject_parity_flip=args.inject_parity_flip,
                )
                if isinstance(payload.get("rayon_threads"), int):
                    observed_rayon_threads = int(payload["rayon_threads"])
                if args.mode == "both" and w_idx == warmup_count - 1:
                    isolation_report = payload.get("isolation")
                    p_modes = payload.get("modes", {})
                    if "mainnet_rippled_modern" in p_modes:
                        sandwich_mainnet_digest = p_modes["mainnet_rippled_modern"][
                            "state_digest"
                        ]
                    if "alphanet_350ms" in p_modes:
                        sandwich_alphanet_digest = p_modes["alphanet_350ms"]["state_digest"]

            target_modes = ["mainnet", "alphanet"] if args.mode == "both" else [args.mode]
            mode_key_map = {
                "mainnet": "mainnet_rippled_modern",
                "alphanet": "alphanet_350ms",
            }
            reverse_cli_map = {v: k for k, v in mode_key_map.items()}

            for cli_mode in target_modes:
                mode_id = mode_key_map[cli_mode]
                agg_mode, mode_parity, obs_t = _measure_single_mode(
                    bench_bin=bench_bin,
                    cli_mode=cli_mode,
                    mode_id=mode_id,
                    runs=args.runs,
                    scale=args.scale,
                    threads=args.threads,
                    perf_caps=perf_caps,
                    git_state=git_state,
                    deadline=deadline,
                    inject_regression_us=args.inject_regression_us,
                    inject_parity_flip=args.inject_parity_flip,
                )
                if obs_t is not None:
                    observed_rayon_threads = obs_t
                aggregated_modes[mode_id] = agg_mode
                parity_divergences.extend(mode_parity)

                if (
                    perf_caps.hw_pmc_available
                    and agg_mode["derived_counters"].get("instructions_per_op") is None
                ):
                    warnings.append(
                        {
                            "code": "PERF_INSTRUCTIONS_MISSING",
                            "detail": (
                                f"{mode_id}: perf reported hw_pmc_available=True but "
                                "measured instructions counter was empty"
                            ),
                        }
                    )

                if args.profile_stacks:
                    sp = capture_folded_stacks(
                        bench_bin,
                        cli_mode,
                        args.scale,
                        args.threads,
                        args.output_dir,
                        perf_caps,
                        deadline=deadline,
                    )
                    stack_profiles[mode_id] = sp
                    for w in sp.get("warnings", []):
                        warnings.append(
                            {
                                "code": w["code"],
                                "detail": scrub_secrets(f"{mode_id}: {w['detail']}"),
                            }
                        )

            # Fail-closed standalone vs sandwich parity checks for BOTH modes
            for mode_id, sandwich_digest in (
                ("mainnet_rippled_modern", sandwich_mainnet_digest),
                ("alphanet_350ms", sandwich_alphanet_digest),
            ):
                if mode_id in aggregated_modes and args.mode == "both":
                    if sandwich_digest is None:
                        parity_divergences.append(
                            {
                                "code": "CRITICAL_PARITY_DIVERGENCE",
                                "mode_id": mode_id,
                                "reason": "missing_sandwich_digest_in_dual_mode",
                            }
                        )
                    elif aggregated_modes[mode_id]["state_digest"] != sandwich_digest:
                        aggregated_modes[mode_id]["parity_ok"] = False
                        parity_divergences.append(
                            {
                                "code": "CRITICAL_PARITY_DIVERGENCE",
                                "mode_id": mode_id,
                                "reason": "standalone_vs_sandwich_digest_mismatch",
                                "expected_digest": sandwich_digest,
                                "observed_digest": aggregated_modes[mode_id]["state_digest"],
                            }
                        )

            current_stage = "history_compare"
            history_path = args.output_dir / "history.jsonl"
            history = load_history(history_path)
            hard_regs, latency_candidates, hist_parity = compare_against_history(
                aggregated_modes,
                history,
                scale=args.scale,
                rayon_threads=observed_rayon_threads,
                window=args.history_window,
                hw_pmc_available=perf_caps.hw_pmc_available,
                instructions_threshold_pct=args.instructions_threshold_pct,
                alloc_threshold_pct=args.alloc_threshold_pct,
                latency_threshold_pct=args.latency_threshold_pct,
                vm_latency_threshold_pct=args.vm_latency_threshold_pct,
                strict_wall_clock=args.strict_wall_clock,
            )
            regressions.extend(hard_regs)
            parity_divergences.extend(hist_parity)

            # Trigger 1 confirming re-run for any mode with wall-clock latency candidates
            if latency_candidates:
                current_stage = "confirming_rerun"
                cands_by_mode: dict[str, list[dict[str, Any]]] = {}
                for cand in latency_candidates:
                    cands_by_mode.setdefault(cand["mode_id"], []).append(cand)

                alloc_reg_modes = {
                    r["mode_id"]
                    for r in regressions
                    if r["metric"] in ("alloc_bytes_per_tx", "alloc_count_per_tx")
                }

                for mode_id, init_cands in cands_by_mode.items():
                    cli_mode = reverse_cli_map[mode_id]
                    confirm_mode, confirm_parity, _ = _measure_single_mode(
                        bench_bin=bench_bin,
                        cli_mode=cli_mode,
                        mode_id=mode_id,
                        runs=args.runs,
                        scale=args.scale,
                        threads=args.threads,
                        perf_caps=perf_caps,
                        git_state=git_state,
                        deadline=deadline,
                        inject_regression_us=args.inject_regression_us,
                        inject_parity_flip=args.inject_parity_flip,
                    )
                    parity_divergences.extend(confirm_parity)
                    if confirm_mode["state_digest"] != aggregated_modes[mode_id]["state_digest"]:
                        parity_divergences.append(
                            {
                                "code": "CRITICAL_PARITY_DIVERGENCE",
                                "mode_id": mode_id,
                                "reason": "confirming_rerun_state_digest_mismatch",
                                "expected_digest": aggregated_modes[mode_id]["state_digest"],
                                "observed_digest": confirm_mode["state_digest"],
                            }
                        )

                    _, confirm_lat_cands, _ = compare_against_history(
                        {mode_id: confirm_mode},
                        history,
                        scale=args.scale,
                        rayon_threads=observed_rayon_threads,
                        window=args.history_window,
                        hw_pmc_available=perf_caps.hw_pmc_available,
                        instructions_threshold_pct=args.instructions_threshold_pct,
                        alloc_threshold_pct=args.alloc_threshold_pct,
                        latency_threshold_pct=args.latency_threshold_pct,
                        vm_latency_threshold_pct=args.vm_latency_threshold_pct,
                        strict_wall_clock=args.strict_wall_clock,
                    )

                    lat_regs, lat_advs = classify_confirmed_latency(
                        mode_id=mode_id,
                        initial_candidates=init_cands,
                        confirm_candidates=confirm_lat_cands,
                        hw_pmc_available=perf_caps.hw_pmc_available,
                        strict_wall_clock=args.strict_wall_clock,
                        mode_has_alloc_regression=(mode_id in alloc_reg_modes),
                    )
                    regressions.extend(lat_regs)
                    warnings.extend(lat_advs)
                    bc = aggregated_modes[mode_id]["baseline_comparison"]
                    if isinstance(bc, dict):
                        bc["confirming_rerun"] = {
                            "rerun_ns_per_op": confirm_mode["ns_per_op"],
                            "rerun_p99_us": confirm_mode["p99_us"],
                            "cleared": (len(lat_regs) == 0 and len(lat_advs) == 0),
                            "promoted_to_regression": len(lat_regs) > 0,
                            "emitted_advisory": len(lat_advs) > 0,
                        }
                        if lat_regs:
                            bc["status"] = "REGRESSION_DETECTED"

            # Fail closed on missing, unchecked, or leaking isolation in `--mode both`
            mode_leakage = False
            if args.mode == "both":
                if (
                    not isinstance(isolation_report, dict)
                    or isolation_report.get("checked") is not True
                    or isolation_report.get("zero_mode_leakage") is not True
                ):
                    mode_leakage = True

            # Strict unpinned scale qualification (scale != 1 / expected_state_digest is None)
            unpinned_modes = [
                mid
                for mid, m in aggregated_modes.items()
                if m.get("expected_state_digest") is None
            ]
            unpinned_exploratory = False
            if unpinned_modes:
                all_matched_clean_history = all(
                    (aggregated_modes[mid].get("baseline_comparison") or {}).get(
                        "baseline_samples", 0
                    )
                    >= 1
                    and (aggregated_modes[mid].get("baseline_comparison") or {}).get(
                        "digest_matches_history"
                    )
                    is True
                    for mid in unpinned_modes
                )
                if not (args.allow_unpinned and all_matched_clean_history):
                    unpinned_exploratory = True
                    warnings.append(
                        {
                            "code": "UNPINNED_EXPLORATORY",
                            "detail": (
                                f"modes {unpinned_modes} have no pinned expected_state_digest "
                                f"(scale={args.scale}); pass --seed-unpinned-baseline once on a "
                                "clean tree and --allow-unpinned thereafter to gate"
                            ),
                        }
                    )

            if parity_divergences:
                status = "CRITICAL_PARITY_DIVERGENCE"
                exit_code = EXIT_CRITICAL
            elif mode_leakage:
                status = "CRITICAL_MODE_LEAKAGE"
                exit_code = EXIT_CRITICAL
            elif regressions:
                status = "REGRESSION_DETECTED"
                exit_code = EXIT_REGRESSION
            elif unpinned_exploratory:
                status = "UNPINNED_EXPLORATORY"
                exit_code = EXIT_UNPINNED
            else:
                status = "PASS"
                exit_code = EXIT_OK

            speedrunner_table = build_speedrunner_table(aggregated_modes)

            # Never pollute clean baseline history with dirty trees, fault injections,
            # VM advisories, or unpinned runs (unless explicitly seeding an unpinned clean baseline)
            has_vm_advisory = any(w.get("code") == "VM_LATENCY_ADVISORY" for w in warnings)
            if git_state.dirty and not args.record_dirty_history:
                should_append_history = False
            if has_vm_advisory:
                should_append_history = False
            if unpinned_exploratory:
                if (
                    args.seed_unpinned_baseline
                    and not git_state.dirty
                    and not fault_injected
                    and not parity_divergences
                    and not mode_leakage
                    and not regressions
                    and not has_vm_advisory
                    and not args.no_history_append
                ):
                    should_append_history = True
                    seed_history_ok = True
                else:
                    should_append_history = False

            report: dict[str, Any] = {
                "schema_version": 4,
                "ok": status == "PASS",
                "status": status,
                "as_of": as_of,
                "git_sha": git_state.short_sha,
                "git_full_sha": git_state.full_sha,
                "git_dirty": git_state.dirty,
                "binary_provenance": binary_provenance,
                "runs": args.runs,
                "scale": args.scale,
                "rayon_threads": observed_rayon_threads,
                "host": host_info,
                "pmc_status": dataclasses.asdict(perf_caps),
                "thresholds": {
                    "alloc_bytes_per_tx_pct": args.alloc_threshold_pct,
                    "alloc_count_per_tx_pct": args.alloc_threshold_pct,
                    "instructions_per_op_pct": args.instructions_threshold_pct,
                    "latency_ns_and_p99_pct": args.latency_threshold_pct,
                    "vm_latency_threshold_pct": args.vm_latency_threshold_pct,
                    "mad_cap_pct": MAX_MAD_THRESHOLD_CAP_PCT,
                    "history_window": args.history_window,
                },
                "modes": aggregated_modes,
                "isolation": isolation_report,
                "stack_profiles": stack_profiles if stack_profiles else None,
                "regressions": regressions,
                "parity_divergences": parity_divergences,
                "warnings": warnings,
                "speedrunner_table": speedrunner_table,
                "telegram": {"mode": "none", "sent": False},
            }
        except (Exception, BenchTerminatedError) as exc:
            # Ignore late SIGTERM while scrubbing & persisting CRITICAL_BENCH_FAILURE reports
            if sigterm_installed:
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
            safe_error = scrub_secrets(f"{type(exc).__name__}: {exc}")
            status = "CRITICAL_BENCH_FAILURE"
            exit_code = EXIT_CRITICAL
            fail_stage = (
                "deadline"
                if isinstance(exc, TimeoutError) and "deadline" in str(exc).lower()
                else current_stage
            )
            rc_val = (
                exc.return_code
                if isinstance(exc, SubprocessFailedError)
                else None
            )
            should_append_history = False
            # Preserve any already-computed measurements & regressions if failure occurred mid-run
            partial_table = (
                build_speedrunner_table(aggregated_modes) if aggregated_modes else []
            )
            report = {
                "schema_version": 4,
                "ok": False,
                "status": status,
                "as_of": as_of,
                "git_sha": git_state.short_sha if git_state else "unknown",
                "git_full_sha": git_state.full_sha if git_state else "unknown",
                "git_dirty": git_state.dirty if git_state else True,
                "binary_provenance": binary_provenance,
                "runs": args.runs,
                "scale": args.scale,
                "rayon_threads": observed_rayon_threads,
                "host": host_info,
                "pmc_status": dataclasses.asdict(perf_caps) if perf_caps else {},
                "error": safe_error,
                "error_summary": {
                    "stage": fail_stage,
                    "error_category": type(exc).__name__,
                    "return_code": rc_val,
                    "report_path": str(args.output_dir / "latest_report.json"),
                },
                "modes": aggregated_modes,
                "isolation": isolation_report,
                "stack_profiles": stack_profiles if stack_profiles else None,
                "regressions": regressions,
                "parity_divergences": parity_divergences,
                "warnings": warnings,
                "speedrunner_table": partial_table,
                "telegram": {"mode": "none", "sent": False},
            }

        # Keep SIGTERM ignored through atomic persistence and Telegram delivery
        if sigterm_installed:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)

        # Always persist reports & history BEFORE attempting Telegram delivery
        args.output_dir.mkdir(parents=True, exist_ok=True)
        json_out, md_out = persist_reports_and_history(
            args.output_dir,
            report,
            append_history=should_append_history,
            seed_history_ok_override=seed_history_ok,
        )
        telegram_text, telegram_meta = deliver_telegram_post_persist(args, report, json_out)

        print(
            f"Challenger Performance Factory: {report['status']} "
            f"(runs={args.runs}, scale={args.scale})"
        )
        if report.get("error_summary"):
            es = report["error_summary"]
            print(
                f"  error [stage={es['stage']} category={es['error_category']} "
                f"rc={es.get('return_code')}]: see {json_out}"
            )
        for mode_id, m in (report.get("modes") or {}).items():
            print(
                f"  {mode_id}: {m['ns_per_op']:,.1f} ns/op | "
                f"{m['ops_per_sec']:,.1f} ops/s | {m['tx_per_sec']:,.1f} tx/s | "
                f"p99={m['p99_us']:,.1f} us | alloc={m['alloc_bytes_per_tx']:,.1f} B/tx | "
                f"digest={m['state_digest'][:16]}"
            )
        if isinstance(report.get("isolation"), dict):
            print(
                f"  isolation: zero_mode_leakage={report['isolation'].get('zero_mode_leakage')}"
            )
        print(f"  reports: {json_out} | {md_out}")
        if args.telegram_dry_run and telegram_text is not None:
            tg_diag = telegram_meta.get("credentials", {})
            print("\n--- Telegram Dry-Run Preview ---")
            print(telegram_text)
            print(
                f"--- Credentials Check: env_exists={tg_diag.get('env_file_exists')} "
                f"token={tg_diag.get('bot_token_present')} "
                f"token_valid={tg_diag.get('bot_token_format_valid')} "
                f"chat_id={tg_diag.get('chat_id_present')} "
                f"(source={tg_diag.get('chat_id_source')}) ---"
            )

        return exit_code
    finally:
        if sigterm_installed:
            signal.signal(signal.SIGTERM, prev_sigterm)


if __name__ == "__main__":
    sys.exit(main())
