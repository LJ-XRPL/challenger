#!/usr/bin/env python3
"""Opaque-box E2E test runner for xrpl-validator (`e2e/`)."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

E2E_ROOT: Path = Path(__file__).resolve().parent
TESTS_DIR: Path = E2E_ROOT / "tests"
REPO_ROOT: Path = E2E_ROOT.parent
DEFAULT_BIN: Path = REPO_ROOT / "target" / "debug" / "xrpl-validator"
LOCAL_CFG_DIR: Path = REPO_ROOT / "fixtures"
MAINNET_FEATURES_PATH: Path = LOCAL_CFG_DIR / "mainnet-features.txt"
XRPLD_CFG_PATH: Path = LOCAL_CFG_DIR / "xrpld.cfg"

VALID_TIERS: tuple[str, ...] = ("selftest", "1", "2", "3", "4", "all")
VALID_AREAS: tuple[str, ...] = (
    "FA-1",
    "FA-2",
    "FA-3",
    "FA-4",
    "FA-5",
    "FA-6",
    "FA-7",
    "FA-8",
)

TIER_PATTERNS: dict[str, tuple[str, ...]] = {
    "selftest": ("test_harness_selftest.py",),
    "1": ("test_tier1_fa*.py",),
    "2": ("test_tier2_fa*.py",),
    "3": ("test_tier3_pairwise.py",),
    "4": ("test_tier4_scenarios.py",),
    "all": ("test_*.py",),
}

ENV_BIN = "XRPL_VALIDATOR_BIN"
ENV_KEEP_TMP = "XRPL_E2E_KEEP_TMP"
ENV_VERBOSE = "XRPL_E2E_VERBOSE"
ENV_DRY_RUN = "XRPL_E2E_DRY_RUN"

_AMENDMENT_RE = re.compile(r"^\s*([a-fA-F0-9]{64})\s+(\S+)\s*$")


def _ensure_sys_path() -> None:
    root_str = str(E2E_ROOT)
    if sys.path[0:1] != [root_str]:
        while root_str in sys.path:
            sys.path.remove(root_str)
        sys.path.insert(0, root_str)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run_e2e.py",
        description="Opaque-box E2E test runner for xrpl-validator.",
    )
    parser.add_argument(
        "--tier",
        choices=VALID_TIERS,
        default="all",
        help="Select test tier to run/list (default: all).",
    )
    parser.add_argument(
        "--area",
        action="append",
        default=None,
        help="Filter to Feature Area(s) FA-1..FA-8 (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--bin",
        type=Path,
        default=DEFAULT_BIN,
        help=f"Path to xrpl-validator binary (default: {DEFAULT_BIN}).",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List matched test IDs and counts without running or checking --bin.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate imports, test discovery, and config/amendment fixtures without --bin.",
    )
    parser.add_argument(
        "--keep-tmp",
        action="store_true",
        help="Preserve temporary node working directories even on passing tests.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Run unittest with verbosity=2.",
    )
    return parser


def parse_areas(raw_areas: list[str] | None) -> set[str] | None:
    if not raw_areas:
        return None
    selected: set[str] = set()
    for item in raw_areas:
        for tok in item.split(","):
            norm = tok.strip().upper()
            if not norm:
                continue
            if norm not in VALID_AREAS:
                print(
                    f"ERROR: Invalid feature area {norm!r}. Valid areas: {', '.join(VALID_AREAS)}",
                    file=sys.stderr,
                )
                raise SystemExit(2)
            selected.add(norm)
    return selected or None


def _iter_cases_recursive(suite: unittest.TestSuite) -> list[unittest.TestCase]:
    cases: list[unittest.TestCase] = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            cases.extend(_iter_cases_recursive(item))
        else:
            cls_name = type(item).__name__
            if cls_name in ("_FailedTest", "ModuleImportFailure"):
                exc_detail = getattr(item, "_exception", None)
                raise RuntimeError(
                    f"Test discovery/import failure in {item.id()}: {exc_detail or item}"
                )
            cases.append(item)
    return cases


def _case_areas(case: unittest.TestCase) -> set[str]:
    found: set[str] = set()
    method_name = getattr(case, "_testMethodName", "")
    method = getattr(case, method_name, None) if method_name else None
    for target in (method, case.__class__):
        if target is None:
            continue
        for attr in ("FEATURE_AREAS", "AREAS"):
            vals = getattr(target, attr, None)
            if vals:
                if isinstance(vals, str):
                    found.add(vals.upper())
                else:
                    for v in vals:
                        found.add(str(v).upper())
        single = getattr(target, "FEATURE_AREA", None)
        if single:
            found.add(str(single).upper())
    m = re.search(r"fa([1-8])", case.__class__.__module__, re.I)
    if m:
        found.add(f"FA-{m.group(1)}")
    return found


def matches_area(case: unittest.TestCase, areas: set[str] | None) -> bool:
    if areas is None:
        return True
    return bool(_case_areas(case) & areas)


def discover_tests(
    tier: str, areas: set[str] | None
) -> tuple[unittest.TestSuite, list[unittest.TestCase]]:
    _ensure_sys_path()
    loader = unittest.TestLoader()
    by_id: dict[str, unittest.TestCase] = {}
    for pattern in TIER_PATTERNS[tier]:
        discovered = loader.discover(
            start_dir=str(TESTS_DIR),
            top_level_dir=str(E2E_ROOT),
            pattern=pattern,
        )
        for case in _iter_cases_recursive(discovered):
            if matches_area(case, areas):
                by_id[case.id()] = case

    sorted_cases = [by_id[k] for k in sorted(by_id)]
    filtered_suite = unittest.TestSuite(sorted_cases)
    return filtered_suite, sorted_cases


def run_dry_run(
    cases: list[unittest.TestCase],
    tier: str,
    areas: set[str] | None,
) -> int:
    _ensure_sys_path()
    for mod_name in (
        "harness",
        "harness.crypto",
        "harness.codec",
        "harness.overlay",
        "harness.rpc",
        "harness.cluster",
    ):
        importlib.import_module(mod_name)

    if not cases:
        print(
            f"ERROR: 0 tests matched tier={tier!r} areas={sorted(areas) if areas else 'ALL'}",
            file=sys.stderr,
        )
        return 2

    if MAINNET_FEATURES_PATH.exists():
        feat_lines = [
            ln.strip()
            for ln in MAINNET_FEATURES_PATH.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        if len(feat_lines) != 96:
            print(
                f"ERROR: Expected 96 amendments in {MAINNET_FEATURES_PATH}, found {len(feat_lines)}",
                file=sys.stderr,
            )
            return 2

    amendments_list: list[tuple[str, str]] = []
    if XRPLD_CFG_PATH.exists():
        in_amend = False
        for raw_ln in XRPLD_CFG_PATH.read_text(encoding="utf-8").splitlines():
            ln = raw_ln.strip()
            if not ln or ln.startswith("#"):
                continue
            if ln.startswith("[") and ln.endswith("]"):
                in_amend = ln.lower() == "[amendments]"
                continue
            if not in_amend:
                continue
            m = _AMENDMENT_RE.match(ln)
            if not m:
                print(f"ERROR: Malformed [amendments] line: {raw_ln!r}", file=sys.stderr)
                return 2
            hex_id, name = m.group(1).upper(), m.group(2)
            calc = hashlib.sha512(name.encode("ascii")).hexdigest()[:64].upper()
            if hex_id != calc:
                print(
                    f"ERROR: Amendment hash mismatch for {name}: {hex_id} != {calc}",
                    file=sys.stderr,
                )
                return 2
            amendments_list.append((hex_id, name))
        if len(amendments_list) != 96:
            print(
                f"ERROR: Expected 96 [amendments] in {XRPLD_CFG_PATH}, found {len(amendments_list)}",
                file=sys.stderr,
            )
            return 2

    from harness.cluster import ValidatorNodeConfig
    from harness.crypto import KeyType, derive_node_keypair, encode_seed

    kp = derive_node_keypair("dryrun-seed", KeyType.SECP256K1)
    cfg = ValidatorNodeConfig(
        name="dryrun-node",
        work_dir=Path(tempfile.gettempdir()) / "xrpl_e2e_dryrun_unused",
        rpc_port=5005,
        peer_port=51235,
        validation_seed=encode_seed(b"\x11" * 16),
        validators=[kp.node_public_b58],
        amendments=amendments_list,
    )
    rendered = cfg.render_cfg()
    if "[port_rpc_admin_local]" not in rendered or "[port_peer]" not in rendered:
        print("ERROR: Generated xrpld.cfg missing required server sections", file=sys.stderr)
        return 2

    area_label = sorted(areas) if areas else "ALL"
    print(
        f"[dry-run] tier={tier} areas={area_label} discovered={len(cases)} "
        f"fixtures=OK imports=OK"
    )
    return 0


def validate_binary(bin_path: Path) -> None:
    if not bin_path.exists():
        print(
            f"ERROR: xrpl-validator binary not found at '{bin_path}'. "
            "Build it with 'cargo build -p xrpl-validator' or pass --bin <path> "
            "(or use --tier selftest / --dry-run / --list).",
            file=sys.stderr,
        )
        raise SystemExit(2)
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        print(
            f"ERROR: xrpl-validator path '{bin_path}' is not an executable file.",
            file=sys.stderr,
        )
        raise SystemExit(2)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    areas = parse_areas(args.area)

    os.environ[ENV_BIN] = str(args.bin.resolve()) if args.bin.exists() else str(args.bin)
    os.environ[ENV_KEEP_TMP] = "1" if args.keep_tmp else "0"
    os.environ[ENV_VERBOSE] = "1" if args.verbose else "0"
    os.environ[ENV_DRY_RUN] = "1" if args.dry_run else "0"

    try:
        suite, cases = discover_tests(args.tier, areas)
    except Exception as exc:
        print(f"ERROR: Test discovery failed: {exc}", file=sys.stderr)
        return 2

    if args.dry_run:
        rc = run_dry_run(cases, args.tier, areas)
        if rc != 0:
            return rc
        if not args.list:
            return 0

    if args.list:
        for case in cases:
            print(case.id())
        print(
            f"Total: {len(cases)} tests (tier={args.tier}, "
            f"areas={sorted(areas) if areas else 'ALL'})"
        )
        return 0 if cases else 1

    if not cases:
        print(
            f"ERROR: 0 tests matched tier={args.tier!r} areas={sorted(areas) if areas else 'ALL'}",
            file=sys.stderr,
        )
        return 1

    requires_binary = args.tier != "selftest"
    if requires_binary:
        validate_binary(args.bin)
        os.environ[ENV_BIN] = str(args.bin.resolve())

    runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1)
    result = runner.run(suite)
    return 0 if (result.wasSuccessful() and result.testsRun > 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
