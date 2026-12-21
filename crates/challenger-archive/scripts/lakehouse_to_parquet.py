#!/usr/bin/env python3
"""Verifiable Challenger Lakehouse -> DuckDB ZSTD Parquet export bridge.

Invokes `challenger-archive export-jsonl --verify` to cryptographically verify
every ledger's 118-byte header hash, parent_hash chain, and transaction-tree
SHAMap root before ingesting the resulting NDJSON stream into ZSTD-compressed
Parquet via DuckDB and printing a summary query.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def sql_quote(value: str) -> str:
    """Escapes a string literal for DuckDB single-quoted SQL paths."""
    return "'" + value.replace("'", "''") + "'"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Export verified CHALPACK ledger ranges into ZSTD Parquet via DuckDB."
    )
    parser.add_argument("--start", type=int, required=True, help="First ledger sequence (inclusive)")
    parser.add_argument("--end", type=int, required=True, help="Last ledger sequence (inclusive)")
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Destination ZSTD Parquet file path (e.g. xrpl_txs.parquet)",
    )
    parser.add_argument(
        "--binary",
        default="challenger-archive",
        help="Path to challenger-archive binary (default: challenger-archive in PATH)",
    )
    parser.add_argument("--local-dir", type=Path, help="Local lakehouse directory (instead of R2)")
    parser.add_argument("--dict", type=Path, help="Optional path to xrpl-v1.zdict")
    parser.add_argument("--pack-size", type=int, default=1000, help="Ledgers per CHALPACK (default: 1000)")
    parser.add_argument("--r2-endpoint", help="Cloudflare R2 S3 endpoint (or R2_ENDPOINT env)")
    parser.add_argument("--r2-bucket", help="Cloudflare R2 bucket name (or R2_BUCKET env)")
    parser.add_argument(
        "--keep-jsonl",
        type=Path,
        help="Optional path to keep the intermediate verified JSONL file",
    )
    return parser.parse_args()


def build_export_cmd(args: argparse.Namespace, jsonl_path: Path) -> list[str]:
    cmd = [
        args.binary,
        "export-jsonl",
        "--start",
        str(args.start),
        "--end",
        str(args.end),
        "--pack-size",
        str(args.pack_size),
        "--verify",
        "--out",
        str(jsonl_path),
    ]
    if args.local_dir is not None:
        cmd.extend(["--local-dir", str(args.local_dir)])
    if args.dict is not None:
        cmd.extend(["--dict", str(args.dict)])
    if args.r2_endpoint:
        cmd.extend(["--r2-endpoint", args.r2_endpoint])
    if args.r2_bucket:
        cmd.extend(["--r2-bucket", args.r2_bucket])
    return cmd


def main() -> int:
    args = parse_args()
    if args.start <= 0 or args.end < args.start:
        print(
            f"error: invalid ledger range {args.start}..={args.end}",
            file=sys.stderr,
        )
        return 2

    try:
        import duckdb  # type: ignore[import-not-found]
    except ImportError:
        print(
            "error: duckdb python package is required (`pip install duckdb`)",
            file=sys.stderr,
        )
        return 1

    args.out.parent.mkdir(parents=True, exist_ok=True)

    cleanup_jsonl = args.keep_jsonl is None
    if args.keep_jsonl is not None:
        args.keep_jsonl.parent.mkdir(parents=True, exist_ok=True)
        jsonl_path = args.keep_jsonl
    else:
        fd, tmp_name = tempfile.mkstemp(prefix="challenger_export_", suffix=".jsonl")
        os.close(fd)
        jsonl_path = Path(tmp_name)

    try:
        cmd = build_export_cmd(args, jsonl_path)
        print(f"[1/3] Running verified export: {' '.join(cmd)}", file=sys.stderr)
        proc = subprocess.run(cmd, check=False)
        if proc.returncode != 0:
            print(
                f"error: challenger-archive export-jsonl failed (exit {proc.returncode}); aborting Parquet write",
                file=sys.stderr,
            )
            return proc.returncode

        jsonl_sql = sql_quote(str(jsonl_path))
        out_sql = sql_quote(str(args.out))

        print(f"[2/3] Converting verified NDJSON -> ZSTD Parquet ({args.out})", file=sys.stderr)
        con = duckdb.connect(database=":memory:")
        if jsonl_path.stat().st_size == 0:
            con.execute(
                f"""
                COPY (
                    SELECT
                        CAST(NULL AS UINTEGER) AS ledger_seq,
                        CAST(NULL AS UINTEGER) AS close_time,
                        CAST(NULL AS VARCHAR) AS ledger_hash,
                        CAST(NULL AS VARCHAR) AS tx_hash,
                        CAST(NULL AS VARCHAR) AS tx_type,
                        CAST(NULL AS VARCHAR) AS account,
                        CAST(NULL AS VARCHAR) AS destination,
                        CAST(NULL AS UBIGINT) AS fee_drops,
                        CAST(NULL AS VARCHAR) AS result_code,
                        CAST(NULL AS BOOLEAN) AS verified
                    WHERE FALSE
                ) TO {out_sql} (FORMAT PARQUET, CODEC ZSTD)
                """
            )
        else:
            con.execute(
                f"""
                COPY (
                    SELECT
                        ledger_seq,
                        close_time,
                        ledger_hash,
                        tx_hash,
                        tx_type,
                        account,
                        destination,
                        fee_drops,
                        result_code,
                        verified
                    FROM read_json(
                        {jsonl_sql},
                        format='newline_delimited',
                        columns={{
                            'ledger_seq': 'UINTEGER',
                            'close_time': 'UINTEGER',
                            'ledger_hash': 'VARCHAR',
                            'tx_hash': 'VARCHAR',
                            'tx_type': 'VARCHAR',
                            'account': 'VARCHAR',
                            'destination': 'VARCHAR',
                            'fee_drops': 'UBIGINT',
                            'result_code': 'VARCHAR',
                            'verified': 'BOOLEAN'
                        }}
                    )
                ) TO {out_sql} (FORMAT PARQUET, CODEC ZSTD)
                """
            )

        print("[3/3] DuckDB Parquet summary:", file=sys.stderr)
        summary = con.execute(
            f"""
            SELECT
                COUNT(*) AS total_txs,
                COUNT(DISTINCT ledger_seq) AS ledgers_with_txs,
                MIN(ledger_seq) AS min_ledger,
                MAX(ledger_seq) AS max_ledger,
                SUM(CASE WHEN verified THEN 1 ELSE 0 END) AS verified_txs,
                COALESCE(SUM(fee_drops), 0) AS total_fee_drops
            FROM read_parquet({out_sql})
            """
        ).fetchone()
        print(
            f"  total_txs={summary[0]} ledgers_with_txs={summary[1]} "
            f"range={summary[2]}..={summary[3]} verified_txs={summary[4]} "
            f"total_fee_drops={summary[5]}"
        )

        top_types = con.execute(
            f"""
            SELECT tx_type, result_code, COUNT(*) AS n
            FROM read_parquet({out_sql})
            GROUP BY tx_type, result_code
            ORDER BY n DESC
            LIMIT 10
            """
        ).fetchall()
        if top_types:
            print("  top (tx_type, result_code):")
            for tx_type, result_code, count in top_types:
                print(f"    {tx_type:<24} {result_code:<24} {count}")
        con.close()
        return 0
    finally:
        if cleanup_jsonl and jsonl_path.exists():
            jsonl_path.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
