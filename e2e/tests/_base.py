"""Shared helpers and base TestCase for live xrpl-validator Tier 1-4 tests."""

from __future__ import annotations

import secrets
import unittest
from typing import Any, Collection

from harness.cluster import E2ELiveTestCase, e2e_test
from harness.codec import sign_tx_multisign, sign_tx_single
from harness.crypto import (
    KeyType,
    Keypair,
    compute_ledger_header_hash,
    derive_account_keypair,
    ledger_header_from_rpc,
)
from harness.rpc import RpcClient, RpcError, RpcTransportError, wait_until

GENESIS_PASSPHRASE = "masterpassphrase"
GENESIS_SEED_B58 = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"
GENESIS_ADDRESS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
GENESIS_KEYPAIR: Keypair = derive_account_keypair(GENESIS_PASSPHRASE, KeyType.SECP256K1)

# Canonical PREIMAGE-SHA-256 crypto-condition test vectors (rippled src/test/jtx/escrow.h)
ESCROW_CB1 = "A0258020E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855810100"
ESCROW_FB1 = "A0028000"          # valid fulfillment for ESCROW_CB1 (empty preimage)
ESCROW_FB2 = "A0058003616161"    # mismatched fulfillment ("aaa")

__all__ = [
    "E2ELiveTestCase",
    "ESCROW_CB1",
    "ESCROW_FB1",
    "ESCROW_FB2",
    "GENESIS_ADDRESS",
    "GENESIS_KEYPAIR",
    "GENESIS_PASSPHRASE",
    "GENESIS_SEED_B58",
    "account_seq",
    "assert_ledger_lwr_hash",
    "assert_rpc_error",
    "assert_tx_rejected",
    "current_validated_seq",
    "e2e_test",
    "fund_account",
    "make_account",
    "submit_multisig_tx",
    "submit_tx",
    "wait_for_close_time",
]


def make_account(key_type: KeyType = KeyType.SECP256K1) -> Keypair:
    """Create a fresh random account keypair."""
    return derive_account_keypair(secrets.token_bytes(16), key_type)


def current_validated_seq(rpc: RpcClient) -> int:
    """Return the current validated ledger sequence (defaults to 1)."""
    try:
        res = rpc.ledger(ledger_index="validated")
        lgr = res.get("ledger") or {}
        return int(res.get("ledger_index") or lgr.get("ledger_index") or 1)
    except Exception:
        return 1


def account_seq(rpc: RpcClient, address: str, *, ledger_index: str | int = "validated") -> int:
    """Fetch current account Sequence from account_info."""
    res = rpc.account_info(address, ledger_index=ledger_index)
    return int(res["account_data"]["Sequence"])


def submit_tx(
    rpc: RpcClient,
    tx_dict: dict[str, Any],
    keypair: Keypair,
    *,
    expected_result: str = "tesSUCCESS",
    wait_validated: bool = True,
    timeout: float = 30.0,
) -> tuple[dict[str, Any], str]:
    """Single-sign, submit, assert engine_result, and optionally wait for ledger validation."""
    start_seq = current_validated_seq(rpc)
    _, blob, txid = sign_tx_single(tx_dict, keypair)
    txid_hex = txid.hex().upper()
    sub_res = rpc.submit_and_assert(blob, expected_result=expected_result)
    if wait_validated:
        vtx = rpc.wait_for_tx(txid_hex, start_ledger=start_seq, timeout=timeout)
        return vtx, txid_hex
    return sub_res, txid_hex


def submit_multisig_tx(
    rpc: RpcClient,
    tx_dict: dict[str, Any],
    signers: list[tuple[str, Keypair]],
    *,
    expected_result: str = "tesSUCCESS",
    wait_validated: bool = True,
    timeout: float = 30.0,
) -> tuple[dict[str, Any], str]:
    """Multi-sign, submit, assert engine_result, and optionally wait for ledger validation."""
    start_seq = current_validated_seq(rpc)
    _, blob, txid = sign_tx_multisign(tx_dict, signers)
    txid_hex = txid.hex().upper()
    sub_res = rpc.submit_and_assert(blob, expected_result=expected_result)
    if wait_validated:
        vtx = rpc.wait_for_tx(txid_hex, start_ledger=start_seq, timeout=timeout)
        return vtx, txid_hex
    return sub_res, txid_hex


def fund_account(
    rpc: RpcClient,
    dest_addr: str,
    drops: int = 1_000_000_000,
    *,
    source_kp: Keypair = GENESIS_KEYPAIR,
    fee: int = 10,
    timeout: float = 30.0,
) -> str:
    """Fund dest_addr with XRP drops from source_kp and wait until validated."""
    seq = account_seq(rpc, source_kp.classic_address)
    tx = {
        "TransactionType": "Payment",
        "Account": source_kp.classic_address,
        "Destination": dest_addr,
        "Amount": str(drops),
        "Fee": str(fee),
        "Sequence": seq,
    }
    _, txid_hex = submit_tx(rpc, tx, source_kp, expected_result="tesSUCCESS", timeout=timeout)
    return txid_hex


def assert_rpc_error(
    tc: unittest.TestCase,
    res: dict[str, Any],
    expected_errors: Collection[str],
    expected_codes: Collection[int] | None = None,
) -> None:
    """Assert an RPC response has status=='error' matching expected error name(s) and code(s)."""
    tc.assertEqual(res.get("status"), "error", f"Expected RPC error, got: {res}")
    tc.assertIn(res.get("error"), expected_errors, f"Unexpected RPC error: {res}")
    if expected_codes is not None:
        tc.assertIn(res.get("error_code"), expected_codes, f"Unexpected RPC error_code: {res}")


def assert_tx_rejected(
    tc: unittest.TestCase,
    res: dict[str, Any],
    *,
    engine_results: Collection[str] = (),
    rpc_errors: Collection[str] = (),
) -> None:
    """Assert a submit() response rejected a malformed/unauthorized transaction."""
    status = res.get("status")
    if status == "error":
        tc.assertIn(res.get("error"), rpc_errors, f"Unexpected RPC rejection: {res}")
    elif status == "success":
        tc.assertIn(
            res.get("engine_result"),
            engine_results,
            f"Unexpected engine_result on rejection: {res}",
        )
        tc.assertIs(res.get("accepted"), False, f"Rejected tx unexpectedly accepted: {res}")
    else:
        tc.fail(f"Unexpected submit() envelope: {res}")


def assert_ledger_lwr_hash(tc: unittest.TestCase, lres: dict[str, Any]) -> str:
    """Compute canonical LWR\\0 LedgerHeader hash from RPC ledger response and assert equality."""
    lgr = lres.get("ledger") if isinstance(lres.get("ledger"), dict) else lres
    hdr = ledger_header_from_rpc(lgr)
    computed = compute_ledger_header_hash(hdr).hex().upper()
    reported = str(lgr.get("ledger_hash") or lres.get("ledger_hash") or "").upper()
    tc.assertTrue(bool(reported), f"Missing ledger_hash in ledger response: {lres}")
    tc.assertEqual(computed, reported)
    return computed


def wait_for_close_time(
    rpc: RpcClient,
    target_close_time: int,
    *,
    timeout: float = 30.0,
    strict: bool = True,
) -> int:
    """Wait until validated ledger close_time satisfies > target (strict=True) or >= target."""

    def _check() -> list[int] | None:
        res = rpc.ledger(ledger_index="validated")
        if not res.get("validated", False):
            return None
        lgr = res.get("ledger") or {}
        if "close_time" not in lgr:
            return None
        ct = int(lgr["close_time"])
        if (ct > target_close_time) if strict else (ct >= target_close_time):
            return [ct]
        return None

    op = ">" if strict else ">="
    box = wait_until(
        _check,
        timeout=timeout,
        interval=0.25,
        description=f"validated close_time {op} {target_close_time}",
        ignore_exceptions=(RpcTransportError, RpcError),
    )
    return box[0]
