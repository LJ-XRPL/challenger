"""Stdlib-only JSON-RPC client, envelope validator, and polling utilities for xrpl-validator."""

from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Sequence, TypeVar

T = TypeVar("T")


class RpcTransportError(RuntimeError):
    """HTTP/TCP/timeout/JSON-parse failure communicating with validator RPC."""

    def __init__(
        self,
        method: str,
        url: str,
        message: str,
        cause: Exception | None = None,
    ) -> None:
        super().__init__(f"[{method} @ {url}] {message}")
        self.method = method
        self.url = url
        self.cause = cause


class RpcProtocolError(RuntimeError):
    """Response JSON violates XRPL JSON-RPC envelope contract."""

    def __init__(self, method: str, payload: object, message: str) -> None:
        super().__init__(f"[{method}] {message}: {payload!r}")
        self.method = method
        self.payload = payload


class RpcError(RuntimeError):
    """Validator returned status == 'error' inside result envelope."""

    def __init__(
        self,
        method: str,
        error: str | None,
        error_code: int | None,
        error_message: str | None,
        result: dict[str, Any],
    ) -> None:
        super().__init__(f"[{method}] RPC error {error!r} ({error_code}): {error_message}")
        self.method = method
        self.error = error
        self.error_code = error_code
        self.error_message = error_message
        self.result = result


class RpcTimeoutError(TimeoutError):
    """wait_until() exceeded deadline; preserves last_error."""

    def __init__(
        self,
        description: str,
        timeout: float,
        last_error: BaseException | None = None,
    ) -> None:
        suffix = f" (last error: {last_error})" if last_error is not None else ""
        super().__init__(f"Timed out after {timeout:.2f}s waiting for {description}{suffix}")
        self.description = description
        self.timeout = timeout
        self.last_error = last_error


def wait_until(
    predicate: Callable[[], T | None | bool],
    *,
    timeout: float = 15.0,
    interval: float = 0.25,
    description: str = "condition",
    ignore_exceptions: tuple[type[BaseException], ...] = (RpcTransportError,),
) -> T:
    """Poll predicate() until it returns a truthy value or deadline expires."""
    deadline = time.monotonic() + timeout
    last_error: BaseException | None = None
    while True:
        try:
            val = predicate()
            if val:
                return val  # type: ignore[return-value]
        except ignore_exceptions as exc:
            last_error = exc
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RpcTimeoutError(description, timeout, last_error)
        time.sleep(min(interval, remaining))


class RpcClient:
    """Synchronous JSON-RPC client for xrpl-validator HTTP endpoints."""

    def __init__(self, url: str, timeout: float = 10.0) -> None:
        self.url = url if url.endswith("/") else f"{url}/"
        self.timeout = timeout

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        raise_on_error: bool = True,
    ) -> dict[str, Any]:
        payload_obj = {"method": method, "params": [params if params is not None else {}]}
        body = json.dumps(payload_obj).encode("utf-8")
        req = urllib.request.Request(
            self.url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        req_timeout = self.timeout if timeout is None else timeout
        try:
            with urllib.request.urlopen(req, timeout=req_timeout) as resp:
                raw_text = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            try:
                parsed_err = json.loads(err_body)
            except json.JSONDecodeError:
                raise RpcTransportError(
                    method,
                    self.url,
                    f"HTTP {exc.code}: {err_body[:256]}",
                    exc,
                ) from exc
            if isinstance(parsed_err, dict) and isinstance(parsed_err.get("result"), dict):
                return self._handle_envelope(method, parsed_err, raise_on_error=raise_on_error)
            raise RpcTransportError(
                method, self.url, f"HTTP {exc.code}: {err_body[:256]}", exc
            ) from exc
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            raise RpcTransportError(method, self.url, str(exc), exc) from exc

        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise RpcTransportError(
                method, self.url, f"Invalid JSON response: {raw_text[:256]}", exc
            ) from exc

        return self._handle_envelope(method, parsed, raise_on_error=raise_on_error)

    @staticmethod
    def _handle_envelope(
        method: str, parsed: object, *, raise_on_error: bool
    ) -> dict[str, Any]:
        if not isinstance(parsed, dict) or not isinstance(parsed.get("result"), dict):
            raise RpcProtocolError(method, parsed, "Missing dict 'result' envelope")
        result: dict[str, Any] = parsed["result"]
        status = result.get("status")
        if status == "success":
            return result
        if status == "error":
            if raise_on_error:
                raise RpcError(
                    method,
                    result.get("error"),
                    result.get("error_code"),
                    result.get("error_message"),
                    result,
                )
            return result
        raise RpcProtocolError(method, parsed, f"Unexpected result.status={status!r}")

    def server_info(
        self, *, counters: bool = False, raise_on_error: bool = True, timeout: float | None = None
    ) -> dict[str, Any]:
        params = {"counters": True} if counters else {}
        res = self.call("server_info", params, timeout=timeout, raise_on_error=raise_on_error)
        if res.get("status") == "success" and not isinstance(res.get("info"), dict):
            raise RpcProtocolError("server_info", res, "Missing dict 'info' in server_info")
        return res

    def ledger(
        self,
        ledger_index: int | str | None = "validated",
        *,
        ledger_hash: str | None = None,
        transactions: bool = False,
        expand: bool = False,
        full: bool = False,
        binary: bool = False,
        raise_on_error: bool = True,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if ledger_hash is not None:
            params["ledger_hash"] = ledger_hash
        elif ledger_index is not None:
            params["ledger_index"] = ledger_index
        if transactions:
            params["transactions"] = True
        if expand:
            params["expand"] = True
        if full:
            params["full"] = True
        if binary:
            params["binary"] = True
        res = self.call("ledger", params, raise_on_error=raise_on_error)
        if res.get("status") == "success":
            has_lgr = any(isinstance(res.get(k), dict) for k in ("ledger", "open", "closed"))
            if not has_lgr:
                raise RpcProtocolError("ledger", res, "Missing ledger object in response")
        return res

    def account_info(
        self,
        account: str,
        *,
        ledger_index: int | str | None = "validated",
        ledger_hash: str | None = None,
        signer_lists: bool = False,
        queue: bool = False,
        raise_on_error: bool = True,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"account": account}
        if ledger_hash is not None:
            params["ledger_hash"] = ledger_hash
        elif ledger_index is not None:
            params["ledger_index"] = ledger_index
        if signer_lists:
            params["signer_lists"] = True
        if queue:
            params["queue"] = True
        res = self.call("account_info", params, raise_on_error=raise_on_error)
        if res.get("status") == "success" and not isinstance(res.get("account_data"), dict):
            raise RpcProtocolError(
                "account_info", res, "Missing dict 'account_data' in account_info"
            )
        return res

    def submit(
        self,
        tx_blob: str | bytes,
        *,
        fail_hard: bool = False,
        raise_on_error: bool = True,
    ) -> dict[str, Any]:
        blob_hex = tx_blob.hex().upper() if isinstance(tx_blob, bytes) else tx_blob
        params: dict[str, Any] = {"tx_blob": blob_hex}
        if fail_hard:
            params["fail_hard"] = True
        res = self.call("submit", params, raise_on_error=raise_on_error)
        if res.get("status") == "success":
            if not isinstance(res.get("engine_result"), str) or not isinstance(
                res.get("engine_result_code"), int
            ):
                raise RpcProtocolError(
                    "submit",
                    res,
                    "Missing engine_result / engine_result_code in submit result",
                )
        return res

    def submit_and_assert(
        self,
        tx_blob: str | bytes,
        expected_result: str = "tesSUCCESS",
        *,
        fail_hard: bool = False,
    ) -> dict[str, Any]:
        res = self.submit(tx_blob, fail_hard=fail_hard, raise_on_error=True)
        actual = res.get("engine_result")
        if actual != expected_result:
            raise AssertionError(
                f"Expected submit engine_result={expected_result!r}, got {actual!r} "
                f"(code={res.get('engine_result_code')}, "
                f"msg={res.get('engine_result_message')!r}, result={res})"
            )
        return res

    def consensus_info(self, *, raise_on_error: bool = True) -> dict[str, Any]:
        res = self.call("consensus_info", {}, raise_on_error=raise_on_error)
        if res.get("status") == "success" and not isinstance(res.get("info"), dict):
            raise RpcProtocolError("consensus_info", res, "Missing dict 'info' in consensus_info")
        return res

    def feature(
        self,
        feature: str | None = None,
        *,
        vetoed: bool | None = None,
        raise_on_error: bool = True,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if feature is not None:
            params["feature"] = feature
        if vetoed is not None:
            params["vetoed"] = vetoed
        return self.call("feature", params, raise_on_error=raise_on_error)

    def list_features(self) -> dict[str, dict[str, Any]]:
        """Normalize feature() response into {64HEX_ID: entry_dict}."""
        res = self.feature()
        if isinstance(res.get("features"), dict):
            return {str(k).upper(): v for k, v in res["features"].items() if isinstance(v, dict)}
        out: dict[str, dict[str, Any]] = {}
        for k, v in res.items():
            if len(k) == 64 and isinstance(v, dict):
                out[k.upper()] = v
        return out

    def is_alive(self, timeout: float = 1.0) -> bool:
        try:
            self.server_info(timeout=timeout)
            return True
        except (RpcTransportError, RpcProtocolError, RpcError):
            return False

    def wait_ready(self, timeout: float = 15.0, interval: float = 0.2) -> dict[str, Any]:
        return wait_until(
            lambda: self.server_info(timeout=min(2.0, timeout)),
            timeout=timeout,
            interval=interval,
            description=f"validator RPC ready at {self.url}",
            ignore_exceptions=(RpcTransportError, RpcError, RpcProtocolError),
        )

    def wait_for_ledger(
        self,
        min_seq: int,
        *,
        validated: bool = True,
        timeout: float = 30.0,
        interval: float = 0.25,
    ) -> dict[str, Any]:
        target_label = "validated" if validated else "closed"

        def _check() -> dict[str, Any] | None:
            res = self.ledger(ledger_index=target_label)
            lgr = res.get("ledger") or {}
            seq = int(res.get("ledger_index") or lgr.get("ledger_index") or 0)
            if validated and not res.get("validated", False):
                return None
            if seq >= min_seq:
                return res
            return None

        return wait_until(
            _check,
            timeout=timeout,
            interval=interval,
            description=f"{target_label} ledger >= {min_seq} at {self.url}",
            ignore_exceptions=(RpcTransportError, RpcError),
        )

    def wait_for_tx(
        self,
        tx_hash: str | bytes,
        *,
        start_ledger: int = 1,
        timeout: float = 30.0,
        interval: float = 0.25,
    ) -> dict[str, Any]:
        target_hash = (tx_hash.hex() if isinstance(tx_hash, bytes) else tx_hash).upper()
        scanned_up_to = start_ledger - 1

        def _check() -> dict[str, Any] | None:
            nonlocal scanned_up_to
            latest = self.ledger(ledger_index="validated")
            if not latest.get("validated", False):
                return None
            latest_lgr = latest.get("ledger") or {}
            top_seq = int(latest.get("ledger_index") or latest_lgr.get("ledger_index") or 0)
            for seq in range(max(start_ledger, scanned_up_to + 1), top_seq + 1):
                lres = self.ledger(ledger_index=seq, transactions=True, expand=True)
                if not lres.get("validated", False):
                    break
                lgr = lres.get("ledger") or {}
                for entry in lgr.get("transactions") or []:
                    if not isinstance(entry, dict):
                        continue
                    ehash = (
                        entry.get("hash")
                        or (entry.get("tx") or {}).get("hash")
                        or (entry.get("tx_json") or {}).get("hash")
                        or ""
                    )
                    if str(ehash).upper() == target_hash:
                        matched = dict(entry)
                        matched.setdefault("ledger_index", seq)
                        return matched
                scanned_up_to = seq
            return None

        return wait_until(
            _check,
            timeout=timeout,
            interval=interval,
            description=f"validated tx {target_hash} at {self.url}",
            ignore_exceptions=(RpcTransportError, RpcError),
        )


def wait_for_cluster_convergence(
    clients: Sequence[RpcClient],
    min_seq: int,
    *,
    timeout: float = 30.0,
    interval: float = 0.25,
) -> dict[int, dict[str, Any]]:
    """Wait until all clients validate >= min_seq and agree on identical ledger_hash at min_seq."""
    if not clients:
        raise ValueError("clients sequence must not be empty")

    def _check() -> dict[int, dict[str, Any]] | None:
        results: dict[int, dict[str, Any]] = {}
        hashes: set[str] = set()
        for idx, client in enumerate(clients):
            res = client.ledger(ledger_index=min_seq)
            if not res.get("validated", False):
                return None
            lgr = res.get("ledger") or {}
            lhash = str(res.get("ledger_hash") or lgr.get("ledger_hash") or "").upper()
            if not lhash:
                return None
            hashes.add(lhash)
            results[idx] = res
        if len(hashes) == 1:
            return results
        return None

    return wait_until(
        _check,
        timeout=timeout,
        interval=interval,
        description=f"cluster convergence at ledger {min_seq} ({len(clients)} nodes)",
        ignore_exceptions=(RpcTransportError, RpcError),
    )


RpcClient.wait_for_cluster_convergence = staticmethod(wait_for_cluster_convergence)  # type: ignore[attr-defined]
