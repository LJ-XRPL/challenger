"""Zero-dependency stdio <-> Streamable HTTP MCP bridge for Challenger XRPL.

Security controls:
- HTTPS required by default (loopback HTTP only with --allow-insecure-local)
- Embedded URL credentials rejected; HTTP redirects disabled
- Bounded stdin (2 MiB), response (8 MiB), error body (4 KiB), and 30s request deadline
- Compact single-line JSON-RPC stdout framing (per MCP 2025-03-26 stdio transport spec)
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_STDIN_BYTES = 2 * 1024 * 1024
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_ERROR_BYTES = 4 * 1024
REQUEST_TIMEOUT_S = 30.0
SESSION_ID_RE = re.compile(r"^[\x21-\x7E]{1,256}$")
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise urllib.error.HTTPError(
            req.full_url, code, "Redirects are disabled for MCP transport", headers, fp
        )


_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _parse_url(argv: list[str]) -> str:
    raw = os.environ.get("CHALLENGER_MCP_URL", "https://challenger.sh/mcp")
    allow_insecure_local = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--url" and i + 1 < len(argv):
            raw = argv[i + 1]
            i += 2
            continue
        if arg.startswith("--url="):
            raw = arg[6:]
        elif arg == "--allow-insecure-local":
            allow_insecure_local = True
        i += 1

    parsed = urllib.parse.urlsplit(raw)
    if parsed.username or parsed.password:
        sys.stderr.write("Error: embedded credentials in MCP endpoint URL are not permitted.\n")
        sys.exit(2)
    host = (parsed.hostname or "").lower()
    is_https = parsed.scheme == "https" and bool(host)
    is_local_http = allow_insecure_local and parsed.scheme == "http" and host in LOOPBACK_HOSTS
    if not (is_https or is_local_http):
        sys.stderr.write(
            "Error: MCP endpoint must use https:// (or loopback http:// with --allow-insecure-local).\n"
        )
        sys.exit(2)
    return raw


def _write_message(obj: object) -> None:
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _write_compact_json(raw_text: str, fallback_id: object) -> None:
    try:
        parsed = json.loads(raw_text)
        if isinstance(parsed, dict):
            _write_message(parsed)
            return
    except json.JSONDecodeError:
        pass
    if fallback_id is not None:
        _write_message(
            {
                "jsonrpc": "2.0",
                "id": fallback_id,
                "error": {"code": -32000, "message": "Upstream returned invalid JSON-RPC payload."},
            }
        )


def _read_bounded(resp, max_bytes: int, deadline: float) -> bytes:  # noqa: ANN001
    chunks: list[bytes] = []
    total = 0
    raw_sock = getattr(getattr(resp, "fp", None), "raw", None)
    sock = getattr(raw_sock, "_sock", None)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Request deadline exceeded.")
        if sock is not None and hasattr(sock, "settimeout"):
            sock.settimeout(max(0.05, remaining))
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("Response exceeded maximum allowed size.")
        chunks.append(chunk)
    return b"".join(chunks)


def main() -> None:
    mcp_url = _parse_url(sys.argv[1:])
    session_id: str | None = None

    while True:
        raw_bytes = sys.stdin.buffer.readline(MAX_STDIN_BYTES + 1)
        if not raw_bytes:
            break
        if len(raw_bytes) > MAX_STDIN_BYTES and not raw_bytes.endswith(b"\n"):
            # Drain remainder of oversized line
            while True:
                extra = sys.stdin.buffer.readline(65536)
                if not extra or extra.endswith(b"\n"):
                    break
            _write_message(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Request exceeds 2 MiB maximum size."},
                }
            )
            continue

        line = raw_bytes.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        try:
            req_obj = json.loads(line)
        except json.JSONDecodeError:
            _write_message(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error: invalid JSON."},
                }
            )
            continue

        if not isinstance(req_obj, dict) or req_obj.get("jsonrpc") != "2.0":
            req_id = req_obj.get("id") if isinstance(req_obj, dict) else None
            _write_message(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32600, "message": "Invalid Request: expected JSON-RPC 2.0 object."},
                }
            )
            continue

        req_id = req_obj.get("id")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-03-26",
            "User-Agent": "challenger-xrpl-mcp/0.1.0",
        }
        if session_id:
            headers["Mcp-Session-Id"] = session_id

        http_req = urllib.request.Request(
            mcp_url,
            data=json.dumps(req_obj, separators=(",", ":")).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        deadline = time.monotonic() + REQUEST_TIMEOUT_S
        try:
            with _OPENER.open(http_req, timeout=REQUEST_TIMEOUT_S) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                if sid and SESSION_ID_RE.match(sid):
                    session_id = sid
                if resp.status in (202, 204):
                    continue
                body = _read_bounded(resp, MAX_RESPONSE_BYTES, deadline).decode(
                    "utf-8", errors="replace"
                ).strip()
                if not body:
                    continue
                ctype = (resp.headers.get("Content-Type") or "").lower()
                if "text/event-stream" in ctype or body.startswith("data:"):
                    event_lines: list[str] = []

                    def _flush() -> None:
                        if not event_lines:
                            return
                        payload = "\n".join(event_lines).strip()
                        event_lines.clear()
                        if payload and payload != "[DONE]":
                            _write_compact_json(payload, req_id)

                    for sse_line in body.splitlines():
                        if sse_line == "":
                            _flush()
                        elif sse_line.startswith("data:"):
                            event_lines.append(sse_line[5:].lstrip())
                    _flush()
                elif "application/json" in ctype or body.startswith("{"):
                    _write_compact_json(body, req_id)
                elif req_id is not None:
                    _write_message(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32000,
                                "message": "Upstream returned unsupported content type.",
                            },
                        }
                    )
        except urllib.error.HTTPError as exc:
            if exc.code == 404 and session_id:
                session_id = None
            try:
                exc.read(MAX_ERROR_BYTES)
            except Exception:  # noqa: BLE001
                pass
            finally:
                try:
                    exc.close()
                except Exception:  # noqa: BLE001
                    pass
            if req_id is not None:
                _write_message(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": f"Upstream MCP HTTP error ({exc.code})."},
                    }
                )
        except TimeoutError:
            if req_id is not None:
                _write_message(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": "Upstream MCP request timed out."},
                    }
                )
        except Exception:  # noqa: BLE001
            if req_id is not None:
                _write_message(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": "Upstream MCP transport error."},
                    }
                )


if __name__ == "__main__":
    main()
