#!/usr/bin/env node
/**
 * Zero-dependency stdio <-> Streamable HTTP MCP bridge for Challenger XRPL.
 * Defaults to https://challenger.sh/mcp (override via --url or CHALLENGER_MCP_URL).
 *
 * Security controls:
 * - HTTPS required by default (HTTP only for loopback with --allow-insecure-local)
 * - Embedded URL credentials rejected; HTTP redirects disabled
 * - Bounded stdin (2 MiB), response (8 MiB), error body (4 KiB), and 30s request deadline
 * - Compact single-line JSON-RPC stdout framing (per MCP 2025-03-26 stdio transport spec)
 */
import readline from "node:readline";

const MAX_STDIN_BYTES = 2 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const MAX_ERROR_BYTES = 4 * 1024;
const REQUEST_TIMEOUT_MS = 30_000;
const SESSION_ID_RE = /^[\x21-\x7E]{1,256}$/;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

function parseConfig(argv) {
  let rawUrl = process.env.CHALLENGER_MCP_URL || "https://challenger.sh/mcp";
  let allowInsecureLocal = false;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--url" && argv[i + 1]) {
      rawUrl = argv[++i];
    } else if (argv[i].startsWith("--url=")) {
      rawUrl = argv[i].slice(6);
    } else if (argv[i] === "--allow-insecure-local") {
      allowInsecureLocal = true;
    }
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    process.stderr.write("Error: invalid MCP endpoint URL.\n");
    process.exit(2);
  }
  if (parsed.username || parsed.password) {
    process.stderr.write("Error: embedded credentials in MCP endpoint URL are not permitted.\n");
    process.exit(2);
  }
  const isHttps = parsed.protocol === "https:";
  const isLocalHttp =
    allowInsecureLocal &&
    parsed.protocol === "http:" &&
    LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  if (!isHttps && !isLocalHttp) {
    process.stderr.write(
      "Error: MCP endpoint must use https:// (or loopback http:// with --allow-insecure-local).\n"
    );
    process.exit(2);
  }
  return parsed.toString();
}

const MCP_URL = parseConfig(process.argv.slice(2));
let sessionId = null;

function writeMessage(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

function writeCompactJsonLine(rawText, fallbackId) {
  try {
    const parsed = JSON.parse(rawText);
    if (parsed && typeof parsed === "object") {
      writeMessage(parsed);
      return;
    }
  } catch {
    // Fall through to sanitized error if a request ID exists
  }
  if (fallbackId !== undefined) {
    writeMessage({
      jsonrpc: "2.0",
      id: fallbackId,
      error: { code: -32000, message: "Upstream returned invalid JSON-RPC payload." },
    });
  }
}

async function readBoundedText(res, maxBytes) {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error("Response exceeded maximum allowed size.");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(merged);
}

async function forward(line) {
  if (Buffer.byteLength(line, "utf8") > MAX_STDIN_BYTES) {
    writeMessage({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Request exceeds 2 MiB maximum size." },
    });
    return;
  }
  const trimmed = line.trim();
  if (!trimmed) return;

  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    writeMessage({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700, message: "Parse error: invalid JSON." },
    });
    return;
  }

  if (!req || typeof req !== "object" || Array.isArray(req) || req.jsonrpc !== "2.0") {
    const id = req && typeof req === "object" && !Array.isArray(req) && "id" in req ? req.id : null;
    writeMessage({
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Invalid Request: expected JSON-RPC 2.0 object." },
    });
    return;
  }

  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    "MCP-Protocol-Version": "2025-03-26",
  };
  if (sessionId) headers["Mcp-Session-Id"] = sessionId;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const res = await fetch(MCP_URL, {
      method: "POST",
      headers,
      body: JSON.stringify(req),
      redirect: "error",
      signal: controller.signal,
    });

    if (res.status === 404 && sessionId) {
      sessionId = null;
    }
    const sid = res.headers.get("mcp-session-id");
    if (res.ok && sid && SESSION_ID_RE.test(sid)) {
      sessionId = sid;
    }

    if (res.status === 202 || res.status === 204) return;

    if (!res.ok) {
      try {
        await readBoundedText(res, MAX_ERROR_BYTES);
      } catch {
        // Drain bounded error body safely
      }
      if (req.id !== undefined) {
        writeMessage({
          jsonrpc: "2.0",
          id: req.id,
          error: { code: -32000, message: `Upstream MCP HTTP error (${res.status}).` },
        });
      }
      return;
    }

    const text = (await readBoundedText(res, MAX_RESPONSE_BYTES)).trim();
    if (!text) return;

    const contentType = (res.headers.get("content-type") || "").toLowerCase();
    if (contentType.includes("text/event-stream") || text.startsWith("data:")) {
      let eventLines = [];
      const flushEvent = () => {
        if (eventLines.length === 0) return;
        const payload = eventLines.join("\n").trim();
        eventLines = [];
        if (!payload || payload === "[DONE]") return;
        writeCompactJsonLine(payload, req.id);
      };
      for (const rawLine of text.split(/\r?\n/)) {
        if (rawLine === "") {
          flushEvent();
        } else if (rawLine.startsWith("data:")) {
          eventLines.push(rawLine.slice(5).trimStart());
        }
      }
      flushEvent();
    } else if (contentType.includes("application/json") || text.startsWith("{")) {
      writeCompactJsonLine(text, req.id);
    } else if (req.id !== undefined) {
      writeMessage({
        jsonrpc: "2.0",
        id: req.id,
        error: { code: -32000, message: "Upstream returned unsupported content type." },
      });
    }
  } catch (err) {
    if (req.id !== undefined) {
      const msg =
        err && err.name === "AbortError"
          ? "Upstream MCP request timed out."
          : "Upstream MCP transport error.";
      writeMessage({
        jsonrpc: "2.0",
        id: req.id,
        error: { code: -32000, message: msg },
      });
    }
  } finally {
    clearTimeout(timer);
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
let chain = Promise.resolve();
rl.on("line", (line) => {
  rl.pause();
  chain = chain
    .then(() => forward(line))
    .finally(() => {
      rl.resume();
    });
});
rl.on("close", () => {
  chain.finally(() => {
    process.exitCode = 0;
  });
});
