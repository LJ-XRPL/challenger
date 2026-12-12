(function () {
  const TESTS = {
    fee: { id: 1, command: "fee" },
    book_offers: {
      id: 2,
      command: "book_offers",
      taker_gets: { currency: "XRP" },
      taker_pays: { currency: "USD", issuer: "rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B" },
      limit: 5,
    },
    amm_info: { id: 3, command: "amm_info", amm_account: "rGRUZfeqTrwizmiT4fZdVYgEWdoac2WBQ" },
    acct_tip: { id: 4, command: "account_tx", account: "rGRUZfeqTrwizmiT4fZdVYgEWdoac2WBQ", limit: 20 },
    acct_fwd: {
      id: 5,
      command: "account_tx",
      account: "rGRUZfeqTrwizmiT4fZdVYgEWdoac2WBQ",
      ledger_index_min: 108870000,
      ledger_index_max: 108880000,
      limit: 5,
      forward: true,
    },
    acct_v2: {
      id: 6,
      command: "account_tx",
      account: "rGRUZfeqTrwizmiT4fZdVYgEWdoac2WBQ",
      ledger_index_max: 108880000,
      limit: 3,
      api_version: 2,
    },
  };

  let ws = null;
  const pending = new Map();
  const tStatus = document.getElementById("tStatus");
  const tMs = document.getElementById("tMs");
  const tBytes = document.getElementById("tBytes");
  const tOut = document.getElementById("tOut");

  function ensureWs() {
    return new Promise((resolve, reject) => {
      if (ws && ws.readyState === WebSocket.OPEN) return resolve(ws);
      ws = new WebSocket("wss://mesh.lukejudges.com/");
      ws.onopen = () => resolve(ws);
      ws.onerror = () => reject(new Error("WebSocket connection error"));
      ws.onclose = () => {
        for (const [, p] of pending) p.reject(new Error("Socket closed"));
        pending.clear();
      };
      ws.onmessage = (ev) => {
        try {
          const data = JSON.parse(ev.data);
          if (data.id != null && pending.has(data.id)) {
            const p = pending.get(data.id);
            pending.delete(data.id);
            p.resolve({ data, bytes: ev.data.length });
          }
        } catch {}
      };
    });
  }

  document.querySelectorAll("[data-cmd]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const req = TESTS[btn.dataset.cmd];
      if (!req) return;
      tStatus.textContent = "Running...";
      tOut.textContent = "Sending " + JSON.stringify(req, null, 2);
      const t0 = performance.now();
      try {
        const sock = await ensureWs();
        const res = await new Promise((resolve, reject) => {
          const tm = setTimeout(() => {
            pending.delete(req.id);
            reject(new Error("Timeout"));
          }, 15000);
          pending.set(req.id, {
            resolve: (v) => {
              clearTimeout(tm);
              resolve(v);
            },
            reject: (e) => {
              clearTimeout(tm);
              reject(e);
            },
          });
          sock.send(JSON.stringify(req));
        });
        const ms = Math.round(performance.now() - t0);
        tStatus.textContent = res.data.status || "OK";
        tMs.textContent = ms + " ms";
        tBytes.textContent = res.bytes >= 1024 ? (res.bytes / 1024).toFixed(1) + " KiB" : res.bytes + " B";
        const pretty = JSON.stringify(res.data, null, 2);
        tOut.textContent =
          pretty.length > 6000
            ? pretty.slice(0, 6000) + "\n... (truncated preview; full " + res.bytes + " bytes received)"
            : pretty;
      } catch (err) {
        tStatus.textContent = "Error";
        tOut.textContent = String(err);
      }
    });
  });

  document.querySelectorAll("[data-copy-text]").forEach((btn) => {
    btn.addEventListener("click", () => {
      navigator.clipboard.writeText(btn.dataset.copyText).then(() => {
        const old = btn.textContent;
        btn.textContent = "Copied";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = old;
          btn.classList.remove("copied");
        }, 1400);
      });
    });
  });

  document.querySelectorAll("[data-copy-pre]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const code = btn.closest(".code-box")?.querySelector("pre code")?.textContent || "";
      navigator.clipboard.writeText(code).then(() => {
        btn.textContent = "Copied";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = "Copy";
          btn.classList.remove("copied");
        }, 1400);
      });
    });
  });

  fetch("https://challenger.lukejudges.com/network.json")
    .then((r) => r.json())
    .then((d) => {
      const core = (d.nodes || []).filter((n) => n.kind === "relay" && n.healthy);
      if (core.length) {
        document.getElementById("sRegions").textContent = String(core.length);
        const maxSeq = Math.max(...core.map((n) => Number(n.latest_ledger_seq || 0)));
        if (maxSeq > 0) document.getElementById("sTip").textContent = "#" + maxSeq.toLocaleString();
      }
    })
    .catch(() => {});

  fetch("https://mesh.lukejudges.com/router/stats")
    .then((r) => r.json())
    .then((d) => {
      const top = (d.candidates || [])[0];
      if (top) {
        document.getElementById("sRoute").textContent = "Nearest: " + top.id + " (" + top.rtt_ewma_ms + " ms est)";
      }
    })
    .catch(() => {});
})();
