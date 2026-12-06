// Challenger Mesh vs xrplcluster.com — Full-History Decentralized Real-Tx k6 Benchmark
// Simulates genuine global traffic across 8 neutral cloud load zones + Globalping residential ISPs,
// exercising:
//   - Live Tip: subscribe(ledger), account_info, account_lines, account_objects, fee, server_info, live tx
//   - DEX / Orderbooks: book_offers (XRP/USD Bitstamp & GateHub)
//   - Recent History: tx + ledger lookups from ~12h and ~4d ago
//   - Mid & Deep History: real tx + ledger lookups from 2018-2025 (ledgers 40M, 60M, 80M, 95M)
//
// Usage in Grafana Cloud:
//   Testing & synthetics -> Performance -> Create test -> Script editor -> paste this file.
//   Env: TARGET_URL=wss://mesh.lukejudges.com/ (default) or wss://xrplcluster.com/

import ws from 'k6/ws';
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter, Trend } from 'k6/metrics';

const TARGET_URL = __ENV.TARGET_URL || 'wss://mesh.lukejudges.com/';
const TARGET_HOST = TARGET_URL.replace(/^wss?:\/\//, '').split('/')[0];
const TARGET_HTTP_PATH = TARGET_HOST === 'mesh.lukejudges.com' ? '/health' : '/';

const wsHandshakeMs  = new Trend('xrpl_ws_handshake_ms', true);
const rpcLatencyMs   = new Trend('xrpl_rpc_latency_ms', true);
const tipAcctInfoMs  = new Trend('xrpl_tip_account_info_ms', true);
const tipAcctLinesMs = new Trend('xrpl_tip_account_lines_ms', true);
const tipTxMs        = new Trend('xrpl_tip_tx_ms', true);
const histTxMs       = new Trend('xrpl_hist_tx_ms', true);
const histLedgerMs   = new Trend('xrpl_hist_ledger_ms', true);
const bookOffersMs   = new Trend('xrpl_book_offers_ms', true);
const globalIspTtfb  = new Trend('xrpl_globalping_isp_ttfb_ms', true);
const ledgerEvents   = new Counter('xrpl_ledger_closed_events');
const rpcErrors      = new Counter('xrpl_rpc_errors');

const ORDERBOOKS = [
  {
    taker_gets: { currency: 'XRP' },
    taker_pays: { currency: 'USD', issuer: 'rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B' }, // Bitstamp USD
  },
  {
    taker_gets: { currency: 'USD', issuer: 'rhub8VRN55s94qWKDv6jmDy1pUykJzF3wq' }, // GateHub USD
    taker_pays: { currency: 'XRP' },
  },
];

export const options = {
  scenarios: {
    ws_real_traffic: {
      executor: 'ramping-vus',
      exec: 'wsRealTraffic',
      startVUs: 0,
      stages: [
        { duration: '1m', target: 50 },
        { duration: '2m', target: 150 },
        { duration: '1m', target: 150 },
        { duration: '30s', target: 0 },
      ],
    },
    globalping_isp_probe: {
      executor: 'per-vu-iterations',
      exec: 'globalpingIspProbe',
      vus: 1,
      iterations: 2,
      startTime: '15s',
    },
  },
  thresholds: {
    xrpl_rpc_latency_ms: ['p(95)<350'],
    xrpl_tip_account_info_ms: ['p(95)<400'],
    xrpl_rpc_errors: ['count<40'],
  },
  cloud: {
    name: `XRPL Full-History Real-Tx Load (${TARGET_URL})`,
    distribution: {
      'amazon:us:ashburn':   { loadZone: 'amazon:us:ashburn',   percent: 20 },
      'amazon:us:portland':  { loadZone: 'amazon:us:portland',  percent: 15 },
      'amazon:gb:london':    { loadZone: 'amazon:gb:london',    percent: 15 },
      'amazon:de:frankfurt': { loadZone: 'amazon:de:frankfurt', percent: 15 },
      'amazon:sg:singapore': { loadZone: 'amazon:sg:singapore', percent: 15 },
      'amazon:jp:tokyo':     { loadZone: 'amazon:jp:tokyo',     percent: 10 },
      'amazon:au:sydney':    { loadZone: 'amazon:au:sydney',    percent: 5 },
      'amazon:br:sao paulo': { loadZone: 'amazon:br:sao paulo', percent: 5 },
    },
  },
};

function fetchLedgerSample(seedRpc, seq) {
  const resp = http.post(
    seedRpc,
    JSON.stringify({
      method: 'ledger',
      params: [{ ledger_index: seq, transactions: true, expand: true }],
    }),
    { headers: { 'Content-Type': 'application/json' }, timeout: '8s' }
  );
  if (resp.status !== 200) return { accounts: [], txs: [] };
  const txs = resp.json('result.ledger.transactions') || [];
  const accounts = [];
  const hashes = [];
  for (const tx of txs) {
    if (tx && tx.Account) accounts.push(tx.Account);
    if (tx && tx.Destination) accounts.push(tx.Destination);
    if (tx && tx.hash) hashes.push(tx.hash);
  }
  return { accounts, txs: hashes };
}

// Harvest genuine accounts, tx hashes, and ledger indexes across tip + recent + mid + deep history
export function setup() {
  const seedRpc = 'https://xrplcluster.com/';
  const tipResp = http.post(
    seedRpc,
    JSON.stringify({ method: 'ledger_closed', params: [{}] }),
    { headers: { 'Content-Type': 'application/json' }, timeout: '8s' }
  );
  const tipSeq = tipResp.json('result.ledger_index') || 108000000;

  const tipAccounts = new Set();
  const tipTxHashes = [];
  for (let i = 0; i < 4; i++) {
    const s = fetchLedgerSample(seedRpc, tipSeq - i);
    for (const a of s.accounts) tipAccounts.add(a);
    for (const h of s.txs.slice(0, 40)) tipTxHashes.push(h);
  }

  // Sample across distinct historical eras (recent, mid, deep)
  const histLedgerSeqs = [
    tipSeq - 10000,   // ~11 hours ago
    tipSeq - 100000,  // ~4.5 days ago
    95000000,         // ~2025
    80000000,         // ~2023
    60000000,         // ~2020
    40000000,         // ~2018
  ].filter((n) => n > 32570 && n < tipSeq);

  const histTxHashes = [];
  const histAccounts = new Set();
  for (const seq of histLedgerSeqs) {
    const s = fetchLedgerSample(seedRpc, seq);
    for (const a of s.accounts.slice(0, 20)) histAccounts.add(a);
    for (const h of s.txs.slice(0, 20)) histTxHashes.push({ hash: h, seq });
  }

  return {
    tipSeq,
    accounts: Array.from(new Set([...tipAccounts, ...histAccounts])).slice(0, 350),
    tipTxHashes: tipTxHashes.slice(0, 150),
    histTxHashes,
    histLedgerSeqs,
  };
}

export function wsRealTraffic(data) {
  const { accounts, tipTxHashes, histTxHashes, histLedgerSeqs } = data;
  const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];
  const tConnect = Date.now();
  const inflight = new Map();
  let nextId = 1;

  const res = ws.connect(
    TARGET_URL,
    { headers: { Origin: 'https://light.lukejudges.com' } },
    (socket) => {
      const sendReq = (cmd, tag) => {
        const id = nextId++;
        inflight.set(id, { t0: Date.now(), tag });
        socket.send(JSON.stringify({ id, ...cmd }));
      };

      socket.on('open', () => {
        wsHandshakeMs.add(Date.now() - tConnect);
        sendReq({ command: 'subscribe', streams: ['ledger'] }, 'subscribe');
        if (accounts.length > 0) {
          sendReq({ command: 'account_info', account: pick(accounts), ledger_index: 'validated' }, 'tip_acct');
        }
      });

      socket.on('message', (raw) => {
        try {
          const msg = JSON.parse(raw);
          if (msg.type === 'ledgerClosed') {
            ledgerEvents.add(1);
            return;
          }
          if (msg.id && inflight.has(msg.id)) {
            const meta = inflight.get(msg.id);
            inflight.delete(msg.id);
            const dt = Date.now() - meta.t0;
            if (msg.status === 'success') {
              rpcLatencyMs.add(dt, { kind: meta.tag });
              if (meta.tag === 'tip_acct') tipAcctInfoMs.add(dt);
              else if (meta.tag === 'tip_lines') tipAcctLinesMs.add(dt);
              else if (meta.tag === 'tip_tx') tipTxMs.add(dt);
              else if (meta.tag === 'hist_tx') histTxMs.add(dt);
              else if (meta.tag === 'hist_ledger') histLedgerMs.add(dt);
              else if (meta.tag === 'book_offers') bookOffersMs.add(dt);
            } else if (!['actNotFound', 'txnNotFound', 'lgrNotFound', 'unknownCmd'].includes(msg.error)) {
              rpcErrors.add(1, { kind: meta.tag, err: String(msg.error || 'unknown') });
            }
          }
        } catch {
          rpcErrors.add(1, { kind: 'parse' });
        }
      });

      // Realistic full-spectrum XRPL traffic mix every 3s over a 45s session:
      // 30% tip account_info | 15% account_lines | 15% live tip tx |
      // 15% historical tx (12h -> 2018) | 10% historical ledger header |
      // 8% DEX book_offers | 7% fee / server_info
      socket.setInterval(() => {
        const r = Math.random();
        if (r < 0.30 && accounts.length) {
          sendReq({ command: 'account_info', account: pick(accounts), ledger_index: 'validated' }, 'tip_acct');
        } else if (r < 0.45 && accounts.length) {
          sendReq({ command: 'account_lines', account: pick(accounts), ledger_index: 'validated', limit: 20 }, 'tip_lines');
        } else if (r < 0.60 && tipTxHashes.length) {
          sendReq({ command: 'tx', transaction: pick(tipTxHashes) }, 'tip_tx');
        } else if (r < 0.75 && histTxHashes.length) {
          const item = pick(histTxHashes);
          sendReq({ command: 'tx', transaction: item.hash }, 'hist_tx');
        } else if (r < 0.85 && histLedgerSeqs.length) {
          sendReq({ command: 'ledger', ledger_index: pick(histLedgerSeqs), transactions: false }, 'hist_ledger');
        } else if (r < 0.93) {
          const ob = pick(ORDERBOOKS);
          sendReq({ command: 'book_offers', ...ob, limit: 15 }, 'book_offers');
        } else if (r < 0.97) {
          sendReq({ command: 'fee' }, 'fee');
        } else {
          sendReq({ command: 'server_info' }, 'server_info');
        }
      }, 3000);

      socket.setTimeout(() => socket.close(), 45000);
    }
  );

  check(res, { 'WS 101': (r) => r && r.status === 101 });
}

export function globalpingIspProbe() {
  const payload = {
    type: 'http',
    target: TARGET_HOST,
    locations: [
      { country: 'US', limit: 6 },
      { country: 'GB', limit: 4 },
      { country: 'DE', limit: 4 },
      { country: 'SG', limit: 4 },
      { country: 'JP', limit: 4 },
      { country: 'AU', limit: 3 },
      { country: 'BR', limit: 3 },
      { country: 'AE', limit: 3 },
      { country: 'IN', limit: 3 },
      { country: 'FR', limit: 3 },
    ],
    measurementOptions: {
      protocol: 'HTTPS',
      port: 443,
      request: {
        path: TARGET_HTTP_PATH,
        method: 'GET',
        headers: { 'User-Agent': 'challenger-k6-globalping/1' },
      },
    },
  };

  const created = http.post('https://api.globalping.io/v1/measurements', JSON.stringify(payload), {
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'challenger-k6-globalping/1' },
  });
  if (created.status !== 202) return;
  const id = created.json('id');
  if (!id) return;

  for (let i = 0; i < 20; i++) {
    sleep(1.5);
    const poll = http.get(`https://api.globalping.io/v1/measurements/${id}`);
    if (poll.status !== 200) continue;
    const status = poll.json('status');
    if (status && status !== 'in-progress') {
      const results = poll.json('results') || [];
      for (const r of results) {
        const ttfb = r && r.result && r.result.timings && r.result.timings.firstByte;
        if (typeof ttfb === 'number' && ttfb > 0) {
          globalIspTtfb.add(ttfb, { country: (r.probe && r.probe.country) || 'unknown' });
        }
      }
      break;
    }
  }
  sleep(60);
}
