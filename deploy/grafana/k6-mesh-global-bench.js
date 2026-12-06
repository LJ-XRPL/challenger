// Challenger Mesh vs xrplcluster.com — Global Decentralized Real-Tx k6 Benchmark
// Combines:
//   1) `ws_real_traffic`: 8 neutral global cloud load zones holding persistent WSS connections,
//      subscribing to live `ledger` streams, and querying freshly harvested live Mainnet accounts & tx hashes.
//   2) `globalping_isp_probe`: triggers Globalping's decentralized residential-ISP & multi-ASN probe
//      network (10 countries, 35+ distinct ASNs) and records global TTFB directly into Grafana metrics.
//
// Usage in Grafana Cloud:
//   Testing & synthetics -> Performance -> Create test -> Script editor -> paste this file.
//   Set env TARGET_URL=wss://mesh.lukejudges.com/ (default) or wss://xrplcluster.com/

import ws from 'k6/ws';
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter, Trend } from 'k6/metrics';

const TARGET_URL = __ENV.TARGET_URL || 'wss://mesh.lukejudges.com/';
const TARGET_HOST = TARGET_URL.replace(/^wss?:\/\//, '').split('/')[0];
const TARGET_HTTP_PATH = TARGET_HOST === 'mesh.lukejudges.com' ? '/health' : '/';

const wsHandshakeMs = new Trend('xrpl_ws_handshake_ms', true);
const rpcLatencyMs  = new Trend('xrpl_rpc_latency_ms', true);
const acctInfoMs    = new Trend('xrpl_account_info_ms', true);
const txLookupMs    = new Trend('xrpl_tx_lookup_ms', true);
const globalIspTtfb = new Trend('xrpl_globalping_isp_ttfb_ms', true);
const ledgerEvents  = new Counter('xrpl_ledger_closed_events');
const rpcErrors     = new Counter('xrpl_rpc_errors');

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
    xrpl_rpc_latency_ms: ['p(95)<300'],
    xrpl_account_info_ms: ['p(95)<450'],
    xrpl_rpc_errors: ['count<25'],
  },
  cloud: {
    name: `XRPL Decentralized Real-Tx Load (${TARGET_URL})`,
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

// Harvest real, fresh Mainnet accounts & tx hashes from the last 5 validated ledgers
export function setup() {
  const accounts = new Set();
  const txHashes = [];
  const seedRpc = 'https://xrplcluster.com/';

  const tipResp = http.post(
    seedRpc,
    JSON.stringify({ method: 'ledger_closed', params: [{}] }),
    { headers: { 'Content-Type': 'application/json' } }
  );
  const tipSeq = tipResp.json('result.ledger_index');

  for (let i = 0; i < 5 && tipSeq; i++) {
    const resp = http.post(
      seedRpc,
      JSON.stringify({
        method: 'ledger',
        params: [{ ledger_index: tipSeq - i, transactions: true, expand: true }],
      }),
      { headers: { 'Content-Type': 'application/json' } }
    );
    const txs = resp.json('result.ledger.transactions') || [];
    for (const tx of txs) {
      if (tx.Account) accounts.add(tx.Account);
      if (tx.Destination) accounts.add(tx.Destination);
      if (tx.hash && txHashes.length < 250) txHashes.push(tx.hash);
    }
  }

  return {
    accounts: Array.from(accounts).slice(0, 300),
    txHashes,
  };
}

export function wsRealTraffic(data) {
  const { accounts, txHashes } = data;
  const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];
  const tConnect = Date.now();
  const inflight = new Map();
  let nextId = 1;

  const res = ws.connect(
    TARGET_URL,
    { headers: { Origin: 'https://light.lukejudges.com' } },
    (socket) => {
      const sendReq = (cmd) => {
        const id = nextId++;
        inflight.set(id, { t0: Date.now(), cmd: cmd.command });
        socket.send(JSON.stringify({ id, ...cmd }));
      };

      socket.on('open', () => {
        wsHandshakeMs.add(Date.now() - tConnect);
        sendReq({ command: 'subscribe', streams: ['ledger'] });
        if (accounts.length > 0) {
          sendReq({ command: 'account_info', account: pick(accounts), ledger_index: 'validated' });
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
              rpcLatencyMs.add(dt);
              if (meta.cmd === 'account_info') acctInfoMs.add(dt);
              if (meta.cmd === 'tx') txLookupMs.add(dt);
            } else if (msg.error !== 'actNotFound' && msg.error !== 'txnNotFound') {
              rpcErrors.add(1);
            }
          }
        } catch {
          rpcErrors.add(1);
        }
      });

      socket.setInterval(() => {
        const r = Math.random();
        if (r < 0.40 && accounts.length) {
          sendReq({ command: 'account_info', account: pick(accounts), ledger_index: 'validated' });
        } else if (r < 0.60 && accounts.length) {
          sendReq({ command: 'account_lines', account: pick(accounts), ledger_index: 'validated', limit: 20 });
        } else if (r < 0.80 && txHashes.length) {
          sendReq({ command: 'tx', transaction: pick(txHashes) });
        } else if (r < 0.92) {
          sendReq({ command: 'fee' });
        } else {
          sendReq({ command: 'server_info' });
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
