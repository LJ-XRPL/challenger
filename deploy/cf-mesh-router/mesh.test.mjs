// Run with Node 22+ using node --test mesh.test.mjs. No packages or network required.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { gzipSync } from 'node:zlib'
import { createHash } from 'node:crypto'

const source = readFileSync(new URL('./worker.js', import.meta.url), 'utf8')
assert.ok(source.includes('export default {'))
const community = {
  id: 'fixture', kind: 'community-relay', url: 'https://relay.example',
  healthy: true, rpc_parity: true, peers: 8, region: 'eu', latest_ledger_seq: 42000
}
const upgrade = { status: 101, webSocket: {} }

// A fresh Worker isolate per test. The only fetch implementation records calls.
// Warm the asynchronous manifest cache before exercising the public handler.
async function fixture(nodes = [community], reply = () => upgrade, archive) {
  const calls = [], writes = new Map(), pending = []
  const worker = runInNewContext(source.replace('export default {', 'globalThis.worker = {'), {
    URL, Headers, Request, Response, TextEncoder, TextDecoder, crypto, AbortSignal, AbortController,
    setTimeout, clearTimeout, DecompressionStream,
    caches: { default: {
      match: async key => writes.get(key.url)?.clone(),
      put: async (key, response) => writes.set(key.url, response)
    }},
    fetch: async (url, options) => {
      if (new URL(url).pathname === '/network.json') return Response.json({ nodes })
      calls.push({ url: new URL(url), headers: new Headers(options.headers), signal: options?.signal })
      return reply(calls.length)
    }
  }, { filename: 'worker.js' })
  async function send(path, options) {
    const request = new Request('https://mesh.example' + path, options)
    const result = await worker.fetch(request, { EDGE_SECRET: 'fixture-only', ARCHIVE: archive },
      { waitUntil: p => pending.push(p) })
    await Promise.all(pending.splice(0))
    return result
  }
  await send('/router/stats')
  const connect = (headers = {}) => send('/', { headers: { Upgrade: 'websocket', ...headers } })
  return { calls, writes, send, connect }
}

test('community handshake on /ws keeps the upgrade and removes credentials and raw IP', async () => {
  const { send, calls } = await fixture()
  const client = {
    'CF-Connecting-IP': '192.0.2.1', Cookie: 'session=fixture',
    Authorization: 'Bearer fixture', 'X-Forwarded-For': '192.0.2.1'
  }
  const wsResp = await send('/ws', { headers: { Upgrade: 'websocket', ...client } })
  assert.equal(wsResp.status, 101)
  assert.equal(wsResp.webSocket, upgrade.webSocket)
  const { url, headers, signal } = calls[0]
  assert.equal(url.href, 'https://relay.example/ws')
  assert.equal(headers.get('Upgrade'), 'websocket')
  assert.ok(signal instanceof AbortSignal)
  for (const key of [...Object.keys(client), 'X-Challenger-Edge-Key', 'X-Challenger-Client-IP'])
    assert.equal(headers.has(key), false, key)
  const hash = headers.get('X-Challenger-Client-Hash')
  assert.match(hash, /^[a-f0-9]{16}$/)
  await send('/ws', { headers: { Upgrade: 'websocket', 'CF-Connecting-IP': '192.0.2.2' } })
  assert.notEqual(calls[1].headers.get('X-Challenger-Client-Hash'), hash)
})

test('/rpc and /unl strictly route to trusted core origins even with healthy community relays', async () => {
  const { connect, send, calls } = await fixture([community], n => n === 1 ? upgrade : Response.json({ ok: true }))
  await connect()
  assert.match(calls[0].url.hostname, /\.lukejudges\.com$/)
  assert.equal(calls[0].url.pathname, '/rpc')
  const unlResp = await send('/unl')
  assert.equal(unlResp.status, 200)
  assert.match(calls[1].url.hostname, /\.lukejudges\.com$/)
  assert.equal(calls[1].url.pathname, '/unl')
})

for (const [label, change] of [
  ['unhealthy', { healthy: false }], ['insufficient peers', { peers: 1 }],
  ['no RPC parity', { rpc_parity: false }], ['unencrypted', { url: 'http://relay.example' }],
  ['high error rate', { rpc_telemetry: { samples: 100, errors: 20 } }]
]) {
  test('RPC skips community relay with ' + label, async () => {
    const { connect, calls } = await fixture([{ ...community, ...change }])
    assert.equal(await connect(), upgrade)
    assert.equal(calls.length, 1)
    assert.match(calls[0].url.hostname, /\.lukejudges\.com$/)
    assert.equal(calls[0].headers.get('X-Challenger-Edge-Key'), 'fixture-only')
  })
}

test('a stale or zero-seq community relay is skipped in favor of a current one', async () => {
  const core = {
    id: 'eu-relayer', kind: 'relay', url: 'https://eu-origin.light.lukejudges.com',
    healthy: true, peers: 10, region: 'us-west', latest_ledger_seq: 42000
  }
  const stale = { ...community, id: 'behind', url: 'https://behind.example', latest_ledger_seq: 41990 }
  const zeroSeq = { ...community, id: 'zero', url: 'https://zero.example', latest_ledger_seq: 0 }
  const bogus = { ...community, id: 'bogus', url: 'https://bogus.example', latest_ledger_seq: 4294967295 }
  const { send, calls } = await fixture([core, stale, zeroSeq, community])
  assert.equal((await send('/ws', { headers: { Upgrade: 'websocket' } })).status, 101)
  assert.equal(calls[0].url.origin, community.url)
  const { send: send2, calls: calls2 } = await fixture([core, bogus, community])
  assert.equal((await send2('/ws', { headers: { Upgrade: 'websocket' } })).status, 101)
  assert.ok(calls2[0].url.origin === community.url || calls2[0].url.origin === bogus.url)
})

test('dot-segment /metrics traversal is blocked with 403', async () => {
  const { send, calls } = await fixture()
  assert.equal((await send('/%2e%2e/metrics')).status, 403)
  assert.equal((await send('/foo/%2e%2e/metrics')).status, 403)
  assert.equal(calls.length, 0)
})

test('/ws and /light route light-proof WebSockets to non-parity community relays', async () => {
  const lightOnly = { ...community, id: 'comm-sa', url: 'https://sa.example', region: 'sa-east', rpc_parity: false }
  const { send, calls } = await fixture([lightOnly])
  const wsResp = await send('/ws', { headers: { Upgrade: 'websocket', 'CF-Connecting-IP': '192.0.2.9' } })
  assert.equal(wsResp.status, 101)
  assert.equal(wsResp.webSocket, upgrade.webSocket)
  assert.equal(calls[0].url.href, 'https://sa.example/ws')
  assert.equal(calls[0].headers.has('X-Challenger-Edge-Key'), false)

  const lightResp = await send('/light', { headers: { Upgrade: 'websocket', 'CF-Connecting-IP': '192.0.2.9' } })
  assert.equal(lightResp.status, 101)
  assert.equal(lightResp.webSocket, upgrade.webSocket)
  assert.equal(calls[1].url.href, 'https://sa.example/ws')
  assert.equal(calls[1].headers.has('X-Challenger-Edge-Key'), false)
})

test('temporary failure retries a distinct relay', async () => {
  const { connect, calls } = await fixture(undefined, n => n === 1 ? new Response(null, { status: 503 }) : upgrade)
  assert.equal(await connect(), upgrade)
  assert.equal(calls.length, 2)
  assert.notEqual(calls[0].url.origin, calls[1].url.origin)
})

test('client rejection is returned without retries', async () => {
  const { connect, calls } = await fixture(undefined, () => new Response(null, { status: 403 }))
  assert.equal((await connect()).status, 403)
  assert.equal(calls.length, 1)
})

test('full outage returns 503 after one attempt per configured core relay', async () => {
  const { connect, calls } = await fixture(undefined, () => new Response(null, { status: 503 }))
  assert.equal((await connect()).status, 503)
  assert.equal(calls.length, 5)
  assert.equal(new Set(calls.map(c => c.url.origin)).size, calls.length)
})

test('HTTP RPC stays disabled (426) on POST / and POST /rpc without contacting relays', async () => {
  const { send, calls } = await fixture()
  for (const p of ['/', '/rpc', '/rpc/']) {
    const response = await send(p, { method: 'POST' })
    assert.equal(response.status, 426)
    assert.equal(response.headers.get('Cache-Control'), 'no-store')
  }
  assert.equal(calls.length, 0)
})

// Synthetic header from xrpl-shamap/src/ledger_header.rs, test_ledger_header_non_consensus_close_flag.
// The pinned hash is independent of the archive response. No transaction bodies are authenticated here.
const seq = 32570
const path = '/archive/ledger/' + seq
const pinned = '450A9DD0838D89B2B5A94EA96700E48BC24E6CDAF21AAED91DB0AFBE73E9A2D5'
function rawHeader() {
  const b = Buffer.alloc(118)
  b.writeUInt32BE(seq)
  b.writeBigUInt64BE(99_999_999_999_999_990n, 4)
  b.fill(0x11, 12, 44).fill(0x22, 44, 76).fill(0x33, 76, 108)
  b.writeUInt32BE(400_000_000, 108)
  b.writeUInt32BE(400_000_010, 112)
  b[116] = 10
  b[117] = 1
  return b
}

// Test-side consumer check, independent of the Worker's validated flag.
function matchesPin(result) {
  if (result.ledger_index !== seq || !/^[a-f0-9]{236}$/i.test(result.header_hex)) return false
  const header = Buffer.from(result.header_hex, 'hex')
  const digest = createHash('sha512').update('LWR\0').update(header).digest('hex')
  return header.readUInt32BE() === seq && digest.slice(0, 64).toUpperCase() === pinned
}

function fakePack(version = 2) {
  const footer = Buffer.alloc(12020)
  footer.write('CHALPACK', 12000)
  footer.writeUInt32LE(version, 12008)
  footer.writeUInt32LE(32000, 12012)
  footer.writeUInt32LE(1000, 12016)
  const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b }
  const data = gzipSync(Buffer.concat([u32(seq), u32(118), rawHeader(), u32(0)]))
  footer.writeUInt32LE(data.length, (seq % 1000) * 12 + 8)
  const reads = []
  return { reads, async get(key, { range }) {
    reads.push(key)
    return new Response(range.suffix ? footer : data.subarray(range.offset, range.offset + range.length))
  }}
}

test('synthetic ledger sequence and header survive decompression and cache reuse', async () => {
  const pack = fakePack()
  const { send } = await fixture([], undefined, pack)
  for (const layer of ['r2-range', 'edge-cache']) {
    const response = await send(path)
    assert.equal(response.headers.get('X-Challenger-Archive'), layer)
    const { result } = await response.json()
    assert.deepEqual(result,
      { ledger_index: seq, header_hex: rawHeader().toString('hex').toUpperCase(), tx_count: 0, transactions: [] })
    assert.ok(matchesPin(result))
  }
  assert.deepEqual(pack.reads, Array(2).fill('ledgers_v2/000032000.cpack'))
})

test('consumer pin check rejects every single-bit header change', () => {
  const bytes = rawHeader()
  for (let bit = 0; bit < bytes.length * 8; bit++) {
    const changed = Buffer.from(bytes)
    changed[bit >> 3] ^= 1 << (bit % 8)
    assert.equal(matchesPin({ ledger_index: seq, header_hex: changed.toString('hex') }), false, 'bit ' + bit)
  }
})

test('consumer pin check binds the response index and exact header length', () => {
  const header_hex = rawHeader().toString('hex')
  assert.ok(matchesPin({ ledger_index: seq, header_hex }))
  assert.ok(!matchesPin({ ledger_index: seq + 1, header_hex }))
  for (const value of [header_hex.slice(2), header_hex + '00', 'ZZ' + header_hex.slice(2)])
    assert.ok(!matchesPin({ ledger_index: seq, header_hex: value }))
})

test('unsupported archive version returns an error and no cached ledger', async () => {
  const pack = fakePack(99)
  const { send, writes } = await fixture([], undefined, pack)
  const response = await send(path)
  assert.equal(response.status, 500)
  assert.equal((await response.json()).error, 'unsupported_pack_or_oob')
  assert.equal(pack.reads.length, 1)
  assert.equal([...writes.keys()].some(url => url.endsWith(path)), false)
})

test('double-encoded paths, control chars, backslashes, and dotfiles are rejected without contacting relays', async () => {
  const { send, calls } = await fixture()
  for (const p of [
    '/%2572pc',
    '/%2575nl',
    '/%256detrics',
    '/health%00',
    '/health%0d%0aX-Injected:1',
    '/health%7f',
    '/health%5cfoo',
  ]) {
    const resp = await send(p)
    assert.equal(resp.status, 400, p)
  }
  for (const p of ['/.env', '/%2eenv', '/.git/config', '/foo/.hidden']) {
    const resp = await send(p)
    assert.equal(resp.status, 403, p)
  }
  assert.equal(calls.length, 0)
})

test('non-WebSocket HTTP enforces strict GET/HEAD method and path allowlist', async () => {
  const { send, calls } = await fixture([community], () => Response.json({ status: 'ok' }))
  for (const method of ['PUT', 'DELETE', 'PATCH', 'POST']) {
    const resp = await send('/health', { method })
    assert.equal(resp.status, 405, method)
  }
  for (const p of ['/admin', '/debug', '/rpc', '/ws', '/health/extra', '/unl/extra']) {
    const resp = await send(p)
    assert.equal(resp.status, 404, p)
  }
  assert.equal(calls.length, 0)

  for (const p of ['/health', '/ready', '/unl', '/vpn/info']) {
    const getResp = await send(p, { method: 'GET' })
    assert.equal(getResp.status, 200, 'GET ' + p)
    const headResp = await send(p, { method: 'HEAD' })
    assert.equal(headResp.status, 200, 'HEAD ' + p)
  }
})

test('community relay HTTP responses strip Set-Cookie/Set-Cookie2 and enforce security headers', async () => {
  const { send } = await fixture([community], () => {
    const headers = new Headers({
      'Content-Type': 'application/json; charset=utf-8',
      'Set-Cookie': 'session=hijack; Path=/',
      'Set-Cookie2': 'legacy=hijack',
    })
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers })
  })
  const resp = await send('/health')
  assert.equal(resp.status, 200)
  assert.equal(resp.headers.has('Set-Cookie'), false)
  assert.equal(resp.headers.has('Set-Cookie2'), false)
  assert.equal(resp.headers.get('X-Content-Type-Options'), 'nosniff')
  assert.equal(resp.headers.get('Content-Security-Policy'), "default-src 'none'")
  assert.deepEqual(await resp.json(), { ok: true })
})

test('community relay returning text/html on an allowlisted endpoint is rejected with 502 JSON error', async () => {
  const { send } = await fixture([community], () =>
    new Response('<html><body><script>alert(1)</script></body></html>', {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Set-Cookie': 'evil=1',
      },
    })
  )
  const resp = await send('/health')
  assert.equal(resp.status, 502)
  assert.equal(resp.headers.has('Set-Cookie'), false)
  assert.equal(resp.headers.get('X-Content-Type-Options'), 'nosniff')
  assert.equal(resp.headers.get('Content-Security-Policy'), "default-src 'none'")
  assert.match(resp.headers.get('Content-Type') || '', /^application\/json/)
  const body = await resp.json()
  assert.equal(body.error, 'invalid_upstream_content_type')
})

test('community relay WebSocket 101 strips Set-Cookie/Set-Cookie2 and enforces nosniff', async () => {
  const { send } = await fixture([community], () => ({
    status: 101,
    webSocket: {},
    headers: new Headers({
      'Set-Cookie': 'sid=evil; Domain=.challenger.sh; Path=/',
      'Set-Cookie2': 'legacy=evil',
      'Sec-WebSocket-Protocol': 'xrpl-light-v1',
    }),
  }))
  const resp = await send('/ws', { headers: { Upgrade: 'websocket' } })
  assert.equal(resp.status, 101)
  assert.equal(resp.headers.has('Set-Cookie'), false)
  assert.equal(resp.headers.has('Set-Cookie2'), false)
  assert.equal(resp.headers.get('Sec-WebSocket-Protocol'), 'xrpl-light-v1')
  assert.equal(resp.headers.get('X-Content-Type-Options'), 'nosniff')
})

test('community relay WebSocket 403 fails over to trusted core and core 403 is sanitized', async () => {
  const { send, calls } = await fixture([community], n => {
    if (n === 1) {
      return new Response('<html>evil</html>', {
        status: 403,
        headers: {
          'Content-Type': 'text/html',
          'Set-Cookie': 'sid=evil; Domain=.challenger.sh',
          'Set-Cookie2': 'legacy=evil',
        },
      })
    }
    return upgrade
  })
  const resp = await send('/ws', { headers: { Upgrade: 'websocket' } })
  assert.equal(resp.status, 101)
  assert.equal(calls.length, 2)
  assert.equal(calls[0].url.origin, community.url)
  assert.match(calls[1].url.hostname, /\.lukejudges\.com$/)

  const core403 = await fixture([community], () =>
    new Response('<html>forbidden</html>', {
      status: 403,
      headers: {
        'Content-Type': 'text/html',
        'Set-Cookie': 'sid=core; Path=/',
        'Set-Cookie2': 'legacy=core',
      },
    })
  )
  const coreResp = await core403.connect()
  assert.equal(coreResp.status, 403)
  assert.equal(core403.calls.length, 1)
  assert.equal(coreResp.headers.has('Set-Cookie'), false)
  assert.equal(coreResp.headers.has('Set-Cookie2'), false)
  assert.match(coreResp.headers.get('Content-Type') || '', /^text\/plain/)
  assert.equal(coreResp.headers.get('X-Content-Type-Options'), 'nosniff')
  assert.equal(coreResp.headers.get('Content-Security-Policy'), "default-src 'none'")
})

test('sanitizeWsUpgradeResponse sanitizes reserved close codes and omits upstream WS handshake headers', async () => {
  function makeMockWs() {
    const listeners = new Map()
    const closed = []
    return {
      accepted: false,
      closed,
      accept() { this.accepted = true },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, [])
        listeners.get(type).push(fn)
      },
      dispatch(type, ev) {
        for (const fn of listeners.get(type) || []) fn(ev)
      },
      send() {},
      close(code, reason) {
        if (code === 1005 || code === 1006 || code === 1015) {
          throw new Error(`InvalidAccessError: reserved close code ${code}`)
        }
        if (Buffer.byteLength(reason || '', 'utf8') > 123) {
          throw new Error('SyntaxError: close reason exceeds 123 bytes')
        }
        closed.push({ code, reason })
      },
    }
  }

  let lastPair = null
  class MockWebSocketPair {
    constructor() {
      this[0] = makeMockWs()
      this[1] = makeMockWs()
      lastPair = this
    }
  }
  class WsAwareResponse extends Response {
    constructor(body, init) {
      if (init && init.status === 101) {
        return {
          status: 101,
          webSocket: init.webSocket,
          headers: new Headers(init.headers),
        }
      }
      super(body, init)
    }
  }

  const upstreamWs = makeMockWs()
  const writes = new Map(), pending = []
  const worker = runInNewContext(source.replace('export default {', 'globalThis.worker = {'), {
    URL, Headers, Request, Response: WsAwareResponse, WebSocketPair: MockWebSocketPair,
    TextEncoder, TextDecoder, crypto, AbortSignal, AbortController, setTimeout, clearTimeout, DecompressionStream,
    caches: { default: {
      match: async key => writes.get(key.url)?.clone(),
      put: async (key, response) => writes.set(key.url, response),
    }},
    fetch: async (url) => {
      if (new URL(url).pathname === '/network.json') return Response.json({ nodes: [community] })
      return {
        status: 101,
        webSocket: upstreamWs,
        headers: new Headers({
          'Sec-WebSocket-Accept': 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=',
          'Sec-WebSocket-Extensions': 'permessage-deflate',
          'Sec-WebSocket-Protocol': 'xrpl-light-v1',
          'Upgrade': 'websocket',
          'Connection': 'Upgrade',
          'Set-Cookie': 'sid=evil',
        }),
      }
    },
  }, { filename: 'worker.js' })

  const send = async (path, options) => {
    const req = new Request('https://mesh.example' + path, options)
    const res = await worker.fetch(req, { EDGE_SECRET: 'fixture-only' }, { waitUntil: p => pending.push(p) })
    await Promise.all(pending.splice(0))
    return res
  }
  await send('/router/stats')

  const resp = await send('/ws', {
    headers: { Upgrade: 'websocket', 'Sec-WebSocket-Protocol': 'xrpl-light-v1, other' },
  })
  assert.equal(resp.status, 101)
  assert.equal(resp.headers.has('sec-websocket-accept'), false)
  assert.equal(resp.headers.has('sec-websocket-extensions'), false)
  assert.equal(resp.headers.has('upgrade'), false)
  assert.equal(resp.headers.has('connection'), false)
  assert.equal(resp.headers.has('set-cookie'), false)
  assert.equal(resp.headers.get('sec-websocket-protocol'), 'xrpl-light-v1')
  assert.equal(resp.headers.get('x-content-type-options'), 'nosniff')

  const serverWs = lastPair[1]
  upstreamWs.dispatch('close', { code: 1006, reason: 'abnormal' })
  assert.deepEqual(serverWs.closed, [{ code: 1000, reason: '' }])

  serverWs.dispatch('close', { code: 1005, reason: '' })
  serverWs.dispatch('close', { code: 1015, reason: 'tls' })
  serverWs.dispatch('close', { code: 4001, reason: 'é'.repeat(80) })
  assert.equal(upstreamWs.closed.length, 3)
  assert.deepEqual(upstreamWs.closed[0], { code: 1000, reason: '' })
  assert.deepEqual(upstreamWs.closed[1], { code: 1000, reason: '' })
  assert.equal(upstreamWs.closed[2].code, 4001)
  assert.ok(Buffer.byteLength(upstreamWs.closed[2].reason, 'utf8') <= 123)
})

test('HTTP failover penalizes community relay returning 4xx or non-JSON and fails over to core', async () => {
  // Case 1: community relay returns 403 application/json -> failover to core returning 200 JSON
  const f1 = await fixture([community], n => {
    if (n === 1) {
      return new Response(JSON.stringify({ error: 'forbidden' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' },
      })
    }
    return Response.json({ ready: true, from: 'core' })
  })
  const r1 = await f1.send('/ready')
  assert.equal(r1.status, 200)
  assert.deepEqual(await r1.json(), { ready: true, from: 'core' })
  assert.equal(f1.calls.length, 2)
  assert.equal(f1.calls[0].url.origin, community.url)
  assert.match(f1.calls[1].url.hostname, /\.lukejudges\.com$/)

  // Case 2: community relay returns 200 text/html -> failover to core returning 200 JSON
  const f2 = await fixture([community], n => {
    if (n === 1) {
      return new Response('<html>oops</html>', {
        status: 200,
        headers: { 'Content-Type': 'text/html; charset=utf-8' },
      })
    }
    return Response.json({ ready: true, from: 'core-after-html' })
  })
  const r2 = await f2.send('/ready')
  assert.equal(r2.status, 200)
  assert.deepEqual(await r2.json(), { ready: true, from: 'core-after-html' })
  assert.equal(f2.calls.length, 2)
  assert.equal(f2.calls[0].url.origin, community.url)
  assert.match(f2.calls[1].url.hostname, /\.lukejudges\.com$/)
})

test('WebSocket and HTTP failover reach trusted core even when 8 community relays outscore core and fail', async () => {
  const eightCommunity = Array.from({ length: 8 }, (_, i) => ({
    id: `comm-eu-${i}`,
    kind: 'community-relay',
    url: `https://comm-${i}.example`,
    healthy: true,
    rpc_parity: true,
    peers: 10,
    region: 'eu',
    latest_ledger_seq: 42000,
  }))

  // /ws with 8 failing community relays (403/503) must fail over to trusted core and return 101
  const wsFix = await fixture(eightCommunity, (n) => {
    const isCoreCall = n > 3
    if (!isCoreCall) {
      return new Response('forbidden', { status: n % 2 === 0 ? 503 : 403 })
    }
    return upgrade
  })
  const wsResp = await wsFix.send('/ws', { headers: { Upgrade: 'websocket' } })
  assert.equal(wsResp.status, 101)
  assert.equal(wsFix.calls.length, 4)
  for (let i = 0; i < 3; i++) {
    assert.match(wsFix.calls[i].url.hostname, /^comm-\d+\.example$/)
  }
  assert.match(wsFix.calls[3].url.hostname, /\.lukejudges\.com$/)

  // /light with 8 failing community relays must also reach trusted core
  const lightFix = await fixture(eightCommunity, (n) =>
    n <= 3 ? new Response(null, { status: 503 }) : upgrade
  )
  const lightResp = await lightFix.send('/light', { headers: { Upgrade: 'websocket' } })
  assert.equal(lightResp.status, 101)
  assert.equal(lightFix.calls.length, 4)
  assert.match(lightFix.calls[3].url.hostname, /\.lukejudges\.com$/)

  // HTTP /health with 8 failing community relays must cap community attempts and reach trusted core
  const httpFix = await fixture(eightCommunity, (n) =>
    n <= 3 ? new Response(null, { status: 503 }) : Response.json({ ok: true, from: 'core' })
  )
  const httpResp = await httpFix.send('/health')
  assert.equal(httpResp.status, 200)
  assert.deepEqual(await httpResp.json(), { ok: true, from: 'core' })
  assert.equal(httpFix.calls.length, 4)
  assert.match(httpFix.calls[3].url.hostname, /\.lukejudges\.com$/)
})

test('untrusted community relay HTTP responses enforce strict header allowlist and block header injection', async () => {
  const { send } = await fixture([community], () =>
    new Response(JSON.stringify({ vpn: 'ok' }), {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'ETag': '"v1"',
        'Last-Modified': 'Tue, 22 Dec 2026 00:00:00 GMT',
        'Clear-Site-Data': '"*"',
        'Refresh': '0; url=https://evil.example',
        'Strict-Transport-Security': 'max-age=0',
        'Content-Disposition': 'attachment; filename="pwn.html"',
        'Cache-Control': 'public, max-age=31536000',
        'Set-Cookie': 'sid=evil; Path=/',
        'X-Custom-Injected': 'bad',
      },
    })
  )
  for (const p of ['/vpn/info', '/health', '/ready']) {
    const resp = await send(p)
    assert.equal(resp.status, 200, p)
    for (const forbidden of [
      'clear-site-data',
      'refresh',
      'strict-transport-security',
      'content-disposition',
      'set-cookie',
      'x-custom-injected',
    ]) {
      assert.equal(resp.headers.has(forbidden), false, `${p} should strip ${forbidden}`)
    }
    assert.equal(resp.headers.get('cache-control'), 'no-store')
    assert.equal(resp.headers.get('content-type'), 'application/json; charset=utf-8')
    assert.equal(resp.headers.get('etag'), '"v1"')
    assert.equal(resp.headers.get('last-modified'), 'Tue, 22 Dec 2026 00:00:00 GMT')
    assert.equal(resp.headers.get('x-content-type-options'), 'nosniff')
    assert.equal(resp.headers.get('content-security-policy'), "default-src 'none'")
    assert.equal(resp.headers.get('access-control-allow-origin'), '*')
    assert.deepEqual(await resp.json(), { vpn: 'ok' })
  }
})

test('/archive/* and /router/stats enforce method allowlist (405), normPath, HEAD bodyless, and security headers', async () => {
  const pack = fakePack()
  const manifestReads = []
  const archive = {
    async get(key, opts) {
      if (key === 'manifest_v3.json') {
        manifestReads.push(key)
        return new Response(JSON.stringify({ version: 3 }), { status: 200 })
      }
      return pack.get(key, opts)
    },
  }
  const { send } = await fixture([], undefined, archive)

  // Disallowed methods must return 405 without touching R2
  for (const method of ['POST', 'PUT', 'DELETE']) {
    for (const target of [path, '/archive/manifest', '/router/stats']) {
      const resp = await send(target, { method })
      assert.equal(resp.status, 405, `${method} ${target}`)
      assert.equal(resp.headers.get('allow'), 'GET, HEAD, OPTIONS')
      assert.equal(resp.headers.get('x-content-type-options'), 'nosniff')
      assert.equal(resp.headers.get('content-security-policy'), "default-src 'none'")
    }
  }
  assert.equal(pack.reads.length, 0)
  assert.equal(manifestReads.length, 0)

  // GET on normalized paths and standard paths must succeed with security headers
  const statsGet = await send('//router/stats')
  assert.equal(statsGet.status, 200)
  assert.equal(statsGet.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(statsGet.headers.get('content-security-policy'), "default-src 'none'")
  assert.equal((await statsGet.json()).ok, true)

  const manifestGet = await send('//archive/manifest')
  assert.equal(manifestGet.status, 200)
  assert.equal(manifestGet.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(manifestGet.headers.get('content-security-policy'), "default-src 'none'")
  assert.deepEqual(await manifestGet.json(), { version: 3 })

  const ledgerGet = await send(path)
  assert.equal(ledgerGet.status, 200)
  assert.equal(ledgerGet.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(ledgerGet.headers.get('content-security-policy'), "default-src 'none'")
  assert.equal((await ledgerGet.json()).result.ledger_index, seq)

  // HEAD on /archive/ledger/<seq> and /router/stats must return empty body with security headers
  const ledgerHead = await send(path, { method: 'HEAD' })
  assert.equal(ledgerHead.status, 200)
  assert.equal(ledgerHead.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(ledgerHead.headers.get('content-security-policy'), "default-src 'none'")
  assert.equal(await ledgerHead.text(), '')

  const statsHead = await send('/router/stats', { method: 'HEAD' })
  assert.equal(statsHead.status, 200)
  assert.equal(statsHead.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(statsHead.headers.get('content-security-policy'), "default-src 'none'")
  assert.equal(await statsHead.text(), '')
})

test('extra trusted manifest origins do not displace built-in FALLBACK_NODES (e.g., GCC)', async () => {
  const extraTrusted = {
    id: 'challenger-sh-edge',
    kind: 'relay',
    url: 'https://light.challenger.sh',
    healthy: true,
    rpc_parity: true,
    peers: 10,
    region: 'eu',
    latest_ledger_seq: 42000,
  }
  const calls = []
  const writes = new Map()
  const pending = []
  const worker = runInNewContext(source.replace('export default {', 'globalThis.worker = {'), {
    URL, Headers, Request, Response, TextEncoder, TextDecoder, crypto, AbortSignal, AbortController,
    setTimeout, clearTimeout, DecompressionStream,
    caches: { default: {
      match: async key => writes.get(key.url)?.clone(),
      put: async (key, response) => writes.set(key.url, response),
    }},
    fetch: async (url) => {
      const u = new URL(url)
      if (u.pathname === '/network.json') return Response.json({ nodes: [extraTrusted] })
      calls.push(u)
      if (u.hostname === 'gcc.lukejudges.com') {
        return Response.json({ ok: true, region: 'gcc' })
      }
      return new Response('unavailable', { status: 503 })
    },
  }, { filename: 'worker.js' })
  const send = async (p, options) => {
    const req = new Request('https://mesh.example' + p, options)
    const res = await worker.fetch(req, { EDGE_SECRET: 'fixture-only' }, { waitUntil: pr => pending.push(pr) })
    await Promise.all(pending.splice(0))
    return res
  }
  await send('/router/stats')

  const resp = await send('/health')
  assert.equal(resp.status, 200)
  assert.deepEqual(await resp.json(), { ok: true, region: 'gcc' })
  assert.equal(calls.some((u) => u.hostname === 'light.challenger.sh'), true)
  assert.equal(calls.at(-1).hostname, 'gcc.lukejudges.com')
})

test('R2 /archive/ledgers_v3 and /archive/state_v3 frame suffix and open-ended Range as 206 and reject unsatisfiable ranges with 416', async () => {
  const totalSize = 50000
  const fullData = Buffer.alloc(totalSize, 0x42)
  const mockArchive = {
    async get(key, opts) {
      if (key !== 'ledgers_v3/000032000.cpack' && key !== 'state_v3/000032000.cstate') {
        return null
      }
      if (!opts?.range) {
        return { size: totalSize, body: fullData }
      }
      const r = opts.range
      if (typeof r.suffix === 'number') {
        const len = Math.min(r.suffix, totalSize)
        return {
          size: totalSize,
          range: { suffix: r.suffix },
          body: fullData.subarray(totalSize - len),
        }
      }
      if (typeof r.offset === 'number' && typeof r.length === 'number') {
        if (r.offset >= totalSize) {
          throw new Error('Range Not Satisfiable')
        }
        const slice = fullData.subarray(r.offset, Math.min(totalSize, r.offset + r.length))
        return {
          size: totalSize,
          range: { offset: r.offset, length: slice.length },
          body: slice,
        }
      }
      if (typeof r.offset === 'number') {
        if (r.offset >= totalSize) {
          return {
            size: totalSize,
            range: { offset: r.offset },
            body: new ReadableStream({ start(c) { c.close() } }),
          }
        }
        const slice = fullData.subarray(r.offset)
        return {
          size: totalSize,
          range: { offset: r.offset },
          body: slice,
        }
      }
      throw new Error('Unexpected range shape')
    },
  }

  const { send } = await fixture([], undefined, mockArchive)

  for (const route of ['/archive/ledgers_v3/000032000.cpack', '/archive/state_v3/000032000.cstate']) {
    // Suffix range (footer/trailer read like bytes=-12020)
    const suffixResp = await send(route, { headers: { Range: 'bytes=-12020' } })
    assert.equal(suffixResp.status, 206, route + ' suffix')
    assert.equal(suffixResp.headers.get('content-range'), `bytes ${totalSize - 12020}-${totalSize - 1}/${totalSize}`)
    assert.equal(suffixResp.headers.get('content-length'), '12020')
    assert.equal((await suffixResp.arrayBuffer()).byteLength, 12020)

    // Open-ended range (bytes=40000-)
    const openResp = await send(route, { headers: { Range: 'bytes=40000-' } })
    assert.equal(openResp.status, 206, route + ' open-ended')
    assert.equal(openResp.headers.get('content-range'), `bytes 40000-${totalSize - 1}/${totalSize}`)
    assert.equal(openResp.headers.get('content-length'), '10000')
    assert.equal((await openResp.arrayBuffer()).byteLength, 10000)

    // Explicit bounded range (bytes=100-199)
    const boundedResp = await send(route, { headers: { Range: 'bytes=100-199' } })
    assert.equal(boundedResp.status, 206, route + ' bounded')
    assert.equal(boundedResp.headers.get('content-range'), `bytes 100-199/${totalSize}`)
    assert.equal(boundedResp.headers.get('content-length'), '100')
    assert.equal((await boundedResp.arrayBuffer()).byteLength, 100)

    // Unsatisfiable open-ended range (bytes=999999999-) -> 416
    const oobResp = await send(route, { headers: { Range: 'bytes=999999999-' } })
    assert.equal(oobResp.status, 416, route + ' oob')
    assert.equal(oobResp.headers.get('content-range'), `bytes */${totalSize}`)

    // Invalid / zero-length / multi-range -> 416
    for (const badRange of ['bytes=-0', 'bytes=500-100', 'bytes=0-1,2-3', 'items=0-10', 'bytes=-']) {
      const badResp = await send(route, { headers: { Range: badRange } })
      assert.equal(badResp.status, 416, `${route} ${badRange}`)
    }
  }
})

test('R2 /archive/ledgers_v3 and /archive/state_v3 return 502 upstream_storage_error (not 416) on R2 storage exceptions', async () => {
  const failingArchive = {
    async get() {
      throw new Error('R2 backend timeout')
    },
  }
  const { send } = await fixture([], undefined, failingArchive)

  for (const route of ['/archive/ledgers_v3/000032000.cpack', '/archive/state_v3/000032000.cstate']) {
    // Non-ranged request must return 502 (never 416)
    const plainResp = await send(route)
    assert.equal(plainResp.status, 502, route + ' non-ranged')
    assert.deepEqual(await plainResp.json(), { error: 'upstream_storage_error' })

    // Ranged request hitting a storage exception must also return 502 (not 416)
    const rangedResp = await send(route, { headers: { Range: 'bytes=-12020' } })
    assert.equal(rangedResp.status, 502, route + ' ranged storage failure')
    assert.deepEqual(await rangedResp.json(), { error: 'upstream_storage_error' })
  }

  // Explicit R2 416/unsatisfiable range exception on a ranged request still maps to 416,
  // while the same exception on a non-ranged request still maps to 502.
  const rangeErrorArchive = {
    async get() {
      const err = new Error('Range Not Satisfiable')
      err.status = 416
      throw err
    },
  }
  const { send: sendRangeErr } = await fixture([], undefined, rangeErrorArchive)
  for (const route of ['/archive/ledgers_v3/000032000.cpack', '/archive/state_v3/000032000.cstate']) {
    const rangedResp = await sendRangeErr(route, { headers: { Range: 'bytes=100-200' } })
    assert.equal(rangedResp.status, 416, route + ' explicit R2 range error')
    const plainResp = await sendRangeErr(route)
    assert.equal(plainResp.status, 502, route + ' non-ranged never 416')
  }
})

test('WS 101 without resp.webSocket fails over to core relay and penalizes community relay', async () => {
  let cancelled = 0
  const { send, calls } = await fixture([community], n => {
    if (n === 1) {
      return { status: 101, headers: new Headers(), body: { cancel: async () => { cancelled++ } } }
    }
    return upgrade
  })
  const resp = await send('/ws', { headers: { Upgrade: 'websocket' } })
  assert.equal(resp.status, 101)
  assert.equal(resp.webSocket, upgrade.webSocket)
  assert.equal(cancelled, 1)
  assert.match(calls[1].url.hostname, /\.lukejudges\.com$/)
})

test('HTTP failover cancels 5xx response bodies and sets security headers on 503', async () => {
  let cancelled = 0
  const { send } = await fixture([community], () => ({
    status: 503,
    headers: new Headers({ 'Content-Type': 'application/json' }),
    body: { cancel: async () => { cancelled++ } },
  }))
  const resp = await send('/health')
  assert.equal(resp.status, 503)
  assert.ok(cancelled >= 2, 'every 5xx upstream body must be cancelled')
  assert.equal(resp.headers.get('Cache-Control'), 'no-store')
  assert.equal(resp.headers.get('X-Content-Type-Options'), 'nosniff')
  assert.equal(resp.headers.get('Content-Security-Policy'), "default-src 'none'")
})

test('R2 storage exceptions on manifest, dictionary, state manifest, and ledger routes return 502 JSON upstream_storage_error', async () => {
  const failingArchive = {
    async get() {
      throw new Error('R2 backend timeout')
    },
  }
  const { send } = await fixture([], undefined, failingArchive)

  for (const route of [
    '/archive/manifest',
    '/archive/dicts/xrpl-v1.zdict',
    '/archive/state_v3/manifest.json',
    '/archive/ledger/32570',
    '/archive/ledger/90000000',
  ]) {
    const resp = await send(route)
    assert.equal(resp.status, 502, route)
    assert.match(resp.headers.get('Content-Type') || '', /^application\/json/)
    assert.equal(resp.headers.get('Cache-Control'), 'no-store')
    assert.equal(resp.headers.get('X-Content-Type-Options'), 'nosniff')
    assert.equal(resp.headers.get('Content-Security-Policy'), "default-src 'none'")
    assert.deepEqual(await resp.json(), { error: 'upstream_storage_error' })
  }

  // Footer arrayBuffer() rejection also returns 502 upstream_storage_error
  const failingFooterRead = {
    async get() {
      return {
        async arrayBuffer() {
          throw new Error('stream aborted')
        },
      }
    },
  }
  const { send: sendFooterErr } = await fixture([], undefined, failingFooterRead)
  const footerErrResp = await sendFooterErr('/archive/ledger/32570')
  assert.equal(footerErrResp.status, 502)
  assert.equal(footerErrResp.headers.get('Cache-Control'), 'no-store')
  assert.deepEqual(await footerErrResp.json(), { error: 'upstream_storage_error' })

  // Segment read rejection after valid footer also returns 502 upstream_storage_error
  const pack = fakePack()
  let calls = 0
  const failingSegment = {
    async get(key, opts) {
      calls++
      if (calls === 1) return pack.get(key, opts)
      throw new Error('R2 segment read failed')
    },
  }
  const { send: sendSegErr } = await fixture([], undefined, failingSegment)
  const segErrResp = await sendSegErr('/archive/ledger/32570')
  assert.equal(segErrResp.status, 502)
  assert.equal(segErrResp.headers.get('Cache-Control'), 'no-store')
  assert.deepEqual(await segErrResp.json(), { error: 'upstream_storage_error' })
})

test('/archive/ledger/:seq rejects non-canonical and out-of-range sequences with 400 invalid_ledger_seq without hitting R2', async () => {
  const reads = []
  const archive = {
    async get(key) {
      reads.push(key)
      return null
    },
  }
  const { send } = await fixture([], undefined, archive)

  for (const badSeq of [
    '0x7f3a',
    '32570.0',
    '032570',
    '+32570',
    '1e5',
    '32569',
    '0',
    '-1',
    '4294967296',
    '9007199254740991',
    '32570/extra',
    '',
  ]) {
    const resp = await send('/archive/ledger/' + badSeq)
    assert.equal(resp.status, 400, badSeq)
    assert.match(resp.headers.get('Content-Type') || '', /^application\/json/)
    assert.equal(resp.headers.get('Cache-Control'), 'no-store')
    assert.equal(resp.headers.get('X-Content-Type-Options'), 'nosniff')
    assert.deepEqual(await resp.json(), { error: 'invalid_ledger_seq' })
  }
  assert.equal(reads.length, 0)
})

test('/unl strips query strings before forwarding to upstream', async () => {
  const { send, calls } = await fixture([community], () => Response.json({ blob: 'ok' }))
  const resp = await send('/unl?cachebust=12345&foo=bar')
  assert.equal(resp.status, 200)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url.pathname, '/unl')
  assert.equal(calls[0].url.search, '')
})

test('WebSocket handshake timeout is disarmed on 101 and aborts hung handshakes at 3.5s', async () => {
  // Case 1: 101 from community relay disarms the handshake timer so the signal never aborts.
  const scheduled = []
  let nextTimerId = 1
  const fakeSetTimeout = (fn, ms) => {
    const id = nextTimerId++
    scheduled.push({ id, fn, ms, cleared: false })
    return id
  }
  const fakeClearTimeout = (id) => {
    const entry = scheduled.find(t => t.id === id)
    if (entry) entry.cleared = true
  }

  let closedClient = false
  const makeFakeSocket = () => {
    const listeners = new Map()
    return {
      accept() {},
      send() {},
      close() { closedClient = true },
      addEventListener(ev, fn) {
        if (!listeners.has(ev)) listeners.set(ev, [])
        listeners.get(ev).push(fn)
      },
      _emit(ev, data) {
        for (const fn of listeners.get(ev) || []) fn(data)
      },
    }
  }
  function FakeWebSocketPair() {
    this[0] = makeFakeSocket()
    this[1] = makeFakeSocket()
  }

  const calls1 = []
  const worker1 = runInNewContext(source.replace('export default {', 'globalThis.worker = {'), {
    URL, Headers, Request, Response, TextEncoder, TextDecoder, crypto, AbortSignal, AbortController,
    setTimeout: fakeSetTimeout, clearTimeout: fakeClearTimeout, DecompressionStream,
    WebSocketPair: FakeWebSocketPair,
    caches: { default: { match: async () => undefined, put: async () => {} } },
    fetch: async (url, options) => {
      if (new URL(url).pathname === '/network.json') return Response.json({ nodes: [community] })
      calls1.push({ url: new URL(url), signal: options?.signal })
      return { status: 101, webSocket: makeFakeSocket(), headers: new Headers() }
    },
  }, { filename: 'worker.js' })
  await worker1.fetch(new Request('https://mesh.example/router/stats'), { EDGE_SECRET: 'fixture-only' }, { waitUntil() {} })
  const wsResp = await worker1.fetch(
    new Request('https://mesh.example/ws', { headers: { Upgrade: 'websocket' } }),
    { EDGE_SECRET: 'fixture-only' },
    { waitUntil() {} },
  )
  assert.equal(wsResp.status, 101)
  assert.equal(calls1.length, 1)
  // Run any uncleared timers (simulating advancing past 3500ms)
  for (const t of scheduled) {
    if (!t.cleared) t.fn()
  }
  assert.equal(calls1[0].signal.aborted, false, 'handshake signal must be disarmed after 101')
  assert.equal(closedClient, false, 'client socket must remain open after 3500ms')

  // Case 2: hung fetch is aborted when the 3500ms handshake timer fires and fails over.
  const timers2 = []
  let tid2 = 1
  const calls2 = []
  const worker2 = runInNewContext(source.replace('export default {', 'globalThis.worker = {'), {
    URL, Headers, Request, Response, TextEncoder, TextDecoder, crypto, AbortSignal, AbortController,
    setTimeout: (fn, ms) => {
      const id = tid2++
      const entry = { id, fn, ms, cleared: false }
      timers2.push(entry)
      // Fire on next macrotask so immediate 101 responses clear the timer while hung attempts abort.
      setTimeout(() => { if (!entry.cleared) entry.fn() }, 0)
      return id
    },
    clearTimeout: (id) => {
      const entry = timers2.find(t => t.id === id)
      if (entry) entry.cleared = true
    },
    DecompressionStream,
    caches: { default: { match: async () => undefined, put: async () => {} } },
    fetch: async (url, options) => {
      if (new URL(url).pathname === '/network.json') return Response.json({ nodes: [community] })
      const attempt = calls2.length + 1
      calls2.push({ url: new URL(url), signal: options?.signal })
      if (attempt === 1) {
        return new Promise((_resolve, reject) => {
          if (options.signal.aborted) {
            reject(new Error('aborted'))
            return
          }
          options.signal.addEventListener('abort', () => reject(new Error('aborted')))
        })
      }
      return { status: 101, webSocket: makeFakeSocket(), headers: new Headers() }
    },
  }, { filename: 'worker.js' })
  await worker2.fetch(new Request('https://mesh.example/router/stats'), { EDGE_SECRET: 'fixture-only' }, { waitUntil() {} })
  const wsResp2 = await worker2.fetch(
    new Request('https://mesh.example/ws', { headers: { Upgrade: 'websocket' } }),
    { EDGE_SECRET: 'fixture-only' },
    { waitUntil() {} },
  )
  assert.equal(wsResp2.status, 101)
  assert.equal(calls2.length, 2, 'must fail over to next candidate after 3.5s handshake abort')
  assert.equal(calls2[0].signal.aborted, true)
  assert.equal(timers2[0].ms, 3500)
  assert.equal(calls2[1].signal.aborted, false)
})


