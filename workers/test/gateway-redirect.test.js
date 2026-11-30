// Every upstream hop the gateway makes is held to ALLOWED_TARGET_ORIGINS, and
// sealed analytics handed to the INGEST binding have a ceiling of their own.
import { test, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import gateway, { resetIngestBucket } from '../gateway/index.js'
import { gatewayKey, bhttpRequest, seal } from './ohttp-client.js'

const key = await gatewayKey()
const realFetch = globalThis.fetch
afterEach(() => { globalThis.fetch = realFetch; resetIngestBucket() })

const env = (extra = {}) => ({ OHTTP_KEY_ID: '128', OHTTP_SK_HEX: key.skHex,
  ALLOWED_TARGET_ORIGINS: 'api.example.com,media.example.com', ...extra })

async function send(e, { authority = 'api.example.com', path = '/r/x.json', method = 'GET', headers = [] } = {}) {
  const s = await seal(key, bhttpRequest({ method, authority, path, headers }))
  const resp = await gateway.fetch(new Request('https://gateway.internal/gateway', { method: 'POST', headers: { 'content-type': 'message/ohttp-req' }, body: s.body }), e)
  assert.equal(resp.status, 200)
  return s.open(await resp.arrayBuffer())
}

// Upstream stand-in: url → [status, location?]; records each hop.
function upstream(routes) {
  const hops = []
  globalThis.fetch = async (url, init) => {
    hops.push({ url, method: init.method, auth: init.headers.get('authorization'), redirect: init.redirect })
    const [status, location] = routes[url] || [200]
    return new Response(status === 200 ? '{"ok":true}' : 'moved', { status, headers: location ? { location } : {} })
  }
  return hops
}

test('a redirect off the allowlist is never fetched: the client gets an inner 500, not the HTML it points at', async () => {
  const hops = upstream({ 'https://api.example.com/r/x.json': [302, 'https://login.example.net/login?dest=x'] })
  const inner = await send(env())
  assert.equal(inner.status, 500)
  assert.deepEqual(hops.map((h) => h.url), ['https://api.example.com/r/x.json'])
  assert.equal(hops[0].redirect, 'manual')
})

test('same-host and allowlisted redirects are followed hop by hop, and credentials stay on their own host', async () => {
  const hops = upstream({
    'https://api.example.com/r/x.json': [301, '/r/X.json'],
    'https://api.example.com/r/X.json': [302, 'https://media.example.com/a?b=1'],
  })
  const inner = await send(env(), { headers: [['authorization', 'Bearer t']] })
  assert.equal(inner.status, 200)
  assert.deepEqual(hops.map((h) => [h.url, h.auth]), [
    ['https://api.example.com/r/x.json', 'Bearer t'],
    ['https://api.example.com/r/X.json', 'Bearer t'],
    ['https://media.example.com/a?b=1', null],
  ])
})

test('a POST redirected with 302/303 continues as a GET; a redirect loop ends in an inner 500', async () => {
  const hops = upstream({ 'https://api.example.com/api/x': [303, '/done'] })
  assert.equal((await send(env(), { method: 'POST', path: '/api/x' })).status, 200)
  assert.deepEqual(hops.map((h) => h.method), ['POST', 'GET'])
  const loop = upstream({ 'https://api.example.com/r/x.json': [302, '/r/x.json'] })
  assert.equal((await send(env())).status, 500)
  assert.equal(loop.length, 11)
})

test('a path cannot move the request to another host', async () => {
  const hops = upstream({})
  assert.equal((await send(env(), { path: '@other.example.net/x' })).status, 403)
  assert.equal(hops.length, 0)
})

test('sealed analytics over the INGEST binding get an inner 429 past the ceiling, without the ingest seeing them', async () => {
  let seen = 0
  const e = env({ ALLOWED_TARGET_ORIGINS: 'ingest.example.com', INGEST_HOSTS: 'ingest.example.com', INGEST_SEALED_PER_MIN: '2',
    INGEST: { fetch: async () => { seen++; return Response.json({ ok: true }) } } })
  const post = () => send(e, { authority: 'ingest.example.com', path: '/v2/events', method: 'POST' })
  assert.equal((await post()).status, 200)
  assert.equal((await post()).status, 200)
  const limited = await post()
  assert.equal(limited.status, 429)
  assert.equal(limited.headers['retry-after'], '60')
  assert.equal(seen, 2)
})

test('with a rate-limit binding, the ingest ceiling is one shared key that names no client', async () => {
  const keys = []
  const e = env({ ALLOWED_TARGET_ORIGINS: 'ingest.example.com', INGEST_HOSTS: 'ingest.example.com',
    INGEST_RATE_LIMITER: { limit: async ({ key }) => { keys.push(key); return { success: keys.length < 2 } } },
    INGEST: { fetch: async () => Response.json({ ok: true }) } })
  const post = () => send(e, { authority: 'ingest.example.com', path: '/v2/events', method: 'POST', headers: [['cf-connecting-ip', '203.0.113.9']] })
  assert.equal((await post()).status, 200)
  assert.equal((await post()).status, 429)
  assert.deepEqual(keys, ['sealed', 'sealed'])
})
