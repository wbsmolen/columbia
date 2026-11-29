// The gateway hands the analytics authority to the ingest Worker over its service
// binding: no client IP, no smuggled platform headers, plus the gateway's proof.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import gateway from '../gateway/index.js'
import { gatewayKey, bhttpRequest, seal } from './ohttp-client.js'

const key = await gatewayKey()

async function sealedPost(env, authority, headers = []) {
  const s = await seal(key, bhttpRequest({ method: 'POST', authority, path: '/v2/events',
    headers: [['content-type', 'application/json'], ['authorization', 'Bearer app'], ...headers], body: new TextEncoder().encode('{"deliveryVersion":2}') }))
  const resp = await gateway.fetch(new Request('https://gateway.internal/gateway', { method: 'POST', headers: { 'content-type': 'message/ohttp-req' }, body: s.body }), env)
  assert.equal(resp.status, 200)
  return s.open(await resp.arrayBuffer())
}

test('analytics events reach the INGEST binding with the gateway secret and without client-supplied platform headers', async () => {
  const seen = []
  const env = {
    OHTTP_KEY_ID: '128', OHTTP_SK_HEX: key.skHex, OHTTP_CONFIG_HEX: key.configHex,
    ALLOWED_TARGET_ORIGINS: 'ingest.example.com,commons.example.com', INGEST_HOSTS: 'ingest.example.com',
    GATEWAY_INGEST_SECRET: 'gw-secret',
    INGEST: { fetch: async (url, init) => { seen.push({ url, headers: Object.fromEntries(init.headers), body: new TextDecoder().decode(init.body) }); return Response.json({ deliveryVersion: 2, storedEventIDs: [] }) } },
  }
  const inner = await sealedPost(env, 'ingest.example.com', [['cf-connecting-ip', '203.0.113.9'], ['x-columbia-gateway-auth', 'forged'], ['x-forwarded-for', '203.0.113.9']])
  assert.equal(inner.status, 200)
  assert.equal(seen.length, 1)
  assert.equal(seen[0].url, 'https://ingest.internal/v2/events')
  assert.equal(seen[0].headers['x-columbia-gateway-auth'], 'gw-secret')
  assert.equal(seen[0].headers.authorization, 'Bearer app')
  assert.equal(seen[0].headers['cf-connecting-ip'], undefined)
  assert.equal(seen[0].headers['x-forwarded-for'], undefined)
  assert.equal(seen[0].body, '{"deliveryVersion":2}')
})

test('an authority outside ALLOWED_TARGET_ORIGINS is still refused', async () => {
  const env = { OHTTP_KEY_ID: '128', OHTTP_SK_HEX: key.skHex, ALLOWED_TARGET_ORIGINS: 'commons.example.com', INGEST_HOSTS: 'ingest.example.com',
    GATEWAY_INGEST_SECRET: 'gw-secret', INGEST: { fetch: async () => assert.fail('must not forward') } }
  assert.equal((await sealedPost(env, 'ingest.example.com')).status, 403)
})
