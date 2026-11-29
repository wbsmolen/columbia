// Relay client auth: token verification, spend-once and the staged modes.
import { test, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import relay from '../relay/index.js'
import { resetKeyCache, pruneSpent, SPENT_RETENTION_MS } from '../shared/client-auth.js'

const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)))
const b64url = (s) => btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const pair = await crypto.subtle.generateKey({ name: 'RSA-PSS', modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-384' }, true, ['sign', 'verify'])
const spki = b64(await crypto.subtle.exportKey('spki', pair.publicKey))
const KEY_ID = 'k'.repeat(32)

async function token(signer = pair.privateKey, keyId = KEY_ID) {
  const input = crypto.getRandomValues(new Uint8Array(98))
  const signature = await crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 48 }, signer, input)
  return 'PrivateToken ' + b64url(JSON.stringify({ keyId, tokenInput: b64(input), signature: b64(signature) }))
}

// D1 stand-in: one table keyed by nullifier.
function memoryDB() {
  const rows = new Map()
  return { rows, prepare(sql) {
    let args = []
    return { bind(...a) { args = a; return this }, async run() {
      if (sql.startsWith('INSERT')) { const fresh = !rows.has(args[0]); if (fresh) rows.set(args[0], args[1]); return { meta: { changes: fresh ? 1 : 0 } } }
      if (sql.startsWith('DELETE')) { for (const [k, at] of rows) if (at < args[0]) rows.delete(k); return { meta: {} } }
      return { meta: {} }
    } }
  } }
}

let forwarded
function env(mode, extra = {}) {
  forwarded = 0
  return {
    CLIENT_AUTH_MODE: mode, MARKED_CLIENT_UA: 'ExampleApp', SPENT_DB: memoryDB(),
    ISSUER: { fetch: async () => Response.json({ keys: [{ epoch: 1, keyId: KEY_ID, publicKeySpki: spki }] }) },
    GATEWAY: { fetch: async () => { forwarded++; return new Response('x', { status: 200, headers: { 'content-type': 'message/ohttp-res' } }) } },
    ...extra,
  }
}
const post = (headers = {}) => new Request('https://relay.example.com/relay', {
  method: 'POST', headers: { 'content-type': 'message/ohttp-req', ...headers }, body: new Uint8Array([1, 2, 3]),
})

beforeEach(resetKeyCache)

test('off and observe never refuse, with or without a token', async () => {
  for (const mode of ['off', 'observe']) {
    const e = env(mode)
    assert.equal((await relay.fetch(post(), e)).status, 200)
    assert.equal((await relay.fetch(post({ 'x-columbia-token': 'garbage', 'user-agent': 'ExampleApp' }), e)).status, 200)
    assert.equal(forwarded, 2)
  }
})

test('enforce: a valid token passes once; missing, forged, unknown-key and replayed tokens get 401 before forwarding', async () => {
  const e = env('enforce')
  const good = await token()
  assert.equal((await relay.fetch(post({ 'x-columbia-token': good }), e)).status, 200)
  assert.equal((await relay.fetch(post({ 'x-columbia-token': good }), e)).status, 401, 'replay')
  assert.equal((await relay.fetch(post(), e)).status, 401, 'absent')
  const other = await crypto.subtle.generateKey({ name: 'RSA-PSS', modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-384' }, true, ['sign'])
  assert.equal((await relay.fetch(post({ 'x-columbia-token': await token(other.privateKey) }), e)).status, 401, 'forged')
  assert.equal((await relay.fetch(post({ 'x-columbia-token': await token(pair.privateKey, 'u'.repeat(32)) }), e)).status, 401, 'unknown key')
  assert.equal((await relay.fetch(post({ 'x-columbia-token': 'PrivateToken !!' }), e)).status, 401, 'malformed')
  assert.equal(forwarded, 1)
  assert.equal(e.SPENT_DB.rows.size, 1)
})

test('marked: only token-capable clients (fixed User-Agent) are held to a token', async () => {
  const e = env('marked')
  assert.equal((await relay.fetch(post({ 'user-agent': 'ExampleApp/12 CFNetwork/3860 Darwin/27.0' }), e)).status, 200, 'older app')
  assert.equal((await relay.fetch(post({ 'user-agent': 'ExampleApp' }), e)).status, 401, 'marked, no token')
  assert.equal((await relay.fetch(post({ 'user-agent': 'ExampleApp', 'x-columbia-token': await token() }), e)).status, 200)
})

test('a verified token passes when the spend store or the key fetch is down; observe spends nothing on failure', async () => {
  const broken = { prepare() { return { bind() { return this }, async run() { throw new Error('d1 down') } } } }
  assert.equal((await relay.fetch(post({ 'x-columbia-token': await token() }), env('enforce', { SPENT_DB: broken }))).status, 200)
  resetKeyCache()
  const issuerDown = env('enforce', { ISSUER: { fetch: async () => new Response(null, { status: 503 }) } })
  assert.equal((await relay.fetch(post({ 'x-columbia-token': await token() }), issuerDown)).status, 200)
  assert.equal(issuerDown.SPENT_DB.rows.size, 0)
})

test('a failed key refresh keeps verifying with the keys already held', async () => {
  let up = true
  const e = env('enforce', { ISSUER: { fetch: async () => up ? Response.json({ keys: [{ keyId: KEY_ID, publicKeySpki: spki }] }) : new Response(null, { status: 503 }) } })
  assert.equal((await relay.fetch(post({ 'x-columbia-token': await token() }), e)).status, 200)
  up = false
  // The issuer is down: the keys already held still reject a token under another keyId.
  assert.equal((await relay.fetch(post({ 'x-columbia-token': await token(pair.privateKey, 'u'.repeat(32)) }), e)).status, 401)
})

test('an oversized request is refused before its token is spent', async () => {
  const e = env('enforce')
  const req = new Request('https://relay.example.com/relay', { method: 'POST',
    headers: { 'content-type': 'message/ohttp-req', 'x-columbia-token': await token() }, body: new Uint8Array(70000) })
  assert.equal((await relay.fetch(req, e)).status, 413)
  assert.equal(e.SPENT_DB.rows.size, 0)
})

test('pruning drops nullifiers older than every token they could match', async () => {
  const db = memoryDB(), now = Date.now()
  db.rows.set('old', now - SPENT_RETENTION_MS - 1)
  db.rows.set('new', now)
  await pruneSpent(db, now)
  assert.deepEqual([...db.rows.keys()], ['new'])
})
