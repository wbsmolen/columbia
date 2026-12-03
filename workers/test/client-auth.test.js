// Relay client auth: token verification, spend-once and the staged modes.
import { test, beforeEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import relay from '../relay/index.js'
import { DatabaseSync } from 'node:sqlite'
import { resetKeyCache, resetTables, pruneSpent } from '../shared/client-auth.js'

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

// D1 stand-in: the same SQL, run by SQLite.
function memoryDB() {
  const db = new DatabaseSync(':memory:')
  return { db, prepare(sql) {
    let args = []
    return { bind(...a) { args = a; return this }, async run() { return { meta: { changes: Number(db.prepare(sql).run(...args).changes) } } } }
  } }
}
const spentRows = (d1) => { try { return d1.db.prepare('SELECT COUNT(*) AS n FROM relay_spent_tokens').get().n } catch { return 0 } }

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

beforeEach(() => { resetKeyCache(); resetTables() })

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
  assert.equal(spentRows(e.SPENT_DB), 1)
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
  assert.equal(spentRows(issuerDown.SPENT_DB), 0)
})

test('a failed key refresh keeps verifying with the keys already held', async () => {
  let up = true
  const e = env('enforce', { ISSUER: { fetch: async () => up ? Response.json({ keys: [{ keyId: KEY_ID, publicKeySpki: spki }] }) : new Response(null, { status: 503 }) } })
  assert.equal((await relay.fetch(post({ 'x-columbia-token': await token() }), e)).status, 200)
  up = false
  // The issuer is down: the keys already held still reject a token under another keyId.
  assert.equal((await relay.fetch(post({ 'x-columbia-token': await token(pair.privateKey, 'u'.repeat(32)) }), e)).status, 401)
})

test('with the issuer unreachable, token-less clients are admitted as under observe, and refused again once it is back', async () => {
  // Never readable in this isolate.
  for (const mode of ['enforce', 'marked']) {
    resetKeyCache()
    const e = env(mode, { ISSUER: { fetch: async () => new Response(null, { status: 503 }) } })
    assert.equal((await relay.fetch(post({ 'user-agent': 'ExampleApp' }), e)).status, 200, mode)
  }
  // Readable, then a refresh fails: the held keys still verify tokens, and absent passes until it recovers.
  resetKeyCache()
  mock.timers.enable({ apis: ['Date'], now: Date.now() })
  try {
    let up = true
    const e = env('enforce', { ISSUER: { fetch: async () => up ? Response.json({ keys: [{ keyId: KEY_ID, publicKeySpki: spki }] }) : new Response(null, { status: 503 }) } })
    assert.equal((await relay.fetch(post(), e)).status, 401, 'issuer up: absent refused')
    up = false
    mock.timers.tick(300001)
    assert.equal((await relay.fetch(post(), e)).status, 200, 'issuer down: absent admitted')
    assert.equal((await relay.fetch(post({ 'x-columbia-token': await token(pair.privateKey, 'u'.repeat(32)) }), e)).status, 401, 'tokens are still checked')
    up = true
    assert.equal((await relay.fetch(post(), e)).status, 200, 'down until the retry')
    mock.timers.tick(30001)
    assert.equal((await relay.fetch(post(), e)).status, 401, 'issuer back: absent refused')
  } finally { mock.timers.reset() }
})

test('an oversized request is refused before its token is spent', async () => {
  const e = env('enforce')
  const req = new Request('https://relay.example.com/relay', { method: 'POST',
    headers: { 'content-type': 'message/ohttp-req', 'x-columbia-token': await token() }, body: new Uint8Array(70000) })
  assert.equal((await relay.fetch(req, e)).status, 413)
  assert.equal(spentRows(e.SPENT_DB), 0)
})

const DAY = 86400000
const publishing = (...ids) => ({ fetch: async () => Response.json({ keys: ids.map((keyId) => ({ epoch: 1, keyId, publicKeySpki: spki })) }) })

test('a spent token is still a replay 16 days later while its key is published', async () => {
  const e = env('enforce'), good = await token()
  assert.equal((await relay.fetch(post({ 'x-columbia-token': good }), e)).status, 200)
  await pruneSpent(e, Date.now() + 16 * DAY)
  assert.equal(spentRows(e.SPENT_DB), 1)
  assert.equal((await relay.fetch(post({ 'x-columbia-token': good }), e)).status, 401)
  assert.equal(forwarded, 1)
})

test('a key the issuer stops publishing is fenced for good before its spend rows are dropped', async () => {
  const e = env('enforce'), good = await token()
  assert.equal((await relay.fetch(post({ 'x-columbia-token': good }), e)).status, 200)
  e.ISSUER = publishing('n'.repeat(32))
  await pruneSpent(e)
  assert.equal(spentRows(e.SPENT_DB), 0)
  assert.deepEqual(e.SPENT_DB.db.prepare('SELECT keyId FROM relay_retired_keys').all().map((r) => r.keyId), [KEY_ID])
  // The same key material published again cannot revive the token, or mint new spends.
  e.ISSUER = publishing(KEY_ID)
  resetKeyCache()
  assert.equal((await relay.fetch(post({ 'x-columbia-token': good }), e)).status, 401)
  assert.equal((await relay.fetch(post({ 'x-columbia-token': await token() }), e)).status, 401)
  assert.equal(forwarded, 1)
})

test('with the issuer unreadable or publishing no keys, pruning drops nothing', async () => {
  const e = env('enforce')
  assert.equal((await relay.fetch(post({ 'x-columbia-token': await token() }), e)).status, 200)
  for (const issuer of [{ fetch: async () => new Response(null, { status: 503 }) }, publishing()]) {
    await pruneSpent({ ...e, ISSUER: issuer }, Date.now() + 400 * DAY)
    assert.equal(spentRows(e.SPENT_DB), 1)
  }
})

test('a spend table from before keyIds were recorded is upgraded in place, and its rows are kept', async () => {
  const e = env('enforce')
  e.SPENT_DB.db.exec("CREATE TABLE relay_spent_tokens (nullifier TEXT PRIMARY KEY, spentAt INTEGER NOT NULL); INSERT INTO relay_spent_tokens VALUES ('legacy', 1)")
  assert.equal((await relay.fetch(post({ 'x-columbia-token': await token() }), e)).status, 200)
  e.ISSUER = publishing('n'.repeat(32))
  await pruneSpent(e)
  assert.deepEqual(e.SPENT_DB.db.prepare('SELECT nullifier FROM relay_spent_tokens').all().map((r) => r.nullifier), ['legacy'])
})
