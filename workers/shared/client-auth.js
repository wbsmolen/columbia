// Relay client auth: the anonymous App Attest-backed tokens columbia-issuer mints
// (../../token-issuer/PROTOCOL.md). The relay verifies a token offline against the
// issuer's published epoch keys (RSA-PSS/SHA-384, 48-byte salt) and spends it once.
// The issuer never learns which token was spent; the relay never learns who it was
// issued to.
//
// CLIENT_AUTH_MODE stages enforcement so no shipped app breaks:
//   off      (default) the header is never read
//   observe  a presented token is verified and spent; nothing is refused
//   marked   as observe, but a POST from a client that marks itself token-capable
//            (its User-Agent equals MARKED_CLIENT_UA, which such a client sends) is
//            refused 401 without a valid unspent token
//   enforce  every POST without a valid unspent token is refused 401
// A 401 is sent before forwarding, so the client can resend with a token.
const PREFIX = /^(PrivateToken|Bearer)\s+/i
const KEYS_TTL_MS = 300000
const KEYS_RETRY_MS = 30000

const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))
const b64url = (s) => b64(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '='))
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('')

export function parseToken(header) {
  if (typeof header !== 'string' || !header) return null
  try {
    const { keyId, tokenInput, signature } = JSON.parse(new TextDecoder().decode(b64url(header.replace(PREFIX, '').trim())))
    if (![keyId, tokenInput, signature].every((v) => typeof v === 'string' && v)) return null
    return { keyId, input: b64(tokenInput), signature: b64(signature) }
  } catch { return null }
}

// The issuer's current and previous epoch keys, by keyId. Shared across requests as
// settled values only (a Workers promise settles only in the request that made it).
let keys = { at: 0, byId: new Map() }
export function resetKeyCache() { keys = { at: 0, byId: new Map() } }

async function fetchKeys(env) {
  const resp = await env.ISSUER.fetch('https://issuer.internal/issuer-keys')
  if (!resp.ok) throw new Error('issuer_keys_' + resp.status)
  const body = await resp.json()
  const byId = new Map()
  for (const k of body.keys || []) {
    if (typeof k.keyId !== 'string' || typeof k.publicKeySpki !== 'string') continue
    byId.set(k.keyId, await crypto.subtle.importKey('spki', b64(k.publicKeySpki), { name: 'RSA-PSS', hash: 'SHA-384' }, false, ['verify']))
  }
  return byId
}
async function loadKeys(env) { keys = { at: Date.now(), byId: await fetchKeys(env) } }

// A failed refresh keeps the keys already held (retrying after KEYS_RETRY_MS, marked
// `down` until a refresh succeeds) and throws only when none are held at all.
async function keyFor(env, keyId) {
  const age = Date.now() - keys.at
  if (age > KEYS_TTL_MS || (keyId && !keys.byId.has(keyId) && age > KEYS_RETRY_MS)) {
    try { await loadKeys(env) } catch (e) {
      if (!keys.byId.size) throw e
      keys = { at: Date.now() - KEYS_TTL_MS + KEYS_RETRY_MS, byId: keys.byId, down: true }
    }
  }
  return keys.byId.get(keyId)
}

// False while the issuer's keys can't be read: a client then can't mint a token either.
async function issuerReachable(env) {
  try { await keyFor(env) } catch { return false }
  return !keys.down
}

// Spend rows are kept for as long as their signing key is accepted: a token never
// expires while its key is published (the legacy single key never retires), so a
// row aged out by date alone would let that token spend again. A key's rows are
// dropped only once the issuer no longer publishes it, and only after its keyId
// (a digest of the key material) is fenced for good in relay_retired_keys, so the
// same key published again cannot revive a spent token.
let tableReady = false
async function ready(db) {
  if (tableReady) return
  await db.prepare('CREATE TABLE IF NOT EXISTS relay_spent_tokens (nullifier TEXT PRIMARY KEY, spentAt INTEGER NOT NULL, keyId TEXT)').run()
  // Tables made before keyId was recorded; their older rows keep a NULL keyId and are never pruned.
  await db.prepare('ALTER TABLE relay_spent_tokens ADD COLUMN keyId TEXT').run().catch(() => {})
  await db.prepare('CREATE TABLE IF NOT EXISTS relay_retired_keys (keyId TEXT PRIMARY KEY, retiredAt INTEGER NOT NULL)').run()
  tableReady = true
}
export function resetTables() { tableReady = false }

// One statement: false when the nullifier is already spent or its key is retired.
async function spend(db, nullifier, keyId, now) {
  await ready(db)
  const { meta } = await db.prepare('INSERT INTO relay_spent_tokens (nullifier, spentAt, keyId) SELECT ?, ?, ? ' +
    'WHERE NOT EXISTS (SELECT 1 FROM relay_retired_keys WHERE keyId = ?) ON CONFLICT DO NOTHING').bind(nullifier, now, keyId, keyId).run()
  return meta.changes === 1
}

// Retires every keyId with spend rows that the issuer no longer publishes, then
// drops those rows. If the issuer's keys can't be read, or it publishes none,
// nothing is retired or dropped.
// ponytail: two full scans a day; index keyId if the table grows past millions of rows.
export async function pruneSpent(env, now = Date.now()) {
  const published = await fetchKeys(env).catch(() => new Map())
  if (!published.size) return
  const db = env.SPENT_DB
  await ready(db)
  await db.prepare('INSERT INTO relay_retired_keys (keyId, retiredAt) SELECT DISTINCT keyId, ? FROM relay_spent_tokens ' +
    'WHERE keyId IS NOT NULL AND keyId NOT IN (SELECT value FROM json_each(?)) ON CONFLICT DO NOTHING').bind(now, JSON.stringify([...published.keys()])).run()
  await db.prepare('DELETE FROM relay_spent_tokens WHERE keyId IN (SELECT keyId FROM relay_retired_keys)').run()
}

// 'absent' | 'valid' | 'invalid' | 'replay' | 'unavailable'. 'unavailable' means the
// signature verified but its spend could not be recorded, or that the issuer's keys
// have never been readable in this isolate. Both let the POST through, and so does
// 'absent' while the issuer's keys can't be read (clientAuth): an issuer or D1 outage
// must not take every Columbia read down with it.
export async function checkToken(request, env, now = Date.now()) {
  const header = request.headers.get('x-columbia-token')
  if (!header) return 'absent'
  const token = parseToken(header)
  if (!token) return 'invalid'
  let key
  try { key = await keyFor(env, token.keyId) } catch { return 'unavailable' }
  if (!key) return 'invalid'
  const ok = await crypto.subtle.verify({ name: 'RSA-PSS', saltLength: 48 }, key, token.signature, token.input).catch(() => false)
  if (!ok) return 'invalid'
  if (!env.SPENT_DB) return 'unavailable'
  try {
    return (await spend(env.SPENT_DB, hex(await crypto.subtle.digest('SHA-256', token.signature)), token.keyId, now)) ? 'valid' : 'replay'
  } catch { return 'unavailable' }
}

// { refuse, auth, marked } for one sealed POST.
export async function clientAuth(request, env) {
  const mode = (env.CLIENT_AUTH_MODE || 'off').toLowerCase()
  const marked = !!env.MARKED_CLIENT_UA && request.headers.get('user-agent') === env.MARKED_CLIENT_UA
  if (mode === 'off') return { refuse: false, marked }
  const auth = await checkToken(request, env)
  const enforced = mode === 'enforce' || (mode === 'marked' && marked)
  if (!enforced) return { refuse: false, auth, marked }
  // A verified token whose spend went unrecorded still proves a genuine app: let it through.
  if (auth === 'valid' || auth === 'unavailable') return { refuse: false, auth, marked }
  // With the issuer unreachable, a token-less client is admitted as under observe.
  if (auth === 'absent' && !(await issuerReachable(env))) return { refuse: false, auth, marked, issuer: 'down' }
  return { refuse: true, auth, marked }
}
