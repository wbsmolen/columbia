// Columbia OHTTP gateway on Cloudflare Workers. Behaviour mirrors the vendored
// privacy-gateway-server-go (ohttp-gateway/): same key (derived from the same
// seed, X25519 config 0x80), same /ohttp-configs bytes, same outer/inner status
// mapping. Reachable only through the relay's service binding (no public route).
import { decodeRequest, encodeResponse } from '../shared/bhttp.js'
import { importPrivateKey, decapsulate, encapsulateResponse, ConfigMismatch, hexToBytes } from '../shared/ohttp.js'

const PAYLOAD_ERROR = [400, 'Issues with payload marshalling (BHTTP or Protobuf)']
const FORBIDDEN = [403, 'Target forbidden on gateway (request was blocked by gateway)']
const INTERNAL = [500, 'The request failed to be processed after decapsulation']
const INGEST_LIMITED = [429, 'Too Many Requests', [['retry-after', '60']]]
const HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'content-length'])
const STRIP_RESPONSE = new Set(['content-encoding', 'content-length', 'transfer-encoding', 'connection', 'keep-alive'])
const UPSTREAM_TIMEOUT_MS = 30000

// The imported key, not the import's promise, is shared: a Workers promise settles only in
// the request that created it, so a shared import that request abandoned would never settle.
let key
const config = async (env) => (key ??= await importPrivateKey(env.OHTTP_SK_HEX))

function log(fields) { console.log(JSON.stringify({ svc: 'gateway', ...fields })) }

async function sha256(s) { return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))) }
async function relayAuthorized(request, env) {
  if (!env.RELAY_GATEWAY_SECRET) return true
  const a = await sha256(request.headers.get('x-columbia-relay-auth') || ''), b = await sha256(env.RELAY_GATEWAY_SECRET)
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

const hosts = (list) => new Set((list || '').split(',').map((h) => h.trim()).filter(Boolean))

// Authorities served by a Worker on this account, reached over a service binding
// rather than the public internet: the commons cache, and the analytics ingest
// (whose events then arrive without the client's IP). GATEWAY_INGEST_SECRET tells
// the ingest a request came through here.
function internalTarget(authority, env) {
  if (env.COMMONS && hosts(env.COMMONS_HOSTS).has(authority)) return { name: 'commons', service: env.COMMONS }
  if (env.INGEST && hosts(env.INGEST_HOSTS).has(authority)) return { name: 'ingest', service: env.INGEST, secret: env.GATEWAY_INGEST_SECRET }
  return null
}

// Sealed analytics reach the ingest without a client IP, so its per-IP limit cannot
// apply to them; one shared ceiling, keyed on nothing about the client, bounds them
// here instead. INGEST_RATE_LIMITER (a rate-limit binding, counted per Cloudflare
// location) is the real ceiling. Without it, each isolate keeps its own bucket of
// INGEST_SEALED_PER_MIN, a looser bound that needs no configuration.
let bucket = { tokens: 0, at: 0 }
async function ingestAllowed(env) {
  if (env.INGEST_RATE_LIMITER) return (await env.INGEST_RATE_LIMITER.limit({ key: 'sealed' })).success
  const perMin = Number(env.INGEST_SEALED_PER_MIN) || 600, now = Date.now()
  bucket = { tokens: Math.min(perMin, bucket.tokens + (now - bucket.at) * perMin / 60000), at: now }
  if (bucket.tokens < 1) return false
  bucket.tokens--
  return true
}
export function resetIngestBucket() { bucket = { tokens: 0, at: 0 } }

// Every hop is held to ALLOWED_TARGET_ORIGINS, not just the first: redirects are
// followed here, one at a time, and one that leaves the allowlist is refused with
// the 500 the vendored Go gateway gives a refused redirect (its CheckRedirect).
const MAX_REDIRECTS = 10
const REDIRECT = new Set([301, 302, 303, 307, 308])

function hopTarget(authority, scheme, env) {
  const rewrites = env.TARGET_REWRITES ? JSON.parse(env.TARGET_REWRITES) : null
  const binding = internalTarget(authority, env)
  if (binding) return { binding, base: `https://${binding.name}.internal` }
  let host = authority
  if (rewrites && rewrites[host]) ({ Scheme: scheme, Host: host } = rewrites[host])
  return { base: `${scheme}://${host}` }
}

async function targetResponse(req, env) {
  const allowed = hosts(env.ALLOWED_TARGET_ORIGINS)
  if (allowed.size && !allowed.has(req.authority)) return { error: FORBIDDEN, reason: 'forbidden' }
  const headers = new Headers()
  for (const [name, value] of req.headers) if (!HOP.has(name.toLowerCase())) headers.append(name, value)
  let method = req.method, body = req.body.length && method !== 'GET' && method !== 'HEAD' ? req.body : undefined
  let authority = req.authority, url, binding, resp
  const signal = AbortSignal.timeout(UPSTREAM_TIMEOUT_MS) // one deadline for every hop
  for (let redirects = 0; ; redirects++) {
    const target = hopTarget(authority, req.scheme || 'https', env)
    // The path is appended, never resolved, and must not move the host (a path of
    // "@other.example/" would otherwise read as userinfo and switch hosts).
    try { url = new URL(target.base + (redirects ? url.pathname + url.search : req.path)) } catch { url = null }
    if (url?.host !== new URL(target.base).host) return { error: FORBIDDEN, reason: 'forbidden', redirects }
    binding = target.binding
    if (binding?.name === 'ingest' && !(await ingestAllowed(env))) return { error: INGEST_LIMITED, reason: 'ingest_rate_limit', redirects }
    if (binding) {
      // An internal service learns nothing about the client from its own headers:
      // platform and relay headers the client could have sealed in are dropped.
      for (const name of [...headers.keys()]) if (/^(cf-|x-azure-|x-columbia-|x-forwarded-|x-real-ip)/.test(name)) headers.delete(name)
      if (binding.secret) headers.set('x-columbia-gateway-auth', binding.secret)
    }
    const init = { method, headers, body, redirect: 'manual', signal }
    try {
      resp = await (binding ? binding.service.fetch(url.href, init) : fetch(url.href, init))
    } catch (e) {
      return { error: INTERNAL, reason: 'upstream_error', code: e?.name }
    }
    const location = REDIRECT.has(resp.status) && resp.headers.get('location')
    if (!location) return { ...(await innerResponse(resp)), redirects }
    if (redirects === MAX_REDIRECTS) return { error: INTERNAL, reason: 'too_many_redirects', redirects }
    const next = new URL(location, url)
    // A relative or same-host Location stays on the authority already allowed (and
    // already rewritten or bound); any other host must be on the allowlist itself.
    const nextAuthority = next.host === url.host ? authority : next.host
    if (nextAuthority !== authority && allowed.size && !allowed.has(nextAuthority)) return { error: INTERNAL, reason: 'redirect_forbidden', redirects }
    if (nextAuthority !== authority) for (const name of ['authorization', 'cookie', 'x-columbia-gateway-auth']) headers.delete(name)
    if (resp.status === 303 || (resp.status <= 302 && method === 'POST')) {
      method = method === 'HEAD' ? 'HEAD' : 'GET'
      body = undefined
      headers.delete('content-type')
    }
    resp.body?.cancel()
    authority = nextAuthority
    url = next
  }
}

async function innerResponse(resp) {
  const body = new Uint8Array(await resp.arrayBuffer())
  const outHeaders = []
  for (const [name, value] of resp.headers) {
    const n = name.toLowerCase()
    if (STRIP_RESPONSE.has(n) || n === 'set-cookie') continue
    outHeaders.push([n, value])
  }
  for (const cookie of resp.headers.getSetCookie?.() || []) outHeaders.push(['set-cookie', cookie])
  return { status: resp.status, headers: outHeaders, body }
}

async function handleGateway(request, env, start) {
  if (request.method !== 'POST') return new Response('Bad Request', { status: 400 })
  if (!(await relayAuthorized(request, env))) return new Response('Unauthorized', { status: 401 })
  if ((request.headers.get('content-type') || '') !== 'message/ohttp-req') return new Response('Bad Request', { status: 400 })
  const body = new Uint8Array(await request.arrayBuffer())
  let decapsulated
  try {
    decapsulated = await decapsulate(await config(env), Number(env.OHTTP_KEY_ID), body)
  } catch (e) {
    const status = e instanceof ConfigMismatch ? 401 : 400
    log({ route: '/gateway', status, reason: e instanceof ConfigMismatch ? 'config_mismatch' : 'decapsulation_failed', durationMs: Date.now() - start })
    return new Response(status === 401 ? 'Unauthorized' : 'Bad Request', { status })
  }
  let inner, reason, code, upstreamStatus, redirects
  try {
    const req = decodeRequest(decapsulated.plaintext)
    const result = await targetResponse(req, env)
    redirects = result.redirects || undefined
    if (result.error) {
      ;({ reason, code } = result)
      inner = encodeResponse(result.error[0], result.error[2] || [], new TextEncoder().encode(result.error[1]))
    } else {
      upstreamStatus = result.status
      inner = encodeResponse(result.status, result.headers, result.body)
    }
  } catch {
    reason = 'payload_error'
    inner = encodeResponse(PAYLOAD_ERROR[0], [], new TextEncoder().encode(PAYLOAD_ERROR[1]))
  }
  const sealed = await encapsulateResponse(decapsulated.ctx, inner)
  log({ route: '/gateway', status: 200, upstreamStatus, reason, code, redirects, durationMs: Date.now() - start })
  return new Response(sealed, { status: 200, headers: { 'content-type': 'message/ohttp-res' } })
}

export default {
  async fetch(request, env) {
    const start = Date.now()
    const { pathname } = new URL(request.url)
    if (pathname === '/health' && request.method === 'GET') return new Response('ok')
    if (pathname === '/ohttp-configs' && request.method === 'GET') {
      return new Response(hexToBytes(env.OHTTP_CONFIG_HEX), {
        headers: { 'content-type': 'application/ohttp-keys', 'cache-control': 'max-age=43200' }
      })
    }
    if (pathname === '/gateway') return handleGateway(request, env, start)
    return new Response('Not Found', { status: 404 })
  }
}
