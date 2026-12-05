// Columbia OHTTP relay on Cloudflare Workers. Mirrors ohttp-relay/server.js:
// GET /health, GET /ohttp-configs (passthrough), POST /relay forwarded to the
// gateway Worker through a service binding. The relay sees the client's IP but
// never the plaintext; the gateway sees the plaintext but never the IP.
import { clientAuth, pruneSpent } from '../shared/client-auth.js'

const MAX_BODY = 65536
const MAX_RESP_BYTES = 5000000
const GW_TIMEOUT_MS = 15000

function log(fields) { console.log(JSON.stringify({ svc: 'relay', ...fields })) }

function fdidAllowed(request, env) {
  // Azure Front Door reaches this Worker on its workers.dev hostname; only accept
  // requests it forwards there. A custom domain serves apps directly.
  if (!env.REQUIRE_FDID || !new URL(request.url).hostname.endsWith('.workers.dev')) return true
  return request.headers.get('x-azure-fdid') === env.REQUIRE_FDID
}

async function rateLimited(request, env) {
  if (!env.RELAY_RATE_LIMITER) return false
  // Front Door's socket-IP header is only trustworthy on the hostname Front Door uses.
  const viaFrontDoor = new URL(request.url).hostname.endsWith('.workers.dev') && env.TRUSTED_CLIENT_IP_HEADER
  const ip = (viaFrontDoor && request.headers.get(env.TRUSTED_CLIENT_IP_HEADER)) || request.headers.get('cf-connecting-ip') || 'unknown'
  const { success } = await env.RELAY_RATE_LIMITER.limit({ key: ip })
  return !success
}

// Reddit rate-limits Cloudflare's shared egress IPs, so while EGRESS_RELAY_ORIGIN is
// set this Worker hands requests to a relay with its own egress (Azure today),
// passing Front Door's origin-lock header and the real client IP for its rate limit.
async function viaEgressRelay(env, request, path, init) {
  const headers = new Headers(init.headers || {})
  headers.set('x-azure-fdid', env.REQUIRE_FDID || '')
  headers.set('x-azure-socketip', request.headers.get('cf-connecting-ip') || '')
  return fetch(`${env.EGRESS_RELAY_ORIGIN}${path === '/gateway' ? '/relay' : path}`, { ...init, headers, signal: AbortSignal.timeout(GW_TIMEOUT_MS) })
}

// If the egress relay is down (Azure credit lapsed, outage), send traffic through the
// gateway binding instead: Cloudflare's IPs draw more Reddit 429s, but requests keep
// flowing. A POST falls back only when the egress provably never reached its gateway
// (connection error, 502/503, a platform error page), so a write is never sent twice.
// The breaker skips the egress for a minute per isolate so each request doesn't pay
// for the failure. ponytail: per-isolate breaker; a shared one needs KV or a DO.
const EGRESS_COOLDOWN_MS = 60000
let egressDownUntil = 0
export function egressUnavailable(resp) {
  if (resp.status === 502 || resp.status === 503) return true
  return resp.status >= 400 && (resp.headers.get('content-type') || '').includes('text/html')
}

async function viaEgressOrNull(env, request, path, init, route) {
  try {
    const resp = await viaEgressRelay(env, request, path, init)
    if (!egressUnavailable(resp)) return resp
    log({ route, reason: 'egress_unavailable', egressStatus: resp.status })
  } catch (e) {
    const timeout = e?.name === 'TimeoutError'
    log({ route, reason: timeout ? 'egress_timeout' : 'egress_error', code: e?.name })
    egressDownUntil = Date.now() + EGRESS_COOLDOWN_MS
    // A timed-out write may have reached Reddit; only reads retry elsewhere.
    if (timeout && init.method !== 'GET') throw e
    return null
  }
  egressDownUntil = Date.now() + EGRESS_COOLDOWN_MS
  return null
}

async function forward(env, path, init, route, start, request, extra = {}) {
  let resp
  try {
    if (env.EGRESS_RELAY_ORIGIN && request && Date.now() >= egressDownUntil) {
      resp = await viaEgressOrNull(env, request, path, init, route)
    }
    resp ??= await env.GATEWAY.fetch(`https://gateway.internal${path}`, { ...init, signal: AbortSignal.timeout(GW_TIMEOUT_MS) })
  } catch (e) {
    const timeout = e?.name === 'TimeoutError'
    log({ route, status: timeout ? 504 : 502, reason: timeout ? 'gw_timeout' : 'gw_error', code: e?.name, durationMs: Date.now() - start })
    return new Response(null, { status: timeout ? 504 : 502 })
  }
  const body = await resp.arrayBuffer()
  if (body.byteLength > MAX_RESP_BYTES) {
    log({ route, status: 502, reason: 'resp_too_large', durationMs: Date.now() - start })
    return new Response(null, { status: 502 })
  }
  const headers = {}
  const ct = resp.headers.get('content-type'), cc = resp.headers.get('cache-control')
  if (ct) headers['content-type'] = ct
  if (cc && route === '/ohttp-configs') headers['cache-control'] = cc
  log({ route, status: resp.status, ...extra, durationMs: Date.now() - start })
  return new Response(body, { status: resp.status, headers })
}

export default {
  async fetch(request, env) {
    const start = Date.now()
    const { pathname } = new URL(request.url)
    if (request.method === 'GET' && pathname === '/health') return new Response('ok')
    if (!fdidAllowed(request, env)) return new Response(null, { status: 403 })
    if (request.method === 'GET' && pathname === '/ohttp-configs') {
      return forward(env, '/ohttp-configs', { method: 'GET' }, '/ohttp-configs', start, request)
    }
    if (!(request.method === 'POST' && pathname === '/relay')) return new Response(null, { status: 404 })
    const ctype = (request.headers.get('content-type') || '').split(';')[0].trim().toLowerCase()
    if (ctype !== 'message/ohttp-req') {
      log({ route: '/relay', status: 415, reason: 'content_type', durationMs: Date.now() - start })
      return new Response(null, { status: 415 })
    }
    if (await rateLimited(request, env)) {
      log({ route: '/relay', status: 429, reason: 'rate_limit', durationMs: Date.now() - start })
      return new Response(null, { status: 429 })
    }
    const declared = Number(request.headers.get('content-length') || 0)
    if (declared > MAX_BODY) {
      log({ route: '/relay', status: 413, reason: 'request_too_large', durationMs: Date.now() - start })
      return new Response(null, { status: 413 })
    }
    const body = await request.arrayBuffer()
    if (body.byteLength > MAX_BODY) {
      log({ route: '/relay', status: 413, reason: 'request_too_large', durationMs: Date.now() - start })
      return new Response(null, { status: 413 })
    }
    // After the size checks, so an oversized request never burns its token.
    const { refuse, auth, marked, issuer } = await clientAuth(request, env)
    if (refuse) {
      log({ route: '/relay', status: 401, reason: 'client_auth', auth, marked, durationMs: Date.now() - start })
      return new Response(null, { status: 401 })
    }
    const headers = { 'content-type': 'message/ohttp-req' }
    if (env.RELAY_GATEWAY_SECRET) headers['x-columbia-relay-auth'] = env.RELAY_GATEWAY_SECRET
    const resp = await forward(env, '/gateway', { method: 'POST', headers, body }, '/relay', start, request, { auth, marked, issuer })
    if (resp.status === 200) return new Response(resp.body, { status: 200, headers: { 'content-type': 'message/ohttp-res' } })
    return resp
  },
  // Spend rows are dropped only for signing keys the issuer has retired (client-auth.js).
  async scheduled(controller, env) {
    if (env.SPENT_DB && env.ISSUER) await pruneSpent(env)
  }
}
