# Columbia

> A self-hostable HTTP proxy toolkit for personal use, built so that no operator can link who made a request to what was fetched. Privacy derives from what each party is structurally unable to observe, not from a policy commitment.

Columbia is named after Apollo 11's Command and Service Module, which stayed in orbit without visibility into the lunar surface operations below.

HTTP content is fetched through a split-trust path built on OHTTP ([RFC 9458](https://www.rfc-editor.org/rfc/rfc9458)). Three services carry the request path (relay, gateway, commons cache), and a fourth optional service (the token issuer) gates who may use the relay without identifying them. Each runs as a self-hosted service on Docker, on any host. The issuer and relay include locked dependencies for cryptography or optional shared storage; a managed cloud is not required for local development.

No single operator ever holds both client identity and request content at the same time. The relay sees the client IP but only opaque ciphertext. The gateway decrypts and fetches but never sees the client IP. Run the two as separate operators and neither can link a client to the content it fetched.

This is a toolkit, not a hosted service; it requires self-provided servers and keys. It is released for personal, non-commercial use (see [LICENSE](#license)).

---

## How it works

*The OHTTP path. No single hop holds both client identity and request content.*

```mermaid
flowchart LR
    client["Your client<br/>HPKE-seal (on device)"]
    subgraph relayop["Relay operator"]
        relay["RELAY<br/>sees your IP,<br/>not content"]
    end
    subgraph gatewayop["Gateway operator"]
        gateway["GATEWAY<br/>sees content,<br/>not your IP"]
        commons["COMMONS CACHE<br/>fetch once,<br/>serve many"]
    end
    upstream["upstream"]

    client -->|"sealed bytes + your IP"| relay
    relay -->|"opaque ciphertext, NO IP"| gateway
    gateway -->|"plaintext request"| commons
    commons -->|"fetch once"| upstream
```

1. The client seals each request locally with HPKE. Only the gateway's public key can open it, and the sealed bytes mean nothing to anyone in between.
2. The relay receives the sealed request. All it ever holds is the client IP and ciphertext, never the content and never the target. It forwards that ciphertext to the gateway in a fresh request with no client headers and no `X-Forwarded-For`, so the gateway cannot learn the client's identity.
3. The gateway decrypts the request, fetches the target, and encrypts the response on the way back. It sees the request content but not the client IP, and it can only reach an allowlist of target origins (`ALLOWED_TARGET_ORIGINS`). Set that allowlist tightly. The gateway does NOT fail closed on its own: if `ALLOWED_TARGET_ORIGINS` is empty or unset, it becomes an open, anonymous proxy and an SSRF pivot that anyone can point at any origin. Matching is by exact `Host` string, so scheme, port, and subdomain are all literal (`example.com` does not cover `api.example.com`).
4. The commons cache is optional. It fetches each public, sessionless item once and serves it to everyone. Because it sits behind the gateway, the operator can't profile reads even for cached content.

The relay thus holds identity without content, and the gateway holds content without identity. As long as different operators run them and the two do not collude, no party can reconstruct a client's reading history. Running both under a single operator is acceptable for testing, but it collapses the non-collusion property (see [SELFHOSTING.md](./SELFHOSTING.md)).

The full trust and threat model, the attestation chain, and the observability design are in [ARCHITECTURE.md](./ARCHITECTURE.md).

---

## What it's for

- Fetching HTTP reads through a split-trust path, so neither hop can tie a client's network identity to the content requested.
- Caching public content without exposing who read it. Placing the commons cache in front of public, sessionless endpoints (listings, feeds, public APIs) collapses many reads into a small number of upstream fetches.
- Routing an anonymous, app-level authenticated read. When a public API needs a non-identifying app-level credential (a shared key that authenticates the *application*, not a user), a host on the gateway's `ALLOWED_TARGET_ORIGINS` allowlist can be reached by sealing a `message/bhttp` `GET` that carries `Authorization` and `User-Agent`; the gateway forwards those inner headers to the target. The target must be reachable from the GATEWAY's egress IP, since the gateway makes the outbound fetch, not the client.
- A starting point for building operator-blind transports into applications. The components are small and adhere to published standards (RFC 9458, 9292, 9180 for the transport; RFC 9576, 9474, 9578 for the anonymous tokens).

Columbia is a read-path privacy layer, not a general tunnel: it is not a VPN. Whether it will route a request depends on *what the credential identifies*, not merely on whether the request is "authenticated":

- **User-identity-bound auth is out of scope by design.** A credential that names a person or account (a login session, a per-user token) must not be routed. Putting an identifying credential in front of the gateway hands the operator the very identity the split-trust design exists to remove, which defeats the model. The client makes those requests directly over its own session, so they never touch shared infrastructure.
- **Anonymous, app-level auth MAY be routed.** A credential shared across all users that authenticates the *application* rather than any one client can be sealed into the BHTTP request. The `Authorization` header travels inside the HPKE-sealed body, so the relay never sees it and only the gateway does; because it links to the app and not to a client identity, the relay-holds-identity / gateway-holds-content split still holds. Columbia still does not pool or share *user* credentials; a shared app-level credential is already common to everyone by definition.

### Connection check ≠ routing

A liveness or reachability probe from the client (can I reach the relay? is the path up?) is not the same thing as routing a fetch through it. The former only confirms the hop answers; the latter seals a real request end to end. Health-checking the relay tells you nothing about whether a given target is allowlisted or reachable from the gateway; that is exercised only by an actual sealed request the gateway forwards.

### Fail-open vs fail-closed (client choice)

A sealed read can fail: the target is not on `ALLOWED_TARGET_ORIGINS` (the gateway returns a BHTTP `403`), the gateway's shared upstream budget is momentarily spent (`429` with `Retry-After`), or the path is down. When it does, the client decides how to degrade. *Fail-open*: fall back to a direct fetch over its own session, trading the split-trust property for availability. *Fail-closed*: surface the error and route nothing, keeping the privacy property even when the path is unavailable. Columbia takes no position; the choice is the client's policy.

### Key configs: `/ohttp-configs` vs `/ohttp-keys`

The gateway publishes its HPKE key material at two endpoints. `GET /ohttp-configs` returns a single classical X25519 config (`DHKEM(X25519, HKDF-SHA256)`): the one a simple RFC 9458 client pins, and the only one the relay proxies. `GET /ohttp-keys` returns the full list (the draft post-quantum `X25519+Kyber768-draft00` hybrid *plus* the classical X25519 config); a client that wants the hybrid selects from this list. The relay currently passes through `/ohttp-configs` only, so a hybrid-capable client behind a relay-only public surface reaches `/ohttp-keys` on the gateway's own host.

---

## Components

| Directory | Role | What it can see |
|---|---|---|
| [`ohttp-relay/`](./ohttp-relay) | Strips your IP and all headers, forwards opaque ciphertext to the gateway | your IP plus opaque bytes, never content |
| [`ohttp-gateway/`](./ohttp-gateway) | Decapsulates the request, fetches the allowlisted target, re-encapsulates the response | request content, never your IP |
| [`commons-cache/`](./commons-cache) | Fetches each public item once and serves all; TTL plus stale-while-revalidate plus single-flight | public content only, no user identity |
| [`token-issuer/`](./token-issuer) | App Attest gated, blind-signs anonymous unlinkable tokens the relay verifies offline | the device id at issuance, never the spent token or the content fetched |

- `ohttp-relay/` is a Node service with an optional locked Azure Table state adapter. It forwards `message/ohttp-req` bodies to the gateway in a fresh request that carries no client headers and no `X-Forwarded-For`. As the one public surface it also carries the abuse controls (per-IP rate limiting, a concurrency cap, a strict request shape, and a pluggable client-auth hook), with transient IP limits and optional durable anonymous spend hashes; neither is logged. For the hardened topology it can run as the sole public hop, with the gateway and cache on internal ingress, and pass the gateway's public key config through to clients. See [SELFHOSTING.md](./SELFHOSTING.md). Its logs are RED metrics only.
- `ohttp-gateway/` is a vendored copy of Cloudflare's [`privacy-gateway-server-go`](https://github.com/cloudflare/privacy-gateway-server-go) (BSD-3, the RFC 9458 reference gateway). Local modifications include relay authentication, an endpoint guard, an optional outbound rate limiter, response-side error mapping, a bounded upstream timeout, bounded operational summaries and corrected Prometheus accounting. Request diagnostics exclude caller-derived content. Runtime environment variables configure deployment-specific behavior. Provenance, the full list of additions, and the required attribution live in [`ohttp-gateway/VENDORED.md`](./ohttp-gateway/VENDORED.md).
- `commons-cache/` is another dependency-free Node service, an optional cache origin for public, sessionless content. It serves `X-Cache: HIT|MISS|STALE` with CDN-ready `Cache-Control` and `Age` headers.
- `token-issuer/` is its own service. It runs Apple App Attest verification and blind-signs ([RFC 9474](https://www.rfc-editor.org/rfc/rfc9474)) anonymous tokens so the relay can require a genuine, rate-limited client without a login. It is the one component that learns a device identity; blinding prevents that identity from being linked to any finished token or to the content it is spent on. Verifying a spent token at the relay is offline against the issuer's published epoch public key. See [`token-issuer/PROTOCOL.md`](./token-issuer/PROTOCOL.md) for the wire format and [`token-issuer/README.md`](./token-issuer).

The same four components also run on Cloudflare Workers from [`workers/`](./workers). See [Cloudflare Workers](#cloudflare-workers).

---

## Cloudflare Workers

[`workers/`](./workers) is a Cloudflare Workers deployment of the same components. Routes, limits, status mapping and RED-only logs follow the Node and Go services, and the Docker services above remain a fully supported way to self-host.

| Worker | Directory | What it does |
|---|---|---|
| `columbia-relay` | [`workers/relay/`](./workers/relay) | `POST /relay` and `GET /ohttp-configs`. Forwards the sealed body to the gateway with no client headers, applies a per-IP rate limit (`RELAY_RATE_LIMITER`, 120 a minute), and verifies client tokens in stages (`CLIENT_AUTH_MODE`, below) |
| `columbia-gateway` | [`workers/gateway/`](./workers/gateway) | Decapsulates, fetches the allowlisted target and seals the response. It has no public route (`workers_dev = false`) |
| `columbia-commons` | [`workers/commons/`](./workers/commons) | The commons cache: `/v1/commons`, `/v1/comments`, `/v1/page`, `/v1/imgur` and `/v1/read/<path>`, with a per-isolate copy in front of a shared KV copy |
| `columbia-issuer` | [`workers/issuer/`](./workers/issuer) | The token issuer (`/issuer-keys`, `/issue`). It imports `appattest.js`, `epoch-keys.js` and `state-store.js` from `token-issuer/` and keeps durable state in D1 |

[`workers/shared/`](./workers/shared) holds the gateway's OHTTP and binary HTTP code and the relay's token check.

**How they connect.** The relay reaches the gateway through a service binding (`GATEWAY`), and the gateway reaches commons through another (`COMMONS`) whenever a sealed request targets one of `COMMONS_HOSTS`. Neither hop goes over the public internet. The relay sees the client IP and ciphertext; the gateway sees plaintext and no IP. Putting all four Workers on one Cloudflare account puts them under one operator, though, so it validates the flow but doesn't give you the non-collusion property (see [SELFHOSTING.md](./SELFHOSTING.md#running-relay-and-gateway-as-separate-operators)).

**Bindings.**

- `COMMONS_KV` (commons): a KV namespace shared by every isolate and colo. Keys are SHA-256 hashes, so a listing of the namespace names nothing, and bodies are stored gzip. Without the binding, commons caches per isolate only.
- `ISSUER_DB` (issuer): a D1 database for registrations, assertion counters and quotas. The issuer creates its table on first use. The committed config sets `REQUIRE_DURABLE_STATE=1`, so without it the issuer fails every request instead of falling back to memory.
- `RELAY_RATE_LIMITER` (relay): the per-IP rate limit, keyed on `cf-connecting-ip` (or `TRUSTED_CLIENT_IP_HEADER` on the `workers.dev` hostname a front door uses).
- `GATEWAY` (relay) and `COMMONS` (gateway): the service bindings above.
- `INGEST` (gateway): optional. A sealed request to one of `INGEST_HOSTS` goes to this Worker (for example a telemetry ingest) over the binding, with platform headers the client sealed in (`cf-*`, `x-azure-*`, `x-columbia-*`, `x-forwarded-*`) removed and `GATEWAY_INGEST_SECRET` added as `x-columbia-gateway-auth`, so the target can tell gateway traffic, which carries no client IP, from public traffic. Because that traffic has no IP to rate-limit by, the gateway caps it itself: with an `INGEST_RATE_LIMITER` rate-limit binding, one shared key per Cloudflare location; without one, `INGEST_SEALED_PER_MIN` (default 600) per isolate. Past the cap the client gets an inner `429` with `Retry-After: 60`.
- `ISSUER` and `SPENT_DB` (relay): the issuer's public epoch keys (`GET /issuer-keys`) and a D1 database for spent-token records (`relay_spent_tokens`, created on first use). The relay's daily cron drops a key's spend rows only once the issuer stops publishing that key, after recording its key ID in `relay_retired_keys` so the key can never be accepted again. While a key is published, its rows are kept; the issuer's database works.

**Configuration and secrets.** Plain settings are `[vars]` in each `wrangler.toml`. Anything secret or deployment-specific is a Worker secret, set with `wrangler secret put` and never written to the repo:

- gateway: `OHTTP_SK_HEX`, the X25519 private key as hex. `OHTTP_KEY_ID` and `OHTTP_CONFIG_HEX` in `[vars]` are the matching public key config, served verbatim at `/ohttp-configs`. To keep the key a Go gateway already publishes, use the X25519 key it derives from its `SEED_SECRET_KEY` and that gateway's classical config bytes. The Worker publishes only that classical config; there is no `/ohttp-keys` or post-quantum config.
- relay and gateway: optionally the same `RELAY_GATEWAY_SECRET` on both, so the gateway accepts only the relay.
- gateway and the `INGEST` target: optionally the same `GATEWAY_INGEST_SECRET`.
- relay, commons and issuer: optionally `REQUIRE_FDID`, the front-door lock. It applies only on the `workers.dev` hostnames (for the issuer, hosts ending in `FDID_GATED_HOST_SUFFIX`), so a custom domain such as `relay.example.com` serves clients directly.
- commons: optionally `REDDIT_CLIENT_ID` and `REDDIT_CLIENT_SECRET`, Columbia's own upstream credential. Without them, misses use the app-level bearer the caller sends (`FORWARD_UPSTREAM_AUTH`).
- issuer: `ISSUER_SIGNING_KEY`, `ISSUER_STATE_SALT`, `APPLE_TEAM_ID`, `APPLE_BUNDLE_ID`, and `APPLE_APP_ATTEST_ROOT_CA_PEM_B64`. Reusing a `token-issuer` signing key keeps its key IDs. With scheduled key rotation, also `ISSUER_KEY_KEK` (below).

**Issuer key rotation.** Set `ISSUER_KEY_ROTATION_EPOCH` (an epoch number, `floor(unix seconds / EPOCH_SECONDS)`) and the issuer generates its own RSA key for that epoch and every later one, so keys rotate every epoch with no manual step. Each key is stored in D1 (`issuer_epoch_keys`, from `workers/issuer/migrations/`; run `wrangler d1 migrations apply` first), sealed with AES-256-GCM under the `ISSUER_KEY_KEK` secret (32 random bytes, base64) with the epoch as additional data. A cron every 6 hours makes the next epoch's key before its boundary and deletes keys that are no longer current or previous; a request that finds a live key missing makes it on the spot. `/issuer-keys` keeps serving `{current, previous}`. Epochs before `ISSUER_KEY_ROTATION_EPOCH` are signed with `ISSUER_SIGNING_KEY`, so in the first generated epoch the previous key is that legacy key and tokens minted under it keep verifying until the next boundary; after that the relay's cron fences it. Without a legacy key, every epoch is generated. Losing the KEK makes the stored keys unreadable (the issuer then fails closed), so keep an offline copy.

`ALLOWED_TARGET_ORIGINS` works as it does on the Go gateway, matching the exact host. Leaving it empty makes the gateway an open proxy. The committed `wrangler.toml` files are templates with placeholder IDs and example hosts. Copy each to `wrangler.deploy.toml` in the same folder (git ignores that name), set `ALLOWED_TARGET_ORIGINS`, `COMMONS_HOSTS` and the KV and D1 IDs there, and deploy from it. Keep deployment IDs and hostnames out of the committed files.

**Client tokens.** The relay checks the anonymous tokens the issuer mints (`x-columbia-token`, see [`token-issuer/PROTOCOL.md`](./token-issuer/PROTOCOL.md)) offline against the issuer's epoch keys, and records each spend so a token works once. `CLIENT_AUTH_MODE` stages it so deployed clients keep working:

| Mode | Behaviour |
|---|---|
| `off` | The header is never read |
| `observe` | A presented token is verified and spent; nothing is refused. Logs carry `auth` (`absent`, `valid`, `invalid`, `replay`, `unavailable`) |
| `marked` | As `observe`, but a client whose `User-Agent` equals `MARKED_CLIENT_UA` (one that resends a refused POST with a token) is refused `401` without a valid token |
| `enforce` | Every `POST /relay` without a valid unspent token is refused `401` |

The `401` comes before forwarding, so a client can resend the same request with a token. If the spend can't be recorded, or the issuer's keys were never readable, a token is let through, and while the issuer's keys can't be read (`issuer: "down"` in the log line) a client without a token is let through too, as under `observe`, since it couldn't get one: a D1 or issuer outage must not take the relay down. Tokens are still checked against the keys already held.

**Rotating the OHTTP key.** Clients pin the gateway's key config (typically its SHA-256, often with the bytes bundled), and the Worker gateway holds one key. A rotation therefore runs through a client release: generate the next key under a new key ID, ship a client that pins both configs and seals to the new one, teach the gateway to decapsulate either key ID, and retire the old key once no supported client uses it. Until then, a leaked key can't be swapped out without breaking pinned clients.

**Deploying.** Deploy from a checkout because the issuer Worker imports from `token-issuer/`. For a new installation, create the four local config copies described above before running these commands. Enter the actual resource IDs in the local copies before deploying. Existing installations should reuse their KV namespace and D1 databases. The issuer and relay can share one D1 database.

```sh
cd workers && npm ci && (cd issuer && npm ci)
npx wrangler login
npx wrangler kv namespace create COMMONS_KV       # put the id in commons/wrangler.deploy.toml
npx wrangler d1 create columbia-issuer-state      # set ISSUER_DB in issuer/ and SPENT_DB in relay/ using the returned ID
npx wrangler secret put OHTTP_SK_HEX -c gateway/wrangler.deploy.toml
npx wrangler secret put ISSUER_SIGNING_KEY -c issuer/wrangler.deploy.toml   # and the other issuer secrets
npm run deploy
```

`npm run deploy` runs both test suites before publishing any Worker. It deploys commons, gateway, issuer and finally relay. The relay needs both the gateway and issuer services on the first deployment. Attach custom domains (for example `relay.example.com`, `issuer.example.com`) in the Cloudflare dashboard. [`deploy/README.md`](./deploy/README.md) has more deployment notes. The relay and commons Workers can also use a separate egress origin through `EGRESS_RELAY_ORIGIN` and `EGRESS_COMMONS_ORIGIN`.

---

## Public surface and abuse controls

The relay is the only service that has to be public. The gateway and the commons cache run on internal ingress, reachable only from inside the environment, and the issuer is its own public service alongside the relay. Because the gateway is internal, clients cannot fetch its key config directly, so the relay proxies that one read at `GET /ohttp-configs` and returns the gateway's public key-config bytes verbatim. That is public material clients are meant to pin, so the passthrough leaks nothing.

The relay's rate and concurrency controls use transient memory. Optional shared redemption storage retains only anonymous spend claims, public-key fingerprints and signature hashes, without request content or client IP. Issuer registration/counter/quota state uses a separate store and operator credential; it must never be shared with the relay. These stores do not remove timing-correlation or operator-collusion risks.

- Per-IP rate limiting keyed on the address the trusted ingress appended, plus a global concurrency cap.
- A strict request shape: only `POST /relay` with `Content-Type: message/ohttp-req` is served.
- A relay-to-gateway shared secret (`X-Columbia-Relay-Auth`) so the gateway rejects traffic that did not come through the relay.
- A pluggable client-auth hook with modes `off`, `secret`, and `token`. In `token` mode the relay verifies an anonymous issuer-signed token offline and enforces spend-once.

The optional Azure Table adapters preserve issuer counters/quotas and relay spend decisions across replicas and restarts. Memory mode is limited to one process. Enabling token enforcement requires a separate compatible rollout, durable state, reviewed epoch keys and real-device App Attest acceptance; installing a newer image does not complete those steps. See the [issuer deployment requirements](token-issuer/README.md#what-is-production-ready-vs-what-still-needs-work), [relay token mode](ohttp-relay/README.md#token-mode-privacy-pass) and [roadmap](ROADMAP.md).

A CDN or WAF (for example a managed front door) can sit in front of the public relay and issuer to absorb DDoS and rate-limit at the edge. When the relay and issuer are configured to require it, they reject any request that did not arrive through that front door, so the origins cannot be reached directly. See [SELFHOSTING.md](./SELFHOSTING.md).

---

## Quickstart

### Homebrew (macOS)

```sh
brew tap wbsmolen/columbia
brew install columbia

columbia commons            # or: relay | gateway | issuer
```

One `columbia` launcher runs any of the four services; each is configured by
the environment variables in its service README (and [SELFHOSTING.md](./SELFHOSTING.md)).
Running everything on one machine is for development only — the operator-blind
guarantee requires the relay and gateway under separate, non-colluding operators.

### Docker

Prerequisites: [Docker](https://docs.docker.com/get-docker/) and OpenSSL. To run the full path on one machine:

```sh
# 0. Create a shared network so the containers can reach each other by name.
docker network create columbia

# 1. Generate the gateway's HPKE seed (32-byte hex) and a local test certificate.
#    The self-signed cert + NODE_TLS_REJECT_UNAUTHORIZED below are local-testing
#    only, never production — see SELFHOSTING.md for a real deployment.
export SEED_SECRET_KEY="$(openssl rand -hex 32)"
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout certs/key.pem -out certs/cert.pem -subj "/CN=gateway"

# 2. Build and run the gateway. ALLOWED_TARGET_ORIGINS restricts what it may fetch.
cd ohttp-gateway
docker build -t columbia-gateway .
docker run -d --name gateway --network columbia -p 8080:8080 \
  -v "$(pwd)/../certs:/certs:ro" \
  -e PORT=8080 \
  -e SEED_SECRET_KEY="$SEED_SECRET_KEY" \
  -e LOG_SECRETS=false \
  -e ALLOWED_TARGET_ORIGINS="http://commons:8080" \
  -e CERT=/certs/cert.pem \
  -e KEY=/certs/key.pem \
  columbia-gateway

# 3. Build and run the relay, pointed at the gateway.
#    GATEWAY_URL must be https: the relay hard-exits on a plain-http value.
cd ../ohttp-relay
docker build -t columbia-relay .
docker run -d --name relay --network columbia -p 8081:8080 \
  -e PORT=8080 \
  -e GATEWAY_URL="https://gateway:8080/gateway" \
  -e NODE_TLS_REJECT_UNAUTHORIZED=0 \
  columbia-relay

# 4. (Optional) Build and run the commons cache as the gateway's upstream target.
cd ../commons-cache
docker build -t columbia-commons .
docker run -d --name commons --network columbia -p 8082:8080 -e PORT=8080 columbia-commons
```

> For the full walkthrough (generating and pinning the gateway key config, configuring the cache, and running the relay and gateway as separate operators so non-collusion holds), see [SELFHOSTING.md](./SELFHOSTING.md).

An OHTTP client (any RFC 9458 library, for example one built on Apple CryptoKit or [`ohttp`](https://github.com/cloudflare/privacy-gateway-server-go)) seals a request against the gateway's published key config and POSTs the `message/ohttp-req` body to the relay. The relay hands back the encapsulated `message/ohttp-res`, which the client opens locally. The gateway publishes two key configs: a primary draft post-quantum suite (KEM `0x30`, `X25519+Kyber768-draft00`) and a legacy classical suite (KEM `0x20`, `DHKEM(X25519, HKDF-SHA256)`). A classical-only RFC 9458 client must select the legacy config; the primary config is a draft, non-RFC suite that not every client supports.

---

## Logging

The privacy property depends on logs not recording what the crypto hides, so the rule is RED metrics only (rate, errors, duration).

- Each service writes structured JSON to stdout: `{ts, route, status, durationMs[, cache]}`. The `route` is always a template (`/relay`, `/v1/commons`), never a path that contains a target, a query value, or a body. Cardinality stays bounded because there's nothing high-cardinality to write.
- A relay failure adds a bounded `reason` and error code describing the relay-to-gateway hop, so a 502 can be attributed to a cause without naming a client or a target. The reason vocabulary is fixed, so cardinality stays bounded.
- The gateway logs operational events only, and with `LOG_SECRETS=false` the HPKE seed never reaches stdout.
- Default application logs provide throughput, error rate, latency, cache hit-rate, and per-component health without recording browsing targets or client identifiers. Per-request timestamps and durations remain visible; these schemas do not establish anonymity or describe separately configured platform logs.

---

## Transparency

The privacy property is designed to be verified rather than taken on trust.

- The relay receives ciphertext and strips client headers before forwarding; the gateway decrypts the request without receiving the client's IP from the relay. This separation depends on the configured routing and non-colluding operators. A common operator can combine observations, and timing and size metadata can still support correlation.
- Pin the gateway key. A client can pin the SHA-256 of the gateway's published HPKE key config and refuse to seal to anything else, which makes a swapped key evident. Pinning only catches a key that CHANGES after first use; it does not catch a gateway that targets a client with a unique key from the first request (trust-on-first-use). Closing that gap requires cross-checking that all clients see the same key (RFC 9540 key consistency or a transparency log), which is not yet built.
- Attestation is optional and more involved. Run the gateway in a confidential VM (AMD SEV-SNP) and have clients check a hardware attestation (DCAP or Microsoft Azure Attestation) before they seal. The channel is then trusted only when the gateway is provably running the published, audited code, and the operator cannot extract decrypted content or the HPKE key from memory. Details are in [ARCHITECTURE.md](./ARCHITECTURE.md) and [ROADMAP.md](./ROADMAP.md).

---

## Repository layout

```mermaid
flowchart TD
    root["columbia/"]
    readme["README.md: you are here"]
    arch["ARCHITECTURE.md: trust/threat model, attestation chain, observability"]
    self["SELFHOSTING.md: host-agnostic build &amp; run with Docker"]
    roadmap["ROADMAP.md: hardening / decentralization direction"]
    license["LICENSE: PolyForm Noncommercial 1.0.0"]
    gitignore[".gitignore"]
    security["SECURITY.md: reporting + the guarantee in scope"]
    commons["commons-cache/: optional public-content cache origin (Node)"]
    commonsfiles["server.js, Dockerfile, deploy-ghcr.sh, README.md"]
    gateway["ohttp-gateway/: VENDORED Cloudflare OHTTP gateway (Go, BSD-3)"]
    vendored["VENDORED.md: upstream repo + pinned commit + local modifications"]
    gatewaysrc["… (mostly-upstream source + vendored Go deps)"]
    relay["ohttp-relay/: OHTTP relay (Node)"]
    relayfiles["server.js, Dockerfile, README.md"]
    issuer["token-issuer/: App Attest + blind-RSA token issuer (Node)"]
    issuerfiles["server.js, appattest.js, PROTOCOL.md, Dockerfile, README.md"]
    deploy["deploy/: optional reference deploy config, one example among many"]
    workers["workers/: the same components on Cloudflare Workers"]

    root --> readme
    root --> arch
    root --> self
    root --> roadmap
    root --> license
    root --> security
    root --> gitignore
    root --> commons
    commons --> commonsfiles
    root --> gateway
    gateway --> vendored
    gateway --> gatewaysrc
    root --> relay
    relay --> relayfiles
    root --> issuer
    issuer --> issuerfiles
    root --> deploy
    root --> workers
```

## Standards

| RFC | Used for |
|---|---|
| [RFC 9458](https://www.rfc-editor.org/rfc/rfc9458) | OHTTP, the relay/gateway split-trust transport |
| [RFC 9292](https://www.rfc-editor.org/rfc/rfc9292) | Binary HTTP, the inner `message/bhttp` request/response |
| [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) | HPKE. The gateway publishes two key configs (see note below). |
| [RFC 9576](https://www.rfc-editor.org/rfc/rfc9576) | Privacy Pass architecture, the issuer's Attester and Issuer roles |
| [RFC 9474](https://www.rfc-editor.org/rfc/rfc9474) | Blind RSA (`RSABSSA-SHA384-PSS`), the token blind-signature suite |
| [RFC 9578](https://www.rfc-editor.org/rfc/rfc9578) | Privacy Pass Token Type 2, the Apple Private Access Token construction the issuer mints |

The gateway publishes two HPKE key configs:

- A primary config using KEM `X25519+Kyber768-draft00` (KEM id `0x30`), a draft, non-RFC, post-quantum hybrid of X25519 and Kyber768. Treat it as experimental: it is a draft suite, not an RFC-registered one.
- A legacy config using `DHKEM(X25519, HKDF-SHA256)` (KEM id `0x20`), the classical RFC 9180 suite (`DHKEM(X25519, HKDF-SHA256)` / `HKDF-SHA256` / `AES-128-GCM`).

A classical-only client picks the legacy config; a client that wants the post-quantum hybrid picks the primary config. Both use `HKDF-SHA256` and `AES-128-GCM`.

## License

Columbia is under the PolyForm Noncommercial License 1.0.0. Personal and non-commercial use is allowed; commercial use is not. The full text is in [`LICENSE`](./LICENSE).

The vendored `ohttp-gateway/` is Cloudflare's `privacy-gateway-server-go` under BSD 3-Clause, and its `LICENSE` is kept unmodified (see [`ohttp-gateway/VENDORED.md`](./ohttp-gateway/VENDORED.md)). The PolyForm license covers the parts written here: `commons-cache/`, `ohttp-relay/`, and the top-level docs.
