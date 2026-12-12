# Changelog

Notable changes to Columbia. Published releases and their exact tags are listed on [GitHub Releases](https://github.com/wbsmolen/columbia/releases).

## v1.9.0 - 2026-12-12

### Upgrading the Workers

- Copy the template changes into your private `wrangler.deploy.toml` files, keeping your existing IDs and hosts. Configure the relay’s `ISSUER` service and `SPENT_DB` database even if you leave token checks off. For scheduled rotation, apply the issuer D1 migration and set `ISSUER_KEY_KEK` before choosing a rotation epoch.
- Both test suites now run before deployment. Commons deploys first, followed by the gateway, issuer and relay. A fresh relay needs both upstream services to exist.
- The Oracle-specific deployment scripts have been removed. See the [portable deployment guide](deploy/README.md) for container and Workers setups.

### Runtime changes

- The Workers issuer can rotate its signing key every epoch by itself. With `ISSUER_KEY_ROTATION_EPOCH` set, a cron generates the next epoch's RSA key ahead of the boundary and stores it in D1 (`issuer_epoch_keys`, `workers/issuer/migrations/0001_issuer_epoch_keys.sql`) sealed with AES-256-GCM under the `ISSUER_KEY_KEK` secret. Runs are idempotent: racing runs keep whichever key was inserted first. `/issuer-keys` serves `{current, previous}` from D1, built by the same manifest code an explicit `ISSUER_EPOCH_KEYS_JSON` goes through. Earlier epochs keep `ISSUER_SIGNING_KEY`, so the first rotation publishes that key as previous and tokens already minted under it keep working until the next boundary. Unset, nothing changes and the cron does nothing.
- While the relay can't read the issuer's keys, a client without a token is let through in `marked` and `enforce`, as under `observe`, since it couldn't get a token either. The log line says `issuer: "down"`. Presented tokens are still checked against the keys already held.
- Commons `/v1/read` shares `/api/user_data_by_account_ids?ids=…` (commenter profile pictures, one batch per thread) on the slow TTL, so signed-out lookups go through the budget governor.
- Commons `/v1/read` accepts `geo_filter`, so a region-free r/popular read (`g=GLOBAL&geo_filter=GLOBAL`) is shared like any other read instead of being refused with `400`.
- The relay can check issuer tokens in stages (`CLIENT_AUTH_MODE`: `off`, `observe`, `marked`, `enforce`); see `workers/shared/client-auth.js`. The gateway can hand analytics to an ingest service binding. Invocation logs are off on every Worker.
- The gateway Worker follows upstream redirects itself, one hop at a time, and holds every hop to `ALLOWED_TARGET_ORIGINS`. It used to check only the first host. A redirect to the host just fetched or to an allowed origin is followed, up to 10 hops, and `Authorization` and `Cookie` are dropped when the host changes. A redirect anywhere else is never fetched: the client gets an inner `500` (`reason=redirect_forbidden` in the log), which clients treat like any failed upstream read. Before, that redirect's target page came back as an inner `200`. A path that would move the request to another host (`@host/…`) is refused with `403`. The log line counts redirects followed (`redirects`). The Go gateway gets the same policy through its client's `CheckRedirect`.
- Sealed analytics handed to the `INGEST` binding have a ceiling. They carry no client IP, so the ingest's per-IP limit never applied to them. The gateway caps them with an optional `INGEST_RATE_LIMITER` binding (one shared key), or else a per-isolate `INGEST_SEALED_PER_MIN` bucket (default 600), and answers an inner `429` with `Retry-After: 60` past it.
- The relay no longer forgets spent tokens after 15 days. A token never expires while its signing key is published, and the legacy single key never retires, so a spend row aged out by date let the same token spend again. Spend rows now record their key ID. The daily cron first records any key the issuer no longer publishes in `relay_retired_keys`, which refuses that key for good, and only then drops its rows. Rows written before this change have no key ID and are kept.
- The commons-cache redirect tests check only the server's JSON log lines, so they pass from a checkout under `/private/…`.
- The committed `wrangler.toml` files are templates with placeholder IDs and hosts; deploys read a git-ignored `wrangler.deploy.toml`.

## v1.8.0 - 2026-11-21

### Cloudflare Workers

- `workers/` runs the relay, gateway and commons cache on Cloudflare Workers, with the same routes, size limits, timeouts, status mapping and response headers as the Node and Go services. The gateway Worker holds the X25519 key derived from the existing gateway seed, so `/ohttp-configs` returns the same bytes and pinned clients keep working. It has no public route: the relay reaches it through a service binding, and it reaches commons through another, so the relay still sees the client IP but no plaintext and the gateway sees plaintext but no IP. The relay adds a per-IP rate-limit binding (120 requests a minute). `REQUIRE_FDID` is a Worker secret, enforced only on the `workers.dev` hostnames a front door forwards to.
- `workers/issuer/` runs the token issuer as a Worker with the same wire contract, limits, client-data binding, front-door gate and RED-only log fields as `token-issuer/server.js`. It imports `appattest.js`, `epoch-keys.js` and `state-store.js` from `token-issuer/` unchanged, under `nodejs_compat`. Registrations, counters and quotas live in D1: a conditional insert or update is the compare-and-swap the reservation loop needs, a lost acknowledgement is resolved by reading back, and a salt fingerprint makes a changed salt fail closed. The same signing key keeps the same key IDs. `FDID_GATED_HOST_SUFFIX` limits the front-door gate to one hostname suffix. Invocation logs stay off, because they would record request headers. Its 60 tests run inside workerd, including the `token-issuer` App Attest and epoch-key suites with the RFC 9474 vector.

### Egress

- The relay and commons Workers can hand upstream-bound work to an egress origin with its own IP addresses (`EGRESS_RELAY_ORIGIN`, `EGRESS_COMMONS_ORIGIN`), because the upstream rate-limits Cloudflare's shared egress IPs. They pass the front-door header and the real client IP, so per-IP rate limiting still applies at the origin. When the origin's commons answers its own JSON `502`, the Worker returns that same `502`.
- When the egress origin is down, both Workers fall back to their own gateway and commons. The relay falls back only when a request provably never reached the origin's gateway (a connection error, a `502` or `503`, or a platform HTML error page), and never retries a POST that timed out, so a write is never sent twice. After a failure each isolate skips the origin for 60 seconds.
- The Azure egress origins are removed from the committed relay and commons Worker configs, so the Workers serve from their own gateway and commons. The egress variables still work with any other origin.

### Commons

- Commons gzips successful `/v1/commons`, `/v1/comments` and `/v1/imgur` responses when the caller accepts gzip, and sends `Content-Length` and `Vary: Accept-Encoding` with them. The gateway's Go client asks for gzip and decodes it transparently, so clients get identical bytes; the commons-to-gateway hop, which runs through the CDN, shrinks several-fold. Callers that don't ask for gzip get the plain body, as before.
- `GET /v1/page?id=&sort=&after=t3_…` serves later listing pages, so readers who follow the same cursor share one upstream fetch per cursor per TTL. A cursor that isn't `t3_` plus up to 13 base-36 characters is a `400` that never reaches upstream. In the Node service the route exists only when `PAGE_PATH_TEMPLATE` is set; otherwise the unknown-route `404` is unchanged.
- An upstream `404` (a deleted post or image) is now a `404` with a fixed `{"error":"not found"}` body and `Cache-Control: no-store`, in both the Node service and the Worker. It was a `502`, which counted as an outage. Every other upstream failure is still a fixed `502`, and upstream bodies are still never forwarded.
- The commons Worker serves the last good copy when the upstream refuses. On a `429`, a `5xx` or a timeout, a copy of that key up to `COMMONS_STALE_IF_ERROR_MS` old (6 hours) is served as a `200` with `X-Cache: STALE-ERROR` and `X-Upstream-Status` set to the refused status. Without a copy the answer is unchanged.
- The commons Worker has a shared tier in KV (`COMMONS_KV`). A read checks the isolate's own copy, then KV, then the upstream, so one upstream read per key per TTL serves every isolate and colo. KV keys are SHA-256 hashes, so a listing of the namespace names nothing. Bodies are stored gzip and kept for the stale-if-error window.
- The commons Worker watches the upstream rate-limit bucket. It reads `x-ratelimit-remaining`, `x-ratelimit-reset` and `429`s per credential. With fewer than `COMMONS_BUDGET_FLOOR` (150) requests left, it serves any copy inside the stale-if-error window as `X-Cache: STALE-BUDGET` without revalidating, so only reads nobody has a copy of spend the bucket.
- `GET /v1/read/<path>?<query>` on the commons Worker shares the remaining public guest reads: the front page and listings, multi-community listings, community info, rules and wiki pages, `by_id`, `duplicates`, `morechildren` and popular communities. Paths are lowercased and parameters sorted, so each read has one key. Unknown or repeated parameters, search and user pages are refused with `400`, so no key names what someone looked for. Community info, rules and wiki pages stay fresh for an hour (`COMMONS_SLOW_TTL_MS`).
- `fresh=1` on any commons Worker read route takes a copy at most `COMMONS_FRESH_MS` (30 seconds) old, or else reads the upstream. If the upstream refuses, the last good copy is served instead of an error.
- The commons Worker can spend its own upstream credential. With `REDDIT_CLIENT_ID` (and `REDDIT_CLIENT_SECRET` for a web or script app) set as Worker secrets, misses spend that credential's bucket, and the caller's bearer is used only when that bucket refuses. The token lives only in isolate memory, and a refused mint backs off for five minutes. Without the secrets, behavior is unchanged.
- The committed commons Worker config keeps a copy fresh for 5 minutes, then serves it for up to 25 more while one background read refreshes it.

### Fixed

- The commons Worker re-encodes bodies it proxies from an egress origin. It had passed on the already-decompressed body still labelled `Content-Encoding: gzip`, which URLSession and Go's HTTP transport can't read.
- Commons keeps `+` in a multi-community id. `id=pics+aww` read `r/picsaww`.
- A commons Worker read no longer waits on another request's fetch. A Workers promise settles only in the request that created it, so when that request ended first, every request coalesced onto its fetch failed and the key stayed stuck until the isolate restarted. A follower now drops a flight that fails or is older than 20 seconds and fetches for itself.
- The gateway Worker's imported private key and the issuer Worker's D1 readiness check are now shared as settled values, not promises, for the same reason. A first request that ended early could otherwise break decapsulation, or state access, for the rest of the isolate's life.

### Security

- `@hpke/core` in `workers/` is 1.7.5 (was 1.7.2), the patch for CVE-2025-64767 (nonce reuse on a shared sender context). The gateway opens requests with recipient contexts, not the affected pattern, so this is remediation rather than a fix for an observed exploit. New tests cover OHTTP interoperability with a client HPKE context, rejection of a wrong key ID, unsupported suite, truncation and tampering, independent concurrent requests, and serialized seals on a shared sender context.
- `fast-xml-parser` in the relay and issuer lockfiles is 5.12.1 (was 5.11.1). It comes in through `@azure/data-tables` and `@azure/core-xml`, whose range already allowed it; `package.json` is unchanged.

### Operations

- GitHub Actions runs the unit tests on every pull request and push to main: `go test` for the gateway and Node 24 tests for the relay, issuer, commons cache, Workers and issuer Worker. The manual Azure deploy workflow is removed.
- `npm run deploy` in `workers/` runs the Workers tests, deploys commons, gateway and relay in binding order, then tests and deploys the issuer. Secrets are set with `wrangler secret put` and never committed. See [README.md](README.md#cloudflare-workers) and [deploy/README.md](deploy/README.md).
- The relay's rate-window test skews the clock instead of sleeping through the window, so it no longer fails on a slow runner.

### Upgrade notes

- The Docker services keep their configuration. The relay and issuer images change only in the `fast-xml-parser` lockfile bump. The commons cache gains gzip, the `404` for deleted items and the opt-in `/v1/page` route. The Go gateway is unchanged from v1.7.3.
- The Workers are a separate deployment, not an upgrade of the containers. To run your own, create a KV namespace and a D1 database, put their IDs in `commons/wrangler.toml` and `issuer/wrangler.toml`, and set the secrets each Worker needs (see [README.md](README.md#cloudflare-workers)). The issuer Worker creates its D1 table on first use. Reuse the gateway seed and the issuer signing key to keep the same key configs and key IDs.

## v1.7.3 - 2026-11-06

### Added

- Commons serves cached public comment threads at `GET /v1/comments?id=&sort=`. One upstream fetch per (item id, sort) serves every reader inside the TTL, with the same stale-while-revalidate, single-flight, bounded-body and no-leak behavior as `/v1/commons`. Threads use their own cache keys under `COMMENTS_PATH_TEMPLATE`; feed keys are unchanged.

### Fixed

- The relay coalesces cold config reads, so they can't exhaust gateway sockets.
- The relay bounds unfinished POSTs per trusted identity independently of the fixed-window RPM counter, so one identity can't take peers' capacity across a rate-window reset. Rate, window, global and socket settings are unchanged.

### Upgrade notes

- Image-only rollout for the relay and commons. The gateway and issuer are unchanged from v1.7.2.

## v1.7.2 - 2026-10-18

### Performance

- The issuer now blind-signs with Node's built-in OpenSSL raw RSA private operation (CRT, blinded, constant time) instead of the pure-JavaScript big-integer path. That path had no CRT and took about 0.5 CPU-seconds per signature, so a 16-token batch took around 10 seconds on half a vCPU. A batch now takes under 100 ms with the same output. Output is unchanged: RFC 9474 `BlindSign` semantics, the verification self-check before returning, full-length I2OSP output, and rejection of out-of-range input. Signing keys, key IDs, `/issuer-keys` and the wire protocol are unchanged, so tokens from either version interoperate.

### Changed

- `@cloudflare/blindrsa-ts` moved to a test-only dependency (the reference client). The runtime image no longer ships it or `sjcl`.
- Removed unused issuer exports (`suite`, `PSS_HASH`, `derivePublicKey`, `keyIdFromSpki`); tests import key helpers from `epoch-keys.js`.

### Tests

- `epoch-keys.test.js` pins the RFC 9474 Appendix A `RSABSSA-SHA384-PSS-Deterministic` vector, leading-zero output and out-of-range rejection. `test.js` and `issuer-http.test.js` now exercise the production signer end to end.

### Upgrade notes

- Image-only rollout: no configuration, secret, key or storage change. Roll back by redeploying the v1.7.1 issuer image.

## v1.7.1 - 2026-09-26

### Fixed

- Genuine App Attest assertions can carry the AT flag without attested credential data. The issuer now parses their common authenticator prefix separately from attestation credentials, preserving signature verification over the complete signed bytes, app identity checks and strictly increasing counters. Regression fixtures include AT-set assertions and signed extension suffixes.

### Observability

- Commons keeps redirect responses as fixed `502` errors and never follows their `Location` URL. Bounded logs now include the upstream HTTP status and, for redirects, only a fixed target class (`same_origin`, `other_origin_https`, `unsafe_scheme`, `missing`, or `invalid`). Failed background refreshes are reported separately without a client HTTP status. No target URL, host, query, credential, or upstream body is logged or returned to clients. Socket-free regression tests cover fetch, HTTP response, and background refresh paths.
- Issuer proof failures now include allowlisted failure categories and proof mode, distinguishing missing registrations, environment/app identity mismatches, and cryptographic failures without logging device IDs or proof material. Public rejection responses remain unchanged.

### Operations

- Production issuers can require durable state with `REQUIRE_DURABLE_STATE=1`; missing storage configuration then fails startup instead of silently losing registrations after restart. Development and tests retain explicit memory support.
- Document dedicated issuer storage, stable-secret preservation, atomic configuration rollout, and physical assertion checks across restart. Upgrading the image alone does not migrate process-local registrations or enable relay enforcement.
- The optional Azure deployment workflow now uses BuildKit rather than the classic ACR quick-build builder, which rejects the hardened Dockerfiles' `COPY --chmod` instructions. Deployment remains manual and preserves existing runtime configuration.

## v1.7.0 - 2026-09-20

### Added

- Optional Azure Table state for issuer registrations, assertion counters and epoch quotas, with atomic conflict handling and bounded readback of ambiguous writes. Re-attestation preserves existing counters and quotas.
- A separate optional shared relay redemption store with create-only spend claims, preventing duplicate redemption across replicas and restarts. Storage credentials and state remain separate from the issuer.
- Validated epoch-key manifests and bounded, single-flight relay key refresh. Invalid, expired or unavailable key/state results fail closed with typed status and retry guidance.
- Graceful issuer and relay shutdown that drains owned HTTP and asynchronous work within a fixed deadline, plus focused lifecycle and real-storage regression coverage.

### Fixed

- Relay admission retains its in-flight slot while token authentication is pending, including after a caller disconnects.
- Issuer diagnostics use a closed set of fields and reason categories instead of caller-controlled paths or exception text.
- The client lifecycle contract now documents interrupted enrollment, registration-loss recovery, payload binding and compatibility with earlier unversioned key responses.

### Upgrade notes

- An image rollout does not enable token authentication, rotate signing keys or configure shared storage. When explicitly configured, the adapters initialize their dedicated tables using the supplied operator credentials. Preserve existing enforcement and key identity during rollout; qualify durable storage, real-device App Attest and older clients before enabling token mode.
- Memory state is for a single process. Durable spend rows have no automatic expiry: safe cleanup requires permanent retirement of the actual signing-key material, not merely an old epoch number.
- README, self-hosting guidance and roadmap now distinguish implemented adapters from remaining deployment, retention and hardware acceptance work.

## v1.6.0 - 2026-09-16

### Added

- `commons-cache`: `GET /v1/imgur?image=<image-id>` resolves a single public imgur image — the extensionless `imgur.com/<id>` page a client otherwise has to guess an extension for — using the same server-held public Client-ID as the album route. Fetches `GET /3/image/{id}` and normalizes to `{ image: { url, type, w, h, animated } }`; an animated upload resolves to imgur's `mp4` (with `type: video/mp4`) when one is offered. Cached under `imgur-image/<id>` with the same TTL / stale-while-revalidate / single-flight semantics, id validation (`[A-Za-z0-9]{1,15}`), no-redirect SSRF guard, and fixed no-leak `502` as `?id=`. Exactly one of `?id=` / `?image=` is required; both or neither is a `400`. `?id=` album resolution is unchanged.
- `commons-cache`: imgur `502`s log a `not_found` reason category for an upstream `404` (deleted or unknown id), alongside the existing `upstream_429` (rate limited) and `upstream_5xx` / `network` / `timeout` categories. Upstream bodies and ids are never logged.

## v1.5.0 - 2026-09-12

### Fixed

- Relay ciphertext is never replayed automatically after an ambiguous connection reset: the gateway may already have committed an inner write. Read clients can make an informed retry decision.
- Relay and public-config response paths now share bounded buffering, caller-disconnect cancellation and single terminal logging. In-flight slots remain occupied until buffered output finishes or the connection closes.
- Commons stops oversized upstream bodies while reading, cancels rejected responses and bounds Imgur JSON before parsing. Fixed diagnostic categories distinguish timeouts, refusal/rate limiting, invalid bodies and network failures without recording browsing content.
- Gateway Prometheus histograms register once and measure seconds, matching their default buckets. Invalid registration fails at startup.

### Added

- Gateway active-minute operational summaries separate outer, payload, upstream and pipeline outcomes. They include the actual window duration and bounded latency buckets; an outer 200 no longer hides an upstream refusal in the diagnostics.
- Regression coverage for caller cancellation, partial gateway responses, ambiguous writes, memory bounds, collector registration, stage separation and exclusion of caller content from debug logs. The Commons concurrency test uses an arrival barrier instead of a timing-dependent mock delay.

### Changed

- Request diagnostics use fixed fields and categories. Relay exception messages/stacks and gateway caller-derived debug details are excluded from operational logs.
- Node services track Node 24 LTS; the gateway builder tracks Go 1.27 and Docker's requested target architecture. Rebuild with fresh supported patch images; runtime image updates do not alter the wire protocol.
- Updated source provenance and deployment documentation.

## v1.4.4 - 2026-08-02

### Fixed

- `ohttp-gateway`: a target response body that fails **mid-read** (e.g. the target resets the connection while streaming) now yields an inner (encapsulated) `500` instead of `400`, on both the binary-HTTP and protobuf paths. Clients fail open on 5xx but treat 4xx as a hard error, so the old mapping turned transient upstream hiccups into user-visible failures. Request-decode failures still return `400`. Covered by regression tests in `handler_test.go`.
- `ohttp-relay`: an error on the gateway **response** stream was an unhandled `'error'` event that killed the whole process; it is now handled (502 to the client, in-flight slot released, `reason: 'gres_error'` logged). Top-level `uncaughtException`/`unhandledRejection` handlers log a structured trace before exiting non-zero, so a crash always leaves evidence.
- `ohttp-relay`: 502s are now attributable — the gateway-request error path logs `reason`, `err.code`, and whether the socket was reused (`gw_error`), and the oversize-response path logs `reason: 'resp_too_large'` with the byte count, instead of discarding the error object.

### Changed

- `ohttp-gateway`: the upstream `http.Client` now has a 30s `Timeout` (was unbounded), so a stalled target can't pin a gateway worker forever.
- `ohttp-relay`: the relay→gateway hop uses a keep-alive `https.Agent` (`maxSockets: 128`) instead of a fresh TLS handshake per request, and retries a gateway `POST` **exactly once** on a fresh socket when a kept-alive socket is reset by the peer (`ECONNRESET` on a reused socket, nothing sent to the client yet). Retries are logged as `reason: 'gw_retry'`. This historical retry was removed in v1.5.0: buffering does not establish that the gateway has not already processed an opaque request.
- `ohttp-relay`: `MAX_RESP_BYTES` default raised from 1 MB to 5 MB — large comment threads legitimately exceeded the old cap. The env override is unchanged.

### Added

- `ohttp-relay/test.mjs`: dependency-free self-test (mirrors `commons-cache/test.mjs`, `node test.mjs`) driving the real `server.js` against an in-process mock https gateway: happy path, RST-on-reused-socket → single retry → success, mid-response gateway error → 502 without crashing, and in-flight-slot release afterwards.

## v1.4.3 (2026-07-28)

### Changed

- `ohttp-relay`, `commons-cache`, `token-issuer`: successful `GET /health` probe hits are no longer logged. At platform probe cadence they were ~315k log rows/day (~98% of all console-log ingestion) drowning the real RED signal and billing the log store for noise. Failing probes remain observable (they never reach the success branch, and the platform records its own probe events). `LOG_HEALTH=1` re-enables success logging for a debugging session. Documented in each service's README config table and `ARCHITECTURE.md`'s Observability section.

## v1.4.2 (2026-07-19)

### Added

- `commons-cache`: a second cache route, `GET /v1/imgur?id=<album-id>`, that resolves a public imgur album to its ordered image list. imgur ended keyless album access, so the route holds imgur's own **public** web-embed Client-ID server-side — the id that ships in imgur.com's JavaScript, a public embed id and not a secret — and fetches `GET /3/album/{id}/images` with it, so a downstream client resolves albums without carrying any imgur credential of its own. Normalizes to `{ images: [{ url, type, w, h }] }` and caches under `imgur/<id>` with the same TTL / stale-while-revalidate / single-flight semantics as `/v1/commons` (public, shared bytes, never keyed per caller). Album ids are validated against `[A-Za-z0-9]{1,15}`, redirects are never followed (SSRF guard), and any upstream failure returns a fixed `502` that never leaks imgur's status, body, or error text. Configurable via `IMGUR_BASE` and `IMGUR_CLIENT_ID`.

## v1.4.1 (2026-07-14)

### Security

- Bumped `golang.org/x/crypto` to v0.52.0 and `golang.org/x/sys` to v0.45.0 in the vendored gateway's dependency tree, and raised its Go builder image to 1.25 to match. Clears 13 Dependabot alerts (7 critical, 2 high, 4 medium) in transitive dependencies of the vendored code; no first-party source changed.

### Documentation

- Caught up ROADMAP.md's "Working today" list with capabilities that had already shipped: the token issuer / Privacy Pass flow, relay abuse controls and the configurable trusted-client-IP header, the gateway's optional outbound rate limit, the configurable front-door origin lock, and anonymous app-level authenticated read routing. Re-scoped the "relay at a separate operator" item — the two-operator split already works today via plain Docker; only a maintained edge-worker relay implementation remains open.
- Corrected two claims that had drifted from the code: the gateway's local modifications are three (relay-auth check, endpoint guard, rate limiter), not two, and its vendored dependency tree is no longer byte-identical to upstream now that it carries the security bump above; and the relay's spend-once (nullifier) set is not epoch-scoped like the issuer's per-device quota is — it's an in-memory store bounded by size, cleared on restart. Fixed both in every file that repeated them (`ARCHITECTURE.md`, `README.md`, `ohttp-gateway/VENDORED.md`, `ohttp-gateway/README.md`, `token-issuer/README.md`).
- Fixed the Quickstart and self-hosting walkthroughs to actually run as written: they pointed the relay at the gateway over `https` without ever configuring a certificate, so a copy-pasted walkthrough failed the TLS handshake. Added the missing self-signed-certificate and shared-network commands.
- Documented `LOG_LEVEL=debug` and `GATEWAY_DEBUG` as gateway settings that should never be turned on in production; the former logs the fetch target on a couple of error paths, the latter includes internal detail in error responses.
- Completed several config-reference gaps: `ohttp-relay/README.md`'s config table was missing `CLIENT_SECRET` and `CLIENT_AUTH_HEADER` (required to actually use `CLIENT_AUTH_MODE=secret`) plus six other documented-in-SELFHOSTING.md-but-not-here env vars; `ohttp-gateway/README.md`'s endpoint list was missing `/ohttp-keys` and `/gateway-metadata`, and its ciphersuite description named only the legacy classical KEM instead of both configs the gateway actually publishes.
- Pointed Columbia-specific vulnerability reports (in the gateway's local additions, or in how Columbia deploys it) at the repository's own `SECURITY.md` instead of Cloudflare's — the vendored gateway's `SECURITY.md` previously sent every report to Cloudflare regardless of whether the issue was in vendored code or Columbia's own additions.

## v1.4.0 (2026-07-10)

### Changed

- The front-door origin lock now reads a configurable request header. Set `FDID_HEADER` to change the header name the relay, commons cache, and token issuer check for the `REQUIRE_FDID` lock; it defaults to `x-azure-fdid`, so existing deployments are unchanged. This lets a deployment behind a non-Azure CDN or WAF point the lock at whatever header its edge injects.

## v1.3.0 (2026-07-08)

### Documentation

- Documented routing an **anonymous, app-level** authenticated read through the relay→gateway path: the client seals a `message/bhttp` `GET` carrying `Authorization` and `User-Agent`, and the gateway forwards those inner headers to an allowlisted host. The mechanism already existed in the vendored gateway (inner-header forwarding plus the exact-`Host` `ALLOWED_TARGET_ORIGINS` allowlist); only the docs are new.
- Clarified the scope boundary. User-identity-bound credentials (login sessions, per-user tokens) stay off the shared path; a non-identifying app-level credential (shared across all users, naming the application rather than a client) may be routed without breaking the operator-blind split. Reconciled this across `README.md`, `ARCHITECTURE.md`, and `SELFHOSTING.md`.
- Added a shared-egress note: one gateway egress IP and one shared credential mean one global budget and one point of failure. Documented throttling with the existing `GATEWAY_MAX_QPM` gateway limit and added it to the self-hosting env table.
- Documented the two key-config endpoints: `GET /ohttp-configs` (single classical X25519 config, what simple clients pin and the relay proxies) versus `GET /ohttp-keys` (the full list, the draft post-quantum hybrid plus classical X25519).
- Added short "connection check ≠ routing" and "fail-open vs fail-closed (client choice)" notes to clarify client responsibilities.

### Fixed

- Corrected the self-hosting and quickstart examples: the relay requires an `https` `GATEWAY_URL` and hard-exits at startup on a plain `http` value, so the examples now use `https` with a note on presenting TLS to the gateway (including for local single-host testing).
