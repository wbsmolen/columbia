# Roadmap: Columbia

The cryptographic data path works end to end today. A client HPKE-seals a request, the relay forwards it without revealing the client, the gateway decrypts and fetches, and the response returns sealed. Remaining work is hardening and decentralization: moving from operator-blind by construction to operator-blind that can be verified.

Legend: ✅ done, 🟡 partial, ⬜ not started, 💲 has a recurring cost, 🔗 needs another operator or an external dependency.

---

## Working today

- ✅ OHTTP data path, end to end. Client HPKE-seal -> relay -> gateway (HPKE-decrypt) -> target -> back. Standard RFC 9458 / 9292 / 9180.
- ✅ OHTTP relay. Strips the client IP and all headers, forwards only the opaque `message/ohttp-req` ciphertext to the gateway.
- ✅ Vendored gateway. Cloudflare `privacy-gateway-server-go`, pinned commit, BSD-3 license preserved. Documented Columbia-local changes include relay authentication, endpoint registration guards, outbound rate limiting, response-side error mapping and upstream timeouts, bounded operational diagnostics, corrected Prometheus accounting, and sanitized request logs — see `ohttp-gateway/VENDORED.md` for the full list.
- ✅ Commons cache. Optional public-content cache origin: TTL, stale-while-revalidate, single-flight, `X-Cache: HIT|MISS|STALE`, CDN-ready `Cache-Control` and `Age` headers.
- ✅ RED-only observability. Every service logs `{ts, route(template), status, durationMs[, cache]}`, and the relay's failure paths add a bounded `reason` plus the underlying error code, so a 502 is attributable to a cause. No IP, no content, no bodies, and `LOG_SECRETS=false` on the gateway.
- ✅ Key-config pinning. Clients can pin the gateway's HPKE key-config SHA-256 fingerprint to catch a swapped key.
- ✅ Token issuer (Privacy Pass). Issues per-device, per-epoch tokens gated on real Apple App Attest validation; the Node relay verifies and spends a token before forwarding a request; the Workers relay stages the same check with `CLIENT_AUTH_MODE` (`off`, `observe`, `marked`, `enforce`). Blind signing uses OpenSSL's constant-time RSA private operation, pinned to the RFC 9474 test vector (a 16-token batch takes milliseconds, not seconds).
- ✅ Optional shared state adapters. The issuer stores registrations, monotonic assertion counters and epoch quotas atomically; the relay uses a separate create-only anonymous redemption store. Azure storage errors and ambiguous writes fail closed unless readback proves the exact operation. Memory adapters remain available for one-process development.
- ✅ Bounded token lifecycle handling. Epoch publication validates actual key material; relay key refresh has a deadline, response-size bound and single-flight behavior. Graceful termination tracks HTTP and asynchronous work with a fixed drain deadline.
- ✅ Relay abuse controls. Per-client rate limiting and a configurable trusted client-IP header, for deployments that sit behind another proxy.
- ✅ Gateway outbound rate limit. Optional global cap on outbound requests (`GATEWAY_MAX_QPM`), so a burst of client traffic can't turn into a burst of upstream traffic.
- ✅ Configurable front-door origin lock. `FDID_HEADER` sets which request header the origin lock checks, so it isn't tied to any one CDN or WAF.
- ✅ Anonymous app-level authenticated read routing. The gateway forwards inner BHTTP headers (`Authorization`, `User-Agent`) verbatim to an allowlisted target, and the commons cache can optionally forward `Authorization` upstream on a cache miss (`FORWARD_UPSTREAM_AUTH`) — for a non-identifying, app-level credential only, not a user's own login session.
- ✅ Two-operator split. The relay and gateway can already run under separate operators: deploy each as its own container on different infrastructure and point one at the other. See SELFHOSTING.md. Identity (relay) and content (gateway) then sit in genuinely separate trust domains, no code changes required.

## Remaining work

### (a) Relay as a maintained edge worker, for global POPs ✅ (one operator)
`workers/relay` runs the relay on Cloudflare Workers with bounded buffering, cancellation, staged token admission (`CLIENT_AUTH_MODE`: off, observe, marked, enforce) and an atomic D1 spend store. Deployments move through these stages in order. The gateway, commons and issuer run there too (`workers/`). One account runs all of them, so this is a single operator: the relay and gateway are separate Workers joined by a service binding, not separate trust domains. Running the relay under a second, independent operator is still open.

### (b) Confidential-compute gateway on SEV-SNP ⬜🔗💲
Run the gateway in an AMD SEV-SNP confidential VM so the host and operator cannot read gateway memory. That closes the gap where the operator could otherwise read decrypted content or the HPKE key out of the process. Confidential SKUs cost more and usually do not scale to zero, so budget the always-on floor accordingly. Not scheduled: it needs an always-on confidential VM budget, or another operator who runs one.

### (c) Client-side attestation verifier ⬜🔗
Make verification mean attested, not just pinned. The client fetches the gateway's platform attestation (a DCAP quote or an MAA JWT), validates the signature chain to the hardware root, checks the launch measurement against a pinned known-good value, and only then trusts the channel. Depends on (b), so it isn't scheduled either.

### (d) Secure key release ⬜🔗💲
Keep the HPKE seed in an HSM with a release policy that only hands it to the gateway against a valid attestation matching the expected measurement, so the operator never holds the key. Depends on (b) and (c), and needs an HSM budget; not scheduled.

### (e) Key consistency (RFC 9540) ⬜🔗
Stop per-user key targeting, where a gateway hands one client a unique key to deanonymize them. Publish the key config through an RFC 9540 discovery mechanism and have clients cross-check the served key against an independent consistency source. Pinning catches a change; this catches per-user divergence.

This is the realistic next decentralization step, because its first part needs no new infrastructure. Planned: a gateway that can serve two key configs during a rotation, clients that pin a small set of key configs instead of one, and a published key-config fingerprint that anyone can compare with what the gateway serves. A fully independent consistency source is still open.

### (f) CDN in front of the cache tier ⬜💲
The commons cache already emits CDN-ready headers. Put a CDN in front so public content is edge-cached globally and the cache tier only sees origin-shield traffic. It serves identical public content, so there's no per-user signal to leak.

### (g) Shared cache and token-state operations 🟡💲
The Workers commons has a shared KV tier, a per-read single-flight and a budget governor for the shared upstream credential, so every isolate serves the same copy. The Node commons replicas still each keep their own in-memory store.

Shared issuer and relay state are implemented as separate optional Azure Table adapters, and as D1 databases in the Workers issuer and relay. Real-service acceptance covers atomic conflicts, replay prevention and ambiguous acknowledgments. Production provisioning, migration, older-client compatibility and real-device App Attest/registration-loss recovery remain separate rollout requirements. Keep an existing deployment's enforcement policy until those requirements are met.

Spend rows deliberately have no automatic TTL or capacity eviction. Safe cleanup requires a permanent retirement fence for the actual signing-key material: aging an epoch number alone must not permit a reused key to revive a spent token. The Workers relay has that fence: it drops a key's spend rows only after the issuer stops publishing the key, and first records the key ID (a digest of the public key) in `relay_retired_keys`, which refuses that key for good. With the legacy single signing key nothing retires, so its rows are kept. Storage growth under one long-lived key, and the Node relay's retention, remain open work.

The Workers issuer can rotate its signing key every epoch on a schedule (`ISSUER_KEY_ROTATION_EPOCH`), generating the next key itself and keeping it in D1 sealed under a key-encryption key, so keys retire without a manual step and their spend rows are dropped behind the existing fence. The Node issuer still takes its keys from the operator.

### (h) Retries and resilience 🟡
The relay pools its gateway connections and bounds response memory, cancels outbound work when a caller disconnects, and returns one terminal outcome. It does **not** automatically replay ciphertext after a reset: a lost response may follow a committed inner write, and buffering the ciphertext does not make replay safe. The caller knows the inner method and owns any retry decision. This supersedes the v1.4.4 one-shot reused-socket retry.

The gateway maps response-side translation failures to inner `500` responses and bounds its upstream client at 30 seconds. Commons bounds upstream work at 10 seconds; the default relay gateway hop is 15 seconds. Long-poll clients must leave transit headroom within every hop's deadline. Operational summaries distinguish upstream statuses from outer transport statuses.

Still open: method-aware client retry/backoff budgets and circuit breakers for sustained target failures. A generic retry of opaque traffic is not an appropriate implementation of that goal.

### (i) Reproducible builds and a public transparency log ⬜🔗
This is the verify-don't-trust end state. Make the gateway build reproducible, so anyone can rebuild the exact image and get the same digest and measurement, and publish each measurement to an append-only public log, so a pinned or attested measurement maps back to public, auditable source. Vendoring the gateway at a pinned commit is the prerequisite; the reproducibility and the log aren't built yet.

### (j) Secret and code scanning in CI ⬜
Add gitleaks secret scanning and CodeQL code scanning to the CI workflow, so a leaked credential or a common bug class fails a pull request before it merges.

### (k) Count-only service counters ⬜
Record aggregate, label-only counters (route, status class, cache result, token admission result) with Workers Analytics Engine, so operators can watch rates and set alerts without turning on logs. Counters carry no IP, identifier, header or content, in keeping with RED-only observability.
