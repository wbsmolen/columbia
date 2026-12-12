# Deploying Columbia

Columbia is a set of plain Docker services. It self-hosts on any host that can run
containers: a single VM, a container platform, a Kubernetes cluster, or your own
machine for testing. There is no required platform and no required orchestrator.

The authoritative, host-agnostic build and run instructions live in
[`../SELFHOSTING.md`](../SELFHOSTING.md). Follow that for the canonical setup:
generate the gateway HPKE seed, build each service image, run the relay and gateway
under separate operators so the non-collusion property holds, and (optionally) add
the commons cache and token issuer.

## Cloudflare Workers

`workers/` is the Workers port: `columbia-relay`, `columbia-gateway`, `columbia-commons`
and `columbia-issuer`. First follow the [Workers setup](../README.md#cloudflare-workers).
Each Worker needs its own ignored `wrangler.deploy.toml` with real resource IDs
and hosts. The committed files are templates. Check both D1 bindings, `ISSUER_DB`
on the issuer and `SPENT_DB` on the relay. If enabling scheduled key rotation,
apply the issuer migration and configure the key-encryption secret first.

Run the following from a checkout on a machine signed in to Wrangler.

```sh
cd workers && npm ci && (cd issuer && npm ci) && npm run deploy
```

Both test suites run before the first deployment. Commons deploys before the
gateway, and both gateway and issuer deploy before the relay that calls them.
Set secrets for each Worker using its local config. Never commit them.

There is no deploy workflow. `.github/workflows/test.yml` only runs the unit tests on
pull requests and on main.

## Container hosts

A container deployment follows the same shape on any host:

1. Build each service image from its directory (`ohttp-relay/`, `ohttp-gateway/`,
   `commons-cache/`, `token-issuer/`).
2. Tag the image with the immutable commit SHA.
3. Roll the running service to the new image.
4. Inject every secret (the gateway `SEED_SECRET_KEY`, the issuer signing key, the
   Apple App Attest inputs, any shared secrets) from the host's secret store at
   runtime. Nothing secret is baked into an image or committed to this repo.

## Non-collusion

Whatever host you pick, the operator-blind guarantee holds only when the relay and
the gateway (and the token issuer, if used) are run by separate, non-colluding
operators in separate trust domains. Running everything under one operator validates
the flow but provides no protection against that single operator. See
[`../SELFHOSTING.md`](../SELFHOSTING.md) for the non-collusion model.
