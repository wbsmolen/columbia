// The repo is public: committed wrangler.toml files stay templates. Real KV/D1
// IDs and deployment hostnames belong in the git-ignored wrangler.deploy.toml.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const dirs = ['commons', 'gateway', 'issuer', 'relay']
const realId = /\b(?!0{32}\b)[0-9a-f]{32}\b|\b(?!0{8}-0{4}-0{4}-0{4}-0{12}\b)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/
const deployHost = /azurefd\.net|azurecontainerapps\.io|landerapp\.xyz/

for (const dir of dirs) {
  test(`${dir}/wrangler.toml carries no deployment IDs or hostnames`, () => {
    const toml = readFileSync(new URL(`../${dir}/wrangler.toml`, import.meta.url), 'utf8')
    assert.doesNotMatch(toml, realId)
    assert.doesNotMatch(toml, deployHost)
  })
}
