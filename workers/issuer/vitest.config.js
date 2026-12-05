import { fileURLToPath } from 'node:url';
import { cloudflareTest, readD1Migrations } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

const here = path => fileURLToPath(new URL(path, import.meta.url));

export default defineConfig({
  plugins: [cloudflareTest(async () => ({
    wrangler: { configPath: './wrangler.toml' },
    miniflare: { bindings: { TEST_MIGRATIONS: await readD1Migrations(here('./migrations')) } },
  }))],
  resolve: {
    alias: {
      'node:test': here('./test/node-test-shim.js'),
      // token-issuer suites import it from their own directory; use this package's copy.
      '@cloudflare/blindrsa-ts': here('./node_modules/@cloudflare/blindrsa-ts/lib/src/index.js'),
    },
  },
  test: {
    include: ['test/*.test.js', '../../token-issuer/appattest.test.js', '../../token-issuer/epoch-keys.test.js'],
  },
});
