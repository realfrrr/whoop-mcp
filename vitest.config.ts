import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

// Keep the mocked OAuth host independent of the production endpoint.
const TEST_BASE_URL = "https://whoop-mcp.your-subdomain.workers.dev";

export default defineConfig({
  test: {
    projects: [
      {
        plugins: [cloudflareTest({
          wrangler: { configPath: "./wrangler.jsonc" },
          miniflare: { bindings: { PUBLIC_BASE_URL: TEST_BASE_URL } },
        })],
        test: { name: "unconfigured", include: ["test/unconfigured/**/*.test.ts"] },
      },
      {
        plugins: [cloudflareTest({
          wrangler: { configPath: "./wrangler.jsonc" },
          miniflare: { bindings: {
            PUBLIC_BASE_URL: TEST_BASE_URL,
            WHOOP_CLIENT_ID: "test-client-id",
            WHOOP_CLIENT_SECRET: "test-client-secret",
            CONSENT_SECRET: "test-consent-secret-with-at-least-32-chars",
          } },
        })],
        test: { name: "configured", include: ["test/configured/**/*.test.ts"] },
      },
    ],
  },
});
