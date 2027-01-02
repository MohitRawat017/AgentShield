import { defineConfig } from "vitest/config";

// Live loopback suite (`pnpm test:e2e`). The global setup starts the real API
// from scripts/frontend_e2e_api.py, which needs ../.venv or
// AGENTSHIELD_E2E_PYTHON. The tests use Node's fetch, so no browser is needed.
export default defineConfig({
  test: {
    environment: "node",
    globals: false,
    include: ["e2e/**/*.e2e.tsx"],
    globalSetup: ["e2e/global-setup.ts"],
    // One file at a time against one server, so the per-file request budgets
    // in e2e/helpers.ts keep the whole run under the API's rate limit.
    fileParallelism: false,
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
