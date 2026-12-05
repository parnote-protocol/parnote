// SPDX-License-Identifier: AGPL-3.0-or-later
// Cross-browser suite: Chromium, Firefox and WebKit (Playwright), strict CSP.
// Run `node tests/localnet.mjs` first for the end-to-end chain tests
// (PARNOTE_E2E_LOCALNET=1); `PARNOTE_LIVE=1` enables the read-only checks
// against the public Devnet endpoints.
import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "tests/e2e",
  timeout: 240_000,
  expect: { timeout: 30_000 },
  workers: 1,
  fullyParallel: false,
  retries: 0,
  reporter: [["list"], ["json", { outputFile: "test-results/results.json" }]],
  use: { trace: "retain-on-failure" },
  webServer: { command: "node tests/server.mjs", url: "http://127.0.0.1:8411/", reuseExistingServer: true },
  projects: [
    { name: "chromium", use: { ...devices["Desktop Chrome"] } },
    { name: "firefox", use: { ...devices["Desktop Firefox"] } },
    { name: "webkit", use: { ...devices["Desktop Safari"] } },
  ],
});
