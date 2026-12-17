import { defineConfig, devices } from '@playwright/test';

// Private Checkpoint E fixture only. No page.route or successful response substitution.
export default defineConfig({
  testDir: 'e2e', testMatch: 'checkpoint-e.spec.ts', fullyParallel: false,
  ...(process.env['FUZEGATE_POST17_BROWSER'] === 'true'
    ? { grep: /amount\/content\/digest tampering|task amendment invalidates a stale action approval/ }
    : process.env['FUZEGATE_E_RERUN'] === 'true'
    ? { grep: /initiating principal|amount\/content\/digest|a session expires|task amendment|scope confirmation/ }
    : {}),
  forbidOnly: true, retries: 0, workers: 1, timeout: 30_000,
  reporter: [['list'], ['junit', { outputFile: 'test-results/checkpoint-e2.xml' }]],
  use: { baseURL: 'http://127.0.0.1:4173', trace: 'off', screenshot: 'off', serviceWorkers: 'block' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: { command: 'npm run build && npm run preview', url: 'http://127.0.0.1:4173',
    reuseExistingServer: false, timeout: 120_000 },
});
